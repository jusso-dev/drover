using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Kusto.Language;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>Upstream QA gate, overlays, template gate + lock, doctor, dependency index, migrations, backtest, source health, ASIM, FP catalogue, adopt/promote.</summary>
public sealed class ContentQualityTests
{
    private static WorkspaceSchemaCache Schema(params (string Table, string[] Cols)[] tables) => new()
    {
        WorkspaceName = "ws",
        Tables = tables.Select(t => new TableSchemaDefinition { Name = t.Table, Columns = t.Cols.Select(c => new ColumnSchemaDefinition { Name = c, Type = c == "TimeGenerated" ? "datetime" : "string" }).ToList() }).ToList()
    };

    private static AnalyticRuleDefinition Rule(string name, string query, string? id = null, string? template = null, bool enabled = true) =>
        new() { Id = id ?? DeterministicGuid.FromString(name).ToString(), DisplayName = name, Query = query, Enabled = enabled, AlertRuleTemplateName = template, Severity = "High" };

    private static KqlQueryResult Table(string[] cols, params string?[][] rows) => new() { Columns = [.. cols], Rows = rows.Select(r => cols.Zip(r).ToDictionary(p => p.First, p => p.Second, StringComparer.OrdinalIgnoreCase)).ToList() };

    // ---------- 1. upstream QA gate ----------
    [Theory]
    [InlineData("false", false)] [InlineData("no", false)] [InlineData("Off", false)] [InlineData("n", false)] [InlineData("0", false)] [InlineData("'no'", false)] [InlineData("no # paused", false)]
    [InlineData("true", true)] [InlineData("yes", true)] [InlineData("on", true)] [InlineData("1", true)] [InlineData("", true)] [InlineData("~", true)]
    public void Enabled_ReadsEveryYamlSpelling(string text, bool expected)
    {
        // The second form cannot use the fast YAML reader, so both paths are covered
        foreach (var extra in new[] { "", "\nentityMappings:\n  - entityType: Account\n    fieldMappings:\n      - identifier: Name\n        columnName: Account" })
            Assert.Equal(expected, ContentLoaders.ParseAnalyticRuleYaml($"name: R\nkind: Scheduled\nquery: SecurityEvent\nenabled: {text}{extra}").Enabled);
    }

    [Fact]
    public void Enabled_RefusesAValueItCannotRead()
    {
        // Falling back to a default would deploy the rule switched on
        Assert.Contains("'maybe'", Assert.Throws<InvalidDataException>(() => ContentLoaders.ParseAnalyticRuleYaml("name: R\nkind: Scheduled\nquery: SecurityEvent\nenabled: maybe")).Message);
        Assert.Contains("'maybe'", Assert.Throws<InvalidDataException>(() => ContentLoaders.ParseAnalyticRuleJson("""{"properties":{"displayName":"R","enabled":"maybe","query":"T"}}""")).Message);
        Assert.False(ContentLoaders.ParseAnalyticRuleJson("""{"properties":{"displayName":"R","enabled":"no","query":"T"}}""")[0].Enabled);
        Assert.True(ContentLoaders.ParseAnalyticRuleJson("""{"properties":{"displayName":"R","enabled":"[parameters('on')]","query":"T"}}""")[0].Enabled);
    }

    [Fact]
    public void Watchlists_ReportUnusableHeadersAndKeepDefaultDuration()
    {
        var file = Path.Combine(Directory.CreateTempSubdirectory("drover-wl-").FullName, "vip.csv");
        try
        {
            List<string> Issues(string csv, string? duration = null)
            {
                File.WriteAllText(file, csv);
                var wl = ContentLoaders.LoadWatchlistsFromFiles([file], new WatchlistSourceConfig { Alias = "Vip", ItemsSearchKey = "User", DefaultDuration = duration }).Single();
                if (duration == "P30D") Assert.Equal("P30D", wl.DefaultDuration);
                return [.. new ContentValidator().ValidateBundle(new DroverBundle { Watchlists = [wl] }).Issues.Select(i => $"{i.Code} {i.Message}")];
            }
            Assert.Contains("repeats the column name 'Ip'", Assert.Single(Issues("User,Ip,ip\na,1,2\n")));
            Assert.Contains("empty column name", Assert.Single(Issues("User,,Ip\na,x,1\n")));
            Assert.Empty(Issues("User,Ip\na,1\n", "P30D"));
            Assert.StartsWith("DR-WL-008", Assert.Single(Issues("User,Ip\na,1\n", "forever")));
        }
        finally { Directory.Delete(Path.GetDirectoryName(file)!, true); }
    }

    [Fact]
    public async Task ReviewedPlan_CoversOnlyTheContentItWasMadeFor()
    {
        var dir = Directory.CreateTempSubdirectory("drover-reviewed-").FullName;
        try
        {
            string Rule(string id, string query) => $"id: {id}\nname: {id}\nkind: Scheduled\nquery: {query}\n";
            void Write(string root, string name, string text) { Directory.CreateDirectory(Path.Combine(root, "rules")); File.WriteAllText(Path.Combine(root, name), text); }
            void Reset(string root)
            {
                if (Directory.Exists(root)) Directory.Delete(root, true);
                Write(root, "rules/one.yaml", Rule("one", "SecurityEvent | where EventID == 1"));
                Write(root, "vip.csv", "User\na\n"); Write(root, "feed.txt", "evil.example\n");
                Write(root, "drover.yaml", "version: 1\nname: b\nanalyticRules:\n  - rules/*.yaml\nwatchlists:\n  - path: vip.csv\n    alias: Vip\n    itemsSearchKey: User\nthreatIntel:\n  - path: feed.txt\n    source: f\n");
            }
            var orchestrator = new BundleOrchestrator();
            DroverBundle Load(string root) => orchestrator.LoadBundleFromManifest(Path.Combine(root, "drover.yaml"));
            var (a, b) = (Path.Combine(dir, "a"), Path.Combine(dir, "b"));
            Reset(a);

            var client = new InMemorySentinelClient("sub", "rg", "ws");
            var bundle = Load(a);
            var plan = await orchestrator.BuildPlanAsync(bundle, client);
            var file = Path.Combine(dir, "plan.json");
            ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, "sub/rg/ws", file, "key", bundle);
            var artifact = ReconciliationEngine.LoadAndVerifySignedPlan(file, "sub/rg/ws", "key");

            // The same files in another folder, as in a later pipeline stage
            Reset(b);
            BundleDigest.EnsureCovered(artifact, Load(b));

            foreach (var (name, text) in new[] { ("rules/one.yaml", Rule("one", "SecurityEvent | where EventID == 2")), ("rules/two.yaml", Rule("two", "SigninLogs")), ("vip.csv", "User\na\nb\n"), ("feed.txt", "evil.example\nbad.example\n") })
            {
                Reset(b);
                Write(b, name, text);
                Assert.Contains("changed since this plan was reviewed", Assert.Throws<InvalidOperationException>(() => BundleDigest.EnsureCovered(artifact, Load(b))).Message);
            }

            // Neither dropping nor swapping the fingerprint gets past the signature
            foreach (var swap in new[] { "null", $"\"{BundleDigest.Compute(Load(b))}\"" })
            {
                File.WriteAllText(file, File.ReadAllText(file).Replace($"\"{artifact.ContentSha256}\"", swap));
                Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadAndVerifySignedPlan(file, "sub/rg/ws", "key"));
                ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, "sub/rg/ws", file, "key", bundle);
            }
            Assert.Throws<InvalidOperationException>(() => BundleDigest.EnsureCovered(new SignedPlanArtifact(), bundle));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task ExportedWorkspace_PlansNoChangesAgainstItself()
    {
        var client = new InMemorySentinelClient("sub", "rg", "ws");
        client.AnalyticRules.Add(ContentLoaders.ParseAnalyticRuleJsonObject((System.Text.Json.Nodes.JsonObject)System.Text.Json.Nodes.JsonNode.Parse("""
            {"name":"11111111-1111-4111-8111-111111111111","kind":"Scheduled","properties":{"displayName":"Odd: 'logons' & more","description":"One: two\n\n- three","severity":"High","enabled":true,
             "query":"// note\nSigninLogs\n    | where A matches regex @\"^\\d+\"\n\n| project A, B","queryFrequency":"PT1H","queryPeriod":"P1D","triggerOperator":"GreaterThan","triggerThreshold":3,"tactics":["Execution"],"techniques":["T1059"],
             "suppressionDuration":"PT5H","suppressionEnabled":false,"entityMappings":[{"entityType":"Account","fieldMappings":[{"identifier":"Name","columnName":"A"},{"identifier":"UPNSuffix","columnName":"B"}]}],"customDetails":{"User":"A"},
             "alertDetailsOverride":{"alertDisplayNameFormat":"Hit {{A}}: now","alertDynamicProperties":[{"alertProperty":"AlertLink","value":"B"}]},"eventGroupingSettings":{"aggregationKind":"AlertPerResult"},
             "incidentConfiguration":{"createIncident":true,"groupingConfiguration":{"enabled":true,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"Selected","groupByEntities":["Account"],"groupByAlertDetails":[],"groupByCustomDetails":["User"]}}}}
            """)!));
        client.HuntingQueries.Add(new() { Id = "hunt-1", DisplayName = "Hunt: one", Description = "d: e", Query = "T\n| take 1", Tactics = ["Execution"], Techniques = ["T1059"] });
        client.Parsers.Add(new() { Id = "parser-1", DisplayName = "P", FunctionAlias = "MyP", FunctionParameters = "a:string", Query = "T\n| take 1" });
        client.AutomationRules.Add(new()
        {
            Id = "22222222-2222-4222-8222-222222222222", DisplayName = "Close: test", Order = 2, Enabled = false,
            Conditions = [SentinelRestClient.ParseAutomationCondition((System.Text.Json.Nodes.JsonObject)System.Text.Json.Nodes.JsonNode.Parse("""{"conditionType":"Boolean","conditionProperties":{"operator":"And","innerConditions":[{"conditionType":"Property","conditionProperties":{"propertyName":"IncidentTitle","operator":"Contains","propertyValues":["x: y","5"]}}]}}""")!),
                new() { PropertyName = "IncidentSeverity", Operator = "Equals", PropertyValues = ["High", "007"] }],
            Actions = [new() { Order = 1, Status = "Closed", Labels = ["auto"], ClassificationComment = "yes" }, new() { Order = 2, ActionType = "AddIncidentTask", TaskTitle = "Check: it", TaskDescription = "a\nb" }]
        });
        await client.UpsertWatchlistAsync(new() { Alias = "Vip", DisplayName = "VIPs: all", Description = "who", Provider = "SecOps", ItemsSearchKey = "User", Labels = ["soc", "tier0"],
            Items = [new() { ["User"] = "a, b", ["Note"] = "say \"hi\"" }, new() { ["User"] = "c", ["Note"] = "two\nlines" }, new() { ["User"] = "007", ["Note"] = "" }] });
        client.Workbooks.Add(new() { Id = "33333333-3333-4333-8333-333333333333", DisplayName = "Board", SerializedData = """{"version":"Notebook/1.0","items":[]}""" });

        var dir = Environment.GetEnvironmentVariable("DROVER_KEEP_EXPORT") is { Length: > 0 } keep ? keep : Directory.CreateTempSubdirectory("drover-export-").FullName;
        try
        {
            var orchestrator = new BundleOrchestrator();
            var bundle = orchestrator.LoadBundleFromManifest(await orchestrator.ExportWorkspaceBundleAsync(client, dir));
            Assert.Empty(bundle.LoadWarnings);
            Assert.All(Directory.GetFiles(dir, "*", SearchOption.AllDirectories), f => Assert.DoesNotContain(Path.GetFileName(f), c => "<>:\"\\|?*".Contains(c)));
            var hunt = await File.ReadAllTextAsync(Assert.Single(Directory.GetFiles(Path.Combine(dir, "hunting-queries"))));
            Assert.Contains("query: |-\n  T\n  | take 1\n", hunt.ReplaceLineEndings("\n"));
            Assert.Contains("\"007\"", await File.ReadAllTextAsync(Assert.Single(Directory.GetFiles(Path.Combine(dir, "automation-rules")))));
            var plan = await orchestrator.BuildPlanAsync(bundle, client);
            Assert.Equal(6, plan.Items.Count);
            Assert.Empty(plan.Items.Where(i => i.Operation != PlanOperation.Unchanged).Select(i => $"{i.ResourceType}: {i.Reason}"));
        }
        finally { if (Environment.GetEnvironmentVariable("DROVER_KEEP_EXPORT") is not { Length: > 0 }) Directory.Delete(dir, true); }
    }

    [Fact]
    public void AutomationRules_LoadFromPortalExportsAndArmForms()
    {
        var export = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "portal-automation-rules.json"));
        var rules = ContentLoaders.LoadAutomationRules(export);
        Assert.Equal(["Close test incidents", "Second"], rules.Select(r => r.DisplayName));
        Assert.Equal("11111111-1111-4111-8111-111111111111", rules[0].Id);
        Assert.Equal("IncidentTitle", Assert.Single(rules[0].Conditions).PropertyName);
        Assert.Equal(("Closed", "22222222-2222-4222-8222-222222222222"), (rules[0].Actions[0].Status, rules[0].Actions[0].OwnerObjectId));
        Assert.False(rules[1].Enabled);
        Assert.StartsWith("/subscriptions/", rules[1].Actions[0].LogicAppResourceId);
        Assert.True(new ContentValidator().ValidateBundle(new DroverBundle { AutomationRules = rules }).IsValid);
        Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAutomationRule(export)); // more than one

        var dir = Directory.CreateTempSubdirectory("drover-auto-").FullName;
        try
        {
            string Write(string name, string text) { var f = Path.Combine(dir, name); File.WriteAllText(f, text); return f; }
            var mixed = ContentLoaders.LoadAutomationRule(Write("arm.yaml", "displayName: Mixed\norder: 3\nenabled: no\nconditions:\n  - conditionType: Property\n    conditionProperties:\n      propertyName: IncidentTitle\n      operator: Contains\n      propertyValues: [x, '5']\nactions:\n  - order: 2\n    actionType: AddIncidentTask\n    actionConfiguration:\n      title: Check\n"));
            Assert.Equal((3, false, "Check", 2), (mixed.Order, mixed.Enabled, mixed.Actions[0].TaskTitle, mixed.Actions[0].Order));
            Assert.Equal(["x", "5"], mixed.Conditions[0].PropertyValues);

            var templated = ContentLoaders.LoadAutomationRule(Write("params.json", """
                {"parameters":{"playbook":{"type":"string","defaultValue":"/subscriptions/s/w"}},"resources":[{"type":"Microsoft.Logic/workflows","name":"w"},
                 {"type":"Microsoft.SecurityInsights/automationRules","name":"x","properties":{"displayName":"[[Draft]","actions":[{"actionType":"RunPlaybook","actionConfiguration":{"logicAppResourceId":"[parameters('playbook')]"}}]}}]}
                """));
            Assert.Equal(("[Draft]", "/subscriptions/s/w"), (templated.DisplayName, templated.Actions[0].LogicAppResourceId));

            foreach (var bad in new[] { "displayName: x\nenabled: maybe", "displayName: x\norder: abc", "", "displayName: x\nexpirationTimeUtc: soon" })
                Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAutomationRules(Write("bad.yaml", bad)));
            Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAutomationRules(Write("none.json", """{"resources":[]}""")));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Schema_AcceptsOtherWorkspacesTablesButStillChecksLocalColumns()
    {
        var validator = new ContentValidator { SchemaCache = Schema(("SigninLogs", ["TimeGenerated", "UserPrincipalName"])) };
        List<string> Issues(string query) => [.. validator.ValidateAnalyticRule(Rule("r", query)).Issues.Where(i => i.Code == "DR-KQL-006").Select(i => i.Message)];

        Assert.Empty(Issues("workspace('soc').SecurityEvent | where EventID == 4625 | summarize count() by Account"));
        Assert.Empty(Issues("union SigninLogs, workspace('soc').SigninLogs | where UserPrincipalName == 'a'"));
        Assert.Empty(Issues("SigninLogs | join (app('web').requests | project UserPrincipalName, url) on UserPrincipalName"));
        Assert.Contains("'UserPrincipalNam'", Assert.Single(Issues("SigninLogs | where UserPrincipalNam == 'a' | join (workspace('soc').SecurityEvent) on UserPrincipalName")));
    }

    [Fact]
    public void Upstream_CaseMismatchIsBlockingWithHint_MissingTableIsWarning_GccJoinIsError()
    {
        var schema = Schema(("IdentityInfo", ["TimeGenerated", "AccountUpn", "AccountObjectId"]), ("SigninLogs", ["TimeGenerated", "UserPrincipalName"]), ("DeviceProcessEvents", ["TimeGenerated", "AccountUpn"]));
        var v = UpstreamContentChecker.Check([
            Rule("case", "IdentityInfo | where AccountUPN == 'x'"),
            Rule("ok", "IdentityInfo | where AccountUpn == 'x'"),
            Rule("notingested", "ZPAEvent | where DvcAction == 'open'"),
            Rule("gcc", "SigninLogs | join (DeviceProcessEvents) on $left.UserPrincipalName == $right.AccountUpn")
        ], schema, new() { Gcc = true }).ToDictionary(x => x.DisplayName);

        Assert.True(v["case"].Blocking);
        Assert.Contains(v["case"].Issues, i => i.Message.Contains("Did you mean 'AccountUpn' (IdentityInfo)?"));
        Assert.Empty(v["ok"].Issues);
        Assert.False(v["notingested"].Blocking);
        Assert.Equal("DR-UP-001", Assert.Single(v["notingested"].Issues).Code);
        Assert.Contains(v["gcc"].Issues, i => i.Code == "DR-UP-002");

        var skip = UpstreamContentChecker.RenderSkipList(v.Values);
        Assert.Contains(v["case"].RuleId, skip);
        Assert.DoesNotContain(v["notingested"].RuleId, skip);
    }

    [Fact]
    public async Task Upstream_CliOverContentHubTemplates_WritesSkipListThatManifestHonours()
    {
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "IdentityInfo", Columns = ["TimeGenerated", "AccountUpn"] });
        c.Templates.Add(Tpl("t-bad", "1.0.0", "IdentityInfo | where AccountUPN == 'a'"));
        c.Templates.Add(Tpl("t-good", "1.0.0", "IdentityInfo | where AccountUpn == 'a'"));
        var dir = Directory.CreateTempSubdirectory("drover-up").FullName;
        try
        {
            var skip = Path.Combine(dir, "skip.txt");
            Assert.Equal(2, await Drover.Cli.Program.RunLintUpstreamAsync(new() { ["upstream"] = "contenthub:*", ["skip-list"] = skip, ["json"] = "true" }, default, c));
            var ids = UpstreamContentChecker.LoadSkipList(skip);
            Assert.Single(ids);

            // A manifest that lists the skip file drops the bad rule at load time.
            var good = Rule("good", "IdentityInfo | take 1"); var bad = Rule("bad", "IdentityInfo | take 1", id: ids.Single());
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            File.WriteAllText(Path.Combine(dir, "rules", "good.yaml"), DriftService.SerializeRuleForRepo(good));
            File.WriteAllText(Path.Combine(dir, "rules", "bad.yaml"), DriftService.SerializeRuleForRepo(bad));
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), "name: t\nanalyticRules: [./rules]\nskipLists: [./skip.txt]\n");
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(dir, "drover.yaml"));
            Assert.Equal("good", Assert.Single(bundle.AnalyticRules).DisplayName);
            Assert.Contains(bundle.LoadWarnings, w => w.Contains("listed in skip.txt"));
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- 2. overlays ----------
    [Fact]
    public void Overlays_AppendExclusions_Idempotent_GuardedReplace()
    {
        var vendor = "SigninLogs\n| where ResultType != 0\n| project UserPrincipalName, IPAddress";
        var rules = new List<AnalyticRuleDefinition> { Rule("Vendor", vendor, template: "tpl-1"), Rule("Other", "AuditLogs | take 1", template: "tpl-2") };
        var file = new RuleOverlayFile
        {
            Rules =
            {
                ["tpl-1"] = new() { Severity = "Low", ExcludeWatchlists = [new() { Alias = "svc", Column = "UserPrincipalName" }], QueryAppend = "| where IPAddress != '10.0.0.1'" },
                ["tpl-2"] = new() { ReplaceQuery = "AuditLogs | where 1 == 2", WhenQuerySha256 = "deadbeef" },
                ["gone"] = new() { Severity = "High" }
            }
        };
        var res = OverlayService.Apply(rules, file);
        var v = rules[0];
        Assert.Equal("Low", v.Severity);
        Assert.Equal(vendor + "\n| where tostring(['UserPrincipalName']) !in~ ((_GetWatchlist('svc') | project SearchKey))\n| where IPAddress != '10.0.0.1'", v.Query);
        Assert.Empty(KustoCode.Parse(v.Query).GetSyntaxDiagnostics());
        // Re-applying does not append twice.
        OverlayService.Apply(rules, file);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(v.Query, "_GetWatchlist"));
        // Stale replacement is reported, vendor query kept.
        Assert.Equal("AuditLogs | take 1", rules[1].Query);
        Assert.Contains(res, r => r.OverlayKey == "tpl-2" && r.Problem!.Contains("vendor query changed"));
        Assert.Contains(res, r => r.OverlayKey == "gone" && r.Problem!.Contains("matches no rule"));
        // Matching fingerprint applies the replacement.
        file.Rules["tpl-2"].WhenQuerySha256 = OverlayService.QueryFingerprint("AuditLogs | take 1\r\n");
        OverlayService.Apply(rules, file);
        Assert.Equal("AuditLogs | where 1 == 2", rules[1].Query);
    }

    [Fact]
    public async Task Overlays_FromManifestAndWorkspaceOverlay_ShowInPlan()
    {
        var dir = Directory.CreateTempSubdirectory("drover-ov").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            File.WriteAllText(Path.Combine(dir, "rules", "r.yaml"), DriftService.SerializeRuleForRepo(Rule("Brute", "SigninLogs | take 1", template: "tpl-b")));
            File.WriteAllText(Path.Combine(dir, "tuning.yaml"), "rules:\n  tpl-b:\n    queryAppend: \"| where UserPrincipalName !startswith 'svc-'\"\n    reason: TICKET-1\n");
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), "name: t\nanalyticRules: [./rules]\noverlays: [./tuning.yaml]\n");
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(dir, "drover.yaml"));
            Assert.EndsWith("!startswith 'svc-'", bundle.AnalyticRules[0].Query);
            var plan = await new BundleOrchestrator().BuildPlanAsync(bundle, new InMemorySentinelClient());
            Assert.Contains("[overlay: tpl-b]", Assert.Single(plan.Items, i => i.ResourceType == "AnalyticRule").Reason);
            Assert.Equal(0, await Drover.Cli.Program.RunTuningForTestAsync(["show", Path.Combine(dir, "drover.yaml"), "--json"]));
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- 3. template gate + lock ----------
    private static ContentTemplateInfo Tpl(string contentId, string version, string query) => new()
    {
        Name = contentId, ContentId = contentId, PackageId = "pkg", ContentKind = "AnalyticsRule", Version = version, DisplayName = contentId,
        RawMainTemplateJson = new JsonObject { ["resources"] = new JsonArray(new JsonObject { ["type"] = "Microsoft.SecurityInsights/alertRules", ["kind"] = "Scheduled", ["properties"] = new JsonObject { ["displayName"] = contentId, ["severity"] = "Medium", ["enabled"] = false, ["query"] = query, ["queryFrequency"] = "PT1H", ["queryPeriod"] = "PT1H", ["triggerOperator"] = "GreaterThan", ["triggerThreshold"] = 0 } }) }.ToJsonString()
    };

    [Fact]
    public async Task TemplateUpgrade_GateHoldsBreakingVersion_LockHoldsPinned()
    {
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "IdentityInfo", Columns = ["TimeGenerated", "AccountUpn"] });
        var broken = Rule("Broken upgrade", "IdentityInfo | where AccountUpn == 'a'", template: "tpl-broken"); broken.TemplateVersion = "2.1.07";
        var pinned = Rule("Pinned", "IdentityInfo | where AccountUpn == 'b'", template: "tpl-pinned"); pinned.TemplateVersion = "1.0.0";
        c.AnalyticRules.AddRange([broken, pinned]);
        c.Templates.Add(Tpl("tpl-broken", "2.1.11", "IdentityInfo | where AccountUPN == 'a'")); // the #14519 regression shape
        c.Templates.Add(Tpl("tpl-pinned", "1.1.0", "IdentityInfo | where AccountUpn == 'b'"));
        var dir = Directory.CreateTempSubdirectory("drover-lock").FullName;
        try
        {
            var lockPath = Path.Combine(dir, "solutions.lock");
            Assert.Equal(0, await Drover.Cli.Program.TemplatesCoreAsync(c, "lock", [], new() { ["out"] = lockPath, ["json"] = "true" }, default));
            Assert.Equal("1.0.0", TemplateUpgradeService.LoadLock(lockPath).Templates["tpl-pinned"]);
            var items = await TemplateUpgradeService.PlanAsync(c, null, new() { Lock = TemplateUpgradeService.LoadLock(lockPath) });
            Assert.True(items.Single(i => i.Live.DisplayName == "Broken upgrade").GateFailed);
            Assert.True(items.Single(i => i.Live.DisplayName == "Pinned").Pinned);
            Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["lock"] = lockPath, ["json"] = "true" }, default));
            Assert.Empty(c.WriteCalls); // neither upgraded; exit 2 so CI notices held upgrades
            // Without the lock the clean one upgrades; the broken one is still held by the gate.
            Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["json"] = "true" }, default));
            Assert.Equal("1.1.0", c.AnalyticRules.Single(r => r.DisplayName == "Pinned").TemplateVersion);
            Assert.Equal("2.1.07", c.AnalyticRules.Single(r => r.DisplayName == "Broken upgrade").TemplateVersion);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task TemplateUpgrade_IsHeldWhenTheWorkspaceCannotBeReadToCheckIt()
    {
        var template = Tpl("tpl-new", "2.0.0", "T | where A == 1");
        var c = WorkspaceHealthTests.Unreadable(["tables"], inner =>
        {
            var rule = Rule("Live", "T | where A == 1", template: "tpl-new"); rule.TemplateVersion = "1.0.0";
            inner.AnalyticRules.Add(rule); inner.Templates.Add(template);
        });
        var held = Assert.Single(await TemplateUpgradeService.PlanAsync(c, null, new()));
        Assert.True(held.GateFailed);
        Assert.Contains("could not be read: No access. To upgrade without the check", Assert.Single(held.GateIssues!).Message);
        Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["json"] = "true" }, default));
        Assert.False(Assert.Single(await TemplateUpgradeService.PlanAsync(c, null, new() { Gate = false })).GateFailed);
    }

    // ---------- review regressions ----------
    [Fact]
    public void KqlText_PinNowRewritesAgoAndNow_TrimTailDropsSemicolonAndComments()
    {
        var at = DateTimeOffset.Parse("2026-12-01T10:00:00Z");
        var q = KqlText.PinNow("let ago = 1; T | where TimeGenerated > ago(1h) and X < now(-5m)", at);
        Assert.Contains("ago(1h)", q); // a let named 'ago' shadows the built-in: left alone
        var q2 = KqlText.PinNow("T | where TimeGenerated > ago(1h) and X < now(-5m) | extend n = now()", at);
        Assert.DoesNotContain("ago(", q2); Assert.DoesNotContain("now(", q2);
        Assert.Contains("(datetime(2026-12-01T10:00:00.0000000Z) - (1h))", q2);
        Assert.Empty(KustoCode.Parse(q2).GetSyntaxDiagnostics());
        Assert.Equal("let x = 1;\nT | take 1", KqlText.TrimTail("let x = 1;\nT | take 1; // done\n// more\n"));
    }

    [Fact]
    public async Task Backtest_PinsNowPerWindow_AndCountsNrtMinutes()
    {
        var c = new InMemorySentinelClient();
        var r = Rule("Recent only", "SigninLogs | where TimeGenerated > ago(1h) | where x == 1;  // trailing");
        r.QueryFrequency = "PT1H"; r.QueryPeriod = "PT1H";
        var nrt = Rule("NRT", "AuditLogs | where x == 2"); nrt.Kind = "NRT";
        c.QueryResponder = q => q.Contains("_DroverTable") ? Table(["_DroverTable"], ["SigninLogs"], ["AuditLogs"]) : q.Contains("Minutes = count()") ? Table(["Minutes", "Rows"], ["30", "45"]) : Table(["Count"], ["1"]);
        var res = (await BacktestService.RunAsync(c, [r, nrt], new() { Days = 1, MaxAlertsPerDay = 1000 }, DateTimeOffset.Parse("2026-12-04T00:00:00Z"))).ToDictionary(x => x.DisplayName);
        var sent = c.Queries.Where(q => q.StartsWith("SigninLogs")).ToList();
        Assert.All(sent, q => { Assert.DoesNotContain("ago(", q); Assert.DoesNotContain("; ", q); Assert.Empty(KustoCode.Parse(q).GetSyntaxDiagnostics()); });
        Assert.Equal(sent.Count, sent.Distinct().Count()); // each window pinned to its own end
        Assert.Equal(24, res["Recent only"].AlertsPerDay);
        Assert.Equal(30 * 24, res["NRT"].AlertsPerDay); // 30 firing minutes per hourly window, not 1
    }

    [Fact]
    public void Upstream_WorkspaceFunctionsAndAsimAreNotBlocking_ButCaseBugsStillAre()
    {
        var schema = Schema(("IdentityInfo", ["TimeGenerated", "AccountUpn"]), ("SigninLogs", ["TimeGenerated", "UserPrincipalName"]));
        var v = UpstreamContentChecker.Check([
            Rule("asim", "_Im_Dns(starttime=ago(1h), endtime=now()) | where DnsQuery has 'x'"),
            Rule("parser", "MyParser() | where Foo == 1"),
            Rule("bare parser", "ZPAEvent | where DvcAction == 'open'"),
            Rule("case + parser", "MyParser() | join (IdentityInfo | where AccountUPN == 'x') on Foo")
        ], schema, new() { Functions = new(StringComparer.OrdinalIgnoreCase) { "MyParser", "ZPAEvent" }, StrictTables = true }).ToDictionary(x => x.DisplayName);
        Assert.False(v["asim"].Blocking);
        Assert.False(v["parser"].Blocking);
        Assert.False(v["bare parser"].Blocking);
        Assert.DoesNotContain(v["bare parser"].Issues, i => i.Code == "DR-UP-001");
        Assert.True(v["case + parser"].Blocking);
        // Empty schema export = unknown, not "every table missing".
        Assert.All(UpstreamContentChecker.Check([Rule("x", "SigninLogs | take 1")], new WorkspaceSchemaCache(), new() { StrictTables = true }), x => Assert.False(x.Blocking));
    }

    [Fact]
    public async Task SourceHealth_GuardsNewWindow_FailedUsageIsNotSilentConnector_UnknownPlanSkipsDeep()
    {
        var now = DateTimeOffset.Parse("2026-12-04T12:00:00Z");
        var c = new InMemorySentinelClient(); // no tables listed => plan unknown
        await Assert.ThrowsAsync<ArgumentException>(() => SourceHealthService.BuildAsync(c, new() { LookbackDays = 7, NewSinceDays = 7 }, now));
        c.QueryResponder = q =>
            q.Contains("FirstSeen") ? throw new InvalidOperationException("Usage denied") :
            q.Contains("SentinelHealth") ? Table(["SentinelResourceName", "SentinelResourceKind", "Status", "TimeGenerated", "Failures", "Description", "DestinationTable"], ["C", "Ccf", "Success", now.ToString("O"), "0", "ok", "X_CL"]) : null;
        var rep = await SourceHealthService.BuildAsync(c, new() { Tables = ["X_CL"] }, now);
        Assert.Null(Assert.Single(rep.Connectors).DestinationHasRecentData);
        Assert.Empty(rep.Connectors[0].Flags);
        Assert.Contains(rep.Warnings, w => w.Contains("plan unknown"));
        Assert.DoesNotContain(c.Queries, q => q.Contains("['X_CL']"));
    }

    [Fact]
    public async Task EnableFromSolution_KeepsTuningOnExistingRule()
    {
        var c = new InMemorySentinelClient();
        c.Templates.Add(Tpl("t-ok", "1.0.0", "SigninLogs | where x == 'vendor'"));
        var tuned = Rule("Tuned", "SigninLogs | where x == 'vendor' | where user !startswith 'svc'", template: "t-ok", enabled: false); tuned.TriggerThreshold = 5;
        c.AnalyticRules.Add(tuned);
        c.QueryResponder = q => q.Contains("_DroverTable") ? Table(["_DroverTable"], ["SigninLogs"]) : Table(["Count"], ["0"]);
        Assert.Equal(0, await Drover.Cli.Program.RunEnableFromSolutionAsync(c, "pkg", new() { ["json"] = "true" }, default));
        var r = Assert.Single(c.AnalyticRules);
        Assert.True(r.Enabled);
        Assert.EndsWith("!startswith 'svc'", r.Query);
        Assert.Equal(5, r.TriggerThreshold);
        Assert.Contains(c.Queries, q => q.Contains("!startswith 'svc'")); // backtested the live (tuned) query
        Assert.Equal(1, await Drover.Cli.Program.RunEnableFromSolutionAsync(c, "pkg", new() { ["days"] = "0" }, default));
    }

    [Fact]
    public void Overlay_OnQueryEndingInSemicolonComment_StaysValid_StaleReplaceKeepsExclusions()
    {
        var (q, _) = OverlayService.MergeQuery("let a = 1;\nT | where x == a; // end\n", new() { QueryAppend = "| where y == 2" });
        Assert.Equal("let a = 1;\nT | where x == a\n| where y == 2", q);
        Assert.Empty(KustoCode.Parse(q).GetSyntaxDiagnostics());
        var (stale, problem) = OverlayService.MergeQuery("T | take 1", new() { ReplaceQuery = "T", WhenQuerySha256 = "00", QueryAppend = "| where svc != 1" });
        Assert.NotNull(problem);
        Assert.EndsWith("| where svc != 1", stale);
    }

    [Fact]
    public async Task TemplateUpgrade_ReportsAChangedKindAnUnreadableTemplateAndAShortLookback()
    {
        var c = new InMemorySentinelClient();
        foreach (var id in new[] { "tpl-kind", "tpl-gone", "tpl-long" }) { var r = Rule(id, "T | take 1", template: id); r.TemplateVersion = "1.0.0"; r.QueryPeriod = "PT1H"; c.AnalyticRules.Add(r); c.Templates.Add(Tpl(id, "2.0.0", "T | take 2")); }
        void Edit(int template, Action<JsonNode> change) { var doc = JsonNode.Parse(c.Templates[template].RawMainTemplateJson!)!; change(doc["resources"]![0]!); c.Templates[template].RawMainTemplateJson = doc.ToJsonString(); }
        Edit(0, r => r["kind"] = "NRT");
        c.Templates[1].RawMainTemplateJson = null;
        Edit(2, r => r["properties"]!["queryPeriod"] = "P14D");

        var items = (await TemplateUpgradeService.PlanAsync(c, null, new() { Gate = false })).ToDictionary(i => i.Live.DisplayName);
        Assert.Contains("now a NRT rule", items["tpl-kind"].Blocked);
        Assert.Contains("content is not available", items["tpl-gone"].Blocked);
        Assert.Null(items["tpl-long"].Blocked);
        Assert.Contains("look back P14D, but this rule keeps its queryPeriod of PT1H", items["tpl-long"].Note);

        // Accepting the template query does not override a block, and a held rule keeps its version so it is offered again
        c.WriteCalls.Clear();
        Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new(StringComparer.OrdinalIgnoreCase) { ["accept-template-query"] = "true", ["no-gate"] = "true", ["json"] = "true" }, default));
        Assert.Equal(["AnalyticRule:tpl-long"], c.WriteCalls);
        Assert.Equal(["1.0.0", "1.0.0", "2.0.0"], c.AnalyticRules.OrderBy(r => r.TemplateVersion).Select(r => r.TemplateVersion));
        Assert.Equal(2, (await TemplateUpgradeService.PlanAsync(c, null, new() { Gate = false })).Count);
    }

    [Fact]
    public async Task TemplateUpgrade_OverlayDoesNotHideOtherLiveEdits()
    {
        var c = new InMemorySentinelClient();
        var live = Rule("Edited", "AuditLogs | where Op == 'old' | where Actor != 'bob'", template: "tpl-e"); live.TemplateVersion = "1.0.0";
        c.AnalyticRules.Add(live);
        c.Templates.Add(Tpl("tpl-e", "1.1.0", "AuditLogs | where Op == 'new'"));
        var overlays = new RuleOverlayFile { Rules = { ["tpl-e"] = new() { QueryAppend = "| where Actor != 'svc'" } } };
        Assert.True(Assert.Single(await TemplateUpgradeService.PlanAsync(c, null, new() { Overlays = overlays, Gate = false })).QueryConflict);
        live.Query = "AuditLogs | where Op == 'old'\n| where Actor != 'svc'"; // only the overlay's edit
        Assert.False(Assert.Single(await TemplateUpgradeService.PlanAsync(c, null, new() { Overlays = overlays, Gate = false })).QueryConflict);
    }

    [Fact]
    public async Task Doctor_UnreadablePlaybookIsAFindingNotACrash()
    {
        var c = new ThrowingArmClient();
        c.AutomationRules.Add(new() { DisplayName = "AR", Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/pb" }] });
        Assert.Contains(await DoctorService.CheckUnifiedAsync(c), f => f.Code == "DR-DOC-010" && f.Message.Contains("could not be read"));
    }

    [Fact]
    public void Asim_TimeRangeLintOnlyForFilteringParsers() =>
        Assert.Empty(AsimLinter.LintAsimCalls("AnalyticRule", "r", "ASimDns | take 1 | union (_ASim_Dns() | take 1)", null));

    private sealed class ThrowingArmClient : ISentinelClient
    {
        private readonly InMemorySentinelClient _i = new();
        public List<AutomationRuleDefinition> AutomationRules => _i.AutomationRules;
        public SentinelWorkspaceTarget Target => _i.Target;
        public Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default) => throw new InvalidOperationException("403 AuthorizationFailed");
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => _i.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => _i.UpsertAnalyticRuleAsync(rule, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => _i.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => _i.UpsertHuntingQueryAsync(hunt, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => _i.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => _i.UpsertParserAsync(parser, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => _i.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => _i.ListWatchlistAliasesAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => _i.UpsertWatchlistAsync(watchlist, ct);
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => _i.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => _i.UpsertAutomationRuleAsync(rule, ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => _i.UpsertWorkbookAsync(workbook, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => _i.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => _i.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => _i.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => _i.InstallContentHubSolutionAsync(contentId, version, ct);
    }

    // ---------- 5. doctor ----------
    [Fact]
    public async Task DoctorUnified_FlagsLocalisedTrigger_MissingRole_DisabledApp_RuleActions()
    {
        var c = new InMemorySentinelClient();
        const string pb = "/subscriptions/s/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-fr";
        c.AutomationRules.Add(new() { Id = "11111111-0000-0000-0000-000000000001", DisplayName = "Run FR playbook", Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = pb }] });
        c.ArmResources[pb] = JsonNode.Parse("""{"properties":{"state":"Disabled","definition":{"triggers":{"Incident_dans_Microsoft_Sentinel":{"type":"ApiConnectionWebhook","inputs":{"host":{"connection":{"name":"@parameters('$connections')['azuresentinel']['connectionId']"}},"path":"/incident-creation"}}}}}}""")!.AsObject();
        c.ArmCollections["/subscriptions/s/resourceGroups/rg-pb/providers/Microsoft.Authorization/roleAssignments"] = [];
        var rule = Rule("Has rule action", "SigninLogs | take 1");
        c.AnalyticRules.Add(rule);
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/alertRules/{rule.ResolveRuleId()}/actions"] = [JsonNode.Parse("""{"name":"a","properties":{"logicAppResourceId":"/x/workflows/legacy-pb"}}""")!.AsObject()];

        var f = await DoctorService.CheckUnifiedAsync(c);
        Assert.Contains(f, x => x.Code == "DR-DOC-012" && x.Message.Contains("Incident_dans_Microsoft_Sentinel") && x.Fix!.Contains("Microsoft_Sentinel_incident"));
        Assert.Contains(f, x => x.Code == "DR-DOC-013");
        Assert.Contains(f, x => x.Code == "DR-DOC-014" && x.Subject == "rg-pb");
        Assert.Contains(f, x => x.Code == "DR-DOC-001" && x.Message.Contains("legacy-pb"));

        // Fixed playbook + role assignment => no playbook findings.
        c.ArmResources[pb] = JsonNode.Parse("""{"properties":{"state":"Enabled","definition":{"triggers":{"Microsoft_Sentinel_incident":{"inputs":{"host":{"connection":{"name":"azuresentinel"}}}}}}}}""")!.AsObject();
        c.ArmCollections["/subscriptions/s/resourceGroups/rg-pb/providers/Microsoft.Authorization/roleAssignments"] = [new JsonObject { ["properties"] = new JsonObject { ["roleDefinitionId"] = $"/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/{DoctorService.AutomationContributorRoleId}" } }];
        Assert.DoesNotContain(await DoctorService.CheckUnifiedAsync(c), x => x.Area == "Playbook");
    }

    [Fact]
    public async Task DoctorInstall_FlagsDuplicateParamsAndFunctionCollisions()
    {
        var c = new InMemorySentinelClient();
        c.InstalledPackages.Add(new() { ContentId = "azuresentinel.duo", Version = "3.0.0", IsInstalled = true });
        c.Parsers.Add(new() { Id = "p1", FunctionAlias = "CiscoDuo", Query = "T" });
        c.ProductPackages["azuresentinel.duo"] = JsonNode.Parse("""
            {"properties":{"contentId":"azuresentinel.duo","displayName":"Cisco Duo","version":"3.0.1","packagedContent":{
              "parameters":{"workspace":{"type":"string"},"apiHostname":{"type":"string"}},
              "resources":[{"properties":{"functionAlias":"CiscoDuo"}}]}}}
            """)!.AsObject();
        var f = await DoctorService.CheckInstallAsync(c, "azuresentinel.duo");
        Assert.Contains(f, x => x.Code == "DR-INS-002");
        Assert.Contains(f, x => x.Code == "DR-INS-004" && x.Message.Contains("apiHostname"));
        Assert.Contains(f, x => x.Code == "DR-INS-006" && x.Message.Contains("CiscoDuo"));
        Assert.Contains(await DoctorService.CheckInstallAsync(c, "nope"), x => x.Code == "DR-INS-001");
    }

    // ---------- 4 + 8. dependency index + migrations ----------
    [Fact]
    public void DependencyIndex_ResolvesParsersAndWorkbooks_AndAdvisesOnPlans()
    {
        var rules = new List<AnalyticRuleDefinition> { Rule("via parser", "MyDns() | where x == 1"), Rule("direct", "SigninLogs | take 1"), Rule("off", "AuditLogs | take 1", enabled: false) };
        var parsers = new List<KqlParserDefinition> { new() { Id = "p", FunctionAlias = "MyDns", Query = "DnsEvents | project x = 1" } };
        var wb = new WorkbookDefinition { DisplayName = "wb", SerializedData = """{"items":[{"content":{"query":"AuditLogs | summarize count()"}}]}""" };
        var tables = new List<TableInfo> { new() { Name = "DnsEvents", Plan = "Basic" }, new() { Name = "SigninLogs" }, new() { Name = "AuditLogs" }, new() { Name = "Noisy_CL", SubType = "Classic" } };
        var idx = DependencyIndex.Build(rules, [], parsers, [wb], tables, new(StringComparer.OrdinalIgnoreCase) { ["Noisy_CL"] = (500, null), ["AuditLogs"] = (10, null) }).ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(idx["DnsEvents"].References, r => r.DisplayName == "via parser");
        Assert.Contains("analytics rules can only query Analytics-plan data", idx["DnsEvents"].Advice);
        Assert.Contains(idx["AuditLogs"].References, r => r.ContentType == "Workbook");
        Assert.Contains("Only hunting/workbook/parser use", idx["AuditLogs"].Advice); // the only rule reading it is disabled
        Assert.True(idx["Noisy_CL"].LegacyIngestion);
        Assert.Contains("No content reads this table", idx["Noisy_CL"].Advice);
    }

    [Fact]
    public void JUnit_SurvivesControlCharactersInFindings()
    {
        var report = new ValidationReport();
        report.Issues.Add(new(ValidationSeverity.Error, "DR-X-001", "AnalyticRule", "Bell\a", "Odd\u0001 <text>", null));
        var xml = System.Xml.Linq.XDocument.Parse(Core.AzureDevOps.AzureDevOpsReporter.BuildJUnitXml(new DroverBundle { Name = "b" }, report));
        Assert.Equal("[DR-X-001] Odd <text>", xml.Descendants("failure").Single().Attribute("message")!.Value);
    }

    [Fact]
    public void DependencyIndex_LeavesOutOtherWorkspacesAndExpandsWildcards()
    {
        var rules = new List<AnalyticRuleDefinition>
        {
            Rule("remote", "workspace('soc').SigninLogs | join (workspace('soc').MyDns()) on a"), Rule("wild", "union Security* | take 1"), Rule("asim", "_Im_Dns | take 1")
        };
        var parsers = new List<KqlParserDefinition> { new() { Id = "p", FunctionAlias = "MyDns", Query = "DnsEvents" } };
        var tables = new List<TableInfo> { new() { Name = "SigninLogs" }, new() { Name = "DnsEvents" }, new() { Name = "SecurityEvent" }, new() { Name = "SecurityAlert" } };
        var idx = DependencyIndex.Build(rules, [], parsers, [], tables, new(StringComparer.OrdinalIgnoreCase)).ToDictionary(u => u.Table);
        Assert.Equal(["DnsEvents", "SecurityAlert", "SecurityEvent"], idx.Keys.Order());
        Assert.DoesNotContain(idx["DnsEvents"].References, r => r.ContentType == "AnalyticRule");
    }

    [Fact]
    public async Task MigrateTables_PreludeRewriteCompiles_ClassicTablesAndPlaybooksFlagged()
    {
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "ThreatIntelIndicators", Columns = ["TimeGenerated", "ObservableKey", "ObservableValue", "Data", "Confidence", "ValidUntil", "IsActive", "Tags", "Id", "AdditionalFields"] });
        // Real column types (learn.microsoft.com/azure/azure-monitor/reference/tables/threatintelindicators).
        foreach (var (col, type) in new[] { ("Data", "dynamic"), ("Confidence", "int"), ("ValidUntil", "datetime"), ("IsActive", "bool"), ("AdditionalFields", "dynamic") }) c.ColumnTypes[$"ThreatIntelIndicators.{col}"] = type;
        c.Tables.Add(new() { Name = "SigninLogs", Columns = ["TimeGenerated", "IPAddress"] });
        c.Tables.Add(new() { Name = "Okta_Events_CL", SubType = "Classic", Columns = ["TimeGenerated", "actor_s"] });
        c.AnalyticRules.Add(Rule("TI map IP", "ThreatIntelligenceIndicator\n| where Active == true and ExpirationDateTime > now()\n| where isnotempty(NetworkIP)\n| join (SigninLogs) on $left.NetworkIP == $right.IPAddress"));
        c.AnalyticRules.Add(Rule("Okta rule", "Okta_Events_CL | where actor_s == 'x'"));
        c.ArmCollections["/subscriptions/sub-test/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows"] = [JsonNode.Parse("""
            {"id":"/subscriptions/sub-test/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/okta-raw","name":"okta-raw","properties":{"definition":{"actions":{"Send":{"type":"ApiConnection","inputs":{"headers":{"Log-Type":"Okta_Events"},"host":{"connection":{"name":"@parameters('$connections')['azureloganalyticsdatacollector']['connectionId']"}}}}}}}}
            """)!.AsObject()];

        var cat = TableMigrationService.LoadBuiltInCatalog();
        Assert.Contains(cat.Migrations, m => m.From == "ThreatIntelligenceIndicator" && m.Source.StartsWith("https://learn.microsoft.com"));
        var f = await TableMigrationService.ScanWorkspaceAsync(c, cat);
        var ti = Assert.Single(f, x => x.LegacyTable == "ThreatIntelligenceIndicator");
        Assert.NotNull(ti.ProposedQuery);
        Assert.Empty(ti.CompileIssues!); // shim + original body compiles against the new table's schema
        Assert.Contains(f, x => x.LegacyTable == "Okta_Events_CL" && x.Kind == "legacy-ingestion");
        var pb = Assert.Single(await TableMigrationService.ScanPlaybooksAsync(c, ["/subscriptions/sub-test/resourceGroups/rg-pb"]));
        Assert.Equal(["Okta_Events"], pb.LogTypes);
        Assert.Empty(c.WriteCalls);
    }

    // ---------- 6. backtest + enable from solution ----------
    [Fact]
    public async Task Backtest_EstimatesPerDayWithSchedule_AndHoldsNoisyAndNoData()
    {
        var c = new InMemorySentinelClient();
        var noisy = Rule("Noisy", "SigninLogs | where ResultType != 0"); noisy.QueryFrequency = "PT1H"; noisy.QueryPeriod = "PT1H";
        var quiet = Rule("Quiet", "AuditLogs | where OperationName == 'x'"); quiet.QueryFrequency = "P1D"; quiet.QueryPeriod = "P1D";
        var blind = Rule("Blind", "ZPAEvent | take 1");
        c.QueryResponder = q =>
            q.Contains("_DroverTable") ? Table(["_DroverTable"], ["SigninLogs"], ["AuditLogs"]) :
            q.StartsWith("SigninLogs") ? Table(["Count"], ["5"]) :
            q.StartsWith("AuditLogs") ? Table(["Count"], ["0"]) : null;
        var res = (await BacktestService.RunAsync(c, [noisy, quiet, blind], new() { Days = 2, MaxAlertsPerDay = 10 }, DateTimeOffset.Parse("2026-12-04T00:00:00Z"))).ToDictionary(r => r.DisplayName);
        Assert.Equal(BacktestService.VerdictNoisy, res["Noisy"].Verdict);
        Assert.Equal(24, res["Noisy"].AlertsPerDay); // fires every hourly window
        Assert.Equal(BacktestService.VerdictOk, res["Quiet"].Verdict);
        Assert.Equal(0, res["Quiet"].AlertsPerDay);
        Assert.Equal(BacktestService.VerdictNoData, res["Blind"].Verdict);
        Assert.All(c.Queries.Where(q => !q.Contains("_DroverTable")), q => Assert.EndsWith("| count", q));
        Assert.True(BacktestService.Fires(0, "LessThan", 1));
    }

    [Fact]
    public async Task EnableFromSolution_BaselineEnablesCleanHighMedium_HoldsNoisy_ReusesExistingIds()
    {
        var c = new InMemorySentinelClient();
        c.Templates.Add(Tpl("t-ok", "1.0.0", "SigninLogs | where x == 'ok'"));
        c.Templates.Add(Tpl("t-noisy", "1.0.0", "AuditLogs | where x == 'noisy'"));
        var existing = Rule("Already deployed", "SigninLogs | where x == 'ok'", template: "t-ok", enabled: false);
        c.AnalyticRules.Add(existing);
        c.QueryResponder = q => q.Contains("_DroverTable") ? Table(["_DroverTable"], ["SigninLogs"], ["AuditLogs"]) : q.Contains("noisy") ? Table(["Count"], ["3"]) : Table(["Count"], ["0"]);
        Assert.Equal(0, await Drover.Cli.Program.RunEnableFromSolutionAsync(c, "pkg", new() { ["json"] = "true" }, default));
        var enabled = Assert.Single(c.AnalyticRules);
        Assert.Equal(existing.ResolveRuleId(), enabled.ResolveRuleId());
        Assert.True(enabled.Enabled);
        Assert.Equal("Already deployed", enabled.DisplayName);
    }

    // ---------- new log source health ----------
    [Fact]
    public async Task SourceHealth_NewSourceDeepChecks_EmptyColumnsRulesTemplatesAndConnectors()
    {
        var now = DateTimeOffset.Parse("2026-12-04T12:00:00Z");
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "Acme_CL", Plan = "Analytics", Columns = ["TimeGenerated", "RawData", "user_s", "src_ip_s", "action_s"] });
        c.Tables.Add(new() { Name = "SigninLogs", Plan = "Analytics", Columns = ["TimeGenerated", "UserPrincipalName"] });
        c.AnalyticRules.Add(Rule("Acme admin login", "Acme_CL | where action_s == 'login' and user_s endswith 'admin'"));
        c.Templates.Add(Tpl("t-acme", "1.0.0", "Acme_CL | where src_ip_s != ''"));
        var daily = new List<string?[]>();
        for (var d = 20; d >= 1; d--) daily.Add(["SigninLogs", now.UtcDateTime.Date.AddDays(-d).ToString("O"), "100"]);
        daily.Add(["SigninLogs", now.UtcDateTime.Date.ToString("O"), "100"]);
        daily[^2] = ["SigninLogs", now.UtcDateTime.Date.AddDays(-1).ToString("O"), "10"]; // yesterday collapsed
        c.QueryResponder = q =>
            q.Contains("Usage") && q.Contains("FirstSeen") ? Table(["DataType", "FirstSeen", "LastSeen", "Mb", "Hours24"],
                ["Acme_CL", now.AddDays(-2).ToString("O"), now.AddMinutes(-20).ToString("O"), "60", "24"],
                ["SigninLogs", now.AddDays(-29).ToString("O"), now.AddMinutes(-30).ToString("O"), "2000", "24"]) :
            q.Contains("Usage") && q.Contains("Day =") ? Table(["DataType", "Day", "Mb"], [.. daily]) :
            q.Contains("['Acme_CL']") && q.Contains("LagP95") ? Table(["Rows", "LagP50", "LagP95", "FutureRows", "LastRow"], ["1000", "120", "3600", "0", now.AddMinutes(-20).ToString("O")]) :
            q.Contains("['Acme_CL']") && q.Contains("pack_all") ? Table(["_k", "Sampled", "NonEmpty"], ["RawData", "1000", "1000"], ["action_s", "1000", "1000"], ["user_s", "1000", "0"], ["src_ip_s", "1000", "0"]) :
            q.Contains("SentinelHealth") ? Table(["SentinelResourceName", "SentinelResourceKind", "Status", "TimeGenerated", "Failures", "Description", "DestinationTable"], ["Acme connector", "Ccf", "Success", now.AddHours(-1).ToString("O"), "0", "ok", "Acme_CL"], ["Old connector", "AzureFunction", "Success", now.AddHours(-1).ToString("O"), "0", "ok", "OldVendor_CL"]) :
            null;

        var rep = await SourceHealthService.BuildAsync(c, new() { LookbackDays = 30, NewSinceDays = 7 }, now);
        var acme = rep.Sources.Single(s => s.Table == "Acme_CL");
        Assert.True(acme.IsNew && acme.DeepChecked);
        Assert.Equal(60, acme.LagP95Minutes);
        Assert.Contains(SourceHealthService.FlagLatency, acme.Flags);
        Assert.Equal(["src_ip_s", "user_s"], acme.EmptyColumns);
        Assert.Contains(SourceHealthService.FlagRuleReadsEmptyColumn, acme.Flags);
        Assert.Contains("Acme admin login: user_s", acme.RulesReadingEmptyColumns);
        Assert.Contains("t-acme", acme.AvailableTemplates);
        var signin = rep.Sources.Single(s => s.Table == "SigninLogs");
        Assert.False(signin.IsNew);
        Assert.Contains(SourceHealthService.FlagVolumeDrop, signin.Flags);
        Assert.Contains(SourceHealthService.FlagNoDetections, signin.Flags);
        Assert.Contains(rep.Connectors, x => x.Name == "Old connector" && x.Flags.Contains(SourceHealthService.FlagSilentConnector));
        // CLI exit code: silent-connector is in the default fail-on set.
        Assert.Equal(2, Drover.Cli.Program.SourcesHealthOutput(rep, new() { ["json"] = "true" }));
        Assert.Equal(0, Drover.Cli.Program.SourcesHealthOutput(rep, new() { ["json"] = "true", ["fail-on"] = "parse-failure" }));
        Assert.Null(Drover.Cli.Program.UnknownFailOnFlag(new() { ["fail-on"] = "Stale, connector-failing" }));
        Assert.Null(Drover.Cli.Program.UnknownFailOnFlag(new() { ["fail-on"] = "none" }));
        Assert.Contains("stael", Drover.Cli.Program.UnknownFailOnFlag(new() { ["fail-on"] = "stale,stael" }));
    }

    [Fact]
    public async Task SourceHealth_RawOnlyCustomLogIsParseFailure_AndBasicPlanSkipsDeepChecks()
    {
        var now = DateTimeOffset.Parse("2026-12-04T12:00:00Z");
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "Raw_CL", Plan = "Analytics", Columns = ["TimeGenerated", "RawData", "a_s", "b_s"] });
        c.Tables.Add(new() { Name = "Cheap_CL", Plan = "Basic", Columns = ["TimeGenerated", "x_s"] });
        c.QueryResponder = q =>
            q.Contains("FirstSeen") ? Table(["DataType", "FirstSeen", "LastSeen", "Mb", "Hours24"], ["Raw_CL", now.AddDays(-1).ToString("O"), now.ToString("O"), "3", "20"], ["Cheap_CL", now.AddDays(-1).ToString("O"), now.ToString("O"), "3", "20"]) :
            q.Contains("LagP95") ? Table(["Rows", "LagP50", "LagP95", "FutureRows", "LastRow"], ["50", "30", "60", "0", now.ToString("O")]) :
            q.Contains("pack_all") ? Table(["_k", "Sampled", "NonEmpty"], ["RawData", "50", "50"], ["a_s", "50", "0"], ["b_s", "50", "0"]) : null;
        var rep = await SourceHealthService.BuildAsync(c, new(), now);
        Assert.Contains(SourceHealthService.FlagParseFailure, rep.Sources.Single(s => s.Table == "Raw_CL").Flags);
        Assert.False(rep.Sources.Single(s => s.Table == "Cheap_CL").DeepChecked);
        Assert.Contains(rep.Warnings, w => w.StartsWith("Cheap_CL: Basic plan"));
        Assert.Empty(rep.Connectors); // no connector health rows => nothing reported, nothing thrown
    }

    [Fact]
    public void GeneratedKql_AllParses()
    {
        var queries = new List<string>
        {
            SourceHealthService.UsageSummaryQuery(30), SourceHealthService.UsageDailyQuery(30), SourceHealthService.DeepStatsQuery("Foo_CL"),
            SourceHealthService.ColumnFillQuery("Foo_CL", 1000), SourceHealthService.ConnectorHealthQuery(14),
            RuleHealthService.HealthQuery(30), RuleHealthService.AlertQuery(30), RuleHealthService.IncidentQuery(30)
        };
        foreach (var e in FpCatalogService.Load().Entries)
        {
            if (e.Overlay.QueryAppend is { } a) queries.Add("T\n" + a);
            if (e.Overlay.ReplaceQuery is { } r) queries.Add(r);
        }
        foreach (var m in TableMigrationService.LoadBuiltInCatalog().Migrations.Where(m => m.Prelude is not null)) queries.Add(TableMigrationService.ProposeRewrite("ThreatIntelligenceIndicator | take 1", m)!);
        Assert.All(queries, q => Assert.Empty(KustoCode.Parse(q).GetSyntaxDiagnostics()));
    }

    // ---------- 10. ASIM ----------
    [Fact]
    public void Asim_LineToAddFromStubSignature_AndStubForwardingLint_AndTimeRangeLint()
    {
        // Real Im_DhcpEventCustom signature (Azure-Sentinel @ de3be61, ASIM/deploy/EmptyCustomUnifyingParsers).
        const string dhcp = "starttime:datetime=datetime(null),endtime:datetime=datetime(null),srcipaddr_has_any_prefix:dynamic=dynamic([]),srchostname_has_any:dynamic=dynamic([]),srcusername_has_any:dynamic=dynamic([]),eventresult:string='*',disabled:bool=false,pack:bool=false";
        Assert.Equal("MyDhcp(starttime=starttime, endtime=endtime, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, srchostname_has_any=srchostname_has_any, srcusername_has_any=srcusername_has_any, eventresult=eventresult, disabled=disabled, pack=pack)", AsimLinter.LineToAdd("MyDhcp", dhcp));
        var stub = new KqlParserDefinition { FunctionAlias = "Im_DhcpEventCustom", FunctionParameters = dhcp, Query = "union isfuzzy=true ASimEmptyView, MyDhcp(starttime=starttime, endtime=endtime, srcipaddr_has_any_prefix=srcipaddr_has_any_prefix, srchostname_has_any=srchostname_has_any, srcusername_has_any=srcusername_has_any, eventresult=eventresult, pack=pack)" };
        var issue = Assert.Single(AsimLinter.LintCustomStub(stub));
        Assert.Equal(ValidationSeverity.Error, issue.Severity);
        Assert.Contains("disabled", issue.Message);
        Assert.Single(AsimLinter.LintAsimCalls("AnalyticRule", "r", "_Im_Dns(responsecodename='NXDOMAIN') | take 1", null));
        Assert.Empty(AsimLinter.LintAsimCalls("AnalyticRule", "r", "_Im_Dns(starttime=ago(1h), endtime=now()) | take 1", null));
        Assert.Equal(3, AsimLinter.ParseFunctionParameters("a:string='x,y', b:dynamic=dynamic(['p','q']), c:int=int(null)").Count);
    }

    // ---------- 11. FP catalogue ----------
    [Fact]
    public void FpCatalogue_EntriesAreCitedAndExportAsLoadableOverlays()
    {
        var cat = FpCatalogService.Load();
        Assert.True(cat.Entries.Count >= 3);
        Assert.All(cat.Entries, e =>
        {
            Assert.StartsWith("https://github.com/Azure/Azure-Sentinel/issues/", e.Source);
            Assert.True(Guid.TryParse(e.TemplateId, out _));
            Assert.True(e.Overlay.ChangesQuery);
        });
        var dir = Directory.CreateTempSubdirectory("drover-fp").FullName;
        try
        {
            var path = Path.Combine(dir, "community.yaml");
            File.WriteAllText(path, FpCatalogService.Export(cat.Entries));
            var loaded = OverlayService.LoadFiles([path]);
            Assert.Equal(cat.Entries.Count, loaded.Rules.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void FpCatalogue_EntraFilter_DropsOnlyAllBenignRows_ZpaReplacementGuardedByRealFingerprint()
    {
        var entra = FpCatalogService.Load().Entries.Single(e => e.Id == "entra-bypass-ca-benign-codes");
        Assert.Contains("set_difference", entra.Overlay.QueryAppend);
        var zpa = FpCatalogService.Load().Entries.Single(e => e.Id == "zpa-new-country-close-events");
        // Vendor query at Azure-Sentinel ZscalerZPAConnectionsFromNewCountry.yaml v1.0.3; the overlay only applies while it is unchanged.
        const string vendor = "let listCountries =\nZPAEvent \n| where TimeGenerated > ago(14d)\n| where DvcAction == 'open'\n| summarize ListofCountries = make_set(SrcGeoCountry) by DstUserName\n| project ListofCountries;\nZPAEvent\n| where isnotempty(SrcGeoCountry)\n| where SrcGeoCountry !in (listCountries)\n| summarize EventCount = count() by DstUserName, SrcGeoCountry\n| project-away EventCount\n| extend AccountCustomEntity = DstUserName\n";
        var (q, problem) = OverlayService.MergeQuery(vendor, zpa.Overlay);
        Assert.Null(problem);
        Assert.Equal(2, System.Text.RegularExpressions.Regex.Matches(q, "DvcAction == 'open'").Count);
        Assert.NotNull(OverlayService.MergeQuery(vendor + "| take 1", zpa.Overlay).Problem);
    }

    // ---------- 9. adopt / promote ----------
    [Fact]
    public void Promote_SaysWhatItReplacesOrDuplicatesInTheTarget()
    {
        const string id = "00000001-0000-4000-8000-000000000000";
        AnalyticRuleDefinition Source() => Rule("Portal rule", "T | take 1", id, "tpl-1");
        var target = new InMemorySentinelClient(workspaceName: "ws-prod").Target;
        (PlanOperation Operation, string Changes, string? Twin) With(params AnalyticRuleDefinition[] live) { var c = Assert.Single(BundleOrchestrator.CompareWithLive([Source()], [.. live], target)); return (c.Operation, c.Changes, c.Twin?.DisplayName); }

        Assert.Equal((PlanOperation.Create, "", null), With());
        Assert.Equal((PlanOperation.Unchanged, "", null), With(Source()));
        var off = Source(); off.Enabled = false; off.Query = "T | take 2";
        var changed = With(off);
        Assert.Equal(PlanOperation.Update, changed.Operation);
        Assert.Equal(["enabled", "query"], changed.Changes.Split(", ").Order(StringComparer.Ordinal));
        Assert.Equal((PlanOperation.Create, "", "Vendor name"), With(Rule("Vendor name", "T", "00000002-0000-4000-8000-000000000000", "tpl-1")));
        Assert.Equal((PlanOperation.Create, "", "portal RULE"), With(Rule("portal RULE", "T", "00000003-0000-4000-8000-000000000000")));
    }

    [Fact]
    public async Task Promote_HoldsRulesItCannotCheckAndWritesNothingThatIsThereAlready()
    {
        var source = new InMemorySentinelClient();
        source.AnalyticRules.Add(Rule("Portal rule", "T | take 1", "00000001-0000-4000-8000-000000000000"));
        InMemorySentinelClient? inner = null;
        var target = WorkspaceHealthTests.Unreadable(["tables"], c => inner = c, "ws-prod");
        Dictionary<string, string> opts = new() { ["json"] = "true" };
        Assert.Equal(1, await Drover.Cli.Program.PromoteCoreAsync(source, target, ["Portal rule"], opts, default));
        Assert.Empty(inner!.WriteCalls);
        opts["no-gate"] = "true";
        Assert.Equal(0, await Drover.Cli.Program.PromoteCoreAsync(source, target, ["Portal rule"], opts, default));
        Assert.Single(inner.WriteCalls);
        Assert.Equal(0, await Drover.Cli.Program.PromoteCoreAsync(source, target, ["Portal rule"], opts, default));
        Assert.Single(inner.WriteCalls); // it is there already
    }

    [Fact]
    public async Task Adopt_LeavesAloneWhatTheRepoAlreadyHolds_AndKeepsRulesThatShareATitle()
    {
        var dir = Directory.CreateTempSubdirectory("drover-adopt").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            string File_(string n) => Path.Combine(dir, n);
            string Yaml(string id, string name) => $"{(id == "" ? "" : $"id: {id}\n")}name: {name}\nkind: Scheduled\nseverity: Low\nquery: T | take 1\nqueryFrequency: 1h\nqueryPeriod: 1h\ntriggerOperator: gt\ntriggerThreshold: 0\n";
            File.WriteAllText(File_("rules/excluded.yaml"), Yaml("00000001-0000-4000-8000-000000000000", "Left out here"));
            File.WriteAllText(File_("rules/skipped.yaml"), Yaml("00000002-0000-4000-8000-000000000000", "On the skip list"));
            File.WriteAllText(File_("rules/named.yaml"), Yaml("", "Deployed long ago"));
            File.WriteAllText(File_("skip.txt"), "00000002-0000-4000-8000-000000000000\n");
            File.WriteAllText(File_("drover.yaml"), "name: t\nanalyticRules: ['./rules/*.yaml', ./rules/named.yaml]\nskipLists: [skip.txt]\ntargets:\n  - {name: here, subscriptionId: sub-test, resourceGroupName: rg-test, workspaceName: ws-test, overlays: {excludeRules: [Left out]}}\n");
            var orch = new BundleOrchestrator(); var mp = File_("drover.yaml"); var manifest = orch.LoadManifest(mp);
            var c = new InMemorySentinelClient();
            c.AnalyticRules.Add(Rule("Left out here", "T | take 1", "00000001-0000-4000-8000-000000000000"));
            c.AnalyticRules.Add(Rule("On the skip list", "T | take 1", "00000002-0000-4000-8000-000000000000"));
            c.AnalyticRules.Add(Rule("Deployed long ago", "T | take 1", new AnalyticRuleDefinition { DisplayName = "Deployed long ago" }.KnownIds().Last()));
            foreach (var id in new[] { "contoso-rule-1", "contoso-rule-2" }) c.AnalyticRules.Add(Rule("Portal", $"T | where Id == '{id}'", id));

            Task<int> Adopt() => Drover.Cli.Program.AdoptCoreAsync(c, orch.LoadBundleFor(manifest, dir, c.Target, out _), manifest, mp, new() { ["json"] = "true", ["into"] = "rules" }, default);
            await Adopt();
            Assert.Equal(5, Directory.GetFiles(File_("rules")).Length); // the two portal rules, and nothing the repo had
            var bundle = orch.LoadBundleFromManifest(mp);
            Assert.Equal(["contoso-rule-1", "contoso-rule-2"], bundle.AnalyticRules.Where(r => r.DisplayName == "Portal").Select(r => r.Id).Order(StringComparer.Ordinal));
            await Adopt();
            Assert.Equal(5, Directory.GetFiles(File_("rules")).Length);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Adopt_WritesUnmanagedRulesOnce_Promote_BlocksRulesThatDoNotCompileInTarget()
    {
        var dir = Directory.CreateTempSubdirectory("drover-adopt").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), "name: t\nanalyticRules: [./analytic-rules]\n");
            var c = new InMemorySentinelClient();
            c.AnalyticRules.Add(Rule("Portal rule", "SigninLogs | take 1"));
            var orch = new BundleOrchestrator(); var mp = Path.Combine(dir, "drover.yaml"); var manifest = orch.LoadManifest(mp);
            Assert.Equal(0, await Drover.Cli.Program.AdoptCoreAsync(c, orch.LoadBundle(manifest, dir), manifest, mp, new() { ["json"] = "true" }, default));
            var bundle = orch.LoadBundleFromManifest(mp);
            Assert.Equal("Portal rule", Assert.Single(bundle.AnalyticRules).DisplayName);
            Assert.Equal(0, (await DriftService.DetectAsync(bundle, c, new() { IncludeUnmanaged = true })).Items.Count(i => i.ResourceType == "AnalyticRule"));

            var dst = new InMemorySentinelClient(workspaceName: "ws-prod");
            dst.Tables.Add(new() { Name = "SigninLogs", Columns = ["TimeGenerated", "UserPrincipalName"] });
            c.AnalyticRules.Add(Rule("Needs missing column", "SigninLogs | where Foo == 1"));
            File.WriteAllText(Path.Combine(dir, "prod.yaml"), "rules:\n  Portal rule:\n    severity: Low\n");
            Assert.Equal(1, await Drover.Cli.Program.PromoteCoreAsync(c, dst, ["*"], new() { ["all-matches"] = "true", ["overlays"] = Path.Combine(dir, "prod.yaml"), ["json"] = "true" }, default));
            var promoted = Assert.Single(dst.AnalyticRules);
            Assert.Equal("Low", promoted.Severity);
            Assert.Equal(c.AnalyticRules[0].ResolveRuleId(), promoted.ResolveRuleId());
            Assert.Equal("High", c.AnalyticRules[0].Severity); // source untouched

            // A rule file that cannot be backtested is reported, not dropped
            File.WriteAllText(Path.Combine(dir, "retired.yaml"), "id: 04384937-e927-4595-8f3c-89ff58ed231f\nname: Retired\ndescription: This analytic rule is retired.\nversion: 3.0.0\n");
            var skipped = new List<string>();
            Assert.Empty(await Drover.Cli.Program.LoadRulesForBacktestAsync(c, Path.Combine(dir, "retired.yaml"), default, skipped.Add));
            Assert.Contains("retired.yaml", Assert.Single(skipped));
        }
        finally { Directory.Delete(dir, true); }
    }
}
