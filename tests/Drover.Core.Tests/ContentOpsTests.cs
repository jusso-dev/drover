using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ContentOpsTests
{
    private static AnalyticRuleDefinition Rule(string id, string name, string query = "SigninLogs | where ResultType != 0", bool enabled = true, string severity = "Medium") =>
        new() { Id = id, DisplayName = name, Enabled = enabled, Query = query, Severity = severity, Tactics = ["CredentialAccess"], Techniques = ["T1110"] };

    private static InMemorySentinelClient Seeded(string ws = "ws-src")
    {
        var c = new InMemorySentinelClient(workspaceName: ws);
        c.AnalyticRules.Add(Rule("11111111-1111-1111-1111-111111111111", "Brute force"));
        c.AnalyticRules.Add(Rule("22222222-2222-2222-2222-222222222222", "DNS tunnel", "DnsEvents | where Name has 'x'", enabled: false));
        c.AutomationRules.Add(new() { Id = "33333333-3333-3333-3333-333333333333", DisplayName = "Tag high", Conditions = [new() { PropertyName = "IncidentSeverity", Operator = "Equals", PropertyValues = ["High"] }], Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/pb-isolate" }] });
        c.Watchlists.Add(new() { Alias = "vip", DisplayName = "VIP", ItemsSearchKey = "Upn", ProvisioningState = "Succeeded" });
        c.WatchlistItems["vip"] = [new(StringComparer.OrdinalIgnoreCase) { ["Upn"] = "ceo@contoso.com" }, new(StringComparer.OrdinalIgnoreCase) { ["Upn"] = "cfo@contoso.com" }];
        c.HuntingQueries.Add(new() { Id = "hunt-1", DisplayName = "Rare process", Query = "DeviceProcessEvents | take 10" });
        return c;
    }

    // ---------- KQL dependency extraction ----------
    [Fact]
    public void KqlDependencies_FindTablesFunctionsAndWatchlists_IgnoringLetsAndBuiltins()
    {
        var d = KqlDependencyExtractor.Extract("""
            let threshold = 5;
            let vips = _GetWatchlist('vip') | project SearchKey;
            let f = (t:string) { AuditLogs | where OperationName == t };
            SigninLogs
            | where TimeGenerated > ago(1d) and UserPrincipalName in (vips)
            | join kind=inner (AADNonInteractiveUserSignInLogs | summarize count() by UserPrincipalName) on UserPrincipalName
            | union (OfficeActivity | take 1)
            | extend dns = _Im_Dns(), n = imAuthentication()
            | lookup (ASimDnsActivityLogs) on SrcIpAddr
            | summarize c = dcount(IPAddress) by bin(TimeGenerated, 1h)
            | where c > threshold
            """);
        Assert.Equal(["AADNonInteractiveUserSignInLogs", "ASimDnsActivityLogs", "AuditLogs", "OfficeActivity", "SigninLogs"], d.Tables);
        Assert.Equal(["imAuthentication", "_Im_Dns"], d.Functions);
        Assert.Equal(["vip"], d.Watchlists);
    }

    [Fact]
    public void KqlDependencies_UnionListAndBadQueryAreSafe()
    {
        Assert.Equal(["Bar", "Foo"], KqlDependencyExtractor.Extract("union isfuzzy=true Foo, Bar | count").Tables);
        Assert.Empty(KqlDependencyExtractor.Extract("").Tables);
        Assert.NotNull(KqlDependencyExtractor.Extract("|||| not kql ("));
    }

    [Fact]
    public async Task RuleHealth_DoesNotCallAnotherWorkspacesParserMissing()
    {
        var client = new InMemorySentinelClient("sub", "rg", "ws");
        client.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Cross-workspace", Kind = "Scheduled", Enabled = true, Severity = "High",
            Query = "workspace('soc').SocParser() | join (LocalGone()) on Account"
        });
        var rule = Assert.Single((await RuleHealthService.BuildAsync(client, new())).Rules);
        Assert.Equal(["LocalGone"], rule.MissingFunctions);
    }

    /// <summary>The same cases run against the PowerShell module (Drover.Tests.ps1), so the two tools cannot drift apart.</summary>
    [Fact]
    public void KqlDependencies_MatchTheCasesSharedWithPowerShell()
    {
        var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "kql-dependencies.json"));
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
        static string List(System.Text.Json.JsonElement c, string key) =>
            c.TryGetProperty(key, out var v) ? string.Join(",", v.EnumerateArray().Select(x => x.GetString()).Order(StringComparer.OrdinalIgnoreCase)) : "";
        static string Join(IEnumerable<string> names) => string.Join(",", names.Order(StringComparer.OrdinalIgnoreCase));

        var wrong = new List<string>();
        foreach (var c in doc.RootElement.EnumerateArray())
        {
            var d = KqlDependencyExtractor.Extract(c.GetProperty("query").GetString());
            var expected = $"{List(c, "tables")} | {List(c, "remoteOnly")} | {List(c, "watchlists")} | {List(c, "functions")} | {List(c, "remoteOnlyFunctions")}";
            var actual = $"{Join(d.Tables)} | {Join(d.RemoteOnlyTables)} | {Join(d.Watchlists)} | {Join(d.Functions)} | {Join(d.RemoteOnlyFunctions)}";
            if (expected != actual) wrong.Add($"{c.GetProperty("name").GetString()}: expected {expected}, got {actual}");
        }
        Assert.True(doc.RootElement.GetArrayLength() > 100);
        Assert.Empty(wrong);
    }

    // ---------- backup / restore / migrate ----------
    [Fact]
    public async Task Backup_IsVerifiableAndDeterministicForSameContent()
    {
        var c = Seeded();
        var (zip1, m) = await BackupService.CreateAsync(c, "test");
        Assert.Equal(2, m.Counts[RawResourceKinds.AlertRules]);
        Assert.Equal(2, m.Counts["watchlistItems"]);
        var (opened, files) = BackupService.Open(zip1);
        Assert.Equal("ws-src", opened.WorkspaceName);
        Assert.Contains(files.Keys, k => k.StartsWith("raw/watchlistItems/vip", StringComparison.Ordinal));
        var (zip2, _) = await BackupService.CreateAsync(c, "test");
        // Manifest carries CreatedAt, so archives differ only there: every content file hash must be identical.
        Assert.Equal(m.Files, BackupService.Open(zip2).Manifest.Files);
    }

    [Fact]
    public async Task Backup_TamperedArchiveIsRejected()
    {
        var (zip, _) = await BackupService.CreateAsync(Seeded(), "test");
        using var ms = new MemoryStream(); ms.Write(zip);
        using (var a = new ZipArchive(ms, ZipArchiveMode.Update, leaveOpen: true))
        {
            var e = a.Entries.First(x => x.FullName.StartsWith("raw/alertRules/", StringComparison.Ordinal));
            var name = e.FullName; e.Delete();
            await using var s = a.CreateEntry(name).Open(); await s.WriteAsync(Encoding.UTF8.GetBytes("""{"name":"evil","properties":{"query":"x"}}"""));
        }
        var ex = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
        Assert.Contains("SHA-256", ex.Message);
    }

    [Fact]
    public async Task Backup_UnreadableCollectionIsWarningNotFailure()
    {
        var c = new ThrowingRawClient();
        var (_, m) = await BackupService.CreateAsync(c, "test");
        Assert.Contains(m.Warnings, w => w.StartsWith("dataConnectors:", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Restore_IntoEmptyWorkspace_CreatesEverything_ThenIsIdempotent()
    {
        var (zip, _) = await BackupService.CreateAsync(Seeded(), "test");
        var target = new InMemorySentinelClient(workspaceName: "ws-src");
        var dry = await BackupService.RestoreAsync(zip, target, new() { DryRun = true });
        Assert.Empty(target.WriteCalls);
        Assert.Contains(dry, r => r.Action == "WouldCreate" && r.ResourceType == RawResourceKinds.AlertRules);

        var res = await BackupService.RestoreAsync(zip, target, new());
        Assert.All(res, r => Assert.True(r.Succeeded, r.Message));
        Assert.Equal(2, target.AnalyticRules.Count);
        Assert.False(target.AnalyticRules.Single(r => r.DisplayName == "DNS tunnel").Enabled);
        Assert.Single(target.Watchlists);
        Assert.Single(target.RawResources[RawResourceKinds.AutomationRules]);

        target.WriteCalls.Clear();
        var again = await BackupService.RestoreAsync(zip, target, new());
        Assert.All(again.Where(r => r.ResourceType != "Playbook"), r => Assert.Equal("Skipped", r.Action));
        Assert.Empty(target.WriteCalls);
    }

    [Fact]
    public async Task Migrate_RewritesWorkspaceIds_DisablesRules_AndFlagsMissingPlaybooks()
    {
        var src = Seeded();
        src.Workbooks.Add(new() { Id = "44444444-4444-4444-4444-444444444444", DisplayName = "SOC", SerializedData = "{}" });
        var (zip, _) = await BackupService.CreateAsync(src, "test");
        var dst = new InMemorySentinelClient(workspaceName: "ws-dst");
        var res = await BackupService.RestoreAsync(zip, dst, new() { DisableRules = true });
        Assert.All(dst.AnalyticRules, r => Assert.False(r.Enabled));
        var wb = Assert.Single(dst.RawResources[RawResourceKinds.Workbooks]);
        Assert.NotEqual("44444444-4444-4444-4444-444444444444", wb.Key); // new id: workbook names are unique per resource group
        Assert.Contains("/workspaces/ws-dst", wb.Value["properties"]!["sourceId"]!.GetValue<string>());
        Assert.Contains(res, r => r.ResourceType == "Playbook" && r.Action == "Warning");
    }

    [Fact]
    public async Task Restore_OverwriteReplacesExisting_AndRewriteAppliesToStrings()
    {
        var (zip, _) = await BackupService.CreateAsync(Seeded(), "test");
        var target = Seeded("ws-dst");
        target.AnalyticRules[0].Severity = "Low";
        var res = await BackupService.RestoreAsync(zip, target, new() { Overwrite = true, Kinds = [RawResourceKinds.AlertRules, RawResourceKinds.AutomationRules], Rewrites = [new("pb-isolate", "pb-isolate-dst")] });
        Assert.Contains(res, r => r.Action == "Overwritten");
        Assert.Equal("Medium", target.AnalyticRules.Single(r => r.DisplayName == "Brute force").Severity);
        Assert.Contains("pb-isolate-dst", target.RawResources[RawResourceKinds.AutomationRules].Values.Single().ToJsonString());
    }

    [Fact]
    public void CleanForPut_StripsServerOwnedFields()
    {
        var o = JsonNode.Parse("""{"id":"/x","name":"n","etag":"e","type":"t","systemData":{},"kind":"Scheduled","properties":{"lastModifiedUtc":"z","query":"q","createdBy":{}}}""")!.AsObject();
        var c = BackupService.CleanForPut(o);
        Assert.Equal("""{"kind":"Scheduled","properties":{"query":"q"}}""", c.ToJsonString());
    }

    [Fact]
    public async Task BackupPrune_KeepsNewestN()
    {
        var dir = Directory.CreateTempSubdirectory("drover-blob").FullName;
        try
        {
            var store = new LocalDirectoryBlobStore(dir);
            foreach (var n in new[] { "p/a/20260101T000000Z.zip", "p/a/20260301T000000Z.zip", "p/a/20260201T000000Z.zip", "p/a/notes.txt", "p/a/manual.zip", "p/a/old/20250101T000000Z.zip" }) await store.UploadAsync(n, [1], "application/zip");
            var gone = await BackupService.PruneAsync(store, "p/a/", 2, dryRun: false);
            Assert.Equal(["p/a/20260101T000000Z.zip"], gone);
            Assert.Equal(5, (await store.ListAsync("p/")).Count); // other zips are neither deleted nor counted
            Assert.Throws<ArgumentException>(() => store.Describe("../../etc/passwd"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task AzureBlobStore_UsesBearerAuthAndRejectsSas()
    {
        Assert.Throws<ArgumentException>(() => AzureBlobStore.ParseBlobUrl("https://acct.blob.core.windows.net/c/b.zip?sv=2020&sig=abc"));
        Assert.Equal("https://acct.blob.core.usgovcloudapi.net/backups", AzureBlobStore.BuildContainerUri("acct", "backups", "https://management.usgovcloudapi.net").ToString());
        Assert.Throws<ArgumentException>(() => AzureBlobStore.BuildContainerUri("BadName!", "backups"));

        var seen = new List<HttpRequestMessage>();
        using var http = new HttpClient(new Stub(req =>
        {
            seen.Add(req);
            if (req.Method == HttpMethod.Get && req.RequestUri!.Query.Contains("comp=list"))
                return new(HttpStatusCode.OK) { Content = new StringContent("<EnumerationResults><Blobs><Blob><Name>x/1.zip</Name><Properties><Content-Length>3</Content-Length></Properties></Blob></Blobs><NextMarker/></EnumerationResults>") };
            if (req.Method == HttpMethod.Put) return new(HttpStatusCode.Created);
            return new(HttpStatusCode.Forbidden) { Content = new StringContent("<Error><Code>AuthorizationPermissionMismatch</Code></Error>") };
        }));
        using var store = new AzureBlobStore(new Uri("https://acct.blob.core.windows.net/backups"), new StaticAccessTokenProvider("tok"), http);
        await store.UploadAsync("x/1.zip", [1, 2, 3], "application/zip");
        Assert.Equal("Bearer", seen[0].Headers.Authorization!.Scheme);
        Assert.Equal("BlockBlob", seen[0].Headers.GetValues("x-ms-blob-type").Single());
        Assert.Single(await store.ListAsync("x/"));
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => store.DownloadAsync("x/1.zip"));
        Assert.Contains("Storage Blob Data", ex.Message);
        Assert.DoesNotContain("tok", ex.Message);
    }

    // ---------- drift ----------
    [Fact]
    public async Task Drift_DetectsModifiedMissingUnmanaged_AndCliExitsFive()
    {
        var c = Seeded();
        var bundle = new DroverBundle { Name = "b" };
        var managed = Rule("11111111-1111-1111-1111-111111111111", "Brute force"); managed.Severity = "High"; // live is Medium -> portal edit
        bundle.AnalyticRules.Add(managed);
        bundle.AnalyticRules.Add(Rule("55555555-5555-5555-5555-555555555555", "Deleted in portal"));
        var r = await DriftService.DetectAsync(bundle, c, new() { IncludeUnmanaged = true });
        Assert.Contains(r.Items, i => i.Kind == DriftKind.Modified && i.DisplayName == "Brute force" && i.Detail.Contains("severity"));
        Assert.Contains(r.Items, i => i.Kind == DriftKind.Missing && i.DisplayName == "Deleted in portal");
        Assert.Contains(r.Items, i => i.Kind == DriftKind.Unmanaged && i.DisplayName == "DNS tunnel");
        Assert.Equal(2, r.DriftCount);
        Assert.Contains("<failure", DriftService.BuildJUnitXml(r));
        Assert.Equal(Drover.Cli.Program.ExitDrift, await Drover.Cli.Program.DriftCoreAsync(c, bundle, new() { ["json"] = "true" }, default));
        Assert.Empty(c.WriteCalls); // drift is read-only
    }

    [Fact]
    public async Task Drift_InSyncExitsZero_AndWatchlistItemsAreCompared()
    {
        var c = Seeded();
        var bundle = new DroverBundle { Name = "b", AnalyticRules = [Rule("11111111-1111-1111-1111-111111111111", "Brute force")] };
        bundle.Watchlists.Add(new() { Alias = "vip", DisplayName = "VIP", ItemsSearchKey = "Upn", Items = [new() { ["Upn"] = "ceo@contoso.com" }, new() { ["Upn"] = "cfo@contoso.com" }] });
        Assert.Equal(0, await Drover.Cli.Program.DriftCoreAsync(c, bundle, new() { ["json"] = "true" }, default));
        bundle.Watchlists[0].Items.RemoveAt(1);
        var r = await DriftService.DetectAsync(bundle, c, new());
        Assert.Contains(r.Items, i => i.ResourceType == "Watchlist" && i.Detail.Contains("1 live row(s) not in the repo"));
    }

    [Fact]
    public async Task Drift_AbsorbRewritesSingleRuleYamlOnly()
    {
        var dir = Directory.CreateTempSubdirectory("drover-absorb").FullName;
        try
        {
            var path = Path.Combine(dir, "brute.yaml");
            var desired = Rule("11111111-1111-1111-1111-111111111111", "Brute force"); desired.Severity = "Low";
            File.WriteAllText(path, Drover.Core.Services.DriftService.SerializeRuleForRepo(desired));
            var bundle = new DroverBundle { AnalyticRules = [.. Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(path)] };
            var c = Seeded();
            var r = await DriftService.DetectAsync(bundle, c, new() { Absorb = true });
            Assert.Equal(path, Assert.Single(r.Items).AbsorbedTo);
            var reloaded = Assert.Single(Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(path));
            Assert.Equal("Medium", reloaded.Severity);
            reloaded.SourcePath = null;
            Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAnalyticRule(c.AnalyticRules[0], reloaded).Operation);
        }
        finally { Directory.Delete(dir, true); }
    }

    private const string VendorRule = """
        # Owner: SOC team
        id: 11111111-1111-4111-8111-111111111111
        name: Vendor rule
        version: 1.2.3
        kind: Scheduled
        severity: High   # agreed with the vendor
        status: Available
        requiredDataConnectors:
        - connectorId: AzureAD
          dataTypes: [SigninLogs]
        queryFrequency: 1h
        queryPeriod: 1h
        triggerOperator: gt
        triggerThreshold: 0
        tactics:
        - InitialAccess
        relevantTechniques: [T1078.004]
        tags: [Solorigate]

        # The query is reviewed every quarter
        query: |
          SigninLogs
          # not a comment, part of the query
          | take 1
        metadata:
          author: { name: Contoso }
        """;

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public async Task Drift_AbsorbChangesOnlyWhatWasEditedInThePortal(string newline)
    {
        var dir = Directory.CreateTempSubdirectory("drover-absorb").FullName;
        try
        {
            string path = Path.Combine(dir, "r.yaml"), manifest = Path.Combine(dir, "drover.yaml");
            var original = VendorRule.Replace("\r\n", "\n").Replace("\n", newline) + newline;
            File.WriteAllText(path, original);
            File.WriteAllText(Path.Combine(dir, "tuning.yaml"), "rules:\n  11111111-1111-4111-8111-111111111111:\n    severity: Low\n    triggerThreshold: 5\n    queryAppend: '| where A == 1'\n");
            File.WriteAllText(manifest, "name: t\nanalyticRules: [./r.yaml]\noverlays: [./tuning.yaml]\n");
            var orch = new BundleOrchestrator(); var c = new InMemorySentinelClient();
            await orch.DeployBundleAsync(orch.LoadBundleFromManifest(manifest), c, new DeployOptions());

            var live = c.AnalyticRules[0];
            live.DisplayName = "Vendor rule (tuned)"; live.QueryFrequency = "PT30M"; live.Tactics = ["Persistence", "InitialAccess"]; live.CustomDetails = new() { ["User"] = "UserPrincipalName" };
            var report = await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), c, new() { Absorb = true });
            Assert.Equal(path, Assert.Single(report.Items).AbsorbedTo);
            var expected = original.Replace("name: Vendor rule", "name: Vendor rule (tuned)").Replace("queryFrequency: 1h", "queryFrequency: PT30M")
                .Replace($"tactics:{newline}- InitialAccess", $"tactics:{newline}- Persistence{newline}- InitialAccess") + $"customDetails:{newline}  User: UserPrincipalName{newline}";
            Assert.Equal(expected, File.ReadAllText(path));
            Assert.Empty((await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), c, new())).Items);

            // The overlay sets the severity, so a portal change to it is reported and the file is left alone
            live.Severity = "Informational";
            var item = Assert.Single((await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), c, new() { Absorb = true })).Items);
            Assert.Null(item.AbsorbedTo);
            Assert.Contains("not absorbed: severity, because an overlay sets it", item.Detail);
            Assert.Equal(expected, File.ReadAllText(path));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Drift_AbsorbRewritesAFileItCannotEditInPlaceAndSaysSo()
    {
        var dir = Directory.CreateTempSubdirectory("drover-absorb").FullName;
        try
        {
            var path = Path.Combine(dir, "r.yaml");
            File.WriteAllText(path, "{ id: 11111111-1111-4111-8111-111111111111, name: Flow, severity: High, query: SigninLogs, tags: [x] }");
            var c = new InMemorySentinelClient();
            c.AnalyticRules.Add(new() { Id = "11111111-1111-4111-8111-111111111111", DisplayName = "Flow", Severity = "Low", Query = "SigninLogs" });
            var report = await DriftService.DetectAsync(new() { AnalyticRules = Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(path) }, c, new() { Absorb = true });
            Assert.Contains("without its comments and extra keys", Assert.Single(report.Items).Detail);
            Assert.Equal("Low", Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(path)[0].Severity);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("rules:\n  R:\n    serverity: Low\n", "unknown setting 'serverity' for 'R' was ignored")]
    [InlineData("rule:\n  R:\n    severity: Low\n", "unknown setting 'rule' was ignored")]
    [InlineData("rules:\n  R:\n    severity: Lowish\n", "!severity' has invalid value 'Lowish'")]
    [InlineData("rules:\n  R:\n    enabled: nope\n", "!invalid boolean value 'nope'")]
    [InlineData("rules:\n  R:\n    triggerThreshold: many\n", "!invalid integer value 'many'")]
    [InlineData("rules:\n  R:\n    triggerOperator: above\n", "!triggerOperator' has invalid value 'above'")]
    [InlineData("rules:\n  R: Low\n", "!overlay 'R' must be a set of")]
    public void OverlayFiles_ReportSettingsThatWouldDoNothing(string yaml, string expected)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, yaml);
            if (expected[0] == '!') Assert.Contains(expected[1..], Assert.Throws<InvalidOperationException>(() => OverlayService.LoadFiles([path])).Message);
            else Assert.Contains(expected, Assert.Single(OverlayService.LoadFiles([path]).Warnings));

            File.WriteAllText(path, "apiVersion: x\nrules:\n  R:\n    Enabled: off\n    severity: info\n    triggerOperator: lt\n    triggerThreshold: 3\n    reason: t\n");
            var file = OverlayService.LoadFiles([path]);
            Assert.Empty(file.Warnings);
            var rule = Rule("11111111-1111-1111-1111-111111111111", "R");
            OverlayService.Apply([rule], file);
            Assert.Equal((false, "Informational", "LessThan", 3), (rule.Enabled, rule.Severity, rule.TriggerOperator, rule.TriggerThreshold));
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData("")]
    [InlineData("tags: [x]\n")] // skips the fast path
    public void Rules_NeverReplaceAValueTheyCannotRead(string extra)
    {
        static string Yaml(string line) => $"id: a\nname: R\nkind: Scheduled\nquery: T\nqueryFrequency: 1h\nqueryPeriod: 1h\n{line}\n";
        var rule = Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml("severity: Lowish") + extra);
        Assert.Contains(new Drover.Core.Validation.ContentValidator().ValidateBundle(new() { AnalyticRules = [rule] }).Issues, i => i.Code == "DR-AR-003" && i.Message.Contains("Lowish"));
        Assert.Contains("'many'", Assert.Throws<InvalidDataException>(() => Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml("triggerThreshold: many") + extra)).Message);
        Assert.Equal(7, Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml("triggerThreshold: 7") + extra).TriggerThreshold);
        Assert.Throws<InvalidDataException>(() => Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml("entityMappings: Account") + extra));
    }

    [Fact]
    public void YamlFieldEditor_RefusesEditsThatWouldChangeAnythingElse()
    {
        Assert.Null(YamlFieldEditor.Apply("a: &x 1\nb: *x\n", [new(["a"], null)]));
        Assert.Null(YamlFieldEditor.Apply("a: 1\n...\n", [new(["b"], "2")]));
        Assert.Equal("techniques:\n- T3\nz: 1\n", YamlFieldEditor.Apply("techniques: [T1]\nrelevantTechniques: [T2]\nz: 1\n", [new(["techniques", "relevantTechniques"], new List<string> { "T3" })]));
    }

    [Fact]
    public async Task Drift_AbsorbKeepsTheRestOfAHuntingQueryFile()
    {
        var dir = Directory.CreateTempSubdirectory("drover-absorb").FullName;
        try
        {
            var path = Path.Combine(dir, "h.yaml");
            File.WriteAllText(path, "# hunt\nid: hunt-1\nname: Hunt\ndescription: d\nrequiredDataConnectors: []\nquery: |\n  T\n  | take 1\ntactics: [Impact]\n");
            var c = new InMemorySentinelClient();
            c.HuntingQueries.Add(new() { Id = "hunt-1", DisplayName = "Hunt", Description = "d", Query = "T\n| take 2", Tactics = ["Impact"] });
            var report = await DriftService.DetectAsync(new() { HuntingQueries = Drover.Core.Loaders.ContentLoaders.LoadHuntingQueries(path) }, c, new() { Absorb = true });
            Assert.Equal(path, Assert.Single(report.Items).AbsorbedTo);
            Assert.Equal("# hunt\nid: hunt-1\nname: Hunt\ndescription: d\nrequiredDataConnectors: []\nquery: |-\n  T\n  | take 2\ntactics: [Impact]\n", File.ReadAllText(path));
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- rule health ----------
    [Fact]
    public async Task RuleHealth_CombinesTelemetryAndDependencies()
    {
        var c = Seeded();
        c.AnalyticRules.Add(Rule("66666666-6666-6666-6666-666666666666", "Uses parser", "imDns(starttime=ago(1h)) | where x == 1 | join (_GetWatchlist('missing-wl')) on y"));
        c.AnalyticRules.Add(new() { Id = "77777777-7777-7777-7777-777777777777", DisplayName = "AUTO DISABLED Old rule", Enabled = false, Query = "SigninLogs" });
        c.AnalyticRules.Add(Rule("88888888-8888-8888-8888-888888888888", "Typo table", "SiginLogs | take 1"));
        c.QueryResponder = kql =>
        {
            if (kql.Contains("SentinelHealth")) return Table(["RuleId", "Runs", "Failures", "LastFailure", "LastFailureReason"], ["11111111-1111-1111-1111-111111111111", "24", "3", "2026-12-01T00:00:00Z", "Query timed out"]);
            if (kql.Contains("SecurityAlert")) return Table(["RuleId", "Alerts", "LastAlert"], ["11111111-1111-1111-1111-111111111111", "900", "2026-12-03T00:00:00Z"]);
            if (kql.Contains("SecurityIncident")) return Table(["RuleId", "Closed", "TruePositive", "FalsePositive", "BenignPositive"], ["11111111-1111-1111-1111-111111111111", "10", "1", "9", "0"]);
            if (kql.Contains("_DroverTable")) return Table(["_DroverTable"]); // no table has data
            return null;
        };
        var schemaClient = new SchemaClient(c, ["SigninLogs", "DnsEvents"]);
        var rep = await RuleHealthService.BuildAsync(schemaClient, new() { LookbackDays = 7 });
        var brute = rep.Rules.Single(r => r.DisplayName == "Brute force");
        Assert.Equal(3, brute.Failures); Assert.Equal(900, brute.Alerts); Assert.Equal(0.9, brute.FalsePositiveRate);
        Assert.Equal(["failing", "noisy", "high-false-positive", "no-data"], brute.Flags);
        Assert.Contains("auto-disabled", rep.Rules.Single(r => r.DisplayName.StartsWith("AUTO")).Flags);
        var parser = rep.Rules.Single(r => r.DisplayName == "Uses parser");
        Assert.Contains("imDns", parser.MissingFunctions); Assert.Contains("missing-wl", parser.MissingWatchlists); Assert.Contains("missing-dependency", parser.Flags);
        Assert.Contains("missing-table", rep.Rules.Single(r => r.DisplayName == "Typo table").Flags);
        Assert.DoesNotContain(rep.Rules.Single(r => r.DisplayName == "DNS tunnel").Flags, f => f is "never-fired" or "no-data"); // disabled rules are not nagged
    }

    [Fact]
    public void TableFreshnessQuery_UsesDirectUnionLegsSoWithsourceIsTheTableName()
    {
        var q = RuleHealthService.TableFreshnessQuery(["SigninLogs", "Bad'Name"], 7);
        Assert.StartsWith("union withsource=_DroverTable isfuzzy=true ['SigninLogs'], ['BadName']", q);
        Assert.DoesNotContain("(", q.Split('\n')[0]);
        Assert.Empty(Kusto.Language.KustoCode.Parse(q).GetSyntaxDiagnostics());
    }

    [Fact]
    public async Task RuleHealth_MissingTelemetryBecomesWarnings()
    {
        var c = Seeded(); // no QueryResponder => empty tables; schema export default returns no tables
        var throwing = new QueryFailsClient(c);
        var rep = await RuleHealthService.BuildAsync(throwing, new());
        Assert.Contains(rep.Warnings, w => w.StartsWith("SentinelHealth", StringComparison.Ordinal));
        Assert.DoesNotContain(rep.Rules.SelectMany(r => r.Flags), f => f == "never-fired"); // no alert data => no false "never fired"
    }

    // ---------- bulk set ----------
    [Fact]
    public async Task RulesSet_FiltersAndPatchesOnlyRequestedFields()
    {
        var c = Seeded();
        c.AnalyticRules[0].AlertRuleTemplateName = "tpl-1";
        var opts = new Dictionary<string, string> { ["where-source"] = "contenthub", ["severity"] = "High", ["append-query"] = "| where UserPrincipalName !in (_GetWatchlist('vip') | project SearchKey)", ["dry-run"] = "true", ["json"] = "true" };
        Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", [], opts, default));
        Assert.Empty(c.WriteCalls);
        opts.Remove("dry-run");
        Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", [], opts, default));
        var r = c.AnalyticRules.Single(x => x.DisplayName == "Brute force");
        Assert.Equal("High", r.Severity); Assert.EndsWith("project SearchKey)", r.Query);
        Assert.Equal("Medium", c.AnalyticRules.Single(x => x.DisplayName == "DNS tunnel").Severity);
        // Idempotent: second run appends nothing
        c.WriteCalls.Clear();
        Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", [], opts, default));
        Assert.Empty(c.WriteCalls);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(r.Query, "_GetWatchlist"));
    }

    [Fact]
    public async Task RulesSet_RefusesUnscopedEditAndBadValues()
    {
        var c = Seeded();
        Assert.Equal(1, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", [], new() { ["severity"] = "High" }, default));
        Assert.Equal(1, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", ["Brute force"], new() { ["frequency"] = "hourly" }, default));
        Assert.Equal(1, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", ["Brute force"], new() { ["append-query"] = "where x" }, default));
        Assert.Equal(4, await Drover.Cli.Program.RunRulesCoreAsync(c, "set", ["Brute force"], new() { ["severity"] = "High", ["where-kind"] = "NRT" }, default));
        Assert.Empty(c.WriteCalls);
    }

    [Fact]
    public void RuleEdit_SkipsFieldsNotApplicableToKind()
    {
        var props = new JsonObject { ["displayName"] = "x" };
        Assert.Empty(new RuleEdit { Severity = "High", QueryFrequency = "PT5M" }.Apply(props, "MicrosoftSecurityIncidentCreation"));
        Assert.Equal(["severity"], new RuleEdit { Severity = "High", QueryFrequency = "PT5M" }.Apply(props, "NRT"));
    }

    // ---------- template upgrade ----------
    private static ContentTemplateInfo Template(string contentId, string version, string query, string severity = "Medium") => new()
    {
        Name = contentId, ContentId = contentId, PackageId = "pkg", ContentKind = "AnalyticsRule", Version = version, DisplayName = "Tpl",
        RawMainTemplateJson = new JsonObject
        {
            ["resources"] = new JsonArray(new JsonObject
            {
                ["type"] = "Microsoft.OperationalInsights/workspaces/providers/alertRules", ["kind"] = "Scheduled",
                ["properties"] = new JsonObject { ["displayName"] = "Vendor name", ["description"] = $"v{version}", ["severity"] = severity, ["enabled"] = false, ["query"] = query, ["queryFrequency"] = "PT1H", ["queryPeriod"] = "PT1H", ["triggerOperator"] = "GreaterThan", ["triggerThreshold"] = 0, ["tactics"] = new JsonArray("Persistence") }
            })
        }.ToJsonString()
    };

    [Fact]
    public async Task TemplateUpgrade_KeepsTuning_TakesVendorLogic_AndRespectsOverlays()
    {
        var c = new InMemorySentinelClient();
        var live = Rule("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "My renamed rule", "AuditLogs | where OperationName == 'Add member'", severity: "High");
        live.AlertRuleTemplateName = "tpl-x"; live.TemplateVersion = "1.0.0"; live.QueryFrequency = "PT15M";
        c.AnalyticRules.Add(live);
        c.Templates.Add(Template("tpl-x", "1.2.0", "AuditLogs | where OperationName in ('Add member', 'Add owner')"));

        // Live query differs from the newest template and no overlay owns it => needs review (exit 2), nothing written.
        Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["json"] = "true" }, default));
        Assert.Empty(c.WriteCalls);

        var dir = Directory.CreateTempSubdirectory("drover-ov").FullName;
        try
        {
            var ov = Path.Combine(dir, "overlays.yaml");
            File.WriteAllText(ov, "rules:\n  tpl-x:\n    queryAppend: \"| where InitiatedBy !has 'svc-'\"\n");
            // Overlay introduced now: the live query does not carry its suffix yet, so Drover cannot prove there are no hand edits.
            Assert.Equal(2, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["json"] = "true", ["overlays"] = ov }, default));
            Assert.Empty(c.WriteCalls);
            Assert.Equal(0, await Drover.Cli.Program.TemplatesCoreAsync(c, "upgrade", [], new() { ["json"] = "true", ["overlays"] = ov, ["accept-template-query"] = "true" }, default));
        }
        finally { Directory.Delete(dir, true); }
        var up = Assert.Single(c.AnalyticRules);
        Assert.Equal("1.2.0", up.TemplateVersion);
        Assert.Equal("My renamed rule", up.DisplayName); Assert.Equal("High", up.Severity); Assert.True(up.Enabled); Assert.Equal("PT15M", up.QueryFrequency);
        Assert.Equal("AuditLogs | where OperationName in ('Add member', 'Add owner')\n| where InitiatedBy !has 'svc-'", up.Query);
        Assert.Equal(["Persistence"], up.Tactics);
        Assert.Equal("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", up.ResolveRuleId());

        // Up to date now: nothing outdated.
        Assert.Empty(await TemplateUpgradeService.PlanAsync(c, null, new()));
    }

    [Fact]
    public void TemplateVersionsCompareNumerically() => Assert.True(TemplateUpgradeService.ParseVersion("1.10.0") > TemplateUpgradeService.ParseVersion("1.9.3"));

    // ---------- defender portal lint ----------
    [Fact]
    public void DefenderReadiness_FlagsDocumentedBreakingChanges()
    {
        var rules = new List<AnalyticRuleDefinition>
        {
            new() { DisplayName = "Fusion", Kind = "Fusion" },
            new() { DisplayName = "MSIC", Kind = "MicrosoftSecurityIncidentCreation", ProductFilter = "Microsoft Defender Advanced Threat Protection" },
            new() { DisplayName = "Alert only", Kind = "Scheduled", Query = "x", IncidentConfiguration = new() { CreateIncident = false } },
            new() { DisplayName = "Fine", Kind = "Scheduled", Query = "x" }
        };
        var autos = new List<AutomationRuleDefinition>
        {
            new() { DisplayName = "By provider", Conditions = [new() { PropertyName = "IncidentProviderName", Operator = "Equals", PropertyValues = ["Azure Sentinel"] }] },
            new() { DisplayName = "By description", Conditions = [new() { PropertyName = "IncidentDescription", Operator = "Contains", PropertyValues = ["x"] }] },
            new() { DisplayName = "By title", Conditions = [new() { PropertyName = "IncidentTitle", Operator = "Contains", PropertyValues = ["x"] }] }
        };
        var r = DefenderReadinessChecker.Check(rules, autos);
        Assert.Equal(["DR-DEF-001", "DR-DEF-002", "DR-DEF-003", "DR-DEF-010", "DR-DEF-011", "DR-DEF-012"], r.Issues.Select(i => i.Code).Order().ToList());
        Assert.Equal(3, r.ErrorCount);
        Assert.DoesNotContain(r.Issues, i => i.ResourceName == "Fine");
    }

    // ---------- automation condition round-trip ----------
    [Fact]
    public void AutomationConditions_RoundTripWithoutDroppingUnmodelledShapes()
    {
        var arr = JsonNode.Parse("""{"conditionType":"PropertyArray","conditionProperties":{"arrayType":"IncidentLabels","arrayConditionType":"AnyItem","itemConditions":[]}}""")!.AsObject();
        var changed = JsonNode.Parse("""{"conditionType":"PropertyChanged","conditionProperties":{"propertyName":"IncidentStatus","changeType":"ChangedTo","operator":"Equals","propertyValues":["Closed"]}}""")!.AsObject();
        var rule = new AutomationRuleDefinition { DisplayName = "x", Conditions = [SentinelRestClient.ParseAutomationCondition(arr), SentinelRestClient.ParseAutomationCondition(changed)] };
        var conds = (JsonArray)SentinelPayloadBuilder.BuildAutomationRulePayload(rule)["properties"]!["triggeringLogic"]!["conditions"]!;
        Assert.True(JsonNode.DeepEquals(arr, conds[0]));
        Assert.True(JsonNode.DeepEquals(changed, conds[1]));
    }

    // ---------- coverage ----------
    [Fact]
    public void Coverage_CountsEnabledAndBuildsNavigatorLayer()
    {
        var rules = Seeded().AnalyticRules;
        rules[1].Techniques = ["T1071.004"];
        var cov = CoverageReporter.ByTechnique(rules);
        Assert.Equal((1, 0), (cov.Single(c => c.Technique == "T1110").Enabled, cov.Single(c => c.Technique == "T1110").Disabled));
        Assert.Equal(1, cov.Single(c => c.Technique == "T1071.004").Disabled);
        var layer = JsonNode.Parse(CoverageReporter.BuildNavigatorLayer(rules, "t"))!;
        Assert.Equal("enterprise-attack", layer["domain"]!.GetValue<string>());
        Assert.Equal(3, layer["techniques"]!.AsArray().Count);
        // The layer format allows only a string colour, so an uncoloured technique leaves it out
        Assert.False(layer["techniques"]!.AsArray().Single(t => t!["techniqueID"]!.GetValue<string>() == "T1110")!.AsObject().ContainsKey("color"));
        Assert.Equal("#d9d9d9", layer["techniques"]!.AsArray().Single(t => t!["techniqueID"]!.GetValue<string>() == "T1071.004")!["color"]!.GetValue<string>());
    }

    [Fact]
    public void Coverage_CountsASubTechniqueForItsTechnique()
    {
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "coverage.json")));
        var root = doc.RootElement;
        List<string> Strings(System.Text.Json.JsonElement e) => [.. e.EnumerateArray().Select(x => x.GetString()!)];
        var rules = root.GetProperty("rules").EnumerateArray().Select(r => new AnalyticRuleDefinition { DisplayName = r.GetProperty("name").GetString()!, Enabled = r.GetProperty("enabled").GetBoolean(), Techniques = Strings(r.GetProperty("techniques")), SubTechniques = Strings(r.GetProperty("subTechniques")) }).ToList();
        Assert.Equal(root.GetProperty("expected").EnumerateArray().Select(e => (e.GetProperty("technique").GetString()!, e.GetProperty("enabled").GetInt32(), e.GetProperty("disabled").GetInt32())),
            CoverageReporter.ByTechnique(rules).Select(c => (c.Technique, c.Enabled, c.Disabled)));
        var layer = JsonNode.Parse(CoverageReporter.BuildNavigatorLayer(rules, "t"))!["techniques"]!.AsArray();
        Assert.Equal(Strings(root.GetProperty("shown")), layer.Where(t => t!["showSubtechniques"] is not null).Select(t => t!["techniqueID"]!.GetValue<string>()));
        Assert.Contains(root.GetProperty("summary").GetString()!, CoverageReporter.RenderMarkdown(rules, "t"));
    }

    // ---------- export round trip ----------
    [Fact]
    public async Task Export_IncludesWatchlists_AndRoundTripsWithoutDrift()
    {
        var c = Seeded();
        var dir = Directory.CreateTempSubdirectory("drover-export").FullName;
        try
        {
            var manifest = await new BundleOrchestrator().ExportWorkspaceBundleAsync(c, dir);
            Assert.True(File.Exists(Path.Combine(dir, "watchlists", "vip.csv")));
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
            var wl = Assert.Single(bundle.Watchlists);
            Assert.Equal(2, wl.Items.Count);
            var drift = await DriftService.DetectAsync(bundle, c, new());
            Assert.DoesNotContain(drift.Items, i => i.ResourceType is "Watchlist" or "AnalyticRule");
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Export_KeepsRulesThatShareATitle_AndReportsWhatItLeftOutOrDidNotWrite()
    {
        var c = new InMemorySentinelClient();
        foreach (var id in new[] { "contoso-rule-1", "contoso-rule-2" }) c.AnalyticRules.Add(Rule(id, "Same title", $"T | where Id == '{id}'"));
        await c.UpsertWatchlistAsync(new() { Alias = "Empty", DisplayName = "Empty", ItemsSearchKey = "K" });
        var dir = Directory.CreateTempSubdirectory("drover-export").FullName;
        try
        {
            var first = new ExportOptions();
            var orch = new BundleOrchestrator();
            var manifest = await orch.ExportWorkspaceBundleAsync(c, dir, first);
            Assert.Equal(2, Directory.GetFiles(Path.Combine(dir, "analytic-rules")).Length);
            var bundle = orch.LoadBundleFromManifest(manifest);
            Assert.Equal(["contoso-rule-1", "contoso-rule-2"], bundle.AnalyticRules.Select(r => r.Id).Order(StringComparer.Ordinal));
            Assert.Equal(2, (await orch.BuildPlanAsync(bundle, c)).UnchangedCount);
            Assert.StartsWith("Watchlist 'Empty' has no rows", Assert.Single(first.Warnings));

            // One is deleted in the portal, and the folder is exported to again
            c.AnalyticRules.RemoveAt(1);
            var second = new ExportOptions();
            await orch.ExportWorkspaceBundleAsync(c, dir, second);
            Assert.Contains(second.Warnings, w => w.StartsWith("1 file(s) in 'analytic-rules' are not part of this export", StringComparison.Ordinal));
            Assert.Equal(2, Directory.GetFiles(Path.Combine(dir, "analytic-rules")).Length); // reported, not deleted

            // Somebody adds their tuning to the manifest
            File.WriteAllText(manifest, File.ReadAllText(manifest).Replace("Exported from", "# tuning", StringComparison.Ordinal));
            var edited = File.ReadAllText(manifest);
            Directory.Delete(Path.Combine(dir, "analytic-rules"), true);
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => orch.ExportWorkspaceBundleAsync(c, dir, new ExportOptions()));
            Assert.Contains("--force", ex.Message);
            Assert.Equal(edited, File.ReadAllText(manifest));
            Assert.False(Directory.Exists(Path.Combine(dir, "analytic-rules"))); // stopped before writing anything
            Assert.Equal(0, await Drover.Cli.Program.ExportCoreAsync(c, dir, new(StringComparer.OrdinalIgnoreCase) { ["force"] = "true" }, default));
            Assert.DoesNotContain("# tuning", File.ReadAllText(manifest));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task ARepeatedExportReplacesItsOwnManifest()
    {
        var c = new InMemorySentinelClient();
        c.AnalyticRules.Add(Rule("contoso-rule-1", "Rule", "T | take 1"));
        await c.UpsertHuntingQueryAsync(new() { Id = "hunt-1", DisplayName = "Hunt", Query = "T | take 1" });
        await c.UpsertWatchlistAsync(new() { Alias = "VIP", DisplayName = "VIP users", Description = "People", ItemsSearchKey = "User", Labels = ["soc"], Items = [new() { ["User"] = "a" }] });
        c.InstalledPackages.Add(new() { ContentId = "contoso.pack", PackageId = "contoso.pack", DisplayName = "Pack", Version = "3.0.0", IsInstalled = true, InstalledVersion = "3.0.0" });
        var dir = Directory.CreateTempSubdirectory("drover-export").FullName;
        try
        {
            var orch = new BundleOrchestrator();
            var manifest = await orch.ExportWorkspaceBundleAsync(c, dir);
            foreach (var part in new[] { "contoso.pack", "./watchlists/", "./hunting-queries" }) Assert.Contains(part, File.ReadAllText(manifest));
            c.AnalyticRules.Clear();
            Assert.Equal(manifest, await orch.ExportWorkspaceBundleAsync(c, dir));
            Assert.DoesNotContain("./analytic-rules", File.ReadAllText(manifest));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void AnExportOnlyReplacesAManifestThatAnExportWrote()
    {
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "exported-manifests.json")));
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
            Assert.True(BundleOrchestrator.CheckExportedManifest(c.GetProperty("yaml").GetString()!).ToString() == c.GetProperty("state").GetString(), c.GetProperty("name").GetString());
    }

    // ---------- helpers ----------
    private static KqlQueryResult Table(string[] cols, params string[][] rows) => new() { Columns = [.. cols], Rows = rows.Select(r => cols.Zip(r).ToDictionary(p => p.First, p => (string?)p.Second, StringComparer.OrdinalIgnoreCase)).ToList() };

    /// <summary>An archive as native PowerShell writes it: a PascalCase manifest, and "-2" on the second of two clashing file names.</summary>
    private static byte[] PowerShellBackup(params (string Path, string Json)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            void Write(string path, string text) { using var w = new StreamWriter(zip.CreateEntry(path).Open(), new System.Text.UTF8Encoding(false)); w.Write(text); }
            foreach (var (path, json) in entries) Write(path, json);
            Write("backup.json", System.Text.Json.JsonSerializer.Serialize(new
            {
                DroverVersion = "0.3.0", SubscriptionId = "sub-test", ResourceGroupName = "rg-test", WorkspaceName = "ws-test",
                Files = entries.ToDictionary(e => e.Path, e => BackupService.Sha256(System.Text.Encoding.UTF8.GetBytes(e.Json)))
            }));
        }
        return ms.ToArray();
    }

    private static string WatchlistJson(string alias) => $$$"""{ "name": "{{{alias}}}", "properties": { "watchlistAlias": "{{{alias}}}", "displayName": "{{{alias}}}", "itemsSearchKey": "K" } }""";
    private static string RowsJson(string alias, string value) => $$$"""{ "alias": "{{{alias}}}", "items": [ { "name": "1", "properties": { "itemsKeyValue": { "K": "{{{value}}}" } } } ] }""";

    [Fact]
    public async Task Restore_ReadsPowerShellBackupsAndMatchesRowsByAlias()
    {
        var zip = PowerShellBackup(
            ("raw/watchlists/a_b.json", WatchlistJson("a b")), ("raw/watchlists/a_b-2.json", WatchlistJson("a_b")),
            ("raw/watchlistItems/a_b.json", RowsJson("a b", "first")), ("raw/watchlistItems/a_b-2.json", RowsJson("a_b", "second")),
            ("raw/savedSearches/h.json", """{ "name": "h", "etag": "old", "properties": { "category": "Hunting Queries", "displayName": "H", "query": "T" } }"""));
        var target = new InMemorySentinelClient();

        var results = await BackupService.RestoreAsync(zip, target, new());

        Assert.All(results, r => Assert.True(r.Succeeded, r.Message));
        Assert.Equal("first", target.WatchlistItems["a b"].Single()["K"]);
        Assert.Equal("second", target.WatchlistItems["a_b"].Single()["K"]);
        Assert.Equal("*", target.RawResources[RawResourceKinds.SavedSearches]["h"]["etag"]!.GetValue<string>());
    }

    [Fact]
    public async Task Restore_FailsAWatchlistWhoseRowsWereNotBackedUp()
    {
        var target = new InMemorySentinelClient();
        var result = Assert.Single(await BackupService.RestoreAsync(PowerShellBackup(("raw/watchlists/Vip.json", WatchlistJson("Vip")), ("raw/watchlistItems/Other.json", RowsJson("Other", "x"))), target, new()));

        Assert.False(result.Succeeded);
        Assert.Contains("no rows for watchlist 'Vip'", result.Message);
        Assert.Empty(target.Watchlists);
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(fn(request));
    }

    /// <summary>Delegates to an in-memory client but reports a fixed table list.</summary>
    private sealed class SchemaClient(InMemorySentinelClient inner, string[] tables) : ISentinelClient
    {
        public SentinelWorkspaceTarget Target => inner.Target;
        public Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) => Task.FromResult(new WorkspaceSchemaCache { Tables = tables.Select(t => new TableSchemaDefinition { Name = t, Columns = [new() { Name = "TimeGenerated", Type = "datetime" }] }).ToList() });
        public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) => inner.QueryLogsAsync(kql, timespan, ct);
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => inner.UpsertHuntingQueryAsync(hunt, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => inner.UpsertParserAsync(parser, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => inner.ListWatchlistAliasesAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => inner.UpsertWatchlistAsync(watchlist, ct);
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => inner.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAutomationRuleAsync(rule, ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => inner.UpsertWorkbookAsync(workbook, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => inner.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => inner.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => inner.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => inner.InstallContentHubSolutionAsync(contentId, version, ct);
    }

    private sealed class QueryFailsClient(InMemorySentinelClient inner) : ISentinelClient
    {
        public SentinelWorkspaceTarget Target => inner.Target;
        public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) => throw new InvalidOperationException("Log Analytics query failed: table not found");
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => inner.UpsertHuntingQueryAsync(hunt, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => inner.UpsertParserAsync(parser, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => inner.ListWatchlistAliasesAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => inner.UpsertWatchlistAsync(watchlist, ct);
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => inner.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAutomationRuleAsync(rule, ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => inner.UpsertWorkbookAsync(workbook, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => inner.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => inner.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => inner.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => inner.InstallContentHubSolutionAsync(contentId, version, ct);
    }

    [Fact]
    public async Task IncompleteBackup_IsReportedByRestoreAndHoldsPruning()
    {
        var (zip, manifest) = await BackupService.CreateAsync(new ThrowingRawClient(RawResourceKinds.AlertRules), "test");
        Assert.StartsWith("alertRules:", Assert.Single(BackupService.MissingContent(manifest)));
        var results = await BackupService.RestoreAsync(zip, new InMemorySentinelClient(), new());
        var gap = Assert.Single(results, r => !r.Succeeded);
        Assert.Equal(RawResourceKinds.AlertRules, gap.ResourceType);
        Assert.Contains("403 Forbidden", gap.Message);
        Assert.DoesNotContain(await BackupService.RestoreAsync(zip, new InMemorySentinelClient(), new() { Kinds = [RawResourceKinds.Watchlists] }), r => !r.Succeeded);

        // Data connectors are never restored by default, so not reading them leaves the backup usable
        Assert.Empty(BackupService.MissingContent((await BackupService.CreateAsync(new ThrowingRawClient(), "test")).Manifest));
        Assert.Single(BackupService.MissingContent(new() { Warnings = ["watchlist 'Vip' items: not backed up (403)"] }));
    }

    [Fact]
    public async Task Restore_SaysWhenAnExistingWatchlistHasFewerRowsThanTheBackup()
    {
        var zip = PowerShellBackup(("raw/watchlists/Vip.json", WatchlistJson("Vip")), ("raw/watchlistItems/Vip.json", RowsJson("Vip", "x")));
        var target = new InMemorySentinelClient();
        await target.UpsertWatchlistAsync(new() { Alias = "Vip", DisplayName = "Vip", ItemsSearchKey = "K" });
        var result = Assert.Single(await BackupService.RestoreAsync(zip, target, new()));
        Assert.Equal("Skipped", result.Action);
        Assert.Contains("Exists with 0 row(s), and the backup has 1", result.Message);
    }

    private sealed class ThrowingRawClient(string blocked = RawResourceKinds.DataConnectors) : ISentinelClient
    {
        private readonly InMemorySentinelClient _inner = new();
        public SentinelWorkspaceTarget Target => _inner.Target;
        public Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default) => kind == blocked ? throw new InvalidOperationException("403 Forbidden") : _inner.ListRawResourcesAsync(kind, ct);
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => _inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => _inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => _inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => _inner.UpsertHuntingQueryAsync(hunt, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => _inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => _inner.UpsertParserAsync(parser, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => _inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => _inner.ListWatchlistAliasesAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => _inner.UpsertWatchlistAsync(watchlist, ct);
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => _inner.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => _inner.UpsertAutomationRuleAsync(rule, ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => _inner.UpsertWorkbookAsync(workbook, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => _inner.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => _inner.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => _inner.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => _inner.InstallContentHubSolutionAsync(contentId, version, ct);
    }
}
