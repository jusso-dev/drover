using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// Defender-portal cutover audit (<c>drover doctor cutover</c>): one test per check against the in-memory client, recorded Logic App
/// definitions, Markdown/SARIF/exit-code output and patch files. No live tenant: fixtures follow the documented shapes cited in
/// DefenderCutoverService.
/// </summary>
public sealed class DefenderCutoverTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);

    private static AnalyticRuleDefinition Rule(string name, string? id = null, bool createIncident = true, string description = "", string kind = "Scheduled", bool enabled = true) =>
        new() { Id = id ?? DeterministicGuid.FromString(name).ToString(), DisplayName = name, Kind = kind, Query = "SigninLogs | take 1", Enabled = enabled, Description = description, IncidentConfiguration = new() { CreateIncident = createIncident } };

    private static AutomationRuleDefinition Auto(string name, params AutomationRuleCondition[] conds) =>
        new() { Id = DeterministicGuid.FromString("auto:" + name).ToString(), DisplayName = name, Conditions = [.. conds] };

    private static KqlQueryResult Table(string[] cols, params string?[][] rows) => new() { Columns = [.. cols], Rows = rows.Select(r => cols.Zip(r).ToDictionary(p => p.First, p => p.Second, StringComparer.OrdinalIgnoreCase)).ToList() };

    private static JsonObject Workflow(string name, string definitionJson) => new()
    {
        ["id"] = $"/subscriptions/sub-test/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/{name}", ["name"] = name,
        ["properties"] = new JsonObject { ["state"] = "Enabled", ["definition"] = JsonNode.Parse(definitionJson) }
    };

    private static Task<CutoverAuditReport> Audit(InMemorySentinelClient c, CutoverAuditOptions? o = null) { o ??= new(); o.Now = Now; return DefenderCutoverService.AuditAsync(c, o); }

    // ---------- static checks folded into the existing readiness lint ----------
    [Fact]
    public void Readiness_DuplicateTitles_IncidentCreationDuplicates_MisplacedCorrelationTag()
    {
        var rules = new List<AnalyticRuleDefinition>
        {
            Rule("Impossible travel", "11111111-0000-0000-0000-000000000001"),
            Rule("impossible  TRAVEL", "11111111-0000-0000-0000-000000000002"),
            Rule("Unique"),
            new() { DisplayName = "MDE incidents", Kind = "MicrosoftSecurityIncidentCreation", ProductFilter = "Microsoft Defender Advanced Threat Protection" },
            new() { DisplayName = "MDE incidents 2", Kind = "MicrosoftSecurityIncidentCreation", ProductFilter = "Microsoft Defender Advanced Threat Protection" },
            Rule("Late tag", description: "Detects things. #DONT_CORR#"),
            Rule("Good tag", description: "  #dont_corr#Detects things.")
        };
        var r = DefenderReadinessChecker.Check(rules, []);
        Assert.Equal(2, r.Issues.Count(i => i.Code == "DR-DEF-016"));
        Assert.All(r.Issues.Where(i => i.Code == "DR-DEF-016"), i => Assert.Equal(ValidationSeverity.Error, i.Severity));
        Assert.Single(r.Issues, i => i.Code == "DR-DEF-017");
        Assert.Single(r.Issues, i => i.Code == "DR-DEF-018" && i.ResourceName == "Late tag");
        Assert.Equal("exclude", DefenderReadinessChecker.CorrelationTag("  #dont_corr#x"));
        Assert.Equal("include", DefenderReadinessChecker.CorrelationTag("#INC_CORR# x"));
        Assert.Null(DefenderReadinessChecker.CorrelationTag("x #DONT_CORR#"));
    }

    // ---------- automation rules ----------
    [Fact]
    public async Task Audit_AutomationOnProviderDescriptionTitle_AlertOnlyRules_AreRankedFirst()
    {
        var c = new InMemorySentinelClient();
        c.AnalyticRules.Add(Rule("Brute force against Azure Portal"));
        c.AnalyticRules.Add(Rule("Alert only", createIncident: false));
        c.AutomationRules.Add(Auto("By provider", new AutomationRuleCondition { PropertyName = "IncidentProviderName", Operator = "Equals", PropertyValues = ["Azure Sentinel"] }));
        c.AutomationRules.Add(Auto("By description", new AutomationRuleCondition { PropertyName = "IncidentDescription", Operator = "Contains", PropertyValues = ["x"] }));
        c.AutomationRules.Add(Auto("By title", new AutomationRuleCondition { PropertyName = "IncidentTitle", Operator = "Contains", PropertyValues = ["brute force"] }));

        var r = await Audit(c);
        Assert.Contains(r.Findings, f => f.Code == "DR-DEF-010" && f.EffectivePriority == 1);
        Assert.Contains(r.Findings, f => f.Code == "DR-DEF-011" && f.EffectivePriority == 1);
        Assert.Contains(r.Findings, f => f.Code == "DR-DEF-003" && f.Subject == "Alert only");
        var title = Assert.Single(r.Findings, f => f.Code == "DR-CUT-010");
        Assert.Contains("Brute force against Azure Portal", title.Message);
        Assert.Contains(c.AnalyticRules[0].ResolveRuleId(), title.Fix);
        Assert.Contains(FindingsRenderer.Ordered(r.Findings).First().Code, new[] { "DR-DEF-010", "DR-DEF-011" });
        Assert.All(r.Findings, f => Assert.Equal("ws-test", f.Workspace));
        Assert.Equal(115, r.DaysToPortalRetirement);
        Assert.Equal(57, r.DaysToHuntingApiRetirement);
    }

    // ---------- correlation ----------
    [Fact]
    public async Task Audit_PlaybookKeyedToRuleWithoutDontCorr_SuggestsExclusion()
    {
        var c = new InMemorySentinelClient();
        var keyed = Rule("Keyed rule"); var excluded = Rule("Excluded rule", description: "#DONT_CORR# keep separate"); var optIn = Rule("Opt in rule", description: "#INC_CORR# x");
        c.AnalyticRules.AddRange([keyed, excluded, optIn]);
        foreach (var r in new[] { keyed, excluded, optIn })
            c.AutomationRules.Add(new()
            {
                Id = DeterministicGuid.FromString("a" + r.DisplayName).ToString(), DisplayName = "Run for " + r.DisplayName,
                Conditions = [new() { PropertyName = "IncidentRelatedAnalyticRuleIds", Operator = "Contains", PropertyValues = [$"{c.Target.SecurityInsightsBasePath}/alertRules/{r.ResolveRuleId()}"] }],
                Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/pb" }]
            });
        var f = (await Audit(c)).Findings.Where(x => x.Code == "DR-CUT-070").ToList();
        Assert.Contains(f, x => x.Subject == "Keyed rule" && x.Severity == "Info");
        Assert.Contains(f, x => x.Subject == "Opt in rule" && x.Severity == "Warning");
        Assert.DoesNotContain(f, x => x.Subject == "Excluded rule");
    }

    // ---------- playbooks ----------
    // Recorded-shape Logic App definitions (trimmed). Connector action inputs follow the Logic Apps workflow definition language.
    private const string HuntingApiWorkflow = """
        {"triggers":{"Microsoft_Sentinel_incident":{"type":"ApiConnectionWebhook","inputs":{"host":{"connection":{"name":"@parameters('$connections')['azuresentinel']['connectionId']"}},"path":"/incident-creation"}}},
         "actions":{"Run_hunting":{"type":"Http","inputs":{"method":"POST","uri":"https://api.securitycenter.microsoft.com/api/advancedqueries/run","body":{"Query":"DeviceInfo | take 1"},"authentication":{"type":"ManagedServiceIdentity","audience":"https://api.securitycenter.microsoft.com"}}},
                    "Run_xdr":{"type":"Http","inputs":{"method":"POST","uri":"https://api.security.microsoft.com/api/advancedhunting/run"}}}}
        """;
    private const string TicketWorkflow = """
        {"triggers":{"Microsoft_Sentinel_incident":{"type":"ApiConnectionWebhook","inputs":{"host":{"connection":{"name":"@parameters('$connections')['azuresentinel']['connectionId']"}},"path":"/incident-creation"}}},
         "actions":{"Create_ticket":{"type":"Http","inputs":{"method":"POST","uri":"https://contoso.service-now.com/api/now/table/incident",
            "body":{"short_description":"@{triggerBody()?['object']?['properties']?['title']}","description":"@{triggerBody()?['object']?['properties']?['description']}","link":"@{triggerBody()?['object']?['properties']?['incidentUrl']}"}}},
          "Condition":{"type":"If","expression":{"and":[{"equals":["@triggerBody()?['object']?['properties']?['additionalData']?['providerName']","Azure Sentinel"]}]}},
          "Update":{"type":"Http","inputs":{"method":"PUT","uri":"https://management.azure.com/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/providers/Microsoft.SecurityInsights/incidents/abc?api-version=2024-09-01"}}}}
        """;
    private const string CreateIncidentWorkflow = """
        {"triggers":{"When_a_new_email_arrives":{"type":"ApiConnectionNotification"}},
         "actions":{"Create_incident":{"type":"ApiConnection","inputs":{"host":{"connection":{"name":"@parameters('$connections')['azuresentinel']['connectionId']"}},"method":"put","path":"/Incidents/subscriptions/@{encodeURIComponent('s')}/resourceGroups/rg/workspaces/w"}}}}
        """;
    private const string CleanWorkflow = """
        {"triggers":{"Microsoft_Sentinel_incident":{"type":"ApiConnectionWebhook","inputs":{"host":{"connection":{"name":"@parameters('$connections')['azuresentinel']['connectionId']"}},"path":"/incident-creation"}}},
         "actions":{"Run_hunting":{"type":"Http","inputs":{"method":"POST","uri":"https://graph.microsoft.com/v1.0/security/runHuntingQuery","body":{"Query":"DeviceInfo | take 1"}}}}}
        """;

    [Fact]
    public void ScanWorkflow_FlagsRetiringApisAndChangedFields()
    {
        Assert.Equal(["DR-CUT-050"], DefenderCutoverService.ScanWorkflowDefinition(JsonNode.Parse(HuntingApiWorkflow)).Select(h => h.Code).ToList());
        var ticket = DefenderCutoverService.ScanWorkflowDefinition(JsonNode.Parse(TicketWorkflow)).Select(h => h.Code).ToHashSet();
        Assert.Equal(new HashSet<string> { "DR-CUT-051", "DR-CUT-053", "DR-CUT-054", "DR-CUT-055" }, ticket);
        Assert.Contains("DR-CUT-052", DefenderCutoverService.ScanWorkflowDefinition(JsonNode.Parse(CreateIncidentWorkflow)).Select(h => h.Code));
        Assert.Empty(DefenderCutoverService.ScanWorkflowDefinition(JsonNode.Parse(CleanWorkflow)));
        // The Logic Apps ARM API escapes quotes in expressions; the scanner must still see them.
        var escaped = JsonNode.Parse(TicketWorkflow)!.ToJsonString().Replace("'", "\\u0027");
        Assert.Contains("DR-CUT-054", DefenderCutoverService.ScanWorkflowDefinition(JsonNode.Parse(escaped)).Select(h => h.Code));
    }

    [Fact]
    public async Task Audit_ScansReferencedAndResourceGroupPlaybooks()
    {
        var c = new InMemorySentinelClient();
        var hunt = Workflow("pb-hunt", HuntingApiWorkflow);
        c.ArmResources[hunt["id"]!.GetValue<string>()] = hunt;
        c.AutomationRules.Add(new() { Id = DeterministicGuid.FromString("pb").ToString(), DisplayName = "Run hunt", Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = hunt["id"]!.GetValue<string>() }] });
        c.ArmCollections["/subscriptions/sub-test/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows"] = [Workflow("pb-ticket", TicketWorkflow), hunt];
        var r = await Audit(c, new() { PlaybookScopes = ["/subscriptions/sub-test/resourceGroups/rg-pb"] });
        Assert.Single(r.Findings, f => f.Code == "DR-CUT-050" && f.Subject == "pb-hunt" && f.EffectivePriority == 1);
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-054" && f.Subject == "pb-ticket");
    }

    // ---------- incidents ----------
    [Fact]
    public async Task Audit_ManualAndApiIncidents_AndDescriptions()
    {
        var c = new InMemorySentinelClient
        {
            QueryResponder = q => q.Contains("SecurityIncident", StringComparison.Ordinal)
                ? Table(["ProviderName", "Incidents", "NoRuleNoAlert", "WithDescription"], ["Azure Sentinel", "120", "7", "100"], ["Microsoft 365 Defender", "40", "0", "40"])
                : null
        };
        var r = await Audit(c);
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-060" && f.Message.StartsWith("7 of 160", StringComparison.Ordinal));
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-061" && f.Message.StartsWith("100 ", StringComparison.Ordinal));
        Assert.Contains(c.Queries, q => q.Contains("ago(30d)", StringComparison.Ordinal));
    }

    // ---------- connectors and cost ----------
    [Fact]
    public async Task Audit_ConnectorsReplacedOnOnboarding_LegacyMdc_StreamedTableCost()
    {
        var c = new InMemorySentinelClient();
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/dataConnectors"] =
        [
            new JsonObject { ["kind"] = "MicrosoftDefenderAdvancedThreatProtection", ["properties"] = new JsonObject { ["dataTypes"] = new JsonObject { ["alerts"] = new JsonObject { ["state"] = "Enabled" } } } },
            new JsonObject { ["kind"] = "AzureSecurityCenter", ["properties"] = new JsonObject { ["subscriptionId"] = "x" } },
            new JsonObject { ["kind"] = "Office365" }
        ];
        c.QueryResponder = q => q.Contains("Usage", StringComparison.Ordinal) && q.Contains("DeviceProcessEvents", StringComparison.Ordinal)
            ? Table(["DataType", "GB"], ["DeviceProcessEvents", "300"], ["EmailEvents", "30"]) : null;
        var r = await Audit(c, new() { PricePerGb = 5.2, Currency = "AUD" });
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-080" && f.Subject.Contains("Defender for Endpoint"));
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-081");
        var cost = Assert.Single(r.Findings, f => f.Code == "DR-CUT-082");
        Assert.Contains("11 GB/day", cost.Message);
        Assert.Contains("57.2 AUD/day", cost.Message);
        Assert.Equal(10, r.ConnectorCosts.Single(x => x.Table == "DeviceProcessEvents").GbPerDay);
        Assert.Equal("Microsoft Defender for Endpoint", r.ConnectorCosts.Single(x => x.Table == "DeviceProcessEvents").Source);
    }

    // ---------- RBAC ----------
    [Fact]
    public async Task Audit_MapsSentinelRolesToUnifiedRbac_AndFlagsGroups()
    {
        var c = new InMemorySentinelClient();
        const string scope = "/subscriptions/sub-test/resourceGroups/rg-test";
        JsonObject Assign(string principal, string type, string roleId) => new() { ["properties"] = new JsonObject { ["principalId"] = principal, ["principalType"] = type, ["scope"] = scope, ["roleDefinitionId"] = $"/subscriptions/sub-test/providers/Microsoft.Authorization/roleDefinitions/{roleId}" } };
        c.ArmCollections[$"{scope}/providers/Microsoft.Authorization/roleAssignments"] =
        [
            Assign("g-m365", "Group", "3e150937-b8fe-4cfb-8069-0eaf05ecd056"),   // Responder
            Assign("g-sec", "Group", "ab8e14d6-4a74-4a29-9ba8-549422addade"),    // Contributor
            Assign("g-ok", "Group", "8d289c81-5878-46d4-8554-54e1e3d8b5cb"),     // Reader
            Assign("u-1", "User", "51d6186e-6489-4900-b93f-92e23144cca5"),       // Playbook Operator
            Assign("u-2", "User", "acdd72a7-3385-48ef-bd42-f606fba81ae7")        // Reader (generic Azure) - ignored
        ];
        c.GraphObjects["v1.0/groups/g-m365"] = new JsonObject { ["displayName"] = "SOC Team", ["securityEnabled"] = false, ["groupTypes"] = new JsonArray("Unified") };
        c.GraphObjects["v1.0/groups/g-sec"] = new JsonObject { ["displayName"] = "SOC Engineers", ["securityEnabled"] = true, ["isAssignableToRole"] = false, ["groupTypes"] = new JsonArray() };
        c.GraphObjects["v1.0/groups/g-ok"] = new JsonObject { ["displayName"] = "SOC Readers", ["securityEnabled"] = true, ["isAssignableToRole"] = true, ["groupTypes"] = new JsonArray() };

        var r = await Audit(c);
        Assert.Equal(4, r.RbacMappings.Count);
        Assert.Contains(r.RbacMappings, m => m.SentinelRole == "Microsoft Sentinel Playbook Operator" && m.ManagedInAzureOnly);
        Assert.Contains(r.RbacMappings, m => m.SentinelRole == "Microsoft Sentinel Contributor" && m.UnifiedRbac.Contains("Detection tuning"));
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-100" && f.Subject == "SOC Team" && f.Message.Contains("Microsoft 365 group"));
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-101" && f.Subject == "SOC Engineers");
        Assert.DoesNotContain(r.Findings, f => f.Subject == "SOC Readers" && f.Code.StartsWith("DR-CUT-10", StringComparison.Ordinal) && f.Code != "DR-CUT-102");
        Assert.Contains(r.Findings, f => f.Code == "DR-CUT-102" && f.Message.Contains("1 (Playbook Operator"));

        // --no-graph: no group lookups, mapping still produced.
        var r2 = await Audit(c, new() { CheckGroups = false });
        Assert.Equal(4, r2.RbacMappings.Count);
        Assert.DoesNotContain(r2.Findings, f => f.Code is "DR-CUT-100" or "DR-CUT-101");
    }

    // ---------- workspace manager ----------
    [Fact]
    public async Task Audit_FlagsEnabledWorkspaceManager()
    {
        var c = new InMemorySentinelClient();
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/workspaceManagerConfigurations"] = [new JsonObject { ["name"] = "default", ["properties"] = new JsonObject { ["mode"] = "Enabled" } }];
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/workspaceManagerMembers"] = [new JsonObject { ["name"] = "m1" }, new JsonObject { ["name"] = "m2" }];
        var f = Assert.Single((await Audit(c)).Findings, x => x.Code == "DR-CUT-090");
        Assert.Contains("2 member workspace(s)", f.Message);
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/workspaceManagerConfigurations"][0]["properties"]!["mode"] = "Disabled";
        Assert.DoesNotContain((await Audit(c)).Findings, x => x.Code == "DR-CUT-090");
    }

    // ---------- resilience ----------
    [Fact]
    public async Task Audit_ReadFailuresBecomeWarnings_NotExceptions()
    {
        var c = new InMemorySentinelClient { FailReads = () => new InvalidOperationException("403 Forbidden"), QueryResponder = _ => throw new InvalidOperationException("Log Analytics query failed: Forbidden") };
        var r = await Audit(c);
        Assert.Contains(r.Warnings, w => w.StartsWith("Could not read analytics rules: 403", StringComparison.Ordinal));
        Assert.Contains(r.Warnings, w => w.StartsWith("Could not query SecurityIncident", StringComparison.Ordinal));
        Assert.Empty(r.Findings);
        Assert.Equal(100, r.ReadinessScore);
    }

    // ---------- patches ----------
    [Fact]
    public async Task Audit_PatchDir_WritesRepoReadyFixes_AndNeverWritesToWorkspace()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cut").FullName;
        try
        {
            var c = new InMemorySentinelClient();
            var target = Rule("Brute force", createIncident: true); var alertOnly = Rule("Alert only", createIncident: false);
            c.AnalyticRules.AddRange([target, alertOnly]);
            c.AutomationRules.Add(Auto("By title", new AutomationRuleCondition { PropertyName = "IncidentTitle", Operator = "Contains", PropertyValues = ["Brute"] }));
            c.AutomationRules[0].Actions.Add(new() { ActionType = "ModifyProperties", Severity = "High" });
            var r = await Audit(c, new() { PatchDirectory = dir });

            Assert.Empty(c.WriteCalls);
            var ao = Assert.Single(r.Findings, f => f.Code == "DR-DEF-003");
            Assert.NotNull(ao.PatchFile);
            var patched = Drover.Core.Loaders.ContentLoaders.LoadDeployableAnalyticRules(ao.PatchFile!, _ => { }).Single();
            Assert.True(patched.IncidentConfiguration.CreateIncident);
            Assert.Equal(alertOnly.ResolveRuleId(), patched.ResolveRuleId());

            var ti = Assert.Single(r.Findings, f => f.Code == "DR-CUT-010");
            var auto = Drover.Core.Loaders.ContentLoaders.LoadAutomationRule(ti.PatchFile!);
            Assert.DoesNotContain(auto.Conditions, x => x.PropertyName == "IncidentTitle");
            var cond = Assert.Single(auto.Conditions, x => x.PropertyName == "IncidentRelatedAnalyticRuleIds");
            Assert.Equal([$"{c.Target.SecurityInsightsBasePath}/alertRules/{target.ResolveRuleId()}"], cond.PropertyValues);
            Assert.Single(auto.Actions);
            Assert.Equal(c.AutomationRules[0].ResolveRuleId(), auto.ResolveRuleId());
        }
        finally { Directory.Delete(dir, true); }
    }

    // ---------- rendering + CLI ----------
    [Fact]
    public void Renderer_MarkdownSarifAndExitCodes()
    {
        var findings = new List<DoctorFinding>
        {
            new("Warning", "DR-CUT-010", "AutomationRule", "a|b", "msg\nline2", "fix") { Workspace = "w1" },
            new("Error", "DR-DEF-010", "AutomationRule", "x", "provider", null) { Priority = 1, Workspace = "w2", DocUrl = "https://learn.microsoft.com/x" },
            new("Info", "DR-CUT-102", "RBAC", "w", "info") { Workspace = "w1" }
        };
        var md = FindingsRenderer.RenderMarkdown("T", findings);
        Assert.Contains("| 1 | 1 | Error | DR-DEF-010 | w2 |", md);
        Assert.Contains("a\\|b", md);
        Assert.DoesNotContain("msg\nline2", md);
        var sarif = JsonNode.Parse(FindingsRenderer.RenderSarif("drover-cutover", "1.0", findings))!;
        Assert.Equal("2.1.0", sarif["version"]!.GetValue<string>());
        var results = sarif["runs"]![0]!["results"]!.AsArray();
        Assert.Equal(3, results.Count);
        Assert.Equal("error", results[0]!["level"]!.GetValue<string>());
        Assert.Equal("note", results[2]!["level"]!.GetValue<string>());
        Assert.Equal("https://learn.microsoft.com/x", sarif["runs"]![0]!["tool"]!["driver"]!["rules"]!.AsArray().First(r => r!["id"]!.GetValue<string>() == "DR-DEF-010")!["helpUri"]!.GetValue<string>());
        Assert.Equal(results[0]!["partialFingerprints"]!.ToJsonString(), JsonNode.Parse(FindingsRenderer.RenderSarif("drover-cutover", "1.0", findings))!["runs"]![0]!["results"]![0]!["partialFingerprints"]!.ToJsonString());
        Assert.Equal(2, FindingsRenderer.ExitCode(findings));
        Assert.Equal(0, FindingsRenderer.ExitCode(findings.Skip(2), "warning"));
        Assert.Equal(2, FindingsRenderer.ExitCode(findings.Skip(2), "info"));
        Assert.Equal(0, FindingsRenderer.ExitCode(findings, "none"));
        Assert.Throws<ArgumentException>(() => FindingsRenderer.ExitCode(findings, "bogus"));
    }

    [Fact]
    public async Task Cli_MultiWorkspaceTargetsFile_WritesSummarySarifJson_AndExitCode()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cutcli").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "targets.yaml"), """
                targets:
                  - name: contoso
                    subscriptionId: sub-a
                    resourceGroupName: rg-a
                    workspaceName: ws-a
                  - name: fabrikam
                    subscriptionId: sub-b
                    resourceGroupName: rg-b
                    workspaceName: ws-b
                """);
            var clients = new Dictionary<string, InMemorySentinelClient>
            {
                ["ws-a"] = new("sub-a", "rg-a", "ws-a"),
                ["ws-b"] = new("sub-b", "rg-b", "ws-b")
            };
            clients["ws-a"].AutomationRules.Add(Auto("By provider", new AutomationRuleCondition { PropertyName = "IncidentProviderName", Operator = "Equals", PropertyValues = ["Azure Sentinel"] }));
            clients["ws-b"].AnalyticRules.Add(Rule("Alert only", createIncident: false));
            string P(string n) => Path.Combine(dir, n);
            var code = await Drover.Cli.Program.RunDoctorCutoverAsync(["--targets-file", P("targets.yaml"), "--summary", P("s.md"), "--sarif", P("s.sarif"), "--out-json", P("s.json"), "--no-graph"], default, t => clients[t.WorkspaceName]);
            Assert.Equal(2, code);
            var md = File.ReadAllText(P("s.md"));
            Assert.Contains("| contoso | ws-a |", md);
            Assert.Contains("DR-DEF-010", md);
            Assert.Contains("live-tenant validation", md, StringComparison.OrdinalIgnoreCase);
            var json = JsonNode.Parse(File.ReadAllText(P("s.json")))!;
            Assert.Equal(2, json["workspaces"]!.AsArray().Count);
            Assert.Equal(1, json["errors"]!.GetValue<int>());
            Assert.Contains("ws-b", JsonNode.Parse(File.ReadAllText(P("s.sarif")))!["runs"]![0]!["results"]!.ToJsonString());

            // Warning-only workspace passes the default --fail-on error.
            Assert.Equal(0, await Drover.Cli.Program.RunDoctorCutoverAsync(["--subscription", "sub-b", "--rg", "rg-b", "--workspace", "ws-b", "--no-graph", "--json"], default, t => clients[t.WorkspaceName]));
            Assert.Equal(2, await Drover.Cli.Program.RunDoctorCutoverAsync(["--subscription", "sub-b", "--rg", "rg-b", "--workspace", "ws-b", "--no-graph", "--json", "--fail-on", "warning"], default, t => clients[t.WorkspaceName]));
            Assert.Empty(clients["ws-a"].WriteCalls);
        }
        finally { Directory.Delete(dir, true); }
    }
}
