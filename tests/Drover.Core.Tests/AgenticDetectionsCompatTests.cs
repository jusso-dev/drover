using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class AgenticDetectionsCompatTests
{
    [Fact]
    public void ArmTemplateJson_ResolvesParametersAndLoadsAlertRulesAndHuntingQueries()
    {
        const string armTemplate = """
            {
              "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
              "contentVersion": "1.0.0.0",
              "parameters": {
                "workspace": { "type": "string" },
                "enableRules": { "type": "bool", "defaultValue": false }
              },
              "resources": [
                {
                  "type": "Microsoft.SecurityInsights/alertRules",
                  "apiVersion": "2024-03-01",
                  "name": "7638a76d-d1fc-59e0-b917-31c87e9421a1",
                  "kind": "Scheduled",
                  "properties": {
                    "displayName": "ARTEX agent shell or recording proxy credential on a host",
                    "description": "Detects ARTEX bash shim.",
                    "severity": "High",
                    "enabled": "[parameters('enableRules')]",
                    "query": "DeviceProcessEvents | where FolderPath contains \"/artex-exec-\"",
                    "queryFrequency": "PT1H",
                    "queryPeriod": "PT1H",
                    "triggerOperator": "GreaterThan",
                    "triggerThreshold": 0,
                    "suppressionEnabled": false,
                    "suppressionDuration": "PT5H",
                    "tactics": ["Execution", "Discovery"],
                    "techniques": ["T1046", "T1059"],
                    "eventGroupingSettings": { "aggregationKind": "AlertPerResult" },
                    "customDetails": { "Proc": "FileName" },
                    "incidentConfiguration": {
                      "createIncident": true,
                      "groupingConfiguration": {
                        "enabled": true,
                        "reopenClosedIncident": false,
                        "lookbackDuration": "PT2H",
                        "matchingMethod": "Selected",
                        "groupByEntities": ["Host"]
                      }
                    }
                  }
                },
                {
                  "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
                  "apiVersion": "2020-08-01",
                  "name": "[concat(parameters('workspace'), '/61e4719c-845e-5608-a9e7-7cc538da360b')]",
                  "properties": {
                    "category": "Hunting Queries",
                    "displayName": "Indicator sweep (artex)",
                    "query": "SigninLogs | take 10",
                    "version": 2,
                    "tags": [
                      { "name": "description", "value": "Search user agents" },
                      { "name": "tactics", "value": "CommandAndControl,Reconnaissance" },
                      { "name": "techniques", "value": "T1071,T1595" }
                    ]
                  }
                }
              ]
            }
            """;

        var rules = ContentLoaders.ParseAnalyticRuleJson(armTemplate, "artex.json");
        var rule = Assert.Single(rules);
        Assert.Equal("7638a76d-d1fc-59e0-b917-31c87e9421a1", rule.Id);
        Assert.False(rule.Enabled);
        Assert.Equal("AlertPerResult", rule.EventGroupingAggregationKind);
        Assert.Equal("FileName", rule.CustomDetails["Proc"]);
        Assert.True(rule.IncidentConfiguration.GroupingConfiguration.Enabled);
        Assert.Equal("PT2H", rule.IncidentConfiguration.GroupingConfiguration.LookbackDuration);
        Assert.Contains("Host", rule.IncidentConfiguration.GroupingConfiguration.GroupByEntities);

        var hunts = ContentLoaders.ParseHuntingQueryJson(armTemplate, "artex.json");
        var hunt = Assert.Single(hunts);
        Assert.Equal("61e4719c-845e-5608-a9e7-7cc538da360b", hunt.Id);
        Assert.Equal("Indicator sweep (artex)", hunt.DisplayName);
        Assert.Contains("T1595", hunt.Techniques);
        Assert.Contains("Reconnaissance", hunt.Tactics);
    }

    [Fact]
    public void AnalyticRulePayload_OmitsOrphanTemplateVersionAndAvoidsSubTechniqueFalseDrift()
    {
        const string yaml = """
            id: 7638a76d-d1fc-59e0-b917-31c87e9421a1
            name: ARTEX agent shell or recording proxy credential on a host
            description: Detects ARTEX agent shell.
            severity: High
            queryFrequency: 1h
            queryPeriod: 1h
            triggerOperator: gt
            triggerThreshold: 0
            tactics:
              - Execution
              - Discovery
            relevantTechniques:
              - T1059.004
              - T1046
              - T1699
            query: |
              DeviceProcessEvents
              | where FolderPath contains "/artex-exec-"
            version: 1.0.0
            kind: Scheduled
            """;

        var desired = ContentLoaders.ParseAnalyticRuleYaml(yaml, "artex-agent-shell-on-host.yaml");
        var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(desired);
        var props = (JsonObject)payload["properties"]!;

        // Must NOT emit templateVersion when alertRuleTemplateName is absent (blocks portal edits/enabling)
        Assert.Null(props["alertRuleTemplateName"]);
        Assert.Null(props["templateVersion"]);

        // Parent technique T1059 extracted from T1059.004
        var techs = props["techniques"]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
        Assert.Contains("T1059", techs);
        Assert.Contains("T1046", techs);

        // When alertRuleTemplateName IS provided, templateVersion MUST be emitted
        desired.AlertRuleTemplateName = "contenthub-template-123";
        var withTemplateProps = (JsonObject)SentinelPayloadBuilder.BuildAnalyticRulePayload(desired)["properties"]!;
        Assert.Equal("contenthub-template-123", withTemplateProps["alertRuleTemplateName"]!.GetValue<string>());
        Assert.Equal("1.0.0", withTemplateProps["templateVersion"]!.GetValue<string>());

        // Sentinel API 2024-03-01 returns parent techniques only (no subTechniques, no unsupported T1699)
        var remoteFromSentinel = new AnalyticRuleDefinition
        {
            Id = desired.Id,
            DisplayName = desired.DisplayName,
            Description = desired.Description,
            Kind = "Scheduled",
            Severity = "High",
            Enabled = true,
            Query = desired.Query,
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            TriggerOperator = "GreaterThan",
            TriggerThreshold = 0,
            Tactics = ["Execution", "Discovery"],
            Techniques = ["T1059", "T1046"]
        };

        var diff = ReconciliationEngine.DiffAnalyticRule(remoteFromSentinel, desired);
        Assert.Equal(PlanOperation.Unchanged, diff.Operation);
    }

    [Fact]
    public void ResolveFiles_SupportsMultiSegmentAndRecursiveGlobs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"drover-glob-{Guid.NewGuid():N}");
        try
        {
            var p1 = Path.Combine(tempDir, "frameworks", "artex", "sentinel", "analytics", "artex.yaml");
            var p2 = Path.Combine(tempDir, "frameworks", "cairn", "sentinel", "analytics", "cairn.yaml");
            var p3 = Path.Combine(tempDir, "general", "sentinel", "analytics", "adaptixc2.yaml");
            foreach (var p in new[] { p1, p2, p3 })
            {
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllText(p, "name: test");
            }

            var fwOnly = BundleOrchestrator.ResolveFiles(tempDir, "frameworks/*/sentinel/analytics/*.yaml", ".yaml");
            Assert.Equal(2, fwOnly.Count);
            Assert.Contains(fwOnly, f => f.EndsWith("artex.yaml"));
            Assert.Contains(fwOnly, f => f.EndsWith("cairn.yaml"));

            var all = BundleOrchestrator.ResolveFiles(tempDir, "**/sentinel/analytics/*.yaml", ".yaml");
            Assert.Equal(3, all.Count);
            Assert.Contains(all, f => f.EndsWith("adaptixc2.yaml"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void HuntingQueryLoader_SplitsMultiExampleKqlAndTruncatesSavedSearchTags()
    {
        const string multiKql = """
            // Cognito sign-up abuse and discovery sweep
            // Agentic attack detections by ThreatDefence.
            // ATT&CK: T1136.003 (Create Account: Cloud Account), T1580 (Cloud Infrastructure Discovery)
            // This description is intentionally very long so that when serialized into Log Analytics saved search tags it exceeds the two hundred fifty six character hard limit enforced by the Azure Monitor Operational Insights REST API and must be truncated cleanly at a word boundary without failing deployment.

            // Example: SignUp burst from one source IP
            AWSCloudTrail
            | where EventName == "SignUp"
            | summarize Count=count() by SourceIpAddress

            // Example: Discovery calls shortly after sign-up
            AWSCloudTrail
            | where EventName in ("ListUsers", "DescribeInstances")
            | summarize Count=count() by UserIdentityArn
            """;

        var hunts = ContentLoaders.ParseKqlHuntingQueries(multiKql, "11-cognito.kql");
        Assert.Equal(2, hunts.Count);
        Assert.Equal("Cognito sign-up abuse and discovery sweep, part 1: SignUp burst from one source IP", hunts[0].DisplayName);
        Assert.Equal("Cognito sign-up abuse and discovery sweep, part 2: Discovery calls shortly after sign-up", hunts[1].DisplayName);
        Assert.Contains("T1136.003", hunts[0].Techniques);
        Assert.Contains("T1580", hunts[0].Techniques);

        var bundle = new DroverBundle { Name = "multi-kql", HuntingQueries = hunts };
        var report = new ContentValidator().ValidateBundle(bundle);
        Assert.True(report.IsValid, string.Join("; ", report.Issues.Select(i => i.Message)));

        var payload = SentinelPayloadBuilder.BuildHuntingQueryPayload(hunts[0]);
        var tags = payload["properties"]!["tags"]!.AsArray();
        foreach (var tagObj in tags.OfType<JsonObject>())
        {
            var val = tagObj["value"]!.GetValue<string>();
            Assert.True(val.Length <= 256, $"SavedSearch tag '{tagObj["name"]}' length {val.Length} exceeds 256.");
        }
    }

    [Fact]
    public async Task SentinelRestClient_StripsRejectedParentAndSubTechniqueOnRetry()
    {
        var putBodies = new List<string>();
        var handler = new StubHandler((req, body) =>
        {
            if (req.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            putBodies.Add(body ?? string.Empty);
            if (putBodies.Count == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.BadRequest)
                {
                    Content = new StringContent(
                        """{"error":{"code":"BadRequest","message":"No valid tactic corresponding to the technique T1699 was provided in the tactics field."}}""",
                        Encoding.UTF8,
                        "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget
        {
            SubscriptionId = "sub-1",
            ResourceGroupName = "rg-1",
            WorkspaceName = "ws-1"
        };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http);

        var rule = new AnalyticRuleDefinition
        {
            Id = "11111111-2222-3333-4444-555555555555",
            DisplayName = "Hermes Agent Test",
            Severity = "High",
            Query = "DeviceProcessEvents | take 1",
            Tactics = ["Execution"],
            Techniques = ["T1059", "T1699.001"]
        };

        await client.UpsertAnalyticRuleAsync(rule);

        Assert.Equal(2, putBodies.Count);
        Assert.Contains("T1699", putBodies[0]);
        Assert.DoesNotContain("T1699", putBodies[1]);
        Assert.Contains("T1059", putBodies[1]);
    }

    [Fact]
    public void ContentHubMainTemplateAndPortalExportArm_LoadAnalyticRulesCleanly()
    {
        const string solutionTemplate = """
            {
              "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
              "contentVersion": "1.0.0.0",
              "parameters": {
                "workspace": { "type": "string", "defaultValue": "ws-prod" }
              },
              "variables": {
                "analyticRuleObject1": {
                  "_analyticRulecontentId1": "aaaa1111-bbbb-2222-cccc-333333333333"
                }
              },
              "resources": [
                {
                  "type": "Microsoft.OperationalInsights/workspaces/providers/contentTemplates",
                  "apiVersion": "2023-04-01-preview",
                  "name": "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/tmpl-1')]",
                  "properties": {
                    "contentKind": "AnalyticsRule",
                    "mainTemplate": {
                      "resources": [
                        {
                          "type": "Microsoft.SecurityInsights/AlertRuleTemplates",
                          "kind": "Scheduled",
                          "name": "[variables('analyticRuleObject1')._analyticRulecontentId1]",
                          "properties": {
                            "displayName": "GitHub - Payment Method Removed",
                            "description": "Detects removal of GitHub billing method.",
                            "severity": "Medium",
                            "enabled": true,
                            "query": "GitHubAuditLogPolling_CL | where Action == \"billing.remove_payment_method\"",
                            "queryFrequency": "PT1H",
                            "queryPeriod": "PT1H",
                            "triggerOperator": "GreaterThan",
                            "triggerThreshold": 0,
                            "tactics": ["Impact"],
                            "techniques": ["T1496"]
                          }
                        }
                      ]
                    }
                  }
                },
                {
                  "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                  "apiVersion": "2024-03-01",
                  "name": "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/bbbb1111-cccc-2222-dddd-444444444444')]",
                  "kind": "NRT",
                  "properties": {
                    "displayName": "NRT Security Log Cleared",
                    "description": "Near real-time detection of Security log clearing.",
                    "severity": "High",
                    "enabled": true,
                    "query": "SecurityEvent | where EventID == 1102",
                    "tactics": ["DefenseEvasion"],
                    "techniques": ["T1070"]
                  }
                }
              ]
            }
            """;

        var rules = ContentLoaders.ParseAnalyticRuleJson(solutionTemplate, "mainTemplate.json");
        Assert.Equal(2, rules.Count);

        var scheduled = rules[0];
        Assert.Equal("aaaa1111-bbbb-2222-cccc-333333333333", scheduled.Id);
        Assert.Equal("Scheduled", scheduled.Kind);
        Assert.Equal("GitHub - Payment Method Removed", scheduled.DisplayName);

        var nrt = rules[1];
        Assert.Equal("bbbb1111-cccc-2222-dddd-444444444444", nrt.Id);
        Assert.Equal("NRT", nrt.Kind);
        var nrtProps = (JsonObject)SentinelPayloadBuilder.BuildAnalyticRulePayload(nrt)["properties"]!;
        Assert.Null(nrtProps["queryFrequency"]);
        Assert.Null(nrtProps["triggerOperator"]);
        Assert.Equal("SecurityEvent | where EventID == 1102", nrtProps["query"]!.GetValue<string>());

        var report = new ContentValidator().ValidateBundle(new DroverBundle { Name = "arm-multi", AnalyticRules = rules });
        Assert.True(report.IsValid, string.Join("; ", report.Issues.Select(i => i.Message)));
    }

    [Fact]
    public void MicrosoftSecurityIncidentCreationRule_LoadsValidatesAndBuildsCleanPayload()
    {
        const string msicYaml = """
            id: cccc1111-dddd-2222-eeee-555555555555
            name: Create Incidents from Defender for Cloud High Alerts
            description: Automatically creates incidents for high severity Defender for Cloud alerts.
            kind: MicrosoftSecurityIncidentCreation
            enabled: true
            productFilter: Azure Security Center
            severitiesFilter:
              - High
              - Medium
            displayNamesFilter:
              - Suspicious
            displayNamesExcludeFilter:
              - TestAlert
            """;

        var rule = ContentLoaders.ParseAnalyticRuleYaml(msicYaml, "msic.yaml");
        Assert.Equal("MicrosoftSecurityIncidentCreation", rule.Kind);
        Assert.Equal("Azure Security Center", rule.ProductFilter);
        Assert.Equal(["High", "Medium"], rule.SeveritiesFilter);
        Assert.Equal(["Suspicious"], rule.DisplayNamesFilter);
        Assert.Equal(["TestAlert"], rule.DisplayNamesExcludeFilter);

        var report = new ContentValidator().ValidateAnalyticRule(rule);
        Assert.True(report.IsValid, string.Join("; ", report.Issues.Select(i => i.Message)));

        var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule);
        Assert.Equal("MicrosoftSecurityIncidentCreation", payload["kind"]!.GetValue<string>());
        var props = (JsonObject)payload["properties"]!;
        Assert.Equal("Azure Security Center", props["productFilter"]!.GetValue<string>());
        Assert.Null(props["severity"]);
        Assert.Null(props["suppressionDuration"]);
        Assert.Null(props["incidentConfiguration"]);
        Assert.Equal(2, props["severitiesFilter"]!.AsArray().Count);

        // Missing productFilter must fail validation with DR-AR-020
        rule.ProductFilter = null;
        var invalidReport = new ContentValidator().ValidateAnalyticRule(rule);
        Assert.Contains(invalidReport.Issues, i => i.Code == "DR-AR-020" && i.Severity == ValidationSeverity.Error);
    }

    [Fact]
    public async Task SentinelRestClient_UsesPreviewApiVersionForNrtAnalyticRules()
    {
        var requestUris = new List<string>();
        var handler = new StubHandler((req, _) =>
        {
            requestUris.Add($"{req.Method} {req.RequestUri!.PathAndQuery}");
            if (req.Method == HttpMethod.Get) return new HttpResponseMessage(HttpStatusCode.NotFound);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget
        {
            SubscriptionId = "sub-1",
            ResourceGroupName = "rg-1",
            WorkspaceName = "ws-1"
        };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http);

        var nrtRule = new AnalyticRuleDefinition
        {
            Id = "dddd1111-eeee-2222-ffff-666666666666",
            DisplayName = "NRT Test Rule",
            Kind = "NRT",
            Severity = "High",
            Query = "SecurityEvent | where EventID == 1102"
        };

        await client.UpsertAnalyticRuleAsync(nrtRule);
        Assert.Contains(requestUris, u => u.StartsWith("PUT ") && u.Contains($"api-version={target.SecurityInsightsPreviewApiVersion}"));
    }

    [Fact]
    public async Task ExportEnabledOnly_AndSkipExistingEnabledAnalyticRules_WorkEndToEnd()
    {
        var fake = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        fake.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111",
            DisplayName = "Existing Enabled Prod Rule",
            Severity = "High",
            Enabled = true,
            Query = "SecurityEvent | where EventID == 4625"
        });
        fake.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = "22222222-2222-2222-2222-222222222222",
            DisplayName = "Existing Disabled Rule",
            Severity = "Low",
            Enabled = false,
            Query = "SecurityEvent | where EventID == 4624"
        });

        var orchestrator = new BundleOrchestrator();

        // 1. Export only enabled analytic rules
        var tempOut = Path.Combine(Path.GetTempPath(), $"drover-enabled-export-{Guid.NewGuid():N}");
        try
        {
            var manifestPath = await orchestrator.ExportWorkspaceBundleAsync(
                fake, tempOut, new ExportOptions { EnabledOnly = true, AnalyticRulesOnly = true });
            Assert.True(File.Exists(manifestPath));
            var exportedFiles = Directory.GetFiles(Path.Combine(tempOut, "analytic-rules"), "*.yaml");
            Assert.Single(exportedFiles);
            Assert.Contains("existing-enabled-prod-rule", exportedFiles[0], StringComparison.OrdinalIgnoreCase);
            Assert.False(Directory.Exists(Path.Combine(tempOut, "hunting-queries")));
        }
        finally
        {
            if (Directory.Exists(tempOut)) Directory.Delete(tempOut, true);
        }

        // 2. Plan & Deploy with SkipExistingEnabledAnalyticRules = true:
        //    - Rule 1 (same ID, enabled in workspace) -> SKIPPED even when incoming wants Enabled=false!
        //    - Rule 2 (different ID, same DisplayName as enabled rule) -> SKIPPED!
        //    - Rule 3 (same ID as disabled rule) -> UPDATED!
        //    - Rule 4 (brand new rule) -> CREATED!
        var bundle = new DroverBundle
        {
            Name = "devops-rollout",
            AnalyticRules =
            [
                new AnalyticRuleDefinition
                {
                    Id = "11111111-1111-1111-1111-111111111111",
                    DisplayName = "Existing Enabled Prod Rule",
                    Severity = "Low",
                    Enabled = false,
                    Query = "SecurityEvent | take 1"
                },
                new AnalyticRuleDefinition
                {
                    Id = "33333333-3333-3333-3333-333333333333",
                    DisplayName = "Existing Enabled Prod Rule",
                    Severity = "Low",
                    Enabled = false,
                    Query = "SecurityEvent | take 2"
                },
                new AnalyticRuleDefinition
                {
                    Id = "22222222-2222-2222-2222-222222222222",
                    DisplayName = "Existing Disabled Rule",
                    Severity = "High",
                    Enabled = true,
                    Query = "SecurityEvent | where EventID == 4624"
                },
                new AnalyticRuleDefinition
                {
                    Id = "44444444-4444-4444-4444-444444444444",
                    DisplayName = "Brand New DevOps Rule",
                    Severity = "Medium",
                    Enabled = true,
                    Query = "SigninLogs | take 5"
                }
            ]
        };

        var plan = await orchestrator.BuildPlanAsync(
            bundle, fake, state: null, includeOrphans: false, skipExistingEnabledAnalyticRules: true);
        Assert.Equal(PlanOperation.Skip, plan.Items.Single(i => i.ResourceId == "11111111-1111-1111-1111-111111111111").Operation);
        Assert.Equal(PlanOperation.Skip, plan.Items.Single(i => i.ResourceId == "33333333-3333-3333-3333-333333333333").Operation);
        Assert.Equal(PlanOperation.Update, plan.Items.Single(i => i.ResourceId == "22222222-2222-2222-2222-222222222222").Operation);
        Assert.Equal(PlanOperation.Create, plan.Items.Single(i => i.ResourceId == "44444444-4444-4444-4444-444444444444").Operation);

        // Even with Force = true, SkipExistingEnabledAnalyticRules MUST still protect existing enabled rules
        var summary = await orchestrator.DeployBundleAsync(
            bundle, fake, new DeployOptions { Force = true, SkipExistingEnabledAnalyticRules = true });
        Assert.True(summary.AllSucceeded);
        Assert.Equal("Skipped", summary.Results.Single(r => r.ResourceId == "11111111-1111-1111-1111-111111111111").Action);
        Assert.Equal("Skipped", summary.Results.Single(r => r.ResourceId == "33333333-3333-3333-3333-333333333333").Action);
        Assert.Equal("Upserted", summary.Results.Single(r => r.ResourceId == "22222222-2222-2222-2222-222222222222").Action);
        Assert.Equal("Upserted", summary.Results.Single(r => r.ResourceId == "44444444-4444-4444-4444-444444444444").Action);

        // Existing enabled rule in workspace remained untouched (Enabled=true, Severity=High)
        var protectedRule = fake.AnalyticRules.Single(r => r.Id == "11111111-1111-1111-1111-111111111111");
        Assert.True(protectedRule.Enabled);
        Assert.Equal("High", protectedRule.Severity);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
