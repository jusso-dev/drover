using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ReconciliationTests
{
    [Fact]
    public void CanonicalDiffDetectsDeepFieldChangesAndKindReplacement()
    {
        var baseRule = new AnalyticRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111",
            Kind = "Scheduled",
            DisplayName = "Test Rule",
            Severity = "High",
            Enabled = true,
            Query = "SecurityEvent | where EventID == 4625",
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            Tactics = ["CredentialAccess", "InitialAccess"],
            Techniques = ["T1110"],
            EntityMappings =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "Account" }]
                }
            ]
        };

        // Reordered tactics and trailing whitespace in query -> still Unchanged!
        var sameOrderInsensitive = new AnalyticRuleDefinition
        {
            Id = baseRule.Id,
            Kind = "Scheduled",
            DisplayName = "Test Rule",
            Severity = "High",
            Enabled = true,
            Query = "SecurityEvent | where EventID == 4625  \r\n",
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            Tactics = ["InitialAccess", "CredentialAccess"],
            Techniques = ["T1110"],
            EntityMappings =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "Account" }]
                }
            ]
        };

        var noDiff = ReconciliationEngine.DiffAnalyticRule(baseRule, sameOrderInsensitive);
        Assert.Equal(PlanOperation.Unchanged, noDiff.Operation);

        // Changing customDetails / techniques / queryPeriod is detected as Update!
        sameOrderInsensitive.CustomDetails["CustomCol"] = "Computer";
        var fieldDiff = ReconciliationEngine.DiffAnalyticRule(baseRule, sameOrderInsensitive);
        Assert.Equal(PlanOperation.Update, fieldDiff.Operation);
        Assert.Contains("customDetails", fieldDiff.Reason);

        // Changing kind from Scheduled -> NRT is detected as Replace!
        sameOrderInsensitive.Kind = "NRT";
        var kindDiff = ReconciliationEngine.DiffAnalyticRule(baseRule, sameOrderInsensitive);
        Assert.Equal(PlanOperation.Replace, kindDiff.Operation);
        Assert.Contains("Kind changed", kindDiff.Reason);
    }

    [Fact]
    public async Task UpsertAnalyticRulePerformsGetMergePutWithEtagAndPreservesPortalFields()
    {
        JsonObject? capturedPut = null;
        var handler = new StubHandler((req, body) =>
        {
            if (req.Method == HttpMethod.Get)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {
                          "name": "rule-merge-1",
                          "kind": "Scheduled",
                          "etag": "\"portal-etag-42\"",
                          "properties": {
                            "displayName": "Old Name",
                            "sentinelEntitiesMappings": [{ "columnName": "PortalAdded" }],
                            "alertDynamicProperties": [{ "alertProperty": "AlertLink", "value": "UrlCol" }]
                          }
                        }
                        """, Encoding.UTF8, "application/json")
                };
            }
            if (req.Method == HttpMethod.Put)
            {
                capturedPut = JsonNode.Parse(body!) as JsonObject;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w" };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http, new SentinelClientOptions { ArmWriteRequestsPerMinute = 0 });

        await client.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition
        {
            Id = "rule-merge-1",
            DisplayName = "Updated Name",
            Query = "SecurityEvent | take 5"
        });

        Assert.NotNull(capturedPut);
        Assert.Equal("\"portal-etag-42\"", capturedPut!["etag"]?.GetValue<string>());
        var props = capturedPut["properties"] as JsonObject;
        Assert.NotNull(props?["sentinelEntitiesMappings"]);
        Assert.NotNull(props?["alertDynamicProperties"]);
    }

    [Fact]
    public void AlertDynamicProperties_LoadDeployCompareAndSurviveWhenTheFileIsSilent()
    {
        const string Yaml = "id: r\nname: R\nkind: Scheduled\nquery: T\nalertDetailsOverride:\n  alertDisplayNameFormat: Hit\n";
        var silent = Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml);
        var set = Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleYaml(Yaml + "  alertDynamicProperties:\n    - alertProperty: AlertLink\n      value: Url\n");
        var sent = SentinelPayloadBuilder.BuildAnalyticRulePayload(set);
        Assert.Equal("Url", sent["properties"]!["alertDetailsOverride"]!["alertDynamicProperties"]![0]!["value"]!.GetValue<string>());

        // What the workspace has is read back, and is not a difference for a file that does not mention it
        var live = Drover.Core.Loaders.ContentLoaders.ParseAnalyticRuleJsonObject((JsonObject)sent.DeepClone());
        live.Id = "r";
        Assert.Equal("AlertLink", Assert.Single(live.AlertDetailsOverride!.AlertDynamicProperties!).AlertProperty);
        bool Differs(AnalyticRuleDefinition desired) => ReconciliationEngine.DiffAnalyticRule(live, desired).Changes?.Any(c => c.Field == "alertDetailsOverride") == true;
        Assert.False(Differs(silent));
        Assert.False(Differs(set));
        set.AlertDetailsOverride!.AlertDynamicProperties![0].Value = "Other";
        Assert.True(Differs(set));

        var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(silent);
        SentinelPayloadBuilder.KeepAlertDynamicProperties(sent, payload);
        Assert.Equal("Url", payload["properties"]!["alertDetailsOverride"]!["alertDynamicProperties"]![0]!["value"]!.GetValue<string>());
        Assert.Equal("Hit", payload["properties"]!["alertDetailsOverride"]!["alertDisplayNameFormat"]!.GetValue<string>());
    }

    [Fact]
    public void SignedPlanArtifactVerifiesIntegrityAndRejectsTampering()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"drover-plan-{Guid.NewGuid():N}.json");
        try
        {
            var plan = new DeploymentPlan { WorkspaceName = "ws-prod" };
            plan.Items.Add(new PlanItem("AnalyticRule", "id-1", "Rule 1", PlanOperation.Create, "New rule"));

            ReconciliationEngine.SaveSignedPlan(plan, "test-bundle", "sub/rg/ws-prod", tempFile, hmacSecret: "super-secret-key");

            var loaded = ReconciliationEngine.LoadAndVerifySignedPlan(tempFile, "sub/rg/ws-prod", hmacSecret: "super-secret-key");
            Assert.Single(loaded.Plan.Items);

            // Reject workspace mismatch
            Assert.Throws<InvalidOperationException>(() =>
                ReconciliationEngine.LoadAndVerifySignedPlan(tempFile, "sub/rg/ws-other", hmacSecret: "super-secret-key"));

            // Reject tampered file
            var tampered = File.ReadAllText(tempFile).Replace("Rule 1", "Rule Tampered");
            File.WriteAllText(tempFile, tampered);
            Assert.Throws<InvalidOperationException>(() =>
                ReconciliationEngine.LoadAndVerifySignedPlan(tempFile, "sub/rg/ws-prod", hmacSecret: "super-secret-key"));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task PlanDrivenApplySkipsUnchangedAndPrunesOrphansWhenOptedIn()
    {
        var putIds = new List<string>();
        var deletedIds = new List<string>();
        var stateFile = Path.Combine(Path.GetTempPath(), $"drover-state-{Guid.NewGuid():N}.json");

        try
        {
            var ruleId = "22222222-2222-2222-2222-222222222222";
            var orphanId = "99999999-9999-9999-9999-999999999999";

            // Pre-seed state with both the active rule and an orphaned rule
            var initialState = new DroverStateManifest
            {
                WorkspaceKey = "sub/rg/ws",
                Resources =
                [
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = ruleId, DisplayName = "Synced Rule" },
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = orphanId, DisplayName = "Orphan Rule" }
                ]
            };
            ReconciliationEngine.SaveState(stateFile, initialState);

            var handler = new StubHandler((req, _) =>
            {
                var path = req.RequestUri!.AbsolutePath;
                if (req.Method == HttpMethod.Get && path.EndsWith("/alertRules"))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent($$"""
                            {
                              "value": [
                                {
                                  "name": "{{ruleId}}",
                                  "kind": "Scheduled",
                                  "properties": {
                                    "displayName": "Synced Rule",
                                    "description": "",
                                    "severity": "Medium",
                                    "enabled": true,
                                    "query": "SecurityEvent | take 1",
                                    "queryFrequency": "PT1H",
                                    "queryPeriod": "PT1H",
                                    "triggerOperator": "GreaterThan",
                                    "triggerThreshold": 0,
                                    "suppressionDuration": "PT5H",
                                    "suppressionEnabled": false,
                                    "eventGroupingSettings": { "aggregationKind": "SingleAlert" },
                                    "incidentConfiguration": {
                                      "createIncident": true,
                                      "groupingConfiguration": {
                                        "enabled": false,
                                        "reopenClosedIncident": false,
                                        "lookbackDuration": "PT5H",
                                        "matchingMethod": "AllEntities"
                                      }
                                    }
                                  }
                                }
                              ]
                            }
                            """, Encoding.UTF8, "application/json")
                    };
                }

                if (req.Method == HttpMethod.Put && path.Contains("/alertRules/"))
                {
                    putIds.Add(path.Split('/')[^1]);
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
                }

                if (req.Method == HttpMethod.Delete && path.Contains("/alertRules/"))
                {
                    deletedIds.Add(path.Split('/')[^1]);
                    return new HttpResponseMessage(HttpStatusCode.OK);
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"value\":[]}", Encoding.UTF8, "application/json")
                };
            });

            using var http = new HttpClient(handler);
            var target = new SentinelWorkspaceTarget { SubscriptionId = "sub", ResourceGroupName = "rg", WorkspaceName = "ws" };
            using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http, new SentinelClientOptions { ArmWriteRequestsPerMinute = 0 });

            var bundle = new DroverBundle
            {
                Name = "sync-test",
                AnalyticRules =
                [
                    new AnalyticRuleDefinition
                    {
                        Id = ruleId,
                        DisplayName = "Synced Rule",
                        Query = "SecurityEvent | take 1"
                    }
                ]
            };

            var orch = new BundleOrchestrator();
            var summary = await orch.DeployBundleAsync(bundle, client, new DeployOptions
            {
                Force = false,
                Prune = true,
                StatePath = stateFile
            });

            Assert.True(summary.AllSucceeded);
            Assert.Empty(putIds); // Unchanged rule was skipped!
            Assert.Single(deletedIds);
            Assert.Equal(orphanId, deletedIds[0]); // Orphan rule was pruned!
        }
        finally
        {
            if (File.Exists(stateFile)) File.Delete(stateFile);
        }
    }

    [Fact]
    public async Task RichFieldAndKqlDiffsPopulatePlansDriftMarkdownAndRedactedHtml()
    {
        var live = new AnalyticRuleDefinition
        {
            Id = "33333333-3333-3333-3333-333333333333",
            DisplayName = "Brute Force Rule",
            Severity = "Medium",
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            Tactics = ["InitialAccess"],
            Query = "SecurityEvent\n| where EventID == 4625\n| summarize count() by Account"
        };
        var desired = new AnalyticRuleDefinition
        {
            Id = live.Id,
            DisplayName = "Brute Force Rule",
            Severity = "High",
            QueryFrequency = "PT15M",
            QueryPeriod = "PT1H",
            Tactics = ["InitialAccess", "CredentialAccess"],
            Query = "SecurityEvent\n| where EventID in (4625, 4624)\n| summarize count() by Account"
        };

        var diff = ReconciliationEngine.DiffAnalyticRule(live, desired);
        Assert.Equal(PlanOperation.Update, diff.Operation);
        Assert.NotNull(diff.Changes);
        Assert.Contains(diff.Changes!, c => c.Field == "severity" && c.Before == "Medium" && c.After == "High");
        Assert.Contains(diff.Changes!, c => c.Field == "queryFrequency" && c.Before == "PT1H" && c.After == "PT15M");
        Assert.Contains(diff.Changes!, c => c.Field == "tactics" && c.After!.Contains("CredentialAccess"));
        var qDiff = Assert.Single(diff.Changes!, c => c.Field == "query");
        Assert.NotNull(qDiff.UnifiedDiff);
        Assert.Contains("- | where EventID == 4625", qDiff.UnifiedDiff);
        Assert.Contains("+ | where EventID in (4625, 4624)", qDiff.UnifiedDiff);

        // Verify drift, markdown, HTML (including RedactKql), and signed-plan round-trip
        var client = new InMemorySentinelClient();
        client.AnalyticRules.Add(live);
        var bundle = new DroverBundle { Name = "diff-pack", AnalyticRules = [desired] };
        var plan = await new BundleOrchestrator().BuildPlanAsync(bundle, client);
        var planItem = Assert.Single(plan.Items);
        Assert.NotNull(planItem.Changes);
        Assert.Equal(4, planItem.Changes!.Count);

        var md = Drover.Core.AzureDevOps.AzureDevOpsReporter.RenderPlanMarkdown(plan);
        Assert.Contains("Field and KQL diffs", md);
        Assert.Contains("```diff", md);
        Assert.Contains("- | where EventID == 4625", md);

        var html = Drover.Core.Reporting.HtmlReportRenderer.RenderPlanReport(bundle, plan, "drover.yaml", new() { RedactKql = true });
        Assert.Contains("[REDACTED KQL diff]", html);
        Assert.DoesNotContain("4625", html);

        var drift = await DriftService.DetectAsync(bundle, client, new DriftOptions());
        var driftItem = Assert.Single(drift.Items);
        Assert.NotNull(driftItem.Changes);
        Assert.Contains(driftItem.Changes!, c => c.Field == "query" && c.UnifiedDiff!.Contains("+ | where EventID in (4625, 4624)"));
        Assert.Contains("Field and KQL diffs", DriftService.RenderMarkdown(drift));

        var planFile = Path.Combine(Path.GetTempPath(), $"drover-diff-plan-{Guid.NewGuid():N}.json");
        try
        {
            ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, ReconciliationEngine.BuildWorkspaceKey(client.Target), planFile, hmacSecret: "k1");
            var verified = ReconciliationEngine.LoadAndVerifySignedPlan(planFile, ReconciliationEngine.BuildWorkspaceKey(client.Target), hmacSecret: "k1");
            Assert.Equal(4, verified.Plan.Items[0].Changes!.Count);
        }
        finally { if (File.Exists(planFile)) File.Delete(planFile); }
    }

    /// <summary>A rule pack has its rules switched off, so importing it again must not quietly switch off what the SOC has switched on.</summary>
    [Theory]
    [InlineData("", 6, true, "old")]
    [InlineData("yes", 0, false, "new")]
    [InlineData("disable", 0, false, "new")]
    [InlineData("skip-existing-enabled", 0, true, "old")]
    [InlineData("keep-enabled", 0, true, "new")]
    [InlineData("dry-run", 0, true, "old")]
    public async Task ImportingAgain_DoesNotSwitchOffLiveRules_UnlessAsked(string option, int exit, bool enabled, string query)
    {
        const string id = "11111111-1111-4111-8111-111111111111";
        var client = new InMemorySentinelClient();
        await client.UpsertAnalyticRuleAsync(new() { Id = id, DisplayName = "R", Query = "old", Enabled = true }); client.WriteCalls.Clear();
        var bundle = new DroverBundle { Name = "pack", AnalyticRules = [new() { Id = id, DisplayName = "R", Query = "new", Enabled = false }, new() { Id = id.Replace('1', '2'), DisplayName = "S", Query = "new", Enabled = false }] };
        var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["skip-validation"] = "true" }; if (option.Length > 0) opts[option] = "true";
        var errors = new StringWriter();
        Assert.Equal(exit, await Drover.Cli.Program.ExecuteDeployWithClientAsync(bundle, client, "drover.yaml", opts,
            new DeployOptions { DryRun = option == "dry-run", SkipExistingEnabledAnalyticRules = option == "skip-existing-enabled" }, default, null, new StringWriter(), errors));
        var live = client.AnalyticRules.Single(r => r.Id == id);
        Assert.Equal((enabled, query), (live.Enabled, live.Query));
        // Nothing at all is written while it waits for an answer
        Assert.Equal(exit == 6 || option == "dry-run" ? 1 : 2, client.AnalyticRules.Count);
        if (option is "" or "dry-run") { Assert.Contains("1 live rule(s) would be switched off: R", errors.ToString()); Assert.Contains("--keep-enabled", errors.ToString()); }
        else Assert.DoesNotContain("switched off", errors.ToString());
    }

    /// <summary>Only the rule that is live itself stays on, not a copy of it or one with the same title.</summary>
    [Fact]
    public async Task KeepEnabled_GoesByTheDeployedRule_AndItsPlanCanBeApplied()
    {
        const string id = "11111111-1111-4111-8111-111111111111"; var copy = id.Replace('1', '2'); var client = new InMemorySentinelClient();
        await client.UpsertAnalyticRuleAsync(new() { Id = id, DisplayName = "R", Query = "old", Enabled = true });
        await client.UpsertAnalyticRuleAsync(new() { DisplayName = "S", Query = "old", Enabled = true });
        DroverBundle Pack() => new() { Name = "pack", AnalyticRules = [new() { Id = id, DisplayName = "R", Query = "new", Enabled = false }, new() { Id = copy, DisplayName = "S", AlertRuleTemplateName = id, Query = "new", Enabled = false }] };
        var file = Path.Combine(Path.GetTempPath(), $"drover-keep-{Guid.NewGuid():N}.json");
        try
        {
            var planned = Pack(); await BundleOrchestrator.KeepEnabledAsync(planned, client);
            Assert.Equal([true, false], planned.AnalyticRules.Select(r => r.Enabled));
            ReconciliationEngine.SaveSignedPlan(await new BundleOrchestrator().BuildPlanAsync(planned, client), "pack", ReconciliationEngine.BuildWorkspaceKey(client.Target), file, content: planned);
            var output = new StringWriter();
            Assert.Equal(0, await Drover.Cli.Program.ExecuteDeployWithClientAsync(Pack(), client, "drover.yaml", new(StringComparer.OrdinalIgnoreCase) { ["keep-enabled"] = "true", ["plan-in"] = file, ["skip-validation"] = "true" }, new(), default, null, output, new StringWriter()));
            Assert.True(client.AnalyticRules.Single(r => r.Id == id) is { Enabled: true, Query: "new" });
        }
        finally { File.Delete(file); }

        // What was switched off on purpose is reported as that
        var said = new StringWriter();
        await Drover.Cli.Program.ExecuteDeployWithClientAsync(Pack(), client, "drover.yaml", new(StringComparer.OrdinalIgnoreCase) { ["yes"] = "true", ["skip-validation"] = "true" }, new(), default, null, said, new StringWriter());
        Assert.Matches(@"R -> Upserted \(switched off", said.ToString());
        Assert.Contains("would be switched off: R", Drover.Core.AzureDevOps.AzureDevOpsReporter.RenderPlanMarkdown(new() { Items = [new("AnalyticRule", id, "R", PlanOperation.Update, "Changed", null, [new("enabled", "true", "false")])] }));
    }

    [Fact]
    public async Task ApplyDefaultsToSafeDryRunOnDestructiveChangesUnlessConfirmedWithYesOrSignedPlan()
    {
        var client = new InMemorySentinelClient();
        await client.UpsertWatchlistAsync(new() { Alias = "Vip", DisplayName = "VIP", ItemsSearchKey = "User", Items = [new() { ["User"] = "a", ["Mail"] = "a@example.com" }] });
        client.WriteCalls.Clear();

        // The search key of a watchlist cannot change, so this one is replaced (deleted and created again)
        var bundle = new DroverBundle
        {
            Name = "safe-apply-test",
            Watchlists = [new() { Alias = "Vip", DisplayName = "VIP", ItemsSearchKey = "Mail", Items = [new() { ["User"] = "a", ["Mail"] = "a@example.com" }] }]
        };

        // 1. Live apply without --yes or --plan-in defaults to dry-run preview and returns exit code 6
        var exitBlocked = await Drover.Cli.Program.ExecuteDeployWithClientAsync(
            bundle, client, "drover.yaml", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            new DeployOptions { DryRun = false }, default);
        Assert.Equal(Drover.Cli.Program.ExitConfirmationRequired, exitBlocked);
        Assert.Empty(client.WriteCalls);
        Assert.Equal("User", client.Watchlists[0].ItemsSearchKey);

        // 2. Live apply with a verified --plan-in proceeds without needing --yes
        var planFile = Path.Combine(Path.GetTempPath(), $"drover-approved-{Guid.NewGuid():N}.json");
        try
        {
            var plan = await new BundleOrchestrator().BuildPlanAsync(bundle, client);
            Assert.True(plan.HasDestructiveChanges);
            ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, ReconciliationEngine.BuildWorkspaceKey(client.Target), planFile, content: bundle);

            var exitWithPlan = await Drover.Cli.Program.ExecuteDeployWithClientAsync(
                bundle, client, "drover.yaml",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["plan-in"] = planFile },
                new DeployOptions { DryRun = false }, default);
            Assert.Equal(0, exitWithPlan);
            Assert.Equal("Mail", client.Watchlists[0].ItemsSearchKey);
        }
        finally { if (File.Exists(planFile)) File.Delete(planFile); }

        // 3. Exchange --prune --prune-unmanaged without --yes is also blocked safely
        var exClient = new InMemoryExchangeOnlineClient("contoso.onmicrosoft.com");
        exClient.BlockedItems.Add(new() { Identity = "u-1", Value = "manual.example.org", ListType = "Sender" });
        var exEntries = new List<ExchangeBlockEntry> { new() { Value = "managed.example.com", ListType = "Sender" } };
        var exBlocked = await Drover.Cli.Program.RunExchangeApplyCoreAsync(
            exEntries, exClient, "domains.txt",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            new ExchangeSyncOptions { DryRun = false, Prune = true, PruneUnmanaged = true }, default);
        Assert.Equal(Drover.Cli.Program.ExitConfirmationRequired, exBlocked);
        Assert.Empty(exClient.WriteCalls);

        // 4. With --yes it executes cleanly
        var exApproved = await Drover.Cli.Program.RunExchangeApplyCoreAsync(
            exEntries, exClient, "domains.txt",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["yes"] = "true" },
            new ExchangeSyncOptions { DryRun = false, Prune = true, PruneUnmanaged = true }, default);
        Assert.Equal(0, exApproved);
        Assert.Contains("Remove:Sender:manual.example.org", exClient.WriteCalls);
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
