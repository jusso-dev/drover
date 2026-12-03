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

    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
