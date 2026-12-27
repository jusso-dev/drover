using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ContentHubLifecycleTests
{
    private static SentinelWorkspaceTarget CreateTarget() => new()
    {
        SubscriptionId = "sub-123",
        ResourceGroupName = "rg-secops",
        WorkspaceName = "law-sentinel",
        Location = "australiaeast"
    };

    private static SentinelClientOptions FastOptions() => new()
    {
        MaxRetries = 1,
        BaseRetryDelay = TimeSpan.FromMilliseconds(5),
        LroPollInterval = TimeSpan.FromMilliseconds(5),
        LroTimeout = TimeSpan.FromSeconds(5),
        ArmWriteRequestsPerMinute = 0,
        ThreatIntelRequestsPerMinute = 0
    };

    [Fact]
    public async Task ResolvesPackageByContentIdAndDeploysPackagedContentViaArmDeploymentWithLro()
    {
        var armDeployCalled = false;
        var lroPolled = false;
        JsonObject? capturedDeployBody = null;

        var handler = new StubHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Get && path.EndsWith("/contentProductPackages/azuresentinel.entra-solution"))
            {
                // Simulate product ARM resource name != contentId
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/contentProductPackages"))
            {
                return JsonResp("""
                    {
                      "value": [
                        {
                          "name": "prod-entra-guid-01",
                          "properties": {
                            "contentId": "azuresentinel.entra-solution",
                            "version": "3.2.0",
                            "displayName": "Microsoft Entra ID"
                          }
                        }
                      ]
                    }
                    """);
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/contentProductPackages/prod-entra-guid-01"))
            {
                return JsonResp("""
                    {
                      "name": "prod-entra-guid-01",
                      "properties": {
                        "contentId": "azuresentinel.entra-solution",
                        "version": "3.2.0",
                        "displayName": "Microsoft Entra ID",
                        "packagedContent": {
                          "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
                          "contentVersion": "1.0.0.0",
                          "parameters": {
                            "workspace": { "type": "string" },
                            "workspace-location": { "type": "string" }
                          },
                          "resources": []
                        }
                      }
                    }
                    """);
            }

            if (req.Method == HttpMethod.Put && path.Contains("/providers/Microsoft.Resources/deployments/drover-ch-"))
            {
                armDeployCalled = true;
                capturedDeployBody = JsonNode.Parse(body!) as JsonObject;
                var resp = new HttpResponseMessage(HttpStatusCode.Accepted)
                {
                    Content = new StringContent("{\"status\":\"Running\"}", Encoding.UTF8, "application/json")
                };
                resp.Headers.Add("Azure-AsyncOperation", "https://management.azure.com/deployments/lro-op-1");
                return resp;
            }

            if (req.Method == HttpMethod.Get && path == "/deployments/lro-op-1")
            {
                lroPolled = true;
                return JsonResp("{\"status\":\"Succeeded\"}");
            }

            throw new InvalidOperationException($"Unexpected request: {req.Method} {req.RequestUri}");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        await client.InstallContentHubSolutionAsync("azuresentinel.entra-solution");

        Assert.True(armDeployCalled);
        Assert.True(lroPolled);
        var deployProps = capturedDeployBody?["properties"] as JsonObject;
        Assert.Equal("Incremental", deployProps?["mode"]?.GetValue<string>());
        var deployParams = deployProps?["parameters"] as JsonObject;
        Assert.Equal("law-sentinel", (deployParams?["workspace"] as JsonObject)?["value"]?.GetValue<string>());
        Assert.Equal("australiaeast", (deployParams?["workspace-location"] as JsonObject)?["value"]?.GetValue<string>());
    }

    [Fact]
    public async Task TemplateRules_AreNeverSwitchedOffOrDuplicated()
    {
        static ContentTemplateInfo Template(string id, string name) => new()
        {
            Name = id, ContentId = id, DisplayName = name, ContentKind = "AnalyticsRule", Version = "1.0.0", PackageId = "pack.a",
            RawMainTemplateJson = """{"resources":[{"type":"Microsoft.SecurityInsights/AlertRuleTemplates","kind":"Scheduled","properties":{"displayName":"NAME","severity":"Low","query":"T"}}]}""".Replace("NAME", name)
        };
        var client = new InMemorySentinelClient("sub", "rg", "ws");
        client.Templates.Add(Template("t1", "Odd logon"));
        client.Templates.Add(Template("t2", "Odd process"));
        client.AnalyticRules.Add(new() { Id = "bbbbbbbb-1111-4111-8111-111111111111", DisplayName = "Made in the portal", Enabled = true, Query = "T", AlertRuleTemplateName = "t2" });
        var hub = new ContentHubService(client);
        var spec = new ContentHubSolutionSpec { ContentId = "pack.a", DeployAnalyticRuleTemplates = true };

        var first = await hub.DeployTemplateRulesAsync(spec);
        Assert.Equal(["Upserted", "Skipped"], first.Select(r => r.Action));
        Assert.Equal(2, client.AnalyticRules.Count);
        var created = client.AnalyticRules.Single(r => r.AlertRuleTemplateName == "t1");
        Assert.False(created.Enabled);

        // Someone switches it on, then the solution is updated with the default setting
        created.Enabled = true;
        await hub.DeployTemplateRulesAsync(spec);
        Assert.Equal(2, client.AnalyticRules.Count);
        Assert.All(client.AnalyticRules, r => Assert.True(r.Enabled));
    }

    [Fact]
    public void EvaluatesArmTemplateExpressionsAndRejectsUnresolvedExpressions()
    {
        var validTemplate = new ContentTemplateInfo
        {
            Name = "tpl-1",
            ContentId = "entra-risky-login-tpl",
            DisplayName = "Risky Login",
            ContentKind = "AnalyticsRule",
            Version = "2.1.0",
            PackageId = "azuresentinel.entra-solution",
            RawMainTemplateJson = """
                {
                  "parameters": {
                    "workspace": { "type": "string", "defaultValue": "default-ws" },
                    "rulePrefix": { "type": "string", "defaultValue": "[Entra]" }
                  },
                  "variables": {
                    "ruleTitle": "[concat(parameters('rulePrefix'), ' Risky Sign-In')]",
                    "sev": "High"
                  },
                  "resources": [
                    {
                      "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                      "kind": "Scheduled",
                      "properties": {
                        "displayName": "[variables('ruleTitle')]",
                        "severity": "[variables('sev')]",
                        "query": "SigninLogs | where RiskLevelDuringSignIn == 'high'",
                        "queryFrequency": "PT1H",
                        "queryPeriod": "PT1H",
                        "triggerOperator": "GreaterThan",
                        "triggerThreshold": 0
                      }
                    }
                  ]
                }
                """
        };

        var spec = new ContentHubSolutionSpec
        {
            ContentId = "azuresentinel.entra-solution",
            DeployAnalyticRuleTemplates = true,
            EnableDeployedRules = true
        };

        var rule = ContentHubService.ExtractRuleFromMainTemplate(validTemplate, spec, CreateTarget());
        Assert.NotNull(rule);
        Assert.Equal("[Entra] Risky Sign-In", rule!.DisplayName);
        Assert.Equal("High", rule.Severity);
        Assert.Equal("2.1.0", rule.TemplateVersion);
        Assert.Equal("entra-risky-login-tpl", rule.AlertRuleTemplateName);

        // Now verify unresolved ARM expression is rejected cleanly instead of silently deploying raw "[variables('missing')]"
        var badTemplate = new ContentTemplateInfo
        {
            Name = "tpl-bad",
            ContentId = "bad-tpl",
            ContentKind = "AnalyticsRule",
            Version = "1.0.0",
            RawMainTemplateJson = """
                {
                  "resources": [
                    {
                      "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                      "kind": "Scheduled",
                      "properties": {
                        "displayName": "[variables('nonExistentVar')]",
                        "query": "SigninLogs | take 1"
                      }
                    }
                  ]
                }
                """
        };

        var ex = Assert.Throws<InvalidOperationException>(() =>
            ContentHubService.ExtractRuleFromMainTemplate(badTemplate, spec, CreateTarget()));
        Assert.Contains("nonExistentVar", ex.Message);
    }

    [Fact]
    public async Task DetectsContentHubTemplateVersionDrift()
    {
        var handler = new StubHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/contentTemplates"))
            {
                return JsonResp("""
                    {
                      "value": [
                        {
                          "name": "tpl-1",
                          "properties": {
                            "contentId": "entra-risky-login-tpl",
                            "displayName": "Risky Sign-In",
                            "contentKind": "AnalyticsRule",
                            "version": "2.3.0",
                            "packageId": "azuresentinel.entra-solution"
                          }
                        }
                      ]
                    }
                    """);
            }
            return JsonResp("{\"value\":[]}");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());
        var hubService = new ContentHubService(client);

        var deployedRules = new List<AnalyticRuleDefinition>
        {
            new()
            {
                Id = "rule-guid-1",
                DisplayName = "Risky Sign-In",
                AlertRuleTemplateName = "entra-risky-login-tpl",
                TemplateVersion = "2.0.0"
            }
        };

        var drift = await hubService.DetectTemplateDriftAsync(deployedRules);
        Assert.Single(drift);
        Assert.Equal("ContentHubTemplateDrift", drift[0].ResourceType);
        Assert.Equal(PlanOperation.Update, drift[0].Operation);
        Assert.Contains("v2.0.0 -> catalog v2.3.0", drift[0].Reason);
    }

    private static HttpResponseMessage JsonResp(string json) => new(HttpStatusCode.OK)
    {
        Content = new StringContent(json, Encoding.UTF8, "application/json")
    };

    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
