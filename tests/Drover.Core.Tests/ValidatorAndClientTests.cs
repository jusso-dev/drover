using System.Net;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ValidatorAndClientTests
{
    [Fact]
    public void ValidatorCatchesFrequencyExceedingPeriodAndBrokenKql()
    {
        var rule = new AnalyticRuleDefinition
        {
            DisplayName = "Broken Rule",
            Severity = "High",
            Query = "SecurityEvent | where (EventID == 4625",
            QueryFrequency = "PT2H",
            QueryPeriod = "PT1H"
        };

        var report = new ContentValidator().ValidateAnalyticRule(rule);
        Assert.False(report.IsValid);
        Assert.Contains(report.Issues, i => i.Code == "DR-AR-013");
        Assert.Contains(report.Issues, i => i.Code == "DR-KQL-002");
    }

    [Fact]
    public void ValidatorAcceptsExamplesBundleWithZeroErrors()
    {
        var examplesManifest = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));
        Assert.True(File.Exists(examplesManifest), $"Expected examples manifest at {examplesManifest}");

        var orchestrator = new BundleOrchestrator();
        var bundle = orchestrator.LoadBundleFromManifest(examplesManifest);
        var report = new ContentValidator().ValidateBundle(bundle);

        Assert.True(report.IsValid, string.Join("; ", report.Issues.Where(i => i.Severity == ValidationSeverity.Error).Select(i => i.Message)));
        Assert.True(bundle.AnalyticRules.Count >= 3); // native + sigma + yara
        Assert.Single(bundle.HuntingQueries);
        Assert.True(bundle.ThreatIntelIndicators.Count >= 7); // csv + txt + yara extracted hash
        Assert.Single(bundle.Watchlists);
        Assert.Single(bundle.AutomationRules);
        Assert.Single(bundle.Workbooks);
        Assert.Single(bundle.Parsers);
    }

    [Fact]
    public async Task SentinelRestClientBatchesThreatIntelAndRetriesOn429()
    {
        var calls = 0;
        var uploadBatches = new List<string>();

        var handler = new StubHttpMessageHandler((req, body) =>
        {
            calls++;
            if (calls == 1)
            {
                var throttled = new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent("{\"error\":\"throttled\"}")
                };
                throttled.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromMilliseconds(10));
                return throttled;
            }

            if (req.RequestUri!.AbsolutePath.Contains("threat-intelligence-stix-objects:upload"))
            {
                uploadBatches.Add(body ?? string.Empty);
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget
        {
            SubscriptionId = "00000000-0000-0000-0000-000000000001",
            ResourceGroupName = "rg-test",
            WorkspaceName = "ws-test",
            WorkspaceId = "11111111-1111-1111-1111-111111111111"
        };

        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("fake-token"), http);

        var indicators = Enumerable.Range(1, 150)
            .Select(i => new ThreatIntelIndicator
            {
                RawValue = $"198.51.100.{i % 250}",
                Pattern = $"[ipv4-addr:value = '198.51.100.{i}']",
                Name = $"IP {i}"
            })
            .ToList();

        var uploaded = await client.UploadThreatIntelIndicatorsAsync(indicators, "TestFeed");

        Assert.Equal(150, uploaded);
        Assert.Equal(2, uploadBatches.Count); // 100 + 50
        Assert.Equal(3, calls); // 1st attempt 429 + 2 successful batch calls
    }

    [Fact]
    public async Task OrchestratorBuildsDriftPlanAndExportsBundle()
    {
        var handler = new StubHttpMessageHandler((req, _) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            string json = "{\"value\":[]}";
            if (req.Method == HttpMethod.Get && path.EndsWith("/alertRules"))
            {
                json = """
                    {
                      "value": [
                        {
                          "name": "7a11b2c3-4d5e-4f6a-8b9c-0d1e2f3a4b5c",
                          "kind": "Scheduled",
                          "properties": {
                            "displayName": "Entra ID Impossible Travel High-Risk Sign-In",
                            "severity": "Medium",
                            "enabled": true,
                            "query": "SigninLogs | take 1",
                            "queryFrequency": "PT1H",
                            "queryPeriod": "PT1H"
                          }
                        }
                      ]
                    }
                    """;
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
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

        var examplesManifest = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));
        var orchestrator = new BundleOrchestrator();
        var bundle = orchestrator.LoadBundleFromManifest(examplesManifest);

        var plan = await orchestrator.BuildPlanAsync(bundle, client);
        Assert.False(plan.OfflineMode);
        Assert.Contains(plan.Items, i => i.ResourceType == "AnalyticRule" && i.Operation == PlanOperation.Update);
        Assert.Contains(plan.Items, i => i.ResourceType == "ThreatIntel" && i.Operation == PlanOperation.Upload);

        var tempOut = Path.Combine(Path.GetTempPath(), $"drover-export-test-{Guid.NewGuid():N}");
        try
        {
            var exportedManifest = await orchestrator.ExportWorkspaceBundleAsync(client, tempOut);
            Assert.True(File.Exists(exportedManifest));
            Assert.NotEmpty(Directory.GetFiles(Path.Combine(tempOut, "analytic-rules"), "*.yaml"));
        }
        finally
        {
            if (Directory.Exists(tempOut)) Directory.Delete(tempOut, true);
        }
    }

    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
