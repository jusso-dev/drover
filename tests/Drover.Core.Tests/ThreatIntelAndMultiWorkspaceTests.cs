using System.Net;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ThreatIntelAndMultiWorkspaceTests
{
    [Fact]
    public async Task TaxiiClientPullsPaginatedCollectionAndPreservesCreatedAndMarkingRefs()
    {
        var pageCalls = 0;
        var handler = new StubHandler((req, _) =>
        {
            pageCalls++;
            if (pageCalls == 1)
            {
                return JsonResp("""
                    {
                      "more": true,
                      "next": "cursor-2",
                      "objects": [
                        {
                          "type": "indicator",
                          "id": "indicator--11111111-1111-1111-1111-111111111111",
                          "created": "2025-06-15T10:00:00Z",
                          "modified": "2025-06-16T12:00:00Z",
                          "name": "APT29 C2 IP",
                          "pattern": "[ipv4-addr:value = '198.51.100.42']",
                          "pattern_type": "stix",
                          "object_marking_refs": [
                            "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8"
                          ]
                        }
                      ]
                    }
                    """);
            }

            Assert.Contains("next=cursor-2", req.RequestUri!.Query);
            return JsonResp("""
                {
                  "more": false,
                  "objects": [
                    {
                      "type": "indicator",
                      "id": "indicator--22222222-2222-2222-2222-222222222222",
                      "created": "2025-07-01T00:00:00Z",
                      "name": "APT29 Domain",
                      "pattern": "[domain-name:value = 'evil.example.com']",
                      "pattern_type": "stix"
                    }
                  ]
                }
                """);
        });

        using var http = new HttpClient(handler);
        using var taxii = new TaxiiClient(http);

        var indicators = await taxii.PullCollectionAsync(
            new ThreatIntelSourceConfig
            {
                Type = "Taxii",
                CollectionUrl = "https://taxii.example.org/api2/collections/col-1"
            },
            new ThreatIntelParseOptions { Source = "TaxiiFeed", FeedName = "apt29" });

        Assert.Equal(2, pageCalls);
        Assert.Equal(2, indicators.Count);
        Assert.Equal(DateTimeOffset.Parse("2025-06-15T10:00:00Z"), indicators[0].Created);
        Assert.Equal("TLP:RED", indicators[0].TlpLevel);
        Assert.Contains("marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8", indicators[0].ObjectMarkingRefs);
    }

    [Fact]
    public void MispParserExtractsNestedObjectAttributes()
    {
        var mispJson = """
            {
              "Event": {
                "info": "Ransomware Dropper Campaign",
                "Attribute": [
                  { "type": "ip-dst", "value": "203.0.113.99", "to_ids": true }
                ],
                "Object": [
                  {
                    "name": "file",
                    "Attribute": [
                      { "type": "sha256", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "to_ids": true },
                      { "type": "domain", "value": "nested-object.evil.test", "to_ids": true }
                    ]
                  }
                ]
              }
            }
            """;

        var parsed = new ThreatIntelParser().ParseContent(mispJson, "Misp");
        Assert.Equal(3, parsed.Count);
        Assert.Contains(parsed, i => i.IndicatorKind == "ipv4" && i.RawValue == "203.0.113.99");
        Assert.Contains(parsed, i => i.IndicatorKind == "sha256");
        Assert.Contains(parsed, i => i.IndicatorKind == "domain" && i.RawValue == "nested-object.evil.test");
    }

    [Fact]
    public void FeedDiffRevocationAndHtmlTlpRedactionWorkCorrectly()
    {
        var state = new DroverStateManifest();
        state.ThreatIntelFeeds["c2-feed"] =
        [
            "[ipv4-addr:value = '198.51.100.1']",
            "[ipv4-addr:value = '198.51.100.2']"
        ];

        var current = new List<ThreatIntelIndicator>
        {
            new()
            {
                FeedName = "c2-feed",
                RawValue = "198.51.100.1",
                Pattern = "[ipv4-addr:value = '198.51.100.1']",
                TlpLevel = "TLP:RED",
                IndicatorKind = "ipv4"
            },
            new()
            {
                FeedName = "c2-feed",
                RawValue = "clear.example.com",
                Pattern = "[domain-name:value = 'clear.example.com']",
                TlpLevel = "TLP:CLEAR",
                IndicatorKind = "domain"
            }
        };

        var revocations = BundleOrchestrator.BuildFeedRevocations(current, state);
        var rev = Assert.Single(revocations);
        Assert.True(rev.Revoked);
        Assert.Equal("[ipv4-addr:value = '198.51.100.2']", rev.Pattern);

        // Verify HtmlReportRenderer redacts TLP:RED IOC values while preserving TLP:CLEAR
        var bundle = new DroverBundle
        {
            Name = "tlp-test",
            ThreatIntelIndicators = current
        };
        var report = new ValidationReport();
        var redactedHtml = HtmlReportRenderer.RenderValidationReport(
            bundle, report, "drover.yaml", new HtmlReportOptions { RedactThreatIntel = true, RedactKql = true });

        Assert.DoesNotContain("198.51.100.1", redactedHtml);
        Assert.Contains("[REDACTED — TLP:RED]", redactedHtml);
        Assert.Contains("clear.example.com", redactedHtml);
    }

    [Fact]
    public async Task MultiWorkspaceCanaryAbortsFanOutOnFailureAndEnforcesBlastRadiusGuardrail()
    {
        var deployedWorkspaces = new List<string>();
        var manifest = new DroverManifest
        {
            Name = "mssp-pack"
        };

        var targets = new List<WorkspaceTargetConfig>
        {
            new() { Name = "tenant-canary", SubscriptionId = "s1", ResourceGroupName = "rg1", WorkspaceName = "ws-canary", Canary = true },
            new() { Name = "tenant-prod-1", SubscriptionId = "s2", ResourceGroupName = "rg2", WorkspaceName = "ws-prod-1" },
            new() { Name = "tenant-prod-2", SubscriptionId = "s3", ResourceGroupName = "rg3", WorkspaceName = "ws-prod-2" }
        };

        var multi = new MultiWorkspaceOrchestrator();

        // Canary fails RBAC preflight -> remaining tenants must NOT be touched!
        var outcomes = await multi.ExecuteFleetAsync(
            manifest,
            Directory.GetCurrentDirectory(),
            targets,
            wsTarget =>
            {
                deployedWorkspaces.Add(wsTarget.WorkspaceName);
                var handler = new StubHandler((req, _) =>
                {
                    if (req.RequestUri!.AbsolutePath.EndsWith("/permissions"))
                    {
                        // Canary has read-only permissions (no write!) -> fails RBAC preflight
                        return JsonResp("""{"value":[{"actions":["Microsoft.SecurityInsights/*/read"],"notActions":[]}]}""");
                    }
                    return JsonResp("{\"value\":[]}");
                });
                return new SentinelRestClient(wsTarget, new StaticAccessTokenProvider("tok"), new HttpClient(handler), new SentinelClientOptions { ArmWriteRequestsPerMinute = 0 });
            },
            planOnly: false,
            deployOptions: new DeployOptions { DryRun = true },
            canaryWorkspace: "ws-canary",
            checkRbac: true);

        Assert.Equal(3, outcomes.Count);
        Assert.Single(deployedWorkspaces); // Only canary was contacted!
        Assert.Equal("ws-canary", deployedWorkspaces[0]);
        Assert.False(outcomes[0].Succeeded);
        Assert.Contains("RBAC preflight failed", outcomes[0].ErrorMessage);
        Assert.Contains("Aborted: canary", outcomes[1].ErrorMessage);

        // Verify consolidated multi-workspace HTML executive report renders cleanly
        var html = HtmlReportRenderer.RenderMultiWorkspaceReport("mssp-pack", outcomes, isPlanOnly: false);
        Assert.Contains("Drover Fleet Rollout", html);
        Assert.Contains("ws-canary", html);
        Assert.Contains("ws-prod-1", html);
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
