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

    [Fact]
    public void StixPatternValidatorAcceptsValidPatternsAndRejectsSyntaxAndSemanticErrors()
    {
        var validPatterns = new[]
        {
            "[ipv4-addr:value = '198.51.100.42']",
            "[ipv4-addr:value = '198.51.100.0/24']",
            "[ipv6-addr:value = '2001:db8::1']",
            "[ipv6-addr:value = '2001:db8::/32']",
            "[domain-name:value = 'evil.example.org']",
            "[domain-name:value = '_dmarc.example.org']",
            "[url:value = 'https://cdn.example.org/stage2.bin?a=1']",
            "[email-addr:value = 'phish@evil.example.org']",
            "[file:hashes.'MD5' = '44d88612fea8a8f36de82e1278abb02f']",
            "[file:hashes.'SHA-1' = '3395856ce81f2b7382dee72602f798b642f14140']",
            "[file:hashes.'SHA-256' = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']",
            "[ipv4-addr:value = '198.51.100.1' OR ipv4-addr:value IN ('198.51.100.2', '198.51.100.3')]",
            "([file:name = 'dropper.exe'] FOLLOWEDBY [network-traffic:dst_port = 443]) WITHIN 300 SECONDS",
            "[file:name = 'O\\'Reilly\\\\dropper.exe'] REPEATS 3 TIMES START t'2026-01-01T00:00:00Z' STOP t'2026-01-02T00:00:00Z'",
            "[url:value MATCHES '^https://[a-z]+\\\\.example\\\\.org/.*$']",
            "[windows-registry-key:values[*].data = 'powershell.exe']"
        };
        foreach (var pat in validPatterns)
        {
            var res = StixPatternValidator.Validate(pat);
            Assert.True(res.IsValid, $"Expected valid STIX pattern '{pat}', got: {res.ErrorMessage}");
        }

        var syntaxErrors = new[]
        {
            "",
            "198.51.100.42",
            "[ipv4-addr:value = '198.51.100.42'",
            "[ipv4-addr:value = 'unterminated]",
            "[ipv4-addr = '198.51.100.42']",
            "[ipv4-addr:value == '198.51.100.42']",
            "[ipv4-addr:value IN ()]",
            "[ipv4-addr:value = '198.51.100.42'] trailing",
            "[ipv4-addr:value = '198.51.100.42'] WITHIN 10 MINUTES",
            "[ipv4-addr:value = '198.51.100.42'] START t'not-a-timestamp' STOP t'2026-01-01T00:00:00Z'"
        };
        foreach (var pat in syntaxErrors)
        {
            var res = StixPatternValidator.Validate(pat);
            Assert.False(res.IsValid, $"Expected syntax error for '{pat}'");
            Assert.True(res.IsSyntaxError, $"Expected IsSyntaxError=true for '{pat}', got semantic: {res.ErrorMessage}");
        }

        var semanticErrors = new[]
        {
            "[ipv4-addr:value = '999.1.1.1']",
            "[ipv4-addr:value = '010.0.0.1']",
            "[ipv4-addr:value = '198.51.100.0/33']",
            "[ipv6-addr:value = 'fe80::1%eth0']",
            "[ipv6-addr:value = '2001:db8::/129']",
            "[file:hashes.'MD5' = 'deadbeef']",
            "[file:hashes.'SHA-256' = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz']",
            "[domain-name:value = 'not-a-domain']",
            "[domain-name:value = 'https://evil.example.org']",
            "[domain-name:value = '198.51.100.42']",
            "[url:value = 'not a url']",
            "[email-addr:value = 'not-an-email']"
        };
        foreach (var pat in semanticErrors)
        {
            var res = StixPatternValidator.Validate(pat);
            Assert.False(res.IsValid, $"Expected semantic error for '{pat}'");
            Assert.False(res.IsSyntaxError, $"Expected IsSyntaxError=false for '{pat}', got syntax: {res.ErrorMessage}");
        }
    }

    [Fact]
    public void ValidatorCatchesEnhancedAnalyticWatchlistThreatIntelAndAutomationIssues()
    {
        var validator = new ContentValidator();

        // Analytic rule checks: DR-AR-021..029
        var badRule = new AnalyticRuleDefinition
        {
            DisplayName = "Invalid Rule",
            Kind = "Scheduled",
            Severity = "High",
            Query = "SecurityEvent | take 1",
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            TriggerThreshold = -5,
            EventGroupingAggregationKind = "BadKind",
            SuppressionEnabled = true,
            SuppressionDuration = "P3D",
            Description = new string('x', 5001),
            EntityMappings =
            [
                new EntityMappingDefinition
                {
                    EntityType = "IP",
                    FieldMappings =
                    [
                        new FieldMappingDefinition { Identifier = "IpAddress", ColumnName = "IPAddress" },
                        new FieldMappingDefinition { Identifier = "", ColumnName = "IPAddress" }
                    ]
                }
            ],
            CustomDetails = new Dictionary<string, string> { ["123-bad-key"] = "Computer", ["ValidKey"] = "" },
            IncidentConfiguration = new IncidentConfigurationDefinition
            {
                CreateIncident = true,
                GroupingConfiguration = new GroupingConfigurationDefinition
                {
                    Enabled = true,
                    LookbackDuration = "P30D",
                    MatchingMethod = "Selected"
                }
            }
        };
        var arReport = validator.ValidateAnalyticRule(badRule);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-022" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-023" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-024" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-025" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-026" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-027" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-028" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(arReport.Issues, i => i.Code == "DR-AR-029" && i.Severity == ValidationSeverity.Error);

        var badKindReport = validator.ValidateAnalyticRule(new AnalyticRuleDefinition { DisplayName = "Bad Kind", Kind = "AlertRuleTemplate", Severity = "High" });
        Assert.Contains(badKindReport.Issues, i => i.Code == "DR-AR-021" && i.Severity == ValidationSeverity.Error);

        // Watchlist checks: DR-WL-005..009
        var badWl = new WatchlistDefinition
        {
            Alias = "vip_list",
            DisplayName = new string('w', 260),
            ItemsSearchKey = "UserPrincipalName",
            DefaultDuration = "NOT_ISO",
            Items =
            [
                new Dictionary<string, object?> { ["UserPrincipalName"] = "alice@contoso.com" },
                new Dictionary<string, object?> { ["UserPrincipalName"] = "ALICE@contoso.com" },
                new Dictionary<string, object?> { ["UserPrincipalName"] = "   " }
            ]
        };
        var wlReport = validator.ValidateWatchlist(badWl);
        Assert.Contains(wlReport.Issues, i => i.Code == "DR-WL-005" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(wlReport.Issues, i => i.Code == "DR-WL-006" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(wlReport.Issues, i => i.Code == "DR-WL-008" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(wlReport.Issues, i => i.Code == "DR-WL-009" && i.Severity == ValidationSeverity.Warning);

        var emptyWlReport = validator.ValidateWatchlist(new WatchlistDefinition { Alias = "empty_wl", ItemsSearchKey = "Id" });
        Assert.Contains(emptyWlReport.Issues, i => i.Code == "DR-WL-007" && i.Severity == ValidationSeverity.Warning);

        // Threat intel checks: DR-TI-004..008
        var badTi = new ThreatIntelIndicator
        {
            Id = "not-a-stix-id",
            Name = "Bad TI",
            Pattern = "[ipv4-addr:value = '999.0.0.1']",
            PatternType = "yara",
            TlpLevel = "TLP:PURPLE",
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-30),
            ValidUntil = DateTimeOffset.UtcNow.AddDays(-1)
        };
        var tiReport = validator.ValidateThreatIntel(badTi);
        Assert.Contains(tiReport.Issues, i => i.Code == "DR-TI-004" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(tiReport.Issues, i => i.Code == "DR-TI-005" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(tiReport.Issues, i => i.Code == "DR-TI-006" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(tiReport.Issues, i => i.Code == "DR-TI-007" && i.Severity == ValidationSeverity.Warning);
        Assert.Contains(tiReport.Issues, i => i.Code == "DR-TI-008" && i.Severity == ValidationSeverity.Error);

        // Automation rule checks: DR-AU-004..007
        var badAuto = new AutomationRuleDefinition
        {
            DisplayName = "Bad Automation",
            Order = 5,
            TriggersOn = "Alerts",
            TriggersWhen = "Deleted",
            Actions =
            [
                new AutomationRuleAction { Order = 1, ActionType = "RunPlaybook", LogicAppResourceId = "not-an-arm-id" },
                new AutomationRuleAction { Order = 1, ActionType = "AddIncidentTask", TaskTitle = "" },
                new AutomationRuleAction { Order = 2, ActionType = "ModifyProperties" }
            ]
        };
        var autoReport = validator.ValidateAutomationRule(badAuto);
        Assert.Contains(autoReport.Issues, i => i.Code == "DR-AU-004" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(autoReport.Issues, i => i.Code == "DR-AU-005" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(autoReport.Issues, i => i.Code == "DR-AU-006" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(autoReport.Issues, i => i.Code == "DR-AU-007" && i.Severity == ValidationSeverity.Warning);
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
