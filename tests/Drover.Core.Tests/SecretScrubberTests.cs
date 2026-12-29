using System.Net;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class SecretScrubberTests
{
    private const string FakeJwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJodHRwczovL2dyYXBoLm1pY3Jvc29mdC5jb20iLCJ0aWQiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUifQ.FakeSignatureValue1234567890";

    [Fact]
    public void Scrub_RedactsBearerJwtBasicClientSecretAndSasSig()
    {
        var input = $"Authorization: Bearer {FakeJwt}; Basic dXNlcjpzdXBlcnNlY3JldA==; client_secret=SuperSecretValue123; access_token=\"tok_abcdef1234567890\"; https://acct.blob.core.windows.net/b/f.zip?sv=2023-11-03&sig=abcDEF123456789%3D&sp=r";
        var scrubbed = SecretScrubber.Scrub(input);

        Assert.DoesNotContain(FakeJwt, scrubbed);
        Assert.DoesNotContain("dXNlcjpzdXBlcnNlY3JldA==", scrubbed);
        Assert.DoesNotContain("SuperSecretValue123", scrubbed);
        Assert.DoesNotContain("tok_abcdef1234567890", scrubbed);
        Assert.DoesNotContain("abcDEF123456789", scrubbed);
        Assert.Contains("Bearer [REDACTED]", scrubbed);
        Assert.Contains("Basic [REDACTED]", scrubbed);
        Assert.Contains("client_secret=[REDACTED]", scrubbed);
        Assert.Contains("access_token=\"[REDACTED]", scrubbed);
        Assert.Contains("&sig=[REDACTED]", scrubbed);
    }

    [Fact]
    public void Scrub_RedactsJsonSecretsEscapedSasAndLongBodiesBeforeTruncation()
    {
        var jsonBody = "{\"refresh_token\":\"0.AXopaqueTokenValue123456\",\"client_secret\":\"abc~SecretValue123456\",\"url\":\"https://acct.blob.core.windows.net/b/f.zip?sv=2023\\u0026sig=JsonSasSig987654321\"}";
        var scrubbed = SecretScrubber.Scrub(jsonBody);
        Assert.DoesNotContain("0.AXopaqueTokenValue123456", scrubbed);
        Assert.DoesNotContain("abc~SecretValue123456", scrubbed);
        Assert.DoesNotContain("JsonSasSig987654321", scrubbed);
        // Must remain valid JSON (escaped quotes and quotes intact)
        using var doc = System.Text.Json.JsonDocument.Parse(scrubbed);
        Assert.Equal("[REDACTED]", doc.RootElement.GetProperty("refresh_token").GetString());
        Assert.Equal("[REDACTED]", doc.RootElement.GetProperty("client_secret").GetString());

        // Long (>800 char) error body containing a full JWT past the 800-char mark must scrub BEFORE truncating
        var longJwt = $"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{new string('A', 780).Insert(0, "eyJ")}.SigPart1234567890";
        var longBody = "Proxy error echoing raw token: " + longJwt;
        var apiEx = new SentinelApiException(HttpStatusCode.BadGateway, "GET", "https://management.azure.com/test", longBody);
        Assert.DoesNotContain("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", apiEx.Message);
        Assert.Contains("[REDACTED-JWT]", apiEx.Message);
    }

    [Fact]
    public void Scrub_PreservesNormalKqlRuleNamesAndJsonEscaping()
    {
        var kql = "DeviceProcessEvents | extend id_token = tostring(Props.t) | where Timestamp > ago(1h) and AccountName != 'svc-backup'";
        Assert.Equal(kql, SecretScrubber.Scrub(kql));
        var ruleName = "Legacy Basic authentication sign-in";
        Assert.Equal(ruleName, SecretScrubber.Scrub(ruleName));
        var jsonWrapped = "{\"query\":\"Url has \\\"access_token=abcdefgh\\\" and Url has \\\"?sig=xyz123\\\"\"}";
        var scrubbedJson = SecretScrubber.Scrub(jsonWrapped);
        using var parsed = System.Text.Json.JsonDocument.Parse(scrubbedJson);
        Assert.Contains("[REDACTED]", parsed.RootElement.GetProperty("query").GetString());
    }

    [Fact]
    public void ApiExceptions_NeverEchoTokensOrSasSignatures()
    {
        var sentinel = new SentinelApiException(HttpStatusCode.BadGateway, "GET", "https://management.azure.com/test?sig=TopSecretSig999", $"Proxy echoed Bearer {FakeJwt} and client_secret=HiddenVal1234");
        Assert.DoesNotContain(FakeJwt, sentinel.Message);
        Assert.DoesNotContain("TopSecretSig999", sentinel.Message);
        Assert.DoesNotContain("HiddenVal1234", sentinel.Message);

        var defender = new DefenderApiException(HttpStatusCode.Unauthorized, "GET", "https://graph.microsoft.com/v1.0/security/rules/detectionRules", $"{{\"error\":{{\"code\":\"InvalidAuthenticationToken\",\"message\":\"Rejected token {FakeJwt}\"}}}}");
        Assert.DoesNotContain(FakeJwt, defender.Message);
        Assert.Contains("[REDACTED-JWT]", defender.Message);

        var exchange = new ExchangeApiException(HttpStatusCode.Forbidden, "https://outlook.office365.com/adminapi/beta/test?sig=ExchSecretSig", $"Echoed access_token=ExchTok1234567890");
        Assert.DoesNotContain("ExchSecretSig", exchange.Message);
        Assert.DoesNotContain("ExchTok1234567890", exchange.Message);
    }

    [Fact]
    public void FailureMarkdown_ScrubsSecretsBeforePublishing()
    {
        var md = AzureDevOpsReporter.RenderFailureMarkdown($"Auth failed with Bearer {FakeJwt} and refresh_token=RefreshSecret999");
        Assert.DoesNotContain(FakeJwt, md);
        Assert.DoesNotContain("RefreshSecret999", md);
        Assert.Contains("Bearer [REDACTED]", md);
    }

    [Fact]
    public async Task SignedPlanStateAndBackup_ContainNoAuthTokens()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"drover-sec-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var bundle = new DroverBundle
            {
                Name = "sec-test",
                AnalyticRules = [new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Sample Rule", Query = "SecurityEvent | where EventID == 4625", Enabled = false }],
                DefenderDetections =
                [
                    new DefenderDetectionDefinition
                    {
                        Id = "22222222-2222-2222-2222-222222222222",
                        Body = new System.Text.Json.Nodes.JsonObject
                        {
                            ["id"] = "22222222-2222-2222-2222-222222222222",
                            ["displayName"] = "Sample Defender",
                            ["status"] = "disabled",
                            ["queryCondition"] = new System.Text.Json.Nodes.JsonObject { ["queryText"] = "DeviceProcessEvents | project Timestamp, DeviceId, ReportId" },
                            ["schedule"] = new System.Text.Json.Nodes.JsonObject { ["period"] = "1H" },
                            ["detectionAction"] = new System.Text.Json.Nodes.JsonObject
                            {
                                ["alertTemplate"] = new System.Text.Json.Nodes.JsonObject { ["title"] = "Alert", ["description"] = "Desc", ["severity"] = "medium", ["category"] = "Execution" }
                            }
                        }
                    }
                ]
            };
            var sentinel = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            var defender = new InMemoryDefenderClient("ten-1");
            var orch = new BundleOrchestrator();

            var planPath = Path.Combine(dir, "plan.json");
            var statePath = Path.Combine(dir, "state.json");
            var plan = await orch.BuildPlanAsync(bundle, sentinel, null, false, false, default, defender);
            ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, ReconciliationEngine.BuildWorkspaceKey(sentinel.Target), planPath, content: bundle, defenderTenantKey: defender.Target.ResolveTenantKey());
            await orch.DeployBundleAsync(bundle, sentinel, new DeployOptions { StatePath = statePath, DefenderClient = defender, RequireConfirmationForDestructive = false }, default);
            var (zip, _) = await BackupService.CreateAsync(sentinel, "0.4.0", null, default, defender);

            var planText = await File.ReadAllTextAsync(planPath);
            var stateText = await File.ReadAllTextAsync(statePath);
            var zipText = System.Text.Encoding.Latin1.GetString(zip);

            foreach (var payload in new[] { planText, stateText, zipText })
            {
                Assert.DoesNotContain(FakeJwt, payload);
                Assert.DoesNotContain("access_token", payload, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("client_secret", payload, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("Bearer ", payload, StringComparison.OrdinalIgnoreCase);
            }
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }
}
