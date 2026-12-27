using System.Net;
using System.Text;
using System.Xml.Linq;
using Drover.Core.AzureDevOps;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class AzureDevOpsTests
{
    [Fact]
    public void DetectsAzurePipelinesEnvironmentVariables()
    {
        var vars = new Dictionary<string, string?>
        {
            ["TF_BUILD"] = "True",
            ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.com/contoso/",
            ["SYSTEM_TEAMPROJECT"] = "SecOps",
            ["BUILD_REPOSITORY_ID"] = "repo-123",
            ["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "42",
            ["SYSTEM_ACCESSTOKEN"] = "ado-tok",
            ["SYSTEM_OIDCREQUESTURI"] = "https://vstoken.dev.azure.com/oidc",
            ["AZURESUBSCRIPTION_SERVICE_CONNECTION_ID"] = "sc-1",
            ["AZURE_TENANT_ID"] = "tenant-1",
            ["AZURE_CLIENT_ID"] = "client-1"
        };

        var env = AzureDevOpsEnvironment.FromEnvironmentVariables(k => vars.GetValueOrDefault(k));
        Assert.True(env.IsAzurePipelines);
        Assert.True(env.CanCommentOnPullRequest);
        Assert.True(env.CanUseOidcFederation);
    }

    [Fact]
    public void EmitsVsoLoggingCommandsAndSummaryMarkdown()
    {
        var plan = new DeploymentPlan
        {
            OfflineMode = true,
            Items =
            [
                new PlanItem("AnalyticRule", "id-1", "Rule One", PlanOperation.Create, "New rule"),
                new PlanItem("ThreatIntel", "ti-1", "10 indicator(s)", PlanOperation.Upload, "1 batch")
            ]
        };
        plan.Validation.Issues.Add(new ValidationIssue(
            ValidationSeverity.Warning, "DR-CV-001", "AnalyticRule", "Rule One",
            "Sample warning", "rules/rule-one.yaml"));

        var tempSummary = Path.Combine(Path.GetTempPath(), $"drover-ado-summary-{Guid.NewGuid():N}.md");
        try
        {
            using var sw = new StringWriter();
            AzureDevOpsReporter.WritePlanLoggingCommands(plan, sw, tempSummary);
            var output = sw.ToString();

            Assert.Contains("##vso[task.logissue type=warning;code=DR-CV-001;sourcepath=rules/rule-one.yaml]", output);
            Assert.Contains("##vso[task.setvariable variable=DROVER_CREATE_COUNT;isOutput=true]1", output);
            Assert.Contains("##vso[task.setvariable variable=DROVER_UPLOAD_COUNT;isOutput=true]1", output);
            Assert.Contains($"##vso[task.uploadsummary]{Path.GetFullPath(tempSummary)}", output);
            Assert.True(File.Exists(tempSummary));

            var md = File.ReadAllText(tempSummary);
            Assert.Contains(AzureDevOpsReporter.PrCommentMarker, md);
            Assert.Contains("Rule One", md);
        }
        finally
        {
            if (File.Exists(tempSummary)) File.Delete(tempSummary);
        }
    }

    [Fact]
    public void BuildsValidJUnitXmlForExamplesBundle()
    {
        var manifest = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        var report = new ContentValidator().ValidateBundle(bundle);

        var xml = AzureDevOpsReporter.BuildJUnitXml(bundle, report);
        var doc = XDocument.Parse(xml);
        var suite = doc.Root!.Element("testsuite")!;
        Assert.Equal("0", suite.Attribute("failures")!.Value);
        Assert.True(int.Parse(suite.Attribute("tests")!.Value) >= 10);
    }

    [Fact]
    public async Task ExchangesAzureDevOpsOidcTokenForEntraAccessToken()
    {
        var requests = new List<string>();
        var handler = new StubHandler(req =>
        {
            requests.Add($"{req.Method} {req.RequestUri}");
            if (req.RequestUri!.AbsoluteUri.Contains("oidc"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"oidcToken\":\"eyJ.fake.jwt\"}", Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"access_token\":\"arm-access-token-123\"}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var env = new AzureDevOpsEnvironment
        {
            OidcRequestUri = "https://vstoken.dev.azure.com/oidc",
            AccessToken = "system-token",
            ServiceConnectionId = "conn-1",
            TenantId = "tenant-1",
            ClientId = "client-1"
        };

        using var provider = new AzureDevOpsOidcTokenProvider(env, http);
        var token = await provider.GetAccessTokenAsync("https://management.azure.com/.default");

        Assert.Equal("arm-access-token-123", token);
        Assert.Equal(2, requests.Count);
        Assert.Contains("serviceConnectionId=conn-1", requests[0]);
        Assert.Contains("login.microsoftonline.com/tenant-1/oauth2/v2.0/token", requests[1]);
    }

    [Fact]
    public async Task UpdatesExistingPullRequestCommentWhenMarkerExists()
    {
        HttpMethod? writeMethod = null;
        string? writeUri = null;

        var handler = new StubHandler(req =>
        {
            if (req.Method == HttpMethod.Get)
            {
                var existing = $$"""
                    {
                      "value": [
                        {
                          "id": 77,
                          "comments": [
                            { "id": 1, "content": "{{AzureDevOpsReporter.PrCommentMarker}}\nOld plan" }
                          ]
                        }
                      ]
                    }
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(existing, Encoding.UTF8, "application/json")
                };
            }

            writeMethod = req.Method;
            writeUri = req.RequestUri!.AbsoluteUri;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var env = new AzureDevOpsEnvironment
        {
            CollectionUri = "https://dev.azure.com/contoso/",
            TeamProject = "SecOps",
            RepositoryId = "sentinel-repo",
            PullRequestId = "15",
            AccessToken = "pat"
        };

        var result = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(
            env,
            $"{AzureDevOpsReporter.PrCommentMarker}\nUpdated plan",
            http);

        Assert.Equal("Updated PR thread #77", result);
        Assert.Equal(HttpMethod.Patch, writeMethod);
        Assert.Contains("/threads/77/comments/1", writeUri);
    }

    [Fact]
    public async Task RendersStandaloneHallmarkHtmlReportsForPlanValidationAndDeployment()
    {
        var manifest = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));
        var orchestrator = new BundleOrchestrator();
        var bundle = orchestrator.LoadBundleFromManifest(manifest);
        var plan = await orchestrator.BuildPlanAsync(bundle, null);
        var validation = new ContentValidator().ValidateBundle(bundle);

        var planHtml = HtmlReportRenderer.RenderPlanReport(bundle, plan, "examples/drover.yaml");
        var valHtml = HtmlReportRenderer.RenderValidationReport(bundle, validation, "examples/drover.yaml");
        var deployHtml = HtmlReportRenderer.RenderDeploymentReport(new DeploymentSummary
        {
            DryRun = true,
            Results = [new ItemDeploymentResult("AnalyticRule", "r-1", "Sample Rule", true, "WouldUpsert")]
        }, bundle.Name);

        Assert.Contains("Hallmark · genre: modern-minimal · macrostructure: Stat-Led · theme: Cobalt", planHtml);
        Assert.Contains("contoso-sentinel-pack", planHtml);
        Assert.Contains("DeviceProcessEvents", planHtml);
        Assert.Contains("overflow-x: clip", planHtml);

        Assert.Contains("Static Validation", valHtml);
        Assert.Contains("DR-CV-001", valHtml);

        Assert.Contains("DRY-RUN OK", deployHtml);
        Assert.Contains("Sample Rule", deployHtml);
    }

    [Fact]
    public void EscapesVsoCommandInjectionInMessagesAndFailsJUnitOnUnnamedRule()
    {
        var bundle = new DroverBundle
        {
            Name = "broken-bundle",
            AnalyticRules = [new AnalyticRuleDefinition { DisplayName = "", Query = "" }]
        };
        var report = new ContentValidator().ValidateBundle(bundle);
        Assert.False(report.IsValid);

        var xml = AzureDevOpsReporter.BuildJUnitXml(bundle, report);
        var doc = XDocument.Parse(xml);
        Assert.True(int.Parse(doc.Root!.Attribute("failures")!.Value) >= 1);

        var injectedReport = new ValidationReport();
        injectedReport.Issues.Add(new ValidationIssue(
            ValidationSeverity.Error, "DR-TEST", "AnalyticRule", "Evil\n##vso[task.setvariable variable=PWN]1",
            "Bad\r\n##vso[task.prependpath]/tmp"));
        using var sw = new StringWriter();
        AzureDevOpsReporter.WriteValidationLoggingCommands(injectedReport, sw);
        var lines = sw.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.DoesNotContain(lines, l => l.TrimStart().StartsWith("##vso[task.setvariable variable=PWN]", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(lines, l => l.TrimStart().StartsWith("##vso[task.prependpath]", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PipelineTemplatesNeverFetchEchoOrSetSecretAccessTokensAndHaveNoEmDashes()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var pipelinesDir = Path.Combine(repoRoot, "azure-pipelines");
        var files = Directory.GetFiles(pipelinesDir, "*.yml", SearchOption.AllDirectories);
        Assert.True(files.Length >= 10);

        foreach (var file in files)
        {
            var content = File.ReadAllText(file);
            var rel = Path.GetRelativePath(repoRoot, file);
            Assert.DoesNotContain("get-access-token", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("issecret=true", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("setsecret", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("AZURE_ACCESS_TOKEN", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("EXCHANGE_ACCESS_TOKEN", content, StringComparison.OrdinalIgnoreCase);
            Assert.False(content.Contains('—'), $"{rel} must not contain em dashes.");
        }

        // Verify drover-deploy.yml forwards --yes for watchlistsPath and gates --tenant to manifest mode only
        var deployYml = File.ReadAllText(Path.Combine(pipelinesDir, "templates", "drover-deploy.yml"));
        var validateYml = File.ReadAllText(Path.Combine(pipelinesDir, "templates", "drover-validate-plan.yml"));
        Assert.Contains("$isManifest -and $env:DROVER_EXCHANGE_TENANT", deployYml);
        Assert.Contains("$isManifest -and $env:DROVER_EXCHANGE_TENANT", validateYml);
        var wlIdx = deployYml.IndexOf("elseif ($env:DROVER_WATCHLISTS)", StringComparison.Ordinal);
        var exIdx = deployYml.IndexOf("elseif ($env:DROVER_EXCHANGE_DOMAINS)", StringComparison.Ordinal);
        Assert.True(wlIdx > 0 && exIdx > wlIdx);
        Assert.Contains("$supportsConfirmYes = $true", deployYml[wlIdx..exIdx]);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(fn(request));
    }
}
