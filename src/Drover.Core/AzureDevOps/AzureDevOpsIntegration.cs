using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.AzureDevOps;

public sealed class AzureDevOpsEnvironment
{
    public bool IsAzurePipelines { get; init; }
    public string? CollectionUri { get; init; }
    public string? TeamProject { get; init; }
    public string? RepositoryId { get; init; }
    public string? PullRequestId { get; init; }
    public string? BuildId { get; init; }
    public string? AccessToken { get; init; }
    public string? OidcRequestUri { get; init; }
    public string? ServiceConnectionId { get; init; }
    public string? TenantId { get; init; }
    public string? ClientId { get; init; }

    public bool CanCommentOnPullRequest =>
        !string.IsNullOrWhiteSpace(CollectionUri) &&
        !string.IsNullOrWhiteSpace(TeamProject) &&
        !string.IsNullOrWhiteSpace(RepositoryId) &&
        !string.IsNullOrWhiteSpace(PullRequestId) &&
        !string.IsNullOrWhiteSpace(AccessToken);

    public bool CanUseOidcFederation =>
        !string.IsNullOrWhiteSpace(OidcRequestUri) &&
        !string.IsNullOrWhiteSpace(AccessToken) &&
        !string.IsNullOrWhiteSpace(ServiceConnectionId) &&
        !string.IsNullOrWhiteSpace(TenantId) &&
        !string.IsNullOrWhiteSpace(ClientId);

    public static AzureDevOpsEnvironment FromEnvironmentVariables(Func<string, string?>? getter = null)
    {
        getter ??= Environment.GetEnvironmentVariable;
        var tfBuild = getter("TF_BUILD");
        var isAdo = string.Equals(tfBuild, "true", StringComparison.OrdinalIgnoreCase);

        return new AzureDevOpsEnvironment
        {
            IsAzurePipelines = isAdo,
            CollectionUri = getter("SYSTEM_COLLECTIONURI"),
            TeamProject = getter("SYSTEM_TEAMPROJECT"),
            RepositoryId = getter("BUILD_REPOSITORY_ID"),
            PullRequestId = getter("SYSTEM_PULLREQUEST_PULLREQUESTID"),
            BuildId = getter("BUILD_BUILDID"),
            AccessToken = getter("SYSTEM_ACCESSTOKEN"),
            OidcRequestUri = getter("SYSTEM_OIDCREQUESTURI"),
            ServiceConnectionId = getter("AZURESUBSCRIPTION_SERVICE_CONNECTION_ID") ?? getter("AZURE_SERVICE_CONNECTION_ID"),
            TenantId = getter("AZURESUBSCRIPTION_TENANT_ID") ?? getter("AZURE_TENANT_ID"),
            ClientId = getter("AZURESUBSCRIPTION_CLIENT_ID") ?? getter("AZURE_CLIENT_ID")
        };
    }
}

/// <summary>
/// Acquires an Azure ARM access token natively using Azure Pipelines Workload Identity Federation (OIDC)
/// without requiring client secrets, az CLI, or Az.Accounts.
/// </summary>
public sealed class AzureDevOpsOidcTokenProvider : IAccessTokenProvider, IDisposable
{
    private readonly AzureDevOpsEnvironment _env;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly Uri _authorityHost;

    public AzureDevOpsOidcTokenProvider(AzureDevOpsEnvironment? env = null, HttpClient? httpClient = null, Uri? authorityHost = null)
    {
        _env = env ?? AzureDevOpsEnvironment.FromEnvironmentVariables();
        _authorityHost = authorityHost ?? new Uri("https://login.microsoftonline.com/");
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            _ownsHttp = true;
        }
    }

    public async Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default)
    {
        var (token, _) = await GetAccessTokenWithExpiryAsync(scope, cancellationToken);
        return token;
    }

    public async Task<(string Token, DateTimeOffset ExpiresOn)> GetAccessTokenWithExpiryAsync(string scope, CancellationToken cancellationToken = default)
    {
        if (!_env.CanUseOidcFederation)
        {
            throw new InvalidOperationException(
                "Azure DevOps OIDC Workload Identity Federation variables are incomplete. Expected SYSTEM_OIDCREQUESTURI, SYSTEM_ACCESSTOKEN, AZURESUBSCRIPTION_SERVICE_CONNECTION_ID (or AZURE_SERVICE_CONNECTION_ID), AZURE_TENANT_ID, and AZURE_CLIENT_ID.");
        }

        // Step 1: Request OIDC federated assertion JWT from Azure DevOps
        var oidcUrl = $"{_env.OidcRequestUri}?api-version=7.1&serviceConnectionId={Uri.EscapeDataString(_env.ServiceConnectionId!)}";
        using var oidcReq = new HttpRequestMessage(HttpMethod.Post, oidcUrl);
        oidcReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _env.AccessToken);
        oidcReq.Content = new StringContent("{}", Encoding.UTF8, "application/json");

        using var oidcResp = await _http.SendAsync(oidcReq, cancellationToken);
        var oidcBody = await oidcResp.Content.ReadAsStringAsync(cancellationToken);
        if (!oidcResp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Azure DevOps OIDC token request failed ({(int)oidcResp.StatusCode}): {oidcBody}");
        }

        using var oidcDoc = JsonDocument.Parse(oidcBody);
        var oidcToken = oidcDoc.RootElement.GetProperty("oidcToken").GetString()
            ?? throw new InvalidOperationException("Azure DevOps OIDC response did not contain 'oidcToken'.");

        // Step 2: Exchange OIDC JWT for an Entra ID access token via client_assertion
        var authBase = _authorityHost.ToString().TrimEnd('/');
        var tokenEndpoint = $"{authBase}/{Uri.EscapeDataString(_env.TenantId!)}/oauth2/v2.0/token";
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = _env.ClientId!,
            ["grant_type"] = "client_credentials",
            ["scope"] = scope,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = oidcToken
        });

        using var tokenResp = await _http.PostAsync(tokenEndpoint, form, cancellationToken);
        var tokenBody = await tokenResp.Content.ReadAsStringAsync(cancellationToken);
        if (!tokenResp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Entra ID OIDC token exchange failed ({(int)tokenResp.StatusCode}): {tokenBody}");
        }

        using var tokenDoc = JsonDocument.Parse(tokenBody);
        var accessToken = tokenDoc.RootElement.GetProperty("access_token").GetString()
            ?? throw new InvalidOperationException("Entra ID response did not contain 'access_token'.");
        var expiresIn = tokenDoc.RootElement.TryGetProperty("expires_in", out var exp) && exp.TryGetInt32(out var secs)
            ? secs : 3600;
        return (accessToken, DateTimeOffset.UtcNow.AddSeconds(expiresIn));
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}

public static class AzureDevOpsReporter
{
    public const string PrCommentMarker = "<!-- drover-sentinel-plan -->";

    public static string EscapeVsoValue(string input) =>
        input.Replace("%", "%AZP25")
             .Replace("\r", "%0D")
             .Replace("\n", "%0A")
             .Replace("]", "%5D")
             .Replace(";", "%3B");

    public static string EscapeVsoData(string input) =>
        input.Replace("%", "%AZP25")
             .Replace("\r", "%0D")
             .Replace("\n", "%0A")
             .Replace("##vso[", "##vso%5B", StringComparison.OrdinalIgnoreCase);

    public static string SanitizeLogLine(string input) =>
        input.Replace("\r", " ")
             .Replace("\n", " ")
             .Replace("##vso[", "[vso-escaped:", StringComparison.OrdinalIgnoreCase);

    public static void WriteValidationLoggingCommands(ValidationReport report, TextWriter output)
    {
        foreach (var issue in report.Issues)
        {
            if (issue.Severity == ValidationSeverity.Info) continue;

            var type = issue.Severity == ValidationSeverity.Error ? "error" : "warning";
            var props = new List<string>
            {
                $"type={type}",
                $"code={EscapeVsoValue(issue.Code)}"
            };
            if (!string.IsNullOrWhiteSpace(issue.SourcePath))
            {
                props.Add($"sourcepath={EscapeVsoValue(issue.SourcePath)}");
            }

            var safeMessage = EscapeVsoData($"{issue.ResourceType}/{issue.ResourceName}: {issue.Message}");
            output.WriteLine($"##vso[task.logissue {string.Join(';', props)}]{safeMessage}");
        }

        output.WriteLine($"##vso[task.setvariable variable=DROVER_ERROR_COUNT;isOutput=true]{report.ErrorCount}");
        output.WriteLine($"##vso[task.setvariable variable=DROVER_WARNING_COUNT;isOutput=true]{report.WarningCount}");
    }

    public static void WritePlanLoggingCommands(DeploymentPlan plan, TextWriter output, string? summaryMarkdownPath = null)
    {
        WriteValidationLoggingCommands(plan.Validation, output);
        output.WriteLine($"##vso[task.setvariable variable=DROVER_CREATE_COUNT;isOutput=true]{plan.CreateCount}");
        output.WriteLine($"##vso[task.setvariable variable=DROVER_UPDATE_COUNT;isOutput=true]{plan.UpdateCount}");
        output.WriteLine($"##vso[task.setvariable variable=DROVER_UPLOAD_COUNT;isOutput=true]{plan.UploadCount}");
        output.WriteLine($"##vso[task.setvariable variable=DROVER_UNCHANGED_COUNT;isOutput=true]{plan.UnchangedCount}");

        if (!string.IsNullOrWhiteSpace(summaryMarkdownPath))
        {
            var fullPath = Path.GetFullPath(summaryMarkdownPath);
            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            File.WriteAllText(fullPath, RenderPlanMarkdown(plan));
            output.WriteLine($"##vso[task.uploadsummary]{EscapeVsoData(fullPath)}");
        }
    }

    public static void WriteDeploymentLoggingCommands(DeploymentSummary summary, TextWriter output, string? summaryMarkdownPath = null)
    {
        foreach (var r in summary.Results.Where(x => !x.Succeeded))
        {
            var safeMsg = EscapeVsoData($"{r.ResourceType}/{r.DisplayName}: {r.Message ?? "Deployment failed"}");
            output.WriteLine($"##vso[task.logissue type=error]{safeMsg}");
        }

        output.WriteLine($"##vso[task.setvariable variable=DROVER_SUCCEEDED_COUNT;isOutput=true]{summary.SucceededCount}");
        output.WriteLine($"##vso[task.setvariable variable=DROVER_FAILED_COUNT;isOutput=true]{summary.FailedCount}");

        if (!string.IsNullOrWhiteSpace(summaryMarkdownPath))
        {
            var fullPath = Path.GetFullPath(summaryMarkdownPath);
            Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);
            File.WriteAllText(fullPath, RenderDeploymentMarkdown(summary));
            output.WriteLine($"##vso[task.uploadsummary]{EscapeVsoData(fullPath)}");
        }
    }

    public static string RenderPlanMarkdown(DeploymentPlan plan)
    {
        var sb = new StringBuilder();
        sb.AppendLine(PrCommentMarker);
        sb.AppendLine($"## Drover Sentinel Plan ({(plan.OfflineMode ? "Offline" : plan.WorkspaceName)})");
        sb.AppendLine();
        sb.AppendLine($"- **Create**: `{plan.CreateCount}` | **Update**: `{plan.UpdateCount}` | **Upload**: `{plan.UploadCount}` | **Unchanged**: `{plan.UnchangedCount}`");
        sb.AppendLine($"- **Validation**: {(plan.Validation.IsValid ? "PASSED" : "FAILED")} (`{plan.Validation.ErrorCount}` error(s), `{plan.Validation.WarningCount}` warning(s))");
        sb.AppendLine();
        sb.AppendLine("| Action | Resource Type | Name | Details |");
        sb.AppendLine("| :--- | :--- | :--- | :--- |");

        foreach (var item in plan.Items)
        {
            var badge = item.Operation switch
            {
                PlanOperation.Create => "`+ Create`",
                PlanOperation.Update => "`~ Update`",
                PlanOperation.Upload => "`^ Upload`",
                PlanOperation.Unchanged => "`= Unchanged`",
                _ => "`- Skip`"
            };
            sb.AppendLine($"| {badge} | {item.ResourceType} | {EscapeMd(item.DisplayName)} | {EscapeMd(item.Reason)} |");
        }

        if (plan.Validation.Issues.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("### Validation Notes");
            foreach (var issue in plan.Validation.Issues)
            {
                sb.AppendLine($"- **[{issue.Severity}] `{EscapeMd(issue.Code)}`** `{EscapeMd(issue.ResourceType)}/{EscapeMd(issue.ResourceName)}`: {EscapeMd(issue.Message)}");
            }
        }

        return sb.ToString();
    }

    public static string RenderDeploymentMarkdown(DeploymentSummary summary)
    {
        var sb = new StringBuilder();
        sb.AppendLine(PrCommentMarker);
        sb.AppendLine($"## Drover Sentinel Deployment ({(summary.DryRun ? "Dry Run" : "Live")})");
        sb.AppendLine();
        sb.AppendLine($"- **Succeeded**: `{summary.SucceededCount}` | **Failed**: `{summary.FailedCount}` | **Duration**: `{(summary.CompletedAt - summary.StartedAt).TotalSeconds:F2}s`");
        sb.AppendLine();
        sb.AppendLine("| Status | Resource Type | Name | Action | Message |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");

        foreach (var r in summary.Results)
        {
            var status = r.Succeeded ? "OK" : "FAILED";
            sb.AppendLine($"| {status} | {r.ResourceType} | {EscapeMd(r.DisplayName)} | {r.Action} | {EscapeMd(r.Message ?? string.Empty)} |");
        }

        return sb.ToString();
    }

    /// <summary>
    /// Writes a JUnit XML report compatible with Azure DevOps PublishTestResults@2 (testResultsFormat: JUnit).
    /// </summary>
    public static string BuildJUnitXml(DroverBundle bundle, ValidationReport report)
    {
        var issuesByKey = report.Issues
            .GroupBy(i => $"{i.ResourceType}:{i.ResourceName}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var matchedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var testCases = new List<XElement>();

        void AddCase(string resourceType, string rawName)
        {
            var name = string.IsNullOrWhiteSpace(rawName) ? "(unnamed)" : rawName;
            var key = $"{resourceType}:{name}";
            var tc = new XElement("testcase",
                new XAttribute("classname", $"Drover.{resourceType}"),
                new XAttribute("name", name));

            if (issuesByKey.TryGetValue(key, out var issues))
            {
                matchedKeys.Add(key);
                var errors = issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                var warnings = issues.Where(i => i.Severity == ValidationSeverity.Warning).ToList();

                if (errors.Count > 0)
                {
                    tc.Add(new XElement("failure",
                        new XAttribute("message", string.Join("; ", errors.Select(e => $"[{e.Code}] {e.Message}"))),
                        string.Join("\n", errors.Select(e => $"[{e.Code}] {e.Message}"))));
                }

                if (warnings.Count > 0)
                {
                    tc.Add(new XElement("system-out",
                        string.Join("\n", warnings.Select(w => $"[WARNING {w.Code}] {w.Message}"))));
                }
            }

            testCases.Add(tc);
        }

        foreach (var r in bundle.AnalyticRules) AddCase("AnalyticRule", r.DisplayName);
        foreach (var h in bundle.HuntingQueries) AddCase("HuntingQuery", h.DisplayName);
        foreach (var ti in bundle.ThreatIntelIndicators) AddCase("ThreatIntel", string.IsNullOrWhiteSpace(ti.Name) ? ti.RawValue : ti.Name);
        foreach (var wl in bundle.Watchlists) AddCase("Watchlist", wl.Alias);
        foreach (var a in bundle.AutomationRules) AddCase("AutomationRule", a.DisplayName);
        foreach (var wb in bundle.Workbooks) AddCase("Workbook", wb.DisplayName);
        foreach (var p in bundle.Parsers) AddCase("KqlParser", p.FunctionAlias);

        // Emit explicit failing/warning testcases for any unmatched validation issues (e.g. bundle load errors)
        foreach (var kvp in issuesByKey)
        {
            if (matchedKeys.Contains(kvp.Key)) continue;
            var first = kvp.Value[0];
            AddCase(first.ResourceType, first.ResourceName);
        }

        var failureCount = testCases.Count(tc => tc.Element("failure") is not null);
        var suite = new XElement("testsuite",
            new XAttribute("name", $"DroverValidation:{bundle.Name}"),
            new XAttribute("tests", testCases.Count),
            new XAttribute("failures", failureCount),
            new XAttribute("errors", 0),
            testCases);

        var doc = new XDocument(
            new XDeclaration("1.0", "utf-8", "yes"),
            new XElement("testsuites",
                new XAttribute("tests", testCases.Count),
                new XAttribute("failures", failureCount),
                new XAttribute("errors", 0),
                suite));
        return doc.ToString();
    }

    public static async Task<string> PostOrUpdatePullRequestCommentAsync(
        AzureDevOpsEnvironment env,
        string markdownContent,
        HttpClient? httpClient = null,
        CancellationToken ct = default)
    {
        if (!env.CanCommentOnPullRequest)
        {
            throw new InvalidOperationException(
                "Azure DevOps PR context is incomplete. Ensure SYSTEM_COLLECTIONURI, SYSTEM_TEAMPROJECT, BUILD_REPOSITORY_ID, SYSTEM_PULLREQUEST_PULLREQUESTID, and SYSTEM_ACCESSTOKEN are set.");
        }

        var ownsClient = httpClient is null;
        var http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        try
        {
            var baseUri = env.CollectionUri!.TrimEnd('/');
            var threadsUrl = $"{baseUri}/{Uri.EscapeDataString(env.TeamProject!)}/_apis/git/repositories/{Uri.EscapeDataString(env.RepositoryId!)}/pullRequests/{Uri.EscapeDataString(env.PullRequestId!)}/threads?api-version=7.1";

            // Check existing threads for our marker so we update instead of spamming PRs
            using var getReq = new HttpRequestMessage(HttpMethod.Get, threadsUrl);
            getReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", env.AccessToken);
            using var getResp = await http.SendAsync(getReq, ct);
            if (getResp.IsSuccessStatusCode)
            {
                var existingJson = await getResp.Content.ReadAsStringAsync(ct);
                var existingDoc = JsonNode.Parse(existingJson) as JsonObject;
                if (existingDoc?["value"] is JsonArray threads)
                {
                    foreach (var thread in threads.OfType<JsonObject>())
                    {
                        var threadId = thread["id"]?.GetValue<int>();
                        if (threadId is null || thread["comments"] is not JsonArray comments) continue;
                        var match = comments.OfType<JsonObject>()
                            .FirstOrDefault(c => (c["content"]?.GetValue<string>() ?? string.Empty).Contains(PrCommentMarker, StringComparison.Ordinal));
                        if (match is not null)
                        {
                            var commentId = match["id"]?.GetValue<int>() ?? 1;
                            var patchUrl = $"{baseUri}/{Uri.EscapeDataString(env.TeamProject!)}/_apis/git/repositories/{Uri.EscapeDataString(env.RepositoryId!)}/pullRequests/{Uri.EscapeDataString(env.PullRequestId!)}/threads/{threadId}/comments/{commentId}?api-version=7.1";
                            using var patchReq = new HttpRequestMessage(HttpMethod.Patch, patchUrl);
                            patchReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", env.AccessToken);
                            patchReq.Content = new StringContent(
                                new JsonObject { ["content"] = markdownContent }.ToJsonString(),
                                Encoding.UTF8,
                                "application/json");
                            using var patchResp = await http.SendAsync(patchReq, ct);
                            patchResp.EnsureSuccessStatusCode();
                            return $"Updated PR thread #{threadId}";
                        }
                    }
                }
            }

            // Otherwise create a new PR thread
            var createBody = new JsonObject
            {
                ["comments"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["parentCommentId"] = 0,
                        ["content"] = markdownContent,
                        ["commentType"] = 1
                    }
                },
                ["status"] = 1 // Active
            };

            using var postReq = new HttpRequestMessage(HttpMethod.Post, threadsUrl);
            postReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", env.AccessToken);
            postReq.Content = new StringContent(createBody.ToJsonString(), Encoding.UTF8, "application/json");
            using var postResp = await http.SendAsync(postReq, ct);
            postResp.EnsureSuccessStatusCode();
            return "Created PR comment thread";
        }
        finally
        {
            if (ownsClient) http.Dispose();
        }
    }

    private static string EscapeMd(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
}
