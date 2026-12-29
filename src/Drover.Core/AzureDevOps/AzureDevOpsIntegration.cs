using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;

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
    public string? DefinitionId { get; init; }
    public string? PipelineName { get; init; }
    public string? StageName { get; init; }
    public string? PhaseName { get; init; }
    public string? JobName { get; init; }

    public bool CanCommentOnPullRequest => !string.IsNullOrWhiteSpace(CollectionUri) && !string.IsNullOrWhiteSpace(TeamProject) && !string.IsNullOrWhiteSpace(RepositoryId) && !string.IsNullOrWhiteSpace(PullRequestId) && !string.IsNullOrWhiteSpace(AccessToken);
    public bool CanUseOidcFederation => !string.IsNullOrWhiteSpace(OidcRequestUri) && !string.IsNullOrWhiteSpace(AccessToken) && !string.IsNullOrWhiteSpace(ServiceConnectionId) && !string.IsNullOrWhiteSpace(TenantId) && !string.IsNullOrWhiteSpace(ClientId);

    public static AzureDevOpsEnvironment FromEnvironmentVariables(Func<string, string?>? getter = null)
    {
        getter ??= Environment.GetEnvironmentVariable;
        return new()
        {
            IsAzurePipelines = string.Equals(getter("TF_BUILD"), "true", StringComparison.OrdinalIgnoreCase),
            CollectionUri = getter("SYSTEM_COLLECTIONURI"), TeamProject = getter("SYSTEM_TEAMPROJECT"), RepositoryId = getter("BUILD_REPOSITORY_ID"),
            DefinitionId = getter("SYSTEM_DEFINITIONID"), PipelineName = getter("BUILD_DEFINITIONNAME"), StageName = getter("SYSTEM_STAGENAME"), PhaseName = getter("SYSTEM_PHASENAME"), JobName = getter("SYSTEM_JOBNAME"),
            PullRequestId = getter("SYSTEM_PULLREQUEST_PULLREQUESTID"), BuildId = getter("BUILD_BUILDID"), AccessToken = getter("SYSTEM_ACCESSTOKEN"),
            OidcRequestUri = getter("SYSTEM_OIDCREQUESTURI"), ServiceConnectionId = getter("AZURESUBSCRIPTION_SERVICE_CONNECTION_ID") ?? getter("AZURE_SERVICE_CONNECTION_ID"),
            TenantId = getter("AZURESUBSCRIPTION_TENANT_ID") ?? getter("AZURE_TENANT_ID"), ClientId = getter("AZURESUBSCRIPTION_CLIENT_ID") ?? getter("AZURE_CLIENT_ID")
        };
    }
}

public sealed class AzureDevOpsOidcTokenProvider(AzureDevOpsEnvironment? env = null, HttpClient? httpClient = null, Uri? authorityHost = null) : IAccessTokenProvider, IDisposable
{
    private readonly AzureDevOpsEnvironment _env = env ?? AzureDevOpsEnvironment.FromEnvironmentVariables();
    private readonly HttpClient _http = httpClient ?? DroverInternal.CreateHttpClient(TimeSpan.FromSeconds(60));
    private readonly bool _ownsHttp = httpClient is null;
    private readonly Uri _authorityHost = authorityHost ?? new Uri("https://login.microsoftonline.com/");

    public async Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default) => (await GetAccessTokenWithExpiryAsync(scope, ct)).Token;

    public async Task<(string Token, DateTimeOffset ExpiresOn)> GetAccessTokenWithExpiryAsync(string scope, CancellationToken ct = default)
    {
        if (!_env.CanUseOidcFederation) throw new InvalidOperationException("Azure DevOps OIDC Workload Identity Federation variables are incomplete. Expected SYSTEM_OIDCREQUESTURI, SYSTEM_ACCESSTOKEN, AZURESUBSCRIPTION_SERVICE_CONNECTION_ID (or AZURE_SERVICE_CONNECTION_ID), AZURE_TENANT_ID, and AZURE_CLIENT_ID.");
        if (!Uri.TryCreate(_env.OidcRequestUri!.Trim(), UriKind.Absolute, out var parsedOidc) ||
            (!parsedOidc.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !(parsedOidc.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && parsedOidc.IsLoopback)))
            throw new InvalidOperationException($"Azure DevOps OIDC request URI must use https (got '{_env.OidcRequestUri}').");
        var oidcUrl = $"{_env.OidcRequestUri}{(_env.OidcRequestUri!.Contains('?') ? "&" : "?")}api-version=7.1&serviceConnectionId={Uri.EscapeDataString(_env.ServiceConnectionId!)}";
        using var oidcResp = await SendWithRetryAsync(_http, () =>
        {
            var r = new HttpRequestMessage(HttpMethod.Post, oidcUrl) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _env.AccessToken);
            return r;
        }, ct);
        var oidcBody = await oidcResp.Content.ReadAsStringAsync(ct);
        if (!oidcResp.IsSuccessStatusCode) throw new InvalidOperationException($"Azure DevOps OIDC token request failed ({(int)oidcResp.StatusCode}): {TruncateError(oidcBody)}");
        JsonDocument oidcDoc;
        try { oidcDoc = JsonDocument.Parse(oidcBody); }
        catch (JsonException ex) { throw new InvalidOperationException($"Azure DevOps OIDC response was not valid JSON: {ex.Message}", ex); }
        string oidcToken;
        using (oidcDoc)
        {
            oidcToken = oidcDoc.RootElement.ValueKind == JsonValueKind.Object && oidcDoc.RootElement.TryGetProperty("oidcToken", out var oidcEl) && oidcEl.ValueKind == JsonValueKind.String
                ? oidcEl.GetString() ?? ""
                : "";
            if (string.IsNullOrWhiteSpace(oidcToken)) throw new InvalidOperationException("Azure DevOps OIDC response did not contain 'oidcToken'.");
        }

        var tokenEndpoint = $"{_authorityHost.ToString().TrimEnd('/')}/{Uri.EscapeDataString(_env.TenantId!)}/oauth2/v2.0/token";
        using var tokenResp = await SendWithRetryAsync(_http, () => new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["client_id"] = _env.ClientId!, ["grant_type"] = "client_credentials", ["scope"] = scope, ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", ["client_assertion"] = oidcToken })
        }, ct);
        var tokenBody = await tokenResp.Content.ReadAsStringAsync(ct);
        if (!tokenResp.IsSuccessStatusCode) throw new InvalidOperationException($"Entra ID OIDC token exchange failed ({(int)tokenResp.StatusCode}): {TruncateError(tokenBody)}");
        JsonDocument tokenDoc;
        try { tokenDoc = JsonDocument.Parse(tokenBody); }
        catch (JsonException ex) { throw new InvalidOperationException($"Entra ID OIDC response was not valid JSON: {ex.Message}", ex); }
        using (tokenDoc)
        {
            if (tokenDoc.RootElement.ValueKind != JsonValueKind.Object || !tokenDoc.RootElement.TryGetProperty("access_token", out var atEl) || atEl.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(atEl.GetString()))
                throw new InvalidOperationException("Entra ID response did not contain 'access_token'.");
            var accessToken = atEl.GetString()!;
            var secs = 3600;
            if (tokenDoc.RootElement.TryGetProperty("expires_in", out var exp))
            {
                if (exp.ValueKind == JsonValueKind.Number && exp.TryGetInt32(out var s) && s > 0) secs = s;
                else if (exp.ValueKind == JsonValueKind.String && int.TryParse(exp.GetString(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var ss) && ss > 0) secs = ss;
            }
            return (accessToken, DateTimeOffset.UtcNow.AddSeconds(secs));
        }
    }

    internal static async Task<HttpResponseMessage> SendWithRetryAsync(HttpClient http, Func<HttpRequestMessage> buildRequest, CancellationToken ct, int maxRetries = 3)
    {
        var maxDelay = TimeSpan.FromSeconds(30);
        for (var attempt = 0; ; attempt++)
        {
            using var req = buildRequest();
            HttpResponseMessage resp;
            try { resp = await DroverInternal.SendAsync(http, req, ct); }
            catch (Exception ex) when ((ex is HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested)) && attempt < maxRetries)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(300 * (1 << attempt)), ct);
                continue;
            }
            var transient = resp.StatusCode is System.Net.HttpStatusCode.TooManyRequests or System.Net.HttpStatusCode.RequestTimeout || (int)resp.StatusCode >= 500;
            if (transient && attempt < maxRetries)
            {
                var delay = SentinelRestClient.ResolveRetryDelay(resp.Headers, maxDelay) ?? TimeSpan.FromMilliseconds(300 * (1 << attempt));
                resp.Dispose();
                if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
                continue;
            }
            return resp;
        }
    }

    private static string TruncateError(string body)
    {
        var single = Services.SecretScrubber.Scrub(body).Replace("\r", " ").Replace("\n", " ").Trim();
        return single.Length > 500 ? single[..500] + "..." : single;
    }

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }
}

public static class AzureDevOpsReporter
{
    public const string PrCommentMarker = "<!-- drover-sentinel-plan -->";
    public static string EscapeVsoValue(string input) => input.Replace("%", "%AZP25").Replace("\r", "%0D").Replace("\n", "%0A").Replace("[", "%5B").Replace("]", "%5D").Replace(";", "%3B");
    public static string EscapeVsoData(string input) => input.Replace("%", "%AZP25").Replace("\r", "%0D").Replace("\n", "%0A").Replace("##vso[", "##vso%5B", StringComparison.OrdinalIgnoreCase);
    public static string SanitizeLogLine(string input) => input.Replace("\r", " ").Replace("\n", " ").Replace("##vso[", "[vso-escaped:", StringComparison.OrdinalIgnoreCase);

    public static HashSet<string> CollectSensitiveThreatIntelNames(DroverBundle bundle)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var ti in bundle.ThreatIntelIndicators)
        {
            if (!DroverInternal.IsSensitiveTlp(ti.TlpLevel)) continue;
            if (!string.IsNullOrWhiteSpace(ti.Name)) names.Add(ti.Name);
            if (!string.IsNullOrWhiteSpace(ti.RawValue)) names.Add(ti.RawValue);
        }
        return names;
    }

    /// <summary>The findings without the values of sensitive indicators, for everything that is printed or saved as it is.</summary>
    public static ValidationReport Redact(ValidationReport report, IReadOnlySet<string>? sensitiveThreatIntelNames)
    {
        if (sensitiveThreatIntelNames is not { Count: > 0 }) return report;
        return new()
        {
            Issues = [.. report.Issues.Select(i => i.ResourceType.Equals("ThreatIntel", StringComparison.OrdinalIgnoreCase) && sensitiveThreatIntelNames.Contains(i.ResourceName)
                ? i with { ResourceName = "[REDACTED - sensitive TLP]", Message = $"[REDACTED sensitive indicator finding ({i.Code})]" } : i)]
        };
    }

    public static void WriteValidationLoggingCommands(ValidationReport report, TextWriter output, IReadOnlySet<string>? sensitiveThreatIntelNames = null)
    {
        int errs = 0, warns = 0;
        foreach (var issue in report.Issues)
        {
            if (issue.Severity == ValidationSeverity.Error) errs++; else if (issue.Severity == ValidationSeverity.Warning) warns++; else continue;
            var src = string.IsNullOrWhiteSpace(issue.SourcePath) ? "" : $";sourcepath={EscapeVsoValue(issue.SourcePath)}";
            var redactTi = sensitiveThreatIntelNames is { Count: > 0 } && issue.ResourceType.Equals("ThreatIntel", StringComparison.OrdinalIgnoreCase) && sensitiveThreatIntelNames.Contains(issue.ResourceName);
            var resName = redactTi ? "[REDACTED - sensitive TLP]" : issue.ResourceName;
            var msg = redactTi ? $"[REDACTED sensitive indicator finding ({issue.Code})]" : issue.Message;
            PipelineOutput.WriteCommand(output, $"##vso[task.logissue type={(issue.Severity == ValidationSeverity.Error ? "error" : "warning")};code={EscapeVsoValue(issue.Code)}{src}]{EscapeVsoData($"{issue.ResourceType}/{resName}: {msg}")}");
        }
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_ERROR_COUNT;isOutput=true]{errs}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_WARNING_COUNT;isOutput=true]{warns}");
    }

    public static void WritePlanLoggingCommands(DeploymentPlan plan, TextWriter output, string? summaryMarkdownPath = null, bool redactKql = false, IReadOnlySet<string>? sensitiveThreatIntelNames = null)
    {
        WriteValidationLoggingCommands(plan.Validation, output, sensitiveThreatIntelNames);
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_CREATE_COUNT;isOutput=true]{plan.CreateCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_UPDATE_COUNT;isOutput=true]{plan.UpdateCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_REPLACE_COUNT;isOutput=true]{plan.ReplaceCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_DELETE_COUNT;isOutput=true]{plan.DeleteCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_UPLOAD_COUNT;isOutput=true]{plan.UploadCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_UNCHANGED_COUNT;isOutput=true]{plan.UnchangedCount}");
        WriteSummary(summaryMarkdownPath, () => RenderPlanMarkdown(plan, redactKql, sensitiveThreatIntelNames), output);
    }

    public static void WriteDeploymentLoggingCommands(DeploymentSummary summary, TextWriter output, string? summaryMarkdownPath = null)
    {
        foreach (var r in summary.Results.Where(x => !x.Succeeded)) PipelineOutput.WriteCommand(output, $"##vso[task.logissue type=error]{EscapeVsoData($"{r.ResourceType}/{r.DisplayName}: {r.Message ?? "Deployment failed"}")}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_SUCCEEDED_COUNT;isOutput=true]{summary.SucceededCount}");
        PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_FAILED_COUNT;isOutput=true]{summary.FailedCount}");
        WriteSummary(summaryMarkdownPath, () => RenderDeploymentMarkdown(summary), output);
    }

    /// <summary>One set of pipeline messages and variables for the whole rollout. Findings shared by several workspaces are reported once.</summary>
    public static void WriteFleetLoggingCommands(string bundleName, IReadOnlyList<WorkspaceRolloutOutcome> outcomes, bool planOnly, TextWriter output, string? summaryMarkdownPath = null, bool redactKql = false, IReadOnlySet<string>? sensitiveThreatIntelNames = null)
    {
        foreach (var o in outcomes.Where(x => !x.Succeeded)) PipelineOutput.WriteCommand(output, $"##vso[task.logissue type=error]{EscapeVsoData($"{o.TargetName} ({o.WorkspaceName}): {o.ErrorMessage ?? "Rollout failed"}")}");
        if (planOnly)
        {
            var plans = outcomes.Where(o => o.Plan is not null).Select(o => o.Plan!).ToList();
            var findings = new ValidationReport();
            findings.Issues.AddRange(plans.SelectMany(p => p.Validation.Issues).DistinctBy(i => (i.Severity, i.Code, i.ResourceType, i.ResourceName, i.Message)));
            WriteValidationLoggingCommands(findings, output, sensitiveThreatIntelNames);
            foreach (var (name, count) in new[] { ("CREATE", plans.Sum(p => p.CreateCount)), ("UPDATE", plans.Sum(p => p.UpdateCount)), ("REPLACE", plans.Sum(p => p.ReplaceCount)), ("DELETE", plans.Sum(p => p.DeleteCount)), ("UPLOAD", plans.Sum(p => p.UploadCount)), ("UNCHANGED", plans.Sum(p => p.UnchangedCount)) })
                PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_{name}_COUNT;isOutput=true]{count}");
        }
        else
        {
            PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_SUCCEEDED_COUNT;isOutput=true]{outcomes.Sum(o => o.Summary?.SucceededCount ?? 0)}");
            // A workspace that was never deployed to counts as one failure, so the variable is not 0 when the rollout stopped early.
            PipelineOutput.WriteCommand(output, $"##vso[task.setvariable variable=DROVER_FAILED_COUNT;isOutput=true]{outcomes.Sum(o => Math.Max(o.Summary?.FailedCount ?? 0, o.Succeeded ? 0 : 1))}");
        }
        WriteSummary(summaryMarkdownPath, () => RenderFleetMarkdown(bundleName, outcomes, planOnly, redactKql, sensitiveThreatIntelNames), output);
    }

    public static string RenderFleetMarkdown(string bundleName, IReadOnlyList<WorkspaceRolloutOutcome> outcomes, bool planOnly, bool redactKql = false, IReadOnlySet<string>? sensitiveThreatIntelNames = null)
    {
        var ok = outcomes.Count(o => o.Succeeded);
        var sb = new StringBuilder().AppendLine(PrCommentMarker)
            .AppendLine($"## Drover Sentinel {(planOnly ? "Plan" : "Deployment")}: {EscapeMd(bundleName)} ({outcomes.Count} workspaces)").AppendLine()
            .AppendLine($"- **Succeeded**: `{ok}` | **Failed**: `{outcomes.Count - ok}` | **Changes**: `{outcomes.Sum(o => o.ChangeCount)}`").AppendLine()
            .AppendLine($"| Status | Target | Workspace | Changes | {(planOnly ? "Unchanged" : "Skipped")} | Message |").AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- |");
        foreach (var o in outcomes)
            sb.AppendLine($"| {(o.Succeeded ? "OK" : o.ConfirmationRequired ? "CONFIRM" : "FAILED")}{(o.IsCanary ? " (canary)" : "")} | {EscapeMd(o.TargetName)} | {EscapeMd(o.WorkspaceName)} | {o.ChangeCount} | {o.SkippedCount} | {EscapeMd(o.ErrorMessage ?? "")} |");
        foreach (var o in outcomes.Where(o => o.Plan is not null && (planOnly || o.ConfirmationRequired)))
            sb.AppendLine().Append(RenderPlanMarkdown(o.Plan!, redactKql, sensitiveThreatIntelNames).Replace(PrCommentMarker + Environment.NewLine, "", StringComparison.Ordinal));
        return sb.ToString();
    }

    private static void WriteSummary(string? path, Func<string> render, TextWriter output)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        var full = Path.GetFullPath(path); DroverInternal.AtomicWriteAllText(full, render());
        PipelineOutput.WriteCommand(output, $"##vso[task.uploadsummary]{EscapeVsoData(full)}");
    }

    public static string RenderPlanMarkdown(DeploymentPlan plan, bool redactKql = false, IReadOnlySet<string>? sensitiveThreatIntelNames = null)
    {
        var sb = new StringBuilder().AppendLine(PrCommentMarker)
            .AppendLine($"## Drover Sentinel Plan ({(plan.OfflineMode ? "Offline" : plan.WorkspaceName)})").AppendLine()
            .AppendLine($"- **Create**: `{plan.CreateCount}` | **Update**: `{plan.UpdateCount}` | **Replace**: `{plan.ReplaceCount}` | **Delete**: `{plan.DeleteCount}` | **Upload**: `{plan.UploadCount}` | **Unchanged**: `{plan.UnchangedCount}`")
            .AppendLine($"- **Validation**: {(plan.Validation.IsValid ? "PASSED" : "FAILED")} (`{plan.Validation.ErrorCount}` error(s), `{plan.Validation.WarningCount}` warning(s))").AppendLine();
        if (plan.SwitchedOff.Count > 0) sb.AppendLine($"**{EscapeMd(plan.DescribeSwitchedOff())}** `--keep-enabled` updates them and leaves them on.").AppendLine();
        sb.AppendLine("| Action | Resource Type | Name | Details |").AppendLine("| :--- | :--- | :--- | :--- |");
        foreach (var item in plan.Items)
            sb.AppendLine($"| {(item.Operation switch { PlanOperation.Create => "`+ Create`", PlanOperation.Update => "`~ Update`", PlanOperation.Replace => "`! Replace`", PlanOperation.Delete => "`- Delete`", PlanOperation.Upload => "`^ Upload`", PlanOperation.Unchanged => "`= Unchanged`", _ => "`- Skip`" })} | {item.ResourceType} | {EscapeMd(item.DisplayName)} | {EscapeMd(item.Reason)} |");
        var withDiffs = plan.Items.Where(i => i.Changes is { Count: > 0 }).ToList();
        if (withDiffs.Count > 0)
        {
            sb.AppendLine().AppendLine($"<details><summary>Field and KQL diffs ({withDiffs.Count} item(s))</summary>").AppendLine();
            foreach (var item in withDiffs)
            {
                sb.AppendLine($"#### {item.ResourceType}: {EscapeMd(item.DisplayName)}").AppendLine();
                foreach (var ch in item.Changes!)
                {
                    if (redactKql && ch.Field.Equals("query", StringComparison.OrdinalIgnoreCase))
                        sb.AppendLine($"- **{EscapeMd(ch.Field)}**: `[REDACTED KQL diff]`");
                    else if (!string.IsNullOrWhiteSpace(ch.UnifiedDiff))
                    {
                        var fence = MarkdownFenceFor(ch.UnifiedDiff);
                        sb.AppendLine($"- **{EscapeMd(ch.Field)}**:").Append(fence).AppendLine("diff").AppendLine(ch.UnifiedDiff).AppendLine(fence);
                    }
                    else
                        sb.AppendLine($"- **{EscapeMd(ch.Field)}**: {MdCode(ch.Before ?? "(none)")} -> {MdCode(ch.After ?? "(none)")}");
                }
                sb.AppendLine();
            }
            sb.AppendLine("</details>");
        }
        AppendIssues(sb, plan.Validation.Issues, sensitiveThreatIntelNames);
        return sb.ToString();
    }

    private static void AppendIssues(StringBuilder sb, IReadOnlyCollection<ValidationIssue> issues, IReadOnlySet<string>? sensitiveThreatIntelNames)
    {
        if (issues.Count == 0) return;
        sb.AppendLine().AppendLine("### Validation Notes");
        foreach (var i in issues)
        {
            var redactTi = sensitiveThreatIntelNames is { Count: > 0 } && i.ResourceType.Equals("ThreatIntel", StringComparison.OrdinalIgnoreCase) && sensitiveThreatIntelNames.Contains(i.ResourceName);
            var resName = redactTi ? "[REDACTED - sensitive TLP]" : i.ResourceName;
            var msg = redactTi ? $"[REDACTED sensitive indicator finding ({i.Code})]" : i.Message;
            sb.AppendLine($"- **[{i.Severity}] {MdCode(i.Code)}** {MdCode($"{i.ResourceType}/{resName}")}: {EscapeMd(msg)}");
        }
    }

    /// <summary>For a command that stopped before it had a plan or a result. Without it a pull request goes on showing the plan of an earlier commit.</summary>
    /// <param name="changing">Whether a deployment had started, so changes may have been made.</param>
    public static string RenderFailureMarkdown(string? message, ValidationReport? validation = null, IReadOnlySet<string>? sensitiveThreatIntelNames = null, bool changing = false)
    {
        var sb = new StringBuilder().AppendLine(PrCommentMarker).AppendLine("## Drover could not finish").AppendLine()
            .AppendLine(changing ? "This ended after changes had begun, so some may have been made. Anything Drover reported before is out of date." : "There is no plan or result for the latest changes. Anything Drover reported before is out of date.");
        if (!string.IsNullOrWhiteSpace(message))
        {
            var safeMessage = Services.SecretScrubber.Scrub(message).Trim();
            var fence = MarkdownFenceFor(safeMessage);
            sb.AppendLine().AppendLine(fence).AppendLine(safeMessage).AppendLine(fence);
        }
        if (validation is not null) AppendIssues(sb, validation.Issues, sensitiveThreatIntelNames);
        return sb.ToString();
    }

    /// <summary>The plan of a deployment that made no changes, because it would delete or replace something and nobody confirmed that.</summary>
    public static string RenderConfirmationMarkdown(DeploymentPlan plan, bool redactKql = false, IReadOnlySet<string>? sensitiveThreatIntelNames = null) =>
        RenderPlanMarkdown(plan, redactKql, sensitiveThreatIntelNames).Replace(PrCommentMarker + Environment.NewLine,
            $"{PrCommentMarker}{Environment.NewLine}**Nothing was changed.** {(plan.HasDestructiveChanges ? $"This would delete {plan.DeleteCount} and replace {plan.ReplaceCount} item(s). " : "")}{(plan.SwitchedOff.Count > 0 ? $"This would switch off {plan.SwitchedOff.Count} live rule(s); `--keep-enabled` updates them and leaves them on. " : "")}Run it again with `--yes` to confirm.{Environment.NewLine}{Environment.NewLine}", StringComparison.Ordinal);

    public static string RenderDeploymentMarkdown(DeploymentSummary summary)
    {
        var sb = new StringBuilder().AppendLine(PrCommentMarker)
            .AppendLine($"## Drover Sentinel Deployment ({(summary.DryRun ? "Dry Run" : "Live")})").AppendLine()
            .AppendLine(FormattableString.Invariant($"- **Succeeded**: `{summary.SucceededCount}` | **Failed**: `{summary.FailedCount}` | **Duration**: `{(summary.CompletedAt - summary.StartedAt).TotalSeconds:F2}s`")).AppendLine()
            .AppendLine("| Status | Resource Type | Name | Action | Message |").AppendLine("| :--- | :--- | :--- | :--- | :--- |");
        foreach (var r in summary.Results) sb.AppendLine($"| {(r.Succeeded ? "OK" : "FAILED")} | {r.ResourceType} | {EscapeMd(r.DisplayName)} | {r.Action} | {EscapeMd(r.Message ?? "")} |");
        return sb.ToString();
    }

    /// <summary>Drops control characters, which XML does not allow: one in a message would otherwise stop the whole report being written.</summary>
    private static string XmlText(string s) => string.Concat(s.Where(c => c is '\t' or '\n' or '\r' or (>= ' ' and not '\uFFFE' and not '\uFFFF')));

    public static string BuildJUnitXml(DroverBundle bundle, ValidationReport report, bool redactThreatIntel = false)
    {
        var sensitiveTi = redactThreatIntel ? CollectSensitiveThreatIntelNames(bundle) : null;
        var issuesByKey = report.Issues.GroupBy(i => $"{i.ResourceType}:{i.ResourceName}", StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var cases = new List<XElement>();
        var redactedSeq = 0;
        void AddCase(string type, string rawName, string? tlpOverride = null)
        {
            var name = string.IsNullOrWhiteSpace(rawName) ? "(unnamed)" : rawName; var key = $"{type}:{name}";
            var isRedacted = redactThreatIntel && type.Equals("ThreatIntel", StringComparison.OrdinalIgnoreCase) &&
                ((tlpOverride is not null && DroverInternal.IsSensitiveTlp(tlpOverride)) || (sensitiveTi is { Count: > 0 } && sensitiveTi.Contains(name)));
            var displayName = isRedacted ? $"[REDACTED - {tlpOverride ?? "sensitive TLP"}] #{++redactedSeq}" : name;
            var tc = new XElement("testcase", new XAttribute("classname", $"Drover.{type}"), new XAttribute("name", XmlText(displayName)));
            if (issuesByKey.TryGetValue(key, out var issues))
            {
                matched.Add(key);
                var errs = issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                var warns = issues.Where(i => i.Severity == ValidationSeverity.Warning).ToList();
                string Fmt(ValidationIssue i) => isRedacted ? $"[{i.Code}] [REDACTED sensitive indicator finding]" : XmlText($"[{i.Code}] {i.Message}");
                if (errs.Count > 0) tc.Add(new XElement("failure", new XAttribute("message", string.Join("; ", errs.Select(Fmt))), string.Join("\n", errs.Select(Fmt))));
                if (warns.Count > 0) tc.Add(new XElement("system-out", string.Join("\n", warns.Select(w => isRedacted ? $"[WARNING {w.Code}] [REDACTED sensitive indicator finding]" : XmlText($"[WARNING {w.Code}] {w.Message}")))));
            }
            cases.Add(tc);
        }
        foreach (var r in bundle.AnalyticRules) AddCase("AnalyticRule", r.DisplayName);
        foreach (var d in bundle.DefenderDetections) AddCase("DefenderDetection", d.DisplayName);
        foreach (var h in bundle.HuntingQueries) AddCase("HuntingQuery", h.DisplayName);
        foreach (var ti in bundle.ThreatIntelIndicators) AddCase("ThreatIntel", string.IsNullOrWhiteSpace(ti.Name) ? ti.RawValue : ti.Name, ti.TlpLevel);
        foreach (var wl in bundle.Watchlists) AddCase("Watchlist", wl.Alias);
        foreach (var a in bundle.AutomationRules) AddCase("AutomationRule", a.DisplayName);
        foreach (var wb in bundle.Workbooks) AddCase("Workbook", wb.DisplayName);
        foreach (var p in bundle.Parsers) AddCase("KqlParser", p.FunctionAlias);
        foreach (var ex in bundle.ExchangeBlockedDomains) AddCase("ExchangeBlockDomain", ex.Value);
        foreach (var (k, list) in issuesByKey) if (!matched.Contains(k)) AddCase(list[0].ResourceType, list[0].ResourceName);
        var fails = cases.Count(tc => tc.Element("failure") is not null);
        var suite = new XElement("testsuite", new XAttribute("name", XmlText($"DroverValidation:{bundle.Name}")), new XAttribute("tests", cases.Count), new XAttribute("failures", fails), new XAttribute("errors", 0), cases);
        return new XDocument(new XDeclaration("1.0", "utf-8", "yes"), new XElement("testsuites", new XAttribute("tests", cases.Count), new XAttribute("failures", fails), new XAttribute("errors", 0), suite)).ToString();
    }

    /// <summary>One test suite for each workspace, because overlays can make the same content valid in one and not in another.</summary>
    public static string BuildFleetJUnitXml(IReadOnlyList<WorkspaceRolloutOutcome> outcomes, bool redactThreatIntel = false)
    {
        var suites = new List<XElement>();
        foreach (var o in outcomes)
        {
            var name = XmlText($"DroverValidation:{o.TargetName} ({o.WorkspaceName})");
            if (o is { Bundle: not null, Plan: not null })
            {
                var suite = XDocument.Parse(BuildJUnitXml(o.Bundle, o.Plan.Validation, redactThreatIntel)).Root!.Element("testsuite")!;
                suite.SetAttributeValue("name", name); suites.Add(suite);
            }
            else
                suites.Add(new XElement("testsuite", new XAttribute("name", name), new XAttribute("tests", 1), new XAttribute("failures", 1), new XAttribute("errors", 0),
                    new XElement("testcase", new XAttribute("classname", "Drover.Workspace"), new XAttribute("name", XmlText(o.TargetName)), new XElement("failure", new XAttribute("message", XmlText(o.ErrorMessage ?? "No plan was produced"))))));
        }
        int Total(string attribute) => suites.Sum(s => (int)s.Attribute(attribute)!);
        return new XDocument(new XDeclaration("1.0", "utf-8", "yes"), new XElement("testsuites", new XAttribute("tests", Total("tests")), new XAttribute("failures", Total("failures")), new XAttribute("errors", 0), suites)).ToString();
    }

    public static async Task<string> PostOrUpdatePullRequestCommentAsync(AzureDevOpsEnvironment env, string markdownContent, HttpClient? httpClient = null, CancellationToken ct = default)
    {
        if (!env.CanCommentOnPullRequest) throw new InvalidOperationException("Azure DevOps PR context is incomplete. Ensure SYSTEM_COLLECTIONURI, SYSTEM_TEAMPROJECT, BUILD_REPOSITORY_ID, SYSTEM_PULLREQUEST_PULLREQUESTID, and SYSTEM_ACCESSTOKEN are set.");
        if (!Uri.TryCreate(env.CollectionUri!.Trim(), UriKind.Absolute, out var parsedCol) ||
            (!parsedCol.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !(parsedCol.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && parsedCol.IsLoopback)))
            throw new InvalidOperationException($"Azure DevOps collection URI must use https (got '{env.CollectionUri}').");
        var marker = CommentMarkerFor(env);
        markdownContent = FitPullRequestComment(markdownContent.Contains(PrCommentMarker, StringComparison.Ordinal) ? markdownContent.Replace(PrCommentMarker, marker, StringComparison.Ordinal) : $"{marker}\n{markdownContent}");
        if (!string.IsNullOrWhiteSpace(env.PipelineName)) markdownContent = $"{markdownContent.TrimEnd()}\n\nFrom pipeline {Code(env.PipelineName)}{(string.IsNullOrWhiteSpace(env.JobName) ? "" : $", job {Code(env.JobName)}")}.\n";
        var owns = httpClient is null; var http = httpClient ?? DroverInternal.CreateHttpClient(TimeSpan.FromSeconds(60));
        try
        {
            var prBase = $"{env.CollectionUri!.TrimEnd('/')}/{Uri.EscapeDataString(env.TeamProject!)}/_apis/git/repositories/{Uri.EscapeDataString(env.RepositoryId!)}/pullRequests/{Uri.EscapeDataString(env.PullRequestId!)}/threads";
            using var getResp = await AzureDevOpsOidcTokenProvider.SendWithRetryAsync(http, () => AuthReq(HttpMethod.Get, $"{prBase}?api-version=7.1", env.AccessToken!), ct);
            // Posting without knowing what is there would add a second comment. With a token it does not accept, Azure DevOps can answer with its sign-in page.
            JsonNode? threadsRoot = null;
            if (getResp.IsSuccessStatusCode)
                try { threadsRoot = JsonNode.Parse(await getResp.Content.ReadAsStringAsync(ct)); }
                catch (JsonException) { }
            if ((threadsRoot as JsonObject)?["value"] is not JsonArray threads)
                throw new InvalidOperationException($"Azure DevOps did not return the comments of PR #{env.PullRequestId} (HTTP {(int)getResp.StatusCode}), so the plan was not posted. Check that the build service may contribute to pull requests.");
            // Without one of its own, a job takes over the comment that all jobs shared in earlier versions
            foreach (var wanted in new[] { marker, PrCommentMarker }.Distinct())
            foreach (var thread in threads.OfType<JsonObject>())
            {
                if (thread["id"] is not JsonValue tidVal || !tidVal.TryGetValue<int>(out var tid) || thread["comments"] is not JsonArray comments) continue;
                var match = comments.OfType<JsonObject>().FirstOrDefault(c => (c["content"] is JsonValue cv && cv.TryGetValue<string>(out var cs) ? cs : "").Contains(wanted, StringComparison.Ordinal));
                if (match is null) continue;
                var cid = match["id"] is JsonValue cidVal && cidVal.TryGetValue<int>(out var parsedCid) ? parsedCid : 1;
                var patchBody = new JsonObject { ["content"] = markdownContent }.ToJsonString();
                using var patchResp = await AzureDevOpsOidcTokenProvider.SendWithRetryAsync(http, () => AuthReq(HttpMethod.Patch, $"{prBase}/{tid}/comments/{cid}?api-version=7.1", env.AccessToken!, patchBody), ct);
                patchResp.EnsureSuccessStatusCode();
                return $"Updated PR thread #{tid}";
            }
            var postBody = new JsonObject { ["comments"] = new JsonArray { new JsonObject { ["parentCommentId"] = 0, ["content"] = markdownContent, ["commentType"] = 1 } }, ["status"] = 1 }.ToJsonString();
            using var postResp = await AzureDevOpsOidcTokenProvider.SendWithRetryAsync(http, () => AuthReq(HttpMethod.Post, $"{prBase}?api-version=7.1", env.AccessToken!, postBody), ct);
            postResp.EnsureSuccessStatusCode();
            return "Created PR comment thread";
        }
        finally { if (owns) http.Dispose(); }
    }

    /// <summary>Azure DevOps refuses a comment that is too long, and the plan is then not shown at all.</summary>
    private const int MaxPullRequestCommentLength = 140_000;

    public static string FitPullRequestComment(string markdown, int maxLength = MaxPullRequestCommentLength)
    {
        if (markdown.Length <= maxLength) return markdown;
        var kept = markdown[..Math.Max(0, markdown.LastIndexOf('\n', Math.Max(0, maxLength - 500)))].TrimEnd();
        string? fence = null; var inDetails = false;
        foreach (var line in kept.Split('\n').Select(l => l.TrimEnd('\r')))
        {
            if (fence is not null) { if (line == fence) fence = null; }
            else if (line.StartsWith("```", StringComparison.Ordinal)) fence = new string('`', line.TakeWhile(c => c == '`').Count());
            else if (line.StartsWith("<details>", StringComparison.Ordinal)) inDetails = true;
            else if (line.StartsWith("</details>", StringComparison.Ordinal)) inDetails = false;
        }
        if (fence is not null) kept += "\n" + fence;
        if (inDetails) kept += "\n\n</details>";
        return kept + "\n\n**This is not the whole plan.** It is too long for one comment, so the rest was left out. Run Drover's plan command with differences shown to see all of it.\n";
    }

    private static string Code(string name) => $"`{name.Replace("`", "'", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal)}`";

    /// <summary>One comment for each pipeline job, so that jobs reporting on the same pull request do not overwrite each other.</summary>
    internal static string CommentMarkerFor(AzureDevOpsEnvironment env)
    {
        if (string.IsNullOrWhiteSpace(env.DefinitionId)) return PrCommentMarker;
        var job = string.Join('/', env.DefinitionId, env.StageName, env.PhaseName, env.JobName);
        return $"<!-- drover-sentinel-plan:{Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(job)))[..12]} -->";
    }

    private static string MarkdownFenceFor(string content)
    {
        var maxRun = 2; var cur = 0;
        foreach (var ch in content) { if (ch == '`') { if (++cur > maxRun) maxRun = cur; } else cur = 0; }
        return new string('`', maxRun + 1);
    }

    private static HttpRequestMessage AuthReq(HttpMethod m, string url, string token, string? json = null) { var r = new HttpRequestMessage(m, url); r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token); if (json is not null) r.Content = new StringContent(json, Encoding.UTF8, "application/json"); return r; }
    private static string EscapeMd(string s) => s.Replace("<", "&lt;").Replace(">", "&gt;").Replace("`", "&#96;").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
    private static string MdCode(string s)
    {
        var flat = s.Replace("\r", " ").Replace("\n", " ");
        var maxRun = 0; var cur = 0;
        foreach (var ch in flat) { if (ch == '`') { if (++cur > maxRun) maxRun = cur; } else cur = 0; }
        var ticks = new string('`', maxRun + 1);
        return flat.StartsWith('`') || flat.EndsWith('`') ? $"{ticks} {flat} {ticks}" : $"{ticks}{flat}{ticks}";
    }
}
