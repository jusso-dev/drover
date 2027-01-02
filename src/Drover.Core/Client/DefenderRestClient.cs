using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Polly;
using Polly.Retry;

namespace Drover.Core.Client;

public interface IDefenderClient
{
    DefenderTenantTarget Target { get; }
    Task<string> ResolveTenantKeyAsync(CancellationToken ct = default) => Task.FromResult(Target.ResolveTenantKey());
    Task<List<DefenderDetectionDefinition>> ListDetectionRulesAsync(CancellationToken ct = default);
    Task<DefenderDetectionDefinition?> GetDetectionRuleAsync(string id, CancellationToken ct = default);
    Task<DefenderDetectionDefinition> CreateDetectionRuleAsync(DefenderDetectionDefinition rule, CancellationToken ct = default);
    Task<DefenderDetectionDefinition> UpdateDetectionRuleAsync(string id, DefenderDetectionDefinition rule, DefenderDetectionDefinition? live = null, CancellationToken ct = default);
    Task DeleteDetectionRuleAsync(string id, CancellationToken ct = default);
    /// <summary>Lists raw Graph v1.0 detection rule objects for lossless backup.</summary>
    Task<List<JsonObject>> ListRawDetectionRulesAsync(CancellationToken ct = default);
    /// <summary>Creates or updates a raw Graph v1.0 detection rule object for backup restore.</summary>
    Task PutRawDetectionRuleAsync(string id, JsonObject rawRule, bool exists, CancellationToken ct = default);
    /// <summary>Lists a paged Microsoft Graph collection (v1.0 or beta relative path) using the Graph token.</summary>
    Task<List<JsonObject>> ListGraphCollectionAsync(string relativePath, CancellationToken ct = default) => Task.FromResult(new List<JsonObject>());
    /// <summary>Gets a single Microsoft Graph JSON object (v1.0 or beta relative path), returning null on 404.</summary>
    Task<JsonObject?> GetGraphObjectAsync(string relativePath, CancellationToken ct = default) => Task.FromResult<JsonObject?>(null);
}

public sealed class DefenderApiException(HttpStatusCode statusCode, string method, string url, string responseBody, string? errorCode = null, string? hint = null)
    : Exception(FormatMessage(statusCode, method, url, responseBody, errorCode, hint))
{
    public HttpStatusCode StatusCode { get; } = statusCode;
    public string Method { get; } = method;
    public string Url { get; } = url;
    public string ResponseBody { get; } = responseBody;
    public string? ErrorCode { get; } = errorCode;

    public bool IsAccessDenied => StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden;

    internal static string FormatMessage(HttpStatusCode statusCode, string method, string url, string responseBody, string? errorCode, string? hint)
    {
        var summary = TryExtractError(responseBody, out var parsedCode);
        var code = errorCode ?? parsedCode;
        var safeSummary = Services.SecretScrubber.Scrub(string.IsNullOrWhiteSpace(summary) ? responseBody : summary);
        if (string.IsNullOrWhiteSpace(summary) && safeSummary.Length > 800)
            safeSummary = safeSummary[..800] + "...";
        var codePart = string.IsNullOrWhiteSpace(code) ? "" : $" [{code}]";
        var safeUrl = Services.SecretScrubber.Scrub(url);
        var safeHint = string.IsNullOrWhiteSpace(hint) ? "" : " " + Services.SecretScrubber.Scrub(hint);
        return $"Microsoft Graph Defender API returned HTTP {(int)statusCode} ({statusCode}){codePart} for {method} {safeUrl}: {safeSummary}{safeHint}";
    }

    internal static string? TryExtractError(string body, out string? code)
    {
        code = null;
        if (string.IsNullOrWhiteSpace(body) || !body.AsSpan().TrimStart().StartsWith("{")) return null;
        try
        {
            if (JsonNode.Parse(body) is not JsonObject root) return null;
            var err = root["error"] as JsonObject ?? root;
            code = err["code"] is JsonValue cv && cv.TryGetValue<string>(out var cs) ? cs : null;
            var msg = err["message"] is JsonValue mv && mv.TryGetValue<string>(out var ms) ? ms : null;
            if (err["innerError"] is JsonObject inner && inner["message"] is JsonValue imv && imv.TryGetValue<string>(out var ims) && !string.IsNullOrWhiteSpace(ims))
                msg = string.IsNullOrWhiteSpace(msg) ? ims : $"{msg} {ims}";
            return string.IsNullOrWhiteSpace(msg) ? null : msg;
        }
        catch { return null; }
    }
}

/// <summary>
/// Microsoft Graph v1.0 client for Defender XDR custom detection rules
/// (<c>https://graph.microsoft.com/v1.0/security/rules/detectionRules</c>).
/// Diagnoses 401/403 permission gaps from token claims without ever logging token values,
/// and never mistakes a permission or transport failure for an empty tenant.
/// </summary>
public sealed class DefenderRestClient : IDefenderClient, IDisposable
{
    public const string DetectionRulesRelativePath = "/v1.0/security/rules/detectionRules";
    private const string AzureCliAppId = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";
    private const string ReadPermission = "CustomDetection.Read.All";
    private const string WritePermission = "CustomDetection.ReadWrite.All";

    private static readonly MediaTypeWithQualityHeaderValue JsonAccept = new("application/json");
    private static readonly ProductInfoHeaderValue UserAgent = new("Drover-Defender", "0.4.2");

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly IAccessTokenProvider _tokenProvider;
    private readonly SentinelClientOptions _options;
    private readonly Uri _graphUri;
    private readonly ResiliencePipeline<HttpResponseMessage> _safeRetryPipeline;
    private readonly ResiliencePipeline<HttpResponseMessage> _writeRetryPipeline;

    public DefenderTenantTarget Target { get; }

    public DefenderRestClient(DefenderTenantTarget target, IAccessTokenProvider tokenProvider, HttpClient? httpClient = null, SentinelClientOptions? options = null)
    {
        Target = target ?? throw new ArgumentNullException(nameof(target));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _options = options ?? new SentinelClientOptions { MaxRetries = 5, MaxRetryDelay = TimeSpan.FromSeconds(60) };
        _ownsHttp = httpClient is null;
        _http = httpClient ?? DroverInternal.CreateHttpClient(_options.HttpTimeout);
        _graphUri = new Uri(Target.GraphEndpoint);

        // GET and DELETE are idempotent: retry 429, 408, 5xx, and transport errors.
        _safeRetryPipeline = BuildRetryPipeline(retryServerErrors: true, retryTransportErrors: true);
        // POST and PATCH retry 429 and pre-send connection errors only (avoid duplicating/failing after mid-response timeout).
        _writeRetryPipeline = BuildRetryPipeline(retryServerErrors: false, retryTransportErrors: false);
    }

    private ResiliencePipeline<HttpResponseMessage> BuildRetryPipeline(bool retryServerErrors, bool retryTransportErrors)
    {
        if (_options.MaxRetries <= 0) return ResiliencePipeline<HttpResponseMessage>.Empty;
        var predicate = new PredicateBuilder<HttpResponseMessage>()
            .Handle<HttpRequestException>(ex => retryTransportErrors || ex.HttpRequestError == HttpRequestError.ConnectionError)
            .HandleResult(r => r.StatusCode == HttpStatusCode.TooManyRequests ||
                               (retryServerErrors && (r.StatusCode == HttpStatusCode.RequestTimeout || (int)r.StatusCode >= 500)));
        if (retryServerErrors)
            predicate = predicate.Handle<TaskCanceledException>(ex => !ex.CancellationToken.IsCancellationRequested);
        return new ResiliencePipelineBuilder<HttpResponseMessage>().AddRetry(new RetryStrategyOptions<HttpResponseMessage>
        {
            MaxRetryAttempts = _options.MaxRetries,
            BackoffType = DelayBackoffType.Exponential,
            UseJitter = true,
            Delay = _options.BaseRetryDelay,
            MaxDelay = _options.MaxRetryDelay,
            ShouldHandle = predicate,
            DelayGenerator = args => new ValueTask<TimeSpan?>(SentinelRestClient.ResolveRetryDelay(args.Outcome.Result?.Headers, _options.MaxRetryDelay)),
            OnRetry = args => { args.Outcome.Result?.Dispose(); return default; }
        }).Build();
    }

    private string RulesUrl => $"{Target.GraphEndpoint}{DetectionRulesRelativePath}";
    private string RuleUrl(string id) => $"{RulesUrl}/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(id, "Defender detection"))}";

    public async Task<List<DefenderDetectionDefinition>> ListDetectionRulesAsync(CancellationToken ct = default)
    {
        var raw = await ListRawDetectionRulesAsync(ct).ConfigureAwait(false);
        return raw.Select(DefenderDetectionLoader.FromLiveGraphObject)
            .OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<List<JsonObject>> ListRawDetectionRulesAsync(CancellationToken ct = default)
    {
        var items = new List<JsonObject>();
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var visitedPages = new HashSet<string>(StringComparer.Ordinal);
        string? nextUrl = RulesUrl;

        for (var page = 0; !string.IsNullOrWhiteSpace(nextUrl); page++)
        {
            if (page >= DroverInternal.MaxPages) throw DroverInternal.TooManyPages("Defender XDR custom detection rules");
            var resolved = nextUrl.StartsWith('/') && !nextUrl.StartsWith("//", StringComparison.Ordinal)
                ? (Uri.TryCreate(_graphUri, nextUrl, out var rel) ? rel.AbsoluteUri : nextUrl)
                : nextUrl;
            DroverInternal.EnsureAllowedEndpoint(_graphUri, resolved, "Microsoft Graph pagination");
            if (!visitedPages.Add(resolved)) throw DroverInternal.RepeatedPage("Defender XDR custom detection rules");

            var doc = await SendJsonAsync(HttpMethod.Get, resolved, null, isWrite: false, ct).ConfigureAwait(false);
            if (doc["value"] is not JsonArray arr)
                throw new InvalidOperationException($"Microsoft Graph returned a response without a 'value' list when reading Defender XDR custom detections from {resolved}. Refusing to treat the tenant as empty.");

            foreach (var node in arr)
            {
                if (node is not JsonObject obj) continue;
                var id = DefenderDetectionDefinition.GetString(obj, "id");
                if (string.IsNullOrWhiteSpace(id) || seenIds.Add(id))
                    items.Add((JsonObject)obj.DeepClone());
            }

            nextUrl = DefenderDetectionDefinition.GetString(doc, "@odata.nextLink");
        }

        return items;
    }

    public async Task<DefenderDetectionDefinition?> GetDetectionRuleAsync(string id, CancellationToken ct = default)
    {
        try
        {
            var doc = await SendJsonAsync(HttpMethod.Get, RuleUrl(id), null, isWrite: false, ct).ConfigureAwait(false);
            return DefenderDetectionLoader.FromLiveGraphObject(doc);
        }
        catch (DefenderApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    private string? _verifiedTokenTenantId;

    public async Task<string> ResolveTenantKeyAsync(CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(_verifiedTokenTenantId))
            return Target.ResolveTenantKey(_verifiedTokenTenantId);
        var token = await _tokenProvider.GetAccessTokenAsync(Target.TokenScope, ct).ConfigureAwait(false);
        var tid = ValidateAndExtractTokenTenant(token);
        if (!string.IsNullOrWhiteSpace(tid)) _verifiedTokenTenantId = tid;
        return Target.ResolveTenantKey(tid);
    }

    public async Task<DefenderDetectionDefinition> CreateDetectionRuleAsync(DefenderDetectionDefinition rule, CancellationToken ct = default)
    {
        var payload = rule.BuildGraphPayload(includeId: true);
        try
        {
            var doc = await SendJsonAsync(HttpMethod.Post, RulesUrl, payload, isWrite: true, ct).ConfigureAwait(false);
            return doc.Count > 0 ? DefenderDetectionLoader.FromLiveGraphObject(doc) : rule;
        }
        catch (DefenderApiException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            // If a retried POST hit 409 because the earlier attempt already succeeded, verify the live rule matches.
            var existing = await GetDetectionRuleAsync(rule.ResolveRuleId(), ct).ConfigureAwait(false);
            if (existing is not null && Services.ReconciliationEngine.DiffDefenderDetection(existing, rule).Operation == PlanOperation.Unchanged)
                return existing;
            throw;
        }
    }

    public async Task<DefenderDetectionDefinition> UpdateDetectionRuleAsync(string id, DefenderDetectionDefinition rule, DefenderDetectionDefinition? live = null, CancellationToken ct = default)
    {
        var hadDesc = !string.IsNullOrWhiteSpace(live?.Description);
        var payload = rule.BuildGraphPayload(includeId: false, liveHadDescription: hadDesc, liveDetectionAction: live?.Body["detectionAction"] as JsonObject);
        var doc = await SendJsonAsync(HttpMethod.Patch, RuleUrl(id), payload, isWrite: true, ct).ConfigureAwait(false);
        var updated = doc.Count > 0 ? DefenderDetectionLoader.FromLiveGraphObject(doc) : rule;
        if (doc.ContainsKey("id"))
        {
            var desiredActions = rule.AutomatedActions.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var keptActions = updated.AutomatedActions.Where(a => !desiredActions.Contains(a)).ToList();
            if (keptActions.Count > 0)
                throw new InvalidOperationException($"Defender saved the update to '{rule.DisplayName}', but the live detection still has automated response actions that are not in the file: {string.Join(", ", keptActions)}. Remove them in the Microsoft Defender portal.");
        }
        return updated;
    }

    public async Task DeleteDetectionRuleAsync(string id, CancellationToken ct = default)
    {
        try
        {
            await SendJsonAsync(HttpMethod.Delete, RuleUrl(id), null, isWrite: true, ct).ConfigureAwait(false);
        }
        catch (DefenderApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            // Already deleted.
        }
    }

    public async Task PutRawDetectionRuleAsync(string id, JsonObject rawRule, bool exists, CancellationToken ct = default)
    {
        var def = DefenderDetectionLoader.FromLiveGraphObject(rawRule);
        def.Id = id;
        if (exists)
            await UpdateDetectionRuleAsync(id, def, live: null, ct).ConfigureAwait(false);
        else
            await CreateDetectionRuleAsync(def, ct).ConfigureAwait(false);
    }

    public async Task<List<JsonObject>> ListGraphCollectionAsync(string relativePath, CancellationToken ct = default)
    {
        var items = new List<JsonObject>();
        var visitedPages = new HashSet<string>(StringComparer.Ordinal);
        string? nextUrl = relativePath.StartsWith("http", StringComparison.OrdinalIgnoreCase)
            ? relativePath
            : $"{Target.GraphEndpoint}{(relativePath.StartsWith('/') ? relativePath : "/" + relativePath)}";

        for (var page = 0; !string.IsNullOrWhiteSpace(nextUrl); page++)
        {
            if (page >= DroverInternal.MaxPages) throw DroverInternal.TooManyPages($"Microsoft Graph '{relativePath}'");
            var resolved = nextUrl.StartsWith('/') && !nextUrl.StartsWith("//", StringComparison.Ordinal)
                ? (Uri.TryCreate(_graphUri, nextUrl, out var rel) ? rel.AbsoluteUri : nextUrl)
                : nextUrl;
            DroverInternal.EnsureAllowedEndpoint(_graphUri, resolved, "Microsoft Graph pagination");
            if (!visitedPages.Add(resolved)) throw DroverInternal.RepeatedPage($"Microsoft Graph '{relativePath}'");

            var doc = await SendJsonAsync(HttpMethod.Get, resolved, null, isWrite: false, ct).ConfigureAwait(false);
            if (doc["value"] is JsonArray arr)
            {
                foreach (var node in arr)
                    if (node is JsonObject obj) items.Add((JsonObject)obj.DeepClone());
            }
            nextUrl = DefenderDetectionDefinition.GetString(doc, "@odata.nextLink");
        }
        return items;
    }

    public async Task<JsonObject?> GetGraphObjectAsync(string relativePath, CancellationToken ct = default)
    {
        var url = relativePath.StartsWith("http", StringComparison.OrdinalIgnoreCase)
            ? relativePath
            : $"{Target.GraphEndpoint}{(relativePath.StartsWith('/') ? relativePath : "/" + relativePath)}";
        DroverInternal.EnsureAllowedEndpoint(_graphUri, url, "Microsoft Graph request");
        try
        {
            return await SendJsonAsync(HttpMethod.Get, url, null, isWrite: false, ct).ConfigureAwait(false);
        }
        catch (DefenderApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    private async Task<JsonObject> SendJsonAsync(HttpMethod method, string url, JsonObject? body, bool isWrite, CancellationToken ct)
    {
        var bodyText = body?.ToJsonString();
        var pipeline = method == HttpMethod.Get || method == HttpMethod.Delete ? _safeRetryPipeline : _writeRetryPipeline;

        for (var authAttempt = 0; ; authAttempt++)
        {
            var token = await _tokenProvider.GetAccessTokenAsync(Target.TokenScope, ct).ConfigureAwait(false);
            var tokenTid = ValidateAndExtractTokenTenant(token);
            if (!string.IsNullOrWhiteSpace(tokenTid)) _verifiedTokenTenantId = tokenTid;
            using var resp = await pipeline.ExecuteAsync(async tokenCt =>
            {
                using var req = new HttpRequestMessage(method, url);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                req.Headers.Accept.Add(JsonAccept);
                req.Headers.UserAgent.Add(UserAgent);
                req.Headers.TryAddWithoutValidation("Prefer", "include-unknown-enum-members");
                if (bodyText is not null)
                    req.Content = new StringContent(bodyText, Encoding.UTF8, "application/json");
                return await DroverInternal.SendAsync(_http, req, tokenCt).ConfigureAwait(false);
            }, ct).ConfigureAwait(false);

            var text = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.Unauthorized && authAttempt == 0)
            {
                _tokenProvider.InvalidateToken(Target.TokenScope);
                continue;
            }

            if (!resp.IsSuccessStatusCode)
            {
                var hint = DiagnoseAccessFailure(resp.StatusCode, isWrite, token);
                DefenderApiException.TryExtractError(text, out var code);
                throw new DefenderApiException(resp.StatusCode, method.Method, url, text, code, hint);
            }

            if (string.IsNullOrWhiteSpace(text)) return new JsonObject();
            try
            {
                return JsonNode.Parse(text) as JsonObject
                    ?? throw new InvalidOperationException($"Microsoft Graph returned a non-object JSON payload for {method.Method} {url}.");
            }
            catch (JsonException ex)
            {
                throw new InvalidOperationException($"Microsoft Graph returned invalid JSON for {method.Method} {url}: {ex.Message}", ex);
            }
        }
    }

    /// <summary>
    /// Explains 401/403 responses using only non-secret JWT claim metadata (roles/scp/appid). Never includes the token itself.
    /// </summary>
    internal static string? DiagnoseAccessFailure(HttpStatusCode status, bool isWrite, string jwt)
    {
        if (status is not (HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)) return null;
        var needed = isWrite ? WritePermission : $"{ReadPermission} or {WritePermission}";
        var claims = TryReadJwtClaims(jwt);
        if (claims is not null)
        {
            var hasPerm = isWrite
                ? claims.Permissions.Contains(WritePermission)
                : claims.Permissions.Contains(ReadPermission) || claims.Permissions.Contains(WritePermission);
            if (!hasPerm)
            {
                if (claims.IsAzureCli && !claims.IsAppOnly)
                {
                    return $"The Graph token does not carry {needed}. The Azure CLI app cannot be granted Graph CustomDetection permissions; use an Entra app registration / service principal (AZURE_CLIENT_ID, AZURE_TENANT_ID, AZURE_CLIENT_SECRET) or pass a Graph token via --graph-token / GRAPH_ACCESS_TOKEN with {WritePermission} and admin consent. Azure roles such as Microsoft Sentinel Contributor do not grant this.";
                }
                var permKind = claims.IsAppOnly ? "application" : "delegated";
                return $"The Graph token is missing the {permKind} permission {needed}. Grant {needed} on the Entra app registration with admin consent. Azure roles such as Microsoft Sentinel Contributor do not grant this.";
            }
        }

        if (status == HttpStatusCode.Unauthorized)
            return "Microsoft Graph rejected the access token. Check --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID and obtain a fresh token for Microsoft Graph.";

        if (claims?.IsAppOnly == true)
            return $"The app token holds {needed}, but Defender XDR still refused the request. Confirm Microsoft Defender XDR is licensed and provisioned in this tenant, and that the Sentinel workspace is onboarded if the query reads Sentinel tables.";

        return $"The Graph permission is present, but the signed-in account lacks Defender XDR permissions. Assign Defender XDR Unified RBAC 'Detection tuning (Manage)' (or Entra role 'Security Administrator'). Azure roles such as Microsoft Sentinel Contributor do not grant this.";
    }

    private string? ValidateAndExtractTokenTenant(string jwt)
    {
        var claims = TryReadJwtClaims(jwt);
        var tid = claims?.TenantId;
        if (!string.IsNullOrWhiteSpace(tid) && !string.IsNullOrWhiteSpace(Target.TenantId) &&
            Guid.TryParse(Target.TenantId.Trim(), out var configuredGuid) &&
            Guid.TryParse(tid, out var tokenGuid) &&
            configuredGuid != tokenGuid)
        {
            throw new InvalidOperationException($"Refusing to call Microsoft Graph: the access token belongs to tenant '{tid}', which does not match the configured Defender tenant '{Target.TenantId.Trim()}'. Sign in to the right tenant or pass a matching GRAPH_ACCESS_TOKEN.");
        }
        return tid;
    }

    private sealed record JwtClaimsInfo(HashSet<string> Permissions, bool IsAppOnly, bool IsAzureCli, string? TenantId);

    private static JwtClaimsInfo? TryReadJwtClaims(string token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;
        var parts = token.Split('.');
        if (parts.Length < 2) return null;
        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            var bytes = Convert.FromBase64String(payload);
            if (JsonNode.Parse(bytes) is not JsonObject obj) return null;

            var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var isAppOnly = false;
            if (obj["roles"] is JsonArray roles)
            {
                isAppOnly = true;
                foreach (var r in roles)
                    if (r is JsonValue v && v.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s))
                        perms.Add(s.Trim());
            }
            if (obj["scp"] is JsonValue sv && sv.TryGetValue<string>(out var scp) && !string.IsNullOrWhiteSpace(scp))
            {
                foreach (var s in scp.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                    perms.Add(s.Trim());
            }
            var appId = DefenderDetectionDefinition.GetString(obj, "appid") ?? DefenderDetectionDefinition.GetString(obj, "azp");
            var isAzCli = string.Equals(appId, AzureCliAppId, StringComparison.OrdinalIgnoreCase);
            var tid = DefenderDetectionDefinition.GetString(obj, "tid");
            return new JwtClaimsInfo(perms, isAppOnly, isAzCli, tid);
        }
        catch
        {
            return null;
        }
    }

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }
}
