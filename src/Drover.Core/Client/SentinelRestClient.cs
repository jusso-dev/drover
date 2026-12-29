using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Converters.Sigma;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Polly;
using Polly.Retry;

namespace Drover.Core.Client;

public interface ISentinelClient
{
    SentinelWorkspaceTarget Target { get; }
    Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default);
    Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default);
    Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default) => Task.CompletedTask;
    /// <summary>Flips only the enabled flag of a live rule. Default re-upserts the parsed rule; the REST client patches the raw ARM resource so unmodelled properties survive.</summary>
    Task SetAnalyticRuleEnabledAsync(AnalyticRuleDefinition rule, bool enabled, CancellationToken ct = default) { rule.Enabled = enabled; return UpsertAnalyticRuleAsync(rule, ct); }
    Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default);
    Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default);
    Task DeleteSavedSearchAsync(string searchId, CancellationToken ct = default) => Task.CompletedTask;
    Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default);
    Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default);
    Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default);
    Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default);
    Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default) => Task.FromResult(new List<WatchlistMetadataInfo>());
    Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default);
    Task DeleteWatchlistAsync(string alias, CancellationToken ct = default) => Task.CompletedTask;
    Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default);
    Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default);
    Task DeleteAutomationRuleAsync(string ruleId, CancellationToken ct = default) => Task.CompletedTask;
    Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default) => Task.FromResult(new List<WorkbookDefinition>());
    Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default);
    Task DeleteWorkbookAsync(string workbookId, CancellationToken ct = default) => Task.CompletedTask;
    Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default);
    Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default);
    Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default);
    Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default);
    Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) => Task.FromResult(new WorkspaceSchemaCache { WorkspaceName = Target.WorkspaceName });
    Task<QueryTestResult> TestQueryAsync(string kqlQuery, TimeSpan? timespan = null, CancellationToken ct = default) => Task.FromResult(new QueryTestResult(true, kqlQuery, 0, TimeSpan.Zero));
    Task<RbacPreflightResult> CheckRbacPermissionsAsync(CancellationToken ct = default) => Task.FromResult(new RbacPreflightResult { WorkspaceName = Target.WorkspaceName });

    /// <summary>Runs a Log Analytics query and returns the first result table.</summary>
    Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) => throw new NotSupportedException("This client cannot run Log Analytics queries.");
    /// <summary>Lists raw ARM resources of a <see cref="RawResourceKinds"/> kind exactly as the API returns them (lossless, used by backup).</summary>
    Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default) => throw new NotSupportedException($"This client cannot list raw '{kind}' resources.");
    /// <summary>PUTs a raw ARM resource body of a <see cref="RawResourceKinds"/> kind (used by restore / migrate).</summary>
    Task PutRawResourceAsync(string kind, string name, JsonObject body, CancellationToken ct = default) => throw new NotSupportedException($"This client cannot write raw '{kind}' resources.");
    /// <summary>GETs any ARM resource by id (e.g. a playbook referenced by an automation rule). Null when not found.</summary>
    Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default) => Task.FromResult<JsonObject?>(null);
    Task<List<Dictionary<string, object?>>> ListWatchlistItemsAsync(string alias, CancellationToken ct = default) => Task.FromResult(new List<Dictionary<string, object?>>());
    /// <summary>Runs a Log Analytics query over an explicit UTC window (used by backtests).</summary>
    Task<KqlQueryResult> QueryLogsRangeAsync(string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default) => QueryLogsAsync(kql, to - from, ct);
    /// <summary>Lists GET collection items under any ARM path (paged). Used for role assignments, permissions, alert rule actions, Logic Apps.</summary>
    Task<List<JsonObject>> ListArmCollectionAsync(string path, string apiVersion, string? extraQuery = null, CancellationToken ct = default) => Task.FromResult(new List<JsonObject>());
    /// <summary>Workspace tables with plan and sub type (Classic = Data Collector API / legacy custom log).</summary>
    Task<List<TableInfo>> ListTablesAsync(CancellationToken ct = default) => Task.FromResult(new List<TableInfo>());
    /// <summary>A Content Hub catalog package with its packagedContent ARM template, or null.</summary>
    Task<JsonObject?> GetContentProductPackageAsync(string contentId, CancellationToken ct = default) => Task.FromResult<JsonObject?>(null);
    /// <summary>Read-modify-writes a live rule's ARM <c>properties</c>. Default re-upserts the parsed model; the REST client patches the raw resource so unmodelled properties survive.</summary>
    async Task UpdateAnalyticRuleRawAsync(AnalyticRuleDefinition rule, Action<JsonObject> mutateProperties, CancellationToken ct = default)
    {
        var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule);
        mutateProperties((JsonObject)payload["properties"]!);
        var updated = ContentLoaders.ParseAnalyticRuleJsonObject(payload, rule.SourcePath);
        updated.Id = rule.ResolveRuleId();
        await UpsertAnalyticRuleAsync(updated, ct);
    }
}

/// <summary>Raw ARM collections Drover can back up and restore. <c>watchlistItems:&lt;alias&gt;</c> addresses one watchlist's items.</summary>
public static class RawResourceKinds
{
    public const string AlertRules = "alertRules", AutomationRules = "automationRules", Watchlists = "watchlists", SavedSearches = "savedSearches",
        Workbooks = "workbooks", Metadata = "metadata", Settings = "settings", DataConnectors = "dataConnectors", ContentPackages = "contentPackages",
        DefenderDetections = "defenderDetections";
    public const string WatchlistItemsPrefix = "watchlistItems:";
    /// <summary>Backed-up ARM collections in restore order: parsers before the rules that call them, watchlists before rules that read them, rules before the automation rules that reference them.</summary>
    public static readonly string[] All = [ContentPackages, SavedSearches, Watchlists, AlertRules, AutomationRules, Workbooks, Settings, Metadata, DataConnectors];
    /// <summary>All backup/restore kinds including Microsoft Graph Defender XDR custom detections.</summary>
    public static readonly string[] AllWithDefender = [.. All, DefenderDetections];
    public static string WatchlistItems(string alias) => WatchlistItemsPrefix + alias;
}

public sealed partial class SentinelRestClient : ISentinelClient, IDisposable
{
    private static readonly MediaTypeWithQualityHeaderValue JsonAccept = new("application/json");
    private static readonly ProductInfoHeaderValue UserAgent = new("Drover-Sentinel", "0.4.0");
    private static readonly string[] MillisecondRetryHeaders = ["x-ms-retry-after-ms", "retry-after-ms"];

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly IAccessTokenProvider _tokenProvider;
    private readonly SentinelClientOptions _options;
    private readonly SlidingWindowRateLimiter _armWriteLimiter, _tiRateLimiter;
    private readonly ResiliencePipeline<HttpResponseMessage> _retryPipeline;
    private readonly Uri _managementUri;

    public SentinelWorkspaceTarget Target { get; }

    public SentinelRestClient(SentinelWorkspaceTarget target, IAccessTokenProvider tokenProvider, HttpClient? httpClient = null, int maxRetries = 4)
        : this(target, tokenProvider, httpClient, new SentinelClientOptions { MaxRetries = Math.Max(0, maxRetries) }) { }

    public SentinelRestClient(SentinelWorkspaceTarget target, IAccessTokenProvider tokenProvider, HttpClient? httpClient, SentinelClientOptions options)
    {
        Target = target ?? throw new ArgumentNullException(nameof(target));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _options = options ?? new SentinelClientOptions();
        _ownsHttp = httpClient is null;
        _http = httpClient ?? DroverInternal.CreateHttpClient(_options.HttpTimeout);
        _managementUri = new Uri(Target.ManagementEndpoint);
        _armWriteLimiter = new(_options.ArmWriteRequestsPerMinute, TimeSpan.FromMinutes(1));
        _tiRateLimiter = new(_options.ThreatIntelRequestsPerMinute, TimeSpan.FromMinutes(1));
        _retryPipeline = _options.MaxRetries <= 0 ? ResiliencePipeline<HttpResponseMessage>.Empty : new ResiliencePipelineBuilder<HttpResponseMessage>().AddRetry(new RetryStrategyOptions<HttpResponseMessage>
        {
            MaxRetryAttempts = _options.MaxRetries, BackoffType = DelayBackoffType.Exponential, UseJitter = true, Delay = _options.BaseRetryDelay, MaxDelay = _options.MaxRetryDelay,
            ShouldHandle = new PredicateBuilder<HttpResponseMessage>().Handle<HttpRequestException>().Handle<TaskCanceledException>(ex => !ex.CancellationToken.IsCancellationRequested).HandleResult(r => r.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout || (int)r.StatusCode >= 500),
            DelayGenerator = args => new ValueTask<TimeSpan?>(ResolveRetryDelay(args.Outcome.Result?.Headers, _options.MaxRetryDelay)),
            OnRetry = args => { args.Outcome.Result?.Dispose(); return default; }
        }).Build();
    }

    public static TimeSpan? ResolveRetryAfterDelay(RetryConditionHeaderValue? header, TimeSpan maxDelay)
    {
        if (header is null) return null;
        TimeSpan? raw = header.Delta ?? (header.Date.HasValue ? header.Date.Value - DateTimeOffset.UtcNow : null);
        return raw is null ? null : raw.Value < TimeSpan.Zero ? TimeSpan.Zero : raw.Value > maxDelay ? maxDelay : raw.Value;
    }

    /// <summary>Resolves retry delay from standard Retry-After or Azure millisecond throttling headers (retry-after-ms, x-ms-retry-after-ms).</summary>
    public static TimeSpan? ResolveRetryDelay(HttpResponseHeaders? headers, TimeSpan maxDelay)
    {
        if (headers is null) return null;
        if (ResolveRetryAfterDelay(headers.RetryAfter, maxDelay) is { } std) return std;
        foreach (var headerName in MillisecondRetryHeaders)
        {
            if (headers.TryGetValues(headerName, out var vals))
            {
                var raw = vals.FirstOrDefault()?.Trim();
                if (!string.IsNullOrEmpty(raw) && double.TryParse(raw, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var ms) && !double.IsNaN(ms) && !double.IsInfinity(ms))
                {
                    if (ms <= 0) return TimeSpan.Zero;
                    var ts = ms >= maxDelay.TotalMilliseconds ? maxDelay : TimeSpan.FromMilliseconds(ms);
                    return ts > maxDelay ? maxDelay : ts;
                }
            }
        }
        return null;
    }

    private string BuildUrl(string path, string ver, string extra = "") => $"{Target.ManagementEndpoint.TrimEnd('/')}{path}?api-version={ver}{extra}";
    private string SiUrl(string rel, bool preview = false, string extra = "") => BuildUrl($"{Target.SecurityInsightsBasePath}/{rel}", preview ? Target.SecurityInsightsPreviewApiVersion : Target.SecurityInsightsApiVersion, extra);
    private string WsUrl(string rel, string? ver = null) => BuildUrl($"{Target.WorkspaceResourcePath}/{rel}", ver ?? Target.OperationalInsightsApiVersion);
    private string WbUrl(string suffix = "", string extra = "") => BuildUrl($"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Insights/workbooks{suffix}", Target.WorkbooksApiVersion, extra);
    private static string? Str(JsonObject? o, string k) => o?[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static int? Int(JsonObject? o, string k) => o?[k] is JsonValue v && (v.TryGetValue<int>(out var i) || (v.TryGetValue<string>(out var s) && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out i))) ? i : null;
    private static bool? Bool(JsonObject? o, string k) => o?[k] is JsonValue v && v.TryGetValue<bool>(out var b) ? b : null;
    private static List<string> StrArr(JsonNode? n) => n is JsonArray a ? a.Select(x => x is JsonValue v && v.TryGetValue<string>(out var s) ? s : null).OfType<string>().Where(x => !string.IsNullOrWhiteSpace(x)).ToList() : [];

    // --- Analytic Rules ---
    public async Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) =>
        DeployedNames.MarkLive((await GetPagedArrayAsync(SiUrl("alertRules", preview: true), ct)).OfType<JsonObject>().Select(ParseAnalyticRuleFromArm).OfType<AnalyticRuleDefinition>().ToList(), Target);

    private async Task<string?> TitleAsync(string url, CancellationToken ct) => await TryGetJsonObjectAsync(url, ct) is { } live ? Str(live["properties"] as JsonObject, "displayName") ?? "" : null;

    public static AnalyticRuleDefinition? ParseAnalyticRuleFromArm(JsonObject obj) =>
        obj["properties"] is JsonObject ? ContentLoaders.ParseAnalyticRuleJsonObject(obj, null, defaultEnabled: false, null, null) : null;

    public async Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default)
    {
        var ruleId = await DeployedNames.ResolveForWriteAsync(rule, Target, name => TitleAsync(SiUrl($"alertRules/{Uri.EscapeDataString(name)}", preview: true), ct));
        var escapedId = Uri.EscapeDataString(ruleId);
        var desiredKind = string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind;
        var isNrt = desiredKind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
        var url = SiUrl($"alertRules/{escapedId}", preview: isNrt);
        var previewUrl = SiUrl($"alertRules/{escapedId}", preview: true);

        var existing = await TryGetJsonObjectAsync(previewUrl, ct);
        if (existing is not null && Str(existing, "kind") is { Length: > 0 } ek && !ek.Equals(desiredKind, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(ReconciliationEngine.KindChangeRefused(ek, desiredKind));
        var effectiveUrl = url;
        var payload = SentinelPayloadBuilder.MergeExistingArmResource(existing, SentinelPayloadBuilder.BuildAnalyticRulePayload(rule), "sentinelEntitiesMappings", "alertDynamicProperties");
        SentinelPayloadBuilder.KeepAlertDynamicProperties(existing, payload);
        try
        {
            try { await SendJsonAsync(HttpMethod.Put, effectiveUrl, payload, ct); }
            catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.BadRequest && ex.ResponseBody.Contains("Unsupported api-version", StringComparison.OrdinalIgnoreCase) && !isNrt)
            {
                effectiveUrl = previewUrl;
                await SendJsonAsync(HttpMethod.Put, effectiveUrl, payload, ct);
            }
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.BadRequest && ex.ResponseBody.Contains("No valid tactic corresponding to the technique", StringComparison.OrdinalIgnoreCase))
        {
            var rejected = RejectedTechRegex().Matches(ex.ResponseBody).Select(m => m.Groups[1].Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (rejected.Count == 0) throw;
            if (payload["properties"] is JsonObject props) { StripRejectedTechniques(props, "techniques", rejected); StripRejectedTechniques(props, "subTechniques", rejected); }
            await SendJsonAsync(HttpMethod.Put, effectiveUrl, payload, ct);
        }
    }

    private static void StripRejectedTechniques(JsonObject props, string key, HashSet<string> rejected)
    {
        if (props[key] is not JsonArray arr) return;
        var kept = new JsonArray();
        foreach (var node in arr)
        {
            if (node is not JsonValue jv || !jv.TryGetValue<string>(out var rawStr)) continue;
            var s = rawStr.Trim();
            if (string.IsNullOrEmpty(s)) continue;
            var dot = s.IndexOf('.');
            if (rejected.Contains(s) || (dot > 0 && rejected.Contains(s[..dot]))) continue;
            kept.Add(s);
        }
        if (kept.Count > 0) props[key] = kept; else props.Remove(key);
    }

    public async Task SetAnalyticRuleEnabledAsync(AnalyticRuleDefinition rule, bool enabled, CancellationToken ct = default)
    {
        await UpdateAnalyticRuleRawAsync(rule, props => props["enabled"] = enabled, ct);
        rule.Enabled = enabled;
    }

    public async Task UpdateAnalyticRuleRawAsync(AnalyticRuleDefinition rule, Action<JsonObject> mutateProperties, CancellationToken ct = default)
    {
        var url = SiUrl($"alertRules/{Uri.EscapeDataString(rule.ResolveRuleId())}", preview: true);
        for (var attempt = 1; ; attempt++)
        {
            var existing = await TryGetJsonObjectAsync(url, ct) ?? throw new InvalidOperationException($"Analytic rule '{rule.DisplayName}' ({rule.ResolveRuleId()}) was not found in workspace '{Target.WorkspaceName}'.");
            if (existing["properties"] is not JsonObject props) throw new InvalidOperationException($"Analytic rule '{rule.ResolveRuleId()}' has no properties object.");
            // Send back the live resource with only the requested change (etag keeps it optimistic-concurrency safe); drop read-only fields.
            mutateProperties(props); props.Remove("lastModifiedUtc");
            var payload = new JsonObject { ["kind"] = existing["kind"]?.DeepClone(), ["properties"] = props.DeepClone() };
            if (existing["etag"] is { } etag) payload["etag"] = etag.DeepClone();
            // Someone saved the rule since it was read: make the same change to what they saved
            try { await SendJsonAsync(HttpMethod.Put, url, payload, ct); return; }
            catch (SentinelApiException ex) when (ex.StatusCode is HttpStatusCode.Conflict or HttpStatusCode.PreconditionFailed && attempt < 3) { }
        }
    }

    public Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default) => SendDeleteIgnoreNotFoundAsync(SiUrl($"alertRules/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(ruleId, "AnalyticRule"))}", preview: true), ct);

    // --- Saved Searches ---
    private string SavedSearchUrl(string name) => WsUrl($"savedSearches/{Uri.EscapeDataString(name)}");
    internal async Task<(List<HuntingQueryDefinition> Hunts, List<KqlParserDefinition> Parsers)> ListSavedSearchesSplitAsync(CancellationToken ct = default)
    {
        var hunts = new List<HuntingQueryDefinition>(); var parsers = new List<KqlParserDefinition>();
        foreach (var obj in (await GetPagedArrayAsync(WsUrl("savedSearches"), ct)).OfType<JsonObject>())
        {
            if (obj["properties"] is not JsonObject p) continue;
            var cat = Str(p, "category") ?? "";
            if (cat.Equals("Hunting Queries", StringComparison.OrdinalIgnoreCase))
            {
                var h = new HuntingQueryDefinition { Id = Str(obj, "name") ?? "", DisplayName = Str(p, "displayName") ?? "", Category = cat, Query = Str(p, "query") ?? "" };
                if (p["tags"] is JsonArray tags) ContentLoaders.ApplySavedSearchTags(tags, h);
                hunts.Add(h);
            }
            if (Str(p, "functionAlias") is { Length: > 0 } alias)
            {
                var desc = (p["tags"] as JsonArray)?.OfType<JsonObject>().Select(t => string.Equals(Str(t, "name"), "description", StringComparison.OrdinalIgnoreCase) ? Str(t, "value") : null).FirstOrDefault(v => v is not null) ?? "";
                parsers.Add(new() { Id = Str(obj, "name") ?? "", DisplayName = Str(p, "displayName") ?? alias, FunctionAlias = alias, FunctionParameters = Str(p, "functionParameters"), Category = cat.Length > 0 ? cat : "Parsers", Description = desc, Query = Str(p, "query") ?? "" });
            }
        }
        return (DeployedNames.MarkLive(hunts, Target), DeployedNames.MarkLive(parsers, Target));
    }

    public async Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => (await ListSavedSearchesSplitAsync(ct)).Hunts;
    public async Task UpsertHuntingQueryAsync(HuntingQueryDefinition h, CancellationToken ct = default) => await SendJsonAsync(HttpMethod.Put, SavedSearchUrl(await DeployedNames.ResolveForWriteAsync(h, Target, name => TitleAsync(SavedSearchUrl(name), ct))), SentinelPayloadBuilder.BuildHuntingQueryPayload(h), ct);
    public Task DeleteSavedSearchAsync(string searchId, CancellationToken ct = default) => SendDeleteIgnoreNotFoundAsync(WsUrl($"savedSearches/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(searchId, "SavedSearch")!)}"), ct);
    public async Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => (await ListSavedSearchesSplitAsync(ct)).Parsers;
    public async Task UpsertParserAsync(KqlParserDefinition p, CancellationToken ct = default)
    {
        var url = SavedSearchUrl(await DeployedNames.ResolveForWriteAsync(p, Target, name => TitleAsync(SavedSearchUrl(name), ct)));
        // The request replaces the parser, so a category the file does not mention has to be sent back as it is
        var live = string.IsNullOrWhiteSpace(p.Category) ? await TryGetJsonObjectAsync(url, ct) : null;
        await SendJsonAsync(HttpMethod.Put, url, SentinelPayloadBuilder.BuildKqlParserPayload(p, live?["properties"] is JsonObject props ? Str(props, "category") : null), ct);
    }

    // --- Threat Intelligence ---
    public async Task<string> ResolveWorkspaceIdAsync(CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(Target.WorkspaceId)) return Target.WorkspaceId;
        var node = await SendJsonAsync(HttpMethod.Get, BuildUrl(Target.WorkspaceResourcePath, Target.OperationalInsightsApiVersion), null, ct) as JsonObject;
        var cid = Str(node?["properties"] as JsonObject, "customerId");
        if (string.IsNullOrWhiteSpace(cid)) throw new InvalidOperationException($"Could not resolve Log Analytics WorkspaceId (properties.customerId) for workspace '{Target.WorkspaceName}'.");
        Target.WorkspaceId = cid; Target.Location ??= Str(node, "location");
        return cid;
    }

    public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) =>
        UploadThreatIntelIndicatorsWithCheckpointAsync(indicators, sourceSystem, 0, null, ct);

    public async Task<int> UploadThreatIntelIndicatorsWithCheckpointAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem, int startBatchIndex, Action<int, int>? onBatchCompleted, CancellationToken ct = default)
    {
        const int batchSize = 100;
        var list = indicators as IList<ThreatIntelIndicator> ?? indicators.ToList();
        if (list.Count == 0) return 0;
        var wsId = await ResolveWorkspaceIdAsync(ct);
        var url = $"{ResolveThreatIntelEndpoint(Target.ManagementEndpoint)}/workspaces/{Uri.EscapeDataString(wsId)}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview";

        int uploaded = 0, totalBatches = (list.Count + batchSize - 1) / batchSize;
        var rejected = new List<string>();
        for (var b = Math.Max(0, startBatchIndex); b < totalBatches; b++)
        {
            var start = b * batchSize; var count = Math.Min(batchSize, list.Count - start);
            var batch = new List<ThreatIntelIndicator>(count);
            for (var i = 0; i < count; i++) batch.Add(list[start + i]);
            await _tiRateLimiter.WaitAsync(ct);
            var resp = await SendJsonAsync(HttpMethod.Post, url, SentinelPayloadBuilder.BuildThreatIntelUploadPayload(batch, sourceSystem), ct, applyArmWriteLimiter: false) as JsonObject;
            var errArr = resp?["errors"] as JsonArray;
            var failedIndices = new HashSet<string>(StringComparer.Ordinal);
            var unindexedErrors = 0;
            if (errArr is not null)
                foreach (var err in errArr.OfType<JsonObject>())
                {
                    var recIdx = err["recordIndex"]?.ToString();
                    if (!string.IsNullOrWhiteSpace(recIdx)) failedIndices.Add(recIdx); else unindexedErrors++;
                    rejected.Add($"batch[{b}] record[{recIdx ?? "?"}]: {err["errorMessages"]?.ToJsonString() ?? err.ToJsonString()}");
                }
            uploaded += Math.Max(0, batch.Count - (failedIndices.Count + unindexedErrors));
            // Once something was rejected there is nothing to skip: the next upload has to send that batch again, or it would be forgotten
            if (rejected.Count == 0) onBatchCompleted?.Invoke(b, uploaded);
        }
        if (rejected.Count > 0) throw new InvalidOperationException($"Threat intelligence upload rejected {rejected.Count} indicator(s) ({uploaded} succeeded): {string.Join("; ", rejected.Take(5))}");
        return uploaded;
    }

    // --- Watchlists ---
    public async Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => (await ListWatchlistsAsync(ct)).Select(w => w.Alias).ToList();

    public async Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default)
    {
        var result = new List<WatchlistMetadataInfo>();
        foreach (var o in (await GetPagedArrayAsync(SiUrl("watchlists"), ct)).OfType<JsonObject>())
        {
            var p = o["properties"] as JsonObject;
            var alias = Str(p, "watchlistAlias") ?? Str(o, "name");
            if (string.IsNullOrWhiteSpace(alias)) continue;
            result.Add(new() { Alias = alias, DisplayName = Str(p, "displayName") ?? alias, Description = Str(p, "description") ?? "", Provider = Str(p, "provider") ?? "", ItemsSearchKey = Str(p, "itemsSearchKey") ?? "", ProvisioningState = Str(p, "provisioningState") ?? "", Etag = Str(o, "etag"), Labels = StrArr(p?["labels"]) });
        }
        return result;
    }

    public async Task UpsertWatchlistAsync(WatchlistDefinition wl, CancellationToken ct = default)
    {
        var alias = Uri.EscapeDataString(wl.Alias); var wlUrl = SiUrl($"watchlists/{alias}");
        var existing = await TryGetJsonObjectAsync(wlUrl, ct);
        var existingKey = Str(existing?["properties"] as JsonObject, "itemsSearchKey");

        if (existing is null) { await CreateWatchlistAsync(wl, ct); return; }
        if (!string.IsNullOrWhiteSpace(existingKey) && !existingKey.Equals(wl.ItemsSearchKey, StringComparison.OrdinalIgnoreCase)) { await ReplaceWatchlistAsync(wl, existing, ct); return; }

        await WaitForWatchlistProvisioningAsync(wlUrl, await SendJsonAsync(HttpMethod.Put, wlUrl, SentinelPayloadBuilder.MergeExistingArmResource(existing, SentinelPayloadBuilder.BuildWatchlistPayload(wl, false)), ct) as JsonObject, ct);
        // A file without rows says nothing about them, so it must not clear the live ones
        if (wl.Items.Count == 0) return;
        var (desired, puts, deletes, _) = CompareWatchlistRows(wl, (await GetPagedArrayAsync(SiUrl($"watchlists/{alias}/watchlistItems"), ct)).OfType<JsonObject>());
        foreach (var (index, id) in puts) await SendJsonAsync(HttpMethod.Put, SiUrl($"watchlists/{alias}/watchlistItems/{Uri.EscapeDataString(id)}"), desired[index], ct);
        foreach (var id in deletes) await SendDeleteIgnoreNotFoundAsync(SiUrl($"watchlists/{alias}/watchlistItems/{Uri.EscapeDataString(id)}"), ct);
    }

    private async Task CreateWatchlistAsync(WatchlistDefinition wl, CancellationToken ct, int conflictRetries = 0)
    {
        var alias = Uri.EscapeDataString(wl.Alias); var wlUrl = SiUrl($"watchlists/{alias}");
        var payload = SentinelPayloadBuilder.BuildWatchlistPayload(wl, includeRawContent: true);
        var hasRaw = (payload["properties"] as JsonObject)?.ContainsKey("rawContent") == true;
        for (var attempt = 0; ; attempt++)
            try { await WaitForWatchlistProvisioningAsync(wlUrl, await SendJsonAsync(HttpMethod.Put, wlUrl, payload, ct) as JsonObject, ct); break; }
            catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.Conflict && attempt < conflictRetries) { await Task.Delay(_options.LroPollInterval, ct); }
        if (hasRaw || wl.Items.Count == 0) return;
        var (rows, creates, _, _) = CompareWatchlistRows(wl, []);
        foreach (var (index, id) in creates) await SendJsonAsync(HttpMethod.Put, SiUrl($"watchlists/{alias}/watchlistItems/{id}"), rows[index], ct);
    }

    /// <summary>
    /// Sentinel cannot change a watchlist's search key, so the watchlist is deleted and created again. Rules read a missing watchlist as
    /// an empty one, so the old version is read first, and put back when the new one cannot be created.
    /// </summary>
    private async Task ReplaceWatchlistAsync(WatchlistDefinition wl, JsonObject existing, CancellationToken ct)
    {
        const int conflictRetries = 5; // The deletion may still be finishing
        var p = existing["properties"] as JsonObject;
        var old = new WatchlistDefinition
        {
            Alias = wl.Alias, DisplayName = Str(p, "displayName") ?? wl.Alias, Description = Str(p, "description") ?? "", Provider = Str(p, "provider") ?? "Drover", Source = Str(p, "source") ?? "Local file",
            ItemsSearchKey = Str(p, "itemsSearchKey") ?? "", DefaultDuration = Str(p, "defaultDuration") ?? "P14D", Labels = StrArr(p?["labels"]), Items = await ListWatchlistItemsAsync(wl.Alias, ct)
        };
        if (wl.Items.Count == 0 && old.Items.Count > 0)
        {
            // As in an update, a file without rows says nothing about them, so the live ones move to the new watchlist
            if (old.Items.Any(row => string.IsNullOrWhiteSpace(TryGetDictCI(row, wl.ItemsSearchKey))))
                throw new InvalidOperationException($"Not changed: the file for watchlist '{wl.Alias}' has no rows, and some of the {old.Items.Count} live rows have no value for the new search key '{wl.ItemsSearchKey}'. Add the rows to the file, or delete the watchlist first.");
            wl = new() { Alias = wl.Alias, DisplayName = wl.DisplayName, Description = wl.Description, Provider = wl.Provider, Source = wl.Source, SourcePath = wl.SourcePath, ItemsSearchKey = wl.ItemsSearchKey, DefaultDuration = wl.DefaultDuration, Labels = wl.Labels, Items = old.Items };
        }
        await DeleteWatchlistAsync(wl.Alias, ct);
        try { await CreateWatchlistAsync(wl, ct, conflictRetries); }
        catch (Exception ex)
        {
            // Not the caller's token: a stopped run must not leave the watchlist missing either
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(5)); string outcome;
            try { await DeleteWatchlistAsync(wl.Alias, limit.Token); await CreateWatchlistAsync(old, limit.Token, conflictRetries); outcome = $"The previous version was put back ({old.Items.Count} rows)."; }
            catch (Exception again) { outcome = $"The previous version could not be put back ({again.Message}), so watchlist '{wl.Alias}' is missing or incomplete until the next successful deployment."; }
            if (ex is OperationCanceledException && ct.IsCancellationRequested) throw new OperationCanceledException($"{ex.Message} {outcome}", ex, ct);
            throw new InvalidOperationException($"{ex.Message} {outcome}", ex);
        }
    }

    /// <summary>What a deployment would do to the rows of a live watchlist. <c>Changed</c> counts the puts that rewrite an existing item.</summary>
    internal static (List<JsonObject> Bodies, List<(int Index, string Id)> Puts, List<string> Deletes, int Changed) CompareWatchlistRows(WatchlistDefinition wl, IEnumerable<JsonObject> liveItems)
    {
        var live = new List<WatchlistRow>();
        foreach (var obj in liveItems)
            if (Str(obj, "name") is { Length: > 0 } name && (obj["properties"] as JsonObject)?["itemsKeyValue"] is JsonObject kvp)
                live.Add(new(name, TryGetJsonCI(kvp, wl.ItemsSearchKey) ?? "", CanonicalizeFlat(kvp)));
        var bodies = wl.Items.Select(SentinelPayloadBuilder.BuildWatchlistItemPayload).ToList();
        var (puts, deletes) = PlanWatchlistRows(wl.Alias, [.. wl.Items.Zip(bodies, (item, body) =>
            new WatchlistRow(null, TryGetDictCI(item, wl.ItemsSearchKey) ?? "", CanonicalizeFlat((body["properties"] as JsonObject)!["itemsKeyValue"] as JsonObject)))], live);
        var liveIds = live.Select(r => r.Id!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return (bodies, puts, deletes, puts.Count(p => liveIds.Contains(p.Id)));
    }

    internal sealed record WatchlistRow(string? Id, string Key, string Canonical);

    /// <summary>
    /// Which rows to write (index into <paramref name="desired"/>, and the item ID to write it to) and which live items to delete.
    /// Search key values can repeat, so rows are paired one to one: identical rows first, then a changed row with a live one that has
    /// the same key, and only then are new items added.
    /// </summary>
    internal static (List<(int Index, string Id)> Puts, List<string> Deletes) PlanWatchlistRows(string alias, IReadOnlyList<WatchlistRow> desired, IReadOnlyList<WatchlistRow> live)
    {
        var pending = new List<int>(); var puts = new List<(int, string)>();
        var byContent = live.GroupBy(r => r.Canonical, StringComparer.Ordinal).ToDictionary(g => g.Key, g => new Queue<WatchlistRow>(g), StringComparer.Ordinal);
        var kept = new HashSet<WatchlistRow>(ReferenceEqualityComparer.Instance);
        for (var i = 0; i < desired.Count; i++)
            if (byContent.TryGetValue(desired[i].Canonical, out var same) && same.TryDequeue(out var match)) kept.Add(match); else pending.Add(i);

        var byKey = live.Where(r => !kept.Contains(r) && !string.IsNullOrWhiteSpace(r.Key)).GroupBy(r => r.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => new Queue<WatchlistRow>(g), StringComparer.OrdinalIgnoreCase);
        var used = live.Select(r => r.Id!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var i in pending)
        {
            var row = desired[i];
            if (!string.IsNullOrWhiteSpace(row.Key) && byKey.TryGetValue(row.Key, out var changed) && changed.TryDequeue(out var target)) { kept.Add(target); puts.Add((i, target.Id!)); continue; }
            var seed = $"watchlist:{alias}:{(string.IsNullOrWhiteSpace(row.Key) ? row.Canonical : row.Key)}";
            var id = DeterministicGuid.FromString(seed).ToString();
            for (var n = 2; !used.Add(id); n++) id = DeterministicGuid.FromString($"{seed}#{n}").ToString();
            puts.Add((i, id));
        }
        return (puts, [.. live.Where(r => !kept.Contains(r)).Select(r => r.Id!)]);
    }

    public Task DeleteWatchlistAsync(string alias, CancellationToken ct = default) => SendDeleteIgnoreNotFoundAsync(SiUrl($"watchlists/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(alias, "Watchlist")!)}"), ct);

    private async Task WaitForWatchlistProvisioningAsync(string wlUrl, JsonObject? latest, CancellationToken ct)
    {
        var state = Str(latest?["properties"] as JsonObject, "provisioningState");
        if (string.IsNullOrWhiteSpace(state) || state.Equals("Succeeded", StringComparison.OrdinalIgnoreCase)) return;
        if (state.Equals("Failed", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"Watchlist provisioning failed at '{wlUrl}'.");
        var deadline = DateTimeOffset.UtcNow + _options.LroTimeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(_options.LroPollInterval, ct);
            state = Str((await SendJsonAsync(HttpMethod.Get, wlUrl, null, ct) as JsonObject)?["properties"] as JsonObject, "provisioningState");
            if (string.IsNullOrWhiteSpace(state) || state.Equals("Succeeded", StringComparison.OrdinalIgnoreCase)) return;
            if (state.Equals("Failed", StringComparison.OrdinalIgnoreCase) || state.Equals("Canceled", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"Watchlist provisioning ended in state '{state}' at '{wlUrl}'.");
        }
        throw new TimeoutException($"Timed out waiting for watchlist provisioningState to reach Succeeded at '{wlUrl}'.");
    }

    // --- Automation Rules & Workbooks ---
    public async Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default)
    {
        var rules = new List<AutomationRuleDefinition>();
        foreach (var obj in (await GetPagedArrayAsync(SiUrl("automationRules"), ct)).OfType<JsonObject>())
        {
            if (obj["properties"] is not JsonObject p) continue;
            var logic = p["triggeringLogic"] as JsonObject;
            var rule = new AutomationRuleDefinition
            {
                Id = Str(obj, "name") ?? "", Etag = Str(obj, "etag"), DisplayName = Str(p, "displayName") ?? "", Order = Int(p, "order") ?? 1,
                Enabled = Bool(logic, "isEnabled") ?? true, TriggersOn = Str(logic, "triggersOn") ?? "Incidents", TriggersWhen = Str(logic, "triggersWhen") ?? "Created",
                ExpirationTimeUtc = Str(logic, "expirationTimeUtc") is { } s && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt) ? dt : null
            };
            if (logic?["conditions"] is JsonArray conds) foreach (var c in conds.OfType<JsonObject>()) rule.Conditions.Add(ParseAutomationCondition(c));
            if (p["actions"] is JsonArray acts)
                foreach (var a in acts.OfType<JsonObject>()) rule.Actions.Add(ParseAutomationAction(a));
            rules.Add(rule);
        }
        return DeployedNames.MarkLive(rules, Target);
    }

    /// <summary>Reads an action in ARM form, with its settings under <c>actionConfiguration</c>.</summary>
    public static AutomationRuleAction ParseAutomationAction(JsonObject a)
    {
        var cfg = a["actionConfiguration"] as JsonObject;
        return new()
        {
            Order = Int(a, "order") ?? 1, ActionType = Str(a, "actionType") ?? "ModifyProperties",
            Severity = Str(cfg, "severity"), Status = Str(cfg, "status"), Classification = Str(cfg, "classification"),
            ClassificationReason = Str(cfg, "classificationReason"), ClassificationComment = Str(cfg, "classificationComment"),
            OwnerObjectId = Str(cfg?["owner"] as JsonObject, "objectId"), LogicAppResourceId = Str(cfg, "logicAppResourceId"),
            TenantId = Str(cfg, "tenantId"), TaskTitle = Str(cfg, "title"), TaskDescription = Str(cfg, "description"),
            Labels = (cfg?["labels"] as JsonArray)?.OfType<JsonObject>().Select(l => Str(l, "labelName")).OfType<string>().Where(x => !string.IsNullOrWhiteSpace(x)).ToList() ?? []
        };
    }

    /// <summary>Models Property / PropertyChanged conditions; anything else is kept verbatim so a round trip never widens the rule.</summary>
    public static AutomationRuleCondition ParseAutomationCondition(JsonObject c)
    {
        var type = Str(c, "conditionType") ?? "Property"; var cp = c["conditionProperties"] as JsonObject;
        var modelled = cp is not null && (type.Equals("Property", StringComparison.OrdinalIgnoreCase) || type.Equals("PropertyChanged", StringComparison.OrdinalIgnoreCase)) && Str(cp, "propertyName") is { Length: > 0 };
        if (!modelled) return new() { ConditionType = type, PropertyName = Str(cp, "propertyName") ?? Str(cp, "arrayType") ?? "", RawJson = c.ToJsonString() };
        return new() { ConditionType = type.Equals("Property", StringComparison.OrdinalIgnoreCase) ? null : type, PropertyName = Str(cp, "propertyName") ?? "", Operator = Str(cp, "operator") ?? "Contains", ChangeType = Str(cp, "changeType"), PropertyValues = StrArr(cp!["propertyValues"]) };
    }

    public async Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default)
    {
        var url = SiUrl($"automationRules/{Uri.EscapeDataString(await DeployedNames.ResolveForWriteAsync(rule, Target, name => TitleAsync(SiUrl($"automationRules/{Uri.EscapeDataString(name)}"), ct)))}");
        await SendJsonAsync(HttpMethod.Put, url, SentinelPayloadBuilder.MergeExistingArmResource(await TryGetJsonObjectAsync(url, ct), SentinelPayloadBuilder.BuildAutomationRulePayload(rule)), ct);
    }

    public Task DeleteAutomationRuleAsync(string ruleId, CancellationToken ct = default) => SendDeleteIgnoreNotFoundAsync(SiUrl($"automationRules/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(ruleId, "AutomationRule")!)}"), ct);

    public async Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default)
    {
        var wbs = new List<WorkbookDefinition>();
        foreach (var obj in (await GetPagedArrayAsync(WbUrl("", $"&category=sentinel&canFetchContent=true&sourceId={Uri.EscapeDataString(Target.WorkspaceResourcePath)}"), ct)).OfType<JsonObject>())
        {
            if (obj["properties"] is not JsonObject p) continue;
            var serializedData = Str(p, "serializedData") ?? p["serializedData"]?.ToJsonString() ?? "{}";
            var wb = new WorkbookDefinition { Id = Str(obj, "name") ?? "", Etag = Str(obj, "etag"), DisplayName = Str(p, "displayName") ?? "", Category = Str(p, "category") ?? "sentinel", Location = Str(obj, "location") ?? "", Version = Str(p, "version") ?? "Notebook/1.0", SerializedData = serializedData };
            if (obj["tags"] is JsonObject tags) foreach (var (k, v) in tags) if (v is JsonValue jv && jv.TryGetValue<string>(out var tv)) wb.Tags[k] = tv; else if (v is not null) wb.Tags[k] = v.ToJsonString();
            wbs.Add(wb);
        }
        return DeployedNames.MarkLive(wbs, Target);
    }

    public async Task UpsertWorkbookAsync(WorkbookDefinition wb, CancellationToken ct = default)
    {
        var url = WbUrl($"/{Uri.EscapeDataString(await DeployedNames.ResolveForWriteAsync(wb, Target, name => TitleAsync(WbUrl($"/{Uri.EscapeDataString(name)}"), ct)))}");
        var existing = await TryGetJsonObjectAsync(url, ct);
        // Azure refuses to move a workbook, and a new one belongs where the workspace is unless told otherwise
        if (existing is null && string.IsNullOrWhiteSpace(wb.Location)) await WorkspaceLocationAsync(ct);
        var payload = SentinelPayloadBuilder.MergeExistingArmResource(existing, SentinelPayloadBuilder.BuildWorkbookPayload(wb, Target));
        if (Str(existing, "location") is { Length: > 0 } location) payload["location"] = location;
        await SendJsonAsync(HttpMethod.Put, url, payload, ct);
    }

    public Task DeleteWorkbookAsync(string workbookId, CancellationToken ct = default) => SendDeleteIgnoreNotFoundAsync(WbUrl($"/{Uri.EscapeDataString(DroverInternal.ValidateResourceId(workbookId, "Workbook")!)}"), ct);

    // --- Content Hub ---
    public async Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default)
    {
        var items = await GetPagedArrayAsync(SiUrl("contentProductPackages"), ct);
        var instMap = (await ListInstalledContentHubPackagesAsync(ct)).GroupBy(p => p.ContentId, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var list = new List<ContentHubPackageInfo>();
        foreach (var obj in items.OfType<JsonObject>())
        {
            if (obj["properties"] is not JsonObject p) continue;
            var cid = Str(p, "contentId") ?? Str(obj, "name") ?? ""; var name = Str(p, "displayName") ?? cid;
            if (!string.IsNullOrWhiteSpace(filter) && !name.Contains(filter, StringComparison.OrdinalIgnoreCase) && !cid.Contains(filter, StringComparison.OrdinalIgnoreCase)) continue;
            instMap.TryGetValue(cid, out var inst);
            list.Add(new() { ContentId = cid, PackageId = Str(obj, "name") ?? cid, DisplayName = name, Version = Str(p, "version") ?? "", ContentKind = Str(p, "contentKind") ?? "Solution", Author = Str(p["author"] as JsonObject, "name"), Publisher = Str(p, "publisherDisplayName"), Description = Str(p, "description"), IsInstalled = inst is not null, InstalledVersion = inst?.Version });
        }
        return list;
    }

    public async Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) =>
        (await GetPagedArrayAsync(SiUrl("contentPackages"), ct)).OfType<JsonObject>().Where(o => o["properties"] is JsonObject).Select(o =>
        {
            var p = (JsonObject)o["properties"]!; var cid = Str(p, "contentId") ?? Str(o, "name") ?? ""; var ver = Str(p, "version") ?? "";
            return new ContentHubPackageInfo { ContentId = cid, PackageId = Str(o, "name") ?? cid, DisplayName = Str(p, "displayName") ?? cid, Version = ver, ContentKind = Str(p, "contentKind") ?? "Solution", IsInstalled = true, InstalledVersion = ver };
        }).ToList();

    public async Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default)
    {
        var list = new List<ContentTemplateInfo>();
        foreach (var obj in (await GetPagedArrayAsync(SiUrl("contentTemplates", extra: "&$expand=properties/mainTemplate"), ct)).OfType<JsonObject>())
        {
            if (obj["properties"] is not JsonObject p) continue;
            var pkgId = Str(p, "packageId") ?? "";
            if (!string.IsNullOrWhiteSpace(packageId) && !pkgId.Equals(packageId, StringComparison.OrdinalIgnoreCase)) continue;
            list.Add(new() { Name = Str(obj, "name") ?? "", ContentId = Str(p, "contentId") ?? "", DisplayName = Str(p, "displayName") ?? "", ContentKind = Str(p, "contentKind") ?? "", Version = Str(p, "version") ?? "", PackageId = pkgId, RawMainTemplateJson = p["mainTemplate"]?.ToJsonString() });
        }
        return list;
    }

    public async Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default)
    {
        var doc = await ResolveContentProductPackageAsync(contentId, ct) ?? throw new InvalidOperationException($"Content Hub product package '{contentId}' was not found in catalog.");
        var p = doc["properties"] as JsonObject ?? throw new InvalidOperationException($"Content Hub product package '{contentId}' returned empty properties.");
        var pkgName = Str(doc, "name") ?? contentId; var resolvedCid = Str(p, "contentId") ?? contentId; var resolvedVer = Str(p, "version") ?? version ?? "1.0.0"; // the catalogue only has this one, whatever was asked for
        if (p["packagedContent"] is JsonObject packaged) { await DeployContentHubArmPackageAsync(resolvedCid, resolvedVer, packaged, ct); return; }

        await SendJsonAsync(HttpMethod.Put, SiUrl($"contentPackages/{Uri.EscapeDataString(pkgName)}"), new JsonObject { ["properties"] = new JsonObject { ["contentId"] = resolvedCid, ["contentProductId"] = Str(p, "contentProductId") ?? pkgName, ["contentKind"] = Str(p, "contentKind") ?? "Solution", ["version"] = resolvedVer, ["displayName"] = Str(p, "displayName") ?? resolvedCid, ["description"] = Str(p, "description") ?? "", ["isFeatured"] = Str(p, "isFeatured") ?? "NotSet", ["source"] = p["source"]?.DeepClone(), ["author"] = p["author"]?.DeepClone(), ["support"] = p["support"]?.DeepClone(), ["dependencies"] = p["dependencies"]?.DeepClone() } }, ct);
        var filter = Uri.EscapeDataString($"properties/packageId eq '{resolvedCid.Replace("'", "''")}'");
        foreach (var tpl in (await GetPagedArrayAsync(SiUrl("contentProductTemplates", extra: $"&$filter={filter}"), ct)).OfType<JsonObject>())
            if (Str(tpl, "name") is { Length: > 0 } tn && tpl["properties"] is JsonObject tp)
                await SendJsonAsync(HttpMethod.Put, SiUrl($"contentTemplates/{Uri.EscapeDataString(tn)}"), new JsonObject { ["properties"] = tp.DeepClone() }, ct);
    }

    private async Task<JsonObject?> ResolveContentProductPackageAsync(string id, CancellationToken ct)
    {
        if (await TryGetJsonObjectAsync(SiUrl($"contentProductPackages/{Uri.EscapeDataString(id)}", extra: "&$expand=properties/packagedContent"), ct) is { } direct) return direct;
        foreach (var obj in (await GetPagedArrayAsync(SiUrl("contentProductPackages"), ct)).OfType<JsonObject>())
        {
            var name = Str(obj, "name"); var p = obj["properties"] as JsonObject;
            if (string.Equals(Str(p, "contentId"), id, StringComparison.OrdinalIgnoreCase) || string.Equals(Str(p, "contentProductId"), id, StringComparison.OrdinalIgnoreCase) || string.Equals(name, id, StringComparison.OrdinalIgnoreCase))
                return !string.IsNullOrWhiteSpace(name) ? await TryGetJsonObjectAsync(SiUrl($"contentProductPackages/{Uri.EscapeDataString(name)}", extra: "&$expand=properties/packagedContent"), ct) ?? obj : obj;
        }
        return null;
    }

    private async Task<string?> WorkspaceLocationAsync(CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(Target.Location))
            Target.Location = Str(await TryGetJsonObjectAsync(BuildUrl(Target.WorkspaceResourcePath, Target.OperationalInsightsApiVersion), ct), "location");
        return Target.Location;
    }

    private async Task DeployContentHubArmPackageAsync(string contentId, string version, JsonObject packagedContent, CancellationToken ct)
    {
        var loc = await WorkspaceLocationAsync(ct) ?? "eastus";
        var deployParams = new JsonObject();
        if (packagedContent["parameters"] is JsonObject declared)
            foreach (var (pn, _) in declared)
            {
                if (pn.Equals("workspace", StringComparison.OrdinalIgnoreCase) || pn.Equals("workspaceName", StringComparison.OrdinalIgnoreCase)) deployParams[pn] = new JsonObject { ["value"] = Target.WorkspaceName };
                else if (pn.Equals("workspace-location", StringComparison.OrdinalIgnoreCase) || pn.Equals("location", StringComparison.OrdinalIgnoreCase)) deployParams[pn] = new JsonObject { ["value"] = loc };
            }
        else { deployParams["workspace"] = new JsonObject { ["value"] = Target.WorkspaceName }; deployParams["workspace-location"] = new JsonObject { ["value"] = loc }; }
        var deployName = $"drover-ch-{DeterministicGuid.FromString($"arm-deploy:{contentId}:{version}").ToString("N")[..12]}";
        await SendJsonAsync(HttpMethod.Put, BuildUrl($"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Resources/deployments/{deployName}", "2022-09-01"), new JsonObject { ["properties"] = new JsonObject { ["mode"] = "Incremental", ["template"] = packagedContent.DeepClone(), ["parameters"] = deployParams } }, ct);
    }

    // --- Schema, Live Query Test, RBAC ---
    public async Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default)
    {
        var cache = new WorkspaceSchemaCache { WorkspaceName = Target.WorkspaceName, WorkspaceId = Target.WorkspaceId, ExportedAt = DateTimeOffset.UtcNow };
        foreach (var obj in (await GetPagedArrayAsync(WsUrl("tables", "2022-10-01"), ct)).OfType<JsonObject>())
        {
            var tName = Str(obj, "name");
            if (string.IsNullOrWhiteSpace(tName) || (obj["properties"] as JsonObject)?["schema"] is not JsonObject schema) continue;
            var table = new TableSchemaDefinition { Name = tName }; var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var arrName in new[] { "standardColumns", "columns" })
                if (schema[arrName] is JsonArray cols)
                    foreach (var c in cols.OfType<JsonObject>()) if (Str(c, "name") is { Length: > 0 } cn && seen.Add(cn)) table.Columns.Add(new() { Name = cn, Type = Str(c, "type") ?? "string" });
            if (table.Columns.Count > 0) cache.Tables.Add(table);
        }
        return cache;
    }

    internal static string ResolveLogAnalyticsEndpoint(string managementEndpoint) =>
        managementEndpoint.Contains("usgov", StringComparison.OrdinalIgnoreCase) ? "https://api.loganalytics.us"
        : managementEndpoint.Contains("china", StringComparison.OrdinalIgnoreCase) ? "https://api.loganalytics.azure.cn"
        : "https://api.loganalytics.io";

    internal static string ResolveThreatIntelEndpoint(string managementEndpoint) =>
        managementEndpoint.Contains("usgov", StringComparison.OrdinalIgnoreCase) ? "https://api.ti.sentinel.azure.us"
        : managementEndpoint.Contains("china", StringComparison.OrdinalIgnoreCase) ? "https://api.ti.sentinel.azure.cn"
        : "https://api.ti.sentinel.azure.com";

    private string LogAnalyticsEndpoint => ResolveLogAnalyticsEndpoint(Target.ManagementEndpoint);

    private async Task<JsonObject?> PostLogAnalyticsQueryAsync(string kql, string timespan, CancellationToken ct)
    {
        var wsId = await ResolveWorkspaceIdAsync(ct); var la = LogAnalyticsEndpoint;
        return await SendJsonAsync(HttpMethod.Post, $"{la}/v1/workspaces/{Uri.EscapeDataString(wsId)}/query", new JsonObject { ["query"] = kql, ["timespan"] = timespan }, ct, scopeOverride: $"{la}/.default", applyArmWriteLimiter: false) as JsonObject;
    }

    public async Task<QueryTestResult> TestQueryAsync(string kqlQuery, TimeSpan? timespan = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var trimmed = Validation.KqlText.TrimTail(kqlQuery);
        var dryRun = TailTakeOrRenderRegex().IsMatch(trimmed) ? trimmed : $"{trimmed}\n| take 1";
        try
        {
            var resp = await PostLogAnalyticsQueryAsync(dryRun, timespan.HasValue ? System.Xml.XmlConvert.ToString(timespan.Value) : "PT1H", ct);
            return new(true, dryRun, (((resp?["tables"] as JsonArray)?.FirstOrDefault() as JsonObject)?["rows"] as JsonArray)?.Count ?? 0, sw.Elapsed);
        }
        catch (SentinelApiException ex) { return new(false, dryRun, 0, sw.Elapsed, ExtractLogAnalyticsError(ex.ResponseBody)); }
    }

    public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) =>
        QueryLogsCoreAsync(kql, System.Xml.XmlConvert.ToString(timespan ?? TimeSpan.FromDays(1)), ct);

    public Task<KqlQueryResult> QueryLogsRangeAsync(string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default) =>
        QueryLogsCoreAsync(kql, $"{from.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)}/{to.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)}", ct);

    public async Task<List<JsonObject>> ListArmCollectionAsync(string path, string apiVersion, string? extraQuery = null, CancellationToken ct = default)
    {
        if (!path.StartsWith('/')) throw new ArgumentException("ARM path must start with '/'.", nameof(path));
        try { return (await GetPagedArrayAsync(BuildUrl(path.TrimEnd('/'), apiVersion, extraQuery ?? ""), ct)).OfType<JsonObject>().ToList(); }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { return []; }
    }

    public async Task<List<TableInfo>> ListTablesAsync(CancellationToken ct = default)
    {
        var list = new List<TableInfo>();
        foreach (var obj in (await GetPagedArrayAsync(WsUrl("tables", "2022-10-01"), ct)).OfType<JsonObject>())
        {
            if (Str(obj, "name") is not { Length: > 0 } name || obj["properties"] is not JsonObject p) continue;
            var schema = p["schema"] as JsonObject;
            var t = new TableInfo { Name = name, Plan = Str(p, "plan") ?? "Analytics", SubType = Str(schema, "tableSubType") ?? "", TableType = Str(schema, "tableType") ?? "", RetentionInDays = Int(p, "retentionInDays"), TotalRetentionInDays = Int(p, "totalRetentionInDays") };
            foreach (var arr in new[] { "standardColumns", "columns" })
                if (schema?[arr] is JsonArray cols) foreach (var c in cols.OfType<JsonObject>()) if (Str(c, "name") is { Length: > 0 } cn && !t.Columns.Contains(cn, StringComparer.OrdinalIgnoreCase)) t.Columns.Add(cn);
            list.Add(t);
        }
        return list;
    }

    public Task<JsonObject?> GetContentProductPackageAsync(string contentId, CancellationToken ct = default) => ResolveContentProductPackageAsync(contentId, ct);

    private async Task<KqlQueryResult> QueryLogsCoreAsync(string kql, string timespan, CancellationToken ct)
    {
        JsonObject? resp;
        try { resp = await PostLogAnalyticsQueryAsync(kql, timespan, ct); }
        catch (SentinelApiException ex) { throw new InvalidOperationException($"Log Analytics query failed: {ExtractLogAnalyticsError(ex.ResponseBody)}", ex); }
        // The answer to a query that hit a limit is a success with an error in it, next to the rows it got to
        if (resp?["error"] is JsonObject) throw new InvalidOperationException($"Log Analytics returned only part of the result, so it was not used: {ExtractLogAnalyticsError(resp.ToJsonString())}");
        var result = new KqlQueryResult();
        if ((resp?["tables"] as JsonArray)?.FirstOrDefault() is not JsonObject table) return result;
        if (table["columns"] is JsonArray cols) result.Columns = cols.OfType<JsonObject>().Select(c => Str(c, "name") ?? "").ToList();
        if (table["rows"] is JsonArray rows)
            foreach (var row in rows.OfType<JsonArray>())
            {
                var d = new Dictionary<string, string?>(result.Columns.Count, StringComparer.OrdinalIgnoreCase);
                for (var i = 0; i < result.Columns.Count && i < row.Count; i++)
                    d[result.Columns[i]] = row[i] switch { null => null, JsonValue v when v.TryGetValue<string>(out var s) => s, var n => n.ToJsonString() };
                result.Rows.Add(d);
            }
        return result;
    }

    // --- Raw resources (backup / restore / migrate) ---
    private string RawCollectionUrl(string kind) => kind switch
    {
        RawResourceKinds.AlertRules or RawResourceKinds.DataConnectors => SiUrl(kind, preview: true),
        RawResourceKinds.AutomationRules or RawResourceKinds.Watchlists or RawResourceKinds.Metadata or RawResourceKinds.Settings or RawResourceKinds.ContentPackages => SiUrl(kind),
        RawResourceKinds.SavedSearches => WsUrl("savedSearches"),
        RawResourceKinds.Workbooks => WbUrl("", $"&category=sentinel&canFetchContent=true&sourceId={Uri.EscapeDataString(Target.WorkspaceResourcePath)}"),
        _ when kind.StartsWith(RawResourceKinds.WatchlistItemsPrefix, StringComparison.Ordinal) => SiUrl($"watchlists/{Uri.EscapeDataString(kind[RawResourceKinds.WatchlistItemsPrefix.Length..])}/watchlistItems"),
        _ => throw new ArgumentException($"Unsupported raw resource kind '{kind}'.", nameof(kind))
    };

    private string RawItemUrl(string kind, string name)
    {
        var n = Uri.EscapeDataString(name);
        return kind switch
        {
            RawResourceKinds.AlertRules or RawResourceKinds.DataConnectors => SiUrl($"{kind}/{n}", preview: true),
            RawResourceKinds.AutomationRules or RawResourceKinds.Watchlists or RawResourceKinds.Metadata or RawResourceKinds.Settings or RawResourceKinds.ContentPackages => SiUrl($"{kind}/{n}"),
            RawResourceKinds.SavedSearches => WsUrl($"savedSearches/{n}"),
            RawResourceKinds.Workbooks => WbUrl($"/{n}"),
            _ when kind.StartsWith(RawResourceKinds.WatchlistItemsPrefix, StringComparison.Ordinal) => SiUrl($"watchlists/{Uri.EscapeDataString(kind[RawResourceKinds.WatchlistItemsPrefix.Length..])}/watchlistItems/{n}"),
            _ => throw new ArgumentException($"Unsupported raw resource kind '{kind}'.", nameof(kind))
        };
    }

    public async Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default) => (await GetPagedArrayAsync(RawCollectionUrl(kind), ct)).OfType<JsonObject>().ToList();

    public async Task PutRawResourceAsync(string kind, string name, JsonObject body, CancellationToken ct = default)
    {
        var url = RawItemUrl(kind, name);
        var resp = await SendJsonAsync(HttpMethod.Put, url, body, ct) as JsonObject;
        if (kind == RawResourceKinds.Watchlists) await WaitForWatchlistProvisioningAsync(url, resp, ct);
    }

    public async Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(resourceId) || !resourceId.StartsWith('/')) return null;
        return await TryGetJsonObjectAsync(BuildUrl(resourceId.TrimEnd('/'), apiVersion), ct);
    }

    public async Task<List<Dictionary<string, object?>>> ListWatchlistItemsAsync(string alias, CancellationToken ct = default)
    {
        var items = new List<Dictionary<string, object?>>();
        foreach (var obj in await ListRawResourcesAsync(RawResourceKinds.WatchlistItems(alias), ct))
            if ((obj["properties"] as JsonObject)?["itemsKeyValue"] is JsonObject kvp)
            {
                var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (var (k, v) in kvp) row[k] = v is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : v?.ToJsonString();
                items.Add(row);
            }
        return items;
    }

    /// <summary>The innermost message: the ones around it only say that something went wrong.</summary>
    private static string ExtractLogAnalyticsError(string body)
    {
        try
        {
            string? message = null;
            for (var node = (JsonNode.Parse(body) as JsonObject)?["error"] as JsonObject; node is not null; node = node["innererror"] as JsonObject ?? (node["details"] as JsonArray)?.FirstOrDefault() as JsonObject)
                if (Str(node, "message") is { Length: > 0 } m) message = m;
            if (message is not null) return message;
        }
        catch (JsonException) { }
        return body.Length <= 400 ? body : body[..400] + "...";
    }

    public async Task<RbacPreflightResult> CheckRbacPermissionsAsync(CancellationToken ct = default)
    {
        var result = new RbacPreflightResult { WorkspaceName = Target.WorkspaceName };
        (string Action, string Desc)[] required =
        [
            ("Microsoft.SecurityInsights/alertRules/write", "Microsoft Sentinel Contributor (Analytic Rules)"),
            ("Microsoft.SecurityInsights/watchlists/write", "Microsoft Sentinel Contributor (Watchlists)"),
            ("Microsoft.SecurityInsights/automationRules/write", "Microsoft Sentinel Automation Contributor"),
            ("Microsoft.OperationalInsights/workspaces/savedSearches/write", "Log Analytics Contributor (Hunts & Parsers)"),
            ("Microsoft.Insights/workbooks/write", "Workbook Contributor")
        ];
        var roleGrants = (await GetPagedArrayAsync(WsUrl("providers/Microsoft.Authorization/permissions", "2022-04-01"), ct)).OfType<JsonObject>()
            .Select(obj => (Actions: StrArr(obj["actions"]), NotActions: StrArr(obj["notActions"]))).ToList();
        foreach (var (action, desc) in required)
            result.Checks.Add(new(Target.WorkspaceResourcePath, action, roleGrants.Any(g => g.Actions.Any(p => MatchesArmWildcard(p, action)) && !g.NotActions.Any(p => MatchesArmWildcard(p, action))), desc));
        return result;
    }

    public static bool MatchesArmWildcard(string pattern, string action) => SigmaConditionCompiler.WildcardMatch(pattern, action);

    // --- Core HTTP Transport ---
    private async Task<JsonObject?> TryGetJsonObjectAsync(string url, CancellationToken ct) { try { return await SendJsonAsync(HttpMethod.Get, url, null, ct) as JsonObject; } catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { return null; } }
    private async Task SendDeleteIgnoreNotFoundAsync(string url, CancellationToken ct) { try { await SendJsonAsync(HttpMethod.Delete, url, null, ct); } catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { } }

    private async Task<List<JsonNode?>> GetPagedArrayAsync(string initialUrl, CancellationToken ct)
    {
        var results = new List<JsonNode?>(); string? nextUrl = initialUrl;
        var visited = new HashSet<string>(StringComparer.Ordinal);
        for (var page = 0; !string.IsNullOrWhiteSpace(nextUrl); page++)
        {
            var resolvedUrl = ResolveAllowedEndpoint(nextUrl, "nextLink");
            if (!visited.Add(resolvedUrl)) throw DroverInternal.RepeatedPage($"The list at '{initialUrl}'");
            if (page >= DroverInternal.MaxPages) throw DroverInternal.TooManyPages($"The list at '{initialUrl}'");
            // An empty answer is not an empty list: acting on part of one could duplicate or delete content, or back up too little
            if (await SendJsonAsync(HttpMethod.Get, resolvedUrl, null, ct) is not JsonObject obj)
                throw new InvalidOperationException($"The list at '{initialUrl}' could not be read in full: page {page + 1} came back empty. Nothing was done with the part that was read. Try again.");
            if (obj["value"] is JsonArray arr) results.AddRange(arr);
            nextUrl = Str(obj, "nextLink");
        }
        return results;
    }

    private async Task<JsonNode?> SendJsonAsync(HttpMethod method, string url, JsonNode? body, CancellationToken ct, string? scopeOverride = null, bool applyArmWriteLimiter = true)
    {
        if (applyArmWriteLimiter && (method == HttpMethod.Put || method == HttpMethod.Post || method == HttpMethod.Delete || method == HttpMethod.Patch))
            await _armWriteLimiter.WaitAsync(ct);
        var scope = scopeOverride ?? $"{Target.ManagementEndpoint.TrimEnd('/')}/.default";
        var serialized = body?.ToJsonString();
        var token = await _tokenProvider.GetAccessTokenAsync(scope, ct);
        for (var refreshed = false; ;)
        {
            using var resp = await _retryPipeline.ExecuteAsync(async tct => { using var req = CreateRequest(method, url, token, serialized); return await DroverInternal.SendAsync(_http, req, tct); }, ct);
            if (resp.StatusCode == HttpStatusCode.Unauthorized && !refreshed) { refreshed = true; _tokenProvider.InvalidateToken(scope); token = await _tokenProvider.GetAccessTokenAsync(scope, ct); continue; }
            var content = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode) throw new SentinelApiException(resp.StatusCode, method.Method, url, content);
            var asyncOpUrl = (resp.Headers.TryGetValues("Azure-AsyncOperation", out var v) ? v.FirstOrDefault() : null) ?? resp.Headers.Location?.ToString();
            if (resp.StatusCode == HttpStatusCode.Accepted && !string.IsNullOrWhiteSpace(asyncOpUrl)) return await PollLroAsync(asyncOpUrl, scope, resp.Headers, ct);
            var parsed = ParseJsonResponse(content, method.Method, url);
            return !string.IsNullOrWhiteSpace(asyncOpUrl) && IsInProgressState(parsed) ? await PollLroAsync(asyncOpUrl, scope, resp.Headers, ct) : parsed;
        }
    }

    private string ResolveAllowedEndpoint(string candidateUrl, string label)
    {
        var resolved = candidateUrl.StartsWith('/') && !candidateUrl.StartsWith("//", StringComparison.Ordinal)
            ? (Uri.TryCreate(_managementUri, candidateUrl, out var rel) ? rel.AbsoluteUri : candidateUrl)
            : candidateUrl;
        DroverInternal.EnsureAllowedEndpoint(_managementUri, resolved, label);
        return resolved;
    }

    private async Task<JsonNode?> PollLroAsync(string pollUrl, string scope, HttpResponseHeaders? initialHeaders, CancellationToken ct)
    {
        var currentUrl = ResolveAllowedEndpoint(pollUrl, "LRO");
        var deadline = DateTimeOffset.UtcNow + _options.LroTimeout;
        var nextDelay = ResolveRetryDelay(initialHeaders, _options.MaxRetryDelay) ?? _options.LroPollInterval;
        var consecutive401 = 0;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (nextDelay > TimeSpan.Zero)
            {
                var remaining = deadline - DateTimeOffset.UtcNow;
                if (remaining <= TimeSpan.Zero) break;
                await Task.Delay(nextDelay > remaining ? remaining : nextDelay, ct);
            }
            var token = await _tokenProvider.GetAccessTokenAsync(scope, ct);
            using var resp = await _retryPipeline.ExecuteAsync(async tct => { using var req = CreateRequest(HttpMethod.Get, currentUrl, token, null); return await DroverInternal.SendAsync(_http, req, tct); }, ct);
            if (resp.StatusCode == HttpStatusCode.Unauthorized && consecutive401 == 0) { consecutive401++; _tokenProvider.InvalidateToken(scope); nextDelay = TimeSpan.Zero; continue; }
            consecutive401 = 0;
            var content = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode) throw new SentinelApiException(resp.StatusCode, "GET (LRO)", currentUrl, content);
            var updatedPoll = (resp.Headers.TryGetValues("Azure-AsyncOperation", out var v) ? v.FirstOrDefault() : null) ?? resp.Headers.Location?.ToString();
            if (resp.StatusCode == HttpStatusCode.Accepted)
            {
                if (!string.IsNullOrWhiteSpace(updatedPoll)) currentUrl = ResolveAllowedEndpoint(updatedPoll, "LRO");
                nextDelay = ResolveRetryDelay(resp.Headers, _options.MaxRetryDelay) ?? _options.LroPollInterval;
                continue;
            }
            var node = ParseJsonResponse(content, "GET (LRO)", currentUrl);
            var status = ExtractLroStatus(node);
            if (string.IsNullOrWhiteSpace(status) || status.Equals("Succeeded", StringComparison.OrdinalIgnoreCase) || status.Equals("Completed", StringComparison.OrdinalIgnoreCase) || status.Equals("Deleted", StringComparison.OrdinalIgnoreCase)) return node;
            if (status.Equals("Failed", StringComparison.OrdinalIgnoreCase) || status.Equals("Canceled", StringComparison.OrdinalIgnoreCase) || status.Equals("Cancelled", StringComparison.OrdinalIgnoreCase)) throw new SentinelApiException(HttpStatusCode.InternalServerError, "LRO", currentUrl, content);
            if (!string.IsNullOrWhiteSpace(updatedPoll)) currentUrl = ResolveAllowedEndpoint(updatedPoll, "LRO");
            nextDelay = ResolveRetryDelay(resp.Headers, _options.MaxRetryDelay) ?? _options.LroPollInterval;
        }
        throw new TimeoutException($"Timed out waiting for Azure LRO at '{currentUrl}' after {_options.LroTimeout}.");
    }

    private static JsonNode? ParseJsonResponse(string content, string method, string url)
    {
        if (string.IsNullOrWhiteSpace(content)) return null;
        try { return JsonNode.Parse(content); }
        catch (JsonException ex)
        {
            var preview = content.Length <= 240 ? content : content[..240] + "...";
            throw new InvalidOperationException($"Sentinel API {method} {url} returned invalid JSON ({ex.Message}): {preview}", ex);
        }
    }

    private static HttpRequestMessage CreateRequest(HttpMethod m, string url, string token, string? body)
    {
        var req = new HttpRequestMessage(m, url);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Headers.Accept.Add(JsonAccept); req.Headers.UserAgent.Add(UserAgent);
        if (body is not null) req.Content = new StringContent(body, Encoding.UTF8, "application/json");
        return req;
    }

    private static string? ExtractLroStatus(JsonNode? n) => n is JsonObject o ? Str(o, "status") ?? Str(o["properties"] as JsonObject, "provisioningState") : null;
    private static bool IsInProgressState(JsonNode? n) => ExtractLroStatus(n) is { Length: > 0 } s && (s.Equals("Accepted", StringComparison.OrdinalIgnoreCase) || s.Equals("Running", StringComparison.OrdinalIgnoreCase) || s.Equals("InProgress", StringComparison.OrdinalIgnoreCase) || s.Equals("Creating", StringComparison.OrdinalIgnoreCase) || s.Equals("Updating", StringComparison.OrdinalIgnoreCase));
    private static string? TryGetJsonCI(JsonObject obj, string key) { foreach (var (k, v) in obj) if (k.Equals(key, StringComparison.OrdinalIgnoreCase)) return v?.ToString(); return null; }
    private static string? TryGetDictCI(Dictionary<string, object?> d, string key) { if (d.TryGetValue(key, out var v)) return v?.ToString(); foreach (var (k, val) in d) if (k.Equals(key, StringComparison.OrdinalIgnoreCase)) return val?.ToString(); return null; }
    private static string CanonicalizeFlat(JsonObject? obj)
    {
        if (obj is null) return "{}";
        var sorted = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in obj) sorted[k] = v?.ToString()?.Trim() ?? "";
        return JsonSerializer.Serialize(sorted);
    }

    public void Dispose() { _armWriteLimiter.Dispose(); _tiRateLimiter.Dispose(); if (_ownsHttp) _http.Dispose(); }

    [GeneratedRegex(@"technique\s+(T\d{4}(?:\.\d{3})?)", RegexOptions.IgnoreCase)] private static partial Regex RejectedTechRegex();
    [GeneratedRegex(@"\|\s*(?:take|limit)\s+\d+\s*$|\|\s*render\s+\w+.*$", RegexOptions.IgnoreCase)] private static partial Regex TailTakeOrRenderRegex();
}

public sealed class SentinelApiException : Exception
{
    public HttpStatusCode StatusCode { get; }
    public string Method { get; }
    public string Url { get; }
    public string ResponseBody { get; }
    public string? ErrorCode { get; }
    public string? ErrorDetail { get; }

    public SentinelApiException(HttpStatusCode statusCode, string method, string url, string responseBody)
        : base(FormatMessage(statusCode, method, url, responseBody, out var code, out var detail))
    {
        StatusCode = statusCode;
        Method = method;
        Url = url;
        ResponseBody = responseBody;
        ErrorCode = code;
        ErrorDetail = detail;
    }

    internal static string FormatMessage(HttpStatusCode statusCode, string method, string url, string responseBody, out string? errorCode, out string? errorDetail)
    {
        errorCode = null;
        errorDetail = null;
        var summary = TryParseArmError(responseBody, out errorCode, out errorDetail);
        var safeSummary = Services.SecretScrubber.Scrub(string.IsNullOrWhiteSpace(summary) ? responseBody : summary);
        if (string.IsNullOrWhiteSpace(summary) && safeSummary.Length > 800)
            safeSummary = safeSummary[..800] + "...";
        var safeUrl = Services.SecretScrubber.Scrub(url);
        if (errorDetail is not null) errorDetail = Services.SecretScrubber.Scrub(errorDetail);

        var hint = statusCode switch
        {
            HttpStatusCode.Unauthorized => " Hint: verify your Azure login ('az login' / Connect-AzAccount) or refresh the access token.",
            HttpStatusCode.Forbidden => " Hint: verify RBAC permissions on the workspace (e.g. Microsoft Sentinel Contributor) or run with --check-rbac.",
            HttpStatusCode.NotFound => " Hint: verify --subscription, --rg, --workspace, and that Microsoft Sentinel is enabled on the workspace.",
            HttpStatusCode.Conflict when responseBody.Contains("recently deleted", StringComparison.OrdinalIgnoreCase) => " Hint: Sentinel does not accept the ID of a recently deleted rule, sometimes for days. Give the rule a new id, or try again later.",
            HttpStatusCode.Conflict or HttpStatusCode.PreconditionFailed => " Hint: the resource was modified concurrently (etag mismatch); re-run to refresh.",
            HttpStatusCode.TooManyRequests => " Hint: ARM/Sentinel throttled requests after retries; lower --concurrency and try again.",
            _ => ""
        };
        return $"Sentinel API {method} {safeUrl} failed with {(int)statusCode} ({statusCode}): {safeSummary}{hint}";
    }

    private static string? TryParseArmError(string body, out string? code, out string? detail)
    {
        code = null;
        detail = null;
        if (string.IsNullOrWhiteSpace(body) || !body.AsSpan().TrimStart().StartsWith("{")) return null;
        try
        {
            if (JsonNode.Parse(body) is not JsonObject root) return null;
            var err = root["error"] as JsonObject ?? root;
            code = err["code"] is JsonValue cv && cv.TryGetValue<string>(out var cs) ? cs : null;
            var msg = err["message"] is JsonValue mv && mv.TryGetValue<string>(out var ms) ? ms : null;
            // The innermost message says what is wrong; the ones around it only that something is
            string? innerMsg = null;
            for (var inner = err["innererror"] as JsonObject; inner is not null; inner = inner["innererror"] as JsonObject)
                if (inner["message"] is JsonValue imv && imv.TryGetValue<string>(out var ims) && !string.IsNullOrWhiteSpace(ims)) innerMsg = ims;

            var subDetails = new List<string>();
            if (err["details"] is JsonArray details)
            {
                foreach (var d in details.OfType<JsonObject>())
                {
                    var dc = d["code"] is JsonValue dcv && dcv.TryGetValue<string>(out var dcs) ? dcs : null;
                    var dm = d["message"] is JsonValue dmv && dmv.TryGetValue<string>(out var dms) ? dms : null;
                    if (!string.IsNullOrWhiteSpace(dc) && !string.IsNullOrWhiteSpace(dm)) subDetails.Add($"[{dc}] {dm}");
                    else if (!string.IsNullOrWhiteSpace(dm)) subDetails.Add(dm);
                    else if (!string.IsNullOrWhiteSpace(dc)) subDetails.Add($"[{dc}]");
                }
            }

            var primary = !string.IsNullOrWhiteSpace(innerMsg) && !string.Equals(innerMsg, msg, StringComparison.Ordinal)
                ? (string.IsNullOrWhiteSpace(msg) ? innerMsg : $"{msg} ({innerMsg})")
                : msg;
            detail = primary;
            if (string.IsNullOrWhiteSpace(code) && string.IsNullOrWhiteSpace(primary)) return null;
            var sb = new StringBuilder();
            if (!string.IsNullOrWhiteSpace(code)) sb.Append('[').Append(code).Append("] ");
            if (!string.IsNullOrWhiteSpace(primary)) sb.Append(primary);
            if (subDetails.Count > 0) sb.Append(" (details: ").Append(string.Join("; ", subDetails.Take(5))).Append(')');
            return sb.ToString().Trim();
        }
        catch { return null; }
    }
}
