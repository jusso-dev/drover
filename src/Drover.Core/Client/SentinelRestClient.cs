using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Models;
using Polly;
using Polly.Retry;

namespace Drover.Core.Client;

public interface ISentinelClient
{
    SentinelWorkspaceTarget Target { get; }

    Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default);
    Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default);
    Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default) => Task.CompletedTask;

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

    Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) =>
        Task.FromResult(new WorkspaceSchemaCache { WorkspaceName = Target.WorkspaceName });

    Task<QueryTestResult> TestQueryAsync(string kqlQuery, TimeSpan? timespan = null, CancellationToken ct = default) =>
        Task.FromResult(new QueryTestResult(true, kqlQuery, 0, TimeSpan.Zero));

    Task<RbacPreflightResult> CheckRbacPermissionsAsync(CancellationToken ct = default) =>
        Task.FromResult(new RbacPreflightResult { WorkspaceName = Target.WorkspaceName });
}

public sealed class SentinelRestClient : ISentinelClient, IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private readonly IAccessTokenProvider _tokenProvider;
    private readonly SentinelClientOptions _options;
    private readonly SlidingWindowRateLimiter _armWriteLimiter;
    private readonly SlidingWindowRateLimiter _tiRateLimiter;
    private readonly ResiliencePipeline<HttpResponseMessage> _retryPipeline;

    public SentinelWorkspaceTarget Target { get; }

    public SentinelRestClient(
        SentinelWorkspaceTarget target,
        IAccessTokenProvider tokenProvider,
        HttpClient? httpClient = null,
        int maxRetries = 4)
        : this(target, tokenProvider, httpClient, new SentinelClientOptions { MaxRetries = Math.Max(0, maxRetries) })
    {
    }

    public SentinelRestClient(
        SentinelWorkspaceTarget target,
        IAccessTokenProvider tokenProvider,
        HttpClient? httpClient,
        SentinelClientOptions options)
    {
        Target = target ?? throw new ArgumentNullException(nameof(target));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _options = options ?? new SentinelClientOptions();

        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _http = new HttpClient { Timeout = _options.HttpTimeout };
            _ownsHttpClient = true;
        }

        _armWriteLimiter = new SlidingWindowRateLimiter(_options.ArmWriteRequestsPerMinute, TimeSpan.FromMinutes(1));
        _tiRateLimiter = new SlidingWindowRateLimiter(_options.ThreatIntelRequestsPerMinute, TimeSpan.FromMinutes(1));
        _retryPipeline = BuildRetryPipeline(_options);
    }

    private static ResiliencePipeline<HttpResponseMessage> BuildRetryPipeline(SentinelClientOptions opts)
    {
        if (opts.MaxRetries <= 0)
        {
            return ResiliencePipeline<HttpResponseMessage>.Empty;
        }

        var builder = new ResiliencePipelineBuilder<HttpResponseMessage>();
        builder.AddRetry(new RetryStrategyOptions<HttpResponseMessage>
        {
            MaxRetryAttempts = opts.MaxRetries,
            BackoffType = DelayBackoffType.Exponential,
            UseJitter = true,
            Delay = opts.BaseRetryDelay,
            MaxDelay = opts.MaxRetryDelay,
            ShouldHandle = new PredicateBuilder<HttpResponseMessage>()
                .Handle<HttpRequestException>()
                .Handle<TaskCanceledException>(ex => !ex.CancellationToken.IsCancellationRequested)
                .HandleResult(resp =>
                    resp.StatusCode == HttpStatusCode.TooManyRequests ||
                    resp.StatusCode == HttpStatusCode.RequestTimeout ||
                    (int)resp.StatusCode >= 500),
            DelayGenerator = args =>
            {
                var resp = args.Outcome.Result;
                if (resp?.Headers.RetryAfter is not null)
                {
                    var retryAfter = ResolveRetryAfterDelay(resp.Headers.RetryAfter, opts.MaxRetryDelay);
                    if (retryAfter.HasValue)
                    {
                        return new ValueTask<TimeSpan?>(retryAfter.Value);
                    }
                }
                return new ValueTask<TimeSpan?>((TimeSpan?)null); // fall back to Polly exponential + decorrelated jitter
            },
            OnRetry = args =>
            {
                args.Outcome.Result?.Dispose();
                return default;
            }
        });

        return builder.Build();
    }

    public static TimeSpan? ResolveRetryAfterDelay(RetryConditionHeaderValue? header, TimeSpan maxDelay)
    {
        if (header is null) return null;

        TimeSpan? raw = null;
        if (header.Delta.HasValue)
        {
            raw = header.Delta.Value;
        }
        else if (header.Date.HasValue)
        {
            raw = header.Date.Value - DateTimeOffset.UtcNow;
        }

        if (!raw.HasValue) return null;
        if (raw.Value < TimeSpan.Zero) return TimeSpan.Zero;
        return raw.Value > maxDelay ? maxDelay : raw.Value;
    }

    // -------------------------------------------------------------------------
    // Analytic Rules (full fields + GET-merge-PUT with ETag + Kind Replace)
    // -------------------------------------------------------------------------

    public async Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules", Target.SecurityInsightsPreviewApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var rules = new List<AnalyticRuleDefinition>();

        foreach (var node in items)
        {
            if (node is not JsonObject obj) continue;
            var rule = ParseAnalyticRuleFromArm(obj);
            if (rule is not null) rules.Add(rule);
        }

        return rules;
    }

    public static AnalyticRuleDefinition? ParseAnalyticRuleFromArm(JsonObject obj)
    {
        var props = obj["properties"] as JsonObject;
        if (props is null) return null;

        var rule = new AnalyticRuleDefinition
        {
            Id = obj["name"]?.GetValue<string>() ?? string.Empty,
            Kind = obj["kind"]?.GetValue<string>() ?? "Scheduled",
            Etag = obj["etag"]?.GetValue<string>(),
            DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
            Description = props["description"]?.GetValue<string>() ?? string.Empty,
            Severity = props["severity"]?.GetValue<string>() ?? "Medium",
            Enabled = props["enabled"]?.GetValue<bool>() ?? false,
            Query = props["query"]?.GetValue<string>() ?? string.Empty,
            QueryFrequency = props["queryFrequency"]?.GetValue<string>() ?? "PT1H",
            QueryPeriod = props["queryPeriod"]?.GetValue<string>() ?? "PT1H",
            TriggerOperator = props["triggerOperator"]?.GetValue<string>() ?? "GreaterThan",
            TriggerThreshold = props["triggerThreshold"]?.GetValue<int>() ?? 0,
            SuppressionDuration = props["suppressionDuration"]?.GetValue<string>() ?? "PT5H",
            SuppressionEnabled = props["suppressionEnabled"]?.GetValue<bool>() ?? false,
            AlertRuleTemplateName = props["alertRuleTemplateName"]?.GetValue<string>(),
            TemplateVersion = props["templateVersion"]?.GetValue<string>(),
            ProductFilter = props["productFilter"]?.GetValue<string>()
        };

        if (props["eventGroupingSettings"] is JsonObject eg &&
            eg["aggregationKind"]?.GetValue<string>() is string aggKind)
        {
            rule.EventGroupingAggregationKind = aggKind;
        }

        if (props["tactics"] is JsonArray tactics)
            rule.Tactics.AddRange(tactics.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["techniques"] is JsonArray techniques)
            rule.Techniques.AddRange(techniques.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["subTechniques"] is JsonArray subTechniques)
            rule.SubTechniques.AddRange(subTechniques.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["severitiesFilter"] is JsonArray sevFilter)
            rule.SeveritiesFilter.AddRange(sevFilter.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["displayNamesFilter"] is JsonArray dnFilter)
            rule.DisplayNamesFilter.AddRange(dnFilter.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["displayNamesExcludeFilter"] is JsonArray dnExcl)
            rule.DisplayNamesExcludeFilter.AddRange(dnExcl.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["entityMappings"] is JsonArray entityMappings)
        {
            foreach (var emNode in entityMappings.OfType<JsonObject>())
            {
                var em = new EntityMappingDefinition
                {
                    EntityType = emNode["entityType"]?.GetValue<string>() ?? string.Empty
                };
                if (emNode["fieldMappings"] is JsonArray fms)
                {
                    foreach (var fmNode in fms.OfType<JsonObject>())
                    {
                        em.FieldMappings.Add(new FieldMappingDefinition
                        {
                            Identifier = fmNode["identifier"]?.GetValue<string>() ?? string.Empty,
                            ColumnName = fmNode["columnName"]?.GetValue<string>() ?? string.Empty
                        });
                    }
                }
                rule.EntityMappings.Add(em);
            }
        }

        if (props["customDetails"] is JsonObject customDetails)
        {
            foreach (var kvp in customDetails)
            {
                var val = kvp.Value?.GetValue<string>();
                if (val is not null) rule.CustomDetails[kvp.Key] = val;
            }
        }

        if (props["alertDetailsOverride"] is JsonObject ado)
        {
            rule.AlertDetailsOverride = new AlertDetailsOverrideDefinition
            {
                AlertDisplayNameFormat = ado["alertDisplayNameFormat"]?.GetValue<string>(),
                AlertDescriptionFormat = ado["alertDescriptionFormat"]?.GetValue<string>(),
                AlertTacticsColumnName = ado["alertTacticsColumnName"]?.GetValue<string>(),
                AlertSeverityColumnName = ado["alertSeverityColumnName"]?.GetValue<string>()
            };
        }

        if (props["incidentConfiguration"] is JsonObject incCfg)
        {
            rule.IncidentConfiguration.CreateIncident = incCfg["createIncident"]?.GetValue<bool>() ?? true;
            if (incCfg["groupingConfiguration"] is JsonObject grp)
            {
                rule.IncidentConfiguration.GroupingConfiguration.Enabled = grp["enabled"]?.GetValue<bool>() ?? false;
                rule.IncidentConfiguration.GroupingConfiguration.ReopenClosedIncident = grp["reopenClosedIncident"]?.GetValue<bool>() ?? false;
                rule.IncidentConfiguration.GroupingConfiguration.LookbackDuration = grp["lookbackDuration"]?.GetValue<string>() ?? "PT5H";
                rule.IncidentConfiguration.GroupingConfiguration.MatchingMethod = grp["matchingMethod"]?.GetValue<string>() ?? "AllEntities";
                if (grp["groupByEntities"] is JsonArray gbe)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByEntities.AddRange(gbe.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
                if (grp["groupByAlertDetails"] is JsonArray gba)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByAlertDetails.AddRange(gba.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
                if (grp["groupByCustomDetails"] is JsonArray gbc)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByCustomDetails.AddRange(gbc.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }
        }

        return rule;
    }

    public async Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default)
    {
        var ruleId = rule.ResolveRuleId();
        var desiredKind = string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind;
        // Microsoft Sentinel requires a preview API version for kind: NRT (and some newer rule kinds)
        var apiVersion = desiredKind.Equals("NRT", StringComparison.OrdinalIgnoreCase)
            ? Target.SecurityInsightsPreviewApiVersion
            : Target.SecurityInsightsApiVersion;
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules/{ruleId}", apiVersion);

        // GET -> merge -> PUT with ETag; if existing rule has a different `kind`, replace via DELETE + PUT.
        var existing = await TryGetJsonObjectAsync(
            BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules/{ruleId}", Target.SecurityInsightsPreviewApiVersion), ct);
        if (existing is not null)
        {
            var existingKind = existing["kind"]?.GetValue<string>();
            if (!string.IsNullOrWhiteSpace(existingKind) &&
                !existingKind.Equals(desiredKind, StringComparison.OrdinalIgnoreCase))
            {
                await DeleteAnalyticRuleAsync(ruleId, ct);
                existing = null;
            }
        }

        var desiredPayload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule);
        var payload = SentinelPayloadBuilder.MergeExistingArmResource(
            existing, desiredPayload, "sentinelEntitiesMappings", "alertDynamicProperties");

        try
        {
            await SendJsonAsync(HttpMethod.Put, url, payload, ct);
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.BadRequest &&
            ex.ResponseBody.Contains("Unsupported api-version", StringComparison.OrdinalIgnoreCase) &&
            !apiVersion.Equals(Target.SecurityInsightsPreviewApiVersion, StringComparison.OrdinalIgnoreCase))
        {
            var previewUrl = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules/{ruleId}", Target.SecurityInsightsPreviewApiVersion);
            await SendJsonAsync(HttpMethod.Put, previewUrl, payload, ct);
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.BadRequest &&
            ex.ResponseBody.Contains("No valid tactic corresponding to the technique", StringComparison.OrdinalIgnoreCase))
        {
            var rejected = Regex.Matches(
                    ex.ResponseBody, @"technique\s+(T\d{4}(?:\.\d{3})?)", RegexOptions.IgnoreCase)
                .Select(m => m.Groups[1].Value)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (rejected.Count == 0) throw;

            var adjusted = CloneRuleWithoutTechniques(rule, rejected);
            var retryDesired = SentinelPayloadBuilder.BuildAnalyticRulePayload(adjusted);
            var retryPayload = SentinelPayloadBuilder.MergeExistingArmResource(
                existing, retryDesired, "sentinelEntitiesMappings", "alertDynamicProperties");
            await SendJsonAsync(HttpMethod.Put, url, retryPayload, ct);
        }
    }

    public async Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules/{Uri.EscapeDataString(ruleId)}", Target.SecurityInsightsPreviewApiVersion);
        await SendDeleteIgnoreNotFoundAsync(url, ct);
    }

    private static AnalyticRuleDefinition CloneRuleWithoutTechniques(AnalyticRuleDefinition rule, HashSet<string> rejected) =>
        new()
        {
            Id = rule.Id,
            DisplayName = rule.DisplayName,
            Description = rule.Description,
            Kind = rule.Kind,
            Severity = rule.Severity,
            Enabled = rule.Enabled,
            Query = rule.Query,
            QueryFrequency = rule.QueryFrequency,
            QueryPeriod = rule.QueryPeriod,
            TriggerOperator = rule.TriggerOperator,
            TriggerThreshold = rule.TriggerThreshold,
            SuppressionDuration = rule.SuppressionDuration,
            SuppressionEnabled = rule.SuppressionEnabled,
            Tactics = [.. rule.Tactics],
            Techniques = rule.Techniques.Where(t => !IsRejectedTechnique(t, rejected)).ToList(),
            SubTechniques = rule.SubTechniques.Where(t => !IsRejectedTechnique(t, rejected)).ToList(),
            EntityMappings = rule.EntityMappings,
            CustomDetails = new Dictionary<string, string>(rule.CustomDetails),
            AlertDetailsOverride = rule.AlertDetailsOverride,
            IncidentConfiguration = rule.IncidentConfiguration,
            EventGroupingAggregationKind = rule.EventGroupingAggregationKind,
            AlertRuleTemplateName = rule.AlertRuleTemplateName,
            TemplateVersion = rule.TemplateVersion,
            ProductFilter = rule.ProductFilter,
            SeveritiesFilter = [.. rule.SeveritiesFilter],
            DisplayNamesFilter = [.. rule.DisplayNamesFilter],
            DisplayNamesExcludeFilter = [.. rule.DisplayNamesExcludeFilter]
        };

    private static bool IsRejectedTechnique(string technique, HashSet<string> rejected)
    {
        var trimmed = technique.Trim();
        if (rejected.Contains(trimmed)) return true;
        var dot = trimmed.IndexOf('.');
        return dot > 0 && rejected.Contains(trimmed[..dot]);
    }

    // -------------------------------------------------------------------------
    // Hunting Queries & Parsers (Saved Searches)
    // -------------------------------------------------------------------------

    public async Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/savedSearches", Target.OperationalInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var hunts = new List<HuntingQueryDefinition>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;
            var category = props["category"]?.GetValue<string>() ?? string.Empty;
            if (!category.Equals("Hunting Queries", StringComparison.OrdinalIgnoreCase)) continue;

            var hunt = new HuntingQueryDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
                Category = category,
                Query = props["query"]?.GetValue<string>() ?? string.Empty
            };

            if (props["tags"] is JsonArray tags)
            {
                foreach (var tag in tags.OfType<JsonObject>())
                {
                    var name = tag["name"]?.GetValue<string>() ?? string.Empty;
                    var value = tag["value"]?.GetValue<string>() ?? string.Empty;
                    if (name.Equals("description", StringComparison.OrdinalIgnoreCase))
                        hunt.Description = value;
                    else if (name.Equals("tactics", StringComparison.OrdinalIgnoreCase))
                        hunt.Tactics.AddRange(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    else if (name.Equals("techniques", StringComparison.OrdinalIgnoreCase))
                        hunt.Techniques.AddRange(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    else if (name.Equals("createdBy", StringComparison.OrdinalIgnoreCase))
                        hunt.Author = value;
                    else if (!string.IsNullOrWhiteSpace(name))
                        hunt.Tags[name] = value;
                }
            }

            hunts.Add(hunt);
        }

        return hunts;
    }

    public async Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default)
    {
        var id = hunt.ResolveSearchId();
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/savedSearches/{Uri.EscapeDataString(id)}", Target.OperationalInsightsApiVersion);
        var payload = SentinelPayloadBuilder.BuildHuntingQueryPayload(hunt);
        await SendJsonAsync(HttpMethod.Put, url, payload, ct);
    }

    public async Task DeleteSavedSearchAsync(string searchId, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/savedSearches/{Uri.EscapeDataString(searchId)}", Target.OperationalInsightsApiVersion);
        await SendDeleteIgnoreNotFoundAsync(url, ct);
    }

    public async Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/savedSearches", Target.OperationalInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var parsers = new List<KqlParserDefinition>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;
            var alias = props["functionAlias"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(alias)) continue;

            var desc = string.Empty;
            if (props["tags"] is JsonArray tags)
            {
                foreach (var t in tags.OfType<JsonObject>())
                {
                    if (string.Equals(t["name"]?.GetValue<string>(), "description", StringComparison.OrdinalIgnoreCase))
                    {
                        desc = t["value"]?.GetValue<string>() ?? string.Empty;
                    }
                }
            }

            parsers.Add(new KqlParserDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? alias,
                FunctionAlias = alias,
                FunctionParameters = props["functionParameters"]?.GetValue<string>(),
                Category = props["category"]?.GetValue<string>() ?? "Parsers",
                Description = desc,
                Query = props["query"]?.GetValue<string>() ?? string.Empty
            });
        }

        return parsers;
    }

    public async Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default)
    {
        var id = parser.ResolveSearchId();
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/savedSearches/{Uri.EscapeDataString(id)}", Target.OperationalInsightsApiVersion);
        var payload = SentinelPayloadBuilder.BuildKqlParserPayload(parser);
        await SendJsonAsync(HttpMethod.Put, url, payload, ct);
    }

    // -------------------------------------------------------------------------
    // Threat Intelligence (STIX 2.1 Upload API with rate limiting + checkpoints)
    // -------------------------------------------------------------------------

    public async Task<string> ResolveWorkspaceIdAsync(CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(Target.WorkspaceId))
        {
            return Target.WorkspaceId;
        }

        var wsUrl = BuildUrl(Target.WorkspaceResourcePath, Target.OperationalInsightsApiVersion);
        var node = await SendJsonAsync(HttpMethod.Get, wsUrl, null, ct);
        var customerId = (node?["properties"] as JsonObject)?["customerId"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(customerId))
        {
            throw new InvalidOperationException(
                $"Could not resolve Log Analytics WorkspaceId (properties.customerId) for workspace '{Target.WorkspaceName}'.");
        }

        Target.WorkspaceId = customerId;
        Target.Location ??= node?["location"]?.GetValue<string>();
        return customerId;
    }

    public async Task<int> UploadThreatIntelIndicatorsAsync(
        IEnumerable<ThreatIntelIndicator> indicators,
        string? sourceSystem = null,
        CancellationToken ct = default)
    {
        return await UploadThreatIntelIndicatorsWithCheckpointAsync(indicators, sourceSystem, startBatchIndex: 0, onBatchCompleted: null, ct);
    }

    public async Task<int> UploadThreatIntelIndicatorsWithCheckpointAsync(
        IEnumerable<ThreatIntelIndicator> indicators,
        string? sourceSystem,
        int startBatchIndex,
        Action<int, int>? onBatchCompleted,
        CancellationToken ct = default)
    {
        const int batchSize = 100;
        var list = indicators.ToList();
        if (list.Count == 0) return 0;

        var workspaceId = await ResolveWorkspaceIdAsync(ct);
        var tiBase = Target.ManagementEndpoint.Contains("usgov", StringComparison.OrdinalIgnoreCase)
            ? "https://api.ti.sentinel.azure.us"
            : "https://api.ti.sentinel.azure.com";
        var url = $"{tiBase}/workspaces/{Uri.EscapeDataString(workspaceId)}/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview";

        var uploaded = 0;
        var rejectedErrors = new List<string>();
        var totalBatches = (int)Math.Ceiling(list.Count / (double)batchSize);

        for (var batchIndex = Math.Max(0, startBatchIndex); batchIndex < totalBatches; batchIndex++)
        {
            var batch = list.Skip(batchIndex * batchSize).Take(batchSize).ToList();
            var payload = SentinelPayloadBuilder.BuildThreatIntelUploadPayload(batch, sourceSystem);

            await _tiRateLimiter.WaitAsync(ct);
            var resp = await SendJsonAsync(HttpMethod.Post, url, payload, ct, applyArmWriteLimiter: false);

            var respObj = resp as JsonObject;
            var batchErrors = (respObj?["errors"] as JsonArray)?.Count ?? 0;
            if (batchErrors > 0 && respObj?["errors"] is JsonArray errArr)
            {
                foreach (var err in errArr.OfType<JsonObject>())
                {
                    var idx = err["recordIndex"]?.ToString() ?? "?";
                    var msgs = err["errorMessages"]?.ToJsonString() ?? err.ToJsonString();
                    rejectedErrors.Add($"batch[{batchIndex}] record[{idx}]: {msgs}");
                }
            }

            var batchSucceeded = Math.Max(0, batch.Count - batchErrors);
            uploaded += batchSucceeded;
            onBatchCompleted?.Invoke(batchIndex, uploaded);
        }

        if (rejectedErrors.Count > 0)
        {
            throw new InvalidOperationException(
                $"Threat intelligence upload rejected {rejectedErrors.Count} indicator(s) ({uploaded} succeeded): {string.Join("; ", rejectedErrors.Take(5))}");
        }

        return uploaded;
    }

    // -------------------------------------------------------------------------
    // Watchlists (rawContent CSV create, provisioningState poll, delta sync)
    // -------------------------------------------------------------------------

    public async Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default)
    {
        var metas = await ListWatchlistsAsync(ct);
        return metas.Select(m => m.Alias).ToList();
    }

    public async Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var result = new List<WatchlistMetadataInfo>();

        foreach (var o in items.OfType<JsonObject>())
        {
            var props = o["properties"] as JsonObject;
            var alias = props?["watchlistAlias"]?.GetValue<string>() ?? o["name"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(alias)) continue;

            var meta = new WatchlistMetadataInfo
            {
                Alias = alias,
                DisplayName = props?["displayName"]?.GetValue<string>() ?? alias,
                Description = props?["description"]?.GetValue<string>() ?? string.Empty,
                Provider = props?["provider"]?.GetValue<string>() ?? string.Empty,
                ItemsSearchKey = props?["itemsSearchKey"]?.GetValue<string>() ?? string.Empty,
                ProvisioningState = props?["provisioningState"]?.GetValue<string>() ?? string.Empty,
                Etag = o["etag"]?.GetValue<string>()
            };

            if (props?["labels"] is JsonArray lbls)
            {
                meta.Labels.AddRange(lbls.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }

            result.Add(meta);
        }

        return result;
    }

    public async Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default)
    {
        var alias = Uri.EscapeDataString(watchlist.Alias);
        var wlUrl = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists/{alias}", Target.SecurityInsightsApiVersion);
        var existing = await TryGetJsonObjectAsync(wlUrl, ct);

        if (existing is null)
        {
            // Initial creation: single-call rawContent CSV upload (up to Sentinel's 3.8 MB inline limit)
            var payload = SentinelPayloadBuilder.BuildWatchlistPayload(watchlist, includeRawContent: true);
            var hasInlineRawContent = (payload["properties"] as JsonObject)?.ContainsKey("rawContent") == true;

            var created = await SendJsonAsync(HttpMethod.Put, wlUrl, payload, ct);
            await WaitForWatchlistProvisioningAsync(wlUrl, created as JsonObject, ct);

            if (!hasInlineRawContent && watchlist.Items.Count > 0)
            {
                await PutWatchlistItemsAsync(alias, watchlist, watchlist.Items, ct);
            }
            return;
        }

        // Existing watchlist: verify immutable itemsSearchKey has not changed
        var existingProps = existing["properties"] as JsonObject;
        var existingSearchKey = existingProps?["itemsSearchKey"]?.GetValue<string>();
        if (!string.IsNullOrWhiteSpace(existingSearchKey) &&
            !existingSearchKey.Equals(watchlist.ItemsSearchKey, StringComparison.OrdinalIgnoreCase))
        {
            // Immutable searchKey changed -> replace watchlist cleanly
            await DeleteWatchlistAsync(watchlist.Alias, ct);
            var recreatePayload = SentinelPayloadBuilder.BuildWatchlistPayload(watchlist, includeRawContent: true);
            var hasRaw = (recreatePayload["properties"] as JsonObject)?.ContainsKey("rawContent") == true;
            var recreated = await SendJsonAsync(HttpMethod.Put, wlUrl, recreatePayload, ct);
            await WaitForWatchlistProvisioningAsync(wlUrl, recreated as JsonObject, ct);
            if (!hasRaw && watchlist.Items.Count > 0)
            {
                await PutWatchlistItemsAsync(alias, watchlist, watchlist.Items, ct);
            }
            return;
        }

        // Update metadata first (with ETag merge) and ensure provisioningState == Succeeded before item operations
        var desiredMeta = SentinelPayloadBuilder.BuildWatchlistPayload(watchlist, includeRawContent: false);
        var mergedMeta = SentinelPayloadBuilder.MergeExistingArmResource(existing, desiredMeta);
        var updated = await SendJsonAsync(HttpMethod.Put, wlUrl, mergedMeta, ct);
        await WaitForWatchlistProvisioningAsync(wlUrl, updated as JsonObject, ct);

        // Key-based delta item sync: GET existing items, PUT added/modified, DELETE removed
        var itemsUrl = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists/{alias}/watchlistItems", Target.SecurityInsightsApiVersion);
        var existingItems = await GetPagedArrayAsync(itemsUrl, ct);

        var existingByKey = new Dictionary<string, (string ItemId, string CanonicalJson)>(StringComparer.OrdinalIgnoreCase);
        foreach (var obj in existingItems.OfType<JsonObject>())
        {
            var itemName = obj["name"]?.GetValue<string>();
            var kvpObj = (obj["properties"] as JsonObject)?["itemsKeyValue"] as JsonObject;
            if (string.IsNullOrWhiteSpace(itemName) || kvpObj is null) continue;

            var keyVal = TryGetJsonCaseInsensitive(kvpObj, watchlist.ItemsSearchKey);
            var lookupKey = !string.IsNullOrWhiteSpace(keyVal) ? keyVal : itemName;
            existingByKey[lookupKey] = (itemName, CanonicalizeJsonObject(kvpObj));
        }

        var desiredKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in watchlist.Items)
        {
            var keyVal = TryGetDictCaseInsensitive(item, watchlist.ItemsSearchKey);
            var itemId = DeterministicGuid.FromString($"watchlist:{watchlist.Alias}:{keyVal ?? JsonSerializer.Serialize(item)}").ToString();
            var lookupKey = !string.IsNullOrWhiteSpace(keyVal) ? keyVal : itemId;
            desiredKeys.Add(lookupKey);

            var itemPayload = SentinelPayloadBuilder.BuildWatchlistItemPayload(item);
            var desiredCanonical = CanonicalizeJsonObject((itemPayload["properties"] as JsonObject)!["itemsKeyValue"] as JsonObject);

            if (existingByKey.TryGetValue(lookupKey, out var existingEntry))
            {
                if (string.Equals(existingEntry.CanonicalJson, desiredCanonical, StringComparison.Ordinal))
                {
                    continue; // Item is unchanged — skip PUT!
                }
                itemId = existingEntry.ItemId; // Reuse existing Sentinel item ID to update in-place
            }

            var itemUrl = BuildUrl(
                $"{Target.SecurityInsightsBasePath}/watchlists/{alias}/watchlistItems/{Uri.EscapeDataString(itemId)}",
                Target.SecurityInsightsApiVersion);
            await SendJsonAsync(HttpMethod.Put, itemUrl, itemPayload, ct);
        }

        // Delete items removed from source CSV/JSON
        foreach (var (key, entry) in existingByKey)
        {
            if (!desiredKeys.Contains(key))
            {
                var delUrl = BuildUrl(
                    $"{Target.SecurityInsightsBasePath}/watchlists/{alias}/watchlistItems/{Uri.EscapeDataString(entry.ItemId)}",
                    Target.SecurityInsightsApiVersion);
                await SendDeleteIgnoreNotFoundAsync(delUrl, ct);
            }
        }
    }

    public async Task DeleteWatchlistAsync(string alias, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists/{Uri.EscapeDataString(alias)}", Target.SecurityInsightsApiVersion);
        await SendDeleteIgnoreNotFoundAsync(url, ct);
    }

    private async Task WaitForWatchlistProvisioningAsync(string wlUrl, JsonObject? latestDoc, CancellationToken ct)
    {
        var state = (latestDoc?["properties"] as JsonObject)?["provisioningState"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(state) || state.Equals("Succeeded", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (state.Equals("Failed", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Watchlist provisioning failed at '{wlUrl}'.");
        }

        var deadline = DateTimeOffset.UtcNow + _options.LroTimeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(_options.LroPollInterval, ct);
            var doc = await SendJsonAsync(HttpMethod.Get, wlUrl, null, ct) as JsonObject;
            state = (doc?["properties"] as JsonObject)?["provisioningState"]?.GetValue<string>();
            if (string.IsNullOrWhiteSpace(state) || state.Equals("Succeeded", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
            if (state.Equals("Failed", StringComparison.OrdinalIgnoreCase) ||
                state.Equals("Canceled", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException($"Watchlist provisioning ended in state '{state}' at '{wlUrl}'.");
            }
        }

        throw new TimeoutException($"Timed out waiting for watchlist provisioningState to reach Succeeded at '{wlUrl}'.");
    }

    private async Task PutWatchlistItemsAsync(string escapedAlias, WatchlistDefinition watchlist, List<Dictionary<string, object?>> items, CancellationToken ct)
    {
        foreach (var item in items)
        {
            var keyVal = TryGetDictCaseInsensitive(item, watchlist.ItemsSearchKey);
            var itemId = DeterministicGuid.FromString($"watchlist:{watchlist.Alias}:{keyVal ?? JsonSerializer.Serialize(item)}").ToString();
            var itemUrl = BuildUrl(
                $"{Target.SecurityInsightsBasePath}/watchlists/{escapedAlias}/watchlistItems/{itemId}",
                Target.SecurityInsightsApiVersion);
            await SendJsonAsync(HttpMethod.Put, itemUrl, SentinelPayloadBuilder.BuildWatchlistItemPayload(item), ct);
        }
    }

    // -------------------------------------------------------------------------
    // Automation Rules (full fields + GET-merge-PUT with ETag + Delete)
    // -------------------------------------------------------------------------

    public async Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/automationRules", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var rules = new List<AutomationRuleDefinition>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;
            var logic = props["triggeringLogic"] as JsonObject;

            var rule = new AutomationRuleDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                Etag = obj["etag"]?.GetValue<string>(),
                DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
                Order = props["order"]?.GetValue<int>() ?? 1,
                Enabled = logic?["isEnabled"]?.GetValue<bool>() ?? true,
                TriggersOn = logic?["triggersOn"]?.GetValue<string>() ?? "Incidents",
                TriggersWhen = logic?["triggersWhen"]?.GetValue<string>() ?? "Created"
            };

            if (logic?["expirationTimeUtc"]?.GetValue<string>() is string expStr &&
                DateTimeOffset.TryParse(expStr, out var expDt))
            {
                rule.ExpirationTimeUtc = expDt;
            }

            if (logic?["conditions"] is JsonArray conds)
            {
                foreach (var c in conds.OfType<JsonObject>())
                {
                    var cp = c["conditionProperties"] as JsonObject;
                    if (cp is null) continue;
                    var cond = new AutomationRuleCondition
                    {
                        PropertyName = cp["propertyName"]?.GetValue<string>() ?? string.Empty,
                        Operator = cp["operator"]?.GetValue<string>() ?? "Contains"
                    };
                    if (cp["propertyValues"] is JsonArray vals)
                        cond.PropertyValues.AddRange(vals.Select(v => v?.GetValue<string>()).Where(v => v is not null)!);
                    rule.Conditions.Add(cond);
                }
            }

            if (props["actions"] is JsonArray acts)
            {
                foreach (var a in acts.OfType<JsonObject>())
                {
                    var cfg = a["actionConfiguration"] as JsonObject;
                    var act = new AutomationRuleAction
                    {
                        Order = a["order"]?.GetValue<int>() ?? 1,
                        ActionType = a["actionType"]?.GetValue<string>() ?? "ModifyProperties",
                        Severity = cfg?["severity"]?.GetValue<string>(),
                        Status = cfg?["status"]?.GetValue<string>(),
                        Classification = cfg?["classification"]?.GetValue<string>(),
                        ClassificationReason = cfg?["classificationReason"]?.GetValue<string>(),
                        ClassificationComment = cfg?["classificationComment"]?.GetValue<string>(),
                        OwnerObjectId = (cfg?["owner"] as JsonObject)?["objectId"]?.GetValue<string>(),
                        LogicAppResourceId = cfg?["logicAppResourceId"]?.GetValue<string>(),
                        TenantId = cfg?["tenantId"]?.GetValue<string>(),
                        TaskTitle = cfg?["title"]?.GetValue<string>(),
                        TaskDescription = cfg?["description"]?.GetValue<string>()
                    };
                    if (cfg?["labels"] is JsonArray lbls)
                    {
                        foreach (var l in lbls.OfType<JsonObject>())
                        {
                            var ln = l["labelName"]?.GetValue<string>();
                            if (!string.IsNullOrWhiteSpace(ln)) act.Labels.Add(ln);
                        }
                    }
                    rule.Actions.Add(act);
                }
            }

            rules.Add(rule);
        }

        return rules;
    }

    public async Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default)
    {
        var id = rule.ResolveRuleId();
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/automationRules/{id}", Target.SecurityInsightsApiVersion);
        var existing = await TryGetJsonObjectAsync(url, ct);
        var desired = SentinelPayloadBuilder.BuildAutomationRulePayload(rule);
        var merged = SentinelPayloadBuilder.MergeExistingArmResource(existing, desired);
        await SendJsonAsync(HttpMethod.Put, url, merged, ct);
    }

    public async Task DeleteAutomationRuleAsync(string ruleId, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/automationRules/{Uri.EscapeDataString(ruleId)}", Target.SecurityInsightsApiVersion);
        await SendDeleteIgnoreNotFoundAsync(url, ct);
    }

    // -------------------------------------------------------------------------
    // Workbooks (List + GET-merge-PUT with ETag + Delete)
    // -------------------------------------------------------------------------

    public async Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default)
    {
        var url = BuildUrl(
            $"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Insights/workbooks",
            Target.WorkbooksApiVersion) + $"&category=sentinel&canFetchContent=true&sourceId={Uri.EscapeDataString(Target.WorkspaceResourcePath)}";

        var items = await GetPagedArrayAsync(url, ct);
        var workbooks = new List<WorkbookDefinition>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;

            var wb = new WorkbookDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                Etag = obj["etag"]?.GetValue<string>(),
                DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
                Category = props["category"]?.GetValue<string>() ?? "sentinel",
                Location = obj["location"]?.GetValue<string>() ?? string.Empty,
                Version = props["version"]?.GetValue<string>() ?? "Notebook/1.0",
                SerializedData = props["serializedData"]?.GetValue<string>() ?? "{}"
            };

            if (obj["tags"] is JsonObject tags)
            {
                foreach (var kvp in tags)
                {
                    if (kvp.Value?.GetValue<string>() is string tv) wb.Tags[kvp.Key] = tv;
                }
            }

            workbooks.Add(wb);
        }

        return workbooks;
    }

    public async Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default)
    {
        var id = workbook.ResolveWorkbookId();
        var url = BuildUrl(
            $"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Insights/workbooks/{id}",
            Target.WorkbooksApiVersion);

        var existing = await TryGetJsonObjectAsync(url, ct);
        var desired = SentinelPayloadBuilder.BuildWorkbookPayload(workbook, Target);
        var merged = SentinelPayloadBuilder.MergeExistingArmResource(existing, desired);
        await SendJsonAsync(HttpMethod.Put, url, merged, ct);
    }

    public async Task DeleteWorkbookAsync(string workbookId, CancellationToken ct = default)
    {
        var url = BuildUrl(
            $"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Insights/workbooks/{Uri.EscapeDataString(workbookId)}",
            Target.WorkbooksApiVersion);
        await SendDeleteIgnoreNotFoundAsync(url, ct);
    }

    // -------------------------------------------------------------------------
    // Content Hub Solutions (Catalog, PackagedContent ARM Deployment, Templates)
    // -------------------------------------------------------------------------

    public async Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/contentProductPackages", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var installed = await ListInstalledContentHubPackagesAsync(ct);
        var installedMap = installed
            .GroupBy(p => p.ContentId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var packages = new List<ContentHubPackageInfo>();
        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;

            var contentId = props["contentId"]?.GetValue<string>() ?? obj["name"]?.GetValue<string>() ?? string.Empty;
            var displayName = props["displayName"]?.GetValue<string>() ?? contentId;

            if (!string.IsNullOrWhiteSpace(filter) &&
                !displayName.Contains(filter, StringComparison.OrdinalIgnoreCase) &&
                !contentId.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            installedMap.TryGetValue(contentId, out var inst);
            packages.Add(new ContentHubPackageInfo
            {
                ContentId = contentId,
                PackageId = obj["name"]?.GetValue<string>() ?? contentId,
                DisplayName = displayName,
                Version = props["version"]?.GetValue<string>() ?? string.Empty,
                ContentKind = props["contentKind"]?.GetValue<string>() ?? "Solution",
                Author = (props["author"] as JsonObject)?["name"]?.GetValue<string>(),
                Publisher = props["publisherDisplayName"]?.GetValue<string>(),
                Description = props["description"]?.GetValue<string>(),
                IsInstalled = inst is not null,
                InstalledVersion = inst?.Version
            });
        }

        return packages;
    }

    public async Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/contentPackages", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var packages = new List<ContentHubPackageInfo>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;
            var contentId = props["contentId"]?.GetValue<string>() ?? obj["name"]?.GetValue<string>() ?? string.Empty;

            packages.Add(new ContentHubPackageInfo
            {
                ContentId = contentId,
                PackageId = obj["name"]?.GetValue<string>() ?? contentId,
                DisplayName = props["displayName"]?.GetValue<string>() ?? contentId,
                Version = props["version"]?.GetValue<string>() ?? string.Empty,
                ContentKind = props["contentKind"]?.GetValue<string>() ?? "Solution",
                IsInstalled = true,
                InstalledVersion = props["version"]?.GetValue<string>()
            });
        }

        return packages;
    }

    public async Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/contentTemplates", Target.SecurityInsightsApiVersion)
            + "&$expand=properties/mainTemplate";
        var items = await GetPagedArrayAsync(url, ct);
        var templates = new List<ContentTemplateInfo>();

        foreach (var obj in items.OfType<JsonObject>())
        {
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;
            var pkgId = props["packageId"]?.GetValue<string>() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(packageId) &&
                !pkgId.Equals(packageId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            templates.Add(new ContentTemplateInfo
            {
                Name = obj["name"]?.GetValue<string>() ?? string.Empty,
                ContentId = props["contentId"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
                ContentKind = props["contentKind"]?.GetValue<string>() ?? string.Empty,
                Version = props["version"]?.GetValue<string>() ?? string.Empty,
                PackageId = pkgId,
                RawMainTemplateJson = props["mainTemplate"]?.ToJsonString()
            });
        }

        return templates;
    }

    public async Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default)
    {
        // Step 1: Resolve product package via direct product ID OR catalog list matching properties.contentId
        var productDoc = await ResolveContentProductPackageAsync(contentId, ct)
            ?? throw new InvalidOperationException($"Content Hub product package '{contentId}' was not found in catalog.");

        var productProps = productDoc["properties"] as JsonObject
            ?? throw new InvalidOperationException($"Content Hub product package '{contentId}' returned empty properties.");

        var resolvedPackageName = productDoc["name"]?.GetValue<string>() ?? contentId;
        var resolvedContentId = productProps["contentId"]?.GetValue<string>() ?? contentId;
        var resolvedVersion = !string.IsNullOrWhiteSpace(version)
            ? version
            : productProps["version"]?.GetValue<string>() ?? "1.0.0";

        // Step 2: If packagedContent (ARM mainTemplate) is present, execute real ARM deployment with LRO polling
        if (productProps["packagedContent"] is JsonObject packagedContent)
        {
            await DeployContentHubArmPackageAsync(resolvedContentId, resolvedVersion, packagedContent, ct);
            return;
        }

        // Fallback for catalog items without packagedContent: register contentPackages + contentTemplates
        var installUrl = BuildUrl(
            $"{Target.SecurityInsightsBasePath}/contentPackages/{Uri.EscapeDataString(resolvedPackageName)}",
            Target.SecurityInsightsApiVersion);

        var installPayload = new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["contentId"] = resolvedContentId,
                ["contentProductId"] = productProps["contentProductId"]?.GetValue<string>() ?? resolvedPackageName,
                ["contentKind"] = productProps["contentKind"]?.GetValue<string>() ?? "Solution",
                ["version"] = resolvedVersion,
                ["displayName"] = productProps["displayName"]?.GetValue<string>() ?? resolvedContentId,
                ["description"] = productProps["description"]?.GetValue<string>() ?? string.Empty,
                ["isFeatured"] = productProps["isFeatured"]?.GetValue<string>() ?? "NotSet",
                ["source"] = productProps["source"]?.DeepClone(),
                ["author"] = productProps["author"]?.DeepClone(),
                ["support"] = productProps["support"]?.DeepClone(),
                ["dependencies"] = productProps["dependencies"]?.DeepClone()
            }
        };

        await SendJsonAsync(HttpMethod.Put, installUrl, installPayload, ct);

        var escapedODataId = Uri.EscapeDataString($"properties/packageId eq '{resolvedContentId.Replace("'", "''")}'");
        var productTemplatesUrl = BuildUrl(
            $"{Target.SecurityInsightsBasePath}/contentProductTemplates",
            Target.SecurityInsightsApiVersion) + $"&$filter={escapedODataId}";

        var productTemplates = await GetPagedArrayAsync(productTemplatesUrl, ct);
        foreach (var tpl in productTemplates.OfType<JsonObject>())
        {
            var tplName = tpl["name"]?.GetValue<string>();
            var tplProps = tpl["properties"] as JsonObject;
            if (string.IsNullOrWhiteSpace(tplName) || tplProps is null) continue;

            var installTplUrl = BuildUrl(
                $"{Target.SecurityInsightsBasePath}/contentTemplates/{Uri.EscapeDataString(tplName)}",
                Target.SecurityInsightsApiVersion);

            var tplPayload = new JsonObject
            {
                ["properties"] = tplProps.DeepClone()
            };

            await SendJsonAsync(HttpMethod.Put, installTplUrl, tplPayload, ct);
        }
    }

    private async Task<JsonObject?> ResolveContentProductPackageAsync(string contentIdOrProductId, CancellationToken ct)
    {
        // Try direct GET first (works when caller passes the ARM resource name / product ID)
        var directUrl = BuildUrl(
            $"{Target.SecurityInsightsBasePath}/contentProductPackages/{Uri.EscapeDataString(contentIdOrProductId)}",
            Target.SecurityInsightsApiVersion) + "&$expand=properties/packagedContent";
        var direct = await TryGetJsonObjectAsync(directUrl, ct);
        if (direct is not null) return direct;

        // Fall back to listing catalog and matching either properties.contentId, properties.contentProductId, or name
        var listUrl = BuildUrl($"{Target.SecurityInsightsBasePath}/contentProductPackages", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(listUrl, ct);

        foreach (var obj in items.OfType<JsonObject>())
        {
            var name = obj["name"]?.GetValue<string>();
            var props = obj["properties"] as JsonObject;
            var cid = props?["contentId"]?.GetValue<string>();
            var pid = props?["contentProductId"]?.GetValue<string>();

            if (string.Equals(cid, contentIdOrProductId, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(pid, contentIdOrProductId, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, contentIdOrProductId, StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(name))
                {
                    var expandedUrl = BuildUrl(
                        $"{Target.SecurityInsightsBasePath}/contentProductPackages/{Uri.EscapeDataString(name)}",
                        Target.SecurityInsightsApiVersion) + "&$expand=properties/packagedContent";
                    return await TryGetJsonObjectAsync(expandedUrl, ct) ?? obj;
                }
                return obj;
            }
        }

        return null;
    }

    private async Task DeployContentHubArmPackageAsync(
        string contentId,
        string version,
        JsonObject packagedContent,
        CancellationToken ct)
    {
        // Resolve workspace location if not yet known
        var location = Target.Location;
        if (string.IsNullOrWhiteSpace(location))
        {
            var wsUrl = BuildUrl(Target.WorkspaceResourcePath, Target.OperationalInsightsApiVersion);
            var wsDoc = await TryGetJsonObjectAsync(wsUrl, ct);
            location = wsDoc?["location"]?.GetValue<string>() ?? "eastus";
            Target.Location = location;
        }

        var deployParams = new JsonObject();
        if (packagedContent["parameters"] is JsonObject declaredParams)
        {
            foreach (var kvp in declaredParams)
            {
                var pName = kvp.Key;
                if (pName.Equals("workspace", StringComparison.OrdinalIgnoreCase) ||
                    pName.Equals("workspaceName", StringComparison.OrdinalIgnoreCase))
                {
                    deployParams[pName] = new JsonObject { ["value"] = Target.WorkspaceName };
                }
                else if (pName.Equals("workspace-location", StringComparison.OrdinalIgnoreCase) ||
                         pName.Equals("location", StringComparison.OrdinalIgnoreCase))
                {
                    deployParams[pName] = new JsonObject { ["value"] = location };
                }
            }
        }
        else
        {
            deployParams["workspace"] = new JsonObject { ["value"] = Target.WorkspaceName };
            deployParams["workspace-location"] = new JsonObject { ["value"] = location };
        }

        var shortHash = DeterministicGuid.FromString($"arm-deploy:{contentId}:{version}").ToString("N")[..12];
        var deploymentName = $"drover-ch-{shortHash}";
        var deployUrl = BuildUrl(
            $"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Resources/deployments/{deploymentName}",
            "2022-09-01");

        var deploymentBody = new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["mode"] = "Incremental",
                ["template"] = packagedContent.DeepClone(),
                ["parameters"] = deployParams
            }
        };

        await SendJsonAsync(HttpMethod.Put, deployUrl, deploymentBody, ct);
    }

    // -------------------------------------------------------------------------
    // Workspace Schema Export & Live Log Analytics Query Dry-Run (Issue #4)
    // -------------------------------------------------------------------------

    public async Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.WorkspaceResourcePath}/tables", "2022-10-01");
        var items = await GetPagedArrayAsync(url, ct);

        var cache = new WorkspaceSchemaCache
        {
            WorkspaceName = Target.WorkspaceName,
            WorkspaceId = Target.WorkspaceId,
            ExportedAt = DateTimeOffset.UtcNow
        };

        foreach (var obj in items.OfType<JsonObject>())
        {
            var tableName = obj["name"]?.GetValue<string>();
            var schema = (obj["properties"] as JsonObject)?["schema"] as JsonObject;
            if (string.IsNullOrWhiteSpace(tableName) || schema is null) continue;

            var table = new TableSchemaDefinition { Name = tableName };
            var seenCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddColumns(JsonArray? arr)
            {
                if (arr is null) return;
                foreach (var c in arr.OfType<JsonObject>())
                {
                    var colName = c["name"]?.GetValue<string>();
                    var colType = c["type"]?.GetValue<string>() ?? "string";
                    if (!string.IsNullOrWhiteSpace(colName) && seenCols.Add(colName))
                    {
                        table.Columns.Add(new ColumnSchemaDefinition { Name = colName, Type = colType });
                    }
                }
            }

            AddColumns(schema["standardColumns"] as JsonArray);
            AddColumns(schema["columns"] as JsonArray);

            if (table.Columns.Count > 0)
            {
                cache.Tables.Add(table);
            }
        }

        return cache;
    }

    public async Task<QueryTestResult> TestQueryAsync(string kqlQuery, TimeSpan? timespan = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var workspaceId = await ResolveWorkspaceIdAsync(ct);

        var laEndpoint = Target.ManagementEndpoint.Contains("usgov", StringComparison.OrdinalIgnoreCase)
            ? "https://api.loganalytics.us"
            : "https://api.loganalytics.io";
        var scope = $"{laEndpoint}/.default";
        var url = $"{laEndpoint}/v1/workspaces/{Uri.EscapeDataString(workspaceId)}/query";

        var trimmed = kqlQuery.TrimEnd().TrimEnd(';');
        var dryRunQuery = Regex.IsMatch(trimmed, @"\|\s*(take|limit)\s+\d+\s*$", RegexOptions.IgnoreCase)
            ? trimmed
            : $"{trimmed}\n| take 1";

        var body = new JsonObject
        {
            ["query"] = dryRunQuery,
            ["timespan"] = timespan.HasValue
                ? System.Xml.XmlConvert.ToString(timespan.Value)
                : "PT1H"
        };

        try
        {
            var resp = await SendJsonAsync(HttpMethod.Post, url, body, ct, scopeOverride: scope, applyArmWriteLimiter: false);
            var rowCount = 0;
            if (resp?["tables"] is JsonArray tables && tables.Count > 0 &&
                tables[0] is JsonObject firstTable &&
                firstTable["rows"] is JsonArray rows)
            {
                rowCount = rows.Count;
            }
            return new QueryTestResult(true, dryRunQuery, rowCount, sw.Elapsed);
        }
        catch (SentinelApiException ex)
        {
            return new QueryTestResult(false, dryRunQuery, 0, sw.Elapsed, ExtractLogAnalyticsError(ex.ResponseBody));
        }
    }

    private static string ExtractLogAnalyticsError(string responseBody)
    {
        try
        {
            var doc = JsonNode.Parse(responseBody) as JsonObject;
            var err = doc?["error"] as JsonObject;
            var inner = err?["innererror"] as JsonObject;
            var msg = inner?["message"]?.GetValue<string>() ?? err?["message"]?.GetValue<string>();
            if (!string.IsNullOrWhiteSpace(msg)) return msg;
        }
        catch
        {
            // ignore JSON parse issues
        }
        return responseBody.Length <= 400 ? responseBody : responseBody[..400] + "...";
    }

    // -------------------------------------------------------------------------
    // RBAC Preflight Verification (Issue #9)
    // -------------------------------------------------------------------------

    public async Task<RbacPreflightResult> CheckRbacPermissionsAsync(CancellationToken ct = default)
    {
        var result = new RbacPreflightResult { WorkspaceName = Target.WorkspaceName };
        var required = new (string Action, string Description)[]
        {
            ("Microsoft.SecurityInsights/alertRules/write", "Microsoft Sentinel Contributor (Analytic Rules)"),
            ("Microsoft.SecurityInsights/watchlists/write", "Microsoft Sentinel Contributor (Watchlists)"),
            ("Microsoft.SecurityInsights/automationRules/write", "Microsoft Sentinel Automation Contributor"),
            ("Microsoft.OperationalInsights/workspaces/savedSearches/write", "Log Analytics Contributor (Hunts & Parsers)"),
            ("Microsoft.Insights/workbooks/write", "Workbook Contributor")
        };

        var url = BuildUrl($"{Target.WorkspaceResourcePath}/providers/Microsoft.Authorization/permissions", "2022-04-01");
        var items = await GetPagedArrayAsync(url, ct);

        var allowedPatterns = new List<string>();
        var deniedPatterns = new List<string>();
        foreach (var obj in items.OfType<JsonObject>())
        {
            if (obj["actions"] is JsonArray acts)
                allowedPatterns.AddRange(acts.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            if (obj["notActions"] is JsonArray notActs)
                deniedPatterns.AddRange(notActs.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
        }

        foreach (var (action, desc) in required)
        {
            var isAllowed = allowedPatterns.Any(p => MatchesArmWildcard(p, action)) &&
                            !deniedPatterns.Any(p => MatchesArmWildcard(p, action));
            result.Checks.Add(new RbacPreflightCheck(Target.WorkspaceResourcePath, action, isAllowed, desc));
        }

        return result;
    }

    public static bool MatchesArmWildcard(string pattern, string action)
    {
        var rx = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
        return Regex.IsMatch(action, rx, RegexOptions.IgnoreCase);
    }

    // -------------------------------------------------------------------------
    // Core HTTP Transport: Polly Retry + 401 Refresh + Rate Limit + LRO Polling
    // -------------------------------------------------------------------------

    private string BuildUrl(string path, string apiVersion)
    {
        var baseEndpoint = Target.ManagementEndpoint.TrimEnd('/');
        return $"{baseEndpoint}{path}?api-version={apiVersion}";
    }

    private async Task<JsonObject?> TryGetJsonObjectAsync(string url, CancellationToken ct)
    {
        try
        {
            return await SendJsonAsync(HttpMethod.Get, url, null, ct) as JsonObject;
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    private async Task SendDeleteIgnoreNotFoundAsync(string url, CancellationToken ct)
    {
        try
        {
            await SendJsonAsync(HttpMethod.Delete, url, null, ct);
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            // Already deleted
        }
    }

    private async Task<List<JsonNode?>> GetPagedArrayAsync(string initialUrl, CancellationToken ct)
    {
        var results = new List<JsonNode?>();
        var allowedHost = new Uri(Target.ManagementEndpoint).Host;
        string? nextUrl = initialUrl;
        var pageCount = 0;

        while (!string.IsNullOrWhiteSpace(nextUrl) && pageCount < 200)
        {
            var nextUri = new Uri(nextUrl);
            if (!nextUri.Host.Equals(allowedHost, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Refusing to follow nextLink to unexpected host '{nextUri.Host}' (expected '{allowedHost}').");
            }

            var node = await SendJsonAsync(HttpMethod.Get, nextUrl, null, ct);
            pageCount++;
            if (node is JsonObject obj)
            {
                if (obj["value"] is JsonArray arr)
                {
                    results.AddRange(arr);
                }

                nextUrl = obj["nextLink"]?.GetValue<string>();
            }
            else
            {
                break;
            }
        }

        return results;
    }

    private async Task<JsonNode?> SendJsonAsync(
        HttpMethod method,
        string url,
        JsonNode? body,
        CancellationToken ct,
        string? scopeOverride = null,
        bool applyArmWriteLimiter = true)
    {
        var isWrite = method == HttpMethod.Put || method == HttpMethod.Post || method == HttpMethod.Delete || method == HttpMethod.Patch;
        if (isWrite && applyArmWriteLimiter)
        {
            await _armWriteLimiter.WaitAsync(ct);
        }

        var scope = scopeOverride ?? $"{Target.ManagementEndpoint.TrimEnd('/')}/.default";
        var serializedBody = body?.ToJsonString();

        var token = await _tokenProvider.GetAccessTokenAsync(scope, ct);
        var refreshedOnce = false;

        while (true)
        {
            using var resp = await _retryPipeline.ExecuteAsync(async tokenCt =>
            {
                using var req = new HttpRequestMessage(method, url);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                req.Headers.UserAgent.ParseAdd("Drover-Sentinel/0.2.0");

                if (serializedBody is not null)
                {
                    req.Content = new StringContent(serializedBody, Encoding.UTF8, "application/json");
                }

                return await _http.SendAsync(req, tokenCt);
            }, ct);

            // Single 401 token-refresh retry
            if (resp.StatusCode == HttpStatusCode.Unauthorized && !refreshedOnce)
            {
                refreshedOnce = true;
                _tokenProvider.InvalidateToken(scope);
                token = await _tokenProvider.GetAccessTokenAsync(scope, ct);
                continue;
            }

            var content = await resp.Content.ReadAsStringAsync(ct);

            if (!resp.IsSuccessStatusCode)
            {
                throw new SentinelApiException(resp.StatusCode, method.Method, url, content);
            }

            // Long-Running Operation (LRO) polling for 202 Accepted or async ARM headers
            var asyncOpUrl = GetHeaderValue(resp, "Azure-AsyncOperation") ?? resp.Headers.Location?.ToString();
            if (resp.StatusCode == HttpStatusCode.Accepted && !string.IsNullOrWhiteSpace(asyncOpUrl))
            {
                return await PollLroAsync(asyncOpUrl, scope, resp.Headers.RetryAfter, ct);
            }

            var parsed = string.IsNullOrWhiteSpace(content) ? null : JsonNode.Parse(content);
            if (!string.IsNullOrWhiteSpace(asyncOpUrl) && IsInProgressProvisioningState(parsed))
            {
                return await PollLroAsync(asyncOpUrl, scope, resp.Headers.RetryAfter, ct);
            }

            return parsed;
        }
    }

    private async Task<JsonNode?> PollLroAsync(
        string pollUrl,
        string scope,
        RetryConditionHeaderValue? initialRetryAfter,
        CancellationToken ct)
    {
        var allowedHost = new Uri(Target.ManagementEndpoint).Host;
        var pollUri = new Uri(pollUrl);
        if (!pollUri.Host.Equals(allowedHost, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Refusing to follow LRO polling URL to unexpected host '{pollUri.Host}' (expected '{allowedHost}').");
        }

        var deadline = DateTimeOffset.UtcNow + _options.LroTimeout;
        var nextDelay = ResolveRetryAfterDelay(initialRetryAfter, _options.MaxRetryDelay) ?? _options.LroPollInterval;

        while (DateTimeOffset.UtcNow < deadline)
        {
            if (nextDelay > TimeSpan.Zero)
            {
                await Task.Delay(nextDelay, ct);
            }

            var token = await _tokenProvider.GetAccessTokenAsync(scope, ct);
            using var resp = await _retryPipeline.ExecuteAsync(async tokenCt =>
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, pollUrl);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                req.Headers.UserAgent.ParseAdd("Drover-Sentinel/0.2.0");
                return await _http.SendAsync(req, tokenCt);
            }, ct);

            var content = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
            {
                throw new SentinelApiException(resp.StatusCode, "GET (LRO)", pollUrl, content);
            }

            if (resp.StatusCode == HttpStatusCode.Accepted)
            {
                nextDelay = ResolveRetryAfterDelay(resp.Headers.RetryAfter, _options.MaxRetryDelay) ?? _options.LroPollInterval;
                continue;
            }

            var node = string.IsNullOrWhiteSpace(content) ? null : JsonNode.Parse(content);
            var status = ExtractLroStatus(node);
            if (string.IsNullOrWhiteSpace(status) ||
                status.Equals("Succeeded", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("Completed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("Deleted", StringComparison.OrdinalIgnoreCase))
            {
                return node;
            }

            if (status.Equals("Failed", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("Canceled", StringComparison.OrdinalIgnoreCase) ||
                status.Equals("Cancelled", StringComparison.OrdinalIgnoreCase))
            {
                throw new SentinelApiException(HttpStatusCode.InternalServerError, "LRO", pollUrl, content);
            }

            nextDelay = ResolveRetryAfterDelay(resp.Headers.RetryAfter, _options.MaxRetryDelay) ?? _options.LroPollInterval;
        }

        throw new TimeoutException($"Timed out waiting for Azure LRO at '{pollUrl}' after {_options.LroTimeout}.");
    }

    private static string? GetHeaderValue(HttpResponseMessage resp, string name) =>
        resp.Headers.TryGetValues(name, out var values) ? values.FirstOrDefault() : null;

    private static string? ExtractLroStatus(JsonNode? node)
    {
        if (node is not JsonObject obj) return null;
        return obj["status"]?.GetValue<string>()
            ?? (obj["properties"] as JsonObject)?["provisioningState"]?.GetValue<string>();
    }

    private static bool IsInProgressProvisioningState(JsonNode? node)
    {
        var status = ExtractLroStatus(node);
        if (string.IsNullOrWhiteSpace(status)) return false;
        return status.Equals("Accepted", StringComparison.OrdinalIgnoreCase) ||
               status.Equals("Running", StringComparison.OrdinalIgnoreCase) ||
               status.Equals("InProgress", StringComparison.OrdinalIgnoreCase) ||
               status.Equals("Creating", StringComparison.OrdinalIgnoreCase) ||
               status.Equals("Updating", StringComparison.OrdinalIgnoreCase);
    }

    private static string? TryGetJsonCaseInsensitive(JsonObject obj, string key)
    {
        foreach (var kvp in obj)
        {
            if (kvp.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return kvp.Value?.ToString();
            }
        }
        return null;
    }

    private static string? TryGetDictCaseInsensitive(Dictionary<string, object?> dict, string key)
    {
        if (dict.TryGetValue(key, out var val)) return val?.ToString();
        foreach (var kvp in dict)
        {
            if (kvp.Key.Equals(key, StringComparison.OrdinalIgnoreCase))
            {
                return kvp.Value?.ToString();
            }
        }
        return null;
    }

    private static string CanonicalizeJsonObject(JsonObject? obj)
    {
        if (obj is null) return "{}";
        var sorted = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in obj)
        {
            sorted[kvp.Key] = kvp.Value?.ToString()?.Trim() ?? string.Empty;
        }
        return JsonSerializer.Serialize(sorted);
    }

    public void Dispose()
    {
        _armWriteLimiter.Dispose();
        _tiRateLimiter.Dispose();
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}

public sealed class SentinelApiException(HttpStatusCode statusCode, string method, string url, string responseBody)
    : Exception($"Sentinel API {method} {url} failed with {(int)statusCode} ({statusCode}): {Truncate(responseBody, 800)}")
{
    public HttpStatusCode StatusCode { get; } = statusCode;
    public string ResponseBody { get; } = responseBody;

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "...";
}
