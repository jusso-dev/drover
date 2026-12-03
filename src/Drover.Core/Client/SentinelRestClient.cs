using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Models;

namespace Drover.Core.Client;

public interface ISentinelClient
{
    SentinelWorkspaceTarget Target { get; }

    Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default);
    Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default);

    Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default);
    Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default);

    Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default);
    Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default);

    Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default);

    Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default);
    Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default);

    Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default);
    Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default);

    Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default);

    Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default);
    Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default);
    Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default);
    Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default);
}

public sealed class SentinelRestClient : ISentinelClient, IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private readonly IAccessTokenProvider _tokenProvider;
    private readonly int _maxRetries;

    public SentinelWorkspaceTarget Target { get; }

    public SentinelRestClient(
        SentinelWorkspaceTarget target,
        IAccessTokenProvider tokenProvider,
        HttpClient? httpClient = null,
        int maxRetries = 4)
    {
        Target = target ?? throw new ArgumentNullException(nameof(target));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _maxRetries = Math.Max(0, maxRetries);
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(120) };
            _ownsHttpClient = true;
        }
    }

    public async Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var rules = new List<AnalyticRuleDefinition>();

        foreach (var node in items)
        {
            if (node is not JsonObject obj) continue;
            var props = obj["properties"] as JsonObject;
            if (props is null) continue;

            var rule = new AnalyticRuleDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                Kind = obj["kind"]?.GetValue<string>() ?? "Scheduled",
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
                TemplateVersion = props["templateVersion"]?.GetValue<string>()
            };

            if (props["tactics"] is JsonArray tactics)
            {
                rule.Tactics.AddRange(tactics.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }

            if (props["techniques"] is JsonArray techniques)
            {
                rule.Techniques.AddRange(techniques.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }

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

            rules.Add(rule);
        }

        return rules;
    }

    public async Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default)
    {
        var ruleId = rule.ResolveRuleId();
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/alertRules/{ruleId}", Target.SecurityInsightsApiVersion);
        var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule);
        try
        {
            await SendJsonAsync(HttpMethod.Put, url, payload, ct);
        }
        catch (SentinelApiException ex) when (ex.StatusCode == HttpStatusCode.BadRequest &&
            ex.ResponseBody.Contains("No valid tactic corresponding to the technique", StringComparison.OrdinalIgnoreCase))
        {
            // Sentinel's backend MITRE ATT&CK matrix occasionally lags newer ATT&CK techniques (e.g., T1699).
            // Strip rejected techniques and retry once so valid detections can still deploy cleanly.
            var rejected = System.Text.RegularExpressions.Regex.Matches(
                    ex.ResponseBody, @"technique\s+(T\d{4}(?:\.\d{3})?)", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
                .Select(m => m.Groups[1].Value)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            if (rejected.Count == 0) throw;

            var adjusted = new AnalyticRuleDefinition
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
                Techniques = rule.Techniques.Where(t => !rejected.Contains(t.Trim())).ToList(),
                SubTechniques = rule.SubTechniques.Where(t => !rejected.Contains(t.Trim())).ToList(),
                EntityMappings = rule.EntityMappings,
                CustomDetails = new Dictionary<string, string>(rule.CustomDetails),
                AlertDetailsOverride = rule.AlertDetailsOverride,
                IncidentConfiguration = rule.IncidentConfiguration,
                EventGroupingAggregationKind = rule.EventGroupingAggregationKind,
                AlertRuleTemplateName = rule.AlertRuleTemplateName,
                TemplateVersion = rule.TemplateVersion,
                ProductFilter = rule.ProductFilter
            };

            var retryPayload = SentinelPayloadBuilder.BuildAnalyticRulePayload(adjusted);
            await SendJsonAsync(HttpMethod.Put, url, retryPayload, ct);
        }
    }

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

            parsers.Add(new KqlParserDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? alias,
                FunctionAlias = alias,
                FunctionParameters = props["functionParameters"]?.GetValue<string>(),
                Category = props["category"]?.GetValue<string>() ?? "Parsers",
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
        return customerId;
    }

    public async Task<int> UploadThreatIntelIndicatorsAsync(
        IEnumerable<ThreatIntelIndicator> indicators,
        string? sourceSystem = null,
        CancellationToken ct = default)
    {
        // Microsoft Sentinel STIX Objects Upload API supports up to 100 STIX objects per request.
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

        for (var i = 0; i < list.Count; i += batchSize)
        {
            var batch = list.Skip(i).Take(batchSize).ToList();
            var payload = SentinelPayloadBuilder.BuildThreatIntelUploadPayload(batch, sourceSystem);
            var resp = await SendJsonAsync(HttpMethod.Post, url, payload, ct);

            var batchErrors = (resp?["errors"] as JsonArray)?.Count ?? 0;
            if (batchErrors > 0 && resp?["errors"] is JsonArray errArr)
            {
                foreach (var err in errArr.OfType<JsonObject>())
                {
                    var idx = err["recordIndex"]?.ToString() ?? "?";
                    var msgs = err["errorMessages"]?.ToJsonString() ?? err.ToJsonString();
                    rejectedErrors.Add($"batch[{i / batchSize}] record[{idx}]: {msgs}");
                }
            }

            uploaded += Math.Max(0, batch.Count - batchErrors);
        }

        if (rejectedErrors.Count > 0)
        {
            throw new InvalidOperationException(
                $"Threat intelligence upload rejected {rejectedErrors.Count} indicator(s) ({uploaded} succeeded): {string.Join("; ", rejectedErrors.Take(5))}");
        }

        return uploaded;
    }

    public async Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        return items
            .OfType<JsonObject>()
            .Select(o => o["name"]?.GetValue<string>())
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .ToList()!;
    }

    public async Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default)
    {
        var alias = Uri.EscapeDataString(watchlist.Alias);
        var wlUrl = BuildUrl($"{Target.SecurityInsightsBasePath}/watchlists/{alias}", Target.SecurityInsightsApiVersion);
        await SendJsonAsync(HttpMethod.Put, wlUrl, SentinelPayloadBuilder.BuildWatchlistPayload(watchlist), ct);

        foreach (var item in watchlist.Items)
        {
            var keyVal = item.TryGetValue(watchlist.ItemsSearchKey, out var v) ? v?.ToString() : null;
            var itemId = DeterministicGuid.FromString($"watchlist:{watchlist.Alias}:{keyVal ?? JsonSerializer.Serialize(item)}").ToString();
            var itemUrl = BuildUrl(
                $"{Target.SecurityInsightsBasePath}/watchlists/{alias}/watchlistItems/{itemId}",
                Target.SecurityInsightsApiVersion);
            await SendJsonAsync(HttpMethod.Put, itemUrl, SentinelPayloadBuilder.BuildWatchlistItemPayload(item), ct);
        }
    }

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

            rules.Add(new AutomationRuleDefinition
            {
                Id = obj["name"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? string.Empty,
                Order = props["order"]?.GetValue<int>() ?? 1,
                Enabled = logic?["isEnabled"]?.GetValue<bool>() ?? true,
                TriggersOn = logic?["triggersOn"]?.GetValue<string>() ?? "Incidents",
                TriggersWhen = logic?["triggersWhen"]?.GetValue<string>() ?? "Created"
            });
        }

        return rules;
    }

    public async Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default)
    {
        var id = rule.ResolveRuleId();
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/automationRules/{id}", Target.SecurityInsightsApiVersion);
        await SendJsonAsync(HttpMethod.Put, url, SentinelPayloadBuilder.BuildAutomationRulePayload(rule), ct);
    }

    public async Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default)
    {
        var id = workbook.ResolveWorkbookId();
        var url = BuildUrl(
            $"/subscriptions/{Target.SubscriptionId}/resourceGroups/{Target.ResourceGroupName}/providers/Microsoft.Insights/workbooks/{id}",
            Target.WorkbooksApiVersion);
        await SendJsonAsync(HttpMethod.Put, url, SentinelPayloadBuilder.BuildWorkbookPayload(workbook, Target), ct);
    }

    public async Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default)
    {
        var url = BuildUrl($"{Target.SecurityInsightsBasePath}/contentProductPackages", Target.SecurityInsightsApiVersion);
        var items = await GetPagedArrayAsync(url, ct);
        var installed = await ListInstalledContentHubPackagesAsync(ct);
        var installedMap = installed.ToDictionary(p => p.ContentId, StringComparer.OrdinalIgnoreCase);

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
        // Step 1: Fetch product package metadata from Content Hub catalog
        var productUrl = BuildUrl(
            $"{Target.SecurityInsightsBasePath}/contentProductPackages/{Uri.EscapeDataString(contentId)}",
            Target.SecurityInsightsApiVersion);
        var productDoc = await SendJsonAsync(HttpMethod.Get, productUrl, null, ct);
        var productProps = productDoc?["properties"] as JsonObject
            ?? throw new InvalidOperationException($"Content Hub product package '{contentId}' was not found or returned empty properties.");

        var resolvedVersion = !string.IsNullOrWhiteSpace(version)
            ? version
            : productProps["version"]?.GetValue<string>() ?? "1.0.0";

        // Step 2: Register/install the contentPackage in the Sentinel workspace
        var installUrl = BuildUrl(
            $"{Target.SecurityInsightsBasePath}/contentPackages/{Uri.EscapeDataString(contentId)}",
            Target.SecurityInsightsApiVersion);

        var installPayload = new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["contentId"] = contentId,
                ["contentProductId"] = productProps["contentProductId"]?.GetValue<string>() ?? contentId,
                ["contentKind"] = productProps["contentKind"]?.GetValue<string>() ?? "Solution",
                ["version"] = resolvedVersion,
                ["displayName"] = productProps["displayName"]?.GetValue<string>() ?? contentId,
                ["description"] = productProps["description"]?.GetValue<string>() ?? string.Empty,
                ["isFeatured"] = productProps["isFeatured"]?.GetValue<string>() ?? "NotSet",
                ["source"] = productProps["source"]?.DeepClone(),
                ["author"] = productProps["author"]?.DeepClone(),
                ["support"] = productProps["support"]?.DeepClone(),
                ["dependencies"] = productProps["dependencies"]?.DeepClone()
            }
        };

        await SendJsonAsync(HttpMethod.Put, installUrl, installPayload, ct);

        // Step 3: Fetch product templates for this solution and install contentTemplates into workspace
        var escapedODataId = Uri.EscapeDataString($"properties/packageId eq '{contentId.Replace("'", "''")}'");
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

    private string BuildUrl(string path, string apiVersion)
    {
        var baseEndpoint = Target.ManagementEndpoint.TrimEnd('/');
        return $"{baseEndpoint}{path}?api-version={apiVersion}";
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

    private async Task<JsonNode?> SendJsonAsync(HttpMethod method, string url, JsonNode? body, CancellationToken ct)
    {
        var scope = $"{Target.ManagementEndpoint.TrimEnd('/')}/.default";
        var token = await _tokenProvider.GetAccessTokenAsync(scope, ct);

        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(method, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            req.Headers.UserAgent.ParseAdd("Drover-Sentinel/0.1.0");

            if (body is not null)
            {
                req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
            }

            using var resp = await _http.SendAsync(req, ct);
            var content = await resp.Content.ReadAsStringAsync(ct);

            if (resp.IsSuccessStatusCode)
            {
                if (string.IsNullOrWhiteSpace(content))
                {
                    return null;
                }

                return JsonNode.Parse(content);
            }

            var isRetryable = resp.StatusCode == HttpStatusCode.TooManyRequests ||
                              (int)resp.StatusCode >= 500;

            if (isRetryable && attempt < _maxRetries)
            {
                var delay = resp.Headers.RetryAfter?.Delta ?? TimeSpan.FromMilliseconds(500 * Math.Pow(2, attempt));
                if (delay > TimeSpan.FromSeconds(30)) delay = TimeSpan.FromSeconds(30);
                await Task.Delay(delay, ct);
                continue;
            }

            throw new SentinelApiException(resp.StatusCode, method.Method, url, content);
        }
    }

    public void Dispose()
    {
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
