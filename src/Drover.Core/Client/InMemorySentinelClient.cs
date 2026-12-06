using System.Text.Json.Nodes;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Client;

public sealed class InMemorySentinelClient : ISentinelClient
{
    private readonly Lock _gate = new();
    public SentinelWorkspaceTarget Target { get; }
    public List<string> WriteCalls { get; } = [];
    public HashSet<string> FailOnDisplayNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<AnalyticRuleDefinition> AnalyticRules { get; } = [];
    public List<HuntingQueryDefinition> HuntingQueries { get; } = [];
    public List<KqlParserDefinition> Parsers { get; } = [];
    public List<WatchlistMetadataInfo> Watchlists { get; } = [];
    public List<AutomationRuleDefinition> AutomationRules { get; } = [];
    public List<WorkbookDefinition> Workbooks { get; } = [];
    public List<ContentHubPackageInfo> InstalledPackages { get; } = [];

    public InMemorySentinelClient(string subscriptionId = "sub-test", string resourceGroupName = "rg-test", string workspaceName = "ws-test") =>
        Target = new() { SubscriptionId = subscriptionId, ResourceGroupName = resourceGroupName, WorkspaceName = workspaceName, Location = "australiaeast" };

    private Task<List<T>> Snap<T>(List<T> list) { if (FailReads?.Invoke() is { } ex) return Task.FromException<List<T>>(ex); lock (_gate) return Task.FromResult(list.ToList()); }
    private Task Write<T>(string call, List<T> list, Predicate<T> match, T item, string? failCheck = null)
    {
        lock (_gate)
        {
            WriteCalls.Add(call);
            if (failCheck is not null && FailOnDisplayNames.Contains(failCheck))
                throw new InvalidOperationException($"Simulated Sentinel API rejection for '{failCheck}'.");
            list.RemoveAll(match);
            list.Add(item);
        }
        return Task.CompletedTask;
    }

    public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => Snap(AnalyticRules);
    public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) =>
        Write($"AnalyticRule:{rule.DisplayName}", AnalyticRules, r => r.ResolveRuleId().Equals(rule.ResolveRuleId(), StringComparison.OrdinalIgnoreCase), rule, rule.DisplayName);
    public Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default)
    {
        lock (_gate) { WriteCalls.Add($"DeleteAnalyticRule:{ruleId}"); AnalyticRules.RemoveAll(r => r.ResolveRuleId().Equals(ruleId, StringComparison.OrdinalIgnoreCase)); }
        return Task.CompletedTask;
    }
    public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => Snap(HuntingQueries);
    public Task UpsertHuntingQueryAsync(HuntingQueryDefinition h, CancellationToken ct = default) =>
        Write($"HuntingQuery:{h.DisplayName}", HuntingQueries, x => x.ResolveSearchId().Equals(h.ResolveSearchId(), StringComparison.OrdinalIgnoreCase), h);
    public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => Snap(Parsers);
    public Task UpsertParserAsync(KqlParserDefinition p, CancellationToken ct = default) =>
        Write($"KqlParser:{p.FunctionAlias}", Parsers, x => x.ResolveSearchId().Equals(p.ResolveSearchId(), StringComparison.OrdinalIgnoreCase), p);
    public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default)
    {
        var count = indicators.Count();
        lock (_gate) WriteCalls.Add($"ThreatIntel:{count}");
        return Task.FromResult(count);
    }
    public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) { lock (_gate) return Task.FromResult(Watchlists.Select(w => w.Alias).ToList()); }
    public Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default) => Snap(Watchlists);
    public Task UpsertWatchlistAsync(WatchlistDefinition wl, CancellationToken ct = default) =>
        Write($"Watchlist:{wl.Alias}", Watchlists, x => x.Alias.Equals(wl.Alias, StringComparison.OrdinalIgnoreCase),
            new WatchlistMetadataInfo { Alias = wl.Alias, DisplayName = wl.DisplayName, Description = wl.Description, Provider = wl.Provider, ItemsSearchKey = wl.ItemsSearchKey, ProvisioningState = "Succeeded", Labels = [.. wl.Labels] });
    public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => Snap(AutomationRules);
    public Task UpsertAutomationRuleAsync(AutomationRuleDefinition r, CancellationToken ct = default) =>
        Write($"AutomationRule:{r.DisplayName}", AutomationRules, x => x.ResolveRuleId().Equals(r.ResolveRuleId(), StringComparison.OrdinalIgnoreCase), r);
    public Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default) => Snap(Workbooks);
    public Task UpsertWorkbookAsync(WorkbookDefinition wb, CancellationToken ct = default) =>
        Write($"Workbook:{wb.DisplayName}", Workbooks, x => x.ResolveWorkbookId().Equals(wb.ResolveWorkbookId(), StringComparison.OrdinalIgnoreCase), wb);
    public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => Snap(InstalledPackages);
    public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => Snap(InstalledPackages);
    public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) { lock (_gate) return Task.FromResult(Templates.Where(t => packageId is null || t.PackageId.Equals(packageId, StringComparison.OrdinalIgnoreCase)).ToList()); }
    public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) =>
        Write($"ContentHub:{contentId}", InstalledPackages, x => x.ContentId.Equals(contentId, StringComparison.OrdinalIgnoreCase),
            new ContentHubPackageInfo { ContentId = contentId, PackageId = contentId, DisplayName = contentId, Version = version ?? "1.0.0", IsInstalled = true, InstalledVersion = version ?? "1.0.0" });

    // --- Ops extensions (backup / restore / health / templates) ---
    public List<ContentTemplateInfo> Templates { get; } = [];
    public Dictionary<string, List<Dictionary<string, object?>>> WatchlistItems { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Extra raw collections (e.g. metadata, settings) keyed by kind then resource name. Typed collections are synthesised from the lists above.</summary>
    public Dictionary<string, Dictionary<string, JsonObject>> RawResources { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, JsonObject> ArmResources { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Answers <see cref="QueryLogsAsync"/>; return null for an empty table.</summary>
    public Func<string, KqlQueryResult?>? QueryResponder { get; set; }

    public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) { lock (_gate) Queries.Add(kql); return Task.FromResult(QueryResponder?.Invoke(kql) ?? new KqlQueryResult()); }
    public Task<KqlQueryResult> QueryLogsRangeAsync(string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default) => QueryLogsAsync(kql, to - from, ct);
    /// <summary>Every KQL text sent to <see cref="QueryLogsAsync"/>, for assertions.</summary>
    public List<string> Queries { get; } = [];
    public List<TableInfo> Tables { get; } = [];
    /// <summary>Column types for <see cref="ExportWorkspaceSchemaAsync"/>, keyed "Table.Column" (default string; TimeGenerated datetime).</summary>
    public Dictionary<string, string> ColumnTypes { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>ARM collections keyed by path (case-insensitive) for <see cref="ListArmCollectionAsync"/>.</summary>
    public Dictionary<string, List<JsonObject>> ArmCollections { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, JsonObject> ProductPackages { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Task<List<TableInfo>> ListTablesAsync(CancellationToken ct = default) { lock (_gate) return Task.FromResult(Tables.ToList()); }
    public Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) { lock (_gate) return Task.FromResult(new WorkspaceSchemaCache { WorkspaceName = Target.WorkspaceName, Tables = Tables.Select(t => new TableSchemaDefinition { Name = t.Name, Columns = t.Columns.Select(c => new ColumnSchemaDefinition { Name = c, Type = ColumnTypes.TryGetValue($"{t.Name}.{c}", out var ty) ? ty : c == "TimeGenerated" ? "datetime" : "string" }).ToList() }).ToList() }); }
    public Task<List<JsonObject>> ListArmCollectionAsync(string path, string apiVersion, string? extraQuery = null, CancellationToken ct = default) { lock (_gate) return Task.FromResult(ArmCollections.TryGetValue(path.TrimEnd('/'), out var l) ? l.Select(o => (JsonObject)o.DeepClone()).ToList() : []); }
    public Task<JsonObject?> GetContentProductPackageAsync(string contentId, CancellationToken ct = default) { lock (_gate) return Task.FromResult(ProductPackages.TryGetValue(contentId, out var o) ? (JsonObject?)o.DeepClone() : null); }
    public Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default) { lock (_gate) return Task.FromResult(ArmResources.TryGetValue(resourceId, out var o) ? (JsonObject?)o.DeepClone() : null); }
    /// <summary>Graph objects keyed by relative URL without query string (e.g. <c>v1.0/groups/{id}</c>); collections keyed the same way.</summary>
    public Dictionary<string, JsonObject> GraphObjects { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, List<JsonObject>> GraphCollections { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Every Graph write as "METHOD url" plus its body, for assertions.</summary>
    public List<(string Call, JsonObject? Body)> GraphWrites { get; } = [];
    /// <summary>Simulates throttling/failure for a target: when set and returns an exception, every read throws it.</summary>
    public Func<Exception?>? FailReads { get; set; }
    private static string GraphKey(string url) { var u = url; var i = u.IndexOf('?'); if (i >= 0) u = u[..i]; var h = u.IndexOf("://", StringComparison.Ordinal); if (h >= 0) { var s = u.IndexOf('/', h + 3); u = s >= 0 ? u[(s + 1)..] : ""; } return u.Trim('/'); }
    public Task<JsonObject?> GetGraphAsync(string relativeUrl, CancellationToken ct = default) { lock (_gate) return Task.FromResult(GraphObjects.TryGetValue(GraphKey(relativeUrl), out var o) ? (JsonObject?)o.DeepClone() : null); }
    public Task<List<JsonObject>> ListGraphCollectionAsync(string relativeUrl, CancellationToken ct = default) { lock (_gate) return Task.FromResult(GraphCollections.TryGetValue(GraphKey(relativeUrl), out var l) ? l.Select(o => (JsonObject)o.DeepClone()).ToList() : []); }
    public Task<JsonObject?> SendGraphAsync(HttpMethod method, string relativeUrl, JsonObject? body, CancellationToken ct = default)
    {
        lock (_gate)
        {
            GraphWrites.Add(($"{method.Method} {GraphKey(relativeUrl)}", (JsonObject?)body?.DeepClone()));
            var key = GraphKey(relativeUrl);
            if (method == HttpMethod.Post && body is not null) { if (!GraphCollections.TryGetValue(key, out var l)) GraphCollections[key] = l = []; l.Add((JsonObject)body.DeepClone()); }
            return Task.FromResult((JsonObject?)body?.DeepClone());
        }
    }
    public Task<List<Dictionary<string, object?>>> ListWatchlistItemsAsync(string alias, CancellationToken ct = default) { lock (_gate) return Task.FromResult(WatchlistItems.TryGetValue(alias, out var l) ? l.Select(d => new Dictionary<string, object?>(d, StringComparer.OrdinalIgnoreCase)).ToList() : []); }

    public Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default)
    {
        lock (_gate)
        {
            static JsonObject Named(JsonObject o, string name) { o["name"] = name; return o; }
            List<JsonObject> list = kind switch
            {
                RawResourceKinds.AlertRules => AnalyticRules.Select(r => { var p = SentinelPayloadBuilder.BuildAnalyticRulePayload(r); if (r.Etag is not null) p["etag"] = r.Etag; return Named(p, r.ResolveRuleId()); }).ToList(),
                RawResourceKinds.AutomationRules => AutomationRules.Select(a => Named(SentinelPayloadBuilder.BuildAutomationRulePayload(a), a.ResolveRuleId())).ToList(),
                RawResourceKinds.SavedSearches => [.. HuntingQueries.Select(h => Named(SentinelPayloadBuilder.BuildHuntingQueryPayload(h), h.ResolveSearchId())), .. Parsers.Select(p => Named(SentinelPayloadBuilder.BuildKqlParserPayload(p), p.ResolveSearchId()))],
                RawResourceKinds.Watchlists => Watchlists.Select(w => Named(SentinelPayloadBuilder.BuildWatchlistPayload(new WatchlistDefinition { Alias = w.Alias, DisplayName = w.DisplayName, Description = w.Description, Provider = w.Provider, ItemsSearchKey = w.ItemsSearchKey, Labels = w.Labels }), w.Alias)).Select(o => { ((JsonObject)o["properties"]!)["watchlistAlias"] = o["name"]!.GetValue<string>(); return o; }).ToList(),
                RawResourceKinds.Workbooks => Workbooks.Select(wb => Named(SentinelPayloadBuilder.BuildWorkbookPayload(wb, Target), wb.ResolveWorkbookId())).ToList(),
                _ when kind.StartsWith(RawResourceKinds.WatchlistItemsPrefix, StringComparison.Ordinal) =>
                    (WatchlistItems.TryGetValue(kind[RawResourceKinds.WatchlistItemsPrefix.Length..], out var items) ? items : []).Select((d, i) => Named(SentinelPayloadBuilder.BuildWatchlistItemPayload(d), DeterministicGuid.FromString($"{kind}:{i}").ToString())).ToList(),
                _ => []
            };
            if (RawResources.TryGetValue(kind, out var extra)) foreach (var (name, body) in extra) { list.RemoveAll(o => string.Equals(o["name"]?.GetValue<string>(), name, StringComparison.OrdinalIgnoreCase)); list.Add(Named((JsonObject)body.DeepClone(), name)); }
            return Task.FromResult(list);
        }
    }

    public Task PutRawResourceAsync(string kind, string name, JsonObject body, CancellationToken ct = default)
    {
        lock (_gate)
        {
            WriteCalls.Add($"Raw:{kind}:{name}");
            var props = body["properties"] as JsonObject;
            switch (kind)
            {
                case RawResourceKinds.AlertRules:
                    var rule = ContentLoaders.ParseAnalyticRuleJsonObject(body); rule.Id = name; rule.Etag = null;
                    AnalyticRules.RemoveAll(r => r.ResolveRuleId().Equals(name, StringComparison.OrdinalIgnoreCase)); AnalyticRules.Add(rule); return Task.CompletedTask;
                case RawResourceKinds.Watchlists:
                    Watchlists.RemoveAll(w => w.Alias.Equals(name, StringComparison.OrdinalIgnoreCase));
                    Watchlists.Add(new() { Alias = name, DisplayName = props?["displayName"]?.GetValue<string>() ?? name, ItemsSearchKey = props?["itemsSearchKey"]?.GetValue<string>() ?? "", ProvisioningState = "Succeeded" });
                    return Task.CompletedTask;
                case RawResourceKinds.AutomationRules: case RawResourceKinds.SavedSearches: case RawResourceKinds.Workbooks: default:
                    if (kind.StartsWith(RawResourceKinds.WatchlistItemsPrefix, StringComparison.Ordinal) && props?["itemsKeyValue"] is JsonObject kvp)
                    {
                        var alias = kind[RawResourceKinds.WatchlistItemsPrefix.Length..];
                        if (!WatchlistItems.TryGetValue(alias, out var l)) WatchlistItems[alias] = l = [];
                        l.Add(kvp.ToDictionary(k => k.Key, v => (object?)v.Value?.ToString(), StringComparer.OrdinalIgnoreCase));
                        return Task.CompletedTask;
                    }
                    if (!RawResources.TryGetValue(kind, out var map)) RawResources[kind] = map = new(StringComparer.OrdinalIgnoreCase);
                    map[name] = (JsonObject)body.DeepClone();
                    return Task.CompletedTask;
            }
        }
    }
}
