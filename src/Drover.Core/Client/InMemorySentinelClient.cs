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

    private Task<List<T>> Snap<T>(List<T> list) { lock (_gate) return Task.FromResult(list.ToList()); }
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
    public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => Task.FromResult<List<ContentTemplateInfo>>([]);
    public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) =>
        Write($"ContentHub:{contentId}", InstalledPackages, x => x.ContentId.Equals(contentId, StringComparison.OrdinalIgnoreCase),
            new ContentHubPackageInfo { ContentId = contentId, PackageId = contentId, DisplayName = contentId, Version = version ?? "1.0.0", IsInstalled = true, InstalledVersion = version ?? "1.0.0" });
}
