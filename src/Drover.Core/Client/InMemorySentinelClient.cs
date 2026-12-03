using Drover.Core.Models;

namespace Drover.Core.Client;

/// <summary>
/// Deterministic in-memory ISentinelClient fake for unit tests, Pester cmdlet harnesses, and offline simulations.
/// </summary>
public sealed class InMemorySentinelClient : ISentinelClient
{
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

    public InMemorySentinelClient(string subscriptionId = "sub-test", string resourceGroupName = "rg-test", string workspaceName = "ws-test")
    {
        Target = new SentinelWorkspaceTarget
        {
            SubscriptionId = subscriptionId,
            ResourceGroupName = resourceGroupName,
            WorkspaceName = workspaceName,
            Location = "australiaeast"
        };
    }

    public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) =>
        Task.FromResult(AnalyticRules.ToList());

    public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default)
    {
        WriteCalls.Add($"AnalyticRule:{rule.DisplayName}");
        if (FailOnDisplayNames.Contains(rule.DisplayName))
            throw new InvalidOperationException($"Simulated Sentinel API rejection for '{rule.DisplayName}'.");
        AnalyticRules.RemoveAll(r => r.ResolveRuleId().Equals(rule.ResolveRuleId(), StringComparison.OrdinalIgnoreCase));
        AnalyticRules.Add(rule);
        return Task.CompletedTask;
    }

    public Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default)
    {
        WriteCalls.Add($"DeleteAnalyticRule:{ruleId}");
        AnalyticRules.RemoveAll(r => r.ResolveRuleId().Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        return Task.CompletedTask;
    }

    public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) =>
        Task.FromResult(HuntingQueries.ToList());

    public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default)
    {
        WriteCalls.Add($"HuntingQuery:{hunt.DisplayName}");
        HuntingQueries.RemoveAll(h => h.ResolveSearchId().Equals(hunt.ResolveSearchId(), StringComparison.OrdinalIgnoreCase));
        HuntingQueries.Add(hunt);
        return Task.CompletedTask;
    }

    public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) =>
        Task.FromResult(Parsers.ToList());

    public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default)
    {
        WriteCalls.Add($"KqlParser:{parser.FunctionAlias}");
        return Task.CompletedTask;
    }

    public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default)
    {
        var count = indicators.Count();
        WriteCalls.Add($"ThreatIntel:{count}");
        return Task.FromResult(count);
    }

    public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) =>
        Task.FromResult(Watchlists.Select(w => w.Alias).ToList());

    public Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default) =>
        Task.FromResult(Watchlists.ToList());

    public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default)
    {
        WriteCalls.Add($"Watchlist:{watchlist.Alias}");
        return Task.CompletedTask;
    }

    public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) =>
        Task.FromResult(AutomationRules.ToList());

    public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default)
    {
        WriteCalls.Add($"AutomationRule:{rule.DisplayName}");
        return Task.CompletedTask;
    }

    public Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default) =>
        Task.FromResult(Workbooks.ToList());

    public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default)
    {
        WriteCalls.Add($"Workbook:{workbook.DisplayName}");
        return Task.CompletedTask;
    }

    public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) =>
        Task.FromResult(InstalledPackages.ToList());

    public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) =>
        Task.FromResult(InstalledPackages.ToList());

    public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) =>
        Task.FromResult(new List<ContentTemplateInfo>());

    public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default)
    {
        WriteCalls.Add($"ContentHub:{contentId}");
        return Task.CompletedTask;
    }
}
