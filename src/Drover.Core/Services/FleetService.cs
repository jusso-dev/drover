using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class FleetOptions
{
    /// <summary>Workspaces processed at once. Each workspace also runs its own queries one at a time.</summary>
    public int MaxConcurrency { get; set; } = 8;
    /// <summary>Log Analytics query budget shared across the whole fleet run. Azure Monitor allows 200 queries per 30 seconds and 5 concurrent
    /// queries per user (https://learn.microsoft.com/azure/azure-monitor/fundamentals/service-limits#user-query-throttling); stay under both.</summary>
    public int QueriesPerWindow { get; set; } = 180;
    public TimeSpan QueryWindow { get; set; } = TimeSpan.FromSeconds(30);
    public int MaxConcurrentQueries { get; set; } = 5;
    /// <summary>Retries for throttled or transient failures of a whole section (the REST client already retries individual 429/5xx).</summary>
    public int SectionRetries { get; set; } = 2;
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(5);
    /// <summary>Per-workspace time limit; a workspace that exceeds it is reported as partial, not fatal.</summary>
    public TimeSpan WorkspaceTimeout { get; set; } = TimeSpan.FromMinutes(10);
    public int Days { get; set; } = 7;
    public double? PricePerGb { get; set; }
    public string Currency { get; set; } = "USD";
    /// <summary>Repo manifest for drift (each workspace's overlays from its target entry apply).</summary>
    public DroverManifest? Manifest { get; set; }
    public string? ManifestBaseDir { get; set; }
    public bool Drift { get; set; } = true; public bool RuleHealth { get; set; } = true; public bool Ingestion { get; set; } = true;
    public bool Cutover { get; set; } = true; public bool ContentVersions { get; set; } = true; public bool Cost { get; set; } = true;
    /// <summary>Expected-source inventory for the ingestion watchdog (applies to every workspace; auto-discovery still runs per workspace).</summary>
    public ExpectedSourcesConfig? ExpectedSources { get; set; }
    /// <summary>Ingestion probe. Defaults to <see cref="DefaultIngestionProbeAsync"/> (the ingestion watchdog).</summary>
    public Func<ISentinelClient, FleetOptions, CancellationToken, Task<FleetIngestion>>? IngestionProbe { get; set; }
    public Action<string>? Progress { get; set; }
    public DateTimeOffset? Now { get; set; }
}

public sealed class FleetIngestion
{
    public int SourcesChecked { get; set; } public int Failing { get; set; } public int Warnings { get; set; }
    public List<string> Problems { get; set; } = [];
    public string Status => Failing > 0 ? "critical" : Warnings > 0 ? "warning" : "good";
}

public sealed class FleetSection
{
    public string Status { get; set; } = "unknown"; // good | warning | critical | unknown | skipped
    public string Summary { get; set; } = "";
    public Dictionary<string, double> Metrics { get; set; } = new(StringComparer.Ordinal);
    public List<string> Details { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class FleetWorkspaceResult
{
    public string Name { get; set; } = ""; public string? TenantId { get; set; } public string SubscriptionId { get; set; } = "";
    public string ResourceGroupName { get; set; } = ""; public string WorkspaceName { get; set; } = ""; public List<string> Tags { get; set; } = [];
    public double DurationSeconds { get; set; } public bool Partial { get; set; }
    public FleetSection Drift { get; set; } = new() { Status = "skipped" };
    public FleetSection RuleHealth { get; set; } = new() { Status = "skipped" };
    public FleetSection Ingestion { get; set; } = new() { Status = "skipped" };
    public FleetSection Cutover { get; set; } = new() { Status = "skipped" };
    public FleetSection ContentVersions { get; set; } = new() { Status = "skipped" };
    public FleetSection Cost { get; set; } = new() { Status = "skipped" };
    /// <summary>Installed Content Hub solution versions (contentId -> version), used for fleet-wide skew.</summary>
    public Dictionary<string, string> Solutions { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public IEnumerable<FleetSection> Sections => [Drift, RuleHealth, Ingestion, Cutover, ContentVersions, Cost];
    /// <summary>Worst section status: drives the row colour and sort.</summary>
    public string Overall => Sections.Any(s => s.Status == "critical") ? "critical" : Sections.Any(s => s.Status == "warning") ? "warning" : Sections.Any(s => s.Status == "unknown") ? "unknown" : "good";
}

public sealed class FleetReport
{
    public DateTimeOffset GeneratedAt { get; set; } public string DroverVersion { get; set; } = "";
    public int Days { get; set; } public string Currency { get; set; } = "USD"; public double? PricePerGb { get; set; }
    public List<FleetWorkspaceResult> Workspaces { get; set; } = [];
    /// <summary>contentId -> newest installed version seen across the fleet.</summary>
    public Dictionary<string, string> LatestSolutionVersions { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Warnings { get; set; } = [];
    public int Count(string status) => Workspaces.Count(w => w.Overall == status);
}

/// <summary>
/// MSSP / multi-workspace dashboard data. Fans out per workspace (never a cross-workspace <c>workspace()</c> query, so the 100-resource
/// cross-query limit does not apply), with bounded workspace concurrency, a fleet-wide Log Analytics query budget, section-level retry
/// and per-workspace timeouts. Every section is independent: a failure marks that section "unknown" with the error, never the run.
/// Read-only.
/// </summary>
public static class FleetService
{
    public static async Task<FleetReport> RunAsync(IReadOnlyList<WorkspaceTargetConfig> targets, Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory, FleetOptions o, string droverVersion = "", CancellationToken ct = default)
    {
        var now = o.Now ?? DateTimeOffset.UtcNow;
        var report = new FleetReport { GeneratedAt = now, DroverVersion = droverVersion, Days = o.Days, Currency = o.Currency, PricePerGb = o.PricePerGb };
        using var limiter = new SlidingWindowRateLimiter(o.QueriesPerWindow, o.QueryWindow);
        using var concurrent = new SemaphoreSlim(Math.Max(1, o.MaxConcurrentQueries));
        var results = new FleetWorkspaceResult[targets.Count];
        var done = 0;
        await Parallel.ForEachAsync(Enumerable.Range(0, targets.Count), new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, o.MaxConcurrency), CancellationToken = ct }, async (i, tok) =>
        {
            var cfg = targets[i];
            var target = new SentinelWorkspaceTarget { SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, Location = cfg.Location, ManagementEndpoint = ResolveEndpoint(cfg.Cloud) };
            var inner = clientFactory(target);
            var client = new ThrottledSentinelClient(inner, limiter, concurrent);
            try { results[i] = await RunWorkspaceAsync(cfg, client, o, now, tok); }
            finally { (inner as IDisposable)?.Dispose(); }
            o.Progress?.Invoke($"[{Interlocked.Increment(ref done)}/{targets.Count}] {results[i].Name}: {results[i].Overall}{(results[i].Partial ? " (partial)" : "")}");
        });
        report.Workspaces = [.. results];

        // Content version skew: compare each workspace's installed solution versions with the newest installed anywhere in the fleet.
        foreach (var (id, ver) in report.Workspaces.SelectMany(w => w.Solutions))
            if (!report.LatestSolutionVersions.TryGetValue(id, out var cur) || CompareVersions(ver, cur) > 0) report.LatestSolutionVersions[id] = ver;
        if (o.ContentVersions)
            foreach (var w in report.Workspaces.Where(w => w.ContentVersions.Error is null && w.ContentVersions.Status != "skipped"))
            {
                var behind = w.Solutions.Where(s => CompareVersions(s.Value, report.LatestSolutionVersions[s.Key]) < 0).Select(s => $"{s.Key} {s.Value} (fleet newest {report.LatestSolutionVersions[s.Key]})").OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
                w.ContentVersions.Metrics["solutionsBehindFleet"] = behind.Count;
                w.ContentVersions.Details.AddRange(behind);
                var outdated = w.ContentVersions.Metrics.GetValueOrDefault("outdatedTemplates");
                w.ContentVersions.Status = behind.Count > 0 || outdated > 0 ? "warning" : "good";
                w.ContentVersions.Summary = $"{w.Solutions.Count} solution(s); {behind.Count} behind the fleet; {outdated} rule(s) on outdated templates";
            }
        return report;
    }

    private static async Task<FleetWorkspaceResult> RunWorkspaceAsync(WorkspaceTargetConfig cfg, ISentinelClient client, FleetOptions o, DateTimeOffset now, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var r = new FleetWorkspaceResult { Name = string.IsNullOrWhiteSpace(cfg.Name) ? cfg.WorkspaceName : cfg.Name, TenantId = cfg.TenantId, SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, Tags = cfg.Tags };
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(o.WorkspaceTimeout);
        var tok = timeout.Token;

        async Task Section(bool enabled, FleetSection target, Func<FleetSection, Task> run)
        {
            if (!enabled) return;
            target.Status = "unknown";
            for (var attempt = 0; ; attempt++)
            {
                try { await run(target); return; }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { target.Error = $"timed out after {o.WorkspaceTimeout.TotalMinutes:0} min"; r.Partial = true; return; }
                catch (Exception ex) when (ex is not OperationCanceledException && attempt < o.SectionRetries && IsTransient(ex)) { await Task.Delay(o.RetryDelay * (attempt + 1), tok); }
                catch (Exception ex) when (ex is not OperationCanceledException) { target.Status = "unknown"; target.Error = ex.Message.Split('\n')[0]; r.Partial = true; return; }
            }
        }

        await Section(o.Drift && o.Manifest is not null, r.Drift, async s =>
        {
            var bundle = new BundleOrchestrator().LoadBundle(o.Manifest!, o.ManifestBaseDir ?? Directory.GetCurrentDirectory(), cfg.Overlays);
            var d = await DriftService.DetectAsync(bundle, client, new() { IncludeUnmanaged = true }, tok);
            s.Metrics["drifted"] = d.DriftCount; s.Metrics["unmanaged"] = d.UnmanagedCount; s.Metrics["inSync"] = d.InSyncCount;
            s.Status = d.DriftCount > 0 ? "critical" : d.UnmanagedCount > 0 ? "warning" : "good";
            s.Summary = $"{d.DriftCount} drifted, {d.UnmanagedCount} unmanaged, {d.InSyncCount} in sync";
            s.Details.AddRange(d.Items.Where(i => i.Kind != DriftKind.Unmanaged).Take(20).Select(i => $"{i.Kind}: {i.ResourceType} {i.DisplayName}"));
        });

        await Section(o.RuleHealth, r.RuleHealth, async s =>
        {
            var h = await RuleHealthService.BuildAsync(client, new() { LookbackDays = Math.Max(o.Days, 7) }, tok);
            var enabled = h.Rules.Count(x => x.Enabled);
            int F(string f) => h.Rules.Count(x => x.Flags.Contains(f));
            var failing = F(RuleHealthService.FlagFailing) + F(RuleHealthService.FlagAutoDisabled);
            var blind = F(RuleHealthService.FlagBlind) + F(RuleHealthService.FlagMissingTable);
            s.Metrics["rules"] = h.Rules.Count; s.Metrics["enabled"] = enabled; s.Metrics["failing"] = failing; s.Metrics["noData"] = blind; s.Metrics["noisy"] = F(RuleHealthService.FlagNoisy);
            s.Status = failing > 0 ? "critical" : blind > 0 || F(RuleHealthService.FlagNoisy) > 0 ? "warning" : "good";
            s.Summary = $"{enabled} enabled; {failing} failing/auto-disabled, {blind} on missing or empty tables, {F(RuleHealthService.FlagNoisy)} noisy";
            s.Details.AddRange(h.Rules.Where(x => x.Flags.Count > 0).OrderByDescending(x => x.Flags.Contains(RuleHealthService.FlagFailing)).Take(20).Select(x => $"{x.DisplayName}: {string.Join(", ", x.Flags)}"));
            if (h.Warnings.Count > 0) s.Details.AddRange(h.Warnings.Select(w => "note: " + w));
        });

        await Section(o.Ingestion, r.Ingestion, async s =>
        {
            var ing = await (o.IngestionProbe ?? DefaultIngestionProbeAsync)(client, o, tok);
            s.Metrics["sources"] = ing.SourcesChecked; s.Metrics["failing"] = ing.Failing; s.Metrics["warnings"] = ing.Warnings;
            s.Status = ing.Status; s.Summary = $"{ing.SourcesChecked} source(s); {ing.Failing} failing, {ing.Warnings} warning(s)";
            s.Details.AddRange(ing.Problems.Take(20));
        });

        await Section(o.Cutover, r.Cutover, async s =>
        {
            var c = await DefenderCutoverService.AuditAsync(client, new() { CheckGroups = false, Days = Math.Max(o.Days, 7), PricePerGb = o.PricePerGb, Currency = o.Currency, Now = now }, tok);
            s.Metrics["score"] = c.ReadinessScore; s.Metrics["errors"] = c.ErrorCount; s.Metrics["warnings"] = c.WarningCount;
            s.Status = c.ErrorCount > 0 ? "critical" : c.WarningCount > 0 ? "warning" : "good";
            s.Summary = $"readiness {c.ReadinessScore}/100: {c.ErrorCount} error(s), {c.WarningCount} warning(s)";
            s.Details.AddRange(Reporting.FindingsRenderer.Ordered(c.Findings).Where(f => f.Severity != "Info").Take(20).Select(f => $"{f.Code} {f.Subject}: {f.Message.Split(". ")[0]}"));
        });

        await Section(o.ContentVersions, r.ContentVersions, async s =>
        {
            foreach (var p in await client.ListInstalledContentHubPackagesAsync(tok)) r.Solutions[p.ContentId] = p.InstalledVersion ?? p.Version;
            var outdated = 0;
            try { outdated = (await TemplateUpgradeService.PlanAsync(client, null, new(), tok)).Count; }
            catch (Exception ex) when (ex is not OperationCanceledException) { s.Details.Add($"note: could not compare rule templates: {ex.Message.Split('\n')[0]}"); }
            s.Metrics["solutions"] = r.Solutions.Count; s.Metrics["outdatedTemplates"] = outdated;
            s.Status = "good"; s.Summary = $"{r.Solutions.Count} solution(s); {outdated} rule(s) on outdated templates"; // fleet skew added after all workspaces finish
        });

        await Section(o.Cost, r.Cost, async s =>
        {
            var q = await client.QueryLogsAsync(string.Format(CultureInfo.InvariantCulture, CostQuery, o.Days), TimeSpan.FromDays(o.Days + 1), tok);
            double total = 0; var top = new List<(string T, double Gb)>();
            foreach (var row in q.Rows)
            {
                var gb = double.TryParse(row.GetValueOrDefault("GB"), NumberStyles.Float, CultureInfo.InvariantCulture, out var g) ? g / Math.Max(1, o.Days) : 0;
                total += gb; top.Add((row.GetValueOrDefault("DataType") ?? "?", gb));
            }
            s.Metrics["gbPerDay"] = Math.Round(total, 3);
            if (o.PricePerGb is { } p) { s.Metrics["costPerDay"] = Math.Round(total * p, 2); s.Metrics["costPer30Days"] = Math.Round(total * p * 30, 0); }
            s.Status = "good";
            s.Summary = o.PricePerGb is { } pp ? $"{total:0.##} GB/day billable (~{total * pp * 30:0} {o.Currency}/30 days)" : $"{total:0.##} GB/day billable";
            s.Details.AddRange(top.OrderByDescending(t => t.Gb).Take(5).Select(t => $"{t.T}: {t.Gb:0.###} GB/day"));
        });

        r.DurationSeconds = Math.Round(sw.Elapsed.TotalSeconds, 1);
        return r;
    }

    internal const string CostQuery = """
        Usage
        | where TimeGenerated > ago({0}d) and IsBillable == true
        | summarize GB = sum(Quantity) / 1024.0 by DataType
        """;

    /// <summary>
    /// Default ingestion probe: the silent-ingestion watchdog (expected sources vs Heartbeat/Usage, DCR trace, ingestion errors,
    /// rules on dead tables). DCR metrics are skipped to keep the fleet's ARM call count per workspace small.
    /// </summary>
    public static async Task<FleetIngestion> DefaultIngestionProbeAsync(ISentinelClient client, FleetOptions o, CancellationToken ct)
    {
        var w = await IngestionWatchdogService.RunAsync(client, new() { Config = o.ExpectedSources ?? new(), LookbackDays = Math.Max(o.Days, 7), DcrMetrics = false }, o.Now, ct);
        if (w.Sources.Count == 0 && w.Findings.Count == 0 && w.Warnings.Count > 0) throw new InvalidOperationException(w.Warnings[0]);
        return new()
        {
            SourcesChecked = w.Sources.Count,
            Failing = w.Findings.Count(f => f.Severity == "Error"),
            Warnings = w.Findings.Count(f => f.Severity == "Warning"),
            Problems = Reporting.FindingsRenderer.Ordered(w.Findings).Where(f => f.Severity != "Info").Select(f => $"{f.Code} {f.Subject}: {f.Message.Split(". ")[0]}").ToList()
        };
    }

    // ---------------- discovery (Lighthouse / cross-tenant) ----------------
    private const string SubscriptionsApiVersion = "2022-12-01", WorkspacesApiVersion = "2023-09-01", OnboardingApiVersion = "2024-09-01";

    /// <summary>
    /// Every Sentinel-enabled workspace the identity can see, including Azure Lighthouse delegated subscriptions (ARM lists delegated
    /// subscriptions alongside the home tenant's; <c>managedByTenants</c> / <c>tenantId</c> tell them apart). A workspace counts as
    /// Sentinel-enabled when its SecurityInsights <c>onboardingStates</c> list is non-empty.
    /// Sources: https://learn.microsoft.com/rest/api/resources/subscriptions/list, https://learn.microsoft.com/rest/api/securityinsights/sentinel-onboarding-states/list
    /// </summary>
    public static async Task<(List<WorkspaceTargetConfig> Targets, List<string> Warnings)> DiscoverAsync(ISentinelClient arm, Func<string, bool>? subscriptionFilter = null, int concurrency = 8, CancellationToken ct = default)
    {
        var warnings = new List<string>(); var found = new List<WorkspaceTargetConfig>(); var gate = new Lock();
        var subs = await arm.ListArmCollectionAsync("/subscriptions", SubscriptionsApiVersion, null, ct);
        var enabled = subs.Where(s => (s["state"]?.GetValue<string>() ?? "Enabled") is "Enabled" or "Warned" or "PastDue")
            .Where(s => subscriptionFilter?.Invoke(s["subscriptionId"]?.GetValue<string>() ?? "") ?? true).ToList();
        await Parallel.ForEachAsync(enabled, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, concurrency), CancellationToken = ct }, async (s, tok) =>
        {
            var subId = s["subscriptionId"]?.GetValue<string>() ?? ""; var tenant = s["tenantId"]?.GetValue<string>(); var subName = s["displayName"]?.GetValue<string>() ?? subId;
            List<JsonObject> workspaces;
            try { workspaces = await arm.ListArmCollectionAsync($"/subscriptions/{subId}/providers/Microsoft.OperationalInsights/workspaces", WorkspacesApiVersion, null, tok); }
            catch (Exception ex) when (ex is not OperationCanceledException) { lock (gate) warnings.Add($"{subName}: could not list workspaces: {ex.Message.Split('\n')[0]}"); return; }
            foreach (var w in workspaces)
            {
                var id = w["id"]?.GetValue<string>() ?? ""; var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
                var rgIdx = Array.FindIndex(parts, p => p.Equals("resourceGroups", StringComparison.OrdinalIgnoreCase));
                if (rgIdx < 0 || rgIdx + 1 >= parts.Length) continue;
                var name = w["name"]?.GetValue<string>() ?? parts[^1];
                List<JsonObject> states;
                try { states = await arm.ListArmCollectionAsync($"{id.TrimEnd('/')}/providers/Microsoft.SecurityInsights/onboardingStates", OnboardingApiVersion, null, tok); }
                catch (Exception ex) when (ex is not OperationCanceledException) { lock (gate) warnings.Add($"{subName}/{name}: could not read Sentinel onboarding state: {ex.Message.Split('\n')[0]}"); continue; }
                if (states.Count == 0) continue;
                lock (gate) found.Add(new() { Name = $"{subName}/{name}", SubscriptionId = subId, ResourceGroupName = parts[rgIdx + 1], WorkspaceName = name, Location = w["location"]?.GetValue<string>(), TenantId = tenant });
            }
        });
        return ([.. found.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)], warnings);
    }

    internal static int CompareVersions(string a, string b) =>
        Version.TryParse(a, out var va) && Version.TryParse(b, out var vb) ? va.CompareTo(vb) : string.Compare(a, b, StringComparison.OrdinalIgnoreCase);

    private static bool IsTransient(Exception ex) => ex is HttpRequestException or TimeoutException
        || (ex is SentinelApiException api && ((int)api.StatusCode == 429 || (int)api.StatusCode >= 500))
        || ex.Message.Contains("429", StringComparison.Ordinal) || ex.Message.Contains("Too Many Requests", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("throttl", StringComparison.OrdinalIgnoreCase);

    private static string ResolveEndpoint(string? cloud) => (cloud?.Trim().ToLowerInvariant()) switch { "azureusgovernment" or "usgov" => "https://management.usgovcloudapi.net", "azurechina" or "china" => "https://management.chinacloudapi.cn", _ => "https://management.azure.com" };
}

/// <summary>
/// Wraps a client so Log Analytics queries share a fleet-wide rate budget and concurrency cap. Everything else is delegated unchanged.
/// </summary>
public sealed class ThrottledSentinelClient(ISentinelClient inner, SlidingWindowRateLimiter limiter, SemaphoreSlim concurrent) : ISentinelClient
{
    public ISentinelClient Inner => inner;
    public SentinelWorkspaceTarget Target => inner.Target;
    private async Task<T> Gate<T>(Func<Task<T>> run, CancellationToken ct)
    {
        await limiter.WaitAsync(ct); await concurrent.WaitAsync(ct);
        try { return await run(); } finally { concurrent.Release(); }
    }
    public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) => Gate(() => inner.QueryLogsAsync(kql, timespan, ct), ct);
    public Task<KqlQueryResult> QueryLogsRangeAsync(string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default) => Gate(() => inner.QueryLogsRangeAsync(kql, from, to, ct), ct);
    public Task<QueryTestResult> TestQueryAsync(string kqlQuery, TimeSpan? timespan = null, CancellationToken ct = default) => Gate(() => inner.TestQueryAsync(kqlQuery, timespan, ct), ct);

    public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => inner.ListAnalyticRulesAsync(ct);
    public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => ReadOnly();
    public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => inner.ListHuntingQueriesAsync(ct);
    public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => ReadOnly();
    public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => inner.ListParsersAsync(ct);
    public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => ReadOnly();
    public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => Task.FromException<int>(new InvalidOperationException("drover fleet is read-only."));
    public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => inner.ListWatchlistAliasesAsync(ct);
    public Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default) => inner.ListWatchlistsAsync(ct);
    public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => ReadOnly();
    public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => inner.ListAutomationRulesAsync(ct);
    public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => ReadOnly();
    public Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default) => inner.ListWorkbooksAsync(ct);
    public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => ReadOnly();
    public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => inner.ListContentHubCatalogAsync(filter, ct);
    public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => inner.ListInstalledContentHubPackagesAsync(ct);
    public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => inner.ListContentTemplatesAsync(packageId, ct);
    public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => ReadOnly();
    public Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) => inner.ExportWorkspaceSchemaAsync(ct);
    public Task<RbacPreflightResult> CheckRbacPermissionsAsync(CancellationToken ct = default) => inner.CheckRbacPermissionsAsync(ct);
    public Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default) => inner.ListRawResourcesAsync(kind, ct);
    public Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default) => inner.GetArmResourceAsync(resourceId, apiVersion, ct);
    public Task<List<Dictionary<string, object?>>> ListWatchlistItemsAsync(string alias, CancellationToken ct = default) => inner.ListWatchlistItemsAsync(alias, ct);
    public Task<List<JsonObject>> ListArmCollectionAsync(string path, string apiVersion, string? extraQuery = null, CancellationToken ct = default) => inner.ListArmCollectionAsync(path, apiVersion, extraQuery, ct);
    public Task<List<TableInfo>> ListTablesAsync(CancellationToken ct = default) => inner.ListTablesAsync(ct);
    public Task<JsonObject?> GetContentProductPackageAsync(string contentId, CancellationToken ct = default) => inner.GetContentProductPackageAsync(contentId, ct);
    public Task<JsonObject?> GetGraphAsync(string relativeUrl, CancellationToken ct = default) => inner.GetGraphAsync(relativeUrl, ct);
    public Task<List<JsonObject>> ListGraphCollectionAsync(string relativeUrl, CancellationToken ct = default) => inner.ListGraphCollectionAsync(relativeUrl, ct);
    private static Task ReadOnly() => Task.FromException(new InvalidOperationException("drover fleet is read-only."));
    // Fleet is read-only: no write passthrough for raw PUT / Graph writes / deletes (interface defaults throw or no-op).
}
