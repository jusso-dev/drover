using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class RuleHealthOptions
{
    public int LookbackDays { get; set; } = 30;
    /// <summary>Alerts in the lookback window at or above which a rule is flagged <c>noisy</c>.</summary>
    public int NoisyAlertThreshold { get; set; } = 500;
    /// <summary>False-positive share of closed incidents (with at least <see cref="MinClosedForFpRate"/> closed) that flags <c>high-false-positive</c>.</summary>
    public double FalsePositiveRateThreshold { get; set; } = 0.8;
    public int MinClosedForFpRate { get; set; } = 5;
    public bool CheckDataDependencies { get; set; } = true;
}

/// <summary>
/// Per-rule operational health from the workspace's own telemetry: SentinelHealth (runs, failures), SecurityAlert (volume, last fired),
/// SecurityIncident (closure classifications) and data dependencies (tables with no recent data, missing parsers / watchlists).
/// Each source is optional; when one is unavailable the report says so instead of failing.
/// </summary>
public static class RuleHealthService
{
    public const string FlagAutoDisabled = "auto-disabled", FlagFailing = "failing", FlagNeverFired = "never-fired", FlagNoisy = "noisy",
        FlagHighFp = "high-false-positive", FlagBlind = "no-data", FlagMissingTable = "missing-table", FlagMissingDependency = "missing-dependency";
    public static readonly IReadOnlyList<string> AllFlags = [FlagAutoDisabled, FlagFailing, FlagNeverFired, FlagNoisy, FlagHighFp, FlagBlind, FlagMissingTable, FlagMissingDependency];

    internal static string HealthQuery(int days) => $$"""
        SentinelHealth
        | where TimeGenerated > ago({{days}}d)
        | where SentinelResourceType == "Analytics rule"
        | extend RuleId = tolower(coalesce(tostring(ExtendedProperties.RuleId), extract(@"(?i)alertRules/([^/]+)", 1, SentinelResourceId)))
        | summarize Runs = count(), Failures = countif(Status == "Failure"), LastFailure = maxif(TimeGenerated, Status == "Failure"),
                    LastFailureReason = take_anyif(Description, Status == "Failure") by RuleId
        """;

    internal static string AlertQuery(int days) => $$"""
        SecurityAlert
        | where TimeGenerated > ago({{days}}d)
        | where ProductName == "Azure Sentinel" or ProductName == "Microsoft Sentinel" or ProviderName == "ASI Scheduled Alerts" or ProviderName == "ASI NRT Alerts"
        | summarize arg_max(TimeGenerated, ExtendedProperties) by SystemAlertId
        | extend Ids = todynamic(tostring(todynamic(ExtendedProperties)["Analytic Rule Ids"]))
        | mv-expand RuleId = Ids to typeof(string)
        | summarize Alerts = count(), LastAlert = max(TimeGenerated) by RuleId = tolower(RuleId)
        """;

    internal static string IncidentQuery(int days) => $$"""
        SecurityIncident
        | where TimeGenerated > ago({{days}}d)
        | summarize arg_max(TimeGenerated, Status, Classification, RelatedAnalyticRuleIds) by IncidentNumber
        | where Status == "Closed"
        | mv-expand RuleId = RelatedAnalyticRuleIds to typeof(string)
        | summarize Closed = count(), TruePositive = countif(Classification == "TruePositive"), FalsePositive = countif(Classification == "FalsePositive"),
                    BenignPositive = countif(Classification == "BenignPositive") by RuleId = tolower(RuleId)
        """;

    internal static string TableFreshnessQuery(IEnumerable<string> tables, int days) =>
        // Plain table names (not subqueries): withsource only reports real table names for direct union legs.
        $"union withsource=_DroverTable isfuzzy=true {string.Join(", ", tables.Select(t => $"['{t.Replace("'", "").Replace("[", "").Replace("]", "").Replace("\\", "").Replace("\r", "").Replace("\n", "")}']"))}\n| where TimeGenerated > ago({days}d)\n| summarize by _DroverTable";

    public static async Task<RuleHealthReport> BuildAsync(ISentinelClient client, RuleHealthOptions options, CancellationToken ct = default)
    {
        if (options.LookbackDays is < 1 or > 365) throw new ArgumentOutOfRangeException(nameof(options), $"Rule health lookback days must be between 1 and 365 (got {options.LookbackDays}).");
        if (options.NoisyAlertThreshold < 0) throw new ArgumentOutOfRangeException(nameof(options), $"NoisyAlertThreshold must be non-negative (got {options.NoisyAlertThreshold}).");
        if (!double.IsFinite(options.FalsePositiveRateThreshold) || options.FalsePositiveRateThreshold is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(options), $"FalsePositiveRateThreshold must be between 0 and 1 (got {options.FalsePositiveRateThreshold}).");
        if (options.MinClosedForFpRate < 0) throw new ArgumentOutOfRangeException(nameof(options), $"MinClosedForFpRate must be non-negative (got {options.MinClosedForFpRate}).");
        var report = new RuleHealthReport { WorkspaceName = client.Target.WorkspaceName, LookbackDays = options.LookbackDays };
        var rules = await client.ListAnalyticRulesAsync(ct);
        var span = TimeSpan.FromDays(options.LookbackDays + 1);

        async Task<KqlQueryResult?> TryQuery(string label, string kql)
        {
            try { return await client.QueryLogsAsync(kql, span, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{label} unavailable: {ex.Message.Split('\n')[0]}"); return null; }
        }

        var health = Index(await TryQuery("SentinelHealth (enable health monitoring for run/failure data)", HealthQuery(options.LookbackDays)));
        var alerts = Index(await TryQuery("SecurityAlert", AlertQuery(options.LookbackDays)));
        var incidents = Index(await TryQuery("SecurityIncident", IncidentQuery(options.LookbackDays)));

        foreach (var r in rules.OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            var id = r.ResolveRuleId().ToLowerInvariant();
            var e = new RuleHealthEntry { RuleId = id, DisplayName = r.DisplayName, Kind = r.Kind, Enabled = r.Enabled, Severity = r.Severity };
            if (health?.TryGetValue(id, out var h) == true)
            {
                e.Runs = Int(h, "Runs"); e.Failures = Int(h, "Failures"); e.LastFailure = Date(h, "LastFailure");
                e.LastFailureReason = h.GetValueOrDefault("LastFailureReason") is { Length: > 0 } reason ? reason : null;
            }
            if (alerts?.TryGetValue(id, out var a) == true) { e.Alerts = Int(a, "Alerts"); e.LastAlert = Date(a, "LastAlert"); }
            if (incidents?.TryGetValue(id, out var i) == true) { e.ClosedIncidents = Int(i, "Closed"); e.TruePositives = Int(i, "TruePositive"); e.FalsePositives = Int(i, "FalsePositive"); e.BenignPositives = Int(i, "BenignPositive"); }

            var queryable = r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
            if (!r.Enabled && r.DisplayName.TrimStart().StartsWith("AUTO DISABLED", StringComparison.OrdinalIgnoreCase)) e.Flags.Add(FlagAutoDisabled);
            if (r.Enabled && e.Failures > 0) e.Flags.Add(FlagFailing);
            if (r.Enabled && queryable && alerts is not null && e.Alerts == 0) e.Flags.Add(FlagNeverFired);
            if (e.Alerts >= options.NoisyAlertThreshold) e.Flags.Add(FlagNoisy);
            if (e.ClosedIncidents >= options.MinClosedForFpRate && e.FalsePositiveRate >= options.FalsePositiveRateThreshold) e.Flags.Add(FlagHighFp);
            report.Rules.Add(e);
        }

        if (options.CheckDataDependencies) await AddDependencyFindingsAsync(client, rules, report, options.LookbackDays, ct);
        return report;
    }

    private static async Task AddDependencyFindingsAsync(ISentinelClient client, List<AnalyticRuleDefinition> rules, RuleHealthReport report, int days, CancellationToken ct)
    {
        var byId = new Dictionary<string, RuleHealthEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in report.Rules) byId[entry.RuleId] = entry;
        HashSet<string>? functions = null;
        HashSet<string>? watchlists = null;
        try
        {
            var fnSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in await client.ListParsersAsync(ct)) fnSet.Add(p.FunctionAlias);
            functions = fnSet;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Saved-search functions unavailable: {ex.Message.Split('\n')[0]}"); }
        try
        {
            var wlSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var w in await client.ListWatchlistAliasesAsync(ct)) wlSet.Add(w);
            watchlists = wlSet;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Watchlists unavailable: {ex.Message.Split('\n')[0]}"); }
        HashSet<string>? knownTables = null;
        try { var schema = await client.ExportWorkspaceSchemaAsync(ct); if (schema.Tables.Count > 0) knownTables = schema.Tables.Select(t => t.Name).ToHashSet(StringComparer.OrdinalIgnoreCase); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Workspace table list unavailable: {ex.Message.Split('\n')[0]}"); }

        var allTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
        {
            if (!byId.TryGetValue(r.ResolveRuleId(), out var e)) continue;
            var deps = KqlDependencyExtractor.Extract(r.Query);
            var remoteOnly = deps.RemoteOnlyTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var t in deps.Tables)
            {
                if (remoteOnly.Contains(t)) continue; // cross-workspace table: not validated against local workspace schema/freshness
                if (t.StartsWith("_ASim_", StringComparison.OrdinalIgnoreCase) || t.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase) || functions?.Contains(t) == true) continue;
                if (t.EndsWith('*'))
                {
                    var prefix = t[..^1];
                    if (knownTables is not null)
                    {
                        var matched = knownTables.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).ToList();
                        if (matched.Count == 0) e.MissingTables.Add(t);
                        else foreach (var m in matched) { e.Tables.Add(m); allTables.Add(m); }
                    }
                    continue;
                }
                // Without the list of saved functions this could be one of them, so it is not called missing.
                if (knownTables is not null && !knownTables.Contains(t)) { if (functions is not null) e.MissingTables.Add(t); continue; }
                e.Tables.Add(t); allTables.Add(t);
            }
            // Functions starting with '_' are Sentinel built-ins (_GetWatchlist, _ASim_*, _Im_*), always present.
            if (functions is not null)
                e.MissingFunctions.AddRange(deps.Functions.Where(f => !deps.RemoteOnlyFunctions.Contains(f, StringComparer.OrdinalIgnoreCase) && !f.StartsWith('_') && !functions.Contains(f) && knownTables?.Contains(f) != true));
            if (watchlists is not null)
                e.MissingWatchlists.AddRange(deps.Watchlists.Where(w => !watchlists.Contains(w)));
        }

        HashSet<string>? withData = null;
        if (allTables.Count > 0)
        {
            withData = new(StringComparer.OrdinalIgnoreCase);
            foreach (var chunk in allTables.Order(StringComparer.OrdinalIgnoreCase).Chunk(40))
            {
                try { foreach (var row in (await client.QueryLogsAsync(TableFreshnessQuery(chunk, days), TimeSpan.FromDays(days + 1), ct)).Rows) if (row.GetValueOrDefault("_DroverTable") is { Length: > 0 } t) withData.Add(t); }
                catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Table freshness check failed: {ex.Message.Split('\n')[0]}"); withData = null; break; }
            }
        }

        foreach (var e in report.Rules)
        {
            if (withData is not null) e.TablesWithoutData.AddRange(e.Tables.Where(t => !withData.Contains(t)));
            if (!e.Enabled) continue;
            // A rule over several tables (union) is only blind when none of them has data.
            if (e.Tables.Count > 0 && e.TablesWithoutData.Count == e.Tables.Count) e.Flags.Add(FlagBlind);
            if (e.MissingTables.Count > 0) e.Flags.Add(FlagMissingTable);
            if (e.MissingFunctions.Count > 0 || e.MissingWatchlists.Count > 0) e.Flags.Add(FlagMissingDependency);
        }
    }

    private static Dictionary<string, Dictionary<string, string?>>? Index(KqlQueryResult? r)
    {
        if (r is null) return null;
        var d = new Dictionary<string, Dictionary<string, string?>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in r.Rows) if (row.GetValueOrDefault("RuleId") is { Length: > 0 } id) d[id.Trim()] = row;
        return d;
    }

    private static int Int(Dictionary<string, string?> row, string k) =>
        int.TryParse(row.GetValueOrDefault(k), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v
        : (double.TryParse(row.GetValueOrDefault(k), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var dv) && double.IsFinite(dv) ? (int)Math.Clamp(dv, int.MinValue, int.MaxValue) : 0);
    private static DateTimeOffset? Date(Dictionary<string, string?> row, string k) => DateTimeOffset.TryParse(row.GetValueOrDefault(k), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var v) && v.Year > 1970 ? v : null;
}
