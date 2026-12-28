using System.Globalization;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class SourceHealthOptions
{
    /// <summary>History used for baselines and "new" detection.</summary>
    public int LookbackDays { get; set; } = 30;
    /// <summary>Usage rows land up to a few hours late; a source is only "stale" after this many quiet hours (if it normally reports every hour).</summary>
    public int StaleAfterHours { get; set; } = 6;
    /// <summary>A table whose first data is within this many days is a newly added source.</summary>
    public int NewSinceDays { get; set; } = 7;
    /// <summary>Tables to deep-check regardless of age (latency, empty columns, parsing). New sources are always deep-checked.</summary>
    public List<string> Tables { get; set; } = [];
    public bool DeepAll { get; set; }
    public int SampleRows { get; set; } = 1000;
    public double LagP95MinutesThreshold { get; set; } = 30;
}

public sealed class SourceHealthEntry
{
    public string Table { get; set; } = ""; public string? Plan { get; set; }
    public DateTimeOffset? FirstSeen { get; set; } public DateTimeOffset? LastSeen { get; set; } public bool IsNew { get; set; }
    public double MbPerDay { get; set; } public double? MbLastDay { get; set; } public double? MedianMbPerDay { get; set; } public int HoursWithDataLast24 { get; set; }
    public bool DeepChecked { get; set; } public long? RowsLast24h { get; set; } public double? LagP50Minutes { get; set; } public double? LagP95Minutes { get; set; } public long? FutureRows { get; set; }
    public int? ColumnsSampled { get; set; } public List<string> EmptyColumns { get; set; } = []; public bool ParseFailure { get; set; }
    public List<string> EnabledRules { get; set; } = []; public List<string> RulesReadingEmptyColumns { get; set; } = [];
    public List<string> AvailableTemplates { get; set; } = [];
    public List<string> Flags { get; set; } = [];
}

public sealed class ConnectorHealthEntry
{
    public string Name { get; set; } = ""; public string Kind { get; set; } = ""; public string Status { get; set; } = ""; public DateTimeOffset? LastEvent { get; set; }
    public int Failures { get; set; } public string? Description { get; set; } public string? DestinationTable { get; set; } public bool? DestinationHasRecentData { get; set; }
    public List<string> Flags { get; set; } = [];
}

public sealed class SourceHealthReport
{
    public string WorkspaceName { get; set; } = ""; public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>False when the Usage table could not be read, so no source was checked for silence, gaps or volume.</summary>
    public bool UsageRead { get; set; } = true;
    public List<SourceHealthEntry> Sources { get; set; } = []; public List<ConnectorHealthEntry> Connectors { get; set; } = []; public List<string> Warnings { get; set; } = [];
}

/// <summary>
/// Health of log sources, focused on newly added ones: is data arriving steadily, on time, parsed into columns, actually read by
/// detections, and is the connector behind it healthy. Uses the Usage table for cheap per-table history, per-table queries only for
/// new or requested tables, and SentinelHealth for connector status. Read-only.
/// </summary>
public static class SourceHealthService
{
    public const string FlagNew = "new", FlagStale = "stale", FlagGappy = "gappy", FlagVolumeDrop = "volume-drop", FlagVolumeSpike = "volume-spike", FlagLatency = "latency",
        FlagFutureTimestamps = "future-timestamps", FlagEmptyColumns = "empty-columns", FlagParseFailure = "parse-failure", FlagRuleReadsEmptyColumn = "rule-reads-empty-column",
        FlagNoDetections = "no-detections", FlagWrongPlan = "rules-on-non-analytics-plan", FlagSilentConnector = "silent-connector", FlagConnectorFailing = "connector-failing";
    public static readonly IReadOnlyList<string> AllFlags = [FlagNew, FlagStale, FlagGappy, FlagVolumeDrop, FlagVolumeSpike, FlagLatency, FlagFutureTimestamps, FlagEmptyColumns, FlagParseFailure,
        FlagRuleReadsEmptyColumn, FlagNoDetections, FlagWrongPlan, FlagSilentConnector, FlagConnectorFailing];

    private static readonly HashSet<string> SystemColumns = new(StringComparer.OrdinalIgnoreCase)
        { "TenantId", "SourceSystem", "MG", "ManagementGroupName", "Computer", "RawData", "Type", "TimeGenerated", "Time_t" };

    internal static string UsageSummaryQuery(int days) => $$"""
        Usage
        | where TimeGenerated > ago({{days}}d)
        | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Mb = sum(Quantity), Hours24 = dcountif(bin(TimeGenerated, 1h), TimeGenerated > ago(24h)) by DataType
        """;

    internal static string UsageDailyQuery(int days) => $$"""
        Usage
        | where TimeGenerated > ago({{days}}d)
        | summarize Mb = sum(Quantity) by DataType, Day = startofday(TimeGenerated)
        """;

    internal static string DeepStatsQuery(string table) => $$"""
        ['{{Clean(table)}}']
        | where TimeGenerated > ago(1d)
        | extend _lagSec = datetime_diff('second', ingestion_time(), TimeGenerated)
        | summarize Rows = count(), LagP50 = percentile(_lagSec, 50), LagP95 = percentile(_lagSec, 95), FutureRows = countif(TimeGenerated > now() + 5m), LastRow = max(TimeGenerated), LastNonFutureRow = maxif(TimeGenerated, TimeGenerated <= now() + 5m)
        """;

    internal static string ColumnFillQuery(string table, int sample) => $$"""
        ['{{Clean(table)}}']
        | where TimeGenerated > ago(1d)
        | take {{sample}}
        | extend _b = pack_all()
        | mv-expand _kv = _b
        | extend _k = tostring(bag_keys(_kv)[0])
        | extend _v = tostring(_kv[_k])
        | summarize Sampled = count(), NonEmpty = countif(isnotempty(_v) and _v != "{}" and _v != "[]") by _k
        """;

    internal static string ConnectorHealthQuery(int days) => $$"""
        SentinelHealth
        | where TimeGenerated > ago({{days}}d)
        | where SentinelResourceType == "Data connector"
        | summarize arg_max(TimeGenerated, Status, Description, ExtendedProperties), Failures = countif(Status == "Failure") by SentinelResourceName, SentinelResourceKind
        | extend DestinationTable = tostring(ExtendedProperties.DestinationTable)
        """;

    private static string Clean(string t) => t.Replace("'", "").Replace("[", "").Replace("]", "").Replace("\\", "").Replace("\r", "").Replace("\n", "");

    public static async Task<SourceHealthReport> BuildAsync(ISentinelClient client, SourceHealthOptions o, DateTimeOffset? now = null, CancellationToken ct = default)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        if (o.LookbackDays is < 1 or > 365 || o.NewSinceDays < 0 || o.LookbackDays <= o.NewSinceDays) throw new ArgumentException($"Lookback ({o.LookbackDays}d) must be 1..365 days and longer than the new-source window ({o.NewSinceDays}d), or every table looks new.");
        if (o.StaleAfterHours < 0) throw new ArgumentOutOfRangeException(nameof(o), $"StaleAfterHours must be non-negative (got {o.StaleAfterHours}).");
        if (o.SampleRows < 1) throw new ArgumentOutOfRangeException(nameof(o), $"SampleRows must be at least 1 (got {o.SampleRows}).");
        if (!double.IsFinite(o.LagP95MinutesThreshold) || o.LagP95MinutesThreshold < 0) throw new ArgumentOutOfRangeException(nameof(o), $"LagP95MinutesThreshold must be finite and non-negative (got {o.LagP95MinutesThreshold}).");
        var report = new SourceHealthReport { WorkspaceName = client.Target.WorkspaceName };
        var span = TimeSpan.FromDays(o.LookbackDays + 1);
        async Task<KqlQueryResult?> Q(string label, string kql, TimeSpan window)
        {
            try { return await client.QueryLogsAsync(kql, window, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{label}: {ex.Message.Split('\n')[0]}"); return null; }
        }

        async Task<List<T>?> List<T>(string label, Func<Task<List<T>>> read)
        {
            try { return await read(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{label} unavailable: {ex.Message.Split('\n')[0]}"); return null; }
        }

        var tables = new Dictionary<string, TableInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in await List("Workspace table list", () => client.ListTablesAsync(ct)) ?? [])
            if (!string.IsNullOrWhiteSpace(t.Name)) tables[t.Name] = t;
        var summary = await Q("Usage table", UsageSummaryQuery(o.LookbackDays), span);
        report.UsageRead = summary is not null;
        var daily = await Q("Usage daily volume", UsageDailyQuery(o.LookbackDays), span);
        var perDay = new Dictionary<string, SortedDictionary<DateTime, double>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in daily?.Rows ?? [])
            if (row.GetValueOrDefault("DataType") is { Length: > 0 } dt && Date(row, "Day") is { } day)
            {
                if (!perDay.TryGetValue(dt, out var s)) perDay[dt] = s = new();
                s[day.UtcDateTime.Date] = Num(row, "Mb");
            }

        var bySource = new Dictionary<string, SourceHealthEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in summary?.Rows ?? [])
        {
            if (row.GetValueOrDefault("DataType") is not { Length: > 0 } dt || dt is "Usage" or "Operation") continue;
            var e = new SourceHealthEntry
            {
                Table = dt, FirstSeen = Date(row, "FirstSeen"), LastSeen = Date(row, "LastSeen"), MbPerDay = Math.Round(Num(row, "Mb") / o.LookbackDays, 3),
                HoursWithDataLast24 = (int)Num(row, "Hours24"), Plan = tables.GetValueOrDefault(dt)?.Plan
            };
            // New = first record inside the new-source window AND clearly after the start of the lookback (a table whose first
            // record sits at the lookback edge has older data we did not query, so it is not new).
            var lookbackStart = at.AddDays(-o.LookbackDays);
            e.IsNew = e.FirstSeen is { } fs && fs > at.AddDays(-o.NewSinceDays) && fs > lookbackStart.AddDays(1);
            if (perDay.TryGetValue(dt, out var series))
            {
                var today = at.UtcDateTime.Date;
                var complete = series.Where(kv => kv.Key < today).ToList();
                if (complete.Count > 0) e.MbLastDay = Math.Round(complete[^1].Value, 3);
                var baseline = complete.SkipLast(1).Select(kv => kv.Value).Order().ToList();
                if (baseline.Count >= 3) e.MedianMbPerDay = Math.Round(baseline[baseline.Count / 2], 3);
            }
            bySource[dt] = e;
        }
        foreach (var t in o.Tables.Where(t => !bySource.ContainsKey(t)))
            bySource[t] = new() { Table = t, Plan = tables.GetValueOrDefault(t)?.Plan, Flags = summary is null ? [] : [FlagStale] };

        // Detection coverage: enabled rules (through parsers one level) and Content Hub templates nobody enabled.
        var listedRules = await List("Analytic rules", () => client.ListAnalyticRulesAsync(ct));
        var listedParsers = await List("Saved-search functions", () => client.ListParsersAsync(ct));
        var rules = listedRules ?? []; var parsers = listedParsers ?? [];
        // Sources count as tables, so a rule over a union wildcard (Security*) reads each one it matches.
        var known = tables.Values.Concat(bySource.Keys.Where(t => !tables.ContainsKey(t)).Select(t => new TableInfo { Name = t })).ToList();
        var index = DependencyIndex.Build(rules.Where(r => r.Enabled).ToList(), [], parsers, [], known, []).ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        var templates = await List("Content Hub templates", () => client.ListContentTemplatesAsync(null, ct)) ?? [];
        var usedTemplates = rules.Select(r => r.AlertRuleTemplateName).Where(n => !string.IsNullOrWhiteSpace(n)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var templateTables = new List<(string Name, IReadOnlyList<string> Tables)>();
        foreach (var t in templates.Where(t => t.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase) && !usedTemplates.Contains(t.ContentId)))
        {
            try { if (ContentHubService.ExtractRuleFromMainTemplate(t, new ContentHubSolutionSpec { ContentId = t.PackageId }, client.Target) is { } r) templateTables.Add((r.DisplayName, KqlDependencyExtractor.Extract(r.Query).Tables)); }
            catch (Exception ex) when (ex is InvalidOperationException or System.Text.Json.JsonException) { }
        }

        foreach (var e in bySource.Values)
        {
            var refs = index.TryGetValue(e.Table, out var u) ? u.References.Where(r => r.ContentType == "AnalyticRule").ToList() : [];
            e.EnabledRules = refs.Select(r => r.DisplayName).Distinct().Order(StringComparer.OrdinalIgnoreCase).ToList();
            e.AvailableTemplates = templateTables.Where(x => x.Tables.Contains(e.Table, StringComparer.OrdinalIgnoreCase)).Select(x => x.Name).Distinct().Order(StringComparer.OrdinalIgnoreCase).ToList();

            if (e.IsNew) e.Flags.Add(FlagNew);
            if (e.LastSeen is { } ls)
            {
                // Usage is hourly: a source that normally reports most hours and has gone quiet for 3h is stale; anything quiet for 26h is.
                var silentFor = at - ls;
                if (silentFor > TimeSpan.FromHours(26) || (e.HoursWithDataLast24 >= 20 && silentFor > TimeSpan.FromHours(o.StaleAfterHours))) e.Flags.Add(FlagStale);
                else if (!e.IsNew && e.HoursWithDataLast24 is > 0 and < 12 && e.MedianMbPerDay > 0) e.Flags.Add(FlagGappy);
            }
            if (e.MedianMbPerDay is > 0 and var med && e.MbLastDay is { } last)
            {
                if (last < med * 0.5) e.Flags.Add(FlagVolumeDrop);
                else if (last > med * 3) e.Flags.Add(FlagVolumeSpike);
            }
            // A rule list or function list that could not be read is no sign that nothing reads the table.
            if (e.MbPerDay > 0 && e.EnabledRules.Count == 0 && listedRules is not null && listedParsers is not null) e.Flags.Add(FlagNoDetections);
            if (e.Plan is { } plan && !plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase) && e.EnabledRules.Count > 0) e.Flags.Add(FlagWrongPlan);
        }

        // Deep checks: new sources and anything asked for.
        var deep = bySource.Values.Where(e => e.IsNew || o.DeepAll || o.Tables.Contains(e.Table, StringComparer.OrdinalIgnoreCase)).ToList();
        foreach (var e in deep)
        {
            if (e.Plan is null) { report.Warnings.Add($"{e.Table}: table plan unknown, deep checks skipped to avoid per-GB query charges on Basic/Auxiliary tables."); continue; }
            if (!e.Plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase)) { report.Warnings.Add($"{e.Table}: {e.Plan} plan, deep checks skipped (queries are billed per GB scanned)."); continue; }
            // Window extends past now: the API filters TimeGenerated to the timespan, so future-dated rows are only visible if it does.
            KqlQueryResult? stats;
            try { stats = await client.QueryLogsRangeAsync(DeepStatsQuery(e.Table), at.AddDays(-2), at.AddDays(1), ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{e.Table} stats: {ex.Message.Split('\n')[0]}"); stats = null; }
            if (stats?.Rows.FirstOrDefault() is { } s)
            {
                e.DeepChecked = true;
                e.RowsLast24h = (long)Num(s, "Rows"); e.FutureRows = (long)Num(s, "FutureRows");
                e.LagP50Minutes = Math.Round(Num(s, "LagP50") / 60, 1); e.LagP95Minutes = Math.Round(Num(s, "LagP95") / 60, 1);
                if (Date(s, "LastRow") is { } lr && (e.LastSeen is null || lr > e.LastSeen)) e.LastSeen = lr;
                // Usage lags by hours; clear a pre-seeded stale flag only when a non-future row is within StaleAfterHours.
                var lastNonFuture = Date(s, "LastNonFutureRow") ?? (Date(s, "LastRow") is { } r && r <= at.AddMinutes(5) ? r : null);
                if (lastNonFuture is { } nf && e.RowsLast24h > e.FutureRows && nf <= at.AddMinutes(5) && at - nf <= TimeSpan.FromHours(o.StaleAfterHours))
                    e.Flags.Remove(FlagStale);
                if (e.LagP95Minutes > o.LagP95MinutesThreshold) e.Flags.Add(FlagLatency);
                if (e.RowsLast24h is > 0 and var rows24 && e.FutureRows > Math.Max(1L, rows24 / 100)) e.Flags.Add(FlagFutureTimestamps);
            }
            if (e.RowsLast24h is null or 0) continue;
            var fill = await Q($"{e.Table} column fill", ColumnFillQuery(e.Table, o.SampleRows), TimeSpan.FromDays(2));
            if (fill is null || fill.Rows.Count == 0) continue;
            var sampled = fill.Rows.Max(r => (long)Num(r, "Sampled"));
            var nonEmpty = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in fill.Rows)
            {
                var colKey = row.GetValueOrDefault("_k") ?? "";
                nonEmpty[colKey] = nonEmpty.GetValueOrDefault(colKey) + (long)Num(row, "NonEmpty");
            }
            var schemaCols = tables.TryGetValue(e.Table, out var ti) && ti.Columns.Count > 0 ? ti.Columns : [.. nonEmpty.Keys];
            var business = schemaCols.Where(c => !c.StartsWith('_') && !SystemColumns.Contains(c)).ToList();
            e.ColumnsSampled = business.Count;
            e.EmptyColumns = business.Where(c => nonEmpty.GetValueOrDefault(c) == 0).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (e.EmptyColumns.Count > 0) e.Flags.Add(FlagEmptyColumns);
            if (e.Table.EndsWith("_CL", StringComparison.OrdinalIgnoreCase) && nonEmpty.GetValueOrDefault("RawData") > sampled / 2 && business.Count > 0 && e.EmptyColumns.Count == business.Count)
                e.Flags.Add(FlagParseFailure);
            var empty = e.EmptyColumns.ToHashSet(StringComparer.Ordinal);
            foreach (var r in rules.Where(r => r.Enabled && e.EnabledRules.Contains(r.DisplayName)))
            {
                var hits = KqlDependencyExtractor.ExtractNames(r.Query).Where(empty.Contains).ToList();
                if (hits.Count > 0) e.RulesReadingEmptyColumns.Add($"{r.DisplayName}: {string.Join(", ", hits)}");
            }
            if (e.RulesReadingEmptyColumns.Count > 0) e.Flags.Add(FlagRuleReadsEmptyColumn);
        }

        // Connectors (SentinelHealth: needs health monitoring enabled for data connectors).
        var conn = await Q("SentinelHealth (enable health monitoring for data connectors)", ConnectorHealthQuery(Math.Min(o.LookbackDays, 14)), TimeSpan.FromDays(15));
        foreach (var row in conn?.Rows ?? [])
        {
            var c = new ConnectorHealthEntry { Name = row.GetValueOrDefault("SentinelResourceName") ?? "", Kind = row.GetValueOrDefault("SentinelResourceKind") ?? "", Status = row.GetValueOrDefault("Status") ?? "", LastEvent = Date(row, "TimeGenerated"), Failures = (int)Num(row, "Failures"), Description = row.GetValueOrDefault("Description"), DestinationTable = row.GetValueOrDefault("DestinationTable") is { Length: > 0 } d ? d : null };
            if (c.Status.Equals("Failure", StringComparison.OrdinalIgnoreCase)) c.Flags.Add(FlagConnectorFailing);
            if (c.DestinationTable is { } dest)
            {
                // Unknown (not false) when the Usage query failed: never call a connector silent on missing evidence.
                c.DestinationHasRecentData = summary is null ? null : bySource.TryGetValue(dest, out var src) && src.LastSeen is { } l && at - l < TimeSpan.FromHours(26);
                if (c.Status.Equals("Success", StringComparison.OrdinalIgnoreCase) && c.DestinationHasRecentData == false) c.Flags.Add(FlagSilentConnector);
            }
            report.Connectors.Add(c);
        }

        report.Sources = bySource.Values.OrderByDescending(e => e.IsNew).ThenByDescending(e => e.Flags.Count).ThenBy(e => e.Table, StringComparer.OrdinalIgnoreCase).ToList();
        return report;
    }

    private static double Num(Dictionary<string, string?> r, string k) => double.TryParse(r.GetValueOrDefault(k), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) && double.IsFinite(v) ? v : 0;
    private static DateTimeOffset? Date(Dictionary<string, string?> r, string k) => DateTimeOffset.TryParse(r.GetValueOrDefault(k), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var v) && v.Year > 1970 ? v : null;
}
