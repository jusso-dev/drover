using System.Globalization;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class BacktestOptions
{
    public int Days { get; set; } = 7;
    /// <summary>Hold rules estimated above this many alerts per day.</summary>
    public double MaxAlertsPerDay { get; set; } = 20;
    /// <summary>Hold rules whose source tables have no data in the window.</summary>
    public bool RequireData { get; set; } = true;
    /// <summary>Cap on query windows per rule (each window is one Log Analytics query).</summary>
    public int MaxWindowsPerRule { get; set; } = 48;
}

public sealed record BacktestResult(string RuleId, string DisplayName, int Windows, int Alerts, int Results, double AlertsPerDay, bool HasData, string Verdict, string? Note, string? Error);

/// <summary>
/// Replays a rule's query over past windows using its own schedule (queryPeriod lookback every queryFrequency, sampled when the
/// window count would exceed <see cref="BacktestOptions.MaxWindowsPerRule"/>) and estimates alerts per day before it is enabled.
/// Each window runs the query over an explicit [end - queryPeriod, end] timespan with <c>now()</c>/<c>ago()</c> pinned to the
/// window end, so relative filters see the same data the scheduler would have. NRT rules (which run every minute) count the
/// distinct minutes with results. Estimates, not guarantees: suppression, entity grouping and late-arriving data are not modelled.
/// </summary>
public static class BacktestService
{
    /// <summary>Most alerts one run creates when a rule alerts on each result. The last one covers everything left over.</summary>
    /// <remarks>learn.microsoft.com/azure/sentinel/scheduled-rules-overview and near-real-time-rules</remarks>
    private const int MaxAlertsPerRun = 150, MaxNrtAlertsPerRun = 30;
    public const string VerdictOk = "ok", VerdictNoisy = "noisy", VerdictNoData = "no-data", VerdictError = "error", VerdictSkipped = "skipped";

    public static async Task<List<BacktestResult>> RunAsync(ISentinelClient client, IEnumerable<AnalyticRuleDefinition> rules, BacktestOptions o, DateTimeOffset? now = null, CancellationToken ct = default)
    {
        if (o.Days is < 1 or > 365) throw new ArgumentOutOfRangeException(nameof(o), $"Backtest days must be between 1 and 365 (got {o.Days}).");
        if (!double.IsFinite(o.MaxAlertsPerDay) || o.MaxAlertsPerDay < 0) throw new ArgumentOutOfRangeException(nameof(o), $"MaxAlertsPerDay must be a finite non-negative number (got {o.MaxAlertsPerDay}).");
        var end = (now ?? DateTimeOffset.UtcNow).ToUniversalTime();
        var results = new List<BacktestResult>();
        HashSet<string>? tablesWithData = null; string? dataUnknown = null;
        HashSet<string>? knownParsers = null;
        var list = rules.ToList();
        if (o.RequireData)
        {
            try
            {
                var pSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var p in await client.ListParsersAsync(ct))
                    if (!string.IsNullOrWhiteSpace(p.FunctionAlias)) pSet.Add(p.FunctionAlias);
                if (pSet.Count > 0) knownParsers = pSet;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { }

            var tables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in list)
            {
                var ext = KqlDependencyExtractor.Extract(r.Query);
                var remoteOnly = ext.RemoteOnlyTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var t in ext.Tables)
                {
                    if (remoteOnly.Contains(t) || t.EndsWith('*') || t.StartsWith("_ASim_", StringComparison.OrdinalIgnoreCase) || t.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase) || knownParsers?.Contains(t) == true)
                        continue;
                    tables.Add(t);
                }
            }
            if (tables.Count > 0)
            {
                tablesWithData = new(StringComparer.OrdinalIgnoreCase);
                foreach (var chunk in tables.Order(StringComparer.OrdinalIgnoreCase).Chunk(40))
                {
                    try { foreach (var row in (await client.QueryLogsAsync(RuleHealthService.TableFreshnessQuery(chunk, o.Days), TimeSpan.FromDays(o.Days + 1), ct)).Rows) if (row.GetValueOrDefault("_DroverTable") is { Length: > 0 } t) tablesWithData.Add(t); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { tablesWithData = null; dataUnknown = ex.Message.Split('\n')[0]; break; }
                }
            }
        }

        foreach (var r in list)
        {
            var id = r.ResolveRuleId();
            var scheduled = r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase); var nrt = r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
            if ((scheduled || nrt) && string.IsNullOrWhiteSpace(r.Query)) { results.Add(new(id, r.DisplayName, 0, 0, 0, 0, false, VerdictError, null, "The rule has no query. Is 'query' misspelt?")); continue; }
            if (!scheduled && !nrt) { results.Add(new(id, r.DisplayName, 0, 0, 0, 0, false, VerdictSkipped, $"{r.Kind} rules have no query to replay.", null)); continue; }
            var extracted = KqlDependencyExtractor.Extract(r.Query);
            var remoteOnly = extracted.RemoteOnlyTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var deps = extracted.Tables.Where(t => !remoteOnly.Contains(t) && !t.EndsWith('*') && !t.StartsWith("_ASim_", StringComparison.OrdinalIgnoreCase) && !t.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase) && knownParsers?.Contains(t) != true).ToList();
            var hasData = tablesWithData is null || deps.Count == 0 || deps.Any(tablesWithData.Contains);
            if (!hasData) { results.Add(new(id, r.DisplayName, 0, 0, 0, 0, false, VerdictNoData, $"No data in the last {o.Days}d for: {string.Join(", ", deps)}.", null)); continue; }

            // NRT rules run every minute over the last minute: replay hourly windows and count distinct minutes with results.
            var freq = nrt ? TimeSpan.FromHours(1) : Parse(r.QueryFrequency, TimeSpan.FromHours(1));
            var period = nrt ? TimeSpan.FromHours(1) : Parse(r.QueryPeriod, freq);
            var span = TimeSpan.FromDays(o.Days);
            var total = Math.Max(1L, span.Ticks / freq.Ticks);
            var maxWindows = Math.Max(1, o.MaxWindowsPerRule);
            var stride = Math.Max(1L, (long)Math.Ceiling(total / (double)maxWindows));
            int windows = 0, alerts = 0, rows = 0; string? error = null;
            for (long i = 0; i < total; i += stride)
            {
                ct.ThrowIfCancellationRequested();
                var wEnd = end - TimeSpan.FromTicks(freq.Ticks * i); var wStart = wEnd - period;
                try
                {
                    var body = KqlText.TrimTail(KqlText.PinNow(r.Query, wEnd));
                    if (nrt)
                    {
                        var res = await client.QueryLogsRangeAsync($"{body}\n| summarize _n = count() by _m = bin(TimeGenerated, 1m)\n| summarize Minutes = count(), Rows = sum(_n), Single = sum(min_of(_n, {MaxNrtAlertsPerRun}))", wStart, wEnd, ct);
                        var row = res.Rows.FirstOrDefault();
                        var minutes = row is not null && long.TryParse(row.GetValueOrDefault("Minutes"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var mm) ? (int)Math.Min(mm, int.MaxValue) : 0;
                        var nr = row is not null && long.TryParse(row.GetValueOrDefault("Rows"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var rr) ? (int)Math.Min(rr, int.MaxValue) : 0;
                        var single = row is not null && long.TryParse(row.GetValueOrDefault("Single"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ss) ? (int)Math.Min(ss, int.MaxValue) : nr;
                        windows++; rows = (int)Math.Min((long)rows + nr, int.MaxValue);
                        alerts = (int)Math.Min((long)alerts + (r.EventGroupingAggregationKind.Equals("AlertPerResult", StringComparison.OrdinalIgnoreCase) ? single : minutes), int.MaxValue);
                    }
                    else
                    {
                        var res = await client.QueryLogsRangeAsync($"{body}\n| count", wStart, wEnd, ct);
                        var n = res.Rows.Count > 0 && long.TryParse(res.Rows[0].Values.FirstOrDefault(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var c) ? (int)Math.Min(c, int.MaxValue) : 0;
                        windows++; rows = (int)Math.Min((long)rows + n, int.MaxValue);
                        if (Fires(n, r.TriggerOperator, r.TriggerThreshold)) alerts = (int)Math.Min((long)alerts + (r.EventGroupingAggregationKind.Equals("AlertPerResult", StringComparison.OrdinalIgnoreCase) ? Math.Clamp(n, 1, MaxAlertsPerRun) : 1), int.MaxValue);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { error = ex.Message.Split('\n')[0]; break; }
            }
            if (error is not null) { results.Add(new(id, r.DisplayName, windows, alerts, rows, 0, true, VerdictError, null, error)); continue; }
            if (dataUnknown is not null && rows == 0 && deps.Count > 0)
            {
                results.Add(new(id, r.DisplayName, windows, alerts, rows, 0, false, VerdictError, null, $"Returned nothing, and Drover could not check whether its tables have data: {dataUnknown}"));
                continue;
            }
            // Scale sampled windows back up to the full schedule.
            var perDay = windows == 0 ? 0 : Math.Round(alerts * (double)total / windows / o.Days, 2);
            var verdict = perDay > o.MaxAlertsPerDay ? VerdictNoisy : VerdictOk;
            results.Add(new(id, r.DisplayName, windows, alerts, rows, perDay, true, verdict,
                stride > 1 ? $"Sampled {windows} of {total} windows (every {stride})." : null, null));
        }
        return results;
    }

    internal static bool Fires(int n, string op, int threshold) => (op ?? "").Trim().ToLowerInvariant() switch
    {
        "lessthan" or "lt" => n < threshold,
        "equal" or "eq" => n == threshold,
        "notequal" or "ne" => n != threshold,
        _ => n > threshold
    };

    private static TimeSpan Parse(string? iso, TimeSpan fallback) => ContentValidator.TryParseIsoDuration(iso, out var t) && t > TimeSpan.Zero ? t : fallback;
}
