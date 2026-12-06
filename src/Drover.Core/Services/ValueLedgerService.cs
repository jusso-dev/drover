using System.Globalization;
using System.Text;
using Drover.Core.Client;

namespace Drover.Core.Services;

/// <summary>
/// Per-GB ingestion prices by table plan. Prices vary by region, currency, pricing tier and commitment, so Drover ships placeholders
/// only (<see cref="IsPlaceholder"/>) and expects a price file with your own effective rates. Usage.Quantity is MB
/// (https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage); Sentinel bills per GB of 10^9 bytes
/// (https://learn.microsoft.com/azure/sentinel/billing), so GB = MB / 1000.
/// </summary>
public sealed class PriceBook
{
    public string Currency { get; set; } = "USD";
    /// <summary>Effective price per GB ingested, keyed by plan: Analytics, Basic, Auxiliary, DataLake.</summary>
    public Dictionary<string, double> Plans { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Optional per-table price override (e.g. a table covered by a free benefit).</summary>
    public Dictionary<string, double> Tables { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Note { get; set; }
    /// <summary>True for the built-in defaults: cost figures are illustrative only.</summary>
    public bool IsPlaceholder { get; set; }

    public double? PriceFor(string table, string plan) =>
        Tables.TryGetValue(table, out var t) ? t : Plans.TryGetValue(plan, out var p) ? p : null;
}

public sealed class LedgerEntry
{
    public string Table { get; set; } = ""; public string Plan { get; set; } = "Analytics"; public bool PlanKnown { get; set; }
    public double GbPerDay { get; set; } public double BillableGbPerDay { get; set; }
    public double? CostPerDay { get; set; } public double? CostPer30Days { get; set; }
    /// <summary>Share of billable workspace volume (0-1).</summary>
    public double VolumeShare { get; set; }
    public DateTimeOffset? LastSeen { get; set; }
    public List<string> EnabledRules { get; set; } = []; public List<string> DisabledRules { get; set; } = [];
    public List<string> HuntingQueries { get; set; } = []; public List<string> Workbooks { get; set; } = []; public List<string> Parsers { get; set; } = [];
    public bool KnownNoisy { get; set; } public string? NoisyNote { get; set; }
    /// <summary>KeepAnalytics, ConsiderBasic, ConsiderAuxiliary, MoveToAnalytics, ReduceAtSource, NoData.</summary>
    public string Recommendation { get; set; } = ""; public string? RecommendedPlan { get; set; }
    public string Reason { get; set; } = "";
    /// <summary>Enabled analytics rules that stop working if the table leaves the Analytics plan.</summary>
    public List<string> DetectionsYouWouldLose { get; set; } = [];
    public double? EstimatedSavingPerDay { get; set; }
    public int ContentCount => EnabledRules.Count + DisabledRules.Count + HuntingQueries.Count + Workbooks.Count + Parsers.Count;
}

public sealed class ValueLedgerReport
{
    public string WorkspaceName { get; set; } = ""; public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow; public int Days { get; set; }
    public PriceBook Prices { get; set; } = new();
    public double TotalGbPerDay { get; set; } public double TotalBillableGbPerDay { get; set; } public double? TotalCostPerDay { get; set; }
    public double? PotentialSavingPerDay { get; set; }
    public List<LedgerEntry> Tables { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}

public sealed class ValueLedgerOptions
{
    public int Days { get; set; } = 30;
    public PriceBook? Prices { get; set; }
    public bool IncludeWorkbooks { get; set; } = true;
}

/// <summary>
/// Per-table value ledger: what each table costs (Usage), which content earns its keep (DependencyIndex), and what moving it to a
/// cheaper plan would cost you in detections (enabled analytics rules can only query Analytics-plan tables). Read-only, never throws on
/// partial permission failures.
/// </summary>
public static class ValueLedgerService
{
    /// <summary>
    /// Tables that commonly dominate ingestion. Notes say why and what usually helps; volume share decides if it matters here.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> KnownNoisyTables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["AzureDiagnostics"] = "Catch-all for resource diagnostic logs in legacy mode; switch noisy resources to resource-specific tables or drop categories in the diagnostic setting.",
        ["Syslog"] = "Facility/severity filters in the DCR usually cut debug/info noise heavily.",
        ["AADNonInteractiveUserSignInLogs"] = "Token refreshes; very high volume and few detections need it. Candidate for the data lake tier with a summary rule.",
        ["CommonSecurityLog"] = "Firewall/proxy CEF; drop allow/accept traffic or split it to the lake tier with a DCR transformation.",
        ["AzureMetrics"] = "Metrics exported as logs; rarely used by detections.",
        ["ContainerLog"] = "Container stdout/stderr; consider ContainerLogV2 on Basic.",
        ["ContainerLogV2"] = "Container stdout/stderr; supports Basic.",
        ["StorageBlobLogs"] = "Per-request storage logs; filter read operations.",
        ["AppTraces"] = "Application traces; set sampling.",
        ["Perf"] = "Performance counters; lower the sampling frequency.",
        ["W3CIISLog"] = "IIS request logs; filter static content and health probes.",
        ["SecurityEvent"] = "Collecting 'All events' is the common cause; use the Common or a custom XPath filter.",
        ["Event"] = "Windows Application/System logs; filter levels in the DCR.",
        ["DeviceNetworkEvents"] = "High-volume Defender XDR table; Defender keeps 30 days without ingesting it into Sentinel.",
        ["DeviceFileEvents"] = "High-volume Defender XDR table; Defender keeps 30 days without ingesting it into Sentinel.",
        ["StorageFileLogs"] = "Per-request storage logs; filter read operations.",
        ["AzureActivity"] = "Free in Sentinel; listed for completeness."
    };

    /// <summary>Built-in prices: deliberately round PLACEHOLDERS, not quotes. Pass a price file with your effective per-GB rates.</summary>
    public static PriceBook PlaceholderPrices() => new()
    {
        Currency = "USD", IsPlaceholder = true,
        Note = "PLACEHOLDER prices, not real rates. Prices vary by region, currency, simplified/classic tier and commitment tier; copy this file and set your effective per-GB prices.",
        Plans = new(StringComparer.OrdinalIgnoreCase) { ["Analytics"] = 5.00, ["Basic"] = 1.00, ["Auxiliary"] = 0.15, ["DataLake"] = 0.15 }
    };

    public static string PriceBookTemplate() => """
        # Drover value ledger price file. Effective price per GB ingested, per table plan, in 'currency'.
        # The numbers below are PLACEHOLDERS: replace them with your region / tier / commitment rates
        # (Microsoft Sentinel pricing page or your EA price sheet). A commitment tier's effective rate is tier price / GB per day.
        currency: USD
        plans:
          Analytics: 5.00    # analytics tier (Sentinel + Log Analytics, pay-as-you-go or effective commitment rate)
          Basic: 1.00        # Basic logs (ingestion; queries are billed per GB scanned on top)
          Auxiliary: 0.15    # Auxiliary logs
          DataLake: 0.15     # Sentinel data lake tier ingestion + processing
        tables: {}            # optional per-table override, e.g.  AzureActivity: 0
        """;

    public static PriceBook LoadPrices(string path)
    {
        var p = DroverInternal.YamlCamel.Deserialize<PriceBook>(File.ReadAllText(path)) ?? throw new InvalidOperationException($"Empty price file '{path}'.");
        p.Plans = new(p.Plans ?? [], StringComparer.OrdinalIgnoreCase); p.Tables = new(p.Tables ?? [], StringComparer.OrdinalIgnoreCase); p.IsPlaceholder = false;
        foreach (var (k, v) in p.Plans.Concat(p.Tables)) if (v < 0 || double.IsNaN(v)) throw new InvalidOperationException($"Price for '{k}' in '{path}' must be a non-negative number.");
        if (!p.Plans.ContainsKey("Analytics")) throw new InvalidOperationException($"Price file '{path}' must define plans.Analytics.");
        return p;
    }

    public static async Task<ValueLedgerReport> BuildAsync(ISentinelClient client, ValueLedgerOptions o, CancellationToken ct = default)
    {
        var snap = await DependencyIndex.SnapshotAsync(client, o.Days, o.IncludeWorkbooks, ct);
        var report = Build(snap, o.Prices ?? PlaceholderPrices(), o.Days);
        report.WorkspaceName = client.Target.WorkspaceName;
        return report;
    }

    public static ValueLedgerReport Build(DependencySnapshot snap, PriceBook prices, int days)
    {
        var report = new ValueLedgerReport { Days = days, Prices = prices, Warnings = [.. snap.Warnings] };
        if (prices.IsPlaceholder) report.Warnings.Add("Cost figures use PLACEHOLDER prices; pass --prices <file> with your effective per-GB rates ('drover tables prices' prints a template).");
        if (!snap.UsageKnown) report.Warnings.Add("Usage table could not be read: volumes and costs are unknown.");
        if (!snap.RulesKnown) report.Warnings.Add("Analytic rules could not be read: 'detections you would lose' is unknown, so no tier move is recommended.");
        var plans = snap.Tables.ToDictionary(t => t.Name, t => t.Plan, StringComparer.OrdinalIgnoreCase);
        var index = snap.Index.ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        var names = snap.Usage.Keys.Concat(snap.Index.Where(u => u.References.Count > 0 && u.Exists).Select(u => u.Table)).Distinct(StringComparer.OrdinalIgnoreCase);
        var unknownPlans = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in names)
        {
            if (t is "Usage" or "Operation") continue;
            var vol = snap.Usage.GetValueOrDefault(t);
            var e = new LedgerEntry
            {
                Table = t, PlanKnown = plans.ContainsKey(t), Plan = plans.GetValueOrDefault(t) ?? "Analytics",
                GbPerDay = Math.Round((vol?.Mb ?? 0) / 1000.0 / days, 4), BillableGbPerDay = Math.Round((vol?.BillableMb ?? 0) / 1000.0 / days, 4), LastSeen = vol?.Last
            };
            var refs = index.TryGetValue(t, out var u) ? u.References : [];
            e.EnabledRules = Sorted(refs.Where(r => r.ContentType == "AnalyticRule" && r.Enabled));
            e.DisabledRules = Sorted(refs.Where(r => r.ContentType == "AnalyticRule" && !r.Enabled));
            e.HuntingQueries = Sorted(refs.Where(r => r.ContentType == "HuntingQuery"));
            e.Workbooks = Sorted(refs.Where(r => r.ContentType == "Workbook"));
            e.Parsers = Sorted(refs.Where(r => r.ContentType == "Parser"));
            if (KnownNoisyTables.TryGetValue(t, out var note)) { e.KnownNoisy = true; e.NoisyNote = note; }
            var price = prices.PriceFor(t, e.Plan);
            if (price is null) unknownPlans.Add(e.Plan);
            e.CostPerDay = price is { } p ? Math.Round(e.BillableGbPerDay * p, 2) : null;
            e.CostPer30Days = e.CostPerDay is { } c ? Math.Round(c * 30, 2) : null;
            Recommend(e, prices, snap.RulesKnown);
            report.Tables.Add(e);
        }
        foreach (var p in unknownPlans) report.Warnings.Add($"No price for plan '{p}' in the price file: its tables have no cost.");
        report.TotalGbPerDay = Math.Round(report.Tables.Sum(e => e.GbPerDay), 3);
        report.TotalBillableGbPerDay = Math.Round(report.Tables.Sum(e => e.BillableGbPerDay), 3);
        foreach (var e in report.Tables) e.VolumeShare = report.TotalBillableGbPerDay > 0 ? Math.Round(e.BillableGbPerDay / report.TotalBillableGbPerDay, 4) : 0;
        report.TotalCostPerDay = report.Tables.Any(e => e.CostPerDay is not null) ? Math.Round(report.Tables.Sum(e => e.CostPerDay ?? 0), 2) : null;
        report.PotentialSavingPerDay = report.Tables.Any(e => e.EstimatedSavingPerDay is > 0) ? Math.Round(report.Tables.Sum(e => e.EstimatedSavingPerDay ?? 0), 2) : null;
        report.Tables = report.Tables.OrderByDescending(e => e.CostPerDay ?? 0).ThenByDescending(e => e.BillableGbPerDay).ThenBy(e => e.Table, StringComparer.OrdinalIgnoreCase).ToList();
        return report;
    }

    private static List<string> Sorted(IEnumerable<ContentReference> refs) => refs.Select(r => r.DisplayName).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>
    /// Enabled analytics rules need the Analytics plan; Basic still supports interactive KQL (hunting, workbooks), Auxiliary / data lake is for
    /// audit/compliance and slow queries (https://learn.microsoft.com/azure/azure-monitor/logs/data-platform-logs). Not every Azure table supports
    /// Basic/Auxiliary; the reason text says to check.
    /// </summary>
    private static void Recommend(LedgerEntry e, PriceBook prices, bool rulesKnown)
    {
        var analytics = e.Plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase);
        e.DetectionsYouWouldLose = analytics ? [.. e.EnabledRules] : [];
        double? Saving(string target) => e.CostPerDay is { } c && prices.PriceFor(e.Table, target) is { } tp && !prices.Tables.ContainsKey(e.Table) ? Math.Round(c - e.BillableGbPerDay * tp, 2) : null;
        if (!analytics && e.EnabledRules.Count > 0)
        {
            e.Recommendation = "MoveToAnalytics"; e.RecommendedPlan = "Analytics";
            e.Reason = $"On the {e.Plan} plan but {e.EnabledRules.Count} enabled analytics rule(s) read it; those rules cannot query non-Analytics tables, so they are not detecting anything.";
            return;
        }
        if (e.GbPerDay == 0)
        {
            e.Recommendation = "NoData";
            e.Reason = e.ContentCount > 0 ? $"No data in the window but {e.ContentCount} content item(s) read it (see 'drover sources watchdog')." : "No data in the window.";
            return;
        }
        if (!analytics) { e.Recommendation = "Keep"; e.RecommendedPlan = e.Plan; e.Reason = $"Already on the {e.Plan} plan and no enabled analytics rule needs it."; return; }
        if (!rulesKnown) { e.Recommendation = "Unknown"; e.Reason = "Analytic rules could not be read."; return; }
        if (e.EnabledRules.Count > 0)
        {
            e.Recommendation = e.KnownNoisy && e.BillableGbPerDay >= 1 ? "ReduceAtSource" : "KeepAnalytics"; e.RecommendedPlan = "Analytics";
            e.Reason = $"{e.EnabledRules.Count} enabled analytics rule(s) depend on it." + (e.KnownNoisy ? $" Known noisy table: {e.NoisyNote} Moving it would lose {e.EnabledRules.Count} detection(s); reduce volume with a DCR filter or split verbose rows to the lake tier instead." : "");
            return;
        }
        var interactive = e.HuntingQueries.Count + e.Workbooks.Count + e.Parsers.Count;
        if (interactive > 0)
        {
            e.Recommendation = "ConsiderBasic"; e.RecommendedPlan = "Basic"; e.EstimatedSavingPerDay = Saving("Basic");
            e.Reason = $"No enabled analytics rule reads it; {interactive} hunting query/workbook/parser use(s) still need interactive KQL, which Basic keeps (queries billed per GB scanned). Check the table supports the Basic plan.";
        }
        else
        {
            var target = prices.Plans.ContainsKey("DataLake") && (prices.PriceFor(e.Table, "DataLake") ?? double.MaxValue) < (prices.PriceFor(e.Table, "Auxiliary") ?? double.MaxValue) ? "DataLake" : "Auxiliary";
            e.Recommendation = "ConsiderAuxiliary"; e.RecommendedPlan = target; e.EstimatedSavingPerDay = Saving(target);
            e.Reason = $"No content reads it{(e.DisabledRules.Count > 0 ? $" except {e.DisabledRules.Count} disabled rule(s)" : "")}: keep it for audit/search on the {(target == "DataLake" ? "data lake tier" : "Auxiliary plan")}, or drop it in the DCR. Check the table supports that plan.";
        }
        if (e.EstimatedSavingPerDay is <= 0) e.EstimatedSavingPerDay = null;
    }

    public static string RenderCsv(ValueLedgerReport r)
    {
        var sb = new StringBuilder("table,plan,gbPerDay,billableGbPerDay,costPerDay,costPer30Days,currency,volumeShare,enabledRules,disabledRules,huntingQueries,workbooks,parsers,knownNoisy,recommendation,recommendedPlan,detectionsYouWouldLose,estimatedSavingPerDay,reason\n");
        foreach (var e in r.Tables)
            sb.AppendLine(string.Join(",", new[]
            {
                e.Table, e.Plan, F(e.GbPerDay), F(e.BillableGbPerDay), F(e.CostPerDay), F(e.CostPer30Days), r.Prices.Currency, F(e.VolumeShare), e.EnabledRules.Count.ToString(CultureInfo.InvariantCulture),
                e.DisabledRules.Count.ToString(CultureInfo.InvariantCulture), e.HuntingQueries.Count.ToString(CultureInfo.InvariantCulture), e.Workbooks.Count.ToString(CultureInfo.InvariantCulture), e.Parsers.Count.ToString(CultureInfo.InvariantCulture),
                e.KnownNoisy ? "true" : "false", e.Recommendation, e.RecommendedPlan ?? "", string.Join("; ", e.DetectionsYouWouldLose), F(e.EstimatedSavingPerDay), e.Reason
            }.Select(Csv)));
        return sb.ToString();
    }

    public static string RenderMarkdown(ValueLedgerReport r, int top = 50)
    {
        var cur = r.Prices.Currency;
        var sb = new StringBuilder($"## Table value ledger: `{r.WorkspaceName}` (last {r.Days}d)\n\n");
        sb.AppendLine($"{r.TotalBillableGbPerDay:0.###} billable GB/day{(r.TotalCostPerDay is { } tc ? $", ~{tc:0.##} {cur}/day" : "")}{(r.PotentialSavingPerDay is { } ps ? $"; tier moves that lose no detections could save ~{ps:0.##} {cur}/day" : "")}.");
        if (r.Prices.IsPlaceholder) sb.AppendLine().AppendLine("> **Costs use placeholder prices.** Pass `--prices <file>` with your effective rates.");
        sb.AppendLine().AppendLine($"| Table | Plan | GB/day | Share | {cur}/day | Enabled rules | Hunts | Workbooks | Parsers | Recommendation | Detections you would lose |").AppendLine("|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|");
        foreach (var e in r.Tables.Take(top))
            sb.AppendLine($"| {e.Table}{(e.KnownNoisy ? " (noisy)" : "")} | {e.Plan} | {e.BillableGbPerDay:0.###} | {e.VolumeShare:P1} | {(e.CostPerDay is { } c ? c.ToString("0.##", CultureInfo.InvariantCulture) : "")} | {e.EnabledRules.Count} | {e.HuntingQueries.Count} | {e.Workbooks.Count} | {e.Parsers.Count} | {e.Recommendation}{(e.RecommendedPlan is { } rp && !rp.Equals(e.Plan, StringComparison.OrdinalIgnoreCase) ? $" -> {rp}" : "")}{(e.EstimatedSavingPerDay is { } s ? $" (save ~{s:0.##}/day)" : "")} | {Cell(string.Join("; ", e.DetectionsYouWouldLose.Take(5)) + (e.DetectionsYouWouldLose.Count > 5 ? $"; +{e.DetectionsYouWouldLose.Count - 5} more" : ""))} |");
        if (r.Tables.Count > top) sb.AppendLine().AppendLine($"_{r.Tables.Count - top} more table(s) in the CSV/JSON output._");
        foreach (var w in r.Warnings) sb.AppendLine().Append("> warning: ").AppendLine(w);
        return sb.ToString();
    }

    private static string F(double? v) => v is { } d ? d.ToString("0.####", CultureInfo.InvariantCulture) : "";
    private static string Csv(string s) => s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    private static string Cell(string s) => s.Replace("|", "\\|");
}
