using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>One piece of content that reads one table.</summary>
public sealed record ContentReference(string ContentType, string Id, string DisplayName, bool Enabled, string? SourcePath = null);

/// <summary>Everything Drover knows about one table: plan, volume, ingestion path, and every piece of content that queries it.</summary>
public sealed class TableUsage
{
    public string Table { get; set; } = ""; public string? Plan { get; set; } public string? SubType { get; set; } public bool Exists { get; set; }
    public double? MbPerDay { get; set; } public DateTimeOffset? LastSeen { get; set; }
    public List<ContentReference> References { get; set; } = [];
    public int EnabledRuleCount => References.Count(r => r.ContentType == "AnalyticRule" && r.Enabled);
    /// <summary>Data Collector API / legacy custom log table (support ended 14 Sep 2026).</summary>
    public bool LegacyIngestion => SubType?.Equals("Classic", StringComparison.OrdinalIgnoreCase) == true && Table.EndsWith("_CL", StringComparison.OrdinalIgnoreCase);
    /// <summary>Analytics rules can only query Analytics-plan tables, so a table with no enabled rules (and no other readers) can move tiers safely.</summary>
    public string Advice =>
        !Exists ? "Referenced by content but not present in the workspace (connector not installed, or renamed)."
        : Plan is not null && !Plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase) && EnabledRuleCount > 0 ? $"On the {Plan} plan but {EnabledRuleCount} enabled analytics rule(s) read it; analytics rules can only query Analytics-plan data."
        : References.Count == 0 && (MbPerDay ?? 0) > 0 ? "No content reads this table: candidate for Basic/Auxiliary (data lake) tier or a DCR filter."
        : EnabledRuleCount == 0 && References.Count > 0 ? $"Only hunting/workbook/parser use ({References.Count}); no enabled analytics rule needs the Analytics plan."
        : "";
}

/// <summary>Raw usage of one table over <see cref="DependencySnapshot.UsageDays"/>: total MB, billable MB, last Usage record.</summary>
public sealed record TableVolume(double Mb, double BillableMb, DateTimeOffset? Last);

/// <summary>A partial-failure tolerant read of everything <see cref="DependencyIndex"/> needs, with the index built from it.</summary>
public sealed class DependencySnapshot
{
    public int UsageDays { get; set; }
    public List<AnalyticRuleDefinition> Rules { get; set; } = []; public List<HuntingQueryDefinition> Hunts { get; set; } = [];
    public List<KqlParserDefinition> Parsers { get; set; } = []; public List<WorkbookDefinition> Workbooks { get; set; } = [];
    public List<TableInfo> Tables { get; set; } = [];
    public Dictionary<string, TableVolume> Usage { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<TableUsage> Index { get; set; } = [];
    /// <summary>False when the read failed: absence from the list is then not evidence.</summary>
    public bool RulesKnown { get; set; } public bool TablesKnown { get; set; } public bool UsageKnown { get; set; }
    public List<string> Warnings { get; set; } = [];
}

/// <summary>
/// Cross-content dependency index: which analytic rules, hunting queries, parsers (functions), workbooks and playbooks read which tables.
/// Parser calls are resolved one level (a rule calling <c>MyParser()</c> depends on MyParser's tables), which is what makes
/// "what breaks if I move/rename this table" answerable.
/// </summary>
public static class DependencyIndex
{
    public static async Task<List<TableUsage>> BuildAsync(ISentinelClient client, int usageDays = 30, bool includeWorkbooks = true, CancellationToken ct = default)
    {
        var rules = await client.ListAnalyticRulesAsync(ct);
        var hunts = await client.ListHuntingQueriesAsync(ct);
        var parsers = await client.ListParsersAsync(ct);
        var workbooks = includeWorkbooks ? await client.ListWorkbooksAsync(ct) : [];
        List<TableInfo> tables = [];
        try { tables = await client.ListTablesAsync(ct); } catch (Exception ex) when (ex is not OperationCanceledException) { }
        var usage = new Dictionary<string, (double Mb, DateTimeOffset? Last)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var u = await client.QueryLogsAsync($"Usage | where TimeGenerated > ago({usageDays}d) | summarize Mb = sum(Quantity), Last = max(TimeGenerated) by DataType", TimeSpan.FromDays(usageDays + 1), ct);
            foreach (var row in u.Rows)
                if (row.GetValueOrDefault("DataType") is { Length: > 0 } dt)
                    usage[dt] = (double.TryParse(row.GetValueOrDefault("Mb"), System.Globalization.CultureInfo.InvariantCulture, out var mb) ? mb / usageDays : 0, DateTimeOffset.TryParse(row.GetValueOrDefault("Last"), out var l) ? l : null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { }
        return Build(rules, hunts, parsers, workbooks, tables, usage);
    }

    /// <summary>Usage query behind <see cref="SnapshotAsync"/>. Usage.Quantity is MB and IsBillable a bool (https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage).</summary>
    internal static string SnapshotUsageQuery(int days) =>
        $"Usage | where TimeGenerated > ago({days}d) | summarize Mb = sum(Quantity), BillableMb = sumif(Quantity, IsBillable == true), Last = max(TimeGenerated) by DataType";

    /// <summary>
    /// Same index as <see cref="BuildAsync"/>, plus the raw inputs, and it never throws on a failed read (permission gaps, throttling):
    /// each failure becomes a warning and the matching <c>*Known</c> flag stays false so callers never draw conclusions from missing evidence.
    /// Used by the ingestion watchdog, the value ledger and the fleet dashboard.
    /// </summary>
    public static async Task<DependencySnapshot> SnapshotAsync(ISentinelClient client, int usageDays = 30, bool includeWorkbooks = true, CancellationToken ct = default)
    {
        var s = new DependencySnapshot { UsageDays = usageDays };
        async Task<List<T>> Read<T>(string label, Func<Task<List<T>>> f, Action? onOk = null)
        {
            try { var r = await f(); onOk?.Invoke(); return r; }
            catch (Exception ex) when (ex is not OperationCanceledException) { s.Warnings.Add($"{label}: {ex.Message.Split('\n')[0]}"); return []; }
        }
        s.Rules = await Read("analytic rules", () => client.ListAnalyticRulesAsync(ct), () => s.RulesKnown = true);
        s.Hunts = await Read("hunting queries", () => client.ListHuntingQueriesAsync(ct));
        s.Parsers = await Read("parsers", () => client.ListParsersAsync(ct));
        s.Workbooks = includeWorkbooks ? await Read("workbooks", () => client.ListWorkbooksAsync(ct)) : [];
        s.Tables = await Read("workspace tables", () => client.ListTablesAsync(ct));
        s.TablesKnown = s.Tables.Count > 0;
        try
        {
            var u = await client.QueryLogsAsync(SnapshotUsageQuery(usageDays), TimeSpan.FromDays(usageDays + 1), ct);
            foreach (var row in u.Rows)
                if (row.GetValueOrDefault("DataType") is { Length: > 0 } dt)
                    s.Usage[dt] = new(Num(row.GetValueOrDefault("Mb")), row.ContainsKey("BillableMb") ? Num(row.GetValueOrDefault("BillableMb")) : Num(row.GetValueOrDefault("Mb")),
                        DateTimeOffset.TryParse(row.GetValueOrDefault("Last"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var l) ? l : null);
            s.UsageKnown = true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { s.Warnings.Add($"Usage table: {ex.Message.Split('\n')[0]}"); }
        s.Index = Build(s.Rules, s.Hunts, s.Parsers, s.Workbooks, s.Tables, s.Usage.ToDictionary(kv => kv.Key, kv => (kv.Value.Mb / Math.Max(1, usageDays), kv.Value.Last), StringComparer.OrdinalIgnoreCase));
        return s;
    }

    private static double Num(string? s) => double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : 0;

    internal static List<TableUsage> Build(List<AnalyticRuleDefinition> rules, List<HuntingQueryDefinition> hunts, List<KqlParserDefinition> parsers, List<WorkbookDefinition> workbooks,
        List<TableInfo> tables, Dictionary<string, (double Mb, DateTimeOffset? Last)> usage)
    {
        var tableInfo = tables.ToDictionary(t => t.Name, StringComparer.OrdinalIgnoreCase);
        var parserTables = parsers.Where(p => !string.IsNullOrWhiteSpace(p.FunctionAlias))
            .GroupBy(p => p.FunctionAlias, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)KqlDependencyExtractor.Extract(g.First().Query).Tables, StringComparer.OrdinalIgnoreCase);
        var index = new Dictionary<string, TableUsage>(StringComparer.OrdinalIgnoreCase);
        TableUsage Get(string t) => index.TryGetValue(t, out var u) ? u : index[t] = new() { Table = t };

        void AddQuery(string? query, ContentReference reference)
        {
            var deps = KqlDependencyExtractor.Extract(query);
            var direct = deps.Tables.Where(t => !parserTables.ContainsKey(t));
            var viaParsers = deps.Functions.Concat(deps.Tables).Where(parserTables.ContainsKey).SelectMany(f => parserTables[f]);
            foreach (var t in direct.Concat(viaParsers).Distinct(StringComparer.OrdinalIgnoreCase)) Get(t).References.Add(reference);
        }

        foreach (var r in rules) AddQuery(r.Query, new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, r.Enabled, r.SourcePath));
        foreach (var h in hunts) AddQuery(h.Query, new("HuntingQuery", h.ResolveSearchId(), h.DisplayName, true, h.SourcePath));
        foreach (var p in parsers) foreach (var t in parserTables.GetValueOrDefault(p.FunctionAlias) ?? []) Get(t).References.Add(new("Parser", p.ResolveSearchId(), p.FunctionAlias, true, p.SourcePath));
        foreach (var wb in workbooks) foreach (var q in WorkbookQueries(wb.SerializedData)) AddQuery(q, new("Workbook", wb.ResolveWorkbookId(), wb.DisplayName, true, wb.SourcePath));

        foreach (var t in tables.Where(t => usage.ContainsKey(t.Name) || t.LegacyIngestion())) Get(t.Name);
        foreach (var u in index.Values)
        {
            u.References = u.References.DistinctBy(r => (r.ContentType, r.Id)).ToList();
            if (tableInfo.TryGetValue(u.Table, out var ti)) { u.Exists = true; u.Plan = ti.Plan; u.SubType = ti.SubType; }
            else u.Exists = tables.Count == 0; // no table list => unknown, do not claim missing
            if (usage.TryGetValue(u.Table, out var us)) { u.MbPerDay = Math.Round(us.Mb, 2); u.LastSeen = us.Last; u.Exists = true; }
        }
        return index.Values.OrderByDescending(u => u.MbPerDay ?? 0).ThenBy(u => u.Table, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Extracts KQL from a workbook's serializedData (every "query" string in the item tree).</summary>
    public static IEnumerable<string> WorkbookQueries(string? serializedData)
    {
        JsonNode? root;
        try { root = JsonNode.Parse(serializedData ?? "{}"); } catch { yield break; }
        var stack = new Stack<JsonNode?>(); stack.Push(root);
        while (stack.Count > 0)
            switch (stack.Pop())
            {
                case JsonObject o:
                    foreach (var (k, v) in o)
                        if (k.Equals("query", StringComparison.OrdinalIgnoreCase) && v is JsonValue jv && jv.TryGetValue<string>(out var q) && !string.IsNullOrWhiteSpace(q)) yield return q;
                        else stack.Push(v);
                    break;
                case JsonArray a: foreach (var v in a) stack.Push(v); break;
            }
    }

    private static bool LegacyIngestion(this TableInfo t) => t.IsClassicCustomLog;
}
