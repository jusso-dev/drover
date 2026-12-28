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

/// <summary>
/// Cross-content dependency index: which analytic rules, hunting queries, parsers (functions), workbooks and playbooks read which tables.
/// Parser calls are resolved one level (a rule calling <c>MyParser()</c> depends on MyParser's tables), which is what makes
/// "what breaks if I move/rename this table" answerable.
/// </summary>
public static class DependencyIndex
{
    public static async Task<List<TableUsage>> BuildAsync(ISentinelClient client, int usageDays = 30, bool includeWorkbooks = true, CancellationToken ct = default, List<string>? warnings = null)
    {
        usageDays = Math.Max(1, usageDays);
        var rules = await client.ListAnalyticRulesAsync(ct);
        var hunts = await client.ListHuntingQueriesAsync(ct);
        var parsers = await client.ListParsersAsync(ct);
        var workbooks = includeWorkbooks ? await client.ListWorkbooksAsync(ct) : [];
        List<TableInfo> tables = [];
        try { tables = await client.ListTablesAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { warnings?.Add($"Workspace table list unavailable, so missing tables are not reported: {ex.Message.Split('\n')[0]}"); }
        var usage = new Dictionary<string, (double Mb, DateTimeOffset? Last)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var u = await client.QueryLogsAsync($"Usage | where TimeGenerated > ago({usageDays}d) | summarize Mb = sum(Quantity), Last = max(TimeGenerated) by DataType", TimeSpan.FromDays(usageDays + 1), ct);
            foreach (var row in u.Rows)
                if (row.GetValueOrDefault("DataType") is { Length: > 0 } dt)
                    usage[dt] = (double.TryParse(row.GetValueOrDefault("Mb"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var mb) && double.IsFinite(mb) ? mb / usageDays : 0, DateTimeOffset.TryParse(row.GetValueOrDefault("Last"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var l) ? l : null);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { warnings?.Add($"Table volumes unavailable: {ex.Message.Split('\n')[0]}"); }
        return Build(rules, hunts, parsers, workbooks, tables, usage);
    }

    internal static List<TableUsage> Build(List<AnalyticRuleDefinition> rules, List<HuntingQueryDefinition> hunts, List<KqlParserDefinition> parsers, List<WorkbookDefinition> workbooks,
        List<TableInfo> tables, Dictionary<string, (double Mb, DateTimeOffset? Last)> usage)
    {
        var tableInfo = new Dictionary<string, TableInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in tables) tableInfo[t.Name] = t;
        var parserRawDeps = parsers.Where(p => !string.IsNullOrWhiteSpace(p.FunctionAlias))
            .GroupBy(p => p.FunctionAlias, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => KqlDependencyExtractor.Extract(g.First().Query), StringComparer.OrdinalIgnoreCase);

        // Tables this workspace is asked for: not ones read from another workspace, nor built-in ASIM parsers called by bare name.
        // A union wildcard (Security*) counts as every table it matches.
        IEnumerable<string> LocalTables(KqlDependencies deps)
        {
            foreach (var t in deps.Tables)
            {
                if (deps.RemoteOnlyTables.Contains(t, StringComparer.OrdinalIgnoreCase)
                    || (!parserRawDeps.ContainsKey(t) && (t.StartsWith("_ASim_", StringComparison.OrdinalIgnoreCase) || t.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase)))) continue;
                var matched = t.EndsWith('*') ? tables.Where(k => k.Name.StartsWith(t[..^1], StringComparison.Ordinal)).Select(k => k.Name).ToList() : [];
                if (matched.Count == 0) yield return t; else foreach (var m in matched) yield return m;
            }
        }
        static IEnumerable<string> LocalFunctions(KqlDependencies deps) => deps.Functions.Except(deps.RemoteOnlyFunctions, StringComparer.OrdinalIgnoreCase);

        // Transitive, cycle-safe resolution so nested ASIM/custom parsers (Rule -> Wrapper -> LeafParser -> Table) resolve to real tables.
        var parserTables = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var alias in parserRawDeps.Keys)
        {
            var resolved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { alias };
            var queue = new Queue<string>();
            queue.Enqueue(alias);
            while (queue.Count > 0)
            {
                var cur = queue.Dequeue();
                if (!parserRawDeps.TryGetValue(cur, out var pDeps)) continue;
                foreach (var fn in LocalFunctions(pDeps))
                    if (parserRawDeps.ContainsKey(fn) && visited.Add(fn)) queue.Enqueue(fn);
                foreach (var tbl in LocalTables(pDeps))
                {
                    if (parserRawDeps.ContainsKey(tbl))
                    {
                        if (visited.Add(tbl)) queue.Enqueue(tbl);
                    }
                    else resolved.Add(tbl);
                }
            }
            parserTables[alias] = resolved.ToList();
        }

        var index = new Dictionary<string, TableUsage>(StringComparer.OrdinalIgnoreCase);
        TableUsage Get(string t) => index.TryGetValue(t, out var u) ? u : index[t] = new() { Table = t };

        void AddQuery(string? query, ContentReference reference)
        {
            var deps = KqlDependencyExtractor.Extract(query);
            var local = LocalTables(deps).ToList();
            var direct = local.Where(t => !parserTables.ContainsKey(t));
            var viaParsers = LocalFunctions(deps).Concat(local).Where(parserTables.ContainsKey).SelectMany(f => parserTables[f]);
            foreach (var t in direct.Concat(viaParsers).Distinct(StringComparer.OrdinalIgnoreCase)) Get(t).References.Add(reference);
        }

        foreach (var r in rules) AddQuery(r.Query, new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, r.Enabled, r.SourcePath));
        foreach (var h in hunts) AddQuery(h.Query, new("HuntingQuery", h.ResolveSearchId(), h.DisplayName, true, h.SourcePath));
        foreach (var p in parsers) foreach (var t in parserTables.GetValueOrDefault(p.FunctionAlias) ?? []) Get(t).References.Add(new("Parser", p.ResolveSearchId(), p.FunctionAlias, true, p.SourcePath));
        foreach (var wb in workbooks) foreach (var q in WorkbookQueries(wb.SerializedData)) AddQuery(q, new("Workbook", wb.ResolveWorkbookId(), wb.DisplayName, true, wb.SourcePath));

        foreach (var t in tables.Where(t => usage.ContainsKey(t.Name) || t.LegacyIngestion())) Get(t.Name);
        foreach (var t in usage.Keys) Get(t);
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
        if (string.IsNullOrWhiteSpace(serializedData)) yield break;
        JsonNode? root;
        try { root = JsonNode.Parse(serializedData); } catch { yield break; }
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
