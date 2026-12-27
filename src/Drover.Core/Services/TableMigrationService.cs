using System.Reflection;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Services;

public sealed class TableMigration
{
    private Dictionary<string, string> _columns = new(StringComparer.OrdinalIgnoreCase);
    public string From { get; set; } = ""; public string To { get; set; } = ""; public string? Retired { get; set; } public string Source { get; set; } = "";
    /// <summary><c>prelude</c>, <c>rename</c> or <c>manual</c>.</summary>
    public string Rewrite { get; set; } = "manual";
    public string? Prelude { get; set; }
    public Dictionary<string, string> Columns { get => _columns; set => _columns = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public string? Notes { get; set; }
}

public sealed class MigrationCatalog { public string ApiVersion { get; set; } = "drover-migrations/v1"; public List<TableMigration> Migrations { get; set; } = []; }

public sealed record MigrationFinding(string ContentType, string Id, string DisplayName, string? SourcePath, string LegacyTable, string? NewTable, string Kind, string Detail, string? ProposedQuery = null, List<ValidationIssue>? CompileIssues = null);

public sealed record PlaybookFinding(string ResourceId, string Name, List<string> LogTypes, string Detail);

/// <summary>
/// Finds content that still reads retired tables (catalogue entries, plus any Data-Collector-API "Classic" _CL table) and Logic App
/// playbooks that still post through the HTTP Data Collector API, and proposes compiled rewrites for catalogued tables.
/// Never writes to the workspace: rewrites are emitted as files for review.
/// </summary>
public static partial class TableMigrationService
{
    public static MigrationCatalog LoadBuiltInCatalog()
    {
        using var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Drover.Catalogs.migrations.yaml") ?? throw new InvalidOperationException("Built-in migration catalogue is missing from Drover.Core.");
        using var r = new StreamReader(s);
        return DroverInternal.YamlCamel.Deserialize<MigrationCatalog>(r.ReadToEnd()) ?? new();
    }

    /// <summary>Built-in catalogue plus optional user files; user entries replace built-ins with the same <c>from</c>.</summary>
    public static MigrationCatalog LoadCatalog(IEnumerable<string> extraFiles)
    {
        var map = new Dictionary<string, TableMigration>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in LoadBuiltInCatalog().Migrations)
            if (!string.IsNullOrWhiteSpace(m.From)) map[m.From] = m;
        foreach (var f in extraFiles)
        {
            MigrationCatalog? parsed;
            try { parsed = DroverInternal.YamlCamel.Deserialize<MigrationCatalog>(File.ReadAllText(f)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { throw new InvalidDataException($"Failed to parse table migration catalogue '{f}': {ex.Message}", ex); }
            foreach (var m in (parsed ?? new()).Migrations)
                if (!string.IsNullOrWhiteSpace(m.From)) map[m.From] = m;
        }
        return new() { Migrations = [.. map.Values.OrderBy(m => m.From, StringComparer.OrdinalIgnoreCase)] };
    }

    /// <summary>Proposed query for a catalogued migration, or null for manual ones. Prelude keeps the query body untouched.</summary>
    public static string? ProposeRewrite(string query, TableMigration m)
    {
        switch (m.Rewrite.ToLowerInvariant())
        {
            case "prelude" when !string.IsNullOrWhiteSpace(m.Prelude):
                var prelude = m.Prelude.Trim();
                if (!prelude.EndsWith(';')) prelude += ";";
                return query.Contains(prelude, StringComparison.Ordinal) ? query : $"// drover migrate-tables: {m.From} -> {m.To} ({m.Source})\n{prelude}\n{query.TrimStart()}";
            case "rename":
            {
                var replacements = new Dictionary<string, string>(StringComparer.Ordinal);
                if (!string.IsNullOrWhiteSpace(m.From)) replacements[m.From] = m.To;
                foreach (var (oldCol, newCol) in m.Columns)
                    if (!string.IsNullOrWhiteSpace(oldCol)) replacements[oldCol] = newCol;
                if (replacements.Count == 0) return query;
                return ReplaceKqlIdentifiers(query, replacements);
            }
            default: return null;
        }
    }

    private static string ReplaceKqlIdentifiers(string query, Dictionary<string, string> replacements)
    {
        try
        {
            var code = KustoCode.Parse(query);
            var edits = new List<(int Start, int End, string Replacement)>();
            for (var tok = code.Syntax.GetFirstToken(); tok is not null; tok = tok.GetNextToken())
            {
                if (tok.Kind == SyntaxKind.IdentifierToken && replacements.TryGetValue(tok.Text, out var rep))
                    edits.Add((tok.TextStart, tok.End, rep));
            }
            if (edits.Count == 0) return query;
            var sb = new System.Text.StringBuilder(query);
            for (var i = edits.Count - 1; i >= 0; i--)
            {
                var (s, e, rep) = edits[i];
                sb.Remove(s, e - s);
                sb.Insert(s, rep);
            }
            return sb.ToString();
        }
        catch
        {
            var pattern = @"\b(?:" + string.Join('|', replacements.Keys.OrderByDescending(k => k.Length).Select(Regex.Escape)) + @")\b";
            return Regex.Replace(query, pattern, match => replacements[match.Value], RegexOptions.None, TimeSpan.FromSeconds(2));
        }
    }

    public static List<MigrationFinding> ScanContent(IEnumerable<(string Type, string Id, string Name, string? Path, string? Query)> content, MigrationCatalog catalog, IReadOnlyCollection<TableInfo> tables, WorkspaceSchemaCache? schema)
    {
        var byFrom = new Dictionary<string, TableMigration>(StringComparer.OrdinalIgnoreCase);
        foreach (var m in catalog.Migrations)
            if (!string.IsNullOrWhiteSpace(m.From)) byFrom[m.From] = m;
        var classic = tables.Where(t => t.IsClassicCustomLog).Select(t => t.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var findings = new List<MigrationFinding>();
        foreach (var (type, id, name, path, query) in content)
        {
            if (string.IsNullOrWhiteSpace(query)) continue;
            foreach (var t in KqlDependencyExtractor.Extract(query).Tables)
            {
                if (byFrom.TryGetValue(t, out var m))
                {
                    var proposed = ProposeRewrite(query, m);
                    List<ValidationIssue>? issues = null;
                    if (proposed is not null)
                    {
                        var r = new ValidationReport();
                        KustoSchemaValidator.ValidateKql(proposed, type, name, path, r, schema);
                        issues = r.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                    }
                    var detail = $"Reads retired table {m.From}{(m.Retired is null ? "" : $" (retired {m.Retired})")}; replacement {m.To}. {m.Notes}".Trim();
                    findings.Add(new(type, id, name, path, m.From, m.To, proposed is null ? "manual" : m.Rewrite, detail, proposed, issues));
                }
                else if (classic.Contains(t))
                    findings.Add(new(type, id, name, path, t, null, "legacy-ingestion",
                        $"Reads {t}, a Classic custom-log table fed by the HTTP Data Collector API (support ended 14 Sep 2026). When its connector moves to CCF / Logs Ingestion API the table name and schema usually change."));
            }
        }
        return findings;
    }

    /// <summary>Workspace scan: all analytic rules, hunting queries, parsers and workbooks.</summary>
    public static async Task<List<MigrationFinding>> ScanWorkspaceAsync(ISentinelClient client, MigrationCatalog catalog, CancellationToken ct = default)
    {
        var tables = await SafeAsync(() => client.ListTablesAsync(ct), []);
        var schema = await SafeAsync<WorkspaceSchemaCache?>(async () => await client.ExportWorkspaceSchemaAsync(ct), null);
        if (schema is { Tables.Count: 0 }) schema = null;
        var content = new List<(string, string, string, string?, string?)>();
        foreach (var r in await client.ListAnalyticRulesAsync(ct)) content.Add(("AnalyticRule", r.ResolveRuleId(), r.DisplayName, r.SourcePath, r.Query));
        foreach (var h in await client.ListHuntingQueriesAsync(ct)) content.Add(("HuntingQuery", h.ResolveSearchId(), h.DisplayName, h.SourcePath, h.Query));
        foreach (var p in await client.ListParsersAsync(ct)) content.Add(("Parser", p.ResolveSearchId(), p.FunctionAlias, p.SourcePath, p.Query));
        foreach (var wb in await client.ListWorkbooksAsync(ct))
        {
            var i = 0;
            foreach (var q in DependencyIndex.WorkbookQueries(wb.SerializedData)) content.Add(("Workbook", $"{wb.ResolveWorkbookId()}#{i++}", wb.DisplayName, wb.SourcePath, q));
        }
        return ScanContent(content, catalog, tables, schema);
    }

    /// <summary>Logic Apps in the given resource groups that post to the HTTP Data Collector API (managed API <c>azureloganalyticsdatacollector</c>).</summary>
    public static async Task<List<PlaybookFinding>> ScanPlaybooksAsync(ISentinelClient client, IEnumerable<string> resourceGroupScopes, CancellationToken ct = default)
    {
        var findings = new List<PlaybookFinding>();
        foreach (var rg in resourceGroupScopes.Distinct(StringComparer.OrdinalIgnoreCase))
            foreach (var wf in await client.ListArmCollectionAsync($"{rg}/providers/Microsoft.Logic/workflows", "2019-05-01", null, ct))
            {
                var logTypes = DataCollectorLogTypes(wf["properties"]?["definition"]);
                if (logTypes.Count == 0) continue;
                var wfId = wf["id"] is JsonValue idv && idv.TryGetValue<string>(out var idStr) ? idStr : null;
                var wfName = wf["name"] is JsonValue nv && nv.TryGetValue<string>(out var nameStr) ? nameStr : null;
                var id = wfId ?? $"{rg}/providers/Microsoft.Logic/workflows/{wfName}";
                findings.Add(new(id, wfName ?? id.Split('/')[^1], logTypes,
                    $"Sends to the HTTP Data Collector API (Log-Type: {string.Join(", ", logTypes)}). Move to the Logs Ingestion API with a DCR; the target table becomes <name>_CL created as DCR-based."));
            }
        return findings;
    }

    /// <summary>Log-Type header values of every action that uses the azureloganalyticsdatacollector connection.</summary>
    public static List<string> DataCollectorLogTypes(JsonNode? definition)
    {
        var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var stack = new Stack<JsonNode?>(); stack.Push(definition);
        while (stack.Count > 0)
        {
            var n = stack.Pop();
            if (n is JsonObject o)
            {
                if (o["inputs"]?["host"]?.ToJsonString().Contains("azureloganalyticsdatacollector", StringComparison.OrdinalIgnoreCase) == true)
                {
                    string? logType = null;
                    if (o["inputs"]?["headers"] is JsonObject hdrs)
                        foreach (var (hk, hv) in hdrs)
                            if (hk.Equals("Log-Type", StringComparison.OrdinalIgnoreCase) && hv is JsonValue hjv && hjv.TryGetValue<string>(out var s) && !string.IsNullOrWhiteSpace(s))
                            { logType = s; break; }
                    result.Add(logType ?? "(unknown)");
                }
                foreach (var (_, v) in o) stack.Push(v);
            }
            else if (n is JsonArray a) foreach (var v in a) stack.Push(v);
        }
        return [.. result];
    }

    private static async Task<T> SafeAsync<T>(Func<Task<T>> f, T fallback) { try { return await f(); } catch (Exception ex) when (ex is not OperationCanceledException) { return fallback; } }
}
