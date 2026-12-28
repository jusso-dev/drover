using System.Reflection;
using System.Text.Json.Nodes;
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
    /// <summary>Old columns the new table cannot supply, which a prelude leaves empty. A finding names the ones its query uses.</summary>
    public List<string> NoEquivalent { get; set; } = [];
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
public static class TableMigrationService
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
            var entries = (parsed ?? new()).Migrations.Where(m => !string.IsNullOrWhiteSpace(m.From)).ToList();
            if (entries.Count == 0) throw new InvalidDataException($"Table migration catalogue '{f}' has no entries. Expected a 'migrations:' list where each entry has 'from' and 'to'.");
            foreach (var m in entries)
            {
                var problem = m.Rewrite?.ToLowerInvariant() switch
                {
                    "rename" when string.IsNullOrWhiteSpace(m.To) => "'rewrite: rename' needs 'to'",
                    "prelude" when string.IsNullOrWhiteSpace(m.Prelude) => "'rewrite: prelude' needs 'prelude'",
                    "rename" or "prelude" or "manual" => null,
                    _ => $"'rewrite: {m.Rewrite}' is not prelude, rename or manual"
                };
                if (problem is not null) throw new InvalidDataException($"Table migration catalogue '{f}', entry '{m.From}': {problem}.");
                map[m.From] = m;
            }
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
            case "rename" when !string.IsNullOrWhiteSpace(m.To): return RenameTableAndColumns(query, m);
            default: return null;
        }
    }

    /// <summary>
    /// Renames a table and its columns: bare names, quoted names (<c>['Old']</c>) and <c>table('Old')</c>. Other strings and comments stay
    /// as they are, and so does a property of a dynamic value (<c>Parsed.Status</c>), which is data and not a column.
    /// </summary>
    private static string RenameTableAndColumns(string query, TableMigration m)
    {
        var columns = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (from, to) in m.Columns) if (!string.IsNullOrWhiteSpace(from) && !string.IsNullOrWhiteSpace(to)) columns[from] = to;
        var edits = new List<(int Start, int End, string Text)>();
        SyntaxToken? before = null, last = null;
        for (var tok = KustoCode.Parse(query).Syntax.GetFirstToken(); tok is not null; before = last, last = tok, tok = tok.GetNextToken())
        {
            var isTableCall = tok.Parent is LiteralExpression { Parent: SeparatedElement { Parent: SyntaxList { Parent: ExpressionList { Parent: FunctionCallExpression call } } } } && call.Name.SimpleName == "table";
            var isQuotedName = tok.Parent is LiteralExpression { Parent: BracketedName };
            if (tok.Kind == SyntaxKind.StringLiteralToken ? !isTableCall && !isQuotedName : tok.Kind != SyntaxKind.IdentifierToken) continue;
            var name = tok.Kind == SyntaxKind.StringLiteralToken ? tok.ValueText : tok.Text;
            // A name before a bracket is a function
            var isProperty = (last?.Text == "." && before?.Text is not ("$left" or "$right")) || (tok.Kind == SyntaxKind.IdentifierToken && tok.GetNextToken()?.Text == "(");
            if (name == m.From) edits.Add((tok.TextStart, tok.End, tok.Kind == SyntaxKind.StringLiteralToken ? $"'{m.To}'" : m.To));
            else if (!isTableCall && !isProperty && columns.TryGetValue(name, out var to)) edits.Add((tok.TextStart, tok.End, tok.Kind == SyntaxKind.StringLiteralToken ? $"'{to}'" : to));
        }
        var sb = new System.Text.StringBuilder(query);
        for (var i = edits.Count - 1; i >= 0; i--) sb.Remove(edits[i].Start, edits[i].End - edits[i].Start).Insert(edits[i].Start, edits[i].Text);
        return sb.ToString();
    }

    /// <summary>
    /// One query with every retired table it reads replaced, and the migrations that did it. A migration that leaves the query still
    /// reading the old table (one in another workspace, say) is left out, because offering it would look like a fix.
    /// </summary>
    internal static (string? Query, List<TableMigration> Applied) ProposeRewrite(string query, IEnumerable<TableMigration> migrations)
    {
        var applied = new List<TableMigration>();
        // Renames go first, so they cannot change a prelude added for another table
        foreach (var m in migrations.OrderBy(m => m.Rewrite.Equals("prelude", StringComparison.OrdinalIgnoreCase)))
        {
            if (ProposeRewrite(query, m) is not { } next) continue;
            if (!m.From.Equals(m.To, StringComparison.OrdinalIgnoreCase) && KqlDependencyExtractor.Extract(next).Tables.Contains(m.From, StringComparer.OrdinalIgnoreCase)) continue;
            query = next; applied.Add(m);
        }
        return (applied.Count > 0 ? query : null, applied);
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
            var read = KqlDependencyExtractor.Extract(query).Tables;
            var (proposed, applied) = ProposeRewrite(query, read.Where(byFrom.ContainsKey).Select(t => byFrom[t]));
            List<ValidationIssue>? issues = null;
            if (proposed is not null)
            {
                var r = new ValidationReport();
                KustoSchemaValidator.ValidateKql(proposed, type, name, path, r, schema);
                issues = r.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
            }
            foreach (var t in read)
            {
                if (byFrom.TryGetValue(t, out var m))
                {
                    var rewritten = applied.Contains(m);
                    var byHand = rewritten || m.Rewrite.Equals("manual", StringComparison.OrdinalIgnoreCase) ? "" : " Drover could not replace every use of it here, so this one needs rewriting by hand.";
                    var detail = $"Reads retired table {m.From}{(m.Retired is null ? "" : $" (retired {m.Retired})")}; replacement {m.To}. {m.Notes}".Trim() + byHand;
                    var lost = rewritten ? (m.NoEquivalent ?? []).Where(KqlDependencyExtractor.ExtractNames(query).Contains).ToList() : [];
                    if (lost.Count > 0) detail += $" The query uses {string.Join(", ", lost)}, which {m.To} cannot supply, so the rewrite leaves {(lost.Count == 1 ? "it" : "them")} empty. Check every condition on {(lost.Count == 1 ? "it" : "them")}.";
                    findings.Add(new(type, id, name, path, m.From, m.To, rewritten ? m.Rewrite : "manual", detail, rewritten ? proposed : null, rewritten ? issues : null));
                }
                else if (classic.Contains(t))
                    findings.Add(new(type, id, name, path, t, null, "legacy-ingestion",
                        $"Reads {t}, a Classic custom-log table fed by the HTTP Data Collector API (support ended 14 Sep 2026). When its connector moves to CCF / Logs Ingestion API the table name and schema usually change."));
            }
        }
        return findings;
    }

    /// <summary>Workspace scan: all analytic rules, hunting queries, parsers and workbooks.</summary>
    public static async Task<List<MigrationFinding>> ScanWorkspaceAsync(ISentinelClient client, MigrationCatalog catalog, CancellationToken ct = default, List<string>? warnings = null)
    {
        List<TableInfo> tables = []; WorkspaceSchemaCache? schema = null;
        try { tables = await client.ListTablesAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { warnings?.Add($"Table list unavailable, so Classic custom logs are not checked: {ex.Message.Split('\n')[0]}"); }
        try { schema = await client.ExportWorkspaceSchemaAsync(ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { warnings?.Add($"Workspace schema unavailable, so rewrites are checked for syntax only: {ex.Message.Split('\n')[0]}"); }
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
    public static async Task<List<PlaybookFinding>> ScanPlaybooksAsync(ISentinelClient client, IEnumerable<string> resourceGroupScopes, CancellationToken ct = default, List<string>? warnings = null)
    {
        var findings = new List<PlaybookFinding>();
        foreach (var rg in resourceGroupScopes.Select(s => s.TrimEnd('/')).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            List<JsonObject> workflows;
            try { workflows = await client.ListArmCollectionAsync($"{rg}/providers/Microsoft.Logic/workflows", "2019-05-01", null, ct); }
            catch (Exception ex) when (warnings is not null && ex is not OperationCanceledException) { warnings.Add($"Could not read Logic Apps in '{rg.Split('/')[^1]}': {ex.Message.Split('\n')[0]}"); continue; }
            foreach (var wf in workflows)
            {
                var logTypes = DataCollectorLogTypes(wf["properties"]?["definition"], DoctorService.Connections(wf["properties"]));
                if (logTypes.Count == 0) continue;
                var wfId = wf["id"] is JsonValue idv && idv.TryGetValue<string>(out var idStr) ? idStr : null;
                var wfName = wf["name"] is JsonValue nv && nv.TryGetValue<string>(out var nameStr) ? nameStr : null;
                var id = wfId ?? $"{rg}/providers/Microsoft.Logic/workflows/{wfName}";
                findings.Add(new(id, wfName ?? id.Split('/')[^1], logTypes,
                    $"Sends to the HTTP Data Collector API (Log-Type: {string.Join(", ", logTypes)}). Move to the Logs Ingestion API with a DCR; the target table becomes <name>_CL created as DCR-based."));
            }
        }
        return findings;
    }

    /// <summary>Log-Type header values of every action that uses the azureloganalyticsdatacollector connection.</summary>
    public static List<string> DataCollectorLogTypes(JsonNode? definition, JsonObject? connections = null)
    {
        var result = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var stack = new Stack<JsonNode?>(); stack.Push(definition);
        while (stack.Count > 0)
        {
            var n = stack.Pop();
            if (n is JsonObject o)
            {
                if (DoctorService.UsesConnector(o["inputs"], connections, "azureloganalyticsdatacollector"))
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
}
