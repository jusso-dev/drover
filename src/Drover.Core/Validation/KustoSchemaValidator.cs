using System.Text.Json;
using System.Text.RegularExpressions;
using Drover.Core.Models;
using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

public static partial class KustoSchemaValidator
{
    private static readonly JsonSerializerOptions SchemaJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public static void SaveSchemaCache(WorkspaceSchemaCache cache, string path)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(full, JsonSerializer.Serialize(cache, SchemaJsonOptions));
    }

    public static WorkspaceSchemaCache LoadSchemaCache(string path)
    {
        var json = File.ReadAllText(path);
        return JsonSerializer.Deserialize<WorkspaceSchemaCache>(json, SchemaJsonOptions)
            ?? throw new InvalidOperationException($"Failed to parse workspace schema cache '{path}'.");
    }

    public static GlobalState BuildGlobalState(WorkspaceSchemaCache schemaCache)
    {
        var tables = new List<TableSymbol>();
        foreach (var t in schemaCache.Tables)
        {
            var cols = t.Columns
                .Select(c => new ColumnSymbol(c.Name, MapKustoType(c.Type)))
                .ToArray();
            tables.Add(new TableSymbol(t.Name, cols));
        }

        // Register Sentinel helper functions commonly used in KQL rules (_GetWatchlist)
        var watchlistFn = new FunctionSymbol("_GetWatchlist", ScalarTypes.Dynamic, new Parameter("alias", ScalarTypes.String));

        var db = new DatabaseSymbol(
            string.IsNullOrWhiteSpace(schemaCache.WorkspaceName) ? "Sentinel" : schemaCache.WorkspaceName,
            tables.Cast<Symbol>().Concat([watchlistFn]).ToArray());

        return GlobalState.Default.WithDatabase(db);
    }

    public static void ValidateKql(
        string query,
        string resourceType,
        string resourceName,
        string? sourcePath,
        ValidationReport report,
        WorkspaceSchemaCache? schemaCache = null,
        List<EntityMappingDefinition>? entityMappings = null)
    {
        if (string.IsNullOrWhiteSpace(query)) return;

        // 1. Official Microsoft.Azure.Kusto.Language syntax parsing
        var parsed = KustoCode.Parse(query);
        var syntaxDiags = parsed.GetSyntaxDiagnostics();
        foreach (var d in syntaxDiags)
        {
            var code = ClassifySyntaxCode(d.Message);
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error,
                code,
                resourceType,
                resourceName,
                $"KQL syntax error (pos {d.Start}): {d.Message}",
                sourcePath));
        }

        // 2. RE2 compatibility validation for `matches regex` expressions (KQL uses RE2, not PCRE)
        ValidateRe2Regexes(parsed.Syntax, resourceType, resourceName, sourcePath, report);

        // 3. Semantic analysis when workspace table schema cache is supplied
        if (schemaCache is not null && schemaCache.Tables.Count > 0 && syntaxDiags.Count == 0)
        {
            var globals = BuildGlobalState(schemaCache);
            var analyzed = KustoCode.ParseAndAnalyze(query, globals);
            var semDiags = analyzed.GetDiagnostics();

            foreach (var d in semDiags)
            {
                // Ignore Sentinel-only built-in functions not in default Kusto GlobalState (e.g., _GetWatchlist, ipv4_is_in_range, parse_json edge cases)
                if (d.Message.Contains("_GetWatchlist", StringComparison.OrdinalIgnoreCase) ||
                    d.Message.Contains("isfuzzy", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var severity = d.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase)
                    ? ValidationSeverity.Error
                    : ValidationSeverity.Warning;

                report.Issues.Add(new ValidationIssue(
                    severity,
                    "DR-KQL-006",
                    resourceType,
                    resourceName,
                    $"KQL semantic error (pos {d.Start}): {d.Message}",
                    sourcePath));
            }

            // Sentinel Log Analytics rejects int/long == string comparisons even when Kusto.Language allows loose equality
            foreach (var eq in analyzed.Syntax.GetDescendants<BinaryExpression>())
            {
                if (eq.Kind is not (SyntaxKind.EqualExpression or SyntaxKind.NotEqualExpression)) continue;
                var lt = eq.Left.ResultType;
                var rt = eq.Right.ResultType;
                var isNumStrMismatch =
                    ((lt == ScalarTypes.Int || lt == ScalarTypes.Long || lt == ScalarTypes.Real) && rt == ScalarTypes.String) ||
                    (lt == ScalarTypes.String && (rt == ScalarTypes.Int || rt == ScalarTypes.Long || rt == ScalarTypes.Real));
                if (isNumStrMismatch)
                {
                    report.Issues.Add(new ValidationIssue(
                        ValidationSeverity.Error,
                        "DR-KQL-006",
                        resourceType,
                        resourceName,
                        $"KQL type mismatch (pos {eq.TextStart}): cannot compare '{lt?.Name}' and '{rt?.Name}' with '{eq.Operator.Text}'.",
                        sourcePath));
                }
            }

            // Verify entityMappings column names exist in query output table schema
            if (entityMappings is { Count: > 0 } && analyzed.ResultType is TableSymbol resultTable && resultTable.Columns.Count > 0)
            {
                var outCols = resultTable.Columns
                    .Select(c => c.Name)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (var em in entityMappings)
                {
                    foreach (var fm in em.FieldMappings)
                    {
                        if (!string.IsNullOrWhiteSpace(fm.ColumnName) && !outCols.Contains(fm.ColumnName))
                        {
                            report.Issues.Add(new ValidationIssue(
                                ValidationSeverity.Error,
                                "DR-KQL-007",
                                resourceType,
                                resourceName,
                                $"EntityMapping '{em.EntityType}.{fm.Identifier}' references column '{fm.ColumnName}', which is not present in the KQL query output schema.",
                                sourcePath));
                        }
                    }
                }
            }
        }

        // 4. Performance anti-pattern: broad `search *`
        if (SearchStarRegex().IsMatch(query))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning,
                "DR-KQL-004",
                resourceType,
                resourceName,
                "Query uses broad 'search *' which can hurt Sentinel performance and billing. Prefer scoping to explicit tables.",
                sourcePath));
        }
    }

    private static string ClassifySyntaxCode(string message)
    {
        if (message.Contains("unterminated", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("string", StringComparison.OrdinalIgnoreCase))
            return "DR-KQL-001";
        if (message.Contains(')') || message.Contains('(') || message.Contains("parenthes", StringComparison.OrdinalIgnoreCase))
            return "DR-KQL-002";
        if (message.Contains(']') || message.Contains('[') || message.Contains("bracket", StringComparison.OrdinalIgnoreCase))
            return "DR-KQL-003";
        return "DR-KQL-005";
    }

    private static void ValidateRe2Regexes(
        SyntaxNode root,
        string resourceType,
        string resourceName,
        string? sourcePath,
        ValidationReport report)
    {
        foreach (var bin in root.GetDescendants<BinaryExpression>())
        {
            if (bin.Kind != SyntaxKind.MatchesRegexExpression) continue;
            if (bin.Right is not LiteralExpression lit) continue;

            var pattern = lit.LiteralValue as string;
            if (string.IsNullOrWhiteSpace(pattern)) continue;

            var re2Error = CheckRe2Compatibility(pattern);
            if (re2Error is not null)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error,
                    "DR-KQL-008",
                    resourceType,
                    resourceName,
                    $"KQL 'matches regex' pattern is incompatible with RE2: {re2Error}",
                    sourcePath));
            }
        }
    }

    public static string? CheckRe2Compatibility(string pattern)
    {
        // Detect PCRE lookahead/lookbehind: (?=, (?!, (?<=, (?<!
        if (PcreLookaroundRegex().IsMatch(pattern))
        {
            return $"contains unsupported PCRE lookaround (?= / (?! / (?<= / (?<! in '{Truncate(pattern, 80)}').";
        }

        // Detect PCRE atomic groups (?>...) or conditional (?(...)
        if (pattern.Contains("(?>", StringComparison.Ordinal) || pattern.Contains("(?(", StringComparison.Ordinal))
        {
            return $"contains unsupported PCRE atomic/conditional group in '{Truncate(pattern, 80)}'.";
        }

        // Detect PCRE backreferences \1 through \9 (outside escaped backslash \\1)
        if (PcreBackrefRegex().IsMatch(pattern))
        {
            return $"contains unsupported PCRE backreference (\\1-\\9) in '{Truncate(pattern, 80)}'.";
        }

        // Detect possessive quantifiers (*+, ++, ?+, }+)
        if (PcrePossessiveRegex().IsMatch(pattern))
        {
            return $"contains unsupported PCRE possessive quantifier in '{Truncate(pattern, 80)}'.";
        }

        // Also ensure basic regex syntax compiles at all
        try
        {
            _ = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(200));
        }
        catch (ArgumentException ex)
        {
            return $"invalid regex syntax: {ex.Message}";
        }

        return null;
    }

    private static ScalarSymbol MapKustoType(string logAnalyticsType) =>
        logAnalyticsType.Trim().ToLowerInvariant() switch
        {
            "int" or "int32" => ScalarTypes.Int,
            "long" or "int64" => ScalarTypes.Long,
            "real" or "double" or "float" => ScalarTypes.Real,
            "bool" or "boolean" => ScalarTypes.Bool,
            "datetime" or "date" => ScalarTypes.DateTime,
            "timespan" => ScalarTypes.TimeSpan,
            "guid" or "uniqueidentifier" => ScalarTypes.Guid,
            "dynamic" or "object" => ScalarTypes.Dynamic,
            "decimal" => ScalarTypes.Decimal,
            _ => ScalarTypes.String
        };

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "...";

    [GeneratedRegex(@"\bsearch\s+\*", RegexOptions.IgnoreCase)]
    private static partial Regex SearchStarRegex();

    [GeneratedRegex(@"(?<!\\)\(\?(?:[=!]|<[=!])")]
    private static partial Regex PcreLookaroundRegex();

    [GeneratedRegex(@"(?<!\\)\\[1-9]")]
    private static partial Regex PcreBackrefRegex();

    [GeneratedRegex(@"(?<!\\)(?:\*\+|\+\+|\?\+|\}\+)")]
    private static partial Regex PcrePossessiveRegex();
}
