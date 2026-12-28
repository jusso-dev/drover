using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Models;
using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

public static partial class KustoSchemaValidator
{
    internal enum ColKind : byte { Other, String, Numeric }

    internal sealed class SchemaBundle
    {
        public int Tables, Cols;
        public GlobalState? State;
        public readonly WorkspaceSchemaCache Source;
        public readonly Dictionary<string, Dictionary<string, ColKind>> TableCols;
        public readonly Dictionary<string, Dictionary<string, ColKind>>.AlternateLookup<ReadOnlySpan<char>> TableSpan;

        public SchemaBundle(WorkspaceSchemaCache cache, int cols)
        {
            Source = cache; Tables = cache.Tables.Count; Cols = cols;
            TableCols = new(cache.Tables.Count, StringComparer.Ordinal);
            foreach (var t in cache.Tables)
            {
                var cm = new Dictionary<string, ColKind>(t.Columns.Count, StringComparer.Ordinal);
                foreach (var c in t.Columns) { var k = MapKustoType(c.Type); cm[c.Name] = k == ScalarTypes.String ? ColKind.String : IsNumeric(k) ? ColKind.Numeric : ColKind.Other; }
                TableCols[t.Name] = cm;
            }
            TableSpan = TableCols.GetAlternateLookup<ReadOnlySpan<char>>();
        }

        public GlobalState GetOrBuildGlobalState() { if (State is not null) return State; lock (this) return State ??= BuildGlobalState(Source); }
    }

    private static readonly ConditionalWeakTable<WorkspaceSchemaCache, SchemaBundle> StateCache = new();
    private static readonly FunctionSymbol WatchlistFn = new("_GetWatchlist", ScalarTypes.Dynamic, new Parameter("alias", ScalarTypes.String));

    /// <summary>
    /// <c>workspace('x')</c>, <c>app('x')</c> and <c>resource('x')</c> open another workspace whose schema is not known here, so any table
    /// or column behind them is accepted while the rest of the query is still checked.
    /// </summary>
    private static readonly FunctionSymbol[] RemoteScopeFns = [.. new[] { "workspace", "app", "resource" }
        .Select(n => new FunctionSymbol(n, new DatabaseSymbol(n, null, Array.Empty<Symbol>(), isOpen: true), new Parameter("identifier", ScalarTypes.String)))];

    public static void SaveSchemaCache(WorkspaceSchemaCache cache, string path) => DroverInternal.AtomicWriteAllText(path, JsonSerializer.Serialize(cache, DroverInternal.JsonIndented));
    public static WorkspaceSchemaCache LoadSchemaCache(string path)
    {
        try
        {
            var root = JsonNode.Parse(File.ReadAllText(path), new JsonNodeOptions { PropertyNameCaseInsensitive = true });
            // The PowerShell module used to write tables as { "SecurityEvent": { "Account": "string" } } rather than a list
            if (root is JsonObject o && o["Tables"] is JsonObject map)
                o["Tables"] = new JsonArray([.. map.Select(t => (JsonNode)new JsonObject
                {
                    ["Name"] = t.Key,
                    ["Columns"] = new JsonArray([.. (t.Value as JsonObject ?? []).Select(c => (JsonNode)new JsonObject { ["Name"] = c.Key, ["Type"] = c.Value?.ToString() ?? "string" })])
                })]);
            return root.Deserialize<WorkspaceSchemaCache>(DroverInternal.JsonIndented)
                ?? throw new InvalidDataException($"Failed to parse workspace schema cache '{path}': JSON root was null.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid workspace schema cache JSON '{path}': {ex.Message}", ex);
        }
    }

    public static GlobalState BuildGlobalState(WorkspaceSchemaCache schemaCache)
    {
        var syms = new Symbol[schemaCache.Tables.Count + 1 + RemoteScopeFns.Length];
        for (var i = 0; i < schemaCache.Tables.Count; i++)
        {
            var t = schemaCache.Tables[i]; var cols = new ColumnSymbol[t.Columns.Count];
            for (var c = 0; c < t.Columns.Count; c++) cols[c] = new ColumnSymbol(t.Columns[c].Name, MapKustoType(t.Columns[c].Type));
            syms[i] = new TableSymbol(t.Name, cols);
        }
        syms[schemaCache.Tables.Count] = WatchlistFn;
        RemoteScopeFns.CopyTo(syms, schemaCache.Tables.Count + 1);
        return GlobalState.Default.WithDatabase(new DatabaseSymbol(string.IsNullOrWhiteSpace(schemaCache.WorkspaceName) ? "Sentinel" : schemaCache.WorkspaceName, syms));
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static SchemaBundle? GetCachedSchema(WorkspaceSchemaCache? schemaCache)
    {
        if (schemaCache is null || schemaCache.Tables.Count == 0) return null;
        var totalCols = 0;
        for (var i = 0; i < schemaCache.Tables.Count; i++) totalCols += schemaCache.Tables[i].Columns.Count;
        lock (schemaCache)
        {
            if (StateCache.TryGetValue(schemaCache, out var cached) && cached.Tables == schemaCache.Tables.Count && cached.Cols == totalCols) return cached;
            var built = new SchemaBundle(schemaCache, totalCols);
            StateCache.AddOrUpdate(schemaCache, built);
            return built;
        }
    }

    public static void ValidateKql(string query, string resourceType, string resourceName, string? sourcePath, ValidationReport report, WorkspaceSchemaCache? schemaCache = null, List<EntityMappingDefinition>? entityMappings = null)
        => ValidateKqlWithSchema(query, resourceType, resourceName, sourcePath, report, GetCachedSchema(schemaCache), entityMappings);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static void ValidateKqlWithSchema(string query, string resourceType, string resourceName, string? sourcePath, ValidationReport report, SchemaBundle? schema, List<EntityMappingDefinition>? entityMappings = null, string? functionParameters = null)
    {
        if (string.IsNullOrWhiteSpace(query) || TryVerifySimpleLinearKql(query, schema, entityMappings)) return;

        var globals = schema?.GetOrBuildGlobalState();
        // The parameters of a function are known names inside it
        if (globals is not null && !string.IsNullOrWhiteSpace(functionParameters))
            globals = globals.WithParameters([.. AsimLinter.ParseFunctionParameters(functionParameters).Select(p => new ParameterSymbol(p.Name, p.Type.StartsWith('(') ? ParameterTable(p.Type) : MapKustoType(p.Type), null))]);
        var hasSchema = globals is not null;
        KustoCode code;
        try { code = hasSchema ? KustoCode.ParseAndAnalyze(query, globals!) : KustoCode.Parse(query); }
        catch (Exception ex)
        {
            report.Issues.Add(new(ValidationSeverity.Error, "DR-KQL-001", resourceType, resourceName, $"KQL syntax error: {ex.Message}", sourcePath));
            return;
        }
        var syntaxDiags = code.GetSyntaxDiagnostics();
        foreach (var d in syntaxDiags)
            report.Issues.Add(new(ValidationSeverity.Error, ClassifySyntaxCode(d.Message), resourceType, resourceName, $"KQL syntax error (pos {d.Start}): {d.Message}", sourcePath));

        var checkRe2 = query.Contains("regex", StringComparison.OrdinalIgnoreCase);
        var checkFnRe2 = query.Contains("extract", StringComparison.OrdinalIgnoreCase) || query.Contains("replace_regex", StringComparison.OrdinalIgnoreCase);
        if (checkRe2 || (hasSchema && syntaxDiags.Count == 0))
            foreach (var bin in code.Syntax.GetDescendants<BinaryExpression>())
            {
                if (checkRe2 && bin.Kind == SyntaxKind.MatchesRegexExpression && bin.Right is LiteralExpression { LiteralValue: string pat } && !string.IsNullOrWhiteSpace(pat) && CheckRe2Compatibility(pat) is { } err)
                    report.Issues.Add(new(ValidationSeverity.Error, "DR-KQL-008", resourceType, resourceName, $"KQL 'matches regex' pattern is incompatible with RE2: {err}", sourcePath));
                else if (hasSchema && syntaxDiags.Count == 0 && bin.Kind is SyntaxKind.EqualExpression or SyntaxKind.NotEqualExpression)
                {
                    var (lt, rt) = (bin.Left.ResultType, bin.Right.ResultType);
                    if ((IsNumeric(lt) && rt == ScalarTypes.String) || (lt == ScalarTypes.String && IsNumeric(rt)))
                        report.Issues.Add(new(ValidationSeverity.Error, "DR-KQL-006", resourceType, resourceName, $"KQL type mismatch (pos {bin.TextStart}): cannot compare '{lt?.Name}' and '{rt?.Name}' with '{bin.Operator.Text}'.", sourcePath));
                }
            }
        if (checkFnRe2)
            foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
            {
                var fnName = call.Name.SimpleName;
                var argIdx = fnName.Equals("extract", StringComparison.OrdinalIgnoreCase) || fnName.Equals("extract_all", StringComparison.OrdinalIgnoreCase) ? 0
                    : fnName.Equals("replace_regex", StringComparison.OrdinalIgnoreCase) ? 1 : -1;
                if (argIdx >= 0 && call.ArgumentList.Expressions.Count > argIdx &&
                    call.ArgumentList.Expressions[argIdx].Element is LiteralExpression { LiteralValue: string fnPat } &&
                    !string.IsNullOrWhiteSpace(fnPat) && CheckRe2Compatibility(fnPat) is { } fnErr)
                {
                    report.Issues.Add(new(ValidationSeverity.Error, "DR-KQL-008", resourceType, resourceName, $"KQL '{fnName}()' regex pattern is incompatible with RE2: {fnErr}", sourcePath));
                }
            }

        if (hasSchema && syntaxDiags.Count == 0)
        {
            foreach (var d in code.GetDiagnostics())
            {
                if (d.Message.Contains("_GetWatchlist", StringComparison.OrdinalIgnoreCase) || d.Message.Contains("isfuzzy", StringComparison.OrdinalIgnoreCase)) continue;
                report.Issues.Add(new(d.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase) ? ValidationSeverity.Error : ValidationSeverity.Warning, "DR-KQL-006", resourceType, resourceName, $"KQL semantic error (pos {d.Start}): {d.Message}", sourcePath));
            }
            if (entityMappings is { Count: > 0 } && code.ResultType is TableSymbol rt && rt.Columns.Count > 0)
            {
                var outCols = new HashSet<string>(rt.Columns.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var c in rt.Columns) outCols.Add(c.Name);
                foreach (var em in entityMappings)
                    foreach (var fm in em.FieldMappings)
                        if (!string.IsNullOrWhiteSpace(fm.ColumnName) && !outCols.Contains(fm.ColumnName))
                            report.Issues.Add(new(ValidationSeverity.Error, "DR-KQL-007", resourceType, resourceName, $"EntityMapping '{em.EntityType}.{fm.Identifier}' references column '{fm.ColumnName}', which is not present in the KQL query output schema.", sourcePath));
            }
        }
        if (query.Contains("search", StringComparison.OrdinalIgnoreCase) && HasUnscopedSearchStar(code.Syntax))
            report.Issues.Add(new(ValidationSeverity.Warning, "DR-KQL-004", resourceType, resourceName, "Query uses broad 'search *' which can hurt Sentinel performance and billing. Prefer scoping to explicit tables.", sourcePath));
    }

    // Zero-allocation sound verifier for clean linear KQL pipelines: Table (| where ... | project ... | take/limit N)*
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool TryVerifySimpleLinearKql(string query, SchemaBundle? schema, List<EntityMappingDefinition>? entityMappings)
    {
        var s = query.AsSpan(); var i = 0;
        SkipWs(s, ref i);
        if (i >= s.Length || !ReadIdent(s, ref i, out var tableName) || IsReservedHead(tableName)) return false;

        Dictionary<string, ColKind>? cols = null;
        if (schema is not null && !schema.TableSpan.TryGetValue(tableName, out cols)) return false;
        var colLookup = cols?.GetAlternateLookup<ReadOnlySpan<char>>();

        // Track projected columns as (start, len) slices on the stack — zero heap allocations!
        Span<int> projStarts = stackalloc int[32]; Span<int> projLens = stackalloc int[32];
        Span<int> nextS = stackalloc int[32]; Span<int> nextL = stackalloc int[32];
        var projCount = -1; // -1 means all table columns are still active

        while (true)
        {
            SkipWs(s, ref i);
            if (i >= s.Length) break;
            if (s[i++] != '|') return false;
            SkipWs(s, ref i);
            if (!ReadIdent(s, ref i, out var op)) return false;

            if (op.Equals("where", StringComparison.Ordinal))
            {
                if (!ParseBoolExpr(s, ref i, colLookup, projStarts, projLens, projCount)) return false;
            }
            else if (op.Equals("project", StringComparison.Ordinal))
            {
                var nextC = 0;
                while (true)
                {
                    SkipWs(s, ref i);
                    if (nextC > 0) { if (i >= s.Length || s[i] != ',') break; i++; SkipWs(s, ref i); }
                    var cStart = i;
                    if (!ReadIdent(s, ref i, out var col)) return false;
                    if (colLookup is not null && (!colLookup.Value.TryGetValue(col, out _) || (projCount >= 0 && !InProjected(s, projStarts, projLens, projCount, col)))) return false;
                    SkipWs(s, ref i);
                    if (i < s.Length && s[i] == '=') return false;
                    if (nextC >= nextS.Length) return false;
                    nextS[nextC] = cStart; nextL[nextC] = col.Length; nextC++;
                }
                if (nextC == 0) return false;
                nextS[..nextC].CopyTo(projStarts); nextL[..nextC].CopyTo(projLens); projCount = nextC;
            }
            else if (op.Equals("take", StringComparison.Ordinal) || op.Equals("limit", StringComparison.Ordinal)) { SkipWs(s, ref i); if (!ReadInt(s, ref i)) return false; }
            else return false;
        }

        if (schema is not null && entityMappings is { Count: > 0 })
            foreach (var em in entityMappings)
                foreach (var fm in em.FieldMappings)
                {
                    if (string.IsNullOrWhiteSpace(fm.ColumnName)) continue;
                    if (projCount >= 0 ? !InProjected(s, projStarts, projLens, projCount, fm.ColumnName) : !ContainsCI(cols!, fm.ColumnName)) return false;
                }
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool InProjected(ReadOnlySpan<char> src, ReadOnlySpan<int> starts, ReadOnlySpan<int> lens, int count, ReadOnlySpan<char> col)
    {
        for (var k = 0; k < count; k++) if (src.Slice(starts[k], lens[k]).Equals(col, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool ParseBoolExpr(ReadOnlySpan<char> s, ref int i, Dictionary<string, ColKind>.AlternateLookup<ReadOnlySpan<char>>? cols, ReadOnlySpan<int> ps, ReadOnlySpan<int> pl, int pc, int depth = 0)
    {
        if (depth > 64) return false;
        if (!ParseAtom(s, ref i, cols, ps, pl, pc, depth + 1)) return false;
        while (true)
        {
            var save = i; SkipWs(s, ref i);
            if (!ReadIdent(s, ref i, out var kw) || (!kw.Equals("and", StringComparison.Ordinal) && !kw.Equals("or", StringComparison.Ordinal))) { i = save; return true; }
            if (!ParseAtom(s, ref i, cols, ps, pl, pc, depth + 1)) return false;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool ParseAtom(ReadOnlySpan<char> s, ref int i, Dictionary<string, ColKind>.AlternateLookup<ReadOnlySpan<char>>? cols, ReadOnlySpan<int> ps, ReadOnlySpan<int> pl, int pc, int depth = 0)
    {
        if (depth > 64) return false;
        SkipWs(s, ref i);
        if (i >= s.Length) return false;
        if (s[i] == '(') { i++; if (!ParseBoolExpr(s, ref i, cols, ps, pl, pc, depth + 1)) return false; SkipWs(s, ref i); return i < s.Length && s[i++] == ')'; }
        if (!ReadIdent(s, ref i, out var lhs)) return false;
        if (lhs.Equals("not", StringComparison.Ordinal)) { SkipWs(s, ref i); if (i >= s.Length || s[i++] != '(' || !ParseBoolExpr(s, ref i, cols, ps, pl, pc, depth + 1)) return false; SkipWs(s, ref i); return i < s.Length && s[i++] == ')'; }
        if (lhs.Equals("isempty", StringComparison.Ordinal) || lhs.Equals("isnotempty", StringComparison.Ordinal))
        {
            SkipWs(s, ref i); if (i >= s.Length || s[i++] != '(') return false;
            SkipWs(s, ref i); if (!ReadIdent(s, ref i, out var arg)) return false;
            if (cols is not null && (!cols.Value.TryGetValue(arg, out _) || (pc >= 0 && !InProjected(s, ps, pl, pc, arg)))) return false;
            SkipWs(s, ref i); return i < s.Length && s[i++] == ')';
        }
        ColKind lhsKind = ColKind.Other;
        if (cols is not null && (!cols.Value.TryGetValue(lhs, out lhsKind) || (pc >= 0 && !InProjected(s, ps, pl, pc, lhs)))) return false;
        SkipWs(s, ref i);
        if (i >= s.Length) return false;

        bool isEq = false, isStr = false, isIn = false;
        if (i + 1 < s.Length && s[i] is '=' or '!' or '<' or '>' && s[i + 1] is '=' or '~') { isEq = s[i + 1] == '=' && s[i] is '=' or '!'; isStr = s[i + 1] == '~'; i += 2; }
        else if (s[i] is '<' or '>') i++;
        else
        {
            if (s[i] == '!') i++;
            if (!ReadIdent(s, ref i, out var op)) return false;
            if (op.Equals("in", StringComparison.Ordinal)) { if (i < s.Length && s[i] == '~') i++; isIn = true; }
            else if (op.Equals("contains", StringComparison.Ordinal) || op.Equals("contains_cs", StringComparison.Ordinal) || op.Equals("has", StringComparison.Ordinal) || op.Equals("has_cs", StringComparison.Ordinal) || op.Equals("startswith", StringComparison.Ordinal) || op.Equals("startswith_cs", StringComparison.Ordinal) || op.Equals("endswith", StringComparison.Ordinal) || op.Equals("endswith_cs", StringComparison.Ordinal)) isStr = true;
            else return false;
        }
        SkipWs(s, ref i);
        if (isIn)
        {
            if (i >= s.Length || s[i++] != '(') return false;
            var any = false;
            while (true)
            {
                SkipWs(s, ref i); if (!ReadLiteral(s, ref i, out var lk)) return false;
                if (cols is not null && ((lhsKind == ColKind.Numeric && lk == ColKind.String) || (lhsKind == ColKind.String && lk == ColKind.Numeric))) return false;
                any = true; SkipWs(s, ref i);
                if (i < s.Length && s[i] == ',') { i++; continue; }
                break;
            }
            return any && i < s.Length && s[i++] == ')';
        }
        if (!ReadLiteral(s, ref i, out var rhsKind)) return false;
        if (isStr && rhsKind != ColKind.String) return false;
        if (cols is not null && ((isStr && lhsKind != ColKind.String) || (isEq && ((lhsKind == ColKind.Numeric && rhsKind == ColKind.String) || (lhsKind == ColKind.String && rhsKind == ColKind.Numeric))) || (!isStr && !isEq && lhsKind != rhsKind))) return false;
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool ReadLiteral(ReadOnlySpan<char> s, ref int i, out ColKind kind)
    {
        kind = ColKind.Other; if (i >= s.Length) return false;
        if (s[i] == '@' && i + 1 < s.Length && s[i + 1] is '\'' or '"') { var q = s[i + 1]; i += 2; while (i < s.Length) { if (s[i] == q) { if (i + 1 < s.Length && s[i + 1] == q) { i += 2; continue; } i++; kind = ColKind.String; return true; } i++; } return false; }
        if (s[i] is '\'' or '"') { var q = s[i++]; while (i < s.Length) { if (s[i] == '\\' && i + 1 < s.Length) { i += 2; continue; } if (s[i] == q) { i++; kind = ColKind.String; return true; } i++; } return false; }
        if (ReadInt(s, ref i)) { kind = ColKind.Numeric; return true; }
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool ReadInt(ReadOnlySpan<char> s, ref int i) { var st = i; if (i < s.Length && s[i] == '-') i++; var d = i; while (i < s.Length && char.IsAsciiDigit(s[i])) i++; if (i == d || (i < s.Length && (char.IsAsciiLetter(s[i]) || s[i] == '.'))) { i = st; return false; } return true; }
    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool ReadIdent(ReadOnlySpan<char> s, ref int i, out ReadOnlySpan<char> id) { var st = i; if (i < s.Length && (char.IsAsciiLetter(s[i]) || s[i] == '_')) { i++; while (i < s.Length && (char.IsAsciiLetterOrDigit(s[i]) || s[i] == '_')) i++; id = s[st..i]; return true; } id = default; return false; }
    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void SkipWs(ReadOnlySpan<char> s, ref int i) { while (i < s.Length) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; if (i + 1 < s.Length && s[i] == '/' && s[i + 1] == '/') { i += 2; while (i < s.Length && s[i] != '\n') i++; continue; } break; } }
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsReservedHead(ReadOnlySpan<char> t) => t.Equals("let", StringComparison.OrdinalIgnoreCase) || t.Equals("union", StringComparison.OrdinalIgnoreCase) || t.Equals("search", StringComparison.OrdinalIgnoreCase) || t.Equals("datatable", StringComparison.OrdinalIgnoreCase) || t.Equals("print", StringComparison.OrdinalIgnoreCase) || t.Equals("range", StringComparison.OrdinalIgnoreCase);
    private static bool ContainsCI(Dictionary<string, ColKind> cols, string key) { if (cols.ContainsKey(key)) return true; foreach (var k in cols.Keys) if (k.Equals(key, StringComparison.OrdinalIgnoreCase)) return true; return false; }
    private static bool HasUnscopedSearchStar(SyntaxNode root)
    {
        for (var tok = root.GetFirstToken(); tok is not null; tok = tok.GetNextToken())
        {
            if (tok.Kind == SyntaxKind.SearchKeyword)
            {
                var next = tok.GetNextToken();
                if (next is not null && next.Kind == SyntaxKind.AsteriskToken) return true;
            }
        }
        return false;
    }

    private static bool IsNumeric(TypeSymbol? t) => t == ScalarTypes.Int || t == ScalarTypes.Long || t == ScalarTypes.Real;
    private static string ClassifySyntaxCode(string m) => m.Contains("unterminated", StringComparison.OrdinalIgnoreCase) || m.Contains("string", StringComparison.OrdinalIgnoreCase) ? "DR-KQL-001" : m.Contains('(') || m.Contains(')') || m.Contains("parenthes", StringComparison.OrdinalIgnoreCase) ? "DR-KQL-002" : m.Contains('[') || m.Contains(']') || m.Contains("bracket", StringComparison.OrdinalIgnoreCase) ? "DR-KQL-003" : "DR-KQL-005";

    public static string? CheckRe2Compatibility(string pattern)
    {
        var inClass = false; var span = pattern.AsSpan(); var trunc = pattern.Length <= 80 ? pattern : pattern[..80] + "...";
        for (var i = 0; i < span.Length; i++)
        {
            var c = span[i];
            if (c == '\\') { if (++i < span.Length && !inClass && span[i] is >= '1' and <= '9') return $"contains unsupported PCRE backreference (\\1-\\9) in '{trunc}'."; continue; }
            if (inClass) { if (c == ']') inClass = false; continue; }
            if (c == '[') { inClass = true; if (i + 1 < span.Length && span[i + 1] == '^') i++; if (i + 1 < span.Length && span[i + 1] == ']') i++; continue; }
            if (c == '(' && i + 2 < span.Length && span[i + 1] == '?')
            {
                var n = span[i + 2];
                if (n is '=' or '!' || (n == '<' && i + 3 < span.Length && span[i + 3] is '=' or '!')) return $"contains unsupported PCRE lookaround (?= / (?! / (?<= / (?<! in '{trunc}'.";
                if (n is '>' or '(') return $"contains unsupported PCRE atomic/conditional group in '{trunc}'.";
            }
            if (c is '*' or '+' or '?' or '}' && i + 1 < span.Length && span[i + 1] == '+') return $"contains unsupported PCRE possessive quantifier in '{trunc}'.";
        }
        try { _ = new Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds(200)); } catch (ArgumentException ex) { return $"invalid regex syntax: {ex.Message}"; }
        return null;
    }

    /// <summary>A table a function takes, written as its columns or as (*). It can have more columns than those.</summary>
    private static TableSymbol ParameterTable(string columns) =>
        (columns.Replace(" ", "", StringComparison.Ordinal) == "(*)" ? new TableSymbol() : TableSymbol.From(columns)).WithIsOpen(true);

    private static ScalarSymbol MapKustoType(string t) => t.Trim().ToLowerInvariant() switch { "int" or "int32" => ScalarTypes.Int, "long" or "int64" => ScalarTypes.Long, "real" or "double" or "float" => ScalarTypes.Real, "bool" or "boolean" => ScalarTypes.Bool, "datetime" or "date" => ScalarTypes.DateTime, "timespan" => ScalarTypes.TimeSpan, "guid" or "uniqueidentifier" => ScalarTypes.Guid, "dynamic" or "object" => ScalarTypes.Dynamic, "decimal" => ScalarTypes.Decimal, _ => ScalarTypes.String };
}
