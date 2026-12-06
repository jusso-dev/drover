using System.Text;
using System.Text.RegularExpressions;
using Drover.Core.Validation;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Converters.Defender;

/// <summary>Syntax-only facts about a detection query that decide how it converts between Sentinel and Defender XDR.</summary>
public sealed class DetectionQueryAnalysis
{
    public IReadOnlyList<string> Tables { get; init; } = [];
    public IReadOnlyList<string> DefenderTables { get; init; } = [];
    public IReadOnlyList<string> SentinelTables { get; init; } = [];
    public IReadOnlyList<string> Functions { get; init; } = [];
    public IReadOnlyList<string> AdvancedHuntingFunctions { get; init; } = [];
    public IReadOnlyList<string> Watchlists { get; init; } = [];
    public IReadOnlyList<string> RemoteTables { get; init; } = [];
    public bool HasCrossResource { get; init; }
    public bool HasJoin { get; init; }
    public bool HasUnion { get; init; }
    public bool HasExternalData { get; init; }
    public bool HasComments { get; init; }
    public bool FiltersOnEventTime { get; init; }
    public TimeSpan? MaxAgo { get; init; }
    /// <summary>Query operators outside the Continuous (NRT) supported set.</summary>
    public IReadOnlyList<string> NonNrtOperators { get; init; } = [];
    public bool HasSyntaxErrors { get; init; }
    /// <summary>True when the output columns are restricted (project/summarize/...) somewhere on the final pipeline.</summary>
    public bool OutputIsShaped { get; init; }
    internal Func<string, bool?> OutputHas { get; init; } = _ => null;

    public bool OnlyDefenderData => DefenderTables.Count > 0 && SentinelTables.Count == 0;
    public bool OnlySentinelData => SentinelTables.Count > 0 && DefenderTables.Count == 0;
    public bool IsMixed => DefenderTables.Count > 0 && SentinelTables.Count > 0;

    /// <summary>Does the query output contain <paramref name="column"/>? true/false when provable from syntax, null when unknown.</summary>
    public bool? OutputHasColumn(string column) => OutputHas(column);

    /// <summary>Reasons this query cannot run as Continuous (NRT); empty when eligible.</summary>
    public List<string> NrtBlockers(bool ignoreComments = false)
    {
        var r = new List<string>();
        if (Tables.Count != 1) r.Add($"references {Tables.Count} tables (NRT needs exactly one)");
        else if (!DefenderDetectionCatalog.NrtDefenderTables.Contains(Tables[0]) && !DefenderDetectionCatalog.NrtSentinelTables.Contains(Tables[0])) r.Add($"table '{Tables[0]}' is not in the Continuous (NRT) table list");
        if (HasJoin) r.Add("uses join/lookup");
        if (HasUnion) r.Add("uses union");
        if (HasExternalData) r.Add("uses externaldata");
        if (HasComments && !ignoreComments) r.Add("contains comments");
        if (Functions.Count > 0) r.Add($"calls functions ({string.Join(", ", Functions)})");
        if (NonNrtOperators.Count > 0) r.Add($"uses operators outside the supported set ({string.Join(", ", NonNrtOperators)})");
        return r;
    }
}

/// <summary>
/// Parses detection KQL with Microsoft.Azure.Kusto.Language (syntax only, no schema) to find tables, functions, NRT eligibility,
/// event-time filters and which columns the final result can be shown to contain.
/// </summary>
public static class DetectionQueryAnalyzer
{
    // Continuous (NRT) supports "an operator from the list of Supported KQL features"
    // (https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure#supported-kql-features):
    // extend, project, print, where, parse, parse-kv, project-away, project-rename, datatable. summarize is added because the
    // custom-detection-rules article calls its own `summarize arg_max(...)` example "compatible with Continuous (NRT) frequency".
    // UNVERIFIED: whether summarize is accepted for NRT in practice (the two docs disagree).
    private static readonly HashSet<Type> NrtOperators =
    [
        typeof(FilterOperator), typeof(ExtendOperator), typeof(ProjectOperator), typeof(ProjectAwayOperator), typeof(ProjectRenameOperator),
        typeof(ParseOperator), typeof(ParseKvOperator), typeof(SummarizeOperator), typeof(PrintOperator)
    ];

    /// <param name="knownFunctions">Names of workspace functions/parsers (from the bundle or the live workspace) that look like tables when called without parentheses.</param>
    public static DetectionQueryAnalysis Analyze(string? query, IReadOnlySet<string>? knownFunctions = null)
    {
        if (string.IsNullOrWhiteSpace(query)) return new();
        var code = KustoCode.Parse(query);
        var deps = KqlDependencyExtractor.Extract(query);
        bool IsFn(string t) => IsAsimParser(t) || knownFunctions?.Contains(t) == true;
        var tables = deps.Tables.Where(t => !IsFn(t)).ToList();
        var ahFns = deps.Functions.Where(DefenderDetectionCatalog.AdvancedHuntingFunctions.Contains).ToList();
        var fns = deps.Functions.Where(f => !DefenderDetectionCatalog.AdvancedHuntingFunctions.Contains(f)).Concat(deps.Tables.Where(IsFn)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var root = code.Syntax;
        var hasComments = false;
        for (var t = root.GetFirstToken(); t is not null; t = t.GetNextToken())
            if (t.Trivia.Contains("//", StringComparison.Ordinal)) { hasComments = true; break; }

        var nonNrt = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var op in root.GetDescendants<QueryOperator>())
            if (!NrtOperators.Contains(op.GetType()) && op is not (JoinOperator or LookupOperator or UnionOperator)) nonNrt.Add(OperatorName(op));

        TimeSpan? maxAgo = null;
        foreach (var call in root.GetDescendants<FunctionCallExpression>())
            if (call.Name.SimpleName == "ago" && call.ArgumentList.Expressions.Count == 1 && call.ArgumentList.Expressions[0].Element is LiteralExpression { LiteralValue: TimeSpan ts } && (maxAgo is null || ts > maxAgo)) maxAgo = ts;

        var filtersTime = root.GetDescendants<FilterOperator>().Any(f => f.Condition.GetDescendants<NameReference>().Any(n => n.SimpleName is "Timestamp" or "TimeGenerated"))
            || root.GetDescendants<FilterOperator>().Any(f => f.Condition is NameReference { SimpleName: "Timestamp" or "TimeGenerated" });

        var (has, shaped) = OutputShape(root);
        return new()
        {
            Tables = tables,
            DefenderTables = tables.Where(DefenderDetectionCatalog.IsDefenderTable).ToList(),
            SentinelTables = tables.Where(t => !DefenderDetectionCatalog.IsDefenderTable(t)).ToList(),
            Functions = fns, AdvancedHuntingFunctions = ahFns, Watchlists = deps.Watchlists.ToList(), RemoteTables = deps.RemoteOnlyTables.ToList(),
            HasCrossResource = root.GetDescendants<FunctionCallExpression>().Any(c => c.Name.SimpleName is "workspace" or "app" or "cluster" or "database" or "resource"),
            HasJoin = root.GetDescendants<JoinOperator>().Count > 0 || root.GetDescendants<LookupOperator>().Count > 0,
            HasUnion = root.GetDescendants<UnionOperator>().Count > 0,
            HasExternalData = root.GetDescendants<ExternalDataExpression>().Count > 0,
            HasComments = hasComments, FiltersOnEventTime = filtersTime, MaxAgo = maxAgo, NonNrtOperators = [.. nonNrt],
            HasSyntaxErrors = code.GetDiagnostics().Any(d => d.Severity == "Error"),
            OutputIsShaped = shaped, OutputHas = has,
        };
    }

    // QueryBlock > SyntaxList > SeparatedElement > Statement
    private static bool IsTopLevel(SyntaxNode s) => s.Parent?.Parent?.Parent is QueryBlock;

    /// <summary>
    /// ASIM parsers (ASim*, im*, vim*, _ASim_*, _Im_*) are workspace functions even when referenced without parentheses, which the
    /// syntax-only extractor reports as tables. https://learn.microsoft.com/azure/sentinel/normalization-about-parsers
    /// </summary>
    public static bool IsAsimParser(string name) =>
        (name.StartsWith("ASim", StringComparison.Ordinal) && name.Length > 4 && char.IsUpper(name[4]))
        || (name.StartsWith("im", StringComparison.Ordinal) && name.Length > 2 && char.IsUpper(name[2]))
        || (name.StartsWith("vim", StringComparison.Ordinal) && name.Length > 3 && char.IsUpper(name[3]))
        || name.StartsWith("_ASim_", StringComparison.Ordinal) || name.StartsWith("_Im_", StringComparison.Ordinal);

    private static string OperatorName(QueryOperator op)
    {
        var first = op.GetFirstToken();
        return first is null ? op.GetType().Name : first.Text;
    }

    // ---------- output shape ----------

    private static (Func<string, bool?> Has, bool Shaped) OutputShape(SyntaxNode root)
    {
        var lets = new Dictionary<string, Expression>(StringComparer.Ordinal);
        Expression? last = null;
        foreach (var s in root.GetDescendants<Statement>(IsTopLevel))
        {
            if (s is LetStatement { Expression: { } le } ls) lets[ls.Name.SimpleName] = le;
            else if (s is ExpressionStatement es) last = es.Expression;
        }
        if (last is null) return (_ => null, false);
        var shaped = false;
        var has = Eval(last, lets, 0, ref shaped);
        return (has, shaped);
    }

    private static Func<string, bool?> Unknown => _ => null;

    private static Func<string, bool?> Eval(Expression e, Dictionary<string, Expression> lets, int depth, ref bool shaped)
    {
        if (depth > 32) return Unknown;
        switch (e)
        {
            case ParenthesizedExpression p: return Eval(p.Expression, lets, depth + 1, ref shaped);
            case NameReference nr: return lets.TryGetValue(nr.SimpleName, out var le) ? Eval(le, lets, depth + 1, ref shaped) : _ => true;
            case PathExpression: return _ => true; // workspace('x').T
            case MaterializeExpression m: return Eval(m.Expression, lets, depth + 1, ref shaped);
            case FunctionCallExpression fc when fc.Name.SimpleName is "table": return _ => true;
            case FunctionCallExpression fc when fc.Name.SimpleName is "materialize" && fc.ArgumentList.Expressions.Count == 1: return Eval(fc.ArgumentList.Expressions[0].Element, lets, depth + 1, ref shaped);
            case UnionOperator: return _ => true;
            case PipeExpression pe:
                {
                    var prev = Eval(pe.Expression, lets, depth + 1, ref shaped);
                    return Apply(prev, pe.Operator, ref shaped);
                }
            default: return Unknown;
        }
    }

    private static Func<string, bool?> Apply(Func<string, bool?> prev, QueryOperator op, ref bool shaped)
    {
        switch (op)
        {
            case FilterOperator or TakeOperator or SortOperator or TopOperator or SampleOperator or AsOperator or RenderOperator or ProjectReorderOperator or MvExpandOperator or ConsumeOperator or SerializeOperator:
                {
                    var added = Declared(op);
                    return added.Count == 0 ? prev : n => added.Contains(n) ? true : prev(n);
                }
            case ExtendOperator or ParseOperator or ParseKvOperator or ParseWhereOperator:
                {
                    var added = Declared(op);
                    return n => added.Contains(n) ? true : prev(n);
                }
            case ProjectOperator p:
                {
                    shaped = true;
                    var names = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var x in p.Expressions) AddOutputName(x.Element, names);
                    return n => names.Contains(n);
                }
            case ProjectAwayOperator pa:
                {
                    shaped = true;
                    var pats = pa.Expressions.Select(x => Pattern(x.Element.ToString().Trim())).ToList();
                    return n => pats.Any(r => r.IsMatch(n)) ? false : prev(n);
                }
            case ProjectKeepOperator pk:
                {
                    shaped = true;
                    var pats = pk.Expressions.Select(x => Pattern(x.Element.ToString().Trim())).ToList();
                    return n => pats.Any(r => r.IsMatch(n)) ? prev(n) : false;
                }
            case ProjectRenameOperator pr:
                {
                    var map = new Dictionary<string, string>(StringComparer.Ordinal); // new -> old
                    foreach (var x in pr.Expressions) if (x.Element is SimpleNamedExpression { Expression: NameReference old } sn) map[sn.Name.SimpleName] = old.SimpleName;
                    var olds = map.Values.ToHashSet(StringComparer.Ordinal);
                    return n => map.TryGetValue(n, out var o) ? prev(o) : olds.Contains(n) ? false : prev(n);
                }
            case SummarizeOperator s:
                {
                    shaped = true;
                    var names = new HashSet<string>(StringComparer.Ordinal); var star = false;
                    foreach (var a in s.Aggregates) star |= AddAggregateNames(a.Element, names);
                    if (s.ByClause is { } by) foreach (var x in by.Expressions) AddOutputName(x.Element, names);
                    return n => names.Contains(n) ? true : star ? prev(n) : false;
                }
            case DistinctOperator d:
                {
                    if (d.Expressions.Count == 1 && d.Expressions[0].Element is StarExpression) return prev;
                    shaped = true;
                    var names = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var x in d.Expressions) AddOutputName(x.Element, names);
                    return n => names.Contains(n);
                }
            case CountOperator: shaped = true; return n => n == "Count";
            case JoinOperator j:
                {
                    var kind = j.Parameters.FirstOrDefault(p => p.Name.SimpleName == "kind")?.Expression.ToString().Trim() ?? "";
                    if (kind is "rightsemi" or "rightanti" or "rightantisemi") return Unknown;
                    if (kind is "leftsemi" or "leftanti" or "leftantisemi" or "anti") return prev;
                    return n => prev(n) == true ? true : null;
                }
            case LookupOperator: return n => prev(n) == true ? true : null;
            default:
                shaped = true;
                return Unknown;
        }
    }

    private static HashSet<string> Declared(SyntaxNode op)
    {
        var s = new HashSet<string>(StringComparer.Ordinal);
        foreach (var nd in op.GetDescendants<NameDeclaration>()) if (!string.IsNullOrEmpty(nd.SimpleName)) s.Add(nd.SimpleName);
        return s;
    }

    private static void AddOutputName(Expression e, HashSet<string> names)
    {
        switch (e)
        {
            case SimpleNamedExpression sn: names.Add(sn.Name.SimpleName); break;
            case CompoundNamedExpression cn: foreach (var n in cn.Names.Names) names.Add(n.Element.SimpleName); break;
            case NameReference nr: names.Add(nr.SimpleName); break;
            case FunctionCallExpression fc when fc.Name.SimpleName is "bin" or "floor" or "bin_at" or "bin_auto" && fc.ArgumentList.Expressions.Count > 0 && fc.ArgumentList.Expressions[0].Element is NameReference col:
                names.Add(col.SimpleName); break;
        }
    }

    /// <summary>Adds the column names an aggregate produces; returns true when it passes through every input column (arg_max(x, *)).</summary>
    private static bool AddAggregateNames(Expression e, HashSet<string> names)
    {
        switch (e)
        {
            case SimpleNamedExpression { Expression: FunctionCallExpression inner } sn when inner.Name.SimpleName is "arg_max" or "arg_min":
                names.Add(sn.Name.SimpleName); return AddArgMax(inner, names, skipFirst: true);
            case SimpleNamedExpression sn: names.Add(sn.Name.SimpleName); return false;
            case CompoundNamedExpression cn:
                foreach (var n in cn.Names.Names) names.Add(n.Element.SimpleName);
                return false;
            case FunctionCallExpression fc when fc.Name.SimpleName is "arg_max" or "arg_min": return AddArgMax(fc, names, skipFirst: false);
            case FunctionCallExpression fc:
                {
                    var name = fc.Name.SimpleName;
                    if (name is "count" && fc.ArgumentList.Expressions.Count == 0) names.Add("count_");
                    else if (fc.ArgumentList.Expressions.Count > 0 && fc.ArgumentList.Expressions[0].Element is NameReference a) names.Add($"{name}_{a.SimpleName}");
                    return false;
                }
            default: return false;
        }
    }

    private static bool AddArgMax(FunctionCallExpression fc, HashSet<string> names, bool skipFirst)
    {
        var star = false;
        for (var i = 0; i < fc.ArgumentList.Expressions.Count; i++)
        {
            var a = fc.ArgumentList.Expressions[i].Element;
            if (a is StarExpression) star = true;
            else if (!(skipFirst && i == 0)) AddOutputName(a, names);
        }
        return star;
    }

    private static Regex Pattern(string wildcard) => new("^" + Regex.Escape(wildcard).Replace("\\*", ".*") + "$", RegexOptions.CultureInvariant);

    // ---------- rewrites ----------

    /// <summary>
    /// Renames column references (not table, let, or function names) whose text is a key of <paramref name="map"/>. Token-based, so
    /// strings and comments are untouched. Returns the new query and the names actually renamed.
    /// </summary>
    public static (string Query, List<string> Renamed) RenameColumns(string query, IReadOnlyDictionary<string, string> map)
    {
        var renamed = new List<string>();
        if (string.IsNullOrEmpty(query) || map.Count == 0) return (query, renamed);
        var root = KustoCode.Parse(query).Syntax;
        var lets = root.GetDescendants<LetStatement>().Select(l => l.Name.SimpleName).ToHashSet(StringComparer.Ordinal);
        var sb = new StringBuilder(query.Length + 16);
        for (var t = root.GetFirstToken(); t is not null; t = t.GetNextToken())
        {
            sb.Append(t.Trivia);
            if (t.Kind == SyntaxKind.IdentifierToken && map.TryGetValue(t.Text, out var to) && !lets.Contains(t.Text) && IsColumnToken(t))
            {
                sb.Append(to);
                if (!renamed.Contains(t.Text)) renamed.Add(t.Text);
            }
            else sb.Append(t.Text);
        }
        return renamed.Count == 0 ? (query, renamed) : (sb.ToString(), renamed);
    }

    private static bool IsColumnToken(SyntaxToken t)
    {
        if (t.Parent is not TokenName tn) return false;
        switch (tn.Parent)
        {
            case NameDeclaration: return true;
            case NameReference nr:
                if (nr.Parent is FunctionCallExpression fc && ReferenceEquals(fc.Name, nr)) return false;
                // A bare name at the head of a pipeline is a table, not a column.
                var deps = nr.Parent is PipeExpression pe && ReferenceEquals(pe.Expression, nr) || nr.Parent is ExpressionStatement || nr.Parent is LetStatement;
                return !deps;
            default: return false;
        }
    }

    /// <summary>Removes <c>//</c> comments (Continuous (NRT) rules may not contain comments). Strings are never touched.</summary>
    public static string StripComments(string query)
    {
        if (string.IsNullOrEmpty(query)) return query;
        var root = KustoCode.Parse(query).Syntax;
        var sb = new StringBuilder(query.Length);
        for (var t = root.GetFirstToken(); t is not null; t = t.GetNextToken())
        {
            var trivia = t.Trivia.Contains("//", StringComparison.Ordinal) ? CommentRx().Replace(t.Trivia, "") : t.Trivia;
            sb.Append(trivia).Append(t.Text);
        }
        var lines = sb.ToString().Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd());
        return string.Join("\n", lines.Where((l, i) => l.Length > 0)).Trim() + (query.EndsWith('\n') ? "\n" : "");
    }

    private static Regex CommentRx() => new(@"//[^\n]*", RegexOptions.CultureInvariant);

    /// <summary>Splits a query into its leading statements (let ...;) and the final tabular expression, so it can be wrapped.</summary>
    public static (string Prefix, string Body) SplitFinalExpression(string query)
    {
        var root = KustoCode.Parse(query).Syntax;
        var last = root.GetDescendants<ExpressionStatement>(IsTopLevel).LastOrDefault();
        if (last is null) return ("", KqlText.TrimTail(query));
        var start = last.TextStart;
        return (query[..start], KqlText.TrimTail(query[start..]));
    }
}
