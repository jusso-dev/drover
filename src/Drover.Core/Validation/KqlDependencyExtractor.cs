using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

/// <summary>Tables, user functions (parsers) and watchlists a KQL query reads.</summary>
public sealed record KqlDependencies(IReadOnlyList<string> Tables, IReadOnlyList<string> Functions, IReadOnlyList<string> Watchlists)
{
    public static readonly KqlDependencies Empty = new([], [], []);
}

/// <summary>
/// Syntax-only dependency extraction (no schema needed). A bare name in a tabular position (pipe source, union/join/lookup
/// operand, whole statement) is a table, unless a <c>let</c> declares it. A call to a name that is not a Kusto built-in is a
/// workspace function (ASIM / KQL parser). <c>_GetWatchlist('alias')</c> yields a watchlist.
/// </summary>
public static class KqlDependencyExtractor
{
    private static readonly HashSet<string> SpecialCalls = new(StringComparer.OrdinalIgnoreCase)
    {
        "materialize", "toscalar", "table", "database", "cluster", "workspace", "app", "view", "externaldata", "datatable", "range", "print",
        "_GetWatchlist", "_GetWatchlistAlias", "column_ifexists", "find", "search", "evaluate", "invoke", "pack_all"
    };

    public static KqlDependencies Extract(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return KqlDependencies.Empty;
        KustoCode code;
        try { code = KustoCode.Parse(query); } catch { return KqlDependencies.Empty; }

        var declared = new HashSet<string>(StringComparer.Ordinal);
        foreach (var let in code.Syntax.GetDescendants<LetStatement>()) declared.Add(let.Name.SimpleName);
        foreach (var p in code.Syntax.GetDescendants<FunctionParameter>()) declared.Add(p.NameAndType.Name.SimpleName);

        var tables = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var functions = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var watchlists = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var globals = GlobalState.Default;

        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var name = call.Name.SimpleName;
            if (string.Equals(name, "_GetWatchlist", StringComparison.OrdinalIgnoreCase))
            {
                if (call.ArgumentList.Expressions.Count > 0 && call.ArgumentList.Expressions[0].Element is LiteralExpression { LiteralValue: string alias } && !string.IsNullOrWhiteSpace(alias)) watchlists.Add(alias);
                continue;
            }
            if (declared.Contains(name) || SpecialCalls.Contains(name) || call.Parent is EvaluateOperator) continue;
            if (globals.GetFunction(name) is not null || globals.GetAggregate(name) is not null || globals.GetPlugIn(name) is not null) continue;
            functions.Add(name);
        }

        foreach (var nr in code.Syntax.GetDescendants<NameReference>())
        {
            if (nr.Parent is FunctionCallExpression || !IsTabularPosition(nr)) continue;
            var name = nr.SimpleName;
            if (string.IsNullOrWhiteSpace(name) || declared.Contains(name)) continue;
            tables.Add(name);
        }
        return new([.. tables], [.. functions], [.. watchlists]);
    }

    /// <summary>Every bare name the query references (columns, tables, variables). Used to spot columns a rule filters on.</summary>
    public static HashSet<string> ExtractNames(string? query)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(query)) return names;
        try { foreach (var nr in KustoCode.Parse(query).Syntax.GetDescendants<NameReference>()) if (!string.IsNullOrWhiteSpace(nr.SimpleName)) names.Add(nr.SimpleName); }
        catch { }
        return names;
    }

    private static bool IsTabularPosition(NameReference nr) => nr.Parent switch
    {
        PipeExpression pipe => ReferenceEquals(pipe.Expression, nr),
        JoinOperator j => ReferenceEquals(j.Expression, nr),
        LookupOperator l => ReferenceEquals(l.Expression, nr),
        ExpressionStatement => true,
        ParenthesizedExpression pe => pe.Parent is not (BinaryExpression or FunctionCallExpression or SeparatedElement<Expression> { Parent.Parent: ExpressionList }),
        SeparatedElement<Expression> { Parent.Parent: UnionOperator } => true,
        _ => false
    };
}
