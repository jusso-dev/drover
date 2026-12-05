using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

/// <summary>Tables, user functions (parsers) and watchlists a KQL query reads.</summary>
public sealed record KqlDependencies(IReadOnlyList<string> Tables, IReadOnlyList<string> Functions, IReadOnlyList<string> Watchlists)
{
    public static readonly KqlDependencies Empty = new([], [], []);
}

/// <summary>
/// Syntax-only dependency extraction (no schema needed). A bare name in a tabular position (pipe source, let value, function
/// body, union/join/lookup/find operand, materialize/toscalar, <c>in (T)</c>, a tabular function argument, whole statement) is a
/// table, unless a <c>let</c>, function parameter or <c>| as</c> in scope there declares it. A call to a name that is not a Kusto built-in is a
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
        var code = KustoCode.Parse(query); // reports syntax errors as diagnostics, never throws (KqlTablesOracle L3 holds this)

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

        var binders = Binders(code.Syntax);
        foreach (var nr in code.Syntax.GetDescendants<NameReference>())
        {
            if (nr.Parent is FunctionCallExpression || !IsTabularPosition(nr)) continue;
            var name = nr.SimpleName;
            if (string.IsNullOrWhiteSpace(name) || binders.Any(b => b.Name == name && nr.TextStart >= b.From && nr.End <= b.To)) continue;
            tables.Add(name);
        }
        return new([.. tables], [.. functions], [.. watchlists]);
    }

    /// <summary>
    /// Where each declared name is in scope, as a text range: a <c>let</c> from its end to the end of its query or function body,
    /// a function parameter over the function body, and <c>| as n</c> over the rest of its pipeline. A bare name inside a range
    /// with the same name is that declaration, not a table (so <c>let s = SigninLogs; s</c> still reads SigninLogs).
    /// </summary>
    private static List<(string Name, int From, int To)> Binders(SyntaxNode root)
    {
        var binders = new List<(string, int, int)>();
        foreach (var let in root.GetDescendants<LetStatement>())
            if (let.GetFirstAncestor<SyntaxNode>(a => a is QueryBlock or FunctionBody) is { } block) binders.Add((let.Name.SimpleName, let.End, block.End));
        foreach (var fd in root.GetDescendants<FunctionDeclaration>())
            foreach (var p in fd.Parameters.Parameters) binders.Add((p.Element.NameAndType.Name.SimpleName, fd.Body.TextStart, fd.Body.End));
        foreach (var op in root.GetDescendants<AsOperator>())
        {
            SyntaxNode pipeline = op.Parent;
            while (pipeline.Parent is PipeExpression outer && ReferenceEquals(outer.Expression, pipeline)) pipeline = outer;
            binders.Add((op.Name.SimpleName, op.End, pipeline.End));
        }
        return binders;
    }

    /// <summary>True when <paramref name="arg"/> is passed to a <c>let</c> function whose parameter at that place is tabular (<c>(T:(*))</c>).</summary>
    private static bool IsTabularArgument(SyntaxNode arg, FunctionCallExpression call)
    {
        var index = -1;
        for (var i = 0; i < call.ArgumentList.Expressions.Count; i++) if (ReferenceEquals(call.ArgumentList.Expressions[i], arg)) index = i;
        var decl = call.Root.GetDescendants<LetStatement>(l => l.Name.SimpleName == call.Name.SimpleName && l.End <= call.TextStart).LastOrDefault()?.Expression as FunctionDeclaration;
        return decl is not null && index >= 0 && index < decl.Parameters.Parameters.Count && decl.Parameters.Parameters[index].Element.NameAndType.Type is SchemaTypeExpression;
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
        LetStatement let => ReferenceEquals(let.Expression, nr),
        FunctionBody body => ReferenceEquals(body.Expression, nr),
        MaterializeExpression or ToScalarExpression or ToTableExpression => true,
        ParenthesizedExpression pe => pe.Parent is not (BinaryExpression or FunctionCallExpression or SeparatedElement<Expression> { Parent.Parent: ExpressionList }),
        SeparatedElement<Expression> { Parent.Parent: UnionOperator or FindInClause } => true,
        // `x in (T)`: a single bare name is a table (or a let, which the binders exclude); `x in (a, b)` is a scalar list.
        SeparatedElement<Expression> { Parent.Parent: ExpressionList { Parent: InExpression, Expressions.Count: 1 } } => true,
        SeparatedElement<Expression> { Parent.Parent: ExpressionList { Parent: FunctionCallExpression call } } se => IsTabularArgument(se, call),
        _ => false
    };
}
