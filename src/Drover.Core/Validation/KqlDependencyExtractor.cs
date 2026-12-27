using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

/// <summary>Tables, user functions (parsers) and watchlists a KQL query reads.</summary>
public sealed record KqlDependencies(IReadOnlyList<string> Tables, IReadOnlyList<string> Functions, IReadOnlyList<string> Watchlists)
{
    public static readonly KqlDependencies Empty = new([], [], []);
    /// <summary>Tables referenced only through cross-workspace/cluster/database/app qualifiers (never locally unqualified).</summary>
    public IReadOnlyList<string> RemoteOnlyTables { get; init; } = [];
    /// <summary>Functions called only in another workspace or cluster (<c>workspace('x').Parser()</c>), so this one cannot be missing them.</summary>
    public IReadOnlyList<string> RemoteOnlyFunctions { get; init; } = [];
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
        "materialize", "toscalar", "table", "database", "cluster", "workspace", "app", "resource", "view", "externaldata", "datatable", "range", "print",
        "_GetWatchlist", "_GetWatchlistAlias", "column_ifexists", "find", "search", "evaluate", "invoke", "pack_all"
    };

    private static readonly HashSet<string> ScopeRootCalls = new(StringComparer.OrdinalIgnoreCase)
    {
        "workspace", "database", "cluster", "app", "resource"
    };

    private static readonly HashSet<string> LookupPlugins = new(StringComparer.OrdinalIgnoreCase) { "ipv4_lookup", "ipv6_lookup" };

    public static KqlDependencies Extract(string? query)
    {
        if (string.IsNullOrWhiteSpace(query)) return KqlDependencies.Empty;
        KustoCode code;
        try { code = KustoCode.Parse(query); }
        catch { return KqlDependencies.Empty; }

        var tables = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var localTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var remoteTables = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var functions = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var localFunctions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var watchlists = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var globals = GlobalState.Default;
        var binders = Binders(code.Syntax);

        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var name = call.Name.SimpleName;
            if (string.Equals(name, "_GetWatchlist", StringComparison.OrdinalIgnoreCase))
            {
                if (call.ArgumentList.Expressions.Count > 0 && call.ArgumentList.Expressions[0].Element is LiteralExpression { LiteralValue: string alias } && !string.IsNullOrWhiteSpace(alias)) watchlists.Add(alias);
                continue;
            }
            if (string.Equals(name, "table", StringComparison.OrdinalIgnoreCase))
            {
                var qualified = call.Parent is PathExpression pe && ReferenceEquals(pe.Selector, call) && IsScopePath(pe.Expression);
                if ((qualified || !IsBound(binders, name, call)) && call.ArgumentList.Expressions.Count > 0
                    && call.ArgumentList.Expressions[0].Element is LiteralExpression { LiteralValue: string tbl } && !string.IsNullOrWhiteSpace(tbl))
                {
                    var host = qualified ? call.Parent : (SyntaxNode)call;
                    if (IsTabularExpression(host))
                    {
                        var cleaned = tbl.Trim();
                        tables.Add(cleaned);
                        if (qualified) remoteTables.Add(cleaned); else localTables.Add(cleaned);
                    }
                }
                continue;
            }
            if (IsBound(binders, name, call) || SpecialCalls.Contains(name) || call.Parent is EvaluateOperator) continue;
            if (globals.GetFunction(name) is not null || globals.GetAggregate(name) is not null || globals.GetPlugIn(name) is not null) continue;
            functions.Add(name);
            if (!(call.Parent is PathExpression scoped && ReferenceEquals(scoped.Selector, call) && IsScopePath(scoped.Expression))) localFunctions.Add(name);
        }

        foreach (var nr in code.Syntax.GetDescendants<NameReference>())
        {
            if (nr.Parent is FunctionCallExpression || !IsTabularPosition(nr)) continue;
            var name = nr.SimpleName;
            if (string.IsNullOrWhiteSpace(name)) continue;
            var qualified = nr.Parent is PathExpression p && ReferenceEquals(p.Selector, nr) && IsScopePath(p.Expression);
            if (!qualified && IsBound(binders, name, nr)) continue;
            tables.Add(name);
            if (qualified) remoteTables.Add(name); else localTables.Add(name);
        }
        remoteTables.ExceptWith(localTables);
        return new([.. tables], [.. functions], [.. watchlists]) { RemoteOnlyTables = [.. remoteTables], RemoteOnlyFunctions = [.. functions.Where(f => !localFunctions.Contains(f))] };
    }

    private static bool IsBound(List<(string Name, int From, int To)> binders, string name, SyntaxNode node) =>
        binders.Any(b => b.Name == name && node.TextStart >= b.From && node.End <= b.To);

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

    /// <summary>True when <paramref name="arg"/> is passed to an in-scope <c>let</c> function whose target parameter is tabular (<c>(T:(*))</c>).</summary>
    private static bool IsTabularArgument(SyntaxNode arg, string? paramName, FunctionCallExpression call)
    {
        // evaluate ipv4_lookup(Ranges, ...): the plugin's first argument is the table to look up in
        if (call.Parent is EvaluateOperator)
            return paramName is null && LookupPlugins.Contains(call.Name.SimpleName) && call.ArgumentList.Expressions.Count > 0 && ReferenceEquals(call.ArgumentList.Expressions[0], arg);
        var decl = ResolveLetFunction(call);
        if (decl is null) return false;
        var parms = decl.Parameters.Parameters;
        if (paramName is not null)
        {
            for (var i = 0; i < parms.Count; i++)
                if (parms[i].Element.NameAndType.Name.SimpleName == paramName)
                    return parms[i].Element.NameAndType.Type is SchemaTypeExpression;
            return false;
        }
        var index = -1;
        for (var i = 0; i < call.ArgumentList.Expressions.Count; i++)
            if (ReferenceEquals(call.ArgumentList.Expressions[i], arg)) { index = i; break; }
        if (index < 0) return false;
        // `T | invoke f(a, b)` binds T to parameter 0, so argument i maps to parameter i + 1.
        if (call.Parent is InvokeOperator) index++;
        return index < parms.Count && parms[index].Element.NameAndType.Type is SchemaTypeExpression;
    }

    private static FunctionDeclaration? ResolveLetFunction(FunctionCallExpression call)
    {
        LetStatement? best = null;
        foreach (var let in call.Root.GetDescendants<LetStatement>())
        {
            if (let.Name.SimpleName != call.Name.SimpleName || let.End > call.TextStart) continue;
            if (let.GetFirstAncestor<SyntaxNode>(a => a is QueryBlock or FunctionBody) is { } block && call.End <= block.End)
                best = let;
        }
        return best?.Expression as FunctionDeclaration;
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

    private static bool IsScopePath(Expression expr) => expr switch
    {
        FunctionCallExpression fc => ScopeRootCalls.Contains(fc.Name.SimpleName),
        PathExpression p => IsScopePath(p.Expression) && p.Selector is FunctionCallExpression sfc && ScopeRootCalls.Contains(sfc.Name.SimpleName),
        ParenthesizedExpression pe => IsScopePath(pe.Expression),
        _ => false
    };

    private static bool IsTabularPosition(NameReference nr)
    {
        if (nr.Parent is PathExpression path)
            return ReferenceEquals(path.Selector, nr) && IsScopePath(path.Expression) && IsTabularExpression(path);
        return IsTabularExpression(nr);
    }

    private static bool IsTabularExpression(SyntaxNode node)
    {
        while (node.Parent is ParenthesizedExpression pe) node = pe;
        return node.Parent switch
        {
            PipeExpression pipe => ReferenceEquals(pipe.Expression, node),
            JoinOperator j => ReferenceEquals(j.Expression, node),
            LookupOperator l => ReferenceEquals(l.Expression, node),
            ExpressionStatement => true,
            LetStatement let => ReferenceEquals(let.Expression, node),
            FunctionBody body => ReferenceEquals(body.Expression, node),
            MaterializeExpression or ToScalarExpression or ToTableExpression => true,
            SeparatedElement<Expression> { Parent.Parent: UnionOperator or FindInClause } => true,
            // `x in (T)`: a single bare name is a table (or a let, which the binders exclude); `x in (a, b)` is a scalar list.
            SeparatedElement<Expression> { Parent.Parent: ExpressionList { Parent: InExpression, Expressions.Count: 1 } } => true,
            SeparatedElement<Expression> { Parent.Parent: ExpressionList { Parent: FunctionCallExpression call } } se => IsTabularArgument(se, null, call),
            SimpleNamedExpression { Parent: SeparatedElement<Expression> { Parent.Parent: ExpressionList { Parent: FunctionCallExpression call } } } named
                when ReferenceEquals(named.Expression, node) => IsTabularArgument(named.Parent, named.Name.SimpleName, call),
            MakeGraphTableAndKeyClause nodes => ReferenceEquals(nodes.Table, node),
            _ => false
        };
    }
}
