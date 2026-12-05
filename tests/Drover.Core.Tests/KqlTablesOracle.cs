// This oracle owns the promise that KqlDependencyExtractor.Extract(query).Tables lists every table a KQL query reads, and
// nothing else, for any query a Sentinel rule, hunt, parser or workbook can hold. It owns
// src/Drover.Core/Validation/KqlDependencyExtractor.cs#Extract (the Tables list) and #IsTabularPosition.
//
//   Extract("SigninLogs | join (AuditLogs) on a").Tables              // → [AuditLogs, SigninLogs]
//   Extract("let s = SigninLogs; s | take 1").Tables                  // → [SigninLogs]: the let is a name, the table is read
//   Extract("SigninLogs | as s | join (s) on a").Tables               // → [SigninLogs]: s is not a table
//   Extract("find in (SigninLogs, AuditLogs) where a == 'x'").Tables  // → [AuditLogs, SigninLogs]
//   Extract("|||| not kql (").Tables                                  // → [] and no exception
//
// Why is `let s = SigninLogs; s` hard? Both names sit in the same place in the syntax tree, a bare name where rows come
// from. Only scope tells them apart: SigninLogs is free, s is bound by the let before it. The same bare name means a table
// in one statement and a let in the next (`let SigninLogs = SigninLogs | where ...; SigninLogs` reads the table once and
// then only the let), and a function parameter named like a table hides that table inside the function body only.
//
// Three parts decide the answer. The *source position* is any place rows come from: a pipe's input, a let's value,
// materialize(), a view or function body, a union, join or lookup operand, toscalar(), `in (...)`, `find in (...)`,
// `search in (...)`, and a tabular argument to a user function. The *scope* is the set of names a let, a function
// parameter or `| as` has bound at that point. A *table* is a bare name in a source position that no scope binds.
//
// L1 finds every table: for every query, each table it reads appears in Tables, whichever source position names it.
//    Authority: the extractor's summary, "Tables, user functions (parsers) and watchlists a KQL query reads", and
//    docs/operations.html ("every rule, hunt, parser and workbook that reads it"). A miss makes `drover tables usage`
//    say "No content reads this table: candidate for Basic/Auxiliary" for a table an enabled rule needs.
// L2 reports nothing that is not a table: no let name, `as` name, function parameter, scalar or column appears in Tables.
//    Authority: the same summary. `drover rules health` turns each extra name into a false `missing-table` flag.
// L3 never throws: for every string, Extract returns. Authority: test KqlDependencies_UnionListAndBadQueryAreSafe.
// L4 the list is clean: sorted ignoring case, no duplicates ignoring case, identical on every call. Authority: the
//    existing tests expect sorted output (ContentOpsTests KqlDependencies_FindTablesFunctionsAndWatchlists_...).
// L5 spelling does not change the answer: comments, line breaks and consistent renaming of declared names give the same
//    Tables. Authority: follows from L1 and L2, which speak about what the query reads, not how it is written.
//
// Decision by Justin Middler (GitHub jusso-dev), 2026-12-05: a wildcard union leg (`union Custom*`) is reported as the
// pattern `Custom*`, for callers to match against real table names; a table named only in a let that is never used still
// counts as read, because "what breaks if I move this table" must not miss it.
//
// How the oracle knows. Histories are small KQL syntax trees. The generator carries the scope while it builds them and
// writes every name as either a TableRef (free) or a NameRef (bound), so the model is only "collect the TableRefs, find
// tables and wildcard patterns" and never re-derives scope. Grammar legality (Valid) is the same scope walk, so shrinking
// keeps only legal queries. Each boundary above has a constructed history that runs every time. A second witness,
// Kusto.Language's own semantic resolver, must agree with the model on every generated query, and every generated query
// must parse without syntax errors, so a generator mistake cannot pass as a production bug.
//
// Limits. A bare single name inside `in (...)` is read as a table unless a let or parameter binds it; without a workspace
// schema a column there (`where a in (b)`) cannot be told apart, so the generator never writes one. Table names are
// compared exactly as written (KQL table names are case-sensitive; a wrong-case name is reported so rules health can flag
// it). Functions and Watchlists are outside this oracle. An `| as X` name covers the rest of its own pipeline only
// (learn.microsoft.com/kusto/query/as-operator); whether it also hides table X in later let statements is not documented,
// Kusto's analyzer says it does, and Extract reports X there, so the Kusto cross-check skips tables that are also `as` names.

using System.Collections.Immutable;
using System.Text;
using Drover.Core.Validation;
using Kusto.Language;
using Kusto.Language.Symbols;
using Kusto.Language.Syntax;
using Xunit;
using Xunit.Sdk;

namespace Drover.Core.Tests;

public sealed class KqlTablesOracle
{
    // ---------- histories: a KQL syntax tree whose every name is already resolved by the generator ----------
    public abstract record Tab;
    public sealed record TableRef(string Name) : Tab;          // a free name in a source position: a table
    public sealed record NameRef(string Name) : Tab;           // a let, `as` or parameter name in scope
    public sealed record Wildcard(string Prefix) : Tab;        // only as a union leg
    public sealed record Paren(Tab Inner) : Tab;
    public sealed record Piped(Tab Src, Op Op) : Tab;
    public sealed record UnionOf(List<Tab> Legs) : Tab;
    public sealed record FindIn(List<string> Tables, bool Search) : Tab;
    public sealed record CallFn(string Fn, Tab? Arg) : Tab;    // Arg null: a scalar-parameter function called with 'x'

    public abstract record Op;
    public sealed record Filter(string Column, string? Scalar, bool ParenColumn = false) : Op;
    public sealed record Summarize : Op;
    public sealed record Project : Op;
    public sealed record Take : Op;
    public sealed record Join(Tab Right, bool Parens) : Op;
    public sealed record Lookup(Tab Right, bool Parens = true) : Op;
    public sealed record UnionWith(Tab Right) : Op;
    public sealed record InList(Tab Right, bool ProjectColumn) : Op;
    public sealed record InScalar(string Name) : Op;
    public sealed record InColumns(string Column) : Op;                 // where a in (Column, 'x'): a scalar list
    public sealed record ScalarCall(string Fn, string Column) : Op;     // where f(Column) == 'yx': a scalar function on a column
    public sealed record ScalarSub(Tab Right) : Op;
    public sealed record As(string Name) : Op;

    public abstract record Let(string Name);
    public sealed record LetTabular(string Name, string Kind, Tab Body) : Let(Name);   // Kind: plain | materialize | view
    public sealed record LetFn(string Name, string Param, List<LetTabular> Inner, Tab Body) : Let(Name); // tabular parameter, lets inside the body
    public sealed record LetScalarFn(string Name, Tab Body) : Let(Name);               // (k:string) { Body | where a == k }
    public sealed record LetScalarExprFn(string Name) : Let(Name);                     // (k:string) { strcat(k, 'x') }
    public sealed record LetNum(string Name) : Let(Name);
    public sealed record LetList(string Name) : Let(Name);

    private static IEnumerable<Tab> Bodies(Let l) => l switch
    {
        LetTabular t => [t.Body],
        LetFn f => f.Inner.Select(i => i.Body).Append(f.Body),
        LetScalarFn g => [g.Body],
        _ => []
    };

    public sealed record Hist(List<Let> Lets, Tab Final)
    {
        public override string ToString() => Render(this, Style.Plain);
    }

    private static readonly string[] Tables = ["SigninLogs", "AuditLogs", "SecurityEvent", "OfficeActivity", "DeviceProcessEvents", "Syslog", "CommonSecurityLog", "Custom_CL"];
    private static readonly string[] Prefixes = ["Custom", "Signin"];
    private static readonly string[] Columns = ["a", "b", "Account", "UserPrincipalName"];

    private sealed record Scope(ImmutableHashSet<string> Tab, ImmutableHashSet<string> Fn, ImmutableHashSet<string> SFn, ImmutableHashSet<string> SEx, ImmutableHashSet<string> Num, ImmutableHashSet<string> Lst)
    {
        public static readonly Scope Empty = new([], [], [], [], [], []);
        public bool Binds(string n) => Tab.Contains(n) || Fn.Contains(n) || SFn.Contains(n) || SEx.Contains(n) || Num.Contains(n) || Lst.Contains(n);
        public Scope WithTab(IEnumerable<string> names) => names.Aggregate(this, (s, n) => s.Declare(n, "tab"));
        /// <summary>A redeclared name takes its new kind (`let f = (k:string) {...}; let f = (T:(*)) {...}` leaves f tabular).</summary>
        public Scope Declare(string n, string kind)
        {
            var s = new Scope(Tab.Remove(n), Fn.Remove(n), SFn.Remove(n), SEx.Remove(n), Num.Remove(n), Lst.Remove(n));
            return kind switch
            {
                "tab" => s with { Tab = s.Tab.Add(n) }, "fn" => s with { Fn = s.Fn.Add(n) }, "sfn" => s with { SFn = s.SFn.Add(n) },
                "sex" => s with { SEx = s.SEx.Add(n) }, "num" => s with { Num = s.Num.Add(n) }, _ => s with { Lst = s.Lst.Add(n) }
            };
        }
    }

    private static Scope Declare(Scope s, Let l) => s.Declare(l.Name, l switch
    {
        LetTabular => "tab", LetFn => "fn", LetScalarFn => "sfn", LetScalarExprFn => "sex", LetNum => "num", _ => "lst"
    });

    private static List<string> Sorted(IEnumerable<string> s) => s.Order(StringComparer.Ordinal).ToList();
    private static bool IsSimple(Tab t) => t is TableRef or NameRef;
    private static string[] FreeTables(Scope s) => Tables.Where(t => !s.Binds(t)).ToArray();

    /// <summary>Names an `as` in this pipeline has bound for the operators after it.</summary>
    private static IEnumerable<string> AsNames(Tab t) => t is Piped p ? AsNames(p.Src).Concat(p.Op is As a ? [a.Name] : []) : [];

    // ---------- grammar ----------
    private static Tab Simple(PropRng r, Scope s)
    {
        var free = FreeTables(s);
        if (s.Tab.Count > 0 && (free.Length == 0 || r.Bool(0.4))) return new NameRef(r.Pick(Sorted(s.Tab)));
        return new TableRef(r.Pick(free));
    }

    private static Tab GenTab(PropRng r, Scope s, int depth)
    {
        if (depth <= 0) return Simple(r, s);
        switch (r.Int(0, 10))
        {
            case 0: case 1: return Simple(r, s);
            case 2:
                if (s.Fn.Count > 0 && r.Bool(0.6)) return new CallFn(r.Pick(Sorted(s.Fn)), Simple(r, s));
                if (s.SFn.Count > 0) return new CallFn(r.Pick(Sorted(s.SFn)), null);
                return Simple(r, s);
            case 3: return new Paren(GenTab(r, s, depth - 1));
            case 4: case 5: case 6:
                {
                    var src = GenTab(r, s, depth - 1);
                    return new Piped(src, GenOp(r, s.WithTab(AsNames(src)), depth - 1));
                }
            case 7: return new UnionOf(Enumerable.Range(0, r.Int(2, 3)).Select(_ => r.Bool(0.15) ? new Wildcard(r.Pick(Prefixes)) : GenTab(r, s, depth - 1)).ToList());
            case 8:
                {
                    var free = FreeTables(s); var a = r.Pick(free); var b = r.Pick(free);
                    return new FindIn(a == b ? [a] : [a, b], r.Bool());
                }
            default:
                {
                    var n = AsName(r, s);
                    var src = new Piped(GenTab(r, s, depth - 1), new As(n));
                    Tab right = r.Bool() ? new NameRef(n) : new Piped(new NameRef(n), new Filter(r.Pick(Columns), null));
                    return new Piped(src, r.Bool() ? new Join(right, true) : new UnionWith(right));
                }
        }
    }

    /// <summary>An `as` name: usually fresh, sometimes a table's own name (`SigninLogs | as SigninLogs`).</summary>
    private static string AsName(PropRng r, Scope s) => FreeTables(s) is { Length: > 3 } free && r.Bool(0.25) ? r.Pick(free) : "s" + r.Int(0, 2);

    private static Op GenOp(PropRng r, Scope s, int depth)
    {
        switch (r.Int(0, 13))
        {
            case 0: return new Filter(r.Pick(Columns), s.Num.Count > 0 && r.Bool() ? r.Pick(Sorted(s.Num)) : null, r.Bool(0.3));
            case 1: return new Summarize();
            case 2: return r.Bool() ? new Project() : new InColumns(r.Pick(Columns));
            case 3: return s.SEx.Count > 0 ? new ScalarCall(r.Pick(Sorted(s.SEx)), r.Pick(Columns)) : new Take();
            case 4: { var right = GenTab(r, s, depth); return new Join(right, !IsSimple(right) || r.Bool()); }
            case 5: { var right = GenTab(r, s, depth); return new Lookup(right, !IsSimple(right) || r.Bool()); }
            case 6: return new UnionWith(r.Bool(0.15) ? new Wildcard(r.Pick(Prefixes)) : GenTab(r, s, depth));
            case 7: { var right = r.Bool() ? Simple(r, s) : GenTab(r, s, depth); return new InList(right, !IsSimple(right) || r.Bool(0.3)); }
            case 8: return s.Lst.Count > 0 ? new InScalar(r.Pick(Sorted(s.Lst))) : new Take();
            case 9: return new ScalarSub(GenTab(r, s, depth));
            case 10: return new Take();
            default: return new As(AsName(r, s));
        }
    }

    private static Hist GenHist(PropRng r, int size)
    {
        var s = Scope.Empty; var lets = new List<Let>(); var d = Math.Max(0, size - 1);
        for (int i = 0, n = r.Int(0, Math.Min(5, size + 1)); i < n; i++)
        {
            Let l = r.Int(0, 7) switch
            {
                0 or 1 or 2 => new LetTabular(LetName(r, s, "v", 3), r.Pick(new[] { "plain", "materialize", "view" }), GenTab(r, s, d)),
                3 or 4 => GenLetFn(r, s, d),
                5 => r.Bool() ? new LetScalarFn("g" + r.Int(0, 1), GenTab(r, s, d)) : new LetScalarExprFn("f" + r.Int(0, 1)),
                6 => new LetNum("n" + r.Int(0, 1)),
                _ => new LetList("wl" + r.Int(0, 1))
            };
            lets.Add(l); s = Declare(s, l);
        }
        return new Hist(lets, GenTab(r, s, size));
    }

    /// <summary>A let name: usually fresh, sometimes a table's own name, which then hides that table for the rest of the scope.</summary>
    private static string LetName(PropRng r, Scope s, string prefix, int max) => FreeTables(s) is { Length: > 3 } free && r.Bool(0.25) ? r.Pick(free) : prefix + r.Int(0, max);

    /// <summary>`let f = (P:(a:string)) { let i = ...; body }`. f shares its name pool with scalar functions, so redefinition happens.</summary>
    private static LetFn GenLetFn(PropRng r, Scope s, int d)
    {
        var p = FreeTables(s) is { Length: > 3 } free && r.Bool(0.3) ? r.Pick(free) : "P";
        var inner = s.WithTab([p]); var lets = new List<LetTabular>();
        for (int i = 0, n = r.Int(0, 2); i < n; i++) { var l = new LetTabular(LetName(r, inner, "i", 1), "plain", GenTab(r, inner, Math.Max(0, d - 1))); lets.Add(l); inner = Declare(inner, l); }
        return new LetFn("f" + r.Int(0, 1), p, lets, GenTab(r, inner, d));
    }

    // Legality: the same scope walk the generator uses. Shrinking keeps only histories that pass it.
    private static bool Valid(Hist h)
    {
        var s = Scope.Empty;
        foreach (var l in h.Lets)
        {
            switch (l)
            {
                case LetTabular t: if (!ValidTab(t.Body, s)) return false; break;
                case LetFn f:
                    {
                        var inner = s.WithTab([f.Param]);
                        foreach (var i in f.Inner) { if (!ValidTab(i.Body, inner)) return false; inner = Declare(inner, i); }
                        if (!ValidTab(f.Body, inner)) return false;
                        break;
                    }
                case LetScalarFn g: if (!ValidTab(g.Body, s)) return false; break;
            }
            s = Declare(s, l);
        }
        return ValidTab(h.Final, s);
    }

    private static bool ValidTab(Tab t, Scope s) => t switch
    {
        TableRef x => !s.Binds(x.Name),
        NameRef x => s.Tab.Contains(x.Name),
        Paren p => ValidTab(p.Inner, s),
        Piped p => ValidTab(p.Src, s) && ValidOp(p.Op, s.WithTab(AsNames(p.Src))),
        UnionOf u => u.Legs.Count >= 1 && u.Legs.All(l => l is Wildcard || ValidTab(l, s)),
        FindIn f => f.Tables.Count >= 1 && f.Tables.All(x => !s.Binds(x)),
        CallFn c => c.Arg is null ? s.SFn.Contains(c.Fn) : s.Fn.Contains(c.Fn) && IsSimple(c.Arg) && ValidTab(c.Arg, s),
        _ => false // a wildcard outside a union leg
    };

    private static bool ValidOp(Op o, Scope s) => o switch
    {
        Filter f => f.Scalar is null || s.Num.Contains(f.Scalar),
        Join j => (j.Parens || IsSimple(j.Right)) && ValidTab(j.Right, s),
        Lookup l => (l.Parens || IsSimple(l.Right)) && ValidTab(l.Right, s),
        UnionWith u => u.Right is Wildcard || ValidTab(u.Right, s),
        InList i => (i.ProjectColumn || IsSimple(i.Right)) && ValidTab(i.Right, s),
        InScalar i => s.Lst.Contains(i.Name),
        ScalarCall c => s.SEx.Contains(c.Fn),
        ScalarSub x => ValidTab(x.Right, s),
        _ => true
    };

    // ---------- shrinking: drop a let, or replace a node by one of its parts ----------
    private static IEnumerable<Hist> ShrinkHist(Hist h)
    {
        IEnumerable<Hist> All()
        {
            for (var i = 0; i < h.Lets.Count; i++) yield return h with { Lets = h.Lets.Where((_, j) => j != i).ToList() };
            foreach (var t in Rewrites(h.Final)) yield return h with { Final = t };
            for (var i = 0; i < h.Lets.Count; i++)
            {
                Hist With(Let l) { var copy = h.Lets.ToList(); copy[i] = l; return h with { Lets = copy }; }
                switch (h.Lets[i])
                {
                    case LetTabular t:
                        if (t.Kind != "plain") yield return With(t with { Kind = "plain" });
                        foreach (var b in Rewrites(t.Body)) yield return With(t with { Body = b });
                        break;
                    case LetFn f:
                        for (var k = 0; k < f.Inner.Count; k++) yield return With(f with { Inner = f.Inner.Where((_, j) => j != k).ToList() });
                        foreach (var b in Rewrites(f.Body)) yield return With(f with { Body = b });
                        for (var k = 0; k < f.Inner.Count; k++)
                            foreach (var b in Rewrites(f.Inner[k].Body)) { var inner = f.Inner.ToList(); inner[k] = inner[k] with { Body = b }; yield return With(f with { Inner = inner }); }
                        break;
                    case LetScalarFn g:
                        foreach (var b in Rewrites(g.Body)) yield return With(g with { Body = b });
                        break;
                }
            }
        }
        return All().Where(Valid);
    }

    private static IEnumerable<Tab> Rewrites(Tab t)
    {
        switch (t)
        {
            case Paren p:
                yield return p.Inner;
                foreach (var x in Rewrites(p.Inner)) yield return new Paren(x);
                break;
            case Piped p:
                yield return p.Src;
                if (Right(p.Op) is { } right)
                {
                    yield return right;
                    foreach (var x in Rewrites(right)) yield return p with { Op = WithRight(p.Op, x) };
                }
                if (p.Op is not (Take or As)) yield return p with { Op = new Take() };
                foreach (var x in Rewrites(p.Src)) yield return p with { Src = x };
                break;
            case UnionOf u:
                foreach (var l in u.Legs.Where(l => l is not Wildcard)) yield return l;
                for (var i = 0; i < u.Legs.Count && u.Legs.Count > 2; i++) yield return new UnionOf(u.Legs.Where((_, j) => j != i).ToList());
                for (var i = 0; i < u.Legs.Count; i++)
                    foreach (var x in Rewrites(u.Legs[i])) { var legs = u.Legs.ToList(); legs[i] = x; yield return new UnionOf(legs); }
                break;
            case FindIn f when f.Tables.Count > 1:
                yield return f with { Tables = [f.Tables[0]] };
                yield return new TableRef(f.Tables[0]);
                break;
            case FindIn f:
                yield return new TableRef(f.Tables[0]);
                break;
            case CallFn { Arg: { } arg }:
                yield return arg;
                break;
        }
    }

    private static Tab? Right(Op o) => o switch { Join j => j.Right, Lookup l => l.Right, UnionWith u => u.Right, InList i => i.Right, ScalarSub x => x.Right, _ => null };
    private static Op WithRight(Op o, Tab r) => o switch
    {
        Join j => j with { Right = r, Parens = j.Parens || !IsSimple(r) },
        Lookup l => l with { Right = r, Parens = l.Parens || !IsSimple(r) },
        UnionWith u => u with { Right = r },
        InList i => i with { Right = r, ProjectColumn = i.ProjectColumn || !IsSimple(r) },
        ScalarSub x => x with { Right = r },
        _ => o
    };

    // ---------- rendering ----------
    public sealed record Style(bool Lines, bool Comments, IReadOnlyDictionary<string, string>? Rename)
    {
        public static readonly Style Plain = new(false, false, null);
    }

    private static string Render(Hist h, Style st)
    {
        string N(string n) => st.Rename is not null && st.Rename.TryGetValue(n, out var m) ? m : n;
        var pipe = st.Lines ? "\n| " : " | ";
        string Leg(Tab t) => t is TableRef or NameRef or Wildcard ? T(t) : "(" + T(t) + ")";
        string T(Tab t) => t switch
        {
            TableRef x => x.Name,
            NameRef x => N(x.Name),
            Wildcard w => w.Prefix + "*",
            Paren p => "(" + T(p.Inner) + ")",
            Piped p => T(p.Src) + pipe + O(p.Op),
            UnionOf u => "union " + string.Join(", ", u.Legs.Select(Leg)),
            FindIn f => (f.Search ? "search in (" : "find in (") + string.Join(", ", f.Tables) + (f.Search ? ") 'x'" : ") where a == 'x'"),
            CallFn c => N(c.Fn) + "(" + (c.Arg is null ? "'x'" : T(c.Arg)) + ")",
            _ => throw new InvalidOperationException(t.ToString())
        };
        string O(Op o) => o switch
        {
            Filter f => "where " + (f.ParenColumn ? $"({f.Column})" : f.Column) + (f.Scalar is null ? " == 'x'" : $" > {N(f.Scalar)}"),
            Summarize => "summarize c = count() by a",
            Project => "project a, b",
            Take => "take 5",
            Join j => "join kind=inner " + (j.Parens ? "(" + T(j.Right) + ")" : T(j.Right)) + " on a",
            Lookup l => "lookup kind=leftouter " + (l.Parens ? "(" + T(l.Right) + ")" : T(l.Right)) + " on a",
            InColumns c => $"where a in ({c.Column}, 'x')",
            ScalarCall c => $"where {N(c.Fn)}({c.Column}) == 'yx'",
            UnionWith u => "union " + Leg(u.Right),
            InList i => "where a in (" + T(i.Right) + (i.ProjectColumn ? pipe + "project a" : "") + ")",
            InScalar i => $"where a in ({N(i.Name)})",
            ScalarSub x => "extend c = toscalar(" + T(x.Right) + pipe + "count)",
            As a => "as " + N(a.Name),
            _ => throw new InvalidOperationException(o.ToString())
        };
        var sb = new StringBuilder();
        foreach (var l in h.Lets)
        {
            if (st.Comments) sb.Append("// reads SigninLogs | join (Syslog)\n");
            sb.Append(l switch
            {
                LetTabular t => $"let {N(t.Name)} = " + t.Kind switch { "view" => "view() { " + T(t.Body) + " }", "materialize" => "materialize(" + T(t.Body) + ")", _ => T(t.Body) },
                LetFn f => $"let {N(f.Name)} = ({N(f.Param)}:(a:string)) {{ " + string.Concat(f.Inner.Select(i => $"let {N(i.Name)} = {T(i.Body)}; ")) + $"{T(f.Body)} }}",
                LetScalarExprFn e => $"let {N(e.Name)} = (k:string) {{ strcat(k, 'x') }}",
                LetScalarFn g => $"let {N(g.Name)} = (k:string) {{ {T(g.Body)}{pipe}where a == k }}",
                LetNum n => $"let {N(n.Name)} = 5",
                LetList w => $"let {N(w.Name)} = dynamic(['x'])",
                _ => throw new InvalidOperationException(l.ToString())
            }).Append(';').Append(st.Lines ? "\n" : " ");
        }
        if (st.Comments) sb.Append("// find in (AuditLogs) | union OfficeActivity\n");
        sb.Append(T(h.Final));
        if (st.Comments) sb.Append("\n// SecurityEvent\n");
        return sb.ToString();
    }

    /// <summary>Every name the query declares (lets, parameters, `as`), for consistent renaming.</summary>
    private static IEnumerable<string> Declared(Hist h)
    {
        IEnumerable<string> InTab(Tab t) => t switch
        {
            Paren p => InTab(p.Inner),
            Piped p => InTab(p.Src).Concat(p.Op is As a ? [a.Name] : []).Concat(Right(p.Op) is { } r ? InTab(r) : []),
            UnionOf u => u.Legs.SelectMany(InTab),
            CallFn { Arg: { } a } => InTab(a),
            _ => []
        };
        foreach (var l in h.Lets)
        {
            yield return l.Name;
            if (l is LetFn f) { yield return f.Param; foreach (var i in f.Inner) yield return i.Name; }
            foreach (var n in Bodies(l).SelectMany(InTab)) yield return n;
        }
        foreach (var n in InTab(h.Final)) yield return n;
    }

    // ---------- model: the tables the generator wrote as free names, find tables, and wildcard patterns ----------
    private static IEnumerable<Tab> Nodes(Tab t)
    {
        yield return t;
        var kids = t switch
        {
            Paren p => [p.Inner],
            Piped p => Right(p.Op) is { } r ? new[] { p.Src, r } : [p.Src],
            UnionOf u => u.Legs.ToArray(),
            CallFn { Arg: { } a } => [a],
            _ => Array.Empty<Tab>()
        };
        foreach (var k in kids) foreach (var n in Nodes(k)) yield return n;
    }

    private static HashSet<string> Model(Hist h)
    {
        var bodies = h.Lets.SelectMany(Bodies).Append(h.Final);
        var expected = new HashSet<string>(StringComparer.Ordinal);
        foreach (var n in bodies.SelectMany(Nodes))
        {
            if (n is TableRef t) expected.Add(t.Name);
            else if (n is FindIn f) expected.UnionWith(f.Tables);
            else if (n is Wildcard w) expected.Add(w.Prefix + "*");
        }
        return expected;
    }

    // ---------- driver ----------
    private static IReadOnlyList<string> Observe(string query) => KqlDependencyExtractor.Extract(query).Tables;

    // ---------- checks: each returns the violated law, or null ----------
    internal static string? CheckFindsEvery(IReadOnlySet<string> expected, IReadOnlyList<string> observed)
    {
        var missing = expected.Where(e => !observed.Contains(e, StringComparer.Ordinal)).Order(StringComparer.Ordinal).ToList();
        return missing.Count == 0 ? null : $"L1 finds every table: missing [{string.Join(", ", missing)}], got [{string.Join(", ", observed)}]";
    }

    internal static string? CheckNothingElse(IReadOnlySet<string> expected, IReadOnlyList<string> observed)
    {
        var extra = observed.Where(o => !expected.Contains(o)).ToList();
        return extra.Count == 0 ? null : $"L2 reports nothing that is not a table: extra [{string.Join(", ", extra)}], expected [{string.Join(", ", expected.Order(StringComparer.Ordinal))}]";
    }

    internal static string? CheckNoThrow(Func<KqlDependencies> call)
    {
        try { var d = call(); return d is null || d.Tables is null || d.Functions is null || d.Watchlists is null ? "L3 never throws: returned null" : null; }
        catch (Exception ex) { return $"L3 never throws: {ex.GetType().Name}: {ex.Message}"; }
    }

    internal static string? CheckClean(IReadOnlyList<string> first, IReadOnlyList<string> second)
    {
        if (!first.SequenceEqual(first.Order(StringComparer.OrdinalIgnoreCase), StringComparer.Ordinal)) return $"L4 clean list: not sorted [{string.Join(", ", first)}]";
        if (first.Distinct(StringComparer.OrdinalIgnoreCase).Count() != first.Count) return $"L4 clean list: duplicates [{string.Join(", ", first)}]";
        if (!first.SequenceEqual(second, StringComparer.Ordinal)) return $"L4 clean list: differs between calls [{string.Join(", ", first)}] vs [{string.Join(", ", second)}]";
        return null;
    }

    internal static string? CheckSpelling(IReadOnlyList<string> plain, IReadOnlyList<string> variant) =>
        plain.SequenceEqual(variant, StringComparer.Ordinal) ? null : $"L5 spelling does not change the answer: [{string.Join(", ", plain)}] vs [{string.Join(", ", variant)}]";

    private static void Hold(string? violation, string query) { if (violation is not null) throw new XunitException($"{violation}\nquery: {query.Replace("\n", "\\n")}"); }

    // ---------- constructed histories: one per boundary, run every time ----------
    private static readonly (string Name, Hist H)[] Constructed =
    [
        ("let alias", new([new LetTabular("v0", "plain", new TableRef("SigninLogs"))], new Piped(new NameRef("v0"), new Take()))),
        ("let chain", new([new LetTabular("v0", "plain", new TableRef("SigninLogs")), new LetTabular("v1", "plain", new Piped(new NameRef("v0"), new Filter("a", null)))], new NameRef("v1"))),
        ("view", new([new LetTabular("v0", "view", new TableRef("AuditLogs"))], new NameRef("v0"))),
        ("materialize bare table", new([new LetTabular("v0", "materialize", new TableRef("SecurityEvent"))], new NameRef("v0"))),
        ("let named like the table it filters", new([new LetTabular("SigninLogs", "plain", new Piped(new TableRef("SigninLogs"), new Filter("a", null)))], new NameRef("SigninLogs"))),
        ("let redefined", new([new LetTabular("v0", "plain", new TableRef("SigninLogs")), new LetTabular("v0", "plain", new TableRef("AuditLogs"))], new NameRef("v0"))),
        ("as then self-join", new([], new Piped(new Piped(new TableRef("SigninLogs"), new As("s0")), new Join(new Piped(new NameRef("s0"), new Filter("a", null)), true)))),
        ("parameter named like a table", new([new LetFn("f0", "SigninLogs", [], new Piped(new NameRef("SigninLogs"), new Take()))], new Piped(new CallFn("f0", new TableRef("AuditLogs")), new UnionWith(new TableRef("SigninLogs"))))),
        ("in (Table)", new([], new Piped(new TableRef("AuditLogs"), new InList(new TableRef("SigninLogs"), false)))),
        ("in (let)", new([new LetTabular("v0", "plain", new TableRef("SigninLogs"))], new Piped(new TableRef("AuditLogs"), new InList(new NameRef("v0"), false)))),
        ("in (scalar list)", new([new LetList("wl0")], new Piped(new TableRef("AuditLogs"), new InScalar("wl0")))),
        ("find in", new([], new FindIn(["SigninLogs", "AuditLogs"], false))),
        ("search in", new([], new FindIn(["SigninLogs", "AuditLogs"], true))),
        ("wildcard union", new([], new UnionOf([new Wildcard("Custom"), new TableRef("AuditLogs")]))),
        ("unused let", new([new LetTabular("v0", "plain", new TableRef("SigninLogs"))], new TableRef("AuditLogs"))),
        ("scalar-parameter function", new([new LetScalarFn("g0", new TableRef("AuditLogs"))], new CallFn("g0", null))),
        ("scalar let in a filter", new([new LetNum("n0")], new Piped(new TableRef("AuditLogs"), new Filter("b", "n0")))),
        ("join, lookup, toscalar", new([], new Piped(new Piped(new Piped(new TableRef("SigninLogs"), new Join(new TableRef("AuditLogs"), false)), new Lookup(new TableRef("Syslog"), false)), new ScalarSub(new TableRef("OfficeActivity"))))),
        ("let inside a function body", new([new LetFn("f0", "P", [new LetTabular("i0", "plain", new Piped(new NameRef("P"), new Take()))], new Piped(new NameRef("i0"), new Join(new TableRef("AuditLogs"), true)))], new CallFn("f0", new TableRef("SigninLogs")))),
        ("inner let named like an outer table", new([new LetFn("f0", "P", [new LetTabular("Syslog", "plain", new NameRef("P"))], new NameRef("Syslog"))], new Piped(new CallFn("f0", new TableRef("SigninLogs")), new UnionWith(new TableRef("Syslog"))))),
        ("as named like a table", new([], new Piped(new Piped(new TableRef("SigninLogs"), new As("SigninLogs")), new Join(new NameRef("SigninLogs"), true)))),
        ("as before the pipe that binds it", new([], new Piped(new Piped(new Piped(new TableRef("AuditLogs"), new Join(new TableRef("SigninLogs"), true)), new As("SigninLogs")), new UnionWith(new NameRef("SigninLogs"))))),
        ("in (column, literal)", new([], new Piped(new TableRef("AuditLogs"), new InColumns("Account")))),
        ("scalar function on a column", new([new LetScalarExprFn("f0")], new Piped(new TableRef("AuditLogs"), new ScalarCall("f0", "Account")))),
        ("function redefined as tabular", new([new LetScalarExprFn("f0"), new LetFn("f0", "P", [], new NameRef("P"))], new CallFn("f0", new TableRef("SigninLogs")))),
        ("function redefined as scalar", new([new LetFn("f0", "P", [], new NameRef("P")), new LetScalarExprFn("f0")], new Piped(new TableRef("AuditLogs"), new ScalarCall("f0", "Account")))),
        ("parenthesised column", new([], new Piped(new TableRef("AuditLogs"), new Filter("Account", null, true)))),
        ("unparenthesised lookup", new([], new Piped(new TableRef("SigninLogs"), new Lookup(new TableRef("AuditLogs"), false)))),
    ];

    private static int Runs(int baseRuns) => baseRuns * (int.TryParse(Environment.GetEnvironmentVariable("DROVER_ORACLE_RUNS_MULTIPLIER"), out var m) && m > 0 ? m : 1);

    private static Func<PropRng, Hist> Histories()
    {
        var trial = 0; // sizes grow over the campaign, so the first failure is usually already small
        return r => GenHist(r, 1 + trial++ / 40 % 6);
    }

    // ---------- the laws ----------
    [Fact]
    public void L1_FindsEveryTable()
    {
        foreach (var (name, h) in Constructed) Hold(CheckFindsEvery(Model(h), Observe(h.ToString())) is { } v ? $"[{name}] {v}" : null, h.ToString());
        Prop.ForAll("L1 finds every table", Histories(), h => Hold(CheckFindsEvery(Model(h), Observe(h.ToString())), h.ToString()), ShrinkHist, trials: Runs(400));
    }

    [Fact]
    public void L2_ReportsNothingThatIsNotATable()
    {
        foreach (var (name, h) in Constructed) Hold(CheckNothingElse(Model(h), Observe(h.ToString())) is { } v ? $"[{name}] {v}" : null, h.ToString());
        Prop.ForAll("L2 nothing else", Histories(), h => Hold(CheckNothingElse(Model(h), Observe(h.ToString())), h.ToString()), ShrinkHist, trials: Runs(400));
    }

    [Fact]
    public void L3_NeverThrows()
    {
        const string soup = "SigninLogs AuditLogs let view materialize find search in union join as ( ) { } [ ] ; , | ' \" // /* * = == ! < > . - _ \n 0 1 x";
        Prop.ForAll("L3 never throws", r => r.Int(0, 3) switch
        {
            0 => r.ArbitraryText(0, 64),
            1 => string.Join(" ", Enumerable.Range(0, r.Int(0, 24)).Select(_ => r.Pick(soup.Split(' ')))),
            2 => r.StringFrom(soup, 0, 80),
            _ => GenHist(r, r.Int(1, 4)).ToString() is var q ? q[..r.Int(0, q.Length)] : ""
        }, q => Hold(CheckNoThrow(() => KqlDependencyExtractor.Extract(q)), q), Shrink.String, trials: Runs(600));
        Hold(CheckNoThrow(() => KqlDependencyExtractor.Extract(null)), "<null>");
    }

    [Fact]
    public void L4_ListIsSortedDistinctAndStable()
    {
        foreach (var (_, h) in Constructed) Hold(CheckClean(Observe(h.ToString()), Observe(h.ToString())), h.ToString());
        Prop.ForAll("L4 clean list", Histories(), h => Hold(CheckClean(Observe(h.ToString()), Observe(h.ToString())), h.ToString()), ShrinkHist, trials: Runs(300));
    }

    [Fact]
    public void L5_SpellingDoesNotChangeTheAnswer()
    {
        Style Variant(PropRng r, Hist h)
        {
            var rename = r.Bool() ? Declared(h).Distinct().Select((n, i) => (n, i)).ToDictionary(p => p.n, p => $"r{p.i}_{p.n}") : null;
            return new Style(r.Bool(), r.Bool(), rename);
        }
        foreach (var (_, h) in Constructed)
        {
            var renamed = Declared(h).Distinct().ToDictionary(n => n, n => "zz_" + n);
            Hold(CheckSpelling(Observe(h.ToString()), Observe(Render(h, new Style(true, true, renamed)))), Render(h, new Style(true, true, renamed)));
        }
        Prop.ForAll("L5 spelling", r => { var h = GenHist(r, r.Int(1, 5)); return (h, Variant(r, h)); },
            p => Hold(CheckSpelling(Observe(p.h.ToString()), Observe(Render(p.h, p.Item2))), Render(p.h, p.Item2)), trials: Runs(300));
    }

    // ---------- second witness: the model must agree with Kusto's own resolver, and every history must be valid KQL ----------
    private static readonly GlobalState Workspace = GlobalState.Default.WithDatabase(new DatabaseSymbol("ws",
        Tables.Select(t => (Symbol)new TableSymbol(t, "(TimeGenerated:datetime, a:string, b:long, Account:string, UserPrincipalName:string)")).ToArray()));

    private static HashSet<string> Resolver(string q) =>
        KustoCode.ParseAndAnalyze(q, Workspace).Syntax.GetDescendants<SyntaxNode>().Select(n => n.ReferencedSymbol).OfType<TableSymbol>()
            .Select(t => t.Name).Where(Tables.Contains).ToHashSet(StringComparer.Ordinal);

    private static void AgreesWithKusto(Hist h, string label)
    {
        var q = h.ToString();
        if (!Valid(h)) throw new XunitException($"[{label}] history is not legal under the grammar: {q}");
        var syntax = KustoCode.Parse(q).GetSyntaxDiagnostics();
        if (syntax.Count > 0) throw new XunitException($"[{label}] generated KQL has a syntax error ({syntax[0].Message}): {q}");
        // Kusto expands a wildcard leg to the workspace tables it matches, except tables hidden by a let declared before it; the
        // model keeps the pattern (decision above), so expand it the same way, per body, only for this comparison.
        var model = Model(h).Where(t => !t.EndsWith('*')).ToHashSet(StringComparer.Ordinal);
        for (var i = 0; i <= h.Lets.Count; i++)
        {
            // Only an earlier view() let replaces a same-named table in Kusto's wildcard expansion; a plain or materialize let does not.
            var hidden = h.Lets.Take(i).OfType<LetTabular>().Where(l => l.Kind == "view").Select(l => l.Name).ToHashSet(StringComparer.Ordinal);
            var bodies = i < h.Lets.Count ? Bodies(h.Lets[i]) : [h.Final];
            foreach (var w in bodies.SelectMany(Nodes).OfType<Wildcard>()) model.UnionWith(Tables.Where(x => x.StartsWith(w.Prefix, StringComparison.Ordinal) && !hidden.Contains(x)));
        }
        var kusto = Resolver(q);
        // Kusto's analyzer lets an `| as X` name hide table X in every later statement; the docs promise it only for the rest of
        // its pipeline, so the model reports X there. A table that is also an `as` name is not compared (see Limits).
        var asNames = h.Lets.SelectMany(Bodies).Append(h.Final).SelectMany(Nodes).OfType<Piped>().Select(p => p.Op).OfType<As>().Select(a => a.Name).ToHashSet(StringComparer.Ordinal);
        model.ExceptWith(asNames); kusto.ExceptWith(asNames);
        if (!model.SetEquals(kusto)) throw new XunitException($"[{label}] model [{string.Join(", ", model.Order())}] != Kusto resolver [{string.Join(", ", kusto.Order())}]: {q}");
    }

    [Fact]
    public void Model_AgreesWithKustoResolver_AndHistoriesAreValidKql()
    {
        foreach (var (name, h) in Constructed) AgreesWithKusto(h, name);
        Prop.ForAll("model vs Kusto", Histories(), h => AgreesWithKusto(h, "generated"), ShrinkHist, trials: Runs(400));
    }

    // ---------- calibration: a wrong answer that each check must reject, under its own law ----------
    private static Hist C(string name) => Constructed.Single(c => c.Name == name).H;

    [Fact]
    public void Calibration_EachCheckRejectsAWrongAnswer()
    {
        var alias = C("let alias"); var asJoin = C("as then self-join");
        Assert.StartsWith("L1", CheckFindsEvery(Model(alias), []));                                            // table dropped
        Assert.Null(CheckFindsEvery(Model(alias), ["SigninLogs"]));
        Assert.StartsWith("L2", CheckNothingElse(Model(asJoin), ["SigninLogs", "s0"]));                        // `as` name reported
        Assert.Null(CheckNothingElse(Model(asJoin), ["SigninLogs"]));
        Assert.StartsWith("L3", CheckNoThrow(() => throw new InvalidOperationException("boom")));
        Assert.StartsWith("L4", CheckClean(["Syslog", "AuditLogs"], ["Syslog", "AuditLogs"]));                // unsorted
        Assert.StartsWith("L4", CheckClean(["AuditLogs", "auditlogs"], ["AuditLogs", "auditlogs"]));          // duplicate ignoring case
        Assert.StartsWith("L4", CheckClean(["AuditLogs"], ["AuditLogs", "Syslog"]));                          // unstable
        Assert.StartsWith("L5", CheckSpelling(["SigninLogs"], ["SigninLogs", "zz_v0"]));                       // a renamed let leaks
        Assert.Throws<XunitException>(() => AgreesWithKusto(alias with { Final = new NameRef("nope") }, "calibration")); // illegal history
    }
}
