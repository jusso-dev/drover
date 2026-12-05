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
    public sealed record TableRef(string Name, bool Bracketed = false, bool ViaTableCall = false) : Tab; // a free name in a source position: a table
    public sealed record NameRef(string Name) : Tab;                                                      // a let, `as` or parameter name in scope
    public sealed record Wildcard(string Prefix) : Tab;                                                   // only as a union leg
    public sealed record Paren(Tab Inner) : Tab;
    public sealed record ExternalData : Tab;                                                              // externaldata(...)[...] with (format="csv")
    public sealed record Piped(Tab Src, Op Op) : Tab;
    public sealed record UnionOf(List<Tab> Legs, string? WithSource = null) : Tab;
    public sealed record FindIn(List<string> Tables, bool Search) : Tab;
    public sealed record CallFn(string Fn, Tab? Arg, bool ParenArg = false) : Tab;                        // Arg null: a scalar-parameter function called with 'x'
    public sealed record CallMultiFn(string Fn, Tab First, Tab? Second, bool Named, bool ParenArgs = false) : Tab; // multi-param (P, k, [Q])

    public abstract record Op;
    public sealed record Filter(string Column, string? Scalar, int ParenDepth = 0, bool LiteralNoise = false) : Op;
    public sealed record ExtendParen(string Column) : Op;                                                 // extend x = (Column)
    public sealed record Summarize : Op;
    public sealed record Project : Op;
    public sealed record Take : Op;
    public sealed record Join(Tab Right, bool Parens) : Op;
    public sealed record Lookup(Tab Right, bool Parens = true) : Op;
    public sealed record UnionWith(Tab Right, string? WithSource = null) : Op;
    public sealed record InList(Tab Right, bool ProjectColumn) : Op;
    public sealed record InScalar(string Name) : Op;
    public sealed record InColumns(string Column, bool ParenLeft = false) : Op;                           // where (a) in (Column, 'x'): a scalar list
    public sealed record ScalarCall(string Fn, string Column) : Op;                                       // where f(Column) == 'yx': a scalar function on a column
    public sealed record ScalarSub(Tab Right) : Op;
    public sealed record As(string Name, bool HintMaterialized = false) : Op;
    public sealed record InvokeOp(string Fn, Tab? SecondArg, bool Named, string? ScalarCol = null) : Op;  // | invoke fn('x', [SecondArg])

    public abstract record Let(string Name);
    public sealed record LetTabular(string Name, string Kind, Tab Body) : Let(Name);                      // Kind: plain | materialize | view
    public sealed record LetFn(string Name, string Param, List<LetTabular> Inner, Tab Body) : Let(Name);  // tabular parameter, lets inside the body
    public sealed record LetMultiFn(string Name, string Param1, string ScalarParam, string? Param2, List<LetTabular> Inner, Tab Body) : Let(Name); // (P:(a:string), k:string[, Q:(a:string)])
    public sealed record LetScalarFn(string Name, Tab Body) : Let(Name);                                  // (k:string) { Body | where a == k }
    public sealed record LetScalarExprFn(string Name) : Let(Name);                                        // (k:string) { strcat(k, 'x') }
    public sealed record LetNum(string Name) : Let(Name);
    public sealed record LetList(string Name) : Let(Name);

    private static IEnumerable<Tab> Bodies(Let l) => l switch
    {
        LetTabular t => [t.Body],
        LetFn f => f.Inner.Select(i => i.Body).Append(f.Body),
        LetMultiFn m => m.Inner.Select(i => i.Body).Append(m.Body),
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

    private sealed record MultiSig(string Param1, string ScalarParam, string? Param2);

    private sealed record Scope(
        ImmutableHashSet<string> Tab,
        ImmutableHashSet<string> Fn,
        ImmutableDictionary<string, MultiSig> MultiFn,
        ImmutableHashSet<string> SFn,
        ImmutableHashSet<string> SEx,
        ImmutableHashSet<string> Num,
        ImmutableHashSet<string> Lst)
    {
        public static readonly Scope Empty = new([], [], ImmutableDictionary<string, MultiSig>.Empty, [], [], [], []);
        public bool Binds(string n) => Tab.Contains(n) || Fn.Contains(n) || MultiFn.ContainsKey(n) || SFn.Contains(n) || SEx.Contains(n) || Num.Contains(n) || Lst.Contains(n);
        public Scope WithTab(IEnumerable<string> names) => names.Aggregate(this, (s, n) => s.Declare(n, "tab"));
        /// <summary>A redeclared name takes its new kind (`let f = (k:string) {...}; let f = (T:(*)) {...}` leaves f tabular).</summary>
        public Scope Declare(string n, string kind, MultiSig? multi = null)
        {
            var s = new Scope(Tab.Remove(n), Fn.Remove(n), MultiFn.Remove(n), SFn.Remove(n), SEx.Remove(n), Num.Remove(n), Lst.Remove(n));
            return kind switch
            {
                "tab" => s with { Tab = s.Tab.Add(n) }, "fn" => s with { Fn = s.Fn.Add(n) },
                "mfn" => s with { MultiFn = s.MultiFn.SetItem(n, multi!) },
                "sfn" => s with { SFn = s.SFn.Add(n) },
                "sex" => s with { SEx = s.SEx.Add(n) }, "num" => s with { Num = s.Num.Add(n) }, _ => s with { Lst = s.Lst.Add(n) }
            };
        }
    }

    private static Scope Declare(Scope s, Let l) => l switch
    {
        LetMultiFn m => s.Declare(m.Name, "mfn", new MultiSig(m.Param1, m.ScalarParam, m.Param2)),
        _ => s.Declare(l.Name, l switch
        {
            LetTabular => "tab", LetFn => "fn", LetScalarFn => "sfn", LetScalarExprFn => "sex", LetNum => "num", _ => "lst"
        })
    };

    private static List<string> Sorted(IEnumerable<string> s) => s.Order(StringComparer.Ordinal).ToList();
    private static bool IsSimple(Tab t) => t is TableRef { Bracketed: false, ViaTableCall: false } or NameRef;
    private static string[] FreeTables(Scope s) => Tables.Where(t => !s.Binds(t)).ToArray();

    /// <summary>Names an `as` in this pipeline has bound for the operators after it.</summary>
    private static IEnumerable<string> AsNames(Tab t) => t is Piped p ? AsNames(p.Src).Concat(p.Op is As a ? [a.Name] : []) : [];

    // ---------- grammar ----------
    private static Tab Simple(PropRng r, Scope s, bool allowForms = false)
    {
        var free = FreeTables(s);
        if (s.Tab.Count > 0 && (free.Length == 0 || r.Bool(0.4))) return new NameRef(r.Pick(Sorted(s.Tab)));
        var t = r.Pick(free);
        if (!allowForms) return new TableRef(t);
        return r.Int(0, 10) switch
        {
            0 => new TableRef(t, Bracketed: true),
            1 => new TableRef(t, ViaTableCall: true),
            _ => new TableRef(t)
        };
    }

    private static Tab GenTab(PropRng r, Scope s, int depth)
    {
        if (depth <= 0) return Simple(r, s, allowForms: true);
        switch (r.Int(0, 13))
        {
            case 0: case 1: return Simple(r, s, allowForms: true);
            case 2:
                if (s.MultiFn.Count > 0 && r.Bool(0.45))
                {
                    var fn = r.Pick(Sorted(s.MultiFn.Keys));
                    var sig = s.MultiFn[fn];
                    return new CallMultiFn(fn, Simple(r, s), sig.Param2 is null ? null : Simple(r, s), r.Bool(0.5), r.Bool(0.3));
                }
                if (s.Fn.Count > 0 && r.Bool(0.6)) return new CallFn(r.Pick(Sorted(s.Fn)), Simple(r, s), r.Bool(0.3));
                if (s.SFn.Count > 0) return new CallFn(r.Pick(Sorted(s.SFn)), null);
                return Simple(r, s, allowForms: true);
            case 3: return new Paren(GenTab(r, s, depth - 1));
            case 4: case 5: case 6:
                {
                    var src = GenTab(r, s, depth - 1);
                    return new Piped(src, GenOp(r, s.WithTab(AsNames(src)), depth - 1));
                }
            case 7:
                return new UnionOf(
                    Enumerable.Range(0, r.Int(2, 3)).Select(_ => r.Bool(0.15) ? new Wildcard(r.Pick(Prefixes)) : GenTab(r, s, depth - 1)).ToList(),
                    r.Bool(0.35) ? "src_tbl" : null);
            case 8:
                {
                    var free = FreeTables(s); var a = r.Pick(free); var b = r.Pick(free);
                    return new FindIn(a == b ? [a] : [a, b], r.Bool());
                }
            case 9: return new ExternalData();
            default:
                {
                    var n = AsName(r, s);
                    var src = new Piped(GenTab(r, s, depth - 1), new As(n, r.Bool(0.35)));
                    Tab right = r.Bool() ? new NameRef(n) : new Piped(new NameRef(n), new Filter(r.Pick(Columns), null));
                    return new Piped(src, r.Bool() ? new Join(right, true) : new UnionWith(right, r.Bool(0.3) ? "src_tbl" : null));
                }
        }
    }

    /// <summary>An `as` name: usually fresh, sometimes a table's own name (`SigninLogs | as SigninLogs`).</summary>
    private static string AsName(PropRng r, Scope s) => FreeTables(s) is { Length: > 3 } free && r.Bool(0.25) ? r.Pick(free) : "s" + r.Int(0, 2);

    private static Op GenOp(PropRng r, Scope s, int depth)
    {
        switch (r.Int(0, 16))
        {
            case 0: return new Filter(r.Pick(Columns), s.Num.Count > 0 && r.Bool() ? r.Pick(Sorted(s.Num)) : null, r.Int(0, 3), r.Bool(0.25));
            case 1: return new Summarize();
            case 2: return r.Bool() ? new Project() : new InColumns(r.Pick(Columns), r.Bool(0.35));
            case 3: return s.SEx.Count > 0 ? new ScalarCall(r.Pick(Sorted(s.SEx)), r.Pick(Columns)) : new ExtendParen(r.Pick(Columns));
            case 4: { var right = GenTab(r, s, depth); return new Join(right, !IsSimple(right) || r.Bool()); }
            case 5: { var right = GenTab(r, s, depth); return new Lookup(right, !IsSimple(right) || r.Bool()); }
            case 6: return new UnionWith(r.Bool(0.15) ? new Wildcard(r.Pick(Prefixes)) : GenTab(r, s, depth), r.Bool(0.35) ? "src_tbl" : null);
            case 7: { var right = r.Bool() ? Simple(r, s) : GenTab(r, s, depth); return new InList(right, !IsSimple(right) || r.Bool(0.3)); }
            case 8: return s.Lst.Count > 0 ? new InScalar(r.Pick(Sorted(s.Lst))) : new Take();
            case 9: return new ScalarSub(GenTab(r, s, depth));
            case 10: return new Take();
            case 11:
                if (s.MultiFn.Count > 0)
                {
                    var fn = r.Pick(Sorted(s.MultiFn.Keys));
                    var sig = s.MultiFn[fn];
                    return new InvokeOp(fn, sig.Param2 is null ? null : Simple(r, s), r.Bool(0.4));
                }
                return new Take();
            case 12: return new ExtendParen(r.Pick(Columns));
            default: return new As(AsName(r, s), r.Bool(0.3));
        }
    }

    private static Hist GenHist(PropRng r, int size)
    {
        var s = Scope.Empty; var lets = new List<Let>(); var d = Math.Max(0, size - 1);
        for (int i = 0, n = r.Int(0, Math.Min(6, size + 1)); i < n; i++)
        {
            Let l = r.Int(0, 9) switch
            {
                0 or 1 or 2 => new LetTabular(LetName(r, s, "v", 3), r.Pick(new[] { "plain", "materialize", "view" }), GenTab(r, s, d)),
                3 or 4 => GenLetFn(r, s, d),
                5 => GenLetMultiFn(r, s, d),
                6 => r.Bool() ? new LetScalarFn("g" + r.Int(0, 1), GenTab(r, s, d)) : new LetScalarExprFn("f" + r.Int(0, 1)),
                7 => new LetNum("n" + r.Int(0, 1)),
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

    /// <summary>`let m = (P:(a:string), k:string[, Q:(a:string)]) { ... }` for multi-param calls, named args and `| invoke`.</summary>
    private static LetMultiFn GenLetMultiFn(PropRng r, Scope s, int d)
    {
        var p1 = "P";
        var hasSecond = r.Bool(0.6);
        var p2 = hasSecond ? "Q" : null;
        var inner = s.WithTab(p2 is null ? [p1] : [p1, p2]).Declare("k", "lst");
        var lets = new List<LetTabular>();
        if (r.Bool(0.4)) { var l = new LetTabular(LetName(r, inner, "i", 1), "plain", GenTab(r, inner, Math.Max(0, d - 1))); lets.Add(l); inner = Declare(inner, l); }
        Tab body = p2 is null
            ? new Piped(new NameRef(p1), new Take())
            : new Piped(new NameRef(p1), new Join(new NameRef(p2), true));
        if (r.Bool(0.5)) body = GenTab(r, inner, Math.Max(0, d - 1));
        return new LetMultiFn("m" + r.Int(0, 1), p1, "k", p2, lets, body);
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
                case LetMultiFn m:
                    {
                        var inner = s.WithTab(m.Param2 is null ? [m.Param1] : [m.Param1, m.Param2]).Declare(m.ScalarParam, "lst");
                        foreach (var i in m.Inner) { if (!ValidTab(i.Body, inner)) return false; inner = Declare(inner, i); }
                        if (!ValidTab(m.Body, inner)) return false;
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
        ExternalData => true,
        Piped p => ValidTab(p.Src, s) && ValidOp(p.Op, s.WithTab(AsNames(p.Src))),
        UnionOf u => u.Legs.Count >= 1 && u.Legs.All(l => l is Wildcard || ValidTab(l, s)),
        FindIn f => f.Tables.Count >= 1 && f.Tables.All(x => !s.Binds(x)),
        CallFn c => c.Arg is null ? s.SFn.Contains(c.Fn) : s.Fn.Contains(c.Fn) && IsSimple(c.Arg) && ValidTab(c.Arg, s),
        CallMultiFn c => s.MultiFn.TryGetValue(c.Fn, out var sig) && IsSimple(c.First) && ValidTab(c.First, s)
            && ((sig.Param2 is null && c.Second is null) || (sig.Param2 is not null && c.Second is not null && IsSimple(c.Second) && ValidTab(c.Second, s))),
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
        InvokeOp inv => s.MultiFn.TryGetValue(inv.Fn, out var sig)
            && ((sig.Param2 is null && inv.SecondArg is null) || (sig.Param2 is not null && inv.SecondArg is not null && IsSimple(inv.SecondArg) && ValidTab(inv.SecondArg, s))),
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
                    case LetMultiFn m:
                        for (var k = 0; k < m.Inner.Count; k++) yield return With(m with { Inner = m.Inner.Where((_, j) => j != k).ToList() });
                        foreach (var b in Rewrites(m.Body)) yield return With(m with { Body = b });
                        for (var k = 0; k < m.Inner.Count; k++)
                            foreach (var b in Rewrites(m.Inner[k].Body)) { var inner = m.Inner.ToList(); inner[k] = inner[k] with { Body = b }; yield return With(m with { Inner = inner }); }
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
            case TableRef x when x.Bracketed || x.ViaTableCall:
                yield return new TableRef(x.Name);
                break;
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
                if (u.WithSource is not null) yield return u with { WithSource = null };
                foreach (var l in u.Legs.Where(l => l is not Wildcard)) yield return l;
                for (var i = 0; i < u.Legs.Count && u.Legs.Count > 2; i++) yield return u with { Legs = u.Legs.Where((_, j) => j != i).ToList() };
                for (var i = 0; i < u.Legs.Count; i++)
                    foreach (var x in Rewrites(u.Legs[i])) { var legs = u.Legs.ToList(); legs[i] = x; yield return u with { Legs = legs }; }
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
            case CallMultiFn c:
                yield return c.First;
                if (c.Second is { } sec) yield return sec;
                break;
        }
    }

    private static Tab? Right(Op o) => o switch { Join j => j.Right, Lookup l => l.Right, UnionWith u => u.Right, InList i => i.Right, ScalarSub x => x.Right, InvokeOp inv => inv.SecondArg, _ => null };
    private static Op WithRight(Op o, Tab r) => o switch
    {
        Join j => j with { Right = r, Parens = j.Parens || !IsSimple(r) },
        Lookup l => l with { Right = r, Parens = l.Parens || !IsSimple(r) },
        UnionWith u => u with { Right = r },
        InList i => i with { Right = r, ProjectColumn = i.ProjectColumn || !IsSimple(r) },
        ScalarSub x => x with { Right = r },
        InvokeOp inv => inv with { SecondArg = r },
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
        var multiSigs = new Dictionary<string, MultiSig>(StringComparer.Ordinal);
        var pipe = st.Lines ? "\n| " : " | ";
        string Leg(Tab t) => t is TableRef { ViaTableCall: false } or NameRef or Wildcard ? T(t) : "(" + T(t) + ")";
        string Wrap(string s, int depth) => new string('(', depth) + s + new string(')', depth);
        string T(Tab t) => t switch
        {
            TableRef x when x.ViaTableCall => $"table('{x.Name}')",
            TableRef x when x.Bracketed => $"['{x.Name}']",
            TableRef x => x.Name,
            NameRef x => N(x.Name),
            Wildcard w => w.Prefix + "*",
            Paren p => "(" + T(p.Inner) + ")",
            ExternalData => "externaldata(a:string, b:long)[@\"https://example.com/iocs.csv\"] with (format=\"csv\")",
            Piped p => T(p.Src) + pipe + O(p.Op),
            UnionOf u => "union " + (u.WithSource is null ? "" : $"withsource={u.WithSource} isfuzzy=true ") + string.Join(", ", u.Legs.Select(Leg)),
            FindIn f => (f.Search ? "search in (" : "find in (") + string.Join(", ", f.Tables) + (f.Search ? ") 'x'" : ") where a == 'x'"),
            CallFn c => N(c.Fn) + "(" + (c.Arg is null ? "'x'" : c.ParenArg ? "(" + T(c.Arg) + ")" : T(c.Arg)) + ")",
            CallMultiFn c => RenderCallMulti(c),
            _ => throw new InvalidOperationException(t.ToString())
        };
        string RenderCallMulti(CallMultiFn c)
        {
            var sig = multiSigs[c.Fn];
            var a1 = c.ParenArgs ? "(" + T(c.First) + ")" : T(c.First);
            var a2 = c.Second is null ? null : (c.ParenArgs ? "(" + T(c.Second) + ")" : T(c.Second));
            if (c.Named)
            {
                return a2 is null
                    ? $"{N(c.Fn)}({N(sig.ScalarParam)}='x', {N(sig.Param1)}={a1})"
                    : $"{N(c.Fn)}({N(sig.Param2!)}={a2}, {N(sig.ScalarParam)}='x', {N(sig.Param1)}={a1})";
            }
            return a2 is null ? $"{N(c.Fn)}({a1}, 'x')" : $"{N(c.Fn)}({a1}, 'x', {a2})";
        }
        string RenderInvoke(InvokeOp inv)
        {
            var sig = multiSigs[inv.Fn];
            var scalar = inv.ScalarCol ?? "'x'";
            if (inv.Named)
            {
                return inv.SecondArg is null
                    ? $"invoke {N(inv.Fn)}({N(sig.ScalarParam)}={scalar})"
                    : $"invoke {N(inv.Fn)}({N(sig.Param2!)}={T(inv.SecondArg)}, {N(sig.ScalarParam)}={scalar})";
            }
            return inv.SecondArg is null
                ? $"invoke {N(inv.Fn)}({scalar})"
                : $"invoke {N(inv.Fn)}({scalar}, {T(inv.SecondArg)})";
        }
        string O(Op o) => o switch
        {
            Filter f => "where " + Wrap(f.Column, f.ParenDepth) + (f.Scalar is null ? " == 'x'" : $" > {N(f.Scalar)}")
                + (f.LiteralNoise ? " and a != \"AuditLogs | join (SecurityEvent) on a\" and a != @'Syslog | take 1'" : ""),
            ExtendParen e => $"extend _ep = ({e.Column})",
            Summarize => "summarize c = count() by a",
            Project => "project a, b",
            Take => "take 5",
            Join j => "join kind=inner " + (j.Parens ? "(" + T(j.Right) + ")" : T(j.Right)) + " on a",
            Lookup l => "lookup kind=leftouter " + (l.Parens ? "(" + T(l.Right) + ")" : T(l.Right)) + " on a",
            InColumns c => $"where {(c.ParenLeft ? "(a)" : "a")} in ({c.Column}, 'x')",
            ScalarCall c => $"where {N(c.Fn)}({c.Column}) == 'yx'",
            UnionWith u => "union " + (u.WithSource is null ? "" : $"withsource={u.WithSource} ") + Leg(u.Right),
            InList i => "where a in (" + T(i.Right) + (i.ProjectColumn ? pipe + "project a" : "") + ")",
            InScalar i => $"where a in ({N(i.Name)})",
            ScalarSub x => "extend c = toscalar(" + T(x.Right) + pipe + "count)",
            As a => (a.HintMaterialized ? "as hint.materialized=true " : "as ") + N(a.Name),
            InvokeOp inv => RenderInvoke(inv),
            _ => throw new InvalidOperationException(o.ToString())
        };
        var sb = new StringBuilder();
        foreach (var l in h.Lets)
        {
            if (st.Comments) sb.Append("// reads SigninLogs | join (Syslog) on a | union workspace('ws').CommonSecurityLog\n");
            sb.Append(l switch
            {
                LetTabular t => $"let {N(t.Name)} = " + t.Kind switch { "view" => "view() { " + T(t.Body) + " }", "materialize" => "materialize(" + T(t.Body) + ")", _ => T(t.Body) },
                LetFn f => $"let {N(f.Name)} = ({N(f.Param)}:(a:string)) {{ " + string.Concat(f.Inner.Select(i => $"let {N(i.Name)} = {T(i.Body)}; ")) + $"{T(f.Body)} }}",
                LetMultiFn m => $"let {N(m.Name)} = ({N(m.Param1)}:(a:string), {N(m.ScalarParam)}:string" + (m.Param2 is null ? "" : $", {N(m.Param2)}:(a:string)") + ") { " + string.Concat(m.Inner.Select(i => $"let {N(i.Name)} = {T(i.Body)}; ")) + $"{T(m.Body)} }}",
                LetScalarExprFn e => $"let {N(e.Name)} = (k:string) {{ strcat(k, 'x') }}",
                LetScalarFn g => $"let {N(g.Name)} = (k:string) {{ {T(g.Body)}{pipe}where a == k }}",
                LetNum n => $"let {N(n.Name)} = 5",
                LetList w => $"let {N(w.Name)} = dynamic(['x'])",
                _ => throw new InvalidOperationException(l.ToString())
            }).Append(';').Append(st.Lines ? "\n" : " ");
            if (l is LetMultiFn mf) multiSigs[mf.Name] = new(mf.Param1, mf.ScalarParam, mf.Param2);
        }
        if (st.Comments) sb.Append("// find in (AuditLogs) | union withsource=x OfficeActivity\n");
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
            CallMultiFn c => InTab(c.First).Concat(c.Second is { } s ? InTab(s) : []),
            _ => []
        };
        foreach (var l in h.Lets)
        {
            yield return l.Name;
            if (l is LetFn f) { yield return f.Param; foreach (var i in f.Inner) yield return i.Name; }
            if (l is LetMultiFn m) { yield return m.Param1; yield return m.ScalarParam; if (m.Param2 is not null) yield return m.Param2; foreach (var i in m.Inner) yield return i.Name; }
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
            CallMultiFn c => c.Second is { } s ? new[] { c.First, s } : [c.First],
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
        ("parenthesised column", new([], new Piped(new TableRef("AuditLogs"), new Filter("Account", null, 1)))),
        ("double-parenthesised column", new([], new Piped(new TableRef("AuditLogs"), new Filter("Account", null, 2)))),
        ("parenthesised column in extend and in-list", new([], new Piped(new Piped(new TableRef("AuditLogs"), new ExtendParen("Account")), new InColumns("UserPrincipalName", ParenLeft: true)))),
        ("parenthesised table argument to function", new([new LetFn("f0", "P", [], new NameRef("P"))], new CallFn("f0", new TableRef("SigninLogs"), ParenArg: true))),
        ("unparenthesised lookup", new([], new Piped(new TableRef("SigninLogs"), new Lookup(new TableRef("AuditLogs"), false)))),
        ("union withsource", new([], new UnionOf([new TableRef("SigninLogs"), new Piped(new TableRef("AuditLogs"), new Take())], WithSource: "SourceTable"))),
        ("piped union withsource", new([], new Piped(new TableRef("SigninLogs"), new UnionWith(new TableRef("AuditLogs"), WithSource: "SourceTable")))),
        ("materialize chain with subquery", new([new LetTabular("m1", "materialize", new Piped(new TableRef("SigninLogs"), new Join(new TableRef("AuditLogs"), true))), new LetTabular("m2", "materialize", new Piped(new NameRef("m1"), new Take()))], new Piped(new NameRef("m2"), new UnionWith(new TableRef("Syslog"))))),
        ("externaldata alone and joined", new([new LetTabular("iocs", "plain", new ExternalData())], new Piped(new TableRef("SigninLogs"), new Join(new NameRef("iocs"), true)))),
        ("invoke with second tabular arg", new([new LetMultiFn("m0", "P", "k", "Q", [], new Piped(new NameRef("P"), new Join(new NameRef("Q"), true)))], new Piped(new TableRef("SigninLogs"), new InvokeOp("m0", new TableRef("AuditLogs"), false)))),
        ("invoke with named args", new([new LetMultiFn("m0", "P", "k", "Q", [], new Piped(new NameRef("P"), new Join(new NameRef("Q"), true)))], new Piped(new TableRef("SigninLogs"), new InvokeOp("m0", new TableRef("AuditLogs"), true)))),
        ("invoke with scalar arg only", new([new LetMultiFn("m0", "P", "k", null, [], new Piped(new NameRef("P"), new Take()))], new Piped(new TableRef("SigninLogs"), new InvokeOp("m0", null, false)))),
        ("named args to parameterized function", new([new LetMultiFn("m0", "P", "k", "Q", [], new Piped(new NameRef("P"), new Join(new NameRef("Q"), true)))], new CallMultiFn("m0", new TableRef("SigninLogs"), new TableRef("AuditLogs"), Named: true, ParenArgs: true))),
        ("as hint.materialized", new([], new Piped(new Piped(new TableRef("SigninLogs"), new As("s0", HintMaterialized: true)), new Join(new NameRef("s0"), true)))),
        ("bracketed and table() refs", new([], new UnionOf([new TableRef("SigninLogs", Bracketed: true), new TableRef("AuditLogs", ViaTableCall: true)]))),
        ("string literals with table tokens", new([], new Piped(new TableRef("SigninLogs"), new Filter("Account", null, 0, LiteralNoise: true)))),
        ("nested subqueries across toscalar join in", new([], new Piped(new Piped(new TableRef("SigninLogs"), new ScalarSub(new Piped(new TableRef("AuditLogs"), new InList(new TableRef("SecurityEvent"), true)))), new Join(new Piped(new TableRef("OfficeActivity"), new Lookup(new TableRef("Syslog"), true)), true)))),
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

    private static HashSet<string> Resolver(string q)
    {
        var nodes = KustoCode.ParseAndAnalyze(q, Workspace).Syntax.GetDescendants<SyntaxNode>().ToList();
        var refs = nodes.Select(n => n.ReferencedSymbol).OfType<TableSymbol>().Select(t => t.Name);
        var viaTable = nodes.OfType<FunctionCallExpression>().Where(fc => fc.Name.SimpleName == "table").Select(fc => fc.ResultType).OfType<TableSymbol>().Select(t => t.Name);
        return refs.Concat(viaTable).Where(Tables.Contains).ToHashSet(StringComparer.Ordinal);
    }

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

    // ---------- adversarial edge cases outside the single-workspace Kusto resolver ----------
    [Fact]
    public void Adversarial_CrossWorkspace_InvokeOffset_ScopedInnerLet_AndStringLiterals()
    {
        // Cross-workspace workspace(...), database(...), cluster(...).database(...), table(...), bracketed & wildcard
        var crossCases = new (string Query, string[] ExpectedTables, string[] ExpectedFunctions)[]
        {
            ("workspace('other-ws').SigninLogs | where a == 'x'", ["SigninLogs"], []),
            ("workspace(\"ws-2\").AuditLogs | join (workspace('ws-3').SecurityEvent | take 5) on a", ["AuditLogs", "SecurityEvent"], []),
            ("union withsource=ws_src workspace('ws1').SigninLogs, workspace('ws2').['Custom_CL'], workspace('ws3').Custom*", ["Custom*", "Custom_CL", "SigninLogs"], []),
            ("let SigninLogs = AuditLogs | take 1; workspace('other-ws').SigninLogs | union SigninLogs", ["AuditLogs", "SigninLogs"], []),
            ("cluster('c').database('d').SecurityEvent | lookup (database('ws').Syslog) on a", ["SecurityEvent", "Syslog"], []),
            ("workspace('ws').table('OfficeActivity') | union (table('DeviceProcessEvents'))", ["DeviceProcessEvents", "OfficeActivity"], []),
            ("workspace('ws').MyCrossWsParser() | join (SigninLogs) on a", ["SigninLogs"], ["MyCrossWsParser"]),
            ("SigninLogs | extend x = ExtendedProperties.RuleId | where isnotempty(x)", ["SigninLogs"], []),
            // Out-of-scope inner let with the same name as an outer tabular function must not hijack lookup
            ("let f = (T:(a:string)) { T | take 1 }; let g = (P:(a:string)) { let f = (k:string) { strcat(k, 'x') }; P | where f(a) == 'yx' }; f(SigninLogs)", ["SigninLogs"], []),
            // Out-of-scope inner tabular function must not treat a scalar column argument as a table
            ("let f = (k:string) { strcat(k, 'x') }; let g = (P:(a:string)) { let f = (T:(a:string)) { T | take 1 }; f(P) }; AuditLogs | where f(Account) == 'yx'", ["AuditLogs"], []),
            // invoke binds piped input to param 0 so scalar column at arg 0 is NOT tabular
            ("let f = (T:(a:string), k:string) { T | where a == k }; SigninLogs | invoke f(Account)", ["SigninLogs"], []),
            // Multi-line triple-backtick, verbatim, obfuscated, and comment table-like tokens never leak
            ("""
                // workspace('fake').SecurityEvent | union Syslog
                let fake = "AuditLogs | join (OfficeActivity) on a";
                let raw = @"DeviceProcessEvents | take 1";
                let multi = ```CommonSecurityLog
                | union withsource=s Custom_CL
                | find in (SecurityEvent) where a == 'x'```;
                let obf = h'Syslog';
                SigninLogs | where a != fake and a != raw and a != multi and a != obf
                """, ["SigninLogs"], []),
            // Deep let chain with materialize, view, externaldata, and nested subqueries
            ("""
                let iocs = materialize(externaldata(IP:string)[@"https://example.com/iocs.csv"] with (format="csv"));
                let step1 = view() { SigninLogs | where IPAddress in (iocs) };
                let step2 = materialize(step1 | where b > toscalar(AuditLogs | where a in (SecurityEvent | project a) | count));
                let step3 = (T:(a:string), k:string, U:(a:string)) { let inner = T | where a == k; inner | join kind=inner (U) on a };
                step2 | invoke step3('admin', OfficeActivity)
                """, ["AuditLogs", "OfficeActivity", "SecurityEvent", "SigninLogs"], []),
        };

        foreach (var (query, expectedTables, expectedFunctions) in crossCases)
        {
            Assert.Empty(KustoCode.Parse(query).GetSyntaxDiagnostics());
            var deps = KqlDependencyExtractor.Extract(query);
            var expected = expectedTables.ToHashSet(StringComparer.Ordinal);
            Hold(CheckFindsEvery(expected, deps.Tables), query);
            Hold(CheckNothingElse(expected, deps.Tables), query);
            Hold(CheckClean(deps.Tables, KqlDependencyExtractor.Extract(query).Tables), query);
            Assert.Equal(expectedFunctions.Order(StringComparer.OrdinalIgnoreCase), deps.Functions);
        }

        // RemoteOnlyTables preserves workspace scope: remote-only vs mixed local+remote
        var remoteOnly = KqlDependencyExtractor.Extract("SigninLogs | join (workspace('remote').SecurityEvent) on a");
        Assert.Equal(["SecurityEvent"], remoteOnly.RemoteOnlyTables);
        var mixedLocalAndRemote = KqlDependencyExtractor.Extract("SecurityEvent | union workspace('remote').SecurityEvent");
        Assert.Empty(mixedLocalAndRemote.RemoteOnlyTables);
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
