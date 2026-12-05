// This oracle owns the promise that a tuning overlay adds its exclusions and filter after the vendor query, once, on every
// deploy and every round trip through Git, checked on the query OverlayService.MergeQuery returns and on the live rule after
// deploy -> `drift --absorb` -> deploy. It owns src/Drover.Core/Services/OverlayService.cs#MergeQuery, #BuildSuffix and
// #StripOverlay, and the query part of DriftService#Absorb.
//
//   MergeQuery("T | take 1; // note", { queryAppend: "| where c > 5 // TICKET-1" })  // → "T | take 1\n| where c > 5 // TICKET-1"
//   MergeQuery(that result, the same overlay)                                    // → the same query, not a second filter
//   MergeQuery(vendor, { replaceQuery: R, whenQuerySha256: sha(vendor) })         // → R
//   MergeQuery(changed vendor, the same overlay)                                  // → changed vendor + exclusions, and a warning
//   deploy; drift --absorb; deploy                                                // → the live query is unchanged, Git keeps the vendor query
//
// Why does "already appended" go wrong? The filter is appended after the vendor query's last real token, so a trailing `;` or
// comment of the vendor query is dropped, but the filter's own trailing `// TICKET-1` or `;` stays. A check that trims the
// query before looking for the filter never sees that comment again, and a second deploy appends the filter a second time.
// The second deploy is not hypothetical: `drift --absorb` and `adopt` write the live rule into Git, so the next deploy merges
// the overlay into a query that already has it.
//
// Three parts decide the answer. The *base* is the vendor query up to its last real token, or the replacement while the vendor
// query still has the fingerprint the overlay was written for. The *suffix* is one `| where ... !in~ (_GetWatchlist(...))` line per
// valid exclusion, then queryAppend as written. The *own output* is base + "\n" + suffix: merging it again must leave it alone.
//
// L1 vendor kept: for every vendor query, the merged query starts with the base exactly as written (CRLF and all).
//    Authority: docs/operations.html, queryAppend "Adds a filter after the vendor query. Never patches the middle of it."
// L2 filter at end: for every overlay, after the base comes "\n", then one exclusion line per valid exclusion in order, naming
//    its watchlist and column, then queryAppend trimmed. An exclusion whose alias is not a watchlist alias (letters, digits, '_',
//    starting with a letter, as DR-WL-001) or whose column holds a quote, backslash or line break is left out and reported.
//    Authority: README "Overlay files add watchlist allowlists and filters after the vendor query"; decision below.
// L3 idempotent: for every vendor query and overlay, merging the merged query again returns it unchanged, with no new warning
//    when the first merge had none. Authority: OverlayService.MergeQuery summary, "Idempotent: a query that already ends with
//    the suffix is not appended twice."
// L4 guarded replace: the replacement is used only when the vendor query's fingerprint equals whenQuerySha256 (CRLF and trailing
//    spaces ignored); otherwise the base is the vendor query, the exclusions and filter are still appended, and a warning is
//    returned. Authority: docs/operations.html, replaceQuery "Swaps in your own query only while the vendor query is unchanged.
//    If the vendor changes it, Drover warns and still applies your exclusions."
// L5 valid KQL: whenever the vendor query, the replacement and the filter parse, the merged query parses.
//    Authority: OverlayService comment, "a trailing ';' or comment would otherwise swallow or break the filter".
// L6 absorb round trip: for every overlay and every portal edit that leaves the overlay's filter at the end of the live query,
//    deploy -> portal edit -> `drift --absorb` -> deploy leaves the live query as it was before the absorb, and the rule file in
//    Git holds a query with no overlay in it. Authority: README, tuning "survives upgrades"; decision below.
//
// Decisions by Justin Middler (GitHub jusso-dev), 2026-12-05: `drift --absorb` and `adopt` write the vendor query to Git (the
// live query minus this overlay's suffix), never the tuned query; a bad exclusion alias or column is rejected with an overlay
// problem, never rewritten.
//
// How the oracle knows. Histories are built from parts: a vendor core that ends in a real token, a tail of trivia (`;`, comments,
// blank lines, CRLF), exclusions drawn from valid and invalid names, a filter with or without a trailing comment or `;`, and a
// replacement that matches, is stale, or has no fingerprint. The model reads the parts: the base is the core (or the
// replacement's core), so it never calls TrimTail. Exclusion lines are checked by what they name, not by their exact KQL text.
// L6 runs the real loader, the in-memory workspace and DriftService on files in a temp directory.
//
// Limits. L6 rule files use LF line endings (YAML round trips of CRLF are a separate question). A vendor query that already ends
// with the overlay's filter text is treated as already tuned, so the filter is not added again; the generator never writes such
// a vendor query except as the overlay's own output. Portal edits after the overlay's filter cannot be absorbed (absorb keeps the
// Git query and says so) and are outside L6.

using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Kusto.Language;
using Xunit;
using Xunit.Sdk;

namespace Drover.Core.Tests;

public sealed class OverlayMergeOracle
{
    // ---------- histories ----------
    public sealed record Ex(string Alias, string Column);
    public sealed record Case(string Core, string Tail, List<Ex> Exclusions, string? Append, string ReplaceMode, string RCore, string RTail)
    {
        public string Vendor => Core + Tail;
        public string Replacement => RCore + RTail;
        public RuleOverlay Overlay => new()
        {
            ExcludeWatchlists = Exclusions.Select(e => new WatchlistExclusion { Alias = e.Alias, Column = e.Column }).ToList(),
            QueryAppend = Append,
            ReplaceQuery = ReplaceMode == "none" ? null : Replacement,
            WhenQuerySha256 = ReplaceMode switch { "match" => OverlayService.QueryFingerprint(Vendor), "match-upper" => OverlayService.QueryFingerprint(Vendor).ToUpperInvariant(), "stale" => new string('0', 64), _ => null }
        };
        public override string ToString() => $"vendor={Esc(Vendor)} exclusions=[{string.Join(", ", Exclusions.Select(e => Esc(e.Alias) + "/" + Esc(e.Column)))}] append={Esc(Append ?? "-")} replace={ReplaceMode}:{Esc(Replacement)}";
    }

    private static string Esc(string s) => s.Replace("\r", "\\r").Replace("\n", "\\n");

    private static readonly string[] Ops = ["| where s == ```a  \nb```", "| where ResultType == '50126'", "| summarize c = count() by IPAddress, UserPrincipalName", "| where s == 'x // not a comment;'", "| extend n = 1", "| project IPAddress, UserPrincipalName, c"];
    private static readonly string[] Seps = [" ", "\n", "\r\n"];
    private static readonly string[] Tails = ["", ";", " // vendor note", "\n", "\n\n", ";\n// trailing comment\n", "  ", "\r\n", ";;", " // | where c > 5", "\n// | where IPAddress !startswith '10.'"];
    private static readonly string[] Aliases = ["ServiceAccounts", "VIPs", "svc_2", "o'brien", "bad alias", "1abc", "", "a\\b", "VIPs\n"];
    private static readonly string[] Cols = ["IPAddress", "UserPrincipalName", "a b", "Acc]ount", "Acc'ount", "Acc\\ount", "", "Acc\nount"];
    private static readonly string[] Filters = ["| where IPAddress !startswith '10.'", "| where c > 5", "| where UserPrincipalName !endswith '@contoso.com'\n| where c > 1", "// TICKET-999\n| where c > 5"];
    private static readonly string[] BadFilters = ["where c > 5", "// comment only", ";", "| where (("];
    private static readonly string[] Trailers = ["", " // TICKET-1234", ";", "  ", "\n// reviewed by the SOC", "\r\n"];

    private static string GenCore(PropRng r, string table)
    {
        var sep = r.Pick(Seps);
        var core = (r.Bool(0.3) ? "let threshold = 5;" + sep : "") + table;
        for (int i = 0, n = r.Int(0, 3); i < n; i++) core += sep + r.Pick(Ops);
        return core;
    }

    private static Case GenCase(PropRng r) => new(
        GenCore(r, "SigninLogs"), r.Pick(Tails),
        Enumerable.Range(0, r.Int(0, 2)).Select(_ => r.Bool(0.6) ? new Ex(r.Pick(Aliases[..3]), r.Pick(Cols[..4])) : new Ex(r.Pick(Aliases), r.Pick(Cols))).ToList(),
        r.Bool(0.75) ? (r.Bool(0.15) ? r.Pick(BadFilters) : (r.Bool(0.2) ? "  " : "") + r.Pick(Filters) + r.Pick(Trailers)) : null,
        r.Pick(new[] { "none", "none", "match", "match", "match-upper", "stale", "missing" }),
        GenCore(r, "AuditLogs"), r.Pick(Tails[..4]));

    private static IEnumerable<Case> ShrinkCase(Case c)
    {
        for (var i = 0; i < c.Exclusions.Count; i++) yield return c with { Exclusions = c.Exclusions.Where((_, j) => j != i).ToList() };
        if (c.Append is not null) yield return c with { Append = null };
        if (c.ReplaceMode != "none") yield return c with { ReplaceMode = "none" };
        if (c.Tail != "") yield return c with { Tail = "" };
        if (c.RTail != "") yield return c with { RTail = "" };
        if (c.Core.Contains('|')) yield return c with { Core = c.Core[..c.Core.LastIndexOf('|')].TrimEnd(' ', '\r', '\n') };
        if (c.Core.Contains('\r')) yield return c with { Core = c.Core.Replace("\r\n", "\n") };
    }

    // ---------- model ----------
    // DR-WL-001: a letter, then letters, digits or '_', 1-64 characters in all. Spelled out per character, not as a regex.
    private static bool AliasOk(string a) => a.Length is >= 1 and <= 64 && char.IsAsciiLetter(a[0]) && a.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '_');
    private static bool ValidEx(Ex e) => AliasOk(e.Alias) && e.Column.Length > 0 && e.Column.IndexOfAny(['\'', '\\', '\r', '\n']) < 0;
    private static bool ValidAppend(string? a)
    {
        if (string.IsNullOrWhiteSpace(a)) return true;
        var trimmed = a.Trim();
        var first = KustoCode.Parse(trimmed).Syntax.GetFirstToken();
        while (first is not null && first.Text.Length == 0 && first.Kind != Kusto.Language.Syntax.SyntaxKind.EndOfTextToken) first = first.GetNextToken();
        return first is not null && first.Kind == Kusto.Language.Syntax.SyntaxKind.BarToken && KustoCode.Parse("T\n" + trimmed).GetSyntaxDiagnostics().Count == 0;
    }
    private static bool Matches(Case c) => c.ReplaceMode is "match" or "match-upper";

    private sealed record Expect(string Base, List<Ex> Lines, string? Append, bool Warn);

    private static Expect Model(Case c) => new(
        Matches(c) ? c.RCore : c.Core,
        c.Exclusions.Where(ValidEx).ToList(),
        string.IsNullOrWhiteSpace(c.Append) || !ValidAppend(c.Append) ? null : c.Append.Trim(),
        c.Exclusions.Any(e => !ValidEx(e)) || !ValidAppend(c.Append) || c.ReplaceMode is "stale" or "missing");

    // ---------- checks ----------
    internal static string? CheckVendorKept(string expectedBase, string merged) =>
        merged.StartsWith(expectedBase, StringComparison.Ordinal) ? null : $"L1 vendor kept: merged query does not start with [{Esc(expectedBase)}]: [{Esc(merged)}]";

    internal static string? CheckFilterAtEnd(string expectedBase, IReadOnlyList<Ex> lines, string? append, string merged)
    {
        if (!merged.StartsWith(expectedBase, StringComparison.Ordinal)) return null; // L1 reports it
        var rest = merged[expectedBase.Length..];
        if (lines.Count == 0 && append is null) return rest.Trim().Length == 0 ? null : $"L2 filter at end: no suffix expected, got [{Esc(rest)}]";
        if (!rest.StartsWith('\n')) return $"L2 filter at end: suffix does not start on a new line: [{Esc(rest)}]";
        var body = rest[1..];
        foreach (var e in lines)
        {
            var nl = body.IndexOf('\n'); var line = nl < 0 ? body : body[..nl];
            if (!line.StartsWith("| where", StringComparison.Ordinal) || !line.Contains("!in~", StringComparison.Ordinal) || !line.Contains($"_GetWatchlist('{e.Alias}')", StringComparison.Ordinal) || !line.Contains($"['{e.Column}']", StringComparison.Ordinal))
                return $"L2 filter at end: expected an exclusion of {e.Column} by watchlist {e.Alias}, got [{Esc(line)}]";
            body = nl < 0 ? "" : body[(nl + 1)..];
        }
        var tail = append ?? "";
        return body == tail ? null : $"L2 filter at end: after the exclusions expected [{Esc(tail)}], got [{Esc(body)}]";
    }

    internal static string? CheckIdempotent((string Query, string? Problem) once, (string Query, string? Problem) twice) =>
        once.Query != twice.Query ? $"L3 idempotent: second merge changed [{Esc(once.Query)}] to [{Esc(twice.Query)}]"
        : once.Problem is null && twice.Problem is not null ? $"L3 idempotent: second merge warned: {twice.Problem}" : null;

    internal static string? CheckWarning(bool expected, string? problem) =>
        expected == (problem is not null) ? null : expected ? "L4 guarded replace / L2 bad exclusion: expected a warning, got none" : $"L4 guarded replace: unexpected warning: {problem}";

    internal static string? CheckParses(string merged)
    {
        var d = KustoCode.Parse(merged).GetSyntaxDiagnostics();
        return d.Count == 0 ? null : $"L5 valid KQL: {d[0].Message} in [{Esc(merged)}]";
    }

    private static void Hold(string? v, Case c) { if (v is not null) throw new XunitException($"{v}\ncase: {c}"); }

    // ---------- constructed histories ----------
    private static readonly (string Name, Case C)[] Constructed =
    [
        ("filter with ticket comment", new("SigninLogs | take 1", "", [], "| where c > 5 // TICKET-1234", "none", "", "")),
        ("filter ending in ;", new("SigninLogs | take 1", "", [], "| where c > 5;", "none", "", "")),
        ("vendor ending in ; and comment", new("let a = 1;\nSigninLogs | where x == a", "; // end\n", [], "| where c > 5", "none", "", "")),
        ("CRLF vendor", new("SigninLogs\r\n| where a == 1", "\r\n", [new("ServiceAccounts", "IPAddress")], null, "none", "", "")),
        ("comment-looking string", new("SigninLogs | where s == 'x // y'", "", [], "| where c > 5", "none", "", "")),
        ("replace matches", new("SigninLogs | take 1", "", [new("ServiceAccounts", "IPAddress")], null, "match", "AuditLogs | take 10", "")),
        ("replace matches, uppercase sha", new("SigninLogs | take 1", "", [], "| where c > 5", "match-upper", "AuditLogs | take 10", ";")),
        ("replace stale keeps exclusions", new("SigninLogs | take 1", "", [new("ServiceAccounts", "IPAddress")], "| where c > 5", "stale", "AuditLogs | take 10", "")),
        ("replace without fingerprint", new("SigninLogs | take 1", "", [new("ServiceAccounts", "IPAddress")], null, "missing", "AuditLogs | take 10", "")),
        ("quote in column", new("SigninLogs | take 1", "", [new("ServiceAccounts", "Acc'ount")], null, "none", "", "")),
        ("quote in alias", new("SigninLogs | take 1", "", [new("o'brien", "IPAddress"), new("VIPs", "UserPrincipalName")], null, "none", "", "")),
        ("backslash in column", new("SigninLogs | take 1", "", [new("ServiceAccounts", "Acc\\ount")], null, "none", "", "")),
        ("empty alias", new("SigninLogs | take 1", "", [new("", "IPAddress")], null, "none", "", "")),
        ("alias with a final newline", new("SigninLogs | take 1", "", [new("VIPs\n", "IPAddress")], null, "none", "", "")),
        ("filter text inside a trailing comment", new("SigninLogs", " // | where c > 5", [], "| where c > 5", "none", "", "")),
        ("multi-line string with trailing spaces", new("SigninLogs\n| where s == ```a  \nb```", "", [], "| where c > 5", "none", "", "")),
        ("leading comment on filter", new("SigninLogs | take 1", "", [], "// TICKET-999\n| where c > 5", "none", "", "")),
        ("malformed append missing pipe", new("SigninLogs | take 1", "", [new("ServiceAccounts", "IPAddress")], "where c > 5", "none", "", "")),
        ("malformed append comment only", new("SigninLogs | take 1", "", [], "// comment only", "none", "", "")),
        ("malformed append syntax error", new("SigninLogs | take 1", "", [], "| where ((", "none", "", "")),
        ("two exclusions then a filter", new("SigninLogs | take 1", ";", [new("ServiceAccounts", "IPAddress"), new("VIPs", "UserPrincipalName")], "| where c > 5\n// reviewed by the SOC", "none", "", "")),
    ];

    private static int Runs(int n) => n * (int.TryParse(Environment.GetEnvironmentVariable("DROVER_ORACLE_RUNS_MULTIPLIER"), out var m) && m > 0 ? m : 1);

    private static void ForAll(string name, Action<Case> check, int runs)
    {
        foreach (var (label, c) in Constructed)
        {
            try { check(c); } catch (XunitException ex) { throw new XunitException($"[{label}] {ex.Message}"); }
        }
        // Domain: overlays that change the query (Apply calls MergeQuery only for those) on vendor queries that parse.
        Prop.ForAll(name, r => { Case c; do c = GenCase(r); while (!InDomain(c)); return c; }, check, c => ShrinkCase(c).Where(InDomain), trials: Runs(runs));
    }

    private static bool InDomain(Case c) => c.Overlay.ChangesQuery && KustoCode.Parse(c.Vendor).GetSyntaxDiagnostics().Count == 0
        && (c.ReplaceMode == "none" || KustoCode.Parse(c.Replacement).GetSyntaxDiagnostics().Count == 0);

    // ---------- driver ----------
    private static (string Query, string? Problem) Merge(Case c) => OverlayService.MergeQuery(c.Vendor, c.Overlay);

    // ---------- laws ----------
    [Fact] public void L1_VendorQueryKept() => ForAll("L1 vendor kept", c => Hold(CheckVendorKept(Model(c).Base, Merge(c).Query), c), 400);

    [Fact]
    public void L2_ExclusionsThenFilterAtTheEnd() => ForAll("L2 filter at end", c =>
    {
        var e = Model(c); var (q, p) = Merge(c);
        // Nothing to append: the query (vendor or replacement) is returned as written, trailing ';' and comments included.
        if (e.Lines.Count == 0 && e.Append is null) Hold(q == (Matches(c) ? c.Replacement : c.Vendor).TrimEnd() ? null : $"L2 filter at end: nothing to append, but the query changed to [{Esc(q)}]", c);
        else Hold(CheckFilterAtEnd(e.Base, e.Lines, e.Append, q), c);
        if (c.Exclusions.Any(x => !ValidEx(x))) Hold(p is null ? "L2 filter at end: a bad exclusion was skipped without a problem" : null, c);
    }, 400);

    [Fact]
    public void L3_MergingTwiceEqualsOnce() => ForAll("L3 idempotent", c =>
    {
        var once = Merge(c);
        Hold(CheckIdempotent(once, OverlayService.MergeQuery(once.Query, c.Overlay)), c);
    }, 400);

    [Fact] public void L4_ReplacementOnlyWhileFingerprintMatches() => ForAll("L4 guarded replace", c => Hold(CheckWarning(Model(c).Warn, Merge(c).Problem), c), 400);

    [Fact] public void L5_MergedQueryParses() => ForAll("L5 valid KQL", c => Hold(CheckParses(Merge(c).Query), c), 300);

    // ---------- L6: deploy -> portal edit -> drift --absorb -> deploy, through the real loader and drift service ----------
    public sealed record RoundTrip(Case C, bool EditVendorPart);

    private static async Task<string?> RoundTripViolation(RoundTrip rt)
    {
        var c = rt.C;
        var dir = Directory.CreateTempSubdirectory("drover-overlay-oracle").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            var manifest = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifest, "name: oracle\nanalyticRules: [./rules]\noverlays: [./tuning.yaml]\n");
            var tuning = new RuleOverlayFile(); tuning.Rules["Brute force"] = c.Overlay;
            File.WriteAllText(Path.Combine(dir, "tuning.yaml"), new YamlDotNet.Serialization.SerializerBuilder().WithNamingConvention(YamlDotNet.Serialization.NamingConventions.CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull).Build().Serialize(tuning));
            var rulePath = Path.Combine(dir, "rules", "brute.yaml");
            File.WriteAllText(rulePath, DriftService.SerializeRuleForRepo(new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Brute force", Kind = "Scheduled", Enabled = true, Severity = "High", Query = c.Vendor, QueryFrequency = "PT1H", QueryPeriod = "PT1H", TriggerOperator = "GreaterThan", TriggerThreshold = 0 }));

            var ws = new InMemorySentinelClient(); var orch = new BundleOrchestrator();
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            var live = ws.AnalyticRules.Single();
            live.Severity = "Low";                                                       // portal edit
            if (rt.EditVendorPart && live.Query.StartsWith(Model(c).Base, StringComparison.Ordinal)) // portal edit inside the vendor part
                live.Query = Model(c).Base + " | where Debug == 0" + live.Query[Model(c).Base.Length..];
            var before = live.Query;
            await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new() { Absorb = true });
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            var after = ws.AnalyticRules.Single().Query;
            if (after != before) return $"L6 absorb round trip: live query before absorb [{Esc(before)}], after redeploy [{Esc(after)}]";
            var git = Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath).Single().Query;
            // Git must hold the vendor query: what was there before, or (after a vendor-part edit) that edit with no overlay after it.
            var expectedGit = rt.EditVendorPart ? Model(c).Base + " | where Debug == 0" : c.Vendor;
            if (OverlayService.NormalizeQuery(git) != OverlayService.NormalizeQuery(expectedGit) && OverlayService.NormalizeQuery(Drover.Core.Validation.KqlText.TrimTail(git)) != OverlayService.NormalizeQuery(Drover.Core.Validation.KqlText.TrimTail(expectedGit)))
                return $"L6 absorb round trip: Git holds [{Esc(git)}], expected the vendor query [{Esc(expectedGit)}]";
            return null;
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task L6_AbsorbRoundTripKeepsTheLiveQuery()
    {
        // L6's domain: overlays without bad exclusions or bad appends, LF rule files.
        static Case L6Domain(Case c) => c with
        {
            Exclusions = c.Exclusions.Where(ValidEx).ToList(),
            Core = c.Core.Replace("\r\n", "\n"),
            Tail = c.Tail.Replace("\r\n", "\n"),
            Append = ValidAppend(c.Append) ? c.Append?.Replace("\r\n", "\n") : null
        };
        foreach (var (label, c) in Constructed)
            if (InDomain(L6Domain(c)))
                foreach (var edit in new[] { false, true })
                    if (await RoundTripViolation(new(L6Domain(c), edit && !Matches(c))) is { } v) throw new XunitException($"[{label}{(edit ? ", vendor part edited" : "")}] {v}\ncase: {c}");
        await Prop.ForAllAsync("L6 absorb round trip", r => { Case c; do c = L6Domain(GenCase(r)); while (!InDomain(c)); return new RoundTrip(c, !Matches(c) && r.Bool()); },
            async rt => { if (await RoundTripViolation(rt) is { } v) throw new XunitException($"{v}\ncase: {rt}"); },
            rt => ShrinkCase(rt.C).Where(InDomain).Select(c => rt with { C = c }), trials: Runs(60));
    }

    [Fact]
    public async Task L6_RepeatedDeployAbsorbCycles_StayIdempotentAndPreserveVendorQuery()
    {
        static Case ValidL6(Case c) => c with
        {
            Exclusions = c.Exclusions.Where(ValidEx).ToList(),
            Core = c.Core.Replace("\r\n", "\n"),
            Tail = c.Tail.Replace("\r\n", "\n"),
            Append = ValidAppend(c.Append) ? c.Append?.Replace("\r\n", "\n") : null
        };

        async Task VerifyCycles(Case c)
        {
            var dir = Directory.CreateTempSubdirectory("drover-overlay-cycles").FullName;
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "rules"));
                var manifest = Path.Combine(dir, "drover.yaml");
                File.WriteAllText(manifest, "name: oracle-cycles\nanalyticRules: [./rules]\noverlays: [./tuning.yaml]\n");
                var tuning = new RuleOverlayFile(); tuning.Rules["Brute force"] = c.Overlay;
                File.WriteAllText(Path.Combine(dir, "tuning.yaml"), new YamlDotNet.Serialization.SerializerBuilder().WithNamingConvention(YamlDotNet.Serialization.NamingConventions.CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull).Build().Serialize(tuning));
                var rulePath = Path.Combine(dir, "rules", "brute.yaml");
                File.WriteAllText(rulePath, DriftService.SerializeRuleForRepo(new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Brute force", Kind = "Scheduled", Enabled = true, Severity = "High", Query = c.Vendor, QueryFrequency = "PT1H", QueryPeriod = "PT1H", TriggerOperator = "GreaterThan", TriggerThreshold = 0 }));

                var ws = new InMemorySentinelClient(); var orch = new BundleOrchestrator();
                foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);

                for (var cycle = 1; cycle <= 3; cycle++)
                {
                    var live = ws.AnalyticRules.Single();
                    live.Description = $"portal edit cycle {cycle}";
                    if (!Matches(c) && cycle == 2 && live.Query.StartsWith(Model(c).Base, StringComparison.Ordinal))
                        live.Query = Model(c).Base + " | where Debug == 0" + live.Query[Model(c).Base.Length..];
                    var before = live.Query;

                    await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new() { Absorb = true });
                    var reloadedBundle = orch.LoadBundleFromManifest(manifest);
                    foreach (var r in reloadedBundle.AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);

                    var after = ws.AnalyticRules.Single().Query;
                    if (after != before) throw new XunitException($"cycle {cycle}: live query drifted [{Esc(before)}] -> [{Esc(after)}]\ncase: {c}");
                    var checkDrift = await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new());
                    if (checkDrift.DriftCount != 0) throw new XunitException($"cycle {cycle}: expected 0 drift after redeploy, got {checkDrift.DriftCount}: {string.Join("; ", checkDrift.Items.Select(i => i.Detail))}\ncase: {c}");
                }

                // A portal edit AFTER the overlay filter must never corrupt Git across repeated absorb cycles.
                var gitBeforePostEdit = Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath).Single().Query;
                if (OverlayService.BuildSuffix(c.Overlay).Length > 0)
                {
                    ws.AnalyticRules.Single().Query += "\n| where PostOverlayEdit == 1";
                    for (var round = 0; round < 2; round++)
                    {
                        var report = await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new() { Absorb = true });
                        Assert.Contains("query not absorbed", Assert.Single(report.Items, i => i.ResourceType == "AnalyticRule").Detail);
                        Assert.Equal(gitBeforePostEdit, Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath).Single().Query);
                    }
                }
            }
            finally { Directory.Delete(dir, true); }
        }

        foreach (var label in new[] { "filter with ticket comment", "leading comment on filter", "replace matches", "two exclusions then a filter" })
            await VerifyCycles(ValidL6(Constructed.Single(x => x.Name == label).C));

        await Prop.ForAllAsync("L6 repeated deploy/absorb cycles", r => { Case c; do c = ValidL6(GenCase(r)); while (!InDomain(c)); return c; },
            VerifyCycles, c => ShrinkCase(c).Where(InDomain), trials: Runs(25));
    }

    // ---------- multi-overlay conflicts, null/removal semantics, malformed diagnostics ----------
    [Fact]
    public void MultiOverlay_DuplicateKeysAcrossFilesThrow_AndShadowedKeysReportConflict()
    {
        var dir = Directory.CreateTempSubdirectory("drover-multi-ov").FullName;
        try
        {
            var f1 = Path.Combine(dir, "base.yaml");
            var f2 = Path.Combine(dir, "extra.yaml");
            var f3 = Path.Combine(dir, "by-name.yaml");
            File.WriteAllText(f1, "rules:\n  tpl-1:\n    severity: Low\n    queryAppend: \"| where c > 1\"\n");
            File.WriteAllText(f2, "rules:\n  TPL-1:\n    severity: High\n"); // same key differing only by case
            File.WriteAllText(f3, "rules:\n  Brute force:\n    severity: High\n    queryAppend: \"| where c > 9\"\n");

            var ex = Assert.Throws<InvalidOperationException>(() => OverlayService.LoadFiles([f1, f2]));
            Assert.Contains("TPL-1", ex.Message);
            Assert.Contains(f2, ex.Message);

            // Different keys pointing to the SAME rule (templateId vs displayName): templateId wins, displayName reports conflict.
            var merged = OverlayService.LoadFiles([f1, f3]);
            var rule = new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Brute force", AlertRuleTemplateName = "tpl-1", Severity = "Medium", Query = "SigninLogs | take 1" };
            var results = OverlayService.Apply([rule], merged);

            Assert.Equal("Low", rule.Severity);
            Assert.EndsWith("| where c > 1", rule.Query);
            Assert.DoesNotContain("| where c > 9", rule.Query);
            var primary = Assert.Single(results, r => r.OverlayKey == "tpl-1");
            Assert.Null(primary.Problem);
            var conflict = Assert.Single(results, r => r.OverlayKey == "Brute force");
            Assert.NotNull(conflict.Problem);
            Assert.Contains("conflicts with overlay key 'tpl-1'", conflict.Problem);
            Assert.DoesNotContain("matches no rule", conflict.Problem);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task NullAndRemovalSemantics_EmptyOrNullOverlaysAreSafe_AndRemovingOverlayRevertsLive()
    {
        var dir = Directory.CreateTempSubdirectory("drover-ov-null").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            var rulePath = Path.Combine(dir, "rules", "brute.yaml");
            File.WriteAllText(rulePath, DriftService.SerializeRuleForRepo(new AnalyticRuleDefinition
            {
                Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Brute force", Kind = "Scheduled",
                Enabled = true, Severity = "High", Query = "SigninLogs | take 1", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            }));

            // Null/empty YAML files and null rule entries must load and apply cleanly without NREs.
            var emptyYaml = Path.Combine(dir, "empty.yaml");
            var nullRulesYaml = Path.Combine(dir, "null-rules.yaml");
            var nullEntryYaml = Path.Combine(dir, "null-entry.yaml");
            var nullExclYaml = Path.Combine(dir, "null-excl.yaml");
            File.WriteAllText(emptyYaml, "# comments only\n");
            File.WriteAllText(nullRulesYaml, "rules:\n");
            File.WriteAllText(nullEntryYaml, "rules:\n  Brute force: null\n");
            File.WriteAllText(nullExclYaml, "rules:\n  Brute force:\n    reason: doc only\n    excludeWatchlists:\n");

            Assert.Empty(OverlayService.LoadFiles([emptyYaml, nullRulesYaml]).Rules);
            var loadedNull = OverlayService.LoadFiles([nullEntryYaml]);
            var r1 = Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath);
            var res1 = OverlayService.Apply(r1, loadedNull);
            Assert.Null(Assert.Single(res1).Problem);
            Assert.Equal("SigninLogs | take 1", r1[0].Query);

            var loadedNullExcl = OverlayService.LoadFiles([nullExclYaml]);
            var r2 = Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath);
            Assert.Null(Assert.Single(OverlayService.Apply(r2, loadedNullExcl)).Problem);
            Assert.Equal("SigninLogs | take 1", r2[0].Query);

            // Deploy with 2 exclusions, then remove 1 exclusion, then remove overlay completely.
            var tuningPath = Path.Combine(dir, "tuning.yaml");
            var manifest = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifest, "name: removal\nanalyticRules: [./rules]\noverlays: [./tuning.yaml]\n");
            File.WriteAllText(tuningPath, "rules:\n  Brute force:\n    excludeWatchlists:\n      - alias: VIPs\n        column: UserPrincipalName\n      - alias: ServiceAccounts\n        column: IPAddress\n");

            var ws = new InMemorySentinelClient(); var orch = new BundleOrchestrator();
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            Assert.Contains("VIPs", ws.AnalyticRules.Single().Query);
            Assert.Contains("ServiceAccounts", ws.AnalyticRules.Single().Query);

            // Remove one exclusion -> plan updates, redeploy removes ServiceAccounts only.
            File.WriteAllText(tuningPath, "rules:\n  Brute force:\n    excludeWatchlists:\n      - alias: VIPs\n        column: UserPrincipalName\n");
            var planPartial = await orch.BuildPlanAsync(orch.LoadBundleFromManifest(manifest), ws);
            Assert.Equal(PlanOperation.Update, Assert.Single(planPartial.Items, i => i.ResourceType == "AnalyticRule").Operation);
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            Assert.Contains("VIPs", ws.AnalyticRules.Single().Query);
            Assert.DoesNotContain("ServiceAccounts", ws.AnalyticRules.Single().Query);

            // Remove the overlay completely -> drift detects tuned live rule, redeploy restores untuned vendor query.
            File.WriteAllText(tuningPath, "rules: {}\n");
            var drift = await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new());
            Assert.Equal(1, drift.DriftCount);
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            Assert.Equal("SigninLogs | take 1", ws.AnalyticRules.Single().Query);
            Assert.Equal(0, (await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new())).DriftCount);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void MalformedOverlayDiagnostics_BadYaml_BadQueryAppend_NullExclusion_AndQuerylessRule()
    {
        var dir = Directory.CreateTempSubdirectory("drover-ov-bad").FullName;
        try
        {
            var brokenYaml = Path.Combine(dir, "broken.yaml");
            File.WriteAllText(brokenYaml, "rules:\n  bad: [unterminated\n");
            var ex = Assert.Throws<InvalidOperationException>(() => OverlayService.LoadFiles([brokenYaml]));
            Assert.Contains(brokenYaml, ex.Message);

            // Null exclusion element + bad queryAppend + valid exclusion: bad parts reported, valid part still applied.
            var overlay = new RuleOverlay
            {
                ExcludeWatchlists = [null!, new() { Alias = "VIPs", Column = "UserPrincipalName" }],
                QueryAppend = "where c > 5"
            };
            var (q, problem) = OverlayService.MergeQuery("SigninLogs | take 1", overlay);
            Assert.NotNull(problem);
            Assert.Contains("null entry", problem);
            Assert.Contains("must start with '|'", problem);
            Assert.Contains("_GetWatchlist('VIPs')", q);
            Assert.DoesNotContain("where c > 5", q);
            Assert.Empty(KustoCode.Parse(q).GetSyntaxDiagnostics());

            // Invalid queryAppend during absorb must refuse stripping (not treat empty suffix as absent and write old filter to Git).
            var invalidAppendOverlay = new RuleOverlayFile { Rules = { ["Brute force"] = new() { QueryAppend = "where c > 9" } } };
            var liveWithOldFilter = new AnalyticRuleDefinition { Id = "1", DisplayName = "Brute force", Query = "SigninLogs | take 1\n| where c > 5" };
            Assert.Null(OverlayService.StripOverlay(liveWithOldFilter.Query, invalidAppendOverlay.Rules["Brute force"], "SigninLogs | take 1"));
            var absorbed = DriftService.WithoutOverlay(liveWithOldFilter, invalidAppendOverlay, "SigninLogs | take 1", out var absorbNote);
            Assert.Equal("SigninLogs | take 1", absorbed!.Query);
            Assert.Contains("query not absorbed", absorbNote);

            // Overlay with ChangesQuery targeting a Fusion rule (no query).
            var fusion = new AnalyticRuleDefinition { Id = "f1", DisplayName = "Fusion Rule", Kind = "Fusion", Query = "" };
            var res = OverlayService.Apply([fusion], new RuleOverlayFile { Rules = { ["Fusion Rule"] = new() { QueryAppend = "| where c > 1" } } });
            Assert.Contains("no query", Assert.Single(res).Problem);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void TemplateUpgradeAndBulkRuleEditor_UseTokenBasedSuffixMatchingAndTrimTail()
    {
        // TemplateUpgradeService: trailing ';' or comment after suffix is NOT a conflict; suffix text inside a '//' comment IS a conflict.
        var tpl = new AnalyticRuleDefinition { Id = "1", DisplayName = "R", AlertRuleTemplateName = "tpl-1", Query = "AuditLogs | where Op == 'new'" };
        var ov = new RuleOverlay { QueryAppend = "| where Actor != 'svc'" };
        var liveWithTrailer = new AnalyticRuleDefinition { Id = "1", DisplayName = "R", AlertRuleTemplateName = "tpl-1", Query = "AuditLogs | where Op == 'old'\n| where Actor != 'svc'; // SOC" };
        Assert.False(TemplateUpgradeService.Merge(liveWithTrailer, tpl, "2.0.0", ov).QueryConflict);

        var liveWithCommentOnly = new AnalyticRuleDefinition { Id = "1", DisplayName = "R", AlertRuleTemplateName = "tpl-1", Query = "AuditLogs | where Op == 'old' | where HandEdit == 1 // | where Actor != 'svc'" };
        Assert.True(TemplateUpgradeService.Merge(liveWithCommentOnly, tpl, "2.0.0", ov).QueryConflict);

        // BulkRuleEditor: trims trailing ';' and comments so appended filter stays valid KQL and is idempotent.
        var props = new System.Text.Json.Nodes.JsonObject { ["query"] = "SigninLogs | take 1; // vendor note\n" };
        var edit = new RuleEdit { QueryAppend = "| where ResultType != 0 // TICKET-1" };
        Assert.Equal(["query"], edit.Apply(props, "Scheduled"));
        var updated = props["query"]!.GetValue<string>();
        Assert.Equal("SigninLogs | take 1\n| where ResultType != 0 // TICKET-1", updated);
        Assert.Empty(KustoCode.Parse(updated).GetSyntaxDiagnostics());
        Assert.Empty(edit.Apply(props, "Scheduled")); // second apply is idempotent
    }

    // ---------- boundaries outside the generator: a portal rename, and adopt with no Git query ----------
    [Fact]
    public async Task Absorb_AfterPortalRename_StillStripsTheOverlayAndSaysTheKeyNoLongerMatches()
    {
        var c = Constructed.Single(x => x.Name == "filter with ticket comment").C;
        var dir = Directory.CreateTempSubdirectory("drover-overlay-rename").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "rules"));
            var manifest = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifest, "name: oracle\nanalyticRules: [./rules]\noverlays: [./tuning.yaml]\n");
            File.WriteAllText(Path.Combine(dir, "tuning.yaml"), "rules:\n  Brute force:\n    queryAppend: \"| where c > 5 // TICKET-1234\"\n");
            var rulePath = Path.Combine(dir, "rules", "brute.yaml");
            File.WriteAllText(rulePath, DriftService.SerializeRuleForRepo(new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Brute force", Kind = "Scheduled", Enabled = true, Severity = "High", Query = c.Vendor, QueryFrequency = "PT1H", QueryPeriod = "PT1H", TriggerOperator = "GreaterThan", TriggerThreshold = 0 }));
            var ws = new InMemorySentinelClient(); var orch = new BundleOrchestrator();
            foreach (var r in orch.LoadBundleFromManifest(manifest).AnalyticRules) await ws.UpsertAnalyticRuleAsync(r);
            ws.AnalyticRules.Single().DisplayName = "Brute force (renamed)";
            var report = await DriftService.DetectAsync(orch.LoadBundleFromManifest(manifest), ws, new() { Absorb = true });
            Assert.Equal(c.Vendor, Drover.Core.Loaders.ContentLoaders.LoadAnalyticRules(rulePath).Single().Query);
            Assert.Contains("no longer matches", Assert.Single(report.Items, i => i.ResourceType == "AnalyticRule").Detail);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Adopt_LiveReplacement_WithNoGitQuery_IsNotWrittenAsVendorText()
    {
        var overlays = new RuleOverlayFile(); overlays.Rules["Brute force"] = new() { ReplaceQuery = "AuditLogs | take 10", WhenQuerySha256 = new string('a', 64), QueryAppend = "| where c > 5" };
        var live = new AnalyticRuleDefinition { Id = "1", DisplayName = "Brute force", Query = "AuditLogs | take 10\n| where c > 5" };
        Assert.Null(DriftService.WithoutOverlay(live, overlays, null, out var note));
        Assert.Contains("cannot be recovered", note);
        live.Query = "SigninLogs | take 1\n| where c > 5";                                    // suffix only: the vendor query is recoverable
        Assert.Equal("SigninLogs | take 1", DriftService.WithoutOverlay(live, overlays, null, out _)!.Query);
    }

    // ---------- calibration ----------
    [Fact]
    public void Calibration_EachCheckRejectsAWrongAnswer()
    {
        var ex = new List<Ex> { new("ServiceAccounts", "IPAddress") };
        const string good = "T | take 1\n| where tostring(['IPAddress']) !in~ ((_GetWatchlist('ServiceAccounts') | project SearchKey))\n| where c > 5";
        Assert.Null(CheckVendorKept("T | take 1", good));
        Assert.StartsWith("L1", CheckVendorKept("T | take 1", "T | take 2\n| where c > 5"));                                  // vendor patched
        Assert.Null(CheckFilterAtEnd("T | take 1", ex, "| where c > 5", good));
        Assert.StartsWith("L2", CheckFilterAtEnd("T | take 1", ex, "| where c > 5", "T | take 1\n| where c > 5"));            // exclusion dropped
        Assert.StartsWith("L2", CheckFilterAtEnd("T | take 1", ex, "| where c > 5", good.Replace("'IPAddress'", "'Account'"))); // wrong column
        Assert.StartsWith("L2", CheckFilterAtEnd("T | take 1", [], "| where c > 5", "T | take 1\n| where c > 5\n| where c > 5")); // appended twice
        Assert.StartsWith("L3", CheckIdempotent(("q\n| f // t", null), ("q\n| f\n| f // t", null)));
        Assert.StartsWith("L3", CheckIdempotent(("q", null), ("q", "vendor query changed")));
        Assert.StartsWith("L4", CheckWarning(true, null));
        Assert.StartsWith("L4", CheckWarning(false, "vendor query changed"));
        Assert.StartsWith("L5", CheckParses("T | take 1;\n| where c > 5"));
    }
}
