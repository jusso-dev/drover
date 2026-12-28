using System.Security.Cryptography;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class FpCatalogEntry
{
    public string Id { get; set; } = ""; public string Rule { get; set; } = ""; public string TemplateId { get; set; } = ""; public string? CheckedVersion { get; set; }
    public string Source { get; set; } = ""; public string Summary { get; set; } = ""; public string? Caution { get; set; } public RuleOverlay Overlay { get; set; } = new();
}

public sealed class FpCatalog { public string ApiVersion { get; set; } = "drover-fp-catalog/v1"; public List<FpCatalogEntry> Entries { get; set; } = []; }

/// <summary>The built-in community false-positive catalogue (opt-in overlays with upstream citations).</summary>
public static class FpCatalogService
{
    public static FpCatalog Load()
    {
        using var s = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("Drover.Catalogs.fp-catalog.yaml") ?? throw new InvalidOperationException("Built-in false-positive catalogue is missing from Drover.Core.");
        using var r = new StreamReader(s);
        return DroverInternal.YamlCamel.Deserialize<FpCatalog>(r.ReadToEnd()) ?? new();
    }

    /// <summary>Exported overlays are meant to be reviewed and edited, so a file that holds anything else is not replaced unless asked.</summary>
    public static void CheckExportTarget(string path, string content, bool force)
    {
        static string Lines(string s) => s.Replace("\r\n", "\n", StringComparison.Ordinal);
        if (!force && File.Exists(path) && File.ReadAllText(path) is var old && !string.IsNullOrWhiteSpace(old) && Lines(old) != Lines(content))
            throw new InvalidOperationException($"'{path}' already has other content, and this export would replace it. Export to another file and list both under 'overlays', or replace it with --force (-Force in PowerShell).");
    }

    /// <summary>Overlay YAML for the chosen entries, keyed by template id, with the source as a comment. Ready for a manifest's <c>overlays:</c>.</summary>
    public static string Export(IEnumerable<FpCatalogEntry> entries)
    {
        var file = new RuleOverlayFile();
        var sb = new StringBuilder("# Exported from the Drover false-positive catalogue. Review each entry before enabling it.\n");
        foreach (var e in entries)
        {
            sb.Append($"#   {e.TemplateId}: {e.Rule} (catalogue id {e.Id}, checked against v{e.CheckedVersion}) {e.Source}\n");
            e.Overlay.Reason ??= e.Source;
            file.Rules[e.TemplateId] = e.Overlay;
        }
        return sb.Append(DroverInternal.YamlCamelSerializer.Serialize(file)).ToString();
    }
}

/// <summary>Result of applying overlays to one rule.</summary>
public sealed record OverlayApplication(string RuleId, string DisplayName, string OverlayKey, List<string> Changes, string? Problem);

/// <summary>
/// Declarative tuning that is applied at load time to otherwise pristine vendor rules, so exclusions survive every upgrade.
/// Query changes are append-only (allowlist filters, <c>queryAppend</c>) or a fingerprint-guarded replacement; nothing patches the
/// middle of a vendor query, which is the approach that breaks when the vendor edits it.
/// Overlay keys match a rule's Content Hub template id, rule id, or display name (in that order).
/// </summary>
public static class OverlayService
{
    public const string MetadataKey = "droverOverlay";

    /// <summary>Normalised query fingerprint used by <see cref="RuleOverlay.WhenQuerySha256"/>: LF line endings, trailing spaces trimmed, outer blank lines trimmed.</summary>
    public static string QueryFingerprint(string? query) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(NormalizeQuery(query)))).ToLowerInvariant();

    public static string NormalizeQuery(string? query) => string.Join('\n', (query ?? "").Replace("\r\n", "\n").Replace("\r", "\n").Split('\n').Select(l => l.TrimEnd())).Trim();

    public static RuleOverlayFile LoadFiles(IEnumerable<string> paths)
    {
        var merged = new RuleOverlayFile();
        foreach (var p in paths)
        {
            try
            {
                var doc = DroverInternal.ParseYamlMap(File.ReadAllText(p));
                foreach (var k in doc.Keys.Where(k => !k.Equals("rules", StringComparison.OrdinalIgnoreCase) && !k.Equals("apiVersion", StringComparison.OrdinalIgnoreCase)))
                    merged.Warnings.Add($"Overlay file '{Path.GetFileName(p)}': unknown setting '{k}' was ignored. Overlays go under 'rules'.");
                if (doc.GetValueOrDefault("rules") is not Dictionary<string, object?> rules) continue;
                foreach (var (k, v) in rules)
                    if (!merged.Rules.TryAdd(k, ReadOverlay(v, k, p, merged.Warnings))) throw new InvalidOperationException($"Overlay key '{k}' is defined in more than one overlay file (second: {p}).");
            }
            catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or InvalidDataException) { throw new InvalidOperationException($"Failed to parse overlay file '{p}': {ex.Message}", ex); }
        }
        return merged;
    }

    private static readonly string[] Settings = ["enabled", "severity", "queryFrequency", "queryPeriod", "suppressionDuration", "suppressionEnabled", "createIncident", "triggerThreshold",
        "triggerOperator", "queryAppend", "excludeWatchlists", "replaceQuery", "whenQuerySha256", "reason"];

    private static RuleOverlay ReadOverlay(object? node, string key, string path, List<string> warnings)
    {
        if (node is null or "") return new();
        if (node is not Dictionary<string, object?> map) throw new InvalidDataException($"overlay '{key}' must be a set of 'setting: value' lines.");
        foreach (var k in map.Keys.Where(k => !Settings.Contains(k, StringComparer.OrdinalIgnoreCase)))
            warnings.Add($"Overlay file '{Path.GetFileName(path)}': unknown setting '{k}' for '{key}' was ignored. Known settings: {string.Join(", ", Settings)}.");
        string? Text(string k) => map.GetValueOrDefault(k)?.ToString() is { } s && !string.IsNullOrWhiteSpace(s) && s.Trim() is not ("~" or "null") ? s : null;
        bool? Flag(string k) => Text(k) is { } s ? DroverInternal.ReadFlag(s, $"{key}: {k}", false) : null;
        var severity = Text("severity") is { } sev ? SentinelPayloadBuilder.NormalizeSeverity(sev) : null;
        if (severity is not (null or "High" or "Medium" or "Low" or "Informational")) throw new InvalidDataException($"Field '{key}: severity' has invalid value '{severity}' (expected High, Medium, Low or Informational).");
        var op = Text("triggerOperator") is { } o ? Loaders.ContentLoaders.NormalizeTriggerOp(o) : null;
        if (op is not (null or "GreaterThan" or "LessThan" or "Equal" or "NotEqual")) throw new InvalidDataException($"Field '{key}: triggerOperator' has invalid value '{op}' (expected GreaterThan, LessThan, Equal or NotEqual).");
        return new()
        {
            Enabled = Flag("enabled"), Severity = severity, QueryFrequency = Text("queryFrequency"), QueryPeriod = Text("queryPeriod"), SuppressionDuration = Text("suppressionDuration"),
            SuppressionEnabled = Flag("suppressionEnabled"), CreateIncident = Flag("createIncident"), TriggerThreshold = Text("triggerThreshold") is { } n ? DroverInternal.ReadInteger(n, $"{key}: triggerThreshold", 0) : null,
            TriggerOperator = op, QueryAppend = Text("queryAppend"), ReplaceQuery = Text("replaceQuery"), WhenQuerySha256 = Text("whenQuerySha256"), Reason = Text("reason"),
            ExcludeWatchlists = map.GetValueOrDefault("excludeWatchlists") switch
            {
                null or "" => [],
                List<object?> list => [.. list.Select(i => i is Dictionary<string, object?> w ? new WatchlistExclusion { Alias = w.GetValueOrDefault("alias")?.ToString() ?? "", Column = w.GetValueOrDefault("column")?.ToString() ?? "" } : null!)],
                _ => throw new InvalidDataException($"Field '{key}: excludeWatchlists' must be a list of 'alias' and 'column' pairs.")
            }
        };
    }

    public static RuleOverlay? Find(RuleOverlayFile? file, AnalyticRuleDefinition rule, out string? key)
    {
        key = null;
        if (file?.Rules is null) return null;
        foreach (var k in new[] { rule.AlertRuleTemplateName, rule.Id }.Concat(rule.KnownIds()).Append(rule.DisplayName))
            if (!string.IsNullOrWhiteSpace(k) && file.Rules.TryGetValue(k, out var o)) { key = k; return o ?? new RuleOverlay(); }
        return null;
    }

    internal static List<string> FindAllKeys(RuleOverlayFile? file, AnalyticRuleDefinition rule)
    {
        var keys = new List<string>();
        if (file?.Rules is null) return keys;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var k in new[] { rule.AlertRuleTemplateName, rule.Id }.Concat(rule.KnownIds()).Append(rule.DisplayName))
            if (!string.IsNullOrWhiteSpace(k) && seen.Add(k) && file.Rules.ContainsKey(k)) keys.Add(k);
        return keys;
    }

    private static readonly System.Text.RegularExpressions.Regex WatchlistAlias = new(@"^[A-Za-z][A-Za-z0-9_]{0,63}\z"); // DR-WL-001; \z, because $ also matches before a final newline

    /// <summary>The KQL tail an overlay appends (exclusions first, then free-form append). Empty when the overlay does not append.</summary>
    public static string BuildSuffix(RuleOverlay o) => BuildSuffixChecked(o).Suffix;

    /// <summary>The suffix, plus one problem per exclusion or append that cannot be written safely.</summary>
    public static (string Suffix, List<string> Problems) BuildSuffixChecked(RuleOverlay o)
    {
        var parts = new List<string>(); var problems = new List<string>();
        foreach (var w in o.ExcludeWatchlists ?? [])
        {
            if (w is null) problems.Add("excludeWatchlists contains a null entry; exclusion skipped.");
            else if (!WatchlistAlias.IsMatch(w.Alias ?? "")) problems.Add($"excludeWatchlists alias '{w.Alias}' is not a watchlist alias (letters, digits and '_', starting with a letter); exclusion skipped.");
            else if (string.IsNullOrWhiteSpace(w.Column) || w.Column.IndexOfAny(['\'', '\\', '\r', '\n']) >= 0) problems.Add($"excludeWatchlists column '{w.Column}' for '{w.Alias}' is empty or holds a quote, backslash or line break; exclusion skipped.");
            else parts.Add($"| where tostring(['{w.Column}']) !in~ ((_GetWatchlist('{w.Alias}') | project SearchKey))");
        }
        if (!string.IsNullOrWhiteSpace(o.QueryAppend))
        {
            var append = o.QueryAppend.Trim();
            var toks = ParseTokens(append);
            if (toks.Count == 0) problems.Add("queryAppend contains no KQL operators (comment or semicolon only); append skipped.");
            else if (toks[0].Kind != Kusto.Language.Syntax.SyntaxKind.BarToken) problems.Add("queryAppend must start with '|' (for example '| where ...'); append skipped.");
            else
            {
                try
                {
                    if (Kusto.Language.KustoCode.Parse("T\n" + append).GetSyntaxDiagnostics() is { Count: > 0 } diags)
                        problems.Add($"queryAppend is not valid KQL ({diags[0].Message}); append skipped.");
                    else parts.Add(append);
                }
                catch (Exception ex)
                {
                    problems.Add($"queryAppend is not valid KQL ({ex.Message}); append skipped.");
                }
            }
        }
        return (string.Join('\n', parts), problems);
    }

    /// <summary>
    /// Merges an overlay's query changes into a vendor query. Idempotent: merging an already-merged query (a second deploy, or a
    /// query absorbed from the workspace) returns it unchanged, including a suffix that ends in a comment or ';' and a replacement.
    /// </summary>
    public static (string Query, string? Problem) MergeQuery(string vendorQuery, RuleOverlay o)
    {
        var (suffix, problems) = BuildSuffixChecked(o);
        string? Problem() => problems.Count == 0 ? null : string.Join(" ", problems);
        var baseQuery = vendorQuery;
        if (!string.IsNullOrWhiteSpace(o.ReplaceQuery))
        {
            if (IsMerged(vendorQuery, o.ReplaceQuery, suffix)) return (vendorQuery, Problem());
            if (string.IsNullOrWhiteSpace(o.WhenQuerySha256))
                problems.Insert(0, "replaceQuery needs whenQuerySha256 (run 'drover templates fingerprint' on the vendor rule); replacement NOT applied (append-only exclusions still applied).");
            else if (!QueryFingerprint(vendorQuery).Equals(o.WhenQuerySha256.Trim(), StringComparison.OrdinalIgnoreCase))
                // Still apply the overlay's append-only parts to the new vendor query so allowlists are not lost while it is reviewed.
                problems.Insert(0, "vendor query changed since this replacement was written; replacement NOT applied (append-only exclusions still applied), review the new vendor query and update whenQuerySha256.");
            else baseQuery = o.ReplaceQuery;
        }
        if (suffix.Length == 0) return (baseQuery.TrimEnd(), Problem());
        // Already ends with this suffix as executable code (comments, whitespace and a trailing ';' aside): nothing to add.
        if (SuffixStart(baseQuery, suffix) >= 0) return (baseQuery.TrimEnd(), Problem());
        // Append after the last real token: a trailing ';' or comment would otherwise swallow or break the filter.
        return ($"{Validation.KqlText.TrimTail(baseQuery)}\n{suffix}", Problem());
    }

    /// <summary>True when <paramref name="query"/> is this overlay's own output: the replacement followed by the suffix.</summary>
    private static bool IsMerged(string query, string replacement, string suffix)
    {
        var at = suffix.Length == 0 ? query.Length : SuffixStart(query, suffix);
        return at >= 0 && SameQuery(query[..at], replacement);
    }

    private static List<Kusto.Language.Syntax.SyntaxToken> ParseTokens(string q)
    {
        var list = new List<Kusto.Language.Syntax.SyntaxToken>();
        try
        {
            for (var t = Kusto.Language.KustoCode.Parse(q).Syntax.GetFirstToken(); t is not null; t = t.GetNextToken())
                if (t.Kind != Kusto.Language.Syntax.SyntaxKind.EndOfTextToken && t.Text.Length > 0) list.Add(t);
        }
        catch { return []; }
        while (list.Count > 0 && list[^1].Kind == Kusto.Language.Syntax.SyntaxKind.SemicolonToken) list.RemoveAt(list.Count - 1);
        return list;
    }

    /// <summary>
    /// Where <paramref name="suffix"/> starts in <paramref name="query"/> when the query ends with the suffix's KQL tokens (so text
    /// inside a comment or string never matches, and comments, whitespace and trailing ';' are ignored); -1 otherwise.
    /// </summary>
    internal static int SuffixStart(string query, string suffix)
    {
        var q = ParseTokens(query); var s = ParseTokens(suffix);
        if (s.Count == 0) return query.TrimEnd().Length;
        if (s.Count > q.Count) return -1;
        for (var i = 1; i <= s.Count; i++) if (q[^i].Text != s[^i].Text) return -1;
        var start = q[^s.Count].TextStart;
        // If the suffix itself started with comment lines (e.g. "// TICKET-1\n| where ..."), strip those comment lines too when present.
        if (s[0].TextStart > 0)
        {
            var lead = suffix[..s[0].TextStart].Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd()).Where(l => l.Length > 0).ToArray();
            if (lead.Length > 0)
            {
                var pos = start;
                var matched = true;
                for (var i = lead.Length - 1; i >= 0; i--)
                {
                    while (pos > 0 && query[pos - 1] is '\r' or '\n' or ' ' or '\t') pos--;
                    var lineStart = pos > 0 ? query.LastIndexOf('\n', pos - 1) + 1 : 0;
                    if (query[lineStart..pos].TrimEnd() != lead[i]) { matched = false; break; }
                    pos = lineStart;
                }
                if (matched) start = pos;
            }
        }
        return start;
    }

    private static bool SameQuery(string a, string b) => NormalizeQuery(Validation.KqlText.TrimTail(a)) == NormalizeQuery(Validation.KqlText.TrimTail(b));

    /// <summary>
    /// The vendor query behind a live query this overlay produced: the live query minus the overlay's suffix, or
    /// <paramref name="vendorQuery"/> (the query in Git) when the rest is that query or its replacement. Null when the live query
    /// was edited after the suffix or inside the replacement, so the vendor query cannot be recovered.
    /// </summary>
    public static string? StripOverlay(string liveQuery, RuleOverlay o, string? vendorQuery)
    {
        if (!o.ChangesQuery) return liveQuery;
        var (suffix, problems) = BuildSuffixChecked(o);
        // If an exclusion or queryAppend is invalid, we cannot prove the live query carries no prior overlay suffix:
        // refuse to strip so absorb keeps Git's vendor query instead of writing tuned live text back into Git.
        if (problems.Count > 0) return null;
        var core = liveQuery;
        if (suffix.Length > 0)
        {
            var at = SuffixStart(liveQuery, suffix);
            if (at < 0) return null;
            core = liveQuery[..at].TrimEnd(); // cut the original text: normalising would change multi-line string literals
        }
        if (!string.IsNullOrWhiteSpace(o.ReplaceQuery))
        {
            var replaced = vendorQuery is null ? SameQuery(core, o.ReplaceQuery)
                : !string.IsNullOrWhiteSpace(o.WhenQuerySha256) && QueryFingerprint(vendorQuery).Equals(o.WhenQuerySha256.Trim(), StringComparison.OrdinalIgnoreCase);
            if (replaced) return vendorQuery is not null && SameQuery(core, o.ReplaceQuery) ? vendorQuery : null;
        }
        return vendorQuery is not null && SameQuery(core, vendorQuery) ? vendorQuery : core;
    }

    /// <summary>Applies matching overlays in place. Returns one entry per applied overlay plus problems (unmatched keys, conflicts, stale replacements).</summary>
    public static List<OverlayApplication> Apply(IList<AnalyticRuleDefinition> rules, RuleOverlayFile? file)
    {
        var results = new List<OverlayApplication>();
        if (file?.Rules is null || file.Rules.Count == 0) return results;
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
        {
            var matchingKeys = FindAllKeys(file, r);
            if (matchingKeys.Count == 0) continue;
            var key = matchingKeys[0];
            var o = file.Rules[key] ?? new RuleOverlay();
            foreach (var mk in matchingKeys) used.Add(mk);
            var changes = new List<string>(); string? problem = null;
            if (o.Enabled is { } en && en != r.Enabled) { r.Enabled = en; changes.Add($"enabled={en}"); }
            if (o.Severity is { } sev) { r.Severity = SentinelPayloadBuilder.NormalizeSeverity(sev); changes.Add($"severity={r.Severity}"); }
            if (o.QueryFrequency is { } qf) { r.QueryFrequency = Loaders.ContentLoaders.NormalizeDuration(qf, qf); changes.Add($"queryFrequency={r.QueryFrequency}"); }
            if (o.QueryPeriod is { } qp) { r.QueryPeriod = Loaders.ContentLoaders.NormalizeDuration(qp, qp); changes.Add($"queryPeriod={r.QueryPeriod}"); }
            if (o.SuppressionDuration is { } sd) { r.SuppressionDuration = Loaders.ContentLoaders.NormalizeDuration(sd, sd); changes.Add($"suppressionDuration={r.SuppressionDuration}"); }
            if (o.SuppressionEnabled is { } se) { r.SuppressionEnabled = se; changes.Add($"suppressionEnabled={se}"); }
            if (o.TriggerThreshold is { } tt) { r.TriggerThreshold = tt; changes.Add($"triggerThreshold={tt}"); }
            if (o.TriggerOperator is { } op) { r.TriggerOperator = Loaders.ContentLoaders.NormalizeTriggerOp(op); changes.Add($"triggerOperator={r.TriggerOperator}"); }
            if (o.CreateIncident is { } ci) { r.IncidentConfiguration ??= new(); r.IncidentConfiguration.CreateIncident = ci; changes.Add($"createIncident={ci}"); }
            if (o.ChangesQuery)
            {
                if (string.IsNullOrWhiteSpace(r.Query)) problem = "overlay changes the query, but this rule kind has no query.";
                else
                {
                    var (q, p) = MergeQuery(r.Query, o);
                    problem = p;
                    if (!string.Equals(q, r.Query, StringComparison.Ordinal)) { r.Query = q; changes.Add(o.ReplaceQuery is not null && p is null ? "query replaced" : "query appended"); }
                }
            }
            r.Metadata[MetadataKey] = key;
            results.Add(new(r.ResolveRuleId(), r.DisplayName, key, changes, problem));
            foreach (var extra in matchingKeys.Skip(1))
                results.Add(new(r.ResolveRuleId(), r.DisplayName, extra, [], $"conflicts with overlay key '{key}' for the same rule '{r.DisplayName}'; only '{key}' was applied (merge them under one key)."));
        }
        foreach (var k in file.Rules.Keys.Where(k => !used.Contains(k)))
            results.Add(new("", k, k, [], "overlay key matches no rule in the bundle (renamed or removed?)."));
        return results;
    }
}
