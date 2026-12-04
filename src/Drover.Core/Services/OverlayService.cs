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

    public static string NormalizeQuery(string? query) => string.Join('\n', (query ?? "").Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd())).Trim();

    public static RuleOverlayFile LoadFiles(IEnumerable<string> paths)
    {
        var merged = new RuleOverlayFile();
        foreach (var p in paths)
        {
            var file = DroverInternal.YamlCamel.Deserialize<RuleOverlayFile>(File.ReadAllText(p)) ?? new();
            foreach (var (k, v) in file.Rules)
                if (!merged.Rules.TryAdd(k, v)) throw new InvalidOperationException($"Overlay key '{k}' is defined in more than one overlay file (second: {p}).");
        }
        return merged;
    }

    public static RuleOverlay? Find(RuleOverlayFile? file, AnalyticRuleDefinition rule, out string? key)
    {
        key = null;
        if (file is null) return null;
        foreach (var k in new[] { rule.AlertRuleTemplateName, rule.Id, rule.ResolveRuleId(), rule.DisplayName })
            if (!string.IsNullOrWhiteSpace(k) && file.Rules.TryGetValue(k, out var o)) { key = k; return o; }
        return null;
    }

    /// <summary>The KQL tail an overlay appends (exclusions first, then free-form append). Empty when the overlay does not append.</summary>
    public static string BuildSuffix(RuleOverlay o)
    {
        var parts = new List<string>();
        foreach (var w in o.ExcludeWatchlists)
        {
            if (string.IsNullOrWhiteSpace(w.Alias) || string.IsNullOrWhiteSpace(w.Column)) throw new InvalidOperationException("excludeWatchlists entries need both 'alias' and 'column'.");
            parts.Add($"| where tostring(['{w.Column.Replace("'", "")}']) !in~ ((_GetWatchlist('{w.Alias.Replace("'", "")}') | project SearchKey))");
        }
        if (!string.IsNullOrWhiteSpace(o.QueryAppend)) parts.Add(o.QueryAppend.Trim());
        return string.Join('\n', parts);
    }

    /// <summary>Merges an overlay's query changes into a vendor query. Idempotent: a query that already ends with the suffix is not appended twice.</summary>
    public static (string Query, string? Problem) MergeQuery(string vendorQuery, RuleOverlay o)
    {
        var baseQuery = vendorQuery;
        if (!string.IsNullOrWhiteSpace(o.ReplaceQuery))
        {
            if (string.IsNullOrWhiteSpace(o.WhenQuerySha256)) return (vendorQuery, "replaceQuery needs whenQuerySha256 (run 'drover tuning fingerprint' on the vendor rule).");
            if (!QueryFingerprint(vendorQuery).Equals(o.WhenQuerySha256.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                // Still apply the overlay's append-only parts to the new vendor query so allowlists are not lost while it is reviewed.
                var stale = BuildSuffix(o);
                var keep = stale.Length == 0 ? vendorQuery : $"{Validation.KqlText.TrimTail(vendorQuery)}\n{stale}";
                return (keep, "vendor query changed since this replacement was written; replacement NOT applied (append-only exclusions still applied), review the new vendor query and update whenQuerySha256.");
            }
            baseQuery = o.ReplaceQuery;
        }
        var suffix = BuildSuffix(o);
        if (suffix.Length == 0) return (baseQuery.TrimEnd(), null);
        // Append after the last real token: a trailing ';' or comment would otherwise swallow or break the filter.
        var trimmed = Validation.KqlText.TrimTail(baseQuery);
        return (NormalizeQuery(trimmed).EndsWith(NormalizeQuery(suffix), StringComparison.Ordinal) ? trimmed : $"{trimmed}\n{suffix}", null);
    }

    /// <summary>Applies matching overlays in place. Returns one entry per applied overlay plus problems (unmatched keys, stale replacements).</summary>
    public static List<OverlayApplication> Apply(IList<AnalyticRuleDefinition> rules, RuleOverlayFile? file)
    {
        var results = new List<OverlayApplication>();
        if (file is null || file.Rules.Count == 0) return results;
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
        {
            if (Find(file, r, out var key) is not { } o) continue;
            used.Add(key!);
            var changes = new List<string>(); string? problem = null;
            if (o.Enabled is { } en && en != r.Enabled) { r.Enabled = en; changes.Add($"enabled={en}"); }
            if (o.Severity is { } sev) { r.Severity = SentinelPayloadBuilder.NormalizeSeverity(sev); changes.Add($"severity={r.Severity}"); }
            if (o.QueryFrequency is { } qf) { r.QueryFrequency = qf; changes.Add($"queryFrequency={qf}"); }
            if (o.QueryPeriod is { } qp) { r.QueryPeriod = qp; changes.Add($"queryPeriod={qp}"); }
            if (o.SuppressionDuration is { } sd) { r.SuppressionDuration = sd; changes.Add($"suppressionDuration={sd}"); }
            if (o.SuppressionEnabled is { } se) { r.SuppressionEnabled = se; changes.Add($"suppressionEnabled={se}"); }
            if (o.TriggerThreshold is { } tt) { r.TriggerThreshold = tt; changes.Add($"triggerThreshold={tt}"); }
            if (o.CreateIncident is { } ci) { r.IncidentConfiguration.CreateIncident = ci; changes.Add($"createIncident={ci}"); }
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
            r.Metadata[MetadataKey] = key!;
            results.Add(new(r.ResolveRuleId(), r.DisplayName, key!, changes, problem));
        }
        foreach (var k in file.Rules.Keys.Where(k => !used.Contains(k)))
            results.Add(new("", k, k, [], "overlay key matches no rule in the bundle (renamed or removed?)."));
        return results;
    }
}
