using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>Filters for selecting live rules beyond name selectors (e.g. "every enabled Content Hub rule mapped to Persistence").</summary>
public sealed class RuleFilter
{
    public string? Severity { get; set; } public string? Kind { get; set; } public string? Tactic { get; set; } public string? Technique { get; set; }
    public bool? Enabled { get; set; }
    /// <summary><c>contenthub</c> (created from a template) or <c>custom</c>.</summary>
    public string? Source { get; set; }
    public string? QueryContains { get; set; }
    public bool IsEmpty => Severity is null && Kind is null && Tactic is null && Technique is null && Enabled is null && Source is null && QueryContains is null;

    /// <summary>Says when a severity or kind to look for is not one Sentinel has, so no rule could match it.</summary>
    public string? InvalidValue() =>
        Severity is not null && !ContentValidator.IsValidSeverity(SentinelPayloadBuilder.NormalizeSeverity(Severity)) ? $"There is no severity '{Severity}' to filter by. Use High, Medium, Low or Informational."
        : Kind is not null && !ContentValidator.RuleKinds.Contains(Kind, StringComparer.OrdinalIgnoreCase) ? $"There is no rule kind '{Kind}' to filter by. Use one of: {string.Join(", ", ContentValidator.RuleKinds)}."
        : null;

    public bool Matches(AnalyticRuleDefinition r) =>
        (Severity is null || r.Severity.Equals(SentinelPayloadBuilder.NormalizeSeverity(Severity), StringComparison.OrdinalIgnoreCase)) &&
        (Kind is null || r.Kind.Equals(Kind, StringComparison.OrdinalIgnoreCase)) &&
        (Tactic is null || r.Tactics.Contains(Tactic, StringComparer.OrdinalIgnoreCase)) &&
        (Technique is null || r.Techniques.Concat(r.SubTechniques).Any(t => t.Equals(Technique, StringComparison.OrdinalIgnoreCase) || t.StartsWith(Technique + ".", StringComparison.OrdinalIgnoreCase))) &&
        (Enabled is null || r.Enabled == Enabled) &&
        (Source is null || (Source.Equals("contenthub", StringComparison.OrdinalIgnoreCase) ? !string.IsNullOrWhiteSpace(r.AlertRuleTemplateName) : string.IsNullOrWhiteSpace(r.AlertRuleTemplateName))) &&
        (QueryContains is null || r.Query.Contains(QueryContains, StringComparison.OrdinalIgnoreCase));
}

/// <summary>Property changes applied to every selected rule. Only set fields change; everything else on the live resource is preserved.</summary>
public sealed class RuleEdit
{
    public string? Severity { get; set; } public string? QueryFrequency { get; set; } public string? QueryPeriod { get; set; }
    public bool? SuppressionEnabled { get; set; } public string? SuppressionDuration { get; set; } public bool? CreateIncident { get; set; }
    public List<string> AddTactics { get; set; } = []; public List<string> RemoveTactics { get; set; } = [];
    /// <summary>Appended to Scheduled/NRT queries once (idempotent: skipped if the query already ends with it).</summary>
    public string? QueryAppend { get; set; }
    public bool IsEmpty => Severity is null && QueryFrequency is null && QueryPeriod is null && SuppressionEnabled is null && SuppressionDuration is null && CreateIncident is null && AddTactics.Count == 0 && RemoveTactics.Count == 0 && QueryAppend is null;

    /// <summary>Applies the edit to an ARM <c>properties</c> object. Returns the names of fields that actually changed.</summary>
    public List<string> Apply(JsonObject props, string kind)
    {
        var changed = new List<string>();
        var queryable = kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || kind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
        var scheduled = kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase);
        var hasSeverity = !kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        void Set(string key, JsonNode value, bool applicable)
        {
            if (!applicable) return;
            if (props[key] is { } cur && JsonNode.DeepEquals(cur, value)) return;
            props[key] = value; changed.Add(key);
        }
        if (Severity is not null) Set("severity", SentinelPayloadBuilder.NormalizeSeverity(Severity), hasSeverity);
        if (QueryFrequency is not null) Set("queryFrequency", Loaders.ContentLoaders.NormalizeDuration(QueryFrequency, QueryFrequency), scheduled);
        if (QueryPeriod is not null) Set("queryPeriod", Loaders.ContentLoaders.NormalizeDuration(QueryPeriod, QueryPeriod), scheduled);
        if (SuppressionEnabled is { } se) Set("suppressionEnabled", se, hasSeverity);
        if (SuppressionDuration is not null) Set("suppressionDuration", Loaders.ContentLoaders.NormalizeDuration(SuppressionDuration, SuppressionDuration), hasSeverity);
        if (CreateIncident is { } ci && queryable)
        {
            var inc = props["incidentConfiguration"] as JsonObject ?? new JsonObject();
            var curCi = inc["createIncident"] is JsonValue civ && civ.TryGetValue<bool>(out var cb) ? (bool?)cb : null;
            if (curCi != ci) { inc["createIncident"] = ci; props["incidentConfiguration"] = inc; changed.Add("incidentConfiguration.createIncident"); }
        }
        if ((AddTactics.Count > 0 || RemoveTactics.Count > 0) && hasSeverity)
        {
            var cur = (props["tactics"] as JsonArray)?.Select(x => x is JsonValue tv && tv.TryGetValue<string>(out var ts) ? ts : null).OfType<string>().ToList() ?? [];
            var next = cur.Where(t => !RemoveTactics.Contains(t, StringComparer.OrdinalIgnoreCase)).Concat(AddTactics.Where(t => !cur.Contains(t, StringComparer.OrdinalIgnoreCase))).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (!next.SequenceEqual(cur, StringComparer.OrdinalIgnoreCase)) { props["tactics"] = DroverInternal.ToJsonArray(next); changed.Add("tactics"); }
        }
        if (!string.IsNullOrWhiteSpace(QueryAppend) && queryable && props["query"] is JsonValue qv && qv.TryGetValue<string>(out var q))
        {
            var append = QueryAppend.Trim();
            if (!append.StartsWith('|'))
                throw new ArgumentException($"QueryAppend must start with '|' (for example '| where ...'), got '{append}'.");
            var (_, suffixProblems) = OverlayService.BuildSuffixChecked(new RuleOverlay { QueryAppend = append });
            if (suffixProblems.Count > 0)
                throw new ArgumentException($"Invalid QueryAppend: {string.Join(" ", suffixProblems)}");
            if (OverlayService.SuffixStart(q, append) < 0)
            {
                props["query"] = $"{Validation.KqlText.TrimTail(q)}\n{append}"; changed.Add("query");
            }
        }
        return changed;
    }
}

public static class BulkRuleEditor
{
    public static async Task<List<ItemDeploymentResult>> ApplyAsync(ISentinelClient client, IEnumerable<AnalyticRuleDefinition> rules, RuleEdit edit, bool dryRun, CancellationToken ct = default)
    {
        var results = new List<ItemDeploymentResult>();
        foreach (var r in rules)
        {
            var id = r.ResolveRuleId();
            // Preview on the modelled payload; the live write re-applies the edit to the raw resource inside the read-modify-write.
            var preview = (JsonObject)SentinelPayloadBuilder.BuildAnalyticRulePayload(r)["properties"]!;
            var fields = edit.Apply(preview, r.Kind);
            if (fields.Count == 0) { results.Add(new("AnalyticRule", id, r.DisplayName, true, "Unchanged", "Already matches or not applicable to this rule kind")); continue; }
            if (NewProblem(r, preview) is { } problem) { results.Add(new("AnalyticRule", id, r.DisplayName, false, "Blocked", $"Not changed: {problem}")); continue; }
            var note = string.Join(", ", fields);
            if (dryRun) { results.Add(new("AnalyticRule", id, r.DisplayName, true, "WouldUpdate", note)); continue; }
            try { await client.UpdateAnalyticRuleRawAsync(r, props => edit.Apply(props, r.Kind), ct); results.Add(new("AnalyticRule", id, r.DisplayName, true, "Updated", note)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new("AnalyticRule", id, r.DisplayName, false, "Failed", ex.Message)); }
        }
        return results;
    }

    /// <summary>
    /// Why Sentinel would refuse the edited rule, or null. A new frequency can be longer than the lookback the rule keeps, for example.
    /// Problems the rule had before are left out: this edit did not cause them.
    /// </summary>
    private static string? NewProblem(AnalyticRuleDefinition rule, JsonObject edited)
    {
        var validator = new ContentValidator();
        List<ValidationIssue> Errors(AnalyticRuleDefinition r) => validator.ValidateAnalyticRule(r).Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
        var after = Errors(Loaders.ContentLoaders.ParseAnalyticRuleJsonObject(new JsonObject { ["kind"] = rule.Kind, ["properties"] = edited.DeepClone() }));
        if (after.Count == 0) return null;
        var before = Errors(rule).Select(i => i.Code).ToHashSet(StringComparer.Ordinal);
        var caused = after.Where(i => !before.Contains(i.Code)).Select(i => i.Message).ToList();
        return caused.Count == 0 ? null : string.Join(" ", caused);
    }
}
