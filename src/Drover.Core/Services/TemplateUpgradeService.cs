using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class TemplateUpgradeOptions
{
    /// <summary>Per-rule customisations to re-apply on top of the new template.</summary>
    public RuleOverlayFile? Overlays { get; set; }
    /// <summary>Take the template query even when the live query was edited and no overlay explains the edit.</summary>
    public bool AcceptTemplateQuery { get; set; }
    /// <summary>Compile each new version (with overlays) against the workspace schema before upgrading; a version that would break is held.</summary>
    public bool Gate { get; set; } = true;
    /// <summary>Pins: a rule whose catalog template is newer than its locked version is held. Content Hub only serves the newest
    /// template, so a pin cannot upgrade to an intermediate version; bump the pin (<c>drover templates lock</c>) to approve.</summary>
    public SolutionsLock? Lock { get; set; }
    public bool Gcc { get; set; }
}

/// <summary>
/// Upgrades analytic rules created from Content Hub templates without losing local tuning.
/// Vendor-owned fields (query, description, MITRE mapping, entity mappings, custom details, alert details) come from the new template;
/// operator-owned fields (name, enabled, severity, schedule, threshold, suppression, incident settings) are kept from the live rule;
/// an overlay file can pin any of those and append KQL exclusions to the vendor query. Content Hub only keeps the newest template, so a
/// live query that differs from it may hold local edits: without a <c>queryAppend</c> overlay that rule needs review and is skipped
/// unless <see cref="TemplateUpgradeOptions.AcceptTemplateQuery"/>.
/// </summary>
public static class TemplateUpgradeService
{
    public static async Task<List<TemplateUpgradeItem>> PlanAsync(ISentinelClient client, IReadOnlyCollection<AnalyticRuleDefinition>? only, TemplateUpgradeOptions options, CancellationToken ct = default)
    {
        var live = only ?? await client.ListAnalyticRulesAsync(ct);
        var templates = (await client.ListContentTemplatesAsync(null, ct))
            .Where(t => t.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(t.ContentId))
            .GroupBy(t => t.ContentId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(t => ParseVersion(t.Version)).First(), StringComparer.OrdinalIgnoreCase);
        var items = new List<TemplateUpgradeItem>();
        WorkspaceSchemaCache? schema = null; string? notChecked = null;
        HashSet<string> functions = new(StringComparer.OrdinalIgnoreCase);
        if (options.Gate)
        {
            try { schema = await client.ExportWorkspaceSchemaAsync(ct); if (schema.Tables.Count == 0) schema = null; } catch (Exception ex) when (ex is not OperationCanceledException) { notChecked = ex.Message.Split('\n')[0].Trim(); }
            functions = await Validation.UpstreamContentChecker.ListFunctionsAsync(client, ct);
        }
        foreach (var rule in live)
        {
            if (string.IsNullOrWhiteSpace(rule.AlertRuleTemplateName) || !templates.TryGetValue(rule.AlertRuleTemplateName, out var tpl)) continue;
            if (ParseVersion(tpl.Version) <= ParseVersion(rule.TemplateVersion)) continue;
            AnalyticRuleDefinition? fresh;
            try { fresh = ContentHubService.ExtractRuleFromMainTemplate(tpl, new ContentHubSolutionSpec { ContentId = tpl.PackageId }, client.Target); }
            catch (Exception ex) when (ex is InvalidOperationException or System.Text.Json.JsonException) { fresh = null; }
            if (fresh is null)
            {
                items.Add(new(rule, rule, rule.TemplateVersion ?? "(unknown)", tpl.Version, [], [], false) { Blocked = "The template content is not available, so the rule was left as it is." });
                continue;
            }
            if (!Kind(fresh).Equals(Kind(rule), StringComparison.OrdinalIgnoreCase))
            {
                // Taking only the query would mark the rule as current while it ran as a kind the query was not written for
                items.Add(new(rule, rule, rule.TemplateVersion ?? "(unknown)", tpl.Version, ["kind"], [], false) { Blocked = $"The template is now a {Kind(fresh)} rule, and Sentinel cannot turn a {Kind(rule)} rule into one. Create a new rule from the template, then delete this one." });
                continue;
            }
            var item = Merge(rule, fresh, tpl.Version, FindOverlay(options.Overlays, rule));
            var pinned = options.Lock?.Templates.TryGetValue(rule.AlertRuleTemplateName, out var pin) == true && ParseVersion(tpl.Version) > ParseVersion(pin);
            List<ValidationIssue>? gate = null;
            if (notChecked is not null)
                gate = [new(ValidationSeverity.Error, "DR-UP-000", "AnalyticRule", rule.DisplayName, $"The new version could not be checked against this workspace, because its tables could not be read: {notChecked}. To upgrade without the check, pass --no-gate (-NoGate in PowerShell).")];
            else if (options.Gate && schema is not null)
                gate = Validation.UpstreamContentChecker.Check([item.Merged], schema, new() { Gcc = options.Gcc, Functions = functions })[0].Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
            items.Add(item with { Pinned = pinned, GateIssues = gate, Note = LookbackNote(item, fresh) });
        }
        return items;
    }

    private static string Kind(AnalyticRuleDefinition rule) => string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind.Trim();

    private static string? LookbackNote(TemplateUpgradeItem item, AnalyticRuleDefinition template) =>
        Kind(template).Equals("Scheduled", StringComparison.OrdinalIgnoreCase) && item.TemplateChanges.Contains("query")
        && Validation.ContentValidator.TryParseIsoDuration(template.QueryPeriod, out var wanted) && Validation.ContentValidator.TryParseIsoDuration(item.Merged.QueryPeriod, out var kept) && wanted > kept
            ? $"The new query was written to look back {template.QueryPeriod}, but this rule keeps its queryPeriod of {item.Merged.QueryPeriod}, so it may miss detections. Set queryPeriod in an overlay, or change it afterwards."
            : null;

    internal static RuleOverlay? FindOverlay(RuleOverlayFile? file, AnalyticRuleDefinition rule) => OverlayService.Find(file, rule, out _);

    public static TemplateUpgradeItem Merge(AnalyticRuleDefinition live, AnalyticRuleDefinition template, string toVersion, RuleOverlay? overlay)
    {
        var m = DroverInternal.YamlCamel.Deserialize<AnalyticRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(template))!;
        var changes = new List<string>(); var kept = new List<string>();
        void Changed(string field, bool differs) { if (differs) changes.Add(field); }

        Changed("query", Norm(live.Query) != Norm(template.Query));
        Changed("description", Norm(live.Description) != Norm(template.Description));
        Changed("tactics/techniques", !SetEq(live.Tactics, template.Tactics) || !SetEq(live.Techniques, template.Techniques) || !SetEq(live.SubTechniques, template.SubTechniques));
        Changed("entityMappings", DroverInternal.YamlCamelSerializer.Serialize(live.EntityMappings) != DroverInternal.YamlCamelSerializer.Serialize(template.EntityMappings));
        Changed("customDetails", DroverInternal.YamlCamelSerializer.Serialize(live.CustomDetails) != DroverInternal.YamlCamelSerializer.Serialize(template.CustomDetails));

        // Operator-owned settings: keep the live value and say so when it differs from the template default.
        m.Id = live.ResolveRuleId(); m.Kind = live.Kind; m.TemplateVersion = toVersion; m.AlertRuleTemplateName = live.AlertRuleTemplateName;
        void Keep<T>(string field, T liveVal, T tplVal, Action<T> set) { set(liveVal); if (!EqualityComparer<T>.Default.Equals(liveVal, tplVal)) kept.Add(field); }
        Keep("displayName", live.DisplayName, template.DisplayName, v => m.DisplayName = v);
        Keep("enabled", live.Enabled, template.Enabled, v => m.Enabled = v);
        Keep("severity", live.Severity, template.Severity, v => m.Severity = v);
        Keep("queryFrequency", live.QueryFrequency, template.QueryFrequency, v => m.QueryFrequency = v);
        Keep("queryPeriod", live.QueryPeriod, template.QueryPeriod, v => m.QueryPeriod = v);
        Keep("triggerThreshold", live.TriggerThreshold, template.TriggerThreshold, v => m.TriggerThreshold = v);
        Keep("triggerOperator", live.TriggerOperator, template.TriggerOperator, v => m.TriggerOperator = v);
        Keep("suppressionEnabled", live.SuppressionEnabled, template.SuppressionEnabled, v => m.SuppressionEnabled = v);
        Keep("suppressionDuration", live.SuppressionDuration, template.SuppressionDuration, v => m.SuppressionDuration = v);
        Keep("eventGroupingAggregationKind", live.EventGroupingAggregationKind, template.EventGroupingAggregationKind, v => m.EventGroupingAggregationKind = v);
        var liveInc = DroverInternal.YamlCamelSerializer.Serialize(live.IncidentConfiguration);
        m.IncidentConfiguration = DroverInternal.YamlCamel.Deserialize<IncidentConfigurationDefinition>(liveInc)!;
        if (liveInc != DroverInternal.YamlCamelSerializer.Serialize(template.IncidentConfiguration)) kept.Add("incidentConfiguration");

        var queryConflict = false;
        if (overlay is not null)
        {
            // Same overlay semantics as plan/apply (OverlayService), applied on top of the new vendor rule.
            var probe = new List<AnalyticRuleDefinition> { m };
            var applied = OverlayService.Apply(probe, new RuleOverlayFile { Rules = { [m.AlertRuleTemplateName ?? m.ResolveRuleId()] = overlay } });
            if (overlay.ChangesQuery && applied.Any(a => a.Problem is not null)) queryConflict = true;
            if (overlay.ChangesQuery) kept.Add("query overlay");
            kept.Add("overlay");
        }
        // Content Hub keeps only the latest template, so a differing live query is either a vendor change or a local edit and we
        // cannot tell which. Unless an overlay owns the local part, the operator must review before it is replaced.
        // With a query overlay, the live query should be (new or old) vendor query + this overlay's suffix. If the live query does
        // not end with the overlay's suffix, someone edited it some other way, and that edit would be lost: review.
        if (Norm(live.Query) != Norm(template.Query))
        {
            if (overlay?.ChangesQuery != true) queryConflict = true;
            else if (string.IsNullOrWhiteSpace(overlay.ReplaceQuery) && OverlayService.BuildSuffix(overlay) is { Length: > 0 } suffix && OverlayService.SuffixStart(live.Query, suffix) < 0) queryConflict = true;
        }
        return new(live, m, live.TemplateVersion ?? "(unknown)", toVersion, changes, kept, queryConflict);
    }

    private static string Norm(string? s) => string.Join('\n', (s ?? "").Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd())).Trim();
    private static bool SetEq(List<string> a, List<string> b) => a.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(b);
    internal static Version ParseVersion(string? v)
    {
        var s = (v ?? "").Trim().TrimStart('v', 'V');
        var cut = s.IndexOfAny(['-', '+']);
        if (cut >= 0) s = s[..cut];
        if (Version.TryParse(s, out var p))
            return new Version(p.Major, Math.Max(0, p.Minor), Math.Max(0, p.Build), Math.Max(0, p.Revision));
        return int.TryParse(s, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var major) && major >= 0
            ? new Version(major, 0, 0, 0)
            : new Version(0, 0, 0, 0);
    }

    public static RuleOverlayFile LoadOverlays(string path) => OverlayService.LoadFiles([path]);

    public static SolutionsLock LoadLock(string path)
    {
        if (!File.Exists(path)) return new();
        try
        {
            var raw = DroverInternal.YamlCamel.Deserialize<SolutionsLock>(File.ReadAllText(path)) ?? new();
            var normalized = new SolutionsLock { ApiVersion = string.IsNullOrWhiteSpace(raw.ApiVersion) ? "drover-lock/v1" : raw.ApiVersion };
            if (raw.Solutions is not null) foreach (var (k, v) in raw.Solutions) normalized.Solutions[k] = v;
            if (raw.Templates is not null) foreach (var (k, v) in raw.Templates) normalized.Templates[k] = v;
            return normalized;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { throw new InvalidDataException($"Failed to parse Drover solutions lock file '{path}': {ex.Message}", ex); }
    }
    public static void SaveLock(string path, SolutionsLock l) =>
        DroverInternal.AtomicWriteAllText(Path.GetFullPath(path), "# Drover solutions.lock: approved Content Hub versions. 'drover templates lock' rewrites this file.\n" + DroverInternal.YamlCamelSerializer.Serialize(l));

    /// <summary>Snapshot of what is deployed now: installed solution versions and the template version each template-based rule runs.</summary>
    public static async Task<SolutionsLock> BuildLockAsync(ISentinelClient client, CancellationToken ct = default)
    {
        var l = new SolutionsLock();
        foreach (var p in await client.ListInstalledContentHubPackagesAsync(ct))
            if (!string.IsNullOrWhiteSpace(p.ContentId))
                l.Solutions[p.ContentId] = !string.IsNullOrWhiteSpace(p.InstalledVersion) ? p.InstalledVersion! : p.Version;
        foreach (var r in await client.ListAnalyticRulesAsync(ct))
            if (!string.IsNullOrWhiteSpace(r.AlertRuleTemplateName) && !string.IsNullOrWhiteSpace(r.TemplateVersion))
                l.Templates[r.AlertRuleTemplateName] = l.Templates.TryGetValue(r.AlertRuleTemplateName, out var cur) && ParseVersion(cur) > ParseVersion(r.TemplateVersion) ? cur : r.TemplateVersion;
        return l;
    }
}
