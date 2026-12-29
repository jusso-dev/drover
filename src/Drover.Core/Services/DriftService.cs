using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class DriftOptions
{
    /// <summary>Report live content the bundle does not manage (portal-created rules, etc.).</summary>
    public bool IncludeUnmanaged { get; set; }
    /// <summary>Write live analytic rules / hunting queries back over their source YAML so portal edits can be reviewed as a PR.</summary>
    public bool Absorb { get; set; }
    /// <summary>Look up who last changed each drifted rule in AzureActivity (needs the Azure Activity connector).</summary>
    public bool Attribute { get; set; }
    public int AttributionDays { get; set; } = 30;
}

/// <summary>
/// Read-only comparison of a bundle against the live workspace, built on the plan engine. Classifies each difference as
/// Modified (edited in the portal), Missing (deleted or never deployed), Replaced (kind changed), Unmanaged, or TemplateUpdate.
/// </summary>
public static class DriftService
{
    public static async Task<DriftReport> DetectAsync(DroverBundle bundle, ISentinelClient? client, DriftOptions options, CancellationToken ct = default, IDefenderClient? defenderClient = null)
    {
        if (options.Attribute && options.AttributionDays is < 1 or > 365)
            throw new ArgumentOutOfRangeException(nameof(options), $"AttributionDays must be between 1 and 365 (got {options.AttributionDays}).");
        var liveSentinel = client is { Target.IsConfigured: true } ? client : null;
        var report = new DriftReport { WorkspaceName = liveSentinel?.Target.WorkspaceName ?? defenderClient?.Target.DisplayTarget ?? "" };
        var plan = await new BundleOrchestrator().BuildPlanAsync(bundle, liveSentinel, null, false, false, ct, defenderClient);
        foreach (var w in bundle.LoadWarnings) report.Warnings.Add(w);

        foreach (var i in plan.Items)
        {
            switch (i.Operation)
            {
                case PlanOperation.Unchanged: report.InSyncCount++; break;
                case PlanOperation.Update when i.ResourceType == "ContentHubTemplateDrift": report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.TemplateUpdate, i.Reason, i.SourcePath, null, i.Changes)); break;
                case PlanOperation.Update when i.ResourceType == "ContentHubSolution": report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.Modified, i.Reason, i.SourcePath, null, i.Changes)); break;
                case PlanOperation.Update when i.ResourceType == "Watchlist":
                    var wl = bundle.Watchlists.FirstOrDefault(w => w.Alias.Equals(i.ResourceId, StringComparison.OrdinalIgnoreCase));
                    var metaChanges = i.Changes?.Where(c => !c.Field.Equals("items", StringComparison.OrdinalIgnoreCase)).ToList() ?? [];
                    var (wlDiff, wlChanges) = wl is null || liveSentinel is null ? (null, null) : await DiffWatchlistItemsDetailedAsync(liveSentinel, wl, ct);
                    if (wlDiff is null && metaChanges.Count == 0) report.InSyncCount++;
                    else
                    {
                        var combinedChanges = new List<FieldDiff>(metaChanges.Count + (wlChanges?.Count ?? 0));
                        combinedChanges.AddRange(metaChanges);
                        if (wlChanges is not null) combinedChanges.AddRange(wlChanges);
                        var parts = new List<string>(2);
                        if (metaChanges.Count > 0) parts.Add($"Watchlist metadata changed ({string.Join(", ", metaChanges.Select(c => c.Field))})");
                        if (wlDiff is not null) parts.Add(wlDiff);
                        report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.Modified, string.Join("; ", parts), i.SourcePath, null, combinedChanges));
                    }
                    break;
                case PlanOperation.Update: report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.Modified, i.Reason, i.SourcePath, null, i.Changes)); break;
                case PlanOperation.Replace: report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.Replaced, i.Reason, i.SourcePath, null, i.Changes)); break;
                case PlanOperation.Create: report.Items.Add(new(i.ResourceType, i.ResourceId, i.DisplayName, DriftKind.Missing, "In the bundle but not in the workspace (deleted in the portal, or never deployed)", i.SourcePath)); break;
            }
        }

        List<AnalyticRuleDefinition>? liveRules = null; List<HuntingQueryDefinition>? liveHunts = null;
        if ((options.IncludeUnmanaged || options.Absorb) && liveSentinel is not null)
        {
            liveRules = await liveSentinel.ListAnalyticRulesAsync(ct);
            liveHunts = await liveSentinel.ListHuntingQueriesAsync(ct);
        }

        if (options.IncludeUnmanaged)
        {
            var managed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundle.AnalyticRules) managed.Add($"AnalyticRule:{r.ResolveRuleId()}");
            foreach (var d in bundle.DefenderDetections) managed.Add($"DefenderDetection:{d.ResolveRuleId()}");
            foreach (var h in bundle.HuntingQueries) managed.Add($"HuntingQuery:{h.ResolveSearchId()}");
            foreach (var a in bundle.AutomationRules) managed.Add($"AutomationRule:{a.ResolveRuleId()}");
            foreach (var w in bundle.Watchlists) managed.Add($"Watchlist:{w.Alias}");
            if (liveSentinel is not null)
            {
                foreach (var r in liveRules!.Where(r => !managed.Contains($"AnalyticRule:{r.ResolveRuleId()}")))
                    report.Items.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, DriftKind.Unmanaged, $"Live {r.Kind} rule ({(r.Enabled ? "enabled" : "disabled")}) not in the bundle"));
                foreach (var h in liveHunts!.Where(h => !managed.Contains($"HuntingQuery:{h.ResolveSearchId()}")))
                    report.Items.Add(new("HuntingQuery", h.ResolveSearchId(), h.DisplayName, DriftKind.Unmanaged, "Live hunting query not in the bundle"));
                foreach (var a in (await liveSentinel.ListAutomationRulesAsync(ct)).Where(a => !managed.Contains($"AutomationRule:{a.ResolveRuleId()}")))
                    report.Items.Add(new("AutomationRule", a.ResolveRuleId(), a.DisplayName, DriftKind.Unmanaged, $"Live automation rule (order {a.Order}) not in the bundle"));
                foreach (var w in (await liveSentinel.ListWatchlistsAsync(ct)).Where(w => !managed.Contains($"Watchlist:{w.Alias}")))
                    report.Items.Add(new("Watchlist", w.Alias, w.DisplayName, DriftKind.Unmanaged, "Live watchlist not in the bundle"));
            }
            if (defenderClient is not null)
            {
                foreach (var d in (await defenderClient.ListDetectionRulesAsync(ct)).Where(d => !managed.Contains($"DefenderDetection:{d.ResolveRuleId()}")))
                    report.Items.Add(new("DefenderDetection", d.ResolveRuleId(), d.DisplayName, DriftKind.Unmanaged, $"Live Defender custom detection ({d.Status}) not in the bundle"));
            }
        }

        if (options.Absorb && liveRules is not null && liveHunts is not null) Absorb(report, liveRules, liveHunts, bundle.Overlays, bundle.AnalyticRules);
        if (options.Attribute && liveSentinel is not null) await AttributeAsync(report, liveSentinel, options.AttributionDays, ct);
        return report;
    }

    /// <summary>The plan always schedules a watchlist delta sync; drift needs the real answer. Returns null when the items match.</summary>
    internal static async Task<string?> DiffWatchlistItemsAsync(ISentinelClient client, WatchlistDefinition desired, CancellationToken ct)
        => (await DiffWatchlistItemsDetailedAsync(client, desired, ct)).Detail;

    internal static async Task<(string? Detail, List<FieldDiff>? Changes)> DiffWatchlistItemsDetailedAsync(ISentinelClient client, WatchlistDefinition desired, CancellationToken ct)
    {
        static string Canon(Dictionary<string, object?> row) => string.Join("\u001f", row.Where(kv => !kv.Key.StartsWith('_')).OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).Select(kv => $"{kv.Key.ToLowerInvariant()}={Convert.ToString(kv.Value, System.Globalization.CultureInfo.InvariantCulture)?.Trim()}"));
        var live = await client.ListWatchlistItemsAsync(desired.Alias, ct);
        var want = desired.Items.Select(Canon).ToHashSet(StringComparer.Ordinal); var have = live.Select(Canon).ToHashSet(StringComparer.Ordinal);
        if (want.SetEquals(have)) return (null, null);
        var addedList = want.Except(have).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var removedList = have.Except(want).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var diffLines = new List<string>(Math.Min(addedList.Count, 10) + Math.Min(removedList.Count, 10) + 2);
        foreach (var r in removedList.Take(10)) diffLines.Add("- " + r.Replace('\u001f', ','));
        if (removedList.Count > 10) diffLines.Add($"- ... (+{removedList.Count - 10} more live row(s))");
        foreach (var a in addedList.Take(10)) diffLines.Add("+ " + a.Replace('\u001f', ','));
        if (addedList.Count > 10) diffLines.Add($"+ ... (+{addedList.Count - 10} more repo row(s))");
        var changes = new List<FieldDiff> { new("items", $"{have.Count} live row(s)", $"{want.Count} repo row(s)", string.Join('\n', diffLines)) };
        return ($"Watchlist items differ: {addedList.Count} row(s) in the repo but not live, {removedList.Count} live row(s) not in the repo", changes);
    }

    /// <summary>
    /// Writes the portal changes of each Modified analytic rule / hunting query into its source file, field by field, so comments, keys
    /// Drover does not use and settings an overlay owns stay as they are. Only single-resource YAML files are written; ARM JSON, multi-rule files, Sigma/YARA output and other types are reported, not touched.
    /// </summary>
    private static void Absorb(DriftReport report, List<AnalyticRuleDefinition> liveRules, List<HuntingQueryDefinition> liveHunts, RuleOverlayFile? overlays, List<AnalyticRuleDefinition> managed)
    {
        var rulesById = liveRules.GroupBy(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var huntsById = liveHunts.GroupBy(h => h.ResolveSearchId(), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var perFile = report.Items.Where(i => i.SourcePath is not null).GroupBy(i => i.SourcePath!, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);

        for (var idx = 0; idx < report.Items.Count; idx++)
        {
            var item = report.Items[idx];
            if (item.Kind != DriftKind.Modified || item.SourcePath is not { } path) continue;
            string? note = null; string? yaml = null;
            var isYaml = path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase);
            if (!isYaml || !File.Exists(path)) note = "not absorbed: source is not a YAML file";
            else if (perFile.GetValueOrDefault(path) > 1 || CountYamlDocuments(path) > 1) note = "not absorbed: file holds several resources";
            else if (item.ResourceType == "AnalyticRule" && rulesById.TryGetValue(item.ResourceId, out var live))
            {
                if (IsSigmaSource(path)) note = "not absorbed: generated from a Sigma rule (edit the Sigma source instead)";
                else
                {
                    var git = Loaders.ContentLoaders.LoadAnalyticRules(path).First();
                    // Match the overlay against the rule as Git has it (by id), so a portal rename does not lose it.
                    var repoRule = managed.FirstOrDefault(m => string.Equals(m.ResolveRuleId(), item.ResourceId, StringComparison.OrdinalIgnoreCase));
                    if (WithoutOverlay(live, overlays, git.Query, out var kept, repoRule) is { } absorbed)
                    {
                        var overlay = overlays is null ? null : OverlayService.Find(overlays, repoRule ?? git, out _) ?? OverlayService.Find(overlays, live, out _);
                        yaml = AbsorbRule(File.ReadAllText(path), git, absorbed, item, overlay, out var owned);
                        kept = string.Join("; ", new[] { kept, owned }.OfType<string>());
                    }
                    if (!string.IsNullOrEmpty(kept)) note = kept;
                    if (overlays is not null && repoRule is not null && OverlayService.Find(overlays, repoRule, out var key) is not null && OverlayService.Find(overlays, live, out _) is null)
                        note = (note is null ? "" : note + "; ") + $"renamed in the portal: overlay key '{key}' no longer matches this rule, so the next deploy would not tune it; key the overlay by rule id or the new name";
                }
            }
            else if (item.ResourceType == "HuntingQuery" && huntsById.TryGetValue(item.ResourceId, out var hunt)) yaml = AbsorbHunt(File.ReadAllText(path), Loaders.ContentLoaders.LoadHuntingQueries(path).First(), hunt, ref note);
            else note = $"not absorbed: {item.ResourceType} absorb is not supported";

            if (yaml is not null) { DroverInternal.AtomicWriteAllText(path, yaml); report.Items[idx] = item with { AbsorbedTo = path, Detail = note is null ? item.Detail : $"{item.Detail} ({note})" }; }
            else if (note is not null) report.Items[idx] = item with { Detail = $"{item.Detail} ({note})" };
        }
    }

    private const string RewrittenNote = "the file could not be edited in place, so it was written again without its comments and extra keys";

    private static string? AbsorbRule(string text, AnalyticRuleDefinition git, AnalyticRuleDefinition live, DriftItem item, RuleOverlay? o, out string? note)
    {
        var changed = (item.Changes ?? []).Select(c => c.Field).ToHashSet(StringComparer.Ordinal);
        // The next deployment applies these again, so a value from the portal would do nothing in the rule's own file
        var owned = new (string Field, bool Set)[]
        {
            ("enabled", o?.Enabled is not null), ("severity", o?.Severity is not null), ("queryFrequency", o?.QueryFrequency is not null), ("queryPeriod", o?.QueryPeriod is not null),
            ("suppressionDuration", o?.SuppressionDuration is not null), ("suppressionEnabled", o?.SuppressionEnabled is not null), ("triggerThreshold", o?.TriggerThreshold is not null),
            ("triggerOperator", o?.TriggerOperator is not null)
        }.Where(f => f.Set && changed.Remove(f.Field)).Select(f => f.Field).ToList();
        if (o?.CreateIncident is { } create && changed.Contains("incidentConfiguration") && live.IncidentConfiguration.CreateIncident != create) owned.Add("createIncident");
        note = owned.Count == 0 ? null : $"not absorbed: {string.Join(", ", owned)}, because an overlay sets {(owned.Count == 1 ? "it" : "them")}; change the overlay instead";

        var target = DroverInternal.YamlCamel.Deserialize<AnalyticRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(git))!;
        var edits = new List<YamlFieldEditor.Edit>();
        void Take(string field, Action copy, Func<object?> value, params string[] keys) { if (!changed.Contains(field)) return; copy(); edits.Add(new(keys.Length > 0 ? keys : [field], value())); }
        Take("displayName", () => target.DisplayName = live.DisplayName, () => target.DisplayName, "displayName", "name");
        Take("description", () => target.Description = live.Description, () => target.Description);
        Take("enabled", () => target.Enabled = live.Enabled, () => target.Enabled);
        Take("severity", () => target.Severity = live.Severity, () => target.Severity);
        Take("query", () => target.Query = live.Query, () => target.Query);
        Take("queryFrequency", () => target.QueryFrequency = live.QueryFrequency, () => target.QueryFrequency);
        Take("queryPeriod", () => target.QueryPeriod = live.QueryPeriod, () => target.QueryPeriod);
        Take("triggerOperator", () => target.TriggerOperator = live.TriggerOperator, () => target.TriggerOperator);
        Take("triggerThreshold", () => target.TriggerThreshold = live.TriggerThreshold, () => target.TriggerThreshold);
        Take("suppressionDuration", () => target.SuppressionDuration = live.SuppressionDuration, () => target.SuppressionDuration);
        Take("suppressionEnabled", () => target.SuppressionEnabled = live.SuppressionEnabled, () => target.SuppressionEnabled);
        Take("eventGroupingSettings", () => target.EventGroupingAggregationKind = live.EventGroupingAggregationKind, () => target.EventGroupingAggregationKind, "eventGroupingSettings", "eventGroupingAggregationKind");
        Take("incidentConfiguration", () => target.IncidentConfiguration = new() { CreateIncident = o?.CreateIncident is null ? live.IncidentConfiguration.CreateIncident : git.IncidentConfiguration.CreateIncident, GroupingConfiguration = live.IncidentConfiguration.GroupingConfiguration }, () => target.IncidentConfiguration);
        Take("productFilter", () => target.ProductFilter = live.ProductFilter, () => target.ProductFilter);
        Take("severitiesFilter", () => target.SeveritiesFilter = live.SeveritiesFilter, () => target.SeveritiesFilter);
        Take("displayNamesFilter", () => target.DisplayNamesFilter = live.DisplayNamesFilter, () => target.DisplayNamesFilter);
        Take("displayNamesExcludeFilter", () => target.DisplayNamesExcludeFilter = live.DisplayNamesExcludeFilter, () => target.DisplayNamesExcludeFilter);
        Take("tactics", () => target.Tactics = live.Tactics, () => target.Tactics);
        // Git may write a sub-technique as T1078.004. Sentinel may report only T1078, which does not mean it was removed
        Take("techniques", () => target.Techniques = [.. live.Techniques, .. live.HasSubTechniques ? [] : git.Techniques.Where(t => t.Contains('.') && live.Techniques.Contains(t[..t.IndexOf('.')], StringComparer.OrdinalIgnoreCase))], () => target.Techniques, "techniques", "relevantTechniques");
        if (live.HasSubTechniques && changed.Contains("techniques")) changed.Add("subTechniques");
        Take("subTechniques", () => target.SubTechniques = live.SubTechniques, () => target.SubTechniques);
        Take("entityMappings", () => target.EntityMappings = live.EntityMappings, () => target.EntityMappings);
        Take("customDetails", () => target.CustomDetails = live.CustomDetails, () => target.CustomDetails);
        Take("alertDetailsOverride", () => target.AlertDetailsOverride = live.AlertDetailsOverride, () => target.AlertDetailsOverride);
        if (edits.Count == 0 || ReconciliationEngine.DiffAnalyticRule(target, git).Operation == PlanOperation.Unchanged) return null;

        // A rule without an id is found by its name, so a new name needs the id written down
        if (!target.KnownIds().Contains(item.ResourceId, StringComparer.OrdinalIgnoreCase)) { target.Id = item.ResourceId; edits.Insert(0, new(["id"], target.Id)); }
        if (YamlFieldEditor.Apply(text, edits) is { } edited)
            try
            {
                var check = Loaders.ContentLoaders.ParseAnalyticRuleYaml(edited, git.SourcePath);
                if (check.KnownIds().Contains(item.ResourceId, StringComparer.OrdinalIgnoreCase) && ReconciliationEngine.DiffAnalyticRule(target, check).Operation == PlanOperation.Unchanged) return edited;
            }
            catch (Exception ex) when (ex is InvalidDataException or YamlDotNet.Core.YamlException or FormatException) { } // Fall back to a full rewrite
        note = note is null ? RewrittenNote : $"{note}; {RewrittenNote}";
        target.Id = item.ResourceId;
        return SerializeRuleForRepo(target);
    }

    private static string AbsorbHunt(string text, HuntingQueryDefinition git, HuntingQueryDefinition live, ref string? note)
    {
        static bool Same(string? a, string? b) => string.Equals((a ?? "").Replace("\r\n", "\n").Trim(), (b ?? "").Replace("\r\n", "\n").Trim(), StringComparison.Ordinal);
        static bool SameSet(List<string> a, List<string> b) => a.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(b);
        var edits = new List<YamlFieldEditor.Edit>();
        if (!Same(git.DisplayName, live.DisplayName)) edits.Add(new(["displayName", "name"], live.DisplayName));
        if (!Same(git.Description, live.Description)) edits.Add(new(["description"], live.Description));
        if (!Same(git.Query, live.Query)) edits.Add(new(["query"], live.Query));
        if (!Same(git.Category, live.Category)) edits.Add(new(["category"], live.Category));
        if (!SameSet(git.Tactics, live.Tactics)) edits.Add(new(["tactics"], live.Tactics));
        if (!SameSet(git.Techniques, live.Techniques)) edits.Add(new(["techniques", "relevantTechniques"], live.Techniques));
        if (string.IsNullOrWhiteSpace(git.Id)) edits.Insert(0, new(["id"], live.ResolveSearchId()));
        if (YamlFieldEditor.Apply(text, edits) is { } edited) return edited;
        note = RewrittenNote;
        var h = Clone(live); h.SourcePath = null;
        return DroverInternal.YamlCamelSerializer.Serialize(h);
    }

    /// <summary>
    /// The live rule with its overlay taken back out of the query, so Git keeps the vendor query and the next deploy re-applies
    /// the overlay once. <paramref name="gitQuery"/> is the query in Git (null when there is none). When the live query was edited
    /// after the overlay's filter or inside its replacement, the Git query (or the live query, when there is none) is kept and
    /// <paramref name="note"/> says so; with no query to keep, the result is null (do not write it). The overlay is found through
    /// <paramref name="repoRule"/> (the rule as Git has it) when given, so a portal rename does not hide it.
    /// </summary>
    public static AnalyticRuleDefinition? WithoutOverlay(AnalyticRuleDefinition live, RuleOverlayFile? overlays, string? gitQuery, out string? note, AnalyticRuleDefinition? repoRule = null)
    {
        note = null;
        if (overlays is null || string.IsNullOrEmpty(live.Query)) return live;
        var o = (repoRule is null ? null : OverlayService.Find(overlays, repoRule, out _)) ?? OverlayService.Find(overlays, live, out _);
        if (o is not { ChangesQuery: true }) return live;
        var vendor = OverlayService.StripOverlay(live.Query, o, gitQuery);
        if (vendor is null && gitQuery is null)
        {
            note = "not adopted: the live query carries an overlay replacement or an edit after the overlay's filter, so the vendor query cannot be recovered; add the vendor rule to Git by hand";
            return null;
        }
        if (vendor is null) note = "query not absorbed: the live query was edited after the overlay's filter or inside its replacement; move that edit into the overlay";
        var r = DroverInternal.YamlCamel.Deserialize<AnalyticRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(live))!;
        r.Id = live.ResolveRuleId(); r.Query = vendor ?? gitQuery!;
        return r;
    }

    public static string SerializeRuleForRepo(AnalyticRuleDefinition live)
    {
        var r = DroverInternal.YamlCamel.Deserialize<AnalyticRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(live))!;
        r.Id = live.ResolveRuleId(); r.Etag = null; r.SourcePath = null; r.SourceFormat = null; r.Warnings = []; r.Metadata.Remove(OverlayService.MetadataKey);
        return DroverInternal.YamlCamelSerializer.Serialize(r);
    }

    private static HuntingQueryDefinition Clone(HuntingQueryDefinition h) => DroverInternal.YamlCamel.Deserialize<HuntingQueryDefinition>(DroverInternal.YamlCamelSerializer.Serialize(h))!;

    internal static int CountYamlDocuments(string path)
    {
        try
        {
            using var reader = new StreamReader(path);
            var parser = new YamlDotNet.Core.Parser(reader);
            var docs = 0;
            while (parser.MoveNext())
                if (parser.Current is YamlDotNet.Core.Events.DocumentStart) docs++;
            return docs;
        }
        catch
        {
            // Fail safe: treat unreadable/ambiguous YAML as multi-document so Absorb never clobbers it.
            return 2;
        }
    }
    private static bool IsSigmaSource(string path) { var t = File.ReadAllText(path); return (t.StartsWith("logsource:", StringComparison.Ordinal) || t.Contains("\nlogsource:", StringComparison.Ordinal)) && (t.StartsWith("detection:", StringComparison.Ordinal) || t.Contains("\ndetection:", StringComparison.Ordinal)); }

    private static async Task AttributeAsync(DriftReport report, ISentinelClient client, int days, CancellationToken ct)
    {
        var drifted = report.Items.Where(i => (i.Kind is DriftKind.Modified or DriftKind.Missing or DriftKind.Replaced) && (i.ResourceType is "AnalyticRule" or "AutomationRule" or "Watchlist")).ToList();
        if (drifted.Count == 0) return;
        var kql = $$"""
            AzureActivity
            | where TimeGenerated > ago({{days}}d)
            | where OperationNameValue has "MICROSOFT.SECURITYINSIGHTS/" and (OperationNameValue endswith "/WRITE" or OperationNameValue endswith "/DELETE")
            | where ActivityStatusValue in~ ("Success", "Succeeded")
            | extend Leaf = tolower(tostring(split(_ResourceId, "/")[-1]))
            | summarize arg_max(TimeGenerated, Caller, OperationNameValue) by Leaf
            """;
        KqlQueryResult result;
        try { result = await client.QueryLogsAsync(kql, TimeSpan.FromDays(days + 1), ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Attribution unavailable (AzureActivity): {ex.Message.Split('\n')[0]}"); return; }
        var byLeaf = new Dictionary<string, Dictionary<string, string?>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in result.Rows)
            if (row.GetValueOrDefault("Leaf") is { Length: > 0 } leaf)
                byLeaf[leaf] = row;
        for (var i = 0; i < report.Items.Count; i++)
        {
            var it = report.Items[i];
            if (!drifted.Contains(it) || !byLeaf.TryGetValue(it.ResourceId, out var row)) continue;
            var verb = row.GetValueOrDefault("OperationNameValue")?.EndsWith("DELETE", StringComparison.OrdinalIgnoreCase) == true ? "deleted" : "changed";
            report.Items[i] = it with { Detail = $"{it.Detail}; last {verb} by {row.GetValueOrDefault("Caller") ?? "unknown"} at {row.GetValueOrDefault("TimeGenerated")}" };
        }
    }

    public static string RenderMarkdown(DriftReport r, bool redactKql = false)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"## Drover drift check: `{r.WorkspaceName}`").AppendLine();
        sb.AppendLine(r.DriftCount == 0 ? $"No drift. {r.InSyncCount} managed resource(s) match the repository." : $"**{r.DriftCount} drifted resource(s)**, {r.InSyncCount} in sync, {r.UnmanagedCount} unmanaged.").AppendLine();
        if (r.Items.Count > 0)
        {
            sb.AppendLine("| Kind | Type | Name | Detail |").AppendLine("|---|---|---|---|");
            foreach (var i in r.Items.OrderBy(i => i.Kind).ThenBy(i => i.DisplayName, StringComparer.OrdinalIgnoreCase))
                sb.AppendLine($"| {i.Kind} | {i.ResourceType} | {Md(i.DisplayName)} | {Md(i.Detail)}{(i.AbsorbedTo is null ? "" : " (absorbed)")} |");
        }
        foreach (var w in r.Warnings) sb.AppendLine().Append("> warning: ").AppendLine(Md(w));
        var withDiffs = r.Items.Where(i => i.Changes is { Count: > 0 }).ToList();
        if (withDiffs.Count > 0)
        {
            sb.AppendLine().AppendLine($"<details><summary>Field and KQL diffs ({withDiffs.Count} item(s))</summary>").AppendLine();
            foreach (var it in withDiffs)
            {
                sb.AppendLine($"#### {Md(it.ResourceType)}: {Md(it.DisplayName)}").AppendLine();
                foreach (var ch in it.Changes!)
                {
                    if (redactKql && ch.Field.Equals("query", StringComparison.OrdinalIgnoreCase))
                    {
                        sb.AppendLine("- **query**: `[REDACTED KQL diff]`");
                        continue;
                    }
                    if (!string.IsNullOrWhiteSpace(ch.UnifiedDiff))
                    {
                        var fence = MarkdownFenceFor(ch.UnifiedDiff);
                        sb.AppendLine($"- **{Md(ch.Field)}**:").Append(fence).AppendLine("diff").AppendLine(ch.UnifiedDiff).AppendLine(fence);
                    }
                    else
                        sb.AppendLine($"- **{Md(ch.Field)}**: `{Md(ch.Before ?? "(none)")}` -> `{Md(ch.After ?? "(none)")}`");
                }
                sb.AppendLine();
            }
            sb.AppendLine("</details>");
        }
        return sb.ToString();
    }

    private static string MarkdownFenceFor(string content)
    {
        var maxRun = 2; var cur = 0;
        foreach (var ch in content) { if (ch == '`') { if (++cur > maxRun) maxRun = cur; } else cur = 0; }
        return new string('`', maxRun + 1);
    }

    private static string Md(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    public static string BuildJUnitXml(DriftReport r)
    {
        var doc = new System.Xml.Linq.XElement("testsuites", new System.Xml.Linq.XAttribute("name", "drover-drift"), new System.Xml.Linq.XAttribute("tests", r.InSyncCount + r.DriftCount), new System.Xml.Linq.XAttribute("failures", r.DriftCount));
        var suite = new System.Xml.Linq.XElement("testsuite", new System.Xml.Linq.XAttribute("name", $"drift:{r.WorkspaceName}"), new System.Xml.Linq.XAttribute("tests", r.InSyncCount + r.DriftCount), new System.Xml.Linq.XAttribute("failures", r.DriftCount));
        foreach (var i in r.Items.Where(i => i.Kind is DriftKind.Modified or DriftKind.Missing or DriftKind.Replaced))
            suite.Add(new System.Xml.Linq.XElement("testcase", new System.Xml.Linq.XAttribute("classname", i.ResourceType), new System.Xml.Linq.XAttribute("name", i.DisplayName),
                new System.Xml.Linq.XElement("failure", new System.Xml.Linq.XAttribute("message", $"{i.Kind}: {i.Detail}"), i.SourcePath ?? i.ResourceId)));
        if (r.InSyncCount > 0) suite.Add(new System.Xml.Linq.XElement("testcase", new System.Xml.Linq.XAttribute("classname", "Summary"), new System.Xml.Linq.XAttribute("name", $"{r.InSyncCount} resource(s) in sync")));
        doc.Add(suite);
        return new System.Xml.Linq.XDocument(new System.Xml.Linq.XDeclaration("1.0", "utf-8", null), doc).ToString();
    }
}
