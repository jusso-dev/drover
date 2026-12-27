using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>Result of resolving rule selectors (id, exact display name, or display-name wildcard) against live workspace rules.</summary>
public sealed class RuleSelection
{
    public List<AnalyticRuleDefinition> Rules { get; } = [];
    public List<string> NotFound { get; } = [];
    /// <summary>Selectors that matched more than one rule while multi-match was not allowed, with the names they matched.</summary>
    public Dictionary<string, List<string>> Ambiguous { get; } = new(StringComparer.Ordinal);
    public bool IsComplete => NotFound.Count == 0 && Ambiguous.Count == 0;
}

/// <summary>Targeted, incident-response style operations on live analytic rules (find, enable/disable, delete).</summary>
public static class AnalyticRuleOperations
{
    /// <summary>
    /// Matches one selector. Rule id (GUID) wins, then exact display name (case-insensitive), then a <c>*</c>/<c>?</c> wildcard on display name.
    /// </summary>
    public static List<AnalyticRuleDefinition> Match(IEnumerable<AnalyticRuleDefinition> live, string selector)
    {
        var sel = selector.Trim();
        if (sel.Length == 0) return [];
        var list = live as IReadOnlyCollection<AnalyticRuleDefinition> ?? live.ToList();
        var byId = list.Where(r => r.ResolveRuleId().Equals(sel, StringComparison.OrdinalIgnoreCase) || r.Id.Equals(sel, StringComparison.OrdinalIgnoreCase)).ToList();
        if (byId.Count > 0) return byId;
        var byName = list.Where(r => r.DisplayName.Trim().Equals(sel, StringComparison.OrdinalIgnoreCase)).ToList();
        if (byName.Count > 0 || sel.IndexOfAny(['*', '?']) < 0) return byName;
        var rx = new System.Text.RegularExpressions.Regex("^" + System.Text.RegularExpressions.Regex.Escape(sel).Replace(@"\*", ".*").Replace(@"\?", ".") + "$",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
        return list.Where(r => rx.IsMatch(r.DisplayName)).ToList();
    }

    /// <summary>Resolves several selectors; de-duplicates by rule id. When <paramref name="allowMultiple"/> is false a selector matching &gt;1 rule is reported as ambiguous.</summary>
    public static RuleSelection Select(IEnumerable<AnalyticRuleDefinition> live, IEnumerable<string> selectors, bool allowMultiple)
    {
        var list = live.ToList(); var result = new RuleSelection(); var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var sel in selectors)
        {
            var m = Match(list, sel);
            if (m.Count == 0) { result.NotFound.Add(sel); continue; }
            if (m.Count > 1 && !allowMultiple) { result.Ambiguous[sel] = m.Select(r => $"{r.DisplayName} ({r.ResolveRuleId()})").ToList(); continue; }
            foreach (var r in m) if (seen.Add(r.ResolveRuleId())) result.Rules.Add(r);
        }
        return result;
    }

    public static async Task<List<ItemDeploymentResult>> SetEnabledAsync(ISentinelClient client, IEnumerable<AnalyticRuleDefinition> rules, bool enabled, bool dryRun, CancellationToken ct = default)
    {
        var results = new List<ItemDeploymentResult>();
        foreach (var r in rules)
        {
            var id = r.ResolveRuleId();
            if (r.Enabled == enabled) { results.Add(new("AnalyticRule", id, r.DisplayName, true, "Unchanged", $"Already {(enabled ? "enabled" : "disabled")}")); continue; }
            if (dryRun) { results.Add(new("AnalyticRule", id, r.DisplayName, true, enabled ? "WouldEnable" : "WouldDisable")); continue; }
            try { await client.SetAnalyticRuleEnabledAsync(r, enabled, ct); results.Add(new("AnalyticRule", id, r.DisplayName, true, enabled ? "Enabled" : "Disabled")); }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new("AnalyticRule", id, r.DisplayName, false, "Failed", ex.Message)); }
        }
        return results;
    }

    /// <summary>Deletes rules after writing each one to <paramref name="backupDirectory"/> as re-importable YAML (skipped when null).</summary>
    public static async Task<List<ItemDeploymentResult>> DeleteAsync(ISentinelClient client, IEnumerable<AnalyticRuleDefinition> rules, bool dryRun, string? backupDirectory, CancellationToken ct = default)
    {
        var results = new List<ItemDeploymentResult>();
        if (!dryRun && backupDirectory is not null) Directory.CreateDirectory(backupDirectory);
        foreach (var r in rules)
        {
            var id = r.ResolveRuleId();
            if (dryRun) { results.Add(new("AnalyticRule", id, r.DisplayName, true, "WouldDelete")); continue; }
            try
            {
                string? backup = null;
                if (backupDirectory is not null)
                {
                    var shortId = BundleOrchestrator.SafeFileName(id.Length > 8 ? id[..8] : id);
                    backup = Path.Combine(backupDirectory, $"{BundleOrchestrator.SafeFileName(r.DisplayName)}-{shortId}.yaml");
                    DroverInternal.AtomicWriteAllText(backup, DriftService.SerializeRuleForRepo(r));
                }
                await client.DeleteAnalyticRuleAsync(id, ct);
                results.Add(new("AnalyticRule", id, r.DisplayName, true, "Deleted", backup is null ? null : $"backup: {backup}"));
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new("AnalyticRule", id, r.DisplayName, false, "Failed", ex.Message)); }
        }
        return results;
    }
}
