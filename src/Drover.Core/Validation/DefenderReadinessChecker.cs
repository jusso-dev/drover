using Drover.Core.Models;

namespace Drover.Core.Validation;

/// <summary>
/// Checks content against the documented behaviour changes when a workspace moves to the unified Defender portal
/// (https://learn.microsoft.com/azure/sentinel/move-to-defender). Every finding cites the change it guards against.
/// </summary>
public static partial class DefenderReadinessChecker
{
    public static ValidationReport Check(IEnumerable<AnalyticRuleDefinition> rules, IEnumerable<AutomationRuleDefinition> automation)
    {
        var r = new ValidationReport();
        void Add(ValidationSeverity sev, string code, string type, string name, string msg, string? path) => r.Issues.Add(new(sev, code, type, name, msg, path));

        foreach (var rule in rules)
        {
            var kind = rule.Kind ?? "";
            if (kind.Equals("Fusion", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Warning, "DR-DEF-001", "AnalyticRule", rule.DisplayName, "The Fusion rule is disabled on onboarding; the Defender XDR correlation engine replaces it. Remove it from source control so deploys do not re-enable it.", rule.SourcePath);
            else if (kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Error, "DR-DEF-002", "AnalyticRule", rule.DisplayName, "Microsoft incident creation rules are not supported in the Defender portal and are deactivated on onboarding. Defender XDR creates these incidents natively; delete the rule or tune with Defender alert tuning.", rule.SourcePath);
            else if (kind is "Scheduled" or "NRT" or "")
            {
                if (rule.Enabled && !rule.IncidentConfiguration.CreateIncident)
                    Add(ValidationSeverity.Warning, "DR-DEF-003", "AnalyticRule", rule.DisplayName, "Alert-only rule (createIncident: false). Its alerts are not visible in the Defender portal; enable incident creation or route the alerts elsewhere.", rule.SourcePath);
                if (rule.IncidentConfiguration.GroupingConfiguration is { Enabled: true, ReopenClosedIncident: true })
                    Add(ValidationSeverity.Info, "DR-DEF-004", "AnalyticRule", rule.DisplayName, "reopenClosedIncident is ignored in the Defender portal: new alerts create new incidents instead.", rule.SourcePath);
                if (rule.IncidentConfiguration.GroupingConfiguration.Enabled)
                    Add(ValidationSeverity.Info, "DR-DEF-005", "AnalyticRule", rule.DisplayName, "Alert grouping is controlled by the Defender XDR correlation engine after onboarding; incidents may be merged differently.", rule.SourcePath);
            }
        }

        foreach (var a in automation)
        {
            foreach (var c in a.Conditions)
            {
                var p = c.PropertyName ?? "";
                if (p.Equals("IncidentProviderName", StringComparison.OrdinalIgnoreCase))
                    Add(ValidationSeverity.Error, "DR-DEF-010", "AutomationRule", a.DisplayName, "Condition on IncidentProviderName: every incident's provider becomes 'Microsoft XDR', so this rule will start matching Defender XDR incidents too. Condition on IncidentRelatedAnalyticRuleIds instead.", a.SourcePath);
                else if (p.Equals("IncidentDescription", StringComparison.OrdinalIgnoreCase))
                    Add(ValidationSeverity.Error, "DR-DEF-011", "AutomationRule", a.DisplayName, "Condition on IncidentDescription: SecurityIncident no longer has a Description after onboarding, so this rule stops matching.", a.SourcePath);
                else if (p.Equals("IncidentTitle", StringComparison.OrdinalIgnoreCase))
                    Add(ValidationSeverity.Warning, "DR-DEF-012", "AutomationRule", a.DisplayName, "Condition on IncidentTitle: correlation can rename incidents in the Defender portal. Prefer IncidentRelatedAnalyticRuleIds plus incident tags.", a.SourcePath);
                else if (p.Equals("IncidentUpdatedBySource", StringComparison.OrdinalIgnoreCase) && c.PropertyValues.Any(v => v.Contains("365", StringComparison.Ordinal) || v.Contains("Defender", StringComparison.OrdinalIgnoreCase)))
                    Add(ValidationSeverity.Warning, "DR-DEF-013", "AutomationRule", a.DisplayName, "Updated-by value 'Microsoft 365 Defender' is replaced by 'Other' after onboarding.", a.SourcePath);
            }
            if (a.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Info, "DR-DEF-014", "AutomationRule", a.DisplayName, "Alert-trigger automation only acts on Sentinel alerts in the Defender portal; use the Enhanced Alert Trigger for Defender XDR alerts.", a.SourcePath);
            if (a.Actions.Any(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase)) && a.TriggersWhen.Equals("Updated", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Info, "DR-DEF-015", "AutomationRule", a.DisplayName, "Incident-update triggers are batched (5-10 minutes) in the Defender portal; intermediate state changes are not delivered to the playbook.", a.SourcePath);
        }

        var ruleList = rules as IList<AnalyticRuleDefinition> ?? rules.ToList();
        // Defender links incidents and alerts to analytics rules by display name, so two rules with the same name are
        // indistinguishable there and renaming a rule breaks the link (https://learn.microsoft.com/azure/sentinel/move-to-defender).
        foreach (var g in ruleList.Where(x => x.Kind is "Scheduled" or "NRT" or "" && !string.IsNullOrWhiteSpace(x.DisplayName))
                     .GroupBy(x => NormaliseTitle(x.DisplayName), StringComparer.Ordinal).Where(g => g.Count() > 1))
            foreach (var dup in g)
                Add(ValidationSeverity.Error, "DR-DEF-016", "AnalyticRule", dup.DisplayName,
                    $"{g.Count()} analytics rules share this title ({string.Join(", ", g.Select(x => x.ResolveRuleId()[..8]))}). Defender ties incidents to the rule by title, so their incidents and tuning collide. Give each rule a unique title, and do not rename rules after cutover.", dup.SourcePath);

        // Two Microsoft incident creation rules over the same product create duplicate incidents for one alert (and both are deactivated on onboarding).
        foreach (var g in ruleList.Where(x => (x.Kind ?? "").Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase) && x.Enabled)
                     .GroupBy(x => x.ProductFilter ?? "", StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
            Add(ValidationSeverity.Warning, "DR-DEF-017", "AnalyticRule", string.Join(", ", g.Select(x => x.DisplayName)),
                $"{g.Count()} Microsoft incident creation rules for '{g.Key}' create duplicate incidents for the same alert. Keep at most one until cutover, then delete them (Defender creates these incidents natively).", g.First().SourcePath);

        // Correlation tags only work at the very start of the description (https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation).
        foreach (var rule in ruleList.Where(x => x.Kind is "Scheduled" or "NRT" or ""))
            if (CorrelationTag(rule.Description) is null && CorrelationTagAnywhere().IsMatch(rule.Description ?? ""))
                Add(ValidationSeverity.Warning, "DR-DEF-018", "AnalyticRule", rule.DisplayName, "Description contains #DONT_CORR# or #INC_CORR# but not at the start, so Defender ignores it. Move the tag to the beginning of the description.", rule.SourcePath);
        return r;
    }

    /// <summary>Title comparison Defender is likely to apply: case- and whitespace-insensitive. (Exact matching rules are not documented.)</summary>
    public static string NormaliseTitle(string title) => string.Join(' ', title.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToLowerInvariant();

    /// <summary>"exclude", "include" or null from a rule description's leading #DONT_CORR# / #INC_CORR# tag (case-insensitive, must be first).</summary>
    public static string? CorrelationTag(string? description)
    {
        var d = (description ?? "").TrimStart();
        return d.StartsWith("#DONT_CORR#", StringComparison.OrdinalIgnoreCase) ? "exclude" : d.StartsWith("#INC_CORR#", StringComparison.OrdinalIgnoreCase) ? "include" : null;
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"#(DONT|INC)_CORR#", System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex CorrelationTagAnywhere();
}
