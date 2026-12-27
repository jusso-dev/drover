using System.Text.Json.Nodes;
using Drover.Core.Models;

namespace Drover.Core.Validation;

/// <summary>
/// Checks content against the documented behaviour changes when a workspace moves to the unified Defender portal
/// (https://learn.microsoft.com/azure/sentinel/move-to-defender). Every finding cites the change it guards against.
/// </summary>
public static class DefenderReadinessChecker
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
            else if (kind.Length == 0 || kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
            {
                if (rule.Enabled && !rule.IncidentConfiguration.CreateIncident)
                    Add(ValidationSeverity.Warning, "DR-DEF-003", "AnalyticRule", rule.DisplayName, "Alert-only rule (createIncident: false). Its alerts are not visible in the Defender portal; enable incident creation or route the alerts elsewhere.", rule.SourcePath);
                if (rule.IncidentConfiguration.GroupingConfiguration is { Enabled: true, ReopenClosedIncident: true })
                    Add(ValidationSeverity.Info, "DR-DEF-004", "AnalyticRule", rule.DisplayName, "reopenClosedIncident is ignored in the Defender portal: new alerts create new incidents instead.", rule.SourcePath);
                if (rule.IncidentConfiguration.GroupingConfiguration.Enabled)
                    Add(ValidationSeverity.Info, "DR-DEF-005", "AnalyticRule", rule.DisplayName, "Alert grouping is controlled by the Defender XDR correlation engine after onboarding; incidents may be merged differently.", rule.SourcePath);
            }
        }

        void CheckConditionProp(AutomationRuleDefinition a, string p, IEnumerable<string> values)
        {
            if (p.Equals("IncidentProviderName", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Error, "DR-DEF-010", "AutomationRule", a.DisplayName, "Condition on IncidentProviderName: every incident's provider becomes 'Microsoft XDR', so this rule will start matching Defender XDR incidents too. Condition on IncidentRelatedAnalyticRuleIds instead.", a.SourcePath);
            else if (p.Equals("IncidentDescription", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Error, "DR-DEF-011", "AutomationRule", a.DisplayName, "Condition on IncidentDescription: SecurityIncident no longer has a Description after onboarding, so this rule stops matching.", a.SourcePath);
            else if (p.Equals("IncidentTitle", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Warning, "DR-DEF-012", "AutomationRule", a.DisplayName, "Condition on IncidentTitle: correlation can rename incidents in the Defender portal. Prefer IncidentRelatedAnalyticRuleIds plus incident tags.", a.SourcePath);
            else if (p.Equals("IncidentUpdatedBySource", StringComparison.OrdinalIgnoreCase) && values.Any(v => v.Contains("365", StringComparison.Ordinal) || v.Contains("Defender", StringComparison.OrdinalIgnoreCase)))
                Add(ValidationSeverity.Warning, "DR-DEF-013", "AutomationRule", a.DisplayName, "Updated-by value 'Microsoft 365 Defender' is replaced by 'Other' after onboarding.", a.SourcePath);
        }

        void WalkRawCondition(AutomationRuleDefinition a, JsonNode? node, int depth)
        {
            if (depth > 16 || node is not JsonObject obj) return;
            var cp = obj["conditionProperties"] as JsonObject ?? obj;
            if (cp["propertyName"] is JsonValue pv && pv.TryGetValue<string>(out var pn) && !string.IsNullOrWhiteSpace(pn))
            {
                var vals = cp["propertyValues"] is JsonArray arr
                    ? arr.Select(x => x is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : null).OfType<string>()
                    : [];
                CheckConditionProp(a, pn, vals);
            }
            if (cp["innerConditions"] is JsonArray inner)
                foreach (var child in inner) WalkRawCondition(a, child, depth + 1);
        }

        foreach (var a in automation)
        {
            foreach (var c in a.Conditions)
            {
                if (!string.IsNullOrWhiteSpace(c.RawJson))
                {
                    try { WalkRawCondition(a, JsonNode.Parse(c.RawJson), 0); } catch { }
                    continue;
                }
                CheckConditionProp(a, c.PropertyName ?? "", c.PropertyValues);
            }
            if (a.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Info, "DR-DEF-014", "AutomationRule", a.DisplayName, "Alert-trigger automation only acts on Sentinel alerts in the Defender portal; use the Enhanced Alert Trigger for Defender XDR alerts.", a.SourcePath);
            if (a.Actions.Any(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase)) && a.TriggersWhen.Equals("Updated", StringComparison.OrdinalIgnoreCase))
                Add(ValidationSeverity.Info, "DR-DEF-015", "AutomationRule", a.DisplayName, "Incident-update triggers are batched (5-10 minutes) in the Defender portal; intermediate state changes are not delivered to the playbook.", a.SourcePath);
        }
        return r;
    }
}
