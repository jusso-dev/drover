using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed record DoctorFinding(string Severity, string Code, string Area, string Subject, string Message, string? Fix = null);

/// <summary>
/// Live workspace checks that static lint cannot do: playbook wiring for the Defender portal, and Content Hub install preflight.
/// Every check is read-only. Each finding names the fix.
/// </summary>
public static class DoctorService
{
    /// <summary>Built-in role "Microsoft Sentinel Automation Contributor" (lets automation rules run playbooks).</summary>
    public const string AutomationContributorRoleId = "f4c81013-99ee-4d62-a7ee-b3f1f648599a";
    /// <summary>Sentinel's incident trigger key; the automation-rule picker only lists playbooks whose trigger has this name.</summary>
    public const string IncidentTriggerName = "Microsoft_Sentinel_incident";
    public const string AlertTriggerName = "Microsoft_Sentinel_alert";
    private const string LogicApiVersion = "2019-05-01", AuthApiVersion = "2022-04-01", SiActionsApiVersion = "2025-09-01";

    // ---------------- unified (Defender portal) ----------------
    public static async Task<List<DoctorFinding>> CheckUnifiedAsync(ISentinelClient client, CancellationToken ct = default)
    {
        var findings = new List<DoctorFinding>();
        var rules = await client.ListAnalyticRulesAsync(ct);
        var autos = await client.ListAutomationRulesAsync(ct);
        foreach (var i in DefenderReadinessChecker.Check(rules, autos).Issues)
            findings.Add(new(i.Severity.ToString(), i.Code, i.ResourceType, i.ResourceName, i.Message));

        // Rules that still invoke a playbook directly (deprecated; use an automation rule with the alert trigger).
        foreach (var r in rules.Where(r => r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase)))
        {
            List<JsonObject> actions;
            try { actions = await client.ListArmCollectionAsync($"{client.Target.SecurityInsightsBasePath}/alertRules/{Uri.EscapeDataString(DeployedNames.LiveName(r))}/actions", SiActionsApiVersion, null, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { findings.Add(new("Warning", "DR-DOC-099", "AnalyticRule", r.DisplayName, $"Could not read rule actions: {First(ex.Message)}")); break; }
            foreach (var a in actions)
                findings.Add(new("Warning", "DR-DOC-001", "AnalyticRule", r.DisplayName,
                    $"Invokes playbook '{Leaf(TryStr((a["properties"] as JsonObject)?["logicAppResourceId"]))}' directly from the analytics rule. Direct invocation is deprecated.",
                    "Create an automation rule (trigger: When alert is created, condition: this analytics rule, action: run the playbook), then remove the rule action."));
        }

        // Playbooks referenced by automation rules: exist, have a canonical trigger name, and Sentinel can run them.
        var playbooks = autos.SelectMany(a => a.Actions.Where(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(x.LogicAppResourceId)).Select(x => (Rule: a, Id: x.LogicAppResourceId!)))
            .GroupBy(x => x.Id, StringComparer.OrdinalIgnoreCase).ToList();
        var rgChecked = new Dictionary<string, bool?>(StringComparer.OrdinalIgnoreCase);
        foreach (var g in playbooks)
        {
            var id = g.Key; var name = Leaf(id); var users = string.Join(", ", g.Select(x => x.Rule.DisplayName).Distinct());
            JsonObject? wf; string? readError = null;
            try { wf = await client.GetArmResourceAsync(id, LogicApiVersion, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { wf = null; readError = First(ex.Message); }
            if (wf is null)
            {
                findings.Add(new("Error", "DR-DOC-010", "Playbook", name, readError is null ? $"Playbook referenced by automation rule(s) {users} was not found." : $"Playbook referenced by automation rule(s) {users} could not be read: {readError}",
                    readError is null ? "Deploy the Logic App or fix the automation rule's playbook reference." : "Grant this identity Reader (or Logic App Operator) on the playbook, or run doctor with an identity that can read it."));
                continue;
            }
            var triggers = (wf["properties"]?["definition"]?["triggers"] as JsonObject)?.Select(t => (t.Key, Node: t.Value as JsonObject)).ToList() ?? [];
            var connections = Connections(wf["properties"]);
            var sentinelTriggers = triggers.Where(t => UsesConnector(t.Node?["inputs"], connections, "azuresentinel")).Select(t => (t.Key, Kind: TriggerKind(t.Node!["inputs"]))).ToList();
            if (sentinelTriggers.Count == 0)
                findings.Add(new("Error", "DR-DOC-011", "Playbook", name, $"Has no Microsoft Sentinel trigger, so automation rule(s) {users} cannot run it.", $"Add the Microsoft Sentinel {(g.Any(x => NeedsAlert(x.Rule)) ? "alert" : "incident")} trigger."));
            else
            {
                foreach (var need in g.GroupBy(x => NeedsAlert(x.Rule)).OrderBy(x => x.Key))
                {
                    var (kind, expected) = need.Key ? ("alert", AlertTriggerName) : ("incident", IncidentTriggerName);
                    var usable = sentinelTriggers.Where(t => t.Kind == kind || t.Kind == "").ToList();
                    if (usable.Count == 0)
                        findings.Add(new("Error", "DR-DOC-011", "Playbook", name,
                            $"Its Microsoft Sentinel trigger is for {string.Join(" and ", sentinelTriggers.Select(t => t.Kind).Distinct())} runs, so automation rule(s) {string.Join(", ", need.Select(x => x.Rule.DisplayName).Distinct())}, which start on {(need.Key ? "an alert" : "an incident")}, cannot run it.",
                            $"Use a playbook that starts with the Microsoft Sentinel {kind} trigger."));
                    else if (!usable.Any(t => OwnTriggerNames[kind].Any(n => t.Key.StartsWith(n, StringComparison.Ordinal))))
                        findings.Add(new("Warning", "DR-DOC-012", "Playbook", name,
                            $"Sentinel trigger is named '{usable[0].Key}', not '{expected}'. Playbooks whose trigger was localised (for example 'Incident_dans_Microsoft_Sentinel') do not appear in the automation-rule picker.",
                            $"Rename the trigger key to '{expected}' in the Logic App code view (no other change needed)."));
                }
            }
            if (TryStr(wf["properties"]?["state"]) is { } state && !state.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
                findings.Add(new("Error", "DR-DOC-013", "Playbook", name, $"Logic App state is '{state}'; automation rule(s) {users} will fail to run it.", "Enable the Logic App."));

            var rg = ResourceGroupScope(id);
            if (rg is null) continue;
            if (!rgChecked.TryGetValue(rg, out var ok))
            {
                ok = await HasAutomationContributorAsync(client, rg, ct);
                rgChecked[rg] = ok;
                if (ok == false)
                    findings.Add(new("Error", "DR-DOC-014", "Playbook", rg.Split('/')[^1],
                        "No 'Microsoft Sentinel Automation Contributor' assignment found on the playbook resource group, so Sentinel cannot run playbooks in it.",
                        "Sentinel settings > Playbook permissions > select this resource group (needs Owner or User Access Administrator)."));
                else if (ok is null)
                    findings.Add(new("Info", "DR-DOC-015", "Playbook", rg.Split('/')[^1], "Could not read role assignments on the playbook resource group to confirm Sentinel's permission.", "Grant this identity Reader on the resource group, or check Sentinel settings > Playbook permissions."));
            }
        }
        return findings;
    }

    private static bool NeedsAlert(AutomationRuleDefinition rule) => rule.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase);

    /// <summary>The names Microsoft's designer gives each trigger in English, now and before the product was renamed.</summary>
    private static readonly Dictionary<string, string[]> OwnTriggerNames = new()
    {
        ["incident"] = [IncidentTriggerName, "When_Azure_Sentinel_incident_creation_rule_was_triggered"],
        ["alert"] = [AlertTriggerName, "When_a_response_to_an_Azure_Sentinel_alert_is_triggered"]
    };

    /// <summary>What starts a Sentinel trigger, from the path it subscribes to; empty when the path does not say.</summary>
    private static string TriggerKind(JsonNode? inputs) => TryStr((inputs as JsonObject)?["path"]) switch
    {
        { } p when p.StartsWith("/incident-creation", StringComparison.OrdinalIgnoreCase) => "incident",
        { } p when p.StartsWith("/subscribe", StringComparison.OrdinalIgnoreCase) => "alert",
        { } p when p.StartsWith("/entity", StringComparison.OrdinalIgnoreCase) => "entity",
        _ => ""
    };

    /// <summary>A Logic App's connections by the name its actions use for them.</summary>
    internal static JsonObject? Connections(JsonNode? properties) => (((properties as JsonObject)?["parameters"] as JsonObject)?["$connections"] as JsonObject)?["value"] as JsonObject;

    /// <summary>
    /// Whether a trigger or action uses a managed connector. The connection usually has the connector's name, but its author can call
    /// it anything, so look the name up in the Logic App's connections too.
    /// </summary>
    internal static bool UsesConnector(JsonNode? inputs, JsonObject? connections, string connector)
    {
        if ((inputs as JsonObject)?["host"] is not JsonObject host) return false;
        if (host.ToJsonString().Contains(connector, StringComparison.OrdinalIgnoreCase)) return true;
        var key = Regex.Match(TryStr((host["connection"] as JsonObject)?["name"]) ?? "", @"\['([^']+)'\]\['connectionId'\]").Groups[1].Value;
        return key.Length > 0 && (TryStr((connections?[key] as JsonObject)?["id"]) ?? "").EndsWith($"/managedApis/{connector}", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// True/false when role assignments are readable, null when not. Any Automation Contributor assignment at or above the RG counts:
    /// the assignment only carries the principal's per-tenant object id, and resolving it to the Azure Security Insights app
    /// (98785600-1bb7-4fb9-b9fa-19afe2c8a360) needs Microsoft Graph, which Drover does not call. A "false" is therefore certain;
    /// a "true" means the role is assigned to someone on that scope.
    /// </summary>
    internal static async Task<bool?> HasAutomationContributorAsync(ISentinelClient client, string rgScope, CancellationToken ct)
    {
        try
        {
            var assignments = await client.ListArmCollectionAsync($"{rgScope}/providers/Microsoft.Authorization/roleAssignments", AuthApiVersion, "&$filter=atScope()", ct);
            return assignments.Any(a => (TryStr(a["properties"]?["roleDefinitionId"]) ?? "").EndsWith(AutomationContributorRoleId, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    // ---------------- install preflight ----------------
    public static async Task<List<DoctorFinding>> CheckInstallAsync(ISentinelClient client, string contentId, CancellationToken ct = default)
    {
        var findings = new List<DoctorFinding>();
        var pkg = await client.GetContentProductPackageAsync(contentId, ct);
        if (pkg is null) { findings.Add(new("Error", "DR-INS-001", "ContentHub", contentId, "Not found in the Content Hub catalogue for this workspace.", "Check the content id with 'drover hub list --filter <name>'.")); return findings; }
        var p = pkg["properties"] as JsonObject;
        var display = TryStr(p?["displayName"]) ?? contentId;

        var installed = (await client.ListInstalledContentHubPackagesAsync(ct)).FirstOrDefault(i => i.ContentId.Equals(TryStr(p?["contentId"]) ?? contentId, StringComparison.OrdinalIgnoreCase));
        if (installed is not null)
            findings.Add(new("Info", "DR-INS-002", "ContentHub", display, $"Already installed at v{installed.Version} (catalogue v{TryStr(p?["version"])}). Reinstalling creates duplicate content items by design.",
                "Use 'drover templates outdated/upgrade' to update rules instead of reinstalling."));

        var rbac = await client.CheckRbacPermissionsAsync(ct);
        foreach (var c in rbac.Checks.Where(c => !c.Allowed && c.RequiredAction.StartsWith("Microsoft.SecurityInsights", StringComparison.OrdinalIgnoreCase)))
            findings.Add(new("Error", "DR-INS-003", "RBAC", c.RequiredAction, $"Missing {c.RequiredAction} ({c.Description}).", "Assign Microsoft Sentinel Contributor on the workspace resource group (solution installs deploy at resource-group scope)."));

        if (p?["packagedContent"] is JsonObject tpl)
        {
            if (tpl["parameters"] is JsonObject parms)
                foreach (var (name, def) in parms)
                {
                    var known = name.Equals("workspace", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("workspaceName", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("workspace-location", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("location", StringComparison.OrdinalIgnoreCase);
                    if (!known && def is JsonObject d && d["defaultValue"] is null)
                        findings.Add(new("Error", "DR-INS-004", "ContentHub", display, $"Template parameter '{name}' has no default and Drover cannot supply it; the install would fail with a validation error.", "Install from the portal, or deploy the solution template with that parameter."));
                }
            // Parsers / functions already present under a different saved-search id collide with the solution's.
            var aliases = (await client.ListParsersAsync(ct)).Select(x => x.FunctionAlias).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var fn in Descend(tpl).Select(o => TryStr(o["functionAlias"])).Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s!).Distinct(StringComparer.OrdinalIgnoreCase))
                if (aliases.Contains(fn))
                    findings.Add(new("Warning", "DR-INS-006", "ContentHub", display, $"Function '{fn}' already exists in the workspace. If it was created outside this solution the install can fail or create a second copy.", "Remove or rename the existing function, or confirm it came from this solution."));
        }
        else findings.Add(new("Info", "DR-INS-007", "ContentHub", display, "Catalogue entry has no packagedContent; Drover installs it through the legacy content-template path."));
        if (findings.All(f => f.Severity != "Error")) findings.Add(new("Info", "DR-INS-000", "ContentHub", display, "No blocking problems found."));
        return findings;
    }

    private static string? TryStr(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static IEnumerable<JsonObject> Descend(JsonNode? n, int depth = 0)
    {
        if (depth > 64) yield break;
        if (n is JsonObject o) { yield return o; foreach (var (_, v) in o) foreach (var x in Descend(v, depth + 1)) yield return x; }
        else if (n is JsonArray a) foreach (var v in a) foreach (var x in Descend(v, depth + 1)) yield return x;
    }

    internal static string? ResourceGroupScope(string resourceId)
    {
        var parts = resourceId.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var i = Array.FindIndex(parts, p => p.Equals("resourceGroups", StringComparison.OrdinalIgnoreCase));
        return i < 2 || i + 1 >= parts.Length ? null : $"/subscriptions/{parts[i - 1]}/resourceGroups/{parts[i + 1]}";
    }

    private static string Leaf(string? id) => string.IsNullOrWhiteSpace(id) ? "(unknown)" : id.TrimEnd('/').Split('/')[^1];
    private static string First(string s) { var i = s.IndexOfAny(['\r', '\n']); return i < 0 ? s : s[..i]; }
}
