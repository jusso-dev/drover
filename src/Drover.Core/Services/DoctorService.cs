using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>
/// A finding from doctor / lint / audit checks. Severity is Error, Warning or Info. The optional members let audits rank and
/// export findings (Markdown, JSON, SARIF) without a second model: <see cref="Priority"/> 1 is most urgent.
/// </summary>
public sealed record DoctorFinding(string Severity, string Code, string Area, string Subject, string Message, string? Fix = null)
{
    /// <summary>1 (fix first) to 5 (nice to have). Null = derived from severity.</summary>
    public int? Priority { get; init; }
    /// <summary>Workspace (or tenant/workspace) the finding belongs to, for multi-workspace audits.</summary>
    public string? Workspace { get; init; }
    /// <summary>Path of a generated patch file that fixes this finding, when one was written.</summary>
    public string? PatchFile { get; init; }
    /// <summary>Documentation that backs the finding.</summary>
    public string? DocUrl { get; init; }
    /// <summary>Source file (repo content) the finding is about, used as the SARIF location.</summary>
    public string? SourcePath { get; init; }
    public int EffectivePriority => Priority ?? Severity switch { "Error" => 1, "Warning" => 3, _ => 5 };
}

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
        foreach (var r in rules.Where(r => r.Kind is "Scheduled" or "NRT"))
        {
            List<JsonObject> actions;
            try { actions = await client.ListArmCollectionAsync($"{client.Target.SecurityInsightsBasePath}/alertRules/{r.ResolveRuleId()}/actions", SiActionsApiVersion, null, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { findings.Add(new("Warning", "DR-DOC-099", "AnalyticRule", r.DisplayName, $"Could not read rule actions: {First(ex.Message)}")); break; }
            foreach (var a in actions)
                findings.Add(new("Warning", "DR-DOC-001", "AnalyticRule", r.DisplayName,
                    $"Invokes playbook '{Leaf((a["properties"] as JsonObject)?["logicAppResourceId"]?.GetValue<string>())}' directly from the analytics rule. Direct invocation is deprecated.",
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
            var sentinelTriggers = triggers.Where(t => t.Node?["inputs"]?["host"]?.ToJsonString().Contains("azuresentinel", StringComparison.OrdinalIgnoreCase) == true).ToList();
            var expected = g.Any(x => x.Rule.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase)) ? AlertTriggerName : IncidentTriggerName;
            if (sentinelTriggers.Count == 0)
                findings.Add(new("Error", "DR-DOC-011", "Playbook", name, $"Has no Microsoft Sentinel trigger, so automation rule(s) {users} cannot run it.", $"Add the Microsoft Sentinel {(expected == AlertTriggerName ? "alert" : "incident")} trigger."));
            else if (!sentinelTriggers.Any(t => t.Key.Equals(expected, StringComparison.Ordinal)))
                findings.Add(new("Warning", "DR-DOC-012", "Playbook", name,
                    $"Sentinel trigger is named '{sentinelTriggers[0].Key}', not '{expected}'. Playbooks whose trigger was localised (for example 'Incident_dans_Microsoft_Sentinel') do not appear in the automation-rule picker.",
                    $"Rename the trigger key to '{expected}' in the Logic App code view (no other change needed)."));
            if (wf["properties"]?["state"]?.GetValue<string>() is { } state && !state.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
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
            return assignments.Any(a => (a["properties"]?["roleDefinitionId"]?.GetValue<string>() ?? "").EndsWith(AutomationContributorRoleId, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    // ---------------- install preflight ----------------
    public static async Task<List<DoctorFinding>> CheckInstallAsync(ISentinelClient client, string contentId, CancellationToken ct = default)
    {
        var findings = new List<DoctorFinding>();
        var pkg = await client.GetContentProductPackageAsync(contentId, ct);
        if (pkg is null) { findings.Add(new("Error", "DR-INS-001", "ContentHub", contentId, "Not found in the Content Hub catalog for this workspace.", "Check the content id with 'drover hub list --filter <name>'.")); return findings; }
        var p = pkg["properties"] as JsonObject;
        var display = p?["displayName"]?.GetValue<string>() ?? contentId;

        var installed = (await client.ListInstalledContentHubPackagesAsync(ct)).FirstOrDefault(i => i.ContentId.Equals(p?["contentId"]?.GetValue<string>() ?? contentId, StringComparison.OrdinalIgnoreCase));
        if (installed is not null)
            findings.Add(new("Info", "DR-INS-002", "ContentHub", display, $"Already installed at v{installed.Version} (catalog v{p?["version"]?.GetValue<string>()}). Reinstalling creates duplicate content items by design.",
                "Use 'drover templates outdated/upgrade' to update rules instead of reinstalling."));

        var rbac = await client.CheckRbacPermissionsAsync(ct);
        foreach (var c in rbac.Checks.Where(c => !c.Allowed && c.RequiredAction.StartsWith("Microsoft.SecurityInsights", StringComparison.OrdinalIgnoreCase)))
            findings.Add(new("Error", "DR-INS-003", "RBAC", c.RequiredAction, $"Missing {c.RequiredAction} ({c.Description}).", "Assign Microsoft Sentinel Contributor on the workspace resource group (solution installs deploy at resource-group scope)."));

        if (p?["packagedContent"] is JsonObject tpl)
        {
            if (tpl["parameters"] is JsonObject parms)
                foreach (var (name, def) in parms)
                {
                    var known = name is "workspace" or "workspaceName" or "workspace-location" or "location";
                    if (!known && def is JsonObject d && d["defaultValue"] is null)
                        findings.Add(new("Error", "DR-INS-004", "ContentHub", display, $"Template parameter '{name}' has no default and Drover cannot supply it; the install would fail with a validation error.", "Install from the portal, or deploy the solution template with that parameter."));
                }
            if (string.IsNullOrWhiteSpace(client.Target.Location))
                findings.Add(new("Warning", "DR-INS-005", "ContentHub", display, "Workspace location is unknown; an empty 'location' parameter is a known cause of Content Hub install errors.", "Pass --location <region> (the workspace's region)."));

            // Parsers / functions already present under a different saved-search id collide with the solution's.
            var aliases = (await client.ListParsersAsync(ct)).Select(x => x.FunctionAlias).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var fn in Descend(tpl).Where(o => o["functionAlias"] is JsonValue).Select(o => o["functionAlias"]!.GetValue<string>()).Distinct(StringComparer.OrdinalIgnoreCase))
                if (aliases.Contains(fn))
                    findings.Add(new("Warning", "DR-INS-006", "ContentHub", display, $"Function '{fn}' already exists in the workspace. If it was created outside this solution the install can fail or create a second copy.", "Remove or rename the existing function, or confirm it came from this solution."));
        }
        else findings.Add(new("Info", "DR-INS-007", "ContentHub", display, "Catalog entry has no packagedContent; Drover installs it through the legacy content-template path."));
        if (findings.All(f => f.Severity != "Error")) findings.Add(new("Info", "DR-INS-000", "ContentHub", display, "No blocking problems found."));
        return findings;
    }

    private static IEnumerable<JsonObject> Descend(JsonNode? n)
    {
        if (n is JsonObject o) { yield return o; foreach (var (_, v) in o) foreach (var x in Descend(v)) yield return x; }
        else if (n is JsonArray a) foreach (var v in a) foreach (var x in Descend(v)) yield return x;
    }

    internal static string? ResourceGroupScope(string resourceId)
    {
        var parts = resourceId.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var i = Array.FindIndex(parts, p => p.Equals("resourceGroups", StringComparison.OrdinalIgnoreCase));
        return i < 2 || i + 1 >= parts.Length ? null : $"/subscriptions/{parts[i - 1]}/resourceGroups/{parts[i + 1]}";
    }

    private static string Leaf(string? id) => string.IsNullOrWhiteSpace(id) ? "(unknown)" : id.TrimEnd('/').Split('/')[^1];
    private static string First(string s) => s.Split('\n')[0];
}
