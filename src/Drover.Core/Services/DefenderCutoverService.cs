using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class CutoverAuditOptions
{
    /// <summary>Resource-group scopes (<c>/subscriptions/x/resourceGroups/y</c>) whose Logic Apps are scanned in addition to playbooks referenced by automation rules.</summary>
    public List<string> PlaybookScopes { get; set; } = [];
    /// <summary>Days of SecurityIncident / Usage history to read.</summary>
    public int Days { get; set; } = 30;
    /// <summary>Price per GB used to estimate the cost delta of Defender-connector ingestion. Null = report GB only.</summary>
    public double? PricePerGb { get; set; }
    public string Currency { get; set; } = "USD";
    /// <summary>Resolve Entra groups behind Sentinel role assignments via Microsoft Graph (needs a Graph token: Group.Read.All or Directory.Read.All).</summary>
    public bool CheckGroups { get; set; } = true;
    /// <summary>Write patch files (repo-ready YAML/JSON) for findings that have a safe mechanical fix. Null = no patches.</summary>
    public string? PatchDirectory { get; set; }
    /// <summary>Rules from the repo; when given, patches target repo files and static checks run on them in addition to the live rules.</summary>
    public DroverBundle? Bundle { get; set; }
    /// <summary>Correlation preference used for DR-CUT-070: "exclude" flags rules with no #DONT_CORR# that have automation keyed to them.</summary>
    public DateTimeOffset? Now { get; set; }
}

public sealed class CutoverAuditReport
{
    public string WorkspaceName { get; set; } = ""; public string? Tenant { get; set; }
    public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<DoctorFinding> Findings { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
    public List<string> PatchFiles { get; set; } = [];
    /// <summary>Days until the Azure-portal Sentinel experience retires (31 Mar 2027) and the MDE/XDR Advanced Hunting APIs stop (1 Feb 2027).</summary>
    public int DaysToPortalRetirement { get; set; } public int DaysToHuntingApiRetirement { get; set; }
    public List<RbacMapping> RbacMappings { get; set; } = [];
    public List<ConnectorCostEstimate> ConnectorCosts { get; set; } = [];
    public int ErrorCount => Findings.Count(f => f.Severity == "Error");
    public int WarningCount => Findings.Count(f => f.Severity == "Warning");
    /// <summary>0-100: 100 = no errors or warnings. Errors weigh 10, warnings 3, capped at 0. Used by the fleet dashboard.</summary>
    public int ReadinessScore => Math.Max(0, 100 - ErrorCount * 10 - WarningCount * 3);
}

/// <summary>One Sentinel Azure role assignment and its unified RBAC (URBAC) equivalent.</summary>
public sealed record RbacMapping(string PrincipalId, string PrincipalType, string? PrincipalName, string SentinelRole, string Scope, string UnifiedRbac, bool ManagedInAzureOnly, string? GroupProblem);

/// <summary>Daily ingestion of a table that Defender onboarding pulls in through the Defender XDR connector (charged; alerts/incidents are free).</summary>
public sealed record ConnectorCostEstimate(string Table, double GbPerDay, double? CostPerDay, string Source);

/// <summary>
/// Read-only Defender-portal cutover audit of one workspace and its playbooks. Builds on <see cref="DefenderReadinessChecker"/>
/// (static rule/automation checks) and <see cref="DoctorService.CheckUnifiedAsync"/> (playbook wiring), adding the checks below.
/// Every failed read becomes a warning, never an exception, so a partly-permitted identity still gets a report.
///
/// Sources (fetched 2026-12-06):
///  - https://learn.microsoft.com/azure/sentinel/move-to-defender (behaviour changes, API field changes, workspace manager, incidents not synced)
///  - https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation (#DONT_CORR# / #INC_CORR#)
///  - https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration (auto-connected connectors, ingestion costs)
///  - https://learn.microsoft.com/defender-xdr/compare-rbac-roles#microsoft-sentinel (Sentinel role -> URBAC)
///  - https://learn.microsoft.com/defender-xdr/api-advanced-hunting and Message Center MC1220762 (Advanced Hunting API retirement 1 Feb 2027)
/// </summary>
public static partial class DefenderCutoverService
{
    public static readonly DateTimeOffset AzurePortalRetirement = new(2027, 3, 31, 0, 0, 0, TimeSpan.Zero);
    public static readonly DateTimeOffset HuntingApiRetirement = new(2027, 2, 1, 0, 0, 0, TimeSpan.Zero);
    private const string LogicApiVersion = "2019-05-01", AuthApiVersion = "2022-04-01", DataConnectorApiVersion = "2024-09-01", WorkspaceManagerApiVersion = "2025-07-01-preview";
    private const string MoveDoc = "https://learn.microsoft.com/azure/sentinel/move-to-defender", CorrDoc = "https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation",
        RbacDoc = "https://learn.microsoft.com/defender-xdr/compare-rbac-roles#microsoft-sentinel", IntegrationDoc = "https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration",
        AhApiDoc = "https://learn.microsoft.com/defender-xdr/api-advanced-hunting", GraphHuntDoc = "https://learn.microsoft.com/graph/api/security-security-runhuntingquery";

    /// <summary>Built-in Sentinel role definition ids (https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/security) and their URBAC mapping.</summary>
    public static readonly IReadOnlyDictionary<string, (string Name, string Urbac, bool AzureOnly)> SentinelRoles = new Dictionary<string, (string, string, bool)>(StringComparer.OrdinalIgnoreCase)
    {
        ["8d289c81-5878-46d4-8554-54e1e3d8b5cb"] = ("Microsoft Sentinel Reader", "Defender Unified RBAC Reader: Security operations \\ Security data \\ Security data basics (read)", false),
        ["3e150937-b8fe-4cfb-8069-0eaf05ecd056"] = ("Microsoft Sentinel Responder", "Defender Unified RBAC Responder: Security data basics (read), Alerts (manage), Response (manage)", false),
        ["ab8e14d6-4a74-4a29-9ba8-549422addade"] = ("Microsoft Sentinel Contributor", "Defender Unified RBAC Contributor and Responder: Security data basics (read), Alerts (manage), Response (manage), Authorization and settings \\ Detection tuning (manage)", false),
        ["51d6186e-6489-4900-b93f-92e23144cca5"] = ("Microsoft Sentinel Playbook Operator", "Not available in unified RBAC; keep the Azure role assignment.", true),
        [DoctorService.AutomationContributorRoleId] = ("Microsoft Sentinel Automation Contributor", "Not available in unified RBAC; keep the Azure role assignment.", true),
        // Workbook roles live in the Monitor category (https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/monitor).
        ["e8ddcd69-c73f-4f9f-9844-4100522f16ad"] = ("Workbook Contributor", "Not available in unified RBAC; keep the Azure role assignment.", true),
    };

    /// <summary>Advanced-hunting tables that the Defender XDR connector streams (charged), grouped by the product connector Defender onboarding replaces.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> DefenderStreamedTables = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
    {
        ["Microsoft Defender for Endpoint"] = ["DeviceInfo", "DeviceNetworkInfo", "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceRegistryEvents", "DeviceLogonEvents", "DeviceImageLoadEvents", "DeviceEvents", "DeviceFileCertificateInfo"],
        ["Microsoft Defender for Office 365"] = ["EmailEvents", "EmailUrlInfo", "EmailAttachmentInfo", "EmailPostDeliveryEvents", "UrlClickEvents"],
        ["Microsoft Defender for Identity"] = ["IdentityLogonEvents", "IdentityQueryEvents", "IdentityDirectoryEvents"],
        ["Microsoft Defender for Cloud Apps"] = ["CloudAppEvents"],
        ["Microsoft Defender XDR"] = ["AlertInfo", "AlertEvidence"],
    };

    /// <summary>Data connector kinds whose alert connectors are disconnected when Defender XDR is auto-connected on onboarding.</summary>
    private static readonly Dictionary<string, string> ReplacedConnectorKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["MicrosoftDefenderAdvancedThreatProtection"] = "Microsoft Defender for Endpoint",
        ["MicrosoftCloudAppSecurity"] = "Microsoft Defender for Cloud Apps",
        ["AzureAdvancedThreatProtection"] = "Microsoft Defender for Identity",
        ["OfficeATP"] = "Microsoft Defender for Office 365",
        ["AzureActiveDirectory"] = "Microsoft Entra ID Protection",
    };

    public static async Task<CutoverAuditReport> AuditAsync(ISentinelClient client, CutoverAuditOptions? options = null, CancellationToken ct = default)
    {
        var o = options ?? new();
        var now = o.Now ?? DateTimeOffset.UtcNow;
        var report = new CutoverAuditReport
        {
            WorkspaceName = client.Target.WorkspaceName, GeneratedAt = now,
            DaysToPortalRetirement = (int)Math.Ceiling((AzurePortalRetirement - now).TotalDays), DaysToHuntingApiRetirement = (int)Math.Ceiling((HuntingApiRetirement - now).TotalDays)
        };
        var f = report.Findings;
        async Task<T?> Try<T>(string what, Func<Task<T>> read) where T : class
        {
            try { return await read(); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not read {what}: {ex.Message.Split('\n')[0]}"); return null; }
        }

        var rules = await Try("analytics rules", () => client.ListAnalyticRulesAsync(ct)) ?? [];
        var autos = await Try("automation rules", () => client.ListAutomationRulesAsync(ct)) ?? [];

        // 1. Static checks (existing readiness lint, extended) over live content, plus repo content when given.
        foreach (var i in DefenderReadinessChecker.Check(rules, autos).Issues) f.Add(FromIssue(i, null));
        if (o.Bundle is { } b)
            foreach (var i in DefenderReadinessChecker.Check(b.AnalyticRules, b.AutomationRules).Issues.Where(i => !f.Any(x => x.Code == i.Code && x.Subject == i.ResourceName)))
                f.Add(FromIssue(i, i.SourcePath));

        // 2. Existing playbook-wiring doctor (direct rule actions, trigger names, Logic App state, Sentinel permission on playbook RGs).
        var doctor = await Try("playbook wiring", async () => await DoctorService.CheckUnifiedAsync(client, ct)) ?? [];
        foreach (var d in doctor.Where(d => d.Code.StartsWith("DR-DOC-", StringComparison.Ordinal)))
            f.Add(d with { Priority = d.Code == "DR-DOC-001" ? 2 : null, DocUrl = MoveDoc });

        // 3. Automation keyed to titles that Defender correlation can rename, and rules whose title other content depends on.
        CheckTitleDependencies(rules, autos, f);

        // 4. Correlation exclusion candidates.
        CheckCorrelation(rules, autos, f);

        // 5. Playbooks / Logic Apps calling retiring APIs or reading fields that change.
        await CheckPlaybooksAsync(client, autos, o, report, ct);

        // 6. Incidents that will not sync (API / Logic App / manual) and Description consumers.
        await CheckIncidentSourcesAsync(client, o, report, ct);

        // 7. Connectors that onboarding switches, and the cost of the streamed tables.
        await CheckConnectorsAsync(client, o, report, ct);

        // 8. RBAC mapping.
        await CheckRbacAsync(client, o, report, ct);

        // 9. Workspace manager.
        var wm = await Try("workspace manager configuration", () => client.ListArmCollectionAsync($"{client.Target.SecurityInsightsBasePath}/workspaceManagerConfigurations", WorkspaceManagerApiVersion, null, ct));
        if (wm?.Any(c => string.Equals(c["properties"]?["mode"]?.GetValue<string>(), "Enabled", StringComparison.OrdinalIgnoreCase)) == true)
        {
            var members = await Try("workspace manager members", () => client.ListArmCollectionAsync($"{client.Target.SecurityInsightsBasePath}/workspaceManagerMembers", WorkspaceManagerApiVersion, null, ct)) ?? [];
            f.Add(new("Error", "DR-CUT-090", "WorkspaceManager", client.Target.WorkspaceName,
                $"Workspace manager is enabled{(members.Count > 0 ? $" with {members.Count} member workspace(s)" : "")}. It is not available in the Defender portal, so content distribution through it stops after cutover.",
                "Move distribution to content-as-code (drover plan/apply with 'targets:' or a targets file) or the Defender multitenant portal before 31 Mar 2027.") { Priority = 2, DocUrl = MoveDoc });
        }

        // 10. Deadline banner.
        if (report.DaysToHuntingApiRetirement <= 120 && f.Any(x => x.Code == "DR-CUT-050"))
            report.Warnings.Add($"MDE/XDR Advanced Hunting APIs stop working on 1 Feb 2027 ({Math.Max(0, report.DaysToHuntingApiRetirement)} day(s) away); migrate callers flagged DR-CUT-050 first.");

        if (o.PatchDirectory is not null) WritePatches(rules, autos, o, report, client.Target.SecurityInsightsBasePath);
        foreach (var i in Enumerable.Range(0, f.Count)) f[i] = f[i] with { Workspace = f[i].Workspace ?? client.Target.WorkspaceName };
        return report;
    }

    private static DoctorFinding FromIssue(ValidationIssue i, string? path)
    {
        var pri = i.Code switch { "DR-DEF-010" or "DR-DEF-011" or "DR-DEF-016" => 1, "DR-DEF-002" or "DR-DEF-003" or "DR-DEF-012" => 2, _ => (int?)null };
        return new(i.Severity.ToString(), i.Code, i.ResourceType, i.ResourceName, i.Message, Fix(i.Code)) { Priority = pri, DocUrl = i.Code is "DR-DEF-018" ? CorrDoc : MoveDoc, SourcePath = path ?? i.SourcePath };
        static string? Fix(string code) => code switch
        {
            "DR-DEF-003" => "Set incidentConfiguration.createIncident: true (patch written with --patch-dir), or move the use case to an automation rule on another rule's incidents.",
            "DR-DEF-010" => "Replace the IncidentProviderName condition with IncidentRelatedAnalyticRuleIds (patch written with --patch-dir lists the candidate rule ids).",
            "DR-DEF-011" => "Condition on IncidentRelatedAnalyticRuleIds or incident tags; the Description field is empty after onboarding.",
            "DR-DEF-012" => "Condition on IncidentRelatedAnalyticRuleIds plus incident tags instead of the title.",
            "DR-DEF-016" => "Rename the duplicates to unique titles now (before cutover), then freeze titles.",
            _ => null
        };
    }

    // ---------------- titles ----------------
    private static void CheckTitleDependencies(List<AnalyticRuleDefinition> rules, List<AutomationRuleDefinition> autos, List<DoctorFinding> f)
    {
        foreach (var a in autos.Where(a => a.Enabled))
            foreach (var c in a.Conditions.Where(c => (c.PropertyName ?? "").Equals("IncidentTitle", StringComparison.OrdinalIgnoreCase)))
            {
                // Map title conditions to the rules whose titles they match, so the fix can name the rule ids.
                var matched = rules.Where(r => TitleMatches(r.DisplayName, c.Operator, c.PropertyValues)).ToList();
                if (matched.Count == 0) continue;
                f.Add(new("Warning", "DR-CUT-010", "AutomationRule", a.DisplayName,
                    $"Title condition ({c.Operator} {string.Join(" | ", c.PropertyValues)}) currently matches {matched.Count} analytics rule(s): {string.Join(", ", matched.Take(5).Select(r => r.DisplayName))}{(matched.Count > 5 ? ", ..." : "")}. Correlation renames merged incidents, so the rule stops firing on them.",
                    $"Condition on IncidentRelatedAnalyticRuleIds = {string.Join(", ", matched.Take(10).Select(r => r.ResolveRuleId()))}.") { Priority = 2, DocUrl = MoveDoc });
            }
    }

    internal static bool TitleMatches(string title, string? op, List<string> values) => values.Any(v => (op ?? "Contains") switch
    {
        "Equals" => title.Equals(v, StringComparison.OrdinalIgnoreCase),
        "NotEquals" => !title.Equals(v, StringComparison.OrdinalIgnoreCase),
        "StartsWith" => title.StartsWith(v, StringComparison.OrdinalIgnoreCase),
        "NotStartsWith" => !title.StartsWith(v, StringComparison.OrdinalIgnoreCase),
        "EndsWith" => title.EndsWith(v, StringComparison.OrdinalIgnoreCase),
        "NotEndsWith" => !title.EndsWith(v, StringComparison.OrdinalIgnoreCase),
        "NotContains" => !title.Contains(v, StringComparison.OrdinalIgnoreCase),
        _ => title.Contains(v, StringComparison.OrdinalIgnoreCase)
    });

    // ---------------- correlation ----------------
    private static void CheckCorrelation(List<AnalyticRuleDefinition> rules, List<AutomationRuleDefinition> autos, List<DoctorFinding> f)
    {
        // Rules that automation (playbooks, owner/severity changes) is keyed to by rule id expect one incident per alert group.
        // When correlation is on, those incidents can be merged into another rule's incident and the automation sees unexpected data.
        var keyed = autos.Where(a => a.Enabled).SelectMany(a => a.Conditions.Where(c => (c.PropertyName ?? "").Equals("IncidentRelatedAnalyticRuleIds", StringComparison.OrdinalIgnoreCase))
            .SelectMany(c => c.PropertyValues.Select(v => (Auto: a, RuleId: v.TrimEnd('/').Split('/')[^1])))).ToLookup(x => x.RuleId, StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules.Where(r => r.Enabled && r.Kind is "Scheduled" or "NRT"))
        {
            var tag = DefenderReadinessChecker.CorrelationTag(r.Description);
            var users = keyed[r.ResolveRuleId()].Select(x => x.Auto).Where(a => a.Actions.Any(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase))).Select(a => a.DisplayName).Distinct().ToList();
            if (users.Count > 0 && tag != "exclude")
                f.Add(new(tag == "include" ? "Warning" : "Info", "DR-CUT-070", "AnalyticRule", r.DisplayName,
                    $"Playbook automation ({string.Join(", ", users)}) is keyed to this rule. {(tag == "include" ? "The rule opts IN to Defender correlation (#INC_CORR#)" : "If the tenant correlation default is turned on")}, its incidents can be merged into other incidents and the playbook receives alerts from other sources.",
                    "If the playbook needs one incident per alert group, prefix the description with #DONT_CORR# (patch written with --patch-dir).") { Priority = 3, DocUrl = CorrDoc });
        }
    }

    // ---------------- playbooks ----------------
    /// <summary>Retiring or changing integration points found in a Logic App definition.</summary>
    internal static List<(string Code, string Severity, string Message, string Fix)> ScanWorkflowDefinition(JsonNode? definition)
    {
        var hits = new List<(string, string, string, string)>();
        var text = definition?.ToJsonString() ?? "";
        if (MdeHuntingApi().IsMatch(text) || XdrHuntingApi().IsMatch(text))
            hits.Add(("DR-CUT-050", "Error", "Calls the MDE/Defender XDR Advanced Hunting API (api.securitycenter.microsoft.com/api/advancedqueries/run or api.security.microsoft.com/api/advancedhunting/run), which stops working on 1 Feb 2027 (MC1220762).",
                "Call POST https://graph.microsoft.com/v1.0/security/runHuntingQuery with body {\"Query\": ...}; change the token audience to https://graph.microsoft.com and the permission to ThreatHunting.Read.All; read 'results'/'schema' instead of 'Results'/'Schema'."));
        if (SiIncidentApi().IsMatch(text))
            hits.Add(("DR-CUT-051", "Warning", "Calls the Microsoft.SecurityInsights incidents REST API directly. Incident response bodies change after onboarding (providerName 'Microsoft XDR', providerIncidentUrl added, no Description), and incidents it creates are not synced to the Defender portal.",
                "Use the Microsoft Graph security incidents API (https://graph.microsoft.com/v1.0/security/incidents) for unified incidents."));
        if (text.Contains("azuresentinel", StringComparison.OrdinalIgnoreCase) && CreateIncidentPath().IsMatch(text))
            hits.Add(("DR-CUT-052", "Warning", "Uses the Sentinel connector's Create incident action. Incidents created by a Logic App are not synchronized to the Defender portal.",
                "Raise an alert instead (for example a scheduled rule over a custom table the playbook writes to), so the incident is created by the Defender engine."));
        if (ProviderIncidentUrl().IsMatch(text))
            hits.Add(("DR-CUT-053", "Warning", "Reads the provider incident URL. After onboarding providerIncidentUrl points to the Defender portal and incidentUrl still points to the Azure portal, which is retired on 31 Mar 2027.",
                "Use providerIncidentUrl (Defender link) in tickets and messages, and stop linking to incidentUrl."));
        if (DescriptionRead().IsMatch(text))
            hits.Add(("DR-CUT-054", "Warning", "Reads the incident Description (for example into a ServiceNow or Jira ticket). SecurityIncident no longer has a Description after onboarding, so tickets arrive empty.",
                "Build the ticket body from the alert descriptions (incident alerts) or Title + tactics + entities."));
        if (ProviderNameCompare().IsMatch(text))
            hits.Add(("DR-CUT-055", "Warning", "Branches on the incident provider name ('Azure Sentinel' / 'Microsoft 365 Defender'). Every incident's providerName becomes 'Microsoft XDR'.",
                "Branch on alert productName / serviceSource or the related analytics rule ids instead."));
        return hits;
    }

    private static async Task CheckPlaybooksAsync(ISentinelClient client, List<AutomationRuleDefinition> autos, CutoverAuditOptions o, CutoverAuditReport report, CancellationToken ct)
    {
        var ids = new Dictionary<string, (JsonObject? Wf, string Source)>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in autos.SelectMany(a => a.Actions).Where(x => !string.IsNullOrWhiteSpace(x.LogicAppResourceId)).Select(x => x.LogicAppResourceId!).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try { ids[id] = (await client.GetArmResourceAsync(id, LogicApiVersion, ct), "automation rule"); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not read playbook {Leaf(id)}: {ex.Message.Split('\n')[0]}"); }
        }
        foreach (var scope in o.PlaybookScopes.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            List<JsonObject> wfs;
            try { wfs = await client.ListArmCollectionAsync($"{scope.TrimEnd('/')}/providers/Microsoft.Logic/workflows", LogicApiVersion, null, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not list Logic Apps in {scope}: {ex.Message.Split('\n')[0]}"); continue; }
            foreach (var wf in wfs)
                if (wf["id"]?.GetValue<string>() is { } wid && !ids.ContainsKey(wid)) ids[wid] = (wf, "resource group scan");
        }
        foreach (var (id, (wf, source)) in ids)
        {
            if (wf is null) continue; // missing playbooks are reported by the doctor (DR-DOC-010)
            var hits = ScanWorkflowDefinition(wf["properties"]?["definition"]);
            foreach (var (code, sev, msg, fix) in hits)
                report.Findings.Add(new(sev, code, "Playbook", Leaf(id), msg, fix) { Priority = code == "DR-CUT-050" ? 1 : code == "DR-CUT-052" ? 2 : 3, DocUrl = code == "DR-CUT-050" ? AhApiDoc : MoveDoc, SourcePath = id });
        }
    }

    // ---------------- incidents ----------------
    internal const string IncidentSourceQuery = """
        SecurityIncident
        | where TimeGenerated > ago({0}d)
        | summarize arg_max(TimeGenerated, ProviderName, RelatedAnalyticRuleIds, AlertIds, Description, ModifiedBy) by IncidentName
        | extend RuleCount = array_length(RelatedAnalyticRuleIds), AlertCount = array_length(AlertIds)
        | summarize Incidents = count(), NoRuleNoAlert = countif(coalesce(RuleCount, 0) == 0 and coalesce(AlertCount, 0) == 0), WithDescription = countif(isnotempty(Description)) by ProviderName
        """;

    private static async Task CheckIncidentSourcesAsync(ISentinelClient client, CutoverAuditOptions o, CutoverAuditReport report, CancellationToken ct)
    {
        KqlQueryResult res;
        try { res = await client.QueryLogsAsync(string.Format(CultureInfo.InvariantCulture, IncidentSourceQuery, o.Days), TimeSpan.FromDays(o.Days + 1), ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not query SecurityIncident: {ex.Message.Split('\n')[0]}"); return; }
        long manual = 0, total = 0, sentinelWithDesc = 0;
        foreach (var row in res.Rows)
        {
            var n = L(row, "Incidents"); total += n;
            var provider = row.GetValueOrDefault("ProviderName") ?? "";
            // Manual / API / Logic App incidents carry no alerts and no analytics rule ids (https://learn.microsoft.com/azure/sentinel/create-incident-manually).
            if (provider.Equals("Azure Sentinel", StringComparison.OrdinalIgnoreCase) || provider.Length == 0) { manual += L(row, "NoRuleNoAlert"); sentinelWithDesc += L(row, "WithDescription"); }
        }
        if (manual > 0)
            report.Findings.Add(new("Warning", "DR-CUT-060", "Incident", client.Target.WorkspaceName,
                $"{manual} of {total} incident(s) in the last {o.Days} days have no alerts and no analytics rule (created by API, Logic App or manually). These are not synchronized to the Defender portal after onboarding.",
                "Find the creators (DR-CUT-052 playbooks, integrations calling the incidents API) and switch them to raising alerts, or keep a Sentinel-API-only process for them.") { Priority = 2, DocUrl = MoveDoc });
        if (sentinelWithDesc > 0)
            report.Findings.Add(new("Info", "DR-CUT-061", "Incident", client.Target.WorkspaceName,
                $"{sentinelWithDesc} Sentinel incident(s) in the last {o.Days} days have a Description. After onboarding SecurityIncident has no Description; ticketing integrations that copy it (for example ServiceNow) get empty descriptions.",
                "Check the ITSM integration's field mapping; map alert descriptions or the title instead.") { Priority = 3, DocUrl = MoveDoc });
    }

    // ---------------- connectors and cost ----------------
    internal const string StreamedUsageQuery = """
        Usage
        | where TimeGenerated > ago({0}d) and IsBillable == true
        | where DataType in ({1})
        | summarize GB = sum(Quantity) / 1024.0 by DataType
        """;

    private static async Task CheckConnectorsAsync(ISentinelClient client, CutoverAuditOptions o, CutoverAuditReport report, CancellationToken ct)
    {
        List<JsonObject> connectors;
        try { connectors = await client.ListArmCollectionAsync($"{client.Target.SecurityInsightsBasePath}/dataConnectors", DataConnectorApiVersion, null, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not list data connectors: {ex.Message.Split('\n')[0]}"); connectors = []; }
        var kinds = connectors.Select(c => c["kind"]?.GetValue<string>() ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hasXdr = kinds.Contains("MicrosoftThreatProtection");
        var replaced = connectors.Where(c => ReplacedConnectorKinds.ContainsKey(c["kind"]?.GetValue<string>() ?? "")).ToList();
        if (replaced.Count > 0)
            report.Findings.Add(new("Info", "DR-CUT-080", "DataConnector", string.Join(", ", replaced.Select(c => ReplacedConnectorKinds[c["kind"]!.GetValue<string>()]).Distinct()),
                $"Onboarding with a Defender XDR licence auto-connects the Defender XDR connector and disconnects these product alert connectors{(hasXdr ? "" : " (the Defender XDR connector is not connected today)")}. They keep showing as connected, but no data flows through them; content reading their SecurityAlert ProviderName/ProductName values may change.",
                "Review rules filtering SecurityAlert by ProductName; incident creation for these products moves to Defender XDR.") { Priority = 4, DocUrl = IntegrationDoc });
        var asc = connectors.Where(c => (c["kind"]?.GetValue<string>() ?? "").Equals("AzureSecurityCenter", StringComparison.OrdinalIgnoreCase)).ToList();
        if (asc.Count > 0)
            report.Findings.Add(new("Warning", "DR-CUT-081", "DataConnector", $"Defender for Cloud ({asc.Count} subscription connector(s))",
                "Subscription-based (legacy) Defender for Cloud connectors are connected. With the Defender XDR integration, MDC alerts can also arrive through the Defender XDR connector and the tenant-based MDC connector, causing duplicate alerts and incidents.",
                "Pick one path: tenant-based MDC connector (recommended) and turn off the legacy per-subscription connectors, or keep legacy and do not enable tenant-based.") { Priority = 3, DocUrl = MoveDoc });

        // Cost of streamed advanced-hunting tables: free alerts/incidents, charged raw events.
        var tables = DefenderStreamedTables.SelectMany(kv => kv.Value.Select(t => (Product: kv.Key, Table: t))).ToList();
        KqlQueryResult usage;
        try { usage = await client.QueryLogsAsync(string.Format(CultureInfo.InvariantCulture, StreamedUsageQuery, o.Days, string.Join(", ", tables.Select(t => $"'{t.Table}'"))), TimeSpan.FromDays(o.Days + 1), ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not query Usage for Defender table cost: {ex.Message.Split('\n')[0]}"); return; }
        foreach (var row in usage.Rows)
        {
            var t = row.GetValueOrDefault("DataType") ?? ""; var gbDay = D(row, "GB") / Math.Max(1, o.Days);
            report.ConnectorCosts.Add(new(t, Math.Round(gbDay, 3), o.PricePerGb is { } p ? Math.Round(gbDay * p, 2) : null, tables.FirstOrDefault(x => x.Table.Equals(t, StringComparison.OrdinalIgnoreCase)).Product ?? "Defender XDR"));
        }
        var totalGb = report.ConnectorCosts.Sum(c => c.GbPerDay);
        if (totalGb > 0)
            report.Findings.Add(new("Info", "DR-CUT-082", "Cost", "Defender XDR streamed tables",
                $"{totalGb:0.##} GB/day of Defender advanced-hunting tables is ingested and billed{(o.PricePerGb is { } pp ? $" (~{totalGb * pp:0.##} {o.Currency}/day, ~{totalGb * pp * 30:0} {o.Currency}/month at {pp} {o.Currency}/GB)" : "")}. In the Defender portal the same raw data is queryable in advanced hunting for 30 days without ingestion.",
                "For tables only used for hunting, stop streaming them (or move them to the data lake tier) after cutover; keep the ones analytics rules read (see 'drover tables usage').") { Priority = 4, DocUrl = IntegrationDoc });
    }

    // ---------------- RBAC ----------------
    private static async Task CheckRbacAsync(ISentinelClient client, CutoverAuditOptions o, CutoverAuditReport report, CancellationToken ct)
    {
        var rgScope = $"/subscriptions/{client.Target.SubscriptionId}/resourceGroups/{client.Target.ResourceGroupName}";
        List<JsonObject> assignments;
        try { assignments = await client.ListArmCollectionAsync($"{rgScope}/providers/Microsoft.Authorization/roleAssignments", AuthApiVersion, "&$filter=atScope()", ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not read role assignments on {rgScope}: {ex.Message.Split('\n')[0]}"); return; }
        foreach (var a in assignments)
        {
            var p = a["properties"] as JsonObject;
            var roleId = (p?["roleDefinitionId"]?.GetValue<string>() ?? "").TrimEnd('/').Split('/')[^1];
            if (!SentinelRoles.TryGetValue(roleId, out var role)) continue;
            var principal = p?["principalId"]?.GetValue<string>() ?? ""; var type = p?["principalType"]?.GetValue<string>() ?? "Unknown"; var scope = p?["scope"]?.GetValue<string>() ?? rgScope;
            string? name = null, problem = null;
            if (type.Equals("Group", StringComparison.OrdinalIgnoreCase) && o.CheckGroups)
            {
                JsonObject? g = null;
                try { g = await client.GetGraphAsync($"v1.0/groups/{principal}?$select=id,displayName,securityEnabled,mailEnabled,isAssignableToRole,groupTypes", ct); }
                catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"Could not read group {principal} from Microsoft Graph (needs Group.Read.All): {ex.Message.Split('\n')[0]}"); }
                if (g is not null)
                {
                    name = g["displayName"]?.GetValue<string>();
                    var security = g["securityEnabled"]?.GetValue<bool>() ?? false;
                    var unified = (g["groupTypes"] as JsonArray)?.Any(x => x?.GetValue<string>() == "Unified") ?? false;
                    var assignable = g["isAssignableToRole"]?.GetValue<bool?>() ?? false;
                    // URBAC assignments take "Microsoft Entra security groups or individual users" (https://learn.microsoft.com/defender-xdr/create-custom-rbac-roles).
                    if (!security) problem = unified ? "Microsoft 365 group that is not security-enabled" : "not security-enabled";
                    else if (!assignable && !role.AzureOnly) problem = "not role-assignable (any group owner or Groups Administrator can change its membership, and with it SOC access)";
                }
            }
            report.RbacMappings.Add(new(principal, type, name, role.Name, scope, role.Urbac, role.AzureOnly, problem));
            if (problem is not null)
                report.Findings.Add(new(problem.StartsWith("not role-assignable", StringComparison.Ordinal) ? "Info" : "Warning", problem.StartsWith("not role-assignable", StringComparison.Ordinal) ? "DR-CUT-101" : "DR-CUT-100", "RBAC", name ?? principal,
                    $"Group holds '{role.Name}' but is {problem}. {(problem.StartsWith("not role-assignable", StringComparison.Ordinal) ? "Consider a role-assignable group for privileged SOC roles." : "Defender unified RBAC assignments only accept Microsoft Entra security groups or users, so this group cannot carry the equivalent URBAC role.")}",
                    problem.StartsWith("not role-assignable", StringComparison.Ordinal) ? "Create a role-assignable security group (isAssignableToRole can only be set at creation) and move members." : "Create a security-enabled group with the same members and assign both the Azure role and the URBAC role to it.") { Priority = 3, DocUrl = RbacDoc });
        }
        if (report.RbacMappings.Count > 0)
            report.Findings.Add(new("Info", "DR-CUT-102", "RBAC", client.Target.WorkspaceName,
                $"{report.RbacMappings.Count} Sentinel role assignment(s) on the workspace resource group; {report.RbacMappings.Count(m => !m.ManagedInAzureOnly)} need an equivalent Defender unified RBAC role, {report.RbacMappings.Count(m => m.ManagedInAzureOnly)} (Playbook Operator, Automation Contributor, Workbook Contributor) stay Azure-only.",
                "See rbacMappings in the JSON/Markdown report for the per-principal URBAC role; import roles in Defender > Permissions > Roles before activating URBAC.") { Priority = 4, DocUrl = RbacDoc });
    }

    // ---------------- patches ----------------
    private static void WritePatches(List<AnalyticRuleDefinition> live, List<AutomationRuleDefinition> autos, CutoverAuditOptions o, CutoverAuditReport report, string siBase)
    {
        var dir = Path.GetFullPath(o.PatchDirectory!); var f = report.Findings;
        var repoRules = (o.Bundle?.AnalyticRules ?? []).ToDictionary(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase);
        var repoAutos = (o.Bundle?.AutomationRules ?? []).ToDictionary(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase);
        string Write(string name, string content) { Directory.CreateDirectory(dir); var p = Path.Combine(dir, name); File.WriteAllText(p, content); report.PatchFiles.Add(p); return p; }
        AnalyticRuleDefinition Pick(AnalyticRuleDefinition l) => repoRules.TryGetValue(l.ResolveRuleId(), out var r) ? r : l;

        for (var i = 0; i < f.Count; i++)
        {
            var x = f[i];
            if (x.Code == "DR-DEF-003" && live.Concat(o.Bundle?.AnalyticRules ?? []).FirstOrDefault(r => r.DisplayName == x.Subject) is { } alertOnly)
            {
                var r = Clone(Pick(alertOnly)); r.IncidentConfiguration.CreateIncident = true;
                f[i] = x with { PatchFile = Write($"rule-{BundleOrchestrator.SafeFileName(r.DisplayName)}-{r.ResolveRuleId()[..8]}.yaml", Header(x, Pick(alertOnly).SourcePath) + DriftService.SerializeRuleForRepo(r)) };
            }
            else if (x.Code == "DR-CUT-070" && live.FirstOrDefault(r => r.DisplayName == x.Subject) is { } corr)
            {
                var r = Clone(Pick(corr)); r.Description = "#DONT_CORR# " + (r.Description ?? "").TrimStart();
                f[i] = x with { PatchFile = Write($"rule-{BundleOrchestrator.SafeFileName(r.DisplayName)}-{r.ResolveRuleId()[..8]}.yaml", Header(x, Pick(corr).SourcePath) + DriftService.SerializeRuleForRepo(r)) };
            }
            else if (x.Code is "DR-DEF-010" or "DR-CUT-010" && autos.FirstOrDefault(a => a.DisplayName == x.Subject) is { } auto)
            {
                // Replace provider/title conditions with IncidentRelatedAnalyticRuleIds over the rules they currently match. Only safe when we can name them.
                var a = Clone(repoAutos.TryGetValue(auto.ResolveRuleId(), out var ra) ? ra : auto);
                var ruleIds = new List<string>();
                foreach (var c in a.Conditions.Where(c => (c.PropertyName ?? "").Equals("IncidentTitle", StringComparison.OrdinalIgnoreCase)))
                    ruleIds.AddRange(live.Where(r => TitleMatches(r.DisplayName, c.Operator, c.PropertyValues)).Select(r => r.ResolveRuleId()));
                if (x.Code == "DR-DEF-010") ruleIds.AddRange(live.Where(r => r.Enabled && r.Kind is "Scheduled" or "NRT").Select(r => r.ResolveRuleId()));
                ruleIds = ruleIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (ruleIds.Count == 0) continue;
                a.Conditions.RemoveAll(c => (c.PropertyName ?? "") is "IncidentTitle" or "IncidentProviderName");
                // propertyValues are full alert-rule resource ids.
                a.Conditions.Add(new() { PropertyName = "IncidentRelatedAnalyticRuleIds", Operator = "Contains", PropertyValues = ruleIds.Select(id => $"{siBase}/alertRules/{id}").ToList() });
                a.Etag = null; var src = a.SourcePath; a.SourcePath = null;
                var note = x.Code == "DR-DEF-010" ? "# REVIEW: the provider condition was replaced with every enabled Sentinel scheduled/NRT rule; trim the list to the rules this automation should cover.\n" : "";
                f[i] = x with { PatchFile = Write($"automation-{BundleOrchestrator.SafeFileName(a.DisplayName)}-{a.ResolveRuleId()[..8]}.yaml", Header(x, src) + note + DroverInternal.YamlCamelSerializer.Serialize(a)) };
            }
        }
    }

    private static string Header(DoctorFinding x, string? source) => $"# drover cutover audit patch for {x.Code}: {x.Message.Split(". ")[0]}.\n{(source is null ? "" : $"# Replaces: {source}\n")}# Review, copy over the repo file, then 'drover plan' / 'drover apply'. Nothing was changed in the workspace.\n";

    private static AnalyticRuleDefinition Clone(AnalyticRuleDefinition r) { var c = DroverInternal.YamlCamel.Deserialize<AnalyticRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(r))!; c.Id = r.ResolveRuleId(); c.Etag = null; c.SourcePath = null; c.Warnings = []; return c; }
    private static AutomationRuleDefinition Clone(AutomationRuleDefinition r) { var c = DroverInternal.YamlCamel.Deserialize<AutomationRuleDefinition>(DroverInternal.YamlCamelSerializer.Serialize(r))!; c.Id = r.ResolveRuleId(); c.SourcePath = r.SourcePath; return c; }

    private static long L(Dictionary<string, string?> row, string k) => long.TryParse(row.GetValueOrDefault(k), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
    private static double D(Dictionary<string, string?> row, string k) => double.TryParse(row.GetValueOrDefault(k), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : 0;
    private static string Leaf(string id) => id.TrimEnd('/').Split('/')[^1];

    [GeneratedRegex(@"api(-\w+)?\.securitycenter\.(microsoft\.com|windows\.com)/api/advancedqueries", RegexOptions.IgnoreCase)] private static partial Regex MdeHuntingApi();
    [GeneratedRegex(@"api(-\w+)?\.security\.microsoft\.com/api/advancedhunting", RegexOptions.IgnoreCase)] private static partial Regex XdrHuntingApi();
    [GeneratedRegex(@"Microsoft\.SecurityInsights/incidents", RegexOptions.IgnoreCase)] private static partial Regex SiIncidentApi();
    // UNVERIFIED: the Sentinel connector's "Create incident" action path is not documented; match the designer's default action key and a PUT/POST to an Incidents path.
    [GeneratedRegex(@"""Create_incident(_\d+)?""\s*:|""path""\s*:\s*""[^""]*/Incidents(/subscriptions/[^""]*)?/?(create)?""", RegexOptions.IgnoreCase)] private static partial Regex CreateIncidentPath();
    [GeneratedRegex(@"providerIncidentUrl|Provider_Incident_Url|incidentUrl|Incident_URL", RegexOptions.IgnoreCase)] private static partial Regex ProviderIncidentUrl();
    [GeneratedRegex(@"\[(?:'|\\u0027)properties(?:'|\\u0027)\]\?*\[(?:'|\\u0027)description(?:'|\\u0027)\]|Incident_Description|properties/description", RegexOptions.IgnoreCase)] private static partial Regex DescriptionRead();
    [GeneratedRegex(@"(?:'|\\u0027)providerName(?:'|\\u0027)|Incident_provider_name", RegexOptions.IgnoreCase)] private static partial Regex ProviderNameCompare();
}
