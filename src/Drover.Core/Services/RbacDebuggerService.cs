using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>
/// Cross-plane RBAC debugger for Microsoft Sentinel &amp; Defender XDR: correlates Azure RBAC, Entra ID directory roles,
/// Defender XDR Unified RBAC (URBAC), Graph application permissions, Azure Lighthouse delegations, and GDAP relationships.
/// Explains blank blades / 403 failures and audits what breaks before activating Sentinel Unified RBAC. Strictly read-only.
/// </summary>
public static class RbacDebuggerService
{
    private const string AuthApiVersion = "2022-04-01";
    private const string LighthouseApiVersion = "2022-10-01";

    private static readonly Dictionary<string, string> BuiltInAzureRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["8e3af657-a8ff-443c-a75c-2fe8c4bcb635"] = "Owner",
        ["b24988ac-6180-42a0-ab88-20f7382dd24c"] = "Contributor",
        ["acdd72a7-3385-48ef-bd42-f606fba81ae7"] = "Reader",
        ["18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"] = "User Access Administrator",
        ["8d289c81-5878-46d4-8554-54e1e3d8b5cb"] = "Microsoft Sentinel Reader",
        ["3e150937-b8fe-4cfb-8069-0eaf05ecd056"] = "Microsoft Sentinel Responder",
        ["ab8e14d6-4a74-4a29-9ba8-549422addade"] = "Microsoft Sentinel Contributor",
        ["51d6186e-6489-4900-b93f-92e23144cca5"] = "Microsoft Sentinel Playbook Operator",
        ["f4c81013-99ee-4d62-a7ee-b3f1f648599a"] = "Microsoft Sentinel Automation Contributor",
        ["73c42c96-874c-492b-b04d-ab87d138a893"] = "Log Analytics Reader",
        ["92aaf0da-9dab-42b6-94a3-d43ce8d16293"] = "Log Analytics Contributor",
        ["87a39d53-fc1b-424a-814c-f7e04687dc9e"] = "Logic App Contributor",
        ["515c2055-d9d4-4321-b1b9-bd0c9a0f79fe"] = "Logic App Operator",
        ["749f88d5-cbae-40b8-bcfc-e573ddc772fa"] = "Monitoring Contributor"
    };

    private static readonly Dictionary<string, string> BuiltInEntraRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["62e90394-69f5-4237-9190-012177145e10"] = "Global Administrator",
        ["194ae4cb-b126-40b2-bd5b-6091b380977d"] = "Security Administrator",
        ["5f2222b1-57c3-48ba-8ad5-d4759f1fde6f"] = "Security Operator",
        ["5d6b6bb7-de71-4623-b4af-96380a352509"] = "Security Reader",
        ["88d8e3e3-8f55-4a1e-953a-9b9898b8876b"] = "Directory Readers",
        ["f28a1f50-f6e7-4571-818b-6a12f2af6b6c"] = "SharePoint Administrator",
        ["29232cdf-9323-42fd-ade2-1d097af3e4de"] = "Exchange Administrator"
    };

    public static RbacSnapshot LoadSnapshot(string path)
    {
        var text = File.ReadAllText(path);
        return JsonSerializer.Deserialize<RbacSnapshot>(text, DroverInternal.JsonIndented)
            ?? throw new InvalidDataException($"RBAC snapshot '{path}' parsed to null.");
    }

    public static async Task<RbacSnapshot> CollectLiveSnapshotAsync(
        ISentinelClient sentinelClient,
        IDefenderClient? defenderClient = null,
        CancellationToken ct = default)
    {
        var snap = new RbacSnapshot
        {
            WorkspaceName = sentinelClient.Target.WorkspaceName,
            TenantId = defenderClient?.Target.TenantId ?? ""
        };

        // 1. Azure RBAC role assignments at workspace scope (atScope() includes inherited RG & subscription assignments)
        var wsScope = sentinelClient.Target.WorkspaceResourcePath;
        try
        {
            var assignments = await sentinelClient.ListArmCollectionAsync($"{wsScope}/providers/Microsoft.Authorization/roleAssignments", AuthApiVersion, "&$filter=atScope()", ct).ConfigureAwait(false);
            foreach (var a in assignments)
            {
                var props = a["properties"] as JsonObject;
                if (props is null) continue;
                var pid = TryStr(props["principalId"]) ?? "";
                var pType = TryStr(props["principalType"]) ?? "";
                var roleDefId = Leaf(TryStr(props["roleDefinitionId"]));
                var scope = TryStr(props["scope"]) ?? wsScope;
                if (string.IsNullOrWhiteSpace(pid)) continue;
                var roleName = ResolveAzureRoleName(roleDefId);
                snap.AzureAssignments.Add(new AzureRoleAssignmentInfo
                {
                    PrincipalId = pid,
                    PrincipalType = pType,
                    RoleDefinitionId = roleDefId,
                    RoleName = roleName,
                    Scope = scope
                });
                EnsurePrincipal(snap, pid, pType);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.CollectionWarnings.Add($"Could not list Azure RBAC role assignments: {FirstLine(ex.Message)}");
        }

        // 2. Azure Lighthouse registration assignments at subscription / RG scope
        var rgScope = $"/subscriptions/{sentinelClient.Target.SubscriptionId}/resourceGroups/{sentinelClient.Target.ResourceGroupName}";
        try
        {
            var lhAssignments = await sentinelClient.ListArmCollectionAsync($"{rgScope}/providers/Microsoft.ManagedServices/registrationAssignments", LighthouseApiVersion, "&$expandRegistrationDefinition=true", ct).ConfigureAwait(false);
            foreach (var lh in lhAssignments)
            {
                var regProps = lh["properties"]?["registrationDefinition"]?["properties"] as JsonObject;
                var managingTenant = TryStr(regProps?["managedByTenantId"]) ?? "";
                var assignId = TryStr(lh["id"]) ?? TryStr(lh["name"]) ?? "";
                if (regProps?["authorizations"] is JsonArray auths)
                {
                    foreach (var auth in auths.OfType<JsonObject>())
                    {
                        var pid = TryStr(auth["principalId"]) ?? "";
                        var roleId = Leaf(TryStr(auth["roleDefinitionId"]));
                        var pName = TryStr(auth["principalIdDisplayName"]) ?? pid;
                        if (string.IsNullOrWhiteSpace(pid)) continue;
                        var roleName = ResolveAzureRoleName(roleId);
                        snap.LighthouseDelegations.Add(new LighthouseDelegationInfo
                        {
                            AssignmentId = assignId,
                            ManagingTenantId = managingTenant,
                            PrincipalId = pid,
                            PrincipalDisplayName = pName,
                            RoleDefinitionId = roleId,
                            RoleName = roleName,
                            Scope = rgScope
                        });
                        snap.AzureAssignments.Add(new AzureRoleAssignmentInfo
                        {
                            PrincipalId = pid,
                            PrincipalType = "ServicePrincipal",
                            RoleDefinitionId = roleId,
                            RoleName = roleName,
                            Scope = rgScope,
                            IsLighthouseDelegated = true
                        });
                        EnsurePrincipal(snap, pid, "ServicePrincipal", pName);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            snap.CollectionWarnings.Add($"Could not read Azure Lighthouse delegations: {FirstLine(ex.Message)}");
        }

        // 3. Microsoft Graph: Entra directory roles, Defender URBAC, GDAP relationships (when defenderClient is available)
        if (defenderClient is not null)
        {
            try
            {
                var entraAssignments = await defenderClient.ListGraphCollectionAsync("/v1.0/roleManagement/directory/roleAssignments", ct).ConfigureAwait(false);
                foreach (var ea in entraAssignments)
                {
                    var pid = TryStr(ea["principalId"]) ?? "";
                    var rid = TryStr(ea["roleDefinitionId"]) ?? "";
                    if (string.IsNullOrWhiteSpace(pid) || string.IsNullOrWhiteSpace(rid)) continue;
                    snap.EntraAssignments.Add(new EntraRoleAssignmentInfo
                    {
                        PrincipalId = pid,
                        RoleDefinitionId = rid,
                        RoleName = ResolveEntraRoleName(rid)
                    });
                    EnsurePrincipal(snap, pid, "User");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                snap.CollectionWarnings.Add($"Could not read Entra directory role assignments (needs RoleManagement.Read.Directory): {FirstLine(ex.Message)}");
            }

            try
            {
                var defAssignments = await defenderClient.ListGraphCollectionAsync("/beta/roleManagement/defender/roleAssignments", ct).ConfigureAwait(false);
                foreach (var da in defAssignments)
                {
                    var pid = TryStr(da["principalId"]) ?? "";
                    var roleName = TryStr(da["roleDefinition"]?["displayName"]) ?? TryStr(da["displayName"]) ?? TryStr(da["roleDefinitionId"]) ?? "Defender Custom Role";
                    var perms = new List<string>();
                    if (da["roleDefinition"]?["rolePermissions"] is JsonArray rps)
                    {
                        foreach (var rp in rps.OfType<JsonObject>())
                            if (rp["allowedResourceActions"] is JsonArray acts)
                                foreach (var act in acts.OfType<JsonValue>())
                                    if (act.TryGetValue<string>(out var s)) perms.Add(s);
                    }
                    var scopes = new List<string>();
                    if (da["directoryScopeIds"] is JsonArray dScopes)
                        foreach (var ds in dScopes.OfType<JsonValue>())
                            if (ds.TryGetValue<string>(out var s) && s != "/") scopes.Add(s);
                    if (string.IsNullOrWhiteSpace(pid)) continue;
                    if (perms.Any(p => p.Contains("sentinel", StringComparison.OrdinalIgnoreCase)))
                        snap.SentinelUrbacEnabled = true;
                    snap.DefenderUrbacAssignments.Add(new DefenderUrbacAssignmentInfo
                    {
                        PrincipalId = pid,
                        RoleName = roleName,
                        Permissions = perms,
                        ScopedDeviceGroups = scopes,
                        IsAllDevicesScope = scopes.Count == 0
                    });
                    EnsurePrincipal(snap, pid, "User");
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                snap.CollectionWarnings.Add($"Could not read Defender Unified RBAC assignments (beta endpoint): {FirstLine(ex.Message)}");
            }

            try
            {
                var gdaps = await defenderClient.ListGraphCollectionAsync("/v1.0/tenantRelationships/delegatedAdminRelationships", ct).ConfigureAwait(false);
                foreach (var g in gdaps)
                {
                    var id = TryStr(g["id"]) ?? "";
                    var dn = TryStr(g["displayName"]) ?? id;
                    var status = TryStr(g["status"]) ?? "active";
                    var roleIds = new List<string>();
                    var roleNames = new List<string>();
                    if (g["accessDetails"]?["unifiedRoles"] is JsonArray roles)
                    {
                        foreach (var r in roles.OfType<JsonObject>())
                        {
                            var rid = TryStr(r["roleDefinitionId"]) ?? "";
                            if (string.IsNullOrWhiteSpace(rid)) continue;
                            roleIds.Add(rid);
                            roleNames.Add(ResolveEntraRoleName(rid));
                        }
                    }
                    snap.GdapRelationships.Add(new GdapRelationshipInfo
                    {
                        RelationshipId = id,
                        DisplayName = dn,
                        Status = status,
                        RoleDefinitionIds = roleIds,
                        RoleNames = roleNames
                    });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                snap.CollectionWarnings.Add($"Could not read GDAP relationships (needs DelegatedAdminRelationship.Read.All): {FirstLine(ex.Message)}");
            }
        }
        else
        {
            snap.CollectionWarnings.Add("No Defender/Graph tenant configured (--tenant / --graph-token): Entra, Defender URBAC, and GDAP planes were not queried.");
        }

        return snap;
    }

    public static RbacExplainReport ExplainPrincipal(RbacSnapshot snapshot, string selector)
    {
        var principal = FindPrincipal(snapshot, selector);
        var principalId = principal?.PrincipalId ?? selector;
        var displayName = principal?.DisplayName ?? selector;
        var pType = principal?.PrincipalType ?? "Unknown";

        var effectiveIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { principalId };
        if (principal is not null)
            foreach (var g in principal.MemberOfGroupIds) effectiveIds.Add(g);

        var azRoles = snapshot.AzureAssignments
            .Where(a => effectiveIds.Contains(a.PrincipalId))
            .Select(a => string.IsNullOrWhiteSpace(a.RoleName) ? ResolveAzureRoleName(a.RoleDefinitionId) : a.RoleName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var entraRoles = snapshot.EntraAssignments
            .Where(a => effectiveIds.Contains(a.PrincipalId))
            .Select(a => string.IsNullOrWhiteSpace(a.RoleName) ? ResolveEntraRoleName(a.RoleDefinitionId) : a.RoleName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var defAssignments = snapshot.DefenderUrbacAssignments.Where(a => effectiveIds.Contains(a.PrincipalId)).ToList();
        var defRoles = defAssignments.Select(a => a.RoleName).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        var defPerms = defAssignments.SelectMany(a => a.Permissions).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hasScopedDevicesOnly = defAssignments.Count > 0 && defAssignments.All(a => !a.IsAllDevicesScope);
        var graphPerms = (principal?.GraphAppPermissions ?? []).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

        var isSpn = pType.Equals("ServicePrincipal", StringComparison.OrdinalIgnoreCase) || pType.Equals("ManagedIdentity", StringComparison.OrdinalIgnoreCase);
        var hasAzOwnerOrContrib = azRoles.Any(r => r.Equals("Owner", StringComparison.OrdinalIgnoreCase) || r.Equals("Contributor", StringComparison.OrdinalIgnoreCase));
        var hasSentinelContrib = hasAzOwnerOrContrib || azRoles.Any(r => r.Equals("Microsoft Sentinel Contributor", StringComparison.OrdinalIgnoreCase));
        var hasSentinelResponder = hasSentinelContrib || azRoles.Any(r => r.Equals("Microsoft Sentinel Responder", StringComparison.OrdinalIgnoreCase));
        var hasSentinelReader = hasSentinelResponder || azRoles.Any(r => r.Equals("Microsoft Sentinel Reader", StringComparison.OrdinalIgnoreCase) || r.Equals("Reader", StringComparison.OrdinalIgnoreCase));
        var hasLogAnalyticsRead = hasSentinelReader || azRoles.Any(r => r.Equals("Log Analytics Reader", StringComparison.OrdinalIgnoreCase) || r.Equals("Log Analytics Contributor", StringComparison.OrdinalIgnoreCase));
        var hasLogAnalyticsWrite = hasAzOwnerOrContrib || azRoles.Any(r => r.Equals("Log Analytics Contributor", StringComparison.OrdinalIgnoreCase) || r.Equals("Monitoring Contributor", StringComparison.OrdinalIgnoreCase));
        var hasPlaybookOp = hasSentinelContrib || azRoles.Any(r => r.Equals("Microsoft Sentinel Playbook Operator", StringComparison.OrdinalIgnoreCase) || r.Equals("Logic App Contributor", StringComparison.OrdinalIgnoreCase) || r.Equals("Logic App Operator", StringComparison.OrdinalIgnoreCase));

        var isGlobalAdmin = entraRoles.Any(r => r.Equals("Global Administrator", StringComparison.OrdinalIgnoreCase));
        var isSecAdmin = isGlobalAdmin || entraRoles.Any(r => r.Equals("Security Administrator", StringComparison.OrdinalIgnoreCase));
        var isSecOp = isSecAdmin || entraRoles.Any(r => r.Equals("Security Operator", StringComparison.OrdinalIgnoreCase));
        var isSecReader = isSecOp || entraRoles.Any(r => r.Equals("Security Reader", StringComparison.OrdinalIgnoreCase));

        bool HasUrbac(params string[] tokens) => defPerms.Any(p => tokens.Any(t => p.Contains(t, StringComparison.OrdinalIgnoreCase)));
        bool HasGraph(params string[] perms) => graphPerms.Any(p => perms.Contains(p, StringComparer.OrdinalIgnoreCase));

        var caps = new List<CapabilityCheckResult>
        {
            // 1. View Sentinel Incidents
            EvalCap("sentinel.incidents.read", "View Sentinel Incidents & Unified Queue",
                granted: [
                    .. (hasSentinelReader ? ["Azure: Microsoft Sentinel Reader+"] : Array.Empty<string>()),
                    .. (isSecReader ? ["Entra: Security Reader+"] : Array.Empty<string>()),
                    .. (HasUrbac("Incident/Read", "Incident/Manage", "Alerts/Read") ? ["Defender URBAC: Security data/Incidents (Read)"] : Array.Empty<string>()),
                    .. (HasGraph("SecurityIncident.Read.All", "SecurityIncident.ReadWrite.All") ? ["Graph: SecurityIncident.Read*.All"] : Array.Empty<string>())
                ],
                allowed: hasSentinelReader || isSecReader || HasUrbac("Incident/Read", "Incident/Manage") || HasGraph("SecurityIncident.Read.All", "SecurityIncident.ReadWrite.All"),
                partial: false,
                missing: ["Azure 'Microsoft Sentinel Reader' or Defender URBAC 'Security data (Read)' / Entra 'Security Reader'"],
                fix: "Assign 'Microsoft Sentinel Reader' on the workspace (plus Defender URBAC 'Security data (Read)' for the unified portal)."),

            // 2. Triage/Modify Incidents
            EvalCap("sentinel.incidents.write", "Triage, Assign & Close Unified Incidents",
                granted: [
                    .. (hasSentinelResponder ? ["Azure: Microsoft Sentinel Responder+"] : Array.Empty<string>()),
                    .. (isSecOp ? ["Entra: Security Operator+"] : Array.Empty<string>()),
                    .. (HasUrbac("Incident/Manage", "Alerts/Manage") ? ["Defender URBAC: Incidents (Manage)"] : Array.Empty<string>()),
                    .. (HasGraph("SecurityIncident.ReadWrite.All") ? ["Graph: SecurityIncident.ReadWrite.All"] : Array.Empty<string>())
                ],
                allowed: (hasSentinelResponder && (isSecOp || HasUrbac("Incident/Manage") || !snapshot.SentinelUrbacEnabled)) || HasGraph("SecurityIncident.ReadWrite.All"),
                partial: hasSentinelResponder && snapshot.SentinelUrbacEnabled && !isSecOp && !HasUrbac("Incident/Manage"),
                missing: snapshot.SentinelUrbacEnabled
                    ? ["Defender URBAC 'Security data / Incidents (Manage)' (or Entra 'Security Operator') alongside Azure Sentinel Responder"]
                    : ["Azure 'Microsoft Sentinel Responder' or Defender URBAC 'Incidents (Manage)'"],
                fix: "Grant Defender URBAC 'Security data / Alerts & Incidents (Manage)' and Azure 'Microsoft Sentinel Responder'."),

            // 3. Deploy Sentinel Analytic Rules & Content Hub
            EvalCap("sentinel.rules.write", "Deploy Sentinel Analytics Rules & Content Hub",
                granted: [.. (hasSentinelContrib ? ["Azure: Microsoft Sentinel Contributor+"] : Array.Empty<string>())],
                allowed: hasSentinelContrib,
                partial: false,
                missing: ["Azure 'Microsoft Sentinel Contributor' on workspace resource group"],
                fix: "Assign 'Microsoft Sentinel Contributor' at the Sentinel workspace resource group scope."),

            // 4. Manage Defender XDR Custom Detections
            EvalCap("defender.detections.write", "Manage Defender XDR Custom Detections (Graph API)",
                granted: [
                    .. (HasGraph("CustomDetection.ReadWrite.All") ? ["Graph: CustomDetection.ReadWrite.All"] : Array.Empty<string>()),
                    .. (isSecAdmin ? ["Entra: Security Administrator+"] : Array.Empty<string>()),
                    .. (HasUrbac("DetectionTuning/Manage", "CustomDetection/Manage") ? ["Defender URBAC: Detection tuning (Manage)"] : Array.Empty<string>())
                ],
                allowed: isSpn ? HasGraph("CustomDetection.ReadWrite.All") : (isSecAdmin || HasUrbac("DetectionTuning/Manage", "CustomDetection/Manage")),
                partial: !isSpn && hasSentinelContrib && !(isSecAdmin || HasUrbac("DetectionTuning/Manage", "CustomDetection/Manage")),
                missing: isSpn
                    ? ["Graph Application permission 'CustomDetection.ReadWrite.All' with admin consent (Azure Sentinel Contributor does NOT grant this)"]
                    : ["Defender URBAC 'Detection tuning (Manage)' (or Entra 'Security Administrator') + Graph 'CustomDetection.ReadWrite.All' for CLI"],
                fix: isSpn
                    ? "Grant Microsoft Graph Application permission 'CustomDetection.ReadWrite.All' with admin consent on the app registration."
                    : "Assign Defender URBAC 'Detection tuning (Manage)' (Azure Sentinel Contributor alone returns 403 on Graph custom detections)."),

            // 5. Run Sentinel Log Analytics KQL Queries
            EvalCap("sentinel.kql.read", "Query Sentinel Log Analytics Tables (KQL)",
                granted: [.. (hasLogAnalyticsRead ? ["Azure: Log Analytics / Sentinel Reader+"] : Array.Empty<string>())],
                allowed: hasLogAnalyticsRead,
                partial: false,
                missing: ["Azure 'Log Analytics Reader' or 'Microsoft Sentinel Reader'"],
                fix: "Assign 'Microsoft Sentinel Reader' (or 'Log Analytics Reader') on the workspace."),

            // 6. Run Defender Advanced Hunting
            EvalCap("defender.hunting.read", "Run Defender XDR Advanced Hunting (Device*/Email*/Identity*)",
                granted: [
                    .. (isSecReader ? ["Entra: Security Reader+"] : Array.Empty<string>()),
                    .. (HasUrbac("AdvancedHunting/Read", "Hunting/Read") ? ["Defender URBAC: Advanced hunting (Read)"] : Array.Empty<string>()),
                    .. (HasGraph("ThreatHunting.Read.All") ? ["Graph: ThreatHunting.Read.All"] : Array.Empty<string>())
                ],
                allowed: isSecReader || HasUrbac("AdvancedHunting/Read", "Hunting/Read") || HasGraph("ThreatHunting.Read.All"),
                partial: false,
                missing: isSpn ? ["Graph Application permission 'ThreatHunting.Read.All'"] : ["Defender URBAC 'Advanced hunting (Read)' or Entra 'Security Reader'"],
                fix: "Grant Defender URBAC 'Security operations / Advanced hunting (Read)' (or Graph 'ThreatHunting.Read.All' for automation)."),

            // 7. Trigger / Manage Playbooks & Automation
            EvalCap("sentinel.playbooks.run", "Trigger & Manage Sentinel Playbooks / Logic Apps",
                granted: [.. (hasPlaybookOp ? ["Azure: Playbook Operator / Logic App Contributor / Sentinel Contributor"] : Array.Empty<string>())],
                allowed: hasPlaybookOp,
                partial: false,
                missing: ["Azure 'Microsoft Sentinel Playbook Operator' or 'Logic App Contributor' on playbook resource group"],
                fix: "Assign 'Microsoft Sentinel Playbook Operator' on the playbook RG (and ensure Sentinel has 'Automation Contributor' on that RG)."),

            // 8. View Defender Vulnerability Management (MDVM)
            EvalCap("defender.mdvm.read", "View Defender Vulnerability Management (MDVM) Dashboards",
                granted: [
                    .. (isSecReader ? ["Entra: Security Reader+"] : Array.Empty<string>()),
                    .. (HasUrbac("VulnerabilityData/Read", "VulnerabilityManagement") ? ["Defender URBAC: Vulnerability management (Read)"] : Array.Empty<string>())
                ],
                allowed: (isSecReader || HasUrbac("VulnerabilityData/Read", "VulnerabilityManagement")) && !hasScopedDevicesOnly,
                partial: (isSecReader || HasUrbac("VulnerabilityData/Read", "VulnerabilityManagement")) && hasScopedDevicesOnly,
                missing: hasScopedDevicesOnly
                    ? ["Device group scope is restricted; custom URBAC roles with narrow device groups frequently render blank MDVM exposure dashboards"]
                    : ["Defender URBAC 'Vulnerability management / Vulnerability data (Read)' or Entra 'Security Reader'"],
                fix: hasScopedDevicesOnly
                    ? "Expand Defender URBAC device-group data scope (or assign an all-devices read role) if MDVM dashboards appear blank."
                    : "Assign Defender URBAC 'Vulnerability management (Read)' with appropriate device group scope."),

            // 9. Manage Defender Exclusions, Indicators & Alert Tuning
            EvalCap("defender.exclusions.write", "Manage Defender Exclusions, Indicators & Alert Tuning",
                granted: [
                    .. (isSecAdmin ? ["Entra: Security Administrator+"] : Array.Empty<string>()),
                    .. (HasUrbac("Exclusions/Manage", "Indicators/Manage", "AlertTuning/Manage", "SecuritySettings/Manage") ? ["Defender URBAC: Security settings/Exclusions (Manage)"] : Array.Empty<string>())
                ],
                allowed: isSecAdmin || HasUrbac("Exclusions/Manage", "Indicators/Manage", "AlertTuning/Manage", "SecuritySettings/Manage"),
                partial: false,
                missing: ["Defender URBAC 'Security settings / Alert tuning & Indicators (Manage)' or Entra 'Security Administrator'"],
                fix: "Assign scoped Defender URBAC 'Security operations / Security settings (Manage)' instead of global Security Administrator."),

            // 10. Manage Sentinel Data Lake / Table Plans / DCRs
            EvalCap("sentinel.datalake.write", "Manage Sentinel Table Plans (Data Lake) & DCRs",
                granted: [.. (hasLogAnalyticsWrite ? ["Azure: Log Analytics Contributor / Monitoring Contributor / Owner"] : Array.Empty<string>())],
                allowed: hasLogAnalyticsWrite,
                partial: false,
                missing: ["Azure 'Log Analytics Contributor' (for table plans) and 'Monitoring Contributor' (for DCRs)"],
                fix: "Assign 'Log Analytics Contributor' on the workspace and 'Monitoring Contributor' on the DCR resource group."),

            // 11. Onboard Sentinel to Unified Defender Portal
            EvalCap("sentinel.unified.onboard", "Onboard / Manage Primary Workspace in Defender Portal",
                granted: [
                    .. (isGlobalAdmin || isSecAdmin ? ["Entra: Global/Security Administrator"] : Array.Empty<string>()),
                    .. (hasAzOwnerOrContrib ? ["Azure: Owner/Contributor on Workspace"] : Array.Empty<string>())
                ],
                allowed: (isGlobalAdmin || isSecAdmin) && hasAzOwnerOrContrib,
                partial: (isGlobalAdmin || isSecAdmin) ^ hasAzOwnerOrContrib,
                missing: ["Requires BOTH Entra 'Global Administrator' or 'Security Administrator' AND Azure 'Owner'/'Contributor' on the Sentinel workspace"],
                fix: "Use PIM-elevated Security Administrator + Azure Owner/Contributor for initial workspace onboarding only, then step down.")
        };

        return new RbacExplainReport(
            snapshot.WorkspaceName,
            principalId,
            displayName,
            pType,
            snapshot.SentinelUrbacEnabled,
            azRoles,
            entraRoles,
            defRoles,
            graphPerms,
            caps,
            snapshot.CollectionWarnings);
    }

    public static UrbacMigrationReport CheckUrbacMigration(RbacSnapshot snapshot)
    {
        var findings = new List<UrbacMigrationFinding>();

        // 1. Lighthouse delegations + SPNs at risk under Sentinel Unified RBAC
        foreach (var lh in snapshot.LighthouseDelegations)
        {
            findings.Add(new("Error", "DR-RBAC-001", "Lighthouse", $"{lh.PrincipalDisplayName} ({lh.RoleName})",
                $"Azure Lighthouse delegation from managing tenant '{lh.ManagingTenantId}' grants '{lh.RoleName}'. Activating Sentinel in Defender Unified RBAC can break Lighthouse-delegated automation and service principals.",
                "Audit whether this Lighthouse principal runs Sentinel CI/CD or portal triage; test URBAC activation in a non-prod workspace first and maintain explicit Entra B2B/GDAP + ARM delegation."));
        }

        // 2. Service principals relying solely on Azure RBAC for Sentinel automation/CI
        var spns = snapshot.Principals.Where(p => p.PrincipalType.Equals("ServicePrincipal", StringComparison.OrdinalIgnoreCase)).ToList();
        foreach (var sp in spns)
        {
            var az = snapshot.AzureAssignments.Where(a => a.PrincipalId.Equals(sp.PrincipalId, StringComparison.OrdinalIgnoreCase)).ToList();
            if (az.Any(a => a.RoleName.Contains("Sentinel", StringComparison.OrdinalIgnoreCase)) &&
                !sp.GraphAppPermissions.Contains("CustomDetection.Read.All", StringComparer.OrdinalIgnoreCase) &&
                !sp.GraphAppPermissions.Contains("CustomDetection.ReadWrite.All", StringComparer.OrdinalIgnoreCase))
            {
                findings.Add(new("Warning", "DR-RBAC-002", "ServicePrincipal", sp.DisplayName,
                    $"Service principal holds Azure Sentinel role(s) ({string.Join(", ", az.Select(a => a.RoleName).Distinct())}) but no Microsoft Graph CustomDetection.* permission. Defender XDR custom detections and Graph-based Defender workflows will return 403.",
                    "Grant least-privilege Graph permissions (CustomDetection.Read.All or CustomDetection.ReadWrite.All) only if this SPN manages Defender XDR detections."));
            }
        }

        // 3. Broad GDAP relationships
        foreach (var g in snapshot.GdapRelationships.Where(x => x.Status.Equals("active", StringComparison.OrdinalIgnoreCase)))
        {
            var broad = g.RoleNames.Where(r =>
                r.Equals("Global Administrator", StringComparison.OrdinalIgnoreCase) ||
                r.Equals("Security Administrator", StringComparison.OrdinalIgnoreCase) ||
                r.Equals("Directory Readers", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (broad.Count > 0)
            {
                findings.Add(new("Warning", "DR-RBAC-003", "GDAP", g.DisplayName,
                    $"Active GDAP relationship grants broad Entra role(s): {string.Join(", ", broad)}. This exposes tenant directory/PII metadata beyond SIEM monitoring and conflicts with least-privilege URBAC goals.",
                    "Replace broad GDAP Global/Security Administrator roles with scoped Defender URBAC + minimal GDAP Security Operator/Reader roles where supported."));
            }
        }

        // 4. Dual-plane split: users with Azure Sentinel Responder/Contributor but zero Entra/Defender URBAC roles
        foreach (var u in snapshot.Principals.Where(p => p.PrincipalType.Equals("User", StringComparison.OrdinalIgnoreCase)))
        {
            var hasSentinelAz = snapshot.AzureAssignments.Any(a => a.PrincipalId.Equals(u.PrincipalId, StringComparison.OrdinalIgnoreCase) && a.RoleName.Contains("Sentinel", StringComparison.OrdinalIgnoreCase));
            var hasEntraSec = snapshot.EntraAssignments.Any(a => a.PrincipalId.Equals(u.PrincipalId, StringComparison.OrdinalIgnoreCase));
            var hasUrbac = snapshot.DefenderUrbacAssignments.Any(a => a.PrincipalId.Equals(u.PrincipalId, StringComparison.OrdinalIgnoreCase));
            if (hasSentinelAz && !hasEntraSec && !hasUrbac)
            {
                findings.Add(new("Warning", "DR-RBAC-004", "DualPlane", u.DisplayName,
                    "Has Azure Sentinel RBAC role(s) but no Entra Security role and no Defender Unified RBAC assignment. In the unified Defender portal, Defender XDR incident evidence, Advanced Hunting, and MDVM blades will be blank or 403.",
                    "Assign matching Defender Unified RBAC role (e.g. Security data Read/Manage + Advanced hunting Read) before cutover."));
            }
        }

        // 5. Missing Sentinel Automation Contributor on workspace/RG
        var hasAutoContrib = snapshot.AzureAssignments.Any(a =>
            a.RoleDefinitionId.Equals(DoctorService.AutomationContributorRoleId, StringComparison.OrdinalIgnoreCase) ||
            a.RoleName.Equals("Microsoft Sentinel Automation Contributor", StringComparison.OrdinalIgnoreCase));
        if (!hasAutoContrib && snapshot.AzureAssignments.Count > 0)
        {
            findings.Add(new("Warning", "DR-RBAC-005", "PlaybookRBAC", snapshot.WorkspaceName,
                "No 'Microsoft Sentinel Automation Contributor' assignment was observed in scope; automation rules will fail to trigger Logic App playbooks.",
                "Grant 'Microsoft Sentinel Automation Contributor' to the Azure Security Insights app on playbook resource groups."));
        }

        // 6. Narrow device group scopes causing blank MDVM views
        foreach (var da in snapshot.DefenderUrbacAssignments.Where(d => !d.IsAllDevicesScope && d.ScopedDeviceGroups.Count > 0))
        {
            findings.Add(new("Info", "DR-RBAC-006", "DefenderURBAC", da.RoleName,
                $"URBAC assignment for '{da.PrincipalId}' is restricted to {da.ScopedDeviceGroups.Count} device group(s) ({string.Join(", ", da.ScopedDeviceGroups.Take(3))}). Analysts may see empty MDVM or tenant-wide Defender dashboards.",
                "Confirm restricted device-group scope is intentional; otherwise broaden scope or separate MDVM read permissions."));
        }

        return new UrbacMigrationReport(snapshot.WorkspaceName, DateTimeOffset.UtcNow, snapshot.SentinelUrbacEnabled, findings, snapshot.CollectionWarnings);
    }

    public static List<RbacPersonaBlueprint> GetPersonaBlueprints() =>
    [
        new("tier1", "SOC Tier 1 Analyst (Triage)",
            "Reads unified incident queue, runs KQL & Advanced Hunting, triages/comments/assigns incidents without changing rules or exclusions.",
            ["Microsoft Sentinel Responder"],
            ["SecurityData/Alerts/Manage", "SecurityData/Incidents/Manage", "SecurityOperations/AdvancedHunting/Read"],
            [],
            [],
            "Zero Entra directory admin roles required. Add 'Microsoft Sentinel Playbook Operator' on approved triage playbook RGs only."),

        new("tier2", "SOC Tier 2 / Incident Responder",
            "Full incident investigation, manual playbook execution, live response / device isolation approval, and MDVM visibility.",
            ["Microsoft Sentinel Responder", "Microsoft Sentinel Playbook Operator"],
            ["SecurityData/Incidents/Manage", "SecurityOperations/AdvancedHunting/Read", "SecurityOperations/Response/Manage", "VulnerabilityManagement/VulnerabilityData/Read"],
            [],
            [],
            "Use PIM for high-impact containment actions; never grant permanent Global/Security Administrator."),

        new("detection-engineer", "Detection Engineer (Sentinel + Defender XDR)",
            "Authors and deploys Sentinel analytics rules, watchlists, parsers, and Defender XDR custom detections via GitOps.",
            ["Microsoft Sentinel Contributor", "Log Analytics Reader"],
            ["SecurityOperations/DetectionTuning/Manage", "SecurityOperations/AdvancedHunting/Read"],
            [],
            ["CustomDetection.ReadWrite.All (via CI SPN, not personal account)"],
            "Keep production writes behind CI/CD (drover apply --plan-in) rather than standing portal write access."),

        new("hunter", "Threat Hunter (Read-Only)",
            "Runs Log Analytics, Sentinel Data Lake, and Defender Advanced Hunting queries without modifying rules or closing incidents.",
            ["Microsoft Sentinel Reader", "Log Analytics Reader"],
            ["SecurityOperations/AdvancedHunting/Read", "SecurityData/Incidents/Read"],
            [],
            [],
            "Strictly read-only across both Azure RBAC and Defender URBAC."),

        new("mssp-readonly", "MSSP Cross-Tenant Read-Only Analyst",
            "Monitors customer Sentinel & Defender XDR queues with least-privilege GDAP + Lighthouse boundaries.",
            ["Microsoft Sentinel Reader (via Azure Lighthouse)"],
            ["SecurityData/Incidents/Read", "SecurityOperations/AdvancedHunting/Read (via MTO / Entra B2B)"],
            ["Security Reader (only if URBAC/MTO not yet active)"],
            [],
            "Avoid GDAP Global Administrator or Directory Readers where Defender URBAC + MTO can satisfy visibility."),

        new("ci-spn", "Drover CI/CD Deployment Service Principal",
            "Automated GitOps pipeline identity for Sentinel ARM + Defender XDR Graph custom detections.",
            ["Microsoft Sentinel Contributor (on workspace RG)", "Log Analytics Reader"],
            [],
            [],
            ["CustomDetection.ReadWrite.All (Application, admin consent)"],
            "Use workload identity federation (OIDC) instead of client secrets. Never assign User Access Administrator or Owner.")
    ];

    public static string RenderExplainMarkdown(RbacExplainReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Cross-Plane RBAC Explanation: `{r.DisplayName}` ({r.PrincipalType})");
        sb.AppendLine();
        sb.AppendLine($"- **Workspace:** `{r.WorkspaceName}` | **Sentinel URBAC enabled:** {r.SentinelUrbacEnabled}");
        sb.AppendLine($"- **Azure RBAC:** {(r.AzureRoles.Count == 0 ? "none" : string.Join(", ", r.AzureRoles))}");
        sb.AppendLine($"- **Entra Roles:** {(r.EntraRoles.Count == 0 ? "none" : string.Join(", ", r.EntraRoles))}");
        sb.AppendLine($"- **Defender URBAC:** {(r.DefenderUrbacRoles.Count == 0 ? "none" : string.Join(", ", r.DefenderUrbacRoles))}");
        sb.AppendLine($"- **Graph App Permissions:** {(r.GraphAppPermissions.Count == 0 ? "none" : string.Join(", ", r.GraphAppPermissions))}");
        sb.AppendLine();
        sb.AppendLine("| Capability | Status | Granted By | Missing / Fix |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var c in r.Capabilities)
        {
            var detail = c.Status == "Allowed" ? c.Explanation : $"{string.Join("; ", c.MissingRequirements)} — {c.RecommendedFix}";
            sb.AppendLine($"| {Md(c.CapabilityName)} | **{c.Status}** | {Md(string.Join(", ", c.GrantedBy))} | {Md(detail)} |");
        }
        return sb.ToString();
    }

    public static string RenderUrbacMarkdown(UrbacMigrationReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Unified RBAC Pre-Migration Audit: `{r.WorkspaceName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Safe to activate Sentinel URBAC:** {(r.SafeToActivateUrbac ? "YES (no blocking errors)" : $"NO ({r.ErrorCount} blocking error(s))")}");
        sb.AppendLine();
        sb.AppendLine("| Severity | Code | Plane | Subject | Detail | Fix |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var f in r.Findings)
            sb.AppendLine($"| {f.Severity} | `{f.Code}` | {Md(f.Plane)} | {Md(f.Subject)} | {Md(f.Message)} | {Md(f.Fix)} |");
        return sb.ToString();
    }

    private static CapabilityCheckResult EvalCap(string id, string name, string[] granted, bool allowed, bool partial, string[] missing, string fix)
    {
        var status = allowed ? "Allowed" : partial ? "Partial" : "Denied";
        var explanation = status switch
        {
            "Allowed" => $"Granted via {string.Join(", ", granted)}.",
            "Partial" => $"Partially granted ({string.Join(", ", granted)}), but missing cross-plane role: {string.Join("; ", missing)}.",
            _ => $"Denied: missing {string.Join("; ", missing)}."
        };
        return new CapabilityCheckResult(id, name, status, [.. granted], allowed ? [] : [.. missing], explanation, allowed ? null : fix);
    }

    private static RbacPrincipal? FindPrincipal(RbacSnapshot snapshot, string selector) =>
        snapshot.Principals.FirstOrDefault(p =>
            p.PrincipalId.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
            p.DisplayName.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(p.UserPrincipalName, selector, StringComparison.OrdinalIgnoreCase));

    private static void EnsurePrincipal(RbacSnapshot snap, string id, string type, string? displayName = null)
    {
        if (snap.Principals.Any(p => p.PrincipalId.Equals(id, StringComparison.OrdinalIgnoreCase))) return;
        snap.Principals.Add(new RbacPrincipal { PrincipalId = id, DisplayName = displayName ?? id, PrincipalType = string.IsNullOrWhiteSpace(type) ? "User" : type });
    }

    internal static string ResolveAzureRoleName(string roleDefIdOrName) =>
        BuiltInAzureRoles.TryGetValue(Leaf(roleDefIdOrName), out var name) ? name : roleDefIdOrName;

    internal static string ResolveEntraRoleName(string roleDefIdOrName) =>
        BuiltInEntraRoles.TryGetValue(Leaf(roleDefIdOrName), out var name) ? name : roleDefIdOrName;

    private static string? TryStr(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static string Leaf(string? id) => string.IsNullOrWhiteSpace(id) ? "" : id.TrimEnd('/').Split('/')[^1];
    private static string FirstLine(string s) { var i = s.IndexOfAny(['\r', '\n']); return i < 0 ? s : s[..i]; }
    private static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
}
