namespace Drover.Core.Models;

/// <summary>Cross-plane RBAC snapshot (collected live from ARM + Graph or loaded from an offline JSON snapshot).</summary>
public sealed class RbacSnapshot
{
    public string WorkspaceName { get; set; } = "";
    public string TenantId { get; set; } = "";
    public bool SentinelUrbacEnabled { get; set; }
    public List<RbacPrincipal> Principals { get; set; } = [];
    public List<AzureRoleAssignmentInfo> AzureAssignments { get; set; } = [];
    public List<EntraRoleAssignmentInfo> EntraAssignments { get; set; } = [];
    public List<DefenderUrbacAssignmentInfo> DefenderUrbacAssignments { get; set; } = [];
    public List<LighthouseDelegationInfo> LighthouseDelegations { get; set; } = [];
    public List<GdapRelationshipInfo> GdapRelationships { get; set; } = [];
    public List<string> CollectionWarnings { get; set; } = [];
}

public sealed class RbacPrincipal
{
    public string PrincipalId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string? UserPrincipalName { get; set; }
    /// <summary>User, ServicePrincipal, ManagedIdentity, or Group.</summary>
    public string PrincipalType { get; set; } = "User";
    public List<string> MemberOfGroupIds { get; set; } = [];
    public List<string> GraphAppPermissions { get; set; } = [];
}

public sealed class AzureRoleAssignmentInfo
{
    public string PrincipalId { get; set; } = "";
    public string PrincipalType { get; set; } = "";
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public string Scope { get; set; } = "";
    public bool IsLighthouseDelegated { get; set; }
}

public sealed class EntraRoleAssignmentInfo
{
    public string PrincipalId { get; set; } = "";
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
}

public sealed class DefenderUrbacAssignmentInfo
{
    public string PrincipalId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public List<string> Permissions { get; set; } = [];
    public List<string> ScopedDeviceGroups { get; set; } = [];
    public bool IsAllDevicesScope { get; set; } = true;
}

public sealed class LighthouseDelegationInfo
{
    public string AssignmentId { get; set; } = "";
    public string ManagingTenantId { get; set; } = "";
    public string PrincipalId { get; set; } = "";
    public string PrincipalDisplayName { get; set; } = "";
    public string RoleDefinitionId { get; set; } = "";
    public string RoleName { get; set; } = "";
    public string Scope { get; set; } = "";
}

public sealed class GdapRelationshipInfo
{
    public string RelationshipId { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Status { get; set; } = "active";
    public List<string> RoleDefinitionIds { get; set; } = [];
    public List<string> RoleNames { get; set; } = [];
}

public sealed record CapabilityCheckResult(
    string CapabilityId,
    string CapabilityName,
    string Status,
    List<string> GrantedBy,
    List<string> MissingRequirements,
    string Explanation,
    string? RecommendedFix = null);

public sealed record RbacExplainReport(
    string WorkspaceName,
    string PrincipalId,
    string DisplayName,
    string PrincipalType,
    bool SentinelUrbacEnabled,
    List<string> AzureRoles,
    List<string> EntraRoles,
    List<string> DefenderUrbacRoles,
    List<string> GraphAppPermissions,
    List<CapabilityCheckResult> Capabilities,
    List<string> Warnings)
{
    public int AllowedCount => Capabilities.Count(c => c.Status == "Allowed");
    public int PartialCount => Capabilities.Count(c => c.Status == "Partial");
    public int DeniedCount => Capabilities.Count(c => c.Status == "Denied");
}

public sealed record UrbacMigrationFinding(
    string Severity,
    string Code,
    string Plane,
    string Subject,
    string Message,
    string Fix);

public sealed record UrbacMigrationReport(
    string WorkspaceName,
    DateTimeOffset GeneratedAt,
    bool SentinelUrbacEnabled,
    List<UrbacMigrationFinding> Findings,
    List<string> Warnings)
{
    public int ErrorCount => Findings.Count(f => f.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase));
    public int WarningCount => Findings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
    public bool SafeToActivateUrbac => ErrorCount == 0;
}

public sealed record RbacPersonaBlueprint(
    string Id,
    string Name,
    string Description,
    List<string> AzureRbacRoles,
    List<string> DefenderUrbacPermissions,
    List<string> EntraRoles,
    List<string> GraphPermissions,
    string Notes);
