namespace Drover.Core.Models;

/// <summary>Normalised exclusion, indicator, ASR rule, TABL entry, or alert-tuning override from any Microsoft Defender / Intune portal.</summary>
public sealed class DefenderExclusionEntry
{
    public string Id { get; set; } = "";
    /// <summary>MDE-AV, MDE-ASR, MDE-Indicator, MDO-TABL, MDI-Exclusion, AlertTuning.</summary>
    public string Source { get; set; } = "MDE-AV";
    /// <summary>Path, Extension, Process, IpAddress, Domain, Url, FileHash, AsrRule, AlertRule.</summary>
    public string Category { get; set; } = "Path";
    public string Value { get; set; } = "";
    public string PolicyName { get; set; } = "";
    /// <summary>Allow, Exclude, Audit, Disabled, Block, Suppress.</summary>
    public string Action { get; set; } = "Exclude";
    public string? Owner { get; set; }
    public string? Ticket { get; set; }
    public string? Justification { get; set; }
    public DateTimeOffset? CreatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }
    public string? Scope { get; set; }
}

public sealed class DefenderExclusionSnapshot
{
    public string TenantId { get; set; } = "";
    public DateTimeOffset CollectedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<DefenderExclusionEntry> Entries { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}

public sealed record ExclusionRiskFinding(
    string Severity,
    string Code,
    string Source,
    string Value,
    string PolicyName,
    string Message,
    string Fix);

public sealed record ExclusionDriftItem(
    string Kind,
    string Source,
    string Category,
    string Value,
    string Detail);

public sealed record DefenderExclusionAuditReport(
    string TenantId,
    DateTimeOffset GeneratedAt,
    int TotalEntries,
    Dictionary<string, int> CountsBySource,
    List<ExclusionRiskFinding> Findings,
    List<ExclusionDriftItem> DriftItems,
    List<DefenderExclusionEntry> Entries,
    List<string> Warnings)
{
    public int CriticalOrErrorCount => Findings.Count(f => f.Severity is "Critical" or "Error");
    public int WarningCount => Findings.Count(f => f.Severity == "Warning");
    public bool HasDrift => DriftItems.Count > 0;
}

// ---------------- Automatic Attack Disruption ----------------

public sealed class DisruptionAsset
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>DomainController, EntraConnect, Pki, Hypervisor, BackupServer, Database, Workstation, Server.</summary>
    public string Role { get; set; } = "Server";
    /// <summary>VeryHigh, High, Normal, Low.</summary>
    public string Criticality { get; set; } = "Normal";
    public List<string> Tags { get; set; } = [];
    public bool ExcludedFromIsolation { get; set; }
}

public sealed class DisruptionIdentity
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string? UserPrincipalName { get; set; }
    /// <summary>BreakGlass, Executive, ServiceAccount, ServicePrincipal, Admin, StandardUser.</summary>
    public string Kind { get; set; } = "StandardUser";
    public bool IsPrivileged { get; set; }
    public bool ExcludedFromDisruption { get; set; }
    public bool UsesLegacyOrInteractiveAuth { get; set; }
}

public sealed class DisruptionPostureSnapshot
{
    public string TenantId { get; set; } = "";
    public bool AutomaticAttackDisruptionEnabled { get; set; }
    public List<DisruptionAsset> Assets { get; set; } = [];
    public List<DisruptionIdentity> Identities { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}

public sealed record DisruptionFinding(
    string Severity,
    string Code,
    string Category,
    string Subject,
    string Message,
    string Fix);

public sealed record DisruptionReadinessReport(
    string TenantId,
    DateTimeOffset GeneratedAt,
    bool AutomaticAttackDisruptionEnabled,
    int ReadinessScore,
    string Status,
    int BreakGlassProtectedCount,
    int Tier0AssetCount,
    int Tier0ProtectedCount,
    int VipCount,
    int RiskyServiceIdentityCount,
    List<DisruptionFinding> Findings,
    List<string> RollbackChecklist,
    List<string> Warnings)
{
    public int ErrorCount => Findings.Count(f => f.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase));
    public int WarningCount => Findings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
    public bool SafeToEnable => ErrorCount == 0 && ReadinessScore >= 75;
}
