namespace Drover.Core.Models;

public sealed class WatchlistMetadataInfo
{
    public string Alias { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Description { get; set; } = "";
    public string Provider { get; set; } = ""; public string ItemsSearchKey { get; set; } = ""; public string ProvisioningState { get; set; } = "";
    public string? Etag { get; set; } public List<string> Labels { get; set; } = [];
}

public sealed class WorkspaceSchemaCache { public string WorkspaceName { get; set; } = ""; public string? WorkspaceId { get; set; } public DateTimeOffset ExportedAt { get; set; } = DateTimeOffset.UtcNow; public List<TableSchemaDefinition> Tables { get; set; } = []; }
public sealed class TableSchemaDefinition { public string Name { get; set; } = ""; public List<ColumnSchemaDefinition> Columns { get; set; } = []; }
public sealed class ColumnSchemaDefinition { public string Name { get; set; } = ""; public string Type { get; set; } = "string"; }

public sealed record QueryTestResult(bool Succeeded, string Query, int RowCount, TimeSpan Duration, string? ErrorMessage = null);
public sealed record RbacPreflightCheck(string Scope, string RequiredAction, bool Allowed, string Description);
public sealed class RbacPreflightResult { public string WorkspaceName { get; set; } = ""; public List<RbacPreflightCheck> Checks { get; set; } = []; public bool AllAllowed => Checks.All(c => c.Allowed); public string? Warning { get; set; } }

public sealed class DroverStateManifest
{
    private List<TrackedResourceEntry> _resources = [];
    private Dictionary<string, string> _threatIntelIds = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, List<string>> _threatIntelFeeds = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, ThreatIntelUploadCheckpoint> _uploadCheckpoints = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, List<string>> _exchangeBlockedEntries = new(StringComparer.OrdinalIgnoreCase);

    public string ApiVersion { get; set; } = "drover-state/v1"; public string WorkspaceKey { get; set; } = ""; public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? DefenderTenantKey { get; set; }
    public List<TrackedResourceEntry> Resources { get => _resources; set => _resources = value ?? []; }
    /// <summary>Pattern to STIX ID, for indicators whose feed supplied its own ID. A revocation must reuse it to reach the original.</summary>
    public Dictionary<string, string> ThreatIntelIds { get => _threatIntelIds; set => _threatIntelIds = value is null ? new(StringComparer.OrdinalIgnoreCase) : new(value, StringComparer.OrdinalIgnoreCase); }
    public Dictionary<string, List<string>> ThreatIntelFeeds { get => _threatIntelFeeds; set => _threatIntelFeeds = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public Dictionary<string, ThreatIntelUploadCheckpoint> UploadCheckpoints { get => _uploadCheckpoints; set => _uploadCheckpoints = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public Dictionary<string, List<string>> ExchangeBlockedEntries { get => _exchangeBlockedEntries; set => _exchangeBlockedEntries = DroverInternal.EnsureOrdinalIgnoreCase(value); }
}

public sealed class TrackedResourceEntry { public string ResourceType { get; set; } = ""; public string ResourceId { get; set; } = ""; public string DisplayName { get; set; } = ""; public string? LogicalKey { get; set; } public string? SourcePath { get; set; } public string? ContentHash { get; set; } public DateTimeOffset LastAppliedAt { get; set; } = DateTimeOffset.UtcNow; }
public sealed class ThreatIntelUploadCheckpoint { public string FeedKey { get; set; } = ""; public int LastCompletedBatchIndex { get; set; } = -1; public int UploadedCount { get; set; } public int TotalCount { get; set; } public string? ContentHash { get; set; } public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow; }
public sealed class SignedPlanArtifact { public string Version { get; set; } = "drover-plan/v1"; public string BundleName { get; set; } = "";
    /// <summary>Fingerprint of the content the plan was made for (<see cref="Services.BundleDigest"/>).</summary>
    public string? ContentSha256 { get; set; }
    public string? WorkspaceKey { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? DefenderTenantKey { get; set; }
    public string PayloadSha256 { get; set; } = ""; public string? HmacSignature { get; set; } public DeploymentPlan Plan { get; set; } = new(); }
