using System.Text.Json.Nodes;

namespace Drover.Core.Models;

public sealed class WatchlistMetadataInfo
{
    public string Alias { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public string ItemsSearchKey { get; set; } = string.Empty;
    public string ProvisioningState { get; set; } = string.Empty;
    public string? Etag { get; set; }
    public List<string> Labels { get; set; } = [];
}

public sealed class WorkspaceSchemaCache
{
    public string WorkspaceName { get; set; } = string.Empty;
    public string? WorkspaceId { get; set; }
    public DateTimeOffset ExportedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<TableSchemaDefinition> Tables { get; set; } = [];
}

public sealed class TableSchemaDefinition
{
    public string Name { get; set; } = string.Empty;
    public List<ColumnSchemaDefinition> Columns { get; set; } = [];
}

public sealed class ColumnSchemaDefinition
{
    public string Name { get; set; } = string.Empty;
    public string Type { get; set; } = "string";
}

public sealed record QueryTestResult(
    bool Succeeded,
    string Query,
    int RowCount,
    TimeSpan Duration,
    string? ErrorMessage = null);

public sealed record RbacPreflightCheck(
    string Scope,
    string RequiredAction,
    bool Allowed,
    string Description);

public sealed class RbacPreflightResult
{
    public string WorkspaceName { get; set; } = string.Empty;
    public List<RbacPreflightCheck> Checks { get; set; } = [];
    public bool AllAllowed => Checks.All(c => c.Allowed);
    public string? Warning { get; set; }
}

public sealed class DroverStateManifest
{
    public string ApiVersion { get; set; } = "drover-state/v1";
    public string WorkspaceKey { get; set; } = string.Empty;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<TrackedResourceEntry> Resources { get; set; } = [];
    public Dictionary<string, List<string>> ThreatIntelFeeds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, ThreatIntelUploadCheckpoint> UploadCheckpoints { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class TrackedResourceEntry
{
    public string ResourceType { get; set; } = string.Empty;
    public string ResourceId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string? LogicalKey { get; set; }
    public string? SourcePath { get; set; }
    public string? ContentHash { get; set; }
    public DateTimeOffset LastAppliedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class ThreatIntelUploadCheckpoint
{
    public string FeedKey { get; set; } = string.Empty;
    public int LastCompletedBatchIndex { get; set; } = -1;
    public int UploadedCount { get; set; }
    public int TotalCount { get; set; }
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class SignedPlanArtifact
{
    public string Version { get; set; } = "drover-plan/v1";
    public string BundleName { get; set; } = string.Empty;
    public string? WorkspaceKey { get; set; }
    public string PayloadSha256 { get; set; } = string.Empty;
    public string? HmacSignature { get; set; }
    public DeploymentPlan Plan { get; set; } = new();
}
