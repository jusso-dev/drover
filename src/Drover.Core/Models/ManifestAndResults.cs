namespace Drover.Core.Models;

public sealed class DroverManifest
{
    public string ApiVersion { get; set; } = "drover/v1"; public string Name { get; set; } = "sentinel-content-bundle"; public string? Description { get; set; }
    public ManifestWorkspaceConfig? Workspace { get; set; } public List<WorkspaceTargetConfig> Targets { get; set; } = []; public ManifestDefaults Defaults { get; set; } = new();
    public List<ContentHubSolutionSpec> ContentHub { get; set; } = []; public List<string> AnalyticRules { get; set; } = [];
    public List<SigmaSourceConfig> Sigma { get; set; } = []; public List<YaraSourceConfig> Yara { get; set; } = [];
    public List<string> HuntingQueries { get; set; } = []; public List<ThreatIntelSourceConfig> ThreatIntel { get; set; } = [];
    public List<WatchlistSourceConfig> Watchlists { get; set; } = []; public List<string> AutomationRules { get; set; } = [];
    public List<string> Workbooks { get; set; } = []; public List<string> Parsers { get; set; } = [];
    /// <summary>Optional Exchange Online tenant configuration for blocking sender domains/addresses via Tenant Allow/Block List.</summary>
    public ManifestExchangeConfig? Exchange { get; set; }
    /// <summary>Optional Exchange Online domain/sender block list files (TXT, CSV, YAML, JSON, or STIX).</summary>
    public List<ExchangeBlockSourceConfig> ExchangeBlockedDomains { get; set; } = [];
    /// <summary>Overlay files (tuning that survives vendor upgrades), applied to analytic rules at load time.</summary>
    public List<string> Overlays { get; set; } = [];
    /// <summary>Rule-id skip lists (e.g. written by <c>drover lint --upstream</c>); matching rules are dropped from the bundle with a warning.</summary>
    public List<string> SkipLists { get; set; } = [];
}

public sealed class WorkspaceTargetConfig
{
    public string Name { get; set; } = ""; public string SubscriptionId { get; set; } = ""; public string ResourceGroupName { get; set; } = "";
    public string WorkspaceName { get; set; } = ""; public string? Location { get; set; } public string? Cloud { get; set; } public string? TenantId { get; set; }
    public bool Canary { get; set; } public List<string> Tags { get; set; } = []; public WorkspaceOverlayConfig? Overlays { get; set; }
}

public sealed class WorkspaceOverlayConfig
{
    public string? SigmaProfile { get; set; } public bool? EnableRules { get; set; } public string? SeverityOverride { get; set; }
    public Dictionary<string, string> RuleSeverityOverrides { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, bool> RuleEnableOverrides { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> WatchlistPathOverrides { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> ExcludeRules { get; set; } = [];
    /// <summary>Per-workspace overlay files, applied after the manifest's own overlays (keys must not collide).</summary>
    public List<string> Overlays { get; set; } = [];
}

public sealed class ManifestWorkspaceConfig { public string? SubscriptionId { get; set; } public string? ResourceGroupName { get; set; } public string? WorkspaceName { get; set; } public string? Location { get; set; } public string? Cloud { get; set; } }

public sealed class ManifestDefaults
{
    public string SigmaProfile { get; set; } = "SentinelNative"; public string YaraTargetMode { get; set; } = "DefenderXDR"; public bool EnableImportedRules { get; set; } = true;
    public string QueryFrequency { get; set; } = "PT1H"; public string QueryPeriod { get; set; } = "PT1H";
    public string ThreatIntelSource { get; set; } = "Drover"; public string ThreatIntelTlp { get; set; } = "TLP:AMBER";
    public int ThreatIntelConfidence { get; set; } = 75; public int ThreatIntelValidDays { get; set; } = 90; public int MaxConcurrency { get; set; } = 4;
}

public sealed class SigmaSourceConfig
{
    public string Path { get; set; } = ""; public string? Profile { get; set; } public string? MappingFile { get; set; } public bool? Enabled { get; set; }
    public string? QueryFrequency { get; set; } public string? QueryPeriod { get; set; } public string? NamePrefix { get; set; }
}

public sealed class YaraSourceConfig
{
    public string Path { get; set; } = ""; public string? TargetMode { get; set; } public string OutputKind { get; set; } = "AnalyticRule";
    public bool ExtractThreatIntel { get; set; } public bool? Enabled { get; set; } public string? QueryFrequency { get; set; } public string? QueryPeriod { get; set; } public string? NamePrefix { get; set; }
}

public sealed class ThreatIntelSourceConfig
{
    public string Type { get; set; } = "File"; public string Path { get; set; } = ""; public string Format { get; set; } = "Auto"; public string? FeedName { get; set; }
    public string? CollectionUrl { get; set; } public string? UsernameEnv { get; set; } public string? PasswordEnv { get; set; } public string? ApiKeyEnv { get; set; } public string? ApiKeyHeader { get; set; }
    public DateTimeOffset? AddedAfter { get; set; } public int MaxObjects { get; set; } = 10000; public bool SyncRevocations { get; set; }
    public string? Source { get; set; } public string? TlpLevel { get; set; } public int? Confidence { get; set; } public int? ValidDays { get; set; } public List<string> Labels { get; set; } = [];
}

public sealed class WatchlistSourceConfig
{
    public string Path { get; set; } = ""; public string Alias { get; set; } = ""; public string? DisplayName { get; set; } public string? Description { get; set; }
    public string ItemsSearchKey { get; set; } = ""; public string? Provider { get; set; } public List<string> Labels { get; set; } = [];
}

public sealed class DroverBundle
{
    public string Name { get; set; } = "drover-bundle"; public List<ContentHubSolutionSpec> ContentHubSolutions { get; set; } = [];
    public List<AnalyticRuleDefinition> AnalyticRules { get; set; } = []; public List<HuntingQueryDefinition> HuntingQueries { get; set; } = [];
    public List<ThreatIntelIndicator> ThreatIntelIndicators { get; set; } = []; public List<WatchlistDefinition> Watchlists { get; set; } = [];
    public List<AutomationRuleDefinition> AutomationRules { get; set; } = []; public List<WorkbookDefinition> Workbooks { get; set; } = [];
    public List<KqlParserDefinition> Parsers { get; set; } = []; public List<ExchangeBlockEntry> ExchangeBlockedDomains { get; set; } = []; public List<string> LoadWarnings { get; set; } = [];
    /// <summary>What overlays did to which rules (shown in plans).</summary>
    public List<Drover.Core.Services.OverlayApplication> OverlayResults { get; set; } = [];
    /// <summary>The merged overlay files the bundle was loaded with (absorb and adopt strip them from live queries).</summary>
    public RuleOverlayFile? Overlays { get; set; }
}

public enum ValidationSeverity { Info, Warning, Error }
public sealed record ValidationIssue(ValidationSeverity Severity, string Code, string ResourceType, string ResourceName, string Message, string? SourcePath = null);
public sealed class ValidationReport
{
    public List<ValidationIssue> Issues { get; set; } = [];
    public int ErrorCount => Issues.Count(i => i.Severity == ValidationSeverity.Error);
    public int WarningCount => Issues.Count(i => i.Severity == ValidationSeverity.Warning);
    public bool IsValid => ErrorCount == 0;
}

public enum PlanOperation { Create, Update, Replace, Delete, Unchanged, Upload, Skip }
public sealed record FieldDiff(string Field, string? Before, string? After, string? UnifiedDiff = null);
public sealed record PlanItem(string ResourceType, string ResourceId, string DisplayName, PlanOperation Operation, string Reason, string? SourcePath = null, List<FieldDiff>? Changes = null);
public sealed class DeploymentPlan
{
    public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow; public string? WorkspaceName { get; set; } public bool OfflineMode { get; set; }
    public List<PlanItem> Items { get; set; } = []; public ValidationReport Validation { get; set; } = new();
    public int CreateCount => Items.Count(i => i.Operation == PlanOperation.Create);
    public int UpdateCount => Items.Count(i => i.Operation == PlanOperation.Update);
    public int ReplaceCount => Items.Count(i => i.Operation == PlanOperation.Replace);
    public int DeleteCount => Items.Count(i => i.Operation == PlanOperation.Delete);
    public int UploadCount => Items.Count(i => i.Operation == PlanOperation.Upload);
    public int UnchangedCount => Items.Count(i => i.Operation == PlanOperation.Unchanged);
    public int TotalChangeCount => Items.Count(i => i.Operation is PlanOperation.Create or PlanOperation.Update or PlanOperation.Replace or PlanOperation.Delete or PlanOperation.Upload);
    public bool HasDestructiveChanges => DeleteCount > 0 || ReplaceCount > 0;
}

public sealed record ItemDeploymentResult(string ResourceType, string ResourceId, string DisplayName, bool Succeeded, string Action, string? Message = null, TimeSpan Duration = default);
public sealed class DeploymentSummary
{
    public bool DryRun { get; set; } public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow; public DateTimeOffset CompletedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<ItemDeploymentResult> Results { get; set; } = [];
    public int SucceededCount => Results.Count(r => r.Succeeded); public int FailedCount => Results.Count(r => !r.Succeeded); public bool AllSucceeded => Results.All(r => r.Succeeded);
}
