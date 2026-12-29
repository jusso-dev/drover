namespace Drover.Core.Models;

public sealed class DroverManifest
{
    private List<WorkspaceTargetConfig> _targets = [];
    private ManifestDefaults _defaults = new();
    private List<ContentHubSolutionSpec> _contentHub = [];
    private List<string> _analyticRules = [], _defenderDetections = [], _huntingQueries = [], _automationRules = [], _workbooks = [], _parsers = [], _overlays = [], _skipLists = [];
    private List<SigmaSourceConfig> _sigma = [];
    private List<YaraSourceConfig> _yara = [];
    private List<ThreatIntelSourceConfig> _threatIntel = [];
    private List<WatchlistSourceConfig> _watchlists = [];
    private List<ExchangeBlockSourceConfig> _exchangeBlockedDomains = [];

    public string ApiVersion { get; set; } = "drover/v1"; public string Name { get; set; } = "sentinel-content-bundle"; public string? Description { get; set; }
    /// <summary>Settings in the file that Drover does not know, so they had no effect.</summary>
    [YamlDotNet.Serialization.YamlIgnore] public List<string> Warnings { get; } = [];
    /// <summary>One of them is a list, as every content section is, so content may be missing from the bundle.</summary>
    [YamlDotNet.Serialization.YamlIgnore] public bool HasUnknownSection { get; set; }
    public ManifestWorkspaceConfig? Workspace { get; set; }
    public List<WorkspaceTargetConfig> Targets { get => _targets; set => _targets = value ?? []; }
    public ManifestDefaults Defaults { get => _defaults; set => _defaults = value ?? new(); }
    public List<ContentHubSolutionSpec> ContentHub { get => _contentHub; set => _contentHub = value ?? []; }
    public List<string> AnalyticRules { get => _analyticRules; set => _analyticRules = value ?? []; }
    /// <summary>Optional Microsoft Defender XDR tenant configuration for custom detection rules via Microsoft Graph.</summary>
    public ManifestDefenderConfig? Defender { get; set; }
    /// <summary>Microsoft Defender XDR custom detection rule files (Graph v1.0 JSON or YAML).</summary>
    public List<string> DefenderDetections { get => _defenderDetections; set => _defenderDetections = value ?? []; }
    public List<SigmaSourceConfig> Sigma { get => _sigma; set => _sigma = value ?? []; }
    public List<YaraSourceConfig> Yara { get => _yara; set => _yara = value ?? []; }
    public List<string> HuntingQueries { get => _huntingQueries; set => _huntingQueries = value ?? []; }
    public List<ThreatIntelSourceConfig> ThreatIntel { get => _threatIntel; set => _threatIntel = value ?? []; }
    public List<WatchlistSourceConfig> Watchlists { get => _watchlists; set => _watchlists = value ?? []; }
    public List<string> AutomationRules { get => _automationRules; set => _automationRules = value ?? []; }
    public List<string> Workbooks { get => _workbooks; set => _workbooks = value ?? []; }
    public List<string> Parsers { get => _parsers; set => _parsers = value ?? []; }
    /// <summary>Optional Exchange Online tenant configuration for blocking sender domains/addresses via Tenant Allow/Block List.</summary>
    public ManifestExchangeConfig? Exchange { get; set; }
    /// <summary>Optional Exchange Online domain/sender block list files (TXT, CSV, YAML, JSON, or STIX).</summary>
    public List<ExchangeBlockSourceConfig> ExchangeBlockedDomains { get => _exchangeBlockedDomains; set => _exchangeBlockedDomains = value ?? []; }
    /// <summary>Overlay files (tuning that survives vendor upgrades), applied to analytic rules at load time.</summary>
    public List<string> Overlays { get => _overlays; set => _overlays = value ?? []; }
    /// <summary>Rule-id skip lists (e.g. written by <c>drover lint --upstream</c>); matching rules are dropped from the bundle with a warning.</summary>
    public List<string> SkipLists { get => _skipLists; set => _skipLists = value ?? []; }
}

public sealed class WorkspaceTargetConfig
{
    public string Name { get; set; } = ""; public string SubscriptionId { get; set; } = ""; public string ResourceGroupName { get; set; } = "";
    public string WorkspaceName { get; set; } = ""; public string? Location { get; set; } public string? Cloud { get; set; } public string? TenantId { get; set; }
    public bool Canary { get; set; } public List<string> Tags { get; set; } = []; public WorkspaceOverlayConfig? Overlays { get; set; }
}

public sealed class WorkspaceOverlayConfig
{
    private Dictionary<string, string> _ruleSeverityOverrides = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, bool> _ruleEnableOverrides = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _watchlistPathOverrides = new(StringComparer.OrdinalIgnoreCase);
    private List<string> _excludeRules = [], _overlays = [];

    public string? SigmaProfile { get; set; } public bool? EnableRules { get; set; } public string? SeverityOverride { get; set; }
    public Dictionary<string, string> RuleSeverityOverrides { get => _ruleSeverityOverrides; set => _ruleSeverityOverrides = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public Dictionary<string, bool> RuleEnableOverrides { get => _ruleEnableOverrides; set => _ruleEnableOverrides = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public Dictionary<string, string> WatchlistPathOverrides { get => _watchlistPathOverrides; set => _watchlistPathOverrides = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    public List<string> ExcludeRules { get => _excludeRules; set => _excludeRules = value ?? []; }
    /// <summary>Per-workspace overlay files, applied after the manifest's own overlays (keys must not collide).</summary>
    public List<string> Overlays { get => _overlays; set => _overlays = value ?? []; }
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
    public string? DefaultDuration { get; set; }
}

public sealed class DroverBundle
{
    public string Name { get; set; } = "drover-bundle"; public List<ContentHubSolutionSpec> ContentHubSolutions { get; set; } = [];
    public List<AnalyticRuleDefinition> AnalyticRules { get; set; } = []; public List<DefenderDetectionDefinition> DefenderDetections { get; set; } = []; public List<HuntingQueryDefinition> HuntingQueries { get; set; } = [];
    public List<ThreatIntelIndicator> ThreatIntelIndicators { get; set; } = []; public List<WatchlistDefinition> Watchlists { get; set; } = [];
    public List<AutomationRuleDefinition> AutomationRules { get; set; } = []; public List<WorkbookDefinition> Workbooks { get; set; } = [];
    public List<KqlParserDefinition> Parsers { get; set; } = []; public List<ExchangeBlockEntry> ExchangeBlockedDomains { get; set; } = []; public List<string> LoadWarnings { get; set; } = [];

    /// <summary>The load warnings for a command that only reads the bundle. Rules left out by a skip list are meant to be, so they are counted.</summary>
    public IEnumerable<string> ReadingWarnings()
    {
        static bool Skipped(string w) => w.StartsWith("Skipped '", StringComparison.Ordinal) && w.Contains("): listed in ", StringComparison.Ordinal);
        foreach (var w in LoadWarnings) if (!Skipped(w)) yield return w;
        if (LoadWarnings.Count(Skipped) is var skipped and > 0) yield return $"{skipped} rule(s) are left out by a skip list.";
    }
    /// <summary>The manifest pulls indicators from a TAXII server, so they can differ between two loads.</summary>
    public bool HasLiveThreatFeeds { get; set; }
    /// <summary>Threat feeds the manifest names that could not be read this time. Their indicators are unknown, not gone, so nothing is revoked.</summary>
    public HashSet<string> UnavailableThreatFeeds { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Resource types the manifest names content for that was not found ("*" for all of them). What was deployed before is not known to be unwanted, so it is not pruned.</summary>
    public HashSet<string> UnresolvedContent { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The IDs of rules whose own files are here but could not be used. Their copies in a solution package are not used either.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public HashSet<string> UnusedRuleIds { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The same for hunting queries, by name. "*" stands for a file that is empty, which could have held any of them.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public HashSet<string> UnusedHuntNames { get; } = new(StringComparer.OrdinalIgnoreCase);
    internal bool KeepsUntracked(string resourceType) => UnresolvedContent.Contains("*") || UnresolvedContent.Contains(resourceType);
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
public sealed record PlanItem(string ResourceType, string ResourceId, string DisplayName, PlanOperation Operation, string Reason, string? SourcePath = null, List<FieldDiff>? Changes = null)
{
    /// <summary>For a deletion, a fingerprint of the live resource, so a later change to it can be noticed. Left out when null, which keeps plans saved by older versions valid.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? LiveDigest { get; init; }
}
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
    /// <summary>Live rules that detect now and would stop, usually because a rule pack has its rules switched off. Nothing would be alerted on in the meantime, so it takes a yes.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public List<PlanItem> SwitchedOff => Items.Where(i =>
        (i is { ResourceType: "AnalyticRule", Operation: PlanOperation.Update } && i.Changes?.Any(c => c.Field == "enabled" && "false".Equals(c.After, StringComparison.OrdinalIgnoreCase)) == true) ||
        (i is { ResourceType: "DefenderDetection", Operation: PlanOperation.Update } && i.Changes?.Any(c => c.Field == "status" && "enabled".Equals(c.Before, StringComparison.OrdinalIgnoreCase) && !"enabled".Equals(c.After, StringComparison.OrdinalIgnoreCase)) == true)).ToList();
    public string DescribeSwitchedOff() => SwitchedOff is var off && off.Count == 0 ? "" : $"{off.Count} live rule(s) would be switched off: {string.Join(", ", off.Take(5).Select(i => i.DisplayName))}{(off.Count > 5 ? $" and {off.Count - 5} more" : "")}.";
    public const string SwitchedOffChoices = "Add --keep-enabled to update them and leave them switched on, --skip-existing-enabled to leave them as they are, or --yes to switch them off.";
}

public sealed record ItemDeploymentResult(string ResourceType, string ResourceId, string DisplayName, bool Succeeded, string Action, string? Message = null, TimeSpan Duration = default);
public sealed class DeploymentSummary
{
    public bool DryRun { get; set; } public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow; public DateTimeOffset CompletedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<ItemDeploymentResult> Results { get; set; } = [];
    public int SucceededCount => Results.Count(r => r.Succeeded); public int FailedCount => Results.Count(r => !r.Succeeded); public bool AllSucceeded => Results.All(r => r.Succeeded);
}
