namespace Drover.Core.Models;

/// <summary>Tabular result of a Log Analytics query. Values are stringified (dynamic columns as JSON).</summary>
public sealed class KqlQueryResult
{
    public List<string> Columns { get; set; } = [];
    public List<Dictionary<string, string?>> Rows { get; set; } = [];
}

/// <summary>Written as <c>backup.json</c> at the root of every backup. Lets restore verify integrity before touching a workspace.</summary>
public sealed class BackupManifest
{
    public string ApiVersion { get; set; } = "drover-backup/v1";
    public string DroverVersion { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public string SubscriptionId { get; set; } = ""; public string ResourceGroupName { get; set; } = ""; public string WorkspaceName { get; set; } = "";
    public string? Location { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public string? DefenderTenantId { get; set; }
    private Dictionary<string, int> _counts = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, int> Counts { get => _counts; set => _counts = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    /// <summary>Relative path (forward slashes) -> lowercase SHA-256 hex.</summary>
    public SortedDictionary<string, string> Files { get; set; } = new(StringComparer.Ordinal);
    public List<string> Warnings { get; set; } = [];
    public string SourceWorkspaceResourcePath => $"/subscriptions/{SubscriptionId}/resourceGroups/{ResourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{WorkspaceName}";
}

public sealed record BlobItemInfo(string Name, long Size, DateTimeOffset? LastModified);

public enum DriftKind { Modified, Missing, Replaced, Unmanaged, TemplateUpdate }

public sealed record DriftItem(string ResourceType, string ResourceId, string DisplayName, DriftKind Kind, string Detail, string? SourcePath = null, string? AbsorbedTo = null, List<FieldDiff>? Changes = null);

public sealed class DriftReport
{
    public string WorkspaceName { get; set; } = ""; public DateTimeOffset CheckedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<DriftItem> Items { get; set; } = []; public int InSyncCount { get; set; } public List<string> Warnings { get; set; } = [];
    public int DriftCount => Items.Count(i => i.Kind is DriftKind.Modified or DriftKind.Missing or DriftKind.Replaced);
    public int UnmanagedCount => Items.Count(i => i.Kind == DriftKind.Unmanaged);
}

public sealed class RuleHealthEntry
{
    public string RuleId { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Kind { get; set; } = ""; public bool Enabled { get; set; }
    public string Severity { get; set; } = "";
    public int Runs { get; set; } public int Failures { get; set; } public DateTimeOffset? LastFailure { get; set; } public string? LastFailureReason { get; set; }
    public int Alerts { get; set; } public DateTimeOffset? LastAlert { get; set; }
    public int ClosedIncidents { get; set; } public int TruePositives { get; set; } public int FalsePositives { get; set; } public int BenignPositives { get; set; }
    public List<string> Tables { get; set; } = []; public List<string> TablesWithoutData { get; set; } = []; public List<string> MissingTables { get; set; } = [];
    public List<string> MissingWatchlists { get; set; } = []; public List<string> MissingFunctions { get; set; } = [];
    public List<string> Flags { get; set; } = [];
    public double? FalsePositiveRate => ClosedIncidents == 0 ? null : Math.Round((double)FalsePositives / ClosedIncidents, 3);
}

public sealed class RuleHealthReport
{
    public string WorkspaceName { get; set; } = ""; public int LookbackDays { get; set; } public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow;
    public List<RuleHealthEntry> Rules { get; set; } = []; public List<string> Warnings { get; set; } = [];
    public Dictionary<string, int> FlagCounts => Rules.SelectMany(r => r.Flags).GroupBy(f => f, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
}

/// <summary>Per-rule customisations re-applied after a Content Hub template upgrade (keyed by template id, rule id, or display name).</summary>
public sealed class RuleOverlayFile
{
    private Dictionary<string, RuleOverlay> _rules = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, RuleOverlay> Rules { get => _rules; set => _rules = DroverInternal.EnsureOrdinalIgnoreCase(value); }
    /// <summary>Settings in the files that Drover does not know, so they had no effect.</summary>
    [YamlDotNet.Serialization.YamlIgnore] public List<string> Warnings { get; } = [];
}

public sealed class RuleOverlay
{
    public bool? Enabled { get; set; } public string? Severity { get; set; } public string? QueryFrequency { get; set; } public string? QueryPeriod { get; set; }
    public string? SuppressionDuration { get; set; } public bool? SuppressionEnabled { get; set; } public bool? CreateIncident { get; set; } public int? TriggerThreshold { get; set; } public string? TriggerOperator { get; set; }
    /// <summary>KQL appended to the template query (e.g. <c>| where Account !in (...)</c>). Keeps tuning separate from vendor logic so upgrades merge cleanly.</summary>
    public string? QueryAppend { get; set; }
    /// <summary>Allowlists: each drops result rows whose <c>column</c> value is in the watchlist's SearchKey (case-insensitive).</summary>
    public List<WatchlistExclusion> ExcludeWatchlists { get; set; } = [];
    /// <summary>Full replacement query, applied only while the vendor query still hashes to <see cref="WhenQuerySha256"/>; otherwise reported and skipped.</summary>
    public string? ReplaceQuery { get; set; }
    public string? WhenQuerySha256 { get; set; }
    /// <summary>Why this overlay exists (ticket, issue URL). Shown in plans.</summary>
    public string? Reason { get; set; }
    public bool ChangesQuery => !string.IsNullOrWhiteSpace(QueryAppend) || (ExcludeWatchlists is { Count: > 0 }) || !string.IsNullOrWhiteSpace(ReplaceQuery);
}

public sealed class WatchlistExclusion { public string Alias { get; set; } = ""; public string Column { get; set; } = ""; }

public sealed record TemplateUpgradeItem(AnalyticRuleDefinition Live, AnalyticRuleDefinition Merged, string FromVersion, string ToVersion, List<string> TemplateChanges, List<string> KeptCustomisations, bool QueryConflict)
{
    /// <summary>Errors the new version (after overlays) fails in this workspace: an upgrade that would break the rule. Null when not checked.</summary>
    public List<ValidationIssue>? GateIssues { get; init; }
    /// <summary>Lock file pins this rule to its current version.</summary>
    public bool Pinned { get; init; }
    public bool GateFailed => GateIssues is { Count: > 0 };
    /// <summary>Why this upgrade cannot be done at all, whatever options are given. Null when it can.</summary>
    public string? Blocked { get; init; }
    /// <summary>Something to check after the upgrade, which does not stop it.</summary>
    public string? Note { get; init; }
}

/// <summary><c>solutions.lock</c>: Content Hub solution and rule-template versions a team has approved. Upgrades beyond a pin are held.</summary>
public sealed class SolutionsLock
{
    private SortedDictionary<string, string> _solutions = new(StringComparer.OrdinalIgnoreCase);
    private SortedDictionary<string, string> _templates = new(StringComparer.OrdinalIgnoreCase);
    public string ApiVersion { get; set; } = "drover-lock/v1";
    public SortedDictionary<string, string> Solutions { get => _solutions; set => _solutions = DroverInternal.EnsureSortedOrdinalIgnoreCase(value); }
    /// <summary>Template content id -> approved template version.</summary>
    public SortedDictionary<string, string> Templates { get => _templates; set => _templates = DroverInternal.EnsureSortedOrdinalIgnoreCase(value); }
}

/// <summary>A Log Analytics table with its plan. <see cref="SubType"/> <c>Classic</c> means the HTTP Data Collector API / legacy custom logs.</summary>
public sealed class TableInfo
{
    public string Name { get; set; } = ""; public string Plan { get; set; } = "Analytics"; public string SubType { get; set; } = ""; public string TableType { get; set; } = "";
    public int? RetentionInDays { get; set; } public int? TotalRetentionInDays { get; set; } public List<string> Columns { get; set; } = [];
    public bool IsAnalytics => Plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase);
    public bool IsClassicCustomLog => SubType.Equals("Classic", StringComparison.OrdinalIgnoreCase) && Name.EndsWith("_CL", StringComparison.OrdinalIgnoreCase);
}
