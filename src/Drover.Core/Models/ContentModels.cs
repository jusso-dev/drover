namespace Drover.Core.Models;

public sealed class HuntingQueryDefinition : Services.IDeployable
{
    private List<string>? _warnings;
    public string Id { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Description { get; set; } = "";
    public string Query { get; set; } = ""; public string Category { get; set; } = "Hunting Queries";
    public List<string> Tactics { get; set; } = []; public List<string> Techniques { get; set; } = [];
    public string Version { get; set; } = "1.0.0"; public string? Author { get; set; } public Dictionary<string, string> Tags { get; set; } = []; public string? SourcePath { get; set; }
    public List<string> Warnings { get => _warnings ??= []; set => _warnings = value; }
    internal bool HasWarnings => _warnings is { Count: > 0 };
    internal bool FromPackage { get; set; }
    /// <summary>A function, or a saved search of another category, that a hunting query would replace. It is left out, and nothing is pruned.</summary>
    internal bool IsOther { get; set; }
    public string ResolveSearchId() => Deployed?.Name ?? (!string.IsNullOrWhiteSpace(Id) ? Id.Trim() : $"drover-hunt-{DeterministicGuid.FromString($"hunting:{DisplayName}"):N}");
    internal Services.DeployedName? Deployed;
    Services.DeployedName? Services.IDeployable.Deployed { get => Deployed; set => Deployed = value; }
    (string Current, string[] Legacy) Services.IDeployable.ResourceNames() => Services.DeployedNames.ForSavedSearch(Id, DisplayName, "drover-hunt-", "hunting", "hunt", FormerNames);
    /// <summary>The template formula that stands where the ID should be, as earlier PowerShell releases read it.</summary>
    internal string? IdFormula;
    string[] Services.IDeployable.SharedNames() => Services.DeployedNames.FormulaNames(IdFormula, null);
    /// <summary>The names earlier PowerShell releases gave a query from a .kql file, newest first. Null for other files.</summary>
    internal string[]? FormerNames;
}

public sealed class KqlParserDefinition : Services.IDeployable
{
    public string Id { get; set; } = ""; public string DisplayName { get; set; } = ""; public string FunctionAlias { get; set; } = "";
    public string? FunctionParameters { get; set; }
    /// <summary>Empty when the file does not say, which leaves the category of a deployed parser as it is.</summary>
    public string Category { get; set; } = "";
    public string Description { get; set; } = ""; public string Query { get; set; } = ""; public string Version { get; set; } = "1.0.0"; public string? SourcePath { get; set; }
    public string ResolveSearchId() => Deployed?.Name ?? (!string.IsNullOrWhiteSpace(Id) ? Id.Trim() : $"drover-parser-{DeterministicGuid.FromString($"parser:{FunctionAlias}"):N}");
    internal Services.DeployedName? Deployed;
    Services.DeployedName? Services.IDeployable.Deployed { get => Deployed; set => Deployed = value; }
    (string Current, string[] Legacy) Services.IDeployable.ResourceNames() => Services.DeployedNames.ForSavedSearch(Id, FunctionAlias, "drover-parser-", "parser", "parser");
}

public sealed class ThreatIntelIndicator
{
    private List<string>? _labels, _indicatorTypes, _objectMarkingRefs, _externalRefs;
    public ThreatIntelIndicator() { var now = DateTimeOffset.UtcNow; Created = now; Modified = now; ValidFrom = now; ValidUntil = now.AddDays(90); }
    internal ThreatIntelIndicator(DateTimeOffset now, DateTimeOffset validUntil) { Created = now; Modified = now; ValidFrom = now; ValidUntil = validUntil; }
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    internal ThreatIntelIndicator(DateTimeOffset now, DateTimeOffset validFrom, DateTimeOffset validUntil, string kind, string rawValue, string pattern, string name, string desc, int confidence, string source, string? feedName, string tlpLevel)
    {
        Created = now; Modified = now; ValidFrom = validFrom; ValidUntil = validUntil;
        IndicatorKind = kind; RawValue = rawValue; Pattern = pattern; Name = name; Description = desc;
        Confidence = confidence; Source = source; FeedName = feedName; TlpLevel = tlpLevel;
    }

    public string Id { get; set; } = ""; public string SpecVersion { get; set; } = "2.1"; public string Type { get; set; } = "indicator";
    public string IndicatorKind { get; set; } = "unknown"; public string RawValue { get; set; } = ""; public string Pattern { get; set; } = "";
    public string PatternType { get; set; } = "stix"; public string Name { get; set; } = ""; public string Description { get; set; } = "";
    public int Confidence { get; set; } = 75; public DateTimeOffset Created { get; set; } public DateTimeOffset Modified { get; set; }
    public DateTimeOffset ValidFrom { get; set; } public DateTimeOffset? ValidUntil { get; set; } public bool Revoked { get; set; }
    public List<string> Labels { get => _labels ??= []; set => _labels = value; }
    public List<string> IndicatorTypes { get => _indicatorTypes ??= ["malicious-activity"]; set => _indicatorTypes = value; }
    public string TlpLevel { get; set; } = "TLP:AMBER";
    public List<string> ObjectMarkingRefs { get => _objectMarkingRefs ??= []; set => _objectMarkingRefs = value; }
    public string Source { get; set; } = "Drover"; public string? FeedName { get; set; }
    public List<string> ExternalReferences { get => _externalRefs ??= []; set => _externalRefs = value; }

    public string ResolveStixId()
    {
        var trimmed = Id?.Trim();
        if (!string.IsNullOrEmpty(trimmed) && trimmed.StartsWith("indicator--", StringComparison.OrdinalIgnoreCase) && Guid.TryParse(trimmed.AsSpan(11), out var parsed))
            return $"indicator--{parsed}";
        return $"indicator--{DeterministicGuid.FromString($"stix:{Pattern.Trim()}")}";
    }
}

public sealed class WatchlistDefinition
{
    public string Alias { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Description { get; set; } = "";
    public string Provider { get; set; } = "Drover"; public string Source { get; set; } = "Local file"; public string ItemsSearchKey { get; set; } = "";
    /// <summary>What is wrong with the file's column names, if anything. Set by the loader, because the rows no longer show it.</summary>
    internal string? HeaderIssue;
    public string DefaultDuration { get; set; } = "P14D"; public List<string> Labels { get; set; } = [];
    public List<Dictionary<string, object?>> Items { get; set; } = []; public string? SourcePath { get; set; }
}

public sealed class AutomationRuleDefinition : Services.IDeployable
{
    public string Id { get; set; } = ""; public string DisplayName { get; set; } = ""; public int Order { get; set; } = 1; public bool Enabled { get; set; } = true;
    public string TriggersOn { get; set; } = "Incidents"; public string TriggersWhen { get; set; } = "Created"; public DateTimeOffset? ExpirationTimeUtc { get; set; }
    public List<AutomationRuleCondition> Conditions { get; set; } = []; public List<AutomationRuleAction> Actions { get; set; } = [];
    public string? Etag { get; set; } public string? SourcePath { get; set; }
    public string ResolveRuleId() => Deployed?.Name ?? (AnalyticRuleDefinition.IsCanonicalLowerGuid(Id) ? Id : Guid.TryParse(Id, out var p) ? p.ToString() : DeterministicGuid.FromString($"automation-rule:{(!string.IsNullOrWhiteSpace(Id) ? Id : DisplayName)}").ToString());
    internal Services.DeployedName? Deployed;
    Services.DeployedName? Services.IDeployable.Deployed { get => Deployed; set => Deployed = value; }
    (string Current, string[] Legacy) Services.IDeployable.ResourceNames() => Services.DeployedNames.ForGuidNamed(Id, DisplayName, "automation-rule", "analytic");
    /// <summary>The template formula that stands where the ID should be, as earlier PowerShell releases read it.</summary>
    internal string? IdFormula;
    string[] Services.IDeployable.SharedNames() => Services.DeployedNames.FormulaNames(IdFormula, "automation-rule");
}

public sealed class AutomationRuleCondition
{
    /// <summary><c>Property</c> (default), <c>PropertyChanged</c>, or <c>PropertyArrayChanged</c>, where the property name is the list that was added to. Other types (PropertyArray, Boolean) round-trip verbatim through <see cref="RawJson"/>.</summary>
    public string? ConditionType { get; set; }
    public string PropertyName { get; set; } = ""; public string Operator { get; set; } = "Contains"; public List<string> PropertyValues { get; set; } = [];
    /// <summary>PropertyChanged: <c>ChangedFrom</c> or <c>ChangedTo</c>. PropertyArrayChanged: <c>Added</c>.</summary>
    public string? ChangeType { get; set; }
    /// <summary>Complete condition JSON, sent as-is. Used for condition shapes Drover does not model so they are never silently dropped.</summary>
    public string? RawJson { get; set; }
}

public sealed class AutomationRuleAction
{
    public int Order { get; set; } = 1; public string ActionType { get; set; } = "ModifyProperties"; public string? Severity { get; set; } public string? Status { get; set; }
    public string? Classification { get; set; } public string? ClassificationReason { get; set; } public string? ClassificationComment { get; set; }
    public List<string> Labels { get; set; } = []; public string? OwnerObjectId { get; set; } public string? LogicAppResourceId { get; set; }
    public string? TenantId { get; set; } public string? TaskTitle { get; set; } public string? TaskDescription { get; set; }
}

public sealed class WorkbookDefinition : Services.IDeployable
{
    public string Id { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Category { get; set; } = "sentinel";
    public string Location { get; set; } = ""; public string SerializedData { get; set; } = "{}"; public string Version { get; set; } = "Notebook/1.0";
    public Dictionary<string, string> Tags { get; set; } = []; public string? Etag { get; set; } public string? SourcePath { get; set; }
    public string ResolveWorkbookId() => Deployed?.Name ?? (AnalyticRuleDefinition.IsCanonicalLowerGuid(Id) ? Id : Guid.TryParse(Id, out var p) ? p.ToString() : DeterministicGuid.FromString($"workbook:{(!string.IsNullOrWhiteSpace(Id) ? Id : DisplayName)}").ToString());
    internal Services.DeployedName? Deployed;
    Services.DeployedName? Services.IDeployable.Deployed { get => Deployed; set => Deployed = value; }
    (string Current, string[] Legacy) Services.IDeployable.ResourceNames() => Services.DeployedNames.ForGuidNamed(Id, DisplayName, "workbook", "workbook");
    /// <summary>The template formula that stands where the ID should be, as earlier PowerShell releases read it.</summary>
    internal string? IdFormula;
    string[] Services.IDeployable.SharedNames() => Services.DeployedNames.FormulaNames(IdFormula, "workbook");
}

public sealed class ContentHubSolutionSpec
{
    public string ContentId { get; set; } = ""; public string? DisplayName { get; set; } public string? Version { get; set; }
    public bool DeployAnalyticRuleTemplates { get; set; } public bool EnableDeployedRules { get; set; }
    public List<string> IncludeTemplates { get; set; } = []; public List<string> ExcludeTemplates { get; set; } = []; public string? SeverityOverride { get; set; }
}

public sealed class ContentHubPackageInfo
{
    public string ContentId { get; set; } = ""; public string PackageId { get; set; } = ""; public string DisplayName { get; set; } = "";
    public string Version { get; set; } = ""; public string ContentKind { get; set; } = "Solution"; public string? Author { get; set; }
    public string? Publisher { get; set; } public string? Description { get; set; } public bool IsInstalled { get; set; } public string? InstalledVersion { get; set; } public List<string> Categories { get; set; } = [];
}

public sealed class ContentTemplateInfo
{
    public string Name { get; set; } = ""; public string ContentId { get; set; } = ""; public string DisplayName { get; set; } = "";
    public string ContentKind { get; set; } = ""; public string Version { get; set; } = ""; public string PackageId { get; set; } = "";
    public string? Severity { get; set; } public string? RawMainTemplateJson { get; set; }
}
