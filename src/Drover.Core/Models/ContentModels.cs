namespace Drover.Core.Models;

public sealed class HuntingQueryDefinition
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Query { get; set; } = string.Empty;
    public string Category { get; set; } = "Hunting Queries";
    public List<string> Tactics { get; set; } = [];
    public List<string> Techniques { get; set; } = [];
    public string Version { get; set; } = "1.0.0";
    public string? Author { get; set; }
    public Dictionary<string, string> Tags { get; set; } = [];
    public string? SourcePath { get; set; }

    public string ResolveSearchId()
    {
        if (!string.IsNullOrWhiteSpace(Id))
        {
            return Id.Trim();
        }

        return $"drover-hunt-{DeterministicGuid.FromString($"hunting:{DisplayName}"):N}";
    }
}

public sealed class KqlParserDefinition
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string FunctionAlias { get; set; } = string.Empty;
    public string? FunctionParameters { get; set; }
    public string Category { get; set; } = "ASIM Parsers";
    public string Description { get; set; } = string.Empty;
    public string Query { get; set; } = string.Empty;
    public string Version { get; set; } = "1.0.0";
    public string? SourcePath { get; set; }

    public string ResolveSearchId()
    {
        if (!string.IsNullOrWhiteSpace(Id))
        {
            return Id.Trim();
        }

        return $"drover-parser-{DeterministicGuid.FromString($"parser:{FunctionAlias}"):N}";
    }
}

public sealed class ThreatIntelIndicator
{
    public string Id { get; set; } = string.Empty;
    public string SpecVersion { get; set; } = "2.1";
    public string Type { get; set; } = "indicator";
    public string IndicatorKind { get; set; } = "unknown"; // ipv4, ipv6, cidr, domain, url, email, md5, sha1, sha256, filename
    public string RawValue { get; set; } = string.Empty;
    public string Pattern { get; set; } = string.Empty;
    public string PatternType { get; set; } = "stix";
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public int Confidence { get; set; } = 75;
    public DateTimeOffset Created { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset Modified { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ValidFrom { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ValidUntil { get; set; } = DateTimeOffset.UtcNow.AddDays(90);
    public bool Revoked { get; set; } = false;
    public List<string> Labels { get; set; } = [];
    public List<string> IndicatorTypes { get; set; } = ["malicious-activity"];
    public string TlpLevel { get; set; } = "TLP:AMBER";
    public List<string> ObjectMarkingRefs { get; set; } = [];
    public string Source { get; set; } = "Drover";
    public string? FeedName { get; set; }
    public List<string> ExternalReferences { get; set; } = [];

    public string ResolveStixId()
    {
        if (!string.IsNullOrWhiteSpace(Id) && Id.StartsWith("indicator--", StringComparison.OrdinalIgnoreCase))
        {
            return Id;
        }

        var guid = DeterministicGuid.FromString($"stix:{Pattern}");
        return $"indicator--{guid}";
    }
}

public sealed class WatchlistDefinition
{
    public string Alias { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Provider { get; set; } = "Drover";
    public string Source { get; set; } = "Local file";
    public string ItemsSearchKey { get; set; } = string.Empty;
    public string DefaultDuration { get; set; } = "P14D";
    public List<string> Labels { get; set; } = [];
    public List<Dictionary<string, object?>> Items { get; set; } = [];
    public string? SourcePath { get; set; }
}

public sealed class AutomationRuleDefinition
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public int Order { get; set; } = 1;
    public bool Enabled { get; set; } = true;
    public string TriggersOn { get; set; } = "Incidents"; // Incidents, Alerts
    public string TriggersWhen { get; set; } = "Created"; // Created, Updated
    public DateTimeOffset? ExpirationTimeUtc { get; set; }
    public List<AutomationRuleCondition> Conditions { get; set; } = [];
    public List<AutomationRuleAction> Actions { get; set; } = [];
    public string? Etag { get; set; }
    public string? SourcePath { get; set; }

    public string ResolveRuleId()
    {
        if (Guid.TryParse(Id, out var parsed))
        {
            return parsed.ToString();
        }

        var seed = !string.IsNullOrWhiteSpace(Id) ? Id : DisplayName;
        return DeterministicGuid.FromString($"automation-rule:{seed}").ToString();
    }
}

public sealed class AutomationRuleCondition
{
    public string PropertyName { get; set; } = string.Empty; // IncidentTitle, IncidentSeverity, IncidentProviderName, AnalyticRuleIds, etc.
    public string Operator { get; set; } = "Contains"; // Equals, NotEquals, Contains, NotContains, StartsWith, EndsWith
    public List<string> PropertyValues { get; set; } = [];
}

public sealed class AutomationRuleAction
{
    public int Order { get; set; } = 1;
    public string ActionType { get; set; } = "ModifyProperties"; // ModifyProperties, RunPlaybook, AddIncidentTask
    public string? Severity { get; set; }
    public string? Status { get; set; }
    public string? Classification { get; set; }
    public string? ClassificationReason { get; set; }
    public string? ClassificationComment { get; set; }
    public List<string> Labels { get; set; } = [];
    public string? OwnerObjectId { get; set; }
    public string? LogicAppResourceId { get; set; }
    public string? TenantId { get; set; }
    public string? TaskTitle { get; set; }
    public string? TaskDescription { get; set; }
}

public sealed class WorkbookDefinition
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Category { get; set; } = "sentinel";
    public string Location { get; set; } = string.Empty;
    public string SerializedData { get; set; } = "{}";
    public string Version { get; set; } = "Notebook/1.0";
    public Dictionary<string, string> Tags { get; set; } = [];
    public string? Etag { get; set; }
    public string? SourcePath { get; set; }

    public string ResolveWorkbookId()
    {
        if (Guid.TryParse(Id, out var parsed))
        {
            return parsed.ToString();
        }

        var seed = !string.IsNullOrWhiteSpace(Id) ? Id : DisplayName;
        return DeterministicGuid.FromString($"workbook:{seed}").ToString();
    }
}

public sealed class ContentHubSolutionSpec
{
    public string ContentId { get; set; } = string.Empty;
    public string? DisplayName { get; set; }
    public string? Version { get; set; }
    public bool DeployAnalyticRuleTemplates { get; set; } = false;
    public bool EnableDeployedRules { get; set; } = false;
    public List<string> IncludeTemplates { get; set; } = [];
    public List<string> ExcludeTemplates { get; set; } = [];
    public string? SeverityOverride { get; set; }
}

public sealed class ContentHubPackageInfo
{
    public string ContentId { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string ContentKind { get; set; } = "Solution";
    public string? Author { get; set; }
    public string? Publisher { get; set; }
    public string? Description { get; set; }
    public bool IsInstalled { get; set; }
    public string? InstalledVersion { get; set; }
    public List<string> Categories { get; set; } = [];
}

public sealed class ContentTemplateInfo
{
    public string Name { get; set; } = string.Empty;
    public string ContentId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ContentKind { get; set; } = string.Empty; // AnalyticsRule, HuntingQuery, Workbook, Parser, Playbook, Watchlist
    public string Version { get; set; } = string.Empty;
    public string PackageId { get; set; } = string.Empty;
    public string? Severity { get; set; }
    public string? RawMainTemplateJson { get; set; }
}
