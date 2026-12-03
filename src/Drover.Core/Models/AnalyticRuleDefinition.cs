using System.Text.Json.Serialization;

namespace Drover.Core.Models;

public sealed class AnalyticRuleDefinition
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Kind { get; set; } = "Scheduled"; // Scheduled, NRT, MicrosoftSecurityIncidentCreation, Fusion, ThreatIntelligence
    public string Severity { get; set; } = "Medium"; // Informational, Low, Medium, High
    public bool Enabled { get; set; } = true;
    public string Query { get; set; } = string.Empty;
    public string QueryFrequency { get; set; } = "PT1H";
    public string QueryPeriod { get; set; } = "PT1H";
    public string TriggerOperator { get; set; } = "GreaterThan"; // GreaterThan, LessThan, Equal, NotEqual
    public int TriggerThreshold { get; set; } = 0;
    public string SuppressionDuration { get; set; } = "PT5H";
    public bool SuppressionEnabled { get; set; } = false;
    public List<string> Tactics { get; set; } = [];
    public List<string> Techniques { get; set; } = [];
    public List<string> SubTechniques { get; set; } = [];
    public List<EntityMappingDefinition> EntityMappings { get; set; } = [];
    public Dictionary<string, string> CustomDetails { get; set; } = [];
    public AlertDetailsOverrideDefinition? AlertDetailsOverride { get; set; }
    public IncidentConfigurationDefinition IncidentConfiguration { get; set; } = new();
    public string EventGroupingAggregationKind { get; set; } = "SingleAlert"; // SingleAlert, AlertPerResult
    public string? AlertRuleTemplateName { get; set; }
    public string? TemplateVersion { get; set; }
    public string? ProductFilter { get; set; } // For MicrosoftSecurityIncidentCreation
    public List<string> SeveritiesFilter { get; set; } = []; // For MicrosoftSecurityIncidentCreation
    public List<string> DisplayNamesFilter { get; set; } = []; // For MicrosoftSecurityIncidentCreation
    public List<string> DisplayNamesExcludeFilter { get; set; } = []; // For MicrosoftSecurityIncidentCreation
    public string? Etag { get; set; }
    public string? SourceFormat { get; set; } // NativeYaml, Sigma, Yara, ContentHub, Json
    public string? SourcePath { get; set; }
    public List<string> Warnings { get; set; } = [];
    public Dictionary<string, string> Metadata { get; set; } = [];

    public string ResolveRuleId()
    {
        if (Guid.TryParse(Id, out var parsed))
        {
            return parsed.ToString();
        }

        var seed = !string.IsNullOrWhiteSpace(Id) ? Id : DisplayName;
        return DeterministicGuid.FromString($"analytic-rule:{seed}").ToString();
    }
}

public sealed class EntityMappingDefinition
{
    public string EntityType { get; set; } = string.Empty;
    public List<FieldMappingDefinition> FieldMappings { get; set; } = [];
}

public sealed class FieldMappingDefinition
{
    public string Identifier { get; set; } = string.Empty;
    public string ColumnName { get; set; } = string.Empty;
}

public sealed class AlertDetailsOverrideDefinition
{
    public string? AlertDisplayNameFormat { get; set; }
    public string? AlertDescriptionFormat { get; set; }
    public string? AlertTacticsColumnName { get; set; }
    public string? AlertSeverityColumnName { get; set; }
}

public sealed class IncidentConfigurationDefinition
{
    public bool CreateIncident { get; set; } = true;
    public GroupingConfigurationDefinition GroupingConfiguration { get; set; } = new();
}

public sealed class GroupingConfigurationDefinition
{
    public bool Enabled { get; set; } = false;
    public bool ReopenClosedIncident { get; set; } = false;
    public string LookbackDuration { get; set; } = "PT5H";
    public string MatchingMethod { get; set; } = "AllEntities"; // AllEntities, AnyAlert, Selected
    public List<string> GroupByEntities { get; set; } = [];
    public List<string> GroupByAlertDetails { get; set; } = [];
    public List<string> GroupByCustomDetails { get; set; } = [];
}
