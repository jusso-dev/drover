namespace Drover.Core.Models;

public sealed class AnalyticRuleDefinition : Services.IDeployable
{
    private List<string>? _tactics, _techniques, _subTechniques, _sevFilter, _dnFilter, _dnExFilter, _warnings;
    private List<EntityMappingDefinition>? _entityMappings;
    private Dictionary<string, string>? _customDetails, _metadata;
    private IncidentConfigurationDefinition? _incidentConfig;

    public string Id { get; set; } = ""; public string DisplayName { get; set; } = ""; public string Description { get; set; } = "";
    public string Kind { get; set; } = "Scheduled"; public string Severity { get; set; } = "Medium"; public bool Enabled { get; set; } = true;
    public string Query { get; set; } = ""; public string QueryFrequency { get; set; } = "PT1H"; public string QueryPeriod { get; set; } = "PT1H";
    public string TriggerOperator { get; set; } = "GreaterThan"; public int TriggerThreshold { get; set; }
    public string SuppressionDuration { get; set; } = "PT5H"; public bool SuppressionEnabled { get; set; }
    public List<string> Tactics { get => _tactics ??= []; set => _tactics = value; }
    public List<string> Techniques { get => _techniques ??= []; set => _techniques = value; }
    public List<string> SubTechniques { get => _subTechniques ??= []; set => _subTechniques = value; }
    public List<EntityMappingDefinition> EntityMappings { get => _entityMappings ??= []; set => _entityMappings = value; }
    public Dictionary<string, string> CustomDetails { get => _customDetails ??= []; set => _customDetails = value; }
    public AlertDetailsOverrideDefinition? AlertDetailsOverride { get; set; }
    public IncidentConfigurationDefinition IncidentConfiguration { get => _incidentConfig ??= new(); set => _incidentConfig = value; }
    public string EventGroupingAggregationKind { get; set; } = "SingleAlert";
    public string? AlertRuleTemplateName { get; set; } public string? TemplateVersion { get; set; } public string? ProductFilter { get; set; }
    public List<string> SeveritiesFilter { get => _sevFilter ??= []; set => _sevFilter = value; }
    public List<string> DisplayNamesFilter { get => _dnFilter ??= []; set => _dnFilter = value; }
    public List<string> DisplayNamesExcludeFilter { get => _dnExFilter ??= []; set => _dnExFilter = value; }
    public string? Etag { get; set; } public string? SourceFormat { get; set; } public string? SourcePath { get; set; }
    /// <summary>What the file sets that has no effect, as messages.</summary>
    internal List<string>? IgnoredSettings { get; set; }
    /// <summary>Read from the package of a solution, where rules are switched off. The rule's own file comes before it.</summary>
    internal bool FromPackage { get; set; }
    public List<string> Warnings { get => _warnings ??= []; set => _warnings = value; }
    public Dictionary<string, string> Metadata { get => _metadata ??= []; set => _metadata = value; }

    internal bool HasTactics => _tactics is { Count: > 0 }; internal bool HasTechniques => _techniques is { Count: > 0 };
    internal bool HasSubTechniques => _subTechniques is { Count: > 0 }; internal bool HasEntityMappings => _entityMappings is { Count: > 0 };
    internal bool HasCustomDetails => _customDetails is { Count: > 0 }; internal bool HasIncidentConfig => _incidentConfig is not null; internal bool HasWarnings => _warnings is { Count: > 0 };

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public string ResolveRuleId() => Deployed?.Name ?? (IsCanonicalLowerGuid(Id) ? Id : Guid.TryParse(Id, out var parsed) ? parsed.ToString() : DeterministicGuid.FromString($"analytic-rule:{(!string.IsNullOrWhiteSpace(Id) ? Id : DisplayName)}").ToString());
    /// <summary>Every ID an overlay or skip list may use for this rule, including those older PowerShell releases derived from its name.</summary>
    internal IEnumerable<string> KnownIds()
    {
        var byId = Services.DeployedNames.ForGuidNamed(Id, DisplayName, "analytic-rule", "analytic");
        var byName = Services.DeployedNames.ForGuidNamed(null, DisplayName, "analytic-rule", "analytic");
        return new[] { Deployed?.Name, byId.Current }.Concat(byId.Legacy).Append(byName.Current).Concat(byName.Legacy).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
    }
    internal Services.DeployedName? Deployed;
    Services.DeployedName? Services.IDeployable.Deployed { get => Deployed; set => Deployed = value; }
    (string Current, string[] Legacy) Services.IDeployable.ResourceNames()
    {
        var (current, legacy) = Services.DeployedNames.ForGuidNamed(Id, DisplayName, "analytic-rule", "analytic");
        return (current, FormerNames is null ? legacy : [.. legacy, .. FormerNames]);
    }
    /// <summary>Other IDs earlier PowerShell releases gave a rule converted from YARA, newest first.</summary>
    internal string[]? FormerNames;
    /// <summary>The template formula that stands where the ID should be, as earlier PowerShell releases read it.</summary>
    internal string? IdFormula;
    string[] Services.IDeployable.SharedNames() => Services.DeployedNames.FormulaNames(IdFormula, "analytic-rule");

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    internal static bool IsCanonicalLowerGuid(string? s)
    {
        if (s is null || s.Length != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return false;
        for (var i = 0; i < 36; i++) { if (i is 8 or 13 or 18 or 23) continue; var c = s[i]; if (!((c is >= '0' and <= '9') || (c is >= 'a' and <= 'f'))) return false; }
        return true;
    }
}

public sealed class EntityMappingDefinition { public string EntityType { get; set; } = ""; public List<FieldMappingDefinition> FieldMappings { get; set; } = []; }
public sealed class FieldMappingDefinition { public string Identifier { get; set; } = ""; public string ColumnName { get; set; } = ""; }
public sealed class AlertDetailsOverrideDefinition { public string? AlertDisplayNameFormat { get; set; } public string? AlertDescriptionFormat { get; set; } public string? AlertTacticsColumnName { get; set; } public string? AlertSeverityColumnName { get; set; }
    /// <summary>Alert properties filled from query columns. Null means the file does not say, so what the workspace has is kept.</summary>
    public List<AlertDynamicPropertyDefinition>? AlertDynamicProperties { get; set; } }
public sealed class AlertDynamicPropertyDefinition { public string AlertProperty { get; set; } = ""; public string Value { get; set; } = ""; }

public sealed class IncidentConfigurationDefinition
{
    private GroupingConfigurationDefinition? _grouping;
    public bool CreateIncident { get; set; } = true;
    public GroupingConfigurationDefinition GroupingConfiguration { get => _grouping ??= new(); set => _grouping = value; }
    internal bool HasGrouping => _grouping is not null;
}

public sealed class GroupingConfigurationDefinition
{
    private List<string>? _entities, _alertDetails, _customDetails;
    public bool Enabled { get; set; } public bool ReopenClosedIncident { get; set; }
    public string LookbackDuration { get; set; } = "PT5H"; public string MatchingMethod { get; set; } = "AllEntities";
    public List<string> GroupByEntities { get => _entities ??= []; set => _entities = value; }
    public List<string> GroupByAlertDetails { get => _alertDetails ??= []; set => _alertDetails = value; }
    public List<string> GroupByCustomDetails { get => _customDetails ??= []; set => _customDetails = value; }
    internal bool HasGroupLists => _entities is { Count: > 0 } || _alertDetails is { Count: > 0 } || _customDetails is { Count: > 0 };
}
