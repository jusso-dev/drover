using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Validation;

public sealed partial class ContentValidator
{
    public WorkspaceSchemaCache? SchemaCache { get; set; }

    internal static readonly HashSet<string> ValidTactics = new(StringComparer.OrdinalIgnoreCase)
    {
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
        "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
        "Collection", "CommandAndControl", "Exfiltration", "Impact", "PreAttack",
        "ImpairProcessControl", "InhibitResponseFunction"
    };
    public static bool IsValidTactic(string tactic) => ValidTactics.Contains(tactic);
    public static bool IsValidSeverity(string severity) => ValidSeverities.Contains(severity);
    private static readonly HashSet<string> ValidSeverities = new(StringComparer.OrdinalIgnoreCase) { "Informational", "Low", "Medium", "High" };
    /// <summary>The kinds of analytic rule Drover supports.</summary>
    public static readonly IReadOnlyList<string> RuleKinds = ["Scheduled", "NRT", "Fusion", "ThreatIntelligence", "MicrosoftSecurityIncidentCreation", "MLBehaviorAnalytics"];
    private static readonly HashSet<string> ValidRuleKinds = new(RuleKinds, StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> ValidEventGroupingKinds = new(StringComparer.OrdinalIgnoreCase) { "SingleAlert", "AlertPerResult" };
    private static readonly HashSet<string> ValidMatchingMethods = new(StringComparer.OrdinalIgnoreCase) { "AllEntities", "AnyAlert", "Selected" };
    private static readonly HashSet<string> ValidAutomationTriggersOn = new(StringComparer.OrdinalIgnoreCase) { "Incidents", "Alerts" };
    private static readonly HashSet<string> ValidAutomationTriggersWhen = new(StringComparer.OrdinalIgnoreCase) { "Created", "Updated" };
    private static readonly HashSet<string> ValidAutomationActionTypes = new(StringComparer.OrdinalIgnoreCase) { "ModifyProperties", "RunPlaybook", "AddIncidentTask" };
    private static readonly HashSet<string> ValidEntityTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Account", "Host", "IP", "Malware", "File", "Process", "CloudApplication", "DNS", "AzureResource",
        "FileHash", "RegistryKey", "RegistryValue", "SecurityGroup", "URL", "IoTDevice", "SecurityAlert",
        "MailCluster", "MailMessage", "Mailbox", "SubmissionMail", "NIC"
    };
    private static readonly Dictionary<string, HashSet<string>> ValidEntityIdentifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Account"] = new(["FullName", "Name", "UPNSuffix", "Sid", "AadUserId", "AadTenantId", "PUID", "ObjectGuid", "DisplayName", "NTDomain", "DnsDomain", "IsDomainJoined"], StringComparer.OrdinalIgnoreCase),
        ["Host"] = new(["FullName", "HostName", "NetBiosName", "NTDomain", "DnsDomain", "AzureID", "OMSAgentID", "OSFamily", "OSVersion", "IsDomainJoined"], StringComparer.OrdinalIgnoreCase),
        ["IP"] = new(["Address"], StringComparer.OrdinalIgnoreCase),
        ["URL"] = new(["Url"], StringComparer.OrdinalIgnoreCase),
        ["DNS"] = new(["DomainName"], StringComparer.OrdinalIgnoreCase),
        ["FileHash"] = new(["Algorithm", "Value"], StringComparer.OrdinalIgnoreCase),
        ["File"] = new(["Name", "Directory"], StringComparer.OrdinalIgnoreCase),
        ["Process"] = new(["ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"], StringComparer.OrdinalIgnoreCase),
        ["RegistryKey"] = new(["Hive", "Key"], StringComparer.OrdinalIgnoreCase),
        ["RegistryValue"] = new(["Name", "Value", "ValueType"], StringComparer.OrdinalIgnoreCase),
        ["CloudApplication"] = new(["AppId", "Name", "InstanceName"], StringComparer.OrdinalIgnoreCase),
        ["AzureResource"] = new(["ResourceId"], StringComparer.OrdinalIgnoreCase),
        ["MailMessage"] = new(["Recipient", "Urls", "Threats", "Sender", "P1Sender", "P1SenderDisplayName", "P1SenderDomain", "SenderIP", "P2Sender", "P2SenderDisplayName", "P2SenderDomain", "ReceivedDate", "NetworkMessageId", "InternetMessageId", "Subject", "BodyFingerprintBin1", "BodyFingerprintBin2", "BodyFingerprintBin3", "BodyFingerprintBin4", "BodyFingerprintBin5", "AntispamDirection", "DeliveryAction", "DeliveryLocation", "Language", "ThreatDetectionMethods"], StringComparer.OrdinalIgnoreCase),
        ["Mailbox"] = new(["MailboxPrimaryAddress", "DisplayName", "Upn", "ExternalDirectoryObjectId", "RiskLevel"], StringComparer.OrdinalIgnoreCase),
        ["SecurityGroup"] = new(["DistinguishedName", "SID", "ObjectGuid"], StringComparer.OrdinalIgnoreCase),
        ["Malware"] = new(["Name", "Category"], StringComparer.OrdinalIgnoreCase),
        ["IoTDevice"] = new(["DeviceId", "DeviceName", "Source", "IoTHub", "DeviceType", "Vendor", "Model", "FirmwareVersion", "OperatingSystem", "MacAddress", "Protocols", "Importance", "ImportanceLevel", "Owner"], StringComparer.OrdinalIgnoreCase),
        ["NIC"] = new(["MacAddress", "IpAddress", "Location"], StringComparer.OrdinalIgnoreCase),
        ["MailCluster"] = new(["NetworkMessageIds", "CountByDeliveryStatus", "CountByThreatType", "CountByProtectionStatus", "Threats", "Query", "QueryTime", "MailCount", "IsVolumeAnomaly", "Source", "ClusterSourceIdentifier", "ClusterSourceType", "ClusterQueryStartTime", "ClusterQueryEndTime", "ClusterGroup"], StringComparer.OrdinalIgnoreCase),
        ["SubmissionMail"] = new(["NetworkMessageId", "Timestamp", "Recipient", "Sender", "SenderIp", "Subject", "ReportType", "SubmissionId", "SubmissionDate", "Submitter"], StringComparer.OrdinalIgnoreCase)
    };
    private static readonly HashSet<string> ValidTriggerOperators = new(StringComparer.OrdinalIgnoreCase) { "GreaterThan", "LessThan", "Equal", "NotEqual" };

    private static void Add(ValidationReport r, ValidationSeverity s, string code, string type, string name, string msg, string? path = null)
        => r.Issues.Add(new(s, code, type, name, msg, path));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public ValidationReport ValidateBundle(DroverBundle bundle)
    {
        var report = new ValidationReport();
        var schema = KustoSchemaValidator.GetCachedSchema(SchemaCache);
        var seenRuleIds = new HashSet<string>(bundle.AnalyticRules.Count, StringComparer.OrdinalIgnoreCase);
        var seenRuleNames = new HashSet<string>(bundle.AnalyticRules.Count, StringComparer.OrdinalIgnoreCase);

        foreach (var rule in bundle.AnalyticRules)
        {
            ValidateAnalyticRuleCore(rule, report, schema);
            var rid = rule.ResolveRuleId();
            if (!seenRuleIds.Add(rid)) Add(report, ValidationSeverity.Error, "DR-AR-009", "AnalyticRule", rule.DisplayName, $"Duplicate resolved rule ID '{rid}'.", rule.SourcePath);
            if (!string.IsNullOrWhiteSpace(rule.DisplayName) && !seenRuleNames.Add(rule.DisplayName))
                Add(report, ValidationSeverity.Warning, "DR-AR-010", "AnalyticRule", rule.DisplayName, $"Duplicate analytic rule displayName '{rule.DisplayName}'.", rule.SourcePath);
        }

        var seenHuntNames = new HashSet<string>(bundle.HuntingQueries.Count, StringComparer.OrdinalIgnoreCase); var seenHuntIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in bundle.HuntingQueries)
        {
            ValidateHuntingQueryCore(h, report, schema);
            // A solution has its queries as files and in its package, under different IDs
            var sameName = !string.IsNullOrWhiteSpace(h.DisplayName) && !seenHuntNames.Add(h.DisplayName);
            if (!seenHuntIds.Add(h.ResolveSearchId()))
                Add(report, ValidationSeverity.Warning, "DR-HQ-004", "HuntingQuery", h.DisplayName, $"Another hunting query has the same ID '{h.ResolveSearchId()}', so only one of them stays deployed. Without an id, it comes from the name.", h.SourcePath);
            else if (sameName)
                Add(report, ValidationSeverity.Warning, "DR-HQ-004", "HuntingQuery", h.DisplayName, $"Duplicate hunting query displayName '{h.DisplayName}'. Each one is deployed.", h.SourcePath);
        }
        foreach (var ind in bundle.ThreatIntelIndicators) ValidateThreatIntel(ind, report);
        var seenWatchlistAliases = new HashSet<string>(bundle.Watchlists.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var wl in bundle.Watchlists)
        {
            ValidateWatchlist(wl, report);
            if (!string.IsNullOrWhiteSpace(wl.Alias) && !seenWatchlistAliases.Add(wl.Alias))
                Add(report, ValidationSeverity.Error, "DR-WL-004", "Watchlist", wl.Alias, $"Duplicate watchlist alias '{wl.Alias}' in bundle.", wl.SourcePath);
        }
        var seenAutomationIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in bundle.AutomationRules)
        {
            ValidateAutomationRule(a, report);
            if (!seenAutomationIds.Add(a.ResolveRuleId())) Add(report, ValidationSeverity.Error, "DR-AU-010", "AutomationRule", a.DisplayName, $"Another automation rule has the same ID '{a.ResolveRuleId()}', so only one of them would stay deployed.", a.SourcePath);
        }
        foreach (var wb in bundle.Workbooks) ValidateWorkbook(wb, report);
        var seenParserAliases = new HashSet<string>(bundle.Parsers.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var p in bundle.Parsers)
        {
            ValidateParserCore(p, report, schema);
            if (!string.IsNullOrWhiteSpace(p.FunctionAlias) && !seenParserAliases.Add(p.FunctionAlias.Trim()))
                Add(report, ValidationSeverity.Error, "DR-KP-004", "KqlParser", p.FunctionAlias, $"Duplicate KQL parser functionAlias '{p.FunctionAlias}' in bundle.", p.SourcePath);
        }
        foreach (var ex in bundle.ExchangeBlockedDomains) ValidateExchangeBlockEntry(ex, report);
        var seenDefenderIds = new HashSet<string>(bundle.DefenderDetections.Count, StringComparer.OrdinalIgnoreCase);
        var seenDefenderNames = new HashSet<string>(bundle.DefenderDetections.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var d in bundle.DefenderDetections)
        {
            ValidateDefenderDetection(d, report);
            var did = d.ResolveRuleId();
            if (!seenDefenderIds.Add(did)) Add(report, ValidationSeverity.Error, "DR-DD-008", "DefenderDetection", string.IsNullOrWhiteSpace(d.DisplayName) ? did : d.DisplayName, $"Duplicate resolved Defender detection ID '{did}'.", d.SourcePath);
            if (!string.IsNullOrWhiteSpace(d.DisplayName) && !seenDefenderNames.Add(d.DisplayName))
                Add(report, ValidationSeverity.Warning, "DR-DD-009", "DefenderDetection", d.DisplayName, $"Duplicate Defender detection displayName '{d.DisplayName}'.", d.SourcePath);
        }
        if (bundle.DefenderDetections.Count > 300)
            Add(report, ValidationSeverity.Warning, "DR-DD-011", "Bundle", bundle.Name, $"Bundle contains {bundle.DefenderDetections.Count} Defender XDR custom detections; Microsoft Defender XDR enforces a tenant limit of 300 custom detections.");
        foreach (var w in bundle.LoadWarnings) Add(report, ValidationSeverity.Warning, "DR-LD-001", "Bundle", bundle.Name, w);
        foreach (var (type, name, path) in bundle.AnalyticRules.Select(r => ("AnalyticRule", r.DisplayName, r.SourcePath)).Concat(bundle.HuntingQueries.Select(h => ("HuntingQuery", h.DisplayName, h.SourcePath)))
            .Concat(bundle.Parsers.Select(p => ("KqlParser", p.FunctionAlias, p.SourcePath))).Concat(bundle.AutomationRules.Select(a => ("AutomationRule", a.DisplayName, a.SourcePath))))
            foreach (var problem in ContentKeys.Check(type, path)) Add(report, ValidationSeverity.Error, "DR-LD-002", type, string.IsNullOrWhiteSpace(name) ? "(unnamed)" : name, problem, path);
        return report;
    }

    public async Task<ValidationReport> ValidateBundleAsync(DroverBundle bundle, ISentinelClient? liveClient = null, bool testQueries = false, CancellationToken ct = default)
    {
        var report = ValidateBundle(bundle);
        if (!testQueries || liveClient is null) return report;
        var targets = bundle.AnalyticRules
            .Where(r => !string.IsNullOrWhiteSpace(r.Query) && (r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase)))
            .Select(r => ("AnalyticRule", r.DisplayName, r.Query, r.SourcePath))
            .Concat(bundle.HuntingQueries.Where(h => !string.IsNullOrWhiteSpace(h.Query)).Select(h => ("HuntingQuery", h.DisplayName, h.Query, h.SourcePath)));
        foreach (var (type, name, query, path) in targets)
        {
            ct.ThrowIfCancellationRequested();
            var res = await liveClient.TestQueryAsync(query, TimeSpan.FromHours(1), ct);
            if (!res.Succeeded) Add(report, ValidationSeverity.Error, "DR-KQL-009", type, name, $"Live Log Analytics --test-query failed: {res.ErrorMessage}", path);
        }
        return report;
    }

    public ValidationReport ValidateAnalyticRule(AnalyticRuleDefinition rule, ValidationReport? existing = null)
        => ValidateAnalyticRuleCore(rule, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static ValidationReport ValidateAnalyticRuleCore(AnalyticRuleDefinition rule, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
        var p = rule.SourcePath;
        if (string.IsNullOrWhiteSpace(rule.DisplayName)) Add(r, ValidationSeverity.Error, "DR-AR-001", "AnalyticRule", name, "Analytic rule displayName is required.", p);
        else if (rule.DisplayName.Length > 256) Add(r, ValidationSeverity.Error, "DR-AR-002", "AnalyticRule", name, $"DisplayName exceeds Sentinel's 256-character limit ({rule.DisplayName.Length} chars).", p);
        if (!string.IsNullOrEmpty(rule.Description) && rule.Description.Length > 5000)
            Add(r, ValidationSeverity.Warning, "DR-AR-022", "AnalyticRule", name, $"Description length ({rule.Description.Length}) exceeds Sentinel's 5,000-character limit.", p);
        if (rule.AlertDetailsOverride is { } ado)
        {
            if (!string.IsNullOrEmpty(ado.AlertDisplayNameFormat) && ado.AlertDisplayNameFormat.Length > 256)
                Add(r, ValidationSeverity.Warning, "DR-AR-022", "AnalyticRule", name, $"alertDetailsOverride.alertDisplayNameFormat ({ado.AlertDisplayNameFormat.Length} chars) exceeds Sentinel's 256-character limit.", p);
            if (!string.IsNullOrEmpty(ado.AlertDescriptionFormat) && ado.AlertDescriptionFormat.Length > 5000)
                Add(r, ValidationSeverity.Warning, "DR-AR-022", "AnalyticRule", name, $"alertDetailsOverride.alertDescriptionFormat ({ado.AlertDescriptionFormat.Length} chars) exceeds Sentinel's 5,000-character limit.", p);
        }

        if (!string.IsNullOrWhiteSpace(rule.Kind) && !ValidRuleKinds.Contains(rule.Kind))
            Add(r, ValidationSeverity.Error, "DR-AR-021", "AnalyticRule", name, $"Unsupported analytic rule kind '{rule.Kind}'. Allowed: {string.Join(", ", ValidRuleKinds)}.", p);

        var isMsic = rule.Kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        if (!isMsic && !ValidSeverities.Contains(rule.Severity)) Add(r, ValidationSeverity.Error, "DR-AR-003", "AnalyticRule", name, $"Invalid severity '{rule.Severity}'. Must be Informational, Low, Medium, or High.", p);
        if (isMsic && string.IsNullOrWhiteSpace(rule.ProductFilter)) Add(r, ValidationSeverity.Error, "DR-AR-020", "AnalyticRule", name, "productFilter is required for MicrosoftSecurityIncidentCreation analytic rules.", p);

        var isSched = rule.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase);
        if (isSched || rule.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(rule.Query)) Add(r, ValidationSeverity.Error, "DR-AR-004", "AnalyticRule", name, "KQL query is required for Scheduled/NRT analytic rules.", p);
            else
            {
                if (rule.Query.Length > 10000) Add(r, ValidationSeverity.Error, "DR-AR-005", "AnalyticRule", name, $"KQL query length ({rule.Query.Length}) exceeds Sentinel's 10,000-character limit.", p);
                KustoSchemaValidator.ValidateKqlWithSchema(rule.Query, "AnalyticRule", name, p, r, schema, rule.HasEntityMappings ? rule.EntityMappings : null);
            }
            if (!string.IsNullOrWhiteSpace(rule.EventGroupingAggregationKind) && !ValidEventGroupingKinds.Contains(rule.EventGroupingAggregationKind))
                Add(r, ValidationSeverity.Error, "DR-AR-024", "AnalyticRule", name, $"Invalid eventGroupingSettings.aggregationKind '{rule.EventGroupingAggregationKind}'. Must be SingleAlert or AlertPerResult.", p);
        }
        if (isSched)
        {
            if (!ValidTriggerOperators.Contains(rule.TriggerOperator)) Add(r, ValidationSeverity.Error, "DR-AR-006", "AnalyticRule", name, $"Invalid triggerOperator '{rule.TriggerOperator}'.", p);
            if (rule.TriggerThreshold is < 0 or > 10000)
                Add(r, ValidationSeverity.Error, "DR-AR-023", "AnalyticRule", name, $"triggerThreshold ({rule.TriggerThreshold}) must be between 0 and 10,000.", p);
            var fOk = TryParseIsoDuration(rule.QueryFrequency, out var freq);
            var pOk = TryParseIsoDuration(rule.QueryPeriod, out var period);
            if (!fOk) Add(r, ValidationSeverity.Error, "DR-AR-007", "AnalyticRule", name, $"Invalid ISO-8601 queryFrequency '{rule.QueryFrequency}'. Example: PT1H, PT15M, P1D.", p);
            if (!pOk) Add(r, ValidationSeverity.Error, "DR-AR-008", "AnalyticRule", name, $"Invalid ISO-8601 queryPeriod '{rule.QueryPeriod}'. Example: PT1H, P1D.", p);
            if (fOk && pOk)
            {
                if (freq < TimeSpan.FromMinutes(5) || freq > TimeSpan.FromDays(14)) Add(r, ValidationSeverity.Error, "DR-AR-011", "AnalyticRule", name, $"queryFrequency '{rule.QueryFrequency}' must be between PT5M and P14D.", p);
                if (period < TimeSpan.FromMinutes(5) || period > TimeSpan.FromDays(14)) Add(r, ValidationSeverity.Error, "DR-AR-012", "AnalyticRule", name, $"queryPeriod '{rule.QueryPeriod}' must be between PT5M and P14D.", p);
                if (freq > period) Add(r, ValidationSeverity.Error, "DR-AR-013", "AnalyticRule", name, $"queryFrequency ({rule.QueryFrequency}) cannot be greater than queryPeriod ({rule.QueryPeriod}).", p);
            }
        }
        if (!isMsic && !string.IsNullOrWhiteSpace(rule.SuppressionDuration))
        {
            if (!TryParseIsoDuration(rule.SuppressionDuration, out var supp))
                Add(r, ValidationSeverity.Error, "DR-AR-026", "AnalyticRule", name, $"Invalid ISO-8601 suppressionDuration '{rule.SuppressionDuration}'. Example: PT5M, PT5H, P1D.", p);
            else if (rule.SuppressionEnabled && (supp < TimeSpan.FromMinutes(5) || supp > TimeSpan.FromDays(1)))
                Add(r, ValidationSeverity.Error, "DR-AR-026", "AnalyticRule", name, $"suppressionDuration '{rule.SuppressionDuration}' must be between PT5M and P1D when suppression is enabled.", p);
        }
        if (!isMsic && rule.HasIncidentConfig && rule.IncidentConfiguration.HasGrouping)
        {
            var grp = rule.IncidentConfiguration.GroupingConfiguration;
            if (!string.IsNullOrWhiteSpace(grp.LookbackDuration))
            {
                if (!TryParseIsoDuration(grp.LookbackDuration, out var lb))
                    Add(r, ValidationSeverity.Error, "DR-AR-029", "AnalyticRule", name, $"Invalid ISO-8601 incident grouping lookbackDuration '{grp.LookbackDuration}'. Example: PT5H, P1D.", p);
                else if (grp.Enabled && (lb < TimeSpan.FromMinutes(5) || lb > TimeSpan.FromDays(7)))
                    Add(r, ValidationSeverity.Error, "DR-AR-029", "AnalyticRule", name, $"Incident grouping lookbackDuration '{grp.LookbackDuration}' must be between PT5M and P7D when grouping is enabled.", p);
            }
            if (!string.IsNullOrWhiteSpace(grp.MatchingMethod) && !ValidMatchingMethods.Contains(grp.MatchingMethod))
                Add(r, ValidationSeverity.Error, "DR-AR-029", "AnalyticRule", name, $"Invalid incident grouping matchingMethod '{grp.MatchingMethod}'. Must be AllEntities, AnyAlert, or Selected.", p);
            else if (grp.Enabled && grp.MatchingMethod.Equals("Selected", StringComparison.OrdinalIgnoreCase) && !grp.HasGroupLists)
                Add(r, ValidationSeverity.Error, "DR-AR-029", "AnalyticRule", name, "Incident grouping matchingMethod 'Selected' requires at least one groupByEntities, groupByAlertDetails, or groupByCustomDetails entry.", p);
        }

        if (rule.HasTactics)
            foreach (var t in rule.Tactics) if (!ValidTactics.Contains(t)) Add(r, ValidationSeverity.Warning, "DR-AR-014", "AnalyticRule", name, $"Unrecognised MITRE tactic '{t}'.", p);
        if (rule.HasTechniques || rule.HasSubTechniques)
            foreach (var e in MitreAttackMatrix.ValidateTacticsAndTechniques(rule.HasTactics ? rule.Tactics : [], rule.HasTechniques ? rule.Techniques : [], rule.HasSubTechniques ? rule.SubTechniques : []))
                Add(r, ValidationSeverity.Warning, "DR-AR-019", "AnalyticRule", name, e, p);
        if (rule.HasEntityMappings)
        {
            if (rule.EntityMappings.Count > 10) Add(r, ValidationSeverity.Error, "DR-AR-015", "AnalyticRule", name, $"Rule has {rule.EntityMappings.Count} entityMappings; Sentinel supports at most 10.", p);
            for (var emIdx = 0; emIdx < rule.EntityMappings.Count; emIdx++)
            {
                var em = rule.EntityMappings[emIdx];
                if (string.IsNullOrWhiteSpace(em.EntityType))
                    Add(r, ValidationSeverity.Error, "DR-AR-025", "AnalyticRule", name, $"entityMappings[{emIdx}] is missing required entityType.", p);
                else if (!ValidEntityTypes.Contains(em.EntityType))
                    Add(r, ValidationSeverity.Warning, "DR-AR-016", "AnalyticRule", name, $"Unrecognised entityType '{em.EntityType}'.", p);
                if (em.FieldMappings.Count is 0 or > 3) Add(r, ValidationSeverity.Error, "DR-AR-017", "AnalyticRule", name, $"Entity '{em.EntityType}' must define between 1 and 3 fieldMappings (found {em.FieldMappings.Count}).", p);
                var knownIds = !string.IsNullOrWhiteSpace(em.EntityType) && ValidEntityIdentifiers.TryGetValue(em.EntityType, out var ids) ? ids : null;
                for (var fmIdx = 0; fmIdx < em.FieldMappings.Count; fmIdx++)
                {
                    var fm = em.FieldMappings[fmIdx];
                    if (string.IsNullOrWhiteSpace(fm.Identifier) || string.IsNullOrWhiteSpace(fm.ColumnName))
                        Add(r, ValidationSeverity.Error, "DR-AR-025", "AnalyticRule", name, $"entityMappings[{emIdx}].fieldMappings[{fmIdx}] ('{em.EntityType}') requires both identifier and columnName.", p);
                    else if (knownIds is not null && !knownIds.Contains(fm.Identifier))
                        Add(r, ValidationSeverity.Warning, "DR-AR-027", "AnalyticRule", name, $"Unrecognised identifier '{fm.Identifier}' for entityType '{em.EntityType}'.", p);
                }
            }
        }
        if (rule.HasCustomDetails)
        {
            if (rule.CustomDetails.Count > 20) Add(r, ValidationSeverity.Error, "DR-AR-018", "AnalyticRule", name, $"Rule defines {rule.CustomDetails.Count} customDetails; Sentinel supports at most 20.", p);
            foreach (var (ck, cv) in rule.CustomDetails)
            {
                if (string.IsNullOrWhiteSpace(ck) || !CustomDetailKeyRegex().IsMatch(ck))
                    Add(r, ValidationSeverity.Error, "DR-AR-028", "AnalyticRule", name, $"Invalid customDetails key '{ck}'. Sentinel requires 1-20 ASCII letters, digits, or underscores starting with a letter.", p);
                if (string.IsNullOrWhiteSpace(cv))
                    Add(r, ValidationSeverity.Error, "DR-AR-028", "AnalyticRule", name, $"customDetails key '{ck}' must map to a non-empty KQL column name.", p);
            }
        }
        foreach (var ignored in rule.IgnoredSettings ?? []) Add(r, ValidationSeverity.Warning, "DR-LD-003", "AnalyticRule", name, ignored, p);
        if (rule.HasWarnings) foreach (var w in rule.Warnings) Add(r, ValidationSeverity.Warning, "DR-CV-001", "AnalyticRule", name, w, p);
        return r;
    }

    public ValidationReport ValidateHuntingQuery(HuntingQueryDefinition h, ValidationReport? existing = null)
        => ValidateHuntingQueryCore(h, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    private static ValidationReport ValidateHuntingQueryCore(HuntingQueryDefinition h, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(h.DisplayName) ? "(unnamed)" : h.DisplayName;
        if (string.IsNullOrWhiteSpace(h.DisplayName)) Add(r, ValidationSeverity.Error, "DR-HQ-001", "HuntingQuery", name, "Hunting query displayName is required.", h.SourcePath);
        if (string.IsNullOrWhiteSpace(h.Query)) Add(r, ValidationSeverity.Error, "DR-HQ-002", "HuntingQuery", name, "Hunting query KQL body is required.", h.SourcePath);
        else KustoSchemaValidator.ValidateKqlWithSchema(h.Query, "HuntingQuery", name, h.SourcePath, r, schema);
        if (!string.IsNullOrWhiteSpace(h.Category) && !h.Category.Trim().Equals(Client.SentinelPayloadBuilder.HuntingCategory, StringComparison.OrdinalIgnoreCase))
            Add(r, ValidationSeverity.Warning, "DR-HQ-003", "HuntingQuery", name, $"Category '{h.Category.Trim()}' is not used. Sentinel only shows hunting queries in the category '{Client.SentinelPayloadBuilder.HuntingCategory}', so this one is deployed there.", h.SourcePath);
        if (h.HasWarnings) foreach (var w in h.Warnings) Add(r, ValidationSeverity.Warning, "DR-CV-001", "HuntingQuery", name, w, h.SourcePath);
        return r;
    }

    public ValidationReport ValidateThreatIntel(ThreatIntelIndicator ind, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(ind.Name) ? ind.RawValue : ind.Name;
        var stixResult = StixPatternValidator.Validate(ind.Pattern);
        if (!stixResult.IsValid)
        {
            var code = stixResult.IsSyntaxError ? "DR-TI-001" : "DR-TI-004";
            Add(r, ValidationSeverity.Error, code, "ThreatIntel", name, $"{stixResult.ErrorMessage} Pattern: '{ind.Pattern}'.");
        }
        if (ind.Confidence is < 0 or > 100) Add(r, ValidationSeverity.Error, "DR-TI-002", "ThreatIntel", name, $"Confidence {ind.Confidence} must be between 0 and 100.");
        if (ind.ValidUntil.HasValue && ind.ValidUntil.Value <= ind.ValidFrom) Add(r, ValidationSeverity.Warning, "DR-TI-003", "ThreatIntel", name, "Indicator valid_until is earlier than or equal to valid_from.");
        else if (!ind.Revoked && ind.ValidUntil.HasValue && ind.ValidUntil.Value < DateTimeOffset.UtcNow)
            Add(r, ValidationSeverity.Warning, "DR-TI-007", "ThreatIntel", name, $"Indicator expired at {ind.ValidUntil.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)} and is not revoked.");
        if (!string.IsNullOrWhiteSpace(ind.Id))
        {
            var trimmedId = ind.Id.Trim();
            if (!trimmedId.StartsWith("indicator--", StringComparison.OrdinalIgnoreCase) || !Guid.TryParse(trimmedId.AsSpan(11), out _))
                Add(r, ValidationSeverity.Warning, "DR-TI-005", "ThreatIntel", name, $"Indicator ID '{ind.Id}' does not match STIX 2.1 format 'indicator--<uuid>'; Drover will substitute a deterministic STIX UUID on upload.");
        }
        if (!string.IsNullOrWhiteSpace(ind.TlpLevel) && SentinelPayloadBuilder.ResolveTlpMarkingRef(ind.TlpLevel) is null)
            Add(r, ValidationSeverity.Warning, "DR-TI-006", "ThreatIntel", name, $"Unrecognised TLP level '{ind.TlpLevel}'. Expected TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, or TLP:RED.");
        if (!string.IsNullOrWhiteSpace(ind.PatternType) && !ind.PatternType.Trim().Equals("stix", StringComparison.OrdinalIgnoreCase))
            Add(r, ValidationSeverity.Error, "DR-TI-008", "ThreatIntel", name, $"Unsupported STIX indicator pattern_type '{ind.PatternType}'. Sentinel Threat Intelligence upload API requires 'stix'.");
        return r;
    }

    public ValidationReport ValidateWatchlist(WatchlistDefinition wl, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wl.Alias) ? "(unnamed)" : wl.Alias;
        if (string.IsNullOrWhiteSpace(wl.Alias) || !WatchlistAliasRegex().IsMatch(wl.Alias)) Add(r, ValidationSeverity.Error, "DR-WL-001", "Watchlist", name, "Watchlist alias must be alphanumeric (starting with a letter, 1-64 chars).", wl.SourcePath);
        if (!string.IsNullOrEmpty(wl.DisplayName) && wl.DisplayName.Length > 255)
            Add(r, ValidationSeverity.Warning, "DR-WL-009", "Watchlist", name, $"Watchlist displayName length ({wl.DisplayName.Length}) exceeds Sentinel's 255-character limit.", wl.SourcePath);
        if (!string.IsNullOrWhiteSpace(wl.DefaultDuration) && (!TryParseIsoDuration(wl.DefaultDuration, out var dur) || dur <= TimeSpan.Zero))
            Add(r, ValidationSeverity.Error, "DR-WL-008", "Watchlist", name, $"Invalid ISO-8601 defaultDuration '{wl.DefaultDuration}'. Example: P14D, P30D.", wl.SourcePath);

        if (wl.HeaderIssue is { } header) Add(r, ValidationSeverity.Error, "DR-WL-010", "Watchlist", name, header, wl.SourcePath);
        if (string.IsNullOrWhiteSpace(wl.ItemsSearchKey)) Add(r, ValidationSeverity.Error, "DR-WL-002", "Watchlist", name, "Watchlist itemsSearchKey is required.", wl.SourcePath);
        else if (wl.Items.Count == 0)
            Add(r, ValidationSeverity.Warning, "DR-WL-007", "Watchlist", name, "Watchlist contains no items.", wl.SourcePath);
        else
        {
            if (wl.HeaderIssue is null && wl.Items[0].Keys.Any(string.IsNullOrWhiteSpace))
                Add(r, ValidationSeverity.Error, "DR-WL-010", "Watchlist", name, "Watchlist header contains an empty column name (check for trailing commas or blank header cells).", wl.SourcePath);
            var hasSearchKeyCol = wl.Items[0].Keys.Any(k => k.Equals(wl.ItemsSearchKey, StringComparison.OrdinalIgnoreCase));
            if (!hasSearchKeyCol)
                Add(r, ValidationSeverity.Error, "DR-WL-003", "Watchlist", name, $"itemsSearchKey '{wl.ItemsSearchKey}' does not exist in watchlist columns ({string.Join(", ", wl.Items[0].Keys)}).", wl.SourcePath);
            else
            {
                var blankCount = 0;
                var firstBlankRow = -1;
                var seenKeys = new HashSet<string>(wl.Items.Count, StringComparer.OrdinalIgnoreCase);
                var duplicateCount = 0;
                var sampleDuplicates = new List<string>(3);
                long estBytes = 0;

                for (var idx = 0; idx < wl.Items.Count; idx++)
                {
                    var row = wl.Items[idx];
                    object? keyVal = null;
                    if (!row.TryGetValue(wl.ItemsSearchKey, out keyVal))
                    {
                        foreach (var (k, v) in row)
                            if (k.Equals(wl.ItemsSearchKey, StringComparison.OrdinalIgnoreCase)) { keyVal = v; break; }
                    }
                    var keyStr = keyVal?.ToString()?.Trim();
                    if (string.IsNullOrEmpty(keyStr))
                    {
                        blankCount++;
                        if (firstBlankRow < 0) firstBlankRow = idx + 1;
                    }
                    else if (!seenKeys.Add(keyStr))
                    {
                        duplicateCount++;
                        if (sampleDuplicates.Count < 3) sampleDuplicates.Add(keyStr);
                    }
                    foreach (var (k, v) in row)
                    {
                        if (idx == 0) estBytes += k.Length + 1;
                        estBytes += (v?.ToString()?.Length ?? 0) + 1;
                    }
                    estBytes += 2;
                }

                if (blankCount > 0)
                    Add(r, ValidationSeverity.Error, "DR-WL-005", "Watchlist", name, $"{blankCount} row(s) have a missing or blank itemsSearchKey '{wl.ItemsSearchKey}' value (first at row {firstBlankRow}).", wl.SourcePath);
                if (duplicateCount > 0)
                    Add(r, ValidationSeverity.Warning, "DR-WL-006", "Watchlist", name, $"Found {duplicateCount} duplicate itemsSearchKey '{wl.ItemsSearchKey}' value(s) (e.g. {string.Join(", ", sampleDuplicates)}).", wl.SourcePath);
                if (estBytes > SentinelPayloadBuilder.WatchlistInlineRawContentLimitBytes)
                    Add(r, ValidationSeverity.Warning, "DR-WL-009", "Watchlist", name, $"Estimated watchlist CSV payload (~{(estBytes / 1_000_000.0).ToString("F1", CultureInfo.InvariantCulture)} MB) exceeds Sentinel's 3.8 MB inline rawContent limit and will require item-by-item API upload.", wl.SourcePath);
            }
        }
        return r;
    }

    public ValidationReport ValidateExchangeBlockEntry(ExchangeBlockEntry entry, ValidationReport? existing = null, IReadOnlySet<string>? protectedDomains = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(entry.Value) ? "(empty)" : entry.Value;
        var lt = Drover.Core.Loaders.ExchangeDomainLoader.NormalizeListType(entry.ListType);
        if (string.IsNullOrWhiteSpace(entry.Value))
        {
            Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, "Exchange block entry value is empty.", entry.SourcePath);
            return r;
        }

        if (lt.Equals("Url", StringComparison.OrdinalIgnoreCase))
        {
            if (entry.Value.Any(char.IsWhiteSpace))
                Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, $"Invalid URL block entry '{entry.Value}': contains whitespace.", entry.SourcePath);
            else if (!IsValidExchangeUrlEntry(entry.Value))
                Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, $"Invalid Exchange URL block entry '{entry.Value}'. Expected a host/domain or URL pattern (e.g. evil.example/login or https://evil.example/*).", entry.SourcePath);
        }
        else
        {
            var valid = entry.Value.Contains('@')
                ? Drover.Core.Loaders.ExchangeDomainLoader.IsValidEmail(entry.Value)
                : Drover.Core.Loaders.ExchangeDomainLoader.IsValidDomain(entry.Value);
            if (!valid)
                Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, $"Invalid Exchange sender domain or email '{entry.Value}'. Expected a valid domain (e.g. evil.example) or email address without wildcards.", entry.SourcePath);
        }

        if (!string.IsNullOrWhiteSpace(entry.Notes) && entry.Notes.Length > ExchangeOnlineRestClient.MaxNotesLength)
            Add(r, ValidationSeverity.Warning, "DR-EX-002", "ExchangeBlockDomain", name, $"Notes length ({entry.Notes.Length}) exceeds Exchange TABL's {ExchangeOnlineRestClient.MaxNotesLength}-character limit and will be truncated.", entry.SourcePath);

        if (!entry.Remove && entry.ExpirationDate.HasValue && entry.ExpirationDate.Value <= DateTimeOffset.UtcNow)
            Add(r, ValidationSeverity.Error, "DR-EX-003", "ExchangeBlockDomain", name, $"ExpirationDate '{entry.ExpirationDate.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture)}' is in the past.", entry.SourcePath);

        if (!entry.Remove && protectedDomains is { Count: > 0 })
        {
            var domainPart = lt == "Url" ? UrlHost(entry.Value) : entry.Value.Contains('@') ? entry.Value[(entry.Value.IndexOf('@') + 1)..] : entry.Value;
            if (protectedDomains.Contains(entry.Value) || protectedDomains.Contains(domainPart))
                Add(r, ValidationSeverity.Error, "DR-EX-004", "ExchangeBlockDomain", name, $"Refusing to block protected domain/sender '{entry.Value}'.", entry.SourcePath);
        }
        return r;
    }

    public ValidationReport ValidateAutomationRule(AutomationRuleDefinition rule, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
        if (string.IsNullOrWhiteSpace(rule.DisplayName)) Add(r, ValidationSeverity.Error, "DR-AU-001", "AutomationRule", name, "Automation rule displayName is required.", rule.SourcePath);
        if (rule.Order is < 1 or > 1000) Add(r, ValidationSeverity.Error, "DR-AU-002", "AutomationRule", name, $"Automation rule order {rule.Order} must be between 1 and 1000.", rule.SourcePath);
        if (rule.Actions.Count == 0) Add(r, ValidationSeverity.Error, "DR-AU-003", "AutomationRule", name, "Automation rule must contain at least one action.", rule.SourcePath);
        if (!string.IsNullOrWhiteSpace(rule.TriggersOn) && !ValidAutomationTriggersOn.Contains(rule.TriggersOn))
            Add(r, ValidationSeverity.Error, "DR-AU-004", "AutomationRule", name, $"Invalid automation rule triggersOn '{rule.TriggersOn}'. Must be Incidents or Alerts.", rule.SourcePath);
        if (!string.IsNullOrWhiteSpace(rule.TriggersWhen) && !ValidAutomationTriggersWhen.Contains(rule.TriggersWhen))
            Add(r, ValidationSeverity.Error, "DR-AU-004", "AutomationRule", name, $"Invalid automation rule triggersWhen '{rule.TriggersWhen}'. Must be Created or Updated.", rule.SourcePath);

        // Azure rejects anything else, but only once part of the bundle is already deployed
        void OneOf(string field, string? value, string[] allowed)
        {
            if (!string.IsNullOrWhiteSpace(value) && !allowed.Contains(value.Trim(), StringComparer.OrdinalIgnoreCase))
                Add(r, ValidationSeverity.Error, "DR-AU-009", "AutomationRule", name, $"Invalid {field} '{value}'. Allowed: {string.Join(", ", allowed)}.", rule.SourcePath);
        }
        for (var ci = 0; ci < rule.Conditions.Count; ci++)
        {
            var cond = rule.Conditions[ci];
            if (!string.IsNullOrWhiteSpace(cond.RawJson))
            {
                try
                {
                    using var doc = JsonDocument.Parse(cond.RawJson);
                    if (doc.RootElement.ValueKind != JsonValueKind.Object)
                        Add(r, ValidationSeverity.Error, "DR-AU-008", "AutomationRule", name, $"conditions[{ci}].rawJson must be a JSON object.", rule.SourcePath);
                }
                catch (JsonException ex)
                {
                    Add(r, ValidationSeverity.Error, "DR-AU-008", "AutomationRule", name, $"conditions[{ci}].rawJson is not valid JSON: {ex.Message}", rule.SourcePath);
                }
                continue;
            }
            OneOf($"conditions[{ci}].conditionType", cond.ConditionType, ["Property", "PropertyChanged", "PropertyArray", "PropertyArrayChanged", "Boolean"]);
            if (cond.ConditionType?.Trim().ToLowerInvariant() is "propertyarray" or "boolean")
            {
                Add(r, ValidationSeverity.Error, "DR-AU-008", "AutomationRule", name, $"conditions[{ci}] is of type '{cond.ConditionType}', which has no short form. Give it as conditionProperties or rawJson.", rule.SourcePath);
                continue;
            }
            if (string.IsNullOrWhiteSpace(cond.PropertyName))
                Add(r, ValidationSeverity.Error, "DR-AU-008", "AutomationRule", name, $"conditions[{ci}] requires a non-empty propertyName.", rule.SourcePath);
            if (string.Equals(cond.ConditionType, "PropertyArrayChanged", StringComparison.OrdinalIgnoreCase))
            {
                OneOf($"conditions[{ci}].propertyName", cond.PropertyName, ["Alerts", "Comments", "Labels", "Tactics"]);
                OneOf($"conditions[{ci}].changeType", cond.ChangeType, ["Added"]);
                continue;
            }
            var isPropChanged = string.Equals(cond.ConditionType, "PropertyChanged", StringComparison.OrdinalIgnoreCase);
            if (!isPropChanged && cond.PropertyValues.Count == 0)
                Add(r, ValidationSeverity.Error, "DR-AU-008", "AutomationRule", name, $"conditions[{ci}] ('{cond.PropertyName}') requires at least one entry in propertyValues.", rule.SourcePath);
            if (isPropChanged) OneOf($"conditions[{ci}].changeType", cond.ChangeType, ["ChangedFrom", "ChangedTo"]);
            OneOf($"conditions[{ci}].operator", cond.Operator, ["Equals", "NotEquals", "Contains", "NotContains", "StartsWith", "NotStartsWith", "EndsWith", "NotEndsWith"]);
        }

        var seenOrders = new HashSet<int>();
        for (var i = 0; i < rule.Actions.Count; i++)
        {
            var act = rule.Actions[i];
            if (!seenOrders.Add(act.Order))
                Add(r, ValidationSeverity.Warning, "DR-AU-007", "AutomationRule", name, $"Duplicate automation action order {act.Order}.", rule.SourcePath);
            if (!ValidAutomationActionTypes.Contains(act.ActionType))
                Add(r, ValidationSeverity.Error, "DR-AU-005", "AutomationRule", name, $"Unsupported automation actionType '{act.ActionType}' at actions[{i}]. Allowed: ModifyProperties, RunPlaybook, AddIncidentTask.", rule.SourcePath);
            else if (act.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(act.LogicAppResourceId) || !act.LogicAppResourceId.TrimStart().StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase))
                    Add(r, ValidationSeverity.Error, "DR-AU-005", "AutomationRule", name, $"RunPlaybook action at actions[{i}] requires a valid ARM logicAppResourceId starting with '/subscriptions/'.", rule.SourcePath);
            }
            else if (act.ActionType.Equals("AddIncidentTask", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(act.TaskTitle))
                    Add(r, ValidationSeverity.Error, "DR-AU-006", "AutomationRule", name, $"AddIncidentTask action at actions[{i}] requires a non-empty taskTitle.", rule.SourcePath);
                if (rule.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase))
                    Add(r, ValidationSeverity.Error, "DR-AU-006", "AutomationRule", name, "AddIncidentTask actions are only supported when triggersOn is 'Incidents'.", rule.SourcePath);
            }
            else if (act.ActionType.Equals("ModifyProperties", StringComparison.OrdinalIgnoreCase))
            {
                OneOf($"actions[{i}].severity", act.Severity, ["High", "Medium", "Low", "Informational"]);
                OneOf($"actions[{i}].status", act.Status, ["New", "Active", "Closed"]);
                OneOf($"actions[{i}].classification", act.Classification, ["Undetermined", "TruePositive", "BenignPositive", "FalsePositive"]);
                OneOf($"actions[{i}].classificationReason", act.ClassificationReason, ["SuspiciousActivity", "SuspiciousButExpected", "IncorrectAlertLogic", "InaccurateData"]);
                var hasAnyProp = !string.IsNullOrWhiteSpace(act.Severity) || !string.IsNullOrWhiteSpace(act.Status) ||
                    !string.IsNullOrWhiteSpace(act.Classification) || !string.IsNullOrWhiteSpace(act.OwnerObjectId) || act.Labels.Count > 0;
                if (!hasAnyProp)
                    Add(r, ValidationSeverity.Warning, "DR-AU-007", "AutomationRule", name, $"ModifyProperties action at actions[{i}] does not set any incident properties or labels.", rule.SourcePath);
            }
        }
        return r;
    }

    public ValidationReport ValidateWorkbook(WorkbookDefinition wb, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wb.DisplayName) ? "(unnamed)" : wb.DisplayName;
        if (string.IsNullOrWhiteSpace(wb.DisplayName)) Add(r, ValidationSeverity.Error, "DR-WB-001", "Workbook", name, "Workbook displayName is required.", wb.SourcePath);
        try
        {
            using var doc = JsonDocument.Parse(wb.SerializedData);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                Add(r, ValidationSeverity.Error, "DR-WB-002", "Workbook", name, $"Workbook serializedData must be a JSON object (found {doc.RootElement.ValueKind}).", wb.SourcePath);
        }
        catch (Exception ex) { Add(r, ValidationSeverity.Error, "DR-WB-002", "Workbook", name, $"Workbook serializedData is not valid JSON: {ex.Message}", wb.SourcePath); }
        return r;
    }

    public ValidationReport ValidateParser(KqlParserDefinition p, ValidationReport? existing = null)
        => ValidateParserCore(p, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    private static ValidationReport ValidateParserCore(KqlParserDefinition p, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(p.FunctionAlias) ? "(unnamed)" : p.FunctionAlias;
        if (string.IsNullOrWhiteSpace(p.FunctionAlias)) Add(r, ValidationSeverity.Error, "DR-KP-001", "KqlParser", name, "KQL parser functionAlias is required.", p.SourcePath);
        else if (!KqlIdentifierRegex().IsMatch(p.FunctionAlias.Trim())) Add(r, ValidationSeverity.Error, "DR-KP-003", "KqlParser", name, $"Invalid KQL parser functionAlias '{p.FunctionAlias}'. Must start with an ASCII letter or underscore and contain only letters, digits, or underscores (max 128 chars).", p.SourcePath);
        if (string.IsNullOrWhiteSpace(p.Query)) Add(r, ValidationSeverity.Error, "DR-KP-002", "KqlParser", name, "KQL parser query is required.", p.SourcePath);
        else KustoSchemaValidator.ValidateKqlWithSchema(p.Query, "KqlParser", name, p.SourcePath, r, schema, functionParameters: p.FunctionParameters);
        return r;
    }

    /// <summary>The host in a URL block entry, which needs neither a scheme nor a path and can start with a wildcard.</summary>
    private static string UrlHost(string value)
    {
        var s = value.Trim(); var scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0) s = s[(scheme + 3)..];
        var end = s.IndexOfAny(['/', '?', '#']); if (end >= 0) s = s[..end];
        s = s[(s.LastIndexOf('@') + 1)..];
        var colon = s.LastIndexOf(':'); if (colon > 0) s = s[..colon];
        return s.TrimStart('*').Trim('.');
    }

    private static bool IsValidExchangeUrlEntry(string value)
    {
        var s = value.Trim();
        if (s.Length < 4 || s.Any(char.IsControl)) return false;
        var schemeSep = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep >= 0)
        {
            var scheme = s[..schemeSep];
            if (scheme.Length < 2 || !scheme.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.')) return false;
            s = s[(schemeSep + 3)..];
        }
        var slash = s.IndexOfAny(['/', '?', '#']);
        var hostPart = slash >= 0 ? s[..slash] : s;
        if (string.IsNullOrWhiteSpace(hostPart)) return false;
        // Strip optional :port (unless IPv6 bracketed)
        if (!hostPart.StartsWith('['))
        {
            var colon = hostPart.LastIndexOf(':');
            if (colon > 0) hostPart = hostPart[..colon];
        }
        // Strip leading wildcard prefix (`*.evil.example` or `*evil.example`)
        hostPart = hostPart.TrimStart('*').TrimStart('.');
        return hostPart.Length >= 4 && hostPart.Contains('.') && !hostPart.EndsWith('.');
    }

    private static readonly Dictionary<string, string> DefenderBetaKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        ["isEnabled"] = "status",
        ["period"] = "frequency",
        ["category"] = "tactics",
        ["mitreTechniques"] = "tactics",
        ["impactedAssets"] = "entityMappings",
        ["responseActions"] = "automatedActions"
    };

    private static readonly HashSet<string> DefenderNativeTables = new(StringComparer.OrdinalIgnoreCase)
    {
        "AlertEvidence", "AlertInfo", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
        "DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo",
        "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents",
        "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents"
    };

    public ValidationReport ValidateDefenderDetection(DefenderDetectionDefinition rule, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
        var p = rule.SourcePath;
        var body = rule.Body;

        if (string.IsNullOrWhiteSpace(DefenderDetectionDefinition.GetString(body, "displayName")))
            Add(r, ValidationSeverity.Error, "DR-DD-001", "DefenderDetection", name, "Defender custom detection 'displayName' is required.", p);
        else if (rule.DisplayName.Length > 256)
            Add(r, ValidationSeverity.Error, "DR-DD-001", "DefenderDetection", name, $"Defender detection displayName exceeds 256 characters ({rule.DisplayName.Length}).", p);

        if (body.ContainsKey("isEnabled"))
            Add(r, ValidationSeverity.Error, "DR-DD-007", "DefenderDetection", name, "'isEnabled' is deprecated and not supported in Graph v1.0. Use 'status: enabled' or 'status: disabled'.", p);

        var status = DefenderDetectionDefinition.GetString(body, "status");
        if (string.IsNullOrWhiteSpace(status))
            Add(r, ValidationSeverity.Error, "DR-DD-003", "DefenderDetection", name, "'status' is required (use 'enabled' or 'disabled').", p);
        else if (status.Equals(DefenderDetectionDefinition.StatusAutoDisabled, StringComparison.OrdinalIgnoreCase))
            Add(r, ValidationSeverity.Error, "DR-DD-003", "DefenderDetection", name, "'autoDisabled' is set by Defender and cannot be deployed. Use 'enabled' or 'disabled'.", p);
        else if (!status.Equals(DefenderDetectionDefinition.StatusEnabled, StringComparison.OrdinalIgnoreCase) &&
                 !status.Equals(DefenderDetectionDefinition.StatusDisabled, StringComparison.OrdinalIgnoreCase))
            Add(r, ValidationSeverity.Error, "DR-DD-003", "DefenderDetection", name, $"Invalid Defender detection status '{status}'. Must be 'enabled' or 'disabled'.", p);

        var query = rule.Query;
        if (string.IsNullOrWhiteSpace(query))
            Add(r, ValidationSeverity.Error, "DR-DD-002", "DefenderDetection", name, "'queryCondition.queryText' is required.", p);
        else
            KustoSchemaValidator.ValidateKql(query, "DefenderDetection", name, p, r);

        if (body["schedule"] is System.Text.Json.Nodes.JsonObject sched)
        {
            if (sched.ContainsKey("period"))
                Add(r, ValidationSeverity.Error, "DR-DD-007", "DefenderDetection", name, "'schedule.period' is from the beta API. Use 'schedule.frequency' with an ISO-8601 duration (PT0S, PT1H, PT3H, PT12H, or P1D).", p);
            var freqStr = DefenderDetectionDefinition.GetString(sched, "frequency");
            if (string.IsNullOrWhiteSpace(freqStr))
                Add(r, ValidationSeverity.Error, "DR-DD-004", "DefenderDetection", name, "'schedule.frequency' is required (e.g. PT0S, PT1H, PT3H, PT12H, or P1D).", p);
            else if (!TryParseIsoDuration(freqStr, out var freq))
                Add(r, ValidationSeverity.Error, "DR-DD-004", "DefenderDetection", name, $"Invalid ISO-8601 schedule.frequency '{freqStr}'. Expected PT0S, PT1H, PT3H, PT12H, or P1D.", p);
            else if (freq != TimeSpan.Zero)
            {
                if (freq < TimeSpan.FromMinutes(5) || freq > TimeSpan.FromDays(14))
                    Add(r, ValidationSeverity.Error, "DR-DD-004", "DefenderDetection", name, $"schedule.frequency '{freqStr}' must be PT0S (continuous) or between PT5M and P14D.", p);
                else if (freq.TotalHours is not (1 or 3 or 12 or 24) && !string.IsNullOrWhiteSpace(query) && QueryUsesDefenderTable(query))
                    Add(r, ValidationSeverity.Error, "DR-DD-004", "DefenderDetection", name, $"Queries over Defender XDR tables support only PT0S, PT1H, PT3H, PT12H, or P1D (got '{freqStr}').", p);
            }
        }
        else
        {
            Add(r, ValidationSeverity.Error, "DR-DD-004", "DefenderDetection", name, "'schedule.frequency' is required.", p);
        }

        if (body["detectionAction"] is not System.Text.Json.Nodes.JsonObject action)
        {
            Add(r, ValidationSeverity.Error, "DR-DD-005", "DefenderDetection", name, "'detectionAction.alertTemplate' is required.", p);
            return r;
        }

        foreach (var (k, replacement) in DefenderBetaKeys)
            if (action.ContainsKey(k))
                Add(r, ValidationSeverity.Error, "DR-DD-007", "DefenderDetection", name, $"'detectionAction.{k}' is from the beta API. Use 'detectionAction.{replacement}'.", p);

        if (action["alertTemplate"] is not System.Text.Json.Nodes.JsonObject tpl)
        {
            Add(r, ValidationSeverity.Error, "DR-DD-005", "DefenderDetection", name, "'detectionAction.alertTemplate' is required.", p);
            return r;
        }

        foreach (var (k, replacement) in DefenderBetaKeys)
            if (tpl.ContainsKey(k))
                Add(r, ValidationSeverity.Error, "DR-DD-007", "DefenderDetection", name, $"'detectionAction.alertTemplate.{k}' is from the beta API. Use '{replacement}'.", p);

        var title = DefenderDetectionDefinition.GetString(tpl, "title");
        if (string.IsNullOrWhiteSpace(title))
            Add(r, ValidationSeverity.Error, "DR-DD-005", "DefenderDetection", name, "'detectionAction.alertTemplate.title' is required.", p);
        else if (CountAlertPlaceholders(title) > 3)
            Add(r, ValidationSeverity.Error, "DR-DD-011", "DefenderDetection", name, "alertTemplate.title references more than 3 dynamic {{Column}} placeholders (Defender limit is 3).", p);

        var alertDesc = DefenderDetectionDefinition.GetString(tpl, "description");
        if (!string.IsNullOrWhiteSpace(alertDesc) && CountAlertPlaceholders(alertDesc) > 3)
            Add(r, ValidationSeverity.Error, "DR-DD-011", "DefenderDetection", name, "alertTemplate.description references more than 3 dynamic {{Column}} placeholders (Defender limit is 3).", p);

        var sev = DefenderDetectionDefinition.GetString(tpl, "severity");
        if (string.IsNullOrWhiteSpace(sev))
            Add(r, ValidationSeverity.Error, "DR-DD-006", "DefenderDetection", name, "'detectionAction.alertTemplate.severity' is required (informational, low, medium, or high).", p);
        else if (!ValidSeverities.Contains(sev))
            Add(r, ValidationSeverity.Error, "DR-DD-006", "DefenderDetection", name, $"Invalid alertTemplate.severity '{sev}'. Must be informational, low, medium, or high.", p);

        if (tpl["customDetails"] is System.Text.Json.Nodes.JsonObject cd && cd.Count > 20)
            Add(r, ValidationSeverity.Error, "DR-DD-011", "DefenderDetection", name, $"alertTemplate.customDetails has {cd.Count} entries (Defender limit is 20).", p);

        if (tpl["tactics"] is System.Text.Json.Nodes.JsonArray tactics)
        {
            foreach (var entry in tactics.OfType<System.Text.Json.Nodes.JsonObject>())
            {
                var tactic = DefenderDetectionDefinition.GetString(entry, "tactic");
                if (string.IsNullOrWhiteSpace(tactic) || !ValidTactics.Contains(tactic))
                    Add(r, ValidationSeverity.Error, "DR-DD-010", "DefenderDetection", name, $"Invalid MITRE ATT&CK tactic '{tactic ?? "(empty)"}' in detectionAction.alertTemplate.tactics.", p);
                if (entry["techniques"] is System.Text.Json.Nodes.JsonArray techs)
                {
                    foreach (var techObj in techs.OfType<System.Text.Json.Nodes.JsonObject>())
                    {
                        var tech = DefenderDetectionDefinition.GetString(techObj, "technique");
                        if (string.IsNullOrWhiteSpace(tech) || !TechniqueRegex().IsMatch(tech))
                            Add(r, ValidationSeverity.Error, "DR-DD-010", "DefenderDetection", name, $"Invalid MITRE ATT&CK technique '{tech ?? "(empty)"}' in detectionAction.alertTemplate.tactics.", p);
                        if (techObj["subTechniques"] is System.Text.Json.Nodes.JsonArray subs)
                        {
                            foreach (var subNode in subs)
                            {
                                var sub = subNode is System.Text.Json.Nodes.JsonValue sv && sv.TryGetValue<string>(out var s) ? s : null;
                                if (string.IsNullOrWhiteSpace(sub) || !SubTechniqueRegex().IsMatch(sub))
                                    Add(r, ValidationSeverity.Error, "DR-DD-010", "DefenderDetection", name, $"Invalid MITRE ATT&CK sub-technique '{sub ?? "(empty)"}' in detectionAction.alertTemplate.tactics.", p);
                            }
                        }
                    }
                }
            }
        }

        if (rule.AutomatedActions is { Count: > 0 } autoActions)
            Add(r, ValidationSeverity.Warning, "DR-DD-012", "DefenderDetection", name, $"This detection runs unattended automated response actions: {string.Join(", ", autoActions)}.", p);

        return r;
    }

    private static bool QueryUsesDefenderTable(string query)
    {
        foreach (Match m in KqlWordRegex().Matches(query))
            if (DefenderNativeTables.Contains(m.Value)) return true;
        return false;
    }

    private static int CountAlertPlaceholders(string text) =>
        AlertPlaceholderRegex().Matches(text).Select(m => m.Groups[1].Value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).Count();

    public static void LintKql(string query, string resourceType, string name, string? sourcePath, ValidationReport report)
        => KustoSchemaValidator.ValidateKql(query, resourceType, name, sourcePath, report);

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static bool TryParseIsoDuration(string? value, out TimeSpan duration)
    {
        duration = default;
        if (string.IsNullOrWhiteSpace(value)) return false;
        var s = value.AsSpan().Trim();
        if (s.Length < 3 || s[0] != 'P' || s[^1] == 'T') return false;
        // Fast path for standard non-negative P[nD][T[nH][nM][nS]] without XmlConvert allocations
        {
            long d = 0, h = 0, m = 0, sec = 0;
            var i = 1; var inTime = false; var ok = true; var anyDate = false; var anyTime = false;
            var timeStage = 0; // 0=none, 1=H, 2=M, 3=S
            while (i < s.Length)
            {
                if (s[i] == 'T') { if (inTime) { ok = false; break; } inTime = true; i++; continue; }
                long num = 0; var digits = 0;
                while (i < s.Length && char.IsAsciiDigit(s[i])) { num = num * 10 + (s[i++] - '0'); digits++; if (digits > 7) { ok = false; break; } }
                if (!ok || digits == 0 || i >= s.Length) { ok = false; break; }
                switch (s[i++])
                {
                    case 'D' when !inTime && !anyDate: d = num; anyDate = true; break;
                    case 'H' when inTime && timeStage < 1: h = num; anyTime = true; timeStage = 1; break;
                    case 'M' when inTime && timeStage < 2: m = num; anyTime = true; timeStage = 2; break;
                    case 'S' when inTime && timeStage < 3: sec = num; anyTime = true; timeStage = 3; break;
                    default: ok = false; break;
                }
                if (!ok) break;
            }
            if (ok && (anyDate || anyTime) && (!inTime || anyTime))
            {
                try { duration = new TimeSpan((int)d, (int)h, (int)m, (int)sec); return true; }
                catch (ArgumentOutOfRangeException) { return false; }
            }
        }
        try { duration = XmlConvert.ToTimeSpan(s.ToString()); return duration >= TimeSpan.Zero; }
        catch { return false; }
    }

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,63}\z")] private static partial Regex WatchlistAliasRegex();
    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,19}\z")] private static partial Regex CustomDetailKeyRegex();
    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]{0,127}\z")] private static partial Regex KqlIdentifierRegex();
    [GeneratedRegex(@"^T\d{4}(\.\d{3})?\z")] private static partial Regex TechniqueRegex();
    [GeneratedRegex(@"^T\d{4}\.\d{3}\z")] private static partial Regex SubTechniqueRegex();
    [GeneratedRegex(@"\b[A-Za-z_][A-Za-z0-9_]*\b")] private static partial Regex KqlWordRegex();
    [GeneratedRegex(@"\{\{([^{}]+)\}\}")] private static partial Regex AlertPlaceholderRegex();
}
