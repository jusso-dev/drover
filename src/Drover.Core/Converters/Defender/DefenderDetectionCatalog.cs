namespace Drover.Core.Converters.Defender;

/// <summary>Severity of a conversion or advisor finding. Error means the converted rule will not run as written.</summary>
public enum ConversionSeverity { Info, Warning, Error }

/// <summary>
/// One coded, explicit note about a lossy or risky conversion step. <see cref="Field"/> groups warnings by the rule area they
/// concern (query, schedule, entities, mitre, customDetails, title, description, trigger, suppression, grouping, incident, actions, scope)
/// so a sidecar restore can drop warnings for areas it restored exactly.
/// </summary>
public sealed record ConversionWarning(string Code, ConversionSeverity Severity, string Message, string Field = "")
{
    public override string ToString() => $"{Code} [{Severity}] {Message}";
}

/// <summary>
/// Facts about Microsoft Defender XDR custom detection rules (Graph <c>security/rules/detectionRules</c>) and the Sentinel
/// analytics-rule features they do or do not have. Sources, fetched 2026-12-06:
/// <list type="bullet">
/// <item>https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules (updated 2026-12-05)</item>
/// <item>https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables</item>
/// <item>https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender (Known issues)</item>
/// <item>https://learn.microsoft.com/en-us/azure/sentinel/ueba-reference#identityinfo-table ("Compare to unified schema")</item>
/// <item>https://learn.microsoft.com/en-us/azure/sentinel/entities-reference</item>
/// <item>https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib/main/api-reference/v1.0/resources/security-detectionrule.md and linked resource pages</item>
/// </list>
/// </summary>
public static class DefenderDetectionCatalog
{
    public const string DetectionRulesPath = "v1.0/security/rules/detectionRules";
    public const string GraphReadPermission = "CustomDetection.Read.All";
    public const string GraphWritePermission = "CustomDetection.ReadWrite.All";

    /// <summary>"each rule can generate only 150 alerts each time it runs" (custom-detection-rules).</summary>
    public const int MaxAlertsPerRun = 150;
    /// <summary>"Each rule is limited to up to 20 key-value pairs of custom details" / combined 4 KB per alert, else the whole array is dropped.</summary>
    public const int MaxCustomDetails = 20;
    public const int MaxCustomDetailsBytes = 4096;
    /// <summary>"You can reference up to three columns in each field" (dynamic title/description).</summary>
    public const int MaxDynamicColumnsPerField = 3;
    /// <summary>Custom detections: "Each entity supports up to four identifier and column pairs" (preview).</summary>
    public const int MaxDefenderIdentifiersPerEntity = 4;
    /// <summary>Sentinel: "You can currently use up to three identifiers for a given entity" (entities-reference).</summary>
    public const int MaxSentinelIdentifiersPerEntity = 3;
    // UNVERIFIED: Sentinel limit of 10 entity mappings per analytics rule (not re-fetched in this change).
    public const int MaxSentinelEntityMappings = 10;
    // UNVERIFIED: Sentinel limit of 20 custom details per analytics rule (not re-fetched in this change).
    public const int MaxSentinelCustomDetails = 20;

    /// <summary>Sentinel analytics-rule schedule limits (queryFrequency 5 min - 14 days, queryPeriod 5 min - 14 days).</summary>
    public static readonly TimeSpan SentinelMinFrequency = TimeSpan.FromMinutes(5), SentinelMaxFrequency = TimeSpan.FromDays(14), SentinelMaxPeriod = TimeSpan.FromDays(14);
    /// <summary>Custom frequency for Sentinel-only data: "any value from 5 minutes to 14 days".</summary>
    public static readonly TimeSpan CustomMinFrequency = TimeSpan.FromMinutes(5), CustomMaxFrequency = TimeSpan.FromDays(14);

    /// <summary>Fixed frequency -> lookback pairs that apply whenever a custom detection reads Defender XDR data.</summary>
    public static readonly (TimeSpan Frequency, TimeSpan Lookback)[] DefenderSchedules =
    [
        (TimeSpan.FromHours(1), TimeSpan.FromHours(4)),
        (TimeSpan.FromHours(3), TimeSpan.FromHours(12)),
        (TimeSpan.FromHours(12), TimeSpan.FromHours(48)),
        (TimeSpan.FromDays(1), TimeSpan.FromDays(30)),
    ];

    // UNVERIFIED: Graph v1.0 ruleSchedule documents only `frequency`; the beta page says lookback is "Not supported for near-real-time
    // rules with a zero frequency", so a zero duration is used for Continuous (NRT). Confirm against a live tenant.
    public const string NrtFrequency = "PT0S";

    /// <summary>Advanced hunting tables owned by Defender XDR (advanced-hunting-schema-tables). IdentityInfo exists in both; in AH it is the Defender table.</summary>
    public static readonly HashSet<string> DefenderTables = new(StringComparer.OrdinalIgnoreCase)
    {
        "AADSignInEventsBeta", "AADSpnSignInEventsBeta", "AgentsInfo", "AlertEvidence", "AlertInfo", "BehaviorEntities", "BehaviorInfo",
        "CallActivityEvents", "CampaignInfo", "CloudAppEvents", "CloudAuditEvents", "CloudDnsEvents", "CloudKeyVaultEvents",
        "CloudPolicyEnforcementEvents", "CloudProcessEvents", "CloudStorageAggregatedEvents", "DataSecurityBehaviors", "DataSecurityEvents",
        "DeviceBaselineComplianceAssessment", "DeviceBaselineComplianceAssessmentKB", "DeviceBaselineComplianceProfiles", "DeviceEvents",
        "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents",
        "DeviceNetworkInfo", "DeviceProcessEvents", "DeviceRegistryEvents", "DeviceTvmBrowserExtensions", "DeviceTvmBrowserExtensionsKB",
        "DeviceTvmCertificateInfo", "DeviceTvmHardwareFirmware", "DeviceTvmInfoGathering", "DeviceTvmInfoGatheringKB",
        "DeviceTvmSecureConfigurationAssessment", "DeviceTvmSecureConfigurationAssessmentKB", "DeviceTvmSoftwareEvidenceBeta",
        "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilitiesKB", "DisruptionAndResponseEvents",
        "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents", "EmailUrlInfo", "EntraIdSignInEvents", "EntraIdSpnSignInEvents",
        "ExposureGraphEdges", "ExposureGraphNodes", "FileMaliciousContentInfo", "GraphAPIAuditEvents", "IdentityAccountInfo",
        "IdentityDirectoryEvents", "IdentityEvents", "IdentityInfo", "IdentityLogonEvents", "IdentityQueryEvents", "MessageContents",
        "MessageEvents", "MessagePostDeliveryEvents", "MessageUrlInfo", "OAuthAppInfo", "UrlClickEvents"
    };

    // UNVERIFIED: tables that exist only in advanced hunting and are not streamed to Log Analytics by the Defender XDR connector.
    private static readonly string[] AdvancedHuntingOnlyPrefixes = ["DeviceTvm", "DeviceBaselineCompliance", "ExposureGraph", "AADSignInEventsBeta", "AADSpnSignInEventsBeta", "OAuthAppInfo", "AgentsInfo"];
    public static bool IsAdvancedHuntingOnly(string table) => AdvancedHuntingOnlyPrefixes.Any(p => table.StartsWith(p, StringComparison.OrdinalIgnoreCase));

    /// <summary>Advanced hunting built-in functions with no Log Analytics equivalent.</summary>
    public static readonly HashSet<string> AdvancedHuntingFunctions = new(StringComparer.OrdinalIgnoreCase) { "FileProfile", "DeviceFromIP", "AssignedIPAddresses", "SeenBy" };

    public static bool IsDefenderTable(string table) => DefenderTables.Contains(table);
    /// <summary>Microsoft Defender for Endpoint tables (Device*): need DeviceId + ReportId for device-group scoping and the process tree.</summary>
    public static bool IsMdeTable(string table) => IsDefenderTable(table) && table.StartsWith("Device", StringComparison.OrdinalIgnoreCase);

    /// <summary>Tables that support Continuous (NRT) frequency.</summary>
    public static readonly HashSet<string> NrtDefenderTables = new(StringComparer.OrdinalIgnoreCase)
    {
        "AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceLogonEvents",
        "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceInfo", "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents",
        "EmailPostDeliveryEvents", "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents"
    };
    public static readonly HashSet<string> NrtSentinelTables = new(StringComparer.OrdinalIgnoreCase)
    {
        "ABAPAuditLog_C", "ABAPChangeDocsLog_CL", "AuditLogs", "AWSCloudTrail", "AWSGuardDuty", "AzureActivity", "CommonSecurityLog", "GCPAuditLogs",
        "MicrosoftGraphActivityLogs", "OfficeActivity", "Okta_CL", "OktaV2_CL", "ProofpointPOD", "ProofPointTAPClicksPermitted_CL",
        "ProofPointTAPMessagesDelivered_CL", "SecurityAlert", "SecurityEvent", "SigninLogs"
    };

    /// <summary>Strong identifier columns that let the wizard map an impacted asset automatically.</summary>
    public static readonly HashSet<string> ImpactedAssetColumns = new(StringComparer.Ordinal)
    {
        "DeviceId", "DeviceName", "RemoteDeviceName",
        "RecipientEmailAddress", "SenderFromAddress", "SenderMailFromAddress", "SenderObjectId", "RecipientObjectId",
        "AccountObjectId", "AccountSid", "AccountUpn", "InitiatingProcessAccountSid", "InitiatingProcessAccountUpn"
    };

    /// <summary>IdentityInfo: Log Analytics column -> unified advanced hunting column (ueba-reference, "Compare to unified schema").</summary>
    public static readonly IReadOnlyDictionary<string, string> IdentityInfoLaToAh = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["AccountCloudSID"] = "CloudSid", ["AccountCreationTime"] = "CreatedDateTime", ["AccountSID"] = "OnPremSid", ["AccountTenantId"] = "TenantId",
        ["AccountUPN"] = "AccountUpn", ["AdditionalMailAddresses"] = "OtherMailAddresses", ["MailAddress"] = "EmailAddress",
        ["OnPremisesAccountObjectId"] = "OnPremObjectId", ["OnPremisesDistinguishedName"] = "DistinguishedName", ["RiskState"] = "RiskStatus",
        ["SAMAccountName"] = "AccountName", ["SourceSystem"] = "IdentityEnvironment", ["StreetAddress"] = "Address", ["Type"] = "IdentityType",
        ["UserType"] = "TenantMembershipType",
    };

    /// <summary>
    /// Reverse map. <c>AccountName</c> and <c>TenantId</c> are left out: both names also exist in the Log Analytics table with a different meaning
    /// (LA AccountName is the user name, LA TenantId is the workspace tenant), so they are reported as ambiguous instead.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string> IdentityInfoAhToLa =
        IdentityInfoLaToAh.Where(kv => kv.Value is not ("AccountName" or "TenantId")).ToDictionary(kv => kv.Value, kv => kv.Key, StringComparer.Ordinal);

    /// <summary>LA names that are also common columns in other tables: only renamed when IdentityInfo is the only table in the query.</summary>
    public static readonly HashSet<string> IdentityInfoAmbiguousLa = new(StringComparer.Ordinal) { "AccountTenantId", "RiskState", "SourceSystem", "StreetAddress", "Type", "UserType", "MailAddress", "TenantId" };
    public static readonly HashSet<string> IdentityInfoAmbiguousAh = new(StringComparer.Ordinal) { "RiskStatus", "IdentityEnvironment", "Address", "IdentityType", "TenantMembershipType", "EmailAddress", "TenantId", "AccountName" };

    /// <summary>LA IdentityInfo columns with no unified equivalent ("no longer exist" plus the "should be disregarded" list).</summary>
    public static readonly HashSet<string> IdentityInfoLaOnly = new(StringComparer.Ordinal)
    {
        "UserState", "UserStateChangedOn", "Applications", "EntityRiskScore", "ExtensionProperty", "InvestigationPriority", "InvestigationPriorityPercentile",
        "IsMFARegistered", "IsServiceAccount", "LastSeenDate", "OnPremisesExtensionAttributes", "RelatedAccounts", "ServicePrincipals", "Tags", "UACFlags"
    };

    /// <summary>Sentinel analytics-rule tactic enum values.</summary>
    public static readonly string[] SentinelTactics =
    [
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
        "Discovery", "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact", "PreAttack", "ImpairProcessControl", "InhibitResponseFunction"
    ];

    /// <summary>Normalises "Initial access", "initial-access", "InitialAccess" to the Sentinel enum value; null when unknown.</summary>
    public static string? NormalizeTactic(string? tactic)
    {
        if (string.IsNullOrWhiteSpace(tactic)) return null;
        var squashed = new string(tactic.Where(char.IsLetter).ToArray());
        return SentinelTactics.FirstOrDefault(t => t.Equals(squashed, StringComparison.OrdinalIgnoreCase));
    }

    public const string DocCustomDetections = "https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules";
    public const string DocKnownIssues = "https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender";
    public const string DocIdentityInfo = "https://learn.microsoft.com/azure/sentinel/ueba-reference#identityinfo-table";
    public const string DocCorrelation = "https://learn.microsoft.com/en-us/defender-xdr/exclude-analytics-rules-correlation";
}

/// <summary>Every DR-CONV / DR-ADV code with a one-line meaning (used by docs and tests to keep codes unique).</summary>
public static class DetectionCodes
{
    public static readonly IReadOnlyDictionary<string, string> All = new Dictionary<string, string>
    {
        ["DR-CONV-001"] = "Rule kind cannot be converted (only Scheduled and NRT analytics rules map to custom detections).",
        ["DR-CONV-002"] = "Frequency changed to a value the target supports.",
        ["DR-CONV-003"] = "Lookback (queryPeriod) cannot be expressed exactly in the target.",
        ["DR-CONV-004"] = "NRT requested but the query is not eligible for Continuous (NRT); converted to a scheduled rule.",
        ["DR-CONV-005"] = "NRT with Microsoft Sentinel data: Microsoft docs conflict on support.",
        ["DR-CONV-006"] = "Query filters on Timestamp/TimeGenerated; custom detections prefilter by ingestion_time() over the lookback.",
        ["DR-CONV-007"] = "TimeGenerated renamed to Timestamp for Defender XDR tables.",
        ["DR-CONV-008"] = "Query mixes Defender XDR and Sentinel tables.",
        ["DR-CONV-010"] = "Timestamp/TimeGenerated not shown to be in the query output.",
        ["DR-CONV-011"] = "DeviceId not shown to be in the output of a Defender for Endpoint (Device*) query.",
        ["DR-CONV-012"] = "ReportId not shown to be in the output of a Defender XDR query.",
        ["DR-CONV-013"] = "Query output columns could not be determined statically.",
        ["DR-CONV-014"] = "Sentinel scoping: project SentinelScope_CF so scoped analysts can see the alerts.",
        ["DR-CONV-015"] = "No impacted-asset strong identifier column in the output.",
        ["DR-CONV-020"] = "Entity type has no equivalent in the target; mapping dropped.",
        ["DR-CONV-021"] = "Entity identifier has no equivalent in the target; identifier dropped.",
        ["DR-CONV-022"] = "Entity identifier mapped to the closest equivalent.",
        ["DR-CONV-023"] = "Target entity limits exceeded; extra identifiers or mappings dropped.",
        ["DR-CONV-030"] = "Custom details exceed the target limit; extra pairs dropped.",
        ["DR-CONV-031"] = "Custom details over 4 KB per alert are dropped entirely by Defender XDR.",
        ["DR-CONV-032"] = "Dynamic title/description references more than 3 columns.",
        ["DR-CONV-033"] = "Alert details override column (tactics/severity from a column) has no equivalent.",
        ["DR-CONV-034"] = "Unknown severity; defaulted.",
        ["DR-CONV-040"] = "MITRE technique placed under a tactic by inference, or has no tactic.",
        ["DR-CONV-041"] = "MITRE tactic or technique not valid in the target; dropped.",
        ["DR-CONV-050"] = "Trigger threshold rewritten into the query.",
        ["DR-CONV-051"] = "Trigger threshold cannot be expressed; custom detections alert whenever rows are returned.",
        ["DR-CONV-052"] = "Suppression has no custom-detection equivalent.",
        ["DR-CONV-053"] = "Event grouping differs: custom detections raise an alert per result (max 150 per run).",
        ["DR-CONV-054"] = "Alert-only rule (createIncident: false) is not available for custom detections.",
        ["DR-CONV-055"] = "Incident alert grouping is not part of the Graph v1.0 detectionRule; configure it in the portal.",
        ["DR-CONV-056"] = "reopenClosedIncident has no custom-detection equivalent.",
        ["DR-CONV-057"] = "Defender correlation tag (#DONT_CORR# / #INC_CORR#) translated.",
        ["DR-CONV-060"] = "Workspace functions/parsers are not supported in custom detections.",
        ["DR-CONV-061"] = "Watchlist lookup (_GetWatchlist) in a custom detection.",
        ["DR-CONV-062"] = "Cross-resource query (workspace()/app()/cluster()/database()).",
        ["DR-CONV-063"] = "Basic, Auxiliary or data lake tier table.",
        ["DR-CONV-064"] = "IdentityInfo column renamed between Log Analytics and advanced hunting.",
        ["DR-CONV-065"] = "IdentityInfo column has no equivalent or is ambiguous; review manually.",
        ["DR-CONV-066"] = "IdentityInfo schema depends on portal and UEBA state.",
        ["DR-CONV-070"] = "Automated response actions dropped (Sentinel uses automation rules and playbooks).",
        ["DR-CONV-071"] = "Device-group scope (organizationalScope) dropped.",
        ["DR-CONV-072"] = "Recommended actions kept in metadata only.",
        ["DR-CONV-073"] = "Defender XDR table must be streamed to the workspace by the Defender XDR connector.",
        ["DR-CONV-074"] = "Advanced-hunting-only table or function: not available in Log Analytics.",
        ["DR-CONV-075"] = "Rule was auto-disabled by Defender XDR.",
        ["DR-CONV-076"] = "Schedule clamped to Sentinel limits.",
        ["DR-CONV-077"] = "Custom detections alert per result; Sentinel rule set to AlertPerResult.",
        ["DR-CONV-090"] = "Sentinel-only settings restored from the drover sidecar.",
        ["DR-CONV-091"] = "Sidecar not applied to an area edited after conversion.",
        ["DR-ADV-001"] = "Rule kind only exists in Sentinel.",
        ["DR-ADV-010"] = "Uses workspace functions/parsers.",
        ["DR-ADV-011"] = "Uses watchlists.",
        ["DR-ADV-012"] = "Cross-workspace or cross-resource query.",
        ["DR-ADV-013"] = "Suppression required.",
        ["DR-ADV-014"] = "Lookback longer than the Defender XDR schedule allows.",
        ["DR-ADV-015"] = "Basic/Auxiliary/data lake table.",
        ["DR-ADV-016"] = "Trigger threshold / alert-only / reopen / override-from-column features.",
        ["DR-ADV-020"] = "Only Defender XDR tables: custom detection gives response actions and no ingestion cost.",
        ["DR-ADV-021"] = "Continuous (NRT) eligible on a supported Defender table.",
        ["DR-ADV-022"] = "Mixed tables: a custom detection can query both without ingesting XDR data into Sentinel.",
        ["DR-ADV-023"] = "Sentinel-only data: both are viable.",
        ["DR-ADV-030"] = "Conversion effort (count of conversion warnings).",
    };
}
