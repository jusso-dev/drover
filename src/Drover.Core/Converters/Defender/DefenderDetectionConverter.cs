using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Converters.Defender;

public sealed class DetectionConversionOptions
{
    /// <summary>Rewrite a non-default Sentinel trigger (e.g. "more than 5 results") into the query. Off: warn only.</summary>
    public bool RewriteThreshold { get; set; } = true;
    /// <summary>Attach a sidecar with Sentinel-only settings so a later Defender -> Sentinel conversion can restore them.</summary>
    public bool IncludeSidecar { get; set; } = true;
    /// <summary>Optional workspace table plan lookup (Analytics/Basic/Auxiliary/...), from <c>ISentinelClient.ListTablesAsync</c>.</summary>
    public Func<string, string?>? TablePlan { get; set; }
    /// <summary>Workspace function/parser names (bundle parsers or live workspace) so bare references are reported as functions, not tables.</summary>
    public IReadOnlySet<string>? KnownFunctions { get; set; }
}

public sealed class SentinelToDefenderResult
{
    public required AnalyticRuleDefinition Source { get; init; }
    /// <summary>Null when the rule cannot be converted at all (see warnings).</summary>
    public DefenderDetectionRule? Rule { get; init; }
    public List<ConversionWarning> Warnings { get; init; } = [];
    public DetectionSidecar? Sidecar { get; init; }
    public bool HasErrors => Rule is null || Warnings.Any(w => w.Severity == ConversionSeverity.Error);

    /// <summary>File form: the Graph payload plus <c>@drover.warnings</c> and <c>@drover.sidecar</c> (never sent to Graph).</summary>
    public JsonObject ToFileJson()
    {
        var o = Rule?.ToGraphJson() ?? new JsonObject { ["displayName"] = Source.DisplayName };
        o["@drover.warnings"] = new JsonArray(Warnings.Select(w => (JsonNode)w.ToString()).ToArray());
        if (Sidecar is not null) o["@drover.sidecar"] = Sidecar.ToJson();
        return o;
    }
}

public sealed class DefenderToSentinelResult
{
    public required DefenderDetectionRule Source { get; init; }
    public required AnalyticRuleDefinition Rule { get; init; }
    public List<ConversionWarning> Warnings { get; init; } = [];
    public bool HasErrors => Warnings.Any(w => w.Severity == ConversionSeverity.Error);
}

/// <summary>
/// Sentinel-only settings captured at Sentinel -> Defender time. Areas that also exist on the Defender side (query, schedule, entities,
/// custom details, MITRE) carry a hash of what was emitted: they are restored only if the Defender rule still has exactly that value.
/// </summary>
public sealed class DetectionSidecar
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = false };
    public int Version { get; set; } = 1;
    public string SentinelId { get; set; } = "";
    public string Kind { get; set; } = "Scheduled";
    public string Query { get; set; } = ""; public string QueryHash { get; set; } = "";
    public string QueryFrequency { get; set; } = "PT1H"; public string QueryPeriod { get; set; } = "PT1H"; public string ScheduleHash { get; set; } = "";
    public List<EntityMappingDefinition> EntityMappings { get; set; } = []; public string EntitiesHash { get; set; } = "";
    public Dictionary<string, string> CustomDetails { get; set; } = []; public string CustomDetailsHash { get; set; } = "";
    public List<string> Tactics { get; set; } = []; public List<string> Techniques { get; set; } = []; public List<string> SubTechniques { get; set; } = []; public string MitreHash { get; set; } = "";
    public string TriggerOperator { get; set; } = "GreaterThan"; public int TriggerThreshold { get; set; }
    public bool SuppressionEnabled { get; set; } public string SuppressionDuration { get; set; } = "PT5H";
    public string EventGroupingAggregationKind { get; set; } = "SingleAlert";
    public IncidentConfigurationDefinition IncidentConfiguration { get; set; } = new();
    public string? AlertTacticsColumnName { get; set; } public string? AlertSeverityColumnName { get; set; }
    public string? AlertRuleTemplateName { get; set; } public string? TemplateVersion { get; set; }

    public JsonObject ToJson() => JsonSerializer.SerializeToNode(this, Json)!.AsObject();
    public static DetectionSidecar? FromJson(JsonNode? n) { try { return n is JsonObject o ? o.Deserialize<DetectionSidecar>(Json) : null; } catch (JsonException) { return null; } }
}

/// <summary>
/// Converts between Microsoft Sentinel Scheduled/NRT analytics rules and Microsoft Defender XDR custom detection rules
/// (Graph v1.0 <c>security/rules/detectionRules</c>). Every lossy step adds a coded <see cref="ConversionWarning"/>
/// (codes in <see cref="DetectionCodes"/>). Facts and limits are in <see cref="DefenderDetectionCatalog"/>.
/// </summary>
public static partial class DefenderDetectionConverter
{
    private sealed record EntityMap(string SentinelType, string Identifier, string Collection, string Property, bool Exact);

    // Sentinel identifiers: https://learn.microsoft.com/en-us/azure/sentinel/entities-reference
    // Graph properties: api-reference/v1.0/resources/security-*entitymapping.md
    private static readonly EntityMap[] EntityMaps =
    [
        new("Account", "Name", "accounts", "nameColumn", true), new("Account", "FullName", "accounts", "upnColumn", false),
        new("Account", "NTDomain", "accounts", "ntDomainColumn", true), new("Account", "DnsDomain", "accounts", "dnsDomainColumn", true),
        new("Account", "UPNSuffix", "accounts", "upnSuffixColumn", true), new("Account", "Sid", "accounts", "sidColumn", true),
        new("Account", "AadUserId", "accounts", "aadUserIdColumn", true),
        new("Host", "HostName", "hosts", "nameColumn", true), new("Host", "FullName", "hosts", "nameColumn", false),
        new("Host", "DnsDomain", "hosts", "dnsDomainColumn", true), new("Host", "NTDomain", "hosts", "ntDomainColumn", true),
        new("Host", "NetBiosName", "hosts", "netBiosNameColumn", true),
        new("IP", "Address", "ips", "addressColumn", true), new("IP", "AddressScope", "ips", "scopeColumn", true),
        new("URL", "Url", "urls", "addressColumn", true),
        new("File", "Name", "files", "nameColumn", true),
        new("AzureResource", "ResourceId", "azureResources", "resourceIdColumn", true),
        new("CloudApplication", "AppId", "cloudApplications", "appIdColumn", true), new("CloudApplication", "Name", "cloudApplications", "nameColumn", true),
        new("DNS", "DomainName", "dns", "domainNameColumn", true),
        new("RegistryKey", "Key", "registryValues", "keyColumn", false), new("RegistryValue", "Name", "registryValues", "valueNameColumn", true),
        new("Mailbox", "MailboxPrimaryAddress", "mailboxes", "primaryAddressColumn", true),
        new("MailCluster", "Query", "mailClusters", "queryColumn", true), new("MailCluster", "Source", "mailClusters", "sourceColumn", true),
        new("MailMessage", "NetworkMessageId", "mailMessages", "networkMessageIdColumn", true), new("MailMessage", "Recipient", "mailMessages", "recipientColumn", true),
        new("MailMessage", "Sender", "mailMessages", "senderColumn", true), new("MailMessage", "Subject", "mailMessages", "subjectColumn", true),
        new("SecurityGroup", "DistinguishedName", "securityGroups", "distinguishedNameColumn", true), new("SecurityGroup", "SID", "securityGroups", "sidColumn", true),
        new("SecurityGroup", "ObjectGuid", "securityGroups", "objectIdColumn", false),
        // Reverse-only: hash columns become a FileHash entity (Algorithm is not carried by Graph).
        new("FileHash", "Value", "files", "sha256Column", false), new("FileHash", "Value", "files", "sha1Column", false),
        new("FileHash", "Value", "processes", "sha256Column", false), new("FileHash", "Value", "processes", "sha1Column", false),
    ];

    [GeneratedRegex(@"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")] private static partial Regex PlaceholderRx();
    private const string DontCorr = "#DONT_CORR#", IncCorr = "#INC_CORR#";

    // =====================================================================================================
    // Sentinel -> Defender
    // =====================================================================================================

    public static SentinelToDefenderResult ToDefender(AnalyticRuleDefinition rule, DetectionConversionOptions? options = null)
    {
        options ??= new();
        var w = new List<ConversionWarning>();
        void Add(string code, ConversionSeverity sev, string field, string msg) => w.Add(new(code, sev, msg, field));

        var kind = string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind;
        if (!kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) && !kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            Add("DR-CONV-001", ConversionSeverity.Error, "kind", $"Rule kind '{kind}' has no custom-detection equivalent; only Scheduled and NRT analytics rules convert.");
            return new() { Source = rule, Warnings = w };
        }
        var isNrt = kind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
        var a = DetectionQueryAnalyzer.Analyze(rule.Query, options.KnownFunctions);
        var query = rule.Query ?? "";
        var renames = new Dictionary<string, string>(StringComparer.Ordinal);

        // --- data source checks ---
        if (a.Functions.Count > 0)
            Add("DR-CONV-060", ConversionSeverity.Error, "data", $"Query calls workspace functions/parsers ({string.Join(", ", a.Functions)}). Microsoft Sentinel custom functions are not supported in custom detections ({DefenderDetectionCatalog.DocKnownIssues}, Known issues). Inline the function body.");
        if (a.Watchlists.Count > 0)
            // UNVERIFIED: _GetWatchlist() availability inside Defender custom detections.
            Add("DR-CONV-061", ConversionSeverity.Warning, "data", $"Query reads watchlists ({string.Join(", ", a.Watchlists)}) via _GetWatchlist(); support in custom detections is unverified. Test it in advanced hunting before publishing.");
        if (a.HasCrossResource)
            Add("DR-CONV-062", ConversionSeverity.Error, "data", "Query uses workspace()/app()/cluster()/database()/resource(); advanced hunting queries the onboarded workspace only.");
        if (options.TablePlan is { } plan)
            foreach (var t in a.SentinelTables)
                if (plan(t) is { } p && !p.Equals("Analytics", StringComparison.OrdinalIgnoreCase))
                    Add("DR-CONV-063", ConversionSeverity.Error, "data", $"Table '{t}' is on the {p} plan; detections (analytics rules and custom detections) need Analytics-tier data.");

        if (a.IsMixed)
            Add("DR-CONV-008", ConversionSeverity.Info, "query", $"Query mixes Defender XDR tables ({string.Join(", ", a.DefenderTables)}) and Sentinel tables ({string.Join(", ", a.SentinelTables)}). A custom detection can query both without ingesting the XDR tables, but the rule gets the fixed Defender schedule and TimeGenerated is not renamed: Defender tables use Timestamp, Sentinel tables keep TimeGenerated. Review the query.");
        else if (a.OnlyDefenderData)
        {
            // In advanced hunting, Defender XDR tables expose Timestamp; TimeGenerated is the Log Analytics ingestion column.
            renames["TimeGenerated"] = "Timestamp";
        }

        // --- IdentityInfo (Log Analytics schema -> unified advanced hunting schema) ---
        if (a.Tables.Contains("IdentityInfo", StringComparer.OrdinalIgnoreCase))
        {
            var only = a.Tables.Count == 1;
            foreach (var (from, to) in DefenderDetectionCatalog.IdentityInfoLaToAh)
                if (only || !DefenderDetectionCatalog.IdentityInfoAmbiguousLa.Contains(from)) renames.TryAdd(from, to);
            Add("DR-CONV-066", ConversionSeverity.Info, "query", $"IdentityInfo differs between Log Analytics and advanced hunting: the unified version (Defender portal + UEBA) renames columns; without UEBA the UEBA fields are missing. See {DefenderDetectionCatalog.DocIdentityInfo}.");
        }

        if (renames.Count > 0)
        {
            var (q2, done) = DetectionQueryAnalyzer.RenameColumns(query, renames);
            query = q2;
            foreach (var r in done)
            {
                if (r == "TimeGenerated") Add("DR-CONV-007", ConversionSeverity.Info, "query", "Renamed TimeGenerated to Timestamp (Defender XDR tables use Timestamp in advanced hunting).");
                else Add("DR-CONV-064", ConversionSeverity.Warning, "query", $"IdentityInfo column '{r}' renamed to '{renames[r]}' (unified advanced hunting schema).");
            }
            renames = renames.Where(kv => done.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        }
        if (a.Tables.Contains("IdentityInfo", StringComparer.OrdinalIgnoreCase))
        {
            var names = KqlDependencyExtractor.ExtractNames(query);
            foreach (var n in names.Where(DefenderDetectionCatalog.IdentityInfoLaOnly.Contains))
                Add("DR-CONV-065", ConversionSeverity.Warning, "query", $"IdentityInfo column '{n}' does not exist in the unified advanced hunting schema; rewrite this part of the query.");
            if (a.Tables.Count > 1)
                foreach (var n in names.Where(DefenderDetectionCatalog.IdentityInfoAmbiguousLa.Contains))
                    Add("DR-CONV-065", ConversionSeverity.Warning, "query", $"Column '{n}' may be an IdentityInfo column renamed in advanced hunting ('{DefenderDetectionCatalog.IdentityInfoLaToAh.GetValueOrDefault(n, "?")}'), but the query reads other tables too, so it was not renamed. Review it.");
        }
        string Col(string c) => renames.TryGetValue(c, out var to) ? to : c;

        if (a.FiltersOnEventTime)
            Add("DR-CONV-006", ConversionSeverity.Info, "query", $"Query filters on Timestamp/TimeGenerated. Custom detections prefilter by ingestion_time() over the lookback, so events older than the filter can still be evaluated; only keep the filter if you need a narrower window ({DefenderDetectionCatalog.DocCustomDetections}).");
        if (rule.Description is { } d0 && (d0.StartsWith(DontCorr, StringComparison.Ordinal) || d0.StartsWith(IncCorr, StringComparison.Ordinal)))
            Add("DR-CONV-057", ConversionSeverity.Warning, "description", $"Description starts with a correlation tag ({(d0.StartsWith(DontCorr, StringComparison.Ordinal) ? DontCorr : IncCorr)}) that only applies to analytics rules ({DefenderDetectionCatalog.DocCorrelation}). Custom detections have a per-rule correlation setting (preview) that Graph v1.0 does not expose; set it in the portal. The tag is kept in the text.");

        // --- trigger threshold ---
        var op = string.IsNullOrWhiteSpace(rule.TriggerOperator) ? "GreaterThan" : rule.TriggerOperator;
        var isDefaultTrigger = isNrt || (op == "GreaterThan" && rule.TriggerThreshold == 0);
        if (!isDefaultTrigger)
        {
            var zeroRowAlert = op switch { "LessThan" => rule.TriggerThreshold > 0, "Equal" => rule.TriggerThreshold == 0, "NotEqual" => rule.TriggerThreshold != 0, _ => false };
            var kqlOp = op switch { "GreaterThan" => ">", "LessThan" => "<", "Equal" => "==", "NotEqual" => "!=", _ => null };
            if (zeroRowAlert)
                Add("DR-CONV-051", ConversionSeverity.Warning, "trigger", $"Trigger '{op} {rule.TriggerThreshold}' fires when the query returns no rows; custom detections only alert on returned rows, so that case is lost.");
            if (options.RewriteThreshold && kqlOp is not null && !(op == "Equal" && rule.TriggerThreshold == 0))
            {
                var (prefix, body) = DetectionQueryAnalyzer.SplitFinalExpression(query);
                query = $"{prefix}let _droverResults = materialize({body.Trim()});\n_droverResults\n| where toscalar(_droverResults | count) {kqlOp} {rule.TriggerThreshold}";
                Add("DR-CONV-050", ConversionSeverity.Warning, "trigger", $"Trigger '{op} {rule.TriggerThreshold}' has no custom-detection setting; rewrote the query to return rows only when the result count is {kqlOp} {rule.TriggerThreshold}.");
            }
            else if (!zeroRowAlert)
                Add("DR-CONV-051", ConversionSeverity.Warning, "trigger", $"Trigger '{op} {rule.TriggerThreshold}' has no custom-detection setting; the rule will alert whenever the query returns rows. Add the count condition to the query.");
        }

        // --- schedule ---
        string frequency;
        var freq = ParseOr(rule.QueryFrequency, TimeSpan.FromHours(1));
        var period = ParseOr(rule.QueryPeriod, freq);
        var hasDefenderData = a.DefenderTables.Count > 0;
        if (isNrt)
        {
            var blockers = a.NrtBlockers(ignoreComments: true);
            if (blockers.Count == 0)
            {
                frequency = DefenderDetectionCatalog.NrtFrequency;
                if (a.HasComments) { query = DetectionQueryAnalyzer.StripComments(query); Add("DR-CONV-004", ConversionSeverity.Info, "query", "Removed comments: Continuous (NRT) custom detections cannot contain comments."); }
                if (a.SentinelTables.Count > 0)
                    Add("DR-CONV-005", ConversionSeverity.Warning, "schedule", $"Continuous (NRT) on Sentinel table '{a.Tables[0]}': {DefenderDetectionCatalog.DocCustomDetections} lists it as NRT-capable, but {DefenderDetectionCatalog.DocKnownIssues} (Known issues) says NRT is not available for detections that include Sentinel data. Verify in the portal.");
            }
            else
            {
                frequency = "PT1H";
                Add("DR-CONV-004", ConversionSeverity.Warning, "schedule", $"NRT rule is not eligible for Continuous (NRT) custom detection: {string.Join("; ", blockers)}. Converted to run every hour (lookback 4h for Defender data).");
            }
        }
        else if (hasDefenderData)
        {
            var pick = DefenderDetectionCatalog.DefenderSchedules.FirstOrDefault(s => s.Frequency >= freq);
            if (pick == default) pick = DefenderDetectionCatalog.DefenderSchedules[^1];
            frequency = XmlConvert.ToString(pick.Frequency);
            if (pick.Frequency != freq)
                Add("DR-CONV-002", ConversionSeverity.Warning, "schedule", $"Frequency {Iso(freq)} is not available for rules on Defender XDR data (every 1h, 3h, 12h or 24h); using {frequency}.");
            if (period > pick.Lookback)
                Add("DR-CONV-003", ConversionSeverity.Warning, "schedule", $"Lookback {Iso(period)} exceeds the fixed {Iso(pick.Lookback)} lookback for a {frequency} custom detection on Defender data; older events are not evaluated.");
            else if (period < pick.Lookback && a.MaxAgo is null)
                Add("DR-CONV-003", ConversionSeverity.Info, "schedule", $"Lookback grows from {Iso(period)} to the fixed {Iso(pick.Lookback)} for a {frequency} custom detection; add a time filter if the narrower window matters.");
        }
        else
        {
            // Custom frequency (Sentinel-only data): 5 minutes - 14 days.
            frequency = XmlConvert.ToString(freq);
            var problems = new List<string>();
            if (freq < TimeSpan.FromHours(1) && period >= TimeSpan.FromHours(48)) problems.Add("frequencies under 1 hour allow a lookback under 48 hours");
            if (period != freq) problems.Add($"Graph v1.0 ruleSchedule has no lookback property, so the {Iso(period)} lookback must be set in the portal (the service derives a default from the frequency)");
            if (problems.Count > 0) Add("DR-CONV-003", ConversionSeverity.Warning, "schedule", $"Lookback {Iso(period)}: {string.Join("; ", problems)}.");
        }

        // --- required columns ---
        CheckRequiredColumns(DetectionQueryAnalyzer.Analyze(query, options.KnownFunctions), a, (c, s, m) => Add(c, s, "query", m));

        // --- severity / title / description ---
        var sev = rule.Severity?.Trim() ?? "";
        var gsev = sev.ToLowerInvariant() is "informational" or "low" or "medium" or "high" ? sev.ToLowerInvariant() : null;
        if (gsev is null) { gsev = "medium"; Add("DR-CONV-034", ConversionSeverity.Warning, "severity", $"Unknown severity '{rule.Severity}'; using medium."); }
        var title = rule.AlertDetailsOverride?.AlertDisplayNameFormat is { Length: > 0 } tf ? RenamePlaceholders(tf, Col) : rule.DisplayName;
        var alertDesc = rule.AlertDetailsOverride?.AlertDescriptionFormat is { Length: > 0 } df ? RenamePlaceholders(df, Col) : rule.Description ?? "";
        CheckPlaceholders(title, "title", Add); CheckPlaceholders(alertDesc, "description", Add);
        if (rule.AlertDetailsOverride?.AlertTacticsColumnName is { Length: > 0 } atc)
            Add("DR-CONV-033", ConversionSeverity.Warning, "override", $"Tactics taken from column '{atc}' (alertDetailsOverride) has no custom-detection equivalent; static tactics are used.");
        if (rule.AlertDetailsOverride?.AlertSeverityColumnName is { Length: > 0 } asc)
            Add("DR-CONV-033", ConversionSeverity.Warning, "override", $"Severity taken from column '{asc}' (alertDetailsOverride) has no custom-detection equivalent; static severity '{gsev}' is used.");

        var d = new DefenderDetectionRule
        {
            Id = rule.ResolveRuleId(), DisplayName = rule.DisplayName, Description = rule.Description ?? "",
            Status = rule.Enabled ? "enabled" : "disabled", QueryText = query, Frequency = frequency,
        };
        d.AlertTemplate.Title = title; d.AlertTemplate.Description = alertDesc; d.AlertTemplate.Severity = gsev;
        if (rule.Metadata.TryGetValue("defenderRecommendedActions", out var ra)) d.AlertTemplate.RecommendedActions = ra;

        // --- MITRE ---
        d.AlertTemplate.Tactics = BuildGraphTactics(rule, (c, s, m) => Add(c, s, "mitre", m));

        // --- entities ---
        d.AlertTemplate.EntityMappings = EntitiesToGraph(rule.EntityMappings, Col, (c, s, m) => Add(c, s, "entities", m));

        // --- custom details ---
        var details = rule.CustomDetails.ToList();
        if (details.Count > DefenderDetectionCatalog.MaxCustomDetails)
        {
            Add("DR-CONV-030", ConversionSeverity.Warning, "customDetails", $"{details.Count} custom details; custom detections allow {DefenderDetectionCatalog.MaxCustomDetails}. Dropped: {string.Join(", ", details.Skip(DefenderDetectionCatalog.MaxCustomDetails).Select(x => x.Key))}.");
            details = details.Take(DefenderDetectionCatalog.MaxCustomDetails).ToList();
        }
        foreach (var (k, v) in details) d.AlertTemplate.CustomDetails[k] = Col(v);
        if (details.Count > 0)
            Add("DR-CONV-031", ConversionSeverity.Info, "customDetails", $"Custom details over {DefenderDetectionCatalog.MaxCustomDetailsBytes / 1024} KB combined in one alert are all dropped by Defender XDR; keep values short.");

        // --- Sentinel-only behaviour ---
        if (rule.SuppressionEnabled)
            Add("DR-CONV-052", ConversionSeverity.Warning, "suppression", $"Suppression ({rule.SuppressionDuration}) has no custom-detection equivalent; custom detections only de-duplicate identical events. Expect more alerts.");
        if (!isNrt && (rule.EventGroupingAggregationKind ?? "SingleAlert").Equals("SingleAlert", StringComparison.OrdinalIgnoreCase))
            Add("DR-CONV-053", ConversionSeverity.Warning, "grouping", $"Event grouping 'SingleAlert' (one alert per run) differs: custom detections create alerts from result rows grouped by entities, up to {DefenderDetectionCatalog.MaxAlertsPerRun} per run. Aggregate in the query if you need one alert.");
        else
            Add("DR-CONV-053", ConversionSeverity.Info, "grouping", $"Custom detections generate at most {DefenderDetectionCatalog.MaxAlertsPerRun} alerts per run.");
        if (!rule.IncidentConfiguration.CreateIncident)
            Add("DR-CONV-054", ConversionSeverity.Warning, "incident", "Alert-only rule (createIncident: false): custom detection alerts are always correlated into incidents.");
        if (rule.IncidentConfiguration.GroupingConfiguration.Enabled)
        {
            var g = rule.IncidentConfiguration.GroupingConfiguration;
            Add("DR-CONV-055", ConversionSeverity.Warning, "incident", $"Incident alert grouping ({g.MatchingMethod}, {g.LookbackDuration}) is not part of the Graph v1.0 detectionRule; custom detection alert grouping is a portal preview setting. Configure it in the portal.");
            if (g.ReopenClosedIncident) Add("DR-CONV-056", ConversionSeverity.Warning, "incident", "reopenClosedIncident: custom detections never reopen closed incidents; a new incident is created.");
        }

        DetectionSidecar? sidecar = null;
        if (options.IncludeSidecar)
        {
            var g = d.ToGraphJson();
            sidecar = new()
            {
                SentinelId = rule.ResolveRuleId(), Kind = kind, Query = rule.Query ?? "", QueryHash = Hash(d.QueryText),
                QueryFrequency = rule.QueryFrequency, QueryPeriod = rule.QueryPeriod, ScheduleHash = Hash(d.Frequency),
                EntityMappings = rule.EntityMappings, EntitiesHash = Hash(g["detectionAction"]?["alertTemplate"]?["entityMappings"]),
                CustomDetails = rule.CustomDetails, CustomDetailsHash = Hash(g["detectionAction"]?["alertTemplate"]?["customDetails"]),
                Tactics = rule.Tactics, Techniques = rule.Techniques, SubTechniques = rule.SubTechniques, MitreHash = Hash(g["detectionAction"]?["alertTemplate"]?["tactics"]),
                TriggerOperator = op, TriggerThreshold = rule.TriggerThreshold, SuppressionEnabled = rule.SuppressionEnabled, SuppressionDuration = rule.SuppressionDuration,
                EventGroupingAggregationKind = rule.EventGroupingAggregationKind ?? "SingleAlert", IncidentConfiguration = rule.IncidentConfiguration,
                AlertTacticsColumnName = rule.AlertDetailsOverride?.AlertTacticsColumnName, AlertSeverityColumnName = rule.AlertDetailsOverride?.AlertSeverityColumnName,
                AlertRuleTemplateName = rule.AlertRuleTemplateName, TemplateVersion = rule.TemplateVersion,
            };
        }
        return new() { Source = rule, Rule = d, Warnings = w, Sidecar = sidecar };
    }

    /// <summary>Required-column checks for a query about to run as a custom detection (custom-detection-rules, "Required columns").</summary>
    internal static void CheckRequiredColumns(DetectionQueryAnalysis converted, DetectionQueryAnalysis original, Action<string, ConversionSeverity, string> add)
    {
        var anyUnknown = false;
        bool? Has(string c) { var h = converted.OutputHasColumn(c); if (h is null) anyUnknown = true; return h; }
        var ts = Has("Timestamp"); var tg = Has("TimeGenerated");
        if (ts == false && tg == false)
            add("DR-CONV-010", ConversionSeverity.Warning, "The query output has no Timestamp or TimeGenerated column; the alert time falls back to the lookback window. Project one of them.");
        if (original.DefenderTables.Count > 0)
        {
            var mde = original.DefenderTables.Where(DefenderDetectionCatalog.IsMdeTable).ToList();
            if (mde.Count > 0 && Has("DeviceId") == false)
                add("DR-CONV-011", ConversionSeverity.Warning, $"Defender for Endpoint table(s) {string.Join(", ", mde)}: project DeviceId (and ReportId) so alerts get the right device-group scope and process tree.");
            if (Has("ReportId") == false)
                add("DR-CONV-012", ConversionSeverity.Warning, "Defender XDR data: project ReportId (with Timestamp) from the triggering event so Defender can identify it; e.g. summarize (Timestamp, ReportId)=arg_max(Timestamp, ReportId) by ...");
            if (DefenderDetectionCatalog.ImpactedAssetColumns.All(c => converted.OutputHasColumn(c) == false))
                add("DR-CONV-015", ConversionSeverity.Info, "No impacted-asset strong identifier column (DeviceId, DeviceName, AccountObjectId, AccountSid, AccountUpn, RecipientEmailAddress, ...) in the output; map an impacted asset explicitly.");
        }
        if (original.SentinelTables.Count > 0 && converted.OutputHasColumn("SentinelScope_CF") != true)
            add("DR-CONV-014", ConversionSeverity.Info, "If Microsoft Sentinel scoping is configured, project SentinelScope_CF; otherwise alerts are unscoped and hidden from scoped analysts.");
        if (anyUnknown && converted.OutputIsShaped)
            add("DR-CONV-013", ConversionSeverity.Info, "Could not determine every output column statically (joins/evaluate/unknown operators); check required columns in advanced hunting.");
    }

    private static void CheckPlaceholders(string text, string field, Action<string, ConversionSeverity, string, string> add)
    {
        var cols = PlaceholderRx().Matches(text).Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).ToList();
        if (cols.Count > DefenderDetectionCatalog.MaxDynamicColumnsPerField)
            add("DR-CONV-032", ConversionSeverity.Warning, field, $"Dynamic alert {field} references {cols.Count} columns ({string.Join(", ", cols)}); custom detections allow {DefenderDetectionCatalog.MaxDynamicColumnsPerField} per field.");
    }

    private static string RenamePlaceholders(string text, Func<string, string> col) => PlaceholderRx().Replace(text, m => "{{" + col(m.Groups[1].Value) + "}}");

    private static List<DefenderMitreTactic> BuildGraphTactics(AnalyticRuleDefinition rule, Action<string, ConversionSeverity, string> add)
    {
        var tactics = new List<DefenderMitreTactic>();
        DefenderMitreTactic Tac(string name) { var t = tactics.FirstOrDefault(x => x.Tactic == name); if (t is null) tactics.Add(t = new() { Tactic = name }); return t; }
        // UNVERIFIED: Graph tactic string format. The docs show "Execution"; multi-word tactics are sent in the Sentinel enum form ("InitialAccess").
        foreach (var raw in rule.Tactics)
        {
            var n = DefenderDetectionCatalog.NormalizeTactic(raw);
            if (n is null) add("DR-CONV-041", ConversionSeverity.Warning, $"Unknown MITRE tactic '{raw}' dropped.");
            else Tac(n);
        }
        var (techs, subs) = SentinelPayloadBuilder.SplitTechniques(rule.Techniques, rule.SubTechniques);
        foreach (var tech in techs)
        {
            if (!MitreAttackMatrix.IsSentinelSupportedTechniqueId(tech)) { add("DR-CONV-041", ConversionSeverity.Warning, $"MITRE technique '{tech}' is not a valid ATT&CK technique id; dropped."); continue; }
            var known = MitreAttackMatrix.KnownTactics(tech);
            var homes = tactics.Where(t => known.Contains(t.Tactic, StringComparer.OrdinalIgnoreCase)).ToList();
            if (homes.Count == 0)
            {
                if (tactics.Count > 0) { homes.Add(tactics[0]); add("DR-CONV-040", ConversionSeverity.Info, $"Technique {tech} placed under tactic {tactics[0].Tactic} (Graph nests techniques under a tactic; no better match known)."); }
                else if (known.Count > 0) { homes.Add(Tac(known[0])); add("DR-CONV-040", ConversionSeverity.Info, $"Rule has no tactics; technique {tech} placed under {known[0]}."); }
                else { add("DR-CONV-040", ConversionSeverity.Warning, $"Technique {tech} has no tactic to nest under; dropped. Add a tactic."); continue; }
            }
            var mySubs = subs.Where(s => s.StartsWith(tech + ".", StringComparison.OrdinalIgnoreCase)).ToList();
            foreach (var h in homes) h.Techniques.Add(new() { Technique = tech, SubTechniques = mySubs });
        }
        return tactics;
    }

    private static Dictionary<string, List<Dictionary<string, string>>> EntitiesToGraph(List<EntityMappingDefinition> mappings, Func<string, string> col, Action<string, ConversionSeverity, string> add)
    {
        var result = new Dictionary<string, List<Dictionary<string, string>>>(StringComparer.Ordinal);
        foreach (var em in mappings)
        {
            string? collection = null; var item = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var fm in em.FieldMappings)
            {
                if (em.EntityType.Equals("FileHash", StringComparison.OrdinalIgnoreCase))
                {
                    if (fm.Identifier.Equals("Algorithm", StringComparison.OrdinalIgnoreCase)) continue;
                    var prop = fm.ColumnName.Contains("SHA256", StringComparison.OrdinalIgnoreCase) ? "sha256Column" : fm.ColumnName.Contains("SHA1", StringComparison.OrdinalIgnoreCase) ? "sha1Column" : null;
                    if (prop is null) { add("DR-CONV-021", ConversionSeverity.Warning, $"FileHash value column '{fm.ColumnName}' is not recognisably SHA1/SHA256; Graph file mappings only take sha1Column/sha256Column. Dropped."); continue; }
                    collection = "files"; item.TryAdd(prop, col(fm.ColumnName));
                    add("DR-CONV-022", ConversionSeverity.Info, $"FileHash ({fm.ColumnName}) mapped to a File entity {prop}; the Algorithm identifier is implied by the property.");
                    continue;
                }
                var m = EntityMaps.FirstOrDefault(x => x.SentinelType.Equals(em.EntityType, StringComparison.OrdinalIgnoreCase) && x.Identifier.Equals(fm.Identifier, StringComparison.OrdinalIgnoreCase));
                if (m is null)
                {
                    if (!EntityMaps.Any(x => x.SentinelType.Equals(em.EntityType, StringComparison.OrdinalIgnoreCase))) { add("DR-CONV-020", ConversionSeverity.Warning, $"Entity type '{em.EntityType}' has no Graph entityMappingConfiguration equivalent; mapping dropped."); collection = null; item.Clear(); break; }
                    add("DR-CONV-021", ConversionSeverity.Warning, $"{em.EntityType}.{fm.Identifier} ({fm.ColumnName}) has no Graph equivalent; identifier dropped.");
                    continue;
                }
                if (collection is not null && collection != m.Collection) { add("DR-CONV-021", ConversionSeverity.Warning, $"{em.EntityType}.{fm.Identifier} maps to a different Graph collection; identifier dropped."); continue; }
                collection = m.Collection;
                if (!item.TryAdd(m.Property, col(fm.ColumnName))) { add("DR-CONV-023", ConversionSeverity.Warning, $"{em.EntityType}.{fm.Identifier} ({fm.ColumnName}) maps to {m.Property}, already set to '{item[m.Property]}'; dropped."); continue; }
                if (!m.Exact) add("DR-CONV-022", ConversionSeverity.Info, $"{em.EntityType}.{fm.Identifier} mapped to {m.Collection}.{m.Property} (closest equivalent).");
            }
            if (collection is null || item.Count == 0) continue;
            if (item.Count > DefenderDetectionCatalog.MaxDefenderIdentifiersPerEntity)
            {
                add("DR-CONV-023", ConversionSeverity.Warning, $"{em.EntityType} maps {item.Count} identifiers; custom detections allow {DefenderDetectionCatalog.MaxDefenderIdentifiersPerEntity} per entity. Extra identifiers dropped.");
                item = item.Take(DefenderDetectionCatalog.MaxDefenderIdentifiersPerEntity).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
            }
            if (!result.TryGetValue(collection, out var list)) result[collection] = list = [];
            list.Add(item);
        }
        return result;
    }

    // =====================================================================================================
    // Defender -> Sentinel
    // =====================================================================================================

    public static DefenderToSentinelResult ToSentinel(DefenderDetectionRule src, DetectionSidecar? sidecar = null, DetectionConversionOptions? options = null)
    {
        options ??= new();
        var w = new List<ConversionWarning>();
        void Add(string code, ConversionSeverity sev, string field, string msg) => w.Add(new(code, sev, msg, field));
        var a = DetectionQueryAnalyzer.Analyze(src.QueryText, options.KnownFunctions);
        var query = src.QueryText ?? "";
        var renames = new Dictionary<string, string>(StringComparer.Ordinal);

        if (src.Status.Equals("autoDisabled", StringComparison.OrdinalIgnoreCase))
            Add("DR-CONV-075", ConversionSeverity.Warning, "status", "Defender XDR auto-disabled this rule (repeated failures); the Sentinel rule is created disabled. Fix the query before enabling.");

        foreach (var t in a.DefenderTables.Where(DefenderDetectionCatalog.IsAdvancedHuntingOnly))
            Add("DR-CONV-074", ConversionSeverity.Error, "data", $"Table '{t}' is only in advanced hunting; it is not streamed to Log Analytics, so a Sentinel analytics rule cannot read it.");
        foreach (var f in a.AdvancedHuntingFunctions)
            Add("DR-CONV-074", ConversionSeverity.Error, "data", $"Function '{f}()' exists only in advanced hunting.");
        var streamed = a.DefenderTables.Where(t => !DefenderDetectionCatalog.IsAdvancedHuntingOnly(t) && !t.Equals("IdentityInfo", StringComparison.OrdinalIgnoreCase)).ToList();
        if (streamed.Count > 0)
            Add("DR-CONV-073", ConversionSeverity.Info, "data", $"Defender XDR table(s) {string.Join(", ", streamed)} must be streamed to the workspace by the Microsoft Defender XDR connector (ingestion cost) for a Sentinel analytics rule to read them.");
        if (options.TablePlan is { } plan)
            foreach (var t in a.Tables)
                if (plan(t) is { } p && !p.Equals("Analytics", StringComparison.OrdinalIgnoreCase))
                    Add("DR-CONV-063", ConversionSeverity.Error, "data", $"Table '{t}' is on the {p} plan; analytics rules need Analytics-tier data.");

        if (a.OnlyDefenderData && a.Tables.Any(t => !t.Equals("IdentityInfo", StringComparison.OrdinalIgnoreCase)))
            // UNVERIFIED: Defender XDR tables in Log Analytics also carry a Timestamp column; TimeGenerated is used as the standard time column.
            renames["Timestamp"] = "TimeGenerated";
        if (a.Tables.Contains("IdentityInfo", StringComparer.OrdinalIgnoreCase))
        {
            var only = a.Tables.Count == 1;
            foreach (var (from, to) in DefenderDetectionCatalog.IdentityInfoAhToLa)
                if (only || !DefenderDetectionCatalog.IdentityInfoAmbiguousAh.Contains(from)) renames.TryAdd(from, to);
            Add("DR-CONV-066", ConversionSeverity.Info, "query", $"IdentityInfo differs between advanced hunting and Log Analytics (UEBA must be enabled for the Log Analytics table). See {DefenderDetectionCatalog.DocIdentityInfo}.");
            var names = KqlDependencyExtractor.ExtractNames(query);
            foreach (var n in names.Where(n => n is "AccountName" or "TenantId"))
                Add("DR-CONV-065", ConversionSeverity.Warning, "query", $"IdentityInfo column '{n}' means different things in the two schemas (unified {n} = Log Analytics {(n == "AccountName" ? "SAMAccountName" : "AccountTenantId")}); review manually.");
        }
        if (renames.Count > 0)
        {
            var (q2, done) = DetectionQueryAnalyzer.RenameColumns(query, renames);
            query = q2;
            foreach (var r in done)
            {
                if (r == "Timestamp") Add("DR-CONV-007", ConversionSeverity.Info, "query", "Renamed Timestamp to TimeGenerated (Log Analytics time column).");
                else Add("DR-CONV-064", ConversionSeverity.Warning, "query", $"IdentityInfo column '{r}' renamed to '{renames[r]}' (Log Analytics schema).");
            }
            renames = renames.Where(kv => done.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal);
        }
        string Col(string c) => renames.TryGetValue(c, out var to) ? to : c;

        // --- schedule ---
        string kind = "Scheduled", qf = "PT1H", qp = "PT1H";
        if (src.IsNrt) kind = "NRT";
        else
        {
            var f = ParseOr(src.Frequency, TimeSpan.FromHours(1));
            var fixedLb = a.DefenderTables.Count > 0 ? DefenderDetectionCatalog.DefenderSchedules.Where(s => s.Frequency == f).Select(s => (TimeSpan?)s.Lookback).FirstOrDefault() : null;
            var lb = TryParseDuration(src.Lookback, out var l) ? l : fixedLb ?? f;
            if (src.Lookback is null && fixedLb is null)
                Add("DR-CONV-003", ConversionSeverity.Info, "schedule", $"No lookback in the Graph rule; using the frequency ({Iso(f)}) as queryPeriod. Check the portal value.");
            if (f < DefenderDetectionCatalog.SentinelMinFrequency || f > DefenderDetectionCatalog.SentinelMaxFrequency)
            {
                var c = f < DefenderDetectionCatalog.SentinelMinFrequency ? DefenderDetectionCatalog.SentinelMinFrequency : DefenderDetectionCatalog.SentinelMaxFrequency;
                Add("DR-CONV-076", ConversionSeverity.Warning, "schedule", $"Frequency {Iso(f)} is outside Sentinel's 5 minutes - 14 days; using {Iso(c)}."); f = c;
            }
            if (lb > DefenderDetectionCatalog.SentinelMaxPeriod)
            {
                Add("DR-CONV-003", ConversionSeverity.Warning, "schedule", $"Lookback {Iso(lb)} exceeds Sentinel's 14-day queryPeriod; using 14 days."); lb = DefenderDetectionCatalog.SentinelMaxPeriod;
            }
            if (lb < f) lb = f;
            qf = XmlConvert.ToString(f); qp = XmlConvert.ToString(lb);
        }

        // --- severity, title, description ---
        var sev = src.AlertTemplate.Severity?.Trim().ToLowerInvariant() switch { "informational" => "Informational", "low" => "Low", "medium" => "Medium", "high" => "High", _ => null };
        if (sev is null) { sev = "Medium"; Add("DR-CONV-034", ConversionSeverity.Warning, "severity", $"Unknown severity '{src.AlertTemplate.Severity}'; using Medium."); }

        var id = Guid.TryParse(src.Id, out var gid) ? gid.ToString() : DeterministicGuid.FromString($"defender-detection:{src.Id}").ToString();
        var rule = new AnalyticRuleDefinition
        {
            Id = id, DisplayName = string.IsNullOrWhiteSpace(src.DisplayName) ? src.Id : src.DisplayName, Description = src.Description ?? "",
            Kind = kind, Severity = sev, Enabled = src.Status.Equals("enabled", StringComparison.OrdinalIgnoreCase), Query = query,
            QueryFrequency = qf, QueryPeriod = qp, TriggerOperator = "GreaterThan", TriggerThreshold = 0,
            EventGroupingAggregationKind = "AlertPerResult", SourceFormat = "DefenderCustomDetection",
        };
        Add("DR-CONV-077", ConversionSeverity.Info, "grouping", "Custom detections raise alerts per result row; the analytics rule uses event grouping AlertPerResult.");
        if (!Guid.TryParse(src.Id, out _)) rule.Metadata["defenderDetectionId"] = src.Id;
        var title = RenamePlaceholders(src.AlertTemplate.Title ?? "", Col);
        var adesc = RenamePlaceholders(src.AlertTemplate.Description ?? "", Col);
        if (!string.IsNullOrWhiteSpace(title) && title != rule.DisplayName || !string.IsNullOrWhiteSpace(adesc) && adesc != rule.Description)
            rule.AlertDetailsOverride = new()
            {
                AlertDisplayNameFormat = !string.IsNullOrWhiteSpace(title) && title != rule.DisplayName ? title : null,
                AlertDescriptionFormat = !string.IsNullOrWhiteSpace(adesc) && adesc != rule.Description ? adesc : null,
            };
        CheckPlaceholders(title, "title", Add); CheckPlaceholders(adesc, "description", Add);
        if (!string.IsNullOrWhiteSpace(src.AlertTemplate.RecommendedActions))
        {
            rule.Metadata["defenderRecommendedActions"] = src.AlertTemplate.RecommendedActions!;
            Add("DR-CONV-072", ConversionSeverity.Info, "metadata", "recommendedActions has no analytics-rule property; kept in metadata.defenderRecommendedActions (put it in the description if analysts need it).");
        }
        if (!string.IsNullOrWhiteSpace(src.AlertTemplate.Category)) rule.Metadata["defenderCategory"] = src.AlertTemplate.Category!;

        // --- MITRE ---
        foreach (var t in src.AlertTemplate.Tactics)
        {
            var n = DefenderDetectionCatalog.NormalizeTactic(t.Tactic);
            if (n is null) { Add("DR-CONV-041", ConversionSeverity.Warning, "mitre", $"MITRE tactic '{t.Tactic}' is not a Sentinel tactic; dropped."); }
            else if (!rule.Tactics.Contains(n)) rule.Tactics.Add(n);
            foreach (var te in t.Techniques)
            {
                var ids = new List<string>();
                // Graph docs example nests "T1059.001" as a technique; accept it as a sub-technique.
                if (te.Technique.Contains('.')) ids.Add(te.Technique.Trim().ToUpperInvariant()); else if (!string.IsNullOrWhiteSpace(te.Technique)) AddUnique(rule.Techniques, te.Technique.Trim().ToUpperInvariant());
                ids.AddRange(te.SubTechniques.Select(s => s.Trim().ToUpperInvariant()));
                foreach (var s in ids)
                {
                    if (!MitreAttackMatrix.IsSentinelSupportedTechniqueId(s)) { Add("DR-CONV-041", ConversionSeverity.Warning, "mitre", $"MITRE id '{s}' is not supported by Sentinel; dropped."); continue; }
                    AddUnique(rule.SubTechniques, s); AddUnique(rule.Techniques, s[..s.IndexOf('.')]);
                }
            }
        }
        foreach (var bad in rule.Techniques.Where(t => !MitreAttackMatrix.IsSentinelSupportedTechniqueId(t)).ToList())
        { rule.Techniques.Remove(bad); Add("DR-CONV-041", ConversionSeverity.Warning, "mitre", $"MITRE technique '{bad}' is not supported by Sentinel; dropped."); }

        // --- entities ---
        rule.EntityMappings = EntitiesToSentinel(src.AlertTemplate.EntityMappings, Col, (c, s, m) => Add(c, s, "entities", m));

        // --- custom details ---
        var cds = src.AlertTemplate.CustomDetails.ToList();
        if (cds.Count > DefenderDetectionCatalog.MaxSentinelCustomDetails)
        {
            Add("DR-CONV-030", ConversionSeverity.Warning, "customDetails", $"{cds.Count} custom details; analytics rules allow {DefenderDetectionCatalog.MaxSentinelCustomDetails}. Extra pairs dropped.");
            cds = cds.Take(DefenderDetectionCatalog.MaxSentinelCustomDetails).ToList();
        }
        foreach (var (k, v) in cds) rule.CustomDetails[k] = Col(v);

        // --- Defender-only ---
        if (src.AutomatedActions.Count > 0)
            Add("DR-CONV-070", ConversionSeverity.Warning, "actions", $"Automated response actions ({string.Join(", ", src.AutomatedActions.Keys)}) have no analytics-rule equivalent; use an automation rule with a playbook.");
        if (src.DeviceGroups.Count > 0)
            Add("DR-CONV-071", ConversionSeverity.Warning, "scope", $"Device-group scope ({string.Join(", ", src.DeviceGroups)}) has no analytics-rule equivalent; filter devices in the query.");
        Add("DR-CONV-055", ConversionSeverity.Info, "incident", "Custom detection alert grouping (preview) is not exposed by Graph v1.0; incident grouping is left disabled. Configure grouping on the analytics rule if needed.");

        if (sidecar is not null) ApplySidecar(src, sidecar, rule, w);
        rule.Warnings = w.Select(x => x.ToString()).ToList();
        return new() { Source = src, Rule = rule, Warnings = w };
    }

    private static void ApplySidecar(DefenderDetectionRule src, DetectionSidecar s, AnalyticRuleDefinition rule, List<ConversionWarning> w)
    {
        var g = src.ToGraphJson();
        var tpl = g["detectionAction"]?["alertTemplate"];
        var restored = new List<string>(); var skipped = new List<string>();
        void Area(string name, bool match, Action restore, params string[] fields)
        {
            if (match) { restore(); restored.Add(name); w.RemoveAll(x => fields.Contains(x.Field)); }
            else skipped.Add(name);
        }
        Area("query", Hash(src.QueryText) == s.QueryHash, () => rule.Query = s.Query, "query");
        Area("schedule", Hash(src.Frequency) == s.ScheduleHash, () => { rule.Kind = s.Kind; rule.QueryFrequency = s.QueryFrequency; rule.QueryPeriod = s.QueryPeriod; }, "schedule");
        Area("entities", Hash(tpl?["entityMappings"]) == s.EntitiesHash, () => rule.EntityMappings = s.EntityMappings, "entities");
        Area("customDetails", Hash(tpl?["customDetails"]) == s.CustomDetailsHash, () => rule.CustomDetails = s.CustomDetails, "customDetails");
        Area("mitre", Hash(tpl?["tactics"]) == s.MitreHash, () => { rule.Tactics = s.Tactics; rule.Techniques = s.Techniques; rule.SubTechniques = s.SubTechniques; }, "mitre");
        // Sentinel-only settings: no Defender counterpart could have changed them.
        rule.TriggerOperator = s.TriggerOperator; rule.TriggerThreshold = s.TriggerThreshold;
        rule.SuppressionEnabled = s.SuppressionEnabled; rule.SuppressionDuration = s.SuppressionDuration;
        rule.EventGroupingAggregationKind = s.EventGroupingAggregationKind; rule.IncidentConfiguration = s.IncidentConfiguration;
        rule.AlertRuleTemplateName = s.AlertRuleTemplateName; rule.TemplateVersion = s.TemplateVersion;
        if (Guid.TryParse(s.SentinelId, out _) && src.Id == s.SentinelId) rule.Id = s.SentinelId;
        if (s.AlertTacticsColumnName is not null || s.AlertSeverityColumnName is not null)
        {
            rule.AlertDetailsOverride ??= new();
            rule.AlertDetailsOverride.AlertTacticsColumnName = s.AlertTacticsColumnName; rule.AlertDetailsOverride.AlertSeverityColumnName = s.AlertSeverityColumnName;
        }
        w.RemoveAll(x => x.Field is "grouping" or "incident");
        w.Add(new("DR-CONV-090", ConversionSeverity.Info, $"Restored Sentinel-only settings from the drover sidecar (trigger, suppression, event grouping, incident configuration{(restored.Count > 0 ? ", " + string.Join(", ", restored) : "")}).", "sidecar"));
        if (skipped.Count > 0)
            w.Add(new("DR-CONV-091", ConversionSeverity.Info, $"Sidecar not applied to {string.Join(", ", skipped)}: changed in Defender XDR after conversion, so the Defender value was converted instead.", "sidecar"));
    }

    private static List<EntityMappingDefinition> EntitiesToSentinel(Dictionary<string, List<Dictionary<string, string>>> graph, Func<string, string> col, Action<string, ConversionSeverity, string> add)
    {
        var result = new List<EntityMappingDefinition>();
        foreach (var (collection, items) in graph)
        {
            if (!EntityMaps.Any(m => m.Collection == collection))
            {
                add("DR-CONV-020", ConversionSeverity.Warning, $"Graph entity collection '{collection}' has no Sentinel entity type; {items.Count} mapping(s) dropped.");
                continue;
            }
            foreach (var item in items)
            {
                var perType = new Dictionary<string, EntityMappingDefinition>(StringComparer.Ordinal);
                foreach (var (prop, column) in item)
                {
                    var m = EntityMaps.Where(x => x.Collection == collection && x.Property == prop).OrderByDescending(x => x.Exact).FirstOrDefault();
                    if (m is null) { add("DR-CONV-021", ConversionSeverity.Warning, $"{collection}.{prop} ({column}) has no Sentinel identifier; dropped."); continue; }
                    if (!perType.TryGetValue(m.SentinelType, out var em)) perType[m.SentinelType] = em = new() { EntityType = m.SentinelType };
                    if (em.FieldMappings.Any(f => f.Identifier == m.Identifier)) { add("DR-CONV-023", ConversionSeverity.Warning, $"{collection}.{prop} ({column}) duplicates {m.SentinelType}.{m.Identifier}; dropped."); continue; }
                    em.FieldMappings.Add(new() { Identifier = m.Identifier, ColumnName = col(column) });
                    if (!m.Exact) add("DR-CONV-022", ConversionSeverity.Info, m.SentinelType == "FileHash"
                        ? $"{collection}.{prop} ({column}) mapped to FileHash.Value; add a FileHash.Algorithm column ({(prop.StartsWith("sha256") ? "SHA256" : "SHA1")}) for a strong identifier."
                        : $"{collection}.{prop} mapped to {m.SentinelType}.{m.Identifier} (closest equivalent).");
                }
                foreach (var em in perType.Values)
                {
                    if (em.FieldMappings.Count > DefenderDetectionCatalog.MaxSentinelIdentifiersPerEntity)
                    {
                        add("DR-CONV-023", ConversionSeverity.Warning, $"{em.EntityType} has {em.FieldMappings.Count} identifiers; Sentinel allows {DefenderDetectionCatalog.MaxSentinelIdentifiersPerEntity}. Dropped: {string.Join(", ", em.FieldMappings.Skip(DefenderDetectionCatalog.MaxSentinelIdentifiersPerEntity).Select(f => f.Identifier))}.");
                        em.FieldMappings = em.FieldMappings.Take(DefenderDetectionCatalog.MaxSentinelIdentifiersPerEntity).ToList();
                    }
                    result.Add(em);
                }
            }
        }
        if (result.Count > DefenderDetectionCatalog.MaxSentinelEntityMappings)
        {
            add("DR-CONV-023", ConversionSeverity.Warning, $"{result.Count} entity mappings; analytics rules allow {DefenderDetectionCatalog.MaxSentinelEntityMappings}. Extra mappings dropped.");
            result = result.Take(DefenderDetectionCatalog.MaxSentinelEntityMappings).ToList();
        }
        return result;
    }

    // =====================================================================================================
    // helpers
    // =====================================================================================================

    public static bool TryParseDuration(string? iso, out TimeSpan value)
    {
        value = default;
        if (string.IsNullOrWhiteSpace(iso)) return false;
        try { value = XmlConvert.ToTimeSpan(ContentLoadersNormalize(iso)); return true; } catch (FormatException) { return false; }
    }

    private static string ContentLoadersNormalize(string v) => Loaders.ContentLoaders.NormalizeDuration(v, v);
    private static TimeSpan ParseOr(string? iso, TimeSpan fallback) => TryParseDuration(iso, out var t) ? t : fallback;
    private static string Iso(TimeSpan t) => XmlConvert.ToString(t);
    private static void AddUnique(List<string> list, string v) { if (!list.Contains(v, StringComparer.OrdinalIgnoreCase)) list.Add(v); }

    internal static string Hash(string? s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s ?? "")))[..16];
    internal static string Hash(JsonNode? n) => Hash(n?.ToJsonString() ?? "");
}
