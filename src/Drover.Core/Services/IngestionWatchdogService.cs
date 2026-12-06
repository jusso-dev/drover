using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;
using Kusto.Language;
using YamlDotNet.Serialization;

namespace Drover.Core.Services;

// ---------------- expected-sources.yaml ----------------

/// <summary>
/// Expected-source inventory (<c>expected-sources.yaml</c>). Each source is a table, optionally narrowed to one computer and/or a KQL
/// <c>where</c> predicate, with the longest silence it may have before it counts as broken. See docs/ingestion-watchdog.md.
/// </summary>
public sealed class ExpectedSourcesConfig
{
    public ExpectedSourceDefaults Defaults { get; set; } = new();
    public ExpectedSourceDiscovery AutoDiscover { get; set; } = new();
    public List<ExpectedSource> Sources { get; set; } = [];
}

public sealed class ExpectedSourceDefaults
{
    public int MaxSilenceMinutes { get; set; } = 360;
    /// <summary>Informational, Low, Medium or High. Becomes the alert severity of the generated rule for that source.</summary>
    public string Severity { get; set; } = "Medium";
    public string? Owner { get; set; }
}

/// <summary>Adds sources that look steady in the workspace (Usage on most days, agents with Heartbeat on most days).</summary>
public sealed class ExpectedSourceDiscovery
{
    public bool Enabled { get; set; } = true;
    public int DiscoveryDays { get; set; } = 7;
    /// <summary>A table or computer reporting on at least this many of the last <see cref="DiscoveryDays"/> calendar days is "steady".</summary>
    public int MinActiveDays { get; set; } = 6;
    /// <summary>Silence allowed for a discovered table that reports on fewer than 75% of hours (daily batch sources).</summary>
    public int SparseMaxSilenceMinutes { get; set; } = 1560;
    public bool Heartbeat { get; set; } = true;
    /// <summary>Agents heartbeat once a minute (https://learn.microsoft.com/azure/azure-monitor/reference/tables/heartbeat).</summary>
    public int HeartbeatMaxSilenceMinutes { get; set; } = 60;
    public int MaxComputers { get; set; } = 500;
    public List<string> ExcludeTables { get; set; } = [];
}

public sealed class ExpectedSource
{
    public string? Name { get; set; }
    public string Table { get; set; } = "";
    public string? Computer { get; set; }
    /// <summary>KQL predicate appended as <c>| where (filter)</c>, e.g. <c>EventID == 4624</c>.</summary>
    public string? Filter { get; set; }
    public int? MaxSilenceMinutes { get; set; }
    public string? Severity { get; set; }
    public string? Owner { get; set; }

    /// <summary>config | discovered.</summary>
    [YamlIgnore] public string Origin { get; set; } = "config";
    /// <summary>How the watchdog observes it: table | computer | filter | usage (non-Analytics tables, watched through the Usage table).</summary>
    [YamlIgnore] public string Method { get; set; } = "";
    [YamlIgnore] public string Key { get; set; } = "";
    [YamlIgnore] public string? Plan { get; set; }
    [YamlIgnore] public string DisplayName => Name ?? (Computer is { Length: > 0 } c ? $"{Table} @ {c}" : Table) + (Filter is { Length: > 0 } && Name is null ? $" where {Filter}" : "");
}

// ---------------- report ----------------

public sealed class ExpectedSourceStatus
{
    public string Key { get; set; } = ""; public string Name { get; set; } = ""; public string Table { get; set; } = ""; public string? Computer { get; set; } public string? Filter { get; set; }
    public string Method { get; set; } = ""; public string Origin { get; set; } = ""; public string? Plan { get; set; }
    public int MaxSilenceMinutes { get; set; } public string Severity { get; set; } = ""; public string? Owner { get; set; }
    /// <summary>OK, Silent, NoData or Unknown (the evidence query failed).</summary>
    public string Status { get; set; } = "Unknown";
    public DateTimeOffset? LastSeen { get; set; } public long? SilentMinutes { get; set; } public DateTimeOffset? LastHeartbeat { get; set; }
    public string Evidence { get; set; } = "";
}

/// <summary>One data collection rule that sends data to this workspace, traced AMA -> DCR -> table.</summary>
public sealed class DcrTrace
{
    public string Id { get; set; } = ""; public string Name { get; set; } = ""; public string? Location { get; set; } public string? Kind { get; set; }
    /// <summary>Null when associations do not apply (Logs ingestion API / workspace transformation DCRs) or could not be read.</summary>
    public int? AssociationCount { get; set; }
    public List<string> Streams { get; set; } = []; public List<string> Tables { get; set; } = []; public List<string> TablesWithoutData { get; set; } = [];
    public bool CollectsForwardedEvents { get; set; }
    public double? TransformationErrors { get; set; }
}

public sealed class IngestionWatchdogReport
{
    public string WorkspaceName { get; set; } = ""; public DateTimeOffset GeneratedAt { get; set; } = DateTimeOffset.UtcNow; public int LookbackDays { get; set; }
    public List<ExpectedSourceStatus> Sources { get; set; } = [];
    public List<DcrTrace> Dcrs { get; set; } = [];
    public List<DoctorFinding> Findings { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
    /// <summary>The expected-source inventory actually used (config + discovered), for <c>--write-config</c> and generation.</summary>
    public List<ExpectedSource> Inventory { get; set; } = [];
    /// <summary>Schema read during the run (only when <see cref="IngestionWatchdogOptions.CaptureSchema"/>), for writing a new snapshot.</summary>
    [System.Text.Json.Serialization.JsonIgnore] public WorkspaceSchemaCache? CurrentSchema { get; set; }
    public int SchemaTablesCompared { get; set; }
    public string StatusQuery { get; set; } = "";
}

public sealed class IngestionWatchdogOptions
{
    public ExpectedSourcesConfig Config { get; set; } = new();
    /// <summary>Window for "dead table" checks (no Usage in N days), Operation and DCR error logs.</summary>
    public int LookbackDays { get; set; } = 14;
    public bool TraceDcrs { get; set; } = true;
    /// <summary>Reads DCR platform metrics (one ARM call per DCR that targets this workspace).</summary>
    public bool DcrMetrics { get; set; } = true;
    /// <summary>Previous schema snapshot; columns removed or retyped since then are reported.</summary>
    public WorkspaceSchemaCache? BaselineSchema { get; set; }
    /// <summary>Export the current schema (needed to compare with or write a snapshot).</summary>
    public bool CaptureSchema { get; set; }
    public bool IncludeWorkbooks { get; set; } = true;
}

/// <summary>Files <see cref="IngestionWatchdogService.Generate"/> produces; written by the CLI, deployed through <c>drover apply</c>.</summary>
public sealed class WatchdogArtifacts
{
    public AnalyticRuleDefinition Rule { get; set; } = new(); public string RuleYaml { get; set; } = "";
    public WorkbookDefinition Workbook { get; set; } = new(); public string WorkbookJson { get; set; } = "";
    /// <summary>datatable (inventory embedded in the query) or watchlist (inventory in <see cref="WatchlistCsv"/>).</summary>
    public string InventoryMode { get; set; } = "datatable";
    public string? WatchlistCsv { get; set; }
    public string ManifestSnippet { get; set; } = "";
    public List<string> Warnings { get; set; } = [];
}

/// <summary>
/// Silent-ingestion watchdog. Left-joins an expected-source inventory (config + discovery) against what actually arrived, traces
/// AMA -> DCR -> table, reads ingestion errors (Operation, DCRLogErrors, DCR metrics), compares the schema against a snapshot, and flags
/// content that reads empty or missing tables. Generates one analytic rule + one workbook that keep checking continuously.
/// Read-only; never throws on a failed read (each failure becomes a warning and the dependent check is skipped).
/// </summary>
public static class IngestionWatchdogService
{
    public const string WatchlistAlias = "DroverExpectedSources";
    /// <summary>Data Collection Rules / Associations REST API version (https://learn.microsoft.com/rest/api/monitor/data-collection-rules/list-by-subscription).</summary>
    public const string DcrApiVersion = "2024-03-11";
    /// <summary>Metrics - List (https://learn.microsoft.com/rest/api/monitor/metrics/list).</summary>
    public const string MetricsApiVersion = "2023-10-01";

    public const string CodeSilent = "DR-ING-001", CodeNoData = "DR-ING-002", CodeAgentAliveTableSilent = "DR-ING-003", CodeAgentDown = "DR-ING-004", CodeUsageOnly = "DR-ING-005",
        CodeDcrNoAssociations = "DR-ING-010", CodeDcrRegion = "DR-ING-011", CodeDcrTableNoData = "DR-ING-012", CodeOperationErrors = "DR-ING-013", CodeDcrLogErrors = "DR-ING-014",
        CodeDcrTransformErrors = "DR-ING-015", CodeWefInWindowsEvent = "DR-ING-016", CodeWindowsEventEmpty = "DR-ING-017", CodeDcrErrorLogsOff = "DR-ING-019",
        CodeColumnRemoved = "DR-ING-020", CodeColumnRetyped = "DR-ING-021", CodeTableRemoved = "DR-ING-022",
        CodeRuleMissingTable = "DR-ING-030", CodeRuleEmptyTable = "DR-ING-031", CodeContentMissingTable = "DR-ING-032", CodeContentEmptyTable = "DR-ING-033";

    private const string DocUsage = "https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage";
    private const string DocVmCollection = "https://learn.microsoft.com/azure/azure-monitor/vm/data-collection";
    private const string DocDcr = "https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-rule-overview";
    private const string DocDcrMonitor = "https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-monitor";
    private const string DocOperation = "https://learn.microsoft.com/azure/azure-monitor/reference/tables/operation";
    private const string DocPlans = "https://learn.microsoft.com/azure/azure-monitor/logs/data-platform-logs";
    private const string DocWef = "https://learn.microsoft.com/azure/sentinel/data-connectors-reference";
    private const string DocTables = "https://learn.microsoft.com/azure/azure-monitor/logs/manage-logs-tables";

    private static readonly HashSet<string> ValidSeverities = new(StringComparer.OrdinalIgnoreCase) { "Informational", "Low", "Medium", "High" };
    private static readonly Regex TableName = new("^[A-Za-z_][A-Za-z0-9_]{0,127}$", RegexOptions.Compiled);
    /// <summary>Bursty or bookkeeping tables that are not "sources": never auto-discovered.</summary>
    private static readonly HashSet<string> NotSources = new(StringComparer.OrdinalIgnoreCase)
    {
        "Usage", "Operation", "Heartbeat", "SecurityAlert", "SecurityIncident", "SentinelHealth", "SentinelAudit", "LAQueryLogs", "DCRLogErrors",
        "Watchlist", "ThreatIntelligenceIndicator", "ThreatIntelIndicators", "ThreatIntelObjects", "Anomalies", "AlertEvidence", "AlertInfo"
    };

    // ---------------- config ----------------

    public static ExpectedSourcesConfig LoadConfig(string path) => ParseConfig(File.ReadAllText(path));

    public static ExpectedSourcesConfig ParseConfig(string yaml)
    {
        var cfg = DroverInternal.YamlCamel.Deserialize<ExpectedSourcesConfig>(yaml) ?? new ExpectedSourcesConfig();
        cfg.Defaults ??= new(); cfg.AutoDiscover ??= new(); cfg.Sources ??= [];
        var errors = ValidateConfig(cfg);
        if (errors.Count > 0) throw new InvalidOperationException($"Invalid expected-sources config:\n  {string.Join("\n  ", errors)}");
        return cfg;
    }

    public static List<string> ValidateConfig(ExpectedSourcesConfig cfg)
    {
        var errors = new List<string>();
        if (!ValidSeverities.Contains(cfg.Defaults.Severity)) errors.Add($"defaults.severity '{cfg.Defaults.Severity}' must be Informational, Low, Medium or High.");
        if (cfg.Defaults.MaxSilenceMinutes is < 5 or > 20160) errors.Add("defaults.maxSilenceMinutes must be 5-20160 (14 days, the longest analytics rule lookback).");
        for (var i = 0; i < cfg.Sources.Count; i++)
        {
            var s = cfg.Sources[i]; var at = $"sources[{i}] ({s.Name ?? s.Table})";
            if (!TableName.IsMatch(s.Table ?? "")) errors.Add($"{at}: table '{s.Table}' is not a valid table name.");
            if (s.Severity is { } sev && !ValidSeverities.Contains(sev)) errors.Add($"{at}: severity '{sev}' must be Informational, Low, Medium or High.");
            if (s.MaxSilenceMinutes is < 5 or > 20160) errors.Add($"{at}: maxSilenceMinutes must be 5-20160.");
            if (s.Filter is { Length: > 0 } f)
            {
                // The filter is spliced into the generated rule, so it must stay one predicate: exactly one pipe (ours) after parsing,
                // which rejects both "x | take 1" (a parenthesised sub-query) and "x) | take 1 | where (y" (breaking out).
                var code = KustoCode.Parse($"T | where ({f})");
                var pipes = code.Syntax.GetDescendants<Kusto.Language.Syntax.PipeExpression>().Count;
                if (code.GetSyntaxDiagnostics().Count > 0 || pipes != 1 || code.Syntax.GetDescendants<Kusto.Language.Syntax.SyntaxToken>().Any(t => t.Kind == Kusto.Language.Syntax.SyntaxKind.SemicolonToken))
                    errors.Add($"{at}: filter is not a single KQL predicate (no '|' operators or ';'): {code.GetSyntaxDiagnostics().FirstOrDefault()?.Message ?? f}");
            }
        }
        return errors;
    }

    public static string SerializeConfig(ExpectedSourcesConfig cfg) => DroverInternal.YamlCamelSerializer.Serialize(cfg);

    /// <summary>Fills defaults, sets <see cref="ExpectedSource.Method"/>/<see cref="ExpectedSource.Key"/>, drops duplicates (first wins: config before discovered).</summary>
    public static List<ExpectedSource> ResolveInventory(ExpectedSourcesConfig cfg, IEnumerable<ExpectedSource> discovered, IReadOnlyDictionary<string, string>? plans, List<string> warnings)
    {
        var list = new List<ExpectedSource>(); var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var src in cfg.Sources.Concat(discovered))
        {
            var s = new ExpectedSource
            {
                Name = src.Name, Table = src.Table, Computer = string.IsNullOrWhiteSpace(src.Computer) ? null : src.Computer.Trim(), Filter = string.IsNullOrWhiteSpace(src.Filter) ? null : src.Filter.Trim(),
                MaxSilenceMinutes = src.MaxSilenceMinutes ?? cfg.Defaults.MaxSilenceMinutes, Owner = src.Owner ?? cfg.Defaults.Owner, Origin = src.Origin,
                Severity = ValidSeverities.FirstOrDefault(v => v.Equals(src.Severity ?? cfg.Defaults.Severity, StringComparison.OrdinalIgnoreCase)) ?? "Medium"
            };
            s.Plan = plans?.GetValueOrDefault(s.Table);
            var analytics = s.Plan is null || s.Plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase);
            if (!analytics)
            {
                // Analytics rules can only query Analytics-plan tables; Usage (an Analytics table) still records hourly volume per table.
                if (s.Computer is not null || s.Filter is not null) warnings.Add($"{s.DisplayName}: {s.Plan} plan; computer/filter cannot be checked by an analytics rule, watching the whole table through Usage instead.");
                s.Method = "usage"; s.Computer = null; s.Filter = null;
            }
            else s.Method = s.Filter is not null ? "filter" : s.Computer is not null ? "computer" : "table";
            s.Key = s.Method switch
            {
                "filter" => $"f:{s.Table}:{Hash8($"{s.Filter}|{s.Computer?.ToLowerInvariant()}")}",
                "computer" => $"{s.Table.ToLowerInvariant()}|{s.Computer!.ToLowerInvariant()}",
                _ => s.Table.ToLowerInvariant()
            };
            if (!keys.Add(s.Key)) { if (src.Origin == "config") warnings.Add($"Duplicate expected source '{s.DisplayName}' ignored."); continue; }
            list.Add(s);
        }
        return list;
    }

    // ---------------- discovery ----------------

    internal static string DiscoveryUsageQuery(int days) => $$"""
        Usage
        | where TimeGenerated > ago({{days}}d)
        | summarize ActiveDays = dcount(startofday(TimeGenerated)), ActiveHours = dcount(bin(TimeGenerated, 1h)), Mb = sum(Quantity), LastSeen = max(TimeGenerated) by DataType
        """;

    internal static string DiscoveryHeartbeatQuery(int days) => $$"""
        Heartbeat
        | where TimeGenerated > ago({{days}}d)
        | summarize ActiveDays = dcount(startofday(TimeGenerated)), LastSeen = max(TimeGenerated) by Computer
        """;

    public static async Task<List<ExpectedSource>> DiscoverAsync(ISentinelClient client, ExpectedSourceDiscovery d, ExpectedSourceDefaults defaults, List<string> warnings, CancellationToken ct = default)
    {
        var found = new List<ExpectedSource>();
        if (!d.Enabled) return found;
        var exclude = d.ExcludeTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (await TryQuery(client, "discovery (Usage)", DiscoveryUsageQuery(d.DiscoveryDays), TimeSpan.FromDays(d.DiscoveryDays + 1), warnings, ct) is { } usage)
            foreach (var row in usage.Rows)
            {
                if (row.GetValueOrDefault("DataType") is not { Length: > 0 } t || NotSources.Contains(t) || exclude.Contains(t) || !TableName.IsMatch(t)) continue;
                if (Num(row, "ActiveDays") < d.MinActiveDays || Num(row, "Mb") <= 0) continue;
                var hourly = Num(row, "ActiveHours") >= 0.75 * d.DiscoveryDays * 24;
                found.Add(new() { Table = t, MaxSilenceMinutes = hourly ? defaults.MaxSilenceMinutes : Math.Max(defaults.MaxSilenceMinutes, d.SparseMaxSilenceMinutes), Origin = "discovered" });
            }
        if (d.Heartbeat && !exclude.Contains("Heartbeat") && await TryQuery(client, "discovery (Heartbeat)", DiscoveryHeartbeatQuery(d.DiscoveryDays), TimeSpan.FromDays(d.DiscoveryDays + 1), warnings, ct) is { } hb)
        {
            var computers = hb.Rows.Where(r => Num(r, "ActiveDays") >= d.MinActiveDays && r.GetValueOrDefault("Computer") is { Length: > 0 })
                .Select(r => r["Computer"]!).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (computers.Count > d.MaxComputers) warnings.Add($"Discovered {computers.Count} steady computers; keeping the first {d.MaxComputers} (raise autoDiscover.maxComputers or list them in the config).");
            found.AddRange(computers.Take(d.MaxComputers).Select(c => new ExpectedSource { Table = "Heartbeat", Computer = c, MaxSilenceMinutes = d.HeartbeatMaxSilenceMinutes, Origin = "discovered" }));
        }
        return found;
    }

    // ---------------- generated KQL / rule / workbook ----------------

    /// <summary>Lookback covering every threshold plus an hour of ingestion latency; 2h-14d (analytics rule queryPeriod limits).</summary>
    public static TimeSpan Lookback(IReadOnlyList<ExpectedSource> inv)
    {
        var maxMin = inv.Count == 0 ? 60 : inv.Max(s => s.MaxSilenceMinutes ?? 360);
        var hours = (int)Math.Ceiling((maxMin + 60) / 60.0);
        return TimeSpan.FromHours(Math.Clamp(hours, 2, 14 * 24));
    }

    /// <summary>
    /// One query that checks every expected source. Inventory comes from a datatable or the <see cref="WatchlistAlias"/> watchlist;
    /// observed last-seen comes from one fuzzy union (missing tables don't fail it). <paramref name="alertOnly"/> keeps only broken sources.
    /// </summary>
    public static string BuildStatusQuery(IReadOnlyList<ExpectedSource> inv, bool useWatchlist, bool alertOnly)
    {
        if (inv.Count == 0) throw new InvalidOperationException("The expected-source inventory is empty: add sources to the config or enable autoDiscover.");
        var lookback = Lookback(inv);
        var sb = new StringBuilder();
        sb.AppendLine($"// Generated by drover sources watchdog. {inv.Count} expected source(s). Regenerate instead of editing.");
        sb.AppendLine($"let lookback = {(int)lookback.TotalHours}h;");
        if (useWatchlist)
            sb.AppendLine($"let expected = _GetWatchlist('{WatchlistAlias}')")
              .AppendLine("    | project Key = tostring(Key), SourceName = tostring(SourceName), SourceTable = tostring(SourceTable), Computer = tostring(Computer), MaxSilenceMinutes = tolong(MaxSilenceMinutes), Severity = tostring(Severity), Owner = tostring(Owner), Method = tostring(Method);");
        else
        {
            sb.AppendLine("let expected = datatable(Key:string, SourceName:string, SourceTable:string, Computer:string, MaxSilenceMinutes:long, Severity:string, Owner:string, Method:string) [");
            sb.AppendLine(string.Join(",\n", inv.Select(s => $"    {Lit(s.Key)}, {Lit(s.DisplayName)}, {Lit(s.Table)}, {Lit(s.Computer ?? "")}, {s.MaxSilenceMinutes ?? 360}, {Lit(s.Severity ?? "Medium")}, {Lit(s.Owner ?? "")}, {Lit(s.Method)}")));
            sb.AppendLine("];");
        }
        var legs = new List<string>();
        var byTable = inv.Where(s => s.Method == "table").Select(s => s.Table).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (byTable.Count > 0)
            legs.Add($"(union withsource=SourceTable isfuzzy=true {Empty}, {string.Join(", ", byTable)} | where TimeGenerated > ago(lookback) | summarize LastSeen = max(TimeGenerated) by Key = tolower(SourceTable))");
        var byComputer = inv.Where(s => s.Method == "computer").Select(s => s.Table).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (byComputer.Count > 0)
        {
            sb.AppendLine("let computers = expected | where Method == 'computer' | project c = tolower(Computer);");
            legs.Add($"(union withsource=SourceTable isfuzzy=true {Empty}, {string.Join(", ", byComputer)} | where TimeGenerated > ago(lookback) | extend _c = tolower(tostring(column_ifexists('Computer', ''))) | where _c in (computers) | summarize LastSeen = max(TimeGenerated) by Key = strcat(tolower(SourceTable), '|', _c))");
        }
        if (inv.Any(s => s.Method == "usage"))
        {
            sb.AppendLine("let usageTables = expected | where Method == 'usage' | project SourceTable;");
            legs.Add("(Usage | where TimeGenerated > ago(lookback) | where DataType in~ (usageTables) | summarize LastSeen = max(TimeGenerated) by Key = tolower(DataType))");
        }
        foreach (var s in inv.Where(s => s.Method == "filter"))
            legs.Add($"({s.Table} | where TimeGenerated > ago(lookback) | where ({s.Filter}){(s.Computer is null ? "" : $" | where tolower(tostring(column_ifexists('Computer', ''))) == {Lit(s.Computer.ToLowerInvariant())}")} | summarize LastSeen = max(TimeGenerated) | extend Key = {Lit(s.Key)})");
        // isfuzzy drops legs whose table does not exist; it fails only if no leg resolves, so an empty datatable leg is always included.
        // UNVERIFIED against a live workspace: fuzzy resolution of parenthesised sub-query legs that reference a missing table.
        sb.AppendLine("let observed = union isfuzzy=true");
        sb.AppendLine("    " + string.Join(",\n    ", legs.Prepend("(datatable(Key:string, LastSeen:datetime) [])")) + ";");
        sb.AppendLine("expected");
        sb.AppendLine("| join kind=leftouter (observed | summarize LastSeen = max(LastSeen) by Key) on Key");
        sb.AppendLine("| extend SilentMinutes = datetime_diff('minute', now(), LastSeen)");
        sb.AppendLine("| extend Status = case(isnull(LastSeen), 'NoData', SilentMinutes > MaxSilenceMinutes, 'Silent', 'OK')");
        sb.Append("| project Key, SourceName, SourceTable, Computer, Method, Status, LastSeen, SilentMinutes, MaxSilenceMinutes, Severity, Owner");
        if (alertOnly) sb.Append("\n| where Status != 'OK'");
        return sb.ToString();
    }

    /// <param name="inventoryMode">auto (datatable unless the query would pass ~9,000 chars), datatable, or watchlist.</param>
    public static WatchdogArtifacts Generate(IReadOnlyList<ExpectedSource> inv, string inventoryMode = "auto", string? workspaceName = null)
    {
        var art = new WatchdogArtifacts();
        var useWatchlist = inventoryMode.ToLowerInvariant() switch
        {
            "watchlist" => true, "datatable" => false,
            "auto" => BuildStatusQuery(inv, false, true).Length > 9000,
            _ => throw new ArgumentException($"--inventory must be auto, datatable or watchlist (got '{inventoryMode}').")
        };
        var query = BuildStatusQuery(inv, useWatchlist, alertOnly: true);
        if (query.Length > 10000) art.Warnings.Add($"Generated rule query is {query.Length} chars (limit 10,000); too many distinct tables or filters. Split the inventory or drop filters.");
        art.InventoryMode = useWatchlist ? "watchlist" : "datatable";
        var lookback = Lookback(inv);
        var rule = new AnalyticRuleDefinition
        {
            Id = DeterministicGuid.FromString("drover:ingestion-watchdog").ToString(),
            DisplayName = "Drover - Silent log source watchdog",
            Description = $"Raises one alert per expected log source that has sent no data for longer than its threshold (inventory: {art.InventoryMode}, {inv.Count} source(s)). Generated by 'drover sources watchdog'; regenerate rather than edit.",
            Kind = "Scheduled", Severity = "Medium", Enabled = true, Query = query,
            QueryFrequency = "PT1H", QueryPeriod = XmlConvert.ToString(lookback), TriggerOperator = "GreaterThan", TriggerThreshold = 0,
            Tactics = ["DefenseEvasion"], Techniques = ["T1562"],
            EventGroupingAggregationKind = "AlertPerResult",
            AlertDetailsOverride = new() { AlertDisplayNameFormat = "Silent log source: {{SourceName}}", AlertDescriptionFormat = "{{SourceTable}} has been quiet for {{SilentMinutes}} minute(s). Owner: {{Owner}}", AlertSeverityColumnName = "Severity" },
            CustomDetails = new() { ["SourceTable"] = "SourceTable", ["Status"] = "Status", ["SilentMinutes"] = "SilentMinutes", ["Threshold"] = "MaxSilenceMinutes", ["Owner"] = "Owner" },
            SuppressionEnabled = false
        };
        if (inv.Any(s => s.Computer is not null)) rule.EntityMappings = [new() { EntityType = "Host", FieldMappings = [new() { Identifier = "HostName", ColumnName = "Computer" }] }];
        art.Rule = rule; art.RuleYaml = DriftService.SerializeRuleForRepo(rule);

        var tables = inv.Select(s => s.Table).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        var items = new JsonArray
        {
            TextItem("header", $"## Ingestion watchdog{(workspaceName is null ? "" : $" ({workspaceName})")}\nExpected log sources, last data and thresholds. Generated by `drover sources watchdog`; the same check runs hourly as the analytic rule *Drover - Silent log source watchdog*."),
            KqlItem("expected-sources", "Expected sources", BuildStatusQuery(inv, useWatchlist, alertOnly: false), "table"),
            KqlItem("volume", "Daily volume of expected tables (GB, from Usage)", $"Usage\n| where TimeGenerated > ago(14d)\n| where DataType in ({string.Join(", ", tables.Select(Lit))})\n| summarize GB = sum(Quantity) / 1000 by DataType, bin(TimeGenerated, 1d)\n| render timechart", "timechart"),
            KqlItem("heartbeat", "Agents by last heartbeat", "Heartbeat\n| where TimeGenerated > ago(7d)\n| summarize LastHeartbeat = max(TimeGenerated) by Computer, Category, OSType, Version\n| extend MinutesSilent = datetime_diff('minute', now(), LastHeartbeat)\n| order by MinutesSilent desc", "table"),
            KqlItem("dcr-errors", "DCR error logs (needs a diagnostic setting on each DCR)", "union isfuzzy=true (DCRLogErrors | where TimeGenerated > ago(7d) | summarize Errors = count(), LastSeen = max(TimeGenerated), Message = take_any(Message) by _ResourceId, InputStreamId, OperationName)", "table"),
            KqlItem("operation", "Workspace operation warnings and errors", OperationQuery(7), "table")
        };
        var wbJson = new JsonObject { ["version"] = "Notebook/1.0", ["items"] = items, ["fallbackResourceIds"] = new JsonArray(), ["$schema"] = "https://github.com/Microsoft/Application-Insights-Workbooks/blob/master/schema/workbook.json" };
        art.Workbook = new WorkbookDefinition { Id = DeterministicGuid.FromString("drover:ingestion-watchdog-workbook").ToString(), DisplayName = "Drover - Ingestion watchdog", SerializedData = wbJson.ToJsonString() };
        var file = (JsonObject)wbJson.DeepClone(); file["displayName"] = art.Workbook.DisplayName;
        art.WorkbookJson = file.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true });

        if (useWatchlist)
        {
            var csv = new StringBuilder("Key,SourceName,SourceTable,Computer,MaxSilenceMinutes,Severity,Owner,Method\n");
            foreach (var s in inv) csv.AppendLine(string.Join(",", new[] { s.Key, s.DisplayName, s.Table, s.Computer ?? "", (s.MaxSilenceMinutes ?? 360).ToString(CultureInfo.InvariantCulture), s.Severity ?? "Medium", s.Owner ?? "", s.Method }.Select(Csv)));
            art.WatchlistCsv = csv.ToString();
        }
        art.ManifestSnippet = $"""
            # Add to drover.yaml, then run 'drover plan' and 'drover apply' to deploy.
            analyticRules:
              - ./watchdog/ingestion-watchdog.rule.yaml
            workbooks:
              - ./watchdog/ingestion-watchdog.workbook.json
            {(useWatchlist ? $"watchlists:\n  - path: ./watchdog/expected-sources.csv\n    alias: {WatchlistAlias}\n    displayName: Drover expected log sources\n    itemsSearchKey: Key\n" : "")}
            """;
        return art;
    }

    /// <summary>Always-resolvable empty leg so a fuzzy union never ends up with zero tables.</summary>
    private const string Empty = "(datatable(TimeGenerated:datetime, Computer:string) [])";

    private static JsonObject TextItem(string name, string md) => new() { ["type"] = 1, ["content"] = new JsonObject { ["json"] = md }, ["name"] = name };
    private static JsonObject KqlItem(string name, string title, string query, string viz) => new()
    {
        ["type"] = 3, ["name"] = name,
        ["content"] = new JsonObject { ["version"] = "KqlItem/1.0", ["query"] = query, ["size"] = 0, ["title"] = title, ["queryType"] = 0, ["resourceType"] = "microsoft.operationalinsights/workspaces", ["visualization"] = viz }
    };

    // ---------------- live run ----------------

    /// <summary>
    /// Operation table: workspace notifications (data cap, ingestion warnings). Columns per
    /// https://learn.microsoft.com/azure/azure-monitor/reference/tables/operation (OperationStatus values include Warning, Succeeded, Failed, Error).
    /// </summary>
    internal static string OperationQuery(int days) => $$"""
        Operation
        | where TimeGenerated > ago({{days}}d)
        | where OperationStatus in~ ('Warning', 'Error', 'Failed')
        | summarize Count = count(), LastSeen = max(TimeGenerated), Detail = take_any(Detail) by OperationCategory, OperationStatus, Solution
        | order by Count desc
        | take 50
        """;

    /// <summary>DCRLogErrors columns per https://learn.microsoft.com/azure/azure-monitor/reference/tables/dcrlogerrors.</summary>
    internal static string DcrLogErrorsQuery(int days) => $$"""
        DCRLogErrors
        | where TimeGenerated > ago({{days}}d)
        | summarize Count = count(), LastSeen = max(TimeGenerated), Message = take_any(Message) by _ResourceId, InputStreamId, OperationName
        | order by Count desc
        | take 50
        """;

    internal static string HeartbeatContextQuery(int hours) => $"Heartbeat | where TimeGenerated > ago({hours}h) | summarize LastHeartbeat = max(TimeGenerated) by Computer";

    public static async Task<IngestionWatchdogReport> RunAsync(ISentinelClient client, IngestionWatchdogOptions o, DateTimeOffset? now = null, CancellationToken ct = default)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        var ws = client.Target.WorkspaceName;
        var report = new IngestionWatchdogReport { WorkspaceName = ws, GeneratedAt = at, LookbackDays = o.LookbackDays };
        var findings = report.Findings;
        DoctorFinding F(string sev, string code, string area, string subject, string msg, string? fix, int priority, string doc, string? path = null) =>
            new(sev, code, area, subject, msg, fix) { Priority = priority, Workspace = ws, DocUrl = doc, SourcePath = path };

        var snap = await DependencyIndex.SnapshotAsync(client, o.LookbackDays, o.IncludeWorkbooks, ct);
        report.Warnings.AddRange(snap.Warnings);
        var plans = snap.Tables.ToDictionary(t => t.Name, t => t.Plan, StringComparer.OrdinalIgnoreCase);
        var hasData = (string t) => snap.Usage.TryGetValue(t, out var v) && v.Mb > 0;
        var index = snap.Index.ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        List<ContentReference> EnabledRules(string t) => index.TryGetValue(t, out var u) ? u.References.Where(r => r.ContentType == "AnalyticRule" && r.Enabled).ToList() : [];

        // 1. Inventory: config + discovery, then the one status query (same text the generated rule runs, without the alert filter).
        var resolveWarnings = new List<string>();
        var discovered = await DiscoverAsync(client, o.Config.AutoDiscover, o.Config.Defaults, report.Warnings, ct);
        var inv = ResolveInventory(o.Config, discovered, snap.TablesKnown ? plans : null, resolveWarnings);
        report.Inventory = inv;
        foreach (var w in resolveWarnings) report.Warnings.Add(w);
        foreach (var s in inv.Where(s => s.Method == "usage" && s.Origin == "config"))
            findings.Add(F("Info", CodeUsageOnly, "ExpectedSource", s.DisplayName, $"{s.Table} is on the {s.Plan} plan: analytics rules cannot query it, so the watchdog checks it through the hourly Usage table (coarser, can lag a few hours).", null, 5, DocPlans));

        if (inv.Count > 0)
        {
            report.StatusQuery = BuildStatusQuery(inv, false, false);
            var statusRows = await TryQuery(client, "expected-source status", report.StatusQuery, Lookback(inv) + TimeSpan.FromHours(1), report.Warnings, ct);
            var byKey = (statusRows?.Rows ?? []).Where(r => r.GetValueOrDefault("Key") is { Length: > 0 }).GroupBy(r => r["Key"]!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            Dictionary<string, DateTimeOffset>? heartbeats = null;
            if (inv.Any(s => s.Computer is not null && !s.Table.Equals("Heartbeat", StringComparison.OrdinalIgnoreCase)))
                heartbeats = (await TryQuery(client, "Heartbeat context", HeartbeatContextQuery((int)Lookback(inv).TotalHours), Lookback(inv), report.Warnings, ct))?.Rows
                    .Where(r => r.GetValueOrDefault("Computer") is { Length: > 0 } && Date(r, "LastHeartbeat") is not null)
                    .GroupBy(r => r["Computer"]!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Max(r => Date(r, "LastHeartbeat")!.Value), StringComparer.OrdinalIgnoreCase);

            foreach (var s in inv)
            {
                var st = new ExpectedSourceStatus
                {
                    Key = s.Key, Name = s.DisplayName, Table = s.Table, Computer = s.Computer, Filter = s.Filter, Method = s.Method, Origin = s.Origin, Plan = s.Plan,
                    MaxSilenceMinutes = s.MaxSilenceMinutes ?? 360, Severity = s.Severity ?? "Medium", Owner = s.Owner
                };
                if (statusRows is not null)
                {
                    st.LastSeen = byKey.TryGetValue(s.Key, out var row) ? Date(row, "LastSeen") : null;
                    st.Evidence = s.Method == "usage" ? "Usage table (hourly)" : "direct query";
                }
                else if (s.Method is "table" or "usage" && snap.UsageKnown)
                {
                    // Fallback: per-table Usage last-seen (hourly granularity, can lag a few hours).
                    st.LastSeen = snap.Usage.TryGetValue(s.Table, out var v) ? v.Last : null;
                    st.Evidence = "Usage table (fallback)";
                }
                else { st.Status = "Unknown"; st.Evidence = "status query failed"; report.Sources.Add(st); continue; }
                st.SilentMinutes = st.LastSeen is { } l ? (long)Math.Floor((at - l).TotalMinutes) : null;
                var window = (long)Lookback(inv).TotalMinutes;
                st.Status = st.LastSeen is null ? "NoData" : st.SilentMinutes > st.MaxSilenceMinutes ? "Silent" : "OK";
                if (st.Computer is not null && heartbeats is not null && heartbeats.TryGetValue(st.Computer, out var hbAt)) st.LastHeartbeat = hbAt;
                report.Sources.Add(st);
                if (st.Status == "OK") continue;

                var (sev, prio) = st.Severity.ToLowerInvariant() switch { "high" => ("Error", 1), "medium" => ("Warning", 2), "low" => ("Warning", 3), _ => ("Info", 4) };
                var rulesNote = EnabledRules(s.Table) is { Count: > 0 } er ? $" {er.Count} enabled analytics rule(s) read {s.Table}." : "";
                var owner = st.Owner is null ? "" : $" Owner: {st.Owner}.";
                var isHeartbeat = s.Table.Equals("Heartbeat", StringComparison.OrdinalIgnoreCase);
                var agentChecked = st.Computer is not null && !s.Table.Equals("Heartbeat", StringComparison.OrdinalIgnoreCase) && heartbeats is not null;
                if (agentChecked && st.LastHeartbeat is { } hb && at - hb <= TimeSpan.FromMinutes(Math.Max(60, st.MaxSilenceMinutes)))
                    findings.Add(F(sev, CodeAgentAliveTableSilent, "ExpectedSource", st.Name,
                        $"Agent on {st.Computer} is heartbeating (last {hb:u}) but sent no {s.Table} data {(st.LastSeen is null ? $"in the last {window / 60}h" : $"for {st.SilentMinutes} min (threshold {st.MaxSilenceMinutes})")}.{rulesNote}{owner}",
                        "The agent is alive, so the collection path is broken: check the DCR association for this machine, the DCR's data source (event log XPath / facility), and the destination table (drover sources watchdog lists DCRs below).", prio, DocVmCollection));
                else if (agentChecked || (isHeartbeat && st.Computer is not null))
                    findings.Add(F(sev, CodeAgentDown, "ExpectedSource", st.Name,
                        $"{st.Computer} sent no {s.Table} data and no heartbeat {(st.LastSeen is null ? $"in the last {window / 60}h" : $"for {st.SilentMinutes} min")}: the machine or its agent is down.{rulesNote}{owner}",
                        "Check the machine is running and the Azure Monitor Agent service is healthy; a machine that was decommissioned should be removed from expected-sources.yaml.", prio, DocVmCollection));
                else if (st.Status == "Silent")
                    findings.Add(F(sev, CodeSilent, "ExpectedSource", st.Name, $"No data for {st.SilentMinutes} min (threshold {st.MaxSilenceMinutes}); last record {st.LastSeen:u}.{rulesNote}{owner}",
                        "Check the connector / DCR / agent behind this source; 'drover sources health --table " + s.Table + "' shows ingestion lag and connector status.", prio, DocUsage));
                else
                    findings.Add(F(sev, CodeNoData, "ExpectedSource", st.Name,
                        $"No data in the last {window / 60}h{(snap.TablesKnown && !plans.ContainsKey(s.Table) && !snap.Usage.ContainsKey(s.Table) ? $"; table {s.Table} does not exist in the workspace" : "")}.{rulesNote}{owner}",
                        "Confirm the source is still meant to send data; if so, check its connector or DCR. Remove retired sources from expected-sources.yaml.", prio, DocUsage));
            }
        }

        // 2. AMA -> DCR -> table.
        var dcrTargetsWs = false;
        if (o.TraceDcrs) dcrTargetsWs = await TraceDcrsAsync(client, o, snap, report, F, at, ct);

        // 3. Ingestion errors: Operation and DCRLogErrors.
        var errDays = Math.Min(o.LookbackDays, 7);
        if (await TryQuery(client, "Operation table", OperationQuery(errDays), TimeSpan.FromDays(errDays + 1), report.Warnings, ct) is { } ops)
            foreach (var r in ops.Rows)
                findings.Add(F("Warning", CodeOperationErrors, "Workspace", $"{r.GetValueOrDefault("OperationCategory")}/{r.GetValueOrDefault("OperationStatus")}",
                    $"{(long)Num(r, "Count")} {r.GetValueOrDefault("OperationStatus")} event(s) in {errDays}d (last {Date(r, "LastSeen"):u}): {Trim(r.GetValueOrDefault("Detail"), 300)}",
                    "Operation records ingestion problems the data itself cannot show (daily cap reached, rejected data, agent issues). Act on the Detail text.", 2, DocOperation));
        var dcrErrorsTable = snap.Tables.Any(t => t.Name.Equals("DCRLogErrors", StringComparison.OrdinalIgnoreCase)) || snap.Usage.ContainsKey("DCRLogErrors");
        if (dcrErrorsTable || !snap.TablesKnown)
        {
            if (await TryQuery(client, "DCRLogErrors", DcrLogErrorsQuery(errDays), TimeSpan.FromDays(errDays + 1), dcrErrorsTable ? report.Warnings : [], ct) is { } de)
                foreach (var r in de.Rows)
                    findings.Add(F("Warning", CodeDcrLogErrors, "DataCollectionRule", $"{Leaf(r.GetValueOrDefault("_ResourceId"))}/{r.GetValueOrDefault("InputStreamId")}",
                        $"{(long)Num(r, "Count")} {r.GetValueOrDefault("OperationName")} error(s) in {errDays}d (last {Date(r, "LastSeen"):u}): {Trim(r.GetValueOrDefault("Message"), 300)}",
                        "Data reached Azure Monitor but was not stored: fix the transformation KQL or the payload/stream schema in this DCR.", 2, DocDcrMonitor));
        }
        else if (dcrTargetsWs)
            findings.Add(F("Info", CodeDcrErrorLogsOff, "Workspace", ws, "DCRs send data here but DCR error logs (DCRLogErrors) are not collected, so failed transformations and rejected payloads are invisible.",
                "Create a diagnostic setting on each DCR with category 'Log Errors' to this workspace.", 4, DocDcrMonitor));

        // 4. WEF / Windows event table mismatch.
        WefChecks(report, snap, EnabledRules, hasData, F);

        // 5. Schema drift against a snapshot.
        if (o.CaptureSchema || o.BaselineSchema is not null)
        {
            try { report.CurrentSchema = await client.ExportWorkspaceSchemaAsync(ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"schema export: {First(ex.Message)}"); }
            if (o.BaselineSchema is { } baseline)
            {
                if (report.CurrentSchema is not { Tables.Count: > 0 } cur) report.Warnings.Add("Schema drift skipped: the current schema could not be read (an empty export is not evidence that tables were removed).");
                else { findings.AddRange(CompareSchemas(baseline, cur, snap, ws, out var compared)); report.SchemaTablesCompared = compared; }
            }
        }

        // 6. Content reading missing or empty tables (Content Hub leaves many rules running on dead data).
        DeadTableChecks(report, snap, F);

        report.Findings = FindingsRendererOrder(findings);
        return report;
    }

    private static List<DoctorFinding> FindingsRendererOrder(List<DoctorFinding> f) => Reporting.FindingsRenderer.Ordered(f).ToList();

    private delegate DoctorFinding FindingFactory(string sev, string code, string area, string subject, string msg, string? fix, int priority, string doc, string? path = null);

    private static async Task<bool> TraceDcrsAsync(ISentinelClient client, IngestionWatchdogOptions o, DependencySnapshot snap, IngestionWatchdogReport report, FindingFactory F, DateTimeOffset at, CancellationToken ct)
    {
        var t = client.Target;
        List<JsonObject> dcrs;
        try { dcrs = await client.ListArmCollectionAsync($"/subscriptions/{t.SubscriptionId}/providers/Microsoft.Insights/dataCollectionRules", DcrApiVersion, null, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"data collection rules (needs Monitoring Reader on the subscription): {First(ex.Message)}"); return false; }

        string? wsLocation = null;
        try { wsLocation = (await client.GetArmResourceAsync(t.WorkspaceResourcePath, t.OperationalInsightsApiVersion, ct))?["location"]?.GetValue<string>(); }
        catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"workspace location: {First(ex.Message)}"); }
        wsLocation ??= t.Location;

        var any = false;
        foreach (var dcr in dcrs)
        {
            var props = dcr["properties"] as JsonObject;
            // Destinations shape: properties.destinations.logAnalytics[] { name, workspaceResourceId, workspaceId } (DCR REST 2024-03-11).
            var ours = ((props?["destinations"] as JsonObject)?["logAnalytics"] as JsonArray)?.OfType<JsonObject>()
                .Where(d => Same(S(d, "workspaceResourceId"), t.WorkspaceResourcePath) || (t.WorkspaceId is { Length: > 0 } wid && string.Equals(S(d, "workspaceId"), wid, StringComparison.OrdinalIgnoreCase)))
                .Select(d => S(d, "name")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
            if (ours.Count == 0) continue;
            any = true;
            var trace = new DcrTrace { Id = S(dcr, "id") ?? "", Name = S(dcr, "name") ?? Leaf(S(dcr, "id")), Location = S(dcr, "location"), Kind = S(dcr, "kind") };
            foreach (var flow in (props?["dataFlows"] as JsonArray)?.OfType<JsonObject>() ?? [])
            {
                if (!((flow["destinations"] as JsonArray)?.Select(x => x?.GetValue<string>()).Any(n => n is not null && ours.Contains(n)) ?? false)) continue;
                var streams = (flow["streams"] as JsonArray)?.Select(x => x?.GetValue<string>()).OfType<string>().ToList() ?? [];
                trace.Streams.AddRange(streams);
                // outputStream names the table when a transformation changes it; otherwise the stream maps to its table by name.
                if (S(flow, "outputStream") is { Length: > 0 } os) trace.Tables.Add(StreamTable(os));
                else trace.Tables.AddRange(streams.Select(StreamTable));
            }
            trace.Streams = trace.Streams.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            trace.Tables = trace.Tables.Where(x => x.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var dataSources = props?["dataSources"] as JsonObject;
            var windowsEvents = (dataSources?["windowsEventLogs"] as JsonArray)?.OfType<JsonObject>() ?? [];
            trace.CollectsForwardedEvents = windowsEvents.Any(w => (w["xPathQueries"] as JsonArray)?.Any(x => x?.GetValue<string>()?.Contains("ForwardedEvents", StringComparison.OrdinalIgnoreCase) == true) == true);
            report.Dcrs.Add(trace);

            // Region: "The region must be the same region as any Log Analytics workspace ... used in a destination of the DCR" (vm/data-collection).
            if (wsLocation is not null && trace.Location is not null && !Same(Norm(trace.Location), Norm(wsLocation)))
                report.Findings.Add(F("Error", CodeDcrRegion, "DataCollectionRule", trace.Name, $"DCR is in {trace.Location} but sends to workspace '{t.WorkspaceName}' in {wsLocation}; a DCR must be in the same region as its Log Analytics destination.",
                    $"Recreate the DCR in {wsLocation} (move its associations), or send this region's machines to a DCR in the workspace's region.", 1, DocVmCollection));

            // Associations only apply to agent / event hub / platform DCRs; Logs ingestion API and workspace transformation DCRs have none by design.
            var usesAssociations = dataSources is not null && dataSources.Any(kv => kv.Value is JsonArray { Count: > 0 })
                && trace.Kind is not ("Direct" or "WorkspaceTransforms");
            if (usesAssociations && trace.Id.Length > 0)
            {
                try
                {
                    var assoc = await client.ListArmCollectionAsync($"{trace.Id}/associations", DcrApiVersion, null, ct);
                    trace.AssociationCount = assoc.Count;
                    if (assoc.Count == 0)
                        report.Findings.Add(F("Warning", CodeDcrNoAssociations, "DataCollectionRule", trace.Name, $"DCR has no associated resources, so it collects nothing ({string.Join(", ", trace.Streams)} -> {string.Join(", ", trace.Tables)}).",
                            "Associate the machines it should apply to (portal: DCR > Resources), or delete the unused DCR.", 2, DocDcr));
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{trace.Name} associations: {First(ex.Message)}"); }
            }

            if (snap.UsageKnown)
            {
                trace.TablesWithoutData = trace.Tables.Where(tb => !(snap.Usage.TryGetValue(tb, out var v) && v.Mb > 0)).ToList();
                foreach (var tb in trace.TablesWithoutData)
                {
                    var readers = snap.Index.FirstOrDefault(u => u.Table.Equals(tb, StringComparison.OrdinalIgnoreCase))?.EnabledRuleCount ?? 0;
                    report.Findings.Add(F(readers > 0 ? "Error" : "Warning", CodeDcrTableNoData, "DataCollectionRule", $"{trace.Name} -> {tb}",
                        $"DCR sends {string.Join(", ", trace.Streams)} to this workspace but {tb} has had no data for {snap.UsageDays}d{(trace.AssociationCount == 0 ? " (the DCR has no associations)" : "")}.{(readers > 0 ? $" {readers} enabled analytics rule(s) read {tb}." : "")}",
                        "Check the DCR's data sources (XPath, facilities, file paths), its associations, and DCRLogErrors for transformation failures.", readers > 0 ? 1 : 3, DocDcrMonitor));
                }
            }

            if (o.DcrMetrics && trace.Id.Length > 0)
            {
                // Metric TransformationErrors_Count (Microsoft.Insights/datacollectionrules) via Metrics - List 2023-10-01; response value[].timeseries[].data[].
                // UNVERIFIED against a live tenant: whether 'total' or 'count' carries the error count for this Count-unit metric; we take total, else count.
                var from = at.AddDays(-Math.Min(o.LookbackDays, 7));
                try
                {
                    var metrics = await client.ListArmCollectionAsync($"{trace.Id}/providers/Microsoft.Insights/metrics", MetricsApiVersion,
                        $"&metricnames=TransformationErrors_Count&aggregation=Total,Count&interval=FULL&timespan={from.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}/{at.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}", ct);
                    var errs = metrics.Where(m => S(m["name"] as JsonObject, "value") is "TransformationErrors_Count")
                        .SelectMany(m => (m["timeseries"] as JsonArray)?.OfType<JsonObject>() ?? []).SelectMany(ts => (ts["data"] as JsonArray)?.OfType<JsonObject>() ?? [])
                        .Sum(d => D(d, "total") ?? D(d, "count") ?? 0);
                    trace.TransformationErrors = metrics.Count == 0 ? null : errs;
                    if (errs > 0)
                        report.Findings.Add(F("Warning", CodeDcrTransformErrors, "DataCollectionRule", trace.Name, $"{errs:0} transformation error(s) in the last {(at - from).TotalDays:0}d: rows failing the DCR's KQL transformation are dropped.",
                            "Query DCRLogErrors for the failing stream, then fix the transformKql in this DCR.", 2, DocDcrMonitor));
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { report.Warnings.Add($"{trace.Name} metrics: {First(ex.Message)}"); }
            }
        }
        return any;
    }

    private static void WefChecks(IngestionWatchdogReport report, DependencySnapshot snap, Func<string, List<ContentReference>> enabledRules, Func<string, bool> hasData, FindingFactory F)
    {
        if (!snap.UsageKnown) return;
        var secRules = enabledRules("SecurityEvent"); var winRules = enabledRules("WindowsEvent");
        var dcrForwardsToWindowsEvent = report.Dcrs.Any(d => d.CollectsForwardedEvents && d.Tables.Contains("WindowsEvent", StringComparer.OrdinalIgnoreCase));
        // Windows Forwarded Events (AMA) land in WindowsEvent; Security Events via AMA land in SecurityEvent (connector reference, DocWef).
        if ((dcrForwardsToWindowsEvent || hasData("WindowsEvent")) && secRules.Count > 0 && winRules.Count == 0)
        {
            var secEmpty = !hasData("SecurityEvent");
            if (secEmpty || dcrForwardsToWindowsEvent)
                report.Findings.Add(F(secEmpty ? "Error" : "Warning", CodeWefInWindowsEvent, "LogSource", "SecurityEvent / WindowsEvent",
                    secEmpty
                        ? $"Windows events are arriving in WindowsEvent (Windows Event Forwarding / AMA), but SecurityEvent is empty and {secRules.Count} enabled analytics rule(s) read only SecurityEvent: {Names(secRules)}."
                        : $"A DCR collects ForwardedEvents into WindowsEvent, so forwarded hosts are invisible to {secRules.Count} enabled rule(s) that read only SecurityEvent: {Names(secRules)}.",
                    // UNVERIFIED: sending ForwardedEvents through the Microsoft-SecurityEvent stream is a documented community pattern; test before relying on it.
                    "Either route forwarded security events to SecurityEvent (DCR stream Microsoft-SecurityEvent with XPath ForwardedEvents!*), or extend the rules with 'union SecurityEvent, WindowsEvent' / ASIM parsers.",
                    secEmpty ? 1 : 3, DocWef));
        }
        if (hasData("SecurityEvent") && !hasData("WindowsEvent") && winRules.Count > 0 && secRules.Count == 0)
            report.Findings.Add(F("Error", CodeWindowsEventEmpty, "LogSource", "WindowsEvent / SecurityEvent",
                $"{winRules.Count} enabled analytics rule(s) read only WindowsEvent, which is empty, while Windows security events arrive in SecurityEvent: {Names(winRules)}.",
                "Point the rules at SecurityEvent (or an ASIM parser), or collect the events into WindowsEvent.", 1, DocWef));
    }

    /// <summary>Columns removed or retyped, and tables gone, since <paramref name="baseline"/>. An enabled rule naming the column makes it an Error.</summary>
    public static List<DoctorFinding> CompareSchemas(WorkspaceSchemaCache baseline, WorkspaceSchemaCache current, DependencySnapshot snap, string? workspace, out int tablesCompared)
    {
        var findings = new List<DoctorFinding>(); tablesCompared = 0;
        var cur = current.Tables.GroupBy(t => t.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var rulesById = snap.Rules.ToDictionary(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase);
        var index = snap.Index.ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        List<AnalyticRuleDefinition> RulesNaming(string table, string column) =>
            (index.TryGetValue(table, out var u) ? u.References : []).Where(r => r.ContentType == "AnalyticRule" && r.Enabled && rulesById.ContainsKey(r.Id))
                .Select(r => rulesById[r.Id]).Where(r => KqlDependencyExtractor.ExtractNames(r.Query).Contains(column)).ToList();
        foreach (var bt in baseline.Tables)
        {
            if (!cur.TryGetValue(bt.Name, out var ct))
            {
                var readers = index.TryGetValue(bt.Name, out var u) ? u.EnabledRuleCount : 0;
                findings.Add(new(readers > 0 ? "Error" : "Warning", CodeTableRemoved, "Table", bt.Name, $"Table was in the schema snapshot ({baseline.ExportedAt:u}) but is gone.{(readers > 0 ? $" {readers} enabled analytics rule(s) read it." : "")}",
                    "Was the connector or solution removed, or the custom table deleted? Restore it or retire the content that reads it.") { Priority = readers > 0 ? 1 : 3, Workspace = workspace, DocUrl = DocTables });
                continue;
            }
            tablesCompared++;
            var cols = ct.Columns.GroupBy(c => c.Name, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First().Type, StringComparer.Ordinal);
            foreach (var c in bt.Columns)
            {
                if (!cols.TryGetValue(c.Name, out var type))
                {
                    var rules = RulesNaming(bt.Name, c.Name);
                    findings.Add(new(rules.Count > 0 ? "Error" : "Warning", CodeColumnRemoved, "Table", $"{bt.Name}.{c.Name}", $"Column {c.Name} ({c.Type}) was removed since the snapshot ({baseline.ExportedAt:u}).{(rules.Count > 0 ? $" Enabled rule(s) use it: {string.Join("; ", rules.Select(r => r.DisplayName))}." : "")}",
                        "A DCR transformation or parser change usually causes this: restore the column or update the content that reads it.") { Priority = rules.Count > 0 ? 1 : 3, Workspace = workspace, DocUrl = DocTables });
                }
                else if (!string.Equals(type, c.Type, StringComparison.OrdinalIgnoreCase))
                {
                    var rules = RulesNaming(bt.Name, c.Name);
                    findings.Add(new(rules.Count > 0 ? "Error" : "Warning", CodeColumnRetyped, "Table", $"{bt.Name}.{c.Name}", $"Column {c.Name} changed type {c.Type} -> {type} since the snapshot.{(rules.Count > 0 ? $" Enabled rule(s) use it: {string.Join("; ", rules.Select(r => r.DisplayName))}." : "")}",
                        "Comparisons and joins on a retyped column silently stop matching: cast it in the content (tostring()/toint()) or restore the type.") { Priority = rules.Count > 0 ? 1 : 3, Workspace = workspace, DocUrl = DocTables });
                }
            }
        }
        return findings;
    }

    private static void DeadTableChecks(IngestionWatchdogReport report, DependencySnapshot snap, FindingFactory F)
    {
        if (!snap.RulesKnown && snap.Hunts.Count == 0 && snap.Workbooks.Count == 0) return;
        var rulesById = snap.Rules.ToDictionary(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase);
        foreach (var u in snap.Index.Where(u => u.References.Count > 0))
        {
            // Missing needs a trustworthy table list; empty needs a trustworthy Usage read.
            var missing = snap.TablesKnown && !u.Exists;
            var empty = !missing && snap.UsageKnown && u.Exists && !snap.Usage.ContainsKey(u.Table);
            if (!missing && !empty) continue;
            var what = missing ? "does not exist in this workspace" : $"has had no data for {snap.UsageDays}d";
            foreach (var r in u.References.Where(r => r.ContentType == "AnalyticRule" && r.Enabled))
            {
                var hub = rulesById.TryGetValue(r.Id, out var rule) && !string.IsNullOrWhiteSpace(rule.AlertRuleTemplateName);
                report.Findings.Add(F("Error", missing ? CodeRuleMissingTable : CodeRuleEmptyTable, "AnalyticRule", r.DisplayName,
                    $"Enabled{(hub ? " Content Hub" : "")} rule reads {u.Table}, which {what}: it runs every interval and can never fire.",
                    missing ? "Install/repair the connector that creates the table, or disable the rule ('drover rules disable <id> --dry-run')." : "Fix the data source (see the watchdog/DCR findings) or disable the rule until data flows ('drover rules disable <id> --dry-run').",
                    missing ? 1 : 2, DocUsage, r.SourcePath));
            }
            var others = u.References.Where(r => !(r.ContentType == "AnalyticRule" && r.Enabled)).ToList();
            if (others.Count > 0)
                report.Findings.Add(F("Info", missing ? CodeContentMissingTable : CodeContentEmptyTable, "Table", u.Table,
                    $"{u.Table} {what}; {others.Count} other item(s) read it: {string.Join("; ", others.Take(8).Select(o => $"{o.ContentType} '{o.DisplayName}'{(o.ContentType == "AnalyticRule" ? " (disabled)" : "")}"))}{(others.Count > 8 ? "; ..." : "")}.",
                    "Remove or archive content for data you no longer collect, so hunts and workbooks don't silently return nothing.", 4, DocUsage));
        }
    }

    // ---------------- helpers ----------------

    internal static string StreamTable(string stream) =>
        stream.StartsWith("Microsoft-Table-", StringComparison.OrdinalIgnoreCase) ? stream["Microsoft-Table-".Length..]
        : stream.StartsWith("Microsoft-", StringComparison.OrdinalIgnoreCase) ? stream["Microsoft-".Length..]
        : stream.StartsWith("Custom-", StringComparison.OrdinalIgnoreCase) ? stream["Custom-".Length..] : stream;

    private static async Task<KqlQueryResult?> TryQuery(ISentinelClient client, string label, string kql, TimeSpan window, List<string> warnings, CancellationToken ct)
    {
        try { return await client.QueryLogsAsync(kql, window, ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { warnings.Add($"{label}: {First(ex.Message)}"); return null; }
    }

    internal static string Lit(string s) => $"'{s.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\r", " ").Replace("\n", " ")}'";
    private static string Csv(string s) => s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    private static string Hash8(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..8].ToLowerInvariant();
    private static string Names(List<ContentReference> refs) => string.Join("; ", refs.Take(5).Select(r => r.DisplayName)) + (refs.Count > 5 ? "; ..." : "");
    private static string? S(JsonObject? o, string k) => o?[k] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static double? D(JsonObject o, string k) => o[k] is JsonValue v && v.TryGetValue<double>(out var d) ? d : null;
    private static bool Same(string? a, string? b) => a is not null && b is not null && a.Trim().TrimEnd('/').Equals(b.Trim().TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
    private static string Norm(string loc) => loc.Replace(" ", "").ToLowerInvariant();
    private static string Leaf(string? id) => id is null ? "" : id.TrimEnd('/').Split('/')[^1];
    private static string First(string msg) => msg.Split('\n')[0];
    private static string Trim(string? s, int n) => s is null ? "" : s.Length <= n ? s : s[..n] + "...";
    private static double Num(Dictionary<string, string?> r, string k) => double.TryParse(r.GetValueOrDefault(k), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : 0;
    private static DateTimeOffset? Date(Dictionary<string, string?> r, string k) => DateTimeOffset.TryParse(r.GetValueOrDefault(k), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var v) && v.Year > 1970 ? v : null;
}
