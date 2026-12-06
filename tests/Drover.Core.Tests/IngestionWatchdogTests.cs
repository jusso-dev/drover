using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Kusto.Language;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>Silent-ingestion watchdog (expected sources, DCR trace, ingestion errors, WEF, schema drift, dead tables, generation) and the per-table value ledger.</summary>
public sealed class IngestionWatchdogTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-12-06T12:00:00Z");
    private const string Sub = "sub-test", Rg = "rg-test", Ws = "ws-test";
    private static readonly string WsPath = $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.OperationalInsights/workspaces/{Ws}";
    private static readonly string DcrList = $"/subscriptions/{Sub}/providers/Microsoft.Insights/dataCollectionRules";

    private static KqlQueryResult Table(string[] cols, params object?[][] rows) =>
        new() { Columns = [.. cols], Rows = rows.Select(r => cols.Zip(r).ToDictionary(p => p.First, p => p.Second switch { null => null, DateTimeOffset d => d.ToString("O"), double x => x.ToString(System.Globalization.CultureInfo.InvariantCulture), var o => o.ToString() }, StringComparer.OrdinalIgnoreCase)).ToList() };

    private static AnalyticRuleDefinition Rule(string name, string query, bool enabled = true, string? template = null) =>
        new() { Id = DeterministicGuid.FromString(name).ToString(), DisplayName = name, Query = query, Enabled = enabled, AlertRuleTemplateName = template, Severity = "High" };

    /// <summary>Usage summary row for <see cref="DependencyIndex.SnapshotUsageQuery"/>.</summary>
    private static object?[] U(string table, double mb, DateTimeOffset? last = null, double? billable = null) => [table, mb, billable ?? mb, last ?? Now.AddHours(-1)];
    private static readonly string[] UCols = ["DataType", "Mb", "BillableMb", "Last"];

    private static IngestionWatchdogOptions Opts(string? yaml = null, bool discover = false, bool dcrs = false) => new()
    {
        Config = yaml is null ? new() { AutoDiscover = new() { Enabled = discover } } : WithDiscover(IngestionWatchdogService.ParseConfig(yaml), discover),
        TraceDcrs = dcrs, IncludeWorkbooks = true
    };
    private static ExpectedSourcesConfig WithDiscover(ExpectedSourcesConfig c, bool d) { c.AutoDiscover.Enabled = d; return c; }

    /// <summary>Answers the status query from a Key -> LastSeen map (null = no data).</summary>
    private static KqlQueryResult Status(Dictionary<string, DateTimeOffset?> lastSeen) =>
        Table(["Key", "LastSeen"], lastSeen.Where(kv => kv.Value is not null).Select(kv => new object?[] { kv.Key, kv.Value }).ToArray());

    // ---------- config ----------
    [Fact]
    public void Config_ParsesDefaults_RejectsBadSeverityTableAndFilter()
    {
        var cfg = IngestionWatchdogService.ParseConfig(Drover.Cli.Program.ExpectedSourcesTemplate);
        Assert.Equal(3, cfg.Sources.Count);
        Assert.Equal("DC01.contoso.com", cfg.Sources[1].Computer);
        Assert.Equal(360, cfg.Defaults.MaxSilenceMinutes);

        var ex = Assert.Throws<InvalidOperationException>(() => IngestionWatchdogService.ParseConfig("""
            sources:
              - table: "Bad Table; drop"
              - table: SigninLogs
                severity: Critical
              - table: Syslog
                filter: "Facility == 'auth' | take 1"
              - table: Syslog
                maxSilenceMinutes: 1
              - table: Syslog
                filter: "x) | take 1 | where (y"
            """));
        Assert.Equal(2, ex.Message.Split('\n').Count(l => l.Contains("not a single KQL predicate")));
        // Pipes and semicolons inside string literals are fine.
        Assert.Single(IngestionWatchdogService.ParseConfig("sources: [{ table: Syslog, filter: \"SyslogMessage has 'a | b; c'\" }]").Sources);
        Assert.Contains("not a valid table name", ex.Message);
        Assert.Contains("Critical", ex.Message);
        Assert.Contains("not a single KQL predicate", ex.Message);
        Assert.Contains("5-20160", ex.Message);
    }

    [Fact]
    public void Inventory_NonAnalyticsTablesUseUsage_DuplicatesDropped_ConfigWinsOverDiscovery()
    {
        var cfg = IngestionWatchdogService.ParseConfig("""
            defaults: { maxSilenceMinutes: 90, severity: Low, owner: soc }
            sources:
              - table: SigninLogs
              - table: SIGNINLOGS
              - table: Cheap_CL
                computer: host1
            """);
        var warnings = new List<string>();
        var inv = IngestionWatchdogService.ResolveInventory(cfg, [new() { Table = "SigninLogs", Origin = "discovered", MaxSilenceMinutes = 999 }, new() { Table = "AuditLogs", Origin = "discovered" }],
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["SigninLogs"] = "Analytics", ["Cheap_CL"] = "Basic" }, warnings);
        Assert.Equal(["SigninLogs", "Cheap_CL", "AuditLogs"], inv.Select(s => s.Table));
        Assert.Equal(90, inv[0].MaxSilenceMinutes); Assert.Equal("Low", inv[0].Severity); Assert.Equal("soc", inv[0].Owner);
        Assert.Equal("usage", inv[1].Method); Assert.Null(inv[1].Computer);
        Assert.Contains(warnings, w => w.Contains("Duplicate"));
        Assert.Contains(warnings, w => w.Contains("Basic plan"));
    }

    // ---------- generation ----------
    [Fact]
    public void Generate_OneRuleAndWorkbook_ValidKqlAndContent_SwitchesToWatchlistWhenLarge()
    {
        var cfg = IngestionWatchdogService.ParseConfig(Drover.Cli.Program.ExpectedSourcesTemplate);
        var inv = IngestionWatchdogService.ResolveInventory(cfg, [], null, []);
        var art = IngestionWatchdogService.Generate(inv, "auto", "ws");
        Assert.Equal("datatable", art.InventoryMode);
        Assert.Null(art.WatchlistCsv);
        Assert.Empty(KustoCode.Parse(art.Rule.Query).GetSyntaxDiagnostics());
        Assert.Contains("union withsource=SourceTable isfuzzy=true", art.Rule.Query);
        Assert.Contains("'securityevent|dc01.contoso.com'", art.Rule.Query);
        Assert.Contains("DeviceAction == \"deny\"", art.Rule.Query);
        Assert.EndsWith("| where Status != 'OK'", art.Rule.Query);
        Assert.Equal("PT5H", art.Rule.QueryPeriod); // max threshold 240m + 1h
        Assert.Equal("AlertPerResult", art.Rule.EventGroupingAggregationKind);
        var v = new ContentValidator(); var rep = v.ValidateAnalyticRule(art.Rule); v.ValidateWorkbook(art.Workbook, rep);
        Assert.True(rep.IsValid, string.Join("; ", rep.Issues.Select(i => i.Message)));
        // Round-trips through the normal loaders, so 'drover apply' deploys exactly this.
        var dir = Directory.CreateTempSubdirectory("drover-wd").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "r.yaml"), art.RuleYaml); File.WriteAllText(Path.Combine(dir, "w.json"), art.WorkbookJson);
            var loaded = Assert.Single(Drover.Core.Loaders.ContentLoaders.LoadDeployableAnalyticRules(Path.Combine(dir, "r.yaml"), _ => { }));
            Assert.Equal(art.Rule.ResolveRuleId(), loaded.ResolveRuleId());
            Assert.Equal(art.Rule.Query.Trim(), loaded.Query.Trim());
            var wb = Drover.Core.Loaders.ContentLoaders.LoadWorkbook(Path.Combine(dir, "w.json"));
            Assert.Equal("Drover - Ingestion watchdog", wb.DisplayName);
            Assert.Equal(5, DependencyIndex.WorkbookQueries(wb.SerializedData).Count());
        }
        finally { Directory.Delete(dir, true); }

        // Deterministic ids: regenerating updates the same rule instead of creating a second one.
        Assert.Equal(art.Rule.Id, IngestionWatchdogService.Generate(inv).Rule.Id);

        // 400 computers no longer fit a 10,000-char query: auto switches to a watchlist.
        var big = IngestionWatchdogService.ResolveInventory(new() { Sources = Enumerable.Range(0, 400).Select(i => new ExpectedSource { Table = "Heartbeat", Computer = $"host-{i:000}.contoso.com" }).ToList() }, [], null, []);
        var wl = IngestionWatchdogService.Generate(big);
        Assert.Equal("watchlist", wl.InventoryMode);
        Assert.Contains($"_GetWatchlist('{IngestionWatchdogService.WatchlistAlias}')", wl.Rule.Query);
        Assert.True(wl.Rule.Query.Length < 10000);
        Assert.Equal(401, wl.WatchlistCsv!.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Contains("watchlists:", wl.ManifestSnippet);
        Assert.Empty(KustoCode.Parse(wl.Rule.Query).GetSyntaxDiagnostics());
        Assert.Throws<ArgumentException>(() => IngestionWatchdogService.Generate(inv, "bogus"));
    }

    [Fact]
    public void Generate_EscapesQuotesInNamesAndComputers()
    {
        var inv = IngestionWatchdogService.ResolveInventory(new() { Sources = [new() { Name = "Bob's \"box\"", Table = "Syslog", Computer = "o'brien" }] }, [], null, []);
        var q = IngestionWatchdogService.Generate(inv).Rule.Query;
        Assert.Contains("'Bob\\'s \"box\"'", q);
        Assert.Empty(KustoCode.Parse(q).GetSyntaxDiagnostics());
    }

    // ---------- expected sources (live) ----------
    [Fact]
    public async Task Watchdog_SilentNoDataAgentAliveAgentDown_AndDiscovery()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "SigninLogs" }, new() { Name = "SecurityEvent" }, new() { Name = "Syslog" }, new() { Name = "Cheap_CL", Plan = "Basic" }]);
        c.AnalyticRules.Add(Rule("DC logons", "SecurityEvent | where EventID == 4624"));
        c.QueryResponder = q =>
            q.Contains("BillableMb") ? Table(UCols, U("SigninLogs", 300), U("SecurityEvent", 900), U("Syslog", 50), U("Cheap_CL", 10))
            : q.Contains("ActiveHours") ? Table(["DataType", "ActiveDays", "ActiveHours", "Mb", "LastSeen"], ["Syslog", 7, 168, 50, Now], ["Usage", 7, 168, 1, Now], ["Cheap_CL", 7, 20, 10, Now], ["Rare_CL", 2, 2, 5, Now])
            : q.Contains("Heartbeat") && q.Contains("ActiveDays") ? Table(["Computer", "ActiveDays", "LastSeen"], ["web01", 7, Now], ["flaky", 3, Now])
            : q.Contains("let expected") ? Status(new()
            {
                ["signinlogs"] = Now.AddMinutes(-200), // silent: threshold 120
                ["securityevent|dc01"] = null,          // heartbeating -> collection broken
                ["securityevent|dc02"] = null,          // no heartbeat -> agent down
                ["syslog"] = Now.AddMinutes(-10),
                ["cheap_cl"] = Now.AddHours(-2),        // sparse discovered: OK
                ["heartbeat|web01"] = Now.AddMinutes(-90)
            })
            : q.Contains("LastHeartbeat = max") ? Table(["Computer", "LastHeartbeat"], ["DC01", Now.AddMinutes(-2)])
            : null;

        var report = await IngestionWatchdogService.RunAsync(c, Opts("""
            sources:
              - table: SigninLogs
                maxSilenceMinutes: 120
                severity: High
                owner: identity
              - { table: SecurityEvent, computer: DC01, maxSilenceMinutes: 60, severity: High }
              - { table: SecurityEvent, computer: DC02, maxSilenceMinutes: 60 }
            """, discover: true), Now);

        var by = report.Sources.ToDictionary(s => s.Key);
        Assert.Equal("Silent", by["signinlogs"].Status); Assert.Equal(200, by["signinlogs"].SilentMinutes);
        Assert.Equal("NoData", by["securityevent|dc01"].Status);
        Assert.Equal("OK", by["syslog"].Status); Assert.Equal("discovered", by["syslog"].Origin);
        Assert.Equal("usage", by["cheap_cl"].Method); Assert.Equal(1560, by["cheap_cl"].MaxSilenceMinutes);
        Assert.Equal("Silent", by["heartbeat|web01"].Status);
        Assert.DoesNotContain("usage", by.Keys); Assert.DoesNotContain("rare_cl", by.Keys); Assert.DoesNotContain("heartbeat|flaky", by.Keys);

        var f = report.Findings;
        var silent = Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeSilent);
        Assert.Equal(("Error", 1), (silent.Severity, silent.EffectivePriority));
        Assert.Contains("Owner: identity", silent.Message);
        Assert.Equal(Ws, silent.Workspace);
        var alive = Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeAgentAliveTableSilent);
        Assert.Contains("DC01 is heartbeating", alive.Message.Replace("on DC01 is", "DC01 is"));
        Assert.Contains("1 enabled analytics rule", alive.Message);
        var down = f.Where(x => x.Code == IngestionWatchdogService.CodeAgentDown).Select(x => x.Subject).Order().ToList();
        Assert.Equal(["Heartbeat @ web01", "SecurityEvent @ DC02"], down);
        Assert.All(f, x => Assert.NotNull(x.DocUrl));
        Assert.Equal(f, Drover.Core.Reporting.FindingsRenderer.Ordered(f).ToList());
    }

    [Fact]
    public async Task Watchdog_StatusQueryFails_FallsBackToUsage_AndNeverInventsFindings()
    {
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "SigninLogs" });
        c.QueryResponder = q =>
            q.Contains("let expected") ? throw new InvalidOperationException("Query throttled\nmore")
            : q.Contains("BillableMb") ? Table(UCols, U("SigninLogs", 100, Now.AddHours(-30)))
            : null;
        var report = await IngestionWatchdogService.RunAsync(c, Opts("sources: [{ table: SigninLogs }, { table: Syslog, computer: h1 }]"), Now);
        Assert.Contains(report.Warnings, w => w == "expected-source status: Query throttled");
        var by = report.Sources.ToDictionary(s => s.Key);
        Assert.Equal("Silent", by["signinlogs"].Status); Assert.Equal("Usage table (fallback)", by["signinlogs"].Evidence);
        Assert.Equal("Unknown", by["syslog|h1"].Status);
        Assert.DoesNotContain(report.Findings, x => x.Subject.Contains("Syslog"));

        // Every read failing: no findings at all, only warnings.
        var dead = new InMemorySentinelClient { QueryResponder = _ => throw new HttpRequestException("403 Forbidden"), FailReads = () => new HttpRequestException("403 Forbidden") };
        var r2 = await IngestionWatchdogService.RunAsync(dead, Opts("sources: [{ table: SigninLogs }]", discover: true, dcrs: true), Now);
        Assert.Empty(r2.Findings);
        Assert.Contains(r2.Warnings, w => w.StartsWith("analytic rules: 403"));
        Assert.Contains(r2.Warnings, w => w.StartsWith("Usage table: 403"));
        Assert.Equal("Unknown", Assert.Single(r2.Sources).Status);
    }

    // ---------- DCR trace ----------
    private static JsonObject Dcr(string name, string location, string[] streams, string? xpath = null, string? outputStream = null, string? workspace = null, bool agent = true, string? kind = null)
    {
        var flow = new JsonObject { ["streams"] = new JsonArray(streams.Select(s => (JsonNode)s).ToArray()), ["destinations"] = new JsonArray("la") };
        if (outputStream is not null) flow["outputStream"] = outputStream;
        var props = new JsonObject
        {
            ["destinations"] = new JsonObject { ["logAnalytics"] = new JsonArray(new JsonObject { ["name"] = "la", ["workspaceResourceId"] = workspace ?? WsPath, ["workspaceId"] = "00000000-0000-0000-0000-000000000000" }) },
            ["dataFlows"] = new JsonArray(flow)
        };
        if (agent) props["dataSources"] = new JsonObject { ["windowsEventLogs"] = new JsonArray(new JsonObject { ["name"] = "ev", ["streams"] = new JsonArray(streams[0]), ["xPathQueries"] = new JsonArray(xpath ?? "Security!*") }) };
        var o = new JsonObject { ["id"] = $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.Insights/dataCollectionRules/{name}", ["name"] = name, ["location"] = location, ["properties"] = props };
        if (kind is not null) o["kind"] = kind;
        return o;
    }
    private static string DcrId(string name) => $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.Insights/dataCollectionRules/{name}";

    [Fact]
    public async Task Dcr_NoAssociations_WrongRegion_TableWithoutData_TransformErrors_OtherWorkspaceIgnored()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "SecurityEvent" }, new() { Name = "Syslog" }, new() { Name = "MyApp_CL" }]);
        c.AnalyticRules.Add(Rule("Syslog sudo", "Syslog | where ProcessName == 'sudo'"));
        c.ArmResources[WsPath] = new JsonObject { ["location"] = "australiaeast" };
        c.ArmCollections[DcrList] =
        [
            Dcr("dcr-sec", "australiaeast", ["Microsoft-SecurityEvent"]),
            Dcr("dcr-syslog", "Australia East", ["Microsoft-Syslog"]),
            Dcr("dcr-eu", "westeurope", ["Microsoft-SecurityEvent"]),
            Dcr("dcr-api", "australiaeast", ["Custom-MyApp"], outputStream: "Custom-MyApp_CL", agent: false, kind: "Direct"),
            Dcr("dcr-other", "eastus", ["Microsoft-Syslog"], workspace: "/subscriptions/x/resourceGroups/y/providers/Microsoft.OperationalInsights/workspaces/other")
        ];
        c.ArmCollections[$"{DcrId("dcr-sec")}/associations"] = [new JsonObject { ["name"] = "a1", ["properties"] = new JsonObject { ["dataCollectionRuleId"] = DcrId("dcr-sec") } }];
        c.ArmCollections[$"{DcrId("dcr-eu")}/associations"] = [new JsonObject { ["name"] = "a2" }];
        // dcr-syslog: no associations entry -> empty list
        c.ArmCollections[$"{DcrId("dcr-sec")}/providers/Microsoft.Insights/metrics"] =
            [new JsonObject { ["name"] = new JsonObject { ["value"] = "TransformationErrors_Count" }, ["timeseries"] = new JsonArray(new JsonObject { ["data"] = new JsonArray(new JsonObject { ["total"] = 12.0 }, new JsonObject { ["total"] = 3.0 }) }) }];
        c.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols, U("SecurityEvent", 500), U("MyApp_CL", 0)) : null;

        var report = await IngestionWatchdogService.RunAsync(c, Opts(dcrs: true), Now);
        Assert.Equal(["dcr-sec", "dcr-syslog", "dcr-eu", "dcr-api"], report.Dcrs.Select(d => d.Name));
        var api = report.Dcrs.Single(d => d.Name == "dcr-api");
        Assert.Equal(["MyApp_CL"], api.Tables); Assert.Null(api.AssociationCount);
        Assert.Equal(15, report.Dcrs.Single(d => d.Name == "dcr-sec").TransformationErrors);

        var f = report.Findings;
        Assert.Equal("dcr-eu", Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeDcrRegion).Subject); // "Australia East" == australiaeast
        Assert.Equal("dcr-syslog", Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeDcrNoAssociations).Subject);
        var noData = f.Where(x => x.Code == IngestionWatchdogService.CodeDcrTableNoData).ToDictionary(x => x.Subject);
        Assert.Equal("Error", noData["dcr-syslog -> Syslog"].Severity); // an enabled rule reads it
        Assert.Contains("no associations", noData["dcr-syslog -> Syslog"].Message);
        Assert.Equal("Warning", noData["dcr-api -> MyApp_CL"].Severity);
        Assert.False(noData.ContainsKey("dcr-sec -> SecurityEvent"));
        Assert.Contains("15 transformation error", Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeDcrTransformErrors).Message);
        Assert.Contains(f, x => x.Code == IngestionWatchdogService.CodeDcrErrorLogsOff);
    }

    [Fact]
    public async Task Ingestion_OperationAndDcrLogErrors_BecomeFindings()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "DCRLogErrors" }, new() { Name = "Operation" }]);
        c.QueryResponder = q =>
            q.Contains("OperationStatus in~") ? Table(["OperationCategory", "OperationStatus", "Solution", "Count", "LastSeen", "Detail"], ["Data collection", "Warning", "LogManagement", 4, Now.AddHours(-3), "The data ingestion volume rate crossed the threshold"])
            : q.Contains("DCRLogErrors\n") ? Table(["_ResourceId", "InputStreamId", "OperationName", "Count", "LastSeen", "Message"], [DcrId("dcr-app").ToLowerInvariant(), "Custom-MyApp_CL", "Transformation", 7, Now, "Column 'x' not found"])
            : null;
        var report = await IngestionWatchdogService.RunAsync(c, Opts(), Now);
        var op = Assert.Single(report.Findings, x => x.Code == IngestionWatchdogService.CodeOperationErrors);
        Assert.Contains("crossed the threshold", op.Message);
        var de = Assert.Single(report.Findings, x => x.Code == IngestionWatchdogService.CodeDcrLogErrors);
        Assert.Equal("dcr-app/Custom-MyApp_CL", de.Subject);
        Assert.Contains("7 Transformation error", de.Message);
        Assert.DoesNotContain(report.Findings, x => x.Code == IngestionWatchdogService.CodeDcrErrorLogsOff);
    }

    // ---------- WEF ----------
    [Fact]
    public async Task Wef_ForwardedEventsInWindowsEvent_WhileRulesReadSecurityEvent()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "SecurityEvent" }, new() { Name = "WindowsEvent" }]);
        c.AnalyticRules.AddRange([Rule("Brute force", "SecurityEvent | where EventID == 4625"), Rule("Old disabled", "WindowsEvent | take 1", enabled: false)]);
        c.ArmCollections[DcrList] = [Dcr("dcr-wef", "australiaeast", ["Microsoft-WindowsEvent"], xpath: "ForwardedEvents!*")];
        c.ArmCollections[$"{DcrId("dcr-wef")}/associations"] = [new JsonObject { ["name"] = "wec01" }];
        c.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols, U("WindowsEvent", 2000)) : null;
        var report = await IngestionWatchdogService.RunAsync(c, Opts(dcrs: true), Now);
        Assert.True(report.Dcrs.Single().CollectsForwardedEvents);
        var wef = Assert.Single(report.Findings, x => x.Code == IngestionWatchdogService.CodeWefInWindowsEvent);
        Assert.Equal(("Error", 1), (wef.Severity, wef.EffectivePriority));
        Assert.Contains("Brute force", wef.Message);
        Assert.Contains("Microsoft-SecurityEvent", wef.Fix);

        // Reverse: rules read WindowsEvent, data lands in SecurityEvent.
        var c2 = new InMemorySentinelClient();
        c2.Tables.AddRange([new() { Name = "SecurityEvent" }, new() { Name = "WindowsEvent" }]);
        c2.AnalyticRules.Add(Rule("WEC rule", "WindowsEvent | where EventID == 4625"));
        c2.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols, U("SecurityEvent", 2000)) : null;
        var r2 = await IngestionWatchdogService.RunAsync(c2, Opts(), Now);
        Assert.Single(r2.Findings, x => x.Code == IngestionWatchdogService.CodeWindowsEventEmpty);
        Assert.DoesNotContain(r2.Findings, x => x.Code == IngestionWatchdogService.CodeWefInWindowsEvent);
    }

    // ---------- schema drift ----------
    [Fact]
    public async Task SchemaDrift_RemovedRetypedAndDroppedTables_EnabledRuleUseRaisesToError()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "Acme_CL", Columns = ["TimeGenerated", "user_s", "count_d"] }]);
        c.ColumnTypes["Acme_CL.count_d"] = "string";
        c.AnalyticRules.AddRange([Rule("Acme admin", "Acme_CL | where action_s == 'admin'"), Rule("Gone reader", "Legacy_CL | take 1")]);
        c.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols, U("Acme_CL", 10)) : null;
        var baseline = new WorkspaceSchemaCache
        {
            WorkspaceName = Ws, ExportedAt = Now.AddDays(-7),
            Tables =
            [
                new() { Name = "Acme_CL", Columns = [new() { Name = "TimeGenerated", Type = "datetime" }, new() { Name = "user_s" }, new() { Name = "action_s" }, new() { Name = "note_s" }, new() { Name = "count_d", Type = "real" }] },
                new() { Name = "Legacy_CL", Columns = [new() { Name = "x" }] }
            ]
        };
        var report = await IngestionWatchdogService.RunAsync(c, new() { Config = new() { AutoDiscover = new() { Enabled = false } }, TraceDcrs = false, BaselineSchema = baseline }, Now);
        var f = report.Findings.Where(x => x.Code.StartsWith("DR-ING-02")).ToDictionary(x => x.Subject);
        Assert.Equal("Error", f["Acme_CL.action_s"].Severity); Assert.Contains("Acme admin", f["Acme_CL.action_s"].Message);
        Assert.Equal("Warning", f["Acme_CL.note_s"].Severity);
        Assert.Equal(IngestionWatchdogService.CodeColumnRetyped, f["Acme_CL.count_d"].Code); Assert.Contains("real -> string", f["Acme_CL.count_d"].Message);
        Assert.Equal(("Error", IngestionWatchdogService.CodeTableRemoved), (f["Legacy_CL"].Severity, f["Legacy_CL"].Code));
        Assert.Equal(1, report.SchemaTablesCompared);

        // An empty current export is "unknown", never "everything removed".
        var empty = new InMemorySentinelClient();
        var r2 = await IngestionWatchdogService.RunAsync(empty, new() { Config = new() { AutoDiscover = new() { Enabled = false } }, TraceDcrs = false, BaselineSchema = baseline }, Now);
        Assert.DoesNotContain(r2.Findings, x => x.Code.StartsWith("DR-ING-02"));
        Assert.Contains(r2.Warnings, w => w.StartsWith("Schema drift skipped"));
    }

    // ---------- dead tables ----------
    [Fact]
    public async Task DeadTables_EnabledRulesErrors_OtherContentInfo_UnknownEvidenceSilent()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([new() { Name = "SigninLogs" }, new() { Name = "ZscalerEmpty_CL" }]);
        c.AnalyticRules.AddRange([
            Rule("Hub on missing", "BarracudaWAF_CL | take 1", template: "tpl-1"),
            Rule("On empty", "ZscalerEmpty_CL | take 1"),
            Rule("Disabled missing", "BarracudaWAF_CL | take 1", enabled: false),
            Rule("Healthy", "SigninLogs | take 1")]);
        c.HuntingQueries.Add(new() { Id = "h1", DisplayName = "Hunt empty", Query = "ZscalerEmpty_CL | take 5" });
        c.Workbooks.Add(new() { Id = "w1", DisplayName = "Barracuda wb", SerializedData = """{"items":[{"content":{"query":"BarracudaWAF_CL | count"}}]}""" });
        c.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols, U("SigninLogs", 10)) : null;
        var f = (await IngestionWatchdogService.RunAsync(c, Opts(), Now)).Findings;
        var missing = Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeRuleMissingTable);
        Assert.Equal(("Hub on missing", 1), (missing.Subject, missing.EffectivePriority));
        Assert.Contains("Enabled Content Hub rule", missing.Message);
        Assert.Equal("On empty", Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeRuleEmptyTable).Subject);
        var other = Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeContentMissingTable);
        Assert.Contains("Workbook 'Barracuda wb'", other.Message); Assert.Contains("(disabled)", other.Message);
        Assert.Contains("HuntingQuery 'Hunt empty'", Assert.Single(f, x => x.Code == IngestionWatchdogService.CodeContentEmptyTable).Message);
        Assert.DoesNotContain(f, x => x.Subject == "Healthy");

        // No table list and no Usage: nothing can be called missing or empty.
        c.Tables.Clear(); c.QueryResponder = q => q.Contains("BillableMb") ? throw new InvalidOperationException("denied") : null;
        Assert.DoesNotContain((await IngestionWatchdogService.RunAsync(c, Opts(), Now)).Findings, x => x.Code.StartsWith("DR-ING-03"));
    }

    // ---------- CLI ----------
    [Fact]
    public async Task Cli_Watchdog_WritesArtifactsSnapshotSarifSummary_AndHonoursFailOn()
    {
        var c = new InMemorySentinelClient();
        c.Tables.Add(new() { Name = "SigninLogs", Columns = ["TimeGenerated", "UserPrincipalName"] });
        c.QueryResponder = q =>
            q.Contains("BillableMb") ? Table(UCols, U("SigninLogs", 100))
            : q.Contains("let expected") ? Status(new() { ["signinlogs"] = Now.AddMinutes(-500) })
            : null;
        var dir = Directory.CreateTempSubdirectory("drover-wdcli").FullName;
        var orig = Console.Out; Console.SetOut(TextWriter.Null); // stdout is process-wide and shared with parallel tests: assert on files only
        try
        {
            var cfg = Path.Combine(dir, "es.yaml");
            File.WriteAllText(cfg, "autoDiscover: { enabled: false }\nsources:\n  - { table: SigninLogs, severity: Low }\n");
            var snap = Path.Combine(dir, "schema.json");
            Dictionary<string, string> O(params (string, string)[] kv) => kv.ToDictionary(x => x.Item1, x => x.Item2, StringComparer.OrdinalIgnoreCase);

            // Low severity -> Warning finding: default fail-on error passes, fail-on warning fails.
            Assert.Equal(0, await Drover.Cli.Program.WatchdogCoreAsync(c, O(("config", cfg), ("snapshot", snap), ("out", Path.Combine(dir, "out")), ("summary", Path.Combine(dir, "s.md")), ("sarif", Path.Combine(dir, "f.sarif")), ("json", "true")), Now, default));
            Assert.True(File.Exists(snap));
            Assert.True(File.Exists(Path.Combine(dir, "out", "ingestion-watchdog.rule.yaml")));
            Assert.True(File.Exists(Path.Combine(dir, "out", "ingestion-watchdog.workbook.json")));
            Assert.Contains("DR-ING-001", File.ReadAllText(Path.Combine(dir, "s.md")));
            var sarif = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "f.sarif")))!;
            Assert.Equal("DR-ING-001", sarif["runs"]![0]!["results"]![0]!["ruleId"]!.GetValue<string>());
            Assert.Contains("0 error(s), 1 warning(s)", File.ReadAllText(Path.Combine(dir, "s.md")));
            Assert.Equal(2, await Drover.Cli.Program.WatchdogCoreAsync(c, O(("config", cfg), ("fail-on", "warning"), ("json", "true")), Now, default));

            // Second run compares with the snapshot: a dropped column shows up.
            c.Tables[0].Columns = ["TimeGenerated"];
            Assert.Equal(0, await Drover.Cli.Program.WatchdogCoreAsync(c, O(("config", cfg), ("snapshot", snap), ("summary", Path.Combine(dir, "s2.md")), ("json", "true")), Now, default));
            Assert.Contains("SigninLogs.UserPrincipalName", File.ReadAllText(Path.Combine(dir, "s2.md")));
            Assert.Contains("UserPrincipalName", File.ReadAllText(snap)); // not overwritten without --update-snapshot

            var wc = Path.Combine(dir, "written.yaml");
            await Drover.Cli.Program.WatchdogCoreAsync(c, O(("config", cfg), ("write-config", wc), ("json", "true")), Now, default);
            Assert.Equal("SigninLogs", Assert.Single(IngestionWatchdogService.LoadConfig(wc).Sources).Table);
            await Assert.ThrowsAsync<ArgumentException>(() => Drover.Cli.Program.WatchdogCoreAsync(c, O(("fail-on", "sometimes")), Now, default));
        }
        finally { Console.SetOut(orig); Directory.Delete(dir, true); }
    }

    // ---------- value ledger ----------
    private static InMemorySentinelClient LedgerClient()
    {
        var c = new InMemorySentinelClient();
        c.Tables.AddRange([
            new() { Name = "SigninLogs" }, new() { Name = "AADNonInteractiveUserSignInLogs" }, new() { Name = "Syslog" },
            new() { Name = "AppTraces" }, new() { Name = "Firewall_CL", Plan = "Basic" }, new() { Name = "Quiet_CL" }]);
        c.AnalyticRules.AddRange([
            Rule("Risky sign-in", "SigninLogs | where RiskLevelDuringSignIn == 'high'"),
            Rule("Token spray", "AADNonInteractiveUserSignInLogs | where ResultType == 50126"),
            Rule("FW deny burst", "Firewall_CL | where action_s == 'deny'"),
            Rule("Old syslog", "Syslog | take 1", enabled: false)]);
        c.HuntingQueries.Add(new() { Id = "h1", DisplayName = "Trace hunt", Query = "AppTraces | take 10" });
        c.QueryResponder = q => q.Contains("BillableMb") ? Table(UCols,
            U("SigninLogs", 30_000), U("AADNonInteractiveUserSignInLogs", 300_000), U("Syslog", 60_000), U("AppTraces", 15_000), U("Firewall_CL", 90_000), U("AzureActivity", 3_000, billable: 0)) : null;
        return c;
    }

    [Fact]
    public async Task Ledger_CostsShareAndRecommendations_ListDetectionsYouWouldLose()
    {
        var r = await ValueLedgerService.BuildAsync(LedgerClient(), new() { Days = 30 });
        Assert.True(r.Prices.IsPlaceholder);
        Assert.Contains(r.Warnings, w => w.Contains("PLACEHOLDER"));
        var t = r.Tables.ToDictionary(e => e.Table);
        Assert.Equal(10, t["AADNonInteractiveUserSignInLogs"].BillableGbPerDay); // 300,000 MB / 1000 / 30
        Assert.Equal(50, t["AADNonInteractiveUserSignInLogs"].CostPerDay);
        Assert.Equal(1500, t["AADNonInteractiveUserSignInLogs"].CostPer30Days);
        Assert.Equal("AADNonInteractiveUserSignInLogs", r.Tables[0].Table);
        Assert.True(t["AADNonInteractiveUserSignInLogs"].KnownNoisy);
        Assert.Equal("ReduceAtSource", t["AADNonInteractiveUserSignInLogs"].Recommendation);
        Assert.Equal(["Token spray"], t["AADNonInteractiveUserSignInLogs"].DetectionsYouWouldLose);
        Assert.Equal("KeepAnalytics", t["SigninLogs"].Recommendation);
        Assert.Equal(["Risky sign-in"], t["SigninLogs"].DetectionsYouWouldLose);

        Assert.Equal("MoveToAnalytics", t["Firewall_CL"].Recommendation);
        Assert.Empty(t["Firewall_CL"].DetectionsYouWouldLose);
        Assert.Equal(3, t["Firewall_CL"].CostPerDay); // Basic placeholder 1.00 x 3 GB

        Assert.Equal(("ConsiderBasic", "Basic", 2.0), (t["AppTraces"].Recommendation, t["AppTraces"].RecommendedPlan, t["AppTraces"].EstimatedSavingPerDay!.Value)); // 0.5 GB x (5-1)
        Assert.Equal("ConsiderAuxiliary", t["Syslog"].Recommendation);
        Assert.Contains("1 disabled rule", t["Syslog"].Reason);
        Assert.Empty(t["Syslog"].DetectionsYouWouldLose);
        Assert.Equal(0, t["AzureActivity"].BillableGbPerDay); Assert.Equal(0.1, t["AzureActivity"].GbPerDay);
        Assert.False(t.ContainsKey("Quiet_CL")); // no data and no readers
        Assert.Equal(16.5, r.TotalBillableGbPerDay);
        Assert.Equal(1, Math.Round(r.Tables.Sum(e => e.VolumeShare), 2));
        Assert.True(r.PotentialSavingPerDay > 0);

        var csv = ValueLedgerService.RenderCsv(r);
        Assert.StartsWith("table,plan,gbPerDay", csv);
        Assert.Contains("\"", csv); // reasons contain commas -> quoted
        Assert.Equal(r.Tables.Count + 1, csv.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        var md = ValueLedgerService.RenderMarkdown(r);
        Assert.Contains("placeholder prices", md);
        Assert.Contains("| AADNonInteractiveUserSignInLogs (noisy) |", md);
    }

    [Fact]
    public async Task Ledger_PriceFile_OverridesAndValidation_AndPartialFailure()
    {
        var dir = Directory.CreateTempSubdirectory("drover-price").FullName;
        try
        {
            var p = Path.Combine(dir, "p.yaml");
            File.WriteAllText(p, ValueLedgerService.PriceBookTemplate().Replace("Analytics: 5.00", "Analytics: 2.00").Replace("tables: {}", "tables:\n  SigninLogs: 0"));
            var prices = ValueLedgerService.LoadPrices(p);
            Assert.False(prices.IsPlaceholder);
            var r = await ValueLedgerService.BuildAsync(LedgerClient(), new() { Prices = prices });
            var t = r.Tables.ToDictionary(e => e.Table);
            Assert.Equal(0, t["SigninLogs"].CostPerDay);
            Assert.Equal(20, t["AADNonInteractiveUserSignInLogs"].CostPerDay);
            Assert.DoesNotContain(r.Warnings, w => w.Contains("PLACEHOLDER"));

            File.WriteAllText(p, "currency: EUR\nplans:\n  Basic: 1\n");
            Assert.Contains("plans.Analytics", Assert.Throws<InvalidOperationException>(() => ValueLedgerService.LoadPrices(p)).Message);
            File.WriteAllText(p, "plans:\n  Analytics: -1\n");
            Assert.Throws<InvalidOperationException>(() => ValueLedgerService.LoadPrices(p));
        }
        finally { Directory.Delete(dir, true); }

        // Rules unreadable: never recommend a tier move (we cannot list the detections that would be lost).
        var c = LedgerClient(); c.FailReads = () => new HttpRequestException("403");
        var r2 = await ValueLedgerService.BuildAsync(c, new());
        Assert.Contains(r2.Warnings, w => w.Contains("detections you would lose"));
        Assert.DoesNotContain(r2.Tables, e => e.Recommendation is "ConsiderBasic" or "ConsiderAuxiliary");
    }

    [Fact]
    public async Task Cli_Ledger_CsvSummaryJson()
    {
        var dir = Directory.CreateTempSubdirectory("drover-ledger").FullName;
        var orig = Console.Out; Console.SetOut(TextWriter.Null); // stdout is process-wide and shared with parallel tests: assert on files only
        try
        {
            var o = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["csv"] = Path.Combine(dir, "l.csv"), ["summary"] = Path.Combine(dir, "l.md"), ["json"] = "true", ["days"] = "30" };
            Assert.Equal(0, await Drover.Cli.Program.LedgerCoreAsync(LedgerClient(), o, default));
            Assert.Contains("AADNonInteractiveUserSignInLogs", File.ReadAllText(Path.Combine(dir, "l.csv")));
            Assert.Contains("Table value ledger", File.ReadAllText(Path.Combine(dir, "l.md")));
            Assert.Contains("16.5 billable GB/day", File.ReadAllText(Path.Combine(dir, "l.md")));
            o["days"] = "0";
            Assert.Equal(1, await Drover.Cli.Program.LedgerCoreAsync(LedgerClient(), o, default));
        }
        finally { Console.SetOut(orig); Directory.Delete(dir, true); }
    }

    // ---------- HTTP contract (real SentinelRestClient) ----------
    [Fact]
    public async Task Contract_DcrAssociationsMetricsAndQueries_OverHttp_PagedAnd403Tolerant()
    {
        const string armBase = "https://management.azure.com";
        var subId = "00000000-0000-0000-0000-000000000001"; var rg = "rg-c"; var ws = "ws-c";
        var wsPath = $"/subscriptions/{subId}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}";
        string Dcr(string n) => $"/subscriptions/{subId}/resourceGroups/{rg}/providers/Microsoft.Insights/dataCollectionRules/{n}";
        var seen = new ConcurrentBag<string>();
        var handler = new Handler((req, body) =>
        {
            var url = req.RequestUri!.ToString(); var path = req.RequestUri.AbsolutePath;
            seen.Add($"{req.Method} {req.RequestUri.PathAndQuery}");
            if (req.RequestUri.Host == "api.loganalytics.io")
            {
                var kql = JsonNode.Parse(body!)!["query"]!.GetValue<string>();
                if (kql.Contains("BillableMb")) return Json(LaTable(["DataType", "Mb", "BillableMb", "Last"], ["SecurityEvent", 100.0, 100.0, "2026-12-06T10:00:00Z"]));
                if (kql.Contains("Operation\n")) return new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("""{"error":{"code":"Forbidden","message":"no access to Operation"}}""") };
                return Json(LaTable(["x"]));
            }
            if (path.EndsWith("/tables")) return Json(new JsonObject { ["value"] = new JsonArray(new JsonObject { ["name"] = "SecurityEvent", ["properties"] = new JsonObject { ["plan"] = "Analytics", ["schema"] = new JsonObject { ["columns"] = new JsonArray() } } }) }.ToJsonString());
            if (path == wsPath) return Json(new JsonObject { ["id"] = wsPath, ["location"] = "australiaeast", ["properties"] = new JsonObject { ["customerId"] = "11111111-2222-3333-4444-555555555555" } }.ToJsonString());
            if (path.EndsWith("/providers/Microsoft.Insights/dataCollectionRules") && !url.Contains("page=2"))
            {
                Assert.Contains($"api-version={IngestionWatchdogService.DcrApiVersion}", url);
                return Json(new JsonObject { ["value"] = new JsonArray(DcrJson("dcr-a", "australiaeast", wsPath, Dcr("dcr-a"))), ["nextLink"] = $"{armBase}{path}?api-version={IngestionWatchdogService.DcrApiVersion}&page=2" }.ToJsonString());
            }
            if (path.EndsWith("/providers/Microsoft.Insights/dataCollectionRules")) return Json(new JsonObject { ["value"] = new JsonArray(DcrJson("dcr-b", "eastus", wsPath, Dcr("dcr-b"))) }.ToJsonString());
            if (path == $"{Dcr("dcr-a")}/associations") return Json("""{"value":[{"name":"vm1","type":"Microsoft.Insights/dataCollectionRuleAssociations","properties":{"dataCollectionRuleId":"x"}}],"nextLink":null}""");
            if (path == $"{Dcr("dcr-b")}/associations") return new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent("""{"error":{"code":"AuthorizationFailed","message":"no read on associations"}}""") };
            if (path == $"{Dcr("dcr-a")}/providers/Microsoft.Insights/metrics")
            {
                Assert.Contains("metricnames=TransformationErrors_Count", url); Assert.Contains($"api-version={IngestionWatchdogService.MetricsApiVersion}", url);
                return Json("""{"timespan":"x","interval":"FULL","value":[{"id":"m","type":"Microsoft.Insights/metrics","name":{"value":"TransformationErrors_Count","localizedValue":"Logs Transform Errors per Min"},"unit":"Count","timeseries":[{"metadatavalues":[],"data":[{"timeStamp":"2026-12-01T00:00:00Z","total":4,"count":4}]}],"errorCode":"Success"}],"namespace":"microsoft.insights/datacollectionrules","resourceregion":"australiaeast"}""");
            }
            if (path.Contains("/providers/Microsoft.Insights/metrics")) return Json("""{"value":[]}""");
            return Json("""{"value":[]}""");
        });
        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget { SubscriptionId = subId, ResourceGroupName = rg, WorkspaceName = ws, WorkspaceId = "11111111-2222-3333-4444-555555555555" };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http, new SentinelClientOptions { MaxRetries = 1, BaseRetryDelay = TimeSpan.FromMilliseconds(1), MaxRetryDelay = TimeSpan.FromMilliseconds(5), ArmWriteRequestsPerMinute = 0, ThreatIntelRequestsPerMinute = 0 });

        var report = await IngestionWatchdogService.RunAsync(client, new() { Config = new() { AutoDiscover = new() { Enabled = false } } }, Now);
        Assert.Equal(["dcr-a", "dcr-b"], report.Dcrs.Select(d => d.Name));
        Assert.Equal(1, report.Dcrs[0].AssociationCount);
        Assert.Null(report.Dcrs[1].AssociationCount);
        Assert.Equal(4, report.Dcrs[0].TransformationErrors);
        Assert.Contains(report.Warnings, w => w.StartsWith("dcr-b associations:"));
        Assert.Contains(report.Warnings, w => w.StartsWith("Operation table:"));
        Assert.Equal("dcr-b", Assert.Single(report.Findings, f => f.Code == IngestionWatchdogService.CodeDcrRegion).Subject);
        Assert.Single(report.Findings, f => f.Code == IngestionWatchdogService.CodeDcrTransformErrors);
        Assert.DoesNotContain(report.Findings, f => f.Code == IngestionWatchdogService.CodeDcrNoAssociations); // 403 is not "zero associations"
        Assert.Contains(seen, s => s.StartsWith($"GET {wsPath}?api-version="));
    }

    private static JsonObject DcrJson(string name, string location, string wsPath, string id) => new()
    {
        ["id"] = id, ["name"] = name, ["type"] = "Microsoft.Insights/dataCollectionRules", ["location"] = location,
        ["properties"] = new JsonObject
        {
            ["dataSources"] = new JsonObject { ["windowsEventLogs"] = new JsonArray(new JsonObject { ["name"] = "sec", ["streams"] = new JsonArray("Microsoft-SecurityEvent"), ["xPathQueries"] = new JsonArray("Security!*") }) },
            ["destinations"] = new JsonObject { ["logAnalytics"] = new JsonArray(new JsonObject { ["name"] = "central", ["workspaceResourceId"] = wsPath, ["workspaceId"] = "11111111-2222-3333-4444-555555555555" }) },
            ["dataFlows"] = new JsonArray(new JsonObject { ["streams"] = new JsonArray("Microsoft-SecurityEvent"), ["destinations"] = new JsonArray("central") }),
            ["immutableId"] = "dcr-0001"
        }
    };

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    private static string LaTable(string[] cols, params object?[][] rows) => new JsonObject
    {
        ["tables"] = new JsonArray(new JsonObject
        {
            ["name"] = "PrimaryResult", ["columns"] = new JsonArray(cols.Select(c => (JsonNode)new JsonObject { ["name"] = c, ["type"] = "string" }).ToArray()),
            ["rows"] = new JsonArray(rows.Select(r => (JsonNode)new JsonArray(r.Select(v => v is null ? null : JsonValue.Create(v)).ToArray())).ToArray())
        })
    }.ToJsonString();

    private sealed class Handler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            responder(request, request.Content is null ? null : await request.Content.ReadAsStringAsync(ct));
    }
}
