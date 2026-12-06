using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

/// <summary><c>drover fleet</c>: fan-out past the 100-workspace cross-query cap, bounded concurrency, shared query budget, retry, partial
/// failure isolation, version skew, Lighthouse discovery and the static HTML dashboard.</summary>
public sealed class FleetTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);

    private static KqlQueryResult Table(string[] cols, params string?[][] rows) => new() { Columns = [.. cols], Rows = rows.Select(r => cols.Zip(r).ToDictionary(p => p.First, p => p.Second, StringComparer.OrdinalIgnoreCase)).ToList() };

    private static List<WorkspaceTargetConfig> Targets(int n) => Enumerable.Range(0, n).Select(i => new WorkspaceTargetConfig { Name = $"tenant-{i:000}", SubscriptionId = $"sub-{i}", ResourceGroupName = "rg", WorkspaceName = $"ws-{i:000}", TenantId = $"t-{i % 7}" }).ToList();

    private static FleetOptions Fast(Action<FleetOptions>? tweak = null)
    {
        var o = new FleetOptions { Now = Now, RetryDelay = TimeSpan.FromMilliseconds(1), QueriesPerWindow = 10_000, QueryWindow = TimeSpan.FromSeconds(1), Drift = false, RuleHealth = false, Cutover = false };
        tweak?.Invoke(o); return o;
    }

    [Fact]
    public async Task Fleet_FansOutPast100Workspaces_WithBoundedConcurrency_NoCrossWorkspaceQueries()
    {
        var active = 0; var peak = 0; var queries = new System.Collections.Concurrent.ConcurrentBag<string>();
        ISentinelClient Factory(SentinelWorkspaceTarget t)
        {
            var c = new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName)
            {
                QueryResponder = q =>
                {
                    queries.Add(q);
                    var now = Interlocked.Increment(ref active); InterlockedMax(ref peak, now); Thread.Sleep(2); Interlocked.Decrement(ref active);
                    return q.Contains("Usage", StringComparison.Ordinal) && q.Contains("sum(Quantity) / 1024.0 by DataType", StringComparison.Ordinal) ? Table(["DataType", "GB"], ["SecurityEvent", "70"]) : null;
                }
            };
            c.InstalledPackages.Add(new() { ContentId = "azuresentinel.azure-sentinel-solution-azureactivity", InstalledVersion = t.WorkspaceName == "ws-005" ? "2.0.0" : "3.0.1", Version = "3.0.1", IsInstalled = true });
            return c;
        }
        var r = await FleetService.RunAsync(Targets(120), Factory, Fast(o => { o.MaxConcurrency = 6; o.MaxConcurrentQueries = 3; o.PricePerGb = 4; }));

        Assert.Equal(120, r.Workspaces.Count);
        Assert.All(r.Workspaces, w => Assert.Equal(10, w.Cost.Metrics["gbPerDay"]));
        Assert.All(r.Workspaces, w => Assert.Equal(1200, w.Cost.Metrics["costPer30Days"]));
        Assert.True(peak <= 3, $"query concurrency {peak} exceeded the cap");
        Assert.DoesNotContain(queries, q => q.Contains("workspace(", StringComparison.OrdinalIgnoreCase));
        // Version skew is computed fleet-wide after fan-out.
        var behind = r.Workspaces.Single(w => w.WorkspaceName == "ws-005");
        Assert.Equal("warning", behind.ContentVersions.Status);
        Assert.Contains(behind.ContentVersions.Details, d => d.Contains("fleet newest 3.0.1", StringComparison.Ordinal));
        Assert.Equal("3.0.1", r.LatestSolutionVersions["azuresentinel.azure-sentinel-solution-azureactivity"]);
        Assert.Equal("good", r.Workspaces.Single(w => w.WorkspaceName == "ws-006").ContentVersions.Status);
    }

    private static void InterlockedMax(ref int target, int value) { int cur; while ((cur = Volatile.Read(ref target)) < value && Interlocked.CompareExchange(ref target, value, cur) != cur) { } }

    [Fact]
    public async Task Fleet_SharedQueryBudget_ThrottlesAcrossWorkspaces()
    {
        var stamps = new System.Collections.Concurrent.ConcurrentQueue<DateTime>();
        ISentinelClient Factory(SentinelWorkspaceTarget t) => new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName) { QueryResponder = _ => { stamps.Enqueue(DateTime.UtcNow); return null; } };
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await FleetService.RunAsync(Targets(6), Factory, Fast(o => { o.Ingestion = false; o.ContentVersions = false; o.QueriesPerWindow = 3; o.QueryWindow = TimeSpan.FromMilliseconds(300); o.MaxConcurrency = 6; }));
        // 6 cost queries at 3 per 300ms need at least one full extra window.
        Assert.Equal(6, stamps.Count);
        Assert.True(sw.ElapsedMilliseconds >= 250, $"budget not enforced ({sw.ElapsedMilliseconds} ms)");
    }

    [Fact]
    public async Task Fleet_RetriesThrottledSection_AndIsolatesFailures()
    {
        var calls = new System.Collections.Concurrent.ConcurrentDictionary<string, int>();
        ISentinelClient Factory(SentinelWorkspaceTarget t) => new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName)
        {
            QueryResponder = q =>
            {
                if (!q.Contains("sum(Quantity) / 1024.0 by DataType", StringComparison.Ordinal)) return null;
                var n = calls.AddOrUpdate(t.WorkspaceName, 1, (_, v) => v + 1);
                if (t.WorkspaceName == "ws-000" && n == 1) throw new InvalidOperationException("Log Analytics query failed: 429 Too Many Requests");
                if (t.WorkspaceName == "ws-001") throw new InvalidOperationException("Log Analytics query failed: Forbidden");
                return Table(["DataType", "GB"], ["Syslog", "7"]);
            },
            FailReads = t.WorkspaceName == "ws-002" ? () => new InvalidOperationException("AuthorizationFailed") : null
        };
        var r = await FleetService.RunAsync(Targets(3), Factory, Fast(o => o.Ingestion = false));
        var w0 = r.Workspaces.Single(w => w.WorkspaceName == "ws-000");
        Assert.Equal(2, calls["ws-000"]);
        Assert.Equal("good", w0.Cost.Status);
        Assert.False(w0.Partial);
        var w1 = r.Workspaces.Single(w => w.WorkspaceName == "ws-001");
        Assert.Equal("unknown", w1.Cost.Status);
        Assert.Contains("Forbidden", w1.Cost.Error);
        Assert.Equal(1, calls["ws-001"]); // not transient: no retry
        Assert.True(w1.Partial);
        Assert.Equal("unknown", r.Workspaces.Single(w => w.WorkspaceName == "ws-002").ContentVersions.Status);
    }

    [Fact]
    public async Task Fleet_WorkspaceTimeout_MarksPartial_NotFatal()
    {
        ISentinelClient Factory(SentinelWorkspaceTarget t) => new SlowClient(new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName), t.WorkspaceName == "ws-001");
        var r = await FleetService.RunAsync(Targets(2), Factory, Fast(o => { o.Ingestion = false; o.ContentVersions = false; o.WorkspaceTimeout = TimeSpan.FromMilliseconds(100); }));
        var slow = r.Workspaces.Single(w => w.WorkspaceName == "ws-001");
        Assert.True(slow.Partial);
        Assert.Contains("timed out", slow.Cost.Error);
        Assert.Equal("good", r.Workspaces.Single(w => w.WorkspaceName == "ws-000").Cost.Status);
    }

    private sealed class SlowClient(InMemorySentinelClient inner, bool slow) : ISentinelClient
    {
        public SentinelWorkspaceTarget Target => inner.Target;
        public async Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) { if (slow) await Task.Delay(TimeSpan.FromSeconds(30), ct); return await inner.QueryLogsAsync(kql, timespan, ct); }
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => inner.UpsertHuntingQueryAsync(hunt, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => inner.UpsertParserAsync(parser, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => inner.ListWatchlistAliasesAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => inner.UpsertWatchlistAsync(watchlist, ct);
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => inner.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => inner.UpsertAutomationRuleAsync(rule, ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => inner.UpsertWorkbookAsync(workbook, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => inner.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => inner.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => inner.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => inner.InstallContentHubSolutionAsync(contentId, version, ct);
    }

    [Fact]
    public async Task Fleet_AllSections_DriftHealthIngestionCutover_AndReadOnly()
    {
        var dir = Directory.CreateTempSubdirectory("drover-fleet").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "analytic-rules"));
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), "name: fleet-test\nanalyticRules:\n  - ./analytic-rules\n");
            File.WriteAllText(Path.Combine(dir, "analytic-rules", "r.yaml"), "id: 6c3b2f1e-0000-4000-8000-000000000001\ndisplayName: Repo rule\nkind: Scheduled\nseverity: High\nquery: SigninLogs | take 1\nqueryFrequency: PT1H\nqueryPeriod: PT1H\ntriggerOperator: GreaterThan\ntriggerThreshold: 0\n");
            var manifest = new BundleOrchestrator().LoadManifest(Path.Combine(dir, "drover.yaml"));
            var clients = new List<InMemorySentinelClient>();
            ISentinelClient Factory(SentinelWorkspaceTarget t)
            {
                var c = new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);
                if (t.WorkspaceName == "ws-000")
                    c.AutomationRules.Add(new() { Id = "11111111-0000-4000-8000-000000000009", DisplayName = "By provider", Conditions = [new() { PropertyName = "IncidentProviderName", Operator = "Equals", PropertyValues = ["Azure Sentinel"] }] });
                lock (clients) clients.Add(c);
                return c;
            }
            var probeCalls = 0;
            var r = await FleetService.RunAsync(Targets(2), Factory, new FleetOptions
            {
                Now = Now, Manifest = manifest, ManifestBaseDir = dir, RetryDelay = TimeSpan.FromMilliseconds(1),
                IngestionProbe = (c, _, _) => { Interlocked.Increment(ref probeCalls); return Task.FromResult(new FleetIngestion { SourcesChecked = 4, Failing = c.Target.WorkspaceName == "ws-001" ? 1 : 0, Problems = ["SecurityEvent: stale"] }); }
            });
            Assert.Equal(2, probeCalls);
            Assert.All(r.Workspaces, w => Assert.Equal("critical", w.Drift.Status)); // repo rule missing from both
            Assert.Equal("critical", r.Workspaces.Single(w => w.WorkspaceName == "ws-000").Cutover.Status);
            Assert.Equal("critical", r.Workspaces.Single(w => w.WorkspaceName == "ws-001").Ingestion.Status);
            Assert.NotEqual("skipped", r.Workspaces[0].RuleHealth.Status);
            Assert.All(clients, c => Assert.Empty(c.WriteCalls));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Fleet_DefaultIngestionProbe_IsTheWatchdog_WithSharedExpectedSources()
    {
        var now = Now;
        ISentinelClient F(SentinelWorkspaceTarget t)
        {
            var c = new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);
            c.Tables.Add(new() { Name = "SigninLogs" });
            c.QueryResponder = q => q.Contains("let expected", StringComparison.Ordinal)
                ? new KqlQueryResult { Columns = ["Key", "LastSeen"], Rows = [new() { ["Key"] = "signinlogs", ["LastSeen"] = (t.WorkspaceName == "ws-001" ? now.AddHours(-6) : now.AddMinutes(-5)).ToString("O") }] }
                : null;
            return c;
        }
        var cfg = IngestionWatchdogService.ParseConfig("sources:\n  - { table: SigninLogs, maxSilenceMinutes: 120, severity: High }\n");
        cfg.AutoDiscover.Enabled = false;
        var r = await FleetService.RunAsync(Targets(2), F, Fast(o => { o.ContentVersions = false; o.Cost = false; o.ExpectedSources = cfg; }));
        var silent = r.Workspaces.Single(w => w.WorkspaceName == "ws-001").Ingestion;
        Assert.Equal("critical", silent.Status);
        Assert.Contains(silent.Details, d => d.StartsWith("DR-ING-001", StringComparison.Ordinal));
        Assert.Equal("good", r.Workspaces.Single(w => w.WorkspaceName == "ws-000").Ingestion.Status);
        Assert.Equal(1, r.Workspaces[0].Ingestion.Metrics["sources"]);
    }

    [Fact]
    public async Task Discover_ListsSentinelWorkspaces_IncludingLighthouseDelegated()
    {
        var arm = new InMemorySentinelClient();
        // Shape per https://learn.microsoft.com/rest/api/resources/subscriptions/list (2022-12-01).
        arm.ArmCollections["/subscriptions"] =
        [
            JsonNode.Parse("""{"id":"/subscriptions/s-home","subscriptionId":"s-home","displayName":"MSSP Home","tenantId":"t-mssp","state":"Enabled"}""")!.AsObject(),
            JsonNode.Parse("""{"id":"/subscriptions/s-cust","subscriptionId":"s-cust","displayName":"Contoso Prod","tenantId":"t-contoso","state":"Enabled","managedByTenants":[{"tenantId":"t-mssp"}]}""")!.AsObject(),
            JsonNode.Parse("""{"id":"/subscriptions/s-dead","subscriptionId":"s-dead","displayName":"Old","tenantId":"t-x","state":"Disabled"}""")!.AsObject()
        ];
        JsonObject Ws(string sub, string rg, string name) => JsonNode.Parse($$"""{"id":"/subscriptions/{{sub}}/resourceGroups/{{rg}}/providers/Microsoft.OperationalInsights/workspaces/{{name}}","name":"{{name}}","location":"australiaeast"}""")!.AsObject();
        arm.ArmCollections["/subscriptions/s-home/providers/Microsoft.OperationalInsights/workspaces"] = [Ws("s-home", "rg-soc", "law-soc"), Ws("s-home", "rg-app", "law-app")];
        arm.ArmCollections["/subscriptions/s-cust/providers/Microsoft.OperationalInsights/workspaces"] = [Ws("s-cust", "rg-sec", "law-contoso")];
        arm.ArmCollections["/subscriptions/s-home/resourceGroups/rg-soc/providers/Microsoft.OperationalInsights/workspaces/law-soc/providers/Microsoft.SecurityInsights/onboardingStates"] = [new JsonObject { ["name"] = "default" }];
        arm.ArmCollections["/subscriptions/s-cust/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/law-contoso/providers/Microsoft.SecurityInsights/onboardingStates"] = [new JsonObject { ["name"] = "default" }];

        var (targets, warnings) = await FleetService.DiscoverAsync(arm);
        Assert.Empty(warnings);
        Assert.Equal(["Contoso Prod/law-contoso", "MSSP Home/law-soc"], targets.Select(t => t.Name).ToList());
        var c = targets[0];
        Assert.Equal(("s-cust", "rg-sec", "law-contoso", "t-contoso"), (c.SubscriptionId, c.ResourceGroupName, c.WorkspaceName, c.TenantId));
        Assert.Single((await FleetService.DiscoverAsync(arm, s => s == "s-cust")).Targets);
    }

    [Fact]
    public void Dashboard_IsSelfContained_Accessible_AndEscapesInput()
    {
        var r = new FleetReport { GeneratedAt = Now, DroverVersion = "0.4.0", Days = 7, PricePerGb = 4, Currency = "AUD" };
        var bad = new FleetWorkspaceResult { Name = "<script>alert(1)</script>", SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws-bad", Tags = ["</script>"] };
        bad.Cutover = new() { Status = "critical", Summary = "readiness 40/100", Details = ["DR-DEF-010 x: <b>"] };
        bad.Cost = new() { Status = "good", Summary = "1 GB/day", Metrics = { ["gbPerDay"] = 1, ["costPer30Days"] = 120 } };
        var ok = new FleetWorkspaceResult { Name = "Fabrikam", SubscriptionId = "s2", ResourceGroupName = "rg", WorkspaceName = "ws-ok" };
        ok.Cost = new() { Status = "good", Summary = "3 GB/day", Metrics = { ["gbPerDay"] = 3, ["costPer30Days"] = 360 } };
        ok.Ingestion = new() { Status = "unknown", Error = "Forbidden" };
        r.Workspaces.AddRange([bad, ok]);
        var html = FleetDashboardRenderer.Render(r);

        Assert.StartsWith("<!doctype html>", html);
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.DoesNotContain("src=\"http", html);
        Assert.DoesNotContain("href=\"http", html);
        Assert.DoesNotContain("@import", html);
        Assert.Contains("Content-Security-Policy", html);
        Assert.Contains("<html lang=\"en\">", html);
        Assert.Contains("<caption", html);
        Assert.Contains("scope=\"col\"", html);
        Assert.Contains("aria-live=\"polite\"", html);
        Assert.Contains("prefers-color-scheme:dark", html);
        Assert.Contains("✕</span> Critical", html); // icon + word, not colour alone
        Assert.Contains("480", html);               // AUD per 30 days tile
        // The embedded JSON cannot terminate its <script> element early.
        var dataStart = html.IndexOf("id=\"data\">", StringComparison.Ordinal);
        var dataEnd = html.IndexOf("</script>", dataStart, StringComparison.Ordinal);
        var embedded = html[(dataStart + "id=\"data\">".Length)..dataEnd].Replace("<\\/", "</");
        Assert.Equal(2, JsonNode.Parse(embedded)!["workspaces"]!.AsArray().Count);
        // Critical rows sort first.
        Assert.True(html.IndexOf("ws-bad", StringComparison.Ordinal) < html.IndexOf("ws-ok", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Cli_FleetReport_WritesHtmlJsonSummary_AndExitCode()
    {
        var dir = Directory.CreateTempSubdirectory("drover-fleetcli").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "t.yaml"), "targets:\n  - { name: a, subscriptionId: s1, resourceGroupName: rg, workspaceName: ws-a }\n  - { name: b, subscriptionId: s2, resourceGroupName: rg, workspaceName: ws-b }\n");
            ISentinelClient F(SentinelWorkspaceTarget t)
            {
                var c = new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);
                if (t.WorkspaceName == "ws-b") c.AnalyticRules.Add(new() { Id = "6c3b2f1e-0000-4000-8000-000000000002", DisplayName = "Dup", Query = "x" });
                if (t.WorkspaceName == "ws-b") c.AnalyticRules.Add(new() { Id = "6c3b2f1e-0000-4000-8000-000000000003", DisplayName = "dup", Query = "x" });
                return c;
            }
            string P(string n) => Path.Combine(dir, n);
            var code = await Drover.Cli.Program.RunFleetCommandAsync(["report", "--targets-file", P("t.yaml"), "--html", P("f.html"), "--out-json", P("f.json"), "--summary", P("f.md"), "--only", "cutover,cost", "--json"], default, F);
            Assert.Equal(2, code); // ws-b has duplicate titles (cutover error -> critical)
            Assert.Contains("<table id=\"fleet\"", File.ReadAllText(P("f.html")));
            Assert.Equal(2, JsonNode.Parse(File.ReadAllText(P("f.json")))!["workspaces"]!.AsArray().Count);
            Assert.Contains("| b | critical |", File.ReadAllText(P("f.md")));
            Assert.Equal(0, await Drover.Cli.Program.RunFleetCommandAsync(["report", "--targets-file", P("t.yaml"), "--only", "cost", "--json"], default, F));
            Assert.Equal(1, await Drover.Cli.Program.RunFleetCommandAsync(["report", "--targets-file", P("t.yaml"), "--only", "bogus"], default, F));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task ThrottledClient_IsReadOnly()
    {
        using var lim = new SlidingWindowRateLimiter(0, TimeSpan.Zero); using var sem = new SemaphoreSlim(1);
        var inner = new InMemorySentinelClient();
        var c = new ThrottledSentinelClient(inner, lim, sem);
        await Assert.ThrowsAsync<InvalidOperationException>(() => c.UpsertAnalyticRuleAsync(new() { DisplayName = "x" }));
        await Assert.ThrowsAsync<InvalidOperationException>(() => c.UploadThreatIntelIndicatorsAsync([]));
        Assert.Empty(inner.WriteCalls);
    }
}
