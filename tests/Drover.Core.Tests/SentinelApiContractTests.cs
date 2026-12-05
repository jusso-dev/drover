using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// End-to-end HTTP contract tests driving the real <see cref="SentinelRestClient"/> against mock ARM + Log Analytics
/// endpoints for operations (backup/restore/migrate, drift, bulk edit, rule health), content quality (template upgrade,
/// doctor, backtest, upstream check, table migration, plan/deploy), and log-source health. Covers pagination (nextLink),
/// throttling (429 + Retry-After), 401 token refresh per scope, partial failures, SSRF nextLink rejection, and dry-run/plan accuracy.
/// </summary>
public sealed class SentinelApiContractTests
{
    private const string Sub = "00000000-0000-0000-0000-000000000001";
    private const string Rg = "rg-contract";
    private const string Ws = "ws-contract";
    private const string WsId = "11111111-2222-3333-4444-555555555555";
    private const string ArmBase = "https://management.azure.com";
    private const string LaBase = "https://api.loganalytics.io";

    private static SentinelWorkspaceTarget CreateTarget(string ws = Ws, string? wsId = WsId) => new()
    {
        SubscriptionId = Sub,
        ResourceGroupName = Rg,
        WorkspaceName = ws,
        WorkspaceId = wsId,
        Location = "australiaeast"
    };

    private static SentinelClientOptions FastOptions(int maxRetries = 3) => new()
    {
        MaxRetries = maxRetries,
        BaseRetryDelay = TimeSpan.FromMilliseconds(2),
        MaxRetryDelay = TimeSpan.FromMilliseconds(20),
        LroPollInterval = TimeSpan.FromMilliseconds(2),
        LroTimeout = TimeSpan.FromSeconds(5),
        ArmWriteRequestsPerMinute = 0,
        ThreatIntelRequestsPerMinute = 0
    };

    private static HttpResponseMessage JsonResp(HttpStatusCode code, string json) =>
        new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage TooMany(int seconds = 0, bool useDate = false)
    {
        var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests)
        {
            Content = new StringContent("""{"error":{"code":"TooManyRequests","message":"Throttled"}}""", Encoding.UTF8, "application/json")
        };
        r.Headers.RetryAfter = useDate
            ? new RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddMilliseconds(5))
            : new RetryConditionHeaderValue(TimeSpan.FromSeconds(seconds));
        return r;
    }

    private static string LaTableJson(string[] cols, params object?[][] rows)
    {
        var cArr = new JsonArray();
        foreach (var c in cols) cArr.Add(new JsonObject { ["name"] = c, ["type"] = "string" });
        var rArr = new JsonArray();
        foreach (var r in rows)
        {
            var row = new JsonArray();
            foreach (var v in r) row.Add(v is null ? null : JsonValue.Create(v));
            rArr.Add(row);
        }
        return new JsonObject
        {
            ["tables"] = new JsonArray(new JsonObject { ["name"] = "PrimaryResult", ["columns"] = cArr, ["rows"] = rArr })
        }.ToJsonString();
    }

    private static JsonObject ArmRule(string id, string name, string query, bool enabled = true, string severity = "Medium", string? template = null, string? tplVer = null, string etag = "\"etag-1\"", JsonObject? extraProps = null)
    {
        var props = new JsonObject
        {
            ["displayName"] = name,
            ["description"] = "desc",
            ["enabled"] = enabled,
            ["severity"] = severity,
            ["query"] = query,
            ["queryFrequency"] = "PT1H",
            ["queryPeriod"] = "PT1H",
            ["triggerOperator"] = "GreaterThan",
            ["triggerThreshold"] = 0,
            ["tactics"] = new JsonArray("InitialAccess"),
            ["lastModifiedUtc"] = "2026-12-01T00:00:00Z"
        };
        if (template is not null) props["alertRuleTemplateName"] = template;
        if (tplVer is not null) props["templateVersion"] = tplVer;
        if (extraProps is not null) foreach (var (k, v) in extraProps) props[k] = v?.DeepClone();
        return new JsonObject { ["id"] = $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.OperationalInsights/workspaces/{Ws}/providers/Microsoft.SecurityInsights/alertRules/{id}", ["name"] = id, ["etag"] = etag, ["kind"] = "Scheduled", ["properties"] = props };
    }

    private static JsonObject ArmTable(string name, string plan = "Analytics", string subType = "", params string[] cols)
    {
        var cArr = new JsonArray();
        foreach (var c in cols) cArr.Add(new JsonObject { ["name"] = c, ["type"] = c == "TimeGenerated" ? "datetime" : "string" });
        return new JsonObject
        {
            ["name"] = name,
            ["properties"] = new JsonObject
            {
                ["plan"] = plan,
                ["schema"] = new JsonObject { ["tableSubType"] = subType, ["standardColumns"] = new JsonArray(new JsonObject { ["name"] = "TimeGenerated", ["type"] = "datetime" }), ["columns"] = cArr }
            }
        };
    }

    private static JsonObject ArmTemplate(string contentId, string version, string query, string pkgId = "pkg-1") => new()
    {
        ["name"] = contentId,
        ["properties"] = new JsonObject
        {
            ["contentId"] = contentId,
            ["packageId"] = pkgId,
            ["contentKind"] = "AnalyticsRule",
            ["version"] = version,
            ["displayName"] = contentId,
            ["mainTemplate"] = new JsonObject
            {
                ["resources"] = new JsonArray(new JsonObject
                {
                    ["type"] = "Microsoft.SecurityInsights/alertRules",
                    ["kind"] = "Scheduled",
                    ["properties"] = new JsonObject
                    {
                        ["displayName"] = contentId,
                        ["severity"] = "Medium",
                        ["enabled"] = false,
                        ["query"] = query,
                        ["queryFrequency"] = "PT1H",
                        ["queryPeriod"] = "PT1H",
                        ["triggerOperator"] = "GreaterThan",
                        ["triggerThreshold"] = 0
                    }
                })
            }
        }
    };

    // ---------- 1. Log-Source Health: pagination, 429 retries, scope separation, partial failures, Usage lag ----------
    [Fact]
    public async Task SourceHealth_EndToEnd_PaginatesTablesAndRules_Retries429_HandlesPartialFailuresAndUsageLag()
    {
        var now = DateTimeOffset.Parse("2026-12-05T12:00:00Z");
        var scopesSeen = new ConcurrentBag<string>();
        var attempts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        var laTimespans = new ConcurrentBag<(string Query, string Timespan)>();

        var handler = new RecordingHandler((req, body) =>
        {
            var url = req.RequestUri!.ToString();
            var path = req.RequestUri.AbsolutePath;

            // Paged tables (2 pages) with a 429 on page 2
            if (path.EndsWith("/tables") && !url.Contains("page=2"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmTable("Acme_CL", "Analytics", "", "RawData", "user_s", "action_s"),
                        ArmTable("Cheap_CL", "Basic", "", "x_s")),
                    ["nextLink"] = $"{ArmBase}{path}?api-version=2022-10-01&page=2"
                }.ToJsonString());

            if (path.EndsWith("/tables") && url.Contains("page=2"))
            {
                if (attempts.AddOrUpdate("tables-p2", 1, (_, v) => v + 1) == 1) return TooMany(0);
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmTable("Fresh_CL", "Analytics", "", "src_s"),
                        ArmTable("FutureOnly_CL", "Analytics", "", "src_s"),
                        ArmTable("BrokenStats_CL", "Analytics", "", "col_s"))
                }.ToJsonString());
            }

            if (path.EndsWith("/alertRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(ArmRule("r-1", "Acme login", "Acme_CL | where user_s == 'admin'"))
                }.ToJsonString());

            if (path.EndsWith("/savedSearches") || path.EndsWith("/contentTemplates"))
                return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            // Log Analytics queries (different token scope + 429 retry + partial failure)
            if (req.RequestUri.Host == "api.loganalytics.io" && path.EndsWith("/query"))
            {
                var doc = JsonNode.Parse(body!)!.AsObject();
                var kql = doc["query"]!.GetValue<string>();
                var ts = doc["timespan"]!.GetValue<string>();
                laTimespans.Add((kql, ts));

                if (kql.Contains("FirstSeen"))
                {
                    // Throttle first Usage call with HTTP-date Retry-After
                    if (attempts.AddOrUpdate("usage-summary", 1, (_, v) => v + 1) == 1) return TooMany(useDate: true);
                    return JsonResp(HttpStatusCode.OK, LaTableJson(
                        ["DataType", "FirstSeen", "LastSeen", "Mb", "Hours24"],
                        ["Acme_CL", now.AddDays(-2).ToString("O"), now.AddMinutes(-15).ToString("O"), 30, 24],
                        ["Cheap_CL", now.AddDays(-2).ToString("O"), now.AddMinutes(-10).ToString("O"), 10, 24],
                        ["BrokenStats_CL", now.AddDays(-2).ToString("O"), now.AddMinutes(-20).ToString("O"), 15, 24]));
                }
                if (kql.Contains("Day = startofday"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["DataType", "Day", "Mb"]));

                if (kql.Contains("['Acme_CL']") && kql.Contains("LagP95"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["Rows", "LagP50", "LagP95", "FutureRows", "LastRow"], [500, 60, 2400, 0, now.AddMinutes(-5).ToString("O")]));
                if (kql.Contains("['Acme_CL']") && kql.Contains("pack_all"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["_k", "Sampled", "NonEmpty"], ["RawData", 500, 500], ["action_s", 500, 500], ["user_s", 500, 0]));

                // Fresh_CL was absent from Usage (lag), but direct deep query finds non-future rows from 2m ago -> must NOT stay stale
                if (kql.Contains("['Fresh_CL']") && kql.Contains("LagP95"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["Rows", "LagP50", "LagP95", "FutureRows", "LastRow", "LastNonFutureRow"], [120, 15, 45, 0, now.AddMinutes(-2).ToString("O"), now.AddMinutes(-2).ToString("O")]));
                if (kql.Contains("['Fresh_CL']") && kql.Contains("pack_all"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["_k", "Sampled", "NonEmpty"], ["src_s", 120, 120]));

                // FutureOnly_CL has only a row 23h in the future -> negative age must NOT clear stale flag
                if (kql.Contains("['FutureOnly_CL']") && kql.Contains("LagP95"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["Rows", "LagP50", "LagP95", "FutureRows", "LastRow", "LastNonFutureRow"], [1, -82800, -82800, 1, now.AddHours(23).ToString("O"), null]));
                if (kql.Contains("['FutureOnly_CL']") && kql.Contains("pack_all"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["_k", "Sampled", "NonEmpty"], ["src_s", 1, 1]));

                // Partial failure: BrokenStats_CL deep query fails with 400 -> warning recorded, other sources unaffected
                if (kql.Contains("['BrokenStats_CL']"))
                    return JsonResp(HttpStatusCode.BadRequest, """{"error":{"message":"Semantic error","innererror":{"message":"Table BrokenStats_CL is temporarily unavailable"}}}""");

                if (kql.Contains("SentinelHealth"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(
                        ["SentinelResourceName", "SentinelResourceKind", "Status", "TimeGenerated", "Failures", "Description", "DestinationTable"],
                        ["AcmeCCF", "Ccf", "Success", now.AddMinutes(-30).ToString("O"), 0, "ok", "Acme_CL"],
                        ["FailingConn", "RestApi", "Failure", now.AddMinutes(-10).ToString("O"), 4, "401 Unauthorized", "BrokenStats_CL"]));
            }

            throw new InvalidOperationException($"Unexpected HTTP call: {req.Method} {url}");
        });

        var tokens = new ScopedTokenProvider(scope => { scopesSeen.Add(scope); return $"tok:{scope}"; });
        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), tokens, http, FastOptions());

        var report = await SourceHealthService.BuildAsync(client, new() { LookbackDays = 30, NewSinceDays = 7, Tables = ["Fresh_CL", "FutureOnly_CL"] }, now);

        // Verified both ARM and Log Analytics scopes were requested
        Assert.Contains("https://management.azure.com/.default", scopesSeen);
        Assert.Contains("https://api.loganalytics.io/.default", scopesSeen);
        Assert.Equal(2, attempts["tables-p2"]);
        Assert.Equal(2, attempts["usage-summary"]);

        // Basic plan table must never have a Log Analytics table query sent (per-GB billing protection)
        Assert.DoesNotContain(laTimespans, q => q.Query.Contains("['Cheap_CL']"));
        Assert.Contains(report.Warnings, w => w.Contains("Cheap_CL: Basic plan"));

        // Explicit UTC range timespan used on deep stats (extending past now for future timestamps)
        var acmeStatsTs = Assert.Single(laTimespans, q => q.Query.Contains("['Acme_CL']") && q.Query.Contains("LagP95")).Timespan;
        Assert.Contains("/", acmeStatsTs);
        Assert.EndsWith("Z", acmeStatsTs);

        // Acme_CL: new, deep-checked, high p95 lag, rule reading empty user_s
        var acme = report.Sources.Single(s => s.Table == "Acme_CL");
        Assert.True(acme.IsNew && acme.DeepChecked);
        Assert.Contains(SourceHealthService.FlagLatency, acme.Flags);
        Assert.Contains(SourceHealthService.FlagRuleReadsEmptyColumn, acme.Flags);

        // Fresh_CL: absent from Usage, but direct deep query saw non-future data 2m ago -> stale flag cleared!
        var fresh = report.Sources.Single(s => s.Table == "Fresh_CL");
        Assert.True(fresh.DeepChecked);
        Assert.Equal(120, fresh.RowsLast24h);
        Assert.DoesNotContain(SourceHealthService.FlagStale, fresh.Flags);

        // FutureOnly_CL: only a future-dated row (+23h) -> must stay stale!
        var futureOnly = report.Sources.Single(s => s.Table == "FutureOnly_CL");
        Assert.True(futureOnly.DeepChecked);
        Assert.Contains(SourceHealthService.FlagStale, futureOnly.Flags);

        // BrokenStats_CL partial failure captured as warning without crashing the report
        Assert.Contains(report.Warnings, w => w.Contains("BrokenStats_CL stats") && w.Contains("temporarily unavailable"));

        // Connector health parsed over HTTP
        Assert.Contains(report.Connectors, c => c.Name == "FailingConn" && c.Flags.Contains(SourceHealthService.FlagConnectorFailing));
        Assert.Contains(report.Connectors, c => c.Name == "AcmeCCF" && c.DestinationHasRecentData == true && c.Flags.Count == 0);
    }

    // ---------- 2. Rule Health: pagination, 429 retry, partial telemetry failure, wildcard & _ASim_ views, chunked freshness ----------
    [Fact]
    public async Task RuleHealth_EndToEnd_HandlesPagination_Throttling_PartialTelemetryFailure_WildcardAndChunkedFreshness()
    {
        var attempts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        var freshnessBatches = new ConcurrentBag<string>();
        var extraTables = Enumerable.Range(1, 45).Select(i => $"BulkTable{i:D2}_CL").ToList();

        var handler = new RecordingHandler((req, body) =>
        {
            var url = req.RequestUri!.ToString();
            var path = req.RequestUri.AbsolutePath;

            if (path.EndsWith("/alertRules") && !url.Contains("page=2"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmRule("11111111-1111-1111-1111-111111111111", "Wildcard Rule", "union Custom* | take 1"),
                        ArmRule("22222222-2222-2222-2222-222222222222", "ASIM Bare View", "_ASim_Dns | where DnsQuery == 'x'")),
                    ["nextLink"] = $"{ArmBase}{path}?api-version=2025-09-01-preview&page=2"
                }.ToJsonString());

            if (path.EndsWith("/alertRules") && url.Contains("page=2"))
            {
                var arr = new JsonArray(
                    ArmRule("33333333-3333-3333-3333-333333333333", "Bulk Union", "union " + string.Join(", ", extraTables)),
                    ArmRule("44444444-4444-4444-4444-444444444444", "Underscore Table", "_Audit_CL | take 1"),
                    ArmRule("55555555-5555-5555-5555-555555555555", "Wrong Case Wildcard", "union Lower* | take 1"),
                    ArmRule("66666666-6666-6666-6666-666666666666", "Remote Workspace", "workspace('remote-ws').RemoteOnly_CL | take 1"));
                return JsonResp(HttpStatusCode.OK, new JsonObject { ["value"] = arr }.ToJsonString());
            }

            if (path.EndsWith("/savedSearches") || path.EndsWith("/watchlists"))
                return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            if (path.EndsWith("/tables"))
            {
                var arr = new JsonArray(ArmTable("Custom_CL", "Analytics", "", "a_s"), ArmTable("lower_CL", "Analytics", "", "a_s"));
                foreach (var t in extraTables) arr.Add(ArmTable(t, "Analytics", "", "a_s"));
                return JsonResp(HttpStatusCode.OK, new JsonObject { ["value"] = arr }.ToJsonString());
            }

            if (req.RequestUri.Host == "api.loganalytics.io" && path.EndsWith("/query"))
            {
                var kql = JsonNode.Parse(body!)!["query"]!.GetValue<string>();
                // Partial failure: SentinelHealth disabled in workspace (400)
                if (kql.Contains("SentinelHealth"))
                    return JsonResp(HttpStatusCode.BadRequest, """{"error":{"innererror":{"message":"Failed to resolve table 'SentinelHealth'"}}}""");
                if (kql.Contains("SecurityAlert"))
                {
                    if (attempts.AddOrUpdate("alert-q", 1, (_, v) => v + 1) == 1) return TooMany(0);
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["RuleId", "Alerts", "LastAlert"], ["11111111-1111-1111-1111-111111111111", 600, "2026-12-04T00:00:00Z"]));
                }
                if (kql.Contains("SecurityIncident"))
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["RuleId", "Closed", "TruePositive", "FalsePositive", "BenignPositive"], ["11111111-1111-1111-1111-111111111111", 10, 1, 9, 0]));
                if (kql.Contains("_DroverTable"))
                {
                    freshnessBatches.Add(kql);
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["_DroverTable"], ["Custom_CL"], ["BulkTable01_CL"]));
                }
            }

            throw new InvalidOperationException($"Unexpected HTTP call: {req.Method} {url}");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());
        var report = await RuleHealthService.BuildAsync(client, new() { LookbackDays = 7 });

        // SentinelHealth error became a warning, not a crash
        Assert.Contains(report.Warnings, w => w.Contains("SentinelHealth") && w.Contains("Failed to resolve table"));
        Assert.Equal(2, attempts["alert-q"]);

        // Wildcard Custom* matched Custom_CL (not flagged missing-table, and not blind because Custom_CL has data)
        var wc = report.Rules.Single(r => r.DisplayName == "Wildcard Rule");
        Assert.Empty(wc.MissingTables);
        Assert.Contains("Custom_CL", wc.Tables);
        Assert.Contains(RuleHealthService.FlagNoisy, wc.Flags);
        Assert.Contains(RuleHealthService.FlagHighFp, wc.Flags);
        Assert.DoesNotContain(RuleHealthService.FlagBlind, wc.Flags);

        // Bare _ASim_Dns view is a Sentinel built-in, never flagged missing-table
        var asim = report.Rules.Single(r => r.DisplayName == "ASIM Bare View");
        Assert.Empty(asim.MissingTables);
        Assert.DoesNotContain(RuleHealthService.FlagMissingTable, asim.Flags);

        // Ordinary underscore-prefixed table (_Audit_CL) IS flagged missing-table
        var underscore = report.Rules.Single(r => r.DisplayName == "Underscore Table");
        Assert.Contains("_Audit_CL", underscore.MissingTables);
        Assert.Contains(RuleHealthService.FlagMissingTable, underscore.Flags);

        // Wildcard prefix matching is case-sensitive (Lower* must NOT match lower_CL)
        var wrongCase = report.Rules.Single(r => r.DisplayName == "Wrong Case Wildcard");
        Assert.Contains("Lower*", wrongCase.MissingTables);
        Assert.Contains(RuleHealthService.FlagMissingTable, wrongCase.Flags);

        // Remote-only cross-workspace table is NOT checked against local schema or freshness
        var remote = report.Rules.Single(r => r.DisplayName == "Remote Workspace");
        Assert.Empty(remote.MissingTables);
        Assert.DoesNotContain(RuleHealthService.FlagMissingTable, remote.Flags);
        Assert.All(freshnessBatches, q => Assert.DoesNotContain("RemoteOnly_CL", q));

        // 46 concrete tables split across 2 freshness queries (chunks of 40)
        Assert.Equal(2, freshnessBatches.Count);
        Assert.All(freshnessBatches, q => Assert.DoesNotContain("Custom*", q));
    }

    // ---------- 3. Operations: Backup / Restore / Migrate over HTTP (pagination, 429, partial failures, dry-run accuracy) ----------
    [Fact]
    public async Task BackupAndRestore_EndToEnd_Paginates_Handles403AndPartialPutFailure_DryRunMatchesLive()
    {
        var attempts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        var srcHandler = new RecordingHandler((req, _) =>
        {
            var url = req.RequestUri!.ToString();
            var path = req.RequestUri.AbsolutePath;

            if (path.EndsWith("/alertRules") && !url.Contains("page=2"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(ArmRule("r-ok", "Rule OK", "SigninLogs | take 1")),
                    ["nextLink"] = $"{ArmBase}{path}?api-version=2025-09-01-preview&page=2"
                }.ToJsonString());

            if (path.EndsWith("/alertRules") && url.Contains("page=2"))
            {
                if (attempts.AddOrUpdate("src-rules-p2", 1, (_, v) => v + 1) == 1) return TooMany(0);
                return JsonResp(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray(ArmRule("r-bad", "Rule Bad", "AuditLogs | take 1")) }.ToJsonString());
            }

            if (path.EndsWith("/dataConnectors"))
                return JsonResp(HttpStatusCode.Forbidden, """{"error":{"code":"AuthorizationFailed","message":"Denied"}}""");

            if (path.EndsWith("/watchlists"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(new JsonObject
                    {
                        ["name"] = "vip",
                        ["properties"] = new JsonObject { ["watchlistAlias"] = "vip", ["displayName"] = "VIP", ["itemsSearchKey"] = "Upn", ["provisioningState"] = "Succeeded" }
                    })
                }.ToJsonString());

            if (path.EndsWith("/watchlists/vip/watchlistItems"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(new JsonObject { ["name"] = "i1", ["properties"] = new JsonObject { ["itemsKeyValue"] = new JsonObject { ["Upn"] = "ceo@contoso.com" } } })
                }.ToJsonString());

            return JsonResp(HttpStatusCode.OK, """{"value":[]}""");
        });

        byte[] zip;
        BackupManifest manifest;
        using (var srcHttp = new HttpClient(srcHandler))
        using (var srcClient = new SentinelRestClient(CreateTarget("ws-src"), new StaticAccessTokenProvider("tok"), srcHttp, FastOptions()))
        {
            (zip, manifest) = await BackupService.CreateAsync(srcClient, "test");
        }

        Assert.Equal(2, manifest.Counts[RawResourceKinds.AlertRules]);
        Assert.Equal(1, manifest.Counts["watchlistItems"]);
        Assert.Contains(manifest.Warnings, w => w.StartsWith("dataConnectors:", StringComparison.Ordinal));
        Assert.Equal(2, attempts["src-rules-p2"]);

        // Restore into target workspace: dry-run issues ZERO writes and predicts exact items; live restore handles partial PUT failure + watchlist LRO polling
        var dstWrites = new ConcurrentBag<(HttpMethod Method, string Path, string? Body)>();
        var wlPolls = 0;
        var dstHandler = new RecordingHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method != HttpMethod.Get) dstWrites.Add((req.Method, path, body));

            if (req.Method == HttpMethod.Get && path.EndsWith("/watchlists/vip"))
            {
                if (dstWrites.All(w => !w.Path.EndsWith("/watchlists/vip"))) return new HttpResponseMessage(HttpStatusCode.NotFound);
                wlPolls++;
                var state = wlPolls >= 2 ? "Succeeded" : "InProgress";
                return JsonResp(HttpStatusCode.OK, $"{{\"name\":\"vip\",\"properties\":{{\"provisioningState\":\"{state}\"}}}}");
            }
            if (req.Method == HttpMethod.Get) return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            if (req.Method == HttpMethod.Put && path.EndsWith("/alertRules/r-bad"))
                return JsonResp(HttpStatusCode.BadRequest, """{"error":{"message":"Invalid rule payload"}}""");

            if (req.Method == HttpMethod.Put && path.EndsWith("/watchlists/vip"))
                return JsonResp(HttpStatusCode.OK, """{"name":"vip","properties":{"provisioningState":"InProgress"}}""");

            if (req.Method == HttpMethod.Put && path.EndsWith("/alertRules/r-ok"))
            {
                if (attempts.AddOrUpdate("dst-put-ok", 1, (_, v) => v + 1) == 1) return TooMany(0);
                return JsonResp(HttpStatusCode.OK, """{"name":"r-ok"}""");
            }

            return JsonResp(HttpStatusCode.OK, "{}");
        });

        using var dstHttp = new HttpClient(dstHandler);
        using var dstClient = new SentinelRestClient(CreateTarget("ws-dst"), new StaticAccessTokenProvider("tok"), dstHttp, FastOptions());

        // Dry run: zero writes, predicts both alert rules + watchlist
        var dry = await BackupService.RestoreAsync(zip, dstClient, new() { DryRun = true, DisableRules = true });
        Assert.Empty(dstWrites);
        Assert.Equal(2, dry.Count(r => r.ResourceType == RawResourceKinds.AlertRules && r.Action == "WouldCreate"));
        Assert.Single(dry, r => r.ResourceType == "Watchlist" && r.Action.StartsWith("WouldCreate"));

        // Live restore: partial failure on r-bad does NOT block r-ok or watchlist
        var live = await BackupService.RestoreAsync(zip, dstClient, new() { DisableRules = true });
        Assert.True(live.Single(r => r.ResourceId == "r-ok").Succeeded);
        Assert.False(live.Single(r => r.ResourceId == "r-bad").Succeeded);
        Assert.True(live.Single(r => r.ResourceType == "Watchlist").Succeeded);
        Assert.Equal(2, wlPolls);
        // DisableRules applied on PUT body of r-ok
        var okPutBody = dstWrites.First(w => w.Path.EndsWith("/alertRules/r-ok")).Body!;
        Assert.False(JsonNode.Parse(okPutBody)!["properties"]!["enabled"]!.GetValue<bool>());
    }

    // ---------- 4. Operations: Drift + Attribution & BulkRuleEditor over HTTP ----------
    [Fact]
    public async Task DriftAndBulkRuleEditor_EndToEnd_DryRunIsReadOnly_RawPutPreservesUnmodelledFieldsAndHandlesPartialFailures()
    {
        const string r1Id = "11111111-0000-0000-0000-000000000001";
        const string r2Id = "11111111-0000-0000-0000-000000000002";
        var writes = new ConcurrentBag<(HttpMethod Method, string Path, string? Body)>();
        var attempts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        var unmodelled = new JsonObject
        {
            ["sentinelEntitiesMappings"] = new JsonArray(new JsonObject { ["columnName"] = "Account", ["entityType"] = "Account" }),
            ["customUnmodelledFlag"] = "keep-me"
        };

        var handler = new RecordingHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method != HttpMethod.Get && req.RequestUri.Host == "management.azure.com")
                writes.Add((req.Method, path, body));

            if (req.Method == HttpMethod.Get && path.EndsWith("/alertRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmRule(r1Id, "Rule One", "SigninLogs | take 1; // note", severity: "Medium", etag: "\"e-1\"", extraProps: unmodelled),
                        ArmRule(r2Id, "Rule Two", "AuditLogs | take 1", severity: "Medium", etag: "\"e-2\""))
                }.ToJsonString());

            if (req.Method == HttpMethod.Get && path.EndsWith($"/alertRules/{r1Id}"))
                return JsonResp(HttpStatusCode.OK, ArmRule(r1Id, "Rule One", "SigninLogs | take 1; // note", severity: "Medium", etag: "\"e-1\"", extraProps: unmodelled).ToJsonString());

            if (req.Method == HttpMethod.Get && path.EndsWith($"/alertRules/{r2Id}"))
                return JsonResp(HttpStatusCode.OK, ArmRule(r2Id, "Rule Two", "AuditLogs | take 1", severity: "Medium", etag: "\"e-2\"").ToJsonString());

            if (req.Method == HttpMethod.Put && path.EndsWith($"/alertRules/{r1Id}"))
            {
                if (attempts.AddOrUpdate("bulk-r1", 1, (_, v) => v + 1) == 1) return TooMany(0);
                return JsonResp(HttpStatusCode.OK, body!);
            }

            if (req.Method == HttpMethod.Put && path.EndsWith($"/alertRules/{r2Id}"))
                return JsonResp(HttpStatusCode.Conflict, """{"error":{"code":"Conflict","message":"ETag mismatch"}}""");

            if (req.RequestUri.Host == "api.loganalytics.io" && path.EndsWith("/query"))
                return JsonResp(HttpStatusCode.OK, LaTableJson(["Leaf", "Caller", "OperationNameValue", "TimeGenerated"], [r1Id, "alice@contoso.com", "MICROSOFT.SECURITYINSIGHTS/ALERTRULES/WRITE", "2026-12-05T01:00:00Z"]));

            return JsonResp(HttpStatusCode.OK, """{"value":[]}""");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        // Drift + attribution: zero ARM writes, attributes portal change to alice@contoso.com
        var bundle = new DroverBundle
        {
            Name = "b",
            AnalyticRules = [new() { Id = r1Id, DisplayName = "Rule One", Description = "desc", Severity = "High", Query = "SigninLogs | take 1; // note", Tactics = ["InitialAccess"] }]
        };
        var drift = await DriftService.DetectAsync(bundle, client, new() { Attribute = true });
        Assert.Empty(writes);
        var item = Assert.Single(drift.Items, i => i.ResourceId == r1Id);
        Assert.Equal(DriftKind.Modified, item.Kind);
        Assert.Contains("alice@contoso.com", item.Detail);

        // BulkRuleEditor: dry-run issues ZERO writes; live preserves unmodelled fields + etag, trims trailing '; // note', handles partial 409
        var liveRules = await client.ListAnalyticRulesAsync();
        var edit = new RuleEdit { Severity = "High", QueryAppend = "| where ResultType != 0" };
        var dryRes = await BulkRuleEditor.ApplyAsync(client, liveRules, edit, dryRun: true);
        Assert.Empty(writes);
        Assert.All(dryRes, r => Assert.Equal("WouldUpdate", r.Action));

        var liveRes = await BulkRuleEditor.ApplyAsync(client, liveRules, edit, dryRun: false);
        Assert.True(liveRes.Single(r => r.ResourceId == r1Id).Succeeded);
        Assert.False(liveRes.Single(r => r.ResourceId == r2Id).Succeeded);
        Assert.Contains("409", liveRes.Single(r => r.ResourceId == r2Id).Message);

        var r1Put = JsonNode.Parse(writes.First(w => w.Path.EndsWith($"/alertRules/{r1Id}")).Body!)!.AsObject();
        Assert.Equal("\"e-1\"", r1Put["etag"]!.GetValue<string>());
        Assert.Equal("keep-me", r1Put["properties"]!["customUnmodelledFlag"]!.GetValue<string>());
        Assert.Null(r1Put["properties"]!["lastModifiedUtc"]);
        Assert.Equal("SigninLogs | take 1\n| where ResultType != 0", r1Put["properties"]!["query"]!.GetValue<string>());
    }

    // ---------- 5. Content Quality: Template Upgrade + Doctor + Backtest over HTTP ----------
    [Fact]
    public async Task ContentQuality_TemplateUpgrade_Doctor_AndBacktest_EndToEndOverHttp()
    {
        var attempts = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        const string pbMissing = $"/subscriptions/{Sub}/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-403";
        const string pbFrench = $"/subscriptions/{Sub}/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-fr";

        var handler = new RecordingHandler((req, body) =>
        {
            var url = req.RequestUri!.ToString();
            var path = req.RequestUri.AbsolutePath;

            if (path.EndsWith("/alertRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmRule("r-broken", "Broken Up", "IdentityInfo | where AccountUpn == 'a'", template: "tpl-broken", tplVer: "1.0.0"),
                        ArmRule("r-clean", "Clean Up", "IdentityInfo | where AccountUpn == 'b'\n| where AccountUpn !startswith 'svc-'; // SOC", template: "tpl-clean", tplVer: "1.0.0"))
                }.ToJsonString());

            if (path.EndsWith("/contentTemplates"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmTemplate("tpl-broken", "2.0.0", "IdentityInfo | where AccountUPN == 'a'"),
                        ArmTemplate("tpl-clean", "2.0.0", "IdentityInfo | where AccountUpn == 'b'"))
                }.ToJsonString());

            if (path.EndsWith("/tables"))
                return JsonResp(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray(ArmTable("IdentityInfo", "Analytics", "", "AccountUpn")) }.ToJsonString());

            if (path.EndsWith("/savedSearches"))
                return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            if (path.EndsWith("/automationRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(new JsonObject
                    {
                        ["name"] = "ar-1",
                        ["properties"] = new JsonObject
                        {
                            ["displayName"] = "Run Playbooks",
                            ["order"] = 1,
                            ["triggeringLogic"] = new JsonObject { ["isEnabled"] = true, ["triggersOn"] = "Incidents", ["triggersWhen"] = "Created" },
                            ["actions"] = new JsonArray(
                                new JsonObject { ["order"] = 1, ["actionType"] = "RunPlaybook", ["actionConfiguration"] = new JsonObject { ["logicAppResourceId"] = pbMissing } },
                                new JsonObject { ["order"] = 2, ["actionType"] = "RunPlaybook", ["actionConfiguration"] = new JsonObject { ["logicAppResourceId"] = pbFrench } })
                        }
                    })
                }.ToJsonString());

            if (path.EndsWith("/actions"))
                return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            if (path == pbMissing)
                return JsonResp(HttpStatusCode.Forbidden, """{"error":{"code":"AuthorizationFailed","message":"No reader access"}}""");

            if (path == pbFrench)
                return JsonResp(HttpStatusCode.OK, """{"properties":{"state":"Enabled","definition":{"triggers":{"Incident_dans_Microsoft_Sentinel":{"inputs":{"host":{"connection":{"name":"azuresentinel"}}}}}}}}""");

            if (path.EndsWith("/roleAssignments"))
                return JsonResp(HttpStatusCode.OK, """{"value":[]}""");

            if (req.RequestUri.Host == "api.loganalytics.io" && path.EndsWith("/query"))
            {
                var kql = JsonNode.Parse(body!)!["query"]!.GetValue<string>();
                if (kql.Contains("_DroverTable"))
                {
                    if (attempts.AddOrUpdate("bt-fresh", 1, (_, v) => v + 1) == 1) return TooMany(0);
                    return JsonResp(HttpStatusCode.OK, LaTableJson(["_DroverTable"], ["IdentityInfo"]));
                }
                if (kql.Contains("AccountUpn == 'a'"))
                    return JsonResp(HttpStatusCode.BadRequest, """{"error":{"innererror":{"message":"Query execution timeout"}}}""");
                return JsonResp(HttpStatusCode.OK, LaTableJson(["Count"], [1]));
            }

            return JsonResp(HttpStatusCode.OK, """{"value":[]}""");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        // Template upgrade: schema gate catches AccountUPN case bug; token-based overlay avoids false conflict on '; // SOC'
        var overlays = new RuleOverlayFile { Rules = { ["tpl-clean"] = new() { QueryAppend = "| where AccountUpn !startswith 'svc-'" } } };
        var plan = await TemplateUpgradeService.PlanAsync(client, null, new() { Overlays = overlays, Gate = true });
        Assert.True(plan.Single(p => p.Live.DisplayName == "Broken Up").GateFailed);
        var clean = plan.Single(p => p.Live.DisplayName == "Clean Up");
        Assert.False(clean.GateFailed);
        Assert.False(clean.QueryConflict);

        // Doctor: 403 on pbMissing becomes DR-DOC-010 finding; pbFrench gets DR-DOC-012 + DR-DOC-014
        var doctorFindings = await DoctorService.CheckUnifiedAsync(client);
        Assert.Contains(doctorFindings, f => f.Code == "DR-DOC-010" && f.Subject == "pb-403");
        Assert.Contains(doctorFindings, f => f.Code == "DR-DOC-012" && f.Subject == "pb-fr");
        Assert.Contains(doctorFindings, f => f.Code == "DR-DOC-014" && f.Subject == "rg-pb");

        // Backtest: 429 retried on freshness; partial query error on r-broken does NOT prevent r-clean from completing
        var rules = await client.ListAnalyticRulesAsync();
        var bt = await BacktestService.RunAsync(client, rules, new() { Days = 1, MaxAlertsPerDay = 100, MaxWindowsPerRule = 4 }, DateTimeOffset.Parse("2026-12-05T00:00:00Z"));
        Assert.Equal(2, attempts["bt-fresh"]);
        Assert.Equal(BacktestService.VerdictError, bt.Single(r => r.DisplayName == "Broken Up").Verdict);
        Assert.Equal(BacktestService.VerdictOk, bt.Single(r => r.DisplayName == "Clean Up").Verdict);
    }

    // ---------- 6. Plan/Deploy dry-run accuracy, partial failure state safety, and SSRF nextLink rejection ----------
    [Fact]
    public async Task PlanAndDeploy_EndToEnd_DryRunAccuracy_PartialFailureKeepsStateClean_AndRejectsUntrustedNextLink()
    {
        const string sameId = "22222222-0000-0000-0000-000000000001";
        const string okId = "22222222-0000-0000-0000-000000000002";
        const string failId = "22222222-0000-0000-0000-000000000003";
        var armWrites = new ConcurrentBag<(HttpMethod Method, string Path)>();
        var handler = new RecordingHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method != HttpMethod.Get) armWrites.Add((req.Method, path));

            if (req.Method == HttpMethod.Get && path.EndsWith("/alertRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(ArmRule(sameId, "Unchanged Rule", "SigninLogs | take 1", enabled: true, severity: "Medium"))
                }.ToJsonString());

            if (req.Method == HttpMethod.Get && (path.EndsWith($"/alertRules/{okId}") || path.EndsWith($"/alertRules/{failId}")))
                return new HttpResponseMessage(HttpStatusCode.NotFound);

            if (req.Method == HttpMethod.Put && path.EndsWith($"/alertRules/{failId}"))
                return JsonResp(HttpStatusCode.BadRequest, """{"error":{"message":"Bad query"}}""");

            if (req.Method == HttpMethod.Put)
                return JsonResp(HttpStatusCode.OK, body!);

            return JsonResp(HttpStatusCode.OK, """{"value":[]}""");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        var bundle = new DroverBundle
        {
            Name = "contract",
            AnalyticRules =
            [
                new() { Id = sameId, DisplayName = "Unchanged Rule", Query = "SigninLogs | take 1", Enabled = true, Severity = "Medium", Description = "desc", Tactics = ["InitialAccess"] },
                new() { Id = okId, DisplayName = "New OK", Query = "AuditLogs | take 1", Enabled = true, Severity = "High" },
                new() { Id = failId, DisplayName = "New Fail", Query = "SecurityEvent | take 1", Enabled = true, Severity = "Low" }
            ]
        };

        var orch = new BundleOrchestrator();
        var plan = await orch.BuildPlanAsync(bundle, client);
        Assert.Equal(PlanOperation.Unchanged, plan.Items.Single(i => i.ResourceId == sameId).Operation);
        Assert.Equal(PlanOperation.Create, plan.Items.Single(i => i.ResourceId == okId).Operation);
        Assert.Equal(PlanOperation.Create, plan.Items.Single(i => i.ResourceId == failId).Operation);
        Assert.Equal(2, plan.TotalChangeCount);

        var dir = Directory.CreateTempSubdirectory("drover-contract-state").FullName;
        try
        {
            var statePath = Path.Combine(dir, "state.json");

            // Dry-run deploy: ZERO HTTP writes, skips unchanged, predicts 2 upserts
            var dry = await orch.DeployBundleAsync(bundle, client, new DeployOptions { DryRun = true, Force = false, StatePath = statePath });
            Assert.Empty(armWrites);
            Assert.False(File.Exists(statePath));
            Assert.Equal("Skipped", dry.Results.Single(r => r.ResourceId == sameId).Action);
            Assert.Equal("WouldUpsert", dry.Results.Single(r => r.ResourceId == okId).Action);
            Assert.Equal("WouldUpsert", dry.Results.Single(r => r.ResourceId == failId).Action);

            // Live deploy: okId succeeds, failId fails -> state tracks sameId and okId, NOT failed failId!
            var live = await orch.DeployBundleAsync(bundle, client, new DeployOptions { DryRun = false, Force = false, StatePath = statePath });
            Assert.False(live.AllSucceeded);
            Assert.True(live.Results.Single(r => r.ResourceId == okId).Succeeded);
            Assert.False(live.Results.Single(r => r.ResourceId == failId).Succeeded);
            Assert.DoesNotContain(armWrites, w => w.Path.EndsWith($"/{sameId}"));

            var savedState = ReconciliationEngine.LoadState(statePath)!;
            Assert.Contains(savedState.Resources, r => r.ResourceId == okId);
            Assert.DoesNotContain(savedState.Resources, r => r.ResourceId == failId);
        }
        finally { Directory.Delete(dir, true); }

        // SSRF guard: untrusted nextLink host is refused during pagination
        var ssrfHandler = new RecordingHandler((_, _) => JsonResp(HttpStatusCode.OK, """{"value":[],"nextLink":"https://evil.example.com/steal-token"}"""));
        using var ssrfHttp = new HttpClient(ssrfHandler);
        using var ssrfClient = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), ssrfHttp, FastOptions());
        var ssrfEx = await Assert.ThrowsAsync<InvalidOperationException>(() => ssrfClient.ListTablesAsync());
        Assert.Contains("untrusted nextLink", ssrfEx.Message);
    }

    // ---------- 7. TableMigration, DependencyIndex & UpstreamContentChecker over HTTP (401 refresh on LA, paged workflows, wildcard tables) ----------
    [Fact]
    public async Task TableMigration_DependencyIndex_AndUpstreamWildcard_EndToEndOverHttp()
    {
        var laInvalidations = 0;
        var laTokens = 0;
        var laAttempts = 0;

        var handler = new RecordingHandler((req, _) =>
        {
            var url = req.RequestUri!.ToString();
            var path = req.RequestUri.AbsolutePath;

            if (path.EndsWith("/tables"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmTable("Custom_CL", "Analytics", "Classic", "actor_s"),
                        ArmTable("SigninLogs", "Analytics", "", "UserPrincipalName"))
                }.ToJsonString());

            if (path.EndsWith("/alertRules"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(
                        ArmRule("r-wc", "Wildcard Custom", "union Custom* | take 1"),
                        ArmRule("r-cl", "Classic Reader", "Custom_CL | where actor_s == 'x'"))
                }.ToJsonString());

            if (path.EndsWith("/workflows") && !url.Contains("page=2"))
                return JsonResp(HttpStatusCode.OK, new JsonObject
                {
                    ["value"] = new JsonArray(new JsonObject { ["id"] = $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.Logic/workflows/wf-1", ["name"] = "wf-1", ["properties"] = new JsonObject { ["definition"] = new JsonObject() } }),
                    ["nextLink"] = $"{ArmBase}{path}?api-version=2019-05-01&page=2"
                }.ToJsonString());

            if (path.EndsWith("/workflows") && url.Contains("page=2"))
            {
                var wfJson = """{"id":"__ID__","name":"wf-2","properties":{"definition":{"actions":{"Post":{"inputs":{"headers":{"Log-Type":"Custom"},"host":{"connection":{"name":"azureloganalyticsdatacollector"}}}}}}}}"""
                    .Replace("__ID__", $"/subscriptions/{Sub}/resourceGroups/{Rg}/providers/Microsoft.Logic/workflows/wf-2");
                return JsonResp(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray(JsonNode.Parse(wfJson)!) }.ToJsonString());
            }

            if (req.RequestUri.Host == "api.loganalytics.io" && path.EndsWith("/query"))
            {
                laAttempts++;
                if (laAttempts == 1) return new HttpResponseMessage(HttpStatusCode.Unauthorized);
                Assert.Equal("la-tok-2", req.Headers.Authorization?.Parameter);
                return JsonResp(HttpStatusCode.OK, LaTableJson(["DataType", "Mb", "Last"], ["Custom_CL", 300, "2026-12-05T00:00:00Z"]));
            }

            return JsonResp(HttpStatusCode.OK, """{"value":[]}""");
        });

        var tokenProvider = new RefreshableScopedTokenProvider(
            scope => scope.Contains("loganalytics") ? $"la-tok-{++laTokens}" : "arm-tok",
            scope => { if (scope.Contains("loganalytics")) laInvalidations++; });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), tokenProvider, http, FastOptions());

        // DependencyIndex: refreshes Log Analytics token on 401 without touching ARM token
        var usage = await DependencyIndex.BuildAsync(client, usageDays: 30);
        Assert.Equal(1, laInvalidations);
        Assert.Equal(2, laTokens);
        var customUsage = usage.Single(u => u.Table == "Custom_CL");
        Assert.True(customUsage.LegacyIngestion);
        Assert.Equal(10, customUsage.MbPerDay);

        // TableMigrationService: detects Classic _CL table + paged Logic App workflow posting to Data Collector API
        var migFindings = await TableMigrationService.ScanWorkspaceAsync(client, TableMigrationService.LoadBuiltInCatalog());
        Assert.Contains(migFindings, f => f.LegacyTable == "Custom_CL" && f.Kind == "legacy-ingestion");
        var pbFindings = await TableMigrationService.ScanPlaybooksAsync(client, [$"/subscriptions/{Sub}/resourceGroups/{Rg}"]);
        var wf = Assert.Single(pbFindings);
        Assert.Equal("wf-2", wf.Name);
        Assert.Equal(["Custom"], wf.LogTypes);

        // UpstreamContentChecker: wildcard union Custom* matches Custom_CL in exported schema (no false DR-UP-001)
        var schema = await client.ExportWorkspaceSchemaAsync();
        var rules = await client.ListAnalyticRulesAsync();
        var wcVerdict = UpstreamContentChecker.Check(rules, schema, new() { StrictTables = true }).Single(v => v.DisplayName == "Wildcard Custom");
        Assert.DoesNotContain(wcVerdict.Issues, i => i.Code == "DR-UP-001");
    }

    // ---------- helpers ----------
    private sealed class RefreshableScopedTokenProvider(Func<string, string> issue, Action<string> onInvalidate) : IAccessTokenProvider
    {
        public Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default) => Task.FromResult(issue(scope));
        public void InvalidateToken(string scope) => onInvalidate(scope);
    }
    private sealed class ScopedTokenProvider(Func<string, string> issue) : IAccessTokenProvider
    {
        public Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default) => Task.FromResult(issue(scope));
        public void InvalidateToken(string scope) { }
    }

    private sealed class RecordingHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
