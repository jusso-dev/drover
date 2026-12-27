using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class TransportAndWatchlistTests
{
    private static SentinelWorkspaceTarget CreateTarget() => new()
    {
        SubscriptionId = "00000000-0000-0000-0000-000000000001",
        ResourceGroupName = "rg-test",
        WorkspaceName = "ws-test",
        WorkspaceId = "11111111-1111-1111-1111-111111111111",
        Location = "australiaeast"
    };

    private static SentinelClientOptions FastOptions() => new()
    {
        MaxRetries = 3,
        BaseRetryDelay = TimeSpan.FromMilliseconds(5),
        MaxRetryDelay = TimeSpan.FromMilliseconds(50),
        LroPollInterval = TimeSpan.FromMilliseconds(5),
        LroTimeout = TimeSpan.FromSeconds(5),
        ArmWriteRequestsPerMinute = 0,
        ThreatIntelRequestsPerMinute = 0
    };

    [Fact]
    public async Task RetriesOn408AndHttpDateRetryAfterAndSingle401TokenRefresh()
    {
        var attempt = 0;
        var invalidations = 0;
        var tokensIssued = 0;

        var tokenProvider = new RefreshableTestTokenProvider(
            () => $"token-{++tokensIssued}",
            () => invalidations++);

        var handler = new DelegateHandler((req, _) =>
        {
            attempt++;
            if (attempt == 1)
            {
                return new HttpResponseMessage(HttpStatusCode.RequestTimeout);
            }
            if (attempt == 2)
            {
                var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                r.Headers.RetryAfter = new RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddMilliseconds(10));
                return r;
            }
            if (attempt == 3)
            {
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }

            Assert.Equal("token-2", req.Headers.Authorization?.Parameter);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"value\":[]}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), tokenProvider, http, FastOptions());

        var rules = await client.ListAnalyticRulesAsync();
        Assert.Empty(rules);
        Assert.Equal(4, attempt);
        Assert.Equal(1, invalidations);
        Assert.Equal(2, tokensIssued);
    }

    [Fact]
    public async Task Polls202AcceptedAzureAsyncOperationUntilSucceeded()
    {
        var pollCount = 0;
        var handler = new DelegateHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Get && req.RequestUri!.AbsolutePath.EndsWith("/alertRules/rule-1"))
            {
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            }

            if (req.Method == HttpMethod.Put)
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Accepted)
                {
                    Content = new StringContent("{\"status\":\"InProgress\"}", Encoding.UTF8, "application/json")
                };
                resp.Headers.Add("Azure-AsyncOperation", "https://management.azure.com/operations/lro-123");
                return resp;
            }

            if (req.RequestUri!.AbsolutePath == "/operations/lro-123")
            {
                pollCount++;
                var status = pollCount >= 2 ? "Succeeded" : "InProgress";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{{\"status\":\"{status}\"}}", Encoding.UTF8, "application/json")
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        await client.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition
        {
            Id = "rule-1",
            DisplayName = "LRO Test Rule",
            Query = "SecurityEvent | take 1"
        });

        Assert.Equal(2, pollCount);
    }

    [Fact]
    public async Task SlidingWindowRateLimiterEnforcesConfiguredRate()
    {
        using var limiter = new SlidingWindowRateLimiter(2, TimeSpan.FromMilliseconds(80));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        await limiter.WaitAsync();
        await limiter.WaitAsync();
        await limiter.WaitAsync(); // must wait for window to slide
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds >= 60, $"Expected rate limiter delay >= 60ms, got {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void WatchlistPayloadSerializesRfc4180CsvIntoRawContent()
    {
        var wl = new WatchlistDefinition
        {
            Alias = "VipUsers",
            DisplayName = "VIP Users",
            ItemsSearchKey = "UserPrincipalName",
            Items =
            [
                new Dictionary<string, object?> { ["UserPrincipalName"] = "alice@contoso.com", ["Notes"] = "VP, \"Security\"" },
                new Dictionary<string, object?> { ["UserPrincipalName"] = "bob@contoso.com", ["Notes"] = "CISO" }
            ]
        };

        var payload = SentinelPayloadBuilder.BuildWatchlistPayload(wl, includeRawContent: true);
        var props = payload["properties"] as JsonObject;
        Assert.NotNull(props);
        Assert.Equal("Local", props!["sourceType"]?.GetValue<string>());
        Assert.Equal("text/csv", props["contentType"]?.GetValue<string>());
        Assert.Equal(0, props["numberOfLinesToSkip"]?.GetValue<int>());
        var raw = props["rawContent"]?.GetValue<string>() ?? string.Empty;
        Assert.Contains("UserPrincipalName,Notes", raw);
        Assert.Contains("alice@contoso.com,\"VP, \"\"Security\"\"\"", raw);
    }

    [Fact]
    public async Task WatchlistCreateUsesRawContentAndPollsProvisioningState()
    {
        var putCalls = 0;
        var pollCalls = 0;
        string? capturedRawContent = null;

        var handler = new DelegateHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Get && path.EndsWith("/watchlists/VipAccounts"))
            {
                if (putCalls == 0) return new HttpResponseMessage(HttpStatusCode.NotFound);
                pollCalls++;
                var state = pollCalls >= 2 ? "Succeeded" : "InProgress";
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{{\"name\":\"VipAccounts\",\"properties\":{{\"provisioningState\":\"{state}\"}}}}", Encoding.UTF8, "application/json")
                };
            }

            if (req.Method == HttpMethod.Put && path.EndsWith("/watchlists/VipAccounts"))
            {
                putCalls++;
                var parsed = JsonNode.Parse(body!) as JsonObject;
                capturedRawContent = (parsed?["properties"] as JsonObject)?["rawContent"]?.GetValue<string>();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"name\":\"VipAccounts\",\"properties\":{\"provisioningState\":\"InProgress\"}}", Encoding.UTF8, "application/json")
                };
            }

            throw new InvalidOperationException($"Unexpected call: {req.Method} {path}");
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        await client.UpsertWatchlistAsync(new WatchlistDefinition
        {
            Alias = "VipAccounts",
            DisplayName = "VIP Accounts",
            ItemsSearchKey = "UPN",
            Items =
            [
                new Dictionary<string, object?> { ["UPN"] = "ceo@contoso.com", ["Tier"] = "0" },
                new Dictionary<string, object?> { ["UPN"] = "cfo@contoso.com", ["Tier"] = "0" }
            ]
        });

        Assert.Equal(1, putCalls); // Single ARM PUT with rawContent, zero per-row PUTs!
        Assert.Equal(2, pollCalls);
        Assert.Contains("ceo@contoso.com,0", capturedRawContent);
    }

    [Fact]
    public async Task WatchlistUpdateComputesKeyBasedDeltaPutAndDelete()
    {
        var itemPuts = new List<string>();
        var itemDeletes = new List<string>();

        var handler = new DelegateHandler((req, body) =>
        {
            var path = req.RequestUri!.AbsolutePath;
            if (req.Method == HttpMethod.Get && path.EndsWith("/watchlists/VipAccounts"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {
                          "name": "VipAccounts",
                          "etag": "\"etag-1\"",
                          "properties": {
                            "watchlistAlias": "VipAccounts",
                            "itemsSearchKey": "UPN",
                            "provisioningState": "Succeeded"
                          }
                        }
                        """, Encoding.UTF8, "application/json")
                };
            }

            if (req.Method == HttpMethod.Put && path.EndsWith("/watchlists/VipAccounts"))
            {
                var doc = JsonNode.Parse(body!) as JsonObject;
                Assert.Equal("\"etag-1\"", doc?["etag"]?.GetValue<string>());
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("{\"properties\":{\"provisioningState\":\"Succeeded\"}}", Encoding.UTF8, "application/json")
                };
            }

            if (req.Method == HttpMethod.Get && path.EndsWith("/watchlistItems"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""
                        {
                          "value": [
                            { "name": "item-keep", "properties": { "itemsKeyValue": { "UPN": "keep@contoso.com", "Tier": "1" } } },
                            { "name": "item-modify", "properties": { "itemsKeyValue": { "UPN": "mod@contoso.com", "Tier": "2" } } },
                            { "name": "item-remove", "properties": { "itemsKeyValue": { "UPN": "old@contoso.com", "Tier": "3" } } }
                          ]
                        }
                        """, Encoding.UTF8, "application/json")
                };
            }

            if (req.Method == HttpMethod.Put && path.Contains("/watchlistItems/"))
            {
                itemPuts.Add(path.Split('/')[^1]);
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            }

            if (req.Method == HttpMethod.Delete && path.Contains("/watchlistItems/"))
            {
                itemDeletes.Add(path.Split('/')[^1]);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });

        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());

        await client.UpsertWatchlistAsync(new WatchlistDefinition
        {
            Alias = "VipAccounts",
            DisplayName = "VIP Accounts",
            ItemsSearchKey = "UPN",
            Items =
            [
                new Dictionary<string, object?> { ["UPN"] = "keep@contoso.com", ["Tier"] = "1" }, // unchanged -> skip
                new Dictionary<string, object?> { ["UPN"] = "mod@contoso.com", ["Tier"] = "0" },  // modified -> PUT item-modify
                new Dictionary<string, object?> { ["UPN"] = "new@contoso.com", ["Tier"] = "1" }   // added -> PUT new
            ]
        });

        Assert.Equal(2, itemPuts.Count);
        Assert.Contains("item-modify", itemPuts);
        Assert.Single(itemDeletes);
        Assert.Equal("item-remove", itemDeletes[0]);
    }

    /// <summary>The same cases run against the PowerShell module.</summary>
    [Fact]
    public void WatchlistRows_PairOneToOneEvenWhenSearchKeysRepeat()
    {
        var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "watchlist-rows.json"));
        static SentinelRestClient.WatchlistRow Row(string? id, JsonNode row) => new(id,
            row.AsObject().First(kv => kv.Key.Equals("User", StringComparison.OrdinalIgnoreCase)).Value!.ToString(),
            string.Join('|', row.AsObject().OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).Select(kv => $"{kv.Key.ToLowerInvariant()}={kv.Value}")));
        foreach (var c in JsonNode.Parse(File.ReadAllText(path))!.AsArray())
        {
            var live = c!["live"]!.AsObject().Select(kv => Row(kv.Key, kv.Value!)).ToList();
            var (puts, deletes) = SentinelRestClient.PlanWatchlistRows("Vip", [.. c["desired"]!.AsArray().Select(r => Row(null, r!))], live);
            var name = c["name"]!.ToString();
            Assert.Equal((name, string.Join(',', c["puts"]!.AsArray().Select(p => $"{p![0]}:{p[1]}"))), (name, string.Join(',', puts.Select(p => $"{p.Index}:{(live.Any(l => l.Id == p.Id) ? p.Id : "new")}"))));
            Assert.Equal((name, string.Join(',', c["deletes"]!.AsArray())), (name, string.Join(',', deletes.Order())));
            Assert.Equal(puts.Count, puts.Select(p => p.Id).Distinct().Count());
        }
        Assert.Equal("81b23084-fddc-54fe-947a-f2b546cf8e36", SentinelRestClient.PlanWatchlistRows("Vip", [new(null, "a", "x")], []).Puts[0].Id);
    }

    [Fact]
    public async Task WatchlistPlan_CountsRowsToAddChangeAndDelete()
    {
        static Dictionary<string, object?> Row(string user, string ip) => new() { ["User"] = user, ["Ip"] = ip };
        static WatchlistDefinition Wl(string name, params Dictionary<string, object?>[] rows) => new() { Alias = "Vip", DisplayName = name, ItemsSearchKey = "User", Items = [.. rows] };
        var client = new InMemorySentinelClient("sub", "rg", "ws");
        await client.UpsertWatchlistAsync(Wl("VIP", Row("a", "1"), Row("b", "2"), Row("carol", "3")));
        async Task<PlanItem> Plan(WatchlistDefinition wl) => Assert.Single((await new BundleOrchestrator().BuildPlanAsync(new DroverBundle { Name = "b", Watchlists = [wl] }, client)).Items, i => i.ResourceType == "Watchlist");

        var changed = await Plan(Wl("VIP", Row("a", "1"), Row("b", "9"), Row("d", "4")));
        Assert.Equal((PlanOperation.Update, "Rows: 1 to add, 1 to change, 1 to delete"), (changed.Operation, changed.Reason));
        Assert.DoesNotContain("carol", JsonSerializer.Serialize(changed));
        var same = new[] { Row("a", "1"), Row("b", "2"), Row("carol", "3") };
        Assert.Equal(PlanOperation.Unchanged, (await Plan(Wl("VIP", same))).Operation);
        Assert.Equal("Changed: displayName", (await Plan(Wl("Renamed", same))).Reason);
    }

    [Fact]
    public async Task WatchlistWithoutRows_UpdatesSettingsAndLeavesLiveRowsAlone()
    {
        var calls = new List<string>();
        var handler = new DelegateHandler((req, _) =>
        {
            calls.Add(req.Method.Method);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"properties":{"itemsSearchKey":"UPN","provisioningState":"Succeeded"},"value":[{"name":"i1","properties":{"itemsKeyValue":{"UPN":"a"}}}]}""", Encoding.UTF8, "application/json") };
        });
        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());
        await client.UpsertWatchlistAsync(new WatchlistDefinition { Alias = "Vip", DisplayName = "New name", ItemsSearchKey = "UPN" });
        Assert.Equal(["GET", "PUT"], calls);
    }

    [Fact]
    public async Task RetriesOnMsRetryAfterHeadersAndBoundsConsecutive401DuringLroPolling()
    {
        // 1. ResolveRetryDelay parses x-ms-retry-after-ms and retry-after-ms and clamps to maxDelay
        using (var r1 = new HttpResponseMessage(HttpStatusCode.TooManyRequests))
        {
            r1.Headers.Add("x-ms-retry-after-ms", "25");
            Assert.Equal(TimeSpan.FromMilliseconds(25), SentinelRestClient.ResolveRetryDelay(r1.Headers, TimeSpan.FromSeconds(5)));
        }
        using (var r2 = new HttpResponseMessage(HttpStatusCode.TooManyRequests))
        {
            r2.Headers.Add("retry-after-ms", "999999");
            Assert.Equal(TimeSpan.FromSeconds(5), SentinelRestClient.ResolveRetryDelay(r2.Headers, TimeSpan.FromSeconds(5)));
        }

        // 2. SentinelRestClient retries 429 with x-ms-retry-after-ms header
        var attempts = 0;
        var handler = new DelegateHandler((_, _) =>
        {
            attempts++;
            if (attempts == 1)
            {
                var throttled = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                throttled.Headers.Add("x-ms-retry-after-ms", "5");
                return throttled;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"value\":[]}", Encoding.UTF8, "application/json") };
        });
        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("tok"), http, FastOptions());
        Assert.Empty(await client.ListAnalyticRulesAsync());
        Assert.Equal(2, attempts);

        // 3. PollLroAsync must fail fast on repeated 401 instead of spinning until LroTimeout
        var pollCalls = 0;
        var lroHandler = new DelegateHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Get && req.RequestUri!.AbsolutePath.EndsWith("/alertRules/rule-401"))
                return new HttpResponseMessage(HttpStatusCode.NotFound);
            if (req.Method == HttpMethod.Put)
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("{\"status\":\"InProgress\"}") };
                resp.Headers.Add("Azure-AsyncOperation", "https://management.azure.com/operations/lro-401");
                return resp;
            }
            pollCalls++;
            return new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("{\"error\":{\"code\":\"ExpiredAuthenticationToken\",\"message\":\"Token expired\"}}") };
        });
        using var lroHttp = new HttpClient(lroHandler);
        using var lroClient = new SentinelRestClient(CreateTarget(), new StaticAccessTokenProvider("bad-tok"), lroHttp, FastOptions());
        var ex = await Assert.ThrowsAsync<SentinelApiException>(() => lroClient.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition { Id = "rule-401", DisplayName = "R", Query = "SecurityEvent | take 1" }));
        Assert.Equal(HttpStatusCode.Unauthorized, ex.StatusCode);
        Assert.Equal("ExpiredAuthenticationToken", ex.ErrorCode);
        Assert.Equal(2, pollCalls); // 1 initial 401 + 1 refresh retry, then fail fast!
    }

    [Fact]
    public void SentinelApiExceptionFormatsStructuredArmErrorsWithActionableHints()
    {
        var body = """{"error":{"code":"AuthorizationFailed","message":"The client does not have authorization to perform action.","details":[{"code":"MissingRole","message":"Need Sentinel Contributor"}]}}""";
        var ex = new SentinelApiException(HttpStatusCode.Forbidden, "PUT", "https://management.azure.com/test", body);
        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
        Assert.Equal("AuthorizationFailed", ex.ErrorCode);
        Assert.Contains("[AuthorizationFailed]", ex.Message);
        Assert.Contains("[MissingRole] Need Sentinel Contributor", ex.Message);
        Assert.Contains("--check-rbac", ex.Message);
        Assert.Equal(body, ex.ResponseBody);

        var ex429 = new SentinelApiException(HttpStatusCode.TooManyRequests, "POST", "https://management.azure.com/test", "{}");
        Assert.Contains("--concurrency", ex429.Message);
    }

    [Fact]
    public async Task TaxiiClientAndAzureBlobStoreRetryTransientThrottling()
    {
        // TAXII 429 + 503 retry
        var taxiiCalls = 0;
        var taxiiHandler = new DelegateHandler((_, _) =>
        {
            taxiiCalls++;
            if (taxiiCalls == 1)
            {
                var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                r.Headers.Add("retry-after-ms", "5");
                return r;
            }
            if (taxiiCalls == 2) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"more":false,"objects":[{"type":"indicator","id":"indicator--11111111-1111-1111-1111-111111111111","pattern":"[ipv4-addr:value = '198.51.100.1']"}]}""", Encoding.UTF8, "application/json")
            };
        });
        using var taxiiHttp = new HttpClient(taxiiHandler);
        using var taxii = new Drover.Core.Loaders.TaxiiClient(taxiiHttp, maxRetries: 3, baseRetryDelay: TimeSpan.FromMilliseconds(5));
        var inds = await taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example/collections/1" }, new Drover.Core.Loaders.ThreatIntelParseOptions());
        Assert.Single(inds);
        Assert.Equal(3, taxiiCalls);

        // AzureBlobStore 429 with x-ms-retry-after-ms retry
        var blobCalls = 0;
        var blobHandler = new DelegateHandler((_, _) =>
        {
            blobCalls++;
            if (blobCalls == 1)
            {
                var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                r.Headers.Add("x-ms-retry-after-ms", "5");
                return r;
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
        });
        using var blobHttp = new HttpClient(blobHandler);
        using var store = new AzureBlobStore(new Uri("https://acct.blob.core.windows.net/backups"), new StaticAccessTokenProvider("tok"), blobHttp);
        var data = await store.DownloadAsync("snap.zip");
        Assert.Equal([1, 2, 3], data);
        Assert.Equal(2, blobCalls);

        // CLI arg injection guard
        Assert.False(AzureIdentityTokenProvider.ContainsDisallowedCliChars("00000000-0000-0000-0000-000000000001"));
        Assert.True(AzureIdentityTokenProvider.ContainsDisallowedCliChars("sub & whoami"));
        Assert.True(AzureIdentityTokenProvider.ContainsDisallowedCliChars("sub\nid"));
    }

    private sealed class RefreshableTestTokenProvider(Func<string> getToken, Action onInvalidate) : IAccessTokenProvider
    {
        public Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default) =>
            Task.FromResult(getToken());

        public void InvalidateToken(string scope) => onInvalidate();
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
