using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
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
