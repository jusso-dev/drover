using System.Net;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class PartialAnswerTests
{
    private sealed class Stub(Func<HttpRequestMessage, string> body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body(request)) });
    }

    private static SentinelRestClient Client(Func<HttpRequestMessage, string> body) =>
        new(new() { SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws", WorkspaceId = "00000000-0000-0000-0000-000000000001" }, new StaticAccessTokenProvider("tok"), new HttpClient(new Stub(body)), maxRetries: 0);

    private const string TwoRows = """{"tables":[{"name":"PrimaryResult","columns":[{"name":"n","type":"long"}],"rows":[[1],[2]]}]""";
    private const string Partial = ""","error":{"code":"PartialError","message":"There were some errors when processing your query.","details":[{"code":"EngineError","message":"Something went wrong processing your query on the server.","innererror":{"code":"-2133196797","message":"The results of this query exceed the set limit of 64000000 bytes."}}]}""";

    [Fact]
    public async Task PartOfAQueryResultIsNotUsed()
    {
        using var whole = Client(_ => TwoRows + "}");
        Assert.Equal(2, (await whole.QueryLogsAsync("T")).Rows.Count);

        using var part = Client(_ => TwoRows + Partial + "}");
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => part.QueryLogsAsync("T"));
        Assert.Contains("only part of the result", ex.Message);
        Assert.Contains("exceed the set limit", ex.Message);
        // A query that is only tested has run
        Assert.True((await part.TestQueryAsync("T")).Succeeded);

        // A workspace without data gives an empty answer
        using var none = Client(_ => "");
        Assert.Empty((await none.QueryLogsAsync("T")).Rows);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AnEmptyAnswerIsNotTheEndOfAList(int emptyPage)
    {
        var page = 0;
        using var client = Client(_ => ++page == emptyPage ? "" : """{"value":[],"nextLink":"https://management.azure.com/next"}""");
        Assert.Contains($"page {emptyPage} came back empty", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListAnalyticRulesAsync())).Message);
    }

    [Fact]
    public async Task NoAnswerFromExchangeIsNotAnEmptyBlockList()
    {
        var body = "";
        using var http = new HttpClient(new Stub(_ => body));
        using var client = new ExchangeOnlineRestClient(new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com" }, new StaticAccessTokenProvider("tok"), http, new SentinelClientOptions { MaxRetries = 0 });
        Assert.Contains("page 1 came back empty", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListBlockedSendersAsync())).Message);
        body = """{"value":[]}""";
        Assert.Empty(await client.ListBlockedSendersAsync());
    }

    [Fact]
    public void ARefusedRequestSaysWhatIsWrong()
    {
        var ex = new SentinelApiException(HttpStatusCode.BadRequest, "POST", "https://example.com", """{"error":{"code":"BadArgumentError","message":"The request had some invalid properties","innererror":{"code":"SemanticError","message":"A semantic error occurred.","innererror":{"code":"SEM0100","message":"Failed to resolve column 'Nope'"}}}}""");
        Assert.Contains("invalid properties (Failed to resolve column 'Nope')", ex.Message);
    }
}
