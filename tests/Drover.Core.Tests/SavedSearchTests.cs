using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class SavedSearchTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-search-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private static IEnumerable<string> Tags(JsonObject payload) =>
        (payload["properties"]!["tags"] as JsonArray ?? []).Select(t => $"{t!["name"]}={t["value"]}");

    [Fact]
    public void HuntingQueriesAndParsers_AreReadAsThePowerShellModuleReadsThem()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "saved-searches.json"))))!.AsArray();
        foreach (var c in shared)
        {
            var file = Path.Combine(_dir, (string)c!["file"]!);
            File.WriteAllText(file, (string)c["text"]!);
            if ((string)c["type"]! == "KqlParser")
            {
                var parser = ContentLoaders.LoadParser(file);
                Assert.Equal((string)c["category"]!, parser.Category);
                Assert.Equal((string)c["alias"]!, parser.FunctionAlias);
                Assert.Equal((string?)c["parameters"], parser.FunctionParameters);
                continue;
            }
            var hunt = Assert.Single(ContentLoaders.LoadHuntingQueries(file));
            var payload = SentinelPayloadBuilder.BuildHuntingQueryPayload(hunt);
            Assert.Equal((string)c["category"]!, (string)payload["properties"]!["category"]!);
            Assert.Equal(c["tags"]!.AsArray().Select(t => (string)t!), Tags(payload));
            var warnings = new ContentValidator().ValidateBundle(new DroverBundle { Name = "b", HuntingQueries = [hunt] }).Issues.Select(i => i.Code).Where(code => code.StartsWith("DR-HQ"));
            Assert.Equal(c["warning"] is { } w ? [(string)w!] : [], warnings);
        }
    }

    private sealed class Api(JsonObject? live, List<JsonNode> puts) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            if (r.Method == HttpMethod.Put) { puts.Add(JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!); return new(HttpStatusCode.OK) { Content = new StringContent("{}") }; }
            return live is null ? new(HttpStatusCode.NotFound) : new(HttpStatusCode.OK) { Content = new StringContent(live.ToJsonString()) };
        }
    }

    [Theory]
    [InlineData("", "Team parsers", "Team parsers")]
    [InlineData("Mine", "Team parsers", "Mine")]
    [InlineData("", null, "ASIM Parsers")]
    public async Task AParserWithoutACategory_KeepsTheOneItHasInTheWorkspace(string own, string? live, string sent)
    {
        var parser = new KqlParserDefinition { Id = "p1", FunctionAlias = "imX", Query = "T", Category = own };
        var current = live is null ? null : new KqlParserDefinition { Id = "p1", FunctionAlias = "imX", Query = "T", Category = live };
        if (current is not null) Assert.Equal(own.Length > 0 ? PlanOperation.Update : PlanOperation.Unchanged, ReconciliationEngine.DiffParser(current, parser).Operation);

        var puts = new List<JsonNode>();
        var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w" }, new StaticAccessTokenProvider("t"), new HttpClient(new Api(current is null ? null : SentinelPayloadBuilder.BuildKqlParserPayload(current), puts)));
        await client.UpsertParserAsync(parser);
        Assert.Equal(sent, (string)Assert.Single(puts)["properties"]!["category"]!);
    }
}
