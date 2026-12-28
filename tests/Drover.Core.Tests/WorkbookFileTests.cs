using System.Net;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class WorkbookFileTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-books-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>What the portal exports: the ID is a formula, and so is the location.</summary>
    private string Template(params string[] titles)
    {
        var resources = new JsonArray([.. titles.Select(t => (JsonNode)new JsonObject
        {
            ["name"] = "[parameters('workbookId')]", ["type"] = "microsoft.insights/workbooks", ["location"] = "[resourceGroup().location]",
            ["properties"] = new JsonObject { ["displayName"] = t, ["serializedData"] = "{\"items\":[]}" }
        })]);
        var file = Path.Combine(_dir, $"{string.Join('-', titles)}.json");
        File.WriteAllText(file, new JsonObject { ["parameters"] = new JsonObject { ["workbookId"] = new JsonObject { ["defaultValue"] = "[newGuid()]" } }, ["resources"] = resources }.ToJsonString());
        return file;
    }

    [Fact]
    public async Task EveryWorkbookInATemplate_IsDeployedUnderItsOwnId()
    {
        File.WriteAllText(Path.Combine(_dir, "drover.yaml"), "name: t\nworkbooks: [./One-Two.json, ./Three.json]\n");
        Template("One", "Two"); Template("Three");
        var client = new InMemorySentinelClient(workspaceName: "ws-books");
        await new BundleOrchestrator().DeployBundleAsync(new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(_dir, "drover.yaml")), client, new DeployOptions());
        Assert.Equal(["One", "Three", "Two"], client.Workbooks.Select(w => w.DisplayName).Order(StringComparer.Ordinal));
    }

    /// <summary>Earlier PowerShell releases put every such workbook under this one ID, where the last to be deployed is left.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AWorkbookThatPowerShellLeftUnderASharedId_KeepsIt(bool oneAtATime)
    {
        const string shared = "e89b3304-478b-5161-a44c-0f220875aa28";
        var file = Template("One", "Two", "Three");
        var client = new InMemorySentinelClient(workspaceName: "ws-books");
        client.Workbooks.Add(new() { Id = shared, DisplayName = "Two", SerializedData = "{}" });
        if (oneAtATime) foreach (var w in ContentLoaders.LoadWorkbooks(file)) await client.UpsertWorkbookAsync(w);
        else await new BundleOrchestrator().DeployBundleAsync(new() { Name = "b", Workbooks = ContentLoaders.LoadWorkbooks(file) }, client, new DeployOptions());
        Assert.Equal(["One", "Three", "Two"], client.Workbooks.Select(w => w.DisplayName).Order(StringComparer.Ordinal));
        Assert.Equal("Two", Assert.Single(client.Workbooks, w => DeployedNames.LiveName(w) == shared).DisplayName);
    }

    private sealed class Api(string? liveLocation, List<JsonNode> puts) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body) };
            if (r.Method == HttpMethod.Put) { puts.Add(JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!); return Json("{}"); }
            if (!r.RequestUri!.AbsolutePath.Contains("/workbooks/")) return Json("""{"location":"uksouth"}""");
            return liveLocation is null ? new(HttpStatusCode.NotFound) : Json(new JsonObject { ["location"] = liveLocation, ["properties"] = new JsonObject() }.ToJsonString());
        }
    }

    [Theory]
    [InlineData("westus", null, null, "westus")]
    [InlineData("westus", "northeurope", "eastasia", "westus")]
    [InlineData(null, "northeurope", "eastasia", "northeurope")]
    [InlineData(null, null, "eastasia", "eastasia")]
    [InlineData(null, null, null, "uksouth")]
    public async Task AWorkbook_StaysWhereItIsAndANewOneGoesWhereTheWorkspaceIs(string? live, string? file, string? target, string sent)
    {
        var workbook = Assert.Single(ContentLoaders.LoadWorkbooks(Template("One")));
        Assert.Equal("", workbook.Location);
        workbook.Location = file ?? "";
        var puts = new List<JsonNode>();
        var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w", Location = target }, new StaticAccessTokenProvider("t"), new HttpClient(new Api(live, puts)));
        await client.UpsertWorkbookAsync(workbook);
        Assert.Equal(sent, (string)Assert.Single(puts)["location"]!);
    }
}
