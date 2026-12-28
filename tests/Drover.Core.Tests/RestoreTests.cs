using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class RestoreTests
{
    private static JsonObject Workbook(string location) => new() { ["location"] = location, ["properties"] = new JsonObject { ["displayName"] = "W", ["serializedData"] = "{}" } };

    [Theory]
    [InlineData("northeurope", "northeurope")]
    [InlineData(null, "eastasia")]
    public async Task AWorkbookThatIsThereAlready_StaysInItsRegion(string? live, string sent)
    {
        var source = new InMemorySentinelClient(workspaceName: "ws-books");
        await source.PutRawResourceAsync(RawResourceKinds.Workbooks, "b1", Workbook("westus"));
        var (zip, _) = await BackupService.CreateAsync(source, "test");

        var target = new InMemorySentinelClient(workspaceName: "ws-books"); target.Target.Location = "eastasia";
        if (live is not null) await target.PutRawResourceAsync(RawResourceKinds.Workbooks, "b1", Workbook(live));
        await BackupService.RestoreAsync(zip, target, new RestoreOptions { Overwrite = true });
        Assert.Equal(sent, (string)Assert.Single(await target.ListRawResourcesAsync(RawResourceKinds.Workbooks))["location"]!);
    }

    [Theory]
    [InlineData(false, 1)]
    [InlineData(true, 0)]
    public async Task AQueryThatNamesTheOldWorkspace_IsReportedUnlessARewriteFixesIt(bool rewrite, int warnings)
    {
        var source = new InMemorySentinelClient(workspaceName: "ws-old");
        source.HuntingQueries.Add(new() { Id = "h1", DisplayName = "H", Query = "union T, workspace('ws-old').T" });
        var (zip, _) = await BackupService.CreateAsync(source, "test");
        var results = await BackupService.RestoreAsync(zip, new InMemorySentinelClient(workspaceName: "ws-new"), new RestoreOptions { Rewrites = rewrite ? [new("workspace('ws-old')", "workspace('ws-new')")] : [] });
        Assert.Equal(warnings, results.Count(r => r is { ResourceType: "Query", Action: "Warning" }));
    }
}
