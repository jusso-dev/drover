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

    /// <summary>Drover.Tests.ps1 runs the same cases.</summary>
    [Fact]
    public void Rewrites_MatchTheCasesSharedWithPowerShell()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "restore-rewrites.json"))))!;
        foreach (var c in shared["cases"]!.AsArray())
        {
            var rewriter = new BackupService.TextRewriter(c!["rewrites"]!.AsObject().Select(r => KeyValuePair.Create(r.Key, (string)r.Value!)), ((string)shared["from"]!, (string)shared["to"]!));
            Assert.Equal(((string)c["name"]!, (string)c["expected"]!), ((string)c["name"]!, rewriter.Apply((string)c["text"]!)));
        }
    }

    [Theory]
    [InlineData(20_000, 1_000_000)] // one watchlist is over the limit for a file
    [InlineData(1_000_000, 60_000)] // all the files together are over the limit
    public async Task ABackup_LeavesOutWhatNoRestoreWouldUnpack_AndStillRestoresTheRest(long perFile, long inAll)
    {
        var source = new InMemorySentinelClient(workspaceName: "ws-big");
        source.HuntingQueries.Add(new() { Id = "h1", DisplayName = "H", Query = "T" });
        foreach (var (alias, count) in new[] { ("Small", 2), ("Huge", 2000) })
            await source.UpsertWatchlistAsync(new() { Alias = alias, DisplayName = alias, ItemsSearchKey = "K", Items = [.. Enumerable.Range(0, count).Select(i => new Dictionary<string, object?> { ["K"] = $"{i}" })] });
        var limits = new BackupService.Limits(100, perFile, inAll);
        var (zip, manifest) = await BackupService.CreateAsync(source, "test", limits);
        Assert.StartsWith("watchlist 'Huge' items: not backed up (2000 rows take ", Assert.Single(BackupService.MissingContent(manifest)));
        Assert.Equal(2, manifest.Counts["watchlistItems"]);
        BackupService.Open(zip, limits);

        var target = new InMemorySentinelClient(workspaceName: "ws-big");
        var results = await BackupService.RestoreAsync(zip, target, new());
        Assert.Contains("has no rows for watchlist 'Huge'", Assert.Single(results, r => !r.Succeeded).Message);
        Assert.Single(await target.ListRawResourcesAsync(RawResourceKinds.SavedSearches)); Assert.Equal("Small", Assert.Single(target.Watchlists).Alias);

        await Assert.ThrowsAsync<InvalidOperationException>(() => BackupService.CreateAsync(source, "test", new BackupService.Limits(100, 10, 1_000_000)));
    }
}
