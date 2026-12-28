using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class SolutionVersionTests
{
    [Fact]
    public void AVersionThatIsNotOfferedIsNotAChange()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "solution-versions.json")));
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            var (operation, reason) = SolutionVersions.Decide(c.GetProperty("wanted").GetString(), c.GetProperty("installed").GetString(), c.GetProperty("offered").GetString());
            Assert.True((operation.ToString(), reason) == (c.GetProperty("operation").GetString(), c.GetProperty("reason").GetString()), $"{c.GetProperty("name").GetString()}: {operation} {reason}");
        }
    }

    private static InMemorySentinelClient Workspace()
    {
        var c = new InMemorySentinelClient();
        c.InstalledPackages.Add(new() { ContentId = "contoso.old", PackageId = "contoso.old", DisplayName = "Old", Version = "3.1.0", IsInstalled = true });
        foreach (var (id, version) in new[] { ("contoso.old", "3.1.0"), ("contoso.new", "2.0.0") }) c.ContentHubCatalog.Add(new() { ContentId = id, PackageId = id, DisplayName = id, Version = version });
        return c;
    }

    [Fact]
    public async Task ADeploymentSaysWhichVersionIsInstalled_AndDoesNotInstallAgainForAnOlderOne()
    {
        var client = Workspace();
        var bundle = new DroverBundle { Name = "b", ContentHubSolutions = [new() { ContentId = "contoso.old", Version = "3.0.0" }, new() { ContentId = "contoso.new", Version = "1.0.0" }, new() { ContentId = "contoso.typo" }] };
        var preview = await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions { DryRun = true });
        Assert.Equal(["Skipped", "WouldInstall", "Failed"], preview.Results.Select(r => r.Action));
        Assert.Equal("Install Content Hub solution (2.0.0). Content Hub does not offer 1.0.0, the version asked for", preview.Results[1].Message);
        Assert.False(preview.AllSucceeded);
        Assert.Equal("Installed (3.1.0), newer than 3.0.0, the version asked for", preview.Results[0].Message);
        // A forced deployment makes no plan
        var forced = await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions { DryRun = true, Force = true });
        Assert.Equal(["WouldInstall", "WouldInstall", "Failed"], forced.Results.Select(r => r.Action));

        bundle.ContentHubSolutions.RemoveAt(2);
        client.WriteCalls.Clear();
        Assert.Equal(["Skipped", "Installed"], (await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions())).Results.Select(r => r.Action));
        Assert.Equal(["ContentHub:contoso.new"], client.WriteCalls);
    }

    [Fact]
    public async Task AReviewedPlanStopsWhenAnotherVersionIsOffered()
    {
        var client = Workspace();
        var bundle = new DroverBundle { Name = "b", ContentHubSolutions = [new() { ContentId = "contoso.new" }] };
        var plan = await new BundleOrchestrator().BuildPlanAsync(bundle, client);
        await BundleDigest.EnsureWorkspaceUnchangedAsync(plan, bundle, client, false);
        client.ContentHubCatalog.Single(p => p.ContentId == "contoso.new").Version = "2.1.0";
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => BundleDigest.EnsureWorkspaceUnchangedAsync(plan, bundle, client, false));
        Assert.Contains("'contoso.new' is not offered in the reviewed version any more", ex.Message);
    }

    [Fact]
    public async Task AVersionIsNotConfirmedWithoutTheCatalogue()
    {
        var client = new InMemorySentinelClient(); // no catalogue, as when it cannot be read
        Assert.Equal(1, await Drover.Cli.Program.HubCoreAsync(client, "install", "contoso.new", new(StringComparer.OrdinalIgnoreCase) { ["version"] = "1.0.0" }, default));
        Assert.Empty(client.WriteCalls);
        Assert.Equal(0, await Drover.Cli.Program.HubCoreAsync(client, "install", "contoso.new", new(StringComparer.OrdinalIgnoreCase), default));
    }

    [Theory]
    [InlineData("contoso.new", null, 0)]
    [InlineData("contoso.new", "2.0", 0)]
    [InlineData("contoso.new", "1.0.0", 1)]
    [InlineData("contoso.typo", null, 1)]
    public async Task ADirectInstallStopsWhenItCannotBeDoneAsAsked(string id, string? version, int expected)
    {
        foreach (var dryRun in new[] { true, false })
        {
            var client = Workspace(); client.WriteCalls.Clear();
            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (version is not null) opts["version"] = version;
            if (dryRun) opts["dry-run"] = "true";
            Assert.Equal(expected, await Drover.Cli.Program.HubCoreAsync(client, "install", id, opts, default));
            Assert.Equal(expected == 0 && !dryRun ? 1 : 0, client.WriteCalls.Count);
        }
    }
}
