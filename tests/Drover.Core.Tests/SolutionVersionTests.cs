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

        bundle.ContentHubSolutions.RemoveAt(2);
        client.WriteCalls.Clear();
        Assert.Equal(["Skipped", "Installed"], (await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions())).Results.Select(r => r.Action));
        Assert.Equal(["ContentHub:contoso.new"], client.WriteCalls);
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
