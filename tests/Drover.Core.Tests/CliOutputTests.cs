using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class CliOutputTests
{
    private static async Task<string> CaptureAsync(Func<Task> run)
    {
        var previous = Console.Out; var console = new StringWriter(); Console.SetOut(console);
        try { await run(); } finally { Console.SetOut(previous); }
        return console.ToString();
    }

    [Fact]
    public async Task HubList_FiltersInstalledSolutions()
    {
        var client = new InMemorySentinelClient();
        client.InstalledPackages.Add(new() { ContentId = "contoso.alpha", DisplayName = "Alpha Solution", IsInstalled = true });
        client.InstalledPackages.Add(new() { ContentId = "contoso.beta", DisplayName = "Beta Solution", IsInstalled = true });
        var text = await CaptureAsync(() => Program.HubCoreAsync(client, "list", null, new(StringComparer.OrdinalIgnoreCase) { ["installed"] = "true", ["filter"] = "BETA" }, default));
        Assert.Contains("Beta Solution", text);
        Assert.DoesNotContain("Alpha Solution", text);
    }

    [Fact]
    public async Task Promote_SaysWhichRuleLostItsExclusion()
    {
        var dir = Directory.CreateTempSubdirectory("drover-promote-").FullName;
        try
        {
            var overlays = Path.Combine(dir, "prod.yaml");
            File.WriteAllText(overlays, "rules:\n  Noisy rule:\n    queryAppend: where Account != 'svc'\n");
            InMemorySentinelClient source = new(workspaceName: "ws-src"), target = new(workspaceName: "ws-dst");
            source.AnalyticRules.Add(new() { Id = "55555555-5555-4555-8555-555555555555", DisplayName = "Noisy rule", Severity = "Low", Query = "SigninLogs | take 1" });
            var text = await CaptureAsync(async () => Assert.Equal(0, await Program.PromoteCoreAsync(source, target, ["Noisy rule"], new(StringComparer.OrdinalIgnoreCase) { ["overlays"] = overlays, ["json"] = "true" }, default)));
            Assert.Single(target.AnalyticRules);
            Assert.Contains("was not fully applied: queryAppend must start with", text);
        }
        finally { Directory.Delete(dir, true); }
    }
}
