using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ManifestKeysTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-manifest-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private string Manifest(string yaml) { var p = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(p, yaml); return p; }

    /// <summary>The PowerShell module checks the same file against its own list, so a new setting has to be added in both.</summary>
    [Fact]
    public void KnownSettings_MatchTheSharedList()
    {
        var path = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "manifest-keys.json"));
        var shared = JsonSerializer.Deserialize<SortedDictionary<string, List<string>>>(File.ReadAllText(path))!;
        Assert.Equal(JsonSerializer.Serialize(shared), JsonSerializer.Serialize(ManifestKeys.Known));
    }

    [Fact]
    public void UnknownSettings_AreReportedWithTheirLine()
    {
        var manifest = new BundleOrchestrator().LoadManifest(Manifest("""
            name: t
            owner: SOC
            x-notes: [anything]
            defaults: { sigmaProfil: DefenderXDR }
            watchlists:
              - path: ./v.csv
                alias: Vip
                searchKey: User
            targets:
              - workspaceName: w
                overlays: { excludeRule: [a] }
            """));
        Assert.Equal(["owner", "defaults.sigmaProfil", "watchlists.searchKey", "targets.overlays.excludeRule"], manifest.Warnings.Select(w => w.Split('\'')[1]));
        Assert.Contains("line 8", manifest.Warnings[2]);
        Assert.False(manifest.HasUnknownSection);
    }

    [Theory]
    [InlineData("analyticRule: [./rules]", 2, "unknown setting 'analyticRule'")]
    [InlineData("analyticRules: [./rulez]", 2, "No files matched './rulez' in 'analyticRules'")]
    [InlineData("analyticRules: [./rules/*.yml]", 2, "No files matched './rules/*.yml'")]
    [InlineData("analyticRules: [./rules/r1.yaml, ./rules/gone.yaml]", 2, "No files matched './rules/gone.yaml'")]
    [InlineData("analyticRules: [./rules]\nhuntingQueries: [./gone]", 2, "in 'huntingQueries'")]
    [InlineData("analyticRules: [./rules/r1.yaml]\nhuntingQueries: [./gone]", 1, "in 'huntingQueries'")]
    [InlineData("analyticRules: [./empty]", 0, null)]
    [InlineData("description: all gone on purpose", 0, null)]
    public async Task Prune_KeepsContentTheManifestNamesButCannotFind(string yaml, int left, string? warning)
    {
        Directory.CreateDirectory(Path.Combine(_dir, "rules")); Directory.CreateDirectory(Path.Combine(_dir, "empty"));
        foreach (var i in new[] { 1, 2 })
            File.WriteAllText(Path.Combine(_dir, "rules", $"r{i}.yaml"), $"id: {i}1111111-1111-4111-8111-111111111111\nname: R{i}\nkind: Scheduled\nseverity: High\nquery: SigninLogs | take 1\nqueryFrequency: 1h\nqueryPeriod: 1h\ntriggerOperator: gt\ntriggerThreshold: 0\n");
        var state = Path.Combine(_dir, "state.json"); var orch = new BundleOrchestrator(); var client = new InMemorySentinelClient();
        await orch.DeployBundleAsync(orch.LoadBundleFromManifest(Manifest("name: t\nanalyticRules: [./rules]\n")), client, new DeployOptions { StatePath = state });

        var bundle = orch.LoadBundleFromManifest(Manifest($"name: t\n{yaml}\n"));
        await orch.DeployBundleAsync(bundle, client, new DeployOptions { StatePath = state, Prune = true });
        Assert.Equal(left, client.AnalyticRules.Count);
        if (warning is null) Assert.Empty(bundle.LoadWarnings); else Assert.Contains(warning, Assert.Single(bundle.LoadWarnings));

        // What was kept is still tracked, so it can be pruned once the manifest is right
        await orch.DeployBundleAsync(orch.LoadBundleFromManifest(Manifest("name: t\nanalyticRules: [./empty]\n")), client, new DeployOptions { StatePath = state, Prune = true });
        Assert.Empty(client.AnalyticRules);
    }
}
