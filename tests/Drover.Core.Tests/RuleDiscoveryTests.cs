using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class RuleDiscoveryTests
{
    private static string RuleYaml(string id, string name, string query = "SigninLogs | take 1") => $$"""
        id: {{id}}
        name: {{name}}
        description: Detects {{name}}.
        kind: Scheduled
        severity: High
        enabled: true
        queryFrequency: 1h
        queryPeriod: 1h
        triggerOperator: gt
        triggerThreshold: 0
        tactics:
          - InitialAccess
        query: |
          {{query}}
        """;

    private const string SigmaYaml = """
        title: Encoded PowerShell
        id: 99999999-0000-0000-0000-000000000001
        logsource:
          category: process_creation
          product: windows
        detection:
          selection:
            CommandLine|contains: '-enc'
          condition: selection
        """;

    private const string OverlayYaml = """
        rules:
          Entra Risky Sign-In:
            queryAppend: "| where UserPrincipalName !startswith 'svc-'"
        """;

    private const string PipelineYaml = """
        trigger:
          - main
        pool:
          vmImage: ubuntu-latest
        steps:
          - script: echo hi
        """;

    private const string AutomationYaml = """
        id: 88888888-0000-0000-0000-000000000001
        displayName: Tag high
        order: 1
        triggersOn: Incidents
        triggersWhen: Created
        actions:
          - order: 1
            actionType: ModifyProperties
            severity: High
        """;

    private const string ParserYaml = """
        functionAlias: MyParser
        query: SigninLogs | project TimeGenerated
        """;

    private const string HuntingYaml = """
        id: 77777777-0000-0000-0000-000000000001
        name: DNS Hunt
        category: Hunting Queries
        tactics:
          - CommandAndControl
        query: DnsEvents | take 10
        """;

    private const string RetiredStubYaml = """
        id: 66666666-0000-0000-0000-000000000001
        name: Retired rule stub
        kind: Scheduled
        severity: Medium
        version: 1.0.0
        """;

    private const string MsicYaml = """
        id: 55555555-0000-0000-0000-000000000001
        name: Defender Cloud High
        kind: MicrosoftSecurityIncidentCreation
        productFilter: Azure Security Center
        """;

    private static string NewDir() => Directory.CreateTempSubdirectory("drover-discover").FullName;

    private static void Write(string root, string rel, string content)
    {
        var full = Path.Combine(root, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    [Fact]
    public async Task DiscoverAndAdd_FindsMultipleSubfolders_SkipsNonRuleYamls_IsIdempotent_AndDeploysCleanly()
    {
        var dir = NewDir();
        try
        {
            // Multiple nested analytic rule subfolders
            Write(dir, "detections/entra/risky-signin.yaml", RuleYaml("11111111-1111-1111-1111-111111111111", "Entra Risky Sign-In"));
            Write(dir, "detections/entra/nested/mfa-fatigue.yml", RuleYaml("11111111-1111-1111-1111-111111111112", "MFA Fatigue"));
            Write(dir, "Solutions/AWS/Analytic Rules/root-login.yaml", RuleYaml("11111111-1111-1111-1111-111111111113", "AWS Root Login", "AWSCloudTrail | take 1"));
            Write(dir, "msic/defender-cloud.yaml", MsicYaml);

            // Non-rule YAMLs that must be ignored
            Write(dir, "azure-pipelines.yml", PipelineYaml);
            Write(dir, "overlays/tuning.yaml", OverlayYaml);
            Write(dir, "detections/sigma/encoded-ps.yaml", SigmaYaml);
            Write(dir, "automation/tag-high.yaml", AutomationYaml);
            Write(dir, "parsers/my-parser.yaml", ParserYaml);
            Write(dir, "hunting/dns-hunt.yaml", HuntingYaml);
            Write(dir, "retired/old-rule.yaml", RetiredStubYaml);
            Write(dir, ".github/workflows/ci.yml", PipelineYaml);
            Write(dir, ".git/ignored-rule.yaml", RuleYaml("11111111-1111-1111-1111-111111111199", "Git Internal"));
            Write(dir, "broken/bad.yaml", "name: [unterminated\n");

            var manifestPath = Path.Combine(dir, "drover.yaml");

            // 1. Dry-run discovers all 4 rules across 4 folders, writes nothing
            var dry = RuleDiscoveryService.DiscoverAndAdd(dir, manifestPath, dryRun: true, bundleName: "soc-pack");
            Assert.False(dry.ManifestWritten);
            Assert.False(File.Exists(manifestPath));
            Assert.Equal(4, dry.TotalRules);
            // Nested detections/entra/nested collapses under pure parent detections/entra; detections/ is NOT added because detections/sigma holds Sigma YAML!
            Assert.Equal(["./detections/entra", "./msic", "./Solutions/AWS/Analytic Rules"], dry.AddedEntries);
            Assert.Contains(dry.SkippedFiles, s => s.Contains("old-rule.yaml") && s.Contains("no KQL query"));
            Assert.Contains(dry.SkippedFiles, s => s.Contains("bad.yaml") && s.Contains("not valid YAML"));

            // 2. Live add writes drover.yaml cleanly
            var added = RuleDiscoveryService.DiscoverAndAdd(dir, manifestPath, dryRun: false, bundleName: "soc-pack");
            Assert.True(added.ManifestWritten);
            Assert.True(File.Exists(manifestPath));
            Assert.Equal(dry.AddedEntries, added.AddedEntries);

            // 3. Second run is completely idempotent
            var again = RuleDiscoveryService.DiscoverAndAdd(dir, manifestPath, dryRun: false);
            Assert.Empty(again.AddedEntries);
            Assert.False(again.ManifestWritten);
            Assert.All(again.Folders, f => Assert.True(f.AlreadyCovered));

            // 4. Generated drover.yaml loads, validates, plans, and deploys cleanly through InMemorySentinelClient
            var orch = new BundleOrchestrator();
            var bundle = orch.LoadBundleFromManifest(manifestPath);
            Assert.Equal(4, bundle.AnalyticRules.Count);
            Assert.True(new ContentValidator().ValidateBundle(bundle).IsValid);

            var ws = new InMemorySentinelClient();
            var summary = await orch.DeployBundleAsync(bundle, ws, new DeployOptions { DryRun = false, Force = false });
            Assert.True(summary.AllSucceeded);
            Assert.Equal(4, ws.AnalyticRules.Count);

            // 5. Adding a brand-new subfolder later discovers and adds ONLY the new subfolder
            Write(dir, "detections/okta/admin-grant.yaml", RuleYaml("11111111-1111-1111-1111-111111111114", "Okta Admin Grant", "Okta_CL | take 1"));
            var incremental = RuleDiscoveryService.DiscoverAndAdd(dir, manifestPath, dryRun: false);
            Assert.Equal(["./detections/okta"], incremental.AddedEntries);
            Assert.True(incremental.ManifestWritten);
            Assert.Equal(5, orch.LoadBundleFromManifest(manifestPath).AnalyticRules.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void DiscoverAndAdd_MixedFolderAddsOnlyUncoveredRuleFiles_AndLoadBundleDeduplicatesOverlappingPaths()
    {
        var dir = NewDir();
        try
        {
            // Mixed folder: analytic rules sit alongside a Sigma YAML in the same directory
            Write(dir, "root-rule.yaml", RuleYaml("22222222-1111-1111-1111-111111111111", "Root Rule"));
            Write(dir, "mixed/rule-a.yaml", RuleYaml("22222222-1111-1111-1111-111111111112", "Mixed A"));
            Write(dir, "mixed/rule-b.yaml", RuleYaml("22222222-1111-1111-1111-111111111113", "Mixed B"));
            Write(dir, "mixed/sigma-in-mixed.yaml", SigmaYaml);
            Write(dir, "mixed/pure-sub/rule-c.yaml", RuleYaml("22222222-1111-1111-1111-111111111114", "Pure Sub C"));

            var manifestPath = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifestPath, "apiVersion: drover/v1\nname: mixed-test\nanalyticRules:\n  - ./mixed/rule-a.yaml\n");

            var res = RuleDiscoveryService.DiscoverAndAdd(dir, manifestPath);
            // rule-a.yaml is already covered; root-rule.yaml and mixed/rule-b.yaml are added as individual files; mixed/pure-sub is added as a folder!
            Assert.Equal(["./mixed/pure-sub", "./mixed/rule-b.yaml", "./root-rule.yaml"], res.AddedEntries);

            var orch = new BundleOrchestrator();
            var bundle = orch.LoadBundleFromManifest(manifestPath);
            Assert.Equal(4, bundle.AnalyticRules.Count);

            // Overlapping entries in drover.yaml must NOT duplicate rules
            File.WriteAllText(manifestPath, "apiVersion: drover/v1\nname: dup-test\nanalyticRules:\n  - ./mixed/pure-sub\n  - ./mixed/pure-sub/rule-c.yaml\n");
            Assert.Single(orch.LoadBundleFromManifest(manifestPath).AnalyticRules);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void CliDiscoverAndInit_DiscoverMultipleSubfoldersWithDryRunAndJson()
    {
        var dir = NewDir();
        try
        {
            Write(dir, "team-a/r1.yaml", RuleYaml("33333333-1111-1111-1111-111111111111", "Team A Rule"));
            Write(dir, "team-b/sub/r2.yaml", RuleYaml("33333333-1111-1111-1111-111111111112", "Team B Rule"));

            // drover discover --add --dry-run --json writes nothing
            Assert.Equal(0, Drover.Cli.Program.RunDiscover([dir, "--add", "--dry-run", "--json"]));
            Assert.False(File.Exists(Path.Combine(dir, "drover.yaml")));

            // drover init automatically discovers the existing analytic rule subfolders
            Assert.Equal(0, Drover.Cli.Program.RunInit([dir, "--json"]));
            var manifestPath = Path.Combine(dir, "drover.yaml");
            Assert.True(File.Exists(manifestPath));
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifestPath);
            Assert.Equal(2, bundle.AnalyticRules.Count);

            // Adding a third subfolder and running `drover discover --add` picks it up cleanly
            Write(dir, "team-c/r3.yaml", RuleYaml("33333333-1111-1111-1111-111111111113", "Team C Rule"));
            Assert.Equal(0, Drover.Cli.Program.RunDiscover([dir, "--add", "--json"]));
            Assert.Equal(3, new BundleOrchestrator().LoadBundleFromManifest(manifestPath).AnalyticRules.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void AddingRulesKeepsTheRestOfTheManifest()
    {
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "rule-discovery.json")));
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            var (name, dir) = (c.GetProperty("name").GetString()!, NewDir());
            try
            {
                foreach (var f in c.GetProperty("files").EnumerateObject()) Write(dir, f.Name, f.Value.GetString()!);
                var (path, before) = (Path.Combine(dir, "drover.yaml"), c.GetProperty("manifest").GetString()!);
                File.WriteAllText(path, before);
                var added = c.GetProperty("added").EnumerateArray().Select(a => a.GetString()!).ToList();
                if (c.TryGetProperty("error", out _)) Assert.Contains("./new", Assert.Throws<InvalidOperationException>(() => RuleDiscoveryService.DiscoverAndAdd(dir, path)).Message);
                else Assert.Equal(added, RuleDiscoveryService.DiscoverAndAdd(dir, path).AddedEntries);

                var after = File.ReadAllText(path);
                if (c.GetProperty("result").GetString() is { } result) Assert.True(result == after, $"{name}: {after}");
                else
                {
                    var (old, now) = (new BundleOrchestrator().LoadManifest(WriteTemp(dir, before)), new BundleOrchestrator().LoadManifest(path));
                    Assert.Equal([.. old.AnalyticRules, .. added], now.AnalyticRules);
                    foreach (var comment in before.Split('\n').Where(l => l.Contains('#')).Select(l => l[l.IndexOf('#')..])) Assert.Contains(comment, after);
                }
            }
            finally { Directory.Delete(dir, true); }
        }

        static string WriteTemp(string dir, string text) { var p = Path.Combine(dir, "before.txt"); File.WriteAllText(p, text); return p; }
    }

    [Fact]
    public async Task TuningExportDoesNotReplaceEditedOverlays()
    {
        var dir = NewDir();
        try
        {
            var path = Path.Combine(dir, "overlays.yaml");
            Task<int> Export(params string[] extra) => Drover.Cli.Program.RunTuningForTestAsync(["catalog", "export", "--all", "--out", path, .. extra]);
            Assert.Equal(0, await Export());
            var exported = File.ReadAllText(path);
            Assert.Equal(0, await Export()); // the same again
            File.AppendAllText(path, "# reviewed\n");
            await Assert.ThrowsAsync<InvalidOperationException>(() => Export("--dry-run"));
            await Assert.ThrowsAsync<InvalidOperationException>(() => Export());
            Assert.EndsWith("# reviewed\n", File.ReadAllText(path));
            Assert.Equal(0, await Export("--force"));
            Assert.Equal(exported, File.ReadAllText(path));
        }
        finally { Directory.Delete(dir, true); }
    }
}
