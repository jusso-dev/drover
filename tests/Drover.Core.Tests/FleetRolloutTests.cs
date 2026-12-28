using System.Xml.Linq;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class FleetRolloutTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-fleet-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private const string TwoTargets = """
        targets:
          - { name: test, subscriptionId: sub-1, resourceGroupName: rg-1, workspaceName: ws-test, canary: true }
          - { name: prod, subscriptionId: sub-2, resourceGroupName: rg-2, workspaceName: ws-prod, cloud: AzureChina }
        """;

    private string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }

    private string WriteRule(string query = "SecurityEvent | where EventID == 4625") => Write("rule.yaml", $"""
        id: 33333333-2222-3333-4444-555555555555
        name: Fleet Rule
        severity: High
        kind: Scheduled
        queryFrequency: PT1H
        queryPeriod: PT1H
        triggerOperator: gt
        triggerThreshold: 0
        query: "{query}"
        """);

    private static List<WorkspaceTargetConfig> Resolve(DroverManifest manifest, params (string Key, string Value)[] opts) =>
        Program.ResolveFleetTargets(manifest, opts.ToDictionary(o => o.Key, o => o.Value, StringComparer.OrdinalIgnoreCase));

    [Theory]
    [InlineData("")]
    [InlineData("# nothing here yet\n")]
    [InlineData("[]")]
    [InlineData("targets: []")]
    [InlineData("targets:")]
    [InlineData("workspaces:\n  - workspaceName: ws-prod\n")]
    public void TargetsFileWithoutWorkspaces_IsAnErrorAndNeverTheManifestWorkspace(string yaml)
    {
        var path = Write("targets.yaml", yaml);
        var manifest = new DroverManifest { Workspace = new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "ws-manifest" } };
        Assert.Contains("lists no workspaces", Assert.Throws<InvalidDataException>(() => Resolve(manifest, ("targets-file", path))).Message);
    }

    [Theory]
    [InlineData("- { subscription: s, resourceGroupName: r, workspaceName: w }", "unknown key 'subscription'")]
    [InlineData("- { subscriptionId: s, resourceGroupName: r, workspaceName: w, Canary: true }", "unknown key 'Canary'")]
    [InlineData("- { subscriptionId: s, resourceGroupName: r, workspaceName: w, overlays: { excludeRule: [a] } }", "unknown key 'overlays.excludeRule'")]
    [InlineData("- { subscriptionId: s, workspaceName: w }", "target 1 (w) has no resourceGroupName")]
    [InlineData("- { name: a, subscriptionId: s, resourceGroupName: r, workspaceName: w }\n- { name: b, subscriptionId: S, resourceGroupName: R, workspaceName: W }", "workspace 'w' is listed 2 times (a, b)")]
    [InlineData("- just-a-name", "is not a workspace")]
    public void UnusableTargets_AreRefusedBeforeAnythingIsDeployed(string yaml, string expected) =>
        Assert.Contains(expected, Assert.Throws<InvalidDataException>(() => Resolve(new(), ("targets-file", Write("targets.yaml", yaml)))).Message);

    [Fact]
    public void ManifestTargets_AreCheckedToo() =>
        Assert.Contains("target 1 (prod) has no subscriptionId", Assert.Throws<InvalidDataException>(() => Resolve(new() { Targets = [new() { Name = "prod", ResourceGroupName = "r", WorkspaceName = "w" }] })).Message);

    [Fact]
    public void OptionsForOneWorkspace_AreRefusedForSeveral()
    {
        var path = Write("targets.yaml", TwoTargets);
        foreach (var option in new[] { "rg", "workspace", "plan-in", "plan-out", "offline" })
            Assert.Contains($"--{option}", Assert.Throws<ArgumentException>(() => Resolve(new(), ("targets-file", path), (option, "x"))).Message);
        Assert.Contains("--canary", Assert.Throws<ArgumentException>(() => Resolve(new(), ("canary", "test"))).Message);

        var fromManifest = new DroverManifest { Targets = MultiWorkspaceOrchestrator.LoadTargetsFile(path) };
        Assert.Contains("all 2 would be used", Assert.Throws<ArgumentException>(() => Resolve(fromManifest, ("workspace", "ws-test"))).Message);
        Assert.Empty(Resolve(fromManifest, ("offline", "true")));
        Assert.Empty(Resolve(new(), ("workspace", "ws-test"), ("plan-in", "p.json")));
    }

    [Fact]
    public void CloudOption_FillsInOnlyTargetsWithoutTheirOwn()
    {
        var targets = Resolve(new(), ("targets-file", Write("targets.yaml", TwoTargets)), ("cloud", "AzureUSGovernment"));
        Assert.Equal(["AzureUSGovernment", "AzureChina"], targets.Select(t => t.Cloud));
    }

    [Fact]
    public async Task ApplyCommand_RefusesAnIgnoredReviewAndAnEmptyTargetsFile()
    {
        WriteRule();
        var manifest = Write("drover.yaml", "name: fleet\nanalyticRules: [./rule.yaml]\nworkspace: { subscriptionId: s, resourceGroupName: r, workspaceName: ws-manifest }\n");
        Assert.NotEqual(0, await Program.Main(["apply", manifest, "--targets-file", Write("two.yaml", TwoTargets), "--plan-in", "reviewed.json", "--token", "fake"]));
        Assert.NotEqual(0, await Program.Main(["apply", manifest, "--targets-file", Write("none.yaml", ""), "--token", "fake"]));
    }

    [Fact]
    public async Task FailedCanary_StopsEveryOtherWorkspaceAndReportsThemAll()
    {
        var manifest = new DroverManifest { Name = "fleet", AnalyticRules = [WriteRule("SecurityEvent | where (EventID == 4625")] };
        var reached = new List<string>();
        List<WorkspaceTargetConfig> targets = [.. new[] { "c1", "c2", "p1" }.Select(n => new WorkspaceTargetConfig { Name = n, SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = n, Canary = n[0] == 'c' })];
        var outcomes = await new MultiWorkspaceOrchestrator().ExecuteFleetAsync(manifest, _dir, targets, t => { reached.Add(t.WorkspaceName); return new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName); }, false, new());
        Assert.Equal(["c1"], reached);
        Assert.Equal(["c1", "c2", "p1"], outcomes.Select(o => o.TargetName));
        Assert.All(outcomes, o => Assert.False(o.Succeeded));
        Assert.All(outcomes.Skip(1), o => Assert.Contains("Aborted: canary", o.ErrorMessage));
    }

    private static WorkspaceTargetConfig Target(string name, string subscription = "s") => new() { Name = $"{subscription}-{name}", SubscriptionId = subscription, ResourceGroupName = "r", WorkspaceName = name };

    [Fact]
    public async Task AWorkspaceKeepsItsState_WhenAnotherOneWithTheSameNameIsAddedOrRemoved()
    {
        var workspaces = new Dictionary<string, InMemorySentinelClient> { ["s1"] = new("s1", "r", "law"), ["s2"] = new("s2", "r", "law") };
        var options = new DeployOptions { StatePath = Path.Combine(_dir, "state.json"), Prune = true };
        Task<List<WorkspaceRolloutOutcome>> Deploy(string[] rules, params string[] subscriptions) =>
            new MultiWorkspaceOrchestrator().ExecuteFleetAsync(new() { Name = "fleet", AnalyticRules = [.. rules] }, _dir, [.. subscriptions.Select(s => Target("law", s))], t => workspaces[t.SubscriptionId], false, options);

        Assert.True((await Deploy([WriteRule()], "s1"))[0].Succeeded);
        Assert.Single(workspaces["s1"].AnalyticRules);
        // Without its state the rule would stay, because Drover only removes what it knows it deployed
        Assert.All(await Deploy([], "s1", "s2"), o => Assert.True(o.Succeeded, o.ErrorMessage));
        Assert.Empty(workspaces["s1"].AnalyticRules);

        // And back: the second one keeps the file it got while both were listed
        await Deploy([WriteRule()], "s1", "s2");
        Assert.Equal(2, Directory.GetFiles(_dir, "state.*.json").Length);
        Assert.True((await Deploy([], "s2"))[0].Succeeded);
        Assert.Empty(workspaces["s2"].AnalyticRules);
        Assert.Single(workspaces["s1"].AnalyticRules);
        Assert.Equal(2, Directory.GetFiles(_dir, "state.*.json").Length);
    }

    [Fact]
    public void OfTwoStateFilesForAWorkspace_TheLaterOneIsUsed()
    {
        var (target, workspace) = (Target("law", "s1"), new SentinelWorkspaceTarget { SubscriptionId = "s1", ResourceGroupName = "r", WorkspaceName = "law" });
        var paths = new[] { false, true }.Select(d => MultiWorkspaceOrchestrator.DeriveWorkspaceStatePath(Path.Combine(_dir, "state.json"), target, d)).ToArray();
        foreach (var newest in new[] { 0, 1 })
        {
            for (var i = 0; i < 2; i++)
                File.WriteAllText(paths[i], $$"""{"ApiVersion":"drover-state/v1","WorkspaceKey":"s1/r/law","UpdatedAt":"2026-12-0{{(i == newest ? 2 : 1)}}T00:00:00Z","Resources":[]}""");
            foreach (var disambiguate in new[] { false, true })
                Assert.Equal(paths[newest], MultiWorkspaceOrchestrator.WorkspaceStatePath(Path.Combine(_dir, "state.json"), target, disambiguate, workspace));
        }
    }

    [Fact]
    public async Task AStoppedRollout_ReportsEveryWorkspace()
    {
        using var stop = new CancellationTokenSource();
        var manifest = new DroverManifest { Name = "fleet", AnalyticRules = [WriteRule()] };
        var outcomes = await new MultiWorkspaceOrchestrator().ExecuteFleetAsync(manifest, _dir, [Target("a"), Target("b"), Target("c")], t =>
        {
            if (t.WorkspaceName == "b") stop.Cancel();
            return new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);
        }, false, new DeployOptions { MaxConcurrency = 1 }, ct: stop.Token);
        Assert.Equal(["s-a", "s-b", "s-c"], outcomes.Select(o => o.TargetName));
        Assert.True(outcomes[0].Succeeded, outcomes[0].ErrorMessage);
        Assert.False(outcomes[1].Succeeded);
        Assert.Equal("Not started: the rollout was stopped.", outcomes[2].ErrorMessage);

        var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
        Console.SetOut(stdout); Console.SetError(stderr);
        try { Assert.Equal(130, await Program.RunFleetAsync(manifest, "drover.yaml", _dir, [Target("a"), Target("b")], [], false, new DeployOptions(), stop.Token, t => new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName))); }
        finally { Console.SetOut(oldOut); Console.SetError(oldErr); }
        Assert.Contains("[FAIL] s-b (b)", stdout.ToString());
        Assert.Contains("0 of 2 workspace(s) done", stderr.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task APlanForSeveralWorkspaces_NamesEachFindingOnce(bool json)
    {
        var (oldOut, stdout) = (Console.Out, new StringWriter());
        Console.SetOut(stdout);
        try
        {
            await Program.RunFleetAsync(new() { Name = "fleet", AnalyticRules = [WriteRule(), "./rulez"] }, "drover.yaml", _dir, [Target("a"), Target("b")], json ? new() { ["json"] = "true" } : [], true, new DeployOptions(), default,
                t => new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName));
        }
        finally { Console.SetOut(oldOut); }
        Assert.Equal(2, stdout.ToString().Split("./rulez").Length);
        if (json) System.Text.Json.JsonDocument.Parse(stdout.ToString());
    }

    [Fact]
    public async Task ATimeoutInOneWorkspace_DoesNotEndTheRollout()
    {
        var outcomes = await new MultiWorkspaceOrchestrator().ExecuteFleetAsync(new() { Name = "fleet", AnalyticRules = [WriteRule()] }, _dir, [Target("a"), Target("b"), Target("c")],
            t => t.WorkspaceName == "b" ? throw new TaskCanceledException("no answer") : new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName), false, new DeployOptions { MaxConcurrency = 1 });
        Assert.Equal([true, false, true], outcomes.Select(o => o.Succeeded));
        Assert.Contains("timed out", outcomes[1].ErrorMessage);
    }

    [Fact]
    public async Task EachTarget_SignsInToItsOwnTenant()
    {
        var targets = MultiWorkspaceOrchestrator.LoadTargetsFile(Write("targets.yaml", "- { subscriptionId: s, resourceGroupName: r, workspaceName: a, tenantId: tenant-a }\n- { subscriptionId: s, resourceGroupName: r, workspaceName: b }\n"));
        var tenants = new System.Collections.Concurrent.ConcurrentDictionary<string, string>();
        await new MultiWorkspaceOrchestrator().ExecuteFleetAsync(new() { Name = "fleet", AnalyticRules = [WriteRule()] }, _dir, targets, t => { tenants[t.WorkspaceName] = t.TenantId ?? "(own)"; return new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName); }, true, new() { DryRun = true });
        Assert.Equal("tenant-a", tenants["a"]);
        Assert.Equal("(own)", tenants["b"]);
    }

    [Fact]
    public async Task PipelineOutput_CoversEveryWorkspaceAndHidesSensitiveIndicators()
    {
        WriteRule();
        Write("ti.csv", "value,type,name,tlp\nsecret-c2.example,domain-name,Secret Campaign,TLP:RED\n");
        var manifestPath = Write("drover.yaml", "name: fleet\nanalyticRules: [./rule.yaml]\nthreatIntel:\n  - path: ./ti.csv\n");
        var manifest = new BundleOrchestrator().LoadManifest(manifestPath);
        var targets = MultiWorkspaceOrchestrator.LoadTargetsFile(Write("targets.yaml", TwoTargets));
        string summary = Path.Combine(_dir, "out", "summary.md"), junit = Path.Combine(_dir, "out", "junit.xml");
        var opts = new Dictionary<string, string> { ["ado"] = "true", ["diff"] = "true", ["summary"] = summary, ["junit"] = junit };
        ISentinelClient Client(SentinelWorkspaceTarget t) => t.WorkspaceName == "ws-prod" ? throw new InvalidOperationException("cannot reach Secret Campaign host secret-c2.example") : new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);

        var previous = Console.Out; var console = new StringWriter(); Console.SetOut(console);
        int exit;
        try { exit = await Program.RunFleetAsync(manifest, manifestPath, _dir, targets, opts, true, new() { DryRun = true }, default, Client); }
        finally { Console.SetOut(previous); }

        Assert.Equal(2, exit);
        var text = console.ToString();
        Assert.Contains("##vso[task.logissue type=error]prod (ws-prod): cannot reach [REDACTED", text);
        Assert.Contains("##vso[task.setvariable variable=DROVER_CREATE_COUNT;isOutput=true]1", text);
        Assert.Contains("##vso[task.uploadsummary]", text);
        var markdown = File.ReadAllText(summary);
        Assert.Contains("| OK (canary) | test | ws-test |", markdown);
        Assert.Contains("| FAILED | prod | ws-prod |", markdown);
        Assert.Contains("Fleet Rule", markdown);
        var suites = XDocument.Load(junit).Root!.Elements("testsuite").ToList();
        Assert.Equal(2, suites.Count);
        Assert.Equal("1", suites[1].Attribute("failures")!.Value);
        foreach (var output in new[] { text, markdown, File.ReadAllText(junit) })
        {
            Assert.DoesNotContain("Secret Campaign", output);
            Assert.DoesNotContain("secret-c2.example", output);
        }
    }
}
