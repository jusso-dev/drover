using Drover.Core.AzureDevOps;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class FailureSummaryTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-failure").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private static readonly string[] Where = ["--subscription", "00000000-0000-0000-0000-000000000000", "--rg", "rg", "--workspace", "ws", "--token", "fake"];

    private string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }

    private static async Task<(int Code, string Out, string Error)> Run(params string[] args)
    {
        var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
        Console.SetOut(stdout); Console.SetError(stderr);
        try { return (await Drover.Cli.Program.Main(args), stdout.ToString(), stderr.ToString()); }
        finally { Console.SetOut(oldOut); Console.SetError(oldErr); }
    }

    [Fact]
    public async Task ACommandThatStopsReplacesTheSummaryOfAnEarlierRun()
    {
        var broken = Write("broken.yaml", "name: [broken\n");
        var rule = Write("rule.yaml", "id: not a guid\nname: Bad | rule\nkind: Scheduled\nseverity: Urgent\nquery: T | take 1\nqueryFrequency: soon\nqueryPeriod: PT1H\ntriggerOperator: gt\ntriggerThreshold: 0\n");
        var list = Write("list.csv", "a;b");
        foreach (var (args, expected) in new (string[], string)[]
        {
            (["import", "analytic-rules", broken, "--dry-run", .. Where], "Invalid analytic rule YAML"),
            (["import", "analytic-rules", rule, "--dry-run", .. Where], "### Validation Notes"),
            (["import", "analytic-rules", Path.Combine(_dir, "typo.yaml"), "--dry-run", .. Where], "does not exist"),
            (["import", "watchlists", list, "--dry-run", .. Where], "DR-WL-002"),
            (["plan", broken, "--offline"], "Failed to parse"),
            (["exchange", "plan", Path.Combine(_dir, "typo.txt"), "--offline"], "does not exist"),
        })
        {
            var summary = Write("summary.md", $"{AzureDevOpsReporter.PrCommentMarker}\n## An earlier plan\n");
            var (code, stdout, _) = await Run([.. args, "--ado", $"--summary={summary}"]);
            Assert.NotEqual(0, code);
            var text = File.ReadAllText(summary);
            Assert.StartsWith(AzureDevOpsReporter.PrCommentMarker, text);
            Assert.Contains("## Drover could not finish", text);
            Assert.DoesNotContain("An earlier plan", text);
            Assert.Contains(expected, text);
            Assert.Contains($"##vso[task.uploadsummary]{AzureDevOpsReporter.EscapeVsoData(summary)}", stdout);
        }
    }

    [Fact]
    public async Task ASummaryThatWasWrittenIsKept()
    {
        var manifest = Write("drover.yaml", "name: demo\nanalyticRules: []\nautomationRules: [./auto.yaml]\n");
        Write("auto.yaml", "displayName: ''\norder: 5000\n");
        var summary = Path.Combine(_dir, "summary.md");
        var (code, _, _) = await Run("plan", manifest, "--offline", "--summary", summary);
        Assert.Equal(2, code);
        Assert.Contains("## Drover Sentinel Plan", File.ReadAllText(summary));
        // Nothing is written for a command that was not asked for a summary
        await Run("plan", Path.Combine(_dir, "typo.yaml"), "--offline");
        Assert.Single(Directory.GetFiles(_dir, "*.md"));
    }

    [Fact]
    public async Task AMistypedCommandWritesNothing()
    {
        var manifest = Write("drover.yaml", "name: demo\n");
        // The name of the summary was left out, so the next word was taken for it
        Assert.NotEqual(0, (await Run("plan", "--summary", manifest)).Code);
        Assert.NotEqual(0, (await Run("import", "analytic-rules", "--summary", manifest)).Code);
        Assert.NotEqual(0, (await Run("plan", Path.Combine(_dir, "typo.yaml"), "--offline", "--summary", manifest)).Code);
        Assert.Equal("name: demo\n", File.ReadAllText(manifest));

        // A summary is recognised by its name or its first line, so a mistyped option is reported there
        var (readme, summary) = (Write("README.md", "# Rules\n"), Path.Combine(_dir, "summary.md"));
        Assert.NotEqual(0, (await Run("plan", manifest, "--redact-kq", "--summary", readme)).Code);
        Assert.Equal("# Rules\n", File.ReadAllText(readme));
        Assert.NotEqual(0, (await Run("plan", manifest, "--redact-kq", "--summary", summary)).Code);
        Assert.Contains("--redact-kq", File.ReadAllText(summary));
        Assert.NotEqual(0, (await Run("plan", manifest, "--other", "--summary", summary)).Code);
        Assert.Contains("--other", File.ReadAllText(summary));
    }

    [Fact]
    public async Task AFeedThatCannotBeReadIsNotQuoted()
    {
        var feed = Write("feed.csv", "198.51.100.7,evil.example,high\n198.51.100.8,bad.example,high\n");
        var summary = Path.Combine(_dir, "summary.md");
        var (code, _, error) = await Run(["import", "threat-intel", feed, "--dry-run", "--summary", summary, .. Where]);
        Assert.Equal(2, code);
        Assert.Contains("no indicator column", File.ReadAllText(summary));
        foreach (var text in new[] { File.ReadAllText(summary), error }) Assert.DoesNotContain("evil.example", text);
    }

    [Fact]
    public async Task TheLastSummaryNamedIsTheOneThatCounts()
    {
        var manifest = Write("drover.yaml", "name: demo\nanalyticRules: []\nautomationRules: [./auto.yaml]\n");
        Write("auto.yaml", "displayName: ''\norder: 5000\n");
        var (first, last) = (Path.Combine(_dir, "first.md"), Path.Combine(_dir, "last.md"));
        Assert.Equal(2, (await Run("plan", manifest, "--offline", "--summary", first, "--summary", last)).Code);
        Assert.False(File.Exists(first));
        Assert.Contains("## Drover Sentinel Plan", File.ReadAllText(last));
    }

    [Fact]
    public async Task AStopForConfirmationShowsWhatWouldBeDeleted()
    {
        var client = new Drover.Core.Client.InMemorySentinelClient();
        client.AnalyticRules.Add(new() { Id = "11111111-1111-4111-8111-111111111111", DisplayName = "Old rule", Query = "T | take 1" });
        var state = Path.Combine(_dir, "state.json");
        Drover.Core.Services.ReconciliationEngine.SaveState(state, new() { Resources = [new() { ResourceType = "AnalyticRule", ResourceId = "11111111-1111-4111-8111-111111111111", DisplayName = "Old rule" }] });
        var preview = await new Drover.Core.Services.BundleOrchestrator().BuildPlanAsync(new() { Name = "b" }, client, Drover.Core.Services.ReconciliationEngine.LoadState(state), true);
        var text = AzureDevOpsReporter.RenderConfirmationMarkdown(preview);
        Assert.StartsWith(AzureDevOpsReporter.PrCommentMarker, text);
        Assert.Contains("**Nothing was changed.** This would delete 1 and replace 0 item(s)", text);
        Assert.Contains("Old rule", text);
        Assert.DoesNotContain("could not finish", text);
        Assert.Contains("some may have been made", AzureDevOpsReporter.RenderFailureMarkdown("40 change(s) made", changing: true));
    }

    [Theory]
    [InlineData("plan", "--offline")]
    [InlineData("coverage")]
    [InlineData("coverage", "--json")]
    [InlineData("lint", "--defender-portal")]
    [InlineData("lint", "--asim")]
    [InlineData("tuning show")]
    public async Task WhatAManifestNamesButIsNotThereIsSaid(string command, params string[] options)
    {
        var manifest = Write("drover.yaml", "name: demo\nanalyticRules: [./rulez]\nautomationRules: [./auto.yaml]\n");
        Write("auto.yaml", "displayName: ''\norder: 5000\n");
        var (_, stdout, stderr) = await Run([.. command.Split(' '), manifest, .. options]);
        Assert.Contains("./rulez", stdout + stderr);
        if (command == "plan") Assert.Contains("  [Error] ", stdout);
        if (command == "lint")
            Assert.Contains("./rulez", System.Text.Json.JsonDocument.Parse((await Run(["lint", manifest, .. options, "--json"])).Out).RootElement.GetProperty("loadWarnings")[0].GetString());
        if (options.Contains("--json")) Assert.Contains("./rulez", System.Text.Json.JsonDocument.Parse(stdout).RootElement.GetProperty("warnings")[0].GetString());
    }

    [Fact]
    public async Task RulesOnASkipListAreCounted_AndOverlayProblemsAreShownOnce()
    {
        foreach (var n in new[] { 1, 2 }) Write($"r{n}.yaml", $"id: 11111111-1111-4111-8111-11111111111{n}\nname: Rule {n}\nkind: Scheduled\nseverity: High\nquery: T | take 1\nqueryFrequency: PT1H\nqueryPeriod: PT1H\ntriggerOperator: gt\ntriggerThreshold: 0\n");
        Write("skip.txt", "11111111-1111-4111-8111-111111111111\n11111111-1111-4111-8111-111111111112\n");
        Write("overlays.yaml", "rules:\n  no-such-rule:\n    severity: Low\n");
        var manifest = Write("drover.yaml", "name: demo\nanalyticRules: [./r1.yaml, ./r2.yaml]\nskipLists: [./skip.txt]\noverlays: [./overlays.yaml]\n");
        var coverage = await Run("coverage", manifest);
        Assert.Contains("2 rule(s) are left out by a skip list.", coverage.Error);
        Assert.DoesNotContain("Skipped 'Rule 1'", coverage.Error);
        var tuning = await Run("tuning", "show", manifest);
        Assert.Contains("PROBLEM", tuning.Out);
        Assert.DoesNotContain("no-such-rule", tuning.Error);
    }

    [Fact]
    public async Task JsonOutputStaysJson()
    {
        var summary = Path.Combine(_dir, "summary.md");
        var (_, stdout, _) = await Run("plan", Write("broken.yaml", "name: [broken\n"), "--offline", "--ado", "--json", "--summary", summary);
        using var doc = System.Text.Json.JsonDocument.Parse(stdout);
        Assert.True(File.Exists(summary));
    }

    [Theory]
    [InlineData("$(DROVER_STATE)", true)]
    [InlineData("./rules/$(Build.Team)/*.yaml", true)]
    [InlineData("--state=$(DROVER_STATE)", true)]
    [InlineData("$(drover-state)", true)]
    [InlineData("| where A matches regex 'x$(y)'", false)]
    [InlineData("$left.Id", false)]
    [InlineData("$()", false)]
    public void AnUndefinedPipelineVariableIsNotAValue(string arg, bool found)
    {
        Assert.Equal(found, Drover.Cli.Program.UndefinedVariable(["plan", "drover.yaml", arg], n => n == "TF_BUILD" ? "True" : null) is not null);
        Assert.Null(Drover.Cli.Program.UndefinedVariable(["plan", "drover.yaml", arg], _ => null));
    }

    [Fact]
    public async Task AnUndefinedPipelineVariableStopsTheCommand()
    {
        var saved = Environment.GetEnvironmentVariable("TF_BUILD");
        try
        {
            Environment.SetEnvironmentVariable("TF_BUILD", "True");
            var summary = Path.Combine(_dir, "summary.md");
            var (code, _, error) = await Run("plan", Write("drover.yaml", "name: demo\nanalyticRules: []\n"), "--offline", "--summary", summary, "--state", "$(DROVER_STATE)");
            Assert.Equal(1, code);
            Assert.Contains("'$(DROVER_STATE)' was given", File.ReadAllText(summary));
            Assert.Contains("'$(DROVER_STATE)' was given, but that pipeline variable is not defined", error);
        }
        finally { Environment.SetEnvironmentVariable("TF_BUILD", saved); }
    }
}
