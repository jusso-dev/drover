using System.Net;
using System.Text;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// Content first deployed by a native PowerShell release up to 0.3.0 is live under names the CLI never derived. The legacy names
/// below were written by that release, not computed by the code under test.
/// </summary>
public sealed class DeployedNameTests
{
    private const string OldRule = "bdfd76a0-bd9e-5f1b-8aff-62ee4e8f6844", NewRule = "16c80b86-9a30-52e5-9b56-21a91f177177";
    private const string OldSlug = "my-rule", NewSlug = "9a99753f-23a5-5d01-ae47-1b451cc3944b";
    private const string OldHunt = "b920e026-a255-51e3-bd14-98e054085676", NewHunt = "drover-hunt-45a73825b09f5f58861e6f1dc1f6df49";
    private const string OldParser = "66aac477-5b3d-5160-a806-f0b41cab47f5", NewParser = "drover-parser-66aac4775b3d5160a806f0b41cab47f5";
    private const string OldAuto = "8d57cd95-55d1-5700-b077-bb17afb6e946", NewAuto = "c91cd999-e9dc-54b0-b211-b5741987db6e";
    private const string Book = "e56eb50e-6c7a-5180-bcbc-e1082f12f617";

    private static AnalyticRuleDefinition Rule(string id, string name) => new() { Id = id, DisplayName = name, Severity = "High", Query = "SecurityEvent | take 1" };
    private static AutomationRuleDefinition Auto(string id) => new() { Id = id, DisplayName = "Upgrade Auto", Actions = [new() { Severity = "Low" }] };

    private static DroverBundle Bundle()
    {
        var b = new DroverBundle { Name = "upgrade" };
        b.AnalyticRules.AddRange([Rule("", "Upgrade Rule"), Rule("my-rule", "Slug Rule")]);
        b.HuntingQueries.Add(new() { DisplayName = "Upgrade Hunt", Query = "SecurityEvent" });
        b.Parsers.Add(new() { DisplayName = "Upgrade Parser", FunctionAlias = "fUpgrade", Query = "SecurityEvent" });
        b.AutomationRules.Add(Auto(""));
        b.Workbooks.Add(new() { DisplayName = "Upgrade Book" });
        return b;
    }

    private static InMemorySentinelClient Workspace(bool old, string name = "ws-upgrade")
    {
        var c = new InMemorySentinelClient(workspaceName: name);
        c.AnalyticRules.AddRange([Rule(old ? OldRule : NewRule, "Upgrade Rule"), Rule(old ? OldSlug : NewSlug, "Slug Rule")]);
        c.HuntingQueries.Add(new() { Id = old ? OldHunt : NewHunt, DisplayName = "Upgrade Hunt", Query = "SecurityEvent" });
        c.Parsers.Add(new() { Id = old ? OldParser : NewParser, DisplayName = "Upgrade Parser", FunctionAlias = "fUpgrade", Query = "SecurityEvent" });
        c.AutomationRules.Add(Auto(old ? OldAuto : NewAuto));
        c.Workbooks.Add(new() { Id = Book, DisplayName = "Upgrade Book" });
        return c;
    }

    private static int Live(InMemorySentinelClient c) => c.AnalyticRules.Count + c.HuntingQueries.Count + c.Parsers.Count + c.AutomationRules.Count + c.Workbooks.Count;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Plan_FindsContentUnderEitherGenerationOfNames(bool old)
    {
        var plan = await new BundleOrchestrator().BuildPlanAsync(Bundle(), Workspace(old));

        Assert.All(plan.Items, i => Assert.True(i.Operation == PlanOperation.Unchanged, $"{i.DisplayName}: {i.Operation} {i.Reason}"));
        string[] expected = old ? [OldRule, OldSlug, OldHunt, OldParser, OldAuto, Book] : [NewRule, NewSlug, NewHunt, NewParser, NewAuto, Book];
        Assert.Equal(expected.Order(StringComparer.Ordinal), plan.Items.Select(i => i.ResourceId).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Deploy_UpdatesOldContentInPlace(bool force)
    {
        var client = Workspace(old: true); var before = Live(client);
        var bundle = Bundle(); bundle.AnalyticRules[0].Query = "SecurityEvent | take 2"; bundle.AnalyticRules[1].Query = "SecurityEvent | take 3";

        var summary = await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions { Force = force });

        Assert.True(summary.AllSucceeded);
        Assert.Equal(before, Live(client));
        Assert.Contains(client.AnalyticRules, r => DeployedNames.LiveName(r) == OldRule && r.Query.EndsWith("take 2", StringComparison.Ordinal));
        Assert.Contains(client.AnalyticRules, r => DeployedNames.LiveName(r) == OldSlug && r.Query.EndsWith("take 3", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Deploy_WithReviewedPlanAndSingleWritesNeverDuplicates()
    {
        var client = Workspace(old: true); var before = Live(client); var orchestrator = new BundleOrchestrator();
        var bundle = Bundle();
        var offline = await orchestrator.BuildPlanAsync(bundle);
        await orchestrator.DeployBundleAsync(bundle, client, new DeployOptions { ReviewedPlan = offline });

        var fresh = Bundle();
        foreach (var r in fresh.AnalyticRules) await client.UpsertAnalyticRuleAsync(r);
        await client.UpsertHuntingQueryAsync(fresh.HuntingQueries[0]);
        await client.UpsertParserAsync(fresh.Parsers[0]);
        await client.UpsertAutomationRuleAsync(fresh.AutomationRules[0]);

        Assert.Equal(before, Live(client));
    }

    [Fact]
    public async Task Prune_KeepsBundleContentThatOldStateTracksUnderOldNames()
    {
        var client = Workspace(old: true); client.AnalyticRules.Add(Rule("22222222-2222-4222-8222-222222222222", "Gone"));
        var state = new DroverStateManifest();
        foreach (var (type, id) in new[] { ("AnalyticRule", OldRule), ("AnalyticRule", OldSlug), ("HuntingQuery", OldHunt), ("KqlParser", OldParser), ("AutomationRule", OldAuto), ("Workbook", Book), ("AnalyticRule", "22222222-2222-4222-8222-222222222222") })
            state.Resources.Add(new() { ResourceType = type, ResourceId = id, DisplayName = "x" });

        foreach (var target in new ISentinelClient?[] { client, null })
        {
            var plan = await new BundleOrchestrator().BuildPlanAsync(Bundle(), target, state, includeOrphans: true, skipExistingEnabledAnalyticRules: false);
            Assert.Equal("22222222-2222-4222-8222-222222222222", Assert.Single(plan.Items, i => i.Operation == PlanOperation.Delete).ResourceId);
        }
    }

    [Fact]
    public async Task Plan_WarnsAndDeletesNothingWhenBothCopiesAreLive()
    {
        var client = Workspace(old: true); client.AnalyticRules.Add(Rule(NewRule, "Upgrade Rule"));
        var state = new DroverStateManifest(); state.Resources.Add(new() { ResourceType = "AnalyticRule", ResourceId = OldRule, DisplayName = "Upgrade Rule" });

        var plan = await new BundleOrchestrator().BuildPlanAsync(Bundle(), client, state, includeOrphans: true, skipExistingEnabledAnalyticRules: false);

        Assert.Equal(NewRule, plan.Items.Single(i => i.DisplayName == "Upgrade Rule").ResourceId);
        Assert.DoesNotContain(plan.Items, i => i.Operation == PlanOperation.Delete);
        Assert.Contains(OldRule, Assert.Single(plan.Validation.Issues, i => i.Code == "DR-ID-001").Message);
    }

    [Fact]
    public async Task Names_AreResolvedPerWorkspaceAndNeverSerialised()
    {
        var rule = Rule("", "Upgrade Rule");
        await Workspace(old: true, "ws-old").UpsertAnalyticRuleAsync(rule);
        Assert.Equal(OldRule, rule.ResolveRuleId());
        await new InMemorySentinelClient(workspaceName: "ws-fresh").UpsertAnalyticRuleAsync(rule);
        Assert.Equal(NewRule, rule.ResolveRuleId());

        Assert.DoesNotContain("deployed", JsonSerializer.Serialize(rule), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("deployed", DriftService.SerializeRuleForRepo(rule), StringComparison.OrdinalIgnoreCase);
        Assert.Contains(OldRule, rule.KnownIds());
    }

    [Fact]
    public async Task RestClient_WritesToTheLegacyNameOnlyWhenItIsTheOneThatExists()
    {
        async Task<List<string>> Calls(params string[] live)
        {
            var calls = new List<string>();
            var handler = new Stub(req =>
            {
                var name = req.RequestUri!.AbsolutePath.Split('/')[^1];
                calls.Add($"{req.Method} {name}");
                return req.Method == HttpMethod.Get && !live.Contains(name)
                    ? new(HttpStatusCode.NotFound) { Content = new StringContent("{}") }
                    : new(HttpStatusCode.OK) { Content = new StringContent($$"""{ "name": "{{name}}", "kind": "Scheduled", "properties": { } }""", Encoding.UTF8, "application/json") };
            });
            using var http = new HttpClient(handler);
            using var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws", Location = "australiaeast" }, new StaticAccessTokenProvider("tok"), http);
            await client.UpsertAnalyticRuleAsync(Rule("", "Upgrade Rule"));
            return calls;
        }

        Assert.Equal($"PUT {OldRule}", (await Calls(OldRule))[^1]);
        Assert.Equal($"PUT {NewRule}", (await Calls(OldRule, NewRule))[^1]);
        Assert.Equal($"PUT {NewRule}", (await Calls())[^1]);
    }

    [Fact]
    public async Task LiveRulesKeepNamesThatAreNotGuids()
    {
        var client = new InMemorySentinelClient(); client.AnalyticRules.Add(new() { Id = "BuiltInFusion", DisplayName = "Advanced Multistage Attack Detection", Kind = "Fusion", Enabled = true });
        var live = Assert.Single(await client.ListAnalyticRulesAsync());

        Assert.Equal("BuiltInFusion", live.ResolveRuleId());
        await ((ISentinelClient)client).SetAnalyticRuleEnabledAsync(live, false);
        Assert.False(Assert.Single(client.AnalyticRules).Enabled);
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(fn(request));
    }
}
