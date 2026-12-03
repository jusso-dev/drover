using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class AgentResponseCommandTests
{
    private static AnalyticRuleDefinition Rule(string id, string name, bool enabled = true) =>
        new() { Id = id, DisplayName = name, Enabled = enabled, Query = "SigninLogs | take 1", Severity = "High" };

    private static InMemorySentinelClient Seeded()
    {
        var c = new InMemorySentinelClient();
        c.AnalyticRules.Add(Rule("11111111-1111-1111-1111-111111111111", "Brute force against Azure Portal"));
        c.AnalyticRules.Add(Rule("22222222-2222-2222-2222-222222222222", "Brute force attack against a Cloud PC"));
        c.AnalyticRules.Add(Rule("33333333-3333-3333-3333-333333333333", "Password spray", enabled: false));
        return c;
    }

    [Fact]
    public void Match_PrefersIdThenExactNameThenWildcard()
    {
        var live = Seeded().AnalyticRules;
        Assert.Equal("Password spray", Assert.Single(AnalyticRuleOperations.Match(live, "33333333-3333-3333-3333-333333333333")).DisplayName);
        Assert.Equal("Password spray", Assert.Single(AnalyticRuleOperations.Match(live, "password SPRAY")).DisplayName);
        Assert.Equal(2, AnalyticRuleOperations.Match(live, "Brute force*").Count);
        Assert.Empty(AnalyticRuleOperations.Match(live, "Brute force")); // no wildcard -> exact only, never a surprise substring hit
    }

    [Fact]
    public void Select_ReportsAmbiguousAndNotFoundWithoutAllMatches()
    {
        var live = Seeded().AnalyticRules;
        var sel = AnalyticRuleOperations.Select(live, ["Brute force*", "nope"], allowMultiple: false);
        Assert.False(sel.IsComplete);
        Assert.Equal(2, sel.Ambiguous["Brute force*"].Count);
        Assert.Equal("nope", Assert.Single(sel.NotFound));
        Assert.Empty(sel.Rules);

        var all = AnalyticRuleOperations.Select(live, ["Brute force*", "11111111-1111-1111-1111-111111111111"], allowMultiple: true);
        Assert.True(all.IsComplete);
        Assert.Equal(2, all.Rules.Count); // de-duplicated by id
    }

    [Fact]
    public async Task RulesDisable_DryRunWritesNothing_LiveDisables()
    {
        var c = Seeded();
        Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "disable", ["Brute force*"], new() { ["all-matches"] = "true", ["dry-run"] = "true" }, default));
        Assert.Empty(c.WriteCalls);
        Assert.All(c.AnalyticRules.Where(r => r.DisplayName.StartsWith("Brute")), r => Assert.True(r.Enabled));

        Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "disable", ["Brute force*"], new() { ["all-matches"] = "true" }, default));
        Assert.All(c.AnalyticRules.Where(r => r.DisplayName.StartsWith("Brute")), r => Assert.False(r.Enabled));
        Assert.True(c.AnalyticRules.Single(r => r.DisplayName == "Password spray").Enabled == false);
    }

    [Fact]
    public async Task RulesEnable_AmbiguousSelectorExitsFourAndChangesNothing()
    {
        var c = Seeded();
        Assert.Equal(4, await Drover.Cli.Program.RunRulesCoreAsync(c, "disable", ["Brute force*"], new(), default));
        Assert.Equal(4, await Drover.Cli.Program.RunRulesCoreAsync(c, "enable", ["does-not-exist"], new(), default));
        Assert.Empty(c.WriteCalls);
    }

    [Fact]
    public async Task RulesDelete_BacksUpReimportableYamlThenDeletes()
    {
        var c = Seeded(); var backup = Directory.CreateTempSubdirectory("drover-bk").FullName;
        try
        {
            Assert.Equal(0, await Drover.Cli.Program.RunRulesCoreAsync(c, "delete", ["Password spray"], new() { ["yes"] = "true", ["backup-dir"] = backup }, default));
            Assert.DoesNotContain(c.AnalyticRules, r => r.DisplayName == "Password spray");
            var file = Assert.Single(Directory.GetFiles(backup, "*.yaml"));
            var restored = Assert.Single(ContentLoaders.LoadAnalyticRules(file));
            Assert.Equal("33333333-3333-3333-3333-333333333333", restored.ResolveRuleId());
            Assert.Equal("Password spray", restored.DisplayName);
            Assert.Equal("SigninLogs | take 1", restored.Query.Trim());
        }
        finally { Directory.Delete(backup, true); }
    }

    [Fact]
    public async Task RestSetEnabled_PatchesLiveResourceAndKeepsUnmodelledProperties()
    {
        const string ruleId = "44444444-4444-4444-4444-444444444444";
        JsonObject? putBody = null;
        var handler = new Stub(req =>
        {
            if (req.Method == HttpMethod.Get)
                return Json($$$"""{"id":"x","name":"{{{ruleId}}}","etag":"\"e1\"","kind":"Scheduled","properties":{"displayName":"R","enabled":true,"query":"T | take 1","severity":"High","sentinelEntitiesMappings":[{"columnName":"Acct"}],"lastModifiedUtc":"2026-01-01T00:00:00Z"}}""");
            putBody = JsonNode.Parse(req.Content!.ReadAsStringAsync().Result) as JsonObject;
            return Json("{}");
        });
        using var http = new HttpClient(handler);
        using var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws", Location = "australiaeast" }, new StaticAccessTokenProvider("t"), http, new SentinelClientOptions { MaxRetries = 0, ArmWriteRequestsPerMinute = 0 });

        await client.SetAnalyticRuleEnabledAsync(new AnalyticRuleDefinition { Id = ruleId, DisplayName = "R" }, false);

        var props = putBody!["properties"]!.AsObject();
        Assert.False(props["enabled"]!.GetValue<bool>());
        Assert.Equal("T | take 1", props["query"]!.GetValue<string>());
        Assert.NotNull(props["sentinelEntitiesMappings"]);
        Assert.Null(props["lastModifiedUtc"]);
        Assert.Equal("\"e1\"", putBody["etag"]!.GetValue<string>());
        Assert.Equal("Scheduled", putBody["kind"]!.GetValue<string>());
    }

    [Fact]
    public void BuildIndicators_RefangsRevokesAndRejectsBareWords()
    {
        var add = Drover.Cli.Program.BuildIndicators(false, ["198.51.100.42", "evil[.]example[.]org", "typo"], new() { ["confidence"] = "90" }, out var err);
        Assert.Null(err);
        Assert.Equal(2, add.Count);
        Assert.Contains(add, i => i.RawValue == "evil.example.org" && i.Confidence == 90 && !i.Revoked);

        var rev = Drover.Cli.Program.BuildIndicators(true, ["198.51.100.42"], new() { ["reason"] = "FP" }, out err);
        var r = Assert.Single(rev);
        Assert.True(r.Revoked); Assert.Equal(0, r.Confidence); Assert.Equal("FP", r.Description);
        Assert.Equal(add.Single(i => i.RawValue == "198.51.100.42").ResolveStixId(), r.ResolveStixId()); // same STIX id => revokes the original

        Drover.Cli.Program.BuildIndicators(false, ["typo"], new(), out err);
        Assert.NotNull(err);
        Drover.Cli.Program.BuildIndicators(false, ["1.2.3.4"], new() { ["confidence"] = "500" }, out err);
        Assert.NotNull(err);
    }

    private static HttpResponseMessage Json(string s) => new(HttpStatusCode.OK) { Content = new StringContent(s, Encoding.UTF8, "application/json") };
    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(fn(request));
    }
}
