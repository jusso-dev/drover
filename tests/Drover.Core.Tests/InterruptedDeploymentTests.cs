using System.Net;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class InterruptedDeploymentTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-stop-").FullName;
    private string StatePath => Path.Combine(_dir, "state.json");
    public void Dispose() => Directory.Delete(_dir, true);

    private const string First = "11111111-1111-4111-8111-111111111111", Second = "22222222-2222-4222-8222-222222222222", Third = "33333333-3333-4333-8333-333333333333";
    private static AnalyticRuleDefinition Rule(string id, string kind = "Scheduled") => new() { Id = id, DisplayName = $"Rule {id[0]}", Kind = kind, Query = "SigninLogs | take 1", Severity = "Low" };
    private static DroverBundle Bundle(params AnalyticRuleDefinition[] rules) => new() { Name = "b", AnalyticRules = [.. rules] };
    private IEnumerable<string> Tracked() => ReconciliationEngine.LoadState(StatePath).Resources.Select(r => r.ResourceId);

    private sealed class Api(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage?>> answer, List<string> puts) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            if (r.Method == HttpMethod.Put) lock (puts) puts.Add(r.RequestUri!.AbsolutePath.Split('/')[^1]);
            if (await answer(r, ct) is { } own) return own;
            var single = r.Method == HttpMethod.Get && r.RequestUri!.AbsolutePath.Contains("alertRules/");
            return new(single ? HttpStatusCode.NotFound : HttpStatusCode.OK) { Content = new StringContent(r.Method == HttpMethod.Get ? "{\"value\":[]}" : "{}") };
        }
    }

    private static SentinelRestClient Client(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage?>> answer, List<string> puts) =>
        new(new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w" }, new StaticAccessTokenProvider("t"), new HttpClient(new Api(answer, puts)) { Timeout = TimeSpan.FromMilliseconds(250) }, new SentinelClientOptions { MaxRetries = 2, BaseRetryDelay = TimeSpan.FromMilliseconds(5) });

    [Fact]
    public async Task ATimeout_IsRetriedAndFailsOnlyThatItem()
    {
        var puts = new List<string>();
        using var client = Client(async (r, ct) => { if (r.Method == HttpMethod.Put && r.RequestUri!.AbsolutePath.EndsWith(First)) await Task.Delay(Timeout.Infinite, ct); return null; }, puts);
        var summary = await new BundleOrchestrator().DeployBundleAsync(Bundle(Rule(First), Rule(Second)), client, new DeployOptions { StatePath = StatePath, MaxConcurrency = 1 });
        Assert.Contains("did not answer within 0.3 seconds", Assert.Single(summary.Results, r => !r.Succeeded).Message);
        Assert.Equal([First, First, First, Second], puts);
        Assert.Equal([Second], Tracked());
    }

    [Fact]
    public async Task AStoppedRun_RecordsWhatItDidAndTheNextRunFinishes()
    {
        ReconciliationEngine.SaveState(StatePath, new() { WorkspaceKey = "s/r/w", Resources = [new() { ResourceType = "AnalyticRule", ResourceId = "old-rule", DisplayName = "Old" }] });
        using var stop = new CancellationTokenSource(); var puts = new List<string>();
        using (var client = Client((r, _) => { if (r.Method == HttpMethod.Put && r.RequestUri!.AbsolutePath.EndsWith(Second)) stop.Cancel(); return Task.FromResult<HttpResponseMessage?>(null); }, puts))
        {
            var stopped = await Assert.ThrowsAsync<DeploymentStoppedException>(() => new BundleOrchestrator().DeployBundleAsync(Bundle(Rule(First), Rule(Second), Rule(Third)), client, new DeployOptions { StatePath = StatePath, MaxConcurrency = 1, Prune = true }, stop.Token));
            Assert.Contains("Run it again to do the rest", stopped.Message);
        }
        // The second may have reached Azure, so it is tracked. The third was never sent, and the old rule was not pruned yet.
        Assert.Equal([First, Second], puts);
        Assert.Equal([First, Second, "old-rule"], Tracked());

        using var again = Client((_, _) => Task.FromResult<HttpResponseMessage?>(null), puts);
        await new BundleOrchestrator().DeployBundleAsync(Bundle(Rule(First), Rule(Second), Rule(Third)), again, new DeployOptions { StatePath = StatePath, MaxConcurrency = 1, Prune = true });
        Assert.Equal([First, Second, Third], Tracked());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AChangedKind_NeverDeletesTheLiveRuleFirst(bool force)
    {
        var orch = new BundleOrchestrator(); var client = new InMemorySentinelClient();
        await orch.DeployBundleAsync(Bundle(Rule(First)), client, new DeployOptions { StatePath = StatePath });
        client.WriteCalls.Clear();
        if (!force)
        {
            var refused = Assert.Single((await orch.DeployBundleAsync(Bundle(Rule(First, "NRT")), client, new DeployOptions { StatePath = StatePath, Prune = true })).Results);
            Assert.Equal((false, "Failed"), (refused.Succeeded, refused.Action));
            Assert.Contains("cannot turn a Scheduled rule into a NRT rule", refused.Message);
            Assert.Empty(client.WriteCalls);
        }
        else
        {
            var sent = new List<string>();
            using var rest = Client((r, _) => { lock (sent) sent.Add(r.Method.Method); return Task.FromResult<HttpResponseMessage?>(r.Method == HttpMethod.Get && r.RequestUri!.AbsolutePath.Contains("alertRules/") ? new(HttpStatusCode.OK) { Content = new StringContent("{\"kind\":\"Scheduled\",\"properties\":{}}") } : null); }, []);
            Assert.Contains("Give this rule a new id", (await Assert.ThrowsAsync<InvalidOperationException>(() => rest.UpsertAnalyticRuleAsync(Rule(First, "NRT")))).Message);
            Assert.DoesNotContain("DELETE", sent);
        }

        // The way the message describes: the new rule first, then the old one goes
        client.WriteCalls.Clear();
        await orch.DeployBundleAsync(Bundle(Rule(Second, "NRT")), client, new DeployOptions { StatePath = StatePath, Prune = true });
        Assert.Equal(["AnalyticRule:Rule 2", $"DeleteAnalyticRule:{First}"], client.WriteCalls);
        Assert.Equal("NRT", Assert.Single(client.AnalyticRules).Kind);
    }

    [Theory]
    [InlineData("K2", true)]
    [InlineData("K3", false)]
    public async Task AFileWithoutRows_NeverEmptiesAReplacedWatchlist(string newKey, bool replaced)
    {
        var sent = new List<string>();
        using var client = Client(async (r, ct) =>
        {
            var path = r.RequestUri!.AbsolutePath;
            if (r.Method != HttpMethod.Get) sent.Add($"{r.Method} {(r.Content is null ? "" : await r.Content.ReadAsStringAsync(ct))}");
            if (r.Method != HttpMethod.Get || !path.Contains("/watchlists/Vip")) return null;
            return new(HttpStatusCode.OK) { Content = new StringContent(path.EndsWith("/watchlistItems") ? """{ "value": [ { "name": "1", "properties": { "itemsKeyValue": { "K1": "x", "K2": "y" } } } ] }""" : """{ "properties": { "itemsSearchKey": "K1" } }""") };
        }, []);
        var upsert = () => client.UpsertWatchlistAsync(new() { Alias = "Vip", DisplayName = "VIP", ItemsSearchKey = newKey });
        if (!replaced) { Assert.Contains("some of the 1 live rows have no value for the new search key 'K3'", (await Assert.ThrowsAsync<InvalidOperationException>(upsert)).Message); Assert.Empty(sent); return; }
        await upsert();
        Assert.Equal(2, sent.Count);
        Assert.Contains("y,x", sent[1]);
    }

    [Theory]
    [InlineData(0, false, "K2")]
    [InlineData(2, false, "K2")] // the deletion was still finishing
    [InlineData(0, true, "K1")]
    public async Task AReplacedWatchlist_IsPutBackWhenTheNewOneFails(int conflicts, bool rejectNew, string keyAtTheEnd)
    {
        System.Text.Json.Nodes.JsonObject? live = System.Text.Json.Nodes.JsonNode.Parse("""{ "properties": { "displayName": "VIP", "itemsSearchKey": "K1", "defaultDuration": "P30D", "labels": ["a"] } }""")!.AsObject();
        async Task<HttpResponseMessage?> Answer(HttpRequestMessage r, CancellationToken ct)
        {
            static HttpResponseMessage Reply(HttpStatusCode code, string body) => new(code) { Content = new StringContent(body) };
            var path = r.RequestUri!.AbsolutePath;
            if (path.EndsWith("/watchlistItems")) return Reply(HttpStatusCode.OK, """{ "value": [ { "name": "1", "properties": { "itemsKeyValue": { "K1": "x", "K2": "y" } } } ] }""");
            if (!path.EndsWith("/watchlists/Vip")) return null;
            if (r.Method == HttpMethod.Get) return live is null ? Reply(HttpStatusCode.NotFound, "") : Reply(HttpStatusCode.OK, live.ToJsonString());
            if (r.Method == HttpMethod.Delete) { live = null; return Reply(HttpStatusCode.NoContent, ""); }
            if (conflicts-- > 0) return Reply(HttpStatusCode.Conflict, "{}");
            var body = System.Text.Json.Nodes.JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!.AsObject();
            if (rejectNew && body["properties"]!["itemsSearchKey"]!.GetValue<string>() == "K2") return Reply(HttpStatusCode.BadRequest, """{ "error": { "code": "BadRequest", "message": "no" } }""");
            live = body; return Reply(HttpStatusCode.OK, "{}");
        }
        using var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w" }, new StaticAccessTokenProvider("t"), new HttpClient(new Api(Answer, [])), new SentinelClientOptions { MaxRetries = 0, LroPollInterval = TimeSpan.FromMilliseconds(5) });
        var wanted = new WatchlistDefinition { Alias = "Vip", DisplayName = "VIP", ItemsSearchKey = "K2", Items = [new() { ["K1"] = "x", ["K2"] = "z" }] };
        if (rejectNew) Assert.Contains("The previous version was put back (1 rows)", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.UpsertWatchlistAsync(wanted))).Message);
        else await client.UpsertWatchlistAsync(wanted);

        var props = live!["properties"]!;
        Assert.Equal(keyAtTheEnd, props["itemsSearchKey"]!.GetValue<string>());
        Assert.Contains(rejectNew ? "x,y" : "z,x", props["rawContent"]!.GetValue<string>());
        if (rejectNew) Assert.Equal("P30D", props["defaultDuration"]!.GetValue<string>());
    }

    [Fact]
    public async Task AReviewedPlan_IsRefusedWhenItWouldOverwriteALaterPortalChange()
    {
        static AnalyticRuleDefinition Named(string id, string severity, string query) { var r = Rule(id); r.Severity = severity; r.Query = query; return r; }
        var client = new InMemorySentinelClient(); var plan = Path.Combine(_dir, "plan.json"); var orch = new BundleOrchestrator();
        client.AnalyticRules.AddRange([Named(First, "Low", "T | take 1"), Named(Second, "Low", "T | take 1")]);
        DroverBundle Wanted() => Bundle(Named(First, "Low", "T | take 2"), Named(Second, "Low", "T | take 1"), Named(Third, "Low", "T"));
        ReconciliationEngine.SaveSignedPlan(await orch.BuildPlanAsync(Wanted(), client), "b", ReconciliationEngine.BuildWorkspaceKey(client.Target), plan, content: Wanted());
        Task<int> Apply() => Drover.Cli.Program.ExecuteDeployWithClientAsync(Wanted(), client, "t", new(StringComparer.OrdinalIgnoreCase) { ["plan-in"] = plan }, new DeployOptions(), default, null, TextWriter.Null, TextWriter.Null);
        async Task Refused(string why) { Assert.Contains(why, (await Assert.ThrowsAsync<InvalidOperationException>(Apply)).Message); Assert.Empty(client.WriteCalls); }

        client.AnalyticRules[0].Severity = "High";
        await Refused("AnalyticRule 'Rule 1' was changed");
        client.AnalyticRules[0].Severity = "Low"; client.AnalyticRules[0].Query = "T | take 3";
        await Refused("AnalyticRule 'Rule 1' was changed");
        client.AnalyticRules[0].Query = "T | take 1"; client.AnalyticRules.Add(Named(Third, "High", "T"));
        await Refused("AnalyticRule 'Rule 3' exists now");
        client.AnalyticRules.RemoveAt(2);

        // The plan does not touch the second rule, so a change to it is not overwritten and does not matter
        client.AnalyticRules[1].Severity = "High";
        Assert.Equal(0, await Apply());
        Assert.Equal("High", client.AnalyticRules.Single(r => r.Id == Second).Severity);
        Assert.Equal(0, await Apply()); // applied already
    }

    /// <summary>Three batches of indicators. Returns which batches were sent, by the number of their first indicator, and the result.</summary>
    private async Task<(List<int> Sent, ItemDeploymentResult Result)> UploadAsync(Func<int, HttpResponseMessage?> answer, int confidence = 80)
    {
        var sent = new List<int>();
        using var client = Client(async (r, ct) =>
        {
            if (r.Method != HttpMethod.Post) return null;
            var first = int.Parse(System.Text.RegularExpressions.Regex.Match(await r.Content!.ReadAsStringAsync(ct), @"host(\d+)\.example").Groups[1].Value);
            sent.Add(first);
            return answer(first);
        }, []);
        client.Target.WorkspaceId = "w-id";
        var bundle = Bundle();
        for (var i = 0; i < 250; i++) bundle.ThreatIntelIndicators.Add(new() { Name = $"n{i}", Pattern = $"[domain-name:value = 'host{i}.example']", RawValue = $"host{i}.example", Confidence = confidence, FeedName = "f" });
        var summary = await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions { StatePath = StatePath, SkipValidation = true });
        return (sent, Assert.Single(summary.Results));
    }
    private static HttpResponseMessage Rejects(int record) => new(HttpStatusCode.OK) { Content = new StringContent($$"""{ "errors": [ { "recordIndex": {{record}}, "errorMessages": ["bad pattern"] } ] }""") };

    [Fact]
    public async Task RejectedIndicators_AreSentAgainAndNeverForgotten()
    {
        for (var run = 0; run < 2; run++)
        {
            var (sent, result) = await UploadAsync(first => first == 100 ? Rejects(3) : null);
            Assert.False(result.Succeeded, $"run {run}");
            Assert.Contains("rejected 1 indicator(s)", result.Message);
            Assert.Equal(run == 0 ? [0, 100, 200] : [100, 200], sent); // the first batch was fine
            Assert.Empty(ReconciliationEngine.LoadState(StatePath).ThreatIntelFeeds);
        }
        Assert.True((await UploadAsync(_ => null)).Result.Succeeded);
        Assert.Equal(250, ReconciliationEngine.LoadState(StatePath).ThreatIntelFeeds["f"].Count);
        Assert.Equal([0, 100, 200], (await UploadAsync(_ => null)).Sent); // finished, so there is nothing to carry on with
    }

    [Fact]
    public async Task AnUploadThatFailed_CarriesOnOnlyWithTheSameRecentContent()
    {
        static HttpResponseMessage? FailsAt200(int first) => first == 200 ? new(HttpStatusCode.BadRequest) { Content = new StringContent("{}") } : null;
        Assert.False((await UploadAsync(FailsAt200)).Result.Succeeded);
        var (sent, result) = await UploadAsync(_ => null);
        Assert.Equal([200], sent);
        Assert.Contains("250 indicator(s)", result.DisplayName);

        await UploadAsync(FailsAt200);
        Assert.Equal([0, 100, 200], (await UploadAsync(_ => null, confidence: 10)).Sent); // the first batches have to change too

        await UploadAsync(FailsAt200);
        var state = ReconciliationEngine.LoadState(StatePath);
        state.UploadCheckpoints.Values.Single().UpdatedAt = DateTimeOffset.UtcNow.AddDays(-2);
        ReconciliationEngine.SaveState(StatePath, state);
        Assert.Equal([0, 100, 200], (await UploadAsync(_ => null)).Sent); // what was sent then may have expired
    }

    [Fact]
    public async Task TwoDeployments_CannotUseOneStateFileAtOnce()
    {
        var orch = new BundleOrchestrator(); var started = new TaskCompletionSource(); var goOn = new TaskCompletionSource();
        using var slow = Client(async (r, _) => { if (r.Method == HttpMethod.Put) { started.TrySetResult(); await goOn.Task; } return null; }, []);
        var first = orch.DeployBundleAsync(Bundle(Rule(First)), slow, new DeployOptions { StatePath = StatePath });
        await started.Task;
        var client = new InMemorySentinelClient();
        Assert.Contains("Another deployment is using the state file", (await Assert.ThrowsAsync<InvalidOperationException>(() => orch.DeployBundleAsync(Bundle(Rule(Second)), client, new DeployOptions { StatePath = StatePath }))).Message);
        Assert.Empty(client.WriteCalls);
        await orch.DeployBundleAsync(Bundle(Rule(Second)), client, new DeployOptions { StatePath = StatePath, DryRun = true }); // changes nothing, so it need not wait
        goOn.SetResult();
        await first;

        Assert.False(File.Exists(StateLock.PathFor(StatePath)));
        Assert.Equal([First], Tracked());
        File.WriteAllText(StateLock.PathFor(StatePath), ""); // left behind by a run that was killed
        await orch.DeployBundleAsync(Bundle(Rule(First), Rule(Second)), new InMemorySentinelClient("s", "r", "w"), new DeployOptions { StatePath = StatePath });
        Assert.Equal([First, Second], Tracked());
    }

    [Fact]
    public async Task AReviewedDeletion_IsRefusedWhenTheResourceChangedSince()
    {
        var client = new InMemorySentinelClient(); var plan = Path.Combine(_dir, "plan.json"); var orch = new BundleOrchestrator();
        await orch.DeployBundleAsync(Bundle(Rule(First), Rule(Second)), client, new DeployOptions { StatePath = StatePath });
        client.WriteCalls.Clear();
        ReconciliationEngine.SaveSignedPlan(await orch.BuildPlanAsync(Bundle(Rule(First)), client, ReconciliationEngine.LoadState(StatePath), true), "b", ReconciliationEngine.BuildWorkspaceKey(client.Target), plan, content: Bundle(Rule(First)));
        Task<int> Apply(bool prune = true) => Drover.Cli.Program.ExecuteDeployWithClientAsync(Bundle(Rule(First)), client, "t", new(StringComparer.OrdinalIgnoreCase) { ["plan-in"] = plan }, new DeployOptions { StatePath = StatePath, Prune = prune }, default, null, TextWriter.Null, TextWriter.Null);

        var doomed = client.AnalyticRules.Single(r => r.Id == Second);
        doomed.Query = "SigninLogs | where ResultType == 0";
        Assert.Contains("AnalyticRule 'Rule 2', which would be deleted, was changed", (await Assert.ThrowsAsync<InvalidOperationException>(() => Apply())).Message);
        Assert.Empty(client.WriteCalls);
        Assert.Equal(0, await Apply(prune: false)); // deletes nothing, so there is nothing to protect
        doomed.Query = Rule(Second).Query;
        Assert.Equal(0, await Apply());
        Assert.Equal(First, Assert.Single(client.AnalyticRules).Id);
    }

    [Fact]
    public void APlanSavedByAnOlderVersion_IsStillValid()
    {
        var plan = new DeploymentPlan { Items = [new("AnalyticRule", "x", "X", PlanOperation.Delete, "r")] }; var path = Path.Combine(_dir, "old.json");
        ReconciliationEngine.SaveSignedPlan(plan, "b", "k", path);
        Assert.DoesNotContain("LiveDigest", File.ReadAllText(path));
        Assert.Null(ReconciliationEngine.LoadAndVerifySignedPlan(path, "k").Plan.Items[0].LiveDigest);
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(9, false)]
    public async Task AnEdit_IsMadeAgainOnWhatSomeoneElseJustSaved(int rejections, bool succeeds)
    {
        var version = 1; System.Text.Json.Nodes.JsonNode? saved = null; var puts = new List<string>();
        using var client = Client(async (r, ct) =>
        {
            // Each rejected attempt means someone saved the rule in the meantime, with another description
            if (r.Method == HttpMethod.Get) return new(HttpStatusCode.OK) { Content = new StringContent($$"""{ "etag": "e{{version}}", "kind": "Scheduled", "properties": { "enabled": true, "description": "by someone else {{version}}" } }""") };
            var body = System.Text.Json.Nodes.JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!;
            Assert.Equal($"e{version}", body["etag"]!.GetValue<string>());
            if (rejections-- > 0) { version++; return new(HttpStatusCode.PreconditionFailed) { Content = new StringContent("{}") }; }
            saved = body; return null;
        }, puts);
        var result = Assert.Single(await AnalyticRuleOperations.SetEnabledAsync(client, [Rule(First)], false, false));
        Assert.Equal(succeeds, result.Succeeded);
        Assert.Equal(3, puts.Count);
        if (!succeeds) return;
        Assert.False(saved!["properties"]!["enabled"]!.GetValue<bool>());
        Assert.Equal("by someone else 3", saved["properties"]!["description"]!.GetValue<string>());
    }

    [Fact]
    public void ARecentlyDeletedId_IsExplained()
    {
        var message = SentinelApiException.FormatMessage(HttpStatusCode.Conflict, "PUT", "u", "{\"error\":{\"code\":\"Conflict\",\"message\":\"Rule 'x' was recently deleted.\"}}", out _, out _);
        Assert.Contains("Give the rule a new id", message);
        Assert.DoesNotContain("etag", message);
    }
}
