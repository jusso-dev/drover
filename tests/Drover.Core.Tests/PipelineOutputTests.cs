using System.Net;
using System.Text;
using System.Text.Json;
using Drover.Core.AzureDevOps;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class PipelineOutputTests
{
    private const string Evil = "Evil ##vso[task.setvariable variable=INJECTED]yes";

    public static TheoryData<string, string, string, string> Cases()
    {
        var data = new TheoryData<string, string, string, string>();
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "pipeline-output.json")));
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
            data.Add(c.GetProperty("name").GetString()!, c.GetProperty("text").GetString()!, c.GetProperty("safe").GetString()!, c.GetProperty("json").GetString()!);
        return data;
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void LoggingCommandsInTextAreMadeHarmless(string name, string text, string safe, string json)
    {
        Assert.True(PipelineOutput.Neutralise(text) == safe, name);
        Assert.Equal(safe, Print(text, json: false));
        Assert.Equal(json, Print(text, json: true));
    }

    private static string Print(string text, bool json)
    {
        var (oldOut, sw) = (Console.Out, new StringWriter());
        Console.SetOut(sw);
        try
        {
            // One character at a time, so a command written in pieces has to be found
            using (PipelineOutput.ProtectConsole(json)) foreach (var c in text) Console.Write(c);
            return sw.ToString();
        }
        finally { Console.SetOut(oldOut); }
    }

    [Theory]
    [InlineData("plan", false)]
    [InlineData("plan", true)]
    [InlineData("apply", false)]
    public async Task ARuleNameCannotRunAPipelineCommand(string command, bool json)
    {
        var dir = Directory.CreateTempSubdirectory("drover-inject").FullName;
        try
        {
            var manifest = Path.Combine(dir, "drover.yaml");
            // The tactic is wrong, so the name is also in a validation error
            File.WriteAllText(manifest, "name: demo\nanalyticRules:\n  - rule.yaml\n");
            File.WriteAllText(Path.Combine(dir, "rule.yaml"), $"id: 11111111-1111-4111-8111-111111111111\nname: '{Evil}'\nseverity: High\nqueryFrequency: 1h\nqueryPeriod: 1h\ntriggerOperator: gt\ntriggerThreshold: 0\ntactics: [NotATactic]\nquery: SigninLogs | take 1\n");
            var args = new List<string> { command, manifest, "--ado" };
            args.AddRange(command == "plan" ? ["--offline"] : ["--dry-run", "--subscription", "00000000-0000-0000-0000-000000000000", "--rg", "rg", "--workspace", "ws", "--token", "fake"]);
            if (json) args.Add("--json");
            var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
            Console.SetOut(stdout); Console.SetError(stderr);
            try { await Drover.Cli.Program.Main([.. args]); }
            finally { Console.SetOut(oldOut); Console.SetError(oldErr); }

            var all = stdout.ToString() + stderr;
            Assert.Contains("INJECTED", all);
            Assert.DoesNotContain("##vso[task.setvariable variable=INJECTED", all);
            if (json) Assert.Contains(Evil, JsonDocument.Parse(stdout.ToString()).RootElement.ToString().Replace("\\u005B", "[", StringComparison.Ordinal));
            // Drover's own commands still work
            else Assert.Contains("##vso[task.setvariable variable=DROVER_ERROR_COUNT;isOutput=true]", stdout.ToString());
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ALongPullRequestCommentIsCutAtALineAndStaysReadable()
    {
        Assert.Equal("short", AzureDevOpsReporter.FitPullRequestComment("short"));
        var text = new StringBuilder("<!-- drover-sentinel-plan -->\n<details><summary>Diffs</summary>\n\n````diff\n");
        for (var i = 0; i < 400; i++) text.Append("+ line ").Append(i).Append('\n');
        text.Append("````\n</details>\n");

        var cut = AzureDevOpsReporter.FitPullRequestComment(text.ToString(), 2000);

        Assert.True(cut.Length <= 2000);
        Assert.StartsWith("<!-- drover-sentinel-plan -->", cut);
        Assert.Matches(@"\+ line \d+\n````\n\n</details>\n\n\*\*This is not the whole plan\.\*\*", cut);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "{\"message\":\"no\"}")]
    [InlineData(HttpStatusCode.OK, "<html>Sign in</html>")]
    public async Task NothingIsPostedWhenTheExistingCommentsCannotBeRead(HttpStatusCode status, string body)
    {
        var writes = 0;
        using var http = new HttpClient(new Stub(req =>
        {
            if (req.Method != HttpMethod.Get) writes++;
            return new HttpResponseMessage(status) { Content = new StringContent(body) };
        }));
        var env = new AzureDevOpsEnvironment { CollectionUri = "https://dev.azure.com/contoso/", TeamProject = "SecOps", RepositoryId = "repo", PullRequestId = "15", AccessToken = "pat" };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(env, "plan", http));

        Assert.Contains("PR #15", ex.Message);
        Assert.Equal(0, writes);
    }

    [Fact]
    public async Task EachPipelineJobKeepsItsOwnPullRequestComment()
    {
        // 71 is from an earlier version, which had one comment for all jobs
        var comments = new Dictionary<int, string> { [70] = "Looks good to me", [71] = "<!-- drover-sentinel-plan -->\nold plan" };
        using var http = new HttpClient(new Stub(req =>
        {
            if (req.Method == HttpMethod.Get)
                return Json(new { value = comments.Select(c => new { id = c.Key, comments = new object[] { new { id = 1 }, new { id = 2, content = c.Value } } }) });
            var body = JsonDocument.Parse(req.Content!.ReadAsStringAsync().GetAwaiter().GetResult()).RootElement;
            if (req.Method == HttpMethod.Post) comments[comments.Keys.Max() + 1] = body.GetProperty("comments")[0].GetProperty("content").GetString()!;
            else
            {
                Assert.EndsWith("/comments/2", req.RequestUri!.AbsolutePath);
                comments[int.Parse(req.RequestUri.Segments[^3].TrimEnd('/'))] = body.GetProperty("content").GetString()!;
            }
            return Json(new { });
        }));
        static HttpResponseMessage Json(object o) => new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(o)) };
        Task<string> Post(string job, string text) => AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(new AzureDevOpsEnvironment
        {
            CollectionUri = "https://dev.azure.com/contoso/", TeamProject = "SecOps", RepositoryId = "repo", PullRequestId = "15", AccessToken = "pat",
            DefinitionId = "42", PipelineName = "Content", StageName = "Validate", PhaseName = job, JobName = job
        }, text, http);

        Assert.Equal("Updated PR thread #71", await Post("Rules", "<!-- drover-sentinel-plan -->\nrules 1"));
        Assert.Equal("Created PR comment thread", await Post("Feeds", "<!-- drover-sentinel-plan -->\nfeeds 1"));
        Assert.Equal("Updated PR thread #71", await Post("Rules", "<!-- drover-sentinel-plan -->\nrules 2"));
        Assert.Equal("Updated PR thread #72", await Post("Feeds", "feeds 2, without a marker"));

        Assert.Equal([70, 71, 72], comments.Keys.Order());
        Assert.Equal("Looks good to me", comments[70]);
        // The PowerShell module has to find the same comment, so the marker is fixed here and in its tests
        Assert.Equal("<!-- drover-sentinel-plan:1efa3f7bdb49 -->\nrules 2\n\nFrom pipeline `Content`, job `Rules`.\n", comments[71]);
        Assert.Contains("feeds 2, without a marker", comments[72]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACommentThatFailsDoesNotHideThePlan(bool json)
    {
        // Nothing listens on this port
        var vars = new Dictionary<string, string> { ["SYSTEM_COLLECTIONURI"] = "http://127.0.0.1:9/", ["SYSTEM_TEAMPROJECT"] = "p", ["BUILD_REPOSITORY_ID"] = "r", ["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "7", ["SYSTEM_ACCESSTOKEN"] = "fake" };
        var saved = vars.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
        var dir = Directory.CreateTempSubdirectory("drover-comment").FullName;
        try
        {
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), "name: demo\nanalyticRules: []\n");
            foreach (var (k, v) in vars) Environment.SetEnvironmentVariable(k, v);
            Console.SetOut(stdout); Console.SetError(stderr);
            Assert.Equal(1, await Drover.Cli.Program.Main(["plan", Path.Combine(dir, "drover.yaml"), "--offline", "--pr-comment", .. json ? new[] { "--json" } : []]));
        }
        finally
        {
            Console.SetOut(oldOut); Console.SetError(oldErr);
            foreach (var (k, v) in saved) Environment.SetEnvironmentVariable(k, v);
            Directory.Delete(dir, true);
        }
        if (json) Assert.True(JsonDocument.Parse(stdout.ToString()).RootElement.GetProperty("valid").GetBoolean());
        else Assert.Contains("Summary: +0 create", stdout.ToString());
        Assert.Contains("was not updated", stderr.ToString());
    }

    [Theory]
    [InlineData(0, true, 1)]
    [InlineData(2, true, 2)]
    [InlineData(0, false, 0)]
    [InlineData(6, false, 6)]
    public async Task OnlyAPlanFailsWhenItsCommentFails(int exitCode, bool planOnly, int expected)
    {
        var env = new AzureDevOpsEnvironment { CollectionUri = "http://not-local.example/", TeamProject = "p", RepositoryId = "r", PullRequestId = "7", AccessToken = "fake" };
        var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["pr-comment"] = "true" };
        Assert.Equal(expected, await Drover.Cli.Program.PostPullRequestCommentAsync(env, () => "plan", opts, exitCode, planOnly, default));
        opts.Remove("pr-comment");
        Assert.Equal(exitCode, await Drover.Cli.Program.PostPullRequestCommentAsync(env, () => "plan", opts, exitCode, planOnly, default));
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(fn(request));
    }
}
