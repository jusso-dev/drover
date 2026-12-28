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

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(fn(request));
    }
}
