using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class RedactionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-redact").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private static readonly string[] Where = ["--subscription", "00000000-0000-0000-0000-000000000000", "--rg", "rg", "--workspace", "ws", "--token", "fake"];

    /// <summary>Some are not valid, because only findings name an indicator. The levels are spelt as they come, and one row is no indicator.</summary>
    [Theory]
    [InlineData("validate")]
    [InlineData("validate", "--json")]
    [InlineData("validate", "--ado")]
    [InlineData("plan", "--offline", "--diff")]
    [InlineData("plan", "--offline", "--json")]
    [InlineData("plan", "--offline", "--ado")]
    [InlineData("import")]
    [InlineData("import", "--json")]
    [InlineData("lint", "--defender-portal")]
    public async Task ASensitiveIndicatorIsInNoOutput(string command, params string[] options)
    {
        string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }
        var feed = Write("feed.csv", "indicator,type,tlp,confidence\nsecret-one.example,domain,TLP:RED,80\nsecret-two.example,domain,RED,500\nsecret-three.example,domain,TLP:REDD,500\nsecret-four,,TLP:RED,80\npublic.example,domain,TLP:GREEN,500\n");
        var manifest = Write("drover.yaml", "name: demo\nthreatIntel:\n  - path: ./feed.csv\n");
        var output = Directory.CreateDirectory(Path.Combine(_dir, "out")).FullName;
        List<string> args = command == "import" ? ["import", "threat-intel", feed, "--dry-run", .. Where] : [command, manifest];
        args.AddRange([.. options, "--junit", Path.Combine(output, "r.xml")]);
        if (command != "lint") args.AddRange(["--redact-ti", "--html", Path.Combine(output, "r.html")]);
        if (command is "plan" or "import") args.AddRange(["--summary", Path.Combine(output, "r.md")]);
        if (command == "plan") args.AddRange(["--plan-out", Path.Combine(output, "plan.json")]);

        var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
        Console.SetOut(stdout); Console.SetError(stderr);
        try { Assert.Equal(command == "lint" ? 0 : 2, await Drover.Cli.Program.Main([.. args])); }
        finally { Console.SetOut(oldOut); Console.SetError(oldErr); }

        var printed = stdout.ToString() + stderr;
        Assert.DoesNotContain("secret-", printed);
        if (command != "lint") Assert.Contains("public.example", printed); // nothing else is hidden
        foreach (var file in Directory.GetFiles(output)) Assert.False(File.ReadAllText(file).Contains("secret-", StringComparison.Ordinal), Path.GetFileName(file));
    }
}
