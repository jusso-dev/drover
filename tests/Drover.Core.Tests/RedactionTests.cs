using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class RedactionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-redact").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private static readonly string[] Where = ["--subscription", "00000000-0000-0000-0000-000000000000", "--rg", "rg", "--workspace", "ws", "--token", "fake"];

    /// <summary>One indicator is valid and one is not, because only findings name an indicator.</summary>
    [Theory]
    [InlineData("validate")]
    [InlineData("validate", "--json")]
    [InlineData("validate", "--ado")]
    [InlineData("plan", "--offline", "--diff")]
    [InlineData("plan", "--offline", "--json")]
    [InlineData("plan", "--offline", "--ado")]
    [InlineData("import")]
    [InlineData("import", "--json")]
    public async Task ASensitiveIndicatorIsInNoOutput(string command, params string[] options)
    {
        string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }
        var feed = Write("feed.csv", "indicator,type,tlp,confidence\nsecret-one.example,domain,TLP:RED,80\nsecret-two.example,domain,TLP:RED,500\npublic.example,domain,TLP:GREEN,500\n");
        var manifest = Write("drover.yaml", "name: demo\nthreatIntel:\n  - path: ./feed.csv\n");
        var output = Directory.CreateDirectory(Path.Combine(_dir, "out")).FullName;
        List<string> args = command == "import" ? ["import", "threat-intel", feed, "--dry-run", .. Where] : [command, manifest];
        args.AddRange([.. options, "--redact-ti", "--html", Path.Combine(output, "r.html"), "--junit", Path.Combine(output, "r.xml")]);
        if (command != "validate") args.AddRange(["--summary", Path.Combine(output, "r.md")]);
        if (command == "plan") args.AddRange(["--plan-out", Path.Combine(output, "plan.json")]);

        var (oldOut, oldErr, stdout, stderr) = (Console.Out, Console.Error, new StringWriter(), new StringWriter());
        Console.SetOut(stdout); Console.SetError(stderr);
        try { Assert.Equal(2, await Drover.Cli.Program.Main([.. args])); }
        finally { Console.SetOut(oldOut); Console.SetError(oldErr); }

        var printed = stdout.ToString() + stderr;
        Assert.DoesNotContain("secret-", printed);
        Assert.Contains("public.example", printed); // nothing else is hidden
        foreach (var file in Directory.GetFiles(output)) Assert.False(File.ReadAllText(file).Contains("secret-", StringComparison.Ordinal), Path.GetFileName(file));
    }
}
