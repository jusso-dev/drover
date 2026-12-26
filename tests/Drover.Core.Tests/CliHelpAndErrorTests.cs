using System.Text.Json;
using Xunit;

namespace Drover.Core.Tests;

public sealed class CliHelpAndErrorTests
{
    private static string ExamplesManifest =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));

    [Theory]
    [InlineData("init")]
    [InlineData("discover")]
    [InlineData("convert")]
    [InlineData("validate")]
    [InlineData("plan")]
    [InlineData("apply")]
    [InlineData("import")]
    [InlineData("export")]
    [InlineData("hub")]
    [InlineData("schema")]
    [InlineData("rules")]
    [InlineData("ti")]
    [InlineData("exchange")]
    [InlineData("backup")]
    [InlineData("restore")]
    [InlineData("drift")]
    [InlineData("templates")]
    [InlineData("coverage")]
    [InlineData("lint")]
    [InlineData("doctor")]
    [InlineData("sources")]
    [InlineData("tables")]
    [InlineData("backtest")]
    [InlineData("tuning")]
    [InlineData("adopt")]
    [InlineData("promote")]
    public async Task EveryCommandSupportsHelpSubcommandAndFlag(string command)
    {
        Assert.Equal(0, await Drover.Cli.Program.Main(["help", command]));
        Assert.Equal(0, await Drover.Cli.Program.Main([command, "--help"]));
        Assert.Equal(0, await Drover.Cli.Program.Main([command, "-h"]));
        Assert.NotNull(Drover.Cli.Program.GetCommandHelp(command));
    }

    [Fact]
    public async Task UnknownHelpCommandReturnsExit1()
    {
        Assert.Equal(1, await Drover.Cli.Program.Main(["help", "does-not-exist"]));
        Assert.Equal(1, await Drover.Cli.Program.Main(["does-not-exist", "--help"]));
    }

    [Fact]
    public async Task ValidatePlanAndConvertSupportJsonAndStructuredErrorCodes()
    {
        Assert.Equal(0, await Drover.Cli.Program.Main(["validate", ExamplesManifest, "--json"]));
        Assert.Equal(0, await Drover.Cli.Program.Main(["plan", ExamplesManifest, "--offline", "--json"]));

        var dir = Directory.CreateTempSubdirectory("drover-cli-err-").FullName;
        try
        {
            // Malformed YAML returns exit 2 (parse error)
            var badYaml = Path.Combine(dir, "bad.yaml");
            File.WriteAllText(badYaml, "name: [unterminated\n");
            Assert.Equal(2, await Drover.Cli.Program.Main(["validate", badYaml, "--json"]));

            // Missing file returns exit 1
            Assert.Equal(1, await Drover.Cli.Program.Main(["validate", Path.Combine(dir, "missing.yaml"), "--json"]));

            // Sigma convert --strict exits 2 when conversion warnings occur, 0 without --strict
            var sigmaFallback = Path.Combine(dir, "fallback.yaml");
            File.WriteAllText(sigmaFallback, """
                title: Unknown Source Rule
                logsource:
                  product: custom_vendor
                  service: custom_svc
                detection:
                  sel:
                    EventID: 1
                  condition: sel
                level: medium
                """);
            Assert.Equal(0, await Drover.Cli.Program.Main(["convert", "sigma", sigmaFallback, "--json"]));
            Assert.Equal(2, await Drover.Cli.Program.Main(["convert", "sigma", sigmaFallback, "--strict", "--json"]));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void HandleUnhandledExceptionReturnsStructuredExitCodes()
    {
        Assert.Equal(1, Drover.Cli.Program.HandleUnhandledException(new FileNotFoundException("missing", "drover.yaml"), false));
        Assert.Equal(2, Drover.Cli.Program.HandleUnhandledException(new JsonException("Unexpected token"), false));
        Assert.Equal(1, Drover.Cli.Program.HandleUnhandledException(new ArgumentException("bad flag"), false));
    }
}
