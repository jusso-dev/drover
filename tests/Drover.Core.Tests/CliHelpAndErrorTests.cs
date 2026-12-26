using System.Diagnostics;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Xunit;

namespace Drover.Core.Tests;

public sealed class CliHelpAndErrorTests
{
    private static string ExamplesManifest =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "examples", "drover.yaml"));

    private static (int ExitCode, string StdOut, string StdErr) RunCliProcess(string[] args, Dictionary<string, string>? env = null)
    {
        var cliDll = Path.Combine(AppContext.BaseDirectory, "drover.dll");
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add(cliDll);
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (env is not null)
            foreach (var (k, v) in env) psi.Environment[k] = v;
        using var proc = Process.Start(psi)!;
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        proc.WaitForExit(30_000);
        return (proc.ExitCode, stdoutTask.Result, stderrTask.Result);
    }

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

    [Fact]
    public void ParseOptionsHandlesExplicitFalseBooleanFlags()
    {
        var opts = Drover.Cli.Program.ParseOptions(
            ["--yes=false", "--dry-run=true", "--dry-run=false", "--redact-ti=false"],
            ["yes", "dry-run", "redact-ti"],
            []);
        Assert.False(opts.ContainsKey("yes"));
        Assert.False(opts.ContainsKey("dry-run"));
        Assert.True(opts.TryGetValue("redact-ti", out var rt) && rt == "false");
    }

    [Fact]
    public void BuildRuleEditAndFilterAcceptShorthandDurationsAndCaseInsensitiveValues()
    {
        var filter = Drover.Cli.Program.BuildRuleFilter(new(StringComparer.OrdinalIgnoreCase) { ["where-source"] = "ContentHub" }, out var fErr);
        Assert.Null(fErr);
        Assert.Equal("ContentHub", filter.Source);

        _ = Drover.Cli.Program.BuildRuleFilter(new(StringComparer.OrdinalIgnoreCase) { ["where-source"] = "invalid" }, out var badFErr);
        Assert.NotNull(badFErr);

        var edit = Drover.Cli.Program.BuildRuleEdit(new(StringComparer.OrdinalIgnoreCase)
        {
            ["severity"] = "high",
            ["frequency"] = "15m",
            ["period"] = "1d",
            ["suppression-duration"] = "5h",
            ["suppression"] = "ON"
        }, out var eErr);
        Assert.Null(eErr);
        Assert.Equal("High", edit.Severity);
        Assert.Equal("PT15M", edit.QueryFrequency);
        Assert.Equal("P1D", edit.QueryPeriod);
        Assert.Equal("PT5H", edit.SuppressionDuration);
        Assert.True(edit.SuppressionEnabled);
    }

    [Fact]
    public void ExchangeCliRejectsInvalidListType()
    {
        var ok = Drover.Cli.Program.TryBuildExchangeEntries(
            Directory.GetCurrentDirectory(), [],
            new(StringComparer.OrdinalIgnoreCase) { ["domain"] = "bad.example", ["list-type"] = "InvalidType" },
            out _, out _, out var err);
        Assert.False(ok);
        Assert.Contains("Invalid --list-type", err);

        Drover.Cli.Program.LoadExchangeUnblockEntries(
            Directory.GetCurrentDirectory(), ["bad.example"],
            new(StringComparer.OrdinalIgnoreCase) { ["list-type"] = "InvalidType" },
            out var unblockErr);
        Assert.Contains("Invalid --list-type", unblockErr);
    }

    [Fact]
    public async Task AdoptCoreRejectsInvalidWhereSource()
    {
        var client = new InMemorySentinelClient();
        var dir = Directory.CreateTempSubdirectory("drover-adopt-src-").FullName;
        try
        {
            var manifestPath = Path.Combine(dir, "drover.yaml");
            var manifest = new DroverManifest { Name = "t", AnalyticRules = ["./analytic-rules"] };
            var code = await Drover.Cli.Program.AdoptCoreAsync(
                client, new DroverBundle { Name = "t" }, manifest, manifestPath,
                new(StringComparer.OrdinalIgnoreCase) { ["where-source"] = "bogus", ["dry-run"] = "true" }, default);
            Assert.Equal(1, code);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void JsonModeProducesPureJsonEvenWithReportExportsAndAzurePipelinesEnv()
    {
        var dir = Directory.CreateTempSubdirectory("drover-json-pure-").FullName;
        try
        {
            var adoEnv = new Dictionary<string, string> { ["TF_BUILD"] = "True" };

            // 1. validate --junit --html --json under TF_BUILD=True
            var valJunit = Path.Combine(dir, "val-junit.xml");
            var valHtml = Path.Combine(dir, "val.html");
            var (rcVal, outVal, _) = RunCliProcess(["validate", ExamplesManifest, "--junit", valJunit, "--html", valHtml, "--json"], adoEnv);
            Assert.Equal(0, rcVal);
            Assert.True(File.Exists(valJunit));
            Assert.True(File.Exists(valHtml));
            using (var doc = JsonDocument.Parse(outVal))
                Assert.True(doc.RootElement.GetProperty("valid").GetBoolean());

            // 2. plan --offline --summary --junit --html --json under TF_BUILD=True
            var planMd = Path.Combine(dir, "plan.md");
            var planJunit = Path.Combine(dir, "plan-junit.xml");
            var planHtml = Path.Combine(dir, "plan.html");
            var (rcPlan, outPlan, _) = RunCliProcess(["plan", ExamplesManifest, "--offline", "--summary", planMd, "--junit", planJunit, "--html", planHtml, "--json"], adoEnv);
            Assert.Equal(0, rcPlan);
            Assert.True(File.Exists(planMd));
            Assert.True(File.Exists(planJunit));
            Assert.True(File.Exists(planHtml));
            using (var doc = JsonDocument.Parse(outPlan))
                Assert.True(doc.RootElement.GetProperty("offline").GetBoolean());

            // 3. coverage --navigator --summary --json
            var nav = Path.Combine(dir, "nav.json");
            var covMd = Path.Combine(dir, "cov.md");
            var (rcCov, outCov, _) = RunCliProcess(["coverage", ExamplesManifest, "--navigator", nav, "--summary", covMd, "--json"]);
            Assert.Equal(0, rcCov);
            Assert.True(File.Exists(nav));
            Assert.True(File.Exists(covMd));
            using (var doc = JsonDocument.Parse(outCov))
                Assert.True(doc.RootElement.GetProperty("rules").GetInt32() > 0);

            // 4. lint --defender-portal --junit --json
            var lintJunit = Path.Combine(dir, "lint-junit.xml");
            var (rcLint, outLint, _) = RunCliProcess(["lint", ExamplesManifest, "--defender-portal", "--junit", lintJunit, "--json"]);
            Assert.True(rcLint is 0 or 2);
            Assert.True(File.Exists(lintJunit));
            using (var doc = JsonDocument.Parse(outLint))
                Assert.True(doc.RootElement.TryGetProperty("issues", out _));

            // 5. convert sigma --out <dir> --json emits pure JSON and writes .yaml files by default
            var sigmaFile = Path.Combine(dir, "rule.yaml");
            var convOut = Path.Combine(dir, "converted");
            File.WriteAllText(sigmaFile, """
                title: CLI Json Out Test
                logsource:
                  category: process_creation
                  product: windows
                detection:
                  sel:
                    Image|endswith: '\cmd.exe'
                  condition: sel
                level: high
                """);
            var (rcConv, outConv, _) = RunCliProcess(["convert", "sigma", sigmaFile, "--out", convOut, "--json"]);
            Assert.Equal(0, rcConv);
            Assert.Single(Directory.GetFiles(convOut, "*.yaml"));
            using (var doc = JsonDocument.Parse(outConv))
                Assert.Equal(1, doc.RootElement.GetProperty("count").GetInt32());

            // 6. convert sigma rejects unknown options
            var (rcBadFlag, _, errBadFlag) = RunCliProcess(["convert", "sigma", sigmaFile, "--bogus-flag"]);
            Assert.Equal(1, rcBadFlag);
            Assert.Contains("Unknown option '--bogus-flag'", errBadFlag);

            // 7. tables usage rejects out-of-range --days
            var (rcDays, _, errDays) = RunCliProcess(["tables", "usage", "--days", "999", "--subscription", "sub", "--rg", "rg", "--workspace", "ws"]);
            Assert.Equal(1, rcDays);
            Assert.Contains("--days must be 1-90", errDays);

            // 8. migrate-tables rejects dangling --catalog
            var (rcCat, _, errCat) = RunCliProcess(["migrate-tables", "--catalog"]);
            Assert.Equal(1, rcCat);
            Assert.Contains("--catalog", errCat);
        }
        finally { Directory.Delete(dir, true); }
    }
}
