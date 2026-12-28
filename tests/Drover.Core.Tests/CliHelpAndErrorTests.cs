using System.Diagnostics;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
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
        // Long enough for a busy machine. A command that hangs is stopped and named.
        if (!proc.WaitForExit(180_000))
        {
            proc.Kill(entireProcessTree: true);
            throw new TimeoutException($"'drover {string.Join(" ", args)}' did not finish within 3 minutes.");
        }
        return (proc.ExitCode, stdoutTask.Result, stderrTask.Result);
    }

    [Fact]
    public void PruneAndRevocations_WarnWhenThereIsNoStateFile()
    {
        var ado = new Dictionary<string, string> { ["TF_BUILD"] = "true" };
        var (code, stdOut, stdErr) = RunCliProcess(["plan", ExamplesManifest, "--offline", "--prune"], ado);
        Assert.Equal(0, code);
        Assert.Contains("--prune has no effect without --state", stdErr);
        Assert.Contains("##vso[task.logissue type=warning]--prune has no effect without --state", stdOut);
        (_, stdOut, stdErr) = RunCliProcess(["plan", ExamplesManifest, "--offline", "--prune", "--json"], ado);
        Assert.Contains("--prune has no effect", stdErr);
        JsonDocument.Parse(stdOut).Dispose();
        Assert.DoesNotContain("no effect", RunCliProcess(["plan", ExamplesManifest, "--offline", "--prune", "--state", "none.json"], ado).StdErr);
        Assert.Contains("--sync-revocations has no effect without --state", RunCliProcess(["import", "threat-intel", "missing.csv", "--sync-revocations", "--dry-run"]).StdErr);
    }

    [Fact]
    public void PrComment_WarnsWhenThePipelineDoesNotPassItsToken()
    {
        var env = new Dictionary<string, string> { ["TF_BUILD"] = "true", ["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "7", ["SYSTEM_ACCESSTOKEN"] = "" };
        Assert.Contains("map SYSTEM_ACCESSTOKEN", RunCliProcess(["plan", ExamplesManifest, "--offline", "--pr-comment"], env).StdErr);
        env["SYSTEM_PULLREQUEST_PULLREQUESTID"] = ""; // not a pull request, so there is nowhere to post it
        Assert.DoesNotContain("SYSTEM_ACCESSTOKEN", RunCliProcess(["plan", ExamplesManifest, "--offline", "--pr-comment"], env).StdErr);
    }

    // Each of these used to run as if the option or name had not been given
    [Theory]
    [InlineData("'drover rules disable' does not use --where-severity", "rules", "disable", "*", "--all-matches", "--where-severity", "Low")]
    [InlineData("'drover rules delete' does not use --disabled-only", "rules", "delete", "*", "--all-matches", "--yes", "--disabled-only")]
    [InlineData("'drover rules enable' does not use --filter", "rules", "enable", "*", "--filter", "brute")]
    [InlineData("'drover rules set' does not use --filter", "rules", "set", "--filter", "brute", "--where-kind", "NRT", "--severity", "Low")]
    [InlineData("'drover rules list' does not take rule names", "rules", "list", "brute")]
    [InlineData("--profile and --days only work with", "rules", "enable", "x", "--days", "7")]
    [InlineData("It works with 'drover ti revoke'", "ti", "add", "198.51.100.7", "--reason", "x")]
    [InlineData("'drover ti revoke' does not use --description", "ti", "revoke", "198.51.100.7", "--description", "x")]
    [InlineData("does not take 'snap.zip'", "backup", "create", "snap.zip")]
    [InlineData("--keep removes older backups from blob storage", "backup", "create", "--out", "snap.zip", "--keep", "3")]
    [InlineData("'drover templates upgrade' does not use --out", "templates", "upgrade", "--out", "x")]
    [InlineData("does not take rule names", "templates", "lock", "brute")]
    [InlineData("got --defender-portal and --asim", "lint", "drover.yaml", "--defender-portal", "--asim")]
    [InlineData("--strict-tables only works with --upstream", "lint", "drover.yaml", "--defender-portal", "--strict-tables")]
    [InlineData("--upstream does not read 'drover.yaml'", "lint", "drover.yaml", "--upstream", "rules/*.yaml")]
    [InlineData("Unknown --fail-on flag(s): stael", "sources", "health", "--fail-on", "stael,parse-failure")]
    [InlineData("Unknown --flag 'noisey'", "rules", "health", "--flag", "noisey")]
    [InlineData("--enable-rules only works with --deploy-rules", "hub", "install", "some.solution", "--enable-rules")]
    public void Subcommands_RefuseWhatTheyWouldIgnore(string expected, params string[] args)
    {
        var (code, _, stdErr) = RunCliProcess([.. args, "--subscription", "s", "--rg", "r", "--workspace", "w", "--token", "fake"],
            new() { ["DROVER_BACKUP_STORAGE_ACCOUNT"] = "", ["DROVER_BACKUP_CONTAINER"] = "" });
        Assert.Equal(1, code);
        Assert.Contains(expected, stdErr);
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

    [Fact]
    public void BuildTargetResolvesSovereignCloudAndRejectsUnknownCloud()
    {
        var govFromOpt = Drover.Cli.Program.BuildTarget(null, new(StringComparer.OrdinalIgnoreCase) { ["cloud"] = "AzureUSGovernment", ["subscription"] = "sub", ["rg"] = "rg", ["workspace"] = "ws" });
        Assert.Equal("https://management.usgovcloudapi.net", govFromOpt.ManagementEndpoint);

        var chinaFromCfg = Drover.Cli.Program.BuildTarget(new ManifestWorkspaceConfig { SubscriptionId = "sub", ResourceGroupName = "rg", WorkspaceName = "ws", Cloud = "AzureChina" }, new(StringComparer.OrdinalIgnoreCase));
        Assert.Equal("https://management.chinacloudapi.cn", chinaFromCfg.ManagementEndpoint);

        var pubDefault = Drover.Cli.Program.BuildTarget(new ManifestWorkspaceConfig { SubscriptionId = "sub", ResourceGroupName = "rg", WorkspaceName = "ws" }, new(StringComparer.OrdinalIgnoreCase));
        Assert.Equal("https://management.azure.com", pubDefault.ManagementEndpoint);

        Assert.Throws<ArgumentException>(() => Drover.Cli.Program.BuildTarget(null, new(StringComparer.OrdinalIgnoreCase) { ["cloud"] = "MarsCloud" }));
    }

    [Fact]
    public void VersionAndErrorsEmitPureJsonAndConvertValidatesArguments()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cli-pass21-").FullName;
        try
        {
            // 1. version --json emits valid JSON with version property
            var (rcVer, outVer, _) = RunCliProcess(["version", "--json"]);
            Assert.Equal(0, rcVer);
            using (var doc = JsonDocument.Parse(outVer))
                Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("version").GetString()));

            // 2. unknown command with --json emits a single valid JSON error envelope
            var (rcUnk, outUnk, _) = RunCliProcess(["not-a-command", "--json"]);
            Assert.Equal(1, rcUnk);
            using (var doc = JsonDocument.Parse(outUnk))
            {
                Assert.Contains("Unknown command", doc.RootElement.GetProperty("error").GetString());
                Assert.Equal(1, doc.RootElement.GetProperty("exitCode").GetInt32());
            }

            // 3. convert yara rejects invalid --mode, invalid --kind, and missing path (emitting JSON error when --json)
            var yarFile = Path.Combine(dir, "sample.yar");
            File.WriteAllText(yarFile, "rule Sample { strings: $a = \"test\" condition: $a }");
            var (rcMode, outMode, _) = RunCliProcess(["convert", "yara", yarFile, "--mode", "BogusMode", "--json"]);
            Assert.Equal(1, rcMode);
            using (var doc = JsonDocument.Parse(outMode))
                Assert.Contains("Invalid --mode", doc.RootElement.GetProperty("error").GetString());

            var (rcKind, outKind, _) = RunCliProcess(["convert", "yara", yarFile, "--kind", "BogusKind", "--json"]);
            Assert.Equal(1, rcKind);
            using (var doc = JsonDocument.Parse(outKind))
                Assert.Contains("Invalid --kind", doc.RootElement.GetProperty("error").GetString());

            var (rcMissing, outMissing, _) = RunCliProcess(["convert", "yara", Path.Combine(dir, "missing.yar"), "--json"]);
            Assert.Equal(1, rcMissing);
            using (var doc = JsonDocument.Parse(outMissing))
                Assert.Contains("Input path not found", doc.RootElement.GetProperty("error").GetString());

            // 4. convert ti rejects invalid --format and missing path
            var (rcTiFmt, outTiFmt, _) = RunCliProcess(["convert", "ti", yarFile, "--format", "Xml", "--json"]);
            Assert.Equal(1, rcTiFmt);
            using (var doc = JsonDocument.Parse(outTiFmt))
                Assert.Contains("Invalid --format", doc.RootElement.GetProperty("error").GetString());

            var (rcTiMissing, _, errTiMissing) = RunCliProcess(["convert", "ti", Path.Combine(dir, "nope.csv")]);
            Assert.Equal(1, rcTiMissing);
            Assert.Contains("Input path not found", errTiMissing);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task ExportSchemaAndHubCoreSupportJsonAndDryRun()
    {
        var client = new InMemorySentinelClient();
        client.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111",
            DisplayName = "Sample Export Rule",
            Query = "SecurityEvent | where EventID == 4625",
            Enabled = true
        });
        client.InstalledPackages.Add(new ContentHubPackageInfo
        {
            ContentId = "azuresentinel.azure-sentinel-solution-entra",
            PackageId = "azuresentinel.azure-sentinel-solution-entra",
            DisplayName = "Microsoft Entra ID",
            Version = "3.0.0",
            IsInstalled = true,
            InstalledVersion = "3.0.0"
        });

        var dir = Directory.CreateTempSubdirectory("drover-core-json-").FullName;
        try
        {
            var exportDir = Path.Combine(dir, "exported");
            Assert.Equal(0, await Drover.Cli.Program.ExportCoreAsync(client, exportDir, new(StringComparer.OrdinalIgnoreCase) { ["json"] = "true" }, default));
            Assert.True(File.Exists(Path.Combine(exportDir, "drover.yaml")));

            var schemaOut = Path.Combine(dir, "schema.json");
            Assert.Equal(0, await Drover.Cli.Program.SchemaExportCoreAsync(client, schemaOut, new(StringComparer.OrdinalIgnoreCase) { ["json"] = "true" }, default));
            Assert.True(File.Exists(schemaOut));

            Assert.Equal(0, await Drover.Cli.Program.HubCoreAsync(client, "list", null, new(StringComparer.OrdinalIgnoreCase) { ["json"] = "true" }, default));

            Assert.Empty(Drover.Cli.Program.LoadExchangeUnblockEntries(dir, ["evil.example"], new(StringComparer.OrdinalIgnoreCase) { ["file"] = "missing.txt" }, out var unblockError));
            Assert.Contains("No files matched --file 'missing.txt'", unblockError);

            client.ContentHubCatalog.Add(new() { ContentId = "azuresentinel.new-solution", DisplayName = "New", Version = "1.0.0" });
            Assert.Equal(0, await Drover.Cli.Program.HubCoreAsync(client, "install", "azuresentinel.new-solution", new(StringComparer.OrdinalIgnoreCase) { ["dry-run"] = "true", ["json"] = "true" }, default));
            Assert.Empty(client.WriteCalls);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void BackupVerifyInvalidJsonPurityBacktestNaNKeepFailFastAndCatalogOptionChecks()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cli-pass31-").FullName;
        try
        {
            // 1. backup verify on a corrupt/missing-manifest zip with --json emits a SINGLE valid JSON object (not two!)
            var badZip = Path.Combine(dir, "bad.zip");
            using (var zip = System.IO.Compression.ZipFile.Open(badZip, System.IO.Compression.ZipArchiveMode.Create))
            {
                var entry = zip.CreateEntry("raw/alertRules/x.json");
                using var w = new StreamWriter(entry.Open());
                w.Write("{}");
            }
            var (rcVerify, outVerify, _) = RunCliProcess(["backup", "verify", badZip, "--json"]);
            Assert.Equal(2, rcVerify);
            using (var doc = JsonDocument.Parse(outVerify))
            {
                Assert.False(doc.RootElement.GetProperty("valid").GetBoolean());
                Assert.Equal(2, doc.RootElement.GetProperty("exitCode").GetInt32());
            }

            // 2. backtest --max-per-day NaN rejected with clean JSON error
            var (rcNan, outNan, _) = RunCliProcess(["backtest", ExamplesManifest, "--max-per-day", "NaN", "--subscription", "s", "--rg", "r", "--workspace", "w", "--json"]);
            Assert.Equal(1, rcNan);
            using (var doc = JsonDocument.Parse(outNan))
                Assert.Contains("finite", doc.RootElement.GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);

            // 3. backup create --keep 0 fails fast before any Sentinel API call
            var (rcKeep, outKeep, _) = RunCliProcess(["backup", "create", "--keep", "0", "--out", Path.Combine(dir, "out.zip"), "--subscription", "s", "--rg", "r", "--workspace", "w", "--json"]);
            Assert.Equal(1, rcKeep);
            using (var doc = JsonDocument.Parse(outKeep))
                Assert.Contains("--keep", doc.RootElement.GetProperty("error").GetString(), StringComparison.OrdinalIgnoreCase);

            // 4. migrate-tables catalog and tuning catalog list validate flags cleanly
            var (rcMig, _, errMig) = RunCliProcess(["migrate-tables", "catalog", "--bogus"]);
            Assert.Equal(1, rcMig);
            Assert.Contains("Unknown option '--bogus'", errMig);

            var (rcTun, _, errTun) = RunCliProcess(["tuning", "catalog", "list", "--bogus"]);
            Assert.Equal(1, rcTun);
            Assert.Contains("Unknown option '--bogus'", errTun);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task CliConcurrencyDurationCollisionPrCommentRbacAndExchangeForwarding()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cli-pass32-").FullName;
        try
        {
            // 1. Invalid --concurrency with --json emits a valid JSON error envelope on stdout (not empty stdout)
            var (rcConc, outConc, _) = RunCliProcess(["apply", ExamplesManifest, "--concurrency", "99", "--dry-run", "--json"]);
            Assert.Equal(1, rcConc);
            using (var doc = JsonDocument.Parse(outConc))
            {
                Assert.Contains("Invalid --concurrency", doc.RootElement.GetProperty("error").GetString());
                Assert.Equal(1, doc.RootElement.GetProperty("exitCode").GetInt32());
            }

            // 2. convert sigma rejects invalid --frequency with JSON error, and avoids filename collisions on --out
            var sigmaDir = Path.Combine(dir, "sigma");
            Directory.CreateDirectory(sigmaDir);
            var sigmaYaml = """
                title: Duplicate Title Rule
                logsource:
                  category: process_creation
                  product: windows
                detection:
                  sel:
                    Image|endswith: '\cmd.exe'
                  condition: sel
                level: high
                """;
            File.WriteAllText(Path.Combine(sigmaDir, "a.yaml"), sigmaYaml);
            File.WriteAllText(Path.Combine(sigmaDir, "b.yaml"), sigmaYaml);

            var (rcFreq, outFreq, _) = RunCliProcess(["convert", "sigma", Path.Combine(sigmaDir, "a.yaml"), "--frequency", "bogus", "--json"]);
            Assert.Equal(1, rcFreq);
            using (var doc = JsonDocument.Parse(outFreq))
                Assert.Contains("Invalid --frequency", doc.RootElement.GetProperty("error").GetString());

            var outDir = Path.Combine(dir, "out");
            var (rcDup, outDup, _) = RunCliProcess(["convert", "sigma", sigmaDir, "--out", outDir, "--json"]);
            Assert.Equal(0, rcDup);
            var written = Directory.GetFiles(outDir, "*.yaml").Select(p => Path.GetFileName(p)!).OrderBy(x => x, StringComparer.Ordinal).ToArray();
            Assert.Equal(["duplicate-title-rule-2.yaml", "duplicate-title-rule.yaml"], written);
            using (var doc = JsonDocument.Parse(outDup))
                Assert.Equal(2, doc.RootElement.GetProperty("count").GetInt32());

            // 3. pr-comment fails fast on missing file and supports --json when skipped outside ADO
            var (rcMissPr, outMissPr, _) = RunCliProcess(["pr-comment", Path.Combine(dir, "nope.md"), "--json"]);
            Assert.Equal(1, rcMissPr);
            using (var doc = JsonDocument.Parse(outMissPr))
                Assert.Contains("Summary file not found", doc.RootElement.GetProperty("error").GetString());

            var summaryMd = Path.Combine(dir, "plan.md");
            File.WriteAllText(summaryMd, "# Plan\n");
            var (rcSkipPr, outSkipPr, _) = RunCliProcess(["pr-comment", summaryMd, "--json"]);
            Assert.Equal(0, rcSkipPr);
            using (var doc = JsonDocument.Parse(outSkipPr))
                Assert.True(doc.RootElement.GetProperty("skipped").GetBoolean());

            // 4. ExecuteDeployWithClientAsync returns exit 3 on RBAC denial and forwards MaxChanges to Exchange sync
            var deniedClient = new InMemorySentinelClient
            {
                RbacResult = new RbacPreflightResult
                {
                    WorkspaceName = "ws-test",
                    Checks = [new RbacPreflightCheck("Workspace", "Microsoft.SecurityInsights/alertRules/write", false, "Deploy analytic rules")]
                }
            };
            var simpleBundle = new DroverBundle
            {
                Name = "rbac-test",
                AnalyticRules = [new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "R1", Query = "SecurityEvent | where EventID == 4625", Severity = "Medium", QueryFrequency = "PT1H", QueryPeriod = "PT1H" }]
            };
            var rbacRc = await Drover.Cli.Program.ExecuteDeployWithClientAsync(simpleBundle, deniedClient, "test", new(StringComparer.OrdinalIgnoreCase) { ["check-rbac"] = "true", ["json"] = "true" }, new DeployOptions { DryRun = false }, default);
            Assert.Equal(3, rbacRc);
            Assert.Empty(deniedClient.WriteCalls);

            // Exchange MaxChanges guardrail forwarded during bundle deploy
            var okClient = new InMemorySentinelClient();
            var exClient = new InMemoryExchangeOnlineClient();
            var exBundle = new DroverBundle
            {
                Name = "ex-max-changes",
                ExchangeBlockedDomains =
                [
                    new ExchangeBlockEntry { Value = "bad1.example", ListType = "Sender" },
                    new ExchangeBlockEntry { Value = "bad2.example", ListType = "Sender" }
                ]
            };
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                Drover.Cli.Program.ExecuteDeployWithClientAsync(exBundle, okClient, "test", new(StringComparer.OrdinalIgnoreCase) { ["yes"] = "true" }, new DeployOptions { DryRun = false, MaxChanges = 1 }, default, exClient));
            Assert.Empty(exClient.BlockedItems);

            // 5. convert yara --kind HuntingQuery preserves warnings in --json and fails under --strict
            var yarFile = Path.Combine(dir, "hunt-warn.yar");
            File.WriteAllText(yarFile, "import \"pe\"\nrule HuntWarnTest {\n  strings:\n    $a = \"beacon\" xor\n    $h = { 4D 5A 90 00 }\n  condition:\n    any of them\n}\n");
            var (rcYaraHunt, outYaraHunt, _) = RunCliProcess(["convert", "yara", yarFile, "--kind", "HuntingQuery", "--strict", "--json"]);
            Assert.Equal(2, rcYaraHunt);
            using (var doc = JsonDocument.Parse(outYaraHunt))
            {
                Assert.True(doc.RootElement.GetProperty("warningCount").GetInt32() >= 2);
                Assert.True(doc.RootElement.GetProperty("huntingQueries")[0].GetProperty("warnings").GetArrayLength() >= 2);
            }
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Pass46_CliSubcommandCaseProfileValidationRuleEditAndFilterGuards()
    {
        var dir = Directory.CreateTempSubdirectory("drover-cli-p46-").FullName;
        try
        {
            var sigmaFile = Path.Combine(dir, "s.yaml");
            await File.WriteAllTextAsync(sigmaFile, "title: S\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\n");

            // 1. Unknown --profile on convert sigma fails clearly instead of silently falling back
            var (rcBadProf, outBadProf, _) = RunCliProcess(["convert", "sigma", sigmaFile, "--profile", "BogusProfile", "--json"]);
            Assert.Equal(1, rcBadProf);
            using (var doc = JsonDocument.Parse(outBadProf))
                Assert.Contains("Invalid --profile", doc.RootElement.GetProperty("error").GetString());

            // 2. Case-insensitive subcommands on tuning catalog list
            var (rcCase, outCase, _) = RunCliProcess(["tuning", "CATALOG", "LIST", "--json"]);
            Assert.Equal(0, rcCase);
            using (var doc = JsonDocument.Parse(outCase))
                Assert.Equal(JsonValueKind.Array, doc.RootElement.ValueKind);

            // 3. BuildRuleFilter rejects conflicting --enabled-only and --disabled-only
            Drover.Cli.Program.BuildRuleFilter(new(StringComparer.OrdinalIgnoreCase) { ["enabled-only"] = "true", ["disabled-only"] = "true" }, out var filterErr);
            Assert.NotNull(filterErr);
            Assert.Contains("not both", filterErr, StringComparison.OrdinalIgnoreCase);

            // 4. BuildRuleEdit rejects syntactically invalid KQL --append-query before Azure call
            Drover.Cli.Program.BuildRuleEdit(new(StringComparer.OrdinalIgnoreCase) { ["append-query"] = "| where (" }, out var editErr);
            Assert.NotNull(editErr);
            Assert.Contains("Invalid --append-query", editErr);

            // 5. HandleUnhandledException maps InvalidDataException to exit code 2
            Assert.Equal(2, Drover.Cli.Program.HandleUnhandledException(new InvalidDataException("corrupt manifest"), false));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("import", "analytic-rules")]
    [InlineData("import", "hunting-queries")]
    [InlineData("import", "threat-intel")]
    [InlineData("import", "watchlists")]
    [InlineData("exchange", "block-domains")]
    [InlineData("ti", "add")]
    public async Task OneMissingPathStopsAnImport(string command, string kind)
    {
        var dir = Directory.CreateTempSubdirectory("drover-missing").FullName;
        try
        {
            var (good, gone) = (Path.Combine(dir, "good.txt"), Path.Combine(dir, "typo.txt"));
            File.WriteAllText(good, "203.0.113.7\nbad.example.com\n");
            string[] paths = command == "ti" ? ["--file", $"{good},{gone}"] : [good, gone];
            string[] where = command == "exchange" ? ["--tenant", "contoso.onmicrosoft.com", "--token", "fake"] : ["--subscription", "00000000-0000-0000-0000-000000000000", "--rg", "rg", "--workspace", "ws", "--token", "fake"];
            Assert.Equal(1, await Drover.Cli.Program.Main([command, kind, .. paths, "--dry-run", .. where]));

            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Drover.Cli.Program.LoadThreatIntelBundle(dir, [good, gone], opts, 75, 90, out _, out var error);
            Assert.Equal($"Nothing was changed, because this path does not exist: {gone}", error);
            Drover.Cli.Program.LoadThreatIntelBundle(dir, ["good.txt", "none-*.csv"], opts, 75, 90, out var count, out error);
            Assert.Null(error);
            Assert.Equal(1, count);
            foreach (var typo in new[] { "no-such-folder/*.csv", @"\\?\C:\no-such-folder\typo.csv" })
            {
                Drover.Cli.Program.LoadThreatIntelBundle(dir, ["good.txt", typo], opts, 75, 90, out _, out error);
                Assert.EndsWith(typo, error);
            }
        }
        finally { Directory.Delete(dir, true); }
    }
}
