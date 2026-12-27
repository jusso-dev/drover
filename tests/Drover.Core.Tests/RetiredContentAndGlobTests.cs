using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class RetiredContentAndGlobTests
{
    // Verbatim from Azure-Sentinel Solutions/Microsoft 365/Analytic Rules/ForestBlizzardCredHarvesting.yaml.
    private const string RetiredStub = """
        id: 04384937-e927-4595-8f3c-89ff58ed231f
        name: Possible Forest Blizzard attempted credential harvesting - Sept 2020
        description: |
          This analytic rule is retired because IoCs are outdated. It is recommended to use Microsoft Entra ID Solution's Analytic rules instead to detect credential harvesting attempts.
        version: 3.0.0
        """;

    private const string LiveRule = """
        id: 7a11b2c3-4d5e-4f6a-8b9c-0d1e2f3a4b5c
        name: Live rule
        kind: Scheduled
        severity: High
        query: SigninLogs | take 1
        """;

    private static string NewTempDir() => Directory.CreateTempSubdirectory("drover-retired").FullName;

    [Fact]
    public void LoadDeployableAnalyticRules_SkipsRetiredStubWithWarning()
    {
        var dir = NewTempDir();
        try
        {
            var stub = Path.Combine(dir, "ForestBlizzardCredHarvesting.yaml"); File.WriteAllText(stub, RetiredStub);
            var warnings = new List<string>();
            Assert.Empty(ContentLoaders.LoadDeployableAnalyticRules(stub, warnings.Add));
            var w = Assert.Single(warnings);
            Assert.Contains("Possible Forest Blizzard", w);
            Assert.Contains("no KQL query", w);

            var live = Path.Combine(dir, "live.yaml"); File.WriteAllText(live, LiveRule);
            Assert.Single(ContentLoaders.LoadDeployableAnalyticRules(live, warnings.Add));
            Assert.Single(warnings);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void LoadBundle_RetiredRuleBecomesWarningNotError()
    {
        var dir = NewTempDir();
        try
        {
            var rules = Path.Combine(dir, "Analytic Rules"); Directory.CreateDirectory(rules);
            File.WriteAllText(Path.Combine(rules, "retired.yaml"), RetiredStub);
            File.WriteAllText(Path.Combine(rules, "live.yaml"), LiveRule);
            var manifest = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifest, "apiVersion: drover/v1\nname: t\nanalyticRules:\n  - \"./Analytic Rules/*.yaml\"\n");

            var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
            Assert.Equal("Live rule", Assert.Single(bundle.AnalyticRules).DisplayName);
            Assert.Single(bundle.LoadWarnings);

            var report = new ContentValidator().ValidateBundle(bundle);
            Assert.True(report.IsValid);
            Assert.Contains(report.Issues, i => i.Severity == ValidationSeverity.Warning && i.Message.Contains("Possible Forest Blizzard"));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task CliImport_RetiredRuleDoesNotBlockDryRun_AndReportsFiles()
    {
        var dir = NewTempDir();
        var prevOut = Console.Out; var prevErr = Console.Error; var prevCwd = Directory.GetCurrentDirectory();
        try
        {
            File.WriteAllText(Path.Combine(dir, "retired.yaml"), RetiredStub);
            File.WriteAllText(Path.Combine(dir, "live.yaml"), LiveRule);
            var outW = new StringWriter(); var errW = new StringWriter();
            Console.SetOut(outW); Console.SetError(errW);
            var code = await Drover.Cli.Program.Main(["import", "analytic-rules", Path.Combine(dir, "*.yaml"), "--dry-run"]);
            Console.SetOut(prevOut); Console.SetError(prevErr);

            Assert.Equal(0, code);
            var o = outW.ToString(); var e = errW.ToString();
            Assert.Contains("matched 2 file(s)", o);
            Assert.Contains("live.yaml: 1 analytic rule(s) - Live rule", o);
            Assert.Contains("retired.yaml: 0 analytic rule(s)", o);
            Assert.Contains("1 succeeded", o);
            Assert.Contains("DR-LD-001", e);
            Assert.Contains("Possible Forest Blizzard", e);
        }
        finally { Console.SetOut(prevOut); Console.SetError(prevErr); Directory.SetCurrentDirectory(prevCwd); Directory.Delete(dir, true); }
    }

    [Fact]
    public void ResolveFiles_SkipsInaccessibleDirectories()
    {
        if (OperatingSystem.IsWindows()) return; // Unix permission bits; Windows ACL variant verified manually.
        if (Environment.UserName == "root") return; // root ignores permission bits.
        var root = NewTempDir();
        var locked = Path.Combine(root, "frameworks", "locked");
        var ok = Path.Combine(root, "frameworks", "a", "sentinel", "analytics");
        Directory.CreateDirectory(locked); Directory.CreateDirectory(ok);
        File.WriteAllText(Path.Combine(ok, "r.yaml"), "id: x");
        try
        {
            File.SetUnixFileMode(locked, UnixFileMode.None);
            Assert.Single(BundleOrchestrator.ResolveFiles(root, "frameworks/*/sentinel/analytics/*.yaml", ".yaml"));
            Assert.Single(BundleOrchestrator.ResolveFiles(root, "**/*.yaml", ".yaml"));
            Assert.Single(BundleOrchestrator.ResolveFiles(root, "frameworks", ".yaml"));
        }
        finally
        {
            File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void ResolveFiles_ExtendedLengthPrefixIsNotAWildcard()
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = NewTempDir();
        File.WriteAllText(Path.Combine(root, "r.yaml"), "id: x");
        try { Assert.Single(BundleOrchestrator.ResolveFiles("C:\\", $@"\\?\{root}\*.yaml", ".yaml")); }
        finally { Directory.Delete(root, true); }
    }
}
