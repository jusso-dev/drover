using System.Text.Json;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Cli;

public static class Program
{
    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
        .Build();

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        if (args[0] is "-v" or "--version" or "version")
        {
            Console.WriteLine("drover 0.1.0");
            return 0;
        }

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "init" => RunInit(args[1..]),
                "convert" => RunConvert(args[1..]),
                "validate" => RunValidate(args[1..]),
                "plan" => await RunPlanAsync(args[1..]),
                "apply" => await RunApplyAsync(args[1..]),
                "export" => await RunExportAsync(args[1..]),
                "hub" => await RunHubAsync(args[1..]),
                _ => UnknownCommand(args[0])
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static int UnknownCommand(string cmd)
    {
        Console.Error.WriteLine($"Unknown command '{cmd}'. Run 'drover --help' for usage.");
        return 1;
    }

    private static int RunInit(string[] args)
    {
        var dir = args.Length > 0 ? Path.GetFullPath(args[0]) : Directory.GetCurrentDirectory();
        var dirs = new[]
        {
            "analytic-rules", "sigma", "yara", "hunting-queries",
            "threat-intel", "watchlists", "automation-rules", "workbooks", "parsers"
        };

        foreach (var d in dirs)
        {
            Directory.CreateDirectory(Path.Combine(dir, d));
        }

        var manifestPath = Path.Combine(dir, "drover.yaml");
        if (!File.Exists(manifestPath))
        {
            var manifest = new DroverManifest
            {
                Name = Path.GetFileName(dir),
                Description = "Managed Microsoft Sentinel content bundle powered by Drover.",
                AnalyticRules = ["./analytic-rules"],
                Sigma = [new SigmaSourceConfig { Path = "./sigma", Profile = "DefenderXDR" }],
                Yara = [new YaraSourceConfig { Path = "./yara", TargetMode = "DefenderXDR", ExtractThreatIntel = true }],
                HuntingQueries = ["./hunting-queries"],
                ThreatIntel = [new ThreatIntelSourceConfig { Path = "./threat-intel", Format = "Auto" }],
                AutomationRules = ["./automation-rules"],
                Workbooks = ["./workbooks"],
                Parsers = ["./parsers"]
            };
            File.WriteAllText(manifestPath, YamlSerializer.Serialize(manifest));
        }

        Console.WriteLine($"Initialized Drover Sentinel bundle at {dir}");
        return 0;
    }

    private static int RunConvert(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Usage: drover convert <sigma|yara|ti> <path> [options]");
            return 1;
        }

        var sub = args[0].ToLowerInvariant();
        var inputPath = args[1];
        var opts = ParseOptions(args[2..]);

        switch (sub)
        {
            case "sigma":
            {
                var convOpts = new SigmaConversionOptions
                {
                    Profile = opts.GetValueOrDefault("profile") ?? "SentinelNative",
                    CustomMappingYaml = opts.TryGetValue("mapping", out var mapFile) ? File.ReadAllText(mapFile) : null,
                    Enabled = !opts.ContainsKey("disabled"),
                    QueryFrequency = opts.GetValueOrDefault("frequency") ?? "PT1H",
                    QueryPeriod = opts.GetValueOrDefault("period") ?? "PT1H",
                    NamePrefix = opts.GetValueOrDefault("prefix")
                };

                var converter = new SigmaToSentinelConverter();
                var files = BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), inputPath, ".yaml", ".yml");
                var rules = files.SelectMany(f => converter.ConvertFile(f, convOpts)).ToList();

                var format = opts.GetValueOrDefault("format") ?? "yaml";
                if (opts.TryGetValue("out", out var outDir))
                {
                    Directory.CreateDirectory(outDir);
                    foreach (var r in rules)
                    {
                        var safe = SafeName(r.DisplayName);
                        if (format.Equals("json", StringComparison.OrdinalIgnoreCase))
                        {
                            var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(r);
                            File.WriteAllText(Path.Combine(outDir, $"{safe}.json"),
                                payload.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                        }
                        else
                        {
                            File.WriteAllText(Path.Combine(outDir, $"{safe}.yaml"), YamlSerializer.Serialize(r));
                        }
                    }
                    Console.WriteLine($"Converted {rules.Count} Sigma rule(s) -> {outDir}");
                }
                else
                {
                    foreach (var r in rules)
                    {
                        Console.WriteLine($"--- # {r.DisplayName} ({r.Severity})");
                        Console.WriteLine(format.Equals("json", StringComparison.OrdinalIgnoreCase)
                            ? SentinelPayloadBuilder.BuildAnalyticRulePayload(r).ToJsonString(new JsonSerializerOptions { WriteIndented = true })
                            : YamlSerializer.Serialize(r));
                    }
                }
                return 0;
            }
            case "yara":
            {
                var convOpts = new YaraConversionOptions
                {
                    TargetMode = opts.GetValueOrDefault("mode") ?? "DefenderXDR",
                    OutputKind = opts.GetValueOrDefault("kind") ?? "AnalyticRule",
                    ExtractThreatIntel = opts.ContainsKey("extract-ti"),
                    Enabled = !opts.ContainsKey("disabled"),
                    NamePrefix = opts.GetValueOrDefault("prefix")
                };

                var converter = new YaraToSentinelConverter();
                var files = BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), inputPath, ".yar", ".yara");
                var allRules = new List<AnalyticRuleDefinition>();
                var allHunts = new List<HuntingQueryDefinition>();
                var allTi = new List<ThreatIntelIndicator>();

                foreach (var f in files)
                {
                    var res = converter.ConvertFile(f, convOpts);
                    allRules.AddRange(res.AnalyticRules);
                    allHunts.AddRange(res.HuntingQueries);
                    allTi.AddRange(res.ExtractedIndicators);
                }

                if (opts.TryGetValue("out", out var outDir))
                {
                    Directory.CreateDirectory(outDir);
                    foreach (var r in allRules)
                        File.WriteAllText(Path.Combine(outDir, $"{SafeName(r.DisplayName)}.yaml"), YamlSerializer.Serialize(r));
                    foreach (var h in allHunts)
                        File.WriteAllText(Path.Combine(outDir, $"{SafeName(h.DisplayName)}.yaml"), YamlSerializer.Serialize(h));
                    if (allTi.Count > 0)
                    {
                        var stix = SentinelPayloadBuilder.BuildThreatIntelUploadPayload(allTi, "Drover-YARA");
                        File.WriteAllText(Path.Combine(outDir, "yara-extracted-ti.json"),
                            stix.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
                    }
                    Console.WriteLine($"Converted YARA: {allRules.Count} analytic rule(s), {allHunts.Count} hunting quer(ies), {allTi.Count} TI indicator(s) -> {outDir}");
                }
                else
                {
                    foreach (var r in allRules) Console.WriteLine(YamlSerializer.Serialize(r));
                    foreach (var h in allHunts) Console.WriteLine(YamlSerializer.Serialize(h));
                }
                return 0;
            }
            case "ti":
            {
                var parser = new ThreatIntelParser();
                var parseOpts = new ThreatIntelParseOptions
                {
                    Format = opts.GetValueOrDefault("format") ?? "Auto",
                    Source = opts.GetValueOrDefault("source") ?? "Drover",
                    TlpLevel = opts.GetValueOrDefault("tlp") ?? "TLP:AMBER"
                };

                var files = BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), inputPath, ".json", ".csv", ".txt", ".stix", ".ioc");
                var indicators = files.SelectMany(f => parser.ParseFile(f, parseOpts)).ToList();
                var payload = SentinelPayloadBuilder.BuildThreatIntelUploadPayload(indicators, parseOpts.Source);
                var json = payload.ToJsonString(new JsonSerializerOptions { WriteIndented = true });

                if (opts.TryGetValue("out", out var outFile))
                {
                    File.WriteAllText(outFile, json);
                    Console.WriteLine($"Wrote {indicators.Count} STIX 2.1 indicator(s) -> {outFile}");
                }
                else
                {
                    Console.WriteLine(json);
                }
                return 0;
            }
            default:
                Console.Error.WriteLine($"Unknown convert target '{sub}'. Expected: sigma, yara, ti.");
                return 1;
        }
    }

    private static int RunValidate(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover validate <drover.yaml> [--junit <file>] [--ado]");
            return 1;
        }

        var opts = ParseOptions(args[1..], allowedFlags: ["ado"], allowedValueOptions: ["junit", "html"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var bundle = orchestrator.LoadBundleFromManifest(args[0]);
        var report = new ContentValidator().ValidateBundle(bundle);

        Console.WriteLine($"Validated bundle '{bundle.Name}': {bundle.AnalyticRules.Count} analytic rules, {bundle.HuntingQueries.Count} hunting queries, {bundle.ThreatIntelIndicators.Count} TI indicators, {bundle.Watchlists.Count} watchlists, {bundle.AutomationRules.Count} automation rules, {bundle.Workbooks.Count} workbooks, {bundle.Parsers.Count} parsers.");

        foreach (var issue in report.Issues)
        {
            Console.WriteLine($"  [{issue.Severity}] {issue.Code} ({issue.ResourceType}/{issue.ResourceName}): {issue.Message}");
        }

        if (opts.TryGetValue("junit", out var junitPath))
        {
            var full = Path.GetFullPath(junitPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, AzureDevOpsReporter.BuildJUnitXml(bundle, report));
            Console.WriteLine($"Wrote JUnit validation report -> {full}");
        }

        if (opts.TryGetValue("html", out var htmlPath))
        {
            var full = Path.GetFullPath(htmlPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, HtmlReportRenderer.RenderValidationReport(bundle, report, args[0]));
            Console.WriteLine($"Wrote HTML validation report -> {full}");
        }

        if (adoMode)
        {
            AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out);
        }

        Console.WriteLine($"Result: {(report.IsValid ? "VALID" : "FAILED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s))");
        return report.IsValid ? 0 : 2;
    }

    private static async Task<int> RunPlanAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover plan <drover.yaml> [--offline] [--ado] [--junit <file>] [--html <file>] [--summary <file.md>] [--pr-comment] [--subscription <id> --rg <rg> --workspace <ws>]");
            return 1;
        }

        var manifestPath = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["offline", "ado", "pr-comment"],
            allowedValueOptions: ["junit", "html", "summary", "subscription", "rg", "workspace", "location", "token"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var manifest = orchestrator.LoadManifest(manifestPath);
        var bundle = orchestrator.LoadBundleFromManifest(manifestPath);

        ISentinelClient? client = null;
        if (!opts.ContainsKey("offline"))
        {
            var target = BuildTarget(manifest.Workspace, opts);
            if (target.IsConfigured)
            {
                client = CreateClient(target, opts);
            }
        }

        var plan = await orchestrator.BuildPlanAsync(bundle, client);
        Console.WriteLine($"Drover Plan ({(plan.OfflineMode ? "OFFLINE" : plan.WorkspaceName)})");
        foreach (var item in plan.Items)
        {
            var sym = item.Operation switch
            {
                PlanOperation.Create => "+",
                PlanOperation.Update => "~",
                PlanOperation.Upload => "^",
                PlanOperation.Unchanged => "=",
                _ => "-"
            };
            Console.WriteLine($"  {sym} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
        }

        if (opts.TryGetValue("junit", out var junitPath))
        {
            var full = Path.GetFullPath(junitPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, AzureDevOpsReporter.BuildJUnitXml(bundle, plan.Validation));
            Console.WriteLine($"Wrote JUnit validation report -> {full}");
        }

        if (opts.TryGetValue("html", out var htmlPath))
        {
            var full = Path.GetFullPath(htmlPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, HtmlReportRenderer.RenderPlanReport(bundle, plan, manifestPath));
            Console.WriteLine($"Wrote HTML plan report -> {full}");
        }

        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode)
        {
            AzureDevOpsReporter.WritePlanLoggingCommands(plan, Console.Out, summaryPath);
        }
        else if (!string.IsNullOrWhiteSpace(summaryPath))
        {
            var full = Path.GetFullPath(summaryPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, AzureDevOpsReporter.RenderPlanMarkdown(plan));
        }

        if (opts.ContainsKey("pr-comment") && adoEnv.CanCommentOnPullRequest)
        {
            var msg = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(adoEnv, AzureDevOpsReporter.RenderPlanMarkdown(plan));
            Console.WriteLine($"Azure DevOps PR: {msg}");
        }

        Console.WriteLine($"Summary: +{plan.CreateCount} create, ~{plan.UpdateCount} update, ^{plan.UploadCount} upload, ={plan.UnchangedCount} unchanged | Validation: {plan.Validation.ErrorCount} error(s), {plan.Validation.WarningCount} warning(s)");
        return plan.Validation.IsValid ? 0 : 2;
    }

    private static async Task<int> RunApplyAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover apply <drover.yaml> [--dry-run] [--ado] [--html <file>] [--summary <file.md>] [--concurrency 4] [--subscription <id> --rg <rg> --workspace <ws>]");
            return 1;
        }

        var manifestPath = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["dry-run", "ado", "skip-validation"],
            allowedValueOptions: ["html", "summary", "concurrency", "subscription", "rg", "workspace", "location", "token"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var manifest = orchestrator.LoadManifest(manifestPath);
        var bundle = orchestrator.LoadBundleFromManifest(manifestPath);

        var report = new ContentValidator().ValidateBundle(bundle);
        if (!report.IsValid && !opts.ContainsKey("skip-validation"))
        {
            if (adoMode) AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out);
            Console.Error.WriteLine($"Validation failed with {report.ErrorCount} error(s):");
            foreach (var issue in report.Issues.Where(i => i.Severity == ValidationSeverity.Error))
            {
                Console.Error.WriteLine($"  [{issue.Code}] {issue.ResourceType}/{issue.ResourceName}: {issue.Message}");
            }
            return 2;
        }

        var dryRun = opts.ContainsKey("dry-run");
        var target = BuildTarget(manifest.Workspace, opts);
        if (!dryRun && !target.IsConfigured)
        {
            Console.Error.WriteLine("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or configure workspace in drover.yaml).");
            return 1;
        }

        var concurrency = manifest.Defaults.MaxConcurrency;
        if (opts.TryGetValue("concurrency", out var rawConc))
        {
            if (!int.TryParse(rawConc, out concurrency) || concurrency < 1 || concurrency > 16)
            {
                Console.Error.WriteLine($"Invalid --concurrency value '{rawConc}'. Expected an integer between 1 and 16.");
                return 1;
            }
        }

        using var client = CreateClient(target, opts);
        var summary = await orchestrator.DeployBundleAsync(bundle, client, dryRun: dryRun, maxConcurrency: concurrency);

        foreach (var r in summary.Results)
        {
            var tag = r.Succeeded ? "OK" : "FAIL";
            Console.WriteLine($"  [{tag,-4}] {r.ResourceType,-18} {r.DisplayName} -> {r.Action}{(r.Message is null ? "" : $" ({r.Message})")}");
        }

        var summaryPath = opts.GetValueOrDefault("summary");
        if (opts.TryGetValue("html", out var htmlPath))
        {
            var full = Path.GetFullPath(htmlPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, HtmlReportRenderer.RenderDeploymentReport(summary, bundle.Name, manifestPath));
            Console.WriteLine($"Wrote HTML deployment report -> {full}");
        }

        if (adoMode)
        {
            AzureDevOpsReporter.WriteDeploymentLoggingCommands(summary, Console.Out, summaryPath);
        }
        else if (!string.IsNullOrWhiteSpace(summaryPath))
        {
            var full = Path.GetFullPath(summaryPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, AzureDevOpsReporter.RenderDeploymentMarkdown(summary));
        }

        Console.WriteLine($"Completed ({(dryRun ? "DRY-RUN" : "LIVE")}): {summary.SucceededCount} succeeded, {summary.FailedCount} failed.");
        return summary.AllSucceeded ? 0 : 1;
    }

    private static async Task<int> RunExportAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover export <out-dir> --subscription <id> --rg <rg> --workspace <ws>");
            return 1;
        }

        var outDir = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: [],
            allowedValueOptions: ["subscription", "rg", "workspace", "location", "token"]);
        var target = BuildTarget(null, opts);
        if (!target.IsConfigured)
        {
            Console.Error.WriteLine("Provide --subscription, --rg, and --workspace.");
            return 1;
        }

        using var client = CreateClient(target, opts);
        var manifestPath = await new BundleOrchestrator().ExportWorkspaceBundleAsync(client, outDir);
        Console.WriteLine($"Exported workspace '{target.WorkspaceName}' -> {manifestPath}");
        return 0;
    }

    private static async Task<int> RunHubAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover hub <list|install> ...");
            return 1;
        }

        var sub = args[0].ToLowerInvariant();
        if (sub == "list")
        {
            var opts = ParseOptions(
                args[1..],
                allowedFlags: ["installed"],
                allowedValueOptions: ["filter", "subscription", "rg", "workspace", "location", "token"]);
            var target = BuildTarget(null, opts);
            if (!target.IsConfigured)
            {
                Console.Error.WriteLine("Provide --subscription, --rg, and --workspace.");
                return 1;
            }

            using var client = CreateClient(target, opts);
            var list = opts.ContainsKey("installed")
                ? await client.ListInstalledContentHubPackagesAsync()
                : await client.ListContentHubCatalogAsync(opts.GetValueOrDefault("filter"));

            foreach (var p in list)
            {
                var status = p.IsInstalled ? $"installed ({p.InstalledVersion})" : "available";
                Console.WriteLine($"  {p.ContentId,-48} v{p.Version,-10} [{status}] {p.DisplayName}");
            }
            return 0;
        }

        if (sub == "install" && args.Length >= 2)
        {
            var contentId = args[1];
            var opts = ParseOptions(args[2..]);
            var target = BuildTarget(null, opts);
            if (!target.IsConfigured)
            {
                Console.Error.WriteLine("Provide --subscription, --rg, and --workspace.");
                return 1;
            }

            using var client = CreateClient(target, opts);
            await client.InstallContentHubSolutionAsync(contentId, opts.GetValueOrDefault("version"));
            Console.WriteLine($"Installed Content Hub solution '{contentId}'.");

            if (opts.ContainsKey("deploy-rules"))
            {
                var hub = new ContentHubService(client);
                var rules = await hub.ExtractAnalyticRulesFromTemplatesAsync(new ContentHubSolutionSpec
                {
                    ContentId = contentId,
                    DeployAnalyticRuleTemplates = true,
                    EnableDeployedRules = opts.ContainsKey("enable-rules")
                });

                foreach (var r in rules)
                {
                    await client.UpsertAnalyticRuleAsync(r);
                    Console.WriteLine($"  Upserted analytic rule: {r.DisplayName}");
                }
            }
            return 0;
        }

        Console.Error.WriteLine("Usage: drover hub <list|install> ...");
        return 1;
    }

    private static SentinelWorkspaceTarget BuildTarget(ManifestWorkspaceConfig? cfg, Dictionary<string, string> opts) =>
        new()
        {
            SubscriptionId = opts.GetValueOrDefault("subscription")
                ?? Environment.GetEnvironmentVariable("SENTINEL_SUBSCRIPTION_ID")
                ?? cfg?.SubscriptionId
                ?? string.Empty,
            ResourceGroupName = opts.GetValueOrDefault("rg")
                ?? Environment.GetEnvironmentVariable("SENTINEL_RESOURCE_GROUP")
                ?? cfg?.ResourceGroupName
                ?? string.Empty,
            WorkspaceName = opts.GetValueOrDefault("workspace")
                ?? Environment.GetEnvironmentVariable("SENTINEL_WORKSPACE_NAME")
                ?? cfg?.WorkspaceName
                ?? string.Empty,
            Location = opts.GetValueOrDefault("location") ?? cfg?.Location
        };

    private static SentinelRestClient CreateClient(SentinelWorkspaceTarget target, Dictionary<string, string> opts)
    {
        var token = opts.GetValueOrDefault("token") ?? Environment.GetEnvironmentVariable("AZURE_ACCESS_TOKEN");
        IAccessTokenProvider provider = !string.IsNullOrWhiteSpace(token)
            ? new StaticAccessTokenProvider(token)
            : new AzureIdentityTokenProvider();
        return new SentinelRestClient(target, provider);
    }

    private static Dictionary<string, string> ParseOptions(
        string[] args,
        string[]? allowedFlags = null,
        string[]? allowedValueOptions = null)
    {
        var flagSet = allowedFlags is null ? null : new HashSet<string>(allowedFlags, StringComparer.OrdinalIgnoreCase);
        var valSet = allowedValueOptions is null ? null : new HashSet<string>(allowedValueOptions, StringComparer.OrdinalIgnoreCase);
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (var i = 0; i < args.Length; i++)
        {
            var tok = args[i];
            if (!tok.StartsWith("--"))
            {
                throw new ArgumentException($"Unexpected argument '{tok}'. Run 'drover --help' for valid syntax.");
            }

            string key;
            string? inlineVal = null;
            var eqIdx = tok.IndexOf('=');
            if (eqIdx > 2)
            {
                key = tok[2..eqIdx];
                inlineVal = tok[(eqIdx + 1)..];
            }
            else
            {
                key = tok[2..];
            }

            if (flagSet is not null && valSet is not null)
            {
                if (flagSet.Contains(key))
                {
                    if (inlineVal is not null)
                    {
                        if (bool.TryParse(inlineVal, out var b))
                        {
                            if (b) dict[key] = "true";
                            continue;
                        }
                        throw new ArgumentException($"Flag '--{key}' expects true/false or no value, got '{inlineVal}'.");
                    }
                    dict[key] = "true";
                    continue;
                }

                if (valSet.Contains(key))
                {
                    if (inlineVal is not null)
                    {
                        dict[key] = inlineVal;
                        continue;
                    }
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--"))
                    {
                        throw new ArgumentException($"Option '--{key}' requires a value.");
                    }
                    dict[key] = args[++i];
                    continue;
                }

                throw new ArgumentException($"Unknown option '--{key}'. Run 'drover --help' for valid options.");
            }

            if (inlineVal is not null)
            {
                dict[key] = inlineVal;
            }
            else if (i + 1 < args.Length && !args[i + 1].StartsWith("--"))
            {
                dict[key] = args[++i];
            }
            else
            {
                dict[key] = "true";
            }
        }

        return dict;
    }

    private static string SafeName(string s)
    {
        var cleaned = new string(s.Select(c => char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray()).Trim('-');
        return string.IsNullOrWhiteSpace(cleaned) ? "rule" : cleaned;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            Drover — Bulk Microsoft Sentinel Content Manager (C# + PowerShell)

            Usage:
              drover init [dir]
              drover convert sigma <path> [--profile SentinelNative|DefenderXDR|ASIM] [--mapping <file>] [--out <dir>] [--format yaml|json]
              drover convert yara  <path> [--mode DefenderXDR|SentinelNative] [--kind AnalyticRule|HuntingQuery] [--extract-ti] [--out <dir>]
              drover convert ti    <path> [--format Auto|Stix|Misp|Csv|Txt] [--source <name>] [--tlp TLP:AMBER] [--out <file>]
              drover validate <drover.yaml> [--junit <file.xml>] [--html <report.html>] [--ado]
              drover plan     <drover.yaml> [--offline] [--html <report.html>] [--junit <file.xml>] [--summary <file.md>] [--ado] [--pr-comment]
              drover apply    <drover.yaml> [--dry-run] [--html <report.html>] [--summary <file.md>] [--ado] [--concurrency 4]
              drover export   <out-dir>     --subscription <id> --rg <rg> --workspace <ws>
              drover hub list [--filter <q>] [--installed] --subscription <id> --rg <rg> --workspace <ws>
              drover hub install <content-id> [--deploy-rules] [--enable-rules] --subscription <id> --rg <rg> --workspace <ws>
            """);
    }
}
