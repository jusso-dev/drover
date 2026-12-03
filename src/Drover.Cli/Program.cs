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
            Console.WriteLine("drover 0.2.0");
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "init" => RunInit(args[1..]),
                "convert" => RunConvert(args[1..]),
                "validate" => await RunValidateAsync(args[1..], cts.Token),
                "plan" => await RunPlanAsync(args[1..], cts.Token),
                "apply" => await RunApplyAsync(args[1..], cts.Token),
                "import" => await RunImportAsync(args[1..], cts.Token),
                "export" => await RunExportAsync(args[1..], cts.Token),
                "hub" => await RunHubAsync(args[1..], cts.Token),
                "schema" => await RunSchemaAsync(args[1..], cts.Token),
                "pr-comment" => await RunPrCommentAsync(args[1..], cts.Token),
                _ => UnknownCommand(args[0])
            };
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Operation cancelled.");
            return 130;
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

    private static async Task<int> RunValidateAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover validate <drover.yaml> [--schema <file.json>] [--test-query] [--redact-ti] [--redact-kql] [--junit <file>] [--html <file>] [--ado]");
            return 1;
        }

        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["ado", "test-query", "redact-ti", "redact-kql"],
            allowedValueOptions: ["junit", "html", "schema", "subscription", "rg", "workspace", "location", "token"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var manifest = orchestrator.LoadManifest(args[0]);
        var bundle = orchestrator.LoadBundleFromManifest(args[0]);

        var validator = new ContentValidator();
        if (opts.TryGetValue("schema", out var schemaPath))
        {
            validator.SchemaCache = KustoSchemaValidator.LoadSchemaCache(schemaPath);
        }

        ValidationReport report;
        if (opts.ContainsKey("test-query"))
        {
            var target = BuildTarget(manifest.Workspace, opts);
            if (!target.IsConfigured)
            {
                Console.Error.WriteLine("--test-query requires --subscription, --rg, and --workspace (or workspace in drover.yaml).");
                return 1;
            }
            using var client = CreateClient(target, opts);
            report = await validator.ValidateBundleAsync(bundle, client, testQueries: true, ct);
        }
        else
        {
            report = validator.ValidateBundle(bundle);
        }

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
            var htmlOpts = new HtmlReportOptions
            {
                RedactThreatIntel = ResolveBoolFlag(opts, "redact-ti", defaultValue: adoMode),
                RedactKql = ResolveBoolFlag(opts, "redact-kql", defaultValue: false)
            };
            var full = Path.GetFullPath(htmlPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, HtmlReportRenderer.RenderValidationReport(bundle, report, args[0], htmlOpts));
            Console.WriteLine($"Wrote HTML validation report -> {full}");
        }

        if (adoMode)
        {
            AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out);
        }

        Console.WriteLine($"Result: {(report.IsValid ? "VALID" : "FAILED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s))");
        return report.IsValid ? 0 : 2;
    }

    private static async Task<int> RunPlanAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover plan <drover.yaml> [--offline] [--state <file>] [--prune] [--plan-out <file>] [--targets-file <file>] [--canary <ws>] [--check-rbac] [--redact-ti] [--ado] [--junit <file>] [--html <file>] [--summary <file.md>] [--pr-comment]");
            return 1;
        }

        var manifestPath = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["offline", "ado", "pr-comment", "prune", "check-rbac", "redact-ti", "redact-kql", "skip-existing-enabled"],
            allowedValueOptions: ["junit", "html", "summary", "state", "plan-out", "targets-file", "canary", "subscription", "rg", "workspace", "location", "token"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var manifest = orchestrator.LoadManifest(manifestPath);
        var baseDir = Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? Directory.GetCurrentDirectory();

        // Multi-workspace fleet plan mode
        var fleetTargets = ResolveFleetTargets(manifest, opts);
        if (fleetTargets.Count > 0 && !opts.ContainsKey("offline"))
        {
            var multi = new MultiWorkspaceOrchestrator();
            var outcomes = await multi.ExecuteFleetAsync(
                manifest, baseDir, fleetTargets,
                ws => CreateClient(ws, opts),
                planOnly: true,
                deployOptions: new DeployOptions
                {
                    DryRun = true,
                    Prune = opts.ContainsKey("prune"),
                    StatePath = opts.GetValueOrDefault("state"),
                    SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled")
                },
                canaryWorkspace: opts.GetValueOrDefault("canary"),
                checkRbac: opts.ContainsKey("check-rbac"),
                ct);

            foreach (var o in outcomes)
            {
                Console.WriteLine($"  [{(o.Succeeded ? "OK" : "FAIL")}] {o.TargetName} ({o.WorkspaceName}): {o.ChangeCount} change(s), {o.SkippedCount} unchanged{(o.ErrorMessage is null ? "" : $" — {o.ErrorMessage}")}");
            }

            if (opts.TryGetValue("html", out var fleetHtml))
            {
                var full = Path.GetFullPath(fleetHtml);
                Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                File.WriteAllText(full, HtmlReportRenderer.RenderMultiWorkspaceReport(manifest.Name, outcomes, isPlanOnly: true, manifestPath));
                Console.WriteLine($"Wrote multi-workspace HTML plan report -> {full}");
            }

            return outcomes.All(o => o.Succeeded) ? 0 : 2;
        }

        var bundle = orchestrator.LoadBundleFromManifest(manifestPath);
        var state = opts.TryGetValue("state", out var statePath) ? ReconciliationEngine.LoadState(statePath) : null;

        ISentinelClient? client = null;
        SentinelWorkspaceTarget? target = null;
        if (!opts.ContainsKey("offline"))
        {
            target = BuildTarget(manifest.Workspace, opts);
            if (target.IsConfigured)
            {
                client = CreateClient(target, opts);
            }
        }

        try
        {
            if (client is not null && opts.ContainsKey("check-rbac"))
            {
                var rbac = await client.CheckRbacPermissionsAsync(ct);
                foreach (var chk in rbac.Checks)
                {
                    Console.WriteLine($"  [RBAC {(chk.Allowed ? "OK" : "DENY")}] {chk.RequiredAction} ({chk.Description})");
                }
                if (!rbac.AllAllowed)
                {
                    Console.Error.WriteLine("RBAC preflight check failed: missing required Sentinel permissions.");
                    return 3;
                }
            }

            var plan = await orchestrator.BuildPlanAsync(
                bundle, client, state,
                includeOrphans: opts.ContainsKey("prune"),
                skipExistingEnabledAnalyticRules: opts.ContainsKey("skip-existing-enabled"),
                ct);
            Console.WriteLine($"Drover Plan ({(plan.OfflineMode ? "OFFLINE" : plan.WorkspaceName)})");
            foreach (var item in plan.Items)
            {
                var sym = item.Operation switch
                {
                    PlanOperation.Create => "+",
                    PlanOperation.Update => "~",
                    PlanOperation.Replace => "!",
                    PlanOperation.Delete => "-",
                    PlanOperation.Upload => "^",
                    PlanOperation.Unchanged => "=",
                    _ => "."
                };
                Console.WriteLine($"  {sym} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
            }

            if (opts.TryGetValue("plan-out", out var planOutPath))
            {
                var wsKey = target is not null && target.IsConfigured ? ReconciliationEngine.BuildWorkspaceKey(target) : null;
                ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, wsKey, planOutPath);
                Console.WriteLine($"Wrote signed plan artifact -> {Path.GetFullPath(planOutPath)}");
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
                var htmlOpts = new HtmlReportOptions
                {
                    RedactThreatIntel = ResolveBoolFlag(opts, "redact-ti", defaultValue: adoMode),
                    RedactKql = ResolveBoolFlag(opts, "redact-kql", defaultValue: false)
                };
                var full = Path.GetFullPath(htmlPath);
                Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                File.WriteAllText(full, HtmlReportRenderer.RenderPlanReport(bundle, plan, manifestPath, htmlOpts));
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
                var msg = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(adoEnv, AzureDevOpsReporter.RenderPlanMarkdown(plan), ct: ct);
                Console.WriteLine($"Azure DevOps PR: {msg}");
            }

            Console.WriteLine($"Summary: +{plan.CreateCount} create, ~{plan.UpdateCount} update, !{plan.ReplaceCount} replace, -{plan.DeleteCount} delete, ^{plan.UploadCount} upload, ={plan.UnchangedCount} unchanged | Validation: {plan.Validation.ErrorCount} error(s), {plan.Validation.WarningCount} warning(s)");
            return plan.Validation.IsValid ? 0 : 2;
        }
        finally
        {
            if (client is IDisposable d) d.Dispose();
        }
    }

    private static async Task<int> RunApplyAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover apply <drover.yaml> [--dry-run] [--force] [--prune] [--state <file>] [--plan-in <file>] [--targets-file <file>] [--canary <ws>] [--max-changes <N>] [--check-rbac] [--sync-revocations] [--ado] [--html <file>] [--summary <file.md>] [--concurrency 4]");
            return 1;
        }

        var manifestPath = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["dry-run", "ado", "skip-validation", "force", "prune", "check-rbac", "sync-revocations", "skip-existing-enabled"],
            allowedValueOptions: ["html", "summary", "concurrency", "state", "plan-in", "targets-file", "canary", "max-changes", "subscription", "rg", "workspace", "location", "token"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");

        var orchestrator = new BundleOrchestrator();
        var manifest = orchestrator.LoadManifest(manifestPath);
        var baseDir = Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? Directory.GetCurrentDirectory();

        var concurrency = manifest.Defaults.MaxConcurrency;
        if (opts.TryGetValue("concurrency", out var rawConc))
        {
            if (!int.TryParse(rawConc, out concurrency) || concurrency < 1 || concurrency > 16)
            {
                Console.Error.WriteLine($"Invalid --concurrency value '{rawConc}'. Expected an integer between 1 and 16.");
                return 1;
            }
        }

        int? maxChanges = null;
        if (opts.TryGetValue("max-changes", out var rawMax))
        {
            if (!int.TryParse(rawMax, out var mc) || mc < 0)
            {
                Console.Error.WriteLine($"Invalid --max-changes value '{rawMax}'. Expected a non-negative integer.");
                return 1;
            }
            maxChanges = mc;
        }

        var dryRun = opts.ContainsKey("dry-run");
        var deployOptions = new DeployOptions
        {
            DryRun = dryRun,
            MaxConcurrency = concurrency,
            Force = opts.ContainsKey("force"),
            Prune = opts.ContainsKey("prune"),
            StatePath = opts.GetValueOrDefault("state"),
            MaxChanges = maxChanges,
            SyncThreatIntelRevocations = opts.ContainsKey("sync-revocations"),
            SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled")
        };

        // Multi-workspace fleet apply mode
        var fleetTargets = ResolveFleetTargets(manifest, opts);
        if (fleetTargets.Count > 0)
        {
            var multi = new MultiWorkspaceOrchestrator();
            var outcomes = await multi.ExecuteFleetAsync(
                manifest, baseDir, fleetTargets,
                ws => CreateClient(ws, opts),
                planOnly: false,
                deployOptions: deployOptions,
                canaryWorkspace: opts.GetValueOrDefault("canary"),
                checkRbac: opts.ContainsKey("check-rbac"),
                ct);

            foreach (var o in outcomes)
            {
                Console.WriteLine($"  [{(o.Succeeded ? "OK" : "FAIL")}] {o.TargetName} ({o.WorkspaceName}): {o.ChangeCount} change(s), {o.SkippedCount} skipped{(o.ErrorMessage is null ? "" : $" — {o.ErrorMessage}")}");
            }

            if (opts.TryGetValue("html", out var fleetHtml))
            {
                var full = Path.GetFullPath(fleetHtml);
                Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                File.WriteAllText(full, HtmlReportRenderer.RenderMultiWorkspaceReport(manifest.Name, outcomes, isPlanOnly: false, manifestPath));
                Console.WriteLine($"Wrote multi-workspace HTML deployment report -> {full}");
            }

            return outcomes.All(o => o.Succeeded) ? 0 : 1;
        }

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

        var target = BuildTarget(manifest.Workspace, opts);
        if (!dryRun && !target.IsConfigured)
        {
            Console.Error.WriteLine("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or configure workspace in drover.yaml).");
            return 1;
        }

        if (opts.TryGetValue("plan-in", out var planInPath))
        {
            var expectedKey = target.IsConfigured ? ReconciliationEngine.BuildWorkspaceKey(target) : null;
            var artifact = ReconciliationEngine.LoadAndVerifySignedPlan(planInPath, expectedKey);
            deployOptions.ReviewedPlan = artifact.Plan;
            Console.WriteLine($"Verified signed plan artifact '{planInPath}' (SHA-256: {artifact.PayloadSha256[..12]}...).");
        }

        using var client = CreateClient(target, opts);
        if (!dryRun && opts.ContainsKey("check-rbac"))
        {
            var rbac = await client.CheckRbacPermissionsAsync(ct);
            if (!rbac.AllAllowed)
            {
                var missing = string.Join(", ", rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction));
                Console.Error.WriteLine($"RBAC preflight failed: missing permissions: {missing}");
                return 3;
            }
        }

        if (dryRun && !target.IsConfigured)
        {
            // Offline dry-run: don't attempt live ARM GETs when workspace isn't configured
            deployOptions.Force = true;
        }

        var summary = await orchestrator.DeployBundleAsync(bundle, client, deployOptions, ct);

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

    private static async Task<int> RunImportAsync(string[] args, CancellationToken ct)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("Usage: drover import <analytic-rules|hunting-queries> <path-or-glob> [--enable|--disable] [--dry-run] [--force] [--skip-validation] [--check-rbac] [--concurrency 4] [--junit <file.xml>] [--html <file.html>] [--summary <file.md>] [--ado] --subscription <id> --rg <rg> --workspace <ws>");
            return 1;
        }

        var kind = args[0].ToLowerInvariant();
        var pathSpecs = new List<string>();
        var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--"))
        {
            pathSpecs.Add(args[idx++]);
        }

        if (pathSpecs.Count == 0)
        {
            Console.Error.WriteLine("At least one file, directory, or glob path is required.");
            return 1;
        }

        var opts = ParseOptions(
            args[idx..],
            allowedFlags: ["enable", "disable", "dry-run", "force", "skip-validation", "check-rbac", "ado", "skip-existing-enabled"],
            allowedValueOptions: ["junit", "html", "summary", "concurrency", "schema", "subscription", "rg", "workspace", "location", "token"]);

        if (opts.ContainsKey("enable") && opts.ContainsKey("disable"))
        {
            Console.Error.WriteLine("Specify either --enable or --disable, not both.");
            return 1;
        }

        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");
        var baseDir = Directory.GetCurrentDirectory();

        var bundle = new DroverBundle
        {
            Name = $"import-{kind}"
        };

        switch (kind)
        {
            case "analytic-rules" or "rules" or "analytics":
                foreach (var spec in pathSpecs)
                {
                    foreach (var file in BundleOrchestrator.ResolveFiles(baseDir, spec, ".yaml", ".yml", ".json"))
                    {
                        foreach (var rule in ContentLoaders.LoadAnalyticRules(file))
                        {
                            if (opts.ContainsKey("enable")) rule.Enabled = true;
                            else if (opts.ContainsKey("disable")) rule.Enabled = false;
                            bundle.AnalyticRules.Add(rule);
                        }
                    }
                }
                break;

            case "hunting-queries" or "hunting" or "hunts":
                foreach (var spec in pathSpecs)
                {
                    foreach (var file in BundleOrchestrator.ResolveFiles(baseDir, spec, ".kql", ".yaml", ".yml", ".json"))
                    {
                        bundle.HuntingQueries.AddRange(ContentLoaders.LoadHuntingQueries(file));
                    }
                }
                break;

            default:
                Console.Error.WriteLine($"Unknown import type '{kind}'. Expected: analytic-rules, hunting-queries.");
                return 1;
        }

        var totalLoaded = bundle.AnalyticRules.Count + bundle.HuntingQueries.Count;
        if (totalLoaded == 0)
        {
            Console.Error.WriteLine($"No {kind} matched path(s): {string.Join(", ", pathSpecs)}");
            return 1;
        }

        var validator = new ContentValidator();
        if (opts.TryGetValue("schema", out var schemaPath))
        {
            validator.SchemaCache = KustoSchemaValidator.LoadSchemaCache(schemaPath);
        }

        var report = validator.ValidateBundle(bundle);
        if (opts.TryGetValue("junit", out var junitPath))
        {
            var full = Path.GetFullPath(junitPath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, AzureDevOpsReporter.BuildJUnitXml(bundle, report));
            Console.WriteLine($"Wrote JUnit validation report -> {full}");
        }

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
        var target = BuildTarget(null, opts);
        if (!dryRun && !target.IsConfigured)
        {
            Console.Error.WriteLine("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or use --dry-run).");
            return 1;
        }

        var concurrency = 4;
        if (opts.TryGetValue("concurrency", out var rawConc))
        {
            if (!int.TryParse(rawConc, out concurrency) || concurrency < 1 || concurrency > 16)
            {
                Console.Error.WriteLine($"Invalid --concurrency value '{rawConc}'. Expected an integer between 1 and 16.");
                return 1;
            }
        }

        var deployOptions = new DeployOptions
        {
            DryRun = dryRun,
            MaxConcurrency = concurrency,
            Force = opts.ContainsKey("force") || (dryRun && !target.IsConfigured),
            SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled")
        };

        using var client = CreateClient(target, opts);
        if (!dryRun && opts.ContainsKey("check-rbac"))
        {
            var rbac = await client.CheckRbacPermissionsAsync(ct);
            if (!rbac.AllAllowed)
            {
                var missing = string.Join(", ", rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction));
                Console.Error.WriteLine($"RBAC preflight failed: missing permissions: {missing}");
                return 3;
            }
        }

        var orchestrator = new BundleOrchestrator();
        var summary = await orchestrator.DeployBundleAsync(bundle, client, deployOptions, ct);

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
            File.WriteAllText(full, HtmlReportRenderer.RenderDeploymentReport(summary, bundle.Name, string.Join(", ", pathSpecs)));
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

    private static async Task<int> RunExportAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover export <out-dir> [--enabled-only] [--analytic-rules-only] --subscription <id> --rg <rg> --workspace <ws>");
            return 1;
        }

        var outDir = args[0];
        var opts = ParseOptions(
            args[1..],
            allowedFlags: ["enabled-only", "analytic-rules-only"],
            allowedValueOptions: ["subscription", "rg", "workspace", "location", "token"]);
        var target = BuildTarget(null, opts);
        if (!target.IsConfigured)
        {
            Console.Error.WriteLine("Provide --subscription, --rg, and --workspace.");
            return 1;
        }

        var exportOptions = new ExportOptions
        {
            EnabledOnly = opts.ContainsKey("enabled-only"),
            AnalyticRulesOnly = opts.ContainsKey("analytic-rules-only")
        };

        using var client = CreateClient(target, opts);
        var manifestPath = await new BundleOrchestrator().ExportWorkspaceBundleAsync(client, outDir, exportOptions, ct);
        Console.WriteLine($"Exported workspace '{target.WorkspaceName}' -> {manifestPath}");
        return 0;
    }

    private static async Task<int> RunSchemaAsync(string[] args, CancellationToken ct)
    {
        if (args.Length < 2 || !args[0].Equals("export", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("Usage: drover schema export <out-schema.json> --subscription <id> --rg <rg> --workspace <ws>");
            return 1;
        }

        var outPath = args[1];
        var opts = ParseOptions(
            args[2..],
            allowedFlags: [],
            allowedValueOptions: ["subscription", "rg", "workspace", "location", "token"]);
        var target = BuildTarget(null, opts);
        if (!target.IsConfigured)
        {
            Console.Error.WriteLine("Provide --subscription, --rg, and --workspace.");
            return 1;
        }

        using var client = CreateClient(target, opts);
        var cache = await client.ExportWorkspaceSchemaAsync(ct);
        KustoSchemaValidator.SaveSchemaCache(cache, outPath);
        Console.WriteLine($"Exported {cache.Tables.Count} table schema(s) from '{target.WorkspaceName}' -> {Path.GetFullPath(outPath)}");
        return 0;
    }

    private static async Task<int> RunPrCommentAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("Usage: drover pr-comment <summary-markdown-file>");
            return 1;
        }

        var md = await File.ReadAllTextAsync(args[0], ct);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (!adoEnv.CanCommentOnPullRequest)
        {
            Console.WriteLine("Skipping PR comment (not in an Azure Pipelines PR context or SYSTEM_ACCESSTOKEN is absent).");
            return 0;
        }

        var result = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(adoEnv, md, ct: ct);
        Console.WriteLine($"Azure DevOps PR: {result}");
        return 0;
    }

    private static async Task<int> RunHubAsync(string[] args, CancellationToken ct)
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
                ? await client.ListInstalledContentHubPackagesAsync(ct)
                : await client.ListContentHubCatalogAsync(opts.GetValueOrDefault("filter"), ct);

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
            await client.InstallContentHubSolutionAsync(contentId, opts.GetValueOrDefault("version"), ct);
            Console.WriteLine($"Installed Content Hub solution '{contentId}'.");

            if (opts.ContainsKey("deploy-rules"))
            {
                var hub = new ContentHubService(client);
                var rules = await hub.ExtractAnalyticRulesFromTemplatesAsync(new ContentHubSolutionSpec
                {
                    ContentId = contentId,
                    DeployAnalyticRuleTemplates = true,
                    EnableDeployedRules = opts.ContainsKey("enable-rules")
                }, ct);

                foreach (var r in rules)
                {
                    await client.UpsertAnalyticRuleAsync(r, ct);
                    Console.WriteLine($"  Upserted analytic rule: {r.DisplayName}");
                }
            }
            return 0;
        }

        Console.Error.WriteLine("Usage: drover hub <list|install> ...");
        return 1;
    }

    private static List<WorkspaceTargetConfig> ResolveFleetTargets(DroverManifest manifest, Dictionary<string, string> opts)
    {
        if (opts.TryGetValue("targets-file", out var tfPath))
        {
            return MultiWorkspaceOrchestrator.LoadTargetsFile(tfPath);
        }
        return manifest.Targets ?? [];
    }

    private static bool ResolveBoolFlag(Dictionary<string, string> opts, string key, bool defaultValue)
    {
        if (!opts.TryGetValue(key, out var raw)) return defaultValue;
        return bool.TryParse(raw, out var b) ? b : true;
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
            : new AzureIdentityTokenProvider(
                authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(target.ManagementEndpoint),
                subscriptionId: target.SubscriptionId);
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
                            dict[key] = b ? "true" : "false";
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
              drover schema export <out.json> --subscription <id> --rg <rg> --workspace <ws>
              drover validate <drover.yaml> [--schema <schema.json>] [--test-query] [--redact-ti] [--redact-kql] [--junit <file.xml>] [--html <report.html>] [--ado]
              drover plan     <drover.yaml> [--offline] [--state <file.json>] [--prune] [--skip-existing-enabled] [--plan-out <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--check-rbac] [--redact-ti] [--html <report.html>] [--junit <file.xml>] [--summary <file.md>] [--ado] [--pr-comment]
              drover apply    <drover.yaml> [--dry-run] [--force] [--prune] [--skip-existing-enabled] [--state <file.json>] [--plan-in <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--max-changes <N>] [--check-rbac] [--sync-revocations] [--html <report.html>] [--summary <file.md>] [--ado] [--concurrency 4]
              drover import   <analytic-rules|hunting-queries> <path-or-glob...> [--enable|--disable] [--skip-existing-enabled] [--dry-run] [--force] [--check-rbac] [--junit <file.xml>] [--html <report.html>] [--summary <file.md>] [--ado] --subscription <id> --rg <rg> --workspace <ws>
              drover export   <out-dir>     [--enabled-only] [--analytic-rules-only] --subscription <id> --rg <rg> --workspace <ws>
              drover hub list [--filter <q>] [--installed] --subscription <id> --rg <rg> --workspace <ws>
              drover hub install <content-id> [--deploy-rules] [--enable-rules] --subscription <id> --rg <rg> --workspace <ws>
              drover pr-comment <summary.md>
            """);
    }
}
