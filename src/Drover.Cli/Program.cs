using System.Globalization;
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

public static partial class Program
{
    private static readonly ISerializer YamlSer = new SerializerBuilder().WithNamingConvention(CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull).Build();
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly string[] WsOpts = ["subscription", "rg", "workspace", "location", "cloud", "token"];
    private static readonly string[] DefenderOpts = ["tenant", "graph-token", "graph-endpoint"];
    private static readonly AsyncLocal<bool> JsonMode = new();
    private static readonly AsyncLocal<bool> JsonWritten = new();

    /// <summary>What a command that fails leaves for the summary and the pull request comment.</summary>
    private sealed class FailureNotes
    {
        public string? Message, SummaryPath;
        public ValidationReport? Validation;
        public IReadOnlySet<string>? SensitiveThreatIntel;
        /// <summary>The plan to show, when the command stopped to have it confirmed.</summary>
        public string? Markdown;
        /// <summary>Changing is set when live changes begin, so a later failure does not read as if nothing had happened.</summary>
        public bool Commented, Changing;
        /// <summary>Null until the command has accepted its options.</summary>
        public Dictionary<string, string>? Options;
        private bool _guessed;
        private (bool, DateTime, long) _before;

        /// <param name="guessed">The command did not accept these options, so what follows --summary may be a file of another kind.</param>
        public void Accept(Dictionary<string, string> options, bool guessed = false)
        {
            (Options, SummaryPath, _guessed) = (options, options.GetValueOrDefault("summary"), guessed);
            _before = Stamp();
        }

        /// <summary>Whether the command wrote no summary, and the file may be written: it is new, or an earlier summary.</summary>
        public bool NeedsSummary => !string.IsNullOrWhiteSpace(SummaryPath) && Stamp() == _before && !Directory.Exists(SummaryPath)
            && (File.Exists(SummaryPath) && File.ReadLines(SummaryPath).FirstOrDefault() == AzureDevOpsReporter.PrCommentMarker
                || Path.GetExtension(SummaryPath).ToLowerInvariant() is ".md" or ".markdown" && !(_guessed && File.Exists(SummaryPath))
                || !_guessed && !File.Exists(SummaryPath));

        private (bool, DateTime, long) Stamp() => !string.IsNullOrWhiteSpace(SummaryPath) && File.Exists(SummaryPath) && new FileInfo(SummaryPath) is var f ? (true, f.LastWriteTimeUtc, f.Length) : default;
    }
    private static readonly AsyncLocal<FailureNotes?> Failure = new();

    public static async Task<int> Main(string[] args)
    {
        var notes = Failure.Value = new FailureNotes();
        try
        {
            var undefined = UndefinedVariable(args);
            var exitCode = await RunAsync(undefined is null ? args : [UndefinedCommand, undefined, .. HasFlag(args, "--json") ? new[] { "--json" } : [], .. HasFlag(args, "--ado") ? new[] { "--ado" } : []]);
            if (exitCode != 0) await ReportFailureAsync(args, notes);
            return exitCode;
        }
        finally { Failure.Value = null; }
    }

    private const string UndefinedCommand = "\0undefined";

    /// <summary>Writes the summary, and updates the comment, that the command did not get to.</summary>
    private static async Task ReportFailureAsync(string[] args, FailureNotes notes)
    {
        if (notes.Options is null) notes.Accept(LooseOptions(args), guessed: true);
        var opts = notes.Options!;
        var env = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var markdown = notes.Markdown ?? AzureDevOpsReporter.RenderFailureMarkdown(notes.Message, notes.Validation, notes.SensitiveThreatIntel, notes.Changing);
        try
        {
            if (notes.NeedsSummary)
            {
                WriteFile(notes.SummaryPath!, markdown);
                // The pipeline templates upload the summary of the other commands themselves
                if (args[0].ToLowerInvariant() is "plan" or "apply" or "import" or "exchange" && !opts.ContainsKey("json") && (env.IsAzurePipelines || opts.ContainsKey("ado")))
                    PipelineOutput.WriteCommand(Console.Out, $"##vso[task.uploadsummary]{AzureDevOpsReporter.EscapeVsoData(Path.GetFullPath(notes.SummaryPath!))}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { Console.Error.WriteLine($"Warning: the summary was not written: {ex.Message}"); }
        if (!notes.Commented && opts.ContainsKey("pr-comment") && env.CanCommentOnPullRequest) await PostPullRequestCommentAsync(env, () => markdown, opts, 1, true, CancellationToken.None);
    }

    private static void ChangesBegin(bool dryRun) { if (!dryRun && Failure.Value is { } notes) notes.Changing = true; }

    /// <summary>The options of a command that was not run, because one of its values is an undefined variable. Those are left out.</summary>
    private static Dictionary<string, string> LooseOptions(string[] args)
    {
        var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            var parts = args[i][2..].Split('=', 2);
            var value = parts.Length > 1 ? parts[1] : i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[i + 1] : "true";
            if (value.Equals("false", StringComparison.OrdinalIgnoreCase) || PipelineVariable().IsMatch(value)) opts.Remove(parts[0]); else opts[parts[0]] = value;
        }
        return opts;
    }

    /// <summary>
    /// Azure Pipelines leaves $(name) as it is when the variable does not exist. Taken for a value, it would name another state file or
    /// workspace. Text with spaces, such as a query, is left alone.
    /// </summary>
    internal static string? UndefinedVariable(string[] args, Func<string, string?>? getter = null) =>
        !AzureDevOpsEnvironment.FromEnvironmentVariables(getter).IsAzurePipelines ? null
        : args.Where(a => !a.Any(char.IsWhiteSpace)).Select(a => PipelineVariable().Match(a)).FirstOrDefault(m => m.Success) is { } match ? $"'{match.Value}' was given, but that pipeline variable is not defined." : null;

    [System.Text.RegularExpressions.GeneratedRegex(@"\$\([^()\s]+\)")]
    private static partial System.Text.RegularExpressions.Regex PipelineVariable();

    private static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help") { PrintUsage(); return 0; }
        var jsonMode = HasFlag(args, "--json");
        JsonMode.Value = jsonMode;
        JsonWritten.Value = false;
        using var protectedConsole = PipelineOutput.IsPipeline() || HasFlag(args, "--ado") ? PipelineOutput.ProtectConsole(jsonMode) : null;
        try
        {
            if (args[0] == UndefinedCommand) return Err(args[1]);
            if (args[0].Equals("help", StringComparison.OrdinalIgnoreCase))
            {
                if (args.Length == 1) { PrintUsage(); return 0; }
                return TryPrintCommandHelp(args[1]) ? 0 : Err($"Unknown command '{args[1]}'. Run 'drover --help' for usage.");
            }
            if (args[0] is "-v" or "--version" or "version")
            {
                if (jsonMode) PrintJson(new { version = DroverVersion });
                else Console.WriteLine($"drover {DroverVersion}");
                return 0;
            }
            if (HasHelpFlag(args[1..]))
                return TryPrintCommandHelp(args[0]) ? 0 : Err($"Unknown command '{args[0]}'. Run 'drover --help' for usage.");

            using var cts = new CancellationTokenSource();
            ConsoleCancelEventHandler cancelHandler = (_, e) => { e.Cancel = true; cts.Cancel(); };
            Console.CancelKeyPress += cancelHandler;
            // Pipelines stop a job with SIGTERM
            using var onTerminate = System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGTERM, s => { s.Cancel = true; cts.Cancel(); });
            try
            {
                return args[0].ToLowerInvariant() switch
                {
                    "init" => RunInit(args[1..]), "discover" => RunDiscover(args[1..]), "convert" => RunConvert(args[1..]),
                    "validate" => await RunValidateAsync(args[1..], cts.Token), "plan" => await RunPlanAsync(args[1..], cts.Token),
                    "apply" => await RunApplyAsync(args[1..], cts.Token), "import" => await RunImportAsync(args[1..], cts.Token),
                    "export" => await RunExportAsync(args[1..], cts.Token), "hub" => await RunHubAsync(args[1..], cts.Token),
                    "schema" => await RunSchemaAsync(args[1..], cts.Token), "pr-comment" => await RunPrCommentAsync(args[1..], cts.Token),
                    "rules" => await RunRulesAsync(args[1..], cts.Token), "ti" => await RunTiAsync(args[1..], cts.Token),
                    "exchange" => await RunExchangeAsync(args[1..], cts.Token),
                    "backup" => await RunBackupAsync(args[1..], cts.Token), "restore" => await RunRestoreAsync(args[1..], cts.Token),
                    "migrate" => await RunMigrateAsync(args[1..], cts.Token), "drift" => await RunDriftAsync(args[1..], cts.Token),
                    "templates" => await RunTemplatesAsync(args[1..], cts.Token), "coverage" => await RunCoverageAsync(args[1..], cts.Token),
                    "lint" => await RunLintAsync(args[1..], cts.Token),
                    "doctor" => await RunDoctorAsync(args[1..], cts.Token), "sources" => await RunSourcesAsync(args[1..], cts.Token),
                    "tables" => await RunTablesAsync(args[1..], cts.Token), "migrate-tables" => await RunMigrateTablesAsync(args[1..], cts.Token),
                    "backtest" => await RunBacktestAsync(args[1..], cts.Token), "tuning" => await RunTuningAsync(args[1..], cts.Token),
                    "adopt" => await RunAdoptAsync(args[1..], cts.Token), "promote" => await RunPromoteAsync(args[1..], cts.Token),
                    "cutover" => await RunCutoverAsync(args[1..], cts.Token), "finops" => await RunFinOpsAsync(args[1..], cts.Token),
                    "dcr" => RunDcr(args[1..]), "rbac" => await RunRbacAsync(args[1..], cts.Token),
                    "defender" => await RunDefenderPostureAsync(args[1..], cts.Token),
                    var u => Err($"Unknown command '{u}'. Run 'drover --help' for usage.")
                };
            }
            catch (OperationCanceledException ex)
            {
                var message = ex is DeploymentStoppedException ? ex.Message : "Operation cancelled.";
                if (Failure.Value is { } notes) notes.Message = message;
                if (jsonMode && !JsonWritten.Value) PrintJson(new { error = message, category = "cancelled", exitCode = 130 });
                Console.Error.WriteLine(message);
                return 130;
            }
            catch (Exception ex) { return HandleUnhandledException(ex, jsonMode); }
            finally { Console.CancelKeyPress -= cancelHandler; }
        }
        finally
        {
            JsonMode.Value = false;
            JsonWritten.Value = false;
        }
    }

    /// <summary>
    /// What to say when a path does not exist, or the folder a pattern looks in, or null. Going on with the others would leave content out and
    /// still report success. A pattern may match nothing, which only gets a warning. The PowerShell module does the same.
    /// </summary>
    private static string? MissingPaths(string baseDir, IEnumerable<string> specs)
    {
        var missing = specs.Where(spec =>
        {
            // The '?' in \\?\C:\... is not a wildcard
            var wildcard = spec.IndexOfAny(['*', '?'], spec.StartsWith(@"\\?\", StringComparison.Ordinal) || spec.StartsWith(@"\\.\", StringComparison.Ordinal) || spec.StartsWith("//?/", StringComparison.Ordinal) ? 4 : 0);
            if (wildcard < 0) return !File.Exists(Path.Combine(baseDir, spec)) && !Directory.Exists(Path.Combine(baseDir, spec));
            var folder = spec[..(spec.LastIndexOfAny(['/', '\\'], wildcard) + 1)].Replace('\\', '/');
            return folder.Length > 0 && !Directory.Exists(Path.Combine(baseDir, folder));
        }).ToList();
        return missing.Count == 0 ? null : $"Nothing was changed, because this path does not exist: {string.Join(", ", missing)}";
    }

    /// <summary>Every error, and the first warnings: a large bundle can have hundreds.</summary>
    private static void PrintIssues(ValidationReport report, IReadOnlySet<string>? sensitiveThreatIntel)
    {
        const int most = 20;
        var shown = AzureDevOpsReporter.Redact(report, sensitiveThreatIntel).Issues;
        var warnings = shown.Where(i => i.Severity == ValidationSeverity.Warning).ToList();
        foreach (var i in shown.Where(i => i.Severity == ValidationSeverity.Error).Concat(warnings.Take(most)))
            Console.WriteLine($"  [{i.Severity}] {i.Code} ({i.ResourceType}/{i.ResourceName}): {i.Message}");
        if (warnings.Count > most) Console.WriteLine($"  ... and {warnings.Count - most} more warning(s). --json lists them all.");
    }

    /// <summary>Loads a manifest for a command that only reads it. What could not be found is said, because the answer leaves it out.</summary>
    /// <param name="overlayProblems">False for a command that shows those itself.</param>
    private static DroverBundle LoadForReading(string manifestPath, bool overlayProblems = true)
    {
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifestPath);
        foreach (var w in bundle.ReadingWarnings()) if (overlayProblems || !w.StartsWith("Overlay '", StringComparison.Ordinal)) Console.Error.WriteLine($"  warning: {w}");
        return bundle;
    }

    private static void NoteInvalid(ValidationReport report, IReadOnlySet<string>? sensitiveThreatIntel)
    {
        if (Failure.Value is not { } notes) return;
        (notes.Message, notes.Validation, notes.SensitiveThreatIntel) = ($"Validation failed with {report.ErrorCount} error(s).", report, sensitiveThreatIntel);
    }

    private static bool HasFlag(string[] args, string flag) => args.Any(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase) || a.Equals(flag + "=true", StringComparison.OrdinalIgnoreCase));

    private static int Err(string msg, int code = 1)
    {
        if (Failure.Value is { } notes) notes.Message ??= msg;
        if (JsonMode.Value && !JsonWritten.Value)
            PrintJson(new { error = msg, exitCode = code });
        Console.Error.WriteLine(msg);
        return code;
    }
    private static void WriteFile(string path, string content, string? label = null)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = Path.Combine(string.IsNullOrEmpty(dir) ? "." : dir, $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmp, content);
            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
        if (label is not null) Console.WriteLine($"Wrote {label} -> {full}");
    }

    internal static int RunInit(string[] args)
    {
        var pos = args.TakeWhile(a => !a.StartsWith("--")).ToArray();
        var opts = ParseOptions(args[pos.Length..], ["discover", "dry-run", "json"], ["name"]);
        var dir = pos.Length > 0 ? Path.GetFullPath(pos[0]) : Directory.GetCurrentDirectory();
        var mp = Path.Combine(dir, "drover.yaml");
        var discoverFlag = opts.ContainsKey("discover");
        var dryRun = opts.ContainsKey("dry-run");
        var json = opts.ContainsKey("json");

        if (discoverFlag)
        {
            var res = RuleDiscoveryService.DiscoverAndAdd(dir, mp, dryRun, opts.GetValueOrDefault("name"));
            PrintDiscovery(res, addMode: true, dryRun, json);
            return 0;
        }

        // If the target folder already holds analytic rule YAMLs in subfolders and has no manifest yet, discover them automatically.
        if (!File.Exists(mp) && Directory.Exists(dir))
        {
            var probe = RuleDiscoveryService.Discover(dir);
            if (probe.Folders.Count > 0)
            {
                var res = RuleDiscoveryService.DiscoverAndAdd(dir, mp, dryRun, opts.GetValueOrDefault("name"));
                PrintDiscovery(res, addMode: true, dryRun, json);
                return 0;
            }
        }

        if (!dryRun)
        {
            foreach (var d in new[] { "analytic-rules", "sigma", "yara", "hunting-queries", "threat-intel", "watchlists", "automation-rules", "workbooks", "parsers" }) Directory.CreateDirectory(Path.Combine(dir, d));
            if (!File.Exists(mp))
                WriteFile(mp, YamlSer.Serialize(new DroverManifest
                {
                    Name = opts.GetValueOrDefault("name") ?? Path.GetFileName(dir), Description = "Managed Microsoft Sentinel content bundle powered by Drover.",
                    AnalyticRules = ["./analytic-rules"], Sigma = [new() { Path = "./sigma", Profile = "DefenderXDR" }],
                    Yara = [new() { Path = "./yara", TargetMode = "DefenderXDR", ExtractThreatIntel = true }],
                    HuntingQueries = ["./hunting-queries"], ThreatIntel = [new() { Path = "./threat-intel", Format = "Auto" }],
                    AutomationRules = ["./automation-rules"], Workbooks = ["./workbooks"], Parsers = ["./parsers"]
                }));
        }
        if (json) PrintJson(new { directory = dir, manifestPath = mp, dryRun, discovered = false });
        else Console.WriteLine($"{(dryRun ? "Would initialise" : "Initialised")} Drover Sentinel bundle at {dir}");
        return 0;
    }

    internal static int RunDiscover(string[] args)
    {
        var pos = args.TakeWhile(a => !a.StartsWith("--")).ToArray();
        var opts = ParseOptions(args[pos.Length..], ["add", "dry-run", "json"], ["manifest", "name"]);
        var root = pos.Length > 0 ? Path.GetFullPath(pos[0]) : Directory.GetCurrentDirectory();
        var add = opts.ContainsKey("add");
        var dryRun = opts.ContainsKey("dry-run");
        var json = opts.ContainsKey("json");
        var defaultManifest = Path.Combine(root, "drover.yaml");
        var manifestPath = opts.TryGetValue("manifest", out var mp) ? Path.GetFullPath(mp) : (add || File.Exists(defaultManifest) ? defaultManifest : null);

        var res = add
            ? RuleDiscoveryService.DiscoverAndAdd(root, manifestPath!, dryRun, opts.GetValueOrDefault("name"))
            : RuleDiscoveryService.Discover(root, manifestPath);
        PrintDiscovery(res, add, dryRun, json);
        return 0;
    }

    private static void PrintDiscovery(RuleDiscoveryResult res, bool addMode, bool dryRun, bool json)
    {
        if (json)
        {
            PrintJson(new
            {
                rootDirectory = res.RootDirectory,
                manifestPath = res.ManifestPath,
                addMode,
                dryRun,
                manifestWritten = res.ManifestWritten,
                totalFolders = res.Folders.Count,
                totalRules = res.TotalRules,
                addedEntries = res.AddedEntries,
                folders = res.Folders.Select(f => new
                {
                    folder = f.RelativeFolder,
                    ruleCount = f.Rules.Count,
                    alreadyCovered = f.AlreadyCovered,
                    rules = f.Rules.Select(r => new { r.RelativePath, r.RuleId, r.DisplayName, r.Kind, r.AlreadyCovered })
                }),
                skippedFiles = res.SkippedFiles
            });
            return;
        }
        Console.WriteLine($"Discovered {res.TotalRules} analytic rule(s) across {res.Folders.Count} folder(s) under {res.RootDirectory}:");
        foreach (var f in res.Folders)
            Console.WriteLine($"  {(f.AlreadyCovered ? "[covered]" : "[new]    ")} {f.RelativeFolder} ({f.Rules.Count} rule(s))");
        if (addMode)
        {
            if (res.AddedEntries.Count == 0) Console.WriteLine($"No new analyticRules entries to add to {res.ManifestPath}.");
            else Console.WriteLine($"{(dryRun ? "Would add" : "Added")} {res.AddedEntries.Count} entry/entries to {res.ManifestPath}: {string.Join(", ", res.AddedEntries)}");
        }
        if (res.SkippedFiles.Count > 0)
            Console.Error.WriteLine($"Skipped {res.SkippedFiles.Count} file(s): {string.Join("; ", res.SkippedFiles.Take(5))}{(res.SkippedFiles.Count > 5 ? " ..." : "")}");
    }

    private static int RunConvert(string[] args)
    {
        if (args.Length < 2) return Err("Usage: drover convert <sigma|yara|ti> <path> [options]");
        var (sub, inputPath, cwd) = (args[0].ToLowerInvariant(), args[1], Directory.GetCurrentDirectory());
        if (sub == "sigma")
        {
            var opts = ParseOptions(args[2..], ["disabled", "strict", "json"], ["profile", "mapping", "frequency", "period", "prefix", "out", "format"]);
            var fmt = opts.GetValueOrDefault("format") ?? "yaml";
            if (!fmt.Equals("yaml", StringComparison.OrdinalIgnoreCase) && !fmt.Equals("json", StringComparison.OrdinalIgnoreCase))
                return Err($"Invalid --format value '{fmt}'. Expected: yaml or json.");
            if (!inputPath.Contains('*') && !inputPath.Contains('?') && !File.Exists(Path.GetFullPath(inputPath)) && !Directory.Exists(Path.GetFullPath(inputPath)))
                return Err($"Input path not found: {inputPath}");
            var freq = ContentLoaders.NormalizeDuration(opts.GetValueOrDefault("frequency"), "PT1H");
            var period = ContentLoaders.NormalizeDuration(opts.GetValueOrDefault("period"), "PT1H");
            if (!ContentValidator.TryParseIsoDuration(freq, out _))
                return Err($"Invalid --frequency value '{opts.GetValueOrDefault("frequency")}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d).");
            if (!ContentValidator.TryParseIsoDuration(period, out _))
                return Err($"Invalid --period value '{opts.GetValueOrDefault("period")}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d).");
            var profile = opts.GetValueOrDefault("profile") ?? "SentinelNative";
            if (!profile.Equals("SentinelNative", StringComparison.OrdinalIgnoreCase) && !profile.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase) && !profile.Equals("MDE", StringComparison.OrdinalIgnoreCase) && !profile.Equals("Defender", StringComparison.OrdinalIgnoreCase) && !profile.Equals("ASIM", StringComparison.OrdinalIgnoreCase))
                return Err($"Invalid --profile value '{profile}'. Expected: SentinelNative, DefenderXDR, or ASIM.");
            var convOpts = new SigmaConversionOptions { Profile = profile, CustomMappingYaml = opts.TryGetValue("mapping", out var mf) ? File.ReadAllText(mf) : null, Enabled = !opts.ContainsKey("disabled"), QueryFrequency = freq, QueryPeriod = period, NamePrefix = opts.GetValueOrDefault("prefix") };
            var rules = BundleOrchestrator.ResolveFiles(cwd, inputPath, ".yaml", ".yml").SelectMany(f => new SigmaToSentinelConverter().ConvertFile(f, convOpts)).ToList();
            var json = opts.ContainsKey("json");
            var fileFormatIsJson = fmt.Equals("json", StringComparison.OrdinalIgnoreCase);
            var strict = opts.ContainsKey("strict");
            var warnCount = rules.Sum(r => r.Warnings.Count);
            if (opts.TryGetValue("out", out var outDir))
            {
                Directory.CreateDirectory(outDir);
                var files = new Core.Converters.ConvertedFiles(outDir);
                foreach (var r in rules) files.Write(r.Id ?? "", r.DisplayName, r.Query, fileFormatIsJson ? "json" : "yaml", fileFormatIsJson ? SentinelPayloadBuilder.BuildAnalyticRulePayload(r).ToJsonString(IndentedJson) : YamlSer.Serialize(r));
                if (files.Warning is { } replaced) Console.Error.WriteLine($"  warning: {replaced}");
                if (json)
                    PrintJson(new { count = rules.Count, warningCount = warnCount, outputDirectory = Path.GetFullPath(outDir), rules = rules.Select(r => new { id = r.ResolveRuleId(), displayName = r.DisplayName, severity = r.Severity, query = r.Query, warnings = r.Warnings, sourcePath = r.SourcePath }) });
                else
                    Console.WriteLine($"Converted {rules.Count} Sigma rule(s) -> {outDir}");
            }
            else if (json)
            {
                PrintJson(new { count = rules.Count, warningCount = warnCount, rules = rules.Select(r => new { id = r.ResolveRuleId(), displayName = r.DisplayName, severity = r.Severity, query = r.Query, warnings = r.Warnings, sourcePath = r.SourcePath }) });
            }
            else
            {
                foreach (var r in rules) { Console.WriteLine($"--- # {r.DisplayName} ({r.Severity})"); Console.WriteLine(fileFormatIsJson ? SentinelPayloadBuilder.BuildAnalyticRulePayload(r).ToJsonString(IndentedJson) : YamlSer.Serialize(r)); }
            }
            if (!json) foreach (var r in rules) foreach (var w in r.Warnings) Console.Error.WriteLine($"  warning ({r.DisplayName}): {w}");
            return strict && warnCount > 0 ? 2 : 0;
        }
        if (sub == "yara")
        {
            var opts = ParseOptions(args[2..], ["extract-ti", "disabled", "strict", "json"], ["mode", "kind", "prefix", "out"]);
            var mode = opts.GetValueOrDefault("mode") ?? "DefenderXDR";
            if (!mode.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase) && !mode.Equals("SentinelNative", StringComparison.OrdinalIgnoreCase))
                return Err($"Invalid --mode value '{mode}'. Expected: DefenderXDR or SentinelNative.");
            var kind = opts.GetValueOrDefault("kind") ?? "AnalyticRule";
            if (!kind.Equals("AnalyticRule", StringComparison.OrdinalIgnoreCase) && !kind.Equals("HuntingQuery", StringComparison.OrdinalIgnoreCase))
                return Err($"Invalid --kind value '{kind}'. Expected: AnalyticRule or HuntingQuery.");
            if (!inputPath.Contains('*') && !inputPath.Contains('?') && !File.Exists(Path.GetFullPath(inputPath)) && !Directory.Exists(Path.GetFullPath(inputPath)))
                return Err($"Input path not found: {inputPath}");
            var convOpts = new YaraConversionOptions { TargetMode = mode, OutputKind = kind, ExtractThreatIntel = opts.ContainsKey("extract-ti"), Enabled = !opts.ContainsKey("disabled"), NamePrefix = opts.GetValueOrDefault("prefix") };
            var conv = new YaraToSentinelConverter();
            var resList = BundleOrchestrator.ResolveFiles(cwd, inputPath, ".yar", ".yara").Select(f => conv.ConvertFile(f, convOpts)).ToList();
            var rules = resList.SelectMany(x => x.AnalyticRules).ToList(); var hunts = resList.SelectMany(x => x.HuntingQueries).ToList(); var tis = resList.SelectMany(x => x.ExtractedIndicators).ToList();
            var json = opts.ContainsKey("json");
            var strict = opts.ContainsKey("strict");
            var warnCount = rules.Sum(r => r.Warnings.Count) + hunts.Sum(h => h.Warnings.Count);
            if (opts.TryGetValue("out", out var outDir))
            {
                Directory.CreateDirectory(outDir);
                var files = new Core.Converters.ConvertedFiles(outDir);
                foreach (var r in rules) files.Write(r.Id ?? "", r.DisplayName, r.Query, "yaml", YamlSer.Serialize(r));
                foreach (var h in hunts) files.Write(h.Id ?? "", h.DisplayName, h.Query, "yaml", YamlSer.Serialize(h));
                if (files.Warning is { } replaced) Console.Error.WriteLine($"  warning: {replaced}");
                if (tis.Count > 0) WriteFile(Path.Combine(outDir, "yara-extracted-ti.json"), SentinelPayloadBuilder.BuildThreatIntelUploadPayload(tis, "Drover-YARA").ToJsonString(IndentedJson));
                if (json)
                    PrintJson(new { outputDirectory = Path.GetFullPath(outDir), analyticRules = rules.Select(r => new { id = r.ResolveRuleId(), displayName = r.DisplayName, severity = r.Severity, query = r.Query, warnings = r.Warnings }), huntingQueries = hunts.Select(h => new { id = h.ResolveSearchId(), displayName = h.DisplayName, query = h.Query, warnings = h.Warnings }), extractedIndicators = tis.Count, warningCount = warnCount });
                else
                    Console.WriteLine($"Converted YARA: {rules.Count} analytic rule(s), {hunts.Count} hunting quer(ies), {tis.Count} TI indicator(s) -> {outDir}");
            }
            else if (json)
            {
                PrintJson(new { analyticRules = rules.Select(r => new { id = r.ResolveRuleId(), displayName = r.DisplayName, severity = r.Severity, query = r.Query, warnings = r.Warnings }), huntingQueries = hunts.Select(h => new { id = h.ResolveSearchId(), displayName = h.DisplayName, query = h.Query, warnings = h.Warnings }), extractedIndicators = tis.Count, warningCount = warnCount });
            }
            else
            {
                foreach (var r in rules) Console.WriteLine(YamlSer.Serialize(r));
                foreach (var h in hunts) Console.WriteLine(YamlSer.Serialize(h));
            }
            if (!json)
            {
                foreach (var r in rules) foreach (var w in r.Warnings) Console.Error.WriteLine($"  warning ({r.DisplayName}): {w}");
                foreach (var h in hunts) foreach (var w in h.Warnings) Console.Error.WriteLine($"  warning ({h.DisplayName}): {w}");
            }
            return strict && warnCount > 0 ? 2 : 0;
        }
        if (sub == "ti")
        {
            var opts = ParseOptions(args[2..], ["json"], ["format", "source", "tlp", "out"]);
            var tiFmt = opts.GetValueOrDefault("format") ?? "Auto";
            if (!tiFmt.Equals("Auto", StringComparison.OrdinalIgnoreCase) && !tiFmt.Equals("Stix", StringComparison.OrdinalIgnoreCase) && !tiFmt.Equals("Misp", StringComparison.OrdinalIgnoreCase) && !tiFmt.Equals("Csv", StringComparison.OrdinalIgnoreCase) && !tiFmt.Equals("Txt", StringComparison.OrdinalIgnoreCase))
                return Err($"Invalid --format value '{tiFmt}'. Expected: Auto, Stix, Misp, Csv, or Txt.");
            if (!inputPath.Contains('*') && !inputPath.Contains('?') && !File.Exists(Path.GetFullPath(inputPath)) && !Directory.Exists(Path.GetFullPath(inputPath)))
                return Err($"Input path not found: {inputPath}");
            var pOpts = new ThreatIntelParseOptions { Format = tiFmt, Source = opts.GetValueOrDefault("source") ?? "Drover", TlpLevel = opts.GetValueOrDefault("tlp") ?? "TLP:AMBER" };
            pOpts.Warn = message => Console.Error.WriteLine($"  warning: {message}");
            var inputs = BundleOrchestrator.ResolveFiles(cwd, inputPath, ".json", ".csv", ".txt", ".stix", ".ioc");
            var inds = inputs.SelectMany(f => new ThreatIntelParser().ParseFile(f, pOpts)).ToList();
            var payload = SentinelPayloadBuilder.BuildThreatIntelUploadPayload(inds, pOpts.Source).ToJsonString(IndentedJson);
            if (opts.TryGetValue("out", out var outFile))
            {
                if (inputs.Contains(Path.GetFullPath(outFile), StringComparer.OrdinalIgnoreCase)) return Err($"--out names '{outFile}', which is one of the files being converted. Choose another file.");
                WriteFile(outFile, payload);
                if (opts.ContainsKey("json")) PrintJson(new { count = inds.Count, outputFile = Path.GetFullPath(outFile) });
                else Console.WriteLine($"Wrote {inds.Count} STIX 2.1 indicator(s) -> {Path.GetFullPath(outFile)}");
            }
            else Console.WriteLine(payload);
            return 0;
        }
        return Err($"Unknown convert target '{sub}'. Expected: sigma, yara, ti.");
    }

    private static async Task<int> RunValidateAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover validate <drover.yaml> [--schema <file.json>] [--test-query] [--redact-ti] [--redact-kql] [--junit <file>] [--html <file>] [--ado] [--json]");
        var opts = ParseOptions(args[1..], ["ado", "test-query", "redact-ti", "redact-kql", "json"], [.. WsOpts, "junit", "html", "schema"]);
        var adoMode = AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines || opts.ContainsKey("ado");
        var json = opts.ContainsKey("json");
        var orch = new BundleOrchestrator(); var manifest = orch.LoadManifest(args[0]);
        var bundle = orch.LoadBundle(manifest, Path.GetDirectoryName(Path.GetFullPath(args[0])) ?? Directory.GetCurrentDirectory());
        var validator = new ContentValidator { SchemaCache = opts.TryGetValue("schema", out var sp) ? KustoSchemaValidator.LoadSchemaCache(sp) : null };
        ValidationReport report;
        if (opts.ContainsKey("test-query"))
        {
            var target = BuildTarget(manifest.Workspace, opts);
            if (!target.IsConfigured) return Err("--test-query requires --subscription, --rg, and --workspace (or workspace in drover.yaml).");
            using var client = CreateClient(target, opts); report = await validator.ValidateBundleAsync(bundle, client, true, ct);
        }
        else report = validator.ValidateBundle(bundle);

        var htmlOpts = HtmlOpts(opts, adoMode);
        var sensitiveTi = htmlOpts.RedactThreatIntel ? AzureDevOpsReporter.CollectSensitiveThreatIntelNames(bundle) : null;
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, report, htmlOpts.RedactThreatIntel), json ? null : "JUnit validation report");
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderValidationReport(bundle, report, args[0], htmlOpts), json ? null : "HTML validation report");
        if (adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out, sensitiveTi);
        if (json)
        {
            PrintJson(new
            {
                bundleName = bundle.Name,
                valid = report.IsValid,
                errorCount = report.ErrorCount,
                warningCount = report.WarningCount,
                counts = new
                {
                    analyticRules = bundle.AnalyticRules.Count,
                    defenderDetections = bundle.DefenderDetections.Count,
                    huntingQueries = bundle.HuntingQueries.Count,
                    threatIntelIndicators = bundle.ThreatIntelIndicators.Count,
                    watchlists = bundle.Watchlists.Count,
                    automationRules = bundle.AutomationRules.Count,
                    workbooks = bundle.Workbooks.Count,
                    parsers = bundle.Parsers.Count,
                    exchangeBlockedDomains = bundle.ExchangeBlockedDomains.Count
                },
                issues = AzureDevOpsReporter.Redact(report, sensitiveTi).Issues.Select(i => new { severity = i.Severity.ToString(), code = i.Code, resourceType = i.ResourceType, resourceName = i.ResourceName, message = i.Message, sourcePath = i.SourcePath })
            });
            return report.IsValid ? 0 : 2;
        }
        var defPart = bundle.DefenderDetections.Count > 0 ? $", {bundle.DefenderDetections.Count} Defender detection(s)" : "";
        var exPart = bundle.ExchangeBlockedDomains.Count > 0 ? $", {bundle.ExchangeBlockedDomains.Count} Exchange blocked domain(s)" : "";
        Console.WriteLine($"Validated bundle '{bundle.Name}': {bundle.AnalyticRules.Count} analytic rules{defPart}, {bundle.HuntingQueries.Count} hunting queries, {bundle.ThreatIntelIndicators.Count} TI indicators, {bundle.Watchlists.Count} watchlists, {bundle.AutomationRules.Count} automation rules, {bundle.Workbooks.Count} workbooks, {bundle.Parsers.Count} parsers{exPart}.");
        foreach (var i in AzureDevOpsReporter.Redact(report, sensitiveTi).Issues) Console.WriteLine($"  [{i.Severity}] {i.Code} ({i.ResourceType}/{i.ResourceName}): {i.Message}");
        Console.WriteLine($"Result: {(report.IsValid ? "VALID" : "FAILED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s))");
        return report.IsValid ? 0 : 2;
    }

    private static async Task<int> RunPlanAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover plan <drover.yaml> [--offline] [--diff] [--state <file>] [--prune] [--disable-rules] [--plan-out <file>] [--targets-file <file>] [--canary <ws>] [--check-rbac] [--redact-ti] [--ado] [--junit <file>] [--html <file>] [--summary <file.md>] [--pr-comment] [--json]");
        var manifestPath = args[0];
        var opts = ParseOptions(args[1..], ["offline", "diff", "json", "ado", "pr-comment", "prune", "check-rbac", "redact-ti", "redact-kql", "skip-existing-enabled", "keep-enabled", "disable-rules"], [.. WsOpts, .. DefenderOpts, "organization", "junit", "html", "summary", "state", "plan-out", "targets-file", "canary"]);
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables(); var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");
        var json = opts.ContainsKey("json"); var showDiff = opts.ContainsKey("diff"); WarnWithoutState(opts);
        var orch = new BundleOrchestrator(); var manifest = orch.LoadManifest(manifestPath); var baseDir = Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? Directory.GetCurrentDirectory();
        var fleet = ResolveFleetTargets(manifest, opts);
        if (fleet.Count > 0)
            return await RunFleetAsync(manifest, manifestPath, baseDir, fleet, opts, true, new() { DryRun = true, Prune = opts.ContainsKey("prune"), StatePath = opts.GetValueOrDefault("state"), SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled"), KeepEnabled = opts.ContainsKey("keep-enabled"), DisableRules = opts.ContainsKey("disable-rules") }, ct);

        var bundle = orch.LoadBundle(manifest, baseDir);
        if (opts.ContainsKey("disable-rules")) BundleOrchestrator.DisableRules(bundle);
        var state = opts.TryGetValue("state", out var sp) ? ReconciliationEngine.LoadState(sp) : null;
        var target = opts.ContainsKey("offline") ? null : BuildTarget(manifest.Workspace, opts);
        using var client = target is { IsConfigured: true } ? CreateClient(target, opts) : null;
        var needsDefender = bundle.DefenderDetections.Count > 0 || (state?.Resources.Any(r => r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase)) == true);
        var defenderTarget = opts.ContainsKey("offline") ? null : BuildDefenderTarget(manifest.Defender, opts, allowAzureTenantFallback: needsDefender || manifest.Defender is not null);
        if (!opts.ContainsKey("offline") && needsDefender && defenderTarget is not { IsConfigured: true })
            return Err("Bundle or state includes Defender XDR custom detections, but no Defender tenant is configured. Provide --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID (or --graph-token / GRAPH_ACCESS_TOKEN), or pass --offline to plan without reading live state.");
        using var defenderClient = needsDefender && defenderTarget is { IsConfigured: true } ? CreateDefenderClient(defenderTarget, opts) : null;
        if (client is not null && opts.ContainsKey("check-rbac") && !await CheckRbacAsync(client, !json, ct)) return 3;
        if ((client is not null || defenderClient is not null) && opts.ContainsKey("keep-enabled")) await BundleOrchestrator.KeepEnabledAsync(bundle, client, ct, defenderClient);
        var plan = await orch.BuildPlanAsync(bundle, client, state, opts.ContainsKey("prune"), opts.ContainsKey("skip-existing-enabled"), ct, defenderClient);
        if (bundle.ExchangeBlockedDomains.Count > 0)
        {
            var exTarget = opts.ContainsKey("offline") ? new ExchangeTenantTarget() : BuildExchangeTarget(manifest.Exchange, opts);
            using var exClient = exTarget.IsConfigured ? CreateExchangeClient(exTarget, opts) : null;
            var exPlan = await ExchangeBlockService.BuildPlanAsync(bundle.ExchangeBlockedDomains, exClient, state, new() { Prune = opts.ContainsKey("prune") && !KeepsExchangeEntries(bundle) }, ct);
            plan.Items.AddRange(exPlan.Items);
        }

        var htmlOpts = HtmlOpts(opts, adoMode);
        var sensitiveTi = htmlOpts.RedactThreatIntel ? AzureDevOpsReporter.CollectSensitiveThreatIntelNames(bundle) : null;
        var resolvedDefKey = defenderClient is not null ? await defenderClient.ResolveTenantKeyAsync(ct) : null;
        var planTargetKey = target is { IsConfigured: true } ? ReconciliationEngine.BuildWorkspaceKey(target) : resolvedDefKey;
        if (opts.TryGetValue("plan-out", out var po)) { ReconciliationEngine.SaveSignedPlan(new() { GeneratedAt = plan.GeneratedAt, WorkspaceName = plan.WorkspaceName, OfflineMode = plan.OfflineMode, Items = plan.Items, Validation = AzureDevOpsReporter.Redact(plan.Validation, sensitiveTi) }, bundle.Name, planTargetKey, po, content: bundle, defenderTenantKey: resolvedDefKey); if (!json) Console.WriteLine($"Wrote signed plan artefact -> {Path.GetFullPath(po)}"); }
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, plan.Validation, htmlOpts.RedactThreatIntel), json ? null : "JUnit validation report");
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderPlanReport(bundle, plan, manifestPath, htmlOpts), json ? null : "HTML plan report");
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WritePlanLoggingCommands(plan, Console.Out, summaryPath, htmlOpts.RedactKql, sensitiveTi);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderPlanMarkdown(plan, htmlOpts.RedactKql, sensitiveTi));
        WarnWithoutPullRequestToken(adoEnv, opts);
        if (json)
        {
            PrintJson(new
            {
                bundleName = bundle.Name,
                offline = plan.OfflineMode,
                workspace = plan.WorkspaceName,
                valid = plan.Validation.IsValid,
                hasDestructiveChanges = plan.HasDestructiveChanges,
                switchedOff = plan.SwitchedOff.Select(i => i.DisplayName),
                create = plan.CreateCount, update = plan.UpdateCount, replace = plan.ReplaceCount, delete = plan.DeleteCount, upload = plan.UploadCount, unchanged = plan.UnchangedCount,
                items = plan.Items.Select(i => new { resourceType = i.ResourceType, resourceId = i.ResourceId, displayName = i.DisplayName, operation = i.Operation.ToString(), reason = i.Reason, sourcePath = i.SourcePath, changes = RedactChanges(i.Changes, htmlOpts.RedactKql) }),
                issues = AzureDevOpsReporter.Redact(plan.Validation, sensitiveTi).Issues.Select(i => new { severity = i.Severity.ToString(), code = i.Code, resourceType = i.ResourceType, resourceName = i.ResourceName, message = i.Message, sourcePath = i.SourcePath })
            });
            return await PostPullRequestCommentAsync(adoEnv, () => AzureDevOpsReporter.RenderPlanMarkdown(plan, htmlOpts.RedactKql, sensitiveTi), opts, plan.Validation.IsValid ? 0 : 2, true, ct);
        }
        Console.WriteLine($"Drover Plan ({(plan.OfflineMode ? "OFFLINE" : plan.WorkspaceName)})");
        var redactKql = htmlOpts.RedactKql;
        foreach (var item in plan.Items)
        {
            Console.WriteLine($"  {(item.Operation switch { PlanOperation.Create => "+", PlanOperation.Update => "~", PlanOperation.Replace => "!", PlanOperation.Delete => "-", PlanOperation.Upload => "^", PlanOperation.Unchanged => "=", _ => "." })} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
            if ((showDiff || item.Operation is PlanOperation.Replace or PlanOperation.Delete) && item.Changes is { Count: > 0 })
                foreach (var line in ReconciliationEngine.FormatFieldDiffLines(item.Changes, redactKql: redactKql)) Console.WriteLine(line);
        }
        if (plan.HasDestructiveChanges)
            Console.WriteLine($"Note: Plan includes destructive changes (!{plan.ReplaceCount} replace, -{plan.DeleteCount} delete). Live apply requires --yes or --plan-in.");
        if (plan.SwitchedOff.Count > 0) Warn($"{plan.DescribeSwitchedOff()} {DeploymentPlan.SwitchedOffChoices}", opts);
        // In a pipeline they are in the log already, as errors and warnings of the run
        if (!adoMode) PrintIssues(plan.Validation, sensitiveTi);
        Console.WriteLine($"Summary: +{plan.CreateCount} create, ~{plan.UpdateCount} update, !{plan.ReplaceCount} replace, -{plan.DeleteCount} delete, ^{plan.UploadCount} upload, ={plan.UnchangedCount} unchanged | Validation: {plan.Validation.ErrorCount} error(s), {plan.Validation.WarningCount} warning(s)");
        return await PostPullRequestCommentAsync(adoEnv, () => AzureDevOpsReporter.RenderPlanMarkdown(plan, htmlOpts.RedactKql, sensitiveTi), opts, plan.Validation.IsValid ? 0 : 2, true, ct);
    }

    private static async Task<int> RunApplyAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover apply <drover.yaml> [--dry-run] [--yes] [--diff] [--redact-ti] [--redact-kql] [--force] [--prune] [--disable-rules] [--state <file>] [--plan-in <file>] [--targets-file <file>] [--canary <ws>] [--max-changes <N>] [--check-rbac] [--sync-revocations] [--ado] [--html <file>] [--summary <file.md>] [--concurrency 4] [--json]");
        var manifestPath = args[0];
        var opts = ParseOptions(args[1..], ["dry-run", "yes", "auto-approve", "diff", "redact-ti", "redact-kql", "json", "ado", "skip-validation", "force", "prune", "check-rbac", "sync-revocations", "skip-existing-enabled", "keep-enabled", "disable-rules"], [.. WsOpts, .. DefenderOpts, "organization", "html", "summary", "concurrency", "state", "plan-in", "targets-file", "canary", "max-changes"]);
        var orch = new BundleOrchestrator(); var manifest = orch.LoadManifest(manifestPath); var baseDir = Path.GetDirectoryName(Path.GetFullPath(manifestPath)) ?? Directory.GetCurrentDirectory();
        if (opts.ContainsKey("keep-enabled") && opts.ContainsKey("skip-existing-enabled")) return Err("Specify either --keep-enabled or --skip-existing-enabled, not both.");
        if (!TryParseConcurrency(opts, manifest.Defaults.MaxConcurrency, out var conc)) return 1;
        WarnWithoutState(opts);
        int? maxChanges = null;
        if (opts.TryGetValue("max-changes", out var rawMax)) { if (!int.TryParse(rawMax, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mc) || mc < 0) return Err($"Invalid --max-changes value '{rawMax}'. Expected a non-negative integer."); maxChanges = mc; }
        var deployOpts = new DeployOptions { DryRun = opts.ContainsKey("dry-run"), MaxConcurrency = conc, Force = opts.ContainsKey("force"), Prune = opts.ContainsKey("prune"), StatePath = opts.GetValueOrDefault("state"), MaxChanges = maxChanges, SyncThreatIntelRevocations = opts.ContainsKey("sync-revocations"), SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled"), KeepEnabled = opts.ContainsKey("keep-enabled"), DisableRules = opts.ContainsKey("disable-rules"), SkipValidation = opts.ContainsKey("skip-validation"), RequireConfirmationForDestructive = !(opts.ContainsKey("yes") || opts.ContainsKey("auto-approve")) };
        var fleet = ResolveFleetTargets(manifest, opts);
        if (fleet.Count > 0) return await RunFleetAsync(manifest, manifestPath, baseDir, fleet, opts, false, deployOpts, ct);
        var bundle = orch.LoadBundle(manifest, baseDir);
        if (opts.ContainsKey("disable-rules")) BundleOrchestrator.DisableRules(bundle);
        return await ExecuteDeployPipelineAsync(bundle, manifest.Workspace, manifestPath, opts, deployOpts, ct, manifest.Exchange, manifest.Defender);
    }

    private static async Task<int> RunImportAsync(string[] args, CancellationToken ct)
    {
        if (args.Length < 2) return Err("Usage: drover import <analytic-rules|defender-detections|hunting-queries|threat-intel|watchlists|exchange-domains> <path-or-glob...> [options]");
        var kind = args[0].ToLowerInvariant();
        if (kind is "exchange-domains" or "exchange-block-domains" or "block-domains")
            return await RunExchangeAsync(["block-domains", .. args[1..]], ct);
        var specs = new List<string>(); var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--")) specs.Add(args[idx++]);
        if (specs.Count == 0) return Err("At least one file, directory, or glob path is required.");
        if (kind is "threat-intel" or "ti" or "indicators") return await RunImportThreatIntelAsync(specs, args[idx..], ct);
        if (kind is "watchlists" or "watchlist" or "wl") return await RunImportWatchlistsAsync(specs, args[idx..], ct);
        if (kind is "defender-detections" or "defender" or "xdr" or "custom-detections") return await RunImportDefenderDetectionsAsync(specs, args[idx..], ct);

        var opts = ParseOptions(args[idx..], ["enable", "disable", "dry-run", "yes", "auto-approve", "force", "skip-validation", "check-rbac", "ado", "skip-existing-enabled", "keep-enabled", "json"], [.. WsOpts, "junit", "html", "summary", "concurrency", "schema"]);
        var json = opts.ContainsKey("json");
        if (opts.ContainsKey("enable") && opts.ContainsKey("disable")) return Err("Specify either --enable or --disable, not both.");
        if (opts.Keys.Count(k => k is "disable" or "keep-enabled" or "skip-existing-enabled") > 1 && opts.ContainsKey("keep-enabled")) return Err("Specify only one of --keep-enabled, --skip-existing-enabled and --disable.");
        if (!TryParseConcurrency(opts, 4, out var conc)) return 1;

        var cwd = Directory.GetCurrentDirectory(); var bundle = new DroverBundle { Name = $"import-{kind}" };
        var isRules = kind is "analytic-rules" or "rules" or "analytics";
        if (!isRules && kind is not ("hunting-queries" or "hunting" or "hunts")) return Err($"Unknown import type '{kind}'. Expected: analytic-rules, defender-detections, hunting-queries, threat-intel, watchlists, exchange-domains.");
        string[] exts = isRules ? [".yaml", ".yml", ".json"] : [".kql", ".yaml", ".yml", ".json"];
        if (MissingPaths(cwd, specs) is { } missing) return Err(missing);
        var fileCount = 0;
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var spec in specs)
        {
            var files = BundleOrchestrator.ResolveFiles(cwd, spec, exts);
            if (!json) Console.WriteLine($"Path '{spec}' matched {files.Count} file(s).");
            if (files.Count == 0) Console.Error.WriteLine($"  warning: no {string.Join("/", exts)} files matched '{spec}' (relative to '{cwd}').");
            foreach (var f in files)
            {
                if (!seenFiles.Add(Path.GetFullPath(f))) continue;
                fileCount++;
                var rel = Path.GetRelativePath(cwd, f);
                if (isRules)
                {
                    var rules = ContentLoaders.LoadDeployableAnalyticRules(f, bundle.LoadWarnings.Add, null, id => bundle.UnusedRuleIds.Add(id));
                    foreach (var r in rules) { if (opts.ContainsKey("enable")) r.Enabled = true; else if (opts.ContainsKey("disable")) r.Enabled = false; bundle.AnalyticRules.Add(r); }
                    if (!json) Console.WriteLine($"  {rel}: {rules.Count} analytic rule(s){(rules.Count == 1 ? $" - {rules[0].DisplayName}" : "")}");
                }
                else
                {
                    var hunts = ContentLoaders.LoadDeployableHuntingQueries(f, bundle.LoadWarnings.Add, null, name => bundle.UnusedHuntNames.Add(string.IsNullOrWhiteSpace(File.ReadAllText(f)) ? "*" : name));
                    bundle.HuntingQueries.AddRange(hunts);
                    if (!json) Console.WriteLine($"  {rel}: {hunts.Count} hunting query(s){(hunts.Count == 1 ? $" - {hunts[0].DisplayName}" : "")}");
                }
            }
        }
        BundleOrchestrator.LeaveOutPackageCopies(bundle);
        if (!json) Console.WriteLine($"Loaded {bundle.AnalyticRules.Count} analytic rule(s) and {bundle.HuntingQueries.Count} hunting query(s) from {fileCount} file(s); {bundle.LoadWarnings.Count} skipped/warning(s).");
        if (bundle.AnalyticRules.Count + bundle.HuntingQueries.Count == 0) return Err($"No {kind} matched path(s): {string.Join(", ", specs)}");

        return await ExecuteDeployPipelineAsync(bundle, null, string.Join(", ", specs), opts, new() { DryRun = opts.ContainsKey("dry-run"), MaxConcurrency = conc, Force = opts.ContainsKey("force"), SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled"), KeepEnabled = opts.ContainsKey("keep-enabled"), SkipValidation = opts.ContainsKey("skip-validation"), RequireConfirmationForDestructive = !(opts.ContainsKey("yes") || opts.ContainsKey("auto-approve")) }, ct);
    }

    private static async Task<int> RunImportDefenderDetectionsAsync(List<string> specs, string[] optArgs, CancellationToken ct)
    {
        var opts = ParseOptions(optArgs, ["enable", "disable", "disable-rules", "dry-run", "yes", "auto-approve", "diff", "force", "prune", "skip-validation", "ado", "skip-existing-enabled", "keep-enabled", "json"], [.. WsOpts, .. DefenderOpts, "state", "junit", "html", "summary", "concurrency"]);
        var json = opts.ContainsKey("json");
        if (opts.ContainsKey("enable") && (opts.ContainsKey("disable") || opts.ContainsKey("disable-rules"))) return Err("Specify either --enable or --disable/--disable-rules, not both.");
        if (opts.ContainsKey("keep-enabled") && opts.ContainsKey("skip-existing-enabled")) return Err("Specify either --keep-enabled or --skip-existing-enabled, not both.");
        if (!TryParseConcurrency(opts, 4, out var conc)) return 1;
        WarnWithoutState(opts);

        var cwd = Directory.GetCurrentDirectory();
        if (MissingPaths(cwd, specs) is { } missing) return Err(missing);
        var bundle = new DroverBundle { Name = "import-defender-detections" };
        // Scope --prune on this command strictly to DefenderDetection so shared state files never prune Sentinel resources.
        bundle.UnresolvedContent.UnionWith(["AnalyticRule", "HuntingQuery", "KqlParser", "Watchlist", "AutomationRule", "Workbook"]);
        string[] exts = [".json", ".yaml", ".yml"];
        var fileCount = 0;
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var spec in specs)
        {
            var files = BundleOrchestrator.ResolveFiles(cwd, spec, exts, _ => bundle.UnresolvedContent.Add("DefenderDetection"));
            if (!json) Console.WriteLine($"Path '{spec}' matched {files.Count} file(s).");
            if (files.Count == 0)
            {
                Console.Error.WriteLine($"  warning: no {string.Join("/", exts)} files matched '{spec}' (relative to '{cwd}'). Deployed Defender detections are not pruned.");
                bundle.UnresolvedContent.Add("DefenderDetection");
            }
            foreach (var f in files)
            {
                if (!seenFiles.Add(Path.GetFullPath(f))) continue;
                fileCount++;
                var rel = Path.GetRelativePath(cwd, f);
                var detections = DefenderDetectionLoader.LoadFile(f, bundle.LoadWarnings.Add, _ => bundle.UnresolvedContent.Add("DefenderDetection"), () => bundle.UnresolvedContent.Add("DefenderDetection"), containmentRoot: cwd);
                foreach (var d in detections)
                {
                    if (opts.ContainsKey("enable")) d.Status = DefenderDetectionDefinition.StatusEnabled;
                    else if (opts.ContainsKey("disable") || opts.ContainsKey("disable-rules")) d.Status = DefenderDetectionDefinition.StatusDisabled;
                    bundle.DefenderDetections.Add(d);
                }
                if (!json) Console.WriteLine($"  {rel}: {detections.Count} Defender detection(s){(detections.Count == 1 ? $" - {detections[0].DisplayName}" : "")}");
            }
        }
        if (!json) Console.WriteLine($"Loaded {bundle.DefenderDetections.Count} Defender XDR custom detection(s) from {fileCount} file(s); {bundle.LoadWarnings.Count} warning(s).");
        if (bundle.DefenderDetections.Count == 0) return Err($"No Defender XDR custom detections matched path(s): {string.Join(", ", specs)}");

        return await ExecuteDeployPipelineAsync(bundle, null, string.Join(", ", specs), opts, new()
        {
            DryRun = opts.ContainsKey("dry-run"),
            MaxConcurrency = conc,
            Force = opts.ContainsKey("force"),
            Prune = opts.ContainsKey("prune"),
            StatePath = opts.GetValueOrDefault("state"),
            SkipExistingEnabledAnalyticRules = opts.ContainsKey("skip-existing-enabled"),
            KeepEnabled = opts.ContainsKey("keep-enabled"),
            SkipValidation = opts.ContainsKey("skip-validation"),
            RequireConfirmationForDestructive = !(opts.ContainsKey("yes") || opts.ContainsKey("auto-approve"))
        }, ct);
    }

    private static async Task<int> ExecuteDeployPipelineAsync(DroverBundle bundle, ManifestWorkspaceConfig? wsCfg, string label, Dictionary<string, string> opts, DeployOptions deployOpts, CancellationToken ct, ManifestExchangeConfig? exCfg = null, ManifestDefenderConfig? defCfg = null)
    {
        var target = BuildTarget(wsCfg, opts);
        var state = !string.IsNullOrWhiteSpace(deployOpts.StatePath) ? ReconciliationEngine.LoadState(deployOpts.StatePath) : null;
        var hasSentinel = bundle.AnalyticRules.Count > 0 || bundle.HuntingQueries.Count > 0 || bundle.Parsers.Count > 0 || bundle.Watchlists.Count > 0 || bundle.AutomationRules.Count > 0 || bundle.Workbooks.Count > 0 || bundle.ContentHubSolutions.Count > 0 || bundle.ThreatIntelIndicators.Count > 0
            || (deployOpts.Prune && (state?.Resources.Any(r => !r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase)) == true));
        var hasDefender = bundle.DefenderDetections.Count > 0
            || (deployOpts.Prune && (state?.Resources.Any(r => r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase)) == true));
        var hasExchange = bundle.ExchangeBlockedDomains.Count > 0;

        if (!deployOpts.DryRun && (hasSentinel || (!hasDefender && !hasExchange)) && !target.IsConfigured)
            return Err("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or configure workspace in drover.yaml).");

        var defenderTarget = BuildDefenderTarget(defCfg, opts, allowAzureTenantFallback: hasDefender || defCfg is not null);
        if (hasDefender && !defenderTarget.IsConfigured)
        {
            if (!deployOpts.DryRun || target.IsConfigured)
                return Err("Defender XDR tenant is not configured. Provide --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID (or --graph-token / GRAPH_ACCESS_TOKEN) or configure defender in drover.yaml.");
            Warn("Defender XDR tenant is not configured; dry-run did not read live Defender detections.", opts);
        }

        using var client = CreateClient(target, opts);
        using var ownedDefenderClient = (hasDefender || defCfg is not null) && defenderTarget.IsConfigured ? CreateDefenderClient(defenderTarget, opts) : null;
        ExchangeOnlineRestClient? ownedExClient = null;
        if (hasExchange)
        {
            var exTarget = BuildExchangeTarget(exCfg, opts);
            if (exTarget.IsConfigured) ownedExClient = CreateExchangeClient(exTarget, opts);
        }
        try { return await ExecuteDeployWithClientAsync(bundle, client, label, opts, deployOpts, ct, ownedExClient, defenderClient: ownedDefenderClient); }
        finally { ownedExClient?.Dispose(); }
    }

    /// <summary>A warning on stderr, and in Azure Pipelines also on the run's summary page, where a line in the log is easily missed.</summary>
    internal static void Warn(string message, Dictionary<string, string> opts)
    {
        Console.Error.WriteLine($"Warning: {message}");
        if (!opts.ContainsKey("json") && (opts.ContainsKey("ado") || AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines))
            PipelineOutput.WriteCommand(Console.Out, $"##vso[task.logissue type=warning]{AzureDevOpsReporter.EscapeVsoData(message)}");
    }

    internal static void WarnWithoutPullRequestToken(AzureDevOpsEnvironment env, Dictionary<string, string> opts)
    {
        if (opts.ContainsKey("pr-comment") && !string.IsNullOrWhiteSpace(env.PullRequestId) && string.IsNullOrWhiteSpace(env.AccessToken))
            Warn("the plan was not posted on the pull request: map SYSTEM_ACCESSTOKEN to $(System.AccessToken) in the step's 'env'.", opts);
    }

    /// <summary>
    /// Posts the comment after the results are printed, so a comment that fails cannot hide them. A plan then fails, because reviewers would go
    /// by an old comment. A deployment keeps its own exit code: the changes are made.
    /// </summary>
    internal static async Task<int> PostPullRequestCommentAsync(AzureDevOpsEnvironment env, Func<string> render, Dictionary<string, string> opts, int exitCode, bool planOnly, CancellationToken ct)
    {
        if (!opts.ContainsKey("pr-comment") || !env.CanCommentOnPullRequest) return exitCode;
        try
        {
            if (Failure.Value is { } notes) notes.Commented = true;
            var result = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(env, render(), ct: ct);
            if (!opts.ContainsKey("json")) Console.WriteLine($"Azure DevOps PR: {result}");
            return exitCode;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Warn($"the comment on the pull request was not updated, so it may be out of date: {ex.Message}", opts);
            return exitCode == 0 && planOnly ? 1 : exitCode;
        }
    }

    /// <summary>Both work from what the state file says was deployed before, so without one they do nothing.</summary>
    internal static void WarnWithoutState(Dictionary<string, string> opts)
    {
        if (opts.GetValueOrDefault("state") is { } state && !string.IsNullOrWhiteSpace(state))
        {
            if (opts.ContainsKey("prune") && !opts.ContainsKey("targets-file") && !File.Exists(state)) Warn($"state file '{state}' does not exist, so there is nothing for --prune to remove yet.", opts);
            return;
        }
        if (opts.ContainsKey("prune") && !opts.ContainsKey("prune-unmanaged")) Warn("--prune has no effect without --state <file>: Drover only removes what the state file says it deployed.", opts);
        if (opts.ContainsKey("sync-revocations")) Warn("--sync-revocations has no effect without --state <file>: the state file lists the indicators each feed had before.", opts);
    }

    /// <summary>A block list the manifest names was not found, so entries missing from the bundle may still be wanted.</summary>
    private static bool KeepsExchangeEntries(DroverBundle bundle) => bundle.UnresolvedContent.Contains("*") || bundle.UnresolvedContent.Contains("ExchangeBlockDomain");

    internal static async Task<int> ExecuteDeployWithClientAsync(DroverBundle bundle, ISentinelClient client, string label, Dictionary<string, string> opts, DeployOptions deployOpts, CancellationToken ct, IExchangeOnlineClient? exchangeClient = null, TextWriter? stdout = null, TextWriter? stderr = null, IDefenderClient? defenderClient = null)
    {
        deployOpts.DefenderClient ??= defenderClient;
        var activeDefender = deployOpts.DefenderClient;
        var outWriter = stdout ?? Console.Out;
        var errWriter = stderr ?? Console.Error;
        var adoMode = AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines || opts.ContainsKey("ado");
        var json = opts.ContainsKey("json");
        var showDiff = opts.ContainsKey("diff");
        var htmlOpts = HtmlOpts(opts, adoMode);
        var redactKql = htmlOpts.RedactKql;
        var sensitiveTi = htmlOpts.RedactThreatIntel ? AzureDevOpsReporter.CollectSensitiveThreatIntelNames(bundle) : null;
        var report = new ContentValidator { SchemaCache = opts.TryGetValue("schema", out var sp) ? KustoSchemaValidator.LoadSchemaCache(sp) : null }.ValidateBundle(bundle);
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, report, htmlOpts.RedactThreatIntel), json ? null : "JUnit validation report");
        var shown = AzureDevOpsReporter.Redact(report, sensitiveTi);
        if (!report.IsValid && !opts.ContainsKey("skip-validation"))
        {
            NoteInvalid(report, sensitiveTi);
            if (adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(report, outWriter, sensitiveTi);
            if (json) PrintJson(new { valid = false, errorCount = report.ErrorCount, errors = shown.Issues.Where(x => x.Severity == ValidationSeverity.Error) });
            else
            {
                errWriter.WriteLine($"Validation failed with {report.ErrorCount} error(s):");
                foreach (var i in shown.Issues.Where(x => x.Severity == ValidationSeverity.Error)) errWriter.WriteLine($"  [{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}");
            }
            return 2;
        }
        if (report.IsValid && adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(report, outWriter, sensitiveTi);
        var warnings = shown.Issues.Where(x => x.Severity == ValidationSeverity.Warning).ToList();
        if (warnings.Count > 0 && !json) { errWriter.WriteLine($"{warnings.Count} warning(s):"); foreach (var i in warnings) errWriter.WriteLine($"  [{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}"); }
        var hasLiveTarget = client.Target.IsConfigured || activeDefender is not null;
        if (opts.ContainsKey("keep-enabled") && hasLiveTarget) await BundleOrchestrator.KeepEnabledAsync(bundle, client.Target.IsConfigured ? client : null, ct, activeDefender); // A plan made with it has this content
        if (opts.TryGetValue("plan-in", out var pi))
        {
            var resolvedDefKey = activeDefender is not null ? await activeDefender.ResolveTenantKeyAsync(ct) : null;
            var expectedKey = client.Target.IsConfigured ? ReconciliationEngine.BuildWorkspaceKey(client.Target) : resolvedDefKey;
            var art = ReconciliationEngine.LoadAndVerifySignedPlan(pi, expectedKey, expectedDefenderTenantKey: resolvedDefKey);
            BundleDigest.EnsureCovered(art, bundle);
            if (hasLiveTarget) await BundleDigest.EnsureWorkspaceUnchangedAsync(art.Plan, bundle, client.Target.IsConfigured ? client : null, deployOpts.SkipExistingEnabledAnalyticRules, string.IsNullOrWhiteSpace(deployOpts.StatePath) ? null : ReconciliationEngine.LoadState(deployOpts.StatePath), deployOpts.Prune, ct, activeDefender);
            deployOpts.ReviewedPlan = art.Plan;
            if (!json) outWriter.WriteLine($"Verified signed plan artefact '{pi}' (SHA-256: {art.PayloadSha256[..Math.Min(12, art.PayloadSha256.Length)]}...).");
        }
        if (!deployOpts.DryRun && client.Target.IsConfigured && opts.ContainsKey("check-rbac") && !await CheckRbacAsync(client, !json, ct)) return 3;
        if (deployOpts.DryRun && !hasLiveTarget) deployOpts.Force = true;

        var orch = new BundleOrchestrator();
        // Safe dry-run preview by default when destructive changes (Delete / Replace) are detected without --yes or a verified --plan-in.
        var confirmed = opts.ContainsKey("yes") || opts.ContainsKey("auto-approve") || deployOpts.ReviewedPlan is not null;
        var needDestructiveCheck = !deployOpts.DryRun && !confirmed && hasLiveTarget;
        var needDiffPreview = showDiff && !json && hasLiveTarget && deployOpts.ReviewedPlan is null;
        // With --disable (on import), switching rules off is what was asked for; --disable-rules still protects live enabled rules.
        var mayAskAboutSwitchedOff = !confirmed && !opts.ContainsKey("disable") && hasLiveTarget;
        DeploymentPlan? preview = null;
        if (needDestructiveCheck || needDiffPreview || mayAskAboutSwitchedOff)
        {
            var state = !string.IsNullOrWhiteSpace(deployOpts.StatePath) ? ReconciliationEngine.LoadState(deployOpts.StatePath) : null;
            preview = await orch.BuildPlanAsync(bundle, client.Target.IsConfigured ? client : null, state, deployOpts.Prune, deployOpts.SkipExistingEnabledAnalyticRules, ct, activeDefender);
            if (bundle.ExchangeBlockedDomains.Count > 0 && exchangeClient is not null)
            {
                var exPreview = await ExchangeBlockService.BuildPlanAsync(bundle.ExchangeBlockedDomains, exchangeClient, state, new() { Prune = deployOpts.Prune && !KeepsExchangeEntries(bundle) }, ct);
                preview.Items.AddRange(exPreview.Items);
            }
            var switchedOff = mayAskAboutSwitchedOff && preview.SwitchedOff.Count > 0 ? $"{preview.DescribeSwitchedOff()} {DeploymentPlan.SwitchedOffChoices}" : null;
            if (deployOpts.DryRun && switchedOff is not null) errWriter.WriteLine($"Warning: {switchedOff}");
            if (needDestructiveCheck && (preview.HasDestructiveChanges || switchedOff is not null))
            {
                var destructive = preview.Items.Where(i => i.Operation is PlanOperation.Delete or PlanOperation.Replace).ToList();
                if (json)
                {
                    PrintJson(new
                    {
                        dryRun = true,
                        confirmationRequired = true,
                        deleteCount = preview.DeleteCount,
                        replaceCount = preview.ReplaceCount,
                        switchedOff = preview.SwitchedOff.Select(i => i.DisplayName),
                        message = !preview.HasDestructiveChanges ? $"{switchedOff} Nothing was changed." : $"Destructive changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)). Defaulting to safe dry-run preview; pass --yes to confirm or --plan-in <plan.json>.",
                        destructiveItems = destructive.Select(i => new { resourceType = i.ResourceType, resourceId = i.ResourceId, displayName = i.DisplayName, operation = i.Operation.ToString(), reason = i.Reason, changes = RedactChanges(i.Changes, redactKql) })
                    });
                }
                else
                {
                    if (switchedOff is not null) errWriter.WriteLine($"{switchedOff} Nothing was changed.");
                    if (preview.HasDestructiveChanges) errWriter.WriteLine($"Destructive changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)). Defaulting to safe dry-run preview (no workspace changes made):");
                    foreach (var item in destructive)
                    {
                        errWriter.WriteLine($"  {(item.Operation == PlanOperation.Replace ? "!" : "-")} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
                        if (item.Changes is { Count: > 0 })
                            foreach (var line in ReconciliationEngine.FormatFieldDiffLines(item.Changes, redactKql: redactKql)) errWriter.WriteLine(line);
                    }
                    if (preview.HasDestructiveChanges) errWriter.WriteLine("Re-run with --yes to confirm destructive changes, or apply a reviewed plan with --plan-in <plan.json>.");
                }
                if (Failure.Value is { } notes) notes.Markdown = AzureDevOpsReporter.RenderConfirmationMarkdown(preview, redactKql, sensitiveTi);
                return ExitConfirmationRequired;
            }
            if (!deployOpts.Force) deployOpts.ReviewedPlan = preview;
        }

        if (showDiff && !json)
        {
            var diffPlan = preview ?? deployOpts.ReviewedPlan;
            if (diffPlan is not null)
            {
                foreach (var item in diffPlan.Items.Where(i => i.Changes is { Count: > 0 }))
                {
                    outWriter.WriteLine($"  {(item.Operation switch { PlanOperation.Create => "+", PlanOperation.Update => "~", PlanOperation.Replace => "!", PlanOperation.Delete => "-", PlanOperation.Upload => "^", PlanOperation.Unchanged => "=", _ => "." })} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
                    foreach (var line in ReconciliationEngine.FormatFieldDiffLines(item.Changes!, redactKql: redactKql))
                        outWriter.WriteLine(line);
                }
            }
        }

        ChangesBegin(deployOpts.DryRun);
        var summary = await orch.DeployBundleAsync(bundle, client, deployOpts, ct);
        if (bundle.ExchangeBlockedDomains.Count > 0)
        {
            if (!deployOpts.DryRun && exchangeClient is null)
                summary.Results.Add(new("ExchangeBlockDomain", "exchange-sync", $"{bundle.ExchangeBlockedDomains.Count} domain(s)", false, "Failed", "Exchange tenant is not configured. Provide --tenant / EXCHANGE_TENANT_ID / AZURE_TENANT_ID or exchange.tenantId in drover.yaml."));
            else
            {
                var exSummary = await ExchangeBlockService.ApplyAsync(bundle.ExchangeBlockedDomains, exchangeClient, new() { DryRun = deployOpts.DryRun, Force = deployOpts.Force, Prune = deployOpts.Prune && !KeepsExchangeEntries(bundle), StatePath = deployOpts.StatePath, SkipValidation = deployOpts.SkipValidation, MaxChanges = deployOpts.MaxChanges }, ct);
                summary.Results.AddRange(exSummary.Results);
                summary.CompletedAt = DateTimeOffset.UtcNow;
            }
        }
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderDeploymentReport(summary, bundle.Name, label), json ? null : "HTML deployment report");
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WriteDeploymentLoggingCommands(summary, outWriter, summaryPath);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderDeploymentMarkdown(summary));
        if (json) PrintResults(summary.Results, true, deployOpts.DryRun);
        else
        {
            foreach (var r in summary.Results) outWriter.WriteLine($"  [{(r.Succeeded ? "OK" : "FAIL"),-4}] {r.ResourceType,-18} {r.DisplayName} -> {r.Action}{(r.Message is null ? "" : $" ({r.Message})")}");
            outWriter.WriteLine($"Completed ({(deployOpts.DryRun ? "DRY-RUN" : "LIVE")}): {summary.SucceededCount} succeeded, {summary.FailedCount} failed.");
        }
        return summary.AllSucceeded ? 0 : 1;
    }

    internal static async Task<int> RunFleetAsync(DroverManifest manifest, string manifestPath, string baseDir, List<WorkspaceTargetConfig> targets, Dictionary<string, string> opts, bool planOnly, DeployOptions deployOpts, CancellationToken ct, Func<SentinelWorkspaceTarget, ISentinelClient>? clientFactory = null)
    {
        var json = opts.ContainsKey("json"); var showDiff = opts.ContainsKey("diff") && !json;
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables(); var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado"); var htmlOpts = HtmlOpts(opts, adoMode);
        var warnings = new List<string>();
        if (opts.ContainsKey("subscription")) warnings.Add("--subscription is not used here: each target names its own subscription.");
        if (manifest.ExchangeBlockedDomains.Count > 0) warnings.Add("Exchange blocked domains belong to a tenant, not a workspace, so a multi-workspace rollout does not deploy them. Use 'drover exchange block-domains'.");
        if (manifest.DefenderDetections.Count > 0) warnings.Add("Defender XDR custom detections belong to a tenant, not a workspace, so a multi-workspace rollout does not deploy them. Use 'drover apply' without targets or 'drover import defender-detections'.");
        foreach (var w in warnings) Console.Error.WriteLine($"Warning: {w}");
        ChangesBegin(planOnly || deployOpts.DryRun);
        var outcomes = await new MultiWorkspaceOrchestrator().ExecuteFleetAsync(manifest, baseDir, targets, clientFactory ?? (ws => CreateClient(ws, opts)), planOnly, deployOpts, opts.GetValueOrDefault("canary"), opts.ContainsKey("check-rbac"), ct, showDiff);
        var sensitiveTi = htmlOpts.RedactThreatIntel ? outcomes.Where(o => o.Bundle is not null).SelectMany(o => AzureDevOpsReporter.CollectSensitiveThreatIntelNames(o.Bundle!)).ToHashSet(StringComparer.OrdinalIgnoreCase) : null;
        if (sensitiveTi is { Count: > 0 })
            foreach (var o in outcomes.Where(o => o.ErrorMessage is not null))
                foreach (var name in sensitiveTi.OrderByDescending(n => n.Length)) o.ErrorMessage = o.ErrorMessage!.Replace(name, "[REDACTED - sensitive TLP]", StringComparison.OrdinalIgnoreCase);
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildFleetJUnitXml(outcomes, htmlOpts.RedactThreatIntel), json ? null : "JUnit validation report");
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderMultiWorkspaceReport(manifest.Name, outcomes, planOnly, manifestPath), json ? null : $"multi-workspace HTML {(planOnly ? "plan" : "deployment")} report");
        var needsConfirm = outcomes.Any(o => o.ConfirmationRequired);
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WriteFleetLoggingCommands(manifest.Name, outcomes, planOnly, Console.Out, summaryPath, htmlOpts.RedactKql, sensitiveTi);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderFleetMarkdown(manifest.Name, outcomes, planOnly, htmlOpts.RedactKql, sensitiveTi));
        WarnWithoutPullRequestToken(adoEnv, opts);
        // Several workspaces share most findings, so each is given once
        var findings = AzureDevOpsReporter.Redact(new() { Issues = [.. outcomes.Where(o => o.Plan is not null).SelectMany(o => o.Plan!.Validation.Issues).Distinct()] }, sensitiveTi);
        if (json)
            PrintJson(new { bundleName = manifest.Name, planOnly, warnings, issues = findings.Issues.Select(i => new { severity = i.Severity.ToString(), code = i.Code, resourceType = i.ResourceType, resourceName = i.ResourceName, message = i.Message, sourcePath = i.SourcePath }), confirmationRequired = needsConfirm, allSucceeded = outcomes.All(o => o.Succeeded), outcomes = outcomes.Select(o => new { targetName = o.TargetName, workspaceName = o.WorkspaceName, isCanary = o.IsCanary, succeeded = o.Succeeded, confirmationRequired = o.ConfirmationRequired, changeCount = o.ChangeCount, skippedCount = o.SkippedCount, switchedOff = o.Plan?.SwitchedOff.Select(i => i.DisplayName) ?? [], errorMessage = o.ErrorMessage }) });
        else
            foreach (var o in outcomes)
            {
                Console.WriteLine($"  [{(o.Succeeded ? "OK" : (o.ConfirmationRequired ? "CONFIRM" : "FAIL"))}] {o.TargetName} ({o.WorkspaceName}): {o.ChangeCount} change(s), {o.SkippedCount} {(planOnly ? "unchanged" : "skipped")}{(o.ErrorMessage is null ? "" : $" - {o.ErrorMessage}")}");
                if ((planOnly || deployOpts.DryRun) && o.Plan is { SwitchedOff.Count: > 0 }) Console.WriteLine($"    {o.Plan.DescribeSwitchedOff()} {DeploymentPlan.SwitchedOffChoices}");
                foreach (var item in (o.Plan?.Items ?? []).Where(i => i.Changes is { Count: > 0 } && (showDiff || (o.ConfirmationRequired || planOnly) && i.Operation is PlanOperation.Replace or PlanOperation.Delete)))
                {
                    Console.WriteLine($"    {(item.Operation switch { PlanOperation.Create => "+", PlanOperation.Update => "~", PlanOperation.Replace => "!", PlanOperation.Delete => "-", PlanOperation.Upload => "^", _ => "." })} [{item.ResourceType,-18}] {item.DisplayName} -- {item.Reason}");
                    foreach (var line in ReconciliationEngine.FormatFieldDiffLines(item.Changes!, redactKql: htmlOpts.RedactKql)) Console.WriteLine(line);
                }
            }
        if (planOnly && !json && !adoMode) PrintIssues(findings, null);
        if (ct.IsCancellationRequested)
        {
            Console.Error.WriteLine($"The rollout was stopped before it finished: {outcomes.Count(o => o.Succeeded)} of {outcomes.Count} workspace(s) done. Run it again to do the rest.");
            if (Failure.Value is { } notes) notes.Markdown = AzureDevOpsReporter.RenderFleetMarkdown(manifest.Name, outcomes, planOnly, htmlOpts.RedactKql, sensitiveTi);
            return 130;
        }
        var exitCode = needsConfirm ? ExitConfirmationRequired : outcomes.All(o => o.Succeeded) ? 0 : (planOnly ? 2 : 1);
        return await PostPullRequestCommentAsync(adoEnv, () => AzureDevOpsReporter.RenderFleetMarkdown(manifest.Name, outcomes, planOnly, htmlOpts.RedactKql, sensitiveTi), opts, exitCode, planOnly, ct);
    }

    private static readonly JsonSerializerOptions AgentJson = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static void PrintJson(object value) { JsonWritten.Value = true; Console.WriteLine(JsonSerializer.Serialize(value, AgentJson)); }
    private static object RuleSummary(AnalyticRuleDefinition r) => new { id = r.ResolveRuleId(), displayName = r.DisplayName, kind = r.Kind, severity = r.Severity, enabled = r.Enabled, tactics = r.Tactics, techniques = r.Techniques, alertRuleTemplateName = r.AlertRuleTemplateName };
    private static object ResultJson(ItemDeploymentResult r) => new { resourceType = r.ResourceType, id = r.ResourceId, displayName = r.DisplayName, succeeded = r.Succeeded, action = r.Action, message = r.Message };
    private static void PrintResults(List<ItemDeploymentResult> results, bool json, bool dryRun)
    {
        if (json) { PrintJson(new { dryRun, succeeded = results.Count(r => r.Succeeded), failed = results.Count(r => !r.Succeeded), results = results.Select(ResultJson) }); return; }
        foreach (var r in results) Console.WriteLine($"  [{(r.Succeeded ? "OK" : "FAIL"),-4}] {r.ResourceType,-14} {r.DisplayName} ({r.ResourceId}) -> {r.Action}{(r.Message is null ? "" : $" ({r.Message})")}");
        Console.WriteLine($"Completed ({(dryRun ? "DRY-RUN" : "LIVE")}): {results.Count(r => r.Succeeded)} succeeded, {results.Count(r => !r.Succeeded)} failed.");
    }

    private const string RulesUsage = """
        Usage:
          drover rules list    [--filter <name-wildcard>] [--enabled-only|--disabled-only] [--json]
          drover rules show    <id|name|wildcard> [--json]
          drover rules enable  <id|name|wildcard...> [--all-matches] [--dry-run] [--json]
          drover rules enable  --from-solution <content-id> [--profile baseline|all] [--days 7] [--dry-run] [--json]
                               baseline = High/Medium templates whose tables have data and that backtest under 20 alerts/day
          drover rules disable <id|name|wildcard...> [--all-matches] [--dry-run] [--json]
          drover rules delete  <id|name|wildcard...> --yes [--all-matches] [--dry-run] [--backup-dir <dir>] [--no-backup] [--json]
          drover rules health  [--days 30] [--flag <name>] [--all] [--no-deps] [--csv <file>] [--json]
                               flags: auto-disabled, failing, never-fired, noisy, high-false-positive, no-data, missing-table, missing-dependency
          drover rules set     [<id|name|wildcard...>] [filters] <changes> [--all-matches] [--dry-run] [--json]
                               filters: --where-severity --where-kind --where-tactic --where-technique --where-source contenthub|custom
                                        --where-query <text> --enabled-only|--disabled-only   (filters narrow selectors; alone they select)
                               changes: --severity --frequency PT1H --period P1D --suppression on|off --suppression-duration PT5H
                                        --create-incident true|false --add-tactic X,Y --remove-tactic X --append-query "| where ..."
          (workspace: --subscription --rg --workspace, or SENTINEL_SUBSCRIPTION_ID / SENTINEL_RESOURCE_GROUP / SENTINEL_WORKSPACE_NAME)
        """;

    private static readonly string[] RuleFilterOpts = ["where-severity", "where-kind", "where-tactic", "where-technique", "where-source", "where-query", "enabled-only", "disabled-only"];
    private static readonly string[] BlobOpts = ["storage-account", "container", "prefix", "blob-endpoint"];
    private static readonly string[] TemplatePlanOpts = ["overlays", "lock", "no-gate", "gcc", "accept-template-query"];

    /// <summary>What each subcommand reads, for commands whose subcommands share one option list.</summary>
    private static readonly Dictionary<string, string[]> SubcommandOpts = new(StringComparer.Ordinal)
    {
        ["rules list"] = ["filter", "enabled-only", "disabled-only"],
        ["rules show"] = [],
        ["rules enable"] = ["from-solution", "profile", "days"],
        ["rules disable"] = [],
        ["rules delete"] = ["backup-dir", "no-backup"],
        ["rules health"] = ["days", "flag", "all", "no-deps", "csv"],
        ["rules set"] = [.. RuleFilterOpts, "severity", "frequency", "period", "suppression", "suppression-duration", "create-incident", "add-tactic", "remove-tactic", "append-query"],
        ["ti add"] = ["file", "source", "tlp", "confidence", "valid-days", "description", "label", "allow-filenames", "skip-validation"],
        ["ti revoke"] = ["file", "source", "tlp", "label", "reason", "allow-filenames", "skip-validation"],
        ["backup create"] = [.. BlobOpts, .. DefenderOpts, "out", "keep"],
        ["backup list"] = BlobOpts,
        ["backup verify"] = BlobOpts,
        ["templates outdated"] = TemplatePlanOpts,
        ["templates upgrade"] = TemplatePlanOpts,
        ["templates lock"] = ["out", "lock"],
        ["templates fingerprint"] = [],
    };
    // Harmless wherever they are not needed: none of them widens what a command acts on without a selector that matched it.
    private static readonly string[] AnySubcommandOpts = [.. WsOpts, "json", "dry-run", "yes", "all-matches"];

    /// <summary>
    /// An error for the first option the subcommand would ignore, or null. Ignoring one is not safe: 'rules delete "*" --where-severity Low'
    /// would delete rules of every severity.
    /// </summary>
    internal static string? FindIgnoredOption(string command, string sub, Dictionary<string, string> opts)
    {
        if (!SubcommandOpts.TryGetValue($"{command} {sub}", out var used)) return null;
        var ignored = opts.Keys.FirstOrDefault(k => !used.Contains(k, StringComparer.OrdinalIgnoreCase) && !AnySubcommandOpts.Contains(k, StringComparer.OrdinalIgnoreCase));
        if (ignored is null) return null;
        var others = SubcommandOpts.Where(e => e.Key.StartsWith(command + " ", StringComparison.Ordinal) && e.Value.Contains(ignored, StringComparer.OrdinalIgnoreCase)).Select(e => $"'drover {e.Key}'").ToList();
        return $"'drover {command} {sub}' does not use --{ignored}, so nothing was done.{(others.Count == 0 ? "" : $" It works with {string.Join(", ", others)}.")}";
    }

    private static async Task<int> RunRulesAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(RulesUsage);
        var sub = args[0].ToLowerInvariant(); var selectors = new List<string>(); var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--")) selectors.Add(args[idx++]);
        var opts = ParseOptions(args[idx..], ["enabled-only", "disabled-only", "json", "all-matches", "dry-run", "yes", "no-backup", "all", "no-deps"], [.. WsOpts, "filter", "backup-dir", "days", "flag", "csv",
            "where-severity", "where-kind", "where-tactic", "where-technique", "where-source", "where-query", "from-solution", "profile",
            "severity", "frequency", "period", "suppression", "suppression-duration", "create-incident", "add-tactic", "remove-tactic", "append-query"]);
        if (sub is not ("list" or "show" or "enable" or "disable" or "delete" or "health" or "set")) return Err($"Unknown rules subcommand '{sub}'.\n{RulesUsage}");
        if (FindIgnoredOption("rules", sub, opts) is { } ignored) return Err(ignored);
        if (sub is "list" or "health" && selectors.Count > 0) return Err($"'drover rules {sub}' does not take rule names.{(sub == "list" ? $" Use --filter \"{selectors[0]}\"." : "")}");
        if (sub == "enable" && !opts.ContainsKey("from-solution") && (opts.ContainsKey("profile") || opts.ContainsKey("days"))) return Err("--profile and --days only work with 'drover rules enable --from-solution'.");
        if (sub == "enable" && opts.TryGetValue("from-solution", out var fromSolution))
        {
            if (selectors.Count > 0) return Err("Use either rule selectors or --from-solution, not both.");
            var t0 = BuildTarget(null, opts); if (!t0.IsConfigured) return Err("Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars).");
            using var c0 = CreateClient(t0, opts);
            return await RunEnableFromSolutionAsync(c0, fromSolution, opts, ct);
        }
        if (sub is not ("list" or "health" or "set") && selectors.Count == 0) return Err($"'drover rules {sub}' needs at least one rule id, display name, or name wildcard.\n{RulesUsage}");
        if (sub == "show" && selectors.Count != 1) return Err("'drover rules show' takes exactly one selector.");
        if (sub == "delete" && !opts.ContainsKey("yes") && !opts.ContainsKey("dry-run")) return Err("'drover rules delete' is destructive: re-run with --dry-run to preview, then --yes to confirm.");
        if (sub == "set" && ValidateRulesSet(selectors, opts) is { } setErr) return Err(setErr);
        var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace (or SENTINEL_SUBSCRIPTION_ID / SENTINEL_RESOURCE_GROUP / SENTINEL_WORKSPACE_NAME).");
        using var client = CreateClient(target, opts);
        return await RunRulesCoreAsync(client, sub, selectors, opts, ct);
    }

    internal static async Task<int> RunRulesCoreAsync(ISentinelClient client, string sub, List<string> selectors, Dictionary<string, string> opts, CancellationToken ct)
    {
        var json = opts.ContainsKey("json"); var dryRun = opts.ContainsKey("dry-run");
        if (sub == "health") return await RunRulesHealthAsync(client, opts, ct);
        var live = await client.ListAnalyticRulesAsync(ct);
        if (sub == "set") return await RunRulesSetAsync(client, live, selectors, opts, ct);
        if (sub == "list")
        {
            if (opts.ContainsKey("enabled-only") && opts.ContainsKey("disabled-only")) return Err("Specify either --enabled-only or --disabled-only, not both.");
            IEnumerable<AnalyticRuleDefinition> q = opts.TryGetValue("filter", out var f) ? AnalyticRuleOperations.Match(live, f.IndexOfAny(['*', '?']) < 0 ? $"*{f}*" : f) : live;
            if (opts.ContainsKey("enabled-only")) q = q.Where(r => r.Enabled); else if (opts.ContainsKey("disabled-only")) q = q.Where(r => !r.Enabled);
            var rows = q.OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
            if (json) { PrintJson(rows.Select(RuleSummary)); return 0; }
            foreach (var r in rows) Console.WriteLine($"  {(r.Enabled ? "ON " : "off")} {r.Severity,-13} {r.Kind,-10} {r.ResolveRuleId()}  {r.DisplayName}");
            Console.WriteLine($"{rows.Count} of {live.Count} analytic rule(s) in workspace '{client.Target.WorkspaceName}'.");
            return 0;
        }

        var sel = AnalyticRuleOperations.Select(live, selectors, sub == "show" ? false : opts.ContainsKey("all-matches"));
        if (!sel.IsComplete)
        {
            if (json) PrintJson(new { error = "selector", notFound = sel.NotFound, ambiguous = sel.Ambiguous });
            foreach (var n in sel.NotFound) Console.Error.WriteLine($"No analytic rule matches '{n}'. Try 'drover rules list --filter <text>'.");
            foreach (var (k, v) in sel.Ambiguous) Console.Error.WriteLine($"'{k}' matches {v.Count} rules (pass --all-matches to act on all, or use an id):\n    {string.Join("\n    ", v)}");
            return 4;
        }
        if (sub == "show")
        {
            var r = sel.Rules[0];
            if (json) PrintJson(r); else Console.WriteLine(DroverYaml(r));
            return 0;
        }
        var results = sub == "delete"
            ? await AnalyticRuleOperations.DeleteAsync(client, sel.Rules, dryRun, opts.ContainsKey("no-backup") ? null : opts.GetValueOrDefault("backup-dir") ?? Path.Combine("drover-backups", DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)), ct)
            : await AnalyticRuleOperations.SetEnabledAsync(client, sel.Rules, sub == "enable", dryRun, ct);
        PrintResults(results, json, dryRun);
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private static string DroverYaml(AnalyticRuleDefinition r) => YamlSer.Serialize(r);

    private static string? ValidateRulesSet(List<string> selectors, Dictionary<string, string> opts)
    {
        BuildRuleEdit(opts, out var editErr); if (editErr is not null) return editErr;
        var filter = BuildRuleFilter(opts, out var filterErr); if (filterErr is not null) return filterErr;
        return selectors.Count == 0 && filter.IsEmpty ? "'drover rules set' needs rule selectors and/or --where-* filters; refusing to edit every rule in the workspace." : null;
    }

    private static async Task<int> RunRulesSetAsync(ISentinelClient client, List<AnalyticRuleDefinition> live, List<string> selectors, Dictionary<string, string> opts, CancellationToken ct)
    {
        if (ValidateRulesSet(selectors, opts) is { } err) return Err(err);
        var edit = BuildRuleEdit(opts, out _); var filter = BuildRuleFilter(opts, out _);
        List<AnalyticRuleDefinition> rules;
        if (selectors.Count > 0)
        {
            var sel = AnalyticRuleOperations.Select(live, selectors, opts.ContainsKey("all-matches"));
            if (!sel.IsComplete)
            {
                if (opts.ContainsKey("json")) PrintJson(new { error = "selector", notFound = sel.NotFound, ambiguous = sel.Ambiguous });
                foreach (var n in sel.NotFound) Console.Error.WriteLine($"No analytic rule matches '{n}'.");
                foreach (var (k, v) in sel.Ambiguous) Console.Error.WriteLine($"'{k}' matches {v.Count} rules (pass --all-matches to act on all, or use an id):\n    {string.Join("\n    ", v)}");
                return 4;
            }
            rules = sel.Rules.Where(filter.Matches).ToList();
        }
        else rules = live.Where(filter.Matches).ToList();
        if (rules.Count == 0) return Err("No analytic rules matched the selectors and filters.", 4);
        var results = await BulkRuleEditor.ApplyAsync(client, rules, edit, opts.ContainsKey("dry-run"), ct);
        PrintResults(results, opts.ContainsKey("json"), opts.ContainsKey("dry-run"));
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private const string TiUsage = """
        Usage:
          drover ti add    <indicator...> [--file <iocs.txt|csv|stix.json>] [--source <name>] [--tlp TLP:AMBER] [--confidence 80] [--valid-days 30] [--description <text>] [--label <tag>] [--allow-filenames] [--skip-validation] [--dry-run] [--json]
          drover ti revoke <indicator...> [--file <path>] [--source <name>] [--reason <text>] [--skip-validation] [--dry-run] [--json]
          Indicators: IPv4/IPv6, domains, URLs, MD5/SHA1/SHA256/SHA512, email. Defanged values (hxxp, [.]) are refanged.
        """;

    private static async Task<int> RunTiAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(TiUsage);
        var sub = args[0].ToLowerInvariant(); var values = new List<string>(); var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--")) values.Add(args[idx++]);
        var opts = ParseOptions(args[idx..], ["dry-run", "json", "allow-filenames", "skip-validation"], [.. WsOpts, "file", "source", "tlp", "confidence", "valid-days", "description", "label", "reason"]);
        if (sub is not ("add" or "revoke")) return Err($"Unknown ti subcommand '{sub}'.\n{TiUsage}");
        if (FindIgnoredOption("ti", sub, opts) is { } ignored) return Err(ignored);
        var dryRun = opts.ContainsKey("dry-run");
        var target = BuildTarget(null, opts);
        if (!dryRun && !target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars), or use --dry-run.");
        using var client = dryRun ? null : CreateClient(target, opts);
        return await RunTiCoreAsync(client, sub, values, opts, ct);
    }

    internal static async Task<int> RunTiCoreAsync(ISentinelClient? client, string sub, List<string> values, Dictionary<string, string> opts, CancellationToken ct)
    {
        var built = BuildIndicators(sub == "revoke", values, opts, out var err);
        if (err is not null) return Err(err);
        var json = opts.ContainsKey("json");
        if (!opts.ContainsKey("skip-validation"))
        {
            var report = new ContentValidator().ValidateBundle(new DroverBundle { ThreatIntelIndicators = built });
            if (!report.IsValid)
            {
                if (json) PrintJson(new { valid = false, errorCount = report.ErrorCount, errors = report.Issues.Where(x => x.Severity == ValidationSeverity.Error) });
                else
                {
                    Console.Error.WriteLine($"Threat intel validation failed with {report.ErrorCount} error(s):");
                    foreach (var i in report.Issues.Where(x => x.Severity == ValidationSeverity.Error)) Console.Error.WriteLine($"  [{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}");
                }
                return 2;
            }
        }
        var dryRun = opts.ContainsKey("dry-run");
        if (dryRun || client is null) { PrintIndicators(built, sub, true, json); return 0; }
        var count = await client.UploadThreatIntelIndicatorsAsync(built, opts.GetValueOrDefault("source"), ct);
        PrintIndicators(built, sub, false, json, count);
        return 0;
    }

    internal static List<ThreatIntelIndicator> BuildIndicators(bool revoke, List<string> values, Dictionary<string, string> opts, out string? error)
    {
        error = null;
        var conf = opts.TryGetValue("confidence", out var c) ? (int.TryParse(c, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ci) && ci is >= 0 and <= 100 ? ci : -1) : 80;
        var days = opts.TryGetValue("valid-days", out var d) ? (int.TryParse(d, NumberStyles.Integer, CultureInfo.InvariantCulture, out var di) && di is > 0 and <= 3650 ? di : -1) : 30;
        if (conf < 0) { error = "--confidence must be an integer 0-100."; return []; }
        if (days < 0) { error = "--valid-days must be an integer 1-3650."; return []; }
        var tlp = opts.GetValueOrDefault("tlp") ?? "TLP:AMBER";
        if (SentinelPayloadBuilder.ResolveTlpMarkingRef(tlp) is null) { error = $"Invalid --tlp value '{tlp}'. Expected: TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, or TLP:RED."; return []; }
        var pOpts = new ThreatIntelParseOptions { Source = opts.GetValueOrDefault("source") ?? "Drover-IR", TlpLevel = tlp, DefaultConfidence = conf, DefaultValidDays = days, DefaultLabels = opts.TryGetValue("label", out var l) ? [.. l.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)] : [] };
        var parser = new ThreatIntelParser(); var list = new List<ThreatIntelIndicator>();
        if (values.Count > 0) list.AddRange(parser.ParseContent(string.Join('\n', values), "Txt", pOpts));
        if (opts.TryGetValue("file", out var file))
        {
            var cwd = Directory.GetCurrentDirectory();
            var matched = new List<string>();
            var specs = file.Split([',', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (MissingPaths(cwd, specs) is { } missing) { error = missing; return []; }
            foreach (var spec in specs)
                matched.AddRange(BundleOrchestrator.ResolveFiles(cwd, spec, ".json", ".csv", ".txt", ".stix", ".ioc"));
            if (matched.Count == 0) { error = $"Indicator file(s) not found: {file}"; return []; }
            foreach (var f in matched.Distinct(StringComparer.OrdinalIgnoreCase)) list.AddRange(parser.ParseFile(f, pOpts));
        }
        list = ThreatIntelParser.Deduplicate(list);
        // Bare words parse as file-name IOCs; during incident response that is almost always a typo, so require an explicit opt-in.
        if (!opts.ContainsKey("allow-filenames"))
            foreach (var fn in list.Where(i => i.IndicatorKind == "filename").ToList()) { Console.Error.WriteLine($"  warning: '{fn.RawValue}' is not an IP/domain/URL/hash/email - ignored (pass --allow-filenames to keep file-name indicators)."); list.Remove(fn); }
        if (list.Count == 0) { error = "No IP, domain, URL, hash or email indicators found in input."; return []; }
        var desc = opts.GetValueOrDefault(revoke ? "reason" : "description");
        foreach (var i in list)
        {
            if (!string.IsNullOrWhiteSpace(desc)) i.Description = desc;
            if (revoke) { i.Revoked = true; i.Confidence = 0; i.Name = $"[Revoked] {i.RawValue}"; i.ValidUntil = DateTimeOffset.UtcNow.AddDays(1); i.Modified = DateTimeOffset.UtcNow; }
        }
        return list;
    }

    private static void PrintIndicators(List<ThreatIntelIndicator> list, string sub, bool dryRun, bool json, int? uploaded = null)
    {
        var action = sub == "revoke" ? (dryRun ? "WouldRevoke" : "Revoked") : (dryRun ? "WouldUpload" : "Uploaded");
        if (json) { PrintJson(new { dryRun, action, count = uploaded ?? list.Count, indicators = list.Select(i => new { stixId = i.ResolveStixId(), value = i.RawValue, type = i.IndicatorKind, pattern = i.Pattern, confidence = i.Confidence, tlp = i.TlpLevel, revoked = i.Revoked, validUntil = i.ValidUntil }) }); return; }
        foreach (var i in list) Console.WriteLine($"  [{action}] {i.IndicatorKind,-8} {i.RawValue}  ({i.ResolveStixId()})");
        Console.WriteLine($"Completed ({(dryRun ? "DRY-RUN" : "LIVE")}): {uploaded ?? list.Count} indicator(s) {action.ToLowerInvariant()}.");
    }

    private static async Task<int> RunExportAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover export <out-dir> [--enabled-only] [--analytic-rules-only] [--force] [--json] --subscription <id> --rg <rg> --workspace <ws>");
        var opts = ParseOptions(args[1..], ["enabled-only", "analytic-rules-only", "force", "json"], WsOpts);
        var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace.");
        using var client = CreateClient(target, opts);
        return await ExportCoreAsync(client, args[0], opts, ct);
    }

    internal static async Task<int> ExportCoreAsync(ISentinelClient client, string outDir, Dictionary<string, string> opts, CancellationToken ct)
    {
        var enabledOnly = opts.ContainsKey("enabled-only");
        var analyticRulesOnly = opts.ContainsKey("analytic-rules-only");
        var options = new ExportOptions { EnabledOnly = enabledOnly, AnalyticRulesOnly = analyticRulesOnly, ReplaceManifest = opts.ContainsKey("force") };
        var manifestPath = await new BundleOrchestrator().ExportWorkspaceBundleAsync(client, outDir, options, ct);
        foreach (var w in options.Warnings) Console.Error.WriteLine($"  warning: {w}");
        if (opts.ContainsKey("json"))
            PrintJson(new { workspace = client.Target.WorkspaceName, outputDirectory = Path.GetFullPath(outDir), manifestPath, enabledOnly, analyticRulesOnly, warnings = options.Warnings });
        else
            Console.WriteLine($"Exported workspace '{client.Target.WorkspaceName}' -> {manifestPath}");
        return 0;
    }

    private static async Task<int> RunSchemaAsync(string[] args, CancellationToken ct)
    {
        if (args.Length < 2 || !args[0].Equals("export", StringComparison.OrdinalIgnoreCase)) return Err("Usage: drover schema export <out-schema.json> [--json] --subscription <id> --rg <rg> --workspace <ws>");
        var opts = ParseOptions(args[2..], ["json"], WsOpts); var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace.");
        using var client = CreateClient(target, opts);
        return await SchemaExportCoreAsync(client, args[1], opts, ct);
    }

    internal static async Task<int> SchemaExportCoreAsync(ISentinelClient client, string outPath, Dictionary<string, string> opts, CancellationToken ct)
    {
        var cache = await client.ExportWorkspaceSchemaAsync(ct);
        KustoSchemaValidator.SaveSchemaCache(cache, outPath);
        if (opts.ContainsKey("json"))
            PrintJson(new { workspace = client.Target.WorkspaceName, tableCount = cache.Tables.Count, outputPath = Path.GetFullPath(outPath) });
        else
            Console.WriteLine($"Exported {cache.Tables.Count} table schema(s) from '{client.Target.WorkspaceName}' -> {Path.GetFullPath(outPath)}");
        return 0;
    }

    private static async Task<int> RunPrCommentAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover pr-comment <summary-markdown-file> [--json]");
        var opts = ParseOptions(args[1..], ["json"], []);
        var json = opts.ContainsKey("json");
        if (!File.Exists(args[0])) return Err($"Summary file not found: {args[0]}");
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (!adoEnv.CanCommentOnPullRequest)
        {
            const string reason = "Not in an Azure Pipelines PR context or SYSTEM_ACCESSTOKEN is absent.";
            if (json) PrintJson(new { skipped = true, reason });
            else Console.WriteLine($"Skipping PR comment ({reason})");
            return 0;
        }
        var prRes = await AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(adoEnv, await File.ReadAllTextAsync(args[0], ct), ct: ct);
        if (json) PrintJson(new { skipped = false, result = prRes });
        else Console.WriteLine($"Azure DevOps PR: {prRes}");
        return 0;
    }

    private static async Task<int> RunHubAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err("Usage: drover hub <list|install> ...");
        var sub = args[0].ToLowerInvariant();
        if (sub == "list")
        {
            var opts = ParseOptions(args[1..], ["installed", "json"], [.. WsOpts, "filter"]); var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace.");
            using var client = CreateClient(target, opts);
            return await HubCoreAsync(client, "list", null, opts, ct);
        }
        if (sub == "install" && args.Length >= 2)
        {
            var opts = ParseOptions(args[2..], ["deploy-rules", "enable-rules", "dry-run", "json"], [.. WsOpts, "version"]); if (opts.ContainsKey("enable-rules") && !opts.ContainsKey("deploy-rules")) return Err("--enable-rules only works with --deploy-rules: without it, no rules are created."); var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace.");
            using var client = CreateClient(target, opts);
            return await HubCoreAsync(client, "install", args[1], opts, ct);
        }
        return Err("Usage: drover hub <list|install> ...");
    }

    internal static async Task<int> HubCoreAsync(ISentinelClient client, string sub, string? contentId, Dictionary<string, string> opts, CancellationToken ct)
    {
        var json = opts.ContainsKey("json");
        if (sub == "list")
        {
            var packages = opts.ContainsKey("installed")
                ? (await client.ListInstalledContentHubPackagesAsync(ct)).Where(p => !opts.TryGetValue("filter", out var f) || p.DisplayName.Contains(f, StringComparison.OrdinalIgnoreCase) || p.ContentId.Contains(f, StringComparison.OrdinalIgnoreCase)).ToList()
                : await client.ListContentHubCatalogAsync(opts.GetValueOrDefault("filter"), ct);
            if (json)
                PrintJson(new { workspace = client.Target.WorkspaceName, installedOnly = opts.ContainsKey("installed"), count = packages.Count, packages = packages.Select(p => new { contentId = p.ContentId, displayName = p.DisplayName, version = p.Version, isInstalled = p.IsInstalled, installedVersion = p.InstalledVersion }) });
            else
                foreach (var p in packages)
                    Console.WriteLine($"  {p.ContentId,-48} v{p.Version,-10} [{(p.IsInstalled ? $"installed ({p.InstalledVersion})" : "available")}] {p.DisplayName}");
            return 0;
        }
        var dryRun = opts.ContainsKey("dry-run");
        var version = opts.GetValueOrDefault("version");
        var deployRules = opts.ContainsKey("deploy-rules");
        var enableRules = opts.ContainsKey("enable-rules");
        var results = new List<ItemDeploymentResult>();
        var offered = await SolutionVersions.OfferedAsync(client, contentId!, ct);
        if (SolutionVersions.Problem(contentId!, version, offered) is { } problem) return Err(offered is { Length: 0 } ? $"{problem} Check the ID with 'drover hub list --filter <name>'." : problem);
        var which = offered is null ? "latest" : $"v{offered}";
        if (dryRun)
        {
            results.Add(new("ContentHubSolution", contentId!, contentId!, true, "WouldInstall", which));
            if (deployRules)
            {
                results.AddRange(await new ContentHubService(client).DeployTemplateRulesAsync(new() { ContentId = contentId!, Version = version, DeployAnalyticRuleTemplates = true, EnableDeployedRules = enableRules }, "AnalyticRule", ct, dryRun: true));
            }
            PrintResults(results, json, true);
            return results.All(r => r.Succeeded) ? 0 : 1;
        }
        await client.InstallContentHubSolutionAsync(contentId!, version, ct);
        results.Add(new("ContentHubSolution", contentId!, contentId!, true, "Installed", which));
        if (!json) Console.WriteLine($"Installed Content Hub solution '{contentId}' ({which}).");
        if (deployRules)
        {
            foreach (var r in await new ContentHubService(client).DeployTemplateRulesAsync(new() { ContentId = contentId!, Version = version, DeployAnalyticRuleTemplates = true, EnableDeployedRules = enableRules }, "AnalyticRule", ct))
            {
                results.Add(r);
                if (!json) Console.WriteLine($"  {r.Action} analytic rule: {r.DisplayName}{(r.Message is null ? "" : $" ({r.Message})")}");
            }
        }
        if (json) PrintResults(results, true, false);
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private static async Task<bool> CheckRbacAsync(ISentinelClient client, bool verbose, CancellationToken ct)
    {
        var rbac = await client.CheckRbacPermissionsAsync(ct);
        if (verbose) foreach (var c in rbac.Checks) Console.WriteLine($"  [RBAC {(c.Allowed ? "OK" : "DENY")}] {c.RequiredAction} ({c.Description})");
        if (!rbac.AllAllowed)
        {
            var missing = rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction).ToList();
            var msg = $"RBAC preflight failed: missing permissions: {string.Join(", ", missing)}";
            if (Failure.Value is { } notes) notes.Message = msg;
            if ((!verbose || JsonMode.Value) && !JsonWritten.Value)
                PrintJson(new { error = msg, category = "rbac", exitCode = 3, missingPermissions = missing, checks = rbac.Checks.Select(c => new { requiredAction = c.RequiredAction, description = c.Description, allowed = c.Allowed }) });
            Console.Error.WriteLine(msg);
        }
        return rbac.AllAllowed;
    }

    private static bool TryParseConcurrency(Dictionary<string, string> opts, int defaultVal, out int conc)
    {
        conc = defaultVal;
        if (!opts.TryGetValue("concurrency", out var raw)) return true;
        if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out conc) && conc is >= 1 and <= 16) return true;
        Err($"Invalid --concurrency value '{raw}'. Expected an integer between 1 and 16."); return false;
    }

    /// <summary>
    /// The workspaces of a multi-workspace rollout, or none for a single workspace. Options that only make sense for one workspace are
    /// refused rather than ignored: ignoring --workspace would deploy to every target, and ignoring --plan-in would deploy without the review.
    /// </summary>
    internal static List<WorkspaceTargetConfig> ResolveFleetTargets(DroverManifest m, Dictionary<string, string> opts)
    {
        var fromFile = opts.TryGetValue("targets-file", out var path);
        if (opts.ContainsKey("offline"))
            return fromFile ? throw new ArgumentException("--offline plans the bundle without any workspace, so it cannot be combined with --targets-file.") : [];
        var targets = fromFile ? MultiWorkspaceOrchestrator.LoadTargetsFile(path!) : m.Targets ?? [];
        if (targets.Count == 0)
            return opts.ContainsKey("canary") ? throw new ArgumentException("--canary needs several workspaces: pass --targets-file, or list 'targets' in the manifest.") : [];
        var source = fromFile ? $"Targets file '{path}'" : "The manifest's 'targets' list";
        MultiWorkspaceOrchestrator.EnsureUsable(targets, source);
        foreach (var single in new[] { "rg", "workspace" })
            if (opts.ContainsKey(single)) throw new ArgumentException($"--{single} picks one workspace, but {(fromFile ? "--targets-file was also given" : "the manifest lists 'targets'")}, so all {targets.Count} would be used. Remove --{single}, or pass --targets-file with only the workspaces you want.");
        foreach (var plan in new[] { "plan-in", "plan-out" })
            if (opts.ContainsKey(plan)) throw new ArgumentException($"--{plan} works with one workspace at a time, because a reviewed plan belongs to the workspace it was made for. {source} has {targets.Count}.");
        var cloud = FirstNonEmpty(opts.GetValueOrDefault("cloud"), Environment.GetEnvironmentVariable("SENTINEL_CLOUD")); var location = FirstNonEmpty(opts.GetValueOrDefault("location"));
        foreach (var t in targets) { t.Cloud = FirstNonEmpty(t.Cloud, cloud); t.Location = FirstNonEmpty(t.Location, location); }
        return targets;
    }
    private static List<FieldDiff>? RedactChanges(List<FieldDiff>? changes, bool redactKql)
    {
        if (!redactKql || changes is not { Count: > 0 }) return changes;
        return changes.Select(c => c.Field.Equals("query", StringComparison.OrdinalIgnoreCase)
            ? new FieldDiff(c.Field, "[REDACTED]", "[REDACTED]", null)
            : c).ToList();
    }

    private static HtmlReportOptions HtmlOpts(Dictionary<string, string> opts, bool adoMode) => new() { RedactThreatIntel = opts.TryGetValue("redact-ti", out var rt) ? (!bool.TryParse(rt, out var b1) || b1) : adoMode, RedactKql = opts.TryGetValue("redact-kql", out var rk) && (!bool.TryParse(rk, out var b2) || b2) };
    internal static string? FirstNonEmpty(params string?[] values)
    {
        foreach (var v in values)
            if (!string.IsNullOrWhiteSpace(v)) return v.Trim();
        return null;
    }

    internal static SentinelWorkspaceTarget BuildTarget(ManifestWorkspaceConfig? cfg, Dictionary<string, string> opts) => new()
    {
        SubscriptionId = FirstNonEmpty(opts.GetValueOrDefault("subscription"), Environment.GetEnvironmentVariable("SENTINEL_SUBSCRIPTION_ID"), cfg?.SubscriptionId) ?? "",
        ResourceGroupName = FirstNonEmpty(opts.GetValueOrDefault("rg"), Environment.GetEnvironmentVariable("SENTINEL_RESOURCE_GROUP"), cfg?.ResourceGroupName) ?? "",
        WorkspaceName = FirstNonEmpty(opts.GetValueOrDefault("workspace"), Environment.GetEnvironmentVariable("SENTINEL_WORKSPACE_NAME"), cfg?.WorkspaceName) ?? "",
        Location = FirstNonEmpty(opts.GetValueOrDefault("location"), cfg?.Location),
        ManagementEndpoint = SentinelWorkspaceTarget.ResolveManagementEndpoint(FirstNonEmpty(opts.GetValueOrDefault("cloud"), Environment.GetEnvironmentVariable("SENTINEL_CLOUD"), cfg?.Cloud))
    };
    private static SentinelRestClient CreateClient(SentinelWorkspaceTarget target, Dictionary<string, string> opts) => new(target, CreateTokenProvider(opts, target));

    internal static DefenderTenantTarget BuildDefenderTarget(ManifestDefenderConfig? cfg, Dictionary<string, string> opts, bool allowAzureTenantFallback = true)
    {
        var explicitToken = FirstNonEmpty(opts.GetValueOrDefault("graph-token"), Environment.GetEnvironmentVariable("GRAPH_ACCESS_TOKEN"));
        return new DefenderTenantTarget
        {
            TenantId = FirstNonEmpty(opts.GetValueOrDefault("tenant"), Environment.GetEnvironmentVariable("DEFENDER_TENANT_ID"), allowAzureTenantFallback ? Environment.GetEnvironmentVariable("AZURE_TENANT_ID") : null, cfg?.TenantId) ?? "",
            Cloud = FirstNonEmpty(opts.GetValueOrDefault("cloud"), Environment.GetEnvironmentVariable("DEFENDER_CLOUD"), Environment.GetEnvironmentVariable("SENTINEL_CLOUD"), cfg?.Cloud),
            GraphEndpointOverride = FirstNonEmpty(opts.GetValueOrDefault("graph-endpoint"), Environment.GetEnvironmentVariable("DROVER_GRAPH_ENDPOINT")),
            HasExplicitToken = !string.IsNullOrWhiteSpace(explicitToken)
        };
    }

    private static DefenderRestClient CreateDefenderClient(DefenderTenantTarget target, Dictionary<string, string> opts)
    {
        var token = FirstNonEmpty(opts.GetValueOrDefault("graph-token"), Environment.GetEnvironmentVariable("GRAPH_ACCESS_TOKEN"));
        IAccessTokenProvider provider = !string.IsNullOrWhiteSpace(token)
            ? new StaticAccessTokenProvider(token)
            : new AzureIdentityTokenProvider(authorityHost: target.ResolveAuthorityHost(), tenantId: string.IsNullOrWhiteSpace(target.TenantId) ? null : target.TenantId);
        return new DefenderRestClient(target, provider);
    }
    // A --token / AZURE_ACCESS_TOKEN is a single-audience ARM token, so blob storage always uses the identity chain.
    private static IAccessTokenProvider CreateTokenProvider(Dictionary<string, string> opts, SentinelWorkspaceTarget? target, bool forStorage = false)
    {
        var token = forStorage ? null : opts.GetValueOrDefault("token") ?? Environment.GetEnvironmentVariable("AZURE_ACCESS_TOKEN");
        return !string.IsNullOrWhiteSpace(token) ? new StaticAccessTokenProvider(token) : new AzureIdentityTokenProvider(authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(target?.ManagementEndpoint), subscriptionId: string.IsNullOrWhiteSpace(target?.SubscriptionId) ? null : target.SubscriptionId, tenantId: target?.TenantId);
    }

    internal static Dictionary<string, string> ParseOptions(string[] args, string[]? allowedFlags = null, string[]? allowedValueOptions = null)
    {
        var flagSet = allowedFlags is null ? null : new HashSet<string>(allowedFlags, StringComparer.OrdinalIgnoreCase);
        var valSet = allowedValueOptions is null ? null : new HashSet<string>(allowedValueOptions, StringComparer.OrdinalIgnoreCase);
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            var tok = args[i];
            if (!tok.StartsWith("--")) throw new ArgumentException($"Unexpected argument '{tok}'. Run 'drover --help' for valid syntax.");
            var eq = tok.IndexOf('='); var key = eq > 2 ? tok[2..eq] : tok[2..]; var inline = eq > 2 ? tok[(eq + 1)..] : null;
            if (flagSet is not null && valSet is not null)
            {
                if (flagSet.Contains(key))
                {
                    if (inline is not null)
                    {
                        if (!bool.TryParse(inline, out var b)) throw new ArgumentException($"Flag '--{key}' expects true/false or no value, got '{inline}'.");
                        if (b || key.Equals("redact-ti", StringComparison.OrdinalIgnoreCase) || key.Equals("redact-kql", StringComparison.OrdinalIgnoreCase))
                            dict[key] = b ? "true" : "false";
                        else
                            dict.Remove(key);
                    }
                    else dict[key] = "true";
                }
                else if (valSet.Contains(key)) { if (inline is not null) dict[key] = inline; else if (i + 1 < args.Length && !args[i + 1].StartsWith("--")) dict[key] = args[++i]; else throw new ArgumentException($"Option '--{key}' requires a value."); }
                else throw new ArgumentException($"Unknown option '--{key}'. Run 'drover --help' for valid options.");
            }
            else dict[key] = inline ?? (i + 1 < args.Length && !args[i + 1].StartsWith("--") ? args[++i] : "true");
        }
        Failure.Value?.Accept(dict);
        return dict;
    }

    private static string SafeName(string s) { var c = new string(s.Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-').ToArray()).Trim('-'); return string.IsNullOrWhiteSpace(c) ? "rule" : c; }

    private static void PrintUsage() => Console.WriteLine("""
        Drover - Bulk Microsoft Sentinel Content Manager (C# + PowerShell)

        Usage:
          drover help <command>   (or 'drover <command> --help' for detailed command options)
          drover init [dir] [--discover] [--name <bundle>] [--dry-run] [--json]
          drover discover [dir] [--manifest <drover.yaml>] [--add] [--name <bundle>] [--dry-run] [--json]
          drover convert sigma <path> [--profile SentinelNative|DefenderXDR|ASIM] [--mapping <file>] [--out <dir>] [--format yaml|json] [--strict] [--json]
          drover convert yara  <path> [--mode DefenderXDR|SentinelNative] [--kind AnalyticRule|HuntingQuery] [--extract-ti] [--out <dir>] [--strict] [--json]
          drover convert ti    <path> [--format Auto|Stix|Misp|Csv|Txt] [--source <name>] [--tlp TLP:AMBER] [--out <file>]
          drover schema export <out.json> [--json] --subscription <id> --rg <rg> --workspace <ws>
          drover validate <drover.yaml> [--schema <schema.json>] [--test-query] [--redact-ti] [--redact-kql] [--junit <file.xml>] [--html <report.html>] [--ado] [--json]
          drover plan     <drover.yaml> [--offline] [--diff] [--state <file.json>] [--prune] [--disable-rules] [--skip-existing-enabled|--keep-enabled] [--plan-out <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--check-rbac] [--tenant <id>] [--redact-ti] [--html <report.html>] [--junit <file.xml>] [--summary <file.md>] [--ado] [--pr-comment] [--json]
          drover apply    <drover.yaml> [--dry-run] [--yes] [--diff] [--redact-ti] [--redact-kql] [--force] [--prune] [--disable-rules] [--skip-existing-enabled|--keep-enabled] [--state <file.json>] [--plan-in <file.json>] [--targets-file <file.yaml>] [--canary <ws>] [--max-changes <N>] [--check-rbac] [--sync-revocations] [--tenant <id>] [--html <report.html>] [--summary <file.md>] [--ado] [--concurrency 4] [--json]
          drover import   <analytic-rules|defender-detections|hunting-queries|threat-intel|watchlists|exchange-domains> <path-or-glob...> [--dry-run] [--yes] [--force] [--check-rbac] [--ado] [--junit <file.xml>] [--html <report.html>] [--summary <file.md>] [--json]
          drover export   <out-dir>     [--enabled-only] [--analytic-rules-only] [--json] --subscription <id> --rg <rg> --workspace <ws>
          drover hub list [--filter <q>] [--installed] [--json] --subscription <id> --rg <rg> --workspace <ws>
          drover hub install <content-id> [--deploy-rules] [--enable-rules] [--dry-run] [--json] --subscription <id> --rg <rg> --workspace <ws>
          drover rules list|show|enable|disable|delete ...   (targeted live-rule response; 'drover rules --help' for details)
          drover ti add|revoke <indicator...> ...              (push or revoke IOCs fast; 'drover ti --help' for details)
          drover exchange plan|block-domains|unblock-domains|list-blocked ...  (Exchange Online TABL domain blocking; 'drover exchange --help' for details)
          drover pr-comment <summary.md>

        Operations:
          drover drift    <drover.yaml> [--diff] [--redact-kql] [--unmanaged] [--absorb] [--attribute] [--fail-on-unmanaged] [--junit <f>] [--summary <f.md>] [--json]
          drover backup   create|list|verify ...   (zip of every content type; local file or Azure Storage via Entra ID; 'drover backup --help')
          drover restore  <backup.zip|blob-url> [--kinds ...] [--overwrite] [--disable-rules] [--rewrite old=new] [--dry-run]
          drover migrate  --to-workspace <ws> [--to-subscription <id>] [--to-rg <rg>] [--kinds ...] [--disable-rules] [--dry-run]
          drover rules    health|set ...           (rule health report; bulk edit by filter)
          drover templates outdated|upgrade ...     (Content Hub template upgrades that keep your tuning)
          drover coverage [<drover.yaml>] [--navigator <layer.json>] [--summary <f.md>] [--enabled-only] [--json]
          drover lint     [<drover.yaml>] --defender-portal | --upstream <src> | --asim   ('drover lint --help' for details)
          drover doctor   unified | install <content-id>      (Defender portal playbook wiring; Content Hub install preflight)
          drover sources  health [--table <t>] [--new-since 7]   (log source health, deep checks on newly added sources)
          drover tables   usage [--table <t>]                 (which content reads each table; safe tier moves)
          drover migrate-tables [--catalog <f>] [--playbook-rg <rg>] [--out <dir>]   (retired tables / Data Collector API)
          drover backtest <rules|drover.yaml|contenthub:<id>> [--days 7] [--max-per-day 20]   (estimate alerts/day before enabling)
          drover tuning   show <drover.yaml> | catalog list|export|match   (overlays; community false-positive fixes)
          drover adopt    <drover.yaml> [--into <dir>]         (portal-created rules -> repo YAML)
          drover promote  <rule...> --to-workspace <ws> [--overlays <f>]   (dev -> prod with per-workspace overlays)

        Unified Portal Cutover, FinOps, RBAC & Defender Posture:
          drover cutover  preflight | refactor [<drover.yaml>] [--out <dir>] [--dry-run] [--json]   (31 Mar 2027 cutover preflight & auto-refactorer)
          drover finops   analyze [--sample] [--e5-users <N>] [--commitment-gb <N>] [--fetch-prices] [--json]  (Data Lake FinOps & XDR un-ingest advisor)
          drover dcr      simulate (--dcr <dcr.json>|--kql <f> --table <T>) --sample <events.jsonl> [--manifest <drover.yaml>] [--json]
          drover rbac     explain <principal> | urbac-check | personas [--snapshot <rbac.json>] [--json]  (cross-plane Azure/Entra/URBAC/GDAP/Lighthouse)
          drover defender exclusions audit | disruption-check [--input <f>] [--export <dir>] [--diff <dir>] [--json]

        Exit codes: 0 ok, 1 failure, 2 validation/lint/parse failed, 3 RBAC preflight failed, 4 rule selector not found/ambiguous, 5 drift found, 6 destructive-change confirmation required.
        Agents: most commands accept --json and --dry-run; see skills/drover-sentinel/SKILL.md.
        """);
}
