using System.Globalization;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.Cli;

public static partial class Program
{
    private static readonly string[] ExOpts = ["tenant", "organization", "cloud", "token"];
    private static readonly string[] ExchangeFileExts = [".txt", ".list", ".domains", ".csv", ".yaml", ".yml", ".json", ".stix"];

    private const string ExchangeUsage = """
        Usage:
          drover exchange plan            <path-or-glob...> [--domain <d1,d2>] [--list-type Sender|Url] [--notes <text>] [--expires-days <N>] [--protect <d1,d2>] [--state <file>] [--prune] [--prune-unmanaged] [--offline] [--tenant <id>] [--organization <domain>] [--cloud Commercial|USGov] [--ado] [--junit <file>] [--html <file>] [--summary <file>] [--pr-comment] [--json]
          drover exchange block-domains   <path-or-glob...> [--domain <d1,d2>] [--list-type Sender|Url] [--notes <text>] [--expires-days <N>] [--protect <d1,d2>] [--state <file>] [--prune] [--prune-unmanaged] [--yes] [--max-changes <N>] [--dry-run] [--force] [--skip-validation] [--tenant <id>] [--organization <domain>] [--cloud Commercial|USGov] [--ado] [--junit <file>] [--html <file>] [--summary <file>] [--pr-comment] [--json]
          drover exchange unblock-domains <domain...>       [--file <path-or-glob>] [--list-type Sender|Url] [--dry-run] [--tenant <id>] [--organization <domain>] [--cloud Commercial|USGov] [--json]
          drover exchange list-blocked    [--filter <wildcard>] [--list-type Sender|Url] [--tenant <id>] [--organization <domain>] [--cloud Commercial|USGov] [--json]
          (tenant: --tenant / --organization, or EXCHANGE_TENANT_ID / EXCHANGE_ORGANIZATION / AZURE_TENANT_ID)
        """;

    private static async Task<int> RunImportThreatIntelAsync(List<string> specs, string[] optArgs, CancellationToken ct)
    {
        var opts = ParseOptions(optArgs, ["dry-run", "force", "skip-validation", "check-rbac", "ado", "revoke", "allow-filenames", "sync-revocations", "redact-ti", "json"],
            [.. WsOpts, "format", "source", "feed-name", "tlp", "confidence", "valid-days", "label", "description", "state", "junit", "html", "summary", "concurrency"]);
        var conf = opts.TryGetValue("confidence", out var c) ? (int.TryParse(c, NumberStyles.Integer, CultureInfo.InvariantCulture, out var ci) && ci is >= 0 and <= 100 ? ci : -1) : 75;
        var days = opts.TryGetValue("valid-days", out var d) ? (int.TryParse(d, NumberStyles.Integer, CultureInfo.InvariantCulture, out var di) && di is > 0 and <= 3650 ? di : -1) : 90;
        WarnWithoutState(opts);
        if (conf < 0) return Err("--confidence must be an integer 0-100.");
        if (days < 0) return Err("--valid-days must be an integer 1-3650.");
        if (!TryParseConcurrency(opts, 4, out var conc)) return 1;

        var cwd = Directory.GetCurrentDirectory();
        var bundle = LoadThreatIntelBundle(cwd, specs, opts, conf, days, out var fileCount, out var loadErr);
        if (loadErr is not null) return Err(loadErr);

        var dryRun = opts.ContainsKey("dry-run");
        var target = BuildTarget(null, opts);
        if (!dryRun && !target.IsConfigured) return Err("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars).");
        using var client = CreateClient(target, opts);
        return await RunImportThreatIntelCoreAsync(bundle, client, string.Join(", ", specs), opts, conc, fileCount, ct);
    }

    internal static DroverBundle LoadThreatIntelBundle(string baseDir, List<string> specs, Dictionary<string, string> opts, int conf, int days, out int fileCount, out string? error)
    {
        error = null;
        fileCount = 0;
        var bundle = new DroverBundle { Name = "import-threat-intel" };
        if ((error = MissingPaths(baseDir, specs)) is not null) return bundle;
        var parser = new ThreatIntelParser();
        var format = opts.GetValueOrDefault("format") ?? "Auto";
        var source = opts.GetValueOrDefault("source") ?? "Drover";
        var tlp = opts.GetValueOrDefault("tlp") ?? "TLP:AMBER";
        var labels = opts.TryGetValue("label", out var lbl) ? lbl.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() : [];
        var revoke = opts.ContainsKey("revoke");
        var allowFilenames = opts.ContainsKey("allow-filenames");
        var desc = opts.GetValueOrDefault("description");

        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var raw = new List<ThreatIntelIndicator>(); var unread = new List<string>();
        foreach (var spec in specs)
        {
            var files = BundleOrchestrator.ResolveFiles(baseDir, spec, [".json", ".csv", ".txt", ".stix", ".ioc"], unread.Add);
            if (!opts.ContainsKey("json")) Console.WriteLine($"Path '{spec}' matched {files.Count} file(s).");
            if (files.Count == 0 && opts.ContainsKey("sync-revocations")) unread.Add(spec);
            else if (files.Count == 0) Console.Error.WriteLine($"  warning: no .json/.csv/.txt/.stix/.ioc files matched '{spec}' (relative to '{baseDir}').");
            foreach (var f in files)
            {
                if (!seenFiles.Add(Path.GetFullPath(f))) continue;
                fileCount++;
                var rel = Path.GetRelativePath(baseDir, f);
                var pOpts = new ThreatIntelParseOptions
                {
                    Format = format, Source = source, FeedName = opts.GetValueOrDefault("feed-name") ?? rel,
                    TlpLevel = tlp, DefaultConfidence = conf, DefaultValidDays = days, DefaultLabels = [.. labels]
                };
                var parsed = parser.ParseFile(f, pOpts);
                raw.AddRange(parsed);
                if (parsed.Count == 0 && !ThreatIntelParser.IsEmptyFeed(File.ReadAllText(f), f)) unread.Add(f);
                if (!opts.ContainsKey("json")) Console.WriteLine($"  {rel}: {parsed.Count} indicator(s)");
            }
        }

        if (unread.Count > 0 && opts.ContainsKey("sync-revocations"))
        {
            error = $"Nothing was changed, because the list is incomplete and --sync-revocations would revoke what is missing from it. Could not read: {string.Join(", ", unread)}";
            return bundle;
        }
        foreach (var u in unread) Console.Error.WriteLine($"  warning: no indicators could be read from '{u}'.");
        var deduped = ThreatIntelParser.Deduplicate(raw);
        if (!allowFilenames)
        {
            // A pipeline redacts unless told otherwise, and what looks like a file name may be a mistyped indicator
            var hide = HtmlOpts(opts, opts.ContainsKey("ado") || PipelineOutput.IsPipeline()).RedactThreatIntel;
            var names = deduped.Where(i => i.IndicatorKind == "filename").ToList();
            foreach (var fn in names)
            {
                if (!hide) Console.Error.WriteLine($"  warning: '{fn.RawValue}' is not an IP/domain/URL/hash/email - ignored (pass --allow-filenames to keep file-name indicators).");
                deduped.Remove(fn);
            }
            if (hide && names.Count > 0) Console.Error.WriteLine($"  warning: {names.Count} value(s) are not an IP/domain/URL/hash/email - ignored (pass --allow-filenames to keep file-name indicators).");
        }
        foreach (var ind in deduped)
        {
            if (!string.IsNullOrWhiteSpace(desc)) ind.Description = desc;
            if (revoke) { ind.Revoked = true; ind.Confidence = 0; ind.Name = $"[Revoked] {ind.RawValue}"; ind.ValidUntil = DateTimeOffset.UtcNow.AddDays(1); ind.Modified = DateTimeOffset.UtcNow; }
        }
        bundle.ThreatIntelIndicators.AddRange(deduped);
        if (bundle.ThreatIntelIndicators.Count == 0) error = $"No threat indicators matched path(s): {string.Join(", ", specs)}";
        return bundle;
    }

    internal static async Task<int> RunImportThreatIntelCoreAsync(DroverBundle bundle, ISentinelClient client, string label, Dictionary<string, string> opts, int conc, int fileCount, CancellationToken ct)
    {
        var json = opts.ContainsKey("json");
        var deployOpts = new DeployOptions
        {
            DryRun = opts.ContainsKey("dry-run"), MaxConcurrency = conc, Force = true,
            StatePath = opts.GetValueOrDefault("state"), SyncThreatIntelRevocations = opts.ContainsKey("sync-revocations"),
            SkipValidation = opts.ContainsKey("skip-validation")
        };
        if (!json) Console.WriteLine($"Loaded {bundle.ThreatIntelIndicators.Count} unique threat indicator(s) from {fileCount} file(s).");
        return await ExecuteImportWithClientAsync(bundle, client, label, opts, deployOpts, json, ct);
    }

    private static async Task<int> RunImportWatchlistsAsync(List<string> specs, string[] optArgs, CancellationToken ct)
    {
        var opts = ParseOptions(optArgs, ["dry-run", "yes", "auto-approve", "force", "skip-validation", "check-rbac", "ado", "json"],
            [.. WsOpts, "alias", "search-key", "display-name", "description", "provider", "label", "junit", "html", "summary", "concurrency"]);
        if (!TryParseConcurrency(opts, 4, out var conc)) return 1;

        var cwd = Directory.GetCurrentDirectory();
        var bundle = LoadWatchlistsBundle(cwd, specs, opts, out var fileCount, out var loadErr);
        if (loadErr is not null) return Err(loadErr);

        var dryRun = opts.ContainsKey("dry-run");
        var target = BuildTarget(null, opts);
        if (!dryRun && !target.IsConfigured) return Err("Workspace target is not configured. Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars).");
        using var client = CreateClient(target, opts);
        return await RunImportWatchlistsCoreAsync(bundle, client, string.Join(", ", specs), opts, conc, fileCount, ct);
    }

    internal static DroverBundle LoadWatchlistsBundle(string baseDir, List<string> specs, Dictionary<string, string> opts, out int fileCount, out string? error)
    {
        error = null;
        fileCount = 0;
        var bundle = new DroverBundle { Name = "import-watchlists" };
        if ((error = MissingPaths(baseDir, specs)) is not null) return bundle;
        var matchedFiles = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var spec in specs)
        {
            var files = BundleOrchestrator.ResolveFiles(baseDir, spec, ".csv", ".json", ".yaml", ".yml");
            if (!opts.ContainsKey("json")) Console.WriteLine($"Path '{spec}' matched {files.Count} file(s).");
            if (files.Count == 0) Console.Error.WriteLine($"  warning: no .csv/.json/.yaml/.yml files matched '{spec}' (relative to '{baseDir}').");
            foreach (var f in files) if (seen.Add(Path.GetFullPath(f))) matchedFiles.Add(f);
        }
        fileCount = matchedFiles.Count;
        var defaults = new WatchlistSourceConfig
        {
            Alias = opts.GetValueOrDefault("alias") ?? "",
            DisplayName = opts.GetValueOrDefault("display-name"),
            Description = opts.GetValueOrDefault("description"),
            ItemsSearchKey = opts.GetValueOrDefault("search-key") ?? "",
            Provider = opts.GetValueOrDefault("provider"),
            Labels = opts.TryGetValue("label", out var lbl) ? lbl.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() : []
        };
        var watchlists = ContentLoaders.LoadWatchlistsFromFiles(matchedFiles, defaults, bundle.LoadWarnings.Add);
        foreach (var wl in watchlists)
        {
            bundle.Watchlists.Add(wl);
            if (!opts.ContainsKey("json")) Console.WriteLine($"  {Path.GetRelativePath(baseDir, wl.SourcePath ?? wl.Alias)}: alias='{wl.Alias}', searchKey='{wl.ItemsSearchKey}', items={wl.Items.Count}");
        }
        if (bundle.Watchlists.Count == 0) error = $"No watchlists matched path(s): {string.Join(", ", specs)}";
        return bundle;
    }

    internal static async Task<int> RunImportWatchlistsCoreAsync(DroverBundle bundle, ISentinelClient client, string label, Dictionary<string, string> opts, int conc, int fileCount, CancellationToken ct)
    {
        var json = opts.ContainsKey("json");
        var deployOpts = new DeployOptions { DryRun = opts.ContainsKey("dry-run"), MaxConcurrency = conc, Force = opts.ContainsKey("force"), SkipValidation = opts.ContainsKey("skip-validation") };
        if (!json) Console.WriteLine($"Loaded {bundle.Watchlists.Count} watchlist(s) from {fileCount} file(s).");
        return await ExecuteImportWithClientAsync(bundle, client, label, opts, deployOpts, json, ct);
    }

    private static async Task<int> ExecuteImportWithClientAsync(DroverBundle bundle, ISentinelClient client, string label, Dictionary<string, string> opts, DeployOptions deployOpts, bool json, CancellationToken ct)
    {
        var adoMode = AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines || opts.ContainsKey("ado");
        var htmlOpts = HtmlOpts(opts, adoMode);
        var sensitiveTi = htmlOpts.RedactThreatIntel ? AzureDevOpsReporter.CollectSensitiveThreatIntelNames(bundle) : null;
        var report = new ContentValidator().ValidateBundle(bundle);
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, report, htmlOpts.RedactThreatIntel), json ? null : "JUnit validation report");
        if (!report.IsValid && !opts.ContainsKey("skip-validation"))
        {
            NoteInvalid(report, sensitiveTi);
            if (adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out, sensitiveTi);
            if (json) PrintJson(new { valid = false, errorCount = report.ErrorCount, errors = AzureDevOpsReporter.Redact(report, sensitiveTi).Issues.Where(x => x.Severity == ValidationSeverity.Error) });
            else
            {
                Console.Error.WriteLine($"Validation failed with {report.ErrorCount} error(s):");
                foreach (var i in AzureDevOpsReporter.Redact(report, sensitiveTi).Issues.Where(x => x.Severity == ValidationSeverity.Error)) Console.Error.WriteLine($"  [{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}");
            }
            return 2;
        }
        if (report.IsValid && adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(report, Console.Out, sensitiveTi);
        if (!deployOpts.DryRun && opts.ContainsKey("check-rbac") && !await CheckRbacAsync(client, !json, ct)) return 3;
        if (!deployOpts.DryRun && client.Target.IsConfigured && bundle.Watchlists.Count > 0 && !opts.ContainsKey("yes") && !opts.ContainsKey("auto-approve"))
        {
            var preview = await new BundleOrchestrator().BuildPlanAsync(bundle, client, null, includeOrphans: false, ct: ct);
            if (preview.HasDestructiveChanges)
            {
                var destructive = preview.Items.Where(i => i.Operation is PlanOperation.Delete or PlanOperation.Replace).ToList();
                if (json)
                    PrintJson(new
                    {
                        dryRun = true,
                        confirmationRequired = true,
                        deleteCount = preview.DeleteCount,
                        replaceCount = preview.ReplaceCount,
                        message = $"Destructive watchlist changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)). Defaulting to safe dry-run preview; pass --yes to confirm.",
                        destructiveItems = destructive.Select(i => new { resourceType = i.ResourceType, resourceId = i.ResourceId, displayName = i.DisplayName, operation = i.Operation.ToString(), reason = i.Reason, changes = i.Changes })
                    });
                else
                {
                    Console.Error.WriteLine($"Destructive watchlist changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)). Defaulting to safe dry-run preview (no workspace changes made):");
                    foreach (var d in destructive) Console.Error.WriteLine($"  ! [{d.ResourceType,-18}] {d.DisplayName} -- {d.Reason}");
                    Console.Error.WriteLine("Re-run with --yes to confirm replacing existing watchlists.");
                }
                if (Failure.Value is { } notes) notes.Markdown = AzureDevOpsReporter.RenderConfirmationMarkdown(preview, htmlOpts.RedactKql, sensitiveTi);
                return ExitConfirmationRequired;
            }
            if (!deployOpts.Force) deployOpts.ReviewedPlan = preview;
        }
        if (deployOpts.DryRun && !client.Target.IsConfigured) deployOpts.Force = true;
        ChangesBegin(deployOpts.DryRun);
        var summary = await new BundleOrchestrator().DeployBundleAsync(bundle, client, deployOpts, ct);
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderDeploymentReport(summary, bundle.Name, label), json ? null : "HTML deployment report");
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WriteDeploymentLoggingCommands(summary, Console.Out, summaryPath);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderDeploymentMarkdown(summary));
        PrintResults(summary.Results, json, deployOpts.DryRun);
        return summary.AllSucceeded ? 0 : 1;
    }

    private static async Task<int> RunExchangeAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(ExchangeUsage);
        var sub = args[0].ToLowerInvariant();
        var specs = new List<string>(); var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--")) specs.Add(args[idx++]);
        var optArgs = args[idx..];

        if (sub is "list-blocked" or "list")
        {
            var opts = ParseOptions(optArgs, ["json"], [.. ExOpts, "filter", "list-type"]);
            if (specs.Count > 0) return Err($"'drover exchange list-blocked' does not take names. Use --filter \"{specs[0]}\".");
            var target = BuildExchangeTarget(null, opts);
            if (!target.IsConfigured) return Err("Provide --tenant <tenant-id-or-domain> (or set EXCHANGE_TENANT_ID / AZURE_TENANT_ID).");
            using var client = CreateExchangeClient(target, opts);
            return await RunExchangeListCoreAsync(client, opts, ct);
        }

        if (sub is "unblock-domains" or "unblock")
        {
            var opts = ParseOptions(optArgs, ["dry-run", "json"], [.. ExOpts, "file", "list-type"]);
            var entries = LoadExchangeUnblockEntries(Directory.GetCurrentDirectory(), specs, opts, out var err);
            if (err is not null) return Err(err);
            var dryRun = opts.ContainsKey("dry-run");
            var target = BuildExchangeTarget(null, opts);
            if (!dryRun && !target.IsConfigured) return Err("Provide --tenant <tenant-id-or-domain> (or set EXCHANGE_TENANT_ID / AZURE_TENANT_ID), or use --dry-run.");
            using var client = target.IsConfigured ? CreateExchangeClient(target, opts) : null;
            return await RunExchangeApplyCoreAsync(entries, client, "exchange-unblock", opts, new() { DryRun = dryRun, ListType = opts.GetValueOrDefault("list-type") ?? "Sender" }, ct);
        }

        if (sub is "plan" or "block-domains" or "block" or "apply")
        {
            var isPlan = sub == "plan";
            var opts = ParseOptions(optArgs,
                ["dry-run", "yes", "auto-approve", "force", "prune", "prune-unmanaged", "offline", "skip-validation", "no-expiration", "ado", "pr-comment", "json"],
                [.. ExOpts, "domain", "list-type", "notes", "expires-days", "protect", "state", "max-changes", "junit", "html", "summary"]);
            if (!TryBuildExchangeEntries(Directory.GetCurrentDirectory(), specs, opts, out var entries, out var syncOpts, out var err))
                return Err(err!);
            syncOpts.DryRun = isPlan || opts.ContainsKey("dry-run");
            WarnWithoutState(opts);
            var target = opts.ContainsKey("offline") ? new ExchangeTenantTarget() : BuildExchangeTarget(null, opts);
            if (!syncOpts.DryRun && !target.IsConfigured)
                return Err("Exchange tenant is not configured. Provide --tenant <tenant-id-or-domain> (or set EXCHANGE_TENANT_ID / AZURE_TENANT_ID), or use --dry-run.");
            using var client = target.IsConfigured ? CreateExchangeClient(target, opts) : null;
            var label = specs.Count > 0 ? string.Join(", ", specs) : "exchange-block-domains";
            return isPlan
                ? await RunExchangePlanCoreAsync(entries, client, label, opts, syncOpts, ct)
                : await RunExchangeApplyCoreAsync(entries, client, label, opts, syncOpts, ct);
        }

        return Err($"Unknown exchange subcommand '{sub}'.\n{ExchangeUsage}");
    }

    internal static bool TryBuildExchangeEntries(string baseDir, List<string> specs, Dictionary<string, string> opts, out List<ExchangeBlockEntry> entries, out ExchangeSyncOptions syncOpts, out string? error)
    {
        entries = [];
        syncOpts = new ExchangeSyncOptions();
        error = null;

        int? expiresDays = null;
        if (opts.TryGetValue("expires-days", out var rawDays))
        {
            if (!int.TryParse(rawDays, NumberStyles.Integer, CultureInfo.InvariantCulture, out var d) || d is < 1 or > 3650) { error = "--expires-days must be an integer between 1 and 3650."; return false; }
            expiresDays = d;
        }
        int? maxChanges = null;
        if (opts.TryGetValue("max-changes", out var rawMax))
        {
            if (!int.TryParse(rawMax, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mc) || mc < 0) { error = $"Invalid --max-changes value '{rawMax}'. Expected a non-negative integer."; return false; }
            maxChanges = mc;
        }

        if (opts.TryGetValue("list-type", out var rawListType) && !rawListType.Equals("Sender", StringComparison.OrdinalIgnoreCase) && !rawListType.Equals("Url", StringComparison.OrdinalIgnoreCase))
        {
            error = $"Invalid --list-type value '{rawListType}'. Expected: Sender or Url.";
            return false;
        }
        var listType = ExchangeDomainLoader.NormalizeListType(opts.GetValueOrDefault("list-type"));
        var parseOpts = new ExchangeDomainParseOptions
        {
            ListType = listType,
            DefaultNotes = opts.GetValueOrDefault("notes") ?? "Managed by Drover",
            DefaultExpirationDays = opts.ContainsKey("no-expiration") ? null : expiresDays,
            NoExpiration = opts.ContainsKey("no-expiration") || !expiresDays.HasValue
        };

        if ((error = MissingPaths(baseDir, specs)) is not null) return false;
        var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var loaded = new List<ExchangeBlockEntry>(); var unread = new List<string>();
        foreach (var spec in specs)
        {
            var files = BundleOrchestrator.ResolveFiles(baseDir, spec, ExchangeFileExts, d => { unread.Add(d); Console.Error.WriteLine($"  warning: '{d}' was left out, because it cannot be read or links back to a folder above it."); });
            if (!opts.ContainsKey("json")) Console.WriteLine($"Path '{spec}' matched {files.Count} file(s).");
            if (files.Count == 0) { unread.Add(spec); Console.Error.WriteLine($"  warning: no domain block files matched '{spec}' (relative to '{baseDir}')."); }
            foreach (var f in files)
            {
                if (!seenFiles.Add(Path.GetFullPath(f))) continue;
                var parsed = ExchangeDomainLoader.LoadFile(f, parseOpts);
                if (parsed.Count == 0 && !ExchangeDomainLoader.IsEmptyList(File.ReadAllText(f), Path.GetExtension(f))) { unread.Add(f); Console.Error.WriteLine($"  warning: no block list entries were recognised in '{f}'."); }
                loaded.AddRange(parsed);
                if (!opts.ContainsKey("json")) Console.WriteLine($"  {Path.GetRelativePath(baseDir, f)}: {parsed.Count} entry/entries");
            }
        }
        if (opts.TryGetValue("domain", out var inlineDomains))
        {
            var lines = string.Join('\n', inlineDomains.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            loaded.AddRange(ExchangeDomainLoader.ParseContent(lines, "txt", "cli:--domain", parseOpts));
        }

        entries = ExchangeDomainLoader.Deduplicate(loaded);
        if (unread.Count > 0 && (opts.ContainsKey("prune") || opts.ContainsKey("prune-unmanaged")))
        {
            error = $"Nothing was changed, because the list is incomplete and pruning would unblock what is missing from it. Could not read: {string.Join(", ", unread)}";
            return false;
        }
        if (entries.Count == 0 && !opts.ContainsKey("prune"))
        {
            error = specs.Count == 0 ? $"Provide at least one domain block file/glob or --domain.\n{ExchangeUsage}" : $"No Exchange block entries found in: {string.Join(", ", specs)}";
            return false;
        }

        var protectedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (opts.TryGetValue("protect", out var prot))
            foreach (var p in prot.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                protectedDomains.Add(ExchangeDomainLoader.NormalizeEntry(p).NormalizedValue);

        syncOpts = new ExchangeSyncOptions
        {
            DryRun = opts.ContainsKey("dry-run"),
            Force = opts.ContainsKey("force"),
            Prune = opts.ContainsKey("prune"),
            PruneUnmanaged = opts.ContainsKey("prune-unmanaged"),
            StatePath = opts.GetValueOrDefault("state"),
            MaxChanges = maxChanges,
            ListType = listType,
            SkipValidation = opts.ContainsKey("skip-validation"),
            ProtectedDomains = protectedDomains
        };
        return true;
    }

    internal static List<ExchangeBlockEntry> LoadExchangeUnblockEntries(string baseDir, List<string> values, Dictionary<string, string> opts, out string? error)
    {
        error = null;
        if (opts.TryGetValue("list-type", out var rawListType) && !rawListType.Equals("Sender", StringComparison.OrdinalIgnoreCase) && !rawListType.Equals("Url", StringComparison.OrdinalIgnoreCase))
        {
            error = $"Invalid --list-type value '{rawListType}'. Expected: Sender or Url.";
            return [];
        }
        var listType = ExchangeDomainLoader.NormalizeListType(opts.GetValueOrDefault("list-type"));
        var parseOpts = new ExchangeDomainParseOptions { ListType = listType };
        var raw = new List<ExchangeBlockEntry>();
        if (values.Count > 0)
            raw.AddRange(ExchangeDomainLoader.ParseContent(string.Join('\n', values), "txt", "cli", parseOpts));
        if (opts.TryGetValue("file", out var fileSpec))
        {
            foreach (var spec in fileSpec.Split([',', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var files = BundleOrchestrator.ResolveFiles(baseDir, spec, ExchangeFileExts);
                if (files.Count == 0) { error = $"No files matched --file '{spec}', so nothing was unblocked."; return []; }
                foreach (var f in files) raw.AddRange(ExchangeDomainLoader.LoadFile(f, parseOpts));
            }
        }
        foreach (var e in raw) e.Remove = true;
        var deduped = ExchangeDomainLoader.Deduplicate(raw);
        if (deduped.Count == 0) error = "Provide at least one domain/email to unblock or --file <path>.";
        return deduped;
    }

    internal static async Task<int> RunExchangeListCoreAsync(IExchangeOnlineClient client, Dictionary<string, string> opts, CancellationToken ct)
    {
        if (opts.TryGetValue("list-type", out var rawListType) && !rawListType.Equals("Sender", StringComparison.OrdinalIgnoreCase) && !rawListType.Equals("Url", StringComparison.OrdinalIgnoreCase))
            return Err($"Invalid --list-type value '{rawListType}'. Expected: Sender or Url.");
        var listType = ExchangeDomainLoader.NormalizeListType(opts.GetValueOrDefault("list-type"));
        var items = await client.ListBlockedSendersAsync(listType, ct);
        if (opts.TryGetValue("filter", out var filter) && !string.IsNullOrWhiteSpace(filter))
        {
            var pat = filter.IndexOfAny(['*', '?']) < 0 ? $"*{filter}*" : filter;
            items = items.Where(i => SigmaConditionCompiler.WildcardMatch(pat, i.Value) || (!string.IsNullOrWhiteSpace(i.Notes) && SigmaConditionCompiler.WildcardMatch(pat, i.Notes))).ToList();
        }
        items = items.OrderBy(i => i.Value, StringComparer.OrdinalIgnoreCase).ToList();
        if (opts.ContainsKey("json"))
        {
            PrintJson(new { tenant = client.Target.ResolvedTenantSegment, listType, count = items.Count, items });
            return 0;
        }
        foreach (var i in items)
            Console.WriteLine($"  {i.ListType,-7} {i.Value,-40} {(i.ExpirationDate.HasValue ? i.ExpirationDate.Value.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) : "Never     ")}  {i.Notes ?? ""}");
        Console.WriteLine($"{items.Count} blocked {listType} entry/entries in Exchange tenant '{client.Target.ResolvedTenantSegment}'.");
        return 0;
    }

    internal static async Task<int> RunExchangePlanCoreAsync(List<ExchangeBlockEntry> entries, IExchangeOnlineClient? client, string label, Dictionary<string, string> opts, ExchangeSyncOptions syncOpts, CancellationToken ct)
    {
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        var adoMode = adoEnv.IsAzurePipelines || opts.ContainsKey("ado");
        var json = opts.ContainsKey("json");
        var state = !string.IsNullOrWhiteSpace(syncOpts.StatePath) ? ReconciliationEngine.LoadState(syncOpts.StatePath) : null;
        var plan = await ExchangeBlockService.BuildPlanAsync(entries, client, state, syncOpts, ct);
        var bundle = new DroverBundle { Name = "exchange-block-domains", ExchangeBlockedDomains = [.. entries] };

        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, plan.Validation), json ? null : "JUnit validation report");
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderPlanReport(bundle, plan, label, HtmlOpts(opts, adoMode)), json ? null : "HTML plan report");
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WritePlanLoggingCommands(plan, Console.Out, summaryPath);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderPlanMarkdown(plan));
        WarnWithoutPullRequestToken(adoEnv, opts);

        if (json)
        {
            PrintJson(new
            {
                offline = plan.OfflineMode, target = plan.WorkspaceName, valid = plan.Validation.IsValid,
                create = plan.CreateCount, update = plan.UpdateCount, delete = plan.DeleteCount, unchanged = plan.UnchangedCount,
                items = plan.Items.Select(i => new { resourceType = i.ResourceType, resourceId = i.ResourceId, displayName = i.DisplayName, operation = i.Operation.ToString(), reason = i.Reason, sourcePath = i.SourcePath }),
                issues = plan.Validation.Issues.Select(i => new { severity = i.Severity.ToString(), code = i.Code, resourceType = i.ResourceType, resourceName = i.ResourceName, message = i.Message, sourcePath = i.SourcePath })
            });
        }
        else
        {
            Console.WriteLine($"Drover Exchange Plan ({(plan.OfflineMode ? "OFFLINE" : plan.WorkspaceName)})");
            foreach (var item in plan.Items)
                Console.WriteLine($"  {(item.Operation switch { PlanOperation.Create => "+", PlanOperation.Update => "~", PlanOperation.Delete => "-", PlanOperation.Unchanged => "=", _ => "." })} [{item.ResourceType,-19}] {item.DisplayName} -- {item.Reason}");
            foreach (var issue in plan.Validation.Issues)
                Console.WriteLine($"  [{issue.Severity}] {issue.Code} ({issue.ResourceType}/{issue.ResourceName}): {issue.Message}");
            Console.WriteLine($"Summary: +{plan.CreateCount} block, ~{plan.UpdateCount} update, -{plan.DeleteCount} unblock, ={plan.UnchangedCount} unchanged | Validation: {plan.Validation.ErrorCount} error(s), {plan.Validation.WarningCount} warning(s)");
        }
        return await PostPullRequestCommentAsync(adoEnv, () => AzureDevOpsReporter.RenderPlanMarkdown(plan), opts, plan.Validation.IsValid ? 0 : 2, true, ct);
    }

    internal static async Task<int> RunExchangeApplyCoreAsync(List<ExchangeBlockEntry> entries, IExchangeOnlineClient? client, string label, Dictionary<string, string> opts, ExchangeSyncOptions syncOpts, CancellationToken ct)
    {
        var adoMode = AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines || opts.ContainsKey("ado");
        var json = opts.ContainsKey("json");
        var bundle = new DroverBundle { Name = "exchange-block-domains", ExchangeBlockedDomains = [.. entries] };
        var validator = new ContentValidator();
        var validation = new ValidationReport();
        foreach (var e in entries) validator.ValidateExchangeBlockEntry(e, validation, syncOpts.ProtectedDomains);

        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, AzureDevOpsReporter.BuildJUnitXml(bundle, validation), json ? null : "JUnit validation report");
        if (opts.ContainsKey("skip-validation")) syncOpts.SkipValidation = true;
        if (!validation.IsValid && !syncOpts.SkipValidation)
        {
            NoteInvalid(validation, null);
            if (adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(validation, Console.Out);
            if (json) PrintJson(new { valid = false, errorCount = validation.ErrorCount, errors = validation.Issues.Where(i => i.Severity == ValidationSeverity.Error) });
            else
            {
                Console.Error.WriteLine($"Validation failed with {validation.ErrorCount} error(s):");
                foreach (var i in validation.Issues.Where(x => x.Severity == ValidationSeverity.Error)) Console.Error.WriteLine($"  [{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}");
            }
            return 2;
        }
        if (validation.IsValid && adoMode && !json) AzureDevOpsReporter.WriteValidationLoggingCommands(validation, Console.Out);

        if (!syncOpts.DryRun && syncOpts.Prune && syncOpts.PruneUnmanaged && !opts.ContainsKey("yes") && !opts.ContainsKey("auto-approve") && client is not null)
        {
            var state = !string.IsNullOrWhiteSpace(syncOpts.StatePath) ? ReconciliationEngine.LoadState(syncOpts.StatePath) : null;
            var preview = await ExchangeBlockService.BuildPlanAsync(entries, client, state, syncOpts, ct);
            if (preview.DeleteCount > 0)
            {
                var removals = preview.Items.Where(i => i.Operation == PlanOperation.Delete).ToList();
                if (json)
                {
                    PrintJson(new
                    {
                        dryRun = true,
                        confirmationRequired = true,
                        deleteCount = preview.DeleteCount,
                        message = $"Destructive --prune-unmanaged would remove {preview.DeleteCount} Exchange block entry/entries. Defaulting to safe dry-run preview; pass --yes to confirm.",
                        destructiveItems = removals.Select(i => new { resourceType = i.ResourceType, displayName = i.DisplayName, operation = i.Operation.ToString(), reason = i.Reason })
                    });
                }
                else
                {
                    Console.Error.WriteLine($"Destructive --prune-unmanaged would remove {preview.DeleteCount} Exchange block entry/entries. Defaulting to safe dry-run preview (no tenant changes made):");
                    foreach (var r in removals) Console.Error.WriteLine($"  - [{r.ResourceType,-19}] {r.DisplayName} -- {r.Reason}");
                    Console.Error.WriteLine("Re-run with --yes to confirm removal of unmanaged Exchange entries.");
                }
                if (Failure.Value is { } notes) notes.Markdown = AzureDevOpsReporter.RenderConfirmationMarkdown(preview);
                return ExitConfirmationRequired;
            }
        }

        ChangesBegin(syncOpts.DryRun);
        var summary = await ExchangeBlockService.ApplyAsync(entries, client, syncOpts, ct);
        if (opts.TryGetValue("html", out var hp)) WriteFile(hp, HtmlReportRenderer.RenderDeploymentReport(summary, bundle.Name, label), json ? null : "HTML deployment report");
        var summaryPath = opts.GetValueOrDefault("summary");
        if (adoMode && !json) AzureDevOpsReporter.WriteDeploymentLoggingCommands(summary, Console.Out, summaryPath);
        else if (!string.IsNullOrWhiteSpace(summaryPath)) WriteFile(summaryPath, AzureDevOpsReporter.RenderDeploymentMarkdown(summary));
        PrintResults(summary.Results, json, syncOpts.DryRun);
        return await PostPullRequestCommentAsync(AzureDevOpsEnvironment.FromEnvironmentVariables(), () => AzureDevOpsReporter.RenderDeploymentMarkdown(summary), opts, summary.AllSucceeded ? 0 : 1, syncOpts.DryRun, ct);
    }

    private static ExchangeTenantTarget BuildExchangeTarget(ManifestExchangeConfig? cfg, Dictionary<string, string> opts) => new()
    {
        TenantId = FirstNonEmpty(opts.GetValueOrDefault("tenant"), Environment.GetEnvironmentVariable("EXCHANGE_TENANT_ID"), Environment.GetEnvironmentVariable("AZURE_TENANT_ID"), cfg?.TenantId) ?? "",
        Organization = FirstNonEmpty(opts.GetValueOrDefault("organization"), Environment.GetEnvironmentVariable("EXCHANGE_ORGANIZATION"), cfg?.Organization),
        Cloud = FirstNonEmpty(opts.GetValueOrDefault("cloud"), Environment.GetEnvironmentVariable("EXCHANGE_CLOUD"), cfg?.Cloud)
    };

    private static ExchangeOnlineRestClient CreateExchangeClient(ExchangeTenantTarget target, Dictionary<string, string> opts)
    {
        var token = opts.GetValueOrDefault("token") ?? Environment.GetEnvironmentVariable("EXCHANGE_ACCESS_TOKEN");
        IAccessTokenProvider provider = !string.IsNullOrWhiteSpace(token)
            ? new StaticAccessTokenProvider(token)
            : new AzureIdentityTokenProvider(
                authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(target.Cloud),
                tenantId: string.IsNullOrWhiteSpace(target.TenantId) ? null : target.TenantId);
        return new ExchangeOnlineRestClient(target, provider);
    }
}
