using System.Globalization;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.Cli;

/// <summary>Operational commands: backup / restore / migrate, drift, rule health, bulk set, template upgrade, coverage, Defender-portal lint.</summary>
public static partial class Program
{
    internal const string DroverVersion = "0.4.0";
    internal const int ExitDrift = 5;
    internal const int ExitConfirmationRequired = 6;

    // ---------------- backup ----------------
    private const string BackupUsage = """
        Usage:
          drover backup create  (--out <file.zip> | --storage-account <name> --container <name> [--prefix <path>]) [--keep <N>] [--tenant <id>] [--graph-token <jwt>] [--dry-run] [--json]
          drover backup list    --storage-account <name> --container <name> [--prefix <path>] [--json]
          drover backup verify  <file.zip | https://<acct>.blob.core.windows.net/<container>/<blob>.zip>
          (workspace: --subscription --rg --workspace or SENTINEL_* env vars; Defender XDR: --tenant / DEFENDER_TENANT_ID / GRAPH_ACCESS_TOKEN; storage auth: Entra ID via the same login, role Storage Blob Data Contributor)
        """;

    private static async Task<int> RunBackupAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(BackupUsage);
        var sub = args[0].ToLowerInvariant();
        var positional = args.Length > 1 && !args[1].StartsWith("--") ? args[1] : null;
        var opts = ParseOptions(args[(positional is null ? 1 : 2)..], ["json", "dry-run"], [.. WsOpts, .. DefenderOpts, "out", "storage-account", "container", "prefix", "keep", "blob-endpoint"]);
        var json = opts.ContainsKey("json");
        if (FindIgnoredOption("backup", sub, opts) is { } ignored) return Err(ignored);
        if (sub is "create" or "list" && positional is not null) return Err($"'drover backup {sub}' does not take '{positional}'.{(sub == "create" ? " Use --out <file.zip>." : "")}");
        switch (sub)
        {
            case "create":
            {
                var target = BuildTarget(null, opts);
                var defenderTarget = BuildDefenderTarget(null, opts, allowAzureTenantFallback: false);
                if (!target.IsConfigured && !defenderTarget.IsConfigured)
                    return Err("Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars), and/or --tenant / DEFENDER_TENANT_ID / GRAPH_ACCESS_TOKEN for Defender XDR.");
                int? keepCount = null;
                if (opts.TryGetValue("keep", out var keepRaw))
                {
                    if (!int.TryParse(keepRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedKeep) || parsedKeep < 1)
                        return Err("--keep must be a positive integer.");
                    keepCount = parsedKeep;
                }
                var store = CreateBlobStore(opts, target, out var storeErr);
                if (storeErr is not null) return Err(storeErr);
                using var storeLease = store as IDisposable;
                if (store is null && !opts.ContainsKey("out")) return Err($"Provide --out <file.zip> or --storage-account/--container.\n{BackupUsage}");
                if (store is null && keepCount is not null) return Err("--keep removes older backups from blob storage, so it needs --storage-account and --container.");
                using var client = target.IsConfigured ? CreateClient(target, opts) : null;
                using var defenderClient = defenderTarget.IsConfigured ? CreateDefenderClient(defenderTarget, opts) : null;
                var label = target.IsConfigured ? target.WorkspaceName : defenderTarget.DisplayTarget;
                if (!json) Console.WriteLine($"Backing up '{label}'...");
                var dryRun = opts.ContainsKey("dry-run");
                var (zip, manifest) = await BackupService.CreateAsync(client, DroverVersion, json ? null : Console.WriteLine, ct, defenderClient);
                var written = new List<string>(); List<string> pruned = [];
                if (!BackupService.HasAnyRestorableRead(manifest) && BackupService.MissingContent(manifest).Count > 0)
                {
                    if (json) PrintJson(new { dryRun, workspace = label, failed = true, sizeBytes = 0, counts = manifest.Counts, warnings = manifest.Warnings, written, pruned });
                    else
                    {
                        foreach (var w in manifest.Warnings) Warn($"backup of '{label}': {w}", opts);
                        Console.Error.WriteLine($"Error: Backup of '{label}' could not read any restorable collection, so no backup file was written.");
                    }
                    return 1;
                }
                if (opts.TryGetValue("out", out var outPath))
                {
                    if (!dryRun) WriteBytes(outPath, zip);
                    written.Add(Path.GetFullPath(outPath));
                }
                if (store is not null)
                {
                    var blobPrefix = target.IsConfigured
                        ? BackupService.BlobPrefix(target, opts.GetValueOrDefault("prefix"))
                        : BackupService.BlobPrefixForDefender(await defenderClient!.ResolveTenantKeyAsync(ct), opts.GetValueOrDefault("prefix"));
                    var name = BackupService.BlobNameForPrefix(blobPrefix, manifest.CreatedAt);
                    if (!dryRun) await store.UploadAsync(name, zip, "application/zip", ct);
                    written.Add(store.Describe(name));
                    // An incomplete backup must not push out complete ones
                    if (keepCount is not null && BackupService.MissingContent(manifest).Count > 0)
                        manifest.Warnings.Add("Older backups were kept: this one is incomplete, so --keep was not applied.");
                    else if (keepCount is { } keep)
                        pruned = await BackupService.PruneAsync(store, blobPrefix, keep, dryRun, ct);
                }
                if (json) PrintJson(new { dryRun, workspace = label, sizeBytes = zip.Length, sha256 = BackupService.Sha256(zip), counts = manifest.Counts, warnings = manifest.Warnings, written, pruned });
                else
                {
                    foreach (var w in manifest.Warnings) Warn($"backup of '{label}': {w}", opts);
                    foreach (var w in written) Console.WriteLine($"{(dryRun ? "Would write" : "Wrote")} backup ({zip.Length:N0} bytes, {manifest.Files.Count} files) -> {w}");
                    foreach (var p in pruned) Console.WriteLine($"  {(dryRun ? "would prune" : "pruned")} old backup {p}");
                }
                return 0;
            }
            case "list":
            {
                var target = BuildTarget(null, opts);
                var store = CreateBlobStore(opts, target, out var storeErr);
                if (storeErr is not null) return Err(storeErr);
                using var storeLease = store as IDisposable;
                if (store is null) return Err("'drover backup list' needs --storage-account and --container.");
                var prefix = target.IsConfigured ? BackupService.BlobPrefix(target, opts.GetValueOrDefault("prefix")) : (opts.GetValueOrDefault("prefix") ?? "");
                var items = (await store.ListAsync(prefix, ct)).Where(b => b.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)).OrderByDescending(b => b.Name, StringComparer.Ordinal).ToList();
                if (json) { PrintJson(items.Select(i => new { name = i.Name, sizeBytes = i.Size, lastModified = i.LastModified })); return 0; }
                foreach (var i in items) Console.WriteLine($"  {(i.LastModified.HasValue ? i.LastModified.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "                ")}  {i.Size,12:N0}  {i.Name}");
                Console.WriteLine($"{items.Count} backup(s) under '{prefix}'.");
                return 0;
            }
            case "verify":
            {
                if (positional is null) return Err("'drover backup verify' needs a file path or blob URL.");
                var (zip, err) = await ReadBackupAsync(positional, opts, ct);
                if (err is not null) return Err(err);
                try
                {
                    var (m, _) = BackupService.Open(zip!);
                    if (json) PrintJson(new { valid = true, m.WorkspaceName, m.CreatedAt, m.DroverVersion, m.Counts, files = m.Files.Count, m.Warnings });
                    else { Console.WriteLine($"VALID backup of '{m.WorkspaceName}' taken {m.CreatedAt.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture)} by drover {m.DroverVersion}: {m.Files.Count} files, all SHA-256 hashes match."); foreach (var (k, v) in m.Counts) Console.WriteLine($"  {k,-16} {v}"); foreach (var w in m.Warnings ?? []) Console.Error.WriteLine($"  warning: {w}"); }
                    return 0;
                }
                catch (InvalidDataException ex)
                {
                    if (json) { PrintJson(new { valid = false, error = ex.Message, exitCode = 2 }); return 2; }
                    return Err($"INVALID: {ex.Message}", 2);
                }
            }
            default: return Err($"Unknown backup subcommand '{sub}'.\n{BackupUsage}");
        }
    }

    // ---------------- restore / migrate ----------------
    private const string RestoreUsage = """
        Usage:
          drover restore <file.zip | blob-url> [--kinds alertRules,automationRules,defenderDetections,...] [--overwrite] [--disable-rules] [--rewrite old=new]... [--tenant <id>] [--graph-token <jwt>] [--dry-run] [--json]
          drover migrate --to-subscription <id> --to-rg <rg> --to-workspace <ws> [--kinds ...] [--overwrite] [--disable-rules] [--rewrite old=new] [--dry-run] [--json]
                         (source workspace: --subscription --rg --workspace / SENTINEL_* env vars; migrate takes a backup of the source first)
          Kinds: contentPackages, savedSearches, watchlists, alertRules, automationRules, workbooks, defenderDetections (default: all six Sentinel kinds, plus defenderDetections when present in the backup).
          Existing resources are skipped unless --overwrite. Nothing is deleted.
        """;

    private static async Task<int> RunRestoreAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || args[0].StartsWith("--")) return Err(RestoreUsage);
        var opts = ParseOptionsMulti(args[1..], ["json", "dry-run", "overwrite", "disable-rules"], [.. WsOpts, .. DefenderOpts, "kinds", "rewrite", "storage-account", "blob-endpoint"], out var rewrites);
        var target = BuildTarget(null, opts);
        var defenderTarget = BuildDefenderTarget(null, opts, allowAzureTenantFallback: false);
        if (!target.IsConfigured && !defenderTarget.IsConfigured)
            return Err("Provide the TARGET workspace with --subscription, --rg, and --workspace (or SENTINEL_* env vars), and/or --tenant / DEFENDER_TENANT_ID / GRAPH_ACCESS_TOKEN for Defender XDR.");
        var (zip, err) = await ReadBackupAsync(args[0], opts, ct);
        if (err is not null) return Err(err);
        using var client = target.IsConfigured ? CreateClient(target, opts) : null;
        using var defenderClient = defenderTarget.IsConfigured ? CreateDefenderClient(defenderTarget, opts) : null;
        return await RestoreCoreAsync(client, zip!, opts, rewrites, ct, defenderClient);
    }

    private static async Task<int> RunMigrateAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseOptionsMulti(args, ["json", "dry-run", "overwrite", "disable-rules"], [.. WsOpts, "kinds", "rewrite", "to-subscription", "to-rg", "to-workspace", "to-location", "to-cloud", "out"], out var rewrites);
        var source = BuildTarget(null, opts); if (!source.IsConfigured) return Err($"Provide the SOURCE workspace.\n{RestoreUsage}");
        var dest = new SentinelWorkspaceTarget
        {
            SubscriptionId = opts.GetValueOrDefault("to-subscription") ?? source.SubscriptionId,
            ResourceGroupName = opts.GetValueOrDefault("to-rg") ?? source.ResourceGroupName,
            WorkspaceName = opts.GetValueOrDefault("to-workspace") ?? "",
            Location = opts.GetValueOrDefault("to-location"),
            ManagementEndpoint = opts.TryGetValue("to-cloud", out var tc) ? SentinelWorkspaceTarget.ResolveManagementEndpoint(tc) : source.ManagementEndpoint
        };
        if (!dest.IsConfigured) return Err($"Provide --to-workspace (and --to-subscription / --to-rg when they differ).\n{RestoreUsage}");
        if (string.Equals(ReconciliationEngine.BuildWorkspaceKey(source), ReconciliationEngine.BuildWorkspaceKey(dest), StringComparison.Ordinal)) return Err("Source and target workspace are the same.");
        if (opts.TryGetValue("kinds", out var migrateKinds))
        {
            var parsedKinds = migrateKinds.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parsedKinds.Any(k => k.Equals(RawResourceKinds.DefenderDetections, StringComparison.OrdinalIgnoreCase)))
                return Err("'drover migrate' copies Sentinel workspaces only; use 'drover backup create' and 'drover restore' to copy Defender XDR custom detections.");
        }
        using var src = CreateClient(source, opts);
        var (zip, _) = await BackupService.CreateAsync(src, DroverVersion, null, ct);
        if (!opts.ContainsKey("dry-run") || opts.ContainsKey("out"))
        {
            var snapshot = opts.GetValueOrDefault("out") ?? Path.Combine("drover-backups", $"migrate-{SafeName(source.WorkspaceName)}-{DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture)}.zip");
            WriteBytes(snapshot, zip);
            if (!opts.ContainsKey("json")) Console.WriteLine($"Source snapshot -> {Path.GetFullPath(snapshot)}");
        }
        using var dst = CreateClient(dest, opts);
        return await RestoreCoreAsync(dst, zip, opts, rewrites, ct);
    }

    internal static async Task<int> RestoreCoreAsync(ISentinelClient? client, byte[] zip, Dictionary<string, string> opts, List<string> rewrites, CancellationToken ct, IDefenderClient? defenderClient = null)
    {
        var ro = new RestoreOptions { DryRun = opts.ContainsKey("dry-run"), Overwrite = opts.ContainsKey("overwrite"), DisableRules = opts.ContainsKey("disable-rules") };
        if (opts.TryGetValue("kinds", out var kinds))
        {
            ro.Kinds = kinds.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var bad = ro.Kinds.Where(k => !RawResourceKinds.AllWithDefender.Contains(k, StringComparer.OrdinalIgnoreCase)).ToList();
            if (bad.Count > 0) return Err($"Unknown --kinds value(s): {string.Join(", ", bad)}. Valid: {string.Join(", ", RawResourceKinds.AllWithDefender)}.");
        }
        foreach (var rw in rewrites)
        {
            var eq = rw.IndexOf('='); if (eq <= 0) return Err($"--rewrite expects old=new, got '{rw}'.");
            ro.Rewrites.Add(new(rw[..eq], rw[(eq + 1)..]));
        }
        List<ItemDeploymentResult> results;
        try { results = await BackupService.RestoreAsync(zip, client, ro, opts.ContainsKey("json") ? null : Console.WriteLine, ct, defenderClient); }
        catch (InvalidDataException ex) { return Err($"Backup rejected: {ex.Message}", 2); }
        PrintResults(results, opts.ContainsKey("json"), ro.DryRun);
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private static async Task<(byte[]? Zip, string? Error)> ReadBackupAsync(string source, Dictionary<string, string> opts, CancellationToken ct)
    {
        if (source.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            return (null, $"Refusing insecure backup URL '{source}' (HTTPS required).");
        if (source.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            var (container, blob) = AzureBlobStore.ParseBlobUrl(source);
            var storageEndpoint = container.Host.Contains("usgov", StringComparison.OrdinalIgnoreCase) ? "https://management.usgovcloudapi.net"
                : container.Host.Contains("chinacloud", StringComparison.OrdinalIgnoreCase) ? "https://management.chinacloudapi.cn"
                : "https://management.azure.com";
            using var store = new AzureBlobStore(container, CreateTokenProvider(opts, new SentinelWorkspaceTarget { ManagementEndpoint = storageEndpoint }, forStorage: true));
            return (await store.DownloadAsync(blob, ct), null);
        }
        return File.Exists(source) ? (await File.ReadAllBytesAsync(source, ct), null) : (null, $"Backup file not found: {source}");
    }

    private static IBlobStore? CreateBlobStore(Dictionary<string, string> opts, SentinelWorkspaceTarget target, out string? error)
    {
        error = null;
        var account = opts.GetValueOrDefault("blob-endpoint") ?? opts.GetValueOrDefault("storage-account") ?? Environment.GetEnvironmentVariable("DROVER_BACKUP_STORAGE_ACCOUNT");
        var container = opts.GetValueOrDefault("container") ?? Environment.GetEnvironmentVariable("DROVER_BACKUP_CONTAINER");
        if (string.IsNullOrWhiteSpace(account) && string.IsNullOrWhiteSpace(container)) return null;
        if (string.IsNullOrWhiteSpace(account) || string.IsNullOrWhiteSpace(container)) { error = "--storage-account and --container must be given together."; return null; }
        try { return new AzureBlobStore(AzureBlobStore.BuildContainerUri(account, container, target.ManagementEndpoint), CreateTokenProvider(opts, target, forStorage: true)); }
        catch (ArgumentException ex) { error = ex.Message; return null; }
    }

    // ---------------- drift ----------------
    private static async Task<int> RunDriftAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || args[0].StartsWith("--")) return Err("Usage: drover drift <drover.yaml> [--diff] [--redact-kql] [--unmanaged] [--absorb] [--attribute] [--fail-on-unmanaged] [--tenant <id>] [--graph-token <jwt>] [--json] [--junit <file>] [--summary <file.md>] [--ado]\n  Exit 0 = no drift, 5 = drift found, 1 = error.");
        var opts = ParseOptions(args[1..], ["json", "diff", "redact-kql", "unmanaged", "absorb", "attribute", "fail-on-unmanaged", "ado"], [.. WsOpts, .. DefenderOpts, "junit", "summary"]);
        var orch = new BundleOrchestrator(); var manifest = orch.LoadManifest(args[0]);
        var target = BuildTarget(manifest.Workspace, opts);
        var bundle = orch.LoadBundleFor(manifest, Path.GetDirectoryName(Path.GetFullPath(args[0])) ?? Directory.GetCurrentDirectory(), target.IsConfigured ? target : null, out var note);
        var hasSentinel = bundle.AnalyticRules.Count > 0 || bundle.HuntingQueries.Count > 0 || bundle.Parsers.Count > 0 || bundle.Watchlists.Count > 0 || bundle.AutomationRules.Count > 0 || bundle.Workbooks.Count > 0 || bundle.ContentHubSolutions.Count > 0;
        var hasDefender = bundle.DefenderDetections.Count > 0 || manifest.Defender is not null;
        var defenderTarget = BuildDefenderTarget(manifest.Defender, opts, allowAzureTenantFallback: hasDefender);
        if (!target.IsConfigured && (hasSentinel || !defenderTarget.IsConfigured))
            return Err("Provide --subscription, --rg, and --workspace (or workspace in drover.yaml).");
        if (hasDefender && !defenderTarget.IsConfigured)
            return Err("Bundle includes Defender XDR custom detections, but no Defender tenant is configured. Provide --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID (or --graph-token / GRAPH_ACCESS_TOKEN).");
        if (note is not null) Console.Error.WriteLine($"  note: {note}");
        using var client = target.IsConfigured ? CreateClient(target, opts) : null;
        using var defenderClient = defenderTarget.IsConfigured && (hasDefender || !target.IsConfigured || opts.ContainsKey("unmanaged") || opts.ContainsKey("fail-on-unmanaged")) ? CreateDefenderClient(defenderTarget, opts) : null;
        return await DriftCoreAsync(client, bundle, opts, ct, defenderClient: defenderClient);
    }

    internal static async Task<int> DriftCoreAsync(ISentinelClient? client, DroverBundle bundle, Dictionary<string, string> opts, CancellationToken ct, TextWriter? stdout = null, IDefenderClient? defenderClient = null)
    {
        var outWriter = stdout ?? Console.Out;
        var adoMode = opts.ContainsKey("ado") || Core.AzureDevOps.AzureDevOpsEnvironment.FromEnvironmentVariables().IsAzurePipelines;
        var report = await DriftService.DetectAsync(bundle, client, new() { IncludeUnmanaged = opts.ContainsKey("unmanaged") || opts.ContainsKey("fail-on-unmanaged"), Absorb = opts.ContainsKey("absorb"), Attribute = opts.ContainsKey("attribute") }, ct, defenderClient);
        var json = opts.ContainsKey("json");
        var showDiff = opts.ContainsKey("diff");
        var redactKql = HtmlOpts(opts, adoMode).RedactKql;
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, DriftService.BuildJUnitXml(report), json ? null : "JUnit drift report");
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, DriftService.RenderMarkdown(report, redactKql), json ? null : "drift summary");
        if (json) PrintJson(new { workspace = report.WorkspaceName, drift = report.DriftCount, unmanaged = report.UnmanagedCount, inSync = report.InSyncCount, items = redactKql ? report.Items.Select(i => i with { Changes = RedactChanges(i.Changes, true) }).ToList() : report.Items, warnings = report.Warnings });
        else
        {
            foreach (var i in report.Items.OrderBy(i => i.Kind))
            {
                outWriter.WriteLine($"  {i.Kind switch { DriftKind.Modified => "~", DriftKind.Missing => "-", DriftKind.Replaced => "!", DriftKind.Unmanaged => "?", _ => "^" }} [{i.ResourceType,-18}] {i.DisplayName} -- {i.Detail}{(i.AbsorbedTo is null ? "" : $" [absorbed -> {i.AbsorbedTo}]")}");
                if ((showDiff || i.Kind == DriftKind.Replaced) && i.Changes is { Count: > 0 })
                    foreach (var line in ReconciliationEngine.FormatFieldDiffLines(i.Changes, redactKql: redactKql)) outWriter.WriteLine(line);
            }
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            outWriter.WriteLine($"Drift: {report.DriftCount} drifted, {report.UnmanagedCount} unmanaged, {report.InSyncCount} in sync ({report.WorkspaceName}).");
        }
        if (!json && adoMode)
            foreach (var i in report.Items.Where(i => i.Kind is DriftKind.Modified or DriftKind.Missing or DriftKind.Replaced))
                Core.AzureDevOps.PipelineOutput.WriteCommand(outWriter, $"##vso[task.logissue type=warning]{Core.AzureDevOps.AzureDevOpsReporter.EscapeVsoData($"Drift ({i.Kind}) {i.ResourceType}/{i.DisplayName}: {i.Detail}")}");
        var drifted = report.DriftCount > 0 || (opts.ContainsKey("fail-on-unmanaged") && report.UnmanagedCount > 0);
        return drifted ? ExitDrift : 0;
    }

    // ---------------- rules health / set ----------------
    internal static async Task<int> RunRulesHealthAsync(ISentinelClient client, Dictionary<string, string> opts, CancellationToken ct)
    {
        var o = new RuleHealthOptions { CheckDataDependencies = !opts.ContainsKey("no-deps") };
        if (opts.TryGetValue("days", out var d)) { if (!int.TryParse(d, NumberStyles.Integer, CultureInfo.InvariantCulture, out var days) || days is < 1 or > 365) return Err("--days must be 1-365."); o.LookbackDays = days; }
        if (opts.TryGetValue("flag", out var wanted) && !RuleHealthService.AllFlags.Contains(wanted, StringComparer.OrdinalIgnoreCase)) return Err($"Unknown --flag '{wanted}'. Expected one of: {string.Join(", ", RuleHealthService.AllFlags)}.");
        var report = await RuleHealthService.BuildAsync(client, o, ct);
        var rows = report.Rules.AsEnumerable();
        if (opts.TryGetValue("flag", out var flag)) rows = rows.Where(r => r.Flags.Contains(flag, StringComparer.OrdinalIgnoreCase));
        else if (!opts.ContainsKey("all")) rows = rows.Where(r => r.Flags.Count > 0);
        var list = rows.ToList();
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("csv", out var csv)) WriteFile(csv, HealthCsv(report.Rules), json ? null : "rule health CSV");
        if (json) { PrintJson(new { report.WorkspaceName, report.LookbackDays, flagCounts = report.FlagCounts, warnings = report.Warnings, rules = list }); return 0; }
        foreach (var r in list)
            Console.WriteLine($"  {(r.Enabled ? "ON " : "off")} {Trunc(r.DisplayName, 60),-60} alerts={r.Alerts,-5} fails={r.Failures,-4} fp={(r.FalsePositiveRate is { } fp ? $"{fp:P0}" : "-"),-5} {string.Join(",", r.Flags)}{(r.TablesWithoutData.Count > 0 ? $" (no data: {string.Join(",", r.TablesWithoutData)})" : "")}{(r.MissingTables.Count + r.MissingFunctions.Count + r.MissingWatchlists.Count > 0 ? $" (missing: {string.Join(",", r.MissingTables.Concat(r.MissingFunctions).Concat(r.MissingWatchlists))})" : "")}");
        foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
        Console.WriteLine($"{list.Count} of {report.Rules.Count} rule(s) shown, last {report.LookbackDays}d. Flags: {(report.FlagCounts.Count == 0 ? "none" : string.Join(", ", report.FlagCounts.Select(kv => $"{kv.Key}={kv.Value}")))}");
        return 0;
    }

    private static string HealthCsv(List<RuleHealthEntry> rows)
    {
        static string Q(string? s) => s is null ? "" : s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
        var sb = new System.Text.StringBuilder("ruleId,displayName,kind,enabled,severity,runs,failures,alerts,lastAlert,closedIncidents,truePositives,falsePositives,falsePositiveRate,flags,tablesWithoutData,missing\n");
        foreach (var r in rows)
            sb.AppendLine(string.Join(',', Q(r.RuleId), Q(r.DisplayName), Q(r.Kind), r.Enabled, Q(r.Severity), r.Runs, r.Failures, r.Alerts, Q(r.LastAlert?.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture)), r.ClosedIncidents, r.TruePositives, r.FalsePositives, r.FalsePositiveRate?.ToString(CultureInfo.InvariantCulture) ?? "", Q(string.Join(';', r.Flags)), Q(string.Join(';', r.TablesWithoutData)), Q(string.Join(';', r.MissingTables.Concat(r.MissingFunctions).Concat(r.MissingWatchlists)))));
        return sb.ToString();
    }

    internal static RuleFilter BuildRuleFilter(Dictionary<string, string> opts, out string? error)
    {
        error = null;
        var f = new RuleFilter { Severity = opts.GetValueOrDefault("where-severity"), Kind = opts.GetValueOrDefault("where-kind"), Tactic = opts.GetValueOrDefault("where-tactic"), Technique = opts.GetValueOrDefault("where-technique"), Source = opts.GetValueOrDefault("where-source"), QueryContains = opts.GetValueOrDefault("where-query") };
        if (opts.ContainsKey("enabled-only") && opts.ContainsKey("disabled-only")) error = "Specify either --enabled-only or --disabled-only, not both.";
        else if (opts.ContainsKey("enabled-only")) f.Enabled = true; else if (opts.ContainsKey("disabled-only")) f.Enabled = false;
        // A misspelt value would match nothing, which looks the same as having nothing to do
        if (error is null) error = f.InvalidValue();
        if (error is null && f.Source is not null && !f.Source.Equals("contenthub", StringComparison.OrdinalIgnoreCase) && !f.Source.Equals("custom", StringComparison.OrdinalIgnoreCase))
            error = "--where-source must be 'contenthub' or 'custom'.";
        return f;
    }

    internal static RuleEdit BuildRuleEdit(Dictionary<string, string> opts, out string? error)
    {
        error = null; var e = new RuleEdit();
        if (opts.TryGetValue("severity", out var s))
        {
            var canonical = s.Trim().ToLowerInvariant() switch { "high" => "High", "medium" => "Medium", "low" => "Low", "informational" => "Informational", _ => null };
            if (canonical is null) { error = "--severity must be High, Medium, Low or Informational."; return e; }
            e.Severity = canonical;
        }
        foreach (var (k, apply) in new (string, Action<string>)[] { ("frequency", v => e.QueryFrequency = v), ("period", v => e.QueryPeriod = v), ("suppression-duration", v => e.SuppressionDuration = v) })
            if (opts.TryGetValue(k, out var v))
            {
                var norm = ContentLoaders.NormalizeDuration(v, v);
                if (!ContentValidator.TryParseIsoDuration(norm, out _)) { error = $"--{k} must be an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."; return e; }
                apply(norm.ToUpperInvariant());
            }
        if (opts.TryGetValue("suppression", out var sup))
        {
            var supNorm = sup.Trim().ToLowerInvariant();
            if (supNorm is "on" or "true") e.SuppressionEnabled = true;
            else if (supNorm is "off" or "false") e.SuppressionEnabled = false;
            else { error = "--suppression must be on or off."; return e; }
        }
        if (opts.TryGetValue("create-incident", out var ci)) { if (!bool.TryParse(ci, out var b)) { error = "--create-incident must be true or false."; return e; } e.CreateIncident = b; }
        if (opts.TryGetValue("add-tactic", out var at)) e.AddTactics = [.. at.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
        if (opts.TryGetValue("remove-tactic", out var rt)) e.RemoveTactics = [.. rt.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
        foreach (var t in e.AddTactics) if (!ContentValidator.IsValidTactic(t)) { error = $"Unknown tactic '{t}'."; return e; }
        if (opts.TryGetValue("append-query", out var aq))
        {
            if (!aq.TrimStart().StartsWith('|')) { error = "--append-query must start with '|' (for example: \"| where Account !in (_GetWatchlist('Exclusions') | project SearchKey)\")."; return e; }
            var (_, problems) = OverlayService.BuildSuffixChecked(new RuleOverlay { QueryAppend = aq });
            if (problems.Count > 0) { error = $"Invalid --append-query: {string.Join(" ", problems)}"; return e; }
            e.QueryAppend = aq;
        }
        if (e.IsEmpty) error = "Nothing to change: pass at least one of --severity, --frequency, --period, --suppression, --suppression-duration, --create-incident, --add-tactic, --remove-tactic, --append-query.";
        return e;
    }

    // ---------------- templates ----------------
    private static async Task<int> RunTemplatesAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover templates outdated [--json]
              drover templates upgrade  [<rule selector...>] [--overlays <overlays.yaml>] [--lock solutions.lock] [--no-gate] [--gcc] [--accept-template-query] [--dry-run] [--json]
              drover templates lock     [--out solutions.lock] [--dry-run] [--json]  (pin what is deployed now; upgrades past a pin are held until you re-lock)
              drover templates fingerprint <rule selector>          (sha256 of the live query, for an overlay's whenQuerySha256)
              Before upgrading, each new version is compiled against this workspace with your overlays applied; a version that
              would break the rule (unknown column, missing table it used to have, GCC join) is held as GateFailed.
              Blocked means the template changed kind, which Sentinel cannot do to a live rule, or its content could not be read.
              Upgrade keeps name, enabled, severity, schedule, threshold, suppression and incident settings from the live rule, takes the
              query / MITRE / entity mappings from the new template, then applies the overlay file. Rules whose live query differs from the
              template are skipped unless an overlay 'queryAppend' owns the local change or --accept-template-query is given.
            """;
        if (args.Length == 0) return Err(usage);
        var sub = args[0].ToLowerInvariant(); var selectors = new List<string>(); var idx = 1;
        while (idx < args.Length && !args[idx].StartsWith("--")) selectors.Add(args[idx++]);
        var opts = ParseOptions(args[idx..], ["json", "dry-run", "accept-template-query", "all-matches", "no-gate", "gcc"], [.. WsOpts, "overlays", "lock", "out"]);
        if (sub is not ("outdated" or "upgrade" or "lock" or "fingerprint")) return Err(usage);
        if (FindIgnoredOption("templates", sub, opts) is { } ignored) return Err(ignored);
        if (sub == "lock" && selectors.Count > 0) return Err("'drover templates lock' pins every template in the workspace and does not take rule names.");
        var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace (or SENTINEL_* env vars).");
        using var client = CreateClient(target, opts);
        return await TemplatesCoreAsync(client, sub, selectors, opts, ct);
    }

    internal static async Task<int> TemplatesCoreAsync(ISentinelClient client, string sub, List<string> selectors, Dictionary<string, string> opts, CancellationToken ct)
    {
        var json = opts.ContainsKey("json"); var dryRun = sub == "outdated" || opts.ContainsKey("dry-run");
        if (sub == "lock")
        {
            var path = opts.GetValueOrDefault("out") ?? opts.GetValueOrDefault("lock") ?? "solutions.lock";
            var l = await TemplateUpgradeService.BuildLockAsync(client, ct);
            if (!dryRun) TemplateUpgradeService.SaveLock(path, l);
            if (json) PrintJson(new { dryRun, path = Path.GetFullPath(path), solutions = l.Solutions.Count, templates = l.Templates.Count });
            else Console.WriteLine($"{(dryRun ? "Would pin" : "Pinned")} {l.Solutions.Count} solution(s) and {l.Templates.Count} rule template(s) -> {Path.GetFullPath(path)}");
            return 0;
        }
        if (sub == "fingerprint")
        {
            if (selectors.Count != 1) return Err("'drover templates fingerprint' takes exactly one rule selector.");
            var sel = AnalyticRuleOperations.Select(await client.ListAnalyticRulesAsync(ct), selectors, false);
            if (!sel.IsComplete) return Err($"Rule selector '{selectors[0]}' matched none or several rules.", 4);
            var fp = OverlayService.QueryFingerprint(sel.Rules[0].Query);
            if (json) PrintJson(new { id = sel.Rules[0].ResolveRuleId(), displayName = sel.Rules[0].DisplayName, template = sel.Rules[0].AlertRuleTemplateName, whenQuerySha256 = fp }); else Console.WriteLine(fp);
            return 0;
        }
        List<AnalyticRuleDefinition>? only = null;
        if (selectors.Count > 0)
        {
            var sel = AnalyticRuleOperations.Select(await client.ListAnalyticRulesAsync(ct), selectors, opts.ContainsKey("all-matches"));
            if (!sel.IsComplete)
            {
                if (json) PrintJson(new { error = "selector", notFound = sel.NotFound, ambiguous = sel.Ambiguous });
                foreach (var n in sel.NotFound) Console.Error.WriteLine($"No analytic rule matches '{n}'.");
                foreach (var (k, v) in sel.Ambiguous) Console.Error.WriteLine($"'{k}' matches {v.Count} rules (use --all-matches).");
                return 4;
            }
            only = sel.Rules;
        }
        var overlays = opts.TryGetValue("overlays", out var op) ? TemplateUpgradeService.LoadOverlays(op) : null;
        foreach (var w in overlays?.Warnings ?? []) Console.Error.WriteLine($"  warning: {w}");
        var lockFile = opts.TryGetValue("lock", out var lp) ? TemplateUpgradeService.LoadLock(lp) : null;
        var items = await TemplateUpgradeService.PlanAsync(client, only, new() { Overlays = overlays, AcceptTemplateQuery = opts.ContainsKey("accept-template-query"), Gate = !opts.ContainsKey("no-gate"), Lock = lockFile, Gcc = opts.ContainsKey("gcc") }, ct);
        var results = new List<object>(); var failed = 0;
        foreach (var it in items)
        {
            var blocked = it.QueryConflict && !opts.ContainsKey("accept-template-query");
            string action;
            if (it.Blocked is not null) action = "Blocked";
            else if (sub == "outdated") action = it.Pinned ? "Pinned" : it.GateFailed ? "GateFailed" : it.QueryConflict ? "NeedsReview" : "Upgradable";
            else if (it.Pinned) action = "Pinned";
            else if (it.GateFailed) action = "GateFailed";
            else if (blocked) action = "SkippedQueryConflict";
            else if (dryRun) action = "WouldUpgrade";
            else
            {
                try { await client.UpsertAnalyticRuleAsync(it.Merged, ct); action = "Upgraded"; }
                catch (Exception ex) when (ex is not OperationCanceledException) { action = $"Failed: {ex.Message.Split('\n')[0]}"; failed++; }
            }
            results.Add(new { id = it.Live.ResolveRuleId(), displayName = it.Live.DisplayName, template = it.Live.AlertRuleTemplateName, from = it.FromVersion, to = it.ToVersion, templateChanges = it.TemplateChanges, kept = it.KeptCustomisations, queryConflict = it.QueryConflict, pinned = it.Pinned, gateIssues = it.GateIssues?.Select(i => $"{i.Code}: {i.Message}"), note = it.Blocked ?? it.Note, action });
            if (!json)
            {
                Console.WriteLine($"  [{action}] {it.Live.DisplayName}  v{it.FromVersion} -> v{it.ToVersion}  template: {(it.TemplateChanges.Count == 0 ? "metadata only" : string.Join(", ", it.TemplateChanges))}; kept: {(it.KeptCustomisations.Count == 0 ? "-" : string.Join(", ", it.KeptCustomisations))}");
                foreach (var g in it.GateIssues ?? []) Console.WriteLine($"      {g.Code}: {g.Message}");
                if ((it.Blocked ?? it.Note) is { } note) Console.WriteLine($"      {note}");
            }
        }
        var held = items.Count(i => i.Blocked is not null || i.Pinned || i.GateFailed || (i.QueryConflict && !opts.ContainsKey("accept-template-query")));
        if (json) PrintJson(new { dryRun, count = items.Count, held, results });
        else Console.WriteLine($"{items.Count} rule(s) have a newer Content Hub template{(sub == "upgrade" ? $" ({(dryRun ? "DRY-RUN" : "LIVE")})" : "")}; {held} held (blocked, pinned, gate failed or needs review).");
        // 1 = an upgrade failed; 2 = upgrade held for review (pinned / gate / conflict) so CI notices; 0 = clean.
        return failed > 0 ? 1 : sub == "upgrade" && held > 0 ? 2 : 0;
    }

    // ---------------- coverage ----------------
    private static async Task<int> RunCoverageAsync(string[] args, CancellationToken ct)
    {
        var manifestPath = args.Length > 0 && !args[0].StartsWith("--") ? args[0] : null;
        var opts = ParseOptions(args[(manifestPath is null ? 0 : 1)..], ["json", "enabled-only"], [.. WsOpts, "navigator", "summary"]);
        List<AnalyticRuleDefinition> rules; string title; List<string> warnings = [];
        if (manifestPath is not null) { var bundle = LoadForReading(manifestPath); rules = bundle.AnalyticRules; warnings = [.. bundle.ReadingWarnings()]; title = manifestPath; }
        else
        {
            var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Usage: drover coverage [<drover.yaml>] [--navigator <layer.json>] [--summary <file.md>] [--enabled-only] [--json]  (no manifest = live workspace)");
            using var client = CreateClient(target, opts); rules = await client.ListAnalyticRulesAsync(ct); title = target.WorkspaceName;
        }
        if (opts.ContainsKey("enabled-only")) rules = rules.Where(r => r.Enabled).ToList();
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("navigator", out var nav)) WriteFile(nav, CoverageReporter.BuildNavigatorLayer(rules, $"Sentinel coverage - {title}"), json ? null : "ATT&CK Navigator layer");
        var md = CoverageReporter.RenderMarkdown(rules, title);
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, md, json ? null : "coverage summary");
        if (json) PrintJson(new { title, warnings, rules = rules.Count, tactics = CoverageReporter.ByTactic(rules).Select(kv => new { tactic = kv.Key, enabled = kv.Value.Enabled, disabled = kv.Value.Disabled }), techniques = CoverageReporter.ByTechnique(rules) });
        else Console.WriteLine(md);
        return 0;
    }

    // ---------------- lint ----------------
    private const string LintUsage = """
        Usage:
          drover lint [<drover.yaml>] --defender-portal [--json] [--junit <file>]
              Analytic + automation rules whose behaviour changes when the workspace moves to the Defender portal.
          drover lint --upstream <path|glob|contenthub:<solution>|contenthub:*> [--schema <schema.json> | workspace flags] [--gcc] [--strict-tables] [--skip-list <out.txt>] [--json] [--junit <file>]
              Compile vendor rules (an Azure/Azure-Sentinel checkout, rule files, or Content Hub templates) against the workspace schema
              before deploying them. Errors = the rule cannot run here; warnings = its table is not ingested. --skip-list writes the
              failing rule ids for a manifest's 'skipLists:'.
          drover lint [<drover.yaml>] --asim [--json]
              ASIM checks: custom unifying-parser stubs that do not forward all parameters (disabled, pack, ...), and rules / hunts that
              call ASIM parsers without starttime/endtime. With workspace flags and no manifest, checks the live workspace.
          drover lint --asim-line <ParserName> --stub-params "<functionParameters of Im_<Schema>Custom>"
              Print the exact line to add your parser to a custom unifying stub.
        """;

    private static async Task<int> RunLintAsync(string[] args, CancellationToken ct)
    {
        var manifestPath = args.Length > 0 && !args[0].StartsWith("--") ? args[0] : null;
        var opts = ParseOptions(args[(manifestPath is null ? 0 : 1)..], ["json", "defender-portal", "asim", "gcc", "strict-tables"], [.. WsOpts, "junit", "upstream", "schema", "skip-list", "asim-line", "stub-params"]);
        if (FindLintConflict(manifestPath, opts) is { } conflict) return Err(conflict);
        if (opts.TryGetValue("asim-line", out var parserName))
        {
            if (!opts.TryGetValue("stub-params", out var sp)) return Err("--asim-line needs --stub-params (the functionParameters of the Im_<Schema>Custom stub).");
            Console.WriteLine(AsimLinter.LineToAdd(parserName, sp)); return 0;
        }
        if (opts.ContainsKey("upstream")) return await RunLintUpstreamAsync(opts, ct);
        if (opts.ContainsKey("asim")) return await RunLintAsimAsync(manifestPath, opts, ct);
        if (!opts.ContainsKey("defender-portal")) return Err(LintUsage);
        List<AnalyticRuleDefinition> rules; List<AutomationRuleDefinition> autos; var bundle = new DroverBundle { Name = "defender-portal-lint" };
        if (manifestPath is not null) { bundle = LoadForReading(manifestPath); rules = bundle.AnalyticRules; autos = bundle.AutomationRules; }
        else
        {
            var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide a drover.yaml or --subscription/--rg/--workspace.");
            using var client = CreateClient(target, opts); rules = await client.ListAnalyticRulesAsync(ct); autos = await client.ListAutomationRulesAsync(ct);
        }
        return PrintLintReport(DefenderReadinessChecker.Check(rules, autos), bundle, opts, $"Defender portal readiness across {rules.Count} analytic and {autos.Count} automation rule(s)");
    }

    /// <summary>Only one check runs at a time. Running the first and dropping the rest would report a clean result for checks that never ran.</summary>
    private static string? FindLintConflict(string? manifestPath, Dictionary<string, string> opts)
    {
        var modes = new[] { "defender-portal", "upstream", "asim", "asim-line" }.Where(opts.ContainsKey).ToList();
        if (modes.Count > 1) return $"Run one lint check at a time: got {string.Join(" and ", modes.Select(m => $"--{m}"))}.";
        if (modes.Count == 0) return null;
        if (manifestPath is not null && modes[0] is "upstream" or "asim-line") return $"--{modes[0]} does not read '{manifestPath}'. Leave it out.";
        foreach (var (option, mode) in new[] { ("schema", "upstream"), ("gcc", "upstream"), ("strict-tables", "upstream"), ("skip-list", "upstream"), ("stub-params", "asim-line") })
            if (opts.ContainsKey(option) && modes[0] != mode) return $"--{option} only works with --{mode}.";
        return null;
    }

    private static int PrintLintReport(ValidationReport report, DroverBundle bundle, Dictionary<string, string> opts, string scope)
    {
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("junit", out var jp)) WriteFile(jp, Core.AzureDevOps.AzureDevOpsReporter.BuildJUnitXml(new() { Name = bundle.Name, AnalyticRules = bundle.AnalyticRules, AutomationRules = bundle.AutomationRules, HuntingQueries = bundle.HuntingQueries, Parsers = bundle.Parsers }, report), json ? null : "JUnit lint report");
        if (json) PrintJson(new { errors = report.ErrorCount, warnings = report.WarningCount, issues = report.Issues, loadWarnings = bundle.ReadingWarnings() });
        else
        {
            foreach (var i in report.Issues.OrderByDescending(i => i.Severity)) Console.WriteLine($"  [{i.Severity}] {i.Code} ({i.ResourceType}/{i.ResourceName}): {i.Message}");
            Console.WriteLine($"{scope}: {report.ErrorCount} error(s), {report.WarningCount} warning(s), {report.Issues.Count(i => i.Severity == ValidationSeverity.Info)} info.");
        }
        return report.IsValid ? 0 : 2;
    }

    internal static async Task<int> RunLintUpstreamAsync(Dictionary<string, string> opts, CancellationToken ct, ISentinelClient? injected = null)
    {
        var source = opts["upstream"];
        WorkspaceSchemaCache? schema = opts.TryGetValue("schema", out var sp) ? KustoSchemaValidator.LoadSchemaCache(sp) : null;
        var rules = new List<AnalyticRuleDefinition>(); var warnings = new List<string>(); HashSet<string> functions = new(StringComparer.OrdinalIgnoreCase);
        ISentinelClient? client = injected; SentinelRestClient? owned = null;
        try
        {
            if (client is null && (source.StartsWith("contenthub:", StringComparison.OrdinalIgnoreCase) || schema is null))
            {
                var target = BuildTarget(null, opts);
                if (!target.IsConfigured) return Err("--upstream needs a workspace (flags or SENTINEL_* env vars) for Content Hub sources, or --schema <schema.json> for files.");
                client = owned = CreateClient(target, opts);
            }
            schema ??= await client!.ExportWorkspaceSchemaAsync(ct);
            if (client is not null) functions = await UpstreamContentChecker.ListFunctionsAsync(client, ct);
            if (schema is { Tables.Count: 0 }) { schema = null; warnings.Add("Workspace schema export returned no tables; table and column checks were skipped (only syntax was checked)."); }
            if (source.StartsWith("contenthub:", StringComparison.OrdinalIgnoreCase))
            {
                var pkg = source["contenthub:".Length..];
                foreach (var t in (await client!.ListContentTemplatesAsync(pkg is "*" or "" ? null : pkg, ct)).Where(t => t.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase)))
                {
                    try { if (ContentHubService.ExtractRuleFromMainTemplate(t, new() { ContentId = t.PackageId }, client.Target) is { } r) { r.SourcePath = $"contenthub:{t.PackageId}/{t.ContentId}@{t.Version}"; rules.Add(r); } }
                    catch (Exception ex) when (ex is InvalidOperationException or JsonException) { warnings.Add($"{t.DisplayName}: {ex.Message}"); }
                }
            }
            else
                foreach (var f in BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), source, ".yaml", ".yml", ".json"))
                    rules.AddRange(ContentLoaders.LoadDeployableAnalyticRules(f, warnings.Add));
        }
        finally { owned?.Dispose(); }
        if (rules.Count == 0) return Err($"No analytic rules found in '{source}'.");
        var verdicts = UpstreamContentChecker.Check(rules, schema, new() { Gcc = opts.ContainsKey("gcc"), StrictTables = opts.ContainsKey("strict-tables"), Functions = functions });
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("skip-list", out var skipPath)) WriteFile(skipPath, UpstreamContentChecker.RenderSkipList(verdicts), json ? null : "upstream skip list");
        var report = new ValidationReport { Issues = verdicts.SelectMany(v => v.Issues).ToList() };
        foreach (var w in warnings) report.Issues.Add(new(ValidationSeverity.Warning, "DR-LD-001", "Upstream", source, w));
        if (json)
        {
            if (opts.TryGetValue("junit", out var junitPath)) WriteFile(junitPath, Core.AzureDevOps.AzureDevOpsReporter.BuildJUnitXml(new DroverBundle { Name = "upstream", AnalyticRules = rules }, report));
            PrintJson(new { rules = verdicts.Count, blocking = verdicts.Count(v => v.Blocking), notIngested = verdicts.Count(v => !v.Blocking && v.Issues.Any(i => i.Code == "DR-UP-001")), verdicts = verdicts.Where(v => v.Issues.Count > 0).Select(v => new { v.RuleId, v.DisplayName, v.SourcePath, v.Blocking, issues = v.Issues.Select(i => new { severity = i.Severity.ToString(), i.Code, i.Message }) }) });
            return report.IsValid ? 0 : 2;
        }
        var code = PrintLintReport(report, new DroverBundle { Name = "upstream", AnalyticRules = rules }, opts.Where(kv => kv.Key != "json").ToDictionary(kv => kv.Key, kv => kv.Value), $"Upstream check of {verdicts.Count} rule(s) ({verdicts.Count(v => v.Blocking)} blocking)");
        return code;
    }

    private static async Task<int> RunLintAsimAsync(string? manifestPath, Dictionary<string, string> opts, CancellationToken ct)
    {
        List<AnalyticRuleDefinition> rules; List<HuntingQueryDefinition> hunts; List<KqlParserDefinition> parsers; var bundle = new DroverBundle { Name = "asim-lint" };
        if (manifestPath is not null) { bundle = LoadForReading(manifestPath); rules = bundle.AnalyticRules; hunts = bundle.HuntingQueries; parsers = bundle.Parsers; }
        else
        {
            var target = BuildTarget(null, opts); if (!target.IsConfigured) return Err("Provide a drover.yaml or --subscription/--rg/--workspace.");
            using var client = CreateClient(target, opts);
            rules = await client.ListAnalyticRulesAsync(ct); hunts = await client.ListHuntingQueriesAsync(ct); parsers = await client.ListParsersAsync(ct);
        }
        var report = new ValidationReport();
        foreach (var p in parsers.Where(p => p.FunctionAlias.StartsWith("Im_", StringComparison.OrdinalIgnoreCase) || p.FunctionAlias.StartsWith("ASim_", StringComparison.OrdinalIgnoreCase)))
            report.Issues.AddRange(AsimLinter.LintCustomStub(p));
        foreach (var r in rules.Where(r => r.Enabled)) report.Issues.AddRange(AsimLinter.LintAsimCalls("AnalyticRule", r.DisplayName, r.Query, r.SourcePath));
        foreach (var h in hunts) report.Issues.AddRange(AsimLinter.LintAsimCalls("HuntingQuery", h.DisplayName, h.Query, h.SourcePath));
        return PrintLintReport(report, bundle, opts, $"ASIM lint of {parsers.Count} parser(s), {rules.Count} rule(s), {hunts.Count} hunting quer(ies)");
    }

    // ---------------- helpers ----------------
    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";
    private static void WriteBytes(string path, byte[] data)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir ?? ".", $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        try { File.WriteAllBytes(tmp, data); File.Move(tmp, full, overwrite: true); }
        catch { try { if (File.Exists(tmp)) File.Delete(tmp); } catch { } throw; }
    }

    /// <summary>Like ParseOptions, but collects every <c>--rewrite</c> occurrence.</summary>
    private static Dictionary<string, string> ParseOptionsMulti(string[] args, string[] flags, string[] values, out List<string> rewrites)
    {
        rewrites = []; var rest = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--rewrite=", StringComparison.OrdinalIgnoreCase)) { rewrites.Add(args[i]["--rewrite=".Length..]); continue; }
            if (args[i].Equals("--rewrite", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal)) throw new ArgumentException("Option '--rewrite' requires a value.");
                rewrites.Add(args[++i]);
                continue;
            }
            rest.Add(args[i]);
        }
        return ParseOptions([.. rest], flags, values);
    }
}
