using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.Cli;

/// <summary>Commands for content quality and data health: doctor, sources, tables, migrate-tables, backtest, tuning, adopt, promote.</summary>
public static partial class Program
{
    private static SentinelWorkspaceTarget? RequireTarget(Dictionary<string, string> opts, out int exit)
    {
        var t = BuildTarget(null, opts); exit = 0;
        if (t.IsConfigured) return t;
        exit = Err("Provide --subscription, --rg, and --workspace (or SENTINEL_SUBSCRIPTION_ID / SENTINEL_RESOURCE_GROUP / SENTINEL_WORKSPACE_NAME).");
        return null;
    }

    private static string ShortId(string id) => SafeName(id.Length <= 8 ? id : id[..8]);

    private static int PrintFindings(List<DoctorFinding> findings, bool json, string title)
    {
        if (json) PrintJson(new { errors = findings.Count(f => f.Severity == "Error"), warnings = findings.Count(f => f.Severity == "Warning"), findings });
        else
        {
            foreach (var f in findings.OrderBy(f => f.Severity switch { "Error" => 0, "Warning" => 1, _ => 2 }))
            {
                Console.WriteLine($"  [{f.Severity}] {f.Code} {f.Area}/{f.Subject}: {f.Message}");
                if (f.Fix is not null) Console.WriteLine($"      fix: {f.Fix}");
            }
            Console.WriteLine($"{title}: {findings.Count(f => f.Severity == "Error")} error(s), {findings.Count(f => f.Severity == "Warning")} warning(s).");
        }
        return findings.Any(f => f.Severity == "Error") ? 2 : 0;
    }

    // ---------------- doctor ----------------
    private static async Task<int> RunDoctorAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover doctor unified [--json]                 Defender-portal readiness of the live workspace: lint + playbook trigger names,
                                                             playbook state, Sentinel's role on playbook resource groups, rule-attached playbooks.
              drover doctor install <content-id> [--json]    Content Hub install preflight: RBAC, duplicate install, parameters Drover cannot
                                                             fill, missing location, function name collisions.
            """;
        if (args.Length == 0) return Err(usage);
        var sub = args[0].ToLowerInvariant();
        if (sub is not ("unified" or "install")) return Err(usage);
        var id = sub == "install" && args.Length > 1 && !args[1].StartsWith("--") ? args[1] : null;
        if (sub == "install" && id is null) return Err(usage);
        var opts = ParseOptions(args[(id is null ? 1 : 2)..], ["json"], WsOpts);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        using var client = CreateClient(target, opts);
        return sub == "unified"
            ? PrintFindings(await DoctorService.CheckUnifiedAsync(client, ct), opts.ContainsKey("json"), $"Defender portal doctor ({target.WorkspaceName})")
            : PrintFindings(await DoctorService.CheckInstallAsync(client, id!, ct), opts.ContainsKey("json"), $"Install preflight for '{id}'");
    }

    // ---------------- sources (log source health) ----------------
    private static async Task<int> RunSourcesAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover sources health [--table <name>[,<name>]] [--new-since 7] [--days 30] [--deep-all] [--all] [--fail-on <flag,...>] [--json] [--junit <file>] [--summary <file.md>]
                Health of log sources, newest first. A table whose first data is within --new-since days is "new" and gets deep checks:
                ingestion latency (ingestion_time vs TimeGenerated), future timestamps, columns that are always empty, raw-only custom
                logs (parse failure), enabled rules that read empty columns, rules that would cover it but are not enabled, plus
                connector status from SentinelHealth. --table forces deep checks on named tables (e.g. one you onboarded today).
                Flags: new, stale, gappy, volume-drop, volume-spike, latency, future-timestamps, empty-columns, parse-failure,
                       rule-reads-empty-column, no-detections, rules-on-non-analytics-plan, silent-connector, connector-failing.
                Exit 2 when any --fail-on flag is present (default: stale, parse-failure, silent-connector, connector-failing).
                Exit 1 when the Usage table cannot be read, because nothing was checked ('--fail-on none' turns this off too).
            """;
        if (args.Length == 0 || !args[0].Equals("health", StringComparison.OrdinalIgnoreCase)) return Err(usage);
        var opts = ParseOptions(args[1..], ["json", "deep-all", "all"], [.. WsOpts, "table", "new-since", "days", "fail-on", "junit", "summary"]);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        var o = new SourceHealthOptions { DeepAll = opts.ContainsKey("deep-all"), Tables = opts.TryGetValue("table", out var t) ? [.. t.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)] : [] };
        if (opts.TryGetValue("new-since", out var ns)) { if (!int.TryParse(ns, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) || n is < 1 or > 89) return Err("--new-since must be 1-89 days."); o.NewSinceDays = n; }
        if (opts.TryGetValue("days", out var ds)) { if (!int.TryParse(ds, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var d) || d is < 2 or > 90) return Err("--days must be 2-90."); o.LookbackDays = d; }
        if (o.LookbackDays <= o.NewSinceDays) return Err($"--days ({o.LookbackDays}) must be greater than --new-since ({o.NewSinceDays}); otherwise every table looks new.");
        if (UnknownFailOnFlag(opts) is { } unknown) return Err(unknown);
        using var client = CreateClient(target, opts);
        return SourcesHealthOutput(await SourceHealthService.BuildAsync(client, o, null, ct), opts);
    }

    /// <summary>A misspelt flag would otherwise never match, and the check could never fail. 'none' turns failing off.</summary>
    internal static string? UnknownFailOnFlag(Dictionary<string, string> opts)
    {
        var flags = (opts.GetValueOrDefault("fail-on") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (flags is [var only] && only.Equals("none", StringComparison.OrdinalIgnoreCase)) return null;
        var bad = flags.Where(f => !SourceHealthService.AllFlags.Contains(f, StringComparer.OrdinalIgnoreCase)).ToList();
        return bad.Count == 0 ? null : $"Unknown --fail-on flag(s): {string.Join(", ", bad)}. Expected 'none' or any of: {string.Join(", ", SourceHealthService.AllFlags)}.";
    }

    internal static int SourcesHealthOutput(SourceHealthReport report, Dictionary<string, string> opts)
    {
        var failOn = (opts.GetValueOrDefault("fail-on") ?? $"{SourceHealthService.FlagStale},{SourceHealthService.FlagParseFailure},{SourceHealthService.FlagSilentConnector},{SourceHealthService.FlagConnectorFailing}")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var shown = opts.ContainsKey("all") ? report.Sources : report.Sources.Where(s => s.Flags.Count > 0 || s.IsNew).ToList();
        var failing = report.Sources.SelectMany(s => s.Flags.Select(f => (s.Table, f))).Concat(report.Connectors.SelectMany(c => c.Flags.Select(f => (c.Name, f)))).Where(x => failOn.Contains(x.f)).ToList();
        var notChecked = !report.UsageRead && !failOn.Contains("none");
        var json = opts.ContainsKey("json");
        var md = RenderSourcesMarkdown(report, shown);
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, md, json ? null : "source health summary");
        if (opts.TryGetValue("junit", out var jp))
        {
            var vr = new ValidationReport();
            if (notChecked) vr.Issues.Add(new(ValidationSeverity.Error, "DR-SRC-unchecked", "LogSource", "Usage", UsageNotRead));
            foreach (var (name, flag) in failing) vr.Issues.Add(new(ValidationSeverity.Error, $"DR-SRC-{flag}", "LogSource", name, $"{name}: {flag}"));
            WriteFile(jp, Core.AzureDevOps.AzureDevOpsReporter.BuildJUnitXml(new DroverBundle { Name = "source-health" }, vr), json ? null : "JUnit source health report");
        }
        if (json) PrintJson(new { report.WorkspaceName, report.UsageRead, failing = failing.Select(f => new { source = f.Item1, flag = f.f }), sources = shown, connectors = report.Connectors, report.Warnings });
        else
        {
            foreach (var s in shown)
            {
                Console.WriteLine(FormattableString.Invariant($"  {(s.IsNew ? "NEW " : "    ")}{s.Table,-40} {s.MbPerDay,9:0.###} MB/d  last {(s.LastSeen is { } l ? l.ToUniversalTime().ToString("u", System.Globalization.CultureInfo.InvariantCulture) : "never"),-20} {string.Join(",", s.Flags)}"));
                if (s.DeepChecked) Console.WriteLine($"        rows24h={s.RowsLast24h} lag p50={s.LagP50Minutes}m p95={s.LagP95Minutes}m empty cols={s.EmptyColumns.Count}/{s.ColumnsSampled}{(s.EmptyColumns.Count > 0 ? $" ({string.Join(", ", s.EmptyColumns.Take(8))}{(s.EmptyColumns.Count > 8 ? ", ..." : "")})" : "")}");
                if (s.IsNew || s.Flags.Contains(SourceHealthService.FlagNoDetections))
                    Console.WriteLine($"        detections: {s.EnabledRules.Count} enabled rule(s){(s.AvailableTemplates.Count > 0 ? $"; {s.AvailableTemplates.Count} Content Hub template(s) not enabled: {string.Join("; ", s.AvailableTemplates.Take(5))}" : "")}");
                foreach (var r in s.RulesReadingEmptyColumns) Console.WriteLine($"        rule reads empty column -> {r}");
            }
            foreach (var c in report.Connectors.Where(c => c.Flags.Count > 0)) Console.WriteLine($"  connector {c.Name} ({c.Kind}) status={c.Status} -> {c.DestinationTable ?? "?"}: {string.Join(",", c.Flags)}{(c.Description is null ? "" : $" ({c.Description.Split('\n')[0]})")}");
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"{report.Sources.Count} source(s), {report.Sources.Count(s => s.IsNew)} new, {failing.Count} failing check(s) [{string.Join(",", failOn)}].");
        }
        if (failing.Count > 0) return 2;
        if (!notChecked) return 0;
        Console.Error.WriteLine($"  error: {UsageNotRead}");
        return 1;
    }

    private const string UsageNotRead = "The Usage table could not be read, so no log source was checked for silence, gaps or volume. See the warnings for the reason.";

    private static string RenderSourcesMarkdown(SourceHealthReport r, List<SourceHealthEntry> shown)
    {
        static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
        var sb = new System.Text.StringBuilder($"## Log source health: `{r.WorkspaceName}`\n\n| Source | New | MB/day | Last data | Lag p95 (min) | Empty columns | Enabled rules | Flags |\n|---|---|---:|---|---:|---:|---:|---|\n");
        foreach (var s in shown) sb.AppendLine(FormattableString.Invariant($"| {Md(s.Table)} | {(s.IsNew ? "yes" : "")} | {s.MbPerDay:0.###} | {(s.LastSeen is { } ls ? ls.ToUniversalTime().ToString("u", System.Globalization.CultureInfo.InvariantCulture) : "")} | {s.LagP95Minutes} | {(s.ColumnsSampled is null ? "" : $"{s.EmptyColumns.Count}/{s.ColumnsSampled}")} | {s.EnabledRules.Count} | {Md(string.Join(", ", s.Flags))} |"));
        if (r.Connectors.Any(c => c.Flags.Count > 0))
        {
            sb.AppendLine().AppendLine("| Connector | Status | Destination | Flags |").AppendLine("|---|---|---|---|");
            foreach (var c in r.Connectors.Where(c => c.Flags.Count > 0)) sb.AppendLine($"| {Md(c.Name)} | {Md(c.Status)} | {Md(c.DestinationTable)} | {Md(string.Join(", ", c.Flags))} |");
        }
        foreach (var w in r.Warnings) sb.AppendLine().Append("> warning: ").AppendLine(Md(w));
        return sb.ToString();
    }

    // ---------------- tables (dependency map) ----------------
    private static async Task<int> RunTablesAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover tables usage [--table <name>] [--days 30] [--no-workbooks] [--json] [--csv <file>]
                Which analytic rules, hunting queries, parsers and workbooks read each table (through parsers), with plan and MB/day.
                Use it before moving a table to Basic/Auxiliary or dropping columns in a DCR: analytics rules can only query Analytics-plan tables.
            """;
        if (args.Length == 0 || !args[0].Equals("usage", StringComparison.OrdinalIgnoreCase)) return Err(usage);
        var opts = ParseOptions(args[1..], ["json", "no-workbooks"], [.. WsOpts, "table", "days", "csv"]);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        var days = 30;
        if (opts.TryGetValue("days", out var d))
        {
            if (!int.TryParse(d, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out days) || days is < 1 or > 90) return Err("--days must be 1-90.");
        }
        using var client = CreateClient(target, opts);
        var warnings = new List<string>();
        var index = await DependencyIndex.BuildAsync(client, days, !opts.ContainsKey("no-workbooks"), ct, warnings);
        foreach (var w in warnings) Console.Error.WriteLine($"  warning: {w}");
        if (opts.TryGetValue("table", out var only)) index = index.Where(u => u.Table.Equals(only, StringComparison.OrdinalIgnoreCase)).ToList();
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("csv", out var csv))
        {
            static string CsvQ(string? s) => s is null ? "" : s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
            WriteFile(csv, "table,plan,mbPerDay,exists,legacyIngestion,enabledRules,references,advice\n" + string.Concat(index.Select(u => string.Join(',', CsvQ(u.Table), CsvQ(u.Plan), u.MbPerDay?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "", u.Exists, u.LegacyIngestion, u.EnabledRuleCount, u.References.Count, CsvQ(u.Advice)) + "\n")), json ? null : "table usage CSV");
        }
        if (json) { PrintJson(index.Select(u => new { u.Table, u.Plan, u.SubType, u.Exists, u.MbPerDay, u.LastSeen, u.LegacyIngestion, u.EnabledRuleCount, u.Advice, u.References })); return 0; }
        foreach (var u in index)
        {
            Console.WriteLine(FormattableString.Invariant($"  {u.Table,-45} {u.Plan ?? "?",-10} {u.MbPerDay,10:0.##} MB/d  rules={u.EnabledRuleCount,-3} refs={u.References.Count,-3}{(u.LegacyIngestion ? " [Data Collector API]" : "")} {u.Advice}"));
            if (opts.ContainsKey("table")) foreach (var r in u.References) Console.WriteLine($"      {r.ContentType,-13} {(r.Enabled ? "" : "(disabled) ")}{r.DisplayName}");
        }
        Console.WriteLine($"{index.Count} table(s).");
        return 0;
    }

    // ---------------- migrate-tables ----------------
    private static async Task<int> RunMigrateTablesAsync(string[] args, CancellationToken ct)
    {
        if (args.Length > 0 && args[0].Equals("catalog", StringComparison.OrdinalIgnoreCase))
        {
            var catOpts = ParseOptions(args[1..], ["json"], []);
            var cat = TableMigrationService.LoadBuiltInCatalog();
            if (catOpts.ContainsKey("json")) PrintJson(cat.Migrations); else foreach (var m in cat.Migrations) Console.WriteLine($"  {m.From} -> {m.To}  [{m.Rewrite}] retired {m.Retired}  {m.Source}");
            return 0;
        }
        var catalogs = new List<string>(); var rest = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--catalog=", StringComparison.OrdinalIgnoreCase)) { catalogs.Add(args[i]["--catalog=".Length..]); continue; }
            if (args[i].Equals("--catalog", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || args[i + 1].StartsWith("--")) return Err("Option '--catalog' requires a value.");
                catalogs.Add(args[++i]);
                continue;
            }
            rest.Add(args[i]);
        }
        var opts = ParseOptions([.. rest], ["json"], [.. WsOpts, "playbook-rg", "out"]);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        using var client = CreateClient(target, opts);
        var catalog = TableMigrationService.LoadCatalog(catalogs);
        var warnings = new List<string>(); var unreadGroups = new List<string>();
        var findings = await TableMigrationService.ScanWorkspaceAsync(client, catalog, ct, warnings);
        var rgs = (opts.GetValueOrDefault("playbook-rg") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(rg => rg.StartsWith('/') ? rg : $"/subscriptions/{target.SubscriptionId}/resourceGroups/{rg}").ToList();
        var playbooks = rgs.Count > 0 ? await TableMigrationService.ScanPlaybooksAsync(client, rgs, ct, unreadGroups) : [];
        foreach (var w in warnings.Concat(unreadGroups)) Console.Error.WriteLine($"  warning: {w}");
        if (opts.TryGetValue("out", out var outDir)) WriteRewrites(findings, outDir);
        // Finding nothing in a resource group that could not be read is not a clean result
        var exitCode = findings.Count + playbooks.Count > 0 ? 2 : unreadGroups.Count > 0 ? 1 : 0;
        if (opts.ContainsKey("json")) { PrintJson(new { findings = findings.Select(f => new { f.ContentType, f.Id, f.DisplayName, f.LegacyTable, f.NewTable, f.Kind, f.Detail, compiles = f.ProposedQuery is null ? (bool?)null : f.CompileIssues is not { Count: > 0 }, f.ProposedQuery }), playbooks, warnings = warnings.Concat(unreadGroups) }); return exitCode; }
        foreach (var g in findings.GroupBy(f => f.LegacyTable))
        {
            Console.WriteLine($"  {g.Key} -> {g.First().NewTable ?? "(new CCF table)"}: {g.Count()} item(s)");
            foreach (var f in g) Console.WriteLine($"      [{f.Kind}{(f.ProposedQuery is null ? "" : f.CompileIssues is { Count: > 0 } ? ", rewrite has compile issues" : ", rewrite compiles")}] {f.ContentType} {f.DisplayName}");
        }
        foreach (var p in playbooks) Console.WriteLine($"  playbook {p.Name}: {p.Detail}");
        Console.WriteLine($"{findings.Count} content item(s) and {playbooks.Count} playbook(s) need migration.{(opts.ContainsKey("out") ? $" Rewrites -> {Path.GetFullPath(opts["out"])}" : "")}");
        return exitCode;
    }

    /// <summary>One file per query. A query that reads several retired tables has one rewrite, which replaces them all.</summary>
    internal static void WriteRewrites(List<MigrationFinding> findings, string outDir)
    {
        var written = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in findings.GroupBy(f => (f.ContentType, f.Id)))
        {
            if (item.FirstOrDefault(x => x.ProposedQuery is not null) is not { } f) continue;
            var id = f.Id.Split('#');
            string Name(string shortId) => $"{SafeName(f.ContentType)}-{SafeName(f.DisplayName)}-{shortId}{(id.Length > 1 ? $"-q{id[1]}" : "")}.kql";
            var name = Name(ShortId(id[0]));
            if (!written.Add(name)) written.Add(name = Name(SafeName(id[0]))); // same title and same start of the ID
            var issues = f.CompileIssues is { Count: > 0 } ci ? $"// COMPILE ISSUES: {string.Join(" | ", ci.Select(i => i.Message))}\n" : "";
            WriteFile(Path.Combine(outDir, name), $"// {f.ContentType}: {f.DisplayName} ({f.Id})\n{string.Concat(item.Select(x => $"// {x.Detail.ReplaceLineEndings(" ")}\n"))}{issues}{f.ProposedQuery}\n");
        }
    }

    // ---------------- backtest ----------------
    private static async Task<int> RunBacktestAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover backtest <rule files|globs|drover.yaml|contenthub:<solution>> [--days 7] [--max-per-day 20] [--allow-no-data] [--max-windows 48] [--json]
                Replays each rule's query over its own schedule for the last N days and estimates alerts/day before you enable it.
                Exit 2 when any rule is noisy (above --max-per-day) or reads tables with no data. Read-only (Log Analytics queries only).
            """;
        if (args.Length == 0 || args[0].StartsWith("--")) return Err(usage);
        var source = args[0];
        var opts = ParseOptions(args[1..], ["json", "allow-no-data"], [.. WsOpts, "days", "max-per-day", "max-windows"]);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        var o = new BacktestOptions { RequireData = !opts.ContainsKey("allow-no-data") };
        if (opts.TryGetValue("days", out var d)) { if (!int.TryParse(d, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var dd) || dd is < 1 or > 30) return Err("--days must be 1-30."); o.Days = dd; }
        if (opts.TryGetValue("max-per-day", out var m)) { if (!double.TryParse(m, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var mm) || !double.IsFinite(mm) || mm < 0) return Err("--max-per-day must be a non-negative finite number."); o.MaxAlertsPerDay = mm; }
        if (opts.TryGetValue("max-windows", out var w)) { if (!int.TryParse(w, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var ww) || ww is < 1 or > 500) return Err("--max-windows must be 1-500."); o.MaxWindowsPerRule = ww; }
        using var client = CreateClient(target, opts);
        var skipped = new List<string>();
        var rules = await LoadRulesForBacktestAsync(client, source, ct, skipped.Add);
        foreach (var s in skipped) Console.Error.WriteLine($"  warning: not backtested: {s}");
        if (rules.Count == 0) return Err($"No analytic rules found in '{source}'.");
        return BacktestOutput(await BacktestService.RunAsync(client, rules, o, null, ct), opts.ContainsKey("json"), o, skipped);
    }

    internal static async Task<List<AnalyticRuleDefinition>> LoadRulesForBacktestAsync(ISentinelClient client, string source, CancellationToken ct, Action<string>? onSkipped = null)
    {
        if (source.StartsWith("contenthub:", StringComparison.OrdinalIgnoreCase))
            return await new ContentHubService(client).ExtractAnalyticRulesFromTemplatesAsync(new() { ContentId = source["contenthub:".Length..], DeployAnalyticRuleTemplates = true }, ct);
        if (source.EndsWith("drover.yaml", StringComparison.OrdinalIgnoreCase) || source.EndsWith(".manifest.yaml", StringComparison.OrdinalIgnoreCase))
        {
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(source);
            foreach (var w in bundle.LoadWarnings) onSkipped?.Invoke(w);
            return bundle.AnalyticRules;
        }
        return BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), source, ".yaml", ".yml", ".json").SelectMany(f => Drover.Core.Loaders.ContentLoaders.LoadDeployableAnalyticRules(f, onSkipped ?? (_ => { }))).ToList();
    }

    internal static int BacktestOutput(List<BacktestResult> results, bool json, BacktestOptions o, List<string>? warnings = null)
    {
        var bad = results.Where(r => r.Verdict is BacktestService.VerdictNoisy or BacktestService.VerdictNoData or BacktestService.VerdictError).ToList();
        if (json) PrintJson(new { o.Days, o.MaxAlertsPerDay, held = bad.Count, warnings = warnings ?? [], results });
        else
        {
            foreach (var r in results.OrderByDescending(r => r.AlertsPerDay))
                Console.WriteLine(FormattableString.Invariant($"  [{r.Verdict,-8}] {r.AlertsPerDay,7:0.##}/day  {r.DisplayName}{(r.Note is null ? "" : $"  ({r.Note})")}{(r.Error is null ? "" : $"  error: {r.Error}")}"));
            Console.WriteLine($"Backtest over {o.Days}d: {results.Count} rule(s), {bad.Count} held (noisy > {o.MaxAlertsPerDay}/day, no data, or error). Estimates ignore suppression and grouping.");
        }
        return bad.Count > 0 ? 2 : 0;
    }

    // ---------------- rules enable --from-solution ----------------
    internal static async Task<int> RunEnableFromSolutionAsync(ISentinelClient client, string solution, Dictionary<string, string> opts, CancellationToken ct)
    {
        var results = new List<ItemDeploymentResult>();
        var templates = await new ContentHubService(client).ExtractAnalyticRulesFromTemplatesAsync(new() { ContentId = solution, DeployAnalyticRuleTemplates = true, EnableDeployedRules = true }, ct, (tpl, why) => results.Add(new("AnalyticRule", tpl.ContentId, tpl.DisplayName, false, "Failed", why)));
        if (templates.Count == 0 && results.Count == 0) return Err($"No analytic rule templates found for solution '{solution}'. Is it installed? ('drover hub list --installed')", 4);
        var live = await client.ListAnalyticRulesAsync(ct);
        var byTemplate = live.Where(r => !string.IsNullOrWhiteSpace(r.AlertRuleTemplateName)).GroupBy(r => r.AlertRuleTemplateName!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.OrderByDescending(r => r.Enabled).First(), StringComparer.OrdinalIgnoreCase); // one enabled copy is enough
        var candidates = templates.Where(t => !byTemplate.TryGetValue(t.AlertRuleTemplateName!, out var l) || !l.Enabled).ToList();
        var profile = (opts.GetValueOrDefault("profile") ?? "baseline").Trim().ToLowerInvariant();
        var days = 7;
        if (opts.TryGetValue("days", out var dRaw) && (!int.TryParse(dRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out days) || days is < 1 or > 30)) return Err("--days must be 1-30.");
        if (profile is not ("baseline" or "all")) return Err("--profile must be 'baseline' (High/Medium, only tables with data, backtest-clean) or 'all'.");
        var held = new List<BacktestResult>();
        if (profile == "baseline")
        {
            candidates = candidates.Where(r => r.Severity.Equals("High", StringComparison.OrdinalIgnoreCase) || r.Severity.Equals("Medium", StringComparison.OrdinalIgnoreCase)).ToList();
            // Backtest what would actually run: the existing (possibly tuned) rule when one is deployed, else the template.
            var toTest = candidates.Select(c => byTemplate.TryGetValue(c.AlertRuleTemplateName!, out var ex) ? ex : c).ToList();
            var bt = await BacktestService.RunAsync(client, toTest, new() { Days = days, MaxAlertsPerDay = 20, MaxWindowsPerRule = 12 }, null, ct);
            held = bt.Where(b => b.Verdict is BacktestService.VerdictNoisy or BacktestService.VerdictNoData or BacktestService.VerdictError).ToList();
            var heldIds = held.Select(h => h.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            candidates = candidates.Where(c => !heldIds.Contains(c.ResolveRuleId()) && !(byTemplate.TryGetValue(c.AlertRuleTemplateName!, out var ex) && heldIds.Contains(ex.ResolveRuleId()))).ToList();
        }
        var dry = opts.ContainsKey("dry-run");
        var heldIdSet = held.Select(h => h.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var r in candidates)
        {
            // An existing (disabled) deployment of this template keeps its tuning: only flip 'enabled'.
            if (byTemplate.TryGetValue(r.AlertRuleTemplateName!, out var existing))
            {
                if (heldIdSet.Contains(existing.ResolveRuleId())) continue;
                results.AddRange(await AnalyticRuleOperations.SetEnabledAsync(client, [existing], true, dry, ct));
                continue;
            }
            r.Enabled = true;
            if (dry) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "WouldCreateEnabled")); continue; }
            try { await client.UpsertAnalyticRuleAsync(r, ct); results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "CreatedEnabled")); }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Failed", ex.Message.Split('\n')[0])); }
        }
        foreach (var h in held) results.Add(new("AnalyticRule", h.RuleId, h.DisplayName, true, "Held", $"{h.Verdict}{(h.Verdict == BacktestService.VerdictNoisy ? $" ~{h.AlertsPerDay}/day" : "")}{(h.Error is null ? "" : $": {h.Error}")}"));
        PrintResults(results, opts.ContainsKey("json"), dry);
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    // ---------------- tuning (overlays + FP catalogue) ----------------
    internal static Task<int> RunTuningForTestAsync(string[] args) => RunTuningAsync(args, default);

    private static async Task<int> RunTuningAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover tuning show <drover.yaml> [--full] [--json]           What each overlay does to each rule (merged query preview) and stale/unmatched overlays.
              drover tuning catalog list [--json]                          Community false-positive fixes (with upstream issue links).
              drover tuning catalog export <id...|--all> [--out <overlays.yaml>] [--force] [--dry-run] [--json]  Write chosen fixes as an overlay file to add to drover.yaml 'overlays:'.
              drover tuning catalog match [--json]                         Which catalogue fixes apply to rules in the live workspace.
            """;
        if (args.Length == 0) return Err(usage);
        var sub0 = args[0].ToLowerInvariant();
        if (sub0 == "show")
        {
            if (args.Length < 2 || args[1].StartsWith("--")) return Err(usage);
            var opts = ParseOptions(args[2..], ["json", "full"], []);
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(args[1]);
            var rows = bundle.OverlayResults;
            if (opts.ContainsKey("json")) { PrintJson(rows.Select(r => new { r.RuleId, r.DisplayName, r.OverlayKey, r.Changes, r.Problem, query = bundle.AnalyticRules.FirstOrDefault(a => string.Equals(a.ResolveRuleId(), r.RuleId, StringComparison.OrdinalIgnoreCase))?.Query })); return rows.Any(r => r.Problem is not null) ? 2 : 0; }
            foreach (var r in rows)
            {
                Console.WriteLine($"  [{(r.Problem is null ? "applied" : "PROBLEM")}] {r.DisplayName} (overlay '{r.OverlayKey}'): {(r.Changes.Count == 0 ? "no change" : string.Join(", ", r.Changes))}{(r.Problem is null ? "" : $" -- {r.Problem}")}");
                if (opts.ContainsKey("full") && bundle.AnalyticRules.FirstOrDefault(a => string.Equals(a.ResolveRuleId(), r.RuleId, StringComparison.OrdinalIgnoreCase)) is { } rule) Console.WriteLine(string.Join('\n', rule.Query.Split('\n').Select(l => $"      {l}")));
            }
            Console.WriteLine($"{rows.Count(r => r.Problem is null)} overlay(s) applied, {rows.Count(r => r.Problem is not null)} problem(s).");
            return rows.Any(r => r.Problem is not null) ? 2 : 0;
        }
        if (sub0 != "catalog" || args.Length < 2) return Err(usage);
        var catalog = FpCatalogService.Load();
        switch (args[1].ToLowerInvariant())
        {
            case "list":
            {
                var listOpts = ParseOptions(args[2..], ["json"], []);
                if (listOpts.ContainsKey("json")) PrintJson(catalog.Entries);
                else foreach (var e in catalog.Entries) Console.WriteLine($"  {e.Id,-38} {e.Rule}\n      {e.Summary.Trim()}\n      source: {e.Source} (checked against v{e.CheckedVersion})");
                return 0;
            }
            case "export":
            {
                var ids = new List<string>(); var i = 2;
                while (i < args.Length && !args[i].StartsWith("--")) ids.Add(args[i++]);
                var opts = ParseOptions(args[i..], ["all", "dry-run", "force", "json"], ["out"]);
                var chosen = opts.ContainsKey("all") ? catalog.Entries : catalog.Entries.Where(e => ids.Contains(e.Id, StringComparer.OrdinalIgnoreCase)).ToList();
                var unknown = ids.Where(id => !catalog.Entries.Any(e => e.Id.Equals(id, StringComparison.OrdinalIgnoreCase))).ToList();
                if (unknown.Count > 0) return Err($"Unknown catalogue id(s): {string.Join(", ", unknown)}. See 'drover tuning catalog list'.");
                if (chosen.Count == 0) return Err("Name catalogue ids to export, or pass --all.");
                var dryRun = opts.ContainsKey("dry-run");
                var json = opts.ContainsKey("json");
                var exportedYaml = FpCatalogService.Export(chosen);
                if (!opts.TryGetValue("out", out var outPath))
                {
                    if (json) PrintJson(new { dryRun, count = chosen.Count, ids = chosen.Select(c => c.Id), yaml = exportedYaml });
                    else Console.WriteLine(exportedYaml);
                    return 0;
                }
                FpCatalogService.CheckExportTarget(Path.GetFullPath(outPath), exportedYaml, opts.ContainsKey("force"));
                if (!dryRun) WriteFile(outPath, exportedYaml, json ? null : $"{chosen.Count} overlay(s)");
                else if (!json) Console.WriteLine($"Would write {chosen.Count} overlay(s) -> {Path.GetFullPath(outPath)}");
                if (json) PrintJson(new { dryRun, count = chosen.Count, ids = chosen.Select(c => c.Id), outputPath = Path.GetFullPath(outPath) });
                return 0;
            }
            case "match":
            {
                var opts = ParseOptions(args[2..], ["json"], WsOpts);
                if (RequireTarget(opts, out var exit) is not { } target) return exit;
                using var client = CreateClient(target, opts);
                var live = await client.ListAnalyticRulesAsync(ct);
                var matches = catalog.Entries.SelectMany(e => live.Where(r => string.Equals(r.AlertRuleTemplateName, e.TemplateId, StringComparison.OrdinalIgnoreCase)).Select(r => (Entry: e, Rule: r))).ToList();
                if (opts.ContainsKey("json")) PrintJson(matches.Select(m => new { m.Entry.Id, rule = m.Rule.DisplayName, ruleId = m.Rule.ResolveRuleId(), m.Rule.Enabled, liveVersion = m.Rule.TemplateVersion, m.Entry.CheckedVersion, m.Entry.Source }));
                else { foreach (var (e, r) in matches) Console.WriteLine($"  {e.Id}: {r.DisplayName} ({(r.Enabled ? "enabled" : "disabled")}, v{r.TemplateVersion}; catalogue checked v{e.CheckedVersion})"); Console.WriteLine($"{matches.Count} catalogue fix(es) apply to this workspace."); }
                return 0;
            }
            default: return Err(usage);
        }
    }

    // ---------------- adopt / promote ----------------
    private static async Task<int> RunAdoptAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover adopt <drover.yaml> [--into <dir>] [--where-source custom|contenthub] [--dry-run] [--json]
                Brings portal-created analytic rules that the bundle does not manage into the repo as YAML (stable ids), so the next
                drift check is clean and future edits go through Git. Existing files are never overwritten. Use 'drover drift --absorb'
                for rules the repo already manages.
            """;
        if (args.Length == 0 || args[0].StartsWith("--")) return Err(usage);
        var opts = ParseOptions(args[1..], ["json", "dry-run"], [.. WsOpts, "into", "where-source"]);
        var orch = new BundleOrchestrator(); var manifestPath = Path.GetFullPath(args[0]); var manifest = orch.LoadManifest(manifestPath);
        var baseDir = Path.GetDirectoryName(manifestPath)!;
        var target = BuildTarget(manifest.Workspace, opts); if (!target.IsConfigured) return Err("Provide --subscription, --rg, and --workspace (or workspace in drover.yaml).");
        var bundle = orch.LoadBundleFor(manifest, baseDir, target, out var note);
        if (note is not null) Console.Error.WriteLine($"  note: {note}");
        using var client = CreateClient(target, opts);
        return await AdoptCoreAsync(client, bundle, manifest, manifestPath, opts, ct);
    }

    internal static async Task<int> AdoptCoreAsync(ISentinelClient client, DroverBundle bundle, DroverManifest manifest, string manifestPath, Dictionary<string, string> opts, CancellationToken ct)
    {
        var baseDir = Path.GetDirectoryName(manifestPath)!;
        // The first folder the manifest deploys; an entry can also be a pattern or a single file
        var into = opts.GetValueOrDefault("into") ?? manifest.AnalyticRules.FirstOrDefault(p => p.IndexOfAny(['*', '?']) < 0 && !IsRuleFile(p)) ?? "./analytic-rules";
        var intoFull = Path.GetFullPath(Path.IsPathRooted(into) ? into : Path.Combine(baseDir, into));
        var srcOpt = opts.GetValueOrDefault("where-source");
        if (srcOpt is not null && !srcOpt.Equals("contenthub", StringComparison.OrdinalIgnoreCase) && !srcOpt.Equals("custom", StringComparison.OrdinalIgnoreCase))
            return Err("--where-source must be 'contenthub' or 'custom'.");
        var filter = srcOpt is not null ? new RuleFilter { Source = srcOpt } : null;
        var adopt = new BundleOrchestrator().FindUnmanagedRules(manifest, baseDir, await client.ListAnalyticRulesAsync(ct), client.Target).Where(r => filter?.Matches(r) ?? true).OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        var results = new List<ItemDeploymentResult>(); var planned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in adopt)
        {
            var file = Path.Combine(intoFull, $"{BundleOrchestrator.SafeFileName(r.DisplayName)}-{ShortId(r.ResolveRuleId())}.yaml");
            // Another rule with the same title and the same start of the ID has that name
            if (planned.Contains(file) || (File.Exists(file) && !HoldsRule(file, r)))
                file = Path.Combine(intoFull, $"{BundleOrchestrator.SafeFileName(r.DisplayName)}-{DeterministicGuid.FromString(r.ResolveRuleId()).ToString("N")[..8]}.yaml");
            planned.Add(file);
            if (File.Exists(file)) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "Skipped", $"{file} exists")); continue; }
            if (DriftService.WithoutOverlay(r, bundle.Overlays, null, out var kept) is not { } vendor) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Skipped", kept)); continue; }
            if (!opts.ContainsKey("dry-run")) WriteFile(file, DriftService.SerializeRuleForRepo(vendor));
            results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, opts.ContainsKey("dry-run") ? "WouldAdopt" : "Adopted", Path.GetRelativePath(baseDir, file)));
        }
        static bool IsSameOrSubPath(string candidate, string root)
        {
            var normRoot = Path.TrimEndingDirectorySeparator(root);
            var normCandidate = Path.TrimEndingDirectorySeparator(candidate);
            var cmp = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return normCandidate.Equals(normRoot, cmp) || normCandidate.StartsWith(normRoot + Path.DirectorySeparatorChar, cmp);
        }
        static bool IsRuleFile(string path) => Path.GetExtension(path).ToLowerInvariant() is ".yaml" or ".yml" or ".json";
        static bool HoldsRule(string file, AnalyticRuleDefinition rule)
        {
            try { return Core.Loaders.ContentLoaders.LoadAnalyticRules(file).Any(x => x.ResolveRuleId().Equals(rule.ResolveRuleId(), StringComparison.OrdinalIgnoreCase)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { return false; }
        }
        // A pattern covers the folder it starts in, and the folders below when it has '**'
        bool PatternCovers(string pattern)
        {
            var cut = pattern.Replace('\\', '/').LastIndexOf('/', pattern.IndexOfAny(['*', '?']));
            var start = cut < 0 ? "." : pattern[..(cut + 1)]; var full = Path.GetFullPath(Path.IsPathRooted(start) ? start : Path.Combine(baseDir, start));
            return pattern.Contains("**", StringComparison.Ordinal) ? IsSameOrSubPath(intoFull, full) : IsSameOrSubPath(intoFull, full) && IsSameOrSubPath(full, intoFull);
        }
        var covered = manifest.AnalyticRules.Any(p => { if (p.IndexOfAny(['*', '?']) >= 0) return PatternCovers(p); var full = Path.GetFullPath(Path.IsPathRooted(p) ? p : Path.Combine(baseDir, p)); return IsSameOrSubPath(intoFull, full); });
        if (!covered && adopt.Count > 0) Console.Error.WriteLine($"  note: add '{Path.GetRelativePath(baseDir, intoFull)}' to analyticRules in {Path.GetFileName(manifestPath)} so plan/apply manage the adopted rules.");
        PrintResults(results, opts.ContainsKey("json"), opts.ContainsKey("dry-run"));
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private static async Task<int> RunPromoteAsync(string[] args, CancellationToken ct)
    {
        const string usage = """
            Usage:
              drover promote <rule selector...> --to-workspace <ws> [--to-rg <rg>] [--to-subscription <id>] [--to-cloud AzurePublic|AzureUSGovernment|AzureChina] [--overlays <file.yaml>] [--disabled] [--all-matches] [--no-gate] [--dry-run] [--json]
                Copies analytic rules from the source workspace (--subscription/--rg/--workspace) to another workspace, keeping the rule
                id (so promotion is idempotent), applying the target's overlay file, and compiling against the target's schema first (--no-gate skips that).
                A rule that is there already is replaced; --dry-run says which settings change.
            """;
        var selectors = new List<string>(); var i = 0;
        while (i < args.Length && !args[i].StartsWith("--")) selectors.Add(args[i++]);
        if (selectors.Count == 0) return Err(usage);
        var opts = ParseOptions(args[i..], ["json", "dry-run", "disabled", "all-matches", "no-gate"], [.. WsOpts, "to-workspace", "to-rg", "to-subscription", "to-cloud", "overlays"]);
        if (RequireTarget(opts, out var exit) is not { } source) return exit;
        var dest = new SentinelWorkspaceTarget
        {
            SubscriptionId = opts.GetValueOrDefault("to-subscription") ?? source.SubscriptionId,
            ResourceGroupName = opts.GetValueOrDefault("to-rg") ?? source.ResourceGroupName,
            WorkspaceName = opts.GetValueOrDefault("to-workspace") ?? "",
            ManagementEndpoint = opts.TryGetValue("to-cloud", out var tc) ? SentinelWorkspaceTarget.ResolveManagementEndpoint(tc) : source.ManagementEndpoint
        };
        if (!dest.IsConfigured) return Err(usage);
        if (string.Equals(ReconciliationEngine.BuildWorkspaceKey(source), ReconciliationEngine.BuildWorkspaceKey(dest), StringComparison.Ordinal))
            return Err("Source and target workspace are the same.");
        using var src = CreateClient(source, opts); using var dst = CreateClient(dest, opts);
        return await PromoteCoreAsync(src, dst, selectors, opts, ct);
    }

    internal static async Task<int> PromoteCoreAsync(ISentinelClient src, ISentinelClient dst, List<string> selectors, Dictionary<string, string> opts, CancellationToken ct)
    {
        if (src.Target.IsConfigured && dst.Target.IsConfigured &&
            string.Equals(ReconciliationEngine.BuildWorkspaceKey(src.Target), ReconciliationEngine.BuildWorkspaceKey(dst.Target), StringComparison.Ordinal))
            return Err("Source and target workspace are the same.");
        var sel = AnalyticRuleOperations.Select(await src.ListAnalyticRulesAsync(ct), selectors, opts.ContainsKey("all-matches"));
        if (!sel.IsComplete)
        {
            if (opts.ContainsKey("json")) PrintJson(new { error = "selector", notFound = sel.NotFound, ambiguous = sel.Ambiguous });
            foreach (var n in sel.NotFound) Console.Error.WriteLine($"No analytic rule matches '{n}'.");
            foreach (var (k, v) in sel.Ambiguous) Console.Error.WriteLine($"'{k}' matches {v.Count} rules (use --all-matches).");
            return 4;
        }
        var rules = sel.Rules.Select(r => DroverInternalClone(r)).ToList();
        var overlayNotes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (opts.TryGetValue("overlays", out var ov))
        {
            var overlayFile = OverlayService.LoadFiles([ov]);
            foreach (var w in overlayFile.Warnings) Console.Error.WriteLine($"  warning: {w}");
            foreach (var a in OverlayService.Apply(rules, overlayFile).Where(a => a.Problem is not null && a.RuleId != ""))
            {
                Console.Error.WriteLine($"  overlay '{a.OverlayKey}': {a.Problem}");
                overlayNotes[a.RuleId] = $"overlay '{a.OverlayKey}' was not fully applied: {a.Problem}";
            }
        }
        if (opts.ContainsKey("disabled")) foreach (var r in rules) r.Enabled = false;
        WorkspaceSchemaCache? schema = null; string? notChecked = null; var gate = !opts.ContainsKey("no-gate");
        if (gate)
        {
            try { schema = await dst.ExportWorkspaceSchemaAsync(ct); if (schema.Tables.Count == 0) schema = null; }
            catch (Exception ex) when (ex is not OperationCanceledException) { notChecked = ex.Message.Split('\n')[0].Trim(); }
        }
        var verdicts = gate ? UpstreamContentChecker.Check(rules, schema, new() { Functions = await UpstreamContentChecker.ListFunctionsAsync(dst, ct) }) : [];
        var notesByRule = rules.ToDictionary(r => r, r => overlayNotes.GetValueOrDefault(r.ResolveRuleId()), ReferenceEqualityComparer.Instance);
        var results = new List<ItemDeploymentResult>();
        var compared = BundleOrchestrator.CompareWithLive(rules, await dst.ListAnalyticRulesAsync(ct), dst.Target);
        for (var n = 0; n < compared.Count; n++)
        {
            var (r, operation, changes, twin) = compared[n];
            if (notChecked is not null) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Blocked", $"It could not be checked against the target, because its tables could not be read: {notChecked}. To promote without the check, pass --no-gate.")); continue; }
            if (operation == PlanOperation.Replace) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Blocked", $"The target has this rule as another kind, and Sentinel cannot change the kind of a rule. Delete it there first.")); continue; }
            var v = gate ? verdicts[n] : new UpstreamRuleVerdict(r.ResolveRuleId(), r.DisplayName, null, null, false, []);
            if (v.Blocking) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Blocked", string.Join("; ", v.Issues.Where(x => x.Severity == ValidationSeverity.Error).Select(x => x.Message)))); continue; }
            if (operation == PlanOperation.Unchanged) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "Unchanged", FirstNonEmpty(notesByRule[r], "The target already has it like this"))); continue; }
            var effect = operation == PlanOperation.Create
                ? twin is null ? null : $"the target also has '{twin.DisplayName}' ({twin.ResolveRuleId()}), so there will be two"
                : $"replaces the rule in the target; changes {changes}{(changes.Split(", ").Contains("enabled") ? $", so it is switched {(r.Enabled ? "on" : "off")}" : "")}";
            var note = FirstNonEmpty(string.Join("; ", new[] { effect, notesByRule[r], v.Issues.FirstOrDefault()?.Message }.Where(m => m is not null)));
            if (opts.ContainsKey("dry-run")) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "WouldPromote", note)); continue; }
            try { await dst.UpsertAnalyticRuleAsync(r, ct); results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "Promoted", note)); }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Failed", ex.Message.Split('\n')[0])); }
        }
        PrintResults(results, opts.ContainsKey("json"), opts.ContainsKey("dry-run"));
        return results.All(r => r.Succeeded) ? 0 : 1;
    }

    private static readonly YamlDotNet.Serialization.IDeserializer YamlDe = new YamlDotNet.Serialization.DeserializerBuilder().WithNamingConvention(YamlDotNet.Serialization.NamingConventions.CamelCaseNamingConvention.Instance).IgnoreUnmatchedProperties().Build();

    private static AnalyticRuleDefinition DroverInternalClone(AnalyticRuleDefinition r)
    {
        var c = YamlDe.Deserialize<AnalyticRuleDefinition>(YamlSer.Serialize(r));
        c.Id = r.ResolveRuleId(); c.Etag = null; c.SourcePath = null;
        return c;
    }
}
