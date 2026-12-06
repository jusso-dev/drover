using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.Cli;

/// <summary>Ingestion watchdog (<c>drover sources watchdog</c>) and per-table value ledger (<c>drover tables ledger|prices</c>).</summary>
public static partial class Program
{
    internal const string WatchdogUsage = """
        Usage:
          drover sources watchdog [--config <expected-sources.yaml>] [--no-discover] [--days 14] [--no-dcrs] [--no-metrics]
                                  [--snapshot <schema.json>] [--update-snapshot] [--out <dir>] [--inventory auto|datatable|watchlist]
                                  [--write-config <file>] [--json] [--summary <file.md>] [--sarif <file>] [--fail-on error|warning|info|none]
            Finds log sources that went silent: left-joins expected sources (config + auto-discovered steady tables and agents) against
            per-table / per-computer last-seen data, traces AMA -> DCR -> table (no associations, wrong region, no data, transformation
            errors), reads Operation and DCRLogErrors, spots WEF data landing in WindowsEvent while rules read SecurityEvent, compares the
            schema with a snapshot (--snapshot: written when the file does not exist, compared when it does), and flags enabled rules,
            hunts and workbooks that read empty or missing tables. Read-only.
            --out writes ONE analytic rule + one workbook (+ a watchlist CSV in watchlist mode) that keep checking every hour; deploy
            them with 'drover plan' / 'drover apply'. Exit 2 when a finding is at or above --fail-on (default error).
          drover sources watchdog --offline --config <file> --out <dir>   Generate the rule/workbook from the config alone (no workspace).
          drover sources watchdog --init <expected-sources.yaml>          Write a commented starter config.
        """;

    internal const string ExpectedSourcesTemplate = """
        # Drover expected log sources (drover sources watchdog). See docs/ingestion-watchdog.md.
        defaults:
          maxSilenceMinutes: 360       # longest silence before a source counts as broken (5-20160)
          severity: Medium             # Informational | Low | Medium | High (alert severity of the generated rule)
          owner: secops@contoso.com    # optional, shown in alerts
        autoDiscover:
          enabled: true                # add tables that reported on most of the last discoveryDays days, and steady agents
          discoveryDays: 7
          minActiveDays: 6
          sparseMaxSilenceMinutes: 1560   # threshold for discovered tables that report in daily batches
          heartbeat: true              # one expected source per steady computer in Heartbeat
          heartbeatMaxSilenceMinutes: 60
          maxComputers: 500
          excludeTables: []
        sources:
          - table: SigninLogs
            maxSilenceMinutes: 120
            severity: High
          - name: Domain controller security log
            table: SecurityEvent
            computer: DC01.contoso.com # per-computer check (column Computer)
            maxSilenceMinutes: 60
            severity: High
            owner: identity-team
          - name: Firewall deny traffic
            table: CommonSecurityLog
            filter: DeviceVendor == "Palo Alto Networks" and DeviceAction == "deny"   # one KQL predicate
            maxSilenceMinutes: 240
        """;

    internal static async Task<int> RunWatchdogAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseOptions(args, ["json", "no-discover", "no-dcrs", "no-metrics", "update-snapshot", "offline"], [.. WsOpts, "config", "days", "snapshot", "out", "inventory", "write-config", "summary", "sarif", "fail-on", "init"]);
        if (opts.TryGetValue("init", out var initPath))
        {
            if (File.Exists(initPath)) return Err($"{initPath} already exists; not overwriting.");
            WriteFile(initPath, ExpectedSourcesTemplate, "expected-sources config");
            return 0;
        }
        if (opts.ContainsKey("offline")) return WatchdogOffline(opts);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        using var client = CreateClient(target, opts);
        return await WatchdogCoreAsync(client, opts, null, ct);
    }

    internal static ExpectedSourcesConfig LoadWatchdogConfig(Dictionary<string, string> opts)
    {
        var cfg = opts.TryGetValue("config", out var cp) ? IngestionWatchdogService.LoadConfig(cp) : new ExpectedSourcesConfig();
        if (opts.ContainsKey("no-discover")) cfg.AutoDiscover.Enabled = false;
        return cfg;
    }

    private static int WatchdogOffline(Dictionary<string, string> opts)
    {
        if (!opts.ContainsKey("config") || !opts.ContainsKey("out")) return Err("--offline needs --config <expected-sources.yaml> and --out <dir>.");
        var cfg = LoadWatchdogConfig(opts);
        var warnings = new List<string>();
        var inv = IngestionWatchdogService.ResolveInventory(cfg, [], null, warnings);
        if (cfg.AutoDiscover.Enabled) warnings.Add("autoDiscover is ignored offline (no workspace); only the configured sources are embedded.");
        if (inv.Count == 0) return Err("The config lists no sources; nothing to generate.");
        var gen = WriteWatchdogArtifacts(inv, opts["out"], opts.GetValueOrDefault("inventory") ?? "auto", null, opts.ContainsKey("json"));
        foreach (var w in warnings.Concat(gen.Warnings)) Console.Error.WriteLine($"  warning: {w}");
        return gen.Valid ? 0 : 2;
    }

    internal static async Task<int> WatchdogCoreAsync(ISentinelClient client, Dictionary<string, string> opts, DateTimeOffset? now, CancellationToken ct)
    {
        var failOn = opts.GetValueOrDefault("fail-on") ?? "error";
        FindingsRenderer.ExitCode([], failOn); // validates the value before any work
        var o = new IngestionWatchdogOptions { Config = LoadWatchdogConfig(opts), TraceDcrs = !opts.ContainsKey("no-dcrs"), DcrMetrics = !opts.ContainsKey("no-metrics") };
        if (opts.TryGetValue("days", out var d)) { if (!int.TryParse(d, out var dd) || dd is < 1 or > 90) return Err("--days must be 1-90."); o.LookbackDays = dd; }
        var snapshotPath = opts.GetValueOrDefault("snapshot");
        if (snapshotPath is not null)
        {
            o.CaptureSchema = true;
            if (File.Exists(snapshotPath)) o.BaselineSchema = KustoSchemaValidator.LoadSchemaCache(snapshotPath);
        }
        var report = await IngestionWatchdogService.RunAsync(client, o, now, ct);
        var json = opts.ContainsKey("json");

        if (snapshotPath is not null && report.CurrentSchema is { Tables.Count: > 0 } cur && (o.BaselineSchema is null || opts.ContainsKey("update-snapshot")))
        {
            KustoSchemaValidator.SaveSchemaCache(cur, snapshotPath);
            if (!json) Console.WriteLine($"{(o.BaselineSchema is null ? "Wrote" : "Updated")} schema snapshot ({cur.Tables.Count} tables) -> {Path.GetFullPath(snapshotPath)}");
        }
        if (opts.TryGetValue("write-config", out var wc))
        {
            var written = new ExpectedSourcesConfig { Defaults = o.Config.Defaults, AutoDiscover = new() { Enabled = false }, Sources = report.Inventory.Select(s => new ExpectedSource { Name = s.Name, Table = s.Table, Computer = s.Computer, Filter = s.Filter, MaxSilenceMinutes = s.MaxSilenceMinutes, Severity = s.Severity, Owner = s.Owner }).ToList() };
            WriteFile(wc, "# Expected sources written by 'drover sources watchdog --write-config' (config + discovered). Edit, then pass with --config.\n" + IngestionWatchdogService.SerializeConfig(written), json ? null : "expected-sources config");
        }
        (bool Valid, List<string> Warnings)? gen = null;
        if (opts.TryGetValue("out", out var outDir))
        {
            if (report.Inventory.Count == 0) report.Warnings.Add("Nothing generated: the expected-source inventory is empty.");
            else gen = WriteWatchdogArtifacts(report.Inventory, outDir, opts.GetValueOrDefault("inventory") ?? "auto", report.WorkspaceName, json);
        }
        if (gen is { } g) report.Warnings.AddRange(g.Warnings);

        var title = $"Ingestion watchdog: {report.WorkspaceName}";
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, RenderWatchdogMarkdown(report, title), json ? null : "watchdog summary");
        if (opts.TryGetValue("sarif", out var sf)) WriteFile(sf, FindingsRenderer.RenderSarif("drover-watchdog", DroverVersion, report.Findings), json ? null : "SARIF findings");
        var code = FindingsRenderer.ExitCode(report.Findings, failOn);
        if (gen is { Valid: false }) code = Math.Max(code, 2);
        if (json)
        {
            PrintJson(new
            {
                report.WorkspaceName, report.GeneratedAt, report.LookbackDays, failOn, exitCode = code,
                errors = report.Findings.Count(f => f.Severity == "Error"), warnings = report.Findings.Count(f => f.Severity == "Warning"),
                report.Findings, report.Sources, report.Dcrs, report.SchemaTablesCompared, notes = report.Warnings
            });
            return code;
        }
        var silent = report.Sources.Where(s => s.Status != "OK").ToList();
        Console.WriteLine($"Expected sources: {report.Sources.Count} ({report.Sources.Count(s => s.Origin == "config")} configured, {report.Sources.Count(s => s.Origin == "discovered")} discovered); {report.Sources.Count(s => s.Status == "OK")} OK, {silent.Count(s => s.Status == "Silent")} silent, {silent.Count(s => s.Status == "NoData")} no data, {silent.Count(s => s.Status == "Unknown")} unknown.");
        foreach (var s in silent.OrderBy(s => s.Status).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Take(50))
            Console.WriteLine($"  [{s.Status,-7}] {s.Name,-50} last {(s.LastSeen is { } l ? l.ToString("u") : "never"),-20} threshold {s.MaxSilenceMinutes}m{(s.Owner is null ? "" : $"  owner {s.Owner}")}");
        foreach (var dcr in report.Dcrs) Console.WriteLine($"  DCR {dcr.Name} ({dcr.Location}) assoc={dcr.AssociationCount?.ToString() ?? "n/a"} {string.Join(",", dcr.Streams)} -> {string.Join(",", dcr.Tables)}{(dcr.TablesWithoutData.Count > 0 ? $"  NO DATA: {string.Join(",", dcr.TablesWithoutData)}" : "")}");
        foreach (var f in FindingsRenderer.Ordered(report.Findings))
        {
            Console.WriteLine($"  P{f.EffectivePriority} [{f.Severity}] {f.Code} {f.Area}/{f.Subject}: {f.Message}");
            if (f.Fix is not null) Console.WriteLine($"      fix: {f.Fix}");
        }
        foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
        Console.WriteLine($"{title}: {report.Findings.Count(f => f.Severity == "Error")} error(s), {report.Findings.Count(f => f.Severity == "Warning")} warning(s), {report.Findings.Count(f => f.Severity == "Info")} info (fail-on {failOn}).");
        return code;
    }

    private static string RenderWatchdogMarkdown(IngestionWatchdogReport r, string title)
    {
        var sb = new System.Text.StringBuilder(FindingsRenderer.RenderMarkdown(title, r.Findings, r.Warnings));
        var bad = r.Sources.Where(s => s.Status != "OK").ToList();
        sb.AppendLine().AppendLine($"### Expected sources ({r.Sources.Count}, {bad.Count} not OK)").AppendLine();
        sb.AppendLine("| Source | Table | Status | Last data | Silent (min) | Threshold | Owner | Origin |").AppendLine("|---|---|---|---|---:|---:|---|---|");
        foreach (var s in bad.Concat(r.Sources.Where(s => s.Status == "OK")).Take(200))
            sb.AppendLine($"| {s.Name.Replace("|", "\\|")} | {s.Table} | {s.Status} | {s.LastSeen:u} | {s.SilentMinutes} | {s.MaxSilenceMinutes} | {s.Owner} | {s.Origin} |");
        return sb.ToString();
    }

    private static (bool Valid, List<string> Warnings) WriteWatchdogArtifacts(List<ExpectedSource> inv, string outDir, string mode, string? ws, bool quiet)
    {
        var art = IngestionWatchdogService.Generate(inv, mode, ws);
        var rulePath = Path.Combine(outDir, "ingestion-watchdog.rule.yaml");
        WriteFile(rulePath, art.RuleYaml, quiet ? null : "watchdog analytic rule");
        WriteFile(Path.Combine(outDir, "ingestion-watchdog.workbook.json"), art.WorkbookJson, quiet ? null : "watchdog workbook");
        if (art.WatchlistCsv is { } csv) WriteFile(Path.Combine(outDir, "expected-sources.csv"), csv, quiet ? null : $"watchlist '{IngestionWatchdogService.WatchlistAlias}'");
        WriteFile(Path.Combine(outDir, "drover-snippet.yaml"), art.ManifestSnippet, quiet ? null : "drover.yaml snippet");
        // Same validation 'drover plan' runs, so a generated file never fails at deploy time.
        var v = new ContentValidator();
        var report = v.ValidateAnalyticRule(art.Rule); v.ValidateWorkbook(art.Workbook, report);
        var warnings = new List<string>(art.Warnings);
        foreach (var i in report.Issues) warnings.Add($"generated {i.ResourceType}: [{i.Severity}] {i.Code} {i.Message}");
        if (!quiet) Console.WriteLine($"Generated 1 analytic rule ({art.InventoryMode} inventory, {inv.Count} source(s)) + 1 workbook -> {Path.GetFullPath(outDir)}. Add drover-snippet.yaml entries to drover.yaml, then 'drover plan' / 'drover apply'.");
        return (report.IsValid && art.Rule.Query.Length <= 10000, warnings);
    }

    // ---------------- tables ledger / prices ----------------

    internal const string LedgerUsage = """
          drover tables ledger [--days 30] [--prices <prices.yaml>] [--table <name>] [--top 50] [--no-workbooks] [--json] [--csv <file>] [--summary <file.md>]
            Per-table value ledger: GB/day and cost (Usage), plan, which rules/hunts/workbooks/parsers use it, share of volume, known noisy
            tables, and a tier recommendation that lists the detections you would lose (enabled analytics rules need the Analytics plan).
            Costs use PLACEHOLDER prices unless --prices is given.
          drover tables prices [--out <prices.yaml>]     Print (or write) a price-file template to fill with your effective per-GB rates.
        """;

    internal static async Task<int> RunTablesLedgerAsync(string[] args, CancellationToken ct)
    {
        var opts = ParseOptions(args, ["json", "no-workbooks"], [.. WsOpts, "days", "prices", "table", "top", "csv", "summary"]);
        if (RequireTarget(opts, out var exit) is not { } target) return exit;
        using var client = CreateClient(target, opts);
        return await LedgerCoreAsync(client, opts, ct);
    }

    internal static int RunTablesPrices(string[] args)
    {
        var opts = ParseOptions(args, [], ["out"]);
        if (!opts.TryGetValue("out", out var p)) { Console.WriteLine(ValueLedgerService.PriceBookTemplate()); return 0; }
        if (File.Exists(p)) return Err($"{p} already exists; not overwriting.");
        WriteFile(p, ValueLedgerService.PriceBookTemplate(), "price file template");
        return 0;
    }

    internal static async Task<int> LedgerCoreAsync(ISentinelClient client, Dictionary<string, string> opts, CancellationToken ct)
    {
        var o = new ValueLedgerOptions { IncludeWorkbooks = !opts.ContainsKey("no-workbooks") };
        if (opts.TryGetValue("days", out var d)) { if (!int.TryParse(d, out var dd) || dd is < 1 or > 90) return Err("--days must be 1-90."); o.Days = dd; }
        var top = 50;
        if (opts.TryGetValue("top", out var t) && (!int.TryParse(t, out top) || top < 1)) return Err("--top must be a positive integer.");
        if (opts.TryGetValue("prices", out var pp)) o.Prices = ValueLedgerService.LoadPrices(pp);
        var report = await ValueLedgerService.BuildAsync(client, o, ct);
        if (opts.TryGetValue("table", out var only)) report.Tables = report.Tables.Where(e => e.Table.Equals(only, StringComparison.OrdinalIgnoreCase)).ToList();
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("csv", out var csv)) WriteFile(csv, ValueLedgerService.RenderCsv(report), json ? null : "ledger CSV");
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, ValueLedgerService.RenderMarkdown(report, top), json ? null : "ledger summary");
        if (json) { PrintJson(report); return 0; }
        var cur = report.Prices.Currency;
        Console.WriteLine($"  {"Table",-40} {"Plan",-10} {"GB/day",9} {"Share",7} {cur + "/day",10}  rules hunts wbks  recommendation");
        foreach (var e in report.Tables.Take(top))
        {
            Console.WriteLine($"  {e.Table + (e.KnownNoisy ? " *" : ""),-40} {e.Plan,-10} {e.BillableGbPerDay,9:0.###} {e.VolumeShare,7:P1} {(e.CostPerDay is { } c ? c.ToString("0.##") : "?"),10}  {e.EnabledRules.Count,5} {e.HuntingQueries.Count,5} {e.Workbooks.Count,4}  {e.Recommendation}{(e.RecommendedPlan is { } rp && !rp.Equals(e.Plan, StringComparison.OrdinalIgnoreCase) ? $" -> {rp}" : "")}{(e.EstimatedSavingPerDay is { } s ? $" (save ~{s:0.##}/day)" : "")}");
            if (opts.ContainsKey("table"))
            {
                Console.WriteLine($"      {e.Reason}");
                foreach (var r in e.DetectionsYouWouldLose) Console.WriteLine($"      would lose: {r}");
                if (e.NoisyNote is not null) Console.WriteLine($"      noisy: {e.NoisyNote}");
            }
        }
        if (report.Tables.Count > top) Console.WriteLine($"  ... {report.Tables.Count - top} more (--top, --csv or --json for all)");
        foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
        Console.WriteLine($"{report.Tables.Count} table(s), {report.TotalBillableGbPerDay:0.###} billable GB/day{(report.TotalCostPerDay is { } tc ? $", ~{tc:0.##} {cur}/day{(report.Prices.IsPlaceholder ? " (PLACEHOLDER prices)" : "")}" : "")}. * = known noisy table.");
        return 0;
    }
}
