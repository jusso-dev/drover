using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary><c>drover fleet</c>: MSSP / multi-workspace dashboard (read-only).</summary>
public static partial class Program
{
    internal const string FleetUsage = """
        Usage:
          drover fleet discover [--subscriptions <id,id>] [--out <targets.yaml>] [--json]
              List every Sentinel workspace this identity can read, including Azure Lighthouse delegated subscriptions, as a targets file.
          drover fleet report [<drover.yaml>] [--targets-file <targets.yaml> | --discover] [--html <dashboard.html>] [--out-json <fleet.json>]
                              [--summary <file.md>] [--days 7] [--price-per-gb <n>] [--currency USD] [--concurrency 8]
                              [--queries-per-30s 180] [--workspace-timeout-min 10] [--only drift,health,ingestion,cutover,content,cost]
                              [--expected-sources <expected-sources.yaml>] [--fail-on critical|warning|none] [--json]
              Per workspace: drift against the repo (needs drover.yaml), rule health, ingestion health (the 'sources watchdog' checks,
              with --expected-sources applied to every workspace), Defender cutover readiness,
              Content Hub version skew across the fleet, and billable volume / cost. Fans out one workspace at a time per worker (no
              cross-workspace queries, so no 100-workspace cap), shares a Log Analytics query budget across the run, retries throttled
              sections and records failures per section. Writes a self-contained HTML dashboard (no server, no external assets) and
              JSON for pipeline artifacts. Exit 2 when any workspace is at or above --fail-on (default critical). Never writes to Azure.
        """;

    internal static async Task<int> RunFleetCommandAsync(string[] args, CancellationToken ct, Func<SentinelWorkspaceTarget, ISentinelClient>? clientFactory = null)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help") return Err(FleetUsage);
        var sub = args[0];
        if (sub == "discover")
        {
            var opts = ParseOptions(args[1..], ["json"], ["subscriptions", "out", "token"]);
            var filter = opts.GetValueOrDefault("subscriptions")?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var arm = clientFactory?.Invoke(new() { WorkspaceName = "(discovery)" }) ?? CreateClient(new SentinelWorkspaceTarget { WorkspaceName = "(discovery)" }, opts);
            try
            {
                var (found, warnings) = await FleetService.DiscoverAsync(arm, filter is null ? null : filter.Contains, 8, ct);
                foreach (var w in warnings) Console.Error.WriteLine($"  warning: {w}");
                var yaml = YamlSer.Serialize(new TargetsFileDocument { Targets = found });
                if (opts.TryGetValue("out", out var outPath)) WriteFile(outPath, yaml, $"{found.Count} target(s)");
                if (opts.ContainsKey("json")) PrintJson(new { targets = found, warnings });
                else if (!opts.ContainsKey("out")) Console.WriteLine(yaml);
                return 0;
            }
            finally { if (clientFactory is null) (arm as IDisposable)?.Dispose(); }
        }
        if (sub != "report") return Err($"Unknown fleet subcommand '{sub}'.\n{FleetUsage}");

        var manifestPath = args.Length > 1 && !args[1].StartsWith("--") ? args[1] : null;
        var o2 = ParseOptions(args[(manifestPath is null ? 1 : 2)..], ["json", "discover"],
            ["targets-file", "html", "out-json", "summary", "days", "price-per-gb", "currency", "concurrency", "queries-per-30s", "workspace-timeout-min", "only", "fail-on", "subscriptions", "token", "expected-sources"]);
        var failOn = o2.GetValueOrDefault("fail-on") ?? "critical";
        if (failOn is not ("critical" or "warning" or "none")) return Err("--fail-on must be critical, warning or none.");
        var fo = new FleetOptions { Currency = o2.GetValueOrDefault("currency") ?? "USD", Progress = o2.ContainsKey("json") ? null : m => Console.Error.WriteLine(m) };
        if (o2.TryGetValue("days", out var ds)) { if (!int.TryParse(ds, out var d) || d is < 1 or > 90) return Err("--days must be 1-90."); fo.Days = d; }
        if (o2.TryGetValue("price-per-gb", out var pp)) { if (!double.TryParse(pp, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var p) || p < 0) return Err("--price-per-gb must be a non-negative number."); fo.PricePerGb = p; }
        if (o2.TryGetValue("concurrency", out var cs)) { if (!int.TryParse(cs, out var c) || c is < 1 or > 64) return Err("--concurrency must be 1-64."); fo.MaxConcurrency = c; }
        if (o2.TryGetValue("queries-per-30s", out var qs)) { if (!int.TryParse(qs, out var q) || q is < 1 or > 200) return Err("--queries-per-30s must be 1-200 (Azure Monitor allows 200 per user)."); fo.QueriesPerWindow = q; }
        if (o2.TryGetValue("workspace-timeout-min", out var wt)) { if (!int.TryParse(wt, out var m) || m is < 1 or > 120) return Err("--workspace-timeout-min must be 1-120."); fo.WorkspaceTimeout = TimeSpan.FromMinutes(m); }
        if (o2.TryGetValue("expected-sources", out var es)) fo.ExpectedSources = IngestionWatchdogService.LoadConfig(es);
        if (o2.TryGetValue("only", out var only))
        {
            var set = only.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var unknown = set.Except(["drift", "health", "ingestion", "cutover", "content", "cost"], StringComparer.OrdinalIgnoreCase).ToList();
            if (unknown.Count > 0) return Err($"Unknown --only section(s): {string.Join(", ", unknown)}.");
            fo.Drift = set.Contains("drift"); fo.RuleHealth = set.Contains("health"); fo.Ingestion = set.Contains("ingestion"); fo.Cutover = set.Contains("cutover"); fo.ContentVersions = set.Contains("content"); fo.Cost = set.Contains("cost");
        }

        DroverManifest? manifest = null;
        if (manifestPath is not null) { manifest = new BundleOrchestrator().LoadManifest(manifestPath); fo.Manifest = manifest; fo.ManifestBaseDir = Path.GetDirectoryName(Path.GetFullPath(manifestPath)); }
        List<WorkspaceTargetConfig> targets;
        var runWarnings = new List<string>();
        if (o2.TryGetValue("targets-file", out var tf)) targets = MultiWorkspaceOrchestrator.LoadTargetsFile(tf);
        else if (o2.ContainsKey("discover"))
        {
            var arm = clientFactory?.Invoke(new() { WorkspaceName = "(discovery)" }) ?? CreateClient(new SentinelWorkspaceTarget { WorkspaceName = "(discovery)" }, o2);
            try
            {
                var filter = o2.GetValueOrDefault("subscriptions")?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
                (targets, runWarnings) = await FleetService.DiscoverAsync(arm, filter is null ? null : filter.Contains, 8, ct);
            }
            finally { if (clientFactory is null) (arm as IDisposable)?.Dispose(); }
        }
        else targets = manifest?.Targets ?? [];
        if (targets.Count == 0) return Err("No workspaces: pass --targets-file, --discover, or a drover.yaml with 'targets:'.\n" + FleetUsage);
        if (fo.Drift && manifest is null) fo.Drift = false;

        var report = await FleetService.RunAsync(targets, clientFactory ?? (t => CreateClient(t, o2)), fo, DroverVersion, ct);
        report.Warnings.AddRange(runWarnings);
        if (manifest is null) report.Warnings.Add("Drift not checked: pass a drover.yaml to compare each workspace with the repo.");

        var json = JsonSerializer.Serialize(report, AgentJson);
        if (o2.TryGetValue("html", out var hp)) WriteFile(hp, FleetDashboardRenderer.Render(report), "fleet dashboard");
        if (o2.TryGetValue("out-json", out var oj)) WriteFile(oj, json, "fleet JSON");
        if (o2.TryGetValue("summary", out var sp)) WriteFile(sp, RenderFleetMarkdown(report), "fleet summary");
        if (o2.ContainsKey("json")) Console.WriteLine(json);
        else
        {
            foreach (var w in report.Workspaces.OrderBy(w => w.Overall switch { "critical" => 0, "warning" => 1, "unknown" => 2, _ => 3 }))
                Console.WriteLine($"  {w.Overall,-8} {w.Name}{(w.Partial ? " (partial)" : "")}: " + string.Join(" | ", w.Sections.Zip(["drift", "health", "ingestion", "cutover", "content", "cost"]).Where(x => x.First.Status != "skipped").Select(x => $"{x.Second} {x.First.Status}")));
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"Fleet: {report.Workspaces.Count} workspace(s): {report.Count("critical")} critical, {report.Count("warning")} warning, {report.Count("unknown")} unknown, {report.Count("good")} good. Read-only.");
        }
        return failOn switch
        {
            "none" => 0,
            "warning" => report.Workspaces.Any(w => w.Overall is "critical" or "warning") ? 2 : 0,
            _ => report.Workspaces.Any(w => w.Overall == "critical") ? 2 : 0
        };
    }

    internal static string RenderFleetMarkdown(FleetReport r)
    {
        var sb = new System.Text.StringBuilder($"## Sentinel fleet: {r.Workspaces.Count} workspaces\n\n{r.Count("critical")} critical, {r.Count("warning")} warning, {r.Count("unknown")} unknown, {r.Count("good")} good.\n\n");
        sb.AppendLine("| Workspace | Overall | Drift | Rule health | Ingestion | Cutover | Content | GB/day |").AppendLine("|---|---|---|---|---|---|---|---:|");
        static string C(FleetSection s) => s.Status == "skipped" ? "" : $"{s.Status}{(s.Error is null ? "" : " (could not check)")}";
        foreach (var w in r.Workspaces.OrderBy(w => w.Overall switch { "critical" => 0, "warning" => 1, "unknown" => 2, _ => 3 }).ThenBy(w => w.Name, StringComparer.OrdinalIgnoreCase))
            sb.AppendLine($"| {w.Name.Replace("|", "\\|")} | {w.Overall} | {C(w.Drift)} | {C(w.RuleHealth)} | {C(w.Ingestion)} | {C(w.Cutover)} | {C(w.ContentVersions)} | {w.Cost.Metrics.GetValueOrDefault("gbPerDay"):0.##} |");
        foreach (var w in r.Warnings) sb.AppendLine().Append("> ").AppendLine(w);
        return sb.ToString();
    }
}
