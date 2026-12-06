using System.Text;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary><c>drover doctor cutover</c>: Defender-portal cutover audit of one or many workspaces (read-only; optional patch files).</summary>
public static partial class Program
{
    internal const string CutoverUsage = """
        Usage:
          drover doctor cutover [<drover.yaml>] [workspace flags | --targets-file <targets.yaml>] [--playbook-rg <rg>[,<rg>]] [--days 30]
                                [--price-per-gb <n>] [--currency USD] [--no-graph] [--patch-dir <dir>] [--concurrency 4]
                                [--summary <file.md>] [--sarif <file.sarif>] [--out-json <file.json>] [--fail-on error|warning|info|none] [--json]
            Read-only audit of what breaks when Sentinel moves to the Defender portal (Azure portal retires 31 Mar 2027; MDE/XDR
            Advanced Hunting APIs stop 1 Feb 2027). Checks automation rules on title / provider / description, alert-only rules,
            duplicate rule titles, Microsoft incident creation rules, correlation (#DONT_CORR#) candidates, playbooks calling
            retiring APIs or reading changed fields, API/manual incidents that will not sync, connectors onboarding switches (with
            ingestion cost), Sentinel RBAC -> unified RBAC (and groups that are not security-enabled), and workspace manager.
            With a drover.yaml, repo rules are linted too and --patch-dir writes repo-ready fixes. Workspaces come from the flags,
            the manifest's targets:, or --targets-file. Exit 2 when any finding is at or above --fail-on (default error).
        """;

    internal static async Task<int> RunDoctorCutoverAsync(string[] args, CancellationToken ct, Func<SentinelWorkspaceTarget, ISentinelClient>? clientFactory = null)
    {
        var manifestPath = args.Length > 0 && !args[0].StartsWith("--") ? args[0] : null;
        var opts = ParseOptions(args[(manifestPath is null ? 0 : 1)..], ["json", "no-graph"],
            [.. WsOpts, "targets-file", "playbook-rg", "days", "price-per-gb", "currency", "patch-dir", "concurrency", "summary", "sarif", "out-json", "fail-on"]);
        var failOn = opts.GetValueOrDefault("fail-on") ?? "error";
        if (failOn is not ("error" or "warning" or "info" or "none")) return Err("--fail-on must be error, warning, info or none.");
        var o = new CutoverAuditOptions { CheckGroups = !opts.ContainsKey("no-graph"), Currency = opts.GetValueOrDefault("currency") ?? "USD", PatchDirectory = opts.GetValueOrDefault("patch-dir") };
        if (opts.TryGetValue("days", out var ds)) { if (!int.TryParse(ds, out var d) || d is < 1 or > 90) return Err("--days must be 1-90."); o.Days = d; }
        if (opts.TryGetValue("price-per-gb", out var pp)) { if (!double.TryParse(pp, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var p) || p < 0) return Err("--price-per-gb must be a non-negative number."); o.PricePerGb = p; }
        if (!TryParseConcurrency(opts, 4, out var conc)) return 1;

        DroverManifest? manifest = null;
        if (manifestPath is not null) { var orch = new BundleOrchestrator(); manifest = orch.LoadManifest(manifestPath); o.Bundle = orch.LoadBundle(manifest, Path.GetDirectoryName(Path.GetFullPath(manifestPath))!); }

        // Targets: explicit flags win, else targets file, else manifest targets, else manifest workspace / env vars.
        var targets = new List<(string Name, SentinelWorkspaceTarget Target)>();
        var single = BuildTarget(manifest?.Workspace, opts);
        if (opts.ContainsKey("workspace") || (!opts.ContainsKey("targets-file") && (manifest?.Targets is not { Count: > 0 })))
        { if (single.IsConfigured) targets.Add((single.WorkspaceName, single)); }
        else
            foreach (var t in opts.TryGetValue("targets-file", out var tf) ? MultiWorkspaceOrchestrator.LoadTargetsFile(tf) : manifest!.Targets)
                targets.Add((string.IsNullOrWhiteSpace(t.Name) ? t.WorkspaceName : t.Name, FleetTarget(t)));
        if (targets.Count == 0) return Err("Provide --subscription/--rg/--workspace, a drover.yaml with workspace or targets, or --targets-file.\n" + CutoverUsage);

        var rgs = (opts.GetValueOrDefault("playbook-rg") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var reports = new CutoverAuditReport[targets.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, targets.Count), new ParallelOptions { MaxDegreeOfParallelism = conc, CancellationToken = ct }, async (i, tok) =>
        {
            var (name, target) = targets[i];
            var wo = new CutoverAuditOptions
            {
                CheckGroups = o.CheckGroups, Currency = o.Currency, Days = o.Days, PricePerGb = o.PricePerGb, Bundle = o.Bundle,
                PatchDirectory = o.PatchDirectory is null ? null : targets.Count == 1 ? o.PatchDirectory : Path.Combine(o.PatchDirectory, SafeName(name)),
                PlaybookScopes = rgs.Select(rg => rg.StartsWith('/') ? rg : $"/subscriptions/{target.SubscriptionId}/resourceGroups/{rg}").ToList()
            };
            var client = clientFactory?.Invoke(target) ?? CreateClient(target, opts);
            try { reports[i] = await DefenderCutoverService.AuditAsync(client, wo, tok); }
            catch (Exception ex) when (ex is not OperationCanceledException) { reports[i] = new() { WorkspaceName = target.WorkspaceName, Warnings = [$"Audit failed: {ex.Message.Split('\n')[0]}"] }; }
            finally { if (clientFactory is null) (client as IDisposable)?.Dispose(); }
            reports[i].Tenant = name;
        });

        var all = reports.SelectMany(r => r.Findings).ToList();
        if (targets.Count == 1) all = all.Select(x => x with { Workspace = null }).ToList();
        var md = RenderCutoverMarkdown(reports, all);
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, md, "cutover audit summary");
        if (opts.TryGetValue("sarif", out var sf)) WriteFile(sf, FindingsRenderer.RenderSarif("drover-cutover", DroverVersion, all), "cutover SARIF");
        var jsonDoc = new { generatedAt = DateTimeOffset.UtcNow, azurePortalRetirement = "2027-03-31", huntingApiRetirement = "2027-02-01", errors = all.Count(f => f.Severity == "Error"), warnings = all.Count(f => f.Severity == "Warning"), workspaces = reports.Select(r => new { r.Tenant, r.WorkspaceName, r.ReadinessScore, r.ErrorCount, r.WarningCount, r.DaysToPortalRetirement, r.DaysToHuntingApiRetirement, findings = FindingsRenderer.Ordered(r.Findings), r.RbacMappings, r.ConnectorCosts, r.PatchFiles, r.Warnings }) };
        if (opts.TryGetValue("out-json", out var oj)) WriteFile(oj, System.Text.Json.JsonSerializer.Serialize(jsonDoc, AgentJson), "cutover JSON");
        if (opts.ContainsKey("json")) PrintJson(jsonDoc);
        else
        {
            foreach (var r in reports)
            {
                Console.WriteLine($"== {r.Tenant} ({r.WorkspaceName}): readiness {r.ReadinessScore}/100, {r.ErrorCount} error(s), {r.WarningCount} warning(s); Azure portal retires in {r.DaysToPortalRetirement} day(s), Advanced Hunting API in {r.DaysToHuntingApiRetirement}");
                foreach (var f in FindingsRenderer.Ordered(r.Findings))
                {
                    Console.WriteLine($"  P{f.EffectivePriority} [{f.Severity}] {f.Code} {f.Area}/{f.Subject}: {f.Message}");
                    if (f.Fix is not null) Console.WriteLine($"      fix: {f.Fix}");
                    if (f.PatchFile is not null) Console.WriteLine($"      patch: {f.PatchFile}");
                }
                foreach (var w in r.Warnings) Console.Error.WriteLine($"  warning: {w}");
            }
            Console.WriteLine($"Cutover audit: {targets.Count} workspace(s), {all.Count(f => f.Severity == "Error")} error(s), {all.Count(f => f.Severity == "Warning")} warning(s), {reports.Sum(r => r.PatchFiles.Count)} patch file(s). Nothing was changed.");
        }
        return FindingsRenderer.ExitCode(all, failOn);
    }

    private static SentinelWorkspaceTarget FleetTarget(WorkspaceTargetConfig t) => new()
    {
        SubscriptionId = t.SubscriptionId, ResourceGroupName = t.ResourceGroupName, WorkspaceName = t.WorkspaceName, Location = t.Location,
        ManagementEndpoint = (t.Cloud?.Trim().ToLowerInvariant()) switch { "azureusgovernment" or "usgov" => "https://management.usgovcloudapi.net", "azurechina" or "china" => "https://management.chinacloudapi.cn", _ => "https://management.azure.com" }
    };

    internal static string RenderCutoverMarkdown(IReadOnlyList<CutoverAuditReport> reports, List<DoctorFinding> all)
    {
        var first = reports.FirstOrDefault();
        var sb = new StringBuilder(FindingsRenderer.RenderMarkdown(reports.Count == 1 ? $"Defender portal cutover audit: `{first?.WorkspaceName}`" : $"Defender portal cutover audit: {reports.Count} workspaces", all,
            [$"Azure-portal Sentinel retires 31 Mar 2027 ({first?.DaysToPortalRetirement} days). MDE/XDR Advanced Hunting APIs stop 1 Feb 2027 ({first?.DaysToHuntingApiRetirement} days).", "Read-only audit. Live-tenant validation of these checks is pending; see docs/defender-cutover.md."]));
        if (reports.Count > 1)
        {
            sb.AppendLine().AppendLine("### Readiness by workspace").AppendLine().AppendLine("| Target | Workspace | Score | Errors | Warnings |").AppendLine("|---|---|---:|---:|---:|");
            foreach (var r in reports.OrderBy(r => r.ReadinessScore)) sb.AppendLine($"| {r.Tenant} | {r.WorkspaceName} | {r.ReadinessScore} | {r.ErrorCount} | {r.WarningCount} |");
        }
        var maps = reports.SelectMany(r => r.RbacMappings.Select(m => (r.WorkspaceName, m))).ToList();
        if (maps.Count > 0)
        {
            sb.AppendLine().AppendLine("### Sentinel RBAC -> Defender unified RBAC").AppendLine().AppendLine("| Workspace | Principal | Type | Sentinel role | Unified RBAC | Problem |").AppendLine("|---|---|---|---|---|---|");
            foreach (var (ws, m) in maps) sb.AppendLine($"| {ws} | {m.PrincipalName ?? m.PrincipalId} | {m.PrincipalType} | {m.SentinelRole} | {m.UnifiedRbac.Replace("|", "\\|")} | {m.GroupProblem} |");
        }
        var costs = reports.SelectMany(r => r.ConnectorCosts.Select(c => (r.WorkspaceName, c))).ToList();
        if (costs.Count > 0)
        {
            sb.AppendLine().AppendLine("### Defender XDR streamed tables (billed ingestion)").AppendLine().AppendLine("| Workspace | Table | Product | GB/day | Cost/day |").AppendLine("|---|---|---|---:|---:|");
            foreach (var (ws, c) in costs.OrderByDescending(x => x.c.GbPerDay)) sb.AppendLine($"| {ws} | {c.Table} | {c.Source} | {c.GbPerDay:0.###} | {(c.CostPerDay is { } v ? v.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture) : "")} |");
        }
        var warns = reports.SelectMany(r => r.Warnings.Select(w => $"{r.WorkspaceName}: {w}")).ToList();
        if (warns.Count > 0) { sb.AppendLine().AppendLine("### Could not check"); foreach (var w in warns) sb.AppendLine($"- {w}"); }
        return sb.ToString();
    }
}
