using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary>Cross-plane RBAC debugger commands: explain, urbac-check, personas.</summary>
public static partial class Program
{
    private const string RbacUsage = """
        Usage:
          drover rbac explain <principal-id|upn|name> [--snapshot <rbac.json>] [--tenant <id>] [--graph-token <jwt>] [--summary <file.md>] [--json]
            Explains effective Sentinel & Defender XDR capabilities across Azure RBAC, Entra ID, Defender Unified RBAC,
            Graph App Permissions, and Azure Lighthouse — diagnosing blank Defender blades and 403 failures.

          drover rbac urbac-check [--snapshot <rbac.json>] [--tenant <id>] [--graph-token <jwt>] [--summary <file.md>] [--json]
            Pre-migration safety audit before enabling Sentinel in Defender Unified RBAC: flags Lighthouse SPNs at risk,
            broad GDAP roles, dual-plane analyst lockouts, missing Automation Contributor, and scoped device-group blind spots.
            Exit 2 when blocking errors exist.

          drover rbac personas [--role <tier1|tier2|detection-engineer|hunter|mssp-readonly|ci-spn>] [--json]
            Prints least-privilege cross-plane role blueprints across Azure RBAC, Defender URBAC, Entra, and Graph.
        """;

    private static async Task<int> RunRbacAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(RbacUsage);
        var sub = args[0].ToLowerInvariant();

        if (sub == "personas")
        {
            var opts = ParseOptions(args[1..], ["json"], ["role"]);
            var personas = RbacDebuggerService.GetPersonaBlueprints();
            if (opts.TryGetValue("role", out var roleFilter))
            {
                personas = personas.Where(p => p.Id.Equals(roleFilter, StringComparison.OrdinalIgnoreCase)).ToList();
                if (personas.Count == 0) return Err($"Unknown persona '{roleFilter}'. Expected: tier1, tier2, detection-engineer, hunter, mssp-readonly, ci-spn.");
            }
            if (opts.ContainsKey("json")) { PrintJson(personas); return 0; }
            foreach (var p in personas)
            {
                Console.WriteLine($"  [{p.Id}] {p.Name}");
                Console.WriteLine($"      {p.Description}");
                Console.WriteLine($"      Azure RBAC    : {(p.AzureRbacRoles.Count == 0 ? "(none)" : string.Join(", ", p.AzureRbacRoles))}");
                Console.WriteLine($"      Defender URBAC: {(p.DefenderUrbacPermissions.Count == 0 ? "(none)" : string.Join(", ", p.DefenderUrbacPermissions))}");
                Console.WriteLine($"      Entra Roles   : {(p.EntraRoles.Count == 0 ? "(none)" : string.Join(", ", p.EntraRoles))}");
                if (p.GraphPermissions.Count > 0) Console.WriteLine($"      Graph Perms   : {string.Join(", ", p.GraphPermissions)}");
                Console.WriteLine($"      Note          : {p.Notes}");
            }
            return 0;
        }

        if (sub == "explain")
        {
            if (args.Length < 2 || args[1].StartsWith("--", StringComparison.Ordinal)) return Err(RbacUsage);
            var selector = args[1];
            var opts = ParseOptions(args[2..], ["json"], [.. WsOpts, .. DefenderOpts, "snapshot", "summary"]);
            var snap = await LoadOrCollectRbacSnapshotAsync(opts, ct);
            if (snap is null) return 1;

            var report = RbacDebuggerService.ExplainPrincipal(snap, selector);
            var json = opts.ContainsKey("json");
            if (opts.TryGetValue("summary", out var sp))
                WriteFile(sp, RbacDebuggerService.RenderExplainMarkdown(report), json ? null : "RBAC explanation summary");

            if (json) { PrintJson(report); return 0; }

            Console.WriteLine($"Cross-Plane RBAC Explanation: {report.DisplayName} ({report.PrincipalType}) on {report.WorkspaceName}");
            Console.WriteLine($"  Azure RBAC    : {(report.AzureRoles.Count == 0 ? "(none)" : string.Join(", ", report.AzureRoles))}");
            Console.WriteLine($"  Entra Roles   : {(report.EntraRoles.Count == 0 ? "(none)" : string.Join(", ", report.EntraRoles))}");
            Console.WriteLine($"  Defender URBAC: {(report.DefenderUrbacRoles.Count == 0 ? "(none)" : string.Join(", ", report.DefenderUrbacRoles))}");
            if (report.GraphAppPermissions.Count > 0)
                Console.WriteLine($"  Graph Perms   : {string.Join(", ", report.GraphAppPermissions)}");
            foreach (var c in report.Capabilities)
            {
                Console.WriteLine($"  [{c.Status,-7}] {c.CapabilityName}");
                if (c.Status != "Allowed")
                {
                    Console.WriteLine($"            why: {c.Explanation}");
                    if (c.RecommendedFix is not null) Console.WriteLine($"            fix: {c.RecommendedFix}");
                }
            }
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"Summary: {report.AllowedCount} allowed, {report.PartialCount} partial, {report.DeniedCount} denied.");
            return 0;
        }

        if (sub == "urbac-check")
        {
            var opts = ParseOptions(args[1..], ["json"], [.. WsOpts, .. DefenderOpts, "snapshot", "summary"]);
            var snap = await LoadOrCollectRbacSnapshotAsync(opts, ct);
            if (snap is null) return 1;

            var report = RbacDebuggerService.CheckUrbacMigration(snap);
            var json = opts.ContainsKey("json");
            if (opts.TryGetValue("summary", out var sp))
                WriteFile(sp, RbacDebuggerService.RenderUrbacMarkdown(report), json ? null : "URBAC check summary");

            if (json) { PrintJson(report); return report.SafeToActivateUrbac ? 0 : 2; }

            Console.WriteLine($"Sentinel Unified RBAC Pre-Migration Check ({report.WorkspaceName})");
            foreach (var f in report.Findings)
            {
                Console.WriteLine($"  [{f.Severity}] {f.Code} {f.Plane}/{f.Subject}: {f.Message}");
                Console.WriteLine($"      fix: {f.Fix}");
            }
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"URBAC migration status: {(report.SafeToActivateUrbac ? "SAFE" : "BLOCKED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s)).");
            return report.SafeToActivateUrbac ? 0 : 2;
        }

        return Err(RbacUsage);
    }

    private static async Task<RbacSnapshot?> LoadOrCollectRbacSnapshotAsync(Dictionary<string, string> opts, CancellationToken ct)
    {
        if (opts.TryGetValue("snapshot", out var snapPath))
            return RbacDebuggerService.LoadSnapshot(snapPath);
        if (RequireTarget(opts, out _) is not { } target) return null;
        using var sentinel = CreateClient(target, opts);
        var defTarget = BuildDefenderTarget(null, opts, allowAzureTenantFallback: false);
        using var defender = defTarget.IsConfigured ? CreateDefenderClient(defTarget, opts) : null;
        return await RbacDebuggerService.CollectLiveSnapshotAsync(sentinel, defender, ct);
    }
}
