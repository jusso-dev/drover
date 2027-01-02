using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary>Unified Defender XDR operational policy, exclusion, and Automatic Attack Disruption commands.</summary>
public static partial class Program
{
    private const string DefenderPostureUsage = """
        Usage:
          drover defender exclusions audit [--input <snapshot.json|dir>] [--export <dir>] [--diff <baseline-dir>] [--dry-run] [--tenant <id>] [--graph-token <jwt>] [--summary <file.md>] [--json]
            Audits Defender & Intune exclusions, ASR rules, indicators, TABL entries, and alert tuning rules in one view:
            - Flags wildcard/root exclusions (DR-EXCL-001), dangerous script/LOLBin exclusions (DR-EXCL-002),
              ASR rules stuck in Audit/Disabled (DR-EXCL-003), stale/unowned entries (DR-EXCL-004), and cross-portal duplicates (DR-EXCL-005).
            - --export <dir> writes canonical Git-diffable YAML per source (respects --dry-run).
            - --diff <baseline-dir> compares against a Git baseline (exit 5 on drift).
            Exit 2 on Critical/Error risks, 5 on drift (when --diff is used and no Critical/Error risk overrides), 0 when clean.

          drover defender disruption-check [--input <snapshot.json>] [--vip-file <vips.txt>] [--tenant <id>] [--graph-token <jwt>] [--summary <file.md>] [--json]
            Evaluates Automatic Attack Disruption blast radius across break-glass accounts, Tier-0 servers (DCs, Entra Connect,
            PKI, backups), privileged service identities, and VIPs. Outputs a 0-100 readiness score and emergency rollback checklist.
            Exit 2 when blocking errors exist (e.g. unprotected break-glass accounts).
        """;

    private static async Task<int> RunDefenderPostureAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(DefenderPostureUsage);
        var sub = args[0].ToLowerInvariant();

        if (sub == "exclusions")
        {
            if (args.Length < 2 || !args[1].Equals("audit", StringComparison.OrdinalIgnoreCase))
                return Err(DefenderPostureUsage);
            var opts = ParseOptions(args[2..], ["json", "dry-run"], [.. DefenderOpts, "input", "export", "diff", "summary"]);
            DefenderExclusionSnapshot current;
            if (opts.TryGetValue("input", out var inputPath))
            {
                current = DefenderPostureService.LoadExclusionSnapshot(inputPath);
            }
            else
            {
                var defTarget = BuildDefenderTarget(null, opts);
                if (!defTarget.IsConfigured)
                    return Err("Provide --input <snapshot.json|dir> for offline audit, or configure --tenant / DEFENDER_TENANT_ID / --graph-token for live audit.");
                using var defClient = CreateDefenderClient(defTarget, opts);
                current = await DefenderPostureService.CollectLiveExclusionsAsync(defClient, ct);
            }

            DefenderExclusionSnapshot? baseline = opts.TryGetValue("diff", out var basePath)
                ? DefenderPostureService.LoadExclusionSnapshot(basePath)
                : null;

            var report = DefenderPostureService.AuditExclusions(current, baseline);
            var json = opts.ContainsKey("json");
            var dryRun = opts.ContainsKey("dry-run");
            var exportedFiles = new List<string>();

            if (opts.TryGetValue("export", out var exportDir))
            {
                var files = DefenderPostureService.BuildCanonicalExportFiles(report.Entries);
                var fullExport = Path.GetFullPath(exportDir);
                foreach (var (name, content) in files)
                {
                    var dest = Path.Combine(fullExport, name);
                    if (!dryRun) WriteFile(dest, content);
                    exportedFiles.Add(dest);
                }
            }

            if (opts.TryGetValue("summary", out var sp))
                WriteFile(sp, DefenderPostureService.RenderExclusionsMarkdown(report), json ? null : "Defender exclusions summary");

            var exitCode = report.CriticalOrErrorCount > 0 ? 2 : report.HasDrift ? 5 : 0;
            if (json)
            {
                PrintJson(new
                {
                    report.TenantId,
                    report.GeneratedAt,
                    report.TotalEntries,
                    report.CountsBySource,
                    criticalOrErrorCount = report.CriticalOrErrorCount,
                    warningCount = report.WarningCount,
                    hasDrift = report.HasDrift,
                    dryRun,
                    exportedFiles,
                    report.Findings,
                    report.DriftItems,
                    report.Warnings
                });
                return exitCode;
            }

            Console.WriteLine($"Defender XDR Exclusions & Policy Audit ({report.TenantId}): {report.TotalEntries} entry/entries");
            foreach (var f in report.Findings)
            {
                Console.WriteLine($"  [{f.Severity,-8}] {f.Code} {f.Source} '{f.Value}' ({f.PolicyName}): {f.Message}");
                Console.WriteLine($"             fix: {f.Fix}");
            }
            foreach (var d in report.DriftItems)
                Console.WriteLine($"  [DRIFT:{d.Kind}] {d.Source}/{d.Category} '{d.Value}': {d.Detail}");
            if (exportedFiles.Count > 0)
                Console.WriteLine($"{(dryRun ? "Would export" : "Exported")} {exportedFiles.Count} canonical YAML file(s).");
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"Summary: {report.CriticalOrErrorCount} critical/error, {report.WarningCount} warning(s), {report.DriftItems.Count} drift item(s).");
            return exitCode;
        }

        if (sub == "disruption-check")
        {
            var opts = ParseOptions(args[1..], ["json"], [.. DefenderOpts, "input", "vip-file", "summary"]);
            DisruptionPostureSnapshot snap;
            if (opts.TryGetValue("input", out var inputPath))
            {
                snap = DefenderPostureService.LoadDisruptionSnapshot(inputPath);
            }
            else
            {
                var defTarget = BuildDefenderTarget(null, opts);
                if (!defTarget.IsConfigured)
                    return Err("Provide --input <snapshot.json> for offline assessment, or configure --tenant / DEFENDER_TENANT_ID / --graph-token for live assessment.");
                using var defClient = CreateDefenderClient(defTarget, opts);
                snap = await DefenderPostureService.CollectLiveDisruptionSnapshotAsync(defClient, ct);
            }

            List<string>? extraVips = null;
            if (opts.TryGetValue("vip-file", out var vipPath))
            {
                extraVips = File.ReadAllLines(vipPath)
                    .Select(l => l.Split(',')[0].Trim())
                    .Where(l => !string.IsNullOrEmpty(l) && !l.StartsWith('#'))
                    .ToList();
            }

            var report = DefenderPostureService.EvaluateAttackDisruption(snap, extraVips);
            var json = opts.ContainsKey("json");
            if (opts.TryGetValue("summary", out var sp))
                WriteFile(sp, DefenderPostureService.RenderDisruptionMarkdown(report), json ? null : "Attack disruption readiness summary");

            var exitCode = report.ErrorCount > 0 ? 2 : 0;
            if (json) { PrintJson(report); return exitCode; }

            Console.WriteLine($"Automatic Attack Disruption Readiness ({report.TenantId}): {report.ReadinessScore}/100 [{report.Status}]");
            Console.WriteLine($"  Break-glass protected: {report.BreakGlassProtectedCount} | Tier-0 protected: {report.Tier0ProtectedCount}/{report.Tier0AssetCount} | Risky service identities: {report.RiskyServiceIdentityCount}");
            foreach (var f in report.Findings)
            {
                Console.WriteLine($"  [{f.Severity,-7}] {f.Code} {f.Category}/{f.Subject}: {f.Message}");
                Console.WriteLine($"            fix: {f.Fix}");
            }
            foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
            Console.WriteLine($"Status: {(report.SafeToEnable ? "READY" : "NOT READY")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s)).");
            return exitCode;
        }

        return Err(DefenderPostureUsage);
    }
}
