using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary>Sentinel-to-Defender unified portal cutover commands: preflight and non-destructive auto-refactor.</summary>
public static partial class Program
{
    private const string CutoverUsage = """
        Usage:
          drover cutover preflight [<drover.yaml>] [--tenant <id>] [--graph-token <jwt>] [--summary <file.md>] [--json]
            Full 31 March 2027 Defender-portal readiness check: unified doctor + duplicate connector/rule collision guard +
            XDR table classification (OfficeActivity & AzureDiagnostics audits) + Logic App UPN/description audit.
            Pass a drover.yaml manifest to run completely offline, or omit it to inspect the live workspace.
            Exit 2 when blocking errors exist, 0 when cutover-ready.

          drover cutover refactor [<drover.yaml>] --out <dir> [--dry-run] [--json]
            Non-destructive auto-refactorer. Never modifies the live workspace: writes proposed refactored Automation Rules (YAML),
            patched Logic App definitions (JSON), disabled Defender Custom Detection scaffolds (JSON), and cutover-summary.md to --out.
        """;

    private static async Task<int> RunCutoverAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(CutoverUsage);
        var sub = args[0].ToLowerInvariant();
        if (sub is not ("preflight" or "refactor")) return Err(CutoverUsage);

        string? manifestPath = args.Length > 1 && !args[1].StartsWith("--", StringComparison.Ordinal) ? args[1] : null;
        var optArgs = args[(manifestPath is null ? 1 : 2)..];

        if (sub == "preflight")
        {
            var opts = ParseOptions(optArgs, ["json"], [.. WsOpts, .. DefenderOpts, "summary"]);
            var json = opts.ContainsKey("json");
            CutoverPreflightReport report;
            if (manifestPath is not null)
            {
                var bundle = LoadForReading(manifestPath);
                report = CutoverService.RunPreflightOffline(bundle);
            }
            else
            {
                if (RequireTarget(opts, out var exit) is not { } target) return exit;
                using var client = CreateClient(target, opts);
                var defTarget = BuildDefenderTarget(null, opts, allowAzureTenantFallback: false);
                using var defClient = defTarget.IsConfigured ? CreateDefenderClient(defTarget, opts) : null;
                report = await CutoverService.RunPreflightAsync(client, defClient, ct);
            }
            return OutputCutoverPreflight(report, opts);
        }

        // refactor
        var rOpts = ParseOptions(optArgs, ["json", "dry-run"], [.. WsOpts, "out"]);
        if (!rOpts.TryGetValue("out", out var outDir) || string.IsNullOrWhiteSpace(outDir))
            return Err("Provide --out <dir> where Drover will write refactored files (live workspace is never modified).");
        var dryRun = rOpts.ContainsKey("dry-run");
        CutoverRefactorPlan plan;
        if (manifestPath is not null)
        {
            var orch = new BundleOrchestrator();
            var manifest = orch.LoadManifest(manifestPath);
            var bundle = LoadForReading(manifestPath);
            var target = BuildTarget(manifest.Workspace, rOpts);
            plan = CutoverService.BuildRefactorPlanOffline(bundle, target);
        }
        else
        {
            if (RequireTarget(rOpts, out var exit) is not { } target) return exit;
            using var client = CreateClient(target, rOpts);
            plan = await CutoverService.BuildRefactorPlanAsync(client, ct);
        }
        return OutputCutoverRefactor(plan, outDir, dryRun, rOpts.ContainsKey("json"));
    }

    internal static int OutputCutoverPreflight(CutoverPreflightReport report, Dictionary<string, string> opts)
    {
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("summary", out var sp))
            WriteFile(sp, CutoverService.RenderPreflightMarkdown(report), json ? null : "cutover preflight summary");

        if (json)
        {
            PrintJson(new
            {
                report.TargetName,
                report.GeneratedAt,
                report.ReadyForCutover,
                errors = report.ErrorCount,
                warnings = report.WarningCount,
                infos = report.InfoCount,
                xdrOnlyCandidates = report.Candidates.Count(c => c.Classification == XdrRuleClassification.XdrOnly),
                mixedCandidates = report.Candidates.Count(c => c.Classification == XdrRuleClassification.Mixed),
                report.ActiveDefenderConnectors,
                report.OfficeActivityConsumers,
                report.AzureDiagnosticsConsumers,
                report.Findings,
                report.Candidates,
                runtimeWarnings = report.Warnings
            });
            return report.ReadyForCutover ? 0 : 2;
        }

        Console.WriteLine($"Sentinel-to-Defender Cutover Preflight ({report.TargetName})");
        foreach (var f in report.Findings.OrderBy(x => x.Severity switch { "Error" => 0, "Warning" => 1, _ => 2 }))
        {
            Console.WriteLine($"  [{f.Severity}] {f.Code} {f.Area}/{f.Subject}: {f.Message}");
            if (f.Fix is not null) Console.WriteLine($"      fix: {f.Fix}");
        }
        if (report.Candidates.Count > 0)
        {
            Console.WriteLine($"  XDR table candidates: {report.Candidates.Count(c => c.Classification == XdrRuleClassification.XdrOnly)} XDR-only (convertible), {report.Candidates.Count(c => c.Classification == XdrRuleClassification.Mixed)} mixed.");
            foreach (var c in report.Candidates.Take(15))
                Console.WriteLine($"    [{c.Classification,-7}] {c.DisplayName} ({string.Join(", ", c.XdrTables)}) -> schedule {c.SuggestedSchedule}{(c.DuplicateInDefender ? " [DUPLICATE IN DEFENDER]" : "")}");
        }
        foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
        Console.WriteLine($"Cutover status: {(report.ReadyForCutover ? "READY" : "BLOCKED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s)).");
        return report.ReadyForCutover ? 0 : 2;
    }

    internal static int OutputCutoverRefactor(CutoverRefactorPlan plan, string outDir, bool dryRun, bool json)
    {
        var fullOut = Path.GetFullPath(outDir);
        var filesWritten = new List<string>();

        if (!dryRun)
        {
            Directory.CreateDirectory(fullOut);
            var summaryFile = Path.Combine(fullOut, "cutover-summary.md");
            WriteFile(summaryFile, CutoverService.RenderRefactorMarkdown(plan));
            filesWritten.Add(summaryFile);

            var planJsonFile = Path.Combine(fullOut, "cutover-plan.json");
            WriteFile(planJsonFile, System.Text.Json.JsonSerializer.Serialize(new
            {
                plan.TargetName,
                plan.GeneratedAt,
                rulesToRetire = plan.RulesToRetire,
                automationRewrites = plan.AutomationRewrites.Select(a => new { a.RuleId, a.DisplayName, a.Changes, a.ManualReviewNotes }),
                playbookRewrites = plan.PlaybookRewrites.Select(p => new { p.ResourceId, p.Name, p.Changes, p.ManualReviewNotes }),
                customDetectionScaffolds = plan.CustomDetectionScaffolds.Select(s => new { s.SourceRuleId, s.DisplayName, s.SuggestedFileName, s.MigrationGaps })
            }, IndentedJson));
            filesWritten.Add(planJsonFile);

            foreach (var a in plan.AutomationRewrites)
            {
                var p = Path.Combine(fullOut, "automation-rules", $"{SafeName(a.DisplayName)}-{ShortId(a.RuleId)}.yaml");
                WriteFile(p, YamlSer.Serialize(a.RefactoredRule));
                filesWritten.Add(p);
            }
            foreach (var pb in plan.PlaybookRewrites)
            {
                var p = Path.Combine(fullOut, "playbooks", $"{SafeName(pb.Name)}.json");
                WriteFile(p, pb.RefactoredDefinition.ToJsonString(IndentedJson));
                filesWritten.Add(p);
            }
            foreach (var sc in plan.CustomDetectionScaffolds)
            {
                var p = Path.Combine(fullOut, "defender-detections", sc.SuggestedFileName);
                WriteFile(p, sc.GraphDetectionPayload.ToJsonString(IndentedJson));
                filesWritten.Add(p);
            }
        }

        if (json)
        {
            PrintJson(new
            {
                plan.TargetName,
                dryRun,
                outputDirectory = fullOut,
                filesWritten,
                automationRewrites = plan.AutomationRewrites.Select(a => new { a.RuleId, a.DisplayName, a.Changes, a.ManualReviewNotes }),
                playbookRewrites = plan.PlaybookRewrites.Select(p => new { p.ResourceId, p.Name, p.Changes, p.ManualReviewNotes }),
                customDetectionScaffolds = plan.CustomDetectionScaffolds.Select(s => new { s.SourceRuleId, s.DisplayName, s.SuggestedFileName, s.MigrationGaps }),
                rulesToRetire = plan.RulesToRetire,
                warnings = plan.Warnings
            });
            return 0;
        }

        Console.WriteLine($"Cutover Refactor ({plan.TargetName}){(dryRun ? " [DRY-RUN]" : "")}:");
        Console.WriteLine($"  Automation rule rewrites : {plan.AutomationRewrites.Count}");
        Console.WriteLine($"  Playbook rewrites        : {plan.PlaybookRewrites.Count}");
        Console.WriteLine($"  Custom detection drafts  : {plan.CustomDetectionScaffolds.Count} (all disabled)");
        Console.WriteLine($"  Rules to retire          : {plan.RulesToRetire.Count}");
        foreach (var a in plan.AutomationRewrites)
            foreach (var c in a.Changes) Console.WriteLine($"    [auto] {a.DisplayName}: {c}");
        foreach (var p in plan.PlaybookRewrites)
            foreach (var c in p.Changes) Console.WriteLine($"    [playbook] {p.Name}: {c}");
        foreach (var r in plan.RulesToRetire)
            Console.WriteLine($"    [retire] {r.DisplayName} ({r.Kind}): {r.Reason}");
        if (!dryRun) Console.WriteLine($"Wrote {filesWritten.Count} file(s) -> {fullOut}");
        return 0;
    }
}
