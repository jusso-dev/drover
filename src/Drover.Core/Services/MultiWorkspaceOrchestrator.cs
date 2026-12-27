using System.Diagnostics;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed class WorkspaceRolloutOutcome
{
    public string TargetName { get; set; } = ""; public string SubscriptionId { get; set; } = ""; public string ResourceGroupName { get; set; } = ""; public string WorkspaceName { get; set; } = "";
    public bool IsCanary { get; set; } public bool Succeeded { get; set; } public bool ConfirmationRequired { get; set; } public int ChangeCount { get; set; } public int SkippedCount { get; set; }
    public string? ErrorMessage { get; set; } public TimeSpan Duration { get; set; } public DeploymentPlan? Plan { get; set; } public DeploymentSummary? Summary { get; set; } public RbacPreflightResult? RbacPreflight { get; set; }
}

public sealed class TargetsFileDocument { public List<WorkspaceTargetConfig> Targets { get; set; } = []; }

public sealed class MultiWorkspaceOrchestrator
{
    private readonly BundleOrchestrator _orchestrator = new();

    public static List<WorkspaceTargetConfig> LoadTargetsFile(string targetsFilePath)
    {
        var yaml = File.ReadAllText(targetsFilePath);
        try
        {
            if (DroverInternal.YamlCamel.Deserialize<TargetsFileDocument>(yaml) is { Targets.Count: > 0 } doc)
                return doc.Targets;
        }
        catch (YamlDotNet.Core.YamlException) { }
        try
        {
            return DroverInternal.YamlCamel.Deserialize<List<WorkspaceTargetConfig>>(yaml) ?? [];
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new InvalidDataException($"Invalid targets YAML '{targetsFilePath}': {ex.Message}", ex);
        }
    }

    public async Task<List<WorkspaceRolloutOutcome>> ExecuteFleetAsync(DroverManifest manifest, string baseDir, List<WorkspaceTargetConfig> targets, Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory, bool planOnly, DeployOptions deployOptions, string? canaryWorkspace = null, bool checkRbac = false, CancellationToken ct = default)
    {
        var outcomes = new List<WorkspaceRolloutOutcome>(targets.Count);
        if (targets.Count == 0) return outcomes;
        var dupWsNames = targets.GroupBy(t => t.WorkspaceName, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var canaries = targets.Where(t => IsCanaryTarget(t, canaryWorkspace)).ToList();
        var remaining = targets.Where(t => !IsCanaryTarget(t, canaryWorkspace)).ToList();
        if (!string.IsNullOrWhiteSpace(canaryWorkspace) && canaries.Count == 0)
            throw new InvalidOperationException($"Canary target '{canaryWorkspace}' was not found among configured targets ({string.Join(", ", targets.Select(t => string.IsNullOrWhiteSpace(t.Name) ? t.WorkspaceName : t.Name))}).");

        foreach (var cfg in canaries)
        {
            ct.ThrowIfCancellationRequested();
            var outcome = await ExecuteSingleWorkspaceAsync(manifest, baseDir, cfg, clientFactory, planOnly, deployOptions, true, checkRbac, dupWsNames.Contains(cfg.WorkspaceName), ct);
            outcomes.Add(outcome);
            if (!outcome.Succeeded)
            {
                foreach (var sk in remaining) outcomes.Add(new() { TargetName = string.IsNullOrWhiteSpace(sk.Name) ? sk.WorkspaceName : sk.Name, SubscriptionId = sk.SubscriptionId, ResourceGroupName = sk.ResourceGroupName, WorkspaceName = sk.WorkspaceName, Succeeded = false, ErrorMessage = $"Aborted: canary workspace '{outcome.WorkspaceName}' failed ({outcome.ErrorMessage})." });
                return outcomes;
            }
        }
        if (remaining.Count > 0)
        {
            var results = new WorkspaceRolloutOutcome[remaining.Count];
            var pOpts = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(deployOptions.MaxConcurrency, remaining.Count)), CancellationToken = ct };
            await Parallel.ForEachAsync(Enumerable.Range(0, remaining.Count), pOpts, async (idx, token) => results[idx] = await ExecuteSingleWorkspaceAsync(manifest, baseDir, remaining[idx], clientFactory, planOnly, deployOptions, false, checkRbac, dupWsNames.Contains(remaining[idx].WorkspaceName), token));
            outcomes.AddRange(results);
        }
        return outcomes;
    }

    private async Task<WorkspaceRolloutOutcome> ExecuteSingleWorkspaceAsync(DroverManifest manifest, string baseDir, WorkspaceTargetConfig cfg, Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory, bool planOnly, DeployOptions baseOpts, bool isCanary, bool checkRbac, bool disambiguateState, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var outcome = new WorkspaceRolloutOutcome { TargetName = string.IsNullOrWhiteSpace(cfg.Name) ? cfg.WorkspaceName : cfg.Name, SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, IsCanary = isCanary };
        ISentinelClient? client = null;
        try
        {
            var wsTarget = new SentinelWorkspaceTarget { SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, Location = cfg.Location, ManagementEndpoint = SentinelWorkspaceTarget.ResolveManagementEndpoint(cfg.Cloud) };
            var bundle = _orchestrator.LoadBundle(manifest, baseDir, cfg.Overlays);
            client = clientFactory(wsTarget);
            if (checkRbac)
            {
                var rbac = outcome.RbacPreflight = await client.CheckRbacPermissionsAsync(ct);
                if (!rbac.AllAllowed) { outcome.Succeeded = false; outcome.ErrorMessage = $"RBAC preflight failed: missing permissions: {string.Join(", ", rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction))}"; return outcome; }
            }
            var wsStatePath = string.IsNullOrWhiteSpace(baseOpts.StatePath) ? null : DeriveWorkspaceStatePath(baseOpts.StatePath, cfg, disambiguateState);
            if (planOnly)
            {
                var plan = outcome.Plan = await _orchestrator.BuildPlanAsync(bundle, client, wsStatePath is not null ? ReconciliationEngine.LoadState(wsStatePath) : null, baseOpts.Prune, baseOpts.SkipExistingEnabledAnalyticRules, ct);
                outcome.ChangeCount = plan.TotalChangeCount; outcome.SkippedCount = plan.UnchangedCount; outcome.Succeeded = plan.Validation.IsValid;
                if (!plan.Validation.IsValid) outcome.ErrorMessage = $"Validation failed with {plan.Validation.ErrorCount} error(s).";
            }
            else
            {
                if (!baseOpts.SkipValidation)
                {
                    var validation = new ContentValidator().ValidateBundle(bundle);
                    if (!validation.IsValid)
                    {
                        outcome.Succeeded = false;
                        var firstErrs = string.Join("; ", validation.Issues.Where(i => i.Severity == ValidationSeverity.Error).Take(3).Select(i => $"[{i.Code}] {i.ResourceName}: {i.Message}"));
                        outcome.ErrorMessage = $"Validation failed with {validation.ErrorCount} error(s): {firstErrs}";
                        return outcome;
                    }
                }
                DeploymentPlan? reviewedPlan = null;
                if (!baseOpts.DryRun && baseOpts.RequireConfirmationForDestructive)
                {
                    var preview = outcome.Plan = await _orchestrator.BuildPlanAsync(bundle, client, wsStatePath is not null ? ReconciliationEngine.LoadState(wsStatePath) : null, baseOpts.Prune, baseOpts.SkipExistingEnabledAnalyticRules, ct);
                    if (preview.HasDestructiveChanges)
                    {
                        outcome.ConfirmationRequired = true;
                        outcome.Succeeded = false;
                        outcome.ChangeCount = preview.TotalChangeCount;
                        outcome.SkippedCount = preview.UnchangedCount;
                        outcome.ErrorMessage = $"Destructive changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)); defaulting to safe dry-run preview (pass --yes to confirm).";
                        return outcome;
                    }
                    if (!baseOpts.Force) reviewedPlan = preview;
                }
                var perTargetOpts = new DeployOptions { DryRun = baseOpts.DryRun, MaxConcurrency = baseOpts.MaxConcurrency, Force = baseOpts.Force, Prune = baseOpts.Prune, MaxChanges = baseOpts.MaxChanges, SyncThreatIntelRevocations = baseOpts.SyncThreatIntelRevocations, SkipExistingEnabledAnalyticRules = baseOpts.SkipExistingEnabledAnalyticRules, StatePath = wsStatePath, ReviewedPlan = reviewedPlan, SkipValidation = baseOpts.SkipValidation };
                var summary = outcome.Summary = await _orchestrator.DeployBundleAsync(bundle, client, perTargetOpts, ct);
                outcome.Succeeded = summary.AllSucceeded; outcome.SkippedCount = summary.Results.Count(r => r.Action.Equals("Skipped", StringComparison.OrdinalIgnoreCase)); outcome.ChangeCount = summary.Results.Count - outcome.SkippedCount;
                if (!summary.AllSucceeded) outcome.ErrorMessage = $"{summary.FailedCount} resource(s) failed: {string.Join("; ", summary.Results.Where(r => !r.Succeeded).Take(3).Select(r => $"{r.DisplayName}: {r.Message}"))}";
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { outcome.Succeeded = false; outcome.ErrorMessage = ex.Message; }
        finally { if (client is IDisposable d) d.Dispose(); outcome.Duration = sw.Elapsed; }
        return outcome;
    }

    private static bool IsCanaryTarget(WorkspaceTargetConfig cfg, string? canary) => !string.IsNullOrWhiteSpace(canary) ? cfg.WorkspaceName.Equals(canary, StringComparison.OrdinalIgnoreCase) || cfg.Name.Equals(canary, StringComparison.OrdinalIgnoreCase) : cfg.Canary;
    internal static string DeriveWorkspaceStatePath(string basePath, WorkspaceTargetConfig cfg, bool disambiguate)
    {
        var safeWs = new string((cfg.WorkspaceName ?? "").Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
        if (safeWs.Length == 0) safeWs = "workspace";
        var suffix = disambiguate ? $"{safeWs}-{DeterministicGuid.FromString($"{cfg.SubscriptionId}/{cfg.ResourceGroupName}/{cfg.WorkspaceName}".ToLowerInvariant()).ToString("N")[..8]}" : safeWs;
        return Path.Combine(Path.GetDirectoryName(basePath) ?? ".", $"{Path.GetFileNameWithoutExtension(basePath)}.{suffix}{(string.IsNullOrWhiteSpace(Path.GetExtension(basePath)) ? ".json" : Path.GetExtension(basePath))}");
    }
}
