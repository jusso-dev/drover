using System.Diagnostics;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;
using YamlDotNet.RepresentationModel;

namespace Drover.Core.Services;

public sealed class WorkspaceRolloutOutcome
{
    public string TargetName { get; set; } = ""; public string SubscriptionId { get; set; } = ""; public string ResourceGroupName { get; set; } = ""; public string WorkspaceName { get; set; } = "";
    public bool IsCanary { get; set; } public bool Succeeded { get; set; } public bool ConfirmationRequired { get; set; } public int ChangeCount { get; set; } public int SkippedCount { get; set; }
    public string? ErrorMessage { get; set; } public TimeSpan Duration { get; set; } public DeploymentPlan? Plan { get; set; } public DeploymentSummary? Summary { get; set; } public RbacPreflightResult? RbacPreflight { get; set; }
    /// <summary>The content for this workspace, after its overlays. Null when it could not be loaded or the target was never reached.</summary>
    public DroverBundle? Bundle { get; set; }
}

public sealed class TargetsFileDocument { public List<WorkspaceTargetConfig> Targets { get; set; } = []; }

public sealed class MultiWorkspaceOrchestrator
{
    private readonly BundleOrchestrator _orchestrator = new();

    private static readonly HashSet<string> TargetKeys = KeysOf(typeof(WorkspaceTargetConfig)), OverlayKeys = KeysOf(typeof(WorkspaceOverlayConfig));
    private static HashSet<string> KeysOf(Type type) => type.GetProperties().Select(p => JsonNamingPolicy.CamelCase.ConvertName(p.Name)).ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// Reads a targets file: a list of workspaces, or a mapping with a 'targets' list. A file that names no workspaces is an error,
    /// because the caller would otherwise deploy to the manifest's own workspace, and so is a key that would be ignored.
    /// </summary>
    public static List<WorkspaceTargetConfig> LoadTargetsFile(string targetsFilePath)
    {
        var yaml = File.ReadAllText(targetsFilePath);
        try
        {
            var stream = new YamlStream();
            using (var reader = new StringReader(yaml)) stream.Load(reader);
            var root = stream.Documents.Count > 0 ? stream.Documents[0].RootNode : null;
            var list = root as YamlSequenceNode ?? (root as YamlMappingNode)?.Children.FirstOrDefault(c => c.Key is YamlScalarNode { Value: "targets" }).Value as YamlSequenceNode;
            if (list is null || list.Children.Count == 0)
                throw new InvalidDataException($"Targets file '{targetsFilePath}' lists no workspaces. Expected a list of workspaces, or a 'targets:' key holding one.");
            foreach (var target in list.Children)
            {
                if (target is not YamlMappingNode map) throw new InvalidDataException($"Targets file '{targetsFilePath}' has an entry on line {target.Start.Line} that is not a workspace. Each entry needs subscriptionId, resourceGroupName and workspaceName.");
                RejectUnknownKeys(map, TargetKeys, "", targetsFilePath);
                if (map.Children.FirstOrDefault(c => c.Key is YamlScalarNode { Value: "overlays" }).Value is YamlMappingNode overlays) RejectUnknownKeys(overlays, OverlayKeys, "overlays.", targetsFilePath);
            }
            return root is YamlSequenceNode ? DroverInternal.YamlCamel.Deserialize<List<WorkspaceTargetConfig>>(yaml) : DroverInternal.YamlCamel.Deserialize<TargetsFileDocument>(yaml).Targets;
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new InvalidDataException($"Invalid targets YAML '{targetsFilePath}': {ex.Message}", ex);
        }
    }

    private static void RejectUnknownKeys(YamlMappingNode map, HashSet<string> known, string prefix, string path)
    {
        foreach (var key in map.Children.Keys)
            if (key is not YamlScalarNode { Value: { } name } || !known.Contains(name))
                throw new InvalidDataException($"Targets file '{path}' has an unknown key '{prefix}{key}' on line {key.Start.Line}. Known keys: {string.Join(", ", known.Order(StringComparer.Ordinal))}.");
    }

    /// <summary>Stops a rollout before anything is written if a target is incomplete, or if two targets are the same workspace.</summary>
    public static void EnsureUsable(IReadOnlyList<WorkspaceTargetConfig> targets, string source)
    {
        var problems = new List<string>();
        for (var i = 0; i < targets.Count; i++)
        {
            var t = targets[i];
            string[] missing = t is null ? ["subscriptionId", "resourceGroupName", "workspaceName"]
                : [.. new[] { ("subscriptionId", t.SubscriptionId), ("resourceGroupName", t.ResourceGroupName), ("workspaceName", t.WorkspaceName) }.Where(f => string.IsNullOrWhiteSpace(f.Item2)).Select(f => f.Item1)];
            if (missing.Length > 0) problems.Add($"target {i + 1}{(t is null || Label(t).Length == 0 ? "" : $" ({Label(t)})")} has no {string.Join(", ", missing)}");
        }
        foreach (var g in targets.Where(t => t is not null && !string.IsNullOrWhiteSpace(t.WorkspaceName)).GroupBy(t => $"{t.SubscriptionId}/{t.ResourceGroupName}/{t.WorkspaceName}", StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
            problems.Add($"workspace '{g.First().WorkspaceName}' is listed {g.Count()} times ({string.Join(", ", g.Select(Label))})");
        if (problems.Count > 0) throw new InvalidDataException($"{source} cannot be used: {string.Join("; ", problems)}.");
    }

    /// <summary>
    /// The entry of the manifest's 'targets' list for one workspace, for commands that work on a single workspace. The note says what the
    /// list means for that command, or is null when there is nothing to say. Throws when the list cannot be used.
    /// </summary>
    public static (WorkspaceTargetConfig? Target, string? Note) FindTarget(DroverManifest manifest, SentinelWorkspaceTarget? workspace)
    {
        var targets = manifest.Targets;
        if (targets.Count == 0) return (null, null);
        EnsureUsable(targets, "The manifest's 'targets' list");
        if (workspace is null) return (null, null);
        var match = targets.FirstOrDefault(t => t.WorkspaceName.Equals(workspace.WorkspaceName, StringComparison.OrdinalIgnoreCase)
            && t.ResourceGroupName.Equals(workspace.ResourceGroupName, StringComparison.OrdinalIgnoreCase) && t.SubscriptionId.Equals(workspace.SubscriptionId, StringComparison.OrdinalIgnoreCase));
        if (match is null) return (null, $"Workspace '{workspace.WorkspaceName}' is not in the manifest's 'targets' list, so no workspace's own settings are used.");
        return (match, targets.Count == 1 ? null : $"The manifest lists {targets.Count} workspaces. This covers only '{Label(match)}'.");
    }

    private static string Label(WorkspaceTargetConfig t) => string.IsNullOrWhiteSpace(t.Name) ? t.WorkspaceName ?? "" : t.Name;

    public async Task<List<WorkspaceRolloutOutcome>> ExecuteFleetAsync(DroverManifest manifest, string baseDir, List<WorkspaceTargetConfig> targets, Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory, bool planOnly, DeployOptions deployOptions, string? canaryWorkspace = null, bool checkRbac = false, CancellationToken ct = default, bool previewPlans = false)
    {
        var outcomes = new List<WorkspaceRolloutOutcome>(targets.Count);
        if (targets.Count == 0) return outcomes;
        var dupWsNames = targets.GroupBy(t => t.WorkspaceName, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var canaries = targets.Where(t => IsCanaryTarget(t, canaryWorkspace)).ToList();
        var remaining = targets.Where(t => !IsCanaryTarget(t, canaryWorkspace)).ToList();
        if (!string.IsNullOrWhiteSpace(canaryWorkspace) && canaries.Count == 0)
            throw new InvalidOperationException($"Canary target '{canaryWorkspace}' was not found among configured targets ({string.Join(", ", targets.Select(t => string.IsNullOrWhiteSpace(t.Name) ? t.WorkspaceName : t.Name))}).");

        // A rollout that is stopped still says what became of every workspace
        const string notStarted = "Not started: the rollout was stopped.";
        static WorkspaceRolloutOutcome NotReached(WorkspaceTargetConfig t, string why) => new() { TargetName = Label(t), SubscriptionId = t.SubscriptionId, ResourceGroupName = t.ResourceGroupName, WorkspaceName = t.WorkspaceName, Succeeded = false, ErrorMessage = why };
        foreach (var cfg in canaries)
        {
            var outcome = await ExecuteSingleWorkspaceAsync(manifest, baseDir, cfg, clientFactory, planOnly, deployOptions, true, checkRbac, dupWsNames.Contains(cfg.WorkspaceName), previewPlans, ct);
            outcomes.Add(outcome);
            if (!outcome.Succeeded)
            {
                outcomes.AddRange(canaries.Skip(outcomes.Count).Concat(remaining).Select(t => NotReached(t, ct.IsCancellationRequested ? notStarted : $"Aborted: canary workspace '{outcome.WorkspaceName}' failed ({outcome.ErrorMessage}).")).ToList());
                return outcomes;
            }
        }
        if (remaining.Count > 0)
        {
            var results = new WorkspaceRolloutOutcome?[remaining.Count];
            var pOpts = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(deployOptions.MaxConcurrency, remaining.Count)), CancellationToken = ct };
            try
            {
                await Parallel.ForEachAsync(Enumerable.Range(0, remaining.Count), pOpts, async (idx, token) => results[idx] = await ExecuteSingleWorkspaceAsync(manifest, baseDir, remaining[idx], clientFactory, planOnly, deployOptions, false, checkRbac, dupWsNames.Contains(remaining[idx].WorkspaceName), previewPlans, token));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            outcomes.AddRange(results.Select((r, i) => r ?? NotReached(remaining[i], notStarted)));
        }
        return outcomes;
    }

    private async Task<WorkspaceRolloutOutcome> ExecuteSingleWorkspaceAsync(DroverManifest manifest, string baseDir, WorkspaceTargetConfig cfg, Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory, bool planOnly, DeployOptions baseOpts, bool isCanary, bool checkRbac, bool disambiguateState, bool previewPlans, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var outcome = new WorkspaceRolloutOutcome { TargetName = string.IsNullOrWhiteSpace(cfg.Name) ? cfg.WorkspaceName : cfg.Name, SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, IsCanary = isCanary };
        ISentinelClient? client = null;
        try
        {
            var wsTarget = new SentinelWorkspaceTarget { SubscriptionId = cfg.SubscriptionId, ResourceGroupName = cfg.ResourceGroupName, WorkspaceName = cfg.WorkspaceName, Location = cfg.Location, TenantId = string.IsNullOrWhiteSpace(cfg.TenantId) ? null : cfg.TenantId.Trim(), ManagementEndpoint = SentinelWorkspaceTarget.ResolveManagementEndpoint(cfg.Cloud) };
            var bundle = outcome.Bundle = _orchestrator.LoadBundle(manifest, baseDir, cfg.Overlays);
            // Defender XDR custom detections belong to a tenant, not per-workspace targets: skip them and never prune tracked ones here.
            bundle.DefenderDetections.Clear();
            bundle.UnresolvedContent.Add("DefenderDetection");
            if (baseOpts.DisableRules) BundleOrchestrator.DisableRules(bundle);
            client = clientFactory(wsTarget);
            if (checkRbac)
            {
                var rbac = outcome.RbacPreflight = await client.CheckRbacPermissionsAsync(ct);
                if (!rbac.AllAllowed) { outcome.Succeeded = false; outcome.ErrorMessage = $"RBAC preflight failed: missing permissions: {string.Join(", ", rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction))}"; return outcome; }
            }
            var wsStatePath = string.IsNullOrWhiteSpace(baseOpts.StatePath) ? null : WorkspaceStatePath(baseOpts.StatePath, cfg, disambiguateState, wsTarget);
            if (baseOpts.KeepEnabled) await BundleOrchestrator.KeepEnabledAsync(bundle, client, ct);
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
                var needsConfirmation = !baseOpts.DryRun && baseOpts.RequireConfirmationForDestructive;
                if (needsConfirmation || previewPlans || baseOpts.DryRun && bundle.AnalyticRules.Any(r => !r.Enabled))
                {
                    var preview = outcome.Plan = await _orchestrator.BuildPlanAsync(bundle, client, wsStatePath is not null ? ReconciliationEngine.LoadState(wsStatePath) : null, baseOpts.Prune, baseOpts.SkipExistingEnabledAnalyticRules, ct);
                    if (needsConfirmation && (preview.HasDestructiveChanges || preview.SwitchedOff.Count > 0))
                    {
                        outcome.ConfirmationRequired = true;
                        outcome.Succeeded = false;
                        outcome.ChangeCount = preview.TotalChangeCount;
                        outcome.SkippedCount = preview.UnchangedCount;
                        outcome.ErrorMessage = (preview.HasDestructiveChanges ? $"Destructive changes detected ({preview.DeleteCount} delete(s), {preview.ReplaceCount} replace(s)); defaulting to safe dry-run preview (pass --yes to confirm). " : "")
                            + (preview.SwitchedOff.Count > 0 ? $"{preview.DescribeSwitchedOff()} {DeploymentPlan.SwitchedOffChoices}" : "");
                        outcome.ErrorMessage = outcome.ErrorMessage.TrimEnd();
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
        catch (DeploymentStoppedException ex)
        {
            (outcome.Succeeded, outcome.Summary, outcome.ErrorMessage) = (false, ex.Summary, ex.Message);
            outcome.SkippedCount = ex.Summary.Results.Count(r => r.Action.Equals("Skipped", StringComparison.OrdinalIgnoreCase)); outcome.ChangeCount = ex.Summary.Results.Count - outcome.SkippedCount;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { outcome.Succeeded = false; outcome.ErrorMessage = "Stopped before anything was changed."; }
        // A request that times out is cancelled too, and must not end the rollout for the other workspaces
        catch (Exception ex) { outcome.Succeeded = false; outcome.ErrorMessage = SecretScrubber.Scrub(ex is OperationCanceledException ? $"A request timed out: {ex.Message}" : ex.Message); }
        finally { if (client is IDisposable d) d.Dispose(); outcome.Duration = sw.Elapsed; }
        return outcome;
    }

    private static bool IsCanaryTarget(WorkspaceTargetConfig cfg, string? canary) => !string.IsNullOrWhiteSpace(canary) ? cfg.WorkspaceName.Equals(canary, StringComparison.OrdinalIgnoreCase) || cfg.Name.Equals(canary, StringComparison.OrdinalIgnoreCase) : cfg.Canary;
    /// <summary>
    /// The state file of a workspace. Its name has a suffix only while another target has the same workspace name, so it changes when such a
    /// target is added or removed. The file that belongs to the workspace is used then: without it Drover would no longer know what it
    /// deployed. A file from before Drover recorded the workspace counts as belonging to the name it has now.
    /// </summary>
    internal static string WorkspaceStatePath(string basePath, WorkspaceTargetConfig cfg, bool disambiguate, SentinelWorkspaceTarget target)
    {
        var path = DeriveWorkspaceStatePath(basePath, cfg, disambiguate);
        var other = DeriveWorkspaceStatePath(basePath, cfg, !disambiguate);
        var workspace = ReconciliationEngine.BuildWorkspaceKey(target);
        static DroverStateManifest? Load(string file) => File.Exists(file) ? ReconciliationEngine.LoadState(file) : null;
        bool Mine(DroverStateManifest? state) => state is not null && workspace.Equals(state.WorkspaceKey, StringComparison.OrdinalIgnoreCase);
        var (here, there) = (Load(path), Load(other));
        // Earlier versions left a file behind under each name
        if (Mine(here) && Mine(there)) return there!.UpdatedAt > here!.UpdatedAt ? other : path;
        if (Mine(here)) return path;
        if (Mine(there)) return other;
        // The name is taken by another workspace, which is not listed now
        return !string.IsNullOrWhiteSpace(here?.WorkspaceKey) && there is null ? other : path;
    }

    internal static string DeriveWorkspaceStatePath(string basePath, WorkspaceTargetConfig cfg, bool disambiguate)
    {
        var safeWs = new string((cfg.WorkspaceName ?? "").Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
        if (safeWs.Length == 0) safeWs = "workspace";
        var suffix = disambiguate ? $"{safeWs}-{DeterministicGuid.FromString($"{cfg.SubscriptionId}/{cfg.ResourceGroupName}/{cfg.WorkspaceName}".ToLowerInvariant()).ToString("N")[..8]}" : safeWs;
        return Path.Combine(Path.GetDirectoryName(basePath) ?? ".", $"{Path.GetFileNameWithoutExtension(basePath)}.{suffix}{(string.IsNullOrWhiteSpace(Path.GetExtension(basePath)) ? ".json" : Path.GetExtension(basePath))}");
    }
}
