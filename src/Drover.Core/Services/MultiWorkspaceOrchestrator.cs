using System.Diagnostics;
using Drover.Core.Client;
using Drover.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core.Services;

public sealed class WorkspaceRolloutOutcome
{
    public string TargetName { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;
    public string ResourceGroupName { get; set; } = string.Empty;
    public string WorkspaceName { get; set; } = string.Empty;
    public bool IsCanary { get; set; }
    public bool Succeeded { get; set; }
    public int ChangeCount { get; set; }
    public int SkippedCount { get; set; }
    public string? ErrorMessage { get; set; }
    public TimeSpan Duration { get; set; }
    public DeploymentPlan? Plan { get; set; }
    public DeploymentSummary? Summary { get; set; }
    public RbacPreflightResult? RbacPreflight { get; set; }
}

public sealed class TargetsFileDocument
{
    public List<WorkspaceTargetConfig> Targets { get; set; } = [];
}

public sealed class MultiWorkspaceOrchestrator
{
    private readonly BundleOrchestrator _orchestrator = new();

    private static readonly IDeserializer YamlDeserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    public static List<WorkspaceTargetConfig> LoadTargetsFile(string targetsFilePath)
    {
        var yaml = File.ReadAllText(targetsFilePath);
        var doc = YamlDeserializer.Deserialize<TargetsFileDocument>(yaml);
        if (doc?.Targets is { Count: > 0 })
        {
            return doc.Targets;
        }
        return YamlDeserializer.Deserialize<List<WorkspaceTargetConfig>>(yaml) ?? [];
    }

    public async Task<List<WorkspaceRolloutOutcome>> ExecuteFleetAsync(
        DroverManifest manifest,
        string baseDir,
        List<WorkspaceTargetConfig> targets,
        Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory,
        bool planOnly,
        DeployOptions deployOptions,
        string? canaryWorkspace = null,
        bool checkRbac = false,
        CancellationToken ct = default)
    {
        var outcomes = new List<WorkspaceRolloutOutcome>();
        if (targets.Count == 0) return outcomes;

        // Order canaries first (either explicit --canary <name/workspace> or target.Canary == true)
        var ordered = targets
            .OrderByDescending(t => IsCanaryTarget(t, canaryWorkspace))
            .ToList();

        var canaries = ordered.Where(t => IsCanaryTarget(t, canaryWorkspace)).ToList();
        var remaining = ordered.Where(t => !IsCanaryTarget(t, canaryWorkspace)).ToList();

        if (!string.IsNullOrWhiteSpace(canaryWorkspace) && canaries.Count == 0)
        {
            throw new InvalidOperationException(
                $"Canary target '{canaryWorkspace}' was not found among configured targets ({string.Join(", ", targets.Select(t => string.IsNullOrWhiteSpace(t.Name) ? t.WorkspaceName : t.Name))}).");
        }

        // Phase 1: Canary workspace(s) first — abort fan-out if any canary fails!
        foreach (var targetCfg in canaries)
        {
            ct.ThrowIfCancellationRequested();
            var outcome = await ExecuteSingleWorkspaceAsync(
                manifest, baseDir, targetCfg, clientFactory, planOnly, deployOptions, isCanary: true, checkRbac, ct);
            outcomes.Add(outcome);

            if (!outcome.Succeeded)
            {
                foreach (var skipped in remaining)
                {
                    outcomes.Add(new WorkspaceRolloutOutcome
                    {
                        TargetName = string.IsNullOrWhiteSpace(skipped.Name) ? skipped.WorkspaceName : skipped.Name,
                        SubscriptionId = skipped.SubscriptionId,
                        ResourceGroupName = skipped.ResourceGroupName,
                        WorkspaceName = skipped.WorkspaceName,
                        IsCanary = false,
                        Succeeded = false,
                        ErrorMessage = $"Aborted: canary workspace '{outcome.WorkspaceName}' failed ({outcome.ErrorMessage})."
                    });
                }
                return outcomes;
            }
        }

        // Phase 2: Fan out to remaining workspaces
        foreach (var targetCfg in remaining)
        {
            ct.ThrowIfCancellationRequested();
            var outcome = await ExecuteSingleWorkspaceAsync(
                manifest, baseDir, targetCfg, clientFactory, planOnly, deployOptions, isCanary: false, checkRbac, ct);
            outcomes.Add(outcome);
        }

        return outcomes;
    }

    private async Task<WorkspaceRolloutOutcome> ExecuteSingleWorkspaceAsync(
        DroverManifest manifest,
        string baseDir,
        WorkspaceTargetConfig cfg,
        Func<SentinelWorkspaceTarget, ISentinelClient> clientFactory,
        bool planOnly,
        DeployOptions baseDeployOptions,
        bool isCanary,
        bool checkRbac,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var outcome = new WorkspaceRolloutOutcome
        {
            TargetName = string.IsNullOrWhiteSpace(cfg.Name) ? cfg.WorkspaceName : cfg.Name,
            SubscriptionId = cfg.SubscriptionId,
            ResourceGroupName = cfg.ResourceGroupName,
            WorkspaceName = cfg.WorkspaceName,
            IsCanary = isCanary
        };

        var wsTarget = new SentinelWorkspaceTarget
        {
            SubscriptionId = cfg.SubscriptionId,
            ResourceGroupName = cfg.ResourceGroupName,
            WorkspaceName = cfg.WorkspaceName,
            Location = cfg.Location,
            ManagementEndpoint = ResolveEndpoint(cfg.Cloud)
        };

        ISentinelClient? client = null;
        try
        {
            var bundle = _orchestrator.LoadBundle(manifest, baseDir, cfg.Overlays);
            client = clientFactory(wsTarget);

            if (checkRbac)
            {
                var rbac = await client.CheckRbacPermissionsAsync(ct);
                outcome.RbacPreflight = rbac;
                if (!rbac.AllAllowed)
                {
                    var missing = string.Join(", ", rbac.Checks.Where(c => !c.Allowed).Select(c => c.RequiredAction));
                    outcome.Succeeded = false;
                    outcome.ErrorMessage = $"RBAC preflight failed — missing permissions: {missing}";
                    outcome.Duration = sw.Elapsed;
                    return outcome;
                }
            }

            if (planOnly)
            {
                var plan = await _orchestrator.BuildPlanAsync(bundle, client, ct);
                outcome.Plan = plan;
                outcome.ChangeCount = plan.TotalChangeCount;
                outcome.SkippedCount = plan.UnchangedCount;
                outcome.Succeeded = plan.Validation.IsValid;
                if (!plan.Validation.IsValid)
                {
                    outcome.ErrorMessage = $"Validation failed with {plan.Validation.ErrorCount} error(s).";
                }
            }
            else
            {
                var perTargetOpts = new DeployOptions
                {
                    DryRun = baseDeployOptions.DryRun,
                    MaxConcurrency = baseDeployOptions.MaxConcurrency,
                    Force = baseDeployOptions.Force,
                    Prune = baseDeployOptions.Prune,
                    MaxChanges = baseDeployOptions.MaxChanges,
                    SyncThreatIntelRevocations = baseDeployOptions.SyncThreatIntelRevocations,
                    StatePath = string.IsNullOrWhiteSpace(baseDeployOptions.StatePath)
                        ? null
                        : DeriveWorkspaceStatePath(baseDeployOptions.StatePath, cfg.WorkspaceName)
                };

                var summary = await _orchestrator.DeployBundleAsync(bundle, client, perTargetOpts, ct);
                outcome.Summary = summary;
                outcome.Succeeded = summary.AllSucceeded;
                outcome.SkippedCount = summary.Results.Count(r => r.Action.Equals("Skipped", StringComparison.OrdinalIgnoreCase));
                outcome.ChangeCount = summary.Results.Count - outcome.SkippedCount;
                if (!summary.AllSucceeded)
                {
                    outcome.ErrorMessage = $"{summary.FailedCount} resource(s) failed: " +
                        string.Join("; ", summary.Results.Where(r => !r.Succeeded).Take(3).Select(r => $"{r.DisplayName}: {r.Message}"));
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            outcome.Succeeded = false;
            outcome.ErrorMessage = ex.Message;
        }
        finally
        {
            if (client is IDisposable d) d.Dispose();
            outcome.Duration = sw.Elapsed;
        }

        return outcome;
    }

    private static bool IsCanaryTarget(WorkspaceTargetConfig cfg, string? canaryWorkspace)
    {
        if (!string.IsNullOrWhiteSpace(canaryWorkspace))
        {
            return cfg.WorkspaceName.Equals(canaryWorkspace, StringComparison.OrdinalIgnoreCase) ||
                   cfg.Name.Equals(canaryWorkspace, StringComparison.OrdinalIgnoreCase);
        }
        return cfg.Canary;
    }

    private static string ResolveEndpoint(string? cloud) =>
        (cloud?.Trim().ToLowerInvariant()) switch
        {
            "azureusgovernment" or "usgov" => "https://management.usgovcloudapi.net",
            "azurechina" or "china" => "https://management.chinacloudapi.cn",
            _ => "https://management.azure.com"
        };

    private static string DeriveWorkspaceStatePath(string baseStatePath, string workspaceName)
    {
        var dir = Path.GetDirectoryName(baseStatePath) ?? ".";
        var name = Path.GetFileNameWithoutExtension(baseStatePath);
        var ext = Path.GetExtension(baseStatePath);
        var safeWs = new string(workspaceName.Select(c => char.IsLetterOrDigit(c) ? c : '-').ToArray());
        return Path.Combine(dir, $"{name}.{safeWs}{(string.IsNullOrWhiteSpace(ext) ? ".json" : ext)}");
    }
}
