using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverContentHubSolution")]
[OutputType(typeof(ContentHubPackageInfo))]
public sealed class GetDroverContentHubSolutionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)]
    public string? Filter { get; set; }

    [Parameter]
    public SwitchParameter InstalledOnly { get; set; }

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var packages = InstalledOnly.IsPresent
            ? client.ListInstalledContentHubPackagesAsync(CancellationToken).GetAwaiter().GetResult()
            : client.ListContentHubCatalogAsync(Filter, CancellationToken).GetAwaiter().GetResult();

        foreach (var pkg in packages)
        {
            if (InstalledOnly.IsPresent && !string.IsNullOrWhiteSpace(Filter) &&
                !pkg.DisplayName.Contains(Filter, StringComparison.OrdinalIgnoreCase) &&
                !pkg.ContentId.Contains(Filter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            WriteObject(pkg);
        }
    }
}

[Cmdlet(VerbsLifecycle.Install, "DroverContentHubSolution", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class InstallDroverContentHubSolutionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    public string[] ContentId { get; set; } = [];

    [Parameter]
    public string? Version { get; set; }

    [Parameter]
    public SwitchParameter DeployAnalyticRules { get; set; }

    [Parameter]
    public SwitchParameter EnableRules { get; set; }

    [Parameter]
    public string[] IncludeTemplate { get; set; } = [];

    [Parameter]
    public string[] ExcludeTemplate { get; set; } = [];

    [Parameter]
    public string? SeverityOverride { get; set; }

    protected override void ProcessRecord()
    {
        foreach (var id in ContentId)
        {
            CancellationToken.ThrowIfCancellationRequested();
            if (!ShouldProcess(id, "Install Sentinel Content Hub Solution"))
            {
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, true, "WhatIf"));
                continue;
            }

            var client = DroverSession.RequireClient();
            var sw = Stopwatch.StartNew();
            try
            {
                client.InstallContentHubSolutionAsync(id, Version, CancellationToken).GetAwaiter().GetResult();
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, true, "Installed", null, sw.Elapsed));

                if (DeployAnalyticRules.IsPresent)
                {
                    var hub = new ContentHubService(client);
                    var spec = new ContentHubSolutionSpec
                    {
                        ContentId = id,
                        Version = Version,
                        DeployAnalyticRuleTemplates = true,
                        EnableDeployedRules = EnableRules.IsPresent,
                        IncludeTemplates = [.. IncludeTemplate],
                        ExcludeTemplates = [.. ExcludeTemplate],
                        SeverityOverride = SeverityOverride
                    };
                    var rules = hub.ExtractAnalyticRulesFromTemplatesAsync(spec, CancellationToken).GetAwaiter().GetResult();
                    foreach (var r in rules)
                    {
                        client.UpsertAnalyticRuleAsync(r, CancellationToken).GetAwaiter().GetResult();
                        WriteObject(new ItemDeploymentResult("ContentHubAnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "Upserted"));
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, false, "Failed", ex.Message, sw.Elapsed));
                WriteError(new ErrorRecord(ex, "InstallContentHubFailed", ErrorCategory.WriteError, id));
            }
        }
    }
}

[Cmdlet(VerbsData.Export, "DroverSchema")]
[OutputType(typeof(string))]
public sealed class ExportDroverSchemaCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string OutputPath { get; set; } = string.Empty;

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var cache = client.ExportWorkspaceSchemaAsync(CancellationToken).GetAwaiter().GetResult();
        var resolved = GetUnresolvedProviderPathFromPSPath(OutputPath);
        KustoSchemaValidator.SaveSchemaCache(cache, resolved);
        WriteObject(resolved);
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverContent")]
[OutputType(typeof(ValidationReport))]
public sealed class TestDroverContentCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Manifest", Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public object[] InputObject { get; set; } = [];

    [Parameter]
    public string? SchemaPath { get; set; }

    [Parameter]
    public SwitchParameter TestQuery { get; set; }

    private readonly DroverBundle _pipedBundle = new() { Name = "piped-content" };
    private readonly BundleOrchestrator _orchestrator = new();

    protected override void ProcessRecord()
    {
        if (ParameterSetName != "Object") return;

        foreach (var raw in InputObject)
        {
            var obj = raw is PSObject pso ? pso.BaseObject : raw;
            switch (obj)
            {
                case AnalyticRuleDefinition r: _pipedBundle.AnalyticRules.Add(r); break;
                case HuntingQueryDefinition h: _pipedBundle.HuntingQueries.Add(h); break;
                case ThreatIntelIndicator ti: _pipedBundle.ThreatIntelIndicators.Add(ti); break;
                case WatchlistDefinition wl: _pipedBundle.Watchlists.Add(wl); break;
                case AutomationRuleDefinition ar: _pipedBundle.AutomationRules.Add(ar); break;
                case WorkbookDefinition wb: _pipedBundle.Workbooks.Add(wb); break;
                case KqlParserDefinition kp: _pipedBundle.Parsers.Add(kp); break;
                case Drover.Core.Converters.Yara.YaraConversionResult yaraRes:
                    _pipedBundle.AnalyticRules.AddRange(yaraRes.AnalyticRules);
                    _pipedBundle.HuntingQueries.AddRange(yaraRes.HuntingQueries);
                    _pipedBundle.ThreatIntelIndicators.AddRange(yaraRes.ExtractedIndicators);
                    break;
                case DroverBundle b:
                    _pipedBundle.AnalyticRules.AddRange(b.AnalyticRules);
                    _pipedBundle.HuntingQueries.AddRange(b.HuntingQueries);
                    _pipedBundle.ThreatIntelIndicators.AddRange(b.ThreatIntelIndicators);
                    _pipedBundle.Watchlists.AddRange(b.Watchlists);
                    _pipedBundle.AutomationRules.AddRange(b.AutomationRules);
                    _pipedBundle.Workbooks.AddRange(b.Workbooks);
                    _pipedBundle.Parsers.AddRange(b.Parsers);
                    break;
                default:
                    WriteError(new ErrorRecord(
                        new ArgumentException($"Unsupported input type '{obj?.GetType().FullName ?? "null"}' passed to Test-DroverContent."),
                        "UnsupportedContentType",
                        ErrorCategory.InvalidData,
                        raw));
                    break;
            }
        }
    }

    protected override void EndProcessing()
    {
        var bundle = ParameterSetName == "Manifest"
            ? _orchestrator.LoadBundleFromManifest(GetUnresolvedProviderPathFromPSPath(ManifestPath))
            : _pipedBundle;

        var validator = new ContentValidator();
        if (!string.IsNullOrWhiteSpace(SchemaPath))
        {
            validator.SchemaCache = KustoSchemaValidator.LoadSchemaCache(GetUnresolvedProviderPathFromPSPath(SchemaPath));
        }

        var report = TestQuery.IsPresent
            ? validator.ValidateBundleAsync(bundle, DroverSession.RequireClient(), testQueries: true, CancellationToken).GetAwaiter().GetResult()
            : validator.ValidateBundle(bundle);
        WriteObject(report);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverPlan")]
[OutputType(typeof(DeploymentPlan))]
public sealed class GetDroverPlanCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter]
    public SwitchParameter Offline { get; set; }

    [Parameter]
    public string? StatePath { get; set; }

    [Parameter]
    public SwitchParameter Prune { get; set; }

    [Parameter]
    public SwitchParameter SkipExistingEnabled { get; set; }

    [Parameter]
    public string? PlanOut { get; set; }

    protected override void EndProcessing()
    {
        var orchestrator = new BundleOrchestrator();
        var resolved = GetUnresolvedProviderPathFromPSPath(ManifestPath);
        var bundle = orchestrator.LoadBundleFromManifest(resolved);
        var client = Offline.IsPresent ? null : DroverSession.Client;
        var state = string.IsNullOrWhiteSpace(StatePath)
            ? null
            : ReconciliationEngine.LoadState(GetUnresolvedProviderPathFromPSPath(StatePath));

        var plan = orchestrator.BuildPlanAsync(
            bundle, client, state,
            includeOrphans: Prune.IsPresent,
            skipExistingEnabledAnalyticRules: SkipExistingEnabled.IsPresent,
            CancellationToken).GetAwaiter().GetResult();

        if (!string.IsNullOrWhiteSpace(PlanOut))
        {
            var wsKey = client is not null ? ReconciliationEngine.BuildWorkspaceKey(client.Target) : null;
            ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, wsKey, GetUnresolvedProviderPathFromPSPath(PlanOut));
        }

        WriteObject(plan);
    }
}

[Cmdlet(VerbsData.Import, "DroverBundle", SupportsShouldProcess = true)]
[OutputType(typeof(DeploymentSummary))]
public sealed class ImportDroverBundleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter]
    [ValidateRange(1, 16)]
    public int MaxConcurrency { get; set; } = 4;

    [Parameter]
    public SwitchParameter SkipValidation { get; set; }

    [Parameter]
    public SwitchParameter Force { get; set; }

    [Parameter]
    public SwitchParameter Prune { get; set; }

    [Parameter]
    public SwitchParameter ForceTarget { get; set; }

    [Parameter]
    public string? StatePath { get; set; }

    [Parameter]
    public string? PlanIn { get; set; }

    [Parameter]
    public int? MaxChanges { get; set; }

    [Parameter]
    public SwitchParameter SyncRevocations { get; set; }

    [Parameter]
    public SwitchParameter SkipExistingEnabled { get; set; }

    protected override void EndProcessing()
    {
        var orchestrator = new BundleOrchestrator();
        var resolved = GetUnresolvedProviderPathFromPSPath(ManifestPath);
        var manifest = orchestrator.LoadManifest(resolved);
        var bundle = orchestrator.LoadBundleFromManifest(resolved);

        // Session / manifest target mismatch protection (Issue #2)
        if (!ForceTarget.IsPresent && DroverSession.Target is not null && manifest.Workspace is not null)
        {
            var sessionTarget = DroverSession.Target;
            var wsMismatch =
                (!string.IsNullOrWhiteSpace(manifest.Workspace.WorkspaceName) &&
                 !manifest.Workspace.WorkspaceName.Equals(sessionTarget.WorkspaceName, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(manifest.Workspace.SubscriptionId) &&
                 !manifest.Workspace.SubscriptionId.Equals(sessionTarget.SubscriptionId, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(manifest.Workspace.ResourceGroupName) &&
                 !manifest.Workspace.ResourceGroupName.Equals(sessionTarget.ResourceGroupName, StringComparison.OrdinalIgnoreCase));

            if (wsMismatch)
            {
                ThrowTerminatingError(new ErrorRecord(
                    new InvalidOperationException(
                        $"Target mismatch: manifest '{ManifestPath}' targets workspace '{manifest.Workspace.SubscriptionId}/{manifest.Workspace.ResourceGroupName}/{manifest.Workspace.WorkspaceName}', " +
                        $"but active Drover session is connected to '{sessionTarget.SubscriptionId}/{sessionTarget.ResourceGroupName}/{sessionTarget.WorkspaceName}'. Pass -ForceTarget to override."),
                    "WorkspaceTargetMismatch",
                    ErrorCategory.InvalidOperation,
                    manifest.Workspace));
                return;
            }
        }

        if (!SkipValidation.IsPresent)
        {
            var report = new ContentValidator().ValidateBundle(bundle);
            if (!report.IsValid)
            {
                foreach (var issue in report.Issues.Where(i => i.Severity == ValidationSeverity.Error))
                {
                    WriteError(new ErrorRecord(
                        new InvalidOperationException($"[{issue.Code}] {issue.ResourceType}/{issue.ResourceName}: {issue.Message}"),
                        issue.Code,
                        ErrorCategory.InvalidData,
                        issue));
                }
                return;
            }
        }

        var isWhatIf = !ShouldProcess(bundle.Name, "Deploy Drover Bundle to Microsoft Sentinel");
        if (isWhatIf)
        {
            var state = string.IsNullOrWhiteSpace(StatePath)
                ? null
                : ReconciliationEngine.LoadState(GetUnresolvedProviderPathFromPSPath(StatePath));
            var offlinePlan = orchestrator.BuildPlanAsync(
                bundle, DroverSession.Client, state,
                includeOrphans: Prune.IsPresent,
                skipExistingEnabledAnalyticRules: SkipExistingEnabled.IsPresent,
                CancellationToken).GetAwaiter().GetResult();
            var drySummary = new DeploymentSummary
            {
                DryRun = true,
                Results = offlinePlan.Items.Select(i => new ItemDeploymentResult(
                    i.ResourceType, i.ResourceId, i.DisplayName, true, $"Would{i.Operation}", i.Reason)).ToList()
            };
            WriteObject(drySummary);
            return;
        }

        var client = DroverSession.RequireClient();
        DeploymentPlan? reviewedPlan = null;
        if (!string.IsNullOrWhiteSpace(PlanIn))
        {
            var expectedKey = ReconciliationEngine.BuildWorkspaceKey(client.Target);
            reviewedPlan = ReconciliationEngine.LoadAndVerifySignedPlan(
                GetUnresolvedProviderPathFromPSPath(PlanIn), expectedKey).Plan;
        }

        var deployOpts = new DeployOptions
        {
            DryRun = false,
            MaxConcurrency = MaxConcurrency,
            Force = Force.IsPresent,
            Prune = Prune.IsPresent,
            StatePath = string.IsNullOrWhiteSpace(StatePath) ? null : GetUnresolvedProviderPathFromPSPath(StatePath),
            ReviewedPlan = reviewedPlan,
            MaxChanges = MaxChanges,
            SyncThreatIntelRevocations = SyncRevocations.IsPresent,
            SkipExistingEnabledAnalyticRules = SkipExistingEnabled.IsPresent
        };

        var summary = orchestrator.DeployBundleAsync(bundle, client, deployOpts, CancellationToken)
            .GetAwaiter()
            .GetResult();
        WriteObject(summary);
    }
}

[Cmdlet(VerbsData.Export, "DroverBundle")]
[OutputType(typeof(string))]
public sealed class ExportDroverBundleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string OutputDirectory { get; set; } = string.Empty;

    [Parameter]
    public SwitchParameter EnabledOnly { get; set; }

    [Parameter]
    public SwitchParameter AnalyticRulesOnly { get; set; }

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var resolved = GetUnresolvedProviderPathFromPSPath(OutputDirectory);
        var exportOpts = new ExportOptions
        {
            EnabledOnly = EnabledOnly.IsPresent,
            AnalyticRulesOnly = AnalyticRulesOnly.IsPresent
        };
        var manifestPath = new BundleOrchestrator()
            .ExportWorkspaceBundleAsync(client, resolved, exportOpts, CancellationToken)
            .GetAwaiter()
            .GetResult();
        WriteObject(manifestPath);
    }
}
