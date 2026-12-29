using System.Management.Automation;
using Drover.Core.Converters.Yara;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverContentHubSolution"), OutputType(typeof(ContentHubPackageInfo))]
public sealed class GetDroverContentHubSolutionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? Filter { get; set; }
    [Parameter] public SwitchParameter InstalledOnly { get; set; }
    protected override void EndProcessing()
    {
        var c = DroverSession.RequireClient();
        foreach (var pkg in InstalledOnly.IsPresent ? c.ListInstalledContentHubPackagesAsync(CancellationToken).GetAwaiter().GetResult() : c.ListContentHubCatalogAsync(Filter, CancellationToken).GetAwaiter().GetResult())
            if (!InstalledOnly.IsPresent || string.IsNullOrWhiteSpace(Filter) || pkg.DisplayName.Contains(Filter, StringComparison.OrdinalIgnoreCase) || pkg.ContentId.Contains(Filter, StringComparison.OrdinalIgnoreCase)) WriteObject(pkg);
    }
}

[Cmdlet(VerbsLifecycle.Install, "DroverContentHubSolution", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class InstallDroverContentHubSolutionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)] public string[] ContentId { get; set; } = [];
    [Parameter] public string? Version { get; set; } [Parameter] public SwitchParameter DeployAnalyticRules { get; set; } [Parameter] public SwitchParameter EnableRules { get; set; }
    [Parameter] public string[] IncludeTemplate { get; set; } = []; [Parameter] public string[] ExcludeTemplate { get; set; } = []; [Parameter] public string? SeverityOverride { get; set; }
    protected override void ProcessRecord()
    {
        foreach (var id in ContentId)
        {
            // A preview works without a connection, and then cannot check the catalogue
            if (DroverSession.Client is { } connected && SolutionVersions.Problem(id, Version, SolutionVersions.OfferedAsync(connected, id, CancellationToken).GetAwaiter().GetResult()) is { } problem)
            {
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, false, "Failed", problem));
                WriteError(new ErrorRecord(new InvalidOperationException(problem), "SolutionNotOffered", ErrorCategory.ObjectNotFound, id));
                continue;
            }
            // Written afterwards: output is only allowed on the thread that runs the cmdlet
            List<ItemDeploymentResult> rules = [];
            ExecuteUpsert("ContentHubSolution", id, id, id, "Install Sentinel Content Hub Solution", "InstallContentHubFailed", id, async () =>
            {
                var c = DroverSession.RequireClient();
                await c.InstallContentHubSolutionAsync(id, Version, CancellationToken);
                if (DeployAnalyticRules.IsPresent) rules = await new ContentHubService(c).DeployTemplateRulesAsync(new() { ContentId = id, Version = Version, DeployAnalyticRuleTemplates = true, EnableDeployedRules = EnableRules.IsPresent, IncludeTemplates = [.. IncludeTemplate], ExcludeTemplates = [.. ExcludeTemplate], SeverityOverride = SeverityOverride }, ct: CancellationToken);
                return "Installed";
            });
            foreach (var r in rules)
            {
                if (!r.Succeeded) WriteError(new ErrorRecord(new InvalidOperationException($"Could not deploy analytic rule '{r.DisplayName}': {r.Message}"), "TemplateRuleFailed", ErrorCategory.WriteError, r.ResourceId));
                WriteObject(r);
            }
        }
    }
}

[Cmdlet(VerbsData.Export, "DroverSchema"), OutputType(typeof(string))]
public sealed class ExportDroverSchemaCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string OutputPath { get; set; } = "";
    protected override void EndProcessing() { var r = ResolvePsPath(OutputPath); KustoSchemaValidator.SaveSchemaCache(DroverSession.RequireClient().ExportWorkspaceSchemaAsync(CancellationToken).GetAwaiter().GetResult(), r); WriteObject(r); }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverContent"), OutputType(typeof(ValidationReport))]
public sealed class TestDroverContentCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Manifest", Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)] public object[] InputObject { get; set; } = [];
    [Parameter] public string? SchemaPath { get; set; } [Parameter] public SwitchParameter TestQuery { get; set; }
    private readonly DroverBundle _piped = new() { Name = "piped-content" };

    protected override void ProcessRecord()
    {
        if (ParameterSetName != "Object") return;
        foreach (var raw in InputObject)
        {
            var obj = raw is PSObject pso ? pso.BaseObject : raw;
            switch (obj)
            {
                case AnalyticRuleDefinition r: _piped.AnalyticRules.Add(r); break; case HuntingQueryDefinition h: _piped.HuntingQueries.Add(h); break;
                case ThreatIntelIndicator ti: _piped.ThreatIntelIndicators.Add(ti); break; case WatchlistDefinition wl: _piped.Watchlists.Add(wl); break;
                case AutomationRuleDefinition ar: _piped.AutomationRules.Add(ar); break; case WorkbookDefinition wb: _piped.Workbooks.Add(wb); break;
                case KqlParserDefinition kp: _piped.Parsers.Add(kp); break;
                case ExchangeBlockEntry ex: _piped.ExchangeBlockedDomains.Add(ex); break;
                case YaraConversionResult y: _piped.AnalyticRules.AddRange(y.AnalyticRules); _piped.HuntingQueries.AddRange(y.HuntingQueries); _piped.ThreatIntelIndicators.AddRange(y.ExtractedIndicators); break;
                case DroverBundle b: _piped.AnalyticRules.AddRange(b.AnalyticRules); _piped.HuntingQueries.AddRange(b.HuntingQueries); _piped.ThreatIntelIndicators.AddRange(b.ThreatIntelIndicators); _piped.Watchlists.AddRange(b.Watchlists); _piped.AutomationRules.AddRange(b.AutomationRules); _piped.Workbooks.AddRange(b.Workbooks); _piped.Parsers.AddRange(b.Parsers); _piped.ExchangeBlockedDomains.AddRange(b.ExchangeBlockedDomains); break;
                default: WriteError(new ErrorRecord(new ArgumentException($"Unsupported input type '{obj?.GetType().FullName ?? "null"}' passed to Test-DroverContent."), "UnsupportedContentType", ErrorCategory.InvalidData, raw)); break;
            }
        }
    }

    protected override void EndProcessing()
    {
        var bundle = ParameterSetName == "Manifest" ? new BundleOrchestrator().LoadBundleFromManifest(ResolvePsPath(ManifestPath)) : _piped;
        var validator = new ContentValidator { SchemaCache = string.IsNullOrWhiteSpace(SchemaPath) ? null : KustoSchemaValidator.LoadSchemaCache(ResolvePsPath(SchemaPath)) };
        WriteObject(TestQuery.IsPresent ? validator.ValidateBundleAsync(bundle, DroverSession.RequireClient(), true, CancellationToken).GetAwaiter().GetResult() : validator.ValidateBundle(bundle));
    }
}

[Cmdlet(VerbsCommon.Get, "DroverPlan"), OutputType(typeof(DeploymentPlan))]
public sealed class GetDroverPlanCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter] public SwitchParameter Offline { get; set; } [Parameter] public string? StatePath { get; set; }
    [Parameter] public SwitchParameter Prune { get; set; } [Parameter] public SwitchParameter SkipExistingEnabled { get; set; } [Parameter] public SwitchParameter KeepEnabled { get; set; } [Parameter] public string? PlanOut { get; set; }
    protected override void EndProcessing()
    {
        var orch = new BundleOrchestrator(); var path = ResolvePsPath(ManifestPath);
        var client = Offline.IsPresent ? null : DroverSession.Client;
        var bundle = orch.LoadBundleFor(orch.LoadManifest(path), Path.GetDirectoryName(path) ?? Directory.GetCurrentDirectory(), client?.Target, out var note);
        if (note is not null) WriteWarning(note);
        if (KeepEnabled.IsPresent && client is not null) BundleOrchestrator.KeepEnabledAsync(bundle, client, CancellationToken).GetAwaiter().GetResult();
        var plan = orch.BuildPlanAsync(bundle, client, string.IsNullOrWhiteSpace(StatePath) ? null : ReconciliationEngine.LoadState(ResolvePsPath(StatePath)), Prune.IsPresent, SkipExistingEnabled.IsPresent, CancellationToken).GetAwaiter().GetResult();
        if (plan.SwitchedOff.Count > 0) WriteWarning($"{plan.DescribeSwitchedOff()} Use -KeepEnabled to update them and leave them switched on, or -SkipExistingEnabled to leave them as they are.");
        if (!string.IsNullOrWhiteSpace(PlanOut)) ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, client is not null ? ReconciliationEngine.BuildWorkspaceKey(client.Target) : null, ResolvePsPath(PlanOut), content: bundle);
        WriteObject(plan);
    }
}

[Cmdlet(VerbsData.Import, "DroverBundle", SupportsShouldProcess = true), OutputType(typeof(DeploymentSummary))]
public sealed class ImportDroverBundleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter, ValidateRange(1, 16)] public int MaxConcurrency { get; set; } = 4;
    [Parameter] public SwitchParameter SkipValidation { get; set; } [Parameter] public SwitchParameter Force { get; set; } [Parameter] public SwitchParameter Prune { get; set; }
    [Parameter] public SwitchParameter ForceTarget { get; set; } [Parameter] public string? StatePath { get; set; } [Parameter] public string? PlanIn { get; set; }
    [Parameter] public int? MaxChanges { get; set; } [Parameter] public SwitchParameter SyncRevocations { get; set; } [Parameter] public SwitchParameter SkipExistingEnabled { get; set; }
    [Parameter] public SwitchParameter KeepEnabled { get; set; } [Parameter] public SwitchParameter DisableLiveRules { get; set; }

    protected override void EndProcessing()
    {
        if (MaxChanges is < 0)
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"-MaxChanges must be zero or positive (got {MaxChanges})."), "InvalidMaxChanges", ErrorCategory.InvalidArgument, MaxChanges));
            return;
        }
        var orch = new BundleOrchestrator(); var resolved = ResolvePsPath(ManifestPath);
        var manifest = orch.LoadManifest(resolved); var bundle = orch.LoadBundleFor(manifest, Path.GetDirectoryName(resolved) ?? Directory.GetCurrentDirectory(), DroverSession.Target, out var note);
        var listed = manifest.Targets.Count > 0;
        if (listed && !ForceTarget.IsPresent && DroverSession.Target is { } here && MultiWorkspaceOrchestrator.FindTarget(manifest, here).Target is null)
        {
            ThrowTerminatingError(new ErrorRecord(new InvalidOperationException($"Target mismatch: the active session is connected to '{here.SubscriptionId}/{here.ResourceGroupName}/{here.WorkspaceName}', which is not in the 'targets' list of manifest '{ManifestPath}'. Pass -ForceTarget to deploy there anyway."), "WorkspaceTargetMismatch", ErrorCategory.InvalidOperation, null));
            return;
        }
        if (note is not null) WriteWarning(manifest.Targets.Count > 1 ? $"{note} To deploy to every workspace in the list, use 'drover apply'." : note);
        if (!listed && !ForceTarget.IsPresent && DroverSession.Target is { } st && manifest.Workspace is { } mw &&
            ((!string.IsNullOrWhiteSpace(mw.WorkspaceName) && !mw.WorkspaceName.Equals(st.WorkspaceName, StringComparison.OrdinalIgnoreCase)) ||
             (!string.IsNullOrWhiteSpace(mw.SubscriptionId) && !mw.SubscriptionId.Equals(st.SubscriptionId, StringComparison.OrdinalIgnoreCase)) ||
             (!string.IsNullOrWhiteSpace(mw.ResourceGroupName) && !mw.ResourceGroupName.Equals(st.ResourceGroupName, StringComparison.OrdinalIgnoreCase))))
        {
            ThrowTerminatingError(new ErrorRecord(new InvalidOperationException($"Target mismatch: manifest '{ManifestPath}' targets workspace '{mw.SubscriptionId}/{mw.ResourceGroupName}/{mw.WorkspaceName}', but active Drover session is connected to '{st.SubscriptionId}/{st.ResourceGroupName}/{st.WorkspaceName}'. Pass -ForceTarget to override."), "WorkspaceTargetMismatch", ErrorCategory.InvalidOperation, mw));
            return;
        }
        if (!SkipValidation.IsPresent)
        {
            var report = new ContentValidator().ValidateBundle(bundle);
            foreach (var w in report.Issues.Where(x => x.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {w.ResourceType}/{w.ResourceName}: {w.Message}");
            if (!report.IsValid) { foreach (var i in report.Issues.Where(x => x.Severity == ValidationSeverity.Error)) WriteError(new ErrorRecord(new InvalidOperationException($"[{i.Code}] {i.ResourceType}/{i.ResourceName}: {i.Message}"), i.Code, ErrorCategory.InvalidData, i)); return; }
        }
        if (bundle.DefenderDetections.Count > 0)
        {
            WriteWarning("Defender XDR custom detections ('defenderDetections') are supported in the 'drover' CLI, not the PowerShell cmdlets. They were skipped here, and deployed Defender detections are not pruned.");
            bundle.DefenderDetections.Clear();
        }
        bundle.UnresolvedContent.Add("DefenderDetection");
        if (KeepEnabled.IsPresent && DroverSession.Client is { } known) BundleOrchestrator.KeepEnabledAsync(bundle, known, CancellationToken).GetAwaiter().GetResult();
        const string choices = "Use -KeepEnabled to update them and leave them switched on, -SkipExistingEnabled to leave them as they are, or -DisableLiveRules to switch them off.";
        if (!ShouldProcess(bundle.Name, "Deploy Drover Bundle to Microsoft Sentinel"))
        {
            var p = orch.BuildPlanAsync(bundle, DroverSession.Client, string.IsNullOrWhiteSpace(StatePath) ? null : ReconciliationEngine.LoadState(ResolvePsPath(StatePath)), Prune.IsPresent, SkipExistingEnabled.IsPresent, CancellationToken).GetAwaiter().GetResult();
            if (!DisableLiveRules.IsPresent && p.SwitchedOff.Count > 0) WriteWarning($"{p.DescribeSwitchedOff()} {choices}");
            WriteObject(new DeploymentSummary { DryRun = true, Results = p.Items.Select(i => i.ResourceType == "ContentHubSolution" && i.Reason == SolutionVersions.NotOffered
                ? new ItemDeploymentResult(i.ResourceType, i.ResourceId, i.DisplayName, false, "Failed", i.Reason)
                : new ItemDeploymentResult(i.ResourceType, i.ResourceId, i.DisplayName, true, $"Would{i.Operation}", i.Reason)).ToList() });
            return;
        }
        var client = DroverSession.RequireClient();
        var reviewed = string.IsNullOrWhiteSpace(PlanIn) ? null : ReconciliationEngine.LoadAndVerifySignedPlan(ResolvePsPath(PlanIn), ReconciliationEngine.BuildWorkspaceKey(client.Target));
        if (reviewed is not null)
        {
            BundleDigest.EnsureCovered(reviewed, bundle);
            BundleDigest.EnsureWorkspaceUnchangedAsync(reviewed.Plan, bundle, client, SkipExistingEnabled.IsPresent, string.IsNullOrWhiteSpace(StatePath) ? null : ReconciliationEngine.LoadState(ResolvePsPath(StatePath)), Prune.IsPresent, CancellationToken).GetAwaiter().GetResult();
        }
        else if (!DisableLiveRules.IsPresent && bundle.AnalyticRules.Any(r => !r.Enabled))
        {
            var p = orch.BuildPlanAsync(bundle, client, string.IsNullOrWhiteSpace(StatePath) ? null : ReconciliationEngine.LoadState(ResolvePsPath(StatePath)), Prune.IsPresent, SkipExistingEnabled.IsPresent, CancellationToken).GetAwaiter().GetResult();
            if (p.SwitchedOff.Count > 0)
            {
                ThrowTerminatingError(new ErrorRecord(new InvalidOperationException($"{p.DescribeSwitchedOff()} {choices} Nothing was changed."), "LiveRulesWouldBeDisabled", ErrorCategory.InvalidOperation, ManifestPath));
                return;
            }
        }
        WriteObject(orch.DeployBundleAsync(bundle, client, new DeployOptions { MaxConcurrency = MaxConcurrency, Force = Force.IsPresent, Prune = Prune.IsPresent, StatePath = string.IsNullOrWhiteSpace(StatePath) ? null : ResolvePsPath(StatePath), ReviewedPlan = reviewed?.Plan, MaxChanges = MaxChanges, SyncThreatIntelRevocations = SyncRevocations.IsPresent, SkipExistingEnabledAnalyticRules = SkipExistingEnabled.IsPresent, SkipValidation = SkipValidation.IsPresent }, CancellationToken).GetAwaiter().GetResult());
    }
}

[Cmdlet(VerbsData.Export, "DroverBundle"), OutputType(typeof(string))]
public sealed class ExportDroverBundleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string OutputDirectory { get; set; } = "";
    [Parameter] public SwitchParameter EnabledOnly { get; set; } [Parameter] public SwitchParameter AnalyticRulesOnly { get; set; }
    [Parameter] public SwitchParameter Force { get; set; }
    protected override void EndProcessing()
    {
        var options = new ExportOptions { EnabledOnly = EnabledOnly.IsPresent, AnalyticRulesOnly = AnalyticRulesOnly.IsPresent, ReplaceManifest = Force.IsPresent };
        var manifest = new BundleOrchestrator().ExportWorkspaceBundleAsync(DroverSession.RequireClient(), ResolvePsPath(OutputDirectory), options, CancellationToken).GetAwaiter().GetResult();
        foreach (var w in options.Warnings) WriteWarning(w);
        WriteObject(manifest);
    }
}

[Cmdlet(VerbsCommon.Find, "DroverAnalyticRule", SupportsShouldProcess = true), OutputType(typeof(RuleDiscoveryResult))]
public sealed class FindDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string Path { get; set; } = ".";
    [Parameter] public string? ManifestPath { get; set; }
    [Parameter] public SwitchParameter Add { get; set; }
    [Parameter] public string? Name { get; set; }

    protected override void EndProcessing()
    {
        var root = ResolvePsPath(Path);
        var defaultManifest = System.IO.Path.Combine(root, "drover.yaml");
        var manifest = !string.IsNullOrWhiteSpace(ManifestPath) ? ResolvePsPath(ManifestPath) : (Add.IsPresent || File.Exists(defaultManifest) ? defaultManifest : null);
        if (!Add.IsPresent)
        {
            WriteObject(RuleDiscoveryService.Discover(root, manifest));
            return;
        }
        var dryRun = !ShouldProcess(manifest!, "Add discovered analytic rule folders to Drover manifest");
        WriteObject(RuleDiscoveryService.DiscoverAndAdd(root, manifest!, dryRun, Name));
    }
}
