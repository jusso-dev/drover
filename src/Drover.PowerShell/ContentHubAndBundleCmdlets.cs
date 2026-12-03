using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverContentHubSolution")]
[OutputType(typeof(ContentHubPackageInfo))]
public sealed class GetDroverContentHubSolutionCmdlet : PSCmdlet
{
    [Parameter(Position = 0)]
    public string? Filter { get; set; }

    [Parameter]
    public SwitchParameter InstalledOnly { get; set; }

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var packages = InstalledOnly.IsPresent
            ? client.ListInstalledContentHubPackagesAsync().GetAwaiter().GetResult()
            : client.ListContentHubCatalogAsync(Filter).GetAwaiter().GetResult();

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
public sealed class InstallDroverContentHubSolutionCmdlet : PSCmdlet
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
            if (!ShouldProcess(id, "Install Sentinel Content Hub Solution"))
            {
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, true, "WhatIf"));
                continue;
            }

            var client = DroverSession.RequireClient();
            var sw = Stopwatch.StartNew();
            try
            {
                client.InstallContentHubSolutionAsync(id, Version).GetAwaiter().GetResult();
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
                    var rules = hub.ExtractAnalyticRulesFromTemplatesAsync(spec).GetAwaiter().GetResult();
                    foreach (var r in rules)
                    {
                        client.UpsertAnalyticRuleAsync(r).GetAwaiter().GetResult();
                        WriteObject(new ItemDeploymentResult("ContentHubAnalyticRule", r.ResolveRuleId(), r.DisplayName, true, "Upserted"));
                    }
                }
            }
            catch (Exception ex)
            {
                WriteObject(new ItemDeploymentResult("ContentHubSolution", id, id, false, "Failed", ex.Message, sw.Elapsed));
            }
        }
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverContent")]
[OutputType(typeof(ValidationReport))]
public sealed class TestDroverContentCmdlet : PSCmdlet
{
    [Parameter(Position = 0, ParameterSetName = "Manifest", Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public object[] InputObject { get; set; } = [];

    private readonly DroverBundle _pipedBundle = new() { Name = "piped-content" };
    private readonly BundleOrchestrator _orchestrator = new();
    private readonly ContentValidator _validator = new();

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

        var report = _validator.ValidateBundle(bundle);
        WriteObject(report);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverPlan")]
[OutputType(typeof(DeploymentPlan))]
public sealed class GetDroverPlanCmdlet : PSCmdlet
{
    [Parameter(Position = 0, Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter]
    public SwitchParameter Offline { get; set; }

    protected override void EndProcessing()
    {
        var orchestrator = new BundleOrchestrator();
        var resolved = GetUnresolvedProviderPathFromPSPath(ManifestPath);
        var bundle = orchestrator.LoadBundleFromManifest(resolved);
        var client = Offline.IsPresent ? null : DroverSession.Client;
        var plan = orchestrator.BuildPlanAsync(bundle, client).GetAwaiter().GetResult();
        WriteObject(plan);
    }
}

[Cmdlet(VerbsData.Import, "DroverBundle", SupportsShouldProcess = true)]
[OutputType(typeof(DeploymentSummary))]
public sealed class ImportDroverBundleCmdlet : PSCmdlet
{
    [Parameter(Position = 0, Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter]
    [ValidateRange(1, 16)]
    public int MaxConcurrency { get; set; } = 4;

    [Parameter]
    public SwitchParameter SkipValidation { get; set; }

    protected override void EndProcessing()
    {
        var orchestrator = new BundleOrchestrator();
        var resolved = GetUnresolvedProviderPathFromPSPath(ManifestPath);
        var bundle = orchestrator.LoadBundleFromManifest(resolved);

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
            var offlinePlan = orchestrator.BuildPlanAsync(bundle, DroverSession.Client).GetAwaiter().GetResult();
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
        var summary = orchestrator.DeployBundleAsync(bundle, client, dryRun: false, maxConcurrency: MaxConcurrency)
            .GetAwaiter()
            .GetResult();
        WriteObject(summary);
    }
}

[Cmdlet(VerbsData.Export, "DroverBundle")]
[OutputType(typeof(string))]
public sealed class ExportDroverBundleCmdlet : PSCmdlet
{
    [Parameter(Position = 0, Mandatory = true)]
    public string OutputDirectory { get; set; } = string.Empty;

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var resolved = GetUnresolvedProviderPathFromPSPath(OutputDirectory);
        var manifestPath = new BundleOrchestrator()
            .ExportWorkspaceBundleAsync(client, resolved)
            .GetAwaiter()
            .GetResult();
        WriteObject(manifestPath);
    }
}
