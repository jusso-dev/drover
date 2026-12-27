using System.Management.Automation;
using Drover.Core.AzureDevOps;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsData.Export, "DroverHtmlReport"), OutputType(typeof(string))]
public sealed class ExportDroverHtmlReportCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Manifest", Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter(ParameterSetName = "Manifest"), ValidateSet("Plan", "Validation")] public string ReportType { get; set; } = "Plan";
    [Parameter(ParameterSetName = "Manifest")] public SwitchParameter Offline { get; set; }
    [Parameter(ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)] public DeploymentSummary? Deployment { get; set; }
    [Parameter(ParameterSetName = "Deployment")] public string BundleName { get; set; } = "sentinel-bundle";
    [Parameter(Position = 1, Mandatory = true)] public string OutputPath { get; set; } = "";
    [Parameter] public SwitchParameter RedactThreatIntel { get; set; } [Parameter] public SwitchParameter RedactKql { get; set; }

    protected override void EndProcessing()
    {
        var output = ResolvePsPath(OutputPath); var opts = new HtmlReportOptions { RedactThreatIntel = RedactThreatIntel.IsPresent, RedactKql = RedactKql.IsPresent };
        string html;
        if (ParameterSetName == "Deployment" && Deployment is not null) html = HtmlReportRenderer.RenderDeploymentReport(Deployment, BundleName);
        else
        {
            var orch = new BundleOrchestrator(); var bundle = orch.LoadBundleFromManifest(ResolvePsPath(ManifestPath));
            html = ReportType.Equals("Validation", StringComparison.OrdinalIgnoreCase)
                ? HtmlReportRenderer.RenderValidationReport(bundle, new ContentValidator().ValidateBundle(bundle), ManifestPath, opts)
                : HtmlReportRenderer.RenderPlanReport(bundle, orch.BuildPlanAsync(bundle, Offline.IsPresent ? null : DroverSession.Client, CancellationToken).GetAwaiter().GetResult(), ManifestPath, opts);
        }
        WriteFileEnsuringDir(output, html); WriteObject(output);
    }
}

[Cmdlet(VerbsData.Export, "DroverJUnitReport"), OutputType(typeof(string))]
public sealed class ExportDroverJUnitReportCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter(Position = 1, Mandatory = true)] public string OutputPath { get; set; } = "";
    [Parameter] public SwitchParameter RedactThreatIntel { get; set; }
    protected override void EndProcessing() { var o = ResolvePsPath(OutputPath); var b = new BundleOrchestrator().LoadBundleFromManifest(ResolvePsPath(ManifestPath)); WriteFileEnsuringDir(o, AzureDevOpsReporter.BuildJUnitXml(b, new ContentValidator().ValidateBundle(b), RedactThreatIntel.IsPresent)); WriteObject(o); }
}

[Cmdlet(VerbsData.Publish, "DroverAdoSummary")]
public sealed class PublishDroverAdoSummaryCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Plan", Mandatory = true, ValueFromPipeline = true)] public DeploymentPlan? Plan { get; set; }
    [Parameter(Position = 0, ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)] public DeploymentSummary? Deployment { get; set; }
    [Parameter(Position = 0, ParameterSetName = "Validation", Mandatory = true, ValueFromPipeline = true)] public ValidationReport? Validation { get; set; }
    [Parameter] public string? SummaryMarkdownPath { get; set; }
    [Parameter] public SwitchParameter RedactKql { get; set; }
    protected override void ProcessRecord()
    {
        var md = string.IsNullOrWhiteSpace(SummaryMarkdownPath) ? null : ResolvePsPath(SummaryMarkdownPath);
        using var w = new StringWriter();
        if (Plan is not null) AzureDevOpsReporter.WritePlanLoggingCommands(Plan, w, md, RedactKql.IsPresent);
        else if (Deployment is not null) AzureDevOpsReporter.WriteDeploymentLoggingCommands(Deployment, w, md);
        else if (Validation is not null) AzureDevOpsReporter.WriteValidationLoggingCommands(Validation, w);
        foreach (var line in w.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries)) Host.UI.WriteLine(line.TrimEnd('\r'));
    }
}

[Cmdlet(VerbsData.Publish, "DroverAdoPrComment", SupportsShouldProcess = true), OutputType(typeof(string))]
public sealed class PublishDroverAdoPrCommentCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Plan", Mandatory = true, ValueFromPipeline = true)] public DeploymentPlan? Plan { get; set; }
    [Parameter(Position = 0, ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)] public DeploymentSummary? Deployment { get; set; }
    [Parameter(ParameterSetName = "Markdown", Mandatory = true)] public string Markdown { get; set; } = "";
    [Parameter] public SwitchParameter RedactKql { get; set; }
    protected override void ProcessRecord()
    {
        var content = Plan is not null ? AzureDevOpsReporter.RenderPlanMarkdown(Plan, RedactKql.IsPresent) : Deployment is not null ? AzureDevOpsReporter.RenderDeploymentMarkdown(Deployment) : Markdown;
        var env = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (!ShouldProcess($"PR #{env.PullRequestId ?? "unknown"}", "Post or update Azure DevOps PR comment")) { WriteObject("WhatIf: Would post Drover comment to Azure DevOps PR."); return; }
        WriteObject(AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(env, content, ct: CancellationToken).GetAwaiter().GetResult());
    }
}
