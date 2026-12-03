using System.Management.Automation;
using Drover.Core.AzureDevOps;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsData.Export, "DroverHtmlReport")]
[OutputType(typeof(string))]
public sealed class ExportDroverHtmlReportCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Manifest", Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter(ParameterSetName = "Manifest")]
    [ValidateSet("Plan", "Validation")]
    public string ReportType { get; set; } = "Plan";

    [Parameter(ParameterSetName = "Manifest")]
    public SwitchParameter Offline { get; set; }

    [Parameter(ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)]
    public DeploymentSummary? Deployment { get; set; }

    [Parameter(ParameterSetName = "Deployment")]
    public string BundleName { get; set; } = "sentinel-bundle";

    [Parameter(Position = 1, Mandatory = true)]
    public string OutputPath { get; set; } = string.Empty;

    [Parameter]
    public SwitchParameter RedactThreatIntel { get; set; }

    [Parameter]
    public SwitchParameter RedactKql { get; set; }

    protected override void EndProcessing()
    {
        var output = GetUnresolvedProviderPathFromPSPath(OutputPath);
        var dir = Path.GetDirectoryName(output);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);

        var htmlOpts = new HtmlReportOptions
        {
            RedactThreatIntel = RedactThreatIntel.IsPresent,
            RedactKql = RedactKql.IsPresent
        };

        string html;
        if (ParameterSetName == "Deployment" && Deployment is not null)
        {
            html = HtmlReportRenderer.RenderDeploymentReport(Deployment, BundleName);
        }
        else
        {
            var manifest = GetUnresolvedProviderPathFromPSPath(ManifestPath);
            var orchestrator = new BundleOrchestrator();
            var bundle = orchestrator.LoadBundleFromManifest(manifest);

            if (ReportType.Equals("Validation", StringComparison.OrdinalIgnoreCase))
            {
                var report = new ContentValidator().ValidateBundle(bundle);
                html = HtmlReportRenderer.RenderValidationReport(bundle, report, ManifestPath, htmlOpts);
            }
            else
            {
                var client = Offline.IsPresent ? null : DroverSession.Client;
                var plan = orchestrator.BuildPlanAsync(bundle, client, CancellationToken).GetAwaiter().GetResult();
                html = HtmlReportRenderer.RenderPlanReport(bundle, plan, ManifestPath, htmlOpts);
            }
        }

        File.WriteAllText(output, html);
        WriteObject(output);
    }
}

[Cmdlet(VerbsData.Export, "DroverJUnitReport")]
[OutputType(typeof(string))]
public sealed class ExportDroverJUnitReportCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string ManifestPath { get; set; } = string.Empty;

    [Parameter(Position = 1, Mandatory = true)]
    public string OutputPath { get; set; } = string.Empty;

    protected override void EndProcessing()
    {
        var manifest = GetUnresolvedProviderPathFromPSPath(ManifestPath);
        var output = GetUnresolvedProviderPathFromPSPath(OutputPath);

        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        var report = new ContentValidator().ValidateBundle(bundle);
        var xml = AzureDevOpsReporter.BuildJUnitXml(bundle, report);

        var dir = Path.GetDirectoryName(output);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(output, xml);

        WriteObject(output);
    }
}

[Cmdlet(VerbsData.Publish, "DroverAdoSummary")]
public sealed class PublishDroverAdoSummaryCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Plan", Mandatory = true, ValueFromPipeline = true)]
    public DeploymentPlan? Plan { get; set; }

    [Parameter(Position = 0, ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)]
    public DeploymentSummary? Deployment { get; set; }

    [Parameter(Position = 0, ParameterSetName = "Validation", Mandatory = true, ValueFromPipeline = true)]
    public ValidationReport? Validation { get; set; }

    [Parameter]
    public string? SummaryMarkdownPath { get; set; }

    protected override void ProcessRecord()
    {
        var mdPath = string.IsNullOrWhiteSpace(SummaryMarkdownPath)
            ? null
            : GetUnresolvedProviderPathFromPSPath(SummaryMarkdownPath);

        using var writer = new StringWriter();
        if (Plan is not null)
        {
            AzureDevOpsReporter.WritePlanLoggingCommands(Plan, writer, mdPath);
        }
        else if (Deployment is not null)
        {
            AzureDevOpsReporter.WriteDeploymentLoggingCommands(Deployment, writer, mdPath);
        }
        else if (Validation is not null)
        {
            AzureDevOpsReporter.WriteValidationLoggingCommands(Validation, writer);
        }

        foreach (var line in writer.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            Host.UI.WriteLine(line.TrimEnd('\r'));
        }
    }
}

[Cmdlet(VerbsData.Publish, "DroverAdoPrComment", SupportsShouldProcess = true)]
[OutputType(typeof(string))]
public sealed class PublishDroverAdoPrCommentCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Plan", Mandatory = true, ValueFromPipeline = true)]
    public DeploymentPlan? Plan { get; set; }

    [Parameter(Position = 0, ParameterSetName = "Deployment", Mandatory = true, ValueFromPipeline = true)]
    public DeploymentSummary? Deployment { get; set; }

    [Parameter(ParameterSetName = "Markdown", Mandatory = true)]
    public string Markdown { get; set; } = string.Empty;

    protected override void ProcessRecord()
    {
        var content = Plan is not null
            ? AzureDevOpsReporter.RenderPlanMarkdown(Plan)
            : Deployment is not null
                ? AzureDevOpsReporter.RenderDeploymentMarkdown(Deployment)
                : Markdown;

        var env = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (!ShouldProcess($"PR #{env.PullRequestId ?? "unknown"}", "Post or update Azure DevOps PR comment"))
        {
            WriteObject("WhatIf: Would post Drover comment to Azure DevOps PR.");
            return;
        }

        var result = AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(env, content)
            .GetAwaiter()
            .GetResult();
        WriteObject(result);
    }
}
