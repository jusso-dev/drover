using System.Management.Automation;
using Drover.Core.Reporting;
using Drover.Core.Services;

namespace Drover.PowerShell;

/// <summary>Defender-portal cutover audit of the connected workspace (read-only). Mirrors 'drover doctor cutover'.</summary>
[Cmdlet(VerbsDiagnostic.Test, "DroverDefenderCutover"), OutputType(typeof(CutoverAuditReport))]
public sealed class TestDroverDefenderCutoverCmdlet : DroverCmdletBase
{
    /// <summary>Optional drover.yaml: repo rules are linted too and patches target repo files.</summary>
    [Parameter(Position = 0)] public string? ManifestPath { get; set; }
    /// <summary>Resource groups (names in the workspace subscription, or full /subscriptions/.../resourceGroups/... scopes) whose Logic Apps are scanned.</summary>
    [Parameter] public string[] PlaybookResourceGroup { get; set; } = [];
    [Parameter, ValidateRange(1, 90)] public int Days { get; set; } = 30;
    [Parameter, ValidateRange(0, 10000)] public double? PricePerGb { get; set; }
    [Parameter] public string Currency { get; set; } = "USD";
    [Parameter] public SwitchParameter NoGraph { get; set; }
    [Parameter] public string? PatchDirectory { get; set; }
    [Parameter] public string? SummaryPath { get; set; }
    [Parameter] public string? SarifPath { get; set; }

    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var o = new CutoverAuditOptions
        {
            Days = Days, PricePerGb = PricePerGb, Currency = Currency, CheckGroups = !NoGraph.IsPresent,
            PatchDirectory = PatchDirectory is null ? null : ResolvePsPath(PatchDirectory),
            Bundle = ManifestPath is null ? null : new BundleOrchestrator().LoadBundleFromManifest(ResolvePsPath(ManifestPath)),
            PlaybookScopes = PlaybookResourceGroup.Select(rg => rg.StartsWith('/') ? rg : $"/subscriptions/{client.Target.SubscriptionId}/resourceGroups/{rg}").ToList()
        };
        var report = DefenderCutoverService.AuditAsync(client, o, CancellationToken).GetAwaiter().GetResult();
        foreach (var w in report.Warnings) WriteWarning(w);
        if (SummaryPath is not null) WriteFileEnsuringDir(ResolvePsPath(SummaryPath), FindingsRenderer.RenderMarkdown($"Defender portal cutover audit: `{report.WorkspaceName}`", report.Findings));
        if (SarifPath is not null) WriteFileEnsuringDir(ResolvePsPath(SarifPath), FindingsRenderer.RenderSarif("drover-cutover", "0.4.0", report.Findings));
        WriteHostInfo($"Cutover readiness {report.ReadinessScore}/100: {report.ErrorCount} error(s), {report.WarningCount} warning(s); {report.PatchFiles.Count} patch file(s). Nothing was changed.");
        WriteObject(report);
    }
}
