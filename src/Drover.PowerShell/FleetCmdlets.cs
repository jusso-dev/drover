using System.Management.Automation;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;

namespace Drover.PowerShell;

/// <summary>Multi-workspace (MSSP) health dashboard. Read-only. Mirrors 'drover fleet report'.</summary>
[Cmdlet(VerbsCommon.Get, "DroverFleetReport"), OutputType(typeof(FleetReport))]
public sealed class GetDroverFleetReportCmdlet : DroverCmdletBase
{
    [Parameter(Mandatory = true, ParameterSetName = "File")] public string TargetsFile { get; set; } = "";
    [Parameter(Mandatory = true, ParameterSetName = "Discover")] public SwitchParameter Discover { get; set; }
    [Parameter(ParameterSetName = "Discover")] public string[] SubscriptionId { get; set; } = [];
    /// <summary>drover.yaml for drift checks.</summary>
    [Parameter] public string? ManifestPath { get; set; }
    [Parameter] public string? HtmlPath { get; set; }
    [Parameter] public string? JsonPath { get; set; }
    [Parameter, ValidateRange(1, 90)] public int Days { get; set; } = 7;
    [Parameter, ValidateRange(1, 64)] public int Concurrency { get; set; } = 8;
    [Parameter, ValidateRange(0, 10000)] public double? PricePerGb { get; set; }
    [Parameter] public string Currency { get; set; } = "USD";

    protected override void EndProcessing()
    {
        IAccessTokenProvider tokens = new AzureIdentityTokenProvider();
        List<WorkspaceTargetConfig> targets;
        if (Discover.IsPresent)
        {
            using var arm = new SentinelRestClient(new SentinelWorkspaceTarget { WorkspaceName = "(discovery)" }, tokens);
            var filter = SubscriptionId.Length == 0 ? null : SubscriptionId.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var (found, warnings) = FleetService.DiscoverAsync(arm, filter is null ? null : filter.Contains, 8, CancellationToken).GetAwaiter().GetResult();
            foreach (var w in warnings) WriteWarning(w);
            targets = found;
        }
        else targets = MultiWorkspaceOrchestrator.LoadTargetsFile(ResolvePsPath(TargetsFile));
        var o = new FleetOptions { Days = Days, MaxConcurrency = Concurrency, PricePerGb = PricePerGb, Currency = Currency };
        if (ManifestPath is not null) { var mp = ResolvePsPath(ManifestPath); o.Manifest = new BundleOrchestrator().LoadManifest(mp); o.ManifestBaseDir = Path.GetDirectoryName(mp); } else o.Drift = false;
        var report = FleetService.RunAsync(targets, t => new SentinelRestClient(t, tokens), o, "0.4.0", CancellationToken).GetAwaiter().GetResult();
        if (HtmlPath is not null) WriteFileEnsuringDir(ResolvePsPath(HtmlPath), FleetDashboardRenderer.Render(report));
        if (JsonPath is not null) WriteFileEnsuringDir(ResolvePsPath(JsonPath), System.Text.Json.JsonSerializer.Serialize(report, new System.Text.Json.JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase }));
        WriteHostInfo($"Fleet: {report.Workspaces.Count} workspace(s): {report.Count("critical")} critical, {report.Count("warning")} warning, {report.Count("good")} good.");
        WriteObject(report);
    }
}
