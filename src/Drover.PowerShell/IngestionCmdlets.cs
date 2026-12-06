using System.Management.Automation;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

/// <summary>Silent-ingestion watchdog. Emits DoctorFinding objects (or the whole report with -PassThruReport).</summary>
[Cmdlet(VerbsDiagnostic.Test, "DroverIngestion"), OutputType(typeof(DoctorFinding), typeof(IngestionWatchdogReport))]
public sealed class TestDroverIngestionCmdlet : DroverCmdletBase
{
    [Parameter] public string? ConfigPath { get; set; }
    [Parameter] public SwitchParameter NoDiscover { get; set; }
    [Parameter, ValidateRange(1, 90)] public int Days { get; set; } = 14;
    [Parameter] public SwitchParameter NoDcr { get; set; }
    [Parameter] public SwitchParameter NoMetrics { get; set; }
    /// <summary>Schema snapshot: compared when it exists, written when it does not.</summary>
    [Parameter] public string? SnapshotPath { get; set; }
    [Parameter] public SwitchParameter PassThruReport { get; set; }

    protected override void EndProcessing()
    {
        var cfg = string.IsNullOrWhiteSpace(ConfigPath) ? new ExpectedSourcesConfig() : IngestionWatchdogService.LoadConfig(ResolvePsPath(ConfigPath));
        if (NoDiscover.IsPresent) cfg.AutoDiscover.Enabled = false;
        var o = new IngestionWatchdogOptions { Config = cfg, LookbackDays = Days, TraceDcrs = !NoDcr.IsPresent, DcrMetrics = !NoMetrics.IsPresent };
        string? snap = string.IsNullOrWhiteSpace(SnapshotPath) ? null : ResolvePsPath(SnapshotPath);
        if (snap is not null) { o.CaptureSchema = true; if (File.Exists(snap)) o.BaselineSchema = KustoSchemaValidator.LoadSchemaCache(snap); }
        var report = IngestionWatchdogService.RunAsync(DroverSession.RequireClient(), o, null, CancellationToken).GetAwaiter().GetResult();
        if (snap is not null && o.BaselineSchema is null && report.CurrentSchema is { Tables.Count: > 0 } cur) { KustoSchemaValidator.SaveSchemaCache(cur, snap); WriteHostInfo($"Wrote schema snapshot -> {snap}"); }
        foreach (var w in report.Warnings) WriteWarning(w);
        if (PassThruReport.IsPresent) { WriteObject(report); return; }
        foreach (var f in report.Findings) WriteObject(f);
    }
}

/// <summary>Writes the watchdog analytic rule + workbook for an expected-source config (deploy with Import-DroverBundle / drover apply).</summary>
[Cmdlet(VerbsData.Export, "DroverIngestionWatchdog", SupportsShouldProcess = true), OutputType(typeof(WatchdogArtifacts))]
public sealed class ExportDroverIngestionWatchdogCmdlet : DroverCmdletBase
{
    [Parameter(Mandatory = true)] public string ConfigPath { get; set; } = "";
    [Parameter(Mandatory = true)] public string OutputDirectory { get; set; } = "";
    [Parameter, ValidateSet("auto", "datatable", "watchlist")] public string Inventory { get; set; } = "auto";
    /// <summary>Add auto-discovered sources from the connected workspace (otherwise the config alone is used).</summary>
    [Parameter] public SwitchParameter Discover { get; set; }

    protected override void EndProcessing()
    {
        var cfg = IngestionWatchdogService.LoadConfig(ResolvePsPath(ConfigPath));
        var warnings = new List<string>();
        var client = Discover.IsPresent ? DroverSession.RequireClient() : DroverSession.Client;
        var discovered = Discover.IsPresent && cfg.AutoDiscover.Enabled ? IngestionWatchdogService.DiscoverAsync(client!, cfg.AutoDiscover, cfg.Defaults, warnings, CancellationToken).GetAwaiter().GetResult() : [];
        Dictionary<string, string>? plans = null;
        if (client is not null) { try { var t = client.ListTablesAsync(CancellationToken).GetAwaiter().GetResult(); if (t.Count > 0) plans = t.ToDictionary(x => x.Name, x => x.Plan, StringComparer.OrdinalIgnoreCase); } catch (Exception ex) when (ex is not OperationCanceledException) { warnings.Add($"table plans: {ex.Message}"); } }
        var inv = IngestionWatchdogService.ResolveInventory(cfg, discovered, plans, warnings);
        var art = IngestionWatchdogService.Generate(inv, Inventory, client?.Target.WorkspaceName);
        foreach (var w in warnings.Concat(art.Warnings)) WriteWarning(w);
        var dir = ResolvePsPath(OutputDirectory);
        if (!ShouldProcess(dir, $"Write watchdog rule + workbook ({inv.Count} source(s), {art.InventoryMode})")) return;
        WriteFileEnsuringDir(Path.Combine(dir, "ingestion-watchdog.rule.yaml"), art.RuleYaml);
        WriteFileEnsuringDir(Path.Combine(dir, "ingestion-watchdog.workbook.json"), art.WorkbookJson);
        if (art.WatchlistCsv is { } csv) WriteFileEnsuringDir(Path.Combine(dir, "expected-sources.csv"), csv);
        WriteFileEnsuringDir(Path.Combine(dir, "drover-snippet.yaml"), art.ManifestSnippet);
        WriteObject(art);
    }
}

/// <summary>Per-table value ledger: cost, content that reads each table, tier recommendation and detections you would lose.</summary>
[Cmdlet(VerbsCommon.Get, "DroverTableLedger"), OutputType(typeof(LedgerEntry), typeof(ValueLedgerReport))]
public sealed class GetDroverTableLedgerCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? Table { get; set; }
    [Parameter, ValidateRange(1, 90)] public int Days { get; set; } = 30;
    [Parameter] public string? PricePath { get; set; }
    [Parameter] public SwitchParameter PassThruReport { get; set; }

    protected override void EndProcessing()
    {
        var prices = string.IsNullOrWhiteSpace(PricePath) ? null : ValueLedgerService.LoadPrices(ResolvePsPath(PricePath));
        var report = ValueLedgerService.BuildAsync(DroverSession.RequireClient(), new() { Days = Days, Prices = prices }, CancellationToken).GetAwaiter().GetResult();
        foreach (var w in report.Warnings) WriteWarning(w);
        if (PassThruReport.IsPresent) { WriteObject(report); return; }
        foreach (var e in report.Tables) if (string.IsNullOrWhiteSpace(Table) || e.Table.Equals(Table, StringComparison.OrdinalIgnoreCase)) WriteObject(e);
    }
}
