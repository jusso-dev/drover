using System.Management.Automation;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverSourceHealth"), OutputType(typeof(SourceHealthEntry))]
public sealed class GetDroverSourceHealthCmdlet : DroverCmdletBase
{
    [Parameter] public string[] Table { get; set; } = []; [Parameter, ValidateRange(1, 90)] public int NewSinceDays { get; set; } = 7;
    [Parameter, ValidateRange(2, 90)] public int Days { get; set; } = 30; [Parameter] public SwitchParameter DeepAll { get; set; }
    [Parameter] public SwitchParameter IncludeConnectors { get; set; }
    protected override void EndProcessing()
    {
        if (Days <= NewSinceDays)
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"-Days ({Days}) must be greater than -NewSinceDays ({NewSinceDays}), otherwise every table looks new."), "InvalidLookbackWindow", ErrorCategory.InvalidArgument, Days));
            return;
        }
        var rep = SourceHealthService.BuildAsync(DroverSession.RequireClient(), new() { Tables = [.. Table], NewSinceDays = NewSinceDays, LookbackDays = Days, DeepAll = DeepAll.IsPresent }, null, CancellationToken).GetAwaiter().GetResult();
        foreach (var w in rep.Warnings) WriteWarning(w);
        foreach (var s in rep.Sources) WriteObject(s);
        if (IncludeConnectors.IsPresent) foreach (var c in rep.Connectors) WriteObject(c);
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverUpstreamContent"), OutputType(typeof(UpstreamRuleVerdict))]
public sealed class TestDroverUpstreamContentCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public string? SchemaPath { get; set; } [Parameter] public SwitchParameter Gcc { get; set; } [Parameter] public string? SkipListPath { get; set; }
    /// <summary>Report a table the workspace does not have as an error instead of a warning.</summary>
    [Parameter] public SwitchParameter StrictTables { get; set; }
    protected override void EndProcessing()
    {
        var schema = !string.IsNullOrWhiteSpace(SchemaPath) ? KustoSchemaValidator.LoadSchemaCache(ResolvePsPath(SchemaPath)) : DroverSession.RequireClient().ExportWorkspaceSchemaAsync(CancellationToken).GetAwaiter().GetResult();
        var functions = DroverSession.Client is { } c ? UpstreamContentChecker.ListFunctionsAsync(c, CancellationToken).GetAwaiter().GetResult() : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rules = ResolveInputFiles(Path, ".yaml", ".yml", ".json").SelectMany(f => Drover.Core.Loaders.ContentLoaders.LoadDeployableAnalyticRules(f, w => WriteWarning(w))).ToList();
        var verdicts = UpstreamContentChecker.Check(rules, schema, new() { Gcc = Gcc.IsPresent, StrictTables = StrictTables.IsPresent, Functions = functions });
        if (!string.IsNullOrWhiteSpace(SkipListPath)) WriteFileEnsuringDir(ResolvePsPath(SkipListPath), UpstreamContentChecker.RenderSkipList(verdicts));
        foreach (var v in verdicts) WriteObject(v);
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverRuleBacktest"), OutputType(typeof(BacktestResult))]
public sealed class TestDroverRuleBacktestCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true, ValueFromPipeline = true)] public object[] InputObject { get; set; } = [];
    [Parameter, ValidateRange(1, 30)] public int Days { get; set; } = 7; [Parameter] public double MaxAlertsPerDay { get; set; } = 20;
    [Parameter] public SwitchParameter AllowNoData { get; set; }
    private readonly List<AnalyticRuleDefinition> _rules = [];
    protected override void ProcessRecord()
    {
        foreach (var o in InputObject)
            switch (o is PSObject p ? p.BaseObject : o)
            {
                case AnalyticRuleDefinition r: _rules.Add(r); break;
                case string path: foreach (var f in ResolveInputFiles([path], ".yaml", ".yml", ".json")) _rules.AddRange(Drover.Core.Loaders.ContentLoaders.LoadDeployableAnalyticRules(f, w => WriteWarning(w))); break;
                default: WriteError(new ErrorRecord(new ArgumentException("Pass analytic rule objects or file paths."), "BadInput", ErrorCategory.InvalidArgument, o)); break;
            }
    }
    protected override void EndProcessing()
    {
        if (double.IsNaN(MaxAlertsPerDay) || double.IsInfinity(MaxAlertsPerDay) || MaxAlertsPerDay < 0)
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"-MaxAlertsPerDay must be a finite non-negative number (got {MaxAlertsPerDay})."), "InvalidMaxAlertsPerDay", ErrorCategory.InvalidArgument, MaxAlertsPerDay));
            return;
        }
        foreach (var r in BacktestService.RunAsync(DroverSession.RequireClient(), _rules, new() { Days = Days, MaxAlertsPerDay = MaxAlertsPerDay, RequireData = !AllowNoData.IsPresent }, null, CancellationToken).GetAwaiter().GetResult()) WriteObject(r);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverTableUsage"), OutputType(typeof(TableUsage))]
public sealed class GetDroverTableUsageCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? Table { get; set; } [Parameter, ValidateRange(1, 90)] public int Days { get; set; } = 30;
    protected override void EndProcessing()
    {
        var warnings = new List<string>();
        var usage = DependencyIndex.BuildAsync(DroverSession.RequireClient(), Days, true, CancellationToken, warnings).GetAwaiter().GetResult();
        foreach (var w in warnings) WriteWarning(w);
        foreach (var u in usage)
            if (string.IsNullOrWhiteSpace(Table) || u.Table.Equals(Table, StringComparison.OrdinalIgnoreCase)) WriteObject(u);
    }
}

[Cmdlet(VerbsCommon.Find, "DroverTableMigration"), OutputType(typeof(MigrationFinding), typeof(PlaybookFinding))]
public sealed class FindDroverTableMigrationCmdlet : DroverCmdletBase
{
    [Parameter] public string[] CatalogPath { get; set; } = []; [Parameter] public string[] PlaybookResourceGroup { get; set; } = [];
    protected override void EndProcessing()
    {
        var c = DroverSession.RequireClient();
        var warnings = new List<string>();
        var findings = TableMigrationService.ScanWorkspaceAsync(c, TableMigrationService.LoadCatalog(CatalogPath.Select(ResolvePsPath)), CancellationToken, warnings).GetAwaiter().GetResult();
        var rgs = PlaybookResourceGroup.Select(rg => rg.StartsWith('/') ? rg : $"/subscriptions/{c.Target.SubscriptionId}/resourceGroups/{rg}").ToList();
        var playbooks = rgs.Count > 0 ? TableMigrationService.ScanPlaybooksAsync(c, rgs, CancellationToken, warnings).GetAwaiter().GetResult() : [];
        foreach (var w in warnings) WriteWarning(w);
        foreach (var f in findings) WriteObject(f);
        foreach (var p in playbooks) WriteObject(p);
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverWorkspaceDoctor"), OutputType(typeof(DoctorFinding))]
public sealed class TestDroverWorkspaceDoctorCmdlet : DroverCmdletBase
{
    [Parameter(ParameterSetName = "Unified", Mandatory = true)] public SwitchParameter Unified { get; set; }
    [Parameter(ParameterSetName = "Install", Mandatory = true)] public string InstallContentId { get; set; } = "";
    protected override void EndProcessing()
    {
        var c = DroverSession.RequireClient();
        foreach (var f in (Unified.IsPresent ? DoctorService.CheckUnifiedAsync(c, CancellationToken) : DoctorService.CheckInstallAsync(c, InstallContentId, CancellationToken)).GetAwaiter().GetResult()) WriteObject(f);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverFalsePositiveFix", SupportsShouldProcess = true), OutputType(typeof(FpCatalogEntry))]
public sealed class GetDroverFalsePositiveFixCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string[] Id { get; set; } = []; [Parameter] public string? ExportPath { get; set; } [Parameter] public SwitchParameter Force { get; set; }
    protected override void EndProcessing()
    {
        var all = FpCatalogService.Load().Entries;
        var unknown = Id.Where(id => !all.Any(e => e.Id.Equals(id, StringComparison.OrdinalIgnoreCase))).ToList();
        if (unknown.Count > 0)
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Unknown catalogue ID(s): {string.Join(", ", unknown)}. Run Get-DroverFalsePositiveFix without -Id to list them."), "UnknownFalsePositiveFix", ErrorCategory.InvalidArgument, Id));
        var entries = all.Where(e => Id.Length == 0 || Id.Contains(e.Id, StringComparer.OrdinalIgnoreCase)).ToList();
        if (!string.IsNullOrWhiteSpace(ExportPath))
        {
            var resolvedOut = ResolvePsPath(ExportPath);
            var yaml = FpCatalogService.Export(entries);
            FpCatalogService.CheckExportTarget(resolvedOut, yaml, Force.IsPresent);
            if (ShouldProcess(resolvedOut, "Export false-positive fix overlays")) WriteFileEnsuringDir(resolvedOut, yaml);
        }
        foreach (var e in entries) WriteObject(e);
    }
}
