using System.Management.Automation;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverDrift"), OutputType(typeof(DriftReport))]
public sealed class GetDroverDriftCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string ManifestPath { get; set; } = "";
    [Parameter] public SwitchParameter IncludeUnmanaged { get; set; } [Parameter] public SwitchParameter Absorb { get; set; } [Parameter] public SwitchParameter Attribute { get; set; }
    protected override void EndProcessing()
    {
        var orch = new BundleOrchestrator(); var path = ResolvePsPath(ManifestPath);
        var bundle = orch.LoadBundleFor(orch.LoadManifest(path), Path.GetDirectoryName(path) ?? Directory.GetCurrentDirectory(), DroverSession.RequireClient().Target, out var note);
        if (note is not null) WriteWarning(note);
        WriteObject(DriftService.DetectAsync(bundle, DroverSession.RequireClient(), new() { IncludeUnmanaged = IncludeUnmanaged.IsPresent, Absorb = Absorb.IsPresent, Attribute = Attribute.IsPresent }, CancellationToken).GetAwaiter().GetResult());
    }
}

[Cmdlet(VerbsData.Backup, "DroverWorkspace", SupportsShouldProcess = true), OutputType(typeof(BackupManifest))]
public sealed class BackupDroverWorkspaceCmdlet : DroverCmdletBase
{
    [Parameter(ParameterSetName = "File", Mandatory = true)] public string OutputPath { get; set; } = "";
    [Parameter(ParameterSetName = "Blob", Mandatory = true)] public string StorageAccount { get; set; } = "";
    [Parameter(ParameterSetName = "Blob", Mandatory = true)] public string Container { get; set; } = "";
    [Parameter(ParameterSetName = "Blob")] public string? Prefix { get; set; }
    [Parameter(ParameterSetName = "Blob"), ValidateRange(1, 10000)] public int? Keep { get; set; }
    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var version = typeof(BackupService).Assembly.GetName().Version?.ToString(3) ?? "0.4.0";
        var (zip, manifest) = BackupService.CreateAsync(client, version, m => WriteVerbose(m), CancellationToken).GetAwaiter().GetResult();
        foreach (var w in manifest.Warnings) WriteWarning(w);
        if (!BackupService.HasAnyRestorableRead(manifest) && BackupService.MissingContent(manifest).Count > 0)
            throw new InvalidOperationException($"Backup of '{client.Target.WorkspaceName}' could not read any restorable collection, so no backup file was written.");
        if (ParameterSetName == "File")
        {
            var p = ResolvePsPath(OutputPath);
            if (ShouldProcess(p, "Write Sentinel workspace backup zip"))
            {
                WriteBytesEnsuringDir(p, zip);
                WriteHostInfo($"Wrote backup -> {p}");
            }
        }
        else
        {
            var name = BackupService.BlobName(client.Target, Prefix, manifest.CreatedAt);
            if (ShouldProcess($"{StorageAccount}/{Container}/{name}", "Upload Sentinel workspace backup zip"))
            {
                using var store = new AzureBlobStore(AzureBlobStore.BuildContainerUri(StorageAccount, Container, client.Target.ManagementEndpoint), new AzureIdentityTokenProvider(authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(client.Target.ManagementEndpoint), subscriptionId: client.Target.SubscriptionId));
                store.UploadAsync(name, zip, "application/zip", CancellationToken).GetAwaiter().GetResult();
                WriteHostInfo($"Wrote backup -> {store.Describe(name)}");
                if (Keep is not null && BackupService.MissingContent(manifest).Count > 0) WriteWarning("Older backups were kept: this one is incomplete, so -Keep was not applied.");
                else if (Keep is { } k) foreach (var gone in BackupService.PruneAsync(store, BackupService.BlobPrefix(client.Target, Prefix), k, false, CancellationToken).GetAwaiter().GetResult()) WriteVerbose($"Pruned {gone}");
            }
        }
        WriteObject(manifest);
    }
}

[Cmdlet(VerbsData.Restore, "DroverWorkspace", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class RestoreDroverWorkspaceCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string Path { get; set; } = "";
    [Parameter] public string[] Kind { get; set; } = []; [Parameter] public SwitchParameter Overwrite { get; set; } [Parameter] public SwitchParameter DisableRules { get; set; }
    [Parameter] public System.Collections.Hashtable? Rewrite { get; set; }
    protected override void EndProcessing()
    {
        if (Path.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Refusing insecure backup URL '{Path}' (HTTPS required)."), "InsecureBackupUrl", ErrorCategory.InvalidArgument, Path));
            return;
        }
        byte[] zip;
        if (Path.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            var (container, blob) = AzureBlobStore.ParseBlobUrl(Path);
            using var store = new AzureBlobStore(container, new AzureIdentityTokenProvider(authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(container.Host)));
            zip = store.DownloadAsync(blob, CancellationToken).GetAwaiter().GetResult();
        }
        else zip = File.ReadAllBytes(ResolvePsPath(Path));
        var client = DroverSession.RequireClient();
        var opts = new RestoreOptions { DryRun = !ShouldProcess(client.Target.WorkspaceName, "Restore Sentinel content from backup"), Overwrite = Overwrite.IsPresent, DisableRules = DisableRules.IsPresent, Kinds = Kind.Length == 0 ? null : Kind.ToHashSet(StringComparer.OrdinalIgnoreCase) };
        if (Rewrite is not null) foreach (System.Collections.DictionaryEntry e in Rewrite) opts.Rewrites.Add(new(e.Key.ToString()!, e.Value?.ToString() ?? ""));
        foreach (var r in BackupService.RestoreAsync(zip, client, opts, m => WriteVerbose(m), CancellationToken).GetAwaiter().GetResult()) WriteObject(r);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverRuleHealth"), OutputType(typeof(RuleHealthEntry))]
public sealed class GetDroverRuleHealthCmdlet : DroverCmdletBase
{
    [Parameter, ValidateRange(1, 365)] public int Days { get; set; } = 30;
    [Parameter] public SwitchParameter SkipDependencies { get; set; } [Parameter] public SwitchParameter FlaggedOnly { get; set; }
    protected override void EndProcessing()
    {
        var rep = RuleHealthService.BuildAsync(DroverSession.RequireClient(), new() { LookbackDays = Days, CheckDataDependencies = !SkipDependencies.IsPresent }, CancellationToken).GetAwaiter().GetResult();
        foreach (var w in rep.Warnings) WriteWarning(w);
        foreach (var r in rep.Rules) if (!FlaggedOnly.IsPresent || r.Flags.Count > 0) WriteObject(r);
    }
}

[Cmdlet(VerbsCommon.Set, "DroverAnalyticRule", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class SetDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string[] Name { get; set; } = [];
    [Parameter] public string? WhereSeverity { get; set; } [Parameter] public string? WhereTactic { get; set; } [Parameter] public string? WhereTechnique { get; set; }
    [Parameter, ValidateSet("contenthub", "custom")] public string? WhereSource { get; set; } [Parameter] public string? WhereKind { get; set; } [Parameter] public SwitchParameter EnabledOnly { get; set; } [Parameter] public SwitchParameter DisabledOnly { get; set; }
    [Parameter, ValidateSet("High", "Medium", "Low", "Informational")] public string? Severity { get; set; }
    [Parameter] public string? QueryFrequency { get; set; } [Parameter] public string? QueryPeriod { get; set; }
    [Parameter] public bool? SuppressionEnabled { get; set; } [Parameter] public string? SuppressionDuration { get; set; } [Parameter] public bool? CreateIncident { get; set; }
    [Parameter] public string[] AddTactic { get; set; } = []; [Parameter] public string[] RemoveTactic { get; set; } = []; [Parameter] public string? AppendQuery { get; set; }
    [Parameter] public SwitchParameter AllMatches { get; set; }
    protected override void EndProcessing()
    {
        if (EnabledOnly.IsPresent && DisabledOnly.IsPresent) { ThrowTerminatingError(new ErrorRecord(new ArgumentException("Specify either -EnabledOnly or -DisabledOnly, not both."), "ConflictingEnabledFilters", ErrorCategory.InvalidArgument, null)); return; }
        var normFreq = string.IsNullOrWhiteSpace(QueryFrequency) ? null : Drover.Core.Loaders.ContentLoaders.NormalizeDuration(QueryFrequency, QueryFrequency);
        var normPeriod = string.IsNullOrWhiteSpace(QueryPeriod) ? null : Drover.Core.Loaders.ContentLoaders.NormalizeDuration(QueryPeriod, QueryPeriod);
        var normSupp = string.IsNullOrWhiteSpace(SuppressionDuration) ? null : Drover.Core.Loaders.ContentLoaders.NormalizeDuration(SuppressionDuration, SuppressionDuration);
        if (normFreq is not null && !ContentValidator.TryParseIsoDuration(normFreq, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryFrequency '{QueryFrequency}'."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryFrequency)); return; }
        if (normPeriod is not null && !ContentValidator.TryParseIsoDuration(normPeriod, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryPeriod '{QueryPeriod}'."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryPeriod)); return; }
        if (normSupp is not null && !ContentValidator.TryParseIsoDuration(normSupp, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -SuppressionDuration '{SuppressionDuration}'."), "InvalidDuration", ErrorCategory.InvalidArgument, SuppressionDuration)); return; }
        if (!string.IsNullOrWhiteSpace(AppendQuery))
        {
            if (!AppendQuery.TrimStart().StartsWith('|')) { ThrowTerminatingError(new ErrorRecord(new ArgumentException("-AppendQuery must start with a KQL pipe '|', e.g. \"| where Account !in~ ('svc-ci')\"."), "InvalidAppendQuery", ErrorCategory.InvalidArgument, AppendQuery)); return; }
            var (_, suffixProblems) = OverlayService.BuildSuffixChecked(new RuleOverlay { QueryAppend = AppendQuery });
            if (suffixProblems.Count > 0) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -AppendQuery KQL: {string.Join(" ", suffixProblems)}"), "InvalidAppendQuery", ErrorCategory.InvalidArgument, AppendQuery)); return; }
        }
        foreach (var t in AddTactic) if (!ContentValidator.IsValidTactic(t)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid MITRE tactic '{t}' passed to -AddTactic."), "InvalidTactic", ErrorCategory.InvalidArgument, t)); return; }
        var filter = new RuleFilter { Severity = WhereSeverity, Tactic = WhereTactic, Technique = WhereTechnique, Source = WhereSource, Kind = WhereKind, Enabled = EnabledOnly.IsPresent ? true : DisabledOnly.IsPresent ? false : null };
        if (filter.InvalidValue() is { } badFilter) { ThrowTerminatingError(new ErrorRecord(new ArgumentException(badFilter), "InvalidFilter", ErrorCategory.InvalidArgument, null)); return; }
        var edit = new RuleEdit { Severity = Severity, QueryFrequency = normFreq, QueryPeriod = normPeriod, SuppressionEnabled = SuppressionEnabled, SuppressionDuration = normSupp, CreateIncident = CreateIncident, AddTactics = [.. AddTactic], RemoveTactics = [.. RemoveTactic], QueryAppend = AppendQuery };
        if (edit.IsEmpty) { ThrowTerminatingError(new ErrorRecord(new ArgumentException("Nothing to change."), "NoEdit", ErrorCategory.InvalidArgument, null)); return; }
        if (Name.Length == 0 && filter.IsEmpty) { ThrowTerminatingError(new ErrorRecord(new ArgumentException("Pass -Name and/or a -Where* filter; refusing to edit every rule."), "Unscoped", ErrorCategory.InvalidArgument, null)); return; }
        var client = DroverSession.RequireClient(); var live = client.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult();
        List<AnalyticRuleDefinition> rules;
        if (Name.Length > 0)
        {
            var sel = AnalyticRuleOperations.Select(live, Name, AllMatches.IsPresent);
            if (!sel.IsComplete) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Selectors not found: {string.Join(", ", sel.NotFound)}; ambiguous: {string.Join(", ", sel.Ambiguous.Keys)} (use -AllMatches)."), "Selector", ErrorCategory.ObjectNotFound, null)); return; }
            rules = sel.Rules.Where(filter.Matches).ToList();
        }
        else rules = live.Where(filter.Matches).ToList();
        if (rules.Count == 0) { WriteWarning("No analytic rules matched, so nothing was changed."); return; }
        var dry = !ShouldProcess($"{rules.Count} analytic rule(s)", "Update analytic rule properties");
        foreach (var r in BulkRuleEditor.ApplyAsync(client, rules, edit, dry, CancellationToken).GetAwaiter().GetResult()) WriteObject(r);
    }
}

[Cmdlet(VerbsData.Update, "DroverRuleTemplate", SupportsShouldProcess = true), OutputType(typeof(TemplateUpgradeItem))]
public sealed class UpdateDroverRuleTemplateCmdlet : DroverCmdletBase
{
    [Parameter] public string? OverlayPath { get; set; } [Parameter] public SwitchParameter AcceptTemplateQuery { get; set; }
    [Parameter] public SwitchParameter NoGate { get; set; } [Parameter] public SwitchParameter Gcc { get; set; }
    protected override void EndProcessing()
    {
        var client = DroverSession.RequireClient();
        var overlays = string.IsNullOrWhiteSpace(OverlayPath) ? null : TemplateUpgradeService.LoadOverlays(ResolvePsPath(OverlayPath));
        foreach (var w in overlays?.Warnings ?? []) WriteWarning(w);
        var items = TemplateUpgradeService.PlanAsync(client, null, new() { Overlays = overlays, AcceptTemplateQuery = AcceptTemplateQuery.IsPresent, Gate = !NoGate.IsPresent, Gcc = Gcc.IsPresent }, CancellationToken).GetAwaiter().GetResult();
        foreach (var it in items)
        {
            if (it.Blocked is not null) { WriteWarning($"{it.Live.DisplayName}: not upgraded to v{it.ToVersion}. {it.Blocked}"); WriteObject(it); continue; }
            if (it.Note is not null) WriteWarning($"{it.Live.DisplayName}: {it.Note}");
            if (it.Pinned) { WriteWarning($"{it.Live.DisplayName}: template v{it.ToVersion} is held by solutions.lock; skipping upgrade."); WriteObject(it); continue; }
            if (it.GateFailed) { WriteWarning($"{it.Live.DisplayName}: not upgraded to v{it.ToVersion}, because it would not run here. {string.Join(" ", (it.GateIssues ?? []).Select(g => g.Message))}"); WriteObject(it); continue; }
            if (it.QueryConflict && !AcceptTemplateQuery.IsPresent) { WriteWarning($"{it.Live.DisplayName}: live query differs from template v{it.ToVersion}; add an overlay queryAppend or pass -AcceptTemplateQuery."); WriteObject(it); continue; }
            if (ShouldProcess(it.Live.DisplayName, $"Upgrade template v{it.FromVersion} -> v{it.ToVersion}"))
                try { client.UpsertAnalyticRuleAsync(it.Merged, CancellationToken).GetAwaiter().GetResult(); }
                catch (Exception ex) when (ex is not OperationCanceledException and not PipelineStoppedException)
                {
                    // The others are independent of this one, and it is picked up again next time
                    WriteError(new ErrorRecord(ex, "TemplateUpgradeFailed", ErrorCategory.WriteError, it));
                    continue;
                }
            WriteObject(it);
        }
    }
}

[Cmdlet(VerbsDiagnostic.Test, "DroverDefenderReadiness"), OutputType(typeof(ValidationReport))]
public sealed class TestDroverDefenderReadinessCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? ManifestPath { get; set; }
    protected override void EndProcessing()
    {
        if (!string.IsNullOrWhiteSpace(ManifestPath)) { var b = LoadForReading(ManifestPath); WriteObject(DefenderReadinessChecker.Check(b.AnalyticRules, b.AutomationRules)); return; }
        var c = DroverSession.RequireClient();
        WriteObject(DefenderReadinessChecker.Check(c.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult(), c.ListAutomationRulesAsync(CancellationToken).GetAwaiter().GetResult()));
    }
}

[Cmdlet(VerbsData.Export, "DroverCoverage"), OutputType(typeof(TechniqueCoverage))]
public sealed class ExportDroverCoverageCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? ManifestPath { get; set; } [Parameter] public string? NavigatorLayerPath { get; set; } [Parameter] public SwitchParameter EnabledOnly { get; set; }
    protected override void EndProcessing()
    {
        var rules = !string.IsNullOrWhiteSpace(ManifestPath) ? LoadForReading(ManifestPath).AnalyticRules : DroverSession.RequireClient().ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult();
        if (EnabledOnly.IsPresent) rules = rules.Where(r => r.Enabled).ToList();
        if (!string.IsNullOrWhiteSpace(NavigatorLayerPath)) WriteFileEnsuringDir(ResolvePsPath(NavigatorLayerPath), CoverageReporter.BuildNavigatorLayer(rules, "Sentinel coverage"));
        foreach (var c in CoverageReporter.ByTechnique(rules)) WriteObject(c);
    }
}
