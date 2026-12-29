using System.Management.Automation;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverAnalyticRule"), OutputType(typeof(AnalyticRuleDefinition))]
public sealed class GetDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter] public SwitchParameter EnabledOnly { get; set; } [Parameter] public SwitchParameter DisabledOnly { get; set; }
    [Parameter(Position = 0)] public string? Name { get; set; }
    protected override void EndProcessing()
    {
        if (EnabledOnly.IsPresent && DisabledOnly.IsPresent) { ThrowTerminatingError(new ErrorRecord(new ArgumentException("Specify either -EnabledOnly or -DisabledOnly, not both."), "ConflictingEnabledFilters", ErrorCategory.InvalidArgument, null)); return; }
        var pat = string.IsNullOrWhiteSpace(Name) ? null : new WildcardPattern(Name, WildcardOptions.IgnoreCase);
        foreach (var r in DroverSession.RequireClient().ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult())
            if ((!EnabledOnly.IsPresent || r.Enabled) && (!DisabledOnly.IsPresent || !r.Enabled) && (pat is null || pat.IsMatch(r.DisplayName))) WriteObject(r);
    }
}

[Cmdlet(VerbsData.Import, "DroverAnalyticRule", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)] public AnalyticRuleDefinition[] InputObject { get; set; } = [];
    [Parameter] public SwitchParameter Enable { get; set; } [Parameter] public SwitchParameter Disable { get; set; } [Parameter] public SwitchParameter SkipExistingEnabled { get; set; } [Parameter] public SwitchParameter KeepEnabled { get; set; }
    [Parameter] public SwitchParameter Recurse { get; set; } = new SwitchParameter(true);
    private readonly List<AnalyticRuleDefinition> _rules = [];
    /// <summary>The IDs of rules read from their own files, also of those that could not be used.</summary>
    private readonly HashSet<string> _own = new(StringComparer.OrdinalIgnoreCase);
    private readonly ContentValidator _validator = new();
    private int _failed;

    protected override void BeginProcessing() { if (Enable.IsPresent && Disable.IsPresent) ThrowTerminatingError(new ErrorRecord(new ArgumentException("Specify either -Enable or -Disable, not both."), "ConflictingEnableFlags", ErrorCategory.InvalidArgument, null));
        if (KeepEnabled.IsPresent && (Disable.IsPresent || SkipExistingEnabled.IsPresent)) ThrowTerminatingError(new ErrorRecord(new ArgumentException("Specify only one of -KeepEnabled, -SkipExistingEnabled and -Disable."), "ConflictingEnableFlags", ErrorCategory.InvalidArgument, null)); }
    protected override void ProcessRecord()
    {
        var items = ParameterSetName == "Object"
            ? InputObject
            : ResolveInputFiles(Path, recurseFilenameWildcards: Recurse.IsPresent, ".yaml", ".yml", ".json").SelectMany(LoadFile);

        foreach (var r in items)
        {
            if (r is null || string.IsNullOrWhiteSpace(r.DisplayName)) { WriteError(new ErrorRecord(new ArgumentException("AnalyticRuleDefinition input object is null or missing DisplayName."), "MalformedAnalyticRule", ErrorCategory.InvalidData, r)); continue; }
            if (!r.FromPackage) _own.Add(r.ResolveRuleId());
            var val = _validator.ValidateAnalyticRule(r);
            var errs = val.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
            if (errs.Count > 0)
            {
                _failed++;
                var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                var srcNote = string.IsNullOrWhiteSpace(r.SourcePath) ? "" : $" from '{r.SourcePath}'";
                var fullMsg = $"Cannot import analytic rule '{r.DisplayName}'{srcNote}: {reasons}";
                WriteError(new ErrorRecord(new InvalidOperationException(fullMsg), "AnalyticRuleValidationFailed", ErrorCategory.InvalidData, r.SourcePath ?? (object)r));
                WriteObject(new ItemDeploymentResult("AnalyticRule", r.ResolveRuleId(), r.DisplayName, false, "Failed", fullMsg));
                continue;
            }
            foreach (var ignored in val.Issues.Where(i => i.Code == "DR-LD-003")) WriteWarning($"{r.DisplayName}: {ignored.Message}");
            if (Enable.IsPresent) r.Enabled = true; else if (Disable.IsPresent) r.Enabled = false;
            _rules.Add(r);
        }
    }
    private List<AnalyticRuleDefinition> LoadFile(string f)
    {
        try
        {
            var rules = ContentLoaders.LoadDeployableAnalyticRules(f, WriteWarning, null, id => _own.Add(id));
            WriteVerbose($"Loaded {rules.Count} analytic rule(s) from '{f}'.");
            return rules;
        }
        catch (Exception ex)
        {
            _failed++;
            var ids = ContentLoaders.ReadRuleIds(f);
            _own.UnionWith(ids.Count > 0 ? ids : ["*"]); // Nobody knows which rule an emptied file held
            var fullMsg = $"Cannot import analytic rule from '{f}': {ex.GetType().Name}: {ex.Message}";
            WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "AnalyticRuleLoadFailed", ErrorCategory.InvalidData, f));
            WriteObject(new ItemDeploymentResult("AnalyticRule", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
            return [];
        }
    }

    protected override void EndProcessing()
    {
        WriteHostInfo($"Importing {_rules.Count} analytic rule(s){(_failed > 0 ? $", {_failed} failed validation/parsing" : "")}.");
        HashSet<string>? enabledIds = null, enabledNames = null;
        var mayDisable = !Disable.IsPresent && _rules.Any(r => !r.Enabled);
        if ((SkipExistingEnabled.IsPresent || mayDisable) && DroverSession.Client is { } existingClient)
        {
            var live = Drover.Core.Services.DeployedNames.MarkLive(existingClient.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult(), existingClient.Target);
            Drover.Core.Services.DeployedNames.Adopt(_rules, live, existingClient.Target, "AnalyticRule", r => r.DisplayName, r => r.SourcePath); // It may be live under an ID from an earlier release
            enabledIds = live.Where(r => r.Enabled).Select(Drover.Core.Services.DeployedNames.LiveName).ToHashSet(StringComparer.OrdinalIgnoreCase);
            enabledNames = live.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName)).Select(r => r.DisplayName.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        }
        var read = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in _rules)
        {
            var id = rule.ResolveRuleId();
            // A solution has its rules as files and, switched off, in its package
            var note = rule.FromPackage && _own.Contains(id) ? "The rule has its own file here, so its copy in the package was left out."
                : rule.FromPackage && _own.Contains("*") ? "A file here is empty or damaged and could be this rule's own, so its copy in the package was left out."
                : !read.Add(id) ? "Another rule with the same ID was read first, so this one was left out." : null;
            if (note is not null) { WriteWarning($"{rule.DisplayName}: {note}"); WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Skipped", note)); continue; }
            if (SkipExistingEnabled.IsPresent && ((enabledIds?.Contains(id) == true) || (!string.IsNullOrWhiteSpace(rule.DisplayName) && enabledNames?.Contains(rule.DisplayName.Trim()) == true)))
            { WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Skipped", "Already enabled in workspace")); continue; }
            if (mayDisable && !rule.Enabled && enabledIds?.Contains(id) == true)
            {
                if (KeepEnabled.IsPresent) rule.Enabled = true;
                else
                {
                    const string off = "Not changed: this rule is switched on in the workspace and off in the file. Use -KeepEnabled to update it and leave it on, -SkipExistingEnabled to leave it as it is, or -Disable to switch it off.";
                    WriteError(new ErrorRecord(new InvalidOperationException($"{rule.DisplayName}: {off}"), "LiveRuleWouldBeDisabled", ErrorCategory.InvalidOperation, rule));
                    WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, false, "Failed", off)); continue;
                }
            }
            ExecuteUpsert("AnalyticRule", id, rule.DisplayName, $"{rule.DisplayName} ({id})", "Upsert Sentinel Analytic Rule", "UpsertAnalyticRuleFailed", rule, async () => { await DroverSession.RequireClient().UpsertAnalyticRuleAsync(rule, CancellationToken); return "Upserted"; });
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverHuntingQuery", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverHuntingQueryCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)] public HuntingQueryDefinition[] InputObject { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    private readonly List<HuntingQueryDefinition> _hunts = [];
    private readonly HashSet<string> _names = new(StringComparer.OrdinalIgnoreCase), _unused = new(StringComparer.OrdinalIgnoreCase);
    private readonly ContentValidator _validator = new();
    protected override void ProcessRecord()
    {
        IEnumerable<HuntingQueryDefinition> items;
        if (ParameterSetName == "Object")
        {
            items = InputObject;
        }
        else
        {
            var loaded = new List<HuntingQueryDefinition>();
            foreach (var f in ResolveInputFiles(Path, ".kql", ".yaml", ".yml", ".json"))
            {
                try
                {
                    var hs = ContentLoaders.LoadDeployableHuntingQueries(f, WriteWarning, null, name => _unused.Add(string.IsNullOrWhiteSpace(File.ReadAllText(f)) ? "*" : name));
                    WriteVerbose($"Loaded {hs.Count} hunting query(s) from '{f}'.");
                    loaded.AddRange(hs);
                }
                catch (Exception ex)
                {
                    var names = ContentLoaders.ReadNames(f).Select(n => n.Value).ToList();
                    _unused.UnionWith(names.Count > 0 ? names : ["*"]);
                    var fullMsg = $"Cannot import hunting query from '{f}': {ex.GetType().Name}: {ex.Message}";
                    WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "HuntingQueryLoadFailed", ErrorCategory.InvalidData, f));
                    WriteObject(new ItemDeploymentResult("HuntingQuery", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
                }
            }
            items = loaded;
        }
        foreach (var h in items)
        {
            if (h is null || string.IsNullOrWhiteSpace(h.DisplayName)) { WriteError(new ErrorRecord(new ArgumentException("HuntingQueryDefinition input object is null or missing DisplayName."), "MalformedHuntingQuery", ErrorCategory.InvalidData, h)); continue; }
            if (!h.FromPackage && !_names.Add(h.DisplayName)) WriteWarning($"[DR-HQ-004] {h.DisplayName}: Another hunting query with this name is being imported as well.");
            if (!SkipValidation.IsPresent)
            {
                var val = _validator.ValidateHuntingQuery(h);
                foreach (var w in val.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {h.DisplayName}: {w.Message}");
                var errs = val.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                if (errs.Count > 0)
                {
                    var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                    WriteError(new ErrorRecord(new InvalidOperationException($"Cannot import hunting query '{h.DisplayName}': {reasons}"), "HuntingQueryValidationFailed", ErrorCategory.InvalidData, h));
                    WriteObject(new ItemDeploymentResult("HuntingQuery", h.ResolveSearchId(), h.DisplayName, false, "Failed", reasons));
                    continue;
                }
            }
            _hunts.Add(h);
        }
    }
    protected override void EndProcessing() { WriteHostInfo($"Importing {_hunts.Count} hunting query(s)."); foreach (var h in _hunts) { var id = h.ResolveSearchId();
        if (h.FromPackage && (_names.Contains(h.DisplayName) || _unused.Contains(h.DisplayName) || _unused.Contains("*"))) { WriteObject(new ItemDeploymentResult("HuntingQuery", id, h.DisplayName, true, "Skipped", "The hunting query has its own file here, so its copy in the package was left out.")); continue; }
        ExecuteUpsert("HuntingQuery", id, h.DisplayName, $"{h.DisplayName} ({id})", "Upsert Sentinel Hunting Query", "UpsertHuntingQueryFailed", h, async () => { await DroverSession.RequireClient().UpsertHuntingQueryAsync(h, CancellationToken); return "Upserted"; }); } }
}

[Cmdlet(VerbsData.Import, "DroverThreatIntel", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverThreatIntelCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)] public ThreatIntelIndicator[] InputObject { get; set; } = [];
    [Parameter, ValidateSet("Auto", "Stix", "Misp", "Csv", "Txt")] public string Format { get; set; } = "Auto";
    [Parameter] public string Source { get; set; } = "Drover"; [Parameter] public string TlpLevel { get; set; } = "TLP:AMBER";
    [Parameter, ValidateRange(0, 100)] public int Confidence { get; set; } = 75; [Parameter, ValidateRange(1, 3650)] public int ValidDays { get; set; } = 90; [Parameter] public string[] Labels { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    private readonly List<ThreatIntelIndicator> _indicators = []; private readonly ThreatIntelParser _parser = new();
    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
            foreach (var ind in InputObject) if (ind is null || string.IsNullOrWhiteSpace(ind.Pattern)) WriteError(new ErrorRecord(new ArgumentException("ThreatIntelIndicator input object is null or missing Pattern."), "MalformedThreatIntel", ErrorCategory.InvalidData, ind)); else _indicators.Add(ind);
        else
        {
            var opts = new ThreatIntelParseOptions { Format = Format, Source = Source, TlpLevel = TlpLevel, DefaultConfidence = Confidence, DefaultValidDays = ValidDays, DefaultLabels = [.. Labels] };
            foreach (var f in ResolveInputFiles(Path, ".json", ".csv", ".txt", ".stix", ".ioc"))
            {
                try { _indicators.AddRange(_parser.ParseFile(f, opts)); }
                catch (Exception ex)
                {
                    var fullMsg = $"Cannot import threat intelligence from '{f}': {ex.GetType().Name}: {ex.Message}";
                    WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "ThreatIntelLoadFailed", ErrorCategory.InvalidData, f));
                    WriteObject(new ItemDeploymentResult("ThreatIntel", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
                }
            }
        }
    }
    protected override void EndProcessing()
    {
        if (_indicators.Count == 0) return;
        var deduped = ThreatIntelParser.Deduplicate(_indicators);
        if (!SkipValidation.IsPresent)
        {
            var report = new ContentValidator().ValidateBundle(new DroverBundle { ThreatIntelIndicators = deduped });
            foreach (var w in report.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {w.ResourceName}: {w.Message}");
            var errs = report.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
            if (errs.Count > 0)
            {
                foreach (var e in errs) WriteError(new ErrorRecord(new InvalidOperationException($"[{e.Code}] {e.ResourceName}: {e.Message}"), e.Code, ErrorCategory.InvalidData, e));
                WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{deduped.Count} indicator(s)", false, "Failed", $"Validation failed with {errs.Count} error(s)."));
                return;
            }
        }
        ExecuteUpsert("ThreatIntel", "stix-upload", $"{deduped.Count} indicator(s)", $"{deduped.Count} STIX 2.1 indicator(s)", "Upload Sentinel Threat Intelligence", "UploadThreatIntelFailed", deduped, async () => { await DroverSession.RequireClient().UploadThreatIntelIndicatorsAsync(deduped, Source, CancellationToken); return "Uploaded"; });
    }
}

[Cmdlet(VerbsData.Import, "DroverWatchlist", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWatchlistCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public string? Alias { get; set; }
    [Parameter] public string? ItemsSearchKey { get; set; }
    [Parameter] public string? DisplayName { get; set; }
    [Parameter] public string? Description { get; set; }
    [Parameter] public string Provider { get; set; } = "Drover";
    [Parameter] public string[] Labels { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }

    protected override void EndProcessing()
    {
        var files = ResolveInputFiles(Path, ".csv", ".json", ".yaml", ".yml");
        var defaults = new WatchlistSourceConfig
        {
            Alias = Alias ?? "",
            DisplayName = DisplayName,
            Description = Description,
            ItemsSearchKey = ItemsSearchKey ?? "",
            Provider = Provider,
            Labels = [.. Labels]
        };
        var watchlists = ContentLoaders.LoadWatchlistsFromFiles(files, defaults, WriteWarning, (failedFile, ex) =>
        {
            var fullMsg = $"Cannot import watchlist from '{failedFile}': {ex.GetType().Name}: {ex.Message}";
            WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "WatchlistLoadFailed", ErrorCategory.InvalidData, failedFile));
            WriteObject(new ItemDeploymentResult("Watchlist", "", System.IO.Path.GetFileName(failedFile), false, "Failed", fullMsg));
        });
        var validator = new ContentValidator();
        foreach (var wl in watchlists)
        {
            if (!SkipValidation.IsPresent)
            {
                var report = validator.ValidateBundle(new DroverBundle { Watchlists = [wl] });
                foreach (var w in report.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {wl.Alias}: {w.Message}");
                var errs = report.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                if (errs.Count > 0)
                {
                    var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                    WriteError(new ErrorRecord(new InvalidOperationException($"Cannot import watchlist '{wl.Alias}': {reasons}"), "WatchlistValidationFailed", ErrorCategory.InvalidData, wl));
                    WriteObject(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, false, "Failed", reasons));
                    continue;
                }
            }
            ExecuteUpsert("Watchlist", wl.Alias, wl.DisplayName, $"{wl.Alias} ({wl.Items.Count} items)", "Upsert Sentinel Watchlist", "UpsertWatchlistFailed", wl, async () => { await DroverSession.RequireClient().UpsertWatchlistAsync(wl, CancellationToken); return $"Upserted ({wl.Items.Count} items)"; });
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverAutomationRule", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAutomationRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    protected override void EndProcessing()
    {
        var validator = new ContentValidator();
        foreach (var f in ResolveInputFiles(Path, ".yaml", ".yml", ".json"))
        {
            List<AutomationRuleDefinition> loaded;
            try { loaded = ContentLoaders.LoadAutomationRules(f); }
            catch (Exception ex)
            {
                var fullMsg = $"Cannot import automation rule from '{f}': {ex.GetType().Name}: {ex.Message}";
                WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "AutomationRuleLoadFailed", ErrorCategory.InvalidData, f));
                WriteObject(new ItemDeploymentResult("AutomationRule", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
                continue;
            }
            foreach (var r in loaded)
            {
                var id = r.ResolveRuleId();
                if (!SkipValidation.IsPresent)
                {
                    var report = validator.ValidateBundle(new DroverBundle { AutomationRules = [r] });
                    foreach (var w in report.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {r.DisplayName}: {w.Message}");
                    var errs = report.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                    if (errs.Count > 0)
                    {
                        var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                        WriteError(new ErrorRecord(new InvalidOperationException($"Cannot import automation rule '{r.DisplayName}': {reasons}"), "AutomationRuleValidationFailed", ErrorCategory.InvalidData, r));
                        WriteObject(new ItemDeploymentResult("AutomationRule", id, r.DisplayName, false, "Failed", reasons));
                        continue;
                    }
                }
                ExecuteUpsert("AutomationRule", id, r.DisplayName, $"{r.DisplayName} ({id})", "Upsert Sentinel Automation Rule", "UpsertAutomationRuleFailed", r, async () => { await DroverSession.RequireClient().UpsertAutomationRuleAsync(r, CancellationToken); return "Upserted"; });
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverWorkbook", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWorkbookCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    protected override void EndProcessing()
    {
        var validator = new ContentValidator();
        foreach (var f in ResolveInputFiles(Path, ".json"))
        {
            List<WorkbookDefinition> found;
            try { found = ContentLoaders.LoadWorkbooks(f); }
            catch (Exception ex)
            {
                var fullMsg = $"Cannot import workbook from '{f}': {ex.GetType().Name}: {ex.Message}";
                WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "WorkbookLoadFailed", ErrorCategory.InvalidData, f));
                WriteObject(new ItemDeploymentResult("Workbook", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
                continue;
            }
            foreach (var wb in found)
            {
                var id = wb.ResolveWorkbookId();
                if (!SkipValidation.IsPresent)
                {
                    var report = validator.ValidateBundle(new DroverBundle { Workbooks = [wb] });
                    foreach (var w in report.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {wb.DisplayName}: {w.Message}");
                    var errs = report.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                    if (errs.Count > 0)
                    {
                        var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                        WriteError(new ErrorRecord(new InvalidOperationException($"Cannot import workbook '{wb.DisplayName}': {reasons}"), "WorkbookValidationFailed", ErrorCategory.InvalidData, wb));
                        WriteObject(new ItemDeploymentResult("Workbook", id, wb.DisplayName, false, "Failed", reasons));
                        continue;
                    }
                }
                ExecuteUpsert("Workbook", id, wb.DisplayName, $"{wb.DisplayName} ({id})", "Upsert Sentinel Workbook", "UpsertWorkbookFailed", wb, async () => { await DroverSession.RequireClient().UpsertWorkbookAsync(wb, CancellationToken); return "Upserted"; });
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverParser", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverParserCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    protected override void EndProcessing()
    {
        var validator = new ContentValidator();
        foreach (var f in ResolveInputFiles(Path, ".yaml", ".yml", ".kql"))
        {
            KqlParserDefinition p;
            try { p = ContentLoaders.LoadParser(f); }
            catch (Exception ex)
            {
                var fullMsg = $"Cannot import KQL parser from '{f}': {ex.GetType().Name}: {ex.Message}";
                WriteError(new ErrorRecord(new InvalidOperationException(fullMsg, ex), "ParserLoadFailed", ErrorCategory.InvalidData, f));
                WriteObject(new ItemDeploymentResult("KqlParser", "", System.IO.Path.GetFileName(f), false, "Failed", fullMsg));
                continue;
            }
            var id = p.ResolveSearchId();
            if (!SkipValidation.IsPresent)
            {
                var report = validator.ValidateBundle(new DroverBundle { Parsers = [p] });
                foreach (var w in report.Issues.Where(i => i.Severity == ValidationSeverity.Warning)) WriteWarning($"[{w.Code}] {p.FunctionAlias}: {w.Message}");
                var errs = report.Issues.Where(i => i.Severity == ValidationSeverity.Error).ToList();
                if (errs.Count > 0)
                {
                    var reasons = string.Join("; ", errs.Select(e => $"[{e.Code}] {e.Message}"));
                    WriteError(new ErrorRecord(new InvalidOperationException($"Cannot import KQL parser '{p.FunctionAlias}': {reasons}"), "ParserValidationFailed", ErrorCategory.InvalidData, p));
                    WriteObject(new ItemDeploymentResult("KqlParser", id, p.FunctionAlias, false, "Failed", reasons));
                    continue;
                }
            }
            ExecuteUpsert("KqlParser", id, p.FunctionAlias, $"{p.FunctionAlias} ({id})", "Upsert Sentinel KQL Parser", "UpsertParserFailed", p, async () => { await DroverSession.RequireClient().UpsertParserAsync(p, CancellationToken); return "Upserted"; });
        }
    }
}
