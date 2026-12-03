using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommon.Get, "DroverAnalyticRule")]
[OutputType(typeof(AnalyticRuleDefinition))]
public sealed class GetDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter]
    public SwitchParameter EnabledOnly { get; set; }

    [Parameter]
    public SwitchParameter DisabledOnly { get; set; }

    [Parameter(Position = 0)]
    public string? Name { get; set; }

    protected override void EndProcessing()
    {
        if (EnabledOnly.IsPresent && DisabledOnly.IsPresent)
        {
            ThrowTerminatingError(new ErrorRecord(
                new ArgumentException("Specify either -EnabledOnly or -DisabledOnly, not both."),
                "ConflictingEnabledFilters",
                ErrorCategory.InvalidArgument,
                null));
            return;
        }

        var client = DroverSession.RequireClient();
        var rules = client.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult();
        WildcardPattern? pattern = string.IsNullOrWhiteSpace(Name)
            ? null
            : new WildcardPattern(Name, WildcardOptions.IgnoreCase);

        foreach (var rule in rules)
        {
            if (EnabledOnly.IsPresent && !rule.Enabled) continue;
            if (DisabledOnly.IsPresent && rule.Enabled) continue;
            if (pattern is not null && !pattern.IsMatch(rule.DisplayName)) continue;
            WriteObject(rule);
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverAnalyticRule", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAnalyticRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true)]
    [Alias("FullName")]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public AnalyticRuleDefinition[] InputObject { get; set; } = [];

    [Parameter]
    public SwitchParameter Enable { get; set; }

    [Parameter]
    public SwitchParameter Disable { get; set; }

    [Parameter]
    public SwitchParameter SkipExistingEnabled { get; set; }

    private readonly List<AnalyticRuleDefinition> _rules = [];

    protected override void BeginProcessing()
    {
        if (Enable.IsPresent && Disable.IsPresent)
        {
            ThrowTerminatingError(new ErrorRecord(
                new ArgumentException("Specify either -Enable or -Disable, not both."),
                "ConflictingEnableFlags",
                ErrorCategory.InvalidArgument,
                null));
        }
    }

    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
        {
            foreach (var r in InputObject)
            {
                if (r is null || string.IsNullOrWhiteSpace(r.DisplayName))
                {
                    WriteError(new ErrorRecord(
                        new ArgumentException("AnalyticRuleDefinition input object is null or missing DisplayName."),
                        "MalformedAnalyticRule",
                        ErrorCategory.InvalidData,
                        r));
                    continue;
                }
                ApplyEnableOverride(r);
                _rules.Add(r);
            }
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yaml", ".yml", ".json"))
                {
                    foreach (var rule in ContentLoaders.LoadAnalyticRules(file))
                    {
                        ApplyEnableOverride(rule);
                        _rules.Add(rule);
                    }
                }
            }
        }
    }

    private void ApplyEnableOverride(AnalyticRuleDefinition rule)
    {
        if (Enable.IsPresent) rule.Enabled = true;
        else if (Disable.IsPresent) rule.Enabled = false;
    }

    protected override void EndProcessing()
    {
        HashSet<string>? existingEnabledIds = null;
        HashSet<string>? existingEnabledNames = null;
        if (SkipExistingEnabled.IsPresent && DroverSession.Client is not null)
        {
            var liveRules = DroverSession.Client.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult();
            existingEnabledIds = liveRules
                .Where(r => r.Enabled)
                .Select(r => r.ResolveRuleId())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            existingEnabledNames = liveRules
                .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.DisplayName))
                .Select(r => r.DisplayName.Trim())
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        foreach (var rule in _rules)
        {
            CancellationToken.ThrowIfCancellationRequested();
            var id = rule.ResolveRuleId();
            if (SkipExistingEnabled.IsPresent &&
                ((existingEnabledIds is not null && existingEnabledIds.Contains(id)) ||
                 (existingEnabledNames is not null && !string.IsNullOrWhiteSpace(rule.DisplayName) && existingEnabledNames.Contains(rule.DisplayName.Trim()))))
            {
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Skipped", "Already enabled in workspace"));
                continue;
            }

            if (!ShouldProcess($"{rule.DisplayName} ({id})", "Upsert Sentinel Analytic Rule"))
            {
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "WhatIf"));
                continue;
            }

            var client = DroverSession.RequireClient();
            var sw = Stopwatch.StartNew();
            try
            {
                client.UpsertAnalyticRuleAsync(rule, CancellationToken).GetAwaiter().GetResult();
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var failed = new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed);
                WriteObject(failed);
                WriteError(new ErrorRecord(ex, "UpsertAnalyticRuleFailed", ErrorCategory.WriteError, rule));
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverHuntingQuery", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverHuntingQueryCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true)]
    [Alias("FullName")]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public HuntingQueryDefinition[] InputObject { get; set; } = [];

    private readonly List<HuntingQueryDefinition> _hunts = [];

    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
        {
            foreach (var h in InputObject)
            {
                if (h is null || string.IsNullOrWhiteSpace(h.DisplayName))
                {
                    WriteError(new ErrorRecord(
                        new ArgumentException("HuntingQueryDefinition input object is null or missing DisplayName."),
                        "MalformedHuntingQuery",
                        ErrorCategory.InvalidData,
                        h));
                    continue;
                }
                _hunts.Add(h);
            }
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".kql", ".yaml", ".yml", ".json"))
                {
                    _hunts.AddRange(ContentLoaders.LoadHuntingQueries(file));
                }
            }
        }
    }

    protected override void EndProcessing()
    {
        foreach (var hunt in _hunts)
        {
            CancellationToken.ThrowIfCancellationRequested();
            var id = hunt.ResolveSearchId();
            if (!ShouldProcess($"{hunt.DisplayName} ({id})", "Upsert Sentinel Hunting Query"))
            {
                WriteObject(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, true, "WhatIf"));
                continue;
            }

            var client = DroverSession.RequireClient();
            var sw = Stopwatch.StartNew();
            try
            {
                client.UpsertHuntingQueryAsync(hunt, CancellationToken).GetAwaiter().GetResult();
                WriteObject(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, true, "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var failed = new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, false, "Failed", ex.Message, sw.Elapsed);
                WriteObject(failed);
                WriteError(new ErrorRecord(ex, "UpsertHuntingQueryFailed", ErrorCategory.WriteError, hunt));
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverThreatIntel", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverThreatIntelCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true)]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public ThreatIntelIndicator[] InputObject { get; set; } = [];

    [Parameter]
    [ValidateSet("Auto", "Stix", "Misp", "Csv", "Txt")]
    public string Format { get; set; } = "Auto";

    [Parameter]
    public string Source { get; set; } = "Drover";

    [Parameter]
    public string TlpLevel { get; set; } = "TLP:AMBER";

    [Parameter]
    [ValidateRange(0, 100)]
    public int Confidence { get; set; } = 75;

    [Parameter]
    public int ValidDays { get; set; } = 90;

    [Parameter]
    public string[] Labels { get; set; } = [];

    private readonly List<ThreatIntelIndicator> _indicators = [];
    private readonly ThreatIntelParser _parser = new();

    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
        {
            foreach (var ind in InputObject)
            {
                if (ind is null || string.IsNullOrWhiteSpace(ind.Pattern))
                {
                    WriteError(new ErrorRecord(
                        new ArgumentException("ThreatIntelIndicator input object is null or missing Pattern."),
                        "MalformedThreatIntel",
                        ErrorCategory.InvalidData,
                        ind));
                    continue;
                }
                _indicators.Add(ind);
            }
        }
        else
        {
            var opts = new ThreatIntelParseOptions
            {
                Format = Format,
                Source = Source,
                TlpLevel = TlpLevel,
                DefaultConfidence = Confidence,
                DefaultValidDays = ValidDays,
                DefaultLabels = [.. Labels]
            };

            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".json", ".csv", ".txt", ".stix", ".ioc"))
                {
                    _indicators.AddRange(_parser.ParseFile(file, opts));
                }
            }
        }
    }

    protected override void EndProcessing()
    {
        if (_indicators.Count == 0) return;
        CancellationToken.ThrowIfCancellationRequested();

        if (!ShouldProcess($"{_indicators.Count} STIX 2.1 indicator(s)", "Upload Sentinel Threat Intelligence"))
        {
            WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{_indicators.Count} indicator(s)", true, "WhatIf"));
            return;
        }

        var client = DroverSession.RequireClient();
        var sw = Stopwatch.StartNew();
        try
        {
            var count = client.UploadThreatIntelIndicatorsAsync(_indicators, Source, CancellationToken).GetAwaiter().GetResult();
            WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{count} indicator(s)", true, "Uploaded", null, sw.Elapsed));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var failed = new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{_indicators.Count} indicator(s)", false, "Failed", ex.Message, sw.Elapsed);
            WriteObject(failed);
            WriteError(new ErrorRecord(ex, "UploadThreatIntelFailed", ErrorCategory.WriteError, _indicators));
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverWatchlist", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWatchlistCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string Path { get; set; } = string.Empty;

    [Parameter(Mandatory = true)]
    public string Alias { get; set; } = string.Empty;

    [Parameter(Mandatory = true)]
    public string ItemsSearchKey { get; set; } = string.Empty;

    [Parameter]
    public string? DisplayName { get; set; }

    [Parameter]
    public string? Description { get; set; }

    [Parameter]
    public string Provider { get; set; } = "Drover";

    [Parameter]
    public string[] Labels { get; set; } = [];

    protected override void EndProcessing()
    {
        CancellationToken.ThrowIfCancellationRequested();
        var resolved = GetUnresolvedProviderPathFromPSPath(Path);
        var wl = ContentLoaders.LoadWatchlist(new WatchlistSourceConfig
        {
            Path = resolved,
            Alias = Alias,
            DisplayName = DisplayName,
            Description = Description,
            ItemsSearchKey = ItemsSearchKey,
            Provider = Provider,
            Labels = [.. Labels]
        }, resolved);

        if (!ShouldProcess($"{wl.Alias} ({wl.Items.Count} items)", "Upsert Sentinel Watchlist"))
        {
            WriteObject(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, "WhatIf"));
            return;
        }

        var client = DroverSession.RequireClient();
        var sw = Stopwatch.StartNew();
        try
        {
            client.UpsertWatchlistAsync(wl, CancellationToken).GetAwaiter().GetResult();
            WriteObject(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, $"Upserted ({wl.Items.Count} items)", null, sw.Elapsed));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var failed = new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, false, "Failed", ex.Message, sw.Elapsed);
            WriteObject(failed);
            WriteError(new ErrorRecord(ex, "UpsertWatchlistFailed", ErrorCategory.WriteError, wl));
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverAutomationRule", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAutomationRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string[] Path { get; set; } = [];

    protected override void EndProcessing()
    {
        foreach (var p in Path)
        {
            var resolved = GetUnresolvedProviderPathFromPSPath(p);
            foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yaml", ".yml", ".json"))
            {
                CancellationToken.ThrowIfCancellationRequested();
                var rule = ContentLoaders.LoadAutomationRule(file);
                var id = rule.ResolveRuleId();
                if (!ShouldProcess($"{rule.DisplayName} ({id})", "Upsert Sentinel Automation Rule"))
                {
                    WriteObject(new ItemDeploymentResult("AutomationRule", id, rule.DisplayName, true, "WhatIf"));
                    continue;
                }

                var client = DroverSession.RequireClient();
                var sw = Stopwatch.StartNew();
                try
                {
                    client.UpsertAutomationRuleAsync(rule, CancellationToken).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("AutomationRule", id, rule.DisplayName, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    var failed = new ItemDeploymentResult("AutomationRule", id, rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed);
                    WriteObject(failed);
                    WriteError(new ErrorRecord(ex, "UpsertAutomationRuleFailed", ErrorCategory.WriteError, rule));
                }
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverWorkbook", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWorkbookCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string[] Path { get; set; } = [];

    protected override void EndProcessing()
    {
        foreach (var p in Path)
        {
            var resolved = GetUnresolvedProviderPathFromPSPath(p);
            foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".json"))
            {
                CancellationToken.ThrowIfCancellationRequested();
                var wb = ContentLoaders.LoadWorkbook(file);
                var id = wb.ResolveWorkbookId();
                if (!ShouldProcess($"{wb.DisplayName} ({id})", "Upsert Sentinel Workbook"))
                {
                    WriteObject(new ItemDeploymentResult("Workbook", id, wb.DisplayName, true, "WhatIf"));
                    continue;
                }

                var client = DroverSession.RequireClient();
                var sw = Stopwatch.StartNew();
                try
                {
                    client.UpsertWorkbookAsync(wb, CancellationToken).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("Workbook", id, wb.DisplayName, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    var failed = new ItemDeploymentResult("Workbook", id, wb.DisplayName, false, "Failed", ex.Message, sw.Elapsed);
                    WriteObject(failed);
                    WriteError(new ErrorRecord(ex, "UpsertWorkbookFailed", ErrorCategory.WriteError, wb));
                }
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverParser", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverParserCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)]
    public string[] Path { get; set; } = [];

    protected override void EndProcessing()
    {
        foreach (var p in Path)
        {
            var resolved = GetUnresolvedProviderPathFromPSPath(p);
            foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yaml", ".yml", ".kql"))
            {
                CancellationToken.ThrowIfCancellationRequested();
                var parser = ContentLoaders.LoadParser(file);
                var id = parser.ResolveSearchId();
                if (!ShouldProcess($"{parser.FunctionAlias} ({id})", "Upsert Sentinel KQL Parser"))
                {
                    WriteObject(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, true, "WhatIf"));
                    continue;
                }

                var client = DroverSession.RequireClient();
                var sw = Stopwatch.StartNew();
                try
                {
                    client.UpsertParserAsync(parser, CancellationToken).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    var failed = new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, false, "Failed", ex.Message, sw.Elapsed);
                    WriteObject(failed);
                    WriteError(new ErrorRecord(ex, "UpsertParserFailed", ErrorCategory.WriteError, parser));
                }
            }
        }
    }
}
