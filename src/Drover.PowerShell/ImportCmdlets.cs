using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

[Cmdlet(VerbsData.Import, "DroverAnalyticRule", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAnalyticRuleCmdlet : PSCmdlet
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true)]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public AnalyticRuleDefinition[] InputObject { get; set; } = [];

    private readonly List<AnalyticRuleDefinition> _rules = [];

    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
        {
            _rules.AddRange(InputObject);
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yaml", ".yml", ".json"))
                {
                    _rules.AddRange(ContentLoaders.LoadAnalyticRules(file));
                }
            }
        }
    }

    protected override void EndProcessing()
    {
        var client = ShouldProcess("Sentinel", "Connect") ? DroverSession.Client : null;
        foreach (var rule in _rules)
        {
            var id = rule.ResolveRuleId();
            if (!ShouldProcess($"{rule.DisplayName} ({id})", "Upsert Sentinel Analytic Rule"))
            {
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "WhatIf"));
                continue;
            }

            client ??= DroverSession.RequireClient();
            var sw = Stopwatch.StartNew();
            try
            {
                client.UpsertAnalyticRuleAsync(rule).GetAwaiter().GetResult();
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, true, "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                WriteObject(new ItemDeploymentResult("AnalyticRule", id, rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverHuntingQuery", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverHuntingQueryCmdlet : PSCmdlet
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true)]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Object", Mandatory = true, ValueFromPipeline = true)]
    public HuntingQueryDefinition[] InputObject { get; set; } = [];

    private readonly List<HuntingQueryDefinition> _hunts = [];

    protected override void ProcessRecord()
    {
        if (ParameterSetName == "Object")
        {
            _hunts.AddRange(InputObject);
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".kql", ".yaml", ".yml", ".json"))
                {
                    _hunts.Add(ContentLoaders.LoadHuntingQuery(file));
                }
            }
        }
    }

    protected override void EndProcessing()
    {
        foreach (var hunt in _hunts)
        {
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
                client.UpsertHuntingQueryAsync(hunt).GetAwaiter().GetResult();
                WriteObject(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, true, "Upserted", null, sw.Elapsed));
            }
            catch (Exception ex)
            {
                WriteObject(new ItemDeploymentResult("HuntingQuery", id, hunt.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverThreatIntel", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverThreatIntelCmdlet : PSCmdlet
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
            _indicators.AddRange(InputObject);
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

        if (!ShouldProcess($"{_indicators.Count} STIX 2.1 indicator(s)", "Upload Sentinel Threat Intelligence"))
        {
            WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{_indicators.Count} indicator(s)", true, "WhatIf"));
            return;
        }

        var client = DroverSession.RequireClient();
        var sw = Stopwatch.StartNew();
        try
        {
            var count = client.UploadThreatIntelIndicatorsAsync(_indicators, Source).GetAwaiter().GetResult();
            WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{count} indicator(s)", true, "Uploaded", null, sw.Elapsed));
        }
        catch (Exception ex)
        {
            WriteObject(new ItemDeploymentResult("ThreatIntel", "stix-upload", $"{_indicators.Count} indicator(s)", false, "Failed", ex.Message, sw.Elapsed));
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverWatchlist", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWatchlistCmdlet : PSCmdlet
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
            client.UpsertWatchlistAsync(wl).GetAwaiter().GetResult();
            WriteObject(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, true, $"Upserted ({wl.Items.Count} items)", null, sw.Elapsed));
        }
        catch (Exception ex)
        {
            WriteObject(new ItemDeploymentResult("Watchlist", wl.Alias, wl.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverAutomationRule", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverAutomationRuleCmdlet : PSCmdlet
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
                    client.UpsertAutomationRuleAsync(rule).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("AutomationRule", id, rule.DisplayName, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex)
                {
                    WriteObject(new ItemDeploymentResult("AutomationRule", id, rule.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
                }
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverWorkbook", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverWorkbookCmdlet : PSCmdlet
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
                    client.UpsertWorkbookAsync(wb).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("Workbook", id, wb.DisplayName, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex)
                {
                    WriteObject(new ItemDeploymentResult("Workbook", id, wb.DisplayName, false, "Failed", ex.Message, sw.Elapsed));
                }
            }
        }
    }
}

[Cmdlet(VerbsData.Import, "DroverParser", SupportsShouldProcess = true)]
[OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverParserCmdlet : PSCmdlet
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
                    client.UpsertParserAsync(parser).GetAwaiter().GetResult();
                    WriteObject(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, true, "Upserted", null, sw.Elapsed));
                }
                catch (Exception ex)
                {
                    WriteObject(new ItemDeploymentResult("KqlParser", id, parser.FunctionAlias, false, "Failed", ex.Message, sw.Elapsed));
                }
            }
        }
    }
}
