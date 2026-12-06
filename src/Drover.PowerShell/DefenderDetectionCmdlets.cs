using System.Management.Automation;
using Drover.Core.Converters.Defender;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

/// <summary>Sentinel analytics rule -> Defender XDR custom detection (Graph v1.0 detectionRule). Offline.</summary>
[Cmdlet(VerbsData.ConvertTo, "DroverDefenderDetection"), OutputType(typeof(SentinelToDefenderResult))]
public sealed class ConvertToDroverDefenderDetectionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Rule", Mandatory = true, ValueFromPipeline = true)] public AnalyticRuleDefinition[] Rule { get; set; } = [];
    [Parameter] public SwitchParameter NoThresholdRewrite { get; set; } [Parameter] public SwitchParameter NoSidecar { get; set; }
    [Parameter] public string? OutputDirectory { get; set; }

    protected override void ProcessRecord()
    {
        var opts = new DetectionConversionOptions { RewriteThreshold = !NoThresholdRewrite.IsPresent, IncludeSidecar = !NoSidecar.IsPresent };
        var rules = ParameterSetName == "Rule" ? Rule.ToList() : ResolveInputFiles(Path, ".yaml", ".yml", ".json").SelectMany(f => DefenderDetectionService.LoadFile(f).Sentinel).ToList();
        foreach (var r in rules)
        {
            var c = DefenderDetectionConverter.ToDefender(r, opts);
            foreach (var w in c.Warnings.Where(w => w.Severity != ConversionSeverity.Info)) WriteWarning($"{r.DisplayName}: {w}");
            if (!string.IsNullOrWhiteSpace(OutputDirectory) && c.Rule is not null)
                WriteFileEnsuringDir(System.IO.Path.Combine(ResolvePsPath(OutputDirectory), $"{Safe(r.DisplayName)}.json"), c.ToFileJson().ToJsonString(new() { WriteIndented = true }));
            WriteObject(c);
        }
    }

    internal static string Safe(string s) { var c = new string(s.Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-').ToArray()).Trim('-'); return string.IsNullOrWhiteSpace(c) ? "rule" : c; }
}

/// <summary>Defender XDR custom detection JSON -> Sentinel analytics rule. Offline. Restores Sentinel-only settings from a drover sidecar.</summary>
[Cmdlet(VerbsData.ConvertFrom, "DroverDefenderDetection"), OutputType(typeof(DefenderToSentinelResult))]
public sealed class ConvertFromDroverDefenderDetectionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Rule", Mandatory = true, ValueFromPipeline = true)] public DefenderDetectionRule[] Detection { get; set; } = [];
    [Parameter] public string? OutputDirectory { get; set; }

    protected override void ProcessRecord()
    {
        var items = ParameterSetName == "Rule" ? Detection.Select(d => (d, (DetectionSidecar?)null)).ToList()
            : ResolveInputFiles(Path, ".json").SelectMany(f => DefenderDetectionService.LoadFile(f).Defender).ToList();
        foreach (var (d, sidecar) in items)
        {
            var c = DefenderDetectionConverter.ToSentinel(d, sidecar);
            foreach (var w in c.Warnings.Where(w => w.Severity != ConversionSeverity.Info)) WriteWarning($"{d.DisplayName}: {w}");
            if (!string.IsNullOrWhiteSpace(OutputDirectory))
                WriteFileEnsuringDir(System.IO.Path.Combine(ResolvePsPath(OutputDirectory), $"{ConvertToDroverDefenderDetectionCmdlet.Safe(c.Rule.DisplayName)}.yaml"), DetectionYaml.Serialize(c.Rule));
            WriteObject(c);
        }
    }
}

/// <summary>Lists custom detections from Microsoft Graph (read-only). The connection must be able to get a Graph token (not a static ARM token).</summary>
[Cmdlet(VerbsCommon.Get, "DroverDefenderDetection"), OutputType(typeof(DefenderDetectionRule))]
public sealed class GetDroverDefenderDetectionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string? Id { get; set; }
    protected override void EndProcessing()
    {
        foreach (var r in DefenderDetectionService.ListAsync(DroverSession.RequireClient(), CancellationToken).GetAwaiter().GetResult())
            if (Id is null || r.Id.Equals(Id, StringComparison.OrdinalIgnoreCase)) WriteObject(r);
    }
}

/// <summary>
/// Creates or updates custom detections. Without -Apply this is a dry run that returns the exact Graph method, URL and body (no writes).
/// -WhatIf also suppresses writes. Rules with conversion errors are blocked unless -AllowErrors.
/// </summary>
[Cmdlet(VerbsData.Publish, "DroverDefenderDetection", SupportsShouldProcess = true, ConfirmImpact = ConfirmImpact.High), OutputType(typeof(DetectionPublishItem))]
public sealed class PublishDroverDefenderDetectionCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter] public SwitchParameter Apply { get; set; } [Parameter] public SwitchParameter AllowErrors { get; set; } [Parameter] public SwitchParameter NoThresholdRewrite { get; set; }

    protected override void EndProcessing()
    {
        var opts = new DetectionConversionOptions { RewriteThreshold = !NoThresholdRewrite.IsPresent, IncludeSidecar = false };
        var items = new List<SentinelToDefenderResult>();
        foreach (var f in ResolveInputFiles(Path, ".yaml", ".yml", ".json"))
        {
            var (s, d) = DefenderDetectionService.LoadFile(f);
            items.AddRange(s.Select(r => DefenderDetectionConverter.ToDefender(r, opts)));
            items.AddRange(d.Select(x => new SentinelToDefenderResult { Source = new AnalyticRuleDefinition { Id = x.Rule.Id, DisplayName = x.Rule.DisplayName }, Rule = x.Rule }));
        }
        var client = DroverSession.RequireClient();
        var apply = Apply.IsPresent && ShouldProcess($"{items.Count} custom detection rule(s) via Microsoft Graph", "Create or update");
        if (!Apply.IsPresent) WriteHostInfo("DRY-RUN: no Graph writes. Re-run with -Apply to publish.");
        foreach (var r in DefenderDetectionService.PublishAsync(client, items, apply, AllowErrors.IsPresent, CancellationToken).GetAwaiter().GetResult())
        {
            if (!r.Succeeded) WriteWarning($"{r.DisplayName}: {r.Action} - {r.Message}");
            WriteObject(r);
        }
    }
}

/// <summary>Recommends Sentinel analytics rule vs Defender custom detection per rule (from a manifest, files, or the connected workspace).</summary>
[Cmdlet(VerbsCommon.Get, "DroverDetectionAdvice"), OutputType(typeof(DetectionAdvice))]
public sealed class GetDroverDetectionAdviceCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0)] public string[] Path { get; set; } = [];
    [Parameter] public SwitchParameter FromWorkspace { get; set; }
    [Parameter] public string? SummaryPath { get; set; } [Parameter] public string? CsvPath { get; set; }

    protected override void EndProcessing()
    {
        var rules = new List<AnalyticRuleDefinition>(); var fns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Path)
        {
            var full = ResolvePsPath(p);
            if (File.Exists(full) && System.IO.Path.GetFileName(full).Equals("drover.yaml", StringComparison.OrdinalIgnoreCase))
            {
                var b = new BundleOrchestrator().LoadBundleFromManifest(full);
                rules.AddRange(b.AnalyticRules); foreach (var x in b.Parsers) if (!string.IsNullOrWhiteSpace(x.FunctionAlias)) fns.Add(x.FunctionAlias);
            }
            else rules.AddRange(ResolveInputFiles([p], ".yaml", ".yml", ".json").SelectMany(f => DefenderDetectionService.LoadFile(f).Sentinel));
        }
        Func<string, string?>? plan = null;
        if (FromWorkspace.IsPresent)
        {
            var c = DroverSession.RequireClient();
            var tables = c.ListTablesAsync(CancellationToken).GetAwaiter().GetResult().ToDictionary(t => t.Name, t => t.Plan, StringComparer.OrdinalIgnoreCase);
            plan = t => tables.TryGetValue(t, out var v) ? v : null;
            foreach (var x in c.ListParsersAsync(CancellationToken).GetAwaiter().GetResult()) if (!string.IsNullOrWhiteSpace(x.FunctionAlias)) fns.Add(x.FunctionAlias);
            var have = rules.Select(r => r.ResolveRuleId()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            rules.AddRange(c.ListAnalyticRulesAsync(CancellationToken).GetAwaiter().GetResult().Where(r => have.Add(r.ResolveRuleId())));
        }
        var report = DetectionAdvisor.Advise(rules, plan, fns);
        if (!string.IsNullOrWhiteSpace(SummaryPath)) WriteFileEnsuringDir(ResolvePsPath(SummaryPath), report.RenderMarkdown());
        if (!string.IsNullOrWhiteSpace(CsvPath)) WriteFileEnsuringDir(ResolvePsPath(CsvPath), report.RenderCsv());
        foreach (var r in report.Rules) WriteObject(r);
    }
}

internal static class DetectionYaml
{
    private static readonly YamlDotNet.Serialization.ISerializer Ser = new YamlDotNet.Serialization.SerializerBuilder().WithNamingConvention(YamlDotNet.Serialization.NamingConventions.CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(YamlDotNet.Serialization.DefaultValuesHandling.OmitNull).Build();
    public static string Serialize(object o) => Ser.Serialize(o);
}
