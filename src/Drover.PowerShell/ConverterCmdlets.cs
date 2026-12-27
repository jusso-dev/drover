using System.Management.Automation;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.PowerShell;

[Cmdlet(VerbsData.ConvertFrom, "SigmaRule"), OutputType(typeof(AnalyticRuleDefinition))]
public sealed class ConvertFromSigmaRuleCmdlet : DroverCmdletBase
{
    private static readonly ISerializer YamlSer = new SerializerBuilder().WithNamingConvention(CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull).Build();
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Yaml", Mandatory = true, ValueFromPipeline = true)] public string Yaml { get; set; } = "";
    [Parameter, ValidateSet("SentinelNative", "DefenderXDR", "ASIM")] public string Profile { get; set; } = "SentinelNative";
    [Parameter] public string? MappingFile { get; set; } [Parameter] public SwitchParameter Disabled { get; set; }
    [Parameter] public string QueryFrequency { get; set; } = "PT1H"; [Parameter] public string QueryPeriod { get; set; } = "PT1H";
    [Parameter] public string? NamePrefix { get; set; } [Parameter] public string? OutputDirectory { get; set; }
    [Parameter, ValidateSet("Yaml", "ArmJson")] public string OutputFormat { get; set; } = "Yaml";
    private readonly SigmaToSentinelConverter _converter = new(); private SigmaConversionOptions _options = new();
    private readonly HashSet<string> _usedOutputNames = new(StringComparer.OrdinalIgnoreCase);

    protected override void BeginProcessing()
    {
        var normFreq = ContentLoaders.NormalizeDuration(QueryFrequency, "PT1H");
        var normPeriod = ContentLoaders.NormalizeDuration(QueryPeriod, "PT1H");
        if (!ContentValidator.TryParseIsoDuration(normFreq, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryFrequency '{QueryFrequency}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryFrequency)); return; }
        if (!ContentValidator.TryParseIsoDuration(normPeriod, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryPeriod '{QueryPeriod}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryPeriod)); return; }
        _options = new() { Profile = Profile, CustomMappingYaml = string.IsNullOrWhiteSpace(MappingFile) ? null : File.ReadAllText(ResolvePsPath(MappingFile)), Enabled = !Disabled.IsPresent, QueryFrequency = normFreq, QueryPeriod = normPeriod, NamePrefix = NamePrefix };
    }
    protected override void ProcessRecord()
    {
        var rules = new List<AnalyticRuleDefinition>();
        if (ParameterSetName == "Yaml")
            rules.AddRange(_converter.ConvertYaml(Yaml, _options));
        else
            foreach (var f in ResolveInputFiles(Path, ".yaml", ".yml"))
            {
                try { rules.AddRange(_converter.ConvertFile(f, _options)); }
                catch (Exception ex) when (ex is not OperationCanceledException) { WriteError(new ErrorRecord(ex, "SigmaConvertFailed", ErrorCategory.ReadError, f)); }
            }
        if (!string.IsNullOrWhiteSpace(OutputDirectory)) WriteAnalyticRuleFiles(rules, ResolvePsPath(OutputDirectory), OutputFormat, _usedOutputNames);
        foreach (var r in rules)
        {
            foreach (var w in r.Warnings) WriteWarning($"{r.DisplayName}: {w}");
            WriteObject(r);
        }
    }

    internal static void WriteAnalyticRuleFiles(IEnumerable<AnalyticRuleDefinition> rules, string outDir, string format, HashSet<string>? usedNames = null)
    {
        Directory.CreateDirectory(outDir);
        usedNames ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
        {
            var safe = new string(r.DisplayName.Select(c => char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray()).Trim('-');
            var isJson = format.Equals("ArmJson", StringComparison.OrdinalIgnoreCase);
            var outPath = UniqueFilePath(outDir, string.IsNullOrWhiteSpace(safe) ? r.ResolveRuleId() : safe, isJson ? "json" : "yaml", usedNames);
            WriteFileEnsuringDir(outPath, isJson ? SentinelPayloadBuilder.BuildAnalyticRulePayload(r).ToJsonString(IndentedJson) : YamlSer.Serialize(r));
        }
    }

    internal static void WriteHuntingQueryFiles(IEnumerable<HuntingQueryDefinition> hunts, string outDir, HashSet<string>? usedNames = null)
    {
        Directory.CreateDirectory(outDir);
        usedNames ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in hunts)
        {
            var safe = new string(h.DisplayName.Select(c => char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray()).Trim('-');
            var outPath = UniqueFilePath(outDir, string.IsNullOrWhiteSpace(safe) ? h.ResolveSearchId() : safe, "yaml", usedNames);
            WriteFileEnsuringDir(outPath, YamlSer.Serialize(h));
        }
    }

    internal static void WriteThreatIntelFile(IReadOnlyCollection<ThreatIntelIndicator> indicators, string outDir, string source)
    {
        if (indicators.Count == 0) return;
        Directory.CreateDirectory(outDir);
        WriteFileEnsuringDir(System.IO.Path.Combine(outDir, "yara-extracted-ti.json"), SentinelPayloadBuilder.BuildThreatIntelUploadPayload(indicators, source).ToJsonString(IndentedJson));
    }
}

[Cmdlet(VerbsData.ConvertFrom, "YaraRule"), OutputType(typeof(AnalyticRuleDefinition), typeof(HuntingQueryDefinition), typeof(YaraConversionResult))]
public sealed class ConvertFromYaraRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Source", Mandatory = true, ValueFromPipeline = true)] public string Source { get; set; } = "";
    [Parameter, ValidateSet("DefenderXDR", "SentinelNative")] public string TargetMode { get; set; } = "DefenderXDR";
    [Parameter, ValidateSet("AnalyticRule", "HuntingQuery")] public string OutputKind { get; set; } = "AnalyticRule";
    [Parameter] public SwitchParameter IncludeExtractedThreatIntel { get; set; } [Parameter] public SwitchParameter Disabled { get; set; }
    [Parameter] public string QueryFrequency { get; set; } = "PT1H"; [Parameter] public string QueryPeriod { get; set; } = "PT1H";
    [Parameter] public string? NamePrefix { get; set; } [Parameter] public string? OutputDirectory { get; set; }
    private readonly YaraToSentinelConverter _converter = new();
    private YaraConversionOptions _options = new();
    private readonly HashSet<string> _usedOutputNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ThreatIntelIndicator> _extractedIndicators = [];

    protected override void BeginProcessing()
    {
        var normFreq = ContentLoaders.NormalizeDuration(QueryFrequency, "PT1H");
        var normPeriod = ContentLoaders.NormalizeDuration(QueryPeriod, "PT1H");
        if (!ContentValidator.TryParseIsoDuration(normFreq, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryFrequency '{QueryFrequency}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryFrequency)); return; }
        if (!ContentValidator.TryParseIsoDuration(normPeriod, out _)) { ThrowTerminatingError(new ErrorRecord(new ArgumentException($"Invalid -QueryPeriod '{QueryPeriod}'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), "InvalidDuration", ErrorCategory.InvalidArgument, QueryPeriod)); return; }
        _options = new YaraConversionOptions { TargetMode = TargetMode, OutputKind = OutputKind, ExtractThreatIntel = IncludeExtractedThreatIntel.IsPresent, Enabled = !Disabled.IsPresent, QueryFrequency = normFreq, QueryPeriod = normPeriod, NamePrefix = NamePrefix };
    }

    protected override void ProcessRecord()
    {
        var results = new List<YaraConversionResult>();
        if (ParameterSetName == "Source")
            results.Add(_converter.ConvertSource(Source, _options));
        else
            foreach (var f in ResolveInputFiles(Path, ".yar", ".yara"))
            {
                try { results.Add(_converter.ConvertFile(f, _options)); }
                catch (Exception ex) when (ex is not OperationCanceledException) { WriteError(new ErrorRecord(ex, "YaraConvertFailed", ErrorCategory.ReadError, f)); }
            }
        if (!string.IsNullOrWhiteSpace(OutputDirectory))
        {
            var outDir = ResolvePsPath(OutputDirectory);
            ConvertFromSigmaRuleCmdlet.WriteAnalyticRuleFiles(results.SelectMany(r => r.AnalyticRules), outDir, "Yaml", _usedOutputNames);
            ConvertFromSigmaRuleCmdlet.WriteHuntingQueryFiles(results.SelectMany(r => r.HuntingQueries), outDir, _usedOutputNames);
        }
        _extractedIndicators.AddRange(results.SelectMany(r => r.ExtractedIndicators));
        foreach (var res in results)
        {
            foreach (var a in res.AnalyticRules)
                foreach (var w in a.Warnings) WriteWarning($"{a.DisplayName}: {w}");
            foreach (var h in res.HuntingQueries)
                foreach (var w in h.Warnings) WriteWarning($"{h.DisplayName}: {w}");
            if (IncludeExtractedThreatIntel.IsPresent) WriteObject(res);
            else if (OutputKind.Equals("HuntingQuery", StringComparison.OrdinalIgnoreCase)) foreach (var h in res.HuntingQueries) WriteObject(h);
            else foreach (var a in res.AnalyticRules) WriteObject(a);
        }
    }

    protected override void EndProcessing()
    {
        if (!string.IsNullOrWhiteSpace(OutputDirectory) && _extractedIndicators.Count > 0)
        {
            var deduped = ThreatIntelParser.Deduplicate(_extractedIndicators);
            ConvertFromSigmaRuleCmdlet.WriteThreatIntelFile(deduped, ResolvePsPath(OutputDirectory), "Drover-YARA");
        }
    }
}

[Cmdlet(VerbsData.ConvertTo, "DroverThreatIntel"), OutputType(typeof(ThreatIntelIndicator))]
public sealed class ConvertToDroverThreatIntelCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true), Alias("FullName")] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Indicator", Mandatory = true, ValueFromPipeline = true)] public string[] Indicator { get; set; } = [];
    [Parameter, ValidateSet("Auto", "Stix", "Misp", "Csv", "Txt")] public string Format { get; set; } = "Auto";
    [Parameter] public string Source { get; set; } = "Drover"; [Parameter] public string TlpLevel { get; set; } = "TLP:AMBER";
    [Parameter, ValidateRange(0, 100)] public int Confidence { get; set; } = 75; [Parameter, ValidateRange(1, 3650)] public int ValidDays { get; set; } = 90;
    [Parameter] public string[] Labels { get; set; } = [];
    private readonly ThreatIntelParser _parser = new();

    protected override void ProcessRecord()
    {
        var opts = new ThreatIntelParseOptions { Format = Format, Source = Source, TlpLevel = TlpLevel, DefaultConfidence = Confidence, DefaultValidDays = ValidDays, DefaultLabels = [.. Labels] };
        if (ParameterSetName == "Indicator")
        {
            foreach (var ind in _parser.ParseContent(string.Join('\n', Indicator), "Txt", opts)) WriteObject(ind);
            return;
        }
        foreach (var f in ResolveInputFiles(Path, ".json", ".csv", ".txt", ".stix", ".ioc"))
        {
            try { foreach (var ind in _parser.ParseFile(f, opts)) WriteObject(ind); }
            catch (Exception ex) when (ex is not OperationCanceledException) { WriteError(new ErrorRecord(ex, "ThreatIntelParseFailed", ErrorCategory.ReadError, f)); }
        }
    }
}
