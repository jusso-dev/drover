using System.Management.Automation;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.PowerShell;

[Cmdlet(VerbsData.ConvertFrom, "SigmaRule")]
[OutputType(typeof(AnalyticRuleDefinition))]
public sealed class ConvertFromSigmaRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true)]
    [Alias("FullName")]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Yaml", Mandatory = true, ValueFromPipeline = true)]
    public string Yaml { get; set; } = string.Empty;

    [Parameter]
    [ValidateSet("SentinelNative", "DefenderXDR", "ASIM")]
    public string Profile { get; set; } = "SentinelNative";

    [Parameter]
    public string? MappingFile { get; set; }

    [Parameter]
    public SwitchParameter Disabled { get; set; }

    [Parameter]
    public string QueryFrequency { get; set; } = "PT1H";

    [Parameter]
    public string QueryPeriod { get; set; } = "PT1H";

    [Parameter]
    public string? NamePrefix { get; set; }

    [Parameter]
    public string? OutputDirectory { get; set; }

    [Parameter]
    [ValidateSet("Yaml", "ArmJson")]
    public string OutputFormat { get; set; } = "Yaml";

    private readonly SigmaToSentinelConverter _converter = new();
    private SigmaConversionOptions _options = new();

    protected override void BeginProcessing()
    {
        string? customMapping = null;
        if (!string.IsNullOrWhiteSpace(MappingFile))
        {
            var resolved = GetUnresolvedProviderPathFromPSPath(MappingFile);
            customMapping = File.ReadAllText(resolved);
        }

        _options = new SigmaConversionOptions
        {
            Profile = Profile,
            CustomMappingYaml = customMapping,
            Enabled = !Disabled.IsPresent,
            QueryFrequency = QueryFrequency,
            QueryPeriod = QueryPeriod,
            NamePrefix = NamePrefix
        };
    }

    protected override void ProcessRecord()
    {
        var rules = new List<AnalyticRuleDefinition>();

        if (ParameterSetName == "Yaml")
        {
            rules.AddRange(_converter.ConvertYaml(Yaml, _options));
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yaml", ".yml"))
                {
                    rules.AddRange(_converter.ConvertFile(file, _options));
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(OutputDirectory))
        {
            var outDir = GetUnresolvedProviderPathFromPSPath(OutputDirectory);
            Directory.CreateDirectory(outDir);
            WriteAnalyticRuleFiles(rules, outDir, OutputFormat);
        }

        foreach (var r in rules)
        {
            WriteObject(r);
        }
    }

    internal static void WriteAnalyticRuleFiles(IEnumerable<AnalyticRuleDefinition> rules, string outDir, string format)
    {
        var yamlSerializer = new SerializerBuilder()
            .WithNamingConvention(CamelCaseNamingConvention.Instance)
            .ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
            .Build();

        foreach (var r in rules)
        {
            var safe = new string(r.DisplayName.Select(c => char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray()).Trim('-');
            if (string.IsNullOrWhiteSpace(safe)) safe = r.ResolveRuleId();

            if (format.Equals("ArmJson", StringComparison.OrdinalIgnoreCase))
            {
                var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(r);
                File.WriteAllText(
                    System.IO.Path.Combine(outDir, $"{safe}.json"),
                    payload.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            }
            else
            {
                File.WriteAllText(
                    System.IO.Path.Combine(outDir, $"{safe}.yaml"),
                    yamlSerializer.Serialize(r));
            }
        }
    }
}

[Cmdlet(VerbsData.ConvertFrom, "YaraRule")]
[OutputType(typeof(AnalyticRuleDefinition), typeof(HuntingQueryDefinition), typeof(YaraConversionResult))]
public sealed class ConvertFromYaraRuleCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true)]
    [Alias("FullName")]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Source", Mandatory = true, ValueFromPipeline = true)]
    public string Source { get; set; } = string.Empty;

    [Parameter]
    [ValidateSet("DefenderXDR", "SentinelNative")]
    public string TargetMode { get; set; } = "DefenderXDR";

    [Parameter]
    [ValidateSet("AnalyticRule", "HuntingQuery")]
    public string OutputKind { get; set; } = "AnalyticRule";

    [Parameter]
    public SwitchParameter IncludeExtractedThreatIntel { get; set; }

    [Parameter]
    public SwitchParameter Disabled { get; set; }

    [Parameter]
    public string QueryFrequency { get; set; } = "PT1H";

    [Parameter]
    public string QueryPeriod { get; set; } = "PT1H";

    [Parameter]
    public string? NamePrefix { get; set; }

    [Parameter]
    public string? OutputDirectory { get; set; }

    private readonly YaraToSentinelConverter _converter = new();

    protected override void ProcessRecord()
    {
        var opts = new YaraConversionOptions
        {
            TargetMode = TargetMode,
            OutputKind = OutputKind,
            ExtractThreatIntel = IncludeExtractedThreatIntel.IsPresent,
            Enabled = !Disabled.IsPresent,
            QueryFrequency = QueryFrequency,
            QueryPeriod = QueryPeriod,
            NamePrefix = NamePrefix
        };

        var results = new List<YaraConversionResult>();
        if (ParameterSetName == "Source")
        {
            results.Add(_converter.ConvertSource(Source, opts));
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".yar", ".yara"))
                {
                    results.Add(_converter.ConvertFile(file, opts));
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(OutputDirectory))
        {
            var outDir = GetUnresolvedProviderPathFromPSPath(OutputDirectory);
            Directory.CreateDirectory(outDir);
            ConvertFromSigmaRuleCmdlet.WriteAnalyticRuleFiles(results.SelectMany(r => r.AnalyticRules), outDir, "Yaml");
        }

        foreach (var res in results)
        {
            if (IncludeExtractedThreatIntel.IsPresent)
            {
                WriteObject(res);
            }
            else if (OutputKind.Equals("HuntingQuery", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var h in res.HuntingQueries) WriteObject(h);
            }
            else
            {
                foreach (var a in res.AnalyticRules) WriteObject(a);
            }
        }
    }
}

[Cmdlet(VerbsData.ConvertTo, "DroverThreatIntel")]
[OutputType(typeof(ThreatIntelIndicator))]
public sealed class ConvertToDroverThreatIntelCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true, ValueFromPipelineByPropertyName = true)]
    [Alias("FullName")]
    public string[] Path { get; set; } = [];

    [Parameter(ParameterSetName = "Indicator", Mandatory = true, ValueFromPipeline = true)]
    public string[] Indicator { get; set; } = [];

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
    [ValidateRange(1, 3650)]
    public int ValidDays { get; set; } = 90;

    [Parameter]
    public string[] Labels { get; set; } = [];

    private readonly ThreatIntelParser _parser = new();

    protected override void ProcessRecord()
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

        if (ParameterSetName == "Indicator")
        {
            var joined = string.Join('\n', Indicator);
            foreach (var ind in _parser.ParseContent(joined, "Txt", opts))
            {
                WriteObject(ind);
            }
        }
        else
        {
            foreach (var p in Path)
            {
                var resolved = GetUnresolvedProviderPathFromPSPath(p);
                foreach (var file in BundleOrchestrator.ResolveFiles(SessionState.Path.CurrentFileSystemLocation.Path, resolved, ".json", ".csv", ".txt", ".stix", ".ioc"))
                {
                    foreach (var ind in _parser.ParseFile(file, opts))
                    {
                        WriteObject(ind);
                    }
                }
            }
        }
    }
}
