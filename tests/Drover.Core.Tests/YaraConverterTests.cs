using Drover.Core.Converters.Yara;
using Xunit;

namespace Drover.Core.Tests;

public sealed class YaraConverterTests
{
    private const string SampleYara = """
        // Sample YARA rules
        rule CobaltStrike_Beacon_Strings : cobaltstrike T1055
        {
            meta:
                description = "Detects Cobalt Strike beacon strings and loader hash"
                author = "Unit Test"
                severity = "High"
                tactics = "Execution, CommandAndControl"
                sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

            strings:
                $s1 = "ReflectiveLoader" ascii wide nocase
                $s2 = "beacon.dll" fullword nocase
                $s3 = /stage[0-9]+\.bin/i
                $hex1 = { 4D 5A 90 00 }

            condition:
                2 of ($s*)
        }
        """;

    [Fact]
    public void ParsesAndMapsYaraToDefenderXdrAnalyticRuleAndStixTi()
    {
        var converter = new YaraToSentinelConverter();
        var result = converter.ConvertSource(SampleYara, new YaraConversionOptions
        {
            TargetMode = "DefenderXDR",
            OutputKind = "AnalyticRule",
            ExtractThreatIntel = true
        });

        var rule = Assert.Single(result.AnalyticRules);
        Assert.Equal("[YARA] CobaltStrike_Beacon_Strings", rule.DisplayName);
        Assert.Equal("High", rule.Severity);
        Assert.Contains("DeviceProcessEvents", rule.Query);
        Assert.Contains("SHA256 in~ ('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')", rule.Query);
        Assert.Contains("TelemetryText contains 'ReflectiveLoader'", rule.Query);
        Assert.Contains("TelemetryText has 'beacon.dll'", rule.Query);
        Assert.Contains("TelemetryText matches regex", rule.Query);
        Assert.Contains(">= 2", rule.Query);
        Assert.Contains("T1055", rule.Techniques);
        Assert.Contains(rule.Warnings, w => w.Contains("binary-only hex", StringComparison.OrdinalIgnoreCase));

        var ti = Assert.Single(result.ExtractedIndicators);
        Assert.Equal("sha256", ti.IndicatorKind);
        Assert.Equal("[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']", ti.Pattern);
    }

    [Fact]
    public void MapsYaraToHuntingQueryInSentinelNativeMode()
    {
        var converter = new YaraToSentinelConverter();
        var result = converter.ConvertSource(SampleYara, new YaraConversionOptions
        {
            TargetMode = "SentinelNative",
            OutputKind = "HuntingQuery",
            ExtractThreatIntel = false
        });

        Assert.Empty(result.AnalyticRules);
        var hunt = Assert.Single(result.HuntingQueries);
        Assert.Contains("SecurityEvent", hunt.Query);
        Assert.Contains("EventID == 4104", hunt.Query);
        Assert.Empty(result.ExtractedIndicators);
    }
}
