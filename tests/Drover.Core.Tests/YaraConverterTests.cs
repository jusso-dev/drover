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

    [Fact]
    public void SupportsNoneOfPercentQuantifiersWideHexImportsAndPcreWarnings()
    {
        var yara = """
            import "pe"
            include "common.yar"

            private rule Helper_Telemetry_Check : T1059
            {
                strings:
                    $a = "alpha" nocase
                    $b = "beta" nocase
                    $c = "gamma" nocase
                    $w = "wideonly" wide
                    $rx = /(?<=cmd)test/i
                    $widehex = { 63 00 6D 00 64 00 2E 00 65 00 78 00 65 00 }

                condition:
                    50% of ($a, $b, $c) and not none of ($w, $rx, $widehex)
            }
            """;

        var res = new YaraToSentinelConverter().ConvertSource(yara);
        var rule = Assert.Single(res.AnalyticRules);
        Assert.Contains(">= 2", rule.Query); // ceil(3 * 50%) = 2
        Assert.Contains("not(not((", rule.Query); // not none of (...)
        Assert.Contains("TelemetryText contains 'cmd.exe'", rule.Query); // UTF-16LE wide hex extraction
        Assert.Contains(rule.Warnings, w => w.Contains("imports module(s) (pe)", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rule.Warnings, w => w.Contains("includes external file(s) (common.yar)", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rule.Warnings, w => w.Contains("private", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rule.Warnings, w => w.Contains("UTF-16LE wide", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(rule.Warnings, w => w.Contains("RE2", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ConvertSource_KeepsRepeatedAndNumberedMetaHashes()
    {
        string h1 = new('a', 64), h2 = new('b', 64), h3 = new('c', 64), m1 = new('d', 32);
        var yara = $$"""
            rule ManyHashes
            {
                meta:
                    hash = "{{h1}}"
                    hash = "{{h2}}"
                    sha256_1 = "{{h3}}"
                    md5_1 = "{{m1}}"
                strings:
                    $a = "needle"
                condition:
                    $a
            }
            """;
        var result = new YaraToSentinelConverter().ConvertSource(yara, new YaraConversionOptions { ExtractThreatIntel = true });

        Assert.Equal(new[] { h1, h2, h3, m1 }, result.ExtractedIndicators.Select(i => i.RawValue).Order(StringComparer.Ordinal));
        Assert.Contains($"SHA256 in~ ('{h1}', '{h2}', '{h3}') or MD5 in~ ('{m1}')", result.AnalyticRules.Single().Query);
    }

    [Theory]
    [InlineData("hash1", true)]
    [InlineData("hash_2", true)]
    [InlineData("sha2561", true)]
    [InlineData("sha256_1", true)]
    [InlineData("md5_hash", true)]
    [InlineData("sha", false)]
    [InlineData("sha25", false)]
    [InlineData("version1", false)]
    [InlineData("1", false)]
    [InlineData("", false)]
    public void IsExplicitHashMetaKey_RecognisesNumberedVariants(string key, bool expected) =>
        Assert.Equal(expected, YaraToSentinelConverter.IsExplicitHashMetaKey(key));

    [Fact]
    public void ConvertSource_WarnsWhenTargetTableHasNoHashColumns()
    {
        var yara = $$"""rule H { meta: sha256 = "{{new string('a', 64)}}" strings: $a = "needle" condition: $a }""";
        var converter = new YaraToSentinelConverter();
        Assert.Contains(converter.ConvertSource(yara, new YaraConversionOptions { TargetMode = "SecurityEvent" }).AnalyticRules.Single().Warnings, w => w.Contains("no file hash columns"));
        Assert.DoesNotContain(converter.ConvertSource(yara, new YaraConversionOptions { TargetMode = "DefenderXDR" }).AnalyticRules.Single().Warnings, w => w.Contains("no file hash columns"));
    }
}
