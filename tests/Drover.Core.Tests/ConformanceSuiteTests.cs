using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ConformanceSuiteTests
{
    [Fact]
    public void SigmaBase64OffsetMatchesPySigma3OffsetAlgorithm()
    {
        var offsets = SigmaToSentinelConverter.EncodeBase64Offsets("whoami");
        Assert.Equal(["d2hvYW1p", "dob2Fta", "3aG9hbW"], offsets);

        var sigma = """
            title: Encoded Whoami Execution
            logsource:
              category: process_creation
              product: windows
            detection:
              selection:
                CommandLine|base64offset|contains:
                  - 'whoami'
              condition: selection
            level: high
            """;

        var rule = Assert.Single(new SigmaToSentinelConverter().ConvertYaml(sigma, new SigmaConversionOptions { Profile = "DefenderXDR" }));
        Assert.Contains("ProcessCommandLine contains 'd2hvYW1p'", rule.Query);
        Assert.Contains("ProcessCommandLine contains 'dob2Fta'", rule.Query);
        Assert.Contains("ProcessCommandLine contains '3aG9hbW'", rule.Query);
    }

    [Fact]
    public void SigmaWindashExpandsLeadingFlagAndUnicodeDashesWithoutManglingMidWordHyphens()
    {
        var variants = SigmaToSentinelConverter.ExpandWindash(" -win-flag");
        Assert.Contains(" -win-flag", variants);
        Assert.Contains(" /win-flag", variants);
        Assert.Contains(" \u2013win-flag", variants); // en-dash
        Assert.Contains(" \u2014win-flag", variants); // em-dash
        Assert.Contains(" \u2015win-flag", variants); // horizontal bar
        // Mid-word hyphen in "win-flag" must NEVER be converted to slash!
        Assert.DoesNotContain(variants, v => v.Contains("win/flag"));
    }

    [Fact]
    public void SigmaTimeframeMapsToQueryPeriodAndEscapedWildcardsAndIpv6CidrWork()
    {
        var sigma = """
            title: IPv6 C2 and Escaped Wildcard Rule
            logsource:
              category: firewall
            detection:
              timeframe: 15m
              selection_v6:
                dst_ip|cidr: '2001:db8::/32'
              selection_lit:
                action: 'allow\*exact'
              condition: selection_v6 and selection_lit
            level: medium
            """;

        var rule = Assert.Single(new SigmaToSentinelConverter().ConvertYaml(sigma));
        Assert.Equal("PT15M", rule.QueryPeriod);
        Assert.Equal("PT15M", rule.QueryFrequency); // clamped so frequency <= period
        Assert.Contains("ipv6_is_in_range(DestinationIP, '2001:db8::/32')", rule.Query);
        Assert.Contains("DeviceAction =~ 'allow*exact'", rule.Query); // escaped \* is literal, NOT wildcard
    }

    [Theory]
    [InlineData("expand")]
    [InlineData("unknown_mod")]
    [InlineData("wide")]
    public void SigmaFailsClosedOnUnknownModifiers(string modifier)
    {
        var sigma = $$"""
            title: Unknown Modifier Rule
            logsource:
              category: process_creation
              product: windows
            detection:
              selection:
                CommandLine|{{modifier}}: 'test'
              condition: selection
            level: medium
            """;

        var ex = Assert.Throws<InvalidOperationException>(() => new SigmaToSentinelConverter().ConvertYaml(sigma));
        Assert.Contains(modifier, ex.Message);
    }

    [Fact]
    public void YaraLexerHandlesMultilineHexBlocksBracesInRegexExplicitHashKeysAndFileHashAlgorithm()
    {
        var yara = """
            rule Multiline_And_RegexBraces : apt T1059
            {
                meta:
                    description = "Golden conformance rule"
                    random_id = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    sample_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

                strings:
                    $rx = /cmd[0-9]{2,4}\.exe/i
                    $txt = "PowerShell" nocase
                    $hex_multi = {
                        4D 5A 90 00
                        03 00 00 00
                    }

                condition:
                    $rx and $txt
            }
            """;

        var res = new YaraToSentinelConverter().ConvertSource(yara, new YaraConversionOptions
        {
            TargetMode = "DefenderXDR",
            ExtractThreatIntel = true
        });

        var rule = Assert.Single(res.AnalyticRules);
        Assert.Contains(@"TelemetryText matches regex @'(?i)cmd[0-9]{2,4}\.exe'", rule.Query);
        Assert.Contains("TelemetryText contains 'PowerShell'", rule.Query);
        Assert.Contains("HashAlgorithm =", rule.Query);

        // FileHash entity mapping must include BOTH Algorithm -> HashAlgorithm and Value -> SHA256
        var fileHashEntity = Assert.Single(rule.EntityMappings, e => e.EntityType == "FileHash");
        Assert.Contains(fileHashEntity.FieldMappings, fm => fm.Identifier == "Algorithm" && fm.ColumnName == "HashAlgorithm");
        Assert.Contains(fileHashEntity.FieldMappings, fm => fm.Identifier == "Value" && fm.ColumnName == "SHA256");

        // Only explicit hash meta key (`sample_hash`) extracted — `random_id` ignored!
        var ti = Assert.Single(res.ExtractedIndicators);
        Assert.Equal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ti.RawValue);
    }

    [Theory]
    [InlineData("#s1 > 2")]
    [InlineData("@s1 == 0")]
    [InlineData("!s1 > 10")]
    [InlineData("$s1 at 0")]
    [InlineData("$s1 in (0..100)")]
    [InlineData("pe.imports(\"kernel32.dll\", \"VirtualAlloc\") and $s1")]
    [InlineData("uint16(0) == 0x5A4D and $s1")]
    [InlineData("filesize < 100KB and $s1")]
    public void YaraConditionAstFailsClosedOnBinaryOnlyOperators(string condition)
    {
        var yara = $$"""
            rule BinaryOnlyRule
            {
                strings:
                    $s1 = "beacon"
                condition:
                    {{condition}}
            }
            """;

        Assert.Throws<InvalidOperationException>(() => new YaraToSentinelConverter().ConvertSource(yara));
    }
}
