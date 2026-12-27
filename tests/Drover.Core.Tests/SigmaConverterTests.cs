using Drover.Core.Converters.Sigma;
using Xunit;

namespace Drover.Core.Tests;

public sealed class SigmaConverterTests
{
    private const string SampleSigma = """
        title: Suspicious Encoded PowerShell
        id: 9f41c8a2-6e1b-4c29-9b4a-1e82d3f4a501
        status: stable
        description: Detects encoded PowerShell download cradles.
        author: Drover Tests
        logsource:
          category: process_creation
          product: windows
        detection:
          selection_img:
            Image|endswith:
              - '\powershell.exe'
              - '\pwsh.exe'
          selection_cli:
            CommandLine|contains|windash:
              - '-enc'
          filter_sys:
            User|startswith: 'NT AUTHORITY\SYSTEM'
          condition: selection_img and selection_cli and not filter_sys
        level: critical
        tags:
          - attack.execution
          - attack.t1059.001
          - attack.defense_evasion
        """;

    [Fact]
    public void ConvertsSigmaToDefenderXdrKqlWithMitreAndEntities()
    {
        var converter = new SigmaToSentinelConverter();
        var rules = converter.ConvertYaml(SampleSigma, new SigmaConversionOptions
        {
            Profile = "DefenderXDR",
            NamePrefix = "[Sigma] "
        });

        var rule = Assert.Single(rules);
        Assert.Equal("[Sigma] Suspicious Encoded PowerShell", rule.DisplayName);
        Assert.Equal("High", rule.Severity); // critical -> High + warning
        Assert.Contains("DeviceProcessEvents", rule.Query);
        Assert.Contains("FolderPath endswith @'\\powershell.exe'", rule.Query);
        Assert.Contains("ProcessCommandLine contains '-enc'", rule.Query);
        Assert.Contains("ProcessCommandLine contains '/enc'", rule.Query); // windash expansion
        Assert.Contains("not(AccountName startswith @'NT AUTHORITY\\SYSTEM')", rule.Query);
        Assert.Contains("Execution", rule.Tactics);
        Assert.Contains("DefenseEvasion", rule.Tactics);
        Assert.Contains("T1059", rule.Techniques);
        Assert.Contains("T1059.001", rule.SubTechniques);
        Assert.NotEmpty(rule.EntityMappings);
        Assert.NotEmpty(rule.Warnings); // critical -> High note
    }

    [Fact]
    public void ConvertsSigmaToSentinelNativeSecurityEvent()
    {
        var converter = new SigmaToSentinelConverter();
        var rules = converter.ConvertYaml(SampleSigma, new SigmaConversionOptions { Profile = "SentinelNative" });
        var rule = Assert.Single(rules);

        Assert.Contains("SecurityEvent", rule.Query);
        Assert.Contains("EventID == 4688", rule.Query);
        Assert.Contains("NewProcessName endswith @'\\powershell.exe'", rule.Query);
    }

    [Fact]
    public void ConvertsSigmaToAsimProfile()
    {
        var converter = new SigmaToSentinelConverter();
        var rules = converter.ConvertYaml(SampleSigma, new SigmaConversionOptions { Profile = "ASIM" });
        var rule = Assert.Single(rules);

        Assert.Contains("_Im_ProcessCreate", rule.Query);
        Assert.Contains("TargetProcessName", rule.Query);
        Assert.Contains("TargetProcessCommandLine", rule.Query);
    }

    [Fact]
    public void CompilesQuantifiersCidrRegexAndAggregationPipe()
    {
        var yaml = """
            title: High Volume External Firewall Denies
            id: 11111111-2222-3333-4444-555555555555
            logsource:
              category: firewall
            detection:
              selection_cidr:
                dst_ip|cidr: '10.0.0.0/8'
              selection_regex:
                action|re: '^(deny|drop)$'
              condition: 1 of selection* | count(dst_ip) by src_ip >= 25
            level: medium
            """;

        var rules = new SigmaToSentinelConverter().ConvertYaml(yaml);
        var rule = Assert.Single(rules);

        Assert.Contains("CommonSecurityLog", rule.Query);
        Assert.Contains("ipv4_is_in_range(DestinationIP, '10.0.0.0/8')", rule.Query);
        Assert.Contains("DeviceAction matches regex '^(deny|drop)$'", rule.Query);
        Assert.Contains("| summarize AggValue = dcount(DestinationIP) by SourceIP", rule.Query);
        Assert.Contains("| where AggValue >= 25", rule.Query);
    }

    [Fact]
    public void AppliesCustomMappingOverrides()
    {
        var customMap = """
            logSources:
              custom/app:
                table: CustomAppEvents_CL
                filterPredicate: "EventType_s == 'Auth'"
                fieldMappings:
                  actor: ActorUpn_s
            """;

        var sigma = """
            title: Custom App Admin Login
            logsource:
              product: custom
              service: app
            detection:
              selection:
                actor|endswith: '@corp.example'
              condition: selection
            level: low
            """;

        var rules = new SigmaToSentinelConverter().ConvertYaml(sigma, new SigmaConversionOptions
        {
            CustomMappingYaml = customMap
        });

        var rule = Assert.Single(rules);
        Assert.Contains("CustomAppEvents_CL", rule.Query);
        Assert.Contains("EventType_s == 'Auth'", rule.Query);
        Assert.Contains("ActorUpn_s endswith '@corp.example'", rule.Query);
    }

    [Fact]
    public void EmitsNumericEqualityForUnquotedEventIdAndRejectsUnknownAggregation()
    {
        var sigma = """
            title: Failed Windows Logon
            logsource:
              product: windows
              service: security
            detection:
              selection:
                EventID: 4625
              condition: selection
            level: medium
            """;

        var rule = Assert.Single(new SigmaToSentinelConverter().ConvertYaml(sigma));
        Assert.Contains("EventID == 4625", rule.Query);
        Assert.DoesNotContain("EventID =~ '4625'", rule.Query);

        var badAgg = """
            title: Bad Agg
            logsource:
              product: windows
              service: security
            detection:
              selection:
                EventID: 4625
              condition: selection | near(TargetUserName) > 3
            level: medium
            """;

        Assert.Throws<InvalidOperationException>(() => new SigmaToSentinelConverter().ConvertYaml(badAgg));
    }

    [Fact]
    public void SupportsBase64WideRegexFlagsFloatAggregationWeeksAndWarnsOnFallbackOrPcre()
    {
        var converter = new SigmaToSentinelConverter();

        // 1. base64offset|wide encodes UTF-16LE PowerShell payloads; regex |re|i adds (?i); PCRE lookaround emits warning
        var sigmaUtf16AndRe = """
            title: Encoded Wide PowerShell and Regex Flags
            logsource:
              category: process_creation
              product: windows
            detection:
              sel_b64:
                CommandLine|base64offset|wide|contains:
                  - 'IEX'
              sel_re:
                CommandLine|re|i: '(?<=foo)bar'
              timeframe: 2w
              condition: sel_b64 and sel_re | avg(EventID) >= 12.5
            level: high
            """;
        var rule = Assert.Single(converter.ConvertYaml(sigmaUtf16AndRe, new SigmaConversionOptions { Profile = "DefenderXDR" }));
        Assert.Equal("P14D", rule.QueryPeriod);
        Assert.Contains("(?i)(?<=foo)bar", rule.Query);
        Assert.Contains("| where AggValue >= 12.5", rule.Query);
        Assert.Contains(rule.Warnings, w => w.Contains("RE2", StringComparison.OrdinalIgnoreCase));
        // UTF-16LE base64 for "IEX" starts with "SQBFAFgA"
        Assert.Contains("SQBFAFgA", rule.Query);

        // 2. Unmapped logsource emits a clear fallback warning (and matches fast-path vs YamlDotNet)
        var unmapped = """
            title: Unknown Appliance Event
            logsource:
              product: custom_appliance
              service: telemetry
            detection:
              sel:
                Action: 'blocked'
              condition: sel
            level: low
            """;
        var fastFallback = Assert.Single(converter.ConvertYaml(unmapped));
        var refFallback = Assert.Single(converter.ConvertYaml("---\n" + unmapped));
        Assert.Contains(fastFallback.Warnings, w => w.Contains("did not match a built-in mapping", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(refFallback.Warnings, fastFallback.Warnings);

        // 3. Sigma 2.0 correlation rules fail closed with an actionable message
        var correlation = """
            title: Multi-Stage Attack Correlation
            correlation:
              type: event_count
              rules:
                - 11111111-1111-1111-1111-111111111111
              timespan: 5m
              condition:
                gte: 5
            """;
        var ex = Assert.Throws<InvalidOperationException>(() => converter.ConvertYaml(correlation));
        Assert.Contains("correlation", ex.Message, StringComparison.OrdinalIgnoreCase);

        // 4. Regex flag without |re fails closed
        var badFlag = """
            title: Dangling Flag
            logsource:
              category: process_creation
              product: windows
            detection:
              sel:
                CommandLine|i: 'foo'
              condition: sel
            """;
        Assert.Throws<InvalidOperationException>(() => converter.ConvertYaml(badFlag));
    }

    private static string ConvertDetection(string detection) =>
        new SigmaToSentinelConverter().ConvertYaml($"title: T\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n{detection}\n",
            new SigmaConversionOptions { Profile = "DefenderXDR" }).Single().Query;

    [Theory]
    [InlineData("CommandLine|contains: 'a*b'", "ProcessCommandLine matches regex '(?i)a.*b'")]
    [InlineData("CommandLine|startswith: 'a*b'", "ProcessCommandLine matches regex '(?i)^a.*b'")]
    [InlineData("CommandLine|endswith: 'a?b'", "ProcessCommandLine matches regex '(?i)a.b$'")]
    [InlineData("CommandLine|contains: '*foo*'", "ProcessCommandLine contains 'foo'")]
    [InlineData(@"CommandLine|contains: 'a\*b'", "ProcessCommandLine contains 'a*b'")]
    [InlineData("CommandLine: '007'", "ProcessCommandLine =~ '007'")]
    [InlineData("ProcessId: 443", "ProcessId == 443")]
    public void ConvertYaml_CompilesWildcardsAndNumbersInsideValues(string field, string expected) =>
        Assert.Contains($"| where {expected}", ConvertDetection($"  sel:\n    {field}\n  condition: sel"));

    [Fact]
    public void ConvertYaml_CompilesWildcardsInsideValueLists() =>
        Assert.Contains("(ProcessCommandLine matches regex '(?i)a.*b' or ProcessCommandLine contains 'c')",
            ConvertDetection("  sel:\n    CommandLine|contains:\n      - 'a*b'\n      - 'c'\n  condition: sel"));

    [Theory]
    [InlineData("    '|all':\n      - foo\n      - bar", "(* has 'foo' and * has 'bar')")]
    [InlineData("    - foo\n    - bar", "(* has 'foo' or * has 'bar')")]
    [InlineData("    - 'a*b'", "* matches regex '(?i)a.*b'")]
    public void ConvertYaml_CompilesKeywordSearches(string keywords, string expected) =>
        Assert.Contains($"| where {expected}", ConvertDetection($"  keywords:\n{keywords}\n  condition: keywords"));

    [Theory]
    [InlineData("  sel:\n  condition: sel")]
    [InlineData("  sel: []\n  condition: sel")]
    [InlineData("  sel: {}\n  condition: sel")]
    [InlineData("  sel:\n    CommandLine: []\n  condition: sel")]
    [InlineData("  sel:\n    - '*'\n  condition: sel")]
    [InlineData("  sel:\n    '|contains': x\n  condition: sel")]
    public void ConvertYaml_RejectsSelectionsThatWouldMatchEverythingOrNothing(string detection) =>
        Assert.Throws<InvalidOperationException>(() => ConvertDetection(detection));
}
