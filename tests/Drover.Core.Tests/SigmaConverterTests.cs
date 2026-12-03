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
}
