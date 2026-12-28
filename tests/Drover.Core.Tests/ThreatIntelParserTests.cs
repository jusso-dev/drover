using Drover.Core.Loaders;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ThreatIntelParserTests
{
    [Fact]
    public void ParsesDefangedPlainTextAndDeduplicates()
    {
        var txt = """
            # Test feed
            198.51.100.10 # C2 server
            198.51.100.10
            hxxps://dropper[.]evil[.]example/a.exe
            phish[.]example[.]org
            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
            badguy[@]evil[.]example
            """;

        var parser = new ThreatIntelParser();
        var indicators = parser.ParseContent(txt, "Txt", new ThreatIntelParseOptions { Source = "UnitTest" });

        Assert.Equal(5, indicators.Count);
        Assert.Contains(indicators, i => i.Pattern == "[ipv4-addr:value = '198.51.100.10']");
        Assert.Contains(indicators, i => i.Pattern == "[url:value = 'https://dropper.evil.example/a.exe']");
        Assert.Contains(indicators, i => i.Pattern == "[domain-name:value = 'phish.example.org']");
        Assert.Contains(indicators, i => i.Pattern == "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']");
        Assert.Contains(indicators, i => i.Pattern == "[email-addr:value = 'badguy@evil.example']");
    }

    [Fact]
    public void ParsesCsvWithCustomColumns()
    {
        var csv = """
            indicator,type,confidence,tlp,description,tags
            203.0.113.5,ipv4,92,TLP:RED,"Observed scanner, active",scanner;bruteforce
            evil[.]example[.]com,domain,80,TLP:AMBER,Phishing kit,phish
            """;

        var indicators = new ThreatIntelParser().ParseContent(csv, "Csv");
        Assert.Equal(2, indicators.Count);

        var ip = indicators.First(i => i.IndicatorKind == "ipv4");
        Assert.Equal(92, ip.Confidence);
        Assert.Equal("TLP:RED", ip.TlpLevel);
        Assert.Equal("Observed scanner, active", ip.Description);
        Assert.Contains("scanner", ip.Labels);
        Assert.Contains("bruteforce", ip.Labels);
    }

    [Fact]
    public void ParsesStixBundleJson()
    {
        var stix = """
            {
              "type": "bundle",
              "id": "bundle--11111111-1111-1111-1111-111111111111",
              "objects": [
                {
                  "type": "indicator",
                  "spec_version": "2.1",
                  "id": "indicator--22222222-2222-2222-2222-222222222222",
                  "name": "Malicious IP",
                  "pattern": "[ipv4-addr:value = '192.0.2.99']",
                  "pattern_type": "stix",
                  "confidence": 88,
                  "labels": ["c2"]
                }
              ]
            }
            """;

        var indicators = new ThreatIntelParser().ParseContent(stix, "Auto");
        var ind = Assert.Single(indicators);
        Assert.Equal("indicator--22222222-2222-2222-2222-222222222222", ind.ResolveStixId());
        Assert.Equal("[ipv4-addr:value = '192.0.2.99']", ind.Pattern);
        Assert.Equal(88, ind.Confidence);
    }

    [Fact]
    public void ParsesMispEventJson()
    {
        var misp = """
            {
              "Event": {
                "info": "APT Example Campaign",
                "Attribute": [
                  { "type": "ip-dst", "value": "198.51.100.88", "to_ids": true, "comment": "C2" },
                  { "type": "filename|sha256", "value": "dropper.exe|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "to_ids": true },
                  { "type": "comment", "value": "ignored", "to_ids": false }
                ]
              }
            }
            """;

        var indicators = new ThreatIntelParser().ParseContent(misp, "Auto");
        Assert.Equal(2, indicators.Count);
        Assert.Contains(indicators, i => i.Pattern == "[ipv4-addr:value = '198.51.100.88']");
        Assert.Contains(indicators, i => i.IndicatorKind == "sha256");
    }

    [Fact]
    public void ClassifiesFilenamesAndStrictIpsWithoutFalseDomains()
    {
        var (kindExe, patExe) = ThreatIntelParser.InferStixPattern("evil.exe");
        Assert.Equal("filename", kindExe);
        Assert.Equal("[file:name = 'evil.exe']", patExe);

        var (kindPort, _) = ThreatIntelParser.InferStixPattern("443");
        Assert.NotEqual("ipv4", kindPort);

        Assert.Equal("https://evil.example/a", ThreatIntelParser.Refang("hxxps[:]//evil[.]example/a"));
    }

    [Theory]
    [InlineData("{0}")]
    [InlineData("{{\"response\":[{0}]}}")]
    [InlineData("[{0}]")]
    public void ParseMisp_ReadsWrappedEventsAndBothHalvesOfDomainIp(string wrapper)
    {
        const string ev = """{"Event":{"info":"E","Attribute":[{"type":"domain|ip","value":"d.example|203.0.113.52","to_ids":true},{"type":"text","value":"free text","to_ids":true}],"Object":[{"Attribute":[{"type":"ip-dst|port","value":"203.0.113.51|443"}]}]}}""";
        var parsed = new ThreatIntelParser().ParseContent(string.Format(System.Globalization.CultureInfo.InvariantCulture, wrapper, ev), "misp");
        Assert.Equal(["203.0.113.51", "203.0.113.52", "d.example"], parsed.Select(i => i.RawValue).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("indicator;type\n203.0.113.20;ipv4\n")]
    [InlineData("203.0.113.30\nfoo.example\n")]
    public void ParseCsv_WithoutAnIndicatorColumnFailsInsteadOfReturningAnEmptyFeed(string csv) =>
        Assert.Contains("no indicator column", Assert.Throws<InvalidDataException>(() => new ThreatIntelParser().ParseContent(csv, "csv")).Message);

    [Fact]
    public void ParseText_StripsPortsAndReportsLinesThatAreNotIndicators()
    {
        const string text = "203.0.113.7:8080\n[2001:db8::2]:443\ninvoice.exe\nnot an indicator\n999.1.1.1\n";
        var warnings = new List<string>();
        var parsed = new ThreatIntelParser().ParseContent(text, "txt", new ThreatIntelParseOptions { Warn = warnings.Add });
        Assert.Equal(["203.0.113.7", "2001:db8::2", "invoice.exe"], parsed.Select(i => i.RawValue));
        Assert.Contains("Skipped 2 ", Assert.Single(warnings));
        Assert.EndsWith(": line 4, 5.", warnings[0]);
        Assert.DoesNotContain("not an indicator", warnings[0]);

        // Without a listener nothing is dropped, so 'drover ti add' can still name each rejected value
        Assert.Equal(5, new ThreatIntelParser().ParseContent(text, "txt").Count);
    }
}
