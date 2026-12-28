using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class ConvertedFilesTests
{
    private const string Sigma = "title: Encoded PowerShell\nid: 11111111-1111-4111-8111-111111111111\nlevel: high\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    CommandLine|contains: ' -enc '\n  condition: sel\n";
    // Somebody's own rules with the same title. The first has no ID to tell it apart
    private const string Own = "name: Encoded PowerShell\nkind: Scheduled\nquery: T | take 1\n";
    private const string OwnJson = "{\"kind\":\"Scheduled\",\"properties\":{\"displayName\":\"Encoded PowerShell\",\"query\":\"T | take 1\"}}";

    [Theory]
    [InlineData("yaml")]
    [InlineData("json")]
    public async Task ConvertingOnlyReplacesItsOwnOutput(string format)
    {
        var dir = Directory.CreateTempSubdirectory("drover-convert").FullName;
        try
        {
            string File_(string name) => Path.Combine(dir, name);
            var source = File_("encoded-powershell.yaml");
            File.WriteAllText(source, Sigma);
            File.WriteAllText(File_("encoded-powershell.json"), "[]");
            File.WriteAllText(File_("encoded-powershell-2." + format), format == "yaml" ? Own : OwnJson);
            async Task<string> Convert()
            {
                var (old, err) = (Console.Error, new StringWriter());
                Console.SetError(err);
                try { Assert.Equal(0, await Drover.Cli.Program.Main(["convert", "sigma", source, "--out", dir, "--format", format])); }
                finally { Console.SetError(old); }
                return err.ToString();
            }

            Assert.DoesNotContain("were replaced", await Convert());
            Assert.Equal(Sigma, File.ReadAllText(source));
            Assert.Equal("[]", File.ReadAllText(File_("encoded-powershell.json")));
            Assert.Equal(format == "yaml" ? Own : OwnJson, File.ReadAllText(File_("encoded-powershell-2." + format)));
            var converted = File_("encoded-powershell-3." + format);
            var text = File.ReadAllText(converted);
            Assert.Contains("Encoded PowerShell", text);

            // Converting again replaces its own file, and says so when that held something else
            Assert.DoesNotContain("were replaced", await Convert());
            Assert.Equal(4, Directory.GetFiles(dir).Length);
            File.WriteAllText(converted, text.Replace("High", "Low", StringComparison.Ordinal));
            Assert.Contains("1 converted file(s)", await Convert());
            Assert.Equal(text, File.ReadAllText(converted));
            Assert.Equal(4, Directory.GetFiles(dir).Length);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task TheSourceCannotChooseAnotherFolderOrBeOverwritten()
    {
        var dir = Directory.CreateTempSubdirectory("drover-convert").FullName;
        try
        {
            var (source, outDir) = (Path.Combine(dir, "rule.yml"), Path.Combine(dir, "a", "b", "out"));
            File.WriteAllText(source, Sigma.Replace("Encoded PowerShell", "'***'", StringComparison.Ordinal).Replace("11111111-1111-4111-8111-111111111111", "../../other/place", StringComparison.Ordinal));
            Assert.Equal(0, await Drover.Cli.Program.Main(["convert", "sigma", source, "--out", outDir]));
            Assert.Equal("other-place.yaml", Path.GetFileName(Assert.Single(Directory.GetFiles(dir, "*.yaml", SearchOption.AllDirectories))));
            Assert.Single(Directory.GetFiles(outDir));

            var feed = Path.Combine(dir, "feed.txt");
            File.WriteAllText(feed, "203.0.113.7\n");
            Assert.Equal(1, await Drover.Cli.Program.Main(["convert", "ti", feed, "--out", feed]));
            Assert.Equal("203.0.113.7\n", File.ReadAllText(feed));
            Assert.Equal(0, await Drover.Cli.Program.Main(["convert", "ti", feed, "--out", Path.Combine(dir, "feed.json")]));
        }
        finally { Directory.Delete(dir, true); }
    }
}
