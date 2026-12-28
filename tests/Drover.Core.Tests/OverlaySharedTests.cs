using System.Text.Json;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public class OverlaySharedTests
{
    /// <summary>Drover.Tests.ps1 runs the same cases, so an overlay tunes a rule the same way in both tools.</summary>
    [Fact]
    public void Overlays_MatchTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "overlays.json"))));
        foreach (var c in doc.RootElement.GetProperty("queries").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString(); var vendor = c.GetProperty("vendor").GetString()!; var expected = c.GetProperty("merged").GetString();
            var o = Read(c.GetProperty("overlay"));
            var (merged, problem) = OverlayService.MergeQuery(vendor, o);
            Assert.Equal((name, expected), (name, merged));
            Assert.StartsWith(c.GetProperty("problem").GetString()!, problem ?? "");
            Assert.Equal(c.GetProperty("problem").GetString() == "", problem is null);
            Assert.Equal((name, expected), (name, OverlayService.MergeQuery(merged, o).Query)); // a second deployment changes nothing
            foreach (var live in new[] { merged, merged + "\n;" })
                Assert.Equal((name, c.GetProperty("stripped").GetString()), (name, OverlayService.StripOverlay(live, o, vendor)));
        }
        foreach (var c in doc.RootElement.GetProperty("settings").EnumerateArray())
        {
            var rule = new AnalyticRuleDefinition { Id = "1", DisplayName = "Tuned", Enabled = true, Query = c.TryGetProperty("noQuery", out _) ? "" : "T" };
            var applied = Assert.Single(OverlayService.Apply([rule], new() { Rules = { ["Tuned"] = Read(c.GetProperty("overlay")) } }));
            Assert.Equal(c.GetProperty("changes").GetString(), string.Join(",", applied.Changes));
            Assert.Equal(c.TryGetProperty("problem", out var p) ? p.GetString() : null, applied.Problem);
        }
    }

    /// <summary>Values in brackets on one line, and JSON. Drover.Tests.ps1 runs the same cases against the PowerShell module's own YAML reader.</summary>
    [Fact]
    public void BracketedYaml_MatchesTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "flow-yaml.json"))));
        foreach (var c in doc.RootElement.EnumerateArray())
            Assert.Equal(JsonSerializer.Serialize(c.GetProperty("value")).Replace("null", "\"\""), JsonSerializer.Serialize(DroverInternal.ParseYamlMap(c.GetProperty("yaml").GetString()!)).Replace("null", "\"\""));
    }

    /// <summary>JSON is YAML too, so each case goes through the real overlay file reader.</summary>
    private static RuleOverlay Read(JsonElement overlay)
    {
        var file = Path.GetTempFileName();
        try { File.WriteAllText(file, "{\"rules\": {\"r\": " + overlay.GetRawText() + "}}"); return OverlayService.LoadFiles([file]).Rules["r"]; }
        finally { File.Delete(file); }
    }
}
