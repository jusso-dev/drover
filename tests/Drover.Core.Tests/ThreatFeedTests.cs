using System.Text.Json.Nodes;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ThreatFeedTests
{
    /// <summary>The PowerShell module runs the same cases.</summary>
    [Fact]
    public void Feeds_AreReadAsTheSharedFileSays_AndAreOnlyEmptyWhenEmptied()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "threat-feeds.json"))))!.AsArray();
        foreach (var c in shared)
        {
            var dir = Directory.CreateTempSubdirectory("drover-feed-").FullName; var name = (string)c!["name"]!;
            try
            {
                File.WriteAllText(Path.Combine(dir, (string)c["file"]!), (string)c["text"]!);
                File.WriteAllText(Path.Combine(dir, "drover.yaml"), $"name: t\nthreatIntel:\n  - path: ./{c["file"]}\n    source: Src\n    labels: [x]\n");
                var bundle = new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(dir, "drover.yaml"));
                var found = bundle.ThreatIntelIndicators.Select(i => $"{i.Pattern}|{i.Name}|{i.Description}|{i.TlpLevel}|{string.Join(',', i.Labels)}").Order(StringComparer.Ordinal);
                Assert.True(c["indicators"]!.AsArray().Select(i => (string)i!).SequenceEqual(found), $"{name}: {string.Join(" / ", found)}");
                // Nothing may be revoked from a feed that could not be read
                Assert.True((c["unavailable"] is not null) == bundle.UnavailableThreatFeeds.Contains("Src"), name);
                if (c["warning"] is { } warning) Assert.Contains(bundle.LoadWarnings, w => w.Contains((string)warning!)); else Assert.Empty(bundle.LoadWarnings);
            }
            finally { Directory.Delete(dir, true); }
        }
    }
}
