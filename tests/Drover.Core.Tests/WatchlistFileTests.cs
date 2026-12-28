using System.Text.Json.Nodes;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class WatchlistFileTests
{
    /// <summary>The PowerShell module runs the same cases.</summary>
    [Fact]
    public void ManifestEntries_LeadToTheWatchlistsTheSharedFileSays()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "watchlist-files.json"))))!.AsArray();
        foreach (var c in shared)
        {
            var dir = Directory.CreateTempSubdirectory("drover-wl-").FullName;
            try
            {
                foreach (var (name, text) in c!["files"]!.AsObject())
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(dir, name))!);
                    File.WriteAllText(Path.Combine(dir, name), (string)text!);
                }
                File.WriteAllText(Path.Combine(dir, "drover.yaml"), $"name: t\nwatchlists:\n  - {((string)c["entry"]!).Replace("\n", "\n    ")}\n");
                var bundle = new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(dir, "drover.yaml"));
                var found = new JsonArray([.. bundle.Watchlists.OrderBy(w => w.Alias, StringComparer.Ordinal).Select(w => (JsonNode)new JsonObject
                {
                    ["alias"] = w.Alias, ["displayName"] = w.DisplayName, ["description"] = w.Description, ["itemsSearchKey"] = w.ItemsSearchKey, ["provider"] = w.Provider, ["defaultDuration"] = w.DefaultDuration,
                    ["labels"] = new JsonArray([.. w.Labels.Select(l => (JsonNode)l)]), ["rows"] = new JsonArray([.. w.Items.Select(r => (JsonNode)string.Join(';', r.Select(kv => $"{kv.Key}={kv.Value}")))])
                })]);
                Assert.True(JsonNode.DeepEquals(c["watchlists"], found), $"{c["name"]}: {found.ToJsonString()}");
                // What could not be found may still be deployed, so it must not be pruned
                Assert.Equal(c["unresolved"] is not null, bundle.UnresolvedContent.Contains("Watchlist"));
                Assert.Equal(c["unresolved"] is not null, bundle.LoadWarnings.Count > 0);
            }
            finally { Directory.Delete(dir, true); }
        }
    }
}
