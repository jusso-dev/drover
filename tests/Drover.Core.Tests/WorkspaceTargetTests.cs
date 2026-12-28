using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public class WorkspaceTargetTests
{
    /// <summary>Drover.Tests.ps1 loads the same manifests, so a workspace gets the same content from both tools.</summary>
    [Fact]
    public void Bundles_MatchTheCasesSharedWithPowerShell()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "workspace-targets.json"))))!;
        var dir = Directory.CreateTempSubdirectory("drover-targets").FullName;
        try
        {
            foreach (var (file, text) in shared["files"]!.AsObject())
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(dir, file))!);
                File.WriteAllText(Path.Combine(dir, file), (string)text!);
            }
            foreach (var c in shared["cases"]!.AsArray())
            {
                var name = (string)c!["name"]!; var orch = new BundleOrchestrator();
                File.WriteAllText(Path.Combine(dir, "drover.yaml"), (string)c["manifest"]!);
                var manifest = orch.LoadManifest(Path.Combine(dir, "drover.yaml"));
                var workspace = (string?)c["workspace"] is { } ws ? new SentinelWorkspaceTarget { SubscriptionId = "S1", ResourceGroupName = "rg", WorkspaceName = ws } : null;
                if ((string?)c["error"] is { } error)
                {
                    Assert.Equal((name, error), (name, Assert.Throws<InvalidDataException>(() => orch.LoadBundleFor(manifest, dir, workspace, out _)).Message));
                    continue;
                }
                var bundle = orch.LoadBundleFor(manifest, dir, workspace, out var note);
                Assert.Equal((name, (string?)c["note"]), (name, note));
                Assert.Equal((name, (bool)c["found"]!), (name, MultiWorkspaceOrchestrator.FindTarget(manifest, workspace).Target is not null));
                if (c["rules"] is JsonArray rules)
                    Assert.Equal(rules.Select(r => (string)r!), bundle.AnalyticRules.OrderBy(r => r.DisplayName, StringComparer.Ordinal).Select(r => $"{r.DisplayName} {r.Severity} {r.Enabled} {r.Query.Trim()}"));
                else Assert.Contains((string)c["contains"]!, Assert.Single(bundle.AnalyticRules).Query);
                Assert.Equal(c["rows"]!.AsArray().Select(r => (string)r!), bundle.Watchlists.SelectMany(w => w.Items).Select(i => $"{i["K"]}"));
            }
        }
        finally { Directory.Delete(dir, true); }
    }
}
