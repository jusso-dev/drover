using System.Net;
using System.Net.Sockets;
using System.Text;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public sealed class AdversarialHardeningTests
{
    [Fact]
    public void DefenderQueryFile_RejectsParentTraversalAbsolutePathAndEscapingSymlink()
    {
        var root = Path.Combine(Path.GetTempPath(), $"drover-adv-qf-{Guid.NewGuid():N}");
        var packDir = Path.Combine(root, "pack");
        Directory.CreateDirectory(packDir);
        try
        {
            var outside = Path.Combine(root, "secret.txt");
            File.WriteAllText(outside, "TOP_SECRET_KQL");

            string MakeYaml(string qf) => $$"""
                id: 33333333-3333-3333-3333-333333333301
                displayName: Test
                status: disabled
                queryFile: {{qf}}
                schedule:
                  frequency: PT1H
                detectionAction:
                  alertTemplate:
                    title: T
                    description: D
                    severity: medium
                    tactics: [execution]
                """;

            var yamlPath = Path.Combine(packDir, "rule.yaml");
            Assert.Throws<InvalidOperationException>(() => DefenderDetectionLoader.ParseYaml(MakeYaml("../secret.txt"), yamlPath));
            Assert.Throws<InvalidOperationException>(() => DefenderDetectionLoader.ParseYaml(MakeYaml(outside), yamlPath));

            var linkPath = Path.Combine(packDir, "link.kql");
            File.CreateSymbolicLink(linkPath, outside);
            Assert.Throws<InvalidOperationException>(() => DefenderDetectionLoader.ParseYaml(MakeYaml("link.kql"), yamlPath));

            // Chained symlinks: b -> root (outside pack), a -> b/sub must also be caught
            var bLink = Path.Combine(packDir, "b");
            Directory.CreateSymbolicLink(bLink, root);
            var aLink = Path.Combine(packDir, "a");
            Directory.CreateSymbolicLink(aLink, Path.Combine("b"));
            Assert.Throws<InvalidOperationException>(() => DefenderDetectionLoader.ParseYaml(MakeYaml("a/secret.txt"), yamlPath));

            // Legitimate sibling queryFile inside containment root (pack/rules/rule.yaml -> ../queries/good.kql) still loads
            var rulesSub = Path.Combine(packDir, "rules");
            var queriesSub = Path.Combine(packDir, "queries");
            Directory.CreateDirectory(rulesSub);
            Directory.CreateDirectory(queriesSub);
            File.WriteAllText(Path.Combine(queriesSub, "good.kql"), "DeviceProcessEvents | project Timestamp, DeviceId, ReportId");
            var loaded = DefenderDetectionLoader.ParseYaml(MakeYaml("../queries/good.kql"), Path.Combine(rulesSub, "rule.yaml"), containmentRoot: packDir);
            Assert.Single(loaded);
            Assert.Contains("DeviceProcessEvents", loaded[0].Query);
        }
        finally { if (Directory.Exists(root)) Directory.Delete(root, true); }
    }

    [Fact]
    public void DefenderYamlLoader_RejectsBillionLaughsAliasBombAndExcessiveDepth()
    {
        var bomb = """
            id: 33333333-3333-3333-3333-333333333302
            displayName: Bomb
            status: disabled
            a: &a ["x","x","x","x","x","x","x","x","x","x"]
            b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]
            c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]
            d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]
            e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]
            f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]
            """;
        Assert.Throws<InvalidDataException>(() => DefenderDetectionLoader.ParseYaml(bomb, "bomb.yaml"));
    }

    [Fact]
    public void MarkdownPlanAndDeployment_EscapesRawHtmlTagsAndBackticks()
    {
        var plan = new DeploymentPlan
        {
            WorkspaceName = "ws-1",
            OfflineMode = true,
            Items =
            [
                new PlanItem("AnalyticRule", "id-1", "</script><img src=x onerror=alert(1)> `code` | col\n# Fake", PlanOperation.Create, "<b>raw</b> `reason`",
                    Changes: [new FieldDiff("threshold", "Count > 5", "Count < 10")])
            ]
        };
        var md = AzureDevOpsReporter.RenderPlanMarkdown(plan);
        Assert.DoesNotContain("<img src=x onerror=alert(1)>", md);
        Assert.DoesNotContain("</script>", md);
        Assert.DoesNotContain("<b>raw</b>", md);
        Assert.Contains("&lt;img src=x onerror=alert(1)&gt;", md);
        Assert.Contains("&#96;code&#96;", md);
        // Inside code spans, < and > stay literal so KQL and threshold diffs remain readable
        Assert.Contains("`Count > 5` -> `Count < 10`", md);

        var depMd = AzureDevOpsReporter.RenderDeploymentMarkdown(new DeploymentSummary
        {
            Results = [new ItemDeploymentResult("DefenderDetection", "id-1", "<svg onload=alert(1)>", true, "Upserted", "<script>x</script>")]
        });
        Assert.DoesNotContain("<svg onload=alert(1)>", depMd);
        Assert.DoesNotContain("<script>x</script>", depMd);
    }

    [Fact]
    public async Task TamperedStateResourceId_RejectsPathTraversalBeforeDelete()
    {
        var defender = new InMemoryDefenderClient("ten-1");
        var sentinel = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        var statePath = Path.Combine(Path.GetTempPath(), $"drover-adv-state-{Guid.NewGuid():N}.json");
        try
        {
            ReconciliationEngine.SaveState(statePath, new DroverStateManifest
            {
                WorkspaceKey = ReconciliationEngine.BuildWorkspaceKey(sentinel.Target),
                DefenderTenantKey = defender.Target.ResolveTenantKey(),
                Resources =
                [
                    new TrackedResourceEntry { ResourceType = "DefenderDetection", ResourceId = "../../../../v1.0/users/admin", DisplayName = "Evil Def" },
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = "../../otherWs/alertRules/x", DisplayName = "Evil Rule" }
                ]
            });
            var empty = new DroverBundle { Name = "empty" };
            var sum = await new BundleOrchestrator().DeployBundleAsync(empty, sentinel, new DeployOptions
            {
                StatePath = statePath,
                Prune = true,
                DefenderClient = defender,
                RequireConfirmationForDestructive = false
            });
            Assert.Equal(2, sum.FailedCount);
            Assert.All(sum.Results, r => Assert.Contains("invalid resource ID", r.Message ?? "", StringComparison.OrdinalIgnoreCase));
        }
        finally { if (File.Exists(statePath)) File.Delete(statePath); }
    }

    [Fact]
    public async Task DefenderRestClient_DoesNotFollowCrossHostRedirects()
    {
        // Spin up two minimal loopback TCP listeners: one returns 302 to the other
        using var evilListener = new TcpListener(IPAddress.Loopback, 0);
        using var graphListener = new TcpListener(IPAddress.Loopback, 0);
        evilListener.Start();
        graphListener.Start();
        var evilPort = ((IPEndPoint)evilListener.LocalEndpoint).Port;
        var graphPort = ((IPEndPoint)graphListener.LocalEndpoint).Port;
        var evilHit = 0;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var evilTask = Task.Run(async () =>
        {
            try
            {
                using var c = await evilListener.AcceptTcpClientAsync(cts.Token);
                Interlocked.Increment(ref evilHit);
                await c.GetStream().WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"value\":[]}"), cts.Token);
            }
            catch (OperationCanceledException) { }
        });
        var graphTask = Task.Run(async () =>
        {
            try
            {
                using var c = await graphListener.AcceptTcpClientAsync(cts.Token);
                var buf = new byte[4096];
                _ = await c.GetStream().ReadAsync(buf, cts.Token);
                var resp = $"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{evilPort}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                await c.GetStream().WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
            }
            catch (OperationCanceledException) { }
        });

        using var client = new DefenderRestClient(
            new DefenderTenantTarget { GraphEndpointOverride = $"http://127.0.0.1:{graphPort}", HasExplicitToken = true },
            new StaticAccessTokenProvider("fake-token"),
            httpClient: null,
            options: new SentinelClientOptions { MaxRetries = 0 });

        var ex = await Assert.ThrowsAsync<DefenderApiException>(() => client.ListDetectionRulesAsync(cts.Token));
        Assert.Equal(HttpStatusCode.Redirect, ex.StatusCode);
        cts.Cancel();
        await Task.WhenAll(graphTask, evilTask);
        Assert.Equal(0, evilHit);
    }

    [Fact]
    public async Task BackupCreateCli_ExitsNonZeroWhenAllRestorableCollectionsFail()
    {
        var outZip = Path.Combine(Path.GetTempPath(), $"drover-adv-bak-{Guid.NewGuid():N}.zip");
        using var graphListener = new TcpListener(IPAddress.Loopback, 0);
        graphListener.Start();
        var port = ((IPEndPoint)graphListener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var srvTask = Task.Run(async () =>
        {
            try
            {
                using var c = await graphListener.AcceptTcpClientAsync(cts.Token);
                var buf = new byte[4096];
                _ = await c.GetStream().ReadAsync(buf, cts.Token);
                const string body = "{\"error\":{\"code\":\"Authorization_RequestDenied\",\"message\":\"Denied\"}}";
                var resp = $"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}";
                await c.GetStream().WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
            }
            catch (OperationCanceledException) { }
        });
        try
        {
            var exit = await Drover.Cli.Program.Main(["backup", "create", "--tenant", "11111111-2222-3333-4444-555555555555", "--graph-endpoint", $"http://127.0.0.1:{port}", "--graph-token", "tok", "--out", outZip]);
            Assert.NotEqual(0, exit);
        }
        finally
        {
            cts.Cancel();
            await srvTask;
            if (File.Exists(outZip)) File.Delete(outZip);
        }
    }
}
