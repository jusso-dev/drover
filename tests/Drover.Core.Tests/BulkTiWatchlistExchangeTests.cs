using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class BulkTiWatchlistExchangeTests
{
    private static string CreateTempDir() => Directory.CreateTempSubdirectory("drover-bulk-test-").FullName;

    // =========================================================================
    // 1. Bulk Threat Indicators (Sentinel)
    // =========================================================================

    [Fact]
    public async Task BulkImportThreatIntel_LoadsMultipleFormatsDedupesAndSyncsRevocations()
    {
        var dir = CreateTempDir();
        try
        {
            var tiDir = Path.Combine(dir, "threat-intel");
            Directory.CreateDirectory(tiDir);
            File.WriteAllText(Path.Combine(tiDir, "feed-a.csv"), """
                indicator,type,confidence,tlp,description,tags
                198.51.100.10,ipv4,90,TLP:AMBER,C2 node A,c2
                evil-c2[.]example[.]com,domain,85,TLP:AMBER,Phishing C2,phishing
                """);
            File.WriteAllText(Path.Combine(tiDir, "feed-b.txt"), """
                # Comment line
                198.51.100.10 # duplicate IP should dedupe
                203.0.113.55 # scanner
                not-an-ioc-word
                """);

            var statePath = Path.Combine(dir, "state.json");
            var junitPath = Path.Combine(dir, "ti-junit.xml");
            var summaryPath = Path.Combine(dir, "ti-summary.md");
            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["source"] = "DevOps-CTI",
                ["tlp"] = "TLP:AMBER",
                ["state"] = statePath,
                ["junit"] = junitPath,
                ["summary"] = summaryPath,
                ["dry-run"] = "true"
            };

            var bundle = Drover.Cli.Program.LoadThreatIntelBundle(dir, ["threat-intel/**/*"], opts, 80, 90, out var fileCount, out var err);
            Assert.Null(err);
            Assert.Equal(2, fileCount);
            Assert.Equal(3, bundle.ThreatIntelIndicators.Count); // 2 from CSV + 1 new from TXT (deduped IP, ignored bare word)
            Assert.Contains(bundle.ThreatIntelIndicators, i => i.RawValue == "evil-c2.example.com");

            var client = new InMemorySentinelClient();
            Assert.Equal(0, await Drover.Cli.Program.RunImportThreatIntelCoreAsync(bundle, client, "threat-intel/**/*", opts, 4, fileCount, default));
            Assert.Empty(client.WriteCalls);
            Assert.True(File.Exists(junitPath));
            Assert.True(File.Exists(summaryPath));
            var doc = XDocument.Parse(File.ReadAllText(junitPath));
            Assert.Equal("0", doc.Root!.Element("testsuite")!.Attribute("failures")!.Value);

            // Live upload
            opts.Remove("dry-run");
            Assert.Equal(0, await Drover.Cli.Program.RunImportThreatIntelCoreAsync(bundle, client, "threat-intel/**/*", opts, 4, fileCount, default));
            Assert.Contains("ThreatIntel:3", client.WriteCalls);
            Assert.True(File.Exists(statePath));

            // Remove 203.0.113.55 from feed-b.txt and re-run with --sync-revocations -> uploads 2 active + 1 revocation = 3
            File.WriteAllText(Path.Combine(tiDir, "feed-b.txt"), "# emptied\n");
            opts["sync-revocations"] = "true";
            var bundle2 = Drover.Cli.Program.LoadThreatIntelBundle(dir, ["threat-intel/**/*"], opts, 80, 90, out var fc2, out var err2);
            Assert.Null(err2);
            Assert.Equal(2, bundle2.ThreatIntelIndicators.Count);
            client.WriteCalls.Clear();
            Assert.Equal(0, await Drover.Cli.Program.RunImportThreatIntelCoreAsync(bundle2, client, "threat-intel/**/*", opts, 4, fc2, default));
            Assert.Contains("ThreatIntel:3", client.WriteCalls); // 2 active + 1 auto-revoked
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void BuildIndicators_SupportsGlobsAndMultipleFiles()
    {
        var dir = CreateTempDir();
        try
        {
            File.WriteAllText(Path.Combine(dir, "a.txt"), "198.51.100.1\n");
            File.WriteAllText(Path.Combine(dir, "b.txt"), "198.51.100.2\n");
            var pattern = Path.Combine(dir, "*.txt");
            var list = Drover.Cli.Program.BuildIndicators(false, [], new() { ["file"] = pattern }, out var err);
            Assert.Null(err);
            Assert.Equal(2, list.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    // =========================================================================
    // 2. Bulk Watchlists (Sentinel)
    // =========================================================================

    [Fact]
    public async Task BulkImportWatchlists_SupportsAutoAliasSidecarDescriptorAndJson()
    {
        var dir = CreateTempDir();
        try
        {
            var wlDir = Path.Combine(dir, "watchlists");
            Directory.CreateDirectory(wlDir);

            // 1. Plain CSV with no sidecar -> alias 'vip_accounts', searchKey 'UPN'
            File.WriteAllText(Path.Combine(wlDir, "vip-accounts.csv"), "UPN,Role\nceo@contoso.com,Exec\n");
            // 2. Digit-prefixed CSV -> alias 'w_2026_servers', searchKey 'HostName'
            File.WriteAllText(Path.Combine(wlDir, "2026-servers.csv"), "HostName,Tier\ndc01.contoso.local,0\n");
            // 3. CSV with .meta.yaml sidecar -> explicit alias 'CriticalAssets' and non-first searchKey 'AssetId'
            File.WriteAllText(Path.Combine(wlDir, "assets.csv"), "Name,AssetId\nDC01,A-100\n");
            File.WriteAllText(Path.Combine(wlDir, "assets.meta.yaml"), "alias: CriticalAssets\ndisplayName: Critical Assets\nitemsSearchKey: AssetId\nlabels:\n  - tier0\n");
            // 4. JSON watchlist with { "items": [...] }
            File.WriteAllText(Path.Combine(wlDir, "allowed-ips.json"), """{"items":[{"IpAddress":"10.0.0.1","Owner":"NetOps"}]}""");
            // 5. YAML descriptor pointing to a CSV in a subfolder (must not double-load CSV)
            var subDir = Path.Combine(wlDir, "custom");
            Directory.CreateDirectory(subDir);
            File.WriteAllText(Path.Combine(subDir, "raw-data.csv"), "Email,Team\nsoc@contoso.com,SecOps\n");
            File.WriteAllText(Path.Combine(subDir, "soc-team.yaml"), "alias: SocTeam\npath: ./raw-data.csv\nitemsSearchKey: Email\n");

            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["dry-run"] = "true" };
            var bundle = Drover.Cli.Program.LoadWatchlistsBundle(dir, ["watchlists/**/*"], opts, out var fileCount, out var err);
            Assert.Null(err);
            Assert.Equal(5, bundle.Watchlists.Count);
            Assert.Contains(bundle.Watchlists, w => w.Alias == "vip_accounts" && w.ItemsSearchKey == "UPN");
            Assert.Contains(bundle.Watchlists, w => w.Alias == "w_2026_servers" && w.ItemsSearchKey == "HostName");
            Assert.Contains(bundle.Watchlists, w => w.Alias == "CriticalAssets" && w.ItemsSearchKey == "AssetId" && w.Labels.Contains("tier0"));
            Assert.Contains(bundle.Watchlists, w => w.Alias == "allowed_ips" && w.ItemsSearchKey == "IpAddress");
            Assert.Contains(bundle.Watchlists, w => w.Alias == "SocTeam" && w.ItemsSearchKey == "Email");

            var client = new InMemorySentinelClient();
            Assert.Equal(0, await Drover.Cli.Program.RunImportWatchlistsCoreAsync(bundle, client, "watchlists/**/*", opts, 4, fileCount, default));
            Assert.Empty(client.WriteCalls);

            opts.Remove("dry-run");
            Assert.Equal(0, await Drover.Cli.Program.RunImportWatchlistsCoreAsync(bundle, client, "watchlists/**/*", opts, 4, fileCount, default));
            Assert.Equal(5, client.Watchlists.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void BulkWatchlists_DetectsDuplicateAliasAndSupportsManifestGlob()
    {
        var dir = CreateTempDir();
        try
        {
            var wlDir = Path.Combine(dir, "watchlists");
            Directory.CreateDirectory(wlDir);
            File.WriteAllText(Path.Combine(wlDir, "a.csv"), "Key,Val\nk1,v1\n");
            File.WriteAllText(Path.Combine(wlDir, "b.csv"), "Key,Val\nk2,v2\n");
            File.WriteAllText(Path.Combine(wlDir, "b.meta.yaml"), "alias: a\nitemsSearchKey: Key\n");

            var manifest = new DroverManifest
            {
                Name = "wl-glob-test",
                Watchlists = [new() { Path = "./watchlists/*.csv" }]
            };
            var bundle = new BundleOrchestrator().LoadBundle(manifest, dir);
            Assert.Equal(2, bundle.Watchlists.Count);
            var report = new ContentValidator().ValidateBundle(bundle);
            Assert.False(report.IsValid);
            Assert.Contains(report.Issues, i => i.Code == "DR-WL-004");
        }
        finally { Directory.Delete(dir, true); }
    }

    // =========================================================================
    // 3. Exchange Online Domain Blocking (Loader, Validator, REST Client, Sync)
    // =========================================================================

    [Fact]
    public void ExchangeDomainLoader_ParsesTxtCsvYamlJsonAndStixWithRefanging()
    {
        var txt = """
            # Blocked phishing domains
            evil-phish[.]example[.]com # Campaign 1
            @bad-sender.example.org
            hxxps://lure[.]example[.]net/login
            user@bec.example.com # BEC
            -cleared.example.com
            """;
        var fromTxt = ExchangeDomainLoader.ParseContent(txt, ".txt");
        Assert.Equal(5, fromTxt.Count);
        Assert.Contains(fromTxt, e => e.Value == "evil-phish.example.com" && e.Notes == "Campaign 1" && !e.Remove);
        Assert.Contains(fromTxt, e => e.Value == "bad-sender.example.org" && e.EntryType == "Domain");
        Assert.Contains(fromTxt, e => e.Value == "lure.example.net" && e.EntryType == "Domain");
        Assert.Contains(fromTxt, e => e.Value == "user@bec.example.com" && e.EntryType == "Email");
        Assert.Contains(fromTxt, e => e.Value == "cleared.example.com" && e.Remove);

        // Shared TI CSV: only domain/email rows imported for Exchange Sender blocking
        var tiCsv = """
            indicator,type,description
            198.51.100.42,ipv4,IP should be skipped
            phish[.]example[.]org,domain,Phish domain
            bad@sender.example.org,email,Bad sender
            """;
        var fromCsv = ExchangeDomainLoader.ParseContent(tiCsv, ".csv");
        Assert.Equal(2, fromCsv.Count);
        Assert.Contains(fromCsv, e => e.Value == "phish.example.org" && e.Notes == "Phish domain");
        Assert.Contains(fromCsv, e => e.Value == "bad@sender.example.org" && e.EntryType == "Email");

        // YAML structured document
        var yaml = """
            notes: Default YAML note
            expirationDays: 30
            domains:
              - evil-one.example.com
              - domain: evil-two.example.com
                notes: Custom note
              - domain: old-fp.example.com
                action: remove
            """;
        var fromYaml = ExchangeDomainLoader.ParseContent(yaml, ".yaml");
        Assert.Equal(3, fromYaml.Count);
        Assert.Contains(fromYaml, e => e.Value == "evil-one.example.com" && e.Notes == "Default YAML note" && e.ExpirationDate.HasValue);
        Assert.Contains(fromYaml, e => e.Value == "evil-two.example.com" && e.Notes == "Custom note");
        Assert.Contains(fromYaml, e => e.Value == "old-fp.example.com" && e.Remove);

        // STIX 2.1 bundle extracts only domain-name and email-addr indicators
        var stix = """
            {
              "type": "bundle",
              "objects": [
                {"type":"indicator","pattern":"[ipv4-addr:value = '1.2.3.4']"},
                {"type":"indicator","pattern":"[domain-name:value = 'stix-bad.example.com']","description":"STIX domain"},
                {"type":"indicator","pattern":"[email-addr:value = 'bad@stix-bad.example.com']","revoked":true}
              ]
            }
            """;
        var fromStix = ExchangeDomainLoader.ParseContent(stix, ".json");
        Assert.Equal(2, fromStix.Count);
        Assert.Contains(fromStix, e => e.Value == "stix-bad.example.com" && !e.Remove);
        Assert.Contains(fromStix, e => e.Value == "bad@stix-bad.example.com" && e.Remove);
    }

    [Fact]
    public void ExchangeValidator_CatchesInvalidDomainsPastExpiryAndProtectedDomains()
    {
        var validator = new ContentValidator();
        var protectedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "contoso.com" };
        var report = new ValidationReport();

        validator.ValidateExchangeBlockEntry(new() { Value = "*.wildcard.com" }, report, protectedSet);
        validator.ValidateExchangeBlockEntry(new() { Value = "notadomain" }, report, protectedSet);
        validator.ValidateExchangeBlockEntry(new() { Value = "valid.example.com", ExpirationDate = DateTimeOffset.UtcNow.AddDays(-1) }, report, protectedSet);
        validator.ValidateExchangeBlockEntry(new() { Value = "ceo@contoso.com" }, report, protectedSet);
        validator.ValidateExchangeBlockEntry(new() { Value = "longnote.example.com", Notes = new string('x', 300) }, report, protectedSet);

        Assert.False(report.IsValid);
        Assert.Equal(2, report.Issues.Count(i => i.Code == "DR-EX-001"));
        Assert.Single(report.Issues, i => i.Code == "DR-EX-002" && i.Severity == ValidationSeverity.Warning);
        Assert.Single(report.Issues, i => i.Code == "DR-EX-003");
        Assert.Single(report.Issues, i => i.Code == "DR-EX-004");
    }

    [Fact]
    public async Task ExchangeRestClient_InvokesTablCmdletsWithPaginationBatchingAndRetry()
    {
        var requests = new List<(HttpMethod Method, string Url, string? Body, string? Scope)>();
        var listAttempts = 0;

        var handler = new StubHandler((req, body) =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            requests.Add((req.Method, url, body, req.Headers.Authorization?.Parameter));

            if (req.Method == HttpMethod.Post && body!.Contains("Get-TenantAllowBlockListItems"))
            {
                listAttempts++;
                if (listAttempts == 1)
                    return new HttpResponseMessage(HttpStatusCode.TooManyRequests);
                return Json("""
                    {
                      "value": [{"Identity":"id-1","Value":"existing1.example.com","ListType":"Sender","Action":"Block","Notes":"old"}],
                      "@odata.nextLink": "https://outlook.office365.com/adminapi/beta/contoso.onmicrosoft.com/InvokeCommand?page=2"
                    }
                    """);
            }
            if (req.Method == HttpMethod.Get && url.Contains("page=2"))
            {
                return Json("""{"value":[{"Identity":"id-2","Entry":"existing2.example.com","ListType":"Sender","Action":"Block"}]}""");
            }
            if (req.Method == HttpMethod.Post && body!.Contains("New-TenantAllowBlockListItems"))
            {
                return Json("""{"value":[{"Identity":"id-new","Value":"new.example.com","ListType":"Sender","Action":"Block"}]}""");
            }
            if (req.Method == HttpMethod.Post && body!.Contains("Remove-TenantAllowBlockListItems"))
            {
                return Json("""{"value":[]}""");
            }
            throw new InvalidOperationException($"Unexpected request: {req.Method} {url}");
        });

        string? requestedScope = null;
        var tokenProvider = new DelegateAccessTokenProvider((scope, _) => { requestedScope = scope; return Task.FromResult("exo-token"); });
        using var http = new HttpClient(handler);
        using var client = new ExchangeOnlineRestClient(
            new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com", Organization = "contoso.onmicrosoft.com" },
            tokenProvider,
            http,
            new SentinelClientOptions { MaxRetries = 2, BaseRetryDelay = TimeSpan.FromMilliseconds(5), MaxRetryDelay = TimeSpan.FromMilliseconds(20) });

        var listed = await client.ListBlockedSendersAsync();
        Assert.Equal("https://outlook.office365.com/.default", requestedScope);
        Assert.Equal(2, listed.Count);
        Assert.Contains(listed, i => i.Value == "existing1.example.com");
        Assert.Contains(listed, i => i.Value == "existing2.example.com");

        // Block 55 entries with same notes -> splits into 2 batches (50 + 5)
        var bulk = Enumerable.Range(1, 55).Select(i => new ExchangeBlockEntry { Value = $"bad{i}.example.com", Notes = "Bulk IR" }).ToList();
        await client.BlockSendersAsync(bulk);
        var addCalls = requests.Where(r => r.Body?.Contains("New-TenantAllowBlockListItems") == true).ToList();
        Assert.Equal(2, addCalls.Count);
        var batch1Params = JsonNode.Parse(addCalls[0].Body!)!["CmdletInput"]!["Parameters"]!.AsObject();
        Assert.Equal(50, batch1Params["Entries"]!.AsArray().Count);
        Assert.True(batch1Params["NoExpiration"]!.GetValue<bool>());
        Assert.Equal("Bulk IR", batch1Params["Notes"]!.GetValue<string>());

        await client.RemoveBlockedSendersAsync(["existing1.example.com"]);
        var rmCall = Assert.Single(requests, r => r.Body?.Contains("Remove-TenantAllowBlockListItems") == true);
        Assert.Contains("existing1.example.com", rmCall.Body);
    }

    [Fact]
    public async Task ExchangeBlockService_PlansAppliesPrunesOnlyTrackedAndEnforcesMaxChanges()
    {
        var dir = CreateTempDir();
        try
        {
            var statePath = Path.Combine(dir, "exo-state.json");
            var domainsFile = Path.Combine(dir, "blocked-domains.txt");
            File.WriteAllText(domainsFile, """
                # Managed phishing domains
                phish-1.example.com # IR-1
                phish-2.example.com # IR-1
                """);

            var client = new InMemoryExchangeOnlineClient("contoso.onmicrosoft.com");
            // Pre-existing manual block entry (unmanaged) + one already-blocked entry
            client.BlockedItems.Add(new() { Identity = "m-1", Value = "manual-block.example.org", ListType = "Sender", Notes = "Manual admin block" });
            client.BlockedItems.Add(new() { Identity = "e-1", Value = "phish-1.example.com", ListType = "Sender", Notes = "Existing" });

            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["state"] = statePath,
                ["dry-run"] = "true"
            };
            Assert.True(Drover.Cli.Program.TryBuildExchangeEntries(dir, ["blocked-domains.txt"], opts, out var entries, out var syncOpts, out var err));
            Assert.Null(err);

            // Dry-run writes nothing
            Assert.Equal(0, await Drover.Cli.Program.RunExchangeApplyCoreAsync(entries, client, "blocked-domains.txt", opts, syncOpts, default));
            Assert.Empty(client.WriteCalls);

            // Max-changes guardrail blocks if exceeded
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ExchangeBlockService.ApplyAsync(entries, client, new() { MaxChanges = 0 }));

            // Live apply blocks only phish-2 (phish-1 already exists) and saves state
            opts.Remove("dry-run");
            syncOpts.DryRun = false;
            Assert.Equal(0, await Drover.Cli.Program.RunExchangeApplyCoreAsync(entries, client, "blocked-domains.txt", opts, syncOpts, default));
            Assert.Single(client.WriteCalls, c => c == "Block:Sender:phish-2.example.com");
            Assert.Equal(3, client.BlockedItems.Count);
            Assert.True(File.Exists(statePath));

            // Now remove phish-2 from repo file and apply with --prune -> removes phish-2, NEVER touches manual-block.example.org!
            File.WriteAllText(domainsFile, "phish-1.example.com # IR-1\n");
            opts["prune"] = "true";
            Assert.True(Drover.Cli.Program.TryBuildExchangeEntries(dir, ["blocked-domains.txt"], opts, out var entries2, out var syncOpts2, out err));
            client.WriteCalls.Clear();
            Assert.Equal(0, await Drover.Cli.Program.RunExchangeApplyCoreAsync(entries2, client, "blocked-domains.txt", opts, syncOpts2, default));
            Assert.Single(client.WriteCalls, c => c == "Remove:Sender:phish-2.example.com");
            Assert.Contains(client.BlockedItems, i => i.Value == "manual-block.example.org");
            Assert.Contains(client.BlockedItems, i => i.Value == "phish-1.example.com");
            Assert.DoesNotContain(client.BlockedItems, i => i.Value == "phish-2.example.com");
        }
        finally { Directory.Delete(dir, true); }
    }

    // =========================================================================
    // 4. Azure Pipelines Templates Security Check (no token fetch/echo/setsecret)
    // =========================================================================

    [Fact]
    public void AzurePipelineTemplates_NeverFetchEchoOrSetSecretAccessTokens()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var pipelinesDir = Path.Combine(repoRoot, "azure-pipelines");
        var yamlFiles = Directory.GetFiles(pipelinesDir, "*.yml", SearchOption.AllDirectories);
        Assert.NotEmpty(yamlFiles);
        foreach (var file in yamlFiles)
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("get-access-token", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("task.setsecret", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("issecret=true", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static HttpResponseMessage Json(string s) => new(HttpStatusCode.OK) { Content = new StringContent(s, Encoding.UTF8, "application/json") };
    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return fn(request, body);
        }
    }
}
