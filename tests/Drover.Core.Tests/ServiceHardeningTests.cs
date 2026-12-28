using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ServiceHardeningTests
{
    [Fact]
    public void BackupOpen_RejectsBackslashTraversalAndDuplicateEntries()
    {
        // Backslash traversal
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var e = zip.CreateEntry(@"raw\alertRules\evil.json");
                using var s = e.Open(); s.Write(Encoding.UTF8.GetBytes("{}"));
            }
            var ex = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
            Assert.Contains("unsafe entry path", ex.Message, StringComparison.OrdinalIgnoreCase);
        }

        // Duplicate entry shadowing
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var body in new[] { "{}", "{\"tampered\":true}" })
                {
                    var e = zip.CreateEntry("raw/alertRules/dup.json");
                    using var s = e.Open(); s.Write(Encoding.UTF8.GetBytes(body));
                }
            }
            var ex = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
            Assert.Contains("duplicate entry", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void BackupOpen_RejectsOversizedEntryDecompressionBomb()
    {
        // Zeros compress to almost nothing and expand past the limit
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var e = zip.CreateEntry("raw/alertRules/bomb.json", CompressionLevel.SmallestSize);
            using var s = e.Open();
            var chunk = new byte[1024 * 1024];
            for (var i = 0; i < 6; i++) s.Write(chunk, 0, chunk.Length);
        }
        var ex = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray(), BackupService.Limits.Default with { EntryBytes = 5 * 1024 * 1024 }));
        Assert.Contains("exceeds maximum allowed uncompressed size", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task BackupRestore_RewritesWatchlistsAndHandlesPlaybookLookupExceptionGracefully()
    {
        var src = new InMemorySentinelClient("sub-old", "rg-old", "ws-old");
        src.Watchlists.Add(new WatchlistMetadataInfo
        {
            Alias = "Owners",
            DisplayName = "Owners for ws-old",
            Description = "Resource /subscriptions/sub-old/resourceGroups/rg-old/providers/Microsoft.OperationalInsights/workspaces/ws-old",
            ItemsSearchKey = "Key"
        });
        src.WatchlistItems["Owners"] = [new() { ["Key"] = "ws", ["ResourceId"] = src.Target.WorkspaceResourcePath }];
        src.AutomationRules.Add(new AutomationRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111",
            DisplayName = "RunPB",
            Order = 1,
            Actions = [new() { Order = 1, ActionType = "RunPlaybook", LogicAppResourceId = "/subscriptions/sub-old/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-old" }]
        });

        var (zip, _) = await BackupService.CreateAsync(src, "1.0.0");

        var dst = new ThrowingPlaybookSentinelClient("sub-new", "rg-new", "ws-new");
        var results = await BackupService.RestoreAsync(zip, dst, new RestoreOptions
        {
            Rewrites = [new("/subscriptions/sub-old/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-old", "/subscriptions/sub-new/resourceGroups/rg-pb/providers/Microsoft.Logic/workflows/pb-new")]
        });

        // Watchlist description and item received workspace resource path rewrite
        Assert.Single(dst.UpsertedWatchlists);
        Assert.Contains("/subscriptions/sub-new/resourceGroups/rg-new/providers/Microsoft.OperationalInsights/workspaces/ws-new", dst.UpsertedWatchlists[0].Description);
        Assert.Equal(dst.Target.WorkspaceResourcePath, dst.UpsertedWatchlists[0].Items[0]["ResourceId"]);

        // Rewritten playbook lookup threw 403/exception -> emitted Warning instead of crashing restore
        var warn = Assert.Single(results, r => r.ResourceType == "Playbook" && r.Action == "Warning");
        Assert.Contains("pb-new", warn.ResourceId);
        Assert.Contains("Could not verify playbook reachability", warn.Message);
    }

    [Fact]
    public async Task MultiWorkspaceOrchestrator_ValidatesBundleAndEnforcesDestructiveConfirmation()
    {
        var dir = Directory.CreateTempSubdirectory("drover-fleet-hard-").FullName;
        try
        {
            // 1. Invalid rule (queryFrequency > queryPeriod -> DR-AR-013) caught during live fleet apply (before any write)
            var badRulePath = Path.Combine(dir, "bad.yaml");
            File.WriteAllText(badRulePath, """
                id: 11111111-2222-3333-4444-555555555555
                name: Broken Rule
                severity: High
                kind: Scheduled
                queryFrequency: 2h
                queryPeriod: 1h
                query: "SecurityEvent | take 5"
                """);
            var manifest = new DroverManifest { Name = "fleet-val", AnalyticRules = [badRulePath] };
            var targets = new List<WorkspaceTargetConfig>
            {
                new() { Name = "canary", SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-same", Canary = true },
                new() { Name = "prod", SubscriptionId = "sub-2", ResourceGroupName = "rg-2", WorkspaceName = "ws-same" }
            };
            var clients = new Dictionary<string, InMemorySentinelClient>(StringComparer.OrdinalIgnoreCase);
            ISentinelClient Factory(SentinelWorkspaceTarget t) =>
                clients[$"{t.SubscriptionId}/{t.ResourceGroupName}/{t.WorkspaceName}"] = new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName);

            var orch = new MultiWorkspaceOrchestrator();
            var badOutcomes = await orch.ExecuteFleetAsync(manifest, dir, targets, Factory, planOnly: false, new DeployOptions());
            Assert.Equal(2, badOutcomes.Count);
            Assert.False(badOutcomes[0].Succeeded);
            Assert.Contains("Validation failed", badOutcomes[0].ErrorMessage);
            Assert.Contains("Aborted: canary", badOutcomes[1].ErrorMessage);
            Assert.Empty(clients["sub-1/rg-1/ws-same"].WriteCalls);

            // 2. Duplicate workspace names get disambiguated state paths
            var p1 = MultiWorkspaceOrchestrator.DeriveWorkspaceStatePath(Path.Combine(dir, "state.json"), targets[0], disambiguate: true);
            var p2 = MultiWorkspaceOrchestrator.DeriveWorkspaceStatePath(Path.Combine(dir, "state.json"), targets[1], disambiguate: true);
            Assert.NotEqual(p1, p2);

            // 3. Destructive kind-change (Scheduled -> NRT Replace) stops with ConfirmationRequired when RequireConfirmationForDestructive = true
            var goodRulePath = Path.Combine(dir, "good.yaml");
            File.WriteAllText(goodRulePath, """
                id: 22222222-2222-3333-4444-555555555555
                name: Kind Swap Rule
                severity: High
                kind: NRT
                query: "SecurityEvent | where EventID == 4625"
                """);
            var swapManifest = new DroverManifest { Name = "fleet-swap", AnalyticRules = [goodRulePath] };
            var liveClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            liveClient.AnalyticRules.Add(new AnalyticRuleDefinition
            {
                Id = "22222222-2222-3333-4444-555555555555",
                DisplayName = "Kind Swap Rule",
                Kind = "Scheduled",
                Severity = "High",
                Query = "SecurityEvent | where EventID == 4625"
            });

            var swapOutcomes = await orch.ExecuteFleetAsync(swapManifest, dir, [new() { Name = "ws-1", SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-1" }], _ => liveClient, planOnly: false, new DeployOptions { RequireConfirmationForDestructive = true });
            var single = Assert.Single(swapOutcomes);
            Assert.True(single.ConfirmationRequired);
            Assert.False(single.Succeeded);
            Assert.Empty(liveClient.WriteCalls);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void TemplateUpgrade_ParsesSemVerAndDetectsSubTechniqueChanges()
    {
        Assert.Equal(new Version(1, 2, 3, 0), TemplateUpgradeService.ParseVersion("1.2.3-preview.1"));
        Assert.Equal(new Version(2, 0, 1, 0), TemplateUpgradeService.ParseVersion("v2.0.1+build.42"));
        Assert.Equal(new Version(3, 0, 0, 0), TemplateUpgradeService.ParseVersion("3"));
        Assert.Equal(TemplateUpgradeService.ParseVersion("1.0"), TemplateUpgradeService.ParseVersion("1.0.0"));

        var live = new AnalyticRuleDefinition { Id = "r1", DisplayName = "R", Severity = "High", Query = "SecurityEvent", Tactics = ["Execution"], Techniques = ["T1059"], SubTechniques = ["T1059.001"] };
        var tpl = new AnalyticRuleDefinition { Id = "r1", DisplayName = "R", Severity = "High", Query = "SecurityEvent", Tactics = ["Execution"], Techniques = ["T1059"], SubTechniques = ["T1059.001", "T1059.003"] };
        var item = TemplateUpgradeService.Merge(live, tpl, "1.1.0", null);
        Assert.Contains("tactics/techniques", item.TemplateChanges);
    }

    [Fact]
    public async Task DoctorService_ChecksBothAlertAndIncidentTriggerNamesWhenPlaybookIsShared()
    {
        var pbId = "/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Logic/workflows/shared-pb";
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.AutomationRules.Add(new AutomationRuleDefinition
        {
            Id = "a1", DisplayName = "AlertRule", Order = 1, TriggersOn = "Alerts",
            Actions = [new() { Order = 1, ActionType = "RunPlaybook", LogicAppResourceId = pbId }]
        });
        client.AutomationRules.Add(new AutomationRuleDefinition
        {
            Id = "a2", DisplayName = "IncidentRule", Order = 2, TriggersOn = "Incidents",
            Actions = [new() { Order = 1, ActionType = "RunPlaybook", LogicAppResourceId = pbId }]
        });
        client.ArmResources[pbId] = JsonNode.Parse("""
            {
              "properties": {
                "state": "Enabled",
                "definition": {
                  "triggers": {
                    "Microsoft_Sentinel_alert": {
                      "inputs": { "host": { "connection": { "name": "azuresentinel" } } }
                    }
                  }
                }
              }
            }
            """)!.AsObject();
        client.ArmCollections["/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Authorization/roleAssignments"] =
        [
            JsonNode.Parse("""{"properties":{"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/f4c81013-99ee-4d62-a7ee-b3f1f648599a"}}""")!.AsObject()
        ];

        var findings = await DoctorService.CheckUnifiedAsync(client);
        Assert.Contains(findings, f => f.Code == "DR-DOC-012" && f.Message.Contains(DoctorService.IncidentTriggerName));
    }

    [Fact]
    public void ExchangeDomainLoader_RevokedFalseStaysBlockAndUrlFragmentsPreserved()
    {
        var csv = "domain,revoked,notes\nevil.example.com,false,active phish\nold.example.com,true,expired\n";
        var csvEntries = ExchangeDomainLoader.ParseContent(csv, "csv");
        Assert.Equal(2, csvEntries.Count);
        Assert.False(csvEntries.Single(e => e.Value == "evil.example.com").Remove);
        Assert.True(csvEntries.Single(e => e.Value == "old.example.com").Remove);

        var txt = "https://evil.example.com/login#section # active lure\n";
        var urlEntries = ExchangeDomainLoader.ParseContent(txt, "txt", options: new ExchangeDomainParseOptions { ListType = "Url" });
        var url = Assert.Single(urlEntries);
        Assert.Equal("https://evil.example.com/login#section", url.Value);
        Assert.Equal("active lure", url.Notes);
    }

    [Fact]
    public async Task ExchangeBlockService_RejectsProtectedDomainsAndPreservesUnprunedAndOtherListTypeState()
    {
        var client = new InMemoryExchangeOnlineClient("contoso-tenant");
        var protectedRes = await ExchangeBlockService.ApplyAsync(
            [new ExchangeBlockEntry { Value = "contoso.com", EntryType = "Domain", ListType = "Sender" }],
            client,
            new ExchangeSyncOptions { ProtectedDomains = new HashSet<string>(["contoso.com"], StringComparer.OrdinalIgnoreCase) });
        Assert.False(protectedRes.AllSucceeded);
        Assert.Empty(client.WriteCalls);

        var dir = Directory.CreateTempSubdirectory("drover-ex-state-").FullName;
        try
        {
            var statePath = Path.Combine(dir, "state.json");
            // Seed both Sender (2 domains) and Url (1 URL) in state and live Exchange
            await ExchangeBlockService.ApplyAsync(
                [
                    new ExchangeBlockEntry { Value = "a.example.com", EntryType = "Domain", ListType = "Sender" },
                    new ExchangeBlockEntry { Value = "b.example.com", EntryType = "Domain", ListType = "Sender" },
                    new ExchangeBlockEntry { Value = "https://bad.example.com/p", EntryType = "Url", ListType = "Url" }
                ],
                client,
                new ExchangeSyncOptions { StatePath = statePath });

            // Now apply ONLY a.example.com for Sender WITHOUT --prune:
            // - b.example.com was NOT unblocked, so it MUST stay tracked in state for future --prune
            // - Url entries MUST NOT be wiped when syncing Sender
            await ExchangeBlockService.ApplyAsync(
                [new ExchangeBlockEntry { Value = "a.example.com", EntryType = "Domain", ListType = "Sender" }],
                client,
                new ExchangeSyncOptions { StatePath = statePath, Prune = false, ListType = "Sender" });

            var saved = ReconciliationEngine.LoadState(statePath)!;
            Assert.Contains("b.example.com", saved.ExchangeBlockedEntries["Sender"]);
            Assert.Contains("https://bad.example.com/p", saved.ExchangeBlockedEntries["Url"]);

            // Subsequent run WITH --prune actually prunes b.example.com
            var pruneRes = await ExchangeBlockService.ApplyAsync(
                [new ExchangeBlockEntry { Value = "a.example.com", EntryType = "Domain", ListType = "Sender" }],
                client,
                new ExchangeSyncOptions { StatePath = statePath, Prune = true, ListType = "Sender" });
            Assert.Contains(pruneRes.Results, r => r.DisplayName == "b.example.com" && r.Action == "Unblocked");
            var afterPrune = ReconciliationEngine.LoadState(statePath)!;
            Assert.DoesNotContain("b.example.com", afterPrune.ExchangeBlockedEntries["Sender"]);
            Assert.Contains("https://bad.example.com/p", afterPrune.ExchangeBlockedEntries["Url"]);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task DriftService_AttributionHandlesDuplicateLeafRowsAndSafeMarkdownFences()
    {
        var ruleId = "11111111-2222-3333-4444-555555555555";
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = ruleId, DisplayName = "Fence Rule", Severity = "High", Kind = "Scheduled",
            Query = "SecurityEvent\n| where Message contains '```code```'"
        });
        client.QueryResponder = kql => kql.Contains("AzureActivity")
            ? new KqlQueryResult
            {
                Rows =
                [
                    new() { ["Leaf"] = ruleId, ["Caller"] = "alice@contoso.com", ["OperationNameValue"] = "MICROSOFT.SECURITYINSIGHTS/ALERTRULES/WRITE", ["TimeGenerated"] = "2026-12-01T00:00:00Z" },
                    new() { ["Leaf"] = ruleId.ToUpperInvariant(), ["Caller"] = "bob@contoso.com", ["OperationNameValue"] = "MICROSOFT.SECURITYINSIGHTS/ALERTRULES/WRITE", ["TimeGenerated"] = "2026-12-02T00:00:00Z" }
                ]
            }
            : new KqlQueryResult();

        var bundle = new DroverBundle
        {
            AnalyticRules =
            [
                new AnalyticRuleDefinition { Id = ruleId, DisplayName = "Fence Rule", Severity = "Medium", Kind = "Scheduled", Query = "SecurityEvent | take 1" }
            ]
        };

        var report = await DriftService.DetectAsync(bundle, client, new DriftOptions { Attribute = true });
        var item = Assert.Single(report.Items);
        Assert.Contains("bob@contoso.com", item.Detail);
        var md = DriftService.RenderMarkdown(report);
        Assert.Contains("````diff", md);
    }

    [Fact]
    public void OverlayService_NormalizesShorthandDurationsAndBacktestFiresHandlesShorthand()
    {
        var rule = new AnalyticRuleDefinition { Id = "r1", DisplayName = "R1", Severity = "Low", Kind = "Scheduled", Query = "SecurityEvent | take 5" };
        var ov = new RuleOverlayFile
        {
            Rules = { ["r1"] = new RuleOverlay { QueryFrequency = "15m", QueryPeriod = "2h", SuppressionDuration = "1d" } }
        };
        OverlayService.Apply([rule], ov);
        Assert.Equal("PT15M", rule.QueryFrequency);
        Assert.Equal("PT2H", rule.QueryPeriod);
        Assert.Equal("P1D", rule.SuppressionDuration);

        Assert.True(BacktestService.Fires(0, "lt", 1));
        Assert.True(BacktestService.Fires(5, "EQ", 5));
        Assert.True(BacktestService.Fires(4, "ne", 5));
        Assert.False(BacktestService.Fires(5, "ne", 5));
    }

    [Fact]
    public async Task SourceHealthService_HandlesCaseCollidingColumnsWithoutThrowing()
    {
        var now = DateTimeOffset.Parse("2026-12-20T12:00:00Z");
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.Tables.Add(new TableInfo { Name = "CustomApp_CL", Plan = "Analytics", RetentionInDays = 90, TotalRetentionInDays = 90, Columns = ["TimeGenerated", "User_s", "RawData"] });
        client.QueryResponder = kql =>
        {
            if (kql.Contains("Usage") && kql.Contains("Hours24"))
                return new KqlQueryResult { Rows = [new() { ["DataType"] = "CustomApp_CL", ["FirstSeen"] = "2026-12-19T00:00:00Z", ["LastSeen"] = "2026-12-20T11:30:00Z", ["Mb"] = "12", ["Hours24"] = "24" }] };
            if (kql.Contains("LagP95"))
                return new KqlQueryResult { Rows = [new() { ["Rows"] = "100", ["LagP50"] = "10", ["LagP95"] = "30", ["FutureRows"] = "0", ["LastRow"] = "2026-12-20T11:55:00Z", ["LastNonFutureRow"] = "2026-12-20T11:55:00Z" }] };
            if (kql.Contains("pack_all()"))
                return new KqlQueryResult
                {
                    Rows =
                    [
                        new() { ["_k"] = "User_s", ["Sampled"] = "100", ["NonEmpty"] = "40" },
                        new() { ["_k"] = "user_s", ["Sampled"] = "100", ["NonEmpty"] = "60" }
                    ]
                };
            return new KqlQueryResult();
        };

        var rep = await SourceHealthService.BuildAsync(client, new SourceHealthOptions { Tables = ["CustomApp_CL"] }, now);
        var src = Assert.Single(rep.Sources, s => s.Table == "CustomApp_CL");
        Assert.True(src.DeepChecked);
        Assert.Empty(src.EmptyColumns);
    }

    [Fact]
    public void BulkRuleEditor_NormalizesShorthandDurationsAndRejectsNonPipeQueryAppend()
    {
        var props = new JsonObject
        {
            ["query"] = "SecurityEvent | take 5",
            ["queryFrequency"] = "PT1H",
            ["queryPeriod"] = "PT1H",
            ["suppressionDuration"] = "PT5H"
        };
        var edit = new RuleEdit { QueryFrequency = "15m", QueryPeriod = "2h", SuppressionDuration = "1d", QueryAppend = "| where EventID == 4625" };
        var changed = edit.Apply(props, "Scheduled");
        Assert.Contains("queryFrequency", changed);
        Assert.Equal("PT15M", props["queryFrequency"]!.GetValue<string>());
        Assert.Equal("PT2H", props["queryPeriod"]!.GetValue<string>());
        Assert.Equal("P1D", props["suppressionDuration"]!.GetValue<string>());

        var badEdit = new RuleEdit { QueryAppend = "where EventID == 4625" };
        Assert.Throws<ArgumentException>(() => badEdit.Apply(props, "Scheduled"));
    }

    [Fact]
    public async Task AnalyticRuleOperations_DeleteBackupStripsEtagAndSourceMetadata()
    {
        var dir = Directory.CreateTempSubdirectory("drover-del-bk-").FullName;
        try
        {
            var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            var rule = new AnalyticRuleDefinition
            {
                Id = "33333333-4444-5555-6666-777777777777",
                DisplayName = "Delete Me",
                Severity = "High",
                Kind = "Scheduled",
                Query = "SecurityEvent | take 1",
                Etag = "\"stale-etag\"",
                SourcePath = "/tmp/original.yaml"
            };
            client.AnalyticRules.Add(rule);

            var res = await AnalyticRuleOperations.DeleteAsync(client, [rule], dryRun: false, backupDirectory: dir);
            Assert.Single(res);
            Assert.True(res[0].Succeeded);
            var backupFile = Assert.Single(Directory.GetFiles(dir, "*.yaml"));
            var yaml = File.ReadAllText(backupFile);
            Assert.DoesNotContain("stale-etag", yaml);
            Assert.DoesNotContain("/tmp/original.yaml", yaml);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task LintersAndContentHub_HandleEscapedQuotesCaseInsensitiveKindAndTemplateOrdering()
    {
        // Escaped quote inside ASIM parameter default value must not split on inner comma
        var parms = AsimLinter.ParseFunctionParameters(@"a:string='x\',y', b:bool=false");
        Assert.Equal(2, parms.Count);
        Assert.Equal("a", parms[0].Name);
        Assert.Equal("b", parms[1].Name);

        // Lowercase kind still triggers DefenderReadinessChecker DR-DEF-003
        var defReport = DefenderReadinessChecker.Check(
            [new AnalyticRuleDefinition { Id = "r1", DisplayName = "LowerKind", Kind = "scheduled", Enabled = true, IncidentConfiguration = new() { CreateIncident = false } }],
            []);
        Assert.Contains(defReport.Issues, i => i.Code == "DR-DEF-003");

        // ContentHub DetectTemplateDriftAsync picks highest version and ignores catalog versions older than deployed
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.Templates.Add(new ContentTemplateInfo { ContentId = "tpl-a", ContentKind = "AnalyticsRule", Version = "1.0.0" });
        client.Templates.Add(new ContentTemplateInfo { ContentId = "tpl-a", ContentKind = "AnalyticsRule", Version = "2.1.0" });
        client.Templates.Add(new ContentTemplateInfo { ContentId = "tpl-b", ContentKind = "AnalyticsRule", Version = "1.0.0" });
        var rules = new List<AnalyticRuleDefinition>
        {
            new() { Id = "r-a", DisplayName = "Rule A", AlertRuleTemplateName = "tpl-a", TemplateVersion = "1.5.0" },
            new() { Id = "r-b", DisplayName = "Rule B", AlertRuleTemplateName = "tpl-b", TemplateVersion = "2.0.0" }
        };
        var drift = await new ContentHubService(client).DetectTemplateDriftAsync(rules);
        var single = Assert.Single(drift);
        Assert.Equal("Rule A", single.DisplayName);
        Assert.Contains("2.1.0", single.Reason);
    }

    [Fact]
    public void BlobStore_BlocksSiblingPrefixPathTraversalAndNonHttpsUrls()
    {
        var baseDir = Directory.CreateTempSubdirectory("drover-blob-sec-").FullName;
        try
        {
            var storeRoot = Path.Combine(baseDir, "backups");
            Directory.CreateDirectory(storeRoot);
            var store = new LocalDirectoryBlobStore(storeRoot);

            // Classic sibling-prefix bypass: ../backups-evil/pwn.zip starts with ".../backups" if trailing separator is omitted!
            Assert.Throws<ArgumentException>(() => store.Describe("../backups-evil/pwn.zip"));
            Assert.Throws<ArgumentException>(() => store.Describe("..\\backups-evil\\pwn.zip"));
            Assert.Throws<ArgumentException>(() => store.Describe("/etc/passwd"));
            Assert.StartsWith(storeRoot + Path.DirectorySeparatorChar, store.Describe("sub/rg/ws/snap.zip"));

            // ParseBlobUrl & BuildContainerUri reject http:// and query strings (SAS tokens)
            Assert.Throws<ArgumentException>(() => AzureBlobStore.ParseBlobUrl("http://acct.blob.core.windows.net/c/b.zip"));
            Assert.Throws<ArgumentException>(() => AzureBlobStore.BuildContainerUri("https://acct.blob.core.windows.net/?sig=sas", "backups"));
        }
        finally { Directory.Delete(baseDir, true); }
    }

    [Fact]
    public async Task TaxiiClient_RejectsRemoteHttpAndDoesNotLeakSecretOnMalformedAuthHeader()
    {
        using var taxii = new TaxiiClient();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "http://taxii.example.org/collections/1" }, new ThreatIntelParseOptions()));

        var envName = "DROVER_TEST_BAD_TAXII_KEY_" + Guid.NewGuid().ToString("N")[..8];
        var fakeSecret = "Bad Scheme\r\nInjectedSecretValue12345";
        Environment.SetEnvironmentVariable(envName, fakeSecret);
        try
        {
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example.org/collections/1", ApiKeyEnv = envName }, new ThreatIntelParseOptions()));
            Assert.Contains(envName, ex.Message);
            Assert.DoesNotContain("InjectedSecretValue12345", ex.Message);
        }
        finally { Environment.SetEnvironmentVariable(envName, null); }
    }

    [Fact]
    public void AzureDevOpsReporter_UsesFourBacktickFenceWhenDiffContainsTripleBackticks()
    {
        var plan = new DeploymentPlan
        {
            WorkspaceName = "ws-ado",
            Items =
            [
                new PlanItem("AnalyticRule", "r1", "Fence Rule", PlanOperation.Update, "Changed: query", null,
                    [new FieldDiff("query", "a", "b", "- old\n+ print '```'")])
            ]
        };
        var md = AzureDevOpsReporter.RenderPlanMarkdown(plan);
        Assert.Contains("````diff", md);
    }

    [Fact]
    public void ContentLoaders_PreservesJsonBoolDefaultsBlockChompingInvalidKindAndObjectWorkbook()
    {
        // 1. Omitted enabled / createIncident in ARM JSON must default to true (not false!)
        var jsonRule = """
            {
              "kind": "Scheduled",
              "name": "11111111-2222-3333-4444-555555555555",
              "properties": {
                "displayName": "Default Bool JSON Rule",
                "severity": "High",
                "query": "SigninLogs | take 1",
                "incidentConfiguration": {}
              }
            }
            """;
        var parsed = Assert.Single(ContentLoaders.ParseAnalyticRuleJson(jsonRule));
        Assert.True(parsed.Enabled);
        Assert.True(parsed.IncidentConfiguration.CreateIncident);

        // 2. Direct YAML fast-path block scalar chomping + invalid kind/op preservation + week/second durations
        var yaml = """
            displayName: Chomp Test
            kind: AlertRuleTemplate
            severity: High
            queryFrequency: 30s
            queryPeriod: 1w
            triggerOperator: InvalidOp
            query: |
              SecurityEvent
              | take 5


            description: |-
              Trimmed description


            """;
        var rule = ContentLoaders.ParseAnalyticRuleYaml(yaml);
        Assert.Equal("AlertRuleTemplate", rule.Kind);
        Assert.Equal("InvalidOp", rule.TriggerOperator);
        Assert.Equal("PT30S", rule.QueryFrequency);
        Assert.Equal("P7D", rule.QueryPeriod);
        Assert.Equal("SecurityEvent\n| take 5\n", rule.Query);
        Assert.Equal("Trimmed description", rule.Description);

        // 3. Workbook JSON with embedded serializedData object
        var dir = Directory.CreateTempSubdirectory("drover-wb-obj-").FullName;
        try
        {
            var wbPath = Path.Combine(dir, "wb.json");
            File.WriteAllText(wbPath, """
                {
                  "name": "wb-obj-1",
                  "properties": {
                    "displayName": "Object Workbook",
                    "serializedData": { "version": "Notebook/1.0", "items": [] }
                  }
                }
                """);
            var wb = ContentLoaders.LoadWorkbook(wbPath);
            Assert.Equal("Object Workbook", wb.DisplayName);
            Assert.Contains("Notebook/1.0", wb.SerializedData);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ThreatIntelParser_HandlesWideCsvHeadersAndRevokedColumn()
    {
        // Wide CSV with 200 columns must not stack-overflow stackalloc
        var extraHeaders = string.Join(',', Enumerable.Range(0, 200).Select(i => $"col{i}"));
        var extraVals = string.Join(',', Enumerable.Repeat("", 200));
        var csv = $"indicator,revoked,{extraHeaders}\n198.51.100.42,true,{extraVals}\n203.0.113.10,false,{extraVals}\n";
        var parser = new ThreatIntelParser();
        var inds = parser.ParseContent(csv, "csv");
        Assert.Equal(2, inds.Count);
        Assert.True(inds.Single(i => i.RawValue == "198.51.100.42").Revoked);
        Assert.False(inds.Single(i => i.RawValue == "203.0.113.10").Revoked);
    }

    [Fact]
    public void TableMigrationKustoAndCoverage_HandleCascadingRenamesDeepParensAndSubTechniques()
    {
        // Single-pass column rename does not cascade ColA -> ColB -> ColC and handles $1 literally
        var mig = new TableMigration
        {
            From = "OldTable",
            To = "NewTable",
            Rewrite = "rename",
            Columns = new(StringComparer.OrdinalIgnoreCase) { ["ColA"] = "ColB", ["ColB"] = "ColC_$1" }
        };
        var rewritten = TableMigrationService.ProposeRewrite("OldTable | project ColA, ColB", mig);
        Assert.Equal("NewTable | project ColB, ColC_$1", rewritten);

        // Deeply nested parentheses in KQL do not stack-overflow fast verifier
        var deep = "SecurityEvent | where " + new string('(', 90) + "EventID == 4625" + new string(')', 90);
        var rep = new ValidationReport();
        KustoSchemaValidator.ValidateKql(deep, "AnalyticRule", "Deep", null, rep);
        Assert.True(rep.IsValid);

        // SubTechnique-only rule is not counted as unmapped
        var covMd = Drover.Core.Reporting.CoverageReporter.RenderMarkdown(
            [new AnalyticRuleDefinition { DisplayName = "SubTech Only", Enabled = true, SubTechniques = ["T1059.001"] }],
            "test");
        Assert.Contains("0 enabled rule(s) have no MITRE mapping", covMd);
    }

    [Fact]
    public async Task BundleOrchestrator_ExportHandlesShortIdsGlobSkipsGitAndDuplicateStateEntries()
    {
        var dir = Directory.CreateTempSubdirectory("drover-bundle-hard-").FullName;
        try
        {
            // 1. Export workspace with short / non-GUID IDs
            var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            await client.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition { Id = "r1", DisplayName = "Short Rule", Severity = "High", Query = "SigninLogs | take 1" });
            await client.UpsertAutomationRuleAsync(new AutomationRuleDefinition { Id = "a/2", DisplayName = "Short Auto", Order = 1, Actions = [new() { Order = 1, ActionType = "ModifyProperties", Severity = "High" }] });
            await client.UpsertWorkbookAsync(new WorkbookDefinition { Id = "wb3", DisplayName = "Short WB", SerializedData = "{\"version\":\"Notebook/1.0\"}" });

            var exportDir = Path.Combine(dir, "export");
            var orchestrator = new BundleOrchestrator();
            var manifestPath = await orchestrator.ExportWorkspaceBundleAsync(client, exportDir);
            Assert.True(File.Exists(manifestPath));
            Assert.Single(Directory.GetFiles(Path.Combine(exportDir, "analytic-rules"), "short-rule-*.yaml"));
            Assert.Single(Directory.GetFiles(Path.Combine(exportDir, "automation-rules"), "short-auto-*.yaml"));
            Assert.Single(Directory.GetFiles(Path.Combine(exportDir, "workbooks"), "short-wb-*.json"));

            // 2. Glob skips .git directory
            var gitDir = Path.Combine(dir, "repo", ".git", "hooks");
            var rulesDir = Path.Combine(dir, "repo", "rules");
            Directory.CreateDirectory(gitDir);
            Directory.CreateDirectory(rulesDir);
            await File.WriteAllTextAsync(Path.Combine(gitDir, "secret.yaml"), "displayName: Ignored");
            await File.WriteAllTextAsync(Path.Combine(rulesDir, "real.yaml"), "displayName: Real");
            var matched = BundleOrchestrator.ResolveFiles(Path.Combine(dir, "repo"), "**/*.yaml");
            Assert.Single(matched);
            Assert.EndsWith("real.yaml", matched[0]);

            // 3. Duplicate tracked entries in previous state manifest do not crash deploy or duplicate orphan deletes
            var statePath = Path.Combine(dir, ".drover-state.json");
            var orphanId = Guid.NewGuid().ToString();
            var dupState = new DroverStateManifest
            {
                WorkspaceKey = ReconciliationEngine.BuildWorkspaceKey(client.Target),
                Resources =
                [
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = "r1", DisplayName = "Short Rule" },
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = "r1", DisplayName = "Short Rule Dup" },
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = orphanId, DisplayName = "Orphan Rule" },
                    new TrackedResourceEntry { ResourceType = "AnalyticRule", ResourceId = orphanId, DisplayName = "Orphan Rule Dup" }
                ]
            };
            await File.WriteAllTextAsync(statePath, JsonSerializer.Serialize(dupState));
            var bundle = new DroverBundle { AnalyticRules = [new AnalyticRuleDefinition { Id = "r1", DisplayName = "Short Rule", Severity = "High", Query = "SigninLogs | take 1" }] };
            var plan = await orchestrator.BuildPlanAsync(bundle, client, dupState, includeOrphans: true);
            Assert.Single(plan.Items, i => i.Operation == PlanOperation.Delete && i.ResourceId == orphanId);
            var summary = await orchestrator.DeployBundleAsync(bundle, client, new DeployOptions { StatePath = statePath, Force = true });
            Assert.Equal(0, summary.FailedCount);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task SyncRevocations_LeavesAFeedAloneWhenItCannotBeRead()
    {
        var dir = Directory.CreateTempSubdirectory("drover-feeds-").FullName;
        try
        {
            string Manifest(string threatIntel) { var f = Path.Combine(dir, "drover.yaml"); File.WriteAllText(f, $"version: 1\nname: b\n{threatIntel}"); return f; }
            const string FileFeed = "threatIntel:\n  - path: feed.txt\n    feedName: Partner feed\n";
            var orchestrator = new BundleOrchestrator();
            var client = new InMemorySentinelClient("sub", "rg", "ws");
            var options = new DeployOptions { StatePath = Path.Combine(dir, "state.json"), SyncThreatIntelRevocations = true };
            int Tracked() => ReconciliationEngine.LoadState(options.StatePath!).ThreatIntelFeeds["Partner feed"].Count;

            File.WriteAllText(Path.Combine(dir, "feed.txt"), "evil.example\nbad.example\n");
            await orchestrator.DeployBundleAsync(orchestrator.LoadBundleFromManifest(Manifest(FileFeed)), client, options);
            Assert.Equal(2, Tracked());

            // The file is missing, then the TAXII server is unreachable: neither says the indicators are gone
            File.Delete(Path.Combine(dir, "feed.txt"));
            foreach (var source in new[] { FileFeed, "threatIntel:\n  - type: Taxii\n    collectionUrl: https://127.0.0.1:1/collections/x\n    feedName: Partner feed\n" })
            {
                var bundle = orchestrator.LoadBundleFromManifest(Manifest(source));
                Assert.Contains("Partner feed", bundle.UnavailableThreatFeeds);
                Assert.NotEmpty(bundle.LoadWarnings);
                await orchestrator.DeployBundleAsync(bundle, client, options);
                Assert.Equal(["ThreatIntel:2"], client.WriteCalls); // only the first upload
                Assert.Equal(2, Tracked());
            }

            // A feed's own STIX ID is remembered, because a revocation has to reuse it
            var state = ReconciliationEngine.LoadState(options.StatePath!);
            Assert.Empty(state.ThreatIntelIds);
            state.ThreatIntelIds[state.ThreatIntelFeeds["Partner feed"][0]] = "indicator--aaaaaaaa-1111-4111-8111-111111111111";
            Assert.Contains(BundleOrchestrator.BuildFeedRevocations([], state), i => i.ResolveStixId() == "indicator--aaaaaaaa-1111-4111-8111-111111111111");
            var stix = new DroverBundle { Name = "b", ThreatIntelIndicators = [new() { Id = "indicator--bbbbbbbb-1111-4111-8111-111111111111", Pattern = "[ipv4-addr:value = '203.0.113.9']", FeedName = "Stix feed" }] };
            var other = new DeployOptions { StatePath = Path.Combine(dir, "other.json") };
            var client2 = new InMemorySentinelClient("sub", "rg", "ws");
            await orchestrator.DeployBundleAsync(stix, client2, other);
            Assert.Equal("indicator--bbbbbbbb-1111-4111-8111-111111111111", Assert.Single(ReconciliationEngine.LoadState(other.StatePath!).ThreatIntelIds).Value);

            await orchestrator.DeployBundleAsync(orchestrator.LoadBundleFromManifest(Manifest("")), client, options);
            Assert.Equal(["ThreatIntel:2", "ThreatIntel:2"], client.WriteCalls); // two revocations
            Assert.Equal(0, Tracked());
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Prune_RefusesAnotherWorkspacesStateAndKeepsOldCopiesWhenReplacementsFail()
    {
        static AnalyticRuleDefinition NewRule(string id, string name) => new() { Id = id, DisplayName = name, Severity = "High", Query = "SecurityEvent | take 1" };
        var orchestrator = new BundleOrchestrator();
        var client = new InMemorySentinelClient("sub", "rg", "ws");
        var (oldId, newId) = (Guid.NewGuid().ToString(), Guid.NewGuid().ToString());
        client.AnalyticRules.Add(NewRule(oldId, "Old name"));
        var bundle = new DroverBundle { Name = "b", AnalyticRules = [NewRule(newId, "New name")] };
        var statePath = Path.Combine(Directory.CreateTempSubdirectory("drover-prune-").FullName, "state.json");
        try
        {
            DroverStateManifest State(string key) => new() { WorkspaceKey = key, Resources = [new() { ResourceType = "AnalyticRule", ResourceId = oldId, DisplayName = "Old name" }] };
            var options = new DeployOptions { StatePath = statePath, Prune = true };

            ReconciliationEngine.SaveState(statePath, State("other/rg/ws"));
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => orchestrator.DeployBundleAsync(bundle, client, options));
            Assert.Contains("other/rg/ws", ex.Message);
            await Assert.ThrowsAsync<InvalidOperationException>(() => orchestrator.BuildPlanAsync(bundle, client, State("other/rg/ws"), includeOrphans: true));
            Assert.Equal("Old name", Assert.Single(client.AnalyticRules).DisplayName);

            ReconciliationEngine.SaveState(statePath, State(ReconciliationEngine.BuildWorkspaceKey(client.Target)));
            client.FailOnDisplayNames.Add("New name");
            var failed = await orchestrator.DeployBundleAsync(bundle, client, options);
            Assert.StartsWith("Kept, because another AnalyticRule", failed.Results.Single(r => r.ResourceId == oldId).Message);
            Assert.Equal("Old name", Assert.Single(client.AnalyticRules).DisplayName);

            client.FailOnDisplayNames.Clear();
            Assert.Equal(0, (await orchestrator.DeployBundleAsync(bundle, client, options)).FailedCount);
            Assert.Equal("New name", Assert.Single(client.AnalyticRules).DisplayName);
        }
        finally { Directory.Delete(Path.GetDirectoryName(statePath)!, true); }
    }

    [Fact]
    public async Task SentinelRestClient_HandlesObjectWorkbooksCaseCollidingWatchlistItemsAndCyclicNextLinks()
    {
        var seenUrls = new List<string>();
        var pageHits = 0;
        var handler = new StubHttpHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            seenUrls.Add($"{req.Method} {url}");
            if (req.Method == HttpMethod.Get && url.Contains("/alertRules?", StringComparison.Ordinal))
            {
                pageHits++;
                var body = JsonSerializer.Serialize(new { value = Array.Empty<object>(), nextLink = url });
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            }
            if (req.Method == HttpMethod.Get && url.Contains("/workbooks?", StringComparison.Ordinal))
            {
                const string wbJson = """
                    {"value":[{"name":"wb-1","location":"australiaeast","tags":{"env":"prod","tier":1},"properties":{"displayName":"Obj WB","serializedData":{"version":"Notebook/1.0","items":[]}}}]}
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(wbJson, Encoding.UTF8, "application/json") };
            }
            if (req.Method == HttpMethod.Get && url.Contains("/watchlistItems?", StringComparison.Ordinal))
            {
                const string wlJson = """
                    {"value":[{"name":"item-1","properties":{"itemsKeyValue":{"Host":"srv01","host":"srv01-dup","Port":443}}}]}
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(wlJson, Encoding.UTF8, "application/json") };
            }
            if (req.Method == HttpMethod.Get && url.Contains("/automationRules?", StringComparison.Ordinal))
            {
                const string autoJson = """
                    {"value":[{"name":"11111111-1111-1111-1111-111111111111","properties":{"displayName":"Auto 1","order":1,"triggeringLogic":{"isEnabled":true,"expirationTimeUtc":"2027-01-15T12:00:00Z"},"actions":[]}}]}
                    """;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(autoJson, Encoding.UTF8, "application/json") };
            }
            if (req.Method == HttpMethod.Get)
                return new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget { SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-1" };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("fake-token"), http, maxRetries: 0);

        // Escapes special characters in IDs on DELETE
        await client.DeleteAnalyticRuleAsync("rule id#1");
        await client.DeleteAutomationRuleAsync("auto id#2");
        await client.DeleteWorkbookAsync("wb id#3");
        Assert.Contains(seenUrls, u => u.StartsWith("DELETE ", StringComparison.Ordinal) && u.Contains("alertRules/rule%20id%231?", StringComparison.Ordinal));
        Assert.Contains(seenUrls, u => u.StartsWith("DELETE ", StringComparison.Ordinal) && u.Contains("automationRules/auto%20id%232?", StringComparison.Ordinal));
        Assert.Contains(seenUrls, u => u.StartsWith("DELETE ", StringComparison.Ordinal) && u.Contains("workbooks/wb%20id%233?", StringComparison.Ordinal));

        // Object serializedData & non-string tag values in ListWorkbooksAsync
        var wbs = await client.ListWorkbooksAsync();
        var wb = Assert.Single(wbs);
        Assert.Contains("Notebook/1.0", wb.SerializedData);
        Assert.Equal("1", wb.Tags["tier"]);

        // Case-colliding keys in watchlistItems do not crash ToDictionary
        var wlItems = await client.ListWatchlistItemsAsync("hosts");
        var wlRow = Assert.Single(wlItems);
        Assert.Equal("443", wlRow["Port"]?.ToString());

        // Automation rule invariant expiration timestamp parsing
        var autos = await client.ListAutomationRulesAsync();
        var auto = Assert.Single(autos);
        Assert.Equal(new DateTimeOffset(2027, 1, 15, 12, 0, 0, TimeSpan.Zero), auto.ExpirationTimeUtc);

        // A nextLink that goes back to a page already read ends in an error, not in part of the list
        Assert.Contains("already read", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListAnalyticRulesAsync())).Message);
        Assert.Equal(1, pageHits);
    }

    [Fact]
    public void SentinelPayloadBuilder_SerializeWatchlistCsvUsesInvariantCultureForSmallAndParallelPaths()
    {
        var prevCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");
            var ts = new DateTimeOffset(2026, 6, 15, 8, 30, 0, TimeSpan.Zero);

            // Small path (< 512 rows)
            var small = new WatchlistDefinition
            {
                Alias = "scores",
                ItemsSearchKey = "Host",
                Items = [new Dictionary<string, object?> { ["Host"] = "srv01", ["Score"] = 3.14, ["Seen"] = ts }]
            };
            var smallCsv = SentinelPayloadBuilder.SerializeWatchlistToCsv(small);
            Assert.Contains("srv01,3.14,2026-06-15T08:30:00.0000000Z", smallCsv);

            // Parallel path (>= 512 rows)
            var big = new WatchlistDefinition
            {
                Alias = "scores_big",
                ItemsSearchKey = "Host",
                Items = Enumerable.Range(0, 600).Select(i => new Dictionary<string, object?>
                {
                    ["Host"] = $"srv{i:D3}",
                    ["Score"] = 12.5,
                    ["Seen"] = ts
                }).ToList()
            };
            var bigCsv = SentinelPayloadBuilder.SerializeWatchlistToCsv(big);
            Assert.Contains("srv000,12.5,2026-06-15T08:30:00.0000000Z", bigCsv);
            Assert.Contains("srv599,12.5,2026-06-15T08:30:00.0000000Z", bigCsv);
        }
        finally { CultureInfo.CurrentCulture = prevCulture; }
    }

    [Fact]
    public async Task ExchangeOnlineRestClient_BreaksCyclicPaginationRejectsHeaderInjectionAndFormatsErrors()
    {
        var getHits = 0;
        var cyclic = true;
        var nextUrl = "https://outlook.office365.com/adminapi/beta/contoso.onmicrosoft.com/InvokeCommand?$skiptoken=loop";
        var handler = new StubHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Get) getHits++;
            var payload = req.Method == HttpMethod.Post
                ? $"{{\"value\":[{{\"Identity\":\"1\",\"Value\":\"evil.example\",\"ListType\":\"Sender\",\"SysManaged\":\"true\",\"ExpirationDate\":\"2027-01-01T00:00:00Z\"}}]{(cyclic ? $",\"@odata.nextLink\":\"{nextUrl}\"" : "")}}}"
                : $"{{\"value\":[],\"@odata.nextLink\":\"{nextUrl}\"}}";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(payload, Encoding.UTF8, "application/json") };
        });

        using var http = new HttpClient(handler);
        var target = new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com", Organization = "contoso.onmicrosoft.com" };
        using var client = new ExchangeOnlineRestClient(target, new StaticAccessTokenProvider("fake-token"), http, new SentinelClientOptions { MaxRetries = 0 });

        Assert.Contains("already read", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListBlockedSendersAsync("Sender"))).Message);
        Assert.Equal(1, getHits); // stopped at the first cyclic @odata.nextLink
        cyclic = false;
        Assert.True(Assert.Single(await client.ListBlockedSendersAsync("Sender")).SysManaged);

        // Rejects CR/LF in Organization header
        var badTarget = new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com", Organization = "contoso.com\r\nX-Injected: yes" };
        using var badClient = new ExchangeOnlineRestClient(badTarget, new StaticAccessTokenProvider("fake-token"), http, new SentinelClientOptions { MaxRetries = 0 });
        await Assert.ThrowsAsync<InvalidOperationException>(() => badClient.ListBlockedSendersAsync("Sender"));

        // ExchangeApiException extracts JSON OData error and caps long raw bodies
        var jsonEx = new ExchangeApiException(HttpStatusCode.BadRequest, "https://outlook.office365.com/x", """{"error":{"code":"InvalidEntry","message":"Bad sender value"}}""");
        Assert.Contains("[InvalidEntry] Bad sender value", jsonEx.Message);
        var longEx = new ExchangeApiException(HttpStatusCode.InternalServerError, "https://outlook.office365.com/x", new string('A', 2000));
        Assert.True(longEx.Message.Length < 1000);
    }

    [Fact]
    public void ReconciliationEngineAndYaml_AtomicSaveClearCorruptJsonErrorsAndCaseCollidingYaml()
    {
        var dir = Directory.CreateTempSubdirectory("drover-recon-hard-").FullName;
        try
        {
            var statePath = Path.Combine(dir, ".drover-state.json");
            var state = new DroverStateManifest { WorkspaceKey = "sub/rg/ws", Resources = [new() { ResourceType = "AnalyticRule", ResourceId = "r1", DisplayName = "R1" }] };
            ReconciliationEngine.SaveState(statePath, state);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
            Assert.Single(ReconciliationEngine.LoadState(statePath).Resources);

            // Corrupt JSON reports file path clearly
            var badStatePath = Path.Combine(dir, "bad-state.json");
            File.WriteAllText(badStatePath, "{ not json");
            var stateEx = Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadState(badStatePath));
            Assert.Contains("bad-state.json", stateEx.Message);

            var badPlanPath = Path.Combine(dir, "bad-plan.json");
            File.WriteAllText(badPlanPath, "{ not json");
            var planEx = Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadAndVerifySignedPlan(badPlanPath));
            Assert.Contains("bad-plan.json", planEx.Message);

            // Case-colliding YAML keys do not throw ArgumentException in NormalizeYamlObject
            var parsed = ContentLoaders.ParseAnalyticRuleYaml("Name: First\nname: Second\nseverity: High\nquery: SigninLogs | take 1\n");
            Assert.Equal("Second", parsed.DisplayName);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ConvertersAndValidators_GuardDeepNestingInvalidCidrDurationOverflowAndMacStix()
    {
        // 1. Sigma deep nesting and missing 'of' target throw InvalidOperationException (never StackOverflowException)
        var deepSigma = new string('(', 80) + "sel" + new string(')', 80);
        Assert.Throws<InvalidOperationException>(() =>
            Drover.Core.Converters.Sigma.SigmaConditionCompiler.Compile(deepSigma, new Dictionary<string, string> { ["sel"] = "EventID == 1" }));
        Assert.Throws<InvalidOperationException>(() =>
            Drover.Core.Converters.Sigma.SigmaConditionCompiler.Compile("1 of", new Dictionary<string, string> { ["sel"] = "EventID == 1" }));

        // 2. YARA deep nesting throws InvalidOperationException
        var deepYara = "rule Deep_Yara { strings: $a = \"abc\" condition: " + new string('(', 80) + "$a" + new string(')', 80) + " }";
        Assert.Throws<InvalidOperationException>(() => new Drover.Core.Converters.Yara.YaraToSentinelConverter().ConvertSource(deepYara));

        // 3. Sigma invalid |cidr warns, shorthand options normalize, and culture-invariant floats
        var sigmaYaml = """
            title: Bad CIDR Rule
            logsource:
              category: firewall
            detection:
              sel:
                src_ip|cidr: '999.0.0.1/24'
              condition: sel
            """;
        var rule = Assert.Single(new Drover.Core.Converters.Sigma.SigmaToSentinelConverter().ConvertYaml(
            sigmaYaml, new Drover.Core.Converters.Sigma.SigmaConversionOptions { QueryFrequency = "15m", QueryPeriod = "1h" }));
        Assert.Equal("PT15M", rule.QueryFrequency);
        Assert.Equal("PT1H", rule.QueryPeriod);
        Assert.Contains(rule.Warnings, w => w.Contains("|cidr", StringComparison.OrdinalIgnoreCase));

        // 4. ContentValidator.TryParseIsoDuration does not throw on TimeSpan overflow
        Assert.False(ContentValidator.TryParseIsoDuration("P99999999D", out _));

        // 5. STIX 2.1 mac-addr:value validation
        Assert.True(StixPatternValidator.Validate("[mac-addr:value = '00:11:22:33:44:55']").IsValid);
        var badMac = StixPatternValidator.Validate("[mac-addr:value = '00-11-22-33-44-55']");
        Assert.False(badMac.IsValid);
        Assert.False(badMac.IsSyntaxError);
    }

    [Fact]
    public void PipelinesAndExtensionTemplatesEnforceTokenSafetyAndCloudAndDestructiveGuards()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var deployYml = File.ReadAllText(Path.Combine(repoRoot, "azure-pipelines", "templates", "drover-deploy.yml"));
        var planYml = File.ReadAllText(Path.Combine(repoRoot, "azure-pipelines", "templates", "drover-validate-plan.yml"));
        var scriptYml = File.ReadAllText(Path.Combine(repoRoot, "azure-pipelines", "templates", "drover-script.yml"));

        foreach (var yml in new[] { deployYml, planYml, scriptYml })
        {
            Assert.DoesNotContain("get-access-token", yml, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("issecret=true", yml, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("setsecret", yml, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Contains("$supportsSkipExisting", deployYml);
        Assert.Contains("$supportsConfirmYes", deployYml);
        Assert.Contains("DROVER_CLOUD", deployYml);
        Assert.Contains("$supportsSkipExisting", planYml);
        Assert.Contains("DROVER_CLOUD", planYml);

        foreach (var tplName in new[] { "drover-backup.yml", "drover-drift.yml", "drover-source-health.yml", "drover-threat-intel.yml", "drover-watchlists.yml" })
        {
            var tpl = File.ReadAllText(Path.Combine(repoRoot, "azure-pipelines", "templates", tplName));
            Assert.Contains("DROVER_CLOUD", tpl);
            Assert.DoesNotContain("get-access-token", tpl, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("issecret=true", tpl, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("setsecret", tpl, StringComparison.OrdinalIgnoreCase);
        }

        var taskJsonPath = Path.Combine(repoRoot, "azure-devops-extension", "tasks", "DroverSentinelV1", "task.json");
        using var taskDoc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(taskJsonPath));
        var inputNames = taskDoc.RootElement.GetProperty("inputs").EnumerateArray().Select(i => i.GetProperty("name").GetString()).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("confirmDestructive", inputNames);
        Assert.Contains("cloud", inputNames);
        Assert.Contains("postPrComment", inputNames);

        var indexJs = File.ReadAllText(Path.Combine(repoRoot, "azure-devops-extension", "tasks", "DroverSentinelV1", "index.js"));
        Assert.Contains("resolveCloudEndpoints", indexJs);
        Assert.Contains("assertSecureTokenUrl", indexJs);
        Assert.Contains("AbortSignal.timeout", indexJs);
        Assert.Contains("--pr-comment", indexJs);
        Assert.Contains("login.microsoftonline.us", indexJs);
        Assert.Contains("login.chinacloudapi.cn", indexJs);
        Assert.Contains("status === 6", indexJs);
        // import-watchlists forwards --yes when confirmDestructive is enabled
        var wlIdx = indexJs.IndexOf("case 'import-watchlists':", StringComparison.Ordinal);
        Assert.True(wlIdx > 0);
        var wlEnd = indexJs.IndexOf("break;", wlIdx, StringComparison.Ordinal);
        Assert.Contains("if (confirmDestructive) cliArgs.push('--yes');", indexJs[wlIdx..wlEnd]);

        var runPs1 = File.ReadAllText(Path.Combine(repoRoot, "azure-devops-extension", "tasks", "DroverSentinelV1", "run.ps1"));
        Assert.Contains("HasDestructiveChanges", runPs1);
        Assert.Contains("exit 6", runPs1);
    }

    [Fact]
    public async Task BlobTaxiiAdoLockAndDoctor_GuardPaginationCyclesHttpsTraversalAndCorruptInputs()
    {
        // 1. AzureBlobStore rejects blob traversal/query names and breaks on cyclic NextMarker
        var listCalls = 0;
        using var blobHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            listCalls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    "<EnumerationResults><Blobs><Blob><Name>snap.zip</Name><Properties><Content-Length>12</Content-Length><Last-Modified>Sat, 27 Dec 2026 00:00:00 GMT</Last-Modified></Properties></Blob></Blobs><NextMarker>loop-marker</NextMarker></EnumerationResults>",
                    Encoding.UTF8, "application/xml")
            };
        }));
        using var blobStore = new AzureBlobStore(new Uri("https://stacct123.blob.core.windows.net/backups"), new StaticAccessTokenProvider("tok"), blobHttp);
        await Assert.ThrowsAsync<ArgumentException>(() => blobStore.DownloadAsync("../secret.zip"));
        await Assert.ThrowsAsync<ArgumentException>(() => blobStore.DownloadAsync("snap.zip?sig=evil"));
        var blobs = await blobStore.ListAsync("");
        Assert.Equal(2, listCalls); // First page records "loop-marker", second page repeats "loop-marker" and breaks
        Assert.Equal(2, blobs.Count);

        // 2. TaxiiClient breaks on cyclic cursor and handles numeric 'next' cursor
        var taxiiCalls = 0;
        using var taxiiHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            taxiiCalls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"more":true,"next":42,"objects":[{"type":"indicator","pattern":"[ipv4-addr:value = '198.51.100.77']"}]}""",
                    Encoding.UTF8, "application/json")
            };
        }));
        using var taxii = new Drover.Core.Loaders.TaxiiClient(taxiiHttp, maxRetries: 0);
        var inds = await taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example/collections/1" }, new ThreatIntelParseOptions());
        Assert.Equal(2, taxiiCalls);
        Assert.Single(inds);

        // 3. AzureDevOps OIDC and PR comment reject remote http:// URIs before sending SYSTEM_ACCESSTOKEN
        using var oidc = new Drover.Core.AzureDevOps.AzureDevOpsOidcTokenProvider(new Drover.Core.AzureDevOps.AzureDevOpsEnvironment
        {
            OidcRequestUri = "http://evil.example/oidc", AccessToken = "sys-tok", ServiceConnectionId = "sc", TenantId = "tid", ClientId = "cid"
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() => oidc.GetAccessTokenAsync("https://management.azure.com/.default"));

        await Assert.ThrowsAsync<InvalidOperationException>(() => Drover.Core.AzureDevOps.AzureDevOpsReporter.PostOrUpdatePullRequestCommentAsync(new Drover.Core.AzureDevOps.AzureDevOpsEnvironment
        {
            CollectionUri = "http://evil.example/org", TeamProject = "proj", RepositoryId = "repo", PullRequestId = "1", AccessToken = "sys-tok"
        }, "summary"));

        // 4. TemplateUpgradeService.LoadLock wraps corrupt lock YAML with path context and SaveLock writes atomically
        var dir = Directory.CreateTempSubdirectory("drover-lock-hard-").FullName;
        try
        {
            var lockPath = Path.Combine(dir, "solutions.lock");
            TemplateUpgradeService.SaveLock(lockPath, new SolutionsLock { Solutions = { ["sol1"] = "1.0.0" } });
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
            Assert.Equal("1.0.0", TemplateUpgradeService.LoadLock(lockPath).Solutions["sol1"]);

            var badLock = Path.Combine(dir, "bad.lock");
            File.WriteAllText(badLock, "solutions: [unterminated\n");
            var ex = Assert.Throws<InvalidDataException>(() => TemplateUpgradeService.LoadLock(badLock));
            Assert.Contains("bad.lock", ex.Message);
        }
        finally { Directory.Delete(dir, true); }

        // 5. DoctorService handles non-string functionAlias and deeply nested packagedContent without throwing
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        JsonObject deep = new() { ["functionAlias"] = 12345 };
        for (var i = 0; i < 80; i++) deep = new JsonObject { ["child"] = deep };
        client.RawResources["contentProductPackages"] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["sol.deep"] = new JsonObject
            {
                ["name"] = "sol.deep",
                ["properties"] = new JsonObject
                {
                    ["contentId"] = "sol.deep",
                    ["displayName"] = "Deep Solution",
                    ["version"] = "1.0.0",
                    ["packagedContent"] = deep
                }
            }
        };
        var findings = await DoctorService.CheckInstallAsync(client, "sol.deep");
        Assert.NotEmpty(findings);
    }

    [Fact]
    public async Task CoreServices_AvoidFalsePositiveRuleHealthHandleDeepJsonCaseCollisionsAndOverflow()
    {
        // 1. RuleHealthService must NOT falsely flag missing-dependency when ListParsers/ListWatchlistAliases fail
        var failingClient = new ThrowingPlaybookSentinelClient("sub-1", "rg-1", "ws-1")
        {
            ThrowOnListParsers = true,
            ThrowOnListWatchlistAliases = true
        };
        failingClient.Inner.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = "11111111-1111-1111-1111-111111111111",
            DisplayName = "Watchlist Parser Rule",
            Kind = "Scheduled",
            Enabled = true,
            Severity = "High",
            Query = "SecurityEvent | join kind=inner (_GetWatchlist('VIPUsers')) on Account | extend x = CustomHelper(Account)"
        });
        var health = await RuleHealthService.BuildAsync(failingClient, new RuleHealthOptions());
        var rh = Assert.Single(health.Rules);
        Assert.Empty(rh.MissingWatchlists);
        Assert.Empty(rh.MissingFunctions);
        Assert.DoesNotContain(RuleHealthService.FlagMissingDependency, rh.Flags);
        Assert.Contains(health.Warnings, w => w.Contains("Saved-search functions unavailable", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(health.Warnings, w => w.Contains("Watchlists unavailable", StringComparison.OrdinalIgnoreCase));

        // 2. BackupService handles deeply nested JSON rewrite (> 64 levels) and case-colliding watchlist row keys
        JsonObject deepObj = new() { ["val"] = "old-ws" };
        for (var i = 0; i < 80; i++) deepObj = new JsonObject { ["nested"] = deepObj };
        BackupService.Rewrite(deepObj, new([new("old-ws", "new-ws")]));

        var src = new InMemorySentinelClient("sub-a", "rg-a", "ws-a");
        src.RawResources[RawResourceKinds.Watchlists] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Hosts"] = JsonNode.Parse("""{"name":"Hosts","properties":{"watchlistAlias":"Hosts","displayName":"Hosts","itemsSearchKey":"Host"}}""")!.AsObject()
        };
        src.RawResources[RawResourceKinds.WatchlistItems("Hosts")] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["row1"] = JsonNode.Parse("""{"name":"row1","properties":{"itemsKeyValue":{"Host":"srv01","host":"srv01-dup","Owner":"sec"}}}""")!.AsObject()
        };
        var (zip, _) = await BackupService.CreateAsync(src, "1.0.0");
        var dst = new InMemorySentinelClient("sub-b", "rg-b", "ws-b");
        var restoreResults = await BackupService.RestoreAsync(zip, dst, new RestoreOptions { Kinds = new([RawResourceKinds.Watchlists], StringComparer.OrdinalIgnoreCase) });
        Assert.Contains(restoreResults, r => r.ResourceType == "Watchlist" && r.Succeeded);

        // 3. ContentHubService handles non-string resource type and deeply nested properties
        JsonObject deepProp = new() { ["leaf"] = "plain" };
        for (var i = 0; i < 50; i++) deepProp = new JsonObject { ["child"] = deepProp };
        var mainTpl = new JsonObject
        {
            ["resources"] = new JsonArray
            {
                new JsonObject { ["type"] = 42 },
                new JsonObject
                {
                    ["type"] = "Microsoft.OperationalInsights/workspaces/providers/alertRules",
                    ["kind"] = "Scheduled",
                    ["properties"] = new JsonObject
                    {
                        ["displayName"] = "Deep Template Rule",
                        ["severity"] = "Medium",
                        ["query"] = "SigninLogs | take 1",
                        ["customDetails"] = deepProp
                    }
                }
            }
        };
        var extracted = ContentHubService.ExtractRuleFromMainTemplate(
            new ContentTemplateInfo { ContentId = "tpl-deep", PackageId = "pkg-1", ContentKind = "AnalyticsRule", Version = "1.0.0", RawMainTemplateJson = mainTpl.ToJsonString() },
            new ContentHubSolutionSpec { ContentId = "pkg-1" });
        Assert.NotNull(extracted);
        Assert.Equal("Deep Template Rule", extracted!.DisplayName);

        // 4. SourceHealthService handles duplicate/case-colliding table names and malformed template JSON
        var shClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        shClient.Tables.Add(new TableInfo { Name = "SecurityEvent", Plan = "Analytics" });
        shClient.Tables.Add(new TableInfo { Name = "securityevent", Plan = "Analytics" });
        shClient.Templates.Add(new ContentTemplateInfo { ContentId = "bad-json", PackageId = "pkg", ContentKind = "AnalyticsRule", RawMainTemplateJson = "{ invalid json" });
        var shReport = await SourceHealthService.BuildAsync(shClient, new SourceHealthOptions());
        Assert.NotNull(shReport);

        // 5. BacktestService guards MaxWindowsPerRule <= 0 and tiny frequency without divide-by-zero/overflow
        var btClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1")
        {
            QueryResponder = _ => new KqlQueryResult { Rows = [new() { ["Count"] = "2" }] }
        };
        var btRule = new AnalyticRuleDefinition
        {
            Id = "22222222-2222-2222-2222-222222222222",
            DisplayName = "Fast Rule",
            Kind = "Scheduled",
            Query = "SecurityEvent | take 5",
            QueryFrequency = "PT1S",
            QueryPeriod = "PT5M",
            TriggerThreshold = 0
        };
        var btResults = await BacktestService.RunAsync(btClient, [btRule], new BacktestOptions { Days = 7, RequireData = false, MaxWindowsPerRule = 0 });
        var btSingle = Assert.Single(btResults);
        Assert.Equal(1, btSingle.Windows);

        // 6. DriftService Absorb writes atomically leaving no .tmp files
        var dir = Directory.CreateTempSubdirectory("drover-absorb-atomic-").FullName;
        try
        {
            var rulePath = Path.Combine(dir, "rule.yaml");
            var rId = "33333333-3333-3333-3333-333333333333";
            File.WriteAllText(rulePath, $"id: {rId}\nname: Atomic Rule\nseverity: Low\nkind: Scheduled\nquery: \"SecurityEvent | take 1\"\n");
            var driftClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            driftClient.AnalyticRules.Add(new AnalyticRuleDefinition { Id = rId, DisplayName = "Atomic Rule", Severity = "High", Kind = "Scheduled", Query = "SecurityEvent | take 10" });
            var bundle = new DroverBundle { AnalyticRules = ContentLoaders.LoadAnalyticRules(rulePath) };
            var driftReport = await DriftService.DetectAsync(bundle, driftClient, new DriftOptions { Absorb = true });
            Assert.Contains(driftReport.Items, i => i.AbsorbedTo == rulePath);
            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
            Assert.Contains("take 10", File.ReadAllText(rulePath));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task BundleStateUnprunedOrphansShortIdDeleteBulkEditNonStringsAndDeepPinNow()
    {
        var dir = Directory.CreateTempSubdirectory("drover-p28-").FullName;
        try
        {
            // 1. BundleOrchestrator preserves unpruned orphans in state until --prune runs
            var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            var statePath = Path.Combine(dir, ".drover-state.json");
            var r1 = new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Keep Rule", Kind = "Scheduled", Severity = "High", Query = "SecurityEvent | take 5" };
            var r2 = new AnalyticRuleDefinition { Id = "22222222-2222-2222-2222-222222222222", DisplayName = "Removed Rule", Kind = "Scheduled", Severity = "Medium", Query = "SigninLogs | take 5" };
            var orch = new BundleOrchestrator();

            await orch.DeployBundleAsync(new DroverBundle { AnalyticRules = [r1, r2] }, client, new DeployOptions { StatePath = statePath });
            Assert.Equal(2, client.AnalyticRules.Count);

            // Deploy without r2 and WITHOUT --prune: r2 stays live AND stays tracked in state!
            await orch.DeployBundleAsync(new DroverBundle { AnalyticRules = [r1] }, client, new DeployOptions { StatePath = statePath, Prune = false });
            Assert.Equal(2, client.AnalyticRules.Count);
            var midState = ReconciliationEngine.LoadState(statePath)!;
            Assert.Contains(midState.Resources, r => r.ResourceId == r2.Id);

            // Subsequent deploy WITH --prune deletes r2 and removes it from state!
            var pruneSummary = await orch.DeployBundleAsync(new DroverBundle { AnalyticRules = [r1] }, client, new DeployOptions { StatePath = statePath, Prune = true });
            Assert.Contains(pruneSummary.Results, r => r.ResourceId == r2.Id && r.Action == "Deleted");
            Assert.Single(client.AnalyticRules);
            Assert.DoesNotContain(ReconciliationEngine.LoadState(statePath)!.Resources, r => r.ResourceId == r2.Id);

            // 2. AnalyticRuleOperations.DeleteAsync handles short non-GUID IDs (< 8 chars) and writes backup atomically
            var shortRule = new AnalyticRuleDefinition { Id = "r1", DisplayName = "Short Id Rule", Kind = "Scheduled", Severity = "Low", Query = "SecurityEvent | take 1" };
            client.AnalyticRules.Add(shortRule);
            var bkDir = Path.Combine(dir, "del-bk");
            var delRes = await AnalyticRuleOperations.DeleteAsync(client, [shortRule], dryRun: false, backupDirectory: bkDir);
            Assert.True(Assert.Single(delRes).Succeeded);
            Assert.Single(Directory.GetFiles(bkDir, "*.yaml"));
            Assert.Empty(Directory.GetFiles(bkDir, "*.tmp"));

            // 3. BulkRuleEditor.Apply tolerates non-bool/non-string live JSON fields
            var weirdProps = new JsonObject
            {
                ["incidentConfiguration"] = new JsonObject { ["createIncident"] = "not-a-bool" },
                ["tactics"] = new JsonArray(123, "Execution"),
                ["query"] = 42
            };
            var changed = new RuleEdit { CreateIncident = true, AddTactics = ["Persistence"], QueryAppend = "| take 5" }.Apply(weirdProps, "Scheduled");
            Assert.Contains("incidentConfiguration.createIncident", changed);
            Assert.Contains("tactics", changed);

            // 4. KqlText.PinNow guards deep nesting without stack overflow
            var nested = "SecurityEvent | where TimeGenerated > " + string.Concat(Enumerable.Repeat("ago(", 25)) + "1h" + new string(')', 25);
            var pinned = KqlText.PinNow(nested, DateTimeOffset.Parse("2026-12-27T00:00:00Z", CultureInfo.InvariantCulture));
            Assert.Contains("datetime(2026-12-27", pinned);

            // 5. DependencyIndex.BuildAsync guards usageDays <= 0 without Infinity/NaN
            client.QueryResponder = _ => new KqlQueryResult { Rows = [new() { ["DataType"] = "SecurityEvent", ["Mb"] = "10", ["Last"] = "2026-12-27T00:00:00Z" }] };
            var usage = await DependencyIndex.BuildAsync(client, usageDays: 0);
            var se = Assert.Single(usage, u => u.Table == "SecurityEvent");
            Assert.Equal(10, se.MbPerDay);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task CliImportWatchlistsGuardsReplaceAndExchangeApplyForwardsSkipValidation()
    {
        // 1. import watchlists defaults safely to dry-run (exit 6, zero writes) on immutable itemsSearchKey Replace unless --yes
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.Watchlists.Add(new WatchlistMetadataInfo { Alias = "VIPs", DisplayName = "VIPs", ItemsSearchKey = "OldKey" });
        var bundle = new DroverBundle
        {
            Watchlists =
            [
                new WatchlistDefinition
                {
                    Alias = "VIPs",
                    DisplayName = "VIPs",
                    ItemsSearchKey = "NewKey",
                    Items = [new() { ["NewKey"] = "alice@contoso.com" }]
                }
            ]
        };

        var noYesOpts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["json"] = "true" };
        var blockedRc = await Drover.Cli.Program.RunImportWatchlistsCoreAsync(bundle, client, "vips.csv", noYesOpts, 1, 1, default);
        Assert.Equal(6, blockedRc);
        Assert.Empty(client.WriteCalls);

        var yesOpts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["yes"] = "true", ["json"] = "true" };
        var okRc = await Drover.Cli.Program.RunImportWatchlistsCoreAsync(bundle, client, "vips.csv", yesOpts, 1, 1, default);
        Assert.Equal(0, okRc);
        Assert.Contains(client.WriteCalls, c => c.Contains("VIPs", StringComparison.OrdinalIgnoreCase));

        // 2. exchange block-domains forwards --skip-validation through to ExchangeBlockService.ApplyAsync
        var exClient = new InMemoryExchangeOnlineClient("contoso.onmicrosoft.com");
        var skipOpts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["skip-validation"] = "true", ["json"] = "true" };
        var invalidEntries = new List<ExchangeBlockEntry>
        {
            new() { Value = "not-a-valid-domain", EntryType = "Domain", ListType = "Sender" }
        };
        var exRc = await Drover.Cli.Program.RunExchangeApplyCoreAsync(invalidEntries, exClient, "bad.txt", skipOpts, new ExchangeSyncOptions(), default);
        Assert.Equal(0, exRc);
        Assert.Single(exClient.WriteCalls);
    }

    [Fact]
    public void ValidatorsAndYaraConverterEnforceStrictDurationsStixQualifiersWorkbookObjectsAndQuantifierBounds()
    {
        // 1. TryParseIsoDuration rejects negative, trailing T, duplicate, and out-of-order units while keeping valid ISO-8601
        Assert.False(ContentValidator.TryParseIsoDuration("-PT1H", out _));
        Assert.False(ContentValidator.TryParseIsoDuration("P1DT", out _));
        Assert.False(ContentValidator.TryParseIsoDuration("P2D1D", out _));
        Assert.False(ContentValidator.TryParseIsoDuration("PT1H2H", out _));
        Assert.False(ContentValidator.TryParseIsoDuration("PT30M1H", out _));
        Assert.True(ContentValidator.TryParseIsoDuration("P1DT2H30M15S", out var fullTs));
        Assert.Equal(new TimeSpan(1, 2, 30, 15), fullTs);
        Assert.True(ContentValidator.TryParseIsoDuration("PT0.5S", out var fracTs));
        Assert.Equal(TimeSpan.FromMilliseconds(500), fracTs);

        // 2. ValidateWorkbook requires a JSON object root (rejects arrays/primitives)
        var validator = new ContentValidator();
        var arrayWb = validator.ValidateWorkbook(new WorkbookDefinition { DisplayName = "Bad WB", SerializedData = "[1, 2, 3]" });
        Assert.Contains(arrayWb.Issues, i => i.Code == "DR-WB-002" && i.Severity == ValidationSeverity.Error);
        var okWb = validator.ValidateWorkbook(new WorkbookDefinition { DisplayName = "Good WB", SerializedData = """{"version":"Notebook/1.0","items":[]}""" });
        Assert.True(okWb.IsValid);

        // 3. STIX 2.1 qualifiers reject zero WITHIN/REPEATS, inverted START/STOP, and non-RFC3339 timestamps
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] WITHIN 0 SECONDS").IsValid);
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] REPEATS 0 TIMES").IsValid);
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] START t'2026-01-02T00:00:00Z' STOP t'2026-01-01T00:00:00Z'").IsValid);
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] START t'2026-01-01T00:00:00Z' STOP t'2026-01-01T00:00:00Z'").IsValid);
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] START t'2026/01/01Z' STOP t'2026-01-02T00:00:00Z'").IsValid);
        Assert.True(StixPatternValidator.Validate("[ipv4-addr:value = '198.51.100.1'] WITHIN 30 SECONDS REPEATS 2 TIMES START t'2026-01-01T00:00:00.250Z' STOP t'2026-01-01T01:00:00Z'").IsValid);

        // 4. YARA converter normalizes shorthand durations and fails closed on unsatisfiable N-of quantifiers
        var yaraConv = new Drover.Core.Converters.Yara.YaraToSentinelConverter();
        var okYara = yaraConv.ConvertSource("""
            rule SampleYara {
                strings:
                    $a = "suspicious_marker"
                condition:
                    $a
            }
            """, new Drover.Core.Converters.Yara.YaraConversionOptions { QueryFrequency = "15m", QueryPeriod = "1h" });
        Assert.Equal("PT15M", Assert.Single(okYara.AnalyticRules).QueryFrequency);
        Assert.Equal("PT1H", okYara.AnalyticRules[0].QueryPeriod);

        var impossibleQuant = """
            rule ImpossibleQuant {
                strings:
                    $a = "text_indicator"
                    $hex = { 4D 5A 90 00 03 00 }
                condition:
                    2 of them
            }
            """;
        var ex = Assert.Throws<InvalidOperationException>(() => yaraConv.ConvertSource(impossibleQuant));
        Assert.Contains("only 1 telemetry-translatable", ex.Message);

        // 5. AsimLinter handles stray closing parens without breaking subsequent params
        var asimParams = AsimLinter.ParseFunctionParameters("a:string=x), disabled:bool=false");
        Assert.Equal(2, asimParams.Count);
        Assert.Equal("disabled", asimParams[1].Name);

        // 6. UpstreamContentChecker.RenderSkipList sanitizes multiline display names
        var skipText = UpstreamContentChecker.RenderSkipList([
            new UpstreamRuleVerdict("rule-1", "Line1\nLine2", null, null, true, [new ValidationIssue(ValidationSeverity.Error, "DR-KQL-006", "AnalyticRule", "Line1", "err")])
        ]);
        var skipLines = skipText.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, skipLines.Length);
        Assert.Contains("rule-1", skipLines[1]);
        Assert.Contains("Line1 Line2", skipLines[1]);
    }

    [Fact]
    public void ThreatIntelParserAndHtmlRendererHandleNoisyFeedsPunycodeCsvSpacingAndExchangeReportRows()
    {
        var parser = new ThreatIntelParser();

        // 1. Noisy STIX JSON with null entries, non-string labels, and string confidence does not throw
        var noisyStix = """
            {
              "type": "bundle",
              "objects": [
                null,
                "not-an-object",
                {
                  "type": "indicator",
                  "pattern": "[ipv4-addr:value = '198.51.100.77']",
                  "confidence": "not-a-number",
                  "labels": ["c2", 123, null, "botnet"]
                }
              ]
            }
            """;
        var stixList = parser.ParseContent(noisyStix, "Stix");
        var ind = Assert.Single(stixList);
        Assert.Equal(75, ind.Confidence);
        Assert.Equal(["c2", "botnet"], ind.Labels);

        // 2. Noisy MISP JSON with null Event or non-object Attribute does not throw
        Assert.Empty(parser.ParseContent("""{"Event": null}""", "Misp"));
        var noisyMisp = """
            {
              "Event": {
                "info": "Test",
                "Attribute": [null, "skip", {"type": "domain", "value": "evil.example", "to_ids": true}]
              }
            }
            """;
        var mispInd = Assert.Single(parser.ParseContent(noisyMisp, "Misp"));
        Assert.Equal("domain", mispInd.IndicatorKind);

        // 3. Punycode TLD inferred as domain; leading-zero CIDR not parsed as valid CIDR
        var (punyKind, punyPat) = ThreatIntelParser.InferStixPattern("malicious.xn--p1ai");
        Assert.Equal("domain", punyKind);
        Assert.Equal("[domain-name:value = 'malicious.xn--p1ai']", punyPat);

        var (zeroCidrKind, _) = ThreatIntelParser.InferStixPattern("10.0.0.0/08");
        Assert.NotEqual("cidr", zeroCidrKind);

        // 4. CSV with whitespace after closing quote before comma stays on one row
        var csvRows = CsvHelper.Parse("indicator,type\n\"198.51.100.9\" ,ipv4\n");
        var csvRow = Assert.Single(csvRows);
        Assert.Equal("198.51.100.9", csvRow["indicator"]);
        Assert.Equal("ipv4", csvRow["type"]);

        // 5. HtmlReportRenderer includes ExchangeBlockDomain rows in validation report and Confirm Required badge in fleet report
        var bundle = new DroverBundle
        {
            Name = "html-test",
            ExchangeBlockedDomains = [new ExchangeBlockEntry { Value = "phish.example", ListType = "Sender" }]
        };
        var valReport = new ContentValidator().ValidateBundle(bundle);
        var valHtml = Drover.Core.Reporting.HtmlReportRenderer.RenderValidationReport(bundle, valReport);
        Assert.Contains("ExchangeBlockDomain", valHtml);
        Assert.Contains("phish.example", valHtml);

        var fleetHtml = Drover.Core.Reporting.HtmlReportRenderer.RenderMultiWorkspaceReport("fleet",
            [new WorkspaceRolloutOutcome { TargetName = "prod", WorkspaceName = "ws-prod", SubscriptionId = "sub", ResourceGroupName = "rg", Succeeded = false, ConfirmationRequired = true, ErrorMessage = "Requires --yes" }],
            isPlanOnly: false);
        Assert.Contains("Confirm Required", fleetHtml);
        Assert.Contains("badge--warn", fleetHtml);
    }

    [Fact]
    public void LoadTargetsListWorkbookNonStringTagsWatchlistJsonErrorsAndRuleDiscoveryKinds()
    {
        var dir = Directory.CreateTempSubdirectory("drover-pass35-").FullName;
        try
        {
            // 1. MultiWorkspaceOrchestrator.LoadTargetsFile supports top-level YAML sequence (previously threw YamlException)
            var listTargetsPath = Path.Combine(dir, "targets-list.yaml");
            File.WriteAllText(listTargetsPath, """
                - name: dev
                  subscriptionId: sub-1
                  resourceGroupName: rg-1
                  workspaceName: ws-dev
                - name: prod
                  subscriptionId: sub-2
                  resourceGroupName: rg-2
                  workspaceName: ws-prod
                """);
            var loadedTargets = MultiWorkspaceOrchestrator.LoadTargetsFile(listTargetsPath);
            Assert.Equal(2, loadedTargets.Count);
            Assert.Equal("ws-dev", loadedTargets[0].WorkspaceName);
            Assert.Equal("ws-prod", loadedTargets[1].WorkspaceName);

            // 2. LoadWorkbook handles numeric/boolean ARM tags and properties without throwing
            var wbPath = Path.Combine(dir, "wb.json");
            File.WriteAllText(wbPath, """
                {
                  "name": "wb-1",
                  "location": "australiaeast",
                  "tags": { "hidden-title": "Ops", "hidden-rank": 100, "active": true },
                  "properties": {
                    "displayName": "Ops Workbook",
                    "version": 1,
                    "serializedData": "{\"version\":\"Notebook/1.0\",\"items\":[]}"
                  }
                }
                """);
            var wb = ContentLoaders.LoadWorkbook(wbPath);
            Assert.Equal("Ops Workbook", wb.DisplayName);
            Assert.Equal("1", wb.Version);
            Assert.Equal("100", wb.Tags["hidden-rank"]);
            Assert.Equal("true", wb.Tags["active"]);

            // 3. LoadWatchlist gives a clear InvalidOperationException on non-array JSON object without 'items'
            var badWlPath = Path.Combine(dir, "bad-wl.json");
            File.WriteAllText(badWlPath, """{"notItems": 42}""");
            var wlEx = Assert.Throws<InvalidOperationException>(() => ContentLoaders.LoadWatchlist(new WatchlistSourceConfig { Alias = "TestWl" }, badWlPath));
            Assert.Contains("'items' array", wlEx.Message);

            // 4. NormalizeDuration guards week overflow cleanly
            Assert.Equal("999999999w", ContentLoaders.NormalizeDuration("999999999w", "PT1H"));

            // 5. RuleDiscoveryService recognises ThreatIntelligence / MLBehaviorAnalytics rules and ignores Sigma 2.0 correlation files
            var tiRulePath = Path.Combine(dir, "ti-rule.yaml");
            File.WriteAllText(tiRulePath, """
                displayName: TI Match Rule
                kind: ThreatIntelligence
                severity: Medium
                enabled: true
                """);
            Assert.True(RuleDiscoveryService.TryLoadAnalyticRuleYaml(tiRulePath, out var tiRule, out _));
            Assert.Equal("ThreatIntelligence", tiRule!.Kind);

            var sigmaCorrPath = Path.Combine(dir, "corr.yaml");
            File.WriteAllText(sigmaCorrPath, """
                title: Correlation Rule
                correlation:
                  type: event_count
                  rules: [base-rule]
                """);
            Assert.False(RuleDiscoveryService.TryLoadAnalyticRuleYaml(sigmaCorrPath, out _, out _));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task SentinelRestClientResolvesChinaEndpointsFormatsInvariantQueryRangeAndParsesNonStringTags()
    {
        // 1. Sovereign cloud endpoints for Log Analytics & Threat Intelligence (Public, USGov, China)
        Assert.Equal("https://api.loganalytics.io", SentinelRestClient.ResolveLogAnalyticsEndpoint("https://management.azure.com"));
        Assert.Equal("https://api.loganalytics.us", SentinelRestClient.ResolveLogAnalyticsEndpoint("https://management.usgovcloudapi.net"));
        Assert.Equal("https://api.loganalytics.azure.cn", SentinelRestClient.ResolveLogAnalyticsEndpoint("https://management.chinacloudapi.cn"));
        Assert.Equal("https://api.ti.sentinel.azure.com", SentinelRestClient.ResolveThreatIntelEndpoint("https://management.azure.com"));
        Assert.Equal("https://api.ti.sentinel.azure.us", SentinelRestClient.ResolveThreatIntelEndpoint("https://management.usgovcloudapi.net"));
        Assert.Equal("https://api.ti.sentinel.azure.cn", SentinelRestClient.ResolveThreatIntelEndpoint("https://management.chinacloudapi.cn"));

        // 2. QueryLogsRangeAsync sends China Log Analytics URL + invariant UTC ISO-8601 range even under custom culture
        string? capturedUrl = null;
        string? capturedBody = null;
        using var http = new HttpClient(new StubHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Post && req.RequestUri!.AbsoluteUri.Contains("/query", StringComparison.Ordinal))
            {
                capturedUrl = req.RequestUri.AbsoluteUri;
                capturedBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"tables":[{"columns":[{"name":"Count"}],"rows":[[1]]}]}""", Encoding.UTF8, "application/json")
                };
            }
            if (req.RequestUri!.AbsoluteUri.Contains("/savedSearches", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"value":[{"name":"p1","properties":{"displayName":"P1","functionAlias":"MyParser","query":"SecurityEvent","tags":[{"name":"description","value":123}]}}]}""", Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"properties":{"customerId":"ws-guid-123"}}""", Encoding.UTF8, "application/json")
            };
        }));
        var chinaTarget = new SentinelWorkspaceTarget
        {
            SubscriptionId = "sub-cn",
            ResourceGroupName = "rg-cn",
            WorkspaceName = "ws-cn",
            ManagementEndpoint = "https://management.chinacloudapi.cn"
        };
        using var client = new SentinelRestClient(chinaTarget, new StaticAccessTokenProvider("tok"), http, maxRetries: 0);

        var prevCulture = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("it-IT");
            var res = await client.QueryLogsRangeAsync("SecurityEvent | count",
                new DateTimeOffset(2026, 6, 15, 10, 30, 45, TimeSpan.Zero),
                new DateTimeOffset(2026, 6, 15, 11, 30, 45, TimeSpan.Zero));
            Assert.Single(res.Rows);
        }
        finally { System.Globalization.CultureInfo.CurrentCulture = prevCulture; }

        Assert.StartsWith("https://api.loganalytics.azure.cn/v1/workspaces/ws-guid-123/query", capturedUrl);
        Assert.Contains("2026-06-15T10:30:45Z/2026-06-15T11:30:45Z", capturedBody);

        // 3. ListParsersAsync handles non-string saved search tag values without throwing
        var parsers = await client.ListParsersAsync();
        Assert.Equal("MyParser", Assert.Single(parsers).FunctionAlias);
    }

    [Fact]
    public void AzureCliTokenParserAutomationConditionValidationAndExchangeCloudGuards()
    {
        // 1. ParseAzureCliTokenJson handles string expires_on (newer/older az CLI), numeric expires_on, and ISO expiresOn without throwing
        var strExp = AzureIdentityTokenProvider.ParseAzureCliTokenJson("""{"accessToken":"tok-str","expires_on":"1893456000"}""");
        Assert.NotNull(strExp);
        Assert.Equal("tok-str", strExp.Value.Token);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1893456000), strExp.Value.ExpiresOn);

        var numExp = AzureIdentityTokenProvider.ParseAzureCliTokenJson("""{"accessToken":"tok-num","expires_on":1893456000}""");
        Assert.NotNull(numExp);
        Assert.Equal("tok-num", numExp.Value.Token);

        var isoExp = AzureIdentityTokenProvider.ParseAzureCliTokenJson("""{"accessToken":"tok-iso","expiresOn":"2030-01-01T00:00:00Z"}""");
        Assert.NotNull(isoExp);
        Assert.Equal(new DateTimeOffset(2030, 1, 1, 0, 0, 0, TimeSpan.Zero), isoExp.Value.ExpiresOn);

        // Authority host aliases match ResolveManagementEndpoint
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureGovernment, AzureIdentityTokenProvider.ResolveAuthorityHost("gcc"));
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureChina, AzureIdentityTokenProvider.ResolveAuthorityHost("china"));

        // 2. Automation rule condition validation catches empty propertyName, missing propertyValues, and corrupt rawJson (DR-AU-008)
        var validator = new ContentValidator();
        var badAuto = new AutomationRuleDefinition
        {
            DisplayName = "Bad Conds",
            Order = 1,
            Actions = [new AutomationRuleAction { Order = 1, ActionType = "ModifyProperties", Severity = "High" }],
            Conditions =
            [
                new AutomationRuleCondition { PropertyName = "", PropertyValues = ["x"] },
                new AutomationRuleCondition { PropertyName = "IncidentSeverity", PropertyValues = [] },
                new AutomationRuleCondition { RawJson = "{not-valid-json" },
                new AutomationRuleCondition { ConditionType = "PropertyChanged", PropertyName = "IncidentOwner", ChangeType = "Changed" }
            ]
        };
        var autoRep = validator.ValidateAutomationRule(badAuto);
        Assert.Equal(3, autoRep.Issues.Count(i => i.Code == "DR-AU-008" && i.Severity == ValidationSeverity.Error));

        // BuildAutomationRulePayload wraps corrupt RawJson in clear InvalidOperationException
        Assert.Throws<InvalidOperationException>(() => SentinelPayloadBuilder.BuildAutomationRulePayload(badAuto));

        // 3. ExchangeTenantTarget rejects unknown cloud names cleanly
        Assert.Equal("https://outlook.office365.us", new ExchangeTenantTarget { TenantId = "t", Cloud = "USGov" }.AdminApiEndpoint);
        Assert.Throws<ArgumentException>(() => _ = new ExchangeTenantTarget { TenantId = "t", Cloud = "MarsCloud" }.AdminApiEndpoint);
    }

    [Fact]
    public void YaraHuntingQuery_PreservesConversionWarningsInValidator_AndMalformedKqlNeverCrashesParser()
    {
        var yara = """
            import "pe"
            rule HuntingWarnSample {
                strings:
                    $s = "suspicious-token" xor
                    $h = { 4D 5A 90 00 }
                condition:
                    any of them
            }
            """;
        var res = new Drover.Core.Converters.Yara.YaraToSentinelConverter().ConvertSource(
            yara,
            new Drover.Core.Converters.Yara.YaraConversionOptions { OutputKind = "HuntingQuery" });

        var hunt = Assert.Single(res.HuntingQueries);
        Assert.NotEmpty(hunt.Warnings);
        Assert.Contains(hunt.Warnings, w => w.Contains("imports module", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(hunt.Warnings, w => w.Contains("binary transform", StringComparison.OrdinalIgnoreCase));

        var val = new ContentValidator().ValidateHuntingQuery(hunt);
        Assert.Contains(val.Issues, i => i.Code == "DR-CV-001" && i.ResourceType == "HuntingQuery");

        // Regression: malformed KQL that triggers an internal Kusto.Language ArgumentNullException ("a({t }=") must never crash
        const string crashKql = "a({t }=";
        var deps = KqlDependencyExtractor.Extract(crashKql);
        Assert.Empty(deps.Tables);
        var kqlRep = new ValidationReport();
        KustoSchemaValidator.ValidateKql(crashKql, "AnalyticRule", "Malformed", null, kqlRep);
        Assert.Contains(kqlRep.Issues, i => i.Code == "DR-KQL-001" && i.Severity == ValidationSeverity.Error);
        var (_, prob) = OverlayService.MergeQuery("SecurityEvent | take 1", new RuleOverlay { QueryAppend = "| " + crashKql });
        Assert.NotNull(prob);
    }

    [Fact]
    public async Task Pass43_VersionNormalizationTaxiiAdoAndHealthGuardsWorkCleanly()
    {
        // 1. Two-part vs three-part template versions compare equal (no false upgrade drift)
        var chClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        chClient.Templates.Add(new ContentTemplateInfo { ContentId = "tpl-eq", ContentKind = "AnalyticsRule", Version = "1.0.0", RawMainTemplateJson = "{not-json" });
        chClient.Templates.Add(new ContentTemplateInfo { ContentId = "tpl-str", ContentKind = "AnalyticsRule", Version = "preview-b" });
        var chRules = new List<AnalyticRuleDefinition>
        {
            new() { Id = "r-eq", DisplayName = "Equal Version", AlertRuleTemplateName = "tpl-eq", TemplateVersion = "1.0" },
            new() { Id = "r-str", DisplayName = "NonNumeric Version", AlertRuleTemplateName = "tpl-str", TemplateVersion = "preview-a" }
        };
        var chDrift = await new ContentHubService(chClient).DetectTemplateDriftAsync(chRules);
        var driftHit = Assert.Single(chDrift);
        Assert.Equal("NonNumeric Version", driftHit.DisplayName);
        Assert.Null(ContentHubService.ExtractRuleFromMainTemplate(chClient.Templates[0], new ContentHubSolutionSpec()));

        // 2. AzureDevOpsOidcTokenProvider accepts string expires_in and wraps malformed JSON; RenderPlanMarkdown uses 5-backtick fence for 4-backtick diff
        var adoEnv = new AzureDevOpsEnvironment
        {
            OidcRequestUri = "https://vstoken.dev.azure.com/org/_apis/distributedtask/hubs/build/plans/1/jobs/1/oidctoken",
            AccessToken = "ado-sys-tok",
            ServiceConnectionId = "sc-1",
            TenantId = "tenant-1",
            ClientId = "client-1"
        };
        using var oidcHttp = new HttpClient(new StubHttpHandler(req =>
        {
            if (req.RequestUri!.AbsoluteUri.Contains("oidctoken", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"oidcToken":"jwt-oidc"}""", Encoding.UTF8, "application/json") };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"access_token":"entra-tok","expires_in":"1800"}""", Encoding.UTF8, "application/json") };
        }));
        using var oidcProvider = new AzureDevOpsOidcTokenProvider(adoEnv, oidcHttp);
        var (tok, exp) = await oidcProvider.GetAccessTokenWithExpiryAsync("https://management.azure.com/.default");
        Assert.Equal("entra-tok", tok);
        Assert.True(exp > DateTimeOffset.UtcNow.AddMinutes(25));

        using var badOidcHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>bad</html>", Encoding.UTF8, "text/html") }));
        using var badOidcProvider = new AzureDevOpsOidcTokenProvider(adoEnv, badOidcHttp);
        var oidcEx = await Assert.ThrowsAsync<InvalidOperationException>(() => badOidcProvider.GetAccessTokenAsync("https://management.azure.com/.default"));
        Assert.Contains("not valid JSON", oidcEx.Message);

        var md = AzureDevOpsReporter.RenderPlanMarkdown(new DeploymentPlan
        {
            WorkspaceName = "ws",
            Items = [new PlanItem("AnalyticRule", "r1", "Fence4", PlanOperation.Update, "Changed", null, [new FieldDiff("query", "a", "b", "+ ````kql")])]
        });
        Assert.Contains("`````diff", md);

        // 3. TaxiiClient preserves existing query strings, strips fragments, wraps bad JSON, and rejects ':' in Basic auth username
        string? seenTaxiiUrl = null;
        using var taxiiHttp = new HttpClient(new StubHttpHandler(req =>
        {
            seenTaxiiUrl = req.RequestUri!.AbsoluteUri;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"objects":[]}""", Encoding.UTF8, "application/json") };
        }));
        using var taxii = new TaxiiClient(taxiiHttp, maxRetries: 0);
        await taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example.org/collections/1?limit=50#section" }, new ThreatIntelParseOptions());
        Assert.Equal("https://taxii.example.org/collections/1/objects/?limit=50&match[type]=indicator", seenTaxiiUrl);

        using var badTaxiiHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("not-json", Encoding.UTF8, "text/plain") }));
        using var badTaxii = new TaxiiClient(badTaxiiHttp, maxRetries: 0);
        var taxiiJsonEx = await Assert.ThrowsAsync<InvalidOperationException>(() => badTaxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example.org/collections/1" }, new ThreatIntelParseOptions()));
        Assert.Contains("not valid JSON", taxiiJsonEx.Message);

        var userEnv = "DROVER_TEST_TAXII_USER_" + Guid.NewGuid().ToString("N")[..8];
        var passEnv = "DROVER_TEST_TAXII_PASS_" + Guid.NewGuid().ToString("N")[..8];
        Environment.SetEnvironmentVariable(userEnv, "bad:user");
        Environment.SetEnvironmentVariable(passEnv, "pass");
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => taxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example.org/collections/1", UsernameEnv = userEnv, PasswordEnv = passEnv }, new ThreatIntelParseOptions()));
        }
        finally
        {
            Environment.SetEnvironmentVariable(userEnv, null);
            Environment.SetEnvironmentVariable(passEnv, null);
        }

        // 4. Backtest / RuleHealth / SourceHealth validate options and handle NaN/Infinity cells safely
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => BacktestService.RunAsync(chClient, [], new BacktestOptions { Days = 0 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => BacktestService.RunAsync(chClient, [], new BacktestOptions { Days = 7, MaxAlertsPerDay = double.NaN }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => RuleHealthService.BuildAsync(chClient, new RuleHealthOptions { LookbackDays = 500 }));
        await Assert.ThrowsAsync<ArgumentException>(() => SourceHealthService.BuildAsync(chClient, new SourceHealthOptions { LookbackDays = 400 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => SourceHealthService.BuildAsync(chClient, new SourceHealthOptions { SampleRows = 0 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => SourceHealthService.BuildAsync(chClient, new SourceHealthOptions { LagP95MinutesThreshold = double.PositiveInfinity }));

        var nanClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        nanClient.AnalyticRules.Add(new AnalyticRuleDefinition { Id = "r-nan", DisplayName = "NaN Rule", Severity = "Medium", Query = "SigninLogs | take 1" });
        nanClient.QueryResponder = kql => kql.Contains("SentinelHealth")
            ? new KqlQueryResult { Rows = [new() { ["RuleId"] = "r-nan", ["Runs"] = "NaN", ["Failures"] = "Infinity" }] }
            : new KqlQueryResult();
        var nanHealth = await RuleHealthService.BuildAsync(nanClient, new RuleHealthOptions { CheckDataDependencies = false });
        var nanEntry = Assert.Single(nanHealth.Rules);
        Assert.Equal(0, nanEntry.Runs);
        Assert.Equal(0, nanEntry.Failures);

        // 5. TableMigrationService wraps bad YAML and matches case-insensitive Log-Type headers
        var dir = Directory.CreateTempSubdirectory("drover-mig-hard-").FullName;
        try
        {
            var badYaml = Path.Combine(dir, "bad.yaml");
            await File.WriteAllTextAsync(badYaml, "migrations: [unterminated");
            Assert.Throws<InvalidDataException>(() => TableMigrationService.LoadCatalog([badYaml]));
        }
        finally { Directory.Delete(dir, true); }

        var pbDef = JsonNode.Parse("""
            {"actions":{"Send":{"inputs":{"host":{"connection":{"name":"@parameters('$connections')['azureloganalyticsdatacollector']['connectionId']"}},"headers":{"log-type":"CustomAuditLog"}}}}}
            """);
        Assert.Equal(["CustomAuditLog"], TableMigrationService.DataCollectorLogTypes(pbDef));
    }

    [Fact]
    public async Task Pass44_BlobExchangeBackupOrchestratorDriftDoctorAndDependencyHardening()
    {
        // 1. AzureBlobStore.ParseBlobUrl rejects malformed URLs, fragments, and percent-encoded traversal; ListAsync wraps bad XML
        Assert.Throws<ArgumentException>(() => AzureBlobStore.ParseBlobUrl("not a url"));
        Assert.Throws<ArgumentException>(() => AzureBlobStore.ParseBlobUrl("https://acct.blob.core.windows.net/c/b.zip#frag"));
        Assert.Throws<ArgumentException>(() => AzureBlobStore.ParseBlobUrl("https://acct.blob.core.windows.net/c/..%2Fsecret.zip"));
        Assert.Throws<ArgumentException>(() => AzureBlobStore.BuildContainerUri("https://[::1", "backups"));

        using var badXmlHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<not-xml", Encoding.UTF8, "application/xml") }));
        using var blobStore = new AzureBlobStore(new Uri("https://acct.blob.core.windows.net/backups"), new StaticAccessTokenProvider("tok"), badXmlHttp);
        var xmlEx = await Assert.ThrowsAsync<InvalidOperationException>(() => blobStore.ListAsync(""));
        Assert.Contains("not valid XML", xmlEx.Message);

        // 2. ExchangeOnlineRestClient preserves structured JSON error message alongside 403 hint and wraps invalid 200 JSON
        using var exo403Http = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"error":{"code":"AccessDenied","message":"Missing RBAC role"}}""", Encoding.UTF8, "application/json")
        }));
        using var exo403 = new ExchangeOnlineRestClient(new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com" }, new StaticAccessTokenProvider("tok"), exo403Http, new SentinelClientOptions { MaxRetries = 0 });
        var exoEx = await Assert.ThrowsAsync<ExchangeApiException>(() => exo403.ListBlockedSendersAsync());
        Assert.Contains("[AccessDenied] Missing RBAC role", exoEx.Message);
        Assert.Contains("Exchange.ManageAsApp", exoEx.Message);

        using var exoBadJsonHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>proxy</html>", Encoding.UTF8, "text/html") }));
        using var exoBadJson = new ExchangeOnlineRestClient(new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com" }, new StaticAccessTokenProvider("tok"), exoBadJsonHttp, new SentinelClientOptions { MaxRetries = 0 });
        var exoJsonEx = await Assert.ThrowsAsync<InvalidOperationException>(() => exoBadJson.ListBlockedSendersAsync());
        Assert.Contains("invalid JSON", exoJsonEx.Message);

        // 3. BackupService allows legitimate '..' inside a filename segment, still blocks '../' traversal, and wraps corrupt manifest JSON
        var bkClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        bkClient.Watchlists.Add(new WatchlistMetadataInfo { Alias = "list..v2", DisplayName = "DotDot WL", ItemsSearchKey = "Key" });
        var (bkZip, _) = await BackupService.CreateAsync(bkClient, "0.3.0");
        var (bkManifest, bkFiles) = BackupService.Open(bkZip);
        Assert.Contains("raw/watchlists/list..v2.json", bkFiles.Keys);
        Assert.Equal("ws-1", bkManifest.WorkspaceName);

        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var e = zip.CreateEntry("raw/alertRules/../escape.json");
                using var s = e.Open(); s.Write(Encoding.UTF8.GetBytes("{}"));
            }
            Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
        }
        using (var ms = new MemoryStream())
        {
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var e = zip.CreateEntry(BackupService.ManifestName);
                using var s = e.Open(); s.Write(Encoding.UTF8.GetBytes("{corrupt"));
            }
            var manifestEx = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
            Assert.Contains("not valid JSON", manifestEx.Message);
        }

        // 4. BundleOrchestrator wraps bad manifest YAML, rejects negative MaxChanges, and disambiguates colliding watchlist filenames on export
        var dir = Directory.CreateTempSubdirectory("drover-pass44-").FullName;
        try
        {
            var badManifest = Path.Combine(dir, "bad.yaml");
            await File.WriteAllTextAsync(badManifest, "analyticRules: [unclosed");
            Assert.Throws<InvalidDataException>(() => new BundleOrchestrator().LoadManifest(badManifest));

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                new BundleOrchestrator().DeployBundleAsync(new DroverBundle(), bkClient, new DeployOptions { MaxChanges = -1 }));

            var wlClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            wlClient.Watchlists.Add(new WatchlistMetadataInfo { Alias = "my list", DisplayName = "My List 1", ItemsSearchKey = "Key" });
            wlClient.WatchlistItems["my list"] = [new() { ["Key"] = "a" }];
            wlClient.Watchlists.Add(new WatchlistMetadataInfo { Alias = "my-list", DisplayName = "My List 2", ItemsSearchKey = "Key" });
            wlClient.WatchlistItems["my-list"] = [new() { ["Key"] = "b" }];
            var exportDir = Path.Combine(dir, "export");
            await new BundleOrchestrator().ExportWorkspaceBundleAsync(wlClient, exportDir);
            Assert.Equal(2, Directory.GetFiles(Path.Combine(exportDir, "watchlists"), "*.csv").Length);
        }
        finally { Directory.Delete(dir, true); }

        // 5. DriftService validates AttributionDays and uses dynamic fences for 4-backtick diffs
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            DriftService.DetectAsync(new DroverBundle(), bkClient, new DriftOptions { Attribute = true, AttributionDays = 0 }));
        var driftMd = DriftService.RenderMarkdown(new DriftReport
        {
            WorkspaceName = "ws",
            Items = [new DriftItem("AnalyticRule", "r1", "F4", DriftKind.Modified, "Changed", null, null, [new FieldDiff("query", "a", "b", "+ ````kql")])]
        });
        Assert.Contains("`````diff", driftMd);

        // 6. DoctorService handles lowercase rule kind and case-insensitive ARM workspace parameters
        var docClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        var lowerRule = new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "LowerKind", Kind = "scheduled", Severity = "High", Query = "SigninLogs | take 1" };
        docClient.AnalyticRules.Add(lowerRule);
        docClient.ArmCollections[$"{docClient.Target.SecurityInsightsBasePath}/alertRules/{lowerRule.ResolveRuleId()}/actions"] =
        [
            JsonNode.Parse("""{"properties":{"logicAppResourceId":"/subscriptions/sub-1/resourceGroups/rg-1/providers/Microsoft.Logic/workflows/pb1"}}""")!.AsObject()
        ];
        var uni = await DoctorService.CheckUnifiedAsync(docClient);
        Assert.Contains(uni, f => f.Code == "DR-DOC-001" && f.Subject == "LowerKind");

        docClient.ProductPackages["sol-ci"] = JsonNode.Parse("""
            {"properties":{"contentId":"sol-ci","displayName":"Case Insensitive Sol","version":"1.0.0","packagedContent":{"parameters":{"WorkspaceName":{"type":"string"},"Location":{"type":"string"}}}}}
            """)!.AsObject();
        var inst = await DoctorService.CheckInstallAsync(docClient, "sol-ci");
        Assert.DoesNotContain(inst, f => f.Code == "DR-INS-004");

        // 7. DependencyIndex guards NaN/Infinity Mb rows and empty workbook serializedData
        var depClient = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        depClient.Tables.Add(new TableInfo { Name = "SigninLogs", Plan = "Analytics" });
        depClient.QueryResponder = _ => new KqlQueryResult { Rows = [new() { ["DataType"] = "SigninLogs", ["Mb"] = "NaN", ["Last"] = "2026-12-20T00:00:00Z" }] };
        var usage = await DependencyIndex.BuildAsync(depClient);
        var sl = Assert.Single(usage, u => u.Table == "SigninLogs");
        Assert.Equal(0, sl.MbPerDay);
        Assert.Empty(DependencyIndex.WorkbookQueries("   "));
    }

    [Fact]
    public void Pass45_SigmaYaraHtmlBulkEditorAndStixHardening()
    {
        // 1. SigmaMappingProfile wraps bad YAML and merges field-only overrides without clearing built-in Table
        var prof = Drover.Core.Converters.Sigma.SigmaMappingProfile.Create("SentinelNative");
        Assert.Throws<InvalidDataException>(() => prof.ApplyOverrides("logSources: [unclosed"));
        prof.ApplyOverrides("""
            logSources:
              windows/process_creation:
                fieldMappings:
                  CustomField: CustomColumn_s
            """);
        var mapped = prof.Resolve("process_creation", "windows", null);
        Assert.Equal("SecurityEvent", mapped.Table);
        Assert.Equal("EventID == 4688", mapped.FilterPredicate);
        Assert.Equal("CustomColumn_s", prof.MapField(mapped, "CustomField"));
        Assert.Equal("NewProcessName", prof.MapField(mapped, "Image"));

        // 2. YARA handles block comment between tokens, regex /is dotall+nocase flags, and warns on invalid explicit meta hash
        var yara = """
            rule/*inline*/BlockComment_DotAll {
                meta:
                    sha256 = "not-a-valid-sha256"
                strings:
                    $rx = /hello.*world/is
                condition:
                    $rx
            }
            """;
        var yaraRes = new Drover.Core.Converters.Yara.YaraToSentinelConverter().ConvertSource(yara);
        var yRule = Assert.Single(yaraRes.AnalyticRules);
        Assert.Equal("[YARA] BlockComment_DotAll", yRule.DisplayName);
        Assert.Contains("(?is)hello.*world", yRule.Query);
        Assert.Contains(yRule.Warnings, w => w.Contains("invalid hash value", StringComparison.OrdinalIgnoreCase));

        // 3. BulkRuleEditor rejects syntactically invalid KQL QueryAppend
        var props = new JsonObject { ["query"] = "SecurityEvent | take 5" };
        Assert.Throws<ArgumentException>(() => new RuleEdit { QueryAppend = "| where (" }.Apply(props, "Scheduled"));

        // 4. HtmlReportRenderer emits Skip chip when skipped items exist, and aligns validation chip counts with table rows
        var bundle = new DroverBundle
        {
            Name = "html-chip-test",
            AnalyticRules =
            [
                new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "MultiWarn", Severity = "High", Query = "SecurityEvent | take 1", Tactics = ["BadTactic1", "BadTactic2"] },
                new AnalyticRuleDefinition { Id = "22222222-2222-2222-2222-222222222222", DisplayName = "ErrAndWarn", Severity = "InvalidSev", Query = "SecurityEvent | take 1", Tactics = ["BadTactic3"] }
            ]
        };
        var valReport = new ContentValidator().ValidateBundle(bundle);
        var valHtml = Drover.Core.Reporting.HtmlReportRenderer.RenderValidationReport(bundle, valReport);
        Assert.Contains("Warnings (1)</button>", valHtml);
        Assert.Contains("Errors (1)</button>", valHtml);

        var skipPlan = new DeploymentPlan
        {
            OfflineMode = true,
            Items = [new PlanItem("AnalyticRule", "r1", "Skipped Rule", PlanOperation.Skip, "Already enabled")]
        };
        var planHtml = Drover.Core.Reporting.HtmlReportRenderer.RenderPlanReport(bundle, skipPlan);
        Assert.Contains("data-filter-btn=\"skip\"", planHtml);
        Assert.Contains("Skip (1)</button>", planHtml);

        // 5. StixPatternValidator rejects overflowed WITHIN duration (+Infinity)
        var hugeWithin = "[ipv4-addr:value = '198.51.100.1'] WITHIN " + new string('9', 350) + " SECONDS";
        var stixRes = StixPatternValidator.Validate(hugeWithin);
        Assert.False(stixRes.IsValid);
        Assert.True(stixRes.IsSyntaxError);
    }

    [Fact]
    public async Task Pass48_ContentLoaderAndRestClientHardening()
    {
        // 1. ExtractArmRules skips alertRules/actions child resources, merges relevantTechniques + techniques, and guards GetJsonInt against long overflow
        var armRuleJson = """
        {
          "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
          "resources": [
            {
              "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
              "name": "rule-1",
              "kind": "Scheduled",
              "properties": {
                "displayName": "Real Rule",
                "severity": "High",
                "query": "SecurityEvent | take 5",
                "triggerThreshold": 999999999999,
                "relevantTechniques": ["T1059"],
                "techniques": ["T1059", "T1078"]
              }
            },
            {
              "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules/actions",
              "name": "rule-1/action-1",
              "properties": {
                "logicAppResourceId": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Logic/workflows/pb"
              }
            }
          ]
        }
        """;
        var rules = ContentLoaders.ParseAnalyticRuleJson(armRuleJson, "template.json");
        var rule = Assert.Single(rules);
        Assert.Equal("Real Rule", rule.DisplayName);
        Assert.Equal(0, rule.TriggerThreshold); // overflowed long falls back cleanly instead of wrapping
        Assert.Equal(2, rule.Techniques.Count);
        Assert.Contains("T1059", rule.Techniques);
        Assert.Contains("T1078", rule.Techniques);

        // 2. LoadWorkbook unwraps ARM deployment templates (resolving parameters/variables) and wraps invalid JSON in InvalidDataException
        var dir = Directory.CreateTempSubdirectory("drover-pass48-").FullName;
        try
        {
            var armWbPath = Path.Combine(dir, "arm-workbook.json");
            await File.WriteAllTextAsync(armWbPath, """
            {
              "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
              "parameters": {
                "wbTitle": { "type": "string", "defaultValue": "SOC Executive Dashboard" }
              },
              "variables": {
                "wbCat": "sentinel"
              },
              "resources": [
                {
                  "type": "Microsoft.Insights/workbooks",
                  "name": "11111111-2222-3333-4444-555555555555",
                  "location": "australiaeast",
                  "properties": {
                    "displayName": "[parameters('wbTitle')]",
                    "category": "[variables('wbCat')]",
                    "version": "Notebook/1.0",
                    "serializedData": "{\"version\":\"Notebook/1.0\",\"items\":[]}"
                  }
                }
              ]
            }
            """);
            var wb = ContentLoaders.LoadWorkbook(armWbPath);
            Assert.Equal("11111111-2222-3333-4444-555555555555", wb.Id);
            Assert.Equal("SOC Executive Dashboard", wb.DisplayName);
            Assert.Equal("sentinel", wb.Category);
            Assert.Equal("australiaeast", wb.Location);
            Assert.Contains("\"items\":[]", wb.SerializedData);

            var badWbPath = Path.Combine(dir, "bad-wb.json");
            await File.WriteAllTextAsync(badWbPath, "{not-valid-json");
            var wbEx = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadWorkbook(badWbPath));
            Assert.Contains("bad-wb.json", wbEx.Message);

            var badWlPath = Path.Combine(dir, "bad-wl.json");
            await File.WriteAllTextAsync(badWlPath, "{not-valid-json");
            var wlEx = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadWatchlist(new WatchlistSourceConfig { Alias = "BadWl" }, badWlPath));
            Assert.Contains("bad-wl.json", wlEx.Message);
        }
        finally { Directory.Delete(dir, true); }

        // 3. SentinelRestClient wraps invalid HTTP 200 JSON responses with method, URL, and snippet; composes preview api-version fallback + technique stripping
        var target = new SentinelWorkspaceTarget { SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-1" };
        using var badHtmlHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<html><body>Proxy login required</body></html>", Encoding.UTF8, "text/html")
        }));
        using var badRest = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), badHtmlHttp, new SentinelClientOptions { MaxRetries = 0 });
        var htmlEx = await Assert.ThrowsAsync<InvalidOperationException>(() => badRest.ListAnalyticRulesAsync());
        Assert.Contains("returned invalid JSON", htmlEx.Message);
        Assert.Contains("Proxy login required", htmlEx.Message);

        var putCalls = 0;
        using var composedHttp = new HttpClient(new StubHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Get) return new HttpResponseMessage(HttpStatusCode.NotFound);
            putCalls++;
            if (putCalls == 1)
                return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":{"code":"InvalidApiVersion","message":"Unsupported api-version"}}""", Encoding.UTF8, "application/json") };
            if (putCalls == 2)
                return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":{"code":"BadRequest","message":"No valid tactic corresponding to the technique T9999"}}""", Encoding.UTF8, "application/json") };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
        }));
        using var composedRest = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), composedHttp, new SentinelClientOptions { MaxRetries = 0 });
        await composedRest.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition
        {
            Id = "22222222-3333-4444-5555-666666666666",
            DisplayName = "Composed Fallback Rule",
            Severity = "Medium",
            Query = "SecurityEvent | take 1",
            Techniques = ["T1059", "T9999"]
        });
        Assert.Equal(3, putCalls);
    }

    [Fact]
    public void Pass49_ThreatIntelAndExchangeLoaderHardening()
    {
        // 1. ThreatIntelParser classifies IPv4-mapped IPv6 addresses and CIDRs as ipv6 / cidr (not filename)
        var (v6Kind, v6Pat) = ThreatIntelParser.InferStixPattern("::ffff:198.51.100.1");
        Assert.Equal("ipv6", v6Kind);
        Assert.Equal("[ipv6-addr:value = '::ffff:198.51.100.1']", v6Pat);
        Assert.True(StixPatternValidator.Validate(v6Pat).IsValid);

        var (cidrKind, cidrPat) = ThreatIntelParser.InferStixPattern("::ffff:198.51.100.0/120");
        Assert.Equal("cidr", cidrKind);
        Assert.Equal("[ipv6-addr:value = '::ffff:198.51.100.0/120']", cidrPat);
        Assert.True(StixPatternValidator.Validate(cidrPat).IsValid);

        // 2. ThreatIntelParser wraps malformed STIX/MISP JSON into InvalidDataException and honours MISP to_ids: 0 / "false"
        var parser = new ThreatIntelParser();
        Assert.Throws<InvalidDataException>(() => parser.ParseContent("{broken", "stix"));
        Assert.Throws<InvalidDataException>(() => parser.ParseContent("{broken", "misp"));

        var mispJson = """
        {
          "Event": {
            "info": "Test",
            "Attribute": [
              { "value": "keep.example", "type": "domain", "to_ids": true },
              { "value": "skip-zero.example", "type": "domain", "to_ids": 0 },
              { "value": "skip-str.example", "type": "domain", "to_ids": "false" }
            ]
          }
        }
        """;
        var mispParsed = parser.ParseContent(mispJson, "misp");
        var kept = Assert.Single(mispParsed);
        Assert.Equal("keep.example", kept.RawValue);

        // 3. CsvHelper / ReadCsvRow skips stray trailing characters after closing quote instead of splitting them into a bogus extra row
        var csvRows = CsvHelper.ParseRows("a,b\n\"cell1\"stray,cell2\nx,y\n");
        Assert.Equal(3, csvRows.Count);
        Assert.Equal(["cell1", "cell2"], csvRows[1]);
        Assert.Equal(["x", "y"], csvRows[2]);

        // 4. ExchangeDomainLoader rejects trailing-hyphen punycode TLDs, wraps malformed JSON/YAML in InvalidDataException, and unescapes STIX literals in a single pass
        Assert.False(ExchangeDomainLoader.IsValidDomain("evil.xn--p1ai-"));
        Assert.True(ExchangeDomainLoader.IsValidDomain("evil.xn--p1ai"));
        Assert.Throws<InvalidDataException>(() => ExchangeDomainLoader.ParseContent("{broken", ".json", "bad.json"));
        Assert.Throws<InvalidDataException>(() => ExchangeDomainLoader.ParseContent("domains: [unterminated", ".yaml", "bad.yaml"));

        var stixUrlJson = """
        {
          "type": "bundle",
          "objects": [
            { "type": "indicator", "pattern": "[url:value = 'https://evil.example/p\\\\\\'q']" }
          ]
        }
        """;
        var exUrls = ExchangeDomainLoader.ParseContent(stixUrlJson, ".json", "stix.json", new ExchangeDomainParseOptions { ListType = "Url" });
        var exUrl = Assert.Single(exUrls);
        Assert.Equal(@"https://evil.example/p\'q", exUrl.Value);
    }

    [Fact]
    public void Pass53_KustoSchemaValidatorAndDiscoveryHardening()
    {
        // 1. CheckRe2Compatibility respects escaped ']' inside character classes (no false positive on [\\](?=foo)])
        Assert.Null(KustoSchemaValidator.CheckRe2Compatibility(@"[\](?=foo)]"));
        Assert.Null(KustoSchemaValidator.CheckRe2Compatibility(@"[\1]"));
        Assert.NotNull(KustoSchemaValidator.CheckRe2Compatibility(@"[\]a](?=foo)"));
        Assert.NotNull(KustoSchemaValidator.CheckRe2Compatibility(@"(?>abc)"));

        // 2. ValidateKql does not raise false-positive DR-KQL-004 for 'search *' inside comments or string literals,
        //    while still flagging real 'search *' statements
        var commentRep = new ValidationReport();
        KustoSchemaValidator.ValidateKql("SecurityEvent\n// do not use search * here\n| where Message != 'search *'\n| take 5", "AnalyticRule", "NoFalseSearchStar", "r.yaml", commentRep);
        Assert.DoesNotContain(commentRep.Issues, i => i.Code == "DR-KQL-004");

        var realRep = new ValidationReport();
        KustoSchemaValidator.ValidateKql("search * | take 5", "AnalyticRule", "RealSearchStar", "r.yaml", realRep);
        Assert.Contains(realRep.Issues, i => i.Code == "DR-KQL-004");

        // 3. LoadSchemaCache wraps malformed JSON into InvalidDataException with file path context
        var dir = Directory.CreateTempSubdirectory("drover-pass53-").FullName;
        try
        {
            var badSchema = Path.Combine(dir, "bad-schema.json");
            File.WriteAllText(badSchema, "{broken");
            var ex = Assert.Throws<InvalidDataException>(() => KustoSchemaValidator.LoadSchemaCache(badSchema));
            Assert.Contains("bad-schema.json", ex.Message);

            // The layout older PowerShell exports used loads the same as the CLI's own
            var psSchema = Path.Combine(dir, "ps-schema.json");
            File.WriteAllText(psSchema, """{"WorkspaceName":"w","ExportedAt":"2026-12-28T00:00:00.0000000+00:00","Tables":{"SecurityEvent":{"Account":"string","EventID":"int"}}}""");
            var table = Assert.Single(KustoSchemaValidator.LoadSchemaCache(psSchema).Tables);
            Assert.Equal("SecurityEvent", table.Name);
            Assert.Equal(["Account:string", "EventID:int"], table.Columns.Select(c => $"{c.Name}:{c.Type}"));
            var saved = Path.Combine(dir, "saved.json");
            KustoSchemaValidator.SaveSchemaCache(KustoSchemaValidator.LoadSchemaCache(psSchema), saved);
            Assert.Equal(2, Assert.Single(KustoSchemaValidator.LoadSchemaCache(saved).Tables).Columns.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Pass54_AsimDefenderUpstreamAndFleetHardening()
    {
        // 1. AsimLinter handles KQL verbatim string defaults with trailing backslashes and braces
        var ps = AsimLinter.ParseFunctionParameters(@"path:string=@'c:\', cfg:dynamic=dynamic({'a':1,'b':2}), disabled:bool=false");
        Assert.Equal(3, ps.Count);
        Assert.Equal("path", ps[0].Name);
        Assert.Equal("@'c:\\'", ps[0].Default);
        Assert.Equal("cfg", ps[1].Name);
        Assert.Equal("disabled", ps[2].Name);

        // 2. DefenderReadinessChecker inspects nested RawJson Boolean automation conditions
        var autoWithNested = new AutomationRuleDefinition
        {
            DisplayName = "Nested Defender Break",
            Conditions =
            [
                new AutomationRuleCondition
                {
                    ConditionType = "Boolean",
                    RawJson = """
                    {
                      "conditionType": "Boolean",
                      "conditionProperties": {
                        "operator": "Or",
                        "innerConditions": [
                          { "conditionType": "Property", "conditionProperties": { "propertyName": "IncidentProviderName", "operator": "Equals", "propertyValues": ["Azure Sentinel"] } },
                          { "conditionType": "Property", "conditionProperties": { "propertyName": "IncidentDescription", "operator": "Contains", "propertyValues": ["phish"] } }
                        ]
                      }
                    }
                    """
                }
            ]
        };
        var defRep = DefenderReadinessChecker.Check([], [autoWithNested]);
        Assert.Contains(defRep.Issues, i => i.Code == "DR-DEF-010");
        Assert.Contains(defRep.Issues, i => i.Code == "DR-DEF-011");

        // 3. UpstreamContentChecker treats ThreatIntelligenceIndicator / case-insensitive ThreatIntelIndicators as GCC-safe alongside Defender XDR tables
        var tiJoinRule = new AnalyticRuleDefinition
        {
            Id = "gcc-ti-1",
            DisplayName = "GCC TI Join",
            Severity = "Medium",
            Query = "DeviceNetworkEvents | join kind=inner (threatintelligenceindicator) on $left.RemoteIP == $right.NetworkIP"
        };
        var verdicts = UpstreamContentChecker.Check([tiJoinRule], null, new UpstreamContentChecker.Options { Gcc = true });
        Assert.DoesNotContain(Assert.Single(verdicts).Issues, i => i.Code == "DR-UP-002");

        // 4. MultiWorkspaceOrchestrator wraps bad targets YAML into InvalidDataException and isolates invalid target Cloud inside ExecuteFleetAsync
        var dir = Directory.CreateTempSubdirectory("drover-pass54-").FullName;
        try
        {
            var badTargets = Path.Combine(dir, "bad-targets.yaml");
            await File.WriteAllTextAsync(badTargets, "targets: [unterminated");
            Assert.Throws<InvalidDataException>(() => MultiWorkspaceOrchestrator.LoadTargetsFile(badTargets));

            var fleet = new MultiWorkspaceOrchestrator();
            var manifest = new DroverManifest { Name = "fleet-test" };
            var targets = new List<WorkspaceTargetConfig>
            {
                new() { Name = "bad-cloud", SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-bad", Cloud = "MarsCloud" },
                new() { Name = "good-ws", SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-good", Cloud = "AzurePublic" }
            };
            var outcomes = await fleet.ExecuteFleetAsync(manifest, dir, targets, t => new InMemorySentinelClient(t.SubscriptionId, t.ResourceGroupName, t.WorkspaceName), planOnly: true, new DeployOptions());
            Assert.Equal(2, outcomes.Count);
            Assert.False(outcomes.Single(o => o.WorkspaceName == "ws-bad").Succeeded);
            Assert.Contains("Unknown", outcomes.Single(o => o.WorkspaceName == "ws-bad").ErrorMessage ?? "");
            Assert.True(outcomes.Single(o => o.WorkspaceName == "ws-good").Succeeded);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Pass55_TokenProviderKqlSearchInAndCoverageHardening()
    {
        // 1. AzureIdentityTokenProvider resolves sovereign .us / .cn endpoints and guards ParseAzureCliTokenJson against bad JSON / overflowed unix timestamps
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureGovernment, AzureIdentityTokenProvider.ResolveAuthorityHost("https://outlook.office365.us"));
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureGovernment, AzureIdentityTokenProvider.ResolveAuthorityHost("https://api.loganalytics.us"));
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureChina, AzureIdentityTokenProvider.ResolveAuthorityHost("https://api.loganalytics.azure.cn"));
        Assert.Null(AzureIdentityTokenProvider.ParseAzureCliTokenJson("not-json"));
        var parsedOverflow = AzureIdentityTokenProvider.ParseAzureCliTokenJson("""{"accessToken":"tok","expires_on":9999999999999999}""");
        Assert.NotNull(parsedOverflow);
        Assert.Equal("tok", parsedOverflow!.Value.Token);

        // 2. KqlDependencyExtractor extracts tables from 'search in (TableA, TableB) ...'
        var deps = KqlDependencyExtractor.Extract("search in (SecurityEvent, Syslog) \"mimikatz\"");
        Assert.Contains("SecurityEvent", deps.Tables);
        Assert.Contains("Syslog", deps.Tables);

        // 3. CoverageReporter.RenderMarkdown escapes pipes and newlines in title/tactics
        var md = Drover.Core.Reporting.CoverageReporter.RenderMarkdown(
            [new AnalyticRuleDefinition { DisplayName = "R1", Enabled = true, Tactics = ["Execution|Bad"], Techniques = ["T1059"] }],
            "Prod | Workspace");
        Assert.Contains("Prod \\| Workspace", md);
        Assert.Contains("| Execution\\|Bad |", md);
    }

    [Fact]
    public async Task Pass56_CloudEndpointsApplyDiffRedactKqlAndExchangeFilterHardening()
    {
        // 1. Trailing-slash ARM & Exchange endpoints + HTTPS enforcement on AdminApiEndpointOverride
        Assert.Equal("https://management.azure.com", SentinelWorkspaceTarget.ResolveManagementEndpoint("https://management.azure.com/"));
        Assert.Equal("https://management.usgovcloudapi.net", SentinelWorkspaceTarget.ResolveManagementEndpoint("https://management.usgovcloudapi.net/"));
        Assert.Equal("https://management.chinacloudapi.cn", SentinelWorkspaceTarget.ResolveManagementEndpoint("https://management.chinacloudapi.cn/"));

        Assert.Equal("https://outlook.office365.us", new ExchangeTenantTarget { Cloud = "https://outlook.office365.us/" }.AdminApiEndpoint);
        Assert.Equal("http://127.0.0.1:8080", new ExchangeTenantTarget { AdminApiEndpointOverride = "http://127.0.0.1:8080/" }.AdminApiEndpoint);
        Assert.Throws<ArgumentException>(() => new ExchangeTenantTarget { AdminApiEndpointOverride = "http://evil.example.com" }.AdminApiEndpoint);

        // 2. drover apply --dry-run --diff prints field & KQL diffs; --redact-kql redacts KQL in diffs and destructive previews
        var ruleId = "66666666-7777-8888-9999-aaaaaaaaaaaa";
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        client.AnalyticRules.Add(new AnalyticRuleDefinition
        {
            Id = ruleId, DisplayName = "Secret Query Rule", Severity = "Medium", Kind = "Scheduled",
            Query = "SecurityEvent | where Account == 'secret_old_token'", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
        });
        var updatedBundle = new DroverBundle
        {
            Name = "diff-bundle",
            AnalyticRules =
            [
                new AnalyticRuleDefinition
                {
                    Id = ruleId, DisplayName = "Secret Query Rule", Severity = "High", Kind = "Scheduled",
                    Query = "SecurityEvent | where Account == 'secret_new_token'", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
                }
            ]
        };

        using var outPlain = new StringWriter();
        using var errPlain = new StringWriter();
        var rcDiff = await Drover.Cli.Program.ExecuteDeployWithClientAsync(
            updatedBundle, client, "diff-test",
            new(StringComparer.OrdinalIgnoreCase) { ["dry-run"] = "true", ["diff"] = "true" },
            new DeployOptions { DryRun = true }, default, stdout: outPlain, stderr: errPlain);
        Assert.Equal(0, rcDiff);
        Assert.Contains("secret_new_token", outPlain.ToString());
        Assert.Contains("severity:", outPlain.ToString(), StringComparison.OrdinalIgnoreCase);

        using var outRedact = new StringWriter();
        using var errRedact = new StringWriter();
        var rcRedact = await Drover.Cli.Program.ExecuteDeployWithClientAsync(
            updatedBundle, client, "diff-test",
            new(StringComparer.OrdinalIgnoreCase) { ["dry-run"] = "true", ["diff"] = "true", ["redact-kql"] = "true" },
            new DeployOptions { DryRun = true }, default, stdout: outRedact, stderr: errRedact);
        Assert.Equal(0, rcRedact);
        Assert.DoesNotContain("secret_new_token", outRedact.ToString());
        Assert.Contains("REDACTED", outRedact.ToString(), StringComparison.OrdinalIgnoreCase);

        // Destructive Replace preview respects --redact-kql and exits 6 without writing
        var replaceBundle = new DroverBundle
        {
            Name = "replace-bundle",
            AnalyticRules =
            [
                new AnalyticRuleDefinition
                {
                    Id = ruleId, DisplayName = "Secret Query Rule", Severity = "High", Kind = "NRT",
                    Query = "SecurityEvent | where Account == 'nrt_secret_value'", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
                }
            ]
        };
        using var outDestr = new StringWriter();
        using var errDestr = new StringWriter();
        var rcDestr = await Drover.Cli.Program.ExecuteDeployWithClientAsync(
            replaceBundle, client, "replace-test",
            new(StringComparer.OrdinalIgnoreCase) { ["redact-kql"] = "true" },
            new DeployOptions { DryRun = false }, default, stdout: outDestr, stderr: errDestr);
        Assert.Equal(6, rcDestr);
        Assert.DoesNotContain("nrt_secret_value", errDestr.ToString());
        Assert.Empty(client.WriteCalls);

        // 3. Exchange list-blocked linear-time wildcard filter handles pathological patterns safely
        var exClient = new InMemoryExchangeOnlineClient();
        await exClient.BlockSendersAsync([
            new ExchangeBlockEntry { Value = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa.example", Notes = "IR-1" },
            new ExchangeBlockEntry { Value = "phish.contoso.test", Notes = "IR-2" }
        ]);
        var rcEx = await Drover.Cli.Program.RunExchangeListCoreAsync(
            exClient,
            new(StringComparer.OrdinalIgnoreCase) { ["filter"] = "*a*a*a*a*a*a*a*a*b", ["json"] = "true" },
            default);
        Assert.Equal(0, rcEx);
        Assert.True(Drover.Core.Converters.Sigma.SigmaConditionCompiler.WildcardMatch("*contoso*", "phish.contoso.test"));
        Assert.False(Drover.Core.Converters.Sigma.SigmaConditionCompiler.WildcardMatch("*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaa.example"));
    }

    [Fact]
    public async Task Pass57_DryRunGuardsPromoteSelfCheckAdoptExitCodeAndDriftRedactKql()
    {
        var dir = Directory.CreateTempSubdirectory("drover-p57-").FullName;
        try
        {
            // 1. templates lock --dry-run must NOT write solutions.lock to disk
            var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
            client.InstalledPackages.Add(new ContentHubPackageInfo { ContentId = "pkg-1", DisplayName = "Pkg 1", Version = "1.0.0", IsInstalled = true, InstalledVersion = "1.0.0" });
            var lockPath = Path.Combine(dir, "solutions.lock");
            var rcLockDry = await Drover.Cli.Program.TemplatesCoreAsync(client, "lock", [], new(StringComparer.OrdinalIgnoreCase) { ["out"] = lockPath, ["dry-run"] = "true", ["json"] = "true" }, default);
            Assert.Equal(0, rcLockDry);
            Assert.False(File.Exists(lockPath));

            var rcLockLive = await Drover.Cli.Program.TemplatesCoreAsync(client, "lock", [], new(StringComparer.OrdinalIgnoreCase) { ["out"] = lockPath, ["json"] = "true" }, default);
            Assert.Equal(0, rcLockLive);
            Assert.True(File.Exists(lockPath));

            // 2. tuning catalog export --dry-run --json must NOT write file; tuning show --json returns usage error (exit 1)
            var fpOut = Path.Combine(dir, "fp.yaml");
            var rcFpDry = await Drover.Cli.Program.RunTuningForTestAsync(["catalog", "export", "--all", "--out", fpOut, "--dry-run", "--json"]);
            Assert.Equal(0, rcFpDry);
            Assert.False(File.Exists(fpOut));

            var rcShowMissing = await Drover.Cli.Program.RunTuningForTestAsync(["show", "--json"]);
            Assert.Equal(1, rcShowMissing);

            // 3. DriftCoreAsync --diff --redact-kql redacts KQL in diff output
            var ruleId = "77777777-8888-9999-aaaa-bbbbbbbbbbbb";
            client.AnalyticRules.Add(new AnalyticRuleDefinition
            {
                Id = ruleId, DisplayName = "Drift Secret Rule", Severity = "High", Kind = "Scheduled",
                Query = "SecurityEvent | where Account == 'live_secret_val'", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            });
            var bundle = new DroverBundle
            {
                Name = "drift-redact",
                AnalyticRules =
                [
                    new AnalyticRuleDefinition
                    {
                        Id = ruleId, DisplayName = "Drift Secret Rule", Severity = "High", Kind = "Scheduled",
                        Query = "SecurityEvent | where Account == 'repo_secret_val'", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
                    }
                ]
            };
            using var driftOut = new StringWriter();
            var rcDrift = await Drover.Cli.Program.DriftCoreAsync(
                client, bundle,
                new(StringComparer.OrdinalIgnoreCase) { ["diff"] = "true", ["redact-kql"] = "true" },
                default, stdout: driftOut);
            Assert.Equal(5, rcDrift);
            Assert.DoesNotContain("live_secret_val", driftOut.ToString());
            Assert.DoesNotContain("repo_secret_val", driftOut.ToString());
            Assert.Contains("REDACTED", driftOut.ToString(), StringComparison.OrdinalIgnoreCase);

            // 4. PromoteCoreAsync rejects promoting to the exact same workspace
            var rcSelfPromote = await Drover.Cli.Program.PromoteCoreAsync(client, client, ["Drift Secret Rule"], new(StringComparer.OrdinalIgnoreCase), default);
            Assert.Equal(1, rcSelfPromote);

            // 5. AdoptCoreAsync returns exit code 1 when an item fails overlay inversion (Succeeded == false)
            var adoptManifestPath = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(adoptManifestPath, "apiVersion: drover/v1\nname: adopt-test\nanalyticRules:\n  - ./rules\n");
            var adoptBundle = new DroverBundle
            {
                Name = "adopt-test",
                Overlays = new RuleOverlayFile
                {
                    Rules = { [ruleId] = new RuleOverlay { ReplaceQuery = "SecurityEvent | where Account == 'live_secret_val'" } }
                }
            };
            var rcAdoptFail = await Drover.Cli.Program.AdoptCoreAsync(
                client, adoptBundle,
                new DroverManifest { Name = "adopt-test", AnalyticRules = ["./rules"] },
                adoptManifestPath,
                new(StringComparer.OrdinalIgnoreCase) { ["dry-run"] = "true", ["json"] = "true" },
                default);
            Assert.Equal(1, rcAdoptFail);

            // 6. backup verify rejects plaintext http:// blob URLs with HTTPS error
            var rcInsecureBackup = await Drover.Cli.Program.Main(["backup", "verify", "http://acct.blob.core.windows.net/c/b.zip", "--json"]);
            Assert.Equal(1, rcInsecureBackup);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Pass59_TransitiveDependencyIndexRedactPlanMarkdownAndBackupNullManifest()
    {
        // 1. DependencyIndex resolves multi-level nested parsers and handles cycles safely
        var rules = new List<AnalyticRuleDefinition>
        {
            new() { Id = "r1", DisplayName = "ASIM Auth Rule", Enabled = true, Query = "imAuthWrapper() | where EventResult == 'Failure'" },
            new() { Id = "r2", DisplayName = "Cyclic Parser Rule", Enabled = true, Query = "CycleA() | take 5" }
        };
        var parsers = new List<KqlParserDefinition>
        {
            new() { Id = "p1", FunctionAlias = "imAuthWrapper", Query = "ASimAuthLeaf() | extend Src = 'ok'" },
            new() { Id = "p2", FunctionAlias = "ASimAuthLeaf", Query = "SigninLogs | project TimeGenerated, EventResult = ResultType" },
            new() { Id = "p3", FunctionAlias = "CycleA", Query = "CycleB() | union Syslog" },
            new() { Id = "p4", FunctionAlias = "CycleB", Query = "CycleA() | take 1" }
        };
        var tables = new List<TableInfo>
        {
            new() { Name = "SigninLogs", Plan = "Analytics" },
            new() { Name = "Syslog", Plan = "Analytics" }
        };
        var idx = DependencyIndex.Build(rules, [], parsers, [], tables, new(StringComparer.OrdinalIgnoreCase))
            .ToDictionary(u => u.Table, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("SigninLogs", idx.Keys);
        Assert.DoesNotContain("ASimAuthLeaf", idx.Keys);
        Assert.Contains(idx["SigninLogs"].References, r => r.DisplayName == "ASIM Auth Rule");
        Assert.Contains("Syslog", idx.Keys);
        Assert.Contains(idx["Syslog"].References, r => r.DisplayName == "Cyclic Parser Rule");

        // 2. RenderPlanMarkdown(plan, redactKql: true) redacts KQL diffs while keeping non-KQL diffs
        var plan = new DeploymentPlan
        {
            WorkspaceName = "ws-1",
            Items =
            [
                new PlanItem("AnalyticRule", "r-1", "Secret Rule", PlanOperation.Update, "Modified", null,
                [
                    new FieldDiff("severity", "Medium", "High"),
                    new FieldDiff("query", "SecurityEvent | where Account == 'secret_a'", "SecurityEvent | where Account == 'secret_b'", "--- a\n+++ b\n-secret_a\n+secret_b")
                ])
            ]
        };
        var mdPlain = Drover.Core.AzureDevOps.AzureDevOpsReporter.RenderPlanMarkdown(plan, redactKql: false);
        Assert.Contains("secret_b", mdPlain);
        var mdRedact = Drover.Core.AzureDevOps.AzureDevOpsReporter.RenderPlanMarkdown(plan, redactKql: true);
        Assert.DoesNotContain("secret_a", mdRedact);
        Assert.DoesNotContain("secret_b", mdRedact);
        Assert.Contains("[REDACTED KQL diff]", mdRedact);
        Assert.Contains("Medium", mdRedact);
        Assert.Contains("High", mdRedact);

        // 3. BackupService.Open throws InvalidDataException (not NullReferenceException) when apiVersion or files is null
        static byte[] MakeZip(string manifestJson)
        {
            using var ms = new MemoryStream();
            using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry(BackupService.ManifestName);
                using var sw = new StreamWriter(entry.Open());
                sw.Write(manifestJson);
            }
            return ms.ToArray();
        }
        Assert.Throws<InvalidDataException>(() => BackupService.Open(MakeZip("""{"apiVersion":null,"files":{}}""")));
        Assert.Throws<InvalidDataException>(() => BackupService.Open(MakeZip("""{"apiVersion":"drover-backup/1","files":null}""")));

        // 4. TemplateUpgradeService.LoadLock preserves case-insensitive lookup on Solutions and Templates after YAML deserialization
        var lockDir = Directory.CreateTempSubdirectory("drover-lock-ci-").FullName;
        try
        {
            var lockPath = Path.Combine(lockDir, "solutions.lock");
            File.WriteAllText(lockPath, "apiVersion: drover-lock/v1\nsolutions:\n  azuresentinel.sentinel-entraid: 3.1.0\ntemplates:\n  11111111-aaaa-bbbb-cccc-222222222222: 1.2.0\n");
            var loaded = TemplateUpgradeService.LoadLock(lockPath);
            Assert.True(loaded.Solutions.TryGetValue("AzureSentinel.Sentinel-EntraID", out var solVer));
            Assert.Equal("3.1.0", solVer);
            Assert.True(loaded.Templates.TryGetValue("11111111-AAAA-BBBB-CCCC-222222222222", out var tplVer));
            Assert.Equal("1.2.0", tplVer);
        }
        finally { Directory.Delete(lockDir, true); }
    }

    [Fact]
    public void Pass60_DeserializedCaseInsensitiveMapsAndEmptyYamlKeys()
    {
        var dir = Directory.CreateTempSubdirectory("drover-p60-").FullName;
        try
        {
            // 1. DroverStateManifest preserves case-insensitive lookups after JSON deserialization and handles null fields
            var statePath = Path.Combine(dir, "state.json");
            File.WriteAllText(statePath, """
            {
              "ApiVersion": "drover-state/v1",
              "Resources": null,
              "ThreatIntelFeeds": { "FeedAlpha": ["indicator--1"] },
              "UploadCheckpoints": { "FeedAlpha": { "FeedKey": "FeedAlpha", "UploadedCount": 10 } },
              "ExchangeBlockedEntries": { "sender": ["evil.example"] }
            }
            """);
            var state = ReconciliationEngine.LoadState(statePath);
            Assert.NotNull(state.Resources);
            Assert.True(state.ThreatIntelFeeds.TryGetValue("feedalpha", out var feedIds));
            Assert.Single(feedIds!);
            Assert.True(state.UploadCheckpoints.TryGetValue("FEEDALPHA", out var cp));
            Assert.Equal(10, cp!.UploadedCount);
            Assert.True(state.ExchangeBlockedEntries.TryGetValue("Sender", out var exItems));
            Assert.Contains("evil.example", exItems!);

            // 2. WorkspaceOverlayConfig preserves case-insensitive lookups after YAML deserialization in LoadBundle
            var rulesDir = Path.Combine(dir, "rules");
            Directory.CreateDirectory(rulesDir);
            File.WriteAllText(Path.Combine(rulesDir, "r1.yaml"),
                "id: 11111111-2222-3333-4444-555555555555\nname: Brute Force Login\nseverity: Low\nenabled: true\nquery: SecurityEvent | where EventID == 4625\nqueryFrequency: PT1H\nqueryPeriod: PT1H\n");
            File.WriteAllText(Path.Combine(dir, "dev-vip.csv"), "User\ndev@contoso.com\n");
            File.WriteAllText(Path.Combine(dir, "prod-vip.csv"), "User\nprod@contoso.com\n");

            var targetsPath = Path.Combine(dir, "targets.yaml");
            File.WriteAllText(targetsPath, """
            targets:
              - name: prod
                subscriptionId: sub-1
                resourceGroupName: rg-1
                workspaceName: ws-prod
                overlays:
                  ruleSeverityOverrides:
                    "brute force login": High
                  ruleEnableOverrides:
                    "11111111-2222-3333-4444-555555555555": false
                  watchlistPathOverrides:
                    "vip_users": "./prod-vip.csv"
            """);
            var targets = MultiWorkspaceOrchestrator.LoadTargetsFile(targetsPath);
            var prodOverlay = Assert.Single(targets).Overlays!;
            var manifestPath = Path.Combine(dir, "drover.yaml");
            File.WriteAllText(manifestPath, """
            apiVersion: drover/v1
            name: case-test
            analyticRules:
              - ./rules
            watchlists:
              - alias: VIP_Users
                path: ./dev-vip.csv
                itemsSearchKey: User
            """);
            var orch = new BundleOrchestrator();
            var bundle = orch.LoadBundle(orch.LoadManifest(manifestPath), dir, prodOverlay);
            var rule = Assert.Single(bundle.AnalyticRules);
            Assert.Equal("High", rule.Severity);
            Assert.False(rule.Enabled);
            var wl = Assert.Single(bundle.Watchlists);
            Assert.Equal("prod@contoso.com", wl.Items[0]["User"]?.ToString());

            // 3. Empty YAML keys (null values) in drover.yaml do not cause NullReferenceException
            var emptyKeysPath = Path.Combine(dir, "empty-keys.yaml");
            File.WriteAllText(emptyKeysPath, "apiVersion: drover/v1\nname: empty-keys\ndefaults:\nanalyticRules:\nwatchlists:\noverlays:\nskipLists:\n");
            var emptyBundle = orch.LoadBundleFromManifest(emptyKeysPath);
            Assert.Equal("empty-keys", emptyBundle.Name);
            Assert.Empty(emptyBundle.AnalyticRules);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Pass61_SigmaOverrideNullSafetyAndTaxiiErrorUrlRedaction()
    {
        // 1. SigmaMappingProfile.ApplyOverrides tolerates empty YAML sections and case-colliding keys, rejects new logSource missing table
        var profile = Drover.Core.Converters.Sigma.SigmaMappingProfile.Create("DefenderXDR");
        profile.ApplyOverrides("globalFieldMappings:\nlogSources:\n");
        profile.ApplyOverrides("logSources:\n  custom/audit:\n    table: CustomAudit_CL\n    fieldMappings:\n      UserName: Account_s\n      username: AccountLower_s\n");
        var customSrc = profile.Resolve(null, "custom", "audit");
        Assert.Equal("CustomAudit_CL", customSrc.Table);
        Assert.Equal("AccountLower_s", profile.MapField(customSrc, "USERNAME"));

        Assert.Throws<InvalidDataException>(() => profile.ApplyOverrides("logSources:\n  brand_new/source:\n    filterPredicate: \"Action == 'x'\"\n"));

        // 2. TaxiiClient redacts query string from HTTP/JSON error messages and treats MaxObjects=0 as default (not 1)
        var secretUrl = "https://taxii.example/api/collections/1/?api_key=super_secret_token_999";
        using var errHttp = new HttpClient(new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("unauthorized") }));
        using var errTaxii = new TaxiiClient(errHttp, maxRetries: 0);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            errTaxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = secretUrl }, new ThreatIntelParseOptions()));
        Assert.DoesNotContain("super_secret_token_999", ex.Message);
        Assert.Contains("https://taxii.example/api/collections/1/objects/", ex.Message);

        var pageCall = 0;
        using var multiHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            pageCall++;
            var json = pageCall == 1
                ? """{"more":true,"next":"p2","objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--11111111-1111-1111-1111-111111111111","pattern":"[ipv4-addr:value = '198.51.100.1']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z"}]}"""
                : """{"more":false,"objects":[{"type":"indicator","spec_version":"2.1","id":"indicator--22222222-2222-2222-2222-222222222222","pattern":"[ipv4-addr:value = '198.51.100.2']","pattern_type":"stix","valid_from":"2026-01-01T00:00:00Z"}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        }));
        using var multiTaxii = new TaxiiClient(multiHttp, maxRetries: 0);
        var pulled = await multiTaxii.PullCollectionAsync(new ThreatIntelSourceConfig { CollectionUrl = "https://taxii.example/api/collections/1", MaxObjects = 0 }, new ThreatIntelParseOptions());
        Assert.Equal(2, pulled.Count);
    }

    [Fact]
    public void Pass62_YaraCompactHexGlobalWarningAndMitreBoundaryNormalization()
    {
        var yara = """
            global rule GlobalCompactHexTest : APT1234 CERT2026 T1059_001 {
              meta:
                description = "Tests compact hex, global warning, and MITRE boundary/tactic normalization"
                mitre = "T1059.001, APT9999, T10599"
                tactic = "Defense Evasion, command_and_control, NotARealTactic"
              strings:
                $compact_ascii = { 6D696D696B61747A }
                $compact_wide  = { 6D0069006D0069006B00610074007A00 }
              condition:
                $compact_ascii or $compact_wide
            }
            """;
        var conv = new Drover.Core.Converters.Yara.YaraToSentinelConverter();
        var res = conv.ConvertSource(yara);
        var rule = Assert.Single(res.AnalyticRules);

        // 1. Compact space-less ASCII and UTF-16LE wide hex both extracted "mimikatz"
        Assert.Contains("mimikatz", rule.Query);
        Assert.Contains(rule.Warnings, w => w.Contains("embedded ASCII substring 'mimikatz'"));
        Assert.Contains(rule.Warnings, w => w.Contains("embedded UTF-16LE wide string 'mimikatz'"));

        // 2. Global rule emits explicit warning
        Assert.Contains(rule.Warnings, w => w.Contains("marked 'global'"));

        // 3. MITRE extraction respects word boundaries (no APT1234/CERT2026/T10599 false positives), captures sub-techniques, normalizes tactics
        Assert.Single(rule.Techniques);
        Assert.Equal("T1059", rule.Techniques[0]);
        Assert.Contains("T1059.001", rule.SubTechniques);
        Assert.Contains("DefenseEvasion", rule.Tactics);
        Assert.Contains("CommandAndControl", rule.Tactics);
        Assert.DoesNotContain("NotARealTactic", rule.Tactics);
        Assert.Contains(rule.Warnings, w => w.Contains("unrecognised MITRE tactic 'NotARealTactic'"));

        // 4. Converted rule passes ContentValidator with zero errors
        var val = new ContentValidator().ValidateBundle(new DroverBundle { Name = "yara-val", AnalyticRules = [rule] });
        Assert.True(val.IsValid, string.Join("; ", val.Issues.Select(i => $"{i.Code}: {i.Message}")));
    }

    [Fact]
    public async Task Pass63_StixUrlRegexOperatorsSha512MispFilenameBlob401AndLroRelativeLocation()
    {
        // 1. StixPatternValidator: reject hostless/malformed authority URLs, non-string MATCHES/LIKE/ISSUBSET RHS, and broken MATCHES regex
        Assert.False(StixPatternValidator.Validate("[url:value = 'http:///path']").IsValid);
        Assert.False(StixPatternValidator.Validate("[url:value = 'https:evil.example/a']").IsValid);
        Assert.False(StixPatternValidator.Validate("[url:value = 'https://evil..example/a']").IsValid);
        Assert.False(StixPatternValidator.Validate("[url:value = 'https://-bad.example/a']").IsValid);
        Assert.True(StixPatternValidator.Validate("[url:value = 'https://c2.evil.example/beacon?a=1']").IsValid);
        Assert.True(StixPatternValidator.Validate("[url:value = 'http://192.0.2.10:8080/stage']").IsValid);
        Assert.True(StixPatternValidator.Validate("[url:value = 'http://[2001:db8::1]/stage']").IsValid);
        Assert.True(StixPatternValidator.Validate("[url:value = 'http://localhost:8080/x']").IsValid);

        var nonStrMatches = StixPatternValidator.Validate("[domain-name:value MATCHES 123]");
        Assert.False(nonStrMatches.IsValid);
        Assert.True(nonStrMatches.IsSyntaxError);
        Assert.False(StixPatternValidator.Validate("[ipv4-addr:value ISSUBSET true]").IsValid);

        var badRegex = StixPatternValidator.Validate("[domain-name:value MATCHES '[unclosed']");
        Assert.False(badRegex.IsValid);
        Assert.False(badRegex.IsSyntaxError);
        Assert.Contains("Invalid regex", badRegex.ErrorMessage);
        Assert.True(StixPatternValidator.Validate("[domain-name:value MATCHES '^c2-[0-9]+\\\\.evil\\\\.example$']").IsValid);

        // 2. ThreatIntelParser: SHA-512 auto-detection & explicit hint, MISP filename mapping, UTC CSV timestamps
        var sha512 = new string('a', 128);
        var (kind512, pat512) = ThreatIntelParser.InferStixPattern(sha512);
        Assert.Equal("sha512", kind512);
        Assert.Equal($"[file:hashes.'SHA-512' = '{sha512}']", pat512);
        Assert.True(StixPatternValidator.Validate(pat512).IsValid);

        var mispJson = $$"""
        {
          "Event": {
            "info": "Test MISP",
            "Attribute": [
              { "type": "filename", "value": "dropper.xyz", "to_ids": true },
              { "type": "sha512", "value": "{{sha512.ToUpperInvariant()}}", "to_ids": true }
            ]
          }
        }
        """;
        var parser = new ThreatIntelParser();
        var mispItems = parser.ParseContent(mispJson, "misp");
        Assert.Equal(2, mispItems.Count);
        Assert.Contains(mispItems, i => i.IndicatorKind == "filename" && i.Pattern == "[file:name = 'dropper.xyz']");
        Assert.Contains(mispItems, i => i.IndicatorKind == "sha512" && i.Pattern == $"[file:hashes.'SHA-512' = '{sha512}']");

        var csv = "indicator,valid_from,valid_until\n198.51.100.7,2026-01-15,2026-02-15\n";
        var csvItems = parser.ParseContent(csv, "csv");
        Assert.Single(csvItems);
        Assert.Equal(TimeSpan.Zero, csvItems[0].ValidFrom.Offset);
        Assert.Equal(TimeSpan.Zero, csvItems[0].ValidUntil!.Value.Offset);

        // 3. AzureBlobStore: China endpoint detection + 401 token refresh after transient 503 retry
        var chinaUri = AzureBlobStore.BuildContainerUri("secopsbackups", "sentinel", "https://management.china.example");
        Assert.Equal("https://secopsbackups.blob.core.chinacloudapi.cn/sentinel", chinaUri.AbsoluteUri);

        var blobCalls = 0;
        var invalidations = 0;
        var tokProv = new TrackingTokenProvider(() => invalidations++);
        using var blobHttp = new HttpClient(new StubHttpHandler(_ =>
        {
            blobCalls++;
            if (blobCalls == 1) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (blobCalls == 2) return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
        }));
        using var blobStore = new AzureBlobStore(new Uri("https://acct.blob.core.windows.net/backups"), tokProv, blobHttp);
        var bytes = await blobStore.DownloadAsync("snap.zip");
        Assert.Equal(new byte[] { 1, 2, 3 }, bytes);
        Assert.Equal(3, blobCalls);
        Assert.Equal(1, invalidations);

        // 4. SentinelRestClient: relative Azure-AsyncOperation LRO path resolved safely against management endpoint
        var lroCalls = 0;
        using var armHttp = new HttpClient(new StubHttpHandler(req =>
        {
            lroCalls++;
            if (req.Method == HttpMethod.Put)
            {
                var r = new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("{}") };
                r.Headers.TryAddWithoutValidation("Azure-AsyncOperation", "/subscriptions/sub-1/providers/Microsoft.SecurityInsights/operations/op-1?api-version=2024-03-01");
                return r;
            }
            Assert.Equal("https://management.azure.com/subscriptions/sub-1/providers/Microsoft.SecurityInsights/operations/op-1?api-version=2024-03-01", req.RequestUri!.AbsoluteUri);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"status":"Succeeded"}""") };
        }));
        var target = new SentinelWorkspaceTarget { SubscriptionId = "sub-1", ResourceGroupName = "rg-1", WorkspaceName = "ws-1" };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("fake-token"), armHttp,
            new SentinelClientOptions { MaxRetries = 0, LroPollInterval = TimeSpan.FromMilliseconds(1) });
        await client.PutRawResourceAsync(RawResourceKinds.Settings, "ueba", new JsonObject { ["kind"] = "Ueba", ["properties"] = new JsonObject() });
        Assert.Equal(2, lroCalls);

        // 5. drover apply ParseOptions accepts --redact-ti=false
        var parsedApply = Drover.Cli.Program.ParseOptions(["--redact-ti=false", "--diff"], ["dry-run", "yes", "auto-approve", "diff", "redact-ti", "redact-kql", "json", "ado", "skip-validation", "force", "prune", "check-rbac", "sync-revocations", "skip-existing-enabled"], ["html"]);
        Assert.Equal("false", parsedApply["redact-ti"]);
    }

    [Fact]
    public async Task Pass64_WatchlistMetadataDriftRedactMdExchangeCrossListTypePruneSovereignExportAndAstRename()
    {
        // 1. DriftService reports watchlist metadata drift even when items match, AND redacts KQL in RenderMarkdown when redactKql=true
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-drift");
        await client.UpsertWatchlistAsync(new WatchlistDefinition
        {
            Alias = "vip_users", DisplayName = "Old Portal Name", Description = "Old desc", ItemsSearchKey = "User",
            Items = [new(StringComparer.OrdinalIgnoreCase) { ["User"] = "alice@contoso.com" }]
        });
        await client.UpsertAnalyticRuleAsync(new AnalyticRuleDefinition
        {
            Id = "99999999-aaaa-bbbb-cccc-000000000064", DisplayName = "Secret Query Rule", Kind = "Scheduled",
            Severity = "High", Enabled = true, Query = "SecurityEvent | where Account == 'live_secret'"
        });

        var bundle = new DroverBundle
        {
            Name = "drift-meta",
            Watchlists = [new WatchlistDefinition
            {
                Alias = "vip_users", DisplayName = "Repo VIP Users", Description = "Old desc", ItemsSearchKey = "User",
                Items = [new(StringComparer.OrdinalIgnoreCase) { ["User"] = "alice@contoso.com" }]
            }],
            AnalyticRules = [new AnalyticRuleDefinition
            {
                Id = "99999999-aaaa-bbbb-cccc-000000000064", DisplayName = "Secret Query Rule", Kind = "Scheduled",
                Severity = "High", Enabled = true, Query = "SecurityEvent | where Account == 'repo_secret'"
            }]
        };
        var drift = await DriftService.DetectAsync(bundle, client, new DriftOptions());
        var wlDrift = Assert.Single(drift.Items, i => i.ResourceType == "Watchlist");
        Assert.Equal(DriftKind.Modified, wlDrift.Kind);
        Assert.Contains("displayName", wlDrift.Detail);

        var redactedMd = DriftService.RenderMarkdown(drift, redactKql: true);
        Assert.Contains("[REDACTED KQL diff]", redactedMd);
        Assert.DoesNotContain("live_secret", redactedMd);
        Assert.DoesNotContain("repo_secret", redactedMd);

        var unredactedMd = DriftService.RenderMarkdown(drift, redactKql: false);
        Assert.Contains("repo_secret", unredactedMd);

        // 2. ExchangeBlockService offline plan respects active listType isolation (does not schedule Url deletes when syncing Sender) and rejects negative MaxChanges
        var exClient = new InMemoryExchangeOnlineClient("contoso.onmicrosoft.com");
        var tmpDir = Path.Combine(Path.GetTempPath(), $"drover-p64-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var seedState = new DroverStateManifest
            {
                ExchangeBlockedEntries = new(StringComparer.OrdinalIgnoreCase)
                {
                    ["Sender"] = ["bad.example", "removed.example"],
                    ["Url"] = ["https://phish.example/login"]
                }
            };
            var onlySenders = new List<ExchangeBlockEntry> { new() { Value = "bad.example", ListType = "Sender" } };
            var offlinePlan = await ExchangeBlockService.BuildPlanAsync(onlySenders, client: null, seedState, new ExchangeSyncOptions { Prune = true, ListType = "Sender" });
            Assert.Contains(offlinePlan.Items, i => i.Operation == PlanOperation.Delete && i.DisplayName == "removed.example");
            Assert.DoesNotContain(offlinePlan.Items, i => i.DisplayName == "https://phish.example/login");

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                ExchangeBlockService.ApplyAsync(onlySenders, exClient, new ExchangeSyncOptions { MaxChanges = -1 }));

            // 3. ExportWorkspaceBundleAsync preserves sovereign AzureUSGovernment cloud in drover.yaml
            var govClient = new InMemorySentinelClient("sub-gov", "rg-gov", "ws-gov");
            govClient.Target.ManagementEndpoint = SentinelWorkspaceTarget.ResolveManagementEndpoint("AzureUSGovernment");
            var exportDir = Path.Combine(tmpDir, "gov-export");
            var exportedManifestPath = await new BundleOrchestrator().ExportWorkspaceBundleAsync(govClient, exportDir);
            var exportedManifest = new BundleOrchestrator().LoadManifest(exportedManifestPath);
            Assert.Equal("AzureUSGovernment", exportedManifest.Workspace?.Cloud);

            // 4. BundleOrchestrator deduplicates overlapping parser/hunting glob entries
            var parsersDir = Path.Combine(tmpDir, "parsers");
            Directory.CreateDirectory(parsersDir);
            File.WriteAllText(Path.Combine(parsersDir, "p1.yaml"), "functionAlias: MyParser\ndisplayName: My Parser\nquery: SigninLogs | take 1\n");
            var dupBundle = new BundleOrchestrator().LoadBundle(new DroverManifest
            {
                Name = "dup-test",
                Parsers = ["./parsers", "./parsers/*.yaml"]
            }, tmpDir);
            Assert.Single(dupBundle.Parsers);
        }
        finally { Directory.Delete(tmpDir, true); }

        // 5. TableMigrationService.ProposeRewrite uses KQL AST tokens: renames identifiers without corrupting string literals or comments
        var migration = new TableMigration
        {
            From = "LegacyTable_CL", To = "ModernTable_CL", Rewrite = "rename",
            Columns = new(StringComparer.OrdinalIgnoreCase) { ["OldCol_s"] = "NewCol" }
        };
        var kqlIn = "// LegacyTable_CL comment mentions OldCol_s\nLegacyTable_CL\n| where OldCol_s == \"LegacyTable_CL OldCol_s\"\n| project OldCol_s";
        var kqlOut = TableMigrationService.ProposeRewrite(kqlIn, migration)!;
        Assert.Contains("// LegacyTable_CL comment mentions OldCol_s", kqlOut);
        Assert.Contains("\"LegacyTable_CL OldCol_s\"", kqlOut);
        Assert.Contains("\nModernTable_CL\n", kqlOut);
        Assert.Contains("| where NewCol ==", kqlOut);
        Assert.Contains("| project NewCol", kqlOut);
    }

    [Fact]
    public void Pass66_LoaderErrorWrappingSidecarWarningsExchangeUrlsAndParserGuards()
    {
        var tmpDir = Directory.CreateTempSubdirectory("drover-pass66-").FullName;
        try
        {
            // 1. Malformed YAML/JSON in all content loaders throws InvalidDataException (CLI exit code 2) with file path
            var badRuleYaml = Path.Combine(tmpDir, "bad-rule.yaml");
            File.WriteAllText(badRuleYaml, "displayName: Bad\n\tbroken: [1");
            var exRuleYaml = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAnalyticRules(badRuleYaml));
            Assert.Contains("bad-rule.yaml", exRuleYaml.Message);

            var badRuleJson = Path.Combine(tmpDir, "bad-rule.json");
            File.WriteAllText(badRuleJson, "{broken");
            var exRuleJson = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAnalyticRules(badRuleJson));
            Assert.Contains("bad-rule.json", exRuleJson.Message);

            var badHuntYaml = Path.Combine(tmpDir, "bad-hunt.yaml");
            File.WriteAllText(badHuntYaml, "displayName: [unclosed");
            var exHuntYaml = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadHuntingQueries(badHuntYaml));
            Assert.Contains("bad-hunt.yaml", exHuntYaml.Message);

            var badHuntJson = Path.Combine(tmpDir, "bad-hunt.json");
            File.WriteAllText(badHuntJson, "{broken");
            var exHuntJson = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadHuntingQueries(badHuntJson));
            Assert.Contains("bad-hunt.json", exHuntJson.Message);

            var badAutoJson = Path.Combine(tmpDir, "bad-auto.json");
            File.WriteAllText(badAutoJson, "{broken");
            var exAutoJson = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAutomationRule(badAutoJson));
            Assert.Contains("bad-auto.json", exAutoJson.Message);

            var badAutoYaml = Path.Combine(tmpDir, "bad-auto.yaml");
            File.WriteAllText(badAutoYaml, "displayName: [unclosed");
            var exAutoYaml = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadAutomationRule(badAutoYaml));
            Assert.Contains("bad-auto.yaml", exAutoYaml.Message);

            var badParserYaml = Path.Combine(tmpDir, "bad-parser.yaml");
            File.WriteAllText(badParserYaml, "functionAlias: [unclosed");
            var exParserYaml = Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadParser(badParserYaml));
            Assert.Contains("bad-parser.yaml", exParserYaml.Message);

            // 2. Malformed watchlist sidecar surfaces warning instead of silent swallow
            var wlCsv = Path.Combine(tmpDir, "vip.csv");
            var wlSidecar = Path.Combine(tmpDir, "vip.meta.yaml");
            File.WriteAllText(wlCsv, "User,Tier\nalice@example.com,1\n");
            File.WriteAllText(wlSidecar, "alias: [unclosed");
            var sidecarWarnings = new List<string>();
            var wls = ContentLoaders.LoadWatchlistsFromFiles([wlCsv, wlSidecar], onWarning: sidecarWarnings.Add);
            Assert.Single(wls);
            Assert.Contains(sidecarWarnings, w => w.Contains("vip.meta.yaml") && w.Contains("invalid watchlist sidecar", StringComparison.OrdinalIgnoreCase));
        }
        finally { Directory.Delete(tmpDir, true); }

        // 3. ExchangeDomainLoader accepts email-dst in CSV and urls container in YAML/JSON + headerless YAML detection
        var csvEmailDst = "indicator,type\nphish@evil.example,email-dst\n198.51.100.5,ip-dst\n";
        var parsedCsv = ExchangeDomainLoader.ParseContent(csvEmailDst, "csv");
        var emailEntry = Assert.Single(parsedCsv);
        Assert.Equal("phish@evil.example", emailEntry.Value);

        var yamlUrls = "urls:\n  - https://evil.example/login\n";
        var parsedYamlUrls = ExchangeDomainLoader.ParseContent(yamlUrls, "", options: new ExchangeDomainParseOptions { ListType = "Url" });
        Assert.Equal("https://evil.example/login", Assert.Single(parsedYamlUrls).Value);

        var jsonUrls = """{"listType":"Url","urls":["https://phish.example/reset"]}""";
        var parsedJsonUrls = ExchangeDomainLoader.ParseContent(jsonUrls, "json");
        Assert.Equal("https://phish.example/reset", Assert.Single(parsedJsonUrls).Value);

        // 4. YaraParser.TryFindRuleHeader ignores non-modifier prefix text like include "rule foo { ... }"
        var yaraWithFakeInclude = """
            include "rule FakeRule { condition: true }"
            private rule RealRule {
              strings:
                $a = "beacon"
              condition:
                $a
            }
            """;
        var parsedYara = Drover.Core.Converters.Yara.YaraParser.Parse(yaraWithFakeInclude);
        var onlyRule = Assert.Single(parsedYara);
        Assert.Equal("RealRule", onlyRule.Name);
        Assert.True(onlyRule.IsPrivate);

        // 5. SigmaConditionCompiler.ExpandQuantifier rejects n > matched.Count and simplifies n == matched.Count to 'and'
        var sels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["sel_a"] = "A == 1", ["sel_b"] = "B == 2" };
        var overEx = Assert.Throws<InvalidOperationException>(() => Drover.Core.Converters.Sigma.SigmaConditionCompiler.Compile("3 of sel_*", sels));
        Assert.Contains("requires 3 matches", overEx.Message);
        var exact = Drover.Core.Converters.Sigma.SigmaConditionCompiler.Compile("2 of sel_*", sels);
        Assert.Equal("((A == 1) and (B == 2))", exact.WhereExpression);

        // 6. CLI help advertises --redact-ti on apply and uses Australian English 'artefact'
        var applyHelp = Drover.Cli.Program.GetCommandHelp("apply")!;
        Assert.Contains("--redact-ti", applyHelp);
        var planHelp = Drover.Cli.Program.GetCommandHelp("plan")!;
        Assert.Contains("artefact", planHelp);
    }

    [Fact]
    public async Task Pass67_TiValidationRedactionAcrossJUnitMarkdownAdoAndJsonDiffs()
    {
        // 1. drover ti add validates --tlp (exit 1) and STIX 2.1 patterns before upload (exit code 2 on invalid input, zero uploads)
        var client = new InMemorySentinelClient("sub-1", "rg-1", "ws-1");
        var badTlpExit = await Drover.Cli.Program.RunTiCoreAsync(client, "add", ["198.51.100.7"], new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["tlp"] = "TLP:INVALID" }, default);
        Assert.Equal(1, badTlpExit);
        Assert.Empty(client.WriteCalls);

        var tmpDir = Directory.CreateTempSubdirectory("drover-pass67-").FullName;
        try
        {
            var badStixFile = Path.Combine(tmpDir, "bad-stix.json");
            File.WriteAllText(badStixFile, """{"type":"bundle","objects":[{"type":"indicator","pattern":"[url:value = 'http:///missing-host']"}]}""");
            var badStixExit = await Drover.Cli.Program.RunTiCoreAsync(client, "add", [], new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["file"] = badStixFile }, default);
            Assert.Equal(2, badStixExit);
            Assert.Empty(client.WriteCalls);

            var sha512 = new string('f', 128);
            var okExit = await Drover.Cli.Program.RunTiCoreAsync(client, "add", [sha512], new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["tlp"] = "TLP:AMBER" }, default);
            Assert.Equal(0, okExit);
            Assert.Contains("ThreatIntel:1", client.WriteCalls);
        }
        finally { Directory.Delete(tmpDir, true); }

        // 2. TLP:RED / TLP:AMBER+STRICT redaction across JUnit XML, ADO logging commands, and Plan Markdown
        var redInd = new ThreatIntelIndicator { Name = "secret-red.example", RawValue = "secret-red.example", Pattern = "[url:value = 'http:///secret-red.example']", TlpLevel = "TLP:RED", Confidence = 90 };
        var greenInd = new ThreatIntelIndicator { Name = "public-green.example", RawValue = "public-green.example", Pattern = "[url:value = 'http:///public-green.example']", TlpLevel = "TLP:GREEN", Confidence = 80 };
        var tiBundle = new DroverBundle { Name = "ti-redaction", ThreatIntelIndicators = [redInd, greenInd] };
        var tiReport = new ContentValidator().ValidateBundle(tiBundle);
        Assert.False(tiReport.IsValid);

        var sensitiveTi = Drover.Core.AzureDevOps.AzureDevOpsReporter.CollectSensitiveThreatIntelNames(tiBundle);
        Assert.Contains("secret-red.example", sensitiveTi);
        Assert.DoesNotContain("public-green.example", sensitiveTi);

        var junit = Drover.Core.AzureDevOps.AzureDevOpsReporter.BuildJUnitXml(tiBundle, tiReport, redactThreatIntel: true);
        Assert.DoesNotContain("secret-red.example", junit);
        Assert.Contains("REDACTED - TLP:RED", junit);
        Assert.Contains("public-green.example", junit);

        var adoOut = new StringWriter();
        Drover.Core.AzureDevOps.AzureDevOpsReporter.WriteValidationLoggingCommands(tiReport, adoOut, sensitiveTi);
        var adoText = adoOut.ToString();
        Assert.DoesNotContain("secret-red.example", adoText);
        Assert.Contains("[REDACTED - sensitive TLP]", adoText);
        Assert.Contains("public-green.example", adoText);

        var planMd = Drover.Core.AzureDevOps.AzureDevOpsReporter.RenderPlanMarkdown(new DeploymentPlan { WorkspaceName = "ws-1", Validation = tiReport }, redactKql: false, sensitiveThreatIntelNames: sensitiveTi);
        Assert.DoesNotContain("secret-red.example", planMd);
        Assert.Contains("[REDACTED - sensitive TLP]", planMd);
        Assert.Contains("public-green.example", planMd);

        // 3. HandleUnhandledException maps InvalidOperationException wrapping YamlException to exit code 2
        var yamlWrapped = new InvalidOperationException("Failed to parse overlay file 'ov.yaml'", new YamlDotNet.Core.YamlException("bad yaml"));
        Assert.Equal(2, Drover.Cli.Program.HandleUnhandledException(yamlWrapped, jsonMode: false));

        // 4. DoctorService uses Australian English 'catalogue' for missing Content Hub package
        var docFindings = await DoctorService.CheckInstallAsync(new InMemorySentinelClient("sub-1", "rg-1", "ws-1"), "missing-pkg");
        Assert.Contains(docFindings, f => f.Code == "DR-INS-001" && f.Message.Contains("catalogue"));
    }

    [Fact]
    public void Pass68_WatchlistBulkLoaderIsolatesPerFileErrorsWhenCallbackSupplied()
    {
        var tmpDir = Directory.CreateTempSubdirectory("drover-pass68-").FullName;
        try
        {
            var badJson = Path.Combine(tmpDir, "01-bad.json");
            var goodCsv = Path.Combine(tmpDir, "02-good.csv");
            File.WriteAllText(badJson, "{broken");
            File.WriteAllText(goodCsv, "User,Tier\nalice@example.com,1\n");

            var errors = new List<(string File, Exception Ex)>();
            var loaded = ContentLoaders.LoadWatchlistsFromFiles([badJson, goodCsv], onError: (f, ex) => errors.Add((f, ex)));
            var ok = Assert.Single(loaded);
            Assert.Equal("w_02_good", ok.Alias);
            var err = Assert.Single(errors);
            Assert.Contains("01-bad.json", err.File);
            Assert.IsType<InvalidDataException>(err.Ex);

            // Without onError callback, malformed watchlist JSON still fails fast with InvalidDataException
            Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadWatchlistsFromFiles([badJson, goodCsv]));
        }
        finally { Directory.Delete(tmpDir, true); }
    }

    [Fact]
    public void Pass69_ContentValidatorParserWatchlistExchangeUrlAndEmptyTargetFallback()
    {
        var validator = new ContentValidator();

        // 1. Watchlist blank column header fails pre-deploy validation (DR-WL-010)
        var blankHeaderWl = new WatchlistDefinition
        {
            Alias = "bad_cols",
            ItemsSearchKey = "User",
            Items = [new(StringComparer.OrdinalIgnoreCase) { ["User"] = "alice@example.com", [""] = "trailing" }]
        };
        var wlReport = validator.ValidateWatchlist(blankHeaderWl);
        Assert.Contains(wlReport.Issues, i => i.Code == "DR-WL-010" && i.Severity == ValidationSeverity.Error);

        // 2. KQL parser invalid functionAlias (DR-KP-003) and duplicate alias in bundle (DR-KP-004)
        var parserBundle = new DroverBundle
        {
            Name = "parser-checks",
            Parsers =
            [
                new KqlParserDefinition { FunctionAlias = "Bad Alias!", Query = "SigninLogs | take 1" },
                new KqlParserDefinition { FunctionAlias = "Good_Parser", Query = "SigninLogs | take 1" },
                new KqlParserDefinition { FunctionAlias = "good_parser", Query = "SigninLogs | take 2" }
            ]
        };
        var pReport = validator.ValidateBundle(parserBundle);
        Assert.Contains(pReport.Issues, i => i.Code == "DR-KP-003" && i.Severity == ValidationSeverity.Error);
        Assert.Contains(pReport.Issues, i => i.Code == "DR-KP-004" && i.Severity == ValidationSeverity.Error);

        // 3. Exchange URL blocklist validation rejects bare scheme / hostless URLs while permitting valid TABL patterns
        var exBad = validator.ValidateExchangeBlockEntry(new ExchangeBlockEntry { Value = "https://", ListType = "Url" });
        Assert.Contains(exBad.Issues, i => i.Code == "DR-EX-001" && i.Severity == ValidationSeverity.Error);
        var exNoDot = validator.ValidateExchangeBlockEntry(new ExchangeBlockEntry { Value = "notahost", ListType = "Url" });
        Assert.Contains(exNoDot.Issues, i => i.Code == "DR-EX-001" && i.Severity == ValidationSeverity.Error);
        var exWildOk = validator.ValidateExchangeBlockEntry(new ExchangeBlockEntry { Value = "*.phish.example/login*", ListType = "Url" });
        Assert.True(exWildOk.IsValid);
        var exFullOk = validator.ValidateExchangeBlockEntry(new ExchangeBlockEntry { Value = "https://evil.example:8443/reset", ListType = "Url" });
        Assert.True(exFullOk.IsValid);

        // 4. BuildTarget ignores empty option strings and falls back cleanly to manifest workspace config
        var target = Drover.Cli.Program.BuildTarget(
            new ManifestWorkspaceConfig { SubscriptionId = "sub-cfg", ResourceGroupName = "rg-cfg", WorkspaceName = "ws-cfg", Cloud = "AzureUSGovernment" },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["subscription"] = "", ["rg"] = "  ", ["workspace"] = "", ["cloud"] = "" });
        Assert.Equal("sub-cfg", target.SubscriptionId);
        Assert.Equal("rg-cfg", target.ResourceGroupName);
        Assert.Equal("ws-cfg", target.WorkspaceName);
        Assert.Equal("https://management.usgovcloudapi.net", target.ManagementEndpoint);
    }

    [Fact]
    public async Task Pass71_SigmaFieldRefYaraSha512BacktestParsersDiffWatchlistAndTransport()
    {
        // 1. Sigma 2.0 |fieldref (fast-path & YamlDotNet path) + broken Sigma YAML wrapped as InvalidDataException
        var sigmaConv = new Drover.Core.Converters.Sigma.SigmaToSentinelConverter();
        var fieldRefYaml = """
            title: Self-Impersonation Check
            logsource:
              category: process_creation
              product: windows
            detection:
              sel_eq:
                Image|fieldref: ParentImage
              sel_contains:
                CommandLine|fieldref|contains|cased: Image
              condition: sel_eq and sel_contains
            level: high
            """;
        var frFast = Assert.Single(sigmaConv.ConvertYaml(fieldRefYaml, new() { Profile = "DefenderXDR" }));
        var frRef = Assert.Single(sigmaConv.ConvertYaml("---\n" + fieldRefYaml, new() { Profile = "DefenderXDR" }));
        Assert.Equal(frRef.Query, frFast.Query);
        Assert.Contains("FolderPath =~ InitiatingProcessFolderPath", frFast.Query);
        Assert.Contains("ProcessCommandLine contains_cs FolderPath", frFast.Query);

        var badFieldRefCombo = """
            title: Bad FieldRef Combo
            logsource:
              category: process_creation
              product: windows
            detection:
              sel:
                User|fieldref|re: ParentUser
              condition: sel
            """;
        Assert.Throws<InvalidOperationException>(() => sigmaConv.ConvertYaml(badFieldRefCombo));

        var brokenSigmaEx = Assert.Throws<InvalidDataException>(() => sigmaConv.ConvertYaml("title: Broken\n\tbad: [1, 2\n", sourcePath: "broken-sigma.yml"));
        Assert.Contains("broken-sigma.yml", brokenSigmaEx.Message);

        // 2. YARA SHA-512 extraction + warning + N==count quantifier simplification
        var sha512 = new string('c', 128);
        var yaraSrc = $$"""
            rule Sha512AndExactQuantifier
            {
                meta:
                    sha512 = "{{sha512}}"
                strings:
                    $a = "first_marker" nocase
                    $b = "second_marker" nocase
                condition:
                    2 of ($a, $b)
            }
            """;
        var yRes = new Drover.Core.Converters.Yara.YaraToSentinelConverter().ConvertSource(yaraSrc);
        var yRule = Assert.Single(yRes.AnalyticRules);
        Assert.Contains(">= 2", yRule.Query);
        Assert.Contains(yRule.Warnings, w => w.Contains("SHA-512", StringComparison.OrdinalIgnoreCase));
        var yTi = Assert.Single(yRes.ExtractedIndicators);
        Assert.Equal("sha512", yTi.IndicatorKind);
        Assert.Equal($"[file:hashes.'SHA-512' = '{sha512}']", yTi.Pattern);

        // 3. BacktestService ignores workspace parser aliases and wildcard tables during RequireData freshness checks
        var btClient = new InMemorySentinelClient("sub", "rg", "ws");
        await btClient.UpsertParserAsync(new KqlParserDefinition { FunctionAlias = "CustomAuthParser", Query = "SigninLogs | take 10" });
        btClient.QueryResponder = kql =>
        {
            if (kql.Contains("_DroverTable", StringComparison.Ordinal))
            {
                Assert.DoesNotContain("CustomAuthParser", kql);
                Assert.DoesNotContain("Syslog*", kql);
            }
            return new KqlQueryResult { Columns = ["Count"], Rows = [new Dictionary<string, string?> { ["Count"] = "2" }] };
        };
        var btRule = new AnalyticRuleDefinition
        {
            Id = "bt-parser-rule", DisplayName = "Parser Rule", Kind = "Scheduled",
            Query = "CustomAuthParser | union Syslog* | take 5", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
        };
        var btResults = await BacktestService.RunAsync(btClient, [btRule], new BacktestOptions { Days = 1, RequireData = true, MaxWindowsPerRule = 2, MaxAlertsPerDay = 30 });
        var btSingle = Assert.Single(btResults);
        Assert.True(btSingle.HasData);
        Assert.Equal(BacktestService.VerdictOk, btSingle.Verdict);

        // 4. ReconciliationEngine.DiffWatchlist metadata-only update omits misleading 0-item delta message
        var wlDiff = ReconciliationEngine.DiffWatchlist(
            new WatchlistMetadataInfo { Alias = "vip", DisplayName = "Old Name", Description = "Desc", ItemsSearchKey = "User" },
            new WatchlistDefinition { Alias = "vip", DisplayName = "New Name", Description = "Desc", ItemsSearchKey = "User", Items = [] });
        Assert.Equal(PlanOperation.Update, wlDiff.Operation);
        Assert.Equal("Changed: displayName", wlDiff.Reason);
        Assert.DoesNotContain(wlDiff.Changes!, c => c.Field == "items");

        // 5. TemplateUpgradeService.Merge preserves operator-tuned EventGroupingAggregationKind
        var liveRule = new AnalyticRuleDefinition
        {
            Id = "tpl-rule-1", DisplayName = "Live", Kind = "Scheduled", Severity = "High", Query = "SecurityEvent | take 5",
            AlertRuleTemplateName = "tpl-1", TemplateVersion = "1.0.0", EventGroupingAggregationKind = "AlertPerResult"
        };
        var tplRule = new AnalyticRuleDefinition
        {
            DisplayName = "Template", Kind = "Scheduled", Severity = "Medium", Query = "SecurityEvent | take 5",
            EventGroupingAggregationKind = "SingleAlert"
        };
        var mergedUpgrade = TemplateUpgradeService.Merge(liveRule, tplRule, "2.0.0", overlay: null);
        Assert.Equal("AlertPerResult", mergedUpgrade.Merged.EventGroupingAggregationKind);
        Assert.Contains("eventGroupingAggregationKind", mergedUpgrade.KeptCustomisations);

        // 6. AzureIdentityTokenProvider honours explicit TokenCredential and resolves partner.outlook.cn to AzureChina
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureChina, AzureIdentityTokenProvider.ResolveAuthorityHost("https://partner.outlook.cn"));
        using var explicitProvider = new AzureIdentityTokenProvider(new FixedTokenCredential("explicit-cred-token"), subscriptionId: "sub-123");
        Assert.Equal("explicit-cred-token", await explicitProvider.GetAccessTokenAsync("https://management.azure.com/.default"));

        // 7. Rooted relative nextLink support in SentinelRestClient and ExchangeOnlineRestClient
        var sentinelPageCalls = 0;
        using var sentinelHttp = new HttpClient(new StubHttpHandler(req =>
        {
            sentinelPageCalls++;
            var body = sentinelPageCalls == 1
                ? """{"value":[{"name":"r1","kind":"Scheduled","properties":{"displayName":"R1","query":"SecurityEvent | take 1","severity":"Low","enabled":true}}],"nextLink":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01&$skiptoken=p2"}"""
                : """{"value":[{"name":"r2","kind":"Scheduled","properties":{"displayName":"R2","query":"SecurityEvent | take 2","severity":"Low","enabled":true}}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }));
        using var restClient = new SentinelRestClient(new SentinelWorkspaceTarget { SubscriptionId = "sub", ResourceGroupName = "rg", WorkspaceName = "ws" }, new StaticAccessTokenProvider("tok"), sentinelHttp, new SentinelClientOptions { MaxRetries = 0 });
        var pagedRules = await restClient.ListAnalyticRulesAsync();
        Assert.Equal(2, pagedRules.Count);
        Assert.Equal(2, sentinelPageCalls);

        var exoCalls = 0;
        using var exoHttp = new HttpClient(new StubHttpHandler(req =>
        {
            exoCalls++;
            var body = exoCalls == 1
                ? """{"value":[{"Identity":"1","Value":"one.example","ListType":"Sender"}],"@odata.nextLink":"/adminapi/beta/contoso.onmicrosoft.com/InvokeCommand?$skiptoken=p2"}"""
                : """{"value":[{"Identity":"2","Value":"two.example","ListType":"Sender"}]}""";
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }));
        using var exoClient = new ExchangeOnlineRestClient(new ExchangeTenantTarget { TenantId = "contoso.onmicrosoft.com" }, new StaticAccessTokenProvider("tok"), exoHttp, new SentinelClientOptions { MaxRetries = 0 });
        var exoItems = await exoClient.ListBlockedSendersAsync("Sender");
        Assert.Equal(2, exoItems.Count);
        Assert.Equal(2, exoCalls);

        // 8. SourceHealthService and RuleHealthService option range validation
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => SourceHealthService.BuildAsync(btClient, new SourceHealthOptions { StaleAfterHours = -1 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => RuleHealthService.BuildAsync(btClient, new RuleHealthOptions { NoisyAlertThreshold = -1 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => RuleHealthService.BuildAsync(btClient, new RuleHealthOptions { FalsePositiveRateThreshold = 1.5 }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => RuleHealthService.BuildAsync(btClient, new RuleHealthOptions { MinClosedForFpRate = -1 }));
    }

    [Fact]
    public async Task Pass72_DriftMultiDocSafetyKqlExtractRe2BackupAndArmEval()
    {
        var tmp = Directory.CreateTempSubdirectory("drover-p72-").FullName;
        try
        {
            // 1. DriftService.CountYamlDocuments counts 2 docs even when first doc omits leading '---', preventing Absorb from clobbering multi-rule files
            var multiPath = Path.Combine(tmp, "two-rules.yaml");
            var originalMulti = """
                id: 11111111-1111-1111-1111-111111111111
                name: First Rule
                kind: Scheduled
                severity: Low
                enabled: true
                query: SecurityEvent | take 1
                ---
                id: 22222222-2222-2222-2222-222222222222
                name: Second Rule
                kind: Scheduled
                severity: Low
                enabled: true
                query: SecurityEvent | take 2
                """;
            File.WriteAllText(multiPath, originalMulti);
            Assert.Equal(2, DriftService.CountYamlDocuments(multiPath));

            var singleLeadingSep = Path.Combine(tmp, "one-rule-leading.yaml");
            File.WriteAllText(singleLeadingSep, "---\nid: 11111111-1111-1111-1111-111111111111\nname: Only Rule\nquery: SecurityEvent | take 1\n");
            Assert.Equal(1, DriftService.CountYamlDocuments(singleLeadingSep));

            var driftClient = new InMemorySentinelClient("sub", "rg", "ws");
            driftClient.AnalyticRules.Add(new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "First Rule", Kind = "Scheduled", Severity = "High", Enabled = true, Query = "SecurityEvent | take 99" });
            var multiBundle = new DroverBundle
            {
                AnalyticRules =
                [
                    new AnalyticRuleDefinition { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "First Rule", Kind = "Scheduled", Severity = "Low", Enabled = true, Query = "SecurityEvent | take 1", SourcePath = multiPath }
                ]
            };
            var driftReport = await DriftService.DetectAsync(multiBundle, driftClient, new DriftOptions { Absorb = true });
            Assert.Contains(driftReport.Items, i => i.Detail.Contains("file holds several resources", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(originalMulti, File.ReadAllText(multiPath)); // untouched!

            // 2. KustoSchemaValidator checks RE2 compatibility for extract(), extract_all(), and replace_regex()
            var val = new ContentValidator();
            var extBad = val.ValidateAnalyticRule(new AnalyticRuleDefinition
            {
                DisplayName = "BadExtract", Kind = "Scheduled", Severity = "Medium",
                Query = "SecurityEvent | extend x = extract('(?<=user=)\\w+', 0, CommandLine)", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            });
            Assert.Contains(extBad.Issues, i => i.Code == "DR-KQL-008" && i.Message.Contains("extract()", StringComparison.OrdinalIgnoreCase));

            var repBad = val.ValidateAnalyticRule(new AnalyticRuleDefinition
            {
                DisplayName = "BadReplaceRegex", Kind = "Scheduled", Severity = "Medium",
                Query = @"SecurityEvent | extend x = replace_regex(CommandLine, @'(a+)\1', '$1')", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            });
            Assert.Contains(repBad.Issues, i => i.Code == "DR-KQL-008" && i.Message.Contains("replace_regex()", StringComparison.OrdinalIgnoreCase));

            var extAllBad = val.ValidateAnalyticRule(new AnalyticRuleDefinition
            {
                DisplayName = "BadExtractAll", Kind = "Scheduled", Severity = "Medium",
                Query = @"SecurityEvent | extend x = extract_all(@'(?!admin)\w+', CommandLine)", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            });
            Assert.Contains(extAllBad.Issues, i => i.Code == "DR-KQL-008" && i.Message.Contains("extract_all()", StringComparison.OrdinalIgnoreCase));

            var extGood = val.ValidateAnalyticRule(new AnalyticRuleDefinition
            {
                DisplayName = "GoodExtract", Kind = "Scheduled", Severity = "Medium",
                Query = "SecurityEvent | extend x = extract('user=([A-Za-z0-9_]+)', 1, CommandLine)", QueryFrequency = "PT1H", QueryPeriod = "PT1H"
            });
            Assert.DoesNotContain(extGood.Issues, i => i.Code == "DR-KQL-008");

            // 3. BackupService disambiguates colliding watchlist item aliases and disables alertRules even when 'enabled' property is omitted or PascalCase
            var bakClient = new InMemorySentinelClient("sub", "rg", "ws");
            await bakClient.UpsertWatchlistAsync(new WatchlistDefinition { Alias = "team/a", ItemsSearchKey = "User", Items = [new() { ["User"] = "alice" }] });
            await bakClient.UpsertWatchlistAsync(new WatchlistDefinition { Alias = "team:a", ItemsSearchKey = "User", Items = [new() { ["User"] = "bob" }] });
            await bakClient.PutRawResourceAsync(RawResourceKinds.AlertRules, "rule-no-enabled", new JsonObject
            {
                ["name"] = "rule-no-enabled",
                ["kind"] = "Scheduled",
                ["properties"] = new JsonObject { ["displayName"] = "Implicit Enabled", ["Enabled"] = true, ["query"] = "SecurityEvent | take 1" }
            });
            var (zipBytes, manifest) = await BackupService.CreateAsync(bakClient, "0.3.0");
            Assert.Equal(2, manifest.Files.Keys.Count(k => k.StartsWith("raw/watchlistItems/", StringComparison.Ordinal)));

            var restoreTarget = new InMemorySentinelClient("sub", "rg", "ws-restored");
            var restored = await BackupService.RestoreAsync(zipBytes, restoreTarget, new RestoreOptions { DisableRules = true });
            Assert.All(restored, r => Assert.True(r.Succeeded));
            Assert.Equal("alice", (await restoreTarget.ListWatchlistItemsAsync("team/a"))[0]["User"]?.ToString());
            Assert.Equal("bob", (await restoreTarget.ListWatchlistItemsAsync("team:a"))[0]["User"]?.ToString());
            var restoredRuleRaw = Assert.Single(await restoreTarget.ListRawResourcesAsync(RawResourceKinds.AlertRules));
            Assert.False(restoredRuleRaw["properties"]!["enabled"]!.GetValue<bool>());
            Assert.Null(restoredRuleRaw["properties"]!["Enabled"]);

            // 4. ContentHubService ARM expression evaluator supports trim() and replace()
            var p = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["rawName"] = "  Contoso_Prod  " };
            var v = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Assert.Equal("Contoso-Prod", ContentHubService.EvaluateArmString("[replace(trim(parameters('rawName')), '_', '-')]", p, v, "displayName", "tpl-1"));
        }
        finally { Directory.Delete(tmp, true); }
    }

    private sealed class FixedTokenCredential(string token) : Azure.Core.TokenCredential
    {
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new(token, DateTimeOffset.UtcNow.AddHours(1));
        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new Azure.Core.AccessToken(token, DateTimeOffset.UtcNow.AddHours(1)));
    }

    private sealed class TrackingTokenProvider(Action onInvalidate) : IAccessTokenProvider
    {
        public Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default) => Task.FromResult("fake-token");
        public void InvalidateToken(string scope) => onInvalidate();
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class ThrowingPlaybookSentinelClient : ISentinelClient
    {
        private readonly InMemorySentinelClient _inner;
        public InMemorySentinelClient Inner => _inner;
        public bool ThrowOnListParsers { get; set; }
        public bool ThrowOnListWatchlistAliases { get; set; }
        public List<WatchlistDefinition> UpsertedWatchlists { get; } = [];
        public ThrowingPlaybookSentinelClient(string sub, string rg, string ws) => _inner = new InMemorySentinelClient(sub, rg, ws);
        public SentinelWorkspaceTarget Target => _inner.Target;
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => _inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => _inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default) => _inner.DeleteAnalyticRuleAsync(ruleId, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => _inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition h, CancellationToken ct = default) => _inner.UpsertHuntingQueryAsync(h, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) =>
            ThrowOnListParsers ? throw new InvalidOperationException("403 Forbidden listing saved searches") : _inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition p, CancellationToken ct = default) => _inner.UpsertParserAsync(p, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => _inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) =>
            ThrowOnListWatchlistAliases ? throw new InvalidOperationException("403 Forbidden listing watchlists") : _inner.ListWatchlistAliasesAsync(ct);
        public Task<List<WatchlistMetadataInfo>> ListWatchlistsAsync(CancellationToken ct = default) => _inner.ListWatchlistsAsync(ct);
        public Task UpsertWatchlistAsync(WatchlistDefinition wl, CancellationToken ct = default) { UpsertedWatchlists.Add(wl); return _inner.UpsertWatchlistAsync(wl, ct); }
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => _inner.ListAutomationRulesAsync(ct);
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition r, CancellationToken ct = default) => _inner.UpsertAutomationRuleAsync(r, ct);
        public Task<List<WorkbookDefinition>> ListWorkbooksAsync(CancellationToken ct = default) => _inner.ListWorkbooksAsync(ct);
        public Task UpsertWorkbookAsync(WorkbookDefinition wb, CancellationToken ct = default) => _inner.UpsertWorkbookAsync(wb, ct);
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => _inner.ListContentHubCatalogAsync(filter, ct);
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => _inner.ListInstalledContentHubPackagesAsync(ct);
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => _inner.ListContentTemplatesAsync(packageId, ct);
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => _inner.InstallContentHubSolutionAsync(contentId, version, ct);
        public Task<WorkspaceSchemaCache> ExportWorkspaceSchemaAsync(CancellationToken ct = default) => _inner.ExportWorkspaceSchemaAsync(ct);
        public Task<KqlQueryResult> QueryLogsAsync(string kql, TimeSpan? timespan = null, CancellationToken ct = default) => _inner.QueryLogsAsync(kql, timespan, ct);
        public Task<KqlQueryResult> QueryLogsRangeAsync(string kql, DateTimeOffset from, DateTimeOffset to, CancellationToken ct = default) => _inner.QueryLogsRangeAsync(kql, from, to, ct);
        public Task<List<TableInfo>> ListTablesAsync(CancellationToken ct = default) => _inner.ListTablesAsync(ct);
        public Task<List<JsonObject>> ListArmCollectionAsync(string path, string apiVersion, string? extraQuery = null, CancellationToken ct = default) => _inner.ListArmCollectionAsync(path, apiVersion, extraQuery, ct);
        public Task<JsonObject?> GetContentProductPackageAsync(string contentId, CancellationToken ct = default) => _inner.GetContentProductPackageAsync(contentId, ct);
        public Task<List<Dictionary<string, object?>>> ListWatchlistItemsAsync(string alias, CancellationToken ct = default) => _inner.ListWatchlistItemsAsync(alias, ct);
        public Task<List<JsonObject>> ListRawResourcesAsync(string kind, CancellationToken ct = default) => _inner.ListRawResourcesAsync(kind, ct);
        public Task PutRawResourceAsync(string kind, string name, JsonObject body, CancellationToken ct = default) => _inner.PutRawResourceAsync(kind, name, body, ct);
        public Task<JsonObject?> GetArmResourceAsync(string resourceId, string apiVersion, CancellationToken ct = default) =>
            throw new InvalidOperationException("403 Forbidden reading playbook in other subscription");
    }
}
