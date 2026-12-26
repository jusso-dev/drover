using System.IO.Compression;
using System.Text;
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
        // Compress > MaxEntryBytes of zeros (compresses to ~50 KB in zip, expands past 50 MB limit)
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var e = zip.CreateEntry("raw/alertRules/bomb.json", CompressionLevel.SmallestSize);
            using var s = e.Open();
            var chunk = new byte[1024 * 1024];
            for (var i = 0; i < 52; i++) s.Write(chunk, 0, chunk.Length);
        }
        var ex = Assert.Throws<InvalidDataException>(() => BackupService.Open(ms.ToArray()));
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
        Assert.Equal(new Version(1, 2, 3), TemplateUpgradeService.ParseVersion("1.2.3-preview.1"));
        Assert.Equal(new Version(2, 0, 1), TemplateUpgradeService.ParseVersion("v2.0.1+build.42"));
        Assert.Equal(new Version(3, 0), TemplateUpgradeService.ParseVersion("3"));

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

    private sealed class ThrowingPlaybookSentinelClient : ISentinelClient
    {
        private readonly InMemorySentinelClient _inner;
        public List<WatchlistDefinition> UpsertedWatchlists { get; } = [];
        public ThrowingPlaybookSentinelClient(string sub, string rg, string ws) => _inner = new InMemorySentinelClient(sub, rg, ws);
        public SentinelWorkspaceTarget Target => _inner.Target;
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => _inner.ListAnalyticRulesAsync(ct);
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => _inner.UpsertAnalyticRuleAsync(rule, ct);
        public Task DeleteAnalyticRuleAsync(string ruleId, CancellationToken ct = default) => _inner.DeleteAnalyticRuleAsync(ruleId, ct);
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => _inner.ListHuntingQueriesAsync(ct);
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition h, CancellationToken ct = default) => _inner.UpsertHuntingQueryAsync(h, ct);
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => _inner.ListParsersAsync(ct);
        public Task UpsertParserAsync(KqlParserDefinition p, CancellationToken ct = default) => _inner.UpsertParserAsync(p, ct);
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => _inner.UploadThreatIntelIndicatorsAsync(indicators, sourceSystem, ct);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => _inner.ListWatchlistAliasesAsync(ct);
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
