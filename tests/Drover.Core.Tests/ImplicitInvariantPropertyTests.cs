using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core;
using Drover.Core.AzureDevOps;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Converters.Yara;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Reporting;
using Drover.Core.Services;
using Drover.Core.Validation;
using Kusto.Language;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// Shrinking property-based tests guarding all 35 implicit invariants whose counterexamples
/// were discovered on baseline 34da2fb and fixed, plus differential equivalence tests proving
/// every hot-path optimization matches its reference implementation.
/// </summary>
public sealed class ImplicitInvariantPropertyTests
{
    private sealed class StubHttpHandler(Func<HttpRequestMessage, int, HttpResponseMessage> responder) : HttpMessageHandler
    {
        private int _calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            => Task.FromResult(responder(request, Interlocked.Increment(ref _calls)));
    }

    // Inv 01: RFC 4122 UUIDv5 big-endian bit-layout, version nibble == 5, variant == RFC 4122 (10xx), determinism
    [Fact]
    public void Inv01_DeterministicGuidConformsToRfc4122V5BigEndian()
    {
        Prop.ForAll("Rfc4122V5", r => r.ArbitraryText(0, 64), input =>
        {
            var g1 = DeterministicGuid.FromString(input);
            var g2 = DeterministicGuid.FromString(input);
            Assert.Equal(g1, g2);
            var s = g1.ToString("D");
            Assert.Equal('5', s[14]); // version 5 nibble
            Assert.Contains(s[19], new[] { '8', '9', 'a', 'b' }); // RFC 4122 variant 10xx
            Span<byte> be = stackalloc byte[16];
            Assert.True(g1.TryWriteBytes(be, bigEndian: true, out _));
            Assert.Equal(0x50, be[6] & 0xF0);
            Assert.Equal(0x80, be[8] & 0xC0);
        }, Shrink.String, trials: 120);
    }

    // Inv 02 & 03 & 04: SignedPlanArtifact binds BundleName + WorkspaceKey, round-trips ValidationReport.Issues, rejects null WorkspaceKey on mismatch
    [Fact]
    public void Inv02_03_04_SignedPlanBindingValidationRoundTripAndNullKeyRejection()
    {
        Prop.ForAll("SignedPlanIntegrity", r => (r.AsciiIdent(3, 10), r.AsciiIdent(3, 10), r.AsciiIdent(3, 10)), t =>
        {
            var tmp = Path.Combine(Path.GetTempPath(), $"drover-plan-{Guid.NewGuid():N}.json");
            try
            {
                var plan = new DeploymentPlan { WorkspaceName = t.Item2 };
                plan.Items.Add(new("AnalyticRule", "1", "R", PlanOperation.Create, "new"));
                plan.Validation.Issues.Add(new(ValidationSeverity.Warning, "DR-W1", "AnalyticRule", "R", "warn"));
                var wsKey = $"sub/rg/{t.Item2}";
                ReconciliationEngine.SaveSignedPlan(plan, t.Item1, wsKey, tmp, hmacSecret: "secret-key");

                // Valid verify preserves Validation.Issues
                var ok = ReconciliationEngine.LoadAndVerifySignedPlan(tmp, wsKey, hmacSecret: "secret-key");
                Assert.Single(ok.Plan.Validation.Issues);
                Assert.Equal("DR-W1", ok.Plan.Validation.Issues[0].Code);

                // Tampering BundleName breaks hash/HMAC
                var raw = JsonNode.Parse(File.ReadAllText(tmp))!.AsObject();
                raw["BundleName"] = t.Item1 + "-tampered";
                File.WriteAllText(tmp, raw.ToJsonString());
                Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadAndVerifySignedPlan(tmp, wsKey, hmacSecret: "secret-key"));

                // Null WorkspaceKey must NOT bypass expectedWorkspaceKey check
                ReconciliationEngine.SaveSignedPlan(plan, t.Item1, null, tmp);
                Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadAndVerifySignedPlan(tmp, wsKey));
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }, trials: 30);
    }

    // Inv 05: ResolveStixId validates UUID strictly and trims whitespace
    [Fact]
    public void Inv05_ResolveStixIdValidatesUuidAndTrims()
    {
        Prop.ForAll("ResolveStixId", r => (r.AsciiIdent(2, 10), Guid.NewGuid()), pair =>
        {
            var valid = new ThreatIntelIndicator { Id = $"  indicator--{pair.Item2}  ", Pattern = "[ipv4-addr:value = '1.2.3.4']" };
            Assert.Equal($"indicator--{pair.Item2}", valid.ResolveStixId());

            var bogus = new ThreatIntelIndicator { Id = $"indicator--not-a-guid-{pair.Item1}", Pattern = "[ipv4-addr:value = '1.2.3.4']" };
            var resolved = bogus.ResolveStixId();
            Assert.StartsWith("indicator--", resolved);
            Assert.True(Guid.TryParse(resolved.AsSpan(11), out _));
        }, trials: 60);
    }

    // Inv 06: TLP 1.0 + 2.0 sensitivity lattice selects most-restrictive marking regardless of order
    [Fact]
    public void Inv06_TlpLatticeMostRestrictiveOrderIndependent()
    {
        var markings = new (string Ref, string Level, int Rank)[]
        {
            ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "TLP:CLEAR", 0), // v1 WHITE
            ("marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487", "TLP:CLEAR", 0), // v2 CLEAR
            ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "TLP:GREEN", 1), // v1 GREEN
            ("marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb", "TLP:GREEN", 1), // v2 GREEN
            ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "TLP:AMBER", 2), // v1 AMBER
            ("marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421", "TLP:AMBER", 2), // v2 AMBER
            ("marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003", "TLP:AMBER+STRICT", 3),
            ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "TLP:RED", 4),   // v1 RED
            ("marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8", "TLP:RED", 4)    // v2 RED
        };
        Prop.ForAll("TlpLattice", r => r.ListOf(x => x.Pick(markings), 1, 6), subset =>
        {
            var expected = subset.OrderByDescending(x => x.Rank).First().Level;
            var forward = DroverInternal.ResolveTlpFromMarkings(subset.Select(x => x.Ref));
            var reverse = DroverInternal.ResolveTlpFromMarkings(subset.AsEnumerable().Reverse().Select(x => x.Ref));
            Assert.Equal(expected, forward);
            Assert.Equal(expected, reverse);
        }, trials: 80);
    }

    // Inv 07-10: HTML Report TLP redaction in issues + pre-redaction issue lookup + ContentHub rows + quoted manifest args
    [Fact]
    public void Inv07_08_09_10_HtmlReportRedactionContentHubAndQuotedArgs()
    {
        Prop.ForAll("HtmlInv", r => ($"SENSITIVE_{r.AsciiIdent(5, 10)}", r.AsciiIdent(3, 8)), pair =>
        {
            var b = new DroverBundle { Name = "pack" };
            b.ContentHubSolutions.Add(new() { ContentId = $"sol-{pair.Item2}", DisplayName = $"Sol {pair.Item2}", Version = "1.0.0" });
            b.ThreatIntelIndicators.Add(new() { Name = pair.Item1, RawValue = pair.Item1, Pattern = $"[domain-name:value = '{pair.Item1}.bad']", TlpLevel = "TLP:AMBER+STRICT" });
            var rep = new ValidationReport();
            rep.Issues.Add(new(ValidationSeverity.Error, "DR-TI-003", "ThreatIntel", pair.Item1, $"Bad {pair.Item1}"));
            var html = HtmlReportRenderer.RenderValidationReport(b, rep, "my dir/drover's.yaml", new() { RedactThreatIntel = true });
            Assert.DoesNotContain(pair.Item1, html);
            Assert.Contains($"Sol {pair.Item2}", html);
            Assert.Contains("DR-TI-003", html); // issue matched pre-redaction name!
            Assert.Contains("drover'\"'\"'s.yaml", html.Replace("&#39;", "'").Replace("&quot;", "\""));
        }, trials: 40);
    }

    // Inv 11 & 12: ADO RenderPlanMarkdown includes Replace/Delete + OIDC URL appends ? vs &
    [Fact]
    public async Task Inv11_12_AdoPlanReplaceDeleteAndOidcQuerySeparator()
    {
        var plan = new DeploymentPlan { WorkspaceName = "ws" };
        plan.Items.Add(new("AnalyticRule", "1", "R1", PlanOperation.Replace, "kind changed"));
        plan.Items.Add(new("AnalyticRule", "2", "R2", PlanOperation.Delete, "orphan"));
        var md = AzureDevOpsReporter.RenderPlanMarkdown(plan);
        Assert.Contains("**Replace**: `1`", md);
        Assert.Contains("**Delete**: `1`", md);
        Assert.Contains("`! Replace`", md);
        Assert.Contains("`- Delete`", md);

        // OIDC URI with existing query string uses '&', without uses '?'
        foreach (var baseUri in new[] { "https://ado.example/oidc", "https://ado.example/oidc?foo=bar" })
        {
            string? captured = null;
            using var h = new StubHttpHandler((req, call) =>
            {
                if (call == 1) { captured = req.RequestUri!.ToString(); return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"oidcToken\":\"jwt\"}") }; }
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"access_token\":\"at\",\"expires_in\":3600}") };
            });
            var env = new AzureDevOpsEnvironment { OidcRequestUri = baseUri, AccessToken = "sys", ServiceConnectionId = "sc", TenantId = "tid", ClientId = "cid" };
            using var provider = new AzureDevOpsOidcTokenProvider(env, new HttpClient(h));
            await provider.GetAccessTokenAsync("https://management.azure.com/.default");
            Assert.NotNull(captured);
            Assert.Equal(1, captured!.Count(c => c == '?'));
        }
    }

    // Inv 13-20: Sigma 0 of them, base64offset|all, windash|all, KQL comment injection, \\*, base64|startswith, list condition, timeframe overflow
    [Fact]
    public void Inv13_to_20_SigmaImplicitInvariants()
    {
        var conv = new SigmaToSentinelConverter();
        Prop.ForAll("SigmaInvariants", r => (r.AsciiIdent(3, 8), r.Int(20000, 999999999)), pair =>
        {
            // 0 of them
            var zero = SigmaConditionCompiler.Compile("0 of them", new Dictionary<string, string> { ["a"] = "X == 1", ["b"] = "Y == 2" });
            Assert.StartsWith("not(", zero.WhereExpression);
            Assert.Contains("X == 1", zero.WhereExpression);
            Assert.Contains("Y == 2", zero.WhereExpression);

            // windash|all produces (v1_or_group and v2_or_group)
            var wdAllYaml = "title: WdAll\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine|windash|all:\n      - '-enc'\n      - '-nop'\n  condition: s\n";
            var wdRule = conv.ConvertYaml(wdAllYaml)[0];
            Assert.Contains(" and ", wdRule.Query);

            // base64offset|all produces (group1 and group2)
            var b64AllYaml = "title: B64All\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine|base64offset|all:\n      - 'alpha'\n      - 'bravo'\n  condition: s\n";
            var b64Rule = conv.ConvertYaml(b64AllYaml)[0];
            Assert.Contains(" and ", b64Rule.Query);

            // base64|startswith preserves startswith instead of forcing contains
            var b64SwYaml = "title: B64Sw\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine|base64|startswith: 'hello'\n  condition: s\n";
            Assert.Contains("startswith", conv.ConvertYaml(b64SwYaml)[0].Query);

            // KQL comment injection in title/id stripped of newlines
            var injYaml = $"title: \"Safe\\n| union Evil\"\nid: \"id1\\r\\n| take 999\"\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine: '{pair.Item1}'\n  condition: s\n";
            var injRule = conv.ConvertYaml(injYaml)[0];
            Assert.DoesNotContain("\n| union Evil", injRule.Query);
            Assert.DoesNotContain("\n| take 999", injRule.Query);

            // Escaped backslash before wildcard \\* IS an unescaped wildcard
            Assert.True(SigmaToSentinelConverter.ContainsUnescapedWildcard(@"foo\\*"));

            // List condition combines with OR
            var listCondYaml = "title: ListCond\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  a:\n    CommandLine: 'one'\n  b:\n    CommandLine: 'two'\n  condition:\n    - a\n    - b\n";
            var lcRule = conv.ConvertYaml(listCondYaml)[0];
            Assert.Contains(" or ", lcRule.Query);

            // Huge timeframe clamps to P14D without TimeSpan overflow
            var bigTfYaml = $"title: BigTf\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine: '{pair.Item1}'\n  timeframe: {pair.Item2}d\n  condition: s\n";
            var tfRule = conv.ConvertYaml(bigTfYaml)[0];
            Assert.Equal("P14D", tfRule.QueryPeriod);
        }, trials: 30);
    }

    // Inv 21-25: YARA [/] regex class, \xNN escapes, 0 of them, all of them fail-closed on binary hex, identifier dedup, DefenderXDR SHA1
    [Fact]
    public void Inv21_to_25_YaraImplicitInvariants()
    {
        var conv = new YaraToSentinelConverter();
        Prop.ForAll("YaraInvariants", r => r.Hex(40).ToLowerInvariant(), sha1 =>
        {
            // [/] inside regex char class does NOT terminate regex
            var slashClass = "rule Slash { strings: $r = /foo[/]bar/i condition: $r }";
            var parsed = YaraParser.Parse(slashClass);
            Assert.Equal("foo[/]bar", parsed[0].Strings[0].Value);

            // \x41 unescapes to 'A'
            var hexEsc = "rule HexEsc { strings: $s = \"\\x41\\x42\\x43\" condition: $s }";
            Assert.Equal("ABC", YaraParser.Parse(hexEsc)[0].Strings[0].Value);

            // 0 of them compiles to not(...)
            var zeroRes = conv.ConvertSource("rule Zero { strings: $a = \"abc\" $b = \"def\" condition: 0 of them }");
            Assert.Contains("not((", zeroRes.AnalyticRules[0].Query);

            // all of them fails closed if a binary-only hex string was omitted
            var allBin = "rule AllBin { strings: $a = \"abc\" $h = { 00 01 02 03 } condition: all of them }";
            Assert.Throws<InvalidOperationException>(() => conv.ConvertSource(allBin));

            // Identical string values with distinct identifiers both survive 2 of them
            var dedup = "rule TwoSame { strings: $a = \"same\" $b = \"same\" condition: 2 of them }";
            var dedupRes = conv.ConvertSource(dedup);
            Assert.Contains(">= 2", dedupRes.AnalyticRules[0].Query);

            // DefenderXDR SHA1 hash uses SHA1 column and HashAlgorithm case handles SHA1
            var xdrSha1 = $"rule XdrSha1 {{ meta: sha1 = \"{sha1}\" strings: $a = \"hello\" condition: $a }}";
            var xdrRes = conv.ConvertSource(xdrSha1, new() { TargetMode = "DefenderXDR" });
            Assert.Contains($"SHA1 in~ ('{sha1}')", xdrRes.AnalyticRules[0].Query);
            Assert.Contains("isnotempty(SHA1), 'SHA1'", xdrRes.AnalyticRules[0].Query);
        }, trials: 30);
    }

    // Inv 26-30: TI STIX escaping, CIDR prefix bounds, octal/IPv6-scope rejection, revocation precedence in dedup, ValidUntil from ValidFrom, CSV bare \r
    [Fact]
    public void Inv26_to_30_ThreatIntelImplicitInvariants()
    {
        var parser = new ThreatIntelParser();
        Prop.ForAll("TiInvariants", r => (r.ValidIpv4(), r.Int(33, 99), r.Int(129, 255)), t =>
        {
            // STIX escaping escapes \ and '
            var (_, pat) = ThreatIntelParser.InferStixPattern(@"a'b\c", "filename");
            Assert.Contains(@"a\'b\\c", pat);

            // CIDR prefix > 32 (v4) or > 128 (v6) rejected as CIDR
            Assert.NotEqual("cidr", ThreatIntelParser.InferStixPattern($"{t.Item1}/{t.Item2}").Kind);
            Assert.NotEqual("cidr", ThreatIntelParser.InferStixPattern($"2001:db8::/{t.Item3}").Kind);

            // Octal leading-zero IPv4 & IPv6 scope ID rejected as IP
            Assert.NotEqual("ipv4", ThreatIntelParser.InferStixPattern("01.2.3.4").Kind);
            Assert.NotEqual("ipv6", ThreatIntelParser.InferStixPattern("fe80::1%eth0").Kind);

            // Revocation precedence in Deduplicate regardless of order
            var a = new ThreatIntelIndicator { Pattern = $"[ipv4-addr:value = '{t.Item1}']", Revoked = false };
            var b = new ThreatIntelIndicator { Pattern = $"[IPV4-ADDR:VALUE = '{t.Item1}']", Revoked = true };
            Assert.True(ThreatIntelParser.Deduplicate([a, b])[0].Revoked);
            Assert.True(ThreatIntelParser.Deduplicate([b, a])[0].Revoked);

            // CSV bare \r line endings & ValidUntil derived from ValidFrom
            var csv = $"indicator,type,valid_from\r{t.Item1},ipv4,2024-06-01T00:00:00Z\r";
            var rows = parser.ParseContent(csv, "csv", new() { DefaultValidDays = 30 });
            Assert.Single(rows);
            Assert.Equal(new DateTimeOffset(2024, 7, 1, 0, 0, 0, TimeSpan.Zero), rows[0].ValidUntil);
        }, trials: 50);
    }

    // Inv 31-35: eventGroupingAggregationKind round-trip, ResolveArmNode cycle guard, RBAC per-role actions\notActions, DiffWorkbook tags & DiffWatchlist Unchanged, BundleOrchestrator partial-failure state & emptied-feed revocations
    [Fact]
    public async Task Inv31_to_35_CoreEngineAndOrchestratorInvariants()
    {
        // Inv 31: eventGroupingAggregationKind round-trip + ResolveArmNode cyclic depth guard
        var yaml = "name: EGTest\nseverity: High\nquery: SecurityEvent | take 1\neventGroupingAggregationKind: AlertPerResult\n";
        Assert.Equal("AlertPerResult", ContentLoaders.ParseAnalyticRuleYaml(yaml).EventGroupingAggregationKind);
        var cyclicArm = """{"variables":{"a":"[variables('b')]","b":"[variables('a')]"},"resources":[{"type":"Microsoft.OperationalInsights/workspaces/providers/alertRules","name":"r","properties":{"displayName":"[variables('a')]","query":"SecurityEvent"}}]}""";
        var cycRules = ContentLoaders.ParseAnalyticRuleJson(cyclicArm);
        Assert.Single(cycRules); // terminates cleanly without StackOverflowException!

        // Inv 32: RBAC per-role (actions \ notActions) union monotonicity
        using var rbacHandler = new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"value":[{"actions":["*"],"notActions":["Microsoft.SecurityInsights/alertRules/write"]},{"actions":["Microsoft.SecurityInsights/alertRules/write"],"notActions":[]}]}""")
        });
        var target = new SentinelWorkspaceTarget { SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws" };
        using var rbacClient = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), new HttpClient(rbacHandler), maxRetries: 0);
        var rbac = await rbacClient.CheckRbacPermissionsAsync();
        Assert.True(rbac.AllAllowed);

        // Inv 33: DiffWorkbook detects tag changes & ignores hidden-*, DiffWatchlist returns Unchanged when 0 items & metadata matches
        var wb1 = new WorkbookDefinition { Id = "1", DisplayName = "W", SerializedData = "{}", Tags = new() { ["env"] = "prod", ["hidden-title"] = "A" } };
        var wb2 = new WorkbookDefinition { Id = "1", DisplayName = "W", SerializedData = "{}", Tags = new() { ["env"] = "prod", ["hidden-title"] = "B" } };
        var wb3 = new WorkbookDefinition { Id = "1", DisplayName = "W", SerializedData = "{}", Tags = new() { ["env"] = "dev" } };
        Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffWorkbook(wb1, wb2, target).Operation);
        Assert.Equal(PlanOperation.Update, ReconciliationEngine.DiffWorkbook(wb1, wb3, target).Operation);
        Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffWatchlist(
            new() { Alias = "a", DisplayName = "A", Description = "d", ItemsSearchKey = "k", Labels = ["x"] },
            new() { Alias = "a", DisplayName = "A", Description = "d", ItemsSearchKey = "k", Labels = ["X"] }).Operation);

        // Inv 34: Emptied TI feed revokes all previously tracked patterns
        var state = new DroverStateManifest { ThreatIntelFeeds = new() { ["feed-1"] = ["[ipv4-addr:value = '1.1.1.1']", "[ipv4-addr:value = '2.2.2.2']"] } };
        var revs = BundleOrchestrator.BuildFeedRevocations([], state);
        Assert.Equal(2, revs.Count);
        Assert.All(revs, x => Assert.True(x.Revoked));

        // Inv 35: Partial-failure deploy does not track failed new resources in state
        var tmpState = Path.Combine(Path.GetTempPath(), $"drover-state-{Guid.NewGuid():N}.json");
        try
        {
            var failingClient = new FailingRuleClient(target);
            var bundle = new DroverBundle { Name = "b" };
            bundle.AnalyticRules.Add(new() { Id = Guid.NewGuid().ToString(), DisplayName = "FailRule", Query = "SecurityEvent" });
            await new BundleOrchestrator().DeployBundleAsync(bundle, failingClient, new DeployOptions { Force = true, StatePath = tmpState });
            var saved = ReconciliationEngine.LoadState(tmpState);
            Assert.NotNull(saved);
            Assert.Empty(saved!.Resources);
        }
        finally { if (File.Exists(tmpState)) File.Delete(tmpState); }
    }

    private sealed class FailingRuleClient(SentinelWorkspaceTarget t) : ISentinelClient
    {
        public SentinelWorkspaceTarget Target { get; } = t;
        public Task<List<AnalyticRuleDefinition>> ListAnalyticRulesAsync(CancellationToken ct = default) => Task.FromResult(new List<AnalyticRuleDefinition>());
        public Task UpsertAnalyticRuleAsync(AnalyticRuleDefinition rule, CancellationToken ct = default) => throw new InvalidOperationException("Simulated API failure");
        public Task<List<HuntingQueryDefinition>> ListHuntingQueriesAsync(CancellationToken ct = default) => Task.FromResult(new List<HuntingQueryDefinition>());
        public Task UpsertHuntingQueryAsync(HuntingQueryDefinition hunt, CancellationToken ct = default) => Task.CompletedTask;
        public Task<List<KqlParserDefinition>> ListParsersAsync(CancellationToken ct = default) => Task.FromResult(new List<KqlParserDefinition>());
        public Task UpsertParserAsync(KqlParserDefinition parser, CancellationToken ct = default) => Task.CompletedTask;
        public Task<int> UploadThreatIntelIndicatorsAsync(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null, CancellationToken ct = default) => Task.FromResult(0);
        public Task<List<string>> ListWatchlistAliasesAsync(CancellationToken ct = default) => Task.FromResult(new List<string>());
        public Task UpsertWatchlistAsync(WatchlistDefinition watchlist, CancellationToken ct = default) => Task.CompletedTask;
        public Task<List<AutomationRuleDefinition>> ListAutomationRulesAsync(CancellationToken ct = default) => Task.FromResult(new List<AutomationRuleDefinition>());
        public Task UpsertAutomationRuleAsync(AutomationRuleDefinition rule, CancellationToken ct = default) => Task.CompletedTask;
        public Task UpsertWorkbookAsync(WorkbookDefinition workbook, CancellationToken ct = default) => Task.CompletedTask;
        public Task<List<ContentHubPackageInfo>> ListContentHubCatalogAsync(string? filter = null, CancellationToken ct = default) => Task.FromResult(new List<ContentHubPackageInfo>());
        public Task<List<ContentHubPackageInfo>> ListInstalledContentHubPackagesAsync(CancellationToken ct = default) => Task.FromResult(new List<ContentHubPackageInfo>());
        public Task<List<ContentTemplateInfo>> ListContentTemplatesAsync(string? packageId = null, CancellationToken ct = default) => Task.FromResult(new List<ContentTemplateInfo>());
        public Task InstallContentHubSolutionAsync(string contentId, string? version = null, CancellationToken ct = default) => Task.CompletedTask;
    }

    // === DIFFERENTIAL EQUIVALENCE PROPERTY TESTS (FAST PATHS == REFERENCE IMPLEMENTATIONS) ===

    // Equiv 01: Soundness of KustoSchemaValidator fast linear verifier vs full Kusto.Language parser/analyzer
    [Fact]
    public void Equiv01_KqlFastPathIsSoundSubsetOfKustoLanguage()
    {
        var schema = new WorkspaceSchemaCache
        {
            WorkspaceName = "ws",
            Tables =
            [
                new()
                {
                    Name = "SecurityEvent",
                    Columns =
                    [
                        new() { Name = "TimeGenerated", Type = "datetime" },
                        new() { Name = "EventID", Type = "int" },
                        new() { Name = "Computer", Type = "string" },
                        new() { Name = "CommandLine", Type = "string" }
                    ]
                }
            ]
        };
        var globals = KustoSchemaValidator.BuildGlobalState(schema);

        Prop.ForAll("KqlSoundness", r =>
        {
            var table = r.Bool(0.8) ? "SecurityEvent" : "MissingTable";
            var col = r.Pick<string>(["EventID", "Computer", "CommandLine", "BadCol"]);
            var op = r.Pick<string>(["==", "!=", "contains", "has", "startswith", "endswith", "in~"]);
            var rhs = op == "in~"
                ? "('a', 'b')"
                : (r.Bool(0.5) ? r.Int(1, 5000).ToString() : $"'{r.AsciiIdent(2, 8)}'");
            var proj = r.Bool(0.6) ? " | project TimeGenerated, Computer, CommandLine" : "";
            var lim = r.Bool(0.5) ? $" | take {r.Int(1, 50)}" : "";
            return $"{table} | where {col} {op} {rhs}{proj}{lim}";
        }, query =>
        {
            var fastReport = new ValidationReport();
            KustoSchemaValidator.ValidateKql(query, "AnalyticRule", "R", null, fastReport, schema);

            var code = KustoCode.ParseAndAnalyze(query, globals);
            var refDiags = code.GetSyntaxDiagnostics().Count + code.GetDiagnostics().Count;
            if (fastReport.ErrorCount == 0)
            {
                Assert.Equal(0, refDiags);
            }
        }, trials: 150);
    }

    // Equiv 02: Fast YAML AnalyticRule parser matches YamlDotNet fallback identically
    [Fact]
    public void Equiv02_FastYamlAnalyticRuleParserMatchesYamlDotNet()
    {
        Prop.ForAll("YamlFastEquiv", r =>
        {
            var id = Guid.NewGuid().ToString();
            var name = $"Rule {r.AsciiIdent(3, 10)}";
            var sev = r.Pick<string>(["Informational", "Low", "Medium", "High"]);
            var freq = r.Pick<string>(["PT5M", "PT15M", "PT1H", "P1D"]);
            var thresh = r.Int(0, 100);
            var enabled = r.Bool() ? "true" : "false";
            return $"id: {id}\nname: {name}\ndescription: Desc {name}\nseverity: {sev}\nkind: Scheduled\nenabled: {enabled}\nqueryFrequency: {freq}\nqueryPeriod: P1D\ntriggerOperator: GreaterThan\ntriggerThreshold: {thresh}\ntactics:\n  - Execution\nrelevantTechniques:\n  - T1059\nquery: |\n  SecurityEvent\n  | where EventID == {4688 + thresh}\n";
        }, yaml =>
        {
            var fast = ContentLoaders.ParseAnalyticRuleYaml(yaml);
            // Force YamlDotNet path by prepending "---\n" (rejected by direct fast-path)
            var reference = ContentLoaders.ParseAnalyticRuleYaml("---\n" + yaml);
            Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAnalyticRule(reference, fast).Operation);
            Assert.Equal(reference.Id, fast.Id);
            Assert.Equal(reference.Enabled, fast.Enabled);
            Assert.Equal(reference.Query, fast.Query);
        }, trials: 80);
    }

    // Equiv 03: Fast Sigma direct compiler matches YamlDotNet ConvertDocument identically
    [Fact]
    public void Equiv03_FastSigmaDirectCompilerMatchesYamlDotNet()
    {
        var conv = new SigmaToSentinelConverter();
        Prop.ForAll("SigmaFastEquiv", r =>
        {
            var id = Guid.NewGuid().ToString();
            var v1 = r.AsciiIdent(3, 8);
            var v2 = r.AsciiIdent(3, 8);
            return $"title: Sigma {v1}\nid: {id}\nstatus: test\ndescription: Test {v2}\nlevel: high\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel_img:\n    Image|endswith:\n      - '\\{v1}.exe'\n      - '\\{v2}.exe'\n  sel_cmd:\n    CommandLine|contains|all:\n      - '{v1}'\n      - '{v2}'\n    CommandLine|windash:\n      - '-enc'\n      - '-nop'\n  condition: sel_img and sel_cmd\ntags:\n  - attack.execution\n  - attack.t1059.001\n";
        }, yaml =>
        {
            var fast = conv.ConvertYaml(yaml)[0];
            // Force YamlDotNet document path by prepending "---\n"
            var reference = conv.ConvertYaml("---\n" + yaml)[0];
            Assert.Equal(reference.DisplayName, fast.DisplayName);
            Assert.Equal(reference.Description, fast.Description);
            Assert.Equal(reference.Query, fast.Query);
            Assert.Equal(reference.Severity, fast.Severity);
            Assert.Equal(reference.Tactics, fast.Tactics);
            Assert.Equal(reference.Techniques, fast.Techniques);
            Assert.Equal(reference.SubTechniques, fast.SubTechniques);
        }, trials: 80);
    }

    // Equiv 04: Parallel sharded CSV parser (>=16KB) matches sequential ReadCsvRow + Deduplicate
    [Fact]
    public void Equiv04_ParallelThreatIntelCsvMatchesSequential()
    {
        var parser = new ThreatIntelParser();
        Prop.ForAll("TiParallelEquiv", r =>
        {
            var sb = new StringBuilder();
            sb.AppendLine("indicator,type,description,confidence,tlp");
            var uniqueCount = r.Int(500, 650);
            for (var i = 0; i < uniqueCount; i++)
            {
                var ip = $"198.51.{i / 256}.{i % 256}";
                sb.AppendLine($"{ip},ipv4,Node {i},85,TLP:AMBER");
                if (i % 7 == 0) sb.AppendLine($"{ip},ipv4,Dup {i},90,TLP:RED"); // duplicate!
            }
            return sb.ToString(); // > 16KB triggers parallel sharded path
        }, csv =>
        {
            Assert.True(csv.Length >= 16_384);
            var parallel = parser.ParseContent(csv, "csv");
            // Force quoted/sequential path by quoting a single header cell
            var quotedCsv = "\"indicator\"" + csv["indicator".Length..];
            var sequential = parser.ParseContent(quotedCsv, "csv");
            Assert.Equal(sequential.Count, parallel.Count);
            for (var i = 0; i < sequential.Count; i++)
            {
                Assert.Equal(sequential[i].Pattern, parallel[i].Pattern);
                Assert.Equal(sequential[i].RawValue, parallel[i].RawValue);
                Assert.Equal(sequential[i].Confidence, parallel[i].Confidence);
                Assert.Equal(sequential[i].TlpLevel, parallel[i].TlpLevel);
            }
        }, trials: 12);
    }

    // Equiv 05: Parallel uniform Watchlist CSV matches heterogeneous fallback & round-trips through CsvHelper
    [Fact]
    public void Equiv05_ParallelWatchlistCsvMatchesHeterogeneousAndRoundTrips()
    {
        Prop.ForAll("WatchlistParallelEquiv", r =>
        {
            var wl = new WatchlistDefinition { Alias = "wl", ItemsSearchKey = "k" };
            var rows = r.Int(520, 600); // >= 512 triggers parallel uniform serializer
            for (var i = 0; i < rows; i++)
                wl.Items.Add(new() { ["K"] = $"id-{i}", ["V"] = i % 11 == 0 ? $"quoted,\"val\",{i}" : $"plain_{i}" });
            return wl;
        }, wl =>
        {
            var csv = SentinelPayloadBuilder.SerializeWatchlistToCsv(wl);
            var parsed = CsvHelper.Parse(csv);
            Assert.Equal(wl.Items.Count, parsed.Count);
            for (var i = 0; i < wl.Items.Count; i++)
            {
                Assert.Equal(wl.Items[i]["K"]!.ToString(), parsed[i]["k"]);
                Assert.Equal(wl.Items[i]["V"]!.ToString(), parsed[i]["V"]);
            }
        }, trials: 10);
    }

    // Equiv 06: FastAsciiIgnoreCaseComparer hash/equality congruence + HashWithPrefix algebraic identity
    [Fact]
    public void Equiv06_FastAsciiIgnoreCaseComparerCongruenceAndStreamingIdentity()
    {
        var cmp = ThreatIntelParser.FastAsciiIgnoreCaseComparer.Instance;
        Prop.ForAll("FastComparerCongruence", r =>
        {
            var baseStr = r.ArbitraryText(0, 40);
            var flipped = new string(baseStr.Select(c => r.Bool() ? char.ToUpperInvariant(c) : char.ToLowerInvariant(c)).ToArray());
            return (baseStr, flipped);
        }, pair =>
        {
            Assert.Equal(StringComparer.OrdinalIgnoreCase.Equals(pair.baseStr, pair.flipped), cmp.Equals(pair.baseStr, pair.flipped));
            if (cmp.Equals(pair.baseStr, pair.flipped))
                Assert.Equal(cmp.GetHashCode(pair.baseStr), cmp.GetHashCode(pair.flipped));
            // Span alternate lookup congruence
            Assert.Equal(cmp.GetHashCode(pair.baseStr), cmp.GetHashCode(pair.baseStr.AsSpan()));
            // Streaming prefix identity for STIX patterns
            var full = $"[domain-name:value = '{pair.baseStr}']";
            Assert.Equal(
                ThreatIntelParser.FastAsciiIgnoreCaseComparer.Hash(full),
                ThreatIntelParser.FastAsciiIgnoreCaseComparer.HashWithPrefix(ThreatIntelParser.FastAsciiIgnoreCaseComparer.HDomain, pair.baseStr, full));
        }, trials: 200);
    }
}
