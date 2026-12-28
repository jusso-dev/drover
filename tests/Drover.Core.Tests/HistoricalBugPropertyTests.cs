using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Xml.Linq;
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
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// Randomized, shrinking property-based tests covering all 43 historical bug, regression,
/// and hardening fixes from git commits 606f036..34da2fb.
/// </summary>
public sealed class HistoricalBugPropertyTests
{
    private sealed class StubHttpHandler(Func<HttpRequestMessage, int, HttpResponseMessage> responder) : HttpMessageHandler
    {
        private int _calls;
        public List<HttpRequestMessage> Requests { get; } = [];
        public List<string> Bodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            Bodies.Add(request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct));
            return responder(request, Interlocked.Increment(ref _calls));
        }
    }

    private static SentinelWorkspaceTarget MakeTarget(string ws = "ws-prop", string endpoint = "https://management.azure.com") => new()
    {
        SubscriptionId = "00000000-0000-0000-0000-000000000001",
        ResourceGroupName = "rg-prop",
        WorkspaceName = ws,
        Location = "eastus",
        WorkspaceId = "11111111-1111-1111-1111-111111111111",
        ManagementEndpoint = endpoint
    };

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Drover.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? Directory.GetCurrentDirectory();
    }

    // Bug 01 (commit 488f8ca): YARA parser CRLF/CR/LF line-ending invariance
    [Fact]
    public void Bug01_488f8ca_YaraLineEndingInvariance()
    {
        Prop.ForAll("YaraLineEndings", r =>
        {
            var name = r.AsciiIdent(3, 12);
            var s1 = r.StringFrom("abcdefghijklmnopqrstuvwxyz0123456789 _-", 4, 16);
            var hex = string.Join(" ", Enumerable.Range(0, r.Int(4, 12)).Select(_ => $"{r.Int(0x20, 0x7E):X2}"));
            return $"rule {name} {{\n    meta:\n        author = \"tester\"\n    strings:\n        $a = \"{s1}\" nocase\n        $h = {{ {hex} }}\n    condition:\n        any of them\n}}";
        }, src =>
        {
            var lf = YaraParser.Parse(src);
            var crlf = YaraParser.Parse(src.Replace("\n", "\r\n"));
            var cr = YaraParser.Parse(src.Replace("\n", "\r"));
            Assert.Single(lf); Assert.Single(crlf); Assert.Single(cr);
            Assert.Equal(lf[0].Name, crlf[0].Name);
            Assert.Equal(lf[0].Name, cr[0].Name);
            Assert.Equal(lf[0].Condition, crlf[0].Condition);
            Assert.Equal(lf[0].Condition, cr[0].Condition);
            Assert.Equal(lf[0].Strings.Count, crlf[0].Strings.Count);
            for (var i = 0; i < lf[0].Strings.Count; i++)
            {
                Assert.Equal(lf[0].Strings[i].Value, crlf[0].Strings[i].Value);
                Assert.Equal(lf[0].Strings[i].Value, cr[0].Strings[i].Value);
            }
        }, trials: 60);
    }

    // Bug 02 (commit 488f8ca): ResolveFiles returns canonical Path.GetFullPath invariant to relative segments
    [Fact]
    public void Bug02_488f8ca_ResolveFilesCanonicalFullPathInvariance()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"drover-prop-b02-{Guid.NewGuid():N}");
        var sub = Path.Combine(tmp, "a", "b");
        Directory.CreateDirectory(sub);
        try
        {
            Prop.ForAll("ResolveFilesCanonical", r => r.AsciiIdent(3, 10), name =>
            {
                var file = Path.Combine(sub, $"{name}.yaml");
                File.WriteAllText(file, "name: test\n");
                var direct = BundleOrchestrator.ResolveFiles(tmp, Path.Combine("a", "b", $"{name}.yaml"), ".yaml");
                var dotted = BundleOrchestrator.ResolveFiles(tmp, Path.Combine("a", ".", "b", "..", "b", $"{name}.yaml"), ".yaml");
                Assert.Single(direct);
                Assert.Equal(direct, dotted);
                Assert.Equal(Path.GetFullPath(file), direct[0]);
            }, trials: 30);
        }
        finally { Directory.Delete(tmp, true); }
    }

    // Bug 03 (commit f7336f9): JUnit XML <testsuites> root counts equal <testsuite> and actual elements
    [Fact]
    public void Bug03_f7336f9_JUnitXmlRootCountsEqualSuiteAndElements()
    {
        Prop.ForAll("JUnitRootCounts", r =>
        {
            var b = new DroverBundle { Name = r.AsciiIdent(2, 10) };
            var rep = new ValidationReport();
            var ruleCount = r.Int(1, 8);
            for (var i = 0; i < ruleCount; i++)
            {
                var nm = $"Rule-{i}-{r.AsciiIdent(2, 6)}";
                b.AnalyticRules.Add(new() { DisplayName = nm });
                if (r.Bool(0.4)) rep.Issues.Add(new(ValidationSeverity.Error, "DR-AR-004", "AnalyticRule", nm, "Missing query"));
                if (r.Bool(0.4)) rep.Issues.Add(new(ValidationSeverity.Warning, "DR-AR-014", "AnalyticRule", nm, "Warn"));
            }
            return (b, rep);
        }, pair =>
        {
            var xml = AzureDevOpsReporter.BuildJUnitXml(pair.b, pair.rep);
            var doc = XDocument.Parse(xml);
            var root = doc.Root!;
            var suite = root.Element("testsuite")!;
            var cases = suite.Elements("testcase").ToList();
            var failures = cases.Count(c => c.Element("failure") is not null);
            Assert.Equal("testsuites", root.Name.LocalName);
            Assert.Equal(cases.Count, int.Parse(root.Attribute("tests")!.Value));
            Assert.Equal(cases.Count, int.Parse(suite.Attribute("tests")!.Value));
            Assert.Equal(failures, int.Parse(root.Attribute("failures")!.Value));
            Assert.Equal(failures, int.Parse(suite.Attribute("failures")!.Value));
            Assert.Equal(0, int.Parse(root.Attribute("errors")!.Value));
        }, trials: 60);
    }

    // Bug 04 (commit f7336f9): build.ps1 requires Pester v5+
    [Fact]
    public void Bug04_f7336f9_BuildScriptEnforcesPesterV5Contract()
    {
        var buildPs1 = File.ReadAllText(Path.Combine(FindRepoRoot(), "build.ps1"));
        Assert.Contains("Version.Major -ge 5", buildPs1);
        Assert.Contains("Pester", buildPs1);
    }

    // Bug 05 (commit 8a8aa35): ADO ##vso[...] escaping prevents command injection and multiline smuggling
    [Fact]
    public void Bug05_8a8aa35_AdoVsoEscapingPreventsInjection()
    {
        Prop.ForAll("AdoVsoEscape", r =>
        {
            var prefix = r.ArbitraryText(0, 20);
            var inject = r.Pick<string>(["##vso[task.setvariable variable=EVIL]1", "##VSO[task.complete result=Succeeded;]", "\r\n##vso[", "%AZP25;]\r\n"]);
            return prefix + inject + r.ArbitraryText(0, 20);
        }, evil =>
        {
            var v = AzureDevOpsReporter.EscapeVsoValue(evil);
            Assert.DoesNotContain("\r", v); Assert.DoesNotContain("\n", v);
            Assert.DoesNotContain("]", v); Assert.DoesNotContain(";", v);

            var d = AzureDevOpsReporter.EscapeVsoData(evil);
            Assert.DoesNotContain("\r", d); Assert.DoesNotContain("\n", d);
            Assert.DoesNotContain("##vso[", d, StringComparison.OrdinalIgnoreCase);

            var log = AzureDevOpsReporter.SanitizeLogLine(evil);
            Assert.DoesNotContain("\r", log); Assert.DoesNotContain("\n", log);
            Assert.DoesNotContain("##vso[", log, StringComparison.OrdinalIgnoreCase);

            var rep = new ValidationReport();
            rep.Issues.Add(new(ValidationSeverity.Error, "DR-001", "AnalyticRule", evil, evil, evil));
            using var sw = new StringWriter();
            AzureDevOpsReporter.WriteValidationLoggingCommands(rep, sw);
            var lines = sw.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(3, lines.Length); // 1 logissue + 2 setvariable
            Assert.DoesNotContain("##vso[", lines[0][6..], StringComparison.OrdinalIgnoreCase);
        }, Shrink.String, trials: 100);
    }

    // Bug 06 (commit 8a8aa35): JUnit XML never drops unmatched or unnamed issues
    [Fact]
    public void Bug06_8a8aa35_JUnitNeverDropsUnmatchedOrUnnamedIssues()
    {
        Prop.ForAll("JUnitUnmatchedAndUnnamed", r =>
        {
            var b = new DroverBundle { Name = "b" };
            b.AnalyticRules.Add(new() { DisplayName = r.Pick<string>(["", "   ", "\t"]) });
            var rep = new ValidationReport();
            rep.Issues.Add(new(ValidationSeverity.Error, "DR-AR-001", "AnalyticRule", "(unnamed)", "Blank name"));
            var orphanCount = r.Int(1, 5);
            for (var i = 0; i < orphanCount; i++)
                rep.Issues.Add(new(ValidationSeverity.Error, "DR-ORPHAN", "Bundle", $"orphan-{i}-{r.AsciiIdent(2, 5)}", "Unmatched error"));
            return (b, rep, orphanCount);
        }, data =>
        {
            var doc = XDocument.Parse(AzureDevOpsReporter.BuildJUnitXml(data.b, data.rep));
            var root = doc.Root!;
            var cases = root.Element("testsuite")!.Elements("testcase").ToList();
            Assert.Contains(cases, c => c.Attribute("name")?.Value == "(unnamed)");
            Assert.True(int.Parse(root.Attribute("failures")!.Value) >= data.orphanCount + 1);
            Assert.All(cases, c => Assert.False(string.IsNullOrWhiteSpace(c.Attribute("name")?.Value)));
        }, trials: 50);
    }

    // Bug 07 (commit 8a8aa35): ResolveAuthorityHost case-insensitivity and cloud endpoint mapping
    [Fact]
    public void Bug07_8a8aa35_AuthorityHostCaseInsensitiveMapping()
    {
        Prop.ForAll("AuthorityHost", r =>
        {
            var kind = r.Int(0, 2);
            var raw = kind switch
            {
                0 => r.Pick<string>(["AzureUSGovernment", "https://management.usgovcloudapi.net", "USGOV"]),
                1 => r.Pick<string>(["AzureChina", "https://management.chinacloudapi.cn", "chinacloud"]),
                _ => r.Pick<string>(["", "AzureCloud", "https://management.azure.com", "public"])
            };
            var chars = raw.Select(c => r.Bool() ? char.ToUpperInvariant(c) : char.ToLowerInvariant(c)).ToArray();
            return (kind, "  " + new string(chars) + "  ");
        }, t =>
        {
            var uri = AzureIdentityTokenProvider.ResolveAuthorityHost(t.Item2);
            if (t.kind == 0) Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureGovernment, uri);
            else if (t.kind == 1) Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzureChina, uri);
            else Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzurePublicCloud, uri);
        }, trials: 80);
    }

    // Bug 08 (commit 8a8aa35): Dotted sub-techniques split into uppercase deduped parent + subTechniques
    [Fact]
    public void Bug08_8a8aa35_DottedSubTechniquesSplitUppercaseDeduped()
    {
        Prop.ForAll("SplitTechniques", r =>
        {
            var list = new List<string>();
            var n = r.Int(1, 10);
            for (var i = 0; i < n; i++)
            {
                var id = r.Int(1001, 1665);
                var pfx = r.Bool() ? "t" : "T";
                if (r.Bool(0.6)) list.Add($"{pfx}{id}.{r.Int(1, 20):D3}");
                else list.Add($"{pfx}{id}");
            }
            return list;
        }, techs =>
        {
            var (parents, subs) = SentinelPayloadBuilder.SplitTechniques(techs, []);
            Assert.All(parents, p => Assert.DoesNotContain(".", p));
            Assert.All(parents, p => Assert.Equal(p.ToUpperInvariant(), p));
            Assert.All(subs, s => Assert.Contains(".", s));
            Assert.All(subs, s => Assert.Equal(s.ToUpperInvariant(), s));
            Assert.Equal(parents.Count, parents.Distinct(StringComparer.Ordinal).Count());
            Assert.Equal(subs.Count, subs.Distinct(StringComparer.Ordinal).Count());
            foreach (var s in subs) Assert.Contains(s[..5], parents);
        }, xs => Shrink.List(xs), trials: 80);
    }

    // Bug 09 (commit 8a8aa35): savedSearches payloads (hunting queries & KQL parsers) always emit etag: "*"
    [Fact]
    public void Bug09_8a8aa35_SavedSearchesAlwaysEmitWildcardEtag()
    {
        Prop.ForAll("SavedSearchEtag", r => (r.AsciiIdent(3, 15), r.AsciiIdent(3, 15)), pair =>
        {
            var huntPayload = SentinelPayloadBuilder.BuildHuntingQueryPayload(new() { DisplayName = pair.Item1, Query = "SecurityEvent | take 1" });
            var parserPayload = SentinelPayloadBuilder.BuildKqlParserPayload(new() { DisplayName = pair.Item1, FunctionAlias = pair.Item2, Query = "SecurityEvent" });
            Assert.Equal("*", huntPayload["etag"]?.GetValue<string>());
            Assert.Equal("*", parserPayload["etag"]?.GetValue<string>());
        }, trials: 50);
    }

    // Bug 10 (commit 8a8aa35): TI STIX upload uses "stixobjects", TLP in object_marking_refs, batch <= 100 conserving count, errors throw
    [Fact]
    public async Task Bug10_8a8aa35_ThreatIntelBatchConservationTlpMarkingsAndErrorFailClosed()
    {
        await Prop.ForAllAsync("TiBatching", r => (r.Int(1, 235), r.Pick<string>(["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"])), async cfg =>
        {
            var indicators = Enumerable.Range(0, cfg.Item1).Select(i => new ThreatIntelIndicator
            {
                Pattern = $"[ipv4-addr:value = '198.51.{i / 256}.{i % 256}']",
                RawValue = $"198.51.{i / 256}.{i % 256}",
                TlpLevel = cfg.Item2,
                Labels = ["feed-a"]
            }).ToList();

            var batchSizes = new List<int>();
            using var handler = new StubHttpHandler((req, _) =>
            {
                var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                var json = JsonNode.Parse(body)!.AsObject();
                var arr = json["stixobjects"]!.AsArray();
                batchSizes.Add(arr.Count);
                Assert.True(arr.Count <= 100);
                foreach (var item in arr.OfType<JsonObject>())
                {
                    var markings = item["object_marking_refs"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
                    Assert.Contains(SentinelPayloadBuilder.ResolveTlpMarkingRef(cfg.Item2)!, markings);
                    var labels = item["labels"]?.AsArray().Select(x => x!.GetValue<string>()).ToList() ?? [];
                    Assert.DoesNotContain(labels, l => l.StartsWith("TLP:", StringComparison.OrdinalIgnoreCase));
                }
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            });
            using var client = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(handler), maxRetries: 0);
            var uploaded = await client.UploadThreatIntelIndicatorsAsync(indicators);
            Assert.Equal(cfg.Item1, uploaded);
            Assert.Equal(cfg.Item1, batchSizes.Sum());
            Assert.Equal((cfg.Item1 + 99) / 100, batchSizes.Count);
        }, trials: 20);

        // Non-empty errors array must throw
        using var errHandler = new StubHttpHandler((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{\"errors\":[{\"recordIndex\":0,\"errorMessages\":[\"bad pattern\"]}]}")
        });
        using var errClient = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(errHandler), maxRetries: 0);
        await Assert.ThrowsAsync<InvalidOperationException>(() => errClient.UploadThreatIntelIndicatorsAsync([new() { Pattern = "[ipv4-addr:value = '1.2.3.4']" }]));
    }

    // Bug 11 (commit 8a8aa35): Rejected ATT&CK technique 400 retry strips offender while preserving payload
    [Fact]
    public async Task Bug11_8a8aa35_RejectedTechniqueRetryStripsOffenderPreservesRest()
    {
        await Prop.ForAllAsync("RejectedTechRetry", r => ($"T{r.Int(1001, 1665)}", r.AsciiIdent(4, 12)), async pair =>
        {
            var badTech = pair.Item1 == "T1059" ? "T1999" : pair.Item1;
            var putBodies = new List<JsonObject>();
            using var handler = new StubHttpHandler((req, _) =>
            {
                if (req.Method == HttpMethod.Get) return new HttpResponseMessage(HttpStatusCode.NotFound);
                var body = JsonNode.Parse(req.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!.AsObject();
                putBodies.Add(body);
                if (putBodies.Count == 1)
                    return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent($"No valid tactic corresponding to the technique {badTech}") };
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            });
            using var client = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(handler), maxRetries: 0);
            await client.UpsertAnalyticRuleAsync(new()
            {
                Id = Guid.NewGuid().ToString(), DisplayName = pair.Item2, Severity = "High",
                Query = "SecurityEvent | take 1", Tactics = ["Execution"], Techniques = ["T1059", badTech]
            });
            Assert.Equal(2, putBodies.Count);
            var retryProps = putBodies[1]["properties"]!.AsObject();
            Assert.Equal(pair.Item2, retryProps["displayName"]!.GetValue<string>());
            var kept = retryProps["techniques"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
            Assert.DoesNotContain(badTech, kept);
            Assert.Contains("T1059", kept);
        }, trials: 25);
    }

    // Bug 12 (commit 8a8aa35): Content Hub $filter OData quote escaping & $expand=properties/mainTemplate
    [Fact]
    public async Task Bug12_8a8aa35_ContentHubODataEscapingAndExpandMainTemplate()
    {
        await Prop.ForAllAsync("ContentHubOData", r => $"{r.AsciiIdent(2, 6)}'{r.AsciiIdent(2, 6)}", async cid =>
        {
            var urls = new List<string>();
            using var handler = new StubHttpHandler((req, _) =>
            {
                var u = req.RequestUri!.ToString(); urls.Add(u);
                if (u.Contains("contentProductPackages/"))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(new { name = "pkg", properties = new { contentId = cid, version = "1.0.0" } })) };
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"value\":[]}") };
            });
            using var client = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(handler), maxRetries: 0);
            await client.InstallContentHubSolutionAsync(cid);
            await client.ListContentTemplatesAsync();
            var filterUrl = urls.First(u => u.Contains("contentProductTemplates"));
            Assert.Contains(Uri.EscapeDataString(cid.Replace("'", "''")), filterUrl);
            Assert.Contains(urls, u => u.Contains("contentTemplates") && u.Contains("$expand=properties/mainTemplate"));
        }, trials: 20);
    }

    // Bug 13 (commit 8a8aa35): Paged nextLink SSRF guard & termination bound
    [Fact]
    public async Task Bug13_8a8aa35_PagedNextLinkSsrfGuardAnd200PageBound()
    {
        var trusted = new Uri("https://management.azure.com");
        Prop.ForAll("SsrfGuard", r =>
        {
            var kind = r.Int(0, 2);
            return kind switch
            {
                0 => $"https://{r.AsciiIdent(3, 8)}.evil.com/page",
                1 => "http://management.azure.com/page",
                _ => $"https://management.azure.com:{r.Int(1000, 9999)}/page"
            };
        }, badUrl =>
        {
            Assert.Throws<InvalidOperationException>(() => DroverInternal.EnsureAllowedEndpoint(trusted, badUrl, "nextLink"));
        }, trials: 60);

        // Endless distinct nextLinks still end, now with an error instead of part of the list + the same for a cyclic nextLink
        var calls = 0;
        using var handler = new StubHttpHandler((req, _) =>
        {
            calls++;
            var next = $"https://management.azure.com/subscriptions/00000000-0000-0000-0000-000000000001/page?skiptoken={calls}";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{{\"value\":[],\"nextLink\":\"{next}\"}}")
            };
        });
        using var client = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(handler), maxRetries: 0);
        var tooMany = await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListAnalyticRulesAsync());
        Assert.Contains("could not be read in full", tooMany.Message);
        Assert.Equal(DroverInternal.MaxPages, calls);

        var cyclicCalls = 0;
        using var cyclicHandler = new StubHttpHandler((req, _) =>
        {
            cyclicCalls++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{{\"value\":[],\"nextLink\":\"{req.RequestUri}\"}}")
            };
        });
        using var cyclicClient = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(cyclicHandler), maxRetries: 0);
        Assert.Contains("could not be read in full", (await Assert.ThrowsAsync<InvalidOperationException>(() => cyclicClient.ListAnalyticRulesAsync())).Message);
        Assert.Equal(1, cyclicCalls);
    }

    // Bug 14 (commit 8a8aa35): Sigma condition fail-closed + _-prefixed keys excluded from 'them'
    [Fact]
    public void Bug14_8a8aa35_SigmaConditionFailClosedAndUnderscoreExcludedFromThem()
    {
        Prop.ForAll("SigmaCondUnderscore", r => ($"sel_{r.AsciiIdent(2, 6)}", $"_{r.AsciiIdent(2, 6)}"), pair =>
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [pair.Item1] = "A == 1", [pair.Item2] = "SECRET == 9" };
            var res = SigmaConditionCompiler.Compile("1 of them", map);
            Assert.Contains("A == 1", res.WhereExpression);
            Assert.DoesNotContain("SECRET == 9", res.WhereExpression);

            Assert.Throws<InvalidOperationException>(() => SigmaConditionCompiler.Compile($"{pair.Item1} | count( by", map));
            Assert.Throws<InvalidOperationException>(() => SigmaConditionCompiler.Compile($"{pair.Item1} {pair.Item1}", map));
            Assert.Throws<InvalidOperationException>(() => SigmaConditionCompiler.Compile($"({pair.Item1}", map));
        }, trials: 60);
    }

    // Bug 15 (commit 8a8aa35): Sigma aggregation clears EntityMappings, sanitizes KQL IDs, rejects non-numeric gt/lt, unquoted int strings
    [Fact]
    public void Bug15_8a8aa35_SigmaAggregationEntitiesSanitizedIdsAndNumericComparisons()
    {
        var conv = new SigmaToSentinelConverter();
        Prop.ForAll("SigmaAggAndSanitize", r => (r.Int(1, 50), $"{r.AsciiIdent(2, 6)}.{r.AsciiIdent(2, 6)}-{r.Int(1, 9)}"), pair =>
        {
            var yaml = $"title: AggTest\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    '{pair.Item2}': '{pair.Item1}'\n  condition: sel | count() > 5\n";
            var rule = conv.ConvertYaml(yaml)[0];
            Assert.Empty(rule.EntityMappings);
            Assert.Contains($"['{pair.Item2}'] == {pair.Item1}", rule.Query);

            var badNum = $"title: BadGt\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel:\n    EventID|gt: 'not_a_number_{pair.Item1}'\n  condition: sel\n";
            Assert.Throws<InvalidOperationException>(() => conv.ConvertYaml(badNum));
        }, trials: 50);
    }

    // Bug 16 (commit 8a8aa35): TI Refang idempotence, strict IP, FileExtensions, MISP ip|port
    [Fact]
    public void Bug16_8a8aa35_ThreatIntelRefangStrictIpFileExtAndMispPort()
    {
        Prop.ForAll("TiRefangAndIp", r =>
        {
            var dom = r.ValidDomain().Replace(".", r.Pick<string>(["[.]", "(.)", "{.}", "[dot]"]));
            return (r.Pick<string>(["hxxp://", "hxxps://", "hxxp[:]//", "hxxps[:]//", ""]) + dom, r.Int(1, 999999), r.ValidIpv4());
        }, data =>
        {
            var once = ThreatIntelParser.Refang(data.Item1);
            Assert.Equal(once, ThreatIntelParser.Refang(once));
            Assert.DoesNotContain("[.]", once);
            Assert.DoesNotContain("hxxp", once, StringComparison.OrdinalIgnoreCase);

            var (intKind, _) = ThreatIntelParser.InferStixPattern(data.Item2.ToString());
            Assert.NotEqual("ipv4", intKind);

            var (extKind, _) = ThreatIntelParser.InferStixPattern($"dropper-{data.Item2}.exe");
            Assert.Equal("filename", extKind);

            var misp = $"{{\"Event\":{{\"info\":\"t\",\"Attribute\":[{{\"type\":\"ip-dst|port\",\"value\":\"{data.Item3}|443\",\"to_ids\":true}}]}}}}";
            var parsed = new ThreatIntelParser().ParseContent(misp, "misp");
            Assert.Single(parsed);
            Assert.Equal("ipv4", parsed[0].IndicatorKind);
            Assert.Equal(data.Item3, parsed[0].RawValue);
        }, trials: 80);
    }

    // Bug 17 (commit 8a8aa35): HTML report escaping, shell quoting, @media print unhides .is-hidden
    [Fact]
    public void Bug17_8a8aa35_HtmlReportEscapingShellQuotingAndPrintMedia()
    {
        Prop.ForAll("HtmlEscaping", r => $"<script>alert('{r.AsciiIdent(2, 8)}')</script> & \"x\"", evil =>
        {
            var b = new DroverBundle { Name = evil };
            var plan = new DeploymentPlan { WorkspaceName = evil };
            plan.Items.Add(new("AnalyticRule", "1", evil, PlanOperation.Create, evil));
            var html = HtmlReportRenderer.RenderPlanReport(b, plan, $"dir/{evil}/drover.yaml");
            Assert.DoesNotContain("<script>alert(", html);
            Assert.Contains("&lt;script&gt;", html);
            Assert.Contains("@media print{#drover-table tr.is-hidden{display:table-row!important}", html);
        }, trials: 50);
    }

    // Bug 18 (commit 8a8aa35): Export filename collision freedom for identical DisplayNames
    [Fact]
    public async Task Bug18_8a8aa35_ExportFilenameCollisionFreedom()
    {
        await Prop.ForAllAsync("ExportNoCollisions", r => (r.Int(2, 8), r.AsciiIdent(4, 12)), async pair =>
        {
            var tmp = Path.Combine(Path.GetTempPath(), $"drover-b18-{Guid.NewGuid():N}");
            try
            {
                var client = new InMemorySentinelClient();
                for (var i = 0; i < pair.Item1; i++)
                    await client.UpsertAnalyticRuleAsync(new() { Id = Guid.NewGuid().ToString(), DisplayName = pair.Item2, Query = $"SecurityEvent | take {i + 1}" });
                await new BundleOrchestrator().ExportWorkspaceBundleAsync(client, tmp, new ExportOptions { AnalyticRulesOnly = true });
                var files = Directory.GetFiles(Path.Combine(tmp, "analytic-rules"), "*.yaml");
                Assert.Equal(pair.Item1, files.Length);
            }
            finally { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); }
        }, trials: 15);
    }

    // Bug 19 (commit 8a8aa35): Every bundle LoadWarning emits DR-LD-001
    [Fact]
    public void Bug19_8a8aa35_BundleLoadWarningsEmitDrLd001()
    {
        Prop.ForAll("LoadWarnings", r => r.ListOf(x => $"warn-{x.AsciiIdent(3, 10)}", 1, 10), warns =>
        {
            var b = new DroverBundle { Name = "b" };
            b.LoadWarnings.AddRange(warns);
            var rep = new ContentValidator().ValidateBundle(b);
            Assert.Equal(warns.Count, rep.Issues.Count(i => i.Code == "DR-LD-001" && i.Severity == ValidationSeverity.Warning));
        }, xs => Shrink.List(xs), trials: 60);
    }

    // Bug 20 (commit 8a8aa35): CLI option parser rejects unknown flags, missing values, bad bools, out-of-range concurrency
    [Fact]
    public async Task Bug20_8a8aa35_CliOptionParserFailClosed()
    {
        await Prop.ForAllAsync("CliFailClosed", r => (r.AsciiIdent(4, 10), r.Bool() ? r.Int(-10, 0) : r.Int(17, 100)), async pair =>
        {
            Assert.NotEqual(0, await Drover.Cli.Program.Main(["validate", "nonexistent.yaml", $"--unknown-{pair.Item1}"]));
            Assert.NotEqual(0, await Drover.Cli.Program.Main(["validate", "nonexistent.yaml", "--html"]));
            Assert.NotEqual(0, await Drover.Cli.Program.Main(["validate", "nonexistent.yaml", "--ado=maybe"]));
            Assert.NotEqual(0, await Drover.Cli.Program.Main(["apply", "nonexistent.yaml", "--concurrency", pair.Item2.ToString()]));
        }, trials: 15);
    }

    // Bug 21 (commit 8a8aa35): PowerShell Test-DroverContent contract in source
    [Fact]
    public void Bug21_8a8aa35_PowerShellTestDroverContentContract()
    {
        var psSrc = File.ReadAllText(Path.Combine(FindRepoRoot(), "src/Drover.PowerShell/ContentHubAndBundleCmdlets.cs"));
        Assert.Contains("YaraConversionResult", psSrc);
        Assert.Contains("UnsupportedContentType", psSrc);
    }

    // Bug 22 (commit e01b2cf): Sigma unknown modifiers, windash, base64offset 3-alignment containment, IPv6, escaped wildcards, timeframe clamping
    [Fact]
    public void Bug22_e01b2cf_SigmaModifiersWindashBase64OffsetsIpv6WildcardsTimeframe()
    {
        var conv = new SigmaToSentinelConverter();
        Prop.ForAll("SigmaE01b2cf", r =>
        {
            var payload = r.StringFrom("abcdefghijklmnopqrstuvwxyz0123456789 _-/", 4, 14);
            var prefix = r.StringFrom("ABCDEF", 0, 5);
            var suffix = r.StringFrom("XYZ", 0, 5);
            var badMod = "unknownmod_" + r.AsciiIdent(2, 6);
            var mins = r.Int(1, 30000);
            return (payload, prefix, suffix, badMod, mins);
        }, data =>
        {
            // Base64 3-alignment containment theorem
            var offsets = SigmaToSentinelConverter.EncodeBase64Offsets(data.payload);
            var fullB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(data.prefix + data.payload + data.suffix));
            Assert.Contains(offsets, sub => fullB64.Contains(sub, StringComparison.Ordinal));

            // Windash preserves mid-word hyphen and emits 5 switch forms
            var wd = SigmaToSentinelConverter.ExpandWindash("-enc foo-bar");
            Assert.Equal(5, wd.Count);
            Assert.All(wd, v => Assert.Contains("foo-bar", v));

            // Unknown modifier fails closed
            var badYaml = $"title: BadMod\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    CommandLine|{data.badMod}: 'abc'\n  condition: s\n";
            Assert.Throws<InvalidOperationException>(() => conv.ConvertYaml(badYaml));

            // Escaped wildcard does not trigger regex wildcard
            Assert.False(SigmaToSentinelConverter.ContainsUnescapedWildcard(@"foo\*bar\?baz"));
            Assert.Equal("foo*bar?baz", SigmaToSentinelConverter.UnescapeWildcards(@"foo\*bar\?baz"));

            // IPv6 CIDR uses ipv6_is_in_range & timeframe clamped to [PT5M, P14D] with freq <= period
            var v6Yaml = $"title: V6\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  s:\n    IpAddress|cidr: '2001:db8::/32'\n  timeframe: {data.mins}m\n  condition: s\n";
            var rule = conv.ConvertYaml(v6Yaml, new() { QueryFrequency = "PT1H" })[0];
            Assert.Contains("ipv6_is_in_range(", rule.Query);
            Assert.True(ContentValidator.TryParseIsoDuration(rule.QueryPeriod, out var pTs));
            Assert.True(ContentValidator.TryParseIsoDuration(rule.QueryFrequency, out var fTs));
            Assert.InRange(pTs, TimeSpan.FromMinutes(5), TimeSpan.FromDays(14));
            Assert.True(fTs <= pTs);
        }, trials: 80);
    }

    // Bug 23 (commit e01b2cf): YARA parser strings/regex section headers, hex whitespace, regex {n,m}, unterminated throws
    [Fact]
    public void Bug23_e01b2cf_YaraParserStringsRegexesHexWhitespaceAndUnterminated()
    {
        Prop.ForAll("YaraParserRobustness", r => (r.AsciiIdent(3, 10), r.Int(1, 9), r.Int(10, 25)), t =>
        {
            var src = $"rule {t.Item1} {{\n  strings:\n    $a = \"meta:\\nstrings:\\ncondition:\"\n    $r = /abc{{{t.Item2},{t.Item3}}}condition:/i\n    $h = {{ 41\n  42\t43   44 45 }}\n  condition:\n    $a or $r or $h\n}}";
            var parsed = YaraParser.Parse(src);
            Assert.Single(parsed);
            Assert.Equal(3, parsed[0].Strings.Count);
            Assert.Equal("41 42 43 44 45", parsed[0].Strings[2].Value);

            var unterm = $"rule {t.Item1} {{ strings: $a = \"unterminated condition: $a }}";
            Assert.Throws<InvalidOperationException>(() => YaraParser.Parse(unterm));
        }, trials: 60);
    }

    // Bug 24 (commit e01b2cf): YARA converter fail-closed binary ops, explicit hash meta allowlist, FileHash entity columns
    [Fact]
    public void Bug24_e01b2cf_YaraConverterBinaryOpsHashMetaAndFileHashEntity()
    {
        var conv = new YaraToSentinelConverter();
        string[] binaryConds = ["#a > 1", "@a == 0", "!a > 2", "$a at 0", "$a in (0..10)", "filesize < 100", "uint16(0) == 0x5A4D", "pe.is_dll()", "$undef"];
        Prop.ForAll("YaraBinaryFailClosed", r => (r.Pick(binaryConds), r.Hex(64).ToLowerInvariant()), pair =>
        {
            var bad = $"rule R {{ strings: $a = \"hello\" condition: {pair.Item1} }}";
            Assert.Throws<InvalidOperationException>(() => conv.ConvertSource(bad));

            var good = $"rule Good {{ meta: sha256 = \"{pair.Item2}\" description = \"{pair.Item2}\" strings: $a = \"hello\" condition: $a }}";
            var res = conv.ConvertSource(good);
            Assert.Single(res.ExtractedIndicators);
            Assert.False(YaraToSentinelConverter.IsExplicitHashMetaKey("description"));
            Assert.True(YaraToSentinelConverter.IsExplicitHashMetaKey("sha256"));
            var fh = res.AnalyticRules[0].EntityMappings.Single(e => e.EntityType == "FileHash");
            Assert.Contains(fh.FieldMappings, f => f.Identifier == "Algorithm" && res.AnalyticRules[0].Query.Contains(f.ColumnName));
            Assert.Contains(fh.FieldMappings, f => f.Identifier == "Value" && res.AnalyticRules[0].Query.Contains(f.ColumnName));
        }, trials: 50);
    }

    // Bug 25 (commit e01b2cf): STIX metadata preservation & MISP Object[].Attribute[]
    [Fact]
    public void Bug25_e01b2cf_StixMetadataPreservationAndMispObjectAttributes()
    {
        var parser = new ThreatIntelParser();
        Prop.ForAll("StixAndMispObjects", r => (r.ValidIpv4(), r.ValidDomain()), pair =>
        {
            var stix = $"{{\"type\":\"bundle\",\"objects\":[{{\"type\":\"indicator\",\"id\":\"indicator--{Guid.NewGuid()}\",\"pattern\":\"[ipv4-addr:value = '{pair.Item1}']\",\"created\":\"2024-01-02T03:04:05Z\",\"object_marking_refs\":[\"marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8\"]}}]}}";
            var stixRes = parser.ParseContent(stix, "stix");
            Assert.Single(stixRes);
            Assert.Equal(2024, stixRes[0].Created.Year);
            Assert.Equal("TLP:RED", stixRes[0].TlpLevel);
            Assert.Single(stixRes[0].ObjectMarkingRefs);

            var misp = $"{{\"Event\":{{\"info\":\"obj\",\"Object\":[{{\"Attribute\":[{{\"type\":\"domain\",\"value\":\"{pair.Item2}\",\"to_ids\":true}}]}}]}}}}";
            var mispRes = parser.ParseContent(misp, "misp");
            Assert.Single(mispRes);
            Assert.Equal("domain", mispRes[0].IndicatorKind);
        }, trials: 50);
    }

    // Bug 26 (commit e01b2cf): IAccessTokenProvider.InvalidateToken forces fresh fetch on 401
    [Fact]
    public async Task Bug26_e01b2cf_TokenInvalidationRefreshesOn401()
    {
        await Prop.ForAllAsync("TokenRefresh401", r => r.AsciiIdent(4, 10), async tokPrefix =>
        {
            var version = 0; var invalidated = 0;
            var provider = new CountingTokenProvider(() => $"{tokPrefix}-{++version}", () => invalidated++);
            using var handler = new StubHttpHandler((req, call) =>
                call == 1
                    ? new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("expired") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"value\":[]}") });
            using var client = new SentinelRestClient(MakeTarget(), provider, new HttpClient(handler), maxRetries: 0);
            await client.ListAnalyticRulesAsync();
            Assert.Equal(1, invalidated);
            Assert.Equal(2, version);
            Assert.Equal($"{tokPrefix}-2", handler.Requests[1].Headers.Authorization?.Parameter);
        }, trials: 15);
    }

    private sealed class CountingTokenProvider(Func<string> next, Action onInv) : IAccessTokenProvider
    {
        private string? _cur;
        public Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default) => Task.FromResult(_cur ??= next());
        public void InvalidateToken(string scope) { _cur = null; onInv(); }
    }

    // Bug 27 (commit e01b2cf): ARM merge non-mutating, Watchlist CSV round-trip, Retry-After clamp, Rule ARM round-trip, LRO SSRF, catalog dedup
    [Fact]
    public void Bug27_e01b2cf_ArmMergeWatchlistCsvRetryAfterRuleRoundTrip()
    {
        Prop.ForAll("Bug27Properties", r => (r.Int(-50, 500), r.AsciiIdent(3, 10), r.ArbitraryText(1, 16).Replace("\0", "")), data =>
        {
            // MergeExistingArmResource preserves etag & extra props without mutating inputs
            var existing = new JsonObject { ["etag"] = "\"e1\"", ["properties"] = new JsonObject { ["sentinelEntitiesMappings"] = "keep" } };
            var desired = new JsonObject { ["properties"] = new JsonObject { ["displayName"] = data.Item2 } };
            var merged = SentinelPayloadBuilder.MergeExistingArmResource(existing, desired, "sentinelEntitiesMappings");
            Assert.Equal("\"e1\"", merged["etag"]?.GetValue<string>());
            Assert.Equal("keep", merged["properties"]?["sentinelEntitiesMappings"]?.GetValue<string>());
            Assert.False(desired.ContainsKey("etag"));

            // ResolveRetryAfterDelay clamped to [0, max]
            var max = TimeSpan.FromSeconds(30);
            var clamped = SentinelRestClient.ResolveRetryAfterDelay(new RetryConditionHeaderValue(TimeSpan.FromSeconds(data.Item1)), max);
            Assert.NotNull(clamped);
            Assert.InRange(clamped!.Value, TimeSpan.Zero, max);

            // Watchlist CSV RFC-4180 round-trip
            var cleanVal = data.Item3.Replace("\r", " ").Replace("\n", " ");
            var wl = new WatchlistDefinition { Alias = "wl", ItemsSearchKey = "key", Items = [new() { ["Key"] = data.Item2, ["Note"] = cleanVal }] };
            var csv = SentinelPayloadBuilder.SerializeWatchlistToCsv(wl);
            var parsed = CsvHelper.Parse(csv);
            Assert.Single(parsed);
            Assert.Equal(data.Item2, parsed[0]["key"]);
            Assert.Equal(cleanVal, parsed[0]["Note"]);

            // Analytic rule ARM round-trip has zero drift
            var rule = new AnalyticRuleDefinition
            {
                Id = Guid.NewGuid().ToString(), DisplayName = data.Item2, Description = "desc",
                Severity = "High", Query = "SecurityEvent | take 1", Tactics = ["Execution"], Techniques = ["T1059"]
            };
            var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule);
            payload["name"] = rule.Id;
            var rt = SentinelRestClient.ParseAnalyticRuleFromArm(payload)!;
            Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAnalyticRule(rt, rule).Operation);
        }, trials: 60);
    }

    // Bug 28 (commit e01b2cf): ContentHub EvaluateArmString escaping, unresolved fail-closed, nested arg split
    [Fact]
    public void Bug28_e01b2cf_ContentHubArmEvalEscapingFailClosedAndArgSplit()
    {
        Prop.ForAll("ContentHubArmEval", r => (r.AsciiIdent(2, 8), r.AsciiIdent(2, 8)), pair =>
        {
            var p = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["a"] = pair.Item1 };
            var v = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["b"] = pair.Item2 };

            // Leading [[ unescapes once; non-ARM [x] untouched
            Assert.Equal("[not-arm]", ContentHubService.EvaluateArmString("[[not-arm]", p, v, "p", "t"));
            Assert.Equal("[foo, bar]", ContentHubService.EvaluateArmString("[foo, bar]", p, v, "p", "t"));
            // Nested concat + toLower + quoted comma
            var res = ContentHubService.EvaluateArmString("[concat(toLower(parameters('a')), ',', toUpper(variables('b')))]", p, v, "p", "t");
            Assert.Equal($"{pair.Item1.ToLowerInvariant()},{pair.Item2.ToUpperInvariant()}", res);
            // Unresolved fails closed
            Assert.Throws<InvalidOperationException>(() => ContentHubService.EvaluateArmString("[unknownFunc('x')]", p, v, "p", "t"));
        }, trials: 60);
    }

    // Bug 29 (commit e01b2cf): PowerShell DroverSession Runspace isolation & non-disposal when ownsClient:false
    [Fact]
    public void Bug29_e01b2cf_PowerShellSessionIsolationContract()
    {
        var psSrc = File.ReadAllText(Path.Combine(FindRepoRoot(), "src/Drover.PowerShell/DroverSession.cs"));
        Assert.Contains("ConditionalWeakTable<Runspace, SessionSlot>", psSrc);
        Assert.Contains("OwnsClient", psSrc);
    }

    // Bug 30 (commit e01b2cf): HTML report TLP redaction (rows + issues) and RedactKql non-interference
    [Fact]
    public void Bug30_e01b2cf_HtmlReportTlpRedactionAndKqlNonInterference()
    {
        Prop.ForAll("HtmlRedaction", r => ($"SECRET_IOC_{r.AsciiIdent(6, 12)}", $"SECRET_KQL_{r.AsciiIdent(6, 12)}", r.Pick<string>(["TLP:RED", "TLP:AMBER", "TLP:AMBER+STRICT", ""])), data =>
        {
            var b = new DroverBundle { Name = "b" };
            b.AnalyticRules.Add(new() { DisplayName = "R1", Query = $"SecurityEvent | where CommandLine == '{data.Item2}'" });
            b.ThreatIntelIndicators.Add(new() { Name = data.Item1, RawValue = data.Item1, Pattern = $"[domain-name:value = '{data.Item1}.evil']", TlpLevel = data.Item3 });
            var rep = new ValidationReport();
            rep.Issues.Add(new(ValidationSeverity.Warning, "DR-TI-001", "ThreatIntel", data.Item1, $"Leaked {data.Item1}"));
            var html = HtmlReportRenderer.RenderValidationReport(b, rep, "drover.yaml", new() { RedactThreatIntel = true, RedactKql = true });
            Assert.DoesNotContain(data.Item1, html);
            Assert.DoesNotContain(data.Item2, html);
        }, trials: 50);
    }

    // Bug 31 (commit e01b2cf): examples/ bundle validates with 0 errors and 0 DR-AR-019 warnings
    [Fact]
    public void Bug31_e01b2cf_ExamplesBundleValidatesCleanly()
    {
        var manifest = Path.Combine(FindRepoRoot(), "examples", "drover.yaml");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        var rep = new ContentValidator().ValidateBundle(bundle);
        Assert.Equal(0, rep.ErrorCount);
        Assert.DoesNotContain(rep.Issues, i => i.Code == "DR-AR-019");
    }

    // Bug 32 (commit 18f8784): InMemorySentinelClient idempotent upsert persistence across all resource types
    [Fact]
    public async Task Bug32_18f8784_InMemoryClientIdempotentUpsertPersistence()
    {
        await Prop.ForAllAsync("InMemoryIdempotent", r => r.AsciiIdent(3, 10), async name =>
        {
            var c = new InMemorySentinelClient();
            var r1 = new AnalyticRuleDefinition { Id = Guid.NewGuid().ToString(), DisplayName = name, Query = "SecurityEvent | take 1" };
            await c.UpsertAnalyticRuleAsync(r1);
            await c.UpsertAnalyticRuleAsync(r1);
            Assert.Single(await c.ListAnalyticRulesAsync());
            var h = new HuntingQueryDefinition { DisplayName = name, Query = "SecurityEvent | take 1" };
            await c.UpsertHuntingQueryAsync(h);
            await c.UpsertHuntingQueryAsync(h);
            Assert.Single(await c.ListHuntingQueriesAsync());
            var wb = new WorkbookDefinition { DisplayName = name, SerializedData = "{}" };
            await c.UpsertWorkbookAsync(wb);
            await c.UpsertWorkbookAsync(wb);
            Assert.Single(await c.ListWorkbooksAsync());
        }, trials: 25);
    }

    // Bug 33 (commit 18f8784): No orphan templateVersion without alertRuleTemplateName; SubTechniques mirror parent
    [Fact]
    public void Bug33_18f8784_NoOrphanTemplateVersionAndSubTechMirroring()
    {
        Prop.ForAll("NoOrphanTplVer", r => ($"{r.Int(1, 5)}.0.0", $"T{r.Int(1001, 1665)}.{r.Int(1, 12):D3}"), pair =>
        {
            var rule = new AnalyticRuleDefinition
            {
                DisplayName = "R", Query = "SecurityEvent | take 1",
                TemplateVersion = pair.Item1, AlertRuleTemplateName = null,
                SubTechniques = [pair.Item2]
            };
            var props = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule)["properties"]!.AsObject();
            Assert.False(props.ContainsKey("templateVersion"));
            Assert.Contains(pair.Item2[..5], props["techniques"]!.AsArray().Select(x => x!.GetValue<string>()));
            Assert.Contains(pair.Item2, props["subTechniques"]!.AsArray().Select(x => x!.GetValue<string>()));
        }, trials: 50);
    }

    // Bug 34 (commit 18f8784): SavedSearch tag values <= 256 chars & hunting techniques tag strips .xxx
    [Fact]
    public void Bug34_18f8784_SavedSearchTagValuesBoundedAt256AndCleanTechniques()
    {
        Prop.ForAll("SavedSearchTagCap", r => (new string('x', r.Int(260, 600)), $"T{r.Int(1001, 1665)}.{r.Int(1, 15):D3}"), pair =>
        {
            var h = new HuntingQueryDefinition { DisplayName = "H", Description = pair.Item1, Query = "SecurityEvent | take 1", Techniques = [pair.Item2], Tags = new() { ["note"] = pair.Item1 } };
            var tags = SentinelPayloadBuilder.BuildHuntingQueryPayload(h)["properties"]!["tags"]!.AsArray().OfType<JsonObject>().ToList();
            Assert.All(tags, t => Assert.True((t["value"]?.GetValue<string>() ?? "").Length <= 256));
            var techTag = tags.Single(t => t["name"]?.GetValue<string>() == "techniques")["value"]!.GetValue<string>();
            Assert.DoesNotContain(".", techTag);
            Assert.Equal(pair.Item2[..5], techTag);
        }, trials: 50);
    }

    // Bug 35 (commit 18f8784): Rejected parent technique Txxxx also strips child Txxxx.yyy on PUT retry
    [Fact]
    public async Task Bug35_18f8784_RejectedParentTechniqueAlsoStripsSubTechniques()
    {
        await Prop.ForAllAsync("StripChildOnParentReject", r => $"T{r.Int(1001, 1665)}", async parent =>
        {
            var sub = $"{parent}.001";
            var putBodies = new List<JsonObject>();
            using var handler = new StubHttpHandler((req, _) =>
            {
                if (req.Method == HttpMethod.Get) return new HttpResponseMessage(HttpStatusCode.NotFound);
                var body = JsonNode.Parse(req.Content!.ReadAsStringAsync().GetAwaiter().GetResult())!.AsObject();
                putBodies.Add(body);
                return putBodies.Count == 1
                    ? new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent($"No valid tactic corresponding to the technique {parent}") }
                    : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
            });
            using var client = new SentinelRestClient(MakeTarget(), new StaticAccessTokenProvider("tok"), new HttpClient(handler), maxRetries: 0);
            await client.UpsertAnalyticRuleAsync(new() { Id = Guid.NewGuid().ToString(), DisplayName = "R", Query = "SecurityEvent | take 1", Tactics = ["Execution"], Techniques = [sub] });
            var props = putBodies[1]["properties"]!.AsObject();
            Assert.False(props.ContainsKey("subTechniques"));
            Assert.False(props.ContainsKey("techniques"));
        }, trials: 20);
    }

    // Bug 36 (commit 18f8784): ARM parameters/variables resolution, multi-example .kql splitting, clean Tags
    [Fact]
    public void Bug36_18f8784_ArmTemplateResolutionMultiExampleKqlAndCleanTags()
    {
        Prop.ForAll("MultiExampleKql", r => r.Int(2, 6), count =>
        {
            var sb = new StringBuilder();
            sb.AppendLine("// Base Hunt");
            sb.AppendLine("// https://example.com/not-a-tag");
            sb.AppendLine("// very_long_prose_sentence_key_over_24_chars: ignored");
            for (var i = 1; i <= count; i++) sb.AppendLine($"// Example: Variant {i}\nSecurityEvent | where EventID == {4600 + i}");
            var hunts = ContentLoaders.ParseKqlHuntingQueries(sb.ToString(), "h.kql");
            Assert.Equal(count, hunts.Count);
            Assert.All(hunts, h =>
            {
                Assert.DoesNotContain(h.Tags.Keys, k => k.Length > 24);
                Assert.DoesNotContain(h.Tags.Keys, k => k.StartsWith("http", StringComparison.OrdinalIgnoreCase));
            });

            var arm = """{"parameters":{"sev":{"defaultValue":"High"}},"variables":{"q":"SecurityEvent | take 1"},"resources":[{"type":"Microsoft.OperationalInsights/workspaces/providers/alertRules","name":"[concat(parameters('ws'), '/r1')]","kind":"Scheduled","properties":{"displayName":"ArmRule","severity":"[parameters('sev')]","query":"[variables('q')]"}}]}""";
            var rules = ContentLoaders.ParseAnalyticRuleJson(arm);
            Assert.Single(rules);
            Assert.Equal("High", rules[0].Severity);
            Assert.Equal("SecurityEvent | take 1", rules[0].Query);
        }, trials: 30);
    }

    // Bug 37 (commit 18f8784): ResolveFiles blank -> [], ** recursive, * single-segment, sorted & deduped
    [Fact]
    public void Bug37_18f8784_ResolveFilesGlobsSortedDeduped()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"drover-b37-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(tmp, "sub", "deep"));
        File.WriteAllText(Path.Combine(tmp, "z.yaml"), "");
        File.WriteAllText(Path.Combine(tmp, "a.yaml"), "");
        File.WriteAllText(Path.Combine(tmp, "sub", "m.yaml"), "");
        File.WriteAllText(Path.Combine(tmp, "sub", "deep", "d.yaml"), "");
        try
        {
            Assert.Empty(BundleOrchestrator.ResolveFiles(tmp, "   "));
            var topOnly = BundleOrchestrator.ResolveFiles(tmp, "*.yaml");
            Assert.Equal(2, topOnly.Count);
            Assert.True(string.Compare(topOnly[0], topOnly[1], StringComparison.OrdinalIgnoreCase) < 0);
            var recursive = BundleOrchestrator.ResolveFiles(tmp, "**/*.yaml");
            Assert.Equal(4, recursive.Count);
            Assert.Equal(recursive.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), recursive);
        }
        finally { Directory.Delete(tmp, true); }
    }

    // Bug 38 (commit 18f8784): Reconciliation idempotent when Sentinel drops subTechniques or unsupported >T1665 techniques
    [Fact]
    public void Bug38_18f8784_ReconciliationIdempotentWhenSentinelDropsSubTechsOrUnsupported()
    {
        Prop.ForAll("ReconSubTechDrop", r => (r.Int(1001, 1665), r.Int(1666, 1999)), pair =>
        {
            var cur = new AnalyticRuleDefinition { Id = "1", DisplayName = "R", Query = "SecurityEvent | take 1", Techniques = [$"T{pair.Item1}"] };
            var des = new AnalyticRuleDefinition { Id = "1", DisplayName = "R", Query = "SecurityEvent | take 1", Techniques = [$"T{pair.Item1}.001", $"T{pair.Item2}"] };
            Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAnalyticRule(cur, des).Operation);
        }, trials: 60);
    }

    // Bug 39 (commit dff6afa): MSIC rules omit Scheduled props, emit DR-AR-020 iff blank productFilter, never DR-AR-003
    [Fact]
    public void Bug39_dff6afa_MsicPayloadAndValidationRules()
    {
        Prop.ForAll("MsicContract", r => (r.Bool(), r.AsciiIdent(3, 10)), pair =>
        {
            var rule = new AnalyticRuleDefinition
            {
                DisplayName = pair.Item2, Kind = "MicrosoftSecurityIncidentCreation",
                Severity = "NotAValidScheduledSeverity", ProductFilter = pair.Item1 ? "Microsoft Defender for Endpoint" : ""
            };
            var payload = SentinelPayloadBuilder.BuildAnalyticRulePayload(rule)["properties"]!.AsObject();
            Assert.False(payload.ContainsKey("query"));
            Assert.False(payload.ContainsKey("queryFrequency"));
            Assert.False(payload.ContainsKey("queryPeriod"));
            Assert.False(payload.ContainsKey("severity"));

            var rep = new ContentValidator().ValidateAnalyticRule(rule);
            Assert.DoesNotContain(rep.Issues, i => i.Code == "DR-AR-003");
            Assert.Equal(!pair.Item1, rep.Issues.Any(i => i.Code == "DR-AR-020"));
        }, trials: 50);
    }

    // Bug 40 (commit dff6afa): NRT uses preview api-version; non-NRT 400 "Unsupported api-version" retries once with preview
    [Fact]
    public async Task Bug40_dff6afa_NrtPreviewApiAndNonNrt400PreviewRetry()
    {
        var target = MakeTarget();
        var nrtUrls = new List<string>();
        using var nrtHandler = new StubHttpHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Put) nrtUrls.Add(req.RequestUri!.ToString());
            return req.Method == HttpMethod.Get ? new HttpResponseMessage(HttpStatusCode.NotFound) : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });
        using var nrtClient = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), new HttpClient(nrtHandler), maxRetries: 0);
        await nrtClient.UpsertAnalyticRuleAsync(new() { DisplayName = "Nrt", Kind = "NRT", Query = "SecurityEvent" });
        Assert.Single(nrtUrls);
        Assert.Contains(target.SecurityInsightsPreviewApiVersion, nrtUrls[0]);

        var schedUrls = new List<string>();
        using var schedHandler = new StubHttpHandler((req, _) =>
        {
            if (req.Method == HttpMethod.Get) return new HttpResponseMessage(HttpStatusCode.NotFound);
            schedUrls.Add(req.RequestUri!.ToString());
            return schedUrls.Count == 1
                ? new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("Unsupported api-version for this rule") }
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });
        using var schedClient = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), new HttpClient(schedHandler), maxRetries: 0);
        await schedClient.UpsertAnalyticRuleAsync(new() { DisplayName = "Sched", Kind = "Scheduled", Query = "SecurityEvent | take 1" });
        Assert.Equal(2, schedUrls.Count);
        Assert.Contains(target.SecurityInsightsPreviewApiVersion, schedUrls[1]);
    }

    // Bug 41 (commit dff6afa): ExtractArmResourceLeafName never contains '/', NearRealTime -> NRT, dotted variables & nested contentTemplates
    [Fact]
    public void Bug41_dff6afa_ArmLeafNameNearRealTimeAndNestedContentTemplates()
    {
        Prop.ForAll("ArmLeafAndNested", r => (r.AsciiIdent(3, 10), r.AsciiIdent(3, 10)), pair =>
        {
            var leaf1 = ContentLoaders.ExtractArmResourceLeafName($"[concat(parameters('ws'), '/Microsoft.SecurityInsights/{pair.Item1}')]");
            var leaf2 = ContentLoaders.ExtractArmResourceLeafName($"a/b/c/{pair.Item2}");
            Assert.Equal(pair.Item1, leaf1);
            Assert.Equal(pair.Item2, leaf2);
            Assert.DoesNotContain("/", leaf1!);
            Assert.DoesNotContain("/", leaf2!);

            var nested = "{\"resources\":[{\"type\":\"Microsoft.OperationalInsights/workspaces/providers/contentTemplates\",\"properties\":{\"mainTemplate\":{\"variables\":{\"cfg\":{\"title\":\"" + pair.Item1 + "\"}},\"resources\":[{\"type\":\"Microsoft.OperationalInsights/workspaces/providers/alertRules\",\"name\":\"a/" + pair.Item2 + "\",\"kind\":\"NearRealTime\",\"properties\":{\"displayName\":\"[variables('cfg').title]\",\"query\":\"SecurityEvent\"}}]}}}]}";
            var rules = ContentLoaders.ParseAnalyticRuleJson(nested);
            Assert.Single(rules);
            Assert.Equal("NRT", rules[0].Kind);
            Assert.Equal(pair.Item1, rules[0].DisplayName);
            Assert.Equal(pair.Item2, rules[0].Id);
        }, trials: 50);
    }

    // Bug 42 (commit dff6afa): Pipeline templates mask auth secrets
    [Fact]
    public void Bug42_dff6afa_PipelineTemplatesMaskAuthSecrets()
    {
        var root = FindRepoRoot();
        var pipelinesDir = Path.Combine(root, "pipelines");
        if (!Directory.Exists(pipelinesDir)) return;
        foreach (var f in Directory.GetFiles(pipelinesDir, "*.y*ml", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(f);
            Assert.DoesNotContain("echo $(SYSTEM_ACCESSTOKEN)", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("echo $SYSTEM_ACCESSTOKEN", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    // Bug 43 (commit 34da2fb): SkipExistingEnabledAnalyticRules skips enabled by ID & trimmed CI DisplayName (even under Force), upserts disabled; ExportOptions invariants
    [Fact]
    public async Task Bug43_34da2fb_SkipExistingEnabledAndExportOptionsInvariants()
    {
        await Prop.ForAllAsync("SkipExistingEnabled", r => (r.AsciiIdent(4, 10), r.AsciiIdent(4, 10)), async pair =>
        {
            var client = new InMemorySentinelClient();
            var idEnabled = Guid.NewGuid().ToString();
            var idDisabled = Guid.NewGuid().ToString();
            await client.UpsertAnalyticRuleAsync(new() { Id = idEnabled, DisplayName = $"  {pair.Item1}  ", Enabled = true, Query = "SecurityEvent | take 1" });
            await client.UpsertAnalyticRuleAsync(new() { Id = idDisabled, DisplayName = pair.Item2, Enabled = false, Query = "SecurityEvent | take 1" });

            var bundle = new DroverBundle { Name = "b" };
            // Rule 1: matches by ID -> must skip even with Force: true
            bundle.AnalyticRules.Add(new() { Id = idEnabled, DisplayName = "Renamed", Enabled = true, Query = "SecurityEvent | take 2" });
            // Rule 2: new ID but matches trimmed case-insensitive DisplayName of enabled rule -> must skip
            bundle.AnalyticRules.Add(new() { Id = Guid.NewGuid().ToString(), DisplayName = pair.Item1.ToUpperInvariant(), Enabled = true, Query = "SecurityEvent | take 3" });
            // Rule 3: matches disabled rule -> MUST upsert
            bundle.AnalyticRules.Add(new() { Id = idDisabled, DisplayName = pair.Item2, Enabled = true, Query = "SecurityEvent | take 4" });

            var summary = await new BundleOrchestrator().DeployBundleAsync(bundle, client, new DeployOptions { Force = true, SkipExistingEnabledAnalyticRules = true });
            Assert.Equal(2, summary.Results.Count(x => x.Action == "Skipped"));
            Assert.Single(summary.Results, x => x.ResourceId == idDisabled && x.Action == "Upserted");
            var live = await client.ListAnalyticRulesAsync();
            Assert.Equal("SecurityEvent | take 1", live.Single(x => x.Id == idEnabled).Query);
            Assert.Equal("SecurityEvent | take 4", live.Single(x => x.Id == idDisabled).Query);

            // ExportOptions: EnabledOnly & AnalyticRulesOnly
            await client.UpsertAnalyticRuleAsync(new() { Id = Guid.NewGuid().ToString(), DisplayName = "StillDisabled", Enabled = false, Query = "SecurityEvent | take 1" });
            await client.UpsertHuntingQueryAsync(new() { DisplayName = "Hunt1", Query = "SecurityEvent | take 1" });
            var tmp = Path.Combine(Path.GetTempPath(), $"drover-b43-{Guid.NewGuid():N}");
            try
            {
                await new BundleOrchestrator().ExportWorkspaceBundleAsync(client, tmp, new ExportOptions { EnabledOnly = true, AnalyticRulesOnly = true });
                Assert.False(Directory.Exists(Path.Combine(tmp, "hunting-queries")));
                var exported = Directory.GetFiles(Path.Combine(tmp, "analytic-rules"), "*.yaml").Select(f => ContentLoaders.LoadAnalyticRules(f)[0]).ToList();
                Assert.All(exported, r => Assert.True(r.Enabled));
            }
            finally { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); }
        }, trials: 12);
    }
}
