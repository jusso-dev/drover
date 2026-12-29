using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class SavedSearchTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-search-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private static IEnumerable<string> Tags(JsonObject payload) =>
        (payload["properties"]!["tags"] as JsonArray ?? []).Select(t => $"{t!["name"]}={t["value"]}");

    [Fact]
    public void HuntingQueriesAndParsers_AreReadAsThePowerShellModuleReadsThem()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "saved-searches.json"))))!.AsArray();
        foreach (var c in shared)
        {
            var file = Path.Combine(_dir, (string)c!["file"]!);
            File.WriteAllText(file, (string)c["text"]!);
            if ((string)c["type"]! == "KqlParser")
            {
                if (c["error"] is { } error)
                {
                    Assert.Contains((string)error!, Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadParser(file)).Message);
                    continue;
                }
                var parser = ContentLoaders.LoadParser(file);
                Assert.Equal((string)c["category"]!, parser.Category);
                Assert.Equal((string)c["alias"]!, parser.FunctionAlias);
                Assert.Equal((string?)c["parameters"], parser.FunctionParameters);
                if (c["name"] is not { } name) continue;
                Assert.Equal((string)name!, parser.DisplayName);
                Assert.Equal((string)c["query"]!, parser.Query.Trim());
                Assert.Equal((string)c["id"]!, parser.Id);
                Assert.True(new ContentValidator().ValidateBundle(new DroverBundle { Name = "b", Parsers = [parser] }).IsValid);
                continue;
            }
            var hunt = Assert.Single(ContentLoaders.LoadHuntingQueries(file));
            var payload = SentinelPayloadBuilder.BuildHuntingQueryPayload(hunt);
            Assert.Equal((string)c["category"]!, (string)payload["properties"]!["category"]!);
            Assert.Equal(c["tags"]!.AsArray().Select(t => (string)t!), Tags(payload));
            var warnings = new ContentValidator().ValidateBundle(new DroverBundle { Name = "b", HuntingQueries = [hunt] }).Issues.Select(i => i.Code).Where(code => code.StartsWith("DR-HQ"));
            Assert.Equal(c["warning"] is { } w ? [(string)w!] : [], warnings);
        }
    }

    /// <summary>The module has its own YAML reader, so both are held to the same results.</summary>
    [Fact]
    public void TextInYaml_IsReadAsThePowerShellModuleReadsIt()
    {
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "yaml-text.json"))))!.AsArray())
        {
            var read = DroverInternal.ParseYamlMap((string)c!["yaml"]!)["query"];
            Assert.Equal(((string)c["name"]!, (string)c["query"]!), ((string)c["name"]!, (read is List<object?> list ? Assert.Single(list) : read) as string));
        }
    }

    [Fact]
    public void AParserMayUseItsParameters_InASchemaCheck()
    {
        var validator = new ContentValidator { SchemaCache = new() { WorkspaceName = "ws", Tables = [new() { Name = "SigninLogs", Columns = [new() { Name = "UserPrincipalName", Type = "string" }] }] } };
        string[] Problems(string parameters, string query) => [.. validator.ValidateParser(new() { FunctionAlias = "imX", FunctionParameters = parameters, Query = query }).Issues.Select(i => i.Message)];
        Assert.Empty(Problems("disabled:bool=false,user:string='*',T:(*),U:(Extra:string)", "union SigninLogs, T | where not(disabled) and UserPrincipalName has user | union (U | where Extra == 'a')"));
        Assert.Contains(Problems("", "SigninLogs | where not(disabled)"), m => m.Contains("'disabled'"));
        Assert.Contains(Problems("users:string", "SigninLogs | where UserPrincipalName has user"), m => m.Contains("'user'"));
    }

    /// <summary>The PowerShell module reads the same files. A query that hunts or parses must not become a rule that raises alerts.</summary>
    [Fact]
    public void JsonIsReadAsWhatItIs()
    {
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "json-kinds.json"))))!.AsArray())
        {
            var file = Path.Combine(_dir, "kind.json"); File.WriteAllText(file, c!["json"]!.ToJsonString());
            Assert.Equal(((string)c["name"]!, (string)c["rules"]!), ((string)c["name"]!, string.Join(",", ContentLoaders.LoadAnalyticRules(file).Select(r => $"{r.DisplayName}/{string.Join("+", r.Techniques)}/{r.TemplateVersion}"))));
            Assert.Equal(((string)c["name"]!, (string)c["hunts"]!), ((string)c["name"]!, string.Join(",", ContentLoaders.LoadHuntingQueries(file).Select(h => h.DisplayName))));
        }
    }

    /// <summary>The published hunting queries only say what they are by their folder.</summary>
    [Fact]
    public void AHuntingQueryInYaml_IsNoRule()
    {
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "X", "Hunting Queries", "sub")).FullName;
        void Write(string name, string text) => File.WriteAllText(Path.Combine(folder, name), text);
        Write("a.yaml", "id: a\nname: Hunt\nseverity: Medium\ntactics: [Execution]\nquery: T\n"); Write("b.yaml", "id: b\nname: Rule\nseverity: Low\nqueryFrequency: 1h\nqueryPeriod: 1h\nquery: T\n");
        File.WriteAllText(Path.Combine(_dir, "X", "plain.yaml"), "name: Plain\nquery: T\n");
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: [./X]\nhuntingQueries: ['./X/Hunting Queries']\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        Assert.Equal(["Plain", "Rule"], bundle.AnalyticRules.Select(r => r.DisplayName).Order());
        Assert.Contains("Hunt", bundle.HuntingQueries.Select(h => h.DisplayName));
        Assert.Contains("1 file(s) in './X' hold no analytic rules, for example 'a.yaml'.", bundle.LoadWarnings);
        // Elsewhere, its category or alias says so
        foreach (var text in new[] { "name: H\ncategory: Hunting Queries\nquery: T\n", "functionAlias: P\nname: P\nquery: T\n" })
        {
            File.WriteAllText(Path.Combine(_dir, "other.yaml"), text);
            Assert.Empty(ContentLoaders.LoadAnalyticRules(Path.Combine(_dir, "other.yaml")));
        }
        Assert.False(RuleDiscoveryService.TryLoadAnalyticRuleYaml(Path.Combine(folder, "a.yaml"), out _, out _));
        Assert.True(RuleDiscoveryService.TryLoadAnalyticRuleYaml(Path.Combine(folder, "b.yaml"), out _, out _));
    }

    /// <summary>The PowerShell module does the same. Rules are switched off in a package.</summary>
    [Theory]
    [InlineData("Package", "Rules")]
    [InlineData("Rules", "Zipped")]
    public void OwnFiles_ComeBeforeTheCopiesInAPackage(string package, string files)
    {
        const string id = "11111111-1111-1111-1111-111111111111";
        foreach (var d in new[] { package, files }) Directory.CreateDirectory(Path.Combine(_dir, "s", d));
        File.WriteAllText(Path.Combine(_dir, "s", files, "a.yaml"), $"id: {id}\nname: R\nseverity: Low\nqueryFrequency: 1h\nqueryPeriod: 1h\nquery: T\n");
        File.WriteAllText(Path.Combine(_dir, "s", files, "h.kql"), "// Name: H\nT\n");
        File.WriteAllText(Path.Combine(_dir, "s", package, "mainTemplate.json"), """
            {"resources":[{"type":"x/contentTemplates","name":"c","properties":{"mainTemplate":{"resources":[
              {"type":"Microsoft.SecurityInsights/AlertRuleTemplates","name":"RULE-ID","kind":"Scheduled","properties":{"displayName":"R","enabled":false,"query":"T"}},
              {"type":"Microsoft.SecurityInsights/AlertRuleTemplates","name":"22222222-2222-2222-2222-222222222222","kind":"Scheduled","properties":{"displayName":"Only here","enabled":false,"query":"T"}},
              {"type":"Microsoft.OperationalInsights/savedSearches","name":"other","properties":{"displayName":"H","category":"Hunting Queries","query":"T"}}]}}}]}
            """.Replace("RULE-ID", id));
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: [./s]\nhuntingQueries: ['./s/**/*.json', './s/**/*.kql']\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        // A file that lost its query must not let the copy switch the live rule off
        var own = Path.Combine(_dir, "s", files, "a.yaml"); var good = File.ReadAllText(own); File.WriteAllText(own, $"id: {id}\nname: R\nseverity: Low\n");
        Assert.Equal(["Only here"], new BundleOrchestrator().LoadBundleFromManifest(manifest).AnalyticRules.Select(r => r.DisplayName));
        Assert.DoesNotContain(new BundleOrchestrator().LoadBundleFromManifest(manifest).AnalyticRules, r => !r.Enabled && r.DisplayName != "Only here");
        File.WriteAllText(own, good);
        // Nor may a hunting query without its query come back under the ID it has in the package
        File.WriteAllText(Path.Combine(_dir, "s", files, "h.kql"), "// Name: H\n");
        Assert.Empty(new BundleOrchestrator().LoadBundleFromManifest(manifest).HuntingQueries);
        Assert.Equal(["Only here/False", "R/True"], bundle.AnalyticRules.Select(r => $"{r.DisplayName}/{r.Enabled}").Order());
        Assert.False(Assert.Single(bundle.HuntingQueries).FromPackage);
        Assert.Contains(bundle.LoadWarnings, w => w.StartsWith("2 item(s) in solution packages were left out"));
    }

    /// <summary>Whatever a rule's own file looks like, its switched-off copy in the package must not replace the live rule. The PowerShell module runs the same files.</summary>
    [Fact]
    public void ACopyInAPackage_IsNotUsed_WhenTheOwnFileCannotBe()
    {
        const string id = "11111111-1111-1111-1111-111111111111";
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "unusable-rule-files.json"))))!.AsArray())
        {
            var file = Path.Combine(_dir, (string)c!["file"]!); File.WriteAllText(file, ((string)c["text"]!).Replace("ID", id));
            File.WriteAllText(Path.Combine(_dir, "mainTemplate.json"), """{"resources":[{"type":"x/contentTemplates","name":"c","properties":{"mainTemplate":{"resources":[{"type":"Microsoft.SecurityInsights/AlertRuleTemplates","name":"ID","kind":"Scheduled","properties":{"displayName":TITLE,"enabled":false,"query":"T"}}]}}}]}""".Replace("ID", (string?)c["copy"] ?? id).Replace("TITLE", JsonSerializer.Serialize((string?)c["title"] ?? "R")));
            var copy = Assert.Single(ContentLoaders.LoadAnalyticRules(Path.Combine(_dir, "mainTemplate.json")));
            // Damaged files stop a bundle, and the import cmdlets ask for the IDs; YAML with several rules is only read by the module
            if (c["blank"] is not null) { Assert.Empty(ContentLoaders.ReadRuleIds(file)); continue; }
            if (c["damaged"] is not null) { Assert.Contains(copy.ResolveRuleId(), ContentLoaders.ReadRuleIds(file)); continue; }
            if (c["module"] is not null) continue;
            var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, $"analyticRules: [./{c["file"]}, ./mainTemplate.json]\n");
            var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
            // A JSON rule without a query is kept, so validation stops the deployment
            if (c["stops"] is not null) Assert.Contains(new ContentValidator().ValidateBundle(bundle).Issues, i => i.Code == "DR-AR-004" && i.Severity == ValidationSeverity.Error);
            Assert.True(bundle.AnalyticRules.All(r => r.Enabled && !r.FromPackage) && bundle.AnalyticRules.Count == (c["stops"] is null ? 0 : 1), (string)c["name"]!);
        }
    }

    /// <summary>The rule is still wanted, so a misspelt query must stop the deployment and not have --prune delete the live rule.</summary>
    [Theory]
    [InlineData("""{"id":"ID","displayName":"R","severity":"High","qurey":"T"}""")]
    [InlineData("""[{"name":"ID","kind":"NRT","properties":{"displayName":"R","severity":"High","query":""}}]""")]
    [InlineData("""{"resources":[{"type":"Microsoft.SecurityInsights/alertRules","name":"ID","kind":"Scheduled","properties":{"displayName":"R","severity":"High","kql":"T"}}]}""")]
    public async Task AJsonRuleWithAMisspeltQuery_IsNotPruned(string json)
    {
        const string id = "11111111-1111-1111-1111-111111111111";
        File.WriteAllText(Path.Combine(_dir, "a.json"), json.Replace("ID", id));
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: ['.']\n");
        var client = new InMemorySentinelClient();
        await client.UpsertAnalyticRuleAsync(new() { Id = id, DisplayName = "R", Query = "T" });
        var state = new DroverStateManifest { Resources = [new() { ResourceType = "AnalyticRule", ResourceId = id, DisplayName = "R" }] };
        var plan = await new BundleOrchestrator().BuildPlanAsync(new BundleOrchestrator().LoadBundleFromManifest(manifest), client, state, includeOrphans: true);
        Assert.DoesNotContain(plan.Items, i => i.Operation is PlanOperation.Delete);
        Assert.Contains(plan.Validation.Issues, i => i.Code == "DR-AR-004" && i.Severity == ValidationSeverity.Error);
    }

    /// <summary>The PowerShell module does the same. A query left out by mistake must not be deleted, whether its file is named or its folder is.</summary>
    [Theory]
    [InlineData("""{"id":"x","displayName":"H","query":""}""", "a.json")]
    [InlineData("""{"id":"x","displayName":"H","qurey":"T"}""", ".")]
    [InlineData("""[{"displayName":"H","category":"Hunting Queries","query":"T"},{"displayName":"I","category":"Hunting Queries","query":""}]""", ".")]
    public void AJsonHuntingQueryWithoutItsQuery_KeepsPruningOff(string json, string path)
    {
        File.WriteAllText(Path.Combine(_dir, "a.json"), json);
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, $"huntingQueries: ['{path}']\n");
        Assert.Equal(["HuntingQuery"], new BundleOrchestrator().LoadBundleFromManifest(manifest).UnresolvedContent);
    }

    /// <summary>
    /// What is a rule stops the deployment when it has no query, what is unclear is left out and keeps pruning off, and other JSON does neither.
    /// The PowerShell module gives the same answers, also for lists.
    /// </summary>
    [Fact]
    public void AJsonEntry_IsARule_Unclear_OrSomethingElse()
    {
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "json-entries.json"))))!.AsArray())
        {
            var entry = c!["entry"]!.ToJsonString(); var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: ['./e/**/*.json']\n");
            var file = Path.Combine(_dir, "e", (string?)c["file"] ?? "a.json"); if (Directory.Exists(Path.Combine(_dir, "e"))) Directory.Delete(Path.Combine(_dir, "e"), true); Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            foreach (var json in new[] { entry, $"[{entry}]", $$"""[{{entry}},{"displayName":"Good","kind":"Scheduled","query":"T"}]""" })
            {
                File.WriteAllText(file, json);
                var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
                var rule = bundle.AnalyticRules.Any(r => r.DisplayName != "Good");
                Assert.Equal((json, (string)c["is"]!), (json, rule ? "rule" : bundle.UnresolvedContent.Contains("AnalyticRule") ? "unclear" : "other"));
                Assert.Equal(json.Contains("Good"), bundle.AnalyticRules.Any(r => r.DisplayName == "Good"));
            }
        }
    }

    /// <summary>
    /// A hunting query in JSON may say what it is called by "name" too. Without its query it is left out, and deployed ones stay. The
    /// PowerShell module gives the same answers.
    /// </summary>
    [Fact]
    public void AJsonEntry_IsAHuntingQuery_ALostOne_OrSomethingElse()
    {
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "json-hunts.json"))))!.AsArray())
            foreach (var list in new[] { false, true })
            {
                var json = list ? $"[{c!["entry"]!.ToJsonString()}]" : c!["entry"]!.ToJsonString();
                var file = Path.Combine(_dir, "h", (string?)c["file"] ?? "a.json"); if (Directory.Exists(Path.Combine(_dir, "h"))) Directory.Delete(Path.Combine(_dir, "h"), true); Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllText(file, json);
                var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "huntingQueries: ['./h/**/*.json']\n");
                var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
                Assert.Equal((json, (string)c[list ? "inList" : "alone"]!), (json, bundle.HuntingQueries is [{ DisplayName: "H" }] ? "hunt" : bundle.UnresolvedContent.Contains("HuntingQuery") ? "lost" : bundle.HuntingQueries.Count == 0 ? "other" : "unnamed"));
            }
    }

    /// <summary>
    /// What a damaged or unusual bundle deploys ("titles;types that are not pruned"), or that it stops. The PowerShell module gives the same
    /// answers, so neither tool takes for removed what the other one keeps.
    /// </summary>
    [Fact]
    public void AnOddBundle_StopsOrDeploysTheSameAsInTheModule()
    {
        var n = 0; var wrong = new List<string>();
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "odd-bundles.json"))))!.AsArray())
        {
            var dir = Path.Combine(_dir, $"odd{n++}");
            foreach (var (path, text) in c!["files"]!.AsObject()) { var file = Path.Combine(dir, path); Directory.CreateDirectory(Path.GetDirectoryName(file)!); File.WriteAllText(file, (string)text!); }
            File.WriteAllText(Path.Combine(dir, "drover.yaml"), (string)c["manifest"]!);
            string result;
            try
            {
                var b = new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(dir, "drover.yaml"));
                result = new ContentValidator().ValidateBundle(b).Issues.Any(i => i.Severity == ValidationSeverity.Error) ? "stops"
                    : string.Join(",", b.AnalyticRules.Select(r => r.DisplayName).Concat(b.HuntingQueries.Select(h => h.DisplayName)).Concat(b.Parsers.Select(p => p.DisplayName)).Concat(b.AutomationRules.Select(a => a.DisplayName)).Concat(b.Workbooks.Select(w => w.DisplayName)).Concat(b.Watchlists.Select(w => w.Alias)).Order())
                        + ";" + string.Join(",", b.UnresolvedContent.Order());
            }
            catch (InvalidDataException) { result = "stops"; }
            if (result != (string)c["result"]!) wrong.Add($"{c["name"]}: {result}");
        }
        Assert.True(wrong.Count == 0, string.Join(" | ", wrong));
    }

    /// <summary>Names that differ only in case mean the same around a workbook, but inside it they belong to its author.</summary>
    [Fact]
    public void AWorkbooksContent_KeepsNamesThatDifferOnlyInCase()
    {
        var file = Path.Combine(_dir, "w.json"); File.WriteAllText(file, """{"Name":"w","Properties":{"DisplayName":"W","SerializedData":{"version":"Notebook/1.0","labels":{"Count":"Total","count":"Rows"}}}}""");
        Assert.Contains("""{"Count":"Total","count":"Rows"}""", Assert.Single(ContentLoaders.LoadWorkbooks(file)).SerializedData);
    }

    /// <summary>
    /// Hidden and linked folders count, .git does not, and a folder that cannot be read keeps what is deployed. The PowerShell module gives the
    /// same answers: what one tool deployed and the other does not see would be pruned.
    /// </summary>
    [Fact]
    public void AFolder_HoldsTheSameFilesAsInTheModule()
    {
        if (OperatingSystem.IsWindows()) return; // Links and locked folders need other rights there
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "folders.json"))))!;
        foreach (var (path, text) in shared["files"]!.AsObject()) { var file = Path.Combine(_dir, path); Directory.CreateDirectory(Path.GetDirectoryName(file)!); File.WriteAllText(file, (string)text!); }
        foreach (var (path, target) in shared["links"]!.AsObject()) { Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(_dir, path))!); Directory.CreateSymbolicLink(Path.Combine(_dir, path), (string)target!); }
        var manifest = Path.Combine(_dir, "drover.yaml");
        foreach (var c in shared["cases"]!.AsArray())
        {
            var locked = (string?)c!["locked"] is { } l ? Directory.CreateDirectory(Path.Combine(_dir, l), UnixFileMode.None) : null;
            File.WriteAllText(manifest, $"analyticRules: ['{c["spec"]}']\n");
            var b = new BundleOrchestrator().LoadBundleFromManifest(manifest);
            Assert.Equal((c["spec"]!.ToString(), (string)c["result"]!), (c["spec"]!.ToString(), string.Join(",", b.AnalyticRules.Select(r => r.DisplayName).Order(StringComparer.Ordinal)) + ";" + string.Join(",", b.UnresolvedContent)));
            locked?.Delete();
        }
    }

    /// <summary>Without the rest of the list, --prune and --sync-revocations would take what is missing for removed.</summary>
    [Fact]
    public void AnImport_StopsWhenAFolderCannotBeRead_AndMissingContentWouldBeRemoved()
    {
        if (OperatingSystem.IsWindows()) return;
        File.WriteAllText(Path.Combine(_dir, "a.txt"), "evil.example\n"); var locked = Directory.CreateDirectory(Path.Combine(_dir, "shut"), UnixFileMode.None);
        try
        {
            Drover.Cli.Program.LoadThreatIntelBundle(_dir, ["."], new() { ["json"] = "true", ["sync-revocations"] = "true" }, 75, 90, out _, out var error);
            Assert.Contains("shut", error);
            Directory.CreateDirectory(Path.Combine(_dir, "none"));
            Drover.Cli.Program.LoadThreatIntelBundle(_dir, ["a.txt", "none/*.csv"], new() { ["json"] = "true", ["sync-revocations"] = "true" }, 75, 90, out _, out error); Assert.Contains("none/*.csv", error);
            Assert.Single(Drover.Cli.Program.LoadThreatIntelBundle(_dir, ["."], new() { ["json"] = "true" }, 75, 90, out _, out error).ThreatIntelIndicators); Assert.Null(error);
            Assert.False(Drover.Cli.Program.TryBuildExchangeEntries(_dir, ["."], new() { ["json"] = "true", ["prune"] = "true" }, out _, out _, out error)); Assert.Contains("shut", error);
        }
        finally { locked.Delete(); }
    }

    /// <summary>What a block list holds but Drover does not read would be unblocked by --prune.</summary>
    [Theory]
    [InlineData("domains: [one.example]\nsenders: [a@two.example]\n", "yaml", "several lists")]
    [InlineData("domains: [{domain: one.example}, {doman: two.example}]\n", "yaml", "1 of the entries")]
    [InlineData("{\"domains\":[\"one.example\"],\"senders\":[\"a@two.example\"]}", "json", "several lists")]
    [InlineData("[{\"domain\":\"one.example\"},{\"doman\":\"two.example\"}]", "json", "1 of the entries")]
    [InlineData("x-base: &base [{host: bad.example}, {host: worse.example}]\ndomains: [*base, three.example]\n", "yaml", "2 of the entries")]
    [InlineData("[[{\"host\":\"bad.example\"}],\"three.example\"]", "json", "1 of the entries")]
    public void ABlockListThatIsOnlyPartlyRead_IsAnError(string text, string format, string error) =>
        Assert.Contains(error, Assert.Throws<InvalidDataException>(() => ExchangeDomainLoader.ParseContent(text, format)).Message);

    [Theory]
    [InlineData("domains: []\nsenders: [a@one.example]\n", "yaml", "a@one.example", false)]
    [InlineData("{\"domains\":[],\"senders\":[\"a@one.example\"]}", "json", "a@one.example", false)]
    [InlineData("x-base: &base [one.example, two.example]\ndomains: [*base, three.example]\n", "yaml", "one.example,two.example,three.example", false)]
    [InlineData("domains: []\nsenders:\n", "yaml", "", true)]
    [InlineData("domains: []\nsenders: x\n", "yaml", "", false)]
    public void ABlockList_IsReadInFull(string text, string format, string entries, bool empty)
    {
        Assert.Equal(entries, string.Join(",", ExchangeDomainLoader.ParseContent(text, format).Select(e => e.Value)));
        Assert.Equal(empty, ExchangeDomainLoader.IsEmptyList(text, format));
    }

    /// <summary>Both are saved searches, so deleting the one would delete the other.</summary>
    [Fact]
    public async Task AHuntingQueryThatBecameAParser_IsNotPruned()
    {
        File.WriteAllText(Path.Combine(_dir, "p.yaml"), "id: p\nname: P\nfunctionAlias: MyParser\nquery: T\n"); var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "parsers: [./p.yaml]\n");
        var state = new DroverStateManifest { Resources = [new() { ResourceType = "HuntingQuery", ResourceId = "p", DisplayName = "P" }, new() { ResourceType = "HuntingQuery", ResourceId = "old", DisplayName = "Old" }] };
        var plan = await new BundleOrchestrator().BuildPlanAsync(new BundleOrchestrator().LoadBundleFromManifest(manifest), new InMemorySentinelClient(), state, includeOrphans: true);
        Assert.Equal("old", Assert.Single(plan.Items, i => i.Operation == PlanOperation.Delete).ResourceId);
    }

    /// <summary>The settings count in the same way whether a hunting query is written as JSON or YAML.</summary>
    [Fact]
    public void AHuntingQueryInJson_IsReadLikeOneInYaml()
    {
        File.WriteAllText(Path.Combine(_dir, "logons.json"), """{"query":"T","relevantTechniques":["T1110"],"techniques":["T1078","T1110"],"tactics":["Persistence"],"tags":{"area":"a"},"author":"SOC"}""");
        File.WriteAllText(Path.Combine(_dir, "logons.yaml"), "query: T\nrelevantTechniques: [T1110]\ntechniques: [T1078, T1110]\ntactics: [Persistence]\ntags: {area: a}\nauthor: SOC\n");
        string Text(string file) { var h = Assert.Single(ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, file))); return SentinelPayloadBuilder.BuildHuntingQueryPayload(h).ToJsonString() + h.Id; }
        Assert.Equal(Text("logons.yaml"), Text("logons.json")); Assert.Contains("logons", Text("logons.json"));

        // A query written as a list of lines was refused and must not be deployed as something else
        File.WriteAllText(Path.Combine(_dir, "lines.json"), """{"displayName":"H","query":["T","| take 1"]}"""); File.WriteAllText(Path.Combine(_dir, "lines.yaml"), "name: H\nquery: [T, take]\n");
        File.WriteAllText(Path.Combine(_dir, "layer.json"), """{"displayName":"H","query":"T","techniques":[{"techniqueID":"T1110"}]}""");
        Assert.Contains("'techniques' must be text", Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, "layer.json"))).Message);
        File.WriteAllText(Path.Combine(_dir, "tags.json"), """{"displayName":"H","query":"T","tags":{"area":["x","y"]}}""");
        Assert.Contains("what 'tags' holds must be text", Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, "tags.json"))).Message);
        foreach (var file in new[] { "lines.json", "lines.yaml" }) Assert.Contains("'query' must be text", Assert.Throws<InvalidDataException>(() => ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, file))).Message);
        // As the Azure CLI lists saved searches, without 'properties'
        File.WriteAllText(Path.Combine(_dir, "flat.json"), """{"id":"/subscriptions/s/resourceGroups/g/providers/Microsoft.OperationalInsights/workspaces/w/savedSearches/abc","name":"abc","type":"Microsoft.OperationalInsights/workspaces/savedSearches","displayName":"H","category":"Hunting Queries","functionAlias":"","query":"T","tags":[{"name":"description","value":"D"},{"name":"tactics","value":"Persistence"},{"name":"area","value":"a"}]}""");
        var flat = Assert.Single(ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, "flat.json")));
        Assert.Equal(("abc", "D", "Persistence", "a"), (flat.Id, flat.Description, Assert.Single(flat.Tactics), flat.Tags["area"]));
        // A blank name is a mistake, not a query called after its file
        File.WriteAllText(Path.Combine(_dir, "blank.json"), """{"displayName":null,"query":"T"}""");
        Assert.Equal("", ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, "blank.json"))[0].DisplayName);
    }

    /// <summary>Data next to rules can have a severity too.</summary>
    [Fact]
    public void RowsOfData_DoNotStopADeployment()
    {
        File.WriteAllText(Path.Combine(_dir, "alerts.json"), """[{"ip":"192.0.2.1","severity":"High"},{"ip":"192.0.2.2","severity":"Low"}]"""); File.WriteAllText(Path.Combine(_dir, "r.yaml"), "name: R\nseverity: Low\nquery: T\n");
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: ['.']\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        Assert.Equal("R", Assert.Single(bundle.AnalyticRules).DisplayName); Assert.Empty(bundle.UnresolvedContent);
    }

    /// <summary>The PowerShell module does the same.</summary>
    [Theory]
    [InlineData("title: S\nlogsource: {product: windows}\ndetection: {condition: x}\n")]
    [InlineData("name: P\nfunctionName: P\nfunctionQuery: T\n")]
    public void ANamedYamlFileThatIsSomethingElse_KeepsPruningOff(string text)
    {
        File.WriteAllText(Path.Combine(_dir, "a.yaml"), text);
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: [./a.yaml]\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        Assert.Empty(bundle.AnalyticRules); Assert.Equal(["AnalyticRule"], bundle.UnresolvedContent);
    }

    /// <summary>A merge can leave a file empty. Going on could delete the live rule, or replace it with the switched-off copy in a package.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("# nothing\n")]
    [InlineData("- a\n")]
    public void AnEmptyYamlFile_StopsThePlan(string text)
    {
        Directory.CreateDirectory(Path.Combine(_dir, "r")); File.WriteAllText(Path.Combine(_dir, "r", "a.yaml"), text);
        foreach (var section in new[] { "analyticRules", "huntingQueries" })
        {
            var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, $"{section}: [./r]\n");
            Assert.Contains("a.yaml", Assert.Throws<InvalidDataException>(() => new BundleOrchestrator().LoadBundleFromManifest(manifest)).Message);
        }
    }

    [Fact]
    public void AnEmptyKqlFile_KeepsPruningOff()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "r")); File.WriteAllText(Path.Combine(_dir, "r", "a.kql"), "\n"); File.WriteAllText(Path.Combine(_dir, "r", "b.kql"), "// Name: B\nT\n");
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "huntingQueries: [./r]\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifest);
        Assert.Equal("B", Assert.Single(bundle.HuntingQueries).DisplayName); Assert.Equal(["HuntingQuery"], bundle.UnresolvedContent);

        // The query it held has another ID in a package, so it would be deployed twice
        File.WriteAllText(Path.Combine(_dir, "r", "mainTemplate.json"), """{"resources":[{"type":"x/contentTemplates","name":"c","properties":{"mainTemplate":{"resources":[{"type":"y/savedSearches","name":"other","properties":{"displayName":"H","category":"Hunting Queries","query":"T"}}]}}}]}""");
        Assert.Equal("B", Assert.Single(new BundleOrchestrator().LoadBundleFromManifest(manifest).HuntingQueries).DisplayName);
    }

    /// <summary>What another kind of file is called says nothing about rules.</summary>
    [Fact]
    public void ARuleThatIsOnlyInAPackage_IsKept_WhenAHuntingQueryHasItsName()
    {
        File.WriteAllText(Path.Combine(_dir, "h.yaml"), "name: R\ncategory: Hunting Queries\nquery: T\n");
        File.WriteAllText(Path.Combine(_dir, "mainTemplate.json"), """{"resources":[{"type":"x/contentTemplates","name":"c","properties":{"mainTemplate":{"resources":[{"type":"y/AlertRuleTemplates","name":"[variables('x').y]","kind":"Scheduled","properties":{"displayName":"R","query":"T"}}]}}}]}""");
        var manifest = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(manifest, "analyticRules: ['.']\n");
        Assert.Single(new BundleOrchestrator().LoadBundleFromManifest(manifest).AnalyticRules);
    }

    /// <summary>The PowerShell module gives the same answers. JSON is YAML too, so the content is written the same way for both.</summary>
    [Fact]
    public void ARuleIsToldFromAHuntingQuery()
    {
        var n = 0;
        foreach (var c in JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "rule-or-not.json"))))!.AsArray())
        {
            var file = Path.Combine(_dir, $"case{n++}", (string)c!["file"]!); Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var content = c["content"]!.AsObject();
            File.WriteAllText(file, file.EndsWith(".json") ? content.ToJsonString() : string.Concat(content.Select(kv => $"{kv.Key}: \"{kv.Value}\"\n")));
            Assert.Equal((n, (string)c["file"]!, (bool)c["rule"]!), (n, (string)c["file"]!, ContentLoaders.LoadAnalyticRules(file).Count == 1));
        }
    }

    [Fact]
    public void LineEndings_AreNoChange()
    {
        AnalyticRuleDefinition Rule(string eol) => new() { DisplayName = "R", Query = $"T{eol}| take 1", Description = $"a{eol}b", AlertDetailsOverride = new() { AlertDescriptionFormat = $"a{eol}b" } };
        Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAnalyticRule(Rule("\r\n"), Rule("\n")).Operation);
    }

    [Fact]
    public void AFileWithoutRules_KeepsPruningOff_OnlyWhenItIsNamedItself()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "c"));
        File.WriteAllText(Path.Combine(_dir, "c", "other.json"), """{"resources":[{"type":"Microsoft.Logic/workflows","name":"w","properties":{}}]}""");
        File.WriteAllText(Path.Combine(_dir, "c", "a.yaml"), "name: Same\nquery: T\n"); File.WriteAllText(Path.Combine(_dir, "c", "b.yaml"), "name: Same\nquery: U\n");
        DroverBundle Load(string path) { var m = Path.Combine(_dir, "drover.yaml"); File.WriteAllText(m, $"analyticRules: [{path}]\nhuntingQueries: [{path}]\n"); return new BundleOrchestrator().LoadBundleFromManifest(m); }
        var file = Load("./c/other.json");
        Assert.Equal(["AnalyticRule", "HuntingQuery"], file.UnresolvedContent.Order());
        Assert.Equal(2, file.LoadWarnings.Count(w => w.Contains("not pruned until the file is corrected")));
        // JSON that is something else, such as a workbook, is no rule either
        foreach (var other in new[] { """{"kind":"shared","properties":{"displayName":"W","serializedData":"{}"}}""", """{"parameters":{"a":{"value":1}}}""", "[]" })
        {
            File.WriteAllText(Path.Combine(_dir, "c", "other.json"), other);
            if (other != "[]") Assert.Equal(["AnalyticRule", "HuntingQuery"], Load("./c/other.json").UnresolvedContent.Order());
            else Assert.Empty(ContentLoaders.ParseAnalyticRuleJson(other));
        }
        File.WriteAllText(Path.Combine(_dir, "c", "other.json"), """{"Category":"x","PROPERTIES":{"Category":"Hunting Queries","DisplayName":"H","Query":"T"}}""");
        Assert.Equal("H", Assert.Single(ContentLoaders.LoadHuntingQueries(Path.Combine(_dir, "c", "other.json"))).DisplayName);
        File.WriteAllText(Path.Combine(_dir, "c", "other.json"), """{"resources":[]}""");
        var folder = Load("./c");
        Assert.Empty(folder.UnresolvedContent);
        Assert.Contains("1 file(s) in './c' hold no hunting queries, for example 'other.json'.", folder.LoadWarnings);
        Assert.Contains("only one of them stays deployed", Assert.Single(new ContentValidator().ValidateBundle(folder).Issues, i => i.Code == "DR-HQ-004").Message);
        File.WriteAllText(Path.Combine(_dir, "c", "b.yaml"), "id: own\nname: Same\nquery: U\n");
        Assert.Contains("Each one is deployed", Assert.Single(new ContentValidator().ValidateBundle(Load("./c")).Issues, i => i.Code == "DR-HQ-004").Message);
        // Also when another entry led to the file before
        File.WriteAllText(Path.Combine(_dir, "drover.yaml"), "analyticRules: [./c, ./c/other.json]\nhuntingQueries: [./c, ./c/other.json]\n");
        Assert.Equal(["AnalyticRule", "HuntingQuery"], new BundleOrchestrator().LoadBundleFromManifest(Path.Combine(_dir, "drover.yaml")).UnresolvedContent.Order());
    }

    /// <summary>The PowerShell module finds the same files.</summary>
    [Fact]
    public void FilesWhoseNamesStartWithADot_AreRead_ButNotThoseOfMacOsOrGit()
    {
        Directory.CreateDirectory(Path.Combine(_dir, ".git")); Directory.CreateDirectory(Path.Combine(_dir, "sub"));
        foreach (var f in new[] { ".net-rule.yaml", "plain.yaml", "._plain.yaml", ".git/x.yaml", "sub/.dot.yml", "note.txt" }) File.WriteAllText(Path.Combine(_dir, f), "x");
        string[] Found(string spec) => [.. BundleOrchestrator.ResolveFiles(_dir, spec, ".yaml", ".yml").Select(f => Path.GetFileName(f)).Order(StringComparer.Ordinal)];
        Assert.Equal([".dot.yml", ".net-rule.yaml", "plain.yaml"], Found("."));
        Assert.Equal([".dot.yml", ".net-rule.yaml", "plain.yaml"], Found("**/*.y*ml"));
        Assert.Equal([".net-rule.yaml", "plain.yaml"], Found("*.yaml"));
    }

    /// <summary>The PowerShell module reads the same package.</summary>
    [Fact]
    public void RulesAndHuntsOfASolutionPackage_AreFound_AndAFileWithoutAnyIsReported()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "solution-package.json"))))!;
        var file = Path.Combine(_dir, "mainTemplate.json"); File.WriteAllText(file, shared["template"]!.ToJsonString());
        var said = new List<string>();
        Assert.Equal(shared["rules"]!.AsArray().Select(r => (string)r!), ContentLoaders.LoadDeployableAnalyticRules(file, said.Add).Select(r => $"{r.Id}|{r.DisplayName}|{r.Kind}|{r.Severity}|{r.Enabled}|{r.Query}"));
        Assert.Equal(shared["hunts"]!.AsArray().Select(h => (string)h!), ContentLoaders.LoadDeployableHuntingQueries(file, said.Add).Select(h => $"{h.Id}|{h.DisplayName}|{string.Join(",", h.Tactics)}|{h.Query}"));
        Assert.Empty(said);
        File.WriteAllText(file, """{"resources":[{"type":"Microsoft.Insights/workbooks","name":"w","properties":{}}]}""");
        Assert.Empty(ContentLoaders.LoadDeployableAnalyticRules(file, said.Add)); Assert.Empty(ContentLoaders.LoadDeployableHuntingQueries(file, said.Add));
        Assert.Equal([$"No analytic rules were found in '{file}'.", $"No hunting queries were found in '{file}'."], said);
    }

    private static JsonArray KqlFiles() =>
        JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "kql-names.json"))))!.AsArray();

    private static string[] Former(JsonNode query) => [.. query["former"]!.AsArray().Select(f => (string)f!)];

    /// <summary>The earlier IDs in the shared file were written by the PowerShell releases that used them.</summary>
    [Fact]
    public void KqlFiles_HaveTheSameNamesInBothTools()
    {
        foreach (var c in KqlFiles())
        {
            var file = Path.Combine(_dir, (string)c!["file"]!); File.WriteAllText(file, (string)c["text"]!);
            var expected = c["queries"]!.AsArray(); var hunts = ContentLoaders.LoadHuntingQueries(file);
            Assert.Equal(expected.Count, hunts.Count);
            foreach (var (q, hunt) in expected.Zip(hunts))
            {
                Assert.Equal((string)q!["name"]!, hunt.DisplayName);
                Assert.Equal((string)q["query"]!, hunt.Query);
                var (current, legacy) = ((IDeployable)hunt).ResourceNames();
                Assert.Equal((string)q["id"]!, current);
                Assert.Equal(Former(q), legacy);
            }
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task KqlFiles_DeployedByAnEarlierPowerShellRelease_AreNotDeployedTwice(int release)
    {
        foreach (var c in KqlFiles())
        {
            var file = Path.Combine(_dir, (string)c!["file"]!); File.WriteAllText(file, (string)c["text"]!);
            var ids = c["queries"]!.AsArray().Select(q => Former(q!).ElementAtOrDefault(release)).OfType<string>().ToList();
            var client = new InMemorySentinelClient(workspaceName: "ws-kql");
            client.HuntingQueries.AddRange(ids.Select(id => new HuntingQueryDefinition { Id = id, DisplayName = "old", Query = "T" }));
            DroverBundle Bundle() => new() { Name = "b", HuntingQueries = ContentLoaders.LoadHuntingQueries(file) };

            await new BundleOrchestrator().DeployBundleAsync(Bundle(), client, new DeployOptions());
            Assert.Equal(c["queries"]!.AsArray().Count, client.HuntingQueries.Count);
            Assert.All(ids, id => Assert.Contains(client.HuntingQueries, h => DeployedNames.LiveName(h) == id && h.DisplayName != "old"));
            var again = await new BundleOrchestrator().BuildPlanAsync(Bundle(), client);
            Assert.All(again.Items, i => Assert.Equal(PlanOperation.Unchanged, i.Operation));
        }
    }

    [Fact]
    public async Task AnEarlierName_IsNotTakenFromAnotherFileThatUsesItNow()
    {
        // The first file used to be named after itself, which is what the second is called
        var first = Path.Combine(_dir, "shared.kql"); File.WriteAllText(first, "// Something else\nT\n");
        var second = Path.Combine(_dir, "b.yaml"); File.WriteAllText(second, "name: shared\nquery: U\n");
        var client = new InMemorySentinelClient(workspaceName: "ws-kql");
        await new BundleOrchestrator().DeployBundleAsync(new() { Name = "b", HuntingQueries = ContentLoaders.LoadHuntingQueries(second) }, client, new DeployOptions());
        await new BundleOrchestrator().DeployBundleAsync(new() { Name = "b", HuntingQueries = [.. ContentLoaders.LoadHuntingQueries(first), .. ContentLoaders.LoadHuntingQueries(second)] }, client, new DeployOptions());
        Assert.Equal(["Something else", "shared"], client.HuntingQueries.Select(h => h.DisplayName).Order(StringComparer.Ordinal));
    }

    private sealed class Api(JsonObject? live, List<JsonNode> puts) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            if (r.Method == HttpMethod.Put) { puts.Add(JsonNode.Parse(await r.Content!.ReadAsStringAsync(ct))!); return new(HttpStatusCode.OK) { Content = new StringContent("{}") }; }
            return live is null ? new(HttpStatusCode.NotFound) : new(HttpStatusCode.OK) { Content = new StringContent(live.ToJsonString()) };
        }
    }

    [Theory]
    [InlineData("", "Team parsers", "Team parsers")]
    [InlineData("Mine", "Team parsers", "Mine")]
    [InlineData("", null, "ASIM Parsers")]
    public async Task AParserWithoutACategory_KeepsTheOneItHasInTheWorkspace(string own, string? live, string sent)
    {
        var parser = new KqlParserDefinition { Id = "p1", FunctionAlias = "imX", Query = "T", Category = own };
        var current = live is null ? null : new KqlParserDefinition { Id = "p1", FunctionAlias = "imX", Query = "T", Category = live };
        if (current is not null) Assert.Equal(own.Length > 0 ? PlanOperation.Update : PlanOperation.Unchanged, ReconciliationEngine.DiffParser(current, parser).Operation);

        var puts = new List<JsonNode>();
        var client = new SentinelRestClient(new() { SubscriptionId = "s", ResourceGroupName = "r", WorkspaceName = "w" }, new StaticAccessTokenProvider("t"), new HttpClient(new Api(current is null ? null : SentinelPayloadBuilder.BuildKqlParserPayload(current), puts)));
        await client.UpsertParserAsync(parser);
        Assert.Equal(sent, (string)Assert.Single(puts)["properties"]!["category"]!);
    }
}
