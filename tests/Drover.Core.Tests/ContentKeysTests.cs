using System.Text.Json;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class ContentKeysTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-keys-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }
    private List<ValidationIssue> Validate(string section, string yaml, string file = "c.yaml")
    {
        Write(file, yaml);
        return new ContentValidator().ValidateBundle(new BundleOrchestrator().LoadBundleFromManifest(Write("drover.yaml", $"name: t\n{section}: [./{file}]\n"))).Issues;
    }

    /// <summary>The PowerShell module runs the same settings and cases.</summary>
    [Fact]
    public void Settings_AndCases_MatchTheSharedFile()
    {
        var root = JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "content-keys.json")))).RootElement;
        static string[] Strings(JsonElement e) => [.. e.EnumerateArray().Select(x => x.GetString()!)];
        Assert.Equal(root.GetProperty("settings").EnumerateObject().Select(p => p.Name), ContentKeys.Settings.Keys);
        foreach (var p in root.GetProperty("settings").EnumerateObject())
        {
            Assert.Equal(Strings(p.Value.GetProperty("known")), ContentKeys.Settings[p.Name].Known);
            Assert.Equal(Strings(p.Value.GetProperty("other")), ContentKeys.Settings[p.Name].Other);
        }
        foreach (var c in root.GetProperty("cases").EnumerateArray())
        {
            var found = ContentKeys.Misspelt(c.GetProperty("type").GetString()!, Strings(c.GetProperty("keys")));
            if (c.GetProperty("key").GetString() is not { } key) Assert.Empty(found);
            else Assert.Equal((key, c.GetProperty("meant").GetString()!), Assert.Single(found));
        }
    }

    /// <summary>The PowerShell module runs the same cases.</summary>
    [Fact]
    public void SettingsWithoutEffect_AreReportedAndNotSent()
    {
        foreach (var c in JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "ignored-settings.json")))).RootElement.EnumerateArray())
        {
            var file = c.TryGetProperty("file", out var f) ? f.GetString()! : "c.yaml";
            var issues = Validate("analyticRules", c.GetProperty("yaml").GetString()!, file);
            Assert.All(issues.Where(i => i.Code == "DR-LD-003"), i => Assert.Equal(ValidationSeverity.Warning, i.Severity));
            Assert.Equal(c.GetProperty("ignored").EnumerateArray().Select(i => i.GetString()!), issues.Where(i => i.Code.StartsWith("DR-LD")).Select(i => i.Message));
            var props = SentinelPayloadBuilder.BuildAnalyticRulePayload(Assert.Single(ContentLoaders.LoadAnalyticRules(Path.Combine(_dir, file))))["properties"]!;
            var sent = props["alertDetailsOverride"];
            if (c.TryGetProperty("grouping", out var grouping)) Assert.Equal(grouping.GetString(), (string?)props["eventGroupingSettings"]!["aggregationKind"]);
            Assert.Equal(c.GetProperty("sent").ValueKind == JsonValueKind.Null ? null : JsonSerializer.Serialize(c.GetProperty("sent")), sent?.ToJsonString());
        }
    }

    private const string Automation = "displayName: A\norder: 1\nconditions:\n  - propertyName: IncidentSeverity\n    operator: Equals\n    propertyValues: [High]\nactions:\n  - order: 1\n    actionType: ModifyProperties\n    status: Closed\n    classification: Undetermined\n";

    [Theory]
    [InlineData("conditions:", "condition:", "DR-LD-002", "Did you mean 'conditions'?")]
    [InlineData("propertyValues:", "propertyValue:", "DR-LD-002", "conditions[0]: 'propertyValue'")]
    [InlineData("operator: Equals", "operator: Equalz", "DR-AU-009", "Invalid conditions[0].operator 'Equalz'")]
    [InlineData("status: Closed", "status: Close", "DR-AU-009", "Invalid actions[0].status 'Close'")]
    [InlineData("status: Closed", "severity: Lowish", "DR-AU-009", "Invalid actions[0].severity 'Lowish'")]
    public void AutomationRules_WithMistakes_DoNotValidate(string from, string to, string code, string message)
    {
        Assert.Empty(Validate("automationRules", Automation));
        Assert.Contains(Validate("automationRules", Automation.Replace(from, to)), i => i.Severity == ValidationSeverity.Error && i.Code == code && i.Message.Contains(message));
    }

    [Fact]
    public void MisspeltQuery_IsAnErrorAndNotARetiredItem()
    {
        Assert.Contains(Validate("huntingQueries", "id: h\nname: H\nqeury: SigninLogs\n"), i => i.Code == "DR-LD-002" && i.Message.Contains("'query'"));
        Assert.Contains(Validate("analyticRules", "id: a\nname: R\nkind: Scheduled\nqeury: SigninLogs\n"), i => i.Code == "DR-LD-002" && i.Message.Contains("'query'"));
        Assert.Equal("DR-LD-001", Assert.Single(Validate("analyticRules", "id: a\nname: R\nkind: Scheduled\nstatus: Retired\n")).Code);
    }

    [Fact]
    public async Task OneRefusedDomain_DoesNotKeepTheOthersFromBeingBlocked()
    {
        static List<ExchangeBlockEntry> Entries(params int[] numbers) => [.. numbers.Select(i => new ExchangeBlockEntry { Value = $"bad{i}.example", ListType = "Sender" })];
        var state = Path.Combine(_dir, "exchange.json"); var client = new InMemoryExchangeOnlineClient(); var all = Enumerable.Range(0, 120).ToArray();
        List<string> Tracked() => ReconciliationEngine.LoadState(state).ExchangeBlockedEntries["Sender"];
        client.FailOnValues.Add("bad60.example");
        var summary = await ExchangeBlockService.ApplyAsync(Entries(all), client, new() { StatePath = state });
        Assert.Equal("bad60.example", Assert.Single(summary.Results, r => !r.Succeeded).DisplayName);
        Assert.Equal(120, summary.Results.Count);
        Assert.Equal(119, client.BlockedItems.Count);
        Assert.Equal(119, Tracked().Count);
        Assert.DoesNotContain("bad60.example", Tracked());

        // What was blocked is known, so it can be pruned. An entry that could not be unblocked stays tracked
        client.FailOnValues.Clear(); client.FailOnValues.Add("bad7.example");
        summary = await ExchangeBlockService.ApplyAsync(Entries(1, 2), client, new() { StatePath = state, Prune = true });
        Assert.Equal("bad7.example", Assert.Single(summary.Results, r => !r.Succeeded).DisplayName);
        Assert.Equal(["bad1.example", "bad2.example", "bad7.example"], client.BlockedItems.Select(i => i.Value).Order());
        Assert.Equal(["bad1.example", "bad2.example", "bad7.example"], Tracked());
        client.FailOnValues.Clear();
        await ExchangeBlockService.ApplyAsync(Entries(1, 2), client, new() { StatePath = state, Prune = true });
        Assert.Equal(["bad1.example", "bad2.example"], Tracked());
    }

    [Fact]
    public async Task ExchangeEntries_AreKeptWhenABlockListIsNotFound()
    {
        Write("one.txt", "bad1.example\n"); Write("two.txt", "bad2.example\n");
        var state = Path.Combine(_dir, "state.json"); var orch = new BundleOrchestrator(); var exchange = new InMemoryExchangeOnlineClient();
        async Task Deploy(string lists)
        {
            var bundle = orch.LoadBundleFromManifest(Write("drover.yaml", $"name: t\nexchangeBlockedDomains: [{lists}]\n"));
            Assert.Equal(0, await Program.ExecuteDeployWithClientAsync(bundle, new InMemorySentinelClient(), "t", new(StringComparer.OrdinalIgnoreCase) { ["yes"] = "true" }, new DeployOptions { StatePath = state, Prune = true }, default, exchange, TextWriter.Null, TextWriter.Null));
        }
        await Deploy("{ path: ./one.txt }, { path: ./two.txt }");
        Assert.Equal(2, exchange.BlockedItems.Count);
        await Deploy("{ path: ./one.txt }, { path: ./twoo.txt }");
        Assert.Equal(2, exchange.BlockedItems.Count);
        await Deploy("{ path: ./one.txt }");
        Assert.Equal("bad1.example", Assert.Single(exchange.BlockedItems).Value);
    }
}
