using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public class BulkEditTests
{
    /// <summary>Drover.Tests.ps1 runs the same cases, so an edit does the same thing in both tools.</summary>
    [Fact]
    public async Task Edits_MatchTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "rule-edits.json"))));
        foreach (var c in doc.RootElement.EnumerateArray())
        {
            var name = c.GetProperty("name").GetString(); var r = c.GetProperty("rule"); var e = c.GetProperty("edit");
            string? Text(string key) => e.TryGetProperty(key, out var v) ? v.GetString() : null;
            List<string> List(JsonElement from, string key) => from.TryGetProperty(key, out var v) ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : [];
            var client = new InMemorySentinelClient();
            client.AnalyticRules.Add(new()
            {
                Id = "11111111-1111-1111-1111-111111111111", DisplayName = "R", Enabled = true, Kind = r.GetProperty("kind").GetString()!, Severity = r.GetProperty("severity").GetString()!, Query = r.GetProperty("query").GetString()!,
                QueryFrequency = r.GetProperty("queryFrequency").GetString()!, QueryPeriod = r.GetProperty("queryPeriod").GetString()!, Tactics = List(r, "tactics"),
                SuppressionEnabled = r.GetProperty("suppressionEnabled").GetBoolean(), SuppressionDuration = r.GetProperty("suppressionDuration").GetString()!
            });
            var edit = new RuleEdit
            {
                Severity = Text("Severity"), QueryFrequency = Text("QueryFrequency"), QueryPeriod = Text("QueryPeriod"), SuppressionDuration = Text("SuppressionDuration"),
                SuppressionEnabled = e.TryGetProperty("SuppressionEnabled", out var on) ? on.GetBoolean() : null, AddTactics = List(e, "AddTactic"), RemoveTactics = List(e, "RemoveTactic"), QueryAppend = Text("AppendQuery")
            };
            var live = await client.ListAnalyticRulesAsync();
            var preview = Assert.Single(await BulkRuleEditor.ApplyAsync(client, live, edit, dryRun: true));
            Assert.Equal((name, c.GetProperty("expected").GetString()), (name, preview.Action == "WouldUpdate" ? $"WouldUpdate {preview.Message}" : preview.Action));
            Assert.Contains(c.GetProperty("why").GetString()!, preview.Message);
            Assert.Empty(client.WriteCalls);

            var done = Assert.Single(await BulkRuleEditor.ApplyAsync(client, live, edit, dryRun: false));
            Assert.Equal(preview.Action.Replace("WouldUpdate", "Updated"), done.Action);
            Assert.Equal(preview.Action == "WouldUpdate" ? 1 : 0, client.WriteCalls.Count);
        }
    }

    [Theory]
    [InlineData("where-severity", "Hgh")]
    [InlineData("where-kind", "Schedule")]
    public void AFilterValueSentinelDoesNotHave_IsAnError(string option, string value)
    {
        Drover.Cli.Program.BuildRuleFilter(new() { [option] = value }, out var error);
        Assert.Contains($"'{value}' to filter by", error);
        Drover.Cli.Program.BuildRuleFilter(new() { ["where-severity"] = "high", ["where-kind"] = "nrt" }, out error);
        Assert.Null(error);
    }
}
