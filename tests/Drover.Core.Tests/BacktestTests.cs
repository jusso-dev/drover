using System.Globalization;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public class BacktestTests
{
    /// <summary>Drover.Tests.ps1 runs the same cases, so the two tools give the same estimates.</summary>
    [Fact]
    public async Task Estimates_MatchTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "backtests.json"))));
        foreach (var p in doc.RootElement.GetProperty("pins").EnumerateArray())
            Assert.Equal(p.GetProperty("pinned").GetString(), KqlText.TrimTail(KqlText.PinNow(p.GetProperty("query").GetString()!, DateTimeOffset.Parse("2027-01-01T00:00:00Z", CultureInfo.InvariantCulture))));

        var now = DateTimeOffset.Parse(doc.RootElement.GetProperty("now").GetString()!, CultureInfo.InvariantCulture);
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString(); var r = c.GetProperty("rule");
            string Text(string key) => r.GetProperty(key).GetString()!;
            var counts = c.GetProperty("counts").EnumerateArray().Select(x => x.GetInt32()).ToList(); var run = 0;
            var client = new InMemorySentinelClient
            {
                QueryResponder = kql =>
                {
                    static KqlQueryResult Row(params (string Key, object? Value)[] cells) => new() { Rows = [cells.ToDictionary(x => x.Key, x => Convert.ToString(x.Value, CultureInfo.InvariantCulture), StringComparer.OrdinalIgnoreCase)] };
                    if (kql.Contains("_DroverTable")) return Row(("_DroverTable", c.GetProperty("data").GetString() ?? throw new InvalidOperationException("No access\nMore detail")));
                    var n = counts[run++ % counts.Count];
                    if (!kql.Contains("Minutes")) return Row(("Count", n));
                    Assert.Contains("Single = sum(min_of(_n, 30))", kql);
                    return Row(("Minutes", n > 0 ? 1 : 0), ("Rows", n), ("Single", Math.Min(n, 30)));
                }
            };
            var rule = new AnalyticRuleDefinition
            {
                Id = "1", DisplayName = "R", Kind = Text("kind"), Query = Text("query"), QueryFrequency = Text("queryFrequency"), QueryPeriod = Text("queryPeriod"),
                TriggerOperator = Text("triggerOperator"), TriggerThreshold = r.GetProperty("triggerThreshold").GetInt32(), EventGroupingAggregationKind = Text("grouping")
            };
            var b = Assert.Single(await BacktestService.RunAsync(client, [rule], new() { Days = c.GetProperty("days").GetInt32() }, now));
            Assert.Equal((name, c.GetProperty("expected").GetString()), (name, FormattableString.Invariant($"{b.Verdict} {b.Windows} {b.Alerts} {b.Results} {b.AlertsPerDay} {b.HasData}")));
            Assert.Equal((name, c.GetProperty("note").GetString()), (name, b.Note ?? b.Error ?? ""));
        }
    }
}
