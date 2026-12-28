using System.Reflection;
using System.Text.Json;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>Rule and log source health over one made-up workspace. Drover.Tests.ps1 runs the same cases, so the two tools cannot drift apart.</summary>
public class WorkspaceHealthTests
{
    private static string Shared(string file) => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", file));
    private static string Join(IEnumerable<string> names) => string.Join(",", names.Order(StringComparer.OrdinalIgnoreCase));
    private static List<string> Lines(JsonElement e, string key) => e.GetProperty(key).EnumerateArray().Select(x => x.GetString()!).ToList();
    private static string Text(JsonElement e, string key) => e.GetProperty(key).GetString()!;

    [Fact]
    public async Task HealthReports_MatchTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Shared("workspace-health.json")));
        var data = doc.RootElement;
        var now = DateTimeOffset.Parse(Text(data, "now"), System.Globalization.CultureInfo.InvariantCulture);
        foreach (var scenario in data.GetProperty("scenarios").EnumerateArray())
        {
            var unreadable = Lines(scenario, "unreadable").ToHashSet();
            var client = Workspace(data, unreadable); var days = data.GetProperty("days").GetInt32();
            // Rule health has nothing to report on without the rules, so it stops with the error instead.
            var rules = unreadable.Contains("rules") ? new() : await RuleHealthService.BuildAsync(client, new() { LookbackDays = days });
            if (unreadable.Contains("rules")) await Assert.ThrowsAsync<InvalidOperationException>(() => RuleHealthService.BuildAsync(client, new()));
            var sources = await SourceHealthService.BuildAsync(client, new() { LookbackDays = days, Tables = Lines(data, "deepTables") }, now);

            Assert.Equal(Lines(scenario, "ruleHealth"), rules.Rules.Select(Describe));
            Assert.Equal(Lines(scenario, "sourceHealth"), sources.Sources.Where(s => s.Flags.Count > 0).Select(Describe).Order(StringComparer.OrdinalIgnoreCase));
            Assert.Equal(Lines(scenario, "connectors"), sources.Connectors.Select(c => $"{c.Name}: {string.Join(",", c.Flags)}"));
            Assert.Equal(Lines(scenario, "warnings"), rules.Warnings.Concat(sources.Warnings));
            Assert.Equal(!unreadable.Contains("usage"), sources.UsageRead);
        }
    }

    private static string Describe(RuleHealthEntry r) =>
        $"{r.DisplayName}: {string.Join(",", r.Flags)} | reads {Join(r.Tables)} | no data {Join(r.TablesWithoutData)} | missing {Join(r.MissingTables)}/{Join(r.MissingFunctions)}/{Join(r.MissingWatchlists)} | {r.Runs},{r.Failures},{r.Alerts},{r.ClosedIncidents} {r.LastFailureReason}".TrimEnd();
    private static string Describe(SourceHealthEntry s) =>
        $"{s.Table}: {string.Join(",", s.Flags)} | rules {Join(s.EnabledRules)} | empty {Join(s.EmptyColumns)} | {Join(s.RulesReadingEmptyColumns)}".TrimEnd();

    [Collection("ConsoleCapture")]
    public class Cli
    {
        [Fact]
        public void SourcesHealth_FailsWhenNothingCouldBeChecked()
        {
            var report = new SourceHealthReport { UsageRead = false, Warnings = ["Usage table: 403"] };
            Assert.Equal(1, Drover.Cli.Program.SourcesHealthOutput(report, new() { ["json"] = "true" }));
            Assert.Equal(0, Drover.Cli.Program.SourcesHealthOutput(report, new() { ["json"] = "true", ["fail-on"] = "none" }));
            Assert.Equal(0, Drover.Cli.Program.SourcesHealthOutput(new(), new() { ["json"] = "true" }));
            var junit = Path.GetTempFileName();
            try
            {
                Assert.Equal(1, Drover.Cli.Program.SourcesHealthOutput(report, new() { ["json"] = "true", ["junit"] = junit }));
                Assert.Contains("DR-SRC-unchecked", File.ReadAllText(junit));
            }
            finally { File.Delete(junit); }
        }
    }

    [Fact]
    public async Task TableUsage_WarnsAboutWhatItCouldNotReadAndStillListsUnreadTables()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Shared("workspace-health.json")));
        var warnings = new List<string>();
        var usage = await DependencyIndex.BuildAsync(Workspace(doc.RootElement, ["tables"]), warnings: warnings);
        Assert.StartsWith("Workspace table list unavailable, so missing tables are not reported: No access", Assert.Single(warnings));
        Assert.Contains(usage, u => u.Table == "Unread_CL" && u.References.Count == 0 && u.Advice.StartsWith("No content reads this table", StringComparison.Ordinal));
        Assert.DoesNotContain(usage, u => u.Advice.Contains("not present", StringComparison.Ordinal));

        warnings.Clear();
        await DependencyIndex.BuildAsync(Workspace(doc.RootElement, ["usage"]), warnings: warnings);
        Assert.StartsWith("Table volumes unavailable: No access", Assert.Single(warnings));
    }

    /// <summary>The PowerShell module cannot use Microsoft's KQL parser, so it carries its own list of built-in functions.</summary>
    [Fact]
    public void PowerShellModule_KnowsEveryBuiltInKqlFunction()
    {
        var g = Kusto.Language.GlobalState.Default;
        var expected = string.Join(' ', g.Functions.Select(f => f.Name).Concat(g.Aggregates.Select(f => f.Name)).Concat(g.PlugIns.Select(f => f.Name)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        var module = File.ReadAllText(Path.Combine(Path.GetDirectoryName(Shared("x"))!, "..", "..", "module", "Drover", "Private", "06-ValidationAndKql.ps1"));
        var block = Regex.Match(module, @"\$script:DroverKqlBuiltIns = .*?\n(?<names>.*?)\r?\n\) -join", RegexOptions.Singleline).Groups["names"].Value;
        Assert.Equal(expected, string.Join(' ', Regex.Matches(block, "'([^']*)'").Select(m => m.Groups[1].Value)));
    }

    internal static ISentinelClient Workspace(HashSet<string> unreadable) { using var doc = JsonDocument.Parse(File.ReadAllText(Shared("workspace-health.json"))); return Workspace(doc.RootElement.Clone(), unreadable); }
    private static ISentinelClient Workspace(JsonElement data, HashSet<string> unreadable)
    {
        var c = new InMemorySentinelClient();
        foreach (var t in data.GetProperty("tables").EnumerateArray()) c.Tables.Add(new() { Name = Text(t, "name"), Plan = Text(t, "plan"), Columns = Lines(t, "columns") });
        foreach (var f in data.GetProperty("functions").EnumerateArray()) c.Parsers.Add(new() { Id = Text(f, "alias"), FunctionAlias = Text(f, "alias"), DisplayName = Text(f, "alias"), Query = Text(f, "query") });
        foreach (var w in Lines(data, "watchlists")) c.Watchlists.Add(new() { Alias = w });
        foreach (var r in data.GetProperty("rules").EnumerateArray())
            c.AnalyticRules.Add(new() { Id = Text(r, "id"), DisplayName = Text(r, "name"), Kind = Text(r, "kind"), Enabled = r.GetProperty("enabled").GetBoolean(), Query = Text(r, "query") });
        var rows = data.GetProperty("rows");
        c.QueryResponder = kql =>
        {
            var table = Regex.Match(kql, @"^\['(\w+)'\]").Groups[1].Value;
            var key = table != "" ? (kql.Contains("LagP95") ? "stats" : "fill") : kql.Contains("_DroverTable") ? "withData" : kql.StartsWith("SecurityAlert") ? "alerts" : kql.StartsWith("SecurityIncident") ? "incidents"
                : kql.Contains("Data connector") ? "connectors" : kql.StartsWith("SentinelHealth") ? "health" : kql.Contains("startofday") ? "daily" : "usage";
            if (unreadable.Contains(key)) throw new InvalidOperationException("No access\nMore detail");
            var found = rows.GetProperty(key);
            if (table != "") { if (!found.TryGetProperty(table, out found)) return null; }
            var list = found.ValueKind == JsonValueKind.Array ? found.EnumerateArray().ToList() : [found];
            return new() { Rows = list.Select(row => row.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString(), StringComparer.OrdinalIgnoreCase)).ToList() };
        };
        return Wrap(c, unreadable);
    }

    internal static ISentinelClient Unreadable(HashSet<string> unreadable, Action<InMemorySentinelClient> fill, string workspace = "ws-test") { var c = new InMemorySentinelClient(workspaceName: workspace); fill(c); return Wrap(c, unreadable); }
    private static ISentinelClient Wrap(InMemorySentinelClient inner, HashSet<string> unreadable)
    {
        var proxy = DispatchProxy.Create<ISentinelClient, PartlyReadable>();
        ((PartlyReadable)(object)proxy).Set(inner, unreadable);
        return proxy;
    }

    /// <summary>A workspace that refuses to list some kinds of content.</summary>
    public class PartlyReadable : DispatchProxy
    {
        private InMemorySentinelClient _inner = null!; private HashSet<string> _unreadable = [];
        internal void Set(InMemorySentinelClient inner, HashSet<string> unreadable) { _inner = inner; _unreadable = unreadable; }
        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            var kind = method!.Name switch
            {
                "ListAnalyticRulesAsync" => "rules", "ListParsersAsync" => "functions", "ListWatchlistAliasesAsync" => "watchlists",
                "ListTablesAsync" or "ExportWorkspaceSchemaAsync" => "tables", "ListArmCollectionAsync" => "playbooks", _ => ""
            };
            if (_unreadable.Contains(kind)) throw new InvalidOperationException("No access\nMore detail");
            try { return method.Invoke(_inner, args); }
            catch (TargetInvocationException ex) { throw ex.InnerException!; }
        }
    }
}
