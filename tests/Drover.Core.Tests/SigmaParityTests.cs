using System.Text.Json.Nodes;
using Drover.Core.Converters.Sigma;
using Drover.Core.Models;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>The PowerShell module runs the same cases, so a rule is turned into the same detection by both tools.</summary>
public sealed class SigmaParityTests
{
    private static JsonArray Shared(string name) => JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", name))))!.AsArray();
    private static AnalyticRuleDefinition Convert(string yaml, string profile) => Assert.Single(new SigmaToSentinelConverter().ConvertYaml(yaml, new() { Profile = profile }));

    [Fact]
    public void EveryLogSource_IsLookedForInTheSamePlace()
    {
        foreach (var c in Shared("sigma-log-sources.json"))
        {
            var fields = c!["fields"]!.AsObject().Select(f => (Sigma: f.Key, Column: (string)f.Value!)).Append((Sigma: "Unmapped", Column: "Unmapped")).ToList();
            foreach (var key in c["logsources"]!.AsArray().Select(k => (string)k!))
            {
                var parts = key.Split('/');
                var source = parts.Length == 1 ? $"  category: {key}\n" : $"  product: {parts[0]}\n  category: {parts[1]}\n";
                var selection = string.Concat(fields.Select((f, i) => $"    '{f.Sigma}': v{i}\n"));
                var rule = Convert($"title: T\nlogsource:\n{source}detection:\n  sel:\n{selection}  condition: sel\n", (string)c["profile"]!);
                var lines = rule.Query.ReplaceLineEndings("\n").Split('\n').Where(l => !l.StartsWith("//")).ToList();
                Assert.Equal((string)c["table"]!, lines[0]);
                var filter = (string)c["filter"]!;
                Assert.Equal(filter.Length > 0 ? [$"| where {filter}"] : [], lines[1..^1]);
                for (var i = 0; i < fields.Count; i++) Assert.Contains($"{fields[i].Column} =~ 'v{i}'", lines[^1]);
                Assert.Equal(c["entities"]!.AsArray().Select(e => (string)e!), rule.EntityMappings.Select(e => $"{e.EntityType}:{e.FieldMappings[0].Identifier}={e.FieldMappings[0].ColumnName}"));
                Assert.Equal(c["fallback"] is not null, rule.Warnings.Any(w => w.Contains("did not match a built-in mapping")));
            }
        }
    }

    [Fact]
    public void Rules_BecomeTheDetectionTheSharedFileSays()
    {
        foreach (var c in Shared("sigma-rules.json"))
        {
            var name = (string)c!["name"]!; var rule = Convert((string)c["yaml"]!, "DefenderXDR"); var where = rule.Query.Split('\n')[^1];
            if (c["where"] is { } expected) Assert.True($"| where {expected}" == where, $"{name}: {where}");
            foreach (var part in c["contains"]?.AsArray() ?? []) Assert.Contains((string)part!, where);
            if (c["tactics"] is { } tactics)
            {
                Assert.Equal(tactics.AsArray().Select(t => (string)t!), rule.Tactics);
                Assert.Equal(c["techniques"]!.AsArray().Select(t => (string)t!), rule.Techniques);
                Assert.Equal(c["subTechniques"]!.AsArray().Select(t => (string)t!), rule.SubTechniques);
            }
            if (c["warning"] is { } warning) Assert.Contains(rule.Warnings, w => w.Contains((string)warning!)); else Assert.Empty(rule.Warnings);
        }
    }
}
