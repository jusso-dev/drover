using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Converters.Yara;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>The PowerShell module runs the same cases, so a rule is turned into the same detection by both tools.</summary>
public sealed class YaraParityTests
{
    private static readonly JsonNode Shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "yara-rules.json"))))!;

    [Fact]
    public void Rules_BecomeTheDetectionTheSharedFileSays()
    {
        foreach (var c in Shared["cases"]!.AsArray())
        {
            var rules = new YaraToSentinelConverter().ConvertSource((string)c!["yara"]!).AnalyticRules; var name = (string)c["name"]!;
            foreach (var part in c["where"]!.AsArray()) Assert.True(rules[0].Query.Contains((string)part!), $"{name}: {rules[0].Query}");
            Assert.All(rules, r => Assert.StartsWith("[YARA] ", r.DisplayName));
            if (!name.StartsWith("escaped")) continue;
            Assert.Equal("Says \"hi\" | Author: SOC", rules[0].Description);
            Assert.Equal(("Medium", "DefenseEvasion", "T1027,T1059", "T1027.004"), (rules[0].Severity, string.Join(',', rules[0].Tactics), string.Join(',', rules[0].Techniques), string.Join(',', rules[0].SubTechniques)));
        }
        Assert.Equal(2, new YaraToSentinelConverter().ConvertSource((string)Shared["cases"]![1]!["yara"]!).AnalyticRules.Count);
    }

    /// <summary>The earlier IDs in the shared file were written by the PowerShell releases that used them.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public async Task WhatAnEarlierPowerShellReleaseDeployed_IsUpdatedInPlace(int release)
    {
        foreach (var kind in new[] { "rule", "hunt" })
        {
            var old = (string)Shared["former"]![kind]![release]!; var client = new InMemorySentinelClient(workspaceName: "ws-yara");
            if (kind == "rule") client.AnalyticRules.Add(new() { Id = old, DisplayName = "Old", Query = "T" }); else client.HuntingQueries.Add(new() { Id = old, DisplayName = "Old", Query = "T" });
            var converted = new YaraToSentinelConverter().ConvertSource((string)Shared["former"]!["yara"]!, new() { OutputKind = kind == "rule" ? "AnalyticRule" : "HuntingQuery" });
            await new BundleOrchestrator().DeployBundleAsync(new DroverBundle { Name = "b", AnalyticRules = converted.AnalyticRules, HuntingQueries = converted.HuntingQueries }, client, new DeployOptions());
            var (id, title) = kind == "rule" ? Assert.Single(client.AnalyticRules.Select(r => (DeployedNames.LiveName(r), r.DisplayName))) : Assert.Single(client.HuntingQueries.Select(h => (DeployedNames.LiveName(h), h.DisplayName)));
            Assert.Equal((old, "[YARA] Old"), (id, title));
        }
    }
}
