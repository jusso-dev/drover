using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class AutomationConditionTests : IDisposable
{
    private readonly string _file = Path.Combine(Path.GetTempPath(), $"drover-cond-{Guid.NewGuid():N}.yaml");
    public void Dispose() => File.Delete(_file);

    /// <summary>The PowerShell module runs the same cases.</summary>
    [Fact]
    public void Conditions_AreSentOrReportedAsTheSharedFileSays()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "automation-conditions.json"))))!.AsArray();
        foreach (var c in shared)
        {
            File.WriteAllText(_file, (string)c!["yaml"]!);
            var rule = ContentLoaders.LoadAutomationRule(_file);
            var codes = new ContentValidator().ValidateAutomationRule(rule).Issues.Select(i => i.Code).Distinct();
            Assert.Equal(c["code"] is { } code ? [(string)code!] : [], codes);
            if (c["sent"] is not JsonObject sent) continue;

            var condition = Assert.Single(SentinelPayloadBuilder.BuildAutomationRulePayload(rule)["properties"]!["triggeringLogic"]!["conditions"]!.AsArray());
            Assert.True(JsonNode.DeepEquals(sent, condition), condition!.ToJsonString());

            // As Sentinel returns it, with the settings in another order
            var live = new JsonObject { ["conditionProperties"] = new JsonObject(sent["conditionProperties"]!.AsObject().Reverse().Select(kv => KeyValuePair.Create(kv.Key, kv.Value?.DeepClone()))), ["conditionType"] = sent["conditionType"]!.DeepClone() };
            var deployed = ContentLoaders.LoadAutomationRule(_file);
            deployed.Conditions = [SentinelRestClient.ParseAutomationCondition(live)];
            Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffAutomationRule(deployed, rule).Operation);
        }
    }
}
