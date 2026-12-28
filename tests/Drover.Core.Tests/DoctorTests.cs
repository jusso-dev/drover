using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public class DoctorTests
{
    private static string Line(DoctorFinding f) => $"{f.Severity} {f.Code} {f.Area}/{f.Subject}: {f.Message}";
    private static List<string> Texts(JsonNode? list) => [.. list!.AsArray().Select(x => (string)x!)];

    /// <summary>Drover.Tests.ps1 runs the same workspace, so the two tools find the same problems.</summary>
    [Fact]
    public async Task Findings_MatchTheCasesSharedWithPowerShell()
    {
        var shared = JsonNode.Parse(File.ReadAllText(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "doctor.json"))))!;
        var c = new InMemorySentinelClient();
        c.AnalyticRules.Add(new() { Id = "not-a-guid", DisplayName = "Direct", Kind = "Scheduled", Enabled = true, Query = "T" });
        c.ArmCollections[$"{c.Target.SecurityInsightsBasePath}/alertRules/not-a-guid/actions"] = [JsonNode.Parse("""{"properties":{"logicAppResourceId":"/x/workflows/legacy"}}""")!.AsObject()];
        foreach (var a in shared["automationRules"]!.AsArray())
            c.AutomationRules.Add(new() { Id = (string)a!["name"]!, DisplayName = (string)a["name"]!, TriggersOn = (string)a["triggersOn"]!, Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = (string)a["playbook"]! }] });
        foreach (var (id, app) in shared["apps"]!.AsObject()) c.ArmResources[id] = app!.DeepClone().AsObject();
        foreach (var g in Texts(shared["roleGroups"]))
            c.ArmCollections[$"{g}/providers/Microsoft.Authorization/roleAssignments"] = [new JsonObject { ["properties"] = new JsonObject { ["roleDefinitionId"] = $"/x/{DoctorService.AutomationContributorRoleId}" } }];
        Assert.Equal(Texts(shared["unified"]), (await DoctorService.CheckUnifiedAsync(c)).Select(Line).Order(StringComparer.Ordinal));

        c.InstalledPackages.Add(new() { ContentId = "duo", Version = "3.0.0", IsInstalled = true });
        c.Parsers.Add(new() { Id = "p1", FunctionAlias = "ciscoduo", Query = "T" });
        foreach (var s in shared["install"]!.AsArray())
        {
            if (s!["package"] is JsonObject package) c.ProductPackages[(string)s["id"]!] = package.DeepClone().AsObject();
            Assert.Equal(Texts(s["expected"]), (await DoctorService.CheckInstallAsync(c, (string)s["id"]!)).Select(Line).Order(StringComparer.Ordinal));
        }
    }

    [Fact]
    public void DataCollectorPlaybook_IsFoundWhateverItsConnectionIsCalled()
    {
        var app = JsonNode.Parse("""
            {"parameters":{"$connections":{"value":{"logs":{"id":"/subscriptions/s/providers/Microsoft.Web/locations/x/managedApis/azureloganalyticsdatacollector"}}}},
             "definition":{"actions":{"Send":{"inputs":{"host":{"connection":{"name":"@parameters('$connections')['logs']['connectionId']"}},"headers":{"Log-Type":"Acme"}}}}}}
            """)!;
        Assert.Equal(["Acme"], TableMigrationService.DataCollectorLogTypes(app["definition"], DoctorService.Connections(app)));
    }
}
