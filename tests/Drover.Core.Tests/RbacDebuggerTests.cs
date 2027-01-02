using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class RbacDebuggerTests
{
    [Fact]
    public void ExplainPrincipal_DiagnosesSpnMissingCustomDetectionAndBlankMdvmDueToScopedDeviceGroup()
    {
        var snap = new RbacSnapshot
        {
            WorkspaceName = "ws-prod",
            SentinelUrbacEnabled = true,
            Principals =
            [
                new() { PrincipalId = "spn-ci", DisplayName = "drover-ci-spn", PrincipalType = "ServicePrincipal", GraphAppPermissions = [] },
                new() { PrincipalId = "user-1", DisplayName = "Alex Analyst", UserPrincipalName = "alex@contoso.com", PrincipalType = "User" }
            ],
            AzureAssignments =
            [
                new() { PrincipalId = "spn-ci", PrincipalType = "ServicePrincipal", RoleDefinitionId = "ab8e14d6-4a74-4a29-9ba8-549422addade", RoleName = "Microsoft Sentinel Contributor" },
                new() { PrincipalId = "user-1", PrincipalType = "User", RoleDefinitionId = "3e150937-b8fe-4cfb-8069-0eaf05ecd056", RoleName = "Microsoft Sentinel Responder" }
            ],
            DefenderUrbacAssignments =
            [
                new()
                {
                    PrincipalId = "user-1",
                    RoleName = "Scoped MDVM Reader",
                    Permissions = ["VulnerabilityManagement/VulnerabilityData/Read", "SecurityData/Incident/Read"],
                    ScopedDeviceGroups = ["grp-branch-office"],
                    IsAllDevicesScope = false
                }
            ]
        };

        // SPN can deploy Sentinel rules, but is DENIED Defender XDR Custom Detections
        var spnReport = RbacDebuggerService.ExplainPrincipal(snap, "drover-ci-spn");
        Assert.Equal("Allowed", spnReport.Capabilities.First(c => c.CapabilityId == "sentinel.rules.write").Status);
        var customDet = spnReport.Capabilities.First(c => c.CapabilityId == "defender.detections.write");
        Assert.Equal("Denied", customDet.Status);
        Assert.Contains("CustomDetection.ReadWrite.All", customDet.RecommendedFix);

        // User with Sentinel Responder + URBAC enabled but no URBAC Incident/Manage -> Partial on triage, Partial on MDVM due to narrow device group
        var userReport = RbacDebuggerService.ExplainPrincipal(snap, "alex@contoso.com");
        Assert.Equal("Partial", userReport.Capabilities.First(c => c.CapabilityId == "sentinel.incidents.write").Status);
        var mdvm = userReport.Capabilities.First(c => c.CapabilityId == "defender.mdvm.read");
        Assert.Equal("Partial", mdvm.Status);
        Assert.Contains("device-group", mdvm.RecommendedFix, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LiveCollection_AndUrbacCheck_FlagsLighthouseSpn_BroadGdap_AndDualPlaneSplit()
    {
        var sentinel = new InMemorySentinelClient();
        var defender = new InMemoryDefenderClient("tenant-123");

        var wsScope = sentinel.Target.WorkspaceResourcePath;
        var rgScope = $"/subscriptions/{sentinel.Target.SubscriptionId}/resourceGroups/{sentinel.Target.ResourceGroupName}";

        sentinel.ArmCollections[$"{wsScope}/providers/Microsoft.Authorization/roleAssignments"] =
        [
            JsonNode.Parse("""{"properties":{"principalId":"u-analyst","principalType":"User","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/3e150937-b8fe-4cfb-8069-0eaf05ecd056","scope":"/ws"}}""")!.AsObject()
        ];
        sentinel.ArmCollections[$"{rgScope}/providers/Microsoft.ManagedServices/registrationAssignments"] =
        [
            JsonNode.Parse("""{"id":"lh-1","properties":{"registrationDefinition":{"properties":{"managedByTenantId":"mssp-tenant-9","authorizations":[{"principalId":"mssp-spn-1","principalIdDisplayName":"MSSP Sentinel Ops","roleDefinitionId":"ab8e14d6-4a74-4a29-9ba8-549422addade"}]}}}}""")!.AsObject()
        ];
        defender.GraphCollections["/v1.0/tenantRelationships/delegatedAdminRelationships"] =
        [
            JsonNode.Parse("""{"id":"gdap-1","displayName":"Partner SOC GDAP","status":"active","accessDetails":{"unifiedRoles":[{"roleDefinitionId":"194ae4cb-b126-40b2-bd5b-6091b380977d"}]}}""")!.AsObject()
        ];

        var snap = await RbacDebuggerService.CollectLiveSnapshotAsync(sentinel, defender);
        var check = RbacDebuggerService.CheckUrbacMigration(snap);

        Assert.False(check.SafeToActivateUrbac);
        Assert.Contains(check.Findings, f => f.Code == "DR-RBAC-001" && f.Plane == "Lighthouse");
        Assert.Contains(check.Findings, f => f.Code == "DR-RBAC-003" && f.Plane == "GDAP");
        Assert.Contains(check.Findings, f => f.Code == "DR-RBAC-004" && f.Plane == "DualPlane");
        Assert.Contains(check.Findings, f => f.Code == "DR-RBAC-005" && f.Plane == "PlaybookRBAC");
    }

    [Fact]
    public async Task Cli_RbacPersonasAndSnapshotCheck_WorkOffline()
    {
        var tmp = Directory.CreateTempSubdirectory("drover-rbac-cli-").FullName;
        var prevOut = Console.Out;
        try
        {
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                Assert.Equal(0, await Program.Main(["rbac", "personas", "--role", "ci-spn", "--json"]));
                var arr = JsonNode.Parse(sw.ToString())!.AsArray();
                Assert.Single(arr);
                Assert.Equal("ci-spn", arr[0]!["id"]!.GetValue<string>());
            }

            var snapFile = Path.Combine(tmp, "rbac.json");
            File.WriteAllText(snapFile, JsonSerializer.Serialize(new RbacSnapshot
            {
                WorkspaceName = "ws-offline",
                LighthouseDelegations = [new() { AssignmentId = "a1", ManagingTenantId = "mssp", PrincipalId = "p1", PrincipalDisplayName = "MSSP", RoleName = "Microsoft Sentinel Contributor" }]
            }));

            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                var rc = await Program.Main(["rbac", "urbac-check", "--snapshot", snapFile, "--json"]);
                Assert.Equal(2, rc);
                var doc = JsonNode.Parse(sw.ToString())!.AsObject();
                Assert.False(doc["safeToActivateUrbac"]!.GetValue<bool>());
            }
        }
        finally
        {
            Console.SetOut(prevOut);
            Directory.Delete(tmp, true);
        }
    }
}
