using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class DefenderPostureTests
{
    [Fact]
    public void ExclusionsAudit_ScoresBroadWildcards_Lolbins_AsrAudit_StaleEntries_Duplicates_AndDrift()
    {
        var now = new DateTimeOffset(2027, 1, 2, 0, 0, 0, TimeSpan.Zero);
        var current = new DefenderExclusionSnapshot
        {
            TenantId = "tenant-test",
            Entries =
            [
                new() { Id = "1", Source = "MDE-AV", Category = "Path", Value = @"C:\*", PolicyName = "Legacy AV", Action = "Exclude" },
                new() { Id = "2", Source = "MDE-AV", Category = "Process", Value = "powershell.exe", PolicyName = "Dev Exclusions", Action = "Exclude", Owner = "secops" },
                new() { Id = "3", Source = "MDE-ASR", Category = "AsrRule", Value = "block-office-child-process", PolicyName = "ASR Baseline", Action = "Audit" },
                new() { Id = "4", Source = "MDE-Indicator", Category = "FileHash", Value = "deadbeef", PolicyName = "MDE", Action = "Allow", ExpiresAt = now.AddDays(-10) },
                new() { Id = "5", Source = "MDO-TABL", Category = "FileHash", Value = "deadbeef", PolicyName = "MDO", Action = "Block", Owner = "soc" }
            ]
        };

        var baseline = new DefenderExclusionSnapshot
        {
            TenantId = "tenant-test",
            Entries =
            [
                new() { Id = "2", Source = "MDE-AV", Category = "Process", Value = "powershell.exe", PolicyName = "Dev Exclusions", Action = "Exclude" },
                new() { Id = "99", Source = "MDE-AV", Category = "Path", Value = @"C:\App\SafeBin", PolicyName = "App", Action = "Exclude" }
            ]
        };

        var report = DefenderPostureService.AuditExclusions(current, baseline, now);

        Assert.Contains(report.Findings, f => f.Code == "DR-EXCL-001" && f.Severity == "Critical");
        Assert.Contains(report.Findings, f => f.Code == "DR-EXCL-002" && f.Severity == "Error");
        Assert.Contains(report.Findings, f => f.Code == "DR-EXCL-003" && f.Severity == "Warning");
        Assert.Contains(report.Findings, f => f.Code == "DR-EXCL-004" && f.Message.Contains("expired", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.Findings, f => f.Code == "DR-EXCL-005" && f.Message.Contains("conflicting actions"));
        Assert.True(report.HasDrift);
        Assert.Contains(report.DriftItems, d => d.Kind == "Added" && d.Value == @"C:\*");
        Assert.Contains(report.DriftItems, d => d.Kind == "Removed" && d.Value == @"C:\App\SafeBin");
    }

    [Fact]
    public async Task LiveExclusionsCollection_ParsesIntuneAvAndAsrPoliciesAndIndicators()
    {
        var defender = new InMemoryDefenderClient("tenant-live");
        defender.GraphCollections["/beta/deviceManagement/configurationPolicies"] =
        [
            JsonNode.Parse("""
            {
              "id": "pol-1",
              "name": "Defender AV & ASR Baseline",
              "templateReference": { "templateFamily": "endpointSecurityAntivirus" },
              "settings": [
                {
                  "settingInstance": {
                    "settingDefinitionId": "device_vendor_msft_defender_configuration_excludedpaths",
                    "simpleSettingCollectionValue": [{ "value": "C:\\ProgramData\\*" }]
                  }
                },
                {
                  "settingInstance": {
                    "settingDefinitionId": "device_vendor_msft_defender_configuration_attacksurfacereductionrules_blocklsass",
                    "choiceSettingValue": { "value": "audit" }
                  }
                }
              ]
            }
            """)!.AsObject()
        ];
        defender.GraphCollections["/beta/security/tiIndicators"] =
        [
            JsonNode.Parse("""{"id":"ti-1","action":"allow","domainName":"vendor.example.com","targetProduct":"Microsoft Defender ATP"}""")!.AsObject()
        ];

        var snap = await DefenderPostureService.CollectLiveExclusionsAsync(defender);
        Assert.Equal(3, snap.Entries.Count);
        var audit = DefenderPostureService.AuditExclusions(snap);
        Assert.Contains(audit.Findings, f => f.Code == "DR-EXCL-001");
        Assert.Contains(audit.Findings, f => f.Code == "DR-EXCL-003");
    }

    [Fact]
    public void AttackDisruptionCheck_FlagsUnprotectedBreakGlass_Tier0_AndRiskyServiceAccount()
    {
        var riskySnap = new DisruptionPostureSnapshot
        {
            TenantId = "tenant-risky",
            Identities =
            [
                new() { Id = "bg-1", DisplayName = "Break Glass 1", UserPrincipalName = "bg1@contoso.com", Kind = "BreakGlass", IsPrivileged = true, ExcludedFromDisruption = false },
                new() { Id = "svc-1", DisplayName = "svc-deploy", UserPrincipalName = "svc-deploy@contoso.com", Kind = "ServiceAccount", IsPrivileged = true, UsesLegacyOrInteractiveAuth = true, ExcludedFromDisruption = false },
                new() { Id = "ceo-1", DisplayName = "Jane CEO", UserPrincipalName = "ceo@contoso.com", Kind = "Executive" }
            ],
            Assets =
            [
                new() { Id = "dc-1", Name = "SYD-DC01", Role = "DomainController", Criticality = "Normal", ExcludedFromIsolation = false }
            ]
        };

        var risky = DefenderPostureService.EvaluateAttackDisruption(riskySnap, ["ceo@contoso.com"]);
        Assert.False(risky.SafeToEnable);
        Assert.Equal("HighBlastRadius", risky.Status);
        Assert.Contains(risky.Findings, f => f.Code == "DR-DISR-001" && f.Severity == "Error");
        Assert.Contains(risky.Findings, f => f.Code == "DR-DISR-002");
        Assert.Contains(risky.Findings, f => f.Code == "DR-DISR-003");
        Assert.Equal(4, risky.RollbackChecklist.Count);

        // Hardened tenant passes cleanly
        var safeSnap = new DisruptionPostureSnapshot
        {
            TenantId = "tenant-safe",
            AutomaticAttackDisruptionEnabled = true,
            Identities =
            [
                new() { Id = "bg-1", DisplayName = "Break Glass 1", Kind = "BreakGlass", ExcludedFromDisruption = true },
                new() { Id = "bg-2", DisplayName = "Break Glass 2", Kind = "BreakGlass", ExcludedFromDisruption = true }
            ],
            Assets =
            [
                new() { Id = "dc-1", Name = "SYD-DC01", Role = "DomainController", Criticality = "VeryHigh", ExcludedFromIsolation = true }
            ]
        };
        var safe = DefenderPostureService.EvaluateAttackDisruption(safeSnap);
        Assert.True(safe.SafeToEnable);
        Assert.Equal("Ready", safe.Status);
        Assert.Equal(100, safe.ReadinessScore);
    }

    [Fact]
    public async Task Cli_DefenderExclusionsExportAndDiff_ReturnsExit5OnDriftAndRespectsDryRun()
    {
        var tmp = Directory.CreateTempSubdirectory("drover-def-cli-").FullName;
        var prevOut = Console.Out;
        try
        {
            var snapFile = Path.Combine(tmp, "current.json");
            var exportDir = Path.Combine(tmp, "baseline");
            File.WriteAllText(snapFile, JsonSerializer.Serialize(new DefenderExclusionSnapshot
            {
                TenantId = "tenant-cli",
                Entries = [new() { Id = "ok-1", Source = "MDE-AV", Category = "Path", Value = @"C:\Vendor\Trusted\agent.exe", PolicyName = "App", Action = "Exclude", Owner = "secops", Ticket = "CHG-101" }]
            }));

            // Dry-run export creates no files
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                Assert.Equal(0, await Program.Main(["defender", "exclusions", "audit", "--input", snapFile, "--export", exportDir, "--dry-run", "--json"]));
                Assert.False(Directory.Exists(exportDir));
            }

            // Real export writes canonical YAML
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                Assert.Equal(0, await Program.Main(["defender", "exclusions", "audit", "--input", snapFile, "--export", exportDir, "--json"]));
                Assert.True(File.Exists(Path.Combine(exportDir, "mde-av.yaml")));
            }

            // Diff against identical baseline -> exit 0
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                Assert.Equal(0, await Program.Main(["defender", "exclusions", "audit", "--input", snapFile, "--diff", exportDir, "--json"]));
            }

            // Mutate current snapshot (add another clean exclusion) -> diff exits 5 (drift)
            var driftedFile = Path.Combine(tmp, "drifted.json");
            File.WriteAllText(driftedFile, JsonSerializer.Serialize(new DefenderExclusionSnapshot
            {
                TenantId = "tenant-cli",
                Entries =
                [
                    new() { Id = "ok-1", Source = "MDE-AV", Category = "Path", Value = @"C:\Vendor\Trusted\agent.exe", PolicyName = "App", Action = "Exclude", Owner = "secops", Ticket = "CHG-101" },
                    new() { Id = "ok-2", Source = "MDE-AV", Category = "Path", Value = @"C:\Vendor\Other\tool.exe", PolicyName = "App", Action = "Exclude", Owner = "secops", Ticket = "CHG-102" }
                ]
            }));

            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                Assert.Equal(5, await Program.Main(["defender", "exclusions", "audit", "--input", driftedFile, "--diff", exportDir, "--json"]));
            }
        }
        finally
        {
            Console.SetOut(prevOut);
            Directory.Delete(tmp, true);
        }
    }
}
