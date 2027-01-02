using System.Text.Json.Nodes;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class CutoverTests
{
    [Fact]
    public async Task Preflight_DetectsConnectorCollisions_Duplicates_OfficeActivity_AzureDiagnostics_AndUpnPlaybooks()
    {
        var sentinel = new InMemorySentinelClient();
        var defender = new InMemoryDefenderClient();

        // Active MS incident creation rule + XDR-only rule + Mixed rule + OfficeActivity/AzureDiagnostics rules
        sentinel.AnalyticRules.Add(new() { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Create MDE Incidents", Kind = "MicrosoftSecurityIncidentCreation", Enabled = true });
        sentinel.AnalyticRules.Add(new() { Id = "22222222-2222-2222-2222-222222222222", DisplayName = "Suspicious PowerShell", Kind = "Scheduled", Enabled = true, QueryFrequency = "PT1H", QueryPeriod = "PT2H", SuppressionEnabled = true, Query = "DeviceProcessEvents | where FileName =~ 'powershell.exe'" });
        sentinel.AnalyticRules.Add(new() { Id = "33333333-3333-3333-3333-333333333333", DisplayName = "Cross Source Phish", Kind = "Scheduled", Enabled = true, Query = "EmailEvents | join (SigninLogs) on $left.RecipientEmailAddress == $right.UserPrincipalName" });
        sentinel.AnalyticRules.Add(new() { Id = "44444444-4444-4444-4444-444444444444", DisplayName = "Office Audit Watch", Kind = "Scheduled", Enabled = true, Query = "OfficeActivity | where Operation == 'Add-MailboxPermission'" });
        sentinel.AnalyticRules.Add(new() { Id = "55555555-5555-5555-5555-555555555555", DisplayName = "Legacy Gateway Audit", Kind = "Scheduled", Enabled = true, Query = "AzureDiagnostics | where Category == 'ApplicationGatewayFirewallLog'" });

        // Live Defender XDR detection with matching name -> duplicate warning
        defender.Detections.Add(Drover.Core.Loaders.DefenderDetectionLoader.FromLiveGraphObject(JsonNode.Parse("""
        {"id":"def-1","displayName":"Suspicious PowerShell","status":"enabled","queryCondition":{"queryText":"DeviceProcessEvents | where FileName =~ 'powershell.exe'"}}
        """)!.AsObject()));

        // Active Defender connector
        sentinel.RawResources[RawResourceKinds.DataConnectors] = new(StringComparer.OrdinalIgnoreCase)
        {
            ["mde"] = new JsonObject { ["name"] = "mde", ["kind"] = "MicrosoftThreatProtection" }
        };

        // Automation rule + Playbook with brittle AccountName vs UPN expression
        var pbId = "/subscriptions/sub-test/resourceGroups/rg-test/providers/Microsoft.Logic/workflows/pb-upn";
        sentinel.AutomationRules.Add(new()
        {
            Id = "auto-1",
            DisplayName = "Triage PowerShell",
            TriggersOn = "Incidents",
            Conditions = [new() { PropertyName = "IncidentTitle", Operator = "Contains", PropertyValues = ["Suspicious PowerShell"] }],
            Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = pbId }]
        });
        sentinel.ArmResources[pbId] = JsonNode.Parse("""
        {
          "properties": {
            "state": "Enabled",
            "definition": {
              "triggers": {
                "Incident_dans_Microsoft_Sentinel": {
                  "inputs": { "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } }, "path": "/incident-creation" }
                }
              },
              "actions": {
                "CheckUser": {
                  "expression": "@equals(triggerBody()?['AccountName'], variables('UserPrincipalName'))",
                  "note": "@triggerBody()?['IncidentDescription']"
                }
              }
            }
          }
        }
        """)!.AsObject();

        var report = await CutoverService.RunPreflightAsync(sentinel, defender);

        Assert.False(report.ReadyForCutover);
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-001"); // connector + MS incident creation collision
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-003"); // duplicate in Defender
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-005"); // OfficeActivity parity
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-006"); // AzureDiagnostics
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-010"); // UPN mismatch in playbook
        Assert.Contains(report.Findings, f => f.Code == "DR-CUT-011"); // IncidentDescription read
        Assert.Contains(report.Candidates, c => c.DisplayName == "Suspicious PowerShell" && c.Classification == XdrRuleClassification.XdrOnly && c.DuplicateInDefender);
        Assert.Contains(report.Candidates, c => c.DisplayName == "Cross Source Phish" && c.Classification == XdrRuleClassification.Mixed);
        Assert.Single(report.OfficeActivityConsumers);
        Assert.Single(report.AzureDiagnosticsConsumers);
    }

    [Fact]
    public async Task Refactor_RewritesAutomationConditions_FixesPlaybookTriggerAndUpn_AndScaffoldsDisabledDetections()
    {
        var sentinel = new InMemorySentinelClient();
        sentinel.AnalyticRules.Add(new()
        {
            Id = "22222222-2222-2222-2222-222222222222",
            DisplayName = "Suspicious PowerShell",
            Kind = "Scheduled",
            Enabled = true,
            Severity = "High",
            QueryFrequency = "PT1H",
            QueryPeriod = "PT1H",
            Tactics = ["Execution"],
            Query = "DeviceProcessEvents | where FileName =~ 'powershell.exe'"
        });
        sentinel.AnalyticRules.Add(new() { Id = "f1", DisplayName = "Advanced Multistage Attack Detection", Kind = "Fusion", Enabled = true });

        var pbId = "/subscriptions/sub-test/resourceGroups/rg-test/providers/Microsoft.Logic/workflows/pb-localised";
        sentinel.AutomationRules.Add(new()
        {
            Id = "auto-1",
            DisplayName = "Auto Triage",
            TriggersOn = "Incidents",
            Conditions =
            [
                new() { PropertyName = "IncidentTitle", Operator = "Equals", PropertyValues = ["Suspicious PowerShell"] },
                new() { PropertyName = "IncidentDescription", Operator = "Contains", PropertyValues = ["alert"] },
                new() { PropertyName = "IncidentUpdatedBySource", Operator = "Equals", PropertyValues = ["Microsoft 365 Defender"] }
            ],
            Actions = [new() { ActionType = "RunPlaybook", LogicAppResourceId = pbId }]
        });
        sentinel.ArmResources[pbId] = JsonNode.Parse("""
        {
          "properties": {
            "state": "Enabled",
            "definition": {
              "triggers": {
                "Incident_dans_Microsoft_Sentinel": {
                  "inputs": { "host": { "connection": { "name": "@parameters('$connections')['azuresentinel']['connectionId']" } }, "path": "/incident-creation" }
                }
              },
              "actions": {
                "CheckUser": {
                  "expression": "@equals(triggerBody()?['AccountName'], variables('UserPrincipalName'))"
                }
              }
            }
          }
        }
        """)!.AsObject();

        var plan = await CutoverService.BuildRefactorPlanAsync(sentinel);

        // Fusion rule marked for retirement
        Assert.Single(plan.RulesToRetire);
        Assert.Equal("Fusion", plan.RulesToRetire[0].Kind);

        // Automation rule rewritten: IncidentTitle -> IncidentRelatedAnalyticRuleIds, Description removed, UpdatedBySource -> Other
        Assert.Single(plan.AutomationRewrites);
        var rwAuto = plan.AutomationRewrites[0].RefactoredRule;
        Assert.Contains(rwAuto.Conditions, c => c.PropertyName == "IncidentRelatedAnalyticRuleIds" && c.PropertyValues.Any(v => v.Contains("22222222-2222-2222-2222-222222222222")));
        Assert.DoesNotContain(rwAuto.Conditions, c => c.PropertyName == "IncidentDescription");
        Assert.Contains(rwAuto.Conditions, c => c.PropertyName == "IncidentUpdatedBySource" && c.PropertyValues.Contains("Other"));

        // Playbook rewritten: trigger renamed + UPN prefix-safe split applied
        Assert.Single(plan.PlaybookRewrites);
        var rwPb = plan.PlaybookRewrites[0].RefactoredDefinition;
        var triggers = rwPb["properties"]!["definition"]!["triggers"]!.AsObject();
        Assert.True(triggers.ContainsKey(DoctorService.IncidentTriggerName));
        Assert.False(triggers.ContainsKey("Incident_dans_Microsoft_Sentinel"));
        Assert.Contains("toLower(split(", rwPb.ToJsonString());

        // Disabled Defender Custom Detection scaffold generated in Graph v1.0 schema (round-trips through DefenderDetectionLoader!)
        Assert.Single(plan.CustomDetectionScaffolds);
        var scaffoldPayload = plan.CustomDetectionScaffolds[0].GraphDetectionPayload;
        Assert.Equal("disabled", scaffoldPayload["status"]!.GetValue<string>());
        Assert.Equal("PT1H", scaffoldPayload["schedule"]!["frequency"]!.GetValue<string>());
        var roundTripped = Drover.Core.Loaders.DefenderDetectionLoader.FromLiveGraphObject(scaffoldPayload);
        Assert.False(roundTripped.IsEnabled);
        Assert.Equal("PT1H", roundTripped.Frequency);

        // Writing files (dry-run vs live write to temp dir)
        var tmp = Directory.CreateTempSubdirectory("drover-cutover-").FullName;
        try
        {
            Assert.Equal(0, Program.OutputCutoverRefactor(plan, tmp, dryRun: true, json: true));
            Assert.Empty(Directory.GetFiles(tmp));

            Assert.Equal(0, Program.OutputCutoverRefactor(plan, tmp, dryRun: false, json: true));
            Assert.True(File.Exists(Path.Combine(tmp, "cutover-summary.md")));
            Assert.True(File.Exists(Path.Combine(tmp, "cutover-plan.json")));
            Assert.NotEmpty(Directory.GetFiles(Path.Combine(tmp, "automation-rules"), "*.yaml"));
            Assert.NotEmpty(Directory.GetFiles(Path.Combine(tmp, "playbooks"), "*.json"));
            Assert.NotEmpty(Directory.GetFiles(Path.Combine(tmp, "defender-detections"), "*.defender.json"));
        }
        finally { Directory.Delete(tmp, true); }
    }
}
