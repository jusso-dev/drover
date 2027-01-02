using System.Text.Json.Nodes;
using Drover.Cli;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class FinOpsAndDcrTests
{
    [Fact]
    public void FinOps_Sample_IdentifiesXdrUnIngest_DataLakeMove_E5Grant_AndCommitmentCliff()
    {
        var report = FinOpsService.BuildSampleReport(new FinOpsOptions
        {
            Region = "australiaeast",
            E5Users = 1000,
            CurrentCommitmentGbPerDay = 150
        });

        Assert.True(report.TotalPotentialMonthlySavings > 0);
        Assert.Contains(report.Tables, t => t.Table == "DeviceProcessEvents" && t.RecommendedAction == TableFinOpsAction.UnIngestToDefenderXdr && t.RulesToConvert.Contains("Suspicious PowerShell Download"));
        Assert.Contains(report.Tables, t => t.Table == "DeviceNetworkEvents" && t.RecommendedAction == TableFinOpsAction.UnIngestToDefenderXdr);
        Assert.Contains(report.Tables, t => t.Table == "AzureDiagnostics" && t.RecommendedAction == TableFinOpsAction.MoveToDataLake && !string.IsNullOrWhiteSpace(t.SuggestedPromotionKql));
        Assert.Contains(report.Tables, t => t.Table == "CommonSecurityLog" && t.RecommendedAction == TableFinOpsAction.ApplyDcrFilter);
        Assert.Contains(report.Tables, t => t.Table == "SecurityAlert" && t.RecommendedAction == TableFinOpsAction.FreeTable && t.CurrentMonthlyCost == 0);

        // E5 grant: 1000 users * 5 MB = ~4.88 GB/day applied against SigninLogs (8 GB/day)
        Assert.True(report.Commitment.E5GrantGbPerDay > 4.5);
        // Commitment cliff: dropping XDR & AzureDiagnostics drops hot billable well below 150 GB/day
        Assert.True(report.Commitment.CommitmentCliffRisk);
        Assert.Contains("Commitment tier cliff", report.Commitment.CliffWarning);
    }

    [Fact]
    public async Task FinOps_AnalyzeWorkspace_WorksWithInMemorySentinelClient()
    {
        var client = new InMemorySentinelClient();
        client.Tables.Add(new() { Name = "DeviceEvents", Plan = "Analytics" });
        client.Tables.Add(new() { Name = "Syslog", Plan = "Analytics" });
        client.AnalyticRules.Add(new() { Id = "r1", DisplayName = "MDE Tamper", Enabled = true, Query = "DeviceEvents | where ActionType == 'Tampering'" });
        client.QueryResponder = kql => kql.StartsWith("Usage", StringComparison.OrdinalIgnoreCase)
            ? new KqlQueryResult
            {
                Columns = ["DataType", "Mb", "Last"],
                Rows =
                [
                    new() { ["DataType"] = "DeviceEvents", ["Mb"] = "614400", ["Last"] = "2027-01-01T00:00:00Z" }, // 20 GB/day over 30d
                    new() { ["DataType"] = "Syslog", ["Mb"] = "307200", ["Last"] = "2027-01-01T00:00:00Z" }         // 10 GB/day over 30d
                ]
            }
            : new KqlQueryResult();

        var report = await FinOpsService.AnalyzeWorkspaceAsync(client, new FinOpsOptions { Days = 30, Region = "eastus" });
        Assert.Equal("ws-test", report.WorkspaceName);
        Assert.Contains(report.Tables, t => t.Table == "DeviceEvents" && t.RecommendedAction == TableFinOpsAction.UnIngestToDefenderXdr);
        Assert.Contains(report.Tables, t => t.Table == "Syslog" && t.RecommendedAction == TableFinOpsAction.MoveToDataLake);
        Assert.True(report.TotalPotentialAnnualSavings > 10000);
    }

    [Fact]
    public void DcrSimulator_ValidatesRestrictedKql_ExecutesFilterAndProject_AndFlagsDroppedRuleColumns()
    {
        // 1. Disallowed ingestion-time operators (summarize / join) & functions (_GetWatchlist)
        var badIssues = DcrSimulatorService.ValidateDcrKql("bad", "source | join (Other) on Id | summarize count() | where _GetWatchlist('x') != ''");
        Assert.Contains(badIssues, i => i.Code == "DR-DCR-003" && i.Message.Contains("join"));
        Assert.Contains(badIssues, i => i.Code == "DR-DCR-003" && i.Message.Contains("summarize"));
        Assert.Contains(badIssues, i => i.Code == "DR-DCR-004" && i.Message.Contains("_GetWatchlist"));

        // 2. Valid DCR transform filtering Allow events and dropping UnusedBlob
        var dcr = JsonNode.Parse("""
        {
          "properties": {
            "dataFlows": [
              {
                "outputStream": "Microsoft-CommonSecurityLog",
                "transformKql": "source | where DeviceAction != 'Allow' | extend NormalizedVendor = tolower(DeviceVendor) | project-away RawPadding"
              }
            ]
          }
        }
        """)!.AsObject();

        var samples = new List<JsonObject>
        {
            JsonNode.Parse("""{"TimeGenerated":"2027-01-01T00:00:00Z","DeviceVendor":"PaloAlto","DeviceAction":"Allow","SourceIP":"10.0.0.1","RawPadding":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}""")!.AsObject(),
            JsonNode.Parse("""{"TimeGenerated":"2027-01-01T00:01:00Z","DeviceVendor":"PaloAlto","DeviceAction":"Deny","SourceIP":"198.51.100.5","RawPadding":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}""")!.AsObject()
        };

        var sim = DcrSimulatorService.SimulateDcrDocument("fw-dcr.json", dcr, samples, pricePerGb: 5.0, assumedGbPerDay: 100);
        Assert.True(sim.IsValid);
        var flow = Assert.Single(sim.Flows);
        Assert.Equal(2, flow.InputRows);
        Assert.Equal(1, flow.OutputRows);
        Assert.Equal(50.0, flow.RowReductionPercent);
        Assert.True(flow.ByteReductionPercent > 55.0);
        Assert.True(flow.ProjectedMonthlySavings > 8000);
        Assert.Contains("RawPadding", flow.DroppedColumns);
        Assert.Equal("paloalto", flow.SampleOutputRows[0]["NormalizedVendor"]!.GetValue<string>());

        // 3. Dropped column breaks an enabled Sentinel rule -> DR-DCR-010 Error!
        var bundle = new DroverBundle
        {
            AnalyticRules =
            [
                new() { Id = "r1", DisplayName = "Check RawPadding", Enabled = true, Query = "CommonSecurityLog | where RawPadding has 'secret'" }
            ]
        };
        var brokenSim = DcrSimulatorService.SimulateDcrDocument("fw-dcr.json", dcr, samples, bundle: bundle);
        Assert.False(brokenSim.IsValid);
        Assert.Contains(brokenSim.Flows[0].Issues, i => i.Code == "DR-DCR-010" && i.Message.Contains("RawPadding"));
    }

    [Fact]
    public async Task Cli_FinOpsSampleAndDcrSimulate_EmitValidJsonAndExitCodes()
    {
        var tmp = Directory.CreateTempSubdirectory("drover-finops-cli-").FullName;
        var prevOut = Console.Out;
        try
        {
            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                var rc = await Program.Main(["finops", "analyze", "--sample", "--commitment-gb", "100", "--json"]);
                Assert.Equal(0, rc);
                var doc = JsonNode.Parse(sw.ToString())!.AsObject();
                Assert.Equal("sample-workspace", doc["workspaceName"]!.GetValue<string>());
                Assert.True(doc["commitment"]!["commitmentCliffRisk"]!.GetValue<bool>());
            }

            var dcrFile = Path.Combine(tmp, "dcr.json");
            var sampleFile = Path.Combine(tmp, "events.jsonl");
            File.WriteAllText(dcrFile, """{"properties":{"dataFlows":[{"outputStream":"Microsoft-Syslog","transformKql":"source | where SeverityLevel != 'debug' | project TimeGenerated, Facility, SeverityLevel"}]}}""");
            File.WriteAllText(sampleFile, "{\"TimeGenerated\":\"2027-01-01T00:00:00Z\",\"Facility\":\"auth\",\"SeverityLevel\":\"debug\",\"Noise\":\"xxx\"}\n{\"TimeGenerated\":\"2027-01-01T00:00:01Z\",\"Facility\":\"auth\",\"SeverityLevel\":\"err\",\"Noise\":\"yyy\"}\n");

            using (var sw = new StringWriter())
            {
                Console.SetOut(sw);
                var rc = await Program.Main(["dcr", "simulate", "--dcr", dcrFile, "--sample", sampleFile, "--gb-per-day", "20", "--json"]);
                Assert.Equal(0, rc);
                var doc = JsonNode.Parse(sw.ToString())!.AsObject();
                Assert.True(doc["isValid"]!.GetValue<bool>());
                Assert.Equal(1, doc["flows"]![0]!["outputRows"]!.GetValue<int>());
            }
        }
        finally
        {
            Console.SetOut(prevOut);
            Directory.Delete(tmp, true);
        }
    }
}
