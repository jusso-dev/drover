using System.Net;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class KustoValidationTests
{
    private static WorkspaceSchemaCache SampleSchema() => new()
    {
        WorkspaceName = "test-ws",
        Tables =
        [
            new TableSchemaDefinition
            {
                Name = "SecurityEvent",
                Columns =
                [
                    new ColumnSchemaDefinition { Name = "TimeGenerated", Type = "datetime" },
                    new ColumnSchemaDefinition { Name = "EventID", Type = "int" },
                    new ColumnSchemaDefinition { Name = "Computer", Type = "string" },
                    new ColumnSchemaDefinition { Name = "Account", Type = "string" },
                    new ColumnSchemaDefinition { Name = "CommandLine", Type = "string" }
                ]
            }
        ]
    };

    [Fact]
    public void SemanticValidationCatchesColumnTypoTypeMismatchAndMissingEntityMappingColumn()
    {
        var validator = new ContentValidator { SchemaCache = SampleSchema() };

        // Column typo ("EventIdTypo")
        var typoRule = new AnalyticRuleDefinition
        {
            DisplayName = "Column Typo Rule",
            Query = "SecurityEvent | where EventIdTypo == 4625"
        };
        var typoReport = validator.ValidateAnalyticRule(typoRule);
        Assert.False(typoReport.IsValid);
        Assert.Contains(typoReport.Issues, i => i.Code == "DR-KQL-006" && i.Message.Contains("EventIdTypo"));

        // Type mismatch (int compared to string without conversion)
        var typeRule = new AnalyticRuleDefinition
        {
            DisplayName = "Type Mismatch Rule",
            Query = "SecurityEvent | where EventID == 'not-an-int'"
        };
        var typeReport = validator.ValidateAnalyticRule(typeRule);
        Assert.False(typeReport.IsValid);
        Assert.Contains(typeReport.Issues, i => i.Code == "DR-KQL-006");

        // Missing entityMapping output column after project
        var missingEntityRule = new AnalyticRuleDefinition
        {
            DisplayName = "Missing Entity Column",
            Query = "SecurityEvent | where EventID == 4625 | project TimeGenerated, Computer",
            EntityMappings =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "Account" }]
                }
            ]
        };
        var entityReport = validator.ValidateAnalyticRule(missingEntityRule);
        Assert.False(entityReport.IsValid);
        Assert.Contains(entityReport.Issues, i => i.Code == "DR-KQL-007" && i.Message.Contains("Account"));

        // Valid query with matching projected entity column passes cleanly!
        var validRule = new AnalyticRuleDefinition
        {
            DisplayName = "Valid Rule",
            Query = "SecurityEvent | where EventID == 4625 | project TimeGenerated, Computer, Account",
            Tactics = ["CredentialAccess"],
            Techniques = ["T1110"],
            EntityMappings =
            [
                new EntityMappingDefinition
                {
                    EntityType = "Account",
                    FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "Account" }]
                }
            ]
        };
        var validReport = validator.ValidateAnalyticRule(validRule);
        Assert.True(validReport.IsValid, string.Join("; ", validReport.Issues.Select(i => i.Message)));
    }

    [Fact]
    public void Re2ValidatorRejectsPcreLookaroundsAndBackreferences()
    {
        var validator = new ContentValidator();

        var lookaheadRule = new AnalyticRuleDefinition
        {
            DisplayName = "PCRE Lookahead",
            Query = "SecurityEvent | where CommandLine matches regex @'powershell(?=.*-enc)'"
        };
        var r1 = validator.ValidateAnalyticRule(lookaheadRule);
        Assert.False(r1.IsValid);
        Assert.Contains(r1.Issues, i => i.Code == "DR-KQL-008" && i.Message.Contains("lookaround"));

        var backrefRule = new AnalyticRuleDefinition
        {
            DisplayName = "PCRE Backref",
            Query = @"SecurityEvent | where CommandLine matches regex @'(admin)\1'"
        };
        var r2 = validator.ValidateAnalyticRule(backrefRule);
        Assert.False(r2.IsValid);
        Assert.Contains(r2.Issues, i => i.Code == "DR-KQL-008" && i.Message.Contains("backreference"));

        // Standard RE2 regex passes!
        var re2Rule = new AnalyticRuleDefinition
        {
            DisplayName = "Valid RE2",
            Query = "SecurityEvent | where CommandLine matches regex @'(?i)powershell.*-enc(odedcommand)?'"
        };
        var r3 = validator.ValidateAnalyticRule(re2Rule);
        Assert.True(r3.IsValid);
    }

    [Fact]
    public void MitreMatrixFlagsUnsupportedTechniquesAndTacticMismatches()
    {
        var validator = new ContentValidator();

        var unsupported = new AnalyticRuleDefinition
        {
            DisplayName = "Unsupported Technique",
            Query = "SecurityEvent | take 1",
            Tactics = ["Execution"],
            Techniques = ["T1699"]
        };
        var r1 = validator.ValidateAnalyticRule(unsupported);
        Assert.Contains(r1.Issues, i => i.Code == "DR-AR-019" && i.Message.Contains("T1699"));

        var mismatch = new AnalyticRuleDefinition
        {
            DisplayName = "Mismatched Tactic",
            Query = "SecurityEvent | take 1",
            Tactics = ["Impact"], // T1110 belongs to CredentialAccess, not Impact
            Techniques = ["T1110"]
        };
        var r2 = validator.ValidateAnalyticRule(mismatch);
        Assert.Contains(r2.Issues, i => i.Code == "DR-AR-019" && i.Message.Contains("T1110"));
    }

    [Fact]
    public async Task LiveTestQueryDryRunSurfacesLogAnalyticsErrors()
    {
        var handler = new StubHandler((req, body) =>
        {
            Assert.Contains("/v1/workspaces/ws-guid-1/query", req.RequestUri!.AbsolutePath);
            Assert.Contains("| take 1", body);
            if (body!.Contains("BadTable"))
            {
                return new HttpResponseMessage(HttpStatusCode.BadRequest)
                {
                    Content = new StringContent("""{"error":{"code":"BadArgumentError","innererror":{"message":"Failed to resolve table 'BadTable'"}}}""", Encoding.UTF8, "application/json")
                };
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"tables":[{"name":"PrimaryResult","rows":[[]]}]}""", Encoding.UTF8, "application/json")
            };
        });

        using var http = new HttpClient(handler);
        var target = new SentinelWorkspaceTarget
        {
            SubscriptionId = "sub",
            ResourceGroupName = "rg",
            WorkspaceName = "ws",
            WorkspaceId = "ws-guid-1"
        };
        using var client = new SentinelRestClient(target, new StaticAccessTokenProvider("tok"), http, new SentinelClientOptions { ArmWriteRequestsPerMinute = 0 });

        var bundle = new DroverBundle
        {
            AnalyticRules =
            [
                new AnalyticRuleDefinition { DisplayName = "Good Rule", Query = "SecurityEvent | where EventID == 4625" },
                new AnalyticRuleDefinition { DisplayName = "Bad Table Rule", Query = "BadTable | where x == 1" }
            ]
        };

        var report = await new ContentValidator().ValidateBundleAsync(bundle, client, testQueries: true);
        Assert.False(report.IsValid);
        Assert.Contains(report.Issues, i => i.Code == "DR-KQL-009" && i.ResourceName == "Bad Table Rule" && i.Message.Contains("BadTable"));
        Assert.DoesNotContain(report.Issues, i => i.Code == "DR-KQL-009" && i.ResourceName == "Good Rule");
    }

    private sealed class StubHandler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
