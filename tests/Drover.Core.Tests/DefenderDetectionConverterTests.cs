using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Converters.Defender;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Xunit;

namespace Drover.Core.Tests;

/// <summary>
/// Sentinel analytics rule &lt;-&gt; Defender XDR custom detection conversion, the platform advisor, and the Graph v1.0
/// security/rules/detectionRules contract (paging, payload shape, dry-run makes no writes).
/// </summary>
public sealed class DefenderDetectionConverterTests
{
    private static string Repo([System.Runtime.CompilerServices.CallerFilePath] string here = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", ".."));
    private static string Example(string name) => Path.Combine(Repo(), "examples", "defender-detections", name);

    private static AnalyticRuleDefinition Rule(string query, Action<AnalyticRuleDefinition>? edit = null)
    {
        var r = new AnalyticRuleDefinition
        {
            Id = "6f0e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b", DisplayName = "Test rule", Description = "desc", Severity = "Medium", Kind = "Scheduled",
            Query = query, QueryFrequency = "PT1H", QueryPeriod = "PT1H", TriggerOperator = "GreaterThan", TriggerThreshold = 0,
            EventGroupingAggregationKind = "AlertPerResult",
        };
        edit?.Invoke(r);
        return r;
    }

    private static void HasCode(IEnumerable<ConversionWarning> w, string code) => Assert.Contains(w, x => x.Code == code);
    private static void NoCode(IEnumerable<ConversionWarning> w, string code) => Assert.DoesNotContain(w, x => x.Code == code);

    private const string MdeQuery = "DeviceProcessEvents\n| where FileName =~ 'powershell.exe'\n| project TimeGenerated, DeviceId, DeviceName, ReportId, AccountSid, AccountName, SHA256";

    // ---------------------------------------------------------------- round trip

    [Fact]
    public void RoundTrip_SentinelToDefenderToSentinel_PreservesCoreFields()
    {
        var src = ContentLoaders.LoadAnalyticRules(Example("mde-lsass-access.yaml")).Single();
        var d = DefenderDetectionConverter.ToDefender(src);
        Assert.NotNull(d.Rule);
        var g = d.Rule!.ToGraphJson();

        Assert.Equal(src.ResolveRuleId(), g["id"]!.GetValue<string>());
        Assert.Equal("high", g["detectionAction"]!["alertTemplate"]!["severity"]!.GetValue<string>());
        Assert.Equal("PT1H", g["schedule"]!["frequency"]!.GetValue<string>());
        Assert.Contains("Timestamp", d.Rule.QueryText);
        Assert.DoesNotContain("TimeGenerated", d.Rule.QueryText);
        HasCode(d.Warnings, "DR-CONV-007");
        HasCode(d.Warnings, "DR-CONV-006"); // query filters on time
        Assert.Equal("LSASS access on {{DeviceName}} by {{InitiatingProcessFileName}}", d.Rule.AlertTemplate.Title);
        var tac = Assert.Single(d.Rule.AlertTemplate.Tactics);
        Assert.Equal("CredentialAccess", tac.Tactic);
        var tech = Assert.Single(tac.Techniques);
        Assert.Equal("T1003", tech.Technique);
        Assert.Equal(["T1003.001"], tech.SubTechniques);
        Assert.Equal("DeviceName", d.Rule.AlertTemplate.EntityMappings["hosts"][0]["nameColumn"]);
        Assert.Equal("InitiatingProcessAccountSid", d.Rule.AlertTemplate.EntityMappings["accounts"][0]["sidColumn"]);
        Assert.Equal("InitiatingProcessSHA256", d.Rule.AlertTemplate.EntityMappings["files"][0]["sha256Column"]);
        Assert.Equal("InitiatingProcessFileName", d.Rule.AlertTemplate.CustomDetails["Initiator"]);

        // Round-trip through the file form (what `drover convert detection` writes).
        var file = d.ToFileJson();
        Assert.NotNull(file["@drover.warnings"]);
        var back = DefenderDetectionRule.FromGraphJson(file);
        var s = DefenderDetectionConverter.ToSentinel(back, DetectionSidecar.FromJson(file["@drover.sidecar"]));

        Assert.Equal(src.ResolveRuleId(), s.Rule.Id);
        Assert.Equal(src.DisplayName, s.Rule.DisplayName);
        Assert.Equal(src.Description, s.Rule.Description);
        Assert.Equal(src.Severity, s.Rule.Severity);
        Assert.Equal(src.Enabled, s.Rule.Enabled);
        Assert.Equal(src.Query, s.Rule.Query); // restored from sidecar (unchanged in Defender)
        Assert.Equal(src.QueryFrequency, s.Rule.QueryFrequency);
        Assert.Equal(src.QueryPeriod, s.Rule.QueryPeriod);
        Assert.Equal(src.Tactics, s.Rule.Tactics);
        Assert.Equal(src.EntityMappings.Count, s.Rule.EntityMappings.Count); // FileHash.Algorithm restored by sidecar
        Assert.Equal(src.CustomDetails, s.Rule.CustomDetails);
        Assert.Equal(src.AlertDetailsOverride!.AlertDisplayNameFormat, s.Rule.AlertDetailsOverride!.AlertDisplayNameFormat);
        Assert.Equal(src.EventGroupingAggregationKind, s.Rule.EventGroupingAggregationKind);
        HasCode(s.Warnings, "DR-CONV-090");
        NoCode(s.Warnings, "DR-CONV-091");
    }

    [Fact]
    public void RoundTrip_WithoutSidecar_ConvertsDefenderValuesBack()
    {
        var src = Rule(MdeQuery, r =>
        {
            r.Severity = "Low"; r.Tactics = ["Execution"]; r.Techniques = ["T1059"]; r.SubTechniques = ["T1059.001"];
            r.EntityMappings = [new() { EntityType = "Host", FieldMappings = [new() { Identifier = "HostName", ColumnName = "DeviceName" }] },
                                new() { EntityType = "Account", FieldMappings = [new() { Identifier = "Sid", ColumnName = "AccountSid" }, new() { Identifier = "Name", ColumnName = "AccountName" }] }];
            r.CustomDetails = new() { ["Hash"] = "SHA256" };
        });
        var d = DefenderDetectionConverter.ToDefender(src, new() { IncludeSidecar = false });
        Assert.Null(d.Sidecar);
        var s = DefenderDetectionConverter.ToSentinel(DefenderDetectionRule.FromGraphJson(d.Rule!.ToGraphJson()));

        Assert.Equal(src.Id, s.Rule.Id);
        Assert.Equal("Low", s.Rule.Severity);
        Assert.Equal(src.Query, s.Rule.Query); // TimeGenerated -> Timestamp -> TimeGenerated
        Assert.Equal(["Execution"], s.Rule.Tactics);
        Assert.Equal(["T1059"], s.Rule.Techniques);
        Assert.Equal(["T1059.001"], s.Rule.SubTechniques);
        Assert.Equal("HostName", s.Rule.EntityMappings.Single(e => e.EntityType == "Host").FieldMappings.Single().Identifier);
        Assert.Equal(2, s.Rule.EntityMappings.Single(e => e.EntityType == "Account").FieldMappings.Count);
        Assert.Equal("SHA256", s.Rule.CustomDetails["Hash"]);
        Assert.Equal("PT1H", s.Rule.QueryFrequency);
        Assert.Equal("PT4H", s.Rule.QueryPeriod); // fixed Defender lookback for hourly
        HasCode(s.Warnings, "DR-CONV-073"); // Defender table must be streamed
        Assert.Equal(s.Warnings.Count, s.Rule.Warnings.Count);
    }

    [Fact]
    public void Sidecar_NotAppliedToAreaEditedInDefender()
    {
        var src = Rule(MdeQuery, r => { r.SuppressionEnabled = true; r.SuppressionDuration = "PT2H"; });
        var d = DefenderDetectionConverter.ToDefender(src);
        var file = d.ToFileJson();
        file["queryCondition"]!["queryText"] = "DeviceProcessEvents | where FileName =~ 'pwsh.exe' | project Timestamp, DeviceId, ReportId";
        var s = DefenderDetectionConverter.ToSentinel(DefenderDetectionRule.FromGraphJson(file), DetectionSidecar.FromJson(file["@drover.sidecar"]));
        Assert.Contains("pwsh.exe", s.Rule.Query);
        Assert.Contains("TimeGenerated", s.Rule.Query);
        Assert.True(s.Rule.SuppressionEnabled); // Sentinel-only setting still restored
        Assert.Equal("PT2H", s.Rule.SuppressionDuration);
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-091" && w.Message.Contains("query"));
    }

    [Fact]
    public void DefenderSample_ToSentinel_WarnsOnActionsScopeAndRecommendedActions()
    {
        var (sentinel, defender) = DefenderDetectionService.LoadFile(Example("office-encoded-powershell.json"));
        Assert.Empty(sentinel);
        var (rule, sidecar) = Assert.Single(defender);
        Assert.Null(sidecar);
        var s = DefenderDetectionConverter.ToSentinel(rule);
        HasCode(s.Warnings, "DR-CONV-070"); // isolateDevices
        HasCode(s.Warnings, "DR-CONV-071"); // device groups
        HasCode(s.Warnings, "DR-CONV-072"); // recommendedActions
        HasCode(s.Warnings, "DR-CONV-022"); // sha256 -> FileHash
        Assert.Equal("High", s.Rule.Severity);
        Assert.Equal("Encoded PowerShell on {{DeviceName}}", s.Rule.AlertDetailsOverride!.AlertDisplayNameFormat);
        Assert.Contains("TimeGenerated", s.Rule.Query);
        Assert.Equal("office-encoded-powershell", s.Rule.Metadata["defenderDetectionId"]);
        Assert.True(Guid.TryParse(s.Rule.Id, out _));
        Assert.Contains(s.Rule.EntityMappings, e => e.EntityType == "FileHash" && e.FieldMappings[0].ColumnName == "SHA256");
        Assert.Contains(s.Rule.EntityMappings, e => e.EntityType == "File" && e.FieldMappings[0].ColumnName == "FileName");
        Assert.Equal(["T1059.001"], s.Rule.SubTechniques);
    }

    // ---------------------------------------------------------------- lossy cases, Sentinel -> Defender

    [Fact]
    public void NonScheduledKind_IsNotConvertible()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("", r => r.Kind = "Fusion"));
        Assert.Null(d.Rule);
        Assert.True(d.HasErrors);
        HasCode(d.Warnings, "DR-CONV-001");
    }

    [Theory]
    [InlineData("PT30M", "PT1H")]
    [InlineData("PT2H", "PT3H")]
    [InlineData("PT6H", "PT12H")]
    [InlineData("P2D", "P1D")]
    public void Frequency_OnDefenderData_SnapsToSupportedValues(string freq, string expected)
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => { r.QueryFrequency = freq; r.QueryPeriod = freq; }));
        Assert.Equal(expected, d.Rule!.Frequency);
        HasCode(d.Warnings, "DR-CONV-002");
    }

    [Fact]
    public void Lookback_LongerThanFixedDefenderLookback_Warns()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => { r.QueryFrequency = "PT1H"; r.QueryPeriod = "P1D"; }));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-003" && w.Severity == ConversionSeverity.Warning);
    }

    [Fact]
    public void SentinelOnlyData_UsesCustomFrequency_AndWarnsAboutLookback()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("SigninLogs | where ResultType == 0 | project TimeGenerated, UserPrincipalName", r => { r.QueryFrequency = "PT15M"; r.QueryPeriod = "P3D"; }));
        Assert.Equal("PT15M", d.Rule!.Frequency);
        NoCode(d.Warnings, "DR-CONV-002");
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-003" && w.Message.Contains("48 hours"));
        Assert.Contains("TimeGenerated", d.Rule.QueryText); // Sentinel tables keep TimeGenerated
        NoCode(d.Warnings, "DR-CONV-007");
        HasCode(d.Warnings, "DR-CONV-014"); // SentinelScope_CF
    }

    [Fact]
    public void Nrt_EligibleDefenderTable_BecomesContinuous_AndStripsComments()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("// find encoded\nDeviceProcessEvents\n| where ProcessCommandLine has '-enc' // inline\n| project Timestamp, DeviceId, ReportId", r => r.Kind = "NRT"));
        Assert.Equal(DefenderDetectionCatalog.NrtFrequency, d.Rule!.Frequency);
        Assert.True(d.Rule.IsNrt);
        Assert.DoesNotContain("//", d.Rule.QueryText);
        Assert.Contains("'-enc'", d.Rule.QueryText);
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-004" && w.Severity == ConversionSeverity.Info);
    }

    [Fact]
    public void Nrt_Ineligible_FallsBackToHourly()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("DeviceProcessEvents | join kind=inner (DeviceNetworkEvents) on DeviceId | project Timestamp, DeviceId, ReportId", r => r.Kind = "NRT"));
        Assert.Equal("PT1H", d.Rule!.Frequency);
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-004" && w.Message.Contains("join"));
    }

    [Fact]
    public void Nrt_OnSentinelTable_WarnsAboutConflictingDocs()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("SigninLogs | where ResultType != 0", r => r.Kind = "NRT"));
        Assert.True(d.Rule!.IsNrt);
        var w = Assert.Single(d.Warnings, x => x.Code == "DR-CONV-005");
        Assert.Contains(DefenderDetectionCatalog.DocKnownIssues, w.Message);
        Assert.Contains(DefenderDetectionCatalog.DocCustomDetections, w.Message);
    }

    [Fact]
    public void RequiredColumns_MissingAfterProjectOrSummarize_Warn()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("DeviceProcessEvents | summarize n = count() by AccountName"));
        HasCode(d.Warnings, "DR-CONV-010"); // no Timestamp
        HasCode(d.Warnings, "DR-CONV-011"); // MDE: DeviceId
        HasCode(d.Warnings, "DR-CONV-012"); // ReportId
        HasCode(d.Warnings, "DR-CONV-015"); // no impacted asset column

        var ok = DefenderDetectionConverter.ToDefender(Rule("DeviceEvents | summarize (Timestamp, ReportId)=arg_max(Timestamp, ReportId), count() by DeviceId"));
        NoCode(ok.Warnings, "DR-CONV-010"); NoCode(ok.Warnings, "DR-CONV-011"); NoCode(ok.Warnings, "DR-CONV-012"); NoCode(ok.Warnings, "DR-CONV-015");

        var unshaped = DefenderDetectionConverter.ToDefender(Rule("DeviceEvents | where ActionType == 'x'"));
        NoCode(unshaped.Warnings, "DR-CONV-010"); NoCode(unshaped.Warnings, "DR-CONV-011");

        var away = DefenderDetectionConverter.ToDefender(Rule("DeviceEvents | project-away ReportId"));
        HasCode(away.Warnings, "DR-CONV-012");
        NoCode(away.Warnings, "DR-CONV-011");

        var nonMde = DefenderDetectionConverter.ToDefender(Rule("EmailEvents | project Timestamp, RecipientEmailAddress"));
        NoCode(nonMde.Warnings, "DR-CONV-011");
        HasCode(nonMde.Warnings, "DR-CONV-012");
    }

    [Fact]
    public void EntityMappings_UnsupportedTypesAndIdentifiers_Warn()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => r.EntityMappings =
        [
            new() { EntityType = "Malware", FieldMappings = [new() { Identifier = "Name", ColumnName = "ThreatName" }] },
            new() { EntityType = "Account", FieldMappings = [new() { Identifier = "PUID", ColumnName = "Puid" }, new() { Identifier = "FullName", ColumnName = "AccountUpn" }] },
            new() { EntityType = "IP", FieldMappings = [new() { Identifier = "Address", ColumnName = "RemoteIP" }] },
        ]));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-020" && w.Message.Contains("Malware"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-021" && w.Message.Contains("PUID"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-022" && w.Message.Contains("FullName"));
        Assert.Equal("AccountUpn", d.Rule!.AlertTemplate.EntityMappings["accounts"][0]["upnColumn"]);
        Assert.Equal("RemoteIP", d.Rule.AlertTemplate.EntityMappings["ips"][0]["addressColumn"]);
        Assert.False(d.Rule.AlertTemplate.EntityMappings.ContainsKey("malware"));
    }

    [Fact]
    public void CustomDetails_OverLimit_DropsExtras()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => { for (var i = 0; i < 23; i++) r.CustomDetails[$"K{i}"] = $"C{i}"; }));
        Assert.Equal(20, d.Rule!.AlertTemplate.CustomDetails.Count);
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-030" && w.Message.Contains("K22"));
        HasCode(d.Warnings, "DR-CONV-031");
    }

    [Fact]
    public void DynamicTitle_MoreThanThreeColumns_Warns_AndTimeGeneratedPlaceholderRenamed()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => r.AlertDetailsOverride = new()
        {
            AlertDisplayNameFormat = "{{DeviceName}} {{AccountName}} {{AccountSid}} {{SHA256}}",
            AlertDescriptionFormat = "At {{TimeGenerated}}",
            AlertSeverityColumnName = "Sev",
        }));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-032" && w.Field == "title");
        Assert.DoesNotContain(d.Warnings, w => w.Code == "DR-CONV-032" && w.Field == "description");
        Assert.Equal("At {{Timestamp}}", d.Rule!.AlertTemplate.Description);
        HasCode(d.Warnings, "DR-CONV-033");
    }

    [Fact]
    public void Severity_MapsAllFourLevels()
    {
        foreach (var (s, g) in new[] { ("Informational", "informational"), ("Low", "low"), ("Medium", "medium"), ("High", "high") })
        {
            var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => r.Severity = s));
            Assert.Equal(g, d.Rule!.AlertTemplate.Severity);
            var back = DefenderDetectionConverter.ToSentinel(d.Rule);
            Assert.Equal(s, back.Rule.Severity);
        }
        var bad = DefenderDetectionConverter.ToSentinel(new DefenderDetectionRule { QueryText = MdeQuery, AlertTemplate = { Severity = "critical" } });
        HasCode(bad.Warnings, "DR-CONV-034");
    }

    [Fact]
    public void Mitre_TechniquesNestUnderTactics_InvalidDropped()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => { r.Tactics = ["Persistence", "Bogus"]; r.Techniques = ["T1059", "T1547", "X123"]; r.SubTechniques = ["T1547.001"]; }));
        var tactics = d.Rule!.AlertTemplate.Tactics;
        Assert.Equal(["Persistence"], tactics.Select(t => t.Tactic));
        Assert.Contains(tactics[0].Techniques, t => t.Technique == "T1547" && t.SubTechniques.SequenceEqual(["T1547.001"]));
        Assert.Contains(tactics[0].Techniques, t => t.Technique == "T1059"); // no Persistence home known -> first tactic
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-041" && w.Message.Contains("Bogus"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-041" && w.Message.Contains("X123"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-040" && w.Message.Contains("T1059"));
    }

    [Fact]
    public void TriggerThreshold_RewrittenIntoQuery_OrWarned()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("let threshold = 5;\nSecurityEvent | where EventID == 4625", r => { r.TriggerOperator = "GreaterThan"; r.TriggerThreshold = 5; }));
        Assert.StartsWith("let threshold = 5;", d.Rule!.QueryText);
        Assert.Contains("materialize(SecurityEvent | where EventID == 4625)", d.Rule.QueryText);
        Assert.Contains("toscalar(_droverResults | count) > 5", d.Rule.QueryText);
        HasCode(d.Warnings, "DR-CONV-050");

        var off = DefenderDetectionConverter.ToDefender(Rule("SecurityEvent", r => { r.TriggerOperator = "GreaterThan"; r.TriggerThreshold = 5; }), new() { RewriteThreshold = false });
        Assert.Equal("SecurityEvent", off.Rule!.QueryText);
        HasCode(off.Warnings, "DR-CONV-051");

        var zero = DefenderDetectionConverter.ToDefender(Rule("SecurityEvent", r => { r.TriggerOperator = "Equal"; r.TriggerThreshold = 0; }));
        Assert.Contains(zero.Warnings, w => w.Code == "DR-CONV-051" && w.Message.Contains("no rows"));
    }

    [Fact]
    public void Suppression_Grouping_IncidentConfig_AllWarn()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r =>
        {
            r.SuppressionEnabled = true; r.EventGroupingAggregationKind = "SingleAlert";
            r.IncidentConfiguration = new() { CreateIncident = false, GroupingConfiguration = new() { Enabled = true, ReopenClosedIncident = true } };
        }));
        HasCode(d.Warnings, "DR-CONV-052");
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-053" && w.Severity == ConversionSeverity.Warning);
        HasCode(d.Warnings, "DR-CONV-054");
        HasCode(d.Warnings, "DR-CONV-055");
        HasCode(d.Warnings, "DR-CONV-056");
        Assert.True(d.Sidecar!.SuppressionEnabled);
    }

    [Fact]
    public void FunctionsWatchlistsWorkspaceAndTiers_AreFlagged()
    {
        var d = DefenderDetectionConverter.ToDefender(
            Rule("imAuthentication | where TargetUsername in (_GetWatchlist('VIPs') | project SearchKey) | union workspace('other').SigninLogs | union Cheap_CL"),
            new() { TablePlan = t => t == "Cheap_CL" ? "Basic" : "Analytics" });
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-060" && w.Severity == ConversionSeverity.Error && w.Message.Contains("imAuthentication"));
        HasCode(d.Warnings, "DR-CONV-061");
        HasCode(d.Warnings, "DR-CONV-062");
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-063" && w.Message.Contains("Cheap_CL"));
        Assert.True(d.HasErrors);
    }

    [Fact]
    public void MixedTables_KeepTimeGenerated_AndInfo()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("DeviceLogonEvents | join kind=inner (SigninLogs | project TimeGenerated, AccountUpn = UserPrincipalName) on AccountUpn"));
        HasCode(d.Warnings, "DR-CONV-008");
        Assert.Contains("TimeGenerated", d.Rule!.QueryText);
    }

    [Fact]
    public void IdentityInfo_ColumnsRenamed_AndUnsupportedWarned()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule("IdentityInfo | where AccountUPN =~ 'a@b.c' and UserState == 'Active' | project TimeGenerated, AccountUPN, MailAddress, AccountSID, Note = 'AccountUPN'"));
        var q = d.Rule!.QueryText;
        Assert.Contains("AccountUpn =~", q);
        Assert.Contains("EmailAddress", q);
        Assert.Contains("OnPremSid", q);
        Assert.Contains("'AccountUPN'", q); // string literal untouched
        Assert.Contains("Timestamp", q);
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-064" && w.Message.Contains("AccountUPN"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-065" && w.Message.Contains("UserState"));
        HasCode(d.Warnings, "DR-CONV-066");

        var back = DefenderDetectionConverter.ToSentinel(d.Rule);
        Assert.Contains("AccountUPN =~", back.Rule.Query);
        Assert.Contains("MailAddress", back.Rule.Query);
        Assert.Contains("AccountSID", back.Rule.Query);
        Assert.Contains("project TimeGenerated,", back.Rule.Query);
    }

    [Fact]
    public void CorrelationTag_InDescription_Warns()
    {
        var d = DefenderDetectionConverter.ToDefender(Rule(MdeQuery, r => r.Description = "#DONT_CORR# noisy rule"));
        Assert.Contains(d.Warnings, w => w.Code == "DR-CONV-057" && w.Message.Contains("#DONT_CORR#"));
        Assert.StartsWith("#DONT_CORR#", d.Rule!.Description);
    }

    [Fact]
    public void Rename_DoesNotTouchTablesLetsStringsOrComments()
    {
        var (q, renamed) = DetectionQueryAnalyzer.RenameColumns("let TimeGenerated2 = 1; DeviceEvents | where TimeGenerated > ago(1h) // TimeGenerated\n| extend x = 'TimeGenerated'", new Dictionary<string, string> { ["TimeGenerated"] = "Timestamp" });
        Assert.Equal(["TimeGenerated"], renamed);
        Assert.Contains("where Timestamp >", q);
        Assert.Contains("// TimeGenerated", q);
        Assert.Contains("'TimeGenerated'", q);
        Assert.Contains("TimeGenerated2", q);
    }

    // ---------------------------------------------------------------- lossy cases, Defender -> Sentinel

    [Fact]
    public void DefenderToSentinel_AhOnlyTablesAndFunctions_AreErrors()
    {
        var s = DefenderDetectionConverter.ToSentinel(new DefenderDetectionRule { Id = "x", DisplayName = "x", QueryText = "DeviceTvmSoftwareVulnerabilities | invoke FileProfile(SHA1)" });
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-074" && w.Message.Contains("DeviceTvmSoftwareVulnerabilities"));
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-074" && w.Message.Contains("FileProfile"));
        Assert.True(s.HasErrors);
    }

    [Fact]
    public void DefenderToSentinel_ScheduleAndStatus()
    {
        var nrt = DefenderDetectionConverter.ToSentinel(new DefenderDetectionRule { Id = "a", QueryText = "DeviceEvents", Frequency = "PT0S", Status = "autoDisabled" });
        Assert.Equal("NRT", nrt.Rule.Kind);
        Assert.False(nrt.Rule.Enabled);
        HasCode(nrt.Warnings, "DR-CONV-075");

        var daily = DefenderDetectionConverter.ToSentinel(new DefenderDetectionRule { Id = "b", QueryText = "DeviceEvents", Frequency = "P1D" });
        Assert.Equal("P1D", daily.Rule.QueryFrequency);
        Assert.Equal("P14D", daily.Rule.QueryPeriod); // 30d fixed lookback clamped to Sentinel 14d
        Assert.Contains(daily.Warnings, w => w.Code == "DR-CONV-003" && w.Message.Contains("14-day"));

        var legacy = DefenderDetectionRule.FromGraphJson(JsonNode.Parse("""{"id":"c","queryCondition":{"queryText":"DeviceEvents"},"schedule":{"period":"12H"}}""")!.AsObject());
        Assert.Equal("PT12H", legacy.Frequency);
    }

    [Fact]
    public void DefenderToSentinel_UnmappedEntityCollectionsAndIdentifierLimit()
    {
        var src = new DefenderDetectionRule { Id = "e", QueryText = "CloudAppEvents" };
        src.AlertTemplate.EntityMappings["amazonResources"] = [new() { ["amazonResourceIdColumn"] = "Arn" }];
        src.AlertTemplate.EntityMappings["oAuthApplications"] = [new() { ["oAuthAppIdColumn"] = "AppId" }];
        src.AlertTemplate.EntityMappings["accounts"] = [new() { ["nameColumn"] = "A", ["sidColumn"] = "B", ["aadUserIdColumn"] = "C", ["upnSuffixColumn"] = "D" }];
        var s = DefenderDetectionConverter.ToSentinel(src);
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-020" && w.Message.Contains("amazonResources"));
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-020" && w.Message.Contains("oAuthApplications"));
        Assert.Contains(s.Warnings, w => w.Code == "DR-CONV-023" && w.Message.Contains("UPNSuffix"));
        Assert.Equal(3, s.Rule.EntityMappings.Single().FieldMappings.Count);
    }

    [Fact]
    public void AllEmittedCodes_AreDocumented()
    {
        var src = File.ReadAllText(Path.Combine(Repo(), "src", "Drover.Core", "Converters", "Defender", "DefenderDetectionConverter.cs"))
                + File.ReadAllText(Path.Combine(Repo(), "src", "Drover.Core", "Converters", "Defender", "DetectionAdvisor.cs"));
        var used = System.Text.RegularExpressions.Regex.Matches(src, @"""(DR-(?:CONV|ADV)-\d{3})""").Select(m => m.Groups[1].Value).Distinct().ToList();
        Assert.NotEmpty(used);
        foreach (var c in used) Assert.True(DetectionCodes.All.ContainsKey(c), $"{c} is emitted but not listed in DetectionCodes.All");
        var doc = File.ReadAllText(Path.Combine(Repo(), "docs", "defender-detections.md"));
        foreach (var c in DetectionCodes.All.Keys) Assert.Contains(c, doc);
    }

    // ---------------------------------------------------------------- advisor

    [Fact]
    public void Advisor_DefenderOnlyTables_RecommendsDefender()
    {
        var a = DetectionAdvisor.Advise(Rule("DeviceProcessEvents | where FileName =~ 'x' | project Timestamp, DeviceId, ReportId"));
        Assert.Equal(DetectionPlatform.Defender, a.Recommendation);
        Assert.Contains(a.Reasons, r => r.Code == "DR-ADV-020");
        Assert.Contains(a.Reasons, r => r.Code == "DR-ADV-021");
    }

    [Theory]
    [InlineData("ASimProcessEvents | where x == 1", "DR-ADV-010")]
    [InlineData("union workspace('b').SecurityEvent, SecurityEvent", "DR-ADV-012")]
    public void Advisor_BlockingFeatures_RecommendSentinel(string query, string code)
    {
        var a = DetectionAdvisor.Advise(Rule(query));
        Assert.Equal(DetectionPlatform.Sentinel, a.Recommendation);
        Assert.True(a.DefenderBlocked);
        Assert.Contains(a.Reasons, r => r.Code == code);
    }

    [Fact]
    public void Advisor_LongLookbackOnDefenderData_Suppression_Watchlist_FavourSentinel()
    {
        var lookback = DetectionAdvisor.Advise(Rule(MdeQuery, r => { r.QueryFrequency = "PT1H"; r.QueryPeriod = "P7D"; }));
        Assert.Contains(lookback.Reasons, r => r.Code == "DR-ADV-014");

        var supp = DetectionAdvisor.Advise(Rule("SigninLogs | where ResultType != 0", r => r.SuppressionEnabled = true));
        Assert.Equal(DetectionPlatform.Sentinel, supp.Recommendation);
        Assert.Contains(supp.Reasons, r => r.Code == "DR-ADV-013");

        var wl = DetectionAdvisor.Advise(Rule("SigninLogs | where UserPrincipalName in (_GetWatchlist('VIP') | project SearchKey)"));
        Assert.Equal(DetectionPlatform.Sentinel, wl.Recommendation);
        Assert.Contains(wl.Reasons, r => r.Code == "DR-ADV-011");

        var tier = DetectionAdvisor.Advise(Rule("Cheap_CL | where x == 1"), t => "Basic");
        Assert.True(tier.DefenderBlocked);
        Assert.Contains(tier.Reasons, r => r.Code == "DR-ADV-015");
    }

    [Fact]
    public void Advisor_MixedTables_And_SentinelOnly_AreEither()
    {
        var mixed = DetectionAdvisor.Advise(Rule("DeviceLogonEvents | join (SigninLogs) on $left.AccountUpn == $right.UserPrincipalName | project Timestamp, DeviceId, ReportId"));
        Assert.Equal(DetectionPlatform.Either, mixed.Recommendation);
        Assert.Contains(mixed.Reasons, r => r.Code == "DR-ADV-022" && r.Message.Contains("without ingesting"));

        var sentinel = DetectionAdvisor.Advise(Rule("SigninLogs | where ResultType != 0 | project TimeGenerated, UserPrincipalName"));
        Assert.Equal(DetectionPlatform.Either, sentinel.Recommendation);
        Assert.Contains(sentinel.Reasons, r => r.Code == "DR-ADV-023");
    }

    [Fact]
    public void Advisor_NonScheduledKind_IsSentinel()
    {
        var a = DetectionAdvisor.Advise(Rule("", r => r.Kind = "MicrosoftSecurityIncidentCreation"));
        Assert.Equal(DetectionPlatform.Sentinel, a.Recommendation);
        Assert.Contains(a.Reasons, r => r.Code == "DR-ADV-001");
    }

    [Fact]
    public void Advisor_Report_RendersMarkdownAndCsv()
    {
        var rep = DetectionAdvisor.Advise([Rule(MdeQuery, r => r.DisplayName = "=cmd|x"), Rule("SigninLogs", r => r.SuppressionEnabled = true)]);
        var md = rep.RenderMarkdown();
        Assert.Contains("| Rule | Kind | Recommendation | Reasons |", md);
        Assert.Contains("\\|", md); // pipe escaped
        var csv = rep.RenderCsv();
        Assert.StartsWith("ruleId,displayName,", csv);
        Assert.Contains("'=cmd|x", csv); // formula injection guarded
        Assert.Equal(3, csv.Trim().Split('\n').Length);
    }

    // ---------------------------------------------------------------- Graph contract (SentinelRestClient + fake handler)

    private static SentinelRestClient GraphClient(Func<HttpRequestMessage, string?, HttpResponseMessage> responder, ConcurrentBag<string> scopes) =>
        new(new SentinelWorkspaceTarget { SubscriptionId = "s", ResourceGroupName = "rg", WorkspaceName = "ws" },
            new DelegateAccessTokenProvider((scope, _) => { scopes.Add(scope); return Task.FromResult("tok"); }),
            new HttpClient(new Handler(responder)), new SentinelClientOptions { MaxRetries = 0, ArmWriteRequestsPerMinute = 0 });

    private static HttpResponseMessage Json(HttpStatusCode code, string json) => new(code) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Graph_List_FollowsNextLink_UsesGraphScope()
    {
        var scopes = new ConcurrentBag<string>(); var urls = new ConcurrentBag<string>();
        var sample = File.ReadAllText(Example("office-encoded-powershell.json"));
        using var client = GraphClient((req, _) =>
        {
            var u = req.RequestUri!.ToString(); urls.Add(u);
            Assert.Equal("graph.microsoft.com", req.RequestUri.Host);
            Assert.Equal(HttpMethod.Get, req.Method);
            if (!u.Contains("skiptoken"))
                return Json(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray(JsonNode.Parse(sample)), ["@odata.nextLink"] = "https://graph.microsoft.com/v1.0/security/rules/detectionRules?$skiptoken=abc" }.ToJsonString());
            return Json(HttpStatusCode.OK, """{"value":[{"id":"second","displayName":"Second","status":"disabled","queryCondition":{"queryText":"EmailEvents"},"schedule":{"frequency":"PT0S"},"detectionAction":{"alertTemplate":{"title":"t","severity":"low"}}}]}""");
        }, scopes);

        var rules = await DefenderDetectionService.ListAsync(client);
        Assert.Equal(2, rules.Count);
        Assert.Equal("office-encoded-powershell", rules[0].Id);
        Assert.Equal("full", rules[0].AutomatedActions["isolateDevices"][0]["isolationType"]!.GetValue<string>());
        Assert.True(rules[1].IsNrt);
        Assert.Contains(urls, u => u == "https://graph.microsoft.com/v1.0/security/rules/detectionRules");
        Assert.All(scopes, s => Assert.Equal("https://graph.microsoft.com/.default", s));
    }

    [Fact]
    public async Task Graph_List_RejectsForeignNextLink()
    {
        var scopes = new ConcurrentBag<string>(); var calls = 0;
        using var client = GraphClient((req, _) =>
        {
            calls++;
            return Json(HttpStatusCode.OK, """{"value":[],"@odata.nextLink":"https://evil.example.com/steal"}""");
        }, scopes);
        await Assert.ThrowsAnyAsync<Exception>(() => DefenderDetectionService.ListAsync(client));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Graph_Publish_DryRunMakesNoWrites_ApplyPostsDocumentedShape()
    {
        var scopes = new ConcurrentBag<string>(); var writes = new ConcurrentBag<(string Method, string Url, string Body)>();
        using var client = GraphClient((req, body) =>
        {
            if (req.Method == HttpMethod.Get) return Json(HttpStatusCode.OK, """{"value":[{"id":"0b9a3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d","displayName":"x","queryCondition":{"queryText":"DeviceEvents"}}]}""");
            writes.Add((req.Method.Method, req.RequestUri!.ToString(), body!));
            return Json(req.Method == HttpMethod.Post ? HttpStatusCode.Created : HttpStatusCode.OK, body!);
        }, scopes);

        var src = ContentLoaders.LoadAnalyticRules(Example("mde-lsass-access.yaml")).Single();
        var existing = Rule(MdeQuery, r => r.Id = "0b9a3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d");
        var converted = new[] { DefenderDetectionConverter.ToDefender(src), DefenderDetectionConverter.ToDefender(existing) };

        var plan = await DefenderDetectionService.PublishAsync(client, converted, apply: false, allowErrors: false);
        Assert.Empty(writes);
        Assert.Equal(["WouldCreate", "WouldUpdate"], plan.Select(p => p.Action));
        Assert.Equal("POST", plan[0].Method);
        Assert.Equal("PATCH", plan[1].Method);
        Assert.EndsWith("/0b9a3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d", plan[1].Url);
        Assert.Null(plan[1].Payload["id"]); // PATCH body omits id

        var done = await DefenderDetectionService.PublishAsync(client, converted, apply: true, allowErrors: false);
        Assert.Equal(["Created", "Updated"], done.Select(p => p.Action));
        Assert.Equal(2, writes.Count);
        var post = writes.Single(x => x.Method == "POST");
        Assert.Equal("https://graph.microsoft.com/v1.0/security/rules/detectionRules", post.Url);
        var body = JsonNode.Parse(post.Body)!.AsObject();
        foreach (var k in new[] { "id", "displayName", "description", "status", "queryCondition", "schedule", "detectionAction" }) Assert.True(body.ContainsKey(k), k);
        Assert.False(body.ContainsKey("@drover.sidecar"));
        Assert.False(body.ContainsKey("@drover.warnings"));
        var tpl = body["detectionAction"]!["alertTemplate"]!.AsObject();
        Assert.Equal("high", tpl["severity"]!.GetValue<string>());
        Assert.False(tpl.ContainsKey("category")); // not on the v1.0 alertTemplate resource
        Assert.Equal("T1003.001", tpl["tactics"]![0]!["techniques"]![0]!["subTechniques"]![0]!.GetValue<string>());
        Assert.NotNull(tpl["entityMappings"]!["hosts"]);
        Assert.Contains(writes, x => x.Method == "PATCH" && x.Url.EndsWith("/v1.0/security/rules/detectionRules/0b9a3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"));
        Assert.All(scopes, s => Assert.Equal("https://graph.microsoft.com/.default", s));
    }

    [Fact]
    public async Task Publish_BlocksErroredConversions_UnlessAllowed_InMemory()
    {
        var mem = new InMemorySentinelClient();
        var bad = DefenderDetectionConverter.ToDefender(Rule("ASimProcessEvents | where x == 1"));
        Assert.True(bad.HasErrors);
        var r = await DefenderDetectionService.PublishAsync(mem, [bad], apply: true, allowErrors: false);
        Assert.Equal("Blocked", r.Single().Action);
        Assert.Empty(mem.GraphWrites);
        var r2 = await DefenderDetectionService.PublishAsync(mem, [bad], apply: true, allowErrors: true);
        Assert.Equal("Created", r2.Single().Action);
        Assert.Single(mem.GraphWrites);
        Assert.Equal($"POST {DefenderDetectionCatalog.DetectionRulesPath}", mem.GraphWrites[0].Call);
    }

    private sealed class Handler(Func<HttpRequestMessage, string?, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return responder(request, body);
        }
    }
}
