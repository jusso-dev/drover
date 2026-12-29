using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

public sealed class DefenderDetectionsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-defender-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private static string SampleRuleJson(string id = "11111111-1111-4111-8111-111111111111", string name = "Encoded PowerShell", string status = "enabled", string query = "DeviceProcessEvents | where FileName =~ \"powershell.exe\" | project Timestamp, ReportId, DeviceId", string frequency = "PT1H", string severity = "high") => $$"""
        {
          "@odata.type": "#microsoft.graph.security.detectionRule",
          "id": "{{id}}",
          "displayName": "{{name}}",
          "description": "Detects encoded PowerShell.",
          "status": "{{status}}",
          "queryCondition": {
            "queryText": {{System.Text.Json.JsonSerializer.Serialize(query)}}
          },
          "schedule": {
            "frequency": "{{frequency}}"
          },
          "detectionAction": {
            "alertTemplate": {
              "title": "{{name}}",
              "description": "Encoded PowerShell ran on host.",
              "severity": "{{severity}}",
              "recommendedActions": "Inspect host.",
              "tactics": [
                {
                  "tactic": "Execution",
                  "techniques": [
                    { "technique": "T1059", "subTechniques": ["T1059.001"] }
                  ]
                }
              ],
              "entityMappings": {
                "hosts": [ { "deviceIdColumn": "DeviceId" } ]
              }
            }
          }
        }
        """;

    private string WriteFile(string rel, string content)
    {
        var full = Path.Combine(_dir, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    private static string FakeJwt(JsonObject claims)
    {
        static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"{B64("{\"alg\":\"none\"}")}.{B64(claims.ToJsonString())}.sig";
    }

    [Fact]
    public void Loader_ParsesGraphJson_AndYamlWithQueryFile()
    {
        var jf = WriteFile("xdr/r1.json", SampleRuleJson());
        var loaded = DefenderDetectionLoader.LoadFile(jf);
        var r1 = Assert.Single(loaded);
        Assert.Equal("11111111-1111-4111-8111-111111111111", r1.ResolveRuleId());
        Assert.Equal("Encoded PowerShell", r1.DisplayName);
        Assert.True(r1.IsEnabled);
        Assert.Equal("PT1H", r1.Frequency);
        Assert.Equal("high", r1.Severity);

        WriteFile("xdr/r2.kql", "DeviceProcessEvents | take 5");
        var yf = WriteFile("xdr/r2.yaml", """
            id: 22222222-2222-4222-8222-222222222222
            displayName: YAML Rule
            status: disabled
            queryFile: r2.kql
            schedule:
              frequency: P1D
            detectionAction:
              alertTemplate:
                title: YAML Alert
                severity: medium
            """);
        var r2 = Assert.Single(DefenderDetectionLoader.LoadFile(yf));
        Assert.Equal("22222222-2222-4222-8222-222222222222", r2.ResolveRuleId());
        Assert.Contains("DeviceProcessEvents", r2.Query);
        Assert.False(r2.IsEnabled);
    }

    [Fact]
    public void Validator_ChecksRequiredFields_BetaKeys_Limits_AndAutomatedActions()
    {
        var valid = Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson()));
        var okReport = new ContentValidator().ValidateDefenderDetection(valid);
        Assert.True(okReport.IsValid, string.Join("; ", okReport.Issues.Select(i => i.Message)));

        var betaJson = """
            {
              "id": "bad-beta",
              "displayName": "Beta rule",
              "isEnabled": true,
              "status": "autoDisabled",
              "queryCondition": { "queryText": "DeviceProcessEvents | take 1" },
              "schedule": { "period": "1H", "frequency": "PT15M" },
              "detectionAction": {
                "responseActions": [],
                "alertTemplate": {
                  "title": "{{A}} {{B}} {{C}} {{D}}",
                  "severity": "critical",
                  "category": "Execution",
                  "impactedAssets": []
                },
                "automatedActions": {
                  "isolateDevices": [ { "deviceIdColumn": "DeviceId" } ]
                }
              }
            }
            """;
        var bad = Assert.Single(DefenderDetectionLoader.ParseJson(betaJson));
        var rep = new ContentValidator().ValidateDefenderDetection(bad);
        Assert.False(rep.IsValid);
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-003" && i.Message.Contains("autoDisabled"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-004" && i.Message.Contains("PT0S, PT1H, PT3H, PT12H, or P1D"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-006");
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-007" && i.Message.Contains("isEnabled"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-007" && i.Message.Contains("period"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-007" && i.Message.Contains("impactedAssets"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-011" && i.Message.Contains("3"));
        Assert.Contains(rep.Issues, i => i.Code == "DR-DD-012" && i.Severity == ValidationSeverity.Warning && i.Message.Contains("isolateDevices"));
    }

    [Fact]
    public void DiffDefenderDetection_IgnoresFormattingNoise_AndDetectsRealChanges()
    {
        var live = Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson(frequency: "PT24H", severity: "High")));
        var desired = Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson(frequency: "P1D", severity: "high")));
        Assert.Equal(PlanOperation.Unchanged, ReconciliationEngine.DiffDefenderDetection(live, desired).Operation);

        var modified = Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson(status: "disabled", frequency: "P1D", query: "DeviceProcessEvents | where FileName == \"cmd.exe\"")));
        var diff = ReconciliationEngine.DiffDefenderDetection(live, modified);
        Assert.Equal(PlanOperation.Update, diff.Operation);
        Assert.Contains(diff.Changes!, c => c.Field == "status" && c.Before == "enabled" && c.After == "disabled");
        Assert.Contains(diff.Changes!, c => c.Field == "query" && !string.IsNullOrWhiteSpace(c.UnifiedDiff));
    }

    [Fact]
    public async Task RestClient_PermissionError_NeverLooksLikeEmptyTenant_AndDiagnosesClaims()
    {
        var azCliJwt = FakeJwt(new JsonObject { ["appid"] = "04b07795-8ddb-461a-bbee-02f9e1bf7b46", ["scp"] = "User.Read" });
        using var handler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges."}}""", Encoding.UTF8, "application/json")
        });
        using var client = new DefenderRestClient(new DefenderTenantTarget { TenantId = "tenant-1" }, new StaticAccessTokenProvider(azCliJwt), new HttpClient(handler));

        var ex = await Assert.ThrowsAsync<DefenderApiException>(() => client.ListDetectionRulesAsync());
        Assert.Equal(HttpStatusCode.Forbidden, ex.StatusCode);
        Assert.Contains("CustomDetection.Read.All", ex.Message);
        Assert.Contains("Azure CLI", ex.Message);
        Assert.DoesNotContain(azCliJwt, ex.Message);

        // Missing "value" array must also throw rather than look empty.
        using var emptyHandler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"unexpected":true}""", Encoding.UTF8, "application/json")
        });
        using var emptyClient = new DefenderRestClient(new DefenderTenantTarget { TenantId = "tenant-1" }, new StaticAccessTokenProvider(azCliJwt), new HttpClient(emptyHandler));
        var missingVal = await Assert.ThrowsAsync<InvalidOperationException>(() => emptyClient.ListDetectionRulesAsync());
        Assert.Contains("Refusing to treat the tenant as empty", missingVal.Message);
    }

    [Fact]
    public async Task RestClient_HandlesPagination_429Retry_PatchDescriptionClear_AndCloudEndpoints()
    {
        Assert.Equal("https://graph.microsoft.com", new DefenderTenantTarget { Cloud = "AzurePublic" }.GraphEndpoint);
        Assert.Equal("https://graph.microsoft.us", new DefenderTenantTarget { Cloud = "AzureUSGovernment" }.GraphEndpoint);
        Assert.Equal("https://dod-graph.microsoft.us", new DefenderTenantTarget { Cloud = "DoD" }.GraphEndpoint);
        Assert.Equal("https://microsoftgraph.chinacloudapi.cn", new DefenderTenantTarget { Cloud = "AzureChina" }.GraphEndpoint);
        Assert.Throws<ArgumentException>(() => _ = new DefenderTenantTarget { GraphEndpointOverride = "http://evil.example" }.GraphEndpoint);

        var calls = 0;
        string? lastPatchBody = null;
        using var handler = new StubHandler(req =>
        {
            calls++;
            var path = req.RequestUri!.AbsoluteUri;
            if (req.Method == HttpMethod.Get && !path.Contains("page=2"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($$"""{"value":[{{SampleRuleJson("id-1", "Rule One")}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/rules/detectionRules?page=2"}""", Encoding.UTF8, "application/json")
                };
            }
            if (req.Method == HttpMethod.Get && path.Contains("page=2"))
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($$"""{"value":[{{SampleRuleJson("id-2", "Rule Two")}}]}""", Encoding.UTF8, "application/json")
                };
            }
            if (req.Method == HttpMethod.Patch)
            {
                if (calls == 3)
                {
                    var throttled = new HttpResponseMessage(HttpStatusCode.TooManyRequests) { Content = new StringContent("{}") };
                    throttled.Headers.Add("Retry-After", "0");
                    return throttled;
                }
                lastPatchBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(SampleRuleJson("id-1", "Rule One"), Encoding.UTF8, "application/json") };
            }
            if (req.Method == HttpMethod.Delete)
                return new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{}") };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") };
        });

        using var client = new DefenderRestClient(new DefenderTenantTarget { TenantId = "tenant-1" }, new StaticAccessTokenProvider("tok"), new HttpClient(handler), new SentinelClientOptions { MaxRetries = 3, BaseRetryDelay = TimeSpan.FromMilliseconds(1) });
        var list = await client.ListDetectionRulesAsync();
        Assert.Equal(2, list.Count);

        var live = list.First(r => r.ResolveRuleId() == "id-1");
        var desired = live.Clone();
        desired.Description = null;
        await client.UpdateDetectionRuleAsync("id-1", desired, live);
        Assert.NotNull(lastPatchBody);
        var patchObj = JsonNode.Parse(lastPatchBody!)!.AsObject();
        Assert.False(patchObj.ContainsKey("id"));
        Assert.Equal("", patchObj["description"]!.GetValue<string>());

        // 404 on DELETE is idempotent.
        await client.DeleteDetectionRuleAsync("id-missing");
    }

    [Fact]
    public async Task FullLifecycle_Preview_ImportDisabled_KeepEnabled_SkipEnabled_FailureReport_AndUndo()
    {
        WriteFile("defender/r1.json", SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One", "enabled"));
        WriteFile("defender/r2.json", SampleRuleJson("22222222-2222-4222-8222-222222222222", "Rule Two", "enabled"));
        WriteFile("defender/r3.json", SampleRuleJson("33333333-3333-4333-8333-333333333333", "Rule Three", "disabled"));
        var manifestPath = WriteFile("drover.yaml", """
            apiVersion: drover/v1
            name: defender-pack
            defender:
              tenantId: 00000000-0000-0000-0000-000000000001
              disableRules: true
            defenderDetections:
              - ./defender/*.json
            """);
        var statePath = Path.Combine(_dir, "pack.json");

        var defender = new InMemoryDefenderClient("00000000-0000-0000-0000-000000000001");
        // Client's own rule in Defender that Drover must never touch on undo.
        defender.Detections.Add(Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson("aaaaaaaa-0000-4000-8000-000000000001", "Client Own Detection", "enabled"))));
        var sentinel = new InMemorySentinelClient(); sentinel.Target.SubscriptionId = ""; // Defender-only run
        var orch = new BundleOrchestrator();

        // 1. Dry-run preview: 3 creates, all disabled, 0 writes.
        var so = new StringWriter(); var se = new StringWriter();
        var code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase), new DeployOptions { DryRun = true, StatePath = statePath }, default, null, so, se, defender);
        Assert.Equal(0, code);
        Assert.Empty(defender.WriteCalls);

        // 2. First live import: all 3 arrive disabled, client's own rule untouched.
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase), new DeployOptions { StatePath = statePath }, default, null, new StringWriter(), new StringWriter(), defender);
        Assert.Equal(0, code);
        Assert.Equal(4, defender.Detections.Count);
        Assert.Equal(1, defender.Detections.Count(d => d.IsEnabled)); // Only client's own rule

        // 3. SOC enables Rule One in Defender portal.
        defender.Detections.Single(d => d.ResolveRuleId() == "11111111-1111-4111-8111-111111111111").Status = "enabled";

        // 4. Plain re-import must stop with exit 6 and make zero writes!
        defender.WriteCalls.Clear();
        se = new StringWriter();
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase), new DeployOptions { StatePath = statePath }, default, null, new StringWriter(), se, defender);
        Assert.Equal(6, code);
        Assert.Empty(defender.WriteCalls);
        Assert.Contains("Rule One", se.ToString());
        Assert.True(defender.Detections.Single(d => d.ResolveRuleId() == "11111111-1111-4111-8111-111111111111").IsEnabled);

        // 5. Pack updates Rule One's query; --skip-existing-enabled leaves Rule One untouched.
        WriteFile("defender/r1.json", SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One", "enabled", query: "DeviceProcessEvents | where FileName =~ \"pwsh.exe\" | project Timestamp, ReportId, DeviceId"));
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase) { ["skip-existing-enabled"] = "true" }, new DeployOptions { StatePath = statePath, SkipExistingEnabledAnalyticRules = true }, default, null, new StringWriter(), new StringWriter(), defender);
        Assert.Equal(0, code);
        Assert.Contains("powershell.exe", defender.Detections.Single(d => d.ResolveRuleId() == "11111111-1111-4111-8111-111111111111").Query);

        // 6. --keep-enabled updates Rule One's query AND leaves it enabled!
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase) { ["keep-enabled"] = "true" }, new DeployOptions { StatePath = statePath, KeepEnabled = true }, default, null, new StringWriter(), new StringWriter(), defender);
        Assert.Equal(0, code);
        var updatedR1 = defender.Detections.Single(d => d.ResolveRuleId() == "11111111-1111-4111-8111-111111111111");
        Assert.True(updatedR1.IsEnabled);
        Assert.Contains("pwsh.exe", updatedR1.Query);

        // 7. Simulated Graph rejection on a brand-new rule reports it by name and does not stop others.
        WriteFile("defender/r4.json", SampleRuleJson("44444444-4444-4444-8444-444444444444", "Broken Table Rule", "enabled"));
        WriteFile("defender/r5.json", SampleRuleJson("55555555-5555-4555-8555-555555555555", "Good New Rule", "enabled"));
        defender.FailOnDisplayNames.Add("Broken Table Rule");
        so = new StringWriter();
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(manifestPath), sentinel, manifestPath, new(StringComparer.OrdinalIgnoreCase) { ["keep-enabled"] = "true" }, new DeployOptions { StatePath = statePath, KeepEnabled = true }, default, null, so, new StringWriter(), defender);
        Assert.Equal(1, code);
        Assert.Contains("Broken Table Rule", so.ToString());
        Assert.Contains("Simulated Graph rejection", so.ToString());
        Assert.Contains(defender.Detections, d => d.DisplayName == "Good New Rule" && !d.IsEnabled);
        Assert.DoesNotContain(defender.Detections, d => d.DisplayName == "Broken Table Rule");
        defender.FailOnDisplayNames.Clear();

        // 8. Undo via empty manifest + --prune: exit 6 without --yes, then deletes only tracked rules on --yes.
        var undoPath = WriteFile("undo.yaml", "name: undo\n");
        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(undoPath), sentinel, undoPath, new(StringComparer.OrdinalIgnoreCase) { ["prune"] = "true" }, new DeployOptions { StatePath = statePath, Prune = true }, default, null, new StringWriter(), new StringWriter(), defender);
        Assert.Equal(6, code);
        Assert.Equal(5, defender.Detections.Count);

        code = await Drover.Cli.Program.ExecuteDeployWithClientAsync(orch.LoadBundleFromManifest(undoPath), sentinel, undoPath, new(StringComparer.OrdinalIgnoreCase) { ["prune"] = "true", ["yes"] = "true" }, new DeployOptions { StatePath = statePath, Prune = true }, default, null, new StringWriter(), new StringWriter(), defender);
        Assert.Equal(0, code);
        var remaining = Assert.Single(defender.Detections);
        Assert.Equal("Client Own Detection", remaining.DisplayName);
    }

    [Fact]
    public async Task BackupAndRestore_IncludesDefenderDetections_AndReportsPermissionGap()
    {
        var sentinel = new InMemorySentinelClient();
        sentinel.AnalyticRules.Add(new AnalyticRuleDefinition { Id = "a1", DisplayName = "Sentinel Rule", Severity = "High", Query = "SigninLogs | take 1", Enabled = true });
        var defender = new InMemoryDefenderClient("tenant-src");
        defender.Detections.Add(Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson("d1", "Defender Rule One", "enabled"))));

        var (zip, manifest) = await BackupService.CreateAsync(sentinel, "test", ct: default, defenderClient: defender);
        Assert.Equal(1, manifest.Counts[RawResourceKinds.AlertRules]);
        Assert.Equal(1, manifest.Counts[RawResourceKinds.DefenderDetections]);
        Assert.Equal("tenant-src", manifest.DefenderTenantId);

        // Restore into empty targets with --disable-rules.
        var dstSentinel = new InMemorySentinelClient();
        var dstDefender = new InMemoryDefenderClient("tenant-dst");
        var results = await BackupService.RestoreAsync(zip, dstSentinel, new RestoreOptions { DisableRules = true }, ct: default, defenderClient: dstDefender);
        Assert.All(results, r => Assert.True(r.Succeeded, r.Message));
        Assert.Single(dstSentinel.AnalyticRules);
        var restoredDef = Assert.Single(dstDefender.Detections);
        Assert.Equal("Defender Rule One", restoredDef.DisplayName);
        Assert.False(restoredDef.IsEnabled);

        // Permission error on backup must warn and count as MissingContent.
        defender.FailListWithStatus = HttpStatusCode.Forbidden;
        var (_, warnManifest) = await BackupService.CreateAsync(sentinel, "test", ct: default, defenderClient: defender);
        Assert.NotEmpty(BackupService.MissingContent(warnManifest));
        Assert.Contains(warnManifest.Warnings, w => w.StartsWith("defenderDetections: not backed up"));
    }

    [Fact]
    public async Task Drift_DetectsModifiedMissingAndUnmanagedDefenderDetections()
    {
        WriteFile("defender/r1.json", SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One", "disabled"));
        WriteFile("defender/r2.json", SampleRuleJson("22222222-2222-4222-8222-222222222222", "Rule Two", "disabled"));
        var manifestPath = WriteFile("drover.yaml", "name: d\ndefenderDetections:\n  - ./defender/*.json\n");
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(manifestPath);

        var defender = new InMemoryDefenderClient();
        defender.Detections.Add(Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One", "enabled"))));
        defender.Detections.Add(Assert.Single(DefenderDetectionLoader.ParseJson(SampleRuleJson("99999999-9999-4999-8999-999999999999", "Portal Rule", "enabled"))));

        var report = await DriftService.DetectAsync(bundle, null, new DriftOptions { IncludeUnmanaged = true }, default, defender);
        Assert.Contains(report.Items, i => i.ResourceType == "DefenderDetection" && i.DisplayName == "Rule One" && i.Kind == DriftKind.Modified);
        Assert.Contains(report.Items, i => i.ResourceType == "DefenderDetection" && i.DisplayName == "Rule Two" && i.Kind == DriftKind.Missing);
        Assert.Contains(report.Items, i => i.ResourceType == "DefenderDetection" && i.DisplayName == "Portal Rule" && i.Kind == DriftKind.Unmanaged);
    }

    [Fact]
    public async Task SignedPlan_AndStateTenantGuard_WorkForDefenderDetections()
    {
        WriteFile("defender/r1.json", SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One", "disabled"));
        var manifestPath = WriteFile("drover.yaml", "name: d\ndefenderDetections:\n  - ./defender/*.json\n");
        var orch = new BundleOrchestrator();
        var bundle = orch.LoadBundleFromManifest(manifestPath);
        var defender = new InMemoryDefenderClient("tenant-a");
        var plan = await orch.BuildPlanAsync(bundle, null, null, false, false, default, defender);
        var planPath = Path.Combine(_dir, "plan.json");
        ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, defender.Target.ResolveTenantKey(), planPath, content: bundle);
        var loaded = ReconciliationEngine.LoadAndVerifySignedPlan(planPath, defender.Target.ResolveTenantKey());
        BundleDigest.EnsureCovered(loaded, bundle);

        // Tampering with rule file invalidates BundleDigest.
        WriteFile("defender/r1.json", SampleRuleJson("11111111-1111-4111-8111-111111111111", "Rule One Changed", "disabled"));
        Assert.Throws<InvalidOperationException>(() => BundleDigest.EnsureCovered(loaded, orch.LoadBundleFromManifest(manifestPath)));

        // State file for tenant-a refuses tenant-b.
        var state = new DroverStateManifest
        {
            DefenderTenantKey = defender.Target.ResolveTenantKey(),
            Resources = [new TrackedResourceEntry { ResourceType = "DefenderDetection", ResourceId = "11111111-1111-4111-8111-111111111111", DisplayName = "Rule One" }]
        };
        var tenantB = new InMemoryDefenderClient("tenant-b");
        Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.EnsureStateMatchesDefender(state, tenantB.Target));

        // Signed plan for combined Sentinel + Defender rejects applying to a different Defender tenant even when Sentinel matches.
        var combinedPlanPath = Path.Combine(_dir, "combined-plan.json");
        ReconciliationEngine.SaveSignedPlan(plan, bundle.Name, "sub/rg/ws", combinedPlanPath, content: bundle, defenderTenantKey: defender.Target.ResolveTenantKey());
        Assert.Throws<InvalidOperationException>(() => ReconciliationEngine.LoadAndVerifySignedPlan(combinedPlanPath, "sub/rg/ws", expectedDefenderTenantKey: tenantB.Target.ResolveTenantKey()));
    }

    [Fact]
    public async Task ReviewHardening_NumericId_PartialMultiDoc_TokenTid_CloudMapping_KqlComment_AndPatchRemoval()
    {
        // Numeric ID in YAML and JSON stays as its string text.
        var yamlNum = WriteFile("num.yaml", """
            id: 7506
            displayName: Numeric ID Rule
            status: disabled
            queryCondition:
              queryText: Syslog | take 1 // same logic as DeviceEvents
            schedule:
              frequency: PT15M
            detectionAction:
              alertTemplate:
                title: Numeric Alert
                severity: low
            ---
            id: 7507
            displayName: Broken Second Rule
            querycondition: misspelled
            """);
        var skipped = false;
        var loaded = DefenderDetectionLoader.LoadFile(yamlNum, onSkipped: () => skipped = true);
        var rule = Assert.Single(loaded);
        Assert.Equal("7506", rule.ResolveRuleId());
        Assert.True(skipped);

        // KQL comment mentioning DeviceEvents on a Syslog PT15M query must NOT trigger DR-DD-004.
        var rep = new ContentValidator().ValidateDefenderDetection(rule);
        Assert.True(rep.IsValid, string.Join("; ", rep.Issues.Select(i => i.Message)));

        // GCC maps to global Graph; ARM URLs and DoD work across both lookups.
        Assert.Equal("https://graph.microsoft.com", new DefenderTenantTarget { Cloud = "gcc" }.GraphEndpoint);
        Assert.Equal(Azure.Identity.AzureAuthorityHosts.AzurePublicCloud, new DefenderTenantTarget { Cloud = "gcc" }.ResolveAuthorityHost());
        Assert.Equal("https://graph.microsoft.us", new DefenderTenantTarget { Cloud = "https://management.usgovcloudapi.net" }.GraphEndpoint);
        Assert.Equal("https://management.usgovcloudapi.net", SentinelWorkspaceTarget.ResolveManagementEndpoint("AzureUSGovernmentDoD"));

        // Token tid mismatch refuses to call Graph; token tid populates ResolveTenantKeyAsync when TenantId is blank.
        var tidA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        var tidB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        var jwtA = FakeJwt(new JsonObject { ["tid"] = tidA, ["roles"] = new JsonArray("CustomDetection.ReadWrite.All") });
        using var okHandler = new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"value":[]}""", Encoding.UTF8, "application/json") });
        using var wrongTenantClient = new DefenderRestClient(new DefenderTenantTarget { TenantId = tidB }, new StaticAccessTokenProvider(jwtA), new HttpClient(okHandler));
        var tidEx = await Assert.ThrowsAsync<InvalidOperationException>(() => wrongTenantClient.ListDetectionRulesAsync());
        Assert.Contains(tidA, tidEx.Message);

        using var tokenOnlyClient = new DefenderRestClient(new DefenderTenantTarget { HasExplicitToken = true }, new StaticAccessTokenProvider(jwtA), new HttpClient(okHandler));
        Assert.Contains(tidA, await tokenOnlyClient.ResolveTenantKeyAsync());

        // PATCH explicitly clears removed automatedActions and throws if Graph keeps them.
        var liveWithAction = Assert.Single(DefenderDetectionLoader.ParseJson("""
            {
              "id": "act-1",
              "displayName": "Isolate Rule",
              "status": "disabled",
              "queryCondition": { "queryText": "DeviceProcessEvents | take 1" },
              "schedule": { "frequency": "PT1H" },
              "detectionAction": {
                "alertTemplate": { "title": "Isolate", "severity": "high" },
                "automatedActions": { "isolateDevices": [ { "deviceIdColumn": "DeviceId", "isolationType": "full" } ] }
              }
            }
            """));
        var desiredNoAction = liveWithAction.Clone();
        ((JsonObject)desiredNoAction.Body["detectionAction"]!).Remove("automatedActions");
        string? sentPatch = null;
        using var keptHandler = new StubHandler(req =>
        {
            sentPatch = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(liveWithAction.BuildGraphPayload(includeId: true).ToJsonString(), Encoding.UTF8, "application/json") };
        });
        using var patchClient = new DefenderRestClient(new DefenderTenantTarget { TenantId = tidA }, new StaticAccessTokenProvider(jwtA), new HttpClient(keptHandler));
        var keptEx = await Assert.ThrowsAsync<InvalidOperationException>(() => patchClient.UpdateDetectionRuleAsync("act-1", desiredNoAction, liveWithAction));
        Assert.Contains("isolateDevices", keptEx.Message);
        Assert.NotNull(sentPatch);
        Assert.True(((JsonObject)JsonNode.Parse(sentPatch!)!["detectionAction"]!).ContainsKey("automatedActions"));

        // Defender-only blob prefix is tenant-scoped; empty prefix refuses prune.
        var defPrefix = BackupService.BlobPrefixForDefender("defender/https://graph.microsoft.com/tenant-1", "bak");
        Assert.StartsWith("bak/defender/", defPrefix);
        Assert.NotEqual("///", defPrefix);

        // Restoring a Sentinel backup without a Sentinel client reports a failure instead of silent 0/0.
        var srcSentinel = new InMemorySentinelClient();
        srcSentinel.AnalyticRules.Add(new AnalyticRuleDefinition { Id = "r1", DisplayName = "S1", Severity = "Low", Query = "SigninLogs | take 1" });
        var (zip, _) = await BackupService.CreateAsync(srcSentinel, "test");
        var noClientRes = await BackupService.RestoreAsync(zip, null, new RestoreOptions());
        Assert.Contains(noClientRes, r => !r.Succeeded && r.Message!.Contains("no Sentinel workspace is configured"));
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Task.FromResult(respond(request));
    }
}
