using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>
/// Sentinel-to-Defender unified portal cutover preflight and non-destructive auto-refactorer (ahead of the 31 March 2027 Azure portal retirement).
/// Combines unified readiness checks, double-ingestion/collision guards, XDR table classification (OfficeActivity &amp; AzureDiagnostics audits),
/// and automated rewrite generation for brittle Automation Rules, Logic App playbooks, and Defender Custom Detection drafts.
/// Never writes to a live workspace.
/// </summary>
public static partial class CutoverService
{
    /// <summary>Native Microsoft Defender XDR Advanced Hunting tables that incur extra billing if streamed into Log Analytics.</summary>
    public static readonly IReadOnlySet<string> XdrTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "DeviceEvents", "DeviceFileEvents", "DeviceFileCertificateInfo", "DeviceImageLoadEvents",
        "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo",
        "DeviceProcessEvents", "DeviceRegistryEvents",
        "EmailEvents", "EmailAttachmentInfo", "EmailPostDeliveryEvents", "EmailUrlInfo",
        "UrlClickEvents", "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents",
        "CloudAppEvents", "AlertEvidence", "AlertInfo",
        "MessageEvents", "MessageUrlInfo",
        "EntraIdSignInEvents", "EntraIdSpnSignInEvents", "CloudProcessEvents", "CloudAuditEvents"
    };

    private static readonly HashSet<string> DefenderConnectorKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        "MicrosoftThreatProtection",
        "MicrosoftDefenderAdvancedThreatProtection",
        "OfficeATP",
        "MicrosoftCloudAppSecurity",
        "AzureActiveDirectoryIdentityProtection",
        "MicrosoftDefenderForIdentity",
        "DefenderForCloud"
    };

    public static async Task<CutoverPreflightReport> RunPreflightAsync(
        ISentinelClient client,
        IDefenderClient? defenderClient = null,
        CancellationToken ct = default)
    {
        var warnings = new List<string>();
        var findings = await DoctorService.CheckUnifiedAsync(client, ct).ConfigureAwait(false);
        var rules = await client.ListAnalyticRulesAsync(ct).ConfigureAwait(false);
        var autos = await client.ListAutomationRulesAsync(ct).ConfigureAwait(false);
        var hunts = await client.ListHuntingQueriesAsync(ct).ConfigureAwait(false);

        List<DefenderDetectionDefinition> liveDefender = [];
        if (defenderClient is not null)
        {
            try { liveDefender = await defenderClient.ListDetectionRulesAsync(ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add($"Defender XDR custom detections could not be read for duplicate check: {FirstLine(ex.Message)}");
            }
        }

        var activeConnectors = new List<string>();
        try
        {
            var rawConnectors = await client.ListRawResourcesAsync(RawResourceKinds.DataConnectors, ct).ConfigureAwait(false);
            foreach (var c in rawConnectors)
            {
                var kind = TryStr(c["kind"]) ?? TryStr(c["name"]) ?? "";
                if (DefenderConnectorKinds.Contains(kind)) activeConnectors.Add(kind);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            warnings.Add($"Data connectors could not be read: {FirstLine(ex.Message)}");
        }

        // Inspect referenced playbooks for UPN / AccountName / Description fragility
        var playbookIds = autos
            .SelectMany(a => a.Actions.Where(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(x.LogicAppResourceId)).Select(x => x.LogicAppResourceId!))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var playbooks = new List<(string Id, JsonObject Doc)>();
        foreach (var pid in playbookIds)
        {
            try
            {
                var wf = await client.GetArmResourceAsync(pid, "2019-05-01", ct).ConfigureAwait(false);
                if (wf is not null) playbooks.Add((pid, wf));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add($"Could not read playbook '{Leaf(pid)}' for UPN/expression audit: {FirstLine(ex.Message)}");
            }
        }

        return EvaluatePreflight(client.Target.WorkspaceName, rules, autos, hunts, liveDefender, activeConnectors, playbooks, findings, warnings);
    }

    public static CutoverPreflightReport RunPreflightOffline(DroverBundle bundle)
    {
        var findings = DefenderReadinessChecker.Check(bundle.AnalyticRules, bundle.AutomationRules).Issues
            .Select(i => new DoctorFinding(i.Severity.ToString(), i.Code, i.ResourceType, i.ResourceName, i.Message))
            .ToList();
        return EvaluatePreflight(
            string.IsNullOrWhiteSpace(bundle.Name) ? "offline-bundle" : bundle.Name,
            bundle.AnalyticRules,
            bundle.AutomationRules,
            bundle.HuntingQueries,
            bundle.DefenderDetections,
            [],
            [],
            findings,
            []);
    }

    private static CutoverPreflightReport EvaluatePreflight(
        string targetName,
        List<AnalyticRuleDefinition> rules,
        List<AutomationRuleDefinition> autos,
        List<HuntingQueryDefinition> hunts,
        List<DefenderDetectionDefinition> defenderDetections,
        List<string> activeConnectors,
        List<(string Id, JsonObject Doc)> playbooks,
        List<DoctorFinding> findings,
        List<string> warnings)
    {
        var defenderEnabledNames = defenderDetections
            .Where(d => d.IsEnabled)
            .Select(d => d.DisplayName.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Collision check: MicrosoftSecurityIncidentCreation alongside Defender connectors
        var msIncRules = rules.Where(r => r.Enabled && r.Kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase)).ToList();
        if (msIncRules.Count > 0 && activeConnectors.Count > 0)
        {
            findings.Add(new("Error", "DR-CUT-001", "ConnectorCollision", targetName,
                $"{msIncRules.Count} active Microsoft incident-creation rule(s) overlap with {activeConnectors.Count} Defender connector(s) ({string.Join(", ", activeConnectors.Distinct(StringComparer.OrdinalIgnoreCase))}). Onboarding will cause immediate incident duplication or silent deactivation.",
                "Disable/remove MicrosoftSecurityIncidentCreation rules from Git and rely on Defender XDR native incident sync + alert tuning."));
        }
        else if (activeConnectors.Contains("MicrosoftDefenderAdvancedThreatProtection", StringComparer.OrdinalIgnoreCase) &&
                 activeConnectors.Contains("MicrosoftThreatProtection", StringComparer.OrdinalIgnoreCase))
        {
            findings.Add(new("Warning", "DR-CUT-002", "ConnectorCollision", targetName,
                "Both legacy MicrosoftDefenderAdvancedThreatProtection and unified MicrosoftThreatProtection connectors are active; verify Defender event streams are not double-billed.",
                "Audit Defender XDR connector event tables before onboarding to prevent a 20-40% ingestion spike."));
        }

        // Classify rules & detect XDR / OfficeActivity / AzureDiagnostics dependencies
        var candidates = new List<CutoverRuleMigrationCandidate>();
        var officeConsumers = new List<string>();
        var azDiagConsumers = new List<string>();

        foreach (var r in rules)
        {
            if (string.IsNullOrWhiteSpace(r.Query)) continue;
            var tables = KqlDependencyExtractor.Extract(r.Query).Tables;
            if (tables.Contains("OfficeActivity", StringComparer.OrdinalIgnoreCase))
                officeConsumers.Add($"AnalyticRule: {r.DisplayName}");
            if (tables.Contains("AzureDiagnostics", StringComparer.OrdinalIgnoreCase))
                azDiagConsumers.Add($"AnalyticRule: {r.DisplayName}");

            var isSchedOrNrt = string.IsNullOrWhiteSpace(r.Kind)
                || r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase)
                || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase);
            if (!isSchedOrNrt) continue;

            var xdrUsed = tables.Where(XdrTables.Contains).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            var sentinelUsed = tables.Where(t => !XdrTables.Contains(t)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            var cls = xdrUsed.Count == 0 ? XdrRuleClassification.SentinelOnly
                : sentinelUsed.Count == 0 ? XdrRuleClassification.XdrOnly
                : XdrRuleClassification.Mixed;

            var dupInDef = r.Enabled && defenderEnabledNames.Contains(r.DisplayName.Trim());
            if (dupInDef)
            {
                findings.Add(new("Warning", "DR-CUT-003", "AnalyticRule", r.DisplayName,
                    "Enabled in BOTH Sentinel and Defender XDR custom detections; both engines will fire duplicate alerts.",
                    "Disable the Sentinel copy once the Defender XDR custom detection is verified."));
            }

            if (cls != XdrRuleClassification.SentinelOnly)
            {
                var gaps = CollectCustomDetectionGaps(r);
                candidates.Add(new CutoverRuleMigrationCandidate(
                    r.ResolveRuleId(),
                    r.DisplayName,
                    string.IsNullOrWhiteSpace(r.Kind) ? "Scheduled" : r.Kind,
                    r.Enabled,
                    cls,
                    xdrUsed,
                    sentinelUsed,
                    MapToDefenderSchedule(r),
                    gaps,
                    dupInDef));
            }
        }

        foreach (var h in hunts)
        {
            if (string.IsNullOrWhiteSpace(h.Query)) continue;
            var tables = KqlDependencyExtractor.Extract(h.Query).Tables;
            if (tables.Contains("OfficeActivity", StringComparer.OrdinalIgnoreCase))
                officeConsumers.Add($"HuntingQuery: {h.DisplayName}");
            if (tables.Contains("AzureDiagnostics", StringComparer.OrdinalIgnoreCase))
                azDiagConsumers.Add($"HuntingQuery: {h.DisplayName}");
        }

        if (officeConsumers.Count > 0)
        {
            findings.Add(new("Info", "DR-CUT-005", "TableParity", "OfficeActivity",
                $"{officeConsumers.Count} rule(s)/hunt(s) read OfficeActivity. Keep OfficeActivity enabled until CloudAppEvents parity (ActionType and RawEventData fields) is confirmed in your tenant.",
                "Verify CloudAppEvents field parity before turning off the Office 365 connector."));
        }

        if (azDiagConsumers.Count > 0)
        {
            findings.Add(new("Warning", "DR-CUT-006", "TableParity", "AzureDiagnostics",
                $"{azDiagConsumers.Count} rule(s)/hunt(s) still query legacy AzureDiagnostics. Resource-specific tables (AGWAccessLogs, AGWFirewallLogs, AZFWNetworkRule, KeyVaultData) are cleaner and cheaper for Data Lake tiering.",
                "Audit diagnostic settings and migrate Gateway, Firewall, and Key Vault queries to resource-specific tables where supported."));
        }

        // Playbook UPN / Description / Title expression audit
        foreach (var (pid, wf) in playbooks)
        {
            var pbName = Leaf(pid);
            var jsonText = wf.ToJsonString();
            if (UpnMismatchRegex().IsMatch(jsonText))
            {
                findings.Add(new("Warning", "DR-CUT-010", "Playbook", pbName,
                    "Playbook compares AccountName/Name directly against UserPrincipalName or email-style values; Defender XDR normalises account Name to UPN prefix, which can silently break matching.",
                    "Run 'drover cutover refactor' to patch AccountName comparisons to prefix-safe toLower(split(..., '@')[0]) expressions."));
            }
            if (jsonText.Contains("IncidentDescription", StringComparison.OrdinalIgnoreCase) ||
                jsonText.Contains("['description']", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new("Warning", "DR-CUT-011", "Playbook", pbName,
                    "Playbook references incident description fields. Defender XDR unified incidents drop Sentinel SecurityIncident.Description after onboarding.",
                    "Read alert descriptions/custom details instead of incident description."));
            }
        }

        return new CutoverPreflightReport(
            targetName,
            DateTimeOffset.UtcNow,
            findings,
            candidates.OrderBy(c => c.Classification).ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase).ToList(),
            activeConnectors.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList(),
            officeConsumers,
            azDiagConsumers,
            warnings);
    }

    public static async Task<CutoverRefactorPlan> BuildRefactorPlanAsync(
        ISentinelClient client,
        CancellationToken ct = default)
    {
        var warnings = new List<string>();
        var rules = await client.ListAnalyticRulesAsync(ct).ConfigureAwait(false);
        var autos = await client.ListAutomationRulesAsync(ct).ConfigureAwait(false);

        var playbookIds = autos
            .SelectMany(a => a.Actions.Where(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(x.LogicAppResourceId)).Select(x => x.LogicAppResourceId!))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var playbooks = new List<(string Id, JsonObject Doc)>();
        foreach (var pid in playbookIds)
        {
            try
            {
                var wf = await client.GetArmResourceAsync(pid, "2019-05-01", ct).ConfigureAwait(false);
                if (wf is not null) playbooks.Add((pid, wf));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                warnings.Add($"Could not read playbook '{Leaf(pid)}': {FirstLine(ex.Message)}");
            }
        }

        return BuildRefactorPlan(client.Target.WorkspaceName, client.Target, rules, autos, playbooks, warnings);
    }

    public static CutoverRefactorPlan BuildRefactorPlanOffline(DroverBundle bundle, SentinelWorkspaceTarget? target = null) =>
        BuildRefactorPlan(
            string.IsNullOrWhiteSpace(bundle.Name) ? "offline-bundle" : bundle.Name,
            target ?? new SentinelWorkspaceTarget { SubscriptionId = "<subscription-id>", ResourceGroupName = "<resource-group>", WorkspaceName = "<workspace-name>" },
            bundle.AnalyticRules,
            bundle.AutomationRules,
            [],
            []);

    internal static CutoverRefactorPlan BuildRefactorPlan(
        string targetName,
        SentinelWorkspaceTarget target,
        List<AnalyticRuleDefinition> rules,
        List<AutomationRuleDefinition> autos,
        List<(string Id, JsonObject Doc)> playbooks,
        List<string> warnings)
    {
        var autoRewrites = new List<AutomationRuleRefactor>();
        var playbookRewrites = new List<PlaybookRefactor>();
        var scaffolds = new List<CustomDetectionScaffold>();
        var retirements = new List<CutoverRetirementItem>();

        var baseAlertRulePath = target.IsConfigured
            ? $"{target.SecurityInsightsBasePath}/alertRules"
            : "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-name>/providers/Microsoft.SecurityInsights/alertRules";

        string RuleArmId(AnalyticRuleDefinition r) => $"{baseAlertRulePath}/{DeployedNames.LiveName(r)}";

        // 1. Rules to retire (Fusion / MicrosoftSecurityIncidentCreation) & Custom Detection scaffolds for XdrOnly rules
        foreach (var r in rules)
        {
            var kind = r.Kind ?? "";
            if (kind.Equals("Fusion", StringComparison.OrdinalIgnoreCase))
            {
                retirements.Add(new(r.ResolveRuleId(), r.DisplayName, "Fusion",
                    "Deactivated automatically when onboarding to the Defender portal; Defender XDR correlation replaces Fusion."));
                continue;
            }
            if (kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase))
            {
                retirements.Add(new(r.ResolveRuleId(), r.DisplayName, "MicrosoftSecurityIncidentCreation",
                    "Unsupported in the Defender portal and causes duplicate incidents during transition; use Defender XDR native incident sync + alert tuning."));
                continue;
            }

            if (string.IsNullOrWhiteSpace(r.Query)) continue;
            var tables = KqlDependencyExtractor.Extract(r.Query).Tables;
            if (tables.Count > 0 && tables.All(XdrTables.Contains))
            {
                var gaps = CollectCustomDetectionGaps(r);
                var payload = BuildCustomDetectionScaffoldPayload(r, gaps);
                var file = $"{SafeFileSlug(r.DisplayName)}-{ShortId(r.ResolveRuleId())}.defender.json";
                scaffolds.Add(new(r.ResolveRuleId(), r.DisplayName, file, gaps, payload));
            }
        }

        // 2. Rewrite brittle Automation Rules
        foreach (var a in autos)
        {
            var changes = new List<string>();
            var manualNotes = new List<string>();
            var newConditions = new List<AutomationRuleCondition>();

            foreach (var c in a.Conditions)
            {
                if (!string.IsNullOrWhiteSpace(c.RawJson))
                {
                    // Check raw JSON for brittle properties
                    var raw = c.RawJson;
                    if (raw.Contains("IncidentTitle", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("IncidentProviderName", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("IncidentDescription", StringComparison.OrdinalIgnoreCase))
                    {
                        manualNotes.Add("Contains nested/raw JSON condition referencing IncidentTitle, IncidentProviderName, or IncidentDescription; review and replace with IncidentRelatedAnalyticRuleIds.");
                    }
                    newConditions.Add(new AutomationRuleCondition { RawJson = c.RawJson });
                    continue;
                }

                var prop = c.PropertyName ?? "";
                if (prop.Equals("IncidentTitle", StringComparison.OrdinalIgnoreCase))
                {
                    var matched = MatchRulesByTitleCondition(rules, c.Operator ?? "Equals", c.PropertyValues);
                    if (matched.Count > 0)
                    {
                        newConditions.Add(new AutomationRuleCondition
                        {
                            PropertyName = "IncidentRelatedAnalyticRuleIds",
                            Operator = "Contains",
                            PropertyValues = matched.Select(RuleArmId).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                        });
                        changes.Add($"Rewrote IncidentTitle ({c.Operator}: {string.Join(", ", c.PropertyValues)}) -> IncidentRelatedAnalyticRuleIds matching {matched.Count} rule(s): {string.Join(", ", matched.Select(m => m.DisplayName))}");
                    }
                    else
                    {
                        newConditions.Add(CloneCondition(c));
                        manualNotes.Add($"Could not match IncidentTitle condition ({c.Operator}: {string.Join(", ", c.PropertyValues)}) to any analytic rule displayName; replace manually with IncidentRelatedAnalyticRuleIds or incident tags.");
                    }
                }
                else if (prop.Equals("IncidentProviderName", StringComparison.OrdinalIgnoreCase))
                {
                    var isSentinelProvider = c.PropertyValues.Any(v => v.Contains("Sentinel", StringComparison.OrdinalIgnoreCase));
                    if (isSentinelProvider && rules.Count > 0)
                    {
                        var schedRules = rules.Where(r => r.Enabled && (string.IsNullOrWhiteSpace(r.Kind) || r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))).ToList();
                        if (schedRules.Count > 0 && schedRules.Count <= 50)
                        {
                            newConditions.Add(new AutomationRuleCondition
                            {
                                PropertyName = "IncidentRelatedAnalyticRuleIds",
                                Operator = "Contains",
                                PropertyValues = schedRules.Select(RuleArmId).ToList()
                            });
                            changes.Add($"Rewrote IncidentProviderName ({string.Join(", ", c.PropertyValues)}) -> IncidentRelatedAnalyticRuleIds ({schedRules.Count} active Sentinel rules) so Defender XDR incidents do not trigger this rule unexpectedly.");
                        }
                        else
                        {
                            newConditions.Add(CloneCondition(c));
                            manualNotes.Add("IncidentProviderName becomes 'Microsoft XDR' for all incidents after onboarding. Scope this automation rule by specific IncidentRelatedAnalyticRuleIds or incident tags.");
                        }
                    }
                    else
                    {
                        newConditions.Add(CloneCondition(c));
                        manualNotes.Add($"IncidentProviderName ({string.Join(", ", c.PropertyValues)}) changes to 'Microsoft XDR' post-onboarding; verify intended scope.");
                    }
                }
                else if (prop.Equals("IncidentDescription", StringComparison.OrdinalIgnoreCase))
                {
                    changes.Add("Removed unsupported IncidentDescription condition (SecurityIncident.Description is empty in the Defender portal).");
                    manualNotes.Add($"Removed condition on IncidentDescription ({c.Operator}: {string.Join(", ", c.PropertyValues)}). Replace with IncidentRelatedAnalyticRuleIds or alert custom details.");
                }
                else if (prop.Equals("IncidentUpdatedBySource", StringComparison.OrdinalIgnoreCase) &&
                         c.PropertyValues.Any(v => v.Contains("365", StringComparison.OrdinalIgnoreCase) || v.Contains("Defender", StringComparison.OrdinalIgnoreCase)))
                {
                    var updatedVals = c.PropertyValues.Select(v => v.Contains("365", StringComparison.OrdinalIgnoreCase) || v.Contains("Defender", StringComparison.OrdinalIgnoreCase) ? "Other" : v).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    newConditions.Add(new AutomationRuleCondition { PropertyName = c.PropertyName ?? "IncidentUpdatedBySource", Operator = c.Operator ?? "Equals", PropertyValues = updatedVals });
                    changes.Add("Rewrote IncidentUpdatedBySource 'Microsoft 365 Defender' -> 'Other' for Defender portal compatibility.");
                }
                else
                {
                    newConditions.Add(CloneCondition(c));
                }
            }

            if (changes.Count > 0 || manualNotes.Count > 0)
            {
                var copy = new AutomationRuleDefinition
                {
                    Id = a.Id,
                    DisplayName = a.DisplayName,
                    Order = a.Order,
                    Enabled = a.Enabled,
                    TriggersOn = a.TriggersOn,
                    TriggersWhen = a.TriggersWhen,
                    ExpirationTimeUtc = a.ExpirationTimeUtc,
                    Conditions = newConditions,
                    Actions = [.. a.Actions],
                    SourcePath = a.SourcePath
                };
                autoRewrites.Add(new(a.ResolveRuleId(), a.DisplayName, a.SourcePath, changes, manualNotes, copy));
            }
        }

        // 3. Rewrite Logic App playbooks (localised trigger keys & UPN prefix-safe AccountName matching)
        var triggerUsage = autos
            .SelectMany(a => a.Actions.Where(x => x.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(x.LogicAppResourceId)).Select(x => (Id: x.LogicAppResourceId!, IsAlert: a.TriggersOn.Equals("Alerts", StringComparison.OrdinalIgnoreCase))))
            .GroupBy(x => x.Id, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Any(x => x.IsAlert), StringComparer.OrdinalIgnoreCase);

        foreach (var (pid, wf) in playbooks)
        {
            var cloned = (JsonObject)wf.DeepClone();
            var changes = new List<string>();
            var manualNotes = new List<string>();
            var connections = DoctorService.Connections(cloned["properties"]);

            if (cloned["properties"]?["definition"]?["triggers"] is JsonObject triggers)
            {
                var toRename = new List<(string OldKey, string NewKey)>();
                foreach (var (tKey, tVal) in triggers)
                {
                    if (tVal is not JsonObject tObj || !DoctorService.UsesConnector(tObj["inputs"], connections, "azuresentinel")) continue;
                    var path = TryStr(tObj["inputs"]?["path"]) ?? "";
                    var expected = path.StartsWith("/subscribe", StringComparison.OrdinalIgnoreCase) || (triggerUsage.TryGetValue(pid, out var isAlert) && isAlert && !path.StartsWith("/incident-creation", StringComparison.OrdinalIgnoreCase))
                        ? DoctorService.AlertTriggerName
                        : DoctorService.IncidentTriggerName;
                    if (!tKey.StartsWith(expected, StringComparison.Ordinal) &&
                        !tKey.StartsWith("When_Azure_Sentinel_", StringComparison.Ordinal) &&
                        !tKey.StartsWith("When_a_response_to_an_Azure_Sentinel_", StringComparison.Ordinal))
                    {
                        toRename.Add((tKey, expected));
                    }
                }
                foreach (var (oldKey, newKey) in toRename)
                {
                    var node = triggers[oldKey]!.DeepClone();
                    triggers.Remove(oldKey);
                    triggers[newKey] = node;
                    changes.Add($"Renamed localised Sentinel trigger '{oldKey}' -> '{newKey}' so the Defender automation-rule picker discovers this playbook.");
                }
            }

            // Patch brittle AccountName == UPN expressions inside definition JSON
            var rawJson = cloned.ToJsonString();
            var patchedJson = PatchUpnEqualsExpressions(rawJson, changes);
            if (!string.Equals(rawJson, patchedJson, StringComparison.Ordinal))
            {
                try { cloned = (JsonObject)JsonNode.Parse(patchedJson)!; }
                catch { manualNotes.Add("Attempted UPN comparison rewrite produced non-parseable JSON; review AccountName comparisons manually."); }
            }
            else if (UpnMismatchRegex().IsMatch(rawJson))
            {
                manualNotes.Add("Playbook references both AccountName and UserPrincipalName; verify comparisons handle UPN prefix vs full UPN after Defender XDR normalisation.");
            }

            if (rawJson.Contains("IncidentDescription", StringComparison.OrdinalIgnoreCase))
                manualNotes.Add("Playbook reads IncidentDescription, which is empty after Defender portal onboarding; switch to alert description or custom details.");

            if (changes.Count > 0 || manualNotes.Count > 0)
                playbookRewrites.Add(new(pid, Leaf(pid), changes, manualNotes, cloned));
        }

        return new CutoverRefactorPlan(targetName, DateTimeOffset.UtcNow, autoRewrites, playbookRewrites, scaffolds, retirements, warnings);
    }

    public static string RenderPreflightMarkdown(CutoverPreflightReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Sentinel-to-Defender Cutover Preflight: `{report.TargetName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Generated:** {report.GeneratedAt:u}");
        sb.AppendLine($"- **Status:** {(report.ReadyForCutover ? "READY (no blocking errors)" : $"BLOCKED ({report.ErrorCount} error(s), {report.WarningCount} warning(s))")}");
        sb.AppendLine($"- **XDR-only rules (custom detection candidates):** {report.Candidates.Count(c => c.Classification == XdrRuleClassification.XdrOnly)}");
        sb.AppendLine($"- **Mixed XDR + Sentinel rules:** {report.Candidates.Count(c => c.Classification == XdrRuleClassification.Mixed)}");
        sb.AppendLine($"- **Active Defender connectors:** {(report.ActiveDefenderConnectors.Count == 0 ? "none detected" : string.Join(", ", report.ActiveDefenderConnectors))}");
        sb.AppendLine();

        if (report.Findings.Count > 0)
        {
            sb.AppendLine("## Findings");
            sb.AppendLine("| Severity | Code | Area | Subject | Detail | Fix |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var f in report.Findings.OrderBy(x => x.Severity switch { "Error" => 0, "Warning" => 1, _ => 2 }))
                sb.AppendLine($"| {Md(f.Severity)} | `{Md(f.Code)}` | {Md(f.Area)} | {Md(f.Subject)} | {Md(f.Message)} | {Md(f.Fix)} |");
            sb.AppendLine();
        }

        if (report.Candidates.Count > 0)
        {
            sb.AppendLine("## Rules Reading Defender XDR Tables");
            sb.AppendLine("| Rule | Classification | Enabled | XDR Tables | Suggested XDR Schedule | Gaps |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var c in report.Candidates)
                sb.AppendLine($"| {Md(c.DisplayName)} | `{c.Classification}` | {(c.Enabled ? "yes" : "no")} | {Md(string.Join(", ", c.XdrTables))} | `{c.SuggestedSchedule}` | {Md(string.Join("; ", c.MigrationGaps))} |");
        }
        return sb.ToString();
    }

    public static string RenderRefactorMarkdown(CutoverRefactorPlan plan)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Sentinel-to-Defender Cutover Refactor Plan: `{plan.TargetName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Automation rule rewrites:** {plan.AutomationRewrites.Count}");
        sb.AppendLine($"- **Logic App playbook rewrites:** {plan.PlaybookRewrites.Count}");
        sb.AppendLine($"- **Defender custom detection scaffolds (disabled):** {plan.CustomDetectionScaffolds.Count}");
        sb.AppendLine($"- **Rules to retire before onboarding:** {plan.RulesToRetire.Count}");
        sb.AppendLine();

        if (plan.RulesToRetire.Count > 0)
        {
            sb.AppendLine("## Rules to Retire (Remove from Git)");
            foreach (var r in plan.RulesToRetire)
                sb.AppendLine($"- **{Md(r.DisplayName)}** (`{r.Kind}`, `{r.RuleId}`): {Md(r.Reason)}");
            sb.AppendLine();
        }
        if (plan.AutomationRewrites.Count > 0)
        {
            sb.AppendLine("## Automation Rule Rewrites");
            foreach (var a in plan.AutomationRewrites)
            {
                sb.AppendLine($"### {Md(a.DisplayName)}");
                foreach (var c in a.Changes) sb.AppendLine($"- Rewrote: {Md(c)}");
                foreach (var m in a.ManualReviewNotes) sb.AppendLine($"- Manual review: {Md(m)}");
            }
            sb.AppendLine();
        }
        if (plan.PlaybookRewrites.Count > 0)
        {
            sb.AppendLine("## Playbook Rewrites");
            foreach (var p in plan.PlaybookRewrites)
            {
                sb.AppendLine($"### {Md(p.Name)}");
                foreach (var c in p.Changes) sb.AppendLine($"- Rewrote: {Md(c)}");
                foreach (var m in p.ManualReviewNotes) sb.AppendLine($"- Manual review: {Md(m)}");
            }
            sb.AppendLine();
        }
        if (plan.CustomDetectionScaffolds.Count > 0)
        {
            sb.AppendLine("## Defender XDR Custom Detection Drafts (All Disabled by Default)");
            foreach (var s in plan.CustomDetectionScaffolds)
                sb.AppendLine($"- `{s.SuggestedFileName}` ({Md(s.DisplayName)}) — gaps: {(s.MigrationGaps.Count == 0 ? "none" : Md(string.Join("; ", s.MigrationGaps)))}");
        }
        return sb.ToString();
    }

    internal static List<string> CollectCustomDetectionGaps(AnalyticRuleDefinition r)
    {
        var gaps = new List<string>();
        if (r.SuppressionEnabled)
            gaps.Add("Sentinel suppression is not available on Defender custom detections.");
        if (!r.IncidentConfiguration.CreateIncident)
            gaps.Add("Alert-only (createIncident: false) is not supported; Defender custom detections always raise alerts into incidents.");
        if (r.IncidentConfiguration.GroupingConfiguration.Enabled)
            gaps.Add("Alert grouping is portal-only preview (not configurable via Graph v1.0).");
        if (!string.IsNullOrWhiteSpace(r.Description) && r.Description.Contains("#DONT_CORR#", StringComparison.OrdinalIgnoreCase))
            gaps.Add("#DONT_CORR# correlation exclusion must be configured in the Defender portal.");
        if (!string.IsNullOrWhiteSpace(r.Query) && r.Query.Contains("_GetWatchlist", StringComparison.OrdinalIgnoreCase))
            gaps.Add("Query calls _GetWatchlist(), which is Sentinel-only and unavailable in Defender Advanced Hunting.");
        if (r.TriggerThreshold > 0)
            gaps.Add($"TriggerThreshold > {r.TriggerThreshold} must be expressed inside KQL (e.g. summarize/where) for Defender custom detections.");
        if (!string.IsNullOrWhiteSpace(r.QueryPeriod) && !string.IsNullOrWhiteSpace(r.QueryFrequency) &&
            !r.QueryPeriod.Equals(r.QueryFrequency, StringComparison.OrdinalIgnoreCase))
            gaps.Add($"Lookback ({r.QueryPeriod}) differs from frequency ({r.QueryFrequency}); Defender Graph v1.0 uses a fixed lookback per schedule.");
        return gaps;
    }

    internal static string MapToDefenderSchedule(AnalyticRuleDefinition r)
    {
        if (r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase)) return "PT0S";
        if (!ContentValidator.TryParseIsoDuration(r.QueryFrequency, out var ts)) return "PT1H";
        if (ts <= TimeSpan.FromMinutes(15)) return "PT0S";
        if (ts <= TimeSpan.FromHours(1)) return "PT1H";
        if (ts <= TimeSpan.FromHours(3)) return "PT3H";
        if (ts <= TimeSpan.FromHours(12)) return "PT12H";
        return "P1D";
    }

    private static JsonObject BuildCustomDetectionScaffoldPayload(AnalyticRuleDefinition r, List<string> gaps)
    {
        var frequency = MapToDefenderSchedule(r);
        var techniques = new JsonArray();
        foreach (var tech in r.Techniques) techniques.Add(tech);
        var note = gaps.Count == 0
            ? r.Description ?? ""
            : $"{r.Description}\n\n[Drover cutover scaffold notes: {string.Join(" | ", gaps)}]".Trim();

        return new JsonObject
        {
            ["displayName"] = r.DisplayName,
            ["description"] = note,
            ["status"] = DefenderDetectionDefinition.StatusDisabled,
            ["queryCondition"] = new JsonObject { ["queryText"] = r.Query },
            ["schedule"] = new JsonObject { ["frequency"] = frequency },
            ["detectionAction"] = new JsonObject
            {
                ["alertTemplate"] = new JsonObject
                {
                    ["title"] = r.DisplayName,
                    ["description"] = note,
                    ["severity"] = r.Severity.ToLowerInvariant() switch { "high" => "high", "medium" => "medium", "low" => "low", _ => "informational" },
                    ["category"] = r.Tactics.FirstOrDefault() ?? "SuspiciousActivity",
                    ["mitreTechniques"] = techniques,
                    ["impactedAssets"] = new JsonArray()
                },
                ["organizationalScope"] = null,
                ["automatedActions"] = new JsonObject()
            }
        };
    }

    private static List<AnalyticRuleDefinition> MatchRulesByTitleCondition(List<AnalyticRuleDefinition> rules, string op, List<string> values)
    {
        if (values.Count == 0) return [];
        var normalizedOp = (op ?? "Equals").Trim();
        return rules.Where(r =>
        {
            var dn = r.DisplayName ?? "";
            return normalizedOp.ToLowerInvariant() switch
            {
                "equals" => values.Any(v => dn.Equals(v, StringComparison.OrdinalIgnoreCase)),
                "contains" => values.Any(v => dn.Contains(v, StringComparison.OrdinalIgnoreCase)),
                "startswith" => values.Any(v => dn.StartsWith(v, StringComparison.OrdinalIgnoreCase)),
                "endswith" => values.Any(v => dn.EndsWith(v, StringComparison.OrdinalIgnoreCase)),
                _ => false
            };
        }).ToList();
    }

    private static AutomationRuleCondition CloneCondition(AutomationRuleCondition c) => new()
    {
        PropertyName = c.PropertyName ?? "",
        Operator = c.Operator ?? "Equals",
        PropertyValues = [.. c.PropertyValues],
        RawJson = c.RawJson
    };

    private static string? TryStr(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static string Leaf(string? id) => string.IsNullOrWhiteSpace(id) ? "(unknown)" : id.TrimEnd('/').Split('/')[^1];
    private static string FirstLine(string s) { var i = s.IndexOfAny(['\r', '\n']); return i < 0 ? s : s[..i]; }
    private static string Md(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
    private static string ShortId(string id) => id.Length <= 8 ? SafeFileSlug(id) : SafeFileSlug(id[..8]);
    private static string SafeFileSlug(string s) => new string(s.Select(ch => char.IsLetterOrDigit(ch) ? char.ToLowerInvariant(ch) : '-').ToArray()).Trim('-') is { Length: > 0 } slug ? slug : "rule";

    [GeneratedRegex(@"(AccountName|AccountCustomEntity)[\s\S]{0,160}(UserPrincipalName|@)", RegexOptions.IgnoreCase)]
    private static partial Regex UpnMismatchRegex();

    /// <summary>
    /// Balanced-parenthesis rewriter for Logic App <c>equals(arg1, arg2)</c> calls where one side references AccountName
    /// and the other references UserPrincipalName/UPN (handles nested calls like <c>triggerBody()?['AccountName']</c>).
    /// </summary>
    private static string PatchUpnEqualsExpressions(string json, List<string> changes)
    {
        var sb = new StringBuilder(json.Length);
        var i = 0;
        while (i < json.Length)
        {
            var idx = json.IndexOf("equals(", i, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) { sb.Append(json, i, json.Length - i); break; }
            sb.Append(json, i, idx - i);
            var start = idx + "equals(".Length;
            var depth = 1;
            var commaPos = -1;
            var j = start;
            var inSingle = false;
            while (j < json.Length && depth > 0)
            {
                var ch = json[j];
                if (ch == '\'') inSingle = !inSingle;
                else if (!inSingle)
                {
                    if (ch == '(') depth++;
                    else if (ch == ')') depth--;
                    else if (ch == ',' && depth == 1 && commaPos < 0) commaPos = j;
                }
                j++;
            }
            if (depth == 0 && commaPos > start)
            {
                var arg1 = json[start..commaPos].Trim();
                var arg2 = json[(commaPos + 1)..(j - 1)].Trim();
                var isAccountUpn =
                    (arg1.Contains("AccountName", StringComparison.OrdinalIgnoreCase) && (arg2.Contains("UserPrincipalName", StringComparison.OrdinalIgnoreCase) || arg2.Contains("upn", StringComparison.OrdinalIgnoreCase))) ||
                    (arg2.Contains("AccountName", StringComparison.OrdinalIgnoreCase) && (arg1.Contains("UserPrincipalName", StringComparison.OrdinalIgnoreCase) || arg1.Contains("upn", StringComparison.OrdinalIgnoreCase)));
                if (isAccountUpn && !arg1.Contains("split(", StringComparison.OrdinalIgnoreCase) && !arg2.Contains("split(", StringComparison.OrdinalIgnoreCase))
                {
                    var original = json[idx..j];
                    var rewritten = $"equals(toLower(split({arg1}, '@')[0]), toLower(split({arg2}, '@')[0]))";
                    changes.Add($"Patched UPN-sensitive expression '{original}' to prefix-safe toLower(split(..., '@')[0]) comparison.");
                    sb.Append(rewritten);
                    i = j;
                    continue;
                }
            }
            sb.Append("equals(");
            i = start;
        }
        return sb.ToString();
    }
}
