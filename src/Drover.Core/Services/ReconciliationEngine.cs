using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed record DiffResult(PlanOperation Operation, string Reason);

public static class ReconciliationEngine
{
    private static readonly JsonSerializerOptions CompactJson = new() { WriteIndented = false };
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };
    private static readonly DiffResult InSyncResult = new(PlanOperation.Unchanged, "In sync");

    private static void Mark(ref List<string>? list, string field) => (list ??= new(4)).Add(field);

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static DiffResult DiffAnalyticRule(AnalyticRuleDefinition cur, AnalyticRuleDefinition des)
    {
        var curKind = string.IsNullOrWhiteSpace(cur.Kind) ? "Scheduled" : cur.Kind;
        var desKind = string.IsNullOrWhiteSpace(des.Kind) ? "Scheduled" : des.Kind;
        if (!curKind.Equals(desKind, StringComparison.OrdinalIgnoreCase))
            return new(PlanOperation.Replace, $"Kind changed ({curKind} -> {desKind}); requires delete + create");

        List<string>? changed = null;
        if (!NormEqual(cur.DisplayName, des.DisplayName)) Mark(ref changed, "displayName");
        if (!NormEqual(cur.Description, des.Description)) Mark(ref changed, "description");
        if (cur.Enabled != des.Enabled) Mark(ref changed, "enabled");

        var isMsic = curKind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        if (!isMsic)
        {
            if (!ReferenceEquals(cur.Severity, des.Severity) && !SentinelPayloadBuilder.NormalizeSeverity(cur.Severity).Equals(SentinelPayloadBuilder.NormalizeSeverity(des.Severity), StringComparison.Ordinal)) Mark(ref changed, "severity");
            if (!OrDefEqual(cur.SuppressionDuration, des.SuppressionDuration, "PT5H")) Mark(ref changed, "suppressionDuration");
            if (cur.SuppressionEnabled != des.SuppressionEnabled) Mark(ref changed, "suppressionEnabled");
            if ((cur.HasIncidentConfig || des.HasIncidentConfig) && !IncidentConfigEqual(cur.IncidentConfiguration, des.IncidentConfiguration)) Mark(ref changed, "incidentConfiguration");
        }
        if (curKind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase))
        {
            if (!NormEqual(cur.Query, des.Query)) Mark(ref changed, "query");
            if (!OrDefEqual(cur.QueryFrequency, des.QueryFrequency, "PT1H")) Mark(ref changed, "queryFrequency");
            if (!OrDefEqual(cur.QueryPeriod, des.QueryPeriod, "PT1H")) Mark(ref changed, "queryPeriod");
            if (!OrDefEqual(cur.TriggerOperator, des.TriggerOperator, "GreaterThan")) Mark(ref changed, "triggerOperator");
            if (cur.TriggerThreshold != des.TriggerThreshold) Mark(ref changed, "triggerThreshold");
            if (!OrDefEqual(cur.EventGroupingAggregationKind, des.EventGroupingAggregationKind, "SingleAlert")) Mark(ref changed, "eventGroupingSettings");
        }
        else if (curKind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            if (!NormEqual(cur.Query, des.Query)) Mark(ref changed, "query");
            if (!OrDefEqual(cur.EventGroupingAggregationKind, des.EventGroupingAggregationKind, "SingleAlert")) Mark(ref changed, "eventGroupingSettings");
        }
        else if (isMsic)
        {
            if (!NormEqual(cur.ProductFilter, des.ProductFilter)) Mark(ref changed, "productFilter");
            if (!SetEqualCI(cur.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity), des.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity))) Mark(ref changed, "severitiesFilter");
            if (!ListSetEqualCI(cur.DisplayNamesFilter, des.DisplayNamesFilter)) Mark(ref changed, "displayNamesFilter");
            if (!ListSetEqualCI(cur.DisplayNamesExcludeFilter, des.DisplayNamesExcludeFilter)) Mark(ref changed, "displayNamesExcludeFilter");
        }

        if ((cur.HasTactics || des.HasTactics) && !ListSetEqualCI(cur.HasTactics ? cur.Tactics : [], des.HasTactics ? des.Tactics : [])) Mark(ref changed, "tactics");
        if (cur.HasTechniques || des.HasTechniques || cur.HasSubTechniques || des.HasSubTechniques)
        {
            var curRaw = cur.HasTechniques ? cur.Techniques : [];
            var desRaw = des.HasTechniques ? des.Techniques : [];
            if (!cur.HasSubTechniques && !des.HasSubTechniques && !HasDot(curRaw) && !HasDot(desRaw) && ListSetEqualCI(curRaw, desRaw)) { }
            else
            {
                var (curTechs, curSubs) = SentinelPayloadBuilder.SplitTechniques(curRaw, cur.HasSubTechniques ? cur.SubTechniques : []);
                var (desTechs, desSubs) = SentinelPayloadBuilder.SplitTechniques(desRaw, des.HasSubTechniques ? des.SubTechniques : []);
                var curSet = new HashSet<string>(curTechs, StringComparer.OrdinalIgnoreCase);
                if (!SetEqualCI(curTechs, desTechs.Where(t => curSet.Contains(t) || MitreAttackMatrix.IsSentinelSupportedTechniqueId(t)))) Mark(ref changed, "techniques");
                if (cur.HasSubTechniques && !ListSetEqualCI(curSubs, desSubs)) Mark(ref changed, "subTechniques");
            }
        }
        if ((cur.HasEntityMappings || des.HasEntityMappings) && !EntityMappingsEqual(cur.HasEntityMappings ? cur.EntityMappings : [], des.HasEntityMappings ? des.EntityMappings : [])) Mark(ref changed, "entityMappings");
        if ((cur.HasCustomDetails || des.HasCustomDetails) && !DictEqual(cur.HasCustomDetails ? cur.CustomDetails : null, des.HasCustomDetails ? des.CustomDetails : null, false)) Mark(ref changed, "customDetails");
        if ((cur.AlertDetailsOverride is not null || des.AlertDetailsOverride is not null) && !AlertDetailsOverrideEqual(cur.AlertDetailsOverride, des.AlertDetailsOverride)) Mark(ref changed, "alertDetailsOverride");

        if (changed is null) return InSyncResult;
        var summary = changed.Count == 1 ? changed[0] : changed.Count <= 6 ? string.Join(", ", changed) : $"{string.Join(", ", changed.GetRange(0, 6))} (+{changed.Count - 6} more)";
        return new(PlanOperation.Update, $"Changed: {summary}");
    }

    public static DiffResult DiffAutomationRule(AutomationRuleDefinition cur, AutomationRuleDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildAutomationRulePayload(cur), SentinelPayloadBuilder.BuildAutomationRulePayload(des));
    public static DiffResult DiffHuntingQuery(HuntingQueryDefinition cur, HuntingQueryDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildHuntingQueryPayload(cur), SentinelPayloadBuilder.BuildHuntingQueryPayload(des));
    public static DiffResult DiffParser(KqlParserDefinition cur, KqlParserDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildKqlParserPayload(cur), SentinelPayloadBuilder.BuildKqlParserPayload(des));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static DiffResult DiffWorkbook(WorkbookDefinition cur, WorkbookDefinition des, SentinelWorkspaceTarget target)
    {
        List<string>? changed = null;
        if (!string.Equals(cur.DisplayName, des.DisplayName, StringComparison.Ordinal)) Mark(ref changed, "displayName");
        if (!string.Equals(cur.Category, des.Category, StringComparison.OrdinalIgnoreCase)) Mark(ref changed, "category");
        if (!string.Equals(cur.Version, des.Version, StringComparison.OrdinalIgnoreCase)) Mark(ref changed, "version");
        if (!ReferenceEquals(cur.SerializedData, des.SerializedData) && !string.Equals(cur.SerializedData, des.SerializedData, StringComparison.Ordinal) && !string.Equals(NormalizeJsonString(cur.SerializedData), NormalizeJsonString(des.SerializedData), StringComparison.Ordinal)) Mark(ref changed, "serializedData");
        if ((cur.Tags.Count > 0 || des.Tags.Count > 0) && !DictEqual(cur.Tags, des.Tags, true)) Mark(ref changed, "tags");
        return changed is null ? InSyncResult : new(PlanOperation.Update, $"Changed: {string.Join(", ", changed)}");
    }

    public static DiffResult DiffWatchlist(WatchlistMetadataInfo cur, WatchlistDefinition des)
    {
        if (!string.IsNullOrWhiteSpace(cur.ItemsSearchKey) && !cur.ItemsSearchKey.Equals(des.ItemsSearchKey, StringComparison.OrdinalIgnoreCase))
            return new(PlanOperation.Replace, $"Immutable itemsSearchKey changed ({cur.ItemsSearchKey} -> {des.ItemsSearchKey}); requires delete + create");
        if (des.Items.Count == 0 && string.Equals(cur.DisplayName, string.IsNullOrWhiteSpace(des.DisplayName) ? des.Alias : des.DisplayName, StringComparison.Ordinal) && string.Equals(cur.Description, des.Description ?? "", StringComparison.Ordinal) && ListSetEqualCI(cur.Labels, des.Labels))
            return InSyncResult;
        return new(PlanOperation.Update, $"Delta sync {des.Items.Count} item(s)");
    }

    private static DiffResult DiffPayloads(JsonObject left, JsonObject right) { var d = ComparePropertyMaps(left["properties"] as JsonObject, right["properties"] as JsonObject); return d.Count == 0 ? InSyncResult : new(PlanOperation.Update, $"Changed: {string.Join(", ", d)}"); }

    private static bool NormEqual(string? a, string? b)
    {
        if (ReferenceEquals(a, b)) return true;
        var sa = (a ?? "").AsSpan().Trim(); var sb = (b ?? "").AsSpan().Trim();
        if (sa.Equals(sb, StringComparison.Ordinal)) return true;
        return (sa.Contains('\r') || sb.Contains('\r')) && string.Equals((a ?? "").Replace("\r\n", "\n").Trim(), (b ?? "").Replace("\r\n", "\n").Trim(), StringComparison.Ordinal);
    }

    private static bool OrDefEqual(string? a, string? b, string def) =>
        ReferenceEquals(a, b) || (string.IsNullOrWhiteSpace(a) ? def.AsSpan() : a.AsSpan().Trim()).Equals(string.IsNullOrWhiteSpace(b) ? def.AsSpan() : b.AsSpan().Trim(), StringComparison.Ordinal);

    private static bool HasDot(IReadOnlyList<string> list) { for (var i = 0; i < list.Count; i++) if (list[i].Contains('.')) return true; return false; }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static bool ListSetEqualCI(IReadOnlyList<string> a, IReadOnlyList<string> b)
    {
        if (a.Count == 0 && b.Count == 0) return true;
        if (a.Count <= 8 && b.Count <= 8)
        {
            for (var i = 0; i < a.Count; i++) { var sa = a[i].AsSpan().Trim(); if (sa.IsEmpty) continue; var ok = false; for (var j = 0; j < b.Count; j++) if (sa.Equals(b[j].AsSpan().Trim(), StringComparison.OrdinalIgnoreCase)) { ok = true; break; } if (!ok) return false; }
            for (var j = 0; j < b.Count; j++) { var sb = b[j].AsSpan().Trim(); if (sb.IsEmpty) continue; var ok = false; for (var i = 0; i < a.Count; i++) if (sb.Equals(a[i].AsSpan().Trim(), StringComparison.OrdinalIgnoreCase)) { ok = true; break; } if (!ok) return false; }
            return true;
        }
        return SetEqualCI(a, b);
    }

    private static bool SetEqualCI(IEnumerable<string> a, IEnumerable<string> b)
    {
        var sa = new HashSet<string>(StringComparer.OrdinalIgnoreCase); foreach (var x in a) if (!string.IsNullOrWhiteSpace(x)) sa.Add(x.Trim());
        var sb = new HashSet<string>(StringComparer.OrdinalIgnoreCase); foreach (var x in b) if (!string.IsNullOrWhiteSpace(x)) sb.Add(x.Trim());
        return sa.Count == sb.Count && sa.SetEquals(sb);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static bool DictEqual(Dictionary<string, string>? a, Dictionary<string, string>? b, bool ignoreHidden)
    {
        int ca = a?.Count ?? 0, cb = b?.Count ?? 0;
        if (ca == 0 && cb == 0) return true;
        if (!ignoreHidden && ca != cb) return false;
        int countA = 0, countB = 0;
        if (a is not null)
            foreach (var (k, v) in a)
            {
                if (ignoreHidden && k.StartsWith("hidden-", StringComparison.OrdinalIgnoreCase)) continue;
                countA++;
                if (b is null || !TryGetCI(b, k, out var bv) || !v.AsSpan().Trim().Equals((bv ?? "").AsSpan().Trim(), StringComparison.Ordinal)) return false;
            }
        if (b is not null) foreach (var (k, _) in b) if (!(ignoreHidden && k.StartsWith("hidden-", StringComparison.OrdinalIgnoreCase))) countB++;
        return countA == countB;
    }

    private static bool TryGetCI(Dictionary<string, string> d, string key, out string? val) { if (d.TryGetValue(key, out val)) return true; foreach (var (k, v) in d) if (k.Equals(key, StringComparison.OrdinalIgnoreCase)) { val = v; return true; } val = null; return false; }

    private static bool EntityMappingsEqual(List<EntityMappingDefinition> a, List<EntityMappingDefinition> b)
    {
        if (a.Count != b.Count) return false;
        for (var i = 0; i < a.Count; i++)
        {
            if (!string.Equals(a[i].EntityType, b[i].EntityType, StringComparison.Ordinal) || a[i].FieldMappings.Count != b[i].FieldMappings.Count) return false;
            for (var j = 0; j < a[i].FieldMappings.Count; j++)
                if (!string.Equals(a[i].FieldMappings[j].Identifier, b[i].FieldMappings[j].Identifier, StringComparison.Ordinal) || !string.Equals(a[i].FieldMappings[j].ColumnName, b[i].FieldMappings[j].ColumnName, StringComparison.Ordinal)) return false;
        }
        return true;
    }

    private static bool AlertDetailsOverrideEqual(AlertDetailsOverrideDefinition? a, AlertDetailsOverrideDefinition? b)
    {
        static bool Empty(AlertDetailsOverrideDefinition? x) => x is null || (string.IsNullOrWhiteSpace(x.AlertDisplayNameFormat) && string.IsNullOrWhiteSpace(x.AlertDescriptionFormat) && string.IsNullOrWhiteSpace(x.AlertTacticsColumnName) && string.IsNullOrWhiteSpace(x.AlertSeverityColumnName));
        if (Empty(a) && Empty(b)) return true;
        if (Empty(a) || Empty(b)) return false;
        return string.Equals(a!.AlertDisplayNameFormat ?? "", b!.AlertDisplayNameFormat ?? "", StringComparison.Ordinal) && string.Equals(a.AlertDescriptionFormat ?? "", b.AlertDescriptionFormat ?? "", StringComparison.Ordinal) && string.Equals(a.AlertTacticsColumnName ?? "", b.AlertTacticsColumnName ?? "", StringComparison.Ordinal) && string.Equals(a.AlertSeverityColumnName ?? "", b.AlertSeverityColumnName ?? "", StringComparison.Ordinal);
    }

    private static bool IncidentConfigEqual(IncidentConfigurationDefinition a, IncidentConfigurationDefinition b)
    {
        if (a.CreateIncident != b.CreateIncident) return false;
        if (!a.HasGrouping && !b.HasGrouping) return true;
        var ga = a.GroupingConfiguration; var gb = b.GroupingConfiguration;
        return ga.Enabled == gb.Enabled && ga.ReopenClosedIncident == gb.ReopenClosedIncident && OrDefEqual(ga.LookbackDuration, gb.LookbackDuration, "PT5H") && OrDefEqual(ga.MatchingMethod, gb.MatchingMethod, "AllEntities") && ((!ga.HasGroupLists && !gb.HasGroupLists) || (ListSetEqualCI(ga.GroupByEntities, gb.GroupByEntities) && ListSetEqualCI(ga.GroupByAlertDetails, gb.GroupByAlertDetails) && ListSetEqualCI(ga.GroupByCustomDetails, gb.GroupByCustomDetails)));
    }

    private static List<string> ComparePropertyMaps(JsonObject? left, JsonObject? right)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (left is not null) foreach (var (k, _) in left) keys.Add(k);
        if (right is not null) foreach (var (k, _) in right) keys.Add(k);
        var diffs = new List<string>();
        foreach (var key in keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            var lVal = TryGetCI(left, key); var rVal = TryGetCI(right, key);
            if (IsEmpty(lVal) && IsEmpty(rVal)) continue;
            if (!string.Equals(CanonicalizeNode(lVal), CanonicalizeNode(rVal), StringComparison.Ordinal)) diffs.Add(key);
        }
        return diffs;
    }

    private static bool IsEmpty(JsonNode? n) => n switch { null => true, JsonArray a => a.Count == 0, JsonObject o => o.Count == 0, JsonValue v when v.TryGetValue<string>(out var s) => string.IsNullOrWhiteSpace(s), _ => false };
    private static JsonNode? TryGetCI(JsonObject? o, string k) { if (o is null) return null; if (o.TryGetPropertyValue(k, out var ex)) return ex; foreach (var (p, v) in o) if (p.Equals(k, StringComparison.OrdinalIgnoreCase)) return v; return null; }
    private static string NormalizeJsonString(string raw) { if (string.IsNullOrWhiteSpace(raw)) return "{}"; try { return CanonicalizeNode(JsonNode.Parse(raw)); } catch { return raw.Trim(); } }
    public static string CanonicalizeNode(JsonNode? node) { var sb = new StringBuilder(128); AppendCanonical(sb, node); return sb.ToString(); }

    private static void AppendCanonical(StringBuilder sb, JsonNode? node)
    {
        if (node is null) { sb.Append("null"); return; }
        if (node is JsonValue v) { sb.Append(v.TryGetValue<string>(out var s) ? JsonSerializer.Serialize(s.Replace("\r\n", "\n").Trim(), CompactJson) : v.ToJsonString(CompactJson)); return; }
        if (node is JsonArray arr) { sb.Append('['); for (var i = 0; i < arr.Count; i++) { if (i > 0) sb.Append(','); AppendCanonical(sb, arr[i]); } sb.Append(']'); return; }
        if (node is JsonObject obj) { sb.Append('{'); var first = true; foreach (var (k, val) in obj.Where(kv => kv.Value is not null).OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)) { if (!first) sb.Append(','); first = false; sb.Append(JsonSerializer.Serialize(k, CompactJson)).Append(':'); AppendCanonical(sb, val); } sb.Append('}'); return; }
        sb.Append(node.ToJsonString(CompactJson));
    }

    public static string ComputeSha256Hex(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
    private static string ComputeHmacHex(string secret, string payload) { using var h = new HMACSHA256(Encoding.UTF8.GetBytes(secret)); return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant(); }

    public static SignedPlanArtifact CreateSignedPlan(DeploymentPlan plan, string bundleName, string? workspaceKey, string? hmacSecret = null)
    {
        var sha = ComputeSha256Hex($"{bundleName}|{workspaceKey}|{JsonSerializer.Serialize(plan, CompactJson)}");
        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        return new() { BundleName = bundleName, WorkspaceKey = workspaceKey, PayloadSha256 = sha, HmacSignature = string.IsNullOrWhiteSpace(secret) ? null : ComputeHmacHex(secret, $"{workspaceKey}|{sha}"), Plan = plan };
    }

    public static void SaveSignedPlan(DeploymentPlan plan, string bundleName, string? workspaceKey, string outputPath, string? hmacSecret = null) { DroverInternal.EnsureParentDir(outputPath); File.WriteAllText(Path.GetFullPath(outputPath), JsonSerializer.Serialize(CreateSignedPlan(plan, bundleName, workspaceKey, hmacSecret), PrettyJson)); }

    public static SignedPlanArtifact LoadAndVerifySignedPlan(string inputPath, string? expectedWorkspaceKey = null, string? hmacSecret = null)
    {
        var artifact = JsonSerializer.Deserialize<SignedPlanArtifact>(File.ReadAllText(inputPath)) ?? throw new InvalidOperationException($"Failed to deserialize Drover plan artifact '{inputPath}'.");
        var actualSha = ComputeSha256Hex($"{artifact.BundleName}|{artifact.WorkspaceKey}|{JsonSerializer.Serialize(artifact.Plan, CompactJson)}");
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(actualSha), Encoding.UTF8.GetBytes(artifact.PayloadSha256 ?? "")))
            throw new InvalidOperationException($"Plan artifact integrity check failed for '{inputPath}': SHA-256 digest mismatch (file may have been modified after review).");
        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        if (!string.IsNullOrWhiteSpace(secret) || !string.IsNullOrWhiteSpace(artifact.HmacSignature))
        {
            if (string.IsNullOrWhiteSpace(secret)) throw new InvalidOperationException($"Plan artifact '{inputPath}' is HMAC-signed, but no signing key was provided (set DROVER_PLAN_SIGNING_KEY).");
            if (string.IsNullOrWhiteSpace(artifact.HmacSignature)) throw new InvalidOperationException($"Signing key is configured, but plan artifact '{inputPath}' is missing an HMAC signature.");
            var expectedSig = ComputeHmacHex(secret, $"{artifact.WorkspaceKey}|{actualSha}");
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expectedSig), Encoding.UTF8.GetBytes(artifact.HmacSignature))) throw new InvalidOperationException($"Plan artifact HMAC signature verification failed for '{inputPath}'.");
        }
        if (!string.IsNullOrWhiteSpace(expectedWorkspaceKey) && (string.IsNullOrWhiteSpace(artifact.WorkspaceKey) || !expectedWorkspaceKey.Equals(artifact.WorkspaceKey, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"Plan artifact target workspace '{artifact.WorkspaceKey ?? "(offline/none)"}' does not match current target '{expectedWorkspaceKey}'.");
        return artifact;
    }

    public static DroverStateManifest LoadState(string statePath) => File.Exists(statePath) ? JsonSerializer.Deserialize<DroverStateManifest>(File.ReadAllText(statePath)) ?? new() : new();
    public static void SaveState(string statePath, DroverStateManifest state) { state.UpdatedAt = DateTimeOffset.UtcNow; DroverInternal.EnsureParentDir(statePath); File.WriteAllText(Path.GetFullPath(statePath), JsonSerializer.Serialize(state, PrettyJson)); }
    public static string BuildWorkspaceKey(SentinelWorkspaceTarget target) => $"{target.SubscriptionId}/{target.ResourceGroupName}/{target.WorkspaceName}".ToLowerInvariant();
}
