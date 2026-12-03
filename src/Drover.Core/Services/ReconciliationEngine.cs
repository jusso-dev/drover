using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed record DiffResult(PlanOperation Operation, string Reason);

public static class ReconciliationEngine
{
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false
    };

    private static readonly JsonSerializerOptions PrettyJsonOptions = new()
    {
        WriteIndented = true
    };

    public static DiffResult DiffAnalyticRule(AnalyticRuleDefinition current, AnalyticRuleDefinition desired)
    {
        var curKind = string.IsNullOrWhiteSpace(current.Kind) ? "Scheduled" : current.Kind;
        var desKind = string.IsNullOrWhiteSpace(desired.Kind) ? "Scheduled" : desired.Kind;
        if (!curKind.Equals(desKind, StringComparison.OrdinalIgnoreCase))
        {
            return new DiffResult(PlanOperation.Replace, $"Kind changed ({curKind} -> {desKind}); requires delete + create");
        }

        var curPayload = SentinelPayloadBuilder.BuildAnalyticRulePayload(current);
        var desPayload = SentinelPayloadBuilder.BuildAnalyticRulePayload(desired);

        // Sentinel API 2024-03-01 stores parent techniques only and drops subTechniques on save;
        // ignore subTechniques when the remote rule has none so rules with sub-techniques don't falsely drift.
        string[] ignoreKeys = current.SubTechniques.Count == 0
            ? ["alertRuleTemplateName", "templateVersion", "subTechniques"]
            : ["alertRuleTemplateName", "templateVersion"];

        // Also ignore desired techniques outside Sentinel's supported ATT&CK range (e.g. T1699) when the remote
        // rule does not contain them, since SentinelRestClient automatically strips unsupported techniques on PUT.
        if (curPayload["properties"] is JsonObject curProps &&
            desPayload["properties"] is JsonObject desProps &&
            desProps["techniques"] is JsonArray desTechs)
        {
            var curTechSet = (curProps["techniques"] as JsonArray)?
                .Select(x => x?.GetValue<string>())
                .OfType<string>()
                .Where(x => !string.IsNullOrWhiteSpace(x))
                .ToHashSet(StringComparer.OrdinalIgnoreCase) ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var filteredDesTechs = desTechs
                .Select(x => x?.GetValue<string>())
                .OfType<string>()
                .Where(x => !string.IsNullOrWhiteSpace(x) &&
                            (curTechSet.Contains(x) || Validation.MitreAttackMatrix.IsSentinelSupportedTechniqueId(x)))
                .Select(x => JsonValue.Create(x))
                .ToArray();

            desProps["techniques"] = new JsonArray(filteredDesTechs);
        }

        var changedFields = ComparePropertyMaps(
            curPayload["properties"] as JsonObject,
            desPayload["properties"] as JsonObject,
            ignoreKeys: ignoreKeys);

        if (changedFields.Count == 0)
        {
            return new DiffResult(PlanOperation.Unchanged, "In sync");
        }

        return new DiffResult(PlanOperation.Update, $"Changed: {string.Join(", ", changedFields.Take(6))}{(changedFields.Count > 6 ? $" (+{changedFields.Count - 6} more)" : string.Empty)}");
    }

    public static DiffResult DiffAutomationRule(AutomationRuleDefinition current, AutomationRuleDefinition desired)
    {
        var curPayload = SentinelPayloadBuilder.BuildAutomationRulePayload(current);
        var desPayload = SentinelPayloadBuilder.BuildAutomationRulePayload(desired);

        var changedFields = ComparePropertyMaps(
            curPayload["properties"] as JsonObject,
            desPayload["properties"] as JsonObject);

        return changedFields.Count == 0
            ? new DiffResult(PlanOperation.Unchanged, "In sync")
            : new DiffResult(PlanOperation.Update, $"Changed: {string.Join(", ", changedFields)}");
    }

    public static DiffResult DiffHuntingQuery(HuntingQueryDefinition current, HuntingQueryDefinition desired)
    {
        var curPayload = SentinelPayloadBuilder.BuildHuntingQueryPayload(current);
        var desPayload = SentinelPayloadBuilder.BuildHuntingQueryPayload(desired);

        var changedFields = ComparePropertyMaps(
            curPayload["properties"] as JsonObject,
            desPayload["properties"] as JsonObject);

        return changedFields.Count == 0
            ? new DiffResult(PlanOperation.Unchanged, "In sync")
            : new DiffResult(PlanOperation.Update, $"Changed: {string.Join(", ", changedFields)}");
    }

    public static DiffResult DiffParser(KqlParserDefinition current, KqlParserDefinition desired)
    {
        var curPayload = SentinelPayloadBuilder.BuildKqlParserPayload(current);
        var desPayload = SentinelPayloadBuilder.BuildKqlParserPayload(desired);

        var changedFields = ComparePropertyMaps(
            curPayload["properties"] as JsonObject,
            desPayload["properties"] as JsonObject);

        return changedFields.Count == 0
            ? new DiffResult(PlanOperation.Unchanged, "In sync")
            : new DiffResult(PlanOperation.Update, $"Changed: {string.Join(", ", changedFields)}");
    }

    public static DiffResult DiffWorkbook(WorkbookDefinition current, WorkbookDefinition desired, SentinelWorkspaceTarget target)
    {
        var changed = new List<string>();
        if (!string.Equals(current.DisplayName, desired.DisplayName, StringComparison.Ordinal))
            changed.Add("displayName");
        if (!string.Equals(current.Category, desired.Category, StringComparison.OrdinalIgnoreCase))
            changed.Add("category");
        if (!string.Equals(current.Version, desired.Version, StringComparison.OrdinalIgnoreCase))
            changed.Add("version");

        var curData = NormalizeJsonString(current.SerializedData);
        var desData = NormalizeJsonString(desired.SerializedData);
        if (!string.Equals(curData, desData, StringComparison.Ordinal))
            changed.Add("serializedData");

        // Ignore Azure system-managed hidden-* tags (e.g., hidden-title stamped automatically by Microsoft.Insights/workbooks)
        var curUserTags = current.Tags.Where(kvp => !kvp.Key.StartsWith("hidden-", StringComparison.OrdinalIgnoreCase))
            .ToDictionary(kvp => kvp.Key, kvp => kvp.Value, StringComparer.OrdinalIgnoreCase);
        var desUserTags = desired.Tags.Where(kvp => !kvp.Key.StartsWith("hidden-", StringComparison.OrdinalIgnoreCase))
            .ToDictionary(kvp => kvp.Key, kvp => kvp.Value, StringComparer.OrdinalIgnoreCase);
        var curTags = CanonicalizeNode(JsonSerializer.SerializeToNode(curUserTags));
        var desTags = CanonicalizeNode(JsonSerializer.SerializeToNode(desUserTags));
        if (!string.Equals(curTags, desTags, StringComparison.Ordinal))
            changed.Add("tags");

        return changed.Count == 0
            ? new DiffResult(PlanOperation.Unchanged, "In sync")
            : new DiffResult(PlanOperation.Update, $"Changed: {string.Join(", ", changed)}");
    }

    public static DiffResult DiffWatchlist(WatchlistMetadataInfo current, WatchlistDefinition desired)
    {
        if (!string.IsNullOrWhiteSpace(current.ItemsSearchKey) &&
            !current.ItemsSearchKey.Equals(desired.ItemsSearchKey, StringComparison.OrdinalIgnoreCase))
        {
            return new DiffResult(
                PlanOperation.Replace,
                $"Immutable itemsSearchKey changed ({current.ItemsSearchKey} -> {desired.ItemsSearchKey}); requires delete + create");
        }

        return new DiffResult(PlanOperation.Update, $"Delta sync {desired.Items.Count} item(s)");
    }

    private static List<string> ComparePropertyMaps(JsonObject? left, JsonObject? right, string[]? ignoreKeys = null)
    {
        var ignored = new HashSet<string>(ignoreKeys ?? [], StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (left is not null) foreach (var k in left.Select(p => p.Key)) keys.Add(k);
        if (right is not null) foreach (var k in right.Select(p => p.Key)) keys.Add(k);

        var diffs = new List<string>();
        foreach (var key in keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            if (ignored.Contains(key)) continue;

            var lVal = TryGetCaseInsensitive(left, key);
            var rVal = TryGetCaseInsensitive(right, key);

            if (IsEmptyNode(lVal) && IsEmptyNode(rVal)) continue;

            var lNorm = NormalizePropertyValue(key, lVal);
            var rNorm = NormalizePropertyValue(key, rVal);
            if (!string.Equals(lNorm, rNorm, StringComparison.Ordinal))
            {
                diffs.Add(key);
            }
        }

        return diffs;
    }

    private static string NormalizePropertyValue(string key, JsonNode? node)
    {
        if (node is null) return "null";

        if (key.Equals("query", StringComparison.OrdinalIgnoreCase) &&
            node is JsonValue qv && qv.TryGetValue<string>(out var qStr))
        {
            return qStr.Replace("\r\n", "\n").Trim();
        }

        // Order-insensitive sets for tactics, techniques, subTechniques, labels
        if (node is JsonArray arr &&
            (key.Equals("tactics", StringComparison.OrdinalIgnoreCase) ||
             key.Equals("techniques", StringComparison.OrdinalIgnoreCase) ||
             key.Equals("subTechniques", StringComparison.OrdinalIgnoreCase) ||
             key.Equals("labels", StringComparison.OrdinalIgnoreCase)))
        {
            var items = arr.Select(CanonicalizeNode).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
            return "[" + string.Join(",", items) + "]";
        }

        return CanonicalizeNode(node);
    }

    private static bool IsEmptyNode(JsonNode? node) =>
        node switch
        {
            null => true,
            JsonArray arr => arr.Count == 0,
            JsonObject obj => obj.Count == 0,
            JsonValue val when val.TryGetValue<string>(out var s) => string.IsNullOrWhiteSpace(s),
            _ => false
        };

    private static JsonNode? TryGetCaseInsensitive(JsonObject? obj, string key)
    {
        if (obj is null) return null;
        if (obj.TryGetPropertyValue(key, out var exact)) return exact;
        foreach (var kvp in obj)
        {
            if (kvp.Key.Equals(key, StringComparison.OrdinalIgnoreCase)) return kvp.Value;
        }
        return null;
    }

    private static string NormalizeJsonString(string rawJson)
    {
        if (string.IsNullOrWhiteSpace(rawJson)) return "{}";
        try
        {
            var node = JsonNode.Parse(rawJson);
            return CanonicalizeNode(node);
        }
        catch
        {
            return rawJson.Trim();
        }
    }

    public static string CanonicalizeNode(JsonNode? node)
    {
        if (node is null) return "null";
        if (node is JsonValue v)
        {
            if (v.TryGetValue<string>(out var s))
            {
                return JsonSerializer.Serialize(s.Replace("\r\n", "\n").Trim(), CanonicalJsonOptions);
            }
            return v.ToJsonString(CanonicalJsonOptions);
        }
        if (node is JsonArray arr)
        {
            return "[" + string.Join(",", arr.Select(CanonicalizeNode)) + "]";
        }
        if (node is JsonObject obj)
        {
            var props = obj
                .Where(kvp => kvp.Value is not null)
                .OrderBy(kvp => kvp.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kvp => $"{JsonSerializer.Serialize(kvp.Key, CanonicalJsonOptions)}:{CanonicalizeNode(kvp.Value)}");
            return "{" + string.Join(",", props) + "}";
        }
        return node.ToJsonString(CanonicalJsonOptions);
    }

    public static string ComputeSha256Hex(string text)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    // -------------------------------------------------------------------------
    // Signed Plan Artifacts (--plan-out / --plan-in)
    // -------------------------------------------------------------------------

    public static SignedPlanArtifact CreateSignedPlan(
        DeploymentPlan plan,
        string bundleName,
        string? workspaceKey,
        string? hmacSecret = null)
    {
        var canonicalPlanJson = JsonSerializer.Serialize(plan, CanonicalJsonOptions);
        var sha = ComputeSha256Hex(canonicalPlanJson);
        string? sig = null;
        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        if (!string.IsNullOrWhiteSpace(secret))
        {
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
            sig = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes($"{workspaceKey}|{sha}"))).ToLowerInvariant();
        }

        return new SignedPlanArtifact
        {
            BundleName = bundleName,
            WorkspaceKey = workspaceKey,
            PayloadSha256 = sha,
            HmacSignature = sig,
            Plan = plan
        };
    }

    public static void SaveSignedPlan(
        DeploymentPlan plan,
        string bundleName,
        string? workspaceKey,
        string outputPath,
        string? hmacSecret = null)
    {
        var artifact = CreateSignedPlan(plan, bundleName, workspaceKey, hmacSecret);
        var full = Path.GetFullPath(outputPath);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(full, JsonSerializer.Serialize(artifact, PrettyJsonOptions));
    }

    public static SignedPlanArtifact LoadAndVerifySignedPlan(
        string inputPath,
        string? expectedWorkspaceKey = null,
        string? hmacSecret = null)
    {
        var content = File.ReadAllText(inputPath);
        var artifact = JsonSerializer.Deserialize<SignedPlanArtifact>(content)
            ?? throw new InvalidOperationException($"Failed to deserialize Drover plan artifact '{inputPath}'.");

        var actualSha = ComputeSha256Hex(JsonSerializer.Serialize(artifact.Plan, CanonicalJsonOptions));
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(actualSha),
                Encoding.UTF8.GetBytes(artifact.PayloadSha256 ?? string.Empty)))
        {
            throw new InvalidOperationException(
                $"Plan artifact integrity check failed for '{inputPath}': SHA-256 digest mismatch (file may have been modified after review).");
        }

        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        if (!string.IsNullOrWhiteSpace(secret) || !string.IsNullOrWhiteSpace(artifact.HmacSignature))
        {
            if (string.IsNullOrWhiteSpace(secret))
            {
                throw new InvalidOperationException(
                    $"Plan artifact '{inputPath}' is HMAC-signed, but no signing key was provided (set DROVER_PLAN_SIGNING_KEY).");
            }
            if (string.IsNullOrWhiteSpace(artifact.HmacSignature))
            {
                throw new InvalidOperationException(
                    $"Signing key is configured, but plan artifact '{inputPath}' is missing an HMAC signature.");
            }
            using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
            var expectedSig = Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes($"{artifact.WorkspaceKey}|{actualSha}"))).ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(expectedSig),
                    Encoding.UTF8.GetBytes(artifact.HmacSignature)))
            {
                throw new InvalidOperationException($"Plan artifact HMAC signature verification failed for '{inputPath}'.");
            }
        }

        if (!string.IsNullOrWhiteSpace(expectedWorkspaceKey) &&
            !string.IsNullOrWhiteSpace(artifact.WorkspaceKey) &&
            !expectedWorkspaceKey.Equals(artifact.WorkspaceKey, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"Plan artifact target workspace '{artifact.WorkspaceKey}' does not match current target '{expectedWorkspaceKey}'.");
        }

        return artifact;
    }

    // -------------------------------------------------------------------------
    // State Manifest Store (Orphan Detection & Rename Tracking for --prune)
    // -------------------------------------------------------------------------

    public static DroverStateManifest LoadState(string statePath)
    {
        if (!File.Exists(statePath))
        {
            return new DroverStateManifest();
        }

        var json = File.ReadAllText(statePath);
        return JsonSerializer.Deserialize<DroverStateManifest>(json) ?? new DroverStateManifest();
    }

    public static void SaveState(string statePath, DroverStateManifest state)
    {
        state.UpdatedAt = DateTimeOffset.UtcNow;
        var full = Path.GetFullPath(statePath);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(full, JsonSerializer.Serialize(state, PrettyJsonOptions));
    }

    public static string BuildWorkspaceKey(SentinelWorkspaceTarget target) =>
        $"{target.SubscriptionId}/{target.ResourceGroupName}/{target.WorkspaceName}".ToLowerInvariant();
}
