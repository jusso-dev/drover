using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

public sealed record DiffResult(PlanOperation Operation, string Reason, List<FieldDiff>? Changes = null);

public static class ReconciliationEngine
{
    private static readonly JsonSerializerOptions CompactJson = new() { WriteIndented = false };
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };
    private static readonly DiffResult InSyncResult = new(PlanOperation.Unchanged, "In sync");

    private static void Mark(ref List<FieldDiff>? list, string field, string? before, string? after, string? unifiedDiff = null)
        => (list ??= new(4)).Add(new(field, before, after, unifiedDiff));

    private static string JoinSorted(IEnumerable<string> items)
    {
        var arr = items.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray();
        return arr.Length == 0 ? "(none)" : string.Join(", ", arr);
    }

    private static string FormatDict(Dictionary<string, string>? dict, bool ignoreHidden)
    {
        if (dict is null || dict.Count == 0) return "(none)";
        var pairs = dict.Where(kv => !(ignoreHidden && kv.Key.StartsWith("hidden-", StringComparison.OrdinalIgnoreCase)))
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => $"{kv.Key}={kv.Value?.Trim()}");
        var res = string.Join(", ", pairs);
        return res.Length == 0 ? "(none)" : res;
    }

    private static string FormatEntities(List<EntityMappingDefinition> list)
    {
        if (list.Count == 0) return "(none)";
        return string.Join("; ", list.Select(e => $"{e.EntityType}({string.Join(",", e.FieldMappings.Select(f => $"{f.Identifier}={f.ColumnName}"))})"));
    }

    private static string FormatIncidentConfig(IncidentConfigurationDefinition cfg)
    {
        var g = cfg.HasGrouping ? cfg.GroupingConfiguration : null;
        return g is null || !g.Enabled
            ? $"createIncident={cfg.CreateIncident}, grouping=off"
            : $"createIncident={cfg.CreateIncident}, grouping=on ({g.MatchingMethod}, lookback={g.LookbackDuration}, reopen={g.ReopenClosedIncident})";
    }

    private static string FormatAlertOverride(AlertDetailsOverrideDefinition? o)
    {
        if (o is null) return "(none)";
        var parts = new List<string>(4);
        if (!string.IsNullOrWhiteSpace(o.AlertDisplayNameFormat)) parts.Add($"name={o.AlertDisplayNameFormat}");
        if (!string.IsNullOrWhiteSpace(o.AlertDescriptionFormat)) parts.Add($"desc={Preview(o.AlertDescriptionFormat, 60)}");
        if (!string.IsNullOrWhiteSpace(o.AlertSeverityColumnName)) parts.Add($"severityCol={o.AlertSeverityColumnName}");
        if (!string.IsNullOrWhiteSpace(o.AlertTacticsColumnName)) parts.Add($"tacticsCol={o.AlertTacticsColumnName}");
        if (o.AlertDynamicProperties is { Count: > 0 } dyn) parts.Add($"properties={DynamicKey(dyn)}");
        return parts.Count == 0 ? "(none)" : string.Join(", ", parts);
    }

    private static string DynamicKey(List<AlertDynamicPropertyDefinition>? list) =>
        string.Join("; ", (list ?? []).Select(x => $"{x.AlertProperty}={x.Value}").Order(StringComparer.Ordinal));

    private static string Preview(string? value, int maxLen = 100)
    {
        if (string.IsNullOrWhiteSpace(value)) return "(empty)";
        var s = value.Replace("\r\n", "\n").Trim().Replace('\n', ' ');
        return s.Length <= maxLen ? s : s[..(maxLen - 3)] + "...";
    }

    public static string BuildUnifiedDiff(string? before, string? after, int contextLines = 2, int maxOutputLines = 40)
    {
        var bNorm = (before ?? "").Replace("\r\n", "\n").TrimEnd();
        var aNorm = (after ?? "").Replace("\r\n", "\n").TrimEnd();
        var bLines = bNorm.Length == 0 ? Array.Empty<string>() : bNorm.Split('\n');
        var aLines = aNorm.Length == 0 ? Array.Empty<string>() : aNorm.Split('\n');

        var prefix = 0;
        while (prefix < bLines.Length && prefix < aLines.Length && string.Equals(bLines[prefix], aLines[prefix], StringComparison.Ordinal)) prefix++;
        var suffix = 0;
        while (suffix < bLines.Length - prefix && suffix < aLines.Length - prefix && string.Equals(bLines[bLines.Length - 1 - suffix], aLines[aLines.Length - 1 - suffix], StringComparison.Ordinal)) suffix++;

        var bMidLen = bLines.Length - prefix - suffix;
        var aMidLen = aLines.Length - prefix - suffix;
        var rawOps = new List<(char Op, string Line)>(bMidLen + aMidLen + contextLines * 2);

        var ctxBeforeStart = Math.Max(0, prefix - contextLines);
        for (var i = ctxBeforeStart; i < prefix; i++) rawOps.Add((' ', bLines[i]));

        if ((long)bMidLen * aMidLen <= 40_000)
        {
            var dp = new int[bMidLen + 1, aMidLen + 1];
            for (var i = bMidLen - 1; i >= 0; i--)
                for (var j = aMidLen - 1; j >= 0; j--)
                    dp[i, j] = string.Equals(bLines[prefix + i], aLines[prefix + j], StringComparison.Ordinal)
                        ? dp[i + 1, j + 1] + 1
                        : Math.Max(dp[i + 1, j], dp[i, j + 1]);

            int bi = 0, aj = 0;
            while (bi < bMidLen && aj < aMidLen)
            {
                if (string.Equals(bLines[prefix + bi], aLines[prefix + aj], StringComparison.Ordinal)) { rawOps.Add((' ', bLines[prefix + bi])); bi++; aj++; }
                else if (dp[bi + 1, aj] >= dp[bi, aj + 1]) { rawOps.Add(('-', bLines[prefix + bi])); bi++; }
                else { rawOps.Add(('+', aLines[prefix + aj])); aj++; }
            }
            while (bi < bMidLen) { rawOps.Add(('-', bLines[prefix + bi])); bi++; }
            while (aj < aMidLen) { rawOps.Add(('+', aLines[prefix + aj])); aj++; }
        }
        else
        {
            for (var i = 0; i < bMidLen; i++) rawOps.Add(('-', bLines[prefix + i]));
            for (var j = 0; j < aMidLen; j++) rawOps.Add(('+', aLines[prefix + j]));
        }

        var ctxAfterCount = Math.Min(suffix, contextLines);
        for (var i = 0; i < ctxAfterCount; i++) rawOps.Add((' ', bLines[bLines.Length - suffix + i]));

        var sb = new StringBuilder(Math.Min(rawOps.Count, maxOutputLines) * 48);
        var limit = Math.Min(rawOps.Count, maxOutputLines);
        for (var i = 0; i < limit; i++)
        {
            if (i > 0) sb.Append('\n');
            sb.Append(rawOps[i].Op).Append(' ').Append(rawOps[i].Line);
        }
        if (rawOps.Count > maxOutputLines) sb.Append($"\n... (+{rawOps.Count - maxOutputLines} more diff line(s))");
        return sb.ToString();
    }

    public static List<string> FormatFieldDiffLines(IReadOnlyList<FieldDiff> changes, string indent = "    ", bool redactKql = false)
    {
        var lines = new List<string>(changes.Count * 2);
        foreach (var ch in changes)
        {
            if (redactKql && ch.Field.Equals("query", StringComparison.OrdinalIgnoreCase))
            {
                lines.Add($"{indent}query: [REDACTED KQL diff]");
                continue;
            }
            if (!string.IsNullOrWhiteSpace(ch.UnifiedDiff))
            {
                lines.Add($"{indent}{ch.Field}:");
                foreach (var dl in ch.UnifiedDiff.Split('\n')) lines.Add($"{indent}  {dl}");
            }
            else
            {
                lines.Add($"{indent}{ch.Field}: {ch.Before ?? "(none)"} -> {ch.After ?? "(none)"}");
            }
        }
        return lines;
    }

    /// <summary>
    /// Why a rule whose kind changed is not deployed. It would have to be deleted first, and Sentinel answers 409 Conflict when the ID of
    /// a recently deleted rule is used again, sometimes for days, so nothing would be detecting in the meantime.
    /// </summary>
    internal static string KindChangeRefused(string live, string wanted) =>
        $"Not changed: Sentinel cannot turn a {live} rule into a {wanted} rule, and does not accept the ID of a deleted rule again for some time. The live rule is still in place. Give this rule a new id in its file; --prune then removes the old rule once the new one is deployed.";

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static DiffResult DiffAnalyticRule(AnalyticRuleDefinition cur, AnalyticRuleDefinition des)
    {
        var curKind = string.IsNullOrWhiteSpace(cur.Kind) ? "Scheduled" : cur.Kind;
        var desKind = string.IsNullOrWhiteSpace(des.Kind) ? "Scheduled" : des.Kind;
        if (!curKind.Equals(desKind, StringComparison.OrdinalIgnoreCase))
            return new(PlanOperation.Replace, $"Kind changed ({curKind} -> {desKind}); Sentinel cannot change it, so the rule needs a new id", [new("kind", curKind, desKind)]);

        List<FieldDiff>? changed = null;
        if (!NormEqual(cur.DisplayName, des.DisplayName)) Mark(ref changed, "displayName", Preview(cur.DisplayName), Preview(des.DisplayName));
        if (!NormEqual(cur.Description, des.Description))
        {
            var useUnified = (cur.Description?.Contains('\n') == true || des.Description?.Contains('\n') == true || (cur.Description?.Length ?? 0) > 100 || (des.Description?.Length ?? 0) > 100);
            Mark(ref changed, "description", Preview(cur.Description), Preview(des.Description), useUnified ? BuildUnifiedDiff(cur.Description, des.Description) : null);
        }
        if (cur.Enabled != des.Enabled) Mark(ref changed, "enabled", cur.Enabled.ToString().ToLowerInvariant(), des.Enabled.ToString().ToLowerInvariant());

        var isMsic = curKind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        if (!isMsic)
        {
            if (!ReferenceEquals(cur.Severity, des.Severity) && !SentinelPayloadBuilder.NormalizeSeverity(cur.Severity).Equals(SentinelPayloadBuilder.NormalizeSeverity(des.Severity), StringComparison.Ordinal))
                Mark(ref changed, "severity", SentinelPayloadBuilder.NormalizeSeverity(cur.Severity), SentinelPayloadBuilder.NormalizeSeverity(des.Severity));
            if (!OrDefEqual(cur.SuppressionDuration, des.SuppressionDuration, "PT5H"))
                Mark(ref changed, "suppressionDuration", string.IsNullOrWhiteSpace(cur.SuppressionDuration) ? "PT5H" : cur.SuppressionDuration.Trim(), string.IsNullOrWhiteSpace(des.SuppressionDuration) ? "PT5H" : des.SuppressionDuration.Trim());
            if (cur.SuppressionEnabled != des.SuppressionEnabled)
                Mark(ref changed, "suppressionEnabled", cur.SuppressionEnabled.ToString().ToLowerInvariant(), des.SuppressionEnabled.ToString().ToLowerInvariant());
            if ((cur.HasIncidentConfig || des.HasIncidentConfig) && !IncidentConfigEqual(cur.IncidentConfiguration, des.IncidentConfiguration))
                Mark(ref changed, "incidentConfiguration", FormatIncidentConfig(cur.IncidentConfiguration), FormatIncidentConfig(des.IncidentConfiguration));
        }
        if (curKind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase))
        {
            if (!NormEqual(cur.Query, des.Query)) Mark(ref changed, "query", Preview(cur.Query, 80), Preview(des.Query, 80), BuildUnifiedDiff(cur.Query, des.Query));
            if (!OrDefEqual(cur.QueryFrequency, des.QueryFrequency, "PT1H"))
                Mark(ref changed, "queryFrequency", string.IsNullOrWhiteSpace(cur.QueryFrequency) ? "PT1H" : cur.QueryFrequency.Trim(), string.IsNullOrWhiteSpace(des.QueryFrequency) ? "PT1H" : des.QueryFrequency.Trim());
            if (!OrDefEqual(cur.QueryPeriod, des.QueryPeriod, "PT1H"))
                Mark(ref changed, "queryPeriod", string.IsNullOrWhiteSpace(cur.QueryPeriod) ? "PT1H" : cur.QueryPeriod.Trim(), string.IsNullOrWhiteSpace(des.QueryPeriod) ? "PT1H" : des.QueryPeriod.Trim());
            if (!OrDefEqual(cur.TriggerOperator, des.TriggerOperator, "GreaterThan"))
                Mark(ref changed, "triggerOperator", string.IsNullOrWhiteSpace(cur.TriggerOperator) ? "GreaterThan" : cur.TriggerOperator.Trim(), string.IsNullOrWhiteSpace(des.TriggerOperator) ? "GreaterThan" : des.TriggerOperator.Trim());
            if (cur.TriggerThreshold != des.TriggerThreshold) Mark(ref changed, "triggerThreshold", cur.TriggerThreshold.ToString(CultureInfo.InvariantCulture), des.TriggerThreshold.ToString(CultureInfo.InvariantCulture));
            if (!OrDefEqual(cur.EventGroupingAggregationKind, des.EventGroupingAggregationKind, "SingleAlert"))
                Mark(ref changed, "eventGroupingSettings", string.IsNullOrWhiteSpace(cur.EventGroupingAggregationKind) ? "SingleAlert" : cur.EventGroupingAggregationKind.Trim(), string.IsNullOrWhiteSpace(des.EventGroupingAggregationKind) ? "SingleAlert" : des.EventGroupingAggregationKind.Trim());
        }
        else if (curKind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            if (!NormEqual(cur.Query, des.Query)) Mark(ref changed, "query", Preview(cur.Query, 80), Preview(des.Query, 80), BuildUnifiedDiff(cur.Query, des.Query));
            if (!OrDefEqual(cur.EventGroupingAggregationKind, des.EventGroupingAggregationKind, "SingleAlert"))
                Mark(ref changed, "eventGroupingSettings", string.IsNullOrWhiteSpace(cur.EventGroupingAggregationKind) ? "SingleAlert" : cur.EventGroupingAggregationKind.Trim(), string.IsNullOrWhiteSpace(des.EventGroupingAggregationKind) ? "SingleAlert" : des.EventGroupingAggregationKind.Trim());
        }
        else if (isMsic)
        {
            if (!NormEqual(cur.ProductFilter, des.ProductFilter)) Mark(ref changed, "productFilter", Preview(cur.ProductFilter), Preview(des.ProductFilter));
            if (!SetEqualCI(cur.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity), des.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity)))
                Mark(ref changed, "severitiesFilter", JoinSorted(cur.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity)), JoinSorted(des.SeveritiesFilter.Select(SentinelPayloadBuilder.NormalizeSeverity)));
            if (!ListSetEqualCI(cur.DisplayNamesFilter, des.DisplayNamesFilter)) Mark(ref changed, "displayNamesFilter", JoinSorted(cur.DisplayNamesFilter), JoinSorted(des.DisplayNamesFilter));
            if (!ListSetEqualCI(cur.DisplayNamesExcludeFilter, des.DisplayNamesExcludeFilter)) Mark(ref changed, "displayNamesExcludeFilter", JoinSorted(cur.DisplayNamesExcludeFilter), JoinSorted(des.DisplayNamesExcludeFilter));
        }

        if ((cur.HasTactics || des.HasTactics) && !ListSetEqualCI(cur.HasTactics ? cur.Tactics : [], des.HasTactics ? des.Tactics : []))
            Mark(ref changed, "tactics", JoinSorted(cur.HasTactics ? cur.Tactics : []), JoinSorted(des.HasTactics ? des.Tactics : []));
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
                var filteredDesTechs = desTechs.Where(t => curSet.Contains(t) || MitreAttackMatrix.IsSentinelSupportedTechniqueId(t)).ToList();
                if (!SetEqualCI(curTechs, filteredDesTechs)) Mark(ref changed, "techniques", JoinSorted(curTechs), JoinSorted(filteredDesTechs));
                if (cur.HasSubTechniques && !ListSetEqualCI(curSubs, desSubs)) Mark(ref changed, "subTechniques", JoinSorted(curSubs), JoinSorted(desSubs));
            }
        }
        if ((cur.HasEntityMappings || des.HasEntityMappings) && !EntityMappingsEqual(cur.HasEntityMappings ? cur.EntityMappings : [], des.HasEntityMappings ? des.EntityMappings : []))
            Mark(ref changed, "entityMappings", FormatEntities(cur.HasEntityMappings ? cur.EntityMappings : []), FormatEntities(des.HasEntityMappings ? des.EntityMappings : []));
        if ((cur.HasCustomDetails || des.HasCustomDetails) && !DictEqual(cur.HasCustomDetails ? cur.CustomDetails : null, des.HasCustomDetails ? des.CustomDetails : null, false))
            Mark(ref changed, "customDetails", FormatDict(cur.HasCustomDetails ? cur.CustomDetails : null, false), FormatDict(des.HasCustomDetails ? des.CustomDetails : null, false));
        if ((cur.AlertDetailsOverride is not null || des.AlertDetailsOverride is not null) && !AlertDetailsOverrideEqual(cur.AlertDetailsOverride, des.AlertDetailsOverride))
            Mark(ref changed, "alertDetailsOverride", FormatAlertOverride(cur.AlertDetailsOverride), FormatAlertOverride(des.AlertDetailsOverride));

        if (changed is null) return InSyncResult;
        var names = changed.Select(c => c.Field).ToList();
        var summary = names.Count == 1 ? names[0] : names.Count <= 6 ? string.Join(", ", names) : $"{string.Join(", ", names.GetRange(0, 6))} (+{names.Count - 6} more)";
        return new(PlanOperation.Update, $"Changed: {summary}", changed);
    }

    public static DiffResult DiffAutomationRule(AutomationRuleDefinition cur, AutomationRuleDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildAutomationRulePayload(cur), SentinelPayloadBuilder.BuildAutomationRulePayload(des));
    public static DiffResult DiffHuntingQuery(HuntingQueryDefinition cur, HuntingQueryDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildHuntingQueryPayload(cur), SentinelPayloadBuilder.BuildHuntingQueryPayload(des));
    public static DiffResult DiffParser(KqlParserDefinition cur, KqlParserDefinition des) => DiffPayloads(SentinelPayloadBuilder.BuildKqlParserPayload(cur), SentinelPayloadBuilder.BuildKqlParserPayload(des, cur.Category));

    public static JsonObject CanonicalizeDefenderBody(DefenderDetectionDefinition rule)
    {
        var raw = rule.BuildGraphPayload(includeId: false);
        return NormalizeDefenderNode(raw, null) as JsonObject ?? new JsonObject();
    }

    private static JsonNode? NormalizeDefenderNode(JsonNode? node, string? key)
    {
        switch (node)
        {
            case JsonObject obj:
                var result = new JsonObject();
                foreach (var (name, value) in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
                {
                    if (NormalizeDefenderNode(value, name) is { } child)
                        result[name] = child;
                }
                return result.Count == 0 ? null : result;
            case JsonArray array:
                var items = array.Select(i => NormalizeDefenderNode(i, null))
                    .Where(i => i is not null)
                    .OrderBy(i => i!.ToJsonString(CompactJson), StringComparer.Ordinal)
                    .ToArray();
                return items.Length == 0 ? null : new JsonArray(items);
            case JsonValue val when val.TryGetValue<string>(out var text):
                if (key is "queryText")
                {
                    var normQuery = string.Join('\n', text.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd())).Trim('\n');
                    return normQuery.Length == 0 ? null : JsonValue.Create(normQuery);
                }
                if (key is "frequency" && ContentValidator.TryParseIsoDuration(text, out var ts))
                    return JsonValue.Create(System.Xml.XmlConvert.ToString(ts));
                if (key is "severity" or "status")
                    return JsonValue.Create(text.Trim().ToLowerInvariant());
                var trimmed = text.Replace("\r\n", "\n").Trim();
                return trimmed.Length == 0 ? null : JsonValue.Create(trimmed);
            default:
                return node?.DeepClone();
        }
    }

    public static DiffResult DiffDefenderDetection(DefenderDetectionDefinition cur, DefenderDetectionDefinition des)
    {
        List<FieldDiff>? changed = null;
        var curCan = CanonicalizeDefenderBody(cur);
        var desCan = CanonicalizeDefenderBody(des);

        // Preserve autoDisabled as live status in diff so reviewers see when Defender turned a rule off.
        var curStatus = cur.IsAutoDisabled ? DefenderDetectionDefinition.StatusAutoDisabled : (DefenderDetectionDefinition.GetString(curCan, "status") ?? "");
        var desStatus = DefenderDetectionDefinition.GetString(desCan, "status") ?? "";
        var curIsOff = curStatus is DefenderDetectionDefinition.StatusDisabled or DefenderDetectionDefinition.StatusAutoDisabled;
        if (!curStatus.Equals(desStatus, StringComparison.OrdinalIgnoreCase) && !(curIsOff && desStatus.Equals(DefenderDetectionDefinition.StatusDisabled, StringComparison.OrdinalIgnoreCase)))
            Mark(ref changed, "status", string.IsNullOrEmpty(curStatus) ? "(none)" : curStatus, string.IsNullOrEmpty(desStatus) ? "(none)" : desStatus);

        var curName = DefenderDetectionDefinition.GetString(curCan, "displayName");
        var desName = DefenderDetectionDefinition.GetString(desCan, "displayName");
        if (!string.Equals(curName ?? "", desName ?? "", StringComparison.Ordinal))
            Mark(ref changed, "displayName", Preview(curName), Preview(desName));

        var curDesc = DefenderDetectionDefinition.GetString(curCan, "description");
        var desDesc = DefenderDetectionDefinition.GetString(desCan, "description");
        if (!string.Equals(curDesc ?? "", desDesc ?? "", StringComparison.Ordinal))
        {
            var useUnified = (curDesc?.Contains('\n') == true || desDesc?.Contains('\n') == true || (curDesc?.Length ?? 0) > 100 || (desDesc?.Length ?? 0) > 100);
            Mark(ref changed, "description", Preview(curDesc), Preview(desDesc), useUnified ? BuildUnifiedDiff(curDesc, desDesc) : null);
        }

        var curQuery = DefenderDetectionDefinition.GetString(curCan["queryCondition"] as JsonObject, "queryText");
        var desQuery = DefenderDetectionDefinition.GetString(desCan["queryCondition"] as JsonObject, "queryText");
        if (!string.Equals(curQuery ?? "", desQuery ?? "", StringComparison.Ordinal))
            Mark(ref changed, "query", Preview(curQuery, 80), Preview(desQuery, 80), BuildUnifiedDiff(curQuery, desQuery));

        var curFreq = DefenderDetectionDefinition.GetString(curCan["schedule"] as JsonObject, "frequency");
        var desFreq = DefenderDetectionDefinition.GetString(desCan["schedule"] as JsonObject, "frequency");
        if (!string.Equals(curFreq ?? "", desFreq ?? "", StringComparison.Ordinal))
            Mark(ref changed, "schedule.frequency", curFreq ?? "(none)", desFreq ?? "(none)");

        var curAction = curCan["detectionAction"] as JsonObject;
        var desAction = desCan["detectionAction"] as JsonObject;
        if (!string.Equals(CanonicalizeNode(curAction), CanonicalizeNode(desAction), StringComparison.Ordinal))
        {
            var curTpl = curAction?["alertTemplate"] as JsonObject;
            var desTpl = desAction?["alertTemplate"] as JsonObject;
            var tplKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (curTpl is not null) foreach (var (k, _) in curTpl) tplKeys.Add(k);
            if (desTpl is not null) foreach (var (k, _) in desTpl) tplKeys.Add(k);
            foreach (var key in tplKeys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
            {
                var lv = TryGetCI(curTpl, key); var rv = TryGetCI(desTpl, key);
                if (IsEmpty(lv) && IsEmpty(rv)) continue;
                if (!string.Equals(CanonicalizeNode(lv), CanonicalizeNode(rv), StringComparison.Ordinal))
                    Mark(ref changed, $"alertTemplate.{key}", Preview(FormatNodeSummary(lv)), Preview(FormatNodeSummary(rv)));
            }
            var otherKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (curAction is not null) foreach (var (k, _) in curAction) if (!k.Equals("alertTemplate", StringComparison.OrdinalIgnoreCase)) otherKeys.Add(k);
            if (desAction is not null) foreach (var (k, _) in desAction) if (!k.Equals("alertTemplate", StringComparison.OrdinalIgnoreCase)) otherKeys.Add(k);
            foreach (var key in otherKeys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
            {
                var lv = TryGetCI(curAction, key); var rv = TryGetCI(desAction, key);
                if (IsEmpty(lv) && IsEmpty(rv)) continue;
                if (!string.Equals(CanonicalizeNode(lv), CanonicalizeNode(rv), StringComparison.Ordinal))
                    Mark(ref changed, $"detectionAction.{key}", Preview(FormatNodeSummary(lv)), Preview(FormatNodeSummary(rv)));
            }
        }

        if (changed is null) return InSyncResult;
        var names = changed.Select(c => c.Field).ToList();
        var summary = names.Count == 1 ? names[0] : names.Count <= 6 ? string.Join(", ", names) : $"{string.Join(", ", names.GetRange(0, 6))} (+{names.Count - 6} more)";
        return new(PlanOperation.Update, $"Changed: {summary}", changed);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static DiffResult DiffWorkbook(WorkbookDefinition cur, WorkbookDefinition des, SentinelWorkspaceTarget target)
    {
        List<FieldDiff>? changed = null;
        if (!string.Equals(cur.DisplayName, des.DisplayName, StringComparison.Ordinal)) Mark(ref changed, "displayName", Preview(cur.DisplayName), Preview(des.DisplayName));
        if (!string.Equals(cur.Category, des.Category, StringComparison.OrdinalIgnoreCase)) Mark(ref changed, "category", cur.Category, des.Category);
        if (!string.Equals(cur.Version, des.Version, StringComparison.OrdinalIgnoreCase)) Mark(ref changed, "version", cur.Version, des.Version);
        if (!ReferenceEquals(cur.SerializedData, des.SerializedData) && !string.Equals(cur.SerializedData, des.SerializedData, StringComparison.Ordinal) && !string.Equals(NormalizeJsonString(cur.SerializedData ?? ""), NormalizeJsonString(des.SerializedData ?? ""), StringComparison.Ordinal))
            Mark(ref changed, "serializedData", $"{(cur.SerializedData ?? "").Length} chars", $"{(des.SerializedData ?? "").Length} chars", BuildUnifiedDiff(cur.SerializedData, des.SerializedData, 1, 24));
        if ((cur.Tags.Count > 0 || des.Tags.Count > 0) && !DictEqual(cur.Tags, des.Tags, true)) Mark(ref changed, "tags", FormatDict(cur.Tags, true), FormatDict(des.Tags, true));
        return changed is null ? InSyncResult : new(PlanOperation.Update, $"Changed: {string.Join(", ", changed.Select(c => c.Field))}", changed);
    }

    public static DiffResult DiffWatchlist(WatchlistMetadataInfo cur, WatchlistDefinition des)
    {
        if (!string.IsNullOrWhiteSpace(cur.ItemsSearchKey) && !cur.ItemsSearchKey.Equals(des.ItemsSearchKey, StringComparison.OrdinalIgnoreCase))
            return new(PlanOperation.Replace, $"Immutable itemsSearchKey changed ({cur.ItemsSearchKey} -> {des.ItemsSearchKey}); requires delete + create", [new("itemsSearchKey", cur.ItemsSearchKey, des.ItemsSearchKey)]);
        var desiredName = string.IsNullOrWhiteSpace(des.DisplayName) ? des.Alias : des.DisplayName;
        if (des.Items.Count == 0 && string.Equals(cur.DisplayName, desiredName, StringComparison.Ordinal) && string.Equals(cur.Description, des.Description ?? "", StringComparison.Ordinal) && ListSetEqualCI(cur.Labels, des.Labels))
            return InSyncResult;
        var changes = new List<FieldDiff>(4);
        if (!string.Equals(cur.DisplayName, desiredName, StringComparison.Ordinal)) changes.Add(new("displayName", cur.DisplayName, desiredName));
        if (!string.Equals(cur.Description, des.Description ?? "", StringComparison.Ordinal)) changes.Add(new("description", Preview(cur.Description), Preview(des.Description)));
        if (!ListSetEqualCI(cur.Labels, des.Labels)) changes.Add(new("labels", JoinSorted(cur.Labels), JoinSorted(des.Labels)));
        if (des.Items.Count == 0)
            return new(PlanOperation.Update, $"Changed: {string.Join(", ", changes.Select(c => c.Field))}", changes);
        changes.Add(new("items", "workspace", $"{des.Items.Count} desired item(s)"));
        return new(PlanOperation.Update, $"Delta sync {des.Items.Count} item(s)", changes);
    }

    private static DiffResult DiffPayloads(JsonObject left, JsonObject right)
    {
        var changes = ComparePropertyMaps(left["properties"] as JsonObject, right["properties"] as JsonObject);
        return changes.Count == 0 ? InSyncResult : new(PlanOperation.Update, $"Changed: {string.Join(", ", changes.Select(c => c.Field))}", changes);
    }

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
        // Only when the desired rule mentions them: a deployment keeps the live ones otherwise
        if (b?.AlertDynamicProperties is { } want && DynamicKey(want) != DynamicKey(a?.AlertDynamicProperties)) return false;
        static bool Empty(AlertDetailsOverrideDefinition? x) => x is null || (string.IsNullOrWhiteSpace(x.AlertDisplayNameFormat) && string.IsNullOrWhiteSpace(x.AlertDescriptionFormat) && string.IsNullOrWhiteSpace(x.AlertTacticsColumnName) && string.IsNullOrWhiteSpace(x.AlertSeverityColumnName));
        if (Empty(a) && Empty(b)) return true;
        if (Empty(a) || Empty(b)) return false;
        return string.Equals(a!.AlertDisplayNameFormat ?? "", b!.AlertDisplayNameFormat ?? "", StringComparison.Ordinal) && NormEqual(a.AlertDescriptionFormat, b.AlertDescriptionFormat) && string.Equals(a.AlertTacticsColumnName ?? "", b.AlertTacticsColumnName ?? "", StringComparison.Ordinal) && string.Equals(a.AlertSeverityColumnName ?? "", b.AlertSeverityColumnName ?? "", StringComparison.Ordinal);
    }

    private static bool IncidentConfigEqual(IncidentConfigurationDefinition a, IncidentConfigurationDefinition b)
    {
        if (a.CreateIncident != b.CreateIncident) return false;
        if (!a.HasGrouping && !b.HasGrouping) return true;
        var ga = a.GroupingConfiguration; var gb = b.GroupingConfiguration;
        return ga.Enabled == gb.Enabled && ga.ReopenClosedIncident == gb.ReopenClosedIncident && OrDefEqual(ga.LookbackDuration, gb.LookbackDuration, "PT5H") && OrDefEqual(ga.MatchingMethod, gb.MatchingMethod, "AllEntities") && ((!ga.HasGroupLists && !gb.HasGroupLists) || (ListSetEqualCI(ga.GroupByEntities, gb.GroupByEntities) && ListSetEqualCI(ga.GroupByAlertDetails, gb.GroupByAlertDetails) && ListSetEqualCI(ga.GroupByCustomDetails, gb.GroupByCustomDetails)));
    }

    private static List<FieldDiff> ComparePropertyMaps(JsonObject? left, JsonObject? right)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (left is not null) foreach (var (k, _) in left) keys.Add(k);
        if (right is not null) foreach (var (k, _) in right) keys.Add(k);
        var diffs = new List<FieldDiff>();
        foreach (var key in keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            var lVal = TryGetCI(left, key); var rVal = TryGetCI(right, key);
            if (IsEmpty(lVal) && IsEmpty(rVal)) continue;
            var lCan = CanonicalizeNode(lVal); var rCan = CanonicalizeNode(rVal);
            if (!string.Equals(lCan, rCan, StringComparison.Ordinal))
            {
                if (key.Equals("query", StringComparison.OrdinalIgnoreCase) && lVal is JsonValue lv && rVal is JsonValue rv && lv.TryGetValue<string>(out var ls) && rv.TryGetValue<string>(out var rs))
                    diffs.Add(new(key, Preview(ls, 80), Preview(rs, 80), BuildUnifiedDiff(ls, rs)));
                else
                    diffs.Add(new(key, Preview(FormatNodeSummary(lVal)), Preview(FormatNodeSummary(rVal))));
            }
        }
        return diffs;
    }

    private static string FormatNodeSummary(JsonNode? node) => node switch
    {
        null => "(none)",
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        _ => node.ToJsonString(CompactJson)
    };

    private static bool IsEmpty(JsonNode? n) => n switch { null => true, JsonArray a => a.Count == 0, JsonObject o => o.Count == 0, JsonValue v when v.TryGetValue<string>(out var s) => string.IsNullOrWhiteSpace(s), _ => false };
    private static JsonNode? TryGetCI(JsonObject? o, string k) { if (o is null) return null; if (o.TryGetPropertyValue(k, out var ex)) return ex; foreach (var (p, v) in o) if (p.Equals(k, StringComparison.OrdinalIgnoreCase)) return v; return null; }
    private static string NormalizeJsonString(string raw) { if (string.IsNullOrWhiteSpace(raw)) return "{}"; try { return CanonicalizeNode(JsonNode.Parse(raw)); } catch { return raw.Trim(); } }
    public static string CanonicalizeNode(JsonNode? node) { var sb = new StringBuilder(128); AppendCanonical(sb, node); return sb.ToString(); }

    private static void AppendCanonical(StringBuilder sb, JsonNode? node, int depth = 0)
    {
        if (depth > 64) { sb.Append("\"[max-depth]\""); return; }
        if (node is null) { sb.Append("null"); return; }
        if (node is JsonValue v) { sb.Append(v.TryGetValue<string>(out var s) ? JsonSerializer.Serialize(s.Replace("\r\n", "\n").Trim(), CompactJson) : v.ToJsonString(CompactJson)); return; }
        if (node is JsonArray arr) { sb.Append('['); for (var i = 0; i < arr.Count; i++) { if (i > 0) sb.Append(','); AppendCanonical(sb, arr[i], depth + 1); } sb.Append(']'); return; }
        if (node is JsonObject obj) { sb.Append('{'); var first = true; foreach (var (k, val) in obj.Where(kv => kv.Value is not null).OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)) { if (!first) sb.Append(','); first = false; sb.Append(JsonSerializer.Serialize(k, CompactJson)).Append(':'); AppendCanonical(sb, val, depth + 1); } sb.Append('}'); return; }
        sb.Append(node.ToJsonString(CompactJson));
    }

    public static string ComputeSha256Hex(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
    private static string ComputeHmacHex(string secret, string payload) { using var h = new HMACSHA256(Encoding.UTF8.GetBytes(secret)); return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(payload))).ToLowerInvariant(); }

    public static SignedPlanArtifact CreateSignedPlan(DeploymentPlan plan, string bundleName, string? workspaceKey, string? hmacSecret = null, DroverBundle? content = null, string? defenderTenantKey = null)
    {
        var digest = content is null ? null : BundleDigest.Compute(content);
        var sha = PlanSha(bundleName, workspaceKey, plan, digest, defenderTenantKey);
        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        return new() { ContentSha256 = digest, BundleName = bundleName, WorkspaceKey = workspaceKey, DefenderTenantKey = defenderTenantKey, PayloadSha256 = sha, HmacSignature = string.IsNullOrWhiteSpace(secret) ? null : ComputeHmacHex(secret, $"{workspaceKey}|{sha}"), Plan = plan };
    }

    public static void SaveSignedPlan(DeploymentPlan plan, string bundleName, string? workspaceKey, string outputPath, string? hmacSecret = null, DroverBundle? content = null, string? defenderTenantKey = null) =>
        DroverInternal.AtomicWriteAllText(outputPath, JsonSerializer.Serialize(CreateSignedPlan(plan, bundleName, workspaceKey, hmacSecret, content, defenderTenantKey), PrettyJson));

    private static string PlanSha(string? bundleName, string? workspaceKey, DeploymentPlan plan, string? contentDigest, string? defenderTenantKey = null) =>
        ComputeSha256Hex($"{bundleName}|{workspaceKey}|{JsonSerializer.Serialize(plan, CompactJson)}{(contentDigest is null ? "" : $"|{contentDigest}")}{(string.IsNullOrWhiteSpace(defenderTenantKey) ? "" : $"|{defenderTenantKey}")}");

    public static SignedPlanArtifact LoadAndVerifySignedPlan(string inputPath, string? expectedWorkspaceKey = null, string? hmacSecret = null, string? expectedDefenderTenantKey = null)
    {
        SignedPlanArtifact artifact;
        try
        {
            artifact = JsonSerializer.Deserialize<SignedPlanArtifact>(File.ReadAllText(inputPath))
                ?? throw new InvalidOperationException($"Failed to deserialize Drover plan artifact '{inputPath}'.");
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"Drover plan artifact '{inputPath}' contains invalid JSON: {ex.Message}", ex);
        }
        if (artifact.Plan is null)
            throw new InvalidOperationException($"Drover plan artifact '{inputPath}' is missing its 'Plan' payload.");
        var actualSha = PlanSha(artifact.BundleName, artifact.WorkspaceKey, artifact.Plan, artifact.ContentSha256, artifact.DefenderTenantKey);
        var recordedSha = (artifact.PayloadSha256 ?? "").Trim().ToLowerInvariant();
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(actualSha), Encoding.UTF8.GetBytes(recordedSha)))
            throw new InvalidOperationException($"Plan artifact integrity check failed for '{inputPath}': SHA-256 digest mismatch (file may have been modified after review).");
        var secret = hmacSecret ?? Environment.GetEnvironmentVariable("DROVER_PLAN_SIGNING_KEY");
        if (!string.IsNullOrWhiteSpace(secret) || !string.IsNullOrWhiteSpace(artifact.HmacSignature))
        {
            if (string.IsNullOrWhiteSpace(secret)) throw new InvalidOperationException($"Plan artifact '{inputPath}' is HMAC-signed, but no signing key was provided (set DROVER_PLAN_SIGNING_KEY).");
            if (string.IsNullOrWhiteSpace(artifact.HmacSignature)) throw new InvalidOperationException($"Signing key is configured, but plan artifact '{inputPath}' is missing an HMAC signature.");
            var expectedSig = ComputeHmacHex(secret, $"{artifact.WorkspaceKey}|{actualSha}");
            var recordedSig = artifact.HmacSignature.Trim().ToLowerInvariant();
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expectedSig), Encoding.UTF8.GetBytes(recordedSig))) throw new InvalidOperationException($"Plan artifact HMAC signature verification failed for '{inputPath}'.");
        }
        if (!string.IsNullOrWhiteSpace(expectedWorkspaceKey) && (string.IsNullOrWhiteSpace(artifact.WorkspaceKey) || !expectedWorkspaceKey.Equals(artifact.WorkspaceKey, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"Plan artifact target workspace '{artifact.WorkspaceKey ?? "(offline/none)"}' does not match current target '{expectedWorkspaceKey}'.");
        var hasDefenderItems = artifact.Plan.Items.Any(i => i.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase));
        if ((hasDefenderItems || !string.IsNullOrWhiteSpace(artifact.DefenderTenantKey)) && !string.IsNullOrWhiteSpace(expectedDefenderTenantKey) &&
            (string.IsNullOrWhiteSpace(artifact.DefenderTenantKey) || !expectedDefenderTenantKey.Equals(artifact.DefenderTenantKey, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"Plan artifact target Defender tenant '{artifact.DefenderTenantKey ?? "(offline/none)"}' does not match current target '{expectedDefenderTenantKey}'.");
        return artifact;
    }

    public static DroverStateManifest LoadState(string statePath)
    {
        if (!File.Exists(statePath)) return new();
        var raw = File.ReadAllText(statePath);
        if (string.IsNullOrWhiteSpace(raw)) return new();
        try { return JsonSerializer.Deserialize<DroverStateManifest>(raw) ?? new(); }
        catch (JsonException ex) { throw new InvalidOperationException($"Drover state file '{statePath}' contains invalid JSON: {ex.Message}", ex); }
    }

    /// <summary>
    /// Content IDs repeat across workspaces, so another workspace's state file could prune the wrong copy. Refuses one that tracks
    /// content somewhere other than <paramref name="target"/>.
    /// </summary>
    public static void EnsureStateMatches(DroverStateManifest? state, SentinelWorkspaceTarget target)
    {
        if (state is null || string.IsNullOrWhiteSpace(state.WorkspaceKey) || !target.IsConfigured) return;
        if (state.WorkspaceKey.StartsWith("exchange/", StringComparison.OrdinalIgnoreCase) || state.WorkspaceKey.StartsWith("defender/", StringComparison.OrdinalIgnoreCase) || (state.Resources.Count == 0 && state.ThreatIntelFeeds.Count == 0)) return;
        var current = BuildWorkspaceKey(target);
        if (!state.WorkspaceKey.Equals(current, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The state file tracks workspace '{state.WorkspaceKey}', but the target is '{current}'. Use a separate state file for each workspace: deploying with this one could delete the wrong content.");
    }

    public static void EnsureStateMatchesDefender(DroverStateManifest? state, DefenderTenantTarget? target, string? resolvedTenantKey = null)
    {
        if (state is null || (target is null && string.IsNullOrWhiteSpace(resolvedTenantKey)) || (target is not null && !target.IsConfigured && string.IsNullOrWhiteSpace(resolvedTenantKey))) return;
        if (string.IsNullOrWhiteSpace(state.DefenderTenantKey)) return;
        if (!state.Resources.Any(r => r.ResourceType.Equals("DefenderDetection", StringComparison.OrdinalIgnoreCase))) return;
        var current = !string.IsNullOrWhiteSpace(resolvedTenantKey) ? resolvedTenantKey : target!.ResolveTenantKey();
        if (!state.DefenderTenantKey.Equals(current, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"The state file tracks Defender tenant '{state.DefenderTenantKey}', but the target is '{current}'. Use a separate state file for each tenant: deploying with this one could delete the wrong detections.");
    }

    public static void SaveState(string statePath, DroverStateManifest state)
    {
        state.UpdatedAt = DateTimeOffset.UtcNow;
        DroverInternal.AtomicWriteAllText(statePath, JsonSerializer.Serialize(state, PrettyJson));
    }
    public static string BuildWorkspaceKey(SentinelWorkspaceTarget target) => $"{target.SubscriptionId}/{target.ResourceGroupName}/{target.WorkspaceName}".ToLowerInvariant();
}
