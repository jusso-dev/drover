using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed partial class ContentHubService(ISentinelClient client)
{
    public async Task<List<AnalyticRuleDefinition>> ExtractAnalyticRulesFromTemplatesAsync(ContentHubSolutionSpec spec, CancellationToken ct = default, Action<ContentTemplateInfo, string>? onUnreadable = null)
    {
        var rules = new List<AnalyticRuleDefinition>();
        foreach (var tpl in await client.ListContentTemplatesAsync(spec.ContentId, ct))
        {
            if (!tpl.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(tpl.RawMainTemplateJson)) continue;
            if (spec.IncludeTemplates.Count > 0 && !spec.IncludeTemplates.Any(inc => tpl.DisplayName.Contains(inc, StringComparison.OrdinalIgnoreCase) || tpl.ContentId.Equals(inc, StringComparison.OrdinalIgnoreCase))) continue;
            if (spec.ExcludeTemplates.Any(exc => tpl.DisplayName.Contains(exc, StringComparison.OrdinalIgnoreCase) || tpl.ContentId.Equals(exc, StringComparison.OrdinalIgnoreCase))) continue;
            try { if (ExtractRuleFromMainTemplate(tpl, spec, client.Target) is { } r) rules.Add(r); }
            catch (InvalidOperationException ex) when (onUnreadable is not null) { onUnreadable(tpl, ex.Message); }
        }
        return rules;
    }

    /// <summary>
    /// Creates the analytic rules that come with a solution, one result per rule. A template that already has a rule is left alone,
    /// so a deployment never overwrites tuning, switches off a detection or duplicates one. <see cref="TemplateUpgradeService"/>
    /// brings such a rule up to date and keeps its settings.
    /// </summary>
    public async Task<List<ItemDeploymentResult>> DeployTemplateRulesAsync(ContentHubSolutionSpec spec, string resourceType = "ContentHubAnalyticRule", CancellationToken ct = default, bool dryRun = false)
    {
        var results = new List<ItemDeploymentResult>();
        var rules = await ExtractAnalyticRulesFromTemplatesAsync(spec, ct, (tpl, why) => results.Add(new(resourceType, tpl.ContentId, tpl.DisplayName, false, "Failed", why)));
        if (rules.Count == 0) return results;
        var live = await client.ListAnalyticRulesAsync(ct);
        foreach (var rule in rules)
        {
            var id = rule.ResolveRuleId();
            var mine = live.FirstOrDefault(r => r.ResolveRuleId().Equals(id, StringComparison.OrdinalIgnoreCase));
            if (mine is null && live.FirstOrDefault(r => string.Equals(r.AlertRuleTemplateName, rule.AlertRuleTemplateName, StringComparison.OrdinalIgnoreCase)) is { } other)
            {
                results.Add(new(resourceType, other.ResolveRuleId(), other.DisplayName, true, "Skipped", $"Already deployed from template '{rule.AlertRuleTemplateName}'"));
                continue;
            }
            if (mine is not null && (mine.Enabled || !spec.EnableDeployedRules))
            {
                var outdated = TemplateUpgradeService.ParseVersion(rule.TemplateVersion) > TemplateUpgradeService.ParseVersion(mine.TemplateVersion);
                results.Add(new(resourceType, id, mine.DisplayName, true, "Skipped", outdated ? $"Already deployed as v{mine.TemplateVersion ?? "(unknown)"}. A template upgrade brings it to v{rule.TemplateVersion} and keeps your settings." : "Already deployed"));
                continue;
            }
            if (dryRun) { results.Add(new(resourceType, id, rule.DisplayName, true, mine is null ? "WouldUpsert" : "WouldEnable", mine is null ? (rule.Enabled ? "enabled" : "disabled") : null)); continue; }
            try
            {
                if (mine is null) await client.UpsertAnalyticRuleAsync(rule, ct); else await client.SetAnalyticRuleEnabledAsync(mine, true, ct);
                results.Add(new(resourceType, id, rule.DisplayName, true, mine is null ? "Upserted" : "Enabled"));
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new(resourceType, id, rule.DisplayName, false, "Failed", ex.Message)); }
        }
        return results;
    }

    public async Task<List<PlanItem>> DetectTemplateDriftAsync(IEnumerable<AnalyticRuleDefinition> existingRules, CancellationToken ct = default)
    {
        var withTpls = existingRules.Where(r => !string.IsNullOrWhiteSpace(r.AlertRuleTemplateName)).ToList();
        if (withTpls.Count == 0) return [];
        var tplMap = (await client.ListContentTemplatesAsync(null, ct))
            .Where(t => t.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(t.ContentId))
            .GroupBy(t => t.ContentId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(t => TemplateUpgradeService.ParseVersion(t.Version)).First(), StringComparer.OrdinalIgnoreCase);
        var drift = new List<PlanItem>();
        foreach (var rule in withTpls)
        {
            if (!tplMap.TryGetValue(rule.AlertRuleTemplateName!, out var tpl) || string.IsNullOrWhiteSpace(tpl.Version)) continue;
            var depVer = rule.TemplateVersion ?? "(unknown)";
            var tplParsed = TemplateUpgradeService.ParseVersion(tpl.Version);
            var depParsed = TemplateUpgradeService.ParseVersion(rule.TemplateVersion);
            var hasUpgrade = tplParsed > depParsed || (tplParsed == new Version(0, 0, 0, 0) && !string.Equals(depVer, tpl.Version, StringComparison.OrdinalIgnoreCase));
            if (hasUpgrade)
                drift.Add(new("ContentHubTemplateDrift", rule.ResolveRuleId(), rule.DisplayName, PlanOperation.Update, $"Template '{tpl.ContentId}' upgrade available: deployed v{depVer} -> catalog v{tpl.Version}"));
        }
        return drift;
    }

    public static AnalyticRuleDefinition? ExtractRuleFromMainTemplate(ContentTemplateInfo template, ContentHubSolutionSpec spec, SentinelWorkspaceTarget? target = null)
    {
        if (string.IsNullOrWhiteSpace(template.RawMainTemplateJson)) return null;
        JsonNode? parsed;
        try { parsed = JsonNode.Parse(template.RawMainTemplateJson); }
        catch (System.Text.Json.JsonException) { return null; }
        if (parsed is not JsonObject root || root["resources"] is not JsonArray resources) return null;
        var parameters = BuildParameterValues(root["parameters"] as JsonObject, target);
        var variables = BuildVariableValues(root["variables"] as JsonObject, parameters);
        foreach (var res in resources.OfType<JsonObject>())
        {
            if (!(res["type"] is JsonValue tv && tv.TryGetValue<string>(out var tStr) ? tStr : "").Contains("alertRule", StringComparison.OrdinalIgnoreCase)) continue;
            var cloned = (JsonObject)res.DeepClone();
            if (cloned["properties"] is JsonObject props) ResolveNode(props, parameters, variables, template.ContentId);
            if (cloned["kind"] is JsonValue kv && kv.TryGetValue<string>(out var ks)) cloned["kind"] = EvaluateArmString(ks, parameters, variables, "kind", template.ContentId);
            var rule = ContentLoaders.ParseAnalyticRuleJsonObject(cloned, $"contenthub:{template.PackageId}/{template.ContentId}");
            rule.Id = DeterministicGuid.FromString($"contenthub-rule:{template.ContentId}").ToString();
            rule.AlertRuleTemplateName = template.ContentId; rule.TemplateVersion = template.Version; rule.Enabled = spec.EnableDeployedRules; rule.SourceFormat = "ContentHub";
            if (!string.IsNullOrWhiteSpace(spec.SeverityOverride)) rule.Severity = SentinelPayloadBuilder.NormalizeSeverity(spec.SeverityOverride);
            return rule;
        }
        return null;
    }

    private static Dictionary<string, string> BuildParameterValues(JsonObject? paramsObj, SentinelWorkspaceTarget? target)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (paramsObj is not null) foreach (var (k, v) in paramsObj) if (v is JsonObject pd && pd["defaultValue"] is JsonValue dv) map[k] = dv.ToString();
        if (target is not null)
        {
            if (!string.IsNullOrWhiteSpace(target.WorkspaceName)) { map["workspace"] = target.WorkspaceName; map["workspaceName"] = target.WorkspaceName; }
            if (!string.IsNullOrWhiteSpace(target.Location)) { map["workspace-location"] = target.Location; map["location"] = target.Location; }
        }
        return map;
    }

    private static Dictionary<string, string> BuildVariableValues(JsonObject? varsObj, Dictionary<string, string> parameters)
    {
        var raw = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (varsObj is null) return raw;
        foreach (var (k, v) in varsObj) if (v is JsonValue jv) raw[k] = jv.ToString();
        for (var pass = 0; pass < 4; pass++)
        {
            var changed = false;
            foreach (var k in raw.Keys.ToList()) if (TryEvaluateArmExpression(raw[k], parameters, raw, out var ev) && !string.Equals(ev, raw[k], StringComparison.Ordinal)) { raw[k] = ev; changed = true; }
            if (!changed) break;
        }
        return raw;
    }

    private static void ResolveNode(JsonNode node, Dictionary<string, string> p, Dictionary<string, string> v, string tplId, int depth = 0)
    {
        if (depth > 64) return;
        if (node is JsonObject obj)
        {
            foreach (var k in obj.Select(x => x.Key).ToList())
                if (obj[k] is JsonValue jv && jv.TryGetValue<string>(out var s)) obj[k] = EvaluateArmString(s, p, v, k, tplId);
                else if (obj[k] is { } c) ResolveNode(c, p, v, tplId, depth + 1);
        }
        else if (node is JsonArray arr)
        {
            for (var i = 0; i < arr.Count; i++)
                if (arr[i] is JsonValue jv && jv.TryGetValue<string>(out var s)) arr[i] = EvaluateArmString(s, p, v, $"[{i}]", tplId);
                else if (arr[i] is { } c) ResolveNode(c, p, v, tplId, depth + 1);
        }
    }

    public static string EvaluateArmString(string raw, Dictionary<string, string> parameters, Dictionary<string, string> variables, string propertyName, string templateId)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith("[[", StringComparison.Ordinal)) return raw.Remove(raw.IndexOf("[[", StringComparison.Ordinal), 1);
        if (trimmed.Length < 2 || trimmed[0] != '[' || trimmed[^1] != ']' || !ArmFunctionCallRegex().IsMatch(trimmed[1..^1].Trim())) return raw;
        if (TryEvaluateArmExpression(trimmed, parameters, variables, out var resolved))
        {
            var chk = resolved.Trim();
            if (chk.Length >= 2 && chk[0] == '[' && chk[^1] == ']' && ArmFunctionCallRegex().IsMatch(chk[1..^1].Trim()))
                throw new InvalidOperationException($"Content Hub template '{templateId}' property '{propertyName}' contains unevaluated ARM expression '{resolved}'.");
            return resolved;
        }
        throw new InvalidOperationException($"Content Hub template '{templateId}' property '{propertyName}' contains unsupported or unresolved ARM expression '{raw}'.");
    }

    private static bool TryEvaluateArmExpression(string expr, Dictionary<string, string> p, Dictionary<string, string> v, out string result)
    {
        result = expr; var t = expr.Trim();
        return t.Length >= 2 && t[0] == '[' && t[^1] == ']' && TryEvalInner(t[1..^1].Trim(), p, v, out result, 0);
    }

    private static bool TryEvalInner(string inner, Dictionary<string, string> p, Dictionary<string, string> v, out string result, int depth)
    {
        result = ""; if (depth > 16) return false;
        inner = inner.Trim();
        if (TryParseSingleQuotedLiteral(inner, out result)) return true;
        var vm = VariablesCallRegex().Match(inner); if (vm.Success) return v.TryGetValue(vm.Groups["name"].Value, out result!);
        var pm = ParametersCallRegex().Match(inner); if (pm.Success) return p.TryGetValue(pm.Groups["name"].Value, out result!);
        var cm = CaseCallRegex().Match(inner);
        if (cm.Success && HasMatchingOuterParen(inner, inner.IndexOf('(')))
        {
            if (!TryEvalInner(cm.Groups["arg"].Value, p, v, out var argVal, depth + 1)) return false;
            var fn = cm.Groups["fn"].Value;
            result = fn.Equals("toLower", StringComparison.OrdinalIgnoreCase) ? argVal.ToLowerInvariant()
                : fn.Equals("toUpper", StringComparison.OrdinalIgnoreCase) ? argVal.ToUpperInvariant()
                : argVal.Trim();
            return true;
        }
        if (inner.StartsWith("replace(", StringComparison.OrdinalIgnoreCase) && HasMatchingOuterParen(inner, 7))
        {
            var rArgs = SplitArmArguments(inner[8..^1]);
            if (rArgs.Count != 3 || !TryEvalInner(rArgs[0], p, v, out var srcVal, depth + 1) || !TryEvalInner(rArgs[1], p, v, out var oldVal, depth + 1) || !TryEvalInner(rArgs[2], p, v, out var newVal, depth + 1) || string.IsNullOrEmpty(oldVal))
                return false;
            result = srcVal.Replace(oldVal, newVal, StringComparison.Ordinal);
            return true;
        }
        if (inner.StartsWith("concat(", StringComparison.OrdinalIgnoreCase) && HasMatchingOuterParen(inner, 6))
        {
            var sb = new StringBuilder();
            foreach (var arg in SplitArmArguments(inner[7..^1])) { if (!TryEvalInner(arg, p, v, out var part, depth + 1)) return false; sb.Append(part); }
            result = sb.ToString(); return true;
        }
        return false;
    }

    private static bool TryParseSingleQuotedLiteral(string s, out string value)
    {
        value = ""; if (s.Length < 2 || s[0] != '\'' || s[^1] != '\'') return false;
        var sb = new StringBuilder(s.Length - 2);
        for (var i = 1; i < s.Length - 1; i++)
            if (s[i] == '\'') { if (i + 1 < s.Length - 1 && s[i + 1] == '\'') { sb.Append('\''); i++; } else return false; }
            else sb.Append(s[i]);
        value = sb.ToString(); return true;
    }

    private static bool HasMatchingOuterParen(string s, int openIdx)
    {
        if (openIdx < 0 || s[^1] != ')') return false;
        var depth = 0; var inQ = false;
        for (var i = openIdx; i < s.Length; i++)
        {
            if (inQ) { if (s[i] == '\'' && i + 1 < s.Length && s[i + 1] == '\'') i++; else if (s[i] == '\'') inQ = false; continue; }
            if (s[i] == '\'') inQ = true; else if (s[i] == '(') depth++; else if (s[i] == ')' && --depth == 0) return i == s.Length - 1;
        }
        return false;
    }

    private static List<string> SplitArmArguments(string argsStr)
    {
        var result = new List<string>(); var cur = new StringBuilder(); var depth = 0; var inQ = false;
        for (var i = 0; i < argsStr.Length; i++)
        {
            var c = argsStr[i];
            if (inQ) { cur.Append(c); if (c == '\'' && i + 1 < argsStr.Length && argsStr[i + 1] == '\'') { cur.Append('\''); i++; } else if (c == '\'') inQ = false; continue; }
            if (c == '\'') { inQ = true; cur.Append(c); } else if (c == '(') { depth++; cur.Append(c); } else if (c == ')') { depth--; cur.Append(c); }
            else if (c == ',' && depth == 0) { result.Add(cur.ToString().Trim()); cur.Clear(); } else cur.Append(c);
        }
        if (cur.Length > 0) result.Add(cur.ToString().Trim());
        return result;
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]*\s*\(")] private static partial Regex ArmFunctionCallRegex();
    [GeneratedRegex(@"^variables\s*\(\s*'(?<name>[^']+)'\s*\)$", RegexOptions.IgnoreCase)] private static partial Regex VariablesCallRegex();
    [GeneratedRegex(@"^parameters\s*\(\s*'(?<name>[^']+)'\s*\)$", RegexOptions.IgnoreCase)] private static partial Regex ParametersCallRegex();
    [GeneratedRegex(@"^(?<fn>toLower|toUpper|trim)\s*\((?<arg>.+)\)$", RegexOptions.IgnoreCase)] private static partial Regex CaseCallRegex();
}
