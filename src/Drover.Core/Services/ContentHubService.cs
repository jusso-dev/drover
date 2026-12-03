using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed partial class ContentHubService(ISentinelClient client)
{
    public async Task<List<AnalyticRuleDefinition>> ExtractAnalyticRulesFromTemplatesAsync(
        ContentHubSolutionSpec spec,
        CancellationToken ct = default)
    {
        var templates = await client.ListContentTemplatesAsync(spec.ContentId, ct);
        var rules = new List<AnalyticRuleDefinition>();

        foreach (var tpl in templates)
        {
            if (!tpl.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase))
                continue;

            if (spec.IncludeTemplates.Count > 0 &&
                !spec.IncludeTemplates.Any(inc =>
                    tpl.DisplayName.Contains(inc, StringComparison.OrdinalIgnoreCase) ||
                    tpl.ContentId.Equals(inc, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (spec.ExcludeTemplates.Any(exc =>
                    tpl.DisplayName.Contains(exc, StringComparison.OrdinalIgnoreCase) ||
                    tpl.ContentId.Equals(exc, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(tpl.RawMainTemplateJson)) continue;

            var extracted = ExtractRuleFromMainTemplate(tpl, spec, client.Target);
            if (extracted is not null)
            {
                rules.Add(extracted);
            }
        }

        return rules;
    }

    /// <summary>
    /// Compares deployed workspace analytic rules that reference Content Hub templates against
    /// installed contentTemplates to surface available template upgrades / version drift.
    /// </summary>
    public async Task<List<PlanItem>> DetectTemplateDriftAsync(
        IEnumerable<AnalyticRuleDefinition> existingRules,
        CancellationToken ct = default)
    {
        var driftItems = new List<PlanItem>();
        var rulesWithTemplates = existingRules
            .Where(r => !string.IsNullOrWhiteSpace(r.AlertRuleTemplateName))
            .ToList();
        if (rulesWithTemplates.Count == 0) return driftItems;

        var templates = await client.ListContentTemplatesAsync(null, ct);
        var templateMap = templates
            .Where(t => t.ContentKind.Equals("AnalyticsRule", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(t.ContentId))
            .GroupBy(t => t.ContentId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (var rule in rulesWithTemplates)
        {
            if (!templateMap.TryGetValue(rule.AlertRuleTemplateName!, out var tpl)) continue;
            if (string.IsNullOrWhiteSpace(tpl.Version)) continue;

            var deployedVersion = rule.TemplateVersion ?? "(unknown)";
            if (!string.Equals(deployedVersion, tpl.Version, StringComparison.OrdinalIgnoreCase))
            {
                driftItems.Add(new PlanItem(
                    "ContentHubTemplateDrift",
                    rule.ResolveRuleId(),
                    rule.DisplayName,
                    PlanOperation.Update,
                    $"Template '{tpl.ContentId}' upgrade available: deployed v{deployedVersion} -> catalog v{tpl.Version}"));
            }
        }

        return driftItems;
    }

    public static AnalyticRuleDefinition? ExtractRuleFromMainTemplate(
        ContentTemplateInfo template,
        ContentHubSolutionSpec spec,
        SentinelWorkspaceTarget? target = null)
    {
        if (string.IsNullOrWhiteSpace(template.RawMainTemplateJson)) return null;
        var root = JsonNode.Parse(template.RawMainTemplateJson) as JsonObject;
        if (root?["resources"] is not JsonArray resources) return null;

        var parameters = BuildParameterValues(root["parameters"] as JsonObject, target);
        var variables = BuildVariableValues(root["variables"] as JsonObject, parameters);

        foreach (var res in resources.OfType<JsonObject>())
        {
            var type = res["type"]?.GetValue<string>() ?? string.Empty;
            if (!type.Contains("alertRule", StringComparison.OrdinalIgnoreCase)) continue;

            // Evaluate ARM expressions on properties (not ARM resource name/type wrapper expressions unless needed)
            var cloned = (JsonObject)res.DeepClone();
            if (cloned["properties"] is JsonObject props)
            {
                ResolveArmExpressionsInNode(props, parameters, variables, template.ContentId);
            }
            if (cloned["kind"] is JsonValue kindVal && kindVal.TryGetValue<string>(out var kindStr))
            {
                cloned["kind"] = EvaluateArmString(kindStr, parameters, variables, "kind", template.ContentId);
            }

            var rule = ContentLoaders.ParseAnalyticRuleJsonObject(cloned, $"contenthub:{template.PackageId}/{template.ContentId}");
            rule.Id = DeterministicGuid.FromString($"contenthub-rule:{template.ContentId}").ToString();
            rule.AlertRuleTemplateName = template.ContentId;
            rule.TemplateVersion = template.Version;
            rule.Enabled = spec.EnableDeployedRules;
            rule.SourceFormat = "ContentHub";

            if (!string.IsNullOrWhiteSpace(spec.SeverityOverride))
            {
                rule.Severity = SentinelPayloadBuilder.NormalizeSeverity(spec.SeverityOverride);
            }

            return rule;
        }

        return null;
    }

    private static Dictionary<string, string> BuildParameterValues(JsonObject? paramsObj, SentinelWorkspaceTarget? target)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (paramsObj is not null)
        {
            foreach (var kvp in paramsObj)
            {
                if (kvp.Value is JsonObject pDef && pDef["defaultValue"] is JsonValue dv)
                {
                    map[kvp.Key] = dv.ToString();
                }
            }
        }

        if (target is not null)
        {
            if (!string.IsNullOrWhiteSpace(target.WorkspaceName))
            {
                map["workspace"] = target.WorkspaceName;
                map["workspaceName"] = target.WorkspaceName;
            }
            if (!string.IsNullOrWhiteSpace(target.Location))
            {
                map["workspace-location"] = target.Location;
                map["location"] = target.Location;
            }
        }

        return map;
    }

    private static Dictionary<string, string> BuildVariableValues(JsonObject? varsObj, Dictionary<string, string> parameters)
    {
        var raw = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (varsObj is null) return raw;

        foreach (var kvp in varsObj)
        {
            if (kvp.Value is JsonValue jv)
            {
                raw[kvp.Key] = jv.ToString();
            }
        }

        // Resolve up to 4 passes for nested variable references
        for (var pass = 0; pass < 4; pass++)
        {
            var changed = false;
            foreach (var key in raw.Keys.ToList())
            {
                var current = raw[key];
                if (TryEvaluateArmExpression(current, parameters, raw, out var evaluated) &&
                    !string.Equals(evaluated, current, StringComparison.Ordinal))
                {
                    raw[key] = evaluated;
                    changed = true;
                }
            }
            if (!changed) break;
        }

        return raw;
    }

    private static void ResolveArmExpressionsInNode(
        JsonNode node,
        Dictionary<string, string> parameters,
        Dictionary<string, string> variables,
        string templateId)
    {
        if (node is JsonObject obj)
        {
            foreach (var key in obj.Select(k => k.Key).ToList())
            {
                var child = obj[key];
                if (child is JsonValue jv && jv.TryGetValue<string>(out var strVal))
                {
                    obj[key] = EvaluateArmString(strVal, parameters, variables, key, templateId);
                }
                else if (child is not null)
                {
                    ResolveArmExpressionsInNode(child, parameters, variables, templateId);
                }
            }
        }
        else if (node is JsonArray arr)
        {
            for (var i = 0; i < arr.Count; i++)
            {
                var item = arr[i];
                if (item is JsonValue jv && jv.TryGetValue<string>(out var strVal))
                {
                    arr[i] = EvaluateArmString(strVal, parameters, variables, $"[{i}]", templateId);
                }
                else if (item is not null)
                {
                    ResolveArmExpressionsInNode(item, parameters, variables, templateId);
                }
            }
        }
    }

    public static string EvaluateArmString(
        string raw,
        Dictionary<string, string> parameters,
        Dictionary<string, string> variables,
        string propertyName,
        string templateId)
    {
        var trimmed = raw.Trim();
        // ARM escaped literal bracket syntax: "[[...]" -> "[...]"
        if (trimmed.StartsWith("[[", StringComparison.Ordinal))
        {
            return raw.Replace("[[", "[", StringComparison.Ordinal);
        }

        if (!trimmed.StartsWith('[') || !trimmed.EndsWith(']'))
        {
            return raw;
        }

        // Only treat strings that look like ARM template function calls as ARM expressions
        var inner = trimmed[1..^1].Trim();
        if (!ArmFunctionCallRegex().IsMatch(inner))
        {
            return raw;
        }

        if (TryEvaluateArmExpression(trimmed, parameters, variables, out var resolved))
        {
            // Verify no nested unevaluated ARM expression survived
            var check = resolved.Trim();
            if (check.StartsWith('[') && check.EndsWith(']') && ArmFunctionCallRegex().IsMatch(check[1..^1].Trim()))
            {
                throw new InvalidOperationException(
                    $"Content Hub template '{templateId}' property '{propertyName}' contains unevaluated ARM expression '{resolved}'.");
            }
            return resolved;
        }

        throw new InvalidOperationException(
            $"Content Hub template '{templateId}' property '{propertyName}' contains unsupported or unresolved ARM expression '{raw}'.");
    }

    private static bool TryEvaluateArmExpression(
        string expr,
        Dictionary<string, string> parameters,
        Dictionary<string, string> variables,
        out string result)
    {
        result = expr;
        var trimmed = expr.Trim();
        if (!trimmed.StartsWith('[') || !trimmed.EndsWith(']')) return false;

        var inner = trimmed[1..^1].Trim();
        return TryEvalInner(inner, parameters, variables, out result);
    }

    private static bool TryEvalInner(
        string inner,
        Dictionary<string, string> parameters,
        Dictionary<string, string> variables,
        out string result)
    {
        result = string.Empty;
        inner = inner.Trim();

        // String literal: '...'
        if (inner.Length >= 2 && inner.StartsWith('\'') && inner.EndsWith('\''))
        {
            result = inner[1..^1].Replace("''", "'");
            return true;
        }

        // variables('name')
        var varMatch = VariablesCallRegex().Match(inner);
        if (varMatch.Success)
        {
            var name = varMatch.Groups["name"].Value;
            if (variables.TryGetValue(name, out var val))
            {
                result = val;
                return true;
            }
            return false;
        }

        // parameters('name')
        var paramMatch = ParametersCallRegex().Match(inner);
        if (paramMatch.Success)
        {
            var name = paramMatch.Groups["name"].Value;
            if (parameters.TryGetValue(name, out var val))
            {
                result = val;
                return true;
            }
            return false;
        }

        // toLower(...) / toUpper(...)
        var caseMatch = CaseCallRegex().Match(inner);
        if (caseMatch.Success)
        {
            if (!TryEvalInner(caseMatch.Groups["arg"].Value, parameters, variables, out var argVal))
                return false;
            result = caseMatch.Groups["fn"].Value.Equals("toLower", StringComparison.OrdinalIgnoreCase)
                ? argVal.ToLowerInvariant()
                : argVal.ToUpperInvariant();
            return true;
        }

        // concat(a, b, c)
        if (inner.StartsWith("concat(", StringComparison.OrdinalIgnoreCase) && inner.EndsWith(')'))
        {
            var argsStr = inner["concat(".Length..^1];
            var args = SplitArmArguments(argsStr);
            var sb = new StringBuilder();
            foreach (var arg in args)
            {
                if (!TryEvalInner(arg, parameters, variables, out var part)) return false;
                sb.Append(part);
            }
            result = sb.ToString();
            return true;
        }

        return false;
    }

    private static List<string> SplitArmArguments(string argsStr)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        var depth = 0;
        var inQuote = false;

        for (var i = 0; i < argsStr.Length; i++)
        {
            var c = argsStr[i];
            if (inQuote)
            {
                current.Append(c);
                if (c == '\'' && i + 1 < argsStr.Length && argsStr[i + 1] == '\'')
                {
                    current.Append('\'');
                    i++;
                }
                else if (c == '\'')
                {
                    inQuote = false;
                }
                continue;
            }

            if (c == '\'') { inQuote = true; current.Append(c); continue; }
            if (c == '(') { depth++; current.Append(c); continue; }
            if (c == ')') { depth--; current.Append(c); continue; }
            if (c == ',' && depth == 0)
            {
                result.Add(current.ToString().Trim());
                current.Clear();
                continue;
            }
            current.Append(c);
        }

        if (current.Length > 0) result.Add(current.ToString().Trim());
        return result;
    }

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]*\s*\(")]
    private static partial Regex ArmFunctionCallRegex();

    [GeneratedRegex(@"^variables\s*\(\s*'(?<name>[^']+)'\s*\)$", RegexOptions.IgnoreCase)]
    private static partial Regex VariablesCallRegex();

    [GeneratedRegex(@"^parameters\s*\(\s*'(?<name>[^']+)'\s*\)$", RegexOptions.IgnoreCase)]
    private static partial Regex ParametersCallRegex();

    [GeneratedRegex(@"^(?<fn>toLower|toUpper)\s*\((?<arg>.+)\)$", RegexOptions.IgnoreCase)]
    private static partial Regex CaseCallRegex();
}
