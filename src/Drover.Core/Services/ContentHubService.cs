using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class ContentHubService(ISentinelClient client)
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

            var extracted = ExtractRuleFromMainTemplate(tpl, spec);
            if (extracted is not null)
            {
                rules.Add(extracted);
            }
        }

        return rules;
    }

    public static AnalyticRuleDefinition? ExtractRuleFromMainTemplate(
        ContentTemplateInfo template,
        ContentHubSolutionSpec spec)
    {
        if (string.IsNullOrWhiteSpace(template.RawMainTemplateJson)) return null;
        var root = JsonNode.Parse(template.RawMainTemplateJson) as JsonObject;
        if (root?["resources"] is not JsonArray resources) return null;

        foreach (var res in resources.OfType<JsonObject>())
        {
            var type = res["type"]?.GetValue<string>() ?? string.Empty;
            if (!type.Contains("alertRule", StringComparison.OrdinalIgnoreCase)) continue;

            var rule = ContentLoaders.ParseAnalyticRuleJsonObject(res, $"contenthub:{template.PackageId}/{template.ContentId}");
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
}
