using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Converters.Defender;

public sealed record DetectionPublishItem(string Id, string DisplayName, string Action, string Method, string Url, JsonObject Payload, bool Succeeded = true, string? Message = null, List<ConversionWarning>? Warnings = null);

/// <summary>
/// Live Defender XDR custom detections through Microsoft Graph v1.0 (Graph-audience token, permission CustomDetection.Read.All to list,
/// CustomDetection.ReadWrite.All to publish). Publishing is dry-run unless <c>apply</c> is true: the dry run returns the exact
/// method, URL and body that would be sent and performs no Graph write.
/// </summary>
public static class DefenderDetectionService
{
    public static async Task<List<DefenderDetectionRule>> ListAsync(ISentinelClient client, CancellationToken ct = default) =>
        (await client.ListGraphCollectionAsync(DefenderDetectionCatalog.DetectionRulesPath, ct)).Select(DefenderDetectionRule.FromGraphJson).ToList();

    /// <summary>Plans (and with <paramref name="apply"/> performs) create-or-update of each rule. Existing ids are PATCHed, new ids POSTed.</summary>
    public static async Task<List<DetectionPublishItem>> PublishAsync(ISentinelClient client, IReadOnlyList<SentinelToDefenderResult> converted, bool apply, bool allowErrors, CancellationToken ct = default)
    {
        var existing = (await ListAsync(client, ct)).Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var results = new List<DetectionPublishItem>();
        foreach (var c in converted)
        {
            if (c.Rule is null) { results.Add(new(c.Source.ResolveRuleId(), c.Source.DisplayName, "Skipped", "", "", new JsonObject(), false, "Not convertible.", c.Warnings)); continue; }
            var update = existing.Contains(c.Rule.Id);
            var url = update ? $"{DefenderDetectionCatalog.DetectionRulesPath}/{Uri.EscapeDataString(c.Rule.Id)}" : DefenderDetectionCatalog.DetectionRulesPath;
            var method = update ? "PATCH" : "POST";
            var payload = c.Rule.ToGraphJson(forUpdate: update);
            if (c.HasErrors && !allowErrors) { results.Add(new(c.Rule.Id, c.Rule.DisplayName, "Blocked", method, url, payload, false, "Conversion has errors; fix them or pass --allow-errors.", c.Warnings)); continue; }
            if (!apply) { results.Add(new(c.Rule.Id, c.Rule.DisplayName, update ? "WouldUpdate" : "WouldCreate", method, url, payload, true, null, c.Warnings)); continue; }
            try
            {
                await client.SendGraphAsync(update ? HttpMethod.Patch : HttpMethod.Post, url, payload, ct);
                results.Add(new(c.Rule.Id, c.Rule.DisplayName, update ? "Updated" : "Created", method, url, payload, true, null, c.Warnings));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new(c.Rule.Id, c.Rule.DisplayName, "Failed", method, url, payload, false, ex.Message, c.Warnings));
            }
        }
        return results;
    }

    /// <summary>Loads analytic rules (YAML / ARM JSON) or Defender detection payloads (JSON with queryCondition) from a file.</summary>
    public static (List<AnalyticRuleDefinition> Sentinel, List<(DefenderDetectionRule Rule, DetectionSidecar? Sidecar)> Defender) LoadFile(string path)
    {
        var text = File.ReadAllText(path);
        var ext = Path.GetExtension(path);
        if (ext.Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            var node = JsonNode.Parse(text);
            var objs = node switch
            {
                JsonArray arr => arr.OfType<JsonObject>().ToList(),
                JsonObject o when o["value"] is JsonArray v && o["queryCondition"] is null => v.OfType<JsonObject>().ToList(),
                JsonObject o => [o],
                _ => []
            };
            if (objs.Count > 0 && objs.All(o => o["queryCondition"] is not null))
                return ([], objs.Select(o => (DefenderDetectionRule.FromGraphJson(o), DetectionSidecar.FromJson(o["@drover.sidecar"]))).ToList());
        }
        return (ContentLoaders.LoadAnalyticRules(path), []);
    }
}
