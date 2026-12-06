using System.Text.Json.Nodes;

namespace Drover.Core.Converters.Defender;

/// <summary>
/// A Microsoft Defender XDR custom detection rule as exposed by Microsoft Graph v1.0 <c>security/rules/detectionRules</c>.
/// Shape per https://raw.githubusercontent.com/microsoftgraph/microsoft-graph-docs-contrib/main/api-reference/v1.0/resources/security-detectionrule.md
/// (detectionAction, alertTemplate, entityMappingConfiguration, mitreTactic, mitreTechnique, automatedActionSet, organizationalScope, ruleSchedule pages).
/// Entity mappings and automated actions are kept as collection name -> list of {property: column} so every documented
/// collection round-trips without a class per entity type.
/// </summary>
public sealed class DefenderDetectionRule
{
    public string Id { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Description { get; set; } = "";
    /// <summary>enabled | disabled | autoDisabled | unknownFutureValue.</summary>
    public string Status { get; set; } = "enabled";
    public string QueryText { get; set; } = "";
    /// <summary>ISO 8601 duration. <see cref="DefenderDetectionCatalog.NrtFrequency"/> means Continuous (NRT).</summary>
    public string Frequency { get; set; } = "PT1H";
    /// <summary>Read from responses only (beta / future v1.0 <c>schedule.lookback</c>); never sent, v1.0 ruleSchedule documents only frequency.</summary>
    public string? Lookback { get; set; }
    public DefenderAlertTemplate AlertTemplate { get; set; } = new();
    /// <summary>automatedActionSet: e.g. isolateDevices -> [{deviceIdColumn, isolationType}].</summary>
    public Dictionary<string, List<Dictionary<string, JsonNode?>>> AutomatedActions { get; set; } = [];
    /// <summary>organizationalScope.deviceGroups.</summary>
    public List<string> DeviceGroups { get; set; } = [];
    public string? CreatedBy { get; set; } public string? CreatedDateTime { get; set; }
    public string? LastModifiedBy { get; set; } public string? LastModifiedDateTime { get; set; }

    public bool IsNrt => IsZeroDuration(Frequency);

    internal static bool IsZeroDuration(string? iso) =>
        iso is not null && (iso.Trim() == "0" || (DefenderDetectionConverter.TryParseDuration(iso, out var ts) && ts == TimeSpan.Zero));

    /// <summary>Graph request body. <paramref name="forUpdate"/> drops <c>id</c> (PATCH body per security-detectionrule-update.md).</summary>
    public JsonObject ToGraphJson(bool forUpdate = false)
    {
        var tpl = new JsonObject { ["title"] = AlertTemplate.Title, ["description"] = AlertTemplate.Description, ["severity"] = AlertTemplate.Severity };
        if (!string.IsNullOrWhiteSpace(AlertTemplate.RecommendedActions)) tpl["recommendedActions"] = AlertTemplate.RecommendedActions;
        if (AlertTemplate.CustomDetails.Count > 0) { var cd = new JsonObject(); foreach (var (k, v) in AlertTemplate.CustomDetails) cd[k] = v; tpl["customDetails"] = cd; }
        if (AlertTemplate.EntityMappings.Count > 0) tpl["entityMappings"] = CollectionsToJson(AlertTemplate.EntityMappings.ToDictionary(kv => kv.Key, kv => kv.Value.Select(d => d.ToDictionary(x => x.Key, x => (JsonNode?)x.Value)).ToList()));
        if (AlertTemplate.Tactics.Count > 0)
            tpl["tactics"] = new JsonArray(AlertTemplate.Tactics.Select(t => (JsonNode)new JsonObject
            {
                ["tactic"] = t.Tactic,
                ["techniques"] = new JsonArray(t.Techniques.Select(x => (JsonNode)new JsonObject { ["technique"] = x.Technique, ["subTechniques"] = new JsonArray(x.SubTechniques.Select(s => (JsonNode)s).ToArray()) }).ToArray())
            }).ToArray());
        var action = new JsonObject { ["alertTemplate"] = tpl };
        if (AutomatedActions.Count > 0) action["automatedActions"] = CollectionsToJson(AutomatedActions);
        if (DeviceGroups.Count > 0) action["organizationalScope"] = new JsonObject { ["deviceGroups"] = new JsonArray(DeviceGroups.Select(g => (JsonNode)g).ToArray()) };
        var o = new JsonObject();
        if (!forUpdate) o["id"] = Id;
        o["displayName"] = DisplayName;
        o["description"] = Description;
        o["status"] = Status;
        o["queryCondition"] = new JsonObject { ["queryText"] = QueryText };
        o["schedule"] = new JsonObject { ["frequency"] = Frequency };
        o["detectionAction"] = action;
        return o;
    }

    private static JsonObject CollectionsToJson(Dictionary<string, List<Dictionary<string, JsonNode?>>> src)
    {
        var o = new JsonObject();
        foreach (var (name, items) in src)
        {
            if (items.Count == 0) continue;
            o[name] = new JsonArray(items.Select(i => { var x = new JsonObject(); foreach (var (k, v) in i) x[k] = v?.DeepClone(); return (JsonNode)x; }).ToArray());
        }
        return o;
    }

    /// <summary>Parses a Graph detectionRule object (GET/list response or a saved payload). Unknown properties are ignored.</summary>
    public static DefenderDetectionRule FromGraphJson(JsonObject o)
    {
        var r = new DefenderDetectionRule
        {
            Id = Str(o, "id") ?? "", DisplayName = Str(o, "displayName") ?? "", Description = Str(o, "description") ?? "",
            Status = Str(o, "status") ?? "enabled", QueryText = Str(o["queryCondition"] as JsonObject, "queryText") ?? "",
            CreatedBy = Str(o, "createdBy"), CreatedDateTime = Str(o, "createdDateTime"), LastModifiedBy = Str(o, "lastModifiedBy"), LastModifiedDateTime = Str(o, "lastModifiedDateTime"),
        };
        if (o["schedule"] is JsonObject s)
        {
            r.Frequency = Str(s, "frequency") ?? LegacyPeriod(Str(s, "period")) ?? "PT1H";
            r.Lookback = Str(s, "lookback");
        }
        if (o["detectionAction"] is JsonObject da)
        {
            if (da["alertTemplate"] is JsonObject t)
            {
                var at = r.AlertTemplate;
                at.Title = Str(t, "title") ?? ""; at.Description = Str(t, "description") ?? ""; at.Severity = Str(t, "severity") ?? "medium";
                at.RecommendedActions = Str(t, "recommendedActions"); at.Category = Str(t, "category");
                if (t["customDetails"] is JsonObject cd) foreach (var (k, v) in cd) if (!k.StartsWith('@') && v is JsonValue jv && jv.TryGetValue<string>(out var col)) at.CustomDetails[k] = col;
                if (t["entityMappings"] is JsonObject em)
                    foreach (var (name, node) in JsonToCollections(em))
                        at.EntityMappings[name] = node.Select(d => d.Where(x => x.Value is JsonValue v && v.TryGetValue<string>(out _)).ToDictionary(x => x.Key, x => x.Value!.GetValue<string>())).Where(d => d.Count > 0).ToList();
                if (t["tactics"] is JsonArray tacs)
                    foreach (var tac in tacs.OfType<JsonObject>())
                    {
                        var mt = new DefenderMitreTactic { Tactic = Str(tac, "tactic") ?? "" };
                        if (tac["techniques"] is JsonArray techs)
                            foreach (var te in techs.OfType<JsonObject>())
                                mt.Techniques.Add(new() { Technique = Str(te, "technique") ?? "", SubTechniques = te["subTechniques"] is JsonArray subs ? subs.Select(x => x?.GetValue<string>() ?? "").Where(x => x.Length > 0).ToList() : [] });
                        at.Tactics.Add(mt);
                    }
            }
            if (da["automatedActions"] is JsonObject aa) r.AutomatedActions = JsonToCollections(aa);
            if (da["organizationalScope"] is JsonObject os && os["deviceGroups"] is JsonArray dg) r.DeviceGroups = dg.Select(x => x?.GetValue<string>() ?? "").Where(x => x.Length > 0).ToList();
        }
        return r;
    }

    private static Dictionary<string, List<Dictionary<string, JsonNode?>>> JsonToCollections(JsonObject o)
    {
        var d = new Dictionary<string, List<Dictionary<string, JsonNode?>>>(StringComparer.Ordinal);
        foreach (var (name, node) in o)
        {
            if (name.StartsWith('@') || node is not JsonArray arr) continue;
            var list = arr.OfType<JsonObject>().Select(x => x.Where(p => !p.Key.StartsWith('@')).ToDictionary(p => p.Key, p => p.Value?.DeepClone())).Where(x => x.Count > 0).ToList();
            if (list.Count > 0) d[name] = list;
        }
        return d;
    }

    /// <summary>Beta <c>schedule.period</c> (deprecated, removed 2026-10-01): 0, 1H, 3H, 12H, 24H.</summary>
    private static string? LegacyPeriod(string? p) => p?.Trim().ToUpperInvariant() switch
    {
        null or "" => null, "0" => DefenderDetectionCatalog.NrtFrequency, "1H" => "PT1H", "3H" => "PT3H", "12H" => "PT12H", "24H" => "P1D", _ => null
    };

    private static string? Str(JsonObject? o, string key) => o?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}

public sealed class DefenderAlertTemplate
{
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    /// <summary>informational | low | medium | high.</summary>
    public string Severity { get; set; } = "medium";
    public string? RecommendedActions { get; set; }
    /// <summary>Portal "Category". Not on the v1.0 alertTemplate resource page; read if a response carries it, never sent.</summary>
    public string? Category { get; set; }
    /// <summary>alertCustomDetails (open type): key -> query column.</summary>
    public Dictionary<string, string> CustomDetails { get; set; } = [];
    /// <summary>entityMappingConfiguration: collection (accounts, hosts, ...) -> items of {xxxColumn: column}.</summary>
    public Dictionary<string, List<Dictionary<string, string>>> EntityMappings { get; set; } = [];
    public List<DefenderMitreTactic> Tactics { get; set; } = [];
}

public sealed class DefenderMitreTactic { public string Tactic { get; set; } = ""; public List<DefenderMitreTechnique> Techniques { get; set; } = []; }
public sealed class DefenderMitreTechnique { public string Technique { get; set; } = ""; public List<string> SubTechniques { get; set; } = []; }
