using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core.Loaders;

public static partial class ContentLoaders
{
    private static readonly IDeserializer YamlDeserializer = new DeserializerBuilder()
        .WithNamingConvention(CamelCaseNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    public static List<AnalyticRuleDefinition> LoadAnalyticRules(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();

        if (ext == ".json")
        {
            return ParseAnalyticRuleJson(content, filePath);
        }

        return [ParseAnalyticRuleYaml(content, filePath)];
    }

    public static AnalyticRuleDefinition ParseAnalyticRuleYaml(string yaml, string? sourcePath = null)
    {
        var raw = new DeserializerBuilder().Build().Deserialize<Dictionary<object, object?>>(yaml)
            ?? throw new InvalidOperationException($"Empty analytic rule YAML '{sourcePath}'.");
        var dict = NormalizeDict(raw);

        // Supports both Microsoft Azure-Sentinel GitHub YAML (`name`, `queryFrequency: 1h`, `triggerOperator: gt`)
        // and Drover/ARM camelCase YAML (`displayName`, `queryFrequency: PT1H`, `triggerOperator: GreaterThan`).
        var rule = new AnalyticRuleDefinition
        {
            Id = GetStr(dict, "id") ?? string.Empty,
            DisplayName = GetStr(dict, "displayName") ?? GetStr(dict, "name") ?? Path.GetFileNameWithoutExtension(sourcePath ?? "AnalyticRule"),
            Description = GetStr(dict, "description") ?? string.Empty,
            Kind = NormalizeKind(GetStr(dict, "kind")),
            Severity = SentinelPayloadBuilder.NormalizeSeverity(GetStr(dict, "severity")),
            Enabled = GetBool(dict, "enabled", true),
            Query = GetStr(dict, "query") ?? string.Empty,
            QueryFrequency = NormalizeDuration(GetStr(dict, "queryFrequency"), "PT1H"),
            QueryPeriod = NormalizeDuration(GetStr(dict, "queryPeriod"), "PT1H"),
            TriggerOperator = NormalizeTriggerOp(GetStr(dict, "triggerOperator")),
            TriggerThreshold = GetInt(dict, "triggerThreshold", 0),
            SuppressionDuration = NormalizeDuration(GetStr(dict, "suppressionDuration"), "PT5H"),
            SuppressionEnabled = GetBool(dict, "suppressionEnabled", false),
            Tactics = GetStrList(dict, "tactics"),
            Techniques = GetStrList(dict, "relevantTechniques").Concat(GetStrList(dict, "techniques")).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            SubTechniques = GetStrList(dict, "subTechniques"),
            AlertRuleTemplateName = GetStr(dict, "alertRuleTemplateName"),
            TemplateVersion = GetStr(dict, "version") ?? GetStr(dict, "templateVersion"),
            SourceFormat = "NativeYaml",
            SourcePath = sourcePath
        };

        if (dict.TryGetValue("entityMappings", out var emRaw) && emRaw is List<object?> emList)
        {
            foreach (var item in emList.OfType<Dictionary<string, object?>>())
            {
                var em = new EntityMappingDefinition
                {
                    EntityType = GetStr(item, "entityType") ?? string.Empty
                };
                if (item.TryGetValue("fieldMappings", out var fmRaw) && fmRaw is List<object?> fmList)
                {
                    foreach (var fm in fmList.OfType<Dictionary<string, object?>>())
                    {
                        em.FieldMappings.Add(new FieldMappingDefinition
                        {
                            Identifier = GetStr(fm, "identifier") ?? string.Empty,
                            ColumnName = GetStr(fm, "columnName") ?? string.Empty
                        });
                    }
                }
                rule.EntityMappings.Add(em);
            }
        }

        if (dict.TryGetValue("customDetails", out var cdRaw) && cdRaw is Dictionary<string, object?> cdDict)
        {
            foreach (var kvp in cdDict)
            {
                if (kvp.Value is not null) rule.CustomDetails[kvp.Key] = kvp.Value.ToString()!;
            }
        }

        if (dict.TryGetValue("eventGroupingSettings", out var egRaw) && egRaw is Dictionary<string, object?> egDict)
        {
            rule.EventGroupingAggregationKind = GetStr(egDict, "aggregationKind") ?? "SingleAlert";
        }

        return rule;
    }

    public static List<AnalyticRuleDefinition> ParseAnalyticRuleJson(string json, string? sourcePath = null)
    {
        var results = new List<AnalyticRuleDefinition>();
        var node = JsonNode.Parse(json);

        if (node is JsonArray arr)
        {
            foreach (var item in arr.OfType<JsonObject>())
            {
                results.Add(ParseAnalyticRuleJsonObject(item, sourcePath));
            }
        }
        else if (node is JsonObject obj)
        {
            // Support ARM template with resources[] containing alertRules / alertRuleTemplates
            if (obj["resources"] is JsonArray resources)
            {
                foreach (var res in resources.OfType<JsonObject>())
                {
                    var type = res["type"]?.GetValue<string>() ?? string.Empty;
                    if (type.Contains("alertRule", StringComparison.OrdinalIgnoreCase))
                    {
                        results.Add(ParseAnalyticRuleJsonObject(res, sourcePath));
                    }
                }
            }
            else
            {
                results.Add(ParseAnalyticRuleJsonObject(obj, sourcePath));
            }
        }

        return results;
    }

    public static AnalyticRuleDefinition ParseAnalyticRuleJsonObject(JsonObject obj, string? sourcePath = null)
    {
        var props = obj["properties"] as JsonObject ?? obj;
        var rule = new AnalyticRuleDefinition
        {
            Id = props["id"]?.GetValue<string>() ?? obj["name"]?.GetValue<string>() ?? string.Empty,
            Kind = NormalizeKind(obj["kind"]?.GetValue<string>() ?? props["kind"]?.GetValue<string>()),
            DisplayName = props["displayName"]?.GetValue<string>() ?? props["name"]?.GetValue<string>() ?? "Analytic Rule",
            Description = props["description"]?.GetValue<string>() ?? string.Empty,
            Severity = SentinelPayloadBuilder.NormalizeSeverity(props["severity"]?.GetValue<string>()),
            Enabled = props["enabled"]?.GetValue<bool>() ?? true,
            Query = props["query"]?.GetValue<string>() ?? string.Empty,
            QueryFrequency = NormalizeDuration(props["queryFrequency"]?.GetValue<string>(), "PT1H"),
            QueryPeriod = NormalizeDuration(props["queryPeriod"]?.GetValue<string>(), "PT1H"),
            TriggerOperator = NormalizeTriggerOp(props["triggerOperator"]?.GetValue<string>()),
            TriggerThreshold = props["triggerThreshold"]?.GetValue<int>() ?? 0,
            SuppressionDuration = NormalizeDuration(props["suppressionDuration"]?.GetValue<string>(), "PT5H"),
            SuppressionEnabled = props["suppressionEnabled"]?.GetValue<bool>() ?? false,
            AlertRuleTemplateName = props["alertRuleTemplateName"]?.GetValue<string>(),
            TemplateVersion = props["templateVersion"]?.GetValue<string>() ?? props["version"]?.GetValue<string>(),
            SourceFormat = "Json",
            SourcePath = sourcePath
        };

        if (props["tactics"] is JsonArray tArr)
            rule.Tactics.AddRange(tArr.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["techniques"] is JsonArray techArr)
            rule.Techniques.AddRange(techArr.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["subTechniques"] is JsonArray subArr)
            rule.SubTechniques.AddRange(subArr.Select(x => x?.GetValue<string>()).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["entityMappings"] is JsonArray emArr)
        {
            foreach (var emNode in emArr.OfType<JsonObject>())
            {
                var em = new EntityMappingDefinition
                {
                    EntityType = emNode["entityType"]?.GetValue<string>() ?? string.Empty
                };
                if (emNode["fieldMappings"] is JsonArray fmArr)
                {
                    foreach (var fmNode in fmArr.OfType<JsonObject>())
                    {
                        em.FieldMappings.Add(new FieldMappingDefinition
                        {
                            Identifier = fmNode["identifier"]?.GetValue<string>() ?? string.Empty,
                            ColumnName = fmNode["columnName"]?.GetValue<string>() ?? string.Empty
                        });
                    }
                }
                rule.EntityMappings.Add(em);
            }
        }

        return rule;
    }

    public static HuntingQueryDefinition LoadHuntingQuery(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();

        if (ext == ".kql")
        {
            return ParseKqlHuntingFile(content, filePath);
        }

        if (ext == ".json")
        {
            var hunt = JsonSerializer.Deserialize<HuntingQueryDefinition>(content, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidOperationException($"Invalid hunting query JSON '{filePath}'.");
            hunt.SourcePath = filePath;
            return hunt;
        }

        var raw = new DeserializerBuilder().Build().Deserialize<Dictionary<object, object?>>(content)
            ?? throw new InvalidOperationException($"Invalid hunting query YAML '{filePath}'.");
        var dict = NormalizeDict(raw);

        return new HuntingQueryDefinition
        {
            Id = GetStr(dict, "id") ?? string.Empty,
            DisplayName = GetStr(dict, "displayName") ?? GetStr(dict, "name") ?? Path.GetFileNameWithoutExtension(filePath),
            Description = GetStr(dict, "description") ?? string.Empty,
            Query = GetStr(dict, "query") ?? string.Empty,
            Category = GetStr(dict, "category") ?? "Hunting Queries",
            Tactics = GetStrList(dict, "tactics"),
            Techniques = GetStrList(dict, "relevantTechniques").Concat(GetStrList(dict, "techniques")).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Author = GetStr(dict, "author"),
            SourcePath = filePath
        };
    }

    public static HuntingQueryDefinition ParseKqlHuntingFile(string content, string? sourcePath = null)
    {
        var hunt = new HuntingQueryDefinition
        {
            DisplayName = Path.GetFileNameWithoutExtension(sourcePath ?? "HuntingQuery"),
            SourcePath = sourcePath
        };

        var lines = content.Split('\n');
        var queryLines = new List<string>();
        var inHeader = true;

        foreach (var rawLine in lines)
        {
            var trimmed = rawLine.Trim();
            if (inHeader && trimmed.StartsWith("//"))
            {
                var commentBody = trimmed[2..].Trim();
                var metaMatch = KqlMetaRegex().Match(commentBody);
                if (metaMatch.Success)
                {
                    var key = metaMatch.Groups["k"].Value.ToLowerInvariant();
                    var val = metaMatch.Groups["v"].Value.Trim();
                    switch (key)
                    {
                        case "id": hunt.Id = val; break;
                        case "name" or "title" or "displayname": hunt.DisplayName = val; break;
                        case "description": hunt.Description = val; break;
                        case "author": hunt.Author = val; break;
                        case "tactics": hunt.Tactics.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        case "techniques": hunt.Techniques.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        default: hunt.Tags[key] = val; break;
                    }
                    continue;
                }
            }
            else if (!string.IsNullOrWhiteSpace(trimmed))
            {
                inHeader = false;
            }

            queryLines.Add(rawLine.TrimEnd('\r'));
        }

        hunt.Query = string.Join("\n", queryLines).Trim();
        return hunt;
    }

    public static WatchlistDefinition LoadWatchlist(WatchlistSourceConfig config, string resolvedPath)
    {
        var content = File.ReadAllText(resolvedPath);
        var ext = Path.GetExtension(resolvedPath).ToLowerInvariant();

        var wl = new WatchlistDefinition
        {
            Alias = config.Alias,
            DisplayName = string.IsNullOrWhiteSpace(config.DisplayName) ? config.Alias : config.DisplayName,
            Description = config.Description ?? $"Watchlist imported from {Path.GetFileName(resolvedPath)}",
            Provider = string.IsNullOrWhiteSpace(config.Provider) ? "Drover" : config.Provider,
            ItemsSearchKey = config.ItemsSearchKey,
            Labels = [.. config.Labels],
            SourcePath = resolvedPath
        };

        if (ext == ".json")
        {
            var rows = JsonSerializer.Deserialize<List<Dictionary<string, object?>>>(content);
            if (rows is not null) wl.Items.AddRange(rows);
        }
        else
        {
            var rows = CsvHelper.Parse(content);
            foreach (var r in rows)
            {
                wl.Items.Add(r.ToDictionary(kvp => kvp.Key, kvp => (object?)kvp.Value));
            }
        }

        return wl;
    }

    public static AutomationRuleDefinition LoadAutomationRule(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        AutomationRuleDefinition rule;

        if (ext == ".json")
        {
            rule = JsonSerializer.Deserialize<AutomationRuleDefinition>(content, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidOperationException($"Invalid automation rule JSON '{filePath}'.");
        }
        else
        {
            rule = YamlDeserializer.Deserialize<AutomationRuleDefinition>(content)
                ?? throw new InvalidOperationException($"Invalid automation rule YAML '{filePath}'.");
        }

        rule.SourcePath = filePath;
        return rule;
    }

    public static WorkbookDefinition LoadWorkbook(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var node = JsonNode.Parse(content) as JsonObject
            ?? throw new InvalidOperationException($"Invalid workbook JSON '{filePath}'.");

        // Supports either full ARM workbook envelope or raw gallery workbook JSON
        if (node["properties"] is JsonObject props && props["serializedData"] is not null)
        {
            return new WorkbookDefinition
            {
                Id = node["name"]?.GetValue<string>() ?? string.Empty,
                DisplayName = props["displayName"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(filePath),
                Category = props["category"]?.GetValue<string>() ?? "sentinel",
                Location = node["location"]?.GetValue<string>() ?? string.Empty,
                Version = props["version"]?.GetValue<string>() ?? "Notebook/1.0",
                SerializedData = props["serializedData"]!.GetValue<string>(),
                SourcePath = filePath
            };
        }

        return new WorkbookDefinition
        {
            DisplayName = node["displayName"]?.GetValue<string>() ?? Path.GetFileNameWithoutExtension(filePath),
            Category = "sentinel",
            SerializedData = content,
            SourcePath = filePath
        };
    }

    public static KqlParserDefinition LoadParser(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();

        if (ext == ".kql")
        {
            var hunt = ParseKqlHuntingFile(content, filePath);
            return new KqlParserDefinition
            {
                Id = hunt.Id,
                DisplayName = hunt.DisplayName,
                FunctionAlias = hunt.Tags.GetValueOrDefault("alias") ?? hunt.Tags.GetValueOrDefault("functionalias") ?? Path.GetFileNameWithoutExtension(filePath),
                FunctionParameters = hunt.Tags.GetValueOrDefault("parameters") ?? hunt.Tags.GetValueOrDefault("functionparameters"),
                Description = hunt.Description,
                Query = hunt.Query,
                SourcePath = filePath
            };
        }

        var parser = YamlDeserializer.Deserialize<KqlParserDefinition>(content)
            ?? throw new InvalidOperationException($"Invalid KQL parser YAML '{filePath}'.");
        parser.SourcePath = filePath;
        return parser;
    }

    public static string NormalizeDuration(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var v = value.Trim();
        if (v.StartsWith('P') || v.StartsWith('p')) return v.ToUpperInvariant();

        // Support Microsoft Azure-Sentinel GitHub shorthand: 5m, 1h, 1d
        var m = ShorthandDurationRegex().Match(v);
        if (m.Success)
        {
            var n = m.Groups["n"].Value;
            return m.Groups["u"].Value.ToLowerInvariant() switch
            {
                "m" => $"PT{n}M",
                "h" => $"PT{n}H",
                "d" => $"P{n}D",
                _ => fallback
            };
        }

        return v;
    }

    private static string NormalizeTriggerOp(string? op) =>
        (op?.Trim().ToLowerInvariant()) switch
        {
            "gt" or "greaterthan" => "GreaterThan",
            "lt" or "lessthan" => "LessThan",
            "eq" or "equal" => "Equal",
            "ne" or "notequal" => "NotEqual",
            _ => "GreaterThan"
        };

    private static string NormalizeKind(string? kind) =>
        (kind?.Trim().ToLowerInvariant()) switch
        {
            "nrt" => "NRT",
            "fusion" => "Fusion",
            "threatintelligence" => "ThreatIntelligence",
            "microsoftsecurityincidentcreation" => "MicrosoftSecurityIncidentCreation",
            _ => "Scheduled"
        };

    private static Dictionary<string, object?> NormalizeDict(Dictionary<object, object?> input)
    {
        var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in input)
        {
            dict[kvp.Key?.ToString() ?? string.Empty] = NormalizeObj(kvp.Value);
        }
        return dict;
    }

    private static object? NormalizeObj(object? val) =>
        val switch
        {
            Dictionary<object, object?> d => NormalizeDict(d),
            IList<object?> l => l.Select(NormalizeObj).ToList(),
            _ => val
        };

    private static string? GetStr(Dictionary<string, object?> d, string key) =>
        d.TryGetValue(key, out var v) ? v?.ToString() : null;

    private static bool GetBool(Dictionary<string, object?> d, string key, bool def) =>
        d.TryGetValue(key, out var v) && v is not null && bool.TryParse(v.ToString(), out var b) ? b : def;

    private static int GetInt(Dictionary<string, object?> d, string key, int def) =>
        d.TryGetValue(key, out var v) && v is not null && int.TryParse(v.ToString(), out var n) ? n : def;

    private static List<string> GetStrList(Dictionary<string, object?> d, string key)
    {
        if (!d.TryGetValue(key, out var v) || v is null) return [];
        if (v is List<object?> list) return list.Where(x => x is not null).Select(x => x!.ToString()!).ToList();
        return [v.ToString()!];
    }

    [GeneratedRegex(@"^(?<n>\d+)(?<u>[mhd])$", RegexOptions.IgnoreCase)]
    private static partial Regex ShorthandDurationRegex();

    [GeneratedRegex(@"^(?<k>[A-Za-z0-9_]+)\s*:\s*(?<v>.+)$")]
    private static partial Regex KqlMetaRegex();
}
