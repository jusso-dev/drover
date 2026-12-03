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

        if (dict.TryGetValue("alertDetailsOverride", out var adoRaw) && adoRaw is Dictionary<string, object?> adoDict)
        {
            rule.AlertDetailsOverride = new AlertDetailsOverrideDefinition
            {
                AlertDisplayNameFormat = GetStr(adoDict, "alertDisplayNameFormat"),
                AlertDescriptionFormat = GetStr(adoDict, "alertDescriptionFormat"),
                AlertTacticsColumnName = GetStr(adoDict, "alertTacticsColumnName"),
                AlertSeverityColumnName = GetStr(adoDict, "alertSeverityColumnName")
            };
        }

        if (dict.TryGetValue("incidentConfiguration", out var incRaw) && incRaw is Dictionary<string, object?> incDict)
        {
            rule.IncidentConfiguration.CreateIncident = GetBool(incDict, "createIncident", true);
            if (incDict.TryGetValue("groupingConfiguration", out var grpRaw) && grpRaw is Dictionary<string, object?> grpDict)
            {
                rule.IncidentConfiguration.GroupingConfiguration.Enabled = GetBool(grpDict, "enabled", false);
                rule.IncidentConfiguration.GroupingConfiguration.ReopenClosedIncident = GetBool(grpDict, "reopenClosedIncident", false);
                rule.IncidentConfiguration.GroupingConfiguration.LookbackDuration = NormalizeDuration(GetStr(grpDict, "lookbackDuration"), "PT5H");
                rule.IncidentConfiguration.GroupingConfiguration.MatchingMethod = GetStr(grpDict, "matchingMethod") ?? "AllEntities";
                rule.IncidentConfiguration.GroupingConfiguration.GroupByEntities = GetStrList(grpDict, "groupByEntities");
                rule.IncidentConfiguration.GroupingConfiguration.GroupByAlertDetails = GetStrList(grpDict, "groupByAlertDetails");
                rule.IncidentConfiguration.GroupingConfiguration.GroupByCustomDetails = GetStrList(grpDict, "groupByCustomDetails");
            }
        }

        rule.ProductFilter = GetStr(dict, "productFilter");
        rule.SeveritiesFilter = GetStrList(dict, "severitiesFilter");
        rule.DisplayNamesFilter = GetStrList(dict, "displayNamesFilter");
        rule.DisplayNamesExcludeFilter = GetStrList(dict, "displayNamesExcludeFilter");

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
            // Support ARM template with resources[] containing alertRules, alertRuleTemplates,
            // or nested Content Hub contentTemplates (properties.mainTemplate.resources[])
            if (obj["resources"] is JsonArray resources)
            {
                var (armParams, armVars) = ExtractArmTemplateContext(obj);
                ExtractAnalyticRulesFromArmResources(resources, sourcePath, armParams, armVars, results);
            }
            else
            {
                results.Add(ParseAnalyticRuleJsonObject(obj, sourcePath));
            }
        }

        return results;
    }

    private static void ExtractAnalyticRulesFromArmResources(
        JsonArray resources,
        string? sourcePath,
        Dictionary<string, JsonNode?> armParams,
        Dictionary<string, JsonNode?> armVars,
        List<AnalyticRuleDefinition> results)
    {
        foreach (var res in resources.OfType<JsonObject>())
        {
            var type = res["type"]?.GetValue<string>() ?? string.Empty;
            if (type.Contains("alertRule", StringComparison.OrdinalIgnoreCase))
            {
                results.Add(ParseAnalyticRuleJsonObject(res, sourcePath, armParams, armVars));
            }
            else if (type.Contains("contentTemplates", StringComparison.OrdinalIgnoreCase) &&
                     res["properties"] is JsonObject ctProps &&
                     ctProps["mainTemplate"] is JsonObject mainTemplate &&
                     mainTemplate["resources"] is JsonArray innerResources)
            {
                var (innerParams, innerVars) = ExtractArmTemplateContext(mainTemplate);
                var mergedParams = new Dictionary<string, JsonNode?>(armParams, StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in innerParams) mergedParams[kvp.Key] = kvp.Value;
                var mergedVars = new Dictionary<string, JsonNode?>(armVars, StringComparer.OrdinalIgnoreCase);
                foreach (var kvp in innerVars) mergedVars[kvp.Key] = kvp.Value;

                ExtractAnalyticRulesFromArmResources(innerResources, sourcePath, mergedParams, mergedVars, results);
            }
        }
    }

    public static AnalyticRuleDefinition ParseAnalyticRuleJsonObject(JsonObject obj, string? sourcePath = null) =>
        ParseAnalyticRuleJsonObject(obj, sourcePath, armParams: null, armVars: null);

    private static AnalyticRuleDefinition ParseAnalyticRuleJsonObject(
        JsonObject obj,
        string? sourcePath,
        Dictionary<string, JsonNode?>? armParams,
        Dictionary<string, JsonNode?>? armVars)
    {
        var props = obj["properties"] as JsonObject ?? obj;
        var rawId = GetJsonStr(props["id"], armParams, armVars)
                    ?? ExtractArmResourceLeafName(GetJsonStr(obj["name"], armParams, armVars))
                    ?? string.Empty;

        var rule = new AnalyticRuleDefinition
        {
            Id = rawId,
            Kind = NormalizeKind(GetJsonStr(obj["kind"], armParams, armVars) ?? GetJsonStr(props["kind"], armParams, armVars)),
            DisplayName = GetJsonStr(props["displayName"], armParams, armVars) ?? GetJsonStr(props["name"], armParams, armVars) ?? "Analytic Rule",
            Description = GetJsonStr(props["description"], armParams, armVars) ?? string.Empty,
            Severity = SentinelPayloadBuilder.NormalizeSeverity(GetJsonStr(props["severity"], armParams, armVars)),
            Enabled = GetJsonBool(props["enabled"], true, armParams, armVars),
            Query = GetJsonStr(props["query"], armParams, armVars) ?? string.Empty,
            QueryFrequency = NormalizeDuration(GetJsonStr(props["queryFrequency"], armParams, armVars), "PT1H"),
            QueryPeriod = NormalizeDuration(GetJsonStr(props["queryPeriod"], armParams, armVars), "PT1H"),
            TriggerOperator = NormalizeTriggerOp(GetJsonStr(props["triggerOperator"], armParams, armVars)),
            TriggerThreshold = GetJsonInt(props["triggerThreshold"], 0, armParams, armVars),
            SuppressionDuration = NormalizeDuration(GetJsonStr(props["suppressionDuration"], armParams, armVars), "PT5H"),
            SuppressionEnabled = GetJsonBool(props["suppressionEnabled"], false, armParams, armVars),
            AlertRuleTemplateName = GetJsonStr(props["alertRuleTemplateName"], armParams, armVars),
            TemplateVersion = GetJsonStr(props["templateVersion"], armParams, armVars) ?? GetJsonStr(props["version"], armParams, armVars),
            ProductFilter = GetJsonStr(props["productFilter"], armParams, armVars),
            SourceFormat = "Json",
            SourcePath = sourcePath
        };

        if (props["tactics"] is JsonArray tArr)
            rule.Tactics.AddRange(tArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["techniques"] is JsonArray techArr)
            rule.Techniques.AddRange(techArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["subTechniques"] is JsonArray subArr)
            rule.SubTechniques.AddRange(subArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["severitiesFilter"] is JsonArray sevFilterArr)
            rule.SeveritiesFilter.AddRange(sevFilterArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["displayNamesFilter"] is JsonArray dnFilterArr)
            rule.DisplayNamesFilter.AddRange(dnFilterArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
        if (props["displayNamesExcludeFilter"] is JsonArray dnExclArr)
            rule.DisplayNamesExcludeFilter.AddRange(dnExclArr.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);

        if (props["entityMappings"] is JsonArray emArr)
        {
            foreach (var emNode in emArr.OfType<JsonObject>())
            {
                var em = new EntityMappingDefinition
                {
                    EntityType = GetJsonStr(emNode["entityType"], armParams, armVars) ?? string.Empty
                };
                if (emNode["fieldMappings"] is JsonArray fmArr)
                {
                    foreach (var fmNode in fmArr.OfType<JsonObject>())
                    {
                        em.FieldMappings.Add(new FieldMappingDefinition
                        {
                            Identifier = GetJsonStr(fmNode["identifier"], armParams, armVars) ?? string.Empty,
                            ColumnName = GetJsonStr(fmNode["columnName"], armParams, armVars) ?? string.Empty
                        });
                    }
                }
                rule.EntityMappings.Add(em);
            }
        }

        if (props["customDetails"] is JsonObject cdObj)
        {
            foreach (var kvp in cdObj)
            {
                var val = GetJsonStr(kvp.Value, armParams, armVars);
                if (val is not null) rule.CustomDetails[kvp.Key] = val;
            }
        }

        if (props["eventGroupingSettings"] is JsonObject egObj)
        {
            rule.EventGroupingAggregationKind = GetJsonStr(egObj["aggregationKind"], armParams, armVars) ?? "SingleAlert";
        }

        if (props["alertDetailsOverride"] is JsonObject adoObj)
        {
            rule.AlertDetailsOverride = new AlertDetailsOverrideDefinition
            {
                AlertDisplayNameFormat = GetJsonStr(adoObj["alertDisplayNameFormat"], armParams, armVars),
                AlertDescriptionFormat = GetJsonStr(adoObj["alertDescriptionFormat"], armParams, armVars),
                AlertTacticsColumnName = GetJsonStr(adoObj["alertTacticsColumnName"], armParams, armVars),
                AlertSeverityColumnName = GetJsonStr(adoObj["alertSeverityColumnName"], armParams, armVars)
            };
        }

        if (props["incidentConfiguration"] is JsonObject incObj)
        {
            rule.IncidentConfiguration.CreateIncident = GetJsonBool(incObj["createIncident"], true, armParams, armVars);
            if (incObj["groupingConfiguration"] is JsonObject grpObj)
            {
                rule.IncidentConfiguration.GroupingConfiguration.Enabled = GetJsonBool(grpObj["enabled"], false, armParams, armVars);
                rule.IncidentConfiguration.GroupingConfiguration.ReopenClosedIncident = GetJsonBool(grpObj["reopenClosedIncident"], false, armParams, armVars);
                rule.IncidentConfiguration.GroupingConfiguration.LookbackDuration = NormalizeDuration(GetJsonStr(grpObj["lookbackDuration"], armParams, armVars), "PT5H");
                rule.IncidentConfiguration.GroupingConfiguration.MatchingMethod = GetJsonStr(grpObj["matchingMethod"], armParams, armVars) ?? "AllEntities";
                if (grpObj["groupByEntities"] is JsonArray gbe)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByEntities.AddRange(gbe.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
                if (grpObj["groupByAlertDetails"] is JsonArray gba)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByAlertDetails.AddRange(gba.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
                if (grpObj["groupByCustomDetails"] is JsonArray gbc)
                    rule.IncidentConfiguration.GroupingConfiguration.GroupByCustomDetails.AddRange(gbc.Select(x => GetJsonStr(x, armParams, armVars)).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }
        }

        return rule;
    }

    public static HuntingQueryDefinition LoadHuntingQuery(string filePath)
    {
        var list = LoadHuntingQueries(filePath);
        if (list.Count == 0)
        {
            throw new InvalidOperationException($"No hunting query found in '{filePath}'.");
        }
        return list[0];
    }

    public static List<HuntingQueryDefinition> LoadHuntingQueries(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();

        if (ext == ".kql")
        {
            return ParseKqlHuntingQueries(content, filePath);
        }

        if (ext == ".json")
        {
            return ParseHuntingQueryJson(content, filePath);
        }

        var raw = new DeserializerBuilder().Build().Deserialize<Dictionary<object, object?>>(content)
            ?? throw new InvalidOperationException($"Invalid hunting query YAML '{filePath}'.");
        var dict = NormalizeDict(raw);

        return
        [
            new HuntingQueryDefinition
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
            }
        ];
    }

    public static List<HuntingQueryDefinition> ParseHuntingQueryJson(string json, string? sourcePath = null)
    {
        var node = JsonNode.Parse(json);
        if (node is JsonObject obj && obj["resources"] is JsonArray resources)
        {
            var (armParams, armVars) = ExtractArmTemplateContext(obj);
            var results = new List<HuntingQueryDefinition>();
            foreach (var res in resources.OfType<JsonObject>())
            {
                var type = res["type"]?.GetValue<string>() ?? string.Empty;
                if (!type.Contains("savedSearches", StringComparison.OrdinalIgnoreCase)) continue;
                var props = res["properties"] as JsonObject;
                if (props is null) continue;
                var category = GetJsonStr(props["category"], armParams, armVars) ?? string.Empty;
                if (!category.Equals("Hunting Queries", StringComparison.OrdinalIgnoreCase)) continue;

                var hunt = new HuntingQueryDefinition
                {
                    Id = ExtractArmResourceLeafName(GetJsonStr(res["name"], armParams, armVars)) ?? string.Empty,
                    DisplayName = GetJsonStr(props["displayName"], armParams, armVars) ?? Path.GetFileNameWithoutExtension(sourcePath ?? "HuntingQuery"),
                    Category = category,
                    Query = GetJsonStr(props["query"], armParams, armVars) ?? string.Empty,
                    SourcePath = sourcePath
                };

                if (props["tags"] is JsonArray tags)
                {
                    foreach (var tag in tags.OfType<JsonObject>())
                    {
                        var name = GetJsonStr(tag["name"], armParams, armVars) ?? string.Empty;
                        var value = GetJsonStr(tag["value"], armParams, armVars) ?? string.Empty;
                        if (name.Equals("description", StringComparison.OrdinalIgnoreCase))
                            hunt.Description = value;
                        else if (name.Equals("tactics", StringComparison.OrdinalIgnoreCase))
                            hunt.Tactics.AddRange(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                        else if (name.Equals("techniques", StringComparison.OrdinalIgnoreCase))
                            hunt.Techniques.AddRange(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                        else if (name.Equals("createdBy", StringComparison.OrdinalIgnoreCase))
                            hunt.Author = value;
                        else if (!string.IsNullOrWhiteSpace(name))
                            hunt.Tags[name] = value;
                    }
                }

                results.Add(hunt);
            }
            return results;
        }

        var single = JsonSerializer.Deserialize<HuntingQueryDefinition>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
            ?? throw new InvalidOperationException($"Invalid hunting query JSON '{sourcePath}'.");
        single.SourcePath = sourcePath;
        return [single];
    }

    public static List<HuntingQueryDefinition> ParseKqlHuntingQueries(string content, string? sourcePath = null)
    {
        var normalized = content.Replace("\r\n", "\n");
        var lines = normalized.Split('\n');
        var exampleIndices = new List<int>();
        for (var i = 0; i < lines.Length; i++)
        {
            if (KqlExampleHeadingRegex().IsMatch(lines[i].Trim()))
            {
                exampleIndices.Add(i);
            }
        }

        if (exampleIndices.Count < 2)
        {
            return [ParseKqlHuntingFile(content, sourcePath)];
        }

        // Collect leading header comments before the first non-comment line
        var headerLines = new List<string>();
        foreach (var line in lines)
        {
            if (!line.TrimStart().StartsWith("//")) break;
            headerLines.Add(line);
        }

        // Verify there are no executable KQL lines before the first // Example:
        var hasCodeBeforeExamples = lines
            .Skip(headerLines.Count)
            .Take(Math.Max(0, exampleIndices[0] - headerLines.Count))
            .Any(l => !string.IsNullOrWhiteSpace(l) && !l.TrimStart().StartsWith("//"));

        if (hasCodeBeforeExamples)
        {
            return [ParseKqlHuntingFile(content, sourcePath)];
        }

        var headerBlock = string.Join("\n", headerLines);
        var baseMeta = ParseKqlHuntingFile(headerBlock + "\n", sourcePath);
        var parts = new List<HuntingQueryDefinition>();

        for (var idx = 0; idx < exampleIndices.Count; idx++)
        {
            var start = exampleIndices[idx];
            var end = idx + 1 < exampleIndices.Count ? exampleIndices[idx + 1] : lines.Length;
            var headingMatch = KqlExampleHeadingRegex().Match(lines[start].Trim());
            var exampleTitle = headingMatch.Groups["title"].Value.Trim();
            var block = string.Join("\n", lines[start..end]).Trim();

            var part = new HuntingQueryDefinition
            {
                Id = string.IsNullOrWhiteSpace(baseMeta.Id) ? string.Empty : $"{baseMeta.Id}-part-{idx + 1}",
                DisplayName = $"{baseMeta.DisplayName}, part {idx + 1}: {exampleTitle}",
                Description = baseMeta.Description,
                Author = baseMeta.Author,
                Category = baseMeta.Category,
                Tactics = [.. baseMeta.Tactics],
                Techniques = [.. baseMeta.Techniques],
                Tags = new Dictionary<string, string>(baseMeta.Tags, StringComparer.OrdinalIgnoreCase),
                Query = string.IsNullOrWhiteSpace(headerBlock) ? block : $"{headerBlock}\n\n{block}",
                SourcePath = sourcePath
            };
            parts.Add(part);
        }

        return parts;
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
        var proseHeaderLines = new List<string>();
        var hasExplicitName = false;
        var hasExplicitDesc = false;
        var inHeader = true;

        foreach (var rawLine in lines)
        {
            var trimmed = rawLine.Trim();
            if (inHeader && trimmed.StartsWith("//"))
            {
                var commentBody = trimmed[2..].Trim();
                if (commentBody.StartsWith("ATT&CK:", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (Match m in MitreTechniqueExtractRegex().Matches(commentBody))
                    {
                        var tech = m.Value.ToUpperInvariant();
                        if (!hunt.Techniques.Contains(tech, StringComparer.OrdinalIgnoreCase))
                        {
                            hunt.Techniques.Add(tech);
                        }
                    }
                    continue;
                }

                var metaMatch = KqlMetaRegex().Match(commentBody);
                if (metaMatch.Success)
                {
                    var key = metaMatch.Groups["k"].Value.ToLowerInvariant();
                    var val = metaMatch.Groups["v"].Value.Trim();
                    switch (key)
                    {
                        case "id": hunt.Id = val; break;
                        case "name" or "title" or "displayname": hunt.DisplayName = val; hasExplicitName = true; break;
                        case "description": hunt.Description = val; hasExplicitDesc = true; break;
                        case "author": hunt.Author = val; break;
                        case "tactics": hunt.Tactics.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        case "techniques": hunt.Techniques.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        default:
                            // Only store short metadata keys as tags (avoid prose sentences with colons)
                            if (key.Length <= 24 && !commentBody.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                            {
                                hunt.Tags[key] = val;
                            }
                            else
                            {
                                proseHeaderLines.Add(commentBody);
                            }
                            break;
                    }
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(commentBody))
                {
                    proseHeaderLines.Add(commentBody);
                }
                continue;
            }
            else if (!string.IsNullOrWhiteSpace(trimmed))
            {
                inHeader = false;
            }

            queryLines.Add(rawLine.TrimEnd('\r'));
        }

        if (!hasExplicitName && proseHeaderLines.Count > 0)
        {
            hunt.DisplayName = proseHeaderLines[0];
        }

        if (!hasExplicitDesc && proseHeaderLines.Count > 1)
        {
            hunt.Description = string.Join(" ", proseHeaderLines.Skip(hasExplicitName ? 0 : 1)).Trim();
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
            "nrt" or "nearrealtime" => "NRT",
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

    private static (Dictionary<string, JsonNode?> Params, Dictionary<string, JsonNode?> Vars) ExtractArmTemplateContext(JsonObject template)
    {
        var armParams = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
        if (template["parameters"] is JsonObject pObj)
        {
            foreach (var kvp in pObj)
            {
                if (kvp.Value is JsonObject def && def.TryGetPropertyValue("defaultValue", out var defaultVal))
                {
                    armParams[kvp.Key] = defaultVal;
                }
            }
        }

        var armVars = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
        if (template["variables"] is JsonObject vObj)
        {
            foreach (var kvp in vObj)
            {
                armVars[kvp.Key] = kvp.Value;
            }
        }

        return (armParams, armVars);
    }

    private static JsonNode? ResolveArmNode(
        JsonNode? node,
        Dictionary<string, JsonNode?>? armParams,
        Dictionary<string, JsonNode?>? armVars)
    {
        if (node is not JsonValue val || !val.TryGetValue<string>(out var raw)) return node;
        var trimmed = raw.Trim();
        if (!trimmed.StartsWith('[') || !trimmed.EndsWith(']')) return node;

        var paramMatch = ArmParameterExprRegex().Match(trimmed);
        if (paramMatch.Success && armParams is not null &&
            armParams.TryGetValue(paramMatch.Groups["name"].Value, out var resolvedParam))
        {
            return resolvedParam;
        }

        var varMatch = ArmVariableExprRegex().Match(trimmed);
        if (varMatch.Success && armVars is not null &&
            armVars.TryGetValue(varMatch.Groups["name"].Value, out var resolvedVar))
        {
            var propPath = varMatch.Groups["prop"].Value;
            if (!string.IsNullOrWhiteSpace(propPath) && resolvedVar is JsonObject varObj)
            {
                JsonNode? current = varObj;
                foreach (var segment in propPath.Split('.', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (current is JsonObject curObj && curObj.TryGetPropertyValue(segment, out var next))
                    {
                        current = next;
                    }
                    else
                    {
                        current = null;
                        break;
                    }
                }
                if (current is not null)
                {
                    return ResolveArmNode(current, armParams, armVars);
                }
            }
            return resolvedVar;
        }

        return node;
    }

    private static string? GetJsonStr(
        JsonNode? node,
        Dictionary<string, JsonNode?>? armParams,
        Dictionary<string, JsonNode?>? armVars)
    {
        var resolved = ResolveArmNode(node, armParams, armVars);
        if (resolved is null) return null;
        if (resolved is JsonValue val)
        {
            if (val.TryGetValue<string>(out var s)) return s;
            if (val.TryGetValue<bool>(out var b)) return b ? "true" : "false";
            if (val.TryGetValue<int>(out var i)) return i.ToString();
            if (val.TryGetValue<long>(out var l)) return l.ToString();
            return val.ToString();
        }
        return null;
    }

    private static bool GetJsonBool(
        JsonNode? node,
        bool defaultValue,
        Dictionary<string, JsonNode?>? armParams,
        Dictionary<string, JsonNode?>? armVars)
    {
        var resolved = ResolveArmNode(node, armParams, armVars);
        if (resolved is JsonValue val)
        {
            if (val.TryGetValue<bool>(out var b)) return b;
            if (val.TryGetValue<string>(out var s) && bool.TryParse(s.Trim(), out var parsed)) return parsed;
        }
        return defaultValue;
    }

    private static int GetJsonInt(
        JsonNode? node,
        int defaultValue,
        Dictionary<string, JsonNode?>? armParams,
        Dictionary<string, JsonNode?>? armVars)
    {
        var resolved = ResolveArmNode(node, armParams, armVars);
        if (resolved is JsonValue val)
        {
            if (val.TryGetValue<int>(out var i)) return i;
            if (val.TryGetValue<long>(out var l)) return (int)l;
            if (val.TryGetValue<string>(out var s) && int.TryParse(s.Trim(), out var parsed)) return parsed;
        }
        return defaultValue;
    }

    private static string? ExtractArmResourceLeafName(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName)) return null;
        var trimmed = rawName.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            // E.g. "[concat(parameters('workspace'), '/Microsoft.SecurityInsights/61e4719c-...')] " -> "61e4719c-..."
            var m = ArmConcatTailRegex().Match(trimmed);
            if (m.Success)
            {
                var tail = m.Groups["tail"].Value.Trim('/');
                var lastSlash = tail.LastIndexOf('/');
                return lastSlash >= 0 && lastSlash < tail.Length - 1 ? tail[(lastSlash + 1)..] : tail;
            }
            return null;
        }
        var slashIdx = trimmed.LastIndexOf('/');
        return slashIdx >= 0 && slashIdx < trimmed.Length - 1 ? trimmed[(slashIdx + 1)..] : trimmed;
    }

    [GeneratedRegex(@"^(?<n>\d+)(?<u>[mhd])$", RegexOptions.IgnoreCase)]
    private static partial Regex ShorthandDurationRegex();

    [GeneratedRegex(@"^(?<k>[A-Za-z0-9_]+)\s*:\s*(?<v>.+)$")]
    private static partial Regex KqlMetaRegex();

    [GeneratedRegex(@"^//\s*Example:\s*(?<title>.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex KqlExampleHeadingRegex();

    [GeneratedRegex(@"\bT\d{4}(?:\.\d{3})?\b", RegexOptions.IgnoreCase)]
    private static partial Regex MitreTechniqueExtractRegex();

    [GeneratedRegex(@"^\[\s*parameters\(\s*'?(?<name>[^')]+)'?\s*\)\s*\]$", RegexOptions.IgnoreCase)]
    private static partial Regex ArmParameterExprRegex();

    [GeneratedRegex(@"^\[\s*variables\(\s*'?(?<name>[^')]+)'?\s*\)(?:\.(?<prop>[A-Za-z0-9_.]+))?\s*\]$", RegexOptions.IgnoreCase)]
    private static partial Regex ArmVariableExprRegex();

    [GeneratedRegex(@"'/(?<tail>[^']+)'\s*\)\s*\]$", RegexOptions.IgnoreCase)]
    private static partial Regex ArmConcatTailRegex();
}
