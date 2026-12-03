using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Models;

namespace Drover.Core.Client;

public static class SentinelPayloadBuilder
{
    public static JsonObject BuildAnalyticRulePayload(AnalyticRuleDefinition rule)
    {
        var kind = string.IsNullOrWhiteSpace(rule.Kind) ? "Scheduled" : rule.Kind;
        var isMsic = kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);

        var props = new JsonObject
        {
            ["displayName"] = rule.DisplayName,
            ["description"] = rule.Description ?? string.Empty,
            ["enabled"] = rule.Enabled
        };

        if (!isMsic)
        {
            props["severity"] = NormalizeSeverity(rule.Severity);
            props["suppressionDuration"] = string.IsNullOrWhiteSpace(rule.SuppressionDuration) ? "PT5H" : rule.SuppressionDuration;
            props["suppressionEnabled"] = rule.SuppressionEnabled;
        }

        if (kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase))
        {
            props["query"] = rule.Query;
            props["queryFrequency"] = string.IsNullOrWhiteSpace(rule.QueryFrequency) ? "PT1H" : rule.QueryFrequency;
            props["queryPeriod"] = string.IsNullOrWhiteSpace(rule.QueryPeriod) ? "PT1H" : rule.QueryPeriod;
            props["triggerOperator"] = string.IsNullOrWhiteSpace(rule.TriggerOperator) ? "GreaterThan" : rule.TriggerOperator;
            props["triggerThreshold"] = rule.TriggerThreshold;
            props["eventGroupingSettings"] = new JsonObject
            {
                ["aggregationKind"] = string.IsNullOrWhiteSpace(rule.EventGroupingAggregationKind)
                    ? "SingleAlert"
                    : rule.EventGroupingAggregationKind
            };
        }
        else if (kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            props["query"] = rule.Query;
            props["eventGroupingSettings"] = new JsonObject
            {
                ["aggregationKind"] = string.IsNullOrWhiteSpace(rule.EventGroupingAggregationKind)
                    ? "SingleAlert"
                    : rule.EventGroupingAggregationKind
            };
        }
        else if (isMsic)
        {
            if (!string.IsNullOrWhiteSpace(rule.ProductFilter))
            {
                props["productFilter"] = rule.ProductFilter;
            }
            if (rule.SeveritiesFilter.Count > 0)
            {
                props["severitiesFilter"] = new JsonArray(rule.SeveritiesFilter.Select(s => JsonValue.Create(NormalizeSeverity(s))).ToArray());
            }
            if (rule.DisplayNamesFilter.Count > 0)
            {
                props["displayNamesFilter"] = new JsonArray(rule.DisplayNamesFilter.Select(s => JsonValue.Create(s)).ToArray());
            }
            if (rule.DisplayNamesExcludeFilter.Count > 0)
            {
                props["displayNamesExcludeFilter"] = new JsonArray(rule.DisplayNamesExcludeFilter.Select(s => JsonValue.Create(s)).ToArray());
            }
        }

        if (rule.Tactics.Count > 0)
        {
            props["tactics"] = new JsonArray(rule.Tactics.Distinct(StringComparer.OrdinalIgnoreCase).Select(t => JsonValue.Create(t)).ToArray());
        }

        var techniques = new List<string>();
        var subTechniques = new List<string>();

        foreach (var st in rule.SubTechniques)
        {
            var trimmed = st.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(trimmed)) continue;
            subTechniques.Add(trimmed);
            techniques.Add(trimmed.Split('.')[0]);
        }

        foreach (var t in rule.Techniques)
        {
            var trimmed = t.Trim().ToUpperInvariant();
            if (string.IsNullOrWhiteSpace(trimmed)) continue;
            if (trimmed.Contains('.'))
            {
                subTechniques.Add(trimmed);
                techniques.Add(trimmed.Split('.')[0]);
            }
            else
            {
                techniques.Add(trimmed);
            }
        }

        if (techniques.Count > 0)
        {
            props["techniques"] = new JsonArray(techniques.Distinct(StringComparer.OrdinalIgnoreCase).Select(t => JsonValue.Create(t)).ToArray());
        }

        if (subTechniques.Count > 0)
        {
            props["subTechniques"] = new JsonArray(subTechniques.Distinct(StringComparer.OrdinalIgnoreCase).Select(t => JsonValue.Create(t)).ToArray());
        }

        if (rule.EntityMappings.Count > 0)
        {
            var mappings = new JsonArray();
            foreach (var em in rule.EntityMappings)
            {
                var fields = new JsonArray();
                foreach (var fm in em.FieldMappings)
                {
                    fields.Add(new JsonObject
                    {
                        ["identifier"] = fm.Identifier,
                        ["columnName"] = fm.ColumnName
                    });
                }

                mappings.Add(new JsonObject
                {
                    ["entityType"] = em.EntityType,
                    ["fieldMappings"] = fields
                });
            }
            props["entityMappings"] = mappings;
        }

        if (rule.CustomDetails.Count > 0)
        {
            var custom = new JsonObject();
            foreach (var kvp in rule.CustomDetails)
            {
                custom[kvp.Key] = kvp.Value;
            }
            props["customDetails"] = custom;
        }

        if (rule.AlertDetailsOverride is not null)
        {
            var ado = new JsonObject();
            if (!string.IsNullOrWhiteSpace(rule.AlertDetailsOverride.AlertDisplayNameFormat))
                ado["alertDisplayNameFormat"] = rule.AlertDetailsOverride.AlertDisplayNameFormat;
            if (!string.IsNullOrWhiteSpace(rule.AlertDetailsOverride.AlertDescriptionFormat))
                ado["alertDescriptionFormat"] = rule.AlertDetailsOverride.AlertDescriptionFormat;
            if (!string.IsNullOrWhiteSpace(rule.AlertDetailsOverride.AlertTacticsColumnName))
                ado["alertTacticsColumnName"] = rule.AlertDetailsOverride.AlertTacticsColumnName;
            if (!string.IsNullOrWhiteSpace(rule.AlertDetailsOverride.AlertSeverityColumnName))
                ado["alertSeverityColumnName"] = rule.AlertDetailsOverride.AlertSeverityColumnName;
            if (ado.Count > 0)
            {
                props["alertDetailsOverride"] = ado;
            }
        }

        if (!kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase))
        {
            var grp = rule.IncidentConfiguration.GroupingConfiguration;
            var grpObj = new JsonObject
            {
                ["enabled"] = grp.Enabled,
                ["reopenClosedIncident"] = grp.ReopenClosedIncident,
                ["lookbackDuration"] = string.IsNullOrWhiteSpace(grp.LookbackDuration) ? "PT5H" : grp.LookbackDuration,
                ["matchingMethod"] = string.IsNullOrWhiteSpace(grp.MatchingMethod) ? "AllEntities" : grp.MatchingMethod
            };
            if (grp.GroupByEntities.Count > 0)
                grpObj["groupByEntities"] = new JsonArray(grp.GroupByEntities.Select(x => JsonValue.Create(x)).ToArray());
            if (grp.GroupByAlertDetails.Count > 0)
                grpObj["groupByAlertDetails"] = new JsonArray(grp.GroupByAlertDetails.Select(x => JsonValue.Create(x)).ToArray());
            if (grp.GroupByCustomDetails.Count > 0)
                grpObj["groupByCustomDetails"] = new JsonArray(grp.GroupByCustomDetails.Select(x => JsonValue.Create(x)).ToArray());

            props["incidentConfiguration"] = new JsonObject
            {
                ["createIncident"] = rule.IncidentConfiguration.CreateIncident,
                ["groupingConfiguration"] = grpObj
            };
        }

        // Sentinel only accepts templateVersion alongside alertRuleTemplateName (Content Hub template);
        // sending templateVersion alone causes the portal to block editing/enabling the saved rule.
        if (!string.IsNullOrWhiteSpace(rule.AlertRuleTemplateName))
        {
            props["alertRuleTemplateName"] = rule.AlertRuleTemplateName;
            if (!string.IsNullOrWhiteSpace(rule.TemplateVersion))
            {
                props["templateVersion"] = rule.TemplateVersion;
            }
        }

        return new JsonObject
        {
            ["kind"] = kind,
            ["properties"] = props
        };
    }

    private const int MaxSavedSearchTagValueLength = 256;

    public static JsonObject BuildHuntingQueryPayload(HuntingQueryDefinition hunt)
    {
        var tags = new JsonArray
        {
            new JsonObject { ["name"] = "description", ["value"] = TruncateTagValue(hunt.Description ?? string.Empty) }
        };

        if (hunt.Tactics.Count > 0)
        {
            tags.Add(new JsonObject { ["name"] = "tactics", ["value"] = TruncateTagValue(string.Join(",", hunt.Tactics)) });
        }

        if (hunt.Techniques.Count > 0)
        {
            var parentTechs = hunt.Techniques
                .Where(t => !string.IsNullOrWhiteSpace(t))
                .Select(t => t.Trim().ToUpperInvariant().Split('.')[0])
                .Distinct(StringComparer.OrdinalIgnoreCase);
            tags.Add(new JsonObject { ["name"] = "techniques", ["value"] = TruncateTagValue(string.Join(",", parentTechs)) });
        }

        if (!string.IsNullOrWhiteSpace(hunt.Author))
        {
            tags.Add(new JsonObject { ["name"] = "createdBy", ["value"] = TruncateTagValue(hunt.Author) });
        }

        foreach (var kvp in hunt.Tags)
        {
            tags.Add(new JsonObject { ["name"] = kvp.Key, ["value"] = TruncateTagValue(kvp.Value) });
        }

        return new JsonObject
        {
            ["etag"] = "*",
            ["properties"] = new JsonObject
            {
                ["category"] = string.IsNullOrWhiteSpace(hunt.Category) ? "Hunting Queries" : hunt.Category,
                ["displayName"] = hunt.DisplayName,
                ["query"] = hunt.Query,
                ["version"] = 2,
                ["tags"] = tags
            }
        };
    }

    internal static string TruncateTagValue(string value, int maxLength = MaxSavedSearchTagValueLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length <= maxLength) return value;
        var limit = Math.Max(1, maxLength - 1);
        var slice = value[..limit];
        var lastSpace = slice.LastIndexOf(' ');
        if (lastSpace > limit / 2)
        {
            slice = slice[..lastSpace].TrimEnd(' ', ',', ';', ':', '(');
        }
        return slice + "…";
    }

    public static JsonObject BuildKqlParserPayload(KqlParserDefinition parser)
    {
        var props = new JsonObject
        {
            ["category"] = string.IsNullOrWhiteSpace(parser.Category) ? "ASIM Parsers" : parser.Category,
            ["displayName"] = string.IsNullOrWhiteSpace(parser.DisplayName) ? parser.FunctionAlias : parser.DisplayName,
            ["functionAlias"] = parser.FunctionAlias,
            ["query"] = parser.Query,
            ["version"] = 2
        };

        if (!string.IsNullOrWhiteSpace(parser.FunctionParameters))
        {
            props["functionParameters"] = parser.FunctionParameters;
        }

        if (!string.IsNullOrWhiteSpace(parser.Description))
        {
            props["tags"] = new JsonArray
            {
                new JsonObject { ["name"] = "description", ["value"] = parser.Description }
            };
        }

        return new JsonObject
        {
            ["etag"] = "*",
            ["properties"] = props
        };
    }

    public static JsonObject BuildThreatIntelUploadPayload(IEnumerable<ThreatIntelIndicator> indicators, string? sourceSystem = null)
    {
        var indicatorArray = new JsonArray();
        string? resolvedSource = sourceSystem;

        foreach (var ind in indicators)
        {
            resolvedSource ??= ind.Source;

            var labels = ind.Labels
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var obj = new JsonObject
            {
                ["id"] = ind.ResolveStixId(),
                ["type"] = "indicator",
                ["spec_version"] = string.IsNullOrWhiteSpace(ind.SpecVersion) ? "2.1" : ind.SpecVersion,
                ["created"] = ind.Created.UtcDateTime.ToString("O"),
                ["modified"] = ind.Modified.UtcDateTime.ToString("O"),
                ["name"] = string.IsNullOrWhiteSpace(ind.Name) ? ind.RawValue : ind.Name,
                ["description"] = ind.Description ?? string.Empty,
                ["pattern"] = ind.Pattern,
                ["pattern_type"] = string.IsNullOrWhiteSpace(ind.PatternType) ? "stix" : ind.PatternType,
                ["valid_from"] = ind.ValidFrom.UtcDateTime.ToString("O"),
                ["confidence"] = Math.Clamp(ind.Confidence, 0, 100),
                ["revoked"] = ind.Revoked,
                ["indicator_types"] = new JsonArray(
                    (ind.IndicatorTypes.Count > 0 ? ind.IndicatorTypes : ["malicious-activity"])
                    .Select(x => JsonValue.Create(x)).ToArray()),
                ["labels"] = new JsonArray(labels.Select(x => JsonValue.Create(x)).ToArray())
            };

            var markingRefs = new List<string>(ind.ObjectMarkingRefs);
            var tlpMarking = ResolveTlpMarkingRef(ind.TlpLevel);
            if (!string.IsNullOrWhiteSpace(tlpMarking) &&
                !markingRefs.Contains(tlpMarking, StringComparer.OrdinalIgnoreCase))
            {
                markingRefs.Add(tlpMarking);
            }
            if (markingRefs.Count > 0)
            {
                obj["object_marking_refs"] = new JsonArray(markingRefs.Select(m => JsonValue.Create(m)).ToArray());
            }

            if (ind.ValidUntil.HasValue)
            {
                obj["valid_until"] = ind.ValidUntil.Value.UtcDateTime.ToString("O");
            }

            if (ind.ExternalReferences.Count > 0)
            {
                var refs = new JsonArray();
                foreach (var url in ind.ExternalReferences)
                {
                    refs.Add(new JsonObject
                    {
                        ["source_name"] = ind.Source,
                        ["url"] = url
                    });
                }
                obj["external_references"] = refs;
            }

            indicatorArray.Add(obj);
        }

        return new JsonObject
        {
            ["sourcesystem"] = string.IsNullOrWhiteSpace(resolvedSource) ? "Drover" : resolvedSource,
            ["stixobjects"] = indicatorArray
        };
    }

    public static string? ResolveTlpMarkingRef(string? tlpLevel) =>
        (tlpLevel?.Trim().ToUpperInvariant()) switch
        {
            "TLP:CLEAR" or "TLP:WHITE" => "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
            "TLP:GREEN" => "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
            "TLP:AMBER" => "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
            "TLP:AMBER+STRICT" => "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
            "TLP:RED" => "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8",
            _ => null
        };

    /// <summary>
    /// Sentinel's inline rawContent CSV upload limit (~3.8 MB). Larger watchlists fall back to item PUTs.
    /// </summary>
    public const int WatchlistInlineRawContentLimitBytes = 3_800_000;

    public static JsonObject BuildWatchlistPayload(WatchlistDefinition watchlist, bool includeRawContent = false)
    {
        var props = new JsonObject
        {
            ["displayName"] = string.IsNullOrWhiteSpace(watchlist.DisplayName) ? watchlist.Alias : watchlist.DisplayName,
            ["description"] = watchlist.Description ?? string.Empty,
            ["provider"] = string.IsNullOrWhiteSpace(watchlist.Provider) ? "Drover" : watchlist.Provider,
            ["source"] = string.IsNullOrWhiteSpace(watchlist.Source) ? "Local file" : watchlist.Source,
            ["itemsSearchKey"] = watchlist.ItemsSearchKey,
            ["defaultDuration"] = string.IsNullOrWhiteSpace(watchlist.DefaultDuration) ? "P14D" : watchlist.DefaultDuration
        };

        if (watchlist.Labels.Count > 0)
        {
            props["labels"] = new JsonArray(watchlist.Labels.Select(l => JsonValue.Create(l)).ToArray());
        }

        if (includeRawContent && watchlist.Items.Count > 0)
        {
            var csv = SerializeWatchlistToCsv(watchlist);
            if (System.Text.Encoding.UTF8.GetByteCount(csv) <= WatchlistInlineRawContentLimitBytes)
            {
                props["contentType"] = "text/csv";
                props["numberOfLinesToSkip"] = 0;
                props["rawContent"] = csv;
            }
        }

        return new JsonObject { ["properties"] = props };
    }

    public static string SerializeWatchlistToCsv(WatchlistDefinition watchlist)
    {
        if (watchlist.Items.Count == 0) return string.Empty;

        var columns = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(watchlist.ItemsSearchKey))
        {
            columns.Add(watchlist.ItemsSearchKey);
            seen.Add(watchlist.ItemsSearchKey);
        }

        foreach (var row in watchlist.Items)
        {
            foreach (var key in row.Keys)
            {
                if (seen.Add(key))
                {
                    columns.Add(key);
                }
            }
        }

        var sb = new System.Text.StringBuilder();
        sb.AppendLine(string.Join(",", columns.Select(EscapeCsvField)));

        foreach (var row in watchlist.Items)
        {
            var values = columns.Select(col =>
            {
                if (row.TryGetValue(col, out var val) && val is not null)
                {
                    return EscapeCsvField(val.ToString() ?? string.Empty);
                }

                // Case-insensitive lookup fallback
                var match = row.FirstOrDefault(k => k.Key.Equals(col, StringComparison.OrdinalIgnoreCase));
                return EscapeCsvField(match.Value?.ToString() ?? string.Empty);
            });
            sb.AppendLine(string.Join(",", values));
        }

        return sb.ToString();
    }

    private static string EscapeCsvField(string value)
    {
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    /// <summary>
    /// Merges desired ARM payload onto an existing fetched resource, carrying over ETag and preserving
    /// portal-edited properties (such as sentinelEntitiesMappings or alertDynamicProperties) that Drover does not manage.
    /// </summary>
    public static JsonObject MergeExistingArmResource(JsonObject? existing, JsonObject desired, params string[] preservePropertyKeys)
    {
        var merged = (JsonObject)desired.DeepClone();
        if (existing is null) return merged;

        if (existing["etag"] is JsonNode etagNode)
        {
            merged["etag"] = etagNode.DeepClone();
        }

        if (existing["properties"] is JsonObject existingProps &&
            merged["properties"] is JsonObject desiredProps)
        {
            foreach (var key in preservePropertyKeys)
            {
                if (!desiredProps.ContainsKey(key) && existingProps[key] is JsonNode preserved)
                {
                    desiredProps[key] = preserved.DeepClone();
                }
            }
        }

        return merged;
    }

    public static JsonObject BuildWatchlistItemPayload(Dictionary<string, object?> item)
    {
        var kvpObj = new JsonObject();
        foreach (var kvp in item)
        {
            kvpObj[kvp.Key] = kvp.Value is null ? null : JsonSerializer.SerializeToNode(kvp.Value);
        }

        return new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["itemsKeyValue"] = kvpObj
            }
        };
    }

    public static JsonObject BuildAutomationRulePayload(AutomationRuleDefinition rule)
    {
        var conditions = new JsonArray();
        foreach (var cond in rule.Conditions)
        {
            conditions.Add(new JsonObject
            {
                ["conditionType"] = "Property",
                ["conditionProperties"] = new JsonObject
                {
                    ["propertyName"] = cond.PropertyName,
                    ["operator"] = cond.Operator,
                    ["propertyValues"] = new JsonArray(cond.PropertyValues.Select(v => JsonValue.Create(v)).ToArray())
                }
            });
        }

        var actions = new JsonArray();
        foreach (var act in rule.Actions.OrderBy(a => a.Order))
        {
            var actObj = new JsonObject
            {
                ["order"] = act.Order,
                ["actionType"] = act.ActionType
            };

            if (act.ActionType.Equals("ModifyProperties", StringComparison.OrdinalIgnoreCase))
            {
                var cfg = new JsonObject();
                if (!string.IsNullOrWhiteSpace(act.Severity)) cfg["severity"] = act.Severity;
                if (!string.IsNullOrWhiteSpace(act.Status)) cfg["status"] = act.Status;
                if (!string.IsNullOrWhiteSpace(act.Classification)) cfg["classification"] = act.Classification;
                if (!string.IsNullOrWhiteSpace(act.ClassificationReason)) cfg["classificationReason"] = act.ClassificationReason;
                if (!string.IsNullOrWhiteSpace(act.ClassificationComment)) cfg["classificationComment"] = act.ClassificationComment;
                if (act.Labels.Count > 0)
                {
                    cfg["labels"] = new JsonArray(act.Labels.Select(l => new JsonObject
                    {
                        ["labelName"] = l,
                        ["labelType"] = "User"
                    }).ToArray());
                }
                if (!string.IsNullOrWhiteSpace(act.OwnerObjectId))
                {
                    cfg["owner"] = new JsonObject { ["objectId"] = act.OwnerObjectId };
                }
                actObj["actionConfiguration"] = cfg;
            }
            else if (act.ActionType.Equals("RunPlaybook", StringComparison.OrdinalIgnoreCase))
            {
                var cfg = new JsonObject
                {
                    ["logicAppResourceId"] = act.LogicAppResourceId
                };
                if (!string.IsNullOrWhiteSpace(act.TenantId))
                {
                    cfg["tenantId"] = act.TenantId;
                }
                actObj["actionConfiguration"] = cfg;
            }
            else if (act.ActionType.Equals("AddIncidentTask", StringComparison.OrdinalIgnoreCase))
            {
                actObj["actionConfiguration"] = new JsonObject
                {
                    ["title"] = act.TaskTitle ?? "Automated Task",
                    ["description"] = act.TaskDescription ?? string.Empty
                };
            }

            actions.Add(actObj);
        }

        var triggeringLogic = new JsonObject
        {
            ["isEnabled"] = rule.Enabled,
            ["triggersOn"] = rule.TriggersOn,
            ["triggersWhen"] = rule.TriggersWhen,
            ["conditions"] = conditions
        };

        if (rule.ExpirationTimeUtc.HasValue)
        {
            triggeringLogic["expirationTimeUtc"] = rule.ExpirationTimeUtc.Value.UtcDateTime.ToString("O");
        }

        return new JsonObject
        {
            ["properties"] = new JsonObject
            {
                ["displayName"] = rule.DisplayName,
                ["order"] = rule.Order,
                ["triggeringLogic"] = triggeringLogic,
                ["actions"] = actions
            }
        };
    }

    public static JsonObject BuildWorkbookPayload(WorkbookDefinition workbook, SentinelWorkspaceTarget target)
    {
        var location = !string.IsNullOrWhiteSpace(workbook.Location)
            ? workbook.Location
            : (target.Location ?? "australiaeast");

        var tagsObj = new JsonObject();
        foreach (var kvp in workbook.Tags)
        {
            tagsObj[kvp.Key] = kvp.Value;
        }

        var payload = new JsonObject
        {
            ["location"] = location,
            ["kind"] = "shared",
            ["properties"] = new JsonObject
            {
                ["displayName"] = workbook.DisplayName,
                ["serializedData"] = workbook.SerializedData,
                ["version"] = string.IsNullOrWhiteSpace(workbook.Version) ? "Notebook/1.0" : workbook.Version,
                ["sourceId"] = target.WorkspaceResourcePath,
                ["category"] = string.IsNullOrWhiteSpace(workbook.Category) ? "sentinel" : workbook.Category
            }
        };

        if (tagsObj.Count > 0)
        {
            payload["tags"] = tagsObj;
        }

        return payload;
    }

    public static string NormalizeSeverity(string? severity) =>
        (severity?.Trim().ToLowerInvariant()) switch
        {
            "informational" or "info" => "Informational",
            "low" => "Low",
            "medium" or "med" => "Medium",
            "high" or "critical" => "High",
            _ => "Medium"
        };
}
