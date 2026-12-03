using System.Text;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.Serialization;

namespace Drover.Core.Converters.Sigma;

public sealed class SigmaConversionOptions
{
    public string Profile { get; set; } = "SentinelNative";
    public string? CustomMappingYaml { get; set; }
    public bool Enabled { get; set; } = true;
    public string QueryFrequency { get; set; } = "PT1H";
    public string QueryPeriod { get; set; } = "PT1H";
    public string? NamePrefix { get; set; }
}

public sealed partial class SigmaToSentinelConverter
{
    private static readonly Dictionary<string, string> MitreTacticMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["reconnaissance"] = "Reconnaissance",
        ["resource_development"] = "ResourceDevelopment",
        ["resource-development"] = "ResourceDevelopment",
        ["initial_access"] = "InitialAccess",
        ["initial-access"] = "InitialAccess",
        ["execution"] = "Execution",
        ["persistence"] = "Persistence",
        ["privilege_escalation"] = "PrivilegeEscalation",
        ["privilege-escalation"] = "PrivilegeEscalation",
        ["defense_evasion"] = "DefenseEvasion",
        ["defense-evasion"] = "DefenseEvasion",
        ["credential_access"] = "CredentialAccess",
        ["credential-access"] = "CredentialAccess",
        ["discovery"] = "Discovery",
        ["lateral_movement"] = "LateralMovement",
        ["lateral-movement"] = "LateralMovement",
        ["collection"] = "Collection",
        ["command_and_control"] = "CommandAndControl",
        ["command-and-control"] = "CommandAndControl",
        ["exfiltration"] = "Exfiltration",
        ["impact"] = "Impact"
    };

    public List<AnalyticRuleDefinition> ConvertFile(string filePath, SigmaConversionOptions? options = null)
    {
        var yaml = File.ReadAllText(filePath);
        return ConvertYaml(yaml, options, filePath);
    }

    public List<AnalyticRuleDefinition> ConvertYaml(string yamlContent, SigmaConversionOptions? options = null, string? sourcePath = null)
    {
        options ??= new SigmaConversionOptions();
        var profile = SigmaMappingProfile.Create(options.Profile);
        if (!string.IsNullOrWhiteSpace(options.CustomMappingYaml))
        {
            profile.ApplyOverrides(options.CustomMappingYaml);
        }

        var deserializer = new DeserializerBuilder().Build();
        var results = new List<AnalyticRuleDefinition>();

        using var reader = new StringReader(yamlContent);
        var parser = new Parser(reader);
        parser.Consume<StreamStart>();

        while (parser.Accept<DocumentStart>(out _))
        {
            var doc = deserializer.Deserialize<Dictionary<object, object?>>(parser);
            if (doc is null || doc.Count == 0) continue;

            var normalized = NormalizeDictionary(doc);
            if (!normalized.ContainsKey("detection")) continue;

            results.Add(ConvertDocument(normalized, profile, options, sourcePath));
        }

        return results;
    }

    private static AnalyticRuleDefinition ConvertDocument(
        Dictionary<string, object?> doc,
        SigmaMappingProfile profile,
        SigmaConversionOptions options,
        string? sourcePath)
    {
        var title = GetString(doc, "title") ?? Path.GetFileNameWithoutExtension(sourcePath ?? "Sigma Rule");
        var id = GetString(doc, "id") ?? string.Empty;
        var description = GetString(doc, "description") ?? string.Empty;
        var level = GetString(doc, "level") ?? "medium";
        var author = GetString(doc, "author");
        var status = GetString(doc, "status");

        var logsource = GetDict(doc, "logsource");
        var category = GetString(logsource, "category");
        var product = GetString(logsource, "product");
        var service = GetString(logsource, "service");

        var mapping = profile.Resolve(category, product, service);
        var warnings = new List<string>();

        var detection = GetDict(doc, "detection")
            ?? throw new InvalidOperationException($"Sigma rule '{title}' has no detection block.");

        var conditionRaw = GetString(detection, "condition") ?? string.Empty;
        var selectionKql = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var kvp in detection)
        {
            if (kvp.Key.Equals("condition", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Equals("timeframe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            selectionKql[kvp.Key] = CompileSelectionBlock(kvp.Value, mapping, profile, warnings);
        }

        var compiled = SigmaConditionCompiler.Compile(conditionRaw, selectionKql);

        var kqlBuilder = new StringBuilder();
        kqlBuilder.AppendLine($"// Converted from Sigma rule: {title}");
        if (!string.IsNullOrWhiteSpace(id))
        {
            kqlBuilder.AppendLine($"// Sigma ID: {id} | Profile: {profile.Name}");
        }

        kqlBuilder.AppendLine(mapping.Table);
        if (!string.IsNullOrWhiteSpace(mapping.FilterPredicate))
        {
            kqlBuilder.AppendLine($"| where {mapping.FilterPredicate}");
        }

        kqlBuilder.AppendLine($"| where {compiled.WhereExpression}");

        if (compiled.Aggregation is not null)
        {
            var agg = compiled.Aggregation;
            var groupCol = string.IsNullOrWhiteSpace(agg.GroupByField)
                ? null
                : profile.MapField(mapping, agg.GroupByField);
            var targetCol = string.IsNullOrWhiteSpace(agg.TargetField)
                ? null
                : profile.MapField(mapping, agg.TargetField);

            var aggCall = agg.Function switch
            {
                "count" when targetCol is not null => $"dcount({targetCol})",
                "count" => "count()",
                "min" or "max" or "avg" or "sum" when targetCol is not null => $"{agg.Function}({targetCol})",
                _ => "count()"
            };

            if (groupCol is not null)
            {
                kqlBuilder.AppendLine($"| summarize AggValue = {aggCall} by {groupCol}");
            }
            else
            {
                kqlBuilder.AppendLine($"| summarize AggValue = {aggCall}");
            }

            kqlBuilder.AppendLine($"| where AggValue {agg.ComparisonOperator} {agg.Threshold}");
        }

        var (tactics, techniques, subTechniques) = ParseMitreTags(GetStringList(doc, "tags"));

        var displayName = string.IsNullOrWhiteSpace(options.NamePrefix)
            ? title
            : $"{options.NamePrefix}{title}";

        var rule = new AnalyticRuleDefinition
        {
            Id = id,
            DisplayName = displayName,
            Description = BuildDescription(description, author, status, GetStringList(doc, "references")),
            Kind = "Scheduled",
            Severity = SentinelPayloadBuilder.NormalizeSeverity(level),
            Enabled = options.Enabled,
            Query = kqlBuilder.ToString().TrimEnd(),
            QueryFrequency = options.QueryFrequency,
            QueryPeriod = options.QueryPeriod,
            TriggerOperator = "GreaterThan",
            TriggerThreshold = 0,
            Tactics = tactics,
            Techniques = techniques,
            SubTechniques = subTechniques,
            EntityMappings = compiled.Aggregation is not null
                ? [] // Aggregated summarize output drops ungrouped columns referenced by default entity mappings
                : mapping.DefaultEntities
                    .Select(e => new EntityMappingDefinition
                    {
                        EntityType = e.EntityType,
                        FieldMappings = e.FieldMappings
                            .Select(f => new FieldMappingDefinition { Identifier = f.Identifier, ColumnName = f.ColumnName })
                            .ToList()
                    }).ToList(),
            SourceFormat = "Sigma",
            SourcePath = sourcePath,
            Warnings = warnings
        };

        if (level.Equals("critical", StringComparison.OrdinalIgnoreCase))
        {
            rule.Metadata["sigmaOriginalSeverity"] = "critical";
            rule.Warnings.Add("Sigma severity 'critical' mapped to Sentinel 'High' (Sentinel Scheduled rules support Informational/Low/Medium/High).");
        }

        if (!string.IsNullOrWhiteSpace(id)) rule.Metadata["sigmaId"] = id;
        if (!string.IsNullOrWhiteSpace(author)) rule.Metadata["author"] = author;
        if (!string.IsNullOrWhiteSpace(status)) rule.Metadata["sigmaStatus"] = status;

        return rule;
    }

    private static string CompileSelectionBlock(
        object? block,
        SigmaLogSourceMapping mapping,
        SigmaMappingProfile profile,
        List<string> warnings)
    {
        if (block is null) return "true";

        // List of dictionaries OR list of keyword strings
        if (block is List<object?> list)
        {
            if (list.Count == 0) return "true";
            var items = new List<string>();
            foreach (var item in list)
            {
                if (item is Dictionary<string, object?> dict)
                {
                    items.Add(CompileFieldDict(dict, mapping, profile, warnings));
                }
                else
                {
                    // Keyword search (full-row match)
                    items.Add($"* has {QuoteKql(item?.ToString() ?? string.Empty)}");
                }
            }

            return items.Count == 1 ? items[0] : "(" + string.Join(" or ", items) + ")";
        }

        if (block is Dictionary<string, object?> map)
        {
            return CompileFieldDict(map, mapping, profile, warnings);
        }

        return $"* has {QuoteKql(block.ToString() ?? string.Empty)}";
    }

    private static string CompileFieldDict(
        Dictionary<string, object?> dict,
        SigmaLogSourceMapping mapping,
        SigmaMappingProfile profile,
        List<string> warnings)
    {
        var clauses = new List<string>();

        foreach (var kvp in dict)
        {
            var parts = kvp.Key.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var rawField = parts[0];
            var modifiers = parts.Skip(1).Select(m => m.ToLowerInvariant()).ToHashSet();
            var column = SanitizeKqlIdentifier(profile.MapField(mapping, rawField));

            clauses.Add(CompileFieldPredicate(column, modifiers, kvp.Value, warnings));
        }

        return clauses.Count == 1 ? clauses[0] : "(" + string.Join(" and ", clauses) + ")";
    }

    private static string CompileFieldPredicate(
        string column,
        HashSet<string> modifiers,
        object? value,
        List<string> warnings)
    {
        if (modifiers.Contains("exists"))
        {
            var shouldExist = value is bool b ? b : !string.Equals(value?.ToString(), "false", StringComparison.OrdinalIgnoreCase);
            return shouldExist ? $"isnotempty({column})" : $"isempty({column})";
        }

        if (value is null)
        {
            return $"isempty({column})";
        }

        var values = value is List<object?> list ? list : [value];
        var requireAll = modifiers.Contains("all");
        var cased = modifiers.Contains("cased");

        // Expand windash modifier (-arg -> -arg, /arg)
        var expandedValues = new List<object?>();
        foreach (var v in values)
        {
            expandedValues.Add(v);
            if (modifiers.Contains("windash") && v is string s)
            {
                if (s.Contains('-')) expandedValues.Add(s.Replace('-', '/'));
                if (s.Contains('/')) expandedValues.Add(s.Replace('/', '-'));
            }
        }

        // Expand base64 / base64offset modifiers
        if (modifiers.Contains("base64") || modifiers.Contains("base64offset"))
        {
            var b64List = new List<object?>();
            foreach (var v in expandedValues)
            {
                var str = v?.ToString() ?? string.Empty;
                var utf8 = Convert.ToBase64String(Encoding.UTF8.GetBytes(str));
                var utf16 = Convert.ToBase64String(Encoding.Unicode.GetBytes(str));
                b64List.Add(utf8);
                if (!utf16.Equals(utf8, StringComparison.Ordinal))
                {
                    b64List.Add(utf16);
                }
            }
            expandedValues = b64List;
            modifiers.Add("contains");
        }

        // Fast-path clean KQL `in~` when simple exact string equality list without wildcards/modifiers
        var hasSpecialMod = modifiers.Any(m => m is "contains" or "startswith" or "endswith" or "re" or "cidr" or "gt" or "gte" or "lt" or "lte");
        if (!requireAll && !hasSpecialMod && expandedValues.Count > 1 &&
            expandedValues.All(v => v is not null && !ContainsWildcard(v.ToString()!)))
        {
            var op = cased ? "in" : "in~";
            if (expandedValues.All(IsNumericValue))
            {
                return $"{column} in ({string.Join(", ", expandedValues.Select(v => v!.ToString()))})";
            }

            return $"{column} {op} ({string.Join(", ", expandedValues.Select(v => QuoteKql(v!.ToString()!)))})";
        }

        var predicates = expandedValues
            .Select(v => CompileSingleValue(column, modifiers, v, cased, warnings))
            .Distinct()
            .ToList();

        if (predicates.Count == 1) return predicates[0];
        var joiner = requireAll ? " and " : " or ";
        return "(" + string.Join(joiner, predicates) + ")";
    }

    private static string CompileSingleValue(
        string column,
        HashSet<string> modifiers,
        object? rawValue,
        bool cased,
        List<string> warnings)
    {
        if (rawValue is null)
        {
            return $"isempty({column})";
        }

        var s = rawValue.ToString() ?? string.Empty;

        if (modifiers.Contains("re"))
        {
            return $"{column} matches regex {QuoteKql(s)}";
        }

        if (modifiers.Contains("cidr"))
        {
            return $"ipv4_is_in_range({column}, {QuoteKql(s)})";
        }

        if (modifiers.Contains("gt")) return $"{column} > {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("gte")) return $"{column} >= {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("lt")) return $"{column} < {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("lte")) return $"{column} <= {ParseNumericOperand(s, column)}";

        if (modifiers.Contains("contains"))
        {
            return $"{column} {(cased ? "contains_cs" : "contains")} {QuoteKql(s)}";
        }

        if (modifiers.Contains("startswith"))
        {
            return $"{column} {(cased ? "startswith_cs" : "startswith")} {QuoteKql(s)}";
        }

        if (modifiers.Contains("endswith"))
        {
            return $"{column} {(cased ? "endswith_cs" : "endswith")} {QuoteKql(s)}";
        }

        // Numeric exact match
        if (IsNumericValue(rawValue))
        {
            return $"{column} == {s}";
        }

        // Wildcard translation
        if (ContainsWildcard(s))
        {
            var startsWild = s.StartsWith('*');
            var endsWild = s.EndsWith('*');
            var trimmed = s.Trim('*');

            if (!ContainsWildcard(trimmed) && !string.IsNullOrEmpty(trimmed))
            {
                if (startsWild && endsWild)
                    return $"{column} {(cased ? "contains_cs" : "contains")} {QuoteKql(trimmed)}";
                if (startsWild)
                    return $"{column} {(cased ? "endswith_cs" : "endswith")} {QuoteKql(trimmed)}";
                if (endsWild)
                    return $"{column} {(cased ? "startswith_cs" : "startswith")} {QuoteKql(trimmed)}";
            }

            var regex = "^" + Regex.Escape(s).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            if (!cased) regex = "(?i)" + regex;
            return $"{column} matches regex {QuoteKql(regex)}";
        }

        return $"{column} {(cased ? "==" : "=~")} {QuoteKql(s)}";
    }

    private static (List<string> Tactics, List<string> Techniques, List<string> SubTechniques) ParseMitreTags(List<string> tags)
    {
        var tactics = new List<string>();
        var techniques = new List<string>();
        var subTechniques = new List<string>();

        foreach (var rawTag in tags)
        {
            var tag = rawTag.Trim();
            if (!tag.StartsWith("attack.", StringComparison.OrdinalIgnoreCase)) continue;
            var suffix = tag["attack.".Length..];

            if (MitreSubTechRegex().IsMatch(suffix))
            {
                var upper = suffix.ToUpperInvariant();
                subTechniques.Add(upper);
                var parent = upper.Split('.')[0];
                if (!techniques.Contains(parent, StringComparer.OrdinalIgnoreCase))
                {
                    techniques.Add(parent);
                }
            }
            else if (MitreTechRegex().IsMatch(suffix))
            {
                techniques.Add(suffix.ToUpperInvariant());
            }
            else if (MitreTacticMap.TryGetValue(suffix, out var sentinelTactic))
            {
                tactics.Add(sentinelTactic);
            }
        }

        return (
            tactics.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            techniques.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            subTechniques.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    private static string BuildDescription(string description, string? author, string? status, List<string> references)
    {
        var sb = new StringBuilder();
        sb.Append(string.IsNullOrWhiteSpace(description) ? "Imported Sigma detection rule." : description.Trim());
        if (!string.IsNullOrWhiteSpace(author))
            sb.Append($" | Author: {author}");
        if (!string.IsNullOrWhiteSpace(status))
            sb.Append($" | Status: {status}");
        if (references.Count > 0)
            sb.Append($" | Ref: {references[0]}");

        var text = sb.ToString();
        return text.Length <= 5000 ? text : text[..4997] + "...";
    }

    private static bool ContainsWildcard(string s) => s.Contains('*') || s.Contains('?');

    private static bool IsNumericValue(object? val) =>
        val is int or long or short or byte or double or float or decimal
        || (val is string s && long.TryParse(s, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out _));

    private static string ParseNumericOperand(string raw, string column)
    {
        if (decimal.TryParse(raw.Trim(), System.Globalization.NumberStyles.Number, System.Globalization.CultureInfo.InvariantCulture, out var num))
        {
            return num.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        throw new InvalidOperationException($"Sigma numeric comparison on '{column}' received non-numeric value '{raw}'.");
    }

    private static string SanitizeKqlIdentifier(string identifier)
    {
        if (SafeKqlIdentRegex().IsMatch(identifier))
        {
            return identifier;
        }

        return $"['{identifier.Replace("'", "\\'")}']";
    }

    public static string QuoteKql(string value)
    {
        // Prefer verbatim single-quoted KQL string when backslashes are present (Windows paths, regexes)
        if (value.Contains('\\'))
        {
            return "@'" + value.Replace("'", "''") + "'";
        }

        return "'" + value.Replace("'", "\\'") + "'";
    }

    private static Dictionary<string, object?> NormalizeDictionary(Dictionary<object, object?> input)
    {
        var result = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in input)
        {
            var key = kvp.Key?.ToString() ?? string.Empty;
            result[key] = NormalizeValue(kvp.Value);
        }
        return result;
    }

    private static object? NormalizeValue(object? val) =>
        val switch
        {
            Dictionary<object, object?> d => NormalizeDictionary(d),
            List<object> l => l.Select(NormalizeValue).ToList(),
            IList<object?> l => l.Select(NormalizeValue).ToList(),
            string s when int.TryParse(s, out _) => s, // keep YAML string scalars as string
            _ => val
        };

    private static Dictionary<string, object?>? GetDict(Dictionary<string, object?>? dict, string key) =>
        dict is not null && dict.TryGetValue(key, out var val) ? val as Dictionary<string, object?> : null;

    private static string? GetString(Dictionary<string, object?>? dict, string key) =>
        dict is not null && dict.TryGetValue(key, out var val) ? val?.ToString() : null;

    private static List<string> GetStringList(Dictionary<string, object?>? dict, string key)
    {
        if (dict is null || !dict.TryGetValue(key, out var val) || val is null) return [];
        if (val is List<object?> list)
        {
            return list.Where(x => x is not null).Select(x => x!.ToString()!).ToList();
        }
        return [val.ToString()!];
    }

    [GeneratedRegex(@"^t\d{4}$", RegexOptions.IgnoreCase)]
    private static partial Regex MitreTechRegex();

    [GeneratedRegex(@"^t\d{4}\.\d{3}$", RegexOptions.IgnoreCase)]
    private static partial Regex MitreSubTechRegex();

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_]*$")]
    private static partial Regex SafeKqlIdentRegex();
}
