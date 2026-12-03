using System.Text;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;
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
    private static readonly HashSet<string> SupportedModifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        "contains", "startswith", "endswith", "all", "re", "cidr",
        "windash", "base64", "base64offset", "exists", "cased",
        "gt", "gte", "lt", "lte"
    };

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
        var timeframeRaw = GetString(detection, "timeframe");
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

        // Map Sigma detection.timeframe -> Sentinel queryPeriod (clamping to Sentinel's valid PT5M..P14D window and queryFrequency <= queryPeriod)
        var queryPeriod = options.QueryPeriod;
        var queryFrequency = options.QueryFrequency;
        if (!string.IsNullOrWhiteSpace(timeframeRaw))
        {
            var mappedPeriod = MapSigmaTimeframeToIso(timeframeRaw, warnings);
            if (!string.IsNullOrWhiteSpace(mappedPeriod))
            {
                queryPeriod = mappedPeriod;
                if (ContentValidator.TryParseIsoDuration(queryFrequency, out var freqTs) &&
                    ContentValidator.TryParseIsoDuration(queryPeriod, out var periodTs) &&
                    freqTs > periodTs)
                {
                    queryFrequency = queryPeriod;
                }
            }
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
            QueryFrequency = queryFrequency,
            QueryPeriod = queryPeriod,
            TriggerOperator = "GreaterThan",
            TriggerThreshold = 0,
            Tactics = tactics,
            Techniques = techniques,
            SubTechniques = subTechniques,
            EntityMappings = compiled.Aggregation is not null
                ? []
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
        if (!string.IsNullOrWhiteSpace(timeframeRaw)) rule.Metadata["sigmaTimeframe"] = timeframeRaw;

        return rule;
    }

    private static string? MapSigmaTimeframeToIso(string rawTimeframe, List<string> warnings)
    {
        var m = SigmaTimeframeRegex().Match(rawTimeframe.Trim());
        if (!m.Success)
        {
            warnings.Add($"Unrecognized Sigma timeframe '{rawTimeframe}'; falling back to default queryPeriod.");
            return null;
        }

        var n = int.Parse(m.Groups["n"].Value);
        var unit = m.Groups["u"].Value.ToLowerInvariant();
        var ts = unit switch
        {
            "s" => TimeSpan.FromSeconds(n),
            "m" => TimeSpan.FromMinutes(n),
            "h" => TimeSpan.FromHours(n),
            "d" => TimeSpan.FromDays(n),
            _ => TimeSpan.Zero
        };

        if (ts < TimeSpan.FromMinutes(5))
        {
            warnings.Add($"Sigma timeframe '{rawTimeframe}' is shorter than Sentinel's 5-minute minimum; clamped to PT5M.");
            return "PT5M";
        }
        if (ts > TimeSpan.FromDays(14))
        {
            warnings.Add($"Sigma timeframe '{rawTimeframe}' exceeds Sentinel's 14-day maximum; clamped to P14D.");
            return "P14D";
        }

        return unit switch
        {
            "s" => $"PT{(int)Math.Ceiling(ts.TotalMinutes)}M",
            "m" => $"PT{n}M",
            "h" => $"PT{n}H",
            "d" => $"P{n}D",
            _ => ContentLoaders.NormalizeDuration(rawTimeframe, "PT1H")
        };
    }

    private static string CompileSelectionBlock(
        object? block,
        SigmaLogSourceMapping mapping,
        SigmaMappingProfile profile,
        List<string> warnings)
    {
        if (block is null) return "true";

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
            var rawModifiers = parts.Skip(1).Select(m => m.ToLowerInvariant()).ToList();

            // Fail closed on unknown Sigma modifiers (e.g. expand, fieldref, wide) so detection semantics are never silently dropped
            foreach (var mod in rawModifiers)
            {
                if (!SupportedModifiers.Contains(mod))
                {
                    throw new InvalidOperationException(
                        $"Unsupported Sigma modifier '|{mod}' on field '{rawField}'. Supported modifiers: {string.Join(", ", SupportedModifiers.OrderBy(x => x))}.");
                }
            }

            var modifiers = rawModifiers.ToHashSet(StringComparer.OrdinalIgnoreCase);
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

        // Expand windash modifier with pySigma semantics: leading dash/slash only + Unicode en/em/horizontal dashes
        var expandedValues = new List<object?>();
        foreach (var v in values)
        {
            if (modifiers.Contains("windash") && v is string s)
            {
                expandedValues.AddRange(ExpandWindash(s));
            }
            else
            {
                expandedValues.Add(v);
            }
        }

        // Expand base64 / base64offset with exact pySigma 3-offset trimmed encoding
        if (modifiers.Contains("base64offset"))
        {
            var b64List = new List<object?>();
            foreach (var v in expandedValues)
            {
                var str = v?.ToString() ?? string.Empty;
                foreach (var variant in EncodeBase64Offsets(str))
                {
                    b64List.Add(variant);
                }
            }
            expandedValues = b64List;
            modifiers.Add("contains");
        }
        else if (modifiers.Contains("base64"))
        {
            var b64List = new List<object?>();
            foreach (var v in expandedValues)
            {
                var str = v?.ToString() ?? string.Empty;
                b64List.Add(Convert.ToBase64String(Encoding.UTF8.GetBytes(str)));
            }
            expandedValues = b64List;
            modifiers.Add("contains");
        }

        // Fast-path clean KQL `in~` when simple exact string equality list without wildcards/modifiers
        var hasSpecialMod = modifiers.Any(m => m is "contains" or "startswith" or "endswith" or "re" or "cidr" or "gt" or "gte" or "lt" or "lte");
        if (!requireAll && !hasSpecialMod && expandedValues.Count > 1 &&
            expandedValues.All(v => v is not null && !ContainsUnescapedWildcard(v.ToString()!)))
        {
            var op = cased ? "in" : "in~";
            if (expandedValues.All(IsNumericValue))
            {
                return $"{column} in ({string.Join(", ", expandedValues.Select(v => v!.ToString()))})";
            }

            return $"{column} {op} ({string.Join(", ", expandedValues.Select(v => QuoteKql(UnescapeWildcards(v!.ToString()!))))})";
        }

        var predicates = expandedValues
            .Select(v => CompileSingleValue(column, modifiers, v, cased, warnings))
            .Distinct()
            .ToList();

        if (predicates.Count == 1) return predicates[0];
        var joiner = requireAll ? " and " : " or ";
        return "(" + string.Join(joiner, predicates) + ")";
    }

    /// <summary>
    /// pySigma windash expansion: replaces leading flag switches (- or / at start of string or after whitespace)
    /// with -, /, en-dash (–), em-dash (—), and horizontal bar (―), leaving mid-word hyphens untouched.
    /// </summary>
    public static List<string> ExpandWindash(string value)
    {
        if (!WindashFlagRegex().IsMatch(value))
        {
            return [value];
        }

        string[] switches = ["-", "/", "\u2013", "\u2014", "\u2015"];
        var variants = new List<string>();
        foreach (var sw in switches)
        {
            var replaced = WindashFlagRegex().Replace(value, m => m.Groups["pre"].Value + sw + m.Groups["flag"].Value);
            if (!variants.Contains(replaced, StringComparer.Ordinal))
            {
                variants.Add(replaced);
            }
        }
        return variants;
    }

    /// <summary>
    /// pySigma base64offset algorithm: produces the 3 byte-alignment base64 substrings with partial boundary chars trimmed.
    /// </summary>
    public static List<string> EncodeBase64Offsets(string value)
    {
        var raw = Encoding.UTF8.GetBytes(value);
        if (raw.Length == 0) return [string.Empty];

        var results = new List<string>(3);
        for (var offset = 0; offset < 3; offset++)
        {
            var padded = new byte[offset + raw.Length];
            Array.Copy(raw, 0, padded, offset, raw.Length);
            var b64 = Convert.ToBase64String(padded);

            var startIdx = offset switch
            {
                0 => 0,
                1 => 2,
                _ => 3
            };

            var rem = padded.Length % 3;
            var trimEnd = rem switch
            {
                1 => 3,
                2 => 2,
                _ => 0
            };

            var len = b64.Length - startIdx - trimEnd;
            if (len > 0)
            {
                results.Add(b64.Substring(startIdx, len));
            }
        }

        return results.Distinct(StringComparer.Ordinal).ToList();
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
            var fn = s.Contains(':') ? "ipv6_is_in_range" : "ipv4_is_in_range";
            return $"{fn}({column}, {QuoteKql(s)})";
        }

        if (modifiers.Contains("gt")) return $"{column} > {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("gte")) return $"{column} >= {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("lt")) return $"{column} < {ParseNumericOperand(s, column)}";
        if (modifiers.Contains("lte")) return $"{column} <= {ParseNumericOperand(s, column)}";

        if (modifiers.Contains("contains"))
        {
            return $"{column} {(cased ? "contains_cs" : "contains")} {QuoteKql(UnescapeWildcards(s))}";
        }

        if (modifiers.Contains("startswith"))
        {
            return $"{column} {(cased ? "startswith_cs" : "startswith")} {QuoteKql(UnescapeWildcards(s))}";
        }

        if (modifiers.Contains("endswith"))
        {
            return $"{column} {(cased ? "endswith_cs" : "endswith")} {QuoteKql(UnescapeWildcards(s))}";
        }

        if (IsNumericValue(rawValue))
        {
            return $"{column} == {s}";
        }

        // Wildcard translation respecting escaped \* and \?
        if (ContainsUnescapedWildcard(s))
        {
            var startsWild = s.StartsWith('*');
            var endsWild = s.EndsWith('*') && !IsEscapedAt(s, s.Length - 1);
            var innerStart = startsWild ? 1 : 0;
            var innerEnd = endsWild ? s.Length - 1 : s.Length;
            var middle = innerEnd > innerStart ? s[innerStart..innerEnd] : string.Empty;

            if (!ContainsUnescapedWildcard(middle) && !string.IsNullOrEmpty(middle))
            {
                var literal = UnescapeWildcards(middle);
                if (startsWild && endsWild)
                    return $"{column} {(cased ? "contains_cs" : "contains")} {QuoteKql(literal)}";
                if (startsWild)
                    return $"{column} {(cased ? "endswith_cs" : "endswith")} {QuoteKql(literal)}";
                if (endsWild)
                    return $"{column} {(cased ? "startswith_cs" : "startswith")} {QuoteKql(literal)}";
            }

            var regex = WildcardToRegex(s, cased);
            return $"{column} matches regex {QuoteKql(regex)}";
        }

        return $"{column} {(cased ? "==" : "=~")} {QuoteKql(UnescapeWildcards(s))}";
    }

    private static bool IsEscapedAt(string s, int index)
    {
        var backslashes = 0;
        for (var i = index - 1; i >= 0 && s[i] == '\\'; i--)
        {
            backslashes++;
        }
        return backslashes % 2 == 1;
    }

    public static bool ContainsUnescapedWildcard(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length && (s[i + 1] == '*' || s[i + 1] == '?'))
            {
                i++;
                continue;
            }
            if (s[i] == '*' || s[i] == '?') return true;
        }
        return false;
    }

    public static string UnescapeWildcards(string s) =>
        s.Replace("\\*", "*").Replace("\\?", "?");

    private static string WildcardToRegex(string s, bool cased)
    {
        var sb = new StringBuilder();
        if (!cased) sb.Append("(?i)");
        sb.Append('^');
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length && (s[i + 1] == '*' || s[i + 1] == '?'))
            {
                sb.Append(Regex.Escape(s[i + 1].ToString()));
                i++;
            }
            else if (s[i] == '*')
            {
                sb.Append(".*");
            }
            else if (s[i] == '?')
            {
                sb.Append('.');
            }
            else
            {
                sb.Append(Regex.Escape(s[i].ToString()));
            }
        }
        sb.Append('$');
        return sb.ToString();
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
            string s when int.TryParse(s, out _) => s,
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

    [GeneratedRegex(@"^(?<n>\d+)(?<u>[smhd])$", RegexOptions.IgnoreCase)]
    private static partial Regex SigmaTimeframeRegex();

    [GeneratedRegex(@"(?<pre>^|\s)[-/\u2013\u2014\u2015](?<flag>[A-Za-z0-9?])")]
    private static partial Regex WindashFlagRegex();
}
