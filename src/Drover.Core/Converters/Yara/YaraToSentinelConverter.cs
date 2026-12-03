using System.Text;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Models;

namespace Drover.Core.Converters.Yara;

public sealed class YaraConversionOptions
{
    public string TargetMode { get; set; } = "DefenderXDR"; // DefenderXDR, SentinelNative
    public string OutputKind { get; set; } = "AnalyticRule"; // AnalyticRule, HuntingQuery
    public bool ExtractThreatIntel { get; set; } = true;
    public bool Enabled { get; set; } = true;
    public string QueryFrequency { get; set; } = "PT1H";
    public string QueryPeriod { get; set; } = "PT1H";
    public string? NamePrefix { get; set; }
}

public sealed class YaraConversionResult
{
    public List<AnalyticRuleDefinition> AnalyticRules { get; } = [];
    public List<HuntingQueryDefinition> HuntingQueries { get; } = [];
    public List<ThreatIntelIndicator> ExtractedIndicators { get; } = [];
}

public sealed partial class YaraToSentinelConverter
{
    public YaraConversionResult ConvertFile(string filePath, YaraConversionOptions? options = null)
    {
        var source = File.ReadAllText(filePath);
        return ConvertSource(source, options, filePath);
    }

    public YaraConversionResult ConvertSource(string yaraSource, YaraConversionOptions? options = null, string? sourcePath = null)
    {
        options ??= new YaraConversionOptions();
        var parsedRules = YaraParser.Parse(yaraSource);
        var result = new YaraConversionResult();

        foreach (var yara in parsedRules)
        {
            var warnings = new List<string>();
            var hashes = ExtractHashes(yara);
            var (tactics, techniques) = ExtractMitre(yara);

            if (options.ExtractThreatIntel)
            {
                result.ExtractedIndicators.AddRange(ExtractStixIndicators(yara, hashes));
            }

            var kql = BuildKqlQuery(yara, hashes, options.TargetMode, warnings);
            var displayName = string.IsNullOrWhiteSpace(options.NamePrefix)
                ? $"[YARA] {yara.Name}"
                : $"{options.NamePrefix}{yara.Name}";

            var description = yara.Meta.TryGetValue("description", out var desc) && !string.IsNullOrWhiteSpace(desc)
                ? desc
                : $"Telemetry detection mapped from YARA rule '{yara.Name}'.";

            if (yara.Meta.TryGetValue("author", out var author) && !string.IsNullOrWhiteSpace(author))
            {
                description += $" | Author: {author}";
            }

            var severity = yara.Meta.TryGetValue("severity", out var sev)
                ? SentinelPayloadBuilder.NormalizeSeverity(sev)
                : (yara.Meta.TryGetValue("threat_level", out var tl) ? SentinelPayloadBuilder.NormalizeSeverity(tl) : "High");

            if (options.OutputKind.Equals("HuntingQuery", StringComparison.OrdinalIgnoreCase))
            {
                result.HuntingQueries.Add(new HuntingQueryDefinition
                {
                    DisplayName = displayName,
                    Description = description,
                    Query = kql,
                    Tactics = tactics,
                    Techniques = techniques,
                    Author = yara.Meta.GetValueOrDefault("author"),
                    SourcePath = sourcePath
                });
            }
            else
            {
                var entities = options.TargetMode.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase)
                    ? new List<EntityMappingDefinition>
                    {
                        new()
                        {
                            EntityType = "Host",
                            FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "DeviceName" }]
                        },
                        new()
                        {
                            EntityType = "File",
                            FieldMappings = [new FieldMappingDefinition { Identifier = "Name", ColumnName = "FileName" }]
                        },
                        new()
                        {
                            EntityType = "FileHash",
                            FieldMappings =
                            [
                                new FieldMappingDefinition { Identifier = "Value", ColumnName = "SHA256" }
                            ]
                        }
                    }
                    : new List<EntityMappingDefinition>
                    {
                        new()
                        {
                            EntityType = "Host",
                            FieldMappings = [new FieldMappingDefinition { Identifier = "HostName", ColumnName = "Computer" }]
                        },
                        new()
                        {
                            EntityType = "Process",
                            FieldMappings = [new FieldMappingDefinition { Identifier = "CommandLine", ColumnName = "CommandLine" }]
                        }
                    };

                var analytic = new AnalyticRuleDefinition
                {
                    Id = DeterministicGuid.FromString($"yara:{yara.Name}").ToString(),
                    DisplayName = displayName,
                    Description = description,
                    Kind = "Scheduled",
                    Severity = severity,
                    Enabled = options.Enabled,
                    Query = kql,
                    QueryFrequency = options.QueryFrequency,
                    QueryPeriod = options.QueryPeriod,
                    TriggerOperator = "GreaterThan",
                    TriggerThreshold = 0,
                    Tactics = tactics,
                    Techniques = techniques,
                    EntityMappings = entities,
                    SourceFormat = "Yara",
                    SourcePath = sourcePath,
                    Warnings = warnings,
                    Metadata = new Dictionary<string, string>(yara.Meta, StringComparer.OrdinalIgnoreCase)
                    {
                        ["yaraRuleName"] = yara.Name
                    }
                };

                result.AnalyticRules.Add(analytic);
            }
        }

        return result;
    }

    private static string BuildKqlQuery(
        YaraRule rule,
        ExtractedHashes hashes,
        string targetMode,
        List<string> warnings)
    {
        var isXdr = targetMode.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase);
        var sb = new StringBuilder();
        sb.AppendLine($"// Mapped from YARA rule: {rule.Name}");
        if (rule.Tags.Count > 0)
        {
            sb.AppendLine($"// YARA tags: {string.Join(", ", rule.Tags)}");
        }

        // Convert YARA strings into KQL predicates over a unified TelemetryText column
        var stringPredicates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hexSkipped = new List<string>();

        foreach (var s in rule.Strings)
        {
            if (s.Kind == YaraStringKind.Text)
            {
                var op = s.Modifiers.Contains("nocase") ? "contains" : "contains_cs";
                if (s.Modifiers.Contains("fullword"))
                {
                    op = s.Modifiers.Contains("nocase") ? "has" : "has_cs";
                }
                stringPredicates[s.Identifier] = $"TelemetryText {op} {SigmaToSentinelConverter.QuoteKql(s.Value)}";
            }
            else if (s.Kind == YaraStringKind.Regex)
            {
                var pattern = s.Modifiers.Contains("nocase") ? $"(?i){s.Value}" : s.Value;
                stringPredicates[s.Identifier] = $"TelemetryText matches regex {SigmaToSentinelConverter.QuoteKql(pattern)}";
            }
            else if (s.Kind == YaraStringKind.Hex)
            {
                // Try extracting an ASCII printable run >= 4 chars from hex bytes if present
                var asciiRun = TryExtractAsciiFromHex(s.Value);
                if (!string.IsNullOrWhiteSpace(asciiRun) && asciiRun.Length >= 5)
                {
                    stringPredicates[s.Identifier] = $"TelemetryText contains {SigmaToSentinelConverter.QuoteKql(asciiRun)}";
                    warnings.Add($"YARA hex pattern '{s.Identifier}' approximated via embedded ASCII substring '{asciiRun}'. Pair with MDE file scanning for binary-level fidelity.");
                }
                else
                {
                    hexSkipped.Add(s.Identifier);
                }
            }
        }

        if (hexSkipped.Count > 0)
        {
            warnings.Add($"YARA rule '{rule.Name}' contains binary-only hex pattern(s) ({string.Join(", ", hexSkipped)}) that cannot be matched purely in log telemetry; consider pairing with Defender AV / file-hash TI.");
            sb.AppendLine($"// Note: Binary hex pattern(s) omitted from log query: {string.Join(", ", hexSkipped)}");
        }

        var hasStringExpr = stringPredicates.Count > 0;
        var stringCondition = hasStringExpr
            ? TranslateYaraCondition(rule.Condition, stringPredicates, warnings)
            : null;

        var hashClauses = new List<string>();
        if (hashes.Sha256.Count > 0)
            hashClauses.Add($"SHA256 in~ ({string.Join(", ", hashes.Sha256.Select(SigmaToSentinelConverter.QuoteKql))})");
        if (hashes.Sha1.Count > 0)
            hashClauses.Add($"SHA1 in~ ({string.Join(", ", hashes.Sha1.Select(SigmaToSentinelConverter.QuoteKql))})");
        if (hashes.Md5.Count > 0)
            hashClauses.Add($"MD5 in~ ({string.Join(", ", hashes.Md5.Select(SigmaToSentinelConverter.QuoteKql))})");

        if (isXdr)
        {
            sb.AppendLine("union isfuzzy=true");
            sb.AppendLine("    (DeviceProcessEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', InitiatingProcessCommandLine)),");
            sb.AppendLine("    (DeviceFileEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', InitiatingProcessCommandLine)),");
            sb.AppendLine("    (DeviceEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', tostring(AdditionalFields)))");
        }
        else
        {
            sb.AppendLine("union isfuzzy=true");
            sb.AppendLine("    (SecurityEvent | where EventID in (4688, 4697, 7045) | extend TelemetryText = strcat(NewProcessName, ' ', CommandLine, ' ', EventData), SHA256 = '', SHA1 = '', MD5 = ''),");
            sb.AppendLine("    (Event | where EventID == 4104 | extend TelemetryText = RenderedDescription, CommandLine = RenderedDescription, SHA256 = '', SHA1 = '', MD5 = '')");
        }

        var combinedFilters = new List<string>();
        if (hashClauses.Count > 0)
        {
            combinedFilters.Add("(" + string.Join(" or ", hashClauses) + ")");
        }
        if (!string.IsNullOrWhiteSpace(stringCondition))
        {
            combinedFilters.Add($"({stringCondition})");
        }

        if (combinedFilters.Count > 0)
        {
            sb.AppendLine($"| where {string.Join(" or ", combinedFilters)}");
        }
        else
        {
            warnings.Add($"YARA rule '{rule.Name}' produced no telemetry-matchable predicates (no text/regex strings or metadata hashes). Generated placeholder hunt scaffold.");
            sb.AppendLine($"| where TelemetryText contains {SigmaToSentinelConverter.QuoteKql(rule.Name)} // Placeholder: add hashes or telemetry strings");
        }

        if (isXdr)
        {
            sb.AppendLine("| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, MD5");
        }
        else
        {
            sb.AppendLine("| project TimeGenerated, Computer, Account, EventID, CommandLine, TelemetryText");
        }

        return sb.ToString().TrimEnd();
    }

    private static string TranslateYaraCondition(
        string condition,
        Dictionary<string, string> stringPredicates,
        List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(condition))
        {
            return string.Join(" or ", stringPredicates.Values);
        }

        var cond = condition.Trim();

        // Common YARA quantifiers: "any of them", "all of them", "2 of them", "2 of ($a*)"
        var quantMatch = YaraQuantifierRegex().Match(cond);
        if (quantMatch.Success && quantMatch.Length == cond.Length)
        {
            return ExpandYaraQuantifier(
                quantMatch.Groups["quant"].Value.ToLowerInvariant(),
                quantMatch.Groups["target"].Value.Trim(),
                stringPredicates);
        }

        // Replace embedded quantifiers inside larger boolean expressions
        cond = YaraQuantifierRegex().Replace(cond, m =>
            ExpandYaraQuantifier(
                m.Groups["quant"].Value.ToLowerInvariant(),
                m.Groups["target"].Value.Trim(),
                stringPredicates));

        // Replace individual $var identifiers
        var replaced = YaraVarRegex().Replace(cond, m =>
        {
            var id = m.Value;
            if (stringPredicates.TryGetValue(id, out var pred))
            {
                return $"({pred})";
            }

            warnings.Add($"YARA condition references '{id}' which is not telemetry-matchable; substituted 'true' to avoid false negatives.");
            return "true";
        });

        // Strip PE/file-size YARA-only primitives if present (e.g. "uint16(0) == 0x5A4D and ...")
        if (YaraBinaryPrimitiveRegex().IsMatch(replaced))
        {
            warnings.Add("YARA condition includes binary/file-header primitives (e.g., uint16/filesize/pe.*); simplified to match available telemetry strings.");
            return string.Join(" or ", stringPredicates.Values.Select(v => $"({v})"));
        }

        // Convert YARA `not` / `and` / `or` cleanly (KQL already uses `and`, `or`, `not(...)`)
        replaced = Regex.Replace(replaced, @"\bnot\s+\(", "not(", RegexOptions.IgnoreCase);
        return replaced;
    }

    private static string ExpandYaraQuantifier(
        string quant,
        string target,
        Dictionary<string, string> stringPredicates)
    {
        List<string> matched;
        if (target.Equals("them", StringComparison.OrdinalIgnoreCase))
        {
            matched = stringPredicates.Values.ToList();
        }
        else
        {
            // e.g. ($a*, $b*)
            var patterns = target.Trim('(', ')')
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            matched = [];
            foreach (var pat in patterns)
            {
                var rx = new Regex("^" + Regex.Escape(pat).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase);
                matched.AddRange(stringPredicates.Where(kvp => rx.IsMatch(kvp.Key)).Select(kvp => kvp.Value));
            }
        }

        if (matched.Count == 0)
        {
            return "true";
        }

        if (quant == "all")
        {
            return "(" + string.Join(" and ", matched.Select(m => $"({m})")) + ")";
        }

        if (quant is "any" or "1")
        {
            return "(" + string.Join(" or ", matched.Select(m => $"({m})")) + ")";
        }

        if (int.TryParse(quant, out var n) && n > 1)
        {
            var sum = string.Join(" + ", matched.Select(m => $"toint({m})"));
            return $"(({sum}) >= {n})";
        }

        return "(" + string.Join(" or ", matched.Select(m => $"({m})")) + ")";
    }

    private static string? TryExtractAsciiFromHex(string hexBlock)
    {
        var bytes = hexBlock.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var best = string.Empty;
        var current = new StringBuilder();

        foreach (var token in bytes)
        {
            if (token.Length == 2 && byte.TryParse(token, System.Globalization.NumberStyles.HexNumber, null, out var b)
                && b is >= 0x20 and <= 0x7E)
            {
                current.Append((char)b);
                if (current.Length > best.Length)
                {
                    best = current.ToString();
                }
            }
            else
            {
                current.Clear();
            }
        }

        return best.Length >= 5 ? best : null;
    }

    private sealed record ExtractedHashes(List<string> Sha256, List<string> Sha1, List<string> Md5);

    private static ExtractedHashes ExtractHashes(YaraRule rule)
    {
        var sha256 = new List<string>();
        var sha1 = new List<string>();
        var md5 = new List<string>();

        foreach (var kvp in rule.Meta)
        {
            var val = kvp.Value.Trim();
            if (Sha256Regex().IsMatch(val)) sha256.Add(val.ToLowerInvariant());
            else if (Sha1Regex().IsMatch(val)) sha1.Add(val.ToLowerInvariant());
            else if (Md5Regex().IsMatch(val)) md5.Add(val.ToLowerInvariant());
        }

        return new ExtractedHashes(
            sha256.Distinct().ToList(),
            sha1.Distinct().ToList(),
            md5.Distinct().ToList());
    }

    private static List<ThreatIntelIndicator> ExtractStixIndicators(YaraRule rule, ExtractedHashes hashes)
    {
        var list = new List<ThreatIntelIndicator>();
        var labels = rule.Tags.Concat(["yara", rule.Name]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var desc = rule.Meta.GetValueOrDefault("description") ?? $"Extracted from YARA rule {rule.Name}";

        foreach (var h in hashes.Sha256)
        {
            list.Add(new ThreatIntelIndicator
            {
                IndicatorKind = "sha256",
                RawValue = h,
                Pattern = $"[file:hashes.'SHA-256' = '{h}']",
                Name = $"{rule.Name} (SHA256)",
                Description = desc,
                Confidence = 85,
                Labels = labels,
                Source = "Drover-YARA"
            });
        }

        foreach (var h in hashes.Sha1)
        {
            list.Add(new ThreatIntelIndicator
            {
                IndicatorKind = "sha1",
                RawValue = h,
                Pattern = $"[file:hashes.'SHA-1' = '{h}']",
                Name = $"{rule.Name} (SHA1)",
                Description = desc,
                Confidence = 80,
                Labels = labels,
                Source = "Drover-YARA"
            });
        }

        foreach (var h in hashes.Md5)
        {
            list.Add(new ThreatIntelIndicator
            {
                IndicatorKind = "md5",
                RawValue = h,
                Pattern = $"[file:hashes.'MD5' = '{h}']",
                Name = $"{rule.Name} (MD5)",
                Description = desc,
                Confidence = 75,
                Labels = labels,
                Source = "Drover-YARA"
            });
        }

        return list;
    }

    private static (List<string> Tactics, List<string> Techniques) ExtractMitre(YaraRule rule)
    {
        var tactics = new List<string>();
        var techniques = new List<string>();

        foreach (var kvp in rule.Meta)
        {
            if (kvp.Key.Contains("mitre", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Contains("technique", StringComparison.OrdinalIgnoreCase) ||
                kvp.Key.Contains("attack", StringComparison.OrdinalIgnoreCase))
            {
                foreach (Match m in TechniqueExtractRegex().Matches(kvp.Value))
                {
                    techniques.Add(m.Value.ToUpperInvariant().Split('.')[0]);
                }
            }
            if (kvp.Key.Contains("tactic", StringComparison.OrdinalIgnoreCase))
            {
                tactics.AddRange(kvp.Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }
        }

        foreach (var tag in rule.Tags)
        {
            foreach (Match m in TechniqueExtractRegex().Matches(tag))
            {
                techniques.Add(m.Value.ToUpperInvariant().Split('.')[0]);
            }
        }

        if (tactics.Count == 0)
        {
            tactics.Add("Execution");
        }

        return (
            tactics.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            techniques.Distinct(StringComparer.OrdinalIgnoreCase).ToList());
    }

    [GeneratedRegex(@"\b(?<quant>any|all|\d+)\s+of\s+(?<target>them|\([^)]+\))", RegexOptions.IgnoreCase)]
    private static partial Regex YaraQuantifierRegex();

    [GeneratedRegex(@"\$[A-Za-z0-9_]+")]
    private static partial Regex YaraVarRegex();

    [GeneratedRegex(@"\b(uint8|uint16|uint32|int16|int32|filesize|pe\.|elf\.|macho\.|math\.|hash\.)", RegexOptions.IgnoreCase)]
    private static partial Regex YaraBinaryPrimitiveRegex();

    [GeneratedRegex(@"^[a-fA-F0-9]{64}$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{40}$")]
    private static partial Regex Sha1Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{32}$")]
    private static partial Regex Md5Regex();

    [GeneratedRegex(@"T\d{4}(?:\.\d{3})?", RegexOptions.IgnoreCase)]
    private static partial Regex TechniqueExtractRegex();
}
