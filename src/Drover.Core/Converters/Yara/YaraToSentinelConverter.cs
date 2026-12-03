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
    // Explicit allowlist of YARA meta keys eligible for file-hash extraction (avoids misclassifying random hex IDs)
    private static readonly HashSet<string> ExplicitHashMetaKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "hash", "md5", "sha1", "sha256", "sample_hash", "file_hash",
        "md5_hash", "sha1_hash", "sha256_hash"
    };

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
                                new FieldMappingDefinition { Identifier = "Algorithm", ColumnName = "HashAlgorithm" },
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
            ? CompileConditionAst(rule.Name, rule.Condition, stringPredicates, hexSkipped, warnings)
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
            sb.AppendLine("| extend HashAlgorithm = case(isnotempty(SHA256), 'SHA256', isnotempty(SHA1), 'SHA1', isnotempty(MD5), 'MD5', 'SHA256')");
            sb.AppendLine("| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, HashAlgorithm, SHA256, MD5");
        }
        else
        {
            sb.AppendLine("| project TimeGenerated, Computer, Account, EventID, CommandLine, TelemetryText");
        }

        return sb.ToString().TrimEnd();
    }

    // -------------------------------------------------------------------------
    // Fail-Closed YARA Condition Tokenizer & Recursive-Descent AST Compiler
    // -------------------------------------------------------------------------

    private enum CondTokKind { LParen, RParen, Comma, And, Or, Not, Of, Them, Any, All, Number, StringRef, Eof }
    private sealed record CondTok(CondTokKind Kind, string Text);

    public static string CompileConditionAst(
        string ruleName,
        string condition,
        Dictionary<string, string> stringPredicates,
        List<string> hexSkipped,
        List<string> warnings)
    {
        if (string.IsNullOrWhiteSpace(condition))
        {
            return string.Join(" or ", stringPredicates.Values);
        }

        var tokens = TokenizeCondition(ruleName, condition);
        var pos = 0;

        string ParseOr()
        {
            var left = ParseAnd();
            while (pos < tokens.Count && tokens[pos].Kind == CondTokKind.Or)
            {
                pos++;
                var right = ParseAnd();
                left = $"({left} or {right})";
            }
            return left;
        }

        string ParseAnd()
        {
            var left = ParseUnary();
            while (pos < tokens.Count && tokens[pos].Kind == CondTokKind.And)
            {
                pos++;
                var right = ParseUnary();
                left = $"({left} and {right})";
            }
            return left;
        }

        string ParseUnary()
        {
            if (pos < tokens.Count && tokens[pos].Kind == CondTokKind.Not)
            {
                pos++;
                var inner = ParseUnary();
                return $"not({inner})";
            }
            return ParsePrimary();
        }

        string ParsePrimary()
        {
            if (pos >= tokens.Count || tokens[pos].Kind == CondTokKind.Eof)
            {
                throw new InvalidOperationException($"Unexpected end of YARA condition in rule '{ruleName}'.");
            }

            var tok = tokens[pos];

            if (tok.Kind == CondTokKind.LParen)
            {
                pos++;
                var expr = ParseOr();
                if (pos >= tokens.Count || tokens[pos].Kind != CondTokKind.RParen)
                {
                    throw new InvalidOperationException($"Missing closing ')' in YARA condition of rule '{ruleName}'.");
                }
                pos++;
                return expr;
            }

            // Quantifier: (any | all | <number>) of (them | ($a*, $b))
            if (tok.Kind is CondTokKind.Any or CondTokKind.All or CondTokKind.Number)
            {
                var quant = tok.Text.ToLowerInvariant();
                pos++;
                if (pos >= tokens.Count || tokens[pos].Kind != CondTokKind.Of)
                {
                    throw new InvalidOperationException(
                        $"Unsupported YARA condition construct near '{tok.Text}' in rule '{ruleName}': expected 'of' quantifier.");
                }
                pos++; // consume 'of'

                if (pos < tokens.Count && tokens[pos].Kind == CondTokKind.Them)
                {
                    pos++;
                    return ExpandYaraQuantifier(quant, ["*"], stringPredicates);
                }

                if (pos < tokens.Count && tokens[pos].Kind == CondTokKind.LParen)
                {
                    pos++;
                    var patterns = new List<string>();
                    while (pos < tokens.Count && tokens[pos].Kind != CondTokKind.RParen)
                    {
                        if (tokens[pos].Kind == CondTokKind.StringRef)
                        {
                            patterns.Add(tokens[pos].Text);
                            pos++;
                        }
                        else if (tokens[pos].Kind == CondTokKind.Comma)
                        {
                            pos++;
                        }
                        else
                        {
                            throw new InvalidOperationException(
                                $"Unexpected token '{tokens[pos].Text}' inside YARA quantifier set in rule '{ruleName}'.");
                        }
                    }
                    if (pos >= tokens.Count || tokens[pos].Kind != CondTokKind.RParen)
                    {
                        throw new InvalidOperationException($"Unclosed quantifier set '(' in YARA rule '{ruleName}'.");
                    }
                    pos++;
                    return ExpandYaraQuantifier(quant, patterns, stringPredicates);
                }

                throw new InvalidOperationException($"Expected 'them' or '(...)' after 'of' in YARA rule '{ruleName}'.");
            }

            if (tok.Kind == CondTokKind.StringRef)
            {
                pos++;
                if (stringPredicates.TryGetValue(tok.Text, out var pred))
                {
                    return $"({pred})";
                }
                if (hexSkipped.Contains(tok.Text, StringComparer.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"YARA rule '{ruleName}' condition explicitly requires binary-only hex string '{tok.Text}' which cannot be evaluated in log telemetry.");
                }
                throw new InvalidOperationException(
                    $"YARA rule '{ruleName}' condition references undefined string identifier '{tok.Text}'.");
            }

            throw new InvalidOperationException(
                $"Unsupported YARA condition token '{tok.Text}' in rule '{ruleName}'.");
        }

        var compiled = ParseOr();
        if (pos < tokens.Count && tokens[pos].Kind != CondTokKind.Eof)
        {
            throw new InvalidOperationException(
                $"Unsupported trailing YARA condition construct '{tokens[pos].Text}' in rule '{ruleName}'.");
        }
        return compiled;
    }

    private static List<CondTok> TokenizeCondition(string ruleName, string condition)
    {
        var tokens = new List<CondTok>();
        var i = 0;
        var len = condition.Length;

        while (i < len)
        {
            if (char.IsWhiteSpace(condition[i])) { i++; continue; }

            var c = condition[i];
            if (c == '(') { tokens.Add(new CondTok(CondTokKind.LParen, "(")); i++; continue; }
            if (c == ')') { tokens.Add(new CondTok(CondTokKind.RParen, ")")); i++; continue; }
            if (c == ',') { tokens.Add(new CondTok(CondTokKind.Comma, ",")); i++; continue; }

            // Fail closed on binary-only YARA string operators: #a (count), @a (offset), !a (length)
            if (c is '#' or '@' or '!')
            {
                var start = i;
                i++;
                while (i < len && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_')) i++;
                var op = condition[start..i];
                throw new InvalidOperationException(
                    $"Unsupported YARA binary-only condition operator '{op}' in rule '{ruleName}' (count/offset/length operators cannot be translated to log telemetry KQL).");
            }

            if (c == '$')
            {
                var start = i;
                i++;
                while (i < len && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_' || condition[i] == '*')) i++;
                tokens.Add(new CondTok(CondTokKind.StringRef, condition[start..i]));
                continue;
            }

            if (char.IsDigit(c))
            {
                var start = i;
                while (i < len && (char.IsLetterOrDigit(condition[i]) || condition[i] == 'x' || condition[i] == 'X')) i++;
                var numText = condition[start..i];
                if (!int.TryParse(numText, out _))
                {
                    throw new InvalidOperationException(
                        $"Unsupported numeric literal '{numText}' in YARA condition of rule '{ruleName}'.");
                }
                tokens.Add(new CondTok(CondTokKind.Number, numText));
                continue;
            }

            if (char.IsLetter(c) || c == '_')
            {
                var start = i;
                while (i < len && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_' || condition[i] == '.')) i++;
                var word = condition[start..i];
                var lower = word.ToLowerInvariant();

                switch (lower)
                {
                    case "and": tokens.Add(new CondTok(CondTokKind.And, word)); break;
                    case "or": tokens.Add(new CondTok(CondTokKind.Or, word)); break;
                    case "not": tokens.Add(new CondTok(CondTokKind.Not, word)); break;
                    case "of": tokens.Add(new CondTok(CondTokKind.Of, word)); break;
                    case "them": tokens.Add(new CondTok(CondTokKind.Them, word)); break;
                    case "any": tokens.Add(new CondTok(CondTokKind.Any, word)); break;
                    case "all": tokens.Add(new CondTok(CondTokKind.All, word)); break;
                    case "at" or "in" or "filesize" or "entrypoint" or "for" or "uint8" or "uint16" or "uint32" or "int8" or "int16" or "int32":
                        throw new InvalidOperationException(
                            $"Unsupported YARA binary/file-offset operator '{word}' in rule '{ruleName}' (fail-closed: cannot accurately map binary-only YARA conditions to KQL).");
                    default:
                        if (lower.StartsWith("pe.", StringComparison.Ordinal) ||
                            lower.StartsWith("elf.", StringComparison.Ordinal) ||
                            lower.StartsWith("macho.", StringComparison.Ordinal) ||
                            lower.StartsWith("math.", StringComparison.Ordinal) ||
                            lower.StartsWith("hash.", StringComparison.Ordinal) ||
                            lower.StartsWith("dotnet.", StringComparison.Ordinal))
                        {
                            throw new InvalidOperationException(
                                $"Unsupported YARA module operator '{word}' in rule '{ruleName}' (fail-closed: binary module inspection is not available in log telemetry).");
                        }
                        throw new InvalidOperationException(
                            $"Unsupported YARA condition identifier '{word}' in rule '{ruleName}'.");
                }
                continue;
            }

            throw new InvalidOperationException(
                $"Unsupported operator '{c}' in YARA condition of rule '{ruleName}'.");
        }

        tokens.Add(new CondTok(CondTokKind.Eof, string.Empty));
        return tokens;
    }

    private static string ExpandYaraQuantifier(
        string quant,
        List<string> patterns,
        Dictionary<string, string> stringPredicates)
    {
        var matched = new List<string>();
        foreach (var pat in patterns)
        {
            if (pat == "*")
            {
                matched.AddRange(stringPredicates.Values);
                continue;
            }
            var rx = new Regex("^" + Regex.Escape(pat).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase);
            matched.AddRange(stringPredicates.Where(kvp => rx.IsMatch(kvp.Key)).Select(kvp => kvp.Value));
        }

        matched = matched.Distinct().ToList();
        if (matched.Count == 0)
        {
            throw new InvalidOperationException(
                $"YARA quantifier '{quant} of ({string.Join(", ", patterns)})' matched zero telemetry-translatable strings.");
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
            if (!IsExplicitHashMetaKey(kvp.Key)) continue;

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

    public static bool IsExplicitHashMetaKey(string key)
    {
        var k = key.Trim();
        if (ExplicitHashMetaKeys.Contains(k)) return true;
        return HashKeyIndexedRegex().IsMatch(k);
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

    [GeneratedRegex(@"^(?:hash|md5|sha1|sha256|sample_hash)\d+$", RegexOptions.IgnoreCase)]
    private static partial Regex HashKeyIndexedRegex();

    [GeneratedRegex(@"^[a-fA-F0-9]{64}$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{40}$")]
    private static partial Regex Sha1Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{32}$")]
    private static partial Regex Md5Regex();

    [GeneratedRegex(@"T\d{4}(?:\.\d{3})?", RegexOptions.IgnoreCase)]
    private static partial Regex TechniqueExtractRegex();
}
