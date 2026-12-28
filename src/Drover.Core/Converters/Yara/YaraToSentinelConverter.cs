using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Converters.Sigma;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Converters.Yara;

public sealed class YaraConversionOptions
{
    public string TargetMode { get; set; } = "DefenderXDR";
    public string OutputKind { get; set; } = "AnalyticRule";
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

public sealed class YaraToSentinelConverter
{
    private static readonly HashSet<string> ExplicitHashMetaKeys = new(StringComparer.OrdinalIgnoreCase) { "hash", "md5", "sha1", "sha256", "sha512", "sample_hash", "file_hash", "md5_hash", "sha1_hash", "sha256_hash", "sha512_hash" };
    private static readonly HashSet<string> BinaryKeywords = new(StringComparer.OrdinalIgnoreCase) { "at", "in", "filesize", "entrypoint", "for", "uint8", "uint16", "uint32", "int8", "int16", "int32", "uint16be", "uint32be", "int16be", "int32be" };
    private static readonly string[] BinaryModulePrefixes = ["pe.", "elf.", "macho.", "math.", "hash.", "dotnet.", "magic.", "cuckoo.", "vt.", "console."];
    private static ReadOnlySpan<sbyte> HexLut =>
    [
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,  0, 1, 2, 3, 4, 5, 6, 7, 8, 9,-1,-1,-1,-1,-1,-1,
        -1,10,11,12,13,14,15,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,10,11,12,13,14,15,-1,-1,-1,-1,-1,-1,-1,-1,-1, -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    ];

    public YaraConversionResult ConvertFile(string filePath, YaraConversionOptions? options = null) => ConvertSource(File.ReadAllText(filePath), options, filePath);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public YaraConversionResult ConvertSource(string yaraSource, YaraConversionOptions? options = null, string? sourcePath = null)
    {
        options ??= new YaraConversionOptions();
        var result = new YaraConversionResult();
        var (rules, cleaned) = YaraParser.ParseInternal(yaraSource, materializeHex: false);
        foreach (var yara in rules)
        {
            var warnings = new List<string>();
            var hashes = ExtractHashes(yara, warnings);
            var (tactics, techniques, subTechniques) = ExtractMitre(yara, warnings);
            if (options.ExtractThreatIntel) result.ExtractedIndicators.AddRange(ExtractStixIndicators(yara, hashes));

            var kql = BuildKqlQuery(yara, cleaned, hashes, options.TargetMode, warnings);
            var displayName = string.IsNullOrWhiteSpace(options.NamePrefix) ? $"[YARA] {yara.Name}" : $"{options.NamePrefix}{yara.Name}";
            var desc = yara.Meta.TryGetValue("description", out var d) && !string.IsNullOrWhiteSpace(d) ? d : $"Telemetry detection mapped from YARA rule '{yara.Name}'.";
            if (yara.Meta.TryGetValue("author", out var author) && !string.IsNullOrWhiteSpace(author)) desc += $" | Author: {author}";
            var severity = yara.Meta.TryGetValue("severity", out var sev) ? SentinelPayloadBuilder.SeverityOrMedium(sev)
                : yara.Meta.TryGetValue("threat_level", out var tl) ? SentinelPayloadBuilder.SeverityOrMedium(tl) : "High";

            var formerName = string.IsNullOrWhiteSpace(options.NamePrefix) ? yara.Name : displayName;
            if (options.OutputKind.Equals("HuntingQuery", StringComparison.OrdinalIgnoreCase))
                result.HuntingQueries.Add(new() { FormerNames = ContentLoaders.FormerHuntNames(formerName), DisplayName = displayName, Description = desc, Query = kql, Tactics = tactics, Techniques = techniques, Author = yara.Meta.GetValueOrDefault("author"), SourcePath = sourcePath, Warnings = warnings });
            else
            {
                var isXdr = options.TargetMode.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase);
                List<EntityMappingDefinition> entities = isXdr
                    ? [new() { EntityType = "Host", FieldMappings = [new() { Identifier = "HostName", ColumnName = "DeviceName" }] }, new() { EntityType = "File", FieldMappings = [new() { Identifier = "Name", ColumnName = "FileName" }] }, new() { EntityType = "FileHash", FieldMappings = [new() { Identifier = "Algorithm", ColumnName = "HashAlgorithm" }, new() { Identifier = "Value", ColumnName = "SHA256" }] }]
                    : [new() { EntityType = "Host", FieldMappings = [new() { Identifier = "HostName", ColumnName = "Computer" }] }, new() { EntityType = "Process", FieldMappings = [new() { Identifier = "CommandLine", ColumnName = "CommandLine" }] }];
                yara.Meta["yaraRuleName"] = yara.Name;
                result.AnalyticRules.Add(new()
                {
                    Id = DeterministicGuid.FromString($"yara:{yara.Name}").ToString(), DisplayName = displayName, Description = desc, Kind = "Scheduled", Severity = severity, Enabled = options.Enabled,
                    Query = kql, QueryFrequency = ContentLoaders.NormalizeDuration(options.QueryFrequency, "PT1H"), QueryPeriod = ContentLoaders.NormalizeDuration(options.QueryPeriod, "PT1H"), Tactics = tactics, Techniques = techniques, SubTechniques = subTechniques, EntityMappings = entities,
                    SourceFormat = "Yara", SourcePath = sourcePath, Warnings = warnings, Metadata = yara.Meta,
                    FormerNames = [DeterministicGuid.FromString($"analytic-rule:{formerName}").ToString(), DeterministicGuid.FromString($"analytic:{formerName}").ToString()]
                });
            }
        }
        return result;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string BuildKqlQuery(YaraRule rule, string cleanedSource, ExtractedHashes hashes, string targetMode, List<string> warnings)
    {
        var isXdr = targetMode.Equals("DefenderXDR", StringComparison.OrdinalIgnoreCase);
        var sb = new StringBuilder(512).Append("// Mapped from YARA rule: ").AppendLine(rule.Name);
        if (rule.Tags.Count > 0) sb.Append("// YARA tags: ").AppendLine(string.Join(", ", rule.Tags));
        if (rule.Imports.Count > 0)
            warnings.Add($"YARA file imports module(s) ({string.Join(", ", rule.Imports)}) which cannot be evaluated in Sentinel log telemetry.");
        if (rule.Includes.Count > 0)
            warnings.Add($"YARA file includes external file(s) ({string.Join(", ", rule.Includes)}) which are not resolved during KQL conversion.");
        if (rule.IsPrivate)
            warnings.Add($"YARA rule '{rule.Name}' is marked 'private' (helper rule in YARA); verify whether it should be deployed as a standalone Sentinel detection.");
        if (rule.IsGlobal)
            warnings.Add($"YARA rule '{rule.Name}' is marked 'global' (acts as a precondition for all rules in the YARA file); verify its standalone Sentinel detection scope.");

        var preds = new Dictionary<string, (string Val, bool RawHexAscii)>(rule.Strings.Count, StringComparer.OrdinalIgnoreCase);
        var hexSkipped = new List<string>();
        // Strings without a name are only reached through 'them', so each needs a name of its own to be kept
        var unnamed = 0;
        foreach (var s in rule.Strings) if (s.Identifier == "$") s.Identifier = $"$ {++unnamed}";
        foreach (var s in rule.Strings)
        {
            if (s.Modifiers.Count > 0 && s.Modifiers.Any(m => m.StartsWith("xor", StringComparison.OrdinalIgnoreCase) || m.StartsWith("base64", StringComparison.OrdinalIgnoreCase)))
                warnings.Add($"YARA string '{s.Identifier}' uses binary transform modifier ({string.Join(", ", s.Modifiers)}) which cannot be fully emulated in log telemetry.");

            if (s.Kind == YaraStringKind.Text)
            {
                if (s.Modifiers.Contains("wide") && !s.Modifiers.Contains("ascii"))
                    warnings.Add($"YARA string '{s.Identifier}' uses 'wide' (UTF-16 binary encoding); Sentinel log telemetry matches decoded text strings.");
                var nocase = s.Modifiers.Contains("nocase");
                preds[s.Identifier] = ($"TelemetryText {(s.Modifiers.Contains("fullword") ? (nocase ? "has" : "has_cs") : (nocase ? "contains" : "contains_cs"))} {SigmaToSentinelConverter.QuoteKql(s.Value)}", false);
            }
            else if (s.Kind == YaraStringKind.Regex)
            {
                var reFlags = string.Concat(s.Modifiers.Contains("nocase") ? "i" : "", s.Modifiers.Contains("dotall") ? "s" : "");
                var effPattern = reFlags.Length > 0 ? $"(?{reFlags}){s.Value}" : s.Value;
                if (KustoSchemaValidator.CheckRe2Compatibility(effPattern) is { } re2Err)
                    warnings.Add($"YARA regex '{s.Identifier}' uses a PCRE construct unsupported by Sentinel's RE2 engine: {re2Err}");
                preds[s.Identifier] = ($"TelemetryText matches regex {SigmaToSentinelConverter.QuoteKql(effPattern)}", false);
            }
            else
            {
                var hexSpan = s.RawLen > 0 ? cleanedSource.AsSpan(s.RawStart, s.RawLen) : s.Value.AsSpan();
                var ascii = TryExtractAsciiFromHex(hexSpan);
                if (ascii is { Length: >= 5 })
                {
                    preds[s.Identifier] = (ascii, true);
                    warnings.Add(string.Concat("YARA hex pattern '", s.Identifier, "' approximated via embedded ASCII substring '", ascii, "'. Pair with MDE file scanning for binary-level fidelity."));
                }
                else if (TryExtractWideAsciiFromHex(hexSpan) is { Length: >= 5 } wideAscii)
                {
                    preds[s.Identifier] = (wideAscii, true);
                    warnings.Add(string.Concat("YARA hex pattern '", s.Identifier, "' approximated via embedded UTF-16LE wide string '", wideAscii, "'. Pair with MDE file scanning for binary-level fidelity."));
                }
                else hexSkipped.Add(s.Identifier);
            }
        }

        if (hexSkipped.Count > 0)
        {
            warnings.Add($"YARA rule '{rule.Name}' contains binary-only hex pattern(s) ({string.Join(", ", hexSkipped)}) that cannot be matched purely in log telemetry; consider pairing with Defender AV / file-hash TI.");
            sb.Append("// Note: Binary hex pattern(s) omitted from log query: ").AppendLine(string.Join(", ", hexSkipped));
        }

        if (preds.Count == 0 && !string.IsNullOrWhiteSpace(rule.Condition) && !rule.Condition.Equals("true", StringComparison.OrdinalIgnoreCase) && !rule.Condition.Equals("false", StringComparison.OrdinalIgnoreCase))
            _ = TokenizeCondition(rule.Name, rule.Condition);

        var strCond = preds.Count > 0 ? CompileConditionAstCore(rule.Name, rule.Condition, preds, hexSkipped) : null;
        if (hashes.Sha512.Count > 0)
            warnings.Add($"YARA meta SHA-512 hash(es) ({hashes.Sha512.Count}) were extracted as STIX 2.1 Threat Intelligence indicators, but Defender XDR/Sentinel log tables do not carry a SHA512 column; pair with TI matching or SHA-256 hashes.");
        var hasHashes = hashes.Sha256.Count + hashes.Sha1.Count + hashes.Md5.Count > 0;
        sb.AppendLine(isXdr
            ? "union isfuzzy=true\n    (DeviceProcessEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', InitiatingProcessCommandLine)),\n    (DeviceFileEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', InitiatingProcessCommandLine)),\n    (DeviceEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', tostring(AdditionalFields)))"
            : "union isfuzzy=true\n    (SecurityEvent | where EventID in (4688, 4697, 7045) | extend TelemetryText = strcat(NewProcessName, ' ', CommandLine, ' ', EventData), SHA256 = '', SHA1 = '', MD5 = ''),\n    (Event | where EventID == 4104 | extend TelemetryText = RenderedDescription, CommandLine = RenderedDescription, SHA256 = '', SHA1 = '', MD5 = '')");

        if (hasHashes && !isXdr)
            warnings.Add($"YARA rule '{rule.Name}' has metadata file hashes, but the Sentinel SecurityEvent and Event tables carry no file hash columns, so they never match; use the DefenderXDR target or import the hashes as Threat Intelligence.");
        if (hasHashes)
        {
            sb.Append("| where (");
            var firstH = true;
            static void AppendHashSet(StringBuilder b, string col, List<string> vals, ref bool first)
            {
                if (vals.Count == 0) return;
                if (!first) b.Append(" or ");
                first = false; b.Append(col).Append(" in~ (");
                for (var i = 0; i < vals.Count; i++) { if (i > 0) b.Append(", "); b.Append('\'').Append(vals[i]).Append('\''); }
                b.Append(')');
            }
            AppendHashSet(sb, "SHA256", hashes.Sha256, ref firstH); AppendHashSet(sb, "SHA1", hashes.Sha1, ref firstH); AppendHashSet(sb, "MD5", hashes.Md5, ref firstH);
            sb.Append(')');
            if (!string.IsNullOrWhiteSpace(strCond)) sb.Append(" or (").Append(strCond).Append(')');
            sb.AppendLine();
        }
        else if (!string.IsNullOrWhiteSpace(strCond)) sb.Append("| where (").Append(strCond).AppendLine(")");
        else { warnings.Add($"YARA rule '{rule.Name}' produced no telemetry-matchable predicates (no text/regex strings or metadata hashes). Generated placeholder hunt scaffold."); sb.Append("| where TelemetryText contains ").Append(SigmaToSentinelConverter.QuoteKql(rule.Name)).AppendLine(" // Placeholder: add hashes or telemetry strings"); }

        return sb.Append(isXdr
            ? "| extend HashAlgorithm = case(isnotempty(SHA256), 'SHA256', isnotempty(SHA1), 'SHA1', isnotempty(MD5), 'MD5', 'SHA256')\n| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, HashAlgorithm, SHA256, SHA1, MD5"
            : "| project TimeGenerated, Computer, Account, EventID, CommandLine, TelemetryText").ToString();
    }

    private enum CondTokKind : byte { LParen, RParen, Comma, And, Or, Not, Of, Them, Any, All, None, Number, Percent, StringRef, Eof }
    private readonly record struct CondTok(CondTokKind Kind, string Text);

    public static string CompileConditionAst(string ruleName, string condition, Dictionary<string, string> stringPredicates, List<string> hexSkipped, List<string> warnings)
    {
        var wrapped = new Dictionary<string, (string Val, bool RawHexAscii)>(stringPredicates.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in stringPredicates) wrapped[k] = (v, false);
        return CompileConditionAstCore(ruleName, condition, wrapped, hexSkipped);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static string ResolvePred((string Val, bool RawHexAscii) entry) => entry.RawHexAscii ? string.Concat("TelemetryText contains ", SigmaToSentinelConverter.QuoteKql(entry.Val)) : entry.Val;

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string CompileConditionAstCore(string ruleName, string condition, Dictionary<string, (string Val, bool RawHexAscii)> stringPredicates, List<string> hexSkipped)
    {
        if (string.IsNullOrWhiteSpace(condition)) return string.Join(" or ", stringPredicates.Values.Select(ResolvePred));
        const int maxConditionDepth = 64;
        var tokens = TokenizeCondition(ruleName, condition); var pos = 0;

        string ParseOr(int depth)
        {
            if (depth > maxConditionDepth) throw new InvalidOperationException($"YARA condition in rule '{ruleName}' exceeds maximum nesting depth ({maxConditionDepth}).");
            var l = ParseAnd(depth);
            while (tokens[pos].Kind == CondTokKind.Or) { pos++; l = $"({l} or {ParseAnd(depth)})"; }
            return l;
        }
        string ParseAnd(int depth)
        {
            var l = ParseUnary(depth);
            while (tokens[pos].Kind == CondTokKind.And) { pos++; l = $"({l} and {ParseUnary(depth)})"; }
            return l;
        }
        string ParseUnary(int depth)
        {
            if (depth > maxConditionDepth) throw new InvalidOperationException($"YARA condition in rule '{ruleName}' exceeds maximum nesting depth ({maxConditionDepth}).");
            return tokens[pos].Kind == CondTokKind.Not ? (++pos, $"not({ParseUnary(depth + 1)})").Item2 : ParsePrimary(depth);
        }
        string ParsePrimary(int depth)
        {
            var tok = tokens[pos];
            if (tok.Kind == CondTokKind.Eof) throw new InvalidOperationException($"Unexpected end of YARA condition in rule '{ruleName}'.");
            if (tok.Kind == CondTokKind.LParen) { pos++; var expr = ParseOr(depth + 1); if (tokens[pos].Kind != CondTokKind.RParen) throw new InvalidOperationException($"Missing closing ')' in YARA condition of rule '{ruleName}'."); pos++; return expr; }
            if (tok.Kind is CondTokKind.Any or CondTokKind.All or CondTokKind.None or CondTokKind.Number or CondTokKind.Percent)
            {
                var quant = tok.Text.ToLowerInvariant(); pos++;
                if (tokens[pos].Kind != CondTokKind.Of) throw new InvalidOperationException($"Unsupported YARA condition construct near '{tok.Text}' in rule '{ruleName}': expected 'of' quantifier.");
                pos++;
                if (tokens[pos].Kind == CondTokKind.Them) { pos++; return ExpandYaraQuantifier(ruleName, quant, ["*"], stringPredicates, hexSkipped); }
                if (tokens[pos].Kind == CondTokKind.LParen)
                {
                    pos++; var pats = new List<string>(4);
                    while (tokens[pos].Kind is not (CondTokKind.RParen or CondTokKind.Eof))
                        if (tokens[pos].Kind == CondTokKind.StringRef) pats.Add(tokens[pos++].Text);
                        else if (tokens[pos].Kind == CondTokKind.Comma) pos++;
                        else throw new InvalidOperationException($"Unexpected token '{tokens[pos].Text}' inside YARA quantifier set in rule '{ruleName}'.");
                    if (tokens[pos].Kind != CondTokKind.RParen) throw new InvalidOperationException($"Unclosed quantifier set '(' in YARA rule '{ruleName}'.");
                    pos++; return ExpandYaraQuantifier(ruleName, quant, pats, stringPredicates, hexSkipped);
                }
                throw new InvalidOperationException($"Expected 'them' or '(...)' after 'of' in YARA rule '{ruleName}'.");
            }
            if (tok.Kind == CondTokKind.StringRef)
            {
                pos++;
                if (stringPredicates.TryGetValue(tok.Text, out var pred)) return $"({ResolvePred(pred)})";
                if (hexSkipped.Contains(tok.Text, StringComparer.OrdinalIgnoreCase)) throw new InvalidOperationException($"YARA rule '{ruleName}' condition explicitly requires binary-only hex string '{tok.Text}' which cannot be evaluated in log telemetry.");
                throw new InvalidOperationException($"YARA rule '{ruleName}' condition references undefined string identifier '{tok.Text}'.");
            }
            throw new InvalidOperationException($"Unsupported YARA condition token '{tok.Text}' in rule '{ruleName}'.");
        }

        var compiled = ParseOr(0);
        if (tokens[pos].Kind != CondTokKind.Eof) throw new InvalidOperationException($"Unsupported trailing YARA condition construct '{tokens[pos].Text}' in rule '{ruleName}'.");
        return compiled;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static List<CondTok> TokenizeCondition(string ruleName, string condition)
    {
        var tokens = new List<CondTok>(12);
        for (var i = 0; i < condition.Length;)
        {
            if (char.IsWhiteSpace(condition[i])) { i++; continue; }
            var c = condition[i];
            if (c is '(' or ')' or ',') { tokens.Add(new(c == '(' ? CondTokKind.LParen : c == ')' ? CondTokKind.RParen : CondTokKind.Comma, c.ToString())); i++; continue; }
            if (c is '#' or '@' or '!') { var s = i++; while (i < condition.Length && (char.IsLetterOrDigit(condition[i]) || condition[i] == '_')) i++; throw new InvalidOperationException($"Unsupported YARA binary-only condition operator '{condition[s..i]}' in rule '{ruleName}' (count/offset/length operators cannot be translated to log telemetry KQL)."); }
            if (c == '$') { var s = i++; while (i < condition.Length && (char.IsLetterOrDigit(condition[i]) || condition[i] is '_' or '*')) i++; tokens.Add(new(CondTokKind.StringRef, condition[s..i])); continue; }
            if (char.IsDigit(c))
            {
                var s = i;
                while (i < condition.Length && char.IsLetterOrDigit(condition[i])) i++;
                var num = condition[s..i];
                if (i < condition.Length && condition[i] == '%')
                {
                    i++;
                    if (!int.TryParse(num, NumberStyles.Integer, CultureInfo.InvariantCulture, out var pct) || pct is < 0 or > 100)
                        throw new InvalidOperationException($"Unsupported percentage quantifier '{num}%' in YARA condition of rule '{ruleName}'.");
                    tokens.Add(new(CondTokKind.Percent, $"{pct}%"));
                    continue;
                }
                if (!int.TryParse(num, NumberStyles.Integer, CultureInfo.InvariantCulture, out _)) throw new InvalidOperationException($"Unsupported numeric literal '{num}' in YARA condition of rule '{ruleName}'.");
                tokens.Add(new(CondTokKind.Number, num));
                continue;
            }
            if (char.IsLetter(c) || c == '_')
            {
                var s = i; while (i < condition.Length && (char.IsLetterOrDigit(condition[i]) || condition[i] is '_' or '.')) i++;
                var w = condition[s..i]; var l = w.ToLowerInvariant();
                CondTokKind? kw = l switch { "and" => CondTokKind.And, "or" => CondTokKind.Or, "not" => CondTokKind.Not, "of" => CondTokKind.Of, "them" => CondTokKind.Them, "any" => CondTokKind.Any, "all" => CondTokKind.All, "none" => CondTokKind.None, _ => null };
                if (kw.HasValue) { tokens.Add(new(kw.Value, w)); continue; }
                if (BinaryKeywords.Contains(l)) throw new InvalidOperationException($"Unsupported YARA binary/file-offset operator '{w}' in rule '{ruleName}' (fail-closed: cannot accurately map binary-only YARA conditions to KQL).");
                if (BinaryModulePrefixes.Any(p => l.StartsWith(p, StringComparison.Ordinal))) throw new InvalidOperationException($"Unsupported YARA module operator '{w}' in rule '{ruleName}' (fail-closed: binary module inspection is not available in log telemetry).");
                throw new InvalidOperationException($"Unsupported YARA condition identifier '{w}' in rule '{ruleName}'.");
            }
            throw new InvalidOperationException($"Unsupported operator '{c}' in YARA condition of rule '{ruleName}'.");
        }
        tokens.Add(new(CondTokKind.Eof, "")); return tokens;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ExpandYaraQuantifier(string ruleName, string quant, List<string> patterns, Dictionary<string, (string Val, bool RawHexAscii)> preds, List<string> hexSkipped)
    {
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var matched = new List<string>(preds.Count);
        foreach (var pat in patterns)
        {
            if ((quant == "all" || quant == "100%") && hexSkipped.FirstOrDefault(h => pat == "*" || SigmaConditionCompiler.WildcardMatch(pat, h)) is { } badHex)
                throw new InvalidOperationException($"YARA rule '{ruleName}' quantifier '{quant} of ({string.Join(", ", patterns)})' requires binary-only hex string '{badHex}' which cannot be evaluated in log telemetry.");
            foreach (var (id, pred) in preds) if ((pat == "*" || SigmaConditionCompiler.WildcardMatch(pat, id)) && seenIds.Add(id)) matched.Add(ResolvePred(pred));
        }
        if (matched.Count == 0) throw new InvalidOperationException($"YARA quantifier '{quant} of ({string.Join(", ", patterns)})' matched zero telemetry-translatable strings.");
        static string JoinParen(List<string> m, string sep) { var b = new StringBuilder(m.Count * 48 + 4).Append('('); for (var i = 0; i < m.Count; i++) { if (i > 0) b.Append(sep); b.Append('(').Append(m[i]).Append(')'); } return b.Append(')').ToString(); }
        if (quant is "all" or "100%") return JoinParen(matched, " and ");
        if (quant is "any" or "1") return JoinParen(matched, " or ");
        if (quant is "0" or "none") return string.Concat("not(", JoinParen(matched, " or "), ")");
        if (quant.EndsWith('%') && int.TryParse(quant[..^1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var pct))
        {
            if (pct == 0) return "true";
            var needed = Math.Max(1, (int)Math.Ceiling(matched.Count * pct / 100.0));
            return needed == 1 ? JoinParen(matched, " or ") : $"(({string.Join(" + ", matched.Select(m => $"toint({m})"))}) >= {needed})";
        }
        if (int.TryParse(quant, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n > 1)
        {
            if (n > matched.Count)
            {
                var omittedHex = hexSkipped.Where(h => patterns.Any(pat => pat == "*" || SigmaConditionCompiler.WildcardMatch(pat, h))).ToList();
                var suffix = omittedHex.Count > 0 ? $" (omitted binary-only hex strings: {string.Join(", ", omittedHex)})" : "";
                throw new InvalidOperationException($"YARA rule '{ruleName}' quantifier '{quant} of ({string.Join(", ", patterns)})' requires {n} matches, but only {matched.Count} telemetry-translatable string(s) are available{suffix}.");
            }
            return $"(({string.Join(" + ", matched.Select(m => $"toint({m})"))}) >= {n})";
        }
        throw new InvalidOperationException($"Unsupported YARA quantifier '{quant}'.");
    }

    // Single-pass 4x-unrolled LUT-accelerated hex ASCII run extractor (handles arbitrary whitespace directly)
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string? TryExtractAsciiFromHex(ReadOnlySpan<char> span)
    {
        var len = span.Length;
        var maxBytes = len / 2 + 1;
        char[]? rented = maxBytes > 256 ? ArrayPool<char>.Shared.Rent(maxBytes) : null;
        Span<char> decoded = rented is not null ? rented : stackalloc char[256];
        try
        {
            ref char src = ref MemoryMarshal.GetReference(span);
            ref sbyte lut = ref MemoryMarshal.GetReference(HexLut);
            ref char dst = ref MemoryMarshal.GetReference(decoded);
            int bestStart = 0, bestCount = 0, curStart = 0, curCount = 0, w = 0, i = 0;
            while (i < len)
            {
                // 4-byte unrolled fast path for canonical "XX XX XX XX " hex runs
                while (i + 11 < len &&
                       Unsafe.Add(ref src, i + 2) == ' ' && Unsafe.Add(ref src, i + 5) == ' ' &&
                       Unsafe.Add(ref src, i + 8) == ' ' && Unsafe.Add(ref src, i + 11) == ' ')
                {
                    uint a0 = Unsafe.Add(ref src, i), a1 = Unsafe.Add(ref src, i + 1);
                    uint b0 = Unsafe.Add(ref src, i + 3), b1 = Unsafe.Add(ref src, i + 4);
                    uint c0 = Unsafe.Add(ref src, i + 6), c1 = Unsafe.Add(ref src, i + 7);
                    uint d0 = Unsafe.Add(ref src, i + 9), d1 = Unsafe.Add(ref src, i + 10);
                    if ((a0 | a1 | b0 | b1 | c0 | c1 | d0 | d1) >= 128u) break;
                    int h0 = Unsafe.Add(ref lut, a0), l0 = Unsafe.Add(ref lut, a1);
                    int h1 = Unsafe.Add(ref lut, b0), l1 = Unsafe.Add(ref lut, b1);
                    int h2 = Unsafe.Add(ref lut, c0), l2 = Unsafe.Add(ref lut, c1);
                    int h3 = Unsafe.Add(ref lut, d0), l3 = Unsafe.Add(ref lut, d1);
                    if ((h0 | l0 | h1 | l1 | h2 | l2 | h3 | l3) < 0) break;
                    int v0 = (h0 << 4) | l0, v1 = (h1 << 4) | l1, v2 = (h2 << 4) | l2, v3 = (h3 << 4) | l3;
                    if ((uint)(v0 - 0x20) <= 0x5Eu && (uint)(v1 - 0x20) <= 0x5Eu && (uint)(v2 - 0x20) <= 0x5Eu && (uint)(v3 - 0x20) <= 0x5Eu)
                    {
                        if (curCount == 0) curStart = w;
                        Unsafe.Add(ref dst, w) = (char)v0; Unsafe.Add(ref dst, w + 1) = (char)v1;
                        Unsafe.Add(ref dst, w + 2) = (char)v2; Unsafe.Add(ref dst, w + 3) = (char)v3;
                        w += 4; curCount += 4; i += 12; continue;
                    }
                    break;
                }
                if (i >= len) break;
                var ch0 = Unsafe.Add(ref src, i);
                if (ch0 <= ' ') { i++; continue; }
                var tokEnd = i;
                while (tokEnd < len && Unsafe.Add(ref src, tokEnd) > ' ') tokEnd++;
                var tokLen = tokEnd - i;
                if (tokLen >= 2 && (tokLen & 1) == 0 && IsAllHex(span.Slice(i, tokLen)))
                {
                    for (var p = i; p < tokEnd; p += 2)
                    {
                        var b = ((int)Unsafe.Add(ref lut, Unsafe.Add(ref src, p)) << 4) | (byte)Unsafe.Add(ref lut, Unsafe.Add(ref src, p + 1));
                        if ((uint)(b - 0x20) <= 0x5Eu)
                        {
                            if (curCount == 0) curStart = w;
                            Unsafe.Add(ref dst, w++) = (char)b;
                            curCount++;
                        }
                        else
                        {
                            if (curCount > bestCount) { bestStart = curStart; bestCount = curCount; }
                            curCount = 0;
                        }
                    }
                    i = tokEnd;
                    continue;
                }
                if (curCount > bestCount) { bestStart = curStart; bestCount = curCount; }
                curCount = 0;
                i = tokEnd;
            }
            if (curCount > bestCount) { bestStart = curStart; bestCount = curCount; }
            return bestCount < 5 ? null : new string(decoded.Slice(bestStart, bestCount));
        }
        finally { if (rented is not null) ArrayPool<char>.Shared.Return(rented); }
    }

    private static string? TryExtractWideAsciiFromHex(ReadOnlySpan<char> span)
    {
        var bytes = new List<int>(Math.Min(span.Length / 2 + 1, 256));
        var lut = HexLut;
        for (var i = 0; i < span.Length;)
        {
            if (span[i] <= ' ') { i++; continue; }
            var tokEnd = i;
            while (tokEnd < span.Length && span[tokEnd] > ' ') tokEnd++;
            var tokLen = tokEnd - i;
            if (tokLen >= 2 && (tokLen & 1) == 0 && IsAllHex(span.Slice(i, tokLen)))
            {
                for (var p = i; p < tokEnd; p += 2)
                    bytes.Add(((int)lut[span[p]] << 4) | (byte)lut[span[p + 1]]);
            }
            else
            {
                bytes.Add(-1);
            }
            i = tokEnd;
        }
        var best = "";
        var cur = new StringBuilder(32);
        for (var phase = 0; phase < 2; phase++)
        {
            cur.Clear();
            for (var i = phase; i + 1 < bytes.Count; i += 2)
            {
                int b0 = bytes[i], b1 = bytes[i + 1];
                if (b0 is >= 0x20 and <= 0x7E && b1 == 0x00) cur.Append((char)b0);
                else { if (cur.Length > best.Length) best = cur.ToString(); cur.Clear(); }
            }
            if (cur.Length > best.Length) best = cur.ToString();
        }
        return best.Length >= 5 ? best : null;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsAllHex(ReadOnlySpan<char> s) { var l = HexLut; foreach (var c in s) if (c >= 128 || l[c] < 0) return false; return true; }

    public static bool IsExplicitHashMetaKey(string key)
    {
        var s = key.AsSpan().Trim();
        if (ExplicitHashMetaKeys.Contains(s.Length == key.Length ? key : s.ToString())) return true;
        // Numbered variants: hash1, hash_2, sha2561, sha256_1. Strip one digit at a time because md5, sha1 and sha256 end in digits.
        for (var end = s.Length; end > 1 && char.IsAsciiDigit(s[end - 1]);)
        {
            end--;
            var pfx = s[end - 1] == '_' ? s[..(end - 1)] : s[..end];
            if (ExplicitHashMetaKeys.Contains(pfx.ToString())) return true;
        }
        return false;
    }

    private sealed record ExtractedHashes(List<string> Sha256, List<string> Sha1, List<string> Md5, List<string> Sha512);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static ExtractedHashes ExtractHashes(YaraRule rule, List<string> warnings)
    {
        var sha256 = new List<string>(); var sha1 = new List<string>(); var md5 = new List<string>(); var sha512 = new List<string>();
        foreach (var (k, raw) in rule.RepeatedMeta.Concat(rule.Meta))
        {
            if (!IsExplicitHashMetaKey(k)) continue;
            var v = raw.AsSpan().Trim();
            if (v.Length == 128 && IsAllHex(v)) { var h = v.ToString().ToLowerInvariant(); if (!sha512.Contains(h)) sha512.Add(h); }
            else if (v.Length == 64 && IsAllHex(v)) { var h = v.ToString().ToLowerInvariant(); if (!sha256.Contains(h)) sha256.Add(h); }
            else if (v.Length == 40 && IsAllHex(v)) { var h = v.ToString().ToLowerInvariant(); if (!sha1.Contains(h)) sha1.Add(h); }
            else if (v.Length == 32 && IsAllHex(v)) { var h = v.ToString().ToLowerInvariant(); if (!md5.Contains(h)) md5.Add(h); }
            else if (!v.IsEmpty) warnings.Add($"YARA meta '{k}' has invalid hash value '{raw.Trim()}' (expected 32, 40, 64, or 128 hex characters); skipped.");
        }
        return new(sha256, sha1, md5, sha512);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static List<ThreatIntelIndicator> ExtractStixIndicators(YaraRule rule, ExtractedHashes hashes)
    {
        var total = hashes.Sha512.Count + hashes.Sha256.Count + hashes.Sha1.Count + hashes.Md5.Count;
        var list = new List<ThreatIntelIndicator>(total);
        if (total == 0) return list;
        var labels = new List<string>(rule.Tags.Count + 2);
        foreach (var t in rule.Tags) if (!labels.Contains(t, StringComparer.OrdinalIgnoreCase)) labels.Add(t);
        if (!labels.Contains("yara", StringComparer.OrdinalIgnoreCase)) labels.Add("yara");
        if (!labels.Contains(rule.Name, StringComparer.OrdinalIgnoreCase)) labels.Add(rule.Name);
        var desc = rule.Meta.GetValueOrDefault("description") ?? $"Extracted from YARA rule {rule.Name}";
        var now = DateTimeOffset.UtcNow; var until = now.AddDays(90);
        static void Emit(List<ThreatIntelIndicator> dst, List<string> items, string kind, string algo, string lbl, int conf, string rName, string desc, List<string> labels, DateTimeOffset now, DateTimeOffset until)
        {
            foreach (var h in items) dst.Add(new(now, until) { IndicatorKind = kind, RawValue = h, Pattern = $"[file:hashes.'{algo}' = '{h}']", Name = $"{rName} ({lbl})", Description = desc, Confidence = conf, Labels = [.. labels], Source = "Drover-YARA" });
        }
        if (hashes.Sha512.Count > 0) Emit(list, hashes.Sha512, "sha512", "SHA-512", "SHA512", 85, rule.Name, desc, labels, now, until);
        if (hashes.Sha256.Count > 0) Emit(list, hashes.Sha256, "sha256", "SHA-256", "SHA256", 85, rule.Name, desc, labels, now, until);
        if (hashes.Sha1.Count > 0) Emit(list, hashes.Sha1, "sha1", "SHA-1", "SHA1", 80, rule.Name, desc, labels, now, until);
        if (hashes.Md5.Count > 0) Emit(list, hashes.Md5, "md5", "MD5", "MD5", 75, rule.Name, desc, labels, now, until);
        return list;
    }

    private static readonly Dictionary<string, string> NormalizedTactics =
        ContentValidator.ValidTactics.ToDictionary(t => t.ToLowerInvariant(), t => t, StringComparer.OrdinalIgnoreCase);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static (List<string> Tactics, List<string> Techniques, List<string> SubTechniques) ExtractMitre(YaraRule rule, List<string> warnings)
    {
        var tactics = new List<string>(2); var techs = new List<string>(2); var subs = new List<string>(2);
        static void ScanTechs(ReadOnlySpan<char> s, List<string> dstTechs, List<string> dstSubs)
        {
            for (var i = 0; i + 4 < s.Length; i++)
            {
                if (s[i] is not ('T' or 't')) continue;
                if (i > 0 && char.IsLetterOrDigit(s[i - 1])) continue;
                if (!(char.IsAsciiDigit(s[i + 1]) && char.IsAsciiDigit(s[i + 2]) && char.IsAsciiDigit(s[i + 3]) && char.IsAsciiDigit(s[i + 4]))) continue;
                if (i + 5 < s.Length && char.IsAsciiDigit(s[i + 5])) continue;
                var parent = $"T{s.Slice(i + 1, 4)}";
                if (!dstTechs.Contains(parent, StringComparer.OrdinalIgnoreCase)) dstTechs.Add(parent);
                if (i + 8 < s.Length && s[i + 5] == '.' && char.IsAsciiDigit(s[i + 6]) && char.IsAsciiDigit(s[i + 7]) && char.IsAsciiDigit(s[i + 8]) &&
                    (i + 9 == s.Length || !char.IsAsciiDigit(s[i + 9])))
                {
                    var sub = $"{parent}.{s.Slice(i + 6, 3)}";
                    if (!dstSubs.Contains(sub, StringComparer.OrdinalIgnoreCase)) dstSubs.Add(sub);
                    i += 8;
                }
                else i += 4;
            }
        }
        foreach (var (k, v) in rule.Meta)
        {
            if (k.Contains("mitre", StringComparison.OrdinalIgnoreCase) || k.Contains("technique", StringComparison.OrdinalIgnoreCase) || k.Contains("attack", StringComparison.OrdinalIgnoreCase))
                ScanTechs(v, techs, subs);
            if (k.Contains("tactic", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var raw in v.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var compact = raw.Replace("_", "").Replace("-", "").Replace(" ", "");
                    if (NormalizedTactics.TryGetValue(compact, out var canonical))
                    {
                        if (!tactics.Contains(canonical, StringComparer.OrdinalIgnoreCase)) tactics.Add(canonical);
                    }
                    else
                    {
                        warnings.Add($"YARA meta '{k}' contains unrecognised MITRE tactic '{raw}'; skipped.");
                    }
                }
            }
        }
        foreach (var tag in rule.Tags) ScanTechs(tag, techs, subs);
        if (tactics.Count == 0) tactics.Add("Execution");
        return (tactics, techs, subs);
    }
}
