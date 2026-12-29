using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Validation;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Drover.Core.Converters.Sigma;

public sealed class SigmaConversionOptions
{
    public string Profile { get; set; } = "SentinelNative";
    public string? CustomMappingYaml { get; set; }
    public bool Enabled { get; set; } = true;
    public string QueryFrequency { get; set; } = "PT1H";
    public string QueryPeriod { get; set; } = "PT1H";
    public string? NamePrefix { get; set; }
    /// <summary>Called with the title of each part of a file that has no 'detection', and so gives no rule.</summary>
    internal Action<string>? OnSkipped { get; set; }
}

public sealed class SigmaToSentinelConverter
{
    [Flags]
    private enum Mod : uint
    {
        None = 0, Contains = 1u << 0, StartsWith = 1u << 1, EndsWith = 1u << 2, All = 1u << 3,
        Re = 1u << 4, Cidr = 1u << 5, Windash = 1u << 6, Base64 = 1u << 7, Base64Offset = 1u << 8,
        Exists = 1u << 9, Cased = 1u << 10, Gt = 1u << 11, Gte = 1u << 12, Lt = 1u << 13, Lte = 1u << 14,
        ReI = 1u << 15, ReM = 1u << 16, ReS = 1u << 17,
        Wide = 1u << 18, Utf16Le = 1u << 19, Utf16Be = 1u << 20, Utf16 = 1u << 21,
        FieldRef = 1u << 22,
        ReFlags = ReI | ReM | ReS,
        Utf16Mods = Wide | Utf16Le | Utf16Be | Utf16,
        Special = Contains | StartsWith | EndsWith | Re | Cidr | Gt | Gte | Lt | Lte | FieldRef
    }

    private static readonly Dictionary<string, string> NormalizedTactics =
        // ATT&CK v19 split Defense Evasion in two, and Sentinel only knows it as one
        ContentValidator.ValidTactics.Select(t => (Key: t.ToLowerInvariant(), Value: t)).Append((Key: "stealth", Value: "DefenseEvasion")).Append((Key: "defenseimpairment", Value: "DefenseEvasion"))
            .ToDictionary(t => t.Key, t => t.Value, StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>> NormalizedTacticsSpan = NormalizedTactics.GetAlternateLookup<ReadOnlySpan<char>>();
    private static readonly char[] WindashSwitches = ['-', '/', '\u2013', '\u2014', '\u2015'];

    public List<AnalyticRuleDefinition> ConvertFile(string filePath, SigmaConversionOptions? options = null) =>
        ConvertYaml(File.ReadAllText(filePath), options, filePath);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public List<AnalyticRuleDefinition> ConvertYaml(string yamlContent, SigmaConversionOptions? options = null, string? sourcePath = null)
    {
        options ??= new SigmaConversionOptions();
        SigmaMappingProfile profile;
        if (string.IsNullOrWhiteSpace(options.CustomMappingYaml)) profile = SigmaMappingProfile.GetShared(options.Profile);
        else { profile = SigmaMappingProfile.Create(options.Profile); profile.ApplyOverrides(options.CustomMappingYaml); }

        try
        {
            if (!yamlContent.AsSpan().TrimStart().StartsWith("---"))
            {
                if (TryConvertSimpleSigma(yamlContent, profile, options, sourcePath, out var directRule)) return [directRule];
                if (!yamlContent.Contains("\n---", StringComparison.Ordinal))
                {
                    var fast = DroverInternal.ParseYamlMap(yamlContent);
                    if (fast.ContainsKey("correlation") && !fast.ContainsKey("detection"))
                        throw CreateCorrelationUnsupportedException(GetStr(fast, "title") ?? sourcePath ?? "unnamed");
                    if (fast.ContainsKey("detection")) return [ConvertDocument(fast, profile, options, sourcePath)];
                    options.OnSkipped?.Invoke(GetStr(fast, "title") ?? "");
                    return [];
                }
            }

            var results = new List<AnalyticRuleDefinition>();
            using var reader = new StringReader(yamlContent);
            var parser = new Parser(reader);
            parser.Consume<StreamStart>();
            while (parser.Accept<DocumentStart>(out _))
            {
                var raw = DroverInternal.YamlRaw.Deserialize<object>(parser);
                if (DroverInternal.NormalizeYamlObject(raw) is not Dictionary<string, object?> norm) { if (raw is not null) options.OnSkipped?.Invoke(""); continue; }
                if (norm.ContainsKey("correlation") && !norm.ContainsKey("detection"))
                    throw CreateCorrelationUnsupportedException(GetStr(norm, "title") ?? sourcePath ?? "unnamed");
                if (!norm.ContainsKey("detection")) { options.OnSkipped?.Invoke(GetStr(norm, "title") ?? ""); continue; }
                results.Add(ConvertDocument(norm, profile, options, sourcePath));
            }
            return results;
        }
        catch (YamlException ex)
        {
            var loc = string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'";
            throw new InvalidDataException($"Failed to parse Sigma YAML{loc}: {ex.Message}", ex);
        }
    }

    private static InvalidOperationException CreateCorrelationUnsupportedException(string title) =>
        new($"Sigma 2.0 correlation rule '{title}' cannot be compiled into a single KQL analytic rule (multi-rule correlation blocks are not supported). Convert the referenced base rules separately or author a native KQL rule.");

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool UnquoteSimpleSpan(ReadOnlySpan<char> s, out ReadOnlySpan<char> val)
    {
        val = default;
        if (s.IsEmpty || s[0] is '|' or '>' or '[' or '{' or '&' or '*' or '!') return false;
        if (s[0] == '\'') { if (s.Length < 2 || s[^1] != '\'' || s[1..^1].Contains('\'')) return false; val = s[1..^1]; return true; }
        if (s[0] == '"') { if (s.Length < 2 || s[^1] != '"' || s[1..^1].Contains('\\') || s[1..^1].Contains('"')) return false; val = s[1..^1]; return true; }
        if (s.Contains('#')) return false;
        if ((s.Length == 4 && s.Equals("null", StringComparison.OrdinalIgnoreCase)) || (s.Length == 1 && s[0] == '~')) return false;
        val = s; return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static bool UnquoteSimple(ReadOnlySpan<char> s, out string val)
    {
        if (!UnquoteSimpleSpan(s, out var sp)) { val = ""; return false; }
        val = sp.ToString(); return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static (int Indent, int Start, int Len, int NextPos) NextNonEmpty(ReadOnlySpan<char> src, int pos)
    {
        while (pos < src.Length)
        {
            var nl = src[pos..].IndexOf('\n');
            var end = nl < 0 ? src.Length : pos + nl;
            var next = nl < 0 ? src.Length : end + 1;
            if (end > pos && src[end - 1] == '\r') end--;
            var p = pos; while (p < end && src[p] == ' ') p++;
            if (p < end && src[p] == '\t') return (-2, 0, 0, next);
            if (p >= end || src[p] == '#') { pos = next; continue; }
            return (p - pos, p, end - p, next);
        }
        return (-1, 0, 0, pos);
    }

    // Zero-intermediate-Dictionary fast-path for standard single-document Sigma rules (falls back on flow/anchors/block-scalars/list-of-maps/reordered logsource)
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool TryConvertSimpleSigma(string yaml, SigmaMappingProfile profile, SigmaConversionOptions options, string? sourcePath, out AnalyticRuleDefinition rule)
    {
        rule = null!;
        var span = yaml.AsSpan();
        string? title = null, id = null, desc = null, level = null, author = null, status = null, firstRef = null, conditionRaw = null, timeframeRaw = null;
        string? lsCat = null, lsProd = null, lsSvc = null;
        List<string>? tactics = null, techs = null, subs = null, warnings = null;
        SigmaLogSourceMapping? mapping = null;
        Dictionary<string, string>? selKql = null;
        List<string>? scratchVals = null; StringBuilder? scratchSb = null;

        for (var pos = 0; pos < span.Length;)
        {
            var (ind, s0, l0, next) = NextNonEmpty(span, pos);
            if (ind == -1) break;
            if (ind != 0) return false;
            var ln = span.Slice(s0, l0);
            if (ln.StartsWith("---")) return false;
            pos = next;
            var colon = ln.IndexOf(':');
            if (colon <= 0 || (colon + 1 < ln.Length && ln[colon + 1] != ' ')) return false;
            var key = ln[..colon].Trim(); var rest = ln[(colon + 1)..].Trim();

            switch (key[0] | 0x20)
            {
                case 'c' when key.Equals("correlation", StringComparison.OrdinalIgnoreCase):
                    return false;
                case 'l' when key.Equals("logsource", StringComparison.OrdinalIgnoreCase):
                    if (!rest.IsEmpty) return false;
                    ReadOnlySpan<char> catSp = default, prodSp = default, svcSp = default;
                    while (pos < span.Length)
                    {
                        var (i2, s2, len2, n2) = NextNonEmpty(span, pos);
                        if (i2 == -2) return false; if (i2 <= 0) break;
                        var l2 = span.Slice(s2, len2); pos = n2;
                        var c2 = l2.IndexOf(':'); if (c2 <= 0) return false;
                        var k2 = l2[..c2].Trim(); if (!UnquoteSimpleSpan(l2[(c2 + 1)..].Trim(), out var v2)) return false;
                        if (k2.Equals("category", StringComparison.OrdinalIgnoreCase)) catSp = v2;
                        else if (k2.Equals("product", StringComparison.OrdinalIgnoreCase)) prodSp = v2;
                        else if (k2.Equals("service", StringComparison.OrdinalIgnoreCase)) svcSp = v2;
                    }
                    mapping = profile.ResolveSpan(catSp, prodSp, svcSp);
                    if (profile.IsFallback(mapping)) { lsCat = catSp.IsEmpty ? null : catSp.ToString(); lsProd = prodSp.IsEmpty ? null : prodSp.ToString(); lsSvc = svcSp.IsEmpty ? null : svcSp.ToString(); }
                    continue;
                case 'd' when key.Equals("detection", StringComparison.OrdinalIgnoreCase):
                    if (!rest.IsEmpty || mapping is null) return false;
                    selKql = new(4, ThreatIntelParser.FastAsciiIgnoreCaseComparer.Instance); scratchVals ??= new(4); scratchSb ??= new(128);
                    var detIndent = -1;
                    while (pos < span.Length)
                    {
                        var (i2, s2, len2, n2) = NextNonEmpty(span, pos);
                        if (i2 == -2) return false; if (i2 <= 0) break;
                        if (detIndent < 0) detIndent = i2; else if (i2 != detIndent) return false;
                        var l2 = span.Slice(s2, len2); pos = n2;
                        var c2 = l2.IndexOf(':'); if (c2 <= 0) return false;
                        var selKey = l2[..c2].Trim(); var selRest = l2[(c2 + 1)..].Trim();
                        if (selKey.IsEmpty || selKey[0] is '\'' or '"') return false;
                        if (selKey.Equals("condition", StringComparison.OrdinalIgnoreCase)) { if (!UnquoteSimple(selRest, out conditionRaw)) return false; continue; }
                        if (selKey.Equals("timeframe", StringComparison.OrdinalIgnoreCase)) { if (!UnquoteSimple(selRest, out timeframeRaw)) return false; continue; }
                        if (!selRest.IsEmpty) return false;

                        string? firstPred = null; var predCount = 0; scratchSb.Clear(); var fldIndent = -1;
                        while (pos < span.Length)
                        {
                            var (i3, s3, len3, n3) = NextNonEmpty(span, pos);
                            if (i3 == -2) return false; if (i3 <= detIndent) break;
                            var l3 = span.Slice(s3, len3); if (l3.StartsWith("- ")) return false;
                            if (fldIndent < 0) fldIndent = i3; else if (i3 != fldIndent) return false;
                            pos = n3;
                            var c3 = l3.IndexOf(':'); if (c3 <= 0) return false;
                            var fkSpan = l3[..c3].Trim(); var fr = l3[(c3 + 1)..].Trim();
                            if (fkSpan.IsEmpty || fkSpan[0] is '\'' or '"') return false;
                            scratchVals.Clear();
                            if (!fr.IsEmpty) { if (!UnquoteSimple(fr, out var fv)) return false; scratchVals.Add(fv); }
                            else
                            {
                                while (pos < span.Length)
                                {
                                    var (i4, s4, len4, n4) = NextNonEmpty(span, pos);
                                    if (i4 == -2) return false;
                                    var l4 = span.Slice(s4, len4);
                                    if (i4 < fldIndent || (i4 == fldIndent && !l4.StartsWith("- "))) break;
                                    if (!l4.StartsWith("- ")) return false;
                                    pos = n4; if (!UnquoteSimple(l4[2..].Trim(), out var iv)) return false;
                                    scratchVals.Add(iv);
                                }
                                if (scratchVals.Count == 0) return false;
                            }
                            var compiledClause = CompileKeyedStringList(fkSpan, scratchVals, mapping, profile, ref warnings);
                            if (predCount == 0) firstPred = compiledClause;
                            else { if (predCount == 1) scratchSb.Append('(').Append(firstPred); scratchSb.Append(" and ").Append(compiledClause); }
                            predCount++;
                        }
                        if (predCount == 0) return false;
                        selKql[selKey.ToString()] = predCount == 1 ? firstPred! : scratchSb.Append(')').ToString();
                    }
                    continue;
                case 't' when key.Equals("tags", StringComparison.OrdinalIgnoreCase):
                    if (!rest.IsEmpty) return false;
                    tactics = new(2); techs = new(2); subs = new(2);
                    while (pos < span.Length)
                    {
                        var (i2, s2, len2, n2) = NextNonEmpty(span, pos);
                        if (i2 == -2) return false;
                        var l2 = span.Slice(s2, len2);
                        if ((i2 <= 0 && !l2.StartsWith("- ")) || !l2.StartsWith("- ")) break;
                        pos = n2;
                        if (l2.Length > 2 && l2[2] is not ('\'' or '"')) { var ts = l2[2..].Trim(); if (ts.Contains('#') || ts.IsEmpty) return false; AddMitreTag(ts, tactics, techs, subs); }
                        else { if (!UnquoteSimple(l2[2..].Trim(), out var tag)) return false; AddMitreTag(tag.AsSpan().Trim(), tactics, techs, subs); }
                    }
                    continue;
                case 'r' when key.Equals("references", StringComparison.OrdinalIgnoreCase):
                    if (!rest.IsEmpty) { if (!UnquoteSimple(rest, out firstRef)) return false; }
                    else
                    {
                        while (pos < span.Length)
                        {
                            var (i2, s2, len2, n2) = NextNonEmpty(span, pos);
                            if (i2 == -2) return false;
                            var l2 = span.Slice(s2, len2);
                            if ((i2 <= 0 && !l2.StartsWith("- ")) || !l2.StartsWith("- ")) break;
                            pos = n2; if (!UnquoteSimple(l2[2..].Trim(), out var rv)) return false;
                            firstRef ??= rv;
                        }
                    }
                    continue;
            }
            if (rest.IsEmpty) { while (pos < span.Length) { var (i2, _, _, n2) = NextNonEmpty(span, pos); if (i2 == -2) return false; if (i2 <= 0) break; pos = n2; } continue; }
            if (!UnquoteSimple(rest, out var val)) return false;
            switch (key[0] | 0x20)
            {
                case 't' when key.Equals("title", StringComparison.OrdinalIgnoreCase): title = val; break;
                case 'i' when key.Equals("id", StringComparison.OrdinalIgnoreCase): id = val; break;
                case 'd' when key.Equals("description", StringComparison.OrdinalIgnoreCase): desc = val; break;
                case 'l' when key.Equals("level", StringComparison.OrdinalIgnoreCase): level = val; break;
                case 'a' when key.Equals("author", StringComparison.OrdinalIgnoreCase): author = val; break;
                case 's' when key.Equals("status", StringComparison.OrdinalIgnoreCase): status = val; break;
            }
        }
        if (selKql is null || mapping is null) return false;
        rule = BuildFinalRule(title ?? Path.GetFileNameWithoutExtension(sourcePath ?? "Sigma Rule"), id ?? "", desc ?? "", level ?? "medium", author, status, firstRef, conditionRaw ?? "", timeframeRaw, selKql, mapping, profile, options, sourcePath, tactics ?? [], techs ?? [], subs ?? [], lsCat, lsProd, lsSvc, warnings);
        return true;
    }

    private static AnalyticRuleDefinition ConvertDocument(Dictionary<string, object?> doc, SigmaMappingProfile profile, SigmaConversionOptions options, string? sourcePath)
    {
        var title = GetStr(doc, "title") ?? Path.GetFileNameWithoutExtension(sourcePath ?? "Sigma Rule");
        var ls = GetDict(doc, "logsource");
        var lsCat = GetStr(ls, "category"); var lsProd = GetStr(ls, "product"); var lsSvc = GetStr(ls, "service");
        var mapping = profile.Resolve(lsCat, lsProd, lsSvc);
        var detection = GetDict(doc, "detection") ?? throw new InvalidOperationException($"Sigma rule '{title}' has no detection block.");
        var selKql = new Dictionary<string, string>(detection.Count, StringComparer.OrdinalIgnoreCase);
        List<string>? warnings = null;
        foreach (var (k, v) in detection)
            if (!k.Equals("condition", StringComparison.OrdinalIgnoreCase) && !k.Equals("timeframe", StringComparison.OrdinalIgnoreCase))
                selKql[k] = CompileSelectionBlock(v, mapping, profile, ref warnings);

        string? firstRef = doc.TryGetValue("references", out var r) ? (r is List<object?> rl && rl.Count > 0 ? rl[0]?.ToString() : r as string) : null;
        var (tactics, techs, subs) = ParseMitreTags(doc);
        return BuildFinalRule(title, GetStr(doc, "id") ?? "", GetStr(doc, "description") ?? "", GetStr(doc, "level") ?? "medium", GetStr(doc, "author"), GetStr(doc, "status"), firstRef, GetConditionString(detection), GetStr(detection, "timeframe"), selKql, mapping, profile, options, sourcePath, tactics, techs, subs, lsCat, lsProd, lsSvc, warnings);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static AnalyticRuleDefinition BuildFinalRule(
        string title, string id, string description, string level, string? author, string? status, string? firstRef,
        string conditionRaw, string? timeframeRaw, Dictionary<string, string> selKql, SigmaLogSourceMapping mapping,
        SigmaMappingProfile profile, SigmaConversionOptions options, string? sourcePath,
        List<string> tactics, List<string> techs, List<string> subs,
        string? lsCat, string? lsProd, string? lsSvc, List<string>? warnings)
    {
        if (profile.IsFallback(mapping))
        {
            var lsParts = new List<string>(3);
            if (!string.IsNullOrWhiteSpace(lsProd)) lsParts.Add($"product='{lsProd}'");
            if (!string.IsNullOrWhiteSpace(lsCat)) lsParts.Add($"category='{lsCat}'");
            if (!string.IsNullOrWhiteSpace(lsSvc)) lsParts.Add($"service='{lsSvc}'");
            var lsDesc = lsParts.Count == 0 ? "unspecified" : string.Join(", ", lsParts);
            (warnings ??= []).Add($"Sigma logsource ({lsDesc}) did not match a built-in mapping in profile '{profile.Name}'; defaulted to table '{mapping.Table}'. Supply --mapping <file> for custom table/field mappings.");
        }
        var compiled = SigmaConditionCompiler.Compile(conditionRaw, selKql);
        var kql = new StringBuilder(256).Append("// Converted from Sigma rule: ").AppendLine(StripLineBreaks(title));
        if (!string.IsNullOrWhiteSpace(id)) kql.Append("// Sigma ID: ").Append(StripLineBreaks(id)).Append(" | Profile: ").AppendLine(profile.Name);
        kql.AppendLine(mapping.Table);
        if (!string.IsNullOrWhiteSpace(mapping.FilterPredicate)) kql.Append("| where ").AppendLine(mapping.FilterPredicate);
        kql.Append("| where ").Append(compiled.WhereExpression);

        if (compiled.Aggregation is { } agg)
        {
            var groupCol = string.IsNullOrWhiteSpace(agg.GroupByField) ? null : SanitizeKqlIdentifier(profile.MapField(mapping, agg.GroupByField));
            var targetCol = string.IsNullOrWhiteSpace(agg.TargetField) ? null : SanitizeKqlIdentifier(profile.MapField(mapping, agg.TargetField));
            var aggCall = agg.Function switch { "count" when targetCol is not null => $"dcount({targetCol})", "min" or "max" or "avg" or "sum" when targetCol is not null => $"{agg.Function}({targetCol})", _ => "count()" };
            kql.AppendLine().Append("| summarize AggValue = ").Append(aggCall);
            if (groupCol is not null) kql.Append(" by ").Append(groupCol);
            kql.AppendLine().Append("| where AggValue ").Append(agg.ComparisonOperator).Append(' ').Append(agg.Threshold.ToString(CultureInfo.InvariantCulture));
        }

        var queryPeriod = ContentLoaders.NormalizeDuration(options.QueryPeriod, "PT1H");
        var queryFrequency = ContentLoaders.NormalizeDuration(options.QueryFrequency, "PT1H");
        if (!string.IsNullOrWhiteSpace(timeframeRaw) && MapSigmaTimeframeToIso(timeframeRaw, warnings ??= []) is { } mp)
        {
            queryPeriod = mp;
            if (ContentValidator.TryParseIsoDuration(queryFrequency, out var fTs) && ContentValidator.TryParseIsoDuration(queryPeriod, out var pTs) && fTs > pTs) queryFrequency = queryPeriod;
        }

        var rule = new AnalyticRuleDefinition
        {
            Id = id, DisplayName = string.IsNullOrWhiteSpace(options.NamePrefix) ? title : $"{options.NamePrefix}{title}",
            Description = BuildDescription(description, author, status, firstRef), Kind = "Scheduled",
            Severity = SentinelPayloadBuilder.SeverityOrMedium(level), Enabled = options.Enabled,
            Query = kql.ToString().TrimEnd(), QueryFrequency = queryFrequency, QueryPeriod = queryPeriod,
            Tactics = tactics, Techniques = techs, SubTechniques = subs, SourceFormat = "Sigma", SourcePath = sourcePath
        };
        if (compiled.Aggregation is null && mapping.DefaultEntities.Count > 0)
        {
            var entities = new List<EntityMappingDefinition>(mapping.DefaultEntities.Count);
            foreach (var e in mapping.DefaultEntities)
            {
                var fms = new List<FieldMappingDefinition>(e.FieldMappings.Count);
                foreach (var f in e.FieldMappings) fms.Add(new() { Identifier = f.Identifier, ColumnName = f.ColumnName });
                entities.Add(new() { EntityType = e.EntityType, FieldMappings = fms });
            }
            rule.EntityMappings = entities;
        }
        if (warnings is { Count: > 0 }) rule.Warnings = warnings;
        if (level.Equals("critical", StringComparison.OrdinalIgnoreCase)) { rule.Metadata["sigmaOriginalSeverity"] = "critical"; rule.Warnings.Add("Sigma severity 'critical' mapped to Sentinel 'High' (Sentinel Scheduled rules support Informational/Low/Medium/High)."); }
        if (!string.IsNullOrWhiteSpace(id)) rule.Metadata["sigmaId"] = id;
        if (!string.IsNullOrWhiteSpace(author)) rule.Metadata["author"] = author;
        if (!string.IsNullOrWhiteSpace(status)) rule.Metadata["sigmaStatus"] = status;
        if (!string.IsNullOrWhiteSpace(timeframeRaw)) rule.Metadata["sigmaTimeframe"] = timeframeRaw;
        return rule;
    }

    private static string GetConditionString(Dictionary<string, object?> detection) =>
        !detection.TryGetValue("condition", out var raw) || raw is null ? string.Empty
        : raw is IList<object?> list ? string.Join(" or ", list.Where(x => x is not null).Select(x => $"({x})")) : raw.ToString() ?? string.Empty;

    private static string? MapSigmaTimeframeToIso(string rawTimeframe, List<string> warnings)
    {
        var s = rawTimeframe.AsSpan().Trim();
        if (s.Length < 2) { warnings.Add($"Unrecognised Sigma timeframe '{rawTimeframe}'; falling back to default queryPeriod."); return null; }
        var u = char.ToLowerInvariant(s[^1]);
        if (u is not ('s' or 'm' or 'h' or 'd' or 'w') || !long.TryParse(s[..^1], NumberStyles.None, CultureInfo.InvariantCulture, out var n)) { warnings.Add($"Unrecognised Sigma timeframe '{rawTimeframe}'; falling back to default queryPeriod."); return null; }
        if ((u == 'w' && n > 2) || (u == 'd' && n > 14) || (u == 'h' && n > 336) || (u == 'm' && n > 20160) || (u == 's' && n > 1209600)) { warnings.Add($"Sigma timeframe '{rawTimeframe}' exceeds Sentinel's 14-day maximum; clamped to P14D."); return "P14D"; }
        var ts = u switch { 's' => TimeSpan.FromSeconds(n), 'm' => TimeSpan.FromMinutes(n), 'h' => TimeSpan.FromHours(n), 'w' => TimeSpan.FromDays(n * 7), _ => TimeSpan.FromDays(n) };
        if (ts < TimeSpan.FromMinutes(5)) { warnings.Add($"Sigma timeframe '{rawTimeframe}' is shorter than Sentinel's 5-minute minimum; clamped to PT5M."); return "PT5M"; }
        return u switch { 's' => $"PT{(int)Math.Ceiling(ts.TotalMinutes)}M", 'm' => $"PT{n}M", 'h' => $"PT{n}H", 'w' => $"P{n * 7}D", 'd' => $"P{n}D", _ => ContentLoaders.NormalizeDuration(rawTimeframe, "PT1H") };
    }

    private static string CompileSelectionBlock(object? block, SigmaLogSourceMapping mapping, SigmaMappingProfile profile, ref List<string>? warnings)
    {
        if (block is null) throw EmptySelection();
        if (block is List<object?> list)
        {
            if (list.Count == 0) throw EmptySelection();
            if (list.Count == 1) return list[0] is Dictionary<string, object?> d0 ? CompileFieldDict(d0, mapping, profile, ref warnings) : CompileKeyword(list[0]);
            var sb = new StringBuilder(64).Append('(');
            for (var i = 0; i < list.Count; i++) { if (i > 0) sb.Append(" or "); sb.Append(list[i] is Dictionary<string, object?> d ? CompileFieldDict(d, mapping, profile, ref warnings) : CompileKeyword(list[i])); }
            return sb.Append(')').ToString();
        }
        return block is Dictionary<string, object?> map ? CompileFieldDict(map, mapping, profile, ref warnings) : CompileKeyword(block);
    }

    private static readonly System.Buffers.SearchValues<char> HexDigits = System.Buffers.SearchValues.Create("0123456789abcdefABCDEF");
    private static InvalidOperationException EmptySelection() => new("Sigma selection has no fields or values; an empty selection would match every event.");

    private static string CompileKeyword(object? value)
    {
        var s = FormatScalarInvariant(value);
        if (s.AsSpan().Trim().Trim('*').IsEmpty) throw new InvalidOperationException("Sigma keyword search contains an empty value; an empty keyword would match every event.");
        return ContainsUnescapedWildcard(s) ? CompileAffixMatch("*", Mod.Contains, s, cased: false) : $"* has {QuoteKql(UnescapeWildcards(s))}";
    }

    /// <summary>Compiles contains/startswith/endswith. Wildcards at an open end are redundant; any others need a regex.</summary>
    private static string CompileAffixMatch(string col, Mod mods, string s, bool cased)
    {
        var starts = (mods & Mod.StartsWith) != 0; var ends = !starts && (mods & Mod.EndsWith) != 0;
        if (ContainsUnescapedWildcard(s))
        {
            int from = 0, to = s.Length;
            if (!starts) while (from < to && s[from] == '*') from++;
            if (!ends) while (to > from && s[to - 1] == '*' && !IsEscapedAt(s, to - 1)) to--;
            s = s[from..to];
            if (s.Length == 0) return $"isnotempty({col})";
            if (ContainsUnescapedWildcard(s)) return $"{col} matches regex {QuoteKql(WildcardToRegex(s, cased, anchorStart: starts, anchorEnd: ends))}";
        }
        var op = starts ? "startswith" : ends ? "endswith" : "contains";
        return $"{col} {op}{(cased ? "_cs" : "")} {QuoteKql(UnescapeWildcards(s))}";
    }

    private static string CompileFieldDict(Dictionary<string, object?> dict, SigmaLogSourceMapping mapping, SigmaMappingProfile profile, ref List<string>? warnings)
    {
        if (dict.Count == 0) throw EmptySelection();
        if (dict.Count == 1) foreach (var (k, v) in dict) return CompileKeyedPredicate(k, v, mapping, profile, ref warnings);
        var sb = new StringBuilder(128).Append('('); var first = true;
        foreach (var (k, v) in dict) { if (!first) sb.Append(" and "); first = false; sb.Append(CompileKeyedPredicate(k, v, mapping, profile, ref warnings)); }
        return sb.Append(')').ToString();
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static (string Col, Mod Mods) ParseKeyAndMods(ReadOnlySpan<char> key, SigmaLogSourceMapping mapping, SigmaMappingProfile profile)
    {
        var pipe = key.IndexOf('|'); ReadOnlySpan<char> rawField; Mod mods = Mod.None;
        if (pipe < 0) rawField = key.Trim();
        else
        {
            rawField = key[..pipe].Trim();
            var rest = key[(pipe + 1)..];
            while (!rest.IsEmpty)
            {
                var next = rest.IndexOf('|'); var seg = (next < 0 ? rest : rest[..next]).Trim(); rest = next < 0 ? default : rest[(next + 1)..];
                if (seg.IsEmpty) continue;
                var m = ParseMod(seg);
                if (m == Mod.None) throw new InvalidOperationException($"Unsupported Sigma modifier '|{seg}' on field '{rawField}'. Supported modifiers: all, base64, base64offset, cased, cidr, contains, endswith, exists, fieldref, gt, gte, lt, lte, re (with i/m/s), startswith, utf16/utf16le/utf16be/wide (with base64/base64offset), windash.");
                mods |= m;
            }
            if ((mods & Mod.ReFlags) != 0 && (mods & Mod.Re) == 0)
            {
                var flagName = (mods & Mod.ReI) != 0 ? "i" : (mods & Mod.ReM) != 0 ? "m" : "s";
                throw new InvalidOperationException($"Sigma regex flag modifier '|{flagName}' on field '{rawField}' requires '|re'.");
            }
            if ((mods & Mod.Utf16Mods) != 0 && (mods & (Mod.Base64 | Mod.Base64Offset)) == 0)
            {
                var encName = (mods & Mod.Wide) != 0 ? "wide" : (mods & Mod.Utf16Le) != 0 ? "utf16le" : (mods & Mod.Utf16Be) != 0 ? "utf16be" : "utf16";
                throw new InvalidOperationException($"Sigma encoding modifier '|{encName}' on field '{rawField}' is only supported alongside '|base64' or '|base64offset'.");
            }
            if ((mods & Mod.FieldRef) != 0 && (mods & (Mod.Re | Mod.Cidr | Mod.Base64 | Mod.Base64Offset | Mod.Windash | Mod.Exists)) != 0)
                throw new InvalidOperationException($"Sigma modifier '|fieldref' on field '{rawField}' cannot be combined with '|re', '|cidr', '|base64', '|base64offset', '|windash', or '|exists'.");
        }
        if (rawField.IsEmpty) throw new InvalidOperationException($"Sigma keyword search '{key}' supports only the '|all' modifier.");
        return (SanitizeKqlIdentifier(profile.MapFieldSpan(mapping, rawField)), mods);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string CompileKeyedStringList(ReadOnlySpan<char> key, List<string> values, SigmaLogSourceMapping mapping, SigmaMappingProfile profile, ref List<string>? warnings)
    {
        var (col, mods) = ParseKeyAndMods(key, mapping, profile);
        if (CompileHashes(key, mods, values, mapping, profile, ref warnings) is { } hashes) return hashes;
        if ((mods & Mod.Exists) != 0) return !values[0].Equals("false", StringComparison.OrdinalIgnoreCase) ? $"isnotempty({col})" : $"isempty({col})";
        if ((mods & Mod.FieldRef) != 0) return CompileFieldRefList(col, mods, values, mapping, profile);
        return CompileKeyedStringListCore(col, mods, values, ref warnings);
    }

    private static string CompileFieldRefList(string col, Mod mods, List<string> refFields, SigmaLogSourceMapping mapping, SigmaMappingProfile profile)
    {
        var cased = (mods & Mod.Cased) != 0;
        var requireAll = (mods & Mod.All) != 0;
        var op = (mods & Mod.Gt) != 0 ? " > "
            : (mods & Mod.Gte) != 0 ? " >= "
            : (mods & Mod.Lt) != 0 ? " < "
            : (mods & Mod.Lte) != 0 ? " <= "
            : (mods & Mod.StartsWith) != 0 ? (cased ? " startswith_cs " : " startswith ")
            : (mods & Mod.EndsWith) != 0 ? (cased ? " endswith_cs " : " endswith ")
            : (mods & Mod.Contains) != 0 ? (cased ? " contains_cs " : " contains ")
            : (cased ? " == " : " =~ ");
        var preds = new List<string>(refFields.Count);
        foreach (var rawRef in refFields)
        {
            var trimmed = rawRef.AsSpan().Trim();
            if (trimmed.IsEmpty) throw new InvalidOperationException($"Sigma '|fieldref' on '{col}' received an empty target field name.");
            var targetCol = SanitizeKqlIdentifier(profile.MapFieldSpan(mapping, trimmed));
            var pred = $"{col}{op}{targetCol}";
            if (!preds.Contains(pred, StringComparer.Ordinal)) preds.Add(pred);
        }
        return preds.Count == 1 ? preds[0] : "(" + string.Join(requireAll ? " and " : " or ", preds) + ")";
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string CompileKeyedStringListCore(string col, Mod mods, List<string> values, ref List<string>? warnings)
    {
        var requireAll = (mods & Mod.All) != 0; var cased = (mods & Mod.Cased) != 0;
        var useWindash = (mods & Mod.Windash) != 0; var useB64Off = (mods & Mod.Base64Offset) != 0; var useB64 = !useB64Off && (mods & Mod.Base64) != 0;
        if ((useB64Off || useB64) && (mods & (Mod.StartsWith | Mod.EndsWith)) == 0) mods |= Mod.Contains;

        if (!useWindash && !useB64 && !useB64Off)
        {
            if (values.Count == 1) return CompileSingleValue(col, mods, values[0], cased, ref warnings);
            if (!requireAll && (mods & Mod.Special) == 0)
            {
                bool allPlain = true, allNum = true;
                for (var i = 0; i < values.Count; i++) { if (ContainsUnescapedWildcard(values[i])) { allPlain = false; break; } if (allNum && !IsNumericValue(values[i])) allNum = false; }
                if (allPlain)
                {
                    var sb = new StringBuilder(64).Append(col).Append(allNum ? " in (" : cased ? " in (" : " in~ (");
                    for (var i = 0; i < values.Count; i++) { if (i > 0) sb.Append(", "); if (allNum) sb.Append(values[i]); else AppendQuoteKql(sb, UnescapeWildcards(values[i])); }
                    return sb.Append(')').ToString();
                }
            }
            // Zero-intermediate-list fast-path for string matchers (contains/startswith/endswith)
            if ((mods & (Mod.Re | Mod.Cidr | Mod.Gt | Mod.Gte | Mod.Lt | Mod.Lte)) == 0 && (mods & (Mod.StartsWith | Mod.EndsWith | Mod.Contains)) != 0 && !values.Exists(ContainsUnescapedWildcard))
            {
                var op = (mods & Mod.StartsWith) != 0 ? (cased ? " startswith_cs " : " startswith ")
                    : (mods & Mod.EndsWith) != 0 ? (cased ? " endswith_cs " : " endswith ")
                    : (cased ? " contains_cs " : " contains ");
                var sep = requireAll ? " and " : " or ";
                var sb = new StringBuilder(values.Count * (col.Length + 24) + 8).Append('(');
                var written = 0;
                for (var i = 0; i < values.Count; i++)
                {
                    var dup = false;
                    for (var j = 0; j < i; j++) if (string.Equals(values[j], values[i], StringComparison.Ordinal)) { dup = true; break; }
                    if (dup) continue;
                    if (written++ > 0) sb.Append(sep);
                    sb.Append(col).Append(op);
                    AppendQuoteKql(sb, UnescapeWildcards(values[i]));
                }
                return written == 1 ? sb.ToString(1, sb.Length - 1) : sb.Append(')').ToString();
            }
            return JoinUniqueStrings(col, mods, values, requireAll ? " and " : " or ", cased, ref warnings);
        }
        return CompileExpandedGroups(col, mods, values, requireAll, cased, useWindash, useB64, useB64Off, ref warnings);
    }

    private static string CompileKeyedPredicate(string key, object? val, SigmaLogSourceMapping mapping, SigmaMappingProfile profile, ref List<string>? warnings)
    {
        if (val is List<object?> { Count: 0 }) throw new InvalidOperationException($"Sigma field '{key}' has an empty value list.");
        if (key.AsSpan().Trim().Equals("|all", StringComparison.OrdinalIgnoreCase))
        {
            var words = (val as List<object?> ?? [val]).Select(CompileKeyword).Distinct(StringComparer.Ordinal).ToList();
            return words.Count == 1 ? words[0] : "(" + string.Join(" and ", words) + ")";
        }
        var (col, mods) = ParseKeyAndMods(key, mapping, profile);
        if ((mods & Mod.Exists) != 0) return (val is bool b ? b : !string.Equals(val?.ToString(), "false", StringComparison.OrdinalIgnoreCase)) ? $"isnotempty({col})" : $"isempty({col})";
        if (val is null) return $"isempty({col})";
        var list = val as List<object?>;
        var useWindash = (mods & Mod.Windash) != 0; var useB64Off = (mods & Mod.Base64Offset) != 0; var useB64 = !useB64Off && (mods & Mod.Base64) != 0;
        if (!useWindash && !useB64 && !useB64Off && list is not null && list.Any(x => x is null))
        {
            var cased = (mods & Mod.Cased) != 0; var requireAll = (mods & Mod.All) != 0;
            var preds = new List<string>(list.Count);
            for (var i = 0; i < list.Count; i++) { var p = CompileSingleValue(col, mods, list[i], cased, ref warnings); if (!preds.Contains(p, StringComparer.Ordinal)) preds.Add(p); }
            return preds.Count == 1 ? preds[0] : "(" + string.Join(requireAll ? " and " : " or ", preds) + ")";
        }
        var strList = new List<string>(list?.Count ?? 1);
        if (list is not null) { for (var i = 0; i < list.Count; i++) strList.Add(FormatScalarInvariant(list[i])); } else strList.Add(FormatScalarInvariant(val));
        if (CompileHashes(key, mods, strList, mapping, profile, ref warnings) is { } hashes) return hashes;
        if ((mods & Mod.FieldRef) != 0) return CompileFieldRefList(col, mods, strList, mapping, profile);
        return CompileKeyedStringListCore(col, mods, strList, ref warnings);
    }

    /// <summary>
    /// Sysmon puts all hashes of a file in one field, as in "MD5=...,SHA256=...". Defender has a column for each algorithm with only
    /// the hash in it. Null when the values are not in that form or the table is not one of Defender's.
    /// </summary>
    private static string? CompileHashes(ReadOnlySpan<char> key, Mod mods, List<string> values, SigmaLogSourceMapping mapping, SigmaMappingProfile profile, ref List<string>? warnings)
    {
        var pipe = key.IndexOf('|');
        if (!(pipe < 0 ? key : key[..pipe]).Trim().Equals("Hashes", StringComparison.OrdinalIgnoreCase) || (mods & ~(Mod.Contains | Mod.All)) != 0) return null;
        if (profile.Name != "DefenderXDR" || !mapping.Table.StartsWith("Device", StringComparison.Ordinal)) return null;
        var found = new List<(string Column, string Hash)>(values.Count);
        foreach (var v in values)
        {
            var eq = v.IndexOf('=');
            if (eq <= 0 || eq == v.Length - 1 || v.AsSpan(eq + 1).ContainsAnyExcept(HexDigits)) return null;
            found.Add((v[..eq].Trim().ToUpperInvariant(), v[(eq + 1)..]));
        }
        var known = found.Where(f => f.Column is "MD5" or "SHA1" or "SHA256").ToList();
        foreach (var g in found.Where(f => !known.Contains(f)).GroupBy(f => f.Column))
            (warnings ??= []).Add($"Defender tables have no {g.Key} column, so {g.Count()} value(s) of 'Hashes' cannot be matched.");
        var all = (mods & Mod.All) != 0;
        // Nothing can match when every value, or one that has to, is of a kind Defender does not record
        if (known.Count == 0 || (all && known.Count < found.Count)) return "false";
        var preds = all ? known.Select(f => $"{f.Column} =~ {QuoteKql(f.Hash)}").Distinct(StringComparer.Ordinal).ToList()
            : known.GroupBy(f => f.Column).Select(g => g.Select(f => QuoteKql(f.Hash)).Distinct(StringComparer.OrdinalIgnoreCase).ToList() is { Count: > 1 } many ? $"{g.Key} in~ ({string.Join(", ", many)})" : $"{g.Key} =~ {QuoteKql(g.First().Hash)}").ToList();
        return preds.Count == 1 ? preds[0] : "(" + string.Join(all ? " and " : " or ", preds) + ")";
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static string CompileExpandedGroups(string col, Mod mods, List<string> values, bool requireAll, bool cased, bool useWindash, bool useB64, bool useB64Off, ref List<string>? warnings)
    {
        // Fast path: pure windash without base64/all/special -> emit `col in~ (...)` directly into a single StringBuilder
        if (useWindash && !useB64 && !useB64Off && !requireAll && (mods & Mod.Special) == 0)
        {
            var plain = true;
            for (var i = 0; i < values.Count; i++) if (ContainsUnescapedWildcard(values[i])) { plain = false; break; }
            if (plain)
            {
                var sb = new StringBuilder(values.Count * 48 + col.Length + 12).Append(col).Append(cased ? " in (" : " in~ (");
                var written = 0;
                for (var i = 0; i < values.Count; i++)
                {
                    var v = UnescapeWildcards(values[i]);
                    var s = v.AsSpan();
                    int p0 = -1, n = 0;
                    for (var j = 0; j + 1 < s.Length; j++)
                        if ((s[j] is '-' or '/' or '\u2013' or '\u2014' or '\u2015') && (j == 0 || char.IsWhiteSpace(s[j - 1])) && (char.IsAsciiLetterOrDigit(s[j + 1]) || s[j + 1] == '?'))
                        { if (n == 0) p0 = j; n++; }
                    if (n == 0) { if (written++ > 0) sb.Append(", "); AppendQuoteKql(sb, v); continue; }
                    for (var si = 0; si < WindashSwitches.Length; si++)
                    {
                        if (written++ > 0) sb.Append(", ");
                        var sw = WindashSwitches[si];
                        if (n == 1 && s.IndexOfAny(KqlQuoteSpecials) < 0)
                        {
                            sb.Append('\'').Append(s[..p0]).Append(sw).Append(s[(p0 + 1)..]).Append('\'');
                        }
                        else AppendQuoteKql(sb, ExpandWindash(v)[si]);
                    }
                }
                if (written > 1) return sb.Append(')').ToString();
            }
        }
        var (b64Encoding, b64Bom) = ResolveBase64Encoding(mods);
        var groups = new List<List<string>>(values.Count);
        for (var i = 0; i < values.Count; i++)
        {
            var variants = useWindash ? ExpandWindash(values[i]) : [values[i]];
            if (useB64Off) { var exp = new List<string>(variants.Count * 3); foreach (var v in variants) foreach (var o in EncodeBase64Offsets(v, b64Encoding, b64Bom)) if (!exp.Contains(o, StringComparer.Ordinal)) exp.Add(o); variants = exp; }
            else if (useB64) { var exp = new List<string>(variants.Count); foreach (var v in variants) { var b = Convert.ToBase64String(GetEncodedBytes(v, b64Encoding, b64Bom)); if (!exp.Contains(b, StringComparer.Ordinal)) exp.Add(b); } variants = exp; }
            groups.Add(variants);
        }
        if (!requireAll)
        {
            var flat = new List<string>(groups.Count * 5);
            foreach (var g in groups) flat.AddRange(g);
            if ((mods & Mod.Special) == 0 && flat.Count > 1 && flat.All(v => !ContainsUnescapedWildcard(v)))
            {
                var sb = new StringBuilder(64).Append(col).Append(cased ? " in (" : " in~ (");
                for (var i = 0; i < flat.Count; i++) { if (i > 0) sb.Append(", "); sb.Append(QuoteKql(UnescapeWildcards(flat[i]))); }
                return sb.Append(')').ToString();
            }
            return JoinUniqueStrings(col, mods, flat, " or ", cased, ref warnings);
        }
        if (groups.Count == 1) return JoinUniqueStrings(col, mods, groups[0], " or ", cased, ref warnings);
        var outer = new StringBuilder(128).Append('(');
        for (var i = 0; i < groups.Count; i++) { if (i > 0) outer.Append(" and "); outer.Append(JoinUniqueStrings(col, mods, groups[i], " or ", cased, ref warnings)); }
        return outer.Append(')').ToString();
    }

    private static (Encoding Encoding, bool IncludeBom) ResolveBase64Encoding(Mod mods) =>
        (mods & Mod.Utf16Be) != 0 ? (Encoding.BigEndianUnicode, false)
        : (mods & Mod.Utf16) != 0 ? (Encoding.Unicode, true)
        : (mods & (Mod.Wide | Mod.Utf16Le)) != 0 ? (Encoding.Unicode, false)
        : (Encoding.UTF8, false);

    private static byte[] GetEncodedBytes(string value, Encoding encoding, bool includeBom)
    {
        var bytes = encoding.GetBytes(value);
        if (!includeBom) return bytes;
        var bom = encoding.GetPreamble();
        if (bom.Length == 0) return bytes;
        var combined = new byte[bom.Length + bytes.Length];
        Buffer.BlockCopy(bom, 0, combined, 0, bom.Length);
        Buffer.BlockCopy(bytes, 0, combined, bom.Length, bytes.Length);
        return combined;
    }

    private static string JoinUniqueStrings(string col, Mod mods, List<string> items, string sep, bool cased, ref List<string>? warnings)
    {
        var preds = new List<string>(items.Count);
        for (var i = 0; i < items.Count; i++) { var p = CompileSingleValue(col, mods, items[i], cased, ref warnings); if (!preds.Contains(p, StringComparer.Ordinal)) preds.Add(p); }
        return preds.Count == 1 ? preds[0] : "(" + string.Join(sep, preds) + ")";
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static Mod ParseMod(ReadOnlySpan<char> s) =>
        s.Equals("contains", StringComparison.OrdinalIgnoreCase) ? Mod.Contains : s.Equals("startswith", StringComparison.OrdinalIgnoreCase) ? Mod.StartsWith :
        s.Equals("endswith", StringComparison.OrdinalIgnoreCase) ? Mod.EndsWith : s.Equals("all", StringComparison.OrdinalIgnoreCase) ? Mod.All :
        s.Equals("re", StringComparison.OrdinalIgnoreCase) ? Mod.Re : s.Equals("cidr", StringComparison.OrdinalIgnoreCase) ? Mod.Cidr :
        s.Equals("windash", StringComparison.OrdinalIgnoreCase) ? Mod.Windash : s.Equals("base64", StringComparison.OrdinalIgnoreCase) ? Mod.Base64 :
        s.Equals("base64offset", StringComparison.OrdinalIgnoreCase) ? Mod.Base64Offset : s.Equals("exists", StringComparison.OrdinalIgnoreCase) ? Mod.Exists :
        s.Equals("cased", StringComparison.OrdinalIgnoreCase) ? Mod.Cased : s.Equals("gt", StringComparison.OrdinalIgnoreCase) ? Mod.Gt :
        s.Equals("gte", StringComparison.OrdinalIgnoreCase) ? Mod.Gte : s.Equals("lt", StringComparison.OrdinalIgnoreCase) ? Mod.Lt :
        s.Equals("lte", StringComparison.OrdinalIgnoreCase) ? Mod.Lte :
        s.Equals("i", StringComparison.OrdinalIgnoreCase) ? Mod.ReI : s.Equals("m", StringComparison.OrdinalIgnoreCase) ? Mod.ReM :
        s.Equals("s", StringComparison.OrdinalIgnoreCase) ? Mod.ReS : s.Equals("wide", StringComparison.OrdinalIgnoreCase) ? Mod.Wide :
        s.Equals("utf16le", StringComparison.OrdinalIgnoreCase) ? Mod.Utf16Le : s.Equals("utf16be", StringComparison.OrdinalIgnoreCase) ? Mod.Utf16Be :
        s.Equals("utf16", StringComparison.OrdinalIgnoreCase) ? Mod.Utf16 :
        s.Equals("fieldref", StringComparison.OrdinalIgnoreCase) ? Mod.FieldRef : Mod.None;

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static List<string> ExpandWindash(string value)
    {
        var s = value.AsSpan();
        int p0 = -1, n = 0;
        for (var i = 0; i + 1 < s.Length; i++)
            if ((s[i] is '-' or '/' or '\u2013' or '\u2014' or '\u2015') && (i == 0 || char.IsWhiteSpace(s[i - 1])) && (char.IsAsciiLetterOrDigit(s[i + 1]) || s[i + 1] == '?'))
            { if (n == 0) p0 = i; n++; }
        if (n == 0) return [value];
        var variants = new List<string>(5);
        foreach (var sw in WindashSwitches)
        {
            variants.Add(n == 1
                ? string.Create(value.Length, (value, p0, sw), static (dst, st) => { st.value.AsSpan().CopyTo(dst); dst[st.p0] = st.sw; })
                : string.Create(value.Length, (value, sw), static (dst, st) =>
                {
                    var src = st.value.AsSpan(); src.CopyTo(dst);
                    for (var i = 0; i + 1 < src.Length; i++)
                        if ((src[i] is '-' or '/' or '\u2013' or '\u2014' or '\u2015') && (i == 0 || char.IsWhiteSpace(src[i - 1])) && (char.IsAsciiLetterOrDigit(src[i + 1]) || src[i + 1] == '?')) dst[i] = st.sw;
                }));
        }
        return variants;
    }

    public static List<string> EncodeBase64Offsets(string value) => EncodeBase64Offsets(value, Encoding.UTF8, includeBom: false);

    public static List<string> EncodeBase64Offsets(string value, Encoding encoding, bool includeBom = false)
    {
        var raw = GetEncodedBytes(value, encoding, includeBom);
        if (raw.Length == 0) return [string.Empty];
        var results = new List<string>(3);
        for (var offset = 0; offset < 3; offset++)
        {
            var padded = new byte[offset + raw.Length]; Buffer.BlockCopy(raw, 0, padded, offset, raw.Length);
            var b64 = Convert.ToBase64String(padded);
            var start = offset == 0 ? 0 : offset == 1 ? 2 : 3;
            var len = b64.Length - start - ((padded.Length % 3) switch { 1 => 3, 2 => 2, _ => 0 });
            if (len > 0) { var sub = b64.Substring(start, len); if (!results.Contains(sub, StringComparer.Ordinal)) results.Add(sub); }
        }
        return results;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string CompileSingleValue(string col, Mod mods, object? rawValue, bool cased, ref List<string>? warnings)
    {
        if (rawValue is null) return $"isempty({col})";
        var s = rawValue as string ?? FormatScalarInvariant(rawValue);
        if ((mods & Mod.Re) != 0)
        {
            var pat = s;
            if ((mods & Mod.ReFlags) != 0)
            {
                var f = string.Concat((mods & Mod.ReI) != 0 ? "i" : "", (mods & Mod.ReM) != 0 ? "m" : "", (mods & Mod.ReS) != 0 ? "s" : "");
                pat = $"(?{f}){s}";
            }
            if (KustoSchemaValidator.CheckRe2Compatibility(pat) is { } re2Err)
                (warnings ??= []).Add($"Sigma regex on '{col}' uses a PCRE construct unsupported by Sentinel's RE2 engine: {re2Err}");
            return $"{col} matches regex {QuoteKql(pat)}";
        }
        if ((mods & Mod.Cidr) != 0)
        {
            var isV6 = s.Contains(':');
            var validCidr = isV6 ? StixPatternValidator.IsValidStrictIpv6OrCidr(s) : StixPatternValidator.IsValidStrictIpv4OrCidr(s);
            if (!validCidr)
                (warnings ??= []).Add($"Sigma '|cidr' value '{s}' on '{col}' is not a valid {(isV6 ? "IPv6" : "IPv4")} address or CIDR range.");
            return $"{(isV6 ? "ipv6_is_in_range" : "ipv4_is_in_range")}({col}, {QuoteKql(s)})";
        }
        if ((mods & Mod.Gt) != 0) return $"{col} > {ParseNumericOperand(s, col)}";
        if ((mods & Mod.Gte) != 0) return $"{col} >= {ParseNumericOperand(s, col)}";
        if ((mods & Mod.Lt) != 0) return $"{col} < {ParseNumericOperand(s, col)}";
        if ((mods & Mod.Lte) != 0) return $"{col} <= {ParseNumericOperand(s, col)}";
        if ((mods & (Mod.StartsWith | Mod.EndsWith | Mod.Contains)) != 0) return CompileAffixMatch(col, mods, s, cased);
        if (IsNumericValue(rawValue)) return $"{col} == {s}";

        if (ContainsUnescapedWildcard(s))
        {
            var startsWild = s.StartsWith('*'); var endsWild = s.EndsWith('*') && !IsEscapedAt(s, s.Length - 1);
            var middle = (endsWild ? s.Length - 1 : s.Length) > (startsWild ? 1 : 0) ? s[(startsWild ? 1 : 0)..(endsWild ? ^1 : ^0)] : string.Empty;
            if (!ContainsUnescapedWildcard(middle) && middle.Length > 0)
            {
                var lit = UnescapeWildcards(middle);
                if (startsWild && endsWild) return $"{col} {(cased ? "contains_cs" : "contains")} {QuoteKql(lit)}";
                if (startsWild) return $"{col} {(cased ? "endswith_cs" : "endswith")} {QuoteKql(lit)}";
                if (endsWild) return $"{col} {(cased ? "startswith_cs" : "startswith")} {QuoteKql(lit)}";
            }
            return $"{col} matches regex {QuoteKql(WildcardToRegex(s, cased))}";
        }
        return $"{col} {(cased ? "==" : "=~")} {QuoteKql(UnescapeWildcards(s))}";
    }

    private static bool IsEscapedAt(string s, int index) { var bs = 0; for (var i = index - 1; i >= 0 && s[i] == '\\'; i--) bs++; return (bs & 1) == 1; }
    public static bool ContainsUnescapedWildcard(string s) { if (s.AsSpan().IndexOfAny('*', '?') < 0) return false; for (var i = 0; i < s.Length; i++) { if (s[i] == '\\' && i + 1 < s.Length && s[i + 1] is '\\' or '*' or '?') { i++; continue; } if (s[i] is '*' or '?') return true; } return false; }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static string UnescapeWildcards(string s)
    {
        var first = s.IndexOf('\\');
        if (first < 0) return s;
        var hasEsc = false;
        for (var i = first; i + 1 < s.Length; i++) if (s[i] == '\\' && s[i + 1] is '*' or '?' or '\\') { hasEsc = true; break; }
        if (!hasEsc) return s;
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++) if (s[i] == '\\' && i + 1 < s.Length && s[i + 1] is '*' or '?' or '\\') sb.Append(s[++i]); else sb.Append(s[i]);
        return sb.ToString();
    }

    private static string WildcardToRegex(string s, bool cased, bool anchorStart = true, bool anchorEnd = true)
    {
        var sb = new StringBuilder(s.Length + 8); if (!cased) sb.Append("(?i)"); if (anchorStart) sb.Append('^');
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (c == '\\' && i + 1 < s.Length && s[i + 1] is '*' or '?' or '\\') AppendRegexLit(sb, s[++i]);
            else if (c == '*') sb.Append(".*"); else if (c == '?') sb.Append('.'); else AppendRegexLit(sb, c);
        }
        if (anchorEnd) sb.Append('$');
        return sb.ToString();
    }

    private static void AppendRegexLit(StringBuilder sb, char c) { if (c is '.' or '^' or '$' or '*' or '+' or '?' or '(' or ')' or '[' or ']' or '{' or '}' or '\\' or '|') sb.Append('\\'); sb.Append(c); }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void AddMitreTag(ReadOnlySpan<char> tag, List<string> tactics, List<string> techs, List<string> subs)
    {
        if (!tag.StartsWith("attack.", StringComparison.OrdinalIgnoreCase)) return;
        var suf = tag[7..];
        if (suf.Length == 9 && (suf[0] is 't' or 'T') && suf[5] == '.' && Is4Digits(suf[1..5]) && Is3Digits(suf[6..9]))
        {
            var u = suf.ToString().ToUpperInvariant(); if (!subs.Contains(u, StringComparer.OrdinalIgnoreCase)) subs.Add(u);
            var p = u[..5]; if (!techs.Contains(p, StringComparer.OrdinalIgnoreCase)) techs.Add(p);
        }
        else if (suf.Length == 5 && (suf[0] is 't' or 'T') && Is4Digits(suf[1..5])) { var u = suf.ToString().ToUpperInvariant(); if (!techs.Contains(u, StringComparer.OrdinalIgnoreCase)) techs.Add(u); }
        else
        {
            if (suf.IndexOfAny('_', '-') < 0)
            {
                if (NormalizedTacticsSpan.TryGetValue(suf, out var st) && !tactics.Contains(st, StringComparer.OrdinalIgnoreCase)) tactics.Add(st);
            }
            else if (NormalizedTactics.TryGetValue(suf.ToString().Replace("_", "").Replace("-", ""), out var st) && !tactics.Contains(st, StringComparer.OrdinalIgnoreCase)) tactics.Add(st);
        }
    }

    private static (List<string> Tactics, List<string> Techniques, List<string> SubTechniques) ParseMitreTags(Dictionary<string, object?> doc)
    {
        var tactics = new List<string>(2); var techs = new List<string>(2); var subs = new List<string>(2);
        if (!doc.TryGetValue("tags", out var rawTags) || rawTags is null) return (tactics, techs, subs);
        var items = rawTags as List<object?>; var count = items?.Count ?? 1;
        for (var i = 0; i < count; i++) if ((items is not null ? items[i] : rawTags)?.ToString() is { Length: > 0 } raw) AddMitreTag(raw.AsSpan().Trim(), tactics, techs, subs);
        return (tactics, techs, subs);
    }

    private static bool Is4Digits(ReadOnlySpan<char> s) => char.IsAsciiDigit(s[0]) && char.IsAsciiDigit(s[1]) && char.IsAsciiDigit(s[2]) && char.IsAsciiDigit(s[3]);
    private static bool Is3Digits(ReadOnlySpan<char> s) => char.IsAsciiDigit(s[0]) && char.IsAsciiDigit(s[1]) && char.IsAsciiDigit(s[2]);

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string BuildDescription(string desc, string? author, string? status, string? firstRef)
    {
        var baseDesc = string.IsNullOrWhiteSpace(desc) ? "Imported Sigma detection rule." : desc.Trim();
        var hasA = !string.IsNullOrWhiteSpace(author); var hasS = !string.IsNullOrWhiteSpace(status); var hasR = !string.IsNullOrWhiteSpace(firstRef);
        if (!hasA && !hasS && !hasR) return baseDesc.Length <= 5000 ? baseDesc : baseDesc[..4997] + "...";
        if (!hasA && hasS && !hasR) { var r = string.Concat(baseDesc, " | Status: ", status); return r.Length <= 5000 ? r : r[..4997] + "..."; }
        var sb = new StringBuilder(baseDesc);
        if (hasA) sb.Append(" | Author: ").Append(author);
        if (hasS) sb.Append(" | Status: ").Append(status);
        if (hasR) sb.Append(" | Ref: ").Append(firstRef);
        return sb.Length <= 5000 ? sb.ToString() : sb.ToString(0, 4997) + "...";
    }

    private static string FormatScalarInvariant(object? val) => val switch
    {
        null => string.Empty,
        string s => s,
        IFormattable fmt => fmt.ToString(null, CultureInfo.InvariantCulture) ?? string.Empty,
        _ => val.ToString() ?? string.Empty
    };

    private static bool IsNumericValue(object? val) => val is int or long or short or byte or double or float or decimal || (val is string s && s.Length > 0 && (char.IsAsciiDigit(s[0]) || s[0] == '-') && !HasLeadingZero(s) && long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out _));
    // '007' is text: as a number it would compare against 7.
    private static bool HasLeadingZero(string s) { var d = s[0] == '-' ? 1 : 0; return s.Length > d + 1 && s[d] == '0'; }
    private static string ParseNumericOperand(string raw, string col) => decimal.TryParse(raw.AsSpan().Trim(), NumberStyles.Number, CultureInfo.InvariantCulture, out var n) ? n.ToString(CultureInfo.InvariantCulture) : throw new InvalidOperationException($"Sigma numeric comparison on '{col}' received non-numeric value '{raw}'.");
    private static string StripLineBreaks(string s) => s.AsSpan().IndexOfAny('\r', '\n') < 0 ? s : s.Replace("\r", " ").Replace("\n", " ");

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string SanitizeKqlIdentifier(string id)
    {
        if (id.Length > 0 && (char.IsAsciiLetter(id[0]) || id[0] == '_')) { var ok = true; for (var i = 1; i < id.Length; i++) if (!char.IsAsciiLetterOrDigit(id[i]) && id[i] != '_') { ok = false; break; } if (ok) return id; }
        return $"['{id.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\r", "").Replace("\n", "")}']";
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static string QuoteKql(string value)
    {
        var s = value.AsSpan();
        if (s.IndexOfAny('\n', '\r') >= 0) return "'" + value.Replace("\\", "\\\\").Replace("'", "\\'").Replace("\r", "\\r").Replace("\n", "\\n") + "'";
        return s.Contains('\\') ? "@'" + (s.Contains('\'') ? value.Replace("'", "''") : value) + "'" : "'" + (s.Contains('\'') ? value.Replace("'", "\\'") : value) + "'";
    }

    private static readonly System.Buffers.SearchValues<char> KqlQuoteSpecials = System.Buffers.SearchValues.Create("\r\n\\'");

    [MethodImpl(MethodImplOptions.AggressiveInlining | MethodImplOptions.AggressiveOptimization)]
    private static void AppendQuoteKql(StringBuilder sb, string value)
    {
        var s = value.AsSpan();
        if (s.IndexOfAny(KqlQuoteSpecials) < 0) { sb.Append('\'').Append(value).Append('\''); return; }
        sb.Append(QuoteKql(value));
    }

    private static Dictionary<string, object?>? GetDict(Dictionary<string, object?>? d, string k) => d is not null && d.TryGetValue(k, out var v) ? v as Dictionary<string, object?> : null;
    private static string? GetStr(Dictionary<string, object?>? d, string k) => d is not null && d.TryGetValue(k, out var v) ? v?.ToString() : null;
}
