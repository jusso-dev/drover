using System.Buffers;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;

namespace Drover.Core.Converters.Yara;

public enum YaraStringKind { Text, Hex, Regex }

public sealed class YaraStringDef
{
    public string Identifier { get; set; } = string.Empty;
    public YaraStringKind Kind { get; set; }
    public string Value { get; set; } = string.Empty;
    public HashSet<string> Modifiers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    internal int RawStart, RawLen;
}

public sealed class YaraRule
{
    public string Name { get; set; } = string.Empty;
    public bool IsPrivate { get; set; }
    public bool IsGlobal { get; set; }
    public List<string> Imports { get; set; } = [];
    public List<string> Includes { get; set; } = [];
    public List<string> Tags { get; set; } = [];
    public Dictionary<string, string> Meta { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Earlier values of meta keys that YARA allows to repeat (for example several 'hash' lines); <see cref="Meta"/> keeps the last.</summary>
    internal List<KeyValuePair<string, string>> RepeatedMeta { get; } = [];
    public List<YaraStringDef> Strings { get; set; } = [];
    public string Condition { get; set; } = string.Empty;
}

public static class YaraParser
{
    private static readonly SearchValues<char> BraceScanChars = SearchValues.Create("\"{}/");
    private static readonly SearchValues<char> SectionScanChars = SearchValues.Create("\"{/:");
    private static readonly SearchValues<char> CurlyChars = SearchValues.Create("{}");
    private static readonly SearchValues<char> NonSingleSpaceWs = SearchValues.Create("\r\n\t");

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static List<YaraRule> Parse(string yaraSource) => ParseInternal(yaraSource, materializeHex: true).Rules;

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal static (List<YaraRule> Rules, string Cleaned) ParseInternal(string yaraSource, bool materializeHex)
    {
        var cleaned = yaraSource.AsSpan().IndexOfAny('\r', '/') < 0
            ? yaraSource
            : StripComments(yaraSource.Contains('\r') ? yaraSource.Replace("\r\n", "\n").Replace("\r", "\n") : yaraSource);
        var span = cleaned.AsSpan();
        var (fileImports, fileIncludes) = ExtractTopLevelDirectives(span);
        var rules = new List<YaraRule>();
        for (var idx = 0; idx < span.Length;)
        {
            if (!TryFindRuleHeader(span, ref idx, out var name, out var isPrivate, out var isGlobal, out var tagsSpan, out var openBrace)) break;
            var closeBrace = FindMatchingBrace(span, openBrace);
            if (closeBrace < 0) throw new InvalidOperationException($"Unclosed YARA rule '{name}'.");

            var rule = new YaraRule { Name = name, IsPrivate = isPrivate, IsGlobal = isGlobal, Imports = [.. fileImports], Includes = [.. fileIncludes] };
            if (!tagsSpan.IsEmpty)
            {
                var t = tagsSpan;
                while (!t.IsEmpty)
                {
                    t = t.TrimStart();
                    if (t.IsEmpty) break;
                    var sp = t.IndexOfAny(" \t\r\n");
                    if (sp < 0) { rule.Tags.Add(t.ToString()); break; }
                    rule.Tags.Add(t[..sp].ToString());
                    t = t[(sp + 1)..];
                }
            }
            ParseSections(span, openBrace + 1, closeBrace, rule, materializeHex);
            rules.Add(rule);
            idx = closeBrace + 1;
        }
        return (rules, cleaned);
    }

    private static (List<string> Imports, List<string> Includes) ExtractTopLevelDirectives(ReadOnlySpan<char> s)
    {
        var imports = new List<string>();
        var includes = new List<string>();
        var depth = 0;
        for (var i = 0; i < s.Length;)
        {
            var c = s[i];
            if (c == '"') { var e = SkipDelimited(s, i + 1, '"', false); i = e < 0 ? s.Length : e + 1; continue; }
            if (c == '{') { depth++; i++; continue; }
            if (c == '}') { if (depth > 0) depth--; i++; continue; }
            if (depth == 0 && (c == 'i' || c == 'I') && (i == 0 || !char.IsLetterOrDigit(s[i - 1]) && s[i - 1] != '_'))
            {
                var isImp = s[i..].StartsWith("import", StringComparison.Ordinal) && i + 6 < s.Length && char.IsWhiteSpace(s[i + 6]);
                var isInc = !isImp && s[i..].StartsWith("include", StringComparison.Ordinal) && i + 7 < s.Length && char.IsWhiteSpace(s[i + 7]);
                if (isImp || isInc)
                {
                    var p = i + (isImp ? 6 : 7);
                    while (p < s.Length && s[p] is ' ' or '\t') p++;
                    if (p < s.Length && s[p] == '"')
                    {
                        var end = SkipDelimited(s, p + 1, '"', false);
                        if (end > p)
                        {
                            var val = UnescapeYaraString(s[(p + 1)..end]);
                            var target = isImp ? imports : includes;
                            if (!string.IsNullOrWhiteSpace(val) && !target.Contains(val, StringComparer.OrdinalIgnoreCase)) target.Add(val);
                            i = end + 1;
                            continue;
                        }
                    }
                }
            }
            i++;
        }
        return (imports, includes);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static bool TryFindRuleHeader(ReadOnlySpan<char> s, ref int idx, out string name, out bool isPrivate, out bool isGlobal, out ReadOnlySpan<char> tags, out int openBrace)
    {
        name = ""; isPrivate = false; isGlobal = false; tags = default; openBrace = -1;
        while (idx < s.Length)
        {
            var rel = s[idx..].IndexOf("rule", StringComparison.Ordinal);
            if (rel < 0) return false;
            var pos = idx + rel;
            if ((pos > 0 && (char.IsLetterOrDigit(s[pos - 1]) || s[pos - 1] == '_')) ||
                pos + 4 >= s.Length || !char.IsWhiteSpace(s[pos + 4]))
            { idx = pos + 4; continue; }
            // Check preceding line words for 'private' / 'global' rule modifiers
            var lineStart = pos;
            while (lineStart > 0 && s[lineStart - 1] != '\n') lineStart--;
            var prefix = s[lineStart..pos].Trim();
            var priv = false; var glob = false; var validPrefix = true;
            while (!prefix.IsEmpty)
            {
                var sp = prefix.IndexOfAny(" \t\r");
                var word = sp < 0 ? prefix : prefix[..sp];
                if (word.Equals("private", StringComparison.Ordinal)) priv = true;
                else if (word.Equals("global", StringComparison.Ordinal)) glob = true;
                else { validPrefix = false; break; }
                prefix = sp < 0 ? default : prefix[(sp + 1)..].TrimStart();
            }
            if (!validPrefix) { idx = pos + 4; continue; }
            var p = pos + 4;
            while (p < s.Length && char.IsWhiteSpace(s[p])) p++;
            if (p >= s.Length || !(char.IsAsciiLetter(s[p]) || s[p] == '_')) { idx = p; continue; }
            var nStart = p++;
            while (p < s.Length && (char.IsAsciiLetterOrDigit(s[p]) || s[p] == '_')) p++;
            var nEnd = p;
            while (p < s.Length && char.IsWhiteSpace(s[p])) p++;
            ReadOnlySpan<char> tg = default;
            if (p < s.Length && s[p] == ':')
            {
                p++;
                var tStart = p;
                var braceRel = s[p..].IndexOf('{');
                if (braceRel < 0) { idx = s.Length; return false; }
                tg = s.Slice(tStart, braceRel).Trim();
                p += braceRel;
            }
            if (p < s.Length && s[p] == '{') { name = s[nStart..nEnd].ToString(); isPrivate = priv; isGlobal = glob; tags = tg; openBrace = p; return true; }
            idx = p;
        }
        return false;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ParseSections(ReadOnlySpan<char> full, int bodyStart, int bodyEnd, YaraRule rule, bool materializeHex)
    {
        var body = full[bodyStart..bodyEnd];
        Span<(int Kind, int Start, int ContentStart)> sections = stackalloc (int, int, int)[8];
        var secCount = FindSectionHeaders(body, sections);
        for (var i = 0; i < secCount; i++)
        {
            var end = i + 1 < secCount ? sections[i + 1].Start : body.Length;
            var cStart = sections[i].ContentStart;
            var content = body[cStart..end];
            if (sections[i].Kind == 0) ParseMeta(content.Trim(), rule);
            else if (sections[i].Kind == 1) ParseStrings(content, bodyStart + cStart, rule.Strings, materializeHex);
            else rule.Condition = CollapseWhitespace(content.Trim());
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ParseMeta(ReadOnlySpan<char> content, YaraRule rule)
    {
        void Set(string key, string value)
        {
            if (rule.Meta.TryGetValue(key, out var earlier)) rule.RepeatedMeta.Add(new(key, earlier));
            rule.Meta[key] = value;
        }

        for (var i = 0; i < content.Length;)
        {
            while (i < content.Length && char.IsWhiteSpace(content[i])) i++;
            if (i >= content.Length) break;
            var kStart = i;
            while (i < content.Length && (char.IsLetterOrDigit(content[i]) || content[i] == '_')) i++;
            var key = content[kStart..i];
            while (i < content.Length && content[i] is ' ' or '\t') i++;
            if (key.IsEmpty || i >= content.Length || content[i] != '=') { var nl = content[i..].IndexOf('\n'); i = nl < 0 ? content.Length : i + nl + 1; continue; }
            i++;
            while (i < content.Length && content[i] is ' ' or '\t') i++;
            if (i >= content.Length) break;
            if (content[i] == '"')
            {
                var end = SkipDelimited(content, i + 1, '"', false);
                if (end < 0) break;
                Set(key.ToString(), UnescapeYaraString(content[(i + 1)..end]));
                i = end + 1;
            }
            else
            {
                var vStart = i;
                while (i < content.Length && !char.IsWhiteSpace(content[i])) i++;
                Set(key.ToString(), content[vStart..i].ToString());
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static int FindSectionHeaders(ReadOnlySpan<char> body, Span<(int Kind, int Start, int ContentStart)> found)
    {
        var count = 0;
        for (var i = 0; i < body.Length && count < found.Length;)
        {
            var rel = body[i..].IndexOfAny(SectionScanChars);
            if (rel < 0) break;
            i += rel;
            var c = body[i];
            if (c == ':')
            {
                var endWord = i;
                while (endWord > 0 && body[endWord - 1] is ' ' or '\t') endWord--;
                var startWord = endWord;
                while (startWord > 0 && char.IsAsciiLetter(body[startWord - 1])) startWord--;
                if (startWord == 0 || char.IsWhiteSpace(body[startWord - 1]))
                {
                    var word = body[startWord..endWord];
                    var kind = word.Equals("meta", StringComparison.Ordinal) ? 0
                        : word.Equals("strings", StringComparison.Ordinal) ? 1
                        : word.Equals("condition", StringComparison.Ordinal) ? 2 : -1;
                    if (kind >= 0) found[count++] = (kind, startWord, i + 1);
                }
                i++; continue;
            }
            if (c == '"') { var e = SkipDelimited(body, i + 1, '"', false); i = e < 0 ? body.Length : e + 1; continue; }
            if (c == '/' && IsRegexStart(body, i)) { var e = SkipDelimited(body, i + 1, '/', true); i = e < 0 ? body.Length : e + 1; continue; }
            if (c == '{')
            {
                var depth = 1; i++;
                while (i < body.Length && depth > 0)
                {
                    var br = body[i..].IndexOfAny(CurlyChars);
                    if (br < 0) { i = body.Length; break; }
                    i += br;
                    if (body[i++] == '{') depth++; else depth--;
                }
                continue;
            }
            i++;
        }
        return count;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ParseStrings(ReadOnlySpan<char> content, int baseOffset, List<YaraStringDef> strings, bool materializeHex)
    {
        for (var i = 0; i < content.Length;)
        {
            var dollar = content[i..].IndexOf('$');
            if (dollar < 0) break;
            i += dollar;
            var idStart = i++;
            while (i < content.Length && (char.IsLetterOrDigit(content[i]) || content[i] == '_')) i++;
            var ident = content[idStart..i].ToString();
            while (i < content.Length && char.IsWhiteSpace(content[i])) i++;
            if (i >= content.Length || content[i] != '=') continue;
            i++;
            while (i < content.Length && char.IsWhiteSpace(content[i])) i++;
            if (i >= content.Length) break;

            if (content[i] == '"')
            {
                var end = SkipDelimited(content, i + 1, '"', false);
                if (end < 0) throw new InvalidOperationException($"Unterminated YARA string literal for '{ident}'.");
                var val = UnescapeYaraString(content[(i + 1)..end]); i = end + 1;
                strings.Add(new() { Identifier = ident, Kind = YaraStringKind.Text, Value = val, Modifiers = ReadModifiers(content, ref i) });
            }
            else if (content[i] == '{')
            {
                var rel = content[(i + 1)..].IndexOf('}');
                if (rel < 0) throw new InvalidOperationException($"Unterminated YARA hex block for '{ident}'.");
                var end = i + 1 + rel;
                var hexStart = i + 1; var hexLen = end - hexStart;
                var hex = materializeHex ? CollapseWhitespace(content.Slice(hexStart, hexLen)) : string.Empty;
                i = end + 1;
                strings.Add(new() { Identifier = ident, Kind = YaraStringKind.Hex, Value = hex, RawStart = baseOffset + hexStart, RawLen = hexLen, Modifiers = ReadModifiers(content, ref i) });
            }
            else if (content[i] == '/')
            {
                var end = SkipDelimited(content, i + 1, '/', true);
                if (end < 0) throw new InvalidOperationException($"Unterminated YARA regex literal for '{ident}'.");
                var pat = content[(i + 1)..end].ToString(); i = end + 1;
                var flagStart = i; while (i < content.Length && char.IsLetter(content[i])) i++;
                var flags = content[flagStart..i]; var mods = ReadModifiers(content, ref i);
                if (flags.Contains('i')) mods.Add("nocase");
                if (flags.Contains('s')) mods.Add("dotall");
                strings.Add(new() { Identifier = ident, Kind = YaraStringKind.Regex, Value = pat, Modifiers = mods });
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string CollapseWhitespace(ReadOnlySpan<char> s)
    {
        s = s.Trim();
        if (s.IndexOfAny(NonSingleSpaceWs) < 0 && !s.Contains("  ", StringComparison.Ordinal)) return s.ToString();
        var sb = new StringBuilder(s.Length); var inWs = false;
        foreach (var c in s) { if (char.IsWhiteSpace(c)) { if (!inWs) { sb.Append(' '); inWs = true; } } else { sb.Append(c); inWs = false; } }
        return sb.ToString();
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static HashSet<string> ReadModifiers(ReadOnlySpan<char> content, ref int i)
    {
        var mods = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (i < content.Length)
        {
            while (i < content.Length && content[i] is ' ' or '\t' or '\r') i++;
            if (i >= content.Length || content[i] is '\n' or '$') { if (i < content.Length && content[i] == '\n') i++; break; }
            var start = i;
            while (i < content.Length && !char.IsWhiteSpace(content[i]) && content[i] != '$')
                if (content[i] == '(') { while (i < content.Length && content[i] != ')') i++; if (i < content.Length) i++; } else i++;
            var tok = content[start..i].Trim();
            if (!tok.IsEmpty) mods.Add(tok.ToString());
        }
        return mods;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string StripComments(string source)
    {
        if (source.IndexOf('/') < 0 || (!source.Contains("//", StringComparison.Ordinal) && !source.Contains("/*", StringComparison.Ordinal))) return source;
        var span = source.AsSpan(); var sb = new StringBuilder(source.Length);
        for (var i = 0; i < span.Length;)
        {
            var c = span[i]; var next = i + 1 < span.Length ? span[i + 1] : '\0';
            if (c == '/' && next == '/') { i += 2; var nl = span[i..].IndexOf('\n'); i = nl < 0 ? span.Length : i + nl; continue; }
            if (c == '/' && next == '*') { i += 2; var ce = span[i..].IndexOf("*/", StringComparison.Ordinal); i = ce < 0 ? span.Length : i + ce + 2; sb.Append(' '); continue; }
            if (c == '"' || (c == '/' && IsRegexStart(span, i))) { var end = SkipDelimited(span, i + 1, c, c == '/'); var stop = end < 0 ? span.Length : end + 1; sb.Append(span[i..stop]); i = stop; continue; }
            sb.Append(c); i++;
        }
        return sb.ToString();
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static int FindMatchingBrace(ReadOnlySpan<char> span, int openIndex)
    {
        var depth = 0;
        for (var i = openIndex; i < span.Length;)
        {
            var rel = span[i..].IndexOfAny(BraceScanChars);
            if (rel < 0) return -1;
            i += rel; var c = span[i];
            if (c == '"') { var e = SkipDelimited(span, i + 1, '"', false); if (e < 0) return -1; i = e + 1; continue; }
            if (c == '/' && IsRegexStart(span, i)) { var e = SkipDelimited(span, i + 1, '/', true); if (e < 0) return -1; i = e + 1; continue; }
            if (c == '{') depth++; else if (c == '}' && --depth == 0) return i;
            i++;
        }
        return -1;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static int SkipDelimited(ReadOnlySpan<char> text, int start, char delim, bool regexClassAware)
    {
        var inClass = false;
        for (var i = start; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\\' && i + 1 < text.Length) { i++; continue; }
            if (regexClassAware) { if (inClass) { if (c == ']') inClass = false; continue; } if (c == '[') { inClass = true; continue; } }
            if (c == delim) return i;
        }
        return -1;
    }

    private static bool IsRegexStart(ReadOnlySpan<char> text, int slashIndex) { var j = slashIndex - 1; while (j >= 0 && char.IsWhiteSpace(text[j])) j--; return j >= 0 && (text[j] is '=' or '(' || (j >= 6 && text.Slice(j - 6, 7).Equals("matches", StringComparison.OrdinalIgnoreCase))); }

    private static string UnescapeYaraString(ReadOnlySpan<char> s)
    {
        if (!s.Contains('\\')) return s.ToString();
        var sb = new StringBuilder(s.Length);
        for (var i = 0; i < s.Length; i++)
            if (s[i] == '\\' && i + 1 < s.Length)
            {
                var n = s[++i];
                if (n == 'x' && i + 2 < s.Length && byte.TryParse(s.Slice(i + 1, 2), NumberStyles.HexNumber, null, out var b)) { sb.Append((char)b); i += 2; }
                else sb.Append(n switch { '"' => '"', '\\' => '\\', 'n' => '\n', 'r' => '\r', 't' => '\t', _ => n });
            }
            else sb.Append(s[i]);
        return sb.ToString();
    }
}
