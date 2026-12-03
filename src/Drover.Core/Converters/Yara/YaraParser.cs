using System.Text;
using System.Text.RegularExpressions;

namespace Drover.Core.Converters.Yara;

public enum YaraStringKind
{
    Text,
    Hex,
    Regex
}

public sealed class YaraStringDef
{
    public string Identifier { get; set; } = string.Empty; // e.g. $a
    public YaraStringKind Kind { get; set; }
    public string Value { get; set; } = string.Empty;
    public HashSet<string> Modifiers { get; set; } = new(StringComparer.OrdinalIgnoreCase); // nocase, wide, ascii, fullword, xor, base64
}

public sealed class YaraRule
{
    public string Name { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = [];
    public Dictionary<string, string> Meta { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public List<YaraStringDef> Strings { get; set; } = [];
    public string Condition { get; set; } = string.Empty;
}

public static partial class YaraParser
{
    public static List<YaraRule> Parse(string yaraSource)
    {
        var normalized = yaraSource.Replace("\r\n", "\n").Replace("\r", "\n");
        var cleaned = StripComments(normalized);
        var rules = new List<YaraRule>();
        var idx = 0;

        while (idx < cleaned.Length)
        {
            var m = RuleHeaderRegex().Match(cleaned, idx);
            if (!m.Success) break;

            var openBrace = m.Index + m.Length - 1;
            var closeBrace = FindMatchingBrace(cleaned, openBrace);
            if (closeBrace < 0)
            {
                throw new InvalidOperationException($"Unclosed YARA rule '{m.Groups["name"].Value}'.");
            }

            var body = cleaned.Substring(openBrace + 1, closeBrace - openBrace - 1);
            var rule = new YaraRule
            {
                Name = m.Groups["name"].Value.Trim()
            };

            if (m.Groups["tags"].Success)
            {
                rule.Tags.AddRange(
                    m.Groups["tags"].Value.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
            }

            ParseSections(body, rule);
            rules.Add(rule);
            idx = closeBrace + 1;
        }

        return rules;
    }

    private static void ParseSections(string body, YaraRule rule)
    {
        // Locate top-level section headers outside strings, regexes, and hex blocks
        var sections = FindSectionHeaders(body);
        for (var i = 0; i < sections.Count; i++)
        {
            var secName = sections[i].Name;
            var contentStart = sections[i].ContentStart;
            var contentEnd = i + 1 < sections.Count ? sections[i + 1].HeaderStart : body.Length;
            var content = body[contentStart..contentEnd].Trim();

            switch (secName)
            {
                case "meta":
                    ParseMeta(content, rule.Meta);
                    break;
                case "strings":
                    ParseStrings(content, rule.Strings);
                    break;
                case "condition":
                    rule.Condition = Regex.Replace(content, @"\s+", " ").Trim();
                    break;
            }
        }
    }

    private static List<(string Name, int HeaderStart, int ContentStart)> FindSectionHeaders(string body)
    {
        var found = new List<(string Name, int HeaderStart, int ContentStart)>();
        var inString = false;
        var inRegex = false;
        var hexDepth = 0;

        var i = 0;
        while (i < body.Length)
        {
            var c = body[i];
            if (inString)
            {
                if (c == '\\' && i + 1 < body.Length) { i += 2; continue; }
                if (c == '"') inString = false;
                i++;
                continue;
            }
            if (inRegex)
            {
                if (c == '\\' && i + 1 < body.Length) { i += 2; continue; }
                if (c == '/') inRegex = false;
                i++;
                continue;
            }
            if (hexDepth > 0)
            {
                if (c == '{') hexDepth++;
                else if (c == '}') hexDepth--;
                i++;
                continue;
            }

            if (c == '"') { inString = true; i++; continue; }
            if (c == '/' && IsRegexStart(body, i)) { inRegex = true; i++; continue; }
            if (c == '{') { hexDepth = 1; i++; continue; }

            // Check for section header at start of line
            if (i == 0 || body[i - 1] == '\n')
            {
                var lineStart = i;
                var scan = i;
                while (scan < body.Length && (body[scan] == ' ' || body[scan] == '\t')) scan++;
                var m = InlineSectionRegex().Match(body, scan);
                if (m.Success && m.Index == scan)
                {
                    found.Add((m.Groups["sec"].Value.ToLowerInvariant(), lineStart, m.Index + m.Length));
                    i = m.Index + m.Length;
                    continue;
                }
            }

            i++;
        }

        return found;
    }

    private static void ParseMeta(string content, Dictionary<string, string> meta)
    {
        foreach (Match m in MetaEntryRegex().Matches(content))
        {
            var key = m.Groups["key"].Value.Trim();
            var rawVal = m.Groups["val"].Value.Trim();
            if (rawVal.StartsWith('"') && rawVal.EndsWith('"') && rawVal.Length >= 2)
            {
                rawVal = UnescapeYaraString(rawVal[1..^1]);
            }
            meta[key] = rawVal;
        }
    }

    /// <summary>
    /// Proper scanner for the YARA strings section: handles multi-line hex blocks `{ 4D 5A \n 90 00 }`,
    /// regexes containing `{n,m}` quantifiers, and multi-modifier text/regex definitions.
    /// </summary>
    private static void ParseStrings(string content, List<YaraStringDef> strings)
    {
        var i = 0;
        var len = content.Length;

        while (i < len)
        {
            // Advance to next '$' identifier
            while (i < len && content[i] != '$') i++;
            if (i >= len) break;

            var idStart = i;
            i++;
            while (i < len && (char.IsLetterOrDigit(content[i]) || content[i] == '_')) i++;
            var ident = content[idStart..i];

            while (i < len && char.IsWhiteSpace(content[i])) i++;
            if (i >= len || content[i] != '=') continue;
            i++; // skip '='

            while (i < len && char.IsWhiteSpace(content[i])) i++;
            if (i >= len) break;

            if (content[i] == '"')
            {
                var endQuote = FindEndQuote(content, i + 1);
                if (endQuote < 0)
                {
                    throw new InvalidOperationException($"Unterminated YARA string literal for '{ident}'.");
                }

                var val = UnescapeYaraString(content[(i + 1)..endQuote]);
                i = endQuote + 1;
                var mods = ReadModifiersUntilNextStringOrEnd(content, ref i);

                strings.Add(new YaraStringDef
                {
                    Identifier = ident,
                    Kind = YaraStringKind.Text,
                    Value = val,
                    Modifiers = mods
                });
            }
            else if (content[i] == '{')
            {
                // Multi-line hex block: scan to matching '}'
                var startHex = i + 1;
                var endBrace = content.IndexOf('}', startHex);
                if (endBrace < 0)
                {
                    throw new InvalidOperationException($"Unterminated YARA hex block for '{ident}'.");
                }

                var rawHex = content[startHex..endBrace];
                var normalizedHex = Regex.Replace(rawHex, @"\s+", " ").Trim();
                i = endBrace + 1;
                var mods = ReadModifiersUntilNextStringOrEnd(content, ref i);

                strings.Add(new YaraStringDef
                {
                    Identifier = ident,
                    Kind = YaraStringKind.Hex,
                    Value = normalizedHex,
                    Modifiers = mods
                });
            }
            else if (content[i] == '/')
            {
                var endSlash = FindEndRegexSlash(content, i + 1);
                if (endSlash < 0)
                {
                    throw new InvalidOperationException($"Unterminated YARA regex literal for '{ident}'.");
                }

                var pattern = content[(i + 1)..endSlash];
                i = endSlash + 1;

                var mods = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                // Immediately attached regex flags (e.g. /foo{2,3}/is)
                var flagStart = i;
                while (i < len && char.IsLetter(content[i])) i++;
                var flags = content[flagStart..i];
                if (flags.Contains('i')) mods.Add("nocase");

                foreach (var mod in ReadModifiersUntilNextStringOrEnd(content, ref i))
                {
                    mods.Add(mod);
                }

                strings.Add(new YaraStringDef
                {
                    Identifier = ident,
                    Kind = YaraStringKind.Regex,
                    Value = pattern,
                    Modifiers = mods
                });
            }
        }
    }

    private static HashSet<string> ReadModifiersUntilNextStringOrEnd(string content, ref int i)
    {
        var mods = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var len = content.Length;

        while (i < len)
        {
            while (i < len && (content[i] == ' ' || content[i] == '\t' || content[i] == '\r')) i++;
            if (i >= len || content[i] == '\n' || content[i] == '$')
            {
                if (i < len && content[i] == '\n') i++;
                break;
            }

            var start = i;
            while (i < len && !char.IsWhiteSpace(content[i]) && content[i] != '$')
            {
                // Keep parenthesized modifier args like xor(0x01-0xff) intact
                if (content[i] == '(')
                {
                    while (i < len && content[i] != ')') i++;
                    if (i < len) i++;
                }
                else
                {
                    i++;
                }
            }

            var tok = content[start..i].Trim();
            if (!string.IsNullOrWhiteSpace(tok))
            {
                mods.Add(tok);
            }
        }

        return mods;
    }

    private static string StripComments(string source)
    {
        var sb = new StringBuilder(source.Length);
        var inString = false;
        var inRegex = false;
        var inLineComment = false;
        var inBlockComment = false;

        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            var next = i + 1 < source.Length ? source[i + 1] : '\0';

            if (inLineComment)
            {
                if (c == '\n')
                {
                    inLineComment = false;
                    sb.Append(c);
                }
                continue;
            }

            if (inBlockComment)
            {
                if (c == '*' && next == '/')
                {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }

            if (inString)
            {
                sb.Append(c);
                if (c == '\\' && next != '\0')
                {
                    sb.Append(next);
                    i++;
                }
                else if (c == '"')
                {
                    inString = false;
                }
                continue;
            }

            if (inRegex)
            {
                sb.Append(c);
                if (c == '\\' && next != '\0')
                {
                    sb.Append(next);
                    i++;
                }
                else if (c == '/')
                {
                    inRegex = false;
                }
                continue;
            }

            if (c == '/' && next == '/')
            {
                inLineComment = true;
                i++;
                continue;
            }

            if (c == '/' && next == '*')
            {
                inBlockComment = true;
                i++;
                continue;
            }

            if (c == '"')
            {
                inString = true;
            }
            else if (c == '/' && IsRegexStart(source, i))
            {
                inRegex = true;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    /// <summary>
    /// Finds the closing rule brace while properly ignoring braces inside string literals ("..."),
    /// regex literals (/a{2,3}/), and nested hex blocks ({ 4D 5A ... }).
    /// </summary>
    private static int FindMatchingBrace(string text, int openIndex)
    {
        var depth = 0;
        var inString = false;
        var inRegex = false;

        for (var i = openIndex; i < text.Length; i++)
        {
            var c = text[i];
            if (inString)
            {
                if (c == '\\' && i + 1 < text.Length) { i++; continue; }
                if (c == '"') inString = false;
                continue;
            }

            if (inRegex)
            {
                if (c == '\\' && i + 1 < text.Length) { i++; continue; }
                if (c == '/') inRegex = false;
                continue;
            }

            if (c == '"') { inString = true; continue; }
            if (c == '/' && IsRegexStart(text, i)) { inRegex = true; continue; }

            if (c == '{') depth++;
            else if (c == '}')
            {
                depth--;
                if (depth == 0) return i;
            }
        }

        return -1;
    }

    private static bool IsRegexStart(string text, int slashIndex)
    {
        // A '/' starts a YARA regex literal when preceded by '=' or 'matches' (skipping whitespace)
        var j = slashIndex - 1;
        while (j >= 0 && char.IsWhiteSpace(text[j])) j--;
        if (j < 0) return false;
        if (text[j] == '=' || text[j] == '(') return true;
        if (j >= 6 && text.Substring(j - 6, 7).Equals("matches", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static int FindEndQuote(string text, int start)
    {
        for (var i = start; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length) { i++; continue; }
            if (text[i] == '"') return i;
        }
        return -1;
    }

    private static int FindEndRegexSlash(string text, int start)
    {
        for (var i = start; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 1 < text.Length) { i++; continue; }
            if (text[i] == '/') return i;
        }
        return -1;
    }

    private static string UnescapeYaraString(string s) =>
        s.Replace("\\\"", "\"")
         .Replace("\\\\", "\\")
         .Replace("\\n", "\n")
         .Replace("\\r", "\r")
         .Replace("\\t", "\t");

    [GeneratedRegex(@"(?:(?:private|global)\s+)*rule\s+(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*(?<tags>[A-Za-z0-9_\s]+?))?\s*\{")]
    private static partial Regex RuleHeaderRegex();

    [GeneratedRegex(@"(?<sec>meta|strings|condition)\s*:")]
    private static partial Regex InlineSectionRegex();

    [GeneratedRegex(@"(?m)^\s*(?<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?<val>""(?:\\.|[^""])*""|true|false|-?\d+)\s*$")]
    private static partial Regex MetaEntryRegex();
}
