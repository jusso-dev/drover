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
        var sectionMatches = SectionHeaderRegex().Matches(body);
        for (var i = 0; i < sectionMatches.Count; i++)
        {
            var secName = sectionMatches[i].Groups["sec"].Value.ToLowerInvariant();
            var contentStart = sectionMatches[i].Index + sectionMatches[i].Length;
            var contentEnd = i + 1 < sectionMatches.Count ? sectionMatches[i + 1].Index : body.Length;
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

    private static void ParseStrings(string content, List<YaraStringDef> strings)
    {
        var lines = content.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || !line.StartsWith('$')) continue;

            var eqIdx = line.IndexOf('=');
            if (eqIdx < 0) continue;

            var ident = line[..eqIdx].Trim();
            var rhs = line[(eqIdx + 1)..].Trim();

            if (rhs.StartsWith('"'))
            {
                var endQuote = FindEndQuote(rhs, 1);
                if (endQuote < 0) continue;
                var val = UnescapeYaraString(rhs[1..endQuote]);
                var mods = rhs[(endQuote + 1)..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                strings.Add(new YaraStringDef
                {
                    Identifier = ident,
                    Kind = YaraStringKind.Text,
                    Value = val,
                    Modifiers = new HashSet<string>(mods, StringComparer.OrdinalIgnoreCase)
                });
            }
            else if (rhs.StartsWith('{'))
            {
                var endBrace = rhs.IndexOf('}');
                if (endBrace < 0) continue;
                var hex = rhs[1..endBrace].Trim();
                strings.Add(new YaraStringDef
                {
                    Identifier = ident,
                    Kind = YaraStringKind.Hex,
                    Value = hex
                });
            }
            else if (rhs.StartsWith('/'))
            {
                var endSlash = FindEndRegexSlash(rhs, 1);
                if (endSlash < 0) continue;
                var pattern = rhs[1..endSlash];
                var rest = rhs[(endSlash + 1)..].Trim();
                var mods = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                // Regex flags directly attached after closing slash, e.g. /foo/is
                var firstSpace = rest.IndexOf(' ');
                var flagPart = firstSpace >= 0 ? rest[..firstSpace] : rest;
                var modPart = firstSpace >= 0 ? rest[(firstSpace + 1)..] : string.Empty;

                if (flagPart.Contains('i')) mods.Add("nocase");
                foreach (var mod in modPart.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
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
            else if (c == '/' && i > 0 && (source[i - 1] == '=' || char.IsWhiteSpace(source[i - 1])))
            {
                inRegex = true;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static int FindMatchingBrace(string text, int openIndex)
    {
        var depth = 0;
        var inString = false;

        for (var i = openIndex; i < text.Length; i++)
        {
            var c = text[i];
            if (inString)
            {
                if (c == '\\' && i + 1 < text.Length) { i++; continue; }
                if (c == '"') inString = false;
                continue;
            }

            if (c == '"') { inString = true; continue; }
            if (c == '{') depth++;
            else if (c == '}')
            {
                depth--;
                if (depth == 0) return i;
            }
        }

        return -1;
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

    [GeneratedRegex(@"(?m)^\s*(?<sec>meta|strings|condition)\s*:")]
    private static partial Regex SectionHeaderRegex();

    [GeneratedRegex(@"(?m)^\s*(?<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?<val>""(?:\\.|[^""])*""|true|false|-?\d+)\s*$")]
    private static partial Regex MetaEntryRegex();
}
