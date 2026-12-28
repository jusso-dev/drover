using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

public sealed class ThreatIntelParseOptions
{
    public string Format { get; set; } = "Auto";
    public string Source { get; set; } = "Drover";
    public string? FeedName { get; set; }
    public string TlpLevel { get; set; } = "TLP:AMBER";
    public int DefaultConfidence { get; set; } = 75;
    public int DefaultValidDays { get; set; } = 90;
    public List<string> DefaultLabels { get; set; } = [];
    /// <summary>Receives a message about text lines that are not indicators. When set, those lines are skipped instead of becoming file-name indicators.</summary>
    [System.Text.Json.Serialization.JsonIgnore, YamlDotNet.Serialization.YamlIgnore] public Action<string>? Warn { get; set; }
}

public sealed class ThreatIntelParser
{
    private static readonly SearchValues<char> DefangChars = SearchValues.Create("[({");
    private static readonly SearchValues<char> StixEscChars = SearchValues.Create("\\'");
    private static readonly SearchValues<char> WhitespaceChars = SearchValues.Create(" \t\r\n");
    // Not "pl": Perl scripts are rare in feeds, and Polish domains are not
    private static readonly HashSet<string> FileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "hta", "scr", "msi", "msp", "jar", "apk", "elf", "bin",
        "sh", "py", "rb", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "zip", "rar",
        "7z", "tar", "gz", "iso", "img", "lnk", "cab", "vhd", "vhdx", "txt", "log", "cfg", "ini", "yaml", "yml", "json", "xml"
    };
    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> FileExtSpan = FileExtensions.GetAlternateLookup<ReadOnlySpan<char>>();

    public List<ThreatIntelIndicator> ParseFile(string filePath, ThreatIntelParseOptions? options = null)
    {
        options ??= new ThreatIntelParseOptions();
        var content = File.ReadAllText(filePath);
        return ParseContent(content, options.Format.Equals("Auto", StringComparison.OrdinalIgnoreCase) ? DetectFormat(content, Path.GetExtension(filePath).ToLowerInvariant()) : options.Format, options);
    }

    internal sealed class FastAsciiIgnoreCaseComparer : IEqualityComparer<string>, IAlternateEqualityComparer<ReadOnlySpan<char>, string>
    {
        public static readonly FastAsciiIgnoreCaseComparer Instance = new();
        // Precomputed exact FNV-1a states after canonical lowercase STIX pattern prefixes
        internal static readonly uint HIpv4 = HashPrefix("[ipv4-addr:value = '");
        internal static readonly uint HIpv6 = HashPrefix("[ipv6-addr:value = '");
        internal static readonly uint HDomain = HashPrefix("[domain-name:value = '");
        internal static readonly uint HSha512 = HashPrefix("[file:hashes.'sha-512' = '");
        internal static readonly uint HSha256 = HashPrefix("[file:hashes.'sha-256' = '");
        internal static readonly uint HSha1 = HashPrefix("[file:hashes.'sha-1' = '");
        internal static readonly uint HMd5 = HashPrefix("[file:hashes.'md5' = '");
        internal static readonly uint HUrl = HashPrefix("[url:value = '");
        internal static readonly uint HEmail = HashPrefix("[email-addr:value = '");
        internal static readonly uint HFile = HashPrefix("[file:name = '");

        private static uint HashPrefix(string pfx) { uint h = 2166136261u; foreach (var ch in pfx) h = (h ^ ch) * 16777619u; return h; }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
        internal static int HashWithPrefix(uint seed, string val, string fullPattern)
        {
            var s = val.AsSpan(); uint h = seed;
            for (var i = 0; i < s.Length; i++) { uint c = s[i]; if (c > 127) return StringComparer.OrdinalIgnoreCase.GetHashCode(fullPattern); if (c - 'A' <= 'Z' - 'A') c |= 32u; h = (h ^ c) * 16777619u; }
            h = (h ^ '\'') * 16777619u;
            return (int)((h ^ ']') * 16777619u);
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
        public bool Equals(string? x, string? y) => string.Equals(x, y, StringComparison.OrdinalIgnoreCase);
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
        public int GetHashCode(string obj) => Hash(obj.AsSpan());

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
        public bool Equals(ReadOnlySpan<char> alternate, string other) => alternate.Equals(other.AsSpan(), StringComparison.OrdinalIgnoreCase);
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
        public int GetHashCode(ReadOnlySpan<char> alternate) => Hash(alternate);
        public string Create(ReadOnlySpan<char> alternate) => alternate.ToString();

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
        public static int Hash(string obj) => Hash(obj.AsSpan());

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
        public static int Hash(ReadOnlySpan<char> s)
        {
            uint h = 2166136261u;
            for (var i = 0; i < s.Length; i++) { uint c = s[i]; if (c > 127) return string.GetHashCode(s, StringComparison.OrdinalIgnoreCase); if (c - 'A' <= 'Z' - 'A') c |= 32u; h = (h ^ c) * 16777619u; }
            return (int)h;
        }
    }

    public List<ThreatIntelIndicator> ParseContent(string content, string format, ThreatIntelParseOptions? options = null)
    {
        options ??= new ThreatIntelParseOptions();
        var fmt = format.Equals("Auto", StringComparison.OrdinalIgnoreCase) ? DetectFormat(content, "") : format;
        if (fmt.Equals("csv", StringComparison.OrdinalIgnoreCase))
        {
            var parsed = ParseCsvFastAndDedup(content, options); List<string>? unknown = null;
            foreach (var i in parsed)
                if (i.IndicatorKind == Unrecognised) { i.IndicatorKind = "filename"; if (options.Warn is not null) (unknown ??= []).Add(i.RawValue); }
            if (unknown is null) return parsed;
            WarnSkipped(unknown.Count, "row", options);
            var names = unknown.ToHashSet(StringComparer.Ordinal);
            return parsed.Where(i => i.IndicatorKind != "filename" || !names.Contains(i.RawValue)).ToList();
        }
        var raw = fmt.ToLowerInvariant() switch
        {
            "stix" => ParseStixJson(content, options),
            "misp" => ParseMispJson(content, options),
            _ => ParsePlainText(content, options)
        };
        return Deduplicate(raw);
    }

    /// <summary>Marks a CSV value that is none of the kinds Drover knows, until the caller decides what to do with it.</summary>
    private const string Unrecognised = "unrecognised";

    /// <summary>Says which lines were skipped, not what is on them: they may be indicators that must not reach a log.</summary>
    private static void WarnSkipped(int count, string what, ThreatIntelParseOptions options, List<int>? lines = null) =>
        options.Warn!($"Skipped {count} threat intelligence {what}(s) from '{options.Source}' that are not an IP, CIDR, domain, URL, hash, email or file name{(lines is null ? "" : $": line {string.Join(", ", lines.Take(10))}{(lines.Count > 10 ? ", ..." : "")}")}.");

    /// <summary>
    /// Whether a file without indicators is a feed that has been emptied, rather than something Drover could not read, such as an
    /// error page saved in its place. Only the first may lead to revocations.
    /// </summary>
    public static bool IsEmptyFeed(string content, string filePath)
    {
        var text = content.AsSpan().Trim().Trim('\uFEFF').Trim();
        if (text.IsEmpty) return true;
        if (text[0] is '{' or '[')
        {
            try
            {
                using var doc = JsonDocument.Parse(text.ToString());
                static bool Known(JsonElement e) => e.ValueKind == JsonValueKind.Object && e.EnumerateObject() is var props && (!props.Any() || props.Any(p => p.Name is "objects" or "indicators" or "Event" or "response" or "Attribute" or "pattern" or "to_ids" || p.Name == "id" && p.Value.ValueKind == JsonValueKind.String && p.Value.GetString()!.Contains("--")));
                return doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().All(Known) : Known(doc.RootElement);
            }
            catch (JsonException) { return false; }
        }
        var lines = content.Split('\n').Select(l => l.Trim().Trim('\uFEFF')).Count(l => l.Length > 0 && !l.StartsWith('#') && !l.StartsWith("//"));
        return lines <= (DetectFormat(content, Path.GetExtension(filePath).ToLowerInvariant()).Equals("csv", StringComparison.OrdinalIgnoreCase) ? 1 : 0);
    }

    public static List<ThreatIntelIndicator> Deduplicate(List<ThreatIntelIndicator> raw)
    {
        var n = raw.Count;
        if (n <= 1) return raw;
        var seen = new Dictionary<string, int>(n, FastAsciiIgnoreCaseComparer.Instance);
        var deduped = new List<ThreatIntelIndicator>(n);
        for (var i = 0; i < n; i++)
        {
            var item = raw[i];
            if (seen.TryGetValue(item.Pattern, out var idx)) { if (item.Revoked) deduped[idx].Revoked = true; }
            else { seen[item.Pattern] = deduped.Count; deduped.Add(item); }
        }
        return deduped;
    }

    public static string Refang(string raw) => RefangSpan(raw.AsSpan(), raw);

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string RefangSpan(ReadOnlySpan<char> span, string? original = null)
    {
        if (!span.IsEmpty && (span[0] <= ' ' || span[^1] <= ' ')) span = span.Trim();
        if (span.IsEmpty) return string.Empty;
        var hasDefang = span.IndexOfAny(DefangChars) >= 0;
        var hasHxxp = span.Length >= 7 && (span[0] | 0x20) == 'h' && (span[1] | 0x20) == 'x' && (span[2] | 0x20) == 'x' && (span[3] | 0x20) == 'p';
        if (!hasDefang && !hasHxxp) return original is not null && span.Length == original.Length ? original : span.ToString();

        var buf = span.Length <= 256 ? stackalloc char[256] : new char[span.Length + 4];
        int w = 0, i = 0;
        var replacedHxxp = false;
        if (hasHxxp)
        {
            if (span.Length >= 8 && (span[4] | 0x20) == 's' && span[5] == ':' && span[6] == '/' && span[7] == '/') { "https://".CopyTo(buf); w = 8; i = 8; replacedHxxp = true; }
            else if (span[4] == ':' && span[5] == '/' && span[6] == '/') { "http://".CopyTo(buf); w = 7; i = 7; replacedHxxp = true; }
            else if (span.StartsWith("hxxps[:]//", StringComparison.OrdinalIgnoreCase)) { "https://".CopyTo(buf); w = 8; i = 10; replacedHxxp = true; }
            else if (span.StartsWith("hxxp[:]//", StringComparison.OrdinalIgnoreCase)) { "http://".CopyTo(buf); w = 7; i = 9; replacedHxxp = true; }
        }
        while (i < span.Length)
        {
            var rel = span[i..].IndexOfAny(DefangChars);
            if (rel < 0) { span[i..].CopyTo(buf[w..]); w += span.Length - i; break; }
            if (rel > 0) { span.Slice(i, rel).CopyTo(buf[w..]); w += rel; i += rel; }
            var c = span[i];
            if (c == '[' && i + 2 < span.Length)
            {
                if (span[i + 1] == '.' && span[i + 2] == ']') { buf[w++] = '.'; i += 3; continue; }
                if (span[i + 1] == ':' && span[i + 2] == ']') { buf[w++] = ':'; i += 3; continue; }
                if (span[i + 1] == '@' && span[i + 2] == ']') { buf[w++] = '@'; i += 3; continue; }
                if (i + 4 < span.Length && span.Slice(i, 5).Equals("[dot]", StringComparison.OrdinalIgnoreCase)) { buf[w++] = '.'; i += 5; continue; }
                if (i + 3 < span.Length && span.Slice(i, 4).Equals("[at]", StringComparison.OrdinalIgnoreCase)) { buf[w++] = '@'; i += 4; continue; }
            }
            else if ((c == '(' && i + 2 < span.Length && span[i + 1] == '.' && span[i + 2] == ')') || (c == '{' && i + 2 < span.Length && span[i + 1] == '.' && span[i + 2] == '}')) { buf[w++] = '.'; i += 3; continue; }
            buf[w++] = c; i++;
        }
        var res = buf[..w];
        if (w > 0 && (res[0] <= ' ' || res[w - 1] <= ' ')) res = res.Trim();
        if (!replacedHxxp && res.Length >= 7 && (res[0] | 0x20) == 'h' && (res[1] | 0x20) == 'x')
        {
            if (res.StartsWith("hxxps://", StringComparison.OrdinalIgnoreCase)) "https".CopyTo(res);
            else if (res.StartsWith("hxxp://", StringComparison.OrdinalIgnoreCase)) "http".CopyTo(res);
        }
        return res.ToString();
    }

    public static (string Kind, string Pattern) InferStixPattern(string rawValue, string? explicitType = null) => InferStixPatternRefanged(Refang(rawValue), explicitType.AsSpan(), out _);

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static (string Kind, string Pattern) InferStixPatternRefanged(string value, ReadOnlySpan<char> explicitType, out int patternHash)
    {
        var hint = explicitType;
        if (!hint.IsEmpty && (hint[0] <= ' ' || hint[^1] <= ' ')) hint = hint.Trim();
        if (!hint.IsEmpty)
        {
            switch (hint[0] | 0x20)
            {
                case 'i':
                    if (hint.Equals("ipv4", StringComparison.OrdinalIgnoreCase) && TryClassifyStrictIp(value, out var iv6) && !iv6) { var p = string.Concat("[ipv4-addr:value = '", value, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HIpv4, value, p); return ("ipv4", p); }
                    if (hint.Equals("ipv6", StringComparison.OrdinalIgnoreCase) && TryClassifyStrictIp(value, out var iv6b) && iv6b) { var p = string.Concat("[ipv6-addr:value = '", value, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HIpv6, value, p); return ("ipv6", p); }
                    break;
                case 'd':
                    if (hint.Equals("domain", StringComparison.OrdinalIgnoreCase) || hint.Equals("domain-name", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[domain-name:value = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HDomain, v, p); return ("domain", p); }
                    break;
                case 's':
                    if (hint.Equals("sha512", StringComparison.OrdinalIgnoreCase) || hint.Equals("sha-512", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-512' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha512, v, p); return ("sha512", p); }
                    if (hint.Equals("sha256", StringComparison.OrdinalIgnoreCase) || hint.Equals("sha-256", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-256' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha256, v, p); return ("sha256", p); }
                    if (hint.Equals("sha1", StringComparison.OrdinalIgnoreCase) || hint.Equals("sha-1", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-1' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha1, v, p); return ("sha1", p); }
                    break;
                case 'u':
                    if (hint.Equals("url", StringComparison.OrdinalIgnoreCase) || hint.Equals("uri", StringComparison.OrdinalIgnoreCase)) { var v = EscapeStix(value); var p = string.Concat("[url:value = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HUrl, v, p); return ("url", p); }
                    break;
                case 'm':
                    if (hint.Equals("md5", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'MD5' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HMd5, v, p); return ("md5", p); }
                    break;
                case 'f':
                    if (hint.Equals("filename", StringComparison.OrdinalIgnoreCase) || hint.Equals("file", StringComparison.OrdinalIgnoreCase) || hint.Equals("file:name", StringComparison.OrdinalIgnoreCase)) { var v = EscapeStix(value); var p = string.Concat("[file:name = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HFile, v, p); return ("filename", p); }
                    if (hint.Equals("file:sha512", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-512' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha512, v, p); return ("sha512", p); }
                    if (hint.Equals("file:sha256", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-256' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha256, v, p); return ("sha256", p); }
                    if (hint.Equals("file:sha1", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'SHA-1' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HSha1, v, p); return ("sha1", p); }
                    if (hint.Equals("file:md5", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[file:hashes.'MD5' = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HMd5, v, p); return ("md5", p); }
                    break;
                case 'e':
                    if (hint.Equals("email", StringComparison.OrdinalIgnoreCase) || hint.Equals("email-addr", StringComparison.OrdinalIgnoreCase) || hint.Equals("email-src", StringComparison.OrdinalIgnoreCase) || hint.Equals("email-dst", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[email-addr:value = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HEmail, v, p); return ("email", p); }
                    break;
                case 'h':
                    if (hint.Equals("hostname", StringComparison.OrdinalIgnoreCase)) { var v = ToLowerFast(EscapeStix(value)); var p = string.Concat("[domain-name:value = '", v, "']"); patternHash = FastAsciiIgnoreCaseComparer.HashWithPrefix(FastAsciiIgnoreCaseComparer.HDomain, v, p); return ("domain", p); }
                    break;
            }
        }
        var escaped = EscapeStix(value); string kind, pat;
        if (hint.IsEmpty && IsHexLen(value, 128)) (kind, pat) = ("sha512", $"[file:hashes.'SHA-512' = '{ToLowerFast(escaped)}']");
        else if (hint.IsEmpty && IsHexLen(value, 64)) (kind, pat) = ("sha256", $"[file:hashes.'SHA-256' = '{ToLowerFast(escaped)}']");
        else if (hint.IsEmpty && IsHexLen(value, 40)) (kind, pat) = ("sha1", $"[file:hashes.'SHA-1' = '{ToLowerFast(escaped)}']");
        else if (hint.IsEmpty && IsHexLen(value, 32)) (kind, pat) = ("md5", $"[file:hashes.'MD5' = '{ToLowerFast(escaped)}']");
        else if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) (kind, pat) = ("url", $"[url:value = '{escaped}']");
        else if (hint.IsEmpty && IsEmail(value)) (kind, pat) = ("email", $"[email-addr:value = '{ToLowerFast(escaped)}']");
        else if (value.IndexOf('/') is var slashIdx && slashIdx > 0 && TryParseStrictCidr(value, slashIdx, out var cidrIsV6)) (kind, pat) = ("cidr", $"[{(cidrIsV6 ? "ipv6-addr" : "ipv4-addr")}:value = '{escaped}']");
        else if (!hint.IsEmpty && hint.Equals("cidr", StringComparison.OrdinalIgnoreCase) && slashIdx > 0 && TryClassifyStrictIp(value.AsSpan(0, slashIdx), out var cidrHintV6)) (kind, pat) = ("cidr", $"[{(cidrHintV6 ? "ipv6-addr" : "ipv4-addr")}:value = '{escaped}']");
        else if (TryClassifyStrictIp(value, out var isV6)) (kind, pat) = isV6 ? ("ipv6", $"[ipv6-addr:value = '{escaped}']") : ("ipv4", $"[ipv4-addr:value = '{escaped}']");
        else if (IsDomain(value, out var tld) && !FileExtSpan.Contains(tld)) (kind, pat) = ("domain", $"[domain-name:value = '{ToLowerFast(escaped)}']");
        else (kind, pat) = ("filename", $"[file:name = '{escaped}']");
        patternHash = FastAsciiIgnoreCaseComparer.Hash(pat);
        return (kind, pat);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining | System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static string ToLowerFast(string s) { for (var i = 0; i < s.Length; i++) if ((uint)(s[i] - 'A') <= 'Z' - 'A' || s[i] > 127 && char.IsUpper(s[i])) return s.ToLowerInvariant(); return s; }
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static string EscapeStix(string s) => s.AsSpan().IndexOfAny(StixEscChars) < 0 ? s : s.Replace("\\", "\\\\").Replace("'", "\\'");
    private static bool IsHexLen(ReadOnlySpan<char> s, int len) { if (s.Length != len) return false; foreach (var c in s) if (!((c is >= '0' and <= '9') || (c is >= 'a' and <= 'f') || (c is >= 'A' and <= 'F'))) return false; return true; }

    private static bool IsEmail(ReadOnlySpan<char> s)
    {
        var at = s.IndexOf('@');
        if (at <= 0 || at >= s.Length - 3 || s[(at + 1)..].IndexOf('@') >= 0 || s.IndexOfAny(WhitespaceChars) >= 0) return false;
        var dot = s[(at + 1)..].LastIndexOf('.');
        return dot > 0 && dot < s.Length - at - 2;
    }

    private static bool IsDomain(ReadOnlySpan<char> s, out ReadOnlySpan<char> tld)
    {
        tld = default; if (s.Length is < 4 or > 253) return false;
        var lastDot = s.LastIndexOf('.'); if (lastDot <= 0 || s.Length - lastDot - 1 < 2) return false;
        tld = s[(lastDot + 1)..];
        if (tld.Length > 63 || tld[0] == '-' || tld[^1] == '-') return false;
        var tldHasLetter = false;
        foreach (var c in tld)
        {
            if (char.IsAsciiLetter(c)) tldHasLetter = true;
            else if (!char.IsAsciiDigit(c) && c != '-') return false;
        }
        if (!tldHasLetter) return false;
        var labelLen = 0;
        for (var i = 0; i < lastDot; i++)
        {
            var c = s[i];
            if (c == '.') { if (labelLen is 0 or > 63 || s[i - 1] == '-') return false; labelLen = 0; continue; }
            if ((labelLen == 0 && c == '-') || (!char.IsAsciiLetterOrDigit(c) && c != '-')) return false;
            labelLen++;
        }
        return labelLen is > 0 and <= 63 && s[lastDot - 1] != '-';
    }

    private static bool TryParseStrictCidr(ReadOnlySpan<char> s, int slashIdx, out bool isV6)
    {
        isV6 = false; var p = s[(slashIdx + 1)..];
        if (p.Length is 0 or > 3 || (p.Length > 1 && p[0] == '0')) return false;
        return int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) && prefix >= 0 && TryClassifyStrictIp(s[..slashIdx], out isV6) && prefix <= (isV6 ? 128 : 32);
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static bool TryClassifyStrictIp(ReadOnlySpan<char> s, out bool isV6)
    {
        isV6 = false; if (s.Length is < 2 or > 45 || s.Contains('%')) return false;
        if (s.Contains(':'))
        {
            if (IPAddress.TryParse(s, out var addr) && addr.AddressFamily == AddressFamily.InterNetworkV6) { isV6 = true; return true; }
            return false;
        }
        if (s.Contains('.'))
        {
            int octets = 0, val = 0, digits = 0;
            for (var i = 0; i <= s.Length; i++)
            {
                if (i == s.Length || s[i] == '.') { if (digits == 0 || val > 255) return false; octets++; val = 0; digits = 0; }
                else { var c = s[i]; if (c is < '0' or > '9' || (digits == 1 && val == 0)) return false; val = val * 10 + (c - '0'); if (++digits > 3) return false; }
            }
            return octets == 4;
        }
        return false;
    }

    private static string DetectFormat(string content, string ext)
    {
        var head = content.AsSpan().TrimStart(); if (head.Length > 4096) head = head[..4096];
        if (ext == ".json" || (!head.IsEmpty && head[0] is '{' or '['))
            return head.Contains("\"Event\"", StringComparison.OrdinalIgnoreCase) || head.Contains("\"Attribute\"", StringComparison.OrdinalIgnoreCase) ? "misp" : "stix";
        if (ext == ".csv") return "csv";
        var nl = head.IndexOf('\n'); var first = nl >= 0 ? head[..nl] : head;
        return first.Contains(',') && (first.Contains("indicator", StringComparison.OrdinalIgnoreCase) || first.Contains("value", StringComparison.OrdinalIgnoreCase) || first.Contains("ioc", StringComparison.OrdinalIgnoreCase)) ? "csv" : "txt";
    }

    internal static List<ThreatIntelIndicator> ParseStixRoot(JsonElement root, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>(); var now = DateTimeOffset.UtcNow;
        IEnumerable<JsonElement> objs = root.ValueKind switch
        {
            JsonValueKind.Array => root.EnumerateArray().ToArray(),
            JsonValueKind.Object when root.TryGetProperty("objects", out var o) && o.ValueKind == JsonValueKind.Array => o.EnumerateArray().ToArray(),
            JsonValueKind.Object when root.TryGetProperty("indicators", out var i) && i.ValueKind == JsonValueKind.Array => i.EnumerateArray().ToArray(),
            JsonValueKind.Object => [root], _ => []
        };
        foreach (var el in objs)
        {
            if (el.ValueKind != JsonValueKind.Object) continue;
            if (!string.Equals(GetJsonStr(el, "type"), "indicator", StringComparison.OrdinalIgnoreCase)) continue;
            var pattern = GetJsonStr(el, "pattern"); if (string.IsNullOrWhiteSpace(pattern)) continue;
            var created = TryJsonDate(el, "created", now); var validFrom = TryJsonDate(el, "valid_from", now);
            var markings = GetJsonStrArr(el, "object_marking_refs"); var labels = GetJsonStrArr(el, "labels"); labels.AddRange(options.DefaultLabels);
            var types = GetJsonStrArr(el, "indicator_types");
            results.Add(new(validFrom, TryJsonDate(el, "valid_until", validFrom.AddDays(options.DefaultValidDays)))
            {
                Id = GetJsonStr(el, "id") ?? "", Pattern = pattern, PatternType = GetJsonStr(el, "pattern_type") ?? "stix", Name = GetJsonStr(el, "name") ?? pattern,
                Description = GetJsonStr(el, "description") ?? "", Confidence = el.TryGetProperty("confidence", out var cp) && cp.ValueKind == JsonValueKind.Number && cp.TryGetInt32(out var cv) ? cv : options.DefaultConfidence,
                Created = created, Modified = TryJsonDate(el, "modified", created), Revoked = el.TryGetProperty("revoked", out var rp) && rp.ValueKind == JsonValueKind.True,
                Source = options.Source, FeedName = options.FeedName, TlpLevel = DroverInternal.ResolveTlpFromMarkings(markings) ?? options.TlpLevel,
                ObjectMarkingRefs = markings, RawValue = pattern, IndicatorKind = "stix", Labels = labels.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), IndicatorTypes = types.Count > 0 ? types : ["malicious-activity"]
            });
        }
        return results;
    }

    private static List<ThreatIntelIndicator> ParseStixJson(string content, ThreatIntelParseOptions options)
    {
        try { using var doc = JsonDocument.Parse(content); return ParseStixRoot(doc.RootElement, options); }
        catch (JsonException ex) { throw new InvalidDataException($"Invalid STIX JSON: {ex.Message}", ex); }
    }

    private static List<ThreatIntelIndicator> ParseMispJson(string content, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>();
        JsonDocument doc;
        try { doc = JsonDocument.Parse(content); }
        catch (JsonException ex) { throw new InvalidDataException($"Invalid MISP JSON: {ex.Message}", ex); }
        using var docScope = doc;
        foreach (var ev in MispEvents(doc.RootElement)) AddMispEvent(ev, options, results);
        return results;
    }

    /// <summary>Finds events in a single-event export, a REST search response ({"response": [{"Event": ...}]}) or a plain array.</summary>
    private static IEnumerable<JsonElement> MispEvents(JsonElement node)
    {
        if (node.ValueKind == JsonValueKind.Array) return node.EnumerateArray().SelectMany(MispEvents);
        if (node.ValueKind != JsonValueKind.Object) return [];
        if (node.TryGetProperty("response", out var response)) return MispEvents(response);
        return node.TryGetProperty("Event", out var ev) ? MispEvents(ev) : [node];
    }

    private static void AddMispEvent(JsonElement ev, ThreatIntelParseOptions options, List<ThreatIntelIndicator> results)
    {
        var info = GetJsonStr(ev, "info") ?? "MISP Event"; var now = DateTimeOffset.UtcNow; var until = now.AddDays(options.DefaultValidDays);
        var labels = options.DefaultLabels.Concat(["misp"]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var attrs = new List<JsonElement>();
        if (ev.TryGetProperty("Attribute", out var a) && a.ValueKind == JsonValueKind.Array) attrs.AddRange(a.EnumerateArray());
        if (ev.TryGetProperty("Object", out var objs) && objs.ValueKind == JsonValueKind.Array)
            foreach (var mo in objs.EnumerateArray()) if (mo.ValueKind == JsonValueKind.Object && mo.TryGetProperty("Attribute", out var oa) && oa.ValueKind == JsonValueKind.Array) attrs.AddRange(oa.EnumerateArray());
        foreach (var attr in attrs)
        {
            if (attr.ValueKind != JsonValueKind.Object) continue;
            var value = GetJsonStr(attr, "value");
            if (string.IsNullOrWhiteSpace(value) || IsMispToIdsDisabled(attr)) continue;
            var mispType = GetJsonStr(attr, "type");
            foreach (var (partValue, partType) in SplitMispComposite(value, mispType)) AddMispAttribute(attr, partValue, partType);
        }

        void AddMispAttribute(JsonElement attr, string value, string? mispType)
        {
            var refanged = Refang(value); var (kind, pattern) = InferStixPatternRefanged(refanged, MapMispType(mispType), out _);
            // Free text, comments and other unmapped types are not observables
            if (kind == "filename" && MapMispType(mispType).IsEmpty && !LooksLikeFileName(refanged)) return;
            var comment = GetJsonStr(attr, "comment");
            results.Add(new(now, until) { IndicatorKind = kind, RawValue = refanged, Pattern = pattern, Name = $"{info}: {refanged}", Description = string.IsNullOrWhiteSpace(comment) ? info : $"{info} - {comment}", Confidence = options.DefaultConfidence, Source = options.Source, FeedName = options.FeedName, TlpLevel = options.TlpLevel, Labels = [.. labels] });
        }
    }

    /// <summary>domain|ip carries two indicators. For ip|port and filename|hash only the address or the hash is worth matching.</summary>
    private static IEnumerable<(string Value, string? Type)> SplitMispComposite(string value, string? type)
    {
        if (!value.Contains('|') || type?.Contains('|') != true) return [(value, type)];
        var v = value.Split('|', 2); var t = type.Split('|', 2);
        if (t[0].Equals("domain", StringComparison.OrdinalIgnoreCase) && t[1].Equals("ip", StringComparison.OrdinalIgnoreCase)) return [(v[0], t[0]), (v[1], t[1])];
        return [t[1].Equals("port", StringComparison.OrdinalIgnoreCase) ? (v[0], t[0]) : (v[1], t[1])];
    }


    private static bool IsMispToIdsDisabled(JsonElement attr)
    {
        if (!attr.TryGetProperty("to_ids", out var tiProp)) return false;
        return tiProp.ValueKind switch
        {
            JsonValueKind.False => true,
            JsonValueKind.Number => tiProp.TryGetInt32(out var n) && n == 0,
            JsonValueKind.String => tiProp.GetString()?.Trim() is { } s && (s.Equals("false", StringComparison.OrdinalIgnoreCase) || s == "0"),
            _ => false
        };
    }

    private static ReadOnlySpan<char> MapMispType(string? t) => t?.ToLowerInvariant() switch { "domain" or "hostname" => "domain", "url" or "uri" => "url", "md5" => "md5", "sha1" => "sha1", "sha256" => "sha256", "sha512" => "sha512", "filename" => "filename", "email-src" or "email-dst" => "email", _ => default };

    private readonly record struct CsvCols(int Val, int Type, int Conf, int Tlp, int Src, int Desc, int Name, int Vf, int Vu, int Tags, int Revoked, int Max);

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static void DedupShard(int s, int shardMask, int chunks, List<ThreatIntelIndicator>[] parts, int[][] chunkHashes, int[] offsets, bool[] removed, int[] dupsPerShard, int total)
    {
        var estCount = Math.Max(32, total / (shardMask + 1) + total / 16 + 32);
        var cap = 16; while (cap < estCount * 2) cap <<= 1;
        var mask = cap - 1;
        var heads = ArrayPool<int>.Shared.Rent(cap);
        var next = ArrayPool<int>.Shared.Rent(estCount + 1);
        var hashes = ArrayPool<int>.Shared.Rent(estCount + 1);
        var cIdx = ArrayPool<int>.Shared.Rent(estCount + 1);
        var lIdx = ArrayPool<int>.Shared.Rent(estCount + 1);
        Array.Clear(heads, 0, cap);
        try
        {
            var used = 0; var dups = 0;
            for (var c = 0; c < chunks; c++)
            {
                var hs = chunkHashes[c]; var pList = parts[c]; var n = pList.Count; var baseOff = offsets[c];
                for (var li = 0; li < n; li++)
                {
                    var h = hs[li];
                    if ((h & shardMask) != s) continue;
                    var item = pList[li];
                    var slot = (h >> 4) & mask;
                    var cur = heads[slot]; var found = 0;
                    while (cur != 0)
                    {
                        if (hashes[cur] == h && string.Equals(parts[cIdx[cur]][lIdx[cur]].Pattern, item.Pattern, StringComparison.OrdinalIgnoreCase)) { found = cur; break; }
                        cur = next[cur];
                    }
                    if (found != 0) { if (item.Revoked) parts[cIdx[found]][lIdx[found]].Revoked = true; removed[baseOff + li] = true; dups++; }
                    else
                    {
                        var id = ++used;
                        if (id >= next.Length)
                        {
                            var newLen = next.Length * 2;
                            static void GrowArr(ref int[] a, int usedLen, int nl) { var g = ArrayPool<int>.Shared.Rent(nl); a.AsSpan(0, usedLen).CopyTo(g); ArrayPool<int>.Shared.Return(a); a = g; }
                            GrowArr(ref next, id, newLen); GrowArr(ref hashes, id, newLen); GrowArr(ref cIdx, id, newLen); GrowArr(ref lIdx, id, newLen);
                        }
                        hashes[id] = h; cIdx[id] = c; lIdx[id] = li; next[id] = heads[slot]; heads[slot] = id;
                    }
                }
            }
            dupsPerShard[s] = dups;
        }
        finally { ArrayPool<int>.Shared.Return(heads); ArrayPool<int>.Shared.Return(next); ArrayPool<int>.Shared.Return(hashes); ArrayPool<int>.Shared.Return(cIdx); ArrayPool<int>.Shared.Return(lIdx); }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static void ParseCsvChunk(int c, string content, int[] bounds, CsvCols cols, ThreatIntelParseOptions options, DateTimeOffset now, DateTimeOffset defaultUntil, List<ThreatIntelIndicator>[] parts, int[][] chunkHashes)
    {
        var est = (bounds[c + 1] - bounds[c]) / 48 + 16;
        var list = new List<ThreatIntelIndicator>(est);
        int[]? hashes = ArrayPool<int>.Shared.Rent(est);
        ParseUnquotedCsvSlice(content, bounds[c], bounds[c + 1], cols, options, now, defaultUntil, list, ref hashes);
        parts[c] = list; chunkHashes[c] = hashes!;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static List<ThreatIntelIndicator> ParseCsvFastAndDedup(string content, ThreatIntelParseOptions options)
    {
        var now = DateTimeOffset.UtcNow; var defaultUntil = now.AddDays(options.DefaultValidDays);
        var pos = 0; var hdr = ReadCsvRow(content, ref pos);
        if (hdr is null || hdr.Count == 0) return [];
        int Col(params string[] names) { for (var n = 0; n < names.Length; n++) for (var c = 0; c < hdr.Count; c++) if (hdr[c].Trim().Trim('\uFEFF').Equals(names[n], StringComparison.OrdinalIgnoreCase)) return c; return -1; }
        var cols = new CsvCols(Col("indicator", "value", "ioc", "observable", "ip", "domain", "hash", "url"), Col("type", "indicator_type", "kind"), Col("confidence"), Col("tlp", "tlp_level"), Col("source", "feed"), Col("description", "comment", "notes"), Col("name", "title"), Col("valid_from", "validFrom"), Col("valid_until", "validUntil", "expiration"), Col("tags", "labels"), Col("revoked"), hdr.Count);
        if (cols.Val < 0)
        {
            // An empty result here would look like a feed that was cleared, and revocation sync would then revoke all of it
            if (content.AsSpan(pos).Trim().IsEmpty && hdr.Count > 1) return [];
            throw new InvalidDataException($"Threat intelligence CSV has no indicator column. Expected a comma-separated header with one of: indicator, value, ioc, observable, ip, domain, hash, url. The first row has {hdr.Count} cell(s) and none of those names.");
        }

        if (content.AsSpan(pos).IndexOf('"') < 0)
        {
            if (content.Length - pos >= 16_384)
            {
                const int shardCount = 8, shardMask = 7;
                var chunks = Math.Min(Environment.ProcessorCount, 8);
                var bounds = new int[chunks + 1]; bounds[0] = pos; bounds[chunks] = content.Length;
                for (var k = 1; k < chunks; k++) { var nl = content.IndexOf('\n', pos + (int)((long)(content.Length - pos) * k / chunks)); bounds[k] = nl < 0 ? content.Length : nl + 1; }
                var parts = new List<ThreatIntelIndicator>[chunks];
                var chunkHashes = new int[chunks][];
                try
                {
                    Parallel.For(0, chunks, c => ParseCsvChunk(c, content, bounds, cols, options, now, defaultUntil, parts, chunkHashes));

                    var offsets = new int[chunks + 1];
                    for (var c = 0; c < chunks; c++) offsets[c + 1] = offsets[c] + parts[c].Count;
                    var total = offsets[chunks];
                    var dupsPerShard = new int[shardCount];
                    var removed = ArrayPool<bool>.Shared.Rent(total);
                    Array.Clear(removed, 0, total);
                    try
                    {
                        Parallel.For(0, shardCount, s => DedupShard(s, shardMask, chunks, parts, chunkHashes, offsets, removed, dupsPerShard, total));

                        var totalDups = 0; for (var s = 0; s < shardCount; s++) totalDups += dupsPerShard[s];
                        var merged = new List<ThreatIntelIndicator>(total - totalDups);
                        if (totalDups == 0)
                        {
                            CollectionsMarshal.SetCount(merged, total);
                            var dst = CollectionsMarshal.AsSpan(merged);
                            for (var c = 0; c < chunks; c++) CollectionsMarshal.AsSpan(parts[c]).CopyTo(dst[offsets[c]..]);
                        }
                        else
                        {
                            for (var c = 0; c < chunks; c++)
                            {
                                var pList = parts[c]; var baseOff = offsets[c];
                                for (var i = 0; i < pList.Count; i++) if (!removed[baseOff + i]) merged.Add(pList[i]);
                            }
                        }
                        return merged;
                    }
                    finally { ArrayPool<bool>.Shared.Return(removed); }
                }
                finally { for (var c = 0; c < chunks; c++) if (chunkHashes[c] is { } h) ArrayPool<int>.Shared.Return(h); }
            }
            var fast = new List<ThreatIntelIndicator>(Math.Max(16, (content.Length - pos) / 64));
            int[]? noHashes = null;
            ParseUnquotedCsvSlice(content, pos, content.Length, cols, options, now, defaultUntil, fast, ref noHashes);
            return Deduplicate(fast);
        }

        static ReadOnlySpan<char> Cell(List<string> row, int idx) => idx >= 0 && idx < row.Count ? row[idx].AsSpan().Trim() : default;
        var results = new List<ThreatIntelIndicator>(64);
        while (pos < content.Length)
        {
            var row = ReadCsvRow(content, ref pos); if (row is null) break;
            var rawVal = Cell(row, cols.Val); if (rawVal.IsEmpty) continue;
            results.Add(BuildCsvIndicator(rawVal, Cell(row, cols.Type), Cell(row, cols.Conf), Cell(row, cols.Tlp), Cell(row, cols.Src), Cell(row, cols.Desc), Cell(row, cols.Name), Cell(row, cols.Vf), Cell(row, cols.Vu), Cell(row, cols.Tags), Cell(row, cols.Revoked), options, now, defaultUntil, out _));
        }
        return Deduplicate(results);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void ParseUnquotedCsvSlice(string content, int start, int end, CsvCols cols, ThreatIntelParseOptions options, DateTimeOffset now, DateTimeOffset defaultUntil, List<ThreatIntelIndicator> output, ref int[]? hashes)
    {
        var span = content.AsSpan();
        var maxCols = Math.Max(cols.Max + 2, 12);
        Span<int> st = maxCols <= 128 ? stackalloc int[maxCols] : new int[maxCols];
        Span<int> ln = maxCols <= 128 ? stackalloc int[maxCols] : new int[maxCols];
        ref char srcRef = ref MemoryMarshal.GetReference(span);
        static ReadOnlySpan<char> C(ReadOnlySpan<char> sp, ReadOnlySpan<int> s, ReadOnlySpan<int> l, int cnt, int idx)
        {
            if (idx < 0 || idx >= cnt) return default;
            var len = l[idx]; if (len == 0) return default;
            var slice = sp.Slice(s[idx], len);
            return slice[0] <= ' ' || slice[len - 1] <= ' ' ? slice.Trim() : slice;
        }
        for (var p = start; p < end;)
        {
            var ls = p; var nl = span[p..end].IndexOf('\n'); var le = nl < 0 ? end : p + nl; p = nl < 0 ? end : le + 1;
            if (le > ls && Unsafe.Add(ref srcRef, le - 1) == '\r') le--;
            if (le <= ls) continue;
            int col = 0, cs = ls;
            for (var scan = ls; scan < le; scan++)
            {
                if (Unsafe.Add(ref srcRef, scan) == ',')
                {
                    if (col < maxCols) { st[col] = cs; ln[col] = scan - cs; }
                    col++; cs = scan + 1;
                }
            }
            if (col < maxCols) { st[col] = cs; ln[col] = le - cs; }
            col++;
            var rv = C(span, st, ln, col, cols.Val); if (rv.IsEmpty) continue;
            var ind = BuildCsvIndicator(rv,
                cols.Type >= 0 ? C(span, st, ln, col, cols.Type) : default,
                cols.Conf >= 0 ? C(span, st, ln, col, cols.Conf) : default,
                cols.Tlp >= 0 ? C(span, st, ln, col, cols.Tlp) : default,
                cols.Src >= 0 ? C(span, st, ln, col, cols.Src) : default,
                cols.Desc >= 0 ? C(span, st, ln, col, cols.Desc) : default,
                cols.Name >= 0 ? C(span, st, ln, col, cols.Name) : default,
                cols.Vf >= 0 ? C(span, st, ln, col, cols.Vf) : default,
                cols.Vu >= 0 ? C(span, st, ln, col, cols.Vu) : default,
                cols.Tags >= 0 ? C(span, st, ln, col, cols.Tags) : default,
                cols.Revoked >= 0 ? C(span, st, ln, col, cols.Revoked) : default,
                options, now, defaultUntil, out var patHash);
            var idx = output.Count;
            output.Add(ind);
            if (hashes is not null)
            {
                if (idx >= hashes.Length) { var grown = ArrayPool<int>.Shared.Rent(hashes.Length * 2); hashes.AsSpan(0, idx).CopyTo(grown); ArrayPool<int>.Shared.Return(hashes); hashes = grown; }
                hashes[idx] = patHash;
            }
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static bool TryParseFastInt(ReadOnlySpan<char> s, out int value)
    {
        value = 0; if (s.IsEmpty || s.Length > 9) return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
        var i = 0; var neg = false;
        if (s[0] == '-') { neg = true; i = 1; if (s.Length == 1) return false; }
        for (; i < s.Length; i++) { var d = (uint)(s[i] - '0'); if (d > 9) return false; value = value * 10 + (int)d; }
        if (neg) value = -value;
        return true;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static ThreatIntelIndicator BuildCsvIndicator(ReadOnlySpan<char> rawVal, ReadOnlySpan<char> typeSpan, ReadOnlySpan<char> confSpan, ReadOnlySpan<char> tlpSpan, ReadOnlySpan<char> srcSpan, ReadOnlySpan<char> descSpan, ReadOnlySpan<char> nameSpan, ReadOnlySpan<char> vfSpan, ReadOnlySpan<char> vuSpan, ReadOnlySpan<char> tagSpan, ReadOnlySpan<char> revokedSpan, ThreatIntelParseOptions options, DateTimeOffset now, DateTimeOffset defaultUntil, out int patternHash)
    {
        var refanged = RefangSpan(rawVal); var (kind, pattern) = InferStixPatternRefanged(refanged, typeSpan, out patternHash);
        if (kind == "filename" && !typeSpan.StartsWith("file", StringComparison.OrdinalIgnoreCase) && !LooksLikeFileName(refanged)) kind = Unrecognised;
        var src = srcSpan.IsEmpty ? options.Source : srcSpan.ToString();
        var vf = !vfSpan.IsEmpty && DateTimeOffset.TryParse(vfSpan, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var vfp) ? vfp : now;
        var vu = !vuSpan.IsEmpty && DateTimeOffset.TryParse(vuSpan, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out var vup) ? vup : (vf == now ? defaultUntil : vf.AddDays(options.DefaultValidDays));
        var ind = new ThreatIntelIndicator(now, vf, vu, kind, refanged, pattern,
            nameSpan.IsEmpty ? refanged : nameSpan.ToString(),
            descSpan.IsEmpty ? $"Imported {(kind == Unrecognised ? "filename" : kind)} indicator from {src}" : descSpan.ToString(),
            !confSpan.IsEmpty && TryParseFastInt(confSpan, out var cv) ? cv : options.DefaultConfidence,
            src, options.FeedName, tlpSpan.IsEmpty ? options.TlpLevel : InternTlp(tlpSpan));
        if (!revokedSpan.IsEmpty && (revokedSpan.Equals("true", StringComparison.OrdinalIgnoreCase) || revokedSpan.Equals("1", StringComparison.Ordinal) || revokedSpan.Equals("yes", StringComparison.OrdinalIgnoreCase)))
            ind.Revoked = true;
        if (options.DefaultLabels.Count > 0 || !tagSpan.IsEmpty)
        {
            var labels = new List<string>(options.DefaultLabels);
            if (!tagSpan.IsEmpty) labels = labels.Concat(tagSpan.ToString().Split([';', '|', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            ind.Labels = labels;
        }
        return ind;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static string InternTlp(ReadOnlySpan<char> s) => s.Length switch
    {
        9 when (s[4] | 0x20) == 'a' && s.Equals("TLP:AMBER", StringComparison.OrdinalIgnoreCase) => "TLP:AMBER",
        9 when (s[4] | 0x20) == 'c' && s.Equals("TLP:CLEAR", StringComparison.OrdinalIgnoreCase) => "TLP:CLEAR",
        9 when (s[4] | 0x20) == 'g' && s.Equals("TLP:GREEN", StringComparison.OrdinalIgnoreCase) => "TLP:GREEN",
        7 when s.Equals("TLP:RED", StringComparison.OrdinalIgnoreCase) => "TLP:RED",
        16 when s.Equals("TLP:AMBER+STRICT", StringComparison.OrdinalIgnoreCase) => "TLP:AMBER+STRICT",
        _ => s.ToString()
    };

    internal static List<string>? ReadCsvRow(string content, ref int pos)
    {
        if (pos >= content.Length) return null;
        var row = new List<string>(8); var span = content.AsSpan();
        while (pos < span.Length)
        {
            if (span[pos] == '"')
            {
                pos++; var sb = new StringBuilder();
                while (pos < span.Length) { if (span[pos] == '"') { if (pos + 1 < span.Length && span[pos + 1] == '"') { sb.Append('"'); pos += 2; continue; } pos++; break; } sb.Append(span[pos++]); }
                row.Add(sb.ToString());
                while (pos < span.Length && span[pos] is not (',' or '\r' or '\n')) pos++;
                if (pos < span.Length && span[pos] == ',') { pos++; if (pos == span.Length) row.Add(""); continue; }
            }
            else
            {
                var start = pos; while (pos < span.Length && span[pos] is not (',' or '\r' or '\n')) pos++;
                row.Add(content.Substring(start, pos - start));
                if (pos < span.Length && span[pos] == ',') { pos++; if (pos == span.Length) row.Add(""); continue; }
            }
            if (pos < span.Length && span[pos] == '\r') { pos++; if (pos < span.Length && span[pos] == '\n') pos++; } else if (pos < span.Length && span[pos] == '\n') pos++;
            break;
        }
        return row;
    }

    private static List<ThreatIntelIndicator> ParsePlainText(string content, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>(); var skipped = new List<int>(); var number = 0; var now = DateTimeOffset.UtcNow; var until = now.AddDays(options.DefaultValidDays); var span = content.AsSpan();
        for (var i = 0; i < span.Length;)
        {
            number++;
            var start = i; while (i < span.Length && span[i] is not ('\r' or '\n')) i++;
            var line = span[start..i].Trim(); if (i < span.Length && span[i] == '\r') i++; if (i < span.Length && span[i] == '\n') i++;
            if (line.IsEmpty || line[0] == '#' || line.StartsWith("//")) continue;
            string? comment = null; var ci = line.IndexOf(" #", StringComparison.Ordinal); if (ci > 0) { comment = line[(ci + 2)..].Trim().ToString(); line = line[..ci].Trim(); }
            if (line.IsEmpty) continue;
            var refanged = StripPort(RefangSpan(line)); var (kind, pattern) = InferStixPatternRefanged(refanged, default, out _);
            if (kind == "filename" && options.Warn is not null && !LooksLikeFileName(refanged)) { skipped.Add(number); continue; }
            var ind = new ThreatIntelIndicator(now, until) { IndicatorKind = kind, RawValue = refanged, Pattern = pattern, Name = refanged, Description = comment ?? $"Imported {kind} indicator from {options.Source}", Confidence = options.DefaultConfidence, Source = options.Source, FeedName = options.FeedName, TlpLevel = options.TlpLevel };
            if (options.DefaultLabels.Count > 0) ind.Labels = [.. options.DefaultLabels];
            results.Add(ind);
        }
        if (skipped.Count > 0)
            WarnSkipped(skipped.Count, "line", options, skipped);
        return results;
    }

    /// <summary>Reduces 203.0.113.7:8080 and [2001:db8::1]:443 to the address, which is what log tables can match.</summary>
    private static string StripPort(string value)
    {
        if (value.StartsWith('[') && value.IndexOf(']') is > 0 and var end && (end == value.Length - 1 || value[end + 1] == ':') && TryClassifyStrictIp(value.AsSpan(1, end - 1), out _)) return value[1..end];
        var colon = value.IndexOf(':');
        return colon > 0 && colon == value.LastIndexOf(':') && value.Length - colon is > 1 and <= 6 && value.AsSpan(colon + 1).IndexOfAnyExceptInRange('0', '9') < 0 && TryClassifyStrictIp(value.AsSpan(0, colon), out _) ? value[..colon] : value;
    }

    private static bool LooksLikeFileName(string value)
    {
        var dot = value.LastIndexOf('.');
        return dot > 0 && value.AsSpan().IndexOfAny(@"\/:*?""<>|") < 0 && FileExtSpan.Contains(value.AsSpan(dot + 1));
    }

    private static string? GetJsonStr(JsonElement el, string prop) => el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
    private static DateTimeOffset TryJsonDate(JsonElement el, string prop, DateTimeOffset fallback) => GetJsonStr(el, prop) is { } s && DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : fallback;
    private static List<string> GetJsonStrArr(JsonElement el, string prop) { var list = new List<string>(); if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var p) && p.ValueKind == JsonValueKind.Array) foreach (var item in p.EnumerateArray()) if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s && !string.IsNullOrWhiteSpace(s)) list.Add(s); return list; }
}

public static class CsvHelper
{
    /// <summary>Blank or repeated column names, whose values cannot be kept apart. Null when the header is fine.</summary>
    public static string? DescribeHeaderIssue(string csvContent)
    {
        var pos = 0;
        if (ThreatIntelParser.ReadCsvRow(csvContent, ref pos) is not { Count: > 0 } row) return null;
        var headers = row.Select(h => h.Trim().Trim('\uFEFF')).ToList();
        if (headers.All(string.IsNullOrWhiteSpace)) return null;
        if (headers.Any(string.IsNullOrWhiteSpace)) return "Watchlist header contains an empty column name (check for trailing commas or blank header cells).";
        var repeated = headers.GroupBy(h => h, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
        return repeated.Count > 0 ? $"Watchlist header repeats the column name '{string.Join("', '", repeated)}'. Give each column its own name." : null;
    }

    public static List<Dictionary<string, string>> Parse(string csvContent)
    {
        var rows = ParseRows(csvContent); if (rows.Count < 2) return [];
        var headers = rows[0].Select(h => h.Trim().Trim('\uFEFF')).ToList();
        var result = new List<Dictionary<string, string>>(rows.Count - 1);
        for (var r = 1; r < rows.Count; r++)
        {
            if (rows[r].All(string.IsNullOrWhiteSpace)) continue;
            var dict = new Dictionary<string, string>(headers.Count, StringComparer.OrdinalIgnoreCase);
            for (var c = 0; c < headers.Count; c++) if (!string.IsNullOrWhiteSpace(headers[c])) dict[headers[c]] = c < rows[r].Count ? rows[r][c] : "";
            result.Add(dict);
        }
        return result;
    }

    public static List<List<string>> ParseRows(string content) { var rows = new List<List<string>>(); var pos = 0; while (pos < content.Length) if (ThreatIntelParser.ReadCsvRow(content, ref pos) is { Count: > 0 } row) rows.Add(row); return rows; }
}
