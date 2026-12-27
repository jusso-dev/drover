using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace Drover.Core.Validation;

public sealed record StixPatternValidationResult(
    bool IsValid,
    bool IsSyntaxError,
    string? ErrorMessage)
{
    public static StixPatternValidationResult Success { get; } = new(true, false, null);
    public static StixPatternValidationResult SyntaxError(string message) => new(false, true, message);
    public static StixPatternValidationResult SemanticError(string message) => new(false, false, message);
}

/// <summary>
/// Linear-time, zero-backtracking STIX 2.1 pattern syntax and semantic observable validator.
/// </summary>
public static class StixPatternValidator
{
    private const int MaxNestingDepth = 64;

    public static StixPatternValidationResult Validate(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
            return StixPatternValidationResult.SyntaxError("STIX 2.1 pattern is required.");

        var parser = new Parser(pattern.AsSpan());
        parser.SkipWs();
        if (!parser.ParseObservationExpressions(0))
            return StixPatternValidationResult.SyntaxError(parser.SyntaxErrorMessage ?? "Invalid STIX 2.1 pattern syntax.");

        parser.SkipWs();
        if (!parser.AtEnd)
            return StixPatternValidationResult.SyntaxError($"Unexpected trailing token at position {parser.Pos} in STIX 2.1 pattern.");

        if (parser.FirstSemanticError is not null)
            return StixPatternValidationResult.SemanticError(parser.FirstSemanticError);

        return StixPatternValidationResult.Success;
    }

    internal static bool IsValidStrictIpv4OrCidr(ReadOnlySpan<char> value)
    {
        var slash = value.IndexOf('/');
        if (slash >= 0)
        {
            var prefixSpan = value[(slash + 1)..];
            if (!TryParseUnsignedPrefix(prefixSpan, 32)) return false;
            value = value[..slash];
        }
        return IsValidStrictIpv4(value);
    }

    internal static bool IsValidStrictIpv4(ReadOnlySpan<char> value)
    {
        if (value.Length is < 7 or > 15) return false;
        int octets = 0, val = 0, digits = 0;
        for (var i = 0; i <= value.Length; i++)
        {
            if (i == value.Length || value[i] == '.')
            {
                if (digits == 0 || val > 255) return false;
                octets++; val = 0; digits = 0;
            }
            else
            {
                var c = value[i];
                if (c is < '0' or > '9' || (digits == 1 && val == 0)) return false;
                val = val * 10 + (c - '0');
                if (++digits > 3) return false;
            }
        }
        return octets == 4;
    }

    internal static bool IsValidStrictIpv6OrCidr(ReadOnlySpan<char> value)
    {
        var slash = value.IndexOf('/');
        if (slash >= 0)
        {
            var prefixSpan = value[(slash + 1)..];
            if (!TryParseUnsignedPrefix(prefixSpan, 128)) return false;
            value = value[..slash];
        }
        if (value.Length is < 2 or > 45 || !value.Contains(':') || value.Contains('%')) return false;
        return IPAddress.TryParse(value, out var addr) && addr.AddressFamily == AddressFamily.InterNetworkV6;
    }

    internal static bool IsValidHexHash(ReadOnlySpan<char> value, int expectedLength)
    {
        if (value.Length != expectedLength) return false;
        foreach (var c in value)
        {
            if (!((c is >= '0' and <= '9') || (c is >= 'a' and <= 'f') || (c is >= 'A' and <= 'F')))
                return false;
        }
        return true;
    }

    internal static bool IsValidDomain(ReadOnlySpan<char> value)
    {
        if (value.Length is < 3 or > 253) return false;
        if (value[0] == '.' || value[^1] == '.' || value.Contains("://", StringComparison.Ordinal)) return false;
        var lastDot = value.LastIndexOf('.');
        if (lastDot <= 0 || value.Length - lastDot - 1 < 2) return false;

        var tld = value[(lastDot + 1)..];
        var tldHasLetter = false;
        if (tld.Length > 63 || tld[0] == '-' || tld[^1] == '-') return false;
        foreach (var c in tld)
        {
            if (char.IsAsciiLetter(c)) tldHasLetter = true;
            else if (!char.IsAsciiDigit(c) && c != '-') return false;
        }
        if (!tldHasLetter) return false;

        var labelLen = 0;
        for (var i = 0; i < lastDot; i++)
        {
            var c = value[i];
            if (c == '.')
            {
                if (labelLen is 0 or > 63 || value[i - 1] == '-') return false;
                labelLen = 0;
                continue;
            }
            if ((labelLen == 0 && c == '-') || (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '_'))
                return false;
            labelLen++;
        }
        return labelLen is > 0 and <= 63 && value[lastDot - 1] != '-';
    }

    internal static bool IsValidEmail(ReadOnlySpan<char> value)
    {
        if (value.Length is < 5 or > 320) return false;
        foreach (var c in value) if (char.IsWhiteSpace(c)) return false;
        var at = value.IndexOf('@');
        if (at <= 0 || at > 64 || at >= value.Length - 3) return false;
        if (value[(at + 1)..].IndexOf('@') >= 0) return false;
        if (value[0] == '.' || value[at - 1] == '.') return false;
        return IsValidDomain(value[(at + 1)..]);
    }

    internal static bool IsValidUrl(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty) return false;
        foreach (var c in value) if (char.IsWhiteSpace(c)) return false;
        if (!Uri.TryCreate(value.ToString(), UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme.Length < 2 || !char.IsAsciiLetter(uri.Scheme[0])) return false;
        if (uri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) ||
            uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
            uri.Scheme.Equals("ftp", StringComparison.OrdinalIgnoreCase) ||
            uri.Scheme.Equals("ftps", StringComparison.OrdinalIgnoreCase) ||
            uri.Scheme.Equals("ws", StringComparison.OrdinalIgnoreCase) ||
            uri.Scheme.Equals("wss", StringComparison.OrdinalIgnoreCase))
        {
            var slen = uri.Scheme.Length;
            if (value.Length < slen + 4 || !value.Slice(slen, 3).Equals("://", StringComparison.Ordinal))
                return false;
            if (string.IsNullOrEmpty(uri.Host) || uri.HostNameType == UriHostNameType.Unknown) return false;
            if (uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6) && !IsValidUrlHostname(uri.Host)) return false;
        }
        return true;
    }

    private static bool IsValidUrlHostname(ReadOnlySpan<char> host)
    {
        if (host.Length > 1 && host[^1] == '.') host = host[..^1];
        if (host.Length is 0 or > 253) return false;
        if (host.IndexOf('.') >= 0) return IsValidDomain(host);
        if (host[0] == '-' || host[^1] == '-' || host.Length > 63) return false;
        foreach (var c in host) if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
        return true;
    }

    internal static bool IsValidMacAddress(ReadOnlySpan<char> value)
    {
        if (value.Length != 17) return false;
        for (var i = 0; i < 17; i++)
        {
            var c = value[i];
            if ((i + 1) % 3 == 0) { if (c != ':') return false; }
            else if (!((c is >= '0' and <= '9') || (c is >= 'a' and <= 'f') || (c is >= 'A' and <= 'F'))) return false;
        }
        return true;
    }

    private static bool TryParseUnsignedPrefix(ReadOnlySpan<char> s, int max)
    {
        if (s.IsEmpty || s.Length > 3) return false;
        if (s.Length > 1 && s[0] == '0') return false;
        var v = 0;
        foreach (var c in s)
        {
            if (c is < '0' or > '9') return false;
            v = v * 10 + (c - '0');
        }
        return v >= 0 && v <= max;
    }

    private ref struct Parser(ReadOnlySpan<char> input)
    {
        private readonly ReadOnlySpan<char> _s = input;
        public int Pos;
        public string? SyntaxErrorMessage;
        public string? FirstSemanticError;

        public readonly bool AtEnd => Pos >= _s.Length;

        public void SkipWs()
        {
            while (Pos < _s.Length && _s[Pos] is ' ' or '\t' or '\r' or '\n') Pos++;
        }

        private bool Fail(string message)
        {
            SyntaxErrorMessage ??= message;
            return false;
        }

        public bool ParseObservationExpressions(int depth)
        {
            if (depth > MaxNestingDepth) return Fail($"STIX 2.1 pattern exceeds maximum nesting depth ({MaxNestingDepth}).");
            if (!ParseObservationExpr(depth)) return false;

            while (true)
            {
                SkipWs();
                if (TryConsumeKeyword("AND") || TryConsumeKeyword("OR") || TryConsumeKeyword("FOLLOWEDBY"))
                {
                    SkipWs();
                    if (!ParseObservationExpr(depth)) return false;
                }
                else break;
            }
            return true;
        }

        private bool ParseObservationExpr(int depth)
        {
            SkipWs();
            if (AtEnd) return Fail("Unexpected end of STIX 2.1 pattern; expected '[' or '('.");

            if (_s[Pos] == '(')
            {
                Pos++;
                if (!ParseObservationExpressions(depth + 1)) return false;
                SkipWs();
                if (AtEnd || _s[Pos] != ')') return Fail($"Missing closing ')' at position {Pos} in STIX 2.1 pattern.");
                Pos++;
                return ParseQualifiers();
            }

            if (_s[Pos] == '[')
            {
                Pos++;
                if (!ParseComparisonExpr(depth + 1)) return false;
                SkipWs();
                if (AtEnd || _s[Pos] != ']') return Fail($"Missing closing ']' at position {Pos} in STIX 2.1 pattern.");
                Pos++;
                return ParseQualifiers();
            }

            return Fail($"Expected '[' or '(' at position {Pos} in STIX 2.1 pattern.");
        }

        private bool ParseQualifiers()
        {
            while (true)
            {
                SkipWs();
                if (TryConsumeKeyword("WITHIN"))
                {
                    SkipWs();
                    var numStart = Pos;
                    if (!ParseNumber(allowNegative: false)) return Fail($"Expected positive number after WITHIN at position {Pos}.");
                    if (!double.TryParse(_s[numStart..Pos], NumberStyles.Float, CultureInfo.InvariantCulture, out var secs) || !double.IsFinite(secs) || secs <= 0)
                        return Fail($"WITHIN duration must be greater than 0 seconds at position {numStart}.");
                    SkipWs();
                    if (!TryConsumeKeyword("SECONDS")) return Fail($"Expected SECONDS after WITHIN duration at position {Pos}.");
                }
                else if (TryConsumeKeyword("REPEATS"))
                {
                    SkipWs();
                    var intStart = Pos;
                    if (!ParseInteger(allowNegative: false)) return Fail($"Expected positive integer after REPEATS at position {Pos}.");
                    if (!long.TryParse(_s[intStart..Pos], NumberStyles.None, CultureInfo.InvariantCulture, out var times) || times <= 0)
                        return Fail($"REPEATS count must be a positive integer (>= 1) at position {intStart}.");
                    SkipWs();
                    if (!TryConsumeKeyword("TIMES")) return Fail($"Expected TIMES after REPEATS count at position {Pos}.");
                }
                else if (TryConsumeKeyword("START"))
                {
                    SkipWs();
                    if (!ParseTimestampLiteral(out var startTs)) return false;
                    SkipWs();
                    if (!TryConsumeKeyword("STOP")) return Fail($"Expected STOP after START timestamp at position {Pos}.");
                    SkipWs();
                    if (!ParseTimestampLiteral(out var stopTs)) return false;
                    if (stopTs <= startTs) return Fail("STIX START/STOP qualifier requires STOP timestamp to be strictly later than START.");
                }
                else break;
            }
            return true;
        }

        private bool ParseComparisonExpr(int depth)
        {
            if (depth > MaxNestingDepth) return Fail($"STIX 2.1 comparison expression exceeds maximum nesting depth ({MaxNestingDepth}).");
            if (!ParseComparisonTerm(depth)) return false;

            while (true)
            {
                SkipWs();
                if (TryConsumeKeyword("AND") || TryConsumeKeyword("OR"))
                {
                    SkipWs();
                    if (!ParseComparisonTerm(depth)) return false;
                }
                else break;
            }
            return true;
        }

        private bool ParseComparisonTerm(int depth)
        {
            SkipWs();
            if (AtEnd) return Fail("Unexpected end of STIX 2.1 comparison expression.");

            if (_s[Pos] == '(')
            {
                Pos++;
                if (!ParseComparisonExpr(depth + 1)) return false;
                SkipWs();
                if (AtEnd || _s[Pos] != ')') return Fail($"Missing closing ')' at position {Pos} in comparison expression.");
                Pos++;
                return true;
            }

            if (!ParseObjectPath(out var objectType, out var propPath)) return false;

            SkipWs();
            _ = TryConsumeKeyword("NOT");
            SkipWs();

            if (!ParseComparisonOperator(out var op)) return false;
            var checkSemantics = op is "=" or "!=" or "IN" or "ISSUBSET" or "ISSUPERSET";

            SkipWs();
            if (op == "IN")
            {
                if (AtEnd || _s[Pos] != '(') return Fail($"Expected '(' after IN operator at position {Pos}.");
                Pos++;
                SkipWs();
                if (AtEnd || _s[Pos] == ')') return Fail($"IN list cannot be empty at position {Pos}.");
                while (true)
                {
                    if (!ParseLiteral(out var isStr, out var strVal)) return false;
                    if (checkSemantics && isStr) CheckSemanticValue(objectType, propPath, strVal!);
                    SkipWs();
                    if (!AtEnd && _s[Pos] == ',') { Pos++; SkipWs(); continue; }
                    if (!AtEnd && _s[Pos] == ')') { Pos++; break; }
                    return Fail($"Expected ',' or ')' in IN list at position {Pos}.");
                }
                return true;
            }

            if (!ParseLiteral(out var isString, out var stringValue)) return false;
            if (op is "LIKE" or "MATCHES" or "ISSUBSET" or "ISSUPERSET" && !isString)
                return Fail($"STIX operator '{op}' requires a single-quoted string literal.");
            if (op == "MATCHES" && isString && FirstSemanticError is null)
            {
                try { _ = new Regex(stringValue!, RegexOptions.None, TimeSpan.FromMilliseconds(200)); }
                catch (ArgumentException ex) { FirstSemanticError = $"Invalid regex '{stringValue}' in MATCHES pattern: {ex.Message}"; }
            }
            if (checkSemantics && isString) CheckSemanticValue(objectType, propPath, stringValue!);
            return true;
        }

        private bool ParseObjectPath(out string objectType, out string propPath)
        {
            objectType = "";
            propPath = "";
            SkipWs();
            var start = Pos;
            if (AtEnd || !char.IsAsciiLetter(_s[Pos]))
                return Fail($"Expected STIX Cyber-observable object type at position {Pos}.");
            while (Pos < _s.Length && (char.IsAsciiLetterOrDigit(_s[Pos]) || _s[Pos] is '-' or '_')) Pos++;
            objectType = _s[start..Pos].ToString().ToLowerInvariant();

            if (AtEnd || _s[Pos] != ':')
                return Fail($"Expected ':' after STIX object type '{objectType}' at position {Pos}.");
            Pos++;

            var pathSb = new StringBuilder(32);
            if (!ParsePropertyStep(pathSb)) return false;

            while (Pos < _s.Length)
            {
                if (_s[Pos] == '.')
                {
                    Pos++;
                    pathSb.Append('.');
                    if (!ParsePropertyStep(pathSb)) return false;
                }
                else if (_s[Pos] == '[')
                {
                    Pos++;
                    if (Pos < _s.Length && _s[Pos] == '*') { Pos++; }
                    else
                    {
                        var dStart = Pos;
                        while (Pos < _s.Length && char.IsAsciiDigit(_s[Pos])) Pos++;
                        if (Pos == dStart) return Fail($"Expected array index or '*' at position {Pos}.");
                    }
                    if (AtEnd || _s[Pos] != ']') return Fail($"Missing closing ']' in object path at position {Pos}.");
                    Pos++;
                }
                else break;
            }

            propPath = pathSb.ToString();
            return true;
        }

        private bool ParsePropertyStep(StringBuilder pathSb)
        {
            if (AtEnd) return Fail($"Expected property name at position {Pos}.");
            if (_s[Pos] == '\'')
            {
                if (!ParseSingleQuotedString(out var quoted)) return false;
                if (quoted.Length == 0) return Fail($"Property name cannot be empty at position {Pos}.");
                pathSb.Append(quoted.ToLowerInvariant());
                return true;
            }
            var start = Pos;
            while (Pos < _s.Length && (char.IsAsciiLetterOrDigit(_s[Pos]) || _s[Pos] is '_' or '-')) Pos++;
            if (Pos == start) return Fail($"Expected property name at position {Pos}.");
            pathSb.Append(_s[start..Pos].ToString().ToLowerInvariant());
            return true;
        }

        private bool ParseComparisonOperator(out string op)
        {
            op = "";
            if (AtEnd) return Fail($"Expected comparison operator at position {Pos}.");
            var c = _s[Pos];
            if (c == '=') { Pos++; op = "="; return true; }
            if (c == '!' && Pos + 1 < _s.Length && _s[Pos + 1] == '=') { Pos += 2; op = "!="; return true; }
            if (c == '<') { if (Pos + 1 < _s.Length && _s[Pos + 1] == '=') { Pos += 2; op = "<="; } else { Pos++; op = "<"; } return true; }
            if (c == '>') { if (Pos + 1 < _s.Length && _s[Pos + 1] == '=') { Pos += 2; op = ">="; } else { Pos++; op = ">"; } return true; }

            if (TryConsumeKeyword("IN")) { op = "IN"; return true; }
            if (TryConsumeKeyword("LIKE")) { op = "LIKE"; return true; }
            if (TryConsumeKeyword("MATCHES")) { op = "MATCHES"; return true; }
            if (TryConsumeKeyword("ISSUBSET")) { op = "ISSUBSET"; return true; }
            if (TryConsumeKeyword("ISSUPERSET")) { op = "ISSUPERSET"; return true; }

            return Fail($"Expected STIX comparison operator (=, !=, <, <=, >, >=, IN, LIKE, MATCHES, ISSUBSET, ISSUPERSET) at position {Pos}.");
        }

        private bool ParseLiteral(out bool isString, out string? stringVal)
        {
            isString = false;
            stringVal = null;
            SkipWs();
            if (AtEnd) return Fail($"Expected literal value at position {Pos}.");

            var c = _s[Pos];
            if (c == '\'')
            {
                if (!ParseSingleQuotedString(out var s)) return false;
                isString = true;
                stringVal = s;
                return true;
            }
            if ((c is 't' or 'T') && Pos + 1 < _s.Length && _s[Pos + 1] == '\'')
                return ParseTimestampLiteral(out _);
            if ((c is 'h' or 'H') && Pos + 1 < _s.Length && _s[Pos + 1] == '\'')
            {
                Pos++;
                if (!ParseSingleQuotedString(out var hex)) return false;
                if (hex.Length == 0 || (hex.Length & 1) != 0) return Fail("STIX hex literal must contain a non-empty even number of hex digits.");
                foreach (var hc in hex)
                    if (!((hc is >= '0' and <= '9') || (hc is >= 'a' and <= 'f') || (hc is >= 'A' and <= 'F')))
                        return Fail($"Invalid character '{hc}' in STIX hex literal.");
                return true;
            }
            if ((c is 'b' or 'B') && Pos + 1 < _s.Length && _s[Pos + 1] == '\'')
            {
                Pos++;
                if (!ParseSingleQuotedString(out var b64)) return false;
                if (b64.Length == 0) return Fail("STIX binary literal cannot be empty.");
                Span<byte> scratch = b64.Length <= 512 ? stackalloc byte[512] : new byte[b64.Length];
                if (!Convert.TryFromBase64String(b64, scratch, out _))
                    return Fail("STIX binary literal is not valid base64.");
                return true;
            }
            if (TryConsumeKeyword("true") || TryConsumeKeyword("false")) return true;
            if (c == '-' || char.IsAsciiDigit(c)) return ParseNumber(allowNegative: true);

            return Fail($"Unexpected literal token at position {Pos} in STIX 2.1 pattern.");
        }

        private bool ParseTimestampLiteral(out DateTimeOffset parsed)
        {
            parsed = default;
            if (Pos + 1 >= _s.Length || _s[Pos] is not ('t' or 'T') || _s[Pos + 1] != '\'')
                return Fail($"Expected STIX timestamp literal (t'YYYY-MM-DDTHH:MM:SSZ') at position {Pos}.");
            Pos++;
            if (!ParseSingleQuotedString(out var ts)) return false;
            if (!IsStrictRfc3339Utc(ts) || !DateTimeOffset.TryParse(ts, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out parsed))
                return Fail($"Invalid STIX 2.1 UTC timestamp literal t'{ts}'.");
            return true;
        }

        private static bool IsStrictRfc3339Utc(string ts)
        {
            if (ts.Length < 20 || ts[^1] != 'Z' || ts[4] != '-' || ts[7] != '-' || ts[10] != 'T' || ts[13] != ':' || ts[16] != ':')
                return false;
            for (var i = 0; i < 19; i++)
            {
                if (i is 4 or 7 or 10 or 13 or 16) continue;
                if (!char.IsAsciiDigit(ts[i])) return false;
            }
            if (ts.Length == 20) return true;
            if (ts[19] != '.' || ts.Length < 22) return false;
            for (var i = 20; i < ts.Length - 1; i++)
                if (!char.IsAsciiDigit(ts[i])) return false;
            return true;
        }

        private bool ParseSingleQuotedString(out string value)
        {
            value = "";
            if (AtEnd || _s[Pos] != '\'') return Fail($"Expected single-quoted string at position {Pos}.");
            Pos++;
            var sb = new StringBuilder(32);
            while (Pos < _s.Length)
            {
                var c = _s[Pos++];
                if (c == '\'') { value = sb.ToString(); return true; }
                if (c is '\r' or '\n' or '\0') return Fail($"Unescaped control character in STIX string literal at position {Pos - 1}.");
                if (c == '\\')
                {
                    if (Pos >= _s.Length) return Fail("Unterminated escape sequence in STIX string literal.");
                    var esc = _s[Pos++];
                    if (esc is '\'' or '\\') sb.Append(esc);
                    else { sb.Append('\\'); sb.Append(esc); }
                }
                else sb.Append(c);
            }
            return Fail("Unterminated single-quoted string in STIX 2.1 pattern.");
        }

        private bool ParseInteger(bool allowNegative)
        {
            if (allowNegative && Pos < _s.Length && _s[Pos] == '-') Pos++;
            var start = Pos;
            while (Pos < _s.Length && char.IsAsciiDigit(_s[Pos])) Pos++;
            return Pos > start;
        }

        private bool ParseNumber(bool allowNegative)
        {
            if (!ParseInteger(allowNegative)) return false;
            if (Pos < _s.Length && _s[Pos] == '.')
            {
                Pos++;
                var fracStart = Pos;
                while (Pos < _s.Length && char.IsAsciiDigit(_s[Pos])) Pos++;
                if (Pos == fracStart) return Fail($"Expected fractional digits after '.' at position {Pos}.");
            }
            return true;
        }

        private bool TryConsumeKeyword(string keyword)
        {
            if (Pos + keyword.Length > _s.Length) return false;
            if (!_s.Slice(Pos, keyword.Length).Equals(keyword.AsSpan(), StringComparison.OrdinalIgnoreCase)) return false;
            if (Pos + keyword.Length < _s.Length)
            {
                var next = _s[Pos + keyword.Length];
                if (char.IsAsciiLetterOrDigit(next) || next is '_' or '-' or ':') return false;
            }
            Pos += keyword.Length;
            return true;
        }

        private void CheckSemanticValue(string objectType, string propPath, string value)
        {
            if (FirstSemanticError is not null) return;
            switch (objectType)
            {
                case "ipv4-addr" when propPath == "value":
                    if (!IsValidStrictIpv4OrCidr(value))
                        FirstSemanticError = $"Invalid IPv4 address or CIDR '{value}' in ipv4-addr:value pattern.";
                    break;
                case "ipv6-addr" when propPath == "value":
                    if (!IsValidStrictIpv6OrCidr(value))
                        FirstSemanticError = $"Invalid IPv6 address or CIDR '{value}' in ipv6-addr:value pattern.";
                    break;
                case "file" when propPath == "hashes.md5":
                    if (!IsValidHexHash(value, 32))
                        FirstSemanticError = $"Invalid MD5 hash '{value}' (expected 32 hex characters).";
                    break;
                case "file" when propPath is "hashes.sha-1" or "hashes.sha1":
                    if (!IsValidHexHash(value, 40))
                        FirstSemanticError = $"Invalid SHA-1 hash '{value}' (expected 40 hex characters).";
                    break;
                case "file" when propPath is "hashes.sha-256" or "hashes.sha256":
                    if (!IsValidHexHash(value, 64))
                        FirstSemanticError = $"Invalid SHA-256 hash '{value}' (expected 64 hex characters).";
                    break;
                case "file" when propPath is "hashes.sha-512" or "hashes.sha512":
                    if (!IsValidHexHash(value, 128))
                        FirstSemanticError = $"Invalid SHA-512 hash '{value}' (expected 128 hex characters).";
                    break;
                case "url" when propPath == "value":
                    if (!IsValidUrl(value))
                        FirstSemanticError = $"Invalid URL '{value}' in url:value pattern (expected absolute URI without whitespace).";
                    break;
                case "domain-name" when propPath == "value":
                    if (!IsValidDomain(value))
                        FirstSemanticError = $"Invalid domain name '{value}' in domain-name:value pattern.";
                    break;
                case "email-addr" when propPath == "value":
                    if (!IsValidEmail(value))
                        FirstSemanticError = $"Invalid email address '{value}' in email-addr:value pattern.";
                    break;
                case "mac-addr" when propPath == "value":
                    if (!IsValidMacAddress(value))
                        FirstSemanticError = $"Invalid MAC address '{value}' in mac-addr:value pattern (expected 6 colon-separated hex octets, e.g. 00:11:22:33:44:55).";
                    break;
            }
        }
    }
}
