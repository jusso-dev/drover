using System.Text;
using System.Text.RegularExpressions;

namespace Drover.Core.Services;

/// <summary>
/// Redacts bearer tokens, JWTs, HTTP Basic credentials, OAuth/API secrets (form or JSON), and SAS signatures before error messages are
/// written to logs, JSON output, HTML reports, summaries, or pull request comments.
/// </summary>
public static partial class SecretScrubber
{
    public static string Scrub(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var s = BearerRegex().Replace(text, "Bearer [REDACTED]");
        s = AuthHeaderBasicRegex().Replace(s, "$1Basic [REDACTED]");
        s = StandaloneBasicRegex().Replace(s, m => LooksLikeBasicCredential(m.Groups[1].Value) ? "Basic [REDACTED]" : m.Value);
        s = JwtRegex().Replace(s, "[REDACTED-JWT]");
        s = KeyValueSecretRegex().Replace(s, "$1$2[REDACTED]");
        s = SasSigRegex().Replace(s, "$1[REDACTED]");
        return s;
    }

    private static bool LooksLikeBasicCredential(string candidate)
    {
        if (candidate.Length < 8 || candidate.Length % 4 != 0) return false;
        try
        {
            var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(candidate));
            var colon = decoded.IndexOf(':');
            if (colon <= 0 || colon >= decoded.Length - 1) return false;
            foreach (var ch in decoded)
                if (char.IsControl(ch)) return false;
            return true;
        }
        catch { return false; }
    }

    [GeneratedRegex(@"\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*", RegexOptions.IgnoreCase)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(@"(?i)(\bAuthorization\s*[:=]\s*\\?[""']?\s*)Basic\s+[A-Za-z0-9+/]{8,}={0,2}")]
    private static partial Regex AuthHeaderBasicRegex();

    [GeneratedRegex(@"\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?=$|[^A-Za-z0-9+/=])", RegexOptions.IgnoreCase)]
    private static partial Regex StandaloneBasicRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)((?:client_secret|access_token|refresh_token|id_token|client_assertion|api_key|apikey)(?:\\?[""'])?)(\s*[:=]\s*\\?[""']?)([^""'\s\\&,;}{()]{6,})(?=$|[""'\s\\&,;}{])")]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"(?i)((?:[?&]|\\u0026)(?:sig|sv_sig)=)([^&\s""'\\]+)")]
    private static partial Regex SasSigRegex();
}
