using System.Text.RegularExpressions;

namespace Drover.Core.Services;

/// <summary>
/// Redacts bearer tokens, JWTs, basic credentials, OAuth client secrets, and SAS signatures before error messages are written to logs,
/// JSON output, HTML reports, summaries, or pull request comments.
/// </summary>
public static partial class SecretScrubber
{
    public static string Scrub(string? text)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var s = BearerRegex().Replace(text, "Bearer [REDACTED]");
        s = BasicRegex().Replace(s, "Basic [REDACTED]");
        s = JwtRegex().Replace(s, "[REDACTED-JWT]");
        s = KeyValueSecretRegex().Replace(s, "$1$2[REDACTED]");
        s = SasSigRegex().Replace(s, "$1[REDACTED]");
        return s;
    }

    [GeneratedRegex(@"\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*", RegexOptions.IgnoreCase)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(@"\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}", RegexOptions.IgnoreCase)]
    private static partial Regex BasicRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"(?i)(client_secret|access_token|refresh_token|id_token|client_assertion|api_key|apikey)(\s*[:=]\s*[""']?)([^""'\s&,;}{]{6,})")]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"(?i)([?&](?:sig|sv_sig)=)([^&\s""']+)")]
    private static partial Regex SasSigRegex();
}
