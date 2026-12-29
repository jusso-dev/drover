using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

public sealed class TaxiiClient(HttpClient? httpClient = null, int maxRetries = 3, TimeSpan? baseRetryDelay = null) : IDisposable
{
    private readonly HttpClient _http = httpClient ?? DroverInternal.CreateHttpClient(TimeSpan.FromSeconds(60));
    private readonly bool _ownsHttp = httpClient is null;
    private readonly int _maxRetries = Math.Max(0, maxRetries);
    private readonly TimeSpan _baseRetryDelay = baseRetryDelay ?? TimeSpan.FromMilliseconds(500);
    private readonly TimeSpan _maxRetryDelay = TimeSpan.FromSeconds(30);

    public async Task<List<ThreatIntelIndicator>> PullCollectionAsync(ThreatIntelSourceConfig config, ThreatIntelParseOptions options, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(config.CollectionUrl))
            throw new ArgumentException("TAXII 2.1 collectionUrl is required.", nameof(config));
        if (!Uri.TryCreate(config.CollectionUrl.Trim(), UriKind.Absolute, out var parsedUri) ||
            (!parsedUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) &&
             !(parsedUri.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase) && parsedUri.IsLoopback)))
            throw new ArgumentException($"TAXII 2.1 collectionUrl must use https (got '{config.CollectionUrl}').", nameof(config));

        var rawTrimmed = config.CollectionUrl.Trim();
        var hIdx = rawTrimmed.IndexOf('#');
        if (hIdx >= 0) rawTrimmed = rawTrimmed[..hIdx];
        var qIdx = rawTrimmed.IndexOf('?');
        var pathPart = (qIdx >= 0 ? rawTrimmed[..qIdx] : rawTrimmed).TrimEnd('/');
        var existingQuery = qIdx >= 0 ? rawTrimmed[(qIdx + 1)..].TrimStart('&') : "";
        if (pathPart.EndsWith("/objects", StringComparison.OrdinalIgnoreCase)) pathPart += "/";
        else pathPart += "/objects/";
        var baseUri = string.IsNullOrEmpty(existingQuery) ? pathPart : $"{pathPart}?{existingQuery}";

        var results = new List<ThreatIntelIndicator>();
        string? nextCursor = null;
        var seenCursors = new HashSet<string>(StringComparer.Ordinal);
        var limit = config.MaxObjects > 0 ? config.MaxObjects : 10_000;

        for (var pages = 0; pages < 100 && results.Count < limit; pages++)
        {
            var qs = new List<string>(3);
            if (config.AddedAfter.HasValue) qs.Add($"added_after={Uri.EscapeDataString(config.AddedAfter.Value.UtcDateTime.ToString("O", CultureInfo.InvariantCulture))}");
            if (!string.IsNullOrWhiteSpace(nextCursor)) qs.Add($"next={Uri.EscapeDataString(nextCursor)}");
            qs.Add("match[type]=indicator");
            var sep = baseUri.Contains('?') ? "&" : "?";
            var url = $"{baseUri}{sep}{string.Join("&", qs)}";

            using var resp = await SendWithRetryAsync(url, config, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
                throw new InvalidOperationException($"TAXII 2.1 pull failed with HTTP {(int)resp.StatusCode} from '{StripQuery(url)}': {(body.Length > 300 ? body[..300] : body)}");

            JsonDocument doc;
            try { doc = JsonDocument.Parse(body); }
            catch (JsonException ex) { throw new InvalidOperationException($"TAXII 2.1 response from '{StripQuery(url)}' was not valid JSON: {ex.Message}", ex); }
            using (doc)
            {
                results.AddRange(ThreatIntelParser.ParseStixRoot(doc.RootElement, options));
                var hasMore = doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("more", out var mp) && mp.ValueKind == JsonValueKind.True;
                nextCursor = doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("next", out var np)
                    ? (np.ValueKind == JsonValueKind.String ? np.GetString() : np.ValueKind == JsonValueKind.Number ? np.GetRawText() : null)
                    : null;
                if (!hasMore || string.IsNullOrWhiteSpace(nextCursor) || !seenCursors.Add(nextCursor)) break;
            }
        }

        var deduped = ThreatIntelParser.Deduplicate(results);
        return deduped.Count > limit ? deduped.Take(limit).ToList() : deduped;
    }

    private static string StripQuery(string url) => Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.GetLeftPart(UriPartial.Path) : url.Split('?')[0];

    private async Task<HttpResponseMessage> SendWithRetryAsync(string url, ThreatIntelSourceConfig config, CancellationToken ct)
    {
        var origin = new Uri(url);
        var currentUrl = url;
        var redirects = 0;
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, currentUrl);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/taxii+json") { Parameters = { new NameValueHeaderValue("version", "2.1") } });
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            ApplyAuth(req, config);

            HttpResponseMessage resp;
            try { resp = await DroverInternal.SendAsync(_http, req, ct); }
            catch (Exception ex) when ((ex is HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested)) && attempt < _maxRetries)
            {
                var delay = TimeSpan.FromMilliseconds(Math.Min(_maxRetryDelay.TotalMilliseconds, _baseRetryDelay.TotalMilliseconds * (1 << attempt)));
                if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
                continue;
            }

            if (resp.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.SeeOther or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect
                && resp.Headers.Location is { } loc && redirects < 3)
            {
                var next = loc.IsAbsoluteUri ? loc.AbsoluteUri : new Uri(new Uri(currentUrl), loc).AbsoluteUri;
                resp.Dispose();
                DroverInternal.EnsureAllowedEndpoint(origin, next, "TAXII redirect");
                currentUrl = next;
                redirects++;
                attempt--;
                continue;
            }

            var transient = resp.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout || (int)resp.StatusCode >= 500;
            if (transient && attempt < _maxRetries)
            {
                var delay = SentinelRestClient.ResolveRetryDelay(resp.Headers, _maxRetryDelay)
                    ?? TimeSpan.FromMilliseconds(Math.Min(_maxRetryDelay.TotalMilliseconds, _baseRetryDelay.TotalMilliseconds * (1 << attempt)));
                resp.Dispose();
                if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
                continue;
            }
            return resp;
        }
    }

    private static void ApplyAuth(HttpRequestMessage req, ThreatIntelSourceConfig config)
    {
        if (!string.IsNullOrWhiteSpace(config.ApiKeyEnv) && Environment.GetEnvironmentVariable(config.ApiKeyEnv) is { Length: > 0 } apiKey)
        {
            if (apiKey.IndexOfAny(['\r', '\n']) >= 0)
                throw new InvalidOperationException($"TAXII credential in environment variable '{config.ApiKeyEnv}' must not contain CR/LF characters.");
            var header = string.IsNullOrWhiteSpace(config.ApiKeyHeader) ? "Authorization" : config.ApiKeyHeader;
            if (header.IndexOfAny(['\r', '\n']) >= 0)
                throw new ArgumentException($"Invalid TAXII apiKeyHeader '{header}'.", nameof(config));
            if (header.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
            {
                if (apiKey.Contains(' '))
                {
                    if (!AuthenticationHeaderValue.TryParse(apiKey, out var parsedAuth))
                        throw new InvalidOperationException($"TAXII Authorization value in environment variable '{config.ApiKeyEnv}' is not a valid HTTP Authorization header.");
                    req.Headers.Authorization = parsedAuth;
                }
                else req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            }
            else req.Headers.TryAddWithoutValidation(header, apiKey);
        }
        else if (!string.IsNullOrWhiteSpace(config.UsernameEnv) && !string.IsNullOrWhiteSpace(config.PasswordEnv) &&
                 Environment.GetEnvironmentVariable(config.UsernameEnv) is { Length: > 0 } user &&
                 Environment.GetEnvironmentVariable(config.PasswordEnv) is { } pass)
        {
            if (user.Contains(':'))
                throw new InvalidOperationException($"TAXII username in environment variable '{config.UsernameEnv}' must not contain ':'.");
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}")));
        }
    }

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }
}
