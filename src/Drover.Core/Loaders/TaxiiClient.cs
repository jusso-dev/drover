using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

/// <summary>
/// TAXII 2.1 collection pull client supporting pagination (next/more), added_after filtering,
/// HTTP Basic auth, and API key headers via environment variables (never hardcoded secrets).
/// </summary>
public sealed class TaxiiClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly ThreatIntelParser _parser = new();

    public TaxiiClient(HttpClient? httpClient = null)
    {
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            _ownsHttp = true;
        }
    }

    public async Task<List<ThreatIntelIndicator>> PullCollectionAsync(
        ThreatIntelSourceConfig config,
        ThreatIntelParseOptions options,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(config.CollectionUrl))
        {
            throw new ArgumentException("TAXII 2.1 collectionUrl is required.", nameof(config));
        }

        var baseUri = config.CollectionUrl.TrimEnd('/');
        if (!baseUri.EndsWith("/objects", StringComparison.OrdinalIgnoreCase))
        {
            baseUri += "/objects/";
        }

        var results = new List<ThreatIntelIndicator>();
        string? nextCursor = null;
        var pages = 0;

        while (pages < 100 && results.Count < Math.Max(1, config.MaxObjects))
        {
            var queryParts = new List<string>();
            if (config.AddedAfter.HasValue)
            {
                queryParts.Add($"added_after={Uri.EscapeDataString(config.AddedAfter.Value.UtcDateTime.ToString("O"))}");
            }
            if (!string.IsNullOrWhiteSpace(nextCursor))
            {
                queryParts.Add($"next={Uri.EscapeDataString(nextCursor)}");
            }
            queryParts.Add("match[type]=indicator");

            var url = queryParts.Count > 0 ? $"{baseUri}?{string.Join("&", queryParts)}" : baseUri;

            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/taxii+json")
            {
                Parameters = { new NameValueHeaderValue("version", "2.1") }
            });
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            ApplyAuthentication(req, config);

            using var resp = await _http.SendAsync(req, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);
            if (!resp.IsSuccessStatusCode)
            {
                throw new InvalidOperationException(
                    $"TAXII 2.1 pull failed with HTTP {(int)resp.StatusCode} from '{url}': {(body.Length > 300 ? body[..300] : body)}");
            }

            var parsed = _parser.ParseContent(body, "Stix", options);
            results.AddRange(parsed);
            pages++;

            using var doc = JsonDocument.Parse(body);
            var hasMore = doc.RootElement.TryGetProperty("more", out var moreProp) && moreProp.ValueKind == JsonValueKind.True;
            nextCursor = doc.RootElement.TryGetProperty("next", out var nextProp) ? nextProp.GetString() : null;
            if (!hasMore || string.IsNullOrWhiteSpace(nextCursor))
            {
                break;
            }
        }

        if (results.Count > config.MaxObjects && config.MaxObjects > 0)
        {
            return results.Take(config.MaxObjects).ToList();
        }

        return results;
    }

    private static void ApplyAuthentication(HttpRequestMessage req, ThreatIntelSourceConfig config)
    {
        if (!string.IsNullOrWhiteSpace(config.ApiKeyEnv))
        {
            var apiKey = Environment.GetEnvironmentVariable(config.ApiKeyEnv);
            if (!string.IsNullOrWhiteSpace(apiKey))
            {
                var headerName = string.IsNullOrWhiteSpace(config.ApiKeyHeader) ? "Authorization" : config.ApiKeyHeader;
                if (headerName.Equals("Authorization", StringComparison.OrdinalIgnoreCase))
                {
                    req.Headers.Authorization = apiKey.Contains(' ')
                        ? AuthenticationHeaderValue.Parse(apiKey)
                        : new AuthenticationHeaderValue("Bearer", apiKey);
                }
                else
                {
                    req.Headers.TryAddWithoutValidation(headerName, apiKey);
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(config.UsernameEnv) && !string.IsNullOrWhiteSpace(config.PasswordEnv))
        {
            var user = Environment.GetEnvironmentVariable(config.UsernameEnv);
            var pass = Environment.GetEnvironmentVariable(config.PasswordEnv);
            if (!string.IsNullOrWhiteSpace(user) && pass is not null)
            {
                var creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
                req.Headers.Authorization = new AuthenticationHeaderValue("Basic", creds);
            }
        }
    }

    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
