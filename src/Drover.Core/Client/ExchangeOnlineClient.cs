using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Polly;
using Polly.Retry;

namespace Drover.Core.Client;

public interface IExchangeOnlineClient
{
    ExchangeTenantTarget Target { get; }
    Task<List<ExchangeBlockItemInfo>> ListBlockedSendersAsync(string listType = "Sender", CancellationToken ct = default);
    Task<List<ExchangeBlockItemInfo>> BlockSendersAsync(IEnumerable<ExchangeBlockEntry> entries, CancellationToken ct = default);
    Task RemoveBlockedSendersAsync(IEnumerable<string> entries, string listType = "Sender", CancellationToken ct = default);
}

public sealed class ExchangeApiException(HttpStatusCode statusCode, string url, string responseBody, string? hint = null)
    : Exception(FormatMessage(statusCode, url, responseBody, hint))
{
    public HttpStatusCode StatusCode { get; } = statusCode;
    public string Url { get; } = url;
    public string ResponseBody { get; } = responseBody;

    internal static string FormatMessage(HttpStatusCode statusCode, string url, string responseBody, string? hint = null)
    {
        var summary = TryExtractError(responseBody);
        var safeSummary = Services.SecretScrubber.Scrub(string.IsNullOrWhiteSpace(summary) ? responseBody : summary);
        if (string.IsNullOrWhiteSpace(summary) && safeSummary.Length > 800)
            safeSummary = safeSummary[..800] + "...";
        var safeUrl = Services.SecretScrubber.Scrub(url);
        return $"Exchange Online Admin API returned HTTP {(int)statusCode} ({statusCode}) for {safeUrl}: {safeSummary}{(string.IsNullOrWhiteSpace(hint) ? "" : hint)}";
    }

    private static string? TryExtractError(string body)
    {
        if (string.IsNullOrWhiteSpace(body) || !body.AsSpan().TrimStart().StartsWith("{")) return null;
        try
        {
            if (JsonNode.Parse(body) is not JsonObject root) return null;
            var err = root["error"] as JsonObject ?? root;
            var code = err["code"] is JsonValue cv && cv.TryGetValue<string>(out var cs) ? cs : null;
            var msg = err["message"] is JsonValue mv && mv.TryGetValue<string>(out var ms) ? ms : null;
            if (string.IsNullOrWhiteSpace(code) && string.IsNullOrWhiteSpace(msg)) return null;
            return !string.IsNullOrWhiteSpace(code) && !string.IsNullOrWhiteSpace(msg) ? $"[{code}] {msg}" : msg ?? $"[{code}]";
        }
        catch { return null; }
    }
}

public sealed class ExchangeOnlineRestClient : IExchangeOnlineClient, IDisposable
{
    public const int DefaultBatchSize = 50;
    public const int MaxNotesLength = 255;

    private static readonly MediaTypeWithQualityHeaderValue JsonAccept = new("application/json");
    private static readonly ProductInfoHeaderValue UserAgent = new("Drover-Exchange", "0.4.0");

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly IAccessTokenProvider _tokenProvider;
    private readonly SentinelClientOptions _options;
    private readonly ResiliencePipeline<HttpResponseMessage> _retryPipeline;
    private readonly Uri _endpointUri;

    public ExchangeTenantTarget Target { get; }

    public ExchangeOnlineRestClient(ExchangeTenantTarget target, IAccessTokenProvider tokenProvider, HttpClient? httpClient = null, SentinelClientOptions? options = null)
    {
        Target = target ?? throw new ArgumentNullException(nameof(target));
        _tokenProvider = tokenProvider ?? throw new ArgumentNullException(nameof(tokenProvider));
        _options = options ?? new SentinelClientOptions();
        _ownsHttp = httpClient is null;
        _http = httpClient ?? DroverInternal.CreateHttpClient(_options.HttpTimeout);
        _endpointUri = new Uri(Target.AdminApiEndpoint);
        _retryPipeline = _options.MaxRetries <= 0 ? ResiliencePipeline<HttpResponseMessage>.Empty : new ResiliencePipelineBuilder<HttpResponseMessage>().AddRetry(new RetryStrategyOptions<HttpResponseMessage>
        {
            MaxRetryAttempts = _options.MaxRetries,
            BackoffType = DelayBackoffType.Exponential,
            UseJitter = true,
            Delay = _options.BaseRetryDelay,
            MaxDelay = _options.MaxRetryDelay,
            ShouldHandle = new PredicateBuilder<HttpResponseMessage>()
                .Handle<HttpRequestException>()
                .Handle<TaskCanceledException>(ex => !ex.CancellationToken.IsCancellationRequested)
                .HandleResult(r => r.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout || (int)r.StatusCode >= 500),
            DelayGenerator = args => new ValueTask<TimeSpan?>(SentinelRestClient.ResolveRetryDelay(args.Outcome.Result?.Headers, _options.MaxRetryDelay)),
            OnRetry = args => { args.Outcome.Result?.Dispose(); return default; }
        }).Build();
    }

    private string InvokeCommandUrl =>
        $"{Target.AdminApiEndpoint}/adminapi/beta/{Uri.EscapeDataString(Target.ResolvedTenantSegment)}/InvokeCommand";

    public async Task<List<ExchangeBlockItemInfo>> ListBlockedSendersAsync(string listType = "Sender", CancellationToken ct = default)
    {
        EnsureTargetConfigured();
        var lt = ExchangeDomainLoader.NormalizeListType(listType);
        var payload = new JsonObject
        {
            ["CmdletInput"] = new JsonObject
            {
                ["CmdletName"] = "Get-TenantAllowBlockListItems",
                ["Parameters"] = new JsonObject
                {
                    ["ListType"] = lt,
                    ["Block"] = true
                }
            }
        };

        var items = new List<ExchangeBlockItemInfo>();
        // An empty block list is an answer without entries. No answer at all says nothing about what is blocked.
        var first = await PostInvokeCommandAsync(InvokeCommandUrl, payload, ct) ?? throw EmptyPage(lt, 1);
        AppendItems(first, lt, items);

        var nextLink = Str(first, "@odata.nextLink");
        var visited = new HashSet<string>(StringComparer.Ordinal);
        for (var pageNum = 0; !string.IsNullOrWhiteSpace(nextLink); pageNum++)
        {
            var resolvedNext = nextLink.StartsWith('/') && !nextLink.StartsWith("//", StringComparison.Ordinal)
                ? (Uri.TryCreate(_endpointUri, nextLink, out var rel) ? rel.AbsoluteUri : nextLink)
                : nextLink;
            DroverInternal.EnsureAllowedEndpoint(_endpointUri, resolvedNext, "Exchange pagination");
            if (!visited.Add(resolvedNext)) throw DroverInternal.RepeatedPage($"The Exchange {lt} block list");
            if (pageNum >= DroverInternal.MaxPages) throw DroverInternal.TooManyPages($"The Exchange {lt} block list");
            var page = await GetJsonAsync(resolvedNext, ct) ?? throw EmptyPage(lt, pageNum + 2);
            AppendItems(page, lt, items);
            nextLink = Str(page, "@odata.nextLink");
        }
        return items;
    }

    private static InvalidOperationException EmptyPage(string listType, int page) =>
        new($"The Exchange {listType} block list could not be read in full: page {page} came back empty. Try again.");

    public async Task<List<ExchangeBlockItemInfo>> BlockSendersAsync(IEnumerable<ExchangeBlockEntry> entries, CancellationToken ct = default)
    {
        EnsureTargetConfigured();
        var list = entries.Where(e => !e.Remove && !string.IsNullOrWhiteSpace(e.Value)).ToList();
        if (list.Count == 0) return [];

        var created = new List<ExchangeBlockItemInfo>();
        // Group by (ListType, Notes, ExpirationDate) so every batch carries exact metadata
        var groups = list.GroupBy(e => (
            ListType: ExchangeDomainLoader.NormalizeListType(e.ListType),
            Notes: TruncateNotes(e.Notes),
            Expiration: e.ExpirationDate?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) ?? ""));

        foreach (var group in groups)
        {
            var allValues = group.Select(e => e.Value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            for (var i = 0; i < allValues.Count; i += DefaultBatchSize)
            {
                var chunk = allValues.GetRange(i, Math.Min(DefaultBatchSize, allValues.Count - i));
                var parameters = new JsonObject
                {
                    ["ListType"] = group.Key.ListType,
                    ["Block"] = true,
                    ["Entries"] = DroverInternal.ToJsonArray(chunk)
                };
                if (!string.IsNullOrWhiteSpace(group.Key.Notes)) parameters["Notes"] = group.Key.Notes;
                if (string.IsNullOrEmpty(group.Key.Expiration)) parameters["NoExpiration"] = true;
                else parameters["ExpirationDate"] = group.Key.Expiration;

                var payload = new JsonObject
                {
                    ["CmdletInput"] = new JsonObject
                    {
                        ["CmdletName"] = "New-TenantAllowBlockListItems",
                        ["Parameters"] = parameters
                    }
                };
                var resp = await PostInvokeCommandAsync(InvokeCommandUrl, payload, ct);
                AppendItems(resp, group.Key.ListType, created);
            }
        }
        return created;
    }

    public async Task RemoveBlockedSendersAsync(IEnumerable<string> entries, string listType = "Sender", CancellationToken ct = default)
    {
        EnsureTargetConfigured();
        var lt = ExchangeDomainLoader.NormalizeListType(listType);
        var values = entries.Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => v.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (values.Count == 0) return;

        for (var i = 0; i < values.Count; i += DefaultBatchSize)
        {
            var chunk = values.GetRange(i, Math.Min(DefaultBatchSize, values.Count - i));
            var payload = new JsonObject
            {
                ["CmdletInput"] = new JsonObject
                {
                    ["CmdletName"] = "Remove-TenantAllowBlockListItems",
                    ["Parameters"] = new JsonObject
                    {
                        ["ListType"] = lt,
                        ["Entries"] = DroverInternal.ToJsonArray(chunk)
                    }
                }
            };
            await PostInvokeCommandAsync(InvokeCommandUrl, payload, ct);
        }
    }

    private void EnsureTargetConfigured()
    {
        if (!Target.IsConfigured)
            throw new InvalidOperationException("Exchange Online target is not configured. Provide --tenant <tenant-id-or-domain> (or set EXCHANGE_TENANT_ID / AZURE_TENANT_ID).");
    }

    private static string TruncateNotes(string? notes)
    {
        if (string.IsNullOrWhiteSpace(notes)) return "";
        var t = notes.Trim();
        return t.Length <= MaxNotesLength ? t : t[..MaxNotesLength];
    }

    private static void AppendItems(JsonObject? response, string defaultListType, List<ExchangeBlockItemInfo> output)
    {
        if (response?["value"] is not JsonArray arr) return;
        foreach (var node in arr.OfType<JsonObject>())
        {
            var value = Str(node, "Value") ?? Str(node, "Entry") ?? "";
            if (string.IsNullOrWhiteSpace(value)) continue;
            DateTimeOffset? exp = null;
            if (Str(node, "ExpirationDate") is { Length: > 0 } es && DateTimeOffset.TryParse(es, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
                exp = parsed.ToUniversalTime();
            var sysManaged = Bool(node, "SysManaged") ?? false;
            output.Add(new ExchangeBlockItemInfo
            {
                Identity = Str(node, "Identity") ?? "",
                Value = value,
                ListType = Str(node, "ListType") ?? defaultListType,
                Action = Str(node, "Action") ?? "Block",
                ExpirationDate = exp,
                Notes = Str(node, "Notes"),
                SysManaged = sysManaged
            });
        }
    }

    private static string? Str(JsonObject obj, string key)
    {
        if (obj.TryGetPropertyValue(key, out var val) && val is JsonValue jv && jv.TryGetValue<string>(out var s)) return s;
        foreach (var (k, v) in obj)
            if (k.Equals(key, StringComparison.OrdinalIgnoreCase) && v is JsonValue jv2 && jv2.TryGetValue<string>(out var s2))
                return s2;
        return null;
    }

    private static bool? Bool(JsonObject obj, string key)
    {
        static bool? TryRead(JsonNode? n) => n is JsonValue jv
            ? (jv.TryGetValue<bool>(out var b) ? b : jv.TryGetValue<string>(out var s) && bool.TryParse(s, out var bs) ? bs : null)
            : null;
        if (obj.TryGetPropertyValue(key, out var val)) return TryRead(val);
        foreach (var (k, v) in obj)
            if (k.Equals(key, StringComparison.OrdinalIgnoreCase)) return TryRead(v);
        return null;
    }

    private Task<JsonObject?> PostInvokeCommandAsync(string url, JsonObject payload, CancellationToken ct) =>
        SendJsonAsync(HttpMethod.Post, url, payload, ct);

    private Task<JsonObject?> GetJsonAsync(string url, CancellationToken ct) =>
        SendJsonAsync(HttpMethod.Get, url, null, ct);

    private async Task<JsonObject?> SendJsonAsync(HttpMethod method, string url, JsonNode? body, CancellationToken ct)
    {
        var scope = Target.TokenScope;
        var jsonText = body?.ToJsonString();

        async Task<HttpResponseMessage> ExecuteOnceAsync(CancellationToken token)
        {
            var accessToken = await _tokenProvider.GetAccessTokenAsync(scope, token).ConfigureAwait(false);
            using var req = new HttpRequestMessage(method, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
            req.Headers.Accept.Add(JsonAccept);
            req.Headers.UserAgent.Add(UserAgent);
            if (!string.IsNullOrWhiteSpace(Target.Organization))
            {
                var org = Target.Organization.Trim();
                if (org.IndexOfAny(['\r', '\n']) >= 0)
                    throw new InvalidOperationException("Exchange Online Organization value contains invalid control characters.");
                req.Headers.TryAddWithoutValidation("X-AnchorMailbox", $"UPN:SystemMailbox{{bb558c35-97f1-4cb9-8ff7-d53741dc928c}}@{org}");
            }
            if (jsonText is not null) req.Content = new StringContent(jsonText, Encoding.UTF8, "application/json");
            return await DroverInternal.SendAsync(_http, req, token).ConfigureAwait(false);
        }

        var response = await _retryPipeline.ExecuteAsync(async token => await ExecuteOnceAsync(token), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            response.Dispose();
            _tokenProvider.InvalidateToken(scope);
            response = await _retryPipeline.ExecuteAsync(async token => await ExecuteOnceAsync(token), ct).ConfigureAwait(false);
        }

        using (response)
        {
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                var hint = response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                    ? " Verify the app/identity has Office 365 Exchange Online 'Exchange.ManageAsApp' permission with admin consent and an Exchange RBAC role (e.g. 'Tenant AllowBlockList Manager' or 'Exchange Administrator')."
                    : "";
                throw new ExchangeApiException(response.StatusCode, url, text, hint);
            }
            if (string.IsNullOrWhiteSpace(text)) return null;
            try { return JsonNode.Parse(text) as JsonObject; }
            catch (System.Text.Json.JsonException ex)
            {
                throw new InvalidOperationException($"Exchange Online Admin API returned invalid JSON for {url}: {ex.Message}", ex);
            }
        }
    }

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }
}

public sealed class InMemoryExchangeOnlineClient : IExchangeOnlineClient
{
    private readonly Lock _gate = new();
    public ExchangeTenantTarget Target { get; }
    public List<ExchangeBlockItemInfo> BlockedItems { get; } = [];
    public List<string> WriteCalls { get; } = [];
    public HashSet<string> FailOnValues { get; } = new(StringComparer.OrdinalIgnoreCase);

    public InMemoryExchangeOnlineClient(string tenantId = "contoso.onmicrosoft.com") =>
        Target = new() { TenantId = tenantId, Organization = tenantId };

    public Task<List<ExchangeBlockItemInfo>> ListBlockedSendersAsync(string listType = "Sender", CancellationToken ct = default)
    {
        var lt = ExchangeDomainLoader.NormalizeListType(listType);
        lock (_gate)
            return Task.FromResult(BlockedItems.Where(i => i.ListType.Equals(lt, StringComparison.OrdinalIgnoreCase)).ToList());
    }

    public Task<List<ExchangeBlockItemInfo>> BlockSendersAsync(IEnumerable<ExchangeBlockEntry> entries, CancellationToken ct = default)
    {
        var added = new List<ExchangeBlockItemInfo>();
        lock (_gate)
        {
            foreach (var entry in entries)
            {
                WriteCalls.Add($"Block:{entry.ListType}:{entry.Value}");
                if (FailOnValues.Contains(entry.Value))
                    throw new ExchangeApiException(HttpStatusCode.BadRequest, "in-memory", $"Simulated Exchange TABL rejection for '{entry.Value}'.");
                BlockedItems.RemoveAll(i => i.ListType.Equals(entry.ListType, StringComparison.OrdinalIgnoreCase) && i.Value.Equals(entry.Value, StringComparison.OrdinalIgnoreCase));
                var item = new ExchangeBlockItemInfo
                {
                    Identity = DeterministicGuid.FromString($"exo-tabl:{entry.ListType}:{entry.Value}").ToString(),
                    Value = entry.Value,
                    ListType = entry.ListType,
                    Action = "Block",
                    ExpirationDate = entry.ExpirationDate,
                    Notes = entry.Notes
                };
                BlockedItems.Add(item);
                added.Add(item);
            }
        }
        return Task.FromResult(added);
    }

    public Task RemoveBlockedSendersAsync(IEnumerable<string> entries, string listType = "Sender", CancellationToken ct = default)
    {
        var lt = ExchangeDomainLoader.NormalizeListType(listType);
        lock (_gate)
        {
            foreach (var val in entries)
            {
                WriteCalls.Add($"Remove:{lt}:{val}");
                if (FailOnValues.Contains(val))
                    throw new ExchangeApiException(HttpStatusCode.BadRequest, "in-memory", $"Simulated Exchange TABL removal rejection for '{val}'.");
                BlockedItems.RemoveAll(i => i.ListType.Equals(lt, StringComparison.OrdinalIgnoreCase) && i.Value.Equals(val, StringComparison.OrdinalIgnoreCase));
            }
        }
        return Task.CompletedTask;
    }
}
