using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Drover.Core.Models;

namespace Drover.Core.Client;

/// <summary>Minimal blob store used for backups. Implementations: Azure Blob Storage (Entra ID auth) and a local directory.</summary>
public interface IBlobStore
{
    string Describe(string name);
    Task UploadAsync(string name, byte[] content, string contentType, CancellationToken ct = default);
    Task<byte[]> DownloadAsync(string name, CancellationToken ct = default);
    Task<List<BlobItemInfo>> ListAsync(string prefix, CancellationToken ct = default);
    Task DeleteAsync(string name, CancellationToken ct = default);
}

/// <summary>
/// Azure Blob Storage over REST with an Entra ID bearer token (scope <c>https://storage.azure.com/.default</c>).
/// No account keys or SAS tokens: the caller needs <b>Storage Blob Data Contributor</b> (backup) or <b>Reader</b> (restore) on the container.
/// </summary>
public sealed partial class AzureBlobStore : IBlobStore, IDisposable
{
    private const string ApiVersion = "2023-11-03";
    private readonly HttpClient _http; private readonly bool _ownsHttp; private readonly IAccessTokenProvider _tokens;
    private readonly Uri _containerUri; private readonly string _scope;

    public AzureBlobStore(Uri containerUri, IAccessTokenProvider tokens, HttpClient? http = null)
    {
        if (!containerUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Blob container URL must use https.", nameof(containerUri));
        _containerUri = new Uri(containerUri.GetLeftPart(UriPartial.Path).TrimEnd('/'));
        _tokens = tokens; _ownsHttp = http is null; _http = http ?? DroverInternal.CreateHttpClient(TimeSpan.FromMinutes(10));
        _scope = "https://storage.azure.com/.default";
    }

    /// <summary>Builds the container URL from an account name (public or US Gov cloud) or accepts a full endpoint.</summary>
    public static Uri BuildContainerUri(string accountOrEndpoint, string container, string? managementEndpoint = null)
    {
        if (!ContainerNameRegex().IsMatch(container)) throw new ArgumentException($"Invalid blob container name '{container}' (3-63 lowercase letters, digits, hyphens).");
        if (accountOrEndpoint.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(accountOrEndpoint, UriKind.Absolute, out var ep))
                throw new ArgumentException($"Invalid blob endpoint URL '{accountOrEndpoint}'.", nameof(accountOrEndpoint));
            if (!string.IsNullOrEmpty(ep.Query) || !string.IsNullOrEmpty(ep.Fragment))
                throw new ArgumentException("Blob endpoint URL must not include a query string (SAS token) or fragment.", nameof(accountOrEndpoint));
            return new Uri($"{ep.GetLeftPart(UriPartial.Path).TrimEnd('/')}/{container}");
        }
        if (!AccountNameRegex().IsMatch(accountOrEndpoint)) throw new ArgumentException($"Invalid storage account name '{accountOrEndpoint}' (3-24 lowercase letters and digits).");
        var suffix = managementEndpoint?.Contains("usgov", StringComparison.OrdinalIgnoreCase) == true ? "core.usgovcloudapi.net" : managementEndpoint?.Contains("china", StringComparison.OrdinalIgnoreCase) == true ? "core.chinacloudapi.cn" : "core.windows.net";
        return new Uri($"https://{accountOrEndpoint}.blob.{suffix}/{container}");
    }

    /// <summary>Splits <c>https://acct.blob.core.windows.net/container/path/to/blob.zip</c> into (container URL, blob name).</summary>
    public static (Uri Container, string BlobName) ParseBlobUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u))
            throw new ArgumentException($"Invalid blob URL '{url}'.", nameof(url));
        if (!u.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Blob URL must use https.", nameof(url));
        if (!string.IsNullOrEmpty(u.Query) || !string.IsNullOrEmpty(u.Fragment))
            throw new ArgumentException("Blob URLs with query strings (SAS tokens) or fragments are not accepted; Drover authenticates with Entra ID.", nameof(url));
        var segs = u.AbsolutePath.Trim('/').Split('/', 2);
        if (segs.Length < 2 || string.IsNullOrWhiteSpace(segs[1])) throw new ArgumentException($"Blob URL '{url}' must include a container and blob name.", nameof(url));
        var blobName = ValidateBlobName(Uri.UnescapeDataString(segs[1]));
        return (new Uri($"{u.Scheme}://{u.Authority}/{segs[0]}"), blobName);
    }

    public string Describe(string name) => $"{_containerUri}/{ValidateBlobName(name)}";
    private Uri BlobUri(string name) => new($"{_containerUri}/{string.Join('/', ValidateBlobName(name).Split('/').Select(Uri.EscapeDataString))}");

    private static string ValidateBlobName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Contains('\0') || name.Contains('\\') || name.Contains('?') || name.Contains('#') || name.StartsWith('/') || name.EndsWith('/'))
            throw new ArgumentException($"Invalid blob name '{name}'.", nameof(name));
        foreach (var seg in name.Split('/'))
            if (seg.Length == 0 || seg is "." or "..")
                throw new ArgumentException($"Invalid blob name '{name}' (contains empty or traversal path segment).", nameof(name));
        return name;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, Uri uri, CancellationToken ct, Action<HttpRequestMessage>? configure = null, bool allowNotFound = false)
    {
        var maxDelay = TimeSpan.FromSeconds(30);
        var refreshedToken = false;
        for (var attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(method, uri);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await _tokens.GetAccessTokenAsync(_scope, ct));
            req.Headers.Add("x-ms-version", ApiVersion); req.Headers.Add("x-ms-date", DateTimeOffset.UtcNow.ToString("R", CultureInfo.InvariantCulture));
            configure?.Invoke(req);
            HttpResponseMessage resp;
            try { resp = await DroverInternal.SendAsync(_http, req, ct); }
            catch (Exception ex) when ((ex is HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested)) && attempt < 3)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500 * (1 << attempt)), ct);
                continue;
            }
            if (resp.IsSuccessStatusCode || (allowNotFound && resp.StatusCode == HttpStatusCode.NotFound)) return resp;
            var transient = resp.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.RequestTimeout || (int)resp.StatusCode >= 500;
            if (resp.StatusCode == HttpStatusCode.Unauthorized && !refreshedToken) { refreshedToken = true; _tokens.InvalidateToken(_scope); resp.Dispose(); continue; }
            if (transient && attempt < 3)
            {
                var delay = SentinelRestClient.ResolveRetryDelay(resp.Headers, maxDelay) ?? TimeSpan.FromMilliseconds(500 * (1 << attempt));
                resp.Dispose();
                if (delay > TimeSpan.Zero) await Task.Delay(delay, ct);
                continue;
            }
            var body = await resp.Content.ReadAsStringAsync(ct); var status = resp.StatusCode; resp.Dispose();
            var code = ErrorCodeRegex().Match(body) is { Success: true } m ? m.Groups[1].Value : status.ToString();
            var hint = status == HttpStatusCode.Forbidden ? " The identity needs 'Storage Blob Data Contributor' (write) or 'Storage Blob Data Reader' (read) on the container, and the storage firewall must allow this client." : "";
            throw new InvalidOperationException($"Azure Storage {method} {uri.GetLeftPart(UriPartial.Path)} failed: {(int)status} {code}.{hint}");
        }
    }

    public async Task UploadAsync(string name, byte[] content, string contentType, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Put, BlobUri(name), ct, req =>
        {
            req.Headers.Add("x-ms-blob-type", "BlockBlob");
            req.Content = new ByteArrayContent(content);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue(contentType);
            req.Content.Headers.ContentMD5 = System.Security.Cryptography.MD5.HashData(content);
        });
    }

    public async Task<byte[]> DownloadAsync(string name, CancellationToken ct = default)
    {
        using var resp = await SendAsync(HttpMethod.Get, BlobUri(name), ct);
        return await resp.Content.ReadAsByteArrayAsync(ct);
    }

    public async Task<List<BlobItemInfo>> ListAsync(string prefix, CancellationToken ct = default)
    {
        var result = new List<BlobItemInfo>();
        string? marker = null;
        var seenMarkers = new HashSet<string>(StringComparer.Ordinal);
        for (var page = 0; page < DroverInternal.MaxPages; page++)
        {
            var uri = new Uri($"{_containerUri}?restype=container&comp=list&prefix={Uri.EscapeDataString(prefix)}{(marker is null ? "" : $"&marker={Uri.EscapeDataString(marker)}")}");
            using var resp = await SendAsync(HttpMethod.Get, uri, ct);
            XDocument doc;
            try { doc = XDocument.Parse(await resp.Content.ReadAsStringAsync(ct)); }
            catch (System.Xml.XmlException ex) { throw new InvalidOperationException($"Azure Storage list response for '{_containerUri}' was not valid XML: {ex.Message}", ex); }
            foreach (var b in doc.Descendants("Blob"))
            {
                var props = b.Element("Properties");
                result.Add(new(b.Element("Name")?.Value ?? "",
                    long.TryParse(props?.Element("Content-Length")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var len) ? len : 0,
                    DateTimeOffset.TryParse(props?.Element("Last-Modified")?.Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var lm) ? lm : null));
            }
            var nextMarker = doc.Root?.Element("NextMarker")?.Value is { Length: > 0 } nm ? nm : null;
            if (nextMarker is null || !seenMarkers.Add(nextMarker)) return result;
            marker = nextMarker;
        }
        throw DroverInternal.TooManyPages($"The list of blobs in '{_containerUri}'");
    }

    public async Task DeleteAsync(string name, CancellationToken ct = default) { using var _ = await SendAsync(HttpMethod.Delete, BlobUri(name), ct, allowNotFound: true); }

    public void Dispose() { if (_ownsHttp) _http.Dispose(); }

    [GeneratedRegex("^[a-z0-9]{3,24}$")] private static partial Regex AccountNameRegex();
    [GeneratedRegex("^[a-z0-9](?!.*--)[a-z0-9-]{1,61}[a-z0-9]$")] private static partial Regex ContainerNameRegex();
    [GeneratedRegex("<Code>([^<]+)</Code>")] private static partial Regex ErrorCodeRegex();
}

/// <summary>Directory-backed blob store (tests, air-gapped copies, mounted shares).</summary>
public sealed class LocalDirectoryBlobStore(string root) : IBlobStore
{
    private string PathOf(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Contains('\0') || name.Contains('\\') || name.StartsWith('/') || Path.IsPathRooted(name))
            throw new ArgumentException($"Blob name '{name}' is invalid or escapes the store root.", nameof(name));
        var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootPrefix = rootFull + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(Path.Combine(rootFull, name.Replace('/', Path.DirectorySeparatorChar)));
        var cmp = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!full.StartsWith(rootPrefix, cmp))
            throw new ArgumentException($"Blob name '{name}' escapes the store root.", nameof(name));
        return full;
    }
    public string Describe(string name) => PathOf(name);
    public async Task UploadAsync(string name, byte[] content, string contentType, CancellationToken ct = default)
    {
        var p = PathOf(name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        var tmp = $"{p}.{Guid.NewGuid():N}.tmp";
        try
        {
            await File.WriteAllBytesAsync(tmp, content, ct);
            File.Move(tmp, p, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) try { File.Delete(tmp); } catch { }
        }
    }
    public Task<byte[]> DownloadAsync(string name, CancellationToken ct = default) => File.ReadAllBytesAsync(PathOf(name), ct);
    public Task<List<BlobItemInfo>> ListAsync(string prefix, CancellationToken ct = default)
    {
        var rootFull = Path.GetFullPath(root);
        if (!Directory.Exists(rootFull)) return Task.FromResult(new List<BlobItemInfo>());
        return Task.FromResult(Directory.EnumerateFiles(rootFull, "*", SearchOption.AllDirectories)
            .Select(f => (Name: Path.GetRelativePath(rootFull, f).Replace('\\', '/'), Info: new FileInfo(f)))
            .Where(x => x.Name.StartsWith(prefix, StringComparison.Ordinal))
            .Select(x => new BlobItemInfo(x.Name, x.Info.Length, x.Info.LastWriteTimeUtc)).ToList());
    }
    public Task DeleteAsync(string name, CancellationToken ct = default) { var p = PathOf(name); if (File.Exists(p)) File.Delete(p); return Task.CompletedTask; }
}
