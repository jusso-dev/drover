using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using Drover.Core.AzureDevOps;

namespace Drover.Core.Client;

public interface IAccessTokenProvider { Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default); void InvalidateToken(string scope) { } }
public sealed class StaticAccessTokenProvider(string accessToken) : IAccessTokenProvider { private readonly string _token = accessToken ?? throw new ArgumentNullException(nameof(accessToken)); public Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default) => Task.FromResult(_token); }
public sealed class DelegateAccessTokenProvider(Func<string, CancellationToken, Task<string>> getter) : IAccessTokenProvider { private readonly Func<string, CancellationToken, Task<string>> _getter = getter ?? throw new ArgumentNullException(nameof(getter)); public Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default) => _getter(scope, ct); }

public sealed class AzureIdentityTokenProvider : IAccessTokenProvider, IDisposable
{
    private readonly TokenCredential _credential; private readonly bool _hasExplicitCredential; private readonly string? _subscriptionId, _tenantId; private readonly AzureDevOpsOidcTokenProvider? _adoOidc;
    private readonly ConcurrentDictionary<string, (string Token, DateTimeOffset ExpiresOn)> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _refreshGate = new(1, 1);

    public AzureIdentityTokenProvider(TokenCredential? credential = null, Uri? authorityHost = null, string? subscriptionId = null, string? tenantId = null)
    {
        var host = authorityHost ?? AzureAuthorityHosts.AzurePublicCloud; _subscriptionId = subscriptionId; _tenantId = tenantId;
        _hasExplicitCredential = credential is not null;
        _credential = credential ?? new DefaultAzureCredential(new DefaultAzureCredentialOptions { ExcludeInteractiveBrowserCredential = true, AuthorityHost = host, TenantId = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId });
        if (!_hasExplicitCredential && AzureDevOpsEnvironment.FromEnvironmentVariables() is { CanUseOidcFederation: true } adoEnv) _adoOidc = new(adoEnv, authorityHost: host);
    }

    public static Uri ResolveAuthorityHost(string? cloudOrEndpoint)
    {
        if (string.IsNullOrWhiteSpace(cloudOrEndpoint)) return AzureAuthorityHosts.AzurePublicCloud;
        var v = cloudOrEndpoint.Trim().ToLowerInvariant();
        if (v.Contains("usgov") || v is "azureusgovernment" or "gcc" or "gcchigh" or "dod" || v.Contains(".azure.us") || v.Contains(".office365.us") || v.Contains(".loganalytics.us"))
            return AzureAuthorityHosts.AzureGovernment;
        if (v.Contains("chinacloud") || v is "azurechina" or "china" || v.Contains(".azure.cn") || v.Contains(".outlook.cn"))
            return AzureAuthorityHosts.AzureChina;
        return AzureAuthorityHosts.AzurePublicCloud;
    }

    public void InvalidateToken(string scope) => _cache.TryRemove(scope, out _);

    public async Task<string> GetAccessTokenAsync(string scope, CancellationToken ct = default)
    {
        if (_cache.TryGetValue(scope, out var cached) && cached.ExpiresOn > DateTimeOffset.UtcNow.AddMinutes(5)) return cached.Token;
        await _refreshGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_cache.TryGetValue(scope, out cached) && cached.ExpiresOn > DateTimeOffset.UtcNow.AddMinutes(5)) return cached.Token;
            if (_adoOidc is not null) { var oidc = await _adoOidc.GetAccessTokenWithExpiryAsync(scope, ct).ConfigureAwait(false); _cache[scope] = oidc; return oidc.Token; }
            if (!_hasExplicitCredential && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AZURE_CLIENT_ID")) && !string.IsNullOrWhiteSpace(_subscriptionId) && await TryAzureCliTokenAsync(scope, _subscriptionId, _tenantId, ct).ConfigureAwait(false) is { } cli0) { _cache[scope] = cli0; return cli0.Token; }
            try { var tok = await _credential.GetTokenAsync(new TokenRequestContext([scope]), ct).ConfigureAwait(false); _cache[scope] = (tok.Token, tok.ExpiresOn); return tok.Token; }
            catch (Exception ex)
            {
                if (!_hasExplicitCredential && await TryAzureCliTokenAsync(scope, _subscriptionId, _tenantId, ct).ConfigureAwait(false) is { } cli) { _cache[scope] = cli; return cli.Token; }
                throw new InvalidOperationException($"Failed to acquire Azure access token for scope '{scope}'. Connect with Connect-AzAccount / Connect-DroverSentinel, set AZURE_CLIENT_ID/AZURE_TENANT_ID/AZURE_CLIENT_SECRET, or run 'az login'. Inner error: {Services.SecretScrubber.Scrub(ex.Message)}", ex);
            }
        }
        finally { _refreshGate.Release(); }
    }

    private static async Task<(string Token, DateTimeOffset ExpiresOn)?> TryAzureCliTokenAsync(string scope, string? subscriptionId, string? tenantId, CancellationToken ct)
    {
        try
        {
            var resource = scope.EndsWith("/.default", StringComparison.OrdinalIgnoreCase) ? scope[..^"/.default".Length] : scope;
            if (string.IsNullOrWhiteSpace(resource) || ContainsDisallowedCliChars(resource)) return null;
            var psi = new ProcessStartInfo
            {
                FileName = OperatingSystem.IsWindows() ? "az.cmd" : "az",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("account");
            psi.ArgumentList.Add("get-access-token");
            psi.ArgumentList.Add("--resource");
            psi.ArgumentList.Add(resource);
            if (!string.IsNullOrWhiteSpace(tenantId))
            {
                if (ContainsDisallowedCliChars(tenantId)) return null;
                psi.ArgumentList.Add("--tenant");
                psi.ArgumentList.Add(tenantId.Trim());
            }
            else if (!string.IsNullOrWhiteSpace(subscriptionId))
            {
                if (ContainsDisallowedCliChars(subscriptionId)) return null;
                psi.ArgumentList.Add("--subscription");
                psi.ArgumentList.Add(subscriptionId.Trim());
            }
            psi.ArgumentList.Add("--output");
            psi.ArgumentList.Add("json");
            using var proc = new Process { StartInfo = psi };
            if (!proc.Start()) return null;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                var outTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
                var errTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);
                await Task.WhenAll(outTask, errTask, proc.WaitForExitAsync(timeoutCts.Token)).ConfigureAwait(false);
                if (proc.ExitCode != 0 || string.IsNullOrWhiteSpace(outTask.Result)) return null;
                return ParseAzureCliTokenJson(outTask.Result);
            }
            catch
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }
        }
        catch { return null; }
    }

    internal static (string Token, DateTimeOffset ExpiresOn)? ParseAzureCliTokenJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); }
        catch (JsonException) { return null; }
        using var docScope = doc;
        if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
        var token = doc.RootElement.TryGetProperty("accessToken", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
        if (string.IsNullOrWhiteSpace(token)) return null;

        var expires = DateTimeOffset.UtcNow.AddMinutes(30);
        var hasValidExpiry = false;
        if (doc.RootElement.TryGetProperty("expires_on", out var e))
        {
            long unix = 0;
            var gotUnix = (e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out unix)) ||
                          (e.ValueKind == JsonValueKind.String && long.TryParse(e.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out unix));
            if (gotUnix && unix is >= -62135596800L and <= 253402300799L)
            {
                expires = DateTimeOffset.FromUnixTimeSeconds(unix);
                hasValidExpiry = true;
            }
        }
        if (!hasValidExpiry && doc.RootElement.TryGetProperty("expiresOn", out var eo) && eo.ValueKind == JsonValueKind.String &&
            DateTimeOffset.TryParse(eo.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var parsed))
        {
            expires = parsed.ToUniversalTime();
        }
        return (token, expires);
    }

    internal static bool ContainsDisallowedCliChars(string value)
    {
        foreach (var ch in value)
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || ch is '&' or '|' or ';' or '<' or '>' or '^' or '%' or '!' or '"' or '\'' or '`')
                return true;
        return false;
    }

    public void Dispose() { _adoOidc?.Dispose(); _refreshGate.Dispose(); }
}
