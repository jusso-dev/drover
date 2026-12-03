using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using Drover.Core.AzureDevOps;

namespace Drover.Core.Client;

public interface IAccessTokenProvider
{
    Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default);
    void InvalidateToken(string scope) { }
}

public sealed class StaticAccessTokenProvider(string accessToken) : IAccessTokenProvider
{
    private readonly string _accessToken = accessToken ?? throw new ArgumentNullException(nameof(accessToken));

    public Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default) =>
        Task.FromResult(_accessToken);
}

public sealed class DelegateAccessTokenProvider(Func<string, CancellationToken, Task<string>> getter) : IAccessTokenProvider
{
    private readonly Func<string, CancellationToken, Task<string>> _getter = getter ?? throw new ArgumentNullException(nameof(getter));

    public Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default) =>
        _getter(scope, cancellationToken);
}

public sealed class AzureIdentityTokenProvider : IAccessTokenProvider, IDisposable
{
    private readonly TokenCredential _credential;
    private readonly Uri _authorityHost;
    private readonly string? _subscriptionId;
    private readonly string? _tenantId;
    private readonly AzureDevOpsOidcTokenProvider? _adoOidc;
    private readonly ConcurrentDictionary<string, (string Token, DateTimeOffset ExpiresOn)> _cache = new(StringComparer.OrdinalIgnoreCase);

    public AzureIdentityTokenProvider(
        TokenCredential? credential = null,
        Uri? authorityHost = null,
        string? subscriptionId = null,
        string? tenantId = null)
    {
        _authorityHost = authorityHost ?? AzureAuthorityHosts.AzurePublicCloud;
        _subscriptionId = subscriptionId;
        _tenantId = tenantId;
        _credential = credential ?? new DefaultAzureCredential(new DefaultAzureCredentialOptions
        {
            ExcludeInteractiveBrowserCredential = true,
            AuthorityHost = _authorityHost,
            TenantId = string.IsNullOrWhiteSpace(tenantId) ? null : tenantId
        });

        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (adoEnv.CanUseOidcFederation)
        {
            _adoOidc = new AzureDevOpsOidcTokenProvider(adoEnv, authorityHost: _authorityHost);
        }
    }

    public static Uri ResolveAuthorityHost(string? cloudOrEndpoint)
    {
        if (string.IsNullOrWhiteSpace(cloudOrEndpoint)) return AzureAuthorityHosts.AzurePublicCloud;
        var v = cloudOrEndpoint.Trim().ToLowerInvariant();
        if (v.Contains("usgov") || v == "azureusgovernment") return AzureAuthorityHosts.AzureGovernment;
        if (v.Contains("chinacloud") || v == "azurechina") return AzureAuthorityHosts.AzureChina;
        return AzureAuthorityHosts.AzurePublicCloud;
    }

    public void InvalidateToken(string scope)
    {
        _cache.TryRemove(scope, out _);
    }

    public async Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default)
    {
        if (_cache.TryGetValue(scope, out var cached) && cached.ExpiresOn > DateTimeOffset.UtcNow.AddMinutes(5))
        {
            return cached.Token;
        }

        // Prefer native Azure Pipelines Workload Identity Federation (OIDC) when running in Azure DevOps
        if (_adoOidc is not null)
        {
            var oidcAccess = await _adoOidc.GetAccessTokenWithExpiryAsync(scope, cancellationToken);
            _cache[scope] = oidcAccess;
            return oidcAccess.Token;
        }

        // When a specific subscriptionId is targeted and no explicit service principal env vars exist,
        // prefer subscription-scoped Azure CLI token first so multi-tenant developer accounts hit the right tenant.
        var hasEnvSp = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AZURE_CLIENT_ID"));
        if (!hasEnvSp && !string.IsNullOrWhiteSpace(_subscriptionId))
        {
            var scopedCli = await TryAzureCliTokenAsync(scope, _subscriptionId, _tenantId, cancellationToken);
            if (scopedCli.HasValue)
            {
                _cache[scope] = scopedCli.Value;
                return scopedCli.Value.Token;
            }
        }

        try
        {
            var token = await _credential.GetTokenAsync(new TokenRequestContext([scope]), cancellationToken);
            _cache[scope] = (token.Token, token.ExpiresOn);
            return token.Token;
        }
        catch (Exception ex)
        {
            var cliToken = await TryAzureCliTokenAsync(scope, _subscriptionId, _tenantId, cancellationToken);
            if (cliToken.HasValue)
            {
                _cache[scope] = cliToken.Value;
                return cliToken.Value.Token;
            }

            throw new InvalidOperationException(
                $"Failed to acquire Azure access token for scope '{scope}'. Connect with Connect-AzAccount / Connect-DroverSentinel, set AZURE_CLIENT_ID/AZURE_TENANT_ID/AZURE_CLIENT_SECRET, or run 'az login'. Inner error: {ex.Message}",
                ex);
        }
    }

    private static async Task<(string Token, DateTimeOffset ExpiresOn)?> TryAzureCliTokenAsync(
        string scope,
        string? subscriptionId,
        string? tenantId,
        CancellationToken cancellationToken)
    {
        try
        {
            var resource = scope.EndsWith("/.default", StringComparison.OrdinalIgnoreCase)
                ? scope[..^"/.default".Length]
                : scope;

            var azExe = OperatingSystem.IsWindows() ? "az.cmd" : "az";
            var scopeArg = !string.IsNullOrWhiteSpace(tenantId)
                ? $" --tenant {tenantId}"
                : (!string.IsNullOrWhiteSpace(subscriptionId) ? $" --subscription {subscriptionId}" : string.Empty);

            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = azExe,
                    Arguments = $"account get-access-token --resource {resource}{scopeArg} --output json",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };

            if (!process.Start())
            {
                return null;
            }

            var output = await process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken);
            if (process.ExitCode != 0 || string.IsNullOrWhiteSpace(output))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(output);
            var token = doc.RootElement.TryGetProperty("accessToken", out var prop) ? prop.GetString() : null;
            if (string.IsNullOrWhiteSpace(token)) return null;

            var expiresOn = doc.RootElement.TryGetProperty("expires_on", out var expNum) && expNum.TryGetInt64(out var unix)
                ? DateTimeOffset.FromUnixTimeSeconds(unix)
                : DateTimeOffset.UtcNow.AddMinutes(30);

            return (token, expiresOn);
        }
        catch
        {
            return null;
        }
    }

    public void Dispose()
    {
        _adoOidc?.Dispose();
    }
}
