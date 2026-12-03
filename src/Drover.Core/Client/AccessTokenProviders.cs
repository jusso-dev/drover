using System.Diagnostics;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using Drover.Core.AzureDevOps;

namespace Drover.Core.Client;

public interface IAccessTokenProvider
{
    Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default);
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

public sealed class AzureIdentityTokenProvider : IAccessTokenProvider
{
    private readonly TokenCredential _credential;

    public AzureIdentityTokenProvider(TokenCredential? credential = null)
    {
        _credential = credential ?? new DefaultAzureCredential(new DefaultAzureCredentialOptions
        {
            ExcludeInteractiveBrowserCredential = true
        });
    }

    public async Task<string> GetAccessTokenAsync(string scope, CancellationToken cancellationToken = default)
    {
        // Prefer native Azure Pipelines Workload Identity Federation (OIDC) when running in Azure DevOps
        var adoEnv = AzureDevOpsEnvironment.FromEnvironmentVariables();
        if (adoEnv.CanUseOidcFederation)
        {
            using var oidc = new AzureDevOpsOidcTokenProvider(adoEnv);
            return await oidc.GetAccessTokenAsync(scope, cancellationToken);
        }

        try
        {
            var token = await _credential.GetTokenAsync(new TokenRequestContext([scope]), cancellationToken);
            return token.Token;
        }
        catch (Exception ex)
        {
            // Fallback to az CLI if installed
            var cliToken = await TryAzureCliTokenAsync(scope, cancellationToken);
            if (!string.IsNullOrWhiteSpace(cliToken))
            {
                return cliToken;
            }

            throw new InvalidOperationException(
                $"Failed to acquire Azure access token for scope '{scope}'. Connect with Connect-AzAccount / Connect-DroverSentinel, set AZURE_CLIENT_ID/AZURE_TENANT_ID/AZURE_CLIENT_SECRET, or run 'az login'. Inner error: {ex.Message}",
                ex);
        }
    }

    private static async Task<string?> TryAzureCliTokenAsync(string scope, CancellationToken cancellationToken)
    {
        try
        {
            var resource = scope.EndsWith("/.default", StringComparison.OrdinalIgnoreCase)
                ? scope[..^"/.default".Length]
                : scope;

            using var process = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "az",
                    Arguments = $"account get-access-token --resource {resource} --output json",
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
            return doc.RootElement.TryGetProperty("accessToken", out var prop) ? prop.GetString() : null;
        }
        catch
        {
            return null;
        }
    }
}
