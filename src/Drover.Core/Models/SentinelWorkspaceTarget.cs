using System.Security.Cryptography;
using System.Text;

namespace Drover.Core.Models;

public sealed class SentinelWorkspaceTarget
{
    public string SubscriptionId { get; set; } = string.Empty;
    public string ResourceGroupName { get; set; } = string.Empty;
    public string WorkspaceName { get; set; } = string.Empty;
    public string? WorkspaceId { get; set; }
    public string? Location { get; set; }
    /// <summary>The Entra tenant to sign in to. Null uses the tenant of the signed-in identity.</summary>
    public string? TenantId { get; set; }
    public string ManagementEndpoint { get; set; } = "https://management.azure.com";
    public string SecurityInsightsApiVersion { get; set; } = "2024-09-01";
    public string SecurityInsightsPreviewApiVersion { get; set; } = "2024-10-01-preview";
    public string OperationalInsightsApiVersion { get; set; } = "2023-09-01";
    public string ThreatIntelApiVersion { get; set; } = "2024-03-01";
    public string WorkbooksApiVersion { get; set; } = "2023-06-01";

    public string WorkspaceResourcePath =>
        $"/subscriptions/{SubscriptionId}/resourceGroups/{ResourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{WorkspaceName}";
    public string SecurityInsightsBasePath => $"{WorkspaceResourcePath}/providers/Microsoft.SecurityInsights";
    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(SubscriptionId) &&
        !string.IsNullOrWhiteSpace(ResourceGroupName) &&
        !string.IsNullOrWhiteSpace(WorkspaceName);

    public static string ResolveManagementEndpoint(string? cloud)
    {
        if (string.IsNullOrWhiteSpace(cloud)) return "https://management.azure.com";
        return cloud.Trim().TrimEnd('/').ToLowerInvariant() switch
        {
            "azurepublic" or "azurecloud" or "commercial" or "public" or "https://management.azure.com" or "https://graph.microsoft.com" => "https://management.azure.com",
            "azureusgovernment" or "azureusgovernmentdod" or "usgov" or "usgovl4" or "usgovl5" or "usgovdod" or "gcc" or "gcchigh" or "dod" or "https://management.usgovcloudapi.net" or "https://graph.microsoft.us" or "https://dod-graph.microsoft.us" => "https://management.usgovcloudapi.net",
            "azurechina" or "azurechinacloud" or "china" or "https://management.chinacloudapi.cn" or "https://microsoftgraph.chinacloudapi.cn" => "https://management.chinacloudapi.cn",
            _ => throw new ArgumentException($"Unknown Azure cloud '{cloud}'. Expected: AzurePublic (Commercial), AzureUSGovernment (USGov), AzureUSGovernmentDoD (DoD), or AzureChina (China).")
        };
    }

    public static string ResolveCloudName(string? managementEndpoint) =>
        string.IsNullOrWhiteSpace(managementEndpoint) ? "AzurePublic"
        : managementEndpoint.Contains("usgov", StringComparison.OrdinalIgnoreCase) ? "AzureUSGovernment"
        : managementEndpoint.Contains("china", StringComparison.OrdinalIgnoreCase) ? "AzureChina"
        : "AzurePublic";
}

public static class DeterministicGuid
{
    public static Guid FromString(string input)
    {
        Span<byte> hash = stackalloc byte[32];
        var trimmed = input.AsSpan().Trim();
        if (trimmed.Length <= 200)
        {
            Span<char> chars = stackalloc char[16 + trimmed.Length];
            "drover:sentinel:".CopyTo(chars);
            for (var i = 0; i < trimmed.Length; i++) chars[16 + i] = char.ToLowerInvariant(trimmed[i]);
            Span<byte> utf8 = stackalloc byte[Encoding.UTF8.GetMaxByteCount(chars.Length)];
            var len = Encoding.UTF8.GetBytes(chars, utf8);
            SHA256.HashData(utf8[..len], hash);
        }
        else SHA256.HashData(Encoding.UTF8.GetBytes($"drover:sentinel:{trimmed.ToString().ToLowerInvariant()}"), hash);
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash[..16], bigEndian: true);
    }
}
