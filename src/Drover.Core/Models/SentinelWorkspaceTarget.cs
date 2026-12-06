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
    public string ManagementEndpoint { get; set; } = "https://management.azure.com";
    public string SecurityInsightsApiVersion { get; set; } = "2024-09-01";
    public string SecurityInsightsPreviewApiVersion { get; set; } = "2024-10-01-preview";
    public string OperationalInsightsApiVersion { get; set; } = "2023-09-01";
    public string ThreatIntelApiVersion { get; set; } = "2024-03-01";
    public string WorkbooksApiVersion { get; set; } = "2023-06-01";

    /// <summary>Microsoft Graph root for this cloud (https://learn.microsoft.com/graph/deployments). Override for other sovereign clouds.</summary>
    public string? GraphEndpointOverride { get; set; }
    public string GraphEndpoint => GraphEndpointOverride ?? (ManagementEndpoint.Contains("usgovcloudapi", StringComparison.OrdinalIgnoreCase) ? "https://graph.microsoft.us"
        : ManagementEndpoint.Contains("chinacloudapi", StringComparison.OrdinalIgnoreCase) ? "https://microsoftgraph.chinacloudapi.cn" : "https://graph.microsoft.com");

    public string WorkspaceResourcePath =>
        $"/subscriptions/{SubscriptionId}/resourceGroups/{ResourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{WorkspaceName}";
    public string SecurityInsightsBasePath => $"{WorkspaceResourcePath}/providers/Microsoft.SecurityInsights";
    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(SubscriptionId) &&
        !string.IsNullOrWhiteSpace(ResourceGroupName) &&
        !string.IsNullOrWhiteSpace(WorkspaceName);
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
