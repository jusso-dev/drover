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

    public string WorkspaceResourcePath =>
        $"/subscriptions/{SubscriptionId}/resourceGroups/{ResourceGroupName}/providers/Microsoft.OperationalInsights/workspaces/{WorkspaceName}";

    public string SecurityInsightsBasePath =>
        $"{WorkspaceResourcePath}/providers/Microsoft.SecurityInsights";

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(SubscriptionId) &&
        !string.IsNullOrWhiteSpace(ResourceGroupName) &&
        !string.IsNullOrWhiteSpace(WorkspaceName);
}

public static class DeterministicGuid
{
    public static Guid FromString(string input)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"drover:sentinel:{input.Trim().ToLowerInvariant()}"));
        var bytes = new byte[16];
        Array.Copy(hash, bytes, 16);
        // Set RFC 4122 version 5 / variant bits
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x50);
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80);
        return new Guid(bytes);
    }
}
