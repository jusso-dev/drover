using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.PowerShell;

public static class DroverSession
{
    private static readonly object SyncLock = new();
    private static ISentinelClient? _client;
    private static SentinelWorkspaceTarget? _target;
    private static string _authMode = "Disconnected";

    public static ISentinelClient? Client
    {
        get { lock (SyncLock) return _client; }
    }

    public static SentinelWorkspaceTarget? Target
    {
        get { lock (SyncLock) return _target; }
    }

    public static string AuthMode
    {
        get { lock (SyncLock) return _authMode; }
    }

    public static void SetConnection(SentinelWorkspaceTarget target, ISentinelClient client, string authMode)
    {
        lock (SyncLock)
        {
            if (_client is IDisposable d && !ReferenceEquals(_client, client))
            {
                d.Dispose();
            }
            _target = target;
            _client = client;
            _authMode = authMode;
        }
    }

    public static void Disconnect()
    {
        lock (SyncLock)
        {
            if (_client is IDisposable d)
            {
                d.Dispose();
            }
            _client = null;
            _target = null;
            _authMode = "Disconnected";
        }
    }

    public static ISentinelClient RequireClient()
    {
        var client = Client;
        if (client is null)
        {
            throw new InvalidOperationException(
                "Not connected to a Microsoft Sentinel workspace. Run Connect-DroverSentinel first.");
        }
        return client;
    }
}

public sealed record DroverContextInfo(
    bool Connected,
    string AuthMode,
    string? SubscriptionId,
    string? ResourceGroupName,
    string? WorkspaceName,
    string? Location,
    string? ManagementEndpoint);
