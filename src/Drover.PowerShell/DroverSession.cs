using System.Management.Automation.Runspaces;
using System.Runtime.CompilerServices;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.PowerShell;

public static class DroverSession
{
    private sealed class SessionSlot
    {
        public readonly object SyncLock = new();
        public ISentinelClient? Client;
        public SentinelWorkspaceTarget? Target;
        public string AuthMode = "Disconnected";
        public bool OwnsClient = true;
    }

    // Scope session state per PowerShell Runspace to prevent ObjectDisposedException / races under ForEach-Object -Parallel.
    private static readonly ConditionalWeakTable<Runspace, SessionSlot> RunspaceSessions = new();
    private static readonly SessionSlot FallbackSlot = new();

    private static SessionSlot CurrentSlot
    {
        get
        {
            var rs = Runspace.DefaultRunspace;
            return rs is null
                ? FallbackSlot
                : RunspaceSessions.GetValue(rs, static _ => new SessionSlot());
        }
    }

    public static ISentinelClient? Client
    {
        get
        {
            var slot = CurrentSlot;
            lock (slot.SyncLock) return slot.Client;
        }
    }

    public static SentinelWorkspaceTarget? Target
    {
        get
        {
            var slot = CurrentSlot;
            lock (slot.SyncLock) return slot.Target;
        }
    }

    public static string AuthMode
    {
        get
        {
            var slot = CurrentSlot;
            lock (slot.SyncLock) return slot.AuthMode;
        }
    }

    public static void SetConnection(SentinelWorkspaceTarget target, ISentinelClient client, string authMode, bool ownsClient = true)
    {
        var slot = CurrentSlot;
        lock (slot.SyncLock)
        {
            if (slot.OwnsClient && slot.Client is IDisposable d && !ReferenceEquals(slot.Client, client))
            {
                d.Dispose();
            }
            slot.Target = target;
            slot.Client = client;
            slot.AuthMode = authMode;
            slot.OwnsClient = ownsClient;
        }
    }

    /// <summary>
    /// Attaches a custom or mock ISentinelClient to the current Runspace session (useful for Pester/unit tests).
    /// </summary>
    public static void SetTestClient(ISentinelClient client, string authMode = "MockClient")
    {
        ArgumentNullException.ThrowIfNull(client);
        SetConnection(client.Target, client, authMode, ownsClient: false);
    }

    public static void Disconnect()
    {
        var slot = CurrentSlot;
        lock (slot.SyncLock)
        {
            if (slot.OwnsClient && slot.Client is IDisposable d)
            {
                d.Dispose();
            }
            slot.Client = null;
            slot.Target = null;
            slot.AuthMode = "Disconnected";
            slot.OwnsClient = true;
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
