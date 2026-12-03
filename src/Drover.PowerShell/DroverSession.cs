using System.Management.Automation.Runspaces;
using System.Runtime.CompilerServices;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.PowerShell;

public static class DroverSession
{
    private sealed class SessionSlot
    {
        public readonly Lock SyncLock = new();
        public ISentinelClient? Client;
        public SentinelWorkspaceTarget? Target;
        public string AuthMode = "Disconnected";
        public bool OwnsClient = true;
    }

    private static readonly ConditionalWeakTable<Runspace, SessionSlot> RunspaceSessions = new();
    private static readonly SessionSlot FallbackSlot = new();
    private static SessionSlot CurrentSlot => Runspace.DefaultRunspace is { } rs ? RunspaceSessions.GetValue(rs, static _ => new()) : FallbackSlot;

    public static ISentinelClient? Client { get { var s = CurrentSlot; lock (s.SyncLock) return s.Client; } }
    public static SentinelWorkspaceTarget? Target { get { var s = CurrentSlot; lock (s.SyncLock) return s.Target; } }
    public static string AuthMode { get { var s = CurrentSlot; lock (s.SyncLock) return s.AuthMode; } }

    public static void SetConnection(SentinelWorkspaceTarget target, ISentinelClient client, string authMode, bool ownsClient = true)
    {
        var s = CurrentSlot;
        lock (s.SyncLock)
        {
            if (s.OwnsClient && s.Client is IDisposable d && !ReferenceEquals(s.Client, client)) d.Dispose();
            s.Target = target; s.Client = client; s.AuthMode = authMode; s.OwnsClient = ownsClient;
        }
    }

    public static void SetTestClient(ISentinelClient client, string authMode = "MockClient")
    {
        ArgumentNullException.ThrowIfNull(client);
        SetConnection(client.Target, client, authMode, ownsClient: false);
    }

    public static void Disconnect()
    {
        var s = CurrentSlot;
        lock (s.SyncLock)
        {
            if (s.OwnsClient && s.Client is IDisposable d) d.Dispose();
            s.Client = null; s.Target = null; s.AuthMode = "Disconnected"; s.OwnsClient = true;
        }
    }

    public static ISentinelClient RequireClient() =>
        Client ?? throw new InvalidOperationException("Not connected to a Microsoft Sentinel workspace. Run Connect-DroverSentinel first.");
}

public sealed record DroverContextInfo(bool Connected, string AuthMode, string? SubscriptionId, string? ResourceGroupName, string? WorkspaceName, string? Location, string? ManagementEndpoint);
