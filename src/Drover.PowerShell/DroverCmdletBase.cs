using System.Management.Automation;

namespace Drover.PowerShell;

/// <summary>
/// Base class for all Drover PowerShell cmdlets providing cooperative Ctrl+C cancellation via StopProcessing().
/// </summary>
public abstract class DroverCmdletBase : PSCmdlet, IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private bool _disposed;

    protected CancellationToken CancellationToken => _cts.Token;

    protected override void StopProcessing()
    {
        try
        {
            if (!_disposed)
            {
                _cts.Cancel();
            }
        }
        catch (ObjectDisposedException)
        {
            // Ignore if already disposed during pipeline teardown
        }
        base.StopProcessing();
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (_disposed) return;
        if (disposing)
        {
            _cts.Dispose();
        }
        _disposed = true;
    }
}
