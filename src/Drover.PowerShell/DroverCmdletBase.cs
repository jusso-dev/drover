using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

public abstract class DroverCmdletBase : PSCmdlet, IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private bool _disposed;
    protected CancellationToken CancellationToken => _cts.Token;

    protected string ResolvePsPath(string path) => GetUnresolvedProviderPathFromPSPath(path);

    protected IEnumerable<string> ResolveInputFiles(string[] paths, params string[] extensions)
    {
        var cwd = SessionState.Path.CurrentFileSystemLocation.Path;
        foreach (var p in paths)
        {
            var resolved = GetUnresolvedProviderPathFromPSPath(p);
            var files = BundleOrchestrator.ResolveFiles(cwd, resolved, extensions);
            if (files.Count == 0) { WriteWarning($"No {string.Join("/", extensions)} files matched path '{p}' (resolved to '{resolved}')."); continue; }
            WriteHostInfo($"Resolved '{p}' -> {files.Count} file(s).");
            foreach (var f in files) { WriteVerbose($"  {f}"); yield return f; }
        }
    }

    /// <summary>Progress line shown by default (information stream, PSHOST tag); silence with -InformationAction Ignore.</summary>
    protected void WriteHostInfo(string message) => WriteInformation(new HostInformationMessage { Message = message }, ["PSHOST"]);

    protected static void WriteFileEnsuringDir(string path, string content)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(path, content);
    }

    protected void ExecuteUpsert(string resourceType, string id, string displayName, string targetDesc, string actionDesc, string errorId, object? errorTarget, Func<Task<string>> work)
    {
        CancellationToken.ThrowIfCancellationRequested();
        if (!ShouldProcess(targetDesc, actionDesc))
        {
            WriteObject(new ItemDeploymentResult(resourceType, id, displayName, true, "WhatIf"));
            return;
        }
        var sw = Stopwatch.StartNew();
        try
        {
            var action = work().GetAwaiter().GetResult();
            WriteObject(new ItemDeploymentResult(resourceType, id, displayName, true, action, null, sw.Elapsed));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            WriteObject(new ItemDeploymentResult(resourceType, id, displayName, false, "Failed", ex.Message, sw.Elapsed));
            WriteError(new ErrorRecord(ex, errorId, ErrorCategory.WriteError, errorTarget));
        }
    }

    protected override void StopProcessing()
    {
        try { if (!_disposed) _cts.Cancel(); }
        catch (ObjectDisposedException) { }
        base.StopProcessing();
    }

    public void Dispose() { Dispose(true); GC.SuppressFinalize(this); }
    protected virtual void Dispose(bool disposing) { if (_disposed) return; if (disposing) _cts.Dispose(); _disposed = true; }
}
