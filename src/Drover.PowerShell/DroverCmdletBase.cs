using System.Diagnostics;
using System.Management.Automation;
using Drover.Core.AzureDevOps;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

public abstract class DroverCmdletBase : PSCmdlet, IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private bool _disposed;
    protected CancellationToken CancellationToken => _cts.Token;

    protected string ResolvePsPath(string path) => GetUnresolvedProviderPathFromPSPath(path);

    protected IEnumerable<string> ResolveInputFiles(string[] paths, params string[] extensions) =>
        ResolveInputFiles(paths, recurseFilenameWildcards: false, extensions);

    protected IEnumerable<string> ResolveInputFiles(string[] paths, bool recurseFilenameWildcards, params string[] extensions)
    {
        var cwd = SessionState.Path.CurrentFileSystemLocation.Path;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in paths)
        {
            if (string.IsNullOrWhiteSpace(p)) continue;
            var resolved = GetUnresolvedProviderPathFromPSPath(p);
            var devPrefix = resolved.StartsWith(@"\\?\", StringComparison.Ordinal) || resolved.StartsWith(@"\\.\", StringComparison.Ordinal) || resolved.StartsWith("//?/", StringComparison.Ordinal) ? 4 : 0;
            var hasWildcard = resolved.IndexOfAny(['*', '?'], devPrefix) >= 0;
            if (!hasWildcard && !File.Exists(resolved) && !Directory.Exists(resolved))
            {
                var msg = $"Cannot import from '{p}' (resolved to '{resolved}'): path does not exist.";
                WriteError(new ErrorRecord(new FileNotFoundException(msg, resolved), "PathNotFound", ErrorCategory.ObjectNotFound, p));
                continue;
            }

            var effectiveSpec = resolved;
            if (recurseFilenameWildcards && hasWildcard && !resolved.Contains("**", StringComparison.Ordinal))
            {
                var norm = resolved[devPrefix..].Replace('\\', '/');
                var firstWild = norm.IndexOfAny(['*', '?']);
                var lastSlash = norm.LastIndexOf('/');
                if (firstWild > lastSlash)
                {
                    var prefix = lastSlash >= 0 ? norm[..(lastSlash + 1)] : "";
                    var leaf = lastSlash >= 0 ? norm[(lastSlash + 1)..] : norm;
                    effectiveSpec = resolved[..devPrefix] + prefix + "**/" + leaf;
                }
            }

            var files = BundleOrchestrator.ResolveFiles(cwd, effectiveSpec, extensions);
            if (files.Count == 0) { WriteWarning($"No {string.Join("/", extensions)} files matched path '{p}' (resolved to '{resolved}')."); continue; }
            WriteHostInfo($"Resolved '{p}' -> {files.Count} file(s).");
            foreach (var f in files)
            {
                if (seen.Add(f)) { WriteVerbose($"  {f}"); yield return f; }
            }
        }
    }

    // Names and messages come from content files, and a pipeline runs any logging command it finds in the log
    private static string ForLog(string text) => PipelineOutput.IsPipeline() ? PipelineOutput.Neutralise(text) : text;
    protected new void WriteWarning(string text) => base.WriteWarning(ForLog(text));
    protected new void WriteVerbose(string text) => base.WriteVerbose(ForLog(text));
    protected new bool ShouldProcess(string target, string action) => base.ShouldProcess(ForLog(target), ForLog(action));
    protected new void WriteError(ErrorRecord record)
    {
        var message = record.ErrorDetails?.Message ?? record.Exception.Message;
        if (ForLog(message) is var safe && safe != message) record.ErrorDetails = new ErrorDetails(safe);
        base.WriteError(record);
    }

    /// <summary>Progress line shown by default (information stream, PSHOST tag); silence with -InformationAction Ignore.</summary>
    protected void WriteHostInfo(string message) => WriteInformation(new HostInformationMessage { Message = ForLog(message) }, ["PSHOST"]);

    protected static void WriteFileEnsuringDir(string path, string content)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir ?? ".", $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tmp, content);
            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    protected static void WriteBytesEnsuringDir(string path, byte[] content)
    {
        var full = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir ?? ".", $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllBytes(tmp, content);
            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }

    internal static string UniqueFilePath(string outDir, string stem, string extension, HashSet<string> usedNames)
    {
        var baseStem = string.IsNullOrWhiteSpace(stem) ? "item" : stem;
        var candidate = $"{baseStem}.{extension}";
        var n = 2;
        while (!usedNames.Add(candidate)) candidate = $"{baseStem}-{n++}.{extension}";
        return Path.Combine(outDir, candidate);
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
