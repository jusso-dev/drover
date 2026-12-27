namespace Drover.Core.Services;

/// <summary>
/// Keeps two deployments from using one state file at the same time: the one that finished last would drop what the other had recorded.
/// The lock is an open file next to the state file, so it ends with the process that holds it, however that ends. The PowerShell module
/// uses the same one.
/// </summary>
internal sealed class StateLock : IDisposable
{
    private readonly FileStream _file;
    private StateLock(FileStream file) => _file = file;

    public static string PathFor(string statePath) => Path.GetFullPath(statePath) + ".lock";

    /// <summary>Null when there is no state file to protect. Throws when another deployment holds the lock.</summary>
    public static StateLock? Acquire(string? statePath)
    {
        if (string.IsNullOrWhiteSpace(statePath)) return null;
        var path = PathFor(statePath);
        DroverInternal.EnsureParentDir(path);
        try { return new(new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, OperatingSystem.IsWindows() ? FileOptions.DeleteOnClose : FileOptions.None)); }
        catch (IOException ex) when (File.Exists(path))
        {
            throw new InvalidOperationException($"Another deployment is using the state file '{statePath}', so nothing was deployed. Run this one again when the other has finished.", ex);
        }
    }

    public void Dispose()
    {
        // Elsewhere an open file can be deleted. Doing so before letting go means no other run can have it open
        if (!OperatingSystem.IsWindows()) try { File.Delete(_file.Name); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        _file.Dispose();
    }
}
