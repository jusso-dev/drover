using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Services;

public sealed class RestoreOptions
{
    public bool DryRun { get; set; }
    /// <summary>Replace resources that already exist in the target. Default: leave them alone (non-destructive restore).</summary>
    public bool Overwrite { get; set; }
    /// <summary>Resource kinds to restore (<see cref="RawResourceKinds"/>); null = <see cref="BackupService.DefaultRestoreKinds"/>.</summary>
    public HashSet<string>? Kinds { get; set; }
    /// <summary>Extra literal string substitutions applied to every restored resource (e.g. playbook resource ids in another subscription).</summary>
    public List<KeyValuePair<string, string>> Rewrites { get; set; } = [];
    /// <summary>Restore analytic rules disabled, so a migrated workspace does not double-alert while the old one is still live.</summary>
    public bool DisableRules { get; set; }
}

/// <summary>
/// Lossless workspace backup as a zip: raw ARM JSON for every content collection (rules, automation, saved searches, watchlists + items,
/// workbooks, settings, metadata, data connectors, Content Hub packages) plus a SHA-256 manifest. Restore / migrate re-PUT the raw
/// resources so properties Drover does not model survive.
/// </summary>
public static class BackupService
{
    public const string ManifestName = "backup.json";
    /// <summary>What a restore agrees to unpack, which guards against zip bombs. A backup never holds more, or nothing could restore it.</summary>
    internal sealed record Limits(int Entries, long EntryBytes, long TotalBytes)
    {
        public static readonly Limits Default = new(100_000, 500L * 1024 * 1024, 1024L * 1024 * 1024);
        public static string Megabytes(long bytes) => (bytes / (1024d * 1024)).ToString("0.#", CultureInfo.InvariantCulture) + " MB";
    }
    public static readonly string[] DefaultRestoreKinds = [RawResourceKinds.ContentPackages, RawResourceKinds.SavedSearches, RawResourceKinds.Watchlists, RawResourceKinds.AlertRules, RawResourceKinds.AutomationRules, RawResourceKinds.Workbooks];

    /// <summary>
    /// The manifest warnings that mean content a restore would normally bring back is missing. Collections that are only kept for
    /// reference, such as data connectors, do not count.
    /// </summary>
    public static List<string> MissingContent(BackupManifest manifest) =>
        [.. (manifest.Warnings ?? []).Where(w => w is not null && (w.StartsWith("watchlist '", StringComparison.Ordinal) || DefaultRestoreKinds.Any(k => IsGapFor(k, w)) || IsGapFor(RawResourceKinds.DefenderDetections, w)))];
    /// <summary>True when at least one restorable collection (Sentinel or Defender) was read without error, even if it contained zero items.</summary>
    public static bool HasAnyRestorableRead(BackupManifest manifest) =>
        manifest.Counts is not null && (DefaultRestoreKinds.Any(k => manifest.Counts.ContainsKey(k)) || manifest.Counts.ContainsKey(RawResourceKinds.DefenderDetections));
    private static bool IsGapFor(string kind, string warning) => warning.StartsWith($"{kind}: not backed up", StringComparison.OrdinalIgnoreCase);

    // Server-owned fields that must not be sent back on PUT.
    private static readonly string[] ReadOnlyTopLevel = ["id", "etag", "systemData", "type"];
    private static readonly HashSet<string> ReadOnlyProps = new(StringComparer.OrdinalIgnoreCase)
    {
        "lastModifiedUtc", "lastModifiedTimeUtc", "createdTimeUtc", "createdBy", "lastModifiedBy", "provisioningState", "created", "updated",
        "timeModified", "userId", "revision", "watchlistId", "uploadStatus", "watchlistItemId", "tenantId", "isDeleted", "createdByInformation", "lastModifiedByInformation"
    };

    public static string Sha256(byte[] data) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();
    private static string? TryStr(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static string SafeSegment(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var c in name) sb.Append(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_');
        var s = sb.ToString().Trim('.');
        return s.Length == 0 ? "item" : s;
    }

    /// <summary>Reads every content collection from the workspace (and optionally Defender XDR custom detections via Microsoft Graph) into an in-memory zip. Collections the caller cannot read are skipped with a warning.</summary>
    public static Task<(byte[] Zip, BackupManifest Manifest)> CreateAsync(ISentinelClient? client, string droverVersion, Action<string>? log = null, CancellationToken ct = default, IDefenderClient? defenderClient = null) => CreateAsync(client, droverVersion, Limits.Default, log, ct, defenderClient);
    internal static async Task<(byte[] Zip, BackupManifest Manifest)> CreateAsync(ISentinelClient? client, string droverVersion, Limits limits, Action<string>? log = null, CancellationToken ct = default, IDefenderClient? defenderClient = null)
    {
        var sentinelConfigured = client is { Target.IsConfigured: true };
        var manifest = new BackupManifest
        {
            DroverVersion = droverVersion,
            SubscriptionId = sentinelConfigured ? client!.Target.SubscriptionId : "",
            ResourceGroupName = sentinelConfigured ? client!.Target.ResourceGroupName : "",
            WorkspaceName = sentinelConfigured ? client!.Target.WorkspaceName : (defenderClient?.Target.DisplayTarget ?? ""),
            Location = sentinelConfigured ? client!.Target.Location : null,
            DefenderTenantId = defenderClient?.Target is { IsConfigured: true } dt ? (string.IsNullOrWhiteSpace(dt.TenantId) ? new Uri(dt.GraphEndpoint).Host : dt.TenantId.Trim()) : null
        };
        var files = new SortedDictionary<string, byte[]>(StringComparer.Ordinal); var rowFiles = new Dictionary<string, (string Alias, int Rows)>(StringComparer.Ordinal);
        void Add(string kindDir, string name, JsonObject obj) => files[$"raw/{kindDir}/{SafeSegment(name)}.json"] = Encoding.UTF8.GetBytes(obj.ToJsonString(DroverInternal.JsonIndented));

        if (client is not null && (sentinelConfigured || defenderClient is null))
        foreach (var kind in RawResourceKinds.All)
        {
            ct.ThrowIfCancellationRequested();
            List<JsonObject> items;
            try { items = await client.ListRawResourcesAsync(kind, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { manifest.Warnings.Add($"{kind}: not backed up ({FirstLine(ex.Message)})"); continue; }
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var o in items)
            {
                var name = TryStr(o["name"]);
                if (string.IsNullOrWhiteSpace(name)) continue;
                var unique = seen.Add(SafeSegment(name)) ? name : $"{name}-{DeterministicGuid.FromString(name).ToString("N")[..6]}";
                Add(kind, unique, o);
            }
            manifest.Counts[kind] = items.Count;
            log?.Invoke($"  {kind,-16} {items.Count}");

            if (kind == RawResourceKinds.Watchlists)
            {
                var total = 0;
                var seenWlItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var wl in items)
                {
                    var alias = TryStr((wl["properties"] as JsonObject)?["watchlistAlias"]) ?? TryStr(wl["name"]);
                    if (string.IsNullOrWhiteSpace(alias)) continue;
                    try
                    {
                        var rows = await client.ListRawResourcesAsync(RawResourceKinds.WatchlistItems(alias), ct);
                        var arr = new JsonArray(); foreach (var r in rows) arr.Add(r.DeepClone());
                        var seg = SafeSegment(alias);
                        var fileName = seenWlItems.Add(seg) ? seg : $"{seg}-{DeterministicGuid.FromString(alias).ToString("N")[..6]}";
                        files[$"raw/watchlistItems/{fileName}.json"] = Encoding.UTF8.GetBytes(new JsonObject { ["alias"] = alias, ["items"] = arr }.ToJsonString(DroverInternal.JsonIndented));
                        rowFiles[$"raw/watchlistItems/{fileName}.json"] = (alias, rows.Count);
                        total += rows.Count;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException) { manifest.Warnings.Add($"watchlist '{alias}' items: not backed up ({FirstLine(ex.Message)})"); }
                }
                manifest.Counts["watchlistItems"] = total;
                log?.Invoke($"  {"watchlistItems",-16} {total}");
            }
        }

        if (defenderClient is not null)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var detections = await defenderClient.ListRawDetectionRulesAsync(ct);
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var obj in detections)
                {
                    var id = TryStr(obj["id"]) ?? TryStr(obj["displayName"]);
                    if (string.IsNullOrWhiteSpace(id)) continue;
                    var unique = seen.Add(SafeSegment(id)) ? id : $"{id}-{DeterministicGuid.FromString(id).ToString("N")[..6]}";
                    Add(RawResourceKinds.DefenderDetections, unique, obj);
                }
                manifest.Counts[RawResourceKinds.DefenderDetections] = detections.Count;
                log?.Invoke($"  {RawResourceKinds.DefenderDetections,-16} {detections.Count}");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                manifest.Warnings.Add($"{RawResourceKinds.DefenderDetections}: not backed up ({FirstLine(ex.Message)})");
            }
        }

        // Leave out rows that no restore would unpack, and say so, instead of writing a file that nothing can restore
        foreach (var (path, row) in rowFiles.OrderByDescending(r => files[r.Key].Length).ThenBy(r => r.Key, StringComparer.Ordinal))
        {
            if (files[path].Length <= limits.EntryBytes && files.Values.Sum(f => (long)f.Length) <= limits.TotalBytes) break;
            manifest.Warnings.Add($"watchlist '{row.Alias}' items: not backed up ({row.Rows} rows take {Limits.Megabytes(files[path].Length)}, and a restore unpacks at most {Limits.Megabytes(limits.EntryBytes)} per file and {Limits.Megabytes(limits.TotalBytes)} in all)");
            manifest.Counts["watchlistItems"] -= row.Rows;
            files.Remove(path);
        }
        if (files.Count >= limits.Entries || files.Values.Any(f => f.Length > limits.EntryBytes) || files.Values.Sum(f => (long)f.Length) > limits.TotalBytes)
            throw new InvalidOperationException($"This workspace is too large to back up: a restore unpacks at most {limits.Entries} files, {Limits.Megabytes(limits.EntryBytes)} per file and {Limits.Megabytes(limits.TotalBytes)} in all.");

        foreach (var (path, data) in files) manifest.Files[path] = Sha256(data);
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (path, data) in files) await WriteEntryAsync(zip, path, data, ct);
            await WriteEntryAsync(zip, ManifestName, JsonSerializer.SerializeToUtf8Bytes(manifest, DroverInternal.JsonCamelIndented), ct);
        }
        return (ms.ToArray(), manifest);
    }

    private static async Task WriteEntryAsync(ZipArchive zip, string path, byte[] data, CancellationToken ct)
    {
        var e = zip.CreateEntry(path, CompressionLevel.Optimal);
        e.LastWriteTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero); // deterministic archive bytes for identical content
        await using var s = e.Open(); await s.WriteAsync(data, ct);
    }

    private static string FirstLine(string s) { var clean = SecretScrubber.Scrub(s); var i = clean.IndexOfAny(['\r', '\n']); var l = i < 0 ? clean : clean[..i]; return l.Length > 240 ? l[..240] + "..." : l; }

    /// <summary>Opens a backup zip and verifies every file against the manifest. Throws on tampering, truncation, unsafe paths, or decompression-bomb limits.</summary>
    public static (BackupManifest Manifest, Dictionary<string, byte[]> Files) Open(byte[] zipBytes) => Open(zipBytes, Limits.Default);
    internal static (BackupManifest Manifest, Dictionary<string, byte[]> Files) Open(byte[] zipBytes, Limits limits)
    {
        using var zip = new ZipArchive(new MemoryStream(zipBytes), ZipArchiveMode.Read);
        if (zip.Entries.Count > limits.Entries)
            throw new InvalidDataException($"Backup archive contains {zip.Entries.Count} entries, exceeding the maximum allowed ({limits.Entries}).");
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        long totalBytes = 0;
        var buffer = new byte[81920];
        foreach (var e in zip.Entries)
        {
            if (e.FullName.EndsWith('/')) continue;
            if (HasUnsafeArchivePath(e.FullName))
                throw new InvalidDataException($"Backup contains unsafe entry path '{e.FullName}'.");
            if (files.ContainsKey(e.FullName))
                throw new InvalidDataException($"Backup contains duplicate entry '{e.FullName}'.");
            using var s = e.Open();
            using var ms = new MemoryStream();
            long entryBytes = 0;
            int read;
            while ((read = s.Read(buffer, 0, buffer.Length)) > 0)
            {
                entryBytes += read;
                totalBytes += read;
                if (entryBytes > limits.EntryBytes)
                    throw new InvalidDataException($"Backup entry '{e.FullName}' exceeds maximum allowed uncompressed size ({Limits.Megabytes(limits.EntryBytes)}).");
                if (totalBytes > limits.TotalBytes)
                    throw new InvalidDataException($"Backup archive exceeds maximum allowed total uncompressed size ({Limits.Megabytes(limits.TotalBytes)}).");
                ms.Write(buffer, 0, read);
            }
            files[e.FullName] = ms.ToArray();
        }
        if (!files.Remove(ManifestName, out var mBytes)) throw new InvalidDataException($"Not a Drover backup: '{ManifestName}' is missing.");
        BackupManifest manifest;
        try { manifest = JsonSerializer.Deserialize<BackupManifest>(mBytes, DroverInternal.JsonCamel) ?? throw new InvalidDataException("Backup manifest is empty."); }
        catch (JsonException ex) { throw new InvalidDataException($"Backup manifest '{ManifestName}' is not valid JSON: {ex.Message}", ex); }
        if (string.IsNullOrEmpty(manifest.ApiVersion) || !manifest.ApiVersion.StartsWith("drover-backup/", StringComparison.Ordinal)) throw new InvalidDataException($"Unsupported backup format '{manifest.ApiVersion ?? "(null)"}'.");
        if (manifest.Files is null) throw new InvalidDataException("Backup manifest 'files' map is missing.");
        foreach (var (path, hash) in manifest.Files)
        {
            if (!files.TryGetValue(path, out var data)) throw new InvalidDataException($"Backup is incomplete: '{path}' is listed in the manifest but missing from the archive.");
            var actualHash = Encoding.ASCII.GetBytes(Sha256(data));
            var expectedHash = Encoding.ASCII.GetBytes((hash ?? "").Trim().ToLowerInvariant());
            if (actualHash.Length != expectedHash.Length || !CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                throw new InvalidDataException($"Backup integrity check failed for '{path}' (SHA-256 mismatch).");
        }
        foreach (var extra in files.Keys.Where(k => !manifest.Files.ContainsKey(k))) throw new InvalidDataException($"Backup contains unlisted file '{extra}'.");
        return (manifest, files);
    }

    private static bool HasUnsafeArchivePath(string fullName)
    {
        if (string.IsNullOrWhiteSpace(fullName) || fullName.Contains('\\') || fullName.Contains('\0') || fullName.StartsWith('/') || Path.IsPathRooted(fullName))
            return true;
        foreach (var seg in fullName.Split('/'))
            if (seg.Length == 0 || seg is "." or "..") return true;
        return false;
    }

    /// <summary>Strips server-owned fields so a GET body can be PUT back.</summary>
    public static JsonObject CleanForPut(JsonObject raw)
    {
        var o = (JsonObject)raw.DeepClone();
        foreach (var k in ReadOnlyTopLevel) o.Remove(k);
        o.Remove("name");
        if (o["properties"] is JsonObject p) foreach (var k in p.Select(x => x.Key).Where(ReadOnlyProps.Contains).ToList()) p.Remove(k);
        return o;
    }

    /// <summary>
    /// Literal, case-insensitive replacements made in one pass, longest match first, so no replacement can change or hide the text
    /// another one looks for: rewriting a subscription ID must not stop the workspace path that contains it from matching.
    /// </summary>
    internal sealed class TextRewriter
    {
        private readonly Dictionary<string, string> _map = new(StringComparer.OrdinalIgnoreCase);
        private readonly Regex? _pattern;

        /// <param name="workspace">The old and new workspace resource path. Matches the whole name only, so <c>ws</c> does not match in <c>ws-dev</c>.</param>
        public TextRewriter(IEnumerable<KeyValuePair<string, string>> rewrites, (string From, string To)? workspace = null)
        {
            foreach (var (from, to) in rewrites) if (!string.IsNullOrEmpty(from)) _map.TryAdd(from, to);
            var whole = workspace is { } w && _map.TryAdd(w.From, w.To) ? w.From : null;
            if (_map.Count > 0)
                _pattern = new(string.Join('|', _map.Keys.OrderByDescending(k => k.Length).Select(k => Regex.Escape(k) + (k == whole ? "(?![A-Za-z0-9-])" : ""))), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        public string Apply(string s) => _pattern is null ? s : _pattern.Replace(s, m => _map[m.Value]);
    }

    /// <summary>Applies the rewrites to every string value of the JSON tree.</summary>
    internal static void Rewrite(JsonNode? node, TextRewriter rewrites, int depth = 0)
    {
        if (node is null || depth > 64) return;
        switch (node)
        {
            case JsonObject obj:
                foreach (var k in obj.Select(x => x.Key).ToList())
                    if (obj[k] is JsonValue v && v.TryGetValue<string>(out var s)) obj[k] = rewrites.Apply(s);
                    else Rewrite(obj[k], rewrites, depth + 1);
                break;
            case JsonArray arr:
                for (var i = 0; i < arr.Count; i++)
                    if (arr[i] is JsonValue v && v.TryGetValue<string>(out var s)) arr[i] = rewrites.Apply(s);
                    else Rewrite(arr[i], rewrites, depth + 1);
                break;
        }
    }

    /// <summary>Restores (or migrates, when the target differs from the backup's source workspace) a verified backup.</summary>
    public static async Task<List<ItemDeploymentResult>> RestoreAsync(byte[] zipBytes, ISentinelClient? client, RestoreOptions options, Action<string>? log = null, CancellationToken ct = default, IDefenderClient? defenderClient = null)
    {
        var (manifest, files) = Open(zipBytes);
        var hasDefenderEntries = files.Keys.Any(k => k.StartsWith($"raw/{RawResourceKinds.DefenderDetections}/", StringComparison.Ordinal))
            || (manifest.Warnings ?? []).Any(w => w is not null && IsGapFor(RawResourceKinds.DefenderDetections, w));
        var kinds = options.Kinds ?? new HashSet<string>(hasDefenderEntries ? [.. DefaultRestoreKinds, RawResourceKinds.DefenderDetections] : DefaultRestoreKinds, StringComparer.OrdinalIgnoreCase);
        var results = new List<ItemDeploymentResult>();
        var sentinelConfigured = client is { Target.IsConfigured: true };
        var crossWorkspace = sentinelConfigured && !string.IsNullOrWhiteSpace(manifest.SubscriptionId) && !string.Equals(manifest.SourceWorkspaceResourcePath, client!.Target.WorkspaceResourcePath, StringComparison.OrdinalIgnoreCase);
        var rewrites = new TextRewriter(options.Rewrites, crossWorkspace ? (manifest.SourceWorkspaceResourcePath, client!.Target.WorkspaceResourcePath) : null);
        if (crossWorkspace) log?.Invoke($"Migrating content from '{manifest.WorkspaceName}' to '{client!.Target.WorkspaceName}' (workspace resource ids rewritten).");

        List<(string Name, JsonObject Body)> Load(string kind)
        {
            var list = new List<(string Name, JsonObject Body)>();
            foreach (var f in files.Where(f => f.Key.StartsWith($"raw/{kind}/", StringComparison.Ordinal)).OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                JsonNode? node;
                try { node = JsonNode.Parse(f.Value); }
                catch (JsonException ex) { throw new InvalidDataException($"Backup entry '{f.Key}' is not valid JSON: {ex.Message}", ex); }
                if (node is JsonObject o && TryStr(o["name"]) is { Length: > 0 } n) list.Add((n, o));
            }
            return list;
        }

        var sentinelEntriesRequested = RawResourceKinds.All.Any(k => kinds.Contains(k) && files.Keys.Any(f => f.StartsWith($"raw/{k}/", StringComparison.Ordinal)));
        if (sentinelEntriesRequested && (client is null || !sentinelConfigured))
        {
            results.Add(new("SentinelWorkspace", "*", "Sentinel content", false, "Failed", "Backup contains Sentinel workspace content, but no Sentinel workspace is configured. Provide --subscription, --rg, and --workspace (or limit to --kinds defenderDetections)."));
        }
        else if (client is not null && (sentinelConfigured || !hasDefenderEntries))
        foreach (var kind in RawResourceKinds.All)
        {
            if (!kinds.Contains(kind)) continue;
            ct.ThrowIfCancellationRequested();
            var items = Load(kind);
            if ((manifest.Warnings ?? []).FirstOrDefault(w => w is not null && IsGapFor(kind, w)) is { } gap)
                results.Add(new(kind, "*", kind, false, "Failed", $"The backup could not read this content when it was taken, so there is nothing to restore. {gap}"));
            if (items.Count == 0) continue;
            HashSet<string> existing; var locations = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var live = await client.ListRawResourcesAsync(kind, ct);
                existing = live.Select(o => TryStr(o["name"]) ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var o in live) if (TryStr(o["name"]) is { } n && TryStr(o["location"]) is { Length: > 0 } at) locations[n] = at;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new(kind, "*", kind, false, "Failed", $"Cannot read target collection: {FirstLine(ex.Message)}")); continue; }

            if (kind == RawResourceKinds.ContentPackages)
            {
                foreach (var (name, body) in items)
                {
                    var p = body["properties"] as JsonObject;
                    var contentId = TryStr(p?["contentId"]) ?? name; var display = TryStr(p?["displayName"]) ?? contentId;
                    if (existing.Contains(name) || existing.Contains(contentId)) { results.Add(new("ContentHubSolution", contentId, display, true, "Skipped", "Already installed")); continue; }
                    await RunAsync(results, "ContentHubSolution", contentId, display, options.DryRun ? "WouldInstall" : "Installed", options.DryRun, () => client.InstallContentHubSolutionAsync(contentId, null, ct));
                }
                continue;
            }

            if (kind == RawResourceKinds.Watchlists)
            {
                foreach (var (name, body) in items)
                {
                    WatchlistDefinition wl;
                    try { wl = ToWatchlist(body, files, rewrites); }
                    catch (WatchlistRowsMissingException ex) { results.Add(new("Watchlist", name, name, false, "Failed", ex.Message)); continue; }
                    if (existing.Contains(wl.Alias) && !options.Overwrite) { results.Add(new("Watchlist", wl.Alias, wl.DisplayName, true, "Skipped", await DescribeExistingWatchlistAsync(client, wl, ct))); continue; }
                    await RunAsync(results, "Watchlist", wl.Alias, wl.DisplayName, $"{(options.DryRun ? "Would" : "")}{(existing.Contains(wl.Alias) ? "Sync" : "Create")} ({wl.Items.Count} items)", options.DryRun, () => client.UpsertWatchlistAsync(wl, ct));
                    // The watchlist may now exist with only some of its rows, and a plain second run would skip it
                    if (results[^1] is { Succeeded: false } failed) results[^1] = failed with { Message = $"{failed.Message} Some rows may be missing: run it again with --overwrite --kinds watchlists." };
                }
                continue;
            }

            foreach (var (origName, raw) in items)
            {
                var body = CleanForPut(raw);
                Rewrite(body, rewrites);
                var name = origName;
                var display = TryStr((body["properties"] as JsonObject)?["displayName"]) ?? name;
                if (kind == RawResourceKinds.Workbooks)
                {
                    // Workbook names are unique per resource group, so a cross-workspace copy into the same RG needs its own id.
                    if (crossWorkspace) name = DeterministicGuid.FromString($"workbook-migrate:{client.Target.WorkspaceResourcePath}:{origName}").ToString();
                    // Azure refuses to move one that is there already
                    if (locations.TryGetValue(name, out var at)) body["location"] = at;
                    else if (!string.IsNullOrWhiteSpace(client.Target.Location)) body["location"] = client.Target.Location;
                }
                if (kind == RawResourceKinds.AlertRules && options.DisableRules && body["properties"] is JsonObject rp)
                {
                    foreach (var ek in rp.Select(x => x.Key).Where(k => k.Equals("enabled", StringComparison.OrdinalIgnoreCase)).ToList()) rp.Remove(ek);
                    rp["enabled"] = false;
                }
                // Log Analytics only replaces an existing saved search when the etag is "*"
                if (kind == RawResourceKinds.SavedSearches) body["etag"] = "*";
                var exists = existing.Contains(name);
                if (exists && !options.Overwrite) { results.Add(new(kind, name, display, true, "Skipped", "Exists (pass --overwrite to replace)")); continue; }
                var action = options.DryRun ? (exists ? "WouldOverwrite" : "WouldCreate") : (exists ? "Overwritten" : "Created");
                await RunAsync(results, kind, name, display, action, options.DryRun, () => client.PutRawResourceAsync(kind, name, body, ct));
            }
        }

        if (kinds.Contains(RawResourceKinds.DefenderDetections))
        {
            ct.ThrowIfCancellationRequested();
            if ((manifest.Warnings ?? []).FirstOrDefault(w => w is not null && IsGapFor(RawResourceKinds.DefenderDetections, w)) is { } defGap)
                results.Add(new("DefenderDetection", "*", RawResourceKinds.DefenderDetections, false, "Failed", $"The backup could not read Defender XDR custom detections when it was taken, so there is nothing to restore. {defGap}"));
            var defItems = new List<(string Id, JsonObject Body)>();
            foreach (var f in files.Where(f => f.Key.StartsWith($"raw/{RawResourceKinds.DefenderDetections}/", StringComparison.Ordinal)).OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                JsonNode? node;
                try { node = JsonNode.Parse(f.Value); }
                catch (JsonException ex) { throw new InvalidDataException($"Backup entry '{f.Key}' is not valid JSON: {ex.Message}", ex); }
                if (node is JsonObject o && (TryStr(o["id"]) ?? TryStr(o["displayName"])) is { Length: > 0 } id)
                    defItems.Add((id, o));
            }
            if (defItems.Count > 0)
            {
                if (defenderClient is null)
                {
                    results.Add(new("DefenderDetection", "*", RawResourceKinds.DefenderDetections, false, "Failed", $"Backup contains {defItems.Count} Defender XDR custom detection(s), but Defender tenant auth is not configured. Pass --tenant / DEFENDER_TENANT_ID / AZURE_TENANT_ID or --graph-token / GRAPH_ACCESS_TOKEN (or exclude with --kinds)."));
                }
                else
                {
                    HashSet<string>? liveDefIds = null;
                    try
                    {
                        var liveDef = await defenderClient.ListRawDetectionRulesAsync(ct);
                        liveDefIds = liveDef.Select(o => TryStr(o["id"]) ?? "").Where(s => s.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        results.Add(new("DefenderDetection", "*", RawResourceKinds.DefenderDetections, false, "Failed", $"Cannot read target Defender XDR custom detections: {FirstLine(ex.Message)}"));
                    }
                    if (liveDefIds is not null)
                    {
                        foreach (var (id, raw) in defItems)
                        {
                            var body = (JsonObject)raw.DeepClone();
                            Rewrite(body, rewrites);
                            if (options.DisableRules) body["status"] = DefenderDetectionDefinition.StatusDisabled;
                            else if (string.Equals(TryStr(body["status"]), DefenderDetectionDefinition.StatusAutoDisabled, StringComparison.OrdinalIgnoreCase))
                                body["status"] = DefenderDetectionDefinition.StatusDisabled;
                            var display = TryStr(body["displayName"]) ?? id;
                            var exists = liveDefIds.Contains(id);
                            if (exists && !options.Overwrite)
                            {
                                results.Add(new("DefenderDetection", id, display, true, "Skipped", "Exists (pass --overwrite to replace)"));
                                continue;
                            }
                            var action = options.DryRun ? (exists ? "WouldOverwrite" : "WouldCreate") : (exists ? "Overwritten" : "Created");
                            await RunAsync(results, "DefenderDetection", id, display, action, options.DryRun, () => defenderClient.PutRawDetectionRuleAsync(id, body, exists, ct));
                        }
                    }
                }
            }
        }

        if (crossWorkspace && client is not null) await WarnOnUnresolvedReferencesAsync(files, manifest, client, results, rewrites, ct);
        return results;
    }

    private static async Task<string> DescribeExistingWatchlistAsync(ISentinelClient client, WatchlistDefinition wl, CancellationToken ct)
    {
        try
        {
            var live = (await client.ListRawResourcesAsync(RawResourceKinds.WatchlistItems(wl.Alias), ct)).Count;
            if (live != wl.Items.Count) return $"Exists with {live} row(s), and the backup has {wl.Items.Count} (pass --overwrite to replace)";
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { } // The count only adds detail
        return "Exists (pass --overwrite to replace)";
    }

    private static async Task RunAsync(List<ItemDeploymentResult> results, string type, string id, string name, string action, bool dryRun, Func<Task> work)
    {
        if (dryRun) { results.Add(new(type, id, name, true, action)); return; }
        try { await work(); results.Add(new(type, id, name, true, action)); }
        catch (Exception ex) when (ex is not OperationCanceledException) { results.Add(new(type, id, name, false, "Failed", FirstLine(ex.Message))); }
    }

    private static WatchlistDefinition ToWatchlist(JsonObject rawBody, Dictionary<string, byte[]> files, TextRewriter rewrites)
    {
        var body = (JsonObject)rawBody.DeepClone();
        var origAlias = TryStr((rawBody["properties"] as JsonObject)?["watchlistAlias"]) ?? TryStr(rawBody["name"]) ?? "";
        Rewrite(body, rewrites);
        var p = body["properties"] as JsonObject;
        string? S(string k) => TryStr(p?[k]);
        var alias = S("watchlistAlias") ?? TryStr(body["name"]) ?? origAlias;
        var wl = new WatchlistDefinition
        {
            Alias = alias, DisplayName = S("displayName") ?? alias, Description = S("description") ?? "", Provider = S("provider") ?? "Drover",
            Source = S("source") ?? "Local file", ItemsSearchKey = S("itemsSearchKey") ?? "", DefaultDuration = S("defaultDuration") ?? "P14D",
            Labels = p?["labels"] is JsonArray la ? la.Select(x => x?.ToString()).OfType<string>().ToList() : []
        };
        var wlItemsKey = $"raw/watchlistItems/{SafeSegment(origAlias)}.json";
        var wlItemsHashedKey = $"raw/watchlistItems/{SafeSegment(origAlias)}-{DeterministicGuid.FromString(origAlias).ToString("N")[..6]}.json";
        byte[]? bytes = null;
        string? matchedKey = null;
        // Other Drover versions number clashing file names differently, so fall back to the alias recorded inside each file
        foreach (var candKey in new[] { wlItemsKey, wlItemsHashedKey }.Concat(files.Keys.Where(k => k.StartsWith("raw/watchlistItems/", StringComparison.Ordinal)).Order(StringComparer.Ordinal)).Distinct(StringComparer.Ordinal))
        {
            if (files.TryGetValue(candKey, out var candBytes))
            {
                JsonNode? probe;
                try { probe = JsonNode.Parse(candBytes); }
                catch (JsonException ex) { throw new InvalidDataException($"Backup entry '{candKey}' is not valid JSON: {ex.Message}", ex); }
                var docAlias = TryStr((probe as JsonObject)?["alias"]);
                if ((string.IsNullOrEmpty(docAlias) && (candKey == wlItemsKey || candKey == wlItemsHashedKey)) || string.Equals(docAlias, origAlias, StringComparison.OrdinalIgnoreCase))
                {
                    bytes = candBytes;
                    matchedKey = candKey;
                    break;
                }
            }
        }
        if (bytes is null) throw new WatchlistRowsMissingException(origAlias);
        if (matchedKey is not null)
        {
            JsonNode? parsedDoc;
            try { parsedDoc = JsonNode.Parse(bytes); }
            catch (JsonException ex) { throw new InvalidDataException($"Backup entry '{matchedKey}' is not valid JSON: {ex.Message}", ex); }
            if (parsedDoc is JsonObject doc)
            {
                Rewrite(doc, rewrites);
                if (doc["items"] is JsonArray rows)
                    foreach (var r in rows.OfType<JsonObject>())
                        if ((r["properties"] as JsonObject)?["itemsKeyValue"] is JsonObject kvp)
                        {
                            var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                            foreach (var kv in kvp)
                                row[kv.Key] = kv.Value is JsonValue jv && jv.TryGetValue<string>(out var s) ? s : kv.Value?.ToJsonString();
                            wl.Items.Add(row);
                        }
            }
        }
        return wl;
    }

    /// <summary>The backup could not read this watchlist's rows, so restoring it would silently leave it empty.</summary>
    private sealed class WatchlistRowsMissingException(string alias) : Exception($"The backup has no rows for watchlist '{alias}' (see the warnings in its manifest), so it was not restored.");

    /// <summary>Cross-workspace only: flags playbooks the target cannot see and KQL that still names the source workspace.</summary>
    private static async Task WarnOnUnresolvedReferencesAsync(Dictionary<string, byte[]> files, BackupManifest manifest, ISentinelClient client, List<ItemDeploymentResult> results, TextRewriter rewrites, CancellationToken ct)
    {
        var playbooks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        static JsonNode? TryParseNode(byte[] data) { try { return JsonNode.Parse(data); } catch (JsonException) { return null; } }
        foreach (var (path, data) in files.Where(f => f.Key.StartsWith("raw/automationRules/", StringComparison.Ordinal)))
            if (TryParseNode(data)?["properties"]?["actions"] is JsonArray acts)
                foreach (var a in acts.OfType<JsonObject>())
                    if (TryStr(a["actionConfiguration"]?["logicAppResourceId"]) is { Length: > 0 } la)
                        playbooks.Add(rewrites.Apply(la));
        foreach (var pb in playbooks)
        {
            try
            {
                if (await client.GetArmResourceAsync(pb, "2019-05-01", ct) is null)
                    results.Add(new("Playbook", pb, pb.Split('/')[^1], true, "Warning", "Referenced by an automation rule but not reachable from the target; deploy the Logic App and grant Sentinel permissions, or pass --rewrite old=new."));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                results.Add(new("Playbook", pb, pb.Split('/')[^1], true, "Warning", $"Could not verify playbook reachability ({FirstLine(ex.Message)}); confirm Logic App access or pass --rewrite old=new."));
            }
        }
        if (!string.IsNullOrWhiteSpace(manifest.WorkspaceName))
        {
            foreach (var (path, data) in files.Where(f => f.Key.StartsWith("raw/alertRules/", StringComparison.Ordinal) || f.Key.StartsWith("raw/savedSearches/", StringComparison.Ordinal)))
            {
                var q = TryStr(TryParseNode(data)?["properties"]?["query"]) is { } text ? rewrites.Apply(text) : null;
                if (q is not null && (q.Contains($"workspace(\"{manifest.WorkspaceName}\")", StringComparison.OrdinalIgnoreCase) || q.Contains($"workspace('{manifest.WorkspaceName}')", StringComparison.OrdinalIgnoreCase)))
                    results.Add(new("Query", path, path, true, "Warning", $"KQL still references source workspace('{manifest.WorkspaceName}'); review cross-workspace queries."));
            }
        }
    }

    /// <summary>Blob layout: <c>[prefix/]&lt;subscription&gt;/&lt;rg&gt;/&lt;workspace&gt;/&lt;yyyyMMddTHHmmssZ&gt;.zip</c>, or <c>[prefix/]defender/&lt;tenant&gt;/&lt;yyyyMMddTHHmmssZ&gt;.zip</c> for Defender-only backups.</summary>
    public static string BlobPrefix(SentinelWorkspaceTarget t, string? prefix) => $"{(string.IsNullOrWhiteSpace(prefix) ? "" : prefix.Trim('/') + "/")}{t.SubscriptionId}/{t.ResourceGroupName}/{t.WorkspaceName}/".ToLowerInvariant();
    public static string BlobPrefixForDefender(string tenantIdentifier, string? prefix) => $"{(string.IsNullOrWhiteSpace(prefix) ? "" : prefix.Trim('/') + "/")}defender/{SafeSegment(tenantIdentifier)}/".ToLowerInvariant();
    public static string BlobName(SentinelWorkspaceTarget t, string? prefix, DateTimeOffset at) => $"{BlobPrefix(t, prefix)}{at.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}.zip";
    public static string BlobNameForPrefix(string blobPrefix, DateTimeOffset at) => $"{blobPrefix}{at.UtcDateTime.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture)}.zip";

    /// <summary>Only names <see cref="BlobName"/> gives its files, so another zip in the folder is neither deleted nor counted as a backup.</summary>
    private static bool IsBackupName(ReadOnlySpan<char> name) =>
        name.EndsWith(".zip", StringComparison.Ordinal) && DateTime.TryParseExact(name[..^4], "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);

    /// <summary>Deletes all but the newest <paramref name="keep"/> backups under the workspace prefix. Returns deleted names.</summary>
    public static async Task<List<string>> PruneAsync(IBlobStore store, string workspacePrefix, int keep, bool dryRun, CancellationToken ct = default)
    {
        if (keep < 1) throw new ArgumentOutOfRangeException(nameof(keep), "Keep at least one backup.");
        if (string.IsNullOrWhiteSpace(workspacePrefix) || workspacePrefix.Trim('/').Length == 0)
            throw new InvalidOperationException("Refusing to prune backups under an empty blob prefix.");
        var backups = (await store.ListAsync(workspacePrefix, ct)).Where(b => b.Name.StartsWith(workspacePrefix, StringComparison.Ordinal) && IsBackupName(b.Name.AsSpan(workspacePrefix.Length))).OrderByDescending(b => b.Name, StringComparer.Ordinal).ToList();
        var doomed = backups.Skip(keep).Select(b => b.Name).ToList();
        if (!dryRun) foreach (var n in doomed) await store.DeleteAsync(n, ct);
        return doomed;
    }
}
