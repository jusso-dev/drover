using Drover.Core.Loaders;
using Drover.Core.Models;

namespace Drover.Core.Services;

/// <summary>One analytic rule YAML file discovered during a recursive folder scan.</summary>
public sealed record DiscoveredRuleFile(string FilePath, string RelativePath, string FolderPath, string RelativeFolder, string RuleId, string DisplayName, string Kind, bool AlreadyCovered = false);

/// <summary>One subfolder containing discovered analytic rule YAML files.</summary>
public sealed record DiscoveredRuleFolder(string FolderPath, string RelativeFolder, List<DiscoveredRuleFile> Rules, bool AlreadyCovered);

/// <summary>Result of scanning a directory tree for analytic rule YAML subfolders (and optionally adding them to a manifest).</summary>
public sealed record RuleDiscoveryResult(
    string RootDirectory,
    string? ManifestPath,
    List<DiscoveredRuleFolder> Folders,
    List<string> AddedEntries,
    List<string> SkippedFiles,
    bool ManifestWritten)
{
    public int TotalRules => Folders.Sum(f => f.Rules.Count);
}

/// <summary>
/// Recursively discovers subfolders containing Microsoft Sentinel analytic rule YAML files, filtering out non-rule YAML
/// (manifests, overlays, Sigma rules, automation rules, parsers, hunting queries, CI pipelines, and retired stubs),
/// and can idempotently add newly discovered subfolders to <see cref="DroverManifest.AnalyticRules"/>.
/// </summary>
public static class RuleDiscoveryService
{
    private static readonly HashSet<string> IgnoredDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".github", ".azuredevops", ".vs", ".vscode", ".idea", "bin", "obj", "node_modules"
    };

    private static readonly HashSet<string> AnalyticRuleMarkerKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "severity", "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold",
        "suppressionDuration", "suppressionEnabled", "alertRuleTemplateName",
        "eventGroupingSettings", "eventGroupingAggregationKind", "incidentConfiguration", "productFilter"
    };

    private static readonly HashSet<string> AnalyticRuleKinds = new(StringComparer.OrdinalIgnoreCase)
    {
        "Scheduled", "NRT", "Fusion", "ThreatIntelligence", "MicrosoftSecurityIncidentCreation", "MLBehaviorAnalytics", "AlertRuleTemplate"
    };

    private static readonly HashSet<string> PipelineKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "stages", "jobs", "steps", "pool", "on", "pr", "trigger"
    };

    private static readonly EnumerationOptions RecurseOpts = new()
    {
        RecurseSubdirectories = true,
        IgnoreInaccessible = true,
        AttributesToSkip = 0
    };

    /// <summary>
    /// Scans <paramref name="rootDirectory"/> recursively for analytic rule YAML files grouped by subfolder.
    /// When <paramref name="manifestPath"/> is provided and exists, marks each folder with whether its rules are already
    /// covered by the manifest's <c>analyticRules</c> entries.
    /// </summary>
    public static RuleDiscoveryResult Discover(string rootDirectory, string? manifestPath = null)
    {
        var fullRoot = Path.GetFullPath(rootDirectory);
        if (!Directory.Exists(fullRoot)) throw new DirectoryNotFoundException($"Directory not found: '{fullRoot}'.");

        var fullManifest = string.IsNullOrWhiteSpace(manifestPath) ? null : Path.GetFullPath(manifestPath);
        var relBase = fullManifest is not null ? Path.GetDirectoryName(fullManifest)! : fullRoot;

        var coveredFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (fullManifest is not null && File.Exists(fullManifest))
        {
            var manifest = new BundleOrchestrator().LoadManifest(fullManifest);
            foreach (var entry in manifest.AnalyticRules)
                foreach (var f in BundleOrchestrator.ResolveFiles(relBase, entry, ".yaml", ".yml", ".json"))
                    coveredFiles.Add(Path.GetFullPath(f));
        }

        var byFolder = new Dictionary<string, List<DiscoveredRuleFile>>(StringComparer.OrdinalIgnoreCase);
        var skipped = new List<string>();

        foreach (var file in EnumerateYamlFiles(fullRoot))
        {
            if (fullManifest is not null && string.Equals(file, fullManifest, StringComparison.OrdinalIgnoreCase)) continue;
            if (!TryLoadAnalyticRuleYaml(file, out var rule, out var reason))
            {
                if (reason is not null) skipped.Add($"{FormatRelative(relBase, file)}: {reason}");
                continue;
            }

            var folder = Path.GetDirectoryName(file)!;
            var relFolder = FormatRelativeFolder(relBase, folder);
            var relFile = FormatRelative(relBase, file);
            if (!byFolder.TryGetValue(folder, out var list)) byFolder[folder] = list = [];
            list.Add(new(file, relFile, folder, relFolder, rule!.ResolveRuleId(), rule.DisplayName, rule.Kind, coveredFiles.Contains(file)));
        }

        var folders = byFolder
            .Select(kv => new DiscoveredRuleFolder(
                kv.Key,
                FormatRelativeFolder(relBase, kv.Key),
                kv.Value.OrderBy(r => r.RelativePath, StringComparer.OrdinalIgnoreCase).ToList(),
                kv.Value.All(r => coveredFiles.Contains(r.FilePath))))
            .OrderBy(f => f.RelativeFolder, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new(fullRoot, fullManifest, folders, [], skipped, false);
    }

    /// <summary>
    /// Discovers analytic rule YAML subfolders under <paramref name="rootDirectory"/> and adds any uncovered subfolders
    /// to <c>analyticRules</c> in <paramref name="manifestPath"/> (creating the manifest if it does not exist yet).
    /// Idempotent: already-covered folders and nested child folders covered by a newly added parent folder are not duplicated.
    /// </summary>
    public static RuleDiscoveryResult DiscoverAndAdd(string rootDirectory, string manifestPath, bool dryRun = false, string? bundleName = null)
    {
        var fullManifest = Path.GetFullPath(manifestPath);
        var manifestDir = Path.GetDirectoryName(fullManifest)!;
        var scan = Discover(rootDirectory, fullManifest);

        var exists = File.Exists(fullManifest);
        var manifest = exists
            ? new BundleOrchestrator().LoadManifest(fullManifest)
            : new DroverManifest
            {
                Name = string.IsNullOrWhiteSpace(bundleName) ? (Path.GetFileName(manifestDir) is { Length: > 0 } n ? n : "sentinel-content-bundle") : bundleName,
                Description = "Managed Microsoft Sentinel content bundle powered by Drover."
            };

        var existingNormalized = manifest.AnalyticRules.Select(NormalizeManifestEntry).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var uncoveredFolders = scan.Folders.Where(f => !f.AlreadyCovered).ToList();

        var allDiscoveredFiles = scan.Folders.SelectMany(f => f.Rules).Select(r => r.FilePath).ToHashSet(StringComparer.OrdinalIgnoreCase);

        bool IsPureAnalyticFolder(string folderFull)
        {
            if (string.Equals(folderFull, manifestDir, StringComparison.OrdinalIgnoreCase)) return false;
            foreach (var f in Directory.EnumerateFiles(folderFull, "*", RecurseOpts))
            {
                if (Path.GetFileName(f).StartsWith("._", StringComparison.Ordinal)) continue; // macOS adds these on some drives
                var ext = Path.GetExtension(f);
                if (!ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".yml", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".json", StringComparison.OrdinalIgnoreCase)) continue;
                var rel = Path.GetRelativePath(folderFull, f);
                var segs = rel.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
                if (segs.Length > 1 && segs[..^1].Any(s => IgnoredDirectories.Contains(s) || (s.StartsWith('.') && s is not "." and not ".."))) continue;
                if (!allDiscoveredFiles.Contains(Path.GetFullPath(f))) return false;
            }
            return true;
        }

        // Pure analytic-rule subfolders are added as directory entries (collapsing child folders covered by a newly added parent);
        // mixed folders (e.g. manifest root or a parent containing Sigma/overlay YAML) add individual rule file paths so non-rule files never leak in.
        var candidateDirs = uncoveredFolders
            .OrderBy(f => f.FolderPath.Length)
            .ThenBy(f => f.RelativeFolder, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var addedDirsFull = new List<string>();
        var addedEntries = new List<string>();

        foreach (var folder in candidateDirs)
        {
            // Skip child folder if a newly added ancestor folder already recursively covers it.
            if (addedDirsFull.Any(parent => IsSameOrSubPath(parent, folder.FolderPath))) continue;
            if (IsPureAnalyticFolder(folder.FolderPath))
            {
                var entry = folder.RelativeFolder;
                if (existingNormalized.Add(NormalizeManifestEntry(entry)))
                {
                    addedEntries.Add(entry);
                    addedDirsFull.Add(folder.FolderPath);
                }
            }
            else
            {
                foreach (var r in folder.Rules.Where(r => !r.AlreadyCovered))
                {
                    var entry = r.RelativePath;
                    if (existingNormalized.Add(NormalizeManifestEntry(entry)))
                        addedEntries.Add(entry);
                }
            }
        }

        addedEntries.Sort(StringComparer.OrdinalIgnoreCase);
        var written = false;
        if (!dryRun && (addedEntries.Count > 0 || !exists))
        {
            string? text;
            if (exists)
                // Comments, and settings that Drover does not use, stay as they are
                text = YamlFieldEditor.AppendToList(File.ReadAllText(fullManifest), "analyticRules", addedEntries)
                    ?? throw new InvalidOperationException($"'{fullManifest}' cannot be changed without losing part of what is in it. Add this to 'analyticRules' yourself: {string.Join(", ", addedEntries)}");
            else
            {
                manifest.AnalyticRules.AddRange(addedEntries);
                text = DroverInternal.YamlCamelSerializer.Serialize(manifest);
            }
            DroverInternal.AtomicWriteAllText(fullManifest, text);
            written = true;
        }

        return scan with { AddedEntries = addedEntries, ManifestWritten = written };
    }

    /// <summary>
    /// Classifies whether <paramref name="filePath"/> is a deployable Microsoft Sentinel analytic rule YAML file.
    /// Returns false without throwing for non-rule YAML (manifests, Sigma rules, overlays, pipelines, hunting queries, etc.).
    /// </summary>
    public static bool TryLoadAnalyticRuleYaml(string filePath, out AnalyticRuleDefinition? rule, out string? skipReason)
    {
        rule = null;
        skipReason = null;
        string content;
        try { content = File.ReadAllText(filePath); }
        catch (Exception ex) { skipReason = $"unreadable ({ex.Message.Split('\n')[0]})"; return false; }
        if (string.IsNullOrWhiteSpace(content)) return false;

        Dictionary<string, object?> dict;
        try { dict = DroverInternal.ParseYamlMap(content); }
        catch { skipReason = "not valid YAML"; return false; }
        if (dict.Count == 0) return false;

        // Exclude known non-analytic-rule YAML formats explicitly.
        if (dict.TryGetValue("apiVersion", out var av) && av?.ToString()?.StartsWith("drover", StringComparison.OrdinalIgnoreCase) == true) return false;
        if (dict.ContainsKey("logsource") && dict.ContainsKey("detection")) return false; // Sigma rule
        if (dict.ContainsKey("correlation") && !dict.ContainsKey("query")) return false; // Sigma 2.0 correlation rule
        if (dict.ContainsKey("triggeringLogic") || (dict.ContainsKey("triggersOn") && dict.ContainsKey("actions"))) return false; // Automation rule
        if (dict.ContainsKey("functionAlias")) return false; // KQL parser
        if (dict.ContainsKey("rules") && !dict.ContainsKey("query") && !dict.ContainsKey("kind")) return false; // Overlay file
        if (dict.Keys.Any(PipelineKeys.Contains) && !dict.ContainsKey("query")) return false; // Azure Pipelines / GitHub Actions
        if (dict.TryGetValue("category", out var cat) && string.Equals(cat?.ToString(), "Hunting Queries", StringComparison.OrdinalIgnoreCase)) return false;

        if (Loaders.ContentLoaders.IsOtherContent(filePath, content)) return false;

        var kindRaw = dict.TryGetValue("kind", out var kObj) ? kObj?.ToString()?.Trim() : null;
        var hasQuery = dict.TryGetValue("query", out var qObj) && !string.IsNullOrWhiteSpace(qObj?.ToString());
        var hasMarker = dict.Keys.Any(AnalyticRuleMarkerKeys.Contains) || (!string.IsNullOrWhiteSpace(kindRaw) && AnalyticRuleKinds.Contains(kindRaw));
        if (!hasMarker) return false;

        // Retired / placeholder Scheduled or NRT stubs have no KQL query: skip cleanly with a reason.
        var isQuerylessKind = string.Equals(kindRaw, "Fusion", StringComparison.OrdinalIgnoreCase)
            || string.Equals(kindRaw, "MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase)
            || string.Equals(kindRaw, "ThreatIntelligence", StringComparison.OrdinalIgnoreCase)
            || string.Equals(kindRaw, "MLBehaviorAnalytics", StringComparison.OrdinalIgnoreCase);
        if (!isQuerylessKind && !hasQuery)
        {
            skipReason = "no KQL query (retired or placeholder rule)";
            return false;
        }
        if (string.Equals(kindRaw, "MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase) && !dict.ContainsKey("productFilter"))
            return false;

        try
        {
            rule = ContentLoaders.ParseAnalyticRuleYaml(content, filePath);
            return true;
        }
        catch (Exception ex)
        {
            skipReason = $"failed to parse as analytic rule ({ex.Message.Split('\n')[0]})";
            return false;
        }
    }

    private static IEnumerable<string> EnumerateYamlFiles(string fullRoot)
    {
        foreach (var f in Directory.EnumerateFiles(fullRoot, "*", RecurseOpts))
        {
            if (Path.GetFileName(f).StartsWith("._", StringComparison.Ordinal)) continue;
            var ext = Path.GetExtension(f);
            if (!ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".yml", StringComparison.OrdinalIgnoreCase)) continue;
            var rel = Path.GetRelativePath(fullRoot, f);
            var segments = rel.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length > 1 && segments[..^1].Any(s => IgnoredDirectories.Contains(s) || (s.StartsWith('.') && s is not "." and not ".."))) continue;
            yield return Path.GetFullPath(f);
        }
    }

    private static string FormatRelativeFolder(string baseDir, string folder)
    {
        var rel = Path.GetRelativePath(baseDir, folder).Replace('\\', '/');
        if (rel is "." or "") return ".";
        return rel.StartsWith("../", StringComparison.Ordinal) || Path.IsPathRooted(rel) ? rel : "./" + rel;
    }

    private static string FormatRelative(string baseDir, string file)
    {
        var rel = Path.GetRelativePath(baseDir, file).Replace('\\', '/');
        return rel.StartsWith("../", StringComparison.Ordinal) || Path.IsPathRooted(rel) ? rel : "./" + rel;
    }

    private static string NormalizeManifestEntry(string entry)
    {
        var norm = entry.Replace('\\', '/').TrimEnd('/');
        while (norm.StartsWith("./", StringComparison.Ordinal)) norm = norm[2..];
        return norm;
    }

    private static bool IsSameOrSubPath(string parentDir, string candidateDir)
    {
        var p = Path.GetFullPath(parentDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var c = Path.GetFullPath(candidateDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var cmp = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return string.Equals(p, c, cmp) || c.StartsWith(p + Path.DirectorySeparatorChar, cmp);
    }
}
