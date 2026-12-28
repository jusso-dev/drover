using System.Text.Json;
using System.Text.Json.Nodes;

namespace Drover.Core.Converters;

/// <summary>
/// Writes converted rules to a folder. Only an earlier conversion of the same rule is replaced: files are named after the rule's title,
/// so the name may already belong to the Sigma or YARA source, or to somebody's own rule.
/// </summary>
public sealed class ConvertedFiles(string directory)
{
    private readonly HashSet<string> _used = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _changed = [];

    /// <summary>Set when files were replaced that held something other than what is there now.</summary>
    public string? Warning => _changed.Count == 0 ? null
        : $"{_changed.Count} converted file(s) in '{directory}' had other content and were replaced, for example '{_changed[0]}'. To keep your own changes to a converted rule, put them in an overlay.";

    public string Write(string id, string title, string extension, string content)
    {
        var stem = new string(title.Select(c => char.IsLetterOrDigit(c) ? char.ToLowerInvariant(c) : '-').ToArray()).Trim('-');
        if (string.IsNullOrWhiteSpace(stem)) stem = string.IsNullOrWhiteSpace(id) ? "item" : id;
        var name = $"{stem}.{extension}";
        for (var n = 2; _used.Contains(name) || !MayReplace(Path.Combine(directory, name), id, title); n++) name = $"{stem}-{n}.{extension}";
        _used.Add(name);
        var path = Path.Combine(directory, name);
        if (File.Exists(path) && File.ReadAllText(path) is var old && !string.IsNullOrWhiteSpace(old) && old.ReplaceLineEndings("\n") != content.ReplaceLineEndings("\n")) _changed.Add(name);
        DroverInternal.AtomicWriteAllText(path, content);
        return path;
    }

    private static bool MayReplace(string path, string id, string title)
    {
        if (!File.Exists(path)) return true;
        try
        {
            var text = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(text)) return true;
            if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) return (JsonNode.Parse(text) as JsonObject)?["properties"]?["displayName"]?.ToString() == title;
            var rule = DroverInternal.ParseYamlMap(text);
            if (!rule.ContainsKey("query") || rule.ContainsKey("detection")) return false;
            return rule.GetValueOrDefault("id")?.ToString() is { Length: > 0 } old && id.Length > 0 ? old.Equals(id, StringComparison.OrdinalIgnoreCase)
                : (rule.GetValueOrDefault("displayName") ?? rule.GetValueOrDefault("name"))?.ToString() == title;
        }
        catch (Exception ex) when (ex is JsonException or YamlDotNet.Core.YamlException or InvalidOperationException) { return false; }
    }
}
