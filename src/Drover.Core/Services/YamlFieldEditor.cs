using System.Collections;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Drover.Core.Services;

/// <summary>
/// Replaces single top-level fields in a YAML file and leaves everything else, including comments and keys Drover does not use, as it is.
/// It works on lines, so the result is read back, and refused unless it is the original with only those fields changed.
/// </summary>
internal static partial class YamlFieldEditor
{
    /// <summary>One field to write. <paramref name="Keys"/> are the names a file may use for it, the preferred one first. An empty value removes it.</summary>
    public sealed record Edit(string[] Keys, object? Value);

    [GeneratedRegex("""^(?:(?<key>[A-Za-z_][\w-]*)|"(?<key>[^"]+)"|'(?<key>[^']+)')\s*:(?:\s|$)""")]
    private static partial Regex TopLevelKey();

    /// <summary>The edited text, or null when the file is not laid out in a way that can be edited safely.</summary>
    public static string? Apply(string yaml, IReadOnlyList<Edit> edits)
    {
        var lines = yaml.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n').Split('\n').ToList();
        if (!lines.Any(l => TopLevelKey().IsMatch(l))) return null;

        foreach (var edit in edits)
        {
            var found = edit.Keys.Where(k => FindBlock(lines, k) is not null).ToList();
            var key = found.Count > 0 ? found[0] : edit.Keys[0];
            var block = Render(key, edit.Value);
            // Two names for one field: the loader merges them, so only one may stay
            foreach (var extra in found.Skip(1)) { var (from, count) = FindBlock(lines, extra)!.Value; lines.RemoveRange(from, count); }
            if (FindBlock(lines, key) is { } at)
            {
                lines.RemoveRange(at.Start, at.Count);
                lines.InsertRange(at.Start, block);
            }
            else lines.AddRange(block);
        }
        var edited = string.Join('\n', lines) + "\n";
        return OnlyEditsChanged(yaml, edited, edits) ? KeepLineEndings(yaml, edited) : null;
    }

    /// <summary>Adds items after the ones in a top-level list. Null when the file is not laid out in a way that can be edited safely.</summary>
    public static string? AppendToList(string yaml, string key, IReadOnlyList<string> items)
    {
        var lines = yaml.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n').Split('\n').ToList();
        if (!lines.Any(l => TopLevelKey().IsMatch(l))) return null;
        try
        {
            var expected = DroverInternal.ParseYamlMap(yaml);
            var all = (expected.GetValueOrDefault(key) as IEnumerable<object?> ?? []).Select(i => i?.ToString() ?? "").Concat(items).ToList();
            expected[key] = all;
            if (FindBlock(lines, key) is not { } at) lines.AddRange(Render(key, items));
            else if (lines.FindIndex(at.Start + 1, at.Count - 1, l => l.TrimStart().StartsWith("- ", StringComparison.Ordinal)) is var first and >= 0)
            {
                var indent = lines[first][..^lines[first].TrimStart().Length];
                lines.InsertRange(at.Start + at.Count, Render(key, items).Skip(1).Select(l => indent + l));
            }
            else
            {
                // Nothing in the list yet, or a list on one line such as [./a, ./b]
                var header = EmptyList().Match(lines[at.Start]);
                if (!header.Success && lines.GetRange(at.Start, at.Count).Any(l => l.Contains('#'))) return null;
                var block = Render(key, all);
                if (header.Success) block[0] = header.Groups["key"].Value + header.Groups["comment"].Value;
                lines.RemoveRange(at.Start, header.Success ? 1 : at.Count);
                lines.InsertRange(at.Start, block);
            }
            var edited = string.Join('\n', lines) + "\n";
            return Canonical(expected) == Canonical(DroverInternal.ParseYamlMap(edited)) ? KeepLineEndings(yaml, edited) : null;
        }
        catch (YamlDotNet.Core.YamlException) { return null; }
    }

    [GeneratedRegex("""^(?<key>[^#]*?:)\s*(?:\[\s*\])?(?<comment>\s+#.*)?\s*$""")]
    private static partial Regex EmptyList();

    /// <summary>Gives the lines that did not change their own line endings back, and the blank lines at the end of the file.</summary>
    private static string KeepLineEndings(string original, string edited)
    {
        var old = original.Split('\n'); // each keeps its \r
        var end = old.Length;
        while (end > 0 && old[end - 1].TrimEnd('\r').Length == 0) end--;
        var now = edited.TrimEnd('\n').Split('\n');
        var cr = old[0].EndsWith('\r') ? "\r" : "";
        int first = 0, last = 0;
        while (first < Math.Min(end, now.Length) && old[first].TrimEnd('\r') == now[first]) first++;
        while (last < Math.Min(end, now.Length) - first && old[end - 1 - last].TrimEnd('\r') == now[^(last + 1)]) last++;
        var lines = now.Select((l, i) => i < first ? old[i] : i >= now.Length - last ? old[end - (now.Length - i)] : l + cr).ToList();
        // The last line of a file may have no line ending, and needs one when something is added after it
        if (end == old.Length && first == end && lines.Count > first && !lines[first - 1].EndsWith('\r')) lines[first - 1] += cr;
        return string.Join('\n', lines) + (end < old.Length ? "\n" + string.Join('\n', old[end..]) : last > 0 ? "" : "\n");
    }

    private static bool OnlyEditsChanged(string before, string after, IReadOnlyList<Edit> edits)
    {
        try
        {
            var expected = DroverInternal.ParseYamlMap(before); var actual = DroverInternal.ParseYamlMap(after);
            foreach (var edit in edits)
            {
                var written = edit.Keys.FirstOrDefault(actual.ContainsKey);
                foreach (var k in edit.Keys) expected.Remove(k);
                if (Render(written ?? edit.Keys[0], edit.Value) is not { Count: > 0 } block) { if (written is not null) return false; continue; }
                if (written is null) return false;
                foreach (var (k, v) in DroverInternal.ParseYamlMap(string.Join('\n', block))) expected[k] = v;
            }
            return Canonical(expected) == Canonical(actual);
        }
        catch (YamlDotNet.Core.YamlException) { return false; }
    }

    private static string Canonical(object? node) => node switch
    {
        IDictionary<string, object?> map => "{" + string.Join(",", map.OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase).Select(e => $"{JsonSerializer.Serialize(e.Key.ToLowerInvariant())}:{Canonical(e.Value)}")) + "}",
        string text => JsonSerializer.Serialize(text),
        IEnumerable list => "[" + string.Join(",", list.Cast<object?>().Select(Canonical)) + "]",
        _ => JsonSerializer.Serialize(node?.ToString())
    };

    /// <summary>
    /// The lines of a top-level key: up to the next one, less any blank lines and comments before it, which belong to what follows.
    /// List items may start in the first column too, so they do not end the block.
    /// </summary>
    private static (int Start, int Count)? FindBlock(List<string> lines, string key)
    {
        var start = lines.FindIndex(l => TopLevelKey().Match(l) is { Success: true } m && m.Groups["key"].Value.Equals(key, StringComparison.OrdinalIgnoreCase));
        if (start < 0) return null;
        var end = start + 1;
        while (end < lines.Count && !TopLevelKey().IsMatch(lines[end]) && lines[end] is not ("---" or "...")) end++;
        while (end > start + 1 && (string.IsNullOrWhiteSpace(lines[end - 1]) || lines[end - 1].StartsWith('#'))) end--;
        return (start, end - start);
    }

    private static List<string> Render(string key, object? value)
    {
        if (value is null or "" || value is ICollection { Count: 0 }) return [];
        if (key.Equals("eventGroupingSettings", StringComparison.OrdinalIgnoreCase)) value = new Dictionary<string, object> { ["aggregationKind"] = value };
        return [.. DroverInternal.YamlCamelSerializer.Serialize(new Dictionary<string, object> { [key] = value }).Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n').Split('\n')];
    }
}
