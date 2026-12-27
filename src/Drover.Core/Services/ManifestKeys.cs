using System.Text.Json;
using Drover.Core.Models;
using YamlDotNet.RepresentationModel;
using YamlDotNet.Serialization;

namespace Drover.Core.Services;

/// <summary>Finds settings in a manifest that Drover does not know. A misspelt section would otherwise look like one with no content.</summary>
internal static class ManifestKeys
{
    /// <summary>The settings each part of a manifest may have, by the path to it ("" for the top level).</summary>
    public static readonly SortedDictionary<string, List<string>> Known = Collect();

    private static SortedDictionary<string, List<string>> Collect()
    {
        var known = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        void Add(string path, Type type)
        {
            known[path] = [];
            foreach (var p in type.GetProperties().Where(p => p.CanWrite && !p.IsDefined(typeof(YamlIgnoreAttribute), false)))
            {
                var name = JsonNamingPolicy.CamelCase.ConvertName(p.Name); known[path].Add(name);
                var part = p.PropertyType.IsGenericType && p.PropertyType.GetGenericTypeDefinition() == typeof(List<>) ? p.PropertyType.GetGenericArguments()[0] : p.PropertyType;
                if (part.IsClass && part.Assembly == type.Assembly) Add(path.Length == 0 ? name : $"{path}.{name}", part);
            }
            known[path].Sort(StringComparer.Ordinal);
        }
        Add("", typeof(DroverManifest));
        return known;
    }

    public static void Check(string yaml, DroverManifest manifest)
    {
        var stream = new YamlStream();
        using (var reader = new StringReader(yaml)) stream.Load(reader);
        if (stream.Documents.Count > 0) Check(stream.Documents[0].RootNode, "", manifest);
    }

    private static void Check(YamlNode node, string path, DroverManifest manifest)
    {
        if (node is YamlSequenceNode list) { foreach (var item in list) Check(item, path, manifest); return; }
        if (node is not YamlMappingNode map) return;
        foreach (var (k, value) in map.Children)
        {
            // 'x-' is the usual prefix for a file's own notes, and '<<' merges another map
            if (k is not YamlScalarNode { Value: { } key } || key.StartsWith("x-", StringComparison.OrdinalIgnoreCase) || key == "<<") continue;
            var child = path.Length == 0 ? key : $"{path}.{key}";
            if (!Known[path].Contains(key, StringComparer.Ordinal))
            {
                manifest.Warnings.Add($"Manifest line {k.Start.Line}: unknown setting '{child}' was ignored. Known settings here: {string.Join(", ", Known[path])}. Start the name with 'x-' if it is a note.");
                if (path.Length == 0 && value is YamlSequenceNode) manifest.HasUnknownSection = true;
            }
            else if (Known.ContainsKey(child)) Check(value, child, manifest);
        }
    }
}
