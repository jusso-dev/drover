using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Drover.Core.Loaders;

/// <summary>Loads Microsoft Defender XDR custom detection rules from Graph v1.0 JSON or YAML files.</summary>
public static class DefenderDetectionLoader
{
    public static List<DefenderDetectionDefinition> LoadFile(string path, Action<string>? warn = null, Action<string>? onEmpty = null, Action? onSkipped = null, string? containmentRoot = null)
    {
        var ext = Path.GetExtension(path);
        var text = File.ReadAllText(path);
        if (string.IsNullOrWhiteSpace(text))
        {
            warn?.Invoke($"'{path}' is empty and holds no Defender XDR custom detections.");
            onEmpty?.Invoke(path);
            return [];
        }

        if (ext.Equals(".json", StringComparison.OrdinalIgnoreCase))
            return ParseJson(text, path, warn, onEmpty, onSkipped);
        if (ext.Equals(".yaml", StringComparison.OrdinalIgnoreCase) || ext.Equals(".yml", StringComparison.OrdinalIgnoreCase))
            return ParseYaml(text, path, warn, onEmpty, onSkipped, containmentRoot);

        warn?.Invoke($"Unsupported Defender detection file extension '{ext}' in '{path}'. Expected .json, .yaml, or .yml.");
        onEmpty?.Invoke(path);
        return [];
    }

    public static List<DefenderDetectionDefinition> ParseJson(string json, string? sourcePath = null, Action<string>? warn = null, Action<string>? onEmpty = null, Action? onSkipped = null)
    {
        JsonNode? root;
        try { root = JsonNode.Parse(json); }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid JSON in Defender detection file '{sourcePath ?? "(inline)"}' (line {(ex.LineNumber ?? 0) + 1}): {ex.Message}", ex);
        }

        var results = new List<DefenderDetectionDefinition>();
        var skipped = 0;
        if (root is JsonObject obj)
        {
            if (obj["value"] is JsonArray arr && obj["queryCondition"] is null && obj["detectionAction"] is null)
            {
                foreach (var node in arr)
                {
                    if (node is JsonObject item && TryFromGraphJson(item, sourcePath, out var d)) results.Add(d);
                    else skipped++;
                }
            }
            else if (TryFromGraphJson(obj, sourcePath, out var single))
            {
                results.Add(single);
            }
        }
        else if (root is JsonArray list)
        {
            foreach (var node in list)
            {
                if (node is JsonObject item && TryFromGraphJson(item, sourcePath, out var d)) results.Add(d);
                else skipped++;
            }
        }

        if (skipped > 0 && results.Count > 0)
        {
            warn?.Invoke($"{skipped} entry/entries in '{sourcePath ?? "(inline)"}' were not recognised as Defender XDR custom detections. Deployed Defender detections are not pruned until the file is corrected.");
            onSkipped?.Invoke();
        }
        if (results.Count == 0)
        {
            warn?.Invoke($"No Defender XDR custom detections were recognised in '{sourcePath ?? "(inline)"}'.");
            if (sourcePath is not null) onEmpty?.Invoke(sourcePath);
        }
        return results;
    }

    public static List<DefenderDetectionDefinition> ParseYaml(string yaml, string? sourcePath = null, Action<string>? warn = null, Action<string>? onEmpty = null, Action? onSkipped = null, string? containmentRoot = null)
    {
        var stream = new YamlStream();
        try
        {
            using var reader = new StringReader(yaml);
            stream.Load(reader);
        }
        catch (YamlException ex)
        {
            throw new InvalidDataException($"Invalid YAML in Defender detection file '{sourcePath ?? "(inline)"}' (line {ex.Start.Line}, column {ex.Start.Column}): {ex.InnerException?.Message ?? ex.Message}", ex);
        }

        var results = new List<DefenderDetectionDefinition>();
        var skipped = 0;
        var baseDir = string.IsNullOrWhiteSpace(sourcePath) ? Directory.GetCurrentDirectory() : (Path.GetDirectoryName(Path.GetFullPath(sourcePath)) ?? Directory.GetCurrentDirectory());
        var rootDir = string.IsNullOrWhiteSpace(containmentRoot) ? baseDir : containmentRoot;
        foreach (var doc in stream.Documents)
        {
            if (doc.RootNode is not YamlMappingNode map || map.Children.Count == 0) continue;
            var budget = 50_000;
            var obj = YamlNodeToJson(map, null, 0, ref budget, sourcePath) as JsonObject;
            if (obj is null) { skipped++; continue; }
            // Support queryFile (relative .kql file inside the pack root, as used in sentinel-workbench)
            if (DefenderDetectionDefinition.GetString(obj, "queryFile") is { Length: > 0 } qf && obj["queryCondition"] is null)
            {
                var qPath = DroverInternal.ResolveContainedFile(baseDir, qf, $"Defender detection '{sourcePath ?? "(inline)"}' queryFile", rootDir);
                if (!File.Exists(qPath))
                    throw new FileNotFoundException($"Defender detection '{sourcePath ?? "(inline)"}' references queryFile '{qf}' which was not found at '{qPath}'.", qPath);
                obj["queryCondition"] = new JsonObject { ["queryText"] = File.ReadAllText(qPath) };
                obj.Remove("queryFile");
            }
            // Strip workbench-only envelope keys if present
            obj.Remove("apiVersion");
            obj.Remove("source");
            obj.Remove("metadata");
            if (TryFromGraphJson(obj, sourcePath, out var def)) results.Add(def);
            else skipped++;
        }

        if (skipped > 0 && results.Count > 0)
        {
            warn?.Invoke($"{skipped} YAML document(s) in '{sourcePath ?? "(inline)"}' were not recognised as Defender XDR custom detections. Deployed Defender detections are not pruned until the file is corrected.");
            onSkipped?.Invoke();
        }
        if (results.Count == 0)
        {
            warn?.Invoke($"No Defender XDR custom detections were recognised in '{sourcePath ?? "(inline)"}'.");
            if (sourcePath is not null) onEmpty?.Invoke(sourcePath);
        }
        return results;
    }

    public static DefenderDetectionDefinition FromLiveGraphObject(JsonObject raw)
    {
        var body = (JsonObject)raw.DeepClone();
        var id = DefenderDetectionDefinition.GetString(body, "id");
        DateTimeOffset? lastMod = null;
        if (DefenderDetectionDefinition.GetString(body, "lastModifiedDateTime") is { Length: > 0 } lms &&
            DateTimeOffset.TryParse(lms, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
        {
            lastMod = parsed;
        }
        var lastModBy = DefenderDetectionDefinition.GetString(body, "lastModifiedBy");
        foreach (var ro in DefenderDetectionDefinition.ReadOnlyProperties) body.Remove(ro);
        body.Remove("id");
        DefenderDetectionDefinition.StripAnnotations(body);
        return new DefenderDetectionDefinition
        {
            Id = id,
            Body = body,
            LastModifiedDateTime = lastMod,
            LastModifiedBy = lastModBy
        };
    }

    private static bool TryFromGraphJson(JsonObject raw, string? sourcePath, out DefenderDetectionDefinition def)
    {
        var odata = DefenderDetectionDefinition.GetString(raw, "@odata.type");
        var looksLikeDetection =
            (odata is not null && odata.Contains("detectionRule", StringComparison.OrdinalIgnoreCase)) ||
            raw["queryCondition"] is not null ||
            raw["detectionAction"] is not null ||
            raw["schedule"] is not null;
        if (!looksLikeDetection)
        {
            def = null!;
            return false;
        }

        var body = (JsonObject)raw.DeepClone();
        var id = ExtractIdString(body, sourcePath);
        foreach (var ro in DefenderDetectionDefinition.ReadOnlyProperties) body.Remove(ro);
        body.Remove("id");
        DefenderDetectionDefinition.StripAnnotations(body);

        def = new DefenderDetectionDefinition
        {
            Id = id,
            Body = body,
            SourcePath = sourcePath
        };
        return true;
    }

    private static string? ExtractIdString(JsonObject obj, string? sourcePath)
    {
        if (!obj.TryGetPropertyValue("id", out var node) || node is null) return null;
        if (node is JsonValue v)
        {
            if (v.TryGetValue<string>(out var s)) return s;
            if (v.TryGetValue<long>(out var l)) return l.ToString(CultureInfo.InvariantCulture);
            if (v.TryGetValue<double>(out var d) && !double.IsNaN(d) && !double.IsInfinity(d)) return d.ToString("R", CultureInfo.InvariantCulture);
        }
        throw new InvalidDataException($"Defender detection in '{sourcePath ?? "(inline)"}' has an invalid 'id' value (expected a string or number).");
    }

    private static JsonNode? YamlNodeToJson(YamlNode node, string? parentKey, int depth, ref int budget, string? sourcePath)
    {
        if (depth > 64)
            throw new InvalidDataException($"Defender detection YAML '{sourcePath ?? "(inline)"}' exceeds maximum nesting depth (64).");
        if (--budget < 0)
            throw new InvalidDataException($"Defender detection YAML '{sourcePath ?? "(inline)"}' exceeds maximum node count (50,000); possible alias expansion bomb.");
        return node switch
        {
            YamlMappingNode map => ConvertMap(map, depth + 1, ref budget, sourcePath),
            YamlSequenceNode seq => ConvertSeq(seq, depth + 1, ref budget, sourcePath),
            YamlScalarNode scalar => ConvertScalar(scalar, parentKey),
            _ => null
        };
    }

    private static JsonObject ConvertMap(YamlMappingNode map, int depth, ref int budget, string? sourcePath)
    {
        var obj = new JsonObject();
        foreach (var (k, v) in map.Children)
        {
            if (k is YamlScalarNode { Value: { } key })
                obj[key] = YamlNodeToJson(v, key, depth, ref budget, sourcePath);
        }
        return obj;
    }

    private static JsonArray ConvertSeq(YamlSequenceNode seq, int depth, ref int budget, string? sourcePath)
    {
        var arr = new JsonArray();
        foreach (var item in seq.Children) arr.Add(YamlNodeToJson(item, null, depth, ref budget, sourcePath));
        return arr;
    }

    private static JsonNode? ConvertScalar(YamlScalarNode s, string? parentKey)
    {
        if (s.Value is null) return null;
        if (string.Equals(parentKey, "id", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(s.Value))
            return JsonValue.Create(s.Value);
        if (s.Style is ScalarStyle.SingleQuoted or ScalarStyle.DoubleQuoted or ScalarStyle.Literal or ScalarStyle.Folded)
            return JsonValue.Create(s.Value);
        if (s.Value is "null" or "~" or "") return null;
        if (s.Value.Equals("true", StringComparison.OrdinalIgnoreCase)) return JsonValue.Create(true);
        if (s.Value.Equals("false", StringComparison.OrdinalIgnoreCase)) return JsonValue.Create(false);
        if (long.TryParse(s.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var l)) return JsonValue.Create(l);
        if (double.TryParse(s.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && !double.IsNaN(d) && !double.IsInfinity(d)) return JsonValue.Create(d);
        return JsonValue.Create(s.Value);
    }
}
