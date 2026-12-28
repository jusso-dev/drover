using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using YamlDotNet.Core;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.EventEmitters;
using YamlDotNet.Serialization.NamingConventions;

namespace Drover.Core;

internal static class DroverInternal
{
    /// <summary>
    /// Sends a request, and reports a timeout as a failed request. HttpClient reports one as a cancelled task, which looks as if the
    /// user had stopped the command: it was not retried, and it ended the whole deployment.
    /// </summary>
    public static async Task<HttpResponseMessage> SendAsync(HttpClient http, HttpRequestMessage request, CancellationToken ct)
    {
        try { return await http.SendAsync(request, ct).ConfigureAwait(false); }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new HttpRequestException($"{request.RequestUri?.Host} did not answer within {http.Timeout.TotalSeconds:0.#} seconds.", new TimeoutException(ex.Message, ex));
        }
    }

    /// <summary>Most pages read from one list. Going past it is an error: acting on part of a list could duplicate or miss content.</summary>
    public const int MaxPages = 1000;
    public static InvalidOperationException TooManyPages(string what) => new($"{what} has more than {MaxPages} pages, so it could not be read in full. Nothing was done with the part that was read.");
    /// <summary>A next page link that was already followed: the rest of the list cannot be reached, so what was read may be only a part.</summary>
    public static InvalidOperationException RepeatedPage(string what) => new($"{what} could not be read in full: the service sent a link to a page that was already read. Nothing was done with the part that was read. Try again.");

    /// <summary>
    /// Reads the usual YAML spellings of true and false. Anything else throws, because falling back to a default could switch on
    /// a rule that was meant to be off. Blank text gives the default.
    /// </summary>
    public static bool ReadFlag(string? text, string field, bool fallback) => text?.Trim().ToLowerInvariant() switch
    {
        null or "" or "~" or "null" => fallback,
        "true" or "yes" or "y" or "on" or "1" => true,
        "false" or "no" or "n" or "off" or "0" => false,
        _ => throw new InvalidDataException($"Field '{field}' has invalid boolean value '{text.Trim()}' (expected true or false).")
    };

    /// <summary>Reads a whole number. Like <see cref="ReadFlag"/> it throws on anything else: a threshold that fell back to 0 would alert on every result.</summary>
    public static int ReadInteger(string? text, string field, int fallback) =>
        text?.Trim() is null or "" or "~" or "null" ? fallback
        : int.TryParse(text, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n
        : throw new InvalidDataException($"Field '{field}' has invalid integer value '{text.Trim()}' (expected a whole number).");

    public static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };
    public static readonly JsonSerializerOptions JsonCaseInsensitive = new() { PropertyNameCaseInsensitive = true };
    public static readonly JsonSerializerOptions JsonCamel = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    public static readonly JsonSerializerOptions JsonCamelIndented = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    public static readonly IDeserializer YamlRaw = new DeserializerBuilder().Build();
    public static readonly IDeserializer YamlCamel = new DeserializerBuilder().WithNamingConvention(CamelCaseNamingConvention.Instance).IgnoreUnmatchedProperties().Build();
    public static readonly ISerializer YamlCamelSerializer = new SerializerBuilder().WithNamingConvention(CamelCaseNamingConvention.Instance).ConfigureDefaultValuesHandling(DefaultValuesHandling.OmitNull)
        .WithQuotingNecessaryStrings(true).WithEventEmitter(next => new MultilineTextEmitter(next)).Build();

    /// <summary>Writes queries and other multi-line text as a <c>|</c> block, which reads and diffs like the original.</summary>
    private sealed class MultilineTextEmitter(IEventEmitter next) : ChainedEventEmitter(next)
    {
        public override void Emit(ScalarEventInfo eventInfo, IEmitter emitter)
        {
            // A block cannot show where indentation starts when the text itself starts with a space
            if (eventInfo.Source.Value is string s && s.Contains('\n'))
                eventInfo.Style = s.Contains('\r') || char.IsWhiteSpace(s[0]) ? ScalarStyle.DoubleQuoted : ScalarStyle.Literal;
            base.Emit(eventInfo, emitter);
        }
    }

    private static readonly Dictionary<string, string> TlpToMarking = new(StringComparer.OrdinalIgnoreCase)
    {
        ["TLP:CLEAR"] = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        ["TLP:WHITE"] = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
        ["TLP:GREEN"] = "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
        ["TLP:AMBER"] = "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
        ["TLP:AMBER+STRICT"] = "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
        ["TLP:RED"] = "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8"
    };

    private static readonly Dictionary<string, (string Level, int Rank)> MarkingToTlp = new(StringComparer.OrdinalIgnoreCase)
    {
        ["marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"] = ("TLP:CLEAR", 0),
        ["marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb"] = ("TLP:GREEN", 1),
        ["marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421"] = ("TLP:AMBER", 2),
        ["marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003"] = ("TLP:AMBER+STRICT", 3),
        ["marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8"] = ("TLP:RED", 4),
        ["marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"] = ("TLP:CLEAR", 0),
        ["marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"] = ("TLP:GREEN", 1),
        ["marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"] = ("TLP:AMBER", 2),
        ["marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"] = ("TLP:RED", 4)
    };

    public static string? ResolveTlpMarkingRef(string? tlp) =>
        string.IsNullOrWhiteSpace(tlp) ? null : TlpToMarking.TryGetValue(tlp.Trim(), out var r) ? r : null;

    public static string? ResolveTlpFromMarkings(IEnumerable<string> refs)
    {
        string? best = null; var bestRank = -1;
        foreach (var r in refs) if (MarkingToTlp.TryGetValue(r.Trim(), out var hit) && hit.Rank > bestRank) (best, bestRank) = (hit.Level, hit.Rank);
        return best;
    }

    /// <summary>Everything but the public levels, with or without 'TLP:'. A level Drover does not know may be a mistyped RED.</summary>
    public static bool IsSensitiveTlp(string? tlp)
    {
        var level = (tlp ?? "").Trim();
        if (level.StartsWith("TLP", StringComparison.OrdinalIgnoreCase)) level = level[3..].TrimStart(':', ' ', '-', '_');
        return level.ToUpperInvariant() is not ("GREEN" or "CLEAR" or "WHITE");
    }

    public static void EnsureParentDir(string path) { if (Path.GetDirectoryName(Path.GetFullPath(path)) is { Length: > 0 } d) Directory.CreateDirectory(d); }

    public static void AtomicWriteAllText(string path, string content)
    {
        var full = Path.GetFullPath(path);
        EnsureParentDir(full);
        var dir = Path.GetDirectoryName(full) ?? Directory.GetCurrentDirectory();
        var tmp = Path.Combine(dir, $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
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
    public static JsonArray ToJsonArray(IEnumerable<string> items) { var a = new JsonArray(); foreach (var i in items) a.Add(i); return a; }
    public static void SetIf(JsonObject o, string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) o[k] = v; }
    public static void SetArrIf(JsonObject o, string k, IReadOnlyCollection<string>? items) { if (items is { Count: > 0 }) o[k] = ToJsonArray(items); }
    public static void SetDictIf(JsonObject o, string k, IDictionary<string, string>? map)
    {
        if (map is not { Count: > 0 }) return;
        var jo = new JsonObject();
        foreach (var (mk, mv) in map) jo[mk] = mv;
        o[k] = jo;
    }

    public static void EnsureAllowedEndpoint(Uri target, string candidateUrl, string label)
    {
        if (!Uri.TryCreate(candidateUrl, UriKind.Absolute, out var u) ||
            !u.Host.Equals(target.Host, StringComparison.OrdinalIgnoreCase) ||
            !u.Scheme.Equals(target.Scheme, StringComparison.OrdinalIgnoreCase) || u.Port != target.Port)
            throw new InvalidOperationException($"Refusing to follow untrusted {label} endpoint '{candidateUrl}' (expected {target.Scheme}://{target.Host}:{target.Port}).");
    }

    public static Dictionary<string, object?> ParseYamlMap(string yaml) =>
        NormalizeYamlObject(YamlRaw.Deserialize<object>(yaml)) as Dictionary<string, object?> ?? new(StringComparer.OrdinalIgnoreCase);

    public static object? NormalizeYamlObject(object? obj) => obj switch
    {
        Dictionary<string, object?> sd when sd.Comparer == StringComparer.OrdinalIgnoreCase => sd,
        IDictionary<object, object> d => NormalizeDictionary(d),
        IDictionary<string, object?> d => NormalizeStringDictionary(d),
        IList<object?> l => l.Select(NormalizeYamlObject).ToList(),
        _ => obj
    };

    private static Dictionary<string, object?> NormalizeDictionary(IDictionary<object, object> source)
    {
        var result = new Dictionary<string, object?>(source.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in source) result[k?.ToString() ?? ""] = NormalizeYamlObject(v);
        return result;
    }

    private static Dictionary<string, object?> NormalizeStringDictionary(IDictionary<string, object?> source)
    {
        var result = new Dictionary<string, object?>(source.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in source) result[k] = NormalizeYamlObject(v);
        return result;
    }

    public static Dictionary<string, T> EnsureOrdinalIgnoreCase<T>(Dictionary<string, T>? value)
    {
        if (value is null) return new(StringComparer.OrdinalIgnoreCase);
        if (ReferenceEquals(value.Comparer, StringComparer.OrdinalIgnoreCase)) return value;
        var copy = new Dictionary<string, T>(value.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in value) copy[k] = v;
        return copy;
    }

    public static SortedDictionary<string, T> EnsureSortedOrdinalIgnoreCase<T>(SortedDictionary<string, T>? value)
    {
        if (value is null) return new(StringComparer.OrdinalIgnoreCase);
        if (ReferenceEquals(value.Comparer, StringComparer.OrdinalIgnoreCase)) return value;
        var copy = new SortedDictionary<string, T>(StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in value) copy[k] = v;
        return copy;
    }
}
