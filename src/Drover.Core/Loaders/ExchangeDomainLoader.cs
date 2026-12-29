using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

public sealed class ExchangeDomainParseOptions
{
    public string ListType { get; set; } = "Sender";
    public string? DefaultNotes { get; set; }
    public int? DefaultExpirationDays { get; set; }
    public bool NoExpiration { get; set; } = true;
}

public static partial class ExchangeDomainLoader
{
    private static readonly HashSet<string> RemoveActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "remove", "unblock", "delete", "allow", "revoke", "revoked", "false"
    };

    public static List<ExchangeBlockEntry> LoadFile(string filePath, ExchangeDomainParseOptions? options = null)
    {
        options ??= new ExchangeDomainParseOptions();
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        return ParseContent(content, ext, filePath, options);
    }

    private static readonly string[] ListKeys = ["domains", "entries", "senders", "blockedDomains", "urls", "items"];

    /// <summary>
    /// Whether a file without entries is a list that has been emptied, rather than something Drover could not read. Only the first
    /// may lead to entries being unblocked.
    /// </summary>
    public static bool IsEmptyList(string content, string formatOrExt)
    {
        var format = DetectFormat(content, formatOrExt);
        if (format is "txt" or "csv")
            return content.Split('\n').Select(l => l.Trim().Trim('\uFEFF')).Count(l => l.Length > 0 && l[0] is not ('#' or ';') && !l.StartsWith("//")) <= (format == "csv" ? 1 : 0);
        try
        {
            // JSON is YAML as well
            return DroverInternal.NormalizeYamlObject(DroverInternal.YamlRaw.Deserialize<object>(content)) switch
            {
                null => true,
                List<object?> list => list.Count == 0,
                Dictionary<string, object?> map => map.Count == 0 || map.ContainsKey("objects") || ListKeys.Where(map.ContainsKey).ToList() is { Count: > 0 } lists && lists.All(k => map[k] is null or List<object?> { Count: 0 }),
                _ => false
            };
        }
        catch (YamlDotNet.Core.YamlException) { return false; }
    }

    public static List<ExchangeBlockEntry> ParseContent(string content, string formatOrExt, string? sourcePath = null, ExchangeDomainParseOptions? options = null)
    {
        options ??= new ExchangeDomainParseOptions();
        var fmt = DetectFormat(content, formatOrExt);
        var raw = fmt switch
        {
            "csv" => ParseCsv(content, sourcePath, options),
            "yaml" => ParseYaml(content, sourcePath, options),
            "json" => ParseJson(content, sourcePath, options),
            _ => ParsePlainText(content, sourcePath, options)
        };
        return Deduplicate(raw);
    }

    public static List<ExchangeBlockEntry> Deduplicate(IEnumerable<ExchangeBlockEntry> entries)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var result = new List<ExchangeBlockEntry>();
        foreach (var entry in entries)
        {
            var key = $"{NormalizeListType(entry.ListType)}:{entry.Value.Trim()}";
            if (map.TryGetValue(key, out var idx))
            {
                var existing = result[idx];
                if (entry.Remove) existing.Remove = true;
                if (string.IsNullOrWhiteSpace(existing.Notes) && !string.IsNullOrWhiteSpace(entry.Notes)) existing.Notes = entry.Notes;
                if (entry.ExpirationDate is not null && (existing.ExpirationDate is null || entry.ExpirationDate > existing.ExpirationDate)) existing.ExpirationDate = entry.ExpirationDate;
            }
            else
            {
                map[key] = result.Count;
                result.Add(entry);
            }
        }
        return result;
    }

    public static (string NormalizedValue, string EntryType) NormalizeEntry(string rawValue, string listType = "Sender")
    {
        var refanged = ThreatIntelParser.Refang(rawValue).Trim();
        if (string.IsNullOrWhiteSpace(refanged)) return ("", "Domain");

        var lt = NormalizeListType(listType);
        if (lt.Equals("Url", StringComparison.OrdinalIgnoreCase))
            return (refanged, "Url");

        // Strip mailto: prefix or leading @ (e.g. @evil.example -> evil.example)
        if (refanged.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
            refanged = refanged["mailto:".Length..].Trim();
        if (refanged.StartsWith('@') && refanged.Length > 1 && !refanged[1..].Contains('@'))
            refanged = refanged[1..].Trim();

        // If a full URL was supplied for Sender blocking, extract its host domain.
        if ((refanged.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || refanged.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) &&
            Uri.TryCreate(refanged, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
            refanged = uri.Host;

        refanged = refanged.Trim().TrimEnd('.').ToLowerInvariant();
        if (refanged.Contains('@')) return (refanged, "Email");
        return (refanged, "Domain");
    }

    public static bool IsValidDomain(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length is < 4 or > 253) return false;
        if (value.Contains('*') || value.Contains(' ') || value.Contains('/') || value.Contains(':')) return false;
        var lastDot = value.LastIndexOf('.');
        if (lastDot <= 0 || value.Length - lastDot - 1 < 2) return false;
        var tld = value.AsSpan(lastDot + 1);
        // Allow ASCII letters or punycode xn-- TLDs
        var isPunyTld = tld.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) && tld.Length >= 6 && tld[^1] != '-';
        if (!isPunyTld)
        {
            foreach (var c in tld) if (!char.IsAsciiLetter(c)) return false;
        }
        else
        {
            foreach (var c in tld) if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
        }

        var labelLen = 0;
        for (var i = 0; i < lastDot; i++)
        {
            var c = value[i];
            if (c == '.')
            {
                if (labelLen is 0 or > 63 || value[i - 1] == '-') return false;
                labelLen = 0;
                continue;
            }
            if ((labelLen == 0 && c == '-') || (!char.IsAsciiLetterOrDigit(c) && c != '-')) return false;
            labelLen++;
        }
        return labelLen is > 0 and <= 63 && value[lastDot - 1] != '-';
    }

    public static bool IsValidEmail(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 320) return false;
        var at = value.IndexOf('@');
        if (at <= 0 || at >= value.Length - 4 || value.IndexOf('@', at + 1) >= 0) return false;
        var local = value[..at];
        var domain = value[(at + 1)..];
        if (local.Length > 64 || local.Any(char.IsWhiteSpace) || local.Contains('*')) return false;
        return IsValidDomain(domain);
    }

    public static string NormalizeListType(string? listType) =>
        !string.IsNullOrWhiteSpace(listType) && listType.Trim().Equals("Url", StringComparison.OrdinalIgnoreCase) ? "Url" : "Sender";

    private static string DetectFormat(string content, string formatOrExt)
    {
        var f = (formatOrExt ?? "").Trim().TrimStart('.').ToLowerInvariant();
        if (f is "csv") return "csv";
        if (f is "yaml" or "yml") return "yaml";
        if (f is "json" or "stix") return "json";
        if (f is "txt" or "list" or "domains") return "txt";

        var trimmed = content.AsSpan().TrimStart();
        if (trimmed.IsEmpty) return "txt";
        if (trimmed[0] is '{' or '[') return "json";
        var nl = trimmed.IndexOf('\n');
        var first = (nl >= 0 ? trimmed[..nl] : trimmed).Trim();
        if (first.Contains(',')) return "csv";
        if (first.StartsWith("domains:") || first.StartsWith("entries:") || first.StartsWith("senders:") || first.StartsWith("urls:") || first.StartsWith("- ")) return "yaml";
        return "txt";
    }

    private static DateTimeOffset? ResolveDefaultExpiration(ExchangeDomainParseOptions options) =>
        options.DefaultExpirationDays is > 0 ? DateTimeOffset.UtcNow.AddDays(options.DefaultExpirationDays.Value) : null;

    private static ExchangeBlockEntry BuildEntry(
        string rawValue, string? listType, string? notes, DateTimeOffset? expDate, bool remove, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var lt = NormalizeListType(string.IsNullOrWhiteSpace(listType) ? options.ListType : listType);
        var (norm, entryType) = NormalizeEntry(rawValue, lt);
        return new ExchangeBlockEntry
        {
            Value = norm,
            EntryType = entryType,
            ListType = lt,
            Notes = string.IsNullOrWhiteSpace(notes) ? options.DefaultNotes : notes.Trim(),
            ExpirationDate = expDate ?? ResolveDefaultExpiration(options),
            Remove = remove,
            SourcePath = sourcePath
        };
    }

    private static List<ExchangeBlockEntry> ParsePlainText(string content, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var results = new List<ExchangeBlockEntry>();
        foreach (var rawLine in content.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("//") || line.StartsWith(';')) continue;
            // Strip inline comments (`evil.com # phishing campaign`). For URLs, only strip `#` preceded by whitespace so fragments survive.
            var isUrlList = NormalizeListType(options.ListType).Equals("Url", StringComparison.OrdinalIgnoreCase);
            var hash = -1;
            if (isUrlList)
            {
                for (var hi = 1; hi < line.Length; hi++)
                    if (line[hi] == '#' && char.IsWhiteSpace(line[hi - 1])) { hash = hi; break; }
            }
            else hash = line.IndexOf('#');
            string? inlineNote = null;
            if (hash > 0)
            {
                inlineNote = line[(hash + 1)..].Trim();
                line = line[..hash].Trim();
            }
            if (line.Length == 0) continue;
            var remove = false;
            if (line.StartsWith('-') && line.Length > 1 && !char.IsWhiteSpace(line[1]))
            {
                remove = true;
                line = line[1..].Trim();
            }
            var entry = BuildEntry(line, null, inlineNote, null, remove, sourcePath, options);
            if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
        }
        return results;
    }

    private static List<ExchangeBlockEntry> ParseCsv(string content, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var results = new List<ExchangeBlockEntry>();
        var pos = 0;
        var header = ThreatIntelParser.ReadCsvRow(content, ref pos);
        if (header is null || header.Count == 0) return results;

        int Col(params string[] names)
        {
            for (var n = 0; n < names.Length; n++)
                for (var c = 0; c < header.Count; c++)
                    if (header[c].Trim().Trim('\uFEFF').Equals(names[n], StringComparison.OrdinalIgnoreCase))
                        return c;
            return -1;
        }

        // A row can leave the first of these empty and use another
        int[] valCols = [.. new[] { "domain", "sender", "entry", "value", "indicator", "host", "email", "url", "ioc" }.Select(n => Col(n)).Where(c => c >= 0)];
        if (valCols.Length == 0)
        {
            // Headerless single-column (or domain,notes) CSV: re-parse from beginning
            pos = 0;
            while (pos < content.Length)
            {
                var row = ThreatIntelParser.ReadCsvRow(content, ref pos);
                if (row is null || row.Count == 0) break;
                var first = row[0].Trim().Trim('\uFEFF');
                if (string.IsNullOrWhiteSpace(first) || first.StartsWith('#')) continue;
                var note = row.Count > 1 && !string.IsNullOrWhiteSpace(row[1]) ? row[1].Trim() : null;
                var entry = BuildEntry(first, null, note, null, false, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
            }
            return results;
        }

        var notesCol = Col("notes", "reason", "description", "comment");
        var expCol = Col("expiration", "expirationDate", "expires", "valid_until", "validUntil");
        var daysCol = Col("expirationDays", "validDays", "days");
        var actionCol = Col("action", "status", "operation"); var revokedCol = Col("revoked");
        var listCol = Col("listType", "list_type");
        var typeCol = Col("type", "indicator_type", "kind");

        static string Cell(List<string> row, int idx) => idx >= 0 && idx < row.Count ? row[idx].Trim() : "";

        while (pos < content.Length)
        {
            var row = ThreatIntelParser.ReadCsvRow(content, ref pos);
            if (row is null) break;
            var rawVal = valCols.Select(c => Cell(row, c)).FirstOrDefault(v => v.Length > 0) ?? "";
            if (string.IsNullOrWhiteSpace(rawVal) || rawVal.StartsWith('#')) continue;

            // If this is a shared threat-intel CSV with a `type` column, skip non-domain/email rows when blocking Sender domains
            var typeVal = Cell(row, typeCol);
            var listVal = Cell(row, listCol);
            var effList = NormalizeListType(string.IsNullOrWhiteSpace(listVal) ? options.ListType : listVal);
            if (!string.IsNullOrWhiteSpace(typeVal) && effList.Equals("Sender", StringComparison.OrdinalIgnoreCase))
            {
                var t = typeVal.ToLowerInvariant();
                if (t is not ("domain" or "domain-name" or "hostname" or "email" or "email-addr" or "email-src" or "email-dst" or "sender"))
                    continue;
            }

            var notes = Cell(row, notesCol);
            DateTimeOffset? exp = null;
            var rawExp = Cell(row, expCol);
            if (!string.IsNullOrWhiteSpace(rawExp) && DateTimeOffset.TryParse(rawExp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedExp)) exp = parsedExp;
            else if (int.TryParse(Cell(row, daysCol), NumberStyles.Integer, CultureInfo.InvariantCulture, out var d) && d > 0) exp = DateTimeOffset.UtcNow.AddDays(d);

            var action = Cell(row, actionCol);
            var remove = RemoveActions.Contains(action) || IsYes(Cell(row, revokedCol));

            var entry = BuildEntry(rawVal, effList, notes, exp, remove, sourcePath, options);
            if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
        }
        return results;
    }

    private static List<ExchangeBlockEntry> ParseYaml(string content, string? sourcePath, ExchangeDomainParseOptions options)
    {
        object? rawDoc;
        try { rawDoc = DroverInternal.YamlRaw.Deserialize<object>(content); }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new InvalidDataException($"Invalid Exchange blocklist YAML{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: {ex.Message}", ex);
        }
        var parsed = DroverInternal.NormalizeYamlObject(rawDoc);
        if (parsed is List<object?> list)
            return ParseObjectList(list, sourcePath, options);

        if (parsed is Dictionary<string, object?> map)
        {
            var fileOpts = new ExchangeDomainParseOptions
            {
                ListType = GetStr(map, "listType") ?? options.ListType,
                DefaultNotes = GetStr(map, "notes") ?? GetStr(map, "description") ?? options.DefaultNotes,
                DefaultExpirationDays = GetInt(map, "expirationDays") ?? GetInt(map, "days") ?? options.DefaultExpirationDays,
                NoExpiration = options.NoExpiration
            };
            OneList(ListKeys.Where(k => map.TryGetValue(k, out var v) && v is List<object?> { Count: > 0 }), sourcePath);
            foreach (var key in ListKeys)
                if (map.TryGetValue(key, out var raw) && raw is List<object?> { Count: > 0 } items)
                    return ParseObjectList(items, sourcePath, fileOpts);
        }
        return [];
    }

    private static List<ExchangeBlockEntry> ParseObjectList(List<object?> list, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var results = new List<ExchangeBlockEntry>(); var skipped = 0;
        foreach (var item in Flat(list))
        {
            if (item is string s)
            {
                var e = BuildEntry(s, null, null, null, false, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(e.Value)) results.Add(e);
            }
            else if (item is Dictionary<string, object?> d)
            {
                var rawVal = GetStr(d, "domain") ?? GetStr(d, "sender") ?? GetStr(d, "entry") ?? GetStr(d, "value") ?? GetStr(d, "email") ?? GetStr(d, "url");
                if (string.IsNullOrWhiteSpace(rawVal)) { skipped++; continue; }
                var notes = GetStr(d, "notes") ?? GetStr(d, "reason") ?? GetStr(d, "description");
                DateTimeOffset? exp = null;
                if (GetStr(d, "expirationDate") is { } es && DateTimeOffset.TryParse(es, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var ep)) exp = ep;
                else if ((GetInt(d, "expirationDays") ?? GetInt(d, "days")) is { } days and > 0) exp = DateTimeOffset.UtcNow.AddDays(days);
                var action = GetStr(d, "action") ?? GetStr(d, "status");
                var remove = (action is not null && RemoveActions.Contains(action)) ||
                             IsYes(GetStr(d, "remove")) || IsYes(GetStr(d, "revoked"));
                var entry = BuildEntry(rawVal, GetStr(d, "listType"), notes, exp, remove, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
            }
            else skipped++;
        }
        return Whole(results, skipped, sourcePath);
    }

    private static List<ExchangeBlockEntry> ParseJson(string content, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var results = new List<ExchangeBlockEntry>();
        JsonDocument doc;
        try { doc = JsonDocument.Parse(content); }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid Exchange blocklist JSON{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: {ex.Message}", ex);
        }
        using var docScope = doc;
        var root = doc.RootElement;

        // Support STIX 2.1 bundles directly (extract domain-name / email-addr / url patterns)
        if (root.ValueKind == JsonValueKind.Object &&
            (root.TryGetProperty("objects", out var stixObjs) || root.TryGetProperty("stixobjects", out stixObjs)) &&
            stixObjs.ValueKind == JsonValueKind.Array)
        {
            foreach (var el in stixObjs.EnumerateArray())
            {
                if (!el.TryGetProperty("type", out var tp) || !string.Equals(tp.GetString(), "indicator", StringComparison.OrdinalIgnoreCase)) continue;
                var pattern = el.TryGetProperty("pattern", out var pp) ? pp.GetString() : null;
                if (string.IsNullOrWhiteSpace(pattern)) continue;
                var revoked = el.TryGetProperty("revoked", out var rv) && rv.ValueKind == JsonValueKind.True;
                var desc = el.TryGetProperty("description", out var dp) ? dp.GetString() : null;
                DateTimeOffset? validUntil = el.TryGetProperty("valid_until", out var vu) && vu.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(vu.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dt) ? dt : null;

                var m = StixPatternRegex().Match(pattern);
                if (!m.Success) continue;
                var kind = m.Groups["k"].Value.ToLowerInvariant();
                var val = UnescapeStixLiteral(m.Groups["v"].Value);
                if (options.ListType.Equals("Url", StringComparison.OrdinalIgnoreCase))
                {
                    if (kind != "url") continue;
                }
                else
                {
                    if (kind is not ("domain-name" or "email-addr")) continue;
                }
                var entry = BuildEntry(val, options.ListType, desc, validUntil, revoked, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
            }
            return results;
        }

        if (root.ValueKind == JsonValueKind.Array)
            return ParseJsonArray(root, sourcePath, options);

        if (root.ValueKind == JsonValueKind.Object)
        {
            var fileOpts = new ExchangeDomainParseOptions
            {
                ListType = TryJsonStr(root, "listType") ?? options.ListType,
                DefaultNotes = TryJsonStr(root, "notes") ?? TryJsonStr(root, "description") ?? options.DefaultNotes,
                DefaultExpirationDays = TryJsonInt(root, "expirationDays") ?? TryJsonInt(root, "days") ?? options.DefaultExpirationDays,
                NoExpiration = options.NoExpiration
            };
            OneList(ListKeys.Where(k => root.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Array && v.GetArrayLength() > 0), sourcePath);
            foreach (var key in ListKeys)
                if (root.TryGetProperty(key, out var arr) && arr.ValueKind == JsonValueKind.Array && arr.GetArrayLength() > 0)
                    return ParseJsonArray(arr, sourcePath, fileOpts);
        }
        return results;
    }

    private static List<ExchangeBlockEntry> ParseJsonArray(JsonElement arr, string? sourcePath, ExchangeDomainParseOptions options)
    {
        var results = new List<ExchangeBlockEntry>(); var skipped = 0;
        foreach (var el in Flat(arr))
        {
            if (el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } s)
            {
                var e = BuildEntry(s, null, null, null, false, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(e.Value)) results.Add(e);
            }
            else if (el.ValueKind == JsonValueKind.Object)
            {
                var rawVal = TryJsonStr(el, "domain") ?? TryJsonStr(el, "sender") ?? TryJsonStr(el, "entry") ?? TryJsonStr(el, "value") ?? TryJsonStr(el, "email") ?? TryJsonStr(el, "url");
                if (string.IsNullOrWhiteSpace(rawVal)) { skipped++; continue; }
                var notes = TryJsonStr(el, "notes") ?? TryJsonStr(el, "reason") ?? TryJsonStr(el, "description");
                DateTimeOffset? exp = null;
                if (TryJsonStr(el, "expirationDate") is { } es && DateTimeOffset.TryParse(es, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var ep)) exp = ep;
                else if ((TryJsonInt(el, "expirationDays") ?? TryJsonInt(el, "days")) is { } days and > 0) exp = DateTimeOffset.UtcNow.AddDays(days);
                var action = TryJsonStr(el, "action") ?? TryJsonStr(el, "status");
                var remove = (action is not null && RemoveActions.Contains(action)) ||
                             el.EnumerateObject().Any(p => (p.Name.Equals("remove", StringComparison.OrdinalIgnoreCase) || p.Name.Equals("revoked", StringComparison.OrdinalIgnoreCase)) && (p.Value.ValueKind == JsonValueKind.True || p.Value.ValueKind == JsonValueKind.String && IsYes(p.Value.GetString())));
                var entry = BuildEntry(rawVal, TryJsonStr(el, "listType"), notes, exp, remove, sourcePath, options);
                if (!string.IsNullOrWhiteSpace(entry.Value)) results.Add(entry);
            }
            else if (el.ValueKind != JsonValueKind.String) skipped++;
        }
        return Whole(results, skipped, sourcePath);
    }

    /// <summary>A list that is reused with an anchor is an entry of the other.</summary>
    private static IEnumerable<object?> Flat(List<object?> list) => list.SelectMany(i => i is List<object?> nested ? Flat(nested) : [i]);
    private static IEnumerable<JsonElement> Flat(JsonElement list) => list.EnumerateArray().SelectMany(i => i.ValueKind == JsonValueKind.Array ? Flat(i) : [i]);

    // Only part of a list would be blocked, and --prune would unblock the rest
    private static void OneList(IEnumerable<string> keys, string? sourcePath)
    {
        if (keys.ToList() is { Count: > 1 } found) throw new InvalidDataException($"The Exchange blocklist{In(sourcePath)} has several lists ({string.Join(", ", found)}). Put their entries in one, or in files of their own.");
    }

    private static List<ExchangeBlockEntry> Whole(List<ExchangeBlockEntry> read, int skipped, string? sourcePath) => skipped == 0 || read.Count == 0 ? read
        : throw new InvalidDataException($"{skipped} of the entries in the Exchange blocklist{In(sourcePath)} have no domain, sender, entry, value, email or url.");

    private static string In(string? sourcePath) => string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'";

    private static bool IsYes(string? value) => value?.Trim().ToLowerInvariant() is "true" or "yes" or "1";
    private static string? GetStr(Dictionary<string, object?> d, string k) => d.TryGetValue(k, out var v) ? v?.ToString() : null;
    private static int? GetInt(Dictionary<string, object?> d, string k) => d.TryGetValue(k, out var v) && v is not null && int.TryParse(v.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : null;
    private static string? TryJsonStr(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
            if (p.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                return p.Value.GetString();
        return null;
    }
    private static int? TryJsonInt(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
            if (p.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt32(out var i))
                return i;
        return null;
    }

    private static string UnescapeStixLiteral(string raw)
    {
        if (!raw.Contains('\\')) return raw;
        var sb = new System.Text.StringBuilder(raw.Length);
        for (var i = 0; i < raw.Length; i++)
        {
            if (raw[i] == '\\' && i + 1 < raw.Length && raw[i + 1] is '\'' or '\\') { sb.Append(raw[++i]); continue; }
            sb.Append(raw[i]);
        }
        return sb.ToString();
    }

    [GeneratedRegex(@"^\[\s*(?<k>domain-name|email-addr|url):value\s*=\s*'(?<v>(?:\\.|[^'\\])+)'\s*\]$", RegexOptions.IgnoreCase)]
    private static partial Regex StixPatternRegex();
}
