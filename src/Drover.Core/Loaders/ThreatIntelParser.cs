using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

public sealed class ThreatIntelParseOptions
{
    public string Format { get; set; } = "Auto"; // Auto, Stix, Misp, Csv, Txt
    public string Source { get; set; } = "Drover";
    public string? FeedName { get; set; }
    public string TlpLevel { get; set; } = "TLP:AMBER";
    public int DefaultConfidence { get; set; } = 75;
    public int DefaultValidDays { get; set; } = 90;
    public List<string> DefaultLabels { get; set; } = [];
}

public sealed partial class ThreatIntelParser
{
    public List<ThreatIntelIndicator> ParseFile(string filePath, ThreatIntelParseOptions? options = null)
    {
        options ??= new ThreatIntelParseOptions();
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        var format = options.Format.Equals("Auto", StringComparison.OrdinalIgnoreCase)
            ? DetectFormat(content, ext)
            : options.Format;

        return ParseContent(content, format, options);
    }

    public List<ThreatIntelIndicator> ParseContent(string content, string format, ThreatIntelParseOptions? options = null)
    {
        options ??= new ThreatIntelParseOptions();
        var resolvedFormat = format.Equals("Auto", StringComparison.OrdinalIgnoreCase)
            ? DetectFormat(content, string.Empty)
            : format;

        var raw = resolvedFormat.ToLowerInvariant() switch
        {
            "stix" => ParseStixJson(content, options),
            "misp" => ParseMispJson(content, options),
            "csv" => ParseCsv(content, options),
            _ => ParsePlainText(content, options)
        };

        // Deduplicate by STIX pattern while preserving first occurrence
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var deduped = new List<ThreatIntelIndicator>();
        foreach (var item in raw)
        {
            if (seen.Add(item.Pattern))
            {
                deduped.Add(item);
            }
        }

        return deduped;
    }

    private static readonly HashSet<string> FileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "hta", "scr", "msi", "msp",
        "jar", "apk", "elf", "bin", "sh", "py", "rb", "pl", "doc", "docx", "docm", "xls",
        "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "zip", "rar", "7z", "tar", "gz", "iso",
        "img", "lnk", "cab", "vhd", "vhdx", "txt", "log", "cfg", "ini", "yaml", "yml", "json", "xml"
    };

    public static string Refang(string raw)
    {
        var s = raw.Trim();
        s = s.Replace("[.]", ".")
             .Replace("(.)", ".")
             .Replace("{.}", ".")
             .Replace("[dot]", ".", StringComparison.OrdinalIgnoreCase)
             .Replace("[:]", ":")
             .Replace("[@]", "@")
             .Replace("[at]", "@", StringComparison.OrdinalIgnoreCase);
        s = Regex.Replace(s, @"^hxxps?://", m => m.Value.StartsWith("hxxps", StringComparison.OrdinalIgnoreCase) ? "https://" : "http://", RegexOptions.IgnoreCase);
        return s.Trim();
    }

    public static (string Kind, string Pattern) InferStixPattern(string rawValue, string? explicitType = null)
    {
        var value = Refang(rawValue);
        var escaped = value.Replace("\\", "\\\\").Replace("'", "\\'");
        var typeHint = explicitType?.Trim().ToLowerInvariant();

        if (typeHint is "filename" or "file" or "file:name")
            return ("filename", $"[file:name = '{escaped}']");

        if (typeHint is "sha256" or "sha-256" or "file:sha256" || (typeHint is null && Sha256Regex().IsMatch(value)))
            return ("sha256", $"[file:hashes.'SHA-256' = '{value.ToLowerInvariant()}']");

        if (typeHint is "sha1" or "sha-1" or "file:sha1" || (typeHint is null && Sha1Regex().IsMatch(value)))
            return ("sha1", $"[file:hashes.'SHA-1' = '{value.ToLowerInvariant()}']");

        if (typeHint is "md5" or "file:md5" || (typeHint is null && Md5Regex().IsMatch(value)))
            return ("md5", $"[file:hashes.'MD5' = '{value.ToLowerInvariant()}']");

        if (typeHint is "url" or "uri" || value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return ("url", $"[url:value = '{escaped}']");

        if (typeHint is "email" or "email-addr" or "email-src" or "email-dst" || (typeHint is null && EmailRegex().IsMatch(value)))
            return ("email", $"[email-addr:value = '{escaped.ToLowerInvariant()}']");

        if (typeHint is "cidr" || (value.Contains('/') && TryParseStrictIp(value.Split('/')[0], out _)))
        {
            var ipPart = value.Split('/')[0];
            if (TryParseStrictIp(ipPart, out var parsedCidr))
            {
                var stixObj = parsedCidr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "ipv6-addr" : "ipv4-addr";
                return ("cidr", $"[{stixObj}:value = '{escaped}']");
            }
        }

        if (typeHint is "ipv4" or "ipv6" or "ip" || TryParseStrictIp(value, out _))
        {
            if (TryParseStrictIp(value, out var ip))
            {
                return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                    ? ("ipv6", $"[ipv6-addr:value = '{escaped}']")
                    : ("ipv4", $"[ipv4-addr:value = '{escaped}']");
            }
        }

        if (typeHint is "domain" or "domain-name" or "hostname")
            return ("domain", $"[domain-name:value = '{escaped.ToLowerInvariant()}']");

        if (DomainRegex().IsMatch(value))
        {
            var tld = value.Split('.')[^1];
            if (!FileExtensions.Contains(tld))
            {
                return ("domain", $"[domain-name:value = '{escaped.ToLowerInvariant()}']");
            }
        }

        return ("filename", $"[file:name = '{escaped}']");
    }

    private static bool TryParseStrictIp(string value, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(value)) return false;
        // Require either dotted-quad (IPv4) or colon notation (IPv6) so bare integers like "443" are rejected.
        if (!value.Contains('.') && !value.Contains(':')) return false;
        if (value.Contains('.') && value.Count(c => c == '.') != 3) return false;
        return IPAddress.TryParse(value, out address!);
    }

    private static string DetectFormat(string content, string ext)
    {
        var trimmed = content.TrimStart();
        if (ext == ".json" || trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            if (trimmed.Contains("\"spec_version\"", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("\"pattern_type\"", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("\"type\": \"bundle\"", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("\"type\":\"bundle\"", StringComparison.OrdinalIgnoreCase))
            {
                return "stix";
            }

            if (trimmed.Contains("\"Event\"", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("\"Attribute\"", StringComparison.OrdinalIgnoreCase))
            {
                return "misp";
            }

            return "stix";
        }

        if (ext == ".csv") return "csv";

        var firstLine = trimmed.Split('\n', 2)[0];
        if (firstLine.Contains(',') && (
            firstLine.Contains("indicator", StringComparison.OrdinalIgnoreCase) ||
            firstLine.Contains("value", StringComparison.OrdinalIgnoreCase) ||
            firstLine.Contains("ioc", StringComparison.OrdinalIgnoreCase)))
        {
            return "csv";
        }

        return "txt";
    }

    private static List<ThreatIntelIndicator> ParseStixJson(string content, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>();
        using var doc = JsonDocument.Parse(content);

        IEnumerable<JsonElement> objects = doc.RootElement.ValueKind switch
        {
            JsonValueKind.Array => doc.RootElement.EnumerateArray().ToList(),
            JsonValueKind.Object when doc.RootElement.TryGetProperty("objects", out var objs) && objs.ValueKind == JsonValueKind.Array =>
                objs.EnumerateArray().ToList(),
            JsonValueKind.Object when doc.RootElement.TryGetProperty("indicators", out var inds) && inds.ValueKind == JsonValueKind.Array =>
                inds.EnumerateArray().ToList(),
            JsonValueKind.Object => [doc.RootElement],
            _ => []
        };

        foreach (var el in objects)
        {
            var type = el.TryGetProperty("type", out var tProp) ? tProp.GetString() : null;
            if (!string.Equals(type, "indicator", StringComparison.OrdinalIgnoreCase)) continue;
            var pattern = el.TryGetProperty("pattern", out var pProp) ? pProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(pattern)) continue;

            var created = el.TryGetProperty("created", out var crProp) && DateTimeOffset.TryParse(crProp.GetString(), out var cr)
                ? cr : DateTimeOffset.UtcNow;
            var modified = el.TryGetProperty("modified", out var modProp) && DateTimeOffset.TryParse(modProp.GetString(), out var mod)
                ? mod : created;

            var objectMarkings = new List<string>();
            if (el.TryGetProperty("object_marking_refs", out var omrProp) && omrProp.ValueKind == JsonValueKind.Array)
            {
                objectMarkings.AddRange(omrProp.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }

            var resolvedTlp = ResolveTlpFromMarkings(objectMarkings) ?? options.TlpLevel;

            var ind = new ThreatIntelIndicator
            {
                Id = el.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? string.Empty : string.Empty,
                Pattern = pattern,
                PatternType = el.TryGetProperty("pattern_type", out var ptProp) ? ptProp.GetString() ?? "stix" : "stix",
                Name = el.TryGetProperty("name", out var nProp) ? nProp.GetString() ?? pattern : pattern,
                Description = el.TryGetProperty("description", out var dProp) ? dProp.GetString() ?? string.Empty : string.Empty,
                Confidence = el.TryGetProperty("confidence", out var cProp) && cProp.TryGetInt32(out var cVal) ? cVal : options.DefaultConfidence,
                Created = created,
                Modified = modified,
                Revoked = el.TryGetProperty("revoked", out var rProp) && rProp.ValueKind == JsonValueKind.True,
                ValidFrom = el.TryGetProperty("valid_from", out var vfProp) && DateTimeOffset.TryParse(vfProp.GetString(), out var vf) ? vf : DateTimeOffset.UtcNow,
                ValidUntil = el.TryGetProperty("valid_until", out var vuProp) && DateTimeOffset.TryParse(vuProp.GetString(), out var vu) ? vu : DateTimeOffset.UtcNow.AddDays(options.DefaultValidDays),
                Source = options.Source,
                FeedName = options.FeedName,
                TlpLevel = resolvedTlp,
                ObjectMarkingRefs = objectMarkings,
                RawValue = pattern,
                IndicatorKind = "stix"
            };

            if (el.TryGetProperty("labels", out var lProp) && lProp.ValueKind == JsonValueKind.Array)
            {
                ind.Labels.AddRange(lProp.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x))!);
            }
            ind.Labels.AddRange(options.DefaultLabels);
            ind.Labels = ind.Labels.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

            if (el.TryGetProperty("indicator_types", out var itProp) && itProp.ValueKind == JsonValueKind.Array)
            {
                var types = itProp.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
                if (types.Count > 0) ind.IndicatorTypes = types!;
            }

            results.Add(ind);
        }

        return results;
    }

    private static List<ThreatIntelIndicator> ParseMispJson(string content, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>();
        using var doc = JsonDocument.Parse(content);

        JsonElement eventObj = doc.RootElement;
        if (eventObj.ValueKind == JsonValueKind.Object && eventObj.TryGetProperty("Event", out var ev))
        {
            eventObj = ev;
        }

        var eventInfo = eventObj.TryGetProperty("info", out var infoProp) ? infoProp.GetString() ?? "MISP Event" : "MISP Event";

        var allAttributes = new List<JsonElement>();
        if (eventObj.TryGetProperty("Attribute", out var attrs) && attrs.ValueKind == JsonValueKind.Array)
        {
            allAttributes.AddRange(attrs.EnumerateArray());
        }

        // Also extract MISP Object[].Attribute structures (Issue #7)
        if (eventObj.TryGetProperty("Object", out var objects) && objects.ValueKind == JsonValueKind.Array)
        {
            foreach (var mispObj in objects.EnumerateArray())
            {
                if (mispObj.ValueKind == JsonValueKind.Object &&
                    mispObj.TryGetProperty("Attribute", out var objAttrs) &&
                    objAttrs.ValueKind == JsonValueKind.Array)
                {
                    allAttributes.AddRange(objAttrs.EnumerateArray());
                }
            }
        }

        foreach (var attr in allAttributes)
        {
            var value = attr.TryGetProperty("value", out var vProp) ? vProp.GetString() : null;
            if (string.IsNullOrWhiteSpace(value)) continue;

            var mispType = attr.TryGetProperty("type", out var tProp) ? tProp.GetString() : null;
            var comment = attr.TryGetProperty("comment", out var cmProp) ? cmProp.GetString() : null;
            var toIds = !attr.TryGetProperty("to_ids", out var tiProp) || tiProp.ValueKind != JsonValueKind.False;
            if (!toIds) continue;

            // Handle composite MISP attributes: filename|sha256 takes hash (part 1); ip-dst|port takes IP (part 0)
            if (value.Contains('|') && mispType?.Contains('|') == true)
            {
                var parts = value.Split('|', 2);
                var typeParts = mispType.Split('|', 2);
                if (typeParts[1].Equals("port", StringComparison.OrdinalIgnoreCase))
                {
                    value = parts[0];
                    mispType = typeParts[0];
                }
                else
                {
                    value = parts[1];
                    mispType = typeParts[1];
                }
            }

            var (kind, pattern) = InferStixPattern(value, MapMispType(mispType));
            results.Add(new ThreatIntelIndicator
            {
                IndicatorKind = kind,
                RawValue = Refang(value),
                Pattern = pattern,
                Name = $"{eventInfo}: {Refang(value)}",
                Description = string.IsNullOrWhiteSpace(comment) ? eventInfo : $"{eventInfo} - {comment}",
                Confidence = options.DefaultConfidence,
                ValidFrom = DateTimeOffset.UtcNow,
                ValidUntil = DateTimeOffset.UtcNow.AddDays(options.DefaultValidDays),
                Source = options.Source,
                FeedName = options.FeedName,
                TlpLevel = options.TlpLevel,
                Labels = options.DefaultLabels.Concat(["misp"]).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            });
        }

        return results;
    }

    private static string? ResolveTlpFromMarkings(List<string> markingRefs)
    {
        foreach (var m in markingRefs)
        {
            var lower = m.Trim().ToLowerInvariant();
            if (lower == "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8") return "TLP:RED";
            if (lower == "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003") return "TLP:AMBER+STRICT";
            if (lower == "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421") return "TLP:AMBER";
            if (lower == "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb") return "TLP:GREEN";
            if (lower == "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487") return "TLP:CLEAR";
        }
        return null;
    }

    private static string? MapMispType(string? mispType) =>
        mispType?.ToLowerInvariant() switch
        {
            "ip-src" or "ip-dst" => null,
            "domain" or "hostname" => "domain",
            "url" or "uri" => "url",
            "md5" => "md5",
            "sha1" => "sha1",
            "sha256" => "sha256",
            "email-src" or "email-dst" => "email",
            _ => null
        };

    private static List<ThreatIntelIndicator> ParseCsv(string content, ThreatIntelParseOptions options)
    {
        var rows = CsvHelper.Parse(content);
        var results = new List<ThreatIntelIndicator>();

        foreach (var row in rows)
        {
            var value = GetFirst(row, "indicator", "value", "ioc", "observable", "ip", "domain", "hash", "url");
            if (string.IsNullOrWhiteSpace(value)) continue;

            var explicitType = GetFirst(row, "type", "indicator_type", "kind");
            var (kind, pattern) = InferStixPattern(value, explicitType);

            var confidence = int.TryParse(GetFirst(row, "confidence"), out var c) ? c : options.DefaultConfidence;
            var tlp = GetFirst(row, "tlp", "tlp_level") ?? options.TlpLevel;
            var source = GetFirst(row, "source", "feed") ?? options.Source;
            var desc = GetFirst(row, "description", "comment", "notes") ?? $"Imported {kind} indicator from {source}";
            var name = GetFirst(row, "name", "title") ?? Refang(value);

            var validFrom = DateTimeOffset.TryParse(GetFirst(row, "valid_from", "validFrom"), out var vf)
                ? vf : DateTimeOffset.UtcNow;
            var validUntil = DateTimeOffset.TryParse(GetFirst(row, "valid_until", "validUntil", "expiration"), out var vu)
                ? vu : validFrom.AddDays(options.DefaultValidDays);

            var labels = new List<string>(options.DefaultLabels);
            var rawTags = GetFirst(row, "tags", "labels");
            if (!string.IsNullOrWhiteSpace(rawTags))
            {
                labels.AddRange(rawTags.Split([';', '|', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            }

            results.Add(new ThreatIntelIndicator
            {
                IndicatorKind = kind,
                RawValue = Refang(value),
                Pattern = pattern,
                Name = name,
                Description = desc,
                Confidence = confidence,
                ValidFrom = validFrom,
                ValidUntil = validUntil,
                Source = source,
                FeedName = options.FeedName,
                TlpLevel = tlp,
                Labels = labels.Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            });
        }

        return results;
    }

    private static List<ThreatIntelIndicator> ParsePlainText(string content, ThreatIntelParseOptions options)
    {
        var results = new List<ThreatIntelIndicator>();
        var lines = content.Split('\n');

        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#') || line.StartsWith("//"))
                continue;

            // Strip inline comments
            var commentIdx = line.IndexOf(" #", StringComparison.Ordinal);
            string? comment = null;
            if (commentIdx > 0)
            {
                comment = line[(commentIdx + 2)..].Trim();
                line = line[..commentIdx].Trim();
            }

            if (string.IsNullOrWhiteSpace(line)) continue;

            var (kind, pattern) = InferStixPattern(line);
            results.Add(new ThreatIntelIndicator
            {
                IndicatorKind = kind,
                RawValue = Refang(line),
                Pattern = pattern,
                Name = Refang(line),
                Description = comment ?? $"Imported {kind} indicator from {options.Source}",
                Confidence = options.DefaultConfidence,
                ValidFrom = DateTimeOffset.UtcNow,
                ValidUntil = DateTimeOffset.UtcNow.AddDays(options.DefaultValidDays),
                Source = options.Source,
                FeedName = options.FeedName,
                TlpLevel = options.TlpLevel,
                Labels = [.. options.DefaultLabels]
            });
        }

        return results;
    }

    private static string? GetFirst(Dictionary<string, string> row, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (row.TryGetValue(k, out var val) && !string.IsNullOrWhiteSpace(val))
                return val.Trim();
        }
        return null;
    }

    [GeneratedRegex(@"^[a-fA-F0-9]{64}$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{40}$")]
    private static partial Regex Sha1Regex();

    [GeneratedRegex(@"^[a-fA-F0-9]{32}$")]
    private static partial Regex Md5Regex();

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")]
    private static partial Regex DomainRegex();
}

public static class CsvHelper
{
    public static List<Dictionary<string, string>> Parse(string csvContent)
    {
        var lines = ParseRows(csvContent);
        if (lines.Count < 2) return [];

        var headers = lines[0].Select(h => h.Trim().Trim('\uFEFF')).ToList();
        var result = new List<Dictionary<string, string>>();

        for (var r = 1; r < lines.Count; r++)
        {
            var row = lines[r];
            if (row.All(string.IsNullOrWhiteSpace)) continue;

            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var c = 0; c < headers.Count; c++)
            {
                if (string.IsNullOrWhiteSpace(headers[c])) continue;
                dict[headers[c]] = c < row.Count ? row[c] : string.Empty;
            }
            result.Add(dict);
        }

        return result;
    }

    public static List<List<string>> ParseRows(string content)
    {
        var rows = new List<List<string>>();
        var currentRow = new List<string>();
        var field = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < content.Length; i++)
        {
            var c = content[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < content.Length && content[i + 1] == '"')
                    {
                        field.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    field.Append(c);
                }
            }
            else
            {
                if (c == '"')
                {
                    inQuotes = true;
                }
                else if (c == ',')
                {
                    currentRow.Add(field.ToString());
                    field.Clear();
                }
                else if (c == '\r')
                {
                    // skip CR
                }
                else if (c == '\n')
                {
                    currentRow.Add(field.ToString());
                    field.Clear();
                    rows.Add(currentRow);
                    currentRow = [];
                }
                else
                {
                    field.Append(c);
                }
            }
        }

        if (field.Length > 0 || currentRow.Count > 0)
        {
            currentRow.Add(field.ToString());
            rows.Add(currentRow);
        }

        return rows;
    }
}
