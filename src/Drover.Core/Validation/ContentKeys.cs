using System.Text.RegularExpressions;

namespace Drover.Core.Validation;

/// <summary>
/// Finds misspelt settings in content files. Files from other sources carry settings of their own, so a name is only reported when it
/// is nearly one Drover reads and the file does not have that one. tests/shared/content-keys.json keeps this in step with PowerShell.
/// </summary>
internal static partial class ContentKeys
{
    /// <summary>Settings Drover reads, and others that are common in such files and mean something else.</summary>
    public static readonly Dictionary<string, (string[] Known, string[] Other)> Settings = new(StringComparer.Ordinal)
    {
        ["AnalyticRule"] = (["name", "displayName", "description", "kind", "severity", "enabled", "query", "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold", "suppressionDuration", "suppressionEnabled", "tactics", "techniques", "relevantTechniques", "subTechniques", "entityMappings", "customDetails", "alertDetailsOverride", "incidentConfiguration", "eventGroupingSettings", "eventGroupingAggregationKind", "alertRuleTemplateName", "templateVersion", "version", "productFilter", "severitiesFilter", "displayNamesFilter", "displayNamesExcludeFilter"],
            ["id", "requiredDataConnectors", "tags", "status", "metadata", "etag", "sourceFormat", "sourcePath", "warnings"]),
        ["HuntingQuery"] = (["name", "displayName", "description", "query", "category", "tactics", "techniques", "relevantTechniques", "author"],
            ["id", "requiredDataConnectors", "tags", "status", "metadata", "version", "entityMappings", "kind", "severity", "sourcePath", "warnings"]),
        ["KqlParser"] = (["displayName", "functionAlias", "functionParameters", "category", "description", "query", "version", "functionName", "functionQuery", "functionParams", "parserName", "parserQuery", "parserParams"],
            ["id", "name", "alias", "sourcePath", "tags", "metadata", "author", "function", "parser", "product", "normalization", "references", "equivalentBuiltInParser", "parsers", "title", "lastUpdated"]),
        ["AutomationRule"] = (["displayName", "order", "enabled", "triggersOn", "triggersWhen", "expirationTimeUtc", "conditions", "actions"],
            ["id", "name", "etag", "sourcePath", "description"]),
        ["AutomationRule.conditions"] = (["conditionType", "propertyName", "arrayType", "operator", "propertyValues", "changeType", "rawJson"],
            ["conditionProperties"]),
        ["AutomationRule.actions"] = (["order", "actionType", "severity", "status", "classification", "classificationReason", "classificationComment", "labels", "ownerObjectId", "logicAppResourceId", "tenantId", "taskTitle", "taskDescription"],
            ["actionConfiguration", "title", "description", "owner"]),
    };

    [GeneratedRegex(@"^([A-Za-z_]\w*)\s*:(?:\s|$)", RegexOptions.Multiline)]
    private static partial Regex TopLevelKey();

    /// <summary>What is misspelt in a content file, as messages. Empty for files that are not Drover's own YAML layout.</summary>
    public static List<string> Check(string type, string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !(path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase)) || !File.Exists(path)) return [];
        var text = File.ReadAllText(path);
        var keys = TopLevelKey().Matches(text).Select(m => m.Groups[1].Value).ToList();
        // Sigma rules, and resources as the API returns them
        if (keys.Any(k => k is "logsource" or "properties" or "resources")) return [];
        var found = Misspelt(type, keys).Select(m => Message(m, "")).ToList();
        if (type != "AutomationRule") return found;
        Dictionary<string, object?> doc;
        try { doc = DroverInternal.ParseYamlMap(text); } catch (YamlDotNet.Core.YamlException) { return found; }
        foreach (var part in new[] { "conditions", "actions" })
            if (doc.GetValueOrDefault(part) is List<object?> items)
                for (var i = 0; i < items.Count; i++)
                    if (items[i] is Dictionary<string, object?> item)
                        found.AddRange(Misspelt($"{type}.{part}", item.Keys).Select(m => Message(m, $"{part}[{i}]: ")));
        return found;
    }

    private static string Message((string Key, string Meant) m, string where) => $"{where}'{m.Key}' is not a setting, so it was ignored. Did you mean '{m.Meant}'?";

    internal static List<(string Key, string Meant)> Misspelt(string type, IEnumerable<string> keys)
    {
        var (known, other) = Settings[type]; var present = keys.ToHashSet(StringComparer.OrdinalIgnoreCase); var found = new List<(string, string)>();
        foreach (var key in present.Where(k => !known.Contains(k, StringComparer.OrdinalIgnoreCase) && !other.Contains(k, StringComparer.OrdinalIgnoreCase)))
            if (known.Where(k => !present.Contains(k)).Select(k => (Name: k, Distance: Distance(key.ToLowerInvariant(), k.ToLowerInvariant()))).Where(k => k.Distance <= (k.Name.Length <= 5 ? 1 : 2)).OrderBy(k => k.Distance).FirstOrDefault().Name is { } meant)
                found.Add((key, meant));
        return found;
    }

    /// <summary>Letters to add, remove, change or swap with their neighbour.</summary>
    private static int Distance(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (var i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (var j = 0; j <= b.Length; j++) d[0, j] = j;
        for (var i = 1; i <= a.Length; i++)
            for (var j = 1; j <= b.Length; j++)
            {
                d[i, j] = Math.Min(Math.Min(d[i - 1, j], d[i, j - 1]) + 1, d[i - 1, j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1));
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
            }
        return d[a.Length, b.Length];
    }
}
