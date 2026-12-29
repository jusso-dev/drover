using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Loaders;

public static partial class ContentLoaders
{
    public static List<AnalyticRuleDefinition> LoadAnalyticRules(string filePath)
    {
        var content = File.ReadAllText(filePath);
        return Path.GetExtension(filePath).Equals(".json", StringComparison.OrdinalIgnoreCase) ? ParseAnalyticRuleJson(content, filePath)
            : IsOtherContent(filePath, content) ? []
            : [ParseAnalyticRuleYaml(content, filePath)];
    }

    /// <summary>
    /// Whether a YAML file holds something other than a rule. A retired rule that only has a name left is still a rule. The PowerShell module
    /// tells the same kinds apart.
    /// </summary>
    internal static bool IsOtherContent(string filePath, string content)
    {
        // Most rules need no second look
        if (QueryLine().IsMatch(content) && !OtherWords.Any(w => content.Contains(w, StringComparison.OrdinalIgnoreCase)) && !InHuntingFolder(filePath)) return false;
        Dictionary<string, object?> doc;
        try { doc = DroverInternal.ParseYamlMap(content); } catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or InvalidDataException) { return false; }
        bool Has(params string[] keys) => keys.Any(doc.ContainsKey);
        if (doc.Count == 0) return false; // An empty file or a list is more likely damaged, so reading it as a rule fails
        if (!Has(RuleKeys)) return true;
        if (GetStr(doc, "apiVersion")?.StartsWith("drover/", StringComparison.OrdinalIgnoreCase) == true || (doc.ContainsKey("logsource") && doc.ContainsKey("detection")) || (Has("triggersOn", "triggersWhen") && doc.ContainsKey("actions"))) return true;
        if (Has("functionName", "functionQuery", "parserName", "parserQuery")) return true;
        if (!Has("query", "kind", "severity") && (Has("analyticRules", "contentHub", "watchlists", "rules") || PipelineKeys.Count(doc.ContainsKey) >= 2)) return true;
        return !IsRuleContent(doc.ContainsKey, k => GetStr(doc, k), GetStr(doc, "kind"), null, filePath);
    }
    private static readonly string[] OtherWords = ["hunting", "functionAlias", "functionName", "functionQuery", "parserName", "parserQuery", "logsource", "triggersOn", "triggersWhen", "drover/"];
    private static readonly string[] PipelineKeys = ["stages", "jobs", "steps", "pool", "on", "pr", "trigger"];
    private static readonly string[] RuleKeys = ["query", "kind", "severity", "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold", "productFilter", "alertRuleTemplateName", "entityMappings", "incidentConfiguration", "suppressionDuration", "suppressionEnabled", "eventGroupingSettings", "eventGroupingAggregationKind", "displayName", "name"];
    [System.Text.RegularExpressions.GeneratedRegex(@"(?mi)^query\s*:")] private static partial System.Text.RegularExpressions.Regex QueryLine();

    /// <summary>
    /// Tells a rule from a hunting query or a parser, which have a name and a query too and would raise alerts as a rule. A rule's kind or a
    /// schedule decides first: leaving out a real rule could delete it. Many published hunting queries only say what they are by their
    /// folder. The PowerShell module has the same function.
    /// </summary>
    private static bool IsRuleContent(Func<string, bool> has, Func<string, string?> text, string? kind, string? type, string? filePath)
    {
        if (has("functionAlias") || type?.Contains("savedSearches", StringComparison.OrdinalIgnoreCase) == true) return false;
        if (kind is not null && RuleKinds.Contains(kind.Trim())) return true;
        if (new[] { "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold" }.Any(has)) return true;
        if (kind?.Trim().StartsWith("hunting", StringComparison.OrdinalIgnoreCase) == true || "Hunting Queries".Equals(text("category")?.Trim(), StringComparison.OrdinalIgnoreCase)) return false;
        return !(has("query") && InHuntingFolder(filePath));
    }
    private static readonly HashSet<string> RuleKinds = new(StringComparer.OrdinalIgnoreCase) { "Scheduled", "NRT", "NearRealTime", "Fusion", "ThreatIntelligence", "MicrosoftSecurityIncidentCreation", "MLBehaviorAnalytics" };

    /// <summary>The nearest folder that says what it holds counts, so rules in a repository for hunting stay rules.</summary>
    private static bool InHuntingFolder(string? filePath)
    {
        if (string.IsNullOrEmpty(filePath)) return false;
        foreach (var folder in (Path.GetDirectoryName(Path.GetFullPath(filePath)) ?? "").Split(['/', '\\']).Reverse())
        {
            if (HuntingFolder().IsMatch(folder)) return true;
            if (RuleFolder().IsMatch(folder)) return false;
        }
        return false;
    }

    /// <summary>
    /// The IDs of the rules a file seems to hold that cannot be read as YAML or JSON. It rather gives too many: they are only used to leave
    /// out the switched-off copies in a solution package.
    /// </summary>
    internal static HashSet<string> ReadRuleIds(string filePath)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in ReadNames(filePath))
        {
            ids.Add(new AnalyticRuleDefinition { Id = value }.ResolveRuleId());
            if (!key.Equals("id", StringComparison.OrdinalIgnoreCase)) ids.Add(new AnalyticRuleDefinition { DisplayName = value }.ResolveRuleId());
        }
        return ids;
    }

    /// <summary>What stands after id, name and displayName in a file, whatever its format.</summary>
    internal static List<(string Key, string Value)> ReadNames(string filePath)
    {
        try { return [.. NameLine().Matches(File.ReadAllText(filePath)).Select(m => (m.Groups["key"].Value,
            (m.Groups["double"].Success ? m.Groups["double"].Value.Replace("\\\"", "\"").Replace("\\\\", "\\") : m.Groups["single"].Success ? m.Groups["single"].Value.Replace("''", "'") : m.Groups["plain"].Value).Trim())).Where(n => n.Item2.Length > 0)]; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"(?mi)(?:^[ \t\-/]*|[{,]\s*)[""']?(?<key>id|name|displayName)[""']?\s*:[ \t]*(?:""(?<double>(?:[^""\\\r\n]|\\.)*)""|'(?<single>(?:[^'\r\n]|'')*)'|(?<plain>[^""'\s\r\n][^\r\n]*?)(?=[ \t]+\#|[ \t]*\r?$))")] private static partial System.Text.RegularExpressions.Regex NameLine();
    [System.Text.RegularExpressions.GeneratedRegex(@"^(analytic[ _-]?)?(rules?|detections?)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)] private static partial System.Text.RegularExpressions.Regex RuleFolder();
    [System.Text.RegularExpressions.GeneratedRegex(@"^hunting[ _-]?quer(y|ies)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase)] private static partial System.Text.RegularExpressions.Regex HuntingFolder();

    /// <summary>
    /// Loads analytic rules but drops Scheduled/NRT rules that carry no KQL query (e.g. Azure-Sentinel "retired" stubs that only
    /// keep id/name/description/version). Each dropped rule is reported through <paramref name="onSkip"/> instead of failing the import.
    /// </summary>
    public static List<AnalyticRuleDefinition> LoadDeployableAnalyticRules(string filePath, Action<string> onSkip) => LoadDeployableAnalyticRules(filePath, onSkip, null, null, null);

    /// <param name="onNothing">Called instead of <paramref name="onSkip"/> when the file does not hold any rules at all.</param>
    /// <param name="onUnused">Called with the ID of each rule whose own file is here but cannot be used, so its copy in a solution package is not used either.</param>
    /// <param name="onLost">Called when JSON content without a query is left out. That is more likely a mistake than a retired item, so what is deployed must stay.</param>
    public static List<AnalyticRuleDefinition> LoadDeployableAnalyticRules(string filePath, Action<string> onSkip, Action<string>? onNothing, Action<string>? onUnused, Action? onLost = null)
    {
        var json = Path.GetExtension(filePath).Equals(".json", StringComparison.OrdinalIgnoreCase);
        var unclear = 0;
        var rules = !json ? LoadAnalyticRules(filePath) : ParseAnalyticRuleJson(File.ReadAllText(filePath), filePath, r =>
        {
            unclear++; onUnused?.Invoke(r.ResolveRuleId());
            onUnused?.Invoke(new AnalyticRuleDefinition { DisplayName = r.DisplayName }.ResolveRuleId()); // As below
        });
        if (unclear > 0) { if (onLost is null) onSkip($"Left out {unclear} entry(s) in '{filePath}': they have no query, so they may be data."); else onLost(); }
        else if (rules.Count == 0)
        {
            if (onNothing is null) onSkip($"No analytic rules were found in '{filePath}'."); else onNothing(filePath);
        }
        rules.RemoveAll(r =>
        {
            if (!string.IsNullOrWhiteSpace(r.Query) || !(r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))) return false;
            // More likely a misspelt 'query', which validation reports. Retired rules are published as YAML, so JSON without a query is a mistake too, and
            // skipping the rule would have --prune delete the live one.
            if (json && !r.FromPackage) return false;
            if (Validation.ContentKeys.Check("AnalyticRule", filePath).Count > 0) return false;
            onSkip($"Skipped analytic rule '{r.DisplayName}' ({filePath}): no KQL query - retired or placeholder rule.");
            if (r.FromPackage) { if (json) onLost?.Invoke(); return true; }
            onUnused?.Invoke(r.ResolveRuleId());
            onUnused?.Invoke(new AnalyticRuleDefinition { DisplayName = r.DisplayName }.ResolveRuleId()); // The copy's own ID can be a formula, and then comes from its name
            return true;
        });
        return rules;
    }

    /// <summary>Hunting-query counterpart of <see cref="LoadDeployableAnalyticRules"/>: drops queries with no KQL body and reports them.</summary>
    public static List<HuntingQueryDefinition> LoadDeployableHuntingQueries(string filePath, Action<string> onSkip) => LoadDeployableHuntingQueries(filePath, onSkip, null, null, null);

    /// <param name="onUnused">Called with the name of each hunting query whose own file is here but cannot be used. In a package it has another ID.</param>
    public static List<HuntingQueryDefinition> LoadDeployableHuntingQueries(string filePath, Action<string> onSkip, Action<string>? onNothing, Action<string>? onUnused, Action? onLost = null, Action? onFunction = null)
    {
        var hunts = LoadHuntingQueries(filePath);
        if (hunts.Count == 0) { if (onNothing is null) onSkip($"No hunting queries were found in '{filePath}'."); else onNothing(filePath); }
        hunts.RemoveAll(h =>
        {
            if (h.IsOther)
            {
                onSkip($"Left out '{h.DisplayName}' ({filePath}): it is a function or another saved search, which a hunting query would replace.");
                onLost?.Invoke(); onFunction?.Invoke(); return true;
            }
            if (!string.IsNullOrWhiteSpace(h.Query) || Validation.ContentKeys.Check("HuntingQuery", filePath).Count > 0) return false;
            onSkip($"Skipped hunting query '{h.DisplayName}' ({filePath}): no KQL query - retired or placeholder query.");
            if (!h.FromPackage) onUnused?.Invoke(h.DisplayName);
            if (Path.GetExtension(filePath).Equals(".json", StringComparison.OrdinalIgnoreCase)) onLost?.Invoke();
            return true;
        });
        return hunts;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static AnalyticRuleDefinition ParseAnalyticRuleYaml(string yaml, string? sourcePath = null)
    {
        if (TryParseAnalyticRuleDirect(yaml, sourcePath, out var direct)) return direct;
        Dictionary<string, object?> dict;
        try { dict = DroverInternal.ParseYamlMap(yaml); }
        catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or InvalidDataException)
        {
            throw new InvalidDataException($"Invalid analytic rule YAML{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: {ex.Message}", ex);
        }
        if (dict.Count == 0) throw new InvalidDataException($"Empty analytic rule YAML{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}.");

        var relTechs = GetStrList(dict, "relevantTechniques");
        var techs = GetStrList(dict, "techniques");
        List<string> mergedTechs = relTechs.Count == 0 ? techs : techs.Count == 0 ? relTechs : relTechs.Concat(techs).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var rule = new AnalyticRuleDefinition
        {
            Id = GetStr(dict, "id") ?? "",
            DisplayName = GetStr(dict, "displayName") ?? GetStr(dict, "name") ?? "", // The file's name would replace the title of the live rule
            Description = GetStr(dict, "description") ?? "",
            Kind = NormalizeKind(GetStr(dict, "kind")),
            Severity = SentinelPayloadBuilder.NormalizeSeverity(GetStr(dict, "severity")),
            Enabled = GetBool(dict, "enabled", true),
            Query = GetStr(dict, "query") ?? "",
            QueryFrequency = NormalizeDuration(GetStr(dict, "queryFrequency"), "PT1H"),
            QueryPeriod = NormalizeDuration(GetStr(dict, "queryPeriod"), "PT1H"),
            TriggerOperator = NormalizeTriggerOp(GetStr(dict, "triggerOperator")),
            TriggerThreshold = GetInt(dict, "triggerThreshold", 0),
            SuppressionDuration = NormalizeDuration(GetStr(dict, "suppressionDuration"), "PT5H"),
            SuppressionEnabled = GetBool(dict, "suppressionEnabled", false),
            AlertRuleTemplateName = GetStr(dict, "alertRuleTemplateName"),
            TemplateVersion = GetStr(dict, "version") ?? GetStr(dict, "templateVersion"),
            ProductFilter = GetStr(dict, "productFilter"),
            EventGroupingAggregationKind = GetStr(dict, "eventGroupingAggregationKind") ?? "SingleAlert",
            SourceFormat = "NativeYaml", SourcePath = sourcePath
        };
        if (GetStrList(dict, "tactics") is { Count: > 0 } tacs) rule.Tactics = tacs;
        if (mergedTechs.Count > 0) rule.Techniques = mergedTechs;
        if (GetStrList(dict, "subTechniques") is { Count: > 0 } subs) rule.SubTechniques = subs;
        if (GetStrList(dict, "severitiesFilter") is { Count: > 0 } sf) rule.SeveritiesFilter = sf;
        if (GetStrList(dict, "displayNamesFilter") is { Count: > 0 } df) rule.DisplayNamesFilter = df;
        if (GetStrList(dict, "displayNamesExcludeFilter") is { Count: > 0 } dxf) rule.DisplayNamesExcludeFilter = dxf;

        if (dict.GetValueOrDefault("entityMappings") is Dictionary<string, object?> or string { Length: > 0 }) throw new InvalidDataException("Field 'entityMappings' must be a list of entity mappings.");
        if (dict.GetValueOrDefault("customDetails") is List<object?> { Count: > 0 } or string { Length: > 0 }) throw new InvalidDataException("Field 'customDetails' must be a set of 'name: column' lines.");
        if (dict.TryGetValue("entityMappings", out var emRaw) && emRaw is List<object?> emList)
            foreach (var item in emList.OfType<Dictionary<string, object?>>())
            {
                var em = new EntityMappingDefinition { EntityType = GetStr(item, "entityType") ?? "" };
                if (item.TryGetValue("fieldMappings", out var fmRaw) && fmRaw is List<object?> fmList)
                    foreach (var fm in fmList.OfType<Dictionary<string, object?>>())
                        em.FieldMappings.Add(new() { Identifier = GetStr(fm, "identifier") ?? "", ColumnName = GetStr(fm, "columnName") ?? "" });
                rule.EntityMappings.Add(em);
            }
        if (dict.TryGetValue("customDetails", out var cdRaw) && cdRaw is Dictionary<string, object?> cdDict)
            foreach (var (k, v) in cdDict) if (v is not null) rule.CustomDetails[k] = v.ToString()!;
        // Text that starts with {{ and has no quotes is read as a map
        static string? Text(Dictionary<string, object?> d, string k) => d.GetValueOrDefault(k) is Dictionary<string, object?> or List<object?> ? null : GetStr(d, k);
        if (dict.TryGetValue("eventGroupingSettings", out var egRaw) && egRaw is Dictionary<string, object?> egDict)
            rule.EventGroupingAggregationKind = GetStr(egDict, "aggregationKind") ?? rule.EventGroupingAggregationKind;
        if (dict.TryGetValue("alertDetailsOverride", out var adoRaw) && adoRaw is Dictionary<string, object?> ado)
            rule.AlertDetailsOverride = new() { AlertDisplayNameFormat = Text(ado, "alertDisplayNameFormat"), AlertDescriptionFormat = Text(ado, "alertDescriptionFormat"), AlertTacticsColumnName = Text(ado, "alertTacticsColumnName"), AlertSeverityColumnName = Text(ado, "alertSeverityColumnName"),
                AlertDynamicProperties = ado.TryGetValue("alertDynamicProperties", out var dynRaw) && dynRaw is List<object?> dyn
                    ? [.. dyn.OfType<Dictionary<string, object?>>().Select(x => new AlertDynamicPropertyDefinition { AlertProperty = GetStr(x, "alertProperty") ?? "", Value = GetStr(x, "value") ?? "" })] : null };
        if (dict.TryGetValue("incidentConfiguration", out var incRaw) && incRaw is Dictionary<string, object?> inc)
        {
            rule.IncidentConfiguration.CreateIncident = GetBool(inc, "createIncident", true);
            if (inc.TryGetValue("groupingConfiguration", out var grpRaw) && grpRaw is Dictionary<string, object?> grp)
            {
                var g = rule.IncidentConfiguration.GroupingConfiguration;
                g.Enabled = GetBool(grp, "enabled", false); g.ReopenClosedIncident = GetBool(grp, "reopenClosedIncident", false);
                g.LookbackDuration = NormalizeDuration(GetStr(grp, "lookbackDuration"), "PT5H"); g.MatchingMethod = GetStr(grp, "matchingMethod") ?? "AllEntities";
                g.GroupByEntities = GetStrList(grp, "groupByEntities"); g.GroupByAlertDetails = GetStrList(grp, "groupByAlertDetails"); g.GroupByCustomDetails = GetStrList(grp, "groupByCustomDetails");
            }
        }
        rule.IgnoredSettings = Validation.ContentKeys.IgnoredInParts(dict);
        return rule;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static bool TryParseAnalyticRuleDirect(string yaml, string? sourcePath, out AnalyticRuleDefinition rule)
    {
        rule = null!;
        var span = yaml.AsSpan();
        AnalyticRuleDefinition? r = null;
        var hasDisplayName = false;
        var i = 0;
        while (i < span.Length)
        {
            var lineStart = i;
            var nlRel = span[i..].IndexOf('\n');
            var lineEnd = nlRel < 0 ? span.Length : i + nlRel;
            i = nlRel < 0 ? span.Length : lineEnd + 1;
            if (lineEnd > lineStart && span[lineEnd - 1] == '\r') lineEnd--;
            var line = span[lineStart..lineEnd];
            if (line.IsEmpty || line[0] == '#') continue;
            if (line[0] is ' ' or '\t' or '-' or '?' or '&' or '*' or '!' or '{' or '[') return false;
            if (line.Length >= 3 && (line.StartsWith("---") || line.StartsWith("..."))) return false;
            var colon = line.IndexOf(':');
            if (colon <= 0 || (colon + 1 < line.Length && line[colon + 1] != ' ')) return false;
            var key = line[..colon].Trim();
            if (key.Contains('\'') || key.Contains('"')) return false;
            var rest = line[(colon + 1)..].Trim();
            if (rest.Contains('#') || rest.StartsWith("[") || rest.StartsWith("{") || rest.StartsWith("&") || rest.StartsWith("*") || rest.StartsWith("!")) return false;
            r ??= new AnalyticRuleDefinition { SourceFormat = "NativeYaml", SourcePath = sourcePath };

            if (rest.IsEmpty)
            {
                // Expect simple scalar list (`  - value`) for known list keys; otherwise fall back
                List<string>? targetList =
                    key.Equals("tactics", StringComparison.OrdinalIgnoreCase) ? r.Tactics :
                    key.Equals("relevantTechniques", StringComparison.OrdinalIgnoreCase) || key.Equals("techniques", StringComparison.OrdinalIgnoreCase) ? r.Techniques :
                    key.Equals("subTechniques", StringComparison.OrdinalIgnoreCase) ? r.SubTechniques :
                    key.Equals("severitiesFilter", StringComparison.OrdinalIgnoreCase) ? r.SeveritiesFilter :
                    key.Equals("displayNamesFilter", StringComparison.OrdinalIgnoreCase) ? r.DisplayNamesFilter :
                    key.Equals("displayNamesExcludeFilter", StringComparison.OrdinalIgnoreCase) ? r.DisplayNamesExcludeFilter : null;
                if (targetList is null) return false;
                while (i < span.Length)
                {
                    var save = i;
                    var n2 = span[i..].IndexOf('\n');
                    var e2 = n2 < 0 ? span.Length : i + n2;
                    var raw2 = span[i..(e2 > i && span[e2 - 1] == '\r' ? e2 - 1 : e2)];
                    var trimmed2 = raw2.TrimStart(' ');
                    if (trimmed2.IsEmpty || trimmed2[0] == '#') { i = n2 < 0 ? span.Length : e2 + 1; continue; }
                    if (raw2.Length == trimmed2.Length || !trimmed2.StartsWith("- ")) { i = save; break; }
                    var itemSpan = trimmed2[2..].Trim();
                    if (itemSpan.IsEmpty || itemSpan[0] is '\'' or '"' or '[' or '{' || itemSpan.Contains('#')) return false;
                    var sItem = itemSpan.ToString();
                    if (!targetList.Contains(sItem, StringComparer.OrdinalIgnoreCase)) targetList.Add(sItem);
                    i = n2 < 0 ? span.Length : e2 + 1;
                }
                continue;
            }
            if (rest[0] is '|' or '>')
            {
                if (rest.Length > 2 || (rest.Length == 2 && rest[1] is not ('-' or '+'))) return false;
                var folded = rest[0] == '>';
                var stripTrail = rest.Length == 2 && rest[1] == '-';
                var keepTrail = rest.Length == 2 && rest[1] == '+';
                var blockIndent = -1;
                var sb = new System.Text.StringBuilder(128);
                var anyLine = false;
                var pendingBlanks = 0;
                while (i < span.Length)
                {
                    var save = i;
                    var n2 = span[i..].IndexOf('\n');
                    var e2 = n2 < 0 ? span.Length : i + n2;
                    var raw2 = span[i..(e2 > i && span[e2 - 1] == '\r' ? e2 - 1 : e2)];
                    if (raw2.Trim().IsEmpty) { if (anyLine) pendingBlanks++; i = n2 < 0 ? span.Length : e2 + 1; continue; }
                    var ind = 0; while (ind < raw2.Length && raw2[ind] == ' ') ind++;
                    if (ind == 0) { i = save; break; }
                    if (blockIndent < 0) blockIndent = ind;
                    if (ind < blockIndent) { i = save; break; }
                    if (anyLine)
                    {
                        if (pendingBlanks > 0) { sb.Append('\n', folded ? pendingBlanks : pendingBlanks + 1); pendingBlanks = 0; }
                        else sb.Append(folded ? ' ' : '\n');
                    }
                    sb.Append(raw2[blockIndent..]);
                    anyLine = true;
                    i = n2 < 0 ? span.Length : e2 + 1;
                }
                if (anyLine)
                {
                    if (keepTrail) sb.Append('\n', 1 + pendingBlanks);
                    else if (!stripTrail) sb.Append('\n');
                }
                var blockVal = sb.ToString();
                if (key.Equals("query", StringComparison.OrdinalIgnoreCase)) r.Query = blockVal;
                else if (key.Equals("description", StringComparison.OrdinalIgnoreCase)) r.Description = blockVal;
                else return false;
                continue;
            }
            if (rest[0] is '\'' or '"')
            {
                if (rest.Length < 2 || rest[^1] != rest[0] || rest[1..^1].Contains(rest[0]) || (rest[0] == '"' && rest[1..^1].Contains('\\'))) return false;
                rest = rest[1..^1];
            }
            if (key.Equals("id", StringComparison.OrdinalIgnoreCase)) r.Id = rest.ToString();
            else if (key.Equals("displayName", StringComparison.OrdinalIgnoreCase)) { r.DisplayName = rest.ToString(); hasDisplayName = true; }
            else if (key.Equals("name", StringComparison.OrdinalIgnoreCase)) { if (!hasDisplayName) r.DisplayName = rest.ToString(); }
            else if (key.Equals("description", StringComparison.OrdinalIgnoreCase)) r.Description = rest.ToString();
            else if (key.Equals("kind", StringComparison.OrdinalIgnoreCase)) r.Kind = NormalizeKind(rest.ToString());
            else if (key.Equals("severity", StringComparison.OrdinalIgnoreCase)) r.Severity = SentinelPayloadBuilder.NormalizeSeverity(rest.ToString());
            else if (key.Equals("enabled", StringComparison.OrdinalIgnoreCase)) r.Enabled = DroverInternal.ReadFlag(rest.ToString(), "enabled", true);
            else if (key.Equals("query", StringComparison.OrdinalIgnoreCase)) r.Query = rest.ToString();
            else if (key.Equals("queryFrequency", StringComparison.OrdinalIgnoreCase)) r.QueryFrequency = NormalizeDuration(rest.ToString(), "PT1H");
            else if (key.Equals("queryPeriod", StringComparison.OrdinalIgnoreCase)) r.QueryPeriod = NormalizeDuration(rest.ToString(), "PT1H");
            else if (key.Equals("triggerOperator", StringComparison.OrdinalIgnoreCase)) r.TriggerOperator = NormalizeTriggerOp(rest.ToString());
            else if (key.Equals("triggerThreshold", StringComparison.OrdinalIgnoreCase)) r.TriggerThreshold = DroverInternal.ReadInteger(rest.ToString(), "triggerThreshold", 0);
            else if (key.Equals("suppressionDuration", StringComparison.OrdinalIgnoreCase)) r.SuppressionDuration = NormalizeDuration(rest.ToString(), "PT5H");
            else if (key.Equals("suppressionEnabled", StringComparison.OrdinalIgnoreCase)) r.SuppressionEnabled = DroverInternal.ReadFlag(rest.ToString(), "suppressionEnabled", false);
            else if (key.Equals("alertRuleTemplateName", StringComparison.OrdinalIgnoreCase)) r.AlertRuleTemplateName = rest.ToString();
            else if (key.Equals("version", StringComparison.OrdinalIgnoreCase) || key.Equals("templateVersion", StringComparison.OrdinalIgnoreCase)) r.TemplateVersion = rest.ToString();
            else if (key.Equals("productFilter", StringComparison.OrdinalIgnoreCase)) r.ProductFilter = rest.ToString();
            else if (key.Equals("eventGroupingAggregationKind", StringComparison.OrdinalIgnoreCase)) r.EventGroupingAggregationKind = rest.ToString();
            else if (key.Equals("entityMappings", StringComparison.OrdinalIgnoreCase) || key.Equals("customDetails", StringComparison.OrdinalIgnoreCase) || key.Equals("eventGroupingSettings", StringComparison.OrdinalIgnoreCase) || key.Equals("alertDetailsOverride", StringComparison.OrdinalIgnoreCase) || key.Equals("incidentConfiguration", StringComparison.OrdinalIgnoreCase) || Validation.ContentKeys.BelongsInPart(key.ToString())) return false;
        }
        if (r is null) return false;
        rule = r;
        return true;
    }

    /// <summary>Reads JSON whose names can be in any case, as ARM does. The last of two names that differ only in case counts, as in the PowerShell module.</summary>
    private static JsonNode? ParseAnyCase(string json)
    {
        using var doc = JsonDocument.Parse(json);
        return Copy(doc.RootElement);
        // Newer templates, such as those Bicep makes, give each resource a name instead of listing them
        static bool Named(JsonProperty p) => p.Name.Equals("resources", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Object
            && p.Value.EnumerateObject().Any() && p.Value.EnumerateObject().All(r => r.Value.ValueKind == JsonValueKind.Object && r.Value.TryGetProperty("type", out _));
        static JsonNode? Copy(JsonElement e) => e.ValueKind switch
        {
            JsonValueKind.Object => new JsonObject(e.EnumerateObject().GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Select(g => KeyValuePair.Create(g.Key, g.Key.Equals("serializedData", StringComparison.OrdinalIgnoreCase) ? JsonNode.Parse(g.Last().Value.GetRawText())
                : Named(g.Last()) ? new JsonArray([.. g.Last().Value.EnumerateObject().Select(r => Copy(r.Value))]) : Copy(g.Last().Value))), new JsonNodeOptions { PropertyNameCaseInsensitive = true }),
            JsonValueKind.Array => new JsonArray([.. e.EnumerateArray().Select(Copy)]),
            JsonValueKind.Null => null,
            _ => JsonValue.Create(e.Clone())
        };
    }

    private enum JsonEntry { Rule, Unclear, Other }

    /// <summary>
    /// What an object in a JSON file is that says so only by its settings. A rule whose query is missing or misspelt is still a rule, so
    /// validation stops it. Data can have an ID and a severity too, such as exported incidents: that is unclear, so it is left out, and what
    /// is deployed stays. The PowerShell module has the same function, and tests/shared/json-entries.json holds both to the same answers.
    /// </summary>
    private static JsonEntry WhatIs(JsonObject o, string? filePath)
    {
        var props = o["properties"] as JsonObject ?? o;
        string? S(JsonNode? n) => GetJsonStr(n, null, null);
        var kind = S(o["kind"]) ?? S(props["kind"]); var type = S(o["type"]);
        var hasQuery = props.ContainsKey("query") || HasMisspeltQuery(props.Select(p => p.Key));
        if (!IsRuleContent(k => k == "query" ? hasQuery : props.ContainsKey(k), k => S(props[k]), kind, type, filePath)) return JsonEntry.Other;
        if (type?.TrimEnd().EndsWith("/actions", StringComparison.OrdinalIgnoreCase) == true) return JsonEntry.Other; // The playbook a rule starts
        if (kind is not null && RuleKinds.Contains(kind.Trim()) || type?.Contains("alertRule", StringComparison.OrdinalIgnoreCase) == true || RuleOnlySettings.Any(props.ContainsKey)) return JsonEntry.Rule;
        if (hasQuery) return JsonEntry.Rule;
        if (InHuntingFolder(filePath)) return JsonEntry.Other; // A hunting query that lost its query
        var severity = props.ContainsKey("severity"); var named = props.ContainsKey("displayName");
        if (severity && named) return JsonEntry.Rule;
        return (severity || RuleSigns.Any(props.ContainsKey) || HasAttackNames(props)) && new[] { o, props }.Any(x => x.ContainsKey("id") || x.ContainsKey("name") || x.ContainsKey("displayName")) ? JsonEntry.Unclear : JsonEntry.Other;
    }
    /// <summary>Settings rules have, and other content too.</summary>
    private static readonly string[] RuleSigns = ["entityMappings", "customDetails"];
    private static readonly string[] RuleOnlySettings = ["queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold", "suppressionDuration", "suppressionEnabled", "eventGroupingSettings", "eventGroupingAggregationKind", "incidentConfiguration", "alertDetailsOverride", "productFilter", "alertRuleTemplateName"];
    private static bool HuntingCategory(JsonObject props) => (GetJsonStr(props["category"], null, null) ?? "").Equals("Hunting Queries", StringComparison.OrdinalIgnoreCase);

    public static List<AnalyticRuleDefinition> ParseAnalyticRuleJson(string json, string? sourcePath = null) => ParseAnalyticRuleJson(json, sourcePath, null);

    /// <param name="onUnclear">Called with each entry that could be a rule or something else, which is not in the result.</param>
    private static List<AnalyticRuleDefinition> ParseAnalyticRuleJson(string json, string? sourcePath, Action<AnalyticRuleDefinition>? onUnclear)
    {
        var results = new List<AnalyticRuleDefinition>();
        JsonNode? node;
        try { node = ParseAnyCase(json); }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid analytic rule JSON{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: {ex.Message}", ex);
        }
        void Take(JsonObject o)
        {
            var what = WhatIs(o, sourcePath);
            if (what == JsonEntry.Rule) results.Add(ParseAnalyticRuleJsonObject(o, sourcePath));
            else if (what == JsonEntry.Unclear)
            {
                // Only what it is called: the rest may be data that a rule cannot have
                var props = o["properties"] as JsonObject ?? o; string? S(JsonNode? n) => GetJsonStr(n, null, null);
                onUnclear?.Invoke(new() { Id = S(props["id"]) ?? ExtractArmResourceLeafName(S(o["name"]) ?? S(o["id"])) ?? "", DisplayName = S(props["displayName"]) ?? S(o["displayName"]) ?? S(props["name"]) ?? "" });
            }
        }
        if (node is JsonArray arr) foreach (var item in arr.OfType<JsonObject>()) Take(item);
        else if (node is JsonObject obj)
        {
            if (obj["resources"] is JsonArray)
            {
                foreach (var (res, type, p, v, nested) in ArmResources(obj))
                {
                    if (!type.Contains("alertRule", StringComparison.OrdinalIgnoreCase) || type.EndsWith("/actions", StringComparison.OrdinalIgnoreCase)) continue;
                    var rule = ParseAnalyticRuleJsonObject(res, sourcePath, true, p, v); rule.FromPackage = nested; results.Add(rule);
                }
            }
            else Take(obj);
        }
        return results;
    }

    /// <summary>The resources of a template, with the parameters and variables they can use. Solution packages keep their content one template deeper.</summary>
    private static IEnumerable<(JsonObject Resource, string Type, Dictionary<string, JsonNode?> Params, Dictionary<string, JsonNode?> Vars, bool Nested)> ArmResources(JsonObject template)
    {
        var (p, v) = ExtractArmTemplateContext(template);
        return ArmResources(template["resources"] as JsonArray ?? [], p, v, 0);
    }

    private static IEnumerable<(JsonObject Resource, string Type, Dictionary<string, JsonNode?> Params, Dictionary<string, JsonNode?> Vars, bool Nested)> ArmResources(JsonArray resources, Dictionary<string, JsonNode?> armParams, Dictionary<string, JsonNode?> armVars, int depth)
    {
        if (depth >= 16) yield break;
        foreach (var res in resources.OfType<JsonObject>())
        {
            var type = GetJsonStr(res["type"], armParams, armVars) ?? "";
            yield return (res, type, armParams, armVars, depth > 0);
            if (!type.Contains("contentTemplates", StringComparison.OrdinalIgnoreCase) || res["properties"] is not JsonObject ctProps || ctProps["mainTemplate"] is not JsonObject mt || mt["resources"] is not JsonArray inner) continue;
            var (ip, iv) = ExtractArmTemplateContext(mt);
            var mp = new Dictionary<string, JsonNode?>(armParams, StringComparer.OrdinalIgnoreCase); foreach (var (k, v) in ip) mp[k] = v;
            var mv = new Dictionary<string, JsonNode?>(armVars, StringComparer.OrdinalIgnoreCase); foreach (var (k, v) in iv) mv[k] = v;
            foreach (var found in ArmResources(inner, mp, mv, depth + 1)) yield return found;
        }
    }

    public static AnalyticRuleDefinition ParseAnalyticRuleJsonObject(JsonObject obj, string? sourcePath = null) =>
        ParseAnalyticRuleJsonObject(obj, sourcePath, defaultEnabled: true, null, null);

    internal static AnalyticRuleDefinition ParseAnalyticRuleJsonObject(JsonObject obj, string? sourcePath, bool defaultEnabled, Dictionary<string, JsonNode?>? armParams, Dictionary<string, JsonNode?>? armVars)
    {
        var props = obj["properties"] as JsonObject ?? obj;
        string? S(JsonNode? n) => GetJsonStr(n, armParams, armVars);
        bool B(JsonNode? n, bool def) => GetJsonBool(n, def, armParams, armVars);
        int I(JsonNode? n, int def) => GetJsonInt(n, def, armParams, armVars);
        List<string> Arr(JsonNode? n) => n is JsonArray a ? a.Select(S).OfType<string>().Where(x => !string.IsNullOrWhiteSpace(x)).ToList() : [];

        var relTechs = Arr(props["relevantTechniques"]);
        var techs = Arr(props["techniques"]);
        List<string> mergedTechs = relTechs.Count == 0 ? techs : techs.Count == 0 ? relTechs : relTechs.Concat(techs).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var rule = new AnalyticRuleDefinition
        {
            Id = S(props["id"]) ?? ExtractArmResourceLeafName(S(obj["name"])) ?? "", IdFormula = IdFormula(S(obj["name"])),
            Etag = S(obj["etag"]), Kind = NormalizeKind(S(obj["kind"]) ?? S(props["kind"])),
            DisplayName = S(props["displayName"]) ?? S(props["name"]) ?? "",
            Description = S(props["description"]) ?? "", Severity = SentinelPayloadBuilder.NormalizeSeverity(S(props["severity"])),
            Enabled = B(props["enabled"], defaultEnabled), Query = S(props["query"]) ?? "",
            QueryFrequency = NormalizeDuration(S(props["queryFrequency"]), "PT1H"), QueryPeriod = NormalizeDuration(S(props["queryPeriod"]), "PT1H"),
            TriggerOperator = NormalizeTriggerOp(S(props["triggerOperator"])), TriggerThreshold = I(props["triggerThreshold"], 0),
            SuppressionDuration = NormalizeDuration(S(props["suppressionDuration"]), "PT5H"), SuppressionEnabled = B(props["suppressionEnabled"], false),
            AlertRuleTemplateName = S(props["alertRuleTemplateName"]), TemplateVersion = S(props["templateVersion"]) ?? S(props["version"]),
            ProductFilter = S(props["productFilter"]), Tactics = Arr(props["tactics"]), Techniques = mergedTechs, SubTechniques = Arr(props["subTechniques"]),
            SeveritiesFilter = Arr(props["severitiesFilter"]), DisplayNamesFilter = Arr(props["displayNamesFilter"]), DisplayNamesExcludeFilter = Arr(props["displayNamesExcludeFilter"]),
            SourceFormat = "Json", SourcePath = sourcePath
        };
        if (props["entityMappings"] is JsonArray emArr)
            foreach (var emNode in emArr.OfType<JsonObject>())
            {
                var em = new EntityMappingDefinition { EntityType = S(emNode["entityType"]) ?? "" };
                if (emNode["fieldMappings"] is JsonArray fmArr)
                    foreach (var fm in fmArr.OfType<JsonObject>()) em.FieldMappings.Add(new() { Identifier = S(fm["identifier"]) ?? "", ColumnName = S(fm["columnName"]) ?? "" });
                rule.EntityMappings.Add(em);
            }
        if (props["customDetails"] is JsonObject cd) foreach (var (k, v) in cd) if (S(v) is { } sv) rule.CustomDetails[k] = sv;
        rule.EventGroupingAggregationKind = S((props["eventGroupingSettings"] as JsonObject)?["aggregationKind"]) ?? S(props["eventGroupingAggregationKind"]) ?? "SingleAlert";
        if (props["alertDetailsOverride"] is JsonObject ado)
            rule.AlertDetailsOverride = new() { AlertDisplayNameFormat = S(ado["alertDisplayNameFormat"]), AlertDescriptionFormat = S(ado["alertDescriptionFormat"]), AlertTacticsColumnName = S(ado["alertTacticsColumnName"]), AlertSeverityColumnName = S(ado["alertSeverityColumnName"]),
                AlertDynamicProperties = ado["alertDynamicProperties"] is JsonArray dyn
                    ? [.. dyn.OfType<JsonObject>().Select(x => new AlertDynamicPropertyDefinition { AlertProperty = S(x["alertProperty"]) ?? "", Value = S(x["value"]) ?? "" })] : null };
        if (props["incidentConfiguration"] is JsonObject inc)
        {
            rule.IncidentConfiguration.CreateIncident = B(inc["createIncident"], true);
            if (inc["groupingConfiguration"] is JsonObject grp)
            {
                var g = rule.IncidentConfiguration.GroupingConfiguration;
                g.Enabled = B(grp["enabled"], false); g.ReopenClosedIncident = B(grp["reopenClosedIncident"], false);
                g.LookbackDuration = NormalizeDuration(S(grp["lookbackDuration"]), "PT5H"); g.MatchingMethod = S(grp["matchingMethod"]) ?? "AllEntities";
                g.GroupByEntities = Arr(grp["groupByEntities"]); g.GroupByAlertDetails = Arr(grp["groupByAlertDetails"]); g.GroupByCustomDetails = Arr(grp["groupByCustomDetails"]);
            }
        }
        // A live rule or a template from Content Hub can have settings that are newer than this version of Drover, and those are no mistake
        if (sourcePath is not null && !sourcePath.StartsWith("contenthub:", StringComparison.Ordinal)) rule.IgnoredSettings = Validation.ContentKeys.IgnoredInParts((Dictionary<string, object?>)ToPlain(props)!);
        return rule;
    }

    private static object? ToPlain(JsonNode? node) => node switch
    {
        JsonObject o => o.GroupBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => ToPlain(g.Last().Value), StringComparer.OrdinalIgnoreCase),
        JsonArray a => a.Select(ToPlain).ToList(),
        _ => node?.ToString()
    };

    public static HuntingQueryDefinition LoadHuntingQuery(string filePath) => LoadHuntingQueries(filePath) is [{ } first, ..] ? first : throw new InvalidOperationException($"No hunting query found in '{filePath}'.");

    public static List<HuntingQueryDefinition> LoadHuntingQueries(string filePath)
    {
        var content = File.ReadAllText(filePath);
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (ext == ".kql") return ParseKqlHuntingQueries(content, filePath);
        if (ext == ".json") return ParseHuntingQueryJson(content, filePath);
        Dictionary<string, object?> dict;
        try { dict = DroverInternal.ParseYamlMap(content); }
        catch (Exception ex) when (ex is YamlDotNet.Core.YamlException or InvalidDataException)
        {
            throw new InvalidDataException($"Invalid hunting query YAML '{filePath}': {ex.Message}", ex);
        }
        if (dict.Count == 0) throw new InvalidDataException($"Empty hunting query YAML '{filePath}'.");
        // As in JSON: a function would be replaced by a hunting query
        if (!string.IsNullOrWhiteSpace(GetStr(dict, "id")) && !string.IsNullOrWhiteSpace(GetStr(dict, "functionAlias"))) return [new() { DisplayName = GetStr(dict, "displayName") ?? GetStr(dict, "name") ?? "", IsOther = true, SourcePath = filePath }];
        return [HuntFrom(dict, filePath)];
    }

    /// <summary>A hunting query in Drover's own layout, from YAML or JSON.</summary>
    private static HuntingQueryDefinition HuntFrom(Dictionary<string, object?> dict, string? filePath)
    {
        // Without a query it is left out, and can be a data file, so nothing else in it may stop the bundle
        var noQuery = dict.GetValueOrDefault("query") is { } text ? (text is List<object?> lines ? lines : [text]).All(x => x is null || x is string s && string.IsNullOrWhiteSpace(s)) : true;
        foreach (var k in new[] { "id", "displayName", "name", "description", "query", "category", "author" })
            if (dict.GetValueOrDefault(k) is List<object?> or Dictionary<string, object?>)
            {
                if (!noQuery) throw new InvalidDataException($"Invalid hunting query '{filePath}': '{k}' must be text.");
                dict[k] = null;
            }
        foreach (var k in new[] { "tactics", "techniques", "relevantTechniques" })
            if (!noQuery && (dict.GetValueOrDefault(k) is Dictionary<string, object?> || dict.GetValueOrDefault(k) is List<object?> names && names.Any(x => x is List<object?> or Dictionary<string, object?>)))
                throw new InvalidDataException($"Invalid hunting query '{filePath}': '{k}' must be text.");
        if (!noQuery && dict.GetValueOrDefault("tags") is Dictionary<string, object?> map && map.Values.Any(x => x is List<object?> or Dictionary<string, object?>)) throw new InvalidDataException($"Invalid hunting query '{filePath}': what 'tags' holds must be text.");
        // A blank name is a mistake that validation reports, unless the other key has one
        var name = new[] { GetStr(dict, "displayName"), GetStr(dict, "name") }.FirstOrDefault(n => !string.IsNullOrWhiteSpace(n));
        if (name is null && (dict.ContainsKey("displayName") || dict.ContainsKey("name"))) name = "";
        return new()
        {
            Id = GetStr(dict, "id") ?? "", DisplayName = name ?? Path.GetFileNameWithoutExtension(filePath ?? "HuntingQuery"),
            Description = GetStr(dict, "description") ?? "", Query = GetStr(dict, "query") ?? "", Category = GetStr(dict, "category") ?? "Hunting Queries",
            Tactics = GetStrList(dict, "tactics"), Techniques = GetStrList(dict, "relevantTechniques").Concat(GetStrList(dict, "techniques")).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Author = GetStr(dict, "author"), Tags = GetTagMap(dict), SourcePath = filePath
        };
    }

    /// <summary>Tags written as names and values, as an export does. A plain list, as community files have, is a note.</summary>
    private static Dictionary<string, string> GetTagMap(Dictionary<string, object?> dict)
    {
        var tags = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (dict.FirstOrDefault(kv => kv.Key.Equals("tags", StringComparison.OrdinalIgnoreCase)).Value is System.Collections.IDictionary map)
            foreach (System.Collections.DictionaryEntry e in map) if (e.Key?.ToString() is { Length: > 0 } name) tags[name] = Convert.ToString(e.Value, CultureInfo.InvariantCulture) ?? "";
        return tags;
    }

    public static List<HuntingQueryDefinition> ParseHuntingQueryJson(string json, string? sourcePath = null)
    {
        JsonNode? node;
        try { node = ParseAnyCase(json); }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid hunting query JSON{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: {ex.Message}", ex);
        }
        if (node is JsonObject obj && (obj["resources"] is JsonArray || obj["properties"] is JsonObject))
        {
            var results = new List<HuntingQueryDefinition>();
            // Without resources, the file is one saved search as the API gives it
            var found = obj["resources"] is JsonArray ? ArmResources(obj) : [(obj, GetJsonStr(obj["type"], null, null) ?? "savedSearches", [], [], false)];
            foreach (var (res, type, p, v, nested) in found)
            {
                if (!type.Contains("savedSearches", StringComparison.OrdinalIgnoreCase) || res["properties"] is not JsonObject props) continue;
                var cat = GetJsonStr(props["category"], p, v) ?? "";
                if (!cat.Equals("Hunting Queries", StringComparison.OrdinalIgnoreCase)) continue;
                var hunt = new HuntingQueryDefinition { Id = ExtractArmResourceLeafName(GetJsonStr(res["name"], p, v)) ?? "", IdFormula = IdFormula(GetJsonStr(res["name"], p, v)), DisplayName = GetJsonStr(props["displayName"], p, v) ?? "", Category = cat, Query = GetJsonStr(props["query"], p, v) ?? "", SourcePath = sourcePath };
                if (props["tags"] is JsonArray tags) ApplySavedSearchTags(tags, hunt, p, v);
                hunt.FromPackage = nested; hunt.IsOther = !string.IsNullOrWhiteSpace(GetJsonStr(props["functionAlias"], p, v));
                results.Add(hunt);
            }
            return results;
        }
        // A list can hold rules as well, so only what says it is a hunting query is taken from one
        if (node is JsonArray list) return [.. list.OfType<JsonObject>().Where(o => HuntingCategory(o["properties"] as JsonObject ?? o)).SelectMany(o => ParseHuntingQueryJson(o.ToJsonString(), sourcePath))];
        var own = node as JsonObject;
        if (own is not null && IsOtherSearch(own)) return [new() { DisplayName = GetJsonStr(own["displayName"] ?? own["name"], null, null) ?? "", IsOther = true, SourcePath = sourcePath }];
        if (own is not null && !IsHunt(own, sourcePath)) return [];
        if (own is null) throw new InvalidDataException($"Invalid hunting query JSON{(string.IsNullOrWhiteSpace(sourcePath) ? "" : $" '{sourcePath}'")}: expected an object or a list.");
        var result = HuntFrom((Dictionary<string, object?>)ToPlain(own)!, sourcePath);
        // The Azure CLI lists saved searches without 'properties'
        if (result.Id.Contains("/savedSearches/", StringComparison.OrdinalIgnoreCase)) result.Id = ExtractArmResourceLeafName(result.Id) ?? "";
        if (own["tags"] is JsonArray named) ApplySavedSearchTags(named, result);
        return [result];
    }

    /// <summary>
    /// Whether an object in Drover's own layout is a hunting query, also when its query is missing or misspelt: it is left out then, and
    /// deployed ones stay. Without a query, one with the settings of a rule is no hunting query. The PowerShell module has the same function.
    /// </summary>
    private static bool IsHunt(JsonObject o, string? filePath)
    {
        // Another kind of resource, as the API gives it
        if (GetJsonStr(o["type"], null, null) is { } type && ResourceType().IsMatch(type) && !type.Contains("savedSearches", StringComparison.OrdinalIgnoreCase)
            && !type.Contains("hunting", StringComparison.OrdinalIgnoreCase) && !HuntingCategory(o)) return false;
        if (o.ContainsKey("query")) return true;
        if (GetJsonStr(o["kind"], null, null) is { } kind && RuleKinds.Contains(kind.Trim())) return false;
        return o.ContainsKey("displayName") || HuntingCategory(o) || HasMisspeltQuery(o.Select(p => p.Key))
            || (!RuleOnlySettings.Any(o.ContainsKey) && (o.ContainsKey("id") || o.ContainsKey("name")) && (HasAttackNames(o) || InHuntingFolder(filePath)));
    }

    /// <summary>Whether it names a live function or saved search of another category, which a hunting query would replace.</summary>
    private static bool IsOtherSearch(JsonObject o) => GetJsonStr(o["id"], null, null) is { } id && !string.IsNullOrWhiteSpace(id)
        && (!string.IsNullOrWhiteSpace(GetJsonStr(o["functionAlias"], null, null)) || id.Contains("/savedSearches/", StringComparison.OrdinalIgnoreCase) && !HuntingCategory(o));

    [System.Text.RegularExpressions.GeneratedRegex(@"^\w+(\.\w+)+/")] private static partial System.Text.RegularExpressions.Regex ResourceType();

    /// <summary>Tactics or techniques as rules and hunting queries have them. In other files about ATT&amp;CK, such as Navigator layers, they are objects.</summary>
    private static bool HasAttackNames(JsonObject o) =>
        new[] { "tactics", "techniques", "relevantTechniques" }.Any(k => (o[k] is JsonArray list ? list.Where(x => x is not null).ToList() : o[k] is { } one ? [one] : []) is { Count: > 0 } names
            && names.All(x => x is JsonValue v && v.TryGetValue<string>(out _)));

    private static bool HasMisspeltQuery(IEnumerable<string> keys) => Validation.ContentKeys.Misspelt("HuntingQuery", keys).Any(m => m.Meant == "query");

    internal static void ApplySavedSearchTags(JsonArray tags, HuntingQueryDefinition hunt, Dictionary<string, JsonNode?>? p = null, Dictionary<string, JsonNode?>? v = null)
    {
        foreach (var tag in tags.OfType<JsonObject>())
        {
            var name = GetJsonStr(tag["name"], p, v) ?? ""; var val = GetJsonStr(tag["value"], p, v) ?? "";
            if (name.Equals("description", StringComparison.OrdinalIgnoreCase)) hunt.Description = val;
            else if (name.Equals("tactics", StringComparison.OrdinalIgnoreCase)) hunt.Tactics.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            else if (name.Equals("techniques", StringComparison.OrdinalIgnoreCase)) hunt.Techniques.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            else if (name.Equals("createdBy", StringComparison.OrdinalIgnoreCase)) hunt.Author = val;
            else if (!string.IsNullOrWhiteSpace(name)) hunt.Tags[name] = val;
        }
    }

    public static List<HuntingQueryDefinition> ParseKqlHuntingQueries(string content, string? sourcePath = null)
    {
        var lines = content.Replace("\r\n", "\n").Split('\n');
        var exIdx = new List<int>();
        for (var i = 0; i < lines.Length; i++) if (KqlExampleHeadingRegex().IsMatch(lines[i].Trim())) exIdx.Add(i);
        // The PowerShell module used to name these after a '// Name:' line anywhere in the file, or else the file itself
        var formerName = lines.Select(l => KqlNameLineRegex().Match(l.Trim())).LastOrDefault(m => m.Success)?.Groups["name"].Value.Trim() ?? Path.GetFileNameWithoutExtension(sourcePath ?? "HuntingQuery");
        if (exIdx.Count < 2) return [Single()];

        var headerLines = new List<string>();
        for (var i = 0; i < exIdx[0]; i++) { if (!lines[i].TrimStart().StartsWith("//")) break; headerLines.Add(lines[i]); }
        if (lines.Skip(headerLines.Count).Take(Math.Max(0, exIdx[0] - headerLines.Count)).Any(l => !string.IsNullOrWhiteSpace(l) && !l.TrimStart().StartsWith("//")))
            return [Single()];

        HuntingQueryDefinition Single()
        {
            var hunt = ParseKqlHuntingFile(content, sourcePath);
            // It read the '// Id:' line of these files after 0.3.0, and used it as the CLI does
            hunt.FormerNames = FormerHuntNames(formerName)[(string.IsNullOrWhiteSpace(hunt.Id) ? 0 : 1)..];
            return hunt;
        }

        var headerBlock = string.Join("\n", headerLines);
        var baseMeta = ParseKqlHuntingFile(headerBlock + "\n", sourcePath);
        var parts = new List<HuntingQueryDefinition>(exIdx.Count); var titles = new HashSet<string>(StringComparer.Ordinal);
        for (var idx = 0; idx < exIdx.Count; idx++)
        {
            var start = exIdx[idx]; var end = idx + 1 < exIdx.Count ? exIdx[idx + 1] : lines.Length;
            var exTitle = KqlExampleHeadingRegex().Match(lines[start].Trim()).Groups["title"].Value.Trim();
            var block = string.Join("\n", lines[start..end]).Trim();
            parts.Add(new()
            {
                Id = string.IsNullOrWhiteSpace(baseMeta.Id) ? "" : $"{baseMeta.Id}-part-{idx + 1}",
                DisplayName = $"{baseMeta.DisplayName}, part {idx + 1}: {exTitle}", Description = baseMeta.Description, Author = baseMeta.Author, Category = baseMeta.Category,
                Tactics = [.. baseMeta.Tactics], Techniques = [.. baseMeta.Techniques], Tags = new(baseMeta.Tags, StringComparer.OrdinalIgnoreCase),
                Query = string.IsNullOrWhiteSpace(headerBlock) ? block : $"{headerBlock}\n\n{block}", SourcePath = sourcePath,
                // Queries with the same title used to share one name, so only the first can take it over
                FormerNames = titles.Add(exTitle) ? FormerHuntNames($"{formerName} - {exTitle}") : []
            });
        }
        return parts;
    }

    internal static string[] FormerHuntNames(string name) =>
        [$"drover-hunt-{DeterministicGuid.FromString($"hunting:{name}"):N}", DeterministicGuid.FromString($"hunt:{name}").ToString()];

    public static HuntingQueryDefinition ParseKqlHuntingFile(string content, string? sourcePath = null)
    {
        var hunt = new HuntingQueryDefinition { DisplayName = Path.GetFileNameWithoutExtension(sourcePath ?? "HuntingQuery"), SourcePath = sourcePath };
        var queryLines = new List<string>(); var prose = new List<string>();
        bool hasName = false, hasDesc = false, inHeader = true;
        foreach (var raw in content.Split('\n'))
        {
            var trimmed = raw.Trim();
            if (inHeader && trimmed.StartsWith("//"))
            {
                var body = trimmed[2..].Trim();
                if (body.StartsWith("ATT&CK:", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (Match m in MitreTechniqueExtractRegex().Matches(body)) if (!hunt.Techniques.Contains(m.Value.ToUpperInvariant(), StringComparer.OrdinalIgnoreCase)) hunt.Techniques.Add(m.Value.ToUpperInvariant());
                    continue;
                }
                var mm = KqlMetaRegex().Match(body);
                if (mm.Success)
                {
                    var key = mm.Groups["k"].Value.ToLowerInvariant(); var val = mm.Groups["v"].Value.Trim();
                    switch (key)
                    {
                        case "id": hunt.Id = val; break;
                        case "name" or "title" or "displayname": hunt.DisplayName = val; hasName = true; break;
                        case "description": hunt.Description = val; hasDesc = true; break;
                        case "author": hunt.Author = val; break;
                        case "tactics": hunt.Tactics.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        case "techniques": hunt.Techniques.AddRange(val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)); break;
                        default: if (key.Length <= 24 && !body.StartsWith("http", StringComparison.OrdinalIgnoreCase)) hunt.Tags[key] = val; else prose.Add(body); break;
                    }
                    continue;
                }
                if (!string.IsNullOrWhiteSpace(body)) prose.Add(body);
                continue;
            }
            if (!string.IsNullOrWhiteSpace(trimmed)) inHeader = false;
            queryLines.Add(raw.TrimEnd('\r'));
        }
        if (!hasName && prose.Count > 0) hunt.DisplayName = prose[0];
        if (!hasDesc && prose.Count > 1) hunt.Description = string.Join(" ", prose.Skip(hasName ? 0 : 1)).Trim();
        hunt.Query = string.Join("\n", queryLines).Trim();
        return hunt;
    }

    public static WatchlistDefinition LoadWatchlist(WatchlistSourceConfig config, string resolvedPath)
    {
        var content = File.ReadAllText(resolvedPath);
        JsonNode? node = null;
        if (Path.GetExtension(resolvedPath).Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            try { node = JsonNode.Parse(content); }
            catch (JsonException ex) { throw new InvalidDataException($"Invalid JSON in watchlist file '{resolvedPath}': {ex.Message}", ex); }
            // The file can carry the watchlist's settings next to its rows
            if (node is JsonObject)
                config = MergeWatchlistConfig(new()
                {
                    Alias = Own("alias", "watchlistAlias") ?? "", DisplayName = Own("displayName"), Description = Own("description"),
                    ItemsSearchKey = Own("itemsSearchKey") ?? "", Provider = Own("provider"), DefaultDuration = Own("defaultDuration"),
                    Labels = config.Labels.Count == 0 && Field("labels") is JsonArray labels ? [.. labels.Select(l => GetJsonStr(l, null, null)).OfType<string>()] : []
                }, config, singleFile: true);
        }
        JsonNode? Field(params string[] names) => names.Select(n => (node as JsonObject)?.FirstOrDefault(kv => kv.Key.Equals(n, StringComparison.OrdinalIgnoreCase)).Value).FirstOrDefault(v => v is not null);
        string? Own(params string[] names) => GetJsonStr(Field(names), null, null);
        var alias = string.IsNullOrWhiteSpace(config.Alias) ? DeriveWatchlistAlias(resolvedPath) : config.Alias.Trim();
        var wl = new WatchlistDefinition
        {
            Alias = alias,
            DisplayName = string.IsNullOrWhiteSpace(config.DisplayName) ? alias : config.DisplayName,
            Description = config.Description ?? $"Watchlist imported from {Path.GetFileName(resolvedPath)}",
            Provider = string.IsNullOrWhiteSpace(config.Provider) ? "Drover" : config.Provider,
            ItemsSearchKey = config.ItemsSearchKey ?? "",
            DefaultDuration = NormalizeDuration(config.DefaultDuration, "P14D"),
            Labels = [.. config.Labels],
            SourcePath = resolvedPath
        };
        if (Path.GetExtension(resolvedPath).Equals(".json", StringComparison.OrdinalIgnoreCase))
        {
            var arr = node as JsonArray ?? Field("items", "rows", "data") as JsonArray;
            if (arr is not null)
            {
                foreach (var item in arr.OfType<JsonObject>())
                {
                    var d = new Dictionary<string, object?>(item.Count, StringComparer.OrdinalIgnoreCase);
                    foreach (var (k, v) in item) d[k] = v is JsonValue jv ? jv.ToString() : v?.ToJsonString();
                    wl.Items.Add(d);
                }
            }
            else
            {
                throw new InvalidOperationException($"Watchlist JSON '{resolvedPath}' must be a JSON array of objects or an object containing an 'items' array.");
            }
        }
        else
        {
            wl.HeaderIssue = CsvHelper.DescribeHeaderIssue(content);
            foreach (var r in CsvHelper.Parse(content))
            {
                var d = new Dictionary<string, object?>(r.Count, StringComparer.OrdinalIgnoreCase);
                foreach (var (k, v) in r) d[k] = v;
                wl.Items.Add(d);
            }
        }
        if (string.IsNullOrWhiteSpace(wl.ItemsSearchKey) && wl.Items.Count > 0 && wl.Items[0].Count > 0)
            wl.ItemsSearchKey = wl.Items[0].Keys.First();
        return wl;
    }

    public static string DeriveWatchlistAlias(string filePath)
    {
        var stem = Path.GetFileNameWithoutExtension(filePath);
        if (stem.EndsWith(".meta", StringComparison.OrdinalIgnoreCase)) stem = stem[..^5];
        else if (stem.EndsWith(".watchlist", StringComparison.OrdinalIgnoreCase)) stem = stem[..^10];
        var sb = new System.Text.StringBuilder(stem.Length + 2);
        var prevUnderscore = false;
        foreach (var ch in stem)
        {
            if (char.IsAsciiLetterOrDigit(ch)) { sb.Append(ch); prevUnderscore = false; }
            else if (!prevUnderscore && sb.Length > 0) { sb.Append('_'); prevUnderscore = true; }
        }
        var cleaned = sb.ToString().Trim('_');
        if (cleaned.Length == 0) return "Watchlist";
        if (!char.IsAsciiLetter(cleaned[0])) cleaned = "w_" + cleaned;
        return cleaned.Length <= 64 ? cleaned : cleaned[..64];
    }

    public static WatchlistSourceConfig? TryLoadWatchlistSidecar(string dataFilePath, Action<string>? onWarning = null)
    {
        var dir = Path.GetDirectoryName(dataFilePath) ?? ".";
        var stem = Path.GetFileNameWithoutExtension(dataFilePath);
        string[] candidates =
        [
            Path.Combine(dir, $"{stem}.meta.yaml"),
            Path.Combine(dir, $"{stem}.meta.yml"),
            Path.Combine(dir, $"{stem}.watchlist.yaml"),
            Path.Combine(dir, $"{stem}.watchlist.yml")
        ];
        foreach (var candidate in candidates)
        {
            if (!File.Exists(candidate)) continue;
            try
            {
                var yaml = File.ReadAllText(candidate);
                if (DroverInternal.ParseYamlMap(yaml).Count > 0 && DroverInternal.YamlCamel.Deserialize<WatchlistSourceConfig>(yaml) is { } config) return config;
                onWarning?.Invoke($"The watchlist sidecar '{candidate}' is empty.");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                onWarning?.Invoke($"Ignored invalid watchlist sidecar '{candidate}': {ex.Message}");
            }
        }
        return null;
    }

    public static List<WatchlistDefinition> LoadWatchlistsFromFiles(
        IEnumerable<string> files,
        WatchlistSourceConfig? defaults = null,
        Action<string>? onWarning = null,
        Action<string, Exception>? onError = null,
        Action? onLost = null)
    {
        // Each of these warnings is about a watchlist that is missing, or that now has its file's name
        void Lost(string text) { onWarning?.Invoke(text); onLost?.Invoke(); }
        var fileList = files.Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var dataFiles = new List<string>();
        var yamlFiles = new List<string>();
        foreach (var f in fileList)
        {
            var ext = Path.GetExtension(f).ToLowerInvariant();
            if (ext is ".yaml" or ".yml") yamlFiles.Add(f);
            else if (ext is ".csv" or ".json" || fileList.Count == 1) dataFiles.Add(f);
        }

        var dataFileSet = new HashSet<string>(dataFiles, StringComparer.OrdinalIgnoreCase);
        var consumedDataFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var results = new List<WatchlistDefinition>();

        foreach (var yf in yamlFiles)
        {
            var name = Path.GetFileName(yf);
            if (fileList.Count > 1 && IsSidecarFileName(name) && HasSiblingDataFile(yf, dataFileSet)) continue;
            var dir = Path.GetDirectoryName(yf) ?? ".";
            var specs = ParseWatchlistDescriptorYaml(File.ReadAllText(yf), yf, Lost);
            if (specs.Count == 0) Lost($"No watchlist was found in '{yf}'.");
            foreach (var spec in specs)
            {
                var merged = MergeWatchlistConfig(spec, defaults, singleFile: fileList.Count == 1);
                if (string.IsNullOrWhiteSpace(merged.Path))
                {
                    Lost($"Skipped watchlist descriptor '{yf}': missing 'path' to CSV/JSON data file.");
                    continue;
                }
                var resolved = Path.GetFullPath(Path.IsPathRooted(merged.Path) ? merged.Path : Path.Combine(dir, merged.Path));
                if (!File.Exists(resolved))
                {
                    Lost($"Watchlist data file not found: '{resolved}' (referenced by '{yf}').");
                    continue;
                }
                consumedDataFiles.Add(resolved);
                try { results.Add(LoadWatchlist(merged, resolved)); }
                catch (Exception ex) when (onError is not null && ex is not OperationCanceledException) { onError(resolved, ex); }
            }
        }

        var singleData = dataFiles.Count(f => !consumedDataFiles.Contains(f)) == 1 && results.Count == 0;
        foreach (var df in dataFiles)
        {
            if (consumedDataFiles.Contains(df)) continue;
            var sidecar = TryLoadWatchlistSidecar(df, Lost);
            var cfg = MergeWatchlistConfig(sidecar, defaults, singleFile: singleData);
            try { results.Add(LoadWatchlist(cfg, df)); }
            catch (Exception ex) when (onError is not null && ex is not OperationCanceledException) { onError(df, ex); }
        }

        return results;
    }

    private static bool IsSidecarFileName(string fileName) =>
        fileName.EndsWith(".meta.yaml", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".meta.yml", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".watchlist.yaml", StringComparison.OrdinalIgnoreCase) ||
        fileName.EndsWith(".watchlist.yml", StringComparison.OrdinalIgnoreCase);

    private static bool HasSiblingDataFile(string sidecarPath, HashSet<string> dataFileSet)
    {
        var dir = Path.GetDirectoryName(sidecarPath) ?? ".";
        var name = Path.GetFileName(sidecarPath);
        var stem = name;
        foreach (var sfx in new[] { ".meta.yaml", ".meta.yml", ".watchlist.yaml", ".watchlist.yml" })
            if (stem.EndsWith(sfx, StringComparison.OrdinalIgnoreCase)) { stem = stem[..^sfx.Length]; break; }
        var csv = Path.GetFullPath(Path.Combine(dir, $"{stem}.csv"));
        var json = Path.GetFullPath(Path.Combine(dir, $"{stem}.json"));
        return dataFileSet.Contains(csv) || dataFileSet.Contains(json) || File.Exists(csv) || File.Exists(json);
    }

    private static List<WatchlistSourceConfig> ParseWatchlistDescriptorYaml(string yaml, string sourcePath, Action<string>? onWarning)
    {
        List<WatchlistSourceConfig> Entries(List<object?> entries)
        {
            if (entries.Any(e => e is not Dictionary<string, object?>)) onWarning?.Invoke($"Not every entry in the watchlist descriptor '{sourcePath}' has settings such as 'path'.");
            return entries.OfType<Dictionary<string, object?>>().Select(MapToWatchlistConfig).ToList();
        }
        try
        {
            var raw = DroverInternal.NormalizeYamlObject(DroverInternal.YamlRaw.Deserialize<object>(yaml));
            if (raw is List<object?> list)
                return Entries(list);
            if (raw is Dictionary<string, object?> map)
            {
                if (map.TryGetValue("watchlists", out var wlObj) && wlObj is List<object?> wlList)
                    return Entries(wlList);
                if (map.ContainsKey("path") || map.ContainsKey("itemsSearchKey") || map.ContainsKey("alias"))
                    return [MapToWatchlistConfig(map)];
            }
        }
        catch (Exception ex)
        {
            onWarning?.Invoke($"Failed to parse watchlist descriptor '{sourcePath}': {ex.Message}");
        }
        return [];
    }

    private static WatchlistSourceConfig MapToWatchlistConfig(Dictionary<string, object?> d) => new()
    {
        Path = GetStr(d, "path") ?? "",
        Alias = GetStr(d, "alias") ?? "",
        DisplayName = GetStr(d, "displayName"),
        Description = GetStr(d, "description"),
        ItemsSearchKey = GetStr(d, "itemsSearchKey") ?? GetStr(d, "searchKey") ?? "",
        Provider = GetStr(d, "provider"),
        DefaultDuration = GetStr(d, "defaultDuration"),
        Labels = GetStrList(d, "labels")
    };

    private static WatchlistSourceConfig MergeWatchlistConfig(WatchlistSourceConfig? fileCfg, WatchlistSourceConfig? defaults, bool singleFile)
    {
        // Settings given for one file are meant for it. Given for several, they are what its own settings leave out.
        string? Pick(string? own, string? given) => singleFile ? string.IsNullOrWhiteSpace(given) ? own : given : string.IsNullOrWhiteSpace(own) ? given : own;
        var labels = new List<string>();
        if (fileCfg?.Labels is { Count: > 0 } fl) labels.AddRange(fl);
        if (defaults?.Labels is { Count: > 0 } dl) labels.AddRange(dl);
        return new WatchlistSourceConfig
        {
            Path = fileCfg?.Path ?? "",
            Alias = singleFile && !string.IsNullOrWhiteSpace(defaults?.Alias) ? defaults!.Alias : (fileCfg?.Alias ?? ""),
            DisplayName = singleFile && !string.IsNullOrWhiteSpace(defaults?.DisplayName) ? defaults!.DisplayName : fileCfg?.DisplayName,
            // An empty description is a choice, which an export makes for a watchlist without one
            Description = singleFile ? defaults?.Description ?? fileCfg?.Description : fileCfg?.Description ?? defaults?.Description,
            ItemsSearchKey = !string.IsNullOrWhiteSpace(defaults?.ItemsSearchKey) ? defaults!.ItemsSearchKey : (fileCfg?.ItemsSearchKey ?? ""),
            Provider = Pick(fileCfg?.Provider, defaults?.Provider),
            DefaultDuration = Pick(fileCfg?.DefaultDuration, defaults?.DefaultDuration),
            Labels = labels.Distinct(StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    /// <summary>Loads a file that holds exactly one automation rule. See <see cref="LoadAutomationRules"/>.</summary>
    public static AutomationRuleDefinition LoadAutomationRule(string filePath) =>
        LoadAutomationRules(filePath) is [var only] ? only : throw new InvalidDataException($"Expected one automation rule in '{filePath}'.");

    /// <summary>
    /// Automation rules in a file: Drover's short form, a single ARM resource, or an ARM template such as the Sentinel portal's
    /// Export button writes, which can hold several.
    /// </summary>
    public static List<AutomationRuleDefinition> LoadAutomationRules(string filePath)
    {
        var content = File.ReadAllText(filePath);
        JsonNode? doc;
        try
        {
            doc = Path.GetExtension(filePath).Equals(".json", StringComparison.OrdinalIgnoreCase)
                ? ParseAnyCase(content)
                : YamlToJson(DroverInternal.YamlCamel.Deserialize<object?>(content));
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid automation rule JSON '{filePath}': {ex.Message}", ex);
        }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new InvalidDataException($"Invalid automation rule YAML '{filePath}': {ex.Message}", ex);
        }

        var rules = new List<AutomationRuleDefinition>();
        try
        {
            if (doc is JsonObject template && template["resources"] is JsonArray resources)
            {
                var (p, v) = ExtractArmTemplateContext(template);
                foreach (var res in resources.OfType<JsonObject>())
                    if ((GetJsonStr(res["type"], p, v) ?? "").EndsWith("automationRules", StringComparison.OrdinalIgnoreCase))
                        rules.Add(ParseAutomationRule((JsonObject)ResolveArmTree(res, p, v)!));
                if (rules.Count == 0) throw new InvalidDataException($"No automation rules found in ARM template '{filePath}'.");
            }
            else if (doc is JsonArray mixed && mixed.Any(x => x is not JsonObject)) throw new InvalidDataException($"Invalid automation rule '{filePath}': not every entry in the list is a rule.");
            else if (doc is JsonArray list) rules.AddRange(list.OfType<JsonObject>().Select(ParseAutomationRule));
            else if (doc is JsonObject single) rules.Add(ParseAutomationRule(single));
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid automation rule '{filePath}': {ex.Message}", ex);
        }
        if (rules.Count == 0) throw new InvalidDataException($"Invalid automation rule '{filePath}'.");
        foreach (var r in rules) r.SourcePath = filePath;
        return rules;
    }

    private static AutomationRuleDefinition ParseAutomationRule(JsonObject obj)
    {
        var props = obj["properties"] as JsonObject; var body = props ?? obj; var logic = body["triggeringLogic"] as JsonObject;
        var expires = GetJsonStr(logic?["expirationTimeUtc"] ?? body["expirationTimeUtc"], null, null);
        DateTimeOffset? expiry = null;
        if (!string.IsNullOrWhiteSpace(expires))
            expiry = DateTimeOffset.TryParse(expires, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var when)
                ? when : throw new JsonException($"'{expires}' is not a valid expirationTimeUtc.");
        var rule = new AutomationRuleDefinition
        {
            // In an ARM resource 'name' holds the rule's ID, and 'id' its full path
            Id = (props is null ? GetJsonStr(obj["id"], null, null) : ExtractArmResourceLeafName(GetJsonStr(obj["name"], null, null) ?? GetJsonStr(obj["id"], null, null))) ?? "",
            IdFormula = props is null ? null : IdFormula(GetJsonStr(obj["name"], null, null)),
            DisplayName = GetJsonStr(body.ContainsKey("displayName") || props is not null ? body["displayName"] : obj["name"], null, null) ?? "", Order = Number(body["order"], 1), Etag = props is null ? GetJsonStr(obj["etag"], null, null) : null,
            Enabled = GetJsonBool(logic?["isEnabled"] ?? body["enabled"], true, null, null),
            TriggersOn = GetJsonStr(logic?["triggersOn"] ?? body["triggersOn"], null, null) ?? "Incidents",
            TriggersWhen = GetJsonStr(logic?["triggersWhen"] ?? body["triggersWhen"], null, null) ?? "Created",
            ExpirationTimeUtc = expiry
        };
        if ((logic?["conditions"] ?? body["conditions"]) is JsonArray conditions)
            foreach (var c in conditions.OfType<JsonObject>())
                rule.Conditions.Add(c["conditionProperties"] is JsonObject ? Client.SentinelRestClient.ParseAutomationCondition(c)
                    : ShortForm(c, "propertyValues").Deserialize<AutomationRuleCondition>(AutomationJson)!);
        if (body["actions"] is JsonArray actions)
            foreach (var a in actions.OfType<JsonObject>())
                rule.Actions.Add(a["actionConfiguration"] is JsonObject ? Client.SentinelRestClient.ParseAutomationAction(a) : ShortForm(a, "labels").Deserialize<AutomationRuleAction>(AutomationJson)!);
        return rule;

        // A single value can stand for a list of one, and 'arrayType' is what the API calls the property of a PropertyArrayChanged condition
        static JsonObject ShortForm(JsonObject item, string listKey)
        {
            var copy = new JsonObject(item.DeepClone().AsObject().Select(kv => KeyValuePair.Create(kv.Key, kv.Value?.DeepClone())), new JsonNodeOptions { PropertyNameCaseInsensitive = true });
            if (copy[listKey] is JsonValue one) copy[listKey] = new JsonArray(one.DeepClone());
            if (copy["arrayType"] is { } list && copy["propertyName"] is null) copy["propertyName"] = list.DeepClone();
            return copy;
        }

        static int Number(JsonNode? n, int def) => GetJsonStr(n, null, null) is not { Length: > 0 } s ? def
            : int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var i) ? i : throw new JsonException($"'{s}' is not a whole number.");
    }

    // YAML scalars arrive as text, so let "5" fill a number
    private static readonly JsonSerializerOptions AutomationJson = new(DroverInternal.JsonCaseInsensitive) { NumberHandling = JsonNumberHandling.AllowReadingFromString };

    private static JsonNode? YamlToJson(object? value) => value switch
    {
        null => null,
        IDictionary<object, object?> map => new JsonObject(map.Where(kv => kv.Key is not null).Select(kv => KeyValuePair.Create(kv.Key.ToString()!, YamlToJson(kv.Value))), new JsonNodeOptions { PropertyNameCaseInsensitive = true }),
        IEnumerable<object?> list => new JsonArray([.. list.Select(YamlToJson)]),
        _ => JsonValue.Create(value.ToString())
    };

    private static JsonNode? ResolveArmTree(JsonNode? node, Dictionary<string, JsonNode?> p, Dictionary<string, JsonNode?> v) => node switch
    {
        JsonObject o => new JsonObject(o.Select(kv => KeyValuePair.Create(kv.Key, ResolveArmTree(kv.Value, p, v))), new JsonNodeOptions { PropertyNameCaseInsensitive = true }),
        JsonArray a => new JsonArray([.. a.Select(x => ResolveArmTree(x, p, v))]),
        _ => ResolveArmNode(node, p, v)?.DeepClone()
    };

    public static WorkbookDefinition LoadWorkbook(string filePath) => LoadWorkbooks(filePath)[0];

    /// <summary>A location or ID given as a template expression only means something to Azure Resource Manager.</summary>
    private static string? Literal(string? value) => value?.TrimStart().StartsWith('[') == true ? null : value;

    /// <summary>The workbooks in a file: usually one, though an ARM template can hold several.</summary>
    public static List<WorkbookDefinition> LoadWorkbooks(string filePath)
    {
        var content = File.ReadAllText(filePath);
        JsonObject node;
        try
        {
            node = ParseAnyCase(content) as JsonObject ?? throw new InvalidDataException($"Invalid workbook JSON '{filePath}': expected a JSON object at document root.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Invalid workbook JSON '{filePath}': {ex.Message}", ex);
        }
        if (node["resources"] is JsonArray resources)
        {
            var (armParams, armVars) = ExtractArmTemplateContext(node); var found = new List<WorkbookDefinition>();
            foreach (var res in resources.OfType<JsonObject>())
            {
                var rType = GetJsonStr(res["type"], armParams, armVars) ?? "";
                if (!rType.EndsWith("Microsoft.Insights/workbooks", StringComparison.OrdinalIgnoreCase)) continue;
                if (res["properties"] is not JsonObject) throw new InvalidDataException($"A workbook in '{filePath}' has no properties.");
                if (res["properties"] is JsonObject rProps)
                {
                    var resolvedSd = ResolveArmNode(rProps["serializedData"] ?? JsonValue.Create(""), armParams, armVars); // Validation reports one without its content
                    var serializedData = resolvedSd is JsonValue sv && sv.TryGetValue<string>(out var sdStr) ? sdStr : resolvedSd?.ToJsonString() ?? "{}";
                    var wb = new WorkbookDefinition
                    {
                        Id = ExtractArmResourceLeafName(GetJsonStr(res["name"], armParams, armVars)) ?? "",
                        IdFormula = IdFormula(GetJsonStr(res["name"], armParams, armVars)),
                        DisplayName = GetJsonStr(rProps["displayName"], armParams, armVars) ?? Path.GetFileNameWithoutExtension(filePath),
                        Category = GetJsonStr(rProps["category"], armParams, armVars) ?? "sentinel",
                        Location = Literal(GetJsonStr(res["location"], armParams, armVars)) ?? "",
                        Version = GetJsonStr(rProps["version"], armParams, armVars) ?? "Notebook/1.0",
                        SerializedData = serializedData,
                        SourcePath = filePath
                    };
                    if (res["tags"] is JsonObject tags) foreach (var (k, v) in tags) if (GetJsonStr(v, armParams, armVars) is { } s) wb.Tags[k] = s;
                    found.Add(wb);
                }
            }
            return found.Count > 0 ? found : throw new InvalidDataException($"No workbooks found in ARM template '{filePath}'.");
        }
        if (node["properties"] is JsonObject props && (props.ContainsKey("serializedData") || (GetJsonStr(node["type"], null, null) ?? "").EndsWith("/workbooks", StringComparison.OrdinalIgnoreCase)))
        {
            // A workbook resource without its content is a mistake, which validation reports. It is not the content of another workbook.
            var sdNode = props["serializedData"] ?? JsonValue.Create("");
            var serializedData = sdNode is JsonValue sv && sv.TryGetValue<string>(out var sdStr) ? sdStr : sdNode.ToJsonString();
            var wb = new WorkbookDefinition { Id = GetJsonStr(node["name"], null, null) ?? "", DisplayName = GetJsonStr(props["displayName"], null, null) ?? Path.GetFileNameWithoutExtension(filePath), Category = GetJsonStr(props["category"], null, null) ?? "sentinel", Location = Literal(GetJsonStr(node["location"], null, null)) ?? "", Version = GetJsonStr(props["version"], null, null) ?? "Notebook/1.0", SerializedData = serializedData, SourcePath = filePath };
            if (node["tags"] is JsonObject tags) foreach (var (k, v) in tags) if (GetJsonStr(v, null, null) is { } s) wb.Tags[k] = s;
            return [wb];
        }
        return [new() { DisplayName = GetJsonStr(node["displayName"], null, null) ?? Path.GetFileNameWithoutExtension(filePath), Category = "sentinel", SerializedData = content, SourcePath = filePath }];
    }

    public static KqlParserDefinition LoadParser(string filePath)
    {
        var content = File.ReadAllText(filePath);
        if (Path.GetExtension(filePath).Equals(".kql", StringComparison.OrdinalIgnoreCase))
        {
            var h = ParseKqlHuntingFile(content, filePath);
            return new() { Id = h.Id, DisplayName = h.DisplayName, FunctionAlias = h.Tags.GetValueOrDefault("alias") ?? h.Tags.GetValueOrDefault("functionalias") ?? Path.GetFileNameWithoutExtension(filePath), FunctionParameters = h.Tags.GetValueOrDefault("parameters") ?? h.Tags.GetValueOrDefault("functionparameters"), Description = h.Description, Query = h.Query, SourcePath = filePath };
        }
        Dictionary<string, object?> doc;
        try { doc = DroverInternal.ParseYamlMap(content); }
        catch (YamlDotNet.Core.YamlException ex)
        {
            throw new InvalidDataException($"Invalid KQL parser YAML '{filePath}': {ex.Message}", ex);
        }
        if (doc.Count == 0) throw new InvalidDataException($"Invalid KQL parser YAML '{filePath}'.");
        foreach (var n in new[] { "id", "functionAlias", "alias", "functionName", "parserName", "name", "displayName", "category", "description", "query", "functionQuery", "parserQuery" })
            if (doc.GetValueOrDefault(n) is Dictionary<string, object?> or List<object?>) throw new InvalidDataException($"Invalid KQL parser YAML '{filePath}': '{n}' must be text.");
        // Drover's own names come first, then those of the two layouts in the Azure-Sentinel repository: Function* in solutions and Parser* for ASIM
        string? First(params string[] names) => names.Select(n => GetStr(doc, n)).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        var about = (doc.GetValueOrDefault("function") ?? doc.GetValueOrDefault("parser")) as Dictionary<string, object?> ?? [];
        var alias = First("functionAlias", "alias", "functionName", "parserName", "name") ?? Path.GetFileNameWithoutExtension(filePath);
        return new()
        {
            Id = GetStr(doc, "id") ?? "", FunctionAlias = alias, DisplayName = First("displayName") ?? GetStr(about, "title") ?? First("name") ?? alias,
            FunctionParameters = FormatFunctionParameters(doc.GetValueOrDefault("functionParameters") ?? doc.GetValueOrDefault("functionParams") ?? doc.GetValueOrDefault("parserParams"), filePath),
            Category = GetStr(doc, "category") ?? "", Description = GetStr(doc, "description") ?? "", Query = First("query", "functionQuery", "parserQuery") ?? "",
            Version = GetStr(doc, "version") ?? GetStr(about, "version") ?? "1.0.0", SourcePath = filePath
        };
    }

    /// <summary>Function parameters the way Log Analytics takes them, such as <c>since:timespan=1d,user:string='*'</c>, from that text or from a list.</summary>
    private static string? FormatFunctionParameters(object? value, string filePath)
    {
        if (value is Dictionary<string, object?>) throw new InvalidDataException($"Invalid KQL parser YAML '{filePath}': the function parameters must be text or a list.");
        if (value is not List<object?> list) return value?.ToString();
        var parts = new List<string>();
        foreach (var item in list)
        {
            if (item is not Dictionary<string, object?> p || GetStr(p, "name")?.Trim() is not { Length: > 0 } name) throw new InvalidDataException($"Invalid KQL parser YAML '{filePath}': every function parameter needs a name.");
            var type = GetStr(p, "type")?.Trim() is { Length: > 0 } t ? t : "string";
            // KQL writes a table parameter as its columns only
            if (type.StartsWith("table:", StringComparison.OrdinalIgnoreCase)) type = type[6..];
            var text = GetStr(p, "default");
            if (type.Equals("string", StringComparison.OrdinalIgnoreCase))
            {
                if (text is not null && !(text.Length > 1 && text[0] is '\'' or '"' && text[^1] == text[0])) text = $"'{text.Replace("\\", "\\\\").Replace("'", "\\'")}'";
            }
            else if (type.Equals("bool", StringComparison.OrdinalIgnoreCase)) text = text?.ToLowerInvariant();
            parts.Add(string.IsNullOrWhiteSpace(text) ? $"{name}:{type}" : $"{name}:{type}={text}");
        }
        return string.Join(",", parts);
    }

    public static string NormalizeDuration(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;
        var sp = value.AsSpan().Trim();
        if (sp[0] is 'P' or 'p')
        {
            for (var i = 0; i < sp.Length; i++) if (char.IsLower(sp[i])) return sp.ToString().ToUpperInvariant();
            return sp.Length == value.Length ? value : sp.ToString();
        }
        var u = char.ToLowerInvariant(sp[^1]);
        if (sp.Length >= 2 && u is 's' or 'm' or 'h' or 'd' or 'w')
        {
            var digits = sp[..^1]; var allDigits = true;
            foreach (var c in digits) if (!char.IsAsciiDigit(c)) { allDigits = false; break; }
            if (allDigits)
            {
                if (u == 'w' && long.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var weeks) && weeks <= 1_000_000) return $"P{weeks * 7}D";
                if (u != 'w') return u switch { 's' => $"PT{digits}S", 'm' => $"PT{digits}M", 'h' => $"PT{digits}H", _ => $"P{digits}D" };
            }
        }
        return sp.Length == value.Length ? value : sp.ToString();
    }

    internal static string NormalizeTriggerOp(string? op)
    {
        if (string.IsNullOrWhiteSpace(op)) return "GreaterThan";
        var s = op.AsSpan().Trim();
        if (s.Equals("GreaterThan", StringComparison.OrdinalIgnoreCase) || s.Equals("gt", StringComparison.OrdinalIgnoreCase)) return "GreaterThan";
        if (s.Equals("LessThan", StringComparison.OrdinalIgnoreCase) || s.Equals("lt", StringComparison.OrdinalIgnoreCase)) return "LessThan";
        if (s.Equals("Equal", StringComparison.OrdinalIgnoreCase) || s.Equals("eq", StringComparison.OrdinalIgnoreCase)) return "Equal";
        if (s.Equals("NotEqual", StringComparison.OrdinalIgnoreCase) || s.Equals("ne", StringComparison.OrdinalIgnoreCase)) return "NotEqual";
        return s.ToString();
    }

    private static string NormalizeKind(string? k)
    {
        if (string.IsNullOrWhiteSpace(k)) return "Scheduled";
        var s = k.AsSpan().Trim();
        if (s.Equals("Scheduled", StringComparison.OrdinalIgnoreCase)) return "Scheduled";
        if (s.Equals("NRT", StringComparison.OrdinalIgnoreCase) || s.Equals("NearRealTime", StringComparison.OrdinalIgnoreCase)) return "NRT";
        if (s.Equals("Fusion", StringComparison.OrdinalIgnoreCase)) return "Fusion";
        if (s.Equals("ThreatIntelligence", StringComparison.OrdinalIgnoreCase)) return "ThreatIntelligence";
        if (s.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase)) return "MicrosoftSecurityIncidentCreation";
        if (s.Equals("MLBehaviorAnalytics", StringComparison.OrdinalIgnoreCase)) return "MLBehaviorAnalytics";
        return s.ToString();
    }

    private static string? GetStr(Dictionary<string, object?> d, string k) => d.TryGetValue(k, out var v) ? v?.ToString() : null;
    private static bool GetBool(Dictionary<string, object?> d, string k, bool def) => d.TryGetValue(k, out var v) ? DroverInternal.ReadFlag(v?.ToString(), k, def) : def;
    private static int GetInt(Dictionary<string, object?> d, string k, int def) => d.TryGetValue(k, out var v) ? DroverInternal.ReadInteger(v?.ToString(), k, def) : def;
    private static List<string> GetStrList(Dictionary<string, object?> d, string k)
    {
        if (!d.TryGetValue(k, out var v) || v is null) return [];
        if (v is List<object?> l) { var r = new List<string>(l.Count); for (var i = 0; i < l.Count; i++) if (l[i] is not null) r.Add(l[i]!.ToString()!); return r; }
        return [v.ToString()!];
    }

    private static (Dictionary<string, JsonNode?> Params, Dictionary<string, JsonNode?> Vars) ExtractArmTemplateContext(JsonObject t)
    {
        var p = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
        if (t["parameters"] is JsonObject po) foreach (var (k, v) in po) if (v is JsonObject def && def.TryGetPropertyValue("defaultValue", out var dv)) p[k] = dv;
        var vars = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
        if (t["variables"] is JsonObject vo) foreach (var (k, v) in vo) vars[k] = v;
        return (p, vars);
    }

    private static JsonNode? ResolveArmNode(JsonNode? node, Dictionary<string, JsonNode?>? armParams, Dictionary<string, JsonNode?>? armVars, int depth = 0)
    {
        if (depth >= 16 || node is not JsonValue val || !val.TryGetValue<string>(out var raw)) return node;
        var trimmed = raw.Trim();
        if (trimmed.Length < 2 || trimmed[0] != '[' || trimmed[^1] != ']') return node;
        var pm = ArmParameterExprRegex().Match(trimmed);
        if (pm.Success && armParams is not null && armParams.TryGetValue(pm.Groups["name"].Value, out var rp)) return ResolveArmNode(rp, armParams, armVars, depth + 1);
        var vm = ArmVariableExprRegex().Match(trimmed);
        if (vm.Success && armVars is not null && armVars.TryGetValue(vm.Groups["name"].Value, out var rv))
        {
            var propPath = vm.Groups["prop"].Value;
            if (!string.IsNullOrWhiteSpace(propPath) && rv is JsonObject varObj)
            {
                JsonNode? cur = varObj;
                foreach (var seg in propPath.Split('.', StringSplitOptions.RemoveEmptyEntries))
                    if (cur is JsonObject co && co.TryGetPropertyValue(seg, out var next)) cur = next; else { cur = null; break; }
                if (cur is not null) return ResolveArmNode(cur, armParams, armVars, depth + 1);
            }
            return ResolveArmNode(rv, armParams, armVars, depth + 1);
        }
        // "[[text]" is how a template writes the literal "[text]"
        return armParams is not null && trimmed.StartsWith("[[", StringComparison.Ordinal) ? JsonValue.Create(trimmed[1..]) : node;
    }

    private static string? GetJsonStr(JsonNode? node, Dictionary<string, JsonNode?>? p, Dictionary<string, JsonNode?>? v) =>
        ResolveArmNode(node, p, v) is not JsonValue val ? null : val.TryGetValue<string>(out var s) ? s : val.TryGetValue<bool>(out var b) ? (b ? "true" : "false") : val.TryGetValue<int>(out var i) ? i.ToString(CultureInfo.InvariantCulture) : val.TryGetValue<long>(out var l) ? l.ToString(CultureInfo.InvariantCulture) : val.ToString();
    private static bool GetJsonBool(JsonNode? node, bool def, Dictionary<string, JsonNode?>? p, Dictionary<string, JsonNode?>? v) =>
        GetJsonStr(node, p, v) is not { } s || s.TrimStart().StartsWith('[') ? def : DroverInternal.ReadFlag(s, node!.GetPropertyName(), def);
    private static int GetJsonInt(JsonNode? node, int def, Dictionary<string, JsonNode?>? p, Dictionary<string, JsonNode?>? v) =>
        ResolveArmNode(node, p, v) is JsonValue val ? (val.TryGetValue<int>(out var i) ? i : val.TryGetValue<long>(out var l) && l is >= int.MinValue and <= int.MaxValue ? (int)l : val.TryGetValue<string>(out var s) && int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var pi) ? pi : def) : def;

    private static string? IdFormula(string? rawName) =>
        !string.IsNullOrWhiteSpace(rawName) && ExtractArmResourceLeafName(rawName) is null ? rawName.Trim().Split('/')[^1] : null;

    internal static string? ExtractArmResourceLeafName(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName)) return null;
        var t = rawName.Trim();
        if (t[0] == '[' && t[^1] == ']')
        {
            var m = ArmConcatTailRegex().Match(t);
            if (!m.Success) return null;
            var tail = m.Groups["tail"].Value.Trim('/');
            var sl = tail.LastIndexOf('/');
            return sl >= 0 && sl < tail.Length - 1 ? tail[(sl + 1)..] : tail;
        }
        var idx = t.LastIndexOf('/');
        return idx >= 0 && idx < t.Length - 1 ? t[(idx + 1)..] : t;
    }

    [GeneratedRegex(@"^(?<k>[A-Za-z0-9_]+)\s*:\s*(?<v>.+)$")] private static partial Regex KqlMetaRegex();
    [GeneratedRegex(@"^//\s*Example:\s*(?<title>.+)$", RegexOptions.IgnoreCase)] private static partial Regex KqlExampleHeadingRegex();
    [GeneratedRegex(@"^//\s*name\s*:\s*(?<name>.+)$", RegexOptions.IgnoreCase)] private static partial Regex KqlNameLineRegex();
    [GeneratedRegex(@"\bT\d{4}(?:\.\d{3})?\b", RegexOptions.IgnoreCase)] private static partial Regex MitreTechniqueExtractRegex();
    [GeneratedRegex(@"^\[\s*parameters\(\s*'?(?<name>[^')]+)'?\s*\)\s*\]$", RegexOptions.IgnoreCase)] private static partial Regex ArmParameterExprRegex();
    [GeneratedRegex(@"^\[\s*variables\(\s*'?(?<name>[^')]+)'?\s*\)(?:\.(?<prop>[A-Za-z0-9_.]+))?\s*\]$", RegexOptions.IgnoreCase)] private static partial Regex ArmVariableExprRegex();
    [GeneratedRegex(@"'/(?<tail>[^']+)'\s*\)\s*\]$", RegexOptions.IgnoreCase)] private static partial Regex ArmConcatTailRegex();
}
