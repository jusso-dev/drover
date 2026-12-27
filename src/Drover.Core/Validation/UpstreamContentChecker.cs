using System.Text.RegularExpressions;
using Drover.Core.Models;

namespace Drover.Core.Validation;

/// <summary>One upstream rule's verdict.</summary>
public sealed record UpstreamRuleVerdict(string RuleId, string DisplayName, string? SourcePath, string? TemplateVersion, bool Blocking, List<ValidationIssue> Issues);

/// <summary>
/// Quality gate for vendor content (Content Hub templates, an Azure/Azure-Sentinel checkout) before it reaches a workspace.
/// Compiles every query against the workspace schema and classifies each finding:
/// <list type="bullet">
/// <item><b>Error / blocking</b>: the query cannot run here (unknown column, case mismatch, syntax error, Sentinel+XDR join on GCC).</item>
/// <item><b>Warning</b>: the table is not ingested in this workspace, so the rule would be silently blind (not broken).</item>
/// </list>
/// Rules with blocking findings go to the skip list that <c>plan</c>, <c>apply</c> and <c>templates upgrade</c> honour.
/// </summary>
public static partial class UpstreamContentChecker
{
    /// <summary>Defender XDR advanced-hunting tables. Joining these with Sentinel tables fails in GCC (Azure/Azure-Sentinel#15066).</summary>
    public static readonly HashSet<string> DefenderXdrTables = new(StringComparer.OrdinalIgnoreCase)
    {
        "AlertEvidence", "AlertInfo", "BehaviorEntities", "BehaviorInfo", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents",
        "DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceProcessEvents", "DeviceRegistryEvents",
        "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities", "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents", "EmailUrlInfo",
        "IdentityDirectoryEvents", "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents", "ExposureGraphEdges", "ExposureGraphNodes"
    };

    public sealed class Options
    {
        /// <summary>Workspace is in a GCC / GCC-M environment where Sentinel and Defender XDR tables cannot be combined.</summary>
        public bool Gcc { get; set; }
        /// <summary>Report "table not ingested" as an error instead of a warning.</summary>
        public bool StrictTables { get; set; }
        /// <summary>Workspace function aliases (KQL parsers / saved functions). Names here are not missing tables.</summary>
        public HashSet<string> Functions { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Function aliases defined in the workspace (saved-search parsers). Empty when they cannot be read.</summary>
    public static async Task<HashSet<string>> ListFunctionsAsync(Client.ISentinelClient client, CancellationToken ct = default)
    {
        try { return (await client.ListParsersAsync(ct)).Select(p => p.FunctionAlias).Where(a => !string.IsNullOrWhiteSpace(a)).ToHashSet(StringComparer.OrdinalIgnoreCase); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return new(StringComparer.OrdinalIgnoreCase); }
    }

    public static List<UpstreamRuleVerdict> Check(IEnumerable<AnalyticRuleDefinition> rules, WorkspaceSchemaCache? schema, Options? options = null)
    {
        options ??= new();
        if (schema is { Tables.Count: 0 }) schema = null; // an empty export means "unknown", not "no tables"
        var validator = new ContentValidator { SchemaCache = schema };
        Dictionary<string, List<string>>? known = null;
        if (schema is not null)
        {
            known = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in schema.Tables) known[t.Name] = t.Columns.Select(c => c.Name).ToList();
        }
        var verdicts = new List<UpstreamRuleVerdict>();
        foreach (var rule in rules)
        {
            var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
            var issues = new List<ValidationIssue>();
            var deps = KqlDependencyExtractor.Extract(rule.Query);
            // Parsers called by bare name (ZPAEvent) parse as tables; built-in _Im_/_ASim_ parsers are always present.
            bool IsFunction(string n) => options.Functions.Contains(n) || n.StartsWith("_Im_", StringComparison.OrdinalIgnoreCase) || n.StartsWith("_ASim_", StringComparison.OrdinalIgnoreCase);
            var remoteOnly = deps.RemoteOnlyTables.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var missingTables = known is null ? [] : deps.Tables.Where(t => !remoteOnly.Contains(t) && !IsFunction(t) && (t.EndsWith('*') ? !known.Keys.Any(k => k.StartsWith(t[..^1], StringComparison.Ordinal)) : !known.ContainsKey(t))).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var usesFunctions = deps.Functions.Count > 0 || deps.Tables.Any(IsFunction);

            // A rule over an un-ingested table cannot be compiled against this schema; validate it schema-free so syntax errors still surface.
            var report = missingTables.Count > 0 ? new ContentValidator().ValidateAnalyticRule(rule) : validator.ValidateAnalyticRule(rule);
            foreach (var i in report.Issues)
            {
                if (i.Severity == ValidationSeverity.Info) continue;
                // The schema holds tables only, so anything downstream of a workspace function (its name, its output columns)
                // looks unresolved. Those are not proof the rule is broken: report them, but never block on them.
                var severity = usesFunctions && i.Severity == ValidationSeverity.Error && i.Code == "DR-KQL-006" && !IsColumnOfKnownTable(i.Message, deps.Tables, known) ? ValidationSeverity.Warning : i.Severity;
                var msg = Hint(i.Message, deps.Tables, known);
                if (severity != i.Severity) msg += " (not blocking: the query calls a workspace function whose output Drover cannot see)";
                issues.Add(i with { Severity = severity, Message = msg });
            }
            foreach (var t in missingTables)
                issues.Add(new(options.StrictTables ? ValidationSeverity.Error : ValidationSeverity.Warning, "DR-UP-001", "AnalyticRule", name,
                    $"Table '{t}' does not exist in this workspace. The rule would deploy but never fire until its connector is installed.", rule.SourcePath));
            if (options.Gcc && deps.Tables.Any(DefenderXdrTables.Contains) && deps.Tables.Any(t => !DefenderXdrTables.Contains(t) && !t.Equals("ThreatIntelIndicators", StringComparison.OrdinalIgnoreCase) && !t.Equals("ThreatIntelligenceIndicator", StringComparison.OrdinalIgnoreCase) && !t.Equals("Watchlist", StringComparison.OrdinalIgnoreCase)))
                issues.Add(new(ValidationSeverity.Error, "DR-UP-002", "AnalyticRule", name,
                    $"Joins Defender XDR tables ({string.Join(", ", deps.Tables.Where(DefenderXdrTables.Contains))}) with Sentinel tables. Not supported in GCC environments.", rule.SourcePath));
            verdicts.Add(new(rule.ResolveRuleId(), name, rule.SourcePath, rule.TemplateVersion, issues.Any(i => i.Severity == ValidationSeverity.Error), issues));
        }
        return verdicts;
    }

    /// <summary>
    /// True when an "unknown name" error is a case-mismatch of a column on a table the query reads directly. That is a real bug
    /// even in a query that also calls a workspace function, so it stays blocking.
    /// </summary>
    internal static bool IsColumnOfKnownTable(string message, IReadOnlyList<string> tables, Dictionary<string, List<string>>? known)
    {
        if (known is null || UnknownNameRegex().Match(message) is not { Success: true } m) return false;
        var bad = m.Groups[1].Value;
        return tables.Any(t => known.TryGetValue(t, out var cols) && cols.Any(c => c.Equals(bad, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>Adds a case-only "did you mean" hint when an unknown name differs from a real column only by case (AccountUPN vs AccountUpn).</summary>
    internal static string Hint(string message, IReadOnlyList<string> tables, Dictionary<string, List<string>>? known)
    {
        if (known is null) return message;
        var m = UnknownNameRegex().Match(message);
        if (!m.Success) return message;
        var bad = m.Groups[1].Value;
        foreach (var t in tables)
            if (known.TryGetValue(t, out var cols) && cols.FirstOrDefault(c => c.Equals(bad, StringComparison.OrdinalIgnoreCase) && !c.Equals(bad, StringComparison.Ordinal)) is { } fix)
                return $"{message} Did you mean '{fix}' ({t})? KQL column names are case-sensitive.";
        return message;
    }

    /// <summary>Skip list file: one rule id per line, '#' comments carry the reason. Plan / apply / templates upgrade honour it.</summary>
    public static string RenderSkipList(IEnumerable<UpstreamRuleVerdict> verdicts) =>
        "# Drover upstream skip list: rules that failed 'drover lint --upstream'. Remove a line once the rule is fixed.\n" +
        string.Concat(verdicts.Where(v => v.Blocking).OrderBy(v => v.DisplayName, StringComparer.OrdinalIgnoreCase)
            .Select(v => $"{v.RuleId}  # {v.DisplayName.Replace('\r', ' ').Replace('\n', ' ')}: {v.Issues.FirstOrDefault(i => i.Severity == ValidationSeverity.Error)?.Code ?? "ERROR"}\n"));

    public static HashSet<string> LoadSkipList(string path) =>
        File.ReadLines(path).Select(l => { var i = l.IndexOf('#'); return (i >= 0 ? l[..i] : l).Trim(); }).Where(l => l.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);

    [GeneratedRegex(@"The name '([^']+)' does not refer to any known column")] private static partial Regex UnknownNameRegex();
}
