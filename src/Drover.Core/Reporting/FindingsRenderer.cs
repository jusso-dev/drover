using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Drover.Core.Services;

namespace Drover.Core.Reporting;

/// <summary>
/// Shared output for audit-style commands (cutover audit, ingestion watchdog, fleet): a prioritised Markdown fix list, SARIF 2.1.0
/// for code-scanning UIs, and a CI exit code driven by a severity threshold.
/// </summary>
public static class FindingsRenderer
{
    public static IEnumerable<DoctorFinding> Ordered(IEnumerable<DoctorFinding> findings) =>
        findings.OrderBy(f => f.EffectivePriority).ThenBy(f => SeverityRank(f.Severity)).ThenBy(f => f.Workspace, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Code, StringComparer.Ordinal).ThenBy(f => f.Subject, StringComparer.OrdinalIgnoreCase);

    public static int SeverityRank(string severity) => severity switch { "Error" => 0, "Warning" => 1, _ => 2 };

    /// <summary>Exit 2 when any finding is at or above <paramref name="failOn"/> (error|warning|info|none), else 0.</summary>
    public static int ExitCode(IEnumerable<DoctorFinding> findings, string failOn = "error")
    {
        var threshold = failOn.ToLowerInvariant() switch { "none" => -1, "info" => 2, "warning" => 1, "error" => 0, _ => throw new ArgumentException($"--fail-on must be error, warning, info or none (got '{failOn}').") };
        return threshold >= 0 && findings.Any(f => SeverityRank(f.Severity) <= threshold) ? 2 : 0;
    }

    public static string RenderMarkdown(string title, IEnumerable<DoctorFinding> findings, IEnumerable<string>? notes = null)
    {
        var list = Ordered(findings).ToList();
        var sb = new StringBuilder($"## {title}\n\n");
        sb.AppendLine($"{list.Count(f => f.Severity == "Error")} error(s), {list.Count(f => f.Severity == "Warning")} warning(s), {list.Count(f => f.Severity == "Info")} info.\n");
        if (list.Count > 0)
        {
            var multiWs = list.Any(f => f.Workspace is not null);
            sb.AppendLine(multiWs ? "| # | P | Severity | Code | Workspace | Subject | Finding | Fix |" : "| # | P | Severity | Code | Subject | Finding | Fix |");
            sb.AppendLine(multiWs ? "|---:|---:|---|---|---|---|---|---|" : "|---:|---:|---|---|---|---|---|");
            var i = 0;
            foreach (var f in list)
            {
                var fix = Cell(f.Fix) + (f.PatchFile is null ? "" : $" (patch: `{Cell(f.PatchFile)}`)");
                sb.AppendLine(multiWs
                    ? $"| {++i} | {f.EffectivePriority} | {f.Severity} | {f.Code} | {Cell(f.Workspace)} | {Cell(f.Area)}/{Cell(f.Subject)} | {Cell(f.Message)} | {fix} |"
                    : $"| {++i} | {f.EffectivePriority} | {f.Severity} | {f.Code} | {Cell(f.Area)}/{Cell(f.Subject)} | {Cell(f.Message)} | {fix} |");
            }
        }
        foreach (var n in notes ?? []) sb.AppendLine().Append("> ").AppendLine(n);
        return sb.ToString();
    }

    private static string Cell(string? s) => (s ?? "").Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    /// <summary>SARIF 2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html). One rule per finding code.</summary>
    public static string RenderSarif(string toolName, string toolVersion, IEnumerable<DoctorFinding> findings)
    {
        var list = Ordered(findings).ToList();
        var rules = new JsonArray();
        foreach (var g in list.GroupBy(f => f.Code, StringComparer.Ordinal))
        {
            var first = g.First();
            var rule = new JsonObject { ["id"] = g.Key, ["name"] = g.Key, ["shortDescription"] = new JsonObject { ["text"] = first.Area }, ["defaultConfiguration"] = new JsonObject { ["level"] = Level(first.Severity) } };
            if (first.DocUrl is not null) rule["helpUri"] = first.DocUrl;
            rules.Add(rule);
        }
        var results = new JsonArray();
        foreach (var f in list)
        {
            var r = new JsonObject
            {
                ["ruleId"] = f.Code, ["level"] = Level(f.Severity),
                ["message"] = new JsonObject { ["text"] = $"{f.Area}/{f.Subject}: {f.Message}{(f.Fix is null ? "" : $" Fix: {f.Fix}")}" },
                ["properties"] = new JsonObject { ["priority"] = f.EffectivePriority, ["area"] = f.Area, ["subject"] = f.Subject }
            };
            if (f.Workspace is not null) ((JsonObject)r["properties"]!)["workspace"] = f.Workspace;
            var uri = f.SourcePath ?? $"sentinel/{Uri.EscapeDataString(f.Workspace ?? "workspace")}/{Uri.EscapeDataString(f.Area)}/{Uri.EscapeDataString(f.Subject)}";
            r["locations"] = new JsonArray(new JsonObject { ["physicalLocation"] = new JsonObject { ["artifactLocation"] = new JsonObject { ["uri"] = uri.Replace('\\', '/') } } });
            // Stable across runs so code-scanning UIs track a finding instead of re-opening it.
            r["partialFingerprints"] = new JsonObject { ["droverFinding/v1"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes($"{f.Code}|{f.Workspace}|{f.Area}|{f.Subject}")))[..32].ToLowerInvariant() };
            results.Add(r);
        }
        var sarif = new JsonObject
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json", ["version"] = "2.1.0",
            ["runs"] = new JsonArray(new JsonObject
            {
                ["tool"] = new JsonObject { ["driver"] = new JsonObject { ["name"] = toolName, ["version"] = toolVersion, ["informationUri"] = "https://github.com/jusso-dev/drover", ["rules"] = rules } },
                ["results"] = results
            })
        };
        return sarif.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    private static string Level(string severity) => severity switch { "Error" => "error", "Warning" => "warning", _ => "note" };
}
