using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Drover.Core.Models;
using Drover.Core.Validation;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Services;

/// <summary>
/// Local, offline Azure Monitor Data Collection Rule (DCR) ingestion-time KQL transformation validator and simulator.
/// Validates against Azure Monitor's restricted ingestion-time KQL subset, runs row-by-row transformations on sample JSON/JSONL events,
/// checks for silently dropped columns required by active Sentinel rules, and projects monthly/annual Log Analytics cost savings.
/// </summary>
public static partial class DcrSimulatorService
{
    private const double DaysPerMonth = 30.4375;

    /// <summary>Operators rejected by Azure Monitor ingestion-time DCR transformations.</summary>
    private static readonly HashSet<string> DisallowedOperators = new(StringComparer.OrdinalIgnoreCase)
    {
        "summarize", "join", "union", "sort", "order", "top", "take", "limit", "distinct",
        "evaluate", "mv-expand", "mv-apply", "make-series", "render", "lookup", "search",
        "find", "fork", "facet", "sample", "getschema", "serialize", "scan", "datatable",
        "externaldata", "invoke", "reduce", "top-nested", "top-hitters"
    };

    /// <summary>Functions unavailable in Azure Monitor ingestion-time DCR transformations.</summary>
    private static readonly HashSet<string> DisallowedFunctions = new(StringComparer.OrdinalIgnoreCase)
    {
        "_GetWatchlist", "externaldata", "workspace", "app", "resource", "ago",
        "toscalar", "prev", "next", "row_number", "row_cumsum", "ingestion_time"
    };

    public static DcrSimulationReport SimulateFromDcrFile(
        string dcrJsonPath,
        string sampleEventsPath,
        double pricePerGb = 5.42,
        double? assumedGbPerDay = null,
        DroverBundle? bundle = null,
        WorkspaceSchemaCache? schema = null)
    {
        var dcrText = File.ReadAllText(dcrJsonPath);
        var dcrDoc = JsonNode.Parse(dcrText) as JsonObject
            ?? throw new InvalidDataException($"DCR file '{dcrJsonPath}' is not a valid JSON object.");
        var events = LoadSampleEvents(sampleEventsPath);
        return SimulateDcrDocument(Path.GetFileName(dcrJsonPath), dcrDoc, events, pricePerGb, assumedGbPerDay, bundle, schema);
    }

    public static DcrSimulationReport SimulateTransformKql(
        string transformKql,
        string targetTable,
        List<JsonObject> sampleEvents,
        double pricePerGb = 5.42,
        double? assumedGbPerDay = null,
        DroverBundle? bundle = null,
        WorkspaceSchemaCache? schema = null)
    {
        var res = SimulateFlow("inline", $"Microsoft-{targetTable}", targetTable, transformKql, sampleEvents, pricePerGb, assumedGbPerDay, bundle, schema);
        return new DcrSimulationReport("inline-kql", DateTimeOffset.UtcNow, pricePerGb, assumedGbPerDay, [res]);
    }

    public static DcrSimulationReport SimulateDcrDocument(
        string sourceName,
        JsonObject dcrDoc,
        List<JsonObject> sampleEvents,
        double pricePerGb = 5.42,
        double? assumedGbPerDay = null,
        DroverBundle? bundle = null,
        WorkspaceSchemaCache? schema = null)
    {
        var props = dcrDoc["properties"] as JsonObject ?? dcrDoc;
        var dataFlows = props["dataFlows"] as JsonArray ?? [];
        var results = new List<DcrFlowSimulationResult>();
        var idx = 0;
        foreach (var node in dataFlows.OfType<JsonObject>())
        {
            idx++;
            var transform = node["transformKql"]?.GetValue<string>() ?? "source";
            var outputStream = node["outputStream"]?.GetValue<string>()
                ?? (node["streams"] as JsonArray)?.FirstOrDefault()?.GetValue<string>()
                ?? "Custom-Table_CL";
            var table = StreamToTableName(outputStream);
            var flowName = $"dataFlow[{idx}] ({table})";
            results.Add(SimulateFlow(flowName, outputStream, table, transform, sampleEvents, pricePerGb, assumedGbPerDay, bundle, schema));
        }

        if (results.Count == 0)
            throw new InvalidDataException($"DCR '{sourceName}' has no 'properties.dataFlows' entries to simulate.");

        return new DcrSimulationReport(sourceName, DateTimeOffset.UtcNow, pricePerGb, assumedGbPerDay, results);
    }

    public static List<JsonObject> LoadSampleEvents(string path)
    {
        var text = File.ReadAllText(path).Trim();
        if (string.IsNullOrEmpty(text)) return [];
        if (text.StartsWith('['))
        {
            var arr = JsonNode.Parse(text) as JsonArray
                ?? throw new InvalidDataException($"Sample file '{path}' starts with '[' but is not a valid JSON array.");
            return arr.OfType<JsonObject>().Select(o => (JsonObject)o.DeepClone()).ToList();
        }
        if (text.StartsWith('{') && !text.Contains('\n'))
        {
            var single = JsonNode.Parse(text) as JsonObject
                ?? throw new InvalidDataException($"Sample file '{path}' is not a valid JSON object.");
            return [single];
        }

        // JSONL / NDJSON
        var list = new List<JsonObject>();
        var lineNo = 0;
        foreach (var raw in text.Split('\n'))
        {
            lineNo++;
            var line = raw.Trim();
            if (string.IsNullOrEmpty(line)) continue;
            if (JsonNode.Parse(line) is JsonObject obj) list.Add(obj);
            else throw new InvalidDataException($"Sample JSONL '{path}' line {lineNo} is not a JSON object.");
        }
        return list;
    }

    public static List<DcrValidationIssue> ValidateDcrKql(string flowName, string transformKql)
    {
        var issues = new List<DcrValidationIssue>();
        if (string.IsNullOrWhiteSpace(transformKql))
        {
            issues.Add(new("Error", "DR-DCR-002", flowName, "transformKql is empty; Azure Monitor expects at least 'source'.", "Set transformKql to 'source' or a valid pipeline starting with 'source | ...'."));
            return issues;
        }

        var code = KustoCode.Parse(transformKql);
        foreach (var d in code.GetSyntaxDiagnostics())
            issues.Add(new("Error", "DR-DCR-001", flowName, $"KQL syntax error (pos {d.Start}): {d.Message}"));

        var trimmed = StripLeadingComments(transformKql).TrimStart();
        if (!trimmed.StartsWith("source", StringComparison.OrdinalIgnoreCase) ||
            (trimmed.Length > 6 && (char.IsLetterOrDigit(trimmed[6]) || trimmed[6] == '_')))
        {
            issues.Add(new("Error", "DR-DCR-002", flowName,
                "Ingestion-time DCR transformation must begin with the virtual table 'source'.",
                "Start the transform with 'source | ...'."));
        }

        // Check pipeline operators via AST
        foreach (var op in code.Syntax.GetDescendants<QueryOperator>())
        {
            var kw = op.GetFirstToken()?.Text ?? "";
            if (DisallowedOperators.Contains(kw))
            {
                issues.Add(new("Error", "DR-DCR-003", flowName,
                    $"Operator '{kw}' is not supported in Azure Monitor ingestion-time DCR transformations (row-by-row processing only).",
                    $"Remove '{kw}' from transformKql; use only where, extend, project, project-away, project-keep, project-rename, or parse."));
            }
        }

        // Check disallowed functions via AST
        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var fn = call.Name.SimpleName;
            if (DisallowedFunctions.Contains(fn))
            {
                issues.Add(new("Error", "DR-DCR-004", flowName,
                    $"Function '{fn}()' is not supported in Azure Monitor ingestion-time DCR transformations.",
                    $"Replace '{fn}()' with a supported scalar function (e.g. now(), todatetime(), parse_json(), extract())."));
            }
        }

        return issues;
    }

    private static DcrFlowSimulationResult SimulateFlow(
        string flowName,
        string outputStream,
        string targetTable,
        string transformKql,
        List<JsonObject> sampleEvents,
        double pricePerGb,
        double? assumedGbPerDay,
        DroverBundle? bundle,
        WorkspaceSchemaCache? schema)
    {
        var issues = ValidateDcrKql(flowName, transformKql);
        var inputBytes = sampleEvents.Sum(e => (long)Encoding.UTF8.GetByteCount(e.ToJsonString()));
        var inputCols = sampleEvents.SelectMany(e => e.Select(kv => kv.Key)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

        var stages = ParsePipelineStages(transformKql);
        var outputRows = new List<JsonObject>();

        if (!issues.Any(i => i.Severity == "Error"))
        {
            foreach (var raw in sampleEvents)
            {
                var row = (JsonObject)raw.DeepClone();
                var keep = true;
                foreach (var stage in stages)
                {
                    if (!ApplyStage(stage, row)) { keep = false; break; }
                }
                if (keep) outputRows.Add(row);
            }
        }

        var outputBytes = outputRows.Sum(e => (long)Encoding.UTF8.GetByteCount(e.ToJsonString()));
        var outputCols = outputRows.SelectMany(e => e.Select(kv => kv.Key)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        var droppedCols = inputCols.Where(c => !outputCols.Contains(c, StringComparer.OrdinalIgnoreCase)).ToList();

        // Check TimeGenerated preservation
        if (outputRows.Count > 0 && !outputCols.Contains("TimeGenerated", StringComparer.OrdinalIgnoreCase))
        {
            issues.Add(new("Warning", "DR-DCR-005", flowName,
                "Transformed output does not include 'TimeGenerated'. Azure Monitor requires TimeGenerated on destination tables.",
                "Preserve TimeGenerated in project or add '| extend TimeGenerated = now()'."));
        }

        // Cross-check dropped columns against active Sentinel rules in bundle
        var brokenRules = new List<string>();
        if (bundle is not null && droppedCols.Count > 0)
        {
            var droppedSet = droppedCols.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var r in bundle.AnalyticRules.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Query)))
            {
                var deps = KqlDependencyExtractor.Extract(r.Query);
                if (!deps.Tables.Contains(targetTable, StringComparer.OrdinalIgnoreCase)) continue;
                var usedNames = KqlDependencyExtractor.ExtractNames(r.Query);
                var hitCols = usedNames.Where(droppedSet.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (hitCols.Count > 0)
                {
                    brokenRules.Add($"{r.DisplayName} (needs {string.Join(", ", hitCols)})");
                    issues.Add(new("Error", "DR-DCR-010", flowName,
                        $"DCR transformation drops column(s) [{string.Join(", ", hitCols)}] on '{targetTable}', which enabled rule '{r.DisplayName}' reads.",
                        "Keep those columns in project / remove them from project-away before deploying this DCR."));
                }
            }
        }

        // Also warn if schema exists and transformed columns do not exist in destination table
        if (schema is not null && outputRows.Count > 0)
        {
            var tableSchema = schema.Tables.FirstOrDefault(t => t.Name.Equals(targetTable, StringComparison.OrdinalIgnoreCase));
            if (tableSchema is not null)
            {
                var schemaCols = tableSchema.Columns.Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var unknownOut = outputCols.Where(c => !schemaCols.Contains(c)).ToList();
                if (unknownOut.Count > 0)
                {
                    issues.Add(new("Warning", "DR-DCR-011", flowName,
                        $"Output contains column(s) not in '{targetTable}' schema: {string.Join(", ", unknownOut)}. Azure Monitor silently discards unmapped output columns.",
                        "Drop unmapped columns with project/project-away or add them to the custom table schema."));
                }
            }
        }

        var byteRed = inputBytes > 0 ? Math.Round((1.0 - (double)outputBytes / inputBytes) * 100.0, 2) : 0;
        var rowRed = sampleEvents.Count > 0 ? Math.Round((1.0 - (double)outputRows.Count / sampleEvents.Count) * 100.0, 2) : 0;

        double? monthlySavings = null, annualSavings = null;
        if (assumedGbPerDay is > 0 && byteRed > 0)
        {
            var savedGbDay = assumedGbPerDay.Value * (byteRed / 100.0);
            monthlySavings = Math.Round(savedGbDay * DaysPerMonth * pricePerGb, 2);
            annualSavings = Math.Round(monthlySavings.Value * 12.0, 2);
        }

        return new DcrFlowSimulationResult(
            flowName,
            outputStream,
            targetTable,
            transformKql,
            !issues.Any(i => i.Severity == "Error"),
            sampleEvents.Count,
            outputRows.Count,
            sampleEvents.Count - outputRows.Count,
            inputBytes,
            outputBytes,
            byteRed,
            rowRed,
            inputCols,
            outputCols,
            droppedCols,
            brokenRules,
            monthlySavings,
            annualSavings,
            issues,
            outputRows.Take(5).ToList());
    }

    // ---------------- Lightweight deterministic KQL transform executor ----------------

    private sealed record PipeStage(string Kind, string Body);

    private static List<PipeStage> ParsePipelineStages(string kql)
    {
        var parts = SplitTopLevel(StripComments(kql), '|');
        var stages = new List<PipeStage>();
        foreach (var raw in parts.Skip(1))
        {
            var s = raw.Trim();
            if (string.IsNullOrEmpty(s)) continue;
            var m = StageHeadRegex().Match(s);
            if (!m.Success) continue;
            stages.Add(new PipeStage(m.Groups[1].Value.ToLowerInvariant(), s[m.Length..].Trim()));
        }
        return stages;
    }

    private static bool ApplyStage(PipeStage stage, JsonObject row)
    {
        switch (stage.Kind)
        {
            case "where":
                return EvaluatePredicate(stage.Body, row);

            case "extend":
                foreach (var assign in SplitTopLevel(stage.Body, ','))
                {
                    var eq = IndexOfTopLevelEquals(assign);
                    if (eq <= 0) continue;
                    var col = assign[..eq].Trim();
                    var expr = assign[(eq + 1)..].Trim();
                    SetPropCaseInsensitive(row, col, EvaluateScalar(expr, row));
                }
                return true;

            case "project":
            case "project-keep":
                {
                    var kept = new JsonObject();
                    foreach (var item in SplitTopLevel(stage.Body, ','))
                    {
                        var trimmed = item.Trim();
                        if (string.IsNullOrEmpty(trimmed)) continue;
                        var eq = IndexOfTopLevelEquals(trimmed);
                        if (eq > 0)
                        {
                            var col = trimmed[..eq].Trim();
                            var expr = trimmed[(eq + 1)..].Trim();
                            kept[col] = EvaluateScalar(expr, row);
                        }
                        else
                        {
                            var existing = GetPropCaseInsensitive(row, trimmed, out var actualKey);
                            if (actualKey is not null) kept[actualKey] = existing?.DeepClone();
                        }
                    }
                    row.Clear();
                    foreach (var (k, v) in kept) row[k] = v?.DeepClone();
                    return true;
                }

            case "project-away":
                {
                    var patterns = SplitTopLevel(stage.Body, ',').Select(p => p.Trim()).Where(p => p.Length > 0).ToList();
                    var toRemove = row.Select(kv => kv.Key).Where(k => patterns.Any(p => WildcardMatch(k, p))).ToList();
                    foreach (var k in toRemove) row.Remove(k);
                    return true;
                }

            case "project-rename":
                foreach (var assign in SplitTopLevel(stage.Body, ','))
                {
                    var eq = IndexOfTopLevelEquals(assign);
                    if (eq <= 0) continue;
                    var newName = assign[..eq].Trim();
                    var oldName = assign[(eq + 1)..].Trim();
                    var val = GetPropCaseInsensitive(row, oldName, out var actualKey);
                    if (actualKey is not null)
                    {
                        var clone = val?.DeepClone();
                        row.Remove(actualKey);
                        row[newName] = clone;
                    }
                }
                return true;

            default:
                return true;
        }
    }

    private static bool EvaluatePredicate(string expr, JsonObject row)
    {
        expr = TrimOuterParens(expr.Trim());
        var orParts = SplitLogical(expr, "or");
        if (orParts.Count > 1) return orParts.Any(p => EvaluatePredicate(p, row));
        var andParts = SplitLogical(expr, "and");
        if (andParts.Count > 1) return andParts.All(p => EvaluatePredicate(p, row));

        if (expr.StartsWith("not(", StringComparison.OrdinalIgnoreCase) && expr.EndsWith(')'))
            return !EvaluatePredicate(expr[4..^1], row);

        // isnotempty(Col) / isempty(Col)
        var fnM = UnaryBoolFnRegex().Match(expr);
        if (fnM.Success)
        {
            var fn = fnM.Groups[1].Value.ToLowerInvariant();
            var val = ScalarToString(EvaluateScalar(fnM.Groups[2].Value.Trim(), row));
            return fn == "isnotempty" ? !string.IsNullOrEmpty(val) : string.IsNullOrEmpty(val);
        }

        // Col in (...) / Col !in (...) / in~ / !in~
        var inM = InOperatorRegex().Match(expr);
        if (inM.Success)
        {
            var lhs = ScalarToString(EvaluateScalar(inM.Groups[1].Value.Trim(), row)) ?? "";
            var op = inM.Groups[2].Value.ToLowerInvariant();
            var negated = op.StartsWith('!');
            var ci = op.EndsWith('~');
            var cmp = ci ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var items = SplitTopLevel(inM.Groups[3].Value, ',').Select(x => ScalarToString(EvaluateScalar(x.Trim(), row)) ?? "").ToList();
            var found = items.Any(it => string.Equals(lhs, it, cmp));
            return negated ? !found : found;
        }

        // Binary comparison
        var binM = BinaryComparisonRegex().Match(expr);
        if (binM.Success)
        {
            var lhsNode = EvaluateScalar(binM.Groups[1].Value.Trim(), row);
            var op = binM.Groups[2].Value.ToLowerInvariant();
            var rhsNode = EvaluateScalar(binM.Groups[3].Value.Trim(), row);
            var ls = ScalarToString(lhsNode) ?? "";
            var rs = ScalarToString(rhsNode) ?? "";
            return op switch
            {
                "==" => string.Equals(ls, rs, StringComparison.Ordinal),
                "!=" => !string.Equals(ls, rs, StringComparison.Ordinal),
                "=~" => string.Equals(ls, rs, StringComparison.OrdinalIgnoreCase),
                "!~" => !string.Equals(ls, rs, StringComparison.OrdinalIgnoreCase),
                "contains" => ls.Contains(rs, StringComparison.OrdinalIgnoreCase),
                "!contains" => !ls.Contains(rs, StringComparison.OrdinalIgnoreCase),
                "contains_cs" => ls.Contains(rs, StringComparison.Ordinal),
                "!contains_cs" => !ls.Contains(rs, StringComparison.Ordinal),
                "has" => ContainsWord(ls, rs, ignoreCase: true),
                "!has" => !ContainsWord(ls, rs, ignoreCase: true),
                "has_cs" => ContainsWord(ls, rs, ignoreCase: false),
                "!has_cs" => !ContainsWord(ls, rs, ignoreCase: false),
                "startswith" => ls.StartsWith(rs, StringComparison.OrdinalIgnoreCase),
                "!startswith" => !ls.StartsWith(rs, StringComparison.OrdinalIgnoreCase),
                "endswith" => ls.EndsWith(rs, StringComparison.OrdinalIgnoreCase),
                "!endswith" => !ls.EndsWith(rs, StringComparison.OrdinalIgnoreCase),
                ">" => TryNum(ls, out var a1) && TryNum(rs, out var b1) && a1 > b1,
                ">=" => TryNum(ls, out var a2) && TryNum(rs, out var b2) && a2 >= b2,
                "<" => TryNum(ls, out var a3) && TryNum(rs, out var b3) && a3 < b3,
                "<=" => TryNum(ls, out var a4) && TryNum(rs, out var b4) && a4 <= b4,
                _ => true
            };
        }

        // Boolean literal/column fallback
        var bStr = ScalarToString(EvaluateScalar(expr, row));
        return !string.IsNullOrEmpty(bStr) && !bStr.Equals("false", StringComparison.OrdinalIgnoreCase) && bStr != "0";
    }

    private static JsonNode? EvaluateScalar(string expr, JsonObject row)
    {
        expr = expr.Trim();
        if (expr.Length == 0) return null;

        // String literal
        if ((expr.StartsWith('"') && expr.EndsWith('"') && expr.Length >= 2) ||
            (expr.StartsWith('\'') && expr.EndsWith('\'') && expr.Length >= 2))
            return JsonValue.Create(expr[1..^1]);

        if (expr.Equals("true", StringComparison.OrdinalIgnoreCase)) return JsonValue.Create(true);
        if (expr.Equals("false", StringComparison.OrdinalIgnoreCase)) return JsonValue.Create(false);
        if (long.TryParse(expr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var lv)) return JsonValue.Create(lv);
        if (double.TryParse(expr, NumberStyles.Float, CultureInfo.InvariantCulture, out var dv)) return JsonValue.Create(dv);

        // Function call
        var openParen = expr.IndexOf('(');
        if (openParen > 0 && expr.EndsWith(')'))
        {
            var fn = expr[..openParen].Trim().ToLowerInvariant();
            var args = SplitTopLevel(expr[(openParen + 1)..^1], ',');
            return fn switch
            {
                "now" => JsonValue.Create(DateTimeOffset.UtcNow.ToString("O")),
                "tolower" when args.Count >= 1 => JsonValue.Create((ScalarToString(EvaluateScalar(args[0], row)) ?? "").ToLowerInvariant()),
                "toupper" when args.Count >= 1 => JsonValue.Create((ScalarToString(EvaluateScalar(args[0], row)) ?? "").ToUpperInvariant()),
                "tostring" when args.Count >= 1 => JsonValue.Create(ScalarToString(EvaluateScalar(args[0], row)) ?? ""),
                "toint" or "tolong" when args.Count >= 1 => long.TryParse(ScalarToString(EvaluateScalar(args[0], row)), NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? JsonValue.Create(n) : null,
                "todatetime" when args.Count >= 1 => JsonValue.Create(ScalarToString(EvaluateScalar(args[0], row)) ?? ""),
                "strcat" => JsonValue.Create(string.Concat(args.Select(a => ScalarToString(EvaluateScalar(a, row)) ?? ""))),
                "substring" when args.Count >= 2 => EvalSubstring(ScalarToString(EvaluateScalar(args[0], row)) ?? "", args, row),
                "iff" or "iif" when args.Count >= 3 => EvaluatePredicate(args[0], row) ? EvaluateScalar(args[1], row) : EvaluateScalar(args[2], row),
                "extract" when args.Count >= 3 => EvalExtract(args, row),
                "replace_regex" when args.Count >= 3 => EvalReplaceRegex(args, row),
                _ => null
            };
        }

        // Column lookup (case-insensitive)
        return GetPropCaseInsensitive(row, expr, out _)?.DeepClone();
    }

    private static JsonNode EvalSubstring(string text, List<string> args, JsonObject row)
    {
        if (!int.TryParse(ScalarToString(EvaluateScalar(args[1], row)), NumberStyles.Integer, CultureInfo.InvariantCulture, out var start) || start < 0 || start >= text.Length)
            return JsonValue.Create("");
        if (args.Count >= 3 && int.TryParse(ScalarToString(EvaluateScalar(args[2], row)), NumberStyles.Integer, CultureInfo.InvariantCulture, out var len))
            return JsonValue.Create(text.Substring(start, Math.Min(Math.Max(0, len), text.Length - start)));
        return JsonValue.Create(text[start..]);
    }

    private static JsonNode EvalExtract(List<string> args, JsonObject row)
    {
        var pat = ScalarToString(EvaluateScalar(args[0], row)) ?? "";
        var grp = int.TryParse(ScalarToString(EvaluateScalar(args[1], row)), out var g) ? g : 0;
        var src = ScalarToString(EvaluateScalar(args[2], row)) ?? "";
        try
        {
            var m = Regex.Match(src, pat, RegexOptions.None, TimeSpan.FromMilliseconds(200));
            return JsonValue.Create(m.Success && grp < m.Groups.Count ? m.Groups[grp].Value : "");
        }
        catch { return JsonValue.Create(""); }
    }

    private static JsonNode EvalReplaceRegex(List<string> args, JsonObject row)
    {
        var src = ScalarToString(EvaluateScalar(args[0], row)) ?? "";
        var pat = ScalarToString(EvaluateScalar(args[1], row)) ?? "";
        var rep = ScalarToString(EvaluateScalar(args[2], row)) ?? "";
        try { return JsonValue.Create(Regex.Replace(src, pat, rep, RegexOptions.None, TimeSpan.FromMilliseconds(200))); }
        catch { return JsonValue.Create(src); }
    }

    private static JsonNode? GetPropCaseInsensitive(JsonObject obj, string name, out string? actualKey)
    {
        foreach (var (k, v) in obj)
            if (k.Equals(name, StringComparison.OrdinalIgnoreCase)) { actualKey = k; return v; }
        actualKey = null;
        return null;
    }

    private static void SetPropCaseInsensitive(JsonObject obj, string name, JsonNode? val)
    {
        GetPropCaseInsensitive(obj, name, out var existing);
        if (existing is not null && !existing.Equals(name, StringComparison.Ordinal)) obj.Remove(existing);
        obj[name] = val;
    }

    private static string? ScalarToString(JsonNode? n) => n is null ? null : n is JsonValue v ? (v.TryGetValue<string>(out var s) ? s : v.ToJsonString().Trim('"')) : n.ToJsonString();
    private static bool TryNum(string s, out double d) => double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out d);

    private static bool ContainsWord(string text, string term, bool ignoreCase)
    {
        if (string.IsNullOrEmpty(term)) return true;
        var idx = text.IndexOf(term, ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        while (idx >= 0)
        {
            var leftOk = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            var end = idx + term.Length;
            var rightOk = end >= text.Length || !char.IsLetterOrDigit(text[end]);
            if (leftOk && rightOk) return true;
            idx = text.IndexOf(term, idx + 1, ignoreCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
        }
        return false;
    }

    private static bool WildcardMatch(string value, string pattern)
    {
        if (!pattern.Contains('*')) return value.Equals(pattern, StringComparison.OrdinalIgnoreCase);
        var regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
        return Regex.IsMatch(value, regex, RegexOptions.IgnoreCase);
    }

    private static string StreamToTableName(string stream)
    {
        if (stream.StartsWith("Microsoft-", StringComparison.OrdinalIgnoreCase)) return stream["Microsoft-".Length..];
        if (stream.StartsWith("Custom-", StringComparison.OrdinalIgnoreCase)) return stream["Custom-".Length..];
        return stream;
    }

    private static string StripLeadingComments(string kql)
    {
        var lines = kql.Split('\n');
        var i = 0;
        while (i < lines.Length && (string.IsNullOrWhiteSpace(lines[i]) || lines[i].TrimStart().StartsWith("//", StringComparison.Ordinal))) i++;
        return string.Join('\n', lines[i..]);
    }

    private static string StripComments(string kql) =>
        string.Join('\n', kql.Split('\n').Select(line =>
        {
            var inSingle = false; var inDouble = false;
            for (var i = 0; i < line.Length - 1; i++)
            {
                if (line[i] == '\'' && !inDouble) inSingle = !inSingle;
                else if (line[i] == '"' && !inSingle) inDouble = !inDouble;
                else if (!inSingle && !inDouble && line[i] == '/' && line[i + 1] == '/') return line[..i];
            }
            return line;
        }));

    private static List<string> SplitTopLevel(string input, char delimiter)
    {
        var result = new List<string>();
        var depth = 0; var inSingle = false; var inDouble = false; var start = 0;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '\'' && !inDouble) inSingle = !inSingle;
            else if (ch == '"' && !inSingle) inDouble = !inDouble;
            else if (!inSingle && !inDouble)
            {
                if (ch is '(' or '[') depth++;
                else if (ch is ')' or ']') depth = Math.Max(0, depth - 1);
                else if (ch == delimiter && depth == 0)
                {
                    result.Add(input[start..i]);
                    start = i + 1;
                }
            }
        }
        result.Add(input[start..]);
        return result;
    }

    private static List<string> SplitLogical(string input, string keyword)
    {
        var result = new List<string>();
        var depth = 0; var inSingle = false; var inDouble = false; var start = 0;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '\'' && !inDouble) inSingle = !inSingle;
            else if (ch == '"' && !inSingle) inDouble = !inDouble;
            else if (!inSingle && !inDouble)
            {
                if (ch == '(') depth++;
                else if (ch == ')') depth = Math.Max(0, depth - 1);
                else if (depth == 0 && i + keyword.Length <= input.Length &&
                         input.AsSpan(i, keyword.Length).Equals(keyword, StringComparison.OrdinalIgnoreCase))
                {
                    var leftBoundary = i == 0 || char.IsWhiteSpace(input[i - 1]) || input[i - 1] == ')';
                    var rightBoundary = i + keyword.Length == input.Length || char.IsWhiteSpace(input[i + keyword.Length]) || input[i + keyword.Length] == '(';
                    if (leftBoundary && rightBoundary)
                    {
                        result.Add(input[start..i].Trim());
                        start = i + keyword.Length;
                        i += keyword.Length - 1;
                    }
                }
            }
        }
        result.Add(input[start..].Trim());
        return result;
    }

    private static int IndexOfTopLevelEquals(string input)
    {
        var depth = 0; var inSingle = false; var inDouble = false;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (ch == '\'' && !inDouble) inSingle = !inSingle;
            else if (ch == '"' && !inSingle) inDouble = !inDouble;
            else if (!inSingle && !inDouble)
            {
                if (ch == '(') depth++;
                else if (ch == ')') depth = Math.Max(0, depth - 1);
                else if (ch == '=' && depth == 0 && (i == 0 || input[i - 1] is not ('!' or '<' or '>' or '=')) && (i + 1 >= input.Length || input[i + 1] is not ('=' or '~')))
                    return i;
            }
        }
        return -1;
    }

    private static string TrimOuterParens(string s)
    {
        while (s.StartsWith('(') && s.EndsWith(')'))
        {
            var depth = 0; var wrapsAll = true;
            for (var i = 0; i < s.Length - 1; i++)
            {
                if (s[i] == '(') depth++;
                else if (s[i] == ')') { depth--; if (depth == 0) { wrapsAll = false; break; } }
            }
            if (!wrapsAll) break;
            s = s[1..^1].Trim();
        }
        return s;
    }

    [GeneratedRegex(@"^(where|extend|project-away|project-rename|project-keep|project|parse)\b", RegexOptions.IgnoreCase)]
    private static partial Regex StageHeadRegex();

    [GeneratedRegex(@"^(isnotempty|isempty)\((.+)\)$", RegexOptions.IgnoreCase)]
    private static partial Regex UnaryBoolFnRegex();

    [GeneratedRegex(@"^(.+?)\s+(!?in~?)\s*\((.+)\)$", RegexOptions.IgnoreCase)]
    private static partial Regex InOperatorRegex();

    [GeneratedRegex(@"^(.+?)\s+(==|!=|=~|!~|>=|<=|>|<|!contains_cs|contains_cs|!contains|contains|!has_cs|has_cs|!has|has|!startswith|startswith|!endswith|endswith)\s+(.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex BinaryComparisonRegex();
}
