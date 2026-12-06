using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Converters.Defender;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Cli;

/// <summary>
/// Sentinel analytics rule &lt;-&gt; Defender XDR custom detection commands: <c>convert detection</c> (offline) and
/// <c>detections list|export|publish|advise</c>. Graph writes happen only with <c>publish --apply</c>. See docs/defender-detections.md.
/// </summary>
public static partial class Program
{
    private const string DetectionsUsage = """
        Usage:
          drover convert detection <path> --to defender|sentinel [--out <dir>] [--no-threshold-rewrite] [--no-sidecar] [--json]
              Offline conversion. Sentinel input: analytic rule YAML / ARM JSON. Defender input: Graph detectionRule JSON (object,
              array or {"value": [...]}). Every lossy step prints a DR-CONV-0xx warning. Exit 2 if any rule has conversion errors.
          drover detections list    [--json] [--out <dir>]          Custom detections from Microsoft Graph (read-only).
          drover detections export  <out-dir>                       One Graph JSON file per custom detection (read-only).
          drover detections publish <path> [--apply] [--allow-errors] [--no-threshold-rewrite] [--json]
              Convert analytic rules (or take Defender JSON as-is) and create/update custom detections. DRY-RUN by default: prints
              the exact Graph method, URL and body. Writes only with --apply. Rules with conversion errors are blocked unless --allow-errors.
          drover detections advise  [<path|drover.yaml>] [--from-workspace] [--json] [--summary <file.md>] [--csv <file.csv>]
              Recommend Sentinel analytics rule vs Defender custom detection per rule, with reasons.
        Graph auth: Entra identity (az login, managed identity, workload identity, ADO OIDC) or --graph-token / DROVER_GRAPH_TOKEN.
        --token / AZURE_ACCESS_TOKEN are ARM tokens and cannot call Graph. Permissions: CustomDetection.Read.All (list/export),
        CustomDetection.ReadWrite.All (publish --apply). Workspace options (--subscription --rg --workspace) are needed for --from-workspace.
        """;

    private static readonly string[] DetectionInputExts = [".yaml", ".yml", ".json"];

    private static async Task<int> RunDetectionsAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0) return Err(DetectionsUsage);
        var sub = args[0].ToLowerInvariant();
        var pos = args[1..].TakeWhile(a => !a.StartsWith("--")).ToArray();
        var rest = args[(1 + pos.Length)..];
        switch (sub)
        {
            case "list":
                {
                    var opts = ParseOptions(rest, ["json"], [.. WsOpts, "graph-token", "out"]);
                    using var client = CreateGraphClient(opts, out var gErr); if (client is null) return Err(gErr!);
                    var raw = await client.ListGraphCollectionAsync(DefenderDetectionCatalog.DetectionRulesPath, ct);
                    if (opts.TryGetValue("out", out var outDir)) WriteDetectionExports(raw, outDir);
                    var rules = raw.Select(DefenderDetectionRule.FromGraphJson).ToList();
                    if (opts.ContainsKey("json")) { PrintJson(new { count = rules.Count, rules = raw }); return 0; }
                    foreach (var r in rules)
                        Console.WriteLine($"  {r.Status,-12} {(r.IsNrt ? "NRT" : r.Frequency),-6} {r.AlertTemplate.Severity,-13} {r.Id}  {r.DisplayName}{(r.AutomatedActions.Count > 0 ? $"  [actions: {string.Join(",", r.AutomatedActions.Keys)}]" : "")}");
                    Console.WriteLine($"{rules.Count} custom detection rule(s).");
                    return 0;
                }
            case "export":
                {
                    if (pos.Length == 0) return Err("Usage: drover detections export <out-dir>");
                    var opts = ParseOptions(rest, [], [.. WsOpts, "graph-token"]);
                    using var client = CreateGraphClient(opts, out var gErr); if (client is null) return Err(gErr!);
                    var raw = await client.ListGraphCollectionAsync(DefenderDetectionCatalog.DetectionRulesPath, ct);
                    WriteDetectionExports(raw, pos[0]);
                    Console.WriteLine($"Exported {raw.Count} custom detection rule(s) -> {Path.GetFullPath(pos[0])}");
                    return 0;
                }
            case "publish":
                {
                    if (pos.Length == 0) return Err("Usage: drover detections publish <path> [--apply] [--allow-errors] [--json]");
                    var opts = ParseOptions(rest, ["apply", "allow-errors", "no-threshold-rewrite", "json"], [.. WsOpts, "graph-token"]);
                    var convOpts = new DetectionConversionOptions { RewriteThreshold = !opts.ContainsKey("no-threshold-rewrite"), IncludeSidecar = false };
                    var items = new List<SentinelToDefenderResult>();
                    foreach (var f in pos.SelectMany(p => BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), p, DetectionInputExts)))
                    {
                        var (sentinel, defender) = DefenderDetectionService.LoadFile(f);
                        items.AddRange(sentinel.Select(r => DefenderDetectionConverter.ToDefender(r, convOpts)));
                        items.AddRange(defender.Select(d => FromDefenderFile(d.Rule, f)));
                    }
                    if (items.Count == 0) return Err($"No analytic rules or Defender detection JSON found in: {string.Join(", ", pos)}");
                    using var client = CreateGraphClient(opts, out var gErr); if (client is null) return Err(gErr!);
                    var apply = opts.ContainsKey("apply");
                    var results = await DefenderDetectionService.PublishAsync(client, items, apply, opts.ContainsKey("allow-errors"), ct);
                    if (opts.ContainsKey("json"))
                        PrintJson(new
                        {
                            dryRun = !apply, succeeded = results.Count(r => r.Succeeded), failed = results.Count(r => !r.Succeeded),
                            results = results.Select(r => new { r.Id, r.DisplayName, r.Action, r.Method, url = r.Url, r.Succeeded, r.Message, payload = r.Payload, warnings = (r.Warnings ?? []).Select(WarningJson) })
                        });
                    else
                    {
                        foreach (var r in results)
                        {
                            Console.WriteLine($"  [{(r.Succeeded ? "OK" : "FAIL"),-4}] {r.Action,-12} {r.DisplayName} ({r.Id}){(r.Message is null ? "" : $" - {r.Message}")}");
                            PrintWarnings(r.Warnings ?? [], "      ");
                            if (!apply && r.Method.Length > 0) { Console.WriteLine($"      {r.Method} {client.Target.GraphEndpoint.TrimEnd('/')}/{r.Url}"); Console.WriteLine(Indent(r.Payload.ToJsonString(IndentedJson), "      ")); }
                        }
                        Console.WriteLine(apply
                            ? $"Completed (LIVE): {results.Count(r => r.Succeeded)} succeeded, {results.Count(r => !r.Succeeded)} failed."
                            : $"DRY-RUN: no Graph writes made. {results.Count(r => r.Action.StartsWith("Would"))} rule(s) would be written; re-run with --apply to publish.");
                    }
                    return results.All(r => r.Succeeded) ? 0 : 1;
                }
            case "advise": return await RunDetectionsAdviseAsync(pos, rest, ct);
            default: return Err(DetectionsUsage);
        }
    }

    private static async Task<int> RunDetectionsAdviseAsync(string[] pos, string[] rest, CancellationToken ct)
    {
        var opts = ParseOptions(rest, ["json", "from-workspace"], [.. WsOpts, "summary", "csv"]);
        var fromWs = opts.ContainsKey("from-workspace");
        if (pos.Length == 0 && !fromWs) return Err("Usage: drover detections advise <path|drover.yaml> [--from-workspace] [--json] [--summary <file.md>] [--csv <file.csv>]");
        var rules = new List<AnalyticRuleDefinition>();
        var functions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ManifestWorkspaceConfig? wsCfg = null;
        foreach (var p in pos)
        {
            if (File.Exists(p) && Path.GetFileName(p).Equals("drover.yaml", StringComparison.OrdinalIgnoreCase))
            {
                var orch = new BundleOrchestrator(); var m = orch.LoadManifest(p); wsCfg ??= m.Workspace;
                var bundle = orch.LoadBundle(m, Path.GetDirectoryName(Path.GetFullPath(p)) ?? Directory.GetCurrentDirectory());
                rules.AddRange(bundle.AnalyticRules);
                foreach (var parser in bundle.Parsers) if (!string.IsNullOrWhiteSpace(parser.FunctionAlias)) functions.Add(parser.FunctionAlias);
            }
            else foreach (var f in BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), p, DetectionInputExts)) rules.AddRange(DefenderDetectionService.LoadFile(f).Sentinel);
        }
        Func<string, string?>? plan = null;
        if (fromWs)
        {
            var target = BuildTarget(wsCfg, opts);
            if (!target.IsConfigured) return Err("--from-workspace requires --subscription, --rg, and --workspace (or workspace in drover.yaml).");
            using var client = CreateClient(target, opts);
            var tables = (await client.ListTablesAsync(ct)).ToDictionary(t => t.Name, t => t.Plan, StringComparer.OrdinalIgnoreCase);
            plan = t => tables.TryGetValue(t, out var pl) ? pl : null;
            foreach (var parser in await client.ListParsersAsync(ct)) if (!string.IsNullOrWhiteSpace(parser.FunctionAlias)) functions.Add(parser.FunctionAlias);
            var have = rules.Select(r => r.ResolveRuleId()).ToHashSet(StringComparer.OrdinalIgnoreCase);
            rules.AddRange((await client.ListAnalyticRulesAsync(ct)).Where(r => have.Add(r.ResolveRuleId())));
        }
        var report = DetectionAdvisor.Advise(rules, plan, functions);
        if (opts.TryGetValue("summary", out var sp)) WriteFile(sp, report.RenderMarkdown(), "advisor summary");
        if (opts.TryGetValue("csv", out var cp)) WriteFile(cp, report.RenderCsv(), "advisor CSV");
        if (opts.ContainsKey("json"))
        {
            PrintJson(new
            {
                total = report.Rules.Count, defender = report.Count(DetectionPlatform.Defender), sentinel = report.Count(DetectionPlatform.Sentinel), either = report.Count(DetectionPlatform.Either),
                rules = report.Rules.Select(r => new { r.RuleId, r.DisplayName, r.Kind, recommendation = r.Recommendation.ToString(), r.DefenderBlocked, r.DefenderTables, r.SentinelTables, r.SourcePath, reasons = r.Reasons.Select(x => new { x.Code, x.Message, favours = x.Favours.ToString() }), r.ConversionCodes })
            });
            return 0;
        }
        foreach (var r in report.Rules.OrderBy(r => r.Recommendation).ThenBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine($"  {DetectionAdvisorReport.Label(r.Recommendation),-26} {r.DisplayName}{(r.DefenderBlocked ? " (blocked for Defender)" : "")}");
            foreach (var x in r.Reasons) Console.WriteLine($"      {x.Code} {x.Message}");
        }
        Console.WriteLine($"{report.Rules.Count} rule(s): {report.Count(DetectionPlatform.Defender)} Defender, {report.Count(DetectionPlatform.Sentinel)} Sentinel, {report.Count(DetectionPlatform.Either)} either.");
        return 0;
    }

    private static int RunConvertDetection(string[] args)
    {
        var pos = args.TakeWhile(a => !a.StartsWith("--")).ToArray();
        if (pos.Length == 0) return Err("Usage: drover convert detection <path> --to defender|sentinel [--out <dir>] [--no-threshold-rewrite] [--no-sidecar] [--json]");
        var opts = ParseOptions(args[pos.Length..], ["no-threshold-rewrite", "no-sidecar", "json"], ["to", "out"]);
        var to = opts.GetValueOrDefault("to")?.ToLowerInvariant();
        if (to is not ("defender" or "sentinel")) return Err("--to must be 'defender' or 'sentinel'.");
        var convOpts = new DetectionConversionOptions { RewriteThreshold = !opts.ContainsKey("no-threshold-rewrite"), IncludeSidecar = !opts.ContainsKey("no-sidecar") };
        var files = pos.SelectMany(p => BundleOrchestrator.ResolveFiles(Directory.GetCurrentDirectory(), p, DetectionInputExts)).Distinct().ToList();
        if (files.Count == 0) return Err($"No .yaml/.yml/.json files matched: {string.Join(", ", pos)}");
        var outDir = opts.GetValueOrDefault("out"); var json = opts.ContainsKey("json");
        var results = new List<(string Name, string Source, List<ConversionWarning> Warnings, bool Errors, string? OutFile, JsonNode Output, string Text)>();
        var skipped = new List<string>();
        foreach (var f in files)
        {
            var (sentinel, defender) = DefenderDetectionService.LoadFile(f);
            if (to == "defender")
            {
                if (defender.Count > 0) skipped.Add($"{f}: already a Defender detection");
                foreach (var r in sentinel)
                {
                    var c = DefenderDetectionConverter.ToDefender(r, convOpts);
                    var o = c.ToFileJson();
                    string? path = outDir is null || c.Rule is null ? null : Path.Combine(outDir, $"{SafeName(r.DisplayName)}.json");
                    var text = o.ToJsonString(IndentedJson);
                    if (path is not null) WriteFile(path, text);
                    results.Add((r.DisplayName, f, c.Warnings, c.HasErrors, path, o, text));
                }
            }
            else
            {
                if (sentinel.Count > 0) skipped.Add($"{f}: not a Defender detection (Graph JSON with queryCondition)");
                foreach (var (d, sidecar) in defender)
                {
                    var c = DefenderDetectionConverter.ToSentinel(d, sidecar);
                    string? path = outDir is null ? null : Path.Combine(outDir, $"{SafeName(c.Rule.DisplayName)}.yaml");
                    var text = YamlSer.Serialize(c.Rule);
                    if (path is not null) WriteFile(path, text);
                    results.Add((c.Rule.DisplayName, f, c.Warnings, c.HasErrors, path, JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(c.Rule, AgentJson))!, text));
                }
            }
        }
        if (json)
            PrintJson(new
            {
                to, converted = results.Count, withErrors = results.Count(r => r.Errors), skipped,
                rules = results.Select(r => new { name = r.Name, source = r.Source, outFile = r.OutFile, hasErrors = r.Errors, warnings = r.Warnings.Select(WarningJson), output = outDir is null ? r.Output : null })
            });
        else
        {
            foreach (var r in results)
            {
                Console.WriteLine($"--- # {r.Name}{(r.Errors ? " (HAS ERRORS)" : "")}{(r.OutFile is null ? "" : $" -> {Path.GetFullPath(r.OutFile)}")}");
                PrintWarnings(r.Warnings, "  ");
                if (outDir is null) Console.WriteLine(r.Text);
            }
            foreach (var s in skipped) Console.Error.WriteLine($"Skipped {s}");
            Console.WriteLine($"Converted {results.Count} rule(s) to {(to == "defender" ? "Defender XDR custom detections" : "Sentinel analytics rules")}: {results.Count(r => r.Errors)} with errors, {results.Sum(r => r.Warnings.Count(w => w.Severity == ConversionSeverity.Warning))} warning(s).");
        }
        return results.Any(r => r.Errors) ? 2 : 0;
    }

    private static object WarningJson(ConversionWarning w) => new { code = w.Code, severity = w.Severity.ToString(), field = w.Field, message = w.Message };

    private static void PrintWarnings(IEnumerable<ConversionWarning> warnings, string indent)
    {
        foreach (var w in warnings.OrderBy(w => w.Severity switch { ConversionSeverity.Error => 0, ConversionSeverity.Warning => 1, _ => 2 }))
            Console.WriteLine($"{indent}{w.Code} [{w.Severity}] {w.Message}");
    }

    private static string Indent(string text, string indent) => string.Join("\n", text.Split('\n').Select(l => indent + l));

    private static void WriteDetectionExports(List<JsonObject> raw, string outDir)
    {
        Directory.CreateDirectory(outDir);
        foreach (var o in raw)
        {
            foreach (var k in o.Select(p => p.Key).Where(k => k.StartsWith("@odata", StringComparison.Ordinal)).ToList()) o.Remove(k);
            var id = o["id"]?.GetValue<string>() ?? o["displayName"]?.GetValue<string>() ?? "rule";
            File.WriteAllText(Path.Combine(outDir, $"{SafeName(id)}.json"), o.ToJsonString(IndentedJson));
        }
    }

    /// <summary>Defender JSON published as-is; warnings carried in the file (<c>@drover.warnings</c>) still block on errors.</summary>
    private static SentinelToDefenderResult FromDefenderFile(DefenderDetectionRule rule, string path)
    {
        var warnings = new List<ConversionWarning>();
        try
        {
            var node = JsonNode.Parse(File.ReadAllText(path));
            var objs = node is JsonArray a ? a.OfType<JsonObject>() : node is JsonObject o ? (o["value"] is JsonArray v ? v.OfType<JsonObject>() : [o]) : [];
            var me = objs.FirstOrDefault(x => x["id"]?.GetValue<string>() == rule.Id);
            if (me?["@drover.warnings"] is JsonArray ws)
                foreach (var s in ws.Select(x => x?.GetValue<string>() ?? ""))
                {
                    var parts = s.Split(' ', 3);
                    if (parts.Length == 3 && Enum.TryParse<ConversionSeverity>(parts[1].Trim('[', ']'), out var sev)) warnings.Add(new(parts[0], sev, parts[2]));
                }
        }
        catch (System.Text.Json.JsonException) { }
        return new() { Source = new AnalyticRuleDefinition { Id = rule.Id, DisplayName = rule.DisplayName }, Rule = rule, Warnings = warnings };
    }

    /// <summary>Client for Graph calls. A static ARM token (--token / AZURE_ACCESS_TOKEN) cannot call Graph, so it is rejected.</summary>
    private static SentinelRestClient? CreateGraphClient(Dictionary<string, string> opts, out string? error)
    {
        error = null;
        var target = BuildTarget(null, opts);
        var graphToken = opts.GetValueOrDefault("graph-token") ?? Environment.GetEnvironmentVariable("DROVER_GRAPH_TOKEN");
        if (!string.IsNullOrWhiteSpace(graphToken)) return new(target, new StaticAccessTokenProvider(graphToken));
        if (opts.ContainsKey("token") || !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AZURE_ACCESS_TOKEN")))
        {
            error = "Microsoft Graph needs a Graph-audience token. --token / AZURE_ACCESS_TOKEN are ARM tokens: unset them and sign in (az login / managed identity), or pass --graph-token / DROVER_GRAPH_TOKEN.";
            return null;
        }
        return new(target, new AzureIdentityTokenProvider(authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(target.ManagementEndpoint), subscriptionId: string.IsNullOrWhiteSpace(target.SubscriptionId) ? null : target.SubscriptionId));
    }
}
