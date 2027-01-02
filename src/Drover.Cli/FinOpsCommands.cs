using System.Globalization;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;

namespace Drover.Cli;

/// <summary>Sentinel Data Lake FinOps optimiser and local ingestion-time DCR KQL transformation simulator.</summary>
public static partial class Program
{
    private const string FinOpsUsage = """
        Usage:
          drover finops analyze [--sample] [--days 30] [--region australiaeast] [--currency USD] [--e5-users <N>]
                                [--commitment-gb <N>] [--analytics-price <$/GB>] [--datalake-price <$/GB>]
                                [--fetch-prices] [--no-workbooks] [--summary <file.md>] [--json]
            Analyses Log Analytics table ingestion volumes against live rules, hunts, parsers and workbooks:
            - Identifies Defender XDR tables billed in Sentinel that can be un-ingested after moving rules to Custom Detections.
            - Recommends Sentinel Data Lake / Auxiliary tier moves and generates starter scheduled KQL promotion jobs.
            - Models M365 E5 5 MB/user/day data grants and warns on Commitment Tier cliffs (DR-FIN-001).
            Pass --sample to run completely offline without an Azure workspace.
        """;

    private const string DcrUsage = """
        Usage:
          drover dcr simulate (--dcr <dcr.json> | --kql <transform.kql> --table <TableName>) --sample <events.jsonl|json>
                              [--manifest <drover.yaml>] [--schema <schema.json>] [--gb-per-day <N>] [--price-per-gb <$>] [--json]
            Offline Azure Monitor Data Collection Rule (DCR) ingestion-time KQL transformation sandbox:
            - Validates against Azure Monitor's restricted ingestion-time KQL subset (DR-DCR-001..005).
            - Executes row-by-row transformations locally on sample JSON/JSONL events.
            - Checks whether dropped columns break active Sentinel rules in --manifest (DR-DCR-010).
            - Reports exact row & byte reduction % and projected monthly/annual Log Analytics savings.
            Exit 2 when DCR validation or rule-column safety checks fail.
        """;

    private static async Task<int> RunFinOpsAsync(string[] args, CancellationToken ct)
    {
        if (args.Length == 0 || !args[0].Equals("analyze", StringComparison.OrdinalIgnoreCase))
            return Err(FinOpsUsage);

        var opts = ParseOptions(args[1..], ["sample", "fetch-prices", "no-workbooks", "json"],
            [.. WsOpts, "days", "region", "currency", "e5-users", "commitment-gb", "analytics-price", "datalake-price", "summary"]);

        var o = new FinOpsOptions
        {
            Region = opts.GetValueOrDefault("region") ?? "australiaeast",
            Currency = opts.GetValueOrDefault("currency") ?? "USD",
            FetchLivePrices = opts.ContainsKey("fetch-prices"),
            IncludeWorkbooks = !opts.ContainsKey("no-workbooks")
        };

        if (opts.TryGetValue("days", out var ds))
        {
            if (!int.TryParse(ds, NumberStyles.Integer, CultureInfo.InvariantCulture, out var d) || d is < 1 or > 90)
                return Err("--days must be 1-90.");
            o.Days = d;
        }
        if (opts.TryGetValue("e5-users", out var e5s))
        {
            if (!int.TryParse(e5s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var e5) || e5 < 0)
                return Err("--e5-users must be a non-negative integer.");
            o.E5Users = e5;
        }
        if (opts.TryGetValue("commitment-gb", out var cs))
        {
            if (!int.TryParse(cs, NumberStyles.Integer, CultureInfo.InvariantCulture, out var c) || c <= 0)
                return Err("--commitment-gb must be a positive integer.");
            o.CurrentCommitmentGbPerDay = c;
        }
        if (opts.TryGetValue("analytics-price", out var ap))
        {
            if (!double.TryParse(ap, NumberStyles.Float, CultureInfo.InvariantCulture, out var p) || !double.IsFinite(p) || p < 0)
                return Err("--analytics-price must be a non-negative number.");
            o.AnalyticsPricePerGbOverride = p;
        }
        if (opts.TryGetValue("datalake-price", out var lp))
        {
            if (!double.TryParse(lp, NumberStyles.Float, CultureInfo.InvariantCulture, out var p) || !double.IsFinite(p) || p < 0)
                return Err("--datalake-price must be a non-negative number.");
            o.DataLakePricePerGbOverride = p;
        }

        FinOpsReport report;
        if (opts.ContainsKey("sample"))
        {
            report = FinOpsService.BuildSampleReport(o);
        }
        else
        {
            if (RequireTarget(opts, out var exit) is not { } target) return exit;
            using var client = CreateClient(target, opts);
            report = await FinOpsService.AnalyzeWorkspaceAsync(client, o, null, ct);
        }

        return OutputFinOpsReport(report, opts);
    }

    internal static int OutputFinOpsReport(FinOpsReport report, Dictionary<string, string> opts)
    {
        var json = opts.ContainsKey("json");
        if (opts.TryGetValue("summary", out var sp))
            WriteFile(sp, FinOpsService.RenderMarkdown(report), json ? null : "FinOps summary");

        if (json)
        {
            PrintJson(new
            {
                report.WorkspaceName,
                report.GeneratedAt,
                report.LookbackDays,
                report.Pricing,
                report.TotalGbPerDay,
                report.TotalCurrentMonthlyCost,
                report.TotalPotentialMonthlySavings,
                report.TotalPotentialAnnualSavings,
                report.Commitment,
                tables = report.Tables.Select(t => new
                {
                    t.Table,
                    t.CurrentPlan,
                    t.GbPerDay,
                    t.IsFreeTable,
                    t.IsXdrTable,
                    t.IsE5GrantEligible,
                    t.EnabledRuleCount,
                    t.XdrOnlyRuleCount,
                    t.MixedRuleCount,
                    t.NonRuleReferenceCount,
                    recommendedAction = t.RecommendedAction.ToString(),
                    t.CurrentMonthlyCost,
                    t.ProjectedMonthlyCost,
                    t.MonthlySavings,
                    t.Rationale,
                    t.RulesToConvert,
                    t.SuggestedPromotionKql
                }),
                report.Warnings
            });
            return 0;
        }

        Console.WriteLine($"Sentinel & Data Lake FinOps Analysis ({report.WorkspaceName}, {report.LookbackDays}d)");
        Console.WriteLine(FormattableString.Invariant($"  Pricing: {report.Pricing.Currency} {report.Pricing.AnalyticsPricePerGb:0.00}/GB Analytics, {report.Pricing.DataLakePricePerGb:0.00}/GB Data Lake ({report.Pricing.Source})"));
        foreach (var t in report.Tables)
        {
            Console.WriteLine(FormattableString.Invariant($"  {t.Table,-32} {t.GbPerDay,8:0.##} GB/d  rules={t.EnabledRuleCount,-2}  {t.RecommendedAction,-22}  save {report.Pricing.Currency} {t.MonthlySavings,8:0.00}/mo"));
            if (t.RecommendedAction is TableFinOpsAction.UnIngestToDefenderXdr or TableFinOpsAction.MoveToDataLake or TableFinOpsAction.ApplyDcrFilter)
                Console.WriteLine($"      {t.Rationale}");
        }
        Console.WriteLine(FormattableString.Invariant($"  Current spend: {report.Pricing.Currency} {report.Commitment.CurrentMonthlySpend:0.00}/mo | Potential table savings: {report.Pricing.Currency} {report.TotalPotentialMonthlySavings:0.00}/mo ({report.Pricing.Currency} {report.TotalPotentialAnnualSavings:0.00}/yr)"));
        Console.WriteLine(FormattableString.Invariant($"  Optimal post-change tier: {(report.Commitment.OptimalProjectedTierGbPerDay is { } tier ? $"{tier} GB/day commitment" : "Pay-As-You-Go")} (~{report.Pricing.Currency} {report.Commitment.OptimalProjectedMonthlySpend:0.00}/mo)"));
        if (report.Commitment.CommitmentCliffRisk && report.Commitment.CliffWarning is not null)
            Console.WriteLine($"  [WARNING DR-FIN-001] {report.Commitment.CliffWarning}");
        foreach (var w in report.Warnings) Console.Error.WriteLine($"  warning: {w}");
        return 0;
    }

    private static int RunDcr(string[] args)
    {
        if (args.Length == 0 || !args[0].Equals("simulate", StringComparison.OrdinalIgnoreCase))
            return Err(DcrUsage);

        var opts = ParseOptions(args[1..], ["json"], ["dcr", "kql", "table", "sample", "manifest", "schema", "gb-per-day", "price-per-gb"]);
        var hasDcr = opts.TryGetValue("dcr", out var dcrPath);
        var hasKql = opts.TryGetValue("kql", out var kqlPath);
        if (!hasDcr && !hasKql) return Err("Provide --dcr <dcr.json> or --kql <transform.kql> --table <TableName>.");
        if (hasDcr && hasKql) return Err("Specify either --dcr or --kql, not both.");
        if (!opts.TryGetValue("sample", out var samplePath)) return Err("Provide --sample <events.jsonl|json> with sample log rows.");

        double price = 5.42;
        if (opts.TryGetValue("price-per-gb", out var ps))
        {
            if (!double.TryParse(ps, NumberStyles.Float, CultureInfo.InvariantCulture, out price) || !double.IsFinite(price) || price < 0)
                return Err("--price-per-gb must be a non-negative number.");
        }
        double? gbPerDay = null;
        if (opts.TryGetValue("gb-per-day", out var gs))
        {
            if (!double.TryParse(gs, NumberStyles.Float, CultureInfo.InvariantCulture, out var g) || !double.IsFinite(g) || g <= 0)
                return Err("--gb-per-day must be a positive number.");
            gbPerDay = g;
        }

        DroverBundle? bundle = opts.TryGetValue("manifest", out var mp) ? LoadForReading(mp) : null;
        WorkspaceSchemaCache? schema = opts.TryGetValue("schema", out var sp) ? KustoSchemaValidator.LoadSchemaCache(sp) : null;

        DcrSimulationReport report;
        if (hasDcr)
        {
            report = DcrSimulatorService.SimulateFromDcrFile(dcrPath!, samplePath, price, gbPerDay, bundle, schema);
        }
        else
        {
            var table = opts.GetValueOrDefault("table") ?? "Custom_CL";
            var kqlText = File.Exists(kqlPath!) ? File.ReadAllText(kqlPath!) : kqlPath!;
            var events = DcrSimulatorService.LoadSampleEvents(samplePath);
            report = DcrSimulatorService.SimulateTransformKql(kqlText, table, events, price, gbPerDay, bundle, schema);
        }

        var json = opts.ContainsKey("json");
        if (json)
        {
            PrintJson(report);
            return report.IsValid ? 0 : 2;
        }

        Console.WriteLine($"DCR Ingestion Transformation Simulation ({report.SourceName})");
        foreach (var f in report.Flows)
        {
            Console.WriteLine(FormattableString.Invariant($"  [{(f.IsValid ? "OK" : "FAIL")}] {f.FlowName} -> {f.TargetTable}"));
            Console.WriteLine(FormattableString.Invariant($"       Rows : {f.InputRows} -> {f.OutputRows} ({f.RowReductionPercent:0.##}% dropped)"));
            Console.WriteLine(FormattableString.Invariant($"       Bytes: {f.InputBytes} -> {f.OutputBytes} ({f.ByteReductionPercent:0.##}% reduction)"));
            if (f.DroppedColumns.Count > 0)
                Console.WriteLine($"       Dropped cols: {string.Join(", ", f.DroppedColumns)}");
            if (f.ProjectedMonthlySavings is { } ms)
                Console.WriteLine(FormattableString.Invariant($"       Est. savings: ${ms:0.00}/mo (${f.ProjectedAnnualSavings:0.00}/yr) at {report.AssumedGbPerDay:0.##} GB/day"));
            foreach (var iss in f.Issues)
            {
                Console.WriteLine($"       [{iss.Severity}] {iss.Code}: {iss.Message}");
                if (iss.Fix is not null) Console.WriteLine($"           fix: {iss.Fix}");
            }
        }
        Console.WriteLine($"Result: {(report.IsValid ? "VALID" : "FAILED")} ({report.ErrorCount} error(s), {report.WarningCount} warning(s)).");
        return report.IsValid ? 0 : 2;
    }
}
