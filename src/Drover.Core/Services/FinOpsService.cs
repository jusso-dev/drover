using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Drover.Core.Client;
using Drover.Core.Models;
using Drover.Core.Validation;

namespace Drover.Core.Services;

/// <summary>
/// Sentinel &amp; Data Lake FinOps optimiser: models Pay-As-You-Go vs Commitment Tiers, M365 E5 5 MB/user/day data grants,
/// Defender XDR double-ingestion ("Un-Ingest &amp; Save"), Data Lake / Auxiliary tier offloading with KQL promotion job templates,
/// and Commitment Tier cliff warnings. Read-only.
/// </summary>
public static class FinOpsService
{
    private const double DaysPerMonth = 30.4375;

    /// <summary>Built-in combined Log Analytics + Sentinel Analytics tier PAYG USD/GB defaults by Azure region.</summary>
    private static readonly Dictionary<string, (double Analytics, double DataLake)> RegionalDefaults = new(StringComparer.OrdinalIgnoreCase)
    {
        ["australiaeast"] = (5.42, 0.17),
        ["australiasoutheast"] = (5.42, 0.17),
        ["eastus"] = (4.30, 0.15),
        ["eastus2"] = (4.30, 0.15),
        ["westus2"] = (4.30, 0.15),
        ["westeurope"] = (4.76, 0.16),
        ["northeurope"] = (4.76, 0.16),
        ["uksouth"] = (4.79, 0.16),
        ["canadacentral"] = (4.65, 0.16),
        ["southeastasia"] = (4.89, 0.16),
        ["japaneast"] = (4.92, 0.16)
    };

    /// <summary>Published Microsoft Sentinel combined commitment tier capacities (GB/day) and approximate discount vs PAYG.</summary>
    private static readonly (int GbPerDay, double Discount)[] CommitmentTiers =
    [
        (50, 0.08),
        (100, 0.15),
        (200, 0.22),
        (300, 0.26),
        (400, 0.29),
        (500, 0.32),
        (1000, 0.38),
        (2000, 0.44),
        (5000, 0.50)
    ];

    /// <summary>Tables ingested free of charge in Microsoft Sentinel.</summary>
    public static readonly IReadOnlySet<string> FreeTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "AzureActivity", "OfficeActivity", "SecurityAlert", "SecurityIncident",
        "AlertInfo", "AlertEvidence", "ThreatIntelligenceIndicator", "ThreatIntelIndicators",
        "SentinelAudit", "SentinelHealth", "Usage", "Heartbeat"
    };

    /// <summary>Tables eligible for the Microsoft 365 E5 5 MB/user/day Sentinel data grant.</summary>
    public static readonly IReadOnlySet<string> E5GrantTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "SigninLogs", "AuditLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs",
        "AADManagedIdentitySignInLogs", "AADProvisioningLogs", "AADRiskyUsers", "AADUserRiskEvents",
        "CloudAppEvents", "InformationProtectionLogs_CL"
    };

    /// <summary>Noisy high-volume tables that are prime DCR filter candidates when active rules still require Analytics tier.</summary>
    private static readonly HashSet<string> DcrFilterCandidates = new(StringComparer.OrdinalIgnoreCase)
    {
        "CommonSecurityLog", "Syslog", "SecurityEvent", "WindowsEvent", "AzureDiagnostics",
        "AZFWNetworkRule", "AZFWApplicationRule", "DnsEvents", "W3CIISLog", "AWSCloudTrail", "GCPAuditLogs"
    };

    public static async Task<FinOpsReport> AnalyzeWorkspaceAsync(
        ISentinelClient client,
        FinOpsOptions options,
        HttpClient? priceHttpClient = null,
        CancellationToken ct = default)
    {
        var warnings = new List<string>();
        var pricing = await ResolvePricingAsync(options, priceHttpClient, warnings, ct).ConfigureAwait(false);
        var rules = await client.ListAnalyticRulesAsync(ct).ConfigureAwait(false);
        var usageIndex = await DependencyIndex.BuildAsync(client, options.Days, options.IncludeWorkbooks, ct, warnings).ConfigureAwait(false);
        return Analyze(client.Target.WorkspaceName, options, pricing, usageIndex, rules, warnings);
    }

    public static FinOpsReport BuildSampleReport(FinOpsOptions options)
    {
        var pricing = ResolveOfflinePricing(options);
        var rules = new List<AnalyticRuleDefinition>
        {
            new() { Id = "11111111-1111-1111-1111-111111111111", DisplayName = "Suspicious PowerShell Download", Kind = "Scheduled", Enabled = true, Query = "DeviceProcessEvents | where FileName =~ 'powershell.exe' | where ProcessCommandLine has 'DownloadString'" },
            new() { Id = "22222222-2222-2222-2222-222222222222", DisplayName = "Phish Click Followed by Sign-In", Kind = "Scheduled", Enabled = true, Query = "UrlClickEvents | join kind=inner (SigninLogs) on $left.AccountUpn == $right.UserPrincipalName" },
            new() { Id = "33333333-3333-3333-3333-333333333333", DisplayName = "Firewall Port Scan", Kind = "Scheduled", Enabled = true, Query = "CommonSecurityLog | where DeviceAction == 'Deny' | summarize count() by SourceIP" }
        };
        var usage = new List<TableUsage>
        {
            new() { Table = "DeviceProcessEvents", Plan = "Analytics", Exists = true, MbPerDay = 32768, References = [new("AnalyticRule", rules[0].Id!, rules[0].DisplayName, true)] },
            new() { Table = "DeviceNetworkEvents", Plan = "Analytics", Exists = true, MbPerDay = 46080, References = [new("HuntingQuery", "h-1", "C2 Beaconing Hunt", true)] },
            new() { Table = "UrlClickEvents", Plan = "Analytics", Exists = true, MbPerDay = 2048, References = [new("AnalyticRule", rules[1].Id!, rules[1].DisplayName, true)] },
            new() { Table = "CommonSecurityLog", Plan = "Analytics", Exists = true, MbPerDay = 61440, References = [new("AnalyticRule", rules[2].Id!, rules[2].DisplayName, true)] },
            new() { Table = "AzureDiagnostics", Plan = "Analytics", Exists = true, MbPerDay = 25600, References = [new("Workbook", "wb-1", "Network Overview", true)] },
            new() { Table = "SigninLogs", Plan = "Analytics", Exists = true, MbPerDay = 8192, References = [new("AnalyticRule", rules[1].Id!, rules[1].DisplayName, true)] },
            new() { Table = "SecurityAlert", Plan = "Analytics", Exists = true, MbPerDay = 512, References = [] }
        };
        return Analyze("sample-workspace", options, pricing, usage, rules, []);
    }

    internal static FinOpsReport Analyze(
        string workspaceName,
        FinOpsOptions options,
        FinOpsPricing pricing,
        List<TableUsage> usageIndex,
        List<AnalyticRuleDefinition> rules,
        List<string> warnings)
    {
        var ruleById = rules.GroupBy(r => r.ResolveRuleId(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        // Pre-classify every rule into XdrOnly vs Mixed vs SentinelOnly
        var ruleClass = new Dictionary<string, XdrRuleClassification>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rules)
        {
            var tables = KqlDependencyExtractor.Extract(r.Query).Tables;
            var xdrCount = tables.Count(CutoverService.XdrTables.Contains);
            ruleClass[r.ResolveRuleId()] = xdrCount == 0 ? XdrRuleClassification.SentinelOnly
                : xdrCount == tables.Count ? XdrRuleClassification.XdrOnly
                : XdrRuleClassification.Mixed;
        }

        var entries = new List<TableFinOpsEntry>();
        foreach (var u in usageIndex.OrderByDescending(x => x.MbPerDay ?? 0).ThenBy(x => x.Table, StringComparer.OrdinalIgnoreCase))
        {
            var gbDay = (u.MbPerDay ?? 0) / 1024.0;
            var plan = string.IsNullOrWhiteSpace(u.Plan) ? "Analytics" : u.Plan;
            var isFree = FreeTables.Contains(u.Table);
            var isXdr = CutoverService.XdrTables.Contains(u.Table);
            var isE5 = E5GrantTables.Contains(u.Table);

            var enabledRuleRefs = u.References.Where(r => r.ContentType == "AnalyticRule" && r.Enabled).ToList();
            var nonRuleRefs = u.References.Count(r => r.ContentType != "AnalyticRule");

            var xdrOnlyRules = new List<string>();
            var mixedRules = new List<string>();
            foreach (var rf in enabledRuleRefs)
            {
                if (ruleClass.TryGetValue(rf.Id, out var cls) && cls == XdrRuleClassification.XdrOnly)
                    xdrOnlyRules.Add(rf.DisplayName);
                else if (ruleClass.TryGetValue(rf.Id, out var cls2) && cls2 == XdrRuleClassification.Mixed)
                    mixedRules.Add(rf.DisplayName);
            }

            var isAnalytics = plan.Equals("Analytics", StringComparison.OrdinalIgnoreCase);
            var unitPrice = isFree ? 0 : (isAnalytics ? pricing.AnalyticsPricePerGb : pricing.DataLakePricePerGb);
            var currentMonthly = gbDay * DaysPerMonth * unitPrice;

            TableFinOpsAction action;
            double projectedMonthly = currentMonthly;
            string rationale;
            string? promotionKql = null;

            if (isFree)
            {
                action = TableFinOpsAction.FreeTable;
                rationale = "Free ingestion table in Microsoft Sentinel.";
            }
            else if (isXdr && isAnalytics && gbDay > 0 && mixedRules.Count == 0)
            {
                action = TableFinOpsAction.UnIngestToDefenderXdr;
                projectedMonthly = 0;
                rationale = xdrOnlyRules.Count == 0
                    ? "Defender XDR table billed in Sentinel with 0 enabled Sentinel analytics rules. Query natively in Defender Advanced Hunting and disable Sentinel ingestion."
                    : $"Defender XDR table billed in Sentinel solely for {xdrOnlyRules.Count} XDR-only rule(s). Convert those rule(s) to Defender XDR custom detections ('drover cutover refactor') and stop double-ingesting into Sentinel.";
            }
            else if (isAnalytics && enabledRuleRefs.Count == 0 && gbDay >= 0.1)
            {
                action = TableFinOpsAction.MoveToDataLake;
                projectedMonthly = gbDay * DaysPerMonth * pricing.DataLakePricePerGb;
                rationale = nonRuleRefs == 0
                    ? "Unused in Sentinel analytics, hunting, and workbooks. Move to the Sentinel Data Lake / Auxiliary tier for ~95% ingestion cost reduction."
                    : $"Used only by {nonRuleRefs} hunting query/workbook/parser(s) and 0 enabled analytics rules. Move to the Sentinel Data Lake tier and promote narrow subsets with a scheduled KQL job if needed.";
                promotionKql = BuildPromotionKqlTemplate(u.Table);
            }
            else if (isAnalytics && DcrFilterCandidates.Contains(u.Table) && gbDay >= 5.0)
            {
                action = TableFinOpsAction.ApplyDcrFilter;
                // Conservative 35% noise filter projection
                projectedMonthly = currentMonthly * 0.65;
                rationale = $"High-volume Analytics table ({gbDay:0.##} GB/day) with {enabledRuleRefs.Count} active rule(s). Test an ingestion-time DCR filter ('drover dcr simulate') to drop benign noise (typical 30-50% reduction).";
            }
            else if (isXdr && isAnalytics && mixedRules.Count > 0)
            {
                action = TableFinOpsAction.ApplyDcrFilter;
                projectedMonthly = currentMonthly * 0.70;
                rationale = $"Defender XDR table referenced by {mixedRules.Count} cross-source/mixed rule(s) ({string.Join(", ", mixedRules.Take(3))}). Keep required events via DCR filter or refactor mixed rules before un-ingesting.";
            }
            else
            {
                action = TableFinOpsAction.KeepAnalytics;
                rationale = isAnalytics
                    ? $"Active Analytics table ({enabledRuleRefs.Count} enabled rule(s))."
                    : $"Already on low-cost {plan} tier.";
            }

            var savings = Math.Max(0, currentMonthly - projectedMonthly);
            entries.Add(new TableFinOpsEntry(
                u.Table,
                plan,
                Math.Round(gbDay, 4),
                isFree,
                isXdr,
                isE5,
                enabledRuleRefs.Count,
                xdrOnlyRules.Count,
                mixedRules.Count,
                nonRuleRefs,
                action,
                Math.Round(currentMonthly, 2),
                Math.Round(projectedMonthly, 2),
                Math.Round(savings, 2),
                rationale,
                xdrOnlyRules,
                promotionKql));
        }

        var commitment = EvaluateCommitmentTiers(entries, options, pricing);
        return new FinOpsReport(workspaceName, DateTimeOffset.UtcNow, options.Days, pricing, commitment, entries, warnings);
    }

    internal static CommitmentTierEvaluation EvaluateCommitmentTiers(
        List<TableFinOpsEntry> entries,
        FinOpsOptions options,
        FinOpsPricing pricing)
    {
        var currentHotGb = entries.Where(e => !e.IsFreeTable && e.CurrentPlan.Equals("Analytics", StringComparison.OrdinalIgnoreCase)).Sum(e => e.GbPerDay);
        var projectedHotGb = entries.Where(e => !e.IsFreeTable && e.CurrentPlan.Equals("Analytics", StringComparison.OrdinalIgnoreCase)).Sum(e => e.RecommendedAction switch
        {
            TableFinOpsAction.UnIngestToDefenderXdr => 0,
            TableFinOpsAction.MoveToDataLake => 0,
            TableFinOpsAction.ApplyDcrFilter => e.GbPerDay * 0.65,
            _ => e.GbPerDay
        });

        var e5EligibleCurrent = entries.Where(e => e.IsE5GrantEligible && e.CurrentPlan.Equals("Analytics", StringComparison.OrdinalIgnoreCase)).Sum(e => e.GbPerDay);
        var e5EligibleProjected = entries.Where(e => e.IsE5GrantEligible && e.CurrentPlan.Equals("Analytics", StringComparison.OrdinalIgnoreCase) && e.RecommendedAction != TableFinOpsAction.UnIngestToDefenderXdr && e.RecommendedAction != TableFinOpsAction.MoveToDataLake).Sum(e => e.GbPerDay);
        var maxE5GrantGb = options.E5Users * 5.0 / 1024.0;
        var appliedE5Current = Math.Min(maxE5GrantGb, e5EligibleCurrent);
        var appliedE5Projected = Math.Min(maxE5GrantGb, e5EligibleProjected);

        var currentBillable = Math.Max(0, currentHotGb - appliedE5Current);
        var projectedBillable = Math.Max(0, projectedHotGb - appliedE5Projected);

        var currentMonthly = options.CurrentCommitmentGbPerDay is { } curTier
            ? ComputeTierMonthlyCost(currentBillable, curTier, pricing.AnalyticsPricePerGb)
            : currentBillable * DaysPerMonth * pricing.AnalyticsPricePerGb;
        var projectedPayg = projectedBillable * DaysPerMonth * pricing.AnalyticsPricePerGb;

        var (optCurTier, _) = FindOptimalTier(currentBillable, pricing.AnalyticsPricePerGb);
        var (optProjTier, optProjCost) = FindOptimalTier(projectedBillable, pricing.AnalyticsPricePerGb);

        // Add projected Data Lake ingestion costs for tables moved to Data Lake
        var dataLakeAddOn = entries.Where(e => e.RecommendedAction == TableFinOpsAction.MoveToDataLake).Sum(e => e.ProjectedMonthlyCost);
        var projectedOptimalWithLake = Math.Round(optProjCost + dataLakeAddOn, 2);

        bool cliffRisk = false;
        string? cliffWarning = null;
        if (options.CurrentCommitmentGbPerDay is { } committed && projectedBillable < committed * 0.85)
        {
            cliffRisk = true;
            var wastedGb = Math.Round(committed - projectedBillable, 1);
            var lockedMonthly = Math.Round(ComputeTierMonthlyCost(projectedBillable, committed, pricing.AnalyticsPricePerGb) + dataLakeAddOn, 2);
            cliffWarning = $"Commitment tier cliff: offloading/un-ingesting drops billable Analytics volume to {projectedBillable:0.#} GB/day, which is {wastedGb:0.#} GB/day below your {committed} GB/day commitment tier. Keeping the {committed} GB/day tier would still bill ~{pricing.Currency} {lockedMonthly:0.00}/mo; schedule a commitment tier step-down to {(optProjTier is null ? "Pay-As-You-Go" : $"{optProjTier} GB/day")} (31-day lock applies) to realise ~{pricing.Currency} {projectedOptimalWithLake:0.00}/mo.";
        }

        return new CommitmentTierEvaluation(
            options.CurrentCommitmentGbPerDay,
            Math.Round(currentHotGb, 2),
            Math.Round(projectedHotGb, 2),
            Math.Round(appliedE5Current, 2),
            Math.Round(currentBillable, 2),
            Math.Round(projectedBillable, 2),
            Math.Round(currentMonthly, 2),
            Math.Round(projectedPayg + dataLakeAddOn, 2),
            optCurTier,
            optProjTier,
            projectedOptimalWithLake,
            cliffRisk,
            cliffWarning);
    }

    internal static double ComputeTierMonthlyCost(double billableGbPerDay, int tierGbPerDay, double paygPerGb)
    {
        var match = CommitmentTiers.FirstOrDefault(t => t.GbPerDay == tierGbPerDay);
        var discount = match.GbPerDay > 0 ? match.Discount : 0.15;
        var tierRate = paygPerGb * (1.0 - discount);
        var billedGb = Math.Max(billableGbPerDay, tierGbPerDay);
        return billedGb * DaysPerMonth * tierRate;
    }

    internal static (int? TierGbPerDay, double MonthlyCost) FindOptimalTier(double billableGbPerDay, double paygPerGb)
    {
        int? bestTier = null;
        double bestCost = billableGbPerDay * DaysPerMonth * paygPerGb;
        foreach (var (gb, _) in CommitmentTiers)
        {
            var c = ComputeTierMonthlyCost(billableGbPerDay, gb, paygPerGb);
            if (c < bestCost)
            {
                bestCost = c;
                bestTier = gb;
            }
        }
        return (bestTier, bestCost);
    }

    public static async Task<FinOpsPricing> ResolvePricingAsync(FinOpsOptions options, HttpClient? httpClient, List<string> warnings, CancellationToken ct)
    {
        var fallback = ResolveOfflinePricing(options);
        if (!options.FetchLivePrices || (options.AnalyticsPricePerGbOverride.HasValue && options.DataLakePricePerGbOverride.HasValue))
            return fallback;

        var owns = httpClient is null;
        var http = httpClient ?? DroverInternal.CreateHttpClient(TimeSpan.FromSeconds(15));
        try
        {
            var region = options.Region.Trim().ToLowerInvariant();
            var currency = options.Currency.Trim().ToUpperInvariant();
            var url = $"https://prices.azure.com/api/retail/prices?currencyCode={Uri.EscapeDataString(currency)}&$filter=armRegionName eq '{Uri.EscapeDataString(region)}' and (serviceName eq 'Sentinel' or serviceName eq 'Log Analytics') and priceType eq 'Consumption'";
            using var resp = await http.GetAsync(url, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                warnings.Add($"Azure Retail Prices API returned HTTP {(int)resp.StatusCode}; using built-in regional estimate for '{region}'.");
                return fallback;
            }
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (JsonNode.Parse(body) is not JsonObject root || root["Items"] is not JsonArray items)
                return fallback;

            double? sentinelGb = null, laGb = null, auxGb = null;
            foreach (var item in items.OfType<JsonObject>())
            {
                var svc = item["serviceName"]?.GetValue<string>() ?? "";
                var meter = item["meterName"]?.GetValue<string>() ?? "";
                var unit = item["unitOfMeasure"]?.GetValue<string>() ?? "";
                if (!unit.Contains("GB", StringComparison.OrdinalIgnoreCase)) continue;
                if (item["retailPrice"] is not JsonValue pv || !pv.TryGetValue<double>(out var price) || price <= 0) continue;

                if (svc.Equals("Sentinel", StringComparison.OrdinalIgnoreCase) && meter.Contains("Analysis", StringComparison.OrdinalIgnoreCase))
                    sentinelGb ??= price;
                else if (svc.Equals("Log Analytics", StringComparison.OrdinalIgnoreCase) && meter.Contains("Data Ingestion", StringComparison.OrdinalIgnoreCase) && !meter.Contains("Auxiliary", StringComparison.OrdinalIgnoreCase) && !meter.Contains("Basic", StringComparison.OrdinalIgnoreCase))
                    laGb ??= price;
                else if (meter.Contains("Auxiliary", StringComparison.OrdinalIgnoreCase) || meter.Contains("Data Lake", StringComparison.OrdinalIgnoreCase))
                    auxGb ??= price;
            }

            var analytics = options.AnalyticsPricePerGbOverride ?? (sentinelGb.HasValue && laGb.HasValue ? Math.Round(sentinelGb.Value + laGb.Value, 2) : fallback.AnalyticsPricePerGb);
            var lake = options.DataLakePricePerGbOverride ?? (auxGb.HasValue ? Math.Round(auxGb.Value, 2) : fallback.DataLakePricePerGb);
            return new FinOpsPricing(region, currency, analytics, lake, sentinelGb.HasValue || laGb.HasValue ? "Azure Retail Prices API" : fallback.Source);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            warnings.Add($"Could not fetch live Azure retail prices ({ex.Message.Split('\n')[0]}); using built-in regional estimate.");
            return fallback;
        }
        finally
        {
            if (owns) http.Dispose();
        }
    }

    public static FinOpsPricing ResolveOfflinePricing(FinOpsOptions options)
    {
        var region = string.IsNullOrWhiteSpace(options.Region) ? "australiaeast" : options.Region.Trim().ToLowerInvariant();
        var (defAnalytics, defLake) = RegionalDefaults.TryGetValue(region, out var pair) ? pair : (4.30, 0.15);
        return new FinOpsPricing(
            region,
            string.IsNullOrWhiteSpace(options.Currency) ? "USD" : options.Currency.Trim().ToUpperInvariant(),
            options.AnalyticsPricePerGbOverride ?? defAnalytics,
            options.DataLakePricePerGbOverride ?? defLake,
            options.AnalyticsPricePerGbOverride.HasValue ? "override" : $"built-in regional estimate ({region})");
    }

    private static string BuildPromotionKqlTemplate(string table) =>
        $"// Scheduled Sentinel Data Lake KQL job -> promote high-signal subset of {table} into {table}_Promoted_CL\n" +
        $"{table}\n" +
        $"| where TimeGenerated between (ago(1h) .. now())\n" +
        $"// TODO: narrow to high-signal events (e.g. failed auth, denied outbound, high-severity alerts)\n" +
        $"| take 10000";

    public static string RenderMarkdown(FinOpsReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Microsoft Sentinel & Data Lake FinOps Report: `{report.WorkspaceName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Lookback:** {report.LookbackDays} day(s) | **Pricing:** {report.Pricing.Currency} {report.Pricing.AnalyticsPricePerGb:0.00}/GB (Analytics), {report.Pricing.DataLakePricePerGb:0.00}/GB (Data Lake) [{report.Pricing.Source}]");
        sb.AppendLine(FormattableString.Invariant($"- **Observed volume:** {report.TotalGbPerDay:0.##} GB/day (billable hot Analytics: {report.Commitment.CurrentBillableHotGbPerDay:0.##} GB/day after {report.Commitment.E5GrantGbPerDay:0.##} GB/day E5 grant)"));
        sb.AppendLine(FormattableString.Invariant($"- **Estimated current spend:** {report.Pricing.Currency} {report.Commitment.CurrentMonthlySpend:0.00}/mo"));
        sb.AppendLine(FormattableString.Invariant($"- **Potential table-level savings:** {report.Pricing.Currency} {report.TotalPotentialMonthlySavings:0.00}/mo ({report.Pricing.Currency} {report.TotalPotentialAnnualSavings:0.00}/yr)"));
        sb.AppendLine(FormattableString.Invariant($"- **Optimal post-optimisation tier:** {(report.Commitment.OptimalProjectedTierGbPerDay is { } t ? $"{t} GB/day commitment" : "Pay-As-You-Go")} (~{report.Pricing.Currency} {report.Commitment.OptimalProjectedMonthlySpend:0.00}/mo)"));
        if (report.Commitment.CommitmentCliffRisk && report.Commitment.CliffWarning is not null)
        {
            sb.AppendLine();
            sb.AppendLine($"> **Warning (DR-FIN-001):** {report.Commitment.CliffWarning}");
        }
        sb.AppendLine();
        sb.AppendLine("| Table | Plan | GB/day | Enabled Rules | Action | Current/mo | Projected/mo | Savings/mo | Rationale |");
        sb.AppendLine("|---|---|---:|---:|---|---:|---:|---:|---|");
        foreach (var e in report.Tables)
        {
            sb.AppendLine(FormattableString.Invariant($"| `{e.Table}` | {e.CurrentPlan} | {e.GbPerDay:0.###} | {e.EnabledRuleCount} | `{e.RecommendedAction}` | {e.CurrentMonthlyCost:0.00} | {e.ProjectedMonthlyCost:0.00} | {e.MonthlySavings:0.00} | {e.Rationale.Replace("|", "\\|")} |"));
        }
        return sb.ToString();
    }
}
