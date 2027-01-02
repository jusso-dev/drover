using System.Text.Json.Nodes;

namespace Drover.Core.Models;

public enum TableFinOpsAction { KeepAnalytics, UnIngestToDefenderXdr, MoveToDataLake, ApplyDcrFilter, FreeTable }

public sealed class FinOpsOptions
{
    public int Days { get; set; } = 30;
    public string Region { get; set; } = "australiaeast";
    public string Currency { get; set; } = "USD";
    public double? AnalyticsPricePerGbOverride { get; set; }
    public double? DataLakePricePerGbOverride { get; set; }
    public int E5Users { get; set; }
    public int? CurrentCommitmentGbPerDay { get; set; }
    public bool FetchLivePrices { get; set; }
    public bool IncludeWorkbooks { get; set; } = true;
}

public sealed record FinOpsPricing(
    string Region,
    string Currency,
    double AnalyticsPricePerGb,
    double DataLakePricePerGb,
    string Source);

public sealed record TableFinOpsEntry(
    string Table,
    string CurrentPlan,
    double GbPerDay,
    bool IsFreeTable,
    bool IsXdrTable,
    bool IsE5GrantEligible,
    int EnabledRuleCount,
    int XdrOnlyRuleCount,
    int MixedRuleCount,
    int NonRuleReferenceCount,
    TableFinOpsAction RecommendedAction,
    double CurrentMonthlyCost,
    double ProjectedMonthlyCost,
    double MonthlySavings,
    string Rationale,
    List<string> RulesToConvert,
    string? SuggestedPromotionKql = null);

public sealed record CommitmentTierEvaluation(
    int? CurrentCommitmentGbPerDay,
    double CurrentHotGbPerDay,
    double ProjectedHotGbPerDay,
    double E5GrantGbPerDay,
    double CurrentBillableHotGbPerDay,
    double ProjectedBillableHotGbPerDay,
    double CurrentMonthlySpend,
    double ProjectedMonthlySpendPayg,
    int? OptimalCurrentTierGbPerDay,
    int? OptimalProjectedTierGbPerDay,
    double OptimalProjectedMonthlySpend,
    bool CommitmentCliffRisk,
    string? CliffWarning);

public sealed record FinOpsReport(
    string WorkspaceName,
    DateTimeOffset GeneratedAt,
    int LookbackDays,
    FinOpsPricing Pricing,
    CommitmentTierEvaluation Commitment,
    List<TableFinOpsEntry> Tables,
    List<string> Warnings)
{
    public double TotalGbPerDay => Math.Round(Tables.Sum(t => t.GbPerDay), 3);
    public double TotalCurrentMonthlyCost => Math.Round(Tables.Sum(t => t.CurrentMonthlyCost), 2);
    public double TotalPotentialMonthlySavings => Math.Round(Tables.Sum(t => t.MonthlySavings), 2);
    public double TotalPotentialAnnualSavings => Math.Round(TotalPotentialMonthlySavings * 12.0, 2);
}

// ---------------- DCR Simulator ----------------

public sealed record DcrValidationIssue(string Severity, string Code, string FlowName, string Message, string? Fix = null);

public sealed record DcrFlowSimulationResult(
    string FlowName,
    string OutputStream,
    string TargetTable,
    string TransformKql,
    bool IsValid,
    int InputRows,
    int OutputRows,
    int DroppedRows,
    long InputBytes,
    long OutputBytes,
    double ByteReductionPercent,
    double RowReductionPercent,
    List<string> InputColumns,
    List<string> OutputColumns,
    List<string> DroppedColumns,
    List<string> BrokenRuleReferences,
    double? ProjectedMonthlySavings,
    double? ProjectedAnnualSavings,
    List<DcrValidationIssue> Issues,
    List<JsonObject> SampleOutputRows);

public sealed record DcrSimulationReport(
    string SourceName,
    DateTimeOffset GeneratedAt,
    double PricePerGb,
    double? AssumedGbPerDay,
    List<DcrFlowSimulationResult> Flows)
{
    public bool IsValid => Flows.All(f => f.IsValid);
    public int ErrorCount => Flows.Sum(f => f.Issues.Count(i => i.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase)));
    public int WarningCount => Flows.Sum(f => f.Issues.Count(i => i.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase)));
}
