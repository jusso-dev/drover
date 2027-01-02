using System.Text.Json.Nodes;

namespace Drover.Core.Models;

/// <summary>Classification of a Sentinel analytic rule relative to Defender XDR Advanced Hunting tables.</summary>
public enum XdrRuleClassification { SentinelOnly, XdrOnly, Mixed }

public sealed record CutoverRuleMigrationCandidate(
    string RuleId,
    string DisplayName,
    string Kind,
    bool Enabled,
    XdrRuleClassification Classification,
    List<string> XdrTables,
    List<string> SentinelTables,
    string SuggestedSchedule,
    List<string> MigrationGaps,
    bool DuplicateInDefender = false);

public sealed record CutoverPreflightReport(
    string TargetName,
    DateTimeOffset GeneratedAt,
    List<Services.DoctorFinding> Findings,
    List<CutoverRuleMigrationCandidate> Candidates,
    List<string> ActiveDefenderConnectors,
    List<string> OfficeActivityConsumers,
    List<string> AzureDiagnosticsConsumers,
    List<string> Warnings)
{
    public int ErrorCount => Findings.Count(f => f.Severity.Equals("Error", StringComparison.OrdinalIgnoreCase));
    public int WarningCount => Findings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
    public int InfoCount => Findings.Count(f => f.Severity.Equals("Info", StringComparison.OrdinalIgnoreCase));
    public bool ReadyForCutover => ErrorCount == 0;
}

public sealed record AutomationRuleRefactor(
    string RuleId,
    string DisplayName,
    string? SourcePath,
    List<string> Changes,
    List<string> ManualReviewNotes,
    AutomationRuleDefinition RefactoredRule);

public sealed record PlaybookRefactor(
    string ResourceId,
    string Name,
    List<string> Changes,
    List<string> ManualReviewNotes,
    JsonObject RefactoredDefinition);

public sealed record CustomDetectionScaffold(
    string SourceRuleId,
    string DisplayName,
    string SuggestedFileName,
    List<string> MigrationGaps,
    JsonObject GraphDetectionPayload);

public sealed record CutoverRetirementItem(
    string RuleId,
    string DisplayName,
    string Kind,
    string Reason);

public sealed record CutoverRefactorPlan(
    string TargetName,
    DateTimeOffset GeneratedAt,
    List<AutomationRuleRefactor> AutomationRewrites,
    List<PlaybookRefactor> PlaybookRewrites,
    List<CustomDetectionScaffold> CustomDetectionScaffolds,
    List<CutoverRetirementItem> RulesToRetire,
    List<string> Warnings)
{
    public int TotalOutputs => AutomationRewrites.Count + PlaybookRewrites.Count + CustomDetectionScaffolds.Count;
}
