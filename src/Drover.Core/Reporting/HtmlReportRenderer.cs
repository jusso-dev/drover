using System.Net;
using System.Text;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.Core.Reporting;

public sealed class HtmlReportOptions
{
    public bool RedactThreatIntel { get; set; }
    public bool RedactKql { get; set; }
}

/// <summary>
/// Generates self-contained, print-ready HTML reports for Drover validation, drift plans, and deployments.
/// Styled with Hallmark Cobalt tokens (OKLCH, Space Grotesk + Inter + JetBrains Mono, Stat-Led macrostructure).
/// </summary>
public static class HtmlReportRenderer
{
    public static string RenderPlanReport(
        DroverBundle bundle,
        DeploymentPlan plan,
        string? manifestLabel = null,
        HtmlReportOptions? options = null)
    {
        options ??= new HtmlReportOptions();
        var totalChanges = plan.TotalChangeCount;
        var modeLabel = plan.OfflineMode ? "Offline Plan" : $"Workspace · {plan.WorkspaceName}";
        var heroHeadline = totalChanges == 1
            ? $"1 planned change for {bundle.Name}."
            : $"{totalChanges} planned changes for {bundle.Name}.";
        var heroSub = plan.Validation.IsValid
            ? $"Pre-flight validation passed with {plan.Validation.WarningCount} warning(s). Ready to apply."
            : $"Pre-flight validation found {plan.Validation.ErrorCount} blocking error(s) and {plan.Validation.WarningCount} warning(s).";

        var stats = new List<(string Value, string Label, string Tone)>
        {
            (plan.CreateCount.ToString(), "Create", "ok"),
            ((plan.UpdateCount + plan.ReplaceCount).ToString(), "Update / Replace", "warn"),
            (plan.DeleteCount.ToString(), "Delete", plan.DeleteCount > 0 ? "err" : "muted"),
            (plan.UploadCount.ToString(), "TI Upload", "upload"),
            (plan.UnchangedCount.ToString(), "Unchanged", "muted"),
            (plan.Validation.ErrorCount.ToString(), "Errors", plan.Validation.ErrorCount > 0 ? "err" : "ok")
        };

        var queryLookup = BuildQueryLookup(bundle, options);
        var rowsHtml = new StringBuilder();
        foreach (var item in plan.Items)
        {
            var opKey = item.Operation.ToString().ToLowerInvariant();
            var badgeClass = item.Operation switch
            {
                PlanOperation.Create => "badge--ok",
                PlanOperation.Update or PlanOperation.Replace => "badge--warn",
                PlanOperation.Delete => "badge--err",
                PlanOperation.Upload => "badge--upload",
                _ => "badge--muted"
            };
            var opSymbol = item.Operation switch
            {
                PlanOperation.Create => "+ Create",
                PlanOperation.Update => "~ Update",
                PlanOperation.Replace => "! Replace",
                PlanOperation.Delete => "- Delete",
                PlanOperation.Upload => "^ Upload",
                PlanOperation.Unchanged => "= In sync",
                _ => "- Skip"
            };

            var detailBlock = queryLookup.TryGetValue($"{item.ResourceType}:{item.DisplayName}", out var snippet)
                ? $"<details class=\"row-detail\"><summary>Inspect payload / KQL</summary><pre><code>{E(snippet)}</code></pre></details>"
                : string.Empty;

            var srcMeta = string.IsNullOrWhiteSpace(item.SourcePath)
                ? string.Empty
                : $"<span class=\"mono-sub\">{E(ShortPath(item.SourcePath))}</span>";

            rowsHtml.AppendLine($"""
                <tr data-filter="{opKey}" data-search="{E((item.ResourceType + " " + item.DisplayName + " " + item.Reason).ToLowerInvariant())}">
                  <td data-label="Action"><span class="badge {badgeClass}">{E(opSymbol)}</span></td>
                  <td data-label="Resource"><span class="res-type">{E(item.ResourceType)}</span></td>
                  <td data-label="Name">
                    <div class="item-name">{E(item.DisplayName)}</div>
                    {srcMeta}
                    {detailBlock}
                  </td>
                  <td data-label="Details" class="cell-reason">{E(item.Reason)}</td>
                </tr>
                """);
        }

        var issuesHtml = RenderIssuesSection(plan.Validation);
        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;
        var cliCmd = $"drover apply {QuotePosix(manifestArg)} --dry-run --subscription <sub-id> --rg <resource-group> --workspace <workspace>";
        var psCmd = $"Import-DroverBundle -ManifestPath {QuotePowerShell(manifestArg)} -WhatIf";

        return RenderDocument(
            pageTitle: $"Drover Plan — {bundle.Name}",
            modeTag: options.RedactThreatIntel ? $"{modeLabel} · TLP Redacted" : modeLabel,
            heroFigure: totalChanges.ToString(),
            heroUnit: plan.Validation.IsValid ? "READY" : "BLOCKED",
            heroUnitTone: plan.Validation.IsValid ? "ok" : "err",
            heroHeadline: heroHeadline,
            heroSub: heroSub,
            stats: stats,
            filters:
            [
                ("all", $"All ({plan.Items.Count})"),
                ("create", $"Create ({plan.CreateCount})"),
                ("update", $"Update ({plan.UpdateCount})"),
                ("replace", $"Replace ({plan.ReplaceCount})"),
                ("delete", $"Delete ({plan.DeleteCount})"),
                ("upload", $"Upload ({plan.UploadCount})"),
                ("unchanged", $"Unchanged ({plan.UnchangedCount})")
            ],
            tableHeaders: ["Action", "Resource", "Item", "Details"],
            tableRowsHtml: rowsHtml.ToString(),
            issuesSectionHtml: issuesHtml,
            commandBandTitle: "Reproduce or apply this plan",
            cliCommand: cliCmd,
            psCommand: psCmd,
            generatedAt: plan.GeneratedAt);
    }

    public static string RenderValidationReport(
        DroverBundle bundle,
        ValidationReport report,
        string? manifestLabel = null,
        HtmlReportOptions? options = null)
    {
        options ??= new HtmlReportOptions();
        var totalAssets = bundle.AnalyticRules.Count + bundle.HuntingQueries.Count +
                          bundle.ThreatIntelIndicators.Count + bundle.Watchlists.Count +
                          bundle.AutomationRules.Count + bundle.Workbooks.Count +
                          bundle.Parsers.Count + bundle.ContentHubSolutions.Count;

        var heroHeadline = report.IsValid
            ? $"{totalAssets} assets validated in {bundle.Name}."
            : $"{report.ErrorCount} blocking error(s) found in {bundle.Name}.";
        var heroSub = report.IsValid
            ? $"All Sentinel API constraints, ISO-8601 windows, entity mappings, and KQL syntax checks passed ({report.WarningCount} warning(s))."
            : "Resolve each error below before deploying to Microsoft Sentinel.";

        var stats = new List<(string Value, string Label, string Tone)>
        {
            (bundle.AnalyticRules.Count.ToString(), "Analytic Rules", "ok"),
            (bundle.HuntingQueries.Count.ToString(), "Hunting Queries", "ok"),
            (bundle.ThreatIntelIndicators.Count.ToString(), "TI Indicators", "upload"),
            ((bundle.Watchlists.Count + bundle.AutomationRules.Count + bundle.Workbooks.Count + bundle.Parsers.Count).ToString(), "Ops Assets", "muted"),
            (report.ErrorCount.ToString(), "Errors", report.ErrorCount > 0 ? "err" : "ok"),
            (report.WarningCount.ToString(), "Warnings", report.WarningCount > 0 ? "warn" : "muted")
        };

        var rowsHtml = new StringBuilder();
        var issuesByKey = report.Issues
            .GroupBy(i => $"{i.ResourceType}:{i.ResourceName}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        void AppendAsset(string type, string name, string meta, string? codeSnippet)
        {
            issuesByKey.TryGetValue($"{type}:{name}", out var issues);
            var hasErr = issues?.Any(i => i.Severity == ValidationSeverity.Error) == true;
            var hasWarn = issues?.Any(i => i.Severity == ValidationSeverity.Warning) == true;
            var stateKey = hasErr ? "error" : hasWarn ? "warning" : "pass";
            var badgeClass = hasErr ? "badge--err" : hasWarn ? "badge--warn" : "badge--ok";
            var badgeText = hasErr ? "Error" : hasWarn ? "Warning" : "Pass";

            var notes = issues is { Count: > 0 }
                ? string.Join(" · ", issues.Select(i => $"[{i.Code}] {i.Message}"))
                : meta;

            var detailBlock = !string.IsNullOrWhiteSpace(codeSnippet)
                ? $"<details class=\"row-detail\"><summary>Inspect KQL / STIX</summary><pre><code>{E(codeSnippet)}</code></pre></details>"
                : string.Empty;

            rowsHtml.AppendLine($"""
                <tr data-filter="{stateKey}" data-search="{E((type + " " + name + " " + notes).ToLowerInvariant())}">
                  <td data-label="Status"><span class="badge {badgeClass}">{badgeText}</span></td>
                  <td data-label="Resource"><span class="res-type">{E(type)}</span></td>
                  <td data-label="Name">
                    <div class="item-name">{E(name)}</div>
                    {detailBlock}
                  </td>
                  <td data-label="Notes" class="cell-reason">{E(notes)}</td>
                </tr>
                """);
        }

        foreach (var r in bundle.AnalyticRules)
            AppendAsset("AnalyticRule", r.DisplayName, $"{r.Severity} · {r.Kind} · {r.SourceFormat ?? "Native"}", options.RedactKql ? "// [REDACTED KQL payload]" : r.Query);
        foreach (var h in bundle.HuntingQueries)
            AppendAsset("HuntingQuery", h.DisplayName, $"Tactics: {(h.Tactics.Count > 0 ? string.Join(", ", h.Tactics) : "—")}", options.RedactKql ? "// [REDACTED KQL payload]" : h.Query);
        foreach (var p in bundle.Parsers)
            AppendAsset("KqlParser", p.FunctionAlias, p.DisplayName, options.RedactKql ? "// [REDACTED KQL payload]" : p.Query);
        foreach (var wl in bundle.Watchlists)
            AppendAsset("Watchlist", wl.Alias, $"{wl.Items.Count} row(s) · key: {wl.ItemsSearchKey}", null);
        foreach (var a in bundle.AutomationRules)
            AppendAsset("AutomationRule", a.DisplayName, $"Order {a.Order} · {a.Actions.Count} action(s)", null);
        foreach (var wb in bundle.Workbooks)
            AppendAsset("Workbook", wb.DisplayName, wb.Category, null);
        foreach (var ti in bundle.ThreatIntelIndicators)
        {
            var redactThis = options.RedactThreatIntel && IsSensitiveTlp(ti.TlpLevel);
            var tiName = redactThis
                ? $"[REDACTED — {ti.TlpLevel}] ({ti.IndicatorKind})"
                : (string.IsNullOrWhiteSpace(ti.Name) ? ti.RawValue : ti.Name);
            var tiSnippet = redactThis
                ? $"[REDACTED STIX pattern — {ti.TlpLevel}]"
                : ti.Pattern;
            AppendAsset("ThreatIntel", tiName, $"{ti.IndicatorKind} · confidence {ti.Confidence} · {ti.TlpLevel}", tiSnippet);
        }

        var passCount = totalAssets - report.Issues.Select(i => $"{i.ResourceType}:{i.ResourceName}").Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;

        return RenderDocument(
            pageTitle: $"Drover Validation — {bundle.Name}",
            modeTag: "Static Validation & KQL Lint",
            heroFigure: report.IsValid ? totalAssets.ToString() : report.ErrorCount.ToString(),
            heroUnit: report.IsValid ? "VALID" : "FAILED",
            heroUnitTone: report.IsValid ? "ok" : "err",
            heroHeadline: heroHeadline,
            heroSub: heroSub,
            stats: stats,
            filters:
            [
                ("all", $"All ({totalAssets})"),
                ("pass", $"Pass ({Math.Max(0, passCount)})"),
                ("warning", $"Warnings ({report.WarningCount})"),
                ("error", $"Errors ({report.ErrorCount})")
            ],
            tableHeaders: ["Status", "Resource", "Item", "Validation Notes"],
            tableRowsHtml: rowsHtml.ToString(),
            issuesSectionHtml: RenderIssuesSection(report),
            commandBandTitle: "Re-run validation locally or in CI",
            cliCommand: $"drover validate {manifestArg} --html drover-validation.html --junit drover-junit.xml",
            psCommand: $"Test-DroverContent -ManifestPath '{manifestArg}'",
            generatedAt: DateTimeOffset.UtcNow);
    }

    public static string RenderDeploymentReport(
        DeploymentSummary summary,
        string bundleName = "sentinel-bundle",
        string? manifestLabel = null)
    {
        var durationSec = (summary.CompletedAt - summary.StartedAt).TotalSeconds;
        var modeLabel = summary.DryRun ? "Dry-Run Apply" : "Live Sentinel Apply";
        var heroHeadline = summary.AllSucceeded
            ? $"{summary.SucceededCount} items {(summary.DryRun ? "simulated" : "deployed")} for {bundleName}."
            : $"{summary.FailedCount} deployment failure(s) in {bundleName}.";
        var heroSub = $"Completed in {durationSec:F2} s ({summary.SucceededCount} succeeded, {summary.FailedCount} failed).";

        var stats = new List<(string Value, string Label, string Tone)>
        {
            (summary.SucceededCount.ToString(), "Succeeded", "ok"),
            (summary.FailedCount.ToString(), "Failed", summary.FailedCount > 0 ? "err" : "muted"),
            (summary.Results.Count.ToString(), "Total Items", "muted"),
            ($"{durationSec:F2}s", "Elapsed", "muted")
        };

        var rowsHtml = new StringBuilder();
        foreach (var r in summary.Results)
        {
            var stateKey = r.Succeeded ? "ok" : "failed";
            var badgeClass = r.Succeeded ? "badge--ok" : "badge--err";
            var badgeText = r.Succeeded ? r.Action : "Failed";
            var timing = r.Duration > TimeSpan.Zero ? $"{r.Duration.TotalMilliseconds:F0} ms" : "—";

            rowsHtml.AppendLine($"""
                <tr data-filter="{stateKey}" data-search="{E((r.ResourceType + " " + r.DisplayName + " " + r.Action + " " + (r.Message ?? "")).ToLowerInvariant())}">
                  <td data-label="Result"><span class="badge {badgeClass}">{E(badgeText)}</span></td>
                  <td data-label="Resource"><span class="res-type">{E(r.ResourceType)}</span></td>
                  <td data-label="Name">
                    <div class="item-name">{E(r.DisplayName)}</div>
                    <span class="mono-sub">{E(r.ResourceId)}</span>
                  </td>
                  <td data-label="Details" class="cell-reason">{E(string.IsNullOrWhiteSpace(r.Message) ? timing : $"{r.Message} ({timing})")}</td>
                </tr>
                """);
        }

        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;

        return RenderDocument(
            pageTitle: $"Drover Deployment — {bundleName}",
            modeTag: modeLabel,
            heroFigure: summary.SucceededCount.ToString(),
            heroUnit: summary.AllSucceeded ? (summary.DryRun ? "DRY-RUN OK" : "DEPLOYED") : "ERRORS",
            heroUnitTone: summary.AllSucceeded ? "ok" : "err",
            heroHeadline: heroHeadline,
            heroSub: heroSub,
            stats: stats,
            filters:
            [
                ("all", $"All ({summary.Results.Count})"),
                ("ok", $"Succeeded ({summary.SucceededCount})"),
                ("failed", $"Failed ({summary.FailedCount})")
            ],
            tableHeaders: ["Result", "Resource", "Item", "Details"],
            tableRowsHtml: rowsHtml.ToString(),
            issuesSectionHtml: string.Empty,
            commandBandTitle: "Re-run deployment",
            cliCommand: $"drover apply {manifestArg} --html drover-apply.html",
            psCommand: $"Import-DroverBundle -ManifestPath '{manifestArg}'",
            generatedAt: summary.CompletedAt);
    }

    private static string RenderIssuesSection(ValidationReport report)
    {
        if (report.Issues.Count == 0) return string.Empty;

        var sb = new StringBuilder();
        sb.AppendLine("<section class=\"section\" aria-labelledby=\"issues-heading\">");
        sb.AppendLine("  <h2 id=\"issues-heading\" class=\"sec-title\">Validation findings</h2>");
        sb.AppendLine("  <ul class=\"issue-list\">");
        foreach (var issue in report.Issues)
        {
            var cls = issue.Severity switch
            {
                ValidationSeverity.Error => "badge--err",
                ValidationSeverity.Warning => "badge--warn",
                _ => "badge--muted"
            };
            var src = string.IsNullOrWhiteSpace(issue.SourcePath) ? string.Empty : $" <span class=\"mono-sub\">{E(ShortPath(issue.SourcePath))}</span>";
            sb.AppendLine($"""
                <li class="issue-row">
                  <span class="badge {cls}">{E(issue.Code)}</span>
                  <div class="issue-body">
                    <strong>{E(issue.ResourceType)} / {E(issue.ResourceName)}</strong>{src}
                    <p>{E(issue.Message)}</p>
                  </div>
                </li>
                """);
        }
        sb.AppendLine("  </ul>");
        sb.AppendLine("</section>");
        return sb.ToString();
    }

    public static string RenderMultiWorkspaceReport(
        string bundleName,
        IReadOnlyList<WorkspaceRolloutOutcome> outcomes,
        bool isPlanOnly,
        string? manifestLabel = null)
    {
        var totalWorkspaces = outcomes.Count;
        var succeededWorkspaces = outcomes.Count(o => o.Succeeded);
        var failedWorkspaces = totalWorkspaces - succeededWorkspaces;
        var totalChanges = outcomes.Sum(o => o.ChangeCount);

        var heroHeadline = failedWorkspaces == 0
            ? $"{totalWorkspaces} Sentinel workspace(s) {(isPlanOnly ? "planned" : "deployed")} for {bundleName}."
            : $"{failedWorkspaces} of {totalWorkspaces} workspace(s) failed during {bundleName} rollout.";
        var heroSub = $"{succeededWorkspaces} succeeded, {failedWorkspaces} failed · {totalChanges} total resource change(s) across fleet.";

        var stats = new List<(string Value, string Label, string Tone)>
        {
            (totalWorkspaces.ToString(), "Workspaces", "muted"),
            (succeededWorkspaces.ToString(), "Succeeded", "ok"),
            (failedWorkspaces.ToString(), "Failed", failedWorkspaces > 0 ? "err" : "muted"),
            (totalChanges.ToString(), "Total Changes", "upload"),
            (outcomes.Count(o => o.IsCanary).ToString(), "Canary", "warn"),
            (outcomes.Sum(o => o.SkippedCount).ToString(), "In Sync", "muted")
        };

        var rowsHtml = new StringBuilder();
        foreach (var o in outcomes)
        {
            var stateKey = o.Succeeded ? "ok" : "failed";
            var badgeClass = o.Succeeded ? "badge--ok" : "badge--err";
            var badgeText = o.Succeeded ? (o.IsCanary ? "Canary OK" : "Succeeded") : "Failed";
            var details = !string.IsNullOrWhiteSpace(o.ErrorMessage)
                ? o.ErrorMessage
                : $"{o.ChangeCount} change(s), {o.SkippedCount} unchanged ({o.Duration.TotalSeconds:F1}s)";

            rowsHtml.AppendLine($"""
                <tr data-filter="{stateKey}" data-search="{E((o.TargetName + " " + o.WorkspaceName + " " + details).ToLowerInvariant())}">
                  <td data-label="Status"><span class="badge {badgeClass}">{E(badgeText)}</span></td>
                  <td data-label="Target"><span class="res-type">{E(o.TargetName)}</span></td>
                  <td data-label="Workspace">
                    <div class="item-name">{E(o.WorkspaceName)}</div>
                    <span class="mono-sub">{E(o.SubscriptionId)} / {E(o.ResourceGroupName)}</span>
                  </td>
                  <td data-label="Outcome" class="cell-reason">{E(details)}</td>
                </tr>
                """);
        }

        var manifestArg = string.IsNullOrWhiteSpace(manifestLabel) ? "drover.yaml" : manifestLabel;
        return RenderDocument(
            pageTitle: $"Drover Fleet Rollout — {bundleName}",
            modeTag: isPlanOnly ? "Multi-Workspace Fleet Plan" : "Multi-Workspace Fleet Apply",
            heroFigure: totalWorkspaces.ToString(),
            heroUnit: failedWorkspaces == 0 ? "HEALTHY" : "DEGRADED",
            heroUnitTone: failedWorkspaces == 0 ? "ok" : "err",
            heroHeadline: heroHeadline,
            heroSub: heroSub,
            stats: stats,
            filters:
            [
                ("all", $"All ({totalWorkspaces})"),
                ("ok", $"Succeeded ({succeededWorkspaces})"),
                ("failed", $"Failed ({failedWorkspaces})")
            ],
            tableHeaders: ["Status", "Target", "Workspace", "Outcome"],
            tableRowsHtml: rowsHtml.ToString(),
            issuesSectionHtml: string.Empty,
            commandBandTitle: "Re-run multi-workspace rollout",
            cliCommand: $"drover {(isPlanOnly ? "plan" : "apply")} {QuotePosix(manifestArg)} --html fleet-report.html",
            psCommand: $"Import-DroverBundle -ManifestPath {QuotePowerShell(manifestArg)} -WhatIf",
            generatedAt: DateTimeOffset.UtcNow);
    }

    private static bool IsSensitiveTlp(string? tlpLevel)
    {
        if (string.IsNullOrWhiteSpace(tlpLevel)) return true;
        var norm = tlpLevel.Trim().ToUpperInvariant();
        return norm is "TLP:RED" or "TLP:AMBER" or "TLP:AMBER+STRICT";
    }

    private static Dictionary<string, string> BuildQueryLookup(DroverBundle bundle, HtmlReportOptions options)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in bundle.AnalyticRules)
        {
            if (!string.IsNullOrWhiteSpace(r.Query))
                map[$"AnalyticRule:{r.DisplayName}"] = options.RedactKql ? "// [REDACTED KQL payload]" : r.Query;
        }
        foreach (var h in bundle.HuntingQueries)
        {
            if (!string.IsNullOrWhiteSpace(h.Query))
                map[$"HuntingQuery:{h.DisplayName}"] = options.RedactKql ? "// [REDACTED KQL payload]" : h.Query;
        }
        foreach (var p in bundle.Parsers)
        {
            if (!string.IsNullOrWhiteSpace(p.Query))
                map[$"KqlParser:{p.FunctionAlias}"] = options.RedactKql ? "// [REDACTED KQL payload]" : p.Query;
        }
        if (bundle.ThreatIntelIndicators.Count > 0)
        {
            var sample = string.Join("\n", bundle.ThreatIntelIndicators.Take(10).Select(i =>
                options.RedactThreatIntel && IsSensitiveTlp(i.TlpLevel)
                    ? $"[REDACTED — {i.TlpLevel}]  // kind={i.IndicatorKind}, confidence={i.Confidence}"
                    : $"{i.Pattern}  // {i.TlpLevel}, confidence={i.Confidence}"));
            if (bundle.ThreatIntelIndicators.Count > 10)
                sample += $"\n// … and {bundle.ThreatIntelIndicators.Count - 10} more STIX 2.1 indicator(s)";
            map[$"ThreatIntel:{bundle.ThreatIntelIndicators.Count} STIX 2.1 indicator(s)"] = sample;
        }
        return map;
    }

    private static string RenderDocument(
        string pageTitle,
        string modeTag,
        string heroFigure,
        string heroUnit,
        string heroUnitTone,
        string heroHeadline,
        string heroSub,
        List<(string Value, string Label, string Tone)> stats,
        List<(string Key, string Label)> filters,
        string[] tableHeaders,
        string tableRowsHtml,
        string issuesSectionHtml,
        string commandBandTitle,
        string cliCommand,
        string psCommand,
        DateTimeOffset generatedAt)
    {
        var statStrip = new StringBuilder();
        foreach (var (val, label, tone) in stats)
        {
            statStrip.AppendLine($"""
                <div class="stat-cell">
                  <div class="stat-val stat-val--{tone} tnum">{E(val)}</div>
                  <div class="stat-lbl">{E(label)}</div>
                </div>
                """);
        }

        var filterBtns = new StringBuilder();
        for (var i = 0; i < filters.Count; i++)
        {
            var (key, label) = filters[i];
            var active = i == 0 ? " is-active" : string.Empty;
            var pressed = i == 0 ? "true" : "false";
            filterBtns.AppendLine($"""<button type="button" class="chip{active}" data-filter-btn="{E(key)}" aria-pressed="{pressed}">{E(label)}</button>""");
        }

        var headersHtml = string.Join("\n", tableHeaders.Select(h => $"<th scope=\"col\">{E(h)}</th>"));

        return $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="utf-8" />
              <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
              <title>{{E(pageTitle)}}</title>
              <link rel="preconnect" href="https://fonts.googleapis.com" />
              <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
              <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@500;600;700&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
              <style>
            /* Hallmark · pre-emit critique: P5 H5 E5 S5 R5 V5
             * Hallmark · genre: modern-minimal · macrostructure: Stat-Led · theme: Cobalt · enrichment: none · nav: N9 · footer: Ft2
             * H4 Stat-Led knobs: number=tabular-display, qualifier=inline-right, secondary=row-of-six · F3 Tabular knobs: cols=4, rules=every-row, numbers=tabular
             * contrast: pass (40-41) · slop: pass (42-45) · honest: pass (46) · chrome: pass (47) · tokens: pass (48) · responsive: pass (49) · icons: pass (30) · mobile: pass (34, 49, 50-57)
             */
            :root {
              --color-paper: oklch(98.5% 0.004 250);
              --color-paper-2: oklch(96.4% 0.007 250);
              --color-paper-3: oklch(93.6% 0.010 252);
              --color-ink: oklch(23.5% 0.020 258);
              --color-ink-2: oklch(34.0% 0.018 257);
              --color-muted: oklch(50.5% 0.015 256);
              --color-rule: oklch(88.5% 0.010 254);
              --color-rule-2: oklch(78.0% 0.014 254);
              --color-accent: oklch(50.0% 0.210 256);
              --color-accent-hover: oklch(44.5% 0.215 256);
              --color-accent-soft: oklch(94.5% 0.032 256);
              --color-accent-ink: oklch(98.5% 0.004 250);
              --color-focus: oklch(50.0% 0.210 256);
              --color-graphite: oklch(20.5% 0.018 260);
              --color-graphite-2: oklch(25.0% 0.020 260);
              --color-graphite-rule: oklch(33.0% 0.020 260);
              --color-graphite-ink: oklch(95.0% 0.006 250);
              --color-graphite-muted: oklch(72.0% 0.014 254);
              --color-graphite-accent: oklch(74.0% 0.155 252);
              --color-ok: oklch(45.0% 0.140 152);
              --color-ok-soft: oklch(95.0% 0.032 152);
              --color-warn: oklch(48.0% 0.135 65);
              --color-warn-soft: oklch(95.5% 0.038 75);
              --color-err: oklch(48.0% 0.185 24);
              --color-err-soft: oklch(95.0% 0.030 24);
              --color-upload: oklch(46.0% 0.165 292);
              --color-upload-soft: oklch(94.8% 0.030 292);
              --font-display: 'Space Grotesk', system-ui, -apple-system, 'Segoe UI', sans-serif;
              --font-body: 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif;
              --font-mono: 'JetBrains Mono', ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace;
              --space-2xs: 0.25rem;
              --space-xs: 0.5rem;
              --space-sm: 0.75rem;
              --space-md: 1rem;
              --space-lg: 1.5rem;
              --space-xl: 2.25rem;
              --space-2xl: 3.5rem;
              --radius-sm: 4px;
              --radius-md: 6px;
              --radius-lg: 10px;
              --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
              --dur-fast: 140ms;
              --dur-med: 240ms;
              --shadow-subtle: 0 1px 2px oklch(23.5% 0.020 258 / 0.06);
            }

            :root[data-theme-mode="dark"] {
              --color-paper: oklch(17.5% 0.016 260);
              --color-paper-2: oklch(21.5% 0.018 260);
              --color-paper-3: oklch(26.0% 0.020 260);
              --color-ink: oklch(94.5% 0.008 250);
              --color-ink-2: oklch(82.0% 0.012 252);
              --color-muted: oklch(68.0% 0.014 254);
              --color-rule: oklch(29.0% 0.018 260);
              --color-rule-2: oklch(38.0% 0.020 258);
              --color-accent: oklch(68.0% 0.175 254);
              --color-accent-hover: oklch(74.0% 0.165 254);
              --color-accent-soft: oklch(26.0% 0.055 256);
              --color-accent-ink: oklch(14.5% 0.016 260);
              --color-focus: oklch(72.0% 0.165 254);
              --color-graphite: oklch(13.5% 0.016 262);
              --color-graphite-2: oklch(18.0% 0.018 260);
              --color-graphite-rule: oklch(27.0% 0.018 260);
              --color-ok: oklch(74.0% 0.145 152);
              --color-ok-soft: oklch(24.0% 0.045 152);
              --color-warn: oklch(78.0% 0.135 72);
              --color-warn-soft: oklch(25.0% 0.045 72);
              --color-err: oklch(72.0% 0.165 24);
              --color-err-soft: oklch(25.0% 0.050 24);
              --color-upload: oklch(74.0% 0.145 292);
              --color-upload-soft: oklch(25.0% 0.050 292);
            }

            @media (prefers-color-scheme: dark) {
              :root:not([data-theme-mode="light"]) {
                --color-paper: oklch(17.5% 0.016 260);
                --color-paper-2: oklch(21.5% 0.018 260);
                --color-paper-3: oklch(26.0% 0.020 260);
                --color-ink: oklch(94.5% 0.008 250);
                --color-ink-2: oklch(82.0% 0.012 252);
                --color-muted: oklch(68.0% 0.014 254);
                --color-rule: oklch(29.0% 0.018 260);
                --color-rule-2: oklch(38.0% 0.020 258);
                --color-accent: oklch(68.0% 0.175 254);
                --color-accent-hover: oklch(74.0% 0.165 254);
                --color-accent-soft: oklch(26.0% 0.055 256);
                --color-accent-ink: oklch(14.5% 0.016 260);
                --color-focus: oklch(72.0% 0.165 254);
                --color-graphite: oklch(13.5% 0.016 262);
                --color-graphite-2: oklch(18.0% 0.018 260);
                --color-graphite-rule: oklch(27.0% 0.018 260);
                --color-ok: oklch(74.0% 0.145 152);
                --color-ok-soft: oklch(24.0% 0.045 152);
                --color-warn: oklch(78.0% 0.135 72);
                --color-warn-soft: oklch(25.0% 0.045 72);
                --color-err: oklch(72.0% 0.165 24);
                --color-err-soft: oklch(25.0% 0.050 24);
                --color-upload: oklch(74.0% 0.145 292);
                --color-upload-soft: oklch(25.0% 0.050 292);
              }
            }

            *, *::before, *::after { box-sizing: border-box; }
            html, body { margin: 0; padding: 0; overflow-x: clip; }
            body {
              background: var(--color-paper);
              color: var(--color-ink-2);
              font-family: var(--font-body);
              font-size: 1rem;
              line-height: 1.55;
              -webkit-font-smoothing: antialiased;
            }
            .tnum { font-variant-numeric: tabular-nums; }
            .wrap { width: 100%; max-width: 72rem; margin-inline: auto; padding-inline: clamp(1rem, 4vw, 2.5rem); }

            /* Top edge-aligned bar (N9) */
            .topbar {
              border-bottom: 1px solid var(--color-rule);
              background: var(--color-paper);
            }
            .topbar__inner {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: var(--space-md);
              padding-block: var(--space-md);
            }
            .brand {
              display: inline-flex;
              align-items: center;
              gap: var(--space-xs);
              font-family: var(--font-display);
              font-weight: 700;
              font-size: 1.05rem;
              letter-spacing: -0.02em;
              color: var(--color-ink);
              white-space: nowrap;
            }
            .brand__mark {
              display: inline-block;
              width: 0.65rem;
              height: 0.65rem;
              background: var(--color-accent);
              border-radius: 2px;
            }
            .topbar__meta {
              display: flex;
              align-items: center;
              gap: var(--space-sm);
              flex-wrap: wrap;
              justify-content: flex-end;
            }
            .mode-tag {
              font-family: var(--font-mono);
              font-size: 0.75rem;
              font-weight: 500;
              letter-spacing: 0.05em;
              text-transform: uppercase;
              color: var(--color-muted);
            }
            .btn {
              display: inline-flex;
              align-items: center;
              justify-content: center;
              min-height: 36px;
              padding: 0 var(--space-sm);
              border-radius: var(--radius-md);
              font-family: var(--font-body);
              font-size: 0.875rem;
              font-weight: 500;
              white-space: nowrap;
              cursor: pointer;
              border: 1px solid var(--color-rule-2);
              background: var(--color-paper);
              color: var(--color-ink);
              transition: background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out);
            }
            .btn:hover { background: var(--color-paper-2); border-color: var(--color-accent); }
            .btn:active { transform: translateY(1px); }
            .btn:disabled, .chip:disabled, .copy-btn:disabled, .search-input:disabled { opacity: 0.55; cursor: not-allowed; }
            .btn:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 2px; }
            .btn--primary {
              background: var(--color-accent);
              border-color: var(--color-accent);
              color: var(--color-accent-ink);
            }
            .btn--primary:hover { background: var(--color-accent-hover); border-color: var(--color-accent-hover); }

            /* Stat-Led Hero (H4) */
            .stat-hero {
              padding-block: var(--space-xl) var(--space-2xl);
              border-bottom: 1px solid var(--color-rule);
            }
            .stat-hero__grid {
              display: grid;
              grid-template-columns: minmax(0, 1fr);
              gap: var(--space-lg);
              align-items: end;
            }
            .hero-fig-wrap {
              display: flex;
              align-items: baseline;
              gap: var(--space-sm);
              flex-wrap: wrap;
            }
            .hero-fig {
              font-family: var(--font-display);
              font-weight: 700;
              font-style: normal;
              font-size: clamp(3.25rem, 8vw, 5.5rem);
              line-height: 0.95;
              letter-spacing: -0.04em;
              color: var(--color-ink);
            }
            .hero-unit {
              font-family: var(--font-mono);
              font-size: 0.78rem;
              font-weight: 600;
              letter-spacing: 0.08em;
              padding: 0.25rem 0.5rem;
              border-radius: var(--radius-sm);
            }
            .hero-unit--ok { background: var(--color-ok-soft); color: var(--color-ok); }
            .hero-unit--err { background: var(--color-err-soft); color: var(--color-err); }
            .hero-title {
              margin: 0 0 var(--space-xs);
              font-family: var(--font-display);
              font-weight: 600;
              font-style: normal;
              font-size: clamp(1.5rem, 3vw, 2.25rem);
              line-height: 1.15;
              letter-spacing: -0.025em;
              color: var(--color-ink);
              overflow-wrap: anywhere;
              min-width: 0;
            }
            .hero-sub { margin: 0; max-width: 62ch; color: var(--color-muted); font-size: 0.98rem; }

            /* Supporting Stat Strip (T4) */
            .stat-strip {
              display: grid;
              grid-template-columns: repeat(2, minmax(0, 1fr));
              border-bottom: 1px solid var(--color-rule);
            }
            .stat-cell {
              padding: var(--space-lg) var(--space-md);
              border-bottom: 1px solid var(--color-rule);
              border-inline-end: 1px solid var(--color-rule);
            }
            .stat-cell:nth-child(2n) { border-inline-end: none; }
            .stat-val {
              font-family: var(--font-display);
              font-size: 1.75rem;
              font-weight: 700;
              line-height: 1.1;
              letter-spacing: -0.02em;
            }
            .stat-val--ok { color: var(--color-ok); }
            .stat-val--warn { color: var(--color-warn); }
            .stat-val--err { color: var(--color-err); }
            .stat-val--upload { color: var(--color-upload); }
            .stat-val--muted { color: var(--color-ink); }
            .stat-lbl {
              margin-top: var(--space-2xs);
              font-family: var(--font-mono);
              font-size: 0.72rem;
              text-transform: uppercase;
              letter-spacing: 0.06em;
              color: var(--color-muted);
            }

            /* Toolbar & Spec Sheet Table (F3) */
            .section { padding-block: var(--space-xl); }
            .sec-title {
              margin: 0 0 var(--space-md);
              font-family: var(--font-display);
              font-weight: 600;
              font-style: normal;
              font-size: 1.25rem;
              letter-spacing: -0.02em;
              color: var(--color-ink);
            }
            .toolbar {
              display: flex;
              flex-direction: column;
              gap: var(--space-sm);
              margin-bottom: var(--space-md);
            }
            .chips { display: flex; flex-wrap: wrap; gap: var(--space-xs); }
            .chip {
              min-height: 40px;
              padding: 0 var(--space-sm);
              border: 1px solid var(--color-rule);
              border-radius: var(--radius-md);
              background: var(--color-paper);
              color: var(--color-ink-2);
              font-family: var(--font-mono);
              font-size: 0.78rem;
              line-height: 1;
              white-space: nowrap;
              cursor: pointer;
              transition: border-color var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out);
            }
            .chip:hover { border-color: var(--color-rule-2); background: var(--color-paper-2); }
            .chip:active { transform: translateY(1px); }
            .chip.is-active {
              border-color: var(--color-accent);
              background: var(--color-accent-soft);
              color: var(--color-accent);
              font-weight: 600;
            }
            .chip:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 2px; }
            .search-input {
              width: 100%;
              min-height: 40px;
              padding: 0 var(--space-sm);
              border: 1px solid var(--color-rule-2);
              border-radius: var(--radius-md);
              outline: 2px solid transparent;
              outline-offset: 1px;
              background: var(--color-paper);
              color: var(--color-ink);
              font-family: var(--font-body);
              font-size: 0.9rem;
            }
            .search-input:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 1px; border-color: var(--color-accent); }

            .spec-table {
              width: 100%;
              border-collapse: collapse;
              border-top: 1px solid var(--color-rule-2);
            }
            .spec-table thead { display: none; }
            .spec-table tr {
              display: block;
              padding-block: var(--space-md);
              border-bottom: 1px solid var(--color-rule);
            }
            .spec-table tr.is-hidden { display: none; }
            .spec-table td {
              display: block;
              padding-block: var(--space-2xs);
              vertical-align: top;
            }
            .spec-table td::before {
              content: attr(data-label);
              display: inline-block;
              min-width: 5.5rem;
              font-family: var(--font-mono);
              font-size: 0.7rem;
              text-transform: uppercase;
              letter-spacing: 0.06em;
              color: var(--color-muted);
              margin-inline-end: var(--space-xs);
            }
            .badge {
              display: inline-block;
              padding: 0.18rem 0.5rem;
              border-radius: var(--radius-sm);
              font-family: var(--font-mono);
              font-size: 0.74rem;
              font-weight: 600;
              white-space: nowrap;
            }
            .badge--ok { background: var(--color-ok-soft); color: var(--color-ok); }
            .badge--warn { background: var(--color-warn-soft); color: var(--color-warn); }
            .badge--err { background: var(--color-err-soft); color: var(--color-err); }
            .badge--upload { background: var(--color-upload-soft); color: var(--color-upload); }
            .badge--muted { background: var(--color-paper-2); color: var(--color-muted); }
            .res-type {
              font-family: var(--font-mono);
              font-size: 0.8rem;
              color: var(--color-ink);
            }
            .item-name { font-weight: 600; color: var(--color-ink); overflow-wrap: anywhere; }
            .mono-sub {
              display: block;
              font-family: var(--font-mono);
              font-size: 0.74rem;
              color: var(--color-muted);
              margin-top: 2px;
              overflow-wrap: anywhere;
            }
            .cell-reason { color: var(--color-ink-2); font-size: 0.9rem; }
            .row-detail { margin-top: var(--space-xs); }
            .row-detail summary {
              font-family: var(--font-mono);
              font-size: 0.76rem;
              color: var(--color-accent);
              cursor: pointer;
              white-space: nowrap;
            }
            .row-detail summary:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 2px; }
            .row-detail pre {
              margin: var(--space-xs) 0 0;
              padding: var(--space-sm);
              border: 1px solid var(--color-graphite-rule);
              border-radius: var(--radius-md);
              background: var(--color-graphite);
              color: var(--color-graphite-ink);
              font-family: var(--font-mono);
              font-size: 0.78rem;
              line-height: 1.5;
              overflow-x: auto;
              max-width: 100%;
            }

            /* Validation Issues List */
            .issue-list { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--color-rule); }
            .issue-row {
              display: flex;
              flex-direction: column;
              align-items: flex-start;
              gap: var(--space-xs);
              padding-block: var(--space-md);
              border-bottom: 1px solid var(--color-rule);
            }
            .issue-body strong { color: var(--color-ink); font-size: 0.92rem; }
            .issue-body p { margin: var(--space-2xs) 0 0; color: var(--color-ink-2); font-size: 0.9rem; }

            /* Dark Graphite Showcase Band (Cobalt Signature 8) */
            .graphite-band {
              background: var(--color-graphite);
              color: var(--color-graphite-ink);
              padding-block: var(--space-2xl);
              margin-top: var(--space-lg);
            }
            .graphite-band .sec-title { color: var(--color-graphite-ink); }
            .cmd-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-md); }
            .cmd-frame {
              border-top: 1px solid var(--color-graphite-rule);
              border-bottom: 1px solid var(--color-graphite-rule);
              padding-block: var(--space-md);
            }
            .cmd-head {
              display: flex;
              align-items: center;
              justify-content: space-between;
              gap: var(--space-sm);
              margin-bottom: var(--space-xs);
            }
            .cmd-lbl {
              font-family: var(--font-mono);
              font-size: 0.72rem;
              letter-spacing: 0.08em;
              text-transform: uppercase;
              color: var(--color-graphite-muted);
            }
            .copy-btn {
              min-height: 32px;
              padding: 0 var(--space-sm);
              border: 1px solid var(--color-graphite-rule);
              border-radius: var(--radius-md);
              background: var(--color-graphite-2);
              color: var(--color-graphite-ink);
              font-family: var(--font-mono);
              font-size: 0.74rem;
              white-space: nowrap;
              cursor: pointer;
              transition: border-color var(--dur-fast) var(--ease-out);
            }
            .copy-btn:hover { border-color: var(--color-graphite-accent); }
            .copy-btn:focus-visible { outline: 2px solid var(--color-graphite-accent); outline-offset: 2px; }
            .cmd-frame pre {
              margin: 0;
              font-family: var(--font-mono);
              font-size: 0.84rem;
              color: var(--color-graphite-ink);
              overflow-x: auto;
            }

            /* Footer (Ft2 Inline Single Line) */
            .foot-line {
              border-top: 1px solid var(--color-rule);
              padding-block: var(--space-lg);
              font-family: var(--font-mono);
              font-size: 0.76rem;
              color: var(--color-muted);
            }
            .foot-line p { margin: 0; }

            @media (min-width: 40rem) {
              .stat-strip { grid-template-columns: repeat(3, minmax(0, 1fr)); }
              .stat-cell:nth-child(2n) { border-inline-end: 1px solid var(--color-rule); }
              .stat-cell:nth-child(3n) { border-inline-end: none; }
              .toolbar { flex-direction: row; align-items: center; justify-content: space-between; }
              .search-input { width: 18rem; }
              .issue-row { flex-direction: row; align-items: flex-start; gap: var(--space-md); }
            }

            @media (min-width: 60rem) {
              .stat-hero__grid { grid-template-columns: auto minmax(0, 1fr); gap: var(--space-2xl); }
              .stat-strip { grid-template-columns: repeat(6, minmax(0, 1fr)); }
              .stat-cell { border-bottom: none; border-inline-end: 1px solid var(--color-rule); }
              .stat-cell:nth-child(3n) { border-inline-end: 1px solid var(--color-rule); }
              .stat-cell:last-child { border-inline-end: none; }
              .spec-table thead { display: table-header-group; }
              .spec-table th {
                text-align: start;
                padding: var(--space-sm) var(--space-sm) var(--space-sm) 0;
                font-family: var(--font-mono);
                font-size: 0.72rem;
                text-transform: uppercase;
                letter-spacing: 0.06em;
                color: var(--color-muted);
                border-bottom: 1px solid var(--color-rule-2);
              }
              .spec-table tr { display: table-row; padding-block: 0; }
              .spec-table tr.is-hidden { display: none; }
              .spec-table td {
                display: table-cell;
                padding: var(--space-sm) var(--space-md) var(--space-sm) 0;
              }
              .spec-table td::before { display: none; }
              .cmd-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-xl); }
            }

            @media (prefers-reduced-motion: reduce) {
              *, *::before, *::after { transition: none !important; animation: none !important; }
            }

            @media print {
              .topbar .btn, .toolbar, .graphite-band { display: none !important; }
              body { background: var(--color-paper); }
              #drover-table tr.is-hidden { display: table-row !important; }
              .row-detail { display: block; }
            }
              </style>
            </head>
            <body>
              <header class="topbar">
                <div class="wrap topbar__inner">
                  <span class="brand"><span class="brand__mark" aria-hidden="true"></span>Drover</span>
                  <div class="topbar__meta">
                    <span class="mode-tag">{{E(modeTag)}}</span>
                    <button type="button" class="btn" id="report-theme-toggle" aria-label="Toggle dark mode">Dark</button>
                    <button type="button" class="btn" onclick="window.print()">Print PDF</button>
                  </div>
                </div>
              </header>

              <main>
                <section class="stat-hero">
                  <div class="wrap stat-hero__grid">
                    <div class="hero-fig-wrap">
                      <span class="hero-fig tnum">{{E(heroFigure)}}</span>
                      <span class="hero-unit hero-unit--{{heroUnitTone}}">{{E(heroUnit)}}</span>
                    </div>
                    <div>
                      <h1 class="hero-title">{{E(heroHeadline)}}</h1>
                      <p class="hero-sub">{{E(heroSub)}}</p>
                    </div>
                  </div>
                </section>

                <section aria-label="Summary metrics">
                  <div class="wrap stat-strip">
                    {{statStrip}}
                  </div>
                </section>

                <div class="wrap">
                  <section class="section" aria-labelledby="items-heading">
                    <h2 id="items-heading" class="sec-title">Bundle inventory</h2>
                    <div class="toolbar">
                      <div class="chips" role="group" aria-label="Filter items">
                        {{filterBtns}}
                      </div>
                      <input type="search" id="drover-search" class="search-input" placeholder="Filter by rule, resource, or detail…" aria-label="Filter report items" />
                    </div>
                    <table class="spec-table" id="drover-table">
                      <thead>
                        <tr>{{headersHtml}}</tr>
                      </thead>
                      <tbody>
                        {{tableRowsHtml}}
                      </tbody>
                    </table>
                  </section>

                  {{issuesSectionHtml}}
                </div>

                <section class="graphite-band" aria-labelledby="cmd-heading">
                  <div class="wrap">
                    <h2 id="cmd-heading" class="sec-title">{{E(commandBandTitle)}}</h2>
                    <div class="cmd-grid">
                      <div class="cmd-frame">
                        <div class="cmd-head">
                          <span class="cmd-lbl">CLI · cross-platform</span>
                          <button type="button" class="copy-btn" data-copy="{{E(cliCommand)}}">Copy</button>
                        </div>
                        <pre><code>{{E(cliCommand)}}</code></pre>
                      </div>
                      <div class="cmd-frame">
                        <div class="cmd-head">
                          <span class="cmd-lbl">PowerShell · Drover module</span>
                          <button type="button" class="copy-btn" data-copy="{{E(psCommand)}}">Copy</button>
                        </div>
                        <pre><code>{{E(psCommand)}}</code></pre>
                      </div>
                    </div>
                  </div>
                </section>
              </main>

              <footer class="foot-line">
                <div class="wrap">
                  <p>Drover 0.1.0 · Generated {{generatedAt.UtcDateTime:yyyy-MM-dd HH:mm:ss}} UTC · MIT licensed</p>
                </div>
              </footer>

              <script>
              (() => {
                const themeBtn = document.getElementById('report-theme-toggle');
                const rootEl = document.documentElement;
                const mediaDark = window.matchMedia('(prefers-color-scheme: dark)');
                function setMode(m) {
                  rootEl.setAttribute('data-theme-mode', m);
                  if (themeBtn) themeBtn.textContent = m === 'dark' ? 'Light' : 'Dark';
                }
                setMode(localStorage.getItem('drover-theme') || (mediaDark.matches ? 'dark' : 'light'));
                if (themeBtn) {
                  themeBtn.addEventListener('click', () => {
                    const next = rootEl.getAttribute('data-theme-mode') === 'dark' ? 'light' : 'dark';
                    localStorage.setItem('drover-theme', next);
                    setMode(next);
                  });
                }

                let activeFilter = 'all';
                const rows = Array.from(document.querySelectorAll('#drover-table tbody tr'));
                const buttons = Array.from(document.querySelectorAll('[data-filter-btn]'));
                const search = document.getElementById('drover-search');

                function applyFilters() {
                  const q = (search?.value || '').trim().toLowerCase();
                  for (const row of rows) {
                    const matchFilter = activeFilter === 'all' || row.dataset.filter === activeFilter;
                    const matchText = !q || (row.dataset.search || '').includes(q);
                    row.classList.toggle('is-hidden', !(matchFilter && matchText));
                  }
                }

                for (const btn of buttons) {
                  btn.addEventListener('click', () => {
                    activeFilter = btn.dataset.filterBtn || 'all';
                    for (const b of buttons) {
                      const on = b === btn;
                      b.classList.toggle('is-active', on);
                      b.setAttribute('aria-pressed', String(on));
                    }
                    applyFilters();
                  });
                }

                if (search) search.addEventListener('input', applyFilters);

                for (const cp of document.querySelectorAll('[data-copy]')) {
                  cp.addEventListener('click', async () => {
                    const text = cp.getAttribute('data-copy') || '';
                    try {
                      await navigator.clipboard.writeText(text);
                      cp.textContent = 'Copied';
                      setTimeout(() => { cp.textContent = 'Copy'; }, 1400);
                    } catch {
                      cp.textContent = 'Select to copy';
                    }
                  });
                }
              })();
              </script>
            </body>
            </html>
            """;
    }

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

    private static string QuotePosix(string s) => "'" + s.Replace("'", "'\"'\"'") + "'";

    private static string QuotePowerShell(string s) => "'" + s.Replace("'", "''") + "'";

    private static string ShortPath(string path)
    {
        var normalized = path.Replace('\\', '/');
        var parts = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length <= 3 ? normalized : string.Join('/', parts[^3..]);
    }
}
