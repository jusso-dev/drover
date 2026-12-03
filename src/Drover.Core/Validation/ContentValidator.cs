using System.Text.RegularExpressions;
using System.Xml;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Validation;

public sealed partial class ContentValidator
{
    public WorkspaceSchemaCache? SchemaCache { get; set; }
    private static readonly HashSet<string> ValidTactics = new(StringComparer.OrdinalIgnoreCase)
    {
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution",
        "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
        "Discovery", "LateralMovement", "Collection", "CommandAndControl",
        "Exfiltration", "Impact", "PreAttack", "ImpairProcessControl", "InhibitResponseFunction"
    };

    private static readonly HashSet<string> ValidSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        "Informational", "Low", "Medium", "High"
    };

    private static readonly HashSet<string> ValidEntityTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Account", "Host", "IP", "Malware", "File", "Process", "CloudApplication",
        "DNS", "AzureResource", "FileHash", "RegistryKey", "RegistryValue",
        "SecurityGroup", "URL", "IoTDevice", "SecurityAlert", "MailCluster",
        "MailMessage", "Mailbox", "SubmissionMail", "NIC"
    };

    private static readonly HashSet<string> ValidTriggerOperators = new(StringComparer.OrdinalIgnoreCase)
    {
        "GreaterThan", "LessThan", "Equal", "NotEqual"
    };

    public ValidationReport ValidateBundle(DroverBundle bundle)
    {
        var report = new ValidationReport();

        var seenRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenRuleNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var rule in bundle.AnalyticRules)
        {
            ValidateAnalyticRule(rule, report);

            var resolvedId = rule.ResolveRuleId();
            if (!seenRuleIds.Add(resolvedId))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-009", "AnalyticRule", rule.DisplayName,
                    $"Duplicate resolved rule ID '{resolvedId}'.", rule.SourcePath));
            }

            if (!string.IsNullOrWhiteSpace(rule.DisplayName) && !seenRuleNames.Add(rule.DisplayName))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Warning, "DR-AR-010", "AnalyticRule", rule.DisplayName,
                    $"Duplicate analytic rule displayName '{rule.DisplayName}'.", rule.SourcePath));
            }
        }

        foreach (var hunt in bundle.HuntingQueries)
        {
            ValidateHuntingQuery(hunt, report);
        }

        foreach (var ind in bundle.ThreatIntelIndicators)
        {
            ValidateThreatIntel(ind, report);
        }

        foreach (var wl in bundle.Watchlists)
        {
            ValidateWatchlist(wl, report);
        }

        foreach (var auto in bundle.AutomationRules)
        {
            ValidateAutomationRule(auto, report);
        }

        foreach (var wb in bundle.Workbooks)
        {
            ValidateWorkbook(wb, report);
        }

        foreach (var parser in bundle.Parsers)
        {
            ValidateParser(parser, report);
        }

        foreach (var warn in bundle.LoadWarnings)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning, "DR-LD-001", "Bundle", bundle.Name, warn));
        }

        return report;
    }

    public async Task<ValidationReport> ValidateBundleAsync(
        DroverBundle bundle,
        ISentinelClient? liveClient = null,
        bool testQueries = false,
        CancellationToken ct = default)
    {
        var report = ValidateBundle(bundle);
        if (!testQueries || liveClient is null) return report;

        foreach (var rule in bundle.AnalyticRules)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(rule.Query)) continue;
            if (!rule.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) &&
                !rule.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var res = await liveClient.TestQueryAsync(rule.Query, TimeSpan.FromHours(1), ct);
            if (!res.Succeeded)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error,
                    "DR-KQL-009",
                    "AnalyticRule",
                    rule.DisplayName,
                    $"Live Log Analytics --test-query failed: {res.ErrorMessage}",
                    rule.SourcePath));
            }
        }

        foreach (var hunt in bundle.HuntingQueries)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(hunt.Query)) continue;

            var res = await liveClient.TestQueryAsync(hunt.Query, TimeSpan.FromHours(1), ct);
            if (!res.Succeeded)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error,
                    "DR-KQL-009",
                    "HuntingQuery",
                    hunt.DisplayName,
                    $"Live Log Analytics --test-query failed: {res.ErrorMessage}",
                    hunt.SourcePath));
            }
        }

        return report;
    }

    public ValidationReport ValidateAnalyticRule(AnalyticRuleDefinition rule, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;

        if (string.IsNullOrWhiteSpace(rule.DisplayName))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-001", "AnalyticRule", name,
                "Analytic rule displayName is required.", rule.SourcePath));
        }
        else if (rule.DisplayName.Length > 256)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-002", "AnalyticRule", name,
                $"DisplayName exceeds Sentinel's 256-character limit ({rule.DisplayName.Length} chars).", rule.SourcePath));
        }

        var isMsic = rule.Kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);

        if (!isMsic && !ValidSeverities.Contains(rule.Severity))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-003", "AnalyticRule", name,
                $"Invalid severity '{rule.Severity}'. Must be Informational, Low, Medium, or High.", rule.SourcePath));
        }

        if (isMsic && string.IsNullOrWhiteSpace(rule.ProductFilter))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-020", "AnalyticRule", name,
                "productFilter is required for MicrosoftSecurityIncidentCreation analytic rules.", rule.SourcePath));
        }

        if (rule.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) ||
            rule.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(rule.Query))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-004", "AnalyticRule", name,
                    "KQL query is required for Scheduled/NRT analytic rules.", rule.SourcePath));
            }
            else
            {
                if (rule.Query.Length > 10000)
                {
                    report.Issues.Add(new ValidationIssue(
                        ValidationSeverity.Error, "DR-AR-005", "AnalyticRule", name,
                        $"KQL query length ({rule.Query.Length}) exceeds Sentinel's 10,000-character limit.", rule.SourcePath));
                }

                KustoSchemaValidator.ValidateKql(rule.Query, "AnalyticRule", name, rule.SourcePath, report, SchemaCache, rule.EntityMappings);
            }
        }

        if (rule.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase))
        {
            if (!ValidTriggerOperators.Contains(rule.TriggerOperator))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-006", "AnalyticRule", name,
                    $"Invalid triggerOperator '{rule.TriggerOperator}'.", rule.SourcePath));
            }

            var freqOk = TryParseIsoDuration(rule.QueryFrequency, out var freq);
            var periodOk = TryParseIsoDuration(rule.QueryPeriod, out var period);

            if (!freqOk)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-007", "AnalyticRule", name,
                    $"Invalid ISO-8601 queryFrequency '{rule.QueryFrequency}'. Example: PT1H, PT15M, P1D.", rule.SourcePath));
            }
            if (!periodOk)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-008", "AnalyticRule", name,
                    $"Invalid ISO-8601 queryPeriod '{rule.QueryPeriod}'. Example: PT1H, P1D.", rule.SourcePath));
            }

            if (freqOk && periodOk)
            {
                if (freq < TimeSpan.FromMinutes(5) || freq > TimeSpan.FromDays(14))
                {
                    report.Issues.Add(new ValidationIssue(
                        ValidationSeverity.Error, "DR-AR-011", "AnalyticRule", name,
                        $"queryFrequency '{rule.QueryFrequency}' must be between PT5M and P14D.", rule.SourcePath));
                }

                if (period < TimeSpan.FromMinutes(5) || period > TimeSpan.FromDays(14))
                {
                    report.Issues.Add(new ValidationIssue(
                        ValidationSeverity.Error, "DR-AR-012", "AnalyticRule", name,
                        $"queryPeriod '{rule.QueryPeriod}' must be between PT5M and P14D.", rule.SourcePath));
                }

                if (freq > period)
                {
                    report.Issues.Add(new ValidationIssue(
                        ValidationSeverity.Error, "DR-AR-013", "AnalyticRule", name,
                        $"queryFrequency ({rule.QueryFrequency}) cannot be greater than queryPeriod ({rule.QueryPeriod}).", rule.SourcePath));
                }
            }
        }

        foreach (var tactic in rule.Tactics)
        {
            if (!ValidTactics.Contains(tactic))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Warning, "DR-AR-014", "AnalyticRule", name,
                    $"Unrecognized MITRE tactic '{tactic}'.", rule.SourcePath));
            }
        }

        foreach (var mitreError in MitreAttackMatrix.ValidateTacticsAndTechniques(rule.Tactics, rule.Techniques, rule.SubTechniques))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning, "DR-AR-019", "AnalyticRule", name,
                mitreError, rule.SourcePath));
        }

        if (rule.EntityMappings.Count > 10)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-015", "AnalyticRule", name,
                $"Rule has {rule.EntityMappings.Count} entityMappings; Sentinel supports at most 10.", rule.SourcePath));
        }

        foreach (var em in rule.EntityMappings)
        {
            if (!ValidEntityTypes.Contains(em.EntityType))
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Warning, "DR-AR-016", "AnalyticRule", name,
                    $"Unrecognized entityType '{em.EntityType}'.", rule.SourcePath));
            }
            if (em.FieldMappings.Count == 0 || em.FieldMappings.Count > 3)
            {
                report.Issues.Add(new ValidationIssue(
                    ValidationSeverity.Error, "DR-AR-017", "AnalyticRule", name,
                    $"Entity '{em.EntityType}' must define between 1 and 3 fieldMappings (found {em.FieldMappings.Count}).", rule.SourcePath));
            }
        }

        if (rule.CustomDetails.Count > 20)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AR-018", "AnalyticRule", name,
                $"Rule defines {rule.CustomDetails.Count} customDetails; Sentinel supports at most 20.", rule.SourcePath));
        }

        foreach (var warning in rule.Warnings)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning, "DR-CV-001", "AnalyticRule", name,
                warning, rule.SourcePath));
        }

        return report;
    }

    public ValidationReport ValidateHuntingQuery(HuntingQueryDefinition hunt, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(hunt.DisplayName) ? "(unnamed)" : hunt.DisplayName;

        if (string.IsNullOrWhiteSpace(hunt.DisplayName))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-HQ-001", "HuntingQuery", name,
                "Hunting query displayName is required.", hunt.SourcePath));
        }

        if (string.IsNullOrWhiteSpace(hunt.Query))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-HQ-002", "HuntingQuery", name,
                "Hunting query KQL body is required.", hunt.SourcePath));
        }
        else
        {
            KustoSchemaValidator.ValidateKql(hunt.Query, "HuntingQuery", name, hunt.SourcePath, report, SchemaCache);
        }

        return report;
    }

    public ValidationReport ValidateThreatIntel(ThreatIntelIndicator ind, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(ind.Name) ? ind.RawValue : ind.Name;

        if (string.IsNullOrWhiteSpace(ind.Pattern) || !ind.Pattern.TrimStart().StartsWith('['))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-TI-001", "ThreatIntel", name,
                $"Invalid STIX 2.1 pattern '{ind.Pattern}'. Expected bracketed STIX pattern.", null));
        }

        if (ind.Confidence is < 0 or > 100)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-TI-002", "ThreatIntel", name,
                $"Confidence {ind.Confidence} must be between 0 and 100.", null));
        }

        if (ind.ValidUntil.HasValue && ind.ValidUntil.Value <= ind.ValidFrom)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning, "DR-TI-003", "ThreatIntel", name,
                "Indicator valid_until is earlier than or equal to valid_from.", null));
        }

        return report;
    }

    public ValidationReport ValidateWatchlist(WatchlistDefinition wl, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wl.Alias) ? "(unnamed)" : wl.Alias;

        if (string.IsNullOrWhiteSpace(wl.Alias) || !WatchlistAliasRegex().IsMatch(wl.Alias))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-WL-001", "Watchlist", name,
                "Watchlist alias must be alphanumeric (starting with a letter, 1-64 chars).", wl.SourcePath));
        }

        if (string.IsNullOrWhiteSpace(wl.ItemsSearchKey))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-WL-002", "Watchlist", name,
                "Watchlist itemsSearchKey is required.", wl.SourcePath));
        }
        else if (wl.Items.Count > 0 && !wl.Items[0].ContainsKey(wl.ItemsSearchKey))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-WL-003", "Watchlist", name,
                $"itemsSearchKey '{wl.ItemsSearchKey}' does not exist in watchlist columns ({string.Join(", ", wl.Items[0].Keys)}).",
                wl.SourcePath));
        }

        return report;
    }

    public ValidationReport ValidateAutomationRule(AutomationRuleDefinition rule, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;

        if (string.IsNullOrWhiteSpace(rule.DisplayName))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AU-001", "AutomationRule", name,
                "Automation rule displayName is required.", rule.SourcePath));
        }

        if (rule.Order is < 1 or > 1000)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AU-002", "AutomationRule", name,
                $"Automation rule order {rule.Order} must be between 1 and 1000.", rule.SourcePath));
        }

        if (rule.Actions.Count == 0)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-AU-003", "AutomationRule", name,
                "Automation rule must contain at least one action.", rule.SourcePath));
        }

        return report;
    }

    public ValidationReport ValidateWorkbook(WorkbookDefinition wb, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wb.DisplayName) ? "(unnamed)" : wb.DisplayName;

        if (string.IsNullOrWhiteSpace(wb.DisplayName))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-WB-001", "Workbook", name,
                "Workbook displayName is required.", wb.SourcePath));
        }

        try
        {
            System.Text.Json.JsonDocument.Parse(wb.SerializedData);
        }
        catch (Exception ex)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-WB-002", "Workbook", name,
                $"Workbook serializedData is not valid JSON: {ex.Message}", wb.SourcePath));
        }

        return report;
    }

    public ValidationReport ValidateParser(KqlParserDefinition parser, ValidationReport? existing = null)
    {
        var report = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(parser.FunctionAlias) ? "(unnamed)" : parser.FunctionAlias;

        if (string.IsNullOrWhiteSpace(parser.FunctionAlias))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-KP-001", "KqlParser", name,
                "KQL parser functionAlias is required.", parser.SourcePath));
        }

        if (string.IsNullOrWhiteSpace(parser.Query))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-KP-002", "KqlParser", name,
                "KQL parser query is required.", parser.SourcePath));
        }
        else
        {
            KustoSchemaValidator.ValidateKql(parser.Query, "KqlParser", name, parser.SourcePath, report, SchemaCache);
        }

        return report;
    }

    public static void LintKql(string query, string resourceType, string name, string? sourcePath, ValidationReport report)
    {
        var parenDepth = 0;
        var bracketDepth = 0;
        var inSingle = false;
        var inDouble = false;
        var inLineComment = false;
        var isVerbatim = false;

        for (var i = 0; i < query.Length; i++)
        {
            var c = query[i];
            var next = i + 1 < query.Length ? query[i + 1] : '\0';

            if (inLineComment)
            {
                if (c == '\n') inLineComment = false;
                continue;
            }

            if (!inSingle && !inDouble)
            {
                if (c == '/' && next == '/')
                {
                    inLineComment = true;
                    i++;
                    continue;
                }

                if (c == '@' && (next == '"' || next == '\''))
                {
                    isVerbatim = true;
                    continue;
                }

                if (c == '\'')
                {
                    inSingle = true;
                    continue;
                }

                if (c == '"')
                {
                    inDouble = true;
                    continue;
                }

                if (c == '(') parenDepth++;
                else if (c == ')') parenDepth--;
                else if (c == '[') bracketDepth++;
                else if (c == ']') bracketDepth--;
            }
            else if (inSingle)
            {
                if (!isVerbatim && c == '\\' && next != '\0')
                {
                    i++;
                    continue;
                }
                if (isVerbatim && c == '\'' && next == '\'')
                {
                    i++;
                    continue;
                }
                if (c == '\'')
                {
                    inSingle = false;
                    isVerbatim = false;
                }
            }
            else if (inDouble)
            {
                if (!isVerbatim && c == '\\' && next != '\0')
                {
                    i++;
                    continue;
                }
                if (isVerbatim && c == '"' && next == '"')
                {
                    i++;
                    continue;
                }
                if (c == '"')
                {
                    inDouble = false;
                    isVerbatim = false;
                }
            }
        }

        if (inSingle || inDouble)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-KQL-001", resourceType, name,
                "Unterminated string literal in KQL query.", sourcePath));
        }

        if (parenDepth != 0)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-KQL-002", resourceType, name,
                $"Unbalanced parentheses in KQL query (balance={parenDepth}).", sourcePath));
        }

        if (bracketDepth != 0)
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Error, "DR-KQL-003", resourceType, name,
                $"Unbalanced brackets in KQL query (balance={bracketDepth}).", sourcePath));
        }

        if (Regex.IsMatch(query, @"\bsearch\s+\*", RegexOptions.IgnoreCase))
        {
            report.Issues.Add(new ValidationIssue(
                ValidationSeverity.Warning, "DR-KQL-004", resourceType, name,
                "Query uses broad 'search *' which can hurt Sentinel performance and billing. Prefer scoping to explicit tables.", sourcePath));
        }
    }

    public static bool TryParseIsoDuration(string? value, out TimeSpan duration)
    {
        duration = default;
        if (string.IsNullOrWhiteSpace(value)) return false;
        try
        {
            duration = XmlConvert.ToTimeSpan(value.Trim());
            return true;
        }
        catch
        {
            return false;
        }
    }

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_]{0,63}$")]
    private static partial Regex WatchlistAliasRegex();
}
