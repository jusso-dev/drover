using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.Core.Validation;

public sealed partial class ContentValidator
{
    public WorkspaceSchemaCache? SchemaCache { get; set; }

    internal static readonly HashSet<string> ValidTactics = new(StringComparer.OrdinalIgnoreCase)
    {
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence",
        "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement",
        "Collection", "CommandAndControl", "Exfiltration", "Impact", "PreAttack",
        "ImpairProcessControl", "InhibitResponseFunction"
    };
    public static bool IsValidTactic(string tactic) => ValidTactics.Contains(tactic);
    private static readonly HashSet<string> ValidSeverities = new(StringComparer.OrdinalIgnoreCase) { "Informational", "Low", "Medium", "High" };
    private static readonly HashSet<string> ValidEntityTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Account", "Host", "IP", "Malware", "File", "Process", "CloudApplication", "DNS", "AzureResource",
        "FileHash", "RegistryKey", "RegistryValue", "SecurityGroup", "URL", "IoTDevice", "SecurityAlert",
        "MailCluster", "MailMessage", "Mailbox", "SubmissionMail", "NIC"
    };
    private static readonly HashSet<string> ValidTriggerOperators = new(StringComparer.OrdinalIgnoreCase) { "GreaterThan", "LessThan", "Equal", "NotEqual" };

    private static void Add(ValidationReport r, ValidationSeverity s, string code, string type, string name, string msg, string? path = null)
        => r.Issues.Add(new(s, code, type, name, msg, path));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public ValidationReport ValidateBundle(DroverBundle bundle)
    {
        var report = new ValidationReport();
        var schema = KustoSchemaValidator.GetCachedSchema(SchemaCache);
        var seenRuleIds = new HashSet<string>(bundle.AnalyticRules.Count, StringComparer.OrdinalIgnoreCase);
        var seenRuleNames = new HashSet<string>(bundle.AnalyticRules.Count, StringComparer.OrdinalIgnoreCase);

        foreach (var rule in bundle.AnalyticRules)
        {
            ValidateAnalyticRuleCore(rule, report, schema);
            var rid = rule.ResolveRuleId();
            if (!seenRuleIds.Add(rid)) Add(report, ValidationSeverity.Error, "DR-AR-009", "AnalyticRule", rule.DisplayName, $"Duplicate resolved rule ID '{rid}'.", rule.SourcePath);
            if (!string.IsNullOrWhiteSpace(rule.DisplayName) && !seenRuleNames.Add(rule.DisplayName))
                Add(report, ValidationSeverity.Warning, "DR-AR-010", "AnalyticRule", rule.DisplayName, $"Duplicate analytic rule displayName '{rule.DisplayName}'.", rule.SourcePath);
        }

        foreach (var h in bundle.HuntingQueries) ValidateHuntingQueryCore(h, report, schema);
        foreach (var ind in bundle.ThreatIntelIndicators) ValidateThreatIntel(ind, report);
        var seenWatchlistAliases = new HashSet<string>(bundle.Watchlists.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var wl in bundle.Watchlists)
        {
            ValidateWatchlist(wl, report);
            if (!string.IsNullOrWhiteSpace(wl.Alias) && !seenWatchlistAliases.Add(wl.Alias))
                Add(report, ValidationSeverity.Error, "DR-WL-004", "Watchlist", wl.Alias, $"Duplicate watchlist alias '{wl.Alias}' in bundle.", wl.SourcePath);
        }
        foreach (var a in bundle.AutomationRules) ValidateAutomationRule(a, report);
        foreach (var wb in bundle.Workbooks) ValidateWorkbook(wb, report);
        foreach (var p in bundle.Parsers) ValidateParserCore(p, report, schema);
        foreach (var ex in bundle.ExchangeBlockedDomains) ValidateExchangeBlockEntry(ex, report);
        foreach (var w in bundle.LoadWarnings) Add(report, ValidationSeverity.Warning, "DR-LD-001", "Bundle", bundle.Name, w);
        return report;
    }

    public async Task<ValidationReport> ValidateBundleAsync(DroverBundle bundle, ISentinelClient? liveClient = null, bool testQueries = false, CancellationToken ct = default)
    {
        var report = ValidateBundle(bundle);
        if (!testQueries || liveClient is null) return report;
        var targets = bundle.AnalyticRules
            .Where(r => !string.IsNullOrWhiteSpace(r.Query) && (r.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase) || r.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase)))
            .Select(r => ("AnalyticRule", r.DisplayName, r.Query, r.SourcePath))
            .Concat(bundle.HuntingQueries.Where(h => !string.IsNullOrWhiteSpace(h.Query)).Select(h => ("HuntingQuery", h.DisplayName, h.Query, h.SourcePath)));
        foreach (var (type, name, query, path) in targets)
        {
            ct.ThrowIfCancellationRequested();
            var res = await liveClient.TestQueryAsync(query, TimeSpan.FromHours(1), ct);
            if (!res.Succeeded) Add(report, ValidationSeverity.Error, "DR-KQL-009", type, name, $"Live Log Analytics --test-query failed: {res.ErrorMessage}", path);
        }
        return report;
    }

    public ValidationReport ValidateAnalyticRule(AnalyticRuleDefinition rule, ValidationReport? existing = null)
        => ValidateAnalyticRuleCore(rule, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    private static ValidationReport ValidateAnalyticRuleCore(AnalyticRuleDefinition rule, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
        var p = rule.SourcePath;
        if (string.IsNullOrWhiteSpace(rule.DisplayName)) Add(r, ValidationSeverity.Error, "DR-AR-001", "AnalyticRule", name, "Analytic rule displayName is required.", p);
        else if (rule.DisplayName.Length > 256) Add(r, ValidationSeverity.Error, "DR-AR-002", "AnalyticRule", name, $"DisplayName exceeds Sentinel's 256-character limit ({rule.DisplayName.Length} chars).", p);

        var isMsic = rule.Kind.Equals("MicrosoftSecurityIncidentCreation", StringComparison.OrdinalIgnoreCase);
        if (!isMsic && !ValidSeverities.Contains(rule.Severity)) Add(r, ValidationSeverity.Error, "DR-AR-003", "AnalyticRule", name, $"Invalid severity '{rule.Severity}'. Must be Informational, Low, Medium, or High.", p);
        if (isMsic && string.IsNullOrWhiteSpace(rule.ProductFilter)) Add(r, ValidationSeverity.Error, "DR-AR-020", "AnalyticRule", name, "productFilter is required for MicrosoftSecurityIncidentCreation analytic rules.", p);

        var isSched = rule.Kind.Equals("Scheduled", StringComparison.OrdinalIgnoreCase);
        if (isSched || rule.Kind.Equals("NRT", StringComparison.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(rule.Query)) Add(r, ValidationSeverity.Error, "DR-AR-004", "AnalyticRule", name, "KQL query is required for Scheduled/NRT analytic rules.", p);
            else
            {
                if (rule.Query.Length > 10000) Add(r, ValidationSeverity.Error, "DR-AR-005", "AnalyticRule", name, $"KQL query length ({rule.Query.Length}) exceeds Sentinel's 10,000-character limit.", p);
                KustoSchemaValidator.ValidateKqlWithSchema(rule.Query, "AnalyticRule", name, p, r, schema, rule.HasEntityMappings ? rule.EntityMappings : null);
            }
        }
        if (isSched)
        {
            if (!ValidTriggerOperators.Contains(rule.TriggerOperator)) Add(r, ValidationSeverity.Error, "DR-AR-006", "AnalyticRule", name, $"Invalid triggerOperator '{rule.TriggerOperator}'.", p);
            var fOk = TryParseIsoDuration(rule.QueryFrequency, out var freq);
            var pOk = TryParseIsoDuration(rule.QueryPeriod, out var period);
            if (!fOk) Add(r, ValidationSeverity.Error, "DR-AR-007", "AnalyticRule", name, $"Invalid ISO-8601 queryFrequency '{rule.QueryFrequency}'. Example: PT1H, PT15M, P1D.", p);
            if (!pOk) Add(r, ValidationSeverity.Error, "DR-AR-008", "AnalyticRule", name, $"Invalid ISO-8601 queryPeriod '{rule.QueryPeriod}'. Example: PT1H, P1D.", p);
            if (fOk && pOk)
            {
                if (freq < TimeSpan.FromMinutes(5) || freq > TimeSpan.FromDays(14)) Add(r, ValidationSeverity.Error, "DR-AR-011", "AnalyticRule", name, $"queryFrequency '{rule.QueryFrequency}' must be between PT5M and P14D.", p);
                if (period < TimeSpan.FromMinutes(5) || period > TimeSpan.FromDays(14)) Add(r, ValidationSeverity.Error, "DR-AR-012", "AnalyticRule", name, $"queryPeriod '{rule.QueryPeriod}' must be between PT5M and P14D.", p);
                if (freq > period) Add(r, ValidationSeverity.Error, "DR-AR-013", "AnalyticRule", name, $"queryFrequency ({rule.QueryFrequency}) cannot be greater than queryPeriod ({rule.QueryPeriod}).", p);
            }
        }

        if (rule.HasTactics)
            foreach (var t in rule.Tactics) if (!ValidTactics.Contains(t)) Add(r, ValidationSeverity.Warning, "DR-AR-014", "AnalyticRule", name, $"Unrecognized MITRE tactic '{t}'.", p);
        if (rule.HasTechniques || rule.HasSubTechniques)
            foreach (var e in MitreAttackMatrix.ValidateTacticsAndTechniques(rule.HasTactics ? rule.Tactics : [], rule.HasTechniques ? rule.Techniques : [], rule.HasSubTechniques ? rule.SubTechniques : []))
                Add(r, ValidationSeverity.Warning, "DR-AR-019", "AnalyticRule", name, e, p);
        if (rule.HasEntityMappings)
        {
            if (rule.EntityMappings.Count > 10) Add(r, ValidationSeverity.Error, "DR-AR-015", "AnalyticRule", name, $"Rule has {rule.EntityMappings.Count} entityMappings; Sentinel supports at most 10.", p);
            foreach (var em in rule.EntityMappings)
            {
                if (!ValidEntityTypes.Contains(em.EntityType)) Add(r, ValidationSeverity.Warning, "DR-AR-016", "AnalyticRule", name, $"Unrecognized entityType '{em.EntityType}'.", p);
                if (em.FieldMappings.Count is 0 or > 3) Add(r, ValidationSeverity.Error, "DR-AR-017", "AnalyticRule", name, $"Entity '{em.EntityType}' must define between 1 and 3 fieldMappings (found {em.FieldMappings.Count}).", p);
            }
        }
        if (rule.HasCustomDetails && rule.CustomDetails.Count > 20) Add(r, ValidationSeverity.Error, "DR-AR-018", "AnalyticRule", name, $"Rule defines {rule.CustomDetails.Count} customDetails; Sentinel supports at most 20.", p);
        if (rule.HasWarnings) foreach (var w in rule.Warnings) Add(r, ValidationSeverity.Warning, "DR-CV-001", "AnalyticRule", name, w, p);
        return r;
    }

    public ValidationReport ValidateHuntingQuery(HuntingQueryDefinition h, ValidationReport? existing = null)
        => ValidateHuntingQueryCore(h, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    private static ValidationReport ValidateHuntingQueryCore(HuntingQueryDefinition h, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(h.DisplayName) ? "(unnamed)" : h.DisplayName;
        if (string.IsNullOrWhiteSpace(h.DisplayName)) Add(r, ValidationSeverity.Error, "DR-HQ-001", "HuntingQuery", name, "Hunting query displayName is required.", h.SourcePath);
        if (string.IsNullOrWhiteSpace(h.Query)) Add(r, ValidationSeverity.Error, "DR-HQ-002", "HuntingQuery", name, "Hunting query KQL body is required.", h.SourcePath);
        else KustoSchemaValidator.ValidateKqlWithSchema(h.Query, "HuntingQuery", name, h.SourcePath, r, schema);
        return r;
    }

    public ValidationReport ValidateThreatIntel(ThreatIntelIndicator ind, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(ind.Name) ? ind.RawValue : ind.Name;
        if (string.IsNullOrWhiteSpace(ind.Pattern) || !ind.Pattern.TrimStart().StartsWith('[')) Add(r, ValidationSeverity.Error, "DR-TI-001", "ThreatIntel", name, $"Invalid STIX 2.1 pattern '{ind.Pattern}'. Expected bracketed STIX pattern.");
        if (ind.Confidence is < 0 or > 100) Add(r, ValidationSeverity.Error, "DR-TI-002", "ThreatIntel", name, $"Confidence {ind.Confidence} must be between 0 and 100.");
        if (ind.ValidUntil.HasValue && ind.ValidUntil.Value <= ind.ValidFrom) Add(r, ValidationSeverity.Warning, "DR-TI-003", "ThreatIntel", name, "Indicator valid_until is earlier than or equal to valid_from.");
        return r;
    }

    public ValidationReport ValidateWatchlist(WatchlistDefinition wl, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wl.Alias) ? "(unnamed)" : wl.Alias;
        if (string.IsNullOrWhiteSpace(wl.Alias) || !WatchlistAliasRegex().IsMatch(wl.Alias)) Add(r, ValidationSeverity.Error, "DR-WL-001", "Watchlist", name, "Watchlist alias must be alphanumeric (starting with a letter, 1-64 chars).", wl.SourcePath);
        if (string.IsNullOrWhiteSpace(wl.ItemsSearchKey)) Add(r, ValidationSeverity.Error, "DR-WL-002", "Watchlist", name, "Watchlist itemsSearchKey is required.", wl.SourcePath);
        else if (wl.Items.Count > 0 && !wl.Items[0].Keys.Any(k => k.Equals(wl.ItemsSearchKey, StringComparison.OrdinalIgnoreCase)))
            Add(r, ValidationSeverity.Error, "DR-WL-003", "Watchlist", name, $"itemsSearchKey '{wl.ItemsSearchKey}' does not exist in watchlist columns ({string.Join(", ", wl.Items[0].Keys)}).", wl.SourcePath);
        return r;
    }

    public ValidationReport ValidateExchangeBlockEntry(ExchangeBlockEntry entry, ValidationReport? existing = null, IReadOnlySet<string>? protectedDomains = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(entry.Value) ? "(empty)" : entry.Value;
        var lt = Drover.Core.Loaders.ExchangeDomainLoader.NormalizeListType(entry.ListType);
        if (string.IsNullOrWhiteSpace(entry.Value))
        {
            Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, "Exchange block entry value is empty.", entry.SourcePath);
            return r;
        }

        if (lt.Equals("Url", StringComparison.OrdinalIgnoreCase))
        {
            if (entry.Value.Any(char.IsWhiteSpace))
                Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, $"Invalid URL block entry '{entry.Value}': contains whitespace.", entry.SourcePath);
        }
        else
        {
            var valid = entry.Value.Contains('@')
                ? Drover.Core.Loaders.ExchangeDomainLoader.IsValidEmail(entry.Value)
                : Drover.Core.Loaders.ExchangeDomainLoader.IsValidDomain(entry.Value);
            if (!valid)
                Add(r, ValidationSeverity.Error, "DR-EX-001", "ExchangeBlockDomain", name, $"Invalid Exchange sender domain or email '{entry.Value}'. Expected a valid domain (e.g. evil.example) or email address without wildcards.", entry.SourcePath);
        }

        if (!string.IsNullOrWhiteSpace(entry.Notes) && entry.Notes.Length > ExchangeOnlineRestClient.MaxNotesLength)
            Add(r, ValidationSeverity.Warning, "DR-EX-002", "ExchangeBlockDomain", name, $"Notes length ({entry.Notes.Length}) exceeds Exchange TABL's {ExchangeOnlineRestClient.MaxNotesLength}-character limit and will be truncated.", entry.SourcePath);

        if (!entry.Remove && entry.ExpirationDate.HasValue && entry.ExpirationDate.Value <= DateTimeOffset.UtcNow)
            Add(r, ValidationSeverity.Error, "DR-EX-003", "ExchangeBlockDomain", name, $"ExpirationDate '{entry.ExpirationDate.Value:O}' is in the past.", entry.SourcePath);

        if (!entry.Remove && protectedDomains is { Count: > 0 })
        {
            var domainPart = entry.Value.Contains('@') ? entry.Value[(entry.Value.IndexOf('@') + 1)..] : entry.Value;
            if (protectedDomains.Contains(entry.Value) || protectedDomains.Contains(domainPart))
                Add(r, ValidationSeverity.Error, "DR-EX-004", "ExchangeBlockDomain", name, $"Refusing to block protected domain/sender '{entry.Value}'.", entry.SourcePath);
        }
        return r;
    }

    public ValidationReport ValidateAutomationRule(AutomationRuleDefinition rule, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(rule.DisplayName) ? "(unnamed)" : rule.DisplayName;
        if (string.IsNullOrWhiteSpace(rule.DisplayName)) Add(r, ValidationSeverity.Error, "DR-AU-001", "AutomationRule", name, "Automation rule displayName is required.", rule.SourcePath);
        if (rule.Order is < 1 or > 1000) Add(r, ValidationSeverity.Error, "DR-AU-002", "AutomationRule", name, $"Automation rule order {rule.Order} must be between 1 and 1000.", rule.SourcePath);
        if (rule.Actions.Count == 0) Add(r, ValidationSeverity.Error, "DR-AU-003", "AutomationRule", name, "Automation rule must contain at least one action.", rule.SourcePath);
        return r;
    }

    public ValidationReport ValidateWorkbook(WorkbookDefinition wb, ValidationReport? existing = null)
    {
        var r = existing ?? new ValidationReport();
        var name = string.IsNullOrWhiteSpace(wb.DisplayName) ? "(unnamed)" : wb.DisplayName;
        if (string.IsNullOrWhiteSpace(wb.DisplayName)) Add(r, ValidationSeverity.Error, "DR-WB-001", "Workbook", name, "Workbook displayName is required.", wb.SourcePath);
        try { using var _ = JsonDocument.Parse(wb.SerializedData); }
        catch (Exception ex) { Add(r, ValidationSeverity.Error, "DR-WB-002", "Workbook", name, $"Workbook serializedData is not valid JSON: {ex.Message}", wb.SourcePath); }
        return r;
    }

    public ValidationReport ValidateParser(KqlParserDefinition p, ValidationReport? existing = null)
        => ValidateParserCore(p, existing ?? new ValidationReport(), KustoSchemaValidator.GetCachedSchema(SchemaCache));

    private static ValidationReport ValidateParserCore(KqlParserDefinition p, ValidationReport r, KustoSchemaValidator.SchemaBundle? schema)
    {
        var name = string.IsNullOrWhiteSpace(p.FunctionAlias) ? "(unnamed)" : p.FunctionAlias;
        if (string.IsNullOrWhiteSpace(p.FunctionAlias)) Add(r, ValidationSeverity.Error, "DR-KP-001", "KqlParser", name, "KQL parser functionAlias is required.", p.SourcePath);
        if (string.IsNullOrWhiteSpace(p.Query)) Add(r, ValidationSeverity.Error, "DR-KP-002", "KqlParser", name, "KQL parser query is required.", p.SourcePath);
        else KustoSchemaValidator.ValidateKqlWithSchema(p.Query, "KqlParser", name, p.SourcePath, r, schema);
        return r;
    }

    public static void LintKql(string query, string resourceType, string name, string? sourcePath, ValidationReport report)
        => KustoSchemaValidator.ValidateKql(query, resourceType, name, sourcePath, report);

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveOptimization)]
    public static bool TryParseIsoDuration(string? value, out TimeSpan duration)
    {
        duration = default;
        if (string.IsNullOrWhiteSpace(value)) return false;
        var s = value.AsSpan().Trim();
        // Fast path for standard positive P[nD][T[nH][nM][nS]] without XmlConvert allocations
        if (s.Length >= 3 && s[0] == 'P')
        {
            long d = 0, h = 0, m = 0, sec = 0;
            var i = 1; var inTime = false; var ok = true; var any = false;
            while (i < s.Length)
            {
                if (s[i] == 'T') { if (inTime) { ok = false; break; } inTime = true; i++; continue; }
                long num = 0; var digits = 0;
                while (i < s.Length && char.IsAsciiDigit(s[i])) { num = num * 10 + (s[i++] - '0'); digits++; if (digits > 7) { ok = false; break; } }
                if (!ok || digits == 0 || i >= s.Length) { ok = false; break; }
                switch (s[i++])
                {
                    case 'D' when !inTime: d = num; any = true; break;
                    case 'H' when inTime: h = num; any = true; break;
                    case 'M' when inTime: m = num; any = true; break;
                    case 'S' when inTime: sec = num; any = true; break;
                    default: ok = false; break;
                }
                if (!ok) break;
            }
            if (ok && any) { duration = new TimeSpan((int)d, (int)h, (int)m, (int)sec); return true; }
        }
        try { duration = XmlConvert.ToTimeSpan(s.ToString()); return true; }
        catch { return false; }
    }

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9_]{0,63}\z")] private static partial Regex WatchlistAliasRegex();
}
