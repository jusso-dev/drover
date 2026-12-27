using System.Text.RegularExpressions;
using Drover.Core.Models;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

/// <summary>
/// ASIM checks: (1) generate the exact line to add a custom parser to an <c>Im_&lt;Schema&gt;Custom</c> unifying stub from the stub's
/// own <c>functionParameters</c>, so it can't drift from the docs (Azure/Azure-Sentinel#14880, #15172); (2) lint custom-stub
/// bodies for parameters that are declared but not forwarded (notably <c>disabled</c> and <c>pack</c>); (3) warn on
/// ASIM unifying-parser calls without <c>starttime</c>/<c>endtime</c> (Microsoft's ASIM known issues: unfiltered calls are slow).
/// </summary>
public static partial class AsimLinter
{
    public sealed record ParserParam(string Name, string Type, string? Default);

    /// <summary>Parses <c>a:string='x', b:dynamic=dynamic([]), c:datetime=datetime(null)</c>. Commas inside parentheses or quotes do not split.</summary>
    public static List<ParserParam> ParseFunctionParameters(string? functionParameters)
    {
        var list = new List<ParserParam>();
        if (string.IsNullOrWhiteSpace(functionParameters)) return list;
        foreach (var part in SplitTopLevel(functionParameters))
        {
            var colon = part.IndexOf(':'); if (colon <= 0) continue;
            var name = part[..colon].Trim(); var rest = part[(colon + 1)..];
            var eq = rest.IndexOf('=');
            list.Add(new(name, (eq < 0 ? rest : rest[..eq]).Trim(), eq < 0 ? null : rest[(eq + 1)..].Trim()));
        }
        return list;
    }

    private static IEnumerable<string> SplitTopLevel(string s)
    {
        int depth = 0, start = 0; char? quote = null; var verbatim = false;
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (quote is not null)
            {
                if (verbatim)
                {
                    if (c == quote)
                    {
                        if (i + 1 < s.Length && s[i + 1] == quote) { i++; continue; }
                        quote = null; verbatim = false;
                    }
                    continue;
                }
                if (c == '\\' && i + 1 < s.Length) { i++; continue; }
                if (c == quote) quote = null;
                continue;
            }
            if (c == '@' && i + 1 < s.Length && s[i + 1] is '\'' or '"') { quote = s[++i]; verbatim = true; }
            else if (c is '\'' or '"') { quote = c; verbatim = false; }
            else if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}') { if (depth > 0) depth--; }
            else if (c == ',' && depth == 0) { yield return s[start..i]; start = i + 1; }
        }
        if (start < s.Length) yield return s[start..];
    }

    /// <summary>The line to add to <c>Im_&lt;Schema&gt;Custom</c>: <c>MyParser(starttime=starttime, ..., pack=pack)</c>, forwarding every stub parameter.</summary>
    public static string LineToAdd(string customParserName, string stubFunctionParameters) =>
        $"{customParserName}({string.Join(", ", ParseFunctionParameters(stubFunctionParameters).Select(p => $"{p.Name}={p.Name}"))})";

    /// <summary>Lints a custom unifying stub (or any parser) body: every call to a parser that does not forward all declared parameters.</summary>
    public static List<ValidationIssue> LintCustomStub(KqlParserDefinition stub)
    {
        var issues = new List<ValidationIssue>();
        var declared = ParseFunctionParameters(stub.FunctionParameters).Select(p => p.Name).ToList();
        if (declared.Count == 0 || string.IsNullOrWhiteSpace(stub.Query)) return issues;
        KustoCode code;
        try { code = KustoCode.Parse(stub.Query); } catch { return issues; }
        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var name = call.Name.SimpleName;
            if (name.Equals("ASimEmptyView", StringComparison.OrdinalIgnoreCase) || GlobalState.Default.GetFunction(name) is not null || GlobalState.Default.GetAggregate(name) is not null) continue;
            var forwarded = call.ArgumentList.Expressions.Select(e => e.Element switch
            {
                SimpleNamedExpression sn => sn.Name.SimpleName,
                NameReference nr => nr.SimpleName,
                _ => null
            }).OfType<string>().ToHashSet(StringComparer.Ordinal);
            if (forwarded.Count == 0) continue; // parameterless helper calls (e.g. union legs that take no args) are not parser calls
            var missing = declared.Where(d => !forwarded.Contains(d)).ToList();
            if (missing.Count == 0) continue;
            var critical = missing.Where(m => m is "disabled" or "starttime" or "endtime" or "pack").ToList();
            issues.Add(new(critical.Count > 0 ? ValidationSeverity.Error : ValidationSeverity.Warning, "DR-ASIM-001", "KqlParser", stub.FunctionAlias,
                $"Call to '{name}' does not forward: {string.Join(", ", missing)}.{(critical.Contains("disabled") ? " Without 'disabled' the parser cannot be switched off from the unifying parser." : "")} Expected: {LineToAdd(name, stub.FunctionParameters!)}",
                stub.SourcePath));
        }
        return issues;
    }

    /// <summary>Warns when a rule/hunt calls an ASIM unifying parser (<c>_Im_*</c>, <c>im*</c>) without starttime/endtime.</summary>
    public static List<ValidationIssue> LintAsimCalls(string resourceType, string name, string? query, string? sourcePath)
    {
        var issues = new List<ValidationIssue>();
        if (string.IsNullOrWhiteSpace(query)) return issues;
        KustoCode code;
        try { code = KustoCode.Parse(query); } catch { return issues; }
        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var fn = call.Name.SimpleName;
            if (!AsimUnifyingRegex().IsMatch(fn)) continue;
            var named = call.ArgumentList.Expressions.Select(e => (e.Element as SimpleNamedExpression)?.Name.SimpleName).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (named.Contains("starttime") && named.Contains("endtime")) continue;
            issues.Add(new(ValidationSeverity.Warning, "DR-ASIM-002", resourceType, name,
                $"'{fn}()' is called without {(named.Contains("starttime") ? "endtime" : named.Contains("endtime") ? "starttime" : "starttime/endtime")}. ASIM parsers filter early only when given a time range; unfiltered calls over long periods are slow and can time out.",
                sourcePath));
        }
        return issues;
    }

    // Only the filtering unifying parsers (_Im_*, im*) take starttime/endtime; ASim*/_ASim_* are the parameter-less views.
    [GeneratedRegex(@"^(_Im_|im)(Authentication|Dns|NetworkSession|WebSession|ProcessEvent|ProcessCreate|ProcessTerminate|FileEvent|RegistryEvent|AuditEvent|UserManagement|DhcpEvent|AlertEvent|EmailEvent|AgentEvent|AssetEntity)", RegexOptions.IgnoreCase)]
    private static partial Regex AsimUnifyingRegex();
}
