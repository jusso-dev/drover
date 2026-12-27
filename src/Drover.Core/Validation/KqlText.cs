using System.Globalization;
using Kusto.Language;
using Kusto.Language.Syntax;

namespace Drover.Core.Validation;

/// <summary>Parser-based text edits on KQL (no regex surgery).</summary>
public static class KqlText
{
    /// <summary>
    /// The query up to the end of its last real token: drops trailing <c>;</c>, trailing comments and whitespace, so text can be
    /// appended (<c>| count</c>, an overlay filter) without landing after a statement terminator or inside a comment.
    /// </summary>
    public static string TrimTail(string query)
    {
        if (string.IsNullOrWhiteSpace(query)) return "";
        try
        {
            var tok = KustoCode.Parse(query).Syntax.GetLastToken();
            while (tok is not null && (tok.Kind == SyntaxKind.EndOfTextToken || tok.Kind == SyntaxKind.SemicolonToken)) tok = tok.GetPreviousToken();
            return tok is null ? "" : query[..tok.End];
        }
        catch { return query.TrimEnd().TrimEnd(';').TrimEnd(); }
    }

    /// <summary>
    /// Rewrites <c>now()</c>, <c>now(offset)</c> and <c>ago(span)</c> to a fixed instant, so a query replayed over a past window sees
    /// the same relative ranges the scheduler would have used at <paramref name="at"/>. Only built-in calls are rewritten
    /// (a user function or <c>let</c> named <c>ago</c> is left alone).
    /// </summary>
    public static string PinNow(string query, DateTimeOffset at) => PinNowCore(query, at, 0);

    private static string PinNowCore(string query, DateTimeOffset at, int depth)
    {
        if (string.IsNullOrWhiteSpace(query) || depth > 16) return query;
        KustoCode code;
        try { code = KustoCode.Parse(query); } catch { return query; }
        var declared = code.Syntax.GetDescendants<LetStatement>().Select(l => l.Name.SimpleName).ToHashSet(StringComparer.Ordinal);
        var pinned = $"datetime({at.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture)})";
        var edits = new List<(int Start, int End, string Text)>();
        foreach (var call in code.Syntax.GetDescendants<FunctionCallExpression>())
        {
            var name = call.Name.SimpleName;
            if (declared.Contains(name)) continue;
            var args = call.ArgumentList.Expressions;
            string? replacement = name switch
            {
                "now" when args.Count == 0 => pinned,
                "now" when args.Count == 1 => $"({pinned} + ({args[0].Element.ToString().Trim()}))",
                "ago" when args.Count == 1 => $"({pinned} - ({args[0].Element.ToString().Trim()}))",
                _ => null
            };
            if (replacement is not null) edits.Add((call.TextStart, call.End, replacement));
        }
        if (edits.Count == 0) return query;
        // Nested calls (ago(now() - x)) would overlap: keep outermost edits only, applied right to left.
        var outer = edits.Where(e => !edits.Any(o => o != e && o.Start <= e.Start && o.End >= e.End)).OrderByDescending(e => e.Start).ToList();
        var text = query;
        foreach (var (s, e, r) in outer)
        {
            // Inner now()/ago() inside an outer argument must also be pinned.
            text = text[..s] + PinInner(r, at, depth + 1) + text[e..];
        }
        return text;
    }

    private static string PinInner(string replacement, DateTimeOffset at, int depth) =>
        replacement.Contains("now(", StringComparison.Ordinal) || replacement.Contains("ago(", StringComparison.Ordinal) ? PinNowCore(replacement, at, depth) : replacement;
}
