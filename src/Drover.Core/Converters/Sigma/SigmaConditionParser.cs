using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;

namespace Drover.Core.Converters.Sigma;

public sealed record SigmaAggregation(string Function, string? TargetField, string? GroupByField, string ComparisonOperator, double Threshold);
public sealed record SigmaConditionResult(string WhereExpression, SigmaAggregation? Aggregation);

public static partial class SigmaConditionCompiler
{
    private const int MaxConditionDepth = 64;
    private enum TokKind : byte { Ident, LParen, RParen, And, Or, Not, Of, Eof }
    private readonly record struct Tok(TokKind Kind, int Start, int Len);

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static SigmaConditionResult Compile(string condition, IReadOnlyDictionary<string, string> selectionExpressions)
    {
        if (string.IsNullOrWhiteSpace(condition))
            return new(selectionExpressions.Count > 0 ? string.Join(" and ", selectionExpressions.Values.Select(v => $"({v})")) : "true", null);

        var pipeIdx = condition.IndexOf('|');
        ReadOnlySpan<char> boolPart;
        SigmaAggregation? agg = null;
        if (pipeIdx >= 0)
        {
            boolPart = condition.AsSpan(0, pipeIdx).Trim();
            var aggPart = condition[(pipeIdx + 1)..].Trim();
            agg = ParseAggregation(aggPart) ?? throw new InvalidOperationException($"Unsupported or malformed Sigma aggregation expression: '| {aggPart}'.");
        }
        else boolPart = condition.AsSpan().Trim();

        Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>>? spanDict = selectionExpressions is Dictionary<string, string> d && d.TryGetAlternateLookup<ReadOnlySpan<char>>(out var alt) ? alt : null;
        Span<Tok> stackToks = stackalloc Tok[64];
        var tokCount = Tokenize(boolPart, stackToks, out var overflowToks);
        ReadOnlySpan<Tok> toks = overflowToks is not null ? overflowToks : stackToks[..tokCount];
        var pos = 0;
        var kql = ParseOr(boolPart, toks, ref pos, selectionExpressions, spanDict, 0);
        if (toks[pos].Kind != TokKind.Eof)
            throw new InvalidOperationException($"Unexpected trailing token '{boolPart.Slice(toks[pos].Start, toks[pos].Len)}' in Sigma condition.");
        return new(kql, agg);
    }

    private static SigmaAggregation? ParseAggregation(string aggExpr)
    {
        var m = AggregationRegex().Match(aggExpr);
        if (!m.Success) return null;
        if (!double.TryParse(m.Groups["num"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var threshold) || !double.IsFinite(threshold))
            return null;
        var op = m.Groups["op"].Value.Trim();
        return new(m.Groups["func"].Value.ToLowerInvariant(),
            m.Groups["target"].Success && !string.IsNullOrWhiteSpace(m.Groups["target"].Value) ? m.Groups["target"].Value.Trim() : null,
            m.Groups["groupby"].Success && !string.IsNullOrWhiteSpace(m.Groups["groupby"].Value) ? m.Groups["groupby"].Value.Trim() : null,
            op == "=" ? "==" : op, threshold);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static int Tokenize(ReadOnlySpan<char> input, Span<Tok> dst, out Tok[]? overflow)
    {
        overflow = null;
        List<Tok>? list = null;
        var count = 0;
        static void Add(Tok t, Span<Tok> buf, ref int cnt, ref List<Tok>? lst)
        {
            if (lst is not null) { lst.Add(t); return; }
            if (cnt < buf.Length) { buf[cnt++] = t; return; }
            lst = new List<Tok>(buf.Length * 2);
            for (var k = 0; k < cnt; k++) lst.Add(buf[k]);
            lst.Add(t);
        }
        for (var i = 0; i < input.Length;)
        {
            if (char.IsWhiteSpace(input[i])) { i++; continue; }
            if (input[i] == '(') { Add(new(TokKind.LParen, i, 1), dst, ref count, ref list); i++; continue; }
            if (input[i] == ')') { Add(new(TokKind.RParen, i, 1), dst, ref count, ref list); i++; continue; }
            var start = i;
            while (i < input.Length && !char.IsWhiteSpace(input[i]) && input[i] is not ('(' or ')')) i++;
            var len = i - start;
            var w = input.Slice(start, len);
            var kind = len == 3 && w.Equals("and", StringComparison.OrdinalIgnoreCase) ? TokKind.And
                : len == 2 && w.Equals("or", StringComparison.OrdinalIgnoreCase) ? TokKind.Or
                : len == 3 && w.Equals("not", StringComparison.OrdinalIgnoreCase) ? TokKind.Not
                : len == 2 && w.Equals("of", StringComparison.OrdinalIgnoreCase) ? TokKind.Of
                : TokKind.Ident;
            Add(new(kind, start, len), dst, ref count, ref list);
        }
        Add(new(TokKind.Eof, input.Length, 0), dst, ref count, ref list);
        if (list is not null) { overflow = list.ToArray(); return overflow.Length; }
        return count;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static bool WildcardMatch(ReadOnlySpan<char> pattern, ReadOnlySpan<char> text)
    {
        int p = 0, t = 0, star = -1, match = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(text[t]))) { p++; t++; }
            else if (p < pattern.Length && pattern[p] == '*') { star = p++; match = t; }
            else if (star >= 0) { p = star + 1; t = ++match; }
            else return false;
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ParseOr(ReadOnlySpan<char> src, ReadOnlySpan<Tok> t, ref int pos, IReadOnlyDictionary<string, string> sel, Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>>? spanSel, int depth)
    {
        if (depth > MaxConditionDepth) throw new InvalidOperationException($"Sigma condition exceeds maximum nesting depth ({MaxConditionDepth}).");
        var l = ParseAnd(src, t, ref pos, sel, spanSel, depth);
        while (t[pos].Kind == TokKind.Or) { pos++; l = string.Concat("(", l, ") or (", ParseAnd(src, t, ref pos, sel, spanSel, depth), ")"); }
        return l;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ParseAnd(ReadOnlySpan<char> src, ReadOnlySpan<Tok> t, ref int pos, IReadOnlyDictionary<string, string> sel, Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>>? spanSel, int depth)
    {
        var l = ParseUnary(src, t, ref pos, sel, spanSel, depth);
        while (t[pos].Kind == TokKind.And) { pos++; l = string.Concat("(", l, ") and (", ParseUnary(src, t, ref pos, sel, spanSel, depth), ")"); }
        return l;
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ParseUnary(ReadOnlySpan<char> src, ReadOnlySpan<Tok> t, ref int pos, IReadOnlyDictionary<string, string> sel, Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>>? spanSel, int depth)
    {
        if (depth > MaxConditionDepth) throw new InvalidOperationException($"Sigma condition exceeds maximum nesting depth ({MaxConditionDepth}).");
        return t[pos].Kind == TokKind.Not ? (++pos, string.Concat("not(", ParseUnary(src, t, ref pos, sel, spanSel, depth + 1), ")")).Item2 : ParsePrimary(src, t, ref pos, sel, spanSel, depth);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ParsePrimary(ReadOnlySpan<char> src, ReadOnlySpan<Tok> t, ref int pos, IReadOnlyDictionary<string, string> sel, Dictionary<string, string>.AlternateLookup<ReadOnlySpan<char>>? spanSel, int depth)
    {
        var cur = t[pos];
        if (cur.Kind == TokKind.LParen)
        {
            pos++; var expr = ParseOr(src, t, ref pos, sel, spanSel, depth + 1);
            if (t[pos].Kind != TokKind.RParen) throw new InvalidOperationException($"Missing closing ')' in Sigma condition near '{src.Slice(t[pos].Start, t[pos].Len)}'.");
            pos++; return string.Concat("(", expr, ")");
        }
        var curSpan = src.Slice(cur.Start, cur.Len);
        if (cur.Kind == TokKind.Ident && pos + 1 < t.Length && t[pos + 1].Kind == TokKind.Of)
        {
            var quant = curSpan.ToString().ToLowerInvariant(); pos += 2;
            if (t[pos].Kind != TokKind.Ident)
                throw new InvalidOperationException($"Expected selection pattern or 'them' after '{quant} of' in Sigma condition.");
            var pat = src.Slice(t[pos].Start, t[pos].Len); pos++;
            return ExpandQuantifier(quant, pat, sel);
        }
        if (cur.Kind == TokKind.Ident)
        {
            pos++;
            if (spanSel.HasValue && spanSel.Value.TryGetValue(curSpan, out var expr)) return expr;
            if (!spanSel.HasValue && sel.TryGetValue(curSpan.ToString(), out expr)) return expr;
            var matches = MatchSelectionPattern(curSpan, sel);
            if (matches.Count > 0) return string.Join(" or ", matches.Select(m => $"({m})"));
            throw new InvalidOperationException($"Sigma condition references unknown selection '{curSpan}'.");
        }
        throw new InvalidOperationException($"Unexpected token '{curSpan}' in Sigma condition.");
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string ExpandQuantifier(string quant, ReadOnlySpan<char> pattern, IReadOnlyDictionary<string, string> sel)
    {
        var matched = pattern.Equals("them", StringComparison.OrdinalIgnoreCase)
            ? sel.Where(kvp => !kvp.Key.StartsWith('_')).Select(kvp => kvp.Value).ToList()
            : MatchSelectionPattern(pattern, sel);
        if (matched.Count == 0) throw new InvalidOperationException($"Sigma quantifier '{quant} of {pattern}' matched no selections.");
        if (quant == "all") return matched.Count == 1 ? matched[0] : "(" + string.Join(" and ", matched.Select(m => $"({m})")) + ")";
        if (quant is "1" or "any") return matched.Count == 1 ? matched[0] : "(" + string.Join(" or ", matched.Select(m => $"({m})")) + ")";
        if (quant == "0") return matched.Count == 1 ? $"not({matched[0]})" : $"not(({string.Join(" or ", matched.Select(m => $"({m})"))}))";
        if (int.TryParse(quant, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) && n > 1)
        {
            if (n > matched.Count)
                throw new InvalidOperationException($"Sigma quantifier '{quant} of {pattern}' requires {n} matches, but only {matched.Count} selection(s) matched '{pattern}'.");
            if (n == matched.Count)
                return "(" + string.Join(" and ", matched.Select(m => $"({m})")) + ")";
            return $"(({string.Join(" + ", matched.Select(m => $"toint({m})"))}) >= {n})";
        }
        throw new InvalidOperationException($"Unsupported Sigma quantifier '{quant} of {pattern}'.");
    }

    private static List<string> MatchSelectionPattern(ReadOnlySpan<char> pattern, IReadOnlyDictionary<string, string> sel)
    {
        var res = new List<string>();
        foreach (var (k, v) in sel) if (WildcardMatch(pattern, k)) res.Add(v);
        return res;
    }

    [GeneratedRegex(@"^(?<func>count|min|max|avg|sum)\s*\(\s*(?<target>[^)]*)\s*\)\s*(?:by\s+(?<groupby>[A-Za-z0-9_.\-]+)\s*)?(?<op>>=|<=|==|!=|=|>|<)\s*(?<num>\d+(?:\.\d+)?)$", RegexOptions.IgnoreCase)]
    private static partial Regex AggregationRegex();
}
