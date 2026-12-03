using System.Text.RegularExpressions;

namespace Drover.Core.Converters.Sigma;

public sealed record SigmaAggregation(
    string Function,
    string? TargetField,
    string? GroupByField,
    string ComparisonOperator,
    int Threshold);

public sealed record SigmaConditionResult(
    string WhereExpression,
    SigmaAggregation? Aggregation);

public static partial class SigmaConditionCompiler
{
    private enum TokKind { Ident, LParen, RParen, And, Or, Not, Of, Eof }
    private sealed record Tok(TokKind Kind, string Value);

    public static SigmaConditionResult Compile(
        string condition,
        IReadOnlyDictionary<string, string> selectionExpressions)
    {
        if (string.IsNullOrWhiteSpace(condition))
        {
            var allExpr = selectionExpressions.Count > 0
                ? string.Join(" and ", selectionExpressions.Values.Select(v => $"({v})"))
                : "true";
            return new SigmaConditionResult(allExpr, null);
        }

        // Split optional pipe aggregation: "<bool expr> | count(Field) by Group > 5"
        var pipeIdx = condition.IndexOf('|');
        string boolPart;
        SigmaAggregation? agg = null;

        if (pipeIdx >= 0)
        {
            boolPart = condition[..pipeIdx].Trim();
            var aggPart = condition[(pipeIdx + 1)..].Trim();
            agg = ParseAggregation(aggPart)
                ?? throw new InvalidOperationException($"Unsupported or malformed Sigma aggregation expression: '| {aggPart}'.");
        }
        else
        {
            boolPart = condition.Trim();
        }

        var tokens = Tokenize(boolPart);
        var parser = new Parser(tokens, selectionExpressions);
        var kql = parser.ParseOr();
        parser.ExpectEnd();
        return new SigmaConditionResult(kql, agg);
    }

    private static SigmaAggregation? ParseAggregation(string aggExpr)
    {
        var m = AggregationRegex().Match(aggExpr);
        if (!m.Success) return null;

        var func = m.Groups["func"].Value.ToLowerInvariant();
        var target = m.Groups["target"].Success && !string.IsNullOrWhiteSpace(m.Groups["target"].Value)
            ? m.Groups["target"].Value.Trim()
            : null;
        var groupBy = m.Groups["groupby"].Success && !string.IsNullOrWhiteSpace(m.Groups["groupby"].Value)
            ? m.Groups["groupby"].Value.Trim()
            : null;
        var op = m.Groups["op"].Value.Trim();
        if (op == "=") op = "==";
        var threshold = int.Parse(m.Groups["num"].Value);

        return new SigmaAggregation(func, target, groupBy, op, threshold);
    }

    private static List<Tok> Tokenize(string input)
    {
        var tokens = new List<Tok>();
        var i = 0;

        while (i < input.Length)
        {
            if (char.IsWhiteSpace(input[i]))
            {
                i++;
                continue;
            }

            if (input[i] == '(')
            {
                tokens.Add(new Tok(TokKind.LParen, "("));
                i++;
                continue;
            }

            if (input[i] == ')')
            {
                tokens.Add(new Tok(TokKind.RParen, ")"));
                i++;
                continue;
            }

            var start = i;
            while (i < input.Length && !char.IsWhiteSpace(input[i]) && input[i] != '(' && input[i] != ')')
            {
                i++;
            }

            var word = input[start..i];
            var kind = word.ToLowerInvariant() switch
            {
                "and" => TokKind.And,
                "or" => TokKind.Or,
                "not" => TokKind.Not,
                "of" => TokKind.Of,
                _ => TokKind.Ident
            };
            tokens.Add(new Tok(kind, word));
        }

        tokens.Add(new Tok(TokKind.Eof, string.Empty));
        return tokens;
    }

    private sealed class Parser(List<Tok> tokens, IReadOnlyDictionary<string, string> selections)
    {
        private int _pos;

        private Tok Current => tokens[_pos];
        private Tok Peek(int offset) => _pos + offset < tokens.Count ? tokens[_pos + offset] : tokens[^1];

        public string ParseOr()
        {
            var left = ParseAnd();
            while (Current.Kind == TokKind.Or)
            {
                _pos++;
                var right = ParseAnd();
                left = $"({left}) or ({right})";
            }
            return left;
        }

        private string ParseAnd()
        {
            var left = ParseUnary();
            while (Current.Kind == TokKind.And)
            {
                _pos++;
                var right = ParseUnary();
                left = $"({left}) and ({right})";
            }
            return left;
        }

        private string ParseUnary()
        {
            if (Current.Kind == TokKind.Not)
            {
                _pos++;
                var inner = ParseUnary();
                return $"not({inner})";
            }
            return ParsePrimary();
        }

        public void ExpectEnd()
        {
            if (Current.Kind != TokKind.Eof)
            {
                throw new InvalidOperationException($"Unexpected trailing token '{Current.Value}' in Sigma condition.");
            }
        }

        private string ParsePrimary()
        {
            if (Current.Kind == TokKind.LParen)
            {
                _pos++;
                var expr = ParseOr();
                if (Current.Kind != TokKind.RParen)
                {
                    throw new InvalidOperationException($"Missing closing ')' in Sigma condition near '{Current.Value}'.");
                }
                _pos++;
                return $"({expr})";
            }

            // Quantifier form: <1|all|N> of <them|pattern*>
            if (Current.Kind == TokKind.Ident && Peek(1).Kind == TokKind.Of)
            {
                var quant = Current.Value.ToLowerInvariant();
                _pos += 2; // consume quant + 'of'
                var pattern = Current.Value;
                if (Current.Kind != TokKind.Eof) _pos++;
                return ExpandQuantifier(quant, pattern);
            }

            if (Current.Kind == TokKind.Ident)
            {
                var name = Current.Value;
                _pos++;
                if (selections.TryGetValue(name, out var expr))
                {
                    return expr;
                }

                // Try matching wildcard pattern directly
                var matches = MatchSelectionPattern(name);
                if (matches.Count > 0)
                {
                    return string.Join(" or ", matches.Select(m => $"({m})"));
                }

                throw new InvalidOperationException($"Sigma condition references unknown selection '{name}'.");
            }

            throw new InvalidOperationException($"Unexpected token '{Current.Value}' in Sigma condition.");
        }

        private string ExpandQuantifier(string quant, string pattern)
        {
            var matched = pattern.Equals("them", StringComparison.OrdinalIgnoreCase)
                ? selections.Where(kvp => !kvp.Key.StartsWith('_')).Select(kvp => kvp.Value).ToList()
                : MatchSelectionPattern(pattern);

            if (matched.Count == 0)
            {
                throw new InvalidOperationException($"Sigma quantifier '{quant} of {pattern}' matched no selections.");
            }

            if (quant == "all")
            {
                return matched.Count == 1
                    ? matched[0]
                    : "(" + string.Join(" and ", matched.Select(m => $"({m})")) + ")";
            }

            if (quant == "1" || quant == "any")
            {
                return matched.Count == 1
                    ? matched[0]
                    : "(" + string.Join(" or ", matched.Select(m => $"({m})")) + ")";
            }

            if (int.TryParse(quant, out var n) && n > 1)
            {
                var sum = string.Join(" + ", matched.Select(m => $"toint({m})"));
                return $"(({sum}) >= {n})";
            }

            return "(" + string.Join(" or ", matched.Select(m => $"({m})")) + ")";
        }

        private List<string> MatchSelectionPattern(string pattern)
        {
            var regexStr = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            var rx = new Regex(regexStr, RegexOptions.IgnoreCase);
            return selections
                .Where(kvp => rx.IsMatch(kvp.Key))
                .Select(kvp => kvp.Value)
                .ToList();
        }
    }

    [GeneratedRegex(@"^(?<func>count|min|max|avg|sum)\s*\(\s*(?<target>[^)]*)\s*\)\s*(?:by\s+(?<groupby>[A-Za-z0-9_.\-]+)\s*)?(?<op>>=|<=|==|!=|=|>|<)\s*(?<num>\d+)$", RegexOptions.IgnoreCase)]
    private static partial Regex AggregationRegex();
}
