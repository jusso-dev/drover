using System.Text;
using Xunit.Sdk;

namespace Drover.Core.Tests;

/// <summary>
/// Deterministic seeded PRNG (xoshiro256** initialized via SplitMix64) and shrinking
/// property-based testing harness for Drover. Zero external dependencies.
/// </summary>
public sealed class PropRng
{
    private ulong _s0, _s1, _s2, _s3;

    public PropRng(ulong seed)
    {
        ulong NextSplit(ref ulong x)
        {
            x += 0x9E3779B97F4A7C15UL;
            var z = x;
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9UL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBUL;
            return z ^ (z >> 31);
        }
        _s0 = NextSplit(ref seed); _s1 = NextSplit(ref seed);
        _s2 = NextSplit(ref seed); _s3 = NextSplit(ref seed);
    }

    public ulong NextU64()
    {
        var result = System.Numerics.BitOperations.RotateLeft(_s1 * 5, 7) * 9;
        var t = _s1 << 17;
        _s2 ^= _s0; _s3 ^= _s1; _s1 ^= _s2; _s0 ^= _s3;
        _s2 ^= t; _s3 = System.Numerics.BitOperations.RotateLeft(_s3, 45);
        return result;
    }

    public int Int(int minInclusive, int maxInclusive) =>
        minInclusive >= maxInclusive ? minInclusive : minInclusive + (int)(NextU64() % (ulong)(maxInclusive - minInclusive + 1));

    public bool Bool(double trueProb = 0.5) => (NextU64() >> 11) * (1.0 / (1UL << 53)) < trueProb;
    public T Pick<T>(ReadOnlySpan<T> items) => items[Int(0, items.Length - 1)];
    public T Pick<T>(IReadOnlyList<T> items) => items[Int(0, items.Count - 1)];

    public string StringFrom(string alphabet, int minLen, int maxLen)
    {
        var len = Int(minLen, maxLen);
        var chars = new char[len];
        for (var i = 0; i < len; i++) chars[i] = alphabet[Int(0, alphabet.Length - 1)];
        return new string(chars);
    }

    public string AsciiIdent(int minLen = 1, int maxLen = 12)
    {
        const string head = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        const string tail = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
        var len = Int(Math.Max(1, minLen), Math.Max(1, maxLen));
        var chars = new char[len];
        chars[0] = head[Int(0, head.Length - 1)];
        for (var i = 1; i < len; i++) chars[i] = tail[Int(0, tail.Length - 1)];
        return new string(chars);
    }

    public string ArbitraryText(int minLen = 0, int maxLen = 32)
    {
        const string pool = "abcABC01239-_./:\\'\"<>&;[]{}()?*!@#%$|\r\n\t \u00E9\u2013\u2014";
        return StringFrom(pool, minLen, maxLen);
    }

    public string Hex(int len) => StringFrom("0123456789abcdefABCDEF", len, len);

    public string ValidIpv4() => $"{Int(0, 255)}.{Int(0, 255)}.{Int(0, 255)}.{Int(0, 255)}";

    public string ValidDomain()
    {
        string[] tlds = ["com", "org", "net", "io", "dev", "example", "test"];
        var labels = Int(1, 3);
        var sb = new StringBuilder();
        for (var i = 0; i < labels; i++)
        {
            if (i > 0) sb.Append('.');
            sb.Append(StringFrom("abcdefghijklmnopqrstuvwxyz0123456789", 2, 8));
        }
        return sb.Append('.').Append(Pick(tlds)).ToString();
    }

    public List<T> ListOf<T>(Func<PropRng, T> elem, int minCount, int maxCount)
    {
        var n = Int(minCount, maxCount);
        var list = new List<T>(n);
        for (var i = 0; i < n; i++) list.Add(elem(this));
        return list;
    }
}

public static class Shrink
{
    public static IEnumerable<int> Int(int v)
    {
        if (v == 0) yield break;
        yield return 0;
        if (v < 0) yield return -v;
        var cur = v;
        while (Math.Abs(cur) > 1) { cur /= 2; yield return cur; }
    }

    public static IEnumerable<string> String(string s)
    {
        if (string.IsNullOrEmpty(s)) yield break;
        yield return "";
        if (s.Length > 1)
        {
            yield return s[..(s.Length / 2)];
            yield return s[(s.Length / 2)..];
            for (var i = 0; i < Math.Min(s.Length, 16); i++)
                yield return s.Remove(i, 1);
        }
        if (s.Length > 0 && s[0] != 'a') yield return "a" + s[1..];
    }

    public static IEnumerable<List<T>> List<T>(List<T> xs, Func<T, IEnumerable<T>>? elemShrink = null)
    {
        if (xs.Count == 0) yield break;
        yield return [];
        if (xs.Count > 1)
        {
            yield return xs.GetRange(0, xs.Count / 2);
            yield return xs.GetRange(xs.Count / 2, xs.Count - xs.Count / 2);
            for (var i = 0; i < Math.Min(xs.Count, 12); i++)
            {
                var copy = new List<T>(xs);
                copy.RemoveAt(i);
                yield return copy;
            }
        }
        if (elemShrink is not null)
            for (var i = 0; i < Math.Min(xs.Count, 8); i++)
                foreach (var shrunk in elemShrink(xs[i]))
                {
                    var copy = new List<T>(xs) { [i] = shrunk };
                    yield return copy;
                }
    }

    public static IEnumerable<T> None<T>(T _) => [];
}

public static class Prop
{
    public static void ForAll<T>(string name, Func<PropRng, T> gen, Action<T> check, Func<T, IEnumerable<T>>? shrink = null, int trials = 80, ulong seed = 0xD00D_CAFE_1234_5678UL)
    {
        var rng = new PropRng(seed ^ (ulong)StringComparer.Ordinal.GetHashCode(name));
        for (var t = 0; t < trials; t++)
        {
            var sample = gen(rng);
            Exception? failure = null;
            try { check(sample); }
            catch (Exception ex) { failure = ex; }
            if (failure is null) continue;

            var minimal = sample;
            var minFailure = failure;
            var shrinkSteps = 0;
            if (shrink is not null)
            {
                var improved = true;
                while (improved && shrinkSteps < 64)
                {
                    improved = false;
                    foreach (var cand in shrink(minimal))
                    {
                        try { check(cand); }
                        catch (Exception ex2)
                        {
                            minimal = cand;
                            minFailure = ex2;
                            shrinkSteps++;
                            improved = true;
                            break;
                        }
                    }
                }
            }
            throw new XunitException($"Property '{name}' failed on trial {t + 1}/{trials} (seed=0x{seed:X}, shrunk {shrinkSteps} step(s)).\nMinimal counterexample: {FormatValue(minimal)}\nFailure: {minFailure.GetType().Name}: {minFailure.Message}");
        }
    }

    public static async Task ForAllAsync<T>(string name, Func<PropRng, T> gen, Func<T, Task> check, Func<T, IEnumerable<T>>? shrink = null, int trials = 40, ulong seed = 0xD00D_CAFE_1234_5678UL)
    {
        var rng = new PropRng(seed ^ (ulong)StringComparer.Ordinal.GetHashCode(name));
        for (var t = 0; t < trials; t++)
        {
            var sample = gen(rng);
            Exception? failure = null;
            try { await check(sample); }
            catch (Exception ex) { failure = ex; }
            if (failure is null) continue;

            var minimal = sample;
            var minFailure = failure;
            var shrinkSteps = 0;
            if (shrink is not null)
            {
                var improved = true;
                while (improved && shrinkSteps < 32)
                {
                    improved = false;
                    foreach (var cand in shrink(minimal))
                    {
                        try { await check(cand); }
                        catch (Exception ex2)
                        {
                            minimal = cand; minFailure = ex2; shrinkSteps++; improved = true; break;
                        }
                    }
                }
            }
            throw new XunitException($"Async property '{name}' failed on trial {t + 1}/{trials} (seed=0x{seed:X}, shrunk {shrinkSteps} step(s)).\nMinimal counterexample: {FormatValue(minimal)}\nFailure: {minFailure.GetType().Name}: {minFailure.Message}");
        }
    }

    private static string FormatValue<T>(T val) => val switch
    {
        null => "<null>",
        string s => $"\"{s.Replace("\\", "\\\\").Replace("\r", "\\r").Replace("\n", "\\n")}\"",
        System.Collections.IEnumerable e => "[" + string.Join(", ", e.Cast<object?>().Take(12).Select(x => x?.ToString() ?? "<null>")) + "]",
        _ => val.ToString() ?? "<null>"
    };
}
