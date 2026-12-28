using System.Runtime.CompilerServices;
using System.Text;

namespace Drover.Core.AzureDevOps;

/// <summary>
/// Azure Pipelines and GitHub Actions run any log line that holds a logging command, such as <c>##vso[task.setvariable ...]</c>.
/// Names and messages come from content files, so in a pipeline they are changed before they are printed: otherwise a rule title in a
/// pull request could set variables for the steps that follow.
/// </summary>
public static class PipelineOutput
{
    /// <summary>For each protected console writer, the one it writes to.</summary>
    private static readonly ConditionalWeakTable<TextWriter, TextWriter> RawWriters = new();

    public static bool IsPipeline(Func<string, string?>? getter = null)
    {
        getter ??= Environment.GetEnvironmentVariable;
        return IsTrue(getter("TF_BUILD")) || IsTrue(getter("GITHUB_ACTIONS"));
        static bool IsTrue(string? value) => string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The text with any logging command in it made harmless. It is still readable.</summary>
    public static string Neutralise(string text) => new CommandFilter(json: false).Apply(text);

    /// <summary>Neutralises everything printed to the console until the result is disposed. JSON stays valid and keeps its values.</summary>
    public static IDisposable ProtectConsole(bool json) => new ConsoleProtection(json);

    /// <summary>Prints one of Drover's own logging commands. The caller escapes the values in it.</summary>
    public static void WriteCommand(TextWriter output, string command) => (RawWriters.TryGetValue(output, out var raw) ? raw : output).WriteLine(command);

    private sealed class ConsoleProtection : IDisposable
    {
        private readonly TextWriter _rawOut = Console.Out, _rawError = Console.Error, _out, _error;

        public ConsoleProtection(bool json)
        {
            Console.SetOut(new SafeWriter(_rawOut, json));
            Console.SetError(new SafeWriter(_rawError, json: false));
            // The console wraps what it is given, so these are not the writers created above
            (_out, _error) = (Console.Out, Console.Error);
            RawWriters.AddOrUpdate(_out, _rawOut);
            RawWriters.AddOrUpdate(_error, _rawError);
        }

        public void Dispose()
        {
            if (ReferenceEquals(Console.Out, _out)) Console.SetOut(_rawOut);
            if (ReferenceEquals(Console.Error, _error)) Console.SetError(_rawError);
        }
    }

    private sealed class SafeWriter(TextWriter inner, bool json) : TextWriter(inner.FormatProvider)
    {
        private readonly CommandFilter _filter = new(json);
        public override Encoding Encoding => inner.Encoding;
        public override void Write(char value) => inner.Write(_filter.Apply([value]));
        public override void Write(char[] buffer, int index, int count) => inner.Write(_filter.Apply(buffer.AsSpan(index, count)));
        public override void Write(ReadOnlySpan<char> buffer) => inner.Write(_filter.Apply(buffer));
        public override void Write(string? value) => inner.Write(_filter.Apply(value));
        public override void WriteLine() => Write(inner.NewLine);
        public override void WriteLine(string? value) => Write(value + inner.NewLine);
        public override void Flush() => inner.Flush();
    }

    /// <summary>Remembers where it is between calls, so a command written in pieces is found too.</summary>
    private sealed class CommandFilter(bool json)
    {
        private const string AzurePrefix = "##vso";
        private int _matched;
        private bool _lineIsBlank = true, _afterFirstColon;

        public string Apply(ReadOnlySpan<char> text)
        {
            var sb = new StringBuilder(text.Length);
            foreach (var c in text)
            {
                // ##vso[ is for Azure Pipelines. GitHub Actions takes ##[ anywhere in a line, and :: where a line starts.
                if (c == '[' && _matched is (2 or 5)) sb.Append(json ? "\\u005B" : "%5B");
                else if (c == ':' && _afterFirstColon && !json) sb.Append("%3A");
                else sb.Append(c);
                _matched = _matched < AzurePrefix.Length && char.ToLowerInvariant(c) == AzurePrefix[_matched] ? _matched + 1 : c == '#' ? (_matched == 2 ? 2 : 1) : 0;
                _afterFirstColon = _lineIsBlank && c == ':';
                _lineIsBlank = c is '\n' or '\r' || (_lineIsBlank && char.IsWhiteSpace(c));
            }
            return sb.ToString();
        }
    }
}
