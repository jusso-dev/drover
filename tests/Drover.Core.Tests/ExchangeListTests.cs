using Drover.Cli;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;
using Drover.Core.Validation;
using Xunit;

namespace Drover.Core.Tests;

[Collection("ConsoleCapture")]
public sealed class ExchangeListTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("drover-block-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private string Write(string name, string text) { var p = Path.Combine(_dir, name); File.WriteAllText(p, text); return p; }

    [Theory]
    [InlineData("a.txt", "# nothing today\n", true)]
    [InlineData("a.csv", "domain,notes\n", true)]
    [InlineData("a.yaml", "domains: []\n", true)]
    [InlineData("a.json", "[]", true)]
    [InlineData("a.json", "{\"type\":\"bundle\",\"objects\":[]}", true)]
    [InlineData("a.yaml", "blocked:\n  - evil.example\n", false)]
    [InlineData("a.json", "{\"error\":\"unauthorised\"}", false)]
    [InlineData("a.json", "[{\"name\":\"evil.example\"}]", false)]
    [InlineData("a.csv", "domain,type\nhttps://evil.example,url\n", false)]
    public void AListWithoutEntries_IsOnlyEmptyWhenItWasEmptied(string name, string text, bool empty)
    {
        Write(name, text);
        var bundle = new BundleOrchestrator().LoadBundleFromManifest(Write("drover.yaml", $"name: t\nexchangeBlockedDomains:\n  - path: ./{name}\n"));
        Assert.Empty(bundle.ExchangeBlockedDomains);
        // Pruning is held back while this is set
        Assert.Equal(!empty, bundle.UnresolvedContent.Contains("ExchangeBlockDomain"));
        Assert.Equal(!empty, bundle.LoadWarnings.Any(w => w.Contains("No block list entries were recognised")));
    }

    [Theory]
    [InlineData("gone.txt", null, false)]
    [InlineData("gone-*.txt", null, false)]
    [InlineData("a.json", "{\"error\":\"unauthorised\"}", false)]
    [InlineData("a.txt", "# nothing today\n", true)]
    public async Task ADirectSync_NeverPrunesWithAnIncompleteList(string name, string? text, bool allowed)
    {
        if (text is not null) Write(name, text);
        var (oldOut, oldErr) = (Console.Out, Console.Error); using var err = new StringWriter();
        try
        {
            Console.SetOut(TextWriter.Null); Console.SetError(err);
            var code = await Program.Main(["exchange", "plan", Path.Combine(_dir, name), "--prune", "--offline", "--state", Path.Combine(_dir, "state.json")]);
            // A path that does not exist stops the command before the list is read
            Assert.Equal(allowed, !err.ToString().Contains(name == "gone.txt" ? "does not exist" : "pruning would unblock"));
            if (!allowed) Assert.NotEqual(0, code);
        }
        finally { Console.SetOut(oldOut); Console.SetError(oldErr); }
    }

    [Fact]
    public void Rows_AreRemovedWhenRevoked_AndUseWhicheverColumnIsFilled()
    {
        static string Show(IEnumerable<ExchangeBlockEntry> entries) => string.Join(',', entries.Select(e => (e.Remove ? "-" : "") + e.Value));
        Assert.Equal("-a.example,b.example,bad@c.example", Show(ExchangeDomainLoader.ParseContent("domain,email,status,revoked\na.example,,active,true\nb.example,,active,false\n,bad@c.example,active,\n", "csv")));
        Assert.Equal("-a.example,-b.example,c.example", Show(ExchangeDomainLoader.ParseContent("[{\"domain\":\"a.example\",\"revoked\":true},{\"domain\":\"b.example\",\"remove\":true},{\"domain\":\"c.example\",\"revoked\":false}]", "json")));
        Assert.Equal("-a.example,b.example", Show(ExchangeDomainLoader.ParseContent("- domain: a.example\n  revoked: yes\n- domain: b.example\n", "yaml")));
    }

    [Theory]
    [InlineData("https://contoso.com/login", true)]
    [InlineData("contoso.com/login", true)]
    [InlineData("*.contoso.com:443/*", true)]
    [InlineData("evil.example/contoso.com", false)]
    public void AProtectedDomain_IsProtectedInUrlListsToo(string value, bool refused)
    {
        var entry = new ExchangeBlockEntry { Value = value, EntryType = "Url", ListType = "Url" };
        var report = new ContentValidator().ValidateExchangeBlockEntry(entry, null, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "contoso.com" });
        Assert.Equal(refused, report.Issues.Any(i => i.Code == "DR-EX-004"));
        if (!refused) Assert.Empty(report.Issues);
    }
}
