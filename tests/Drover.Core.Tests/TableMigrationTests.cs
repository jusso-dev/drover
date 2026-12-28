using System.Text.Json;
using Drover.Core.Models;
using Drover.Core.Services;
using Xunit;

namespace Drover.Core.Tests;

public class TableMigrationTests
{
    private static readonly string Shared = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "shared", "table-migrations.json"));

    private static MigrationCatalog Load(string yaml)
    {
        var file = Path.GetTempFileName();
        try { File.WriteAllText(file, yaml); return TableMigrationService.LoadCatalog([file]); }
        finally { File.Delete(file); }
    }

    /// <summary>Drover.Tests.ps1 runs the same cases, so the two tools cannot propose different rewrites.</summary>
    [Fact]
    public void Rewrites_MatchTheCasesSharedWithPowerShell()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Shared));
        var catalog = Load(doc.RootElement.GetProperty("catalog").GetString()!);
        foreach (var c in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            var name = c.GetProperty("name").GetString()!;
            var found = TableMigrationService.ScanContent([("AnalyticRule", "1", name, null, c.GetProperty("query").GetString())], catalog, [], null);
            Assert.Equal((name, string.Join("; ", c.GetProperty("findings").EnumerateArray().Select(x => x.GetString()))), (name, string.Join("; ", found.Select(f => $"{f.LegacyTable} {f.Kind}"))));
            Assert.All(found, f => Assert.Equal((name, f.Kind == "manual" ? null : c.GetProperty("proposed").GetString()), (name, f.ProposedQuery)));
            Assert.All(found, f => Assert.EndsWith(c.GetProperty("detail").GetString()!, f.Detail));
        }
        foreach (var c in doc.RootElement.GetProperty("badCatalogs").EnumerateArray())
            Assert.Contains(c.GetProperty("error").GetString()!, Assert.Throws<InvalidDataException>(() => Load(c.GetProperty("yaml").GetString()!)).Message);
    }

    /// <summary>Every column of the retired table still resolves after the built-in rewrite. Column list: Azure Monitor table reference.</summary>
    [Fact]
    public void ThreatIndicatorShim_SuppliesEveryColumnOfTheOldTable()
    {
        const string old = "Action, Active, ActivityGroupNames, AdditionalInformation, ConfidenceScore, Description, DiamondModel, DomainName, EmailEncoding, EmailLanguage, EmailRecipient, EmailSenderAddress, EmailSenderName, EmailSourceDomain, "
            + "EmailSourceIpAddress, EmailSubject, EmailXMailer, ExpirationDateTime, ExternalIndicatorId, FileCompileDateTime, FileCreatedDateTime, FileHashType, FileHashValue, FileMutexName, FileName, FilePacker, FilePath, FileSize, FileType, "
            + "IndicatorId, IndicatorProvider, KillChainActions, KillChainC2, KillChainDelivery, KillChainExploitation, KillChainReconnaissance, KillChainWeaponization, KnownFalsePositives, MalwareNames, NetworkCidrBlock, NetworkDestinationAsn, "
            + "NetworkDestinationCidrBlock, NetworkDestinationIP, NetworkDestinationPort, NetworkIP, NetworkPort, NetworkProtocol, NetworkSourceAsn, NetworkSourceCidrBlock, NetworkSourceIP, NetworkSourcePort, PassiveOnly, SourceSystem, Tags, "
            + "TenantId, ThreatSeverity, ThreatType, TimeGenerated, TrafficLightProtocolLevel, Type, Url, UserAgent";
        const string columns = "AdditionalFields:dynamic Confidence:int Created:datetime Data:dynamic Id:string IsActive:bool IsDeleted:bool LastUpdateMethod:string Modified:datetime ObservableKey:string ObservableValue:string Pattern:string "
            + "Revoked:bool SourceSystem:string Tags:string TenantId:string TimeGenerated:datetime Type:string ValidFrom:datetime ValidUntil:datetime WorkspaceId:string";
        var schema = new WorkspaceSchemaCache { Tables = [new() { Name = "ThreatIntelIndicators", Columns = [.. columns.Split(' ').Select(c => new ColumnSchemaDefinition { Name = c.Split(':')[0], Type = c.Split(':')[1] })] }] };
        var found = Assert.Single(TableMigrationService.ScanContent([("AnalyticRule", "1", "TI", null, $"ThreatIntelligenceIndicator | project {old}")], TableMigrationService.LoadBuiltInCatalog(), [], schema));
        Assert.Empty(found.CompileIssues!);
        var shim = TableMigrationService.LoadBuiltInCatalog().Migrations.Single(m => m.From == "ThreatIntelligenceIndicator");
        Assert.All(shim.NoEquivalent, c => Assert.Matches($@"\b{c} = (''|\w+\(null\))", shim.Prelude!));
        var module = Path.Combine(Path.GetDirectoryName(Shared)!, "..", "..");
        Assert.Equal(File.ReadAllText(Path.Combine(module, "src", "Drover.Core", "Catalogs", "migrations.yaml")), File.ReadAllText(Path.Combine(module, "module", "Drover", "Catalogs", "migrations.yaml")));
    }

    [Fact]
    public void Out_WritesOneFilePerQueryWithEveryTableReplaced()
    {
        var catalog = Load("migrations:\n  - {from: Old_CL, to: New_CL, rewrite: rename}\n  - {from: Gone_CL, to: Here_CL, rewrite: rename}\n  - {from: Hand_CL, to: Person_CL}\n");
        var dir = Path.Combine(Path.GetTempPath(), "drover-" + Guid.NewGuid());
        try
        {
            Drover.Cli.Program.WriteRewrites(TableMigrationService.ScanContent([
                ("AnalyticRule", "contoso-rule-1", "Same name", null, "union Old_CL, Gone_CL, Hand_CL"), ("AnalyticRule", "contoso-rule-2", "Same name", null, "Old_CL"),
                ("Workbook", "wb#0", "Book", null, "Old_CL"), ("Workbook", "wb#1", "Book", null, "Gone_CL"), ("AnalyticRule", "3", "By hand", null, "Hand_CL")], catalog, [], null), dir);
            var files = Directory.GetFiles(dir).ToDictionary(f => Path.GetFileName(f), File.ReadAllText);
            Assert.Equal(["analyticrule-same-name-contoso-rule-2.kql", "analyticrule-same-name-contoso.kql", "workbook-book-wb-q0.kql", "workbook-book-wb-q1.kql"], files.Keys.Order(StringComparer.Ordinal));
            var both = files["analyticrule-same-name-contoso.kql"];
            Assert.Contains("\nunion New_CL, Here_CL, Hand_CL\n", both);
            Assert.Contains("// Reads retired table Old_CL", both); Assert.Contains("// Reads retired table Gone_CL", both); Assert.Contains("// Reads retired table Hand_CL", both);
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    [Fact]
    public async Task Scan_WarnsAboutWhatItCouldNotRead()
    {
        var warnings = new List<string>();
        await TableMigrationService.ScanWorkspaceAsync(WorkspaceHealthTests.Workspace(["tables"]), TableMigrationService.LoadBuiltInCatalog(), warnings: warnings);
        Assert.Equal(["Table list unavailable, so Classic custom logs are not checked: No access", "Workspace schema unavailable, so rewrites are checked for syntax only: No access"], warnings);

        warnings.Clear();
        Assert.Empty(await TableMigrationService.ScanPlaybooksAsync(WorkspaceHealthTests.Workspace(["playbooks"]), ["/subscriptions/s/resourceGroups/rg-a/", "/subscriptions/s/resourceGroups/rg-b"], warnings: warnings));
        Assert.Equal(["Could not read Logic Apps in 'rg-a': No access", "Could not read Logic Apps in 'rg-b': No access"], warnings);
    }
}
