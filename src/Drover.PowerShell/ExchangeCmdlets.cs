using System.Management.Automation;
using Drover.Core.Client;
using Drover.Core.Loaders;
using Drover.Core.Models;
using Drover.Core.Services;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommunications.Connect, "DroverExchange"), OutputType(typeof(ExchangeTenantTarget))]
public sealed class ConnectDroverExchangeCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string TenantId { get; set; } = "";
    [Parameter] public string? Organization { get; set; }
    [Parameter, ValidateSet("Commercial", "USGov")] public string Cloud { get; set; } = "Commercial";
    [Parameter] public string? AccessToken { get; set; }

    protected override void EndProcessing()
    {
        var target = new ExchangeTenantTarget { TenantId = TenantId, Organization = Organization, Cloud = Cloud };
        var tok = AccessToken ?? Environment.GetEnvironmentVariable("EXCHANGE_ACCESS_TOKEN");
        IAccessTokenProvider provider = !string.IsNullOrWhiteSpace(tok)
            ? new StaticAccessTokenProvider(tok)
            : new AzureIdentityTokenProvider(authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(Cloud), tenantId: TenantId);
        DroverSession.SetExchangeConnection(target, new ExchangeOnlineRestClient(target, provider));
        WriteObject(target);
    }
}

[Cmdlet(VerbsCommon.Get, "DroverExchangeBlockedDomain"), OutputType(typeof(ExchangeBlockItemInfo))]
public sealed class GetDroverExchangeBlockedDomainCmdlet : DroverCmdletBase
{
    [Parameter, ValidateSet("Sender", "Url")] public string ListType { get; set; } = "Sender";
    [Parameter(Position = 0)] public string? Filter { get; set; }

    protected override void EndProcessing()
    {
        var pat = string.IsNullOrWhiteSpace(Filter) ? null : new WildcardPattern(Filter.IndexOfAny(['*', '?']) < 0 ? $"*{Filter}*" : Filter, WildcardOptions.IgnoreCase);
        foreach (var item in DroverSession.RequireExchangeClient().ListBlockedSendersAsync(ListType, CancellationToken).GetAwaiter().GetResult())
            if (pat is null || pat.IsMatch(item.Value) || (!string.IsNullOrWhiteSpace(item.Notes) && pat.IsMatch(item.Notes)))
                WriteObject(item);
    }
}

[Cmdlet(VerbsData.Import, "DroverExchangeBlockedDomain", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class ImportDroverExchangeBlockedDomainCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, ParameterSetName = "Path", Mandatory = true)] public string[] Path { get; set; } = [];
    [Parameter(ParameterSetName = "Domain", Mandatory = true)] public string[] Domain { get; set; } = [];
    [Parameter, ValidateSet("Sender", "Url")] public string ListType { get; set; } = "Sender";
    [Parameter] public string Notes { get; set; } = "Managed by Drover";
    [Parameter] public int? ExpiresDays { get; set; }
    [Parameter] public string? StatePath { get; set; }
    [Parameter] public SwitchParameter Prune { get; set; }
    [Parameter] public SwitchParameter Force { get; set; }
    [Parameter] public SwitchParameter SkipValidation { get; set; }
    [Parameter] public string[] ProtectedDomain { get; set; } = [];

    protected override void EndProcessing()
    {
        if (ExpiresDays is <= 0 or > 3650)
        {
            ThrowTerminatingError(new ErrorRecord(new ArgumentException($"-ExpiresDays must be between 1 and 3650 (got {ExpiresDays})."), "InvalidExpiresDays", ErrorCategory.InvalidArgument, ExpiresDays));
            return;
        }
        var parseOpts = new ExchangeDomainParseOptions
        {
            ListType = ListType,
            DefaultNotes = Notes,
            DefaultExpirationDays = ExpiresDays,
            NoExpiration = !ExpiresDays.HasValue
        };
        var entries = new List<ExchangeBlockEntry>(); var read = 0; var complete = true;
        OnFilesMissing = () => complete = false;
        if (ParameterSetName == "Domain")
            entries.AddRange(ExchangeDomainLoader.ParseContent(string.Join('\n', Domain), "txt", "ps", parseOpts));
        else
            foreach (var f in ResolveInputFiles(Path, ".txt", ".list", ".domains", ".csv", ".yaml", ".yml", ".json", ".stix"))
            {
                try
                {
                    var found = ExchangeDomainLoader.LoadFile(f, parseOpts); entries.AddRange(found); read++;
                    if (found.Count == 0 && !ExchangeDomainLoader.IsEmptyList(System.IO.File.ReadAllText(f), System.IO.Path.GetExtension(f))) { complete = false; WriteWarning($"No block list entries were recognised in '{f}'."); }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    complete = false;
                    WriteError(new ErrorRecord(ex, "ExchangeDomainLoadFailed", ErrorCategory.ReadError, f));
                    WriteObject(new ItemDeploymentResult("ExchangeBlockDomain", f, System.IO.Path.GetFileName(f), false, "Failed", ex.Message));
                }
            }

        if (Prune.IsPresent && ParameterSetName != "Domain" && (!complete || read == 0))
        {
            ThrowTerminatingError(new ErrorRecord(new InvalidOperationException("Nothing was changed, because the list is incomplete and -Prune would unblock what is missing from it."), "ExchangeListIncomplete", ErrorCategory.InvalidData, Path));
            return;
        }
        entries = ExchangeDomainLoader.Deduplicate(entries);
        var isWhatIf = !ShouldProcess($"{entries.Count} Exchange {ListType} block entry/entries", "Sync Exchange Online Tenant Allow/Block List");
        var syncOpts = new ExchangeSyncOptions
        {
            DryRun = isWhatIf,
            Force = Force.IsPresent,
            Prune = Prune.IsPresent,
            StatePath = string.IsNullOrWhiteSpace(StatePath) ? null : ResolvePsPath(StatePath),
            ListType = ListType,
            SkipValidation = SkipValidation.IsPresent,
            ProtectedDomains = new HashSet<string>(ProtectedDomain.Select(d => ExchangeDomainLoader.NormalizeEntry(d).NormalizedValue), StringComparer.OrdinalIgnoreCase)
        };
        var client = isWhatIf ? DroverSession.ExchangeClient : DroverSession.RequireExchangeClient();
        var summary = ExchangeBlockService.ApplyAsync(entries, client, syncOpts, CancellationToken).GetAwaiter().GetResult();
        foreach (var r in summary.Results)
        {
            if (!r.Succeeded)
                WriteError(new ErrorRecord(new InvalidOperationException(r.Message ?? $"Failed to block Exchange entry '{r.DisplayName}'."), "ExchangeBlockFailed", ErrorCategory.WriteError, r));
            WriteObject(r);
        }
    }
}

[Cmdlet(VerbsCommon.Remove, "DroverExchangeBlockedDomain", SupportsShouldProcess = true), OutputType(typeof(ItemDeploymentResult))]
public sealed class RemoveDroverExchangeBlockedDomainCmdlet : DroverCmdletBase
{
    [Parameter(Position = 0, Mandatory = true)] public string[] Domain { get; set; } = [];
    [Parameter, ValidateSet("Sender", "Url")] public string ListType { get; set; } = "Sender";

    protected override void EndProcessing()
    {
        var entries = ExchangeDomainLoader.ParseContent(string.Join('\n', Domain), "txt", "ps", new() { ListType = ListType });
        foreach (var e in entries) e.Remove = true;
        var isWhatIf = !ShouldProcess($"{entries.Count} Exchange {ListType} entry/entries", "Remove from Exchange Online Tenant Allow/Block List");
        var client = isWhatIf ? DroverSession.ExchangeClient : DroverSession.RequireExchangeClient();
        var summary = ExchangeBlockService.ApplyAsync(entries, client, new() { DryRun = isWhatIf, ListType = ListType }, CancellationToken).GetAwaiter().GetResult();
        foreach (var r in summary.Results)
        {
            if (!r.Succeeded)
                WriteError(new ErrorRecord(new InvalidOperationException(r.Message ?? $"Failed to unblock Exchange entry '{r.DisplayName}'."), "ExchangeUnblockFailed", ErrorCategory.WriteError, r));
            WriteObject(r);
        }
    }
}
