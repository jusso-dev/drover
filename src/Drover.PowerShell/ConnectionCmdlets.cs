using System.Management.Automation;
using Drover.Core.Client;
using Drover.Core.Models;

namespace Drover.PowerShell;

[Cmdlet(VerbsCommunications.Connect, "DroverSentinel")]
[OutputType(typeof(DroverContextInfo))]
public sealed class ConnectDroverSentinelCmdlet : DroverCmdletBase
{
    [Parameter(Mandatory = true)]
    [ValidateNotNullOrEmpty]
    public string SubscriptionId { get; set; } = string.Empty;

    [Parameter(Mandatory = true)]
    [ValidateNotNullOrEmpty]
    public string ResourceGroupName { get; set; } = string.Empty;

    [Parameter(Mandatory = true)]
    [ValidateNotNullOrEmpty]
    public string WorkspaceName { get; set; } = string.Empty;

    [Parameter]
    public string? Location { get; set; }

    [Parameter]
    public string? AccessToken { get; set; }

    [Parameter]
    [ValidateSet("AzurePublic", "AzureUSGovernment", "AzureChina")]
    public string Cloud { get; set; } = "AzurePublic";

    protected override void EndProcessing()
    {
        var endpoint = Cloud.ToLowerInvariant() switch
        {
            "azureusgovernment" => "https://management.usgovcloudapi.net",
            "azurechina" => "https://management.chinacloudapi.cn",
            _ => "https://management.azure.com"
        };

        var target = new SentinelWorkspaceTarget
        {
            SubscriptionId = SubscriptionId,
            ResourceGroupName = ResourceGroupName,
            WorkspaceName = WorkspaceName,
            Location = Location,
            ManagementEndpoint = endpoint
        };

        IAccessTokenProvider tokenProvider;
        string authMode;
        if (!string.IsNullOrWhiteSpace(AccessToken))
        {
            tokenProvider = new StaticAccessTokenProvider(AccessToken);
            authMode = "AccessToken";
        }
        else
        {
            tokenProvider = new AzureIdentityTokenProvider(
                authorityHost: AzureIdentityTokenProvider.ResolveAuthorityHost(Cloud),
                subscriptionId: SubscriptionId);
            authMode = "DefaultAzureCredential/AzCLI";
        }

        var client = new SentinelRestClient(target, tokenProvider);
        DroverSession.SetConnection(target, client, authMode);

        WriteObject(new DroverContextInfo(
            true,
            authMode,
            target.SubscriptionId,
            target.ResourceGroupName,
            target.WorkspaceName,
            target.Location,
            target.ManagementEndpoint));
    }
}

[Cmdlet(VerbsCommon.Get, "DroverContext")]
[OutputType(typeof(DroverContextInfo))]
public sealed class GetDroverContextCmdlet : DroverCmdletBase
{
    protected override void EndProcessing()
    {
        var target = DroverSession.Target;
        WriteObject(new DroverContextInfo(
            DroverSession.Client is not null,
            DroverSession.AuthMode,
            target?.SubscriptionId,
            target?.ResourceGroupName,
            target?.WorkspaceName,
            target?.Location,
            target?.ManagementEndpoint));
    }
}

[Cmdlet(VerbsCommunications.Disconnect, "DroverSentinel")]
public sealed class DisconnectDroverSentinelCmdlet : DroverCmdletBase
{
    protected override void EndProcessing()
    {
        DroverSession.Disconnect();
    }
}
