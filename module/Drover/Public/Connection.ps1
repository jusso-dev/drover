# Connection, session management, and test-harness public functions

function Connect-DroverSentinel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$SubscriptionId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ResourceGroupName,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$WorkspaceName,

        [Parameter()]
        [string]$Location,

        [Parameter()]
        [string]$AccessToken,

        [Parameter()]
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')]
        [string]$Cloud = 'AzurePublic',

        [Parameter()]
        [string]$TenantId
    )

    $target = New-DroverWorkspaceTarget -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -WorkspaceName $WorkspaceName -Location $Location -Cloud $Cloud
    $authMode = if (-not [string]::IsNullOrWhiteSpace($AccessToken)) { 'AccessToken' } else { 'AzAccounts/AzCLI/OIDC' }
    $client = New-DroverRestClient -Target $target -StaticToken $AccessToken -TenantId $TenantId

    if ($script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Rest' -and $script:DroverSession.Client.HttpClient) {
        try { $script:DroverSession.Client.HttpClient.Dispose() } catch { }
    }
    $script:DroverSession.Target = $target
    $script:DroverSession.Client = $client
    $script:DroverSession.AuthMode = $authMode

    [PSCustomObject]@{
        PSTypeName         = 'Drover.ContextInfo'
        Connected          = $true
        AuthMode           = $authMode
        SubscriptionId     = $target.SubscriptionId
        ResourceGroupName  = $target.ResourceGroupName
        WorkspaceName      = $target.WorkspaceName
        Location           = $target.Location
        ManagementEndpoint = $target.ManagementEndpoint
    }
}

function Connect-DroverFromAzContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$ResourceGroupName,

        [Parameter(Mandatory)]
        [string]$WorkspaceName,

        [Parameter()]
        [string]$SubscriptionId,

        [Parameter()]
        [string]$Location
    )

    if (-not (Get-Command Get-AzContext -ErrorAction SilentlyContinue)) {
        throw 'Az.Accounts module is not available. Install Az.Accounts or use Connect-DroverSentinel directly.'
    }
    $azCtx = Get-AzContext
    if (-not $azCtx) {
        throw 'No active Az PowerShell context found. Run Connect-AzAccount first.'
    }

    $subProp = $azCtx.PSObject.Properties['Subscription']
    $subId = if (-not [string]::IsNullOrWhiteSpace($SubscriptionId)) { $SubscriptionId } elseif ($subProp -and $subProp.Value -and $subProp.Value.PSObject.Properties['Id']) { [string]$subProp.Value.Id } else { '' }
    if ([string]::IsNullOrWhiteSpace($subId)) {
        throw 'No subscription selected in the active Az context. Pass -SubscriptionId or run Set-AzContext.'
    }
    $envProp = $azCtx.PSObject.Properties['Environment']
    $envName = if ($envProp -and $envProp.Value -and $envProp.Value.PSObject.Properties['Name']) { [string]$envProp.Value.Name } else { 'AzureCloud' }
    $cloud = switch ($envName) {
        'AzureUSGovernment' { 'AzureUSGovernment' }
        'AzureChinaCloud'   { 'AzureChina' }
        default             { 'AzurePublic' }
    }
    $resourceUrl = switch ($cloud) {
        'AzureUSGovernment' { 'https://management.usgovcloudapi.net/' }
        'AzureChina'        { 'https://management.chinacloudapi.cn/' }
        default             { 'https://management.azure.com/' }
    }
    $tokenResponse = Get-AzAccessToken -ResourceUrl $resourceUrl
    $plainToken = if ($tokenResponse.Token -is [System.Security.SecureString]) {
        [System.Net.NetworkCredential]::new('', $tokenResponse.Token).Password
    } else {
        [string]$tokenResponse.Token
    }

    $params = @{
        SubscriptionId    = $subId
        ResourceGroupName = $ResourceGroupName
        WorkspaceName     = $WorkspaceName
        AccessToken       = $plainToken
        Cloud             = $cloud
    }
    if ($Location) { $params['Location'] = $Location }
    $tenantProp = $azCtx.PSObject.Properties['Tenant']
    if ($tenantProp -and $tenantProp.Value -and $tenantProp.Value.PSObject.Properties['Id'] -and $tenantProp.Value.Id) {
        $params['TenantId'] = [string]$tenantProp.Value.Id
    }
    Connect-DroverSentinel @params
}

function Get-DroverContext {
    [CmdletBinding()]
    param()
    $t = $script:DroverSession.Target
    [PSCustomObject]@{
        PSTypeName         = 'Drover.ContextInfo'
        Connected          = ($null -ne $script:DroverSession.Client)
        AuthMode           = $script:DroverSession.AuthMode
        SubscriptionId     = if ($t) { $t.SubscriptionId } else { $null }
        ResourceGroupName  = if ($t) { $t.ResourceGroupName } else { $null }
        WorkspaceName      = if ($t) { $t.WorkspaceName } else { $null }
        Location           = if ($t) { $t.Location } else { $null }
        ManagementEndpoint = if ($t) { $t.ManagementEndpoint } else { $null }
    }
}

function Disconnect-DroverSentinel {
    [CmdletBinding()]
    param()
    if ($script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Rest' -and $script:DroverSession.Client.HttpClient) {
        try { $script:DroverSession.Client.HttpClient.Dispose() } catch { }
    }
    $script:DroverSession.Client = $null
    $script:DroverSession.Target = $null
    $script:DroverSession.AuthMode = 'Disconnected'
}

function New-DroverMockClient {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$SubscriptionId = '00000000-0000-0000-0000-000000000001',
        [Parameter(Position = 1)][string]$ResourceGroupName = 'rg-mock',
        [Parameter(Position = 2)][string]$WorkspaceName = 'ws-mock',
        [string]$Location = 'australiaeast'
    )
    New-DroverInMemoryClient -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -WorkspaceName $WorkspaceName -Location $Location
}

function Set-DroverTestClient {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Client,
        [string]$AuthMode = 'MockClient'
    )
    $script:DroverSession.Target = $Client.Target
    $script:DroverSession.Client = $Client
    $script:DroverSession.AuthMode = $AuthMode
}

function New-DroverAnalyticRule {
    [CmdletBinding()]
    param(
        [string]$Id = '',
        [string]$DisplayName = '',
        [string]$Description = '',
        [string]$Kind = 'Scheduled',
        [string]$Severity = 'Medium',
        [bool]$Enabled = $true,
        [string]$Query = '',
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$TriggerOperator = 'GreaterThan',
        [int]$TriggerThreshold = 0,
        [string[]]$Tactics = @(),
        [string[]]$Techniques = @()
    )
    New-DroverAnalyticRuleObject -Id $Id -DisplayName $DisplayName -Description $Description -Kind $Kind -Severity $Severity `
        -Enabled $Enabled -Query $Query -QueryFrequency $QueryFrequency -QueryPeriod $QueryPeriod `
        -TriggerOperator $TriggerOperator -TriggerThreshold $TriggerThreshold -Tactics $Tactics -Techniques $Techniques
}
