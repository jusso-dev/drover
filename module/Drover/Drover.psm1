#Requires -Version 7.6
Set-StrictMode -Version Latest

function Connect-DroverFromAzContext {
    <#
    .SYNOPSIS
        Connects Drover to a Microsoft Sentinel workspace using the active Az.Accounts PowerShell session token.
    .DESCRIPTION
        Extracts an ARM bearer token from Get-AzAccessToken (Az.Accounts) so you do not need to re-authenticate.
    .EXAMPLE
        Connect-AzAccount
        Connect-DroverFromAzContext -ResourceGroupName rg-secops -WorkspaceName law-sentinel-prod
    #>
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

    $subId = if ($SubscriptionId) { $SubscriptionId } else { $azCtx.Subscription.Id }
    $tokenResponse = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/'

    # Handle Az.Accounts v5+ SecureString token as well as older string tokens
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
    }
    if ($Location) {
        $params['Location'] = $Location
    }

    Connect-DroverSentinel @params
}

function New-DroverBundleScaffold {
    <#
    .SYNOPSIS
        Creates a clean GitOps-ready Drover content bundle folder structure with a starter drover.yaml manifest.
    .EXAMPLE
        New-DroverBundleScaffold -Path ./my-sentinel-content -Name contoso-soc
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$Path,

        [Parameter()]
        [string]$Name = 'sentinel-content-bundle'
    )

    $root = [System.IO.Path]::GetFullPath($Path)
    $dirs = @(
        'analytic-rules'
        'sigma'
        'yara'
        'hunting-queries'
        'threat-intel'
        'watchlists'
        'automation-rules'
        'workbooks'
        'parsers'
    )

    foreach ($d in $dirs) {
        New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null
    }

    $manifestPath = Join-Path $root 'drover.yaml'
    if (-not (Test-Path $manifestPath)) {
        $manifest = @"
apiVersion: drover/v1
name: $Name
description: Managed Microsoft Sentinel content bundle powered by Drover.

defaults:
  sigmaProfile: SentinelNative   # SentinelNative | DefenderXDR | ASIM
  yaraTargetMode: DefenderXDR    # DefenderXDR | SentinelNative
  enableImportedRules: true
  queryFrequency: PT1H
  queryPeriod: PT1H
  threatIntelSource: Drover
  threatIntelTlp: TLP:AMBER
  threatIntelConfidence: 75
  threatIntelValidDays: 90
  maxConcurrency: 4

contentHub: []
analyticRules:
  - ./analytic-rules
sigma:
  - path: ./sigma
    profile: DefenderXDR
yara:
  - path: ./yara
    targetMode: DefenderXDR
    outputKind: AnalyticRule
    extractThreatIntel: true
huntingQueries:
  - ./hunting-queries
threatIntel:
  - path: ./threat-intel
    format: Auto
watchlists: []
automationRules:
  - ./automation-rules
workbooks:
  - ./workbooks
parsers:
  - ./parsers
"@
        Set-Content -Path $manifestPath -Value $manifest -Encoding utf8NoBOM
    }

    [PSCustomObject]@{
        RootPath     = $root
        ManifestPath = $manifestPath
        Directories  = $dirs
    }
}

function Show-DroverPlan {
    <#
    .SYNOPSIS
        Renders a Terraform-style colorized summary of a Drover DeploymentPlan.
    .EXAMPLE
        Get-DroverPlan -ManifestPath ./examples/drover.yaml -Offline | Show-DroverPlan
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [Drover.Core.Models.DeploymentPlan]$Plan
    )

    process {
        $mode = if ($Plan.OfflineMode) { 'OFFLINE' } else { "WORKSPACE: $($Plan.WorkspaceName)" }
        Write-Host ""
        Write-Host "Drover Deployment Plan ($mode)" -ForegroundColor Cyan
        Write-Host ("=" * 60) -ForegroundColor DarkGray

        foreach ($item in $Plan.Items) {
            $symbol, $color = switch ($item.Operation.ToString()) {
                'Create'    { '+', 'Green' }
                'Update'    { '~', 'Yellow' }
                'Replace'   { '!', 'DarkYellow' }
                'Delete'    { '-', 'Red' }
                'Upload'    { '^', 'Magenta' }
                'Unchanged' { '=', 'DarkGray' }
                default     { '.', 'Gray' }
            }
            Write-Host ("  {0} [{1,-18}] {2} -- {3}" -f $symbol, $item.ResourceType, $item.DisplayName, $item.Reason) -ForegroundColor $color
        }

        Write-Host ("-" * 60) -ForegroundColor DarkGray
        Write-Host ("Summary: +{0} create, ~{1} update, !{2} replace, -{3} delete, ^{4} upload, ={5} unchanged | Validation: {6} error(s), {7} warning(s)" -f `
            $Plan.CreateCount, $Plan.UpdateCount, $Plan.ReplaceCount, $Plan.DeleteCount, $Plan.UploadCount, $Plan.UnchangedCount, `
            $Plan.Validation.ErrorCount, $Plan.Validation.WarningCount) -ForegroundColor Cyan

        if ($Plan.Validation.Issues.Count -gt 0) {
            Write-Host ""
            foreach ($issue in $Plan.Validation.Issues) {
                $ic = switch ($issue.Severity.ToString()) {
                    'Error'   { 'Red' }
                    'Warning' { 'Yellow' }
                    default   { 'Gray' }
                }
                Write-Host ("  [{0}] {1} ({2}/{3}): {4}" -f $issue.Severity, $issue.Code, $issue.ResourceType, $issue.ResourceName, $issue.Message) -ForegroundColor $ic
            }
        }
        Write-Host ""
    }
}
