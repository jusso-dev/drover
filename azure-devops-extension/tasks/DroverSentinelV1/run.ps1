#Requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$command            = if ([string]::IsNullOrWhiteSpace($env:INPUT_COMMAND)) { 'plan' } else { $env:INPUT_COMMAND }
$manifestPath       = if ([string]::IsNullOrWhiteSpace($env:INPUT_MANIFESTPATH)) { 'drover.yaml' } else { $env:INPUT_MANIFESTPATH }
$subscriptionId     = $env:INPUT_SUBSCRIPTIONID
$resourceGroupName  = $env:INPUT_RESOURCEGROUPNAME
$workspaceName      = $env:INPUT_WORKSPACENAME
$cloud              = $env:INPUT_CLOUD
$dryRun             = ($env:INPUT_DRYRUN -eq 'true')
$force              = ($env:INPUT_FORCE -eq 'true')
$prune              = ($env:INPUT_PRUNE -eq 'true')
$confirmDestructive = ($env:INPUT_CONFIRMDESTRUCTIVE -eq 'true')
$statePath          = $env:INPUT_STATEPATH
$planOut            = $env:INPUT_PLANOUT
$planIn             = $env:INPUT_PLANIN
$maxChanges         = $env:INPUT_MAXCHANGES
$skipExisting       = ($env:INPUT_SKIPEXISTINGENABLED -eq 'true')
$enabledOnly        = ($env:INPUT_ENABLEDONLY -eq 'true')
$analyticRulesOnly  = ($env:INPUT_ANALYTICRULESONLY -eq 'true')
$postPrComment      = ($env:INPUT_POSTPRCOMMENT -eq 'true')
$junitReportPath    = $env:INPUT_JUNITREPORTPATH
$outputDirectory    = $env:INPUT_OUTPUTDIRECTORY

$summaryPath = Join-Path ($env:AGENT_TEMPDIRECTORY ?? [System.IO.Path]::GetTempPath()) "drover-$command-summary.md"

# Locate staged Drover module (either bundled with task or in repo root)
$candidateManifests = @(
    (Join-Path $PSScriptRoot 'module/Drover/Drover.psd1')
    (Join-Path ($env:BUILD_SOURCESDIRECTORY ?? (Get-Location).Path) 'module/Drover/Drover.psd1')
)

$modulePath = $candidateManifests | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $modulePath) {
    throw "Could not locate Drover.psd1. Run ./build.ps1 first or bundle module/Drover with the Azure DevOps task."
}

Import-Module $modulePath -Force

if ($subscriptionId -and $resourceGroupName -and $workspaceName) {
    $connectParams = @{
        SubscriptionId    = $subscriptionId
        ResourceGroupName = $resourceGroupName
        WorkspaceName     = $workspaceName
    }
    if ($cloud) {
        $connectParams['Cloud'] = $cloud
    }
    if ($env:AZURE_ACCESS_TOKEN) {
        $connectParams['AccessToken'] = $env:AZURE_ACCESS_TOKEN
    }
    Connect-DroverSentinel @connectParams | Out-Null
}

switch ($command.ToLowerInvariant()) {
    'validate' {
        $report = Test-DroverContent -ManifestPath $manifestPath
        if ($junitReportPath) {
            Export-DroverJUnitReport -ManifestPath $manifestPath -OutputPath $junitReportPath | Out-Null
        }
        $report | Publish-DroverAdoSummary
        if (-not $report.IsValid) { exit 2 }
    }
    'plan' {
        $isOffline = -not ($subscriptionId -and $resourceGroupName -and $workspaceName)
        $planParams = @{ ManifestPath = $manifestPath; Offline = $isOffline; Prune = $prune; SkipExistingEnabled = $skipExisting }
        if ($statePath) { $planParams['StatePath'] = $statePath }
        if ($planOut) { $planParams['PlanOut'] = $planOut }
        $plan = Get-DroverPlan @planParams
        $plan | Show-DroverPlan -ShowDiff
        if ($junitReportPath) {
            Export-DroverJUnitReport -ManifestPath $manifestPath -OutputPath $junitReportPath | Out-Null
        }
        $plan | Publish-DroverAdoSummary -SummaryMarkdownPath $summaryPath
        if ($postPrComment -and $env:SYSTEM_PULLREQUEST_PULLREQUESTID -and $env:SYSTEM_ACCESSTOKEN) {
            $plan | Publish-DroverAdoPrComment | Out-Null
        }
        if (-not $plan.Validation.IsValid) { exit 2 }
    }
    'apply' {
        if (-not $dryRun -and -not $confirmDestructive -and -not $planIn) {
            $previewParams = @{ ManifestPath = $manifestPath; Prune = $prune; SkipExistingEnabled = $skipExisting }
            if ($statePath) { $previewParams['StatePath'] = $statePath }
            $preview = Get-DroverPlan @previewParams
            if ($preview.HasDestructiveChanges) {
                $preview | Show-DroverPlan -ShowDiff
                Write-Host '##vso[task.logissue type=warning]Destructive changes (Delete/Replace) were previewed safely without modifying Azure. Set confirmDestructive: true or supply a reviewed planIn artifact.'
                exit 6
            }
        }
        $applyParams = @{ ManifestPath = $manifestPath; WhatIf = $dryRun; Force = $force; Prune = $prune; SkipExistingEnabled = $skipExisting }
        if ($statePath) { $applyParams['StatePath'] = $statePath }
        if ($planIn) { $applyParams['PlanIn'] = $planIn }
        if ($maxChanges) { $applyParams['MaxChanges'] = [int]$maxChanges }
        $summary = Import-DroverBundle @applyParams
        $summary | Publish-DroverAdoSummary -SummaryMarkdownPath $summaryPath
        if (-not $summary.AllSucceeded) { exit 1 }
    }
    'import-rules' {
        $specs = ($env:INPUT_RULESPATH ? $env:INPUT_RULESPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $importParams = @{ Path = $specs; WhatIf = $dryRun; SkipExistingEnabled = $skipExisting }
        if ($env:INPUT_ENABLERULES -eq 'true') { $importParams['Enable'] = $true }
        elseif ($env:INPUT_ENABLERULES -eq 'false') { $importParams['Disable'] = $true }
        $results = Import-DroverAnalyticRule @importParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'import-ti' {
        $specs = ($env:INPUT_THREATINTELPATH ? $env:INPUT_THREATINTELPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $tiParams = @{ Path = $specs; WhatIf = $dryRun }
        if ($env:INPUT_TISOURCE) { $tiParams['Source'] = $env:INPUT_TISOURCE }
        if ($env:INPUT_TITLP) { $tiParams['TlpLevel'] = $env:INPUT_TITLP }
        if ($env:INPUT_TICONFIDENCE) { $tiParams['Confidence'] = [int]$env:INPUT_TICONFIDENCE }
        if ($env:INPUT_TIVALIDDAYS) { $tiParams['ValidDays'] = [int]$env:INPUT_TIVALIDDAYS }
        if ($env:INPUT_TILABELS) { $tiParams['Labels'] = ($env:INPUT_TILABELS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        $results = Import-DroverThreatIntel @tiParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'import-watchlists' {
        $specs = ($env:INPUT_WATCHLISTSPATH ? $env:INPUT_WATCHLISTSPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $wlParams = @{ Path = $specs; WhatIf = $dryRun }
        if ($env:INPUT_WATCHLISTALIAS) { $wlParams['Alias'] = $env:INPUT_WATCHLISTALIAS }
        if ($env:INPUT_WATCHLISTSEARCHKEY) { $wlParams['ItemsSearchKey'] = $env:INPUT_WATCHLISTSEARCHKEY }
        $results = Import-DroverWatchlist @wlParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'exchange-block-domains' {
        $specs = ($env:INPUT_EXCHANGEDOMAINSPATH ? $env:INPUT_EXCHANGEDOMAINSPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        if ($env:INPUT_EXCHANGETENANTID) {
            $exConn = @{ TenantId = $env:INPUT_EXCHANGETENANTID }
            if ($env:INPUT_EXCHANGEORGANIZATION) { $exConn['Organization'] = $env:INPUT_EXCHANGEORGANIZATION }
            if ($cloud) { $exConn['Cloud'] = if ($cloud -match 'usgov|gov') { 'USGov' } else { 'Commercial' } }
            Connect-DroverExchange @exConn | Out-Null
        }
        $exParams = @{ Path = $specs; WhatIf = $dryRun }
        if ($env:INPUT_EXCHANGENOTES) { $exParams['Notes'] = $env:INPUT_EXCHANGENOTES }
        if ($env:INPUT_EXCHANGEEXPIRESDAYS -and [int]$env:INPUT_EXCHANGEEXPIRESDAYS -gt 0) { $exParams['ExpiresDays'] = [int]$env:INPUT_EXCHANGEEXPIRESDAYS }
        if ($env:INPUT_EXCHANGEPROTECTEDDOMAINS) {
            $exParams['ProtectedDomains'] = @($env:INPUT_EXCHANGEPROTECTEDDOMAINS -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $results = Import-DroverExchangeBlockedDomain @exParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'export' {
        $exported = Export-DroverBundle -OutputDirectory $outputDirectory -EnabledOnly:$enabledOnly -AnalyticRulesOnly:$analyticRulesOnly
        $safeExported = ([string]$exported) -replace '%', '%AZP25' -replace "`r", '%0D' -replace "`n", '%0A' -replace '\]', '%5D' -replace ';', '%3B'
        Write-Host "##vso[task.setvariable variable=DROVER_EXPORTED_MANIFEST;isOutput=true]$safeExported"
    }
    default {
        throw "Unsupported Drover command '$command'."
    }
}
