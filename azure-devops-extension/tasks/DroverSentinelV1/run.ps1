#Requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$command           = $env:INPUT_COMMAND
$manifestPath      = $env:INPUT_MANIFESTPATH
$subscriptionId    = $env:INPUT_SUBSCRIPTIONID
$resourceGroupName = $env:INPUT_RESOURCEGROUPNAME
$workspaceName     = $env:INPUT_WORKSPACENAME
$dryRun            = ($env:INPUT_DRYRUN -eq 'true')
$skipExisting      = ($env:INPUT_SKIPEXISTINGENABLED -eq 'true')
$enabledOnly       = ($env:INPUT_ENABLEDONLY -eq 'true')
$analyticRulesOnly = ($env:INPUT_ANALYTICRULESONLY -eq 'true')
$postPrComment     = ($env:INPUT_POSTPRCOMMENT -eq 'true')
$junitReportPath   = $env:INPUT_JUNITREPORTPATH
$outputDirectory   = $env:INPUT_OUTPUTDIRECTORY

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
        $plan = Get-DroverPlan -ManifestPath $manifestPath -Offline:$isOffline -SkipExistingEnabled:$skipExisting
        $plan | Show-DroverPlan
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
        $summary = Import-DroverBundle -ManifestPath $manifestPath -WhatIf:$dryRun -SkipExistingEnabled:$skipExisting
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
    'export' {
        $exported = Export-DroverBundle -OutputDirectory $outputDirectory -EnabledOnly:$enabledOnly -AnalyticRulesOnly:$analyticRulesOnly
        Write-Host "##vso[task.setvariable variable=DROVER_EXPORTED_MANIFEST;isOutput=true]$exported"
    }
    default {
        throw "Unsupported Drover command '$command'."
    }
}
