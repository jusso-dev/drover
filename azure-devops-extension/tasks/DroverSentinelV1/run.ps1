#Requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# An error can quote names from content files, and Azure Pipelines runs any logging command it finds in the log
trap {
    $text = $_.Exception.Message.Replace('%', '%AZP25').Replace("`r", '%0D').Replace("`n", '%0A') -replace '##vso\[', '##vso%5B'
    Write-Host "##vso[task.logissue type=error]$text"
    # Without this the pull request goes on showing the plan of an earlier commit. The inputs are read here again, because one of them may be what failed
    $read = { param([string]$Name) ([string][Environment]::GetEnvironmentVariable("INPUT_$Name")).Trim() }
    if ((& $read 'POSTPRCOMMENT') -in 'true', 'yes', 'on', '1' -and (& $read 'COMMAND') -in '', 'plan' -and $env:SYSTEM_PULLREQUEST_PULLREQUESTID -and $env:SYSTEM_ACCESSTOKEN) {
        $reason = ($_.Exception.Message -split "`r?`n" | ForEach-Object { "    $_" }) -join "`n"
        try {
            if (-not (Get-Command Publish-DroverAdoPrComment -ErrorAction SilentlyContinue)) {
                Import-Module (@((Join-Path $PSScriptRoot 'module/Drover/Drover.psd1'), (Join-Path ($env:BUILD_SOURCESDIRECTORY ?? (Get-Location).Path) 'module/Drover/Drover.psd1')) | Where-Object { Test-Path $_ } | Select-Object -First 1)
            }
            [void](Publish-DroverAdoPrComment -Markdown "## Drover could not finish`n`nThere is no plan or result for the latest changes. Anything Drover reported before is out of date.`n`n$reason`n")
        }
        catch { Write-Host '##vso[task.logissue type=warning]The comment on the pull request was not updated, so it may be out of date.' }
    }
    exit 1
}

# Azure Pipelines leaves $(name) as it is when the variable does not exist
foreach ($entry in Get-ChildItem Env: | Where-Object { $_.Name -like 'INPUT_*' -and $_.Value -match '^\s*\$\([^()]+\)\s*$' }) {
    throw "Input '$($entry.Name.Substring(6).ToLowerInvariant())' is '$($entry.Value.Trim())', but that pipeline variable is not defined."
}

function Get-DroverTaskSwitch {
    param([string]$Name, [bool]$Default = $false)
    $raw = [string][Environment]::GetEnvironmentVariable("INPUT_$($Name.ToUpperInvariant())")
    if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }
    if ($raw.Trim() -in 'true', 'yes', 'on', '1') { return $true }
    if ($raw.Trim() -in 'false', 'no', 'off', '0') { return $false }
    # Guessing "false" would turn a dry run into a live deployment
    throw "Invalid value '$raw' for input '$Name'. Expected true or false."
}

$command            = if ([string]::IsNullOrWhiteSpace($env:INPUT_COMMAND)) { 'plan' } else { $env:INPUT_COMMAND.Trim() }
$manifestPath       = if ([string]::IsNullOrWhiteSpace($env:INPUT_MANIFESTPATH)) { 'drover.yaml' } else { $env:INPUT_MANIFESTPATH.Trim() }
$subscriptionId     = $env:INPUT_SUBSCRIPTIONID
$resourceGroupName  = $env:INPUT_RESOURCEGROUPNAME
$workspaceName      = $env:INPUT_WORKSPACENAME
$cloud              = $env:INPUT_CLOUD
$dryRun             = Get-DroverTaskSwitch 'dryRun'
$force              = Get-DroverTaskSwitch 'force'
$prune              = Get-DroverTaskSwitch 'prune'
$confirmDestructive = Get-DroverTaskSwitch 'confirmDestructive'
$statePath          = $env:INPUT_STATEPATH
$planOut            = $env:INPUT_PLANOUT
$planIn             = $env:INPUT_PLANIN
$schemaPath         = $env:INPUT_SCHEMAPATH
$maxChanges         = $env:INPUT_MAXCHANGES
$syncRevocations    = Get-DroverTaskSwitch 'syncRevocations'
$skipExisting       = Get-DroverTaskSwitch 'skipExistingEnabled'
$enabledOnly        = Get-DroverTaskSwitch 'enabledOnly'
$analyticRulesOnly  = Get-DroverTaskSwitch 'analyticRulesOnly'
$redactThreatIntel  = Get-DroverTaskSwitch 'redactThreatIntel' $true
$postPrComment      = Get-DroverTaskSwitch 'postPrComment'
$junitReportPath    = $env:INPUT_JUNITREPORTPATH
$htmlReportPath     = $env:INPUT_HTMLREPORTPATH
$outputDirectory    = $env:INPUT_OUTPUTDIRECTORY

foreach ($unsupported in 'targetsFile', 'canary') {
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable("INPUT_$($unsupported.ToUpperInvariant())"))) {
        throw "Input '$unsupported' needs the Drover CLI: this script deploys to one workspace."
    }
}

# What the cmdlets behind these commands have no parameter for. Leaving it out silently could unblock nothing, or change too much
$cliOnly = switch ($command.ToLowerInvariant()) {
    'import-ti' { 'statePath', 'syncRevocations' }
    'exchange-block-domains' { 'statePath', 'prune', 'maxChanges' }
}
foreach ($name in $cliOnly) {
    $value = [string][Environment]::GetEnvironmentVariable("INPUT_$($name.ToUpperInvariant())")
    if (-not [string]::IsNullOrWhiteSpace($value) -and $value.Trim() -notin 'false', 'no', 'off', '0') { throw "Input '$name' needs the Drover CLI for command '$command'." }
}

function ConvertTo-DroverVsoEscaped {
    param([string]$Value)
    return ([string]$Value) -replace '%', '%AZP25' -replace "`r", '%0D' -replace "`n", '%0A' -replace '\[', '%5B' -replace '\]', '%5D' -replace ';', '%3B'
}

function ConvertTo-DroverSafeInt {
    param([string]$Raw, [string]$Name, [int]$Min, [int]$Max)
    $parsed = 0
    if (-not [int]::TryParse($Raw.Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsed) -or $parsed -lt $Min -or $parsed -gt $Max) {
        throw "Invalid $Name '$Raw'. Expected an integer between $Min and $Max."
    }
    return $parsed
}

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
        $valParams = @{ ManifestPath = $manifestPath }
        if ($schemaPath) { $valParams['SchemaPath'] = $schemaPath }
        $report = Test-DroverContent @valParams
        if ($junitReportPath) {
            Export-DroverJUnitReport -ManifestPath $manifestPath -OutputPath $junitReportPath -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        if ($htmlReportPath) {
            Export-DroverHtmlReport -ManifestPath $manifestPath -ReportType Validation -OutputPath $htmlReportPath -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        $report | Publish-DroverAdoSummary -RedactThreatIntel:$redactThreatIntel
        if (-not $report.IsValid) { exit 2 }
    }
    'plan' {
        $isOffline = -not ($subscriptionId -and $resourceGroupName -and $workspaceName)
        $planParams = @{ ManifestPath = $manifestPath; Offline = $isOffline; Prune = $prune; SkipExistingEnabled = $skipExisting }
        if ($statePath) { $planParams['StatePath'] = $statePath }
        if ($planOut) { $planParams['PlanOut'] = $planOut }
        if ($redactThreatIntel) { $planParams['RedactThreatIntel'] = $true }
        $plan = Get-DroverPlan @planParams
        # Publish-DroverAdoSummary reports the findings
        $plan | Show-DroverPlan -ShowDiff -NoFindings
        if ($junitReportPath) {
            Export-DroverJUnitReport -ManifestPath $manifestPath -OutputPath $junitReportPath -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        if ($htmlReportPath) {
            Export-DroverHtmlReport -ManifestPath $manifestPath -ReportType Plan -Offline:$isOffline -OutputPath $htmlReportPath -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        $plan | Publish-DroverAdoSummary -SummaryMarkdownPath $summaryPath -RedactThreatIntel:$redactThreatIntel
        if ($postPrComment -and $env:SYSTEM_PULLREQUEST_PULLREQUESTID -and $env:SYSTEM_ACCESSTOKEN) {
            $plan | Publish-DroverAdoPrComment -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        if (-not $plan.Validation.IsValid) { exit 2 }
    }
    'apply' {
        if (-not $dryRun -and -not $confirmDestructive -and -not $planIn) {
            $previewParams = @{ ManifestPath = $manifestPath; Prune = $prune; SkipExistingEnabled = $skipExisting }
            if ($statePath) { $previewParams['StatePath'] = $statePath }
            $preview = Get-DroverPlan @previewParams
            if ($preview.HasDestructiveChanges) {
                $preview | Show-DroverPlan -ShowDiff -RedactThreatIntel:$redactThreatIntel
                Write-Host '##vso[task.logissue type=warning]Destructive changes (Delete/Replace) were previewed safely without modifying Azure. Set confirmDestructive: true or supply a reviewed planIn artifact.'
                exit 6
            }
        }
        $applyParams = @{ ManifestPath = $manifestPath; WhatIf = $dryRun; Force = $force; Prune = $prune; SyncRevocations = $syncRevocations; SkipExistingEnabled = $skipExisting; RedactThreatIntel = $redactThreatIntel }
        if ($statePath) { $applyParams['StatePath'] = $statePath }
        if ($planIn) { $applyParams['PlanIn'] = $planIn }
        if ($maxChanges) { $applyParams['MaxChanges'] = ConvertTo-DroverSafeInt -Raw $maxChanges -Name 'maxChanges' -Min 0 -Max 100000 }
        $summary = Import-DroverBundle @applyParams
        if ($htmlReportPath) {
            Export-DroverHtmlReport -Deployment $summary -BundleName ([System.IO.Path]::GetFileNameWithoutExtension($manifestPath)) -OutputPath $htmlReportPath -RedactThreatIntel:$redactThreatIntel | Out-Null
        }
        $summary | Publish-DroverAdoSummary -SummaryMarkdownPath $summaryPath -RedactThreatIntel:$redactThreatIntel
        if (-not $summary.AllSucceeded) { exit 1 }
    }
    'import-rules' {
        $specs = @(($env:INPUT_RULESPATH ? $env:INPUT_RULESPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($specs.Count -eq 0) { throw "Input 'rulesPath' is required when command is 'import-rules'." }
        $importParams = @{ Path = $specs; WhatIf = $dryRun; SkipExistingEnabled = $skipExisting }
        if ($env:INPUT_ENABLERULES -eq 'true') { $importParams['Enable'] = $true }
        elseif ($env:INPUT_ENABLERULES -eq 'false') { $importParams['Disable'] = $true }
        $results = Import-DroverAnalyticRule @importParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'import-ti' {
        $specs = @(($env:INPUT_THREATINTELPATH ? $env:INPUT_THREATINTELPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($specs.Count -eq 0) { throw "Input 'threatIntelPath' is required when command is 'import-ti'." }
        $tiParams = @{ Path = $specs; WhatIf = $dryRun; RedactThreatIntel = $redactThreatIntel }
        if ($env:INPUT_TISOURCE) { $tiParams['Source'] = $env:INPUT_TISOURCE }
        if ($env:INPUT_TITLP) { $tiParams['TlpLevel'] = $env:INPUT_TITLP }
        if ($env:INPUT_TICONFIDENCE) { $tiParams['Confidence'] = ConvertTo-DroverSafeInt -Raw $env:INPUT_TICONFIDENCE -Name 'tiConfidence' -Min 0 -Max 100 }
        if ($env:INPUT_TIVALIDDAYS) { $tiParams['ValidDays'] = ConvertTo-DroverSafeInt -Raw $env:INPUT_TIVALIDDAYS -Name 'tiValidDays' -Min 1 -Max 3650 }
        if ($env:INPUT_TILABELS) { $tiParams['Labels'] = @($env:INPUT_TILABELS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        $results = Import-DroverThreatIntel @tiParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'import-watchlists' {
        $specs = @(($env:INPUT_WATCHLISTSPATH ? $env:INPUT_WATCHLISTSPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($specs.Count -eq 0) { throw "Input 'watchlistsPath' is required when command is 'import-watchlists'." }
        $wlParams = @{ Path = $specs; WhatIf = $dryRun }
        if ($env:INPUT_WATCHLISTALIAS) { $wlParams['Alias'] = $env:INPUT_WATCHLISTALIAS }
        if ($env:INPUT_WATCHLISTSEARCHKEY) { $wlParams['ItemsSearchKey'] = $env:INPUT_WATCHLISTSEARCHKEY }
        $results = Import-DroverWatchlist @wlParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'exchange-block-domains' {
        $specs = @(($env:INPUT_EXCHANGEDOMAINSPATH ? $env:INPUT_EXCHANGEDOMAINSPATH : $manifestPath) -split '[\r\n,]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($specs.Count -eq 0) { throw "Input 'exchangeDomainsPath' is required when command is 'exchange-block-domains'." }
        if ($env:INPUT_EXCHANGETENANTID) {
            $exConn = @{ TenantId = $env:INPUT_EXCHANGETENANTID }
            if ($env:INPUT_EXCHANGEORGANIZATION) { $exConn['Organization'] = $env:INPUT_EXCHANGEORGANIZATION }
            if ($cloud) { $exConn['Cloud'] = if ($cloud -match 'usgov|gov') { 'USGov' } else { 'Commercial' } }
            if ($env:EXCHANGE_ACCESS_TOKEN) { $exConn['AccessToken'] = $env:EXCHANGE_ACCESS_TOKEN }
            Connect-DroverExchange @exConn | Out-Null
        }
        $exParams = @{ Path = $specs; WhatIf = $dryRun }
        if ($env:INPUT_EXCHANGENOTES) { $exParams['Notes'] = $env:INPUT_EXCHANGENOTES }
        if ($env:INPUT_EXCHANGEEXPIRESDAYS) {
            $expDays = ConvertTo-DroverSafeInt -Raw $env:INPUT_EXCHANGEEXPIRESDAYS -Name 'exchangeExpiresDays' -Min 0 -Max 3650
            if ($expDays -gt 0) { $exParams['ExpiresDays'] = $expDays }
        }
        if ($env:INPUT_EXCHANGEPROTECTEDDOMAINS) {
            $exParams['ProtectedDomains'] = @($env:INPUT_EXCHANGEPROTECTEDDOMAINS -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        $results = Import-DroverExchangeBlockedDomain @exParams
        $failed = @($results | Where-Object { -not $_.Succeeded })
        if ($failed.Count -gt 0) { exit 1 }
    }
    'export' {
        $exported = Export-DroverBundle -OutputDirectory $outputDirectory -EnabledOnly:$enabledOnly -AnalyticRulesOnly:$analyticRulesOnly
        $safeExported = ConvertTo-DroverVsoEscaped $exported
        Write-Host "##vso[task.setvariable variable=DROVER_EXPORTED_MANIFEST;isOutput=true]$safeExported"
    }
    'schema-export' {
        $outSchema = if ([string]::IsNullOrWhiteSpace($outputDirectory)) { Join-Path ($env:AGENT_TEMPDIRECTORY ?? [System.IO.Path]::GetTempPath()) 'workspace-schema.json' } else { $outputDirectory }
        $written = Export-DroverSchema -OutputPath $outSchema
        $safeSchema = ConvertTo-DroverVsoEscaped $written
        Write-Host "##vso[task.setvariable variable=DROVER_EXPORTED_SCHEMA;isOutput=true]$safeSchema"
    }
    default {
        throw "Unsupported Drover command '$command'."
    }
}
