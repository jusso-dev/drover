#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Pure native PowerShell CLI entrypoint for Drover (zero .NET build required).
.EXAMPLE
    ./drover.ps1 validate examples/drover.yaml
    ./drover.ps1 plan examples/drover.yaml --offline
    ./drover.ps1 discover ./detections --add
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = 'help',

    [Parameter(ValueFromRemainingArguments)]
    [string[]]$Rest = @()
)

$ErrorActionPreference = 'Stop'
# Another copy, such as an installed one, may be loaded as well, so keep hold of this one
$droverModule = Import-Module (Join-Path $PSScriptRoot 'module/Drover/Drover.psd1') -Force -PassThru

$script:DroverBoolFlags = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'help', 'json', 'dry-run', 'offline', 'prune', 'yes', 'auto-approve', 'diff', 'add', 'discover',
    'skip-existing-enabled', 'force-target', 'force', 'sync-revocations', 'skip-validation',
    'redact-ti', 'redact-kql', 'unmanaged', 'absorb',
    'attribute', 'enabled-only', 'analytic-rules-only', 'overwrite', 'disable-rules', 'defender-portal',
    'sample', 'fetch-prices', 'no-workbooks'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverValueFlags = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'subscription', 'rg', 'workspace', 'location', 'token', 'cloud',
    'junit', 'html', 'schema', 'state', 'plan-out', 'plan-in', 'max-changes',
    'out', 'storage-account', 'container', 'prefix', 'keep', 'kinds', 'navigator',
    'tenant', 'graph-token', 'summary', 'days', 'region', 'currency', 'e5-users',
    'commitment-gb', 'analytics-price', 'datalake-price', 'dcr', 'kql', 'table',
    'manifest', 'gb-per-day', 'price-per-gb', 'snapshot', 'role', 'input', 'export', 'vip-file'
), [StringComparer]::OrdinalIgnoreCase)

# Private to the module: see Protect-DroverLogText
$script:ProtectText, $script:InPipeline = & $droverModule { ${function:Protect-DroverLogText}, (Test-DroverInPipeline) }
function Write-DroverJson { process { & $script:ProtectText ([string]$_) -Json } }
function Write-DroverText { end { if ($script:InPipeline) { $input | Out-String -Stream | ForEach-Object { & $script:ProtectText $_ } } else { $input } } }
function Write-DroverStdErr { param([string]$Text) [Console]::Error.WriteLine((& $script:ProtectText $Text)) }

function Parse-CliFlags {
    param([string[]]$ArgsList)
    $pos = [System.Collections.Generic.List[string]]::new()
    $flags = @{}
    for ($i = 0; $i -lt $ArgsList.Count; $i++) {
        $a = $ArgsList[$i]
        if ($a -eq '-h' -or $a -eq '--help') {
            $flags['help'] = $true
            continue
        }
        if ($a.StartsWith('--')) {
            $eq = $a.IndexOf('=')
            if ($eq -gt 2) {
                $name = $a.Substring(2, $eq - 2).ToLowerInvariant()
                $rawVal = $a.Substring($eq + 1)
                if ($script:DroverBoolFlags.Contains($name)) {
                    $flags[$name] = ($rawVal -ine 'false' -and $rawVal -ne '0')
                } else {
                    $flags[$name] = $rawVal
                }
            }
            else {
                $name = $a.Substring(2).ToLowerInvariant()
                if ($script:DroverBoolFlags.Contains($name)) {
                    # --sample and --diff can take an optional path value (dcr simulate --sample <file>, defender exclusions audit --diff <dir>)
                    if ($name -in 'sample', 'diff' -and ($i + 1) -lt $ArgsList.Count -and -not $ArgsList[$i + 1].StartsWith('-')) {
                        $flags[$name] = $ArgsList[$i + 1]
                        $i++
                    } else {
                        $flags[$name] = $true
                    }
                }
                elseif ($script:DroverValueFlags.Contains($name)) {
                    if ($i + 1 -ge $ArgsList.Count -or ($ArgsList[$i + 1].StartsWith('--') -and $ArgsList[$i + 1].Length -gt 2)) {
                        throw "Option '--$name' requires a value."
                    }
                    $flags[$name] = $ArgsList[$i + 1]
                    $i++
                }
                elseif ($i + 1 -lt $ArgsList.Count -and -not $ArgsList[$i + 1].StartsWith('-')) {
                    $flags[$name] = $ArgsList[$i + 1]
                    $i++
                }
                else { $flags[$name] = $true }
            }
        }
        else { $pos.Add($a) }
    }
    return @{ Positional = $pos.ToArray(); Flags = $flags }
}

# Options each command takes, beyond the ones every command takes. Anything else stops the command before it does any work:
# a mistyped --dry-run must never turn into a live deployment.
$script:DroverCommonFlags = 'help', 'json', 'subscription', 'rg', 'workspace', 'location', 'token', 'cloud'
$script:DroverCommandFlags = @{
    version  = @()
    init     = 'discover', 'dry-run'
    discover = 'add', 'dry-run'
    validate = 'schema', 'junit', 'html', 'redact-ti', 'redact-kql'
    plan     = 'offline', 'diff', 'redact-ti', 'redact-kql', 'prune', 'state', 'skip-existing-enabled', 'plan-out', 'html'
    apply    = 'dry-run', 'yes', 'auto-approve', 'force', 'prune', 'state', 'plan-in', 'max-changes', 'skip-existing-enabled', 'skip-validation', 'sync-revocations', 'force-target', 'redact-ti'
    export   = 'enabled-only', 'analytic-rules-only', 'force'
    backup   = 'out', 'storage-account', 'container', 'prefix', 'keep', 'dry-run'
    restore  = 'kinds', 'overwrite', 'disable-rules', 'dry-run'
    drift    = 'unmanaged', 'absorb', 'attribute'
    coverage = 'navigator', 'enabled-only'
    lint     = @('defender-portal')
    tuning   = 'out', 'dry-run', 'force'
    cutover  = 'tenant', 'graph-token', 'summary', 'out', 'dry-run'
    finops   = 'sample', 'days', 'region', 'currency', 'e5-users', 'commitment-gb', 'analytics-price', 'datalake-price', 'fetch-prices', 'no-workbooks', 'summary'
    dcr      = 'dcr', 'kql', 'table', 'sample', 'manifest', 'gb-per-day', 'price-per-gb'
    rbac     = 'snapshot', 'role', 'tenant', 'graph-token'
    defender = 'input', 'export', 'diff', 'vip-file', 'dry-run', 'tenant', 'graph-token'
}

function Assert-CliArguments {
    param([string]$CommandName, [hashtable]$Flags, [string[]]$Positional)
    if (-not $script:DroverCommandFlags.ContainsKey($CommandName)) { return }
    $allowed = @($script:DroverCommandFlags[$CommandName]) + $script:DroverCommonFlags
    foreach ($name in $Flags.Keys) {
        if ($allowed -contains $name) { continue }
        $plain = $name -replace '[^a-z0-9]', ''
        $near = @($allowed | Where-Object { $c = $_ -replace '-', ''; $c -eq $plain -or ($plain.Length -ge 4 -and ($c.StartsWith($plain) -or $plain.StartsWith($c))) }) | Select-Object -First 1
        throw "Unknown option '--$name' for '$CommandName'.$(if ($near) { " Did you mean '--$near'?" }) Nothing was done. Run './drover.ps1 $CommandName --help' for its options."
    }
    foreach ($p in $Positional) {
        if ($p.StartsWith('-')) { throw "Unknown argument '$p' for '$CommandName': options start with two dashes. Nothing was done." }
    }
    $most = switch ($CommandName) { 'version' { 0 } 'tuning' { 0 } 'cutover' { 2 } 'rbac' { 2 } 'defender' { 2 } default { 1 } }
    if ($Positional.Count -gt $most) { throw "Unexpected argument '$($Positional[$most])' for '$CommandName'. Nothing was done." }
}

function Show-DroverPsHelp {
    param([string]$Topic = '')
    switch ($Topic.ToLowerInvariant()) {
        'init'     { Write-Output 'Usage: ./drover.ps1 init [dir] [--discover] [--dry-run] [--json]' }
        'discover' { Write-Output 'Usage: ./drover.ps1 discover [dir] [--add] [--dry-run] [--json]' }
        'validate' { Write-Output 'Usage: ./drover.ps1 validate [drover.yaml] [--schema <file.json>] [--junit <file>] [--html <file>] [--redact-ti] [--redact-kql] [--json]' }
        'plan'     { Write-Output 'Usage: ./drover.ps1 plan [drover.yaml] [--offline] [--diff] [--redact-kql] [--prune] [--state <file>] [--skip-existing-enabled] [--plan-out <file>] [--html <file>] [--redact-ti] [--cloud <cloud>] [--json]' }
        'apply'    { Write-Output 'Usage: ./drover.ps1 apply [drover.yaml] [--dry-run] [--yes] [--force] [--prune] [--state <file>] [--plan-in <file>] [--max-changes <n>] [--redact-ti] [--skip-existing-enabled] [--skip-validation] [--force-target] [--cloud <cloud>] [--json]' }
        'export'   { Write-Output 'Usage: ./drover.ps1 export <out-dir> [--enabled-only] [--analytic-rules-only] [--force] --subscription <id> --rg <rg> --workspace <ws> [--json]' }
        'drift'    { Write-Output 'Usage: ./drover.ps1 drift [drover.yaml] [--unmanaged] [--absorb] [--attribute] [--json]' }
        'backup'   { Write-Output 'Usage: ./drover.ps1 backup create --out <file.zip> [--storage-account <acct> --container <name> --prefix <path> --keep <n>] [--dry-run] --subscription <id> --rg <rg> --workspace <ws> [--json]' }
        'restore'  { Write-Output 'Usage: ./drover.ps1 restore <backup.zip> [--kinds alertRules,...] [--overwrite] [--disable-rules] [--dry-run] --subscription <id> --rg <rg> --workspace <ws> [--json]' }
        'coverage' { Write-Output 'Usage: ./drover.ps1 coverage [drover.yaml] [--navigator <layer.json>] [--enabled-only] [--json]' }
        'lint'     { Write-Output 'Usage: ./drover.ps1 lint [drover.yaml] [--json]' }
        'tuning'   { Write-Output 'Usage: ./drover.ps1 tuning [--out <overlays.yaml>] [--force] [--dry-run] [--json]' }
        'cutover'  { Write-Output 'Usage: ./drover.ps1 cutover <preflight|refactor> [drover.yaml] [--out <dir>] [--dry-run] [--summary <file.md>] [--json]' }
        'finops'   { Write-Output 'Usage: ./drover.ps1 finops analyze [--sample] [--days 30] [--region australiaeast] [--e5-users <n>] [--commitment-gb <n>] [--fetch-prices] [--json]' }
        'dcr'      { Write-Output 'Usage: ./drover.ps1 dcr simulate --dcr <dcr.json> --sample <events.jsonl> [--manifest <drover.yaml>] [--gb-per-day <n>] [--json]' }
        'rbac'     { Write-Output 'Usage: ./drover.ps1 rbac <explain <principal>|urbac-check|personas> [--snapshot <rbac.json>] [--role <name>] [--json]' }
        'defender' { Write-Output 'Usage: ./drover.ps1 defender <exclusions audit|disruption-check> [--input <file>] [--export <dir>] [--diff <dir>] [--vip-file <file>] [--dry-run] [--json]' }
        default {
            Write-Output 'Drover (Pure Native PowerShell CLI - zero .NET build required)'
            Write-Output 'Commands: init, discover, validate, plan, apply, export, drift, backup, restore, coverage, lint, tuning, cutover, finops, dcr, rbac, defender, version'
            Write-Output 'Run "./drover.ps1 <command> --help" for command options.'
            Write-Output 'Exit codes: 0 ok, 1 failure, 2 validation/lint failed, 5 drift found, 6 destructive-change confirmation required.'
        }
    }
}

function Connect-FromCliFlags {
    param([hashtable]$Flags)
    $sub = if ($Flags['subscription']) { $Flags['subscription'] } else { $env:SENTINEL_SUBSCRIPTION_ID }
    $rg  = if ($Flags['rg']) { $Flags['rg'] } else { $env:SENTINEL_RESOURCE_GROUP }
    $ws  = if ($Flags['workspace']) { $Flags['workspace'] } else { $env:SENTINEL_WORKSPACE_NAME }
    $cloudRaw = if ($Flags['cloud']) { [string]$Flags['cloud'] } else { [string]$env:SENTINEL_CLOUD }
    if ($sub -and $rg -and $ws) {
        $p = @{ SubscriptionId = $sub; ResourceGroupName = $rg; WorkspaceName = $ws }
        if ($Flags['token']) { $p['AccessToken'] = $Flags['token'] }
        if ($Flags['location']) { $p['Location'] = $Flags['location'] }
        if (-not [string]::IsNullOrWhiteSpace($cloudRaw)) {
            $p['Cloud'] = switch ($cloudRaw.Trim().ToLowerInvariant()) {
                'azurepublic'       { 'AzurePublic' }
                'public'            { 'AzurePublic' }
                'commercial'        { 'AzurePublic' }
                'azurecloud'        { 'AzurePublic' }
                'azureusgovernment' { 'AzureUSGovernment' }
                'usgov'             { 'AzureUSGovernment' }
                'gcc'               { 'AzureUSGovernment' }
                'gcchigh'           { 'AzureUSGovernment' }
                'dod'               { 'AzureUSGovernment' }
                'azurechina'        { 'AzureChina' }
                'azurechinacloud'   { 'AzureChina' }
                'china'             { 'AzureChina' }
                default             { throw "Unknown cloud '$cloudRaw'. Expected: AzurePublic, AzureUSGovernment, or AzureChina." }
            }
        }
        Connect-DroverSentinel @p | Out-Null
    }
}

$f = @{}
try {
    $parsed = Parse-CliFlags $Rest
    $pos = $parsed.Positional
    $f = $parsed.Flags
    $cmdLower = $Command.ToLowerInvariant()

    if ($cmdLower -in 'help', '-h', '--help') {
        Show-DroverPsHelp $(if ($pos.Count -gt 0) { $pos[0] } else { '' })
        exit 0
    }
    if ($f['help']) {
        Show-DroverPsHelp $cmdLower
        exit 0
    }
    Assert-CliArguments -CommandName $(if ($cmdLower -in '-v', '--version') { 'version' } else { $cmdLower }) -Flags $f -Positional $pos

    switch ($cmdLower) {
        { $_ -in 'version', '-v', '--version' } {
            if ($f['json']) {
                [PSCustomObject]@{ version = [string]$droverModule.Version; runtime = "PowerShell $($PSVersionTable.PSVersion)" } | ConvertTo-Json -Compress | Write-DroverJson
            } else {
                Write-Output "drover $($droverModule.Version) (native PowerShell $($PSVersionTable.PSVersion))"
            }
            exit 0
        }
        'init' {
            $dir = if ($pos.Count -gt 0) { $pos[0] } else { '.' }
            $res = if ($f['discover']) { Find-DroverAnalyticRule -Path $dir -Add -WhatIf:([bool]$f['dry-run']) } else { New-DroverBundleScaffold -Path $dir -WhatIf:([bool]$f['dry-run']) }
            if ($f['json']) { $res | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $res | Format-List | Write-DroverText }
            exit 0
        }
        'discover' {
            $dir = if ($pos.Count -gt 0) { $pos[0] } else { '.' }
            $res = Find-DroverAnalyticRule -Path $dir -Add:([bool]$f['add']) -WhatIf:([bool]$f['dry-run'])
            if ($f['json']) { $res | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $res | Format-List | Write-DroverText }
            exit 0
        }
        'validate' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            $valParams = @{ ManifestPath = $mp; RedactThreatIntel = [bool]$f['redact-ti'] }
            if ($f['schema']) { $valParams['SchemaPath'] = [string]$f['schema'] }
            $rep = Test-DroverContent @valParams
            if ($f['junit']) { Export-DroverJUnitReport -ManifestPath $mp -OutputPath $f['junit'] -RedactThreatIntel:([bool]$f['redact-ti']) | Out-Null }
            if ($f['html'])  { Export-DroverHtmlReport -ManifestPath $mp -ReportType Validation -OutputPath $f['html'] -RedactThreatIntel:([bool]$f['redact-ti']) -RedactKql:([bool]$f['redact-kql']) | Out-Null }
            if ($f['json'])  { $rep | ConvertTo-Json -Depth 10 | Write-DroverJson } else { Write-Host "Validation: $($rep.ErrorCount) error(s), $($rep.WarningCount) warning(s)" }
            exit $(if ($rep.IsValid) { 0 } else { 2 })
        }
        'plan' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            if (-not $f['offline']) { Connect-FromCliFlags $f }
            $planParams = @{
                ManifestPath        = $mp
                Offline             = [bool]$f['offline']
                Prune               = [bool]$f['prune']
                SkipExistingEnabled = [bool]$f['skip-existing-enabled']
            }
            if ($f['state'])    { $planParams['StatePath'] = [string]$f['state'] }
            if ($f['plan-out']) { $planParams['PlanOut'] = [string]$f['plan-out'] }
            if ($f['redact-ti']) { $planParams['RedactThreatIntel'] = $true }
            $plan = Get-DroverPlan @planParams
            if ($f['html']) { Export-DroverHtmlReport -ManifestPath $mp -OutputPath $f['html'] -Offline:([bool]$f['offline']) -RedactThreatIntel:([bool]$f['redact-ti']) -RedactKql:([bool]$f['redact-kql']) | Out-Null }
            if ($f['json']) { $plan | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $plan | Show-DroverPlan -ShowDiff:([bool]$f['diff']) -RedactKql:([bool]$f['redact-kql']) }
            exit $(if ($plan.Validation.IsValid) { 0 } else { 2 })
        }
        'apply' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            Connect-FromCliFlags $f
            $isDry = [bool]$f['dry-run']
            $isConfirmed = [bool]$f['yes'] -or [bool]$f['auto-approve'] -or (-not [string]::IsNullOrWhiteSpace([string]$f['plan-in']))
            if (-not $isDry -and -not $isConfirmed) {
                $previewParams = @{
                    ManifestPath        = $mp
                    Prune               = [bool]$f['prune']
                    SkipExistingEnabled = [bool]$f['skip-existing-enabled']
                }
                if ($f['state']) { $previewParams['StatePath'] = [string]$f['state'] }
                $preview = Get-DroverPlan @previewParams
                if ($preview.DeleteCount -gt 0 -or $preview.ReplaceCount -gt 0) {
                    $destructive = @($preview.Items | Where-Object { $_.Operation -in 'Delete', 'Replace' })
                    if ($f['json']) {
                        [PSCustomObject]@{
                            dryRun = $true; confirmationRequired = $true
                            deleteCount = $preview.DeleteCount; replaceCount = $preview.ReplaceCount
                            message = "Destructive changes detected ($($preview.DeleteCount) delete(s), $($preview.ReplaceCount) replace(s)). Defaulting to safe dry-run preview; pass --yes to confirm."
                            destructiveItems = $destructive
                        } | ConvertTo-Json -Depth 10 | Write-DroverJson
                    }
                    else {
                        Write-DroverStdErr "Destructive changes detected ($($preview.DeleteCount) delete(s), $($preview.ReplaceCount) replace(s)). Defaulting to safe dry-run preview (no workspace changes made):"
                        foreach ($dItem in $destructive) {
                            Write-DroverStdErr "  [$($dItem.Operation)] $($dItem.ResourceType)/$($dItem.DisplayName) -- $($dItem.Reason)"
                        }
                        Write-DroverStdErr 'Re-run with --yes to confirm destructive changes.'
                    }
                    exit 6
                }
            }
            $applyParams = @{
                ManifestPath        = $mp
                WhatIf              = $isDry
                Force               = [bool]$f['force']
                Prune               = [bool]$f['prune']
                SkipExistingEnabled = [bool]$f['skip-existing-enabled']
                SkipValidation      = [bool]$f['skip-validation']
                SyncRevocations     = [bool]$f['sync-revocations']
                ForceTarget         = [bool]$f['force-target']
                RedactThreatIntel   = [bool]$f['redact-ti']
            }
            if ($f['state'])       { $applyParams['StatePath'] = [string]$f['state'] }
            if ($f['plan-in'])     { $applyParams['PlanIn'] = [string]$f['plan-in'] }
            if ($f.ContainsKey('max-changes')) {
                $mc = 0
                if (-not [int]::TryParse([string]$f['max-changes'], [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$mc) -or $mc -lt 0) {
                    throw "Invalid --max-changes value '$($f['max-changes'])'. Expected a non-negative integer."
                }
                $applyParams['MaxChanges'] = $mc
            }
            $sum = Import-DroverBundle @applyParams
            if ($null -eq $sum) {
                if ($f['json']) { [PSCustomObject]@{ error = 'Bundle validation failed.'; exitCode = 2 } | ConvertTo-Json -Compress | Write-DroverJson }
                exit 2
            }
            if ($f['json']) { $sum | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $sum.Results | Format-Table | Write-DroverText }
            exit $(if ($sum.AllSucceeded) { 0 } else { 1 })
        }
        'export' {
            if ($pos.Count -eq 0) { Show-DroverPsHelp 'export'; exit 1 }
            Connect-FromCliFlags $f
            $manifestOut = Export-DroverBundle -OutputDirectory $pos[0] -EnabledOnly:([bool]$f['enabled-only']) -AnalyticRulesOnly:([bool]$f['analytic-rules-only']) -Force:([bool]$f['force'])
            if ($f['json']) { [PSCustomObject]@{ manifestPath = $manifestOut } | ConvertTo-Json | Write-DroverJson } else { Write-Host "Exported bundle -> $manifestOut" }
            exit 0
        }
        'backup' {
            $sub = if ($pos.Count -gt 0) { $pos[0].ToLowerInvariant() } else { '' }
            if ($sub -ne 'create') { Show-DroverPsHelp 'backup'; exit 1 }
            Connect-FromCliFlags $f
            $bp = @{ WhatIf = [bool]$f['dry-run'] }
            if ($f['storage-account'] -and $f['container']) {
                $bp['StorageAccount'] = $f['storage-account']; $bp['Container'] = $f['container']
                if ($f['prefix']) { $bp['Prefix'] = $f['prefix'] }
                if ($f.ContainsKey('keep')) {
                    $keep = 0
                    if (-not [int]::TryParse([string]$f['keep'], [ref]$keep) -or $keep -lt 1) { throw "Invalid --keep value '$($f['keep'])'. Expected a whole number of at least 1." }
                    $bp['Keep'] = $keep
                }
            }
            elseif ($f['out']) { $bp['OutputPath'] = $f['out'] }
            else { Show-DroverPsHelp 'backup'; exit 1 }
            $manifest = Backup-DroverWorkspace @bp
            if ($f['json']) { $manifest | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $manifest | Format-List | Write-DroverText }
            exit 0
        }
        'restore' {
            if ($pos.Count -eq 0) { Show-DroverPsHelp 'restore'; exit 1 }
            Connect-FromCliFlags $f
            $rp = @{ Path = $pos[0]; Overwrite = [bool]$f['overwrite']; DisableRules = [bool]$f['disable-rules']; WhatIf = [bool]$f['dry-run'] }
            if ($f['kinds']) { $rp['Kind'] = @($f['kinds'].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $res = @(Restore-DroverWorkspace @rp)
            if ($f['json']) { $res | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $res | Format-Table | Write-DroverText }
            exit $(if (@($res | Where-Object { -not $_.Succeeded }).Count -eq 0) { 0 } else { 1 })
        }
        'drift' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            Connect-FromCliFlags $f
            $d = Get-DroverDrift -ManifestPath $mp -IncludeUnmanaged:([bool]$f['unmanaged']) -Absorb:([bool]$f['absorb']) -Attribute:([bool]$f['attribute'])
            if ($f['json']) { $d | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $d | Format-List | Write-DroverText }
            exit $(if ($d.HasDrift) { 5 } else { 0 })
        }
        'coverage' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { $null }
            if (-not $mp) { Connect-FromCliFlags $f }
            # On stderr, because pwsh prints warnings on stdout, where they would come before the JSON
            $said = $null
            $cov = Export-DroverCoverage -ManifestPath $mp -NavigatorLayerPath:($f['navigator']) -EnabledOnly:([bool]$f['enabled-only']) -WarningVariable said -WarningAction SilentlyContinue
            foreach ($w in @($said | Where-Object { $_ })) { Write-DroverStdErr "warning: $w" }
            if ($f['json']) { $cov | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $cov | Format-Table | Write-DroverText }
            exit 0
        }
        'lint' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { $null }
            if (-not $mp) { Connect-FromCliFlags $f }
            $said = $null
            $rep = Test-DroverDefenderReadiness -ManifestPath $mp -WarningVariable said -WarningAction SilentlyContinue
            foreach ($w in @($said | Where-Object { $_ })) { Write-DroverStdErr "warning: $w" }
            if ($f['json']) { $rep | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $rep.Issues | Format-Table | Write-DroverText }
            exit $(if ($rep.IsValid) { 0 } else { 2 })
        }
        'tuning' {
            $entries = Get-DroverFalsePositiveFix -ExportPath:($f['out']) -Force:([bool]$f['force']) -WhatIf:([bool]$f['dry-run'])
            if ($f['json']) { $entries | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $entries | Format-Table Id, Rule, CheckedVersion | Write-DroverText }
            exit 0
        }
        'cutover' {
            $sub = if ($pos.Count -gt 0) { $pos[0].ToLowerInvariant() } else { '' }
            $mp = if ($pos.Count -gt 1) { $pos[1] } else { $null }
            if (-not $mp) { Connect-FromCliFlags $f }
            if ($sub -eq 'preflight') {
                $cp = @{}
                if ($mp) { $cp['ManifestPath'] = $mp }
                if ($f['tenant']) { $cp['TenantId'] = [string]$f['tenant'] }
                if ($f['graph-token']) { $cp['GraphAccessToken'] = [string]$f['graph-token'] }
                if ($f['summary']) { $cp['SummaryPath'] = [string]$f['summary'] }
                $rep = Test-DroverCutoverReadiness @cp
                if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Findings | Format-Table Severity, Code, Area, Subject, Message | Write-DroverText }
                exit $(if ($rep.ReadyForCutover) { 0 } else { 2 })
            }
            elseif ($sub -eq 'refactor') {
                if (-not $f['out']) { throw 'Provide --out <dir> for cutover refactor.' }
                $rp = @{ OutputDirectory = [string]$f['out']; WhatIf = [bool]$f['dry-run'] }
                if ($mp) { $rp['ManifestPath'] = $mp }
                $res = Export-DroverCutoverRefactor @rp
                if ($f['json']) { $res | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $res | Format-List TargetName, OutputDirectory, FilesWritten | Write-DroverText }
                exit 0
            }
            Show-DroverPsHelp 'cutover'; exit 1
        }
        'finops' {
            if ($pos.Count -eq 0 -or $pos[0].ToLowerInvariant() -ne 'analyze') { Show-DroverPsHelp 'finops'; exit 1 }
            if (-not $f['sample']) { Connect-FromCliFlags $f }
            $fp = @{ Sample = [bool]$f['sample']; FetchPrices = [bool]$f['fetch-prices']; NoWorkbooks = [bool]$f['no-workbooks'] }
            if ($f['days']) { $fp['Days'] = [int]$f['days'] }
            if ($f['region']) { $fp['Region'] = [string]$f['region'] }
            if ($f['currency']) { $fp['Currency'] = [string]$f['currency'] }
            if ($f['e5-users']) { $fp['E5Users'] = [int]$f['e5-users'] }
            if ($f['commitment-gb']) { $fp['CommitmentGbPerDay'] = [int]$f['commitment-gb'] }
            if ($f['analytics-price']) { $fp['AnalyticsPricePerGb'] = [double]$f['analytics-price'] }
            if ($f['datalake-price']) { $fp['DataLakePricePerGb'] = [double]$f['datalake-price'] }
            if ($f['summary']) { $fp['SummaryPath'] = [string]$f['summary'] }
            $rep = Get-DroverFinOpsReport @fp
            if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Tables | Format-Table Table, GbPerDay, RecommendedAction, CurrentMonthlyCost, MonthlySavings | Write-DroverText }
            exit 0
        }
        'dcr' {
            if ($pos.Count -eq 0 -or $pos[0].ToLowerInvariant() -ne 'simulate') { Show-DroverPsHelp 'dcr'; exit 1 }
            $sampleArg = $f['sample']
            if (-not $sampleArg -or $sampleArg -is [bool]) { throw 'Provide --sample <events.jsonl|json> for dcr simulate.' }
            $dp = @{ SamplePath = [string]$sampleArg }
            if ($f['dcr']) { $dp['DcrPath'] = [string]$f['dcr'] }
            elseif ($f['kql']) { $dp['TransformKql'] = [string]$f['kql']; if ($f['table']) { $dp['TableName'] = [string]$f['table'] } }
            else { throw 'Provide --dcr <dcr.json> or --kql <file|kql>.' }
            if ($f['manifest']) { $dp['ManifestPath'] = [string]$f['manifest'] }
            if ($f['gb-per-day']) { $dp['GbPerDay'] = [double]$f['gb-per-day'] }
            if ($f['price-per-gb']) { $dp['PricePerGb'] = [double]$f['price-per-gb'] }
            $rep = Test-DroverDcrTransform @dp
            if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Flows | Format-Table FlowName, TargetTable, InputRows, OutputRows, ByteReductionPercent, IsValid | Write-DroverText }
            exit $(if ($rep.IsValid) { 0 } else { 2 })
        }
        'rbac' {
            $sub = if ($pos.Count -gt 0) { $pos[0].ToLowerInvariant() } else { '' }
            if ($sub -eq 'personas') {
                $pp = @{}
                if ($f['role']) { $pp['Role'] = [string]$f['role'] }
                $res = @(Get-DroverRbacPersona @pp)
                if ($f['json']) { $res | ConvertTo-Json -Depth 10 | Write-DroverJson } else { $res | Format-Table Id, Name, AzureRbacRoles | Write-DroverText }
                exit 0
            }
            if (-not $f['snapshot']) { Connect-FromCliFlags $f }
            $rp = @{}
            if ($f['snapshot']) { $rp['SnapshotPath'] = [string]$f['snapshot'] }
            if ($f['tenant']) { $rp['TenantId'] = [string]$f['tenant'] }
            if ($f['graph-token']) { $rp['GraphAccessToken'] = [string]$f['graph-token'] }
            if ($sub -eq 'explain') {
                if ($pos.Count -lt 2) { Show-DroverPsHelp 'rbac'; exit 1 }
                $rp['Principal'] = $pos[1]
                $rep = Get-DroverRbacExplanation @rp
                if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Capabilities | Format-Table CapabilityName, Status, Explanation | Write-DroverText }
                exit 0
            }
            elseif ($sub -eq 'urbac-check') {
                $rep = Test-DroverUrbacReadiness @rp
                if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Findings | Format-Table Severity, Code, Plane, Subject, Message | Write-DroverText }
                exit $(if ($rep.SafeToActivateUrbac) { 0 } else { 2 })
            }
            Show-DroverPsHelp 'rbac'; exit 1
        }
        'defender' {
            $sub = if ($pos.Count -gt 0) { $pos[0].ToLowerInvariant() } else { '' }
            $dp = @{}
            if ($f['input']) { $dp['InputPath'] = [string]$f['input'] }
            if ($f['tenant']) { $dp['TenantId'] = [string]$f['tenant'] }
            if ($f['graph-token']) { $dp['GraphAccessToken'] = [string]$f['graph-token'] }
            if ($sub -eq 'exclusions' -and $pos.Count -gt 1 -and $pos[1].ToLowerInvariant() -eq 'audit') {
                if ($f['export']) { $dp['ExportDirectory'] = [string]$f['export'] }
                if ($f['diff'] -and $f['diff'] -isnot [bool]) { $dp['BaselinePath'] = [string]$f['diff'] }
                $dp['WhatIf'] = [bool]$f['dry-run']
                $rep = Test-DroverDefenderExclusion @dp
                if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Findings | Format-Table Severity, Code, Source, Value, Message | Write-DroverText }
                exit $(if ($rep.CriticalOrErrorCount -gt 0) { 2 } elseif ($rep.HasDrift) { 5 } else { 0 })
            }
            elseif ($sub -eq 'disruption-check') {
                if ($f['vip-file']) { $dp['VipPath'] = [string]$f['vip-file'] }
                $rep = Test-DroverAttackDisruptionReadiness @dp
                if ($f['json']) { $rep | ConvertTo-Json -Depth 12 | Write-DroverJson } else { $rep.Findings | Format-Table Severity, Code, Category, Subject, Message | Write-DroverText }
                exit $(if ($rep.ErrorCount -gt 0) { 2 } else { 0 })
            }
            Show-DroverPsHelp 'defender'; exit 1
        }
        default {
            $msg = "Unknown command '$Command'. Run './drover.ps1 --help' for usage."
            if ($f['json']) {
                [PSCustomObject]@{ error = $msg; exitCode = 1 } | ConvertTo-Json -Compress | Write-DroverJson
            } else {
                Write-DroverStdErr $msg
            }
            exit 1
        }
    }
}
catch {
    if ($f['json'] -or ($Rest -contains '--json')) {
        [PSCustomObject]@{ error = $_.Exception.Message; exitCode = 1 } | ConvertTo-Json -Compress | Write-DroverJson
    } else {
        Write-DroverStdErr "Error: $($_.Exception.Message)"
    }
    exit 1
}
