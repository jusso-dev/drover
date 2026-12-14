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
Import-Module (Join-Path $PSScriptRoot 'module/Drover/Drover.psd1') -Force

function Parse-CliFlags {
    param([string[]]$ArgsList)
    $pos = [System.Collections.Generic.List[string]]::new()
    $flags = @{}
    for ($i = 0; $i -lt $ArgsList.Count; $i++) {
        $a = $ArgsList[$i]
        if ($a.StartsWith('--')) {
            $name = $a.Substring(2).ToLowerInvariant()
            if ($i + 1 -lt $ArgsList.Count -and -not $ArgsList[$i + 1].StartsWith('--')) {
                $flags[$name] = $ArgsList[$i + 1]
                $i++
            } else { $flags[$name] = $true }
        }
        else { $pos.Add($a) }
    }
    return @{ Positional = $pos.ToArray(); Flags = $flags }
}

function Connect-FromCliFlags {
    param([hashtable]$Flags)
    $sub = if ($Flags['subscription']) { $Flags['subscription'] } else { $env:SENTINEL_SUBSCRIPTION_ID }
    $rg  = if ($Flags['rg']) { $Flags['rg'] } else { $env:SENTINEL_RESOURCE_GROUP }
    $ws  = if ($Flags['workspace']) { $Flags['workspace'] } else { $env:SENTINEL_WORKSPACE_NAME }
    if ($sub -and $rg -and $ws) {
        $p = @{ SubscriptionId = $sub; ResourceGroupName = $rg; WorkspaceName = $ws }
        if ($Flags['token']) { $p['AccessToken'] = $Flags['token'] }
        if ($Flags['location']) { $p['Location'] = $Flags['location'] }
        Connect-DroverSentinel @p | Out-Null
    }
}

$parsed = Parse-CliFlags $Rest
$pos = $parsed.Positional
$f = $parsed.Flags

try {
    switch ($Command.ToLowerInvariant()) {
        { $_ -in 'help', '-h', '--help' } {
            Write-Host 'Drover (Pure Native PowerShell CLI — zero .NET build required)'
            Write-Host 'Commands: init, discover, validate, plan, apply, export, drift, backup, restore, coverage, lint, tuning, version'
            exit 0
        }
        { $_ -in 'version', '-v', '--version' } {
            Write-Host "drover 0.3.0 (native PowerShell $($PSVersionTable.PSVersion))"
            exit 0
        }
        'init' {
            $dir = if ($pos.Count -gt 0) { $pos[0] } else { '.' }
            $res = if ($f['discover']) { Find-DroverAnalyticRule -Path $dir -Add -WhatIf:([bool]$f['dry-run']) } else { New-DroverBundleScaffold -Path $dir }
            if ($f['json']) { $res | ConvertTo-Json -Depth 10 } else { $res | Format-List }
            exit 0
        }
        'discover' {
            $dir = if ($pos.Count -gt 0) { $pos[0] } else { '.' }
            $res = Find-DroverAnalyticRule -Path $dir -Add:([bool]$f['add']) -WhatIf:([bool]$f['dry-run'])
            if ($f['json']) { $res | ConvertTo-Json -Depth 10 } else { $res | Format-List }
            exit 0
        }
        'validate' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            $rep = Test-DroverContent -ManifestPath $mp
            if ($f['junit']) { Export-DroverJUnitReport -ManifestPath $mp -OutputPath $f['junit'] | Out-Null }
            if ($f['html'])  { Export-DroverHtmlReport -ManifestPath $mp -ReportType Validation -OutputPath $f['html'] -RedactThreatIntel:([bool]$f['redact-ti']) | Out-Null }
            if ($f['json'])  { $rep | ConvertTo-Json -Depth 10 } else { Write-Host "Validation: $($rep.ErrorCount) error(s), $($rep.WarningCount) warning(s)" }
            exit $(if ($rep.IsValid) { 0 } else { 2 })
        }
        'plan' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            if (-not $f['offline']) { Connect-FromCliFlags $f }
            $plan = Get-DroverPlan -ManifestPath $mp -Offline:([bool]$f['offline']) -Prune:([bool]$f['prune']) -SkipExistingEnabled:([bool]$f['skip-existing-enabled']) -PlanOut:($f['plan-out'])
            if ($f['html']) { Export-DroverHtmlReport -ManifestPath $mp -OutputPath $f['html'] -Offline:([bool]$f['offline']) -RedactThreatIntel:([bool]$f['redact-ti']) | Out-Null }
            if ($f['json']) { $plan | ConvertTo-Json -Depth 10 } else { $plan | Show-DroverPlan }
            exit $(if ($plan.Validation.IsValid) { 0 } else { 2 })
        }
        'apply' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            Connect-FromCliFlags $f
            $sum = Import-DroverBundle -ManifestPath $mp -WhatIf:([bool]$f['dry-run']) -Prune:([bool]$f['prune']) -SkipExistingEnabled:([bool]$f['skip-existing-enabled']) -ForceTarget:([bool]$f['force-target'])
            if ($f['json']) { $sum | ConvertTo-Json -Depth 10 } else { $sum.Results | Format-Table }
            exit $(if ($sum.AllSucceeded) { 0 } else { 1 })
        }
        'drift' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { 'drover.yaml' }
            Connect-FromCliFlags $f
            $d = Get-DroverDrift -ManifestPath $mp -IncludeUnmanaged:([bool]$f['unmanaged']) -Absorb:([bool]$f['absorb']) -Attribute:([bool]$f['attribute'])
            if ($f['json']) { $d | ConvertTo-Json -Depth 10 } else { $d | Format-List }
            exit $(if ($d.HasDrift) { 5 } else { 0 })
        }
        'coverage' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { $null }
            if (-not $mp) { Connect-FromCliFlags $f }
            $cov = Export-DroverCoverage -ManifestPath $mp -NavigatorLayerPath:($f['navigator']) -EnabledOnly:([bool]$f['enabled-only'])
            if ($f['json']) { $cov | ConvertTo-Json -Depth 10 } else { $cov | Format-Table }
            exit 0
        }
        'lint' {
            $mp = if ($pos.Count -gt 0) { $pos[0] } else { $null }
            if (-not $mp) { Connect-FromCliFlags $f }
            $rep = Test-DroverDefenderReadiness -ManifestPath $mp
            if ($f['json']) { $rep | ConvertTo-Json -Depth 10 } else { $rep.Issues | Format-Table }
            exit $(if ($rep.IsValid) { 0 } else { 2 })
        }
        'tuning' {
            $entries = Get-DroverFalsePositiveFix -ExportPath:($f['out'])
            if ($f['json']) { $entries | ConvertTo-Json -Depth 10 } else { $entries | Format-Table Id, Rule, CheckedVersion }
            exit 0
        }
        default {
            Write-Error "Unknown command '$Command'. Run './drover.ps1 --help' for usage."
            exit 1
        }
    }
}
catch {
    Write-Error $_.Exception.Message
    exit 1
}
