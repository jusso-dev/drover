#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Builds Drover (.NET Core library, PowerShell binary module, and CLI), stages module/Drover/bin, and runs tests.
.EXAMPLE
    ./build.ps1
    ./build.ps1 -Configuration Release -SkipTests
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

Write-Host "==> Building Drover solution ($Configuration)..." -ForegroundColor Cyan
dotnet build (Join-Path $root 'Drover.slnx') -c $Configuration
if ($LASTEXITCODE -ne 0) { throw "dotnet build failed with exit code $LASTEXITCODE" }

Write-Host "==> Staging PowerShell binary module into module/Drover/bin..." -ForegroundColor Cyan
$psOut = Join-Path $root "src/Drover.PowerShell/bin/$Configuration/net10.0"
$moduleBin = Join-Path $root 'module/Drover/bin'
if (Test-Path $moduleBin) { Remove-Item -Recurse -Force $moduleBin }
New-Item -ItemType Directory -Path $moduleBin -Force | Out-Null
Copy-Item -Path (Join-Path $psOut '*') -Destination $moduleBin -Recurse -Force

# Never ship System.Management.Automation.dll inside the module folder
Get-ChildItem -Path $moduleBin -Filter 'System.Management.Automation*' | Remove-Item -Force -ErrorAction SilentlyContinue

if (-not $SkipTests) {
    Write-Host "==> Running C# xUnit tests..." -ForegroundColor Cyan
    dotnet test (Join-Path $root 'Drover.slnx') -c $Configuration --no-build
    if ($LASTEXITCODE -ne 0) { throw "dotnet test failed with exit code $LASTEXITCODE" }

    $pesterPath = Join-Path $root 'tests/Drover.PowerShell.Tests'
    if (Test-Path $pesterPath) {
        Write-Host "==> Running PowerShell Pester tests..." -ForegroundColor Cyan
        $pesterMod = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -ge 5 } | Sort-Object Version -Descending | Select-Object -First 1
        if (-not $pesterMod) {
            throw "Pester v5+ is required to run PowerShell tests (only older Pester 3.x or none found). Install with: Install-Module Pester -MinimumVersion 5.5.0 -Force -Scope CurrentUser"
        }
        Import-Module $pesterMod -Force
        $pesterConfig = New-PesterConfiguration
        $pesterConfig.Run.Path = $pesterPath
        $pesterConfig.Run.Exit = $false
        $pesterConfig.Output.Verbosity = 'Detailed'
        $result = Invoke-Pester -Configuration $pesterConfig
        if ($result.FailedCount -gt 0) {
            throw "Pester tests failed: $($result.FailedCount) failed."
        }
    }
}

Write-Host "==> Build complete! Import the PowerShell module with:" -ForegroundColor Green
Write-Host "    Import-Module '$root/module/Drover/Drover.psd1' -Force" -ForegroundColor White
