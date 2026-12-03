#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Builds Drover (.NET Core library, PowerShell binary module, and CLI), stages module/Drover/bin, and runs tests.
.EXAMPLE
    ./build.ps1
    ./build.ps1 -Configuration Release -SkipTests
    ./build.ps1 -Install -SkipTests
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [switch]$SkipTests,

    [switch]$Publish,

    [string[]]$Runtime = @(),

    [switch]$Install
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# Drover targets .NET 10, which only PowerShell 7.6+ (pwsh) runs on. Under Windows PowerShell 5.1
# (the default console on many Windows machines) $IsWindows is undefined, so -Install would silently
# copy the module to a folder no PowerShell searches and 'Import-Module Drover' then fails with
# "no valid module file was found in any module directory". Refuse to run there instead.
if ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.6') {
    throw ("build.ps1 must run in PowerShell 7.6+ (pwsh), but this is $($PSVersionTable.PSEdition) PowerShell $($PSVersionTable.PSVersion). " +
        "Drover is a .NET 10 module and cannot load in Windows PowerShell 5.1 or PowerShell 7.5 and older. " +
        "Install it with 'winget install Microsoft.PowerShell' (Windows) or see https://aka.ms/powershell, " +
        "then open a new 'PowerShell 7' (pwsh) window and run: pwsh ./build.ps1 -Install -SkipTests")
}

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
        $pesterConfig.Run.PassThru = $true
        $pesterConfig.Output.Verbosity = 'Detailed'
        $result = Invoke-Pester -Configuration $pesterConfig
        if (-not $result -or $result.TotalCount -eq 0) {
            throw "Pester discovered 0 tests or returned no result object."
        }
        if ($result.FailedCount -gt 0) {
            throw "Pester tests failed: $($result.FailedCount) failed."
        }
    }
}

if ($Publish) {
    $distRoot = Join-Path $root 'dist'
    New-Item -ItemType Directory -Path $distRoot -Force | Out-Null

    if ($Runtime.Count -eq 0) {
        $Runtime = if ($IsWindows) { @('win-x64') } elseif ($IsMacOS) { @('osx-arm64') } else { @('linux-x64') }
    }

    foreach ($rid in $Runtime) {
        $pubDir = Join-Path $distRoot "drover-$rid"
        Write-Host "==> Publishing self-contained C# CLI ($rid) -> $pubDir..." -ForegroundColor Cyan
        dotnet publish (Join-Path $root 'src/Drover.Cli/Drover.Cli.csproj') -c $Configuration -r $rid --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $pubDir
        if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $rid" }
    }

    $zipPath = Join-Path $distRoot 'Drover-PowerShell-Module.zip'
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path (Join-Path $root 'module/Drover/*') -DestinationPath $zipPath -Force
    Write-Host "==> Packaged PowerShell module -> $zipPath" -ForegroundColor Green
}

if ($Install) {
    $userModulesRoot = if ($IsWindows) {
        Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PowerShell/Modules'
    } else {
        Join-Path $HOME '.local/share/powershell/Modules'
    }
    $installDir = Join-Path $userModulesRoot 'Drover'
    Write-Host "==> Installing Drover PowerShell module -> $installDir..." -ForegroundColor Cyan
    if (Test-Path $installDir) { Remove-Item -Recurse -Force $installDir }
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    Copy-Item -Path (Join-Path $root 'module/Drover/*') -Destination $installDir -Recurse -Force
    Write-Host "==> Installed! Run 'Import-Module Drover' from any PowerShell 7.6+ session." -ForegroundColor Green
}

Write-Host "==> Build complete! Import the PowerShell module with:" -ForegroundColor Green
if ($Install) {
    Write-Host "    Import-Module Drover -Force" -ForegroundColor White
} else {
    Write-Host "    Import-Module '$root/module/Drover/Drover.psd1' -Force" -ForegroundColor White
    Write-Host "    (Tip: run './build.ps1 -Install -SkipTests' to install into your user PSModulePath)" -ForegroundColor DarkGray
}
Write-Host "    C# CLI binary: '$root/src/Drover.Cli/bin/$Configuration/net10.0/drover'" -ForegroundColor White
