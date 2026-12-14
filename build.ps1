#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Installs the pure native PowerShell Drover module (no .NET build needed) and optionally builds/tests/publishes the C# solution.
.EXAMPLE
    ./build.ps1 -Install -PowerShellOnly
    ./build.ps1 -Configuration Release -SkipTests
    ./build.ps1
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [switch]$SkipTests,

    [switch]$Publish,

    [string[]]$Runtime = @(),

    [switch]$Install,

    [switch]$PowerShellOnly
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

$isWin = ($env:OS -eq 'Windows_NT') -or ($PSVersionTable.PSVersion.Major -ge 6 -and $IsWindows)
$isMac = ($PSVersionTable.PSVersion.Major -ge 6 -and $IsMacOS)

if (-not $PowerShellOnly -and ($PSVersionTable.PSEdition -ne 'Core' -or $PSVersionTable.PSVersion -lt [version]'7.4')) {
    throw ("Building the C# solution requires PowerShell 7.4+ (pwsh), or pass -PowerShellOnly to install the pure native PowerShell module on Windows PowerShell 5.1.")
}

# Clean up any legacy staged binary folder inside the pure PowerShell module
$legacyBin = Join-Path $root 'module/Drover/bin'
if (Test-Path $legacyBin) { Remove-Item -Recurse -Force $legacyBin }

if (-not $PowerShellOnly) {
    Write-Host "==> Building C# Drover solution ($Configuration)..." -ForegroundColor Cyan
    dotnet build (Join-Path $root 'Drover.slnx') -c $Configuration
    if ($LASTEXITCODE -ne 0) { throw "dotnet build failed with exit code $LASTEXITCODE" }
}

if (-not $SkipTests) {
    if (-not $PowerShellOnly) {
        Write-Host "==> Running C# xUnit tests..." -ForegroundColor Cyan
        dotnet test (Join-Path $root 'Drover.slnx') -c $Configuration --no-build
        if ($LASTEXITCODE -ne 0) { throw "dotnet test failed with exit code $LASTEXITCODE" }
    }

    $pesterPath = Join-Path $root 'tests/Drover.PowerShell.Tests'
    if (Test-Path $pesterPath) {
        Write-Host "==> Running pure PowerShell Pester tests..." -ForegroundColor Cyan
        $pesterMod = Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -ge 5 } | Sort-Object Version -Descending | Select-Object -First 1
        if (-not $pesterMod) {
            throw "Pester v5+ is required to run PowerShell tests. Install with: Install-Module Pester -MinimumVersion 5.5.0 -Force -Scope CurrentUser"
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

    if (-not $PowerShellOnly) {
        if ($Runtime.Count -eq 0) {
            $Runtime = if ($isWin) { @('win-x64') } elseif ($isMac) { @('osx-arm64') } else { @('linux-x64') }
        }

        foreach ($rid in $Runtime) {
            $pubDir = Join-Path $distRoot "drover-$rid"
            Write-Host "==> Publishing self-contained C# CLI ($rid) -> $pubDir..." -ForegroundColor Cyan
            dotnet publish (Join-Path $root 'src/Drover.Cli/Drover.Cli.csproj') -c $Configuration -r $rid --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o $pubDir
            if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $rid" }
        }
    }

    $zipPath = Join-Path $distRoot 'Drover-PowerShell-Module.zip'
    if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
    Compress-Archive -Path (Join-Path $root 'module/Drover/*') -DestinationPath $zipPath -Force
    Write-Host "==> Packaged pure PowerShell module -> $zipPath" -ForegroundColor Green
}

if ($Install) {
    $installTargets = if ($isWin) {
        $docs = [Environment]::GetFolderPath('MyDocuments')
        @(
            (Join-Path $docs 'PowerShell\Modules\Drover'),
            (Join-Path $docs 'WindowsPowerShell\Modules\Drover')
        )
    } else {
        @((Join-Path $HOME '.local/share/powershell/Modules/Drover'))
    }

    foreach ($installDir in $installTargets) {
        Write-Host "==> Installing pure native PowerShell Drover module -> $installDir..." -ForegroundColor Cyan
        if (Test-Path $installDir) { Remove-Item -Recurse -Force $installDir }
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        Copy-Item -Path (Join-Path $root 'module/Drover/*') -Destination $installDir -Recurse -Force
        if ($isWin) {
            Get-ChildItem -Path $installDir -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
        }
    }
    Write-Host "==> Installed! Run 'Import-Module Drover' from PowerShell 7+ or Windows PowerShell 5.1 (no .NET build required)." -ForegroundColor Green
}

Write-Host "==> Done! Import the pure PowerShell module directly (no .NET build needed):" -ForegroundColor Green
Write-Host "    Import-Module '$root/module/Drover/Drover.psd1' -Force" -ForegroundColor White
Write-Host "    PowerShell CLI: ./drover.ps1 plan examples/drover.yaml --offline" -ForegroundColor White
