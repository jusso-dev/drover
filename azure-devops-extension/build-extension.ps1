#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Builds and packages the cross-platform DroverSentinel@1 Azure DevOps Marketplace VSIX extension.
.EXAMPLE
    ./azure-devops-extension/build-extension.ps1
    ./azure-devops-extension/build-extension.ps1 -Runtimes win-x64,linux-x64,osx-arm64 -SkipVsix
#>
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string[]]$Runtimes = @('win-x64', 'linux-x64', 'osx-arm64'),

    [switch]$SkipVsix
)

$ErrorActionPreference = 'Stop'
$extRoot  = $PSScriptRoot
$repoRoot = Split-Path -Parent $extRoot
$taskDir  = Join-Path $extRoot 'tasks/DroverSentinelV1'
$binRoot  = Join-Path $taskDir 'bin'
$distDir  = Join-Path $repoRoot 'dist'

New-Item -ItemType Directory -Path $binRoot -Force | Out-Null
New-Item -ItemType Directory -Path $distDir -Force | Out-Null

foreach ($rid in $Runtimes) {
    $outDir = Join-Path $binRoot "drover-$rid"
    Write-Host "==> Publishing self-contained Drover CLI ($rid) -> $outDir..." -ForegroundColor Cyan
    dotnet publish (Join-Path $repoRoot 'src/Drover.Cli/Drover.Cli.csproj') `
        -c $Configuration -r $rid --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -o $outDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $rid" }
}

if (-not $SkipVsix) {
    Write-Host "==> Packaging Azure DevOps VSIX via tfx-cli..." -ForegroundColor Cyan
    Push-Location $extRoot
    try {
        npx --yes tfx-cli extension create --manifest-globs vss-extension.json --output-path $distDir
        if ($LASTEXITCODE -ne 0) { throw "tfx extension create failed with exit code $LASTEXITCODE" }
    }
    finally {
        Pop-Location
    }
    Write-Host "==> VSIX packaged successfully into $distDir" -ForegroundColor Green
}
else {
    Write-Host "==> Staged cross-platform binaries into $binRoot (skipped VSIX creation)." -ForegroundColor Green
}
