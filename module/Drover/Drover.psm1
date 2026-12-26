#Requires -Version 5.1
Set-StrictMode -Version Latest

# Ensure .NET assemblies required by HTTP/ZIP transport are loaded on Windows PowerShell 5.1 (.NET Framework)
Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

$script:DroverModuleRoot = $PSScriptRoot

$privateDir = Join-Path $PSScriptRoot 'Private'
$publicDir  = Join-Path $PSScriptRoot 'Public'

if (-not (Test-Path -LiteralPath $privateDir -PathType Container)) {
    throw "Drover module is incomplete: missing '$privateDir'. Re-extract Drover-PowerShell-Module.zip preserving folder structure."
}
if (-not (Test-Path -LiteralPath $publicDir -PathType Container)) {
    throw "Drover module is incomplete: missing '$publicDir'. Re-extract Drover-PowerShell-Module.zip preserving folder structure."
}

$privateFiles = @(Get-ChildItem -LiteralPath $privateDir -Filter '*.ps1' -ErrorAction Stop | Sort-Object Name)
foreach ($file in $privateFiles) {
    . $file.FullName
}

$publicFiles = @(Get-ChildItem -LiteralPath $publicDir -Filter '*.ps1' -ErrorAction Stop | Sort-Object Name)
if ($publicFiles.Count -eq 0) {
    throw "Drover module found no public function scripts in '$publicDir'."
}

$beforeFuncs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($fn in (Get-ChildItem Function:\)) { [void]$beforeFuncs.Add($fn.Name) }

foreach ($file in $publicFiles) {
    . $file.FullName
}

$exportedFunctions = @(Get-ChildItem Function:\ | Where-Object { -not $beforeFuncs.Contains($_.Name) } | Select-Object -ExpandProperty Name)
if ($exportedFunctions.Count -gt 0) {
    Export-ModuleMember -Function $exportedFunctions
}

$ExecutionContext.SessionState.Module.OnRemove = {
    if ($script:DroverSession -and $script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Rest' -and $script:DroverSession.Client.HttpClient) {
        try { $script:DroverSession.Client.HttpClient.Dispose() } catch { }
    }
    if ($script:DroverExchangeSession -and $script:DroverExchangeSession.HttpClient) {
        try { $script:DroverExchangeSession.HttpClient.Dispose() } catch { }
    }
}
