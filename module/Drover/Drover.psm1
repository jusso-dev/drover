#Requires -Version 7.4
Set-StrictMode -Version Latest

$script:DroverModuleRoot = $PSScriptRoot

$privateFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Private') -Filter '*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name
foreach ($file in $privateFiles) {
    . $file.FullName
}

$publicFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Public') -Filter '*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name
foreach ($file in $publicFiles) {
    . $file.FullName
}

$ExecutionContext.SessionState.Module.OnRemove = {
    if ($script:DroverSession -and $script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Rest' -and $script:DroverSession.Client.HttpClient) {
        try { $script:DroverSession.Client.HttpClient.Dispose() } catch { }
    }
}
