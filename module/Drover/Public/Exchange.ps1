# Exchange Online Tenant Allow/Block List (TABL) domain-blocking functions

$script:DroverExchangeSession = @{
    TenantId     = $null
    Organization = $null
    Cloud        = 'Commercial'
    Endpoint     = 'https://outlook.office365.com'
    TokenCache   = $null
}

function Connect-DroverExchange {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$TenantId,
        [string]$Organization,
        [ValidateSet('Commercial', 'USGov')][string]$Cloud = 'Commercial',
        [string]$AccessToken
    )
    $endpoint = if ($Cloud -eq 'USGov') { 'https://outlook.office365.us' } else { 'https://outlook.office365.com' }
    $authority = if ($Cloud -eq 'USGov') { 'https://login.microsoftonline.us' } else { 'https://login.microsoftonline.com' }
    $tok = if (-not [string]::IsNullOrWhiteSpace($AccessToken)) { $AccessToken } else { $env:EXCHANGE_ACCESS_TOKEN }
    $script:DroverExchangeSession = @{
        TenantId     = $TenantId
        Organization = $Organization
        Cloud        = $Cloud
        Endpoint     = $endpoint
        TokenCache   = (New-DroverTokenCache -StaticToken $tok -TenantId $TenantId -AuthorityHost $authority)
    }
    [PSCustomObject]@{
        TenantId     = $TenantId
        Organization = $Organization
        Cloud        = $Cloud
        Endpoint     = $endpoint
    }
}

function Invoke-DroverExchangeCmdlet {
    param(
        [Parameter(Mandatory)][string]$CmdletName,
        [hashtable]$Parameters = @{}
    )
    if ([string]::IsNullOrWhiteSpace($script:DroverExchangeSession.TenantId)) {
        throw 'Not connected to Exchange Online. Run Connect-DroverExchange first.'
    }
    $scope = "$($script:DroverExchangeSession.Endpoint)/.default"
    $token = Get-DroverAccessToken -TokenCache $script:DroverExchangeSession.TokenCache -Scope $scope
    $uri = "$($script:DroverExchangeSession.Endpoint)/adminapi/beta/$([Uri]::EscapeDataString($script:DroverExchangeSession.TenantId))/InvokeCommand"
    $headers = @{ Authorization = "Bearer $token"; Accept = 'application/json' }
    if (-not [string]::IsNullOrWhiteSpace($script:DroverExchangeSession.Organization)) {
        $headers['X-AnchorMailbox'] = "UPN:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@$($script:DroverExchangeSession.Organization)"
    }
    $body = @{ CmdletInput = @{ CmdletName = $CmdletName; Parameters = $Parameters } } | ConvertTo-Json -Depth 6
    $resp = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -ContentType 'application/json' -Body $body
    $items = [System.Collections.Generic.List[object]]::new()
    if ($resp -and $resp.value) { foreach ($v in $resp.value) { $items.Add($v) } }
    $next = if ($resp -and $resp.PSObject.Properties['@odata.nextLink']) { $resp.'@odata.nextLink' } else { $null }
    while (-not [string]::IsNullOrWhiteSpace($next)) {
        Test-DroverAllowedEndpoint -Url $next -ManagementEndpoint $script:DroverExchangeSession.Endpoint
        $page = Invoke-RestMethod -Method Get -Uri $next -Headers $headers
        if ($page -and $page.value) { foreach ($v in $page.value) { $items.Add($v) } }
        $next = if ($page -and $page.PSObject.Properties['@odata.nextLink']) { $page.'@odata.nextLink' } else { $null }
    }
    return $items.ToArray()
}

function Get-DroverExchangeBlockedDomain {
    [CmdletBinding()]
    param(
        [ValidateSet('Sender', 'Url')][string]$ListType = 'Sender',
        [Parameter(Position = 0)][string]$Filter
    )
    $items = Invoke-DroverExchangeCmdlet -CmdletName 'Get-TenantAllowBlockListItems' -Parameters @{ ListType = $ListType; Block = $true }
    $pat = if (-not [string]::IsNullOrWhiteSpace($Filter)) {
        $f = if ($Filter -match '[\*\?]') { $Filter } else { "*$Filter*" }
        [System.Management.Automation.WildcardPattern]::new($f, [System.Management.Automation.WildcardOptions]::IgnoreCase)
    } else { $null }
    foreach ($i in $items) {
        $val = if ($i.PSObject.Properties['Value']) { [string]$i.Value } elseif ($i.PSObject.Properties['Entry']) { [string]$i.Entry } else { '' }
        $notes = if ($i.PSObject.Properties['Notes']) { [string]$i.Notes } else { '' }
        if ($null -eq $pat -or $pat.IsMatch($val) -or $pat.IsMatch($notes)) { Write-Output $i }
    }
}

function Import-DroverExchangeBlockedDomain {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [ValidateSet('Sender', 'Url')][string]$ListType = 'Sender',
        [string]$Notes = 'Managed by Drover',
        [int]$ExpiresDays = 0
    )
    $files = @(Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.txt', '.list', '.domains', '.csv'))
    $entries = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $files) {
        if ([System.IO.Path]::GetExtension($f) -ieq '.csv') {
            foreach ($row in (Import-Csv -LiteralPath $f)) {
                $val = $null
                foreach ($col in @('domain', 'sender', 'entry', 'value', 'indicator', 'host', 'email', 'url')) {
                    if ($row.PSObject.Properties[$col] -and -not [string]::IsNullOrWhiteSpace([string]$row.$col)) { $val = [string]$row.$col; break }
                }
                if ($val) {
                    $clean = (Convert-DroverRefangIndicator $val).Trim().TrimStart('@').TrimEnd('.').ToLowerInvariant()
                    if ($clean) { [void]$entries.Add($clean) }
                }
            }
        }
        else {
            foreach ($raw in (Get-Content -LiteralPath $f)) {
                $line = $raw.Trim()
                if (-not $line -or $line.StartsWith('#') -or $line.StartsWith('//')) { continue }
                $hash = $line.IndexOf('#')
                if ($hash -gt 0) { $line = $line.Substring(0, $hash).Trim() }
                $clean = (Convert-DroverRefangIndicator $line).Trim().TrimStart('@').TrimEnd('.').ToLowerInvariant()
                if ($clean) { [void]$entries.Add($clean) }
            }
        }
    }
    $list = @($entries)
    if ($list.Count -eq 0) { return }
    if (-not $PSCmdlet.ShouldProcess("$($list.Count) Exchange $ListType entry/entries", 'Block in Exchange Online TABL')) {
        foreach ($d in $list) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'WhatIf' 'Skipped by -WhatIf') }
        return
    }
    for ($i = 0; $i -lt $list.Count; $i += 50) {
        $chunk = @($list[$i..([Math]::Min($i + 49, $list.Count - 1))])
        $params = @{ ListType = $ListType; Block = $true; Entries = $chunk; Notes = $Notes }
        if ($ExpiresDays -gt 0) { $params['ExpirationDate'] = [DateTimeOffset]::UtcNow.AddDays($ExpiresDays).ToString('yyyy-MM-ddTHH:mm:ssZ') }
        else { $params['NoExpiration'] = $true }
        [void](Invoke-DroverExchangeCmdlet -CmdletName 'New-TenantAllowBlockListItems' -Parameters $params)
        foreach ($d in $chunk) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'Blocked' $Notes) }
    }
}

function Remove-DroverExchangeBlockedDomain {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Domain,
        [ValidateSet('Sender', 'Url')][string]$ListType = 'Sender'
    )
    $clean = @($Domain | ForEach-Object { (Convert-DroverRefangIndicator $_).Trim().TrimStart('@').TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if ($clean.Count -eq 0) { return }
    if (-not $PSCmdlet.ShouldProcess("$($clean.Count) Exchange $ListType entry/entries", 'Unblock in Exchange Online TABL')) {
        foreach ($d in $clean) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'WhatIf' 'Skipped by -WhatIf') }
        return
    }
    for ($i = 0; $i -lt $clean.Count; $i += 50) {
        $chunk = @($clean[$i..([Math]::Min($i + 49, $clean.Count - 1))])
        [void](Invoke-DroverExchangeCmdlet -CmdletName 'Remove-TenantAllowBlockListItems' -Parameters @{ ListType = $ListType; Entries = $chunk })
        foreach ($d in $chunk) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'Unblocked' $null) }
    }
}
