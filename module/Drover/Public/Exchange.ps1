# Exchange Online Tenant Allow/Block List (TABL) domain-blocking functions

$script:DroverExchangeSession = @{
    TenantId     = $null
    Organization = $null
    Cloud        = 'Commercial'
    Endpoint     = 'https://outlook.office365.com'
    TokenCache   = $null
    HttpClient   = $null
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
    if ($script:DroverExchangeSession.HttpClient) {
        try { $script:DroverExchangeSession.HttpClient.Dispose() } catch { }
    }
    $http = [System.Net.Http.HttpClient]::new()
    $http.Timeout = [TimeSpan]::FromSeconds(120)
    $script:DroverExchangeSession = @{
        TenantId     = $TenantId
        Organization = $Organization
        Cloud        = $Cloud
        Endpoint     = $endpoint
        TokenCache   = (New-DroverTokenCache -StaticToken $tok -TenantId $TenantId -AuthorityHost $authority)
        HttpClient   = $http
    }
    [PSCustomObject]@{
        TenantId     = $TenantId
        Organization = $Organization
        Cloud        = $Cloud
        Endpoint     = $endpoint
    }
}

function Invoke-DroverExchangeHttp {
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [string]$JsonBody = $null
    )
    Test-DroverAllowedEndpoint -Url $Uri -ManagementEndpoint $script:DroverExchangeSession.Endpoint
    if (-not $script:DroverExchangeSession.HttpClient) {
        $script:DroverExchangeSession.HttpClient = [System.Net.Http.HttpClient]::new()
        $script:DroverExchangeSession.HttpClient.Timeout = [TimeSpan]::FromSeconds(120)
    }
    $scope = "$($script:DroverExchangeSession.Endpoint)/.default"
    $maxRetries = 4
    $attempt = 0
    $refreshed401 = $false

    while ($true) {
        $token = Get-DroverAccessToken -TokenCache $script:DroverExchangeSession.TokenCache -Scope $scope -ForceRefresh:$refreshed401
        $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant()), $Uri)
        $req.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)
        $req.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
        $req.Headers.UserAgent.Add([System.Net.Http.Headers.ProductInfoHeaderValue]::new('Drover-PowerShell', $script:DroverVersion))
        if (-not [string]::IsNullOrWhiteSpace($script:DroverExchangeSession.Organization)) {
            $org = $script:DroverExchangeSession.Organization.Trim()
            if ($org.IndexOfAny([char[]]@("`r", "`n")) -ge 0) {
                throw "Exchange Online Organization value contains invalid control characters."
            }
            [void]$req.Headers.TryAddWithoutValidation('X-AnchorMailbox', "UPN:SystemMailbox{bb558c35-97f1-4cb9-8ff7-d53741dc928c}@$org")
        }
        if ($null -ne $JsonBody) {
            $req.Content = [System.Net.Http.StringContent]::new($JsonBody, [System.Text.Encoding]::UTF8, 'application/json')
        }

        try {
            $resp = $script:DroverExchangeSession.HttpClient.SendAsync($req).GetAwaiter().GetResult()
            $code = [int]$resp.StatusCode
            $respText = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

            if ($code -eq 401 -and -not $refreshed401) {
                $refreshed401 = $true
                $resp.Dispose(); $req.Dispose()
                continue
            }

            if (($code -eq 429 -or $code -eq 408 -or $code -ge 500) -and $attempt -lt $maxRetries) {
                $delayMs = [int]([Math]::Min(30000, 500 * [Math]::Pow(2, $attempt) + (Get-Random -Minimum 0 -Maximum 250)))
                if ($resp.Headers.RetryAfter) {
                    if ($resp.Headers.RetryAfter.Delta) {
                        $delayMs = [int][Math]::Min(30000, [Math]::Max(0, $resp.Headers.RetryAfter.Delta.Value.TotalMilliseconds))
                    }
                    elseif ($resp.Headers.RetryAfter.Date) {
                        $delayMs = [int][Math]::Min(30000, [Math]::Max(0, ($resp.Headers.RetryAfter.Date.Value - [DateTimeOffset]::UtcNow).TotalMilliseconds))
                    }
                }
                else {
                    foreach ($msHdr in @('x-ms-retry-after-ms', 'retry-after-ms')) {
                        if ($resp.Headers.Contains($msHdr)) {
                            $rawMs = ($resp.Headers.GetValues($msHdr) | Select-Object -First 1)
                            $parsedMs = 0.0
                            if ([double]::TryParse($rawMs, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedMs) -and -not [double]::IsNaN($parsedMs) -and -not [double]::IsInfinity($parsedMs)) {
                                $delayMs = [int][Math]::Min(30000, [Math]::Max(0, $parsedMs))
                                break
                            }
                        }
                    }
                }
                $resp.Dispose(); $req.Dispose()
                Start-Sleep -Milliseconds $delayMs
                $attempt++
                continue
            }

            $resp.Dispose(); $req.Dispose()
            if ($code -lt 200 -or $code -ge 300) {
                $detailMsg = $respText
                if (-not [string]::IsNullOrWhiteSpace($respText) -and $respText.TrimStart().StartsWith('{')) {
                    try {
                        $errDoc = ConvertFrom-DroverJson $respText
                        $innerErr = Get-DroverDictValue $errDoc @('error')
                        $errObj = if ($innerErr -is [System.Collections.IDictionary]) { $innerErr } else { $errDoc }
                        if ($errObj -is [System.Collections.IDictionary]) {
                            $eCode = [string](Get-DroverDictValue $errObj @('code') '')
                            $eMsg  = [string](Get-DroverDictValue $errObj @('message') '')
                            if ($eCode -or $eMsg) {
                                $detailMsg = if ($eCode -and $eMsg) { "[$eCode] $eMsg" } elseif ($eMsg) { $eMsg } else { "[$eCode]" }
                            }
                        }
                    } catch { }
                }
                if ($detailMsg.Length -gt 500) { $detailMsg = $detailMsg.Substring(0, 500) + '...' }
                $hint = switch ($code) {
                    401 { " Hint: verify your Exchange Online access token for scope $($script:DroverExchangeSession.Endpoint)/.default." }
                    403 { " Hint: ensure the app/principal has Exchange.ManageAsApp and the Exchange Administrator or Security Administrator role." }
                    404 { " Hint: verify the Exchange TenantId and Organization values." }
                    429 { " Hint: Exchange Online Admin API throttled requests after retries; retry after a short pause." }
                    default { '' }
                }
                throw [System.InvalidOperationException]::new("Exchange Online Admin API $Method $Uri failed (HTTP $code): $detailMsg$hint")
            }
            if ([string]::IsNullOrWhiteSpace($respText)) { return $null }
            try {
                return (ConvertFrom-DroverJsonObject $respText)
            }
            catch {
                $preview = if ($respText.Length -le 240) { $respText } else { $respText.Substring(0, 240) + '...' }
                throw [System.InvalidOperationException]::new("Exchange Online Admin API $Method $Uri returned invalid JSON ($($_.Exception.Message)): $preview", $_.Exception)
            }
        }
        catch [System.Net.Http.HttpRequestException] {
            $req.Dispose()
            if ($attempt -lt $maxRetries) {
                Start-Sleep -Milliseconds ([int]([Math]::Min(30000, 500 * [Math]::Pow(2, $attempt))))
                $attempt++
                continue
            }
            throw
        }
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
    $uri = "$($script:DroverExchangeSession.Endpoint)/adminapi/beta/$([Uri]::EscapeDataString($script:DroverExchangeSession.TenantId))/InvokeCommand"
    $body = @{ CmdletInput = @{ CmdletName = $CmdletName; Parameters = $Parameters } } | ConvertTo-Json -Depth 6
    $resp = Invoke-DroverExchangeHttp -Method 'POST' -Uri $uri -JsonBody $body
    $items = [System.Collections.Generic.List[object]]::new()
    if ($resp -and $resp.PSObject.Properties['value'] -and $resp.value) { foreach ($v in $resp.value) { $items.Add($v) } }
    $next = if ($resp -and $resp.PSObject.Properties['@odata.nextLink']) { [string]$resp.'@odata.nextLink' } else { $null }
    $seenLinks = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pages = 0
    while (-not [string]::IsNullOrWhiteSpace($next) -and $pages -lt 200 -and $seenLinks.Add($next)) {
        $pages++
        $page = Invoke-DroverExchangeHttp -Method 'GET' -Uri $next
        if ($page -and $page.PSObject.Properties['value'] -and $page.value) { foreach ($v in $page.value) { $items.Add($v) } }
        $next = if ($page -and $page.PSObject.Properties['@odata.nextLink']) { [string]$page.'@odata.nextLink' } else { $null }
    }
    return $items.ToArray()
}

function Format-DroverExchangeEntry {
    param([string]$RawValue, [string]$ListType = 'Sender')
    $refanged = (Convert-DroverRefangIndicator $RawValue).Trim()
    if ([string]::IsNullOrWhiteSpace($refanged)) { return '' }
    if ($ListType -ieq 'Url') { return $refanged }
    if ($refanged.StartsWith('mailto:', [StringComparison]::OrdinalIgnoreCase)) {
        $refanged = $refanged.Substring(7).Trim()
    }
    if ($refanged.StartsWith('@') -and $refanged.Length -gt 1 -and -not $refanged.Substring(1).Contains('@')) {
        $refanged = $refanged.Substring(1).Trim()
    }
    if ($refanged.StartsWith('http://', [StringComparison]::OrdinalIgnoreCase) -or $refanged.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        $parsedUri = $null
        if ([Uri]::TryCreate($refanged, [UriKind]::Absolute, [ref]$parsedUri) -and -not [string]::IsNullOrWhiteSpace($parsedUri.Host)) {
            $refanged = $parsedUri.Host
        }
    }
    return $refanged.TrimEnd('.').ToLowerInvariant()
}

function Test-DroverExchangeEntry {
    param(
        [string]$Value,
        [string]$ListType = 'Sender',
        [System.Collections.Generic.HashSet[string]]$ProtectedSet = $null
    )
    if ([string]::IsNullOrWhiteSpace($Value)) { return 'Entry value is empty.' }
    if ($ListType -ieq 'Url') {
        $uri = $null
        if (-not ([Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri) -and ($uri.Scheme -ieq 'http' -or $uri.Scheme -ieq 'https'))) {
            return "Invalid URL '$Value' (must be an absolute http/https URL)."
        }
        if ($ProtectedSet -and $ProtectedSet.Contains($uri.Host)) {
            return "URL host '$($uri.Host)' is in -ProtectedDomains and must not be blocked."
        }
        return $null
    }
    if ($Value.Contains('*') -or $Value.Contains('?')) {
        return "Wildcard entry '$Value' is not allowed in Exchange Online TABL."
    }
    $domainPart = $Value
    if ($Value.Contains('@')) {
        $atParts = $Value.Split('@')
        if ($atParts.Length -ne 2 -or [string]::IsNullOrWhiteSpace($atParts[0]) -or $atParts[0].Length -gt 64 -or $atParts[0] -match '\s') {
            return "Invalid email address '$Value'."
        }
        $domainPart = $atParts[1]
    }
    if ($domainPart.Length -gt 253 -or -not ($domainPart -match '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$')) {
        return "Invalid domain '$Value'."
    }
    if ($ProtectedSet -and ($ProtectedSet.Contains($Value) -or $ProtectedSet.Contains($domainPart))) {
        return "Domain '$domainPart' is in -ProtectedDomains and must not be blocked."
    }
    return $null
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
        [ValidateRange(0, 3650)][int]$ExpiresDays = 0,
        [string[]]$ProtectedDomains = @(),
        [switch]$SkipValidation
    )
    $files = @(Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.txt', '.list', '.domains', '.csv'))
    $entries = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $removeActions = @('remove', 'unblock', 'delete', 'allow', 'revoke', 'revoked', 'false')
    foreach ($f in $files) {
        if ([System.IO.Path]::GetExtension($f) -ieq '.csv') {
            foreach ($row in (Import-Csv -LiteralPath $f)) {
                $skipRow = $false
                if ($row.PSObject.Properties['revoked'] -and (ConvertTo-DroverBool $row.revoked $false)) { $skipRow = $true }
                if (-not $skipRow -and $row.PSObject.Properties['action']) {
                    $act = ([string]$row.action).Trim().ToLowerInvariant()
                    if ($removeActions -contains $act) { $skipRow = $true }
                }
                if ($skipRow) { continue }
                $val = $null
                foreach ($col in @('domain', 'sender', 'entry', 'value', 'indicator', 'host', 'email', 'url')) {
                    if ($row.PSObject.Properties[$col] -and -not [string]::IsNullOrWhiteSpace([string]$row.$col)) { $val = [string]$row.$col; break }
                }
                if ($val) {
                    $clean = Format-DroverExchangeEntry -RawValue $val -ListType $ListType
                    if ($clean) { [void]$entries.Add($clean) }
                }
            }
        }
        else {
            foreach ($raw in (Get-Content -LiteralPath $f)) {
                $line = $raw.Trim()
                if (-not $line -or $line.StartsWith('#') -or $line.StartsWith('//') -or $line.StartsWith(';')) { continue }
                $hash = -1
                if ($ListType -ieq 'Url') {
                    for ($hi = 1; $hi -lt $line.Length; $hi++) {
                        if ($line[$hi] -eq '#' -and [char]::IsWhiteSpace($line[$hi - 1])) { $hash = $hi; break }
                    }
                }
                else { $hash = $line.IndexOf('#') }
                if ($hash -gt 0) { $line = $line.Substring(0, $hash).Trim() }
                if (-not $line) { continue }
                if ($line.StartsWith('-') -and $line.Length -gt 1 -and -not [char]::IsWhiteSpace($line[1])) { continue }
                $clean = Format-DroverExchangeEntry -RawValue $line -ListType $ListType
                if ($clean) { [void]$entries.Add($clean) }
            }
        }
    }

    $protectedSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pd in $ProtectedDomains) {
        $normPd = Format-DroverExchangeEntry -RawValue $pd -ListType 'Sender'
        if ($normPd) { [void]$protectedSet.Add($normPd) }
    }

    $validList = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $entries) {
        if (-not $SkipValidation) {
            $err = Test-DroverExchangeEntry -Value $d -ListType $ListType -ProtectedSet $protectedSet
            if ($err) {
                $fullMsg = "Rejected Exchange $ListType entry '$d': $err"
                $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'ExchangeEntryValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $d))
                Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $false 'Failed' $fullMsg)
                continue
            }
        }
        $validList.Add($d)
    }

    $list = $validList.ToArray()
    if ($list.Count -eq 0) { return }
    if (-not $PSCmdlet.ShouldProcess("$($list.Count) Exchange $ListType entry/entries", 'Block in Exchange Online TABL')) {
        foreach ($d in $list) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'WhatIf' 'Skipped by -WhatIf') }
        return
    }
    for ($i = 0; $i -lt $list.Count; $i += 50) {
        $chunk = @($list[$i..([Math]::Min($i + 49, $list.Count - 1))])
        $params = @{ ListType = $ListType; Block = $true; Entries = $chunk; Notes = $Notes }
        if ($ExpiresDays -gt 0) { $params['ExpirationDate'] = [DateTimeOffset]::UtcNow.AddDays($ExpiresDays).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) }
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
    $clean = @($Domain | ForEach-Object { Format-DroverExchangeEntry -RawValue $_ -ListType $ListType } | Where-Object { $_ } | Select-Object -Unique)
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
