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
                            $rawMs = ($resp.Headers.GetValues($msHdr) | Select-Object -First 1 -Wait)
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
                $failure = [System.InvalidOperationException]::new((Protect-DroverLogText "Exchange Online Admin API $Method $Uri failed (HTTP $code): $detailMsg$hint"))
                $failure.Data['StatusCode'] = $code
                throw $failure
            }
            if ([string]::IsNullOrWhiteSpace($respText)) { return $null }
            try {
                return (ConvertFrom-DroverJsonObject $respText)
            }
            catch {
                $preview = if ($respText.Length -le 240) { $respText } else { $respText.Substring(0, 240) + '...' }
                throw [System.InvalidOperationException]::new((Protect-DroverLogText "Exchange Online Admin API $Method $Uri returned invalid JSON ($($_.Exception.Message)): $preview"), $_.Exception)
            }
        }
        catch [System.Net.Http.HttpRequestException], [System.Threading.Tasks.TaskCanceledException] {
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
    # An empty block list is an answer without entries. No answer at all says nothing about what is blocked.
    if (-not $resp -and $CmdletName -like 'Get-*') { throw 'The Exchange block list could not be read in full: page 1 came back empty. Try again.' }
    $items = [System.Collections.Generic.List[object]]::new()
    if ($resp -and $resp.PSObject.Properties['value'] -and $resp.value) { foreach ($v in $resp.value) { $items.Add($v) } }
    $next = if ($resp -and $resp.PSObject.Properties['@odata.nextLink']) { [string]$resp.'@odata.nextLink' } else { $null }
    $seenLinks = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pages = 0
    while (-not [string]::IsNullOrWhiteSpace($next)) {
        if (-not $seenLinks.Add($next)) { throw 'The Exchange block list could not be read in full: the service sent a link to a page that was already read. Try again.' }
        if ($pages -ge 1000) { throw 'The Exchange block list has more than 1000 pages, so it could not be read in full.' }
        $pages++
        $page = Invoke-DroverExchangeHttp -Method 'GET' -Uri $next
        if (-not $page) { throw (Protect-DroverLogText "The Exchange block list could not be read in full: page $($pages + 1) came back empty. Try again.") }
        if ($page -and $page.PSObject.Properties['value'] -and $page.value) { foreach ($v in $page.value) { $items.Add($v) } }
        $next = if ($page -and $page.PSObject.Properties['@odata.nextLink']) { [string]$page.'@odata.nextLink' } else { $null }
    }
    return $items.ToArray()
}

function Send-DroverExchangeEntries {
    <#
    Runs a block list cmdlet for a list of entries and returns the error message of each entry that failed. Exchange refuses a whole
    batch for one entry it does not accept, so such a batch is split until only those are left.
    #>
    param([string]$CmdletName, [hashtable]$Parameters, [string[]]$Values)
    $failed = @{}; $denied = $null
    $queue = [System.Collections.Generic.Stack[object]]::new()
    for ($i = [int][Math]::Floor(($Values.Count - 1) / 50) * 50; $i -ge 0; $i -= 50) { $queue.Push([string[]]@($Values[$i..([Math]::Min($i + 49, $Values.Count - 1))])) }
    while ($queue.Count -gt 0) {
        $part = [string[]]$queue.Pop()
        if ($denied) { foreach ($v in $part) { $failed[$v] = $denied }; continue }
        try { [void](Invoke-DroverExchangeCmdlet -CmdletName $CmdletName -Parameters ($Parameters + @{ Entries = $part })) }
        catch {
            $code = [int]$_.Exception.Data['StatusCode']
            if ($part.Count -gt 1 -and $code -ge 400 -and $code -lt 500 -and $code -notin 401, 403, 408, 429) {
                $half = [int][Math]::Floor($part.Count / 2)
                $queue.Push([string[]]@($part[$half..($part.Count - 1)])); $queue.Push([string[]]@($part[0..($half - 1)]))
                continue
            }
            foreach ($v in $part) { $failed[$v] = $_.Exception.Message }
            if ($code -in 401, 403) { $denied = $_.Exception.Message }
        }
    }
    if ($failed.Count -gt 0 -and -not $denied) {
        # Part of a refused batch may have been carried out, and doing it again is refused as well, so look before calling it a failure
        try {
            $live = @(Get-DroverExchangeBlockedDomain -ListType $Parameters.ListType | ForEach-Object { if ($_.PSObject.Properties['Value']) { [string]$_.Value } elseif ($_.PSObject.Properties['Entry']) { [string]$_.Entry } })
            foreach ($v in @($failed.Keys)) { if (($live -contains $v) -eq ($CmdletName -like 'New-*')) { $failed.Remove($v) } }
        }
        catch { Write-DroverVerbose "Could not read the block list again: $($_.Exception.Message)" }
    }
    return $failed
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
        if (-not (Test-DroverExchangeUrlEntry $Value)) {
            return "Invalid URL '$Value' (expected a host or a URL, such as evil.example/login or https://evil.example/login)."
        }
        $urlHost = ($Value.Trim() -replace '^[^/?#]*://', '' -replace '[/?#].*$', '' -replace ':\d+$', '').TrimStart('*').Trim('.')
        if ($ProtectedSet -and $ProtectedSet.Contains($urlHost)) {
            return "URL host '$urlHost' is in -ProtectedDomains and must not be blocked."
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

function Read-DroverExchangeEntries {
    <#
    Reads block entries from a file, honouring each row's own list type, notes, expiry and removal marker.
    When a value appears more than once, a removal wins and the latest expiry is kept, as in the C# loader.
    #>
    param([string]$Path, [string]$ListType, [string]$Notes, [Nullable[DateTimeOffset]]$Expires = $null)
    $rows = [System.Collections.Generic.List[object]]::new()
    $text = [System.IO.File]::ReadAllText($Path)

    if ([System.IO.Path]::GetExtension($Path) -ieq '.csv') {
        $valueColumns = @('domain', 'sender', 'entry', 'value', 'indicator', 'host', 'email', 'url', 'ioc')
        $removeActions = @('remove', 'unblock', 'delete', 'allow', 'revoke', 'revoked', 'false')
        $senderTypes = @('domain', 'domain-name', 'hostname', 'email', 'email-addr', 'email-src', 'email-dst', 'sender')
        $lines = $text.TrimStart([char]0xFEFF) -replace "`r`n", "`n" -replace "`r", "`n"
        $header = @((@($lines.Split("`n"))[0]).Split(',') | ForEach-Object { $_.Trim().Trim('"') })
        $hasHeader = @($header | Where-Object { $valueColumns -contains $_ }).Count -gt 0
        # Without a header the columns are taken as value, notes
        $parsed = if ($hasHeader) { $lines | ConvertFrom-Csv } else { $lines | ConvertFrom-Csv -Header 'value', 'notes' }
        foreach ($row in @($parsed)) {
            $raw = ([string](Get-DroverDictValue $row @($valueColumns | Where-Object { ([string](Get-DroverDictValue $row @($_) '')).Trim() }) '')).Trim()
            if (-not $raw -or $raw.StartsWith('#')) { continue }
            $rowList = ([string](Get-DroverDictValue $row @('listType', 'list_type') '')).Trim()
            $list = if ($rowList) { if ($rowList -ieq 'Url') { 'Url' } else { 'Sender' } } else { $ListType }
            # In a shared threat feed, a URL or file row must not turn into a block on every sender at that host
            $type = ([string](Get-DroverDictValue $row @('type', 'indicator_type', 'kind') '')).Trim()
            if ($type -and $list -eq 'Sender' -and $senderTypes -notcontains $type) { continue }

            $expiry = ConvertTo-DroverUtcTime ([string](Get-DroverDictValue $row @('expiration', 'expirationDate', 'expires', 'valid_until', 'validUntil') ''))
            $days = 0
            if (-not $expiry -and [int]::TryParse(([string](Get-DroverDictValue $row @('expirationDays', 'validDays', 'days') '')).Trim(), [ref]$days) -and $days -gt 0) { $expiry = [DateTimeOffset]::UtcNow.AddDays($days) }
            $action = ([string](Get-DroverDictValue $row @('action', 'status', 'operation') '')).Trim()
            $rowNotes = ([string](Get-DroverDictValue $row @('notes', 'reason', 'description', 'comment') '')).Trim()
            $rows.Add(@{ Raw = $raw; ListType = $list; Notes = $rowNotes; Expires = $expiry; Remove = ($removeActions -contains $action) -or (ConvertTo-DroverBool (Get-DroverDictValue $row @('revoked')) $false) })
        }
    }
    else {
        foreach ($line in ($text -replace "`r`n", "`n" -replace "`r", "`n").Split("`n")) {
            $line = $line.Trim()
            if (-not $line -or $line -match '^(#|//|;)') { continue }
            # A URL may contain '#', so only treat it as a comment there when it follows a space
            $comment = if ($ListType -ieq 'Url') { [Regex]::Match($line, '\s#') } else { [Regex]::Match($line, '#') }
            $inlineNote = ''
            if ($comment.Success -and $comment.Index -gt 0) {
                $inlineNote = $line.Substring($comment.Index).Trim().TrimStart('#').Trim()
                $line = $line.Substring(0, $comment.Index).Trim()
            }
            $remove = $line -match '^-\S'
            if ($remove) { $line = $line.Substring(1) }
            if ($line) { $rows.Add(@{ Raw = $line; ListType = $ListType; Notes = $inlineNote; Expires = $null; Remove = $remove }) }
        }
    }

    foreach ($r in $rows) {
        $value = Format-DroverExchangeEntry -RawValue $r.Raw -ListType $r.ListType
        if (-not $value) { continue }
        [PSCustomObject]@{
            Value    = $value
            ListType = $r.ListType
            Notes    = if ($r.Notes) { $r.Notes } else { $Notes }
            Expires  = if ($r.Expires) { $r.Expires } else { $Expires }
            Remove   = [bool]$r.Remove
        }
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
    $missing = [System.Collections.Generic.List[object]]::new()
    $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.txt', '.list', '.domains', '.csv') -What 'block list' -ResourceType 'ExchangeBlockDomain' -Failures $missing -Hint 'Lists in YAML or JSON need the Drover CLI.')
    foreach ($r in $missing) { Write-Output $r }
    if ($files.Count -eq 0) { return }
    $defaultExpiry = if ($ExpiresDays -gt 0) { [DateTimeOffset]::UtcNow.AddDays($ExpiresDays) } else { $null }
    $entries = [ordered]@{}
    foreach ($f in $files) {
        foreach ($e in (Read-DroverExchangeEntries -Path $f -ListType $ListType -Notes $Notes -Expires $defaultExpiry)) {
            $key = "$($e.ListType):$($e.Value)".ToLowerInvariant()
            if (-not $entries.Contains($key)) { $entries[$key] = $e; continue }
            $known = $entries[$key]
            if ($e.Remove) { $known.Remove = $true }
            if ($e.Expires -and (-not $known.Expires -or $e.Expires -gt $known.Expires)) { $known.Expires = $e.Expires }
        }
    }

    $protectedSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pd in $ProtectedDomains) {
        $normPd = Format-DroverExchangeEntry -RawValue $pd -ListType 'Sender'
        if ($normPd) { [void]$protectedSet.Add($normPd) }
    }

    $valid = [System.Collections.Generic.List[object]]::new()
    $removals = [System.Collections.Generic.List[string]]::new()
    $expired = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $entries.Values) {
        $id = "$($e.ListType):$($e.Value)"
        if ($e.Remove) { $removals.Add($e.Value); continue }
        if ($e.Expires -and $e.Expires -le [DateTimeOffset]::UtcNow) { $expired.Add($e.Value); continue }
        if (-not $SkipValidation) {
            $err = Test-DroverExchangeEntry -Value $e.Value -ListType $e.ListType -ProtectedSet $protectedSet
            if ($err) {
                $fullMsg = "Rejected Exchange $($e.ListType) entry '$($e.Value)': $err"
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'ExchangeEntryValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $e.Value))))
                Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' $id $e.Value $false 'Failed' $fullMsg)
                continue
            }
        }
        $valid.Add($e)
    }

    $sample = { param($list) "$(@($list | Select-Object -First 5 -Wait) -join ', ')$(if ($list.Count -gt 5) { ', ...' })" }
    if ($removals.Count -gt 0) { Write-DroverWarning "$($removals.Count) entry/entries marked for removal were not blocked: $(& $sample $removals). To unblock them, use Remove-DroverExchangeBlockedDomain." }
    if ($expired.Count -gt 0) { Write-DroverWarning "$($expired.Count) expired entry/entries were not blocked: $(& $sample $expired)." }

    # Each request carries one list type, note and expiry
    $groups = [ordered]@{}
    foreach ($e in $valid) {
        $note = ([string]$e.Notes).Trim()
        if ($note.Length -gt 255) { $note = $note.Substring(0, 255) }
        $until = if ($e.Expires) { $e.Expires.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture) } else { '' }
        $key = "$($e.ListType)`n$until`n$note"
        if (-not $groups.Contains($key)) { $groups[$key] = @{ ListType = $e.ListType; Notes = $note; Until = $until; Values = [System.Collections.Generic.List[string]]::new() } }
        $groups[$key].Values.Add($e.Value)
    }
    foreach ($type in @($groups.Values | ForEach-Object { $_.ListType } | Select-Object -Unique)) {
        $batches = @($groups.Values | Where-Object { $_.ListType -eq $type })
        $total = 0
        foreach ($g in $batches) { $total += $g.Values.Count }
        if (-not $PSCmdlet.ShouldProcess("$total Exchange $type entry/entries", 'Block in Exchange Online TABL')) {
            foreach ($g in $batches) { foreach ($d in $g.Values) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${type}:${d}" $d $true 'WhatIf' 'Skipped by -WhatIf') } }
            continue
        }
        foreach ($g in $batches) {
            $params = @{ ListType = $type; Block = $true }
            if ($g.Notes) { $params['Notes'] = $g.Notes }
            if ($g.Until) { $params['ExpirationDate'] = $g.Until } else { $params['NoExpiration'] = $true }
            $failed = Send-DroverExchangeEntries -CmdletName 'New-TenantAllowBlockListItems' -Parameters $params -Values $g.Values.ToArray()
            foreach ($d in $g.Values) {
                if (-not $failed.ContainsKey($d)) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${type}:${d}" $d $true 'Blocked' $g.Notes); continue }
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Could not block '$d': $($failed[$d])"), 'ExchangeBlockFailed', [System.Management.Automation.ErrorCategory]::WriteError, $d))))
                Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${type}:${d}" $d $false 'Failed' $failed[$d])
            }
        }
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
    $failed = Send-DroverExchangeEntries -CmdletName 'Remove-TenantAllowBlockListItems' -Parameters @{ ListType = $ListType } -Values $clean
    foreach ($d in $clean) {
        if (-not $failed.ContainsKey($d)) { Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $true 'Unblocked' $null); continue }
        $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Could not unblock '$d': $($failed[$d])"), 'ExchangeUnblockFailed', [System.Management.Automation.ErrorCategory]::WriteError, $d))))
        Write-Output (New-DroverItemDeploymentResult 'ExchangeBlockDomain' "${ListType}:${d}" $d $false 'Failed' $failed[$d])
    }
}
