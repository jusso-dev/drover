# Native PowerShell authentication, HTTP/ARM transport, rate limiting, and in-memory mock client

$script:DroverSession = @{
    Client   = $null
    Target   = $null
    AuthMode = 'Disconnected'
}

$script:DroverRawResourceKinds = @(
    'contentPackages', 'savedSearches', 'watchlists', 'alertRules',
    'automationRules', 'workbooks', 'settings', 'metadata', 'dataConnectors'
)
# The rest are backed up for reference only, and restored when asked for by name
# What a restore agrees to unpack, which guards against zip bombs. A backup never holds more, or nothing could restore it.
$script:DroverBackupLimits = @{ Entries = 100000; EntryBytes = 500L * 1024 * 1024; TotalBytes = 1024L * 1024 * 1024 }
$script:DroverDefaultRestoreKinds = @('contentPackages', 'savedSearches', 'watchlists', 'alertRules', 'automationRules', 'workbooks')

function New-DroverWorkspaceTarget {
    param(
        [string]$SubscriptionId,
        [string]$ResourceGroupName,
        [string]$WorkspaceName,
        [string]$Location = $null,
        [string]$Cloud = 'AzurePublic'
    )
    $endpoint = switch ($Cloud.Trim().ToLowerInvariant()) {
        'azureusgovernment' { 'https://management.usgovcloudapi.net' }
        'usgov'             { 'https://management.usgovcloudapi.net' }
        'azurechina'        { 'https://management.chinacloudapi.cn' }
        'china'             { 'https://management.chinacloudapi.cn' }
        default             { 'https://management.azure.com' }
    }
    $wsPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
    [PSCustomObject]@{
        PSTypeName                      = 'Drover.WorkspaceTarget'
        SubscriptionId                  = $SubscriptionId
        ResourceGroupName               = $ResourceGroupName
        WorkspaceName                   = $WorkspaceName
        WorkspaceId                     = $null
        Location                        = $Location
        Cloud                           = $Cloud
        ManagementEndpoint              = $endpoint
        SecurityInsightsApiVersion      = '2024-09-01'
        SecurityInsightsPreviewApiVersion = '2024-10-01-preview'
        OperationalInsightsApiVersion   = '2023-09-01'
        ThreatIntelApiVersion           = '2024-03-01'
        WorkbooksApiVersion             = '2023-06-01'
        WorkspaceResourcePath           = $wsPath
        SecurityInsightsBasePath        = "$wsPath/providers/Microsoft.SecurityInsights"
    }
}

function Resolve-DroverAuthorityHost {
    param([string]$CloudOrEndpoint)
    if ([string]::IsNullOrWhiteSpace($CloudOrEndpoint)) { return 'https://login.microsoftonline.com' }
    $v = $CloudOrEndpoint.Trim().ToLowerInvariant()
    if ($v.Contains('usgov') -or $v.Contains('.azure.us') -or $v.Contains('.office365.us') -or $v.Contains('.loganalytics.us') -or $v -in @('azureusgovernment', 'gcc', 'gcchigh', 'dod')) { return 'https://login.microsoftonline.us' }
    if ($v.Contains('chinacloud') -or $v.Contains('.azure.cn') -or $v.Contains('.outlook.cn') -or $v.Contains('china')) { return 'https://login.chinacloudapi.cn' }
    return 'https://login.microsoftonline.com'
}

function Test-DroverAllowedEndpoint {
    param(
        [string]$Url,
        [Alias('ManagementEndpoint')][string]$ExpectedEndpoint
    )
    $u = [Uri]::new($Url)
    $m = [Uri]::new($ExpectedEndpoint)
    if ($u.Scheme -ine 'https' -or $u.Host -ine $m.Host -or $u.Port -ne $m.Port) {
        throw (Protect-DroverLogText "Blocked request to disallowed endpoint '$Url' (expected $($m.Scheme)://$($m.Host):$($m.Port)).")
    }
}

function Test-DroverSafeCliArg {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    foreach ($ch in $Value.ToCharArray()) {
        if ([char]::IsControl($ch) -or [char]::IsWhiteSpace($ch) -or '&|;<>^%!''"`'.IndexOf($ch) -ge 0) { return $false }
    }
    return $true
}

function New-DroverTokenCache {
    param(
        [string]$StaticToken = $null,
        [string]$SubscriptionId = $null,
        [string]$TenantId = $null,
        [string]$AuthorityHost = 'https://login.microsoftonline.com'
    )
    @{
        StaticToken   = $StaticToken
        SubscriptionId = $SubscriptionId
        TenantId      = $TenantId
        AuthorityHost = $AuthorityHost.TrimEnd('/')
        Cache         = @{}
    }
}

function Get-DroverAccessToken {
    param(
        [hashtable]$TokenCache,
        [string]$Scope = 'https://management.azure.com/.default',
        [switch]$ForceRefresh
    )

    if (-not [string]::IsNullOrWhiteSpace($TokenCache.StaticToken)) {
        return $TokenCache.StaticToken
    }

    if (-not $ForceRefresh -and $TokenCache.Cache.ContainsKey($Scope)) {
        $entry = $TokenCache.Cache[$Scope]
        if ($entry.ExpiresOn -gt [DateTimeOffset]::UtcNow.AddMinutes(5)) {
            return $entry.Token
        }
    }

    # 1. Explicit env token
    if (-not [string]::IsNullOrWhiteSpace($env:AZURE_ACCESS_TOKEN) -and $Scope -like '*management*') {
        return $env:AZURE_ACCESS_TOKEN
    }

    # 2. Azure DevOps OIDC Workload Identity Federation
    $oidcUri = $env:SYSTEM_OIDCREQUESTURI
    $sysTok  = $env:SYSTEM_ACCESSTOKEN
    $svcConn = if ($env:AZURESUBSCRIPTION_SERVICE_CONNECTION_ID) { $env:AZURESUBSCRIPTION_SERVICE_CONNECTION_ID } else { $env:AZURE_SERVICE_CONNECTION_ID }
    $tid     = if ($env:AZURESUBSCRIPTION_TENANT_ID) { $env:AZURESUBSCRIPTION_TENANT_ID } else { $env:AZURE_TENANT_ID }
    $cid     = if ($env:AZURESUBSCRIPTION_CLIENT_ID) { $env:AZURESUBSCRIPTION_CLIENT_ID } else { $env:AZURE_CLIENT_ID }

    if ($oidcUri -and $sysTok -and $svcConn -and $tid -and $cid) {
        $parsedOidc = $null
        if (-not ([Uri]::TryCreate($oidcUri, [UriKind]::Absolute, [ref]$parsedOidc) -and ($parsedOidc.Scheme -ieq 'https' -or ($parsedOidc.Scheme -ieq 'http' -and $parsedOidc.IsLoopback)))) {
            throw (Protect-DroverLogText "Refusing to send Azure DevOps access token to insecure OIDC URI '$oidcUri' (HTTPS required).")
        }
        $sep = if ($oidcUri.Contains('?')) { '&' } else { '?' }
        $reqUrl = "${oidcUri}${sep}api-version=7.1&serviceConnectionId=$([Uri]::EscapeDataString($svcConn))"
        $oidcResp = Invoke-RestMethod -Method Post -Uri $reqUrl -Headers @{ Authorization = "Bearer $sysTok" } -ContentType 'application/json' -Body '{}' -MaximumRedirection 0
        $assertion = $oidcResp.oidcToken
        $tokenUrl = "$($TokenCache.AuthorityHost)/$([Uri]::EscapeDataString($tid))/oauth2/v2.0/token"
        $parsedTok = $null
        if (-not ([Uri]::TryCreate($tokenUrl, [UriKind]::Absolute, [ref]$parsedTok) -and ($parsedTok.Scheme -ieq 'https' -or ($parsedTok.Scheme -ieq 'http' -and $parsedTok.IsLoopback)))) {
            throw (Protect-DroverLogText "Refusing to exchange OIDC assertion against insecure token URL '$tokenUrl' (HTTPS required).")
        }
        $body = @{
            client_id             = $cid
            grant_type            = 'client_credentials'
            scope                 = $Scope
            client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
            client_assertion      = $assertion
        }
        $tokResp = Invoke-RestMethod -Method Post -Uri $tokenUrl -ContentType 'application/x-www-form-urlencoded' -Body $body -MaximumRedirection 0
        $exp = [DateTimeOffset]::UtcNow.AddSeconds([int](Get-DroverCoalesce $tokResp.expires_in 3600))
        $TokenCache.Cache[$Scope] = @{ Token = $tokResp.access_token; ExpiresOn = $exp }
        return $tokResp.access_token
    }

    $resource = if ($Scope.EndsWith('/.default', [StringComparison]::OrdinalIgnoreCase)) { $Scope.Substring(0, $Scope.Length - 9) } else { $Scope }

    # 3. Az.Accounts active session
    if (Get-Command Get-AzAccessToken -ErrorAction SilentlyContinue) {
        try {
            $azTok = Get-AzAccessToken -ResourceUrl $resource -ErrorAction Stop
            $plain = if ($azTok.Token -is [System.Security.SecureString]) {
                [System.Net.NetworkCredential]::new('', $azTok.Token).Password
            } else { [string]$azTok.Token }
            if (-not [string]::IsNullOrWhiteSpace($plain)) {
                $TokenCache.Cache[$Scope] = @{ Token = $plain; ExpiresOn = $azTok.ExpiresOn }
                return $plain
            }
        } catch { }
    }

    # 4. Azure CLI fallback
    $azCmd = Get-Command az -ErrorAction SilentlyContinue
    if ($azCmd -and (Test-DroverSafeCliArg $resource)) {
        $azArgs = @('account', 'get-access-token', '--resource', $resource, '--output', 'json')
        if (-not [string]::IsNullOrWhiteSpace($TokenCache.TenantId)) {
            if (-not (Test-DroverSafeCliArg $TokenCache.TenantId)) { return $null }
            $azArgs += @('--tenant', $TokenCache.TenantId.Trim())
        }
        elseif (-not [string]::IsNullOrWhiteSpace($TokenCache.SubscriptionId)) {
            if (-not (Test-DroverSafeCliArg $TokenCache.SubscriptionId)) { return $null }
            $azArgs += @('--subscription', $TokenCache.SubscriptionId.Trim())
        }
        $raw = & $azCmd.Source @azArgs 2>$null
        if ($LASTEXITCODE -eq 0 -and $raw) {
            $parsed = ($raw -join "`n") | ConvertFrom-Json
            if ($parsed.accessToken) {
                $exp = if ($parsed.expires_on) { [DateTimeOffset]::FromUnixTimeSeconds([long]$parsed.expires_on) } else { [DateTimeOffset]::UtcNow.AddMinutes(30) }
                $TokenCache.Cache[$Scope] = @{ Token = $parsed.accessToken; ExpiresOn = $exp }
                return $parsed.accessToken
            }
        }
    }

    throw (Protect-DroverLogText "Failed to acquire Azure access token for scope '$Scope'. Run Connect-AzAccount, 'az login', or pass -AccessToken.")
}

function Invoke-DroverRateLimit {
    param([hashtable]$Limiter)
    if ($Limiter.MaxRequests -le 0) { return }
    $windowTicks = [long]($Limiter.WindowSeconds * [System.Diagnostics.Stopwatch]::Frequency)
    while ($true) {
        $now = [System.Diagnostics.Stopwatch]::GetTimestamp()
        while ($Limiter.Timestamps.Count -gt 0 -and ($now - $Limiter.Timestamps.Peek()) -ge $windowTicks) {
            [void]$Limiter.Timestamps.Dequeue()
        }
        if ($Limiter.Timestamps.Count -lt $Limiter.MaxRequests) {
            $Limiter.Timestamps.Enqueue($now)
            return
        }
        $waitSec = [Math]::Max(0.02, [double]($windowTicks - ($now - $Limiter.Timestamps.Peek())) / [System.Diagnostics.Stopwatch]::Frequency)
        Start-Sleep -Milliseconds ([int]($waitSec * 1000))
    }
}

function Invoke-DroverHttp {
    param(
        [hashtable]$Client,
        [string]$Method,
        [string]$Url,
        [object]$Body = $null,
        [string]$Scope = $null,
        [switch]$IsWrite,
        [switch]$IsThreatIntel,
        [switch]$AllowNotFound,
        [switch]$NoLro,
        [hashtable]$StatusMeta = $null
    )

    if (-not $Scope) { $Scope = "$($Client.Target.ManagementEndpoint.TrimEnd('/'))/.default" }
    if ($IsThreatIntel) {
        $tiHost = if ($Client.Target.ManagementEndpoint -like '*usgov*') { 'https://api.ti.sentinel.azure.us' } elseif ($Client.Target.ManagementEndpoint -like '*china*') { 'https://api.ti.sentinel.azure.cn' } else { 'https://api.ti.sentinel.azure.com' }
        Test-DroverAllowedEndpoint -Url $Url -ExpectedEndpoint $tiHost
    }
    elseif ($Scope -like '*loganalytics*') {
        $laHost = if ($Client.Target.ManagementEndpoint -like '*usgov*') { 'https://api.loganalytics.us' } elseif ($Client.Target.ManagementEndpoint -like '*china*') { 'https://api.loganalytics.azure.cn' } else { 'https://api.loganalytics.io' }
        Test-DroverAllowedEndpoint -Url $Url -ExpectedEndpoint $laHost
    }
    elseif ($Scope -like '*management*') {
        Test-DroverAllowedEndpoint -Url $Url -ExpectedEndpoint $Client.Target.ManagementEndpoint
    }
    if ($IsThreatIntel) { Invoke-DroverRateLimit $Client.TiLimiter }
    elseif ($IsWrite) { Invoke-DroverRateLimit $Client.ArmLimiter }

    $jsonBody = if ($null -ne $Body) {
        if ($Body -is [string]) { $Body } else { $Body | ConvertTo-Json -Depth 30 -Compress }
    } else { $null }

    $maxRetries = 4
    $attempt = 0
    $refreshed401 = $false
    $forceRefreshNext = $false

    while ($true) {
        $token = Get-DroverAccessToken -TokenCache $Client.TokenCache -Scope $Scope -ForceRefresh:$forceRefreshNext
        $forceRefreshNext = $false
        $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant()), $Url)
        $req.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $token)
        $req.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
        $req.Headers.UserAgent.Add([System.Net.Http.Headers.ProductInfoHeaderValue]::new('Drover-PowerShell', $script:DroverVersion))
        if ($null -ne $jsonBody) {
            $req.Content = [System.Net.Http.StringContent]::new($jsonBody, [System.Text.Encoding]::UTF8, 'application/json')
        }

        try {
            $resp = $Client.HttpClient.SendAsync($req).GetAwaiter().GetResult()
            $code = [int]$resp.StatusCode
            $respText = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

            if ($code -eq 401 -and -not $refreshed401) {
                $refreshed401 = $true
                $forceRefreshNext = $true
                $resp.Dispose(); $req.Dispose()
                continue
            }

            if ($AllowNotFound -and $code -eq 404) {
                $resp.Dispose(); $req.Dispose()
                return $null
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

            if ($code -lt 200 -or $code -ge 300) {
                $resp.Dispose(); $req.Dispose()
                $detailMsg = $respText
                if (-not [string]::IsNullOrWhiteSpace($respText) -and $respText.TrimStart().StartsWith('{')) {
                    try {
                        $errDoc = ConvertFrom-DroverJson $respText
                        $innerErr = Get-DroverDictValue $errDoc @('error')
                        $errObj = if ($innerErr -is [System.Collections.IDictionary]) { $innerErr } else { $errDoc }
                        if ($errObj -is [System.Collections.IDictionary]) {
                            $armCode = [string](Get-DroverDictValue $errObj @('code') '')
                            $armMsg  = [string](Get-DroverDictValue $errObj @('message') '')
                            $subDetails = [System.Collections.Generic.List[string]]::new()
                            $rawDetails = Get-DroverDictValue $errObj @('details')
                            if ($rawDetails -is [System.Collections.IEnumerable] -and -not ($rawDetails -is [string])) {
                                foreach ($d in $rawDetails) {
                                    if ($d -is [System.Collections.IDictionary]) {
                                        $dc = [string](Get-DroverDictValue $d @('code') '')
                                        $dm = [string](Get-DroverDictValue $d @('message') '')
                                        if ($dc -or $dm) { $subDetails.Add($(if ($dc -and $dm) { "[$dc] $dm" } elseif ($dm) { $dm } else { $dc })) }
                                    }
                                }
                            }
                            if ($armCode -or $armMsg) {
                                $detailMsg = if ($armCode -and $armMsg) { "[$armCode] $armMsg" } elseif ($armMsg) { $armMsg } else { "[$armCode]" }
                                $inner = Get-DroverInnermostError (Get-DroverDictValue $errObj @('innererror'))
                                if ($inner -and $inner -cne $armMsg) { $detailMsg += " ($inner)" }
                                if ($subDetails.Count -gt 0) { $detailMsg += " (details: $($subDetails -join '; '))" }
                            }
                        }
                    } catch { }
                }
                $detailMsg = Protect-DroverSecretText $detailMsg
                if ($detailMsg.Length -gt 800) { $detailMsg = $detailMsg.Substring(0, 800) + '...' }
                $safeUrl = Protect-DroverSecretText $Url
                $hint = switch ($code) {
                    401 { " Hint: verify your Azure login (Connect-AzAccount / 'az login') or refresh the access token." }
                    403 { " Hint: verify RBAC permissions on the workspace (e.g. Microsoft Sentinel Contributor)." }
                    404 { " Hint: verify SubscriptionId, ResourceGroupName, WorkspaceName, and that Microsoft Sentinel is enabled." }
                    409 { if ($detailMsg -like '*recently deleted*') { " Hint: Sentinel does not accept the ID of a recently deleted rule, sometimes for days. Give the rule a new id, or try again later." } else { " Hint: resource modified concurrently (etag mismatch); re-run to refresh." } }
                    412 { " Hint: resource modified concurrently (etag mismatch); re-run to refresh." }
                    429 { " Hint: ARM/Sentinel throttled requests after retries; slow down or re-run." }
                    default { '' }
                }
                $ex = [System.InvalidOperationException]::new((Protect-DroverLogText "Sentinel API $Method $safeUrl failed (HTTP $code): $detailMsg$hint"))
                $ex.Data['StatusCode'] = $code
                $ex.Data['ResponseBody'] = $respText
                throw $ex
            }

            # LRO handling for 202 / Azure-AsyncOperation
            if ($null -ne $StatusMeta) { $StatusMeta['Code'] = $code }
            $asyncOp = if ($resp.Headers.Contains('Azure-AsyncOperation')) { ($resp.Headers.GetValues('Azure-AsyncOperation') | Select-Object -First 1 -Wait) } else { $null }
            $locHdr  = if ($code -eq 202 -and $resp.Headers.Location) { $resp.Headers.Location.ToString() } else { $null }
            if ($null -ne $StatusMeta) {
                if ($asyncOp) { $StatusMeta['NextPollUrl'] = $asyncOp }
                elseif ($locHdr) { $StatusMeta['NextPollUrl'] = $locHdr }
            }
            $resp.Dispose(); $req.Dispose()

            $parsedBody = $null
            if (-not [string]::IsNullOrWhiteSpace($respText)) {
                try {
                    $parsedBody = ConvertFrom-DroverJson $respText
                }
                catch {
                    $cleanResp = Protect-DroverSecretText $respText
                    $preview = if ($cleanResp.Length -le 240) { $cleanResp } else { $cleanResp.Substring(0, 240) + '...' }
                    $safeUrl = Protect-DroverSecretText $Url
                    throw [System.InvalidOperationException]::new((Protect-DroverLogText "Sentinel API $Method $safeUrl returned invalid JSON ($($_.Exception.Message)): $preview"), $_.Exception)
                }
            }
            $bodyStatus = ''
            if ($parsedBody -is [System.Collections.IDictionary]) {
                $bodyStatus = [string](Get-DroverDictValue $parsedBody @('status') '')
                if ([string]::IsNullOrWhiteSpace($bodyStatus)) {
                    $bProps = Get-DroverDictValue $parsedBody @('properties')
                    if ($bProps -is [System.Collections.IDictionary]) { $bodyStatus = [string](Get-DroverDictValue $bProps @('provisioningState') '') }
                }
            }
            $isInProgress = $bodyStatus -in @('Accepted', 'Running', 'InProgress', 'Creating', 'Updating')

            if (-not $NoLro -and (($code -eq 202 -and ($asyncOp -or $locHdr)) -or ($asyncOp -and $isInProgress))) {
                $pollUrl = if ($asyncOp) { $asyncOp } else { $locHdr }
                if ($pollUrl.StartsWith('/') -and -not $pollUrl.StartsWith('//')) {
                    $pollUrl = "$($Client.Target.ManagementEndpoint.TrimEnd('/'))$pollUrl"
                }
                $deadline = [DateTimeOffset]::UtcNow.AddMinutes(15)
                while ([DateTimeOffset]::UtcNow -lt $deadline) {
                    Start-Sleep -Seconds 2
                    $pollMeta = @{ Code = 0 }
                    $pollRes = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $pollUrl -Scope $Scope -NoLro -StatusMeta $pollMeta
                    if ($pollMeta['NextPollUrl']) {
                        $cand = [string]$pollMeta['NextPollUrl']
                        $pollUrl = if ($cand.StartsWith('/') -and -not $cand.StartsWith('//')) { "$($Client.Target.ManagementEndpoint.TrimEnd('/'))$cand" } else { $cand }
                    }
                    if ($pollMeta['Code'] -eq 202) { continue }
                    $st = ''
                    if ($pollRes -is [System.Collections.IDictionary]) {
                        $st = [string](Get-DroverDictValue $pollRes @('status') '')
                        if ([string]::IsNullOrWhiteSpace($st)) {
                            $pProps = Get-DroverDictValue $pollRes @('properties')
                            if ($pProps -is [System.Collections.IDictionary]) { $st = [string](Get-DroverDictValue $pProps @('provisioningState') '') }
                        }
                    }
                    if ([string]::IsNullOrWhiteSpace($st) -or $st -in @('Succeeded', 'Completed', 'Deleted')) { return $pollRes }
                    if ($st -in @('Failed', 'Canceled', 'Cancelled')) {
                        $why = Get-DroverDictValue $pollRes @('error')
                        if ($null -eq $why) { $why = Get-DroverDictValue (Get-DroverDictValue $pollRes @('properties')) @('error') }
                        # The useful part is usually the innermost detail
                        $reasons = @(); $node = $why
                        while ($node -is [System.Collections.IDictionary]) { $reasons += "[$(Get-DroverDictValue $node @('code') '')] $(Get-DroverDictValue $node @('message') '')"; $node = @(Get-DroverDictList $node @('details') | ForEach-Object { $_ }) | Select-Object -First 1 -Wait }
                        throw (Protect-DroverLogText "LRO operation $pollUrl ended with status '$st'$(if ($reasons.Count -gt 0) { ": $($reasons -join ' > ')" }).")
                    }
                }
                throw (Protect-DroverLogText "Timed out waiting for LRO '$pollUrl'.")
            }

            return $parsedBody
        }
        catch [System.Net.Http.HttpRequestException], [System.Threading.Tasks.TaskCanceledException] {
            # A timeout arrives as a cancelled task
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

function Get-DroverInnermostError {
    # The message that says what is wrong; the ones around it only say that something is
    param([object]$ErrorNode)
    $message = ''
    while ($ErrorNode -is [System.Collections.IDictionary]) {
        $own = [string](Get-DroverDictValue $ErrorNode @('message') '')
        if ($own) { $message = $own }
        $details = Get-DroverDictList $ErrorNode @('details')
        $inner = Get-DroverDictValue $ErrorNode @('innererror')
        $ErrorNode = if ($inner) { $inner } elseif ($details.Count -gt 0) { $details[0] } else { $null }
    }
    return $message
}

function Invoke-DroverArmPagedList {
    # With -AllowNotFound, a list that does not exist is an empty one
    param([hashtable]$Client, [string]$Url, [switch]$AllowNotFound)
    $all = [System.Collections.Generic.List[object]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $next = $Url
    $pages = 0
    while (-not [string]::IsNullOrWhiteSpace($next)) {
        if ($next.StartsWith('/') -and -not $next.StartsWith('//') -and $Client.Target -and $Client.Target.ManagementEndpoint) {
            $next = $Client.Target.ManagementEndpoint.TrimEnd('/') + $next
        }
        if (-not $visited.Add($next)) { throw (Protect-DroverLogText "The list at '$Url' could not be read in full: the service sent a link to a page that was already read. Nothing was done with the part that was read. Try again.") }
        # Acting on part of a list could duplicate or miss content
        if ($pages -ge 1000) { throw (Protect-DroverLogText "The list at '$Url' has more than 1000 pages, so it could not be read in full. Nothing was done with the part that was read.") }
        $pages++
        $answer = @{ Code = 0 } # stays 0 when the list does not exist
        $page = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $next -AllowNotFound:($AllowNotFound -and $pages -eq 1) -StatusMeta $answer
        if ($null -eq $page -and $AllowNotFound -and $pages -eq 1 -and $answer.Code -eq 0) { break }
        # An empty answer is not an empty list
        if ($page -isnot [System.Collections.IDictionary]) { throw (Protect-DroverLogText "The list at '$Url' could not be read in full: page $pages came back empty. Nothing was done with the part that was read. Try again.") }
        if ($page -and $page.Contains('value') -and $page['value']) {
            foreach ($item in $page['value']) { $all.Add($item) }
        }
        $next = if ($page -and $page.Contains('nextLink')) { [string]$page['nextLink'] } else { $null }
    }
    return ,$all.ToArray()
}

function Build-DroverThreatIntelUploadPayload {
    param(
        [object[]]$Indicators,
        [string]$SourceSystem = $null
    )
    $stix = [System.Collections.Generic.List[object]]::new()
    $resolvedSource = $SourceSystem
    foreach ($ind in @($Indicators)) {
        if ($null -eq $ind) { continue }
        $indSrc = [string](Get-DroverDictValue $ind @('Source') '')
        if ([string]::IsNullOrWhiteSpace($resolvedSource) -and -not [string]::IsNullOrWhiteSpace($indSrc)) { $resolvedSource = $indSrc }
        $pat = [string](Get-DroverDictValue $ind @('Pattern') '')
        $stixId = [string](Get-DroverDictValue $ind @('StixId', 'Id') '')
        if ([string]::IsNullOrWhiteSpace($stixId) -or -not ($stixId -match '^indicator--[0-9a-fA-F]{8}-')) {
            $stixId = "indicator--$((Get-DroverDeterministicGuid "ti:$pat").ToString('D'))"
        }
        $vfObj = Get-DroverDictValue $ind @('ValidFrom')
        $vf = if ($vfObj -is [DateTimeOffset]) { $vfObj.UtcDateTime.ToString('o') } elseif ($vfObj -is [DateTime]) { $vfObj.ToUniversalTime().ToString('o') } else { [DateTimeOffset]::UtcNow.ToString('o') }
        $vuObj = Get-DroverDictValue $ind @('ValidUntil')
        $vu = if ($vuObj -is [DateTimeOffset]) { $vuObj.UtcDateTime.ToString('o') } elseif ($vuObj -is [DateTime]) { $vuObj.ToUniversalTime().ToString('o') } else { $null }
        $rawConf = Get-DroverDictValue $ind @('Confidence') 75
        $conf = [Math]::Max(0, [Math]::Min(100, [int]$rawConf))
        $indTypes = ConvertTo-DroverStringList (Get-DroverDictValue $ind @('IndicatorTypes'))
        if ($indTypes.Count -eq 0) { $indTypes = @('malicious-activity') }
        $labels = @(ConvertTo-DroverStringList (Get-DroverDictValue $ind @('Labels')) | ForEach-Object { $_ } | Select-Object -Unique)
        $created = ConvertTo-DroverUtcTime (Get-DroverDictValue $ind @('Created'))
        $modified = ConvertTo-DroverUtcTime (Get-DroverDictValue $ind @('Modified'))
        $item = [ordered]@{
            id              = $stixId
            type            = 'indicator'
            spec_version    = '2.1'
            created         = if ($created) { $created.UtcDateTime.ToString('o') } else { $vf }
            modified        = if ($modified) { $modified.UtcDateTime.ToString('o') } elseif ($created) { $created.UtcDateTime.ToString('o') } else { $vf }
            name            = [string](Get-DroverDictValue $ind @('Name', 'RawValue') $pat)
            description     = [string](Get-DroverDictValue $ind @('Description') '')
            pattern         = $pat
            pattern_type    = [string](Get-DroverDictValue $ind @('PatternType') 'stix')
            valid_from      = $vf
            confidence      = $conf
            revoked         = (ConvertTo-DroverBool (Get-DroverDictValue $ind @('Revoked') $false) $false)
            indicator_types = $indTypes
            labels          = $labels
        }
        if ($vu) { $item['valid_until'] = $vu }
        $markings = [System.Collections.Generic.List[string]]::new()
        foreach ($m in (ConvertTo-DroverStringList (Get-DroverDictValue $ind @('ObjectMarkingRefs')))) { [void]$markings.Add($m) }
        $tlpRef = Resolve-DroverTlpMarkingRef ([string](Get-DroverDictValue $ind @('TlpLevel') ''))
        if ($tlpRef -and -not ($markings -contains $tlpRef)) { [void]$markings.Add($tlpRef) }
        if ($markings.Count -gt 0) { $item['object_marking_refs'] = $markings.ToArray() }
        $stix.Add($item)
    }
    return [ordered]@{
        sourcesystem = if ([string]::IsNullOrWhiteSpace($resolvedSource)) { 'Drover' } else { $resolvedSource }
        stixobjects  = $stix.ToArray()
    }
}

function Build-DroverAnalyticRulePayload {
    param([object]$Rule)
    $kind = if ([string]::IsNullOrWhiteSpace($Rule.Kind)) { 'Scheduled' } else { $Rule.Kind }
    $props = [ordered]@{
        displayName = $Rule.DisplayName
        description = Get-DroverCoalesce $Rule.Description ''
        enabled     = [bool]$Rule.Enabled
    }

    if ($kind -ieq 'MicrosoftSecurityIncidentCreation') {
        $props['productFilter'] = $Rule.ProductFilter
        if ($Rule.SeveritiesFilter -and $Rule.SeveritiesFilter.Count -gt 0) { $props['severitiesFilter'] = @($Rule.SeveritiesFilter | ForEach-Object { Normalize-DroverSeverity $_ }) }
        if ($Rule.DisplayNamesFilter -and $Rule.DisplayNamesFilter.Count -gt 0) { $props['displayNamesFilter'] = @($Rule.DisplayNamesFilter) }
        if ($Rule.DisplayNamesExcludeFilter -and $Rule.DisplayNamesExcludeFilter.Count -gt 0) { $props['displayNamesExcludeFilter'] = @($Rule.DisplayNamesExcludeFilter) }
    }
    else {
        $props['severity']            = Normalize-DroverSeverity $Rule.Severity
        $props['suppressionDuration'] = ConvertTo-DroverIsoDuration $Rule.SuppressionDuration 'PT5H'
        $props['suppressionEnabled']  = [bool]$Rule.SuppressionEnabled
        if ($Rule.IncidentConfiguration) {
            $ic = $Rule.IncidentConfiguration
            $gc = Get-DroverDictValue $ic @('GroupingConfiguration')
            $props['incidentConfiguration'] = [ordered]@{
                createIncident        = ConvertTo-DroverBool (Get-DroverDictValue $ic @('CreateIncident')) $true
                groupingConfiguration = [ordered]@{
                    enabled              = ConvertTo-DroverBool (Get-DroverDictValue $gc @('Enabled')) $false
                    reopenClosedIncident = ConvertTo-DroverBool (Get-DroverDictValue $gc @('ReopenClosedIncident')) $false
                    lookbackDuration     = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $gc @('LookbackDuration') 'PT5H')) 'PT5H'
                    matchingMethod       = [string](Get-DroverDictValue $gc @('MatchingMethod') 'AllEntities')
                    groupByEntities      = (ConvertTo-DroverStringList (Get-DroverDictValue $gc @('GroupByEntities')))
                    groupByAlertDetails  = (ConvertTo-DroverStringList (Get-DroverDictValue $gc @('GroupByAlertDetails')))
                    groupByCustomDetails = (ConvertTo-DroverStringList (Get-DroverDictValue $gc @('GroupByCustomDetails')))
                }
            }
        }
    }

    if ($kind -ieq 'Scheduled') {
        $props['query']                 = $Rule.Query
        $props['queryFrequency']        = ConvertTo-DroverIsoDuration $Rule.QueryFrequency 'PT1H'
        $props['queryPeriod']           = ConvertTo-DroverIsoDuration $Rule.QueryPeriod 'PT1H'
        $props['triggerOperator']       = Normalize-DroverTriggerOperator $Rule.TriggerOperator
        $props['triggerThreshold']      = [int]$Rule.TriggerThreshold
        $props['eventGroupingSettings'] = [ordered]@{ aggregationKind = if ($Rule.EventGroupingAggregationKind) { $Rule.EventGroupingAggregationKind } else { 'SingleAlert' } }
    }
    elseif ($kind -ieq 'NRT') {
        $props['query']                 = $Rule.Query
        $props['eventGroupingSettings'] = [ordered]@{ aggregationKind = if ($Rule.EventGroupingAggregationKind) { $Rule.EventGroupingAggregationKind } else { 'SingleAlert' } }
    }

    if ($Rule.Tactics -and $Rule.Tactics.Count -gt 0) { $props['tactics'] = @($Rule.Tactics) }
    $techs = [System.Collections.Generic.List[string]]::new()
    $subs  = [System.Collections.Generic.List[string]]::new()
    # Sentinel wants the parent technique alongside every sub-technique
    foreach ($t in @($Rule.SubTechniques) + @($Rule.Techniques)) {
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        $t = $t.Trim().ToUpperInvariant()
        $parent = $t.Split('.')[0]
        if ($t.Contains('.') -and -not $subs.Contains($t)) { $subs.Add($t) }
        if (-not $techs.Contains($parent)) { $techs.Add($parent) }
    }
    if ($techs.Count -gt 0) { $props['techniques'] = $techs.ToArray() }
    if ($subs.Count -gt 0)  { $props['subTechniques'] = $subs.ToArray() }
    if ($Rule.EntityMappings -and $Rule.EntityMappings.Count -gt 0) { $props['entityMappings'] = @($Rule.EntityMappings) }
    if ($Rule.CustomDetails -and $Rule.CustomDetails.Count -gt 0)   { $props['customDetails'] = $Rule.CustomDetails }
    if ($Rule.AlertDetailsOverride) { $props['alertDetailsOverride'] = $Rule.AlertDetailsOverride }
    if (-not [string]::IsNullOrWhiteSpace($Rule.AlertRuleTemplateName)) {
        $props['alertRuleTemplateName'] = $Rule.AlertRuleTemplateName
        if (-not [string]::IsNullOrWhiteSpace($Rule.TemplateVersion)) { $props['templateVersion'] = $Rule.TemplateVersion }
    }

    return [ordered]@{ kind = $kind; properties = $props }
}

function New-DroverNoRedirectHttpClient {
    param([int]$TimeoutSeconds = 120)
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler, $true)
    $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    return $client
}

function New-DroverRestClient {
    param(
        [PSCustomObject]$Target,
        [string]$StaticToken = $null,
        [string]$TenantId = $null
    )
    $http = New-DroverNoRedirectHttpClient -TimeoutSeconds 120
    $authHost = Resolve-DroverAuthorityHost $Target.ManagementEndpoint
    @{
        Kind       = 'Rest'
        Target     = $Target
        HttpClient = $http
        TokenCache = New-DroverTokenCache -StaticToken $StaticToken -SubscriptionId $Target.SubscriptionId -TenantId $TenantId -AuthorityHost $authHost
        ArmLimiter = @{ MaxRequests = 200; WindowSeconds = 60; Timestamps = [System.Collections.Generic.Queue[long]]::new() }
        TiLimiter  = @{ MaxRequests = 95;  WindowSeconds = 60; Timestamps = [System.Collections.Generic.Queue[long]]::new() }
    }
}

function New-DroverInMemoryClient {
    param(
        [string]$SubscriptionId = '00000000-0000-0000-0000-000000000001',
        [string]$ResourceGroupName = 'rg-mock',
        [string]$WorkspaceName = 'ws-mock',
        [string]$Location = 'australiaeast'
    )
    $target = New-DroverWorkspaceTarget -SubscriptionId $SubscriptionId -ResourceGroupName $ResourceGroupName -WorkspaceName $WorkspaceName -Location $Location
    $target.WorkspaceId = (Get-DroverDeterministicGuid "ws:$WorkspaceName").ToString('D')
    [PSCustomObject]@{
        PSTypeName            = 'Drover.MockClient'
        Kind                  = 'Mock'
        Target                = $target
        AnalyticRules         = [System.Collections.Generic.List[object]]::new()
        HuntingQueries        = [System.Collections.Generic.List[object]]::new()
        Parsers               = [System.Collections.Generic.List[object]]::new()
        Watchlists            = [System.Collections.Generic.List[object]]::new()
        WatchlistItems        = @{}
        AutomationRules       = [System.Collections.Generic.List[object]]::new()
        Workbooks             = [System.Collections.Generic.List[object]]::new()
        ThreatIntelIndicators = [System.Collections.Generic.List[object]]::new()
        InstalledPackages     = [System.Collections.Generic.List[object]]::new()
        ContentHubCatalog     = [System.Collections.Generic.List[object]]::new()
        ContentTemplates      = [System.Collections.Generic.List[object]]::new()
        Tables                = [System.Collections.Generic.List[object]]::new()
        WriteCalls            = [System.Collections.Generic.List[string]]::new()
        FailOnDisplayNames    = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        QueryHandler          = $null
        SchemaCache           = $null
        RawResources          = @{}
    }
}

function Get-DroverRequiredClient {
    if (-not $script:DroverSession.Client) {
        throw 'Not connected to a Microsoft Sentinel workspace. Run Connect-DroverSentinel first.'
    }
    return $script:DroverSession.Client
}

function Get-DroverSavedSearchTags {
    <# Reads the description, tactics, techniques, author and other details that saved searches keep in their tags. #>
    param([object]$Tags)
    $info = @{ Description = ''; Tactics = @(); Techniques = @(); Author = $null; Tags = [ordered]@{} }
    foreach ($tag in @($Tags)) {
        $value = [string](Get-DroverDictValue $tag @('value') '')
        $name = [string](Get-DroverDictValue $tag @('name') '')
        switch ($name) {
            'description' { $info.Description = $value }
            'tactics'     { $info.Tactics = @($value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            'techniques'  { $info.Techniques = @($value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            'createdBy'   { $info.Author = $value }
            default       { if ($name.Trim()) { $info.Tags[$name] = $value } }
        }
    }
    return $info
}

function Build-DroverSavedSearchTags {
    param([string]$Description, [string[]]$Tactics = @(), [string[]]$Techniques = @(), [string]$Author = '', [object]$Tags = $null)
    $values = [ordered]@{
        description = $Description
        tactics     = @($Tactics | Where-Object { $_ }) -join ','
        techniques  = @($Techniques | Where-Object { $_ } | ForEach-Object { $_.Trim().ToUpperInvariant().Split('.')[0] } | Select-Object -Unique) -join ','
        createdBy   = $Author
    }
    if ($Tags -is [System.Collections.IDictionary]) { foreach ($k in ($Tags.Keys | Sort-Object)) { $values[[string]$k] = if ($Tags[$k] -is [bool]) { ([string]$Tags[$k]).ToLowerInvariant() } else { [string]$Tags[$k] } } }
    return , @(foreach ($name in $values.Keys) {
        $v = [string]$values[$name]
        if ($v) { [ordered]@{ name = $name; value = (Limit-DroverTagValue $v) } }
    })
}

function Limit-DroverTagValue {
    <# Log Analytics limits tag values to 256 characters. Cuts between words, in the same place as the CLI. #>
    param([string]$Value)
    if ($Value.Length -le 256) { return $Value }
    $slice = $Value.Substring(0, 255)
    $space = $slice.LastIndexOf(' ')
    if ($space -gt 127) { $slice = $slice.Substring(0, $space).TrimEnd(' ', ',', ';', ':', '(') }
    return "$slice$([char]0x2026)"
}

function Merge-DroverAlertDynamicProperties {
    <#
    Carries over alert properties set in the portal when the rule being sent does not mention them. They sit inside
    alertDetailsOverride, which is copied first because it can be the rule's own object.
    #>
    param([object]$Live, [System.Collections.IDictionary]$Desired)
    $kept = Get-DroverDictList (Get-DroverDictValue $Live @('alertDetailsOverride')) @('alertDynamicProperties')
    if ($kept.Count -eq 0) { return }
    $copy = [ordered]@{}
    $override = Get-DroverDictValue $Desired @('alertDetailsOverride')
    if ($override -is [System.Collections.IDictionary]) { foreach ($k in $override.Keys) { $copy[$k] = $override[$k] } }
    elseif ($null -ne $override) { foreach ($p in $override.PSObject.Properties) { $copy[$p.Name] = $p.Value } }
    if ($copy.Contains('alertDynamicProperties') -and $null -ne $copy['alertDynamicProperties']) { return }
    $copy['alertDynamicProperties'] = $kept
    $Desired['alertDetailsOverride'] = $copy
}

function Build-DroverHuntingQueryPayload {
    param([object]$Hunt)
    return [ordered]@{
        etag       = '*'
        properties = [ordered]@{
            category    = 'Hunting Queries' # Sentinel only treats a saved search in this category as a hunting query
            displayName = $Hunt.DisplayName
            query       = $Hunt.Query
            version     = 2
            tags        = Build-DroverSavedSearchTags -Description $Hunt.Description -Tactics $Hunt.Tactics -Techniques $Hunt.Techniques -Author ([string](Get-DroverDictValue $Hunt @('Author') '')) -Tags (Get-DroverDictValue $Hunt @('Tags'))
        }
    }
}

function Build-DroverParserPayload {
    param([object]$Parser, [string]$LiveCategory = '')
    $props = [ordered]@{
        category      = if ($Parser.Category) { $Parser.Category } elseif ($LiveCategory) { $LiveCategory } else { 'ASIM Parsers' }
        displayName   = if ($Parser.DisplayName) { $Parser.DisplayName } else { $Parser.FunctionAlias }
        functionAlias = $Parser.FunctionAlias
        query         = $Parser.Query
        version       = 2
    }
    if ($Parser.FunctionParameters) { $props['functionParameters'] = $Parser.FunctionParameters }
    $tags = Build-DroverSavedSearchTags -Description ([string](Get-DroverDictValue $Parser @('Description') ''))
    if ($tags.Count -gt 0) { $props['tags'] = $tags }
    return [ordered]@{ etag = '*'; properties = $props }
}

function Get-DroverWatchlistRowPlan {
    <#
    Pairs the rows a watchlist should hold with the live ones. Returns Puts (Index into Desired, and the item Id to write to) and
    Deletes (item IDs). Search key values can repeat, so rows pair one to one: identical rows first, then a changed row with a
    live one that has the same key, and only then are new items added. Same rules as the CLI.
    #>
    param([string]$Alias, [string]$SearchKey, [object[]]$Desired, [object[]]$Live)
    $read = {
        param($Row)
        $cells = @(foreach ($n in @($Row.Keys)) { $value = ([string]$Row[$n]).Trim(); if ($value) { "$(([string]$n).ToLowerInvariant())=$value" } }) | Sort-Object -CaseSensitive
        @{ Key = ([string](Get-DroverDictValue $Row @($SearchKey) '')).Trim(); Content = @($cells) -join [char]0x1F; Used = $false }
    }
    $have = @(foreach ($item in $Live) {
        $values = Get-DroverDictValue (Get-DroverDictValue $item @('properties')) @('itemsKeyValue')
        $id = [string](Get-DroverDictValue $item @('name') '')
        if ($id -and $values -is [System.Collections.IDictionary]) { $r = & $read $values; $r.Id = $id; $r }
    })
    $byContent = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal); $byKey = @{}
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($h in $have) {
        [void]$ids.Add($h.Id)
        if (-not $byContent.ContainsKey($h.Content)) { $byContent[$h.Content] = [System.Collections.Generic.Queue[object]]::new() }
        $byContent[$h.Content].Enqueue($h)
        if ($h.Key) { if (-not $byKey.ContainsKey($h.Key)) { $byKey[$h.Key] = [System.Collections.Generic.Queue[object]]::new() }; $byKey[$h.Key].Enqueue($h) }
    }
    $pending = @(for ($i = 0; $i -lt $Desired.Count; $i++) {
        $w = & $read $Desired[$i]; $w.Index = $i
        if ($byContent.ContainsKey($w.Content) -and $byContent[$w.Content].Count -gt 0) { $byContent[$w.Content].Dequeue().Used = $true } else { $w }
    })
    $puts = @(foreach ($w in $pending) {
        $target = $null
        if ($w.Key -and $byKey.ContainsKey($w.Key)) { while (-not $target -and $byKey[$w.Key].Count -gt 0) { $next = $byKey[$w.Key].Dequeue(); if (-not $next.Used) { $target = $next } } }
        if ($target) { $target.Used = $true; [PSCustomObject]@{ Index = $w.Index; Id = $target.Id }; continue }
        $seed = "watchlist:${Alias}:$(if ($w.Key) { $w.Key } else { $w.Content })"
        $id = (Get-DroverDeterministicGuid $seed).ToString('D')
        for ($n = 2; -not $ids.Add($id); $n++) { $id = (Get-DroverDeterministicGuid "$seed#$n").ToString('D') }
        [PSCustomObject]@{ Index = $w.Index; Id = $id }
    })
    return [PSCustomObject]@{ Puts = $puts; Deletes = @($have | Where-Object { -not $_.Used } | ForEach-Object { $_.Id }) }
}

function ConvertTo-DroverAutomationRulePayload {
    <#
    Builds the ARM body for an automation rule. Conditions and actions may use Drover's short form (propertyName, labels,
    taskTitle, ...) or the full ARM form (conditionProperties, actionConfiguration); the full form passes through unchanged.
    #>
    param([object]$Rule)

    $conditions = [System.Collections.Generic.List[object]]::new()
    foreach ($c in (Get-DroverDictList $Rule @('Conditions'))) {
        $rawJson = [string](Get-DroverDictValue $c @('rawJson') '')
        $type = [string](Get-DroverDictValue $c @('conditionType') '')
        if (-not [string]::IsNullOrWhiteSpace($rawJson)) {
            $parsed = ConvertFrom-DroverJson $rawJson
            if (-not ($parsed -is [System.Collections.IDictionary])) { throw (Protect-DroverLogText "Automation rule '$($Rule.DisplayName)' condition rawJson must be a JSON object.") }
            $conditions.Add($parsed)
        }
        elseif ($null -ne (Get-DroverDictValue $c @('conditionProperties'))) {
            $conditions.Add([ordered]@{
                conditionType       = if ($type) { $type } else { 'Property' }
                conditionProperties = Get-DroverDictValue $c @('conditionProperties')
            })
        }
        elseif ($type -eq 'PropertyArrayChanged') {
            # The API calls the list that was added to 'arrayType'
            $conditions.Add([ordered]@{
                conditionType       = 'PropertyArrayChanged'
                conditionProperties = [ordered]@{ arrayType = [string](Get-DroverDictValue $c @('propertyName', 'arrayType') ''); changeType = [string](Get-DroverDictValue $c @('changeType') 'Added') }
            })
        }
        elseif ($type -and $type -notin 'Property', 'PropertyChanged') { $conditions.Add($c) }
        else {
            $props = [ordered]@{ propertyName = [string](Get-DroverDictValue $c @('propertyName') '') }
            $changeType = [string](Get-DroverDictValue $c @('changeType') '')
            if ($changeType) { $props['changeType'] = $changeType }
            $props['operator'] = [string](Get-DroverDictValue $c @('operator') 'Contains')
            $props['propertyValues'] = @(ConvertTo-DroverStringList (Get-DroverDictValue $c @('propertyValues')) | ForEach-Object { $_ })
            $conditions.Add([ordered]@{ conditionType = if ($type) { $type } else { 'Property' }; conditionProperties = $props })
        }
    }

    $actions = [System.Collections.Generic.List[object]]::new()
    foreach ($a in (Get-DroverDictList $Rule @('Actions'))) {
        $type = [string](Get-DroverDictValue $a @('actionType') 'ModifyProperties')
        $config = Get-DroverDictValue $a @('actionConfiguration')
        if ($null -eq $config) {
            $config = [ordered]@{}
            $copy = {
                param([string]$Name, [string]$As = $Name)
                $v = [string](Get-DroverDictValue $a @($Name) '')
                if (-not [string]::IsNullOrWhiteSpace($v)) { $config[$As] = $v }
            }
            switch ($type) {
                'ModifyProperties' {
                    foreach ($n in 'severity', 'status', 'classification', 'classificationReason', 'classificationComment') { & $copy $n }
                    $labels = @(ConvertTo-DroverStringList (Get-DroverDictValue $a @('labels')) | ForEach-Object { $_ })
                    if ($labels.Count -gt 0) { $config['labels'] = @($labels | ForEach-Object { [ordered]@{ labelName = $_; labelType = 'User' } }) }
                    $owner = [string](Get-DroverDictValue $a @('ownerObjectId') '')
                    if ($owner) { $config['owner'] = [ordered]@{ objectId = $owner } }
                }
                'RunPlaybook' { & $copy 'logicAppResourceId'; & $copy 'tenantId' }
                'AddIncidentTask' {
                    $config['title'] = [string](Get-DroverDictValue $a @('taskTitle') 'Automated Task')
                    $config['description'] = [string](Get-DroverDictValue $a @('taskDescription') '')
                }
            }
        }
        $actions.Add([ordered]@{ order = [int](Get-DroverDictValue $a @('order') 1); actionType = $type; actionConfiguration = $config })
    }

    $logic = [ordered]@{
        isEnabled    = [bool]$Rule.Enabled
        triggersOn   = $Rule.TriggersOn
        triggersWhen = $Rule.TriggersWhen
        conditions   = $conditions.ToArray()
    }
    $expires = Get-DroverDictValue $Rule @('ExpirationTimeUtc')
    if ($null -ne $expires -and -not [string]::IsNullOrWhiteSpace([string]$expires)) {
        $when = [DateTimeOffset]::MinValue
        $text = if ($expires -is [IFormattable]) { $expires.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture) } else { [string]$expires }
        if (-not [DateTimeOffset]::TryParse($text, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) {
            throw (Protect-DroverLogText "Automation rule '$($Rule.DisplayName)' has an invalid expirationTimeUtc '$expires' (expected ISO-8601, for example 2027-01-31T00:00:00Z).")
        }
        $logic['expirationTimeUtc'] = $when.UtcDateTime.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    return @{
        properties = [ordered]@{
            displayName     = $Rule.DisplayName
            order           = [int]$Rule.Order
            triggeringLogic = $logic
            actions         = @($actions | Sort-Object { $_['order'] })
        }
    }
}

function Test-DroverResourceExists {
    <# Whether a resource is live under this name and, when one is given, this title #>
    param([object]$Client, [string]$Kind, [string]$Id, [string]$Title = '')
    $t = $Client.Target
    if ($Client.Kind -eq 'Mock') {
        $live = switch ($Kind) { 'AnalyticRule' { $Client.AnalyticRules } 'AutomationRule' { $Client.AutomationRules } 'HuntingQuery' { $Client.HuntingQueries } 'KqlParser' { $Client.Parsers } 'Workbook' { $Client.Workbooks } }
        return @($live | Where-Object { (Get-DroverLiveResourceId $_ $Kind) -ieq $Id -and (-not $Title -or $_.DisplayName -ceq $Title) }).Count -gt 0
    }
    $name = [Uri]::EscapeDataString($Id)
    $url = switch ($Kind) {
        'AnalyticRule'   { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/${name}?api-version=$($t.SecurityInsightsPreviewApiVersion)" }
        'AutomationRule' { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules/${name}?api-version=$($t.SecurityInsightsApiVersion)" }
        'Workbook'       { "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks/${name}?api-version=$($t.WorkbooksApiVersion)" }
        default          { "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches/${name}?api-version=$($t.OperationalInsightsApiVersion)" }
    }
    $found = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $url -AllowNotFound
    return $null -ne $found -and (-not $Title -or [string](Get-DroverDictValue (Get-DroverDictValue $found @('properties')) @('displayName') '') -ceq $Title)
}

function Get-DroverWorkspaceLocation {
    <# The Azure region of the workspace, read once when it was not given #>
    param([object]$Client)
    $t = $Client.Target
    if (-not $t.Location) {
        $workspace = Invoke-DroverHttp -Client $Client -Method 'GET' -Url "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)?api-version=$($t.OperationalInsightsApiVersion)" -AllowNotFound
        $t.Location = [string](Get-DroverDictValue $workspace @('location') 'eastus')
    }
    return $t.Location
}

function Resolve-DroverUpsertId {
    <#
    Picks the resource name to write to. Content deployed under a legacy name keeps it, so upgrading never creates a second copy.
    A failed lookup throws rather than risk a duplicate.
    #>
    param([object]$Client, [object]$Item, [string]$Kind)
    $workspace = Build-DroverWorkspaceKey $Client.Target
    $mark = Get-DroverDictValue $Item @('DeployedAs')
    if ($mark -and $mark.Workspace -eq $workspace) { return $mark.Id }
    $ids = Get-DroverResourceIds -Item $Item -Kind $Kind
    $id = $ids.Current
    if ($ids.Legacy.Count -gt 0 -and -not (Test-DroverResourceExists $Client $Kind $ids.Current)) {
        foreach ($old in $ids.Legacy) { if (Test-DroverResourceExists $Client $Kind $old $(if ($ids.Shared -contains $old) { $Item.DisplayName } else { '' })) { $id = $old; break } }
    }
    Set-DroverDeployedId -Item $Item -Workspace $workspace -Id $id
    return $id
}

function Resolve-DroverImportId {
    <# The name an import cmdlet will write to, looked up when connected so -WhatIf and results show the real one. #>
    param([object]$Item, [string]$Kind)
    if ($script:DroverSession.Client) {
        try { return Resolve-DroverUpsertId -Client $script:DroverSession.Client -Item $Item -Kind $Kind }
        catch { Write-DroverVerbose "Could not look up the deployed ID for '$($Item.DisplayName)': $($_.Exception.Message)" }
    }
    return Resolve-DroverResourceId -Item $Item -Kind $Kind
}

function Add-DroverLiveMarks {
    <# Marks resources read from a workspace with the exact name they were read under. #>
    param([object]$Client, [object[]]$Items = @())
    $workspace = Build-DroverWorkspaceKey $Client.Target
    foreach ($item in $Items) {
        if ($null -eq $item) { continue }
        $id = ([string](Get-DroverDictValue $item @('Id') '')).Trim()
        if ($id) { Set-DroverDeployedId -Item $item -Workspace $workspace -Id $id }
        $item
    }
}

function Invoke-DroverClient {
    [CmdletBinding()]
    param(
        [object]$Client,
        [string]$Action,
        [hashtable]$Payload = @{},
        [switch]$CaptureError
    )

    $t = $Client.Target
    $isMock = ($Client.Kind -eq 'Mock')

    switch ($Action) {
        'ListAnalyticRules' {
            if ($isMock) { return @(Add-DroverLiveMarks $Client $Client.AnalyticRules.ToArray()) }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules?api-version=$($t.SecurityInsightsPreviewApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $raw) {
                $parsed = ConvertFrom-DroverArmAnalyticRule -ArmObject $o -DefaultEnabled $false
                if ($parsed) { $out.Add($parsed) }
            }
            return @(Add-DroverLiveMarks $Client $out.ToArray())
        }
        'UpsertAnalyticRule' {
            $rule = $Payload.Rule
            $id = Resolve-DroverUpsertId $Client $rule 'AnalyticRule'
            if ($isMock) {
                if ($Client.FailOnDisplayNames.Contains($rule.DisplayName)) {
                    $ex = [System.InvalidOperationException]::new((Protect-DroverLogText "Simulated Sentinel API rejection for analytic rule '$($rule.DisplayName)'."))
                    if ($CaptureError) { return @{ Succeeded = $false; Exception = $ex } }
                    throw $ex
                }
                $Client.WriteCalls.Add("AnalyticRule:$($rule.DisplayName)")
                $rule.Id = $id
                for ($i = 0; $i -lt $Client.AnalyticRules.Count; $i++) {
                    if ((Get-DroverLiveResourceId $Client.AnalyticRules[$i] 'AnalyticRule') -ieq $id) {
                        $Client.AnalyticRules[$i] = $rule
                        if ($CaptureError) { return @{ Succeeded = $true; Exception = $null } }
                        return
                    }
                }
                $Client.AnalyticRules.Add($rule)
                if ($CaptureError) { return @{ Succeeded = $true; Exception = $null } }
                return
            }
            $isNrt = ($rule.Kind -ieq 'NRT')
            $ver = if ($isNrt) { $t.SecurityInsightsPreviewApiVersion } else { $t.SecurityInsightsApiVersion }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($id))?api-version=$ver"
            $previewUrl = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($id))?api-version=$($t.SecurityInsightsPreviewApiVersion)"
            $existing = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $previewUrl -AllowNotFound
            if ($existing -and $existing['kind'] -and $existing['kind'] -ine $rule.Kind) {
                throw (Get-DroverKindChangeRefusal $existing['kind'] $rule.Kind)
            }
            $payload = Build-DroverAnalyticRulePayload -Rule $rule
            if ($existing) {
                if ($existing['etag']) { $payload['etag'] = $existing['etag'] }
                $exProps = $existing['properties']
                if ($exProps -is [System.Collections.IDictionary]) {
                    foreach ($preserve in @('sentinelEntitiesMappings', 'alertDynamicProperties')) {
                        if ($exProps.Contains($preserve) -and -not $payload['properties'].Contains($preserve)) {
                            $payload['properties'][$preserve] = $exProps[$preserve]
                        }
                    }
                    Merge-DroverAlertDynamicProperties $exProps $payload['properties']
                }
            }
            try {
                [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite)
            }
            catch {
                $body = [string]$_.Exception.Data['ResponseBody']
                if ($_.Exception.Data['StatusCode'] -eq 400 -and $body -like '*Unsupported api-version*' -and -not $isNrt) {
                    [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $previewUrl -Body $payload -IsWrite)
                }
                else { throw }
            }
            return
        }
        'EditAnalyticRule' {
            # Changes only the requested settings on the live resource, so anything Drover does not model survives
            $rule = $Payload.Rule
            $id = Resolve-DroverRuleId $rule
            if ($isMock) {
                $Client.WriteCalls.Add("AnalyticRule:$($rule.DisplayName)")
                $props = ConvertFrom-DroverJson ((Build-DroverAnalyticRulePayload $rule).properties | ConvertTo-Json -Depth 40)
                [void](Edit-DroverRuleProperties -Properties $props -Kind $rule.Kind -Edit $Payload.Edit)
                $updated = ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = $id; kind = $rule.Kind; properties = $props } -SourcePath $rule.SourcePath
                for ($i = 0; $i -lt $Client.AnalyticRules.Count; $i++) { if ((Get-DroverLiveResourceId $Client.AnalyticRules[$i] 'AnalyticRule') -ieq $id) { $Client.AnalyticRules[$i] = $updated } }
                return
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($id))?api-version=$($t.SecurityInsightsPreviewApiVersion)"
            for ($attempt = 1; ; $attempt++) {
                $existing = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $url -AllowNotFound
                if (-not $existing) { throw (Protect-DroverLogText "Analytic rule '$($rule.DisplayName)' ($id) was not found in workspace '$($t.WorkspaceName)'.") }
                $props = $existing['properties']
                [void](Edit-DroverRuleProperties -Properties $props -Kind ([string]$existing['kind']) -Edit $Payload.Edit)
                [void]$props.Remove('lastModifiedUtc')
                $body = [ordered]@{ kind = $existing['kind']; properties = $props }
                if ($existing['etag']) { $body['etag'] = $existing['etag'] }
                try { [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $body -IsWrite); return }
                catch {
                    # Someone saved the rule since it was read: make the same change to what they saved
                    if ($_.Exception.Data['StatusCode'] -notin 409, 412 -or $attempt -ge 3) { throw }
                }
            }
        }
        'DeleteAnalyticRule' {
            $id = $Payload.RuleId
            if ($isMock) {
                $Client.WriteCalls.Add("DeleteAnalyticRule:$id")
                for ($i = $Client.AnalyticRules.Count - 1; $i -ge 0; $i--) {
                    if ((Get-DroverLiveResourceId $Client.AnalyticRules[$i] 'AnalyticRule') -ieq $id) { $Client.AnalyticRules.RemoveAt($i) }
                }
                return
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($id))?api-version=$($t.SecurityInsightsPreviewApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
            return
        }
        'ListHuntingQueries' {
            if ($isMock) { return @(Add-DroverLiveMarks $Client $Client.HuntingQueries.ToArray()) }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches?api-version=$($t.OperationalInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $raw) {
                $p = $o['properties']
                if ($p -and ([string]$p['category']) -ieq 'Hunting Queries') {
                    $info = Get-DroverSavedSearchTags $p['tags']
                    $out.Add([PSCustomObject]@{
                        PSTypeName  = 'Drover.HuntingQuery'
                        Id          = [string]$o['name']
                        DisplayName = [string]$p['displayName']
                        Category    = 'Hunting Queries'
                        Query       = [string]$p['query']
                        Description = $info.Description
                        Tactics     = $info.Tactics
                        Techniques  = $info.Techniques
                        Author      = $info.Author
                        Tags        = $info.Tags
                        SourcePath  = $null
                    })
                }
            }
            return @(Add-DroverLiveMarks $Client $out.ToArray())
        }
        'UpsertHuntingQuery' {
            $h = $Payload.Hunt
            $id = Resolve-DroverUpsertId $Client $h 'HuntingQuery'
            if ($isMock) {
                if ($Client.FailOnDisplayNames.Contains($h.DisplayName)) { throw (Protect-DroverLogText "Simulated failure for hunting query '$($h.DisplayName)'.") }
                $Client.WriteCalls.Add("HuntingQuery:$($h.DisplayName)")
                $h.Id = $id
                for ($i = 0; $i -lt $Client.HuntingQueries.Count; $i++) {
                    if ((Get-DroverLiveResourceId $Client.HuntingQueries[$i] 'HuntingQuery') -ieq $id) { $Client.HuntingQueries[$i] = $h; return }
                }
                $Client.HuntingQueries.Add($h); return
            }
            $payload = Build-DroverHuntingQueryPayload $h
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches/$([Uri]::EscapeDataString($id))?api-version=$($t.OperationalInsightsApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite)
            return
        }
        'ListParsers' {
            if ($isMock) { return @(Add-DroverLiveMarks $Client $Client.Parsers.ToArray()) }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches?api-version=$($t.OperationalInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $raw) {
                $p = $o['properties']
                if ($p -and -not [string]::IsNullOrWhiteSpace([string]$p['functionAlias'])) {
                    $out.Add([PSCustomObject]@{
                        PSTypeName         = 'Drover.KqlParser'
                        Id                 = [string]$o['name']
                        DisplayName        = if ($p['displayName']) { [string]$p['displayName'] } else { [string]$p['functionAlias'] }
                        FunctionAlias      = [string]$p['functionAlias']
                        FunctionParameters = [string]$p['functionParameters']
                        Category           = if ($p['category']) { [string]$p['category'] } else { 'Parsers' }
                        Description        = (Get-DroverSavedSearchTags $p['tags']).Description
                        Query              = [string]$p['query']
                        SourcePath         = $null
                    })
                }
            }
            return @(Add-DroverLiveMarks $Client $out.ToArray())
        }
        'UpsertParser' {
            $p = $Payload.Parser
            $id = Resolve-DroverUpsertId $Client $p 'KqlParser'
            if ($isMock) {
                $Client.WriteCalls.Add("KqlParser:$($p.FunctionAlias)")
                $p.Id = $id
                for ($i = 0; $i -lt $Client.Parsers.Count; $i++) {
                    if ((Get-DroverLiveResourceId $Client.Parsers[$i] 'KqlParser') -ieq $id) { $Client.Parsers[$i] = $p; return }
                }
                $Client.Parsers.Add($p); return
            }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches/$([Uri]::EscapeDataString($id))?api-version=$($t.OperationalInsightsApiVersion)"
            # The request replaces the parser, so a category the file does not mention has to be sent back as it is
            $live = if ([string]::IsNullOrWhiteSpace($p.Category)) { Invoke-DroverHttp -Client $Client -Method 'GET' -Url $url -AllowNotFound } else { $null }
            $liveCategory = [string](Get-DroverDictValue (Get-DroverDictValue $live @('properties')) @('category') '')
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body (Build-DroverParserPayload $p $liveCategory) -IsWrite)
            return
        }
        'DeleteSavedSearch' {
            $id = $Payload.SearchId
            if ($isMock) {
                $Client.WriteCalls.Add("DeleteSavedSearch:$id")
                for ($i = $Client.HuntingQueries.Count - 1; $i -ge 0; $i--) { if ((Get-DroverLiveResourceId $Client.HuntingQueries[$i] 'HuntingQuery') -ieq $id) { $Client.HuntingQueries.RemoveAt($i) } }
                for ($i = $Client.Parsers.Count - 1; $i -ge 0; $i--) { if ((Get-DroverLiveResourceId $Client.Parsers[$i] 'KqlParser') -ieq $id) { $Client.Parsers.RemoveAt($i) } }
                return
            }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches/$([Uri]::EscapeDataString($id))?api-version=$($t.OperationalInsightsApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
            return
        }
        'ListWatchlists' {
            if ($isMock) { return @($Client.Watchlists) }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists?api-version=$($t.SecurityInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return (@($raw | ForEach-Object {
                $p = $_['properties']
                [PSCustomObject]@{
                    PSTypeName     = 'Drover.WatchlistMetadata'
                    Alias          = if ($p['watchlistAlias']) { [string]$p['watchlistAlias'] } else { [string]$_['name'] }
                    DisplayName    = [string]$p['displayName']
                    Description    = [string](Get-DroverCoalesce $p['description'] '')
                    ItemsSearchKey = [string]$p['itemsSearchKey']
                    Provider       = [string](Get-DroverCoalesce $p['provider'] '')
                    Labels         = (ConvertTo-DroverStringList $p['labels'])
                }
            }))
        }
        'ListWatchlistItems' {
            $alias = $Payload.Alias
            if ($isMock) {
                if ($Client.WatchlistItems.ContainsKey($alias)) { return @($Client.WatchlistItems[$alias]) }
                return @()
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($alias))/watchlistItems?api-version=$($t.SecurityInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return (@($raw | ForEach-Object { $_['properties']['itemsKeyValue'] }))
        }
        'UpsertWatchlist' {
            $wl = $Payload.Watchlist
            if ($isMock) {
                $Client.WriteCalls.Add("Watchlist:$($wl.Alias)")
                $Client.WatchlistItems[$wl.Alias] = @($wl.Items)
                for ($i = 0; $i -lt $Client.Watchlists.Count; $i++) {
                    if ($Client.Watchlists[$i].Alias -ieq $wl.Alias) { $Client.Watchlists[$i] = $wl; return }
                }
                $Client.Watchlists.Add($wl); return
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($wl.Alias))?api-version=$($t.SecurityInsightsApiVersion)"
            $payload = @{
                properties = @{
                    displayName        = if ($wl.DisplayName) { $wl.DisplayName } else { $wl.Alias }
                    description        = Get-DroverCoalesce $wl.Description ''
                    provider           = if ($wl.Provider) { $wl.Provider } else { 'Drover' }
                    source             = if ($wl.SourcePath) { [System.IO.Path]::GetFileName($wl.SourcePath) } else { "$($wl.Alias).csv" }
                    sourceType         = 'Local'
                    itemsSearchKey     = $wl.ItemsSearchKey
                    defaultDuration    = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $wl @('DefaultDuration') '')) 'P14D'
                    labels             = @($wl.Labels)
                    rawContent         = $wl.RawCsvContent
                    contentType        = 'text/csv'
                    numberOfLinesToSkip = 0
                }
            }
            $current = Invoke-DroverHttp -Client $Client -Method 'GET' -Url $url -AllowNotFound
            $liveKey = [string](Get-DroverDictValue (Get-DroverDictValue $current @('properties')) @('itemsSearchKey') '')
            if ($current -and $liveKey -and $liveKey -ine $wl.ItemsSearchKey) {
                # Sentinel does not allow the search key to change, so the watchlist is deleted and created again. Rules read a missing
                # watchlist as an empty one, so the old version is read first, and put back when the new one cannot be created.
                $oldRows = Invoke-DroverArmPagedList -Client $Client -Url "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($wl.Alias))/watchlistItems?api-version=$($t.SecurityInsightsApiVersion)"
                $known = @{ name = $wl.Alias; properties = @{} + $current['properties'] }; $known.properties['watchlistAlias'] = $wl.Alias
                $old = ConvertTo-DroverRestoreWatchlist -Body $known -RowDocs @(@{ alias = $wl.Alias; items = @($oldRows) }) -Rewriter (New-DroverTextRewriter)
                if (@($wl.Items | Where-Object { $_ }).Count -eq 0 -and @($oldRows).Count -gt 0) {
                    # As in an update, a file without rows says nothing about them, so the live ones move to the new watchlist
                    if (@($old.Items | Where-Object { [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $_ @($wl.ItemsSearchKey) '')) }).Count -gt 0) {
                        throw (Protect-DroverLogText "Not changed: the file for watchlist '$($wl.Alias)' has no rows, and some of the $(@($oldRows).Count) live rows have no value for the new search key '$($wl.ItemsSearchKey)'. Add the rows to the file, or delete the watchlist first.")
                    }
                    $payload.properties.rawContent = $old.RawCsvContent
                }
                $create = {
                    param($Body)
                    for ($attempt = 0; ; $attempt++) {
                        try { [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $Body -IsWrite); return }
                        catch {
                            # The deletion may still be finishing
                            if ($_.Exception.Data['StatusCode'] -ne 409 -or $attempt -ge 5) { throw }
                            Start-Sleep -Seconds 2
                        }
                    }
                }
                [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
                try { & $create $payload }
                catch {
                    $why = $_.Exception.Message
                    $oldBody = @{ properties = @{} + $payload.properties }
                    $oldBody.properties.displayName = $old.DisplayName; $oldBody.properties.description = Get-DroverCoalesce $old.Description ''; $oldBody.properties.itemsSearchKey = $old.ItemsSearchKey
                    $oldBody.properties.labels = @($old.Labels); $oldBody.properties.rawContent = $old.RawCsvContent
                    foreach ($k in 'provider', 'source', 'defaultDuration') { $v = Get-DroverDictValue $current['properties'] @($k); if ($v) { $oldBody.properties[$k] = $v } }
                    $outcome = try {
                        [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
                        & $create $oldBody
                        "The previous version was put back ($(@($oldRows).Count) rows)."
                    }
                    catch { "The previous version could not be put back ($($_.Exception.Message)), so watchlist '$($wl.Alias)' is missing until the next successful deployment." }
                    throw (Protect-DroverLogText "$why $outcome")
                }
                return
            }
            if (-not $current) { [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite); return }

            # Sending the file again would not remove rows, so change, add and remove them one by one
            foreach ($k in 'rawContent', 'contentType', 'numberOfLinesToSkip') { $payload.properties.Remove($k) }
            $etag = [string](Get-DroverDictValue $current @('etag') '')
            if ($etag) { $payload['etag'] = $etag }
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite)
            $rows = @($wl.Items | Where-Object { $_ })
            # A file without rows says nothing about them, so it must not clear the live ones
            if ($rows.Count -eq 0) { return }
            $itemUrl = { param([string]$Id) "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($wl.Alias))/watchlistItems$(if ($Id) { '/' + [Uri]::EscapeDataString($Id) })?api-version=$($t.SecurityInsightsApiVersion)" }
            $live = Invoke-DroverArmPagedList -Client $Client -Url (& $itemUrl '')
            $plan = Get-DroverWatchlistRowPlan -Alias $wl.Alias -SearchKey $wl.ItemsSearchKey -Desired $rows -Live $live
            foreach ($put in $plan.Puts) { [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url (& $itemUrl $put.Id) -Body @{ properties = @{ itemsKeyValue = $rows[$put.Index] } } -IsWrite) }
            foreach ($id in $plan.Deletes) { [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url (& $itemUrl $id) -IsWrite -AllowNotFound) }
            return
        }
        'DeleteWatchlist' {
            $alias = $Payload.Alias
            if ($isMock) {
                $Client.WriteCalls.Add("DeleteWatchlist:$alias")
                $Client.WatchlistItems.Remove($alias)
                for ($i = $Client.Watchlists.Count - 1; $i -ge 0; $i--) { if ($Client.Watchlists[$i].Alias -ieq $alias) { $Client.Watchlists.RemoveAt($i) } }
                return
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($alias))?api-version=$($t.SecurityInsightsApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
            return
        }
        'ListAutomationRules' {
            if ($isMock) { return @(Add-DroverLiveMarks $Client $Client.AutomationRules.ToArray()) }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules?api-version=$($t.SecurityInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return @(Add-DroverLiveMarks $Client @($raw | ForEach-Object {
                $p = $_['properties']
                [PSCustomObject]@{
                    PSTypeName   = 'Drover.AutomationRule'
                    Id           = [string]$_['name']
                    DisplayName  = [string]$p['displayName']
                    Order        = [int](Get-DroverCoalesce $p['order'] 1)
                    Enabled      = [bool](Get-DroverCoalesce $p['triggeringLogic']['isEnabled'] $true)
                    TriggersOn   = [string](Get-DroverCoalesce $p['triggeringLogic']['triggersOn'] 'Incidents')
                    TriggersWhen = [string](Get-DroverCoalesce $p['triggeringLogic']['triggersWhen'] 'Created')
                    ExpirationTimeUtc = $p['triggeringLogic']['expirationTimeUtc']
                    Conditions   = @($p['triggeringLogic']['conditions'])
                    Actions      = @($p['actions'])
                }
            }))
        }
        'UpsertAutomationRule' {
            $a = $Payload.Rule
            $id = Resolve-DroverUpsertId $Client $a 'AutomationRule'
            if ($isMock) {
                $Client.WriteCalls.Add("AutomationRule:$($a.DisplayName)")
                $a.Id = $id
                for ($i = 0; $i -lt $Client.AutomationRules.Count; $i++) {
                    if ((Get-DroverLiveResourceId $Client.AutomationRules[$i] 'AutomationRule') -ieq $id) { $Client.AutomationRules[$i] = $a; return }
                }
                $Client.AutomationRules.Add($a); return
            }
            $payload = ConvertTo-DroverAutomationRulePayload $a
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules/$([Uri]::EscapeDataString($id))?api-version=$($t.SecurityInsightsApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite)
            return
        }
        'DeleteAutomationRule' {
            $id = $Payload.RuleId
            if ($isMock) {
                $Client.WriteCalls.Add("DeleteAutomationRule:$id")
                for ($i = $Client.AutomationRules.Count - 1; $i -ge 0; $i--) { if ((Get-DroverLiveResourceId $Client.AutomationRules[$i] 'AutomationRule') -ieq $id) { $Client.AutomationRules.RemoveAt($i) } }
                return
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules/$([Uri]::EscapeDataString($id))?api-version=$($t.SecurityInsightsApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
            return
        }
        'ListWorkbooks' {
            if ($isMock) { return @(Add-DroverLiveMarks $Client $Client.Workbooks.ToArray()) }
            $url = "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks?api-version=$($t.WorkbooksApiVersion)&canFetchContent=true&category=sentinel&sourceId=$([Uri]::EscapeDataString($t.WorkspaceResourcePath))"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return @(Add-DroverLiveMarks $Client @($raw | ForEach-Object {
                $p = $_['properties']
                $rawSd = $p['serializedData']
                $sdStr = if ($null -eq $rawSd) { '{}' } elseif ($rawSd -is [string]) { $rawSd } else { $rawSd | ConvertTo-Json -Depth 30 -Compress }
                [PSCustomObject]@{
                    PSTypeName     = 'Drover.Workbook'
                    Id             = [string]$_['name']
                    DisplayName    = [string]$p['displayName']
                    Category       = [string](Get-DroverCoalesce $p['category'] 'sentinel')
                    Version        = [string](Get-DroverCoalesce $p['version'] 'Notebook/1.0')
                    SerializedData = $sdStr
                    Tags           = if ($_['tags']) { $_['tags'] } else { @{} }
                }
            }))
        }
        'UpsertWorkbook' {
            $wb = $Payload.Workbook
            $id = Resolve-DroverUpsertId $Client $wb 'Workbook'
            if ($isMock) {
                $Client.WriteCalls.Add("Workbook:$($wb.DisplayName)")
                $wb.Id = $id
                for ($i = 0; $i -lt $Client.Workbooks.Count; $i++) {
                    if ((Get-DroverLiveResourceId $Client.Workbooks[$i] 'Workbook') -ieq $id) { $Client.Workbooks[$i] = $wb; return }
                }
                $Client.Workbooks.Add($wb); return
            }
            $url = "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks/$([Uri]::EscapeDataString($id))?api-version=$($t.WorkbooksApiVersion)"
            # Azure refuses to move a workbook, and a new one belongs where the workspace is unless told otherwise
            $location = [string](Get-DroverDictValue (Invoke-DroverHttp -Client $Client -Method 'GET' -Url $url -AllowNotFound) @('location') '')
            if (-not $location) { $location = [string](Get-DroverDictValue $wb @('Location') '') }
            if (-not $location) { $location = Get-DroverWorkspaceLocation $Client }
            $payload = @{
                kind       = 'shared'
                location   = $location
                tags       = if ($wb.Tags) { $wb.Tags } else { @{} }
                properties = @{
                    displayName    = $wb.DisplayName
                    category       = if ($wb.Category) { $wb.Category } else { 'sentinel' }
                    version        = if ($wb.Version) { $wb.Version } else { 'Notebook/1.0' }
                    serializedData = $wb.SerializedData
                    sourceId       = $t.WorkspaceResourcePath
                }
            }
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $payload -IsWrite)
            return
        }
        'DeleteWorkbook' {
            $id = $Payload.WorkbookId
            if ($isMock) {
                $Client.WriteCalls.Add("DeleteWorkbook:$id")
                for ($i = $Client.Workbooks.Count - 1; $i -ge 0; $i--) { if ((Get-DroverLiveResourceId $Client.Workbooks[$i] 'Workbook') -ieq $id) { $Client.Workbooks.RemoveAt($i) } }
                return
            }
            $url = "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks/$([Uri]::EscapeDataString($id))?api-version=$($t.WorkbooksApiVersion)"
            [void](Invoke-DroverHttp -Client $Client -Method 'DELETE' -Url $url -IsWrite -AllowNotFound)
            return
        }
        'UploadThreatIntel' {
            $items = @($Payload.Indicators)
            $src = [string](Get-DroverDictValue $Payload @('SourceSystem') '')
            if (-not $src.Trim()) { $src = 'Drover' }
            if ($isMock) {
                $Client.WriteCalls.Add("ThreatIntel:$($items.Count)")
                foreach ($i in $items) { $Client.ThreatIntelIndicators.Add($i) }
                return $items.Count
            }
            $wsId = $t.WorkspaceId
            if (-not $wsId) {
                $wsObj = Invoke-DroverHttp -Client $Client -Method 'GET' -Url "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)?api-version=$($t.OperationalInsightsApiVersion)"
                $wsId = [string]$wsObj['properties']['customerId']
                $t.WorkspaceId = $wsId
            }
            $tiBase = if ($t.ManagementEndpoint -like '*usgov*') { 'https://api.ti.sentinel.azure.us' } elseif ($t.ManagementEndpoint -like '*china*') { 'https://api.ti.sentinel.azure.cn' } else { 'https://api.ti.sentinel.azure.com' }
            $url = "$tiBase/workspaces/$([Uri]::EscapeDataString($wsId))/threat-intelligence-stix-objects:upload?api-version=2024-02-01-preview"
            $uploaded = 0
            $rejected = [System.Collections.Generic.List[string]]::new()
            for ($offset = 0; $offset -lt $items.Count; $offset += 100) {
                $end = [Math]::Min($items.Count - 1, $offset + 99)
                $slice = @($items[$offset..$end])
                $body = Build-DroverThreatIntelUploadPayload -Indicators $slice -SourceSystem $src
                $resp = Invoke-DroverHttp -Client $Client -Method 'POST' -Url $url -Body $body -IsThreatIntel
                $errArr = @() # stays empty when the answer is: what was accepted needs no answer
                if ($resp -is [System.Collections.IDictionary]) { $errArr = Get-DroverDictList $resp @('errors') }
                foreach ($e in $errArr) {
                    $recIdx = Get-DroverDictValue $e @('recordIndex') '?'
                    $msgs = Get-DroverDictValue $e @('errorMessages') $e
                    $rejected.Add("record[$recIdx]: $($msgs | ConvertTo-Json -Compress)")
                }
                $uploaded += [Math]::Max(0, $slice.Count - $errArr.Count)
            }
            if ($rejected.Count -gt 0) {
                $sample = ($rejected | Select-Object -First 5 -Wait) -join '; '
                throw (Protect-DroverLogText "Threat intelligence upload rejected $($rejected.Count) indicator(s) ($uploaded succeeded): $sample")
            }
            return $uploaded
        }
        'ListContentHubCatalog' {
            if ($isMock) {
                $f = $Payload.Filter
                return (@($Client.ContentHubCatalog | Where-Object { -not $f -or $_.DisplayName -like "*$f*" -or $_.ContentId -like "*$f*" }))
            }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentProductPackages?api-version=$($t.SecurityInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            $f = $Payload.Filter
            return (@($raw | ForEach-Object {
                $p = $_['properties']
                [PSCustomObject]@{
                    PSTypeName  = 'Drover.ContentHubPackage'
                    ContentId   = [string](Get-DroverCoalesce $p['contentId'] $_['name'])
                    DisplayName = [string](Get-DroverCoalesce $p['displayName'] $_['name'])
                    Version     = [string](Get-DroverCoalesce $p['version'] '')
                    ContentKind = [string](Get-DroverCoalesce $p['contentKind'] 'Solution')
                }
            } | Where-Object { -not $f -or $_.DisplayName -like "*$f*" -or $_.ContentId -like "*$f*" }))
        }
        'ListInstalledPackages' {
            if ($isMock) { return @($Client.InstalledPackages) }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentPackages?api-version=$($t.SecurityInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return (@($raw | ForEach-Object {
                $p = $_['properties']
                [PSCustomObject]@{
                    PSTypeName  = 'Drover.ContentHubPackage'
                    ContentId   = [string](Get-DroverCoalesce $p['contentId'] $_['name'])
                    DisplayName = [string](Get-DroverCoalesce $p['displayName'] $_['name'])
                    Version     = [string](Get-DroverCoalesce $p['version'] '')
                    ContentKind = [string](Get-DroverCoalesce $p['contentKind'] 'Solution')
                }
            }))
        }
        'ListContentTemplates' {
            if ($isMock) { return @($Client.ContentTemplates) }
            $url = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentTemplates?api-version=$($t.SecurityInsightsApiVersion)&`$expand=properties/mainTemplate"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return (@($raw | ForEach-Object {
                $p = $_['properties']
                [PSCustomObject]@{
                    ContentId    = [string](Get-DroverCoalesce $p['contentId'] $_['name'])
                    PackageId    = [string](Get-DroverCoalesce $p['packageId'] '')
                    DisplayName  = [string](Get-DroverCoalesce $p['displayName'] '')
                    Version      = [string](Get-DroverCoalesce $p['version'] '')
                    ContentKind  = [string](Get-DroverCoalesce $p['contentKind'] '')
                    MainTemplate = $p['mainTemplate']
                }
            }))
        }
        'GetContentProductPackage' {
            # A catalogue package with its template, or $null. The catalogue names packages differently from the content ID it lists.
            $cid = [string]$Payload.ContentId
            if ($isMock) { $id = "contentProductPackages:$cid"; return $(if ($Client.RawResources.ContainsKey($id)) { $Client.RawResources[$id] }) }
            $base = "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentProductPackages"
            $read = { param([string]$Name) Invoke-DroverHttp -Client $Client -Method 'GET' -Url "$base/$([Uri]::EscapeDataString($Name))?api-version=$($t.SecurityInsightsApiVersion)&`$expand=properties/packagedContent" -AllowNotFound }
            $found = & $read $cid
            if ($null -ne $found) { return $found }
            foreach ($entry in (Invoke-DroverArmPagedList -Client $Client -Url "${base}?api-version=$($t.SecurityInsightsApiVersion)")) {
                $name = [string](Get-DroverDictValue $entry @('name') ''); $p = Get-DroverDictValue $entry @('properties')
                if ($cid -notin $name, [string](Get-DroverDictValue $p @('contentId') ''), [string](Get-DroverDictValue $p @('contentProductId') '')) { continue }
                $found = if ($name) { & $read $name } else { $null }
                return $(if ($null -ne $found) { $found } else { $entry })
            }
            return $null
        }
        'InstallContentHubSolution' {
            $cid = $Payload.ContentId
            if ($isMock) {
                $Client.WriteCalls.Add("ContentHub:$cid")
                if (-not ($Client.InstalledPackages | Where-Object ContentId -ieq $cid)) {
                    $Client.InstalledPackages.Add([PSCustomObject]@{ ContentId = $cid; DisplayName = $cid; Version = (Get-DroverCoalesce $Payload.Version '1.0.0'); ContentKind = 'Solution' })
                }
                return
            }
            $pkg = Invoke-DroverClient -Client $Client -Action 'GetContentProductPackage' -Payload @{ ContentId = $cid }
            if ($null -eq $pkg) { throw (Protect-DroverLogText "Content Hub package '$cid' was not found in the catalogue.") }
            $packaged = Get-DroverDictValue (Get-DroverDictValue $pkg @('properties')) @('packagedContent')
            if (-not $packaged) { throw (Protect-DroverLogText "Content Hub package '$cid' does not contain packagedContent.") }
            $depName = "drover-hub-$(Get-DroverSha256Hex $cid | ForEach-Object { $_.Substring(0, 12) })"
            $depUrl = "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Resources/deployments/${depName}?api-version=2022-09-01"
            # Azure refuses a deployment that is given a parameter its template does not have
            $declared = Get-DroverDictValue $packaged @('parameters')
            $parameters = @{}
            foreach ($name in @(if ($declared -is [System.Collections.IDictionary]) { $declared.Keys } else { 'workspace', 'workspace-location' })) {
                if ($name -in 'workspace', 'workspaceName') { $parameters[$name] = @{ value = $t.WorkspaceName } }
                elseif ($name -in 'workspace-location', 'location') { $parameters[$name] = @{ value = (Get-DroverWorkspaceLocation $Client) } }
            }
            $depBody = @{ properties = @{ mode = 'Incremental'; template = $packaged; parameters = $parameters } }
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $depUrl -Body $depBody -IsWrite)
            return
        }
        'QueryLogs' {
            $kql = $Payload.Kql
            $timespan = if ($Payload['Timespan']) { $Payload['Timespan'] } else { [TimeSpan]::FromHours(24) }
            if ($isMock) {
                if ($Client.QueryHandler) { return (& $Client.QueryHandler $kql $timespan $Payload['From'] $Payload['To']) }
                return [PSCustomObject]@{ Columns = @(); Rows = @() }
            }
            $wsId = $t.WorkspaceId
            if (-not $wsId) {
                $wsObj = Invoke-DroverHttp -Client $Client -Method 'GET' -Url "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)?api-version=$($t.OperationalInsightsApiVersion)"
                $wsId = [string]$wsObj['properties']['customerId']
                $t.WorkspaceId = $wsId
            }
            $laEndpoint = if ($t.ManagementEndpoint -like '*usgov*') { 'https://api.loganalytics.us' } elseif ($t.ManagementEndpoint -like '*china*') { 'https://api.loganalytics.azure.cn' } else { 'https://api.loganalytics.io' }
            $url = "$laEndpoint/v1/workspaces/$([Uri]::EscapeDataString($wsId))/query"
            $tsStr = if ($Payload['From']) {
                $iso = { param([DateTimeOffset]$at) $at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture) }
                "$(& $iso $Payload['From'])/$(& $iso $Payload['To'])"
            } else { [System.Xml.XmlConvert]::ToString($timespan) }
            $res = Invoke-DroverHttp -Client $Client -Method 'POST' -Url $url -Body @{ query = $kql; timespan = $tsStr } -Scope "$laEndpoint/.default"
            # The answer to a query that hit a limit is a success with an error in it, next to the rows it got to. A query that is only
            # tested has run, which is all that matters then
            $partial = if ($res) { $res['error'] } else { $null }
            if ($partial -and -not $Payload['AllowPartial']) {
                $why = Get-DroverInnermostError $partial
                throw (Protect-DroverLogText "Log Analytics returned only part of the result, so it was not used$(if ($why) { ": $why" } else { '.' })")
            }
            $tbl = if ($res -and $res['tables'] -and $res['tables'].Count -gt 0) { $res['tables'][0] } else { $null }
            $cols = @(if ($tbl) { $tbl['columns'] | ForEach-Object { $_['name'] } }) # one column has to stay a list
            $rows = [System.Collections.Generic.List[object]]::new()
            if ($tbl -and $tbl['rows']) {
                foreach ($r in $tbl['rows']) {
                    $rowMap = [ordered]@{}
                    for ($c = 0; $c -lt $cols.Count; $c++) { $rowMap[$cols[$c]] = $r[$c] }
                    $rows.Add([PSCustomObject]$rowMap)
                }
            }
            return [PSCustomObject]@{ Columns = $cols; Rows = $rows.ToArray() }
        }
        'TestQuery' {
            $kql = $Payload.Kql
            if ($isMock) { return [PSCustomObject]@{ Succeeded = $true; Query = $kql; RowCount = 0; ErrorMessage = $null } }
            # A trailing ';' or comment would cut off or swallow what is added
            $body = Get-DroverQueryBody $kql
            $testKql = if ($body -match '\|\s*(take|limit|render)\b[^|]*$') { $body } else { "$body`n| take 1" }
            try {
                $r = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = $testKql; Timespan = [TimeSpan]::FromHours(1); AllowPartial = $true }
                return [PSCustomObject]@{ Succeeded = $true; Query = $kql; RowCount = $r.Rows.Count; ErrorMessage = $null }
            }
            catch {
                return [PSCustomObject]@{ Succeeded = $false; Query = $kql; RowCount = 0; ErrorMessage = $_.Exception.Message }
            }
        }
        'ListTables' {
            if ($isMock) { return @($Client.Tables) }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/tables?api-version=$($t.OperationalInsightsApiVersion)"
            $raw = Invoke-DroverArmPagedList -Client $Client -Url $url
            return (@($raw | ForEach-Object {
                $p = $_['properties']
                $schema = if ($p -is [System.Collections.IDictionary]) { Get-DroverDictValue $p @('schema') } else { $null }
                $seenCols = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $colList = [System.Collections.Generic.List[object]]::new()
                if ($schema -is [System.Collections.IDictionary]) {
                    foreach ($colKey in @('standardColumns', 'columns')) {
                        foreach ($col in (Get-DroverDictList $schema @($colKey))) {
                            if ($col -is [System.Collections.IDictionary]) {
                                $cn = [string](Get-DroverDictValue $col @('name') '')
                                if (-not [string]::IsNullOrWhiteSpace($cn) -and $seenCols.Add($cn)) {
                                    $colList.Add([PSCustomObject]@{ Name = $cn; Type = [string](Get-DroverDictValue $col @('type') 'string') })
                                }
                            }
                        }
                    }
                }
                [PSCustomObject]@{
                    Name    = [string]$_['name']
                    Plan    = [string](Get-DroverCoalesce $(if ($p -is [System.Collections.IDictionary]) { Get-DroverDictValue $p @('plan') } else { $null }) 'Analytics')
                    SubType = [string](Get-DroverCoalesce $(if ($schema -is [System.Collections.IDictionary]) { Get-DroverDictValue $schema @('tableSubType') } else { $null }) '')
                    Columns = $colList.ToArray()
                }
            }))
        }
        'ListLogicApps' {
            if ($isMock) { return @($Client.RawResources["logicApps:$($Payload.Scope)"]) }
            return (Invoke-DroverArmPagedList -Client $Client -Url "$($t.ManagementEndpoint)$($Payload.Scope)/providers/Microsoft.Logic/workflows?api-version=2019-05-01")
        }
        'ExportSchema' {
            if ($isMock -and $Client.SchemaCache) { return $Client.SchemaCache }
            $tables = Invoke-DroverClient -Client $Client -Action 'ListTables'
            # Same layout as 'drover schema export', so either tool can read the file
            $tblList = @(foreach ($tb in $tables) {
                $cols = @(foreach ($c in @($tb.Columns)) { [ordered]@{ Name = $c.Name; Type = $c.Type } })
                if ($cols.Count -gt 0) { [ordered]@{ Name = $tb.Name; Columns = $cols } }
            })
            return [PSCustomObject]@{
                WorkspaceName = $t.WorkspaceName
                ExportedAt    = [DateTimeOffset]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                Tables        = $tblList
            }
        }
        'ListRawResources' {
            $kind = $Payload.Kind
            if ($isMock) {
                if ($Client.RawResources.ContainsKey($kind)) { return @($Client.RawResources[$kind]) }
                switch ($kind) {
                    'alertRules'      { return (@($Client.AnalyticRules | ForEach-Object { $p = Build-DroverAnalyticRulePayload $_; $p['name'] = Get-DroverLiveResourceId $_ 'AnalyticRule'; $p })) }
                    'automationRules' { return (@($Client.AutomationRules | ForEach-Object { @{ name = Get-DroverLiveResourceId $_ 'AutomationRule'; properties = @{ displayName = $_.DisplayName; order = $_.Order } } })) }
                    'watchlists'      { return (@($Client.Watchlists | ForEach-Object { @{ name = $_.Alias; properties = @{ watchlistAlias = $_.Alias; displayName = $_.DisplayName; itemsSearchKey = $_.ItemsSearchKey } } })) }
                    default {
                        if ($kind -like 'watchlistItems:*') {
                            $al = $kind.Substring('watchlistItems:'.Length)
                            if ($Client.WatchlistItems.ContainsKey($al)) {
                                return (@($Client.WatchlistItems[$al] | ForEach-Object { @{ name = [guid]::NewGuid().ToString('D'); properties = @{ itemsKeyValue = $_ } } }))
                            }
                        }
                        return @()
                    }
                }
            }
            $url = switch ($kind) {
                'alertRules'      { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules?api-version=$($t.SecurityInsightsPreviewApiVersion)" }
                'automationRules' { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules?api-version=$($t.SecurityInsightsApiVersion)" }
                'watchlists'      { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists?api-version=$($t.SecurityInsightsApiVersion)" }
                'savedSearches'   { "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches?api-version=$($t.OperationalInsightsApiVersion)" }
                'workbooks'       { "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks?api-version=$($t.WorkbooksApiVersion)&canFetchContent=true&category=sentinel&sourceId=$([Uri]::EscapeDataString($t.WorkspaceResourcePath))" }
                'metadata'        { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/metadata?api-version=$($t.SecurityInsightsApiVersion)" }
                'settings'        { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/settings?api-version=$($t.SecurityInsightsApiVersion)" }
                'dataConnectors'  { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/dataConnectors?api-version=$($t.SecurityInsightsPreviewApiVersion)" }
                'contentPackages' { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentPackages?api-version=$($t.SecurityInsightsApiVersion)" }
                default {
                    if ($kind -like 'watchlistItems:*') {
                        $al = $kind.Substring('watchlistItems:'.Length)
                        "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($al))/watchlistItems?api-version=$($t.SecurityInsightsApiVersion)"
                    } else { throw (Protect-DroverLogText "Unknown raw resource kind '$kind'.") }
                }
            }
            return (Invoke-DroverArmPagedList -Client $Client -Url $url)
        }
        'GetArmResource' {
            $id = ([string]$Payload.Id).TrimEnd('/')
            if (-not $id.StartsWith('/')) { return $null }
            if ($isMock) { return $(if ($Client.RawResources.ContainsKey($id)) { $Client.RawResources[$id] }) }
            return (Invoke-DroverHttp -Client $Client -Method 'GET' -Url "$($t.ManagementEndpoint)${id}?api-version=$($Payload.ApiVersion)" -AllowNotFound)
        }
        'ListArmCollection' {
            # Any other Azure collection, by path. One that does not exist is empty.
            if ($isMock) { $id = "arm:$($Payload.Path)"; return $(if ($Client.RawResources.ContainsKey($id)) { @($Client.RawResources[$id]) }) }
            $url = "$($t.ManagementEndpoint)$($Payload.Path)?api-version=$($Payload.ApiVersion)$($Payload['Query'])"
            return (Invoke-DroverArmPagedList -Client $Client -Url $url -AllowNotFound)
        }
        'PutRawResource' {
            $kind = $Payload.Kind; $name = $Payload.Name; $body = $Payload.Body
            if ($isMock) {
                $Client.WriteCalls.Add("Raw:${kind}:${name}")
                if (-not $Client.RawResources.ContainsKey($kind)) { $Client.RawResources[$kind] = [System.Collections.Generic.List[object]]::new() }
                $body['name'] = $name
                $Client.RawResources[$kind].Add($body)
                return
            }
            $url = switch ($kind) {
                'alertRules'      { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsPreviewApiVersion)" }
                'automationRules' { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/automationRules/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)" }
                'watchlists'      { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)" }
                'savedSearches'   { "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/savedSearches/$([Uri]::EscapeDataString($name))?api-version=$($t.OperationalInsightsApiVersion)" }
                'workbooks'       { "$($t.ManagementEndpoint)/subscriptions/$($t.SubscriptionId)/resourceGroups/$($t.ResourceGroupName)/providers/Microsoft.Insights/workbooks/$([Uri]::EscapeDataString($name))?api-version=$($t.WorkbooksApiVersion)" }
                'metadata'        { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/metadata/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)" }
                'settings'        { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/settings/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)" }
                'dataConnectors'  { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/dataConnectors/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsPreviewApiVersion)" }
                'contentPackages' { "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/contentPackages/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)" }
                default {
                    if ($kind -like 'watchlistItems:*') {
                        $al = $kind.Substring('watchlistItems:'.Length)
                        "$($t.ManagementEndpoint)$($t.SecurityInsightsBasePath)/watchlists/$([Uri]::EscapeDataString($al))/watchlistItems/$([Uri]::EscapeDataString($name))?api-version=$($t.SecurityInsightsApiVersion)"
                    } else { throw (Protect-DroverLogText "Unsupported raw PUT kind '$kind'.") }
                }
            }
            [void](Invoke-DroverHttp -Client $Client -Method 'PUT' -Url $url -Body $body -IsWrite)
            return
        }
        'CheckRbac' {
            if ($isMock) {
                $denied = @($Client.RawResources['deniedActions'] | Where-Object { $_ })
                return [PSCustomObject]@{ WorkspaceName = $t.WorkspaceName; AllAllowed = $denied.Count -eq 0; Checks = $denied }
            }
            $url = "$($t.ManagementEndpoint)$($t.WorkspaceResourcePath)/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"
            $grants = Invoke-DroverArmPagedList -Client $Client -Url $url
            $required = [ordered]@{
                'Microsoft.SecurityInsights/alertRules/write'                  = 'Microsoft Sentinel Contributor (Analytic Rules)'
                'Microsoft.SecurityInsights/watchlists/write'                  = 'Microsoft Sentinel Contributor (Watchlists)'
                'Microsoft.SecurityInsights/automationRules/write'             = 'Microsoft Sentinel Automation Contributor'
                'Microsoft.OperationalInsights/workspaces/savedSearches/write' = 'Log Analytics Contributor (Hunts & Parsers)'
                'Microsoft.Insights/workbooks/write'                           = 'Workbook Contributor'
            }
            $checks = foreach ($reqAct in $required.Keys) {
                $allowed = $false
                foreach ($g in $grants) {
                    $acts = @($g['actions'])
                    $nots = @($g['notActions'])
                    $matchAct = $false
                    foreach ($a in $acts) { if ($reqAct -like $a) { $matchAct = $true; break } }
                    if (-not $matchAct) { continue }
                    $matchNot = $false
                    foreach ($na in $nots) { if ($reqAct -like $na) { $matchNot = $true; break } }
                    if (-not $matchNot) { $allowed = $true; break }
                }
                [PSCustomObject]@{ RequiredAction = $reqAct; Allowed = $allowed; Description = $required[$reqAct] }
            }
            return [PSCustomObject]@{
                WorkspaceName = $t.WorkspaceName
                AllAllowed    = (@($checks | Where-Object { -not $_.Allowed }).Count -eq 0)
                Checks        = @($checks)
            }
        }
    }
}

function Resolve-DroverGraphEndpoint {
    param([string]$Cloud = 'AzurePublic')
    $c = if ([string]::IsNullOrWhiteSpace($Cloud)) { 'azurepublic' } else { $Cloud.Trim().ToLowerInvariant() }
    switch ($c) {
        'azureusgovernment'    { return 'https://graph.microsoft.us' }
        'usgov'                { return 'https://graph.microsoft.us' }
        'gcchigh'              { return 'https://graph.microsoft.us' }
        'azureusgovernmentdod' { return 'https://dod-graph.microsoft.us' }
        'dod'                  { return 'https://dod-graph.microsoft.us' }
        'azurechina'           { return 'https://microsoftgraph.chinacloudapi.cn' }
        'china'                { return 'https://microsoftgraph.chinacloudapi.cn' }
        default                { return 'https://graph.microsoft.com' }
    }
}

function Invoke-DroverGraphGetPaged {
    <#
    Read-only Microsoft Graph paged GET helper (PS 5.1 & 7+ compatible).
    When a Mock client is supplied, reads from $Client.RawResources["graph:<path>"] (and falls back to path without query string).
    #>
    param(
        [string]$RelativePath,
        [object]$Client = $null,
        [string]$TenantId = $null,
        [string]$GraphAccessToken = $null,
        [string]$Cloud = 'AzurePublic'
    )
    $cleanPath = if ($RelativePath.StartsWith('/')) { $RelativePath } else { "/$RelativePath" }
    if ($Client -and $Client.Kind -eq 'Mock') {
        $k1 = "graph:$($cleanPath.TrimEnd('/'))"
        if ($Client.RawResources.ContainsKey($k1)) { return @($Client.RawResources[$k1]) }
        $qIdx = $cleanPath.IndexOf('?')
        if ($qIdx -gt 0) {
            $k2 = "graph:$($cleanPath.Substring(0, $qIdx).TrimEnd('/'))"
            if ($Client.RawResources.ContainsKey($k2)) { return @($Client.RawResources[$k2]) }
        }
        return @()
    }

    $endpoint = Resolve-DroverGraphEndpoint -Cloud $Cloud
    $tok = if (-not [string]::IsNullOrWhiteSpace($GraphAccessToken)) { $GraphAccessToken }
           elseif (-not [string]::IsNullOrWhiteSpace($env:GRAPH_ACCESS_TOKEN)) { $env:GRAPH_ACCESS_TOKEN }
           else {
               $tc = New-DroverTokenCache -TenantId $TenantId -AuthorityHost (Resolve-DroverAuthorityHost $endpoint)
               Get-DroverAccessToken -TokenCache $tc -Scope "$endpoint/.default"
           }

    $http = New-DroverNoRedirectHttpClient -TimeoutSeconds 60
    try {
        $items = [System.Collections.Generic.List[object]]::new()
        $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $nextUrl = "$endpoint$cleanPath"
        $page = 0
        while (-not [string]::IsNullOrWhiteSpace($nextUrl)) {
            $page++
            if ($page -gt 500) { throw (Protect-DroverLogText "Too many Graph pages when reading '$cleanPath'.") }
            Test-DroverAllowedEndpoint -Url $nextUrl -ExpectedEndpoint $endpoint
            if (-not $visited.Add($nextUrl)) { throw (Protect-DroverLogText "Repeated Graph page URL when reading '$cleanPath'.") }

            $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $nextUrl)
            $req.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $tok)
            $req.Headers.Accept.Add([System.Net.Http.Headers.MediaTypeWithQualityHeaderValue]::new('application/json'))
            $resp = $http.SendAsync($req).GetAwaiter().GetResult()
            $req.Dispose()
            try {
                $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if (-not $resp.IsSuccessStatusCode) {
                    throw (Protect-DroverLogText "Microsoft Graph GET '$cleanPath' returned HTTP $([int]$resp.StatusCode): $body")
                }
                if ([string]::IsNullOrWhiteSpace($body)) { break }
                $doc = ConvertFrom-DroverJson $body
                if ($doc -is [System.Collections.IDictionary]) {
                    $val = Get-DroverDictValue $doc @('value')
                    if ($val -is [System.Collections.IList]) {
                        foreach ($v in $val) { $items.Add($v) }
                    }
                    $nextUrl = [string](Get-DroverDictValue $doc @('@odata.nextLink') '')
                }
                else { break }
            }
            finally { $resp.Dispose() }
        }
        return $items.ToArray()
    }
    finally { $http.Dispose() }
}
