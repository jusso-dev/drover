# Native PowerShell Unified Defender Policy, Exclusion & Automatic Attack Disruption Control Plane (PS 5.1 & 7+ compatible)

$script:DroverBroadRootExclusions = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    '*', '*.*', 'c:', 'c:\', 'c:\*', 'd:', 'd:\', 'd:\*',
    '%systemdrive%', '%systemdrive%\*', '%windir%', '%windir%\*',
    'c:\windows', 'c:\windows\', 'c:\windows\*',
    'c:\users', 'c:\users\', 'c:\users\*',
    'c:\programdata', 'c:\programdata\', 'c:\programdata\*',
    'c:\temp', 'c:\temp\', 'c:\temp\*',
    '/', '/*', '/tmp', '/tmp/*', '/var/tmp', '/var/tmp/*'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDangerousExclusions = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    '.ps1', '*.ps1', 'ps1', '.bat', '*.bat', 'bat', '.cmd', '*.cmd', '.vbs', '*.vbs', 'vbs',
    '.js', '*.js', '.jse', '*.jse', '.hta', '*.hta', '.exe', '*.exe', 'exe', '.dll', '*.dll', 'dll', '.scr', '*.scr',
    'powershell.exe', 'pwsh.exe', 'cmd.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe',
    'certutil.exe', 'wscript.exe', 'cscript.exe', 'wmic.exe', 'bitsadmin.exe', 'msiexec.exe', 'curl.exe'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverTier0Roles = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'DomainController', 'EntraConnect', 'ADConnect', 'Pki', 'CertificateAuthority', 'Hypervisor', 'BackupServer', 'IdentityProvider'
), [StringComparer]::OrdinalIgnoreCase)

function Read-DroverExclusionSnapshot {
    param([string]$Path)
    $resolved = Resolve-DroverPath $Path
    $entries = [System.Collections.Generic.List[object]]::new()
    $tenantId = ''
    if (Test-Path -LiteralPath $resolved -PathType Container) {
        $tenantId = [System.IO.Path]::GetFileName($resolved.TrimEnd('\', '/'))
        $files = @(Get-ChildItem -LiteralPath $resolved -File | Where-Object { $_.Extension.ToLowerInvariant() -in '.yaml', '.yml', '.json' } | Sort-Object Name)
        foreach ($f in $files) {
            $raw = [System.IO.File]::ReadAllText($f.FullName)
            if ($f.Extension.ToLowerInvariant() -eq '.json') {
                $doc = ConvertFrom-DroverJson $raw
                foreach ($e in (Get-DroverDictList $doc @('Entries', 'entries'))) { $entries.Add($e) }
            }
            else {
                $parsed = ConvertFrom-DroverYaml $raw
                if ($parsed -is [System.Collections.IDictionary]) {
                    $nested = Get-DroverDictValue $parsed @('entries', 'Entries')
                    if ($nested -is [System.Collections.IList]) { foreach ($e in $nested) { $entries.Add($e) } }
                    else { $entries.Add($parsed) }
                }
                elseif ($parsed -is [System.Collections.IList]) { foreach ($e in $parsed) { $entries.Add($e) } }
            }
        }
        return @{ TenantId = $tenantId; Entries = $entries.ToArray(); Warnings = @() }
    }

    $text = [System.IO.File]::ReadAllText($resolved)
    $ext = [System.IO.Path]::GetExtension($resolved).ToLowerInvariant()
    if ($ext -in '.yaml', '.yml') {
        $parsed = ConvertFrom-DroverYaml $text
        $list = if ($parsed -is [System.Collections.IDictionary]) {
            $nested = Get-DroverDictValue $parsed @('entries', 'Entries')
            if ($nested -is [System.Collections.IList]) { @($nested) } else { @($parsed) }
        } elseif ($parsed -is [System.Collections.IList]) { @($parsed) } else { @() }
        return @{ TenantId = [System.IO.Path]::GetFileNameWithoutExtension($resolved); Entries = $list; Warnings = @() }
    }
    $doc = ConvertFrom-DroverJson $text
    return @{
        TenantId = [string](Get-DroverDictValue $doc @('TenantId', 'tenantId') '')
        Entries  = (Get-DroverDictList $doc @('Entries', 'entries'))
        Warnings = @((Get-DroverDictList $doc @('Warnings', 'warnings')) | ForEach-Object { [string]$_ })
    }
}

function Invoke-DroverCollectLiveExclusions {
    param(
        [object]$Client = $null,
        [string]$TenantId = $null,
        [string]$GraphAccessToken = $null,
        [string]$Cloud = 'AzurePublic'
    )
    $entries = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()

    try {
        foreach ($pol in @(Invoke-DroverGraphGetPaged -RelativePath '/beta/deviceManagement/configurationPolicies' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
            $name = [string](Get-DroverDictValue $pol @('name') '(unnamed policy)')
            $pid = [string](Get-DroverDictValue $pol @('id') $name)
            $tf = [string](Get-DroverDictValue (Get-DroverDictValue $pol @('templateReference')) @('templateFamily') '')
            if ($tf.IndexOf('endpointSecurity', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $name -notmatch 'Defender|ASR|Exclusion') { continue }
            foreach ($s in (Get-DroverDictList $pol @('settings'))) {
                $inst = Get-DroverDictValue $s @('settingInstance')
                if (-not ($inst -is [System.Collections.IDictionary])) { continue }
                $defId = [string](Get-DroverDictValue $inst @('settingDefinitionId') '')
                if ($defId -match '(?i)excludedpaths|excludedextensions|excludedprocesses') {
                    $cat = if ($defId -match '(?i)extension') { 'Extension' } elseif ($defId -match '(?i)process') { 'Process' } else { 'Path' }
                    foreach ($v in (Get-DroverDictList $inst @('simpleSettingCollectionValue'))) {
                        $txt = [string](Get-DroverDictValue $v @('value') '')
                        if (-not [string]::IsNullOrWhiteSpace($txt)) {
                            $entries.Add([ordered]@{ id = "${pid}:${cat}:${txt}"; source = 'MDE-AV'; category = $cat; value = $txt; policyName = $name; action = 'Exclude' })
                        }
                    }
                }
                elseif ($defId -match '(?i)attacksurfacereduction') {
                    $rawAct = [string](Get-DroverDictValue (Get-DroverDictValue $inst @('choiceSettingValue')) @('value') 'Audit')
                    $norm = if ($rawAct -match '(?i)block') { 'Block' } elseif ($rawAct -match '(?i)audit') { 'Audit' } elseif ($rawAct -match '(?i)off|disable') { 'Disabled' } else { $rawAct }
                    $ruleSlug = ($defId -split '_')[-1]
                    $entries.Add([ordered]@{ id = "${pid}:${defId}"; source = 'MDE-ASR'; category = 'AsrRule'; value = $ruleSlug; policyName = $name; action = $norm })
                }
            }
        }
    }
    catch { $warnings.Add("Could not read Intune Endpoint Security policies: $(($_.Exception.Message -split "`n")[0])") }

    try {
        foreach ($ind in @(Invoke-DroverGraphGetPaged -RelativePath '/beta/security/tiIndicators' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
            $val = [string](Get-DroverDictValue $ind @('fileHashValue', 'networkIPv4', 'domainName', 'url', 'description') '')
            if ([string]::IsNullOrWhiteSpace($val)) { continue }
            $cat = if (Get-DroverDictValue $ind @('fileHashValue')) { 'FileHash' } elseif (Get-DroverDictValue $ind @('networkIPv4')) { 'IpAddress' } elseif (Get-DroverDictValue $ind @('domainName')) { 'Domain' } else { 'Url' }
            $entries.Add([ordered]@{
                id            = [string](Get-DroverDictValue $ind @('id') $val)
                source        = 'MDE-Indicator'
                category      = $cat
                value         = $val
                policyName    = [string](Get-DroverDictValue $ind @('targetProduct') 'Microsoft Defender ATP')
                action        = [string](Get-DroverDictValue $ind @('action') 'Alert')
                justification = Get-DroverDictValue $ind @('description')
                createdAt     = Get-DroverDictValue $ind @('ingestedDateTime')
                expiresAt     = Get-DroverDictValue $ind @('expirationDateTime')
            })
        }
    }
    catch { $warnings.Add("Could not read Defender indicators: $(($_.Exception.Message -split "`n")[0])") }

    try {
        foreach ($t in @(Invoke-DroverGraphGetPaged -RelativePath '/beta/security/alertTuningRules' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
            $entries.Add([ordered]@{
                id            = [string](Get-DroverDictValue $t @('id') '')
                source        = 'AlertTuning'
                category      = 'AlertRule'
                value         = [string](Get-DroverDictValue $t @('displayName', 'ruleName') '(unnamed tuning rule)')
                policyName    = 'Defender Alert Tuning'
                action        = [string](Get-DroverDictValue $t @('action') 'Suppress')
                owner         = Get-DroverDictValue $t @('createdBy')
                justification = Get-DroverDictValue $t @('description')
                createdAt     = Get-DroverDictValue $t @('createdDateTime')
                expiresAt     = Get-DroverDictValue $t @('expirationDateTime')
            })
        }
    }
    catch { $warnings.Add("Could not read Defender alert tuning rules: $(($_.Exception.Message -split "`n")[0])") }

    return @{ TenantId = [string](Get-DroverCoalesce $TenantId 'default'); Entries = $entries.ToArray(); Warnings = $warnings.ToArray() }
}

function Invoke-DroverExclusionAudit {
    param(
        [hashtable]$Current,
        [hashtable]$Baseline = $null,
        [Nullable[DateTimeOffset]]$Now = $null
    )
    $clock = if ($null -ne $Now) { [DateTimeOffset]$Now } else { [DateTimeOffset]::UtcNow }
    $findings = [System.Collections.Generic.List[object]]::new()
    $byVal = @{}
    $counts = [ordered]@{}

    $normEntries = [System.Collections.Generic.List[object]]::new()
    foreach ($raw in @($Current.Entries)) {
        $src = [string](Get-DroverDictValue $raw @('Source', 'source') 'MDE-AV')
        $cat = [string](Get-DroverDictValue $raw @('Category', 'category') 'Path')
        $val = ([string](Get-DroverDictValue $raw @('Value', 'value') '')).Trim()
        $pol = [string](Get-DroverDictValue $raw @('PolicyName', 'policyName') '')
        $act = [string](Get-DroverDictValue $raw @('Action', 'action') 'Exclude')
        $own = [string](Get-DroverDictValue $raw @('Owner', 'owner') '')
        $tkt = [string](Get-DroverDictValue $raw @('Ticket', 'ticket') '')
        $jst = [string](Get-DroverDictValue $raw @('Justification', 'justification') '')
        $scp = [string](Get-DroverDictValue $raw @('Scope', 'scope') '')
        $crRaw = Get-DroverDictValue $raw @('CreatedAt', 'createdAt')
        $exRaw = Get-DroverDictValue $raw @('ExpiresAt', 'expiresAt')
        $crDt = [DateTimeOffset]::MinValue; $hasCr = ($null -ne $crRaw -and [DateTimeOffset]::TryParse([string]$crRaw, [ref]$crDt))
        $exDt = [DateTimeOffset]::MinValue; $hasEx = ($null -ne $exRaw -and [DateTimeOffset]::TryParse([string]$exRaw, [ref]$exDt))

        $entryObj = [ordered]@{
            id            = [string](Get-DroverDictValue $raw @('Id', 'id') '')
            source        = $src; category = $cat; value = $val; policyName = $pol; action = $act
            owner         = $(if ($own) { $own } else { $null })
            ticket        = $(if ($tkt) { $tkt } else { $null })
            justification = $(if ($jst) { $jst } else { $null })
            scope         = $(if ($scp) { $scp } else { $null })
        }
        $normEntries.Add($entryObj)
        if (-not $counts.Contains($src)) { $counts[$src] = 0 }
        $counts[$src] = [int]$counts[$src] + 1

        $isAllow = $act -in 'Exclude', 'Allow', 'Suppress'
        $normVal = $val.TrimEnd('\', '/')
        if ($isAllow -and ($script:DroverBroadRootExclusions.Contains($val) -or $script:DroverBroadRootExclusions.Contains($normVal) -or $val.StartsWith('*\') -or $val -eq '**')) {
            $findings.Add([PSCustomObject]@{ Severity = 'Critical'; Code = 'DR-EXCL-001'; Source = $src; Value = $val; PolicyName = $pol; Message = "Overly broad or root-level exclusion '$val' blinds Defender across large swathes of the filesystem."; Fix = 'Replace with a narrowly scoped full path, signed publisher rule, or specific file hash.' })
        }

        $leafParts = @($val -split '[\\/]+' | Where-Object { $_ })
        $leaf = if ($leafParts.Count -gt 0) { $leafParts[-1] } else { $val }
        if ($isAllow -and ($script:DroverDangerousExclusions.Contains($val) -or $script:DroverDangerousExclusions.Contains($leaf))) {
            $findings.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-EXCL-002'; Source = $src; Value = $val; PolicyName = $pol; Message = "High-risk script/binary or LOLBin exclusion '$val' enables trivial defence evasion."; Fix = 'Remove global extension/LOLBin exclusion and scope to signed scripts or vetted directories.' })
        }

        if ($src -ieq 'MDE-ASR' -and $cat -ieq 'AsrRule' -and $act -in 'Audit', 'Disabled', 'Off') {
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-EXCL-003'; Source = $src; Value = $val; PolicyName = $pol; Message = "Attack Surface Reduction rule '$val' is set to '$act' instead of 'Block'."; Fix = 'Promote this ASR rule to Block mode after verifying telemetry.' })
        }

        if ($isAllow) {
            if ($hasEx -and $exDt -lt $clock) {
                $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-EXCL-004'; Source = $src; Value = $val; PolicyName = $pol; Message = "Exclusion/allowlist '$val' expired on $($exDt.ToString('yyyy-MM-dd')) but is still present."; Fix = 'Remove the expired entry or renew with a reviewed ticket.' })
            }
            elseif ([string]::IsNullOrWhiteSpace($own) -and [string]::IsNullOrWhiteSpace($tkt) -and [string]::IsNullOrWhiteSpace($jst)) {
                $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-EXCL-004'; Source = $src; Value = $val; PolicyName = $pol; Message = "Exclusion '$val' has no recorded owner, ticket, or justification."; Fix = 'Document owner, ticket ID, and expiry date in GitOps exclusion metadata.' })
            }
            elseif ($hasCr -and ($clock - $crDt).TotalDays -gt 180 -and -not $hasEx) {
                $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-EXCL-004'; Source = $src; Value = $val; PolicyName = $pol; Message = "Permanent exclusion '$val' is $([int]($clock - $crDt).TotalDays) days old with no expiry date."; Fix = 'Recertify this exclusion and set an expiry date.' })
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $lk = $val.ToLowerInvariant()
            if (-not $byVal.ContainsKey($lk)) { $byVal[$lk] = [System.Collections.Generic.List[object]]::new() }
            $byVal[$lk].Add($entryObj)
        }
    }

    foreach ($lk in $byVal.Keys) {
        $list = $byVal[$lk]
        $srcs = @($list | ForEach-Object { $_.source } | Sort-Object -Unique)
        if ($srcs.Count -gt 1) {
            $acts = @($list | ForEach-Object { $_.action } | Sort-Object -Unique)
            $desc = if ($acts.Count -gt 1) { "conflicting actions ($($acts -join ' vs '))" } else { 'duplicate definitions' }
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-EXCL-005'; Source = ($srcs -join '+'); Value = $list[0].value; PolicyName = (@($list | ForEach-Object { $_.policyName } | Sort-Object -Unique) -join ', '); Message = "Entry '$($list[0].value)' appears across multiple portals ($($srcs -join ', ')) with $desc."; Fix = 'Consolidate into one authoritative policy surface and remove the duplicate.' })
        }
    }

    $drift = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $Baseline) {
        $keyOf = { param($e) "$([string](Get-DroverDictValue $e @('Source', 'source') ''))|$([string](Get-DroverDictValue $e @('Category', 'category') ''))|$(([string](Get-DroverDictValue $e @('Value', 'value') '')).Trim())".ToLowerInvariant() }
        $baseMap = @{}; foreach ($b in @($Baseline.Entries)) { $baseMap[(& $keyOf $b)] = $b }
        $curMap  = @{}; foreach ($c in $normEntries) { $curMap[(& $keyOf $c)] = $c }

        foreach ($k in $curMap.Keys) {
            $c = $curMap[$k]
            if (-not $baseMap.ContainsKey($k)) {
                $drift.Add([PSCustomObject]@{ Kind = 'Added'; Source = $c.source; Category = $c.category; Value = $c.value; Detail = "Present in live/current policy '$($c.policyName)' ($($c.action)) but absent from Git baseline." })
            }
            else {
                $b = $baseMap[$k]
                $bAct = [string](Get-DroverDictValue $b @('Action', 'action') '')
                $bScp = [string](Get-DroverDictValue $b @('Scope', 'scope') '')
                if ($c.action -ine $bAct -or ([string]$c.scope) -ine $bScp) {
                    $drift.Add([PSCustomObject]@{ Kind = 'Modified'; Source = $c.source; Category = $c.category; Value = $c.value; Detail = "Changed from action='$bAct' scope='$bScp' to action='$($c.action)' scope='$($c.scope)'." })
                }
            }
        }
        foreach ($k in $baseMap.Keys) {
            if (-not $curMap.ContainsKey($k)) {
                $b = $baseMap[$k]
                $drift.Add([PSCustomObject]@{ Kind = 'Removed'; Source = [string](Get-DroverDictValue $b @('Source', 'source') ''); Category = [string](Get-DroverDictValue $b @('Category', 'category') ''); Value = [string](Get-DroverDictValue $b @('Value', 'value') ''); Detail = 'Expected by Git baseline but missing from current snapshot.' })
            }
        }
    }

    $critErr = @($findings | Where-Object { $_.Severity -in 'Critical', 'Error' }).Count
    $warnCnt = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    return [PSCustomObject]@{
        PSTypeName           = 'Drover.DefenderExclusionAuditReport'
        TenantId             = [string]$Current.TenantId
        GeneratedAt          = $clock
        TotalEntries         = $normEntries.Count
        CountsBySource       = $counts
        CriticalOrErrorCount = $critErr
        WarningCount         = $warnCnt
        HasDrift             = ($drift.Count -gt 0)
        Findings             = $findings.ToArray()
        DriftItems           = $drift.ToArray()
        Entries              = $normEntries.ToArray()
        Warnings             = @($Current.Warnings)
    }
}

function Build-DroverExclusionExportFiles {
    param([object[]]$Entries)
    $groups = @{}
    foreach ($e in $Entries) {
        $src = [string](Get-DroverDictValue $e @('source', 'Source') 'mde-av')
        if (-not $groups.ContainsKey($src)) { $groups[$src] = [System.Collections.Generic.List[object]]::new() }
        $groups[$src].Add($e)
    }
    $files = [ordered]@{}
    foreach ($src in ($groups.Keys | Sort-Object)) {
        $sorted = @($groups[$src] | Sort-Object @{ Expression = { [string]$_.category } }, @{ Expression = { [string]$_.value } })
        $files["$(Get-DroverSafeSlug $src 'exclusions').yaml"] = ConvertTo-DroverYaml $sorted
    }
    return $files
}

function Get-DroverInferredAssetRole {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    if ($Name -match '(?i)(dc0|-dc|^dc-)') { return 'DomainController' }
    if ($Name -match '(?i)(adconnect|entraconnect|aadconnect)') { return 'EntraConnect' }
    if ($Name -match '(?i)(pki|rootca|subca)') { return 'Pki' }
    if ($Name -match '(?i)(veeam|backup)') { return 'BackupServer' }
    return $null
}

function Invoke-DroverDisruptionCheck {
    param(
        [hashtable]$Snapshot,
        [string[]]$ExtraVips = @()
    )
    $findings = [System.Collections.Generic.List[object]]::new()
    $score = 100
    $vipSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($v in $ExtraVips) { if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$vipSet.Add($v.Trim()) } }

    $identities = @($Snapshot.Identities)
    $assets = @($Snapshot.Assets)

    # 1. Break-glass protection
    $bgAll = @($identities | Where-Object { [string](Get-DroverDictValue $_ @('Kind', 'kind') '') -ieq 'BreakGlass' })
    $bgProt = @($bgAll | Where-Object { [bool](Get-DroverDictValue $_ @('ExcludedFromDisruption', 'excludedFromDisruption') $false) })
    if ($bgAll.Count -lt 2) {
        $score -= 25
        $findings.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DISR-001'; Category = 'BreakGlass'; Subject = 'EmergencyAccess'; Message = "Only $($bgAll.Count) break-glass account(s) identified (minimum 2 required)."; Fix = 'Provision at least 2 cloud-only break-glass accounts and explicitly exclude them from Automatic Attack Disruption.' })
    }
    foreach ($bg in @($bgAll | Where-Object { -not [bool](Get-DroverDictValue $_ @('ExcludedFromDisruption', 'excludedFromDisruption') $false) })) {
        $score -= 20
        $subj = [string](Get-DroverDictValue $bg @('UserPrincipalName', 'userPrincipalName', 'DisplayName', 'displayName') '')
        $findings.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DISR-001'; Category = 'BreakGlass'; Subject = $subj; Message = "Break-glass account '$subj' is NOT excluded from Automatic Attack Disruption."; Fix = 'Add this account to your Defender XDR / Entra break-glass exclusion group.' })
    }

    # 2. Tier-0 servers
    $tier0 = @($assets | Where-Object {
        $role = [string](Get-DroverDictValue $_ @('Role', 'role') '')
        $name = [string](Get-DroverDictValue $_ @('Name', 'name') '')
        $script:DroverTier0Roles.Contains($role) -or ($null -ne (Get-DroverInferredAssetRole $name))
    })
    $tier0Prot = @($tier0 | Where-Object {
        [bool](Get-DroverDictValue $_ @('ExcludedFromIsolation', 'excludedFromIsolation') $false) -or
        [string](Get-DroverDictValue $_ @('Criticality', 'criticality') '') -ieq 'VeryHigh'
    })
    foreach ($a in $tier0) {
        $name = [string](Get-DroverDictValue $a @('Name', 'name') '')
        $role = [string](Get-DroverDictValue $a @('Role', 'role') '')
        $crit = [string](Get-DroverDictValue $a @('Criticality', 'criticality') 'Normal')
        $excl = [bool](Get-DroverDictValue $a @('ExcludedFromIsolation', 'excludedFromIsolation') $false)
        if ($crit -ine 'VeryHigh') {
            $score -= 10
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-DISR-002'; Category = 'Tier0Asset'; Subject = $name; Message = "Tier-0 asset '$name' ($role) has criticality '$crit' instead of 'VeryHigh'."; Fix = 'Mark Tier-0 servers as VeryHigh criticality in Defender asset management.' })
        }
        if (-not $excl -and $role -in 'DomainController', 'EntraConnect') {
            $score -= 10
            $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-DISR-002'; Category = 'Tier0Asset'; Subject = $name; Message = "Core identity host '$name' ($role) has no isolation guardrail; accidental isolation risks tenant-wide outage."; Fix = 'Verify containment scope and test the un-isolate rollback runbook before enforcing Attack Disruption.' })
        }
    }

    # 3. Privileged / legacy-auth service identities
    $riskySvc = @($identities | Where-Object {
        $k = [string](Get-DroverDictValue $_ @('Kind', 'kind') '')
        ($k -in 'ServiceAccount', 'ServicePrincipal') -and
        ([bool](Get-DroverDictValue $_ @('IsPrivileged', 'isPrivileged') $false) -or [bool](Get-DroverDictValue $_ @('UsesLegacyOrInteractiveAuth', 'usesLegacyOrInteractiveAuth') $false)) -and
        (-not [bool](Get-DroverDictValue $_ @('ExcludedFromDisruption', 'excludedFromDisruption') $false))
    })
    foreach ($svc in $riskySvc) {
        $score -= 8
        $subj = [string](Get-DroverDictValue $svc @('UserPrincipalName', 'userPrincipalName', 'DisplayName', 'displayName') '')
        $findings.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-DISR-003'; Category = 'ServiceIdentity'; Subject = $subj; Message = "Privileged/automation identity '$subj' is unprotected against automated suspension."; Fix = 'Migrate to Managed Identity / workload federation or document fast re-enable ownership.' })
    }

    # 4. VIPs
    $vips = @($identities | Where-Object {
        ([string](Get-DroverDictValue $_ @('Kind', 'kind') '') -ieq 'Executive') -or
        $vipSet.Contains([string](Get-DroverDictValue $_ @('UserPrincipalName', 'userPrincipalName') '')) -or
        $vipSet.Contains([string](Get-DroverDictValue $_ @('DisplayName', 'displayName') ''))
    })
    foreach ($v in @($vips | Where-Object { -not [bool](Get-DroverDictValue $_ @('ExcludedFromDisruption', 'excludedFromDisruption') $false) })) {
        $score -= 5
        $subj = [string](Get-DroverDictValue $v @('UserPrincipalName', 'userPrincipalName', 'DisplayName', 'displayName') '')
        $findings.Add([PSCustomObject]@{ Severity = 'Info'; Code = 'DR-DISR-004'; Category = 'VIP'; Subject = $subj; Message = "Executive/VIP '$subj' is in scope for Automatic Attack Disruption without an executive escalation tag."; Fix = 'Keep Attack Disruption active for VIPs, with a documented SOC executive fast-recovery runbook.' })
    }

    if ($score -lt 0) { $score = 0 }
    if ($score -gt 100) { $score = 100 }
    $errCount = @($findings | Where-Object { $_.Severity -eq 'Error' }).Count
    $warnCount = @($findings | Where-Object { $_.Severity -eq 'Warning' }).Count
    $status = if ($errCount -eq 0 -and $score -ge 80) { 'Ready' } elseif ($errCount -eq 0 -and $score -ge 55) { 'Caution' } else { 'HighBlastRadius' }

    return [PSCustomObject]@{
        PSTypeName                        = 'Drover.DisruptionReadinessReport'
        TenantId                          = [string]$Snapshot.TenantId
        GeneratedAt                       = [DateTimeOffset]::UtcNow
        AutomaticAttackDisruptionEnabled  = [bool]$Snapshot.AutomaticAttackDisruptionEnabled
        ReadinessScore                    = $score
        Status                            = $status
        SafeToEnable                      = ($errCount -eq 0 -and $score -ge 75)
        BreakGlassProtectedCount          = $bgProt.Count
        Tier0AssetCount                   = $tier0.Count
        Tier0ProtectedCount               = $tier0Prot.Count
        VipCount                          = $vips.Count
        RiskyServiceIdentityCount         = $riskySvc.Count
        ErrorCount                        = $errCount
        WarningCount                      = $warnCount
        Findings                          = $findings.ToArray()
        RollbackChecklist                 = @(
            '1. Device isolation rollback: Defender portal > Assets > Devices > Release from isolation (or Graph POST /security/machines/{id}/unisolate).'
            '2. Disabled Entra user rollback: Entra admin center > Users > Account enabled = Yes + confirm user risk state before restoring sessions.'
            '3. Contained AD user rollback: Defender Action Center > History > select Contain user > Undo.'
            '4. Record incident ID and add targeted Alert Tuning or asset criticality tag before re-enabling disruption.'
        )
        Warnings                          = @($Snapshot.Warnings)
    }
}
