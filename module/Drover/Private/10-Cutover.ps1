# Native PowerShell Sentinel-to-Defender unified portal cutover preflight and non-destructive auto-refactorer (PS 5.1 & 7+ compatible)

$script:DroverXdrTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'DeviceEvents', 'DeviceFileEvents', 'DeviceFileCertificateInfo', 'DeviceImageLoadEvents',
    'DeviceInfo', 'DeviceLogonEvents', 'DeviceNetworkEvents', 'DeviceNetworkInfo',
    'DeviceProcessEvents', 'DeviceRegistryEvents',
    'EmailEvents', 'EmailAttachmentInfo', 'EmailPostDeliveryEvents', 'EmailUrlInfo',
    'UrlClickEvents', 'IdentityDirectoryEvents', 'IdentityLogonEvents', 'IdentityQueryEvents',
    'CloudAppEvents', 'AlertEvidence', 'AlertInfo',
    'MessageEvents', 'MessageUrlInfo',
    'EntraIdSignInEvents', 'EntraIdSpnSignInEvents', 'CloudProcessEvents', 'CloudAuditEvents'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDefenderConnectorKinds = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'MicrosoftThreatProtection',
    'MicrosoftDefenderAdvancedThreatProtection',
    'OfficeATP',
    'MicrosoftCloudAppSecurity',
    'AzureActiveDirectoryIdentityProtection',
    'MicrosoftDefenderForIdentity',
    'DefenderForCloud'
), [StringComparer]::OrdinalIgnoreCase)

function Get-DroverSafeSlug {
    param([string]$Text, [string]$Fallback = 'item')
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Fallback }
    $sb = [System.Text.StringBuilder]::new()
    foreach ($ch in $Text.ToCharArray()) {
        if ([char]::IsLetterOrDigit($ch)) { [void]$sb.Append([char]::ToLowerInvariant($ch)) }
        else { [void]$sb.Append('-') }
    }
    $s = ($sb.ToString() -replace '-+', '-').Trim('-')
    if ([string]::IsNullOrWhiteSpace($s)) { return $Fallback }
    return $s
}

function ConvertTo-DroverDefenderSchedule {
    param([object]$Rule)
    $kind = [string](Get-DroverCoalesce $Rule.Kind '')
    if ($kind -ieq 'NRT') { return 'PT0S' }
    $ts = [TimeSpan]::Zero
    if (-not (TryParse-DroverIsoDuration ([string]$Rule.QueryFrequency) ([ref]$ts))) { return 'PT1H' }
    if ($ts -le [TimeSpan]::FromMinutes(15)) { return 'PT0S' }
    if ($ts -le [TimeSpan]::FromHours(1))    { return 'PT1H' }
    if ($ts -le [TimeSpan]::FromHours(3))    { return 'PT3H' }
    if ($ts -le [TimeSpan]::FromHours(12))   { return 'PT12H' }
    return 'P1D'
}

function Get-DroverCustomDetectionGaps {
    param([object]$Rule)
    $gaps = [System.Collections.Generic.List[string]]::new()
    if ($Rule.SuppressionEnabled) {
        $gaps.Add('Sentinel suppression is not available on Defender custom detections.')
    }
    $ic = $Rule.IncidentConfiguration
    if ($ic -and $null -ne $ic.CreateIncident -and -not [bool]$ic.CreateIncident) {
        $gaps.Add('Alert-only (createIncident: false) is not supported; Defender custom detections always raise alerts into incidents.')
    }
    if ($ic -and $ic.GroupingConfiguration -and [bool]$ic.GroupingConfiguration.Enabled) {
        $gaps.Add('Alert grouping is portal-only preview (not configurable via Graph v1.0).')
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Rule.Description) -and ([string]$Rule.Description).IndexOf('#DONT_CORR#', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $gaps.Add('#DONT_CORR# correlation exclusion must be configured in the Defender portal.')
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Rule.Query) -and ([string]$Rule.Query).IndexOf('_GetWatchlist', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $gaps.Add('Query calls _GetWatchlist(), which is Sentinel-only and unavailable in Defender Advanced Hunting.')
    }
    if ($null -ne $Rule.TriggerThreshold -and [int]$Rule.TriggerThreshold -gt 0) {
        $gaps.Add("TriggerThreshold > $($Rule.TriggerThreshold) must be expressed inside KQL (e.g. summarize/where) for Defender custom detections.")
    }
    $qf = [string](Get-DroverCoalesce $Rule.QueryFrequency '')
    $qp = [string](Get-DroverCoalesce $Rule.QueryPeriod '')
    if (-not [string]::IsNullOrWhiteSpace($qf) -and -not [string]::IsNullOrWhiteSpace($qp) -and $qf -ine $qp) {
        $gaps.Add("Lookback ($qp) differs from frequency ($qf); Defender Graph v1.0 uses a fixed lookback per schedule.")
    }
    return $gaps.ToArray()
}

function Build-DroverCustomDetectionScaffoldPayload {
    param([object]$Rule, [string[]]$Gaps)
    $freq = ConvertTo-DroverDefenderSchedule -Rule $Rule
    $desc = [string](Get-DroverCoalesce $Rule.Description '')
    $note = if ($Gaps.Count -eq 0) { $desc } else { ("$desc`n`n[Drover cutover scaffold notes: $($Gaps -join ' | ')]").Trim() }
    $sev = switch (([string](Get-DroverCoalesce $Rule.Severity 'Medium')).ToLowerInvariant()) {
        'high'   { 'high' }
        'medium' { 'medium' }
        'low'    { 'low' }
        default  { 'informational' }
    }
    $tactics = @($Rule.Tactics | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    $category = if ($tactics.Count -gt 0) { [string]$tactics[0] } else { 'SuspiciousActivity' }
    $techniques = @($Rule.Techniques | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })

    return [ordered]@{
        displayName     = [string]$Rule.DisplayName
        description     = $note
        status          = 'disabled'
        queryCondition  = [ordered]@{ queryText = [string]$Rule.Query }
        schedule        = [ordered]@{ frequency = $freq }
        detectionAction = [ordered]@{
            alertTemplate       = [ordered]@{
                title           = [string]$Rule.DisplayName
                description     = $note
                severity        = $sev
                category        = $category
                mitreTechniques = $techniques
                impactedAssets  = @()
            }
            organizationalScope = $null
            automatedActions    = [ordered]@{}
        }
    }
}

function Update-DroverPlaybookUpnEquals {
    param([string]$JsonText, [System.Collections.Generic.List[string]]$Changes)
    $sb = [System.Text.StringBuilder]::new($JsonText.Length)
    $i = 0
    while ($i -lt $JsonText.Length) {
        $idx = $JsonText.IndexOf('equals(', $i, [StringComparison]::OrdinalIgnoreCase)
        if ($idx -lt 0) { [void]$sb.Append($JsonText, $i, $JsonText.Length - $i); break }
        [void]$sb.Append($JsonText, $i, $idx - $i)
        $start = $idx + 7
        $depth = 1; $commaPos = -1; $j = $start; $inSingle = $false
        while ($j -lt $JsonText.Length -and $depth -gt 0) {
            $ch = $JsonText[$j]
            if ($ch -eq "'") { $inSingle = -not $inSingle }
            elseif (-not $inSingle) {
                if ($ch -eq '(') { $depth++ }
                elseif ($ch -eq ')') { $depth-- }
                elseif ($ch -eq ',' -and $depth -eq 1 -and $commaPos -lt 0) { $commaPos = $j }
            }
            $j++
        }
        if ($depth -eq 0 -and $commaPos -gt $start) {
            $arg1 = $JsonText.Substring($start, $commaPos - $start).Trim()
            $arg2 = $JsonText.Substring($commaPos + 1, ($j - 1) - ($commaPos + 1)).Trim()
            $isAccountUpn =
                (($arg1.IndexOf('AccountName', [StringComparison]::OrdinalIgnoreCase) -ge 0) -and (($arg2.IndexOf('UserPrincipalName', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($arg2.IndexOf('upn', [StringComparison]::OrdinalIgnoreCase) -ge 0))) -or
                (($arg2.IndexOf('AccountName', [StringComparison]::OrdinalIgnoreCase) -ge 0) -and (($arg1.IndexOf('UserPrincipalName', [StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($arg1.IndexOf('upn', [StringComparison]::OrdinalIgnoreCase) -ge 0)))
            if ($isAccountUpn -and $arg1.IndexOf('split(', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $arg2.IndexOf('split(', [StringComparison]::OrdinalIgnoreCase) -lt 0) {
                $original = $JsonText.Substring($idx, $j - $idx)
                $rewritten = "equals(toLower(split($arg1, '@')[0]), toLower(split($arg2, '@')[0]))"
                $Changes.Add("Patched UPN-sensitive expression '$original' to prefix-safe toLower(split(..., '@')[0]) comparison.")
                [void]$sb.Append($rewritten)
                $i = $j
                continue
            }
        }
        [void]$sb.Append('equals(')
        $i = $start
    }
    return $sb.ToString()
}

function Invoke-DroverCutoverPreflight {
    param(
        [object]$Client = $null,
        [object]$Bundle = $null,
        [string]$TenantId = $null,
        [string]$GraphAccessToken = $null,
        [string]$Cloud = 'AzurePublic'
    )
    $warnings = [System.Collections.Generic.List[string]]::new()
    $findings = [System.Collections.Generic.List[object]]::new()
    $activeConnectors = [System.Collections.Generic.List[string]]::new()
    $playbooks = [System.Collections.Generic.List[object]]::new()
    $defenderEnabledNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    if ($null -ne $Bundle) {
        $targetName = if ([string]::IsNullOrWhiteSpace([string]$Bundle.Name)) { 'offline-bundle' } else { [string]$Bundle.Name }
        $rules = @($Bundle.AnalyticRules)
        $autos = @($Bundle.AutomationRules)
        $hunts = @($Bundle.HuntingQueries)
        foreach ($iss in (Invoke-DroverDefenderReadinessCheck -Rules $rules -AutomationRules $autos).Issues) {
            $findings.Add((New-DroverDoctorFinding $iss.Severity $iss.Code $iss.ResourceType $iss.ResourceName $iss.Message))
        }
    }
    else {
        $targetName = [string]$Client.Target.WorkspaceName
        foreach ($f in @(Invoke-DroverDoctorUnified -Client $Client)) { $findings.Add($f) }
        $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
        $autos = @(Invoke-DroverClient -Client $Client -Action 'ListAutomationRules')
        $hunts = @(Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')

        try {
            $rawConns = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = 'dataConnectors' })
            foreach ($c in $rawConns) {
                $kind = [string](Get-DroverDictValue $c @('kind') (Get-DroverDictValue $c @('name') ''))
                if ($script:DroverDefenderConnectorKinds.Contains($kind)) { $activeConnectors.Add($kind) }
            }
        }
        catch { $warnings.Add("Data connectors could not be read: $(($_.Exception.Message -split "`n")[0])") }

        # Optional Defender XDR duplicate detection check (when mock has graph entries or Graph credentials supplied)
        $checkGraph = ($Client.Kind -eq 'Mock') -or (-not [string]::IsNullOrWhiteSpace($TenantId)) -or (-not [string]::IsNullOrWhiteSpace($GraphAccessToken)) -or (-not [string]::IsNullOrWhiteSpace($env:GRAPH_ACCESS_TOKEN))
        if ($checkGraph) {
            try {
                $defRules = @(Invoke-DroverGraphGetPaged -RelativePath '/v1.0/security/rules/detectionRules' -Client $Client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)
                foreach ($dr in $defRules) {
                    if ($dr -is [System.Collections.IDictionary]) {
                        $st = [string](Get-DroverDictValue $dr @('status') '')
                        $dn = [string](Get-DroverDictValue $dr @('displayName') '')
                        if ($st -ieq 'enabled' -and -not [string]::IsNullOrWhiteSpace($dn)) { [void]$defenderEnabledNames.Add($dn.Trim()) }
                    }
                }
            }
            catch { $warnings.Add("Defender XDR custom detections could not be read for duplicate check: $(($_.Exception.Message -split "`n")[0])") }
        }

        # Collect referenced playbooks for UPN / IncidentDescription audit
        $pbIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($a in $autos) {
            foreach ($act in @($a.Actions)) {
                if ([string]$act.ActionType -ieq 'RunPlaybook' -and -not [string]::IsNullOrWhiteSpace([string]$act.LogicAppResourceId)) {
                    [void]$pbIds.Add([string]$act.LogicAppResourceId)
                }
            }
        }
        foreach ($pid in $pbIds) {
            try {
                $wf = Invoke-DroverClient -Client $Client -Action 'GetArmResource' -Payload @{ Id = $pid; ApiVersion = '2019-05-01' }
                if ($null -ne $wf) { $playbooks.Add(@{ Id = $pid; Doc = $wf }) }
            }
            catch { $warnings.Add("Could not read playbook '$($pid.Split('/')[-1])': $(($_.Exception.Message -split "`n")[0])") }
        }
    }

    # Connector / MicrosoftSecurityIncidentCreation collision check
    $msIncRules = @($rules | Where-Object { $_.Enabled -and [string]$_.Kind -ieq 'MicrosoftSecurityIncidentCreation' })
    $distinctConns = @($activeConnectors | Sort-Object -Unique)
    if ($msIncRules.Count -gt 0 -and $distinctConns.Count -gt 0) {
        $findings.Add((New-DroverDoctorFinding 'Error' 'DR-CUT-001' 'ConnectorCollision' $targetName `
            "$($msIncRules.Count) active Microsoft incident-creation rule(s) overlap with $($distinctConns.Count) Defender connector(s) ($($distinctConns -join ', ')). Onboarding will cause immediate incident duplication or silent deactivation." `
            'Disable/remove MicrosoftSecurityIncidentCreation rules from Git and rely on Defender XDR native incident sync + alert tuning.'))
    }
    elseif (($distinctConns -contains 'MicrosoftDefenderAdvancedThreatProtection') -and ($distinctConns -contains 'MicrosoftThreatProtection')) {
        $findings.Add((New-DroverDoctorFinding 'Warning' 'DR-CUT-002' 'ConnectorCollision' $targetName `
            'Both legacy MicrosoftDefenderAdvancedThreatProtection and unified MicrosoftThreatProtection connectors are active; verify Defender event streams are not double-billed.' `
            'Audit Defender XDR connector event tables before onboarding to prevent a 20-40% ingestion spike.'))
    }

    $candidates = [System.Collections.Generic.List[object]]::new()
    $officeConsumers = [System.Collections.Generic.List[string]]::new()
    $azDiagConsumers = [System.Collections.Generic.List[string]]::new()

    foreach ($r in $rules) {
        if ([string]::IsNullOrWhiteSpace([string]$r.Query)) { continue }
        $tables = @((Get-DroverKqlDependencies -Kql ([string]$r.Query)).Tables)
        if ($tables -contains 'OfficeActivity')   { $officeConsumers.Add("AnalyticRule: $($r.DisplayName)") }
        if ($tables -contains 'AzureDiagnostics') { $azDiagConsumers.Add("AnalyticRule: $($r.DisplayName)") }

        $kind = [string](Get-DroverCoalesce $r.Kind '')
        if ($kind -notin '', 'Scheduled', 'NRT') { continue }
        $xdrUsed = @($tables | Where-Object { $script:DroverXdrTables.Contains($_) } | Sort-Object -Unique)
        $sentUsed = @($tables | Where-Object { -not $script:DroverXdrTables.Contains($_) } | Sort-Object -Unique)
        $cls = if ($xdrUsed.Count -eq 0) { 'SentinelOnly' } elseif ($sentUsed.Count -eq 0) { 'XdrOnly' } else { 'Mixed' }
        $dup = [bool]$r.Enabled -and $defenderEnabledNames.Contains(([string]$r.DisplayName).Trim())
        if ($dup) {
            $findings.Add((New-DroverDoctorFinding 'Warning' 'DR-CUT-003' 'AnalyticRule' ([string]$r.DisplayName) `
                'Enabled in BOTH Sentinel and Defender XDR custom detections; both engines will fire duplicate alerts.' `
                'Disable the Sentinel copy once the Defender XDR custom detection is verified.'))
        }
        if ($cls -ne 'SentinelOnly') {
            $candidates.Add([PSCustomObject]@{
                RuleId              = Resolve-DroverRuleId $r
                DisplayName         = [string]$r.DisplayName
                Kind                = if ([string]::IsNullOrWhiteSpace($kind)) { 'Scheduled' } else { $kind }
                Enabled             = [bool]$r.Enabled
                Classification      = $cls
                XdrTables           = $xdrUsed
                SentinelTables      = $sentUsed
                SuggestedSchedule   = ConvertTo-DroverDefenderSchedule -Rule $r
                MigrationGaps       = @(Get-DroverCustomDetectionGaps -Rule $r)
                DuplicateInDefender = $dup
            })
        }
    }

    foreach ($h in $hunts) {
        if ([string]::IsNullOrWhiteSpace([string]$h.Query)) { continue }
        $tables = @((Get-DroverKqlDependencies -Kql ([string]$h.Query)).Tables)
        if ($tables -contains 'OfficeActivity')   { $officeConsumers.Add("HuntingQuery: $($h.DisplayName)") }
        if ($tables -contains 'AzureDiagnostics') { $azDiagConsumers.Add("HuntingQuery: $($h.DisplayName)") }
    }

    if ($officeConsumers.Count -gt 0) {
        $findings.Add((New-DroverDoctorFinding 'Info' 'DR-CUT-005' 'TableParity' 'OfficeActivity' `
            "$($officeConsumers.Count) rule(s)/hunt(s) read OfficeActivity. Keep OfficeActivity enabled until CloudAppEvents parity (ActionType and RawEventData fields) is confirmed." `
            'Verify CloudAppEvents field parity before turning off the Office 365 connector.'))
    }
    if ($azDiagConsumers.Count -gt 0) {
        $findings.Add((New-DroverDoctorFinding 'Warning' 'DR-CUT-006' 'TableParity' 'AzureDiagnostics' `
            "$($azDiagConsumers.Count) rule(s)/hunt(s) still query legacy AzureDiagnostics. Resource-specific tables (AGWAccessLogs, AGWFirewallLogs, AZFWNetworkRule) are cleaner and cheaper for Data Lake tiering." `
            'Audit diagnostic settings and migrate Gateway, Firewall, and Key Vault queries to resource-specific tables where supported.'))
    }

    foreach ($pb in $playbooks) {
        $pbName = ([string]$pb.Id).TrimEnd('/').Split('/')[-1]
        $jsonText = ConvertTo-Json -InputObject $pb.Doc -Depth 30 -Compress
        if ($jsonText -match '(?i)(AccountName|AccountCustomEntity)[\s\S]{0,160}(UserPrincipalName|@)') {
            $findings.Add((New-DroverDoctorFinding 'Warning' 'DR-CUT-010' 'Playbook' $pbName `
                'Playbook compares AccountName/Name directly against UserPrincipalName or email-style values; Defender XDR normalises account Name to UPN prefix.' `
                'Run Export-DroverCutoverRefactor to patch AccountName comparisons to prefix-safe toLower(split(..., "@")[0]) expressions.'))
        }
        if ($jsonText.IndexOf('IncidentDescription', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $jsonText.IndexOf("['description']", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $findings.Add((New-DroverDoctorFinding 'Warning' 'DR-CUT-011' 'Playbook' $pbName `
                'Playbook references incident description fields. Defender XDR unified incidents drop SecurityIncident.Description after onboarding.' `
                'Read alert descriptions/custom details instead of incident description.'))
        }
    }

    $errCount = @($findings | Where-Object { $_.Severity -ieq 'Error' }).Count
    $warnCount = @($findings | Where-Object { $_.Severity -ieq 'Warning' }).Count
    return [PSCustomObject]@{
        PSTypeName                = 'Drover.CutoverPreflightReport'
        TargetName                = $targetName
        GeneratedAt               = [DateTimeOffset]::UtcNow
        ReadyForCutover           = ($errCount -eq 0)
        ErrorCount                = $errCount
        WarningCount              = $warnCount
        Findings                  = $findings.ToArray()
        Candidates                = $candidates.ToArray()
        ActiveDefenderConnectors  = $distinctConns
        OfficeActivityConsumers   = $officeConsumers.ToArray()
        AzureDiagnosticsConsumers = $azDiagConsumers.ToArray()
        Warnings                  = $warnings.ToArray()
    }
}

function Invoke-DroverCutoverRefactor {
    param(
        [object]$Client = $null,
        [object]$Bundle = $null
    )
    $warnings = [System.Collections.Generic.List[string]]::new()
    $playbooks = [System.Collections.Generic.List[object]]::new()

    if ($null -ne $Bundle) {
        $targetName = if ([string]::IsNullOrWhiteSpace([string]$Bundle.Name)) { 'offline-bundle' } else { [string]$Bundle.Name }
        $rules = @($Bundle.AnalyticRules)
        $autos = @($Bundle.AutomationRules)
        $baseAlertRulePath = '/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.OperationalInsights/workspaces/<workspace-name>/providers/Microsoft.SecurityInsights/alertRules'
    }
    else {
        $targetName = [string]$Client.Target.WorkspaceName
        $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
        $autos = @(Invoke-DroverClient -Client $Client -Action 'ListAutomationRules')
        $baseAlertRulePath = "$($Client.Target.SecurityInsightsBasePath)/alertRules"
        $pbIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($a in $autos) {
            foreach ($act in @($a.Actions)) {
                if ([string]$act.ActionType -ieq 'RunPlaybook' -and -not [string]::IsNullOrWhiteSpace([string]$act.LogicAppResourceId)) {
                    [void]$pbIds.Add([string]$act.LogicAppResourceId)
                }
            }
        }
        foreach ($pid in $pbIds) {
            try {
                $wf = Invoke-DroverClient -Client $Client -Action 'GetArmResource' -Payload @{ Id = $pid; ApiVersion = '2019-05-01' }
                if ($null -ne $wf) { $playbooks.Add(@{ Id = $pid; Doc = $wf }) }
            }
            catch { $warnings.Add("Could not read playbook '$($pid.Split('/')[-1])': $(($_.Exception.Message -split "`n")[0])") }
        }
    }

    $autoRewrites = [System.Collections.Generic.List[object]]::new()
    $playbookRewrites = [System.Collections.Generic.List[object]]::new()
    $scaffolds = [System.Collections.Generic.List[object]]::new()
    $retirements = [System.Collections.Generic.List[object]]::new()

    foreach ($r in $rules) {
        $kind = [string](Get-DroverCoalesce $r.Kind '')
        if ($kind -ieq 'Fusion') {
            $retirements.Add([PSCustomObject]@{ RuleId = Resolve-DroverRuleId $r; DisplayName = [string]$r.DisplayName; Kind = 'Fusion'; Reason = 'Deactivated automatically when onboarding to the Defender portal; Defender XDR correlation replaces Fusion.' })
            continue
        }
        if ($kind -ieq 'MicrosoftSecurityIncidentCreation') {
            $retirements.Add([PSCustomObject]@{ RuleId = Resolve-DroverRuleId $r; DisplayName = [string]$r.DisplayName; Kind = 'MicrosoftSecurityIncidentCreation'; Reason = 'Unsupported in the Defender portal and causes duplicate incidents during transition; use Defender XDR native incident sync + alert tuning.' })
            continue
        }
        if ([string]::IsNullOrWhiteSpace([string]$r.Query)) { continue }
        $tables = @((Get-DroverKqlDependencies -Kql ([string]$r.Query)).Tables)
        if ($tables.Count -gt 0 -and @($tables | Where-Object { -not $script:DroverXdrTables.Contains($_) }).Count -eq 0) {
            $gaps = @(Get-DroverCustomDetectionGaps -Rule $r)
            $rid = Resolve-DroverRuleId $r
            $short = if ($rid.Length -le 8) { Get-DroverSafeSlug $rid } else { Get-DroverSafeSlug $rid.Substring(0, 8) }
            $scaffolds.Add([PSCustomObject]@{
                SourceRuleId          = $rid
                DisplayName           = [string]$r.DisplayName
                SuggestedFileName     = "$(Get-DroverSafeSlug ([string]$r.DisplayName) 'rule')-$short.defender.json"
                MigrationGaps         = $gaps
                GraphDetectionPayload = Build-DroverCustomDetectionScaffoldPayload -Rule $r -Gaps $gaps
            })
        }
    }

    # Rewrite brittle automation rules
    foreach ($a in $autos) {
        $changes = [System.Collections.Generic.List[string]]::new()
        $manualNotes = [System.Collections.Generic.List[string]]::new()
        $newConds = [System.Collections.Generic.List[object]]::new()

        foreach ($c in @($a.Conditions)) {
            $prop = [string](Get-DroverCoalesce $c.PropertyName '')
            $op = [string](Get-DroverCoalesce $c.Operator 'Equals')
            $vals = @($c.PropertyValues | ForEach-Object { [string]$_ })

            if ($prop -ieq 'IncidentTitle') {
                $matched = @($rules | Where-Object {
                    $dn = [string]$_.DisplayName
                    switch ($op.ToLowerInvariant()) {
                        'equals'     { @($vals | Where-Object { $dn -ieq $_ }).Count -gt 0 }
                        'contains'   { @($vals | Where-Object { $dn.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0 }
                        'startswith' { @($vals | Where-Object { $dn.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
                        'endswith'   { @($vals | Where-Object { $dn.EndsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
                        default      { $false }
                    }
                })
                if ($matched.Count -gt 0) {
                    $ids = @($matched | ForEach-Object { "$baseAlertRulePath/$(Resolve-DroverRuleId $_)" } | Sort-Object -Unique)
                    $newConds.Add([ordered]@{ propertyName = 'IncidentRelatedAnalyticRuleIds'; operator = 'Contains'; propertyValues = $ids })
                    $changes.Add("Rewrote IncidentTitle ($op`: $($vals -join ', ')) -> IncidentRelatedAnalyticRuleIds matching $($matched.Count) rule(s).")
                }
                else {
                    $newConds.Add([ordered]@{ propertyName = $prop; operator = $op; propertyValues = $vals })
                    $manualNotes.Add("Could not match IncidentTitle ($op`: $($vals -join ', ')) to any analytic rule; replace manually with IncidentRelatedAnalyticRuleIds or tags.")
                }
            }
            elseif ($prop -ieq 'IncidentProviderName') {
                $isSent = @($vals | Where-Object { $_.IndexOf('Sentinel', [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0
                $sched = @($rules | Where-Object { $_.Enabled -and ([string](Get-DroverCoalesce $_.Kind '')) -in '', 'Scheduled', 'NRT' })
                if ($isSent -and $sched.Count -gt 0 -and $sched.Count -le 50) {
                    $ids = @($sched | ForEach-Object { "$baseAlertRulePath/$(Resolve-DroverRuleId $_)" })
                    $newConds.Add([ordered]@{ propertyName = 'IncidentRelatedAnalyticRuleIds'; operator = 'Contains'; propertyValues = $ids })
                    $changes.Add("Rewrote IncidentProviderName -> IncidentRelatedAnalyticRuleIds ($($sched.Count) active Sentinel rules).")
                }
                else {
                    $newConds.Add([ordered]@{ propertyName = $prop; operator = $op; propertyValues = $vals })
                    $manualNotes.Add("IncidentProviderName becomes 'Microsoft XDR' post-onboarding; scope manually with IncidentRelatedAnalyticRuleIds or tags.")
                }
            }
            elseif ($prop -ieq 'IncidentDescription') {
                $changes.Add('Removed unsupported IncidentDescription condition (SecurityIncident.Description is empty in Defender portal).')
                $manualNotes.Add("Removed condition on IncidentDescription ($op`: $($vals -join ', ')); replace with IncidentRelatedAnalyticRuleIds or alert custom details.")
            }
            elseif ($prop -ieq 'IncidentUpdatedBySource' -and @($vals | Where-Object { $_ -match '365|Defender' }).Count -gt 0) {
                $upd = @($vals | ForEach-Object { if ($_ -match '365|Defender') { 'Other' } else { $_ } } | Sort-Object -Unique)
                $newConds.Add([ordered]@{ propertyName = $prop; operator = $op; propertyValues = $upd })
                $changes.Add("Rewrote IncidentUpdatedBySource 'Microsoft 365 Defender' -> 'Other'.")
            }
            else {
                $newConds.Add([ordered]@{ propertyName = $prop; operator = $op; propertyValues = $vals })
            }
        }

        if ($changes.Count -gt 0 -or $manualNotes.Count -gt 0) {
            $refactored = [ordered]@{
                id           = Resolve-DroverAutomationRuleId $a
                displayName  = [string]$a.DisplayName
                order        = [int](Get-DroverCoalesce $a.Order 1)
                enabled      = [bool]$a.Enabled
                triggersOn   = [string](Get-DroverCoalesce $a.TriggersOn 'Incidents')
                triggersWhen = [string](Get-DroverCoalesce $a.TriggersWhen 'Created')
                conditions   = $newConds.ToArray()
                actions      = @($a.Actions)
            }
            $autoRewrites.Add([PSCustomObject]@{
                RuleId            = Resolve-DroverAutomationRuleId $a
                DisplayName       = [string]$a.DisplayName
                Changes           = $changes.ToArray()
                ManualReviewNotes = $manualNotes.ToArray()
                RefactoredRule    = $refactored
            })
        }
    }

    # Rewrite Logic App playbooks
    foreach ($pb in $playbooks) {
        $pbName = ([string]$pb.Id).TrimEnd('/').Split('/')[-1]
        $jsonText = ConvertTo-Json -InputObject $pb.Doc -Depth 30
        $cloned = ConvertFrom-DroverJson $jsonText
        $changes = [System.Collections.Generic.List[string]]::new()
        $manualNotes = [System.Collections.Generic.List[string]]::new()

        $props = Get-DroverDictValue $cloned @('properties')
        $connections = Get-DroverLogicAppConnections $props
        $def = Get-DroverDictValue $props @('definition')
        $triggers = Get-DroverDictValue $def @('triggers')
        if ($triggers -is [System.Collections.IDictionary]) {
            $toRename = @()
            foreach ($tk in @($triggers.Keys)) {
                $tObj = $triggers[$tk]
                $inputs = if ($tObj -is [System.Collections.IDictionary]) { Get-DroverDictValue $tObj @('inputs') } else { $null }
                if (-not (Test-DroverUsesConnector -Inputs $inputs -Connections $connections -Connector 'azuresentinel')) { continue }
                $path = [string](Get-DroverDictValue $inputs @('path') '')
                $expected = if ($path.StartsWith('/subscribe', [StringComparison]::OrdinalIgnoreCase)) { 'Microsoft_Sentinel_alert' } else { 'Microsoft_Sentinel_incident' }
                if (-not $tk.StartsWith($expected, [StringComparison]::Ordinal) -and -not $tk.StartsWith('When_Azure_Sentinel_', [StringComparison]::Ordinal) -and -not $tk.StartsWith('When_a_response_to_an_Azure_Sentinel_', [StringComparison]::Ordinal)) {
                    $toRename += @{ Old = $tk; New = $expected }
                }
            }
            foreach ($rn in $toRename) {
                $node = $triggers[$rn.Old]
                $triggers.Remove($rn.Old)
                $triggers[$rn.New] = $node
                $changes.Add("Renamed localised Sentinel trigger '$($rn.Old)' -> '$($rn.New)' so the Defender automation-rule picker discovers this playbook.")
            }
        }

        $rawOut = ConvertTo-Json -InputObject $cloned -Depth 30
        $patched = Update-DroverPlaybookUpnEquals -JsonText $rawOut -Changes $changes
        if ($patched -cne $rawOut) {
            try { $cloned = ConvertFrom-DroverJson $patched }
            catch { $manualNotes.Add('UPN rewrite produced unparseable JSON; review AccountName comparisons manually.') }
        }
        if ($rawOut.IndexOf('IncidentDescription', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $manualNotes.Add('Playbook reads IncidentDescription, which is empty after Defender portal onboarding; switch to alert description/custom details.')
        }

        if ($changes.Count -gt 0 -or $manualNotes.Count -gt 0) {
            $playbookRewrites.Add([PSCustomObject]@{
                ResourceId          = [string]$pb.Id
                Name                = $pbName
                Changes             = $changes.ToArray()
                ManualReviewNotes   = $manualNotes.ToArray()
                RefactoredDefinition = $cloned
            })
        }
    }

    return [PSCustomObject]@{
        PSTypeName               = 'Drover.CutoverRefactorPlan'
        TargetName               = $targetName
        GeneratedAt              = [DateTimeOffset]::UtcNow
        AutomationRewrites       = $autoRewrites.ToArray()
        PlaybookRewrites         = $playbookRewrites.ToArray()
        CustomDetectionScaffolds = $scaffolds.ToArray()
        RulesToRetire            = $retirements.ToArray()
        Warnings                 = $warnings.ToArray()
    }
}

function Format-DroverCutoverPreflightMarkdown {
    param([object]$Report)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("# Sentinel-to-Defender Cutover Preflight: ``$($Report.TargetName)``")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Status:** $(if ($Report.ReadyForCutover) { 'READY' } else { "BLOCKED ($($Report.ErrorCount) error(s), $($Report.WarningCount) warning(s))" })")
    [void]$sb.AppendLine("- **XDR-only rules:** $(@($Report.Candidates | Where-Object { $_.Classification -eq 'XdrOnly' }).Count)")
    [void]$sb.AppendLine('')
    if ($Report.Findings.Count -gt 0) {
        [void]$sb.AppendLine('| Severity | Code | Area | Subject | Detail | Fix |')
        [void]$sb.AppendLine('|---|---|---|---|---|---|')
        foreach ($f in $Report.Findings) {
            $fixText = if ($f.PSObject.Properties['Fix'] -and $f.Fix) { [string]$f.Fix } else { '' }
            [void]$sb.AppendLine("| $($f.Severity) | ``$($f.Code)`` | $($f.Area) | $($f.Subject) | $(($f.Message -replace '\|', '\|') -replace "`r?`n", ' ') | $(($fixText -replace '\|', '\|') -replace "`r?`n", ' ') |")
        }
    }
    return $sb.ToString()
}

function Format-DroverCutoverRefactorMarkdown {
    param([object]$Plan)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("# Sentinel-to-Defender Cutover Refactor Plan: ``$($Plan.TargetName)``")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Automation rule rewrites:** $($Plan.AutomationRewrites.Count)")
    [void]$sb.AppendLine("- **Playbook rewrites:** $($Plan.PlaybookRewrites.Count)")
    [void]$sb.AppendLine("- **Custom detection drafts (disabled):** $($Plan.CustomDetectionScaffolds.Count)")
    [void]$sb.AppendLine("- **Rules to retire:** $($Plan.RulesToRetire.Count)")
    return $sb.ToString()
}
