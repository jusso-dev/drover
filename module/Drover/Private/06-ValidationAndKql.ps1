# Native PowerShell KQL dependency/static analyzer, ContentValidator, Upstream, Defender readiness, and ASIM linter

$script:DroverValidTactics = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence',
    'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess', 'Discovery', 'LateralMovement',
    'Collection', 'CommandAndControl', 'Exfiltration', 'Impact', 'PreAttack',
    'ImpairProcessControl', 'InhibitResponseFunction'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverValidSeverities = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'Informational', 'Low', 'Medium', 'High'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverValidTriggerOps = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'GreaterThan', 'LessThan', 'Equal', 'NotEqual'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverKqlKeywords = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'let', 'where', 'project', 'extend', 'summarize', 'join', 'union', 'lookup', 'order', 'sort',
    'top', 'take', 'limit', 'distinct', 'count', 'render', 'parse', 'mv-expand', 'mv-apply',
    'make-series', 'evaluate', 'invoke', 'as', 'by', 'on', 'kind', 'isfuzzy', 'withsource',
    'datatable', 'print', 'range', 'search', 'find', 'materialize', 'toscalar', 'externaldata',
    'in', 'has', 'contains', 'startswith', 'endswith', 'and', 'or', 'not', 'true', 'false',
    'ago', 'now', 'bin', 'iff', 'iif', 'case', 'tostring', 'toint', 'tolong', 'todatetime',
    'isempty', 'isnotempty', 'isnull', 'isnotnull', 'strcat', 'split', 'extract', 'extract_all',
    'set_difference', 'array_length', 'dcount', 'dcountif', 'countif', 'max', 'min', 'sum', 'avg', 'any', 'arg_max', 'arg_min',
    'make_set', 'make_list', 'percentile', 'datetime_diff', 'ingestion_time', 'startofday', 'strlen', 'dynamic'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDefenderTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'AlertEvidence', 'AlertInfo', 'BehaviorEntities', 'BehaviorInfo', 'CloudAppEvents',
    'DeviceEvents', 'DeviceFileCertificateInfo', 'DeviceFileEvents', 'DeviceImageLoadEvents',
    'DeviceInfo', 'DeviceLogonEvents', 'DeviceNetworkEvents', 'DeviceNetworkInfo',
    'DeviceProcessEvents', 'DeviceRegistryEvents', 'DeviceTvmSoftwareInventory',
    'DeviceTvmSoftwareVulnerabilities', 'EmailAttachmentInfo', 'EmailEvents',
    'EmailPostDeliveryEvents', 'EmailUrlInfo', 'IdentityDirectoryEvents', 'IdentityInfo',
    'IdentityLogonEvents', 'IdentityQueryEvents', 'UrlClickEvents'
), [StringComparer]::OrdinalIgnoreCase)

function Strip-DroverKqlCommentsAndStrings {
    param([string]$Kql)
    if ([string]::IsNullOrEmpty($Kql)) { return '' }
    $sb = [System.Text.StringBuilder]::new($Kql.Length)
    $i = 0; $n = $Kql.Length
    while ($i -lt $n) {
        $ch = $Kql[$i]
        # // line comment
        if ($ch -eq '/' -and $i + 1 -lt $n -and $Kql[$i + 1] -eq '/') {
            while ($i -lt $n -and $Kql[$i] -ne "`n") { $i++ }
            [void]$sb.Append(' ')
            continue
        }
        # verbatim string @'...' or @"..."
        if ($ch -eq '@' -and $i + 1 -lt $n -and ($Kql[$i + 1] -eq "'" -or $Kql[$i + 1] -eq '"')) {
            $q = $Kql[$i + 1]; $i += 2
            while ($i -lt $n) {
                if ($Kql[$i] -eq $q) {
                    if ($i + 1 -lt $n -and $Kql[$i + 1] -eq $q) { $i += 2; continue }
                    $i++; break
                }
                $i++
            }
            [void]$sb.Append("''")
            continue
        }
        # quoted string
        if ($ch -eq "'" -or $ch -eq '"') {
            $q = $ch; $i++
            while ($i -lt $n) {
                if ($Kql[$i] -eq '\') { $i += 2; continue }
                if ($Kql[$i] -eq $q) { $i++; break }
                $i++
            }
            [void]$sb.Append("''")
            continue
        }
        [void]$sb.Append($ch)
        $i++
    }
    return $sb.ToString()
}

function Get-DroverKqlDependencies {
    param([string]$Kql)
    $tables = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $funcs  = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $wls    = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $locals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    if ([string]::IsNullOrWhiteSpace($Kql)) {
        return [PSCustomObject]@{ Tables = @(); Functions = @(); Watchlists = @() }
    }

    # Extract _GetWatchlist('alias') from original query
    foreach ($m in [Regex]::Matches($Kql, "_GetWatchlist\s*\(\s*['""]([^'""]+)['""]\s*\)", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        [void]$wls.Add($m.Groups[1].Value)
    }

    $clean = Strip-DroverKqlCommentsAndStrings $Kql
    # Track let bindings & | as aliases
    foreach ($m in [Regex]::Matches($clean, '\blet\s+([A-Za-z_][A-Za-z0-9_]*)\s*=')) { [void]$locals.Add($m.Groups[1].Value) }
    foreach ($m in [Regex]::Matches($clean, '\|\s*as\s+(?:hint\.\w+=\w+\s+)*([A-Za-z_][A-Za-z0-9_]*)')) { [void]$locals.Add($m.Groups[1].Value) }

    # Detect non-builtin function calls like _Im_ProcessCreate(...) or DroverProcessNormalized()
    foreach ($m in [Regex]::Matches($clean, '(?<![A-Za-z0-9_\.])([A-Za-z_][A-Za-z0-9_]*)\s*\(')) {
        $fn = $m.Groups[1].Value
        if (-not $script:DroverKqlKeywords.Contains($fn) -and -not $locals.Contains($fn) -and $fn -ine '_GetWatchlist') {
            [void]$funcs.Add($fn)
        }
    }

    # Detect tabular heads: start of statement, after ';', after 'let X =', inside union/join/lookup
    foreach ($stmt in $clean.Split(';')) {
        $st = $stmt.Trim()
        if ([string]::IsNullOrWhiteSpace($st)) { continue }
        if ($st -match '^let\s+[A-Za-z_][A-Za-z0-9_]*\s*=\s*(.+)$') { $st = $Matches[1].Trim() }
        if ($st -match '^([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()') {
            $head = $Matches[1]
            if (-not $script:DroverKqlKeywords.Contains($head) -and -not $locals.Contains($head)) {
                [void]$tables.Add($head)
            }
        }
    }
    foreach ($m in [Regex]::Matches($clean, '\b(?:join|lookup)\s+(?:kind\s*=\s*\w+\s+)?(?:hint\.\w+=\w+\s+)*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()')) {
        $tn = $m.Groups[1].Value
        if (-not $script:DroverKqlKeywords.Contains($tn) -and -not $locals.Contains($tn)) { [void]$tables.Add($tn) }
    }
    foreach ($m in [Regex]::Matches($clean, '\bunion\s+(?:isfuzzy\s*=\s*\w+\s+)?(?:withsource\s*=\s*\w+\s+)?([A-Za-z_][A-Za-z0-9_,\s\(\)]+)')) {
        foreach ($tok in [Regex]::Matches($m.Groups[1].Value, '(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)(?!\s*\()')) {
            $tn = $tok.Groups[1].Value
            if ($tn -eq 'where' -or $tn -eq 'project') { break }
            if (-not $script:DroverKqlKeywords.Contains($tn) -and -not $locals.Contains($tn)) { [void]$tables.Add($tn) }
        }
    }

    [PSCustomObject]@{
        Tables     = @($tables | Sort-Object)
        Functions  = @($funcs | Sort-Object)
        Watchlists = @($wls | Sort-Object)
    }
}

function New-DroverValidationReport {
    $issues = [System.Collections.Generic.List[object]]::new()
    $rep = [PSCustomObject]@{
        PSTypeName = 'Drover.ValidationReport'
        Issues     = $issues
    }
    $rep | Add-Member -MemberType ScriptProperty -Name ErrorCount -Value { (@($this.Issues | Where-Object { $_.Severity -eq 'Error' })).Count }
    $rep | Add-Member -MemberType ScriptProperty -Name WarningCount -Value { (@($this.Issues | Where-Object { $_.Severity -eq 'Warning' })).Count }
    $rep | Add-Member -MemberType ScriptProperty -Name IsValid -Value { $this.ErrorCount -eq 0 }
    return $rep
}

function Add-DroverValidationIssue {
    param(
        [PSCustomObject]$Report,
        [ValidateSet('Info', 'Warning', 'Error')][string]$Severity,
        [string]$Code,
        [string]$ResourceType,
        [string]$ResourceName,
        [string]$Message,
        [string]$SourcePath = $null
    )
    $Report.Issues.Add([PSCustomObject]@{
        PSTypeName   = 'Drover.ValidationIssue'
        Severity     = $Severity
        Code         = $Code
        ResourceType = $ResourceType
        ResourceName = $ResourceName
        Message      = $Message
        SourcePath   = $SourcePath
    })
}

function Test-DroverKqlStatic {
    param(
        [string]$Query,
        [string]$ResourceType,
        [string]$ResourceName,
        [string]$SourcePath,
        [PSCustomObject]$Report,
        [object]$SchemaCache = $null,
        [object[]]$EntityMappings = @()
    )

    $clean = Strip-DroverKqlCommentsAndStrings $Query
    # Balanced parens/brackets
    $pDepth = 0; $bDepth = 0
    for ($i = 0; $i -lt $clean.Length; $i++) {
        switch ($clean[$i]) {
            '(' { $pDepth++ }
            ')' { $pDepth--; if ($pDepth -lt 0) { Add-DroverValidationIssue $Report 'Error' 'DR-KQL-001' $ResourceType $ResourceName "Unbalanced ')' in KQL query." $SourcePath; return } }
            '[' { $bDepth++ }
            ']' { $bDepth--; if ($bDepth -lt 0) { Add-DroverValidationIssue $Report 'Error' 'DR-KQL-001' $ResourceType $ResourceName "Unbalanced ']' in KQL query." $SourcePath; return } }
        }
    }
    if ($pDepth -ne 0 -or $bDepth -ne 0) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KQL-001' $ResourceType $ResourceName 'Unbalanced parentheses or brackets in KQL query.' $SourcePath
    }
    if ($clean -match '(?i)\bsearch\s+\*') {
        Add-DroverValidationIssue $Report 'Warning' 'DR-KQL-005' $ResourceType $ResourceName "Query uses 'search *', which scans all workspace tables and hurts performance." $SourcePath
    }
    # RE2 incompatibility check (lookaround / backreferences inside matches regex)
    foreach ($rm in [Regex]::Matches($Query, "matches\s+regex\s+@?['""]([^'""]+)['""]", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
        $rxPat = $rm.Groups[1].Value
        if ($rxPat -match '\(\?[=!<]|\\[1-9]') {
            Add-DroverValidationIssue $Report 'Error' 'DR-KQL-006' $ResourceType $ResourceName "Regex '$rxPat' uses lookaround or backreferences unsupported by KQL RE2." $SourcePath
        }
    }

    if ($SchemaCache -and $SchemaCache.Tables) {
        $deps = Get-DroverKqlDependencies $Query
        $tblKeys = @($SchemaCache.Tables.Keys)
        foreach ($tbl in $deps.Tables) {
            if (-not ($tblKeys -contains $tbl)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-KQL-003' $ResourceType $ResourceName "Table '$tbl' not found in workspace schema cache." $SourcePath
            }
        }
    }
}

function Invoke-DroverValidateAnalyticRule {
    param([object]$Rule, [PSCustomObject]$Report, [object]$SchemaCache = $null)
    $name = if ([string]::IsNullOrWhiteSpace($Rule.DisplayName)) { '(unnamed)' } else { $Rule.DisplayName }
    $p = $Rule.SourcePath
    if ([string]::IsNullOrWhiteSpace($Rule.DisplayName)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-001' 'AnalyticRule' $name 'Analytic rule displayName (or name) is required.' $p }
    elseif ($Rule.DisplayName.Length -gt 256) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-002' 'AnalyticRule' $name "DisplayName length ($($Rule.DisplayName.Length)) exceeds Sentinel's 256-character limit." $p }

    $validKinds = @('Scheduled', 'NRT', 'Fusion', 'ThreatIntelligence', 'MicrosoftSecurityIncidentCreation', 'MLBehaviorAnalytics')
    if (-not [string]::IsNullOrWhiteSpace($Rule.Kind) -and -not ($validKinds -contains $Rule.Kind)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-021' 'AnalyticRule' $name "Unsupported analytic rule kind '$($Rule.Kind)' (allowed: $($validKinds -join ', '))." $p
    }

    $isMsic = ($Rule.Kind -ieq 'MicrosoftSecurityIncidentCreation')
    if (-not $isMsic -and -not $script:DroverValidSeverities.Contains($Rule.Severity)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-003' 'AnalyticRule' $name "Invalid severity '$($Rule.Severity)' (allowed: Informational, Low, Medium, High)." $p
    }
    if ($isMsic -and [string]::IsNullOrWhiteSpace($Rule.ProductFilter)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-020' 'AnalyticRule' $name 'productFilter is required for MicrosoftSecurityIncidentCreation analytic rules.' $p
    }

    $isSched = ($Rule.Kind -ieq 'Scheduled')
    if ($isSched -or $Rule.Kind -ieq 'NRT') {
        if ([string]::IsNullOrWhiteSpace($Rule.Query)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-004' 'AnalyticRule' $name 'KQL query is required for Scheduled/NRT analytic rules.' $p
        }
        else {
            if ($Rule.Query.Length -gt 10000) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-005' 'AnalyticRule' $name "KQL query length ($($Rule.Query.Length)) exceeds Sentinel's 10,000-character limit." $p
            }
            Test-DroverKqlStatic -Query $Rule.Query -ResourceType 'AnalyticRule' -ResourceName $name -SourcePath $p -Report $Report -SchemaCache $SchemaCache -EntityMappings @($Rule.EntityMappings)
        }
    }

    if ($isSched) {
        if (-not $script:DroverValidTriggerOps.Contains($Rule.TriggerOperator)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-006' 'AnalyticRule' $name "Invalid triggerOperator '$($Rule.TriggerOperator)' (allowed: GreaterThan, LessThan, Equal, NotEqual)." $p
        }
        if ($Rule.TriggerThreshold -lt 0) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-023' 'AnalyticRule' $name "triggerThreshold ($($Rule.TriggerThreshold)) cannot be negative." $p
        }
        $freq = [TimeSpan]::Zero; $period = [TimeSpan]::Zero
        $fOk = TryParse-DroverIsoDuration $Rule.QueryFrequency ([ref]$freq)
        $pOk = TryParse-DroverIsoDuration $Rule.QueryPeriod ([ref]$period)
        if (-not $fOk) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-007' 'AnalyticRule' $name "Invalid ISO-8601 queryFrequency '$($Rule.QueryFrequency)' (examples: PT5M, PT1H, P1D, or shorthand 5m, 1h, 1d)." $p }
        if (-not $pOk) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-008' 'AnalyticRule' $name "Invalid ISO-8601 queryPeriod '$($Rule.QueryPeriod)' (examples: PT5M, PT1H, P1D, or shorthand 5m, 1h, 1d)." $p }
        if ($fOk -and $pOk) {
            if ($freq -lt [TimeSpan]::FromMinutes(5) -or $freq -gt [TimeSpan]::FromDays(14)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-011' 'AnalyticRule' $name "queryFrequency '$($Rule.QueryFrequency)' is out of Sentinel's allowed range (PT5M to P14D)." $p }
            if ($period -lt [TimeSpan]::FromMinutes(5) -or $period -gt [TimeSpan]::FromDays(14)) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-012' 'AnalyticRule' $name "queryPeriod '$($Rule.QueryPeriod)' is out of Sentinel's allowed range (PT5M to P14D)." $p }
            if ($freq -gt $period) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-013' 'AnalyticRule' $name "queryFrequency ('$($Rule.QueryFrequency)') cannot exceed queryPeriod ('$($Rule.QueryPeriod)')." $p }
        }
    }

    if (-not $isMsic -and -not [string]::IsNullOrWhiteSpace($Rule.SuppressionDuration)) {
        $suppTs = [TimeSpan]::Zero
        if (-not (TryParse-DroverIsoDuration $Rule.SuppressionDuration ([ref]$suppTs))) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-026' 'AnalyticRule' $name "Invalid ISO-8601 suppressionDuration '$($Rule.SuppressionDuration)' (examples: PT5M, PT5H, P1D)." $p
        }
    }

    $emList = @($Rule.EntityMappings | Where-Object { $null -ne $_ })
    if ($emList.Count -gt 10) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings has $($emList.Count) entries, exceeding Sentinel's limit of 10 entity mappings per rule." $p
    }
    for ($emIdx = 0; $emIdx -lt $emList.Count; $emIdx++) {
        $em = $emList[$emIdx]
        if (-not ($em -is [System.Collections.IDictionary]) -and -not ($em -is [PSCustomObject])) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] must be an object with 'entityType' and 'fieldMappings'." $p
            continue
        }
        $et = [string](Get-DroverDictValue $em @('entityType') '')
        if ([string]::IsNullOrWhiteSpace($et)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] is missing required 'entityType'." $p
        }
        $fms = Get-DroverDictList $em @('fieldMappings')
        if ($VerbosePreference -ne 'SilentlyContinue') {
            Write-Verbose "Entity mapping type: $($em.GetType().FullName)"
            Write-Verbose "Field mappings count: $($fms.Count)"
            foreach ($fm in $fms) {
                Write-Verbose "Field mapping type: $($fm.GetType().FullName)"
                Write-Verbose "Field mapping contents: $($fm | ConvertTo-Json -Depth 5 -Compress)"
            }
        }
        if ($fms.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') must define at least one fieldMappings entry." $p
        }
        elseif ($fms.Count -gt 3) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') has $($fms.Count) fieldMappings, exceeding Sentinel's limit of 3 per entity." $p
        }
        for ($fmIdx = 0; $fmIdx -lt $fms.Count; $fmIdx++) {
            $fm = $fms[$fmIdx]
            $fmId = [string](Get-DroverDictValue $fm @('identifier') '')
            $fmCol = [string](Get-DroverDictValue $fm @('columnName') '')
            if ([string]::IsNullOrWhiteSpace($fmId) -or [string]::IsNullOrWhiteSpace($fmCol)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx].fieldMappings[$fmIdx] ('$et') requires both 'identifier' and 'columnName'." $p
            }
        }
    }

    foreach ($t in @($Rule.Tactics)) {
        if (-not $script:DroverValidTactics.Contains($t)) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-014' 'AnalyticRule' $name "Unrecognized MITRE tactic '$t'." $p
        }
    }
    foreach ($tech in @($Rule.Techniques) + @($Rule.SubTechniques)) {
        if ($tech -and -not ($tech -match '^T\d{4}(\.\d{3})?$')) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-015' 'AnalyticRule' $name "Invalid MITRE technique ID '$tech'." $p
        }
    }
}

function Invoke-DroverValidateBundle {
    param(
        [PSCustomObject]$Bundle,
        [object]$SchemaCache = $null,
        [object]$LiveClient = $null,
        [switch]$TestQuery
    )

    $report = New-DroverValidationReport
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($r in @($Bundle.AnalyticRules)) {
        Invoke-DroverValidateAnalyticRule -Rule $r -Report $report -SchemaCache $SchemaCache
        $rid = Resolve-DroverRuleId $r
        if (-not $seenIds.Add($rid)) { Add-DroverValidationIssue $report 'Error' 'DR-AR-009' 'AnalyticRule' $r.DisplayName "Duplicate resolved rule ID '$rid'." $r.SourcePath }
        if ($r.DisplayName -and -not $seenNames.Add($r.DisplayName)) { Add-DroverValidationIssue $report 'Warning' 'DR-AR-010' 'AnalyticRule' $r.DisplayName "Duplicate analytic rule displayName '$($r.DisplayName)'." $r.SourcePath }
    }

    foreach ($h in @($Bundle.HuntingQueries)) {
        if ([string]::IsNullOrWhiteSpace($h.DisplayName)) { Add-DroverValidationIssue $report 'Error' 'DR-HQ-001' 'HuntingQuery' '(unnamed)' 'Hunting query displayName is required.' $h.SourcePath }
        if ([string]::IsNullOrWhiteSpace($h.Query)) { Add-DroverValidationIssue $report 'Error' 'DR-HQ-002' 'HuntingQuery' $h.DisplayName 'Hunting query KQL is required.' $h.SourcePath }
        else { Test-DroverKqlStatic -Query $h.Query -ResourceType 'HuntingQuery' -ResourceName $h.DisplayName -SourcePath $h.SourcePath -Report $report -SchemaCache $SchemaCache }
    }

    foreach ($ind in @($Bundle.ThreatIntelIndicators)) {
        $pat = [string](Get-DroverDictValue $ind @('Pattern') '')
        $indName = [string](Get-DroverDictValue $ind @('Name', 'RawValue') '(unnamed)')
        $indSrc = Get-DroverDictValue $ind @('SourcePath') $null
        if ([string]::IsNullOrWhiteSpace($pat) -or -not ($pat.Trim() -match '^\[.+\]$')) {
            Add-DroverValidationIssue $report 'Error' 'DR-TI-001' 'ThreatIntel' $indName "Invalid STIX 2.1 pattern '$pat'. Expected bracketed STIX observation expression." $indSrc
        }
        elseif ($pat -match "ipv4-addr:value\s*=\s*'([^']+)'") {
            $ipVal = $Matches[1]
            $ipPart = $ipVal.Split('/')[0]
            if (-not ($ipPart -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$')) {
                Add-DroverValidationIssue $report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid IPv4 address '$ipVal' in STIX pattern." $indSrc
            }
        }
        elseif ($pat -match "file:hashes\.'?(MD5|SHA-1|SHA-256|SHA-512)'?\s*=\s*'([^']+)'") {
            $alg = $Matches[1].ToUpperInvariant(); $hv = $Matches[2]
            $expLen = switch ($alg) { 'MD5' { 32 } 'SHA-1' { 40 } 'SHA-256' { 64 } 'SHA-512' { 128 } }
            if ($hv.Length -ne $expLen -or -not ($hv -match '^[0-9A-Fa-f]+$')) {
                Add-DroverValidationIssue $report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid $alg hash '$hv' (expected $expLen hex characters)." $indSrc
            }
        }
        $conf = [int](Get-DroverDictValue $ind @('Confidence') 0)
        if ($conf -lt 0 -or $conf -gt 100) { Add-DroverValidationIssue $report 'Error' 'DR-TI-002' 'ThreatIntel' $indName 'Confidence must be between 0 and 100.' $indSrc }
        $patType = [string](Get-DroverDictValue $ind @('PatternType') '')
        if (-not [string]::IsNullOrWhiteSpace($patType) -and $patType -ine 'stix') { Add-DroverValidationIssue $report 'Error' 'DR-TI-008' 'ThreatIntel' $indName "Unsupported STIX pattern_type '$patType' (Sentinel requires 'stix')." $indSrc }
    }

    $seenWlAliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($wl in @($Bundle.Watchlists)) {
        $wlAlias = [string](Get-DroverDictValue $wl @('Alias') '')
        $wlKey = [string](Get-DroverDictValue $wl @('ItemsSearchKey') '')
        $wlSrc = Get-DroverDictValue $wl @('SourcePath') $null
        if (-not ($wlAlias -cmatch '^[A-Za-z][A-Za-z0-9_]{0,63}\z')) {
            Add-DroverValidationIssue $report 'Error' 'DR-WL-001' 'Watchlist' $wlAlias "Invalid watchlist alias '$wlAlias'." $wlSrc
        }
        elseif (-not $seenWlAliases.Add($wlAlias)) {
            Add-DroverValidationIssue $report 'Error' 'DR-WL-004' 'Watchlist' $wlAlias "Duplicate watchlist alias '$wlAlias' in bundle." $wlSrc
        }
        if ([string]::IsNullOrWhiteSpace($wlKey)) {
            Add-DroverValidationIssue $report 'Error' 'DR-WL-002' 'Watchlist' $wlAlias 'itemsSearchKey is required.' $wlSrc
        }
        else {
            $wlItems = Get-DroverDictList $wl @('Items')
            if ($wlItems.Count -eq 0) {
                Add-DroverValidationIssue $report 'Warning' 'DR-WL-007' 'Watchlist' $wlAlias 'Watchlist contains no items.' $wlSrc
            }
            else {
                $firstKeys = if ($wlItems[0] -is [System.Collections.IDictionary]) { @($wlItems[0].Keys) } else { @($wlItems[0].PSObject.Properties.Name) }
                $matchedKey = $firstKeys | Where-Object { $_ -ieq $wlKey } | Select-Object -First 1
                if (-not $matchedKey) {
                    Add-DroverValidationIssue $report 'Error' 'DR-WL-003' 'Watchlist' $wlAlias "itemsSearchKey '$wlKey' does not exist in watchlist columns ($($firstKeys -join ', '))." $wlSrc
                }
                else {
                    $seenSearchKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    $blankRows = 0; $dupKeys = 0
                    foreach ($row in $wlItems) {
                        $val = if ($row -is [System.Collections.IDictionary]) { $row[$matchedKey] } else { $row.$matchedKey }
                        $strVal = if ($null -eq $val) { '' } else { ([string]$val).Trim() }
                        if ([string]::IsNullOrEmpty($strVal)) { $blankRows++ }
                        elseif (-not $seenSearchKeys.Add($strVal)) { $dupKeys++ }
                    }
                    if ($blankRows -gt 0) { Add-DroverValidationIssue $report 'Error' 'DR-WL-005' 'Watchlist' $wlAlias "$blankRows row(s) have a missing or blank itemsSearchKey '$wlKey' value." $wlSrc }
                    if ($dupKeys -gt 0) { Add-DroverValidationIssue $report 'Warning' 'DR-WL-006' 'Watchlist' $wlAlias "Found $dupKeys duplicate itemsSearchKey '$wlKey' value(s)." $wlSrc }
                }
            }
        }
    }

    foreach ($a in @($Bundle.AutomationRules)) {
        $aName = [string](Get-DroverDictValue $a @('DisplayName') '')
        $aSrc = Get-DroverDictValue $a @('SourcePath') $null
        $aOrder = [int](Get-DroverDictValue $a @('Order') 0)
        $aActions = Get-DroverDictList $a @('Actions')
        $aTrigOn = [string](Get-DroverDictValue $a @('TriggersOn') '')
        $aTrigWhen = [string](Get-DroverDictValue $a @('TriggersWhen') '')
        if ([string]::IsNullOrWhiteSpace($aName)) { Add-DroverValidationIssue $report 'Error' 'DR-AU-001' 'AutomationRule' '(unnamed)' 'Automation rule displayName is required.' $aSrc }
        if ($aOrder -lt 1 -or $aOrder -gt 1000) { Add-DroverValidationIssue $report 'Error' 'DR-AU-002' 'AutomationRule' $aName 'Order must be between 1 and 1000.' $aSrc }
        if ($aActions.Count -eq 0) { Add-DroverValidationIssue $report 'Error' 'DR-AU-003' 'AutomationRule' $aName 'Automation rule must contain at least one action.' $aSrc }
        if (-not [string]::IsNullOrWhiteSpace($aTrigOn) -and $aTrigOn -notin @('Incidents', 'Alerts')) { Add-DroverValidationIssue $report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersOn '$aTrigOn'." $aSrc }
        if (-not [string]::IsNullOrWhiteSpace($aTrigWhen) -and $aTrigWhen -notin @('Created', 'Updated')) { Add-DroverValidationIssue $report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersWhen '$aTrigWhen'." $aSrc }
    }

    foreach ($p in @($Bundle.Parsers)) {
        if ([string]::IsNullOrWhiteSpace($p.FunctionAlias)) { Add-DroverValidationIssue $report 'Error' 'DR-PR-001' 'KqlParser' $p.DisplayName 'FunctionAlias is required.' $p.SourcePath }
        if ([string]::IsNullOrWhiteSpace($p.Query)) { Add-DroverValidationIssue $report 'Error' 'DR-PR-002' 'KqlParser' $p.FunctionAlias 'Parser query is required.' $p.SourcePath }
    }

    foreach ($w in @($Bundle.LoadWarnings)) {
        Add-DroverValidationIssue $report 'Warning' 'DR-LD-001' 'Bundle' $Bundle.Name $w
    }

    if ($TestQuery -and $LiveClient) {
        foreach ($r in @($Bundle.AnalyticRules)) {
            if ($r.Query -and ($r.Kind -ieq 'Scheduled' -or $r.Kind -ieq 'NRT')) {
                $res = Invoke-DroverClient -Client $LiveClient -Action 'TestQuery' -Payload @{ Kql = $r.Query }
                if (-not $res.Succeeded) { Add-DroverValidationIssue $report 'Error' 'DR-KQL-009' 'AnalyticRule' $r.DisplayName "Live Log Analytics -TestQuery failed: $($res.ErrorMessage)" $r.SourcePath }
            }
        }
    }

    return $report
}

function Invoke-DroverDefenderReadinessCheck {
    param([object[]]$Rules, [object[]]$AutomationRules = @())
    $r = New-DroverValidationReport
    foreach ($rule in $Rules) {
        $kind = Get-DroverCoalesce $rule.Kind ''
        if ($kind -ieq 'Fusion') {
            Add-DroverValidationIssue $r 'Warning' 'DR-DEF-001' 'AnalyticRule' $rule.DisplayName 'The Fusion rule is disabled on Defender portal onboarding; remove it from source control so deploys do not re-enable it.' $rule.SourcePath
        }
        elseif ($kind -ieq 'MicrosoftSecurityIncidentCreation') {
            Add-DroverValidationIssue $r 'Error' 'DR-DEF-002' 'AnalyticRule' $rule.DisplayName 'MicrosoftSecurityIncidentCreation rules are not supported in the unified Defender portal.' $rule.SourcePath
        }
        elseif ($rule.Enabled -and $rule.IncidentConfiguration -and -not $rule.IncidentConfiguration.CreateIncident) {
            Add-DroverValidationIssue $r 'Warning' 'DR-DEF-003' 'AnalyticRule' $rule.DisplayName 'Alert-only rule (createIncident=false) is hidden in the Defender portal incident queue.' $rule.SourcePath
        }
    }
    foreach ($auto in $AutomationRules) {
        foreach ($cond in @($auto.Conditions)) {
            $prop = [string](Get-DroverDictValue $cond @('propertyName') '')
            if ($prop -in 'IncidentProviderName', 'IncidentDescription') {
                Add-DroverValidationIssue $r 'Warning' 'DR-DEF-004' 'AutomationRule' $auto.DisplayName "Automation condition on '$prop' behaves differently after moving to the Defender portal." $auto.SourcePath
            }
        }
    }
    return $r
}

function Invoke-DroverUpstreamCheck {
    param(
        [object[]]$Rules,
        [object]$SchemaCache,
        [switch]$Gcc,
        [string[]]$Functions = @()
    )
    $tblSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($SchemaCache -and $SchemaCache.Tables) { foreach ($k in $SchemaCache.Tables.Keys) { [void]$tblSet.Add([string]$k) } }
    $fnSet = [System.Collections.Generic.HashSet[string]]::new([string[]]$Functions, [StringComparer]::OrdinalIgnoreCase)

    $verdicts = [System.Collections.Generic.List[object]]::new()
    foreach ($rule in $Rules) {
        $rep = New-DroverValidationReport
        $deps = Get-DroverKqlDependencies $rule.Query
        $hasDefender = $false; $hasSentinel = $false
        foreach ($t in $deps.Tables) {
            if ($script:DroverDefenderTables.Contains($t)) { $hasDefender = $true } else { $hasSentinel = $true }
            if ($tblSet.Count -gt 0 -and -not $tblSet.Contains($t) -and -not $fnSet.Contains($t)) {
                Add-DroverValidationIssue $rep 'Error' 'DR-UP-001' 'AnalyticRule' $rule.DisplayName "Table '$t' is not present in the target workspace schema." $rule.SourcePath
            }
        }
        if ($Gcc -and $hasDefender -and $hasSentinel) {
            Add-DroverValidationIssue $rep 'Error' 'DR-UP-002' 'AnalyticRule' $rule.DisplayName 'Cross-product join between Sentinel and Defender XDR tables is not supported in GCC workspaces.' $rule.SourcePath
        }
        $verdicts.Add([PSCustomObject]@{
            PSTypeName  = 'Drover.UpstreamRuleVerdict'
            RuleId      = Resolve-DroverRuleId $rule
            DisplayName = $rule.DisplayName
            Blocking    = ($rep.ErrorCount -gt 0)
            Issues      = $rep.Issues.ToArray()
        })
    }
    return ,$verdicts.ToArray()
}
