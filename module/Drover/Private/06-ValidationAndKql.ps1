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

    # Strip // line comments outside string literals before scanning _GetWatchlist('alias')
    $noLineCommentsSb = [System.Text.StringBuilder]::new($Kql.Length)
    $ci = 0; $cn = $Kql.Length
    while ($ci -lt $cn) {
        $cc = $Kql[$ci]
        if ($cc -eq '/' -and $ci + 1 -lt $cn -and $Kql[$ci + 1] -eq '/') {
            while ($ci -lt $cn -and $Kql[$ci] -ne "`n") { $ci++ }
            continue
        }
        if ($cc -eq '@' -and $ci + 1 -lt $cn -and ($Kql[$ci + 1] -eq "'" -or $Kql[$ci + 1] -eq '"')) {
            $cq = $Kql[$ci + 1]; [void]$noLineCommentsSb.Append($cc); [void]$noLineCommentsSb.Append($cq); $ci += 2
            while ($ci -lt $cn) {
                [void]$noLineCommentsSb.Append($Kql[$ci])
                if ($Kql[$ci] -eq $cq) {
                    if ($ci + 1 -lt $cn -and $Kql[$ci + 1] -eq $cq) { [void]$noLineCommentsSb.Append($Kql[$ci + 1]); $ci += 2; continue }
                    $ci++; break
                }
                $ci++
            }
            continue
        }
        if ($cc -eq "'" -or $cc -eq '"') {
            $cq = $cc; [void]$noLineCommentsSb.Append($cq); $ci++
            while ($ci -lt $cn) {
                if ($Kql[$ci] -eq '\' -and $ci + 1 -lt $cn) { [void]$noLineCommentsSb.Append($Kql[$ci]); [void]$noLineCommentsSb.Append($Kql[$ci + 1]); $ci += 2; continue }
                [void]$noLineCommentsSb.Append($Kql[$ci])
                if ($Kql[$ci] -eq $cq) { $ci++; break }
                $ci++
            }
            continue
        }
        [void]$noLineCommentsSb.Append($cc); $ci++
    }
    foreach ($m in [Regex]::Matches($noLineCommentsSb.ToString(), "_GetWatchlist\s*\(\s*['""]([^'""]+)['""]\s*\)", [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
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

function Get-DroverKqlRegexLiterals {
    <# Finds literal regex patterns used by 'matches regex', extract(), extract_all() and replace_regex(), decoded from KQL string syntax. #>
    param([string]$Kql)
    $found = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrEmpty($Kql)) { return , $found.ToArray() }
    $literal = '[hH]?(?:@''(?<vs>(?:''''|[^''])*)''|@"(?<vd>(?:""|[^"])*)"|''(?<ss>(?:\\.|[^''\\])*)''|"(?<sd>(?:\\.|[^"\\])*)")'
    $opts = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline'
    $decode = {
        param($m)
        if ($m.Groups['vs'].Success) { return $m.Groups['vs'].Value.Replace("''", "'") }
        if ($m.Groups['vd'].Success) { return $m.Groups['vd'].Value.Replace('""', '"') }
        $raw = if ($m.Groups['ss'].Success) { $m.Groups['ss'].Value } else { $m.Groups['sd'].Value }
        return [Regex]::Replace($raw, '\\([\\''"])', '$1')
    }
    foreach ($m in [Regex]::Matches($Kql, "\bmatches\s+regex\s*$literal", $opts)) {
        $found.Add([PSCustomObject]@{ Function = $null; Pattern = (& $decode $m) })
    }
    foreach ($m in [Regex]::Matches($Kql, "\b(?<fn>extract|extract_all)\s*\(\s*$literal", $opts)) {
        $found.Add([PSCustomObject]@{ Function = $m.Groups['fn'].Value; Pattern = (& $decode $m) })
    }
    # replace_regex takes its pattern second, so step over a first argument that may hold nested calls or strings
    $stepRx = [Regex]::new("\G(?:$literal|.)", $opts)
    $secondRx = [Regex]::new("\G\s*$literal", $opts)
    foreach ($m in [Regex]::Matches($Kql, '\breplace_regex\s*\(', $opts)) {
        $depth = 0
        $i = $m.Index + $m.Length
        while ($i -lt $Kql.Length) {
            $step = $stepRx.Match($Kql, $i)
            if ($step.Value -eq ',' -and $depth -eq 0) {
                $second = $secondRx.Match($Kql, $i + 1)
                if ($second.Success) { $found.Add([PSCustomObject]@{ Function = 'replace_regex'; Pattern = (& $decode $second) }) }
                break
            }
            if ($step.Value -in '(', '[', '{') { $depth++ }
            elseif ($step.Value -in ')', ']', '}') { if ($depth -eq 0) { break }; $depth-- }
            $i += $step.Length
        }
    }
    return , $found.ToArray()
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
    # RE2 incompatibility check (lookaround / backreferences inside matches regex), ignoring // comments outside strings
    $ncSb = [System.Text.StringBuilder]::new($Query.Length)
    $qi = 0; $qn = $Query.Length
    while ($qi -lt $qn) {
        $qc = $Query[$qi]
        if ($qc -eq '/' -and $qi + 1 -lt $qn -and $Query[$qi + 1] -eq '/') {
            while ($qi -lt $qn -and $Query[$qi] -ne "`n") { $qi++ }
            continue
        }
        if ($qc -eq '@' -and $qi + 1 -lt $qn -and ($Query[$qi + 1] -eq "'" -or $Query[$qi + 1] -eq '"')) {
            $qq = $Query[$qi + 1]; [void]$ncSb.Append($qc); [void]$ncSb.Append($qq); $qi += 2
            while ($qi -lt $qn) {
                [void]$ncSb.Append($Query[$qi])
                if ($Query[$qi] -eq $qq) {
                    if ($qi + 1 -lt $qn -and $Query[$qi + 1] -eq $qq) { [void]$ncSb.Append($Query[$qi + 1]); $qi += 2; continue }
                    $qi++; break
                }
                $qi++
            }
            continue
        }
        if ($qc -eq "'" -or $qc -eq '"') {
            $qq = $qc; [void]$ncSb.Append($qq); $qi++
            while ($qi -lt $qn) {
                if ($Query[$qi] -eq '\' -and $qi + 1 -lt $qn) { [void]$ncSb.Append($Query[$qi]); [void]$ncSb.Append($Query[$qi + 1]); $qi += 2; continue }
                [void]$ncSb.Append($Query[$qi])
                if ($Query[$qi] -eq $qq) { $qi++; break }
                $qi++
            }
            continue
        }
        [void]$ncSb.Append($qc); $qi++
    }
    $noComments = $ncSb.ToString()
    foreach ($rxUse in (Get-DroverKqlRegexLiterals $noComments)) {
        $reErr = Test-DroverRe2Incompatibility $rxUse.Pattern
        if ($reErr) {
            $what = if ($rxUse.Function) { "KQL '$($rxUse.Function)()' regex '$($rxUse.Pattern)' is incompatible with RE2" } else { "Regex '$($rxUse.Pattern)' is incompatible with KQL RE2" }
            Add-DroverValidationIssue $Report 'Error' 'DR-KQL-006' $ResourceType $ResourceName "${what}: $reErr." $SourcePath
        }
    }

    if ($SchemaCache -and $SchemaCache.Tables) {
        $deps = Get-DroverKqlDependencies $Query
        $tblKeys = if ($SchemaCache.Tables -is [System.Collections.IDictionary]) { @($SchemaCache.Tables.Keys) } else { @($SchemaCache.Tables.PSObject.Properties.Name) }
        foreach ($tbl in $deps.Tables) {
            if (-not ($tblKeys -contains $tbl)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-KQL-003' $ResourceType $ResourceName "Table '$tbl' not found in workspace schema cache." $SourcePath
            }
        }
    }
}

# Known identifiers per entity type; an empty list means the type is valid but its identifiers are not checked
$script:DroverEntityIdentifiers = @{
    Account          = @('FullName', 'Name', 'UPNSuffix', 'Sid', 'AadUserId', 'AadTenantId', 'PUID', 'ObjectGuid', 'DisplayName', 'NTDomain', 'DnsDomain', 'IsDomainJoined')
    Host             = @('FullName', 'HostName', 'NetBiosName', 'NTDomain', 'DnsDomain', 'AzureID', 'OMSAgentID', 'OSFamily', 'OSVersion', 'IsDomainJoined')
    IP               = @('Address')
    Malware          = @('Name', 'Category')
    File             = @('Name', 'Directory')
    Process          = @('ProcessId', 'CommandLine', 'ElevationToken', 'CreationTimeUtc')
    CloudApplication = @('AppId', 'Name', 'InstanceName')
    DNS              = @('DomainName')
    AzureResource    = @('ResourceId')
    FileHash         = @('Algorithm', 'Value')
    RegistryKey      = @('Hive', 'Key')
    RegistryValue    = @('Name', 'Value', 'ValueType')
    SecurityGroup    = @('DistinguishedName', 'SID', 'ObjectGuid')
    URL              = @('Url')
    IoTDevice        = @('DeviceId', 'DeviceName', 'Source', 'IoTHub', 'DeviceType', 'Vendor', 'Model', 'FirmwareVersion', 'OperatingSystem', 'MacAddress', 'Protocols', 'Importance', 'ImportanceLevel', 'Owner')
    SecurityAlert    = @()
    MailCluster      = @('NetworkMessageIds', 'CountByDeliveryStatus', 'CountByThreatType', 'CountByProtectionStatus', 'Threats', 'Query', 'QueryTime', 'MailCount', 'IsVolumeAnomaly', 'Source', 'ClusterSourceIdentifier', 'ClusterSourceType', 'ClusterQueryStartTime', 'ClusterQueryEndTime', 'ClusterGroup')
    MailMessage      = @('Recipient', 'Urls', 'Threats', 'Sender', 'P1Sender', 'P1SenderDisplayName', 'P1SenderDomain', 'SenderIP', 'P2Sender', 'P2SenderDisplayName', 'P2SenderDomain', 'ReceivedDate', 'NetworkMessageId', 'InternetMessageId', 'Subject', 'BodyFingerprintBin1', 'BodyFingerprintBin2', 'BodyFingerprintBin3', 'BodyFingerprintBin4', 'BodyFingerprintBin5', 'AntispamDirection', 'DeliveryAction', 'DeliveryLocation', 'Language', 'ThreatDetectionMethods')
    Mailbox          = @('MailboxPrimaryAddress', 'DisplayName', 'Upn', 'ExternalDirectoryObjectId', 'RiskLevel')
    SubmissionMail   = @('NetworkMessageId', 'Timestamp', 'Recipient', 'Sender', 'SenderIp', 'Subject', 'ReportType', 'SubmissionId', 'SubmissionDate', 'Submitter')
    NIC              = @('MacAddress', 'IpAddress', 'Location')
}

$script:DroverMitreTactics = @{
    T1003 = @('CredentialAccess')
    T1005 = @('Collection')
    T1021 = @('LateralMovement')
    T1027 = @('DefenseEvasion')
    T1036 = @('DefenseEvasion')
    T1041 = @('Exfiltration')
    T1046 = @('Discovery')
    T1047 = @('Execution')
    T1048 = @('Exfiltration')
    T1053 = @('Execution', 'Persistence', 'PrivilegeEscalation')
    T1055 = @('DefenseEvasion', 'PrivilegeEscalation')
    T1059 = @('Execution')
    T1068 = @('PrivilegeEscalation')
    T1070 = @('DefenseEvasion')
    T1071 = @('CommandAndControl')
    T1078 = @('DefenseEvasion', 'Persistence', 'PrivilegeEscalation', 'InitialAccess')
    T1082 = @('Discovery')
    T1087 = @('Discovery')
    T1090 = @('CommandAndControl')
    T1098 = @('Persistence', 'PrivilegeEscalation')
    T1105 = @('CommandAndControl')
    T1110 = @('CredentialAccess')
    T1136 = @('Persistence')
    T1140 = @('DefenseEvasion')
    T1190 = @('InitialAccess')
    T1204 = @('Execution')
    T1213 = @('Collection')
    T1218 = @('DefenseEvasion')
    T1219 = @('CommandAndControl')
    T1486 = @('Impact')
    T1490 = @('Impact')
    T1505 = @('Persistence')
    T1543 = @('Persistence', 'PrivilegeEscalation')
    T1546 = @('Persistence', 'PrivilegeEscalation')
    T1547 = @('Persistence', 'PrivilegeEscalation')
    T1550 = @('DefenseEvasion', 'LateralMovement')
    T1552 = @('CredentialAccess')
    T1558 = @('CredentialAccess')
    T1562 = @('DefenseEvasion')
    T1566 = @('InitialAccess')
    T1567 = @('Exfiltration')
    T1569 = @('Execution')
    T1572 = @('CommandAndControl')
    T1574 = @('Persistence', 'PrivilegeEscalation', 'DefenseEvasion')
    T1580 = @('Discovery')
    T1588 = @('ResourceDevelopment')
    T1592 = @('Reconnaissance')
    T1594 = @('Reconnaissance')
    T1595 = @('Reconnaissance')
    T1611 = @('PrivilegeEscalation')
    T1620 = @('DefenseEvasion')
    T1621 = @('CredentialAccess')
    T1651 = @('Execution')
}

function Get-DroverMitreIssues {
    <# Explains techniques Sentinel would reject or that do not fit the rule's tactics. #>
    param([string[]]$Tactics = @(), [string[]]$Techniques = @())
    $out = [System.Collections.Generic.List[string]]::new()
    $tacticList = @($Tactics | Where-Object { $_ })
    foreach ($id in @($Techniques | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Select-Object -Unique)) {
        if ($id -notmatch '^T(\d{4})(\.\d{3})?$') {
            $out.Add("Invalid MITRE ATT&CK technique format '$id'. Expected T#### or T####.###.")
            continue
        }
        if ([int]$Matches[1] -lt 1001 -or [int]$Matches[1] -gt 1665) {
            $out.Add("MITRE technique '$id' is outside Microsoft Sentinel's supported ATT&CK range (T1001-T1665) and will be rejected by the Sentinel API.")
            continue
        }
        if ($tacticList.Count -eq 0) {
            $out.Add("MITRE technique '$id' is declared without any matching tactic in 'tactics'; Sentinel requires at least one valid corresponding tactic.")
            continue
        }
        $valid = $script:DroverMitreTactics[$id.Substring(0, 5)]
        if ($valid -and @($valid | Where-Object { $tacticList -contains $_ }).Count -eq 0) {
            $out.Add("MITRE technique '$id' does not match rule tactics [$($tacticList -join ', ')]; Sentinel requires at least one matching tactic ($($valid -join ', ')).")
        }
    }
    return , $out.ToArray()
}

function Test-DroverRuleDetails {
    <# Checks description and override lengths, event grouping, incident grouping and custom details. #>
    param([object]$Rule, [string]$Name, [bool]$IsMsic, [PSCustomObject]$Report)
    $p = $Rule.SourcePath
    if (([string]$Rule.Description).Length -gt 5000) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-AR-022' 'AnalyticRule' $Name "Description length ($($Rule.Description.Length)) exceeds Sentinel's 5,000-character limit." $p
    }
    foreach ($limit in @(@{ Key = 'alertDisplayNameFormat'; Max = 256 }, @{ Key = 'alertDescriptionFormat'; Max = 5000 })) {
        $len = ([string](Get-DroverDictValue $Rule.AlertDetailsOverride @($limit.Key) '')).Length
        if ($len -gt $limit.Max) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-022' 'AnalyticRule' $Name "alertDetailsOverride.$($limit.Key) ($len chars) exceeds Sentinel's $($limit.Max)-character limit." $p
        }
    }
    if ($Rule.Kind -ieq 'Scheduled' -and $Rule.EventGroupingAggregationKind -and $Rule.EventGroupingAggregationKind -notin 'SingleAlert', 'AlertPerResult') {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-024' 'AnalyticRule' $Name "Invalid eventGroupingSettings.aggregationKind '$($Rule.EventGroupingAggregationKind)'. Must be SingleAlert or AlertPerResult." $p
    }

    $grp = if ($IsMsic) { $null } else { Get-DroverDictValue $Rule.IncidentConfiguration @('groupingConfiguration') }
    if ($null -ne $grp) {
        $on = ConvertTo-DroverBool (Get-DroverDictValue $grp @('enabled')) $false
        $lookback = [string](Get-DroverDictValue $grp @('lookbackDuration') '')
        if (-not [string]::IsNullOrWhiteSpace($lookback)) {
            $span = [TimeSpan]::Zero
            if (-not (TryParse-DroverIsoDuration (ConvertTo-DroverIsoDuration $lookback $lookback) ([ref]$span))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Invalid ISO-8601 incident grouping lookbackDuration '$lookback' (examples: PT5H, P1D)." $p
            }
            elseif ($on -and ($span -lt [TimeSpan]::FromMinutes(5) -or $span -gt [TimeSpan]::FromDays(7))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Incident grouping lookbackDuration '$lookback' must be between PT5M and P7D when grouping is enabled." $p
            }
        }
        $method = [string](Get-DroverDictValue $grp @('matchingMethod') '')
        if ($method -and $method -notin 'AllEntities', 'AnyAlert', 'Selected') {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Invalid incident grouping matchingMethod '$method'. Must be AllEntities, AnyAlert, or Selected." $p
        }
        elseif ($on -and $method -ieq 'Selected') {
            $groupBy = @('groupByEntities', 'groupByAlertDetails', 'groupByCustomDetails' | Where-Object { (Get-DroverDictList $grp @($_)).Count -gt 0 })
            if ($groupBy.Count -eq 0) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-029' 'AnalyticRule' $Name "Incident grouping matchingMethod 'Selected' requires at least one groupByEntities, groupByAlertDetails, or groupByCustomDetails entry." $p
            }
        }
    }

    $details = $Rule.CustomDetails
    if ($details -is [System.Collections.IDictionary]) {
        if ($details.Count -gt 20) { Add-DroverValidationIssue $Report 'Error' 'DR-AR-018' 'AnalyticRule' $Name "Rule defines $($details.Count) customDetails; Sentinel supports at most 20." $p }
        foreach ($k in $details.Keys) {
            if ($k -notmatch '^[A-Za-z][A-Za-z0-9_]{0,19}\z') {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-028' 'AnalyticRule' $Name "Invalid customDetails key '$k'. Sentinel requires 1-20 ASCII letters, digits, or underscores starting with a letter." $p
            }
            if ([string]::IsNullOrWhiteSpace([string]$details[$k])) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-028' 'AnalyticRule' $Name "customDetails key '$k' must map to a non-empty KQL column name." $p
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
        if ($Rule.TriggerThreshold -lt 0 -or $Rule.TriggerThreshold -gt 10000) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-023' 'AnalyticRule' $name "triggerThreshold ($($Rule.TriggerThreshold)) must be between 0 and 10,000." $p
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
        elseif ($Rule.SuppressionEnabled -and ($suppTs -lt [TimeSpan]::FromMinutes(5) -or $suppTs -gt [TimeSpan]::FromDays(1))) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-026' 'AnalyticRule' $name "suppressionDuration '$($Rule.SuppressionDuration)' must be between PT5M and P1D when suppression is enabled." $p
        }
    }

    $emList = @($Rule.EntityMappings | Where-Object { $null -ne $_ })
    if ($emList.Count -gt 10) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AR-015' 'AnalyticRule' $name "entityMappings has $($emList.Count) entries, exceeding Sentinel's limit of 10 entity mappings per rule." $p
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
        elseif (-not $script:DroverEntityIdentifiers.ContainsKey($et)) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-016' 'AnalyticRule' $name "Unrecognised entityType '$et'." $p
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
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-017' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') must define at least one fieldMappings entry." $p
        }
        elseif ($fms.Count -gt 3) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AR-017' 'AnalyticRule' $name "entityMappings[$emIdx] ('$et') has $($fms.Count) fieldMappings, exceeding Sentinel's limit of 3 per entity." $p
        }
        for ($fmIdx = 0; $fmIdx -lt $fms.Count; $fmIdx++) {
            $fm = $fms[$fmIdx]
            $fmId = [string](Get-DroverDictValue $fm @('identifier') '')
            $fmCol = [string](Get-DroverDictValue $fm @('columnName') '')
            if ([string]::IsNullOrWhiteSpace($fmId) -or [string]::IsNullOrWhiteSpace($fmCol)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AR-025' 'AnalyticRule' $name "entityMappings[$emIdx].fieldMappings[$fmIdx] ('$et') requires both 'identifier' and 'columnName'." $p
            }
            elseif ($et -and $script:DroverEntityIdentifiers.ContainsKey($et) -and $script:DroverEntityIdentifiers[$et].Count -gt 0 -and $script:DroverEntityIdentifiers[$et] -notcontains $fmId) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-AR-027' 'AnalyticRule' $name "Unrecognised identifier '$fmId' for entityType '$et' (known: $($script:DroverEntityIdentifiers[$et] -join ', '))." $p
            }
        }
    }

    foreach ($t in @($Rule.Tactics)) {
        if (-not $script:DroverValidTactics.Contains($t)) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-AR-014' 'AnalyticRule' $name "Unrecognised MITRE tactic '$t'." $p
        }
    }
    foreach ($msg in (Get-DroverMitreIssues -Tactics @($Rule.Tactics) -Techniques (@($Rule.Techniques) + @($Rule.SubTechniques)))) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-AR-019' 'AnalyticRule' $name $msg $p
    }
    Test-DroverRuleDetails -Rule $Rule -Name $name -IsMsic $isMsic -Report $Report
    $wProp = $Rule.PSObject.Properties['Warnings']
    if ($wProp -and $wProp.Value) {
        foreach ($rw in @($wProp.Value)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$rw)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-CV-001' 'AnalyticRule' $name ([string]$rw) $p
            }
        }
    }
}

function Invoke-DroverValidateHuntingQuery {
    param([object]$Hunt, [PSCustomObject]$Report, [object]$SchemaCache = $null)
    $hName = [string](Get-DroverDictValue $Hunt @('DisplayName') '')
    $disp = if ([string]::IsNullOrWhiteSpace($hName)) { '(unnamed)' } else { $hName }
    $hSrc = Get-DroverDictValue $Hunt @('SourcePath') $null
    $hQuery = [string](Get-DroverDictValue $Hunt @('Query') '')
    if ([string]::IsNullOrWhiteSpace($hName)) { Add-DroverValidationIssue $Report 'Error' 'DR-HQ-001' 'HuntingQuery' '(unnamed)' 'Hunting query displayName is required.' $hSrc }
    if ([string]::IsNullOrWhiteSpace($hQuery)) { Add-DroverValidationIssue $Report 'Error' 'DR-HQ-002' 'HuntingQuery' $disp 'Hunting query KQL is required.' $hSrc }
    else { Test-DroverKqlStatic -Query $hQuery -ResourceType 'HuntingQuery' -ResourceName $disp -SourcePath $hSrc -Report $Report -SchemaCache $SchemaCache }
    $wProp = $Hunt.PSObject.Properties['Warnings']
    if ($wProp -and $wProp.Value) {
        foreach ($hw in @($wProp.Value)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$hw)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-CV-001' 'HuntingQuery' $disp ([string]$hw) $hSrc
            }
        }
    }
}

function Invoke-DroverValidateThreatIntel {
    param([object]$Indicator, [PSCustomObject]$Report)
    $pat = [string](Get-DroverDictValue $Indicator @('Pattern') '')
    $indName = [string](Get-DroverDictValue $Indicator @('Name', 'RawValue') '(unnamed)')
    $indSrc = Get-DroverDictValue $Indicator @('SourcePath') $null
    if ([string]::IsNullOrWhiteSpace($pat) -or -not ($pat.Trim() -match '^\[.+\]$')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-TI-001' 'ThreatIntel' $indName "Invalid STIX 2.1 pattern '$pat'. Expected bracketed STIX observation expression." $indSrc
    }
    elseif ($pat -match "ipv4-addr:value\s*=\s*'([^']+)'") {
        $ipVal = $Matches[1]
        $parts = $ipVal.Split('/')
        $ipPart = $parts[0]
        $cidrOk = $true
        if ($parts.Length -eq 2) {
            $prefix = 0
            $cidrOk = $parts[1].Length -gt 0 -and -not ($parts[1].Length -gt 1 -and $parts[1].StartsWith('0')) -and [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix) -and $prefix -ge 0 -and $prefix -le 32
        } elseif ($parts.Length -gt 2) { $cidrOk = $false }
        if (-not $cidrOk -or -not ($ipPart -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid IPv4 address '$ipVal' in STIX pattern." $indSrc
        }
    }
    elseif ($pat -match "ipv6-addr:value\s*=\s*'([^']+)'") {
        $ipVal = $Matches[1]
        $parts = $ipVal.Split('/')
        $parsedIp = $null
        $cidrOk = $true
        if ($parts.Length -eq 2) {
            $prefix = 0
            $cidrOk = $parts[1].Length -gt 0 -and -not ($parts[1].Length -gt 1 -and $parts[1].StartsWith('0')) -and [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix) -and $prefix -ge 0 -and $prefix -le 128
        } elseif ($parts.Length -gt 2) { $cidrOk = $false }
        if (-not $cidrOk -or $parts[0].Contains('%') -or -not ([System.Net.IPAddress]::TryParse($parts[0], [ref]$parsedIp) -and $parsedIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid IPv6 address '$ipVal' in STIX pattern." $indSrc
        }
    }
    elseif ($pat -match "file:hashes\.'?(MD5|SHA-1|SHA-256|SHA-512)'?\s*=\s*'([^']+)'") {
        $alg = $Matches[1].ToUpperInvariant(); $hv = $Matches[2]
        $expLen = switch ($alg) { 'MD5' { 32 } 'SHA-1' { 40 } 'SHA-256' { 64 } 'SHA-512' { 128 } }
        if ($hv.Length -ne $expLen -or -not ($hv -match '^[0-9A-Fa-f]+$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid $alg hash '$hv' (expected $expLen hex characters)." $indSrc
        }
    }
    elseif ($pat -match "mac-addr:value\s*=\s*'([^']+)'") {
        $macVal = $Matches[1]
        if (-not ($macVal -match '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid MAC address '$macVal' in STIX pattern (expected six colon-separated hex octets)." $indSrc
        }
    }
    elseif ($pat -match "url:value\s*=\s*'([^']+)'") {
        $urlVal = $Matches[1]
        $parsedUri = $null
        $urlOk = (-not ($urlVal -match '\s')) -and [Uri]::TryCreate($urlVal, [UriKind]::Absolute, [ref]$parsedUri) -and $parsedUri.Scheme.Length -ge 2
        if ($urlOk -and $parsedUri.Scheme.ToLowerInvariant() -in @('http', 'https', 'ftp', 'ftps', 'ws', 'wss')) {
            $urlOk = $urlVal.StartsWith("$($parsedUri.Scheme)://", [StringComparison]::OrdinalIgnoreCase) -and -not [string]::IsNullOrEmpty($parsedUri.Host) -and $parsedUri.HostNameType -ne [UriHostNameType]::Unknown
            if ($urlOk -and $parsedUri.HostNameType -notin @([UriHostNameType]::IPv4, [UriHostNameType]::IPv6)) {
                $h = $parsedUri.Host.TrimEnd('.')
                $urlOk = (-not [string]::IsNullOrEmpty($h)) -and ($h.Length -le 253) -and (-not $h.Contains('..')) -and ($h -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
            }
        }
        if (-not $urlOk) {
            Add-DroverValidationIssue $Report 'Error' 'DR-TI-004' 'ThreatIntel' $indName "Invalid URL '$urlVal' in url:value pattern." $indSrc
        }
    }
    $conf = [int](Get-DroverDictValue $Indicator @('Confidence') 0)
    if ($conf -lt 0 -or $conf -gt 100) { Add-DroverValidationIssue $Report 'Error' 'DR-TI-002' 'ThreatIntel' $indName 'Confidence must be between 0 and 100.' $indSrc }
    $vfObj = Get-DroverDictValue $Indicator @('ValidFrom') $null
    $vuObj = Get-DroverDictValue $Indicator @('ValidUntil') $null
    if ($null -ne $vfObj -and $null -ne $vuObj) {
        try {
            $vfTs = [DateTimeOffset]$vfObj
            $vuTs = [DateTimeOffset]$vuObj
            if ($vuTs -le $vfTs) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-TI-003' 'ThreatIntel' $indName 'Indicator valid_until is earlier than or equal to valid_from.' $indSrc
            }
            elseif ($vuTs -lt [DateTimeOffset]::UtcNow -and -not (ConvertTo-DroverBool (Get-DroverDictValue $Indicator @('Revoked')) $false)) {
                Add-DroverValidationIssue $Report 'Warning' 'DR-TI-007' 'ThreatIntel' $indName "Indicator expired at $($vuTs.UtcDateTime.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)) and is not revoked." $indSrc
            }
        } catch { }
    }
    $tlpVal = [string](Get-DroverDictValue $Indicator @('TlpLevel') '')
    if (-not [string]::IsNullOrWhiteSpace($tlpVal) -and $null -eq (Resolve-DroverTlpMarkingRef $tlpVal)) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-TI-006' 'ThreatIntel' $indName "Unrecognised TLP level '$tlpVal'." $indSrc
    }
    $patType = [string](Get-DroverDictValue $Indicator @('PatternType') '')
    if (-not [string]::IsNullOrWhiteSpace($patType) -and $patType -ine 'stix') { Add-DroverValidationIssue $Report 'Error' 'DR-TI-008' 'ThreatIntel' $indName "Unsupported STIX pattern_type '$patType' (Sentinel requires 'stix')." $indSrc }
}

function Invoke-DroverValidateWatchlist {
    param([object]$Watchlist, [PSCustomObject]$Report, [System.Collections.Generic.HashSet[string]]$SeenAliases = $null)
    $wlAlias = [string](Get-DroverDictValue $Watchlist @('Alias') '')
    $wlKey = [string](Get-DroverDictValue $Watchlist @('ItemsSearchKey') '')
    $wlSrc = Get-DroverDictValue $Watchlist @('SourcePath') $null
    if (-not ($wlAlias -cmatch '^[A-Za-z][A-Za-z0-9_]{0,63}\z')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-001' 'Watchlist' $wlAlias "Invalid watchlist alias '$wlAlias'." $wlSrc
    }
    elseif ($null -ne $SeenAliases -and -not $SeenAliases.Add($wlAlias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-004' 'Watchlist' $wlAlias "Duplicate watchlist alias '$wlAlias' in bundle." $wlSrc
    }
    $wlName = [string](Get-DroverDictValue $Watchlist @('DisplayName') '')
    if ($wlName.Length -gt 255) {
        Add-DroverValidationIssue $Report 'Warning' 'DR-WL-009' 'Watchlist' $wlAlias "Watchlist displayName length ($($wlName.Length)) exceeds Sentinel's 255-character limit." $wlSrc
    }
    $wlDuration = [string](Get-DroverDictValue $Watchlist @('DefaultDuration') '')
    $wlSpan = [TimeSpan]::Zero
    if ($wlDuration -and -not (TryParse-DroverIsoDuration $wlDuration ([ref]$wlSpan))) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-008' 'Watchlist' $wlAlias "Invalid ISO-8601 defaultDuration '$wlDuration' (examples: P14D, P30D)." $wlSrc
    }
    $wlBytes = [System.Text.Encoding]::UTF8.GetByteCount([string](Get-DroverDictValue $Watchlist @('RawCsvContent') ''))
    if ($wlBytes -gt 3800000) {
        $wlMb = ($wlBytes / 1000000.0).ToString('F1', [System.Globalization.CultureInfo]::InvariantCulture)
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-009' 'Watchlist' $wlAlias "Watchlist CSV is $wlMb MB, over Sentinel's 3.8 MB inline limit. Split it, or deploy it with the drover CLI, which uploads large watchlists item by item." $wlSrc
    }
    if ([string]::IsNullOrWhiteSpace($wlKey)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WL-002' 'Watchlist' $wlAlias 'itemsSearchKey is required.' $wlSrc
    }
    else {
        $wlItems = Get-DroverDictList $Watchlist @('Items')
        if ($wlItems.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Warning' 'DR-WL-007' 'Watchlist' $wlAlias 'Watchlist contains no items.' $wlSrc
        }
        else {
            $firstKeys = if ($wlItems[0] -is [System.Collections.IDictionary]) { @($wlItems[0].Keys) } else { @($wlItems[0].PSObject.Properties.Name) }
            $hasBlankCol = $false
            foreach ($fk in $firstKeys) { if ([string]::IsNullOrWhiteSpace([string]$fk)) { $hasBlankCol = $true; break } }
            if ($hasBlankCol) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WL-010' 'Watchlist' $wlAlias 'Watchlist contains an empty or blank column header.' $wlSrc
            }
            $matchedKey = $firstKeys | Where-Object { $_ -ieq $wlKey } | Select-Object -First 1
            if (-not $matchedKey) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WL-003' 'Watchlist' $wlAlias "itemsSearchKey '$wlKey' does not exist in watchlist columns ($($firstKeys -join ', '))." $wlSrc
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
                if ($blankRows -gt 0) { Add-DroverValidationIssue $Report 'Error' 'DR-WL-005' 'Watchlist' $wlAlias "$blankRows row(s) have a missing or blank itemsSearchKey '$wlKey' value." $wlSrc }
                if ($dupKeys -gt 0) { Add-DroverValidationIssue $Report 'Warning' 'DR-WL-006' 'Watchlist' $wlAlias "Found $dupKeys duplicate itemsSearchKey '$wlKey' value(s)." $wlSrc }
            }
        }
    }
}

function Invoke-DroverValidateAutomationRule {
    param([object]$Rule, [PSCustomObject]$Report)
    $aName = [string](Get-DroverDictValue $Rule @('DisplayName') '')
    $aSrc = Get-DroverDictValue $Rule @('SourcePath') $null
    $aOrder = [int](Get-DroverDictValue $Rule @('Order') 0)
    $aActions = Get-DroverDictList $Rule @('Actions')
    $aTrigOn = [string](Get-DroverDictValue $Rule @('TriggersOn') '')
    $aTrigWhen = [string](Get-DroverDictValue $Rule @('TriggersWhen') '')
    if ([string]::IsNullOrWhiteSpace($aName)) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-001' 'AutomationRule' '(unnamed)' 'Automation rule displayName is required.' $aSrc }
    if ($aOrder -lt 1 -or $aOrder -gt 1000) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-002' 'AutomationRule' $aName 'Order must be between 1 and 1000.' $aSrc }
    if ($aActions.Count -eq 0) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-003' 'AutomationRule' $aName 'Automation rule must contain at least one action.' $aSrc }
    if (-not [string]::IsNullOrWhiteSpace($aTrigOn) -and $aTrigOn -notin @('Incidents', 'Alerts')) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersOn '$aTrigOn'." $aSrc }
    if (-not [string]::IsNullOrWhiteSpace($aTrigWhen) -and $aTrigWhen -notin @('Created', 'Updated')) { Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid triggersWhen '$aTrigWhen'." $aSrc }
    $aExpires = Get-DroverDictValue $Rule @('ExpirationTimeUtc')
    $aWhen = [DateTimeOffset]::MinValue
    if ($aExpires -is [string] -and $aExpires.Trim() -and -not [DateTimeOffset]::TryParse($aExpires, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$aWhen)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-AU-004' 'AutomationRule' $aName "Invalid expirationTimeUtc '$aExpires' (expected ISO-8601, for example 2027-01-31T00:00:00Z)." $aSrc
    }
    $seenOrders = [System.Collections.Generic.HashSet[string]]::new()
    for ($ai = 0; $ai -lt $aActions.Count; $ai++) {
        $act = $aActions[$ai]
        $actOrder = [string](Get-DroverDictValue $act @('order') 1)
        if (-not $seenOrders.Add($actOrder)) { Add-DroverValidationIssue $Report 'Warning' 'DR-AU-007' 'AutomationRule' $aName "Duplicate automation action order $actOrder." $aSrc }
        $actType = [string](Get-DroverDictValue $act @('actionType') 'ModifyProperties')
        # Settings sit in actionConfiguration (ARM form) or directly on the action (short form)
        $actCfg = Get-DroverDictValue $act @('actionConfiguration')
        $from = if ($null -ne $actCfg) { $actCfg } else { $act }
        if ($actType -ieq 'RunPlaybook') {
            if (-not ([string](Get-DroverDictValue $from @('logicAppResourceId') '')).TrimStart().StartsWith('/subscriptions/', [StringComparison]::OrdinalIgnoreCase)) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-005' 'AutomationRule' $aName "RunPlaybook action at actions[$ai] requires an ARM logicAppResourceId starting with '/subscriptions/'." $aSrc
            }
        }
        elseif ($actType -ieq 'AddIncidentTask') {
            $titleKey = if ($null -ne $actCfg) { 'title' } else { 'taskTitle' }
            if ([string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $from @($titleKey) ''))) {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-006' 'AutomationRule' $aName "AddIncidentTask action at actions[$ai] requires a non-empty $titleKey." $aSrc
            }
            if ($aTrigOn -ieq 'Alerts') { Add-DroverValidationIssue $Report 'Error' 'DR-AU-006' 'AutomationRule' $aName "AddIncidentTask actions are only supported when triggersOn is 'Incidents'." $aSrc }
        }
        elseif ($actType -ieq 'ModifyProperties') {
            $sets = @('severity', 'status', 'classification', 'ownerObjectId', 'owner', 'labels' | Where-Object { @(Get-DroverDictList $from @($_) | ForEach-Object { $_ } | Where-Object { $_ }).Count -gt 0 })
            if ($sets.Count -eq 0) { Add-DroverValidationIssue $Report 'Warning' 'DR-AU-007' 'AutomationRule' $aName "ModifyProperties action at actions[$ai] does not set any incident properties or labels." $aSrc }
        }
        else {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-005' 'AutomationRule' $aName "Unsupported automation actionType '$actType' at actions[$ai] (allowed: ModifyProperties, RunPlaybook, AddIncidentTask)." $aSrc
        }
    }
    $aConds = Get-DroverDictList $Rule @('Conditions')
    for ($ci = 0; $ci -lt $aConds.Count; $ci++) {
        $cond = $aConds[$ci]
        $rawJson = [string](Get-DroverDictValue $cond @('RawJson', 'rawJson') '')
        if (-not [string]::IsNullOrWhiteSpace($rawJson)) {
            try {
                $parsedCond = ConvertFrom-DroverJson $rawJson
                if (-not ($parsedCond -is [System.Collections.IDictionary])) {
                    Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci].rawJson must be a JSON object." $aSrc
                }
            }
            catch {
                Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci].rawJson is not valid JSON: $($_.Exception.Message)" $aSrc
            }
            continue
        }
        $condProps = Get-DroverDictValue $cond @('conditionProperties')
        $propSrc = if ($condProps -is [System.Collections.IDictionary]) { $condProps } else { $cond }
        $condType = [string](Get-DroverDictValue $cond @('ConditionType', 'conditionType') '')
        if ($condType -ieq 'Boolean' -or $condType -ieq 'PropertyArray' -or $condType -ieq 'PropertyArrayChanged') { continue }
        $propName = [string](Get-DroverDictValue $propSrc @('PropertyName', 'propertyName') '')
        $propVals = Get-DroverDictList $propSrc @('PropertyValues', 'propertyValues')
        if ([string]::IsNullOrWhiteSpace($propName)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci] is missing required propertyName." $aSrc
        }
        elseif (($condType -ine 'PropertyChanged') -and $propVals.Count -eq 0) {
            Add-DroverValidationIssue $Report 'Error' 'DR-AU-008' 'AutomationRule' $aName "conditions[$ci] ('$propName') requires at least one propertyValues entry." $aSrc
        }
    }
}

function Invoke-DroverValidateWorkbook {
    param([object]$Workbook, [PSCustomObject]$Report)
    $wbName = [string](Get-DroverDictValue $Workbook @('DisplayName') '')
    $wbSrc = Get-DroverDictValue $Workbook @('SourcePath') $null
    $sd = [string](Get-DroverDictValue $Workbook @('SerializedData') '')
    if ([string]::IsNullOrWhiteSpace($wbName)) { Add-DroverValidationIssue $Report 'Error' 'DR-WB-001' 'Workbook' '(unnamed)' 'Workbook displayName is required.' $wbSrc }
    if ([string]::IsNullOrWhiteSpace($sd)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName 'Workbook serializedData is required.' $wbSrc
    }
    else {
        try {
            $parsedWb = ConvertFrom-DroverJson $sd
            if (-not ($parsedWb -is [System.Collections.IDictionary])) {
                Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName 'Workbook serializedData must be a JSON object.' $wbSrc
            }
        }
        catch { Add-DroverValidationIssue $Report 'Error' 'DR-WB-002' 'Workbook' $wbName "Workbook serializedData is not valid JSON: $($_.Exception.Message)" $wbSrc }
    }
}

function Test-DroverExchangeUrlEntry {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $s = $Value.Trim()
    if ($s.Length -gt 2048 -or ($s -match '\s')) { return $false }
    if ($s.Contains('://')) {
        $schemeEnd = $s.IndexOf('://')
        $scheme = $s.Substring(0, $schemeEnd)
        if ($scheme -ine 'http' -and $scheme -ine 'https') { return $false }
        $s = $s.Substring($schemeEnd + 3)
        if ([string]::IsNullOrEmpty($s)) { return $false }
    }
    $cutIdx = $s.IndexOfAny([char[]]@('/', '?', '#'))
    $authority = if ($cutIdx -ge 0) { $s.Substring(0, $cutIdx) } else { $s }
    if ([string]::IsNullOrEmpty($authority)) { return $false }
    $colonIdx = $authority.LastIndexOf(':')
    $hostPart = $authority
    if ($colonIdx -ge 0) {
        $portStr = $authority.Substring($colonIdx + 1)
        $port = 0
        if (-not ([int]::TryParse($portStr, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$port) -and $port -ge 1 -and $port -le 65535)) { return $false }
        $hostPart = $authority.Substring(0, $colonIdx)
    }
    $hostPart = $hostPart.TrimEnd('.')
    if ($hostPart.StartsWith('*.')) { $hostPart = $hostPart.Substring(2) }
    if ([string]::IsNullOrEmpty($hostPart) -or $hostPart.Length -gt 253 -or $hostPart.Contains('..') -or -not $hostPart.Contains('.')) { return $false }
    return ($hostPart -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$')
}

function Invoke-DroverValidateExchangeBlockEntry {
    param([object]$Entry, [PSCustomObject]$Report)
    $val = [string](Get-DroverDictValue $Entry @('Value') '')
    $listType = [string](Get-DroverDictValue $Entry @('ListType') 'Sender')
    $src = Get-DroverDictValue $Entry @('SourcePath') $null
    $disp = if ([string]::IsNullOrWhiteSpace($val)) { '(empty)' } else { $val }
    if ([string]::IsNullOrWhiteSpace($val)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-EX-001' 'ExchangeBlockDomain' $disp 'Exchange block entry value is required.' $src
        return
    }
    if ($listType -ieq 'Url') {
        if (-not (Test-DroverExchangeUrlEntry $val)) {
            Add-DroverValidationIssue $Report 'Error' 'DR-EX-001' 'ExchangeBlockDomain' $disp "Invalid Exchange URL block entry '$val' (expected a domain/host or http(s) URL, optional TABL wildcard)." $src
        }
    }
}

function Invoke-DroverValidateParser {
    param([object]$Parser, [PSCustomObject]$Report, [object]$SchemaCache = $null, [System.Collections.Generic.HashSet[string]]$SeenAliases = $null)
    $alias = [string](Get-DroverDictValue $Parser @('FunctionAlias') '')
    $pDispName = [string](Get-DroverDictValue $Parser @('DisplayName') '')
    $pSrc = Get-DroverDictValue $Parser @('SourcePath') $null
    $pQuery = [string](Get-DroverDictValue $Parser @('Query') '')
    $disp = if (-not [string]::IsNullOrWhiteSpace($alias)) { $alias } elseif (-not [string]::IsNullOrWhiteSpace($pDispName)) { $pDispName } else { '(unnamed)' }
    if ([string]::IsNullOrWhiteSpace($alias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-PR-001' 'KqlParser' $disp 'FunctionAlias is required.' $pSrc
    }
    elseif (-not ($alias -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}\z')) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KP-003' 'KqlParser' $disp "Invalid parser functionAlias '$alias' (must be a valid KQL identifier: letters, digits, underscore, starting with a letter or underscore)." $pSrc
    }
    elseif ($null -ne $SeenAliases -and -not $SeenAliases.Add($alias)) {
        Add-DroverValidationIssue $Report 'Error' 'DR-KP-004' 'KqlParser' $disp "Duplicate parser functionAlias '$alias' in bundle." $pSrc
    }
    if ([string]::IsNullOrWhiteSpace($pQuery)) { Add-DroverValidationIssue $Report 'Error' 'DR-PR-002' 'KqlParser' $disp 'Parser query is required.' $pSrc }
    else { Test-DroverKqlStatic -Query $pQuery -ResourceType 'KqlParser' -ResourceName $disp -SourcePath $pSrc -Report $Report -SchemaCache $SchemaCache }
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
        Invoke-DroverValidateHuntingQuery -Hunt $h -Report $report -SchemaCache $SchemaCache
    }

    foreach ($ind in @($Bundle.ThreatIntelIndicators)) {
        Invoke-DroverValidateThreatIntel -Indicator $ind -Report $report
    }

    $seenWlAliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($wl in @($Bundle.Watchlists)) {
        Invoke-DroverValidateWatchlist -Watchlist $wl -Report $report -SeenAliases $seenWlAliases
    }

    foreach ($a in @($Bundle.AutomationRules)) {
        Invoke-DroverValidateAutomationRule -Rule $a -Report $report
    }

    foreach ($wb in (Get-DroverDictList $Bundle @('Workbooks'))) {
        Invoke-DroverValidateWorkbook -Workbook $wb -Report $report
    }

    $seenParserAliases = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @($Bundle.Parsers)) {
        Invoke-DroverValidateParser -Parser $p -Report $report -SchemaCache $SchemaCache -SeenAliases $seenParserAliases
    }

    foreach ($ex in (Get-DroverDictList $Bundle @('ExchangeBlockedDomains'))) {
        Invoke-DroverValidateExchangeBlockEntry -Entry $ex -Report $report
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
            $prop = [string](Get-DroverDictValue $cond @('propertyName') (Get-DroverDictValue (Get-DroverDictValue $cond @('conditionProperties')) @('propertyName') ''))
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
    if ($SchemaCache -and $SchemaCache.Tables) {
        $tNames = if ($SchemaCache.Tables -is [System.Collections.IDictionary]) { @($SchemaCache.Tables.Keys) } else { @($SchemaCache.Tables.PSObject.Properties.Name) }
        foreach ($k in $tNames) { [void]$tblSet.Add([string]$k) }
    }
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
