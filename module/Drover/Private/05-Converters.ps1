# Native PowerShell Sigma -> KQL compiler, YARA -> KQL mapper, and STIX 2.1 / TAXII / MISP / CSV / TXT Threat Intel parser

$script:DroverSigmaProfiles = @{
    SentinelNative = @{
        process_creation = @{ Table = 'SecurityEvent'; Filter = 'EventID == 4688'; Fields = @{ Image = 'NewProcessName'; CommandLine = 'CommandLine'; ParentImage = 'ParentProcessName'; User = 'Account'; OriginalFileName = 'NewProcessName' } }
        network_connection = @{ Table = 'CommonSecurityLog'; Filter = ''; Fields = @{ DestinationIp = 'DestinationIP'; SourceIp = 'SourceIP'; DestinationPort = 'DestinationPort'; SourcePort = 'SourcePort' } }
        dns_query = @{ Table = 'DnsEvents'; Filter = ''; Fields = @{ QueryName = 'Name'; SourceIp = 'ClientIP' } }
        azure_signin = @{ Table = 'SigninLogs'; Filter = ''; Fields = @{ User = 'UserPrincipalName'; SourceIp = 'IPAddress' } }
        default = @{ Table = 'SecurityEvent'; Filter = ''; Fields = @{ Image = 'NewProcessName'; CommandLine = 'CommandLine'; User = 'Account'; Computer = 'Computer' } }
    }
    DefenderXDR = @{
        process_creation = @{ Table = 'DeviceProcessEvents'; Filter = ''; Fields = @{ Image = 'FolderPath'; CommandLine = 'ProcessCommandLine'; ParentImage = 'InitiatingProcessFolderPath'; ParentCommandLine = 'InitiatingProcessCommandLine'; User = 'AccountName'; OriginalFileName = 'FileName'; TargetFilename = 'FolderPath'; Computer = 'DeviceName'; sha256 = 'SHA256'; md5 = 'MD5'; sha1 = 'SHA1' } }
        file_event = @{ Table = 'DeviceFileEvents'; Filter = ''; Fields = @{ TargetFilename = 'FolderPath'; Image = 'InitiatingProcessFolderPath'; User = 'InitiatingProcessAccountName'; Computer = 'DeviceName' } }
        network_connection = @{ Table = 'DeviceNetworkEvents'; Filter = ''; Fields = @{ DestinationIp = 'RemoteIP'; DestinationPort = 'RemotePort'; SourceIp = 'LocalIP'; Image = 'InitiatingProcessFolderPath'; Computer = 'DeviceName' } }
        registry_event = @{ Table = 'DeviceRegistryEvents'; Filter = ''; Fields = @{ TargetObject = 'RegistryKey'; Details = 'RegistryValueData'; Image = 'InitiatingProcessFolderPath'; Computer = 'DeviceName' } }
        dns_query = @{ Table = 'DeviceNetworkEvents'; Filter = ''; Fields = @{ QueryName = 'RemoteUrl'; DestinationIp = 'RemoteIP'; Computer = 'DeviceName' } }
        default = @{ Table = 'DeviceProcessEvents'; Filter = ''; Fields = @{ Image = 'FolderPath'; CommandLine = 'ProcessCommandLine'; User = 'AccountName'; Computer = 'DeviceName' } }
    }
    ASIM = @{
        process_creation = @{ Table = '_Im_ProcessCreate'; Filter = ''; Fields = @{ Image = 'TargetProcessName'; CommandLine = 'TargetProcessCommandLine'; ParentImage = 'ActingProcessName'; User = 'TargetUsername'; Computer = 'DvcHostname' } }
        network_connection = @{ Table = '_Im_NetworkSession'; Filter = ''; Fields = @{ DestinationIp = 'DstIpAddr'; SourceIp = 'SrcIpAddr'; DestinationPort = 'DstPortNumber'; Computer = 'DvcHostname' } }
        dns_query = @{ Table = '_Im_Dns'; Filter = ''; Fields = @{ QueryName = 'DnsQuery'; SourceIp = 'SrcIpAddr'; Computer = 'DvcHostname' } }
        default = @{ Table = '_Im_ProcessCreate'; Filter = ''; Fields = @{ Image = 'TargetProcessName'; CommandLine = 'TargetProcessCommandLine'; User = 'TargetUsername'; Computer = 'DvcHostname' } }
    }
}

$script:DroverSigmaTacticMap = @{
    reconnaissance            = 'Reconnaissance'
    resource_development      = 'ResourceDevelopment'
    initial_access            = 'InitialAccess'
    execution                 = 'Execution'
    persistence               = 'Persistence'
    privilege_escalation      = 'PrivilegeEscalation'
    defense_evasion           = 'DefenseEvasion'
    credential_access         = 'CredentialAccess'
    discovery                 = 'Discovery'
    lateral_movement          = 'LateralMovement'
    collection                = 'Collection'
    command_and_control       = 'CommandAndControl'
    exfiltration              = 'Exfiltration'
    impact                    = 'Impact'
}

function Escape-DroverKqlString {
    param([string]$Value)
    return "'" + ($Value.Replace("'", "''")) + "'"
}

function Encode-DroverBase64Offsets {
    param([string]$Text)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $out = [System.Collections.Generic.List[string]]::new()
    for ($offset = 0; $offset -lt 3; $offset++) {
        $buf = [byte[]]::new($offset + $bytes.Length)
        [Array]::Copy($bytes, 0, $buf, $offset, $bytes.Length)
        $b64 = [Convert]::ToBase64String($buf)
        $start = switch ($offset) { 0 { 0 } 1 { 2 } 2 { 3 } }
        $rem = $buf.Length % 3
        $trim = switch ($rem) { 0 { 0 } 1 { 3 } 2 { 2 } }
        $len = $b64.Length - $start - $trim
        if ($len -gt 0) {
            $sub = $b64.Substring($start, $len)
            if (-not $out.Contains($sub)) { $out.Add($sub) }
        }
    }
    return ,$out.ToArray()
}

function Expand-DroverWindash {
    param([string]$Value)
    if (-not $Value.StartsWith('-')) { return ,@($Value) }
    $rest = $Value.Substring(1)
    return ,@("-$rest", "/$rest", ([char]0x2013 + $rest), ([char]0x2014 + $rest), ([char]0x2015 + $rest))
}

function Build-DroverSigmaFieldPredicate {
    param(
        [string]$FieldSpec,
        [object]$RawValue,
        [hashtable]$FieldMap
    )

    $parts = $FieldSpec.Split('|')
    $rawField = $parts[0].Trim()
    $mods = if ($parts.Length -gt 1) { @($parts[1..($parts.Length - 1)] | ForEach-Object { $_.Trim().ToLowerInvariant() }) } else { @() }
    $col = if ($FieldMap.ContainsKey($rawField)) { $FieldMap[$rawField] } else { $rawField }

    $useAll = $mods -contains 'all'
    $useWindash = $mods -contains 'windash'
    $useB64 = $mods -contains 'base64'
    $useB64Off = $mods -contains 'base64offset'
    $useRe = $mods -contains 're'
    $useCidr = $mods -contains 'cidr'
    $useContains = $mods -contains 'contains'
    $useStarts = $mods -contains 'startswith'
    $useEnds = $mods -contains 'endswith'
    $useCs = $mods -contains 'cased'

    $values = if ($RawValue -is [System.Collections.IEnumerable] -and -not ($RawValue -is [string])) { @($RawValue) } else { @($RawValue) }
    $groups = [System.Collections.Generic.List[string]]::new()

    foreach ($v in $values) {
        if ($null -eq $v) {
            $groups.Add("isempty($col)")
            continue
        }
        $sv = [string]$v
        $variants = [System.Collections.Generic.List[string]]::new()
        if ($useWindash) { foreach ($w in (Expand-DroverWindash $sv)) { $variants.Add($w) } }
        elseif ($useB64Off) { foreach ($b in (Encode-DroverBase64Offsets $sv)) { $variants.Add($b) } }
        elseif ($useB64) { $variants.Add([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($sv))) }
        else { $variants.Add($sv) }

        $vPreds = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $variants) {
            if ($useCidr) {
                $vPreds.Add("ipv4_is_in_range($col, $(Escape-DroverKqlString $item))")
            }
            elseif ($useRe) {
                $vPreds.Add("$col matches regex $(Escape-DroverKqlString $item)")
            }
            elseif ($useContains -or $useB64Off -or ($useB64 -and -not $useStarts -and -not $useEnds)) {
                $op = if ($useCs) { 'contains_cs' } else { 'contains' }
                $vPreds.Add("$col $op $(Escape-DroverKqlString $item)")
            }
            elseif ($useStarts) {
                $op = if ($useCs) { 'startswith_cs' } else { 'startswith' }
                $vPreds.Add("$col $op $(Escape-DroverKqlString $item)")
            }
            elseif ($useEnds) {
                $op = if ($useCs) { 'endswith_cs' } else { 'endswith' }
                $vPreds.Add("$col $op $(Escape-DroverKqlString $item)")
            }
            else {
                $op = if ($useCs) { '==' } else { '=~' }
                $vPreds.Add("$col $op $(Escape-DroverKqlString $item)")
            }
        }
        if ($vPreds.Count -eq 1) { $groups.Add($vPreds[0]) }
        else { $groups.Add('(' + ($vPreds -join ' or ') + ')') }
    }

    if ($groups.Count -eq 0) { return 'true' }
    $joiner = if ($useAll) { ' and ' } else { ' or ' }
    if ($groups.Count -eq 1) { return $groups[0] }
    return '(' + ($groups -join $joiner) + ')'
}

function Compile-DroverSigmaSelection {
    param([object]$Selection, [hashtable]$FieldMap)
    if ($Selection -is [System.Collections.IDictionary]) {
        $preds = [System.Collections.Generic.List[string]]::new()
        foreach ($k in $Selection.Keys) {
            $preds.Add((Build-DroverSigmaFieldPredicate -FieldSpec ([string]$k) -RawValue $Selection[$k] -FieldMap $FieldMap))
        }
        if ($preds.Count -eq 1) { return $preds[0] }
        return '(' + ($preds -join ' and ') + ')'
    }
    if ($Selection -is [System.Collections.IEnumerable] -and -not ($Selection -is [string])) {
        $orParts = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $Selection) {
            if ($item -is [System.Collections.IDictionary]) {
                $orParts.Add((Compile-DroverSigmaSelection -Selection $item -FieldMap $FieldMap))
            }
            else {
                $orParts.Add("CommandLine contains $(Escape-DroverKqlString ([string]$item))")
            }
        }
        if ($orParts.Count -eq 1) { return $orParts[0] }
        return '(' + ($orParts -join ' or ') + ')'
    }
    return "CommandLine contains $(Escape-DroverKqlString ([string]$Selection))"
}

function Compile-DroverSigmaCondition {
    param([string]$Condition, [hashtable]$CompiledSelections)

    $expr = $Condition.Trim()
    # Expand quantifiers like "1 of selection*", "all of them", "0 of filter*"
    $expr = [Regex]::Replace($expr, '\b(0|1|all)\s+of\s+([A-Za-z0-9_*]+)\b', {
        param($m)
        $quant = $m.Groups[1].Value.ToLowerInvariant()
        $target = $m.Groups[2].Value
        $matchedKeys = if ($target -ieq 'them') { @($CompiledSelections.Keys) }
                       else {
                           $wc = [System.Management.Automation.WildcardPattern]::new($target, [System.Management.Automation.WildcardOptions]::IgnoreCase)
                           @($CompiledSelections.Keys | Where-Object { $wc.IsMatch($_) })
                       }
        if ($matchedKeys.Count -eq 0) { throw "Sigma condition '$($m.Value)' matched no selection identifiers." }
        $preds = @($matchedKeys | ForEach-Object { $CompiledSelections[$_] })
        if ($quant -eq '0') { return 'not(' + ($preds -join ' or ') + ')' }
        if ($quant -eq 'all') { return '(' + ($preds -join ' and ') + ')' }
        return '(' + ($preds -join ' or ') + ')'
    }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

    # Replace standalone selection identifiers with their compiled KQL predicates (longest key first)
    $sortedKeys = @($CompiledSelections.Keys | Sort-Object Length -Descending)
    foreach ($k in $sortedKeys) {
        $rx = [Regex]::new("(?<![A-Za-z0-9_])$([Regex]::Escape($k))(?![A-Za-z0-9_])")
        $pred = $CompiledSelections[$k]
        $expr = $rx.Replace($expr, { param($m) $pred })
    }

    # Normalize Sigma "not (...)" or "not X" to KQL "not(...)"
    $expr = [Regex]::Replace($expr, '\bnot\s+\(', 'not(')
    $expr = [Regex]::Replace($expr, '\bnot\s+([^(]\S+(?:\s+(?:==|=~|!=|!~|contains|startswith|endswith|has)\s+''[^'']*'')?)', 'not($1)')
    return $expr
}

function Convert-DroverSigmaYaml {
    param(
        [string]$YamlText,
        [string]$Profile = 'SentinelNative',
        [string]$CustomMappingYaml = $null,
        [bool]$Enabled = $true,
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$NamePrefix = $null,
        [string]$SourcePath = $null
    )

    $doc = ConvertFrom-DroverYaml $YamlText
    if (-not ($doc -is [System.Collections.IDictionary]) -or -not $doc.Contains('detection')) {
        throw "Invalid Sigma rule (missing 'detection' block)."
    }

    $title = ([string](Get-DroverDictValue $doc @('title') 'Untitled Sigma Rule')) -replace '[\r\n]+', ' '
    $id = ([string](Get-DroverDictValue $doc @('id') '')) -replace '[\r\n]+', ''
    $desc = [string](Get-DroverDictValue $doc @('description') '')
    $level = [string](Get-DroverDictValue $doc @('level') 'medium')
    $logsource = Get-DroverDictValue $doc @('logsource') @{}
    $category = [string](Get-DroverDictValue $logsource @('category') 'default')

    $profMap = if ($script:DroverSigmaProfiles.ContainsKey($Profile)) { $script:DroverSigmaProfiles[$Profile] } else { $script:DroverSigmaProfiles['SentinelNative'] }
    $catMap = if ($profMap.ContainsKey($category)) { $profMap[$category] } else { $profMap['default'] }
    $table = $catMap.Table
    $baseFilter = $catMap.Filter
    $fieldMap = @{}
    foreach ($fk in $catMap.Fields.Keys) { $fieldMap[$fk] = $catMap.Fields[$fk] }

    if (-not [string]::IsNullOrWhiteSpace($CustomMappingYaml)) {
        $cm = ConvertFrom-DroverYaml $CustomMappingYaml
        if ($cm['table']) { $table = [string]$cm['table'] }
        if ($cm['fields'] -is [System.Collections.IDictionary]) {
            foreach ($fk in $cm['fields'].Keys) { $fieldMap[$fk] = [string]$cm['fields'][$fk] }
        }
    }

    $detection = $doc['detection']
    $condRaw = Get-DroverDictValue $detection @('condition')
    $condition = if ($condRaw -is [System.Collections.IEnumerable] -and -not ($condRaw -is [string])) {
        (@($condRaw) | ForEach-Object { "($_)" }) -join ' or '
    } else { [string]$condRaw }
    if ([string]::IsNullOrWhiteSpace($condition)) { throw "Sigma rule '$title' is missing detection.condition." }

    $timeframe = [string](Get-DroverDictValue $detection @('timeframe') '')
    $effPeriod = $QueryPeriod
    if ($timeframe -match '^(\d+)([smhd])$') {
        $n = [long]$Matches[1]
        $u = $Matches[2]
        if ($u -eq 'd') { $effPeriod = "P$([Math]::Min(14, [Math]::Max(1, $n)))D" }
        elseif ($u -eq 'h') { $effPeriod = "PT$([Math]::Min(336, [Math]::Max(1, $n)))H" }
        elseif ($u -eq 'm') { $effPeriod = "PT$([Math]::Min(20160, [Math]::Max(5, $n)))M" }
    }

    $compiled = [ordered]@{}
    foreach ($dk in $detection.Keys) {
        if ([string]$dk -in 'condition', 'timeframe') { continue }
        $compiled[[string]$dk] = Compile-DroverSigmaSelection -Selection $detection[$dk] -FieldMap $fieldMap
    }

    $whereClause = Compile-DroverSigmaCondition -Condition $condition -CompiledSelections $compiled
    $kqlLines = [System.Collections.Generic.List[string]]::new()
    $kqlLines.Add("// Converted from Sigma rule: $title$(if ($id) { " ($id)" })")
    $kqlLines.Add($table)
    if ($baseFilter) { $kqlLines.Add("| where $baseFilter") }
    $kqlLines.Add("| where $whereClause")

    $tactics = [System.Collections.Generic.List[string]]::new()
    $techs   = [System.Collections.Generic.List[string]]::new()
    foreach ($tag in (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('tags')))) {
        if ($tag -match '^attack\.(t\d{4}(?:\.\d{3})?)$') {
            $t = $Matches[1].ToUpperInvariant()
            if (-not $techs.Contains($t)) { $techs.Add($t) }
        }
        elseif ($tag -match '^attack\.([a-z_]+)$') {
            $tn = $Matches[1].ToLowerInvariant()
            if ($script:DroverSigmaTacticMap.ContainsKey($tn)) {
                $mapped = $script:DroverSigmaTacticMap[$tn]
                if (-not $tactics.Contains($mapped)) { $tactics.Add($mapped) }
            }
        }
    }

    $displayName = if (-not [string]::IsNullOrWhiteSpace($NamePrefix)) { "$NamePrefix$title" } else { $title }
    $rule = New-DroverAnalyticRuleObject `
        -Id $id `
        -DisplayName $displayName `
        -Description $desc `
        -Kind 'Scheduled' `
        -Severity $level `
        -Enabled $Enabled `
        -Query ($kqlLines -join "`n") `
        -QueryFrequency $QueryFrequency `
        -QueryPeriod $effPeriod `
        -Tactics $tactics.ToArray() `
        -Techniques $techs.ToArray() `
        -SourceFormat 'Sigma' `
        -SourcePath $SourcePath

    return ,@($rule)
}

function Convert-DroverYaraSource {
    param(
        [string]$Source,
        [string]$TargetMode = 'DefenderXDR',
        [string]$OutputKind = 'AnalyticRule',
        [bool]$ExtractThreatIntel = $false,
        [bool]$Enabled = $true,
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$NamePrefix = $null,
        [string]$SourcePath = $null
    )

    # Strip C-style /* ... */ and // comments (outside quotes)
    $cleaned = [Regex]::Replace($Source, '/\*[\s\S]*?\*/', '')
    $analyticRules = [System.Collections.Generic.List[object]]::new()
    $huntingQueries = [System.Collections.Generic.List[object]]::new()
    $extractedTi = [System.Collections.Generic.List[object]]::new()

    $ruleMatches = [Regex]::Matches($cleaned, '(?s)rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([^{]+))?\s*\{(.*?)\n\}|\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]+)\}')
    foreach ($rm in $ruleMatches) {
        $ruleName = if ($rm.Groups[1].Success) { $rm.Groups[1].Value } else { $rm.Groups[4].Value }
        $body = if ($rm.Groups[3].Success) { $rm.Groups[3].Value } else { $rm.Groups[5].Value }

        $meta = @{}
        if ($body -match '(?s)meta\s*:(.*?)(?=strings\s*:|condition\s*:|$)') {
            foreach ($mm in [Regex]::Matches($Matches[1], '([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"((?:[^"\\]|\\.)*)"')) {
                $meta[$mm.Groups[1].Value.ToLowerInvariant()] = $mm.Groups[2].Value
            }
        }

        $textStrings = [ordered]@{}
        $regexStrings = [ordered]@{}
        $hexSkipped = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        if ($body -match '(?s)strings\s*:(.*?)(?=condition\s*:|$)') {
            $strSec = $Matches[1]
            foreach ($sm in [Regex]::Matches($strSec, '(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"([^\r\n]*)')) {
                $textStrings[$sm.Groups[1].Value] = @{ Value = $sm.Groups[2].Value; Mods = $sm.Groups[3].Value }
            }
            foreach ($rxm in [Regex]::Matches($strSec, '(\$[A-Za-z0-9_]+)\s*=\s*/((?:[^/\\]|\\.|\[[^\]]*\])+)/([a-z]*)')) {
                $regexStrings[$rxm.Groups[1].Value] = @{ Pattern = $rxm.Groups[2].Value; Flags = $rxm.Groups[3].Value }
            }
            foreach ($hm in [Regex]::Matches($strSec, '(\$[A-Za-z0-9_]+)\s*=\s*\{[^}]+\}')) {
                [void]$hexSkipped.Add($hm.Groups[1].Value)
            }
        }

        $cond = ''
        if ($body -match '(?s)condition\s*:(.*)$') { $cond = $Matches[1].Trim() }
        if ($cond -match '\b(filesize|pe\.|elf\.|uint\d+|int\d+)\b') {
            throw "YARA rule '$ruleName' uses binary-only operator '$($Matches[1])' that cannot be faithfully translated to KQL."
        }

        $table = if ($TargetMode -ieq 'DefenderXDR') { 'DeviceProcessEvents' } else { 'SecurityEvent' }
        $col = if ($TargetMode -ieq 'DefenderXDR') { 'ProcessCommandLine' } else { 'CommandLine' }
        $predMap = [ordered]@{}
        foreach ($k in $textStrings.Keys) {
            $v = $textStrings[$k].Value
            $op = if ($textStrings[$k].Mods -match '\bnocase\b') { 'contains' } else { 'contains_cs' }
            $predMap[$k] = "$col $op $(Escape-DroverKqlString $v)"
        }
        foreach ($k in $regexStrings.Keys) {
            $p = $regexStrings[$k].Pattern
            $prefix = if ($regexStrings[$k].Flags -like '*i*') { '(?i)' } else { '' }
            $predMap[$k] = "$col matches regex $(Escape-DroverKqlString ($prefix + $p))"
        }

        $whereExpr = if ($predMap.Count -gt 0) { '(' + (($predMap.Values) -join ' or ') + ')' } else { 'false' }
        $kql = "// Converted from YARA rule: $ruleName`n$table`n| where $whereExpr"

        $tactics = if ($meta['tactics']) { @($meta['tactics'].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
        $techs   = if ($meta['mitre_attack']) { @($meta['mitre_attack'].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } else { @() }
        $disp = if ($NamePrefix) { "$NamePrefix$ruleName" } else { $ruleName }

        if ($OutputKind -ieq 'HuntingQuery') {
            $huntingQueries.Add([PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = ''
                DisplayName = $disp
                Category    = 'Hunting Queries'
                Description = (Get-DroverCoalesce $meta['description'] "YARA hunt $ruleName")
                Query       = $kql
                Tactics     = $tactics
                Techniques  = $techs
                SourcePath  = $SourcePath
            })
        }
        else {
            $analyticRules.Add((New-DroverAnalyticRuleObject `
                -DisplayName $disp `
                -Description (Get-DroverCoalesce $meta['description'] "YARA detection $ruleName") `
                -Severity (Get-DroverCoalesce $meta['severity'] 'High') `
                -Enabled $Enabled `
                -Query $kql `
                -QueryFrequency $QueryFrequency `
                -QueryPeriod $QueryPeriod `
                -Tactics $tactics `
                -Techniques $techs `
                -SourceFormat 'Yara' `
                -SourcePath $SourcePath))
        }

        if ($ExtractThreatIntel) {
            foreach ($hashKind in @('sha256', 'sha1', 'md5')) {
                if ($meta.ContainsKey($hashKind) -and -not [string]::IsNullOrWhiteSpace($meta[$hashKind])) {
                    $hVal = $meta[$hashKind].Trim().ToLowerInvariant()
                    $stixHashKey = switch ($hashKind) { 'sha256' { 'SHA-256' } 'sha1' { 'SHA-1' } 'md5' { 'MD5' } }
                    $pat = "[file:hashes.'$stixHashKey' = '$hVal']"
                    $now = [DateTimeOffset]::UtcNow
                    $extractedTi.Add([PSCustomObject]@{
                        PSTypeName    = 'Drover.ThreatIntelIndicator'
                        StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$pat").ToString('D'))"
                        IndicatorKind = $hashKind
                        RawValue      = $hVal
                        Pattern       = $pat
                        Name          = "$ruleName ($hashKind)"
                        Description   = (Get-DroverCoalesce $meta['description'] "Extracted from YARA rule $ruleName")
                        Source        = 'Drover-YARA'
                        TlpLevel      = 'TLP:AMBER'
                        Confidence    = 85
                        ValidFrom     = $now
                        ValidUntil    = $now.AddDays(90)
                        Revoked       = $false
                        Labels        = @('yara', $ruleName.ToLowerInvariant())
                        SourcePath    = $SourcePath
                    })
                }
            }
        }
    }

    [PSCustomObject]@{
        PSTypeName          = 'Drover.YaraConversionResult'
        AnalyticRules       = $analyticRules.ToArray()
        HuntingQueries      = $huntingQueries.ToArray()
        ExtractedIndicators = $extractedTi.ToArray()
    }
}

function Convert-DroverRefangIndicator {
    param([string]$Raw)
    $v = $Raw.Trim()
    $v = $v -replace '(?i)^hxxps://', 'https://'
    $v = $v -replace '(?i)^hxxp://', 'http://'
    $v = $v.Replace('[.]', '.').Replace('(.)', '.').Replace('[:]', ':').Replace('[://]', '://')
    return $v
}

function Resolve-DroverIndicatorPattern {
    param([string]$RawValue, [string]$Hint = $null, [bool]$AllowFilenames = $false)
    $val = Convert-DroverRefangIndicator $RawValue
    $h = if ($Hint) { $Hint.Trim().ToLowerInvariant() } else { '' }
    $esc = $val.Replace('\', '\\').Replace("'", "\'")

    if ($h -in 'ipv4', 'ip' -or ($val -match '^(\d{1,3}\.){3}\d{1,3}$')) {
        $octets = $val.Split('.')
        if ($octets.Length -eq 4 -and -not ($octets | Where-Object { ($_.Length -gt 1 -and $_.StartsWith('0')) -or [int]$_ -gt 255 })) {
            return @{ Kind = 'ipv4'; Value = $val; Pattern = "[ipv4-addr:value = '$val']" }
        }
    }
    if ($val -match '^([0-9a-fA-F:]+)$' -and $val.Contains(':') -and -not $val.Contains('%')) {
        $ipObj = $null
        if ([System.Net.IPAddress]::TryParse($val, [ref]$ipObj) -and $ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return @{ Kind = 'ipv6'; Value = $val; Pattern = "[ipv6-addr:value = '$val']" }
        }
    }
    if ($h -eq 'url' -or $val -match '^https?://') {
        return @{ Kind = 'url'; Value = $val; Pattern = "[url:value = '$esc']" }
    }
    if ($h -eq 'sha256' -or $val -match '^[0-9a-fA-F]{64}$') {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'sha256'; Value = $lv; Pattern = "[file:hashes.'SHA-256' = '$lv']" }
    }
    if ($h -eq 'sha1' -or $val -match '^[0-9a-fA-F]{40}$') {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'sha1'; Value = $lv; Pattern = "[file:hashes.'SHA-1' = '$lv']" }
    }
    if ($h -eq 'md5' -or $val -match '^[0-9a-fA-F]{32}$') {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'md5'; Value = $lv; Pattern = "[file:hashes.'MD5' = '$lv']" }
    }
    if ($h -eq 'domain' -or $val -match '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'domain'; Value = $lv; Pattern = "[domain-name:value = '$lv']" }
    }
    if ($h -eq 'email' -or $val -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        return @{ Kind = 'email'; Value = $val.ToLowerInvariant(); Pattern = "[email-addr:value = '$($val.ToLowerInvariant())']" }
    }
    if ($AllowFilenames -or $h -eq 'filename') {
        return @{ Kind = 'filename'; Value = $val; Pattern = "[file:name = '$esc']" }
    }
    return $null
}

function Parse-DroverThreatIntel {
    param(
        [string]$Content,
        [string]$Format = 'Auto',
        [string]$Source = 'Drover',
        [string]$TlpLevel = 'TLP:AMBER',
        [int]$Confidence = 75,
        [int]$ValidDays = 90,
        [string[]]$Labels = @(),
        [string]$SourcePath = $null,
        [string]$FeedName = $null,
        [bool]$AllowFilenames = $false
    )

    $effFmt = $Format
    if ($effFmt -ieq 'Auto') {
        if ($SourcePath -and $SourcePath.EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)) { $effFmt = 'Csv' }
        elseif ($Content.TrimStart().StartsWith('{') -or $Content.TrimStart().StartsWith('[')) { $effFmt = 'Stix' }
        elseif ($Content -match '(?m)^indicator,') { $effFmt = 'Csv' }
        else { $effFmt = 'Txt' }
    }

    $rawList = [System.Collections.Generic.List[object]]::new()
    $now = [DateTimeOffset]::UtcNow

    if ($effFmt -ieq 'Csv') {
        $normCsv = $Content -replace "`r`n", "`n" -replace "`r", "`n"
        $rows = @($normCsv | ConvertFrom-Csv)
        foreach ($r in $rows) {
            $val = [string](Get-DroverDictValue $r @('indicator', 'value', 'ioc') '')
            if ([string]::IsNullOrWhiteSpace($val)) { continue }
            $typeHint = [string](Get-DroverDictValue $r @('type', 'kind') '')
            $resolved = Resolve-DroverIndicatorPattern -RawValue $val -Hint $typeHint -AllowFilenames $AllowFilenames
            if (-not $resolved) { continue }
            $conf = [int](Get-DroverDictValue $r @('confidence') $Confidence)
            $tlp = [string](Get-DroverDictValue $r @('tlp', 'tlpLevel') $TlpLevel)
            $desc = [string](Get-DroverDictValue $r @('description') '')
            $vfRaw = [string](Get-DroverDictValue $r @('valid_from', 'validFrom') '')
            $vf = if ($vfRaw) { [DateTimeOffset]::Parse($vfRaw) } else { $now }
            $vuRaw = [string](Get-DroverDictValue $r @('valid_until', 'validUntil') '')
            $vu = if ($vuRaw) { [DateTimeOffset]::Parse($vuRaw) } else { $vf.AddDays($ValidDays) }
            $rowTags = [string](Get-DroverDictValue $r @('tags', 'labels') '')
            $allLabels = @($Labels) + @($rowTags.Split(@(';', ','), [StringSplitOptions]::RemoveEmptyEntries) | ForEach-Object { $_.Trim() })

            $rawList.Add([PSCustomObject]@{
                PSTypeName    = 'Drover.ThreatIntelIndicator'
                StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                IndicatorKind = $resolved.Kind
                RawValue      = $resolved.Value
                Pattern       = $resolved.Pattern
                Name          = $resolved.Value
                Description   = $desc
                Source        = $Source
                FeedName      = (Get-DroverCoalesce $FeedName $Source)
                TlpLevel      = $tlp.ToUpperInvariant()
                Confidence    = $conf
                ValidFrom     = $vf
                ValidUntil    = $vu
                Revoked       = $false
                Labels        = @($allLabels | Select-Object -Unique)
                SourcePath    = $SourcePath
            })
        }
    }
    elseif ($effFmt -ieq 'Stix' -or $effFmt -ieq 'Misp') {
        $doc = ConvertFrom-DroverJson $Content
        $objs = if ($doc['objects']) { @($doc['objects']) } elseif ($doc['Event'] -and $doc['Event']['Attribute']) { @($doc['Event']['Attribute']) } else { @($doc) }
        foreach ($o in $objs) {
            if ($o['pattern']) {
                $pat = [string]$o['pattern']
                $stixId = if ($o['id'] -and ([string]$o['id']).Trim() -match '^indicator--[0-9a-fA-F-]{36}$') { ([string]$o['id']).Trim() } else { "indicator--$((Get-DroverDeterministicGuid "stix:$pat").ToString('D'))" }
                $vf = if ($o['valid_from']) { [DateTimeOffset]::Parse([string]$o['valid_from']) } else { $now }
                $vu = if ($o['valid_until']) { [DateTimeOffset]::Parse([string]$o['valid_until']) } else { $vf.AddDays($ValidDays) }
                $rawList.Add([PSCustomObject]@{
                    PSTypeName    = 'Drover.ThreatIntelIndicator'
                    StixId        = $stixId
                    IndicatorKind = 'stix'
                    RawValue      = [string](Get-DroverCoalesce $o['name'] $pat)
                    Pattern       = $pat
                    Name          = [string](Get-DroverCoalesce $o['name'] $pat)
                    Description   = [string](Get-DroverCoalesce $o['description'] '')
                    Source        = $Source
                    FeedName      = (Get-DroverCoalesce $FeedName $Source)
                    TlpLevel      = $TlpLevel.ToUpperInvariant()
                    Confidence    = [int](Get-DroverCoalesce $o['confidence'] $Confidence)
                    ValidFrom     = $vf
                    ValidUntil    = $vu
                    Revoked       = [bool](Get-DroverCoalesce $o['revoked'] $false)
                    Labels        = @(ConvertTo-DroverStringList $o['labels'])
                    SourcePath    = $SourcePath
                })
            }
            elseif ($o['value']) {
                $resolved = Resolve-DroverIndicatorPattern -RawValue ([string]$o['value']) -AllowFilenames $AllowFilenames
                if ($resolved) {
                    $rawList.Add([PSCustomObject]@{
                        PSTypeName    = 'Drover.ThreatIntelIndicator'
                        StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                        IndicatorKind = $resolved.Kind
                        RawValue      = $resolved.Value
                        Pattern       = $resolved.Pattern
                        Name          = $resolved.Value
                        Description   = [string](Get-DroverCoalesce $o['comment'] '')
                        Source        = $Source
                        FeedName      = (Get-DroverCoalesce $FeedName $Source)
                        TlpLevel      = $TlpLevel.ToUpperInvariant()
                        Confidence    = $Confidence
                        ValidFrom     = $now
                        ValidUntil    = $now.AddDays($ValidDays)
                        Revoked       = $false
                        Labels        = @($Labels)
                        SourcePath    = $SourcePath
                    })
                }
            }
        }
    }
    else {
        foreach ($line in (($Content -replace "`r`n", "`n" -replace "`r", "`n").Split("`n"))) {
            $stripped = ($line -replace '\s+#.*$', '').Trim()
            if ([string]::IsNullOrWhiteSpace($stripped) -or $stripped.StartsWith('#')) { continue }
            $resolved = Resolve-DroverIndicatorPattern -RawValue $stripped -AllowFilenames $AllowFilenames
            if (-not $resolved) { continue }
            $rawList.Add([PSCustomObject]@{
                PSTypeName    = 'Drover.ThreatIntelIndicator'
                StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                IndicatorKind = $resolved.Kind
                RawValue      = $resolved.Value
                Pattern       = $resolved.Pattern
                Name          = $resolved.Value
                Description   = ''
                Source        = $Source
                FeedName      = (Get-DroverCoalesce $FeedName $Source)
                TlpLevel      = $TlpLevel.ToUpperInvariant()
                Confidence    = $Confidence
                ValidFrom     = $now
                ValidUntil    = $now.AddDays($ValidDays)
                Revoked       = $false
                Labels        = @($Labels)
                SourcePath    = $SourcePath
            })
        }
    }

    # Deduplicate by Pattern while preserving Revoked=$true regardless of input order
    $dedup = [ordered]@{}
    foreach ($ind in $rawList) {
        $key = $ind.Pattern.ToLowerInvariant()
        if ($dedup.Contains($key)) {
            if ($ind.Revoked) { $dedup[$key].Revoked = $true }
        }
        else { $dedup[$key] = $ind }
    }
    return ,@($dedup.Values)
}
