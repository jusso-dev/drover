# Native PowerShell Sigma -> KQL compiler, YARA -> KQL mapper, and STIX 2.1 / TAXII / MISP / CSV / TXT Threat Intel parser

# Where each kind of Sigma log source is found, and what its fields are called there. The same as in the CLI, which the tests check.
# DefenderXDR and ASIM add to SentinelNative, replacing what has the same key.
$script:DroverSigmaProfiles = @{
    SentinelNative = @{
        Fallback = 'SecurityEvent'
        GlobalFields = @{ EventID = 'EventID'; Computer = 'Computer'; ComputerName = 'Computer'; User = 'Account'; TargetUserName = 'TargetUserName'; SubjectUserName = 'SubjectUserName'; IpAddress = 'IpAddress'; SourceIp = 'SourceIP'; DestinationIp = 'DestinationIP' }
        Sources = @(
            @{ For = 'windows/process_creation', 'process_creation'; Table = 'SecurityEvent'; Filter = 'EventID == 4688'
               Fields = @{ Image = 'NewProcessName'; NewProcessName = 'NewProcessName'; ParentImage = 'ParentProcessName'; ParentProcessName = 'ParentProcessName'; CommandLine = 'CommandLine'; ParentCommandLine = 'CommandLine'; User = 'Account'; SubjectUserName = 'SubjectUserName'; OriginalFileName = 'Process'; IntegrityLevel = 'MandatoryLabel'; Computer = 'Computer' }
               Entities = @('Host:HostName=Computer', 'Account:FullName=Account', 'Process:CommandLine=CommandLine') }
            @{ For = 'windows/security'; Table = 'SecurityEvent'; Filter = ''
               Fields = @{ EventID = 'EventID'; TargetUserName = 'TargetUserName'; SubjectUserName = 'SubjectUserName'; LogonType = 'LogonType'; IpAddress = 'IpAddress'; WorkstationName = 'WorkstationName'; ServiceName = 'ServiceName'; Status = 'Status' }
               Entities = @('Host:HostName=Computer', 'Account:FullName=Account') }
            @{ For = 'windows/powershell', 'ps_script', 'windows/ps_script'; Table = 'Event'; Filter = 'EventLog == ''Microsoft-Windows-PowerShell/Operational'''
               Fields = @{ ScriptBlockText = 'RenderedDescription'; Payload = 'RenderedDescription'; HostApplication = 'RenderedDescription'; EventID = 'EventID' }
               Entities = @('Host:HostName=Computer') }
            @{ For = 'windows/ps_module', 'ps_module'; Table = 'Event'; Filter = 'EventLog == ''Microsoft-Windows-PowerShell/Operational'' and EventID == 4103'
               Fields = @{ Payload = 'RenderedDescription'; ContextInfo = 'RenderedDescription'; EventID = 'EventID' }
               Entities = @('Host:HostName=Computer') }
            @{ For = 'windows/ps_classic_start', 'ps_classic_start', 'windows/ps_classic_provider_start'; Table = 'Event'; Filter = 'EventLog == ''Windows PowerShell'''
               Fields = @{ Data = 'RenderedDescription'; EventID = 'EventID' }
               Entities = @('Host:HostName=Computer') }
            @{ For = 'windows/sysmon'; Table = 'Event'; Filter = 'Source == ''Microsoft-Windows-Sysmon'''
               Fields = @{ EventID = 'EventID'; Image = 'RenderedDescription'; CommandLine = 'RenderedDescription'; TargetFilename = 'RenderedDescription' }
               Entities = @('Host:HostName=Computer') }
            @{ For = 'azure/signinlogs'; Table = 'SigninLogs'; Filter = ''
               Fields = @{ ResultType = 'ResultType'; UserPrincipalName = 'UserPrincipalName'; AppDisplayName = 'AppDisplayName'; IPAddress = 'IPAddress'; ConditionalAccessStatus = 'ConditionalAccessStatus'; RiskLevelDuringSignIn = 'RiskLevelDuringSignIn' }
               Entities = @('Account:FullName=UserPrincipalName', 'IP:Address=IPAddress') }
            @{ For = 'azure/auditlogs'; Table = 'AuditLogs'; Filter = ''
               Fields = @{ 'properties.message' = 'OperationName'; OperationName = 'OperationName'; Category = 'Category'; Result = 'Result'; InitiatedBy = 'InitiatedBy' }
               Entities = @() }
            @{ For = 'azure/pim'; Table = 'AuditLogs'; Filter = 'Category == ''RoleManagement'''
               Fields = @{ 'properties.message' = 'OperationName'; OperationName = 'OperationName'; Result = 'Result'; InitiatedBy = 'InitiatedBy' }
               Entities = @() }
            @{ For = 'azure/riskdetection'; Table = 'AADUserRiskEvents'; Filter = ''
               Fields = @{ riskEventType = 'RiskEventType'; riskLevel = 'RiskLevel'; userPrincipalName = 'UserPrincipalName'; ipAddress = 'IpAddress' }
               Entities = @('Account:FullName=UserPrincipalName', 'IP:Address=IpAddress') }
            @{ For = 'azure/activitylogs'; Table = 'AzureActivity'; Filter = ''
               Fields = @{ operationName = 'OperationNameValue'; Caller = 'Caller'; CallerIpAddress = 'CallerIpAddress'; ActivityStatus = 'ActivityStatusValue' }
               Entities = @('Account:FullName=Caller', 'IP:Address=CallerIpAddress') }
            @{ For = 'office365/exchange', 'm365/exchange', 'm365/threat_detection', 'office365/threat_detection'; Table = 'OfficeActivity'; Filter = 'OfficeWorkload == ''Exchange'''
               Fields = @{ Operation = 'Operation'; UserId = 'UserId'; ClientIP = 'ClientIP'; Parameters = 'Parameters' }
               Entities = @('Account:FullName=UserId', 'IP:Address=ClientIP') }
            @{ For = 'dns_query', 'dns', 'windows/dns_query'; Table = 'DnsEvents'; Filter = ''
               Fields = @{ QueryName = 'Name'; query = 'Name'; QueryType = 'QueryType'; ClientIP = 'ClientIP' }
               Entities = @('DNS:DomainName=Name', 'IP:Address=ClientIP') }
            @{ For = 'aws/cloudtrail'; Table = 'AWSCloudTrail'; Filter = ''
               Fields = @{ eventSource = 'EventSource'; eventName = 'EventName'; 'userIdentity.type' = 'UserIdentityType'; 'userIdentity.arn' = 'UserIdentityArn'; sourceIPAddress = 'SourceIpAddress'; errorCode = 'ErrorCode' }
               Entities = @('IP:Address=SourceIpAddress') }
            @{ For = 'firewall'; Table = 'CommonSecurityLog'; Filter = ''
               Fields = @{ src_ip = 'SourceIP'; dst_ip = 'DestinationIP'; src_port = 'SourcePort'; dst_port = 'DestinationPort'; action = 'DeviceAction' }
               Entities = @('IP:Address=SourceIP') }
            @{ For = 'proxy'; Table = 'CommonSecurityLog'; Filter = ''
               Fields = @{ 'c-uri' = 'RequestURL'; 'cs-host' = 'DestinationHostName'; 'cs-method' = 'RequestMethod'; 'c-useragent' = 'RequestClientApplication'; 'c-ip' = 'SourceIP'; 'r-ip' = 'DestinationIP' }
               Entities = @('URL:Url=RequestURL', 'IP:Address=SourceIP') }
            @{ For = 'linux/auditd', 'linux'; Table = 'Syslog'; Filter = ''
               Fields = @{ type = 'SyslogMessage'; exe = 'SyslogMessage'; comm = 'ProcessName'; key = 'SyslogMessage' }
               Entities = @('Host:HostName=Computer') }
            @{ For = 'webserver'; Table = 'W3CIISLog'; Filter = ''
               Fields = @{ 'cs-uri-stem' = 'csUriStem'; 'cs-uri-query' = 'csUriQuery'; 'cs-method' = 'csMethod'; 'cs-user-agent' = 'csUserAgent'; 'c-ip' = 'cIP'; 'sc-status' = 'scStatus' }
               Entities = @() }
        )
    }
    DefenderXDR = @{
        Fallback = 'DeviceEvents'
        GlobalFields = @{}
        Sources = @(
            @{ For = 'windows/process_creation', 'process_creation', 'linux/process_creation', 'macos/process_creation'; Table = 'DeviceProcessEvents'; Filter = ''
               Fields = @{ Image = 'FolderPath'; OriginalFileName = 'ProcessVersionInfoOriginalFileName'; Product = 'ProcessVersionInfoProductName'; Description = 'ProcessVersionInfoFileDescription'; CommandLine = 'ProcessCommandLine'; ParentImage = 'InitiatingProcessFolderPath'; ParentCommandLine = 'InitiatingProcessCommandLine'; User = 'AccountName'; Hashes = 'SHA256'; sha256 = 'SHA256'; md5 = 'MD5'; sha1 = 'SHA1'; IntegrityLevel = 'ProcessIntegrityLevel'; CurrentDirectory = 'FolderPath'; Computer = 'DeviceName' }
               Entities = @('Host:HostName=DeviceName', 'Account:Name=AccountName', 'Process:CommandLine=ProcessCommandLine') }
            @{ For = 'dns_query', 'dns', 'windows/dns_query', 'linux/dns_query', 'macos/dns_query'; Table = 'DeviceNetworkEvents'; Filter = 'ActionType == ''DnsConnectionInspected'''
               Fields = @{ QueryName = 'RemoteUrl'; query = 'RemoteUrl'; Image = 'InitiatingProcessFolderPath'; ClientIP = 'LocalIP'; DestinationIp = 'RemoteIP' }
               Entities = @('Host:HostName=DeviceName', 'DNS:DomainName=RemoteUrl') }
            @{ For = 'windows/network_connection', 'linux/network_connection', 'macos/network_connection', 'network_connection'; Table = 'DeviceNetworkEvents'; Filter = ''
               Fields = @{ Image = 'InitiatingProcessFolderPath'; DestinationIp = 'RemoteIP'; DestinationPort = 'RemotePort'; DestinationHostname = 'RemoteUrl'; SourceIp = 'LocalIP'; SourcePort = 'LocalPort'; User = 'InitiatingProcessAccountName' }
               Entities = @('Host:HostName=DeviceName', 'IP:Address=RemoteIP') }
            @{ For = 'windows/file_event', 'linux/file_event', 'macos/file_event', 'file_event'; Table = 'DeviceFileEvents'; Filter = ''
               Fields = @{ TargetFilename = 'FolderPath'; Image = 'InitiatingProcessFolderPath'; User = 'InitiatingProcessAccountName'; Hashes = 'SHA256' }
               Entities = @('Host:HostName=DeviceName', 'File:Name=FileName') }
            @{ For = 'windows/registry_set', 'windows/registry_event', 'windows/registry_add', 'registry_set', 'registry_event'; Table = 'DeviceRegistryEvents'; Filter = ''
               Fields = @{ TargetObject = 'RegistryKey'; Details = 'RegistryValueData'; Image = 'InitiatingProcessFolderPath'; EventType = 'ActionType' }
               Entities = @('Host:HostName=DeviceName', 'RegistryKey:Key=RegistryKey') }
            @{ For = 'windows/image_load', 'linux/image_load', 'macos/image_load', 'image_load'; Table = 'DeviceImageLoadEvents'; Filter = ''
               Fields = @{ ImageLoaded = 'FolderPath'; Image = 'InitiatingProcessFolderPath'; Signed = 'IsSigned'; Hashes = 'SHA256' }
               Entities = @('Host:HostName=DeviceName', 'File:Name=FileName') }
        )
    }
    ASIM = @{
        Fallback = 'SecurityEvent'
        GlobalFields = @{}
        Sources = @(
            @{ For = 'windows/process_creation', 'process_creation'; Table = '_Im_ProcessCreate'; Filter = ''
               Fields = @{ Image = 'TargetProcessName'; CommandLine = 'TargetProcessCommandLine'; ParentImage = 'ActingProcessName'; ParentCommandLine = 'ActingProcessCommandLine'; User = 'TargetUsername'; OriginalFileName = 'TargetProcessFilename'; Computer = 'DvcHostname' }
               Entities = @('Host:HostName=DvcHostname', 'Account:FullName=TargetUsername', 'Process:CommandLine=TargetProcessCommandLine') }
            @{ For = 'dns_query', 'dns', 'windows/dns_query'; Table = '_Im_Dns'; Filter = ''
               Fields = @{ QueryName = 'DnsQuery'; query = 'DnsQuery'; QueryType = 'DnsQueryTypeName'; ClientIP = 'SrcIpAddr' }
               Entities = @('DNS:DomainName=DnsQuery', 'IP:Address=SrcIpAddr') }
            @{ For = 'firewall', 'network_connection', 'windows/network_connection'; Table = '_Im_NetworkSession'; Filter = ''
               Fields = @{ SourceIp = 'SrcIpAddr'; DestinationIp = 'DstIpAddr'; SourcePort = 'SrcPortNumber'; DestinationPort = 'DstPortNumber'; src_ip = 'SrcIpAddr'; dst_ip = 'DstIpAddr' }
               Entities = @('IP:Address=DstIpAddr') }
        )
    }
}

# Sigma tags separate the words with '-', and used to with '_'. ATT&CK v19 split Defense Evasion in two, and Sentinel only knows it as one.
$script:DroverSigmaTacticMap = @{ stealth = 'DefenseEvasion'; defenseimpairment = 'DefenseEvasion' }
foreach ($name in 'Reconnaissance', 'ResourceDevelopment', 'InitialAccess', 'Execution', 'Persistence', 'PrivilegeEscalation', 'DefenseEvasion', 'CredentialAccess', 'Discovery', 'LateralMovement', 'Collection', 'CommandAndControl', 'Exfiltration', 'Impact', 'ImpairProcessControl', 'InhibitResponseFunction') { $script:DroverSigmaTacticMap[$name.ToLowerInvariant()] = $name }

function Escape-DroverKqlString {
    param([string]$Value)
    if ($null -eq $Value) { return "''" }
    if ($Value.IndexOf("`n") -ge 0 -or $Value.IndexOf("`r") -ge 0) {
        return "'" + $Value.Replace('\', '\\').Replace("'", "\'").Replace("`r", '\r').Replace("`n", '\n') + "'"
    }
    if ($Value.IndexOf('\') -ge 0) {
        return "@'" + $Value.Replace("'", "''") + "'"
    }
    return "'" + $Value.Replace("'", "\'") + "'"
}

function Test-DroverValidCidr {
    param([string]$Cidr)
    if ([string]::IsNullOrWhiteSpace($Cidr)) { return $false }
    $parts = $Cidr.Trim().Split('/')
    if ($parts.Length -ne 2) { return $false }
    if ($parts[1].Length -eq 0 -or ($parts[1].Length -gt 1 -and $parts[1].StartsWith('0'))) { return $false }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix)) { return $false }
    if ($parts[0].IndexOf('.') -ge 0) {
        if (-not ($parts[0] -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$')) { return $false }
        return ($prefix -ge 0 -and $prefix -le 32)
    }
    $ipObj = $null
    if ($parts[0].IndexOf(':') -ge 0 -and -not $parts[0].Contains('%') -and [System.Net.IPAddress]::TryParse($parts[0], [ref]$ipObj) -and $ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        return ($prefix -ge 0 -and $prefix -le 128)
    }
    return $false
}

function Encode-DroverBase64Offsets {
    param([string]$Text, [bool]$Wide = $false)
    $bytes = if ($Wide) { [System.Text.Encoding]::Unicode.GetBytes($Text) } else { [System.Text.Encoding]::UTF8.GetBytes($Text) }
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

function Test-DroverRe2Incompatibility {
    param([string]$Pattern)
    if ([string]::IsNullOrEmpty($Pattern)) { return $null }
    $inClass = $false
    $len = $Pattern.Length
    for ($i = 0; $i -lt $len; $i++) {
        $c = $Pattern[$i]
        if ($c -eq '\') {
            $i++
            if ($i -lt $len -and -not $inClass -and $Pattern[$i] -ge '1' -and $Pattern[$i] -le '9') {
                return 'backreference (\1..\9) is unsupported in KQL RE2'
            }
            continue
        }
        if ($inClass) {
            if ($c -eq ']') { $inClass = $false }
            continue
        }
        if ($c -eq '[') {
            $inClass = $true
            if ($i + 1 -lt $len -and $Pattern[$i + 1] -eq '^') { $i++ }
            if ($i + 1 -lt $len -and $Pattern[$i + 1] -eq ']') { $i++ }
            continue
        }
        if ($c -eq '(' -and $i + 2 -lt $len -and $Pattern[$i + 1] -eq '?') {
            $n = $Pattern[$i + 2]
            if ($n -eq '=' -or $n -eq '!' -or ($n -eq '<' -and $i + 3 -lt $len -and ($Pattern[$i + 3] -eq '=' -or $Pattern[$i + 3] -eq '!'))) {
                return 'lookahead/lookbehind (?= / (?! / (?<= / (?<!) is unsupported in KQL RE2'
            }
            if ($n -eq '>' -or $n -eq '(') {
                return 'atomic/conditional group (?> / (?(...) is unsupported in KQL RE2'
            }
        }
    }
    return $null
}

function Expand-DroverWindash {
    param([string]$Value)
    # A switch character counts when it starts a token, wherever that token sits in the value
    $rx = [Regex]'(?<!\S)[-/\u2013\u2014\u2015](?=[A-Za-z0-9?])'
    if (-not $rx.IsMatch($Value)) { return , @($Value) }
    return , @(foreach ($sw in '-', '/', [string][char]0x2013, [string][char]0x2014, [string][char]0x2015) { $rx.Replace($Value, $sw) })
}

function ConvertTo-DroverKqlIdentifier {
    param([string]$Name)
    if ($Name -match '^[A-Za-z_][A-Za-z0-9_]*$') { return $Name }
    return "['" + ($Name -replace '[\r\n]', '').Replace('\', '\\').Replace("'", "\'") + "']"
}

function Test-DroverSigmaWildcard {
    param([string]$Value)
    return ([Regex]::Replace($Value, '\\[\\*?]', '') -match '[*?]')
}

function ConvertFrom-DroverSigmaEscape {
    param([string]$Value)
    return [Regex]::Replace($Value, '\\([\\*?])', '$1')
}

function ConvertTo-DroverSigmaRegex {
    param([string]$Value, [bool]$Cased = $false, [bool]$AnchorStart = $true, [bool]$AnchorEnd = $true)
    $sb = [System.Text.StringBuilder]::new()
    foreach ($m in [Regex]::Matches($Value, '\\[\\*?]|.', [System.Text.RegularExpressions.RegexOptions]::Singleline)) {
        if ($m.Value -eq '*') { [void]$sb.Append('.*') }
        elseif ($m.Value -eq '?') { [void]$sb.Append('.') }
        else { [void]$sb.Append([Regex]::Replace($m.Value.Substring($m.Length - 1), '[.^$*+?()\[\]{}\\|]', '\$0')) }
    }
    return "$(if (-not $Cased) { '(?i)' })$(if ($AnchorStart) { '^' })$sb$(if ($AnchorEnd) { '$' })"
}

function Get-DroverSigmaTextPredicate {
    <# Compiles one Sigma text match. Wildcards at an open end are redundant; any others need a regex. #>
    param([string]$Column, [string]$Value, [ValidateSet('equals', 'contains', 'startswith', 'endswith')][string]$Match = 'equals', [bool]$Cased = $false)
    if (Test-DroverSigmaWildcard $Value) {
        $lead = [Regex]::Match($Value, '^\*+').Length
        $tail = 0
        while ($tail -lt $Value.Length - $lead -and $Value[$Value.Length - 1 - $tail] -eq '*') { $tail++ }
        if ($tail -gt 0) {
            # An odd run of backslashes escapes the first trailing star
            $slashes = [Regex]::Match($Value.Substring(0, $Value.Length - $tail), '\\+$').Length
            if ($slashes % 2 -eq 1) { $tail-- }
        }
        $openStart = $Match -in 'contains', 'endswith' -or ($Match -eq 'equals' -and $lead -gt 0)
        $openEnd = $Match -in 'contains', 'startswith' -or ($Match -eq 'equals' -and $tail -gt 0)
        $from = if ($openStart) { $lead } else { 0 }
        $to = if ($openEnd) { $Value.Length - $tail } else { $Value.Length }
        $core = $Value.Substring($from, $to - $from)
        if ($core.Length -eq 0) { return "isnotempty($Column)" }
        if (Test-DroverSigmaWildcard $core) {
            return "$Column matches regex $(Escape-DroverKqlString (ConvertTo-DroverSigmaRegex -Value $core -Cased $Cased -AnchorStart (-not $openStart) -AnchorEnd (-not $openEnd)))"
        }
        $Value = $core
        $Match = if ($openStart -and $openEnd) { 'contains' } elseif ($openStart) { 'endswith' } elseif ($openEnd) { 'startswith' } else { 'equals' }
    }
    $op = if ($Match -eq 'equals') { if ($Cased) { '==' } else { '=~' } } elseif ($Cased) { "${Match}_cs" } else { $Match }
    return "$Column $op $(Escape-DroverKqlString (ConvertFrom-DroverSigmaEscape $Value))"
}

function Get-DroverSigmaKeywordPredicate {
    param([object]$Value)
    $text = if ($Value -is [IFormattable]) { $Value.ToString($null, [System.Globalization.CultureInfo]::InvariantCulture) } else { [string]$Value }
    if ([string]::IsNullOrWhiteSpace($text) -or $text.Trim() -match '^\*+$') { throw 'Sigma keyword search contains an empty value; an empty keyword would match every event.' }
    if (Test-DroverSigmaWildcard $text) { return Get-DroverSigmaTextPredicate -Column '*' -Value $text -Match 'contains' }
    return "* has $(Escape-DroverKqlString (ConvertFrom-DroverSigmaEscape $text))"
}

function Build-DroverSigmaFieldPredicate {
    param(
        [string]$FieldSpec,
        [object]$RawValue,
        [hashtable]$FieldMap,
        [System.Collections.Generic.List[string]]$Warnings = $null,
        [bool]$SplitHashes = $false
    )

    $parts = $FieldSpec.Split('|')
    $rawField = $parts[0].Trim()
    $mods = @($parts | Select-Object -Skip 1 | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
    $useAll = $mods -contains 'all'

    # Assign directly: an 'if' expression would unroll a single $null into an empty list
    $values = @($RawValue)
    if ($values.Count -eq 0) { throw (Protect-DroverLogText "Sigma field '$FieldSpec' has an empty value list.") }
    $joiner = if ($useAll) { ' and ' } else { ' or ' }

    if (-not $rawField) {
        if (@($mods | Where-Object { $_ -ne 'all' }).Count -gt 0) { throw (Protect-DroverLogText "Sigma keyword search '$FieldSpec' supports only the '|all' modifier.") }
        $groups = @($values | ForEach-Object { Get-DroverSigmaKeywordPredicate $_ } | Select-Object -Unique)
        if ($groups.Count -eq 1) { return $groups[0] }
        return '(' + ($groups -join $joiner) + ')'
    }

    if ($SplitHashes -and $rawField -eq 'Hashes' -and @($mods | Where-Object { $_ -notin 'contains', 'all' }).Count -eq 0) {
        $hashes = Get-DroverSigmaHashPredicate -Values $values -All $useAll -Warnings $Warnings
        if ($hashes) { return $hashes }
    }

    $col = ConvertTo-DroverKqlIdentifier $(if ($FieldMap.ContainsKey($rawField)) { $FieldMap[$rawField] } else { $rawField })
    $useWindash = $mods -contains 'windash'
    $useB64 = $mods -contains 'base64'
    $useB64Off = $mods -contains 'base64offset'
    $useWide = $mods -contains 'wide' -or $mods -contains 'utf16le'
    $useRe = $mods -contains 're'
    $useCidr = $mods -contains 'cidr'
    $useCs = $mods -contains 'cased'
    $useFieldRef = $mods -contains 'fieldref'
    $match = if ($mods -contains 'startswith') { 'startswith' } elseif ($mods -contains 'endswith') { 'endswith' } elseif ($mods -contains 'contains') { 'contains' } else { 'equals' }
    $compare = $null
    $reFlags = ''
    $compareOps = @{ gt = '>'; gte = '>='; lt = '<'; lte = '<=' }
    foreach ($m in $mods) {
        if ($compareOps.ContainsKey($m)) { $compare = $compareOps[$m]; continue }
        if ($m -in 'all', 'windash', 'base64', 'base64offset', 'wide', 'utf16le', 're', 'cidr', 'contains', 'startswith', 'endswith', 'cased', 'fieldref', 'exists') { continue }
        if ($useRe -and $m -in 'i', 'm', 's') { $reFlags += $m; continue }
        throw (Protect-DroverLogText "Unsupported Sigma modifier '|$m' on field '$rawField' cannot be safely translated to KQL.")
    }
    if ($useWide -and -not ($useB64 -or $useB64Off)) {
        throw (Protect-DroverLogText "Sigma modifier '|wide' on field '$rawField' requires '|base64' or '|base64offset' for KQL translation.")
    }
    if ($useFieldRef -and ($useRe -or $useCidr -or $useB64 -or $useB64Off -or $useWindash -or $mods -contains 'exists')) {
        throw (Protect-DroverLogText "Sigma modifier '|fieldref' on field '$rawField' cannot be combined with '|re', '|cidr', '|base64', '|base64offset', '|windash', or '|exists'.")
    }
    if ($mods -contains 'exists') {
        if ([string]$values[0] -ieq 'false') { return "isempty($col)" }
        return "isnotempty($col)"
    }

    # A column holds either numbers or text, so one value that is text means they all are
    $numeric = @($values | Where-Object { $null -ne $_ -and [string]$_ -notmatch '^(?:0|-?[1-9]\d{0,17})$' }).Count -eq 0
    $groups = [System.Collections.Generic.List[string]]::new()
    foreach ($v in $values) {
        if ($useFieldRef) {
            $refRaw = ([string]$v).Trim()
            if (-not $refRaw) { throw (Protect-DroverLogText "Sigma '|fieldref' on field '$rawField' received an empty target field name.") }
            $target = ConvertTo-DroverKqlIdentifier $(if ($FieldMap.ContainsKey($refRaw)) { $FieldMap[$refRaw] } else { $refRaw })
            $op = if ($compare) { $compare } elseif ($match -eq 'equals') { if ($useCs) { '==' } else { '=~' } } elseif ($useCs) { "${match}_cs" } else { $match }
            $pred = "$col $op $target"
            if (-not $groups.Contains($pred)) { $groups.Add($pred) }
            continue
        }
        if ($null -eq $v) {
            if (-not $groups.Contains("isempty($col)")) { $groups.Add("isempty($col)") }
            continue
        }
        $sv = if ($v -is [IFormattable]) { $v.ToString($null, [System.Globalization.CultureInfo]::InvariantCulture) } else { [string]$v }

        $variants = if ($useWindash) { Expand-DroverWindash $sv } else { , @($sv) }
        if ($useB64Off) { $variants = @($variants | ForEach-Object { Encode-DroverBase64Offsets -Text $_ -Wide $useWide } | ForEach-Object { $_ }) }
        elseif ($useB64) {
            $enc = if ($useWide) { [System.Text.Encoding]::Unicode } else { [System.Text.Encoding]::UTF8 }
            $variants = @($variants | ForEach-Object { [Convert]::ToBase64String($enc.GetBytes($_)) })
        }

        $vPreds = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $variants) {
            $pred = if ($useCidr) {
                if (-not (Test-DroverValidCidr $item) -and $null -ne $Warnings) {
                    $Warnings.Add("Field '$rawField' |cidr value '$item' is not a valid IPv4/IPv6 CIDR range.")
                }
                "$(if ($item.IndexOf(':') -ge 0) { 'ipv6_is_in_range' } else { 'ipv4_is_in_range' })($col, $(Escape-DroverKqlString $item))"
            }
            elseif ($useRe) {
                $reWarn = Test-DroverRe2Incompatibility $item
                if ($reWarn -and $null -ne $Warnings) { $Warnings.Add("Field '$rawField' regex may fail in Sentinel RE2: $reWarn.") }
                "$col matches regex $(Escape-DroverKqlString $(if ($reFlags) { "(?$reFlags)$item" } else { $item }))"
            }
            elseif ($compare) {
                $num = [decimal]0
                if (-not [decimal]::TryParse($item.Trim(), [System.Globalization.NumberStyles]::Number, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$num)) {
                    throw (Protect-DroverLogText "Sigma numeric comparison on field '$rawField' received non-numeric value '$item'.")
                }
                "$col $compare $($num.ToString([System.Globalization.CultureInfo]::InvariantCulture))"
            }
            elseif ($useB64 -or $useB64Off) {
                Get-DroverSigmaTextPredicate -Column $col -Value $item -Match $(if ($match -eq 'equals') { 'contains' } else { $match }) -Cased $useCs
            }
            elseif ($match -eq 'equals' -and $numeric) { "$col == $item" }
            else { Get-DroverSigmaTextPredicate -Column $col -Value $item -Match $match -Cased $useCs }
            if (-not $vPreds.Contains($pred)) { $vPreds.Add($pred) }
        }
        $group = if ($vPreds.Count -eq 1) { $vPreds[0] } else { '(' + ($vPreds -join ' or ') + ')' }
        if (-not $groups.Contains($group)) { $groups.Add($group) }
    }

    if ($groups.Count -eq 1) { return $groups[0] }
    return '(' + ($groups -join $joiner) + ')'
}

function Compile-DroverSigmaSelection {
    param([object]$Selection, [hashtable]$FieldMap, [System.Collections.Generic.List[string]]$Warnings = $null, [bool]$SplitHashes = $false)
    $empty = 'Sigma selection has no fields or values; an empty selection would match every event.'
    if ($null -eq $Selection) { throw $empty }
    if ($Selection -is [System.Collections.IDictionary]) {
        if ($Selection.Count -eq 0) { throw $empty }
        $preds = [System.Collections.Generic.List[string]]::new()
        foreach ($k in $Selection.Keys) {
            $preds.Add((Build-DroverSigmaFieldPredicate -FieldSpec ([string]$k) -RawValue $Selection[$k] -FieldMap $FieldMap -Warnings $Warnings -SplitHashes $SplitHashes))
        }
        if ($preds.Count -eq 1) { return $preds[0] }
        return '(' + ($preds -join ' and ') + ')'
    }
    if ($Selection -is [System.Collections.IEnumerable] -and -not ($Selection -is [string])) {
        $orParts = [System.Collections.Generic.List[string]]::new()
        foreach ($item in $Selection) {
            if ($item -is [System.Collections.IDictionary]) {
                $orParts.Add((Compile-DroverSigmaSelection -Selection $item -FieldMap $FieldMap -Warnings $Warnings -SplitHashes $SplitHashes))
            }
            else { $orParts.Add((Get-DroverSigmaKeywordPredicate $item)) }
        }
        if ($orParts.Count -eq 0) { throw $empty }
        if ($orParts.Count -eq 1) { return $orParts[0] }
        return '(' + ($orParts -join ' or ') + ')'
    }
    return Get-DroverSigmaKeywordPredicate $Selection
}

function Join-DroverKqlCondition {
    <#
    Builds a KQL predicate from condition tokens (Kind: operand, and, or, not, open, close), adding parentheses only where
    precedence needs them. Operand text is never rescanned, so one substituted predicate cannot corrupt another.
    #>
    param([string]$Subject, [object[]]$Tokens = @())
    $rank = @{ or = 1; and = 2; not = 3 }
    $values = [System.Collections.Generic.Stack[object]]::new()
    $ops = [System.Collections.Generic.Stack[string]]::new()
    $reduce = {
        $op = $ops.Pop()
        $right = $values.Pop()
        if ($op -eq 'not') {
            $inner = if ($right.Wrapped) { $right.Text } else { "($($right.Text))" }
            $values.Push(@{ Text = "not$inner"; Rank = 4; Wrapped = $false })
        }
        else {
            $left = $values.Pop()
            $lt = if ($left.Rank -lt $rank[$op]) { "($($left.Text))" } else { $left.Text }
            $rt = if ($right.Rank -lt $rank[$op]) { "($($right.Text))" } else { $right.Text }
            $values.Push(@{ Text = "$lt $op $rt"; Rank = $rank[$op]; Wrapped = $false })
        }
    }

    $needOperand = $true
    foreach ($t in $Tokens) {
        switch ($t.Kind) {
            'operand' {
                if (-not $needOperand) { throw (Protect-DroverLogText "$Subject condition is missing 'and' or 'or' before '$($t.Source)'.") }
                $values.Push(@{ Text = $t.Text; Rank = 4; Wrapped = $false })
                $needOperand = $false
            }
            { $_ -in 'and', 'or' } {
                if ($needOperand) { throw (Protect-DroverLogText "$Subject condition has a misplaced '$($t.Kind)'.") }
                while ($ops.Count -gt 0 -and $ops.Peek() -ne 'open' -and $rank[$ops.Peek()] -ge $rank[$t.Kind]) { . $reduce }
                $ops.Push($t.Kind)
                $needOperand = $true
            }
            { $_ -in 'not', 'open' } {
                if (-not $needOperand) { throw (Protect-DroverLogText "$Subject condition has a misplaced '$($t.Source)'.") }
                $ops.Push($t.Kind)
            }
            'close' {
                if ($needOperand) { throw (Protect-DroverLogText "$Subject condition has a misplaced ')'.") }
                while ($ops.Count -gt 0 -and $ops.Peek() -ne 'open') { . $reduce }
                if ($ops.Count -eq 0) { throw (Protect-DroverLogText "$Subject condition has an unmatched ')'.") }
                [void]$ops.Pop()
                $group = $values.Pop()
                if (-not $group.Wrapped) { $group = @{ Text = "($($group.Text))"; Rank = 4; Wrapped = $true } }
                $values.Push($group)
            }
        }
    }
    if ($needOperand) { throw (Protect-DroverLogText "$Subject condition ends unexpectedly.") }
    while ($ops.Count -gt 0) {
        if ($ops.Peek() -eq 'open') { throw (Protect-DroverLogText "$Subject condition has an unclosed '('.") }
        . $reduce
    }
    return $values.Pop().Text
}

function Compile-DroverSigmaCondition {
    param([string]$Condition, [System.Collections.IDictionary]$CompiledSelections)

    $pipe = $Condition.IndexOf('|')
    if ($pipe -ge 0) {
        throw (Protect-DroverLogText "Sigma condition aggregation '$($Condition.Substring($pipe).Trim())' is not supported by the native PowerShell converter; convert this rule with 'drover convert sigma' from the drover CLI.")
    }
    $select = {
        param([string]$Pattern)
        $wc = [System.Management.Automation.WildcardPattern]::new($Pattern.Replace('[', '`['), [System.Management.Automation.WildcardOptions]::IgnoreCase)
        @($CompiledSelections.Keys | Where-Object { $wc.IsMatch([string]$_) } | ForEach-Object { [string]$CompiledSelections[$_] })
    }
    $words = @([Regex]::Matches($Condition, '[()]|[^\s()]+') | ForEach-Object { $_.Value })
    $tokens = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $words.Count; $i++) {
        $w = $words[$i]
        if ($i + 1 -lt $words.Count -and $words[$i + 1] -ieq 'of') {
            $source = "$w of $(if ($i + 2 -lt $words.Count) { $words[$i + 2] })"
            if ($i + 2 -ge $words.Count -or $words[$i + 2] -in '(', ')', 'and', 'or', 'not') { throw (Protect-DroverLogText "Sigma condition expects a selection pattern or 'them' after '$w of'.") }
            $target = $words[$i + 2]
            $i += 2
            $preds = @(if ($target -ieq 'them') {
                $CompiledSelections.Keys | Where-Object { -not ([string]$_).StartsWith('_') } | ForEach-Object { [string]$CompiledSelections[$_] }
            } else { & $select $target })
            if ($preds.Count -eq 0) { throw (Protect-DroverLogText "Sigma condition '$source' matched no selection identifiers.") }
            $n = 0
            $text = switch -Regex ($w) {
                '^all$' { if ($preds.Count -eq 1) { $preds[0] } else { '(' + ($preds -join ' and ') + ')' }; break }
                '^(1|any)$' { if ($preds.Count -eq 1) { $preds[0] } else { '(' + ($preds -join ' or ') + ')' }; break }
                '^(0|none)$' { 'not(' + ($preds -join ' or ') + ')'; break }
                '^\d+$' {
                    if (-not [int]::TryParse($w, [ref]$n) -or $n -gt $preds.Count) { throw (Protect-DroverLogText "Sigma condition '$source' needs $w matches, but only $($preds.Count) selection(s) match.") }
                    if ($n -eq $preds.Count) { '(' + ($preds -join ' and ') + ')' }
                    else { '((' + (($preds | ForEach-Object { "toint($_)" }) -join ' + ') + ") >= $n)" }
                    break
                }
                default { throw (Protect-DroverLogText "Unsupported Sigma quantifier '$source'.") }
            }
            $tokens.Add(@{ Kind = 'operand'; Text = $text; Source = $source })
        }
        elseif ($w -eq '(') { $tokens.Add(@{ Kind = 'open'; Source = $w }) }
        elseif ($w -eq ')') { $tokens.Add(@{ Kind = 'close'; Source = $w }) }
        elseif ($w -in 'and', 'or', 'not') { $tokens.Add(@{ Kind = $w.ToLowerInvariant(); Source = $w }) }
        else {
            $preds = @(if ($CompiledSelections.Contains($w)) { [string]$CompiledSelections[$w] } else { & $select $w })
            if ($preds.Count -eq 0) { throw (Protect-DroverLogText "Sigma condition references unknown selection '$w'.") }
            $tokens.Add(@{ Kind = 'operand'; Text = $(if ($preds.Count -eq 1) { $preds[0] } else { '(' + ($preds -join ' or ') + ')' }); Source = $w })
        }
    }
    return Join-DroverKqlCondition -Subject 'Sigma' -Tokens $tokens.ToArray()
}

function Get-DroverSigmaSources {
    <# The log sources of a mapping profile by key, such as windows/process_creation. A copy, so a mapping file can change it. #>
    param([string]$ProfileKey)
    $sources = @{}
    foreach ($name in @('SentinelNative', $ProfileKey | Select-Object -Unique)) {
        foreach ($s in $script:DroverSigmaProfiles[$name].Sources) { foreach ($k in $s.For) { $sources[$k] = $s } }
    }
    return $sources
}

function Get-DroverSigmaHashPredicate {
    <#
    Sysmon puts all hashes of a file in one field, as in "MD5=...,SHA256=...". Defender has a column for each algorithm with only the
    hash in it. Returns nothing when the values are not in that form.
    #>
    param([object[]]$Values, [bool]$All, [System.Collections.Generic.List[string]]$Warnings = $null)
    $byColumn = [ordered]@{}; $known = 0
    foreach ($v in $Values) {
        if ([string]$v -notmatch '^\s*([^=\s]+)\s*=([0-9A-Fa-f]+)$') { return $null }
        $column = $Matches[1].ToUpperInvariant()
        if (-not $byColumn.Contains($column)) { $byColumn[$column] = [System.Collections.Generic.List[string]]::new() }
        $byColumn[$column].Add($Matches[2])
        if ($column -in 'MD5', 'SHA1', 'SHA256') { $known++ }
    }
    foreach ($column in $byColumn.Keys) {
        if ($column -notin 'MD5', 'SHA1', 'SHA256' -and $null -ne $Warnings) { $Warnings.Add("Defender tables have no $column column, so $($byColumn[$column].Count) value(s) of 'Hashes' cannot be matched.") }
    }
    # Nothing can match when every value, or one that has to, is of a kind Defender does not record
    if ($known -eq 0 -or ($All -and $known -lt $Values.Count)) { return 'false' }
    $preds = @(foreach ($column in $byColumn.Keys) {
        if ($column -notin 'MD5', 'SHA1', 'SHA256') { continue }
        $hashes = @($byColumn[$column] | Select-Object -Unique | ForEach-Object { Escape-DroverKqlString $_ })
        if ($All) { foreach ($h in $hashes) { "$column =~ $h" } }
        elseif ($hashes.Count -eq 1) { "$column =~ $($hashes[0])" }
        else { "$column in~ ($($hashes -join ', '))" }
    })
    if ($preds.Count -eq 1) { return $preds[0] }
    return '(' + ($preds -join $(if ($All) { ' and ' } else { ' or ' })) + ')'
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
        [string]$SourcePath = $null,
        # Called for each part of the file that has no 'detection', instead of stopping
        [scriptblock]$OnSkipped = $null,
        [System.Collections.IDictionary]$Document = $null
    )

    if ($null -eq $Document) {
        $docs = ConvertFrom-DroverYamlDocuments $YamlText
        if ($docs.Count -eq 0 -and $OnSkipped) { [void](& $OnSkipped); return , @() }
        if ($docs.Count -gt 1) {
            $own = @{} + $PSBoundParameters; [void]$own.Remove('YamlText')
            return , @(foreach ($one in $docs) { if ($one -isnot [System.Collections.IDictionary]) { $one = @{} }; foreach ($rule in (Convert-DroverSigmaYaml @own -Document $one)) { $rule } })
        }
    }
    $doc = if ($null -ne $Document) { $Document } elseif ($docs.Count -eq 1) { $docs[0] }
    if (-not ($doc -is [System.Collections.IDictionary])) {
        if ($OnSkipped) { [void](& $OnSkipped); return , @() }
        throw 'Invalid Sigma rule (document must be a YAML mapping).'
    }
    if ($doc.Contains('correlation') -and -not $doc.Contains('detection')) {
        $cTitle = [string](Get-DroverDictValue $doc @('title') 'Untitled')
        throw (Protect-DroverLogText "Sigma 2.0 correlation rule '$cTitle' cannot be translated to a single KQL analytic rule; author a multi-stage Sentinel rule instead.")
    }
    if (-not $doc.Contains('detection')) {
        if ($OnSkipped) { [void](& $OnSkipped); return , @() }
        throw "Invalid Sigma rule (missing 'detection' block)."
    }

    $warnings = [System.Collections.Generic.List[string]]::new()
    $title = ([string](Get-DroverDictValue $doc @('title') 'Untitled Sigma Rule')) -replace '[\r\n]+', ' '
    $id = ([string](Get-DroverDictValue $doc @('id') '')) -replace '[\r\n]+', ''
    $desc = [string](Get-DroverDictValue $doc @('description') '')
    $level = [string](Get-DroverDictValue $doc @('level') 'medium')
    $logsource = Get-DroverDictValue $doc @('logsource') @{}
    $category = [string](Get-DroverDictValue $logsource @('category') '')

    $profileKey = switch ($Profile.Trim().ToLowerInvariant()) {
        'sentinelnative' { 'SentinelNative' }
        'defenderxdr'    { 'DefenderXDR' }
        'mde'            { 'DefenderXDR' }
        'defender'       { 'DefenderXDR' }
        'asim'           { 'ASIM' }
        default          { throw (Protect-DroverLogText "Unknown Sigma mapping profile '$Profile'. Expected: SentinelNative, DefenderXDR, or ASIM.") }
    }
    $product = [string](Get-DroverDictValue $logsource @('product') '')
    $service = [string](Get-DroverDictValue $logsource @('service') '')
    $sources = Get-DroverSigmaSources $profileKey
    $globalFields = @{} + $script:DroverSigmaProfiles[$profileKey].GlobalFields
    $custom = if (-not [string]::IsNullOrWhiteSpace($CustomMappingYaml)) { ConvertFrom-DroverYaml $CustomMappingYaml } else { $null }
    $custom = if ($custom -is [System.Collections.IDictionary]) { $custom } else { @{} }
    foreach ($m in (Get-DroverStateMap (Get-DroverDictValue $custom @('globalFieldMappings')))) { $globalFields[$m.Name] = [string]$m.Value }
    foreach ($own in (Get-DroverStateMap (Get-DroverDictValue $custom @('logSources')))) {
        if ($own.Value -isnot [System.Collections.IDictionary]) { continue }
        # Naming a table replaces a log source. Without one, the rest is added to what Drover knows about it.
        $ownTable = [string](Get-DroverDictValue $own.Value @('table') '')
        $base = if ($ownTable.Trim()) { @{ Table = $ownTable; Filter = ''; Fields = @{}; Entities = @() } } else { $sources[$own.Name] }
        if (-not $base) { throw (Protect-DroverLogText "Sigma mapping override for new log source '$($own.Name)' must specify a non-empty 'table'.") }
        $merged = @{ Table = $base.Table; Filter = $base.Filter; Fields = @{} + $base.Fields; Entities = $base.Entities }
        $ownFilter = [string](Get-DroverDictValue $own.Value @('filterPredicate') '')
        if ($ownFilter.Trim()) { $merged.Filter = $ownFilter }
        foreach ($m in (Get-DroverStateMap (Get-DroverDictValue $own.Value @('fieldMappings')))) { $merged.Fields[$m.Name] = [string]$m.Value }
        $ownEntities = Get-DroverDictList $own.Value @('defaultEntities')
        if ($ownEntities.Count -gt 0) { $merged.Entities = $ownEntities }
        $sources[$own.Name] = $merged
    }

    $source = $null
    foreach ($key in @(if ($product -and $service) { "$product/$service" }; if ($product -and $category) { "$product/$category" }; $category; $service; $product)) {
        if ($key -and $sources.ContainsKey($key)) { $source = $sources[$key]; break }
    }
    $usedFallback = $null -eq $source
    if ($usedFallback) { $source = @{ Table = $script:DroverSigmaProfiles[$profileKey].Fallback; Filter = ''; Fields = @{}; Entities = @() } }
    $table = $source.Table
    $baseFilter = $source.Filter
    $fieldMap = $globalFields
    foreach ($fk in $source.Fields.Keys) { $fieldMap[$fk] = $source.Fields[$fk] }
    $entities = @(foreach ($entity in $source.Entities) {
        if ($entity -isnot [string]) { $entity; continue }
        $type, $identifier, $column = $entity -split '[:=]'
        [ordered]@{ entityType = $type; fieldMappings = @([ordered]@{ identifier = $identifier; columnName = $column }) }
    })

    # A short form of the mapping file: one table and one set of fields for every rule
    $customTable = [string](Get-DroverDictValue $custom @('table') '')
    if ($customTable.Trim()) { $table = $customTable; $entities = @() }
    foreach ($m in (Get-DroverStateMap (Get-DroverDictValue $custom @('fields')))) { $fieldMap[$m.Name] = [string]$m.Value }
    if ($usedFallback -and -not $customTable.Trim()) {
        $given = @(if ($product) { "product='$product'" }; if ($category) { "category='$category'" }; if ($service) { "service='$service'" }) -join ', '
        $warnings.Add("Sigma logsource ($(if ($given) { $given } else { 'unspecified' })) did not match a built-in mapping in profile '$profileKey'; defaulted to table '$table'. Supply -MappingFile <file> for custom table/field mappings.")
    }

    $detection = $doc['detection']
    $condRaw = Get-DroverDictValue $detection @('condition')
    $condition = if ($condRaw -is [System.Collections.IEnumerable] -and -not ($condRaw -is [string])) {
        (@($condRaw) | ForEach-Object { "($_)" }) -join ' or '
    } else { [string]$condRaw }
    if ([string]::IsNullOrWhiteSpace($condition)) { throw (Protect-DroverLogText "Sigma rule '$title' is missing detection.condition.") }

    $normFreq = ConvertTo-DroverIsoDuration $QueryFrequency 'PT1H'
    $timeframe = [string](Get-DroverDictValue $detection @('timeframe') '')
    $effPeriod = ConvertTo-DroverIsoDuration $QueryPeriod 'PT1H'
    if ($timeframe -match '^(\d+)([smhdwSMHDW])$') {
        $n = [long]0
        if ([long]::TryParse($Matches[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) {
            $u = $Matches[2].ToLowerInvariant()
            $clampedMax = ($u -eq 'w' -and $n -gt 2) -or ($u -eq 'd' -and $n -gt 14) -or ($u -eq 'h' -and $n -gt 336) -or ($u -eq 'm' -and $n -gt 20160) -or ($u -eq 's' -and $n -gt 1209600)
            if ($clampedMax) {
                $effPeriod = 'P14D'
                $warnings.Add("Sigma timeframe '$timeframe' exceeds Sentinel's 14-day maximum; clamped to P14D.")
            }
            else {
                $ts = switch ($u) {
                    's' { [TimeSpan]::FromSeconds($n) }
                    'm' { [TimeSpan]::FromMinutes($n) }
                    'h' { [TimeSpan]::FromHours($n) }
                    'w' { [TimeSpan]::FromDays($n * 7) }
                    default { [TimeSpan]::FromDays($n) }
                }
                if ($ts -lt [TimeSpan]::FromMinutes(5)) {
                    $effPeriod = 'PT5M'
                    $warnings.Add("Sigma timeframe '$timeframe' is shorter than Sentinel's 5-minute minimum; clamped to PT5M.")
                }
                else {
                    $effPeriod = switch ($u) {
                        's' { "PT$([int][Math]::Ceiling($ts.TotalMinutes))M" }
                        'm' { "PT${n}M" }
                        'h' { "PT${n}H" }
                        'w' { "P$($n * 7)D" }
                        default { "P${n}D" }
                    }
                }
            }
            $fTs = [TimeSpan]::Zero; $pTs = [TimeSpan]::Zero
            if ((TryParse-DroverIsoDuration $normFreq ([ref]$fTs)) -and (TryParse-DroverIsoDuration $effPeriod ([ref]$pTs)) -and $fTs -gt $pTs) {
                $normFreq = $effPeriod
            }
        }
    }

    $compiled = [ordered]@{}
    foreach ($dk in $detection.Keys) {
        if ([string]$dk -in 'condition', 'timeframe') { continue }
        $compiled[[string]$dk] = Compile-DroverSigmaSelection -Selection $detection[$dk] -FieldMap $fieldMap -Warnings $warnings -SplitHashes ($profileKey -eq 'DefenderXDR' -and $table -like 'Device*')
    }

    $whereClause = Compile-DroverSigmaCondition -Condition $condition -CompiledSelections $compiled
    $kqlLines = [System.Collections.Generic.List[string]]::new()
    $kqlLines.Add("// Converted from Sigma rule: $title$(if ($id) { " ($id)" })")
    $kqlLines.Add($table)
    if ($baseFilter) { $kqlLines.Add("| where $baseFilter") }
    $kqlLines.Add("| where $whereClause")

    $tactics = [System.Collections.Generic.List[string]]::new()
    $techs   = [System.Collections.Generic.List[string]]::new()
    $subTechs = [System.Collections.Generic.List[string]]::new()
    foreach ($tag in (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('tags')))) {
        if ($tag -match '^attack\.(t\d{4}(?:\.\d{3})?)$') {
            $t = $Matches[1].ToUpperInvariant()
            if ($t.Contains('.') -and -not $subTechs.Contains($t)) { $subTechs.Add($t) }
            if (-not $techs.Contains($t.Substring(0, 5))) { $techs.Add($t.Substring(0, 5)) }
        }
        elseif ($tag -match '^attack\.([a-z_-]+)$') {
            $tn = $Matches[1].ToLowerInvariant() -replace '[_-]', ''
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
        -Severity (Get-DroverForeignSeverity $level) `
        -Enabled $Enabled `
        -Query ($kqlLines -join "`n") `
        -QueryFrequency $normFreq `
        -QueryPeriod $effPeriod `
        -Tactics $tactics.ToArray() `
        -Techniques $techs.ToArray() `
        -SubTechniques $subTechs.ToArray() `
        -EntityMappings $entities `
        -SourceFormat 'Sigma' `
        -SourcePath $SourcePath
    $rule.Warnings = $warnings.ToArray()

    return ,@($rule)
}

function Strip-DroverYaraComments {
    param([string]$Source)
    if ([string]::IsNullOrEmpty($Source) -or $Source.IndexOf('/') -lt 0) { return $Source }
    $sb = [System.Text.StringBuilder]::new($Source.Length)
    $i = 0; $len = $Source.Length
    while ($i -lt $len) {
        $ch = $Source[$i]
        $next = if ($i + 1 -lt $len) { $Source[$i + 1] } else { [char]0 }
        if ($ch -eq '"') {
            [void]$sb.Append($ch); $i++
            while ($i -lt $len) {
                $sc = $Source[$i]; [void]$sb.Append($sc); $i++
                if ($sc -eq '\' -and $i -lt $len) { [void]$sb.Append($Source[$i]); $i++; continue }
                if ($sc -eq '"') { break }
            }
            continue
        }
        if ($ch -eq '/' -and $next -eq '/') {
            $i += 2
            while ($i -lt $len -and $Source[$i] -ne "`n") { $i++ }
            continue
        }
        if ($ch -eq '/' -and $next -eq '*') {
            $end = $Source.IndexOf('*/', $i + 2, [StringComparison]::Ordinal)
            $i = if ($end -lt 0) { $len } else { $end + 2 }
            [void]$sb.Append(' ')
            continue
        }
        if ($ch -eq '/') {
            # Check if regex literal (preceded by '=' or '(' or 'matches')
            $j = $i - 1; while ($j -ge 0 -and [char]::IsWhiteSpace($Source[$j])) { $j-- }
            $isRx = ($j -ge 0 -and ($Source[$j] -eq '=' -or $Source[$j] -eq '(' -or ($j -ge 6 -and $Source.Substring($j - 6, 7) -ieq 'matches')))
            if ($isRx) {
                [void]$sb.Append($ch); $i++; $inClass = $false
                while ($i -lt $len) {
                    $rc = $Source[$i]; [void]$sb.Append($rc); $i++
                    if ($rc -eq '\' -and $i -lt $len) { [void]$sb.Append($Source[$i]); $i++; continue }
                    if ($inClass) { if ($rc -eq ']') { $inClass = $false }; continue }
                    if ($rc -eq '[') { $inClass = $true; continue }
                    if ($rc -eq '/') { break }
                }
                continue
            }
        }
        [void]$sb.Append($ch); $i++
    }
    return $sb.ToString()
}

function Get-DroverYaraMetaHashes {
    <# Collects file hashes from YARA meta entries. The hash kind comes from the value's length, as in the C# converter. #>
    param([object[]]$Entries = @())
    $kinds = [ordered]@{ sha512 = 128; sha256 = 64; sha1 = 40; md5 = 32 }
    $found = [ordered]@{}
    foreach ($k in $kinds.Keys) { $found[$k] = [System.Collections.Generic.List[string]]::new() }
    $invalid = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $Entries) {
        if ($e.Key -notmatch '^(?:hash|sample_hash|file_hash|(?:md5|sha1|sha256|sha512)(?:_hash)?)(?:_?\d+)?$') { continue }
        $val = ([string]$e.Value).Trim().ToLowerInvariant()
        if (-not $val) { continue }
        $kind = $null
        if ($val -match '^[0-9a-f]+$') {
            foreach ($k in $kinds.Keys) { if ($kinds[$k] -eq $val.Length) { $kind = $k; break } }
        }
        if (-not $kind) {
            $invalid.Add("Skipped invalid YARA meta $($e.Key) hash '$val' (expected 32, 40, 64 or 128 hex characters).")
            continue
        }
        if (-not $found[$kind].Contains($val)) { $found[$kind].Add($val) }
    }
    [PSCustomObject]@{ Hashes = $found; Warnings = $invalid.ToArray() }
}

function Convert-DroverYaraCondition {
    <# Compiles a YARA condition into a KQL predicate. Anything that log telemetry cannot evaluate throws instead of leaking into the query. #>
    param(
        [string]$RuleName,
        [string]$Condition,
        [System.Collections.IDictionary]$Predicates,
        [string[]]$HexSkipped = @()
    )

    if ([string]::IsNullOrWhiteSpace($Condition)) { return '(' + (@($Predicates.Values) -join ' or ') + ')' }

    $rx = [Regex]::new('\G(?:(?<ws>\s+)|(?<quant>none|any|all|\d+%?)\s+of\s+(?:(?<them>them)\b|\((?<set>[^)]*)\))|(?<ref>\$[A-Za-z0-9_]*)|(?<word>[A-Za-z_][A-Za-z0-9_.]*)|(?<paren>[()]))', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $tokens = [System.Collections.Generic.List[object]]::new()
    $pos = 0
    while ($pos -lt $Condition.Length) {
        $m = $rx.Match($Condition, $pos)
        if (-not $m.Success) {
            $near = $Condition.Substring($pos, [Math]::Min(20, $Condition.Length - $pos)).Trim()
            throw (Protect-DroverLogText "YARA rule '$RuleName' condition has an unsupported construct near '$near' that cannot be translated to KQL.")
        }
        $pos += $m.Length
        if ($m.Groups['ws'].Success) { continue }

        $kind = 'operand'
        $text = $null
        if ($m.Groups['quant'].Success) {
            $patterns = @('*')
            if ($m.Groups['set'].Success) {
                $patterns = @($m.Groups['set'].Value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                foreach ($p in $patterns) {
                    if ($p -notmatch '^\$[A-Za-z0-9_]*\*?$') { throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier set contains unsupported item '$p'.") }
                }
            }
            $text = Expand-DroverYaraQuantifier -RuleName $RuleName -Quantifier $m.Groups['quant'].Value.ToLowerInvariant() -Patterns $patterns -Predicates $Predicates -HexSkipped $HexSkipped
        }
        elseif ($m.Groups['ref'].Success) {
            $ref = $m.Groups['ref'].Value
            if (-not $Predicates.Contains($ref)) {
                if ($HexSkipped -contains $ref) { throw (Protect-DroverLogText "YARA rule '$RuleName' condition explicitly requires binary-only hex string '$ref' which cannot be evaluated in KQL telemetry.") }
                throw (Protect-DroverLogText "YARA rule '$RuleName' condition references undefined string identifier '$ref'.")
            }
            $text = [string]$Predicates[$ref]
        }
        elseif ($m.Groups['paren'].Success) { $kind = if ($m.Value -eq '(') { 'open' } else { 'close' } }
        else {
            $word = $m.Value.ToLowerInvariant()
            if ($word -in 'and', 'or', 'not') { $kind = $word }
            elseif ($word -in 'true', 'false') { $text = $word }
            else { throw (Protect-DroverLogText "YARA rule '$RuleName' condition uses unsupported identifier '$($m.Value)' that cannot be translated to KQL.") }
        }
        $tokens.Add(@{ Kind = $kind; Text = $text; Source = $m.Value })
    }
    return Join-DroverKqlCondition -Subject "YARA rule '$RuleName'" -Tokens $tokens.ToArray()
}

function Expand-DroverYaraQuantifier {
    param(
        [string]$RuleName,
        [string]$Quantifier,
        [string[]]$Patterns = @('*'),
        [System.Collections.IDictionary]$Predicates,
        [string[]]$HexSkipped = @()
    )
    $label = "$Quantifier of ($($Patterns -join ', '))"
    $selected = [System.Collections.Generic.List[string]]::new()
    foreach ($pat in $Patterns) {
        $wc = [System.Management.Automation.WildcardPattern]::new($pat, [System.Management.Automation.WildcardOptions]::IgnoreCase)
        if ($Quantifier -in 'all', '100%') {
            foreach ($hx in $HexSkipped) {
                if ($wc.IsMatch($hx)) { throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier '$label' requires binary-only hex string '$hx' which cannot be evaluated in KQL telemetry.") }
            }
        }
        foreach ($id in $Predicates.Keys) { if ($wc.IsMatch($id) -and -not $selected.Contains($id)) { $selected.Add($id) } }
    }
    $ps = @($selected | ForEach-Object { [string]$Predicates[$_] })
    if ($ps.Count -eq 0) { throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier '$label' matched zero telemetry-translatable strings.") }

    if ($Quantifier -in 'none', '0') { return 'not(' + ($ps -join ' or ') + ')' }
    if ($Quantifier -in 'all', '100%') { return '(' + ($ps -join ' and ') + ')' }
    if ($Quantifier -eq 'any') { return '(' + ($ps -join ' or ') + ')' }

    $n = 0
    if (-not [int]::TryParse($Quantifier.TrimEnd('%'), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) {
        throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier '$label' is out of range.")
    }
    if ($Quantifier.EndsWith('%')) {
        if ($n -gt 100) { throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier '$label' is out of range.") }
        if ($n -eq 0) { return 'true' }
        $n = [Math]::Max(1, [int][Math]::Ceiling($ps.Count * $n / 100.0))
    }
    if ($n -gt $ps.Count) {
        throw (Protect-DroverLogText "YARA rule '$RuleName' quantifier '$label' requires $n matches, but only $($ps.Count) telemetry-translatable string(s) are available.")
    }
    if ($n -eq 1) { return '(' + ($ps -join ' or ') + ')' }
    if ($n -eq $ps.Count) { return '(' + ($ps -join ' and ') + ')' }
    return '((' + (($ps | ForEach-Object { "toint($_)" }) -join ' + ') + ") >= $n)"
}

function Get-DroverForeignSeverity {
    <# The severity of a rule from another tool, whose word or number for it Sentinel may not have #>
    param([string]$Value)
    $known = Normalize-DroverSeverity $Value
    if ($known -in 'High', 'Medium', 'Low', 'Informational') { return $known }
    return 'Medium'
}

function Hide-DroverYaraLiterals {
    <# The same text with the inside of every string and regex blanked out, so that places in one are places in the other #>
    param([string]$Text)
    $literal = '"(?:[^"\\\n]|\\.)*"|(?<=(?:=|\(|\bmatches)\s*)/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/'
    return [Regex]::Replace($Text, $literal, { param($m) $m.Value[0] + ('_' * ($m.Length - 2)) + $m.Value[0] })
}

function ConvertFrom-DroverYaraEscape {
    <# A YARA string as it is searched for: \" is a quote, \\ a backslash and \x41 the character A #>
    param([string]$Value)
    if ($Value.IndexOf('\') -lt 0) { return $Value }
    return [Regex]::Replace($Value, '\\(?:x([0-9A-Fa-f]{2})|(.))', {
        param($m)
        if ($m.Groups[1].Success) { return [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) }
        switch -CaseSensitive ($m.Groups[2].Value) { 'n' { "`n" } 'r' { "`r" } 't' { "`t" } default { $_ } }
    }, [System.Text.RegularExpressions.RegexOptions]::Singleline)
}

function Get-DroverYaraHexText {
    <# The longest readable text of at least five characters in a YARA hex pattern, stored as ASCII or else as UTF-16 #>
    param([string]$Hex)
    $bytes = @(foreach ($token in ($Hex -split '\s+' | Where-Object { $_ })) {
        if ($token -match '^(?:[0-9A-Fa-f]{2})+$') { for ($i = 0; $i -lt $token.Length; $i += 2) { [Convert]::ToInt32($token.Substring($i, 2), 16) } } else { -1 }
    })
    $best = ''; $run = [System.Text.StringBuilder]::new()
    foreach ($b in $bytes + -1) {
        if ($b -ge 0x20 -and $b -le 0x7E) { [void]$run.Append([char]$b); continue }
        if ($run.Length -gt $best.Length) { $best = $run.ToString() }
        [void]$run.Clear()
    }
    if ($best.Length -ge 5) { return $best }
    $best = ''
    foreach ($phase in 0, 1) {
        [void]$run.Clear()
        for ($i = $phase; $i + 1 -lt $bytes.Count; $i += 2) {
            if ($bytes[$i] -ge 0x20 -and $bytes[$i] -le 0x7E -and $bytes[$i + 1] -eq 0) { [void]$run.Append([char]$bytes[$i]); continue }
            if ($run.Length -gt $best.Length) { $best = $run.ToString() }
            [void]$run.Clear()
        }
        if ($run.Length -gt $best.Length) { $best = $run.ToString() }
    }
    if ($best.Length -ge 5) { return $best }
}

# Where the strings of a file can turn up, as in the CLI
$script:DroverYaraEvents = @{
    DefenderXDR = @{
        Source   = @"
union isfuzzy=true
    (DeviceProcessEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', InitiatingProcessCommandLine)),
    (DeviceFileEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', InitiatingProcessCommandLine)),
    (DeviceEvents | extend TelemetryText = strcat(FileName, ' ', FolderPath, ' ', ProcessCommandLine, ' ', tostring(AdditionalFields)))
"@.Replace("`r", '')
        Columns  = "| extend HashAlgorithm = case(isnotempty(SHA256), 'SHA256', isnotempty(SHA1), 'SHA1', isnotempty(MD5), 'MD5', 'SHA256')`n| project TimeGenerated, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, HashAlgorithm, SHA256, SHA1, MD5"
        Entities = @(
            [ordered]@{ entityType = 'Host'; fieldMappings = @([ordered]@{ identifier = 'HostName'; columnName = 'DeviceName' }) }
            [ordered]@{ entityType = 'File'; fieldMappings = @([ordered]@{ identifier = 'Name'; columnName = 'FileName' }) }
            [ordered]@{ entityType = 'FileHash'; fieldMappings = @([ordered]@{ identifier = 'Algorithm'; columnName = 'HashAlgorithm' }, [ordered]@{ identifier = 'Value'; columnName = 'SHA256' }) }
        )
    }
    Sentinel    = @{
        Source   = @"
union isfuzzy=true
    (SecurityEvent | where EventID in (4688, 4697, 7045) | extend TelemetryText = strcat(NewProcessName, ' ', CommandLine, ' ', EventData), SHA256 = '', SHA1 = '', MD5 = ''),
    (Event | where EventID == 4104 | extend TelemetryText = RenderedDescription, CommandLine = RenderedDescription, SHA256 = '', SHA1 = '', MD5 = '')
"@.Replace("`r", '')
        Columns  = '| project TimeGenerated, Computer, Account, EventID, CommandLine, TelemetryText'
        Entities = @(
            [ordered]@{ entityType = 'Host'; fieldMappings = @([ordered]@{ identifier = 'HostName'; columnName = 'Computer' }) }
            [ordered]@{ entityType = 'Process'; fieldMappings = @([ordered]@{ identifier = 'CommandLine'; columnName = 'CommandLine' }) }
        )
    }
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

    # Strip C-style /* ... */ and // line comments outside string/regex literals and inspect imports/includes
    $cleaned = Strip-DroverYaraComments $Source
    $fileWarnings = [System.Collections.Generic.List[string]]::new()
    foreach ($im in [Regex]::Matches($cleaned, '(?m)^\s*import\s+"([^"]+)"')) {
        $fileWarnings.Add("YARA module import '$($im.Groups[1].Value)' is not available in KQL telemetry.")
    }
    foreach ($inc in [Regex]::Matches($cleaned, '(?m)^\s*include\s+"([^"]+)"')) {
        $fileWarnings.Add("YARA include '$($inc.Groups[1].Value)' is not resolved during KQL conversion.")
    }
    $analyticRules = [System.Collections.Generic.List[object]]::new()
    $huntingQueries = [System.Collections.Generic.List[object]]::new()
    $extractedTi = [System.Collections.Generic.List[object]]::new()

    # Quotes, braces and section names inside a string or a regex are part of it
    $plain = Hide-DroverYaraLiterals $cleaned
    $ruleHeaders = [Regex]::Matches($plain, '(?:(private|global)\s+)*\brule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([^{]+))?\s*\{')
    $parsedRules = [System.Collections.Generic.List[object]]::new()
    $scanPos = 0
    foreach ($rh in $ruleHeaders) {
        if ($rh.Index -lt $scanPos) { continue }
        $openIdx = $rh.Index + $rh.Length - 1
        $depth = 1; $i = $openIdx + 1
        while ($i -lt $plain.Length -and $depth -gt 0) {
            if ($plain[$i] -eq '{') { $depth++ } elseif ($plain[$i] -eq '}') { $depth-- }
            $i++
        }
        if ($depth -ne 0) { throw (Protect-DroverLogText "YARA rule '$($rh.Groups[2].Value)' has no closing '}'.") }
        $scanPos = $i
        $sections = @{ meta = ''; strings = ''; condition = '' }
        $found = @([Regex]::Matches($plain.Substring($openIdx + 1, $i - $openIdx - 2), '(?<![A-Za-z0-9_$])(meta|strings|condition|variables)\s*:'))
        for ($n = 0; $n -lt $found.Count; $n++) {
            $from = $openIdx + 1 + $found[$n].Index + $found[$n].Length
            $to = if ($n + 1 -lt $found.Count) { $openIdx + 1 + $found[$n + 1].Index } else { $i - 1 }
            $sections[$found[$n].Groups[1].Value] = $cleaned.Substring($from, $to - $from)
        }
        $parsedRules.Add([PSCustomObject]@{
            Mod      = if ($rh.Groups[1].Success) { $rh.Groups[1].Value } else { '' }
            Name     = $rh.Groups[2].Value
            Tags     = @($rh.Groups[3].Value -split '\s+' | Where-Object { $_ })
            Sections = $sections
        })
    }
    foreach ($pr in $parsedRules) {
        $ruleMod  = $pr.Mod
        $ruleName = $pr.Name
        $ruleWarnings = [System.Collections.Generic.List[string]]::new($fileWarnings)
        if ($ruleMod) { $ruleWarnings.Add("YARA '$ruleMod' rule modifier has no KQL equivalent.") }

        $meta = @{}
        $metaEntries = [System.Collections.Generic.List[object]]::new()
        foreach ($mm in [Regex]::Matches($pr.Sections['meta'], '([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|(\S+))')) {
            $key = $mm.Groups[1].Value.ToLowerInvariant()
            $meta[$key] = if ($mm.Groups[2].Success) { ConvertFrom-DroverYaraEscape $mm.Groups[2].Value } else { $mm.Groups[3].Value }
            $metaEntries.Add([PSCustomObject]@{ Key = $key; Value = $meta[$key] })
        }

        $textStrings = [ordered]@{}
        $regexStrings = [ordered]@{}
        $hexStrings = [ordered]@{}
        $hexSkipped = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        $literal = '(\$[A-Za-z0-9_]*)\s*=\s*(?:"(?<text>(?:[^"\\]|\\.)*)"|/(?<regex>(?:[^/\\\[]|\\.|\[(?:[^\]\\]|\\.)*\])+)/(?<flags>[a-z]*)|\{(?<hex>[^}]*)\})(?<mods>(?:\s+(?:nocase|wide|ascii|fullword|private|xor(?:\([^)]*\))?|base64(?:wide)?(?:\([^)]*\))?)(?![A-Za-z0-9_]))*)'
        $unnamed = 0
        foreach ($sm in [Regex]::Matches($pr.Sections['strings'], $literal)) {
            # Strings without a name are only reached through 'them', so each needs a name of its own to be kept
            $id = $sm.Groups[1].Value
            if ($id -eq '$') { $unnamed++; $id = "`$ $unnamed" }
            if ($sm.Groups['text'].Success) { $textStrings[$id] = @{ Value = ConvertFrom-DroverYaraEscape $sm.Groups['text'].Value; Mods = $sm.Groups['mods'].Value } }
            elseif ($sm.Groups['regex'].Success) {
                $flags = $sm.Groups['flags'].Value + $(if ($sm.Groups['mods'].Value -match '\bnocase\b') { 'i' })
                $regexStrings[$id] = @{ Pattern = $sm.Groups['regex'].Value; Flags = $flags }
            }
            else {
                $hexText = Get-DroverYaraHexText $sm.Groups['hex'].Value
                if ($hexText) {
                    $hexStrings[$id] = $hexText
                    $ruleWarnings.Add("YARA hex pattern '$id' approximated via the text in it, '$hexText'. Pair it with file scanning, which can match the bytes.")
                    continue
                }
                [void]$hexSkipped.Add($id)
                $ruleWarnings.Add("Skipped raw byte/hex pattern '$id' (binary byte scans are not supported in KQL).")
            }
        }

        $cond = $pr.Sections['condition'].Trim()
        if ($cond -match '\b(filesize|entrypoint|pe\.|elf\.|dotnet\.|math\.|uint\d+|int\d+|at|in|for)\b') {
            throw (Protect-DroverLogText "YARA rule '$ruleName' uses binary-only operator '$($Matches[1])' that cannot be faithfully translated to KQL.")
        }
        if ($cond -match '(?<![A-Za-z0-9_])([#@!]\$?[A-Za-z_][A-Za-z0-9_]*)') {
            throw (Protect-DroverLogText "YARA rule '$ruleName' uses string count/offset/length operator '$($Matches[1])' that cannot be translated to KQL.")
        }

        # The strings of a file turn up in what ran, what was written and what else the machine recorded
        $isXdr = $TargetMode -ieq 'DefenderXDR'
        $events = $script:DroverYaraEvents[$(if ($isXdr) { 'DefenderXDR' } else { 'Sentinel' })]
        $col = 'TelemetryText'
        $predMap = [ordered]@{}
        foreach ($k in $hexStrings.Keys) { $predMap[$k] = "$col contains $(Escape-DroverKqlString $hexStrings[$k])" }
        foreach ($k in $textStrings.Keys) {
            $v = $textStrings[$k].Value
            $mods = $textStrings[$k].Mods
            $isNocase = ($mods -match '\bnocase\b')
            $isFullword = ($mods -match '\bfullword\b')
            if ($mods -match '\b(xor|base64wide|base64)\b') {
                $ruleWarnings.Add("YARA string '$k' uses '$($Matches[1])' encoding modifier; KQL matches plaintext telemetry only.")
            }
            if ($mods -match '\bwide\b' -and $mods -notmatch '\bascii\b') {
                $ruleWarnings.Add("YARA string '$k' uses 'wide' (UTF-16LE) modifier; KQL telemetry is UTF-8 text.")
            }
            $op = if ($isFullword -and $isNocase) { 'has' }
                  elseif ($isFullword) { 'has_cs' }
                  elseif ($isNocase) { 'contains' }
                  else { 'contains_cs' }
            $predMap[$k] = "$col $op $(Escape-DroverKqlString $v)"
        }
        foreach ($k in $regexStrings.Keys) {
            $p = $regexStrings[$k].Pattern
            $reWarn = Test-DroverRe2Incompatibility $p
            if ($reWarn) { $ruleWarnings.Add("YARA regex '$k' may fail in Sentinel RE2: $reWarn.") }
            $reFlagStr = ''
            if ($regexStrings[$k].Flags -like '*i*') { $reFlagStr += 'i' }
            if ($regexStrings[$k].Flags -like '*s*') { $reFlagStr += 's' }
            $prefix = if ($reFlagStr) { "(?$reFlagStr)" } else { '' }
            $predMap[$k] = "$col matches regex $(Escape-DroverKqlString ($prefix + $p))"
        }

        # Fail closed on conditions that log telemetry cannot evaluate, then match any meta hashes alongside the strings
        $whereExpr = if ($predMap.Count -gt 0) {
            Convert-DroverYaraCondition -RuleName $ruleName -Condition $cond -Predicates $predMap -HexSkipped @($hexSkipped)
        } else {
            foreach ($word in [Regex]::Matches($cond, '(?<![\w$#@!.])[A-Za-z_][\w.]*')) {
                if ($word.Value -notin 'and', 'or', 'not', 'any', 'all', 'none', 'of', 'them', 'true', 'false') { throw (Protect-DroverLogText "YARA rule '$ruleName' condition uses unsupported identifier '$($word.Value)' that cannot be translated to KQL.") }
            }
            $null
        }

        $metaHashes = Get-DroverYaraMetaHashes -Entries $metaEntries.ToArray()
        foreach ($hw in $metaHashes.Warnings) { $ruleWarnings.Add($hw) }
        $hashClauses = [System.Collections.Generic.List[string]]::new()
        foreach ($hk in @('sha256', 'sha1', 'md5')) {
            if ($metaHashes.Hashes[$hk].Count -gt 0) {
                $hashClauses.Add("$($hk.ToUpperInvariant()) in~ (" + ((@($metaHashes.Hashes[$hk]) | ForEach-Object { "'$_'" }) -join ', ') + ')')
            }
        }
        if ($hashClauses.Count -gt 0) {
            if ($isXdr) {
                $hashExpr = $hashClauses -join ' or '
                $whereExpr = if ($whereExpr) { "($hashExpr) or ($whereExpr)" } else { $hashExpr }
            }
            else {
                $ruleWarnings.Add("YARA meta file hashes are not matched in SecurityEvent or Event because they have no file hash columns; use the DefenderXDR target or import the hashes as Threat Intelligence.")
            }
        }
        if ($metaHashes.Hashes['sha512'].Count -gt 0) {
            $how = if ($ExtractThreatIntel) { 'were extracted as' } else { 'can be extracted as' }
            $ruleWarnings.Add("YARA meta SHA-512 hash(es) $how STIX 2.1 Threat Intelligence indicators, but Defender XDR/Sentinel log tables do not carry a SHA512 column; pair with TI matching or SHA-256 hashes.")
        }
        if (-not $whereExpr) {
            $whereExpr = 'false'
            $ruleWarnings.Add("YARA rule '$ruleName' has no text, regex or file hash content that KQL can match, so the converted query never returns results. Add telemetry strings or hashes before deploying it.")
        }
        $kql = "// Converted from YARA rule: $ruleName`n$($events.Source)`n| where $whereExpr`n$($events.Columns)"

        $tactics = [System.Collections.Generic.List[string]]::new(); $techs = [System.Collections.Generic.List[string]]::new(); $subTechs = [System.Collections.Generic.List[string]]::new()
        $attackText = @(foreach ($e in $metaEntries) { if ($e.Key -match 'mitre|technique|attack') { $e.Value } }) + $pr.Tags
        foreach ($m in [Regex]::Matches(($attackText -join ' '), '(?<![A-Za-z0-9])[Tt](\d{4})(?!\d)(?:\.(\d{3})(?!\d))?')) {
            $technique = "T$($m.Groups[1].Value)"
            if (-not $techs.Contains($technique)) { $techs.Add($technique) }
            if ($m.Groups[2].Success -and -not $subTechs.Contains("$technique.$($m.Groups[2].Value)")) { $subTechs.Add("$technique.$($m.Groups[2].Value)") }
        }
        foreach ($e in @($metaEntries | Where-Object { $_.Key -like '*tactic*' })) {
            foreach ($raw in @($e.Value -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                $tactic = $script:DroverSigmaTacticMap[($raw -replace '[_ -]', '').ToLowerInvariant()]
                if (-not $tactic) { $ruleWarnings.Add("YARA meta '$($e.Key)' contains unrecognised MITRE tactic '$raw'; skipped.") }
                elseif (-not $tactics.Contains($tactic)) { $tactics.Add($tactic) }
            }
        }
        if ($tactics.Count -eq 0) { $tactics.Add('Execution') }
        $disp = if ($NamePrefix) { "$NamePrefix$ruleName" } else { "[YARA] $ruleName" }
        $formerName = if ($NamePrefix) { $disp } else { $ruleName }
        $description = if ($meta['description']) { $meta['description'] } else { "Telemetry detection mapped from YARA rule '$ruleName'." }
        if ($meta['author']) { $description += " | Author: $($meta['author'])" }

        if ($OutputKind -ieq 'HuntingQuery') {
            $huntingQueries.Add([PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = ''
                # The names earlier releases of this module gave it, newest first
                FormerIds   = @("drover-hunt-$((Get-DroverDeterministicGuid "hunting:$formerName").ToString('N'))"; (Get-DroverDeterministicGuid "hunt:$formerName").ToString('D'))
                DisplayName = $disp
                Category    = 'Hunting Queries'
                Description = $description
                Query       = $kql
                Tactics     = $tactics.ToArray()
                Techniques  = $techs.ToArray()
                Author      = [string]$meta['author']
                Warnings    = $ruleWarnings.ToArray()
                SourcePath  = $SourcePath
            })
        }
        else {
            $ar = New-DroverAnalyticRuleObject `
                -Id (Get-DroverDeterministicGuid "yara:$ruleName").ToString('D') `
                -DisplayName $disp `
                -Description $description `
                -Severity (Get-DroverForeignSeverity (Get-DroverCoalesce $meta['severity'] (Get-DroverCoalesce $meta['threat_level'] 'High'))) `
                -Enabled $Enabled `
                -Query $kql `
                -QueryFrequency (ConvertTo-DroverIsoDuration $QueryFrequency 'PT1H') `
                -QueryPeriod (ConvertTo-DroverIsoDuration $QueryPeriod 'PT1H') `
                -Tactics $tactics.ToArray() `
                -Techniques $techs.ToArray() `
                -SubTechniques $subTechs.ToArray() `
                -EntityMappings $events.Entities `
                -SourceFormat 'Yara' `
                -SourcePath $SourcePath
            $ar.Warnings = $ruleWarnings.ToArray()
            # The IDs earlier releases of this module gave it, newest first
            $ar | Add-Member -MemberType NoteProperty -Name 'FormerIds' -Value @(foreach ($seed in 'analytic-rule', 'analytic') { (Get-DroverDeterministicGuid "${seed}:$formerName").ToString('D') })
            $analyticRules.Add($ar)
        }

        if ($ExtractThreatIntel) {
            $stixAlgo = @{ sha512 = 'SHA-512'; sha256 = 'SHA-256'; sha1 = 'SHA-1'; md5 = 'MD5' }
            $hashConfidence = @{ sha512 = 85; sha256 = 85; sha1 = 80; md5 = 75 }
            foreach ($hashKind in $metaHashes.Hashes.Keys) {
                foreach ($hVal in $metaHashes.Hashes[$hashKind]) {
                    $pat = "[file:hashes.'$($stixAlgo[$hashKind])' = '$hVal']"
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
                        Confidence    = $hashConfidence[$hashKind]
                        ValidFrom     = $now
                        ValidUntil    = $now.AddDays(90)
                        Revoked       = $false
                        Labels        = @(@($pr.Tags) + 'yara' + $ruleName | Select-Object -Unique)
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

function ConvertTo-DroverUtcTime {
    <# Reads a date from JSON or CSV as UTC, or returns $null. PowerShell 7 turns JSON dates into local DateTime values, so text parsing alone loses the offset. #>
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) { $Value = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return [DateTimeOffset]::new($Value.ToUniversalTime())
    }
    $parsed = [DateTimeOffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
    if ([DateTimeOffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    return $null
}

function Get-DroverMispAttributes {
    <# Finds attributes in a single-event export, a REST search response ({"response": [{"Event": ...}]}) or a plain array of events. #>
    param([object]$Node)
    if ($Node -is [System.Collections.IDictionary]) {
        if ($Node.Contains('response')) { Get-DroverMispAttributes $Node['response']; return }
        if ($Node.Contains('Event')) { Get-DroverMispAttributes $Node['Event']; return }
        $info = if ($Node['info']) { [string]$Node['info'] } else { 'MISP Event' }
        $attributes = @($Node['Attribute']) + @(foreach ($o in @($Node['Object'])) { if ($o -is [System.Collections.IDictionary]) { $o['Attribute'] } })
        foreach ($a in $attributes) { if ($a -is [System.Collections.IDictionary]) { $a['_event'] = $info; $a } }
    }
    elseif ($Node -is [System.Collections.IEnumerable] -and -not ($Node -is [string])) { foreach ($n in $Node) { Get-DroverMispAttributes $n } }
}

function Remove-DroverIndicatorPort {
    <# Reduces 203.0.113.7:8080 and [2001:db8::1]:443 to the address, which is what log tables can match. #>
    param([string]$Value)
    if ($Value -match '^((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}$' -or $Value -match '^\[([0-9A-Fa-f:.]+)\](?::\d{1,5})?$') { return $Matches[1] }
    return $Value
}

function Convert-DroverRefangIndicator {
    param([string]$Raw)
    $v = $Raw.Trim()
    $v = $v -replace '(?i)^hxxps\[:\]//', 'https://'
    $v = $v -replace '(?i)^hxxp\[:\]//', 'http://'
    $v = $v -replace '(?i)^hxxps://', 'https://'
    $v = $v -replace '(?i)^hxxp://', 'http://'
    $v = $v -replace '(?i)\[dot\]', '.'
    $v = $v -replace '(?i)\[at\]', '@'
    $v = $v.Replace('[.]', '.').Replace('(.)', '.').Replace('{.}', '.').Replace('[:]', ':').Replace('[://]', '://').Replace('[@]', '@')
    return $v.Trim()
}

# Endings that make a value a file name, as in the CLI. Not 'pl': Perl scripts are rare in feeds, and Polish domains are not
$script:DroverFileNamePattern = '\.(exe|dll|sys|bat|cmd|ps1|vbs|js|hta|scr|msi|msp|jar|apk|elf|bin|sh|py|rb|doc|docx|docm|xls|xlsx|xlsm|ppt|pptx|pdf|rtf|zip|rar|7z|tar|gz|iso|img|lnk|cab|vhd|vhdx|txt|log|cfg|ini|yaml|yml|json|xml)$'

function Test-DroverEmptyFeed {
    <#
    Whether a file without indicators is a feed that has been emptied, rather than something Drover could not read, such as an error
    page saved in its place. Only the first may lead to revocations.
    #>
    param([string]$Content, [string]$Path)
    $text = $Content.Trim().Trim([char]0xFEFF).Trim()
    if (-not $text) { return $true }
    if ($text[0] -in '{', '[') {
        try { $doc = ConvertFrom-DroverJson $text } catch { return $false }
        $known = { param($Node) $Node -is [System.Collections.IDictionary] -and ($Node.Count -eq 0 -or @($Node.Keys | Where-Object { $_ -cin 'objects', 'indicators', 'Event', 'response', 'Attribute', 'pattern', 'to_ids' -or ($_ -ceq 'id' -and "$($Node[$_])" -like '*--*') }).Count -gt 0) }
        return @(@($doc) | Where-Object { $null -ne $_ -and -not (& $known $_) }).Count -eq 0
    }
    $lines = @($text.Split("`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') -and -not $_.StartsWith('//') })
    $isCsv = $Path -like '*.csv' -or $text -match '(?m)^indicator,'
    return $lines.Count -le $(if ($isCsv) { 1 } else { 0 })
}

function Resolve-DroverIndicatorPattern {
    # -AllowFilenames takes anything left over as a file name, and -KnownFilenames only what ends like one
    param([string]$RawValue, [string]$Hint = $null, [bool]$AllowFilenames = $false, [bool]$KnownFilenames = $false)
    $val = Convert-DroverRefangIndicator $RawValue
    $h = if ($Hint) { $Hint.Trim().ToLowerInvariant() } else { '' }
    $esc = $val.Replace('\', '\\').Replace("'", "\'")

    if ($h -in 'ipv4', 'ip' -or ($val -match '^(\d{1,3}\.){3}\d{1,3}$')) {
        $octets = $val.Split('.')
        if ($octets.Length -eq 4 -and -not ($octets | Where-Object { ($_.Length -gt 1 -and $_.StartsWith('0')) -or [int]$_ -gt 255 })) {
            return @{ Kind = 'ipv4'; Value = $val; Pattern = "[ipv4-addr:value = '$val']" }
        }
    }
    if ($val -match '^[0-9a-fA-F:.]+$' -and $val.Contains(':') -and -not $val.Contains('%')) {
        $ipObj = $null
        if ([System.Net.IPAddress]::TryParse($val, [ref]$ipObj) -and $ipObj.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return @{ Kind = 'ipv6'; Value = $val; Pattern = "[ipv6-addr:value = '$val']" }
        }
    }
    if ($val.IndexOf('/') -gt 0 -and (Test-DroverValidCidr $val)) {
        $cidrType = if ($val.IndexOf(':') -ge 0) { 'ipv6-addr' } else { 'ipv4-addr' }
        return @{ Kind = 'cidr'; Value = $val; Pattern = "[${cidrType}:value = '$esc']" }
    }
    if ($h -eq 'url' -or $val -match '^https?://') {
        return @{ Kind = 'url'; Value = $val; Pattern = "[url:value = '$esc']" }
    }
    if ($h -in 'sha512', 'sha-512', 'file:sha512' -or ($h -eq '' -and $val -match '^[0-9a-fA-F]{128}$')) {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'sha512'; Value = $lv; Pattern = "[file:hashes.'SHA-512' = '$lv']" }
    }
    if ($h -in 'sha256', 'sha-256', 'file:sha256' -or ($h -eq '' -and $val -match '^[0-9a-fA-F]{64}$')) {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'sha256'; Value = $lv; Pattern = "[file:hashes.'SHA-256' = '$lv']" }
    }
    if ($h -in 'sha1', 'sha-1', 'file:sha1' -or ($h -eq '' -and $val -match '^[0-9a-fA-F]{40}$')) {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'sha1'; Value = $lv; Pattern = "[file:hashes.'SHA-1' = '$lv']" }
    }
    if ($h -in 'md5', 'file:md5' -or ($h -eq '' -and $val -match '^[0-9a-fA-F]{32}$')) {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'md5'; Value = $lv; Pattern = "[file:hashes.'MD5' = '$lv']" }
    }
    if ($h -in 'filename', 'file', 'file:name') {
        return @{ Kind = 'filename'; Value = $val; Pattern = "[file:name = '$esc']" }
    }
    if ($h -eq 'domain' -or ($val -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9](?:[A-Za-z0-9-]{0,57}[A-Za-z0-9])?)$' -and $val -notmatch $script:DroverFileNamePattern)) {
        $lv = $val.ToLowerInvariant()
        return @{ Kind = 'domain'; Value = $lv; Pattern = "[domain-name:value = '$lv']" }
    }
    if ($h -eq 'email' -or $val -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        return @{ Kind = 'email'; Value = $val.ToLowerInvariant(); Pattern = "[email-addr:value = '$($val.ToLowerInvariant())']" }
    }
    if ($AllowFilenames -or ($KnownFilenames -and $val -match $script:DroverFileNamePattern -and $val -match '^[^\\/:*?"<>|]+$')) {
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
        [bool]$AllowFilenames = $false,
        [bool]$KnownFilenames = $false,
        [System.Collections.Generic.List[string]]$Warnings = $null
    )

    if ([string]::IsNullOrWhiteSpace($FeedName)) { $FeedName = $Source }
    $effFmt = $Format
    if ($effFmt -ieq 'Auto') {
        if ($SourcePath -and $SourcePath.EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)) { $effFmt = 'Csv' }
        elseif ($Content.TrimStart().StartsWith('{') -or $Content.TrimStart().StartsWith('[')) { $effFmt = 'Stix' }
        elseif ($Content -match '(?m)^indicator,') { $effFmt = 'Csv' }
        else { $effFmt = 'Txt' }
    }

    $rawList = [System.Collections.Generic.List[object]]::new()
    $now = [DateTimeOffset]::UtcNow
    $skipped = [System.Collections.Generic.List[int]]::new()
    $number = 0

    if ($effFmt -ieq 'Csv') {
        $normCsv = $Content -replace "`r`n", "`n" -replace "`r", "`n"
        $rows = @($normCsv | ConvertFrom-Csv)
        $valueColumns = @('indicator', 'value', 'ioc', 'observable', 'ip', 'domain', 'hash', 'url')
        $columns = @((@($normCsv.Trim([char]0xFEFF, ' ', "`n").Split("`n"))[0]).Split(',') | ForEach-Object { $_.Trim().Trim('"') })
        if (@($columns | Where-Object { $valueColumns -contains $_ }).Count -eq 0 -and ($rows.Count -gt 0 -or $columns.Count -eq 1) -and $normCsv.Trim()) {
            # An empty result here would look like a feed that was cleared
            throw (Protect-DroverLogText "Threat intelligence CSV has no indicator column. Expected a comma-separated header with one of: $($valueColumns -join ', '). The first row has $(@($columns).Count) cell(s) and none of those names.")
        }
        foreach ($r in $rows) {
            $val = [string](Get-DroverDictValue $r $valueColumns '')
            if ([string]::IsNullOrWhiteSpace($val)) { continue }
            $typeHint = [string](Get-DroverDictValue $r @('type', 'indicator_type', 'kind') '')
            $resolved = Resolve-DroverIndicatorPattern -RawValue $val -Hint $typeHint -AllowFilenames $AllowFilenames -KnownFilenames $KnownFilenames
            if (-not $resolved) { $skipped.Add(0); continue }
            $rawConf = [string](Get-DroverDictValue $r @('confidence') '')
            $parsedConf = 0
            $conf = if (-not [string]::IsNullOrWhiteSpace($rawConf) -and [int]::TryParse($rawConf.Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedConf)) { $parsedConf } else { $Confidence }
            $tlp = ([string](Get-DroverDictValue $r @('tlp', 'tlpLevel', 'tlp_level') '')).Trim()
            if (-not $tlp) { $tlp = $TlpLevel }
            $desc = ([string](Get-DroverDictValue $r @('description', 'comment', 'notes') '')).Trim()
            if (-not $desc) { $desc = "Imported $($resolved.Kind) indicator from $Source" }
            $title = ([string](Get-DroverDictValue $r @('name', 'title') '')).Trim()
            $vfRaw = [string](Get-DroverDictValue $r @('valid_from', 'validFrom') '')
            $vfParsed = [DateTimeOffset]::MinValue
            $vf = if ($vfRaw -and [DateTimeOffset]::TryParse($vfRaw, [System.Globalization.CultureInfo]::InvariantCulture, ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$vfParsed)) { $vfParsed } else { $now }
            $vuRaw = [string](Get-DroverDictValue $r @('valid_until', 'validUntil') '')
            $vuParsed = [DateTimeOffset]::MinValue
            $vu = if ($vuRaw -and [DateTimeOffset]::TryParse($vuRaw, [System.Globalization.CultureInfo]::InvariantCulture, ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$vuParsed)) { $vuParsed } else { $vf.AddDays($ValidDays) }
            $rowRevoked = ConvertTo-DroverBool (Get-DroverDictValue $r @('revoked')) $false
            $rowTags = [string](Get-DroverDictValue $r @('tags', 'labels') '')
            $allLabels = @($Labels) + @($rowTags -split '[;|,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

            $rawList.Add([PSCustomObject]@{
                PSTypeName    = 'Drover.ThreatIntelIndicator'
                StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                IndicatorKind = $resolved.Kind
                RawValue      = $resolved.Value
                Pattern       = $resolved.Pattern
                Name          = if ($title) { $title } else { $resolved.Value }
                Description   = $desc
                Source        = $Source
                FeedName      = (Get-DroverCoalesce $FeedName $Source)
                TlpLevel      = $tlp.ToUpperInvariant()
                Confidence    = $conf
                ValidFrom     = $vf
                ValidUntil    = $vu
                Revoked       = $rowRevoked
                Labels        = @($allLabels | Select-Object -Unique)
                SourcePath    = $SourcePath
            })
        }
    }
    elseif ($effFmt -ieq 'Stix' -or $effFmt -ieq 'Misp') {
        try {
            $doc = ConvertFrom-DroverJson $Content
        }
        catch {
            $pathNote = if ($SourcePath) { " in '$SourcePath'" } else { '' }
            throw (Protect-DroverLogText "Invalid $effFmt JSON${pathNote}: $($_.Exception.Message)")
        }
        $objs = [System.Collections.Generic.List[object]]::new()
        if ($doc -is [System.Collections.IDictionary]) {
            if ($doc.Contains('objects') -and $null -ne $doc['objects']) { foreach ($x in @($doc['objects'])) { $objs.Add($x) } }
            elseif ($doc.Contains('indicators') -and $null -ne $doc['indicators']) { foreach ($x in @($doc['indicators'])) { $objs.Add($x) } }
            elseif ($doc.Contains('Event') -or $doc.Contains('response') -or $doc.Contains('Attribute')) { foreach ($x in @(Get-DroverMispAttributes $doc)) { $objs.Add($x) } }
            else { $objs.Add($doc) }
        }
        elseif ($doc -is [System.Collections.IEnumerable] -and -not ($doc -is [string])) {
            foreach ($x in @($doc)) {
                if ($x -is [System.Collections.IDictionary] -and ($x.Contains('Event') -or $x.Contains('Attribute'))) { foreach ($at in @(Get-DroverMispAttributes $x)) { $objs.Add($at) } }
                else { $objs.Add($x) }
            }
        }
        # domain|ip carries two indicators; the other composite types carry one worth matching
        $objs = @(foreach ($o in $objs) {
            if ($o -is [System.Collections.IDictionary] -and [string]$o['type'] -ieq 'domain|ip' -and ([string]$o['value']).Contains('|')) {
                $pair = ([string]$o['value']).Split([char[]]@('|'), 2)
                foreach ($part in @{ type = 'domain'; value = $pair[0] }, @{ type = 'ip'; value = $pair[1] }) {
                    $copy = @{}; foreach ($k in $o.Keys) { $copy[$k] = $o[$k] }
                    $copy['type'] = $part.type; $copy['value'] = $part.value
                    $copy
                }
            }
            else { $o }
        })
        foreach ($o in $objs) {
            if (-not ($o -is [System.Collections.IDictionary])) { continue }
            if ($o.Contains('pattern') -and -not [string]::IsNullOrWhiteSpace([string]$o['pattern'])) {
                if ($o.Contains('type') -and -not [string]::IsNullOrWhiteSpace([string]$o['type']) -and [string]$o['type'] -ine 'indicator') { continue }
                $pat = [string]$o['pattern']
                $stixId = if ($o.Contains('id') -and ([string]$o['id']).Trim() -match '^indicator--[0-9a-fA-F-]{36}$') { ([string]$o['id']).Trim() } else { "indicator--$((Get-DroverDeterministicGuid "stix:$pat").ToString('D'))" }
                $vf = ConvertTo-DroverUtcTime $o['valid_from']
                if (-not $vf) { $vf = $now }
                $vu = ConvertTo-DroverUtcTime $o['valid_until']
                if (-not $vu) { $vu = $vf.AddDays($ValidDays) }
                $rawConfVal = if ($o.Contains('confidence') -and $null -ne $o['confidence']) { [string]$o['confidence'] } else { '' }
                $parsedConf = 0
                $effConf = if (-not [string]::IsNullOrWhiteSpace($rawConfVal) -and [int]::TryParse($rawConfVal.Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedConf)) { $parsedConf } else { $Confidence }
                $stixMarkings = if ($o.Contains('object_marking_refs')) { $o['object_marking_refs'] } else { $null }
                $resolvedTlp = Resolve-DroverTlpFromMarkingRefs $stixMarkings
                $effTlp = if ($resolvedTlp) { $resolvedTlp } else { $TlpLevel.ToUpperInvariant() }
                $rawList.Add([PSCustomObject]@{
                    PSTypeName    = 'Drover.ThreatIntelIndicator'
                    StixId        = $stixId
                    IndicatorKind = 'stix'
                    RawValue      = [string](Get-DroverCoalesce $(if ($o.Contains('name')) { $o['name'] } else { $null }) $pat)
                    Pattern       = $pat
                    Name          = [string](Get-DroverCoalesce $(if ($o.Contains('name')) { $o['name'] } else { $null }) $pat)
                    Description   = [string](Get-DroverCoalesce $(if ($o.Contains('description')) { $o['description'] } else { $null }) '')
                    Source        = $Source
                    FeedName      = (Get-DroverCoalesce $FeedName $Source)
                    TlpLevel      = $effTlp
                    Confidence    = $effConf
                    ValidFrom     = $vf
                    ValidUntil    = $vu
                    Revoked       = (ConvertTo-DroverBool $(if ($o.Contains('revoked')) { $o['revoked'] } else { $null }) $false)
                    Labels        = @(@(ConvertTo-DroverStringList $o['labels'] | ForEach-Object { $_ }) + @($Labels) | Where-Object { $_ } | Select-Object -Unique)
                    PatternType   = if ($o['pattern_type']) { [string]$o['pattern_type'] } else { 'stix' }
                    IndicatorTypes = @(ConvertTo-DroverStringList $o['indicator_types'] | ForEach-Object { $_ })
                    ObjectMarkingRefs = @(ConvertTo-DroverStringList $stixMarkings | ForEach-Object { $_ })
                    Created       = ConvertTo-DroverUtcTime $o['created']
                    Modified      = ConvertTo-DroverUtcTime $o['modified']
                    SourcePath    = $SourcePath
                })
            }
            elseif ($o.Contains('value') -and -not [string]::IsNullOrWhiteSpace([string]$o['value'])) {
                if ($o.Contains('to_ids') -and $null -ne $o['to_ids'] -and -not (ConvertTo-DroverBool $o['to_ids'] $true)) { continue }
                $mVal = [string]$o['value']
                $mType = if ($o.Contains('type') -and $null -ne $o['type']) { [string]$o['type'] } else { '' }
                if ($mVal.Contains('|') -and $mType.Contains('|')) {
                    $vp = $mVal.Split([char[]]@('|'), 2); $tp = $mType.Split([char[]]@('|'), 2)
                    if ($tp[1] -ieq 'port') { $mVal = $vp[0]; $mType = $tp[0] } else { $mVal = $vp[1]; $mType = $tp[1] }
                }
                $mHint = switch ($mType.Trim().ToLowerInvariant()) {
                    'domain'    { 'domain' }
                    'hostname'  { 'domain' }
                    'url'       { 'url' }
                    'uri'       { 'url' }
                    'md5'       { 'md5' }
                    'sha1'      { 'sha1' }
                    'sha256'    { 'sha256' }
                    'sha512'    { 'sha512' }
                    'filename'  { 'filename' }
                    'email-src' { 'email' }
                    'email-dst' { 'email' }
                    default     { $null }
                }
                $resolved = Resolve-DroverIndicatorPattern -RawValue $mVal -Hint $mHint -AllowFilenames $AllowFilenames -KnownFilenames $KnownFilenames
                if ($resolved) {
                    $mEvent = [string]$o['_event']
                    $mComment = [string]$o['comment']
                    $rawList.Add([PSCustomObject]@{
                        PSTypeName    = 'Drover.ThreatIntelIndicator'
                        StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                        IndicatorKind = $resolved.Kind
                        RawValue      = $resolved.Value
                        Pattern       = $resolved.Pattern
                        Name          = if ($mEvent) { "${mEvent}: $($resolved.Value)" } else { $resolved.Value }
                        Description   = if ($mEvent -and $mComment) { "$mEvent - $mComment" } elseif ($mEvent) { $mEvent } else { $mComment }
                        Source        = $Source
                        FeedName      = (Get-DroverCoalesce $FeedName $Source)
                        TlpLevel      = $TlpLevel.ToUpperInvariant()
                        Confidence    = $Confidence
                        ValidFrom     = $now
                        ValidUntil    = $now.AddDays($ValidDays)
                        Revoked       = $false
                        Labels        = @(@($Labels) + 'misp' | Where-Object { $_ } | Select-Object -Unique)
                        SourcePath    = $SourcePath
                    })
                }
            }
        }
    }
    else {
        foreach ($line in (($Content -replace "`r`n", "`n" -replace "`r", "`n").Split("`n"))) {
            $number++
            $stripped = ($line -replace '\s+#.*$', '').Trim()
            if ([string]::IsNullOrWhiteSpace($stripped) -or $stripped.StartsWith('#') -or $stripped.StartsWith('//')) { continue }
            $comment = if ($line -match '\s#(.*)$') { $Matches[1].Trim() } else { '' }
            $resolved = Resolve-DroverIndicatorPattern -RawValue (Remove-DroverIndicatorPort (Convert-DroverRefangIndicator $stripped)) -AllowFilenames $AllowFilenames -KnownFilenames $KnownFilenames
            if (-not $resolved) { $skipped.Add($number); continue }
            $rawList.Add([PSCustomObject]@{
                PSTypeName    = 'Drover.ThreatIntelIndicator'
                StixId        = "indicator--$((Get-DroverDeterministicGuid "stix:$($resolved.Pattern)").ToString('D'))"
                IndicatorKind = $resolved.Kind
                RawValue      = $resolved.Value
                Pattern       = $resolved.Pattern
                Name          = $resolved.Value
                Description   = if ($comment) { $comment } else { "Imported $($resolved.Kind) indicator from $Source" }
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

    if ($skipped.Count -gt 0) {
        # Says which lines were skipped, not what is on them: they may be indicators that must not reach a log
        $where = if ($effFmt -ieq 'Csv') { '' } else { ": line $(@($skipped | Select-Object -First 10 -Wait) -join ', ')$(if ($skipped.Count -gt 10) { ', ...' })" }
        $note = "Skipped $($skipped.Count) threat intelligence $(if ($effFmt -ieq 'Csv') { 'row' } else { 'line' })(s) from '$Source' that are not an IP, CIDR, domain, URL, hash$(if ($KnownFilenames) { ', email or file name' } else { ' or email' })$where."
        if ($null -ne $Warnings) { $Warnings.Add($note) } else { Write-DroverWarning $note }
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
