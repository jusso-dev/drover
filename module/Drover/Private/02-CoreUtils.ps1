# Core deterministic utilities, normalization, globbing, and model constructors

$script:DroverVersion = '0.3.0'

function Get-DroverCoalesce {
    param([object]$Value, [object]$Fallback)
    if ($null -ne $Value) { return $Value }
    return $Fallback
}

function Get-DroverSha256Bytes {
    param([byte[]]$Bytes)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return $sha.ComputeHash($Bytes) }
    finally { $sha.Dispose() }
}

function Get-DroverDeterministicGuid {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InputString)

    $normalized = "drover:sentinel:$($InputString.Trim().ToLowerInvariant())"
    $utf8 = [System.Text.Encoding]::UTF8.GetBytes($normalized)
    $hash = Get-DroverSha256Bytes $utf8
    $bytes = [byte[]]::new(16)
    [Array]::Copy($hash, 0, $bytes, 0, 16)
    $bytes[6] = [byte](($bytes[6] -band 0x0F) -bor 0x50)
    $bytes[8] = [byte](($bytes[8] -band 0x3F) -bor 0x80)
    # Convert big-endian RFC 4122 fields into .NET Guid constructor byte order (works on PS 5.1 + PS 7+)
    if ([BitConverter]::IsLittleEndian) {
        $t = $bytes[0]; $bytes[0] = $bytes[3]; $bytes[3] = $t
        $t = $bytes[1]; $bytes[1] = $bytes[2]; $bytes[2] = $t
        $t = $bytes[4]; $bytes[4] = $bytes[5]; $bytes[5] = $t
        $t = $bytes[6]; $bytes[6] = $bytes[7]; $bytes[7] = $t
    }
    return [Guid]::new($bytes)
}

function Get-DroverSha256Hex {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $hash = Get-DroverSha256Bytes $bytes
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function Get-DroverBytesSha256Hex {
    param([byte[]]$Bytes)
    $hash = Get-DroverSha256Bytes $Bytes
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function ConvertFrom-DroverJson {
    param([Parameter(Mandatory)][string]$Json)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return ($Json | ConvertFrom-Json -AsHashtable -Depth 64)
    }
    Add-Type -AssemblyName System.Web.Extensions -ErrorAction SilentlyContinue
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 100
    return $ser.DeserializeObject($Json)
}

function ConvertFrom-DroverJsonObject {
    param([Parameter(Mandatory)][string]$Json)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return ($Json | ConvertFrom-Json -Depth 64)
    }
    return ($Json | ConvertFrom-Json)
}

function Get-DroverRelativePath {
    param([string]$BasePath, [string]$TargetPath)
    $baseFull = [System.IO.Path]::GetFullPath($BasePath).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $targetFull = [System.IO.Path]::GetFullPath($TargetPath)
    if ($targetFull.TrimEnd('\', '/') -ieq $baseFull.TrimEnd('\', '/')) { return '.' }
    $baseUri = [Uri]::new($baseFull)
    $targetUri = [Uri]::new($targetFull)
    return [Uri]::UnescapeDataString($baseUri.MakeRelativeUri($targetUri).ToString())
}

function Get-DroverDictValue {
    param(
        [object]$Dict,
        [string[]]$Keys,
        [object]$Default = $null
    )
    if ($null -eq $Dict) { return $Default }
    if ($Dict -is [System.Collections.IDictionary]) {
        foreach ($want in $Keys) {
            foreach ($k in $Dict.Keys) {
                if ([string]::Equals([string]$k, $want, [StringComparison]::OrdinalIgnoreCase)) {
                    return $Dict[$k]
                }
            }
        }
        return $Default
    }
    foreach ($want in $Keys) {
        $prop = $Dict.PSObject.Properties | Where-Object { $_.Name -ieq $want } | Select-Object -First 1
        if ($prop) { return $prop.Value }
    }
    return $Default
}

function ConvertTo-DroverStringList {
    param([object]$Value)
    $out = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Value) { return ,$out.ToArray() }
    if ($Value -is [string]) {
        if (-not [string]::IsNullOrWhiteSpace($Value)) { $out.Add($Value.Trim()) }
        return ,$out.ToArray()
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) {
            if ($null -ne $item -and -not [string]::IsNullOrWhiteSpace([string]$item)) {
                $out.Add(([string]$item).Trim())
            }
        }
    }
    return ,$out.ToArray()
}

function Normalize-DroverSeverity {
    param([string]$Severity)
    if ([string]::IsNullOrWhiteSpace($Severity)) { return 'Medium' }
    switch ($Severity.Trim().ToLowerInvariant()) {
        'high'          { return 'High' }
        'critical'      { return 'High' }
        'medium'        { return 'Medium' }
        'low'           { return 'Low' }
        'informational' { return 'Informational' }
        'info'          { return 'Informational' }
        default         { return $Severity.Trim() }
    }
}

function Normalize-DroverTriggerOperator {
    param([string]$Operator)
    if ([string]::IsNullOrWhiteSpace($Operator)) { return 'GreaterThan' }
    switch ($Operator.Trim().ToLowerInvariant()) {
        'gt'          { return 'GreaterThan' }
        'greaterthan' { return 'GreaterThan' }
        'lt'          { return 'LessThan' }
        'lessthan'    { return 'LessThan' }
        'eq'          { return 'Equal' }
        'equal'       { return 'Equal' }
        'ne'          { return 'NotEqual' }
        'notequal'    { return 'NotEqual' }
        default       { return $Operator.Trim() }
    }
}

function ConvertTo-DroverIsoDuration {
    param(
        [string]$Value,
        [string]$Default = 'PT1H'
    )
    if ([string]::IsNullOrWhiteSpace($Value)) { return $Default }
    $v = $Value.Trim()
    if ($v -match '^P') { return $v.ToUpperInvariant() }
    if ($v -match '^(\d+)\s*([smhdSMHD])$') {
        $n = [int]$Matches[1]
        switch ($Matches[2].ToLowerInvariant()) {
            's' { return "PT${n}S" }
            'm' { return "PT${n}M" }
            'h' { return "PT${n}H" }
            'd' { return "P${n}D" }
        }
    }
    return $v
}

function TryParse-DroverIsoDuration {
    param([string]$Value, [ref]$TimeSpan)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    try {
        $TimeSpan.Value = [System.Xml.XmlConvert]::ToTimeSpan($Value.Trim())
        return $true
    }
    catch {
        return $false
    }
}

function Resolve-DroverPath {
    param([string]$Path, [string]$BaseDir = (Get-Location).ProviderPath)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $BaseDir }
    if ([System.IO.Path]::IsPathRooted($Path)) { return [System.IO.Path]::GetFullPath($Path) }
    return [System.IO.Path]::GetFullPath((Join-Path $BaseDir $Path))
}

function Resolve-DroverFiles {
    [CmdletBinding()]
    param(
        [string]$BaseDir,
        [string[]]$Patterns,
        [string[]]$Extensions = @()
    )

    $results = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($rawPattern in $Patterns) {
        if ([string]::IsNullOrWhiteSpace($rawPattern)) { continue }
        $pat = $rawPattern.Trim()
        $fullPat = if ([System.IO.Path]::IsPathRooted($pat)) { $pat } else { Join-Path $BaseDir $pat }

        if ($pat.IndexOfAny([char[]]@('*', '?')) -ge 0) {
            # Glob resolution supporting *, ?, and ** across segments
            $normPat = $fullPat.Replace('\', '/')
            $segments = $normPat.Split('/')
            $rootEnd = 0
            for ($i = 0; $i -lt $segments.Length; $i++) {
                if ($segments[$i].IndexOfAny([char[]]@('*', '?')) -ge 0) { break }
                $rootEnd = $i + 1
            }
            $searchRoot = if ($rootEnd -gt 0) {
                $joined = ($segments[0..($rootEnd - 1)] -join [System.IO.Path]::DirectorySeparatorChar)
                if ([string]::IsNullOrEmpty($joined)) { [System.IO.Path]::DirectorySeparatorChar.ToString() } else { $joined }
            } else { $BaseDir }

            if (-not (Test-Path -LiteralPath $searchRoot)) { continue }

            $relGlob = ($segments[$rootEnd..($segments.Length - 1)] -join '/')
            $regexPat = '^' + [Regex]::Escape($relGlob)
            $regexPat = $regexPat.Replace('\*\*/', '(?:.+/)?').Replace('\*\*', '.*').Replace('\*', '[^/]*').Replace('\?', '[^/]') + '$'
            $rx = [Regex]::new($regexPat, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

            $rootFull = [System.IO.Path]::GetFullPath($searchRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar, '/')
            foreach ($f in (Get-ChildItem -LiteralPath $rootFull -Recurse -File -ErrorAction SilentlyContinue)) {
                $rel = $f.FullName.Substring($rootFull.Length).TrimStart([System.IO.Path]::DirectorySeparatorChar, '/').Replace('\', '/')
                if ($rx.IsMatch($rel)) {
                    if ($Extensions.Count -eq 0 -or ($Extensions -contains $f.Extension.ToLowerInvariant())) {
                        if ($seen.Add($f.FullName)) { $results.Add($f.FullName) }
                    }
                }
            }
        }
        elseif (Test-Path -LiteralPath $fullPat -PathType Leaf) {
            $fp = [System.IO.Path]::GetFullPath($fullPat)
            if ($seen.Add($fp)) { $results.Add($fp) }
        }
        elseif (Test-Path -LiteralPath $fullPat -PathType Container) {
            foreach ($f in (Get-ChildItem -LiteralPath $fullPat -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)) {
                if ($Extensions.Count -eq 0 -or ($Extensions -contains $f.Extension.ToLowerInvariant())) {
                    if ($seen.Add($f.FullName)) { $results.Add($f.FullName) }
                }
            }
        }
    }

    return ,$results.ToArray()
}

function Resolve-DroverRuleId {
    param([object]$Rule)
    if ($null -eq $Rule) { return '' }
    $id = Get-DroverDictValue $Rule @('Id')
    if (-not [string]::IsNullOrWhiteSpace([string]$id)) { return ([string]$id).Trim() }
    $name = [string](Get-DroverDictValue $Rule @('DisplayName', 'Name') '')
    return (Get-DroverDeterministicGuid "analytic:$name").ToString('D')
}

function Resolve-DroverSearchId {
    param([object]$Item, [string]$Prefix = 'hunt')
    $id = Get-DroverDictValue $Item @('Id')
    if (-not [string]::IsNullOrWhiteSpace([string]$id)) { return ([string]$id).Trim() }
    $name = [string](Get-DroverDictValue $Item @('FunctionAlias', 'DisplayName', 'Name') '')
    return (Get-DroverDeterministicGuid "${Prefix}:${name}").ToString('D')
}

function Resolve-DroverWorkbookId {
    param([object]$Workbook)
    $id = Get-DroverDictValue $Workbook @('Id')
    if (-not [string]::IsNullOrWhiteSpace([string]$id)) { return ([string]$id).Trim() }
    $name = [string](Get-DroverDictValue $Workbook @('DisplayName', 'Name') '')
    return (Get-DroverDeterministicGuid "workbook:$name").ToString('D')
}

function New-DroverAnalyticRuleObject {
    param(
        [string]$Id = '',
        [string]$DisplayName = '',
        [string]$Description = '',
        [string]$Kind = 'Scheduled',
        [string]$Severity = 'Medium',
        [bool]$Enabled = $true,
        [string]$Query = '',
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$TriggerOperator = 'GreaterThan',
        [int]$TriggerThreshold = 0,
        [bool]$SuppressionEnabled = $false,
        [string]$SuppressionDuration = 'PT5H',
        [string]$EventGroupingAggregationKind = 'SingleAlert',
        [string[]]$Tactics = @(),
        [string[]]$Techniques = @(),
        [string[]]$SubTechniques = @(),
        [object[]]$EntityMappings = @(),
        [hashtable]$CustomDetails = @{},
        [object]$AlertDetailsOverride = $null,
        [object]$IncidentConfiguration = $null,
        [string]$ProductFilter = $null,
        [string[]]$SeveritiesFilter = @(),
        [string[]]$DisplayNamesFilter = @(),
        [string[]]$DisplayNamesExcludeFilter = @(),
        [string]$AlertRuleTemplateName = $null,
        [string]$TemplateVersion = $null,
        [string]$SourceFormat = 'Yaml',
        [string]$SourcePath = $null
    )

    if (-not $IncidentConfiguration) {
        $IncidentConfiguration = [PSCustomObject]@{
            CreateIncident        = $true
            GroupingConfiguration = [PSCustomObject]@{
                Enabled                = $false
                ReopenClosedIncident   = $false
                LookbackDuration       = 'PT5H'
                MatchingMethod         = 'AllEntities'
                GroupByEntities        = @()
                GroupByAlertDetails    = @()
                GroupByCustomDetails   = @()
            }
        }
    }

    $obj = [PSCustomObject]@{
        PSTypeName                   = 'Drover.AnalyticRule'
        Id                           = $Id
        DisplayName                  = $DisplayName
        Description                  = $Description
        Kind                         = if ([string]::IsNullOrWhiteSpace($Kind)) { 'Scheduled' } else { $Kind }
        Severity                     = Normalize-DroverSeverity $Severity
        Enabled                      = $Enabled
        Query                        = $Query
        QueryFrequency               = ConvertTo-DroverIsoDuration $QueryFrequency 'PT1H'
        QueryPeriod                  = ConvertTo-DroverIsoDuration $QueryPeriod 'PT1H'
        TriggerOperator              = Normalize-DroverTriggerOperator $TriggerOperator
        TriggerThreshold             = $TriggerThreshold
        SuppressionEnabled           = $SuppressionEnabled
        SuppressionDuration          = ConvertTo-DroverIsoDuration $SuppressionDuration 'PT5H'
        EventGroupingAggregationKind = if ([string]::IsNullOrWhiteSpace($EventGroupingAggregationKind)) { 'SingleAlert' } else { $EventGroupingAggregationKind }
        Tactics                      = @($Tactics)
        Techniques                   = @($Techniques)
        SubTechniques                = @($SubTechniques)
        EntityMappings               = @($EntityMappings)
        CustomDetails                = $CustomDetails
        AlertDetailsOverride         = $AlertDetailsOverride
        IncidentConfiguration        = $IncidentConfiguration
        ProductFilter                = $ProductFilter
        SeveritiesFilter             = @($SeveritiesFilter)
        DisplayNamesFilter           = @($DisplayNamesFilter)
        DisplayNamesExcludeFilter    = @($DisplayNamesExcludeFilter)
        AlertRuleTemplateName        = $AlertRuleTemplateName
        TemplateVersion              = $TemplateVersion
        SourceFormat                 = $SourceFormat
        SourcePath                   = $SourcePath
        Metadata                     = @{}
    }
    return $obj
}

function New-DroverItemDeploymentResult {
    param(
        [string]$ResourceType,
        [string]$ResourceId,
        [string]$DisplayName,
        [bool]$Succeeded,
        [string]$Action,
        [string]$Message = $null,
        [timespan]$Duration = [timespan]::Zero
    )
    [PSCustomObject]@{
        PSTypeName   = 'Drover.ItemDeploymentResult'
        ResourceType = $ResourceType
        ResourceId   = $ResourceId
        DisplayName  = $DisplayName
        Succeeded    = $Succeeded
        Action       = $Action
        Message      = $Message
        Duration     = $Duration
    }
}

function Write-DroverFileEnsuringDir {
    param([string]$Path, [string]$Content)
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if ($dir -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($full, $Content, [System.Text.UTF8Encoding]::new($false))
    return $full
}
