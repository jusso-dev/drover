# Core deterministic utilities, normalization, globbing, and model constructors

$script:DroverVersion = '0.3.0'

function Get-DroverCoalesce {
    param([object]$Value, [object]$Fallback)
    if ($null -ne $Value) { return $Value }
    return $Fallback
}

function ConvertTo-DroverBool {
    param([object]$Value, [bool]$Default = $false)
    if ($null -eq $Value) { return $Default }
    if ($Value -is [bool]) { return $Value }
    $s = ([string]$Value).Trim()
    if ($s -in 'true', 'yes', 'y', 'on', '1') { return $true }
    if ($s -in 'false', 'no', 'n', 'off', '0') { return $false }
    return $Default
}

function Read-DroverFlag {
    <#
    A setting from a content file. Unlike ConvertTo-DroverBool it throws on a value it cannot read, because falling back to
    the default could switch on a rule that was meant to be off.
    #>
    param([object]$Value, [string]$Field, [bool]$Default)
    $s = ([string]$Value).Trim()
    if ($s -in '', '~', 'null') { return $Default }
    if ($s -notin 'true', 'yes', 'y', 'on', '1', 'false', 'no', 'n', 'off', '0') { throw (Protect-DroverLogText "[DR-AR-022] Field '$Field' has invalid boolean value '$s' (expected true or false).") }
    return (ConvertTo-DroverBool $s $Default)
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

function Get-DroverHmacSha256Hex {
    param([string]$Secret, [string]$Payload)
    $hmac = [System.Security.Cryptography.HMACSHA256]::new([System.Text.Encoding]::UTF8.GetBytes($Secret))
    try {
        $hash = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Payload))
        return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
    }
    finally { $hmac.Dispose() }
}

function Test-DroverFixedTimeEquals {
    param([string]$Left, [string]$Right)
    $lb = [System.Text.Encoding]::UTF8.GetBytes($Left)
    $rb = [System.Text.Encoding]::UTF8.GetBytes($Right)
    if ($lb.Length -ne $rb.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $lb.Length; $i++) { $diff = $diff -bor ($lb[$i] -bxor $rb[$i]) }
    return ($diff -eq 0)
}

function Resolve-DroverTlpMarkingRef {
    param([string]$TlpLevel)
    if ([string]::IsNullOrWhiteSpace($TlpLevel)) { return $null }
    switch ($TlpLevel.Trim().ToUpperInvariant()) {
        'TLP:CLEAR'        { return 'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487' }
        'TLP:WHITE'        { return 'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487' }
        'TLP:GREEN'        { return 'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb' }
        'TLP:AMBER'        { return 'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421' }
        'TLP:AMBER+STRICT' { return 'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003' }
        'TLP:RED'          { return 'marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8' }
        default            { return $null }
    }
}

function Resolve-DroverTlpFromMarkingRefs {
    param([object]$MarkingRefs)
    if ($null -eq $MarkingRefs) { return $null }
    $map = @{
        'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487' = @{ Level = 'TLP:CLEAR'; Rank = 0 }
        'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb' = @{ Level = 'TLP:GREEN'; Rank = 1 }
        'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421' = @{ Level = 'TLP:AMBER'; Rank = 2 }
        'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003' = @{ Level = 'TLP:AMBER+STRICT'; Rank = 3 }
        'marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8' = @{ Level = 'TLP:RED'; Rank = 4 }
        'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9' = @{ Level = 'TLP:CLEAR'; Rank = 0 }
        'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da' = @{ Level = 'TLP:GREEN'; Rank = 1 }
        'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82' = @{ Level = 'TLP:AMBER'; Rank = 2 }
        'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed' = @{ Level = 'TLP:RED'; Rank = 4 }
    }
    $best = $null; $bestRank = -1
    foreach ($ref in @($MarkingRefs)) {
        if ($null -eq $ref) { continue }
        $k = ([string]$ref).Trim().ToLowerInvariant()
        if ($map.ContainsKey($k) -and $map[$k].Rank -gt $bestRank) {
            $best = $map[$k].Level
            $bestRank = $map[$k].Rank
        }
    }
    return $best
}

function ConvertTo-DroverPs5Hashtable {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        # Order matters: a watchlist's columns come from its first row
        $ht = [ordered]@{}
        foreach ($k in $Value.Keys) {
            $ht[$k] = ConvertTo-DroverPs5Hashtable $Value[$k]
        }
        return $ht
    }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $arr = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $arr.Add((ConvertTo-DroverPs5Hashtable $item))
        }
        return ,$arr.ToArray()
    }
    return $Value
}

$script:DroverJsonOptions = $null

function ConvertFrom-DroverJson {
    param([Parameter(Mandatory)][string]$Json)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        # Keep dates as the text they were; otherwise PowerShell 7 converts them to local time and loses the original form
        if ($null -eq $script:DroverJsonOptions) {
            $script:DroverJsonOptions = if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { @{ DateKind = 'String' } } else { @{} }
        }
        $jsonOptions = $script:DroverJsonOptions
        # Newer templates, such as those Bicep makes, give each resource a name instead of listing them
        if ($Json -match '"languageVersion"\s*:') { return (ConvertTo-DroverResourceList ($Json | ConvertFrom-Json -AsHashtable -Depth 64 -ErrorAction Stop @jsonOptions)) }
        return ($Json | ConvertFrom-Json -AsHashtable -Depth 64 -ErrorAction Stop @jsonOptions)
    }
    Add-Type -AssemblyName System.Web.Extensions -ErrorAction SilentlyContinue
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 100
    if ($Json -match '"languageVersion"\s*:') { return (ConvertTo-DroverResourceList (ConvertTo-DroverPs5Hashtable ($ser.DeserializeObject($Json)))) }
    return (ConvertTo-DroverPs5Hashtable ($ser.DeserializeObject($Json)))
}

function ConvertTo-DroverResourceList {
    <# Turns the named resources of a template, and of templates in it, into a list as older templates have #>
    param([object]$Node)
    if ($Node -isnot [System.Collections.IDictionary]) { return $Node }
    foreach ($key in @($Node.Keys)) {
        $value = $Node[$key]
        if ($key -ieq 'resources' -and $value -is [System.Collections.IDictionary] -and $value.Count -gt 0 -and
            @($value.Values | Where-Object { $_ -isnot [System.Collections.IDictionary] -or $null -eq (Get-DroverDictValue $_ @('type')) }).Count -eq 0) { $value = @($value.Values) }
        if ($key -ieq 'resources' -and $value -is [System.Collections.IList]) { $Node[$key] = [object[]]@(foreach ($one in $value) { ConvertTo-DroverResourceList $one }) }
        elseif ($key -in 'properties', 'template', 'mainTemplate') { $Node[$key] = ConvertTo-DroverResourceList $value }
    }
    return $Node
}

function ConvertFrom-DroverJsonObject {
    param([Parameter(Mandatory)][string]$Json)
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        return ($Json | ConvertFrom-Json -Depth 64 -ErrorAction Stop)
    }
    return ($Json | ConvertFrom-Json -ErrorAction Stop)
}

function Get-DroverRelativePath {
    param([string]$BasePath, [string]$TargetPath)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $baseClean = [System.IO.Path]::GetFullPath($BasePath).TrimEnd('\', '/')
    $baseFull = $baseClean + $sep
    $targetFull = [System.IO.Path]::GetFullPath($TargetPath)
    if ($targetFull.TrimEnd('\', '/') -ieq $baseClean) { return '.' }
    if ($targetFull.StartsWith($baseFull, [StringComparison]::OrdinalIgnoreCase)) {
        return $targetFull.Substring($baseFull.Length).Replace('\', '/')
    }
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
    if ($null -eq $Dict) { return ,$Default }
    if ($Dict -is [System.Collections.IDictionary]) {
        foreach ($want in $Keys) {
            foreach ($k in $Dict.Keys) {
                if ([string]::Equals([string]$k, $want, [StringComparison]::OrdinalIgnoreCase)) {
                    return ,$Dict[$k]
                }
            }
        }
        return ,$Default
    }
    foreach ($want in $Keys) {
        $prop = $Dict.PSObject.Properties[$want]
        if ($null -ne $prop) { return ,$prop.Value }
    }
    return ,$Default
}

function Get-DroverDictList {
    param(
        [object]$Dict,
        [string[]]$Keys
    )
    $raw = Get-DroverDictValue $Dict $Keys
    $out = [System.Collections.Generic.List[object]]::new()
    if ($null -eq $raw) { return ,$out.ToArray() }
    if ($raw -is [System.Collections.IEnumerable] -and -not ($raw -is [string]) -and -not ($raw -is [System.Collections.IDictionary])) {
        foreach ($item in $raw) {
            if ($null -ne $item) { $out.Add($item) }
        }
    }
    else {
        $out.Add($raw)
    }
    return ,$out.ToArray()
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
                # YAML reads true as a flag, which PowerShell would write as True
                $out.Add($(if ($item -is [bool]) { ([string]$item).ToLowerInvariant() } else { ([string]$item).Trim() }))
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
    if ($v -match '^(\d+)\s*([smhdwSMHDW])$') {
        $n = [long]0
        if ([long]::TryParse($Matches[1], [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) {
            switch ($Matches[2].ToLowerInvariant()) {
                's' { return "PT${n}S" }
                'm' { return "PT${n}M" }
                'h' { return "PT${n}H" }
                'd' { return "P${n}D" }
                'w' {
                    if ($n -le [long]([long]::MaxValue / 7)) { return "P$($n * 7)D" }
                }
            }
        }
    }
    return $v
}

function TryParse-DroverIsoDuration {
    param([string]$Value, [ref]$TimeSpan)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    $trimmed = $Value.Trim()
    if ($trimmed.StartsWith('-')) { return $false }
    try {
        $ts = [System.Xml.XmlConvert]::ToTimeSpan($trimmed)
        if ($ts -le [TimeSpan]::Zero) { return $false }
        $TimeSpan.Value = $ts
        return $true
    }
    catch {
        return $false
    }
}

function Expand-DroverUserPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $p = $Path.Trim()
    if ($p.StartsWith('Microsoft.PowerShell.Core\FileSystem::', [StringComparison]::OrdinalIgnoreCase)) {
        $p = $p.Substring('Microsoft.PowerShell.Core\FileSystem::'.Length)
    }
    if ($p -eq '~' -or $p.StartsWith('~/') -or $p.StartsWith('~\')) {
        $homeDir = if (-not [string]::IsNullOrWhiteSpace($HOME)) { $HOME } else { [Environment]::GetFolderPath('UserProfile') }
        if (-not [string]::IsNullOrWhiteSpace($homeDir)) {
            if ($p.Length -eq 1) { return $homeDir }
            return (Join-Path $homeDir $p.Substring(2))
        }
    }
    return $p
}

function Test-DroverInsideIgnoredDir {
    param(
        [string]$RootPath,
        [string]$FilePath,
        [string[]]$IgnoredDirs = @('.git')
    )
    $rel = (Get-DroverRelativePath $RootPath $FilePath).Replace('\', '/')
    $segs = $rel.Split('/')
    if ($segs.Length -le 1) { return $false }
    for ($i = 0; $i -lt $segs.Length - 1; $i++) {
        foreach ($ig in $IgnoredDirs) {
            if ([string]::Equals($segs[$i], $ig, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
    }
    return $false
}

function Resolve-DroverPath {
    param([string]$Path, [string]$BaseDir = (Get-Location).ProviderPath)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $BaseDir }
    $p = Expand-DroverUserPath $Path
    if ([System.IO.Path]::IsPathRooted($p)) { return [System.IO.Path]::GetFullPath($p) }
    return [System.IO.Path]::GetFullPath((Join-Path $BaseDir $p))
}

function Resolve-DroverInputFiles {
    <#
    The files a cmdlet's -Path names. A path that does not exist is an error, and so is a pattern in a folder that does not exist. A pattern
    that matches nothing is a warning. Without that a mistyped path looks like success. -Failures collects a failed result for each path that does not exist.
    #>
    param([System.Management.Automation.PSCmdlet]$Cmdlet, [string[]]$Path, [string[]]$Extensions, [string]$What, [string]$ResourceType, [System.Collections.Generic.List[object]]$Failures, [string]$Hint = '')
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($pattern in $Path) {
        $missing = [System.Collections.Generic.List[object]]::new()
        $files = @(Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns @($pattern) -Extensions $Extensions -OnMissingPath { param($Original, $Resolved) $missing.Add($Resolved) } | ForEach-Object { $_ }) # comes as one array
        foreach ($m in $missing) {
            $msg = "Cannot read $What from '$pattern' (resolved to '$m'): path does not exist."
            if ($null -ne $Failures) { $Failures.Add((New-DroverItemDeploymentResult $ResourceType '' $pattern $false 'Failed' $msg ([timespan]::Zero) $m)) }
            $Cmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([System.IO.FileNotFoundException]::new($msg, [string]$m), 'PathNotFound', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $pattern))))
        }
        if ($missing.Count -eq 0 -and $files.Count -eq 0) { Write-DroverWarning "No $What files ($($Extensions -join ', ')) matched '$pattern'.$(if ($Hint) { " $Hint" })" }
        foreach ($f in $files) { if ($seen.Add($f)) { $f } }
    }
}

function Get-DroverFolderFiles {
    <#
    The files in a folder, sorted, also in hidden and linked folders, but not those of git and the "._" files macOS adds on some drives. The CLI
    has the same function: what one tool deploys and the other does not see would be pruned. -OnUnreadable gets each folder that cannot be read.
    -NamesFolders is for a pattern about folders by name: a link back can then have a name that nothing else here has.
    #>
    param([string]$Path, [bool]$Recurse, [string[]]$Extensions = @(), [scriptblock]$OnUnreadable = $null, [bool]$NamesFolders = $false)
    $root = [System.IO.DirectoryInfo]::new($Path)
    $files = [System.Collections.Generic.List[object]]::new(); $open = [System.Collections.Generic.Stack[object]]::new()
    $cased = $PSVersionTable.PSVersion.Major -ge 6 -and $IsLinux
    $open.Push(@{ Folder = $root; Real = (Get-DroverRealPlace $root); Above = @() })
    while ($open.Count -gt 0) {
        $at = $open.Pop()
        # One folder that cannot be read, common on Windows, does not stop the rest
        try { $here = $at.Folder.GetFiles(); $folders = if ($Recurse) { $at.Folder.GetDirectories() } else { @() } }
        catch { if ($OnUnreadable) { [void](& $OnUnreadable $at.Folder.FullName) }; continue }
        # A link to nothing, or to a folder that may not be opened, is among the files
        if ($Recurse -and $OnUnreadable) { foreach ($f in $here) { if (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and -not [System.IO.File]::Exists((Get-DroverRealPlace $f -Strict))) { [void](& $OnUnreadable $f.FullName) } } }
        foreach ($f in $here) { if (-not $f.Name.StartsWith('._') -and ($Extensions.Count -eq 0 -or $Extensions -contains $f.Extension)) { $files.Add($f) } }
        $above = @($at.Above) + $at.Real
        foreach ($next in $folders) {
            if ($next.Name -eq '.git') { continue }
            # A link back to a folder this one is in would go on for ever
            $real = Get-DroverRealPlace ([System.IO.DirectoryInfo]::new([System.IO.Path]::Combine($at.Real, $next.Name)))
            if ($(if ($cased) { $above -ccontains $real } else { $above -contains $real })) { if ($NamesFolders -and $OnUnreadable) { [void](& $OnUnreadable $next.FullName) } }
            else { $open.Push(@{ Folder = $next; Real = $real; Above = $above }) }
        }
    }
    $files | Sort-Object FullName
}

function Get-DroverRealPlace {
    <# Where a folder or file is, when it is a link #>
    param([System.IO.FileSystemInfo]$Folder, [switch]$Strict)
    $target = $null
    if ($Folder.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        try {
            # Windows PowerShell only has Target, which can be a relative path
            $target = if ($Folder.PSObject.Methods['ResolveLinkTarget']) { $link = $Folder.ResolveLinkTarget($true); if ($link) { $link.FullName } }
                      else {
                          $at = $Folder.FullName
                          for ($n = 0; $n -lt 40; $n++) {
                              $item = Get-Item -LiteralPath $at -Force -ErrorAction Stop
                              # For an ordinary file, Target can name its other hard links
                              $link = if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { [string]@($item.Target)[0] }
                              if (-not $link) { break }
                              $at = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($at), $link))
                          }
                          if ($n -ge 40) { throw 'The links lead to each other.' }
                          $at
                      }
        }
        # -Strict is for a link that leads nowhere, or to itself
        catch { if ($Strict) { return '' }; $target = $null }
    }
    $place = if ($target) { $target } else { $Folder.FullName }
    if ($place.Length -gt 1) { $place = $place.TrimEnd('/', '\') }
    return $place
}

function Resolve-DroverFiles {
    [CmdletBinding()]
    param(
        [string]$BaseDir,
        [string[]]$Patterns,
        [string[]]$Extensions = @(),
        [switch]$Recurse = $true,
        [switch]$RecurseFilenameWildcards,
        [scriptblock]$OnMissingPath = $null,
        [scriptblock]$OnUnreadable = $null
    )

    $results = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($rawPattern in $Patterns) {
        if ([string]::IsNullOrWhiteSpace($rawPattern)) { continue }
        $pat = Expand-DroverUserPath $rawPattern
        $fullPat = if ([System.IO.Path]::IsPathRooted($pat)) { $pat } else { Join-Path $BaseDir $pat }

        # Skip the '?' in Win32 device prefixes (\\?\C:\..., \\.\..., //?/) so it is not treated as a wildcard.
        $devPrefix = 0
        if ($pat.StartsWith('\\?\', [StringComparison]::Ordinal) -or $pat.StartsWith('\\.\', [StringComparison]::Ordinal) -or $pat.StartsWith('//?/', [StringComparison]::Ordinal)) {
            $devPrefix = 4
        }

        if ($pat.IndexOfAny([char[]]@('*', '?'), $devPrefix) -ge 0) {
            # Glob resolution supporting *, ?, and ** across segments
            $prefixStr = if ($devPrefix -gt 0) { $fullPat.Substring(0, $devPrefix) } else { '' }
            $bodyStr = if ($devPrefix -gt 0) { $fullPat.Substring($devPrefix) } else { $fullPat }
            $normPat = $bodyStr.Replace('\', '/')
            $segments = $normPat.Split('/')
            $rootEnd = 0
            for ($i = 0; $i -lt $segments.Length; $i++) {
                if ($segments[$i].IndexOfAny([char[]]@('*', '?')) -ge 0) { break }
                $rootEnd = $i + 1
            }
            $searchRoot = if ($rootEnd -gt 0) {
                $joined = ($segments[0..($rootEnd - 1)] -join [System.IO.Path]::DirectorySeparatorChar)
                if ([string]::IsNullOrEmpty($joined)) {
                    [System.IO.Path]::DirectorySeparatorChar.ToString()
                }
                elseif ($joined -match '^[A-Za-z]:$') {
                    $joined + [System.IO.Path]::DirectorySeparatorChar
                }
                else {
                    $joined
                }
            } else { $BaseDir }
            if ($devPrefix -gt 0) { $searchRoot = $prefixStr + $searchRoot }

            if (-not (Test-Path -LiteralPath $searchRoot)) {
                if ($OnMissingPath) { & $OnMissingPath $rawPattern $searchRoot }
                continue
            }

            $relGlob = ($segments[$rootEnd..($segments.Length - 1)] -join '/')
            $isFilenameOnlyWildcard = (-not $relGlob.Contains('/')) -and (-not $relGlob.Contains('**'))
            $shouldRecurseGlob = (-not $isFilenameOnlyWildcard) -or ($RecurseFilenameWildcards -and $Recurse)

            $effectiveGlob = if ($isFilenameOnlyWildcard -and $RecurseFilenameWildcards -and $Recurse) {
                "**/$relGlob"
            } else {
                $relGlob
            }

            $regexPat = '^' + [Regex]::Escape($effectiveGlob)
            $regexPat = $regexPat.Replace('\*\*/', '(?:.+/)?').Replace('\*\*', '.*').Replace('\*', '[^/]*').Replace('\?', '[^/]') + '$'
            $rx = [Regex]::new($regexPat, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

            $rootFull = [System.IO.Path]::GetFullPath($searchRoot).TrimEnd([System.IO.Path]::DirectorySeparatorChar, '/')
            $rootForGci = if ($rootFull -match '^[A-Za-z]:$') { $rootFull + [System.IO.Path]::DirectorySeparatorChar } elseif ([string]::IsNullOrEmpty($rootFull)) { [System.IO.Path]::DirectorySeparatorChar.ToString() } else { $rootFull }
            foreach ($f in (Get-DroverFolderFiles $rootForGci $shouldRecurseGlob $Extensions $OnUnreadable (@($relGlob.Split('/') | Select-Object -SkipLast 1 | Where-Object { $_ -ne '**' }).Count -gt 0))) {
                $rel = (Get-DroverRelativePath $rootForGci $f.FullName).Replace('\', '/')
                if ($rx.IsMatch($rel) -and $seen.Add($f.FullName)) { $results.Add($f.FullName) }
            }
        }
        elseif (Test-Path -LiteralPath $fullPat -PathType Leaf) {
            $fp = [System.IO.Path]::GetFullPath($fullPat)
            if ($seen.Add($fp)) { $results.Add($fp) }
        }
        elseif (Test-Path -LiteralPath $fullPat -PathType Container) {
            $dirFull = [System.IO.Path]::GetFullPath($fullPat)
            foreach ($f in (Get-DroverFolderFiles $dirFull $Recurse $Extensions $OnUnreadable)) { if ($seen.Add($f.FullName)) { $results.Add($f.FullName) } }
        }
        else {
            if ($OnMissingPath) { & $OnMissingPath $rawPattern ([System.IO.Path]::GetFullPath($fullPat)) }
        }
    }

    return ,$results.ToArray()
}

function Get-DroverResourceIds {
    <#
    Returns the resource name Drover gives an item (Current, shared with the C# CLI) and the other names earlier PowerShell
    releases gave it (Legacy, newest first). Content already deployed under a legacy name keeps it. Those also in Shared were given to
    more than one item, so they only count when the title matches as well.
    #>
    param(
        [object]$Item,
        [ValidateSet('AnalyticRule', 'AutomationRule', 'HuntingQuery', 'KqlParser', 'Workbook')][string]$Kind
    )
    $id = ([string](Get-DroverDictValue $Item @('Id') '')).Trim()
    $name = [string](Get-DroverDictValue $Item @('DisplayName', 'Name') '')
    if ($Kind -in 'HuntingQuery', 'KqlParser') {
        if ($Kind -eq 'KqlParser') {
            $guid = Get-DroverDeterministicGuid "parser:$([string](Get-DroverDictValue $Item @('FunctionAlias', 'DisplayName', 'Name') ''))"
            $current = "drover-parser-$($guid.ToString('N'))"; $legacy = $guid.ToString('D')
        }
        else {
            $current = "drover-hunt-$((Get-DroverDeterministicGuid "hunting:$name").ToString('N'))"
            $legacy = (Get-DroverDeterministicGuid "hunt:$name").ToString('D')
        }
        if ($id) { $current = $id; $legacy = $null }
        # A .kql file comes with its own list, because earlier releases took other names from it or ignored its '// Id:' line
        $former = Get-DroverDictList $Item @('FormerIds')
        $legacy = if ($former.Count -gt 0) { $former } else { $legacy }
        $shared = Get-DroverDictList $Item @('SharedFormerIds')
        return @{ Current = $current; Legacy = @(@($legacy) + @($shared) | Where-Object { $_ -and $_ -ine $current }); Shared = $shared }
    }
    $seed = @{ AnalyticRule = 'analytic-rule'; AutomationRule = 'automation-rule'; Workbook = 'workbook' }[$Kind]
    $oldSeed = if ($Kind -eq 'Workbook') { 'workbook' } else { 'analytic' }
    $parsed = [Guid]::Empty
    if ($id -and [Guid]::TryParse($id, [ref]$parsed)) { $current = $parsed.ToString('D') }
    else { $current = (Get-DroverDeterministicGuid "${seed}:$(if ($id) { $id } else { $name })").ToString('D') }
    $legacy = if ($id) { $id } else { (Get-DroverDeterministicGuid "${oldSeed}:$name").ToString('D') }
    $shared = Get-DroverDictList $Item @('SharedFormerIds')
    $former = Get-DroverDictList $Item @('FormerIds')
    return @{ Current = $current; Legacy = @(@($legacy) + @($former) + @($shared) | Where-Object { $_ -and $_ -ine $current }); Shared = $shared }
}

function Set-DroverDeployedId {
    <# Records the resource name an item is deployed under in one workspace. Pass no workspace to clear it. #>
    param([object]$Item, [string]$Workspace, [string]$Id)
    $mark = if ($Workspace) { [PSCustomObject]@{ Workspace = $Workspace; Id = $Id } } else { $null }
    if ($Item -is [System.Collections.IDictionary]) { $Item['DeployedAs'] = $mark }
    elseif ($mark -or $Item.PSObject.Properties['DeployedAs']) { $Item | Add-Member -MemberType NoteProperty -Name 'DeployedAs' -Value $mark -Force }
}

function Resolve-DroverResourceId {
    param([object]$Item, [string]$Kind)
    if ($null -eq $Item) { return '' }
    $mark = Get-DroverDictValue $Item @('DeployedAs')
    if ($mark) { return $mark.Id }
    return (Get-DroverResourceIds -Item $Item -Kind $Kind).Current
}

function Resolve-DroverRuleId {
    param([object]$Rule)
    return Resolve-DroverResourceId -Item $Rule -Kind 'AnalyticRule'
}

function Resolve-DroverAutomationRuleId {
    param([object]$Rule)
    return Resolve-DroverResourceId -Item $Rule -Kind 'AutomationRule'
}

function Resolve-DroverSearchId {
    param([object]$Item, [string]$Prefix = 'hunt')
    return Resolve-DroverResourceId -Item $Item -Kind $(if ($Prefix -eq 'parser') { 'KqlParser' } else { 'HuntingQuery' })
}

function Resolve-DroverWorkbookId {
    param([object]$Workbook)
    return Resolve-DroverResourceId -Item $Workbook -Kind 'Workbook'
}

function Get-DroverLiveResourceId {
    <# The name of a resource read from a workspace is its Id exactly as Sentinel returned it. #>
    param([object]$Item, [string]$Kind)
    $id = ([string](Get-DroverDictValue $Item @('Id') '')).Trim()
    if ($id) { return $id }
    return Resolve-DroverResourceId -Item $Item -Kind $Kind
}

function Get-DroverRuleKeys {
    <# Every ID an overlay or skip list may use for a rule, including the ones older releases derived from its name. #>
    param([object]$Rule)
    $keys = [System.Collections.Generic.List[string]]::new()
    $byName = Get-DroverResourceIds -Item @{ DisplayName = $Rule.DisplayName } -Kind 'AnalyticRule'
    $byId = Get-DroverResourceIds -Item $Rule -Kind 'AnalyticRule'
    foreach ($k in @($Rule.AlertRuleTemplateName; $Rule.Id; Resolve-DroverRuleId $Rule; $byId.Current; $byId.Legacy | Where-Object { $byId.Shared -notcontains $_ }; $byName.Current; $byName.Legacy)) {
        if (-not [string]::IsNullOrWhiteSpace($k) -and -not $keys.Contains($k)) { $keys.Add($k) }
    }
    return , $keys.ToArray()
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
        Warnings                     = @()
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
        [timespan]$Duration = [timespan]::Zero,
        [string]$SourcePath = $null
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
        SourcePath   = $SourcePath
    }
}

function Write-DroverFileEnsuringDir {
    param([string]$Path, [string]$Content)
    return (Write-DroverAtomicFile -Path $Path -Content $Content)
}

function Write-DroverAtomicFile {
    param([string]$Path, [string]$Content)
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmpDir = if ([string]::IsNullOrWhiteSpace($dir)) { '.' } else { $dir }
    $tmp = Join-Path $tmpDir (".$([System.IO.Path]::GetFileName($full)).$([Guid]::NewGuid().ToString('N')).tmp")
    try {
        [System.IO.File]::WriteAllText($tmp, $Content, [System.Text.UTF8Encoding]::new($false))
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            [System.IO.File]::Move($tmp, $full, $true)
        }
        elseif (Test-Path -LiteralPath $full) {
            # Windows PowerShell passes a plain $null as an empty path, which Replace refuses
            [System.IO.File]::Replace($tmp, $full, [NullString]::Value)
        }
        else {
            [System.IO.File]::Move($tmp, $full)
        }
        return $full
    }
    catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Write-DroverAtomicBytes {
    param([string]$Path, [byte[]]$Bytes)
    $full = [System.IO.Path]::GetFullPath($Path)
    $dir = [System.IO.Path]::GetDirectoryName($full)
    if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $tmpDir = if ([string]::IsNullOrWhiteSpace($dir)) { '.' } else { $dir }
    $tmp = Join-Path $tmpDir (".$([System.IO.Path]::GetFileName($full)).$([Guid]::NewGuid().ToString('N')).tmp")
    try {
        [System.IO.File]::WriteAllBytes($tmp, $Bytes)
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            [System.IO.File]::Move($tmp, $full, $true)
        }
        elseif (Test-Path -LiteralPath $full) {
            # Windows PowerShell passes a plain $null as an empty path, which Replace refuses
            [System.IO.File]::Replace($tmp, $full, [NullString]::Value)
        }
        else {
            [System.IO.File]::Move($tmp, $full)
        }
        return $full
    }
    catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        throw
    }
}

function Test-DroverConvertedFile {
    <# Whether a file may be replaced by a converted rule: it does not exist, or it is an earlier conversion of the same rule. #>
    param([string]$Path, [string]$Id, [string]$Query)
    if (-not [System.IO.File]::Exists($Path)) { return $true }
    $text = [System.IO.File]::ReadAllText($Path)
    if ([string]::IsNullOrWhiteSpace($text)) { return $true }
    # Without IDs to compare, only the converter's own header shows that a file is not somebody's rule with the same title
    $sameSource = {
        param([string]$Old)
        $was = @($Old.Split("`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 2 -Wait)
        $now = @($Query.Split("`n") | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1 -Wait)
        $was.Count -gt 0 -and $now.Count -gt 0 -and $was[0].StartsWith('// Converted from ') -and $was[0] -ceq $now[0] -and (-not $Id -or ($was -join ' ').IndexOf($Id, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    }
    try {
        if ($Path -like '*.json') { return & $sameSource ([string](Get-DroverDictValue (Get-DroverDictValue (ConvertFrom-DroverJson $text) @('properties')) @('query') '')) }
        $rule = ConvertFrom-DroverYaml $text
    }
    catch { return $false }
    if ($rule -isnot [System.Collections.IDictionary] -or @($rule.Keys) -notcontains 'query' -or @($rule.Keys) -contains 'detection') { return $false }
    $old = [string](Get-DroverDictValue $rule @('id') '')
    if ($old -and $Id) { return $old -ieq $Id }
    return & $sameSource ([string](Get-DroverDictValue $rule @('query') ''))
}

function Write-DroverConvertedFile {
    <#
    Writes a converted rule to a folder. Files are named after the rule's title, so the name may already belong to the Sigma or YARA
    source, or to somebody's own rule: then another name is used. -Changed collects earlier conversions that held something else.
    #>
    param([string]$OutDir, [string]$Id, [string]$Title, [string]$Query, [string]$Extension, [string]$Content, [System.Collections.Generic.HashSet[string]]$UsedNames, [System.Collections.Generic.List[string]]$Changed)
    $stem = ($Title.ToLowerInvariant() -replace '[^a-z0-9]', '-').Trim('-')
    # The ID comes from the source file too, so it must not name another folder
    if (-not $stem) { $stem = ($Id.ToLowerInvariant() -replace '[^a-z0-9]', '-').Trim('-') }
    if (-not $stem) { $stem = 'item' }
    $name = "$stem.$Extension"
    for ($n = 2; $UsedNames.Contains($name) -or -not (Test-DroverConvertedFile (Join-Path $OutDir $name) $Id $Query); $n++) { $name = "$stem-$n.$Extension" }
    [void]$UsedNames.Add($name)
    $path = Join-Path $OutDir $name
    if ([System.IO.File]::Exists($path)) {
        $old = [System.IO.File]::ReadAllText($path)
        if (-not [string]::IsNullOrWhiteSpace($old) -and $old.Replace("`r`n", "`n") -cne $Content.Replace("`r`n", "`n")) { $Changed.Add($name) }
    }
    Write-DroverFileEnsuringDir -Path $path -Content $Content | Out-Null
}

function Write-DroverConvertedWarning {
    param([string]$OutDir, [System.Collections.Generic.List[string]]$Changed)
    if ($Changed.Count -gt 0) { Write-DroverWarning "$($Changed.Count) converted file(s) in '$OutDir' had other content and were replaced, for example '$($Changed[0])'. To keep your own changes to a converted rule, put them in an overlay." }
}
