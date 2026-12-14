# Pure PowerShell YAML 1.2 subset parser and serializer (zero external dependencies)

function ConvertFrom-DroverYaml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyString()]
        [string]$Yaml
    )

    if ([string]::IsNullOrWhiteSpace($Yaml)) {
        return [ordered]@{}
    }

    $normalized = $Yaml -replace "`r`n", "`n" -replace "`r", "`n"
    $rawLines = $normalized.Split("`n")
    $lines = [System.Collections.Generic.List[object]]::new()
    for ($idx = 0; $idx -lt $rawLines.Length; $idx++) {
        $line = $rawLines[$idx]
        $trimmed = $line.TrimStart(' ')
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#') -or $trimmed -eq '---' -or $trimmed -eq '...') {
            continue
        }
        $indent = $line.Length - $trimmed.Length
        $lines.Add([PSCustomObject]@{
            Index  = $idx
            Indent = $indent
            Text   = $trimmed
            Raw    = $line
        })
    }

    if ($lines.Count -eq 0) {
        return [ordered]@{}
    }

    $state = [PSCustomObject]@{ Pos = 0; Lines = $lines; RawLines = $rawLines }
    return (Read-DroverYamlNode -State $state -MinIndent 0)
}

function Strip-DroverYamlComment {
    param([string]$Text)
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($escaped) { $escaped = $false; continue }
        if ($inDouble) {
            if ($ch -eq '\') { $escaped = $true }
            elseif ($ch -eq '"') { $inDouble = $false }
        }
        elseif ($inSingle) {
            if ($ch -eq "'") {
                if ($i + 1 -lt $Text.Length -and $Text[$i + 1] -eq "'") { $i++ }
                else { $inSingle = $false }
            }
        }
        else {
            if ($ch -eq '"') { $inDouble = $true }
            elseif ($ch -eq "'") { $inSingle = $true }
            elseif ($ch -eq '#' -and ($i -eq 0 -or $Text[$i - 1] -match '\s')) {
                return $Text.Substring(0, $i).TrimEnd()
            }
        }
    }
    return $Text.TrimEnd()
}

function Find-DroverYamlKeySeparator {
    param([string]$Text)
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    $bracketDepth = 0
    $braceDepth = 0
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($escaped) { $escaped = $false; continue }
        if ($inDouble) {
            if ($ch -eq '\') { $escaped = $true }
            elseif ($ch -eq '"') { $inDouble = $false }
        }
        elseif ($inSingle) {
            if ($ch -eq "'") {
                if ($i + 1 -lt $Text.Length -and $Text[$i + 1] -eq "'") { $i++ }
                else { $inSingle = $false }
            }
        }
        else {
            if ($ch -eq '"') { $inDouble = $true }
            elseif ($ch -eq "'") { $inSingle = $true }
            elseif ($ch -eq '[') { $bracketDepth++ }
            elseif ($ch -eq ']') { if ($bracketDepth -gt 0) { $bracketDepth-- } }
            elseif ($ch -eq '{') { $braceDepth++ }
            elseif ($ch -eq '}') { if ($braceDepth -gt 0) { $braceDepth-- } }
            elseif ($ch -eq ':' -and $bracketDepth -eq 0 -and $braceDepth -eq 0) {
                if ($i + 1 -eq $Text.Length -or $Text[$i + 1] -eq ' ' -or $Text[$i + 1] -eq "`t") {
                    return $i
                }
            }
        }
    }
    return -1
}

function Split-DroverYamlFlow {
    param([string]$Inner)
    $parts = [System.Collections.Generic.List[string]]::new()
    $sb = [System.Text.StringBuilder]::new()
    $inSingle = $false; $inDouble = $false; $escaped = $false
    $depth = 0
    for ($i = 0; $i -lt $Inner.Length; $i++) {
        $ch = $Inner[$i]
        if ($escaped) { [void]$sb.Append($ch); $escaped = $false; continue }
        if ($inDouble) {
            if ($ch -eq '\') { $escaped = $true }
            elseif ($ch -eq '"') { $inDouble = $false }
            [void]$sb.Append($ch)
        }
        elseif ($inSingle) {
            if ($ch -eq "'") {
                if ($i + 1 -lt $Inner.Length -and $Inner[$i + 1] -eq "'") { [void]$sb.Append("''"); $i++; continue }
                $inSingle = $false
            }
            [void]$sb.Append($ch)
        }
        else {
            if ($ch -eq '"') { $inDouble = $true; [void]$sb.Append($ch) }
            elseif ($ch -eq "'") { $inSingle = $true; [void]$sb.Append($ch) }
            elseif ($ch -in '[', '{') { $depth++; [void]$sb.Append($ch) }
            elseif ($ch -in ']', '}') { if ($depth -gt 0) { $depth-- }; [void]$sb.Append($ch) }
            elseif ($ch -eq ',' -and $depth -eq 0) {
                $parts.Add($sb.ToString().Trim())
                [void]$sb.Clear()
            }
            else { [void]$sb.Append($ch) }
        }
    }
    $tail = $sb.ToString().Trim()
    if ($tail.Length -gt 0) { $parts.Add($tail) }
    return $parts
}

function Parse-DroverYamlScalar {
    param([string]$Raw)
    $s = (Strip-DroverYamlComment $Raw).Trim()
    if ($s.Length -eq 0 -or $s -eq 'null' -or $s -eq '~') { return $null }

    if ($s.StartsWith('[') -and $s.EndsWith(']')) {
        $inner = $s.Substring(1, $s.Length - 2).Trim()
        $arr = [System.Collections.Generic.List[object]]::new()
        if ($inner.Length -gt 0) {
            foreach ($p in (Split-DroverYamlFlow $inner)) {
                $arr.Add((Parse-DroverYamlScalar $p))
            }
        }
        return ,$arr.ToArray()
    }

    if ($s.StartsWith('{') -and $s.EndsWith('}')) {
        $inner = $s.Substring(1, $s.Length - 2).Trim()
        $map = [ordered]@{}
        if ($inner.Length -gt 0) {
            foreach ($p in (Split-DroverYamlFlow $inner)) {
                $sep = Find-DroverYamlKeySeparator $p
                if ($sep -gt 0) {
                    $k = Unquote-DroverYamlKey ($p.Substring(0, $sep).Trim())
                    $v = Parse-DroverYamlScalar ($p.Substring($sep + 1).Trim())
                    $map[$k] = $v
                }
            }
        }
        return $map
    }

    if ($s.Length -ge 2 -and $s.StartsWith("'") -and $s.EndsWith("'")) {
        return $s.Substring(1, $s.Length - 2).Replace("''", "'")
    }
    if ($s.Length -ge 2 -and $s.StartsWith('"') -and $s.EndsWith('"')) {
        $inner = $s.Substring(1, $s.Length - 2)
        $sb = [System.Text.StringBuilder]::new()
        for ($i = 0; $i -lt $inner.Length; $i++) {
            if ($inner[$i] -eq '\' -and $i + 1 -lt $inner.Length) {
                $i++
                switch ($inner[$i]) {
                    'n' { [void]$sb.Append("`n") }
                    'r' { [void]$sb.Append("`r") }
                    't' { [void]$sb.Append("`t") }
                    '\' { [void]$sb.Append('\') }
                    '"' { [void]$sb.Append('"') }
                    '/' { [void]$sb.Append('/') }
                    default { [void]$sb.Append('\'); [void]$sb.Append($inner[$i]) }
                }
            }
            else { [void]$sb.Append($inner[$i]) }
        }
        return $sb.ToString()
    }

    if ($s -ceq 'true' -or $s -ceq 'True' -or $s -ceq 'TRUE') { return $true }
    if ($s -ceq 'false' -or $s -ceq 'False' -or $s -ceq 'FALSE') { return $false }

    if ($s -match '^-?(?:0|[1-9][0-9]*)$') {
        $intVal = 0L
        if ([long]::TryParse($s, [ref]$intVal)) {
            if ($intVal -ge [int]::MinValue -and $intVal -le [int]::MaxValue) { return [int]$intVal }
            return $intVal
        }
    }
    if ($s -match '^-?(?:0|[1-9][0-9]*)\.[0-9]+$') {
        $dblVal = 0.0
        if ([double]::TryParse($s, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dblVal)) {
            return $dblVal
        }
    }

    return $s
}

function Unquote-DroverYamlKey {
    param([string]$Key)
    $k = $Key.Trim()
    if ($k.Length -ge 2 -and $k.StartsWith("'") -and $k.EndsWith("'")) { return $k.Substring(1, $k.Length - 2).Replace("''", "'") }
    if ($k.Length -ge 2 -and $k.StartsWith('"') -and $k.EndsWith('"')) { return [string](Parse-DroverYamlScalar $k) }
    return $k
}

function Read-DroverYamlBlockScalar {
    param(
        [PSCustomObject]$State,
        [int]$ParentIndent,
        [int]$HeaderRawIndex,
        [string]$Indicator
    )

    $folded = $Indicator.StartsWith('>')
    $chomp = if ($Indicator.Contains('-')) { 'strip' } elseif ($Indicator.Contains('+')) { 'keep' } else { 'clip' }

    $rawLines = $State.RawLines
    $blockIndent = -1
    $collected = [System.Collections.Generic.List[string]]::new()
    $rawIdx = $HeaderRawIndex + 1

    while ($rawIdx -lt $rawLines.Length) {
        $rl = $rawLines[$rawIdx]
        if ($rl.Trim().Length -eq 0) {
            $collected.Add('')
            $rawIdx++
            continue
        }
        $leading = $rl.Length - $rl.TrimStart(' ').Length
        if ($leading -le $ParentIndent) { break }
        if ($blockIndent -lt 0) { $blockIndent = $leading }
        if ($leading -lt $blockIndent) { break }
        $collected.Add($rl.Substring($blockIndent))
        $rawIdx++
    }

    # Advance $State.Pos past all non-empty lines consumed inside this block scalar
    while ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Index -lt $rawIdx) {
        $State.Pos++
    }

    # Trim trailing blank lines according to chomp mode
    while ($collected.Count -gt 0 -and $collected[$collected.Count - 1] -eq '' -and $chomp -ne 'keep') {
        $collected.RemoveAt($collected.Count - 1)
    }

    if ($collected.Count -eq 0) { return '' }

    if ($folded) {
        $sb = [System.Text.StringBuilder]::new()
        for ($i = 0; $i -lt $collected.Count; $i++) {
            if ($i -gt 0) {
                if ($collected[$i] -eq '' -or $collected[$i - 1] -eq '') { [void]$sb.Append("`n") }
                else { [void]$sb.Append(' ') }
            }
            [void]$sb.Append($collected[$i])
        }
        $result = $sb.ToString()
    }
    else {
        $result = ($collected -join "`n")
    }

    if ($chomp -eq 'clip' -and $result.Length -gt 0) { return $result + "`n" }
    return $result
}

function Read-DroverYamlNode {
    param(
        [PSCustomObject]$State,
        [int]$MinIndent
    )

    if ($State.Pos -ge $State.Lines.Count) { return $null }
    $cur = $State.Lines[$State.Pos]
    if ($cur.Indent -lt $MinIndent) { return $null }

    if ($cur.Text -eq '-' -or $cur.Text.StartsWith('- ')) {
        return ,(Read-DroverYamlSequence -State $State -BaseIndent $cur.Indent)
    }

    $sep = Find-DroverYamlKeySeparator $cur.Text
    if ($sep -ge 0) {
        return (Read-DroverYamlMapping -State $State -BaseIndent $cur.Indent)
    }

    $State.Pos++
    return (Parse-DroverYamlScalar $cur.Text)
}

function Read-DroverYamlSequence {
    param(
        [PSCustomObject]$State,
        [int]$BaseIndent
    )

    $list = [System.Collections.Generic.List[object]]::new()
    while ($State.Pos -lt $State.Lines.Count) {
        $cur = $State.Lines[$State.Pos]
        if ($cur.Indent -lt $BaseIndent) { break }
        if ($cur.Indent -gt $BaseIndent) { break }
        if (-not ($cur.Text -eq '-' -or $cur.Text.StartsWith('- '))) { break }

        $afterDash = if ($cur.Text.Length -gt 2) { $cur.Text.Substring(2).TrimStart(' ') } else { '' }
        $itemRawIdx = $cur.Index
        $State.Pos++

        if ($afterDash.Length -eq 0) {
            if ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Indent -gt $BaseIndent) {
                $list.Add((Read-DroverYamlNode -State $State -MinIndent ($BaseIndent + 1)))
            }
            else {
                $list.Add($null)
            }
            continue
        }

        if ($afterDash -match '^([|>][+-]?)\s*(#.*)?$') {
            $list.Add((Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $itemRawIdx -Indicator $Matches[1]))
            continue
        }

        $sep = Find-DroverYamlKeySeparator $afterDash
        if ($sep -ge 0) {
            # Inline mapping starting on the "- key: val" line
            $mapIndent = $BaseIndent + 2
            $map = [ordered]@{}
            $k = Unquote-DroverYamlKey ($afterDash.Substring(0, $sep))
            $valPart = $afterDash.Substring($sep + 1).Trim()
            if ($valPart -match '^([|>][+-]?)\s*(#.*)?$') {
                $map[$k] = Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $itemRawIdx -Indicator $Matches[1]
            }
            elseif ($valPart.Length -eq 0) {
                if ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Indent -ge $mapIndent) {
                    $nextLine = $State.Lines[$State.Pos]
                    if ($nextLine.Indent -eq $mapIndent -and -not ($nextLine.Text -eq '-' -or $nextLine.Text.StartsWith('- '))) {
                        $map[$k] = $null
                    }
                    else {
                        $map[$k] = Read-DroverYamlNode -State $State -MinIndent $mapIndent
                    }
                }
                else { $map[$k] = $null }
            }
            else {
                $map[$k] = Parse-DroverYamlScalar $valPart
            }

            if ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Indent -gt $BaseIndent) {
                $childIndent = $State.Lines[$State.Pos].Indent
                $rest = Read-DroverYamlMapping -State $State -BaseIndent $childIndent
                if ($rest -is [System.Collections.IDictionary]) {
                    foreach ($rk in $rest.Keys) { $map[$rk] = $rest[$rk] }
                }
            }
            $list.Add($map)
        }
        else {
            $list.Add((Parse-DroverYamlScalar $afterDash))
        }
    }
    return ,$list.ToArray()
}

function Read-DroverYamlMapping {
    param(
        [PSCustomObject]$State,
        [int]$BaseIndent
    )

    $map = [ordered]@{}
    while ($State.Pos -lt $State.Lines.Count) {
        $cur = $State.Lines[$State.Pos]
        if ($cur.Indent -lt $BaseIndent) { break }
        if ($cur.Indent -gt $BaseIndent) { break }
        if ($cur.Text -eq '-' -or $cur.Text.StartsWith('- ')) { break }

        $sep = Find-DroverYamlKeySeparator $cur.Text
        if ($sep -lt 0) { break }

        $key = Unquote-DroverYamlKey ($cur.Text.Substring(0, $sep))
        $valPart = $cur.Text.Substring($sep + 1).Trim()
        $headerRawIdx = $cur.Index
        $State.Pos++

        if ($valPart -match '^([|>][+-]?)\s*(#.*)?$') {
            $map[$key] = Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $headerRawIdx -Indicator $Matches[1]
            continue
        }

        if ($valPart.Length -eq 0 -or $valPart.StartsWith('#')) {
            if ($State.Pos -lt $State.Lines.Count) {
                $next = $State.Lines[$State.Pos]
                if ($next.Indent -gt $BaseIndent) {
                    $map[$key] = Read-DroverYamlNode -State $State -MinIndent ($BaseIndent + 1)
                }
                elseif ($next.Indent -eq $BaseIndent -and ($next.Text -eq '-' -or $next.Text.StartsWith('- '))) {
                    $map[$key] = Read-DroverYamlSequence -State $State -BaseIndent $BaseIndent
                }
                else {
                    $map[$key] = $null
                }
            }
            else {
                $map[$key] = $null
            }
            continue
        }

        $map[$key] = Parse-DroverYamlScalar $valPart
    }
    return $map
}

function Format-DroverYamlScalar {
    param([object]$Value, [int]$Indent = 0)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        return [Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture)
    }
    $s = [string]$Value
    if ($s.Length -eq 0) { return '""' }
    if ($s.Contains("`n")) {
        $pad = ' ' * ($Indent + 2)
        $lines = ($s -replace "`r`n", "`n" -replace "`r", "`n").TrimEnd("`n").Split("`n")
        return "|`n" + (($lines | ForEach-Object { if ($_.Length -eq 0) { '' } else { "$pad$_" } }) -join "`n")
    }
    $needsQuote = $s -match '^(true|false|null|~|-?\d+(\.\d+)?)$' -or
                  $s -match '[:#\[\]\{\},&*!|>''"%@`]|^\s|\s$|^-'
    if ($needsQuote) {
        $escaped = $s.Replace('\', '\\').Replace('"', '\"')
        return "`"$escaped`""
    }
    return $s
}

function ConvertTo-DroverYaml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [int]$Indent = 0
    )

    $pad = ' ' * $Indent
    $sb = [System.Text.StringBuilder]::new()

    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Count -eq 0) { return '{}' }
        foreach ($k in $InputObject.Keys) {
            $v = $InputObject[$k]
            if ($null -eq $v) { continue }
            $keyStr = if ([string]$k -match '[:#\s\[\]\{\},''"]') { "`"$([string]$k)`"" } else { [string]$k }
            if ($v -is [System.Collections.IDictionary]) {
                if ($v.Count -eq 0) { [void]$sb.AppendLine("${pad}${keyStr}: {}") }
                else {
                    [void]$sb.AppendLine("${pad}${keyStr}:")
                    [void]$sb.Append((ConvertTo-DroverYaml -InputObject $v -Indent ($Indent + 2)))
                }
            }
            elseif ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) {
                $items = @($v)
                if ($items.Count -eq 0) { [void]$sb.AppendLine("${pad}${keyStr}: []") }
                else {
                    [void]$sb.AppendLine("${pad}${keyStr}:")
                    foreach ($item in $items) {
                        if ($item -is [System.Collections.IDictionary] -or ($item -is [PSCustomObject])) {
                            $dict = if ($item -is [System.Collections.IDictionary]) { $item } else { Convert-DroverObjectToOrderedDict $item }
                            $first = $true
                            foreach ($ik in $dict.Keys) {
                                $iv = $dict[$ik]
                                if ($null -eq $iv) { continue }
                                $prefix = if ($first) { "${pad}  - " } else { "${pad}    " }
                                $first = $false
                                if ($iv -is [System.Collections.IDictionary] -or ($iv -is [System.Collections.IEnumerable] -and -not ($iv -is [string]))) {
                                    [void]$sb.AppendLine("${prefix}${ik}:")
                                    [void]$sb.Append((ConvertTo-DroverYaml -InputObject $iv -Indent ($Indent + 6)))
                                }
                                else {
                                    [void]$sb.AppendLine("${prefix}${ik}: $(Format-DroverYamlScalar -Value $iv -Indent ($Indent + 4))")
                                }
                            }
                        }
                        else {
                            [void]$sb.AppendLine("${pad}  - $(Format-DroverYamlScalar -Value $item -Indent ($Indent + 2))")
                        }
                    }
                }
            }
            elseif ($v -is [PSCustomObject]) {
                $dict = Convert-DroverObjectToOrderedDict $v
                if ($dict.Count -eq 0) { [void]$sb.AppendLine("${pad}${keyStr}: {}") }
                else {
                    [void]$sb.AppendLine("${pad}${keyStr}:")
                    [void]$sb.Append((ConvertTo-DroverYaml -InputObject $dict -Indent ($Indent + 2)))
                }
            }
            else {
                [void]$sb.AppendLine("${pad}${keyStr}: $(Format-DroverYamlScalar -Value $v -Indent $Indent)")
            }
        }
        return $sb.ToString()
    }

    if ($InputObject -is [PSCustomObject]) {
        return (ConvertTo-DroverYaml -InputObject (Convert-DroverObjectToOrderedDict $InputObject) -Indent $Indent)
    }

    if ($InputObject -is [System.Collections.IEnumerable] -and -not ($InputObject -is [string])) {
        foreach ($item in $InputObject) {
            [void]$sb.AppendLine("${pad}- $(Format-DroverYamlScalar -Value $item -Indent $Indent)")
        }
        return $sb.ToString()
    }

    return (Format-DroverYamlScalar -Value $InputObject -Indent $Indent) + "`n"
}

function Convert-DroverObjectToOrderedDict {
    param([object]$Obj)
    $d = [ordered]@{}
    if ($null -eq $Obj) { return $d }
    if ($Obj -is [System.Collections.IDictionary]) {
        foreach ($k in $Obj.Keys) { $d[$k] = $Obj[$k] }
        return $d
    }
    foreach ($p in $Obj.PSObject.Properties) {
        if ($p.MemberType -in 'NoteProperty', 'Property') {
            $name = $p.Name
            if ($name.Length -gt 0) {
                $camel = [char]::ToLowerInvariant($name[0]) + $name.Substring(1)
                $d[$camel] = $p.Value
            }
        }
    }
    return $d
}
