# Pure PowerShell YAML 1.2 subset parser and serializer (zero external dependencies)

function Set-DroverYamlStateError {
    param([PSCustomObject]$State, [string]$Message)
    if ($null -eq $State.Error) { $State.Error = $Message }
}

function Parse-DroverYamlSingle {
    param(
        [AllowEmptyString()]
        [string]$Yaml,
        [switch]$CaptureError
    )

    if ([string]::IsNullOrWhiteSpace($Yaml)) {
        if ($CaptureError) { return @{ Succeeded = $true; Value = [ordered]@{}; ErrorMessage = $null } }
        return [ordered]@{}
    }

    $cleanYaml = $Yaml.TrimStart([char]0xFEFF)
    $normalized = $cleanYaml -replace "`r`n", "`n" -replace "`r", "`n"
    $rawLines = $normalized.Split("`n")
    $lines = [System.Collections.Generic.List[object]]::new()
    for ($idx = 0; $idx -lt $rawLines.Length; $idx++) {
        $line = $rawLines[$idx]
        $trimmed = $line.TrimStart(' ')
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) {
            continue
        }
        $indent = $line.Length - $trimmed.Length
        if ($indent -eq 0 -and ($trimmed -match '^---(\s*#.*)?$' -or $trimmed -match '^\.\.\.(\s*#.*)?$')) {
            continue
        }
        $lines.Add([PSCustomObject]@{
            Index  = $idx
            Indent = $indent
            Text   = $trimmed
            Raw    = $line
        })
    }

    if ($lines.Count -eq 0) {
        if ($CaptureError) { return @{ Succeeded = $true; Value = [ordered]@{}; ErrorMessage = $null } }
        return [ordered]@{}
    }

    $state = [PSCustomObject]@{ Pos = 0; Lines = $lines; RawLines = $rawLines; Error = $null }
    $result = Read-DroverYamlNode -State $state -MinIndent 0

    if ($null -eq $state.Error -and $state.Pos -lt $state.Lines.Count) {
        $bad = $state.Lines[$state.Pos]
        $lineNo = $bad.Index + 1
        $snippet = $bad.Text
        if ($snippet.Length -gt 80) { $snippet = $snippet.Substring(0, 77) + '...' }
        if ($bad.Text.StartsWith("`t")) {
            Set-DroverYamlStateError $state "YAML syntax error at line ${lineNo}: tab characters cannot be used for YAML indentation (replace leading tabs with spaces). Line: '$snippet'"
        }
        elseif ($bad.Indent -gt 0) {
            Set-DroverYamlStateError $state "YAML syntax error at line ${lineNo}: unexpected indentation ($($bad.Indent) space(s)) at '$snippet'. Check alignment with the parent key or block scalar indicator ('|' or '>')."
        }
        else {
            $sepCheck = Find-DroverYamlKeySeparator $bad.Text
            if ($sepCheck -eq 0) {
                Set-DroverYamlStateError $state "YAML syntax error at line ${lineNo}: missing mapping key before ':' at '$snippet'."
            }
            elseif ($sepCheck -lt 0) {
                Set-DroverYamlStateError $state "YAML syntax error at line ${lineNo}: expected a 'key: value' mapping entry, found '$snippet'."
            }
            else {
                Set-DroverYamlStateError $state "YAML syntax error at line ${lineNo}: unexpected token '$snippet' after top-level YAML node completed."
            }
        }
    }

    if ($null -ne $state.Error) {
        if ($CaptureError) { return @{ Succeeded = $false; Value = $null; ErrorMessage = $state.Error } }
        throw [System.FormatException]::new((Protect-DroverLogText $state.Error))
    }

    if ($CaptureError) { return @{ Succeeded = $true; Value = $result; ErrorMessage = $null } }
    return $result
}

$script:DroverYamlAsText = $false

function ConvertFrom-DroverYaml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowEmptyString()]
        [string]$Yaml,
        # Keeps numbers, true and false as they are written
        [switch]$AsText,
        # Throws when a setting is there twice, of which only the last would count
        [switch]$UniqueKeys
    )
    # Read as one, several documents would run into each other
    if ($Yaml -match '(?m)^---(\s|$)') {
        $docs = ConvertFrom-DroverYamlDocuments -Yaml $Yaml
        if ($docs.Count -gt 1) { throw [System.FormatException]::new((Protect-DroverLogText "This YAML holds $($docs.Count) documents, separated by '---'. Put each in a file of its own.")) }
    }
    $script:DroverYamlAsText = [bool]$AsText; $script:DroverYamlRepeated = $null
    try {
        $value = Parse-DroverYamlSingle -Yaml $Yaml
        if ($UniqueKeys -and $script:DroverYamlRepeated) { throw [System.FormatException]::new((Protect-DroverLogText "'$($script:DroverYamlRepeated)' is there twice. Put what belongs to it in one place.")) }
        return $value
    }
    finally { $script:DroverYamlAsText = $false }
}

function ConvertFrom-DroverYamlDocuments {
    param(
        [AllowEmptyString()]
        [string]$Yaml,
        [switch]$CaptureError
    )

    $docs = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($Yaml)) {
        if ($CaptureError) { return @{ Succeeded = $true; Documents = $docs.ToArray(); ErrorMessage = $null } }
        return ,$docs.ToArray()
    }

    $cleanYaml = $Yaml.TrimStart([char]0xFEFF)
    $normalized = $cleanYaml -replace "`r`n", "`n" -replace "`r", "`n"
    $rawLines = $normalized.Split("`n")

    # Split multi-document streams on column-0 '---' markers that are NOT inside indented block scalars.
    $chunks = [System.Collections.Generic.List[object]]::new()
    $curLines = [System.Collections.Generic.List[string]]::new()
    $chunkStartLine = 1
    $inBlock = $false
    $blockParentIndent = -1

    for ($i = 0; $i -lt $rawLines.Length; $i++) {
        $rl = $rawLines[$i]
        $trimmed = $rl.TrimStart(' ')
        $indent = $rl.Length - $trimmed.Length

        if ($inBlock) {
            if ($trimmed.Length -gt 0 -and $indent -le $blockParentIndent) {
                $inBlock = $false
            }
        }

        if (-not $inBlock -and $indent -eq 0 -and $trimmed -match '^---(\s*#.*)?$') {
            if ($curLines.Count -gt 0 -and (($curLines -join "`n").Trim().Length -gt 0)) {
                $chunks.Add([PSCustomObject]@{ Text = ($curLines -join "`n"); StartLine = $chunkStartLine })
                $curLines = [System.Collections.Generic.List[string]]::new()
            }
            $chunkStartLine = $i + 2
            continue
        }

        if (-not $inBlock -and $trimmed.Length -gt 0 -and -not $trimmed.StartsWith('#')) {
            $sep = Find-DroverYamlKeySeparator $trimmed
            if ($sep -gt 0) {
                $vp = $trimmed.Substring($sep + 1).Trim()
                if ($vp -match '^([|>])(?:([1-9])([+-])?|([+-])([1-9])?)?\s*(#.*)?$') {
                    $inBlock = $true
                    $blockParentIndent = $indent
                }
            }
        }

        $curLines.Add($rl)
    }

    if ($curLines.Count -gt 0 -and (($curLines -join "`n").Trim().Length -gt 0)) {
        $chunks.Add([PSCustomObject]@{ Text = ($curLines -join "`n"); StartLine = $chunkStartLine })
    }

    if ($chunks.Count -le 1) {
        $res = Parse-DroverYamlSingle -Yaml $cleanYaml -CaptureError
        if (-not $res.Succeeded) {
            if ($CaptureError) { return @{ Succeeded = $false; Documents = @(); ErrorMessage = $res.ErrorMessage } }
            throw [System.FormatException]::new((Protect-DroverLogText $res.ErrorMessage))
        }
        $single = $res.Value
        if ($null -ne $single -and (-not ($single -is [System.Collections.IDictionary]) -or $single.Count -gt 0)) {
            $docs.Add($single)
        }
        if ($CaptureError) { return @{ Succeeded = $true; Documents = $docs.ToArray(); ErrorMessage = $null } }
        return ,$docs.ToArray()
    }

    foreach ($chunk in $chunks) {
        $res = Parse-DroverYamlSingle -Yaml $chunk.Text -CaptureError
        if (-not $res.Succeeded) {
            $msg = $res.ErrorMessage
            if ($chunk.StartLine -gt 1 -and $msg -match 'at line (\d+):') {
                $relLine = [int]$Matches[1]
                $absLine = $relLine + $chunk.StartLine - 1
                $msg = [Regex]::Replace($msg, 'at line \d+:', "at line ${absLine}:", 1)
            }
            if ($CaptureError) { return @{ Succeeded = $false; Documents = @(); ErrorMessage = $msg } }
            throw [System.FormatException]::new((Protect-DroverLogText $msg))
        }
        $parsed = $res.Value
        if ($null -ne $parsed -and (-not ($parsed -is [System.Collections.IDictionary]) -or $parsed.Count -gt 0)) {
            $docs.Add($parsed)
        }
    }

    if ($CaptureError) { return @{ Succeeded = $true; Documents = $docs.ToArray(); ErrorMessage = $null } }
    return ,$docs.ToArray()
}

function Test-DroverYamlQuoteStart {
    <# Whether a quote opens a quoted value. Inside plain text, as in "it's", it is an ordinary character. #>
    param([string]$Text, [int]$Index)
    for ($i = $Index - 1; $i -ge 0; $i--) {
        if ($Text[$i] -eq ' ') { continue }
        # In k:'v' the colon has no space after it, so it is part of the text, unless the key is in quotes
        if ($Text[$i] -eq ':' -and $i -eq $Index - 1) { return $i -gt 0 -and $Text[$i - 1] -in "'", '"' }
        return $Text[$i] -in '[', '{', ',', ':' -or ($i -eq 0 -and $Text[$i] -eq '-')
    }
    return $true
}

function Strip-DroverYamlComment {
    param([string]$Text)
    # Quotes only mean something in a value that starts with one, or in a list or map on one line
    $plain = $Text -notmatch '^\s*[''"\[{]'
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
            if ($ch -eq '"' -or $ch -eq "'") { if (-not $plain -and (Test-DroverYamlQuoteStart $Text $i)) { if ($ch -eq '"') { $inDouble = $true } else { $inSingle = $true } } }
            elseif ($ch -eq '#' -and ($i -eq 0 -or $Text[$i - 1] -match '\s')) {
                return $Text.Substring(0, $i).TrimEnd()
            }
        }
    }
    return $Text.TrimEnd()
}

function Find-DroverYamlKeySeparator {
    <# Where the colon after a key is, or -1. Inside {...} a key in quotes needs no space after the colon, which is how JSON is written. #>
    param([string]$Text, [switch]$InFlow)
    $quotedKey = $InFlow -and $Text -match '^\s*[''"]'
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
            if ($ch -eq '"' -or $ch -eq "'") { if (Test-DroverYamlQuoteStart $Text $i) { if ($ch -eq '"') { $inDouble = $true } else { $inSingle = $true } } }
            elseif ($ch -eq '#' -and $i -gt 0 -and $Text[$i - 1] -match '\s') { return -1 }
            elseif ($ch -eq '[') { $bracketDepth++ }
            elseif ($ch -eq ']') { if ($bracketDepth -gt 0) { $bracketDepth-- } }
            elseif ($ch -eq '{') { $braceDepth++ }
            elseif ($ch -eq '}') { if ($braceDepth -gt 0) { $braceDepth-- } }
            elseif ($ch -eq ':' -and $bracketDepth -eq 0 -and $braceDepth -eq 0) {
                if ($i + 1 -eq $Text.Length -or $Text[$i + 1] -eq ' ' -or $Text[$i + 1] -eq "`t" -or ($quotedKey -and $Text.Substring(0, $i).TrimEnd()[-1] -in "'", '"')) {
                    return $i
                }
            }
        }
    }
    return -1
}

function Split-DroverYamlFlow {
    <# Splits on commas outside quotes and brackets. -Expression reads the arguments of an ARM function, as in concat('a,b', toLower('c')). #>
    param([string]$Inner, [switch]$Expression)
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
            if ($ch -in '"', "'") { if ($Expression -or (Test-DroverYamlQuoteStart $Inner $i)) { if ($ch -eq '"') { $inDouble = $true } else { $inSingle = $true } }; [void]$sb.Append($ch) }
            elseif ($ch -in '[', '{' -or ($Expression -and $ch -eq '(')) { $depth++; [void]$sb.Append($ch) }
            elseif ($ch -in ']', '}' -or ($Expression -and $ch -eq ')')) { if ($depth -gt 0) { $depth-- }; [void]$sb.Append($ch) }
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
                $sep = Find-DroverYamlKeySeparator $p -InFlow
                # An entry without a value ({a, b: 1}) is a key set to nothing
                if ($sep -lt 0 -and $p) { $map[(Unquote-DroverYamlKey $p)] = $null }
                if ($sep -gt 0) {
                    $k = Unquote-DroverYamlKey ($p.Substring(0, $sep).Trim())
                    $v = Parse-DroverYamlScalar ($p.Substring($sep + 1).Trim())
                    if ($map.Contains($k)) { $script:DroverYamlRepeated = $k }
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
                switch -CaseSensitive ($inner[$i]) {
                    'n' { [void]$sb.Append("`n") }
                    'r' { [void]$sb.Append("`r") }
                    't' { [void]$sb.Append("`t") }
                    '\' { [void]$sb.Append('\') }
                    '"' { [void]$sb.Append('"') }
                    '/' { [void]$sb.Append('/') }
                    { $_ -ceq 'x' -or $_ -ceq 'u' -or $_ -ceq 'U' } {
                        $digits = @{ 120 = 2; 117 = 4; 85 = 8 }[[int]$inner[$i]]
                        $hex = if ($i + $digits -lt $inner.Length) { $inner.Substring($i + 1, $digits) } else { '' }
                        if ($hex -match '^[0-9A-Fa-f]+$') { [void]$sb.Append([char]::ConvertFromUtf32([Convert]::ToInt32($hex, 16))); $i += $digits }
                        else { [void]$sb.Append('\'); [void]$sb.Append($inner[$i]) }
                        break
                    }
                    '0' { [void]$sb.Append([char]0) }
                    'e' { [void]$sb.Append([char]27) }
                    ' ' { [void]$sb.Append(' ') }
                    "`t" { [void]$sb.Append("`t") }
                    'a' { [void]$sb.Append([char]7) }
                    'b' { [void]$sb.Append([char]8) }
                    'v' { [void]$sb.Append([char]11) }
                    'f' { [void]$sb.Append([char]12) }
                    'N' { [void]$sb.Append([char]0x85) }
                    '_' { [void]$sb.Append([char]0xA0) }
                    'L' { [void]$sb.Append([char]0x2028) }
                    'P' { [void]$sb.Append([char]0x2029) }
                    default { [void]$sb.Append('\'); [void]$sb.Append($inner[$i]) }
                }
            }
            else { [void]$sb.Append($inner[$i]) }
        }
        return $sb.ToString()
    }

    if ($script:DroverYamlAsText) { return $s }
    if ($s -ceq 'true' -or $s -ceq 'True' -or $s -ceq 'TRUE') { return $true }
    if ($s -ceq 'false' -or $s -ceq 'False' -or $s -ceq 'FALSE') { return $false }

    if ($s -match '^-?(?:0|[1-9][0-9]*)$') {
        $intVal = 0L
        if ([long]::TryParse($s, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$intVal)) {
            if ($intVal -ge [int]::MinValue -and $intVal -le [int]::MaxValue) { return [int]$intVal }
            return $intVal
        }
    }
    if ($s -match '^-?(?:0|[1-9][0-9]*)\.[0-9]+$') {
        $dblVal = 0.0
        if ([double]::TryParse($s, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dblVal) -and -not [double]::IsNaN($dblVal) -and -not [double]::IsInfinity($dblVal)) {
            # A version such as 1.10 is not the number 1.1
            return $(if ($dblVal.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture) -ceq $s) { $dblVal } else { $s })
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
    $explicitIndent = 0
    if ($Indicator -match '([1-9])') { $explicitIndent = [int]$Matches[1] }

    $rawLines = $State.RawLines
    $blockIndent = if ($explicitIndent -gt 0) { $ParentIndent + $explicitIndent } else { -1 }
    $collected = [System.Collections.Generic.List[string]]::new()
    $rawIdx = $HeaderRawIndex + 1

    while ($rawIdx -lt $rawLines.Length) {
        $rl = $rawLines[$rawIdx]
        if ($rl.Trim().Length -eq 0) {
            # Spaces beyond the indentation belong to the text
            $spaces = $rl.Length - $rl.TrimStart(' ').Length
            $collected.Add($(if ($blockIndent -ge 0 -and $spaces -ge $blockIndent) { $rl.Substring($blockIndent) } else { '' }))
            $rawIdx++
            continue
        }
        $leading = $rl.Length - $rl.TrimStart(' ').Length
        if ($leading -le $ParentIndent) { break }
        if ($blockIndent -lt 0) { $blockIndent = $leading }
        if ($leading -lt $blockIndent) {
            if ($explicitIndent -gt 0) {
                Set-DroverYamlStateError $State "YAML syntax error at line $($rawIdx + 1): block scalar line indentation ($leading space(s)) is less than explicit block indentation ($blockIndent space(s))."
                return $null
            }
            break
        }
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
        # One line break becomes a space and n blank lines become n line breaks, except next to an indented line, where every
        # break is kept
        $blanks = 0; $previous = $null
        foreach ($line in $collected) {
            if ($line -eq '') { $blanks++; continue }
            if ($null -eq $previous) { [void]$sb.Append("`n" * $blanks) }
            elseif ($previous -match '^\s' -or $line -match '^\s') { [void]$sb.Append("`n" * ($blanks + 1)) }
            elseif ($blanks -eq 0) { [void]$sb.Append(' ') }
            else { [void]$sb.Append("`n" * $blanks) }
            [void]$sb.Append($line)
            $previous = $line; $blanks = 0
        }
        [void]$sb.Append("`n" * $blanks)
        $result = $sb.ToString()
    }
    else {
        $result = ($collected -join "`n")
    }

    if ($chomp -eq 'clip' -and $result.Length -gt 0) { return $result + "`n" }
    # At the end of the file, the break after the last line is already there as an empty line
    if ($chomp -eq 'keep' -and $rawIdx -lt $rawLines.Length) { return $result + "`n" }
    return $result
}

function Find-DroverYamlClosingQuote {
    param([string]$Text, [char]$QuoteChar)
    if ($QuoteChar -eq "'") {
        for ($i = 1; $i -lt $Text.Length; $i++) {
            if ($Text[$i] -eq "'") {
                if ($i + 1 -lt $Text.Length -and $Text[$i + 1] -eq "'") { $i++; continue }
                return $i
            }
        }
        return -1
    }
    $escaped = $false
    for ($i = 1; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($escaped) { $escaped = $false; continue }
        if ($ch -eq '\') { $escaped = $true; continue }
        if ($ch -eq '"') { return $i }
    }
    return -1
}

function Read-DroverYamlInlineValue {
    param(
        [PSCustomObject]$State,
        [string]$ValPart,
        [int]$BaseIndent,
        [int]$HeaderRawIndex,
        [string]$KeyName = ''
    )

    $keyHint = if (-not [string]::IsNullOrWhiteSpace($KeyName)) { " for key '$KeyName'" } else { '' }
    $startLine = $HeaderRawIndex + 1

    # 1. Single- or double-quoted scalar (single-line or multi-line)
    if ($ValPart.Length -gt 0 -and ($ValPart[0] -eq "'" -or $ValPart[0] -eq '"')) {
        $qChar = $ValPart[0]
        $qLabel = if ($qChar -eq "'") { 'single' } else { 'double' }
        $combined = $ValPart
        $closeIdx = Find-DroverYamlClosingQuote -Text $combined -QuoteChar $qChar

        if ($closeIdx -lt 0) {
            # A line break in quoted text is read as a space, and a blank line as a line break. In double quotes, a backslash at the
            # end of a line joins it to the next one, whose own leading spaces are written as "\ ".
            $sb = [System.Text.StringBuilder]::new()
            $append = {
                # Adds a line, and says whether it is joined to the next one
                param([string]$Line)
                $kept = $Line.TrimEnd()
                $slashes = $kept.Length - $kept.TrimEnd('\').Length
                $joined = $false
                if ($qChar -eq '"' -and $slashes % 2 -eq 1) {
                    if ($kept.Length -lt $Line.Length) { $kept += ' ' } # an escaped space
                    else { $joined = $true; $kept = $kept.Substring(0, $kept.Length - 1) }
                }
                [void]$sb.Append($kept)
                $joined
            }
            # The value comes without the spaces at the end of its line, which matter after a backslash
            $joined = & $append "$ValPart$(if ($State.RawLines[$HeaderRawIndex] -match '\s\z') { ' ' })"
            $rawIdx = $HeaderRawIndex + 1
            $blankRun = 0
            $found = $false
            while ($rawIdx -lt $State.RawLines.Length) {
                $rl = $State.RawLines[$rawIdx]
                $trimmed = $rl.Trim()
                if ($trimmed.Length -eq 0) {
                    $blankRun++
                    $rawIdx++
                    continue
                }
                if ($blankRun -gt 0) {
                    for ($b = 0; $b -lt $blankRun; $b++) { [void]$sb.Append("`n") }
                    $blankRun = 0
                }
                elseif (-not $joined) {
                    [void]$sb.Append(' ')
                }
                $joined = & $append $rl.TrimStart()
                $rawIdx++
                if ($trimmed.IndexOf($qChar) -lt 0) { continue }
                $combined = $sb.ToString()
                $closeIdx = Find-DroverYamlClosingQuote -Text $combined -QuoteChar $qChar
                if ($closeIdx -ge 0) { $found = $true; break }
            }
            while ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Index -lt $rawIdx) {
                $State.Pos++
            }
            if (-not $found) {
                Set-DroverYamlStateError $State "YAML syntax error at line ${startLine}: unterminated ${qLabel}-quoted string${keyHint}."
                return $null
            }
        }

        $trailing = if ($closeIdx + 1 -lt $combined.Length) { $combined.Substring($closeIdx + 1).Trim() } else { '' }
        if ($trailing.Length -gt 0 -and -not $trailing.StartsWith('#')) {
            Set-DroverYamlStateError $State "YAML syntax error at line ${startLine}: unexpected trailing content '$trailing' after closing quote${keyHint}."
            return $null
        }
        $quotedPart = $combined.Substring(0, $closeIdx + 1)
        return (Parse-DroverYamlScalar $quotedPart)
    }

    # 2. Flow sequence [...] or flow mapping {...} (single-line or multi-line)
    if ($ValPart.Length -gt 0 -and ($ValPart[0] -eq '[' -or $ValPart[0] -eq '{')) {
        $openChar = $ValPart[0]
        $sb = [System.Text.StringBuilder]::new()
        $stack = [System.Collections.Generic.Stack[char]]::new()
        $inS = $false; $inD = $false; $esc = $false
        $curText = $ValPart
        $curLineNo = $startLine

        while ($true) {
            for ($i = 0; $i -lt $curText.Length; $i++) {
                $ch = $curText[$i]
                if ($esc) { [void]$sb.Append($ch); $esc = $false; continue }
                if ($inD) {
                    if ($ch -eq '\') { $esc = $true }
                    elseif ($ch -eq '"') { $inD = $false }
                    [void]$sb.Append($ch); continue
                }
                if ($inS) {
                    if ($ch -eq "'") {
                        if ($i + 1 -lt $curText.Length -and $curText[$i + 1] -eq "'") { [void]$sb.Append("''"); $i++; continue }
                        $inS = $false
                    }
                    [void]$sb.Append($ch); continue
                }
                if ($ch -eq '#' -and ($i -eq 0 -or $curText[$i - 1] -match '\s')) { break }
                if ($ch -in '"', "'") {
                    [void]$sb.Append($ch)
                    if (Test-DroverYamlQuoteStart $sb.ToString() ($sb.Length - 1)) { if ($ch -eq '"') { $inD = $true } else { $inS = $true } }
                    continue
                }
                if ($ch -eq '[' -or $ch -eq '{') { $stack.Push($ch); [void]$sb.Append($ch); continue }
                if ($ch -eq ']' -or $ch -eq '}') {
                    if ($stack.Count -eq 0) {
                        Set-DroverYamlStateError $State "YAML syntax error at line ${curLineNo}: unexpected closing '$ch'${keyHint}."
                        return $null
                    }
                    $top = $stack.Pop()
                    $expected = if ($top -eq '[') { ']' } else { '}' }
                    if ($ch -ne $expected) {
                        Set-DroverYamlStateError $State "YAML syntax error at line ${curLineNo}: mismatched closing delimiter '$ch' (expected '$expected')${keyHint}."
                        return $null
                    }
                    [void]$sb.Append($ch); continue
                }
                [void]$sb.Append($ch)
            }

            if ($stack.Count -eq 0 -and -not $inS -and -not $inD) { break }
            if ($State.Pos -ge $State.Lines.Count) {
                Set-DroverYamlStateError $State "YAML syntax error at line ${startLine}: unterminated flow collection ('$openChar')${keyHint}."
                return $null
            }
            $joined = $false
            if ($esc) {
                # A backslash at the end of a line joins it to the next one, unless a space follows
                $esc = $false
                if ($State.RawLines[$curLineNo - 1] -match '\s\z') { [void]$sb.Append(' ') }
                else { $joined = $true; $sb.Length-- }
            }
            $nextLine = $State.Lines[$State.Pos]
            $State.Pos++
            $curText = $nextLine.Text
            $curLineNo = $nextLine.Index + 1
            if (-not $joined) { [void]$sb.Append(' ') }
        }

        return , (Parse-DroverYamlScalar $sb.ToString().Trim())
    }

    # 3. Plain scalar (possibly continuing onto more-indented lines without key separator)
    $firstPlain = (Strip-DroverYamlComment $ValPart).Trim()
    $contParts = [System.Collections.Generic.List[string]]::new()
    $prevRawIdx = $HeaderRawIndex
    while ($State.Pos -lt $State.Lines.Count) {
        $next = $State.Lines[$State.Pos]
        if ($next.Indent -le $BaseIndent) { break }
        if ($next.Text.StartsWith("`t")) { break }
        if ($next.Text -eq '-' -or $next.Text.StartsWith('- ')) { break }
        if ((Find-DroverYamlKeySeparator $next.Text) -ge 0) { break }
        $seg = (Strip-DroverYamlComment $next.Text).Trim()
        $blankBetween = ($next.Index - $prevRawIdx - 1)
        if ($blankBetween -gt 0) {
            $contParts.Add(("`n" * $blankBetween) + $seg)
        }
        else {
            $contParts.Add(' ' + $seg)
        }
        $prevRawIdx = $next.Index
        $State.Pos++
    }
    if ($contParts.Count -gt 0) {
        return ($firstPlain + ($contParts -join ''))
    }
    return , (Parse-DroverYamlScalar $ValPart)
}

function Read-DroverYamlNode {
    param(
        [PSCustomObject]$State,
        [int]$MinIndent
    )

    if ($null -ne $State.Error -or $State.Pos -ge $State.Lines.Count) { return $null }
    $cur = $State.Lines[$State.Pos]
    if ($cur.Text.StartsWith("`t")) {
        Set-DroverYamlStateError $State "YAML syntax error at line $($cur.Index + 1): tab characters cannot be used for YAML indentation (replace leading tabs with spaces)."
        return $null
    }
    if ($cur.Indent -lt $MinIndent) { return $null }

    if ($cur.Text -eq '-' -or $cur.Text.StartsWith('- ')) {
        return ,(Read-DroverYamlSequence -State $State -BaseIndent $cur.Indent)
    }

    $sep = Find-DroverYamlKeySeparator $cur.Text
    if ($sep -eq 0) {
        Set-DroverYamlStateError $State "YAML syntax error at line $($cur.Index + 1): missing mapping key before ':' at '$($cur.Text)'."
        return $null
    }
    if ($sep -gt 0) {
        return (Read-DroverYamlMapping -State $State -BaseIndent $cur.Indent)
    }

    $State.Pos++
    return , (Read-DroverYamlInlineValue -State $State -ValPart $cur.Text -BaseIndent ([Math]::Max($MinIndent, 1) - 1) -HeaderRawIndex $cur.Index)
}

function Read-DroverYamlSequence {
    param(
        [PSCustomObject]$State,
        [int]$BaseIndent
    )

    $list = [System.Collections.Generic.List[object]]::new()
    while ($null -eq $State.Error -and $State.Pos -lt $State.Lines.Count) {
        $cur = $State.Lines[$State.Pos]
        if ($cur.Text.StartsWith("`t")) {
            Set-DroverYamlStateError $State "YAML syntax error at line $($cur.Index + 1): tab characters cannot be used for YAML indentation (replace leading tabs with spaces)."
            return ,$list.ToArray()
        }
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

        if ($afterDash -match '^([|>](?:[1-9][+-]?|[+-][1-9]?|[+-])?)\s*(#.*)?$') {
            $list.Add((Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $itemRawIdx -Indicator $Matches[1]))
            continue
        }

        $sep = Find-DroverYamlKeySeparator $afterDash
        if ($sep -gt 0) {
            # Inline mapping starting on the "- key: val" line
            $mapIndent = $BaseIndent + 2
            $map = [ordered]@{}
            $k = Unquote-DroverYamlKey ($afterDash.Substring(0, $sep))
            $valPart = $afterDash.Substring($sep + 1).Trim()
            if ($valPart -match '^([|>](?:[1-9][+-]?|[+-][1-9]?|[+-])?)\s*(#.*)?$') {
                $map[$k] = Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $itemRawIdx -Indicator $Matches[1]
            }
            elseif ($valPart.Length -eq 0 -or $valPart.StartsWith('#')) {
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
                $map[$k] = Read-DroverYamlInlineValue -State $State -ValPart $valPart -BaseIndent $mapIndent -HeaderRawIndex $itemRawIdx -KeyName $k
            }

            if ($State.Pos -lt $State.Lines.Count -and $State.Lines[$State.Pos].Indent -gt $BaseIndent) {
                $childIndent = $State.Lines[$State.Pos].Indent
                $rest = Read-DroverYamlMapping -State $State -BaseIndent $childIndent
                if ($rest -is [System.Collections.IDictionary]) {
                    foreach ($rk in $rest.Keys) { if ($map.Contains($rk)) { $script:DroverYamlRepeated = $rk }; $map[$rk] = $rest[$rk] }
                }
            }
            $list.Add($map)
        }
        else {
            $list.Add((Read-DroverYamlInlineValue -State $State -ValPart $afterDash -BaseIndent $BaseIndent -HeaderRawIndex $itemRawIdx))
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
    while ($null -eq $State.Error -and $State.Pos -lt $State.Lines.Count) {
        $cur = $State.Lines[$State.Pos]
        if ($cur.Text.StartsWith("`t")) {
            Set-DroverYamlStateError $State "YAML syntax error at line $($cur.Index + 1): tab characters cannot be used for YAML indentation (replace leading tabs with spaces)."
            return $map
        }
        if ($cur.Indent -lt $BaseIndent) { break }
        if ($cur.Indent -gt $BaseIndent) { break }
        if ($cur.Text -eq '-' -or $cur.Text.StartsWith('- ')) { break }

        $sep = Find-DroverYamlKeySeparator $cur.Text
        if ($sep -eq 0) {
            Set-DroverYamlStateError $State "YAML syntax error at line $($cur.Index + 1): missing mapping key before ':' at '$($cur.Text)'."
            return $map
        }
        if ($sep -lt 0) { break }

        $key = Unquote-DroverYamlKey ($cur.Text.Substring(0, $sep))
        if ($map.Contains($key)) { $script:DroverYamlRepeated = $key }
        $valPart = $cur.Text.Substring($sep + 1).Trim()
        $headerRawIdx = $cur.Index
        $State.Pos++

        if ($valPart -match '^([|>](?:[1-9][+-]?|[+-][1-9]?|[+-])?)\s*(#.*)?$') {
            $map[$key] = Read-DroverYamlBlockScalar -State $State -ParentIndent $BaseIndent -HeaderRawIndex $headerRawIdx -Indicator $Matches[1]
            continue
        }

        if ($valPart.Length -eq 0 -or $valPart.StartsWith('#')) {
            if ($State.Pos -lt $State.Lines.Count) {
                $next = $State.Lines[$State.Pos]
                if ($next.Text.StartsWith("`t")) {
                    Set-DroverYamlStateError $State "YAML syntax error at line $($next.Index + 1): tab characters cannot be used for YAML indentation (replace leading tabs with spaces)."
                    return $map
                }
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

        $map[$key] = Read-DroverYamlInlineValue -State $State -ValPart $valPart -BaseIndent $BaseIndent -HeaderRawIndex $headerRawIdx -KeyName $key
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
    if ($s -match '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F\u2028\u2029\uFEFF]') {
        # YAML does not allow these characters, or takes them for a line break
        $sb = [System.Text.StringBuilder]::new('"')
        foreach ($ch in $s.Replace("`r`n", "`n").ToCharArray()) {
            $n = [int]$ch
            if ($ch -eq '"' -or $ch -eq '\') { [void]$sb.Append('\').Append($ch) }
            elseif ($n -eq 10) { [void]$sb.Append('\n') }
            elseif ($n -lt 32 -or ($n -ge 127 -and $n -lt 160) -or $n -in 0x2028, 0x2029, 0xFEFF) { [void]$sb.Append('\u').Append($n.ToString('X4')) }
            else { [void]$sb.Append($ch) }
        }
        return $sb.Append('"').ToString()
    }
    if ($s.Contains("`n")) {
        # A block cannot show where indentation starts when the text itself starts with a space
        if ($s -match '^\s') { return '"' + $s.Replace('\', '\\').Replace('"', '\"').Replace("`r`n", '\n').Replace("`r", '\n').Replace("`n", '\n').Replace("`t", '\t') + '"' }
        $pad = ' ' * ($Indent + 2)
        $text = $s -replace "`r`n", "`n" -replace "`r", "`n"
        # "|+" keeps every line break at the end. The last one comes from whoever writes this value.
        if ($text.EndsWith("`n`n")) { return "|+`n" + (($text.Substring(0, $text.Length - 1).Split("`n") | ForEach-Object { if ($_.Length -eq 0) { '' } else { "$pad$_" } }) -join "`n") }
        $lines = $text.TrimEnd("`n").Split("`n")
        # "|-" when the text does not end in a newline, because "|" would add one
        return $(if ($s.EndsWith("`n")) { "|`n" } else { "|-`n" }) + (($lines | ForEach-Object { if ($_.Length -eq 0) { '' } else { "$pad$_" } }) -join "`n")
    }
    # Quote anything another YAML reader could take for a boolean, null, number or date
    $needsQuote = $s -match '^(true|false|null|~|yes|no|on|off|y|n|[-+.]?\d[\d._:+eExXa-fA-F-]*|\.(inf|nan))$' -or $s -match '^[?=]' -or
                  $s -match "[:#\[\]\{\},&*!|>''""%@``\r\t]|^\s|\s$|^-|\\"
    if ($needsQuote) {
        $escaped = $s.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`t", '\t')
        return "`"$escaped`""
    }
    return $s
}

function ConvertTo-DroverYaml {
    <# Writes a value as block YAML: maps, lists and objects nested to any depth. Null values are left out of maps. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object]$InputObject,

        [int]$Indent = 0
    )

    $kind = Get-DroverYamlNodeKind $InputObject
    if ($kind -eq 'scalar') { return (Format-DroverYamlScalar -Value $InputObject -Indent $Indent) + "`n" }
    $pad = ' ' * $Indent
    $sb = [System.Text.StringBuilder]::new()

    if ($kind -eq 'list') {
        foreach ($item in $InputObject) {
            $itemKind = Get-DroverYamlNodeKind $item
            if ($itemKind -eq 'scalar') { [void]$sb.Append("$pad- $(Format-DroverYamlScalar -Value $item -Indent $Indent)`n"); continue }
            $text = ConvertTo-DroverYaml -InputObject $item -Indent ($Indent + 2)
            # The dash takes the place of the first line's indentation
            if ($text.StartsWith("$pad  ")) { $text = "$pad- " + $text.Substring($Indent + 2) } else { $text = "$pad- $text" }
            [void]$sb.Append($text)
        }
        if ($sb.Length -eq 0) { return "[]`n" }
        return $sb.ToString()
    }

    $map = if ($InputObject -is [System.Collections.IDictionary]) { $InputObject } else { Convert-DroverObjectToOrderedDict $InputObject }
    foreach ($k in $map.Keys) {
        $v = $map[$k]
        if ($null -eq $v) { continue }
        $key = if ([string]$k -match '[:#\s\[\]\{\},''"\\]') { "`"$(([string]$k).Replace('\', '\\').Replace('"', '\"'))`"" } else { [string]$k }
        $childKind = Get-DroverYamlNodeKind $v
        if ($childKind -eq 'scalar') { [void]$sb.Append("$pad${key}: $(Format-DroverYamlScalar -Value $v -Indent $Indent)`n"); continue }
        $text = ConvertTo-DroverYaml -InputObject $v -Indent ($Indent + 2)
        if ($text -in "{}`n", "[]`n") { [void]$sb.Append("$pad${key}: $text") } else { [void]$sb.Append("$pad${key}:`n$text") }
    }
    if ($sb.Length -eq 0) { return "{}`n" }
    return $sb.ToString()
}

function Get-DroverYamlNodeKind {
    param([object]$Value)
    if ($null -eq $Value) { return 'scalar' }
    # Look through the wrapper PowerShell puts on values that came down a pipeline
    $base = $Value.PSObject.BaseObject
    if ($base -is [string] -or $base -is [ValueType]) { return 'scalar' }
    if ($base -is [System.Collections.IDictionary]) { return 'map' }
    if ($base -is [System.Collections.IEnumerable]) { return 'list' }
    if ($Value -is [System.Management.Automation.PSObject]) { return 'map' }
    return 'scalar'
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
            if ($name.Length -gt 0 -and $name -notin 'DeployedAs', 'FormerIds', 'SharedFormerIds', 'IgnoredSettings', 'FromPackage', 'NamedByFile') {
                $camel = [char]::ToLowerInvariant($name[0]) + $name.Substring(1)
                $d[$camel] = $p.Value
            }
        }
    }
    return $d
}
