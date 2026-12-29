# Operational and health services: Drift, Backup/Restore, Rule/Source Health, Bulk Edit, Templates, Backtest, Doctor, Table Usage, Coverage

function ConvertTo-DroverNormalizedVersion {
    param([string]$RawVersion)
    $s = if ([string]::IsNullOrWhiteSpace($RawVersion)) { '' } else { $RawVersion.Trim().TrimStart('v', 'V') }
    $cut = $s.IndexOfAny([char[]]@('-', '+'))
    if ($cut -ge 0) { $s = $s.Substring(0, $cut) }
    $parsed = $null
    if ([version]::TryParse($s, [ref]$parsed)) {
        return [version]::new($parsed.Major, [Math]::Max(0, $parsed.Minor), [Math]::Max(0, $parsed.Build), [Math]::Max(0, $parsed.Revision))
    }
    $maj = 0
    if ([int]::TryParse($s, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$maj) -and $maj -ge 0) {
        return [version]::new($maj, 0, 0, 0)
    }
    return [version]::new(0, 0, 0, 0)
}

$script:DroverSolutionNotOffered = 'Not found in the Content Hub catalogue, so it cannot be installed'

function Get-DroverSolutionStep {
    <#
    What installing a Content Hub solution would do. Content Hub only offers the current version of a solution, so a version asked for is a
    wish: an older one cannot be installed, and must not be taken for a change that every deployment makes again. -Installed is $null when
    the solution is not installed. -Offered is '' when it is not in the catalogue, and $null when the catalogue was not read.
    The CLI has the same rules, and both are tested with tests/shared/solution-versions.json.
    #>
    param([AllowNull()][object]$Wanted, [AllowNull()][object]$Installed, [AllowNull()][object]$Offered = $null)
    $step = { param([string]$Operation, [string]$Reason) [PSCustomObject]@{ Operation = $Operation; Reason = $Reason } }
    $order = { param($A, $B) (ConvertTo-DroverNormalizedVersion ([string]$A)).CompareTo((ConvertTo-DroverNormalizedVersion ([string]$B))) }
    $asked = -not [string]::IsNullOrWhiteSpace([string]$Wanted)
    if ($null -eq $Installed) {
        if ($null -eq $Offered) { return & $step 'Create' 'Install Content Hub solution' }
        if ($Offered -eq '') { return & $step 'Create' $script:DroverSolutionNotOffered }
        if (-not $asked -or (& $order $Wanted $Offered) -eq 0) { return & $step 'Create' "Install Content Hub solution ($Offered)" }
        return & $step 'Create' "Install Content Hub solution ($Offered). Content Hub does not offer $Wanted, the version asked for"
    }
    if (-not $asked -or (& $order $Wanted $Installed) -eq 0) { return & $step 'Unchanged' "Installed ($Installed)" }
    if ((& $order $Wanted $Installed) -lt 0) { return & $step 'Unchanged' "Installed ($Installed), newer than $Wanted, the version asked for" }
    if ($null -eq $Offered -or ($Offered -ne '' -and (& $order $Wanted $Offered) -eq 0)) { return & $step 'Update' "Upgrade $Installed -> $Wanted" }
    if ($Offered -eq '') { return & $step 'Unchanged' "Installed ($Installed). It is no longer in the Content Hub catalogue, so it cannot be upgraded to $Wanted" }
    if ((& $order $Installed $Offered) -lt 0) { return & $step 'Update' "Upgrade $Installed -> $Offered. Content Hub does not offer $Wanted, the version asked for" }
    return & $step 'Unchanged' "Installed ($Installed). Content Hub does not offer $Wanted, the version asked for"
}

function Get-DroverOfferedSolutionVersion {
    <# The version Content Hub offers, '' when the solution is not in the catalogue, or $null when that cannot be told. #>
    param([object]$Client, [string]$ContentId, [AllowNull()][object[]]$Catalogue = $null)
    try {
        if ($null -eq $Catalogue) { $Catalogue = @(Invoke-DroverClient -Client $Client -Action 'ListContentHubCatalog' -Payload @{ Filter = '' }) }
        # The catalogue of a workspace is never empty
        if (@($Catalogue).Count -eq 0) { return $null }
        $listed = @($Catalogue | Where-Object { $_.ContentId -ieq $ContentId }) | Select-Object -First 1 -Wait
        if ($listed) { return $(if ([string]::IsNullOrWhiteSpace([string]$listed.Version)) { $null } else { [string]$listed.Version }) }
        # It may be named by its product ID, which the list does not show
        $package = Invoke-DroverClient -Client $Client -Action 'GetContentProductPackage' -Payload @{ ContentId = $ContentId }
        if ($null -eq $package) { return '' }
        $version = [string](Get-DroverDictValue (Get-DroverDictValue $package @('properties')) @('version') '')
        return $(if ($version) { $version } else { $null })
    }
    catch { return $null }
}

function Get-DroverAbsorbBlocker {
    <# Says why a source file must not be overwritten with a live rule, or returns $null when it holds one native YAML rule. #>
    param([string]$Path, [object[]]$BundleRules = @())
    if ($Path -notmatch '\.ya?ml$') { return 'is not a YAML file' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'does not exist' }
    try { $text = [System.IO.File]::ReadAllText($Path) }
    catch { return "could not be read ($($_.Exception.GetBaseException().Message))" }
    if ($text -match '(?m)^logsource:' -and $text -match '(?m)^detection:') { return 'is a Sigma rule; edit the Sigma source instead' }
    $parsed = ConvertFrom-DroverYamlDocuments -Yaml $text -CaptureError
    if (-not $parsed.Succeeded) { return "could not be parsed as YAML ($($parsed.ErrorMessage))" }
    if (@($parsed.Documents).Count -gt 1) { return 'contains multiple YAML documents' }
    if (@($BundleRules | Where-Object { $_ -and $_.SourcePath -and $_.SourcePath -ceq $Path }).Count -gt 1) { return 'holds several rules' }
    return $null
}

function Restore-DroverLineEndings {
    <# Gives the lines that did not change their own line endings back, and the blank lines at the end of the file. #>
    param([string]$Original, [string]$Edited)
    $old = $Original.Split("`n") # each keeps its `r
    $end = $old.Count
    while ($end -gt 0 -and $old[$end - 1].TrimEnd("`r").Length -eq 0) { $end-- }
    $now = $Edited.TrimEnd("`n").Split("`n")
    $cr = if ($old[0].EndsWith("`r")) { "`r" } else { '' }
    $most = [Math]::Min($end, $now.Count); $first = 0; $last = 0
    while ($first -lt $most -and $old[$first].TrimEnd("`r") -ceq $now[$first]) { $first++ }
    while ($last -lt $most - $first -and $old[$end - 1 - $last].TrimEnd("`r") -ceq $now[$now.Count - 1 - $last]) { $last++ }
    $lines = [string[]]@(for ($i = 0; $i -lt $now.Count; $i++) { if ($i -lt $first) { $old[$i] } elseif ($i -ge $now.Count - $last) { $old[$end - ($now.Count - $i)] } else { $now[$i] + $cr } })
    # The last line of a file may have no line ending, and needs one when something is added after it
    if ($end -eq $old.Count -and $first -eq $end -and $lines.Count -gt $first -and -not $lines[$first - 1].EndsWith("`r")) { $lines[$first - 1] += $cr }
    $tail = if ($end -lt $old.Count) { "`n" + ($old[$end..($old.Count - 1)] -join "`n") } elseif ($last -gt 0) { '' } else { "`n" }
    return ($lines -join "`n") + $tail
}

function Edit-DroverYamlFields {
    <#
    Replaces single top-level fields in YAML text and leaves everything else, including comments and keys Drover does not use, as it
    is. Each edit has Keys (the names a file may use for the field, the preferred one first) and Value; an empty value removes the
    field. The result is read back, and $null is returned unless it is the original with only those fields changed.
    #>
    param([string]$Text, [object[]]$Edits)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([string[]]($Text.Replace("`r`n", "`n").TrimEnd("`n").Split("`n")))
    $pattern = '^(?:(?<bare>[A-Za-z_][\w-]*)|"(?<double>[^"]+)"|''(?<single>[^'']+)'')\s*:(?:\s|$)'
    $keyOf = {
        param([string]$Line)
        $m = [regex]::Match($Line, $pattern)
        if ($m.Success) { "$($m.Groups['bare'].Value)$($m.Groups['double'].Value)$($m.Groups['single'].Value)" }
    }
    # A block runs to the next top-level key, less the blank lines and comments before it. List items may start in the first column too.
    $findBlock = {
        param([string]$Key)
        for ($s = 0; $s -lt $lines.Count; $s++) { if ((& $keyOf $lines[$s]) -ieq $Key) { break } }
        if ($s -ge $lines.Count) { return }
        $e = $s + 1
        while ($e -lt $lines.Count -and -not (& $keyOf $lines[$e]) -and $lines[$e] -notin '---', '...') { $e++ }
        while ($e -gt $s + 1 -and ([string]::IsNullOrWhiteSpace($lines[$e - 1]) -or $lines[$e - 1].StartsWith('#'))) { $e-- }
        @{ Start = $s; Count = $e - $s }
    }
    $render = {
        param([string]$Key, $Value)
        $isList = $Value -is [System.Collections.ICollection]
        if ($null -eq $Value -or ($Value -is [string] -and $Value -eq '') -or ($isList -and $Value.Count -eq 0)) { return '' }
        if ($Key -ieq 'eventGroupingSettings') { $Value = @{ aggregationKind = $Value } }
        (ConvertTo-DroverYaml ([ordered]@{ $Key = $Value })).TrimEnd("`n")
    }

    if (@($lines | Where-Object { & $keyOf $_ }).Count -eq 0) { return $null }
    $written = [System.Collections.Generic.List[object]]::new()
    foreach ($edit in $Edits) {
        $found = @($edit.Keys | Where-Object { & $findBlock $_ })
        $key = if ($found.Count -gt 0) { $found[0] } else { @($edit.Keys)[0] }
        # Two names for one field: the loader merges them, so only one may stay
        foreach ($extra in @($found | Select-Object -Skip 1)) { $b = & $findBlock $extra; $lines.RemoveRange($b.Start, $b.Count) }
        $yaml = & $render $key $edit.Value
        $block = [string[]]@(if ($yaml) { $yaml.Split("`n") })
        $at = & $findBlock $key
        if ($at) { $lines.RemoveRange($at.Start, $at.Count); $lines.InsertRange($at.Start, $block) } else { $lines.AddRange($block) }
        $written.Add(@{ Keys = $edit.Keys; Key = $key; Yaml = $yaml })
    }
    $edited = ($lines -join "`n") + "`n"

    $before = ConvertFrom-DroverYamlDocuments -Yaml $Text -CaptureError
    $after = ConvertFrom-DroverYamlDocuments -Yaml $edited -CaptureError
    if (-not $before.Succeeded -or -not $after.Succeeded -or @($before.Documents).Count -ne 1 -or @($after.Documents).Count -ne 1) { return $null }
    $expected = [ordered]@{}
    foreach ($k in $before.Documents[0].Keys) { $expected[$k] = $before.Documents[0][$k] }
    foreach ($w in $written) {
        foreach ($k in @($expected.Keys | Where-Object { $w.Keys -contains $_ })) { $expected.Remove($k) }
        if ($w.Yaml) { $expected[$w.Key] = (ConvertFrom-DroverYaml $w.Yaml)[$w.Key] }
    }
    if ((ConvertTo-DroverCanonicalText $expected -Ordered) -cne (ConvertTo-DroverCanonicalText $after.Documents[0] -Ordered)) { return $null }
    return Restore-DroverLineEndings $Text $edited
}

function Add-DroverYamlListItems {
    <# Adds items after the ones in a top-level list and leaves everything else as it is. Returns $null when that cannot be done safely. #>
    param([string]$Text, [string]$Key, [string[]]$Items)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.AddRange([string[]]($Text.Replace("`r`n", "`n").TrimEnd("`n").Split("`n")))
    $before = ConvertFrom-DroverYamlDocuments -Yaml $Text -CaptureError
    if (-not $before.Succeeded -or @($before.Documents).Count -ne 1 -or $before.Documents[0] -isnot [System.Collections.IDictionary]) { return $null }
    $expected = [ordered]@{}
    foreach ($k in $before.Documents[0].Keys) { $expected[$k] = $before.Documents[0][$k] }
    $name = @($expected.Keys | Where-Object { $_ -ieq $Key }) | Select-Object -First 1 -Wait
    if (-not $name) { $name = $Key }
    $all = [string[]]@(@($expected[$name] | Where-Object { $null -ne $_ }) + $Items)
    $expected[$name] = $all
    $render = { param([string[]]$Values) [string[]]((ConvertTo-DroverYaml ([ordered]@{ $name = $Values })).TrimEnd("`n").Split("`n")) }

    $top = '^(?:[A-Za-z_][\w-]*|"[^"]+"|''[^'']+'')\s*:(?:\s|$)'
    $start = $lines.FindIndex([Predicate[string]] { param($l) $l -match ('^["'']?' + [regex]::Escape($name) + '["'']?\s*:(?:\s|$)') })
    if ($start -lt 0) { $lines.AddRange([string[]](& $render $Items)) }
    else {
        # The list runs to the next top-level key, less the blank lines and comments before it
        $end = $start + 1
        while ($end -lt $lines.Count -and $lines[$end] -notmatch $top -and $lines[$end] -notin '---', '...') { $end++ }
        while ($end -gt $start + 1 -and ([string]::IsNullOrWhiteSpace($lines[$end - 1]) -or $lines[$end - 1].StartsWith('#'))) { $end-- }
        $body = @(if ($end -gt $start + 1) { $lines.GetRange($start + 1, $end - $start - 1) })
        $first = @($body | Where-Object { $_ -match '^\s*- ' }) | Select-Object -First 1 -Wait
        if ($first) {
            $indent = $first.Substring(0, $first.Length - $first.TrimStart().Length)
            $lines.InsertRange($end, [string[]]@(& $render $Items | Select-Object -Skip 1 | ForEach-Object { $indent + $_.TrimStart() }))
        }
        else {
            # Nothing in the list yet, or a list on one line such as [./a, ./b]
            $empty = [regex]::Match($lines[$start], '^(?<key>[^#]*?:)\s*(?:\[\s*\])?(?<comment>\s+#.*)?\s*$')
            if (-not $empty.Success -and (@($lines[$start]) + $body | Where-Object { $_.Contains('#') })) { return $null }
            $block = [string[]](& $render $all)
            if ($empty.Success) { $block[0] = $empty.Groups['key'].Value + $empty.Groups['comment'].Value }
            $lines.RemoveRange($start, $(if ($empty.Success) { 1 } else { $end - $start }))
            $lines.InsertRange($start, $block)
        }
    }
    $edited = ($lines -join "`n") + "`n"
    $after = ConvertFrom-DroverYamlDocuments -Yaml $edited -CaptureError
    if (-not $after.Succeeded -or @($after.Documents).Count -ne 1) { return $null }
    if ((ConvertTo-DroverCanonicalText $expected -Ordered) -cne (ConvertTo-DroverCanonicalText $after.Documents[0] -Ordered)) { return $null }
    return Restore-DroverLineEndings $Text $edited
}

function Get-DroverAbsorbedRule {
    <#
    Works out what a rule file should hold after a portal edit: the file's own text with only the changed fields replaced.
    -Live is the live rule with its overlay's query changes already taken out. Returns Text ($null when there is nothing to write)
    and Notes. Fields the overlay sets are left alone, because the next deployment applies them again.
    #>
    param([string]$Text, [object]$Git, [object]$Live, [string]$LiveId, [string[]]$Changed, [System.Collections.IDictionary]$Overlay)
    $notes = [System.Collections.Generic.List[string]]::new()
    $fields = [System.Collections.Generic.List[string]]::new(); $fields.AddRange([string[]]@($Changed))
    $owned = [System.Collections.Generic.List[string]]::new()
    foreach ($f in 'enabled', 'severity', 'queryFrequency', 'queryPeriod', 'suppressionDuration', 'suppressionEnabled', 'triggerThreshold', 'triggerOperator') {
        if ($Overlay -and $null -ne (Get-DroverDictValue $Overlay @($f)) -and $fields.Remove($f)) { $owned.Add($f) }
    }
    $target = $Git.PSObject.Copy()
    $ownsIncident = $Overlay -and $null -ne (Get-DroverDictValue $Overlay @('createIncident'))
    if ($fields.Contains('incidentConfiguration') -and $ownsIncident) {
        $liveCreate = [bool](Get-DroverDictValue $Live.IncidentConfiguration @('createIncident') $true)
        if ($liveCreate -ne (ConvertTo-DroverBool (Get-DroverDictValue $Overlay @('createIncident')) $true)) { $owned.Add('createIncident') }
    }
    if ($owned.Count -gt 0) { $notes.Add("not absorbed: $($owned -join ', '), because an overlay sets $(if ($owned.Count -eq 1) { 'it' } else { 'them' }); change the overlay instead") }
    # Sentinel may report only T1078 for a rule whose file says T1078.004, which does not mean the sub-technique was removed
    if (@($Live.SubTechniques).Count -gt 0 -and $fields.Contains('techniques') -and -not $fields.Contains('subTechniques')) { $fields.Add('subTechniques') }

    $names = @{
        displayName = @('displayName', 'name'); eventGroupingSettings = @('eventGroupingSettings', 'eventGroupingAggregationKind'); techniques = @('techniques', 'relevantTechniques')
    }
    $edits = @(foreach ($f in $fields) {
        $property = if ($f -eq 'eventGroupingSettings') { 'EventGroupingAggregationKind' } else { $f }
        $value = $Live.$property
        if ($f -eq 'techniques' -and @($Live.SubTechniques).Count -eq 0) {
            $value = @(@($value) + @($Git.Techniques | Where-Object { $_ -match '^(T\d+)\.' -and @($Live.Techniques) -contains $Matches[1] }))
        }
        if ($f -eq 'incidentConfiguration' -and $ownsIncident) {
            $value = [PSCustomObject]@{ CreateIncident = [bool](Get-DroverDictValue $Git.IncidentConfiguration @('createIncident') $true); GroupingConfiguration = Get-DroverDictValue $Live.IncidentConfiguration @('groupingConfiguration') }
        }
        $target.$property = $value
        @{ Keys = $(if ($names.ContainsKey($f)) { $names[$f] } else { @($f) }); Value = $value }
    })
    if ($edits.Count -eq 0 -or (Compare-DroverAnalyticRule -Current $target -Desired $Git).Operation -eq 'Unchanged') { return @{ Text = $null; Notes = $notes.ToArray() } }

    # A rule without an id is found by its name, so a new name needs the id written down
    if ((Get-DroverRuleKeys $target) -notcontains $LiveId) { $target.Id = $LiveId; $edits = @(@{ Keys = @('id'); Value = $LiveId }) + $edits }
    $result = Edit-DroverYamlFields -Text $Text -Edits $edits
    if ($null -eq $result) {
        $notes.Add('the file could not be edited in place, so it was written again without its comments and extra keys')
        $target.Id = $LiveId
        $plain = Convert-DroverObjectToOrderedDict $target
        foreach ($k in 'sourcePath', 'sourceFormat', 'warnings', 'etag') { if ($plain.Contains($k)) { $plain.Remove($k) } }
        $result = ConvertTo-DroverYaml $plain
    }
    return @{ Text = $result; Notes = $notes.ToArray() }
}

function Get-DroverWatchlistRowDrift {
    <# Describes how live watchlist rows differ from the bundle, or returns $null when they match. #>
    param([object]$Client, [object]$Watchlist)
    $toSet = {
        param([object[]]$Rows)
        $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $Rows) {
            if ($null -eq $row) { continue }
            $names = if ($row -is [System.Collections.IDictionary]) { @($row.Keys) } else { @($row.PSObject.Properties.Name) }
            $cells = @(foreach ($n in $names) { if (-not ([string]$n).StartsWith('_')) { "$(([string]$n).ToLowerInvariant())=$(([string](Get-DroverDictValue $row @([string]$n) '')).Trim())" } }) | Sort-Object -CaseSensitive
            [void]$set.Add($cells -join [char]0x1F)
        }
        return , $set
    }
    $want = & $toSet @($Watchlist.Items)
    $have = & $toSet @(Invoke-DroverClient -Client $Client -Action 'ListWatchlistItems' -Payload @{ Alias = $Watchlist.Alias })
    $missing = @($want | Where-Object { -not $have.Contains($_) }).Count
    $extra = @($have | Where-Object { -not $want.Contains($_) }).Count
    if ($missing -eq 0 -and $extra -eq 0) { return $null }
    return "Watchlist items differ: $missing row(s) in the repo but not live, $extra live row(s) not in the repo"
}

function Add-DroverDriftAttribution {
    <# Adds who last changed or deleted each drifted resource, from the workspace's AzureActivity table #>
    param([object]$Client, [object[]]$Items, [System.Collections.Generic.List[string]]$Warnings, [int]$Days = 30)
    $drifted = @($Items | Where-Object { $_.Kind -in 'Modified', 'Missing', 'Replaced' -and $_.ResourceType -in 'AnalyticRule', 'AutomationRule', 'Watchlist' })
    if ($drifted.Count -eq 0) { return }
    $kql = @"
AzureActivity
| where TimeGenerated > ago(${Days}d)
| where OperationNameValue has "MICROSOFT.SECURITYINSIGHTS/" and (OperationNameValue endswith "/WRITE" or OperationNameValue endswith "/DELETE")
| where ActivityStatusValue in~ ("Success", "Succeeded")
| extend Leaf = tolower(tostring(split(_ResourceId, "/")[-1]))
| summarize arg_max(TimeGenerated, Caller, OperationNameValue) by Leaf
"@
    try { $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = $kql; Timespan = [TimeSpan]::FromDays($Days + 1) } }
    catch { $Warnings.Add("Attribution unavailable (AzureActivity): $(($_.Exception.Message -split "`n")[0])"); return }
    $byLeaf = @{}
    foreach ($row in @($res.Rows)) { $leaf = [string](Get-DroverDictValue $row @('Leaf') ''); if ($leaf) { $byLeaf[$leaf] = $row } }
    foreach ($i in $drifted) {
        $row = $byLeaf[[string]$i.ResourceId]
        if ($null -eq $row) { continue }
        $verb = if ([string](Get-DroverDictValue $row @('OperationNameValue') '') -like '*DELETE') { 'deleted' } else { 'changed' }
        $i.Detail = "$($i.Detail); last $verb by $(Get-DroverDictValue $row @('Caller') 'unknown') at $(Get-DroverDictValue $row @('TimeGenerated') '')"
    }
}

function Invoke-DroverDriftDetect {
    param(
        [PSCustomObject]$Bundle,
        [object]$Client,
        [bool]$IncludeUnmanaged = $false,
        [bool]$Absorb = $false,
        [bool]$Attribute = $false
    )

    $plan = Build-DroverDeploymentPlan -Bundle $Bundle -Client $Client
    $items = [System.Collections.Generic.List[object]]::new()
    $inSync = 0

    foreach ($i in $plan.Items) {
        if ($i.ResourceType -eq 'Watchlist' -and $i.Operation -eq 'Update') {
            # The plan always schedules a watchlist sync; drift needs the real answer
            $wl = @($Bundle.Watchlists | Where-Object { $_.Alias -ieq $i.ResourceId })[0]
            $detail = Get-DroverWatchlistRowDrift -Client $Client -Watchlist $wl
            $settings = if ($i.Reason -match '^Changed: [^.]*') { $Matches[0] } else { '' }
            if (-not $detail -and -not $settings) { $inSync++; continue }
            $i.Reason = @($settings, $detail | Where-Object { $_ }) -join '; '
        }
        switch ($i.Operation) {
            'Unchanged' { $inSync++ }
            'Update'    { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Modified'; Detail = $i.Reason; SourcePath = $i.SourcePath; ChangedBy = $null; AbsorbedTo = $null }) }
            'Replace'   { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Replaced'; Detail = $i.Reason; SourcePath = $i.SourcePath; ChangedBy = $null; AbsorbedTo = $null }) }
            'Create'    { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Missing'; Detail = 'In bundle but missing in workspace'; SourcePath = $i.SourcePath; ChangedBy = $null; AbsorbedTo = $null }) }
        }
    }

    $liveRules = $null
    if ($IncludeUnmanaged -or $Absorb) { $liveRules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules') }

    if ($IncludeUnmanaged) {
        $managed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($r in @($Bundle.AnalyticRules)) { [void]$managed.Add("AnalyticRule:$(Resolve-DroverRuleId $r)") }
        foreach ($r in $liveRules) {
            $rid = Resolve-DroverRuleId $r
            if (-not $managed.Contains("AnalyticRule:$rid")) {
                $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = 'AnalyticRule'; ResourceId = $rid; DisplayName = $r.DisplayName; Kind = 'Unmanaged'; Detail = "Live $($r.Kind) rule not in bundle"; SourcePath = $null; ChangedBy = $null; AbsorbedTo = $null })
            }
        }
    }

    $warnings = [System.Collections.Generic.List[string]]::new()
    foreach ($lw in @($Bundle.LoadWarnings)) { if (-not [string]::IsNullOrWhiteSpace([string]$lw)) { $warnings.Add([string]$lw) } }

    if ($Absorb) {
        $liveById = @{}
        foreach ($lr in $liveRules) { $liveById[(Resolve-DroverRuleId $lr).ToLowerInvariant()] = $lr }
        $bundleById = @{}
        foreach ($br in @($Bundle.AnalyticRules)) { $bundleById[(Resolve-DroverRuleId $br).ToLowerInvariant()] = $br }
        foreach ($it in ($items | Where-Object { $_.ResourceType -eq 'AnalyticRule' -and $_.Kind -eq 'Modified' -and $_.SourcePath })) {
            $ridKey = $it.ResourceId.ToLowerInvariant()
            $lr = $liveById[$ridKey]
            if (-not $lr) { continue }
            $blocker = Get-DroverAbsorbBlocker -Path $it.SourcePath -BundleRules @($Bundle.AnalyticRules)
            if ($blocker) {
                $warnings.Add("Rule '$($lr.DisplayName)': skipped absorb because '$($it.SourcePath)' $blocker.")
                continue
            }
            $repoRule = $bundleById[$ridKey]
            $gitRules = Load-DroverAnalyticRulesFromFile -FilePath $it.SourcePath
            $gitRule = $gitRules | Where-Object { (Get-DroverRuleKeys $_) -contains $it.ResourceId } | Select-Object -First 1 -Wait
            if (-not $gitRule) { $gitRule = $gitRules | Select-Object -First 1 -Wait }
            if (-not $gitRule) { $warnings.Add("Rule '$($lr.DisplayName)': skipped absorb because '$($it.SourcePath)' holds no rule."); continue }
            $toWrite = $lr.PSObject.Copy()
            $overlay = $null
            if ($Bundle.Overlays) {
                # Look the overlay up by the rule as Git has it first, so a portal rename does not lose it
                $keysOf = { param($Rule) if ($Rule) { (Get-DroverRuleKeys $Rule) + @($Rule.DisplayName) | Where-Object { $_ -and $Bundle.Overlays.Contains($_) } | Select-Object -First 1 -Wait } }
                $liveKey = & $keysOf $lr
                $ovKey = @((& $keysOf $(if ($repoRule) { $repoRule } else { $gitRule })), $liveKey) | Where-Object { $_ } | Select-Object -First 1 -Wait
                if ($ovKey) {
                    $overlay = $Bundle.Overlays[$ovKey]
                    if (-not $liveKey) { $warnings.Add("Rule '$($lr.DisplayName)': renamed in the portal, and overlay key '$ovKey' no longer matches it, so the next deployment would not tune it. Key the overlay by rule ID or the new name.") }
                    $changesQuery = Test-DroverOverlayChangesQuery $overlay
                    if ($changesQuery -and $lr.Query) {
                        $stripped = Remove-DroverOverlayFromQuery -LiveQuery $lr.Query -Overlay $overlay -VendorQuery $gitRule.Query
                        if ($null -ne $stripped) { $toWrite.Query = $stripped }
                        else {
                            $toWrite.Query = $gitRule.Query
                            $warnings.Add("Rule '$($lr.DisplayName)': could not cleanly strip query overlay '$ovKey' from live query; kept Git vendor query unchanged.")
                        }
                    }
                }
            }
            $changed = @((Compare-DroverAnalyticRule -Current $lr -Desired $(if ($repoRule) { $repoRule } else { $gitRule })).Changes | ForEach-Object { $_.Field })
            $absorbed = Get-DroverAbsorbedRule -Text ([System.IO.File]::ReadAllText($it.SourcePath)) -Git $gitRule -Live $toWrite -LiveId $it.ResourceId -Changed $changed -Overlay $overlay
            foreach ($n in $absorbed.Notes) { $warnings.Add("Rule '$($lr.DisplayName)': $n.") }
            if ($null -eq $absorbed.Text) { continue }
            Write-DroverAtomicFile -Path $it.SourcePath -Content $absorbed.Text | Out-Null
            $it.AbsorbedTo = $it.SourcePath
        }
        foreach ($it in ($items | Where-Object { $_.ResourceType -ne 'AnalyticRule' -and $_.Kind -eq 'Modified' })) {
            $warnings.Add("$($it.ResourceType) '$($it.DisplayName)': not absorbed, because only analytic rules can be.")
        }
    }

    if ($Attribute) { Add-DroverDriftAttribution -Client $Client -Items $items.ToArray() -Warnings $warnings }

    [PSCustomObject]@{
        PSTypeName    = 'Drover.DriftReport'
        WorkspaceName = $Client.Target.WorkspaceName
        GeneratedAt   = [DateTimeOffset]::UtcNow
        InSyncCount   = $inSync
        HasDrift      = ($items.Count -gt 0)
        Items         = $items.ToArray()
        Warnings      = $warnings.ToArray()
    }
}

function Format-DroverMegabytes {
    param([double]$Bytes)
    return ($Bytes / 1MB).ToString('0.#', [System.Globalization.CultureInfo]::InvariantCulture) + ' MB'
}

function Invoke-DroverBackupCreate {
    param([object]$Client)
    $files = [ordered]@{}
    $counts = [ordered]@{}
    $warnings = [System.Collections.Generic.List[string]]::new()
    $rowFiles = @{}

    function Resolve-BackupEntryKey([string]$Prefix, [string]$RawSafe) {
        $base = if ([string]::IsNullOrEmpty($RawSafe)) { 'item' } else { $RawSafe }
        $candidate = "$Prefix/$base.json"
        $suffix = 2
        while ($files.Contains($candidate)) {
            $candidate = "$Prefix/${base}-${suffix}.json"
            $suffix++
        }
        return $candidate
    }

    foreach ($kind in $script:DroverRawResourceKinds) {
        try {
            $rawItems = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = $kind })
            $counts[$kind] = $rawItems.Count
            foreach ($o in $rawItems) {
                $n = [string](Get-DroverDictValue $o @('name') '')
                if ([string]::IsNullOrWhiteSpace($n)) { continue }
                $safe = ($n -replace '[^A-Za-z0-9._-]', '_').Trim('.')
                $entryKey = Resolve-BackupEntryKey "raw/$kind" $safe
                $json = $o | ConvertTo-Json -Depth 40
                $files[$entryKey] = [System.Text.Encoding]::UTF8.GetBytes($json)
            }
            if ($kind -eq 'watchlists') {
                $wlTotal = 0
                foreach ($wl in $rawItems) {
                    $alias = [string](Get-DroverDictValue ($wl['properties']) @('watchlistAlias') (Get-DroverDictValue $wl @('name') ''))
                    if (-not $alias) { continue }
                    try {
                        $rows = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = "watchlistItems:$alias" })
                        $safe = ($alias -replace '[^A-Za-z0-9._-]', '_').Trim('.')
                        $entryKey = Resolve-BackupEntryKey 'raw/watchlistItems' $safe
                        $files[$entryKey] = [System.Text.Encoding]::UTF8.GetBytes((@{ alias = $alias; items = $rows } | ConvertTo-Json -Depth 40))
                        $rowFiles[$entryKey] = @{ Alias = $alias; Rows = $rows.Count }
                        $wlTotal += $rows.Count
                    }
                    catch {
                        $warnings.Add("watchlist '$alias' items: not backed up ($(($_.Exception.Message -split "`n")[0].Trim()))")
                    }
                }
                $counts['watchlistItems'] = $wlTotal
            }
        }
        catch {
            $warnings.Add("${kind}: not backed up ($(($_.Exception.Message -split "`n")[0].Trim()))")
        }
    }

    # Leave out rows that no restore would unpack, and say so, instead of writing a file that nothing can restore
    $limits = $script:DroverBackupLimits
    [long]$total = 0; foreach ($f in $files.Values) { $total += $f.Length }
    foreach ($path in @($rowFiles.Keys | Sort-Object @{ Expression = { $files[$_].Length }; Descending = $true }, @{ Expression = { $_ } })) {
        $size = $files[$path].Length; $row = $rowFiles[$path]
        if ($size -le $limits.EntryBytes -and $total -le $limits.TotalBytes) { break }
        $warnings.Add("watchlist '$($row.Alias)' items: not backed up ($($row.Rows) rows take $(Format-DroverMegabytes $size), and a restore unpacks at most $(Format-DroverMegabytes $limits.EntryBytes) per file and $(Format-DroverMegabytes $limits.TotalBytes) in all)")
        $counts['watchlistItems'] -= $row.Rows
        $total -= $size
        $files.Remove($path)
    }
    if ($files.Count -ge $limits.Entries -or $total -gt $limits.TotalBytes -or @($files.Values | Where-Object { $_.Length -gt $limits.EntryBytes }).Count -gt 0) {
        throw (Protect-DroverLogText "This workspace is too large to back up: a restore unpacks at most $($limits.Entries) files, $(Format-DroverMegabytes $limits.EntryBytes) per file and $(Format-DroverMegabytes $limits.TotalBytes) in all.")
    }

    $manifestFiles = [ordered]@{}
    foreach ($k in $files.Keys) { $manifestFiles[$k] = Get-DroverBytesSha256Hex $files[$k] }
    $manifest = [PSCustomObject]@{
        PSTypeName        = 'Drover.BackupManifest'
        ApiVersion        = 'drover-backup/v1'
        DroverVersion     = $script:DroverVersion
        CreatedAt         = [DateTimeOffset]::UtcNow
        SubscriptionId    = $Client.Target.SubscriptionId
        ResourceGroupName = $Client.Target.ResourceGroupName
        WorkspaceName     = $Client.Target.WorkspaceName
        Location          = $Client.Target.Location
        Counts            = $counts
        Files             = $manifestFiles
        Warnings          = $warnings.ToArray()
    }

    $ms = [System.IO.MemoryStream]::new()
    $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        $ts = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
        foreach ($k in $files.Keys) {
            $entry = $zip.CreateEntry($k, [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $ts
            $es = $entry.Open(); $es.Write($files[$k], 0, $files[$k].Length); $es.Dispose()
        }
        $mBytes = [System.Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Depth 20))
        $me = $zip.CreateEntry('backup.json', [System.IO.Compression.CompressionLevel]::Optimal)
        $me.LastWriteTime = $ts
        $mes = $me.Open(); $mes.Write($mBytes, 0, $mBytes.Length); $mes.Dispose()
    }
    finally { $zip.Dispose() }

    return @{ ZipBytes = $ms.ToArray(); Manifest = $manifest }
}

function New-DroverTextRewriter {
    <#
    Literal, case-insensitive replacements made in one pass, longest match first, so no replacement can change or hide the text
    another one looks for: rewriting a subscription ID must not stop the workspace path that contains it from matching.
    The workspace path matches the whole name only, so ws does not match in ws-dev.
    #>
    param([System.Collections.IDictionary]$Rewrites = @{}, [string]$OldWorkspace, [string]$NewWorkspace)
    $map = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($from in $Rewrites.Keys) { if (-not [string]::IsNullOrEmpty([string]$from)) { $map[[string]$from] = [string]$Rewrites[$from] } }
    $whole = if ($OldWorkspace -and -not $map.ContainsKey($OldWorkspace)) { $map[$OldWorkspace] = $NewWorkspace; $OldWorkspace } else { $null }
    $parts = @($map.Keys | Sort-Object Length -Descending | ForEach-Object { [Regex]::Escape($_) + $(if ($_ -ceq $whole) { '(?![A-Za-z0-9-])' }) })
    return @{ Map = $map; Pattern = $(if ($parts.Count -gt 0) { [Regex]::new($parts -join '|', 'IgnoreCase, CultureInvariant') } else { $null }) }
}

function Update-DroverRestoreText {
    <# Applies the replacements of New-DroverTextRewriter to every string value, so a rewrite can never break the JSON around it. #>
    param([object]$Node, [hashtable]$Rewriter)
    if ($null -eq $Rewriter.Pattern) { if ($Node -is [System.Collections.IList]) { return , $Node } else { return $Node } }
    if ($Node -is [string]) {
        $found = $Rewriter.Pattern.Matches($Node)
        if ($found.Count -eq 0) { return $Node }
        $sb = [System.Text.StringBuilder]::new(); $at = 0
        foreach ($m in $found) { [void]$sb.Append($Node, $at, $m.Index - $at).Append($Rewriter.Map[$m.Value]); $at = $m.Index + $m.Length }
        return $sb.Append($Node, $at, $Node.Length - $at).ToString()
    }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in @($Node.Keys)) { $Node[$k] = Update-DroverRestoreText $Node[$k] $Rewriter }
        return $Node
    }
    if ($Node -is [System.Collections.IList]) {
        for ($i = 0; $i -lt $Node.Count; $i++) { $Node[$i] = Update-DroverRestoreText $Node[$i] $Rewriter }
        return , $Node
    }
    return $Node
}

function ConvertTo-DroverRestoreWatchlist {
    <# Rebuilds a watchlist with its rows from a backup. Throws when the rows were not backed up, because restoring it empty would lose them silently. #>
    param([System.Collections.IDictionary]$Body, [object[]]$RowDocs, [hashtable]$Rewriter)
    $origProps = Get-DroverDictValue $Body @('properties')
    $origAlias = [string](Get-DroverDictValue $origProps @('watchlistAlias') (Get-DroverDictValue $Body @('name') ''))
    $doc = $RowDocs | Where-Object { [string](Get-DroverDictValue $_ @('alias') '') -ieq $origAlias } | Select-Object -First 1 -Wait
    if ($null -eq $doc) { throw (Protect-DroverLogText "The backup has no rows for watchlist '$origAlias' (see the warnings in its manifest), so it was not restored.") }

    $props = Get-DroverDictValue (Update-DroverRestoreText $Body $Rewriter) @('properties')
    $alias = [string](Get-DroverDictValue $props @('watchlistAlias') $origAlias)
    $rows = [System.Collections.Generic.List[object]]::new()
    $columns = [System.Collections.Generic.List[string]]::new()
    foreach ($item in (Get-DroverDictList $doc @('items'))) {
        $cells = Get-DroverDictValue (Get-DroverDictValue $item @('properties')) @('itemsKeyValue')
        if (-not ($cells -is [System.Collections.IDictionary])) { continue }
        $row = [ordered]@{}
        foreach ($k in $cells.Keys) {
            $v = $cells[$k]
            $text = if ($v -is [DateTime]) { $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", [System.Globalization.CultureInfo]::InvariantCulture) }
                    elseif ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) { ConvertTo-Json -InputObject $v -Depth 20 -Compress }
                    else { ConvertTo-DroverCellText $v }
            $row[[string]$k] = Update-DroverRestoreText $text $Rewriter
            if ($columns -notcontains [string]$k) { $columns.Add([string]$k) }
        }
        $rows.Add($row)
    }
    $csv = [System.Text.StringBuilder]::new()
    if ($columns.Count -gt 0) {
        [void]$csv.AppendLine((@($columns | ForEach-Object { Format-DroverCsvCell $_ }) -join ','))
        foreach ($row in $rows) { [void]$csv.AppendLine((@($columns | ForEach-Object { Format-DroverCsvCell $(if ($row.Contains($_)) { $row[$_] } else { '' }) }) -join ',')) }
    }
    $watchlist = [PSCustomObject]@{
        PSTypeName      = 'Drover.Watchlist'
        Alias           = $alias
        DisplayName     = [string](Get-DroverDictValue $props @('displayName') $alias)
        Description     = [string](Get-DroverDictValue $props @('description') '')
        ItemsSearchKey  = [string](Get-DroverDictValue $props @('itemsSearchKey') '')
        Provider        = [string](Get-DroverDictValue $props @('provider') 'Drover')
        DefaultDuration = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $props @('defaultDuration') '')) 'P14D'
        Labels          = @(ConvertTo-DroverStringList (Get-DroverDictValue $props @('labels')) | ForEach-Object { $_ })
        Items           = $rows.ToArray()
        RawCsvContent   = $csv.ToString()
        SourcePath      = $null
    }
    $report = New-DroverValidationReport
    Invoke-DroverValidateWatchlist -Watchlist $watchlist -Report $report
    $tooBig = @($report.Issues | Where-Object { $_.Code -eq 'DR-WL-009' -and $_.Severity -eq 'Error' })
    if ($tooBig.Count -gt 0) { throw (Protect-DroverLogText $tooBig[0].Message) }
    return $watchlist
}

function ConvertTo-DroverCellText {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    return [Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-DroverBackupGaps {
    <#
    The backup warnings that mean content a restore would normally bring back is missing. Collections that are only kept for
    reference, such as data connectors, do not count. With -Kind, only the warning about that kind.
    #>
    param([object[]]$Warnings = @(), [string]$Kind)
    $kinds = if ($Kind) { @($Kind) } else { @($script:DroverDefaultRestoreKinds) }
    foreach ($w in $Warnings) {
        $text = [string]$w
        if (-not $Kind -and $text.StartsWith("watchlist '", [StringComparison]::Ordinal)) { $text; continue }
        foreach ($k in $kinds) { if ($text.StartsWith("${k}: not backed up", [StringComparison]::OrdinalIgnoreCase)) { $text; break } }
    }
}

function Invoke-DroverBackupRestore {
    param(
        [byte[]]$ZipBytes,
        [object]$Client,
        [bool]$DryRun = $false,
        [bool]$Overwrite = $false,
        [bool]$DisableRules = $false,
        [string[]]$Kinds = @(),
        [hashtable]$Rewrites = @{}
    )

    $maxEntries = $script:DroverBackupLimits.Entries
    [long]$maxEntryBytes = $script:DroverBackupLimits.EntryBytes
    [long]$maxTotalBytes = $script:DroverBackupLimits.TotalBytes
    $ms = [System.IO.MemoryStream]::new($ZipBytes)
    $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Read)
    $entries = @{}
    [long]$totalBytes = 0
    $chunk = New-Object byte[] 81920
    try {
        if ($zip.Entries.Count -gt $maxEntries) {
            throw (Protect-DroverLogText "Backup archive contains $($zip.Entries.Count) entries, exceeding maximum allowed ($maxEntries).")
        }
        foreach ($e in $zip.Entries) {
            if ($e.FullName.EndsWith('/')) { continue }
            $segs = $e.FullName.Split('/')
            $badSeg = $false
            foreach ($sg in $segs) { if ($sg.Length -eq 0 -or $sg -eq '.' -or $sg -eq '..') { $badSeg = $true; break } }
            if ($badSeg -or $e.FullName.Contains('\') -or $e.FullName.IndexOf([char]0) -ge 0 -or $e.FullName.StartsWith('/') -or [System.IO.Path]::IsPathRooted($e.FullName)) {
                throw (Protect-DroverLogText "Backup contains unsafe entry path '$($e.FullName)'.")
            }
            if ($entries.ContainsKey($e.FullName)) {
                throw (Protect-DroverLogText "Backup contains duplicate entry '$($e.FullName)'.")
            }
            $es = $e.Open()
            $buf = [System.IO.MemoryStream]::new()
            [long]$entryBytes = 0
            try {
                while (($n = $es.Read($chunk, 0, $chunk.Length)) -gt 0) {
                    $entryBytes += $n
                    $totalBytes += $n
                    if ($entryBytes -gt $maxEntryBytes) { throw (Protect-DroverLogText "Backup entry '$($e.FullName)' exceeds maximum allowed uncompressed size ($(Format-DroverMegabytes $maxEntryBytes)).") }
                    if ($totalBytes -gt $maxTotalBytes) { throw (Protect-DroverLogText "Backup archive exceeds maximum allowed total uncompressed size ($(Format-DroverMegabytes $maxTotalBytes)).") }
                    $buf.Write($chunk, 0, $n)
                }
                $entries[$e.FullName] = $buf.ToArray()
            }
            finally { $buf.Dispose(); $es.Dispose() }
        }
    }
    finally { $zip.Dispose(); $ms.Dispose() }

    if (-not $entries.ContainsKey('backup.json')) { throw 'Invalid backup archive: missing backup.json manifest.' }
    try { $manifest = ConvertFrom-DroverJson ([System.Text.Encoding]::UTF8.GetString($entries['backup.json'])) }
    catch { throw (Protect-DroverLogText "Invalid backup archive: backup.json is not valid JSON ($($_.Exception.Message)).") }
    $manifestFiles = Get-DroverDictValue $manifest @('files')
    if (-not ($manifestFiles -is [System.Collections.IDictionary])) { throw 'Invalid backup archive: manifest Files table is missing.' }
    $manifestKeySet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($fp in $manifestFiles.Keys) {
        [void]$manifestKeySet.Add([string]$fp)
        if (-not $entries.ContainsKey($fp)) { throw (Protect-DroverLogText "Backup integrity failure: missing file '$fp'.") }
        $actual = Get-DroverBytesSha256Hex $entries[$fp]
        if (-not (Test-DroverFixedTimeEquals $actual ([string]$manifestFiles[$fp]).Trim().ToLowerInvariant())) { throw (Protect-DroverLogText "Backup integrity failure: SHA-256 mismatch for '$fp'.") }
    }
    foreach ($extra in $entries.Keys) {
        if ($extra -ne 'backup.json' -and -not $manifestKeySet.Contains([string]$extra)) {
            throw (Protect-DroverLogText "Backup integrity failure: archive contains unlisted file '$extra'.")
        }
    }

    $apiVersion = [string](Get-DroverDictValue $manifest @('apiVersion') '')
    if ($apiVersion -and -not $apiVersion.StartsWith('drover-backup/', [StringComparison]::Ordinal)) { throw (Protect-DroverLogText "Unsupported backup format '$apiVersion'.") }

    # Parsers before the rules that call them, watchlists before the rules that read them, rules before their automation rules
    $wanted = @(if ($Kinds.Count -gt 0) { $Kinds } else { $script:DroverDefaultRestoreKinds })
    $unknown = @($wanted | Where-Object { $script:DroverRawResourceKinds -notcontains $_ })
    if ($unknown.Count -gt 0) { throw (Protect-DroverLogText "Unknown resource kind(s): $($unknown -join ', '). Expected: $($script:DroverRawResourceKinds -join ', ').") }
    $restoreOrder = @($script:DroverRawResourceKinds | Where-Object { $wanted -contains $_ })

    $source = "/subscriptions/$(Get-DroverDictValue $manifest @('subscriptionId'))/resourceGroups/$(Get-DroverDictValue $manifest @('resourceGroupName'))/providers/Microsoft.OperationalInsights/workspaces/$(Get-DroverDictValue $manifest @('workspaceName'))"
    $crossWorkspace = $source -ine $Client.Target.WorkspaceResourcePath
    $effective = if ($crossWorkspace) { New-DroverTextRewriter $Rewrites $source $Client.Target.WorkspaceResourcePath } else { New-DroverTextRewriter $Rewrites }

    $readOnlyTop = @('id', 'etag', 'systemData', 'type', 'name')
    $readOnlyProps = @('lastModifiedUtc', 'lastModifiedTimeUtc', 'createdTimeUtc', 'createdBy', 'lastModifiedBy', 'provisioningState', 'created', 'updated', 'timeModified', 'userId', 'revision', 'watchlistId', 'uploadStatus', 'watchlistItemId', 'tenantId', 'isDeleted', 'createdByInformation', 'lastModifiedByInformation')
    $results = [System.Collections.Generic.List[object]]::new()
    $readEntry = {
        param([string]$Path)
        try { ConvertFrom-DroverJson ([System.Text.Encoding]::UTF8.GetString($entries[$Path])) }
        catch { throw (Protect-DroverLogText "Invalid backup archive: entry '$Path' is not valid JSON ($($_.Exception.Message)).") }
    }
    $entriesFor = { param([string]$Dir) @($entries.Keys | Where-Object { $_.StartsWith("raw/$Dir/", [StringComparison]::Ordinal) } | Sort-Object) }

    $backupWarnings = Get-DroverDictList $manifest @('warnings')
    $defPaths = @(& $entriesFor 'defenderDetections')
    $defGap = Get-DroverBackupGaps -Warnings $backupWarnings -Kind 'defenderDetections' | Select-Object -First 1 -Wait
    if ($defPaths.Count -gt 0 -or $defGap) {
        $detail = if ($defPaths.Count -gt 0) { "Backup contains $($defPaths.Count) Defender XDR custom detection(s). Restore them with 'drover restore' in the CLI; the PowerShell module restores Sentinel content only." } else { "The backup could not read Defender XDR custom detections when it was taken. $defGap" }
        $results.Add((New-DroverItemDeploymentResult 'DefenderDetection' '*' 'defenderDetections' $false 'Failed' $detail))
    }
    foreach ($kind in $restoreOrder) {
        $paths = @(& $entriesFor $kind)
        $gap = Get-DroverBackupGaps -Warnings $backupWarnings -Kind $kind | Select-Object -First 1 -Wait
        if ($gap) { $results.Add((New-DroverItemDeploymentResult $kind '*' $kind $false 'Failed' "The backup could not read this content when it was taken, so there is nothing to restore. $gap")) }
        if ($paths.Count -eq 0) { continue }
        $existingNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $locations = @{}
        try {
            foreach ($ex in (Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = $kind })) { if ($ex['name']) { [void]$existingNames.Add([string]$ex['name']); $locations[[string]$ex['name']] = [string](Get-DroverDictValue $ex @('location') '') } }
        }
        catch {
            # Without this list there is no way to tell what would be overwritten, so leave the whole kind alone
            $results.Add((New-DroverItemDeploymentResult $kind '*' $kind $false 'Failed' "Cannot read existing content, so nothing was restored: $($_.Exception.Message)"))
            continue
        }
        $rowDocs = @(if ($kind -eq 'watchlists') { foreach ($p in (& $entriesFor 'watchlistItems')) { & $readEntry $p } })

        foreach ($fp in $paths) {
            $obj = & $readEntry $fp
            $origName = [string](Get-DroverDictValue $obj @('name') ([System.IO.Path]::GetFileNameWithoutExtension($fp)))
            $name = $origName
            try {
                if ($kind -eq 'watchlists') {
                    $watchlist = ConvertTo-DroverRestoreWatchlist -Body $obj -RowDocs $rowDocs -Rewriter $effective
                    $name = $watchlist.Alias
                }
                # Workbook names are unique per resource group, so a copy for another workspace needs its own
                if ($kind -eq 'workbooks' -and $crossWorkspace) { $name = (Get-DroverDeterministicGuid "workbook-migrate:$($Client.Target.WorkspaceResourcePath):$origName").ToString('D') }

                $contentId = if ($kind -eq 'contentPackages') { [string](Get-DroverDictValue (Get-DroverDictValue $obj @('properties')) @('contentId') $origName) } else { $null }
                if ($contentId -and ($existingNames.Contains($origName) -or $existingNames.Contains($contentId))) {
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Skipped' 'Already installed'))
                    continue
                }
                if (-not $Overwrite -and $existingNames.Contains($name)) {
                    $detail = 'Already exists (pass -Overwrite to replace)'
                    if ($kind -eq 'watchlists') {
                        try {
                            $liveRows = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = "watchlistItems:$name" }).Count
                            if ($liveRows -ne $watchlist.Items.Count) { $detail = "Already exists with $liveRows row(s), and the backup has $($watchlist.Items.Count) (pass -Overwrite to replace)" }
                        }
                        catch { Write-DroverVerbose "Could not count the rows of watchlist '$name': $($_.Exception.Message)" }
                    }
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Skipped' $detail))
                    continue
                }
                if ($DryRun) {
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'WouldRestore' $(if ($existingNames.Contains($name)) { 'Replaces what is there now' } else { 'Not there yet' })))
                    continue
                }

                if ($contentId) { Invoke-DroverClient -Client $Client -Action 'InstallContentHubSolution' -Payload @{ ContentId = $contentId; Version = $null } }
                elseif ($kind -eq 'watchlists') { Invoke-DroverClient -Client $Client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $watchlist } }
                else {
                    foreach ($ro in $readOnlyTop) { foreach ($k in @($obj.Keys | Where-Object { $_ -ieq $ro })) { [void]$obj.Remove($k) } }
                    $props = $obj['properties']
                    if ($props -is [System.Collections.IDictionary]) {
                        foreach ($k in @($props.Keys | Where-Object { $readOnlyProps -contains $_ })) { [void]$props.Remove($k) }
                        if ($DisableRules -and $kind -eq 'alertRules') {
                            foreach ($ek in @($props.Keys | Where-Object { $_ -ieq 'enabled' })) { [void]$props.Remove($ek) }
                            $props['enabled'] = $false
                        }
                    }
                    $obj = Update-DroverRestoreText $obj $effective
                    # Log Analytics only replaces an existing saved search when the etag is "*"
                    if ($kind -eq 'savedSearches') { $obj['etag'] = '*' }
                    # Azure refuses to move a workbook that is there already
                    if ($kind -eq 'workbooks') { foreach ($at in $locations[$name], $Client.Target.Location) { if ($at) { $obj['location'] = $at; break } } }
                    Invoke-DroverClient -Client $Client -Action 'PutRawResource' -Payload @{ Kind = $kind; Name = $name; Body = $obj }
                }
                $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Restored' $(if ($kind -eq 'watchlists') { "$($watchlist.Items.Count) row(s)" })))
            }
            catch {
                $why = $_.Exception.Message
                # The watchlist may now exist with only some of its rows, and a plain second run would skip it
                if ($kind -eq 'watchlists' -and $why -notlike '*no rows for watchlist*') { $why = "$why Some rows may be missing: run it again with -Overwrite -Kind watchlists." }
                $results.Add((New-DroverItemDeploymentResult $kind $name $name $false 'Failed' $why))
            }
        }
    }
    if ($crossWorkspace) {
        foreach ($warning in (Get-DroverRestoreWarnings -Client $Client -SourceName ([string](Get-DroverDictValue $manifest @('workspaceName') '')) -Rewriter $effective `
            -Rules @(foreach ($fp in (& $entriesFor 'automationRules')) { & $readEntry $fp }) -Queries @(foreach ($dir in 'alertRules', 'savedSearches') { foreach ($fp in (& $entriesFor $dir)) { @{ Path = $fp; Body = & $readEntry $fp } } }))) { $results.Add($warning) }
    }
    return ,$results.ToArray()
}

function Get-DroverRestoreWarnings {
    <# What a restore into another workspace cannot carry over: playbooks the target cannot reach, and queries that name the old workspace #>
    param([object]$Client, [string]$SourceName, [hashtable]$Rewriter, [object[]]$Rules = @(), [object[]]$Queries = @())
    $playbooks = @(foreach ($rule in $Rules) {
        foreach ($action in (Get-DroverDictList (Get-DroverDictValue $rule @('properties')) @('actions'))) {
            $id = [string](Get-DroverDictValue (Get-DroverDictValue $action @('actionConfiguration')) @('logicAppResourceId') '')
            if ($id) { Update-DroverRestoreText $id $Rewriter }
        }
    }) | Sort-Object -Unique
    foreach ($id in $playbooks) {
        $name = $id.Split('/')[-1]
        try {
            if ($null -eq (Invoke-DroverClient -Client $Client -Action 'GetArmResource' -Payload @{ Id = $id; ApiVersion = '2019-05-01' })) {
                New-DroverItemDeploymentResult 'Playbook' $id $name $true 'Warning' 'Used by an automation rule, but not reachable from the target. Deploy the Logic App and give Sentinel permission to run it, or pass -Rewrite @{ old = new }.'
            }
        }
        catch { New-DroverItemDeploymentResult 'Playbook' $id $name $true 'Warning' "Could not check whether the target can reach this playbook ($($_.Exception.Message)). Check it, or pass -Rewrite @{ old = new }." }
    }
    if (-not $SourceName.Trim()) { return }
    foreach ($q in $Queries) {
        $text = Update-DroverRestoreText ([string](Get-DroverDictValue (Get-DroverDictValue $q.Body @('properties')) @('query') '')) $Rewriter
        if ($text -match "workspace\((['`"])$([Regex]::Escape($SourceName))\1\)") {
            New-DroverItemDeploymentResult 'Query' $q.Path $q.Path $true 'Warning' "The query still names the old workspace, workspace('$SourceName'). Check it, or pass -Rewrite @{ old = new }."
        }
    }
}

function Get-DroverBackupFolder {
    <# Where a workspace's backups live in a container: [prefix/]subscription/resource group/workspace/, as in the CLI #>
    param([object]$Target, [string]$Prefix)
    $start = if ($Prefix -and $Prefix.Trim('/')) { "$($Prefix.Trim('/'))/" } else { '' }
    return "$start$($Target.SubscriptionId)/$($Target.ResourceGroupName)/$($Target.WorkspaceName)/".ToLowerInvariant()
}

function Get-DroverBlobNames {
    <# Names of the blobs under a folder, following every page #>
    param([object]$Client, [string]$StorageAccount, [string]$Container, [string]$Folder)
    $marker = ''; $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    do {
        $response = Invoke-DroverBlobRequest -Client $Client -Method 'GET' -StorageAccount $StorageAccount -Container $Container -ListPrefix $Folder -Marker $marker
        $text = if ($response.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($response.Content) } else { [string]$response.Content }
        $xml = [xml]$text.Substring([Math]::Max(0, $text.IndexOf('<')))
        foreach ($node in @($xml.SelectNodes('//Blobs/Blob/Name'))) { $node.InnerText }
        $next = $xml.SelectSingleNode('//NextMarker')
        $marker = if ($next) { $next.InnerText } else { '' }
    } while ($marker -and $seen.Add($marker))
}

function Remove-DroverOldBackups {
    <#
    Deletes all but the newest backups of one workspace and returns the names it deleted. Looks only in that workspace's folder,
    and only at names a backup gives its files, so nothing else in the container is touched.
    #>
    param([object]$Client, [string]$StorageAccount, [string]$Container, [string]$Folder, [int]$Keep)
    if ($Keep -lt 1) { throw 'Keep at least one backup.' }
    $names = @(Get-DroverBlobNames -Client $Client -StorageAccount $StorageAccount -Container $Container -Folder $Folder |
        Where-Object { $_.StartsWith($Folder, [StringComparison]::Ordinal) -and $_.Substring($Folder.Length) -cmatch '^\d{8}T\d{6}Z\.zip$' } | Sort-Object -Descending)
    foreach ($name in @($names | Select-Object -Skip $Keep)) {
        [void](Invoke-DroverBlobRequest -Client $Client -Method 'DELETE' -StorageAccount $StorageAccount -Container $Container -BlobName $name)
        $name
    }
}

function Invoke-DroverBlobRequest {
    param(
        [object]$Client,
        [string]$Method,
        [string]$StorageAccount,
        [string]$Container,
        [string]$BlobName,
        [byte[]]$Content = $null,
        [string]$ContentType = 'application/zip',
        [string]$ListPrefix = $null,
        [string]$Marker = $null
    )
    if ($StorageAccount -cnotmatch '^[a-z0-9]{3,24}$') { throw (Protect-DroverLogText "Invalid storage account name '$StorageAccount' (3-24 lowercase letters and digits).") }
    if ($Container -cnotmatch '^[a-z0-9](?!.*--)[a-z0-9-]{1,61}[a-z0-9]$') { throw (Protect-DroverLogText "Invalid blob container name '$Container' (3-63 lowercase letters, digits, hyphens).") }
    $listing = -not [string]::IsNullOrEmpty($ListPrefix)
    if ($listing) { $BlobName = 'list' }
    if ([string]::IsNullOrWhiteSpace($BlobName) -or $BlobName.IndexOfAny([char[]]@('?', '#', '\', [char]0)) -ge 0) {
        throw (Protect-DroverLogText "Invalid blob name '$BlobName'.")
    }
    $blobSegs = @($BlobName.TrimStart('/').Split('/') | Where-Object { $_ -ne '' })
    if ($blobSegs.Count -eq 0 -or ($blobSegs -contains '..') -or ($blobSegs -contains '.')) {
        throw (Protect-DroverLogText "Invalid blob path '$BlobName'.")
    }
    $escapedBlob = ($blobSegs | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
    $suffix = if ($Client.Target.ManagementEndpoint -like '*usgov*') { 'blob.core.usgovcloudapi.net' } elseif ($Client.Target.ManagementEndpoint -like '*china*') { 'blob.core.chinacloudapi.cn' } else { 'blob.core.windows.net' }
    $url = "https://$StorageAccount.$suffix/$Container/$escapedBlob"
    if ($listing) { $url = "https://$StorageAccount.$suffix/${Container}?restype=container&comp=list&prefix=$([Uri]::EscapeDataString($ListPrefix))$(if ($Marker) { "&marker=$([Uri]::EscapeDataString($Marker))" })" }
    $token = Get-DroverAccessToken -TokenCache $Client.TokenCache -Scope 'https://storage.azure.com/.default'
    $headers = @{
        Authorization = "Bearer $token"
        'x-ms-version' = '2023-11-03'
        'x-ms-date'    = [DateTimeOffset]::UtcNow.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Method -eq 'PUT') { $headers['x-ms-blob-type'] = 'BlockBlob' }
    if ($null -ne $Content) {
        return Invoke-WebRequest -Method $Method -Uri $url -Headers $headers -Body $Content -ContentType $ContentType -UseBasicParsing -TimeoutSec 120 -MaximumRedirection 0
    }
    return Invoke-WebRequest -Method $Method -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 120 -MaximumRedirection 0
}

function Get-DroverTemplateRule {
    <# Reads the analytic rule inside a Content Hub template, or returns $null when the template carries no usable content. #>
    param([object]$Template, [object]$Target)
    $main = Get-DroverDictValue $Template @('MainTemplate')
    if ($main -is [string]) { try { $main = ConvertFrom-DroverJson $main } catch { return $null } }
    if (-not ($main -is [System.Collections.IDictionary])) { return $null }
    $parameters = @{}
    $declared = Get-DroverDictValue $main @('parameters')
    if ($declared -is [System.Collections.IDictionary]) {
        foreach ($k in $declared.Keys) { $default = Get-DroverDictValue $declared[$k] @('defaultValue'); if ($null -ne $default) { $parameters[[string]$k] = $default } }
    }
    if ($Target.WorkspaceName) { $parameters['workspace'] = $Target.WorkspaceName; $parameters['workspaceName'] = $Target.WorkspaceName }
    if ($Target.Location) { $parameters['workspace-location'] = $Target.Location; $parameters['location'] = $Target.Location }
    $variables = @{}
    $vars = Get-DroverDictValue $main @('variables')
    if ($vars -is [System.Collections.IDictionary]) { foreach ($k in $vars.Keys) { $variables[[string]$k] = $vars[$k] } }
    foreach ($res in (Get-DroverDictList $main @('resources'))) {
        if ([string](Get-DroverDictValue $res @('type') '') -notlike '*alertRule*' -or -not ($res -is [System.Collections.IDictionary])) { continue }
        $rule = ConvertFrom-DroverArmAnalyticRule -ArmObject $res -DefaultEnabled $false -Parameters $parameters -Variables $variables
        if ($rule) {
            # Sentinel is only sent the settings it has, as with rules from files
            $rule.AlertDetailsOverride = ConvertTo-DroverAlertDetails $rule.AlertDetailsOverride
            return $rule
        }
    }
    return $null
}

function Assert-DroverArmResolved {
    <# Throws when a value still holds an ARM expression, such as [variables('x')], that Drover could not work out #>
    param([object]$Value, [string]$Label)
    if ($Value -is [string]) {
        if ($Value.Trim() -match '^\[[A-Za-z_]\w*\s*\(.*\)\]$') { throw (Protect-DroverLogText "Content Hub template '$Label' contains an ARM expression that could not be resolved: $Value") }
    }
    elseif ($Value -is [System.Collections.IDictionary]) { foreach ($k in $Value.Keys) { Assert-DroverArmResolved $Value[$k] $Label } }
    elseif ($Value -is [System.Collections.IEnumerable]) { foreach ($item in $Value) { Assert-DroverArmResolved $item $Label } }
}

function Invoke-DroverTemplateRuleDeployment {
    <#
    Creates the analytic rules that come with a Content Hub solution, one result per rule. A template that already has a rule is left
    alone, so tuning is never overwritten and nothing is switched off or duplicated. Update-DroverRuleTemplate brings such a rule up
    to date and keeps its settings.
    #>
    param([object]$Client, [object]$Solution)
    $list = { param([string]$Key) (ConvertTo-DroverStringList (Get-DroverDictValue $Solution @($Key))) }
    $include = & $list 'IncludeTemplates'; $exclude = & $list 'ExcludeTemplates'
    $named = { param($Template, [string[]]$Terms) @($Terms | Where-Object { $_ -and ($Template.ContentId -ieq $_ -or ([string]$Template.DisplayName).IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0) }).Count -gt 0 }
    $enable = ConvertTo-DroverBool (Get-DroverDictValue $Solution @('EnableDeployedRules')) $false
    $severity = [string](Get-DroverDictValue $Solution @('SeverityOverride') '')
    $live = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    foreach ($t in @(Invoke-DroverClient -Client $Client -Action 'ListContentTemplates')) {
        if ($t.ContentKind -ine 'AnalyticsRule' -or $t.PackageId -ine $Solution.ContentId) { continue }
        if (@($include | Where-Object { $_ }).Count -gt 0 -and -not (& $named $t $include)) { continue }
        if (& $named $t $exclude) { continue }
        $id = (Get-DroverDeterministicGuid "contenthub-rule:$($t.ContentId)").ToString('D')
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $rule = Get-DroverTemplateRule -Template $t -Target $Client.Target
            if (-not $rule) { continue }
            $mine = $live | Where-Object { (Resolve-DroverRuleId $_) -ieq $id } | Select-Object -First 1 -Wait
            $other = $live | Where-Object { $_.AlertRuleTemplateName -ieq $t.ContentId } | Select-Object -First 1 -Wait
            if (-not $mine -and $other) {
                New-DroverItemDeploymentResult 'ContentHubAnalyticRule' (Resolve-DroverRuleId $other) $other.DisplayName $true 'Skipped' "Already deployed from template '$($t.ContentId)'"
                continue
            }
            if ($mine) {
                if ($mine.Enabled -or -not $enable) {
                    $note = if ((ConvertTo-DroverNormalizedVersion $t.Version) -gt (ConvertTo-DroverNormalizedVersion $mine.TemplateVersion)) { "Already deployed as v$($mine.TemplateVersion). Update-DroverRuleTemplate brings it to v$($t.Version) and keeps your settings." } else { 'Already deployed' }
                    New-DroverItemDeploymentResult 'ContentHubAnalyticRule' $id $mine.DisplayName $true 'Skipped' $note
                    continue
                }
                Invoke-DroverClient -Client $Client -Action 'EditAnalyticRule' -Payload @{ Rule = $mine; Edit = @{ enabled = $true } }
                New-DroverItemDeploymentResult 'ContentHubAnalyticRule' $id $mine.DisplayName $true 'Enabled' $null $sw.Elapsed
                continue
            }
            $rule.Id = $id
            $rule.AlertRuleTemplateName = $t.ContentId
            $rule.TemplateVersion = $t.Version
            $rule.Enabled = $enable
            if ($severity.Trim()) { $rule.Severity = Normalize-DroverSeverity $severity }
            Assert-DroverArmResolved (Build-DroverAnalyticRulePayload $rule).properties $t.ContentId
            Invoke-DroverClient -Client $Client -Action 'UpsertAnalyticRule' -Payload @{ Rule = $rule }
            New-DroverItemDeploymentResult 'ContentHubAnalyticRule' $id $rule.DisplayName $true 'Upserted' $null $sw.Elapsed
        }
        catch { New-DroverItemDeploymentResult 'ContentHubAnalyticRule' $id $t.DisplayName $false 'Failed' $_.Exception.Message $sw.Elapsed }
    }
}

function Get-DroverUpgradeGate {
    <# What a new template version is checked against: the workspace's tables and saved functions. Problem says why they could not be read. #>
    param([object]$Client)
    $gate = @{ Client = $Client; Schema = $null; Functions = @(); Problem = $null }
    try { $gate.Schema = Invoke-DroverClient -Client $Client -Action 'ExportSchema' }
    catch { $gate.Problem = ($_.Exception.Message -split "`n")[0].Trim(); return $gate }
    # A saved function called by its bare name looks like a missing table, which is only a warning, so the check can go on without them
    try { $gate.Functions = @(Invoke-DroverClient -Client $Client -Action 'ListParsers' | ForEach-Object { $_.FunctionAlias } | Where-Object { $_ }) }
    catch { Write-DroverVerbose "Workspace functions unavailable: $($_.Exception.Message)" }
    return $gate
}

function Test-DroverUpgradeGate {
    <# Why an upgraded rule would not run in this workspace, or $null when nothing speaks against it #>
    param([hashtable]$Gate, [object]$Rule, [switch]$Gcc)
    if ($Gate.Problem) { return "The new version could not be checked against this workspace, because its tables could not be read: $($Gate.Problem). To upgrade without the check, pass -NoGate." }
    if (@(Get-DroverSchemaTableNames $Gate.Schema).Count -eq 0) { return $null }
    $verdict = @(Invoke-DroverUpstreamCheck -Rules @($Rule) -SchemaCache $Gate.Schema -Functions $Gate.Functions -Gcc:$Gcc | ForEach-Object { $_ })[0]
    if ($verdict.Blocking) { return "It would not run here. $(@($verdict.Issues | Where-Object { $_.Severity -eq 'Error' } | ForEach-Object { $_.Message }) -join ' ')" }
    # The module cannot compile KQL itself, so the workspace does it. A query on a table that is not there yet fails without being wrong.
    if (-not $Gate['Client'] -or [string]::IsNullOrWhiteSpace($Rule.Query) -or @($verdict.Issues | Where-Object { $_.Code -eq 'DR-UP-001' }).Count -gt 0) { return $null }
    try { [void](Invoke-DroverClient -Client $Gate['Client'] -Action 'QueryLogs' -Payload @{ AllowPartial = $true; Kql = "$(Get-DroverQueryBody $Rule.Query)`n| take 0"; Timespan = [TimeSpan]::FromHours(1) }) }
    catch {
        $why = ($_.Exception.Message -split "`n")[0].Trim(); if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
        if ($_.Exception.Data['StatusCode'] -eq 400) { return "It would not run here. The workspace rejected the new query: $why" }
        return "The new version could not be checked against this workspace: $why. To upgrade without the check, pass -NoGate."
    }
    return $null
}

function Merge-DroverTemplateRule {
    <#
    Builds the upgraded rule. The template supplies the query, description, MITRE mapping, entity mappings, custom details and alert
    details; the live rule keeps its name, state, severity, schedule, trigger, suppression, grouping and incident settings.
    Content Hub only serves the newest template, so when the live query differs nobody can tell a vendor change from a local edit.
    Unless an overlay accounts for the difference, that is a conflict for a person to review.
    #>
    param([object]$Live, [object]$Template, [string]$ToVersion, [System.Collections.IDictionary]$Overlay = $null)
    $merged = $Live.PSObject.Copy()
    $changes = [System.Collections.Generic.List[string]]::new()
    foreach ($field in 'Query', 'Description', 'Tactics', 'Techniques', 'SubTechniques', 'EntityMappings', 'CustomDetails', 'AlertDetailsOverride') {
        $before = if ($field -eq 'Query') { Normalize-DroverQueryText $Live.Query } else { ConvertTo-DroverCanonicalText $Live.$field }
        $after = if ($field -eq 'Query') { Normalize-DroverQueryText $Template.Query } else { ConvertTo-DroverCanonicalText $Template.$field }
        if ($before -cne $after) { $changes.Add([char]::ToLowerInvariant($field[0]) + $field.Substring(1)) }
        $merged.$field = $Template.$field
    }
    $merged.TemplateVersion = $ToVersion
    $merged.Metadata = @{}

    $conflict = $false
    $note = $null
    $changesQuery = $null -ne $Overlay -and (Test-DroverOverlayChangesQuery $Overlay)
    if ($null -ne $Overlay) {
        $applied = Invoke-DroverApplyOverlays -Rules @($merged) -OverlayMap ([ordered]@{ ([string]$merged.DisplayName) = $Overlay })
        $problem = @($applied | ForEach-Object { $_.Problem } | Where-Object { $_ }) -join ' '
        if ($changesQuery -and $problem) { $conflict = $true; $note = $problem }
    }
    if ($changes.Contains('query') -and -not $conflict) {
        if (-not $changesQuery) { $conflict = $true; $note = 'The live query differs from the new template and may hold local edits. Keep them in an overlay, or pass -AcceptTemplateQuery to take the template query.' }
        elseif ([string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $Overlay @('replaceQuery') ''))) {
            $suffix = (Build-DroverOverlaySuffix $Overlay).Suffix
            if ($suffix -and (Get-DroverSuffixStart $Live.Query $suffix) -lt 0) {
                $conflict = $true; $note = "The live query does not end with this rule's overlay, so it was edited some other way."
            }
        }
    }
    return [PSCustomObject]@{ Rule = $merged; Changes = $changes.ToArray(); QueryConflict = $conflict; Note = $note }
}

function Edit-DroverRuleProperties {
    <#
    Applies a bulk edit to a rule's ARM properties and returns the names of the fields that changed. Settings that do not exist
    for the rule's kind are left out, and everything the edit does not mention stays as it is.
    #>
    param([System.Collections.IDictionary]$Properties, [string]$Kind, [hashtable]$Edit)
    $changed = [System.Collections.Generic.List[string]]::new()
    $scheduled = $Kind -ieq 'Scheduled'
    $queryable = $scheduled -or $Kind -ieq 'NRT'
    $msic = $Kind -ieq 'MicrosoftSecurityIncidentCreation'
    $applies = @{ severity = -not $msic; suppressionEnabled = -not $msic; suppressionDuration = -not $msic; queryFrequency = $scheduled; queryPeriod = $scheduled }
    foreach ($field in 'severity', 'queryFrequency', 'queryPeriod', 'suppressionEnabled', 'suppressionDuration') {
        if ($Edit.ContainsKey($field) -and $applies[$field] -and (ConvertTo-DroverCanonicalText $Properties[$field]) -cne (ConvertTo-DroverCanonicalText $Edit[$field])) {
            $Properties[$field] = $Edit[$field]
            $changed.Add($field)
        }
    }
    if ($Edit.ContainsKey('enabled') -and [bool]$Properties['enabled'] -ne $Edit['enabled']) { $Properties['enabled'] = $Edit['enabled']; $changed.Add('enabled') }
    if ($Edit.ContainsKey('createIncident') -and $queryable) {
        $incident = $Properties['incidentConfiguration']
        if (-not ($incident -is [System.Collections.IDictionary])) { $incident = [ordered]@{} }
        if ($null -eq $incident['createIncident'] -or [bool]$incident['createIncident'] -ne $Edit['createIncident']) {
            $incident['createIncident'] = $Edit['createIncident']
            $Properties['incidentConfiguration'] = $incident
            $changed.Add('incidentConfiguration.createIncident')
        }
    }
    if (($Edit.ContainsKey('addTactics') -or $Edit.ContainsKey('removeTactics')) -and -not $msic) {
        $current = @($Properties['tactics'] | Where-Object { $_ })
        $next = @(@($current | Where-Object { @($Edit['removeTactics']) -notcontains $_ }) + @($Edit['addTactics'] | Where-Object { $_ -and $current -notcontains $_ }) | Select-Object -Unique)
        if (($next -join ',') -ine ($current -join ',')) { $Properties['tactics'] = $next; $changed.Add('tactics') }
    }
    if ($Edit.ContainsKey('queryAppend') -and $queryable -and $Properties['query']) {
        $merged = (Merge-DroverOverlayQuery -VendorQuery $Properties['query'] -Overlay @{ queryAppend = $Edit['queryAppend'] }).Query
        if ((Normalize-DroverQueryText $merged) -cne (Normalize-DroverQueryText $Properties['query'])) { $Properties['query'] = $merged; $changed.Add('query') }
    }
    return , $changed.ToArray()
}

function Get-DroverEditProblem {
    <#
    Why Sentinel would refuse an edited rule, or $null. A new frequency can be longer than the lookback the rule keeps, for example.
    Problems the rule had before are left out: this edit did not cause them.
    #>
    param([object]$Rule, [System.Collections.IDictionary]$Properties)
    $errorsOf = { param($Item) $report = New-DroverValidationReport; Invoke-DroverValidateAnalyticRule -Rule $Item -Report $report; $report.Issues | Where-Object { $_.Severity -eq 'Error' } }
    $after = @(& $errorsOf (ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = $Rule.Id; kind = $Rule.Kind; properties = $Properties }))
    if ($after.Count -eq 0) { return $null }
    $before = @(& $errorsOf $Rule | ForEach-Object { $_.Code })
    $caused = @($after | Where-Object { $before -notcontains $_.Code } | ForEach-Object { $_.Message })
    return $(if ($caused.Count -gt 0) { $caused -join ' ' } else { $null })
}

function Select-DroverAnalyticRules {
    param([object[]]$LiveRules, [string[]]$Selectors, [bool]$AllowMultiple = $false)
    $selected = [System.Collections.Generic.List[object]]::new()
    $notFound = [System.Collections.Generic.List[string]]::new()
    $ambiguous = @{}
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($raw in $Selectors) {
        $sel = $raw.Trim()
        $matchedRules = @($LiveRules | Where-Object { (Resolve-DroverRuleId $_) -ieq $sel -or $_.Id -ieq $sel })
        if ($matchedRules.Count -eq 0) { $matchedRules = @($LiveRules | Where-Object { $_.DisplayName.Trim() -ieq $sel }) }
        if ($matchedRules.Count -eq 0 -and $sel.IndexOfAny([char[]]@('*', '?')) -ge 0) {
            $wc = [System.Management.Automation.WildcardPattern]::new($sel, [System.Management.Automation.WildcardOptions]::IgnoreCase)
            $matchedRules = @($LiveRules | Where-Object { $wc.IsMatch($_.DisplayName) })
        }
        if ($matchedRules.Count -eq 0) { $notFound.Add($sel) }
        elseif ($matchedRules.Count -gt 1 -and -not $AllowMultiple) { $ambiguous[$sel] = @($matchedRules | ForEach-Object { $_.DisplayName }) }
        else { foreach ($m in $matchedRules) { if ($seenIds.Add((Resolve-DroverRuleId $m))) { $selected.Add($m) } } }
    }
    [PSCustomObject]@{ Rules = $selected.ToArray(); NotFound = $notFound.ToArray(); Ambiguous = $ambiguous; IsComplete = ($notFound.Count -eq 0 -and $ambiguous.Count -eq 0) }
}

function Build-DroverCoverageByTechnique {
    param([object[]]$Rules)
    $map = @{}
    foreach ($r in $Rules) {
        # A sub-technique counts for its technique too, whether the rule names both, as Sentinel does, or only the sub-technique, as most files do
        $ids = @(@($r.Techniques) + @($r.SubTechniques) | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() } | Where-Object { $_ -match '^T\d{4}(\.\d{3})?$' } | ForEach-Object { if ($_.Length -gt 5) { $_.Substring(0, 5) }; $_ } | Select-Object -Unique)
        foreach ($k in $ids) {
            if (-not $map.ContainsKey($k)) { $map[$k] = [System.Collections.Generic.List[object]]::new() }
            $map[$k].Add($r)
        }
    }
    return ,(@($map.Keys | Sort-Object | ForEach-Object {
        $list = $map[$_]
        [PSCustomObject]@{
            PSTypeName   = 'Drover.TechniqueCoverage'
            TechniqueId  = $_
            RuleCount    = $list.Count
            EnabledCount = (@($list | Where-Object Enabled)).Count
            Rules        = @($list | ForEach-Object { $_.DisplayName })
        }
    }))
}

function Build-DroverNavigatorLayer {
    param([object[]]$Rules, [string]$Name = 'Sentinel coverage')
    $cov = Build-DroverCoverageByTechnique $Rules
    $max = [Math]::Max(1, [int](@($cov | ForEach-Object { $_.EnabledCount }) | Measure-Object -Maximum).Maximum)
    $layer = [ordered]@{
        name         = $Name
        domain       = 'enterprise-attack'
        description  = 'Microsoft Sentinel analytic rule coverage generated by Drover.'
        versions     = [ordered]@{ layer = '4.5'; navigator = '5.1.0' }
        gradient     = [ordered]@{ colors = @('#ffffff', '#66b1ff', '#0050b3'); minValue = 0; maxValue = $max }
        techniques   = @($cov | ForEach-Object {
            $names = @($_.Rules)
            $entry = [ordered]@{ techniqueID = $_.TechniqueId; score = $_.EnabledCount; enabled = $true }
            $prefix = "$($_.TechniqueId)."
            if (@($cov | Where-Object { $_.TechniqueId.StartsWith($prefix) }).Count -gt 0) { $entry['showSubtechniques'] = $true }
            # Grey marks a technique that only disabled rules cover
            if ($_.EnabledCount -eq 0) { $entry['color'] = '#d9d9d9' }
            $entry['comment'] = "$($_.EnabledCount) enabled, $($_.RuleCount - $_.EnabledCount) disabled: $(@($names | Select-Object -First 20 -Wait) -join '; ')$(if ($names.Count -gt 20) { '; ...' })"
            $entry
        })
        sorting      = 3
        hideDisabled = $false
    }
    return ($layer | ConvertTo-Json -Depth 10)
}

function Get-DroverTableFreshnessQuery {
    <# Lists which of the given tables have data. Plain names, because withsource only reports real tables for direct union legs. #>
    param([string[]]$Tables, [int]$Days)
    $names = @($Tables | ForEach-Object { "['$($_ -replace '[''\[\]\\\r\n]', '')']" }) -join ', '
    return "union withsource=_DroverTable isfuzzy=true $names`n| where TimeGenerated > ago(${Days}d)`n| summarize by _DroverTable"
}

function Get-DroverTablesWithData {
    param([object]$Client, [string[]]$Tables, [int]$Days)
    $found = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $sorted = @($Tables | Sort-Object -Unique)
    for ($i = 0; $i -lt $sorted.Count; $i += 40) {
        $chunk = @($sorted[$i..([Math]::Min($i + 39, $sorted.Count - 1))])
        $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = (Get-DroverTableFreshnessQuery $chunk $Days); Timespan = [TimeSpan]::FromDays($Days + 1) }
        foreach ($row in @($res.Rows)) { $name = [string](Get-DroverDictValue $row @('_DroverTable') ''); if ($name) { [void]$found.Add($name) } }
    }
    return , $found
}

function ConvertTo-DroverCount {
    param([object]$Value)
    $n = 0.0
    if ($null -ne $Value -and [double]::TryParse([Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and -not [double]::IsNaN($n) -and -not [double]::IsInfinity($n)) {
        return [int][Math]::Max([int]::MinValue, [Math]::Min([int]::MaxValue, $n))
    }
    return 0
}

function Invoke-DroverRuleHealth {
    <#
    Per-rule health from the workspace's own telemetry: SentinelHealth (runs, failures), SecurityAlert (volume, last fired),
    SecurityIncident (how incidents were closed) and data dependencies. A source that cannot be read becomes a warning.
    #>
    param([object]$Client, [int]$Days = 30, [bool]$CheckDependencies = $true, [int]$NoisyAlerts = 500, [double]$FalsePositiveRate = 0.8, [int]$MinClosed = 5)
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    $warnings = [System.Collections.Generic.List[string]]::new()

    $queries = [ordered]@{
        'SentinelHealth (enable health monitoring for run/failure data)' = @"
SentinelHealth
| where TimeGenerated > ago(${Days}d)
| where SentinelResourceType == "Analytics rule"
| extend RuleId = tolower(coalesce(tostring(ExtendedProperties.RuleId), extract(@"(?i)alertRules/([^/]+)", 1, SentinelResourceId)))
| summarize Runs = count(), Failures = countif(Status == "Failure"), LastFailure = maxif(TimeGenerated, Status == "Failure"),
            LastFailureReason = take_anyif(Description, Status == "Failure") by RuleId
"@
        'SecurityAlert' = @"
SecurityAlert
| where TimeGenerated > ago(${Days}d)
| where ProductName == "Azure Sentinel" or ProductName == "Microsoft Sentinel" or ProviderName == "ASI Scheduled Alerts" or ProviderName == "ASI NRT Alerts"
| summarize arg_max(TimeGenerated, ExtendedProperties) by SystemAlertId
| extend Ids = todynamic(tostring(todynamic(ExtendedProperties)["Analytic Rule Ids"]))
| mv-expand RuleId = Ids to typeof(string)
| summarize Alerts = count(), LastAlert = max(TimeGenerated) by RuleId = tolower(RuleId)
"@
        'SecurityIncident' = @"
SecurityIncident
| where TimeGenerated > ago(${Days}d)
| summarize arg_max(TimeGenerated, Status, Classification, RelatedAnalyticRuleIds) by IncidentNumber
| where Status == "Closed"
| mv-expand RuleId = RelatedAnalyticRuleIds to typeof(string)
| summarize Closed = count(), TruePositive = countif(Classification == "TruePositive"), FalsePositive = countif(Classification == "FalsePositive"),
            BenignPositive = countif(Classification == "BenignPositive") by RuleId = tolower(RuleId)
"@
    }
    $byRule = @{}
    foreach ($label in $queries.Keys) {
        $source = $label.Split(' ')[0]
        try {
            $index = @{}
            $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = $queries[$label]; Timespan = [TimeSpan]::FromDays($Days + 1) }
            foreach ($row in @($res.Rows)) { $rid = ([string](Get-DroverDictValue $row @('RuleId') '')).Trim(); if ($rid) { $index[$rid.ToLowerInvariant()] = $row } }
            $byRule[$source] = $index
        }
        catch { $warnings.Add("$label unavailable: $(($_.Exception.Message -split "`n")[0])") }
    }

    $tables = $null; $parsers = $null; $watchlists = $null
    if ($CheckDependencies) {
        $listNames = {
            param([string]$Action, [string]$Property, [string]$Label)
            try {
                $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($x in (Invoke-DroverClient -Client $Client -Action $Action)) { if ($x.$Property) { [void]$set.Add([string]$x.$Property) } }
                return , $set
            }
            catch { $warnings.Add("$Label unavailable: $(($_.Exception.Message -split "`n")[0])"); return $null }
        }
        $tables = & $listNames 'ListTables' 'Name' 'Workspace table list'
        if ($null -ne $tables -and $tables.Count -eq 0) { $tables = $null }
        $parsers = & $listNames 'ListParsers' 'FunctionAlias' 'Saved-search functions'
        $watchlists = & $listNames 'ListWatchlists' 'Alias' 'Watchlists'
    }

    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($r in ($rules | Sort-Object DisplayName)) {
        $id = Resolve-DroverRuleId $r
        $pick = { param($Source, $Name) if ($byRule.ContainsKey($Source) -and $byRule[$Source].ContainsKey($id.ToLowerInvariant())) { Get-DroverDictValue $byRule[$Source][$id.ToLowerInvariant()] @($Name) } }
        $closed = ConvertTo-DroverCount (& $pick 'SecurityIncident' 'Closed')
        $falsePositives = ConvertTo-DroverCount (& $pick 'SecurityIncident' 'FalsePositive')
        $lastFailure = ConvertTo-DroverUtcTime (& $pick 'SentinelHealth' 'LastFailure')
        $e = [PSCustomObject]@{
            PSTypeName        = 'Drover.RuleHealthEntry'
            RuleId            = $id
            DisplayName       = $r.DisplayName
            Kind              = $r.Kind
            Enabled           = $r.Enabled
            Severity          = $r.Severity
            Runs              = ConvertTo-DroverCount (& $pick 'SentinelHealth' 'Runs')
            Failures          = ConvertTo-DroverCount (& $pick 'SentinelHealth' 'Failures')
            LastFailure       = if ($lastFailure -and $lastFailure.Year -gt 1970) { $lastFailure } else { $null }
            LastFailureReason = & $pick 'SentinelHealth' 'LastFailureReason'
            Alerts            = ConvertTo-DroverCount (& $pick 'SecurityAlert' 'Alerts')
            LastAlert         = ConvertTo-DroverUtcTime (& $pick 'SecurityAlert' 'LastAlert')
            ClosedIncidents   = $closed
            TruePositives     = ConvertTo-DroverCount (& $pick 'SecurityIncident' 'TruePositive')
            FalsePositives    = $falsePositives
            BenignPositives   = ConvertTo-DroverCount (& $pick 'SecurityIncident' 'BenignPositive')
            FalsePositiveRate = if ($closed -gt 0) { [Math]::Round($falsePositives / $closed, 3) } else { $null }
            Tables            = @()
            TablesWithoutData = @()
            MissingTables     = @()
            MissingWatchlists = @()
            MissingFunctions  = @()
            Flags             = @()
        }
        $flags = [System.Collections.Generic.List[string]]::new()
        if (-not $r.Enabled -and ([string]$r.DisplayName).TrimStart().StartsWith('AUTO DISABLED', [StringComparison]::OrdinalIgnoreCase)) { $flags.Add('auto-disabled') }
        if ($r.Enabled -and $e.Failures -gt 0) { $flags.Add('failing') }
        if ($r.Enabled -and $r.Kind -in 'Scheduled', 'NRT' -and $byRule.ContainsKey('SecurityAlert') -and $e.Alerts -eq 0) { $flags.Add('never-fired') }
        if ($e.Alerts -ge $NoisyAlerts) { $flags.Add('noisy') }
        if ($closed -ge $MinClosed -and $closed -gt 0 -and $falsePositives / $closed -ge $FalsePositiveRate) { $flags.Add('high-false-positive') }

        $present = @()
        if ($CheckDependencies -and $r.Query) {
            $deps = Get-DroverKqlDependencies $r.Query
            $local = Resolve-DroverLocalTables $deps $tables $parsers
            # Without the list of saved functions, an unknown name could be one of them, so it is not called missing
            $e.MissingTables = @($local.Missing | Where-Object { $null -ne $parsers -or $_.EndsWith('*') })
            if ($null -ne $parsers) {
                # Functions starting with _ are built into Sentinel
                $e.MissingFunctions = @($deps.Functions | Where-Object { $deps.RemoteOnlyFunctions -notcontains $_ -and -not $_.StartsWith('_') -and -not $parsers.Contains($_) -and ($null -eq $tables -or -not $tables.Contains($_)) })
            }
            $present = @($local.Present)
            $e.Tables = $present
            if ($null -ne $watchlists) { $e.MissingWatchlists = @($deps.Watchlists | Where-Object { -not $watchlists.Contains($_) }) }
        }
        $entries.Add(@{ Entry = $e; Flags = $flags; Tables = $present })
    }

    $withData = $null
    $allTables = @($entries | ForEach-Object { $_.Tables } | Where-Object { $_ } | Sort-Object -Unique)
    if ($allTables.Count -gt 0) {
        try { $withData = Get-DroverTablesWithData $Client $allTables $Days }
        catch { $warnings.Add("Table freshness check failed: $(($_.Exception.Message -split "`n")[0])") }
    }
    foreach ($x in $entries) {
        if ($null -ne $withData) { $x.Entry.TablesWithoutData = @($x.Tables | Where-Object { -not $withData.Contains($_) }) }
        if ($x.Entry.Enabled) {
            # A rule over several tables is only blind when none of them has data
            if ($x.Tables.Count -gt 0 -and $x.Entry.TablesWithoutData.Count -eq $x.Tables.Count) { $x.Flags.Add('no-data') }
            if ($x.Entry.MissingTables.Count -gt 0) { $x.Flags.Add('missing-table') }
            if ($x.Entry.MissingWatchlists.Count -gt 0 -or $x.Entry.MissingFunctions.Count -gt 0) { $x.Flags.Add('missing-dependency') }
        }
        $x.Entry.Flags = $x.Flags.ToArray()
    }
    return [PSCustomObject]@{ Rules = @($entries | ForEach-Object { $_.Entry }); Warnings = $warnings.ToArray() }
}

function ConvertTo-DroverNumber {
    param([object]$Value)
    $n = 0.0
    if ($null -ne $Value -and [double]::TryParse([Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and -not [double]::IsNaN($n) -and -not [double]::IsInfinity($n)) { return $n }
    return 0.0
}

function ConvertTo-DroverSeenTime {
    <# Reads a timestamp from a query result. Kusto returns the year 1 or 1601 for "never", which is not a date anyone saw. #>
    param([object]$Value)
    $t = ConvertTo-DroverUtcTime $Value
    if ($t -and $t.Year -gt 1970) { return $t }
    return $null
}

function Invoke-DroverSourceHealth {
    <#
    Health of log sources: is data arriving steadily, on time and parsed into columns, does any detection read it, and is the
    connector behind it healthy. The Usage table gives cheap history for every table; per-table queries run only for new or
    requested tables on the Analytics plan, because other plans charge for each query.
    #>
    param([object]$Client, [string[]]$Tables = @(), [int]$NewSinceDays = 7, [int]$Days = 30, [bool]$DeepAll = $false, [bool]$IncludeConnectors = $false,
        [int]$StaleAfterHours = 6, [int]$SampleRows = 1000, [double]$LagMinutes = 30, [Nullable[DateTimeOffset]]$Now = $null)
    $at = if ($Now) { ([DateTimeOffset]$Now).ToUniversalTime() } else { [DateTimeOffset]::UtcNow }
    $warnings = [System.Collections.Generic.List[string]]::new()
    $query = {
        param([string]$Label, [hashtable]$Payload)
        try { return , @((Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload $Payload).Rows | Where-Object { $_ }) }
        catch { $warnings.Add("${Label}: $(($_.Exception.Message -split "`n")[0])"); return $null }
    }
    $unread = [System.Collections.Generic.List[string]]::new()
    $list = {
        param([string]$Action, [string]$Label)
        try { return , @(Invoke-DroverClient -Client $Client -Action $Action | Where-Object { $_ }) }
        catch { $warnings.Add("$Label unavailable: $(($_.Exception.Message -split "`n")[0])"); $unread.Add($Action); return , @() }
    }

    $tableInfo = @{}
    foreach ($t in (& $list 'ListTables' 'Workspace table list')) { if ($t.Name) { $tableInfo[$t.Name.ToLowerInvariant()] = $t } }
    $planOf = { param([string]$Name) if ($tableInfo.ContainsKey($Name.ToLowerInvariant())) { [string]$tableInfo[$Name.ToLowerInvariant()].Plan } else { $null } }
    $span = [TimeSpan]::FromDays($Days + 1)
    $summary = & $query 'Usage table' @{ Timespan = $span; Kql = "Usage`n| where TimeGenerated > ago(${Days}d)`n| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Mb = sum(Quantity), Hours24 = dcountif(bin(TimeGenerated, 1h), TimeGenerated > ago(24h)) by DataType" }
    $daily = & $query 'Usage daily volume' @{ Timespan = $span; Kql = "Usage`n| where TimeGenerated > ago(${Days}d)`n| summarize Mb = sum(Quantity) by DataType, Day = startofday(TimeGenerated)" }
    $perDay = @{}
    foreach ($row in @($daily | Where-Object { $_ })) {
        $dt = [string](Get-DroverDictValue $row @('DataType') ''); $day = ConvertTo-DroverSeenTime (Get-DroverDictValue $row @('Day'))
        if (-not $dt -or -not $day) { continue }
        if (-not $perDay.ContainsKey($dt)) { $perDay[$dt] = [System.Collections.Generic.SortedDictionary[DateTime, double]]::new() }
        $perDay[$dt][$day.UtcDateTime.Date] = ConvertTo-DroverNumber (Get-DroverDictValue $row @('Mb'))
    }

    $newEntry = {
        param([string]$Name)
        [PSCustomObject]@{
            PSTypeName = 'Drover.SourceHealthEntry'; Table = $Name; Plan = & $planOf $Name; FirstSeen = $null; LastSeen = $null; IsNew = $false
            MbPerDay = 0.0; MbLastDay = $null; MedianMbPerDay = $null; HoursWithDataLast24 = 0
            DeepChecked = $false; RowsLast24h = $null; LagP50Minutes = $null; LagP95Minutes = $null; FutureRows = $null
            EmptyColumns = @(); EnabledRules = @(); RulesReadingEmptyColumns = @(); AvailableTemplates = @(); Flags = [System.Collections.Generic.List[string]]::new()
        }
    }
    $sources = [ordered]@{}
    foreach ($row in @($summary | Where-Object { $_ })) {
        $dt = [string](Get-DroverDictValue $row @('DataType') '')
        if (-not $dt -or $dt -in 'Usage', 'Operation') { continue }
        $e = & $newEntry $dt
        $e.FirstSeen = ConvertTo-DroverSeenTime (Get-DroverDictValue $row @('FirstSeen'))
        $e.LastSeen = ConvertTo-DroverSeenTime (Get-DroverDictValue $row @('LastSeen'))
        $e.MbPerDay = [Math]::Round((ConvertTo-DroverNumber (Get-DroverDictValue $row @('Mb'))) / [Math]::Max(1, $Days), 3)
        $e.HoursWithDataLast24 = ConvertTo-DroverCount (Get-DroverDictValue $row @('Hours24'))
        # A first record at the very start of the lookback has older data behind it, so the table is not new
        $e.IsNew = $null -ne $e.FirstSeen -and $e.FirstSeen -gt $at.AddDays(-$NewSinceDays) -and $e.FirstSeen -gt $at.AddDays(1 - $Days)
        if ($perDay.ContainsKey($dt)) {
            $complete = @($perDay[$dt].GetEnumerator() | Where-Object { $_.Key -lt $at.UtcDateTime.Date } | ForEach-Object { $_.Value })
            if ($complete.Count -gt 0) { $e.MbLastDay = [Math]::Round($complete[-1], 3) }
            $baseline = @($complete | Select-Object -SkipLast 1 | Sort-Object)
            if ($baseline.Count -ge 3) { $e.MedianMbPerDay = [Math]::Round($baseline[[int][Math]::Floor($baseline.Count / 2)], 3) }
        }
        $sources[$dt.ToLowerInvariant()] = $e
    }
    foreach ($t in $Tables) {
        if ($sources.Contains($t.ToLowerInvariant())) { continue }
        $e = & $newEntry $t
        if ($null -ne $summary) { $e.Flags.Add('stale') }
        $sources[$t.ToLowerInvariant()] = $e
    }

    # Detections that read each source, following workspace functions, and templates nobody uses yet
    $rules = & $list 'ListAnalyticRules' 'Analytic rules'
    $reads = Get-DroverParserDependencies (& $list 'ListParsers' 'Saved-search functions')
    $sourceNames = @($sources.Values | ForEach-Object { $_.Table })
    $tablesOf = { param([string]$Kql) Resolve-DroverContentTables $Kql $reads $sourceNames }
    $enabled = @($rules | Where-Object { $_.Enabled -and $_.Query } | ForEach-Object { @{ Name = $_.DisplayName; Query = $_.Query; Tables = @(& $tablesOf $_.Query) } })
    $usedTemplates = @($rules | ForEach-Object { $_.AlertRuleTemplateName } | Where-Object { $_ })
    $templates = @(foreach ($t in (& $list 'ListContentTemplates' 'Content Hub templates')) {
        if ($t.ContentKind -ine 'AnalyticsRule' -or $usedTemplates -contains $t.ContentId) { continue }
        $r = Get-DroverTemplateRule -Template $t -Target $Client.Target
        if ($r -and $r.Query) { @{ Name = $r.DisplayName; Tables = @((Get-DroverKqlDependencies $r.Query).Tables) } }
    })

    foreach ($e in $sources.Values) {
        $e.EnabledRules = @($enabled | Where-Object { $_.Tables -contains $e.Table } | ForEach-Object { $_.Name } | Sort-Object -Unique)
        $e.AvailableTemplates = @($templates | Where-Object { $_.Tables -contains $e.Table } | ForEach-Object { $_.Name } | Sort-Object -Unique)
        if ($e.IsNew) { $e.Flags.Add('new') }
        if ($e.LastSeen) {
            # Usage rows are hourly and can land a few hours late, so only call a steady source stale after a longer silence
            $silent = $at - $e.LastSeen
            if ($silent.TotalHours -gt 26 -or ($e.HoursWithDataLast24 -ge 20 -and $silent.TotalHours -gt $StaleAfterHours)) { $e.Flags.Add('stale') }
            elseif (-not $e.IsNew -and $e.HoursWithDataLast24 -gt 0 -and $e.HoursWithDataLast24 -lt 12 -and $e.MedianMbPerDay -gt 0) { $e.Flags.Add('gappy') }
        }
        if ($e.MedianMbPerDay -gt 0 -and $null -ne $e.MbLastDay) {
            if ($e.MbLastDay -lt $e.MedianMbPerDay * 0.5) { $e.Flags.Add('volume-drop') }
            elseif ($e.MbLastDay -gt $e.MedianMbPerDay * 3) { $e.Flags.Add('volume-spike') }
        }
        # A rule list or function list that could not be read is no sign that nothing reads the table
        if ($e.MbPerDay -gt 0 -and $e.EnabledRules.Count -eq 0 -and -not $unread.Contains('ListAnalyticRules') -and -not $unread.Contains('ListParsers')) { $e.Flags.Add('no-detections') }
        if ($e.Plan -and $e.Plan -ine 'Analytics' -and $e.EnabledRules.Count -gt 0) { $e.Flags.Add('rules-on-non-analytics-plan') }
    }

    $systemColumns = @('TenantId', 'SourceSystem', 'MG', 'ManagementGroupName', 'Computer', 'RawData', 'Type', 'TimeGenerated', 'Time_t')
    foreach ($e in @($sources.Values | Where-Object { $_.IsNew -or $DeepAll -or $Tables -contains $_.Table })) {
        if (-not $e.Plan) { $warnings.Add("$($e.Table): table plan unknown, deep checks skipped to avoid per-GB query charges on Basic/Auxiliary tables."); continue }
        if ($e.Plan -ine 'Analytics') { $warnings.Add("$($e.Table): $($e.Plan) plan, deep checks skipped (queries are billed per GB scanned)."); continue }
        $safe = "['$($e.Table -replace '[''\[\]\\\r\n]', '')']"
        # The window runs past now, because the API would otherwise hide rows dated in the future
        $stats = & $query "$($e.Table) stats" @{ From = $at.AddDays(-2); To = $at.AddDays(1); Kql = "$safe`n| where TimeGenerated > ago(1d)`n| extend _lagSec = datetime_diff('second', ingestion_time(), TimeGenerated)`n| summarize Rows = count(), LagP50 = percentile(_lagSec, 50), LagP95 = percentile(_lagSec, 95), FutureRows = countif(TimeGenerated > now() + 5m), LastRow = max(TimeGenerated), LastNonFutureRow = maxif(TimeGenerated, TimeGenerated <= now() + 5m)" }
        $s = @($stats | Where-Object { $_ }) | Select-Object -First 1 -Wait
        if ($s) {
            $e.DeepChecked = $true
            $e.RowsLast24h = [long](ConvertTo-DroverNumber (Get-DroverDictValue $s @('Rows')))
            $e.FutureRows = [long](ConvertTo-DroverNumber (Get-DroverDictValue $s @('FutureRows')))
            $e.LagP50Minutes = [Math]::Round((ConvertTo-DroverNumber (Get-DroverDictValue $s @('LagP50'))) / 60, 1)
            $e.LagP95Minutes = [Math]::Round((ConvertTo-DroverNumber (Get-DroverDictValue $s @('LagP95'))) / 60, 1)
            $lastRow = ConvertTo-DroverSeenTime (Get-DroverDictValue $s @('LastRow'))
            if ($lastRow -and (-not $e.LastSeen -or $lastRow -gt $e.LastSeen)) { $e.LastSeen = $lastRow }
            # Usage lags by hours, so a recent row in the table itself outranks it
            $recent = ConvertTo-DroverSeenTime (Get-DroverDictValue $s @('LastNonFutureRow'))
            if ($recent -and $e.RowsLast24h -gt $e.FutureRows -and ($at - $recent).TotalHours -le $StaleAfterHours) { [void]$e.Flags.Remove('stale') }
            if ($e.LagP95Minutes -gt $LagMinutes) { $e.Flags.Add('latency') }
            if ($e.RowsLast24h -gt 0 -and $e.FutureRows -gt [Math]::Max(1, [Math]::Floor($e.RowsLast24h / 100))) { $e.Flags.Add('future-timestamps') }
        }
        if (-not $e.RowsLast24h) { continue }
        $fill = & $query "$($e.Table) column fill" @{ Timespan = [TimeSpan]::FromDays(2); Kql = "$safe`n| where TimeGenerated > ago(1d)`n| take $SampleRows`n| extend _b = pack_all()`n| mv-expand _kv = _b`n| extend _k = tostring(bag_keys(_kv)[0])`n| extend _v = tostring(_kv[_k])`n| summarize Sampled = count(), NonEmpty = countif(isnotempty(_v) and _v != `"{}`" and _v != `"[]`") by _k" }
        $fill = @($fill | Where-Object { $_ })
        if ($fill.Count -eq 0) { continue }
        $filled = @{}; $sampled = 0
        foreach ($row in $fill) {
            $k = [string](Get-DroverDictValue $row @('_k') '')
            $filled[$k] = [long]$filled[$k] + [long](ConvertTo-DroverNumber (Get-DroverDictValue $row @('NonEmpty')))
            $sampled = [Math]::Max($sampled, (ConvertTo-DroverNumber (Get-DroverDictValue $row @('Sampled'))))
        }
        $schema = @(Get-DroverDictList $tableInfo[$e.Table.ToLowerInvariant()] @('Columns') | ForEach-Object { $_ } | ForEach-Object { if ($_ -is [string]) { $_ } else { $_.Name } })
        $business = @($(if ($schema.Count -gt 0) { $schema } else { $filled.Keys }) | Where-Object { $_ -and -not $_.StartsWith('_') -and $systemColumns -notcontains $_ })
        $e.EmptyColumns = @($business | Where-Object { -not $filled[$_] } | Sort-Object)
        if ($e.EmptyColumns.Count -gt 0) { $e.Flags.Add('empty-columns') }
        if ($e.Table -like '*_CL' -and $filled['RawData'] -gt $sampled / 2 -and $business.Count -gt 0 -and $e.EmptyColumns.Count -eq $business.Count) { $e.Flags.Add('parse-failure') }
        $e.RulesReadingEmptyColumns = @(foreach ($r in @($enabled | Where-Object { $_.Tables -contains $e.Table })) {
            $code = Strip-DroverKqlCommentsAndStrings $r.Query
            $hits = @($e.EmptyColumns | Where-Object { $code -cmatch "\b$([Regex]::Escape($_))\b" })
            if ($hits.Count -gt 0) { "$($r.Name): $($hits -join ', ')" }
        })
        if ($e.RulesReadingEmptyColumns.Count -gt 0) { $e.Flags.Add('rule-reads-empty-column') }
    }

    $connectors = @()
    if ($IncludeConnectors) {
        $rows = & $query 'SentinelHealth (enable health monitoring for data connectors)' @{ Timespan = [TimeSpan]::FromDays(15); Kql = "SentinelHealth`n| where TimeGenerated > ago($([Math]::Min($Days, 14))d)`n| where SentinelResourceType == `"Data connector`"`n| summarize arg_max(TimeGenerated, Status, Description, ExtendedProperties), Failures = countif(Status == `"Failure`") by SentinelResourceName, SentinelResourceKind`n| extend DestinationTable = tostring(ExtendedProperties.DestinationTable)" }
        $connectors = @(foreach ($row in @($rows | Where-Object { $_ })) {
            $status = [string](Get-DroverDictValue $row @('Status') '')
            $dest = [string](Get-DroverDictValue $row @('DestinationTable') '')
            $flags = [System.Collections.Generic.List[string]]::new()
            if ($status -ieq 'Failure') { $flags.Add('connector-failing') }
            # Stays unknown when Usage could not be read: missing evidence is not evidence of silence
            $hasData = $null
            if ($dest -and $null -ne $summary) {
                $seen = if ($sources.Contains($dest.ToLowerInvariant())) { $sources[$dest.ToLowerInvariant()].LastSeen } else { $null }
                $hasData = $null -ne $seen -and ($at - $seen).TotalHours -lt 26
                if ($status -ieq 'Success' -and -not $hasData) { $flags.Add('silent-connector') }
            }
            [PSCustomObject]@{
                PSTypeName = 'Drover.ConnectorHealthEntry'; Name = [string](Get-DroverDictValue $row @('SentinelResourceName') ''); Kind = [string](Get-DroverDictValue $row @('SentinelResourceKind') '')
                Status = $status; LastEvent = ConvertTo-DroverSeenTime (Get-DroverDictValue $row @('TimeGenerated')); Failures = ConvertTo-DroverCount (Get-DroverDictValue $row @('Failures'))
                Description = [string](Get-DroverDictValue $row @('Description') ''); DestinationTable = $dest; DestinationHasRecentData = $hasData; Flags = $flags.ToArray()
            }
        })
    }

    foreach ($e in $sources.Values) { $e.Flags = $e.Flags.ToArray() }
    $ordered = @($sources.Values | Sort-Object @{ Expression = 'IsNew'; Descending = $true }, @{ Expression = { $_.Flags.Count }; Descending = $true }, 'Table')
    return [PSCustomObject]@{ WorkspaceName = $Client.Target.WorkspaceName; UsageRead = ($null -ne $summary); Sources = $ordered; Connectors = $connectors; Warnings = $warnings.ToArray() }
}

function Get-DroverParserDependencies {
    <# What each workspace function reads, by alias #>
    param([object[]]$Parsers)
    $map = @{}
    foreach ($p in $Parsers) { if ($p.FunctionAlias -and -not $map.ContainsKey($p.FunctionAlias)) { $map[$p.FunctionAlias] = Get-DroverKqlDependencies $p.Query } }
    return $map
}

function Resolve-DroverContentTables {
    <#
    The workspace tables a query reads, following workspace functions however deeply they nest. Leaves out tables read from
    another workspace and the built-in ASIM parsers, and counts a union wildcard as every table it matches.
    #>
    param([string]$Kql, [hashtable]$ParserDependencies = @{}, [string[]]$Known = @())
    $found = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue((Get-DroverKqlDependencies $Kql))
    while ($queue.Count -gt 0) {
        $deps = $queue.Dequeue()
        $names = @($deps.Tables | Where-Object { $deps.RemoteOnlyTables -notcontains $_ }) + @($deps.Functions | Where-Object { $deps.RemoteOnlyFunctions -notcontains $_ -and $ParserDependencies.ContainsKey($_) })
        foreach ($name in $names) {
            if ($ParserDependencies.ContainsKey($name)) { if ($visited.Add($name)) { $queue.Enqueue($ParserDependencies[$name]) }; continue }
            if ($name -like '_ASim_*' -or $name -like '_Im_*') { continue }
            $matched = @(if ($name.EndsWith('*')) { $prefix = $name.Substring(0, $name.Length - 1); $Known | Where-Object { $_ -and $_.StartsWith($prefix, [StringComparison]::Ordinal) } })
            if ($matched.Count -eq 0) { $matched = @($name) }
            foreach ($m in $matched) { [void]$found.Add($m) }
        }
    }
    return @($found)
}

function Invoke-DroverTableUsage {
    <# Every table that content reads or that takes in data: its plan, volume, readers, and what that suggests. #>
    param([object]$Client, [string]$FilterTable = $null, [int]$Days = 30)
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    $hunts = @(Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')
    $parsers = @(Invoke-DroverClient -Client $Client -Action 'ListParsers')
    $workbooks = @(Invoke-DroverClient -Client $Client -Action 'ListWorkbooks')
    $wsTables = @(); $volume = @{}
    try { $wsTables = @(Invoke-DroverClient -Client $Client -Action 'ListTables') }
    catch { Write-DroverWarning "Workspace table list unavailable, so missing tables are not reported: $(($_.Exception.Message -split "`n")[0])" }
    try {
        $kql = "Usage | where TimeGenerated > ago(${Days}d) | summarize Mb = sum(Quantity), Last = max(TimeGenerated) by DataType"
        $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = $kql; Timespan = [TimeSpan]::FromDays($Days + 1) }
        foreach ($row in @($res.Rows)) {
            $name = [string](Get-DroverDictValue $row @('DataType') '')
            if ($name) { $volume[$name] = @{ MbPerDay = [Math]::Round((ConvertTo-DroverNumber (Get-DroverDictValue $row @('Mb'))) / $Days, 2); LastSeen = ConvertTo-DroverUtcTime (Get-DroverDictValue $row @('Last')) } }
        }
    }
    catch { Write-DroverWarning "Table volumes unavailable: $(($_.Exception.Message -split "`n")[0])" }

    $known = @($wsTables | ForEach-Object { $_.Name })
    $info = @{}; foreach ($t in $wsTables) { $info[$t.Name] = $t }
    $reads = Get-DroverParserDependencies $parsers
    $refs = @{}
    $add = {
        param([string]$Kql, [string]$Type, [string]$Id, [string]$Name, [bool]$Enabled)
        foreach ($t in (Resolve-DroverContentTables $Kql $reads $known)) {
            if (-not $refs.ContainsKey($t)) { $refs[$t] = [ordered]@{} }
            $refs[$t]["$Type|$Id"] = [PSCustomObject]@{ ContentType = $Type; Id = $Id; DisplayName = $Name; Enabled = $Enabled }
        }
    }
    foreach ($r in $rules) { & $add $r.Query 'AnalyticRule' (Resolve-DroverRuleId $r) $r.DisplayName $r.Enabled }
    foreach ($h in $hunts) { & $add $h.Query 'HuntingQuery' (Resolve-DroverSearchId $h 'hunt') $h.DisplayName $true }
    foreach ($p in $parsers) { & $add $p.Query 'Parser' (Resolve-DroverSearchId $p 'parser') $p.FunctionAlias $true }
    foreach ($w in $workbooks) { foreach ($q in (Get-DroverWorkbookQueries $w.SerializedData)) { & $add $q 'Workbook' (Resolve-DroverWorkbookId $w) $w.DisplayName $true } }

    $legacy = { param($t) $t.SubType -ieq 'Classic' -and $t.Name -like '*_CL' }
    $names = @($refs.Keys) + @($volume.Keys) + @($wsTables | Where-Object { (& $legacy $_) -or ($FilterTable -and $_.Name -ieq $FilterTable) } | ForEach-Object { $_.Name })
    $out = foreach ($n in ($names | Sort-Object -Unique)) {
        if ($FilterTable -and $n -ine $FilterTable) { continue }
        $t = $info[$n]; $v = $volume[$n]
        $readers = @(if ($refs.ContainsKey($n)) { $refs[$n].Values })
        $on = @($readers | Where-Object { $_.ContentType -eq 'AnalyticRule' -and $_.Enabled }).Count
        $plan = if ($t) { $t.Plan } else { $null }
        # Without a table list a table is unknown, not missing
        $exists = [bool]($t -or $v -or $wsTables.Count -eq 0)
        $mb = if ($v) { $v.MbPerDay } else { $null }
        $advice = if (-not $exists) { 'Referenced by content but not present in the workspace (connector not installed, or renamed).' }
                  elseif ($plan -and $plan -ine 'Analytics' -and $on -gt 0) { "On the $plan plan but $on enabled analytics rule(s) read it; analytics rules can only query Analytics-plan data." }
                  elseif ($readers.Count -eq 0 -and $mb -gt 0) { 'No content reads this table: candidate for Basic/Auxiliary (data lake) tier or a DCR filter.' }
                  elseif ($on -eq 0 -and $readers.Count -gt 0) { "Only hunting/workbook/parser use ($($readers.Count)); no enabled analytics rule needs the Analytics plan." }
                  else { '' }
        [PSCustomObject]@{
            PSTypeName = 'Drover.TableUsage'; Table = $(if ($t) { $t.Name } else { $n }); Plan = $plan; SubType = $(if ($t) { $t.SubType } else { $null }); Exists = $exists
            MbPerDay = $mb; LastSeen = $(if ($v) { $v.LastSeen } else { $null }); References = $readers; EnabledRuleCount = $on
            LegacyIngestion = [bool]($t -and (& $legacy $t)); Advice = $advice
        }
    }
    return , @($out | Sort-Object @{ Expression = { [double]$_.MbPerDay }; Descending = $true }, Table)
}

function Update-DroverKqlIdentifiers {
    <#
    Renames a table and its columns in a query: bare names, quoted names (['Old']) and table('Old'). Other strings and comments stay
    as they are, and so does a property of a dynamic value (Parsed.Status), which is data and not a column.
    #>
    param([string]$Kql, [string]$Table, [string]$NewTable, [System.Collections.IDictionary]$Columns = @{})
    if ([string]::IsNullOrEmpty($Kql)) { return $Kql }
    $newName = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($c in $Columns.Keys) { if (-not [string]::IsNullOrWhiteSpace([string]$c) -and -not [string]::IsNullOrWhiteSpace([string]$Columns[$c])) { $newName[[string]$c] = [string]$Columns[$c] } }
    $tokens = @($script:DroverKqlTokenRegex.Matches($Kql) | Where-Object { -not $_.Groups['c'].Success })
    $text = { param([int]$At) if ($At -ge 0 -and $At -lt $tokens.Count) { $tokens[$At].Value } else { '' } }
    $sb = [System.Text.StringBuilder]::new($Kql)
    for ($i = $tokens.Count - 1; $i -ge 0; $i--) {
        $token = $tokens[$i]
        $isTableCall = $false; $name = $token.Value
        if ($token.Groups['s'].Success) {
            $before = & $text ($i - 1)
            $isTableCall = $before -ceq '(' -and (& $text ($i - 2)) -ceq 'table'
            # ['Old'] is a quoted name unless it indexes the value before it
            $isQuotedName = $before -ceq '[' -and (& $text ($i + 1)) -ceq ']' -and -not ($i -ge 2 -and ($tokens[$i - 2].Value -in ')', ']' -or $tokens[$i - 2].Groups['s'].Success -or
                ($tokens[$i - 2].Groups['i'].Success -and -not $script:DroverKqlKeywords.Contains($tokens[$i - 2].Value))))
            if (-not $isTableCall -and -not $isQuotedName) { continue }
            $name = ConvertFrom-DroverKqlStringToken $token.Value
        }
        elseif (-not $token.Groups['i'].Success) { continue }
        # Parsed.Status is a property, but start..end is a range. A name before a bracket is a function.
        $isProperty = ((& $text ($i - 1)) -ceq '.' -and (& $text ($i - 2)) -cnotin '$left', '$right', '.') -or ($token.Groups['i'].Success -and (& $text ($i + 1)) -ceq '(')
        $new = if ($Table -and $NewTable -and $name -ceq $Table) { $NewTable } elseif (-not $isTableCall -and -not $isProperty -and $newName.ContainsKey($name)) { $newName[$name] } else { $null }
        if ($null -eq $new) { continue }
        if ($token.Groups['s'].Success) { $new = "'$new'" }
        [void]$sb.Remove($token.Index, $token.Length).Insert($token.Index, $new)
    }
    return $sb.ToString()
}

function Get-DroverWorkbookQueries {
    <# Every KQL string in a workbook's item tree. #>
    param([string]$SerializedData)
    if ([string]::IsNullOrWhiteSpace($SerializedData)) { return , @() }
    try { $root = ConvertFrom-DroverJson $SerializedData } catch { return , @() }
    $found = [System.Collections.Generic.List[string]]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node -is [System.Collections.IDictionary]) {
            foreach ($k in $node.Keys) {
                if ($k -ieq 'query' -and $node[$k] -is [string]) { if ($node[$k].Trim()) { $found.Add($node[$k]) } }
                elseif ($null -ne $node[$k]) { $stack.Push($node[$k]) }
            }
        }
        elseif ($node -is [System.Collections.IEnumerable] -and -not ($node -is [string])) { foreach ($v in $node) { if ($null -ne $v) { $stack.Push($v) } } }
    }
    return , $found.ToArray()
}

function Get-DroverTableRewrite {
    <# Proposes a query for a catalogued migration, or returns $null when a person has to rewrite it. #>
    param([string]$Query, [System.Collections.IDictionary]$Migration)
    $from = [string](Get-DroverDictValue $Migration @('from') ''); $to = [string](Get-DroverDictValue $Migration @('to') '')
    switch ([string](Get-DroverDictValue $Migration @('rewrite') 'manual')) {
        'prelude' {
            $prelude = ([string](Get-DroverDictValue $Migration @('prelude') '')).Trim()
            if (-not $prelude) { return $null }
            if (-not $prelude.EndsWith(';')) { $prelude += ';' }
            if ($Query.Contains($prelude)) { return $Query }
            return "// drover migrate-tables: $from -> $to ($(Get-DroverDictValue $Migration @('source')))`n$prelude`n$($Query.TrimStart())"
        }
        'rename' {
            if (-not $to) { return $null }
            $columns = Get-DroverDictValue $Migration @('columns')
            if ($columns -isnot [System.Collections.IDictionary]) { $columns = @{} }
            return Update-DroverKqlIdentifiers -Kql $Query -Table $from -NewTable $to -Columns $columns
        }
    }
    return $null
}

function Get-DroverCombinedRewrite {
    <#
    One query with every retired table it reads replaced, and the migrations that did it (Applied, by old table name). A migration
    that leaves the query still reading the old table (one in another workspace, say) is left out, because offering it would look like a fix.
    #>
    param([string]$Query, [object[]]$Migrations)
    $applied = [System.Collections.Generic.List[string]]::new()
    $isPrelude = { param($m) [string](Get-DroverDictValue $m @('rewrite') '') -ieq 'prelude' }
    # Renames go first, so they cannot change a prelude added for another table
    foreach ($m in @($Migrations | Where-Object { $_ -and -not (& $isPrelude $_) }) + @($Migrations | Where-Object { $_ -and (& $isPrelude $_) })) {
        $next = Get-DroverTableRewrite -Query $Query -Migration $m
        if ($null -eq $next) { continue }
        $from = [string](Get-DroverDictValue $m @('from') '')
        if ($from -ine [string](Get-DroverDictValue $m @('to') '') -and (Get-DroverKqlDependencies $next).Tables -contains $from) { continue }
        $Query = $next; $applied.Add($from)
    }
    return [PSCustomObject]@{ Query = $(if ($applied.Count -gt 0) { $Query } else { $null }); Applied = $applied.ToArray() }
}

function Invoke-DroverTableMigrationScan {
    <#
    Finds rules, hunts, parsers and workbooks that read retired tables, content on Classic custom logs, and Logic Apps that still
    post to the HTTP Data Collector API. Reads only: rewrites are proposals for review.
    #>
    param([object]$Client, [string[]]$ExtraCatalogPaths = @(), [string[]]$PlaybookResourceGroups = @())
    $migrations = @{}
    $builtIn = Join-Path $script:DroverModuleRoot 'Catalogs/migrations.yaml'
    foreach ($p in @($builtIn) + $ExtraCatalogPaths) {
        if (-not (Test-Path -LiteralPath $p)) { throw (Protect-DroverLogText "Table migration catalogue not found: '$p'.") }
        try { $doc = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($p)) } catch { throw (Protect-DroverLogText "Failed to parse table migration catalogue '$p': $($_.Exception.Message)") }
        $listed = Get-DroverDictList $doc @('migrations')
        $entries = @($listed | Where-Object { $_ -is [System.Collections.IDictionary] -and -not [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $_ @('from') '')) })
        if ($entries.Count -eq 0) { throw (Protect-DroverLogText "Table migration catalogue '$p' has no entries. Expected a 'migrations:' list where each entry has 'from' and 'to'.") }
        foreach ($m in $entries) {
            $from = [string](Get-DroverDictValue $m @('from')); $rewrite = [string](Get-DroverDictValue $m @('rewrite') 'manual')
            $problem = if ($rewrite -notin 'rename', 'prelude', 'manual') { "'rewrite: $rewrite' is not prelude, rename or manual" }
                       elseif ($rewrite -eq 'rename' -and [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $m @('to') ''))) { "'rewrite: rename' needs 'to'" }
                       elseif ($rewrite -eq 'prelude' -and [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $m @('prelude') ''))) { "'rewrite: prelude' needs 'prelude'" }
            if ($problem) { throw (Protect-DroverLogText "Table migration catalogue '$p', entry '$from': $problem.") }
            $migrations[$from.ToLowerInvariant()] = $m
        }
    }
    $classic = @()
    try { $classic = @(Invoke-DroverClient -Client $Client -Action 'ListTables' | Where-Object { $_.SubType -ieq 'Classic' -and $_.Name -like '*_CL' } | ForEach-Object { $_.Name }) }
    catch { Write-DroverWarning "Table list unavailable, so Classic custom logs are not checked: $(($_.Exception.Message -split "`n")[0])" }

    $content = [System.Collections.Generic.List[object]]::new()
    foreach ($r in (Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')) { $content.Add(@{ Type = 'AnalyticRule'; Id = Resolve-DroverRuleId $r; Name = $r.DisplayName; Query = $r.Query }) }
    foreach ($h in (Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')) { $content.Add(@{ Type = 'HuntingQuery'; Id = Resolve-DroverSearchId $h 'hunt'; Name = $h.DisplayName; Query = $h.Query }) }
    foreach ($p in (Invoke-DroverClient -Client $Client -Action 'ListParsers')) { $content.Add(@{ Type = 'Parser'; Id = Resolve-DroverSearchId $p 'parser'; Name = $p.FunctionAlias; Query = $p.Query }) }
    foreach ($wb in (Invoke-DroverClient -Client $Client -Action 'ListWorkbooks')) {
        $n = 0
        foreach ($q in (Get-DroverWorkbookQueries $wb.SerializedData)) { $content.Add(@{ Type = 'Workbook'; Id = "$(Resolve-DroverWorkbookId $wb)#$n"; Name = $wb.DisplayName; Query = $q }); $n++ }
    }

    $findings = [System.Collections.Generic.List[object]]::new()
    $add = {
        param($Item, [string]$Legacy, [string]$New, [string]$Kind, [string]$Detail, $Proposed)
        $findings.Add([PSCustomObject]@{ PSTypeName = 'Drover.MigrationFinding'; ContentType = $Item.Type; Id = $Item.Id; DisplayName = $Item.Name; LegacyTable = $Legacy; NewTable = $(if ($New) { $New } else { $null }); Kind = $Kind; Detail = $Detail; ProposedQuery = $Proposed })
    }
    foreach ($item in $content) {
        if ([string]::IsNullOrWhiteSpace($item.Query)) { continue }
        $read = @((Get-DroverKqlDependencies $item.Query).Tables)
        $rewrite = Get-DroverCombinedRewrite -Query $item.Query -Migrations @($read | ForEach-Object { $migrations[$_.ToLowerInvariant()] } | Where-Object { $_ })
        foreach ($table in $read) {
            $m = $migrations[$table.ToLowerInvariant()]
            if ($m) {
                $from = [string](Get-DroverDictValue $m @('from')); $to = [string](Get-DroverDictValue $m @('to') ''); $retired = [string](Get-DroverDictValue $m @('retired') '')
                $kind = [string](Get-DroverDictValue $m @('rewrite') 'manual')
                $rewritten = $rewrite.Applied -contains $from
                $detail = "Reads retired table $from$(if ($retired) { " (retired $retired)" }); replacement $to. $(Get-DroverDictValue $m @('notes'))".Trim()
                if (-not $rewritten -and $kind -ine 'manual') { $detail += ' Drover could not replace every use of it here, so this one needs rewriting by hand.' }
                $code = Strip-DroverKqlCommentsAndStrings $item.Query
                $columns = Get-DroverDictList $m @('noEquivalent')
                $lost = @(if ($rewritten) { $columns | Where-Object { $code -cmatch "(?<!\w)$([Regex]::Escape([string]$_))(?!\w)" } })
                $them = if ($lost.Count -eq 1) { 'it' } else { 'them' }
                if ($lost.Count -gt 0) { $detail += " The query uses $($lost -join ', '), which $to cannot supply, so the rewrite leaves $them empty. Check every condition on $them." }
                & $add $item $from $to $(if ($rewritten) { $kind } else { 'manual' }) $detail $(if ($rewritten) { $rewrite.Query } else { $null })
            }
            elseif ($classic -contains $table) {
                & $add $item $table '' 'legacy-ingestion' "Reads $table, a Classic custom-log table fed by the HTTP Data Collector API (support ended 14 Sep 2026). When its connector moves to CCF / Logs Ingestion API the table name and schema usually change." $null
            }
        }
    }

    foreach ($rg in @($PlaybookResourceGroups | Where-Object { $_ } | Select-Object -Unique)) {
        $scope = if ($rg.StartsWith('/')) { $rg.TrimEnd('/') } else { "/subscriptions/$($Client.Target.SubscriptionId)/resourceGroups/$rg" }
        try { $apps = @(Invoke-DroverClient -Client $Client -Action 'ListLogicApps' -Payload @{ Scope = $scope }) }
        catch { Write-DroverWarning "Could not read Logic Apps in '$rg': $($_.Exception.Message)"; continue }
        foreach ($app in $apps) {
            $types = Get-DroverDataCollectorLogTypes (Get-DroverDictValue (Get-DroverDictValue $app @('properties')) @('definition')) (Get-DroverLogicAppConnections (Get-DroverDictValue $app @('properties')))
            if ($types.Count -eq 0) { continue }
            $name = [string](Get-DroverDictValue $app @('name') '')
            & $add @{ Type = 'Playbook'; Id = [string](Get-DroverDictValue $app @('id') "$scope/providers/Microsoft.Logic/workflows/$name"); Name = $name } $null '' 'data-collector-api' "Sends to the HTTP Data Collector API (Log-Type: $($types -join ', ')). Move to the Logs Ingestion API with a DCR; the target table becomes <name>_CL created as DCR-based." $null
        }
    }
    return , $findings.ToArray()
}

function Get-DroverDataCollectorLogTypes {
    <# The Log-Type of every Logic App action that uses the azureloganalyticsdatacollector connection. #>
    param([object]$Definition, [object]$Connections)
    $types = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $stack = [System.Collections.Generic.Stack[object]]::new()
    if ($null -ne $Definition) { $stack.Push($Definition) }
    while ($stack.Count -gt 0) {
        $node = $stack.Pop()
        if ($node -is [System.Collections.IDictionary]) {
            $inputs = Get-DroverDictValue $node @('inputs')
            if (Test-DroverUsesConnector $inputs $Connections 'azureloganalyticsdatacollector') {
                $type = Get-DroverDictValue (Get-DroverDictValue $inputs @('headers')) @('Log-Type')
                [void]$types.Add($(if ($type -is [string] -and $type.Trim()) { $type } else { '(unknown)' }))
            }
            foreach ($k in $node.Keys) { if ($null -ne $node[$k]) { $stack.Push($node[$k]) } }
        }
        elseif ($node -is [System.Collections.IEnumerable] -and -not ($node -is [string])) { foreach ($v in $node) { if ($null -ne $v) { $stack.Push($v) } } }
    }
    return , @($types)
}

function Set-DroverQueryClock {
    <# Pins now() and ago() to one instant, so a query replayed over a past window sees what the scheduler would have seen then. #>
    param([string]$Query, [DateTimeOffset]$At)
    $pinned = "datetime($($At.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [System.Globalization.CultureInfo]::InvariantCulture)))"
    $declared = @([Regex]::Matches((Strip-DroverKqlCommentsAndStrings $Query), '\blet\s+(ago|now)\s*=') | ForEach-Object { $_.Groups[1].Value })
    $rx = [Regex]'//[^\n]*|@''(?:''''|[^''])*''|@"(?:""|[^"])*"|''(?:\\.|[^''\\])*''|"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9_]|(?<!\.)\.)(?<fn>ago|now)\s*\(|(?<open>\()|(?<close>\))'
    $out = [System.Text.StringBuilder]::new()
    $pos = 0
    $m = $rx.Match($Query)
    while ($m.Success) {
        $next = $m.Index + $m.Length
        if ($m.Groups['fn'].Success -and $declared -cnotcontains $m.Groups['fn'].Value) {
            $depth = 1
            $c = $rx.Match($Query, $next)
            while ($c.Success) {
                if ($c.Groups['open'].Success -or $c.Groups['fn'].Success) { $depth++ }
                elseif ($c.Groups['close'].Success) { $depth--; if ($depth -eq 0) { break } }
                $c = $rx.Match($Query, $c.Index + $c.Length)
            }
            if (-not $c.Success) { break }
            $arg = $Query.Substring($next, $c.Index - $next).Trim()
            $isAgo = $m.Groups['fn'].Value -ceq 'ago'
            if ($arg -or -not $isAgo) {
                [void]$out.Append($Query, $pos, $m.Index - $pos)
                if ($arg) { [void]$out.Append("($pinned $(if ($isAgo) { '-' } else { '+' }) ($(Set-DroverQueryClock $arg $At)))") } else { [void]$out.Append($pinned) }
                $pos = $c.Index + 1
                $next = $pos
            }
        }
        $m = $rx.Match($Query, $next)
    }
    return $out.Append($Query, $pos, $Query.Length - $pos).ToString()
}

function Test-DroverTriggerFires {
    param([int]$Count, [string]$Operator, [int]$Threshold)
    switch (Normalize-DroverTriggerOperator $Operator) {
        'LessThan' { return $Count -lt $Threshold }
        'Equal'    { return $Count -eq $Threshold }
        'NotEqual' { return $Count -ne $Threshold }
        default    { return $Count -gt $Threshold }
    }
}

function Invoke-DroverBacktest {
    <#
    Replays each rule over past windows on its own schedule and estimates alerts per day, sampling evenly when there would be more
    than MaxWindows windows. NRT rules count the distinct minutes with results. These are estimates: suppression, entity grouping
    and late data are not modelled.
    #>
    param([object]$Client, [object[]]$Rules, [int]$Days = 7, [double]$MaxAlertsPerDay = 20, [bool]$RequireData = $true, [int]$MaxWindows = 48, [Nullable[DateTimeOffset]]$Now = $null)
    $out = [System.Collections.Generic.List[object]]::new()
    $end = if ($Now) { ([DateTimeOffset]$Now).ToUniversalTime() } else { [DateTimeOffset]::UtcNow }
    $result = {
        param($Rule, [int]$Windows, [int]$Alerts, [int]$Results, [double]$PerDay, [bool]$HasData, [string]$Verdict, [string]$Note)
        $out.Add([PSCustomObject]@{ PSTypeName = 'Drover.BacktestResult'; RuleId = Resolve-DroverRuleId $Rule; DisplayName = $Rule.DisplayName; Windows = $Windows; Alerts = $Alerts; Results = $Results; AlertsPerDay = $PerDay; HasData = $HasData; Verdict = $Verdict; Note = $(if ($Note) { $Note } else { $null }) })
    }

    $withData = $null; $dataUnknown = $null
    # Most alerts one run creates when a rule alerts on each result; the last one covers everything left over
    $maxPerRun = 150; $maxPerNrtRun = 30
    $tablesOf = @{}
    if ($RequireData) {
        $parsers = @()
        try { $parsers = @(Invoke-DroverClient -Client $Client -Action 'ListParsers' | ForEach-Object { $_.FunctionAlias }) } catch { Write-DroverVerbose "Parsers unavailable: $($_.Exception.Message)" }
        for ($i = 0; $i -lt $Rules.Count; $i++) {
            $tablesOf[$i] = @((Resolve-DroverLocalTables (Get-DroverKqlDependencies ([string]$Rules[$i].Query)) $null $parsers).Present)
        }
        $all = @($tablesOf.Values | ForEach-Object { $_ } | Where-Object { $_ } | Sort-Object -Unique)
        # When the check itself fails, replay the rules anyway: one that returns something clearly has data
        if ($all.Count -gt 0) { try { $withData = Get-DroverTablesWithData $Client $all $Days } catch { $dataUnknown = ($_.Exception.Message -split "`n")[0] } }
    }

    for ($ri = 0; $ri -lt $Rules.Count; $ri++) {
        $r = $Rules[$ri]
        $nrt = $r.Kind -ieq 'NRT'
        if ([string]::IsNullOrWhiteSpace($r.Query) -and ($nrt -or $r.Kind -ieq 'Scheduled')) { & $result $r 0 0 0 0 $false 'error' "The rule has no query. Is 'query' misspelt?"; continue }
        if (-not ($nrt -or $r.Kind -ieq 'Scheduled')) { & $result $r 0 0 0 0 $false 'skipped' "$($r.Kind) rules have no query to replay."; continue }
        if ($null -ne $withData -and $tablesOf[$ri].Count -gt 0 -and @($tablesOf[$ri] | Where-Object { $withData.Contains($_) }).Count -eq 0) {
            & $result $r 0 0 0 0 $false 'no-data' "No data in the last ${Days}d for: $($tablesOf[$ri] -join ', ')."
            continue
        }

        $freq = [TimeSpan]::FromHours(1); $period = [TimeSpan]::Zero
        if (-not $nrt) {
            if (-not (TryParse-DroverIsoDuration (ConvertTo-DroverIsoDuration $r.QueryFrequency 'PT1H') ([ref]$freq))) { $freq = [TimeSpan]::FromHours(1) }
            if (-not (TryParse-DroverIsoDuration (ConvertTo-DroverIsoDuration $r.QueryPeriod '') ([ref]$period)) -or $period -le [TimeSpan]::Zero) { $period = $freq }
        }
        else { $period = $freq }
        [long]$total = [Math]::Max(1, [Math]::Floor([TimeSpan]::FromDays($Days).Ticks / $freq.Ticks))
        [long]$stride = [Math]::Max(1, [Math]::Ceiling($total / [Math]::Max(1, $MaxWindows)))
        $perResult = $r.EventGroupingAggregationKind -ieq 'AlertPerResult'
        $windows = 0; [long]$alerts = 0; [long]$rows = 0; $failure = $null
        for ([long]$w = 0; $w -lt $total; $w += $stride) {
            $to = $end.AddTicks(-$freq.Ticks * $w)
            $body = Get-DroverQueryBody (Set-DroverQueryClock $r.Query $to)
            $kql = if ($nrt) { "$body`n| summarize _n = count() by _m = bin(TimeGenerated, 1m)`n| summarize Minutes = count(), Rows = sum(_n), Single = sum(min_of(_n, $maxPerNrtRun))" } else { "$body`n| count" }
            try { $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = $kql; From = $to - $period; To = $to } }
            catch { $failure = ($_.Exception.Message -split "`n")[0]; break }
            $row = @($res.Rows) | Select-Object -First 1 -Wait
            $windows++
            if ($nrt) {
                $n = ConvertTo-DroverCount (Get-DroverDictValue $row @('Rows'))
                $alerts += if ($perResult) { ConvertTo-DroverCount (Get-DroverDictValue $row @('Single') $n) } else { ConvertTo-DroverCount (Get-DroverDictValue $row @('Minutes')) }
            }
            else {
                $n = ConvertTo-DroverCount (Get-DroverDictValue $row @('Count'))
                if (Test-DroverTriggerFires $n $r.TriggerOperator $r.TriggerThreshold) { $alerts += if ($perResult) { [Math]::Min($maxPerRun, [Math]::Max(1, $n)) } else { 1 } }
            }
            $rows += $n
        }
        $alertCount = [int][Math]::Min([int]::MaxValue, $alerts); $rowCount = [int][Math]::Min([int]::MaxValue, $rows)
        if ($failure) { & $result $r $windows $alertCount $rowCount 0 $true 'error' $failure; continue }
        if ($dataUnknown -and $rowCount -eq 0 -and $tablesOf[$ri].Count -gt 0) {
            & $result $r $windows $alertCount $rowCount 0 $false 'error' "Returned nothing, and Drover could not check whether its tables have data: $dataUnknown"
            continue
        }
        # Scale sampled windows back up to the full schedule
        $perDay = [Math]::Round($alerts * [double]$total / $windows / $Days, 2)
        & $result $r $windows $alertCount $rowCount $perDay $true $(if ($perDay -gt $MaxAlertsPerDay) { 'noisy' } else { 'ok' }) $(if ($stride -gt 1) { "Sampled $windows of $total windows (every $stride)." })
    }
    return , $out.ToArray()
}

function New-DroverDoctorFinding {
    param([string]$Severity, [string]$Code, [string]$Area, [string]$Subject, [string]$Message, [string]$Fix)
    return [PSCustomObject]@{ PSTypeName = 'Drover.DoctorFinding'; Severity = $Severity; Code = $Code; Area = $Area; Subject = $Subject; Message = $Message; Fix = $(if ($Fix) { $Fix } else { $null }) }
}

function Get-DroverLogicAppConnections {
    <# A Logic App's connections by the name its actions use for them #>
    param([object]$Properties)
    return Get-DroverDictValue (Get-DroverDictValue (Get-DroverDictValue $Properties @('parameters')) @('$connections')) @('value')
}

function Test-DroverUsesConnector {
    <#
    Whether a Logic App trigger or action uses a managed connector. The connection usually has the connector's name, but its author
    can call it anything, so look the name up in the Logic App's connections too.
    #>
    param([object]$Inputs, [object]$Connections, [string]$Connector)
    $hostInfo = Get-DroverDictValue $Inputs @('host')
    if ($hostInfo -isnot [System.Collections.IDictionary]) { return $false }
    if ((ConvertTo-Json -InputObject $hostInfo -Depth 10 -Compress).IndexOf($Connector, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    $m = [Regex]::Match([string](Get-DroverDictValue (Get-DroverDictValue $hostInfo @('connection')) @('name') ''), "\['([^']+)'\]\['connectionId'\]")
    if (-not $m.Success -or $Connections -isnot [System.Collections.IDictionary]) { return $false }
    return ([string](Get-DroverDictValue (Get-DroverDictValue $Connections @($m.Groups[1].Value)) @('id') '')).EndsWith("/managedApis/$Connector", [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-DroverDoctorUnified {
    <#
    Checks what a file cannot show: whether the playbooks that automation rules run exist, are enabled, start with the right Sentinel
    trigger and may be run by Sentinel, and which analytic rules still run a playbook directly. Same codes as the CLI.
    #>
    param([object]$Client)
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    $autos = @(Invoke-DroverClient -Client $Client -Action 'ListAutomationRules')
    foreach ($i in (Invoke-DroverDefenderReadinessCheck -Rules $rules -AutomationRules $autos).Issues) { New-DroverDoctorFinding $i.Severity $i.Code $i.ResourceType $i.ResourceName $i.Message }
    $first = { param($ErrorRecord) ($ErrorRecord.Exception.Message -split "`r?`n")[0] }
    $leaf = { param([string]$Id) if ([string]::IsNullOrWhiteSpace($Id)) { '(unknown)' } else { $Id.TrimEnd('/').Split('/')[-1] } }

    foreach ($r in $rules) {
        if ($r.Kind -notin 'Scheduled', 'NRT') { continue }
        $name = if ([string]::IsNullOrWhiteSpace($r.Id)) { Resolve-DroverRuleId $r } else { $r.Id.Trim() }
        try { $actions = @(Invoke-DroverClient -Client $Client -Action 'ListArmCollection' -Payload @{ Path = "$($Client.Target.SecurityInsightsBasePath)/alertRules/$([Uri]::EscapeDataString($name))/actions"; ApiVersion = '2025-09-01' } | ForEach-Object { $_ }) }
        catch { New-DroverDoctorFinding 'Warning' 'DR-DOC-099' 'AnalyticRule' $r.DisplayName "Could not read rule actions: $(& $first $_)"; break }
        foreach ($a in $actions) {
            New-DroverDoctorFinding 'Warning' 'DR-DOC-001' 'AnalyticRule' $r.DisplayName "Invokes playbook '$(& $leaf (Get-DroverDictValue (Get-DroverDictValue $a @('properties')) @('logicAppResourceId')))' directly from the analytics rule. Direct invocation is deprecated." `
                'Create an automation rule (trigger: When alert is created, condition: this analytics rule, action: run the playbook), then remove the rule action.'
        }
    }

    # The names Microsoft's designer gives each trigger in English, now and before the product was renamed
    $ownNames = @{ incident = 'Microsoft_Sentinel_incident', 'When_Azure_Sentinel_incident_creation_rule_was_triggered'; alert = 'Microsoft_Sentinel_alert', 'When_a_response_to_an_Azure_Sentinel_alert_is_triggered' }
    $playbooks = [ordered]@{}
    foreach ($auto in $autos) {
        foreach ($action in (Get-DroverDictList $auto @('Actions'))) {
            $id = [string](Get-DroverDictValue $action @('logicAppResourceId') '')
            if ([string](Get-DroverDictValue $action @('actionType') '') -ine 'RunPlaybook' -or -not $id.Trim()) { continue }
            $key = $id.ToLowerInvariant()
            if (-not $playbooks.Contains($key)) { $playbooks[$key] = @{ Id = $id; Users = [System.Collections.Generic.List[object]]::new() } }
            $playbooks[$key].Users.Add([PSCustomObject]@{ Name = [string](Get-DroverDictValue $auto @('DisplayName') ''); Kind = $(if ([string](Get-DroverDictValue $auto @('TriggersOn') '') -ieq 'Alerts') { 'alert' } else { 'incident' }) })
        }
    }
    $groups = @{}
    foreach ($playbook in $playbooks.Values) {
        $name = & $leaf $playbook.Id
        $users = @($playbook.Users | ForEach-Object { $_.Name } | Select-Object -Unique) -join ', '
        $app = $null; $readError = $null
        try { $app = Invoke-DroverClient -Client $Client -Action 'GetArmResource' -Payload @{ Id = $playbook.Id; ApiVersion = '2019-05-01' } } catch { $readError = & $first $_ }
        if ($null -eq $app) {
            if ($readError) { New-DroverDoctorFinding 'Error' 'DR-DOC-010' 'Playbook' $name "Playbook referenced by automation rule(s) $users could not be read: $readError" 'Grant this identity Reader (or Logic App Operator) on the playbook, or run doctor with an identity that can read it.' }
            else { New-DroverDoctorFinding 'Error' 'DR-DOC-010' 'Playbook' $name "Playbook referenced by automation rule(s) $users was not found." "Deploy the Logic App or fix the automation rule's playbook reference." }
            continue
        }
        $props = Get-DroverDictValue $app @('properties')
        $connections = Get-DroverLogicAppConnections $props
        $defined = Get-DroverDictValue (Get-DroverDictValue $props @('definition')) @('triggers')
        $triggers = @(if ($defined -is [System.Collections.IDictionary]) {
            foreach ($k in $defined.Keys) {
                $inputs = Get-DroverDictValue $defined[$k] @('inputs')
                if (-not (Test-DroverUsesConnector $inputs $connections 'azuresentinel')) { continue }
                # The path a trigger subscribes to says what starts it
                $kind = switch -Wildcard ([string](Get-DroverDictValue $inputs @('path') '')) { '/incident-creation*' { 'incident' } '/subscribe*' { 'alert' } '/entity*' { 'entity' } default { '' } }
                [PSCustomObject]@{ Name = [string]$k; Kind = $kind }
            }
        })
        $needs = @('incident', 'alert' | Where-Object { @($playbook.Users | ForEach-Object { $_.Kind }) -contains $_ })
        if ($triggers.Count -eq 0) {
            New-DroverDoctorFinding 'Error' 'DR-DOC-011' 'Playbook' $name "Has no Microsoft Sentinel trigger, so automation rule(s) $users cannot run it." "Add the Microsoft Sentinel $(if ($needs -contains 'alert') { 'alert' } else { 'incident' }) trigger."
        }
        else {
            foreach ($need in $needs) {
                $usable = @($triggers | Where-Object { $_.Kind -in $need, '' })
                if ($usable.Count -eq 0) {
                    $waiting = @($playbook.Users | Where-Object { $_.Kind -eq $need } | ForEach-Object { $_.Name } | Select-Object -Unique) -join ', '
                    New-DroverDoctorFinding 'Error' 'DR-DOC-011' 'Playbook' $name "Its Microsoft Sentinel trigger is for $(@($triggers | ForEach-Object { $_.Kind } | Select-Object -Unique) -join ' and ') runs, so automation rule(s) $waiting, which start on an $need, cannot run it." "Use a playbook that starts with the Microsoft Sentinel $need trigger."
                }
                elseif (@($usable | Where-Object { $t = $_.Name; @($ownNames[$need] | Where-Object { $t.StartsWith($_, [StringComparison]::Ordinal) }).Count -gt 0 }).Count -eq 0) {
                    New-DroverDoctorFinding 'Warning' 'DR-DOC-012' 'Playbook' $name "Sentinel trigger is named '$($usable[0].Name)', not '$($ownNames[$need][0])'. Playbooks whose trigger was localised (for example 'Incident_dans_Microsoft_Sentinel') do not appear in the automation-rule picker." "Rename the trigger key to '$($ownNames[$need][0])' in the Logic App code view (no other change needed)."
                }
            }
        }
        $state = [string](Get-DroverDictValue $props @('state') '')
        if ($state -and $state -ine 'Enabled') { New-DroverDoctorFinding 'Error' 'DR-DOC-013' 'Playbook' $name "Logic App state is '$state'; automation rule(s) $users will fail to run it." 'Enable the Logic App.' }

        if ($playbook.Id -notmatch '^/?subscriptions/([^/]+)/resourceGroups/([^/]+)') { continue }
        $scope = "/subscriptions/$($Matches[1])/resourceGroups/$($Matches[2])"; $groupName = $Matches[2]
        if ($groups.ContainsKey($scope)) { continue }
        $groups[$scope] = $true
        # An assignment names its holder only by an ID that needs Microsoft Graph to look up, so any holder of the role counts
        try {
            $roles = @(Invoke-DroverClient -Client $Client -Action 'ListArmCollection' -Payload @{ Path = "$scope/providers/Microsoft.Authorization/roleAssignments"; ApiVersion = '2022-04-01'; Query = '&$filter=atScope()' } | ForEach-Object { $_ })
            if (@($roles | Where-Object { ([string](Get-DroverDictValue (Get-DroverDictValue $_ @('properties')) @('roleDefinitionId') '')).EndsWith('f4c81013-99ee-4d62-a7ee-b3f1f648599a', [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
                New-DroverDoctorFinding 'Error' 'DR-DOC-014' 'Playbook' $groupName "No 'Microsoft Sentinel Automation Contributor' assignment found on the playbook resource group, so Sentinel cannot run playbooks in it." 'Sentinel settings > Playbook permissions > select this resource group (needs Owner or User Access Administrator).'
            }
        }
        catch { New-DroverDoctorFinding 'Info' 'DR-DOC-015' 'Playbook' $groupName "Could not read role assignments on the playbook resource group to confirm Sentinel's permission." 'Grant this identity Reader on the resource group, or check Sentinel settings > Playbook permissions.' }
    }
}

function Invoke-DroverDoctorInstall {
    <# Checks whether a Content Hub solution can be installed: that it exists, is not there already, and needs nothing Drover cannot supply. #>
    param([object]$Client, [string]$ContentId)
    $pkg = Invoke-DroverClient -Client $Client -Action 'GetContentProductPackage' -Payload @{ ContentId = $ContentId }
    if ($null -eq $pkg) { New-DroverDoctorFinding 'Error' 'DR-INS-001' 'ContentHub' $ContentId 'Not found in the Content Hub catalogue for this workspace.' 'Check the content ID with Get-DroverContentHubSolution.'; return }
    $p = Get-DroverDictValue $pkg @('properties')
    $display = [string](Get-DroverDictValue $p @('displayName') $ContentId)
    $blocked = $false

    $listedId = [string](Get-DroverDictValue $p @('contentId') $ContentId)
    $installed = @(Invoke-DroverClient -Client $Client -Action 'ListInstalledPackages' | Where-Object { $_.ContentId -ieq $listedId })
    if ($installed.Count -gt 0) {
        New-DroverDoctorFinding 'Info' 'DR-INS-002' 'ContentHub' $display "Already installed at v$($installed[0].Version) (catalogue v$(Get-DroverDictValue $p @('version') '')). Reinstalling creates duplicate content items by design." 'Upgrade its rules from their templates instead of reinstalling.'
    }
    foreach ($c in @((Invoke-DroverClient -Client $Client -Action 'CheckRbac').Checks | Where-Object { $_ -and -not $_.Allowed -and $_.RequiredAction -like 'Microsoft.SecurityInsights*' })) {
        $blocked = $true
        New-DroverDoctorFinding 'Error' 'DR-INS-003' 'RBAC' $c.RequiredAction "Missing $($c.RequiredAction) ($($c.Description))." 'Assign Microsoft Sentinel Contributor on the workspace resource group (solution installs deploy at resource-group scope).'
    }

    $template = Get-DroverDictValue $p @('packagedContent')
    if ($template -is [System.Collections.IDictionary]) {
        $parameters = Get-DroverDictValue $template @('parameters')
        foreach ($name in @(if ($parameters -is [System.Collections.IDictionary]) { $parameters.Keys })) {
            if ($name -in 'workspace', 'workspaceName', 'workspace-location', 'location' -or $parameters[$name] -isnot [System.Collections.IDictionary] -or $null -ne $parameters[$name]['defaultValue']) { continue }
            $blocked = $true
            New-DroverDoctorFinding 'Error' 'DR-INS-004' 'ContentHub' $display "Template parameter '$name' has no default and Drover cannot supply it; the install would fail with a validation error." 'Install from the portal, or deploy the solution template with that parameter.'
        }
        $existing = @(Invoke-DroverClient -Client $Client -Action 'ListParsers' | ForEach-Object { $_.FunctionAlias })
        $aliases = [System.Collections.Generic.List[string]]::new()
        $pending = [System.Collections.Generic.Stack[object]]::new(); $pending.Push($template)
        while ($pending.Count -gt 0) {
            $node = $pending.Pop()
            if ($node -is [System.Collections.IDictionary]) {
                $alias = Get-DroverDictValue $node @('functionAlias')
                if ($alias -is [string] -and $alias.Trim() -and $aliases -notcontains $alias) { $aliases.Add($alias) }
                foreach ($v in $node.Values) { if ($null -ne $v) { $pending.Push($v) } }
            }
            elseif ($node -is [System.Collections.IList]) { foreach ($v in $node) { if ($null -ne $v) { $pending.Push($v) } } }
        }
        foreach ($alias in @($aliases | Where-Object { $existing -contains $_ })) {
            New-DroverDoctorFinding 'Warning' 'DR-INS-006' 'ContentHub' $display "Function '$alias' already exists in the workspace. If it was created outside this solution the install can fail or create a second copy." 'Remove or rename the existing function, or confirm it came from this solution.'
        }
    }
    else {
        $blocked = $true
        New-DroverDoctorFinding 'Error' 'DR-INS-007' 'ContentHub' $display 'Its catalogue entry has no template, so the PowerShell module cannot install it.' "Install it with the CLI ('drover hub install') or from the portal."
    }
    if (-not $blocked) { New-DroverDoctorFinding 'Info' 'DR-INS-000' 'ContentHub' $display 'No blocking problems found.' }
}
