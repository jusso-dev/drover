# Tuning overlays, false-positive catalog, reconciliation diffing, signed plans, state, and bundle orchestrator

function Normalize-DroverQueryText {
    param([string]$Query)
    if ([string]::IsNullOrEmpty($Query)) { return '' }
    $lines = ($Query -replace "`r`n", "`n" -replace "`r", "`n").Split("`n") | ForEach-Object { $_.TrimEnd() }
    return ($lines -join "`n").Trim()
}

function Get-DroverQueryFingerprint {
    param([string]$Query)
    return Get-DroverSha256Hex (Normalize-DroverQueryText $Query)
}

$script:DroverOverlaySettings = @('enabled', 'severity', 'queryFrequency', 'queryPeriod', 'suppressionDuration', 'suppressionEnabled', 'createIncident', 'triggerThreshold',
    'triggerOperator', 'queryAppend', 'excludeWatchlists', 'replaceQuery', 'whenQuerySha256', 'reason')

function Test-DroverOverlay {
    <# Throws when a setting has a value that cannot be used, and adds a warning for each setting Drover does not know. #>
    param([string]$Key, [object]$Overlay, [string]$Path, [System.Collections.Generic.List[string]]$Warnings)
    if ($null -eq $Overlay -or ($Overlay -is [string] -and -not $Overlay.Trim())) { return }
    if ($Overlay -isnot [System.Collections.IDictionary]) { throw (Protect-DroverLogText "overlay '$Key' must be a set of 'setting: value' lines.") }
    foreach ($k in $Overlay.Keys) {
        if ($script:DroverOverlaySettings -notcontains $k) { $Warnings.Add("Overlay file '$([System.IO.Path]::GetFileName($Path))': unknown setting '$k' for '$Key' was ignored. Known settings: $($script:DroverOverlaySettings -join ', ').") }
    }
    foreach ($f in 'enabled', 'suppressionEnabled', 'createIncident') { [void](Read-DroverFlag (Get-DroverDictValue $Overlay @($f)) "${Key}: $f" $false) }
    $severity = [string](Get-DroverDictValue $Overlay @('severity') '')
    if ($severity -and (Normalize-DroverSeverity $severity) -notin 'High', 'Medium', 'Low', 'Informational') { throw (Protect-DroverLogText "Field '${Key}: severity' has invalid value '$severity' (expected High, Medium, Low or Informational).") }
    $operator = [string](Get-DroverDictValue $Overlay @('triggerOperator') '')
    if ($operator -and (Normalize-DroverTriggerOperator $operator) -notin 'GreaterThan', 'LessThan', 'Equal', 'NotEqual') { throw (Protect-DroverLogText "Field '${Key}: triggerOperator' has invalid value '$operator' (expected GreaterThan, LessThan, Equal or NotEqual).") }
    $threshold = [string](Get-DroverDictValue $Overlay @('triggerThreshold') ''); $number = 0
    if ($threshold -and -not [int]::TryParse($threshold.Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { throw (Protect-DroverLogText "Field '${Key}: triggerThreshold' has invalid integer value '$threshold' (expected a whole number).") }
    $lists = Get-DroverDictValue $Overlay @('excludeWatchlists')
    if ($lists -is [System.Collections.IDictionary] -or ($lists -is [string] -and $lists.Trim())) { throw (Protect-DroverLogText "Field '${Key}: excludeWatchlists' must be a list of 'alias' and 'column' pairs.") }
}

function Load-DroverOverlayFiles {
    <# Reads overlay files into one map. Settings Drover does not know are added to -Warnings, because they have no effect. #>
    param([string[]]$Paths, [System.Collections.Generic.List[string]]$Warnings = [System.Collections.Generic.List[string]]::new())
    $merged = [ordered]@{}
    foreach ($p in $Paths) {
        if (-not (Test-Path -LiteralPath $p)) { throw (Protect-DroverLogText "Overlay file not found: '$p'.") }
        try { $doc = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($p)) }
        catch { throw (Protect-DroverLogText "Invalid overlay YAML '$p': $($_.Exception.Message)") }
        foreach ($k in @(if ($doc -is [System.Collections.IDictionary]) { $doc.Keys })) {
            if ($k -notin 'rules', 'apiVersion') { $Warnings.Add("Overlay file '$([System.IO.Path]::GetFileName($p))': unknown setting '$k' was ignored. Overlays go under 'rules'.") }
        }
        $rules = Get-DroverDictValue $doc @('rules')
        if (-not ($rules -is [System.Collections.IDictionary])) { continue }
        foreach ($k in $rules.Keys) {
            if ($merged.Contains([string]$k)) { throw (Protect-DroverLogText "Overlay key '$k' is defined in more than one overlay file (second: $p).") }
            try { Test-DroverOverlay -Key ([string]$k) -Overlay $rules[$k] -Path $p -Warnings $Warnings }
            catch { throw (Protect-DroverLogText "Invalid overlay file '$p': $($_.Exception.Message)") }
            $merged[[string]$k] = $rules[$k]
        }
    }
    return $merged
}

function Get-DroverKqlCodeTokens {
    <# The tokens of a query without comments or a trailing ';'. Each has its text (Value) and position (Index, Length). #>
    param([string]$Query)
    $tokens = [System.Collections.Generic.List[object]]::new()
    if ($Query) { foreach ($m in $script:DroverKqlTokenRegex.Matches($Query)) { if (-not $m.Groups['c'].Success) { $tokens.Add($m) } } }
    while ($tokens.Count -gt 0 -and $tokens[$tokens.Count - 1].Value -eq ';') { $tokens.RemoveAt($tokens.Count - 1) }
    return , $tokens.ToArray()
}

function Get-DroverKqlAppendProblem {
    <# Why KQL cannot be appended to a query, or $null when it can. #>
    param([string]$Append)
    $tokens = Get-DroverKqlCodeTokens $Append
    if ($tokens.Count -eq 0) { return 'queryAppend contains no KQL operators (comment or semicolon only); append skipped.' }
    if ($tokens[0].Value -ne '|') { return "queryAppend must start with '|' (for example '| where ...'); append skipped." }
    $open = [System.Collections.Generic.Stack[string]]::new()
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $t = $tokens[$i]
        if (-not $t.Groups['o'].Success) { continue }
        if ($t.Value -in "'", '"') { return 'queryAppend is not valid KQL (unterminated text in quotes); append skipped.' }
        if ($t.Value -eq '|' -and ($i + 1 -ge $tokens.Count -or -not $tokens[$i + 1].Groups['i'].Success)) { return "queryAppend is not valid KQL (no operator after '|'); append skipped." }
        if ($t.Value -in '(', '[', '{') { $open.Push(@{ '(' = ')'; '[' = ']'; '{' = '}' }[$t.Value]) }
        elseif ($t.Value -in ')', ']', '}' -and ($open.Count -eq 0 -or $open.Pop() -ne $t.Value)) { return 'queryAppend is not valid KQL (unbalanced brackets); append skipped.' }
    }
    if ($open.Count -gt 0) { return 'queryAppend is not valid KQL (unbalanced brackets); append skipped.' }
    return $null
}

function Test-DroverOverlayChangesQuery {
    param([object]$Overlay)
    foreach ($k in 'queryAppend', 'replaceQuery') { if (-not [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $Overlay @($k) ''))) { return $true } }
    return (Get-DroverDictList $Overlay @('excludeWatchlists')).Count -gt 0
}

function Build-DroverOverlaySuffix {
    <# The KQL an overlay adds to the end of a query, and one problem for each part that cannot be written safely. #>
    param([System.Collections.IDictionary]$Overlay)
    $parts = [System.Collections.Generic.List[string]]::new()
    $problems = [System.Collections.Generic.List[string]]::new()

    foreach ($w in (Get-DroverDictList $Overlay @('excludeWatchlists'))) {
        if ($w -isnot [System.Collections.IDictionary]) { $problems.Add('excludeWatchlists contains a null entry; exclusion skipped.'); continue }
        $alias = [string](Get-DroverDictValue $w @('alias') '')
        $col   = [string](Get-DroverDictValue $w @('column') '')
        if (-not ($alias -cmatch '^[A-Za-z][A-Za-z0-9_]{0,63}\z')) {
            $problems.Add("excludeWatchlists alias '$alias' is not a watchlist alias (letters, digits and '_', starting with a letter); exclusion skipped.")
        }
        elseif ([string]::IsNullOrWhiteSpace($col) -or $col.IndexOfAny([char[]]@("'", '\', "`r", "`n")) -ge 0) {
            $problems.Add("excludeWatchlists column '$col' for '$alias' is empty or holds a quote, backslash or line break; exclusion skipped.")
        }
        else {
            $parts.Add("| where tostring(['$col']) !in~ ((_GetWatchlist('$alias') | project SearchKey))")
        }
    }

    $append = ([string](Get-DroverDictValue $Overlay @('queryAppend') '')).Trim()
    if ($append) {
        $problem = Get-DroverKqlAppendProblem $append
        if ($problem) { $problems.Add($problem) } else { $parts.Add($append) }
    }
    return @{ Suffix = ($parts -join "`n"); Problems = $problems.ToArray() }
}

function Get-DroverQueryBody {
    <# The query up to its last real token. A trailing ';' or comment would otherwise cut off or swallow whatever is appended. #>
    param([string]$Query)
    $tokens = Get-DroverKqlCodeTokens $Query
    if ($tokens.Count -eq 0) { return '' }
    $last = $tokens[$tokens.Count - 1]
    return $Query.Substring(0, $last.Index + $last.Length)
}

function Get-DroverSuffixStart {
    <#
    Where a suffix starts in a query that ends with the same KQL, or -1. Compares tokens, so spacing, comments and a trailing ';'
    make no difference and text inside a string never matches. Comment lines that open the suffix count as part of it.
    #>
    param([string]$Query, [string]$Suffix)
    $q = Get-DroverKqlCodeTokens $Query
    $s = Get-DroverKqlCodeTokens $Suffix
    if ($s.Count -eq 0) { return $Query.TrimEnd().Length }
    if ($s.Count -gt $q.Count) { return -1 }
    for ($i = 1; $i -le $s.Count; $i++) { if ($q[$q.Count - $i].Value -cne $s[$s.Count - $i].Value) { return -1 } }
    $start = $q[$q.Count - $s.Count].Index
    $lead = @(($Suffix.Substring(0, $s[0].Index) -replace "`r`n", "`n").Split("`n") | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ })
    $pos = $start
    for ($i = $lead.Count - 1; $i -ge 0; $i--) {
        while ($pos -gt 0 -and $Query[$pos - 1] -in [char[]]"`r`n `t") { $pos-- }
        $lineStart = if ($pos -gt 0) { $Query.LastIndexOf("`n", $pos - 1) + 1 } else { 0 }
        if ($Query.Substring($lineStart, $pos - $lineStart).TrimEnd() -cne $lead[$i]) { return $start }
        $pos = $lineStart
    }
    return $pos
}

function Test-DroverSameQuery {
    param([string]$A, [string]$B)
    return (Normalize-DroverQueryText (Get-DroverQueryBody $A)) -ceq (Normalize-DroverQueryText (Get-DroverQueryBody $B))
}

function Merge-DroverOverlayQuery {
    <# Adds an overlay to a vendor query. Merging a query that already has the overlay returns it unchanged. #>
    param([string]$VendorQuery, [System.Collections.IDictionary]$Overlay)
    $sRes = Build-DroverOverlaySuffix $Overlay
    $suffix = $sRes.Suffix
    $problems = [System.Collections.Generic.List[string]]::new([string[]]$sRes.Problems)
    $done = { param([string]$Query) @{ Query = $Query; Problem = $(if ($problems.Count -gt 0) { $problems -join ' ' } else { $null }) } }

    $baseQuery = $VendorQuery
    $rep = [string](Get-DroverDictValue $Overlay @('replaceQuery') '')
    $sha = [string](Get-DroverDictValue $Overlay @('whenQuerySha256') '')
    if (-not [string]::IsNullOrWhiteSpace($rep)) {
        $at = if ($suffix) { Get-DroverSuffixStart $VendorQuery $suffix } else { $VendorQuery.Length }
        if ($at -ge 0 -and (Test-DroverSameQuery $VendorQuery.Substring(0, $at) $rep)) { return & $done $VendorQuery }
        if ([string]::IsNullOrWhiteSpace($sha)) {
            $problems.Insert(0, "replaceQuery needs whenQuerySha256 (run 'drover templates fingerprint' on the vendor rule); replacement NOT applied (append-only exclusions still applied).")
        }
        elseif ((Get-DroverQueryFingerprint $VendorQuery) -ine $sha.Trim()) {
            $problems.Insert(0, 'vendor query changed since this replacement was written; replacement NOT applied (append-only exclusions still applied), review the new vendor query and update whenQuerySha256.')
        }
        else { $baseQuery = $rep }
    }
    if (-not $suffix -or (Get-DroverSuffixStart $baseQuery $suffix) -ge 0) { return & $done $baseQuery.TrimEnd() }
    return & $done "$(Get-DroverQueryBody $baseQuery)`n$suffix"
}

function Remove-DroverOverlayFromQuery {
    <#
    The vendor query behind a live query this overlay produced: the live query without the overlay's suffix, or the query in Git when
    the rest is that query or its replacement. $null when the live query was edited in a way that hides the vendor query.
    #>
    param([string]$LiveQuery, [System.Collections.IDictionary]$Overlay, [string]$VendorQuery = $null)
    if (-not (Test-DroverOverlayChangesQuery $Overlay)) { return $LiveQuery }
    $sRes = Build-DroverOverlaySuffix $Overlay
    if ($sRes.Problems.Count -gt 0) { return $null }
    $core = $LiveQuery
    if ($sRes.Suffix) {
        $at = Get-DroverSuffixStart $LiveQuery $sRes.Suffix
        if ($at -lt 0) { return $null }
        $core = $LiveQuery.Substring(0, $at).TrimEnd()
    }
    $rep = [string](Get-DroverDictValue $Overlay @('replaceQuery') '')
    if (-not [string]::IsNullOrWhiteSpace($rep)) {
        $sha = ([string](Get-DroverDictValue $Overlay @('whenQuerySha256') '')).Trim()
        $isReplacement = Test-DroverSameQuery $core $rep
        $replaced = if ($VendorQuery) { $sha -and (Get-DroverQueryFingerprint $VendorQuery) -ieq $sha } else { $isReplacement }
        if ($replaced) { if ($VendorQuery -and $isReplacement) { return $VendorQuery } else { return $null } }
    }
    if ($VendorQuery -and (Test-DroverSameQuery $core $VendorQuery)) { return $VendorQuery }
    return $core
}

function Invoke-DroverApplyOverlays {
    param([object[]]$Rules, [System.Collections.IDictionary]$OverlayMap)
    $results = [System.Collections.Generic.List[object]]::new()
    if (-not $OverlayMap -or $OverlayMap.Count -eq 0) { return ,$results.ToArray() }

    $used = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $Rules) {
        $matchedKeys = @((Get-DroverRuleKeys $r) + @($r.DisplayName) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) -and $OverlayMap.Contains($_) } | Select-Object -Unique)
        if ($matchedKeys.Count -eq 0) { continue }
        $matchedKey = $matchedKeys[0]
        foreach ($k in $matchedKeys) { [void]$used.Add($k) }
        $o = $OverlayMap[$matchedKey]
        $changes = [System.Collections.Generic.List[string]]::new()
        $problem = $null

        # Blank settings are ones the overlay does not set
        $set = { param([string]$Name) $v = [string](Get-DroverDictValue $o @($Name) ''); if ([string]::IsNullOrWhiteSpace($v) -or $v.Trim() -in '~', 'null') { $null } else { $v } }

        $v = & $set 'enabled'
        if ($null -ne $v) { $on = ConvertTo-DroverBool $v $r.Enabled; if ($on -ne $r.Enabled) { $r.Enabled = $on; $changes.Add("enabled=$on") } }
        $v = & $set 'severity'
        if ($null -ne $v) { $r.Severity = Normalize-DroverSeverity $v; $changes.Add("severity=$($r.Severity)") }
        foreach ($name in 'QueryFrequency', 'QueryPeriod', 'SuppressionDuration') {
            $label = [char]::ToLowerInvariant($name[0]) + $name.Substring(1)
            $v = & $set $label
            if ($null -ne $v) { $r.$name = ConvertTo-DroverIsoDuration $v; $changes.Add("$label=$($r.$name)") }
        }
        $v = & $set 'suppressionEnabled'
        if ($null -ne $v) { $r.SuppressionEnabled = ConvertTo-DroverBool $v $r.SuppressionEnabled; $changes.Add("suppressionEnabled=$($r.SuppressionEnabled)") }
        $v = & $set 'triggerThreshold'
        if ($null -ne $v) { $r.TriggerThreshold = [int]$v; $changes.Add("triggerThreshold=$($r.TriggerThreshold)") }
        $v = & $set 'triggerOperator'
        if ($null -ne $v) { $r.TriggerOperator = Normalize-DroverTriggerOperator $v; $changes.Add("triggerOperator=$($r.TriggerOperator)") }
        $v = & $set 'createIncident'
        if ($null -ne $v) {
            $create = ConvertTo-DroverBool $v $true
            $grouping = Get-DroverDictValue $r.IncidentConfiguration @('groupingConfiguration')
            $r.IncidentConfiguration = [PSCustomObject]@{ CreateIncident = $create; GroupingConfiguration = $grouping }
            $changes.Add("createIncident=$create")
        }

        if (Test-DroverOverlayChangesQuery $o) {
            if ([string]::IsNullOrWhiteSpace($r.Query)) { $problem = 'overlay changes the query, but this rule kind has no query.' }
            else {
                $m = Merge-DroverOverlayQuery -VendorQuery $r.Query -Overlay $o
                $problem = $m.Problem
                if ($m.Query -cne $r.Query) { $r.Query = $m.Query; $changes.Add($(if ((& $set 'replaceQuery') -and -not $problem) { 'query replaced' } else { 'query appended' })) }
            }
        }
        $r.Metadata['droverOverlay'] = $matchedKey
        $results.Add([PSCustomObject]@{ RuleId = Resolve-DroverRuleId $r; DisplayName = $r.DisplayName; OverlayKey = $matchedKey; Changes = $changes.ToArray(); Problem = $problem })
        foreach ($extra in @($matchedKeys | Select-Object -Skip 1)) {
            $results.Add([PSCustomObject]@{ RuleId = Resolve-DroverRuleId $r; DisplayName = $r.DisplayName; OverlayKey = $extra; Changes = @(); Problem = "conflicts with overlay key '$matchedKey' for the same rule '$($r.DisplayName)'; only '$matchedKey' was applied (merge them under one key)." })
        }
    }
    foreach ($k in @($OverlayMap.Keys | Where-Object { -not $used.Contains([string]$_) })) {
        $results.Add([PSCustomObject]@{ RuleId = ''; DisplayName = [string]$k; OverlayKey = [string]$k; Changes = @(); Problem = 'overlay key matches no rule in the bundle (renamed or removed?).' })
    }
    return ,$results.ToArray()
}

function Load-DroverFpCatalog {
    $catPath = Join-Path $script:DroverModuleRoot 'Catalogs/fp-catalog.yaml'
    if (-not (Test-Path -LiteralPath $catPath)) { return ,@() }
    $doc = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($catPath))
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($entry in (Get-DroverDictList $doc @('entries'))) {
        $entries.Add([PSCustomObject]@{
            PSTypeName     = 'Drover.FpCatalogEntry'
            Id             = [string](Get-DroverDictValue $entry @('id') '')
            Rule           = [string](Get-DroverDictValue $entry @('rule') '')
            TemplateId     = [string](Get-DroverDictValue $entry @('templateId') '')
            CheckedVersion = [string](Get-DroverDictValue $entry @('checkedVersion') '')
            Source         = [string](Get-DroverDictValue $entry @('source') '')
            Summary        = [string](Get-DroverDictValue $entry @('summary') '')
            Caution        = [string](Get-DroverDictValue $entry @('caution') '')
            Overlay        = Get-DroverDictValue $entry @('overlay') @{}
        })
    }
    return ,$entries.ToArray()
}

function ConvertTo-DroverCanonicalText {
    <#
    Renders a value as stable text for comparison: keys sorted and lower-cased, empty values dropped, strings trimmed.
    Lists are sorted too unless -Ordered is set, because Sentinel does not keep their order.
    #>
    param([object]$Value, [switch]$Ordered)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return ($Value -replace "`r`n", "`n").Trim() }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    if ($Value -is [ValueType]) { return [Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture) }
    $isMap = $Value -is [System.Collections.IDictionary]
    if (-not $isMap -and $Value -is [System.Collections.IEnumerable]) {
        $items = @(foreach ($v in $Value) { ConvertTo-DroverCanonicalText $v -Ordered:$Ordered } ) | Where-Object { $_ }
        if (-not $Ordered) { $items = @($items | Sort-Object -Unique -CaseSensitive) }
        if (@($items).Count -eq 0) { return '' }
        return '[' + ($items -join ', ') + ']'
    }
    $names = @(if ($isMap) { $Value.Keys } else { $Value.PSObject.Properties.Name })
    $parts = @(foreach ($name in $names) {
        $text = ConvertTo-DroverCanonicalText $(if ($isMap) { , $Value[$name] } else { , $Value.$name }) -Ordered:$Ordered
        if ($text) { "$(([string]$name).ToLowerInvariant()): $text" }
    }) | Sort-Object -CaseSensitive
    if (@($parts).Count -eq 0) { return '' }
    return '{' + ($parts -join ', ') + '}'
}

function Compare-DroverPayload {
    <# Compares two request bodies field by field and returns the plan operation, reason and field changes. #>
    param([System.Collections.IDictionary]$Current, [System.Collections.IDictionary]$Desired)
    $changes = [System.Collections.Generic.List[object]]::new()
    foreach ($field in @(@($Desired.Keys) + @($Current.Keys) | Select-Object -Unique)) {
        $before = if ($field -eq 'query') { Normalize-DroverQueryText $Current[$field] } else { ConvertTo-DroverCanonicalText $Current[$field] }
        $after  = if ($field -eq 'query') { Normalize-DroverQueryText $Desired[$field] } else { ConvertTo-DroverCanonicalText $Desired[$field] }
        if ($before -cne $after) { $changes.Add([PSCustomObject]@{ Field = $field; Before = $before; After = $after }) }
    }
    if ($changes.Count -eq 0) { return @{ Operation = 'Unchanged'; Reason = 'In sync'; Changes = @() } }
    return @{ Operation = 'Update'; Reason = "Changed: $(@($changes | ForEach-Object { $_.Field }) -join ', ')"; Changes = $changes.ToArray() }
}

function Compare-DroverAutomationRule {
    param([object]$Current, [object]$Desired)
    $sides = foreach ($rule in $Current, $Desired) {
        $props = (ConvertTo-DroverAutomationRulePayload $rule).properties
        $flat = [ordered]@{ displayName = $props.displayName; order = $props.order }
        foreach ($k in $props.triggeringLogic.Keys) { $flat[$k] = $props.triggeringLogic[$k] }
        # Keep only the settings Drover manages; the API echoes extra detail such as owner names and label types
        $flat['actions'] = @(foreach ($act in $props.actions) {
            $cfg = $act.actionConfiguration
            $keep = [ordered]@{ order = $act.order; actionType = $act.actionType }
            foreach ($n in 'severity', 'status', 'classification', 'classificationReason', 'classificationComment', 'logicAppResourceId', 'title', 'description') {
                $keep[$n] = Get-DroverDictValue $cfg @($n)
            }
            $keep['owner'] = Get-DroverDictValue (Get-DroverDictValue $cfg @('owner')) @('objectId')
            $keep['labels'] = @(foreach ($l in (Get-DroverDictList $cfg @('labels'))) { if ($l -is [string]) { $l } else { Get-DroverDictValue $l @('labelName') } })
            $keep
        })
        $flat
    }
    return Compare-DroverPayload $sides[0] $sides[1]
}

function Compare-DroverWorkbook {
    param([object]$Current, [object]$Desired)
    $sides = foreach ($wb in $Current, $Desired) {
        $data = [string]$wb.SerializedData
        try { $data = ConvertTo-DroverCanonicalText (ConvertFrom-DroverJson $data) -Ordered } catch { Write-DroverVerbose "Workbook '$($wb.DisplayName)' content is not JSON; comparing it as text." }
        [ordered]@{ displayName = $wb.DisplayName; category = if ($wb.Category) { ([string]$wb.Category).ToLowerInvariant() } else { 'sentinel' }; serializedData = $data }
    }
    $diff = Compare-DroverPayload $sides[0] $sides[1]
    foreach ($c in $diff.Changes) { if ($c.Field -eq 'serializedData') { $c.Before = "$(([string]$Current.SerializedData).Length) chars"; $c.After = "$(([string]$Desired.SerializedData).Length) chars" } }
    return $diff
}

function Get-DroverKindChangeRefusal {
    <#
    Why a rule whose kind changed is not deployed. It would have to be deleted first, and Sentinel answers 409 Conflict when the ID of
    a recently deleted rule is used again, sometimes for days, so nothing would be detecting in the meantime.
    #>
    param([string]$Live, [string]$Wanted)
    "Not changed: Sentinel cannot turn a $Live rule into a $Wanted rule, and does not accept the ID of a deleted rule again for some time. The live rule is still in place. Give this rule a new id in its file; -Prune then removes the old rule once the new one is deployed."
}

function Compare-DroverAnalyticRule {
    param([object]$Current, [object]$Desired)
    $ck = if ($Current.Kind) { $Current.Kind } else { 'Scheduled' }
    $dk = if ($Desired.Kind) { $Desired.Kind } else { 'Scheduled' }
    if ($ck -ine $dk) {
        return @{
            Operation = 'Replace'
            Reason    = "Kind changed ($ck -> $dk); Sentinel cannot change it, so the rule needs a new id"
            Changes   = @([PSCustomObject]@{ Field = 'kind'; Before = $ck; After = $dk })
        }
    }

    $changed = [System.Collections.Generic.List[string]]::new()
    $diffs   = [System.Collections.Generic.List[object]]::new()
    function Add-Diff([string]$f, [string]$b, [string]$a) {
        $changed.Add($f)
        $diffs.Add([PSCustomObject]@{ Field = $f; Before = $b; After = $a })
    }

    $cName = (Get-DroverCoalesce $Current.DisplayName '').Trim()
    $dName = (Get-DroverCoalesce $Desired.DisplayName '').Trim()
    if ($cName -cne $dName) { Add-Diff 'displayName' $cName $dName }

    $cDesc = (Get-DroverCoalesce $Current.Description '').Replace("`r`n", "`n").Trim()
    $dDesc = (Get-DroverCoalesce $Desired.Description '').Replace("`r`n", "`n").Trim()
    if ($cDesc -cne $dDesc) { Add-Diff 'description' $cDesc $dDesc }

    if ([bool]$Current.Enabled -ne [bool]$Desired.Enabled) { Add-Diff 'enabled' ([string][bool]$Current.Enabled) ([string][bool]$Desired.Enabled) }
    if ($ck -ine 'MicrosoftSecurityIncidentCreation') {
        $cSev = Normalize-DroverSeverity $Current.Severity
        $dSev = Normalize-DroverSeverity $Desired.Severity
        if ($cSev -cne $dSev) { Add-Diff 'severity' $cSev $dSev }
    }
    if ($ck -ieq 'Scheduled' -or $ck -ieq 'NRT') {
        $cQ = Normalize-DroverQueryText $Current.Query
        $dQ = Normalize-DroverQueryText $Desired.Query
        if ($cQ -cne $dQ) { Add-Diff 'query' $cQ $dQ }
    }
    if ($ck -ieq 'Scheduled') {
        $cFreq = ConvertTo-DroverIsoDuration $Current.QueryFrequency 'PT1H'
        $dFreq = ConvertTo-DroverIsoDuration $Desired.QueryFrequency 'PT1H'
        if ($cFreq -cne $dFreq) { Add-Diff 'queryFrequency' $cFreq $dFreq }
        $cPer = ConvertTo-DroverIsoDuration $Current.QueryPeriod 'PT1H'
        $dPer = ConvertTo-DroverIsoDuration $Desired.QueryPeriod 'PT1H'
        if ($cPer -cne $dPer) { Add-Diff 'queryPeriod' $cPer $dPer }
        $cOp = Normalize-DroverTriggerOperator $Current.TriggerOperator
        $dOp = Normalize-DroverTriggerOperator $Desired.TriggerOperator
        if ($cOp -cne $dOp) { Add-Diff 'triggerOperator' $cOp $dOp }
        if ([int]$Current.TriggerThreshold -ne [int]$Desired.TriggerThreshold) { Add-Diff 'triggerThreshold' ([string][int]$Current.TriggerThreshold) ([string][int]$Desired.TriggerThreshold) }
    }

    # Compare the remaining settings as they would be sent, so defaults and ordering never look like changes
    $cp = (Build-DroverAnalyticRulePayload $Current).properties
    $dp = (Build-DroverAnalyticRulePayload $Desired).properties
    if (-not $cp['subTechniques']) { [void]$dp.Remove('subTechniques') }
    # A deployment keeps these unless the file sets them, so they are not a difference
    Merge-DroverAlertDynamicProperties $cp $dp
    if ($dp['techniques']) {
        # Sentinel drops techniques outside its supported range, so they would show as drift forever
        $dp['techniques'] = @($dp['techniques'] | Where-Object { $cp['techniques'] -contains $_ -or ($_ -match '^T(\d{4})$' -and [int]$Matches[1] -ge 1001 -and [int]$Matches[1] -le 1665) })
    }
    foreach ($field in 'suppressionEnabled', 'suppressionDuration', 'eventGroupingSettings', 'incidentConfiguration', 'productFilter', 'severitiesFilter',
        'displayNamesFilter', 'displayNamesExcludeFilter', 'tactics', 'techniques', 'subTechniques', 'entityMappings', 'customDetails', 'alertDetailsOverride') {
        $b = ConvertTo-DroverCanonicalText $cp[$field]
        $a = ConvertTo-DroverCanonicalText $dp[$field]
        $same = if ($field -in 'customDetails', 'entityMappings', 'alertDetailsOverride') { $b -ceq $a } else { $b -ieq $a }
        if (-not $same) { Add-Diff $field $b $a }
    }
    if ($changed.Count -eq 0) { return @{ Operation = 'Unchanged'; Reason = 'In sync'; Changes = @() } }
    return @{ Operation = 'Update'; Reason = "Changed: $($changed -join ', ')"; Changes = $diffs.ToArray() }
}

function Build-DroverWorkspaceKey {
    param([object]$Target)
    if (-not $Target) { return $null }
    return "$($Target.SubscriptionId)/$($Target.ResourceGroupName)/$($Target.WorkspaceName)".ToLowerInvariant()
}

function Get-DroverBundleDigest {
    <#
    A fingerprint of everything a bundle would deploy. A reviewed plan records it, so content that changed after the review is
    not deployed under that approval. It leaves out file paths and times of day, which differ between two loads of the same files.
    #>
    param([object]$Bundle)
    $lines = [System.Collections.Generic.List[string]]::new()
    $add = { param([string]$Type, [string]$Name, $Body) $lines.Add("$Type|$Name|$(ConvertTo-DroverCanonicalText $Body -Ordered)") }
    $each = { param([string]$Key) $list = Get-DroverDictList $Bundle @($Key); foreach ($x in $list) { $x } }
    $name = { param($Item, [string]$Kind) (Get-DroverResourceIds -Item $Item -Kind $Kind).Current }
    foreach ($s in (& $each 'ContentHubSolutions')) { & $add 'ContentHubSolution' $s.ContentId $s }
    foreach ($r in (& $each 'AnalyticRules')) { & $add 'AnalyticRule' (& $name $r 'AnalyticRule') (Build-DroverAnalyticRulePayload $r) }
    foreach ($h in (& $each 'HuntingQueries')) { & $add 'HuntingQuery' (& $name $h 'HuntingQuery') (Build-DroverHuntingQueryPayload $h) }
    foreach ($p in (& $each 'Parsers')) { & $add 'KqlParser' (& $name $p 'KqlParser') (Build-DroverParserPayload $p) }
    foreach ($a in (& $each 'AutomationRules')) { & $add 'AutomationRule' (& $name $a 'AutomationRule') (ConvertTo-DroverAutomationRulePayload $a) }
    foreach ($w in (& $each 'Workbooks')) { & $add 'Workbook' (& $name $w 'Workbook') @{ d = $w.DisplayName; c = $w.Category; v = $w.Version; t = $w.Tags; s = $w.SerializedData } }
    foreach ($w in (& $each 'Watchlists')) {
        & $add 'Watchlist' $w.Alias @{ d = $w.DisplayName; e = $w.Description; k = $w.ItemsSearchKey; p = $w.Provider; l = $w.Labels; t = $w.DefaultDuration }
        foreach ($row in @($w.Items)) { & $add 'WatchlistRow' $w.Alias $row }
    }
    foreach ($i in (& $each 'ThreatIntelIndicators')) { & $add 'ThreatIntel' ([string](Get-DroverDictValue $i @('StixId', 'Id') '')) @{ p = $i.Pattern; r = $i.Revoked; c = $i.Confidence; t = $i.TlpLevel; s = $i.Source; l = $i.Labels } }
    $sorted = $lines.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return Get-DroverSha256Hex ($sorted -join "`n")
}

function Assert-DroverPlanCovers {
    <# Throws unless the bundle is what the plan was reviewed for #>
    param([object]$Artifact, [object]$Bundle)
    $recorded = [string](Get-DroverDictValue $Artifact @('contentSha256') '')
    if (-not $recorded.Trim()) { throw 'The reviewed plan does not record which content it covers, because an older Drover version made it. Create the plan again and have it reviewed.' }
    if ($recorded.Trim() -ine (Get-DroverBundleDigest $Bundle)) { throw 'The content has changed since this plan was reviewed, so it was not deployed. Create a new plan and have it reviewed.' }
}

function Assert-DroverWorkspaceUnchanged {
    <#
    Throws when the workspace changed after the review in a way that the approved changes would overwrite. What is already as the plan
    wants it does not count, so a plan that was only partly applied can be used again. Deletions are compared when they would be
    carried out, by the settings of the resource; rows of a watchlist are not.
    #>
    param([object]$Reviewed, [object]$Bundle, [object]$Client, [bool]$SkipExistingEnabled = $false, [object]$State = $null, [bool]$Prune = $false)
    $live = { param($Item) $list = Get-DroverDictList $Item @('Changes'); @($list | ForEach-Object { "$(Get-DroverDictValue $_ @('Field') '')|$(Get-DroverDictValue $_ @('Before') '')" } | Sort-Object -CaseSensitive) -join "`n" }
    $now = @{}
    foreach ($i in (Build-DroverDeploymentPlan -Bundle $Bundle -Client $Client -SkipExistingEnabled $SkipExistingEnabled -State $State -IncludeOrphans $Prune).Items) { $now["$($i.ResourceType):$($i.ResourceId)"] = $i }
    $items = Get-DroverDictList $Reviewed @('Items')
    $changed = @(foreach ($item in $items) {
        $op = [string](Get-DroverDictValue $item @('Operation') ''); $type = Get-DroverDictValue $item @('ResourceType') ''
        $current = $now["${type}:$(Get-DroverDictValue $item @('ResourceId') '')"]
        if ($op -eq 'Delete' -and $Prune) {
            $then = [string](Get-DroverDictValue $item @('LiveDigest') '')
            if ($then -and $current -and $current.LiveDigest -and $current.LiveDigest -ne $then) { "$type '$(Get-DroverDictValue $item @('DisplayName') '')', which would be deleted, was changed" }
            continue
        }
        if ($op -notin 'Create', 'Update', 'Replace') { continue }
        if (-not $current -or $current.Operation -in 'Unchanged', 'Skip') { continue }
        $then = [string](Get-DroverDictValue $item @('Reason') '')
        $what = if ($type -eq 'ContentHubSolution' -and $then -and $then -cne 'Install Content Hub solution' -and $then -cne $current.Reason) { 'is not offered in the reviewed version any more' }
                elseif ($op -eq 'Create') { if ($current.Operation -ne 'Create') { 'exists now' } }
                elseif ($current.Operation -eq 'Create') { 'was deleted' }
                elseif ((& $live $item) -cne (& $live $current)) { 'was changed' }
        if ($what) { "$type '$(Get-DroverDictValue $item @('DisplayName') '')' $what" }
    })
    if ($changed.Count -gt 0) {
        throw (Protect-DroverLogText "The workspace has changed since this plan was reviewed, so nothing was deployed: $(@($changed | Select-Object -First 10 -Wait) -join '; ')$(if ($changed.Count -gt 10) { "; and $($changed.Count - 10) more" }). Create a new plan and have it reviewed.")
    }
}

function Get-DroverPlanText {
    <# A plan as text that is the same before it is saved and after it is read back, whatever that does to dates and key order #>
    param([string]$PlanJson)
    return ConvertTo-DroverCanonicalText (ConvertFrom-DroverJson $PlanJson) -Ordered
}

function Save-DroverSignedPlan {
    param([object]$Plan, [string]$BundleName, [string]$WorkspaceKey, [string]$OutputPath, [string]$HmacSecret = $null, [object]$Content = $null)
    $planJson = Get-DroverPlanText ($Plan | ConvertTo-Json -Depth 20 -Compress)
    $covers = if ($null -ne $Content) { Get-DroverBundleDigest $Content } else { '' }
    $digest = Get-DroverSha256Hex "$BundleName|$WorkspaceKey|$planJson$(if ($covers) { "|$covers" })"
    $secret = if (-not [string]::IsNullOrWhiteSpace($HmacSecret)) { $HmacSecret } else { $env:DROVER_PLAN_SIGNING_KEY }
    $artifact = [ordered]@{
        bundleName   = $BundleName
        workspaceKey = $WorkspaceKey
        contentSha256 = $covers
        sha256       = $digest
        signedAt     = [DateTimeOffset]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
        plan         = $Plan
    }
    if (-not [string]::IsNullOrWhiteSpace($secret)) {
        $artifact['hmacSignature'] = Get-DroverHmacSha256Hex -Secret $secret -Payload "$WorkspaceKey|$digest"
    }
    Write-DroverAtomicFile -Path $OutputPath -Content ($artifact | ConvertTo-Json -Depth 20) | Out-Null
}

function Load-DroverSignedPlan {
    param([string]$PlanPath, [string]$ExpectedWorkspaceKey, [string]$HmacSecret = $null)
    try {
        $raw = ConvertFrom-DroverJsonObject ([System.IO.File]::ReadAllText($PlanPath))
    }
    catch {
        throw (Protect-DroverLogText "Drover plan artifact '$PlanPath' contains invalid JSON: $($_.Exception.Message)")
    }
    if (-not $raw -or -not $raw.plan) {
        throw (Protect-DroverLogText "Drover plan artifact '$PlanPath' is missing its 'plan' payload.")
    }
    # From the text of the file, because the parsed copy above has turned dates into local time
    $parsed = ConvertFrom-DroverJson ([System.IO.File]::ReadAllText($PlanPath))
    $planJson = ConvertTo-DroverCanonicalText (Get-DroverDictValue $parsed @('plan')) -Ordered
    $covers = [string](Get-DroverDictValue $raw @('contentSha256') '')
    $expected = Get-DroverSha256Hex "$($raw.bundleName)|$($raw.workspaceKey)|$planJson$(if ($covers) { "|$covers" })"
    $recordedSha = ([string]$raw.sha256).Trim().ToLowerInvariant()
    if (-not (Test-DroverFixedTimeEquals $expected $recordedSha)) {
        throw (Protect-DroverLogText "Signed plan SHA-256 verification failed for '$PlanPath'.")
    }
    $secret = if (-not [string]::IsNullOrWhiteSpace($HmacSecret)) { $HmacSecret } else { $env:DROVER_PLAN_SIGNING_KEY }
    $sigProp = $raw.PSObject.Properties['hmacSignature']
    $recordedSig = if ($sigProp -and $sigProp.Value) { ([string]$sigProp.Value).Trim().ToLowerInvariant() } else { '' }
    if (-not [string]::IsNullOrWhiteSpace($secret) -or -not [string]::IsNullOrWhiteSpace($recordedSig)) {
        if ([string]::IsNullOrWhiteSpace($secret)) { throw (Protect-DroverLogText "Plan artifact '$PlanPath' is HMAC-signed, but no signing key was provided (set DROVER_PLAN_SIGNING_KEY).") }
        if ([string]::IsNullOrWhiteSpace($recordedSig)) { throw (Protect-DroverLogText "Signing key is configured, but plan artifact '$PlanPath' is missing an HMAC signature.") }
        $expectedSig = Get-DroverHmacSha256Hex -Secret $secret -Payload "$($raw.workspaceKey)|$expected"
        if (-not (Test-DroverFixedTimeEquals $expectedSig $recordedSig)) {
            throw (Protect-DroverLogText "Signed plan HMAC signature verification failed for '$PlanPath'.")
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedWorkspaceKey)) {
        if ([string]::IsNullOrWhiteSpace([string]$raw.workspaceKey) -or ([string]$raw.workspaceKey) -ine $ExpectedWorkspaceKey) {
            throw (Protect-DroverLogText "Signed plan workspace mismatch (plan targets '$($raw.workspaceKey)', expected '$ExpectedWorkspaceKey').")
        }
    }
    return $raw
}

function Open-DroverStateLock {
    <#
    Keeps two deployments from using one state file at the same time: the one that finished last would drop what the other had
    recorded. The lock is an open file next to the state file, so it ends with the process that holds it. The CLI uses the same one.
    #>
    param([string]$StatePath)
    $path = "$([System.IO.Path]::GetFullPath($StatePath)).lock"
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path))
    $onWindows = [System.IO.Path]::DirectorySeparatorChar -eq '\'
    $options = if ($onWindows) { [System.IO.FileOptions]::DeleteOnClose } else { [System.IO.FileOptions]::None }
    try { return [System.IO.FileStream]::new($path, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None, 8, $options) }
    catch {
        if (-not (Test-Path -LiteralPath $path)) { throw }
        throw (Protect-DroverLogText "Another deployment is using the state file '$StatePath', so nothing was deployed. Run this one again when the other has finished.")
    }
}

function Close-DroverStateLock {
    param([object]$Lock)
    if ($null -eq $Lock) { return }
    # Outside Windows an open file can be deleted. Doing so before letting go means no other run can have it open
    if ([System.IO.Path]::DirectorySeparatorChar -ne '\') { try { [System.IO.File]::Delete($Lock.Name) } catch { Write-DroverVerbose "Could not delete '$($Lock.Name)': $($_.Exception.Message)" } }
    $Lock.Dispose()
}

function Load-DroverState {
    param([string]$StatePath)
    if ([string]::IsNullOrWhiteSpace($StatePath) -or -not (Test-Path -LiteralPath $StatePath)) {
        return [PSCustomObject]@{ WorkspaceKey = ''; Resources = @(); ThreatIntelFeeds = @{} }
    }
    $raw = [System.IO.File]::ReadAllText($StatePath)
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return [PSCustomObject]@{ WorkspaceKey = ''; Resources = @(); ThreatIntelFeeds = @{} }
    }
    try { return (ConvertFrom-DroverJsonObject $raw) }
    catch { throw (Protect-DroverLogText "Drover state file '$StatePath' contains invalid JSON: $($_.Exception.Message)") }
}

function Assert-DroverStateWorkspace {
    <# Content IDs repeat across workspaces, so another workspace's state file could prune the wrong copy #>
    param([object]$State, [object]$Target)
    $owner = [string](Get-DroverDictValue $State @('WorkspaceKey') '')
    if (-not $owner.Trim() -or $owner -like 'exchange/*' -or $owner -like 'defender/*' -or $null -eq $Target) { return }
    $feeds = Get-DroverDictValue $State @('ThreatIntelFeeds')
    if ((Get-DroverDictList $State @('Resources')).Count -eq 0 -and @(Get-DroverStateMap $feeds).Count -eq 0) { return }
    $current = Build-DroverWorkspaceKey $Target
    if ($owner -ine $current) { throw (Protect-DroverLogText "The state file tracks workspace '$owner', but the target is '$current'. Use a separate state file for each workspace: deploying with this one could delete the wrong content.") }
}

function Get-DroverStateMap {
    <# Name and value pairs from a section of the state file, whichever way it was loaded #>
    param([object]$Map)
    if ($null -eq $Map) { return }
    if ($Map -is [System.Collections.IDictionary]) { foreach ($k in @($Map.Keys)) { [PSCustomObject]@{ Name = [string]$k; Value = $Map[$k] } } }
    else { foreach ($p in $Map.PSObject.Properties) { [PSCustomObject]@{ Name = $p.Name; Value = $p.Value } } }
}

function Get-DroverFeedPatterns {
    <# The active patterns each threat feed holds #>
    param([object[]]$Indicators)
    $feeds = @{}
    foreach ($i in $Indicators) {
        $feed = [string](Get-DroverDictValue $i @('FeedName') ''); $pattern = [string](Get-DroverDictValue $i @('Pattern') '')
        if (-not $feed.Trim() -or -not $pattern -or (ConvertTo-DroverBool (Get-DroverDictValue $i @('Revoked')) $false)) { continue }
        if (-not $feeds.ContainsKey($feed)) { $feeds[$feed] = [System.Collections.Generic.List[string]]::new() }
        if ($feeds[$feed] -notcontains $pattern) { $feeds[$feed].Add($pattern) }
    }
    return $feeds
}

function Get-DroverPatternStixId {
    param([string]$Pattern)
    return "indicator--$((Get-DroverDeterministicGuid "stix:$($Pattern.Trim())").ToString('D'))"
}

function Get-DroverFeedRevocations {
    <# Revokes indicators the state file says were uploaded from a feed that no longer lists them #>
    param([object[]]$Indicators, [object]$State, [string[]]$Unavailable = @())
    $current = Get-DroverFeedPatterns $Indicators
    $now = [DateTimeOffset]::UtcNow
    $ids = @{}
    foreach ($known in (Get-DroverStateMap (Get-DroverDictValue $State @('ThreatIntelIds')))) { $ids[$known.Name] = [string]$known.Value }
    foreach ($feed in (Get-DroverStateMap (Get-DroverDictValue $State @('ThreatIntelFeeds')))) {
        if ($Unavailable -contains $feed.Name) { continue }
        $kept = @(if ($current.ContainsKey($feed.Name)) { $current[$feed.Name] })
        foreach ($pattern in @($feed.Value | Where-Object { $_ -and $kept -notcontains $_ })) {
            [PSCustomObject]@{
                PSTypeName = 'Drover.ThreatIntelIndicator'
                # The ID it was uploaded with: the feed's own, or the one Drover derives from the pattern
                StixId = if ($ids[$pattern]) { $ids[$pattern] } else { Get-DroverPatternStixId $pattern }
                IndicatorKind = 'revocation'; RawValue = $pattern; Pattern = $pattern; Name = "[Revoked] $pattern"
                Description = "Automatically revoked by Drover after removal from managed feed '$($feed.Name)'."
                Source = $feed.Name; FeedName = $feed.Name; TlpLevel = ''; Confidence = 0; ValidFrom = $now; ValidUntil = $now.AddDays(1); Revoked = $true; Labels = @()
            }
        }
    }
}

function Save-DroverState {
    param([string]$StatePath, [object]$State)
    Write-DroverAtomicFile -Path $StatePath -Content ($State | ConvertTo-Json -Depth 20) | Out-Null
}

# The settings each part of a manifest may have, by the path to it. tests/shared/manifest-keys.json keeps this in step with the CLI.
$script:DroverManifestKeys = @{
    '' = @('analyticRules', 'apiVersion', 'automationRules', 'contentHub', 'defaults', 'defender', 'defenderDetections', 'description', 'exchange', 'exchangeBlockedDomains', 'huntingQueries', 'name', 'overlays', 'parsers', 'sigma', 'skipLists', 'targets', 'threatIntel', 'watchlists', 'workbooks', 'workspace', 'yara')
    'contentHub' = @('contentId', 'deployAnalyticRuleTemplates', 'displayName', 'enableDeployedRules', 'excludeTemplates', 'includeTemplates', 'severityOverride', 'version')
    'defaults' = @('enableImportedRules', 'maxConcurrency', 'queryFrequency', 'queryPeriod', 'sigmaProfile', 'threatIntelConfidence', 'threatIntelSource', 'threatIntelTlp', 'threatIntelValidDays', 'yaraTargetMode')
    'defender' = @('cloud', 'disableRules', 'tenantId')
    'exchange' = @('cloud', 'organization', 'tenantId')
    'exchangeBlockedDomains' = @('expirationDays', 'listType', 'noExpiration', 'notes', 'path')
    'sigma' = @('enabled', 'mappingFile', 'namePrefix', 'path', 'profile', 'queryFrequency', 'queryPeriod')
    'targets' = @('canary', 'cloud', 'location', 'name', 'overlays', 'resourceGroupName', 'subscriptionId', 'tags', 'tenantId', 'workspaceName')
    'targets.overlays' = @('enableRules', 'excludeRules', 'overlays', 'ruleEnableOverrides', 'ruleSeverityOverrides', 'severityOverride', 'sigmaProfile', 'watchlistPathOverrides')
    'threatIntel' = @('addedAfter', 'apiKeyEnv', 'apiKeyHeader', 'collectionUrl', 'confidence', 'feedName', 'format', 'labels', 'maxObjects', 'passwordEnv', 'path', 'source', 'syncRevocations', 'tlpLevel', 'type', 'usernameEnv', 'validDays')
    'watchlists' = @('alias', 'defaultDuration', 'description', 'displayName', 'itemsSearchKey', 'labels', 'path', 'provider')
    'workspace' = @('cloud', 'location', 'resourceGroupName', 'subscriptionId', 'workspaceName')
    'yara' = @('enabled', 'extractThreatIntel', 'namePrefix', 'outputKind', 'path', 'queryFrequency', 'queryPeriod', 'targetMode')
}

function Test-DroverManifestKeys {
    <#
    Adds a warning for each manifest setting Drover does not know, because a misspelt section looks like one with no content.
    Returns $true when one of them is a list, as every content section is, so content may be missing from the bundle.
    #>
    param([object]$Node, [System.Collections.Generic.List[string]]$Warnings, [string]$Path = '')
    if ($Node -isnot [System.Collections.IDictionary]) {
        if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [string]) { foreach ($item in $Node) { [void](Test-DroverManifestKeys -Node $item -Warnings $Warnings -Path $Path) } }
        return $false
    }
    $unknownList = $false
    foreach ($key in @($Node.Keys)) {
        if ("$key" -like 'x-*' -or $key -eq '<<') { continue }
        $child = if ($Path) { "$Path.$key" } else { "$key" }
        if ($script:DroverManifestKeys[$Path] -notcontains $key) {
            $Warnings.Add("Unknown manifest setting '$child' was ignored. Known settings here: $($script:DroverManifestKeys[$Path] -join ', '). Start the name with 'x-' if it is a note.")
            if (-not $Path -and $Node[$key] -is [System.Collections.IList]) { $unknownList = $true }
        }
        elseif ($script:DroverManifestKeys.ContainsKey($child)) { [void](Test-DroverManifestKeys -Node $Node[$key] -Warnings $Warnings -Path $child) }
    }
    return $unknownList
}

function Find-DroverManifestFiles {
    <#
    The files one manifest path leads to. A folder that is there but empty is a choice. A path that leads nowhere is more likely a
    mistake, so it is reported and its resource types are added to -Unresolved, which keeps them from being pruned.
    #>
    param([string]$BaseDir, [string]$Section, [string]$Spec, [string[]]$Types, [string[]]$Extensions, [System.Collections.Generic.List[string]]$Warnings, [System.Collections.Generic.HashSet[string]]$Unresolved, [System.Collections.Generic.List[string]]$Emptied = $null)
    $files = Resolve-DroverFiles -BaseDir $BaseDir -Patterns @($Spec) -Extensions $Extensions -OnUnreadable {
        param($folder)
        $Warnings.Add("'$(Get-DroverRelativePath $BaseDir $folder)' was left out, because it cannot be read or links back to a folder above it. Deployed content of this type is not pruned until it can be.")
        # It may also hold the own files of what a package has switched off
        foreach ($t in $Types) { [void]$Unresolved.Add($t); if ($null -ne $Emptied) { $Emptied.Add($t) } }
    }
    if (@($files).Count -eq 0 -and ([string]::IsNullOrWhiteSpace($Spec) -or $Spec -match '[*?]' -or -not (Test-Path -LiteralPath (Resolve-DroverPath $Spec $BaseDir) -PathType Container))) {
        $Warnings.Add("No files matched '$Spec' in '$Section'. Deployed content of this type is not pruned until the path is corrected or the entry is removed.")
        foreach ($t in $Types) { [void]$Unresolved.Add($t) }
    }
    $files
}

function Remove-DroverPackageCopies {
    <#
    A solution folder has its content as files and again in its package, with the rules switched off and other IDs for the hunting
    queries. The files count, whatever the order they were read in.
    #>
    param([System.Collections.Generic.List[object]]$Rules, [System.Collections.Generic.List[object]]$Hunts, [System.Collections.Generic.List[string]]$Warnings, [string[]]$UnusedIds = @(), [string[]]$UnusedNames = @(), [string[]]$Emptied = @())
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (@(@($Rules) + @($Hunts) | Where-Object { $_ -and $_.PSObject.Properties['FromPackage'] }).Count -eq 0) { return }
    # Rules and hunting queries whose own files could not be used
    foreach ($id in $UnusedIds) { if ($id) { [void]$ids.Add($id) } }
    foreach ($name in $UnusedNames) { if ($name) { [void]$names.Add($name) } }
    foreach ($r in $Rules) { if (-not $r.PSObject.Properties['FromPackage']) { [void]$ids.Add((Resolve-DroverRuleId $r)) } }
    foreach ($h in $Hunts) { if (-not $h.PSObject.Properties['FromPackage']) { [void]$names.Add([string]$h.DisplayName) } }
    $n = 0
    for ($i = $Rules.Count - 1; $i -ge 0; $i--) { if ($Rules[$i].PSObject.Properties['FromPackage'] -and $ids.Contains((Resolve-DroverRuleId $Rules[$i]))) { $Rules.RemoveAt($i); $n++ } }
    for ($i = $Hunts.Count - 1; $i -ge 0; $i--) { if ($Hunts[$i].PSObject.Properties['FromPackage'] -and $names.Contains([string]$Hunts[$i].DisplayName)) { $Hunts.RemoveAt($i); $n++ } }
    if ($n -gt 0) { $Warnings.Add("$n item(s) in solution packages were left out, because their own files are here as well.") }
    # Nobody knows which rule an emptied file held, and its copy in the package would switch the live one off
    $n = 0
    if ($Emptied -contains 'AnalyticRule') { $n += $Rules.RemoveAll({ param($r) $null -ne $r.PSObject.Properties['FromPackage'] }) }
    if ($Emptied -contains 'HuntingQuery') { $n += $Hunts.RemoveAll({ param($h) $null -ne $h.PSObject.Properties['FromPackage'] }) }
    if ($n -gt 0) { $Warnings.Add("$n item(s) in solution packages were left out, because a file here is empty or cannot be read, and may be one of theirs.") }
}

function Test-DroverEmptiedFile {
    <#
    Whether a YAML file is empty, holds only comments or is a list, or a .kql or .json file is empty. It is more likely damaged than meant that way,
    also in a folder, and what it held before may still be deployed. So this reports it, and nothing of its type is pruned.
    #>
    param([string]$BaseDir, [string]$Path, [string]$Type, [System.Collections.Generic.List[string]]$Warnings, [System.Collections.Generic.HashSet[string]]$Unresolved)
    if ($Path -notmatch '\.(ya?ml|kql|json)$') { return $false }
    $text = [System.IO.File]::ReadAllText($Path)
    if ($Path -match '\.(kql|json)$' -and $text.Trim()) { return $false }
    $docs = if ($Path -match '\.(kql|json)$') { , @() } else { ConvertFrom-DroverYamlDocuments -Yaml $text }
    if (@($docs | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.Count -gt 0 }).Count -gt 0) { return $false }
    $Warnings.Add("'$(Get-DroverRelativePath $BaseDir $Path)' is empty or a list. Deployed content of this type is not pruned until the file is corrected or removed.")
    [void]$Unresolved.Add($Type)
    return $true
}

function Add-DroverNothingFound {
    <# A folder can hold other files as well. A file that is named itself and holds nothing is more likely a mistake, so nothing is pruned. #>
    param([string]$BaseDir, [string]$Spec, [System.Collections.Generic.List[string]]$Files, [string]$What, [string]$Type, [System.Collections.Generic.List[string]]$Warnings, [System.Collections.Generic.HashSet[string]]$Unresolved)
    if ($Files.Count -eq 0) { return }
    if ($Spec -notmatch '[*?]' -and (Test-Path -LiteralPath (Resolve-DroverPath $Spec $BaseDir) -PathType Leaf)) {
        $Warnings.Add("No $What were found in '$Spec'. Deployed content of this type is not pruned until the file is corrected or the entry is removed.")
        [void]$Unresolved.Add($Type)
    }
    else { $Warnings.Add("$($Files.Count) file(s) in '$Spec' hold no $What, for example '$([System.IO.Path]::GetFileName($Files[0]))'.") }
}

function Read-DroverBundle {
    <# Loads a manifest for a cmdlet that only reads it, and says what could not be found: the answer leaves it out. #>
    param([string]$ManifestPath)
    $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
    # Rules left out by a skip list are meant to be, so they are counted
    $skipped = 0
    foreach ($w in @($bundle.LoadWarnings | Where-Object { $_ })) { if ($w -clike "Skipped '*): listed in *") { $skipped++ } else { Write-DroverWarning $w } }
    if ($skipped -gt 0) { Write-DroverWarning "$skipped rule(s) are left out by a skip list." }
    return $bundle
}

function Load-DroverBundleFromManifest {
    <# Loads a manifest's content. With -Workspace, as that workspace gets it: with its own settings from the manifest's 'targets' list. #>
    param([string]$ManifestPath, [object]$Workspace)
    $full = [System.IO.Path]::GetFullPath($ManifestPath)
    $manifest = Load-DroverManifest $full
    $baseDir = [System.IO.Path]::GetDirectoryName($full)
    $found = Find-DroverManifestTarget -Manifest $manifest -Workspace $Workspace
    if ($found.Note) { Write-DroverWarning $found.Note }
    return Load-DroverBundle -Manifest $manifest -BaseDir $baseDir -Settings (Get-DroverDictValue $found.Target @('overlays'))
}

function Find-DroverManifestTarget {
    <#
    The entry of a manifest's 'targets' list for one workspace. Count is how many workspaces the list has, and Note says what the list
    means for a command that works on one of them. Throws when the list cannot be used.
    #>
    param([System.Collections.IDictionary]$Manifest, [object]$Workspace)
    $targets = Get-DroverDictList $Manifest @('targets')
    $result = [PSCustomObject]@{ Target = $null; Count = $targets.Count; Note = $null }
    if ($targets.Count -eq 0) { return $result }
    $fields = 'subscriptionId', 'resourceGroupName', 'workspaceName'
    $labelOf = { param($Target) $label = [string](Get-DroverDictValue $Target @('name') ''); if ($label.Trim()) { $label } else { [string](Get-DroverDictValue $Target @('workspaceName') '') } }
    $keyOf = { param($Target) (@($fields | ForEach-Object { [string](Get-DroverDictValue $Target @($_) '') }) -join '/').ToLowerInvariant() }
    $problems = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $targets.Count; $i++) {
        $missing = @($fields | Where-Object { [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $targets[$i] @($_) '')) })
        $label = & $labelOf $targets[$i]
        if ($missing.Count -gt 0) { $problems.Add("target $($i + 1)$(if ($label) { " ($label)" }) has no $($missing -join ', ')") }
    }
    $named = @($targets | Where-Object { -not [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $_ @('workspaceName') '')) })
    foreach ($group in @($named | Group-Object { & $keyOf $_ } | Where-Object { $_.Count -gt 1 })) {
        $problems.Add("workspace '$(Get-DroverDictValue $group.Group[0] @('workspaceName'))' is listed $($group.Count) times ($(@($group.Group | ForEach-Object { & $labelOf $_ }) -join ', '))")
    }
    if ($problems.Count -gt 0) { throw (Protect-DroverLogText "The manifest's 'targets' list cannot be used: $($problems -join '; ').") }
    if ($null -eq $Workspace) { return $result }

    $here = "$($Workspace.SubscriptionId)/$($Workspace.ResourceGroupName)/$($Workspace.WorkspaceName)".ToLowerInvariant()
    foreach ($t in $targets) { if ((& $keyOf $t) -eq $here) { $result.Target = $t; break } }
    if ($null -eq $result.Target) { $result.Note = "Workspace '$($Workspace.WorkspaceName)' is not in the manifest's 'targets' list, so no workspace's own settings are used." }
    elseif ($targets.Count -gt 1) { $result.Note = "The manifest lists $($targets.Count) workspaces. This covers only '$(& $labelOf $result.Target)'." }
    return $result
}

function Set-DroverWorkspaceSettings {
    <# Applies one workspace's own settings to the rules: leaves some out, and changes the severity of others or switches them on or off. Returns the rules that are left. #>
    param([object[]]$Rules, [System.Collections.IDictionary]$Settings)
    $exclude = @(ConvertTo-DroverStringList (Get-DroverDictValue $Settings @('excludeRules')) | ForEach-Object { $_ })
    $allSeverity = [string](Get-DroverDictValue $Settings @('severityOverride') '')
    $allEnabled = Get-DroverDictValue $Settings @('enableRules')
    $severities = Get-DroverDictValue $Settings @('ruleSeverityOverrides'); $switches = Get-DroverDictValue $Settings @('ruleEnableOverrides')
    # A rule is named by its title or its ID, whatever the case
    $lookup = { param($Map, $Rule) if ($Map -is [System.Collections.IDictionary]) { foreach ($name in $Rule.DisplayName, (Resolve-DroverRuleId $Rule)) { foreach ($k in $Map.Keys) { if ([string]$k -ieq $name) { return $Map[$k] } } } } }
    foreach ($r in $Rules) {
        if ($null -eq $r) { continue }
        if ($exclude.Count -gt 0) {
            $keys = Get-DroverRuleKeys $r
            if (@($exclude | Where-Object { $keys -contains $_ -or $r.DisplayName.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -gt 0) { continue }
        }
        if ($null -ne $allEnabled) { $r.Enabled = Read-DroverFlag $allEnabled 'targets.overlays.enableRules' $r.Enabled }
        if ($allSeverity.Trim()) { $r.Severity = Normalize-DroverSeverity $allSeverity }
        $severity = & $lookup $severities $r
        if ($null -ne $severity) { $r.Severity = Normalize-DroverSeverity ([string]$severity) }
        $switch = & $lookup $switches $r
        if ($null -ne $switch) { $r.Enabled = Read-DroverFlag $switch 'targets.overlays.ruleEnableOverrides' $r.Enabled }
        $r
    }
}

function Load-DroverBundle {
    param([System.Collections.IDictionary]$Manifest, [string]$BaseDir, [object]$Settings)
    if ($Settings -isnot [System.Collections.IDictionary]) { $Settings = @{} }

    $defaults = Get-DroverDictValue $Manifest @('defaults') @{}
    $defSigmaProf = [string](Get-DroverDictValue $defaults @('sigmaProfile') 'SentinelNative')
    $defYaraMode  = [string](Get-DroverDictValue $defaults @('yaraTargetMode') 'DefenderXDR')
    $defEnabled   = Read-DroverFlag (Get-DroverDictValue $defaults @('enableImportedRules')) 'defaults.enableImportedRules' $true
    $defFreq      = [string](Get-DroverDictValue $defaults @('queryFrequency') 'PT1H')
    $defPeriod    = [string](Get-DroverDictValue $defaults @('queryPeriod') 'PT1H')
    $defTiSrc     = [string](Get-DroverDictValue $defaults @('threatIntelSource') 'Drover')
    $defTiTlp     = [string](Get-DroverDictValue $defaults @('threatIntelTlp') 'TLP:AMBER')
    $defTiConf    = [int](Get-DroverDictValue $defaults @('threatIntelConfidence') 75)
    $defTiDays    = [int](Get-DroverDictValue $defaults @('threatIntelValidDays') 90)

    $warnings = [System.Collections.Generic.List[string]]::new()
    $rules    = [System.Collections.Generic.List[object]]::new()
    $hunts    = [System.Collections.Generic.List[object]]::new()
    $tis      = [System.Collections.Generic.List[object]]::new()
    $wls      = [System.Collections.Generic.List[object]]::new()
    $autos    = [System.Collections.Generic.List[object]]::new()
    $wbs      = [System.Collections.Generic.List[object]]::new()
    $parsers  = [System.Collections.Generic.List[object]]::new()
    $hubSols  = [System.Collections.Generic.List[object]]::new()
    $unresolved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (Test-DroverManifestKeys -Node $Manifest -Warnings $warnings) { [void]$unresolved.Add('*') }
    $defenderEntries = ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('defenderDetections'))
    if ($defenderEntries.Count -gt 0) {
        $warnings.Add("Defender XDR custom detections ('defenderDetections') are supported in the 'drover' CLI, not the PowerShell module. They were skipped here, and deployed Defender detections are not pruned.")
        [void]$unresolved.Add('DefenderDetection')
    }
    $find = @{ BaseDir = $BaseDir; Warnings = $warnings; Unresolved = $unresolved }
    foreach ($section in 'sigma', 'yara', 'threatIntel', 'watchlists') {
        $entries = Get-DroverDictValue $Manifest @($section)
        if ($null -ne $entries -and $entries -isnot [System.Collections.IDictionary] -and @(foreach ($one in $entries) { if ($one -isnot [System.Collections.IDictionary]) { 1 } }).Count -gt 0) { throw (Protect-DroverLogText "Each entry in '$section' needs settings, as in '- path: ./folder'.") }
    }
    $seenFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # A blank entry leads nowhere, so what it named before is unknown
    foreach ($section in @('analyticRules', 'AnalyticRule'), @('huntingQueries', 'HuntingQuery'), @('automationRules', 'AutomationRule'), @('workbooks', 'Workbook'), @('parsers', 'KqlParser')) {
        $entries = Get-DroverDictValue $Manifest @($section[0])
        if ($entries -is [System.Collections.IList] -and @($entries | Where-Object { [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0) {
            [void](Find-DroverManifestFiles @find -Section $section[0] -Spec '' -Types $section[1])
        }
    }

    foreach ($ch in (Get-DroverDictList $Manifest @('contentHub'))) {
        if ($ch -is [System.Collections.IDictionary]) {
            $hubSols.Add([PSCustomObject]@{
                ContentId                   = [string](Get-DroverDictValue $ch @('contentId') '')
                DisplayName                 = [string](Get-DroverDictValue $ch @('displayName') '')
                Version                     = [string](Get-DroverDictValue $ch @('version') $null)
                DeployAnalyticRuleTemplates = Read-DroverFlag (Get-DroverDictValue $ch @('deployAnalyticRuleTemplates')) 'contentHub.deployAnalyticRuleTemplates' $false
                EnableDeployedRules         = Read-DroverFlag (Get-DroverDictValue $ch @('enableDeployedRules')) 'contentHub.enableDeployedRules' $false
                IncludeTemplates            = ConvertTo-DroverStringList (Get-DroverDictValue $ch @('includeTemplates'))
                ExcludeTemplates            = ConvertTo-DroverStringList (Get-DroverDictValue $ch @('excludeTemplates'))
                SeverityOverride            = [string](Get-DroverDictValue $ch @('severityOverride') '')
            })
        }
    }

    $unusedIds = [System.Collections.Generic.List[string]]::new(); $unusedNames = [System.Collections.Generic.List[string]]::new(); $emptied = [System.Collections.Generic.List[string]]::new()
    # Two entries can lead to the same file, which is only read once
    $nothingIn = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenRuleFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in (ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('analyticRules')))) {
        $without = [System.Collections.Generic.List[string]]::new()
        foreach ($f in (Find-DroverManifestFiles @find -Section 'analyticRules' -Spec $p -Types 'AnalyticRule' -Emptied $emptied -Extensions '.yaml', '.yml', '.json')) {
            if ($nothingIn.Contains("rules:$f")) { $without.Add($f) }
            if ($seenRuleFiles.Add($f)) {
                foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $f -OnWarning { param($w) $warnings.Add($w) } -OnNothing { param($file) if (-not (Test-DroverEmptiedFile @find -Path $file -Type 'AnalyticRule')) { $without.Add($file); [void]$nothingIn.Add("rules:$file") } else { $emptied.Add('AnalyticRule') } } -OnUnused { param($id) $unusedIds.Add($id) } -OnLost {
                        param($file)
                        $warnings.Add("'$(Get-DroverRelativePath $BaseDir $file)' holds content without a query, or a function. Deployed content of this type is not pruned until it is corrected or removed.")
                        [void]$unresolved.Add('AnalyticRule')
                    })) { $rules.Add($r) }
            }
        }
        Add-DroverNothingFound @find -Spec $p -Files $without -What 'analytic rules' -Type 'AnalyticRule'
    }

    # More likely a mistake than a removed rule
    $noRule = {
        param($File, $What, $Types)
        $warnings.Add("Not everything in '$(Get-DroverRelativePath $BaseDir $File)' is $What. Deployed content of this type is not pruned until it is corrected or removed.")
        foreach ($t in $Types) { [void]$unresolved.Add($t) }
    }
    foreach ($src in (Get-DroverDictList $Manifest @('sigma'))) {
        if (-not ($src -is [System.Collections.IDictionary])) { continue }
        $sp = [string](Get-DroverDictValue $src @('path') '')
        $prof = [string](Get-DroverDictValue $src @('profile') $defSigmaProf)
        $ownProfile = [string](Get-DroverDictValue $Settings @('sigmaProfile') ''); if ($ownProfile) { $prof = $ownProfile }
        $mf = [string](Get-DroverDictValue $src @('mappingFile') '')
        $cmYaml = if ($mf) { [System.IO.File]::ReadAllText((Resolve-DroverPath $mf $BaseDir)) } else { $null }
        $enRaw = Get-DroverDictValue $src @('enabled')
        $en = Read-DroverFlag $enRaw 'enabled' $defEnabled
        $qf = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $src @('queryFrequency') $defFreq)) $defFreq
        $qp = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $src @('queryPeriod') $defPeriod)) $defPeriod
        $np = [string](Get-DroverDictValue $src @('namePrefix') $null)
        foreach ($f in (Find-DroverManifestFiles @find -Section 'sigma' -Spec $sp -Types 'AnalyticRule' -Extensions '.yaml', '.yml')) {
            foreach ($r in (Convert-DroverSigmaYaml -YamlText ([System.IO.File]::ReadAllText($f)) -Profile $prof -CustomMappingYaml $cmYaml -Enabled $en -QueryFrequency $qf -QueryPeriod $qp -NamePrefix $np -SourcePath $f -OnSkipped { & $noRule $f "a Sigma rule with a 'detection'" @('AnalyticRule') })) {
                $rules.Add($r)
            }
        }
    }

    foreach ($src in (Get-DroverDictList $Manifest @('yara'))) {
        if (-not ($src -is [System.Collections.IDictionary])) { continue }
        $yp = [string](Get-DroverDictValue $src @('path') '')
        $tm = [string](Get-DroverDictValue $src @('targetMode') $defYaraMode)
        $ok = [string](Get-DroverDictValue $src @('outputKind') 'AnalyticRule')
        $extTi = Read-DroverFlag (Get-DroverDictValue $src @('extractThreatIntel')) 'yara.extractThreatIntel' $false
        $enRaw = Get-DroverDictValue $src @('enabled')
        $en = Read-DroverFlag $enRaw 'enabled' $defEnabled
        $qf = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $src @('queryFrequency') $defFreq)) $defFreq
        $qp = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $src @('queryPeriod') $defPeriod)) $defPeriod
        $np = [string](Get-DroverDictValue $src @('namePrefix') $null)
        foreach ($f in (Find-DroverManifestFiles @find -Section 'yara' -Spec $yp -Types 'AnalyticRule', 'HuntingQuery' -Extensions '.yar', '.yara')) {
            $res = Convert-DroverYaraSource -Source ([System.IO.File]::ReadAllText($f)) -TargetMode $tm -OutputKind $ok -ExtractThreatIntel $extTi -Enabled $en -QueryFrequency $qf -QueryPeriod $qp -NamePrefix $np -SourcePath $f
            foreach ($r in $res.AnalyticRules) { $rules.Add($r) }
            foreach ($h in $res.HuntingQueries) { $hunts.Add($h) }
            if (@($res.AnalyticRules).Count + @($res.HuntingQueries).Count -eq 0) { & $noRule $f 'a YARA rule' @('AnalyticRule', 'HuntingQuery') }
            if ($extTi) { foreach ($ind in $res.ExtractedIndicators) { $tis.Add($ind) } }
        }
    }

    $seenHuntFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in (ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('huntingQueries')))) {
        $without = [System.Collections.Generic.List[string]]::new()
        foreach ($f in (Find-DroverManifestFiles @find -Section 'huntingQueries' -Spec $p -Types 'HuntingQuery' -Emptied $emptied -Extensions '.yaml', '.yml', '.json', '.kql')) {
            if ($nothingIn.Contains("hunts:$f")) { $without.Add($f) }
            if (-not $seenHuntFiles.Add($f)) { continue }
            if ($f -like '*.kql' -and (Test-DroverEmptiedFile @find -Path $f -Type 'HuntingQuery')) { $emptied.Add('HuntingQuery'); continue }
            foreach ($h in (Load-DroverHuntingQueriesFromFile -FilePath $f -OnWarning { param($w) $warnings.Add($w) } -OnNothing { param($file) if (-not (Test-DroverEmptiedFile @find -Path $file -Type 'HuntingQuery')) { $without.Add($file); [void]$nothingIn.Add("hunts:$file") } else { $emptied.Add('HuntingQuery') } } -OnUnused { param($name) $unusedNames.Add($name) } -OnLost {
                        param($file, $function)
                        $warnings.Add("'$(Get-DroverRelativePath $BaseDir $file)' holds content without a query, or a function. Deployed content of this type is not pruned until it is corrected or removed.")
                        [void]$unresolved.Add('HuntingQuery')
                        if ($function) { [void]$unresolved.Add('KqlParser') } # It may be a parser that was moved here
                    })) { $hunts.Add($h) }
        }
        Add-DroverNothingFound @find -Spec $p -Files $without -What 'hunting queries' -Type 'HuntingQuery'
    }

    Remove-DroverPackageCopies -Rules $rules -Hunts $hunts -Warnings $warnings -UnusedIds $unusedIds.ToArray() -UnusedNames $unusedNames.ToArray() -Emptied $emptied.ToArray()

    $unavailableFeeds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($src in (Get-DroverDictList $Manifest @('threatIntel'))) {
        if (-not ($src -is [System.Collections.IDictionary])) { continue }
        $tp = [string](Get-DroverDictValue $src @('path') '')
        $fmt = [string](Get-DroverDictValue $src @('format') 'Auto')
        $sName = [string](Get-DroverDictValue $src @('source') $defTiSrc)
        $tlp = [string](Get-DroverDictValue $src @('tlpLevel') $defTiTlp)
        $conf = [int](Get-DroverDictValue $src @('confidence') $defTiConf)
        $days = [int](Get-DroverDictValue $src @('validDays') $defTiDays)
        $lbls = ConvertTo-DroverStringList (Get-DroverDictValue $src @('labels'))
        $url = [string](Get-DroverDictValue $src @('collectionUrl') '')
        $feed = @(@('feedName', 'source', 'collectionUrl', 'path' | ForEach-Object { [string](Get-DroverDictValue $src @($_) '') }) | Where-Object { $_.Trim() })[0]
        $tiFiles = if ([string](Get-DroverDictValue $src @('type') 'File') -ieq 'Taxii') { $warnings.Add("TAXII feeds need the Drover CLI, so '$url' was not read."); @() }
                   else { Resolve-DroverFiles -BaseDir $BaseDir -Patterns @($tp) -Extensions @('.json', '.csv', '.txt', '.stix', '.ioc') -OnUnreadable { param($folder) $warnings.Add("'$(Get-DroverRelativePath $BaseDir $folder)' was left out, because it cannot be read or links back to a folder above it. Nothing its feed sent before is revoked."); if ($feed) { [void]$unavailableFeeds.Add($feed) } } }
        if (@($tiFiles).Count -eq 0) {
            if ($tp) { $warnings.Add("No threat intelligence files matched '$tp'.") }
            # Its indicators are unknown, not gone, so nothing may be revoked
            if ($feed) { [void]$unavailableFeeds.Add($feed) }
        }
        foreach ($f in $tiFiles) {
            $text = [System.IO.File]::ReadAllText($f)
            $found = @(Parse-DroverThreatIntel -KnownFilenames $true -FeedName $feed -Warnings $warnings -Content $text -Format $fmt -Source $sName -TlpLevel $tlp -Confidence $conf -ValidDays $days -Labels $lbls -SourcePath $f | ForEach-Object { $_ })
            if ($found.Count -eq 0 -and -not (Test-DroverEmptyFeed -Content $text -Path $f)) {
                $warnings.Add("No indicators were recognised in '$f', so nothing its feed sent before is revoked.")
                if ($feed) { [void]$unavailableFeeds.Add($feed) }
            }
            foreach ($ind in $found) { $tis.Add($ind) }
        }
    }

    foreach ($wl in (Get-DroverDictList $Manifest @('watchlists'))) {
        if (-not ($wl -is [System.Collections.IDictionary])) { continue }
        $paths = Get-DroverDictValue $Settings @('watchlistPathOverrides'); $alias = [string](Get-DroverDictValue $wl @('alias') '')
        $path = if ($alias -and $paths -is [System.Collections.IDictionary]) { [string](Get-DroverDictValue $paths @($alias) '') } else { '' }
        if ($path.Trim()) { $own = [ordered]@{}; foreach ($k in $wl.Keys) { if ($k -ine 'path') { $own[$k] = $wl[$k] } }; $own['path'] = $path; $wl = $own }
        foreach ($one in @(Load-DroverWatchlists -Entry $wl -BaseDir $BaseDir -Warnings $warnings -Unresolved $unresolved)) { $wls.Add($one) }
    }

    foreach ($p in (ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('automationRules')))) {
        foreach ($f in (Find-DroverManifestFiles @find -Section 'automationRules' -Spec $p -Types 'AutomationRule' -Extensions '.yaml', '.yml', '.json')) {
            if (-not $seenFiles.Add("auto:$f")) { continue }
            foreach ($auto in (Load-DroverAutomationRuleFromFile -FilePath $f)) {
                $autos.Add($auto)
                if (-not $auto.PSObject.Properties['NamedByFile']) { continue }
                $warnings.Add("The automation rule in '$(Get-DroverRelativePath $BaseDir $f)' has no displayName, so it is named after its file. Deployed automation rules are not pruned until it has one, because the ID can come from the name.")
                [void]$unresolved.Add('AutomationRule')
            }
        }
    }

    foreach ($p in (ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('workbooks')))) {
        foreach ($f in (Find-DroverManifestFiles @find -Section 'workbooks' -Spec $p -Types 'Workbook' -Extensions '.json')) {
            if (-not $seenFiles.Add("workbook:$f")) { continue }
            foreach ($wb in (Load-DroverWorkbookFromFile -FilePath $f)) { $wbs.Add($wb) }
        }
    }

    foreach ($p in (ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('parsers')))) {
        foreach ($f in (Find-DroverManifestFiles @find -Section 'parsers' -Spec $p -Types 'KqlParser' -Extensions '.yaml', '.yml', '.kql')) {
            if (-not $seenFiles.Add("parser:$f")) { continue }
            $parsers.Add((Load-DroverParserFromFile -FilePath $f))
        }
    }

    $overlayList = @(foreach ($from in $Manifest, $Settings) { foreach ($ovPath in (ConvertTo-DroverStringList (Get-DroverDictValue $from @('overlays')))) { $ovPath } })
    $overlayFiles = @(foreach ($ovPath in $overlayList) { if (-not [string]::IsNullOrWhiteSpace($ovPath)) { Resolve-DroverPath $ovPath $BaseDir } })
    $overlays = $null
    $overlayResults = @()
    if ($overlayFiles.Count -gt 0) {
        $overlays = Load-DroverOverlayFiles -Paths $overlayFiles -Warnings $warnings
        $overlayResults = Invoke-DroverApplyOverlays -Rules $rules.ToArray() -OverlayMap $overlays
        foreach ($ov in $overlayResults) { if ($ov.Problem) { $warnings.Add("Overlay '$($ov.OverlayKey)' ($($ov.DisplayName)): $($ov.Problem)") } }
    }

    $skipListEntries = ConvertTo-DroverStringList (Get-DroverDictValue $Manifest @('skipLists'))
    foreach ($slRaw in $skipListEntries) {
        if ([string]::IsNullOrWhiteSpace($slRaw)) { continue }
        $sl = Resolve-DroverPath $slRaw $BaseDir
        if (-not (Test-Path -LiteralPath $sl)) { $warnings.Add("Skip list not found: $sl"); continue }
        $skipSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($line in [System.IO.File]::ReadAllLines($sl)) {
            $t = ($line -replace '#.*$', '').Trim()
            if ($t) { [void]$skipSet.Add($t) }
        }
        for ($i = $rules.Count - 1; $i -ge 0; $i--) {
            $r = $rules[$i]
            if (@(Get-DroverRuleKeys $r | ForEach-Object { $_ } | Where-Object { $skipSet.Contains($_) }).Count -gt 0) {
                $warnings.Add("Skipped '$($r.DisplayName)' ($(Resolve-DroverRuleId $r)): listed in $([System.IO.Path]::GetFileName($sl)).")
                $rules.RemoveAt($i)
            }
        }
    }

    if ($Settings.Count -gt 0) {
        $kept = @(Set-DroverWorkspaceSettings -Rules $rules.ToArray() -Settings $Settings)
        $rules.Clear(); foreach ($r in $kept) { $rules.Add($r) }
    }

    [PSCustomObject]@{
        PSTypeName            = 'Drover.Bundle'
        Name                  = [string](Get-DroverDictValue $Manifest @('name') 'sentinel-content-bundle')
        ContentHubSolutions   = $hubSols.ToArray()
        AnalyticRules         = $rules.ToArray()
        HuntingQueries        = $hunts.ToArray()
        ThreatIntelIndicators = $tis.ToArray()
        Watchlists            = $wls.ToArray()
        AutomationRules       = $autos.ToArray()
        Workbooks             = $wbs.ToArray()
        Parsers               = $parsers.ToArray()
        LoadWarnings          = $warnings.ToArray()
        UnavailableThreatFeeds = @($unavailableFeeds)
        UnresolvedContent      = @($unresolved)
        Overlays              = $overlays
        OverlayResults        = $overlayResults
    }
}

function Sync-DroverDeployedIds {
    <#
    Points each bundle item at the resource it is already deployed as in this workspace, preferring the current ID over the
    legacy one. Returns a warning for each item that is live under both, which happens when both tools deployed it before.
    #>
    param([object]$Bundle, [object]$Client, [hashtable]$Live = @{})
    $sources = [ordered]@{
        AnalyticRule   = @{ Items = @($Bundle.AnalyticRules);   List = 'ListAnalyticRules' }
        AutomationRule = @{ Items = @($Bundle.AutomationRules); List = 'ListAutomationRules' }
        HuntingQuery   = @{ Items = @($Bundle.HuntingQueries);  List = 'ListHuntingQueries' }
        KqlParser      = @{ Items = @($Bundle.Parsers);         List = 'ListParsers' }
        Workbook       = @{ Items = @($Bundle.Workbooks);       List = 'ListWorkbooks' }
    }
    $workspace = if ($Client) { Build-DroverWorkspaceKey $Client.Target } else { '' }
    $duplicates = [System.Collections.Generic.List[object]]::new()
    foreach ($kind in $sources.Keys) {
        $items = @($sources[$kind].Items | Where-Object { $_ })
        if ($items.Count -eq 0) { continue }
        if (-not $Client) {
            foreach ($item in $items) { Set-DroverDeployedId -Item $item }
            continue
        }
        $liveItems = if ($Live.ContainsKey($kind)) { $Live[$kind] } else { @(Invoke-DroverClient -Client $Client -Action $sources[$kind].List) }
        $names = @{}; $titles = @{}
        foreach ($l in $liveItems) { $n = Get-DroverLiveResourceId $l $kind; $names[$n.ToLowerInvariant()] = $n; $titles[$n.ToLowerInvariant()] = [string](Get-DroverDictValue $l @('DisplayName') '') }
        # A name one item uses now, or has just been matched to, cannot also be an earlier name of another
        $taken = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($item in $items) { [void]$taken.Add((Get-DroverResourceIds -Item $item -Kind $kind).Current) }
        foreach ($item in $items) {
            $ids = Get-DroverResourceIds -Item $item -Kind $kind
            $found = @(
                if ($names.ContainsKey($ids.Current.ToLowerInvariant())) { $ids.Current }
                foreach ($old in $ids.Legacy) {
                    $key = $old.ToLowerInvariant()
                    if (-not $names.ContainsKey($key) -or ($ids.Shared -contains $old -and $titles[$key] -cne $item.DisplayName)) { continue }
                    if ($taken.Add($old)) { $names[$key] }
                }
            )
            Set-DroverDeployedId -Item $item -Workspace $workspace -Id $(if ($found.Count -gt 0) { $found[0] } else { $ids.Current })
            foreach ($other in @($found | Select-Object -Skip 1)) { $duplicates.Add([PSCustomObject]@{ Kind = $kind; Item = $item; Id = $found[0]; LegacyId = $other }) }
        }
    }
    return , $duplicates.ToArray()
}

function Build-DroverDeploymentPlan {
    param(
        [PSCustomObject]$Bundle,
        [object]$Client = $null,
        [object]$State = $null,
        [bool]$IncludeOrphans = $false,
        [bool]$SkipExistingEnabled = $false
    )

    if ($Client) { Assert-DroverStateWorkspace $State $Client.Target }
    $validation = Invoke-DroverValidateBundle -Bundle $Bundle
    $items = [System.Collections.Generic.List[object]]::new()

    $exRules = @{}; $exHunts = @{}; $exParsers = @{}; $exAutos = @{}; $exWls = @{}; $exWbs = @{}; $exPkgs = @{}
    if ($Client) {
        foreach ($r in (Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')) { $exRules[(Resolve-DroverRuleId $r).ToLowerInvariant()] = $r }
        foreach ($h in (Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')) { $exHunts[(Resolve-DroverSearchId $h 'hunt').ToLowerInvariant()] = $h }
        foreach ($p in (Invoke-DroverClient -Client $Client -Action 'ListParsers')) { $exParsers[(Resolve-DroverSearchId $p 'parser').ToLowerInvariant()] = $p }
        foreach ($a in (Invoke-DroverClient -Client $Client -Action 'ListAutomationRules')) { $exAutos[(Resolve-DroverAutomationRuleId $a).ToLowerInvariant()] = $a }
        foreach ($w in (Invoke-DroverClient -Client $Client -Action 'ListWatchlists')) { $exWls[$w.Alias.ToLowerInvariant()] = $w }
        foreach ($wb in (Invoke-DroverClient -Client $Client -Action 'ListWorkbooks')) { $exWbs[(Resolve-DroverWorkbookId $wb).ToLowerInvariant()] = $wb }
        foreach ($pk in (Invoke-DroverClient -Client $Client -Action 'ListInstalledPackages')) { $exPkgs[$pk.ContentId.ToLowerInvariant()] = $pk }
    }
    $duplicates = Sync-DroverDeployedIds -Bundle $Bundle -Client $Client -Live @{
        AnalyticRule = @($exRules.Values); AutomationRule = @($exAutos.Values); HuntingQuery = @($exHunts.Values); KqlParser = @($exParsers.Values); Workbook = @($exWbs.Values)
    }
    foreach ($dup in $duplicates) {
        $dupName = [string](Get-DroverDictValue $dup.Item @('DisplayName', 'FunctionAlias') '')
        Add-DroverValidationIssue $validation 'Warning' 'DR-ID-001' $dup.Kind $dupName "Two copies are live: '$($dup.Id)' and '$($dup.LegacyId)', the ID older PowerShell releases used. Drover manages the first; delete the second if you no longer need it." (Get-DroverDictValue $dup.Item @('SourcePath'))
    }

    function Add-PlanItem([string]$Type, [string]$Id, [string]$Name, [string]$Op, [string]$Reason, [string]$Src = $null, [object[]]$Changes = @(), [string]$LiveDigest = '') {
        $items.Add([PSCustomObject]@{
            PSTypeName   = 'Drover.PlanItem'
            ResourceType = $Type; ResourceId = $Id; DisplayName = $Name; Operation = $Op; Reason = $Reason; SourcePath = $Src; Changes = @($Changes); LiveDigest = $LiveDigest
        })
    }

    $catalogue = $null
    foreach ($sol in @($Bundle.ContentHubSolutions)) {
        $k = $sol.ContentId.ToLowerInvariant()
        $disp = if ($sol.DisplayName) { $sol.DisplayName } else { $sol.ContentId }
        $inst = if ($exPkgs.ContainsKey($k)) { [string]$exPkgs[$k].Version } else { $null }
        $step = Get-DroverSolutionStep -Wanted $sol.Version -Installed $inst
        if ($Client -and $step.Operation -ne 'Unchanged') {
            if ($null -eq $catalogue) { try { $catalogue = @(Invoke-DroverClient -Client $Client -Action 'ListContentHubCatalog' -Payload @{ Filter = '' }) } catch { $catalogue = @() } }
            $step = Get-DroverSolutionStep -Wanted $sol.Version -Installed $inst -Offered (Get-DroverOfferedSolutionVersion -Client $Client -ContentId $sol.ContentId -Catalogue $catalogue)
        }
        Add-PlanItem 'ContentHubSolution' $sol.ContentId $disp $step.Operation $step.Reason
    }

    foreach ($p in @($Bundle.Parsers)) {
        $id = Resolve-DroverSearchId $p 'parser'; $k = $id.ToLowerInvariant()
        if ($exParsers.ContainsKey($k)) {
            $diff = Compare-DroverPayload (Build-DroverParserPayload $exParsers[$k]).properties (Build-DroverParserPayload $p $exParsers[$k].Category).properties
            Add-PlanItem 'KqlParser' $id $p.FunctionAlias $diff.Operation $diff.Reason $p.SourcePath $diff.Changes
        }
        else { Add-PlanItem 'KqlParser' $id $p.FunctionAlias 'Create' 'New KQL parser' $p.SourcePath }
    }

    foreach ($wl in @($Bundle.Watchlists)) {
        $k = $wl.Alias.ToLowerInvariant()
        if ($exWls.ContainsKey($k)) {
            $cur = $exWls[$k]
            if ($cur.ItemsSearchKey -and $cur.ItemsSearchKey -ine $wl.ItemsSearchKey) {
                Add-PlanItem 'Watchlist' $wl.Alias $wl.DisplayName 'Replace' "Immutable itemsSearchKey changed ($($cur.ItemsSearchKey) -> $($wl.ItemsSearchKey))" $wl.SourcePath @([PSCustomObject]@{ Field = 'itemsSearchKey'; Before = $cur.ItemsSearchKey; After = $wl.ItemsSearchKey })
            }
            else {
                $changes = [System.Collections.Generic.List[object]]::new()
                $labelText = { param($L) (@(ConvertTo-DroverStringList $L | ForEach-Object { $_ }) | Sort-Object -Unique) -join ', ' }
                foreach ($pair in @(
                    @('displayName', [string](Get-DroverDictValue $cur @('DisplayName') ''), $(if ($wl.DisplayName) { $wl.DisplayName } else { $wl.Alias })),
                    @('description', [string](Get-DroverDictValue $cur @('Description') ''), [string](Get-DroverDictValue $wl @('Description') '')),
                    @('labels', (& $labelText (Get-DroverDictValue $cur @('Labels'))), (& $labelText (Get-DroverDictValue $wl @('Labels')))))) {
                    if ($pair[1] -cne $pair[2]) { $changes.Add([PSCustomObject]@{ Field = $pair[0]; Before = $pair[1]; After = $pair[2] }) }
                }
                # Counts only: rows often name people, and plans are posted to pull requests
                $rowText = ''
                $rows = @($wl.Items | Where-Object { $_ })
                if ($rows.Count -gt 0) {
                    try {
                        $live = Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = "watchlistItems:$($wl.Alias)" }
                        $rowPlan = Get-DroverWatchlistRowPlan -Alias $wl.Alias -SearchKey $wl.ItemsSearchKey -Desired $rows -Live @($live | ForEach-Object { $_ })
                        $liveIds = @($live | ForEach-Object { $_ } | ForEach-Object { $_['name'] })
                        $changed = @($rowPlan.Puts | Where-Object { $liveIds -contains $_.Id }).Count
                        if (@($rowPlan.Puts).Count + @($rowPlan.Deletes).Count -gt 0) { $rowText = "Rows: $(@($rowPlan.Puts).Count - $changed) to add, $changed to change, $(@($rowPlan.Deletes).Count) to delete" }
                    }
                    catch { $rowText = "Rows: $($rows.Count) in the repo; the live rows could not be read, so changes and deletions are unknown" }
                }
                $reason = @(@($(if ($changes.Count -gt 0) { "Changed: $(@($changes | ForEach-Object { $_.Field }) -join ', ')" }), $rowText) | Where-Object { $_ }) -join '. '
                if ($rowText) { $changes.Add([PSCustomObject]@{ Field = 'items'; Before = 'workspace'; After = $rowText }) }
                if ($reason) { Add-PlanItem 'Watchlist' $wl.Alias $wl.DisplayName 'Update' $reason $wl.SourcePath $changes.ToArray() }
                else { Add-PlanItem 'Watchlist' $wl.Alias $wl.DisplayName 'Unchanged' 'In sync' $wl.SourcePath }
            }
        }
        else { Add-PlanItem 'Watchlist' $wl.Alias $wl.DisplayName 'Create' "New watchlist ($($wl.Items.Count) items)" $wl.SourcePath }
    }

    foreach ($r in @($Bundle.AnalyticRules)) {
        $id = Resolve-DroverRuleId $r; $k = $id.ToLowerInvariant()
        $ovTag = if ($r.Metadata -and $r.Metadata['droverOverlay']) { " [overlay: $($r.Metadata['droverOverlay'])]" } else { '' }
        if ($exRules.ContainsKey($k)) {
            $cur = $exRules[$k]
            if ($SkipExistingEnabled -and $cur.Enabled) { Add-PlanItem 'AnalyticRule' $id $r.DisplayName 'Skip' 'Already enabled in workspace' $r.SourcePath; continue }
            $diff = Compare-DroverAnalyticRule -Current $cur -Desired $r
            Add-PlanItem 'AnalyticRule' $id $r.DisplayName $diff.Operation "$($diff.Reason)$ovTag" $r.SourcePath $diff.Changes
        }
        else { Add-PlanItem 'AnalyticRule' $id $r.DisplayName 'Create' "New $($r.Kind) analytic rule$ovTag" $r.SourcePath }
    }

    foreach ($h in @($Bundle.HuntingQueries)) {
        $id = Resolve-DroverSearchId $h 'hunt'; $k = $id.ToLowerInvariant()
        if ($exHunts.ContainsKey($k)) {
            $diff = Compare-DroverPayload (Build-DroverHuntingQueryPayload $exHunts[$k]).properties (Build-DroverHuntingQueryPayload $h).properties
            Add-PlanItem 'HuntingQuery' $id $h.DisplayName $diff.Operation $diff.Reason $h.SourcePath $diff.Changes
        }
        else { Add-PlanItem 'HuntingQuery' $id $h.DisplayName 'Create' 'New hunting query' $h.SourcePath }
    }

    foreach ($a in @($Bundle.AutomationRules)) {
        $id = Resolve-DroverAutomationRuleId $a; $k = $id.ToLowerInvariant()
        if ($exAutos.ContainsKey($k)) {
            $diff = Compare-DroverAutomationRule -Current $exAutos[$k] -Desired $a
            Add-PlanItem 'AutomationRule' $id $a.DisplayName $diff.Operation $diff.Reason $a.SourcePath $diff.Changes
        }
        else { Add-PlanItem 'AutomationRule' $id $a.DisplayName 'Create' 'New automation rule' $a.SourcePath }
    }

    foreach ($wb in @($Bundle.Workbooks)) {
        $id = Resolve-DroverWorkbookId $wb; $k = $id.ToLowerInvariant()
        if ($exWbs.ContainsKey($k)) {
            $diff = Compare-DroverWorkbook -Current $exWbs[$k] -Desired $wb
            Add-PlanItem 'Workbook' $id $wb.DisplayName $diff.Operation $diff.Reason $wb.SourcePath $diff.Changes
        }
        else { Add-PlanItem 'Workbook' $id $wb.DisplayName 'Create' 'New workbook' $wb.SourcePath }
    }

    if ($Bundle.ThreatIntelIndicators.Count -gt 0) {
        Add-PlanItem 'ThreatIntel' 'stix-upload' "$($Bundle.ThreatIntelIndicators.Count) indicator(s)" 'Upload' "Upload $($Bundle.ThreatIntelIndicators.Count) STIX 2.1 indicator(s)"
    }

    # What a resource to be deleted looks like now, so a reviewed plan notices when it has changed since
    $liveDigest = {
        param([string]$Type, [string]$Key)
        $body = switch ($Type) {
            'AnalyticRule'   { if ($exRules.ContainsKey($Key)) { Build-DroverAnalyticRulePayload $exRules[$Key] } }
            'HuntingQuery'   { if ($exHunts.ContainsKey($Key)) { Build-DroverHuntingQueryPayload $exHunts[$Key] } }
            'KqlParser'      { if ($exParsers.ContainsKey($Key)) { Build-DroverParserPayload $exParsers[$Key] } }
            'AutomationRule' { if ($exAutos.ContainsKey($Key)) { ConvertTo-DroverAutomationRulePayload $exAutos[$Key] } }
            'Watchlist'      { if ($exWls.ContainsKey($Key)) { $w = $exWls[$Key]; @{ displayName = $w.DisplayName; description = Get-DroverDictValue $w @('Description') ''; itemsSearchKey = $w.ItemsSearchKey; labels = Get-DroverDictValue $w @('Labels') @() } } }
            'Workbook'       { if ($exWbs.ContainsKey($Key)) { $w = $exWbs[$Key]; @{ displayName = $w.DisplayName; category = $w.Category; serializedData = $w.SerializedData } } }
        }
        if ($body) { Get-DroverSha256Hex (ConvertTo-DroverCanonicalText $body -Ordered) }
    }
    if ($IncludeOrphans -and $State -and $State.Resources) {
        $desiredKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $seenOrphans = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($it in $items) { [void]$desiredKeys.Add("$($it.ResourceType):$($it.ResourceId)") }
        # State written by an older release may track a bundle item under its legacy ID; that is not an orphan
        foreach ($group in @{ Kind = 'AnalyticRule'; Items = $Bundle.AnalyticRules }, @{ Kind = 'AutomationRule'; Items = $Bundle.AutomationRules }, @{ Kind = 'HuntingQuery'; Items = $Bundle.HuntingQueries }, @{ Kind = 'KqlParser'; Items = $Bundle.Parsers }, @{ Kind = 'Workbook'; Items = $Bundle.Workbooks }) {
            foreach ($item in @($group.Items | Where-Object { $_ })) {
                $ids = Get-DroverResourceIds -Item $item -Kind $group.Kind
                foreach ($known in @($ids.Current; $ids.Legacy)) { [void]$desiredKeys.Add("$($group.Kind):$known") }
            }
        }
        # Both are saved searches, so deleting the one would delete the other
        foreach ($k in @($desiredKeys)) {
            if ($k -like 'KqlParser:*') { [void]$desiredKeys.Add("HuntingQuery:$($k.Substring(10))") }
            elseif ($k -like 'HuntingQuery:*') { [void]$desiredKeys.Add("KqlParser:$($k.Substring(13))") }
        }
        $unresolved = Get-DroverDictList $Bundle @('UnresolvedContent')
        foreach ($prev in $State.Resources) {
            $pk = "$($prev.ResourceType):$($prev.ResourceId)"
            if (-not $desiredKeys.Contains($pk) -and $seenOrphans.Add($pk)) {
                if ($prev.ResourceType -ieq 'DefenderDetection') {
                    Add-PlanItem $prev.ResourceType $prev.ResourceId $prev.DisplayName 'Skip' 'Kept: Defender XDR custom detections are managed by the drover CLI, not the PowerShell module' (Get-DroverDictValue $prev @('SourcePath'))
                    continue
                }
                if ($unresolved -contains '*' -or $unresolved -contains $prev.ResourceType) {
                    Add-PlanItem $prev.ResourceType $prev.ResourceId $prev.DisplayName 'Skip' 'Kept: not in the bundle, but the manifest names content that was not found (see the warnings)' (Get-DroverDictValue $prev @('SourcePath'))
                    continue
                }
                Add-PlanItem $prev.ResourceType $prev.ResourceId $prev.DisplayName 'Delete' 'Removed from manifest (--prune)' (Get-DroverDictValue $prev @('SourcePath')) @() (& $liveDigest $prev.ResourceType ([string]$prev.ResourceId).ToLowerInvariant())
            }
        }
    }

    $plan = [PSCustomObject]@{
        PSTypeName    = 'Drover.DeploymentPlan'
        GeneratedAt   = [DateTimeOffset]::UtcNow
        WorkspaceName = if ($Client) { $Client.Target.WorkspaceName } else { $null }
        OfflineMode   = ($null -eq $Client)
        Items         = $items.ToArray()
        Validation    = $validation
    }
    $plan | Add-Member -MemberType ScriptProperty -Name CreateCount      -Value { (@($this.Items | Where-Object Operation -eq 'Create')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name UpdateCount      -Value { (@($this.Items | Where-Object Operation -eq 'Update')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name ReplaceCount     -Value { (@($this.Items | Where-Object Operation -eq 'Replace')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name DeleteCount      -Value { (@($this.Items | Where-Object Operation -eq 'Delete')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name UploadCount      -Value { (@($this.Items | Where-Object Operation -eq 'Upload')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name UnchangedCount   -Value { (@($this.Items | Where-Object Operation -eq 'Unchanged')).Count }
    $plan | Add-Member -MemberType ScriptProperty -Name TotalChangeCount      -Value { (@($this.Items | Where-Object { $_.Operation -in 'Create', 'Update', 'Replace', 'Delete', 'Upload' })).Count }
    # Live rules that detect now and would stop, usually because a rule pack has its rules switched off
    $plan | Add-Member -MemberType ScriptProperty -Name SwitchedOff -Value { , @($this.Items | Where-Object { $_.ResourceType -eq 'AnalyticRule' -and $_.Operation -eq 'Update' -and @($_.Changes | Where-Object { $_ -and $_.Field -eq 'enabled' -and "$($_.After)" -eq 'false' }).Count -gt 0 }) }
    $plan | Add-Member -MemberType ScriptProperty -Name HasDestructiveChanges -Value { ($this.DeleteCount + $this.ReplaceCount) -gt 0 }
    return $plan
}

function Get-DroverSwitchedOffText {
    param([object]$Plan)
    $off = $Plan.SwitchedOff
    if ($off.Count -eq 0) { return '' }
    $names = @($off | Select-Object -First 5 -Wait | ForEach-Object { $_.DisplayName }) -join ', '
    return "$($off.Count) live rule(s) would be switched off: $names$(if ($off.Count -gt 5) { " and $($off.Count - 5) more" }). Use -KeepEnabled to update them and leave them switched on, -SkipExistingEnabled to leave them as they are, or -DisableLiveRules to switch them off."
}

function Set-DroverKeepEnabled {
    <# Leaves each rule that is switched on in the workspace switched on, while the rest of it is updated #>
    param([object]$Bundle, [object]$Client)
    $off = @($Bundle.AnalyticRules | Where-Object { $_ -and -not $_.Enabled })
    if ($off.Count -eq 0 -or -not $Client) { return }
    $live = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    # The rule itself has to be live, under its present ID or an earlier one, not a copy of it
    [void](Sync-DroverDeployedIds -Bundle ([PSCustomObject]@{ AnalyticRules = @($Bundle.AnalyticRules); AutomationRules = @(); HuntingQueries = @(); Parsers = @(); Workbooks = @() }) -Client $Client -Live @{ AnalyticRule = $live })
    $on = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($l in $live) { if ($l -and $l.Enabled) { [void]$on.Add((Get-DroverLiveResourceId $l 'AnalyticRule')) } }
    foreach ($r in $off) { if ($on.Contains((Resolve-DroverRuleId $r))) { $r.Enabled = $true } }
}

function New-DroverDeploymentSummary {
    param([bool]$DryRun, [object[]]$Results, [DateTimeOffset]$StartedAt = [DateTimeOffset]::UtcNow)
    $s = [PSCustomObject]@{
        PSTypeName  = 'Drover.DeploymentSummary'
        DryRun      = $DryRun
        StartedAt   = $StartedAt
        CompletedAt = [DateTimeOffset]::UtcNow
        Results     = @($Results)
    }
    $s | Add-Member -MemberType ScriptProperty -Name SucceededCount -Value { (@($this.Results | Where-Object Succeeded)).Count }
    $s | Add-Member -MemberType ScriptProperty -Name FailedCount    -Value { (@($this.Results | Where-Object { -not $_.Succeeded })).Count }
    $s | Add-Member -MemberType ScriptProperty -Name AllSucceeded   -Value { (@($this.Results | Where-Object { -not $_.Succeeded })).Count -eq 0 }
    return $s
}

function Invoke-DroverDeployBundle {
    param(
        [PSCustomObject]$Bundle,
        [object]$Client,
        [bool]$DryRun = $false,
        [bool]$Force = $false,
        [bool]$Prune = $false,
        [string]$StatePath = $null,
        [Nullable[int]]$MaxChanges = $null,
        [bool]$SkipExistingEnabled = $false,
        [bool]$SyncRevocations = $false,
        [object]$ReviewedPlan = $null
    )

    $deploy = @{} + $PSBoundParameters
    if ($DryRun -or -not $StatePath) { return Invoke-DroverLockedDeployment @deploy }
    $lock = Open-DroverStateLock $StatePath
    try { return Invoke-DroverLockedDeployment @deploy } finally { Close-DroverStateLock $lock }
}

function Get-DroverNextState {
    <#
    The state file's content after a deployment. With -Stopped, only what the run got to is added, and what it had not deleted yet
    stays tracked, so the next run can finish the job.
    #>
    param(
        [object]$Bundle,
        [object]$Target,
        [object]$State,
        [object]$Plan,
        [object[]]$Results = @(),
        [bool]$FeedsUploaded,
        [bool]$Prune = $false,
        [string[]]$Unavailable = @(),
        [System.Collections.Generic.HashSet[string]]$Attempted = $null,
        [switch]$Stopped
    )

    $failedUpserts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $failedDeletes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $deleted = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $Results) {
        if (-not $r.Succeeded -and $r.Action -eq 'Failed') { [void]$failedUpserts.Add("$($r.ResourceType):$($r.ResourceId)") }
        if (-not $r.Succeeded -and $r.Action -eq 'DeleteFailed') { [void]$failedDeletes.Add("$($r.ResourceType):$($r.ResourceId)") }
        if ($r.Succeeded -and $r.Action -eq 'Deleted') { [void]$deleted.Add("$($r.ResourceType):$($r.ResourceId)") }
    }
    $prevMap = @{}
    if ($State -and $State.Resources) { foreach ($pr in $State.Resources) { $prevMap["$($pr.ResourceType):$($pr.ResourceId)".ToLowerInvariant()] = $pr } }
    $tracked = [System.Collections.Generic.List[object]]::new()
    $trackedKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($it in $Plan.Items) {
        if ($it.Operation -eq 'Delete' -or $it.ResourceType -in 'ThreatIntel', 'ContentHubSolution') { continue }
        $k = "$($it.ResourceType):$($it.ResourceId)"
        if (($failedUpserts.Contains($k) -or ($Stopped -and -not $Attempted.Contains($k))) -and -not $prevMap.ContainsKey($k.ToLowerInvariant())) { continue }
        if ($trackedKeys.Add($k)) {
            $tracked.Add(@{ ResourceType = $it.ResourceType; ResourceId = $it.ResourceId; DisplayName = $it.DisplayName; SourcePath = $it.SourcePath })
        }
    }
    foreach ($pk in $prevMap.Keys) {
        # A run that was stopped may not have got to the deletions; DefenderDetection is managed by the CLI only.
        $isCliOnly = $pk.StartsWith('defenderdetection:', [StringComparison]::OrdinalIgnoreCase)
        $keep = if ($isCliOnly) { $true } elseif ($Stopped) { -not $deleted.Contains($pk) } else { -not $Prune -or $failedDeletes.Contains($pk) }
        if ($keep -and $trackedKeys.Add($pk)) {
            $tracked.Add($prevMap[$pk])
        }
    }
    # Keep the sections only the CLI writes, such as Exchange block lists, when both tools share a file
    $next = [ordered]@{ ApiVersion = 'drover-state/v1' }
    foreach ($section in (Get-DroverStateMap $State)) { $next[$section.Name] = $section.Value }
    $feeds = [ordered]@{}
    foreach ($f in (Get-DroverStateMap (Get-DroverDictValue $State @('ThreatIntelFeeds')))) { $feeds[$f.Name] = @($f.Value | Where-Object { $_ }) }
    if ($FeedsUploaded) {
        $current = Get-DroverFeedPatterns $Bundle.ThreatIntelIndicators
        foreach ($k in @($feeds.Keys)) { if (-not $current.ContainsKey($k) -and $Unavailable -notcontains $k) { $feeds[$k] = @() } }
        foreach ($k in $current.Keys) { if ($Unavailable -notcontains $k) { $feeds[$k] = $current[$k].ToArray() } }
    }
    $ids = [ordered]@{}
    $trackedPatterns = @($feeds.Values | ForEach-Object { $_ })
    foreach ($known in (Get-DroverStateMap (Get-DroverDictValue $State @('ThreatIntelIds')))) { if ($trackedPatterns -contains $known.Name) { $ids[$known.Name] = $known.Value } }
    if ($FeedsUploaded) {
        foreach ($i in @($Bundle.ThreatIntelIndicators | Where-Object { $_ })) {
            $id = [string](Get-DroverDictValue $i @('StixId', 'Id') ''); $pattern = [string](Get-DroverDictValue $i @('Pattern') '')
            if ($id -match '^indicator--[0-9a-fA-F]{8}-' -and $id -ine (Get-DroverPatternStixId $pattern) -and $trackedPatterns -contains $pattern) { $ids[$pattern] = $id }
        }
    }
    $next['ThreatIntelIds'] = $ids
    $next['WorkspaceKey'] = Build-DroverWorkspaceKey $Target
    $next['UpdatedAt'] = [DateTimeOffset]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
    $next['Resources'] = $tracked.ToArray()
    $next['ThreatIntelFeeds'] = $feeds
    return $next
}

function Invoke-DroverLockedDeployment {
    <# The deployment itself. Call Invoke-DroverDeployBundle, which holds the lock on the state file meanwhile. #>
    param(
        [PSCustomObject]$Bundle,
        [object]$Client,
        [bool]$DryRun = $false,
        [bool]$Force = $false,
        [bool]$Prune = $false,
        [string]$StatePath = $null,
        [Nullable[int]]$MaxChanges = $null,
        [bool]$SkipExistingEnabled = $false,
        [bool]$SyncRevocations = $false,
        [object]$ReviewedPlan = $null
    )

    $startedAt = [DateTimeOffset]::UtcNow
    $state = if ($StatePath) { Load-DroverState $StatePath } else { $null }
    if ($Client) { Assert-DroverStateWorkspace $state $Client.Target }
    if ($ReviewedPlan) { [void](Sync-DroverDeployedIds -Bundle $Bundle -Client $Client) }
    $plan = if ($ReviewedPlan) { $ReviewedPlan } else { Build-DroverDeploymentPlan -Bundle $Bundle -Client $Client -State $state -IncludeOrphans $Prune -SkipExistingEnabled $SkipExistingEnabled }

    if ($null -ne $MaxChanges -and $plan.TotalChangeCount -gt [int]$MaxChanges) {
        throw (Protect-DroverLogText "Plan has $($plan.TotalChangeCount) change(s), exceeding -MaxChanges $([int]$MaxChanges).")
    }

    $opMap = @{}
    foreach ($it in $plan.Items) { $opMap["$($it.ResourceType):$($it.ResourceId)".ToLowerInvariant()] = $it.Operation }
    $results = [System.Collections.Generic.List[object]]::new()
    $attempted = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    function Exec-Step([string]$Type, [string]$Id, [string]$Name, [scriptblock]$Work) {
        $op = $opMap["${Type}:${Id}".ToLowerInvariant()]
        if (($op -eq 'Unchanged' -and -not $Force) -or $op -eq 'Skip') {
            $results.Add((New-DroverItemDeploymentResult $Type $Id $Name $true 'Skipped' $(if ($op -eq 'Skip') { 'Already enabled in workspace' } else { 'In sync' })))
            return
        }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if (-not $DryRun) { [void]$attempted.Add("${Type}:${Id}"); & $Work $op }
            $act = if ($DryRun) { "Would$op" } elseif ($op -eq 'Replace') { 'Replaced' } else { 'Upserted' }
            $results.Add((New-DroverItemDeploymentResult $Type $Id $Name $true $act $null $sw.Elapsed))
        }
        catch {
            $results.Add((New-DroverItemDeploymentResult $Type $Id $Name $false 'Failed' $_.Exception.Message $sw.Elapsed))
        }
    }

    $unavailable = Get-DroverDictList $Bundle @('UnavailableThreatFeeds')
    $tiSucceeded = $true
    $feedsReached = @($Bundle.ThreatIntelIndicators | Where-Object { $_ }).Count -eq 0
    $finished = $false
    try {
        foreach ($sol in @($Bundle.ContentHubSolutions)) {
            Exec-Step 'ContentHubSolution' $sol.ContentId (Get-DroverCoalesce $sol.DisplayName $sol.ContentId) {
                param($op) Invoke-DroverClient -Client $Client -Action 'InstallContentHubSolution' -Payload @{ ContentId = $sol.ContentId; Version = $sol.Version }
            }
            $installed = $results[$results.Count - 1]
            if ($installed.Succeeded) {
                # Says which version, because it may not be the one asked for
                $installed.Message = [string](@($plan.Items | Where-Object { $_.ResourceType -eq 'ContentHubSolution' -and $_.ResourceId -ieq $sol.ContentId }) | Select-Object -First 1 -Wait).Reason
                if ($DryRun -and $installed.Action -ne 'Skipped' -and $installed.Message -eq $script:DroverSolutionNotOffered) { $installed.Succeeded = $false; $installed.Action = 'Failed' }
            }
            if (-not $DryRun -and $installed.Succeeded -and $installed.Action -ne 'Skipped' -and (ConvertTo-DroverBool (Get-DroverDictValue $sol @('DeployAnalyticRuleTemplates')) $false)) {
                try {
                    foreach ($r in @(Invoke-DroverTemplateRuleDeployment -Client $Client -Solution $sol)) {
                        # The solution counts as installed from now on, so another deployment does not come back to its rules
                        if (-not $r.Succeeded) { $r.Message = "$($r.Message) To try again, run Install-DroverContentHubSolution -ContentId '$($sol.ContentId)' -DeployAnalyticRules; deploying this bundle again does not." }
                        $results.Add($r)
                    }
                }
                catch { $results.Add((New-DroverItemDeploymentResult 'ContentHubAnalyticRule' $sol.ContentId $sol.ContentId $false 'Failed' "The solution's rule templates could not be read: $($_.Exception.Message)")) }
            }
        }
        foreach ($p in @($Bundle.Parsers)) {
            Exec-Step 'KqlParser' (Resolve-DroverSearchId $p 'parser') $p.FunctionAlias {
                param($op) Invoke-DroverClient -Client $Client -Action 'UpsertParser' -Payload @{ Parser = $p }
            }
        }
        foreach ($wl in @($Bundle.Watchlists)) {
            Exec-Step 'Watchlist' $wl.Alias $wl.DisplayName {
                param($op)
                Invoke-DroverClient -Client $Client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
            }
        }
        foreach ($r in @($Bundle.AnalyticRules)) {
            $id = Resolve-DroverRuleId $r
            if ($opMap["AnalyticRule:$id".ToLowerInvariant()] -eq 'Replace') {
                $change = $plan.Items | Where-Object { $_.ResourceType -eq 'AnalyticRule' -and $_.ResourceId -ieq $id } | ForEach-Object { $_.Changes } | Where-Object { $_ -and $_.Field -eq 'kind' } | Select-Object -First 1 -Wait
                $results.Add((New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $false 'Failed' (Get-DroverKindChangeRefusal $(if ($change) { $change.Before } else { 'different' }) $r.Kind)))
                continue
            }
            Exec-Step 'AnalyticRule' $id $r.DisplayName {
                param($op)
                Invoke-DroverClient -Client $Client -Action 'UpsertAnalyticRule' -Payload @{ Rule = $r }
            }
        }
        foreach ($h in @($Bundle.HuntingQueries)) {
            Exec-Step 'HuntingQuery' (Resolve-DroverSearchId $h 'hunt') $h.DisplayName {
                param($op) Invoke-DroverClient -Client $Client -Action 'UpsertHuntingQuery' -Payload @{ Hunt = $h }
            }
        }
        foreach ($a in @($Bundle.AutomationRules)) {
            Exec-Step 'AutomationRule' (Resolve-DroverAutomationRuleId $a) $a.DisplayName {
                param($op) Invoke-DroverClient -Client $Client -Action 'UpsertAutomationRule' -Payload @{ Rule = $a }
            }
        }
        foreach ($wb in @($Bundle.Workbooks)) {
            Exec-Step 'Workbook' (Resolve-DroverWorkbookId $wb) $wb.DisplayName {
                param($op) Invoke-DroverClient -Client $Client -Action 'UpsertWorkbook' -Payload @{ Workbook = $wb }
            }
        }
        $indicators = @($Bundle.ThreatIntelIndicators | Where-Object { $_ })
        if ($SyncRevocations -and $state) { $indicators += @(Get-DroverFeedRevocations $Bundle.ThreatIntelIndicators $state $unavailable) }
        if ($indicators.Count -gt 0) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                if (-not $DryRun) { [void](Invoke-DroverClient -Client $Client -Action 'UploadThreatIntel' -Payload @{ Indicators = $indicators }) }
                $results.Add((New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($indicators.Count) indicator(s)" $true $(if ($DryRun) { 'WouldUpload' } else { 'Uploaded' }) $null $sw.Elapsed))
            }
            catch {
                $tiSucceeded = $false
                $results.Add((New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($indicators.Count) indicator(s)" $false 'Failed' $_.Exception.Message $sw.Elapsed))
            }
        }
        $feedsReached = $true
        if ($Prune) {
            $failedTypes = @($results | Where-Object { -not $_.Succeeded } | ForEach-Object { $_.ResourceType } | Select-Object -Unique)
            foreach ($del in ($plan.Items | Where-Object Operation -eq 'Delete')) {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                # What failed may be the renamed copy of this one, so deleting it could leave neither in place
                if ($failedTypes -contains $del.ResourceType) {
                    $results.Add((New-DroverItemDeploymentResult $del.ResourceType $del.ResourceId $del.DisplayName $false 'DeleteFailed' "Kept, because another $($del.ResourceType) in this deployment failed. Fix that and deploy again to remove it."))
                    continue
                }
                try {
                    if (-not $DryRun) {
                        $rid = [string]$del.ResourceId
                        if ([string]::IsNullOrWhiteSpace($rid) -or $rid -in '.', '..' -or $rid.Contains('..') -or $rid -match '[/\\?%\x00-\x1F]') {
                            throw (Protect-DroverLogText "Refusing to delete invalid resource ID '$rid' for $($del.ResourceType).")
                        }
                        switch ($del.ResourceType) {
                            'AnalyticRule'   { Invoke-DroverClient -Client $Client -Action 'DeleteAnalyticRule' -Payload @{ RuleId = $del.ResourceId } }
                            'HuntingQuery'   { Invoke-DroverClient -Client $Client -Action 'DeleteSavedSearch' -Payload @{ SearchId = $del.ResourceId } }
                            'KqlParser'      { Invoke-DroverClient -Client $Client -Action 'DeleteSavedSearch' -Payload @{ SearchId = $del.ResourceId } }
                            'Watchlist'      { Invoke-DroverClient -Client $Client -Action 'DeleteWatchlist' -Payload @{ Alias = $del.ResourceId } }
                            'AutomationRule' { Invoke-DroverClient -Client $Client -Action 'DeleteAutomationRule' -Payload @{ RuleId = $del.ResourceId } }
                            'Workbook'       { Invoke-DroverClient -Client $Client -Action 'DeleteWorkbook' -Payload @{ WorkbookId = $del.ResourceId } }
                        }
                    }
                    $results.Add((New-DroverItemDeploymentResult $del.ResourceType $del.ResourceId $del.DisplayName $true $(if ($DryRun) { 'WouldDelete' } else { 'Deleted' }) $del.Reason $sw.Elapsed))
                }
                catch {
                    $results.Add((New-DroverItemDeploymentResult $del.ResourceType $del.ResourceId $del.DisplayName $false 'DeleteFailed' $_.Exception.Message $sw.Elapsed))
                }
            }
        }
        # From the items, not from SwitchedOff: in a plan read from a file it is not a list when Windows PowerShell 5.1 wrote the file
        $switchedOff = @(foreach ($item in @($plan.Items)) {
            if ($item.ResourceType -ne 'AnalyticRule' -or $item.Operation -ne 'Update') { continue }
            $changes = Get-DroverDictValue $item @('Changes') # assigned first, or a list arrives as one item
            foreach ($change in $changes) {
                if ((Get-DroverDictValue $change @('Field') '') -eq 'enabled' -and "$(Get-DroverDictValue $change @('After') '')" -eq 'false') { $item.ResourceId }
            }
        })
        foreach ($r in $results) { if ($r.ResourceType -eq 'AnalyticRule' -and $r.Succeeded -and -not $r.Message -and $switchedOff -contains $r.ResourceId) { $r.Message = if ($DryRun) { 'would be switched off: it is on in the workspace' } else { 'switched off: it was on in the workspace' } } }
        $finished = $true
    }
    finally {
        # This also runs after Ctrl+C. Content that was deployed but not recorded could never be pruned
        if (-not $DryRun -and $StatePath) {
            $next = Get-DroverNextState -Bundle $Bundle -Target $Client.Target -State $state -Plan $plan -Results $results.ToArray() -FeedsUploaded ($tiSucceeded -and $feedsReached) -Prune $Prune -Unavailable $unavailable -Attempted $attempted -Stopped:(-not $finished)
            Save-DroverState -StatePath $StatePath -State $next
        }
        if (-not $finished -and -not $DryRun) {
            $made = @($results | Where-Object { $_.Succeeded -and $_.Action -ne 'Skipped' }).Count
            Write-DroverWarning "The deployment was stopped before it finished: $made change(s) made. Run it again to do the rest."
        }
    }

    return New-DroverDeploymentSummary -DryRun $DryRun -Results $results.ToArray() -StartedAt $startedAt
}

# What exports wrote before they had a checksum, as "path=value" for each setting. Anything else in a manifest is somebody's work, such as
# overlays or rollout targets. The CLI has the same list.
$script:DroverExportedSetting = '(?isx)^(?:(?:apiVersion|workspace\.\w+|contentHub\.(?:contentId|displayName|version)|watchlists\.(?!path=)\w+)=.*
    |name=.*-export|description=Exported\ from\ Sentinel\ workspace\ .*|contentHub\.\w+=false|watchlists\.path=\./watchlists/.*
    |analyticRules=\./analytic-rules|huntingQueries=\./hunting-queries|parsers=\./parsers|automationRules=\./automation-rules|workbooks=\./workbooks
    |defaults\.(?:sigmaProfile=SentinelNative|yaraTargetMode=DefenderXDR|enableImportedRules=true|queryFrequency=PT1H|queryPeriod=PT1H|threatIntelSource=Drover
    |threatIntelTlp=TLP:AMBER|threatIntelConfidence=75|threatIntelValidDays=90|maxConcurrency=4))$'

function Get-DroverYamlSettings {
    param([string]$Path, [object]$Value)
    if ($null -eq $Value -or ($Value -is [string] -and $Value -eq '')) { return }
    if ($Value -is [System.Collections.IDictionary]) { foreach ($k in @($Value.Keys)) { Get-DroverYamlSettings $(if ($Path) { "$Path.$k" } else { "$k" }) $Value[$k] } }
    elseif ($Value -is [System.Collections.IList]) { foreach ($v in $Value) { Get-DroverYamlSettings $Path $v } }
    else { "$Path=$Value" }
}

function Get-DroverManifestChecksum {
    param([string]$Yaml)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Yaml.Replace("`r`n", "`n").TrimEnd("`n"))) } finally { $sha.Dispose() }
    return [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function Get-DroverExportedManifestState {
    <# 'Unchanged', 'Edited', or 'Unknown' for an export from before the checksum that looks unchanged. The CLI writes and reads the same line. #>
    param([string]$Yaml)
    if ([string]::IsNullOrWhiteSpace($Yaml)) { return 'Unchanged' }
    $text = $Yaml.Replace("`r`n", "`n")
    $line = [regex]::Match($text, '\A# Exported by Drover \(sha256 (?<sum>[0-9a-f]{64})\)[^\n]*\n')
    if ($line.Success) { if ($line.Groups['sum'].Value -ceq (Get-DroverManifestChecksum $text.Substring($line.Length))) { return 'Unchanged' } else { return 'Edited' } }
    if ($text.Contains('#')) { return 'Edited' }
    try { $doc = ConvertFrom-DroverYaml $text } catch { return 'Edited' }
    $settings = @(Get-DroverYamlSettings '' $doc)
    if (@($settings | Where-Object { $_ -like 'name=*' }).Count -gt 0 -and @($settings | Where-Object { $_ -notmatch $script:DroverExportedSetting }).Count -eq 0) { return 'Unknown' }
    return 'Edited'
}

function Invoke-DroverExportBundle {
    <# Writes a workspace's content and a manifest that deploys it, in the same layout as 'drover export' #>
    param([object]$Client, [string]$OutputDirectory, [bool]$EnabledOnly = $false, [bool]$AnalyticRulesOnly = $false, [bool]$Force = $false)
    $root = [System.IO.Path]::GetFullPath($OutputDirectory)
    $manifestPath = Join-Path $root 'drover.yaml'
    $earlier = if ($Force -or -not [System.IO.File]::Exists($manifestPath)) { 'Unchanged' } else { Get-DroverExportedManifestState ([System.IO.File]::ReadAllText($manifestPath)) }
    if ($earlier -eq 'Unknown') { Write-DroverWarning 'The drover.yaml here came from an earlier version of Drover, which left no checksum, so small changes made to it by hand could not be seen. It was replaced.' }
    if ($earlier -eq 'Edited') {
        throw (Protect-DroverLogText "'$manifestPath' was written or changed by hand, and this export would replace it. Export to another folder, or replace it with -Force (--force in drover.ps1).")
    }
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    $slug = { param([string]$Text, [string]$Fallback) $s = ($Text -replace '[^A-Za-z0-9_-]', '-').Trim('-'); if ($s) { $s } else { $Fallback } }
    $short = { param([string]$Id) $s = & $slug $Id 'id'; $s.Substring(0, [Math]::Min(8, $s.Length)) }
    $hash = { param([string]$Id) (Get-DroverDeterministicGuid $Id).ToString('N').Substring(0, 8) }
    $write = { param([string]$Folder, [string]$File, [string]$Content) Write-DroverFileEnsuringDir -Path (Join-Path (Join-Path $root $Folder) $File) -Content $Content | Out-Null }
    $written = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $writeItem = {
        param([string]$Folder, [string]$File, [string]$Id, [string]$Content)
        # Same title and same start of the ID
        if (-not $written.Add("$Folder/$File")) { $File = "$([System.IO.Path]::GetFileNameWithoutExtension($File))-$(& $hash $Id)$([System.IO.Path]::GetExtension($File))"; [void]$written.Add("$Folder/$File") }
        & $write $Folder $File $Content
    }

    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    if ($EnabledOnly) { $rules = @($rules | Where-Object Enabled) }
    New-Item -ItemType Directory -Path (Join-Path $root 'analytic-rules') -Force | Out-Null
    foreach ($r in $rules) { & $writeItem 'analytic-rules' "$(& $slug $r.DisplayName 'rule')-$(& $short (Resolve-DroverRuleId $r)).yaml" (Resolve-DroverRuleId $r) (ConvertTo-DroverYaml $r) }

    $t = $Client.Target
    $manifest = [ordered]@{
        apiVersion    = 'drover/v1'
        name          = "$($t.WorkspaceName)-export"
        workspace     = [ordered]@{ subscriptionId = $t.SubscriptionId; resourceGroupName = $t.ResourceGroupName; workspaceName = $t.WorkspaceName }
        analyticRules = @('./analytic-rules')
    }

    if (-not $AnalyticRulesOnly) {
        $packages = @(Invoke-DroverClient -Client $Client -Action 'ListInstalledPackages')
        if ($packages.Count -gt 0) { $manifest['contentHub'] = @($packages | ForEach-Object { [ordered]@{ contentId = $_.ContentId; displayName = $_.DisplayName; version = $_.Version } }) }

        $hunts = @(Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')
        foreach ($h in $hunts) { & $writeItem 'hunting-queries' "$(& $slug $h.DisplayName 'hunt')-$(& $hash (Resolve-DroverSearchId $h 'hunt')).yaml" (Resolve-DroverSearchId $h 'hunt') (ConvertTo-DroverYaml $h) }
        if ($hunts.Count -gt 0) { $manifest['huntingQueries'] = @('./hunting-queries') }

        $parsers = @(Invoke-DroverClient -Client $Client -Action 'ListParsers')
        foreach ($p in $parsers) { & $writeItem 'parsers' "$(& $slug $p.FunctionAlias 'parser')-$(& $hash (Resolve-DroverSearchId $p 'parser')).yaml" (Resolve-DroverSearchId $p 'parser') (ConvertTo-DroverYaml $p) }
        if ($parsers.Count -gt 0) { $manifest['parsers'] = @('./parsers') }

        $autos = @(Invoke-DroverClient -Client $Client -Action 'ListAutomationRules')
        if ($EnabledOnly) { $autos = @($autos | Where-Object Enabled) }
        foreach ($a in $autos) { & $writeItem 'automation-rules' "$(& $slug $a.DisplayName 'automation-rule')-$(& $short (Resolve-DroverAutomationRuleId $a)).yaml" (Resolve-DroverAutomationRuleId $a) (ConvertTo-DroverYaml $a) }
        if ($autos.Count -gt 0) { $manifest['automationRules'] = @('./automation-rules') }

        $sources = [System.Collections.Generic.List[object]]::new()
        $usedFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($w in @(Invoke-DroverClient -Client $Client -Action 'ListWatchlists')) {
            $rows = @(Invoke-DroverClient -Client $Client -Action 'ListWatchlistItems' -Payload @{ Alias = $w.Alias } | Where-Object { $_ })
            # A file without rows cannot be loaded again
            if ($rows.Count -eq 0) { Write-DroverWarning "Watchlist '$($w.Alias)' has no rows, so it was not exported. A backup does include it."; continue }
            $columns = [System.Collections.Generic.List[string]]::new()
            foreach ($row in $rows) { foreach ($c in @($row.Keys)) { if (-not ([string]$c).StartsWith('_') -and $columns -notcontains $c) { $columns.Add([string]$c) } } }
            $lines = @(($columns | ForEach-Object { Format-DroverCsvCell $_ }) -join ',') + @(foreach ($row in $rows) { ($columns | ForEach-Object { Format-DroverCsvCell (Get-DroverDictValue $row @($_) '') }) -join ',' })
            $file = "$(& $slug $w.Alias 'watchlist').csv"
            if (-not $usedFiles.Add($file)) { $file = "$(& $slug $w.Alias 'watchlist')-$(& $hash $w.Alias).csv" }
            & $write 'watchlists' $file (($lines -join "`n") + "`n")
            $provider = [string](Get-DroverDictValue $w @('Provider') '')
            $sources.Add([ordered]@{ path = "./watchlists/$file"; alias = $w.Alias; displayName = $w.DisplayName; description = [string](Get-DroverDictValue $w @('Description') ''); itemsSearchKey = $w.ItemsSearchKey; provider = $(if ($provider) { $provider } else { $null }); labels = (ConvertTo-DroverStringList (Get-DroverDictValue $w @('Labels'))) })
        }
        if ($sources.Count -gt 0) { $manifest['watchlists'] = $sources.ToArray() }

        $workbooks = @(Invoke-DroverClient -Client $Client -Action 'ListWorkbooks')
        foreach ($b in $workbooks) {
            $id = Resolve-DroverWorkbookId $b
            $doc = [ordered]@{ name = $id; tags = (Get-DroverDictValue $b @('Tags')); properties = [ordered]@{ displayName = $b.DisplayName; category = $b.Category; version = (Get-DroverDictValue $b @('Version') 'Notebook/1.0'); serializedData = $b.SerializedData } }
            & $writeItem 'workbooks' "$(& $slug $b.DisplayName 'workbook')-$(& $short $id).json" $id ($doc | ConvertTo-Json -Depth 40)
        }
        if ($workbooks.Count -gt 0) { $manifest['workbooks'] = @('./workbooks') }
    }

    # The manifest deploys whole folders, so a file left by an earlier export would bring back what has been deleted since. Such files
    # are reported, not removed, because they may be someone's own.
    foreach ($folder in @(@('analytic-rules') + @($written | ForEach-Object { $_.Split('/')[0] }) | Select-Object -Unique)) {
        $dir = Join-Path $root $folder
        $old = @([System.IO.Directory]::GetFiles($dir, '*', [System.IO.SearchOption]::AllDirectories) | ForEach-Object { $_.Substring($dir.Length + 1) } | Where-Object { $_ -match '\.(ya?ml|json|kql)$' -and -not $written.Contains("$folder/$($_ -replace '\\', '/')") } | Sort-Object)
        if ($old.Count -gt 0) { Write-DroverWarning "$($old.Count) file(s) in '$folder' are not part of this export, for example '$($old[0])'. The exported manifest deploys the whole folder, so they would be deployed too. Remove them, or export to an empty folder." }
    }

    $yaml = ConvertTo-DroverYaml $manifest
    Write-DroverFileEnsuringDir -Path $manifestPath -Content "# Exported by Drover (sha256 $(Get-DroverManifestChecksum $yaml)). Once this file is edited, an export stops instead of replacing it.`n$yaml" | Out-Null
    return $manifestPath
}
