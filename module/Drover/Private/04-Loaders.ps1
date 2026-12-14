# Multi-format Sentinel content loaders, ARM expression evaluator, and subfolder rule discovery

function Resolve-DroverArmValue {
    param(
        [object]$Value,
        [hashtable]$Parameters = @{},
        [hashtable]$Variables = @{},
        [int]$Depth = 0
    )

    if ($Depth -ge 16 -or $null -eq $Value) { return $Value }

    if ($Value -is [string]) {
        $s = $Value.Trim()
        if ($s.StartsWith('[[')) { return $s.Substring(1) }
        if (-not ($s.StartsWith('[') -and $s.EndsWith(']'))) { return $Value }
        $expr = $s.Substring(1, $s.Length - 2).Trim()

        if ($expr -match "^parameters\('([^']+)'\)$") {
            $pName = $Matches[1]
            if ($Parameters.ContainsKey($pName)) {
                return Resolve-DroverArmValue -Value $Parameters[$pName] -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)
            }
            return $Value
        }
        if ($expr -match "^variables\('([^']+)'\)(?:\.([A-Za-z0-9_]+))?$") {
            $vName = $Matches[1]
            $prop  = $Matches[2]
            if ($Variables.ContainsKey($vName)) {
                $resolved = Resolve-DroverArmValue -Value $Variables[$vName] -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)
                if ($prop -and $resolved -is [System.Collections.IDictionary]) {
                    return Resolve-DroverArmValue -Value (Get-DroverDictValue $resolved @($prop)) -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)
                }
                return $resolved
            }
            return $Value
        }
        if ($expr -match '^concat\((.+)\)$') {
            $inner = $Matches[1]
            $parts = Split-DroverYamlFlow $inner
            $sb = [System.Text.StringBuilder]::new()
            foreach ($p in $parts) {
                $pt = $p.Trim()
                if ($pt.StartsWith("'") -and $pt.EndsWith("'") -and $pt.Length -ge 2) {
                    [void]$sb.Append($pt.Substring(1, $pt.Length - 2).Replace("''", "'"))
                }
                else {
                    $ev = Resolve-DroverArmValue -Value "[$pt]" -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)
                    [void]$sb.Append([string]$ev)
                }
            }
            return $sb.ToString()
        }
        if ($expr -match '^toLower\((.+)\)$') {
            $inner = $Matches[1].Trim()
            $ev = if ($inner.StartsWith("'") -and $inner.EndsWith("'")) { $inner.Substring(1, $inner.Length - 2) } else { [string](Resolve-DroverArmValue -Value "[$inner]" -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)) }
            return $ev.ToLowerInvariant()
        }
        if ($expr -match '^toUpper\((.+)\)$') {
            $inner = $Matches[1].Trim()
            $ev = if ($inner.StartsWith("'") -and $inner.EndsWith("'")) { $inner.Substring(1, $inner.Length - 2) } else { [string](Resolve-DroverArmValue -Value "[$inner]" -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)) }
            return $ev.ToUpperInvariant()
        }
        return $Value
    }

    if ($Value -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($k in $Value.Keys) {
            $copy[$k] = Resolve-DroverArmValue -Value $Value[$k] -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)
        }
        return $copy
    }

    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $arr = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $arr.Add((Resolve-DroverArmValue -Value $item -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)))
        }
        return ,$arr.ToArray()
    }

    return $Value
}

function ConvertFrom-DroverArmAnalyticRule {
    param(
        [System.Collections.IDictionary]$ArmObject,
        [string]$SourcePath = $null,
        [bool]$DefaultEnabled = $true,
        [hashtable]$Parameters = @{},
        [hashtable]$Variables = @{}
    )

    $resolved = Resolve-DroverArmValue -Value $ArmObject -Parameters $Parameters -Variables $Variables
    $props = Get-DroverDictValue $resolved @('properties')
    if (-not ($props -is [System.Collections.IDictionary])) { return $null }

    $rawName = [string](Get-DroverDictValue $resolved @('name') '')
    $id = if ($rawName.Contains('/')) { $rawName.Split('/')[-1] } else { $rawName }
    $kind = [string](Get-DroverDictValue $resolved @('kind') 'Scheduled')
    $displayName = [string](Get-DroverDictValue $props @('displayName', 'name') '')
    $enabledVal = Get-DroverDictValue $props @('enabled') $DefaultEnabled
    $enabled = if ($enabledVal -is [bool]) { $enabledVal } elseif ([string]$enabledVal -ieq 'false') { $false } elseif ([string]$enabledVal -ieq 'true') { $true } else { $DefaultEnabled }

    $evGrp = Get-DroverDictValue $props @('eventGroupingSettings')
    $aggKind = [string](Get-DroverDictValue $evGrp @('aggregationKind') 'SingleAlert')
    $incCfg = Get-DroverDictValue $props @('incidentConfiguration')

    return New-DroverAnalyticRuleObject `
        -Id $id `
        -DisplayName $displayName `
        -Description ([string](Get-DroverDictValue $props @('description') '')) `
        -Kind $kind `
        -Severity ([string](Get-DroverDictValue $props @('severity') 'Medium')) `
        -Enabled $enabled `
        -Query ([string](Get-DroverDictValue $props @('query') '')) `
        -QueryFrequency ([string](Get-DroverDictValue $props @('queryFrequency') 'PT1H')) `
        -QueryPeriod ([string](Get-DroverDictValue $props @('queryPeriod') 'PT1H')) `
        -TriggerOperator ([string](Get-DroverDictValue $props @('triggerOperator') 'GreaterThan')) `
        -TriggerThreshold ([int](Get-DroverDictValue $props @('triggerThreshold') 0)) `
        -SuppressionEnabled ([bool](Get-DroverDictValue $props @('suppressionEnabled') $false)) `
        -SuppressionDuration ([string](Get-DroverDictValue $props @('suppressionDuration') 'PT5H')) `
        -EventGroupingAggregationKind $aggKind `
        -Tactics (ConvertTo-DroverStringList (Get-DroverDictValue $props @('tactics'))) `
        -Techniques (ConvertTo-DroverStringList (Get-DroverDictValue $props @('techniques', 'relevantTechniques'))) `
        -SubTechniques (ConvertTo-DroverStringList (Get-DroverDictValue $props @('subTechniques'))) `
        -EntityMappings (@(Get-DroverDictValue $props @('entityMappings') @())) `
        -CustomDetails $(if ($props['customDetails'] -is [System.Collections.IDictionary]) { $props['customDetails'] } else { @{} }) `
        -AlertDetailsOverride (Get-DroverDictValue $props @('alertDetailsOverride')) `
        -IncidentConfiguration $incCfg `
        -ProductFilter ([string](Get-DroverDictValue $props @('productFilter') $null)) `
        -SeveritiesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('severitiesFilter'))) `
        -DisplayNamesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('displayNamesFilter'))) `
        -DisplayNamesExcludeFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('displayNamesExcludeFilter'))) `
        -AlertRuleTemplateName ([string](Get-DroverDictValue $props @('alertRuleTemplateName') $null)) `
        -TemplateVersion ([string](Get-DroverDictValue $props @('templateVersion') $null)) `
        -SourceFormat 'ArmJson' `
        -SourcePath $SourcePath
}

function Load-DroverAnalyticRulesFromFile {
    param(
        [string]$FilePath,
        [scriptblock]$OnWarning = $null
    )

    $full = [System.IO.Path]::GetFullPath($FilePath)
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    $text = [System.IO.File]::ReadAllText($full)
    $out = [System.Collections.Generic.List[object]]::new()

    if ($ext -eq '.json') {
        $doc = $text | ConvertFrom-Json -AsHashtable -Depth 40
        $params = @{}
        if ($doc['parameters'] -is [System.Collections.IDictionary]) {
            foreach ($pk in $doc['parameters'].Keys) {
                $pv = $doc['parameters'][$pk]
                if ($pv -is [System.Collections.IDictionary] -and $pv.Contains('defaultValue')) { $params[$pk] = $pv['defaultValue'] }
            }
        }
        $vars = if ($doc['variables'] -is [System.Collections.IDictionary]) { $doc['variables'] } else { @{} }

        if ($doc['resources'] -is [System.Collections.IEnumerable]) {
            foreach ($res in $doc['resources']) {
                if (-not ($res -is [System.Collections.IDictionary])) { continue }
                $type = [string](Get-DroverDictValue $res @('type') '')
                if ($type -ilike '*SecurityInsights/alertRules' -or $type -ilike '*alertRules') {
                    $r = ConvertFrom-DroverArmAnalyticRule -ArmObject $res -SourcePath $full -DefaultEnabled $true -Parameters $params -Variables $vars
                    if ($r) { $out.Add($r) }
                }
                elseif ($type -ilike '*contentTemplates') {
                    $mt = $res['properties']['mainTemplate']
                    if ($mt -is [System.Collections.IDictionary] -and $mt['resources']) {
                        foreach ($inner in $mt['resources']) {
                            if (([string](Get-DroverDictValue $inner @('type') '')) -ilike '*alertRules') {
                                $r = ConvertFrom-DroverArmAnalyticRule -ArmObject $inner -SourcePath $full -DefaultEnabled $true -Parameters $params -Variables $vars
                                if ($r) { $out.Add($r) }
                            }
                        }
                    }
                }
            }
        }
        elseif ($doc['properties'] -is [System.Collections.IDictionary]) {
            $r = ConvertFrom-DroverArmAnalyticRule -ArmObject $doc -SourcePath $full -DefaultEnabled $true
            if ($r) { $out.Add($r) }
        }
    }
    else {
        $doc = ConvertFrom-DroverYaml $text
        if (-not ($doc -is [System.Collections.IDictionary]) -or $doc.Count -eq 0) { return ,$out.ToArray() }

        $kind = [string](Get-DroverDictValue $doc @('kind') 'Scheduled')
        $query = [string](Get-DroverDictValue $doc @('query') '')
        $name = [string](Get-DroverDictValue $doc @('displayName', 'name') '')

        if (($kind -ieq 'Scheduled' -or $kind -ieq 'NRT') -and [string]::IsNullOrWhiteSpace($query)) {
            if ($OnWarning) { & $OnWarning "Skipped retired/placeholder analytic rule '$name' in '$full' (no KQL query)." }
            return ,$out.ToArray()
        }

        $enabledRaw = Get-DroverDictValue $doc @('enabled') $true
        $enabled = if ($enabledRaw -is [bool]) { $enabledRaw } elseif ([string]$enabledRaw -ieq 'false') { $false } else { $true }
        $evGrp = Get-DroverDictValue $doc @('eventGroupingSettings')
        $agg = [string](Get-DroverDictValue $doc @('eventGroupingAggregationKind') (Get-DroverDictValue $evGrp @('aggregationKind') 'SingleAlert'))

        $r = New-DroverAnalyticRuleObject `
            -Id ([string](Get-DroverDictValue $doc @('id') '')) `
            -DisplayName $name `
            -Description ([string](Get-DroverDictValue $doc @('description') '')) `
            -Kind $kind `
            -Severity ([string](Get-DroverDictValue $doc @('severity') 'Medium')) `
            -Enabled $enabled `
            -Query $query.TrimEnd() `
            -QueryFrequency ([string](Get-DroverDictValue $doc @('queryFrequency') 'PT1H')) `
            -QueryPeriod ([string](Get-DroverDictValue $doc @('queryPeriod') 'PT1H')) `
            -TriggerOperator ([string](Get-DroverDictValue $doc @('triggerOperator') 'GreaterThan')) `
            -TriggerThreshold ([int](Get-DroverDictValue $doc @('triggerThreshold') 0)) `
            -SuppressionEnabled ([bool](Get-DroverDictValue $doc @('suppressionEnabled') $false)) `
            -SuppressionDuration ([string](Get-DroverDictValue $doc @('suppressionDuration') 'PT5H')) `
            -EventGroupingAggregationKind $agg `
            -Tactics (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('tactics'))) `
            -Techniques (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('techniques', 'relevantTechniques'))) `
            -SubTechniques (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('subTechniques'))) `
            -EntityMappings (@(Get-DroverDictValue $doc @('entityMappings') @())) `
            -CustomDetails $(if ($doc['customDetails'] -is [System.Collections.IDictionary]) { $doc['customDetails'] } else { @{} }) `
            -AlertDetailsOverride (Get-DroverDictValue $doc @('alertDetailsOverride')) `
            -IncidentConfiguration (Get-DroverDictValue $doc @('incidentConfiguration')) `
            -ProductFilter ([string](Get-DroverDictValue $doc @('productFilter') $null)) `
            -SeveritiesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('severitiesFilter'))) `
            -DisplayNamesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('displayNamesFilter'))) `
            -DisplayNamesExcludeFilter (ConvertTo-DroverStringList (Get-DroverDictValue $doc @('displayNamesExcludeFilter'))) `
            -AlertRuleTemplateName ([string](Get-DroverDictValue $doc @('alertRuleTemplateName') $null)) `
            -TemplateVersion ([string](Get-DroverDictValue $doc @('templateVersion') $null)) `
            -SourceFormat 'Yaml' `
            -SourcePath $full
        $out.Add($r)
    }

    return ,$out.ToArray()
}

function Load-DroverHuntingQueriesFromFile {
    param([string]$FilePath, [scriptblock]$OnWarning = $null)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    $text = [System.IO.File]::ReadAllText($full)
    $out = [System.Collections.Generic.List[object]]::new()

    if ($ext -eq '.json') {
        $doc = $text | ConvertFrom-Json -AsHashtable -Depth 40
        $params = @{}
        if ($doc['parameters'] -is [System.Collections.IDictionary]) {
            foreach ($pk in $doc['parameters'].Keys) {
                $pv = $doc['parameters'][$pk]
                if ($pv -is [System.Collections.IDictionary] -and $pv.Contains('defaultValue')) { $params[$pk] = $pv['defaultValue'] }
            }
        }
        $vars = if ($doc['variables'] -is [System.Collections.IDictionary]) { $doc['variables'] } else { @{} }
        $resources = if ($doc['resources']) { @($doc['resources']) } else { @($doc) }
        foreach ($res in $resources) {
            if (-not ($res -is [System.Collections.IDictionary])) { continue }
            $type = [string](Get-DroverDictValue $res @('type') '')
            if ($type -and -not ($type -ilike '*savedSearches')) { continue }
            $resolved = Resolve-DroverArmValue -Value $res -Parameters $params -Variables $vars
            $p = Get-DroverDictValue $resolved @('properties')
            if (-not ($p -is [System.Collections.IDictionary])) { continue }
            $cat = [string](Get-DroverDictValue $p @('category') 'Hunting Queries')
            if ($cat -ine 'Hunting Queries') { continue }
            $rawName = [string](Get-DroverDictValue $resolved @('name') '')
            $id = if ($rawName.Contains('/')) { $rawName.Split('/')[-1] } else { $rawName }
            $desc = ''
            $tactics = @(); $techs = @()
            foreach ($tag in @($p['tags'])) {
                $tn = [string](Get-DroverDictValue $tag @('name') '')
                $tv = [string](Get-DroverDictValue $tag @('value') '')
                if ($tn -ieq 'description') { $desc = $tv }
                elseif ($tn -ieq 'tactics') { $tactics = @($tv.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
                elseif ($tn -ieq 'techniques') { $techs = @($tv.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            }
            $out.Add([PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = $id
                DisplayName = [string](Get-DroverDictValue $p @('displayName') '')
                Category    = 'Hunting Queries'
                Description = $desc
                Query       = [string](Get-DroverDictValue $p @('query') '')
                Tactics     = $tactics
                Techniques  = $techs
                SourcePath  = $full
            })
        }
    }
    elseif ($ext -eq '.kql') {
        $lines = ($text -replace "`r`n", "`n" -replace "`r", "`n").Split("`n")
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($full)
        $desc = ''; $tactics = @(); $techs = @()
        $exampleIndices = [System.Collections.Generic.List[int]]::new()
        for ($i = 0; $i -lt $lines.Length; $i++) {
            $l = $lines[$i].Trim()
            if ($l -match '^//\s*name\s*:\s*(.+)$') { $baseName = $Matches[1].Trim() }
            elseif ($l -match '^//\s*description\s*:\s*(.+)$') { $desc = $Matches[1].Trim() }
            elseif ($l -match '^//\s*tactics\s*:\s*(.+)$') { $tactics = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            elseif ($l -match '^//\s*(?:techniques|ATT&CK)\s*:\s*(.+)$') { $techs = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            elseif ($l -match '^//\s*Example\s*:\s*(.+)$') { $exampleIndices.Add($i) }
        }
        if ($exampleIndices.Count -gt 1) {
            for ($e = 0; $e -lt $exampleIndices.Count; $e++) {
                $start = $exampleIndices[$e]
                $end = if ($e + 1 -lt $exampleIndices.Count) { $exampleIndices[$e + 1] - 1 } else { $lines.Length - 1 }
                $exTitle = ($lines[$start].Trim() -replace '^//\s*Example\s*:\s*', '').Trim()
                $qBody = (($lines[($start + 1)..$end] | Where-Object { -not $_.Trim().StartsWith('//') }) -join "`n").Trim()
                if ($qBody) {
                    $out.Add([PSCustomObject]@{
                        PSTypeName  = 'Drover.HuntingQuery'
                        Id          = ''
                        DisplayName = "$baseName - $exTitle"
                        Category    = 'Hunting Queries'
                        Description = $desc
                        Query       = $qBody
                        Tactics     = $tactics
                        Techniques  = $techs
                        SourcePath  = $full
                    })
                }
            }
        }
        else {
            $qBody = (($lines | Where-Object { -not $_.Trim().StartsWith('//') }) -join "`n").Trim()
            if ($qBody) {
                $out.Add([PSCustomObject]@{
                    PSTypeName  = 'Drover.HuntingQuery'
                    Id          = ''
                    DisplayName = $baseName
                    Category    = 'Hunting Queries'
                    Description = $desc
                    Query       = $qBody
                    Tactics     = $tactics
                    Techniques  = $techs
                    SourcePath  = $full
                })
            }
        }
    }
    else {
        $doc = ConvertFrom-DroverYaml $text
        $q = [string](Get-DroverDictValue $doc @('query') '')
        if (-not [string]::IsNullOrWhiteSpace($q)) {
            $out.Add([PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = [string](Get-DroverDictValue $doc @('id') '')
                DisplayName = [string](Get-DroverDictValue $doc @('displayName', 'name') [System.IO.Path]::GetFileNameWithoutExtension($full))
                Category    = 'Hunting Queries'
                Description = [string](Get-DroverDictValue $doc @('description') '')
                Query       = $q.TrimEnd()
                Tactics     = ConvertTo-DroverStringList (Get-DroverDictValue $doc @('tactics'))
                Techniques  = ConvertTo-DroverStringList (Get-DroverDictValue $doc @('techniques', 'relevantTechniques'))
                SourcePath  = $full
            })
        }
    }
    return ,$out.ToArray()
}

function Load-DroverWatchlistFromFile {
    param([hashtable]$Config, [string]$ResolvedPath)
    $rawCsv = [System.IO.File]::ReadAllText($ResolvedPath)
    $rows = @(Import-Csv -LiteralPath $ResolvedPath)
    $items = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($row in $rows) {
        $dict = [ordered]@{}
        foreach ($p in $row.PSObject.Properties) { $dict[$p.Name] = $p.Value }
        $items.Add($dict)
    }
    $alias = [string](Get-DroverDictValue $Config @('alias') '')
    [PSCustomObject]@{
        PSTypeName     = 'Drover.Watchlist'
        Alias          = $alias
        DisplayName    = [string](Get-DroverDictValue $Config @('displayName') $alias)
        Description    = [string](Get-DroverDictValue $Config @('description') '')
        ItemsSearchKey = [string](Get-DroverDictValue $Config @('itemsSearchKey') '')
        Provider       = [string](Get-DroverDictValue $Config @('provider') 'Drover')
        Labels         = ConvertTo-DroverStringList (Get-DroverDictValue $Config @('labels'))
        Items          = $items.ToArray()
        RawCsvContent  = $rawCsv
        SourcePath     = $ResolvedPath
    }
}

function Load-DroverAutomationRuleFromFile {
    param([string]$FilePath)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $text = [System.IO.File]::ReadAllText($full)
    $doc = if ($full.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)) { $text | ConvertFrom-Json -AsHashtable -Depth 30 } else { ConvertFrom-DroverYaml $text }
    [PSCustomObject]@{
        PSTypeName   = 'Drover.AutomationRule'
        Id           = [string](Get-DroverDictValue $doc @('id') '')
        DisplayName  = [string](Get-DroverDictValue $doc @('displayName', 'name') [System.IO.Path]::GetFileNameWithoutExtension($full))
        Order        = [int](Get-DroverDictValue $doc @('order') 1)
        Enabled      = [bool](Get-DroverDictValue $doc @('enabled') $true)
        TriggersOn   = [string](Get-DroverDictValue $doc @('triggersOn') 'Incidents')
        TriggersWhen = [string](Get-DroverDictValue $doc @('triggersWhen') 'Created')
        Conditions   = @(Get-DroverDictValue $doc @('conditions') @())
        Actions      = @(Get-DroverDictValue $doc @('actions') @())
        SourcePath   = $full
    }
}

function Load-DroverWorkbookFromFile {
    param([string]$FilePath)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $text = [System.IO.File]::ReadAllText($full)
    $doc = $text | ConvertFrom-Json -AsHashtable -Depth 40
    $props = Get-DroverDictValue $doc @('properties')
    if ($props -is [System.Collections.IDictionary] -and $props.Contains('serializedData')) {
        $sd = if ($props['serializedData'] -is [string]) { $props['serializedData'] } else { $props['serializedData'] | ConvertTo-Json -Depth 40 -Compress }
        return [PSCustomObject]@{
            PSTypeName     = 'Drover.Workbook'
            Id             = [string](Get-DroverDictValue $doc @('name', 'id') '')
            DisplayName    = [string](Get-DroverDictValue $props @('displayName') [System.IO.Path]::GetFileNameWithoutExtension($full))
            Category       = [string](Get-DroverDictValue $props @('category') 'sentinel')
            Version        = [string](Get-DroverDictValue $props @('version') 'Notebook/1.0')
            SerializedData = $sd
            Tags           = if ($doc['tags'] -is [System.Collections.IDictionary]) { $doc['tags'] } else { @{} }
            SourcePath     = $full
        }
    }
    [PSCustomObject]@{
        PSTypeName     = 'Drover.Workbook'
        Id             = ''
        DisplayName    = [System.IO.Path]::GetFileNameWithoutExtension($full)
        Category       = 'sentinel'
        Version        = 'Notebook/1.0'
        SerializedData = $text
        Tags           = @{}
        SourcePath     = $full
    }
}

function Load-DroverParserFromFile {
    param([string]$FilePath)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $text = [System.IO.File]::ReadAllText($full)
    if ($full.EndsWith('.kql', [StringComparison]::OrdinalIgnoreCase)) {
        $lines = ($text -replace "`r`n", "`n" -replace "`r", "`n").Split("`n")
        $name = [System.IO.Path]::GetFileNameWithoutExtension($full)
        $alias = $name; $desc = ''; $funcParams = $null
        foreach ($l in $lines) {
            $t = $l.Trim()
            if ($t -match '^//\s*name\s*:\s*(.+)$') { $name = $Matches[1].Trim() }
            elseif ($t -match '^//\s*alias\s*:\s*(.+)$') { $alias = $Matches[1].Trim() }
            elseif ($t -match '^//\s*description\s*:\s*(.+)$') { $desc = $Matches[1].Trim() }
            elseif ($t -match '^//\s*parameters\s*:\s*(.+)$') { $funcParams = $Matches[1].Trim() }
        }
        $q = (($lines | Where-Object { -not $_.Trim().StartsWith('//') }) -join "`n").Trim()
        return [PSCustomObject]@{
            PSTypeName         = 'Drover.KqlParser'
            Id                 = ''
            DisplayName        = $name
            FunctionAlias      = $alias
            FunctionParameters = $funcParams
            Category           = 'Parsers'
            Description        = $desc
            Query              = $q
            SourcePath         = $full
        }
    }
    $doc = ConvertFrom-DroverYaml $text
    $alias = [string](Get-DroverDictValue $doc @('functionAlias', 'alias', 'name') [System.IO.Path]::GetFileNameWithoutExtension($full))
    [PSCustomObject]@{
        PSTypeName         = 'Drover.KqlParser'
        Id                 = [string](Get-DroverDictValue $doc @('id') '')
        DisplayName        = [string](Get-DroverDictValue $doc @('displayName', 'name') $alias)
        FunctionAlias      = $alias
        FunctionParameters = [string](Get-DroverDictValue $doc @('functionParameters') $null)
        Category           = [string](Get-DroverDictValue $doc @('category') 'Parsers')
        Description        = [string](Get-DroverDictValue $doc @('description') '')
        Query              = [string](Get-DroverDictValue $doc @('query') '')
        SourcePath         = $full
    }
}

function Load-DroverManifest {
    param([string]$ManifestPath)
    $full = [System.IO.Path]::GetFullPath($ManifestPath)
    if (-not (Test-Path -LiteralPath $full)) { throw "Drover manifest not found: '$full'." }
    $raw = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($full))
    if (-not ($raw -is [System.Collections.IDictionary])) { throw "Failed to parse Drover manifest '$full'." }
    return $raw
}

function Invoke-DroverRuleDiscovery {
    param(
        [string]$RootDirectory,
        [string]$ManifestPath = $null
    )

    $fullRoot = [System.IO.Path]::GetFullPath($RootDirectory)
    if (-not (Test-Path -LiteralPath $fullRoot -PathType Container)) { throw "Directory not found: '$fullRoot'." }

    $fullManifest = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) { [System.IO.Path]::GetFullPath($ManifestPath) } else { $null }
    $relBase = if ($fullManifest) { [System.IO.Path]::GetDirectoryName($fullManifest) } else { $fullRoot }

    $covered = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($fullManifest -and (Test-Path -LiteralPath $fullManifest)) {
        $manifest = Load-DroverManifest $fullManifest
        foreach ($entry in (ConvertTo-DroverStringList (Get-DroverDictValue $manifest @('analyticRules')))) {
            foreach ($f in (Resolve-DroverFiles -BaseDir $relBase -Patterns @($entry) -Extensions @('.yaml', '.yml', '.json'))) {
                [void]$covered.Add([System.IO.Path]::GetFullPath($f))
            }
        }
    }

    $ignoredDirs = @('.git', '.github', '.azuredevops', '.vs', '.vscode', '.idea', 'bin', 'obj', 'node_modules')
    $markerKeys = @('severity', 'queryFrequency', 'queryPeriod', 'triggerOperator', 'triggerThreshold', 'suppressionDuration', 'suppressionEnabled', 'alertRuleTemplateName', 'eventGroupingSettings', 'eventGroupingAggregationKind', 'incidentConfiguration', 'productFilter')
    $pipelineKeys = @('stages', 'jobs', 'steps', 'pool', 'on', 'pr', 'trigger')
    $validKinds = @('Scheduled', 'NRT', 'Fusion', 'MicrosoftSecurityIncidentCreation', 'AlertRuleTemplate')

    $byFolder = [ordered]@{}
    $skipped = [System.Collections.Generic.List[string]]::new()

    foreach ($file in (Get-ChildItem -LiteralPath $fullRoot -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)) {
        $ext = $file.Extension.ToLowerInvariant()
        if ($ext -notin '.yaml', '.yml') { continue }
        $relPath = [System.IO.Path]::GetRelativePath($fullRoot, $file.FullName).Replace('\', '/')
        $segs = $relPath.Split('/')
        if ($segs | Where-Object { $ignoredDirs -contains $_ }) { continue }

        $doc = $null
        try { $doc = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($file.FullName)) } catch { $skipped.Add($relPath); continue }
        if (-not ($doc -is [System.Collections.IDictionary]) -or $doc.Count -eq 0) { $skipped.Add($relPath); continue }

        $keys = @($doc.Keys | ForEach-Object { [string]$_ })
        # Exclude manifests, Sigma, overlays, pipelines, automation rules, parsers
        if (@($keys | Where-Object { $_ -ieq 'apiVersion' -or $_ -ieq 'detection' -or $_ -ieq 'logsource' -or $_ -ieq 'rules' -or $_ -ieq 'triggersOn' -or $_ -ieq 'functionAlias' }).Count -gt 0) { $skipped.Add($relPath); continue }
        if (@($keys | Where-Object { $pipelineKeys -contains $_ }).Count -ge 2) { $skipped.Add($relPath); continue }

        $kind = [string](Get-DroverDictValue $doc @('kind') '')
        $hasMarker = @($keys | Where-Object { $markerKeys -contains $_ }).Count -gt 0 -or ($validKinds -contains $kind)
        if (-not $hasMarker) { $skipped.Add($relPath); continue }

        $rules = Load-DroverAnalyticRulesFromFile -FilePath $file.FullName
        if ($rules.Count -eq 0) { $skipped.Add($relPath); continue }

        $r = $rules[0]
        $folder = [System.IO.Path]::GetDirectoryName($file.FullName)
        $relFolder = [System.IO.Path]::GetRelativePath($relBase, $folder).Replace('\', '/')
        if ($relFolder -eq '.') { $relFolder = '.' } elseif (-not $relFolder.StartsWith('.')) { $relFolder = "./$relFolder" }

        if (-not $byFolder.Contains($folder)) {
            $byFolder[$folder] = [PSCustomObject]@{
                FolderPath     = $folder
                RelativeFolder = $relFolder
                Rules          = [System.Collections.Generic.List[object]]::new()
                AlreadyCovered = $true
            }
        }
        $isCov = $covered.Contains([System.IO.Path]::GetFullPath($file.FullName))
        if (-not $isCov) { $byFolder[$folder].AlreadyCovered = $false }
        $byFolder[$folder].Rules.Add([PSCustomObject]@{
            FilePath       = $file.FullName
            RelativePath   = $relPath
            FolderPath     = $folder
            RelativeFolder = $relFolder
            RuleId         = Resolve-DroverRuleId $r
            DisplayName    = $r.DisplayName
            Kind           = $r.Kind
            AlreadyCovered = $isCov
        })
    }

    $folders = @($byFolder.Values | ForEach-Object {
        [PSCustomObject]@{
            FolderPath     = $_.FolderPath
            RelativeFolder = $_.RelativeFolder
            Rules          = $_.Rules.ToArray()
            AlreadyCovered = $_.AlreadyCovered
        }
    })

    $total = ($folders | ForEach-Object { $_.Rules.Count } | Measure-Object -Sum).Sum
    [PSCustomObject]@{
        PSTypeName      = 'Drover.RuleDiscoveryResult'
        RootDirectory   = $fullRoot
        ManifestPath    = $fullManifest
        Folders         = $folders
        AddedEntries    = @()
        SkippedFiles    = $skipped.ToArray()
        ManifestWritten = $false
        TotalRules      = [int]($total ?? 0)
    }
}

function Invoke-DroverRuleDiscoveryAndAdd {
    param(
        [string]$RootDirectory,
        [string]$ManifestPath,
        [bool]$DryRun = $false,
        [string]$BundleName = $null
    )
    $fullManifest = [System.IO.Path]::GetFullPath($ManifestPath)
    $res = Invoke-DroverRuleDiscovery -RootDirectory $RootDirectory -ManifestPath $fullManifest
    $toAdd = @($res.Folders | Where-Object { -not $_.AlreadyCovered } | ForEach-Object { $_.RelativeFolder })
    $written = $false

    if ($toAdd.Count -gt 0 -and -not $DryRun) {
        if (Test-Path -LiteralPath $fullManifest) {
            $manifest = Load-DroverManifest $fullManifest
            $existing = [System.Collections.Generic.List[string]]::new()
            foreach ($e in (ConvertTo-DroverStringList (Get-DroverDictValue $manifest @('analyticRules')))) { $existing.Add($e) }
            foreach ($a in $toAdd) { if (-not ($existing -contains $a)) { $existing.Add($a) } }
            $manifest['analyticRules'] = $existing.ToArray()
            Write-DroverFileEnsuringDir -Path $fullManifest -Content (ConvertTo-DroverYaml $manifest) | Out-Null
        }
        else {
            $name = if (-not [string]::IsNullOrWhiteSpace($BundleName)) { $BundleName } else { [System.IO.Path]::GetFileName([System.IO.Path]::GetFullPath($RootDirectory)) }
            $manifest = [ordered]@{
                apiVersion    = 'drover/v1'
                name          = $name
                analyticRules = $toAdd
            }
            Write-DroverFileEnsuringDir -Path $fullManifest -Content (ConvertTo-DroverYaml $manifest) | Out-Null
        }
        $written = $true
    }

    return [PSCustomObject]@{
        PSTypeName      = 'Drover.RuleDiscoveryResult'
        RootDirectory   = $res.RootDirectory
        ManifestPath    = $fullManifest
        Folders         = $res.Folders
        AddedEntries    = $toAdd
        SkippedFiles    = $res.SkippedFiles
        ManifestWritten = $written
        TotalRules      = $res.TotalRules
    }
}
