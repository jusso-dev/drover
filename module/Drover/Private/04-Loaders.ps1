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
            $parts = Split-DroverYamlFlow $inner -Expression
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
        if ($expr -match '^replace\((.+)\)$') {
            $values = @(Split-DroverYamlFlow $Matches[1] -Expression | ForEach-Object { $a = $_.Trim(); if ($a.StartsWith("'") -and $a.EndsWith("'") -and $a.Length -ge 2) { $a.Substring(1, $a.Length - 2).Replace("''", "'") } else { [string](Resolve-DroverArmValue -Value "[$a]" -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)) } })
            if ($values.Count -ne 3 -or $values[1] -eq '') { return $Value }
            return $values[0].Replace($values[1], $values[2])
        }
        if ($expr -match '^trim\((.+)\)$') {
            $inner = $Matches[1].Trim()
            return $(if ($inner.StartsWith("'") -and $inner.EndsWith("'")) { $inner.Substring(1, $inner.Length - 2) } else { [string](Resolve-DroverArmValue -Value "[$inner]" -Parameters $Parameters -Variables $Variables -Depth ($Depth + 1)) }).Trim()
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

function Get-DroverArmId {
    <#
    The ID in the name of a resource from an ARM template, or nothing when the name is a formula such as [newGuid()], which only
    Azure Resource Manager can work out. FormerId is what earlier releases of this module made of a formula: often the same for
    many files.
    #>
    param([string]$Name)
    $leaf = if ($Name.Contains('/')) { $Name.Split('/')[-1] } else { $Name }
    if ($Name -match '\[.*\]\s*$') { return @{ Id = ''; FormerId = $leaf } }
    return @{ Id = $leaf; FormerId = '' }
}

function Add-DroverFormerArmId {
    <# Remembers the names under which earlier releases may have deployed an item whose ID is a formula. Many items can share them. #>
    param([object]$Item, [string]$FormerId, [string]$Seed)
    if ($FormerId) { $Item | Add-Member -MemberType NoteProperty -Name 'SharedFormerIds' -Value @(if ($Seed) { (Get-DroverDeterministicGuid "${Seed}:$FormerId").ToString('D') }; $FormerId) }
    return $Item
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

    $armId = Get-DroverArmId ([string](Get-DroverDictValue $resolved @('name') ''))
    $kind = [string](Get-DroverDictValue $resolved @('kind') 'Scheduled')
    if ($kind -ieq 'NearRealTime') { $kind = 'NRT' }
    $displayName = [string](Get-DroverDictValue $props @('displayName', 'name') '')
    $enabledVal = Get-DroverDictValue $props @('enabled')
    # An ARM expression that could not be resolved is not a value to refuse
    $enabled = if (([string]$enabledVal).TrimStart().StartsWith('[')) { $DefaultEnabled } else { Read-DroverFlag $enabledVal 'enabled' $DefaultEnabled }

    $evGrp = Get-DroverDictValue $props @('eventGroupingSettings')
    $aggKind = [string](Get-DroverCoalesce (Get-DroverDictValue $evGrp @('aggregationKind')) (Get-DroverDictValue $props @('eventGroupingAggregationKind') 'SingleAlert'))
    $incCfg = Get-DroverDictValue $props @('incidentConfiguration')
    # A live rule keeps settings that are newer than this version of Drover
    $details = Get-DroverDictValue $props @('alertDetailsOverride')
    if ($SourcePath) { $details = ConvertTo-DroverAlertDetails $details }

    $rule = New-DroverAnalyticRuleObject `
        -Id $armId.Id `
        -DisplayName $displayName `
        -Description ([string](Get-DroverDictValue $props @('description') '')) `
        -Kind $kind `
        -Severity ([string](Get-DroverDictValue $props @('severity') 'Medium')) `
        -Enabled $enabled `
        -Query ([string](Get-DroverDictValue $props @('query') '')) `
        -QueryFrequency (ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $props @('queryFrequency') 'PT1H')) 'PT1H') `
        -QueryPeriod (ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $props @('queryPeriod') 'PT1H')) 'PT1H') `
        -TriggerOperator ([string](Get-DroverDictValue $props @('triggerOperator') 'GreaterThan')) `
        -TriggerThreshold ([int](Get-DroverDictValue $props @('triggerThreshold') 0)) `
        -SuppressionEnabled (ConvertTo-DroverBool (Get-DroverDictValue $props @('suppressionEnabled')) $false) `
        -SuppressionDuration (ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $props @('suppressionDuration') 'PT5H')) 'PT5H') `
        -EventGroupingAggregationKind $aggKind `
        -Tactics (ConvertTo-DroverStringList (Get-DroverDictValue $props @('tactics'))) `
        -Techniques @((ConvertTo-DroverStringList (Get-DroverDictValue $props @('relevantTechniques'))) + (ConvertTo-DroverStringList (Get-DroverDictValue $props @('techniques'))) | Select-Object -Unique) `
        -SubTechniques (ConvertTo-DroverStringList (Get-DroverDictValue $props @('subTechniques'))) `
        -EntityMappings (Get-DroverDictList $props @('entityMappings')) `
        -CustomDetails $(if ($props['customDetails'] -is [System.Collections.IDictionary]) { $props['customDetails'] } else { @{} }) `
        -AlertDetailsOverride $details `
        -IncidentConfiguration $incCfg `
        -ProductFilter ([string](Get-DroverDictValue $props @('productFilter') $null)) `
        -SeveritiesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('severitiesFilter'))) `
        -DisplayNamesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('displayNamesFilter'))) `
        -DisplayNamesExcludeFilter (ConvertTo-DroverStringList (Get-DroverDictValue $props @('displayNamesExcludeFilter'))) `
        -AlertRuleTemplateName ([string](Get-DroverDictValue $props @('alertRuleTemplateName') $null)) `
        -TemplateVersion ([string](Get-DroverDictValue $props @('templateVersion', 'version') $null)) `
        -SourceFormat 'ArmJson' `
        -SourcePath $SourcePath
    # A live rule can have settings that are newer than this version of Drover, and those are no mistake
    $ignored = @(if ($SourcePath) { Get-DroverIgnoredSettings $props })
    if ($ignored.Count -gt 0) { $rule | Add-Member -NotePropertyName 'IgnoredSettings' -NotePropertyValue $ignored }
    return Add-DroverFormerArmId $rule $armId.FormerId 'analytic-rule'
}

$script:DroverRuleKindNames = @('Scheduled', 'NRT', 'NearRealTime', 'Fusion', 'ThreatIntelligence', 'MicrosoftSecurityIncidentCreation', 'MLBehaviorAnalytics')

function Test-DroverRuleContent {
    <#
    Tells a rule from a hunting query or a parser, which have a name and a query too and would raise alerts as a rule. A rule's kind or a
    schedule decides first: leaving out a real rule could delete it. Many published hunting queries only say what they are by their
    folder. The CLI has the same function.
    #>
    param([System.Collections.IDictionary]$Settings, [string]$Kind, [string]$Type, [string]$Path, [switch]$MisspeltQuery)
    $keys = @($Settings.Keys) + @(if ($MisspeltQuery) { 'query' })
    if ($keys -contains 'functionAlias' -or $Type -like '*savedSearches*') { return $false }
    if ($Kind.Trim() -in $script:DroverRuleKindNames) { return $true }
    foreach ($k in 'queryFrequency', 'queryPeriod', 'triggerOperator', 'triggerThreshold') { if ($keys -contains $k) { return $true } }
    if ($Kind.Trim() -like 'hunting*' -or ([string](Get-DroverDictValue $Settings @('category') '')).Trim() -ieq 'Hunting Queries') { return $false }
    if (-not $Path -or $keys -notcontains 'query') { return $true }
    return -not (Test-DroverHuntingFolder $Path)
}

$script:DroverRuleOnlySettings = @(
    'queryFrequency', 'queryPeriod', 'triggerOperator', 'triggerThreshold', 'suppressionDuration', 'suppressionEnabled', 'eventGroupingSettings',
    'eventGroupingAggregationKind', 'incidentConfiguration', 'alertDetailsOverride', 'productFilter', 'alertRuleTemplateName'
)

function Test-DroverMisspeltQuery {
    <# Whether one of the names is nearly 'query'. Data files can have many rows, so names of another length are not compared. #>
    param([string[]]$Keys)
    $near = @($Keys | Where-Object { $_.Length -ge 4 -and $_.Length -le 6 })
    return $near.Count -gt 0 -and @(Get-DroverMisspeltKeys -Type 'HuntingQuery' -Keys $near | Where-Object { $_.Meant -eq 'query' }).Count -gt 0
}

function Test-DroverAttackNames {
    <# Tactics or techniques as rules and hunting queries have them. In other files about ATT&CK, such as Navigator layers, they are objects. #>
    param([System.Collections.IDictionary]$Settings)
    foreach ($k in 'tactics', 'techniques', 'relevantTechniques') {
        $names = @(Get-DroverDictList $Settings @($k) | ForEach-Object { $_ })
        if ($names.Count -gt 0 -and @($names | Where-Object { $_ -isnot [string] }).Count -eq 0) { return $true }
    }
    return $false
}

function Test-DroverHuntingFolder {
    <# The nearest folder that says what it holds counts, so rules in a repository for hunting stay rules #>
    param([string]$Path)
    $folders = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Path)).Split([char[]]'\/')
    for ($i = $folders.Count - 1; $i -ge 0; $i--) {
        if ($folders[$i] -match '^hunting[ _-]?quer(y|ies)$') { return $true }
        if ($folders[$i] -match '^(analytic[ _-]?)?(rules?|detections?)$') { return $false }
    }
    return $false
}

function Get-DroverJsonEntryKind {
    <#
    'Rule', 'Unclear' or 'Other' for an object in a JSON file that says so only by its settings. A rule whose query is missing or misspelt is
    still a rule, so validation stops it. Data can have an ID and a severity too, such as exported incidents: that is unclear, so it is left
    out, and what is deployed stays. The CLI has the same function, and tests/shared/json-entries.json holds both to the same answers.
    #>
    param([System.Collections.IDictionary]$Entry, [string]$Path)
    $props = Get-DroverDictValue $Entry @('properties')
    if ($props -isnot [System.Collections.IDictionary]) { $props = $Entry }
    $kind = ([string](Get-DroverCoalesce (Get-DroverDictValue $Entry @('kind')) (Get-DroverDictValue $props @('kind') ''))).Trim()
    $type = [string](Get-DroverDictValue $Entry @('type') '')
    $keys = @($props.Keys | ForEach-Object { [string]$_ })
    $misspelt = $keys -notcontains 'query' -and (Test-DroverMisspeltQuery $keys)
    if (-not (Test-DroverRuleContent -Settings $props -Kind $kind -Type $type -Path $Path -MisspeltQuery:$misspelt)) { return 'Other' }
    if ($type.TrimEnd() -like '*/actions') { return 'Other' } # The playbook a rule starts
    if ($kind -in $script:DroverRuleKindNames -or $type -like '*alertRule*') { return 'Rule' }
    foreach ($k in @('query') + $script:DroverRuleOnlySettings) { if ($keys -contains $k) { return 'Rule' } }
    if ($misspelt) { return 'Rule' }
    if (Test-DroverHuntingFolder $Path) { return 'Other' } # A hunting query that lost its query
    $severity = $keys -contains 'severity'
    if ($severity -and $keys -contains 'displayName') { return 'Rule' }
    # Settings rules have, and other content too
    $signs = $severity -or @($keys | Where-Object { $_ -in 'entityMappings', 'customDetails' }).Count -gt 0 -or (Test-DroverAttackNames $props)
    if ($signs -and @(@($Entry.Keys) + $keys | Where-Object { $_ -in 'id', 'name', 'displayName' }).Count -gt 0) { return 'Unclear' }
    return 'Other'
}

function Get-DroverFileNames {
    <# What stands after id, name and displayName in a file, whatever its format and also when it is damaged #>
    param([string]$Path)
    try { $text = [System.IO.File]::ReadAllText($Path) } catch { return }
    foreach ($m in [regex]::Matches($text, '(?mi)(?:^[ \t\-/]*|[{,]\s*)["'']?(?<key>id|name|displayName)["'']?\s*:[ \t]*(?:"(?<double>(?:[^"\\\r\n]|\\.)*)"|''(?<single>(?:[^''\r\n]|'''')*)''|(?<plain>[^"''\s\r\n][^\r\n]*?)(?=[ \t]+\#|[ \t]*\r?$))')) {
        $value = if ($m.Groups['double'].Success) { $m.Groups['double'].Value.Replace('\"', '"').Replace('\\', '\') } elseif ($m.Groups['single'].Success) { $m.Groups['single'].Value.Replace("''", "'") } else { $m.Groups['plain'].Value }
        $value = $value.Trim()
        if ($value) { [PSCustomObject]@{ Key = $m.Groups['key'].Value; Value = $value } }
    }
}

function Get-DroverFileRuleIds {
    <#
    The IDs of the rules a file seems to hold that cannot be read as YAML or JSON. It rather gives too many: they are only used to leave
    out the switched-off copies in a solution package.
    #>
    param([string]$Path)
    foreach ($n in (Get-DroverFileNames $Path)) {
        Resolve-DroverRuleId ([PSCustomObject]@{ Id = $n.Value; DisplayName = '' })
        if ($n.Key -ne 'id') { Resolve-DroverRuleId ([PSCustomObject]@{ Id = ''; DisplayName = $n.Value }) }
    }
}

function Get-DroverNonAnalyticYamlDiagnostic {
    param(
        [System.Collections.IDictionary]$Doc,
        [string]$FilePath
    )

    $keys = [System.Collections.Generic.List[string]]::new()
    $keySet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $Doc.Keys) {
        $ks = [string]$k
        $keys.Add($ks)
        [void]$keySet.Add($ks)
    }
    $keyPreview = if ($keys.Count -gt 8) { (($keys[0..7]) -join ', ') + ", ... ($($keys.Count) total)" } else { $keys -join ', ' }

    $hasQuery    = $keySet.Contains('query')
    $hasSeverity = $keySet.Contains('severity')
    $hasKind     = $keySet.Contains('kind')

    # 1. Drover bundle manifest
    $apiVer = [string](Get-DroverDictValue $Doc @('apiVersion') '')
    if ($apiVer -match '^drover/' -or ((-not $hasQuery) -and ($keySet.Contains('analyticRules') -or $keySet.Contains('contentHub') -or $keySet.Contains('watchlists')))) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-010'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a Drover bundle manifest (keys: $keyPreview), not a Sentinel analytic rule. Use 'Import-DroverBundle -ManifestPath `"$FilePath`"' instead."
        }
    }

    # 2. Sigma rule
    if ($keySet.Contains('logsource') -and $keySet.Contains('detection')) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-011'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a Sigma detection rule (detected 'logsource' and 'detection' keys), not a native Microsoft Sentinel analytic rule. Convert it first with 'ConvertFrom-SigmaRule -Path `"$FilePath`" | Import-DroverAnalyticRule'."
        }
    }

    # 3. Sentinel automation rule
    if (($keySet.Contains('triggersOn') -or $keySet.Contains('triggersWhen')) -and $keySet.Contains('actions')) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-012'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a Sentinel automation rule (keys: $keyPreview), not an analytic rule. Use 'Import-DroverAutomationRule -Path `"$FilePath`"' instead."
        }
    }

    # 4. KQL parser
    $parserKey = @('functionAlias', 'functionName', 'functionQuery', 'parserName', 'parserQuery') | Where-Object { $keySet.Contains($_) } | Select-Object -First 1 -Wait
    if ($parserKey) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-013'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a KQL parser definition (detected '$parserKey'), not an analytic rule. Use 'Import-DroverParser -Path `"$FilePath`"' instead."
        }
    }

    # 5. Drover tuning overlay
    if ($keySet.Contains('rules') -and -not $hasQuery -and -not $hasKind -and -not $hasSeverity) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-014'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a Drover tuning overlay (detected 'rules' key without analytic rule fields), not an analytic rule."
        }
    }

    # 6. CI/CD pipeline / workflow YAML
    $pipelineKeys = @('stages', 'jobs', 'steps', 'pool', 'on', 'pr', 'trigger')
    $matchedPipeline = @($pipelineKeys | Where-Object { $keySet.Contains($_) })
    if ($matchedPipeline.Count -ge 2 -and -not $hasQuery -and -not $hasSeverity -and -not $hasKind) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-015'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File appears to be a CI/CD pipeline or workflow YAML (detected keys: $($matchedPipeline -join ', ')), not a Sentinel analytic rule."
        }
    }

    # 7. Sentinel hunting query YAML
    if (-not (Test-DroverRuleContent -Settings $Doc -Kind ([string](Get-DroverDictValue $Doc @('kind') '')) -Path $FilePath)) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-016'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "File is a Sentinel hunting query, by its category, its kind or its folder, and not an analytic rule. Use 'Import-DroverHuntingQuery -Path `"$FilePath`"' instead. To make it a rule, give it a rule's kind, such as Scheduled."
        }
    }

    # 8. Unrecognized YAML schema (no analytic rule fields at all)
    $analyticKeys = @(
        'query', 'kind', 'severity', 'queryFrequency', 'queryPeriod', 'triggerOperator', 'triggerThreshold',
        'productFilter', 'alertRuleTemplateName', 'entityMappings', 'incidentConfiguration',
        'suppressionDuration', 'suppressionEnabled', 'eventGroupingSettings', 'eventGroupingAggregationKind',
        'displayName', 'name'
    )
    $hasAnyAnalyticKey = $false
    foreach ($ak in $analyticKeys) {
        if ($keySet.Contains($ak)) { $hasAnyAnalyticKey = $true; break }
    }
    if (-not $hasAnyAnalyticKey) {
        return [PSCustomObject]@{
            Code    = 'DR-YAML-017'
            ErrorId = 'YamlNotAnalyticRule'
            Message = "YAML mapping does not match the Microsoft Sentinel analytic rule schema (top-level keys: $keyPreview). Expected analytic rule properties such as 'name'/'displayName', 'kind', 'severity', and 'query'."
        }
    }

    return $null
}

function ConvertFrom-DroverYamlAnalyticRuleDoc {
    param(
        [System.Collections.IDictionary]$Doc,
        [string]$FilePath,
        [scriptblock]$OnWarning = $null,
        [scriptblock]$OnError = $null
    )

    $nonAnalytic = Get-DroverNonAnalyticYamlDiagnostic -Doc $Doc -FilePath $FilePath
    if ($nonAnalytic) {
        if ($OnError) {
            & $OnError $nonAnalytic.ErrorId ([System.IO.Path]::GetFileName($FilePath)) "[$($nonAnalytic.Code)] $($nonAnalytic.Message)" $FilePath
        }
        elseif ($OnWarning) {
            & $OnWarning "Skipped non-analytic YAML '$FilePath': $($nonAnalytic.Message)"
        }
        return $null
    }

    $fieldErrors = [System.Collections.Generic.List[string]]::new()

    $rawName = Get-DroverDictValue $Doc @('displayName', 'name')
    $name = if ($null -ne $rawName) { ([string]$rawName).Trim() } else { '' }
    $label = if (-not [string]::IsNullOrWhiteSpace($name)) { $name } else { [System.IO.Path]::GetFileName($FilePath) }

    $rawKind = Get-DroverDictValue $Doc @('kind')
    $kindStr = if ($null -ne $rawKind -and -not [string]::IsNullOrWhiteSpace([string]$rawKind)) { ([string]$rawKind).Trim() } else { 'Scheduled' }
    $kind = switch ($kindStr.ToLowerInvariant()) {
        'scheduled'                         { 'Scheduled' }
        'nrt'                               { 'NRT' }
        'nearrealtime'                      { 'NRT' }
        'fusion'                            { 'Fusion' }
        'threatintelligence'                { 'ThreatIntelligence' }
        'microsoftsecurityincidentcreation' { 'MicrosoftSecurityIncidentCreation' }
        'mlbehavioranalytics'               { 'MLBehaviorAnalytics' }
        'alertruletemplate' {
            $fieldErrors.Add("[DR-AR-021] Field 'kind' is 'AlertRuleTemplate' (Sentinel alert rule templates cannot be directly upserted as active alertRules; set 'kind' to 'Scheduled' or 'NRT').")
            $kindStr
        }
        default {
            $fieldErrors.Add("[DR-AR-021] Field 'kind' has unsupported value '$kindStr' (allowed: Scheduled, NRT, Fusion, ThreatIntelligence, MicrosoftSecurityIncidentCreation, MLBehaviorAnalytics).")
            $kindStr
        }
    }

    $queryRaw = Get-DroverDictValue $Doc @('query')
    $query = if ($null -ne $queryRaw) { [string]$queryRaw } else { '' }
    $statusVal = [string](Get-DroverDictValue $Doc @('status') '')
    $descVal = [string](Get-DroverDictValue $Doc @('description') '')

    if (($kind -ieq 'Scheduled' -or $kind -ieq 'NRT') -and [string]::IsNullOrWhiteSpace($query)) {
        $isRetired = ($statusVal -ieq 'Retired') -or ($descVal -match '(?i)\b(retired|deprecated)\b')
        if ($OnError) {
            $qReason = if ($isRetired) {
                "[DR-AR-004] Retired/placeholder $kind analytic rule '$label' has no KQL 'query' field (Microsoft Sentinel requires a non-empty KQL query for $kind rules)."
            } else {
                "[DR-AR-004] Missing required KQL 'query' field for $kind analytic rule '$label' (Microsoft Sentinel requires a non-empty KQL query)."
            }
            $fieldErrors.Add($qReason)
        }
        elseif (@(Get-DroverContentKeyProblems 'AnalyticRule' $FilePath).Count -eq 0) {
            if ($OnWarning) { & $OnWarning "Skipped retired/placeholder analytic rule '$name' in '$FilePath' (no KQL query)." }
            return $null
        }
    }

    # A caller without -OnError (bundles) must not get a rule whose switch could not be read
    $enabled = $true; $suppEnabled = $false
    try { $enabled = Read-DroverFlag (Get-DroverDictValue $Doc @('enabled')) 'enabled' $true } catch { if (-not $OnError) { throw }; $fieldErrors.Add($_.Exception.Message) }
    try { $suppEnabled = Read-DroverFlag (Get-DroverDictValue $Doc @('suppressionEnabled')) 'suppressionEnabled' $false } catch { if (-not $OnError) { throw }; $fieldErrors.Add($_.Exception.Message) }

    # Parse triggerThreshold safely
    $threshold = 0
    $threshRaw = Get-DroverDictValue $Doc @('triggerThreshold')
    if ($null -ne $threshRaw -and -not [string]::IsNullOrWhiteSpace([string]$threshRaw)) {
        $parsedInt = 0
        if ([int]::TryParse(([string]$threshRaw).Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$parsedInt)) {
            if ($parsedInt -lt 0) {
                $fieldErrors.Add("[DR-AR-023] Field 'triggerThreshold' cannot be negative (got $parsedInt).")
            } else {
                $threshold = $parsedInt
            }
        }
        else {
            $fieldErrors.Add("[DR-AR-023] Field 'triggerThreshold' has invalid integer value '$threshRaw' (expected a non-negative integer).")
        }
    }

    # Parse customDetails safely
    $customDetails = @{}
    $cdRaw = Get-DroverDictValue $Doc @('customDetails')
    if ($null -ne $cdRaw) {
        if ($cdRaw -is [System.Collections.IDictionary]) {
            $customDetails = $cdRaw
        }
        else {
            $fieldErrors.Add("[DR-AR-024] Field 'customDetails' must be a key-value mapping (YAML object), got '$($cdRaw.GetType().Name)'.")
        }
    }

    # Parse entityMappings safely (avoiding @($null) bug when entityMappings: is empty/null)
    $entityMappings = [System.Collections.Generic.List[object]]::new()
    $emRaw = Get-DroverDictValue $Doc @('entityMappings')
    if ($null -ne $emRaw) {
        if ($emRaw -is [string] -or $emRaw -is [System.Collections.IDictionary]) {
            $fieldErrors.Add("[DR-AR-025] Field 'entityMappings' must be a YAML sequence (list) of entity mapping objects, got '$($emRaw.GetType().Name)'.")
        }
        elseif ($emRaw -is [System.Collections.IEnumerable]) {
            foreach ($emItem in $emRaw) {
                if ($null -ne $emItem) { $entityMappings.Add($emItem) }
            }
        }
    }

    $evGrp = Get-DroverDictValue $Doc @('eventGroupingSettings')
    $agg = [string](Get-DroverCoalesce (Get-DroverDictValue $evGrp @('aggregationKind')) (Get-DroverDictValue $Doc @('eventGroupingAggregationKind') 'SingleAlert'))

    $rawId = Get-DroverDictValue $Doc @('id')
    $idStr = if ($null -ne $rawId) { [string]$rawId } else { '' }
    $rawSev = Get-DroverDictValue $Doc @('severity')
    $sevStr = if ($null -ne $rawSev -and -not [string]::IsNullOrWhiteSpace([string]$rawSev)) { [string]$rawSev } else { 'Medium' }
    $rawFreq = Get-DroverDictValue $Doc @('queryFrequency')
    $freqStr = if ($null -ne $rawFreq -and -not [string]::IsNullOrWhiteSpace([string]$rawFreq)) { ConvertTo-DroverIsoDuration ([string]$rawFreq) ([string]$rawFreq) } else { 'PT1H' }
    $rawPeriod = Get-DroverDictValue $Doc @('queryPeriod')
    $periodStr = if ($null -ne $rawPeriod -and -not [string]::IsNullOrWhiteSpace([string]$rawPeriod)) { ConvertTo-DroverIsoDuration ([string]$rawPeriod) ([string]$rawPeriod) } else { 'PT1H' }
    $rawOp = Get-DroverDictValue $Doc @('triggerOperator')
    $opStr = if ($null -ne $rawOp -and -not [string]::IsNullOrWhiteSpace([string]$rawOp)) { [string]$rawOp } else { 'GreaterThan' }
    $rawSuppDur = Get-DroverDictValue $Doc @('suppressionDuration')
    $suppDurStr = if ($null -ne $rawSuppDur -and -not [string]::IsNullOrWhiteSpace([string]$rawSuppDur)) { ConvertTo-DroverIsoDuration ([string]$rawSuppDur) ([string]$rawSuppDur) } else { 'PT5H' }

    # Merge techniques and relevantTechniques without duplicates
    $mergedTechs = [System.Collections.Generic.List[string]]::new()
    $techSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($t in ((ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('relevantTechniques'))) + (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('techniques'))))) {
        if ($techSeen.Add($t)) { $mergedTechs.Add($t) }
    }

    $r = New-DroverAnalyticRuleObject `
        -Id $idStr `
        -DisplayName $name `
        -Description $descVal `
        -Kind $kind `
        -Severity $sevStr `
        -Enabled $enabled `
        -Query $query.TrimEnd() `
        -QueryFrequency $freqStr `
        -QueryPeriod $periodStr `
        -TriggerOperator $opStr `
        -TriggerThreshold $threshold `
        -SuppressionEnabled $suppEnabled `
        -SuppressionDuration $suppDurStr `
        -EventGroupingAggregationKind $agg `
        -Tactics (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('tactics'))) `
        -Techniques $mergedTechs.ToArray() `
        -SubTechniques (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('subTechniques'))) `
        -EntityMappings $entityMappings.ToArray() `
        -CustomDetails $customDetails `
        -AlertDetailsOverride (ConvertTo-DroverAlertDetails (Get-DroverDictValue $Doc @('alertDetailsOverride'))) `
        -IncidentConfiguration (Get-DroverDictValue $Doc @('incidentConfiguration')) `
        -ProductFilter ([string](Get-DroverDictValue $Doc @('productFilter') $null)) `
        -SeveritiesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('severitiesFilter'))) `
        -DisplayNamesFilter (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('displayNamesFilter'))) `
        -DisplayNamesExcludeFilter (ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('displayNamesExcludeFilter'))) `
        -AlertRuleTemplateName ([string](Get-DroverDictValue $Doc @('alertRuleTemplateName') $null)) `
        -TemplateVersion ([string](Get-DroverDictValue $Doc @('templateVersion', 'version') $null)) `
        -SourceFormat 'Yaml' `
        -SourcePath $FilePath
    $ignored = @(Get-DroverIgnoredSettings $Doc)
    if ($ignored.Count -gt 0) { $r | Add-Member -NotePropertyName 'IgnoredSettings' -NotePropertyValue $ignored }

    if ($OnError -and $fieldErrors.Count -gt 0) {
        # Also include schema validation errors so the caller gets every technical reason in one message
        $valReport = New-DroverValidationReport
        Invoke-DroverValidateAnalyticRule -Rule $r -Report $valReport
        foreach ($iss in @($valReport.Issues | Where-Object { $_.Severity -eq 'Error' })) {
            $tag = "[$($iss.Code)]"
            $alreadyHasCode = $false
            foreach ($fe in $fieldErrors) {
                if ($fe.StartsWith($tag, [StringComparison]::OrdinalIgnoreCase)) { $alreadyHasCode = $true; break }
            }
            if (-not $alreadyHasCode) {
                $fieldErrors.Add("[$($iss.Code)] $($iss.Message)")
            }
        }
        $joinedErrs = ($fieldErrors | ForEach-Object { $_.TrimEnd('.') }) -join '; '
        & $OnError 'AnalyticRuleValidationFailed' $label ($joinedErrs + '.') $FilePath
        return $null
    }
    # These values were replaced by a default, so validation cannot see them: a threshold of 0 alerts on every result
    $lost = @($fieldErrors | Where-Object { $_ -match '^\[DR-AR-02[345]\]' } | ForEach-Object { $_.TrimEnd('.') })
    if ($lost.Count -gt 0) { throw (Protect-DroverLogText "$(if ($FilePath) { "'$FilePath': " })$($lost -join '; ').") }

    return $r
}

function Get-DroverArmResources {
    <# The resources of a template, with the parameters and variables they can use. Solution packages keep their content one template deeper. #>
    param([System.Collections.IDictionary]$Template, [hashtable]$Parameters = @{}, [hashtable]$Variables = @{}, [int]$Depth = 0)
    $out = [System.Collections.Generic.List[object]]::new()
    if ($Depth -ge 16) { return , $out.ToArray() }
    $params = $Parameters.Clone(); $vars = $Variables.Clone()
    $own = Get-DroverDictValue $Template @('parameters')
    if ($own -is [System.Collections.IDictionary]) { foreach ($k in $own.Keys) { if ($own[$k] -is [System.Collections.IDictionary] -and $own[$k].Contains('defaultValue')) { $params[$k] = $own[$k]['defaultValue'] } } }
    $own = Get-DroverDictValue $Template @('variables')
    if ($own -is [System.Collections.IDictionary]) { foreach ($k in $own.Keys) { $vars[$k] = $own[$k] } }
    $resources = Get-DroverDictList $Template @('resources')
    foreach ($res in $resources) {
        if ($res -isnot [System.Collections.IDictionary]) { continue }
        $type = [string](Get-DroverDictValue $res @('type') '')
        $out.Add(@{ Resource = $res; Type = $type; Parameters = $params; Variables = $vars; Nested = $Depth -gt 0 })
        if ($type -notlike '*contentTemplates') { continue }
        $inner = Get-DroverDictValue (Get-DroverDictValue $res @('properties')) @('mainTemplate')
        if ($inner -isnot [System.Collections.IDictionary]) { continue }
        $nested = Get-DroverArmResources -Template $inner -Parameters $params -Variables $vars -Depth ($Depth + 1)
        foreach ($n in $nested) { $out.Add($n) }
    }
    return , $out.ToArray()
}

function Load-DroverAnalyticRulesFromFile {
    param(
        [string]$FilePath,
        [scriptblock]$OnWarning = $null,
        [scriptblock]$OnError = $null,
        # Called instead of -OnWarning when the file does not hold any rules at all
        [scriptblock]$OnNothing = $null,
        # Gets the ID of each rule whose own file is here but cannot be used, so its copy in a solution package is not used either
        [scriptblock]$OnUnused = $null,
        # Called instead of -OnWarning when JSON entries are left out that could be rules, so what is deployed must stay
        [scriptblock]$OnLost = $null
    )

    $full = [System.IO.Path]::GetFullPath($FilePath)
    if (-not $OnNothing -and $OnWarning) { $OnNothing = { param($file) & $OnWarning "No analytic rules were found in '$file'." } }
    $fileName = [System.IO.Path]::GetFileName($full)
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    $out = [System.Collections.Generic.List[object]]::new()

    $text = $null
    try {
        $text = [System.IO.File]::ReadAllText($full)
    }
    catch {
        if ($OnError) {
            & $OnError 'AnalyticRuleFileReadFailed' $fileName "[DR-IO-001] Failed to read file ($($_.Exception.GetType().Name): $($_.Exception.Message))." $full
            return ,$out.ToArray()
        }
        throw
    }

    $unclear = 0
    if ($ext -eq '.json') {
        $doc = $null
        try {
            $doc = ConvertFrom-DroverJson $text
        }
        catch {
            if ($OnError) {
                & $OnError 'AnalyticRuleJsonParseFailed' $fileName "[DR-JSON-001] Invalid JSON syntax: $($_.Exception.Message)" $full
                return ,$out.ToArray()
            }
            throw
        }

        if ($doc -is [System.Collections.IList] -or ($doc -is [System.Collections.IDictionary] -and (Get-DroverDictValue $doc @('resources')) -isnot [System.Collections.IEnumerable])) {
            # One rule or a list of them, with or without 'properties' around the settings
            foreach ($one in @($doc)) {
                if ($one -isnot [System.Collections.IDictionary]) { continue }
                $what = Get-DroverJsonEntryKind -Entry $one -Path $full
                $props = Get-DroverDictValue $one @('properties')
                if ($props -isnot [System.Collections.IDictionary]) { $props = $one; $one = @{ name = [string](Get-DroverDictValue $one @('id', 'name') ''); kind = [string](Get-DroverDictValue $one @('kind') 'Scheduled'); properties = $props } }
                if ($what -eq 'Other') { continue }
                if ($what -eq 'Unclear') {
                    $unclear++
                    # Only what it is called: the rest may be data that a rule cannot have. The copy's own ID can be a formula, and then comes from its name
                    $title = [string](Get-DroverCoalesce (Get-DroverDictValue $props @('displayName')) (Get-DroverDictValue $one @('displayName') (Get-DroverDictValue $props @('name') '')))
                    $id = [string](Get-DroverDictValue $props @('id') (Get-DroverArmId ([string](Get-DroverDictValue $one @('name', 'id') ''))).Id)
                    if ($OnUnused) { foreach ($own in $id, '') { & $OnUnused (Resolve-DroverRuleId ([PSCustomObject]@{ Id = $own; DisplayName = $title })) } }
                    continue
                }
                $r = ConvertFrom-DroverArmAnalyticRule -ArmObject $one -SourcePath $full -DefaultEnabled $true
                if ($r) { $out.Add($r) }
            }
        }
        if ($unclear -gt 0) {
            if ($OnLost) { & $OnLost $full } elseif ($OnWarning) { & $OnWarning "Left out $unclear entry(s) in '$full': they have no query, so they may be data." }
            if ($out.Count -eq 0) { return , $out.ToArray() }
        }
        if ($out.Count -eq 0 -and -not ($doc -is [System.Collections.IDictionary])) {
            if (-not $OnError -and $OnNothing) { & $OnNothing $full }
            if ($OnError -and @($doc | Where-Object { $_ -is [System.Collections.IDictionary] }).Count -gt 0) {
                & $OnError 'JsonNotAnalyticRule' $fileName '[DR-JSON-004] No analytic rules were found in the list in this JSON file.' $full
            }
            elseif ($OnError) {
                & $OnError 'InvalidAnalyticRuleJsonStructure' $fileName "[DR-JSON-002] Expected a JSON object at document root, got '$(if ($null -eq $doc) { 'null' } else { $doc.GetType().Name })'." $full
            }
            return ,$out.ToArray()
        }

        if ($out.Count -gt 0) { }
        elseif ((Get-DroverDictValue $doc @('resources')) -is [System.Collections.IEnumerable]) {
            $found = Get-DroverArmResources $doc
            foreach ($f in $found) {
                # Solution packages call them AlertRuleTemplates
                if ($f.Type -notlike '*alertRule*' -or $f.Type -like '*/actions') { continue }
                $r = ConvertFrom-DroverArmAnalyticRule -ArmObject $f.Resource -SourcePath $full -DefaultEnabled $true -Parameters $f.Parameters -Variables $f.Variables
                # Rules are switched off in a package, so a rule's own file comes before it
                if ($r -and $f.Nested) { $r | Add-Member -NotePropertyName 'FromPackage' -NotePropertyValue $true }
                if ($r) { $out.Add($r) }
            }
        }
        elseif ((Get-DroverDictValue $doc @('properties')) -is [System.Collections.IDictionary]) {
            $props = Get-DroverDictValue $doc @('properties')
            if ($null -ne (Get-DroverDictValue $props @('serializedData'))) {
                if (-not $OnError -and $OnNothing) { & $OnNothing $full }
                if ($OnError) {
                    & $OnError 'JsonNotAnalyticRule' $fileName "[DR-JSON-003] File is a Sentinel workbook JSON (detected 'properties.serializedData'), not an analytic rule. Use 'Import-DroverWorkbook' instead." $full
                }
                return ,$out.ToArray()
            }
        }

        if ($out.Count -eq 0 -and $OnError) {
            $topKeys = @($doc.Keys | ForEach-Object { [string]$_ }) -join ', '
            & $OnError 'JsonNotAnalyticRule' $fileName "[DR-JSON-004] No Microsoft.SecurityInsights/alertRules resources found in JSON file (top-level keys: $topKeys)." $full
        }
        elseif ($out.Count -eq 0 -and $OnNothing) { & $OnNothing $full }
    }
    elseif ($ext -eq '.yaml' -or $ext -eq '.yml' -or -not $OnError) {
        # A bundle only gets here with another extension when the manifest names the file itself
        $docs = $null
        if ($OnError) {
            $parseRes = ConvertFrom-DroverYamlDocuments -Yaml $text -CaptureError
            if (-not $parseRes.Succeeded) {
                & $OnError 'AnalyticRuleYamlParseFailed' $fileName "[DR-YAML-001] $($parseRes.ErrorMessage)" $full
                return ,$out.ToArray()
            }
            $docs = $parseRes.Documents
        }
        else {
            $docs = ConvertFrom-DroverYamlDocuments -Yaml $text
        }

        if ($null -eq $docs -or $docs.Count -eq 0) {
            if (-not $OnError -and $OnNothing) { & $OnNothing $full }
            if ($OnError) {
                & $OnError 'EmptyAnalyticRuleYaml' $fileName '[DR-YAML-002] YAML file is empty or contains only comments (no key/value properties found).' $full
            }
            return ,$out.ToArray()
        }

        $notRules = 0; $left = [System.Collections.Generic.List[string]]::new()
        foreach ($doc in $docs) {
            if (-not ($doc -is [System.Collections.IDictionary]) -or $doc.Count -eq 0) {
                $notRules++
                if ($OnError) {
                    $actualType = if ($null -eq $doc) { 'null' } else { $doc.GetType().Name }
                    & $OnError 'InvalidAnalyticRuleYamlStructure' $fileName "[DR-YAML-003] Expected a YAML mapping (key: value object) at document root, got '$actualType'." $full
                }
                continue
            }

            if (-not $OnError -and $OnNothing) {
                $other = Get-DroverNonAnalyticYamlDiagnostic -Doc $doc -FilePath $full
                if ($other) { $notRules++ }
                if ($other -and $other.Code -eq 'DR-YAML-016') { $left.Add([string](Get-DroverDictValue $doc @('displayName', 'name') '(unnamed)')); continue }
            }
            $r = ConvertFrom-DroverYamlAnalyticRuleDoc -Doc $doc -FilePath $full -OnWarning $OnWarning -OnError $OnError
            if ($null -ne $r) { $out.Add($r) }
            elseif ($OnUnused -and -not (Get-DroverNonAnalyticYamlDiagnostic -Doc $doc -FilePath $full)) {
                # The copy's own ID can be a formula, and then comes from its name
                $title = [string](Get-DroverDictValue $doc @('displayName', 'name') '')
                foreach ($own in @([string](Get-DroverDictValue $doc @('id') ''), '')) { & $OnUnused (Resolve-DroverRuleId ([PSCustomObject]@{ Id = $own; DisplayName = $title })) }
            }
        }
        # Next to rules in the same file, a hunting query would go unnoticed
        if ($out.Count -gt 0 -and $OnWarning) { foreach ($name in $left) { & $OnWarning "Skipped '$name' in '$full': it is a hunting query, by its category, its kind or its folder. To make it a rule, give it a rule's kind, such as Scheduled." } }
        if ($out.Count -eq 0 -and $notRules -gt 0 -and -not $OnError -and $OnNothing) { & $OnNothing $full }
    }
    else {
        if ($OnError) {
            & $OnError 'UnsupportedAnalyticRuleFileExtension' $fileName "[DR-IO-002] Unsupported file extension '$ext'. Analytic rule files must be .yaml, .yml, or .json." $full
        }
    }

    return ,$out.ToArray()
}

function Read-DroverKqlFile {
    <#
    Splits a .kql file into the details in the comment lines at the top and the query below them, as the CLI does. Without a
    '// Name:' line, the first line of prose is the name and the rest the description. Comments inside the query stay.
    #>
    param([string]$Text, [string]$FileName)
    $info = @{ Id = ''; Name = $FileName; Description = ''; Author = ''; Tactics = @(); Techniques = @(); Tags = [ordered]@{}; Query = '' }
    $prose = [System.Collections.Generic.List[string]]::new(); $query = [System.Collections.Generic.List[string]]::new()
    $hasName = $false; $hasDescription = $false; $inHeader = $true
    foreach ($line in $Text.Split("`n")) {
        $trimmed = $line.Trim()
        if (-not $inHeader -or -not $trimmed.StartsWith('//')) {
            if ($trimmed) { $inHeader = $false }
            $query.Add($line.TrimEnd("`r"))
            continue
        }
        $body = $trimmed.Substring(2).Trim()
        if ($body -match '^ATT&CK:') {
            $info.Techniques = @(@($info.Techniques) + @([Regex]::Matches($body, '\bT\d{4}(?:\.\d{3})?\b', 'IgnoreCase') | ForEach-Object { $_.Value.ToUpperInvariant() }) | Select-Object -Unique)
        }
        elseif ($body -match '^([A-Za-z0-9_]+)\s*:\s*(.+)$') {
            $key = $Matches[1].ToLowerInvariant(); $value = $Matches[2].Trim()
            $list = @($value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($key -eq 'id') { $info.Id = $value }
            elseif ($key -in 'name', 'title', 'displayname') { $info.Name = $value; $hasName = $true }
            elseif ($key -eq 'description') { $info.Description = $value; $hasDescription = $true }
            elseif ($key -eq 'author') { $info.Author = $value }
            elseif ($key -eq 'tactics') { $info.Tactics = @($info.Tactics) + $list }
            elseif ($key -eq 'techniques') { $info.Techniques = @($info.Techniques) + $list }
            elseif ($key.Length -le 24 -and $body -notlike 'http*') { $info.Tags[$key] = $value }
            else { $prose.Add($body) }
        }
        elseif ($body) { $prose.Add($body) }
    }
    if (-not $hasName -and $prose.Count -gt 0) { $info.Name = $prose[0] }
    if (-not $hasDescription -and $prose.Count -gt 1) { $info.Description = (@($prose | Select-Object -Skip $(if ($hasName) { 0 } else { 1 })) -join ' ').Trim() }
    $info.Query = ($query -join "`n").Trim()
    return $info
}

function Get-DroverKqlHunts {
    <#
    The hunting queries in a .kql file: one, or one for each '// Example:' heading when there are several. They have the same names,
    and so the same IDs, as in the CLI. FormerIds holds the IDs earlier releases of this module gave them, newest first.
    #>
    param([string]$Text, [string]$FileName)
    $lines = ($Text -replace "`r`n", "`n").Split("`n")
    # Those releases named a query after a '// Name:' line anywhere in the file, or else the file itself
    $formerName = $FileName
    foreach ($l in $lines) { if ($l.Trim() -match '^//\s*name\s*:\s*(.+)$') { $formerName = $Matches[1].Trim() } }
    $formerIds = { param([string]$Name) "drover-hunt-$((Get-DroverDeterministicGuid "hunting:$Name").ToString('N'))"; (Get-DroverDeterministicGuid "hunt:$Name").ToString('D') }

    $starts = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i].Trim() -match '^//\s*Example:\s*(.+)$') { $i } })
    $head = 0
    if ($starts.Count -gt 1) { while ($head -lt $starts[0] -and $lines[$head].Trim().StartsWith('//')) { $head++ } }
    $codeFirst = $starts.Count -gt 1 -and @($lines[0..$starts[0]] | Select-Object -Skip $head | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('//') }).Count -gt 0
    if ($starts.Count -lt 2 -or $codeFirst) {
        $hunt = Read-DroverKqlFile -Text $Text -FileName $FileName
        # The '// Id:' line of these files has been read since 0.3.0
        $hunt.FormerIds = @(& $formerIds $formerName | Select-Object -Skip $(if ($hunt.Id) { 1 } else { 0 }))
        return $hunt
    }

    $header = @($lines | Select-Object -First $head -Wait) -join "`n"
    $titles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($n = 0; $n -lt $starts.Count; $n++) {
        $end = if ($n + 1 -lt $starts.Count) { $starts[$n + 1] - 1 } else { $lines.Count - 1 }
        $title = ($lines[$starts[$n]].Trim() -replace '^//\s*Example:\s*', '').Trim()
        $block = ($lines[$starts[$n]..$end] -join "`n").Trim()
        $hunt = Read-DroverKqlFile -Text "$header`n" -FileName $FileName
        if ($hunt.Id) { $hunt.Id = "$($hunt.Id)-part-$($n + 1)" }
        $hunt.Name = "$($hunt.Name), part $($n + 1): $title"
        $hunt.Query = if ($header.Trim()) { "$header`n`n$block" } else { $block }
        # Queries with the same title used to share one ID, so only the first can take it over
        $hunt.FormerIds = @(if ($titles.Add($title)) { & $formerIds "$formerName - $title" })
        $hunt
    }
}

function Test-DroverJsonHunt {
    <#
    Whether an object in Drover's own layout is a hunting query, also when its query is missing or misspelt: it is left out then, and
    deployed ones stay. Without a query, one with the settings of a rule is no hunting query. The CLI has the same function.
    #>
    param([System.Collections.IDictionary]$Entry, [string]$Path)
    $keys = @($Entry.Keys | ForEach-Object { [string]$_ })
    # Another kind of resource, as the API gives it
    $type = [string](Get-DroverDictValue $Entry @('type') '')
    if ($type -match '^\w+(\.\w+)+/' -and $type -notlike '*savedSearches*' -and $type -notlike '*hunting*' -and [string](Get-DroverDictValue $Entry @('category') '') -ine 'Hunting Queries') { return $false }
    if ($keys -contains 'query') { return $true }
    if (([string](Get-DroverDictValue $Entry @('kind') '')).Trim() -in $script:DroverRuleKindNames) { return $false }
    if ($keys -contains 'displayName' -or [string](Get-DroverDictValue $Entry @('category') '') -ieq 'Hunting Queries') { return $true }
    if (Test-DroverMisspeltQuery $keys) { return $true }
    foreach ($k in $script:DroverRuleOnlySettings) { if ($keys -contains $k) { return $false } }
    return ($keys -contains 'id' -or $keys -contains 'name') -and ((Test-DroverAttackNames $Entry) -or (Test-DroverHuntingFolder $Path))
}

function Test-DroverOtherSearch {
    <# Whether it names a live function or saved search of another category, which a hunting query would replace. The CLI has the same function. #>
    param([System.Collections.IDictionary]$Entry)
    $id = [string](Get-DroverDictValue $Entry @('id') '')
    if (-not $id.Trim()) { return $false }
    if (([string](Get-DroverDictValue $Entry @('functionAlias') '')).Trim()) { return $true }
    return $id -like '*/savedSearches/*' -and [string](Get-DroverDictValue $Entry @('category') '') -ine 'Hunting Queries'
}

function New-DroverHuntFromDocument {
    <# A hunting query from a file in Drover's own layout, as YAML or JSON #>
    param([System.Collections.IDictionary]$Doc, [string]$Path)
    # Without a query it is left out, and can be a data file, so nothing else in it may stop the bundle
    $noQuery = ([string](Get-DroverDictValue $Doc @('query') '')).Trim() -eq ''
    $isText = { param($v) $v -isnot [System.Collections.IDictionary] -and $v -isnot [System.Collections.IList] }
    foreach ($k in 'id', 'displayName', 'name', 'description', 'query', 'category', 'author') {
        if (-not (& $isText (Get-DroverDictValue $Doc @($k)))) {
            if (-not $noQuery) { throw (Protect-DroverLogText "Invalid hunting query '$Path': '$k' must be text.") }
            $kept = @{}; foreach ($key in $Doc.Keys) { if ($key -ine $k) { $kept[$key] = $Doc[$key] } }; $kept[$k] = $null; $Doc = $kept
        }
    }
    foreach ($k in 'tactics', 'techniques', 'relevantTechniques') {
        $names = Get-DroverDictValue $Doc @($k)
        if (-not $noQuery -and ($names -is [System.Collections.IDictionary] -or @($names | Where-Object { -not (& $isText $_) }).Count -gt 0)) { throw (Protect-DroverLogText "Invalid hunting query '$Path': '$k' must be text.") }
    }
    $tags = Get-DroverDictValue $Doc @('tags')
    if (-not $noQuery -and $tags -is [System.Collections.IDictionary] -and @($tags.Keys | Where-Object { -not (& $isText $tags[$_]) }).Count -gt 0) { throw (Protect-DroverLogText "Invalid hunting query '$Path': what 'tags' holds must be text.") }
    # A blank name is a mistake that validation reports, unless the other key has one
    $title = [string](Get-DroverDictValue $Doc @('displayName') '')
    if (-not $title.Trim()) { $title = [string](Get-DroverDictValue $Doc @('name', 'displayName') ([System.IO.Path]::GetFileNameWithoutExtension($Path))) }
    $relevant = ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('relevantTechniques'))
    $other = ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('techniques'))
    # Tags written as names and values, as an export does. A plain list, as community files have, is a note.
    $tags = Get-DroverDictValue $Doc @('tags')
    return [PSCustomObject]@{
        PSTypeName  = 'Drover.HuntingQuery'
        Id          = [string](Get-DroverDictValue $Doc @('id') '')
        DisplayName = $title
        Category    = [string](Get-DroverDictValue $Doc @('category') 'Hunting Queries')
        Description = [string](Get-DroverDictValue $Doc @('description') '')
        Query       = ([string](Get-DroverDictValue $Doc @('query') '')).TrimEnd()
        Tactics     = ConvertTo-DroverStringList (Get-DroverDictValue $Doc @('tactics'))
        Techniques  = @(@($relevant) + @($other) | Where-Object { $_ } | Select-Object -Unique)
        Author      = [string](Get-DroverDictValue $Doc @('author') '')
        Tags        = if ($tags -is [System.Collections.IDictionary]) { $tags } else { [ordered]@{} }
        SourcePath  = $Path
    }
}

function Load-DroverHuntingQueriesFromFile {
    # -OnUnused gets the name of each query whose own file is here but cannot be used. -OnLost is called when JSON content without a query is
    # left out: that is more likely a mistake than a retired query, so what is deployed must stay.
    param([string]$FilePath, [scriptblock]$OnWarning = $null, [scriptblock]$OnNothing = $null, [scriptblock]$OnUnused = $null, [scriptblock]$OnLost = $null)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    if (-not $OnNothing -and $OnWarning) { $OnNothing = { param($file) & $OnWarning "No hunting queries were found in '$file'." } }
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    $text = [System.IO.File]::ReadAllText($full)
    $other = [System.Collections.Generic.List[string]]::new(); $otherText = "Left out '{0}' ({1}): it is a function or another saved search, which a hunting query would replace."
    $out = [System.Collections.Generic.List[object]]::new()

    if ($ext -eq '.json') {
        $doc = ConvertFrom-DroverJson $text
        if ($text.Trim() -and $text -notmatch '\A\s*[\[{]') { throw (Protect-DroverLogText "Invalid hunting query JSON '$full': expected an object or a list.") }
        # PowerShell turns a list of one into its item
        $isList = $text -match '\A\s*\['
        $found = if (-not $isList -and (Get-DroverDictValue $doc @('resources'))) { Get-DroverArmResources $doc } else { , @(foreach ($one in @($doc)) { if ($one -is [System.Collections.IDictionary]) { @{ Resource = $one; Type = [string](Get-DroverDictValue $one @('type') ''); Parameters = @{}; Variables = @{}; Nested = $false; Flat = $true } } }) }
        foreach ($f in $found) {
            # In Drover's own layout, 'type' is a note
            $own = $f['Flat'] -and (Get-DroverDictValue $f.Resource @('properties')) -isnot [System.Collections.IDictionary]
            if ($f.Type -and -not $own -and $f.Type -notlike '*savedSearches') { continue }
            $res = $f.Resource; $params = $f.Parameters; $vars = $f.Variables
            $resolved = Resolve-DroverArmValue -Value $res -Parameters $params -Variables $vars
            $p = Get-DroverDictValue $resolved @('properties')
            if (-not ($p -is [System.Collections.IDictionary])) {
                # Drover's own layout as JSON. A list can hold rules as well, so only what says it is a hunting query is taken from one
                if ($isList -and [string](Get-DroverDictValue $res @('category') '') -ine 'Hunting Queries') { continue }
                if ($f['Flat'] -and (Test-DroverOtherSearch $res)) { $other.Add([string](Get-DroverDictValue $res @('displayName', 'name') '')) }
                elseif ($f['Flat'] -and (Test-DroverJsonHunt $res $full)) {
                    $hunt = New-DroverHuntFromDocument $res $full
                    # The Azure CLI lists saved searches without 'properties'
                    if ($hunt.Id -like '*/savedSearches/*') { $hunt.Id = (Get-DroverArmId $hunt.Id).Id }
                    $named = @(Get-DroverDictValue $res @('tags') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and (Get-DroverDictValue $_ @('name')) })
                    if ($named.Count -gt 0 -and (Get-DroverDictValue $res @('tags')) -is [System.Collections.IList]) {
                        $info = Get-DroverSavedSearchTags $named
                        if ($info.Description) { $hunt.Description = $info.Description }
                        if ($info.Author) { $hunt.Author = $info.Author }
                        $hunt.Tactics = @(@($hunt.Tactics) + @($info.Tactics) | Where-Object { $_ }); $hunt.Techniques = @(@($hunt.Techniques) + @($info.Techniques) | Where-Object { $_ })
                        $hunt.Tags = $info.Tags
                    }
                    $out.Add($hunt)
                }
                continue
            }
            # Templates can hold other saved searches as well, with another category or none
            if ([string](Get-DroverDictValue $p @('category') '') -ine 'Hunting Queries') { continue }
            if (([string](Get-DroverDictValue $p @('functionAlias') '')).Trim()) { $other.Add([string](Get-DroverDictValue $p @('displayName') '')); continue }
            $armId = Get-DroverArmId ([string](Get-DroverDictValue $resolved @('name') ''))
            $info = Get-DroverSavedSearchTags $p['tags']
            $desc = $info.Description; $tactics = $info.Tactics; $techs = $info.Techniques
            $hunt = [PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = $armId.Id
                DisplayName = [string](Get-DroverDictValue $p @('displayName') '')
                Category    = 'Hunting Queries'
                Description = $desc
                Query       = [string](Get-DroverDictValue $p @('query') '')
                Tactics     = $tactics
                Techniques  = $techs
                Author      = $info.Author
                Tags        = $info.Tags
                SourcePath  = $full
            }
            if ($f.Nested) { $hunt | Add-Member -NotePropertyName 'FromPackage' -NotePropertyValue $true }
            $out.Add((Add-DroverFormerArmId $hunt $armId.FormerId))
        }
    }
    elseif ($ext -eq '.kql') {
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($full)
        foreach ($h in (Get-DroverKqlHunts -Text $text -FileName $baseName)) {
            $out.Add([PSCustomObject]@{
                PSTypeName  = 'Drover.HuntingQuery'
                Id          = $h.Id
                FormerIds   = $h.FormerIds
                DisplayName = $h.Name
                Category    = 'Hunting Queries'
                Description = $h.Description
                Query       = $h.Query
                Tactics     = $h.Tactics
                Techniques  = $h.Techniques
                Author      = $h.Author
                Tags        = $h.Tags
                SourcePath  = $full
            })
        }
    }
    else {
        $doc = ConvertFrom-DroverYaml $text
        if ($doc -isnot [System.Collections.IDictionary] -or $doc.Count -eq 0) {
            if ($OnNothing) { & $OnNothing $full }
            return , @()
        }
        # As in JSON: a function would be replaced by a hunting query
        if (([string](Get-DroverDictValue $doc @('id') '')).Trim() -and ([string](Get-DroverDictValue $doc @('functionAlias') '')).Trim()) {
            if ($OnWarning) { & $OnWarning ($otherText -f [string](Get-DroverDictValue $doc @('displayName', 'name') ''), $full) }
            if ($OnLost) { & $OnLost $full $true }
            return , @()
        }
        $q = [string](Get-DroverDictValue $doc @('query') '')
        # Without a query this is a retired or placeholder file, unless 'query' is misspelt, which validation reports
        if (-not [string]::IsNullOrWhiteSpace($q) -or @(Get-DroverContentKeyProblems 'HuntingQuery' $full).Count -gt 0) {
            $out.Add((New-DroverHuntFromDocument $doc $full))
        }
        elseif ($OnUnused) { & $OnUnused (New-DroverHuntFromDocument $doc $full).DisplayName }
    }
    if ($OnUnused) { foreach ($h in $out) { if ([string]::IsNullOrWhiteSpace($h.Query) -and $ext -notin '.yaml', '.yml' -and -not $h.PSObject.Properties['FromPackage']) { & $OnUnused $h.DisplayName } } }
    if ($OnWarning) { foreach ($name in $other) { & $OnWarning ($otherText -f $name, $full) } }
    if ($OnLost -and $ext -eq '.json' -and ($other.Count -gt 0 -or @($out | Where-Object { [string]::IsNullOrWhiteSpace($_.Query) }).Count -gt 0)) { & $OnLost $full ($other.Count -gt 0) }
    if ($OnNothing -and $ext -eq '.json' -and $out.Count -eq 0 -and $other.Count -eq 0) { & $OnNothing $full }
    $kept = @($out | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Query) -or $ext -in '.yaml', '.yml' })
    if ($OnWarning -and ($kept.Count -lt $out.Count -or $out.Count -eq 0) -and $ext -ne '.json') {
        $label = if ($ext -eq '.kql') { $out[0].DisplayName } else { [string](Get-DroverDictValue $doc @('displayName', 'name') ([System.IO.Path]::GetFileNameWithoutExtension($full))) }
        & $OnWarning "Skipped hunting query '$label' ($full): no KQL query - retired or placeholder query."
    }
    elseif ($OnWarning) { foreach ($empty in @($out | Where-Object { [string]::IsNullOrWhiteSpace($_.Query) })) { & $OnWarning "Skipped hunting query '$($empty.DisplayName)' ($full): no KQL query - retired or placeholder query." } }
    return , $kept
}

function Format-DroverCsvCell {
    param([object]$Value)
    $s = if ($null -eq $Value) { '' } else { [string]$Value }
    if ($s.IndexOfAny([char[]]@(',', '"', "`n", "`r")) -ge 0) {
        return '"' + $s.Replace('"', '""') + '"'
    }
    return $s
}

function ConvertTo-DroverWatchlistCell {
    <# One value of a JSON watchlist row as text, written as it is in the file #>
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value.TrimStart([char]1) }
    if ($Value -is [bool]) { return ([string]$Value).ToLowerInvariant() }
    return [regex]::Replace((ConvertTo-Json -InputObject $Value -Depth 40 -Compress), '"\\u0001([^"]*)"', '$1')
}

function Get-DroverWatchlistAlias {
    <# The alias a watchlist gets from its file when it is not given one #>
    param([string]$Path)
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($Path) -replace '\.(meta|watchlist)$', ''
    $clean = ([regex]::Replace($stem, '[^A-Za-z0-9]+', '_')).Trim('_')
    if (-not $clean) { return 'Watchlist' }
    if ($clean -notmatch '^[A-Za-z]') { $clean = "w_$clean" }
    return $clean.Substring(0, [Math]::Min(64, $clean.Length))
}

function Get-DroverWatchlistSidecar {
    <# The settings in a file next to a watchlist's data, such as vips.meta.yaml for vips.csv #>
    param([string]$DataFile, [scriptblock]$OnWarning)
    foreach ($suffix in '.meta.yaml', '.meta.yml', '.watchlist.yaml', '.watchlist.yml') {
        $file = Join-Path ([System.IO.Path]::GetDirectoryName($DataFile)) "$([System.IO.Path]::GetFileNameWithoutExtension($DataFile))$suffix"
        if (-not (Test-Path -LiteralPath $file)) { continue }
        try {
            $config = ConvertFrom-DroverYaml -Yaml ([System.IO.File]::ReadAllText($file))
            if ($config -is [System.Collections.IDictionary] -and $config.Count -gt 0) { return $config }
            & $OnWarning "The watchlist sidecar '$file' is empty."
        }
        catch { & $OnWarning "Ignored invalid watchlist sidecar '$file': $($_.Exception.Message)" }
    }
    return $null
}

function Merge-DroverWatchlistConfig {
    <# Settings given for one file are meant for it. Given for several, they are what its own settings leave out. #>
    param([object]$Own, [object]$Given, [bool]$SingleFile)
    $config = @{ labels = @(@(Get-DroverDictList $Own @('labels') | ForEach-Object { $_ }) + @(Get-DroverDictList $Given @('labels') | ForEach-Object { $_ }) | Select-Object -Unique) }
    $config['path'] = [string](Get-DroverDictValue $Own @('path') '')
    $descriptions = @(foreach ($side in $(if ($SingleFile) { $Given, $Own } else { $Own, $Given })) { $d = Get-DroverDictValue $side @('description'); if ($null -ne $d) { [string]$d } })
    $config['description'] = if ($descriptions.Count -gt 0) { $descriptions[0] } else { $null }
    foreach ($key in 'alias', 'displayName', 'itemsSearchKey', 'provider', 'defaultDuration') {
        $mine = [string](Get-DroverDictValue $Own $(if ($key -eq 'itemsSearchKey') { @('itemsSearchKey', 'searchKey') } else { @($key) }) ''); $theirs = [string](Get-DroverDictValue $Given @($key) '')
        # Several files cannot share a name, and the search key applies to each of them
        if (-not $SingleFile -and $key -in 'alias', 'displayName') { $theirs = '' }
        $config[$key] = if (($SingleFile -or $key -eq 'itemsSearchKey') -and $theirs.Trim()) { $theirs } elseif ($mine.Trim()) { $mine } else { $theirs }
    }
    return $config
}

function Load-DroverWatchlists {
    <#
    The watchlists one manifest entry leads to: a data file, a folder, a wildcard, or a YAML file with the settings and the path of the
    data. Finds the same ones as the CLI.
    #>
    param([System.Collections.IDictionary]$Entry, [string]$BaseDir, [System.Collections.Generic.List[string]]$Warnings, [System.Collections.Generic.HashSet[string]]$Unresolved)
    $spec = [string](Get-DroverDictValue $Entry @('path') '')
    # Windows PowerShell cannot make a full path out of a wildcard
    $isPattern = $spec -match '[*?]'
    $full = if ($isPattern) { $spec } else { Resolve-DroverPath $spec $BaseDir }
    $many = $isPattern -or (Test-Path -LiteralPath $full -PathType Container)
    if ($many) {
        $files = Resolve-DroverFiles -BaseDir $BaseDir -Patterns @($spec) -Extensions '.csv', '.json', '.yaml', '.yml' -OnUnreadable {
            param($folder)
            $Warnings.Add("'$(Get-DroverRelativePath $BaseDir $folder)' was left out, because it cannot be read or links back to a folder above it. Deployed content of this type is not pruned until it can be.")
            [void]$Unresolved.Add('Watchlist')
        }
        if ($files.Count -eq 0) { $Warnings.Add("No watchlist files matched '$spec'."); [void]$Unresolved.Add('Watchlist'); return }
    }
    elseif (-not (Test-Path -LiteralPath $full)) { $Warnings.Add("Watchlist file not found: $full"); [void]$Unresolved.Add('Watchlist'); return }
    else { $files = @([System.IO.Path]::GetFullPath($full)) }

    # Each of these warnings is about a watchlist that is missing, or that now has its file's name
    $warn = { param([string]$Text) $Warnings.Add($Text); [void]$Unresolved.Add('Watchlist') }
    $used = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $found = 0
    foreach ($file in @($files | Where-Object { $_ -match '\.ya?ml$' })) {
        $beside = $file -replace '\.(meta|watchlist)\.ya?ml$', ''
        # Settings next to their data are read with it
        if ($files.Count -gt 1 -and $beside -ne $file -and ((Test-Path -LiteralPath "$beside.csv") -or (Test-Path -LiteralPath "$beside.json"))) { continue }
        try { $doc = ConvertFrom-DroverYaml -Yaml ([System.IO.File]::ReadAllText($file)) } catch { & $warn "Failed to parse watchlist descriptor '$file': $($_.Exception.Message)"; continue }
        $own = if ($doc -is [System.Collections.IDictionary] -and $doc.Contains('watchlists')) { $doc['watchlists'] } elseif ($doc -is [System.Collections.IDictionary] -and -not (Get-DroverDictValue $doc @('path', 'itemsSearchKey', 'alias'))) { @() } else { $doc }
        $entries = @($own); $own = @($entries | Where-Object { $_ -is [System.Collections.IDictionary] })
        if ($own.Count -lt $entries.Count) { & $warn "Not every entry in the watchlist descriptor '$file' has settings such as 'path'." }
        if ($own.Count -eq 0 -and $files.Count -gt 1) { & $warn "No watchlist was found in '$file'." }
        foreach ($one in $own) {
            $config = Merge-DroverWatchlistConfig -Own $one -Given $Entry -SingleFile ($files.Count -eq 1)
            if (-not $config['path'].Trim()) { & $warn "Skipped watchlist descriptor '$file': missing 'path' to CSV/JSON data file."; continue }
            $data = [System.IO.Path]::GetFullPath((Resolve-DroverPath $config['path'] ([System.IO.Path]::GetDirectoryName($file))))
            if (-not (Test-Path -LiteralPath $data -PathType Leaf)) { & $warn "Watchlist data file not found: '$data' (referenced by '$file')."; continue }
            [void]$used.Add($data); $found++
            Load-DroverWatchlistFromFile -Config $config -ResolvedPath $data
        }
    }
    $dataFiles = @($files | Where-Object { $_ -notmatch '\.ya?ml$' -and -not $used.Contains($_) })
    $single = $dataFiles.Count -eq 1 -and $found -eq 0
    foreach ($file in $dataFiles) {
        $found++
        Load-DroverWatchlistFromFile -Config (Merge-DroverWatchlistConfig -Own (Get-DroverWatchlistSidecar $file $warn) -Given $Entry -SingleFile $single) -ResolvedPath $file
    }
    if ($found -eq 0 -and -not $many) { & $warn "No watchlist was found in '$full'."; [void]$Unresolved.Add('Watchlist') }
}

function Load-DroverWatchlistFromFile {
    param([hashtable]$Config, [string]$ResolvedPath)
    $ext = [System.IO.Path]::GetExtension($ResolvedPath).ToLowerInvariant()
    $items = [System.Collections.Generic.List[object]]::new()
    $rawCsv = ''
    $headerIssue = $null
    $metaFromFile = $null

    if ($ext -eq '.json') {
        $text = [System.IO.File]::ReadAllText($ResolvedPath)
        try {
            # Marks numbers, so that 1.10 is not read as 1.1
            $parsed = ConvertFrom-DroverJson ([regex]::Replace($text, '\G((?>(?:[^"\d-]|"(?:[^"\\]|\\.)*")*))(-?\d[\d.eE+-]*)', '$1"\u0001$2"'))
        }
        catch {
            throw (Protect-DroverLogText "Invalid JSON in watchlist file '$ResolvedPath': $($_.Exception.Message)")
        }
        # PowerShell unwraps a list of one, which would look like an object without rows
        if ($text.TrimStart([char]0xFEFF).TrimStart().StartsWith('[')) { $parsed = @($parsed) }
        $rawRows = $parsed
        if ($parsed -is [System.Collections.IDictionary]) {
            $metaFromFile = @{}
            foreach ($k in $parsed.Keys) { $metaFromFile[$k] = if ($parsed[$k] -is [string]) { ConvertTo-DroverWatchlistCell $parsed[$k] } elseif ($k -eq 'labels') { @($parsed[$k] | ForEach-Object { ConvertTo-DroverWatchlistCell $_ }) } }
            $rawRows = Get-DroverDictValue $parsed @('items', 'rows', 'data')
        }
        if ($rawRows -isnot [System.Collections.IList]) { throw (Protect-DroverLogText "Watchlist JSON '$ResolvedPath' must be a JSON array of objects or an object containing an 'items' array.") }

        $colOrder = [System.Collections.Generic.List[string]]::new()
        $colSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($row in $rawRows) {
            if (-not ($row -is [System.Collections.IDictionary])) { continue }
            $dict = [ordered]@{}
            foreach ($k in $row.Keys) {
                $ks = [string]$k
                $dict[$ks] = ConvertTo-DroverWatchlistCell $row[$k]
                if ($colSet.Add($ks)) { $colOrder.Add($ks) }
            }
            $items.Add($dict)
        }
        if ($colOrder.Count -gt 0) {
            $sb = [System.Text.StringBuilder]::new()
            [void]$sb.AppendLine((($colOrder | ForEach-Object { Format-DroverCsvCell $_ }) -join ','))
            foreach ($it in $items) {
                $cells = @()
                foreach ($c in $colOrder) {
                    $cells += Format-DroverCsvCell $(if ($it.Contains($c)) { $it[$c] } else { '' })
                }
                [void]$sb.AppendLine(($cells -join ','))
            }
            $rawCsv = $sb.ToString()
        }
    }
    else {
        $rawCsv = [System.IO.File]::ReadAllText($ResolvedPath)
        # Read the header first: Import-Csv stops on a repeated column name and invents one for a blank
        # Only the first record is needed, which can span lines when a name is quoted
        $reader = [System.IO.StringReader]::new($rawCsv); $head = [System.Text.StringBuilder]::new(); $quotes = 0; $seen = $false
        while ($null -ne ($line = $reader.ReadLine())) {
            [void]$head.Append($line).Append("`n")
            $quotes += $line.Split('"').Count - 1
            if ($line.Trim()) { $seen = $true }
            if ($seen -and $quotes % 2 -eq 0) { break }
        }
        $cells = @($head.ToString() | ConvertFrom-Csv -Header (0..499) | Select-Object -First 1 -Wait | ForEach-Object { $_.PSObject.Properties } | Where-Object { $null -ne $_.Value } | ForEach-Object { ([string]$_.Value).Trim().Trim([char]0xFEFF) })
        $names = [System.Collections.Generic.List[string]]::new()
        $repeated = @($cells | Where-Object { $_ } | Group-Object | Where-Object Count -gt 1 | ForEach-Object { $_.Name })
        if (@($cells | Where-Object { -not $_ }).Count -gt 0 -and @($cells | Where-Object { $_ }).Count -gt 0) { $headerIssue = 'Watchlist header contains an empty column name (check for trailing commas or blank header cells).' }
        elseif ($repeated.Count -gt 0) { $headerIssue = "Watchlist header repeats the column name '$($repeated -join "', '")'. Give each column its own name." }
        foreach ($cell in $cells) { $unique = $(if ($cell) { $cell } else { 'blank' }); for ($n = 2; $names -contains $unique; $n++) { $unique = "$(if ($cell) { $cell } else { 'blank' }) $n" }; $names.Add($unique) }
        $rows = if ($names.Count -gt 0) { @($rawCsv | ConvertFrom-Csv -Header $names.ToArray() | Select-Object -Skip 1) } else { @() }
        foreach ($row in $rows) {
            $dict = [ordered]@{}
            foreach ($p in $row.PSObject.Properties) { $dict[$p.Name] = [string]$p.Value }
            if (@($dict.Values | Where-Object { $_.Trim() }).Count -gt 0) { $items.Add($dict) }
        }
    }

    $alias = [string](Get-DroverDictValue $Config @('alias') '')
    if ([string]::IsNullOrWhiteSpace($alias) -and $metaFromFile) { $alias = [string](Get-DroverDictValue $metaFromFile @('alias', 'watchlistAlias') '') }
    $alias = if ([string]::IsNullOrWhiteSpace($alias)) { Get-DroverWatchlistAlias $ResolvedPath } else { $alias.Trim() }
    $displayName = [string](Get-DroverDictValue $Config @('displayName') '')
    if ([string]::IsNullOrWhiteSpace($displayName) -and $metaFromFile) { $displayName = [string](Get-DroverDictValue $metaFromFile @('displayName') '') }
    if ([string]::IsNullOrWhiteSpace($displayName)) { $displayName = $alias }
    # An empty description is a choice, which an export makes for a watchlist without one
    $desc = Get-DroverDictValue $Config @('description')
    if ($null -eq $desc -and $metaFromFile) { $desc = Get-DroverDictValue $metaFromFile @('description') }
    $desc = if ($null -eq $desc) { "Watchlist imported from $([System.IO.Path]::GetFileName($ResolvedPath))" } else { [string]$desc }
    $searchKey = [string](Get-DroverDictValue $Config @('itemsSearchKey') '')
    if ([string]::IsNullOrWhiteSpace($searchKey) -and $metaFromFile) { $searchKey = [string](Get-DroverDictValue $metaFromFile @('itemsSearchKey') '') }
    # Like the CLI, search on the first column unless told otherwise
    if ([string]::IsNullOrWhiteSpace($searchKey) -and $items.Count -gt 0) { $searchKey = [string]@($items[0].Keys)[0] }
    $provider = [string](Get-DroverDictValue $Config @('provider') '')
    if ([string]::IsNullOrWhiteSpace($provider) -and $metaFromFile) { $provider = [string](Get-DroverDictValue $metaFromFile @('provider') '') }
    if ([string]::IsNullOrWhiteSpace($provider)) { $provider = 'Drover' }
    $duration = [string](Get-DroverDictValue $Config @('defaultDuration') '')
    if ([string]::IsNullOrWhiteSpace($duration) -and $metaFromFile) { $duration = [string](Get-DroverDictValue $metaFromFile @('defaultDuration') '') }
    $labels = ConvertTo-DroverStringList (Get-DroverDictValue $Config @('labels'))
    if ($labels.Count -eq 0 -and $metaFromFile) { $labels = ConvertTo-DroverStringList (Get-DroverDictValue $metaFromFile @('labels')) }

    [PSCustomObject]@{
        PSTypeName     = 'Drover.Watchlist'
        Alias          = $alias
        DisplayName    = $displayName
        Description    = $desc
        ItemsSearchKey = $searchKey
        Provider       = $provider
        DefaultDuration = ConvertTo-DroverIsoDuration $duration 'P14D'
        Labels         = $labels
        Items          = $items.ToArray()
        RawCsvContent  = $rawCsv
        HeaderIssue    = $headerIssue
        SourcePath     = $ResolvedPath
    }
}

function Load-DroverAutomationRuleFromFile {
    <#
    Automation rules in a file: Drover's short form, a single ARM resource, or an ARM template such as the Sentinel portal's
    Export button writes. A template can hold several, so this can return more than one rule.
    #>
    param([string]$FilePath)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $text = [System.IO.File]::ReadAllText($full)
    $doc = if ($full.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)) { ConvertFrom-DroverJson $text } else { ConvertFrom-DroverYaml $text }
    $resources = Get-DroverDictValue $doc @('resources')
    if ($null -eq $resources) {
        if (@($doc | Where-Object { $_ -isnot [System.Collections.IDictionary] }).Count -gt 0) { throw (Protect-DroverLogText "Invalid automation rule '$full': not every entry in the list is a rule.") }
        $found = @(foreach ($one in $doc) { if ($one -is [System.Collections.IDictionary] -and $one.Count -gt 0) { ConvertTo-DroverAutomationRule $one $full } })
        if ($found.Count -eq 0) { throw (Protect-DroverLogText "Invalid automation rule '$full'.") }
        return $found
    }
    $defaults = @{}; $variables = @{}
    $declared = Get-DroverDictValue $doc @('parameters')
    if ($declared -is [System.Collections.IDictionary]) { foreach ($k in $declared.Keys) { if ($declared[$k] -is [System.Collections.IDictionary] -and $declared[$k].Contains('defaultValue')) { $defaults[$k] = $declared[$k]['defaultValue'] } } }
    $declared = Get-DroverDictValue $doc @('variables')
    if ($declared -is [System.Collections.IDictionary]) { foreach ($k in $declared.Keys) { $variables[$k] = $declared[$k] } }
    $found = $false
    foreach ($res in $resources) {
        if ([string](Get-DroverDictValue $res @('type') '') -notlike '*automationRules') { continue }
        $found = $true
        ConvertTo-DroverAutomationRule (Resolve-DroverArmValue -Value $res -Parameters $defaults -Variables $variables) $full
    }
    if (-not $found) { throw (Protect-DroverLogText "No automation rules found in ARM template '$full'.") }
}

function ConvertTo-DroverAutomationRule {
    param([object]$Doc, [string]$SourcePath)
    $full = $SourcePath
    $props = Get-DroverDictValue $doc @('properties')
    $src = if ($props -is [System.Collections.IDictionary]) { $props } else { $doc }
    $tl = Get-DroverDictValue $src @('triggeringLogic')
    $armId = Get-DroverArmId $(if ($props -is [System.Collections.IDictionary]) {
        [string](Get-DroverDictValue $doc @('name', 'id') '')
    } else {
        [string](Get-DroverDictValue $doc @('id') '')
    })
    $enabledRaw = Get-DroverDictValue $src @('enabled')
    if ($null -eq $enabledRaw -and $tl -is [System.Collections.IDictionary]) { $enabledRaw = Get-DroverDictValue $tl @('isEnabled') }
    $triggersOn = [string](Get-DroverDictValue $src @('triggersOn') '')
    if ([string]::IsNullOrWhiteSpace($triggersOn) -and $tl -is [System.Collections.IDictionary]) { $triggersOn = [string](Get-DroverDictValue $tl @('triggersOn') '') }
    if ([string]::IsNullOrWhiteSpace($triggersOn)) { $triggersOn = 'Incidents' }
    $triggersWhen = [string](Get-DroverDictValue $src @('triggersWhen') '')
    if ([string]::IsNullOrWhiteSpace($triggersWhen) -and $tl -is [System.Collections.IDictionary]) { $triggersWhen = [string](Get-DroverDictValue $tl @('triggersWhen') '') }
    if ([string]::IsNullOrWhiteSpace($triggersWhen)) { $triggersWhen = 'Created' }
    $conds = Get-DroverDictList $src @('conditions')
    if ($conds.Count -eq 0 -and $tl -is [System.Collections.IDictionary]) { $conds = Get-DroverDictList $tl @('conditions') }
    $orderText = [string](Get-DroverDictValue $src @('order') 1); $order = 1
    if ($orderText.Trim() -and -not [int]::TryParse($orderText, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$order)) {
        throw (Protect-DroverLogText "Invalid automation rule '$full': '$orderText' is not a whole number.")
    }

    $rule = [PSCustomObject]@{
        PSTypeName   = 'Drover.AutomationRule'
        Id           = $armId.Id
        # In a resource as the API gives it, the title is there or lost
        DisplayName  = [string](Get-DroverDictValue $src @('displayName', 'name') $(if ($props -is [System.Collections.IDictionary]) { '' } else { [System.IO.Path]::GetFileNameWithoutExtension($full) }))
        Order        = $order
        Enabled      = if (([string]$enabledRaw).TrimStart().StartsWith('[')) { $true } else { Read-DroverFlag $enabledRaw 'enabled' $true }
        TriggersOn   = $triggersOn
        TriggersWhen = $triggersWhen
        ExpirationTimeUtc = Get-DroverDictValue $src @('expirationTimeUtc') (Get-DroverDictValue $tl @('expirationTimeUtc'))
        Conditions   = $conds
        Actions      = Get-DroverDictList $src @('actions')
        SourcePath   = $full
    }
    if ($props -isnot [System.Collections.IDictionary] -and @(@($src.Keys) | Where-Object { $_ -in 'displayName', 'name' }).Count -eq 0) { $rule | Add-Member -NotePropertyName 'NamedByFile' -NotePropertyValue $true }
    return Add-DroverFormerArmId $rule $armId.FormerId 'automation-rule'
}

function Load-DroverWorkbookFromFile {
    <# The workbooks in a file: usually one, though an ARM template can hold several #>
    param([string]$FilePath)
    $full = [System.IO.Path]::GetFullPath($FilePath)
    $text = [System.IO.File]::ReadAllText($full)
    try {
        $doc = ConvertFrom-DroverJson $text
    }
    catch {
        throw (Protect-DroverLogText "Invalid workbook JSON '$full': $($_.Exception.Message)")
    }
    # PowerShell turns a list of one into its item
    if ($doc -isnot [System.Collections.IDictionary] -or $text -match '^\s*\[') {
        throw (Protect-DroverLogText "Invalid workbook JSON '$full': expected a JSON object at document root.")
    }

    # Unwrap ARM deployment templates containing a Microsoft.Insights/workbooks resource
    $resources = Get-DroverDictValue $doc @('resources')
    if ($resources -is [System.Collections.IEnumerable] -and -not ($resources -is [string])) {
        $params = @{}
        $declared = Get-DroverDictValue $doc @('parameters')
        if ($declared -is [System.Collections.IDictionary]) {
            foreach ($pk in $declared.Keys) {
                $pv = $declared[$pk]
                if ($pv -is [System.Collections.IDictionary] -and $pv.Contains('defaultValue')) { $params[$pk] = $pv['defaultValue'] }
            }
        }
        $vars = Get-DroverDictValue $doc @('variables'); if ($vars -isnot [System.Collections.IDictionary]) { $vars = @{} }
        $found = $false
        foreach ($res in $resources) {
            if (-not ($res -is [System.Collections.IDictionary])) { continue }
            $rType = [string](Get-DroverDictValue $res @('type') '')
            if ($rType -ilike '*Microsoft.Insights/workbooks') {
                $resolved = Resolve-DroverArmValue -Value $res -Parameters $params -Variables $vars
                $rProps = Get-DroverDictValue $resolved @('properties')
                if ($rProps -isnot [System.Collections.IDictionary]) { throw (Protect-DroverLogText "A workbook in '$full' has no properties.") }
                else {
                    # Validation reports one without its content
                    $content = Get-DroverDictValue $rProps @('serializedData') ''
                    $sd = if ($content -is [string]) { $content } else { $content | ConvertTo-Json -Depth 40 -Compress }
                    $tags = Get-DroverDictValue $resolved @('tags')
                    $armId = Get-DroverArmId ([string](Get-DroverDictValue $resolved @('name', 'id') ''))
                    $location = [string](Get-DroverDictValue $resolved @('location') '')
                    $found = $true
                    $wb = [PSCustomObject]@{
                        PSTypeName     = 'Drover.Workbook'
                        Id             = $armId.Id
                        DisplayName    = [string](Get-DroverDictValue $rProps @('displayName') ([System.IO.Path]::GetFileNameWithoutExtension($full)))
                        Category       = [string](Get-DroverDictValue $rProps @('category') 'sentinel')
                        Version        = [string](Get-DroverDictValue $rProps @('version') 'Notebook/1.0')
                        SerializedData = $sd
                        Tags           = if ($tags -is [System.Collections.IDictionary]) { $tags } else { @{} }
                        Location       = if ($location.TrimStart().StartsWith('[')) { '' } else { $location }
                        SourcePath     = $full
                    }
                    Add-DroverFormerArmId $wb $armId.FormerId 'workbook'
                }
            }
        }
        if (-not $found) { throw (Protect-DroverLogText "No workbooks found in ARM template '$full'.") }
        return
    }

    $props = Get-DroverDictValue $doc @('properties')
    if ($props -is [System.Collections.IDictionary] -and (@($props.Keys) -contains 'serializedData' -or [string](Get-DroverDictValue $doc @('type') '') -like '*/workbooks')) {
        # A workbook resource without its content is a mistake, which validation reports. It is not the content of another workbook.
        $content = Get-DroverDictValue $props @('serializedData') ''
        $sd = if ($content -is [string]) { $content } else { $content | ConvertTo-Json -Depth 40 -Compress }
        $tags = Get-DroverDictValue $doc @('tags')
        return [PSCustomObject]@{
            PSTypeName     = 'Drover.Workbook'
            Id             = [string](Get-DroverDictValue $doc @('name', 'id') '')
            DisplayName    = [string](Get-DroverDictValue $props @('displayName') ([System.IO.Path]::GetFileNameWithoutExtension($full)))
            Category       = [string](Get-DroverDictValue $props @('category') 'sentinel')
            Version        = [string](Get-DroverDictValue $props @('version') 'Notebook/1.0')
            SerializedData = $sd
            Tags           = if ($tags -is [System.Collections.IDictionary]) { $tags } else { @{} }
            Location       = [string](Get-DroverDictValue $doc @('location') '')
            SourcePath     = $full
        }
    }
    [PSCustomObject]@{
        PSTypeName     = 'Drover.Workbook'
        Id             = ''
        DisplayName    = [string](Get-DroverDictValue $doc @('displayName') ([System.IO.Path]::GetFileNameWithoutExtension($full)))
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
        $file = Read-DroverKqlFile -Text $text -FileName ([System.IO.Path]::GetFileNameWithoutExtension($full))
        $alias = [string](Get-DroverDictValue $file.Tags @('alias', 'functionalias') ([System.IO.Path]::GetFileNameWithoutExtension($full)))
        return [PSCustomObject]@{
            PSTypeName         = 'Drover.KqlParser'
            Id                 = $file.Id
            FormerIds          = @(if ($file.Id) { (Get-DroverDeterministicGuid "parser:$alias").ToString('D') })
            DisplayName        = $file.Name
            FunctionAlias      = $alias
            FunctionParameters = [string](Get-DroverDictValue $file.Tags @('parameters', 'functionparameters') $null)
            Category           = '' # Not given, which leaves the category of a deployed parser as it is
            Description        = $file.Description
            Query              = $file.Query
            SourcePath         = $full
        }
    }
    $doc = ConvertFrom-DroverYaml $text -AsText
    foreach ($n in 'id', 'functionAlias', 'alias', 'functionName', 'parserName', 'name', 'displayName', 'category', 'description', 'query', 'functionQuery', 'parserQuery') {
        $v = Get-DroverDictValue $doc @($n)
        if ($null -ne $v -and $v -isnot [string]) { throw (Protect-DroverLogText "Invalid KQL parser YAML '$full': '$n' must be text.") }
    }
    # Drover's own names come first, then those of the two layouts in the Azure-Sentinel repository: Function* in solutions and Parser* for ASIM
    $first = { param([string[]]$Names, [string]$Default) foreach ($n in $Names) { $v = [string](Get-DroverDictValue $doc @($n) ''); if (-not [string]::IsNullOrWhiteSpace($v)) { return $v } }; $Default }
    $about = Get-DroverDictValue $doc @('function'); if ($null -eq $about) { $about = Get-DroverDictValue $doc @('parser') }
    $parameters = $null
    foreach ($n in 'functionParameters', 'functionParams', 'parserParams') { if ($null -eq $parameters) { $parameters = Get-DroverDictValue $doc @($n) } }
    $title = if ($about -is [System.Collections.IDictionary]) { [string](Get-DroverDictValue $about @('title') '') } else { '' }
    $alias = & $first @('functionAlias', 'alias', 'functionName', 'parserName', 'name') ([System.IO.Path]::GetFileNameWithoutExtension($full))
    [PSCustomObject]@{
        PSTypeName         = 'Drover.KqlParser'
        Id                 = [string](Get-DroverDictValue $doc @('id') '')
        DisplayName        = & $first @('displayName') $(if ($title) { $title } else { & $first @('name') $alias })
        FunctionAlias      = $alias
        FunctionParameters = Format-DroverFunctionParameters $parameters $full
        Category           = [string](Get-DroverDictValue $doc @('category') '')
        Description        = [string](Get-DroverDictValue $doc @('description') '')
        Query              = & $first @('query', 'functionQuery', 'parserQuery') ''
        SourcePath         = $full
    }
}

function Format-DroverFunctionParameters {
    <# Function parameters the way Log Analytics takes them, such as since:timespan=1d,user:string='*', from that text or from a list #>
    param([object]$Parameters, [string]$FilePath)
    if ($null -eq $Parameters -or $Parameters -is [string]) { return [string]$Parameters }
    if ($Parameters -is [System.Collections.IDictionary]) { throw (Protect-DroverLogText "Invalid KQL parser YAML '$FilePath': the function parameters must be text or a list.") }
    $parts = foreach ($p in @($Parameters)) {
        $name = if ($p -is [System.Collections.IDictionary]) { ([string](Get-DroverDictValue $p @('name') '')).Trim() } else { '' }
        if (-not $name) { throw (Protect-DroverLogText "Invalid KQL parser YAML '$FilePath': every function parameter needs a name.") }
        $type = ([string](Get-DroverDictValue $p @('type') '')).Trim()
        if (-not $type) { $type = 'string' }
        # KQL writes a table parameter as its columns only
        if ($type -like 'table:*') { $type = $type.Substring(6) }
        $default = Get-DroverDictValue $p @('default')
        $text = if ($null -eq $default) { '' } else { [System.Convert]::ToString($default, [System.Globalization.CultureInfo]::InvariantCulture) }
        if ($type -ieq 'string') {
            if ($null -ne $default -and $text -notmatch '(?s)^([''"]).*\1\z') { $text = "'" + $text.Replace('\', '\\').Replace("'", "\'") + "'" }
        }
        elseif ($type -ieq 'bool') { $text = $text.ToLowerInvariant() }
        if ([string]::IsNullOrWhiteSpace($text)) { "${name}:$type" } else { "${name}:$type=$text" }
    }
    return @($parts) -join ','
}

function Load-DroverManifest {
    param([string]$ManifestPath)
    $full = [System.IO.Path]::GetFullPath($ManifestPath)
    if (-not (Test-Path -LiteralPath $full)) { throw (Protect-DroverLogText "Drover manifest not found: '$full'.") }
    # With a section left out, --prune would take its content for removed
    $raw = try { ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($full)) -UniqueKeys } catch { throw (Protect-DroverLogText "Failed to parse Drover manifest '$full': $($_.Exception.Message)") }
    if (-not ($raw -is [System.Collections.IDictionary])) { throw (Protect-DroverLogText "Failed to parse Drover manifest '$full'.") }
    if ($raw.Count -eq 0) { throw (Protect-DroverLogText "Failed to parse Drover manifest '$full': file is empty.") }
    return $raw
}

function Invoke-DroverRuleDiscovery {
    param(
        [string]$RootDirectory,
        [string]$ManifestPath = $null
    )

    $fullRoot = [System.IO.Path]::GetFullPath($RootDirectory)
    if (-not (Test-Path -LiteralPath $fullRoot -PathType Container)) { throw (Protect-DroverLogText "Directory not found: '$fullRoot'.") }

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
    $validKinds = @('Scheduled', 'NRT', 'Fusion', 'ThreatIntelligence', 'MicrosoftSecurityIncidentCreation', 'MLBehaviorAnalytics', 'AlertRuleTemplate')

    $byFolder = [ordered]@{}
    $skipped = [System.Collections.Generic.List[string]]::new()

    foreach ($file in (Get-DroverFolderFiles $fullRoot $true '.yaml', '.yml')) {
        $relPath = (Get-DroverRelativePath $fullRoot $file.FullName).Replace('\', '/')
        $segs = $relPath.Split('/')
        if ($segs | Select-Object -SkipLast 1 | Where-Object { $ignoredDirs -contains $_ -or $_.StartsWith('.') }) { continue }

        $docs = $null
        try { $docs = ConvertFrom-DroverYamlDocuments ([System.IO.File]::ReadAllText($file.FullName)) } catch { $skipped.Add($relPath); continue }
        if ($docs.Count -eq 0 -or @($docs | Where-Object { $_ -isnot [System.Collections.IDictionary] }).Count -gt 0) { $skipped.Add($relPath); continue }
        # What any of its documents says counts for the file
        $doc = @{}; foreach ($one in $docs) { foreach ($k in $one.Keys) { $doc[[string]$k] = $one[$k] } }

        $keys = @($doc.Keys | ForEach-Object { [string]$_ })
        # Exclude manifests, Sigma (including 2.0 correlation), overlays, pipelines, automation rules, parsers
        if (@($keys | Where-Object { $_ -ieq 'apiVersion' -or $_ -ieq 'detection' -or $_ -ieq 'logsource' -or $_ -ieq 'correlation' -or $_ -ieq 'rules' -or $_ -ieq 'triggersOn' -or $_ -ieq 'functionAlias' }).Count -gt 0) { $skipped.Add($relPath); continue }
        if (@($keys | Where-Object { $pipelineKeys -contains $_ }).Count -ge 2) { $skipped.Add($relPath); continue }

        $kind = [string](Get-DroverDictValue $doc @('kind') '')
        $hasMarker = @($keys | Where-Object { $markerKeys -contains $_ }).Count -gt 0 -or ($validKinds -contains $kind)
        if (-not $hasMarker) { $skipped.Add($relPath); continue }

        $rules = Load-DroverAnalyticRulesFromFile -FilePath $file.FullName
        if ($rules.Count -eq 0) { $skipped.Add($relPath); continue }

        $r = $rules[0]
        $folder = [System.IO.Path]::GetDirectoryName($file.FullName)
        $relFolder = (Get-DroverRelativePath $relBase $folder).Replace('\', '/')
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

    $total = 0
    foreach ($fld in $folders) { $total += @($fld.Rules).Count }
    [PSCustomObject]@{
        PSTypeName      = 'Drover.RuleDiscoveryResult'
        RootDirectory   = $fullRoot
        ManifestPath    = $fullManifest
        Folders         = $folders
        AddedEntries    = @()
        SkippedFiles    = $skipped.ToArray()
        ManifestWritten = $false
        TotalRules      = $total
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
    $manifestDir = [System.IO.Path]::GetDirectoryName($fullManifest)
    $relative = { param([string]$File) $r = (Get-DroverRelativePath $manifestDir $File).Replace('\', '/'); if ($r.StartsWith('../') -or [System.IO.Path]::IsPathRooted($r)) { $r } else { "./$r" } }
    $normalise = { param([string]$Entry) $n = $Entry.Replace('\', '/').TrimEnd('/'); while ($n.StartsWith('./')) { $n = $n.Substring(2) }; $n }
    $ignoreCase = [StringComparer]::OrdinalIgnoreCase
    $known = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    if ([System.IO.File]::Exists($fullManifest)) { foreach ($e in (ConvertTo-DroverStringList (Get-DroverDictValue (Load-DroverManifest $fullManifest) @('analyticRules')))) { [void]$known.Add((& $normalise $e)) } }
    $ruleFiles = [System.Collections.Generic.HashSet[string]]::new($ignoreCase)
    foreach ($fld in $res.Folders) { foreach ($r in $fld.Rules) { [void]$ruleFiles.Add($r.FilePath) } }

    # The manifest loads whole folders. One that also holds other content, such as Sigma rules or overlays, gets its rules added one by one
    $addedDirs = [System.Collections.Generic.List[string]]::new()
    $entries = [System.Collections.Generic.List[string]]::new()
    $sep = [System.IO.Path]::DirectorySeparatorChar
    foreach ($fld in @($res.Folders | Where-Object { -not $_.AlreadyCovered } | Sort-Object { $_.FolderPath.Length }, RelativeFolder)) {
        $path = $fld.FolderPath
        if (@($addedDirs | Where-Object { $path.StartsWith("$_$sep", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { continue }
        $onlyRules = $path -ine $manifestDir -and @(Get-ChildItem -LiteralPath $path -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.Name.StartsWith('._') -and $_.Extension -in '.yaml', '.yml', '.json' -and -not $ruleFiles.Contains($_.FullName) -and $_.FullName.Substring($path.Length) -notmatch '[\\/](?:\.[^\\/]+|bin|obj|node_modules)[\\/]' }).Count -eq 0
        if ($onlyRules) { if ($known.Add((& $normalise $fld.RelativeFolder))) { $entries.Add($fld.RelativeFolder); $addedDirs.Add($path) } }
        else {
            foreach ($r in @($fld.Rules | Where-Object { -not $_.AlreadyCovered })) {
                $entry = & $relative $r.FilePath
                if ($known.Add((& $normalise $entry))) { $entries.Add($entry) }
            }
        }
    }
    $entries.Sort($ignoreCase)
    $toAdd = $entries.ToArray()
    $written = $false

    if ($toAdd.Count -gt 0 -and -not $DryRun) {
        if (Test-Path -LiteralPath $fullManifest) {
            # Comments, and settings that Drover does not use, stay as they are
            $text = Add-DroverYamlListItems -Text ([System.IO.File]::ReadAllText($fullManifest)) -Key 'analyticRules' -Items $toAdd
            if (-not $text) { throw (Protect-DroverLogText "'$fullManifest' cannot be changed without losing part of what is in it. Add this to 'analyticRules' yourself: $($toAdd -join ', ')") }
            Write-DroverFileEnsuringDir -Path $fullManifest -Content $text | Out-Null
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
