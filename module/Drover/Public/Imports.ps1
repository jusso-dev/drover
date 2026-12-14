# Import & Get public functions for Sentinel content types

function Get-DroverAnalyticRule {
    [CmdletBinding()]
    param(
        [switch]$EnabledOnly,
        [switch]$DisabledOnly,
        [Parameter(Position = 0)][string]$Name
    )
    if ($EnabledOnly -and $DisabledOnly) {
        $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -EnabledOnly or -DisabledOnly, not both.'), 'ConflictingEnabledFilters', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))
    }
    $client = Get-DroverRequiredClient
    $pat = if (-not [string]::IsNullOrWhiteSpace($Name)) { [System.Management.Automation.WildcardPattern]::new($Name, [System.Management.Automation.WildcardOptions]::IgnoreCase) } else { $null }
    foreach ($r in (Invoke-DroverClient -Client $client -Action 'ListAnalyticRules')) {
        if ((-not $EnabledOnly -or $r.Enabled) -and (-not $DisabledOnly -or -not $r.Enabled) -and ($null -eq $pat -or $pat.IsMatch($r.DisplayName))) {
            Write-Output $r
        }
    }
}

function Import-DroverAnalyticRule {
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'Object', Mandatory, ValueFromPipeline)]
        [object[]]$InputObject,

        [switch]$Enable,
        [switch]$Disable,
        [switch]$SkipExistingEnabled
    )

    begin {
        if ($Enable -and $Disable) {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -Enable or -Disable, not both.'), 'ConflictingEnableFlags', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))
        }
        $collected = [System.Collections.Generic.List[object]]::new()
    }

    process {
        $items = [System.Collections.Generic.List[object]]::new()
        if ($PSCmdlet.ParameterSetName -eq 'Object') {
            foreach ($o in $InputObject) {
                if ($o -is [System.IO.FileInfo]) {
                    foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $o.FullName -OnWarning { param($w) Write-Warning $w })) { $items.Add($r) }
                }
                elseif ($o -is [string]) {
                    foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns @($o) -Extensions @('.yaml', '.yml', '.json'))) {
                        foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $f -OnWarning { param($w) Write-Warning $w })) { $items.Add($r) }
                    }
                }
                else { $items.Add($o) }
            }
        }
        else {
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.yaml', '.yml', '.json'))) {
                foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $f -OnWarning { param($w) Write-Warning $w })) { $items.Add($r) }
            }
        }

        foreach ($r in $items) {
            if ($null -eq $r -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $r @('DisplayName') ''))) {
                $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Analytic rule input object is null or missing DisplayName.'), 'MalformedAnalyticRule', [System.Management.Automation.ErrorCategory]::InvalidData, $r))
                continue
            }
            if ($Enable) { $r.Enabled = $true }
            elseif ($Disable) { $r.Enabled = $false }
            $collected.Add($r)
        }
    }

    end {
        $enabledIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $enabledNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($SkipExistingEnabled -and $script:DroverSession.Client) {
            foreach ($lr in (Invoke-DroverClient -Client $script:DroverSession.Client -Action 'ListAnalyticRules')) {
                if ($lr.Enabled) {
                    [void]$enabledIds.Add((Resolve-DroverRuleId $lr))
                    if ($lr.DisplayName) { [void]$enabledNames.Add($lr.DisplayName.Trim()) }
                }
            }
        }

        foreach ($rule in $collected) {
            $id = Resolve-DroverRuleId $rule
            if ($SkipExistingEnabled -and ($enabledIds.Contains($id) -or ($rule.DisplayName -and $enabledNames.Contains($rule.DisplayName.Trim())))) {
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'Skipped' 'Already enabled in workspace')
                continue
            }
            if (-not $PSCmdlet.ShouldProcess("$($rule.DisplayName) ($id)", 'Upsert Sentinel Analytic Rule')) {
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $client = Get-DroverRequiredClient
                $callRes = Invoke-DroverClient -Client $client -Action 'UpsertAnalyticRule' -Payload @{ Rule = $rule } -CaptureError
                if ($callRes -is [hashtable] -and -not $callRes.Succeeded) {
                    $errRec = [System.Management.Automation.ErrorRecord]::new($callRes.Exception, 'UpsertAnalyticRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $rule)
                    $PSCmdlet.WriteError($errRec)
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $false 'Failed' $callRes.Exception.Message $sw.Elapsed)
                }
                else {
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'Upserted' $null $sw.Elapsed)
                }
            }
            catch {
                $errRec = [System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertAnalyticRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $rule)
                $PSCmdlet.WriteError($errRec)
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $false 'Failed' $_.Exception.Message $sw.Elapsed)
            }
        }
    }
}

function Import-DroverHuntingQuery {
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'Object', Mandatory, ValueFromPipeline)]
        [object[]]$InputObject
    )

    begin { $hunts = [System.Collections.Generic.List[object]]::new() }
    process {
        $items = if ($PSCmdlet.ParameterSetName -eq 'Object') { $InputObject } else {
            $loaded = [System.Collections.Generic.List[object]]::new()
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.kql', '.yaml', '.yml', '.json'))) {
                foreach ($h in (Load-DroverHuntingQueriesFromFile -FilePath $f -OnWarning { param($w) Write-Warning $w })) { $loaded.Add($h) }
            }
            $loaded
        }
        foreach ($h in $items) {
            if ($null -eq $h -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $h @('DisplayName') ''))) {
                $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('HuntingQuery input object is missing DisplayName.'), 'MalformedHuntingQuery', [System.Management.Automation.ErrorCategory]::InvalidData, $h))
                continue
            }
            $hunts.Add($h)
        }
    }
    end {
        foreach ($h in $hunts) {
            $id = Resolve-DroverSearchId $h 'hunt'
            if (-not $PSCmdlet.ShouldProcess("$($h.DisplayName) ($id)", 'Upsert Sentinel Hunting Query')) {
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' $id $h.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            try {
                Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertHuntingQuery' -Payload @{ Hunt = $h }
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' $id $h.DisplayName $true 'Upserted')
            }
            catch {
                $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertHuntingQueryFailed', [System.Management.Automation.ErrorCategory]::WriteError, $h))
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' $id $h.DisplayName $false 'Failed' $_.Exception.Message)
            }
        }
    }
}

function Import-DroverThreatIntel {
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory)][string[]]$Path,
        [Parameter(ParameterSetName = 'Object', Mandatory, ValueFromPipeline)][object[]]$InputObject,
        [ValidateSet('Auto', 'Stix', 'Misp', 'Csv', 'Txt')][string]$Format = 'Auto',
        [string]$Source = 'Drover',
        [string]$TlpLevel = 'TLP:AMBER',
        [ValidateRange(0, 100)][int]$Confidence = 75,
        [int]$ValidDays = 90,
        [string[]]$Labels = @()
    )

    begin { $inds = [System.Collections.Generic.List[object]]::new() }
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Object') {
            foreach ($i in $InputObject) {
                if ($null -eq $i -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $i @('Pattern') ''))) {
                    $PSCmdlet.WriteError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('ThreatIntelIndicator is missing Pattern.'), 'MalformedThreatIntel', [System.Management.Automation.ErrorCategory]::InvalidData, $i))
                } else { $inds.Add($i) }
            }
        }
        else {
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.json', '.csv', '.txt', '.stix', '.ioc'))) {
                foreach ($i in (Parse-DroverThreatIntel -Content ([System.IO.File]::ReadAllText($f)) -Format $Format -Source $Source -TlpLevel $TlpLevel -Confidence $Confidence -ValidDays $ValidDays -Labels $Labels -SourcePath $f)) { $inds.Add($i) }
            }
        }
    }
    end {
        if ($inds.Count -eq 0) { return }
        if (-not $PSCmdlet.ShouldProcess("$($inds.Count) STIX 2.1 indicator(s)", 'Upload Sentinel Threat Intelligence')) {
            Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($inds.Count) indicator(s)" $true 'WhatIf' 'Skipped by -WhatIf')
            return
        }
        [void](Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UploadThreatIntel' -Payload @{ Indicators = $inds.ToArray(); SourceSystem = $Source })
        Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($inds.Count) indicator(s)" $true 'Uploaded')
    }
}

function Import-DroverWatchlist {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Alias,
        [Parameter(Mandatory)][string]$ItemsSearchKey,
        [string]$DisplayName,
        [string]$Description,
        [string]$Provider = 'Drover',
        [string[]]$Labels = @()
    )
    $resolved = Resolve-DroverPath $Path
    $wl = Load-DroverWatchlistFromFile -Config @{ alias = $Alias; displayName = $DisplayName; description = $Description; itemsSearchKey = $ItemsSearchKey; provider = $Provider; labels = $Labels } -ResolvedPath $resolved
    if (-not $PSCmdlet.ShouldProcess("$($wl.Alias) ($($wl.Items.Count) items)", 'Upsert Sentinel Watchlist')) {
        Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
        return
    }
    Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
    Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $true "Upserted ($($wl.Items.Count) items)")
}

function Import-DroverAutomationRule {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0, Mandatory)][string[]]$Path)
    foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.yaml', '.yml', '.json'))) {
        $r = Load-DroverAutomationRuleFromFile -FilePath $f
        $id = Resolve-DroverRuleId $r
        if (-not $PSCmdlet.ShouldProcess("$($r.DisplayName) ($id)", 'Upsert Sentinel Automation Rule')) {
            Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
            continue
        }
        Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertAutomationRule' -Payload @{ Rule = $r }
        Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $true 'Upserted')
    }
}

function Import-DroverWorkbook {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0, Mandatory)][string[]]$Path)
    foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.json'))) {
        $wb = Load-DroverWorkbookFromFile -FilePath $f
        $id = Resolve-DroverWorkbookId $wb
        if (-not $PSCmdlet.ShouldProcess("$($wb.DisplayName) ($id)", 'Upsert Sentinel Workbook')) {
            Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
            continue
        }
        Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertWorkbook' -Payload @{ Workbook = $wb }
        Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $true 'Upserted')
    }
}

function Import-DroverParser {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0, Mandatory)][string[]]$Path)
    foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.yaml', '.yml', '.kql'))) {
        $p = Load-DroverParserFromFile -FilePath $f
        $id = Resolve-DroverSearchId $p 'parser'
        if (-not $PSCmdlet.ShouldProcess("$($p.FunctionAlias) ($id)", 'Upsert Sentinel KQL Parser')) {
            Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $true 'WhatIf' 'Skipped by -WhatIf')
            continue
        }
        Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertParser' -Payload @{ Parser = $p }
        Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $true 'Upserted')
    }
}
