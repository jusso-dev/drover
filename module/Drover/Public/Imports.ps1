# Import & Get public functions for Sentinel content types

function Get-DroverAnalyticRule {
    [CmdletBinding()]
    param(
        [switch]$EnabledOnly,
        [switch]$DisabledOnly,
        [Parameter(Position = 0)][string]$Name
    )
    if ($EnabledOnly -and $DisabledOnly) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -EnabledOnly or -DisabledOnly, not both.'), 'ConflictingEnabledFilters', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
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
        [switch]$SkipExistingEnabled,
        [switch]$KeepEnabled,
        [switch]$Recurse = $true
    )

    begin {
        if ($Enable -and $Disable) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -Enable or -Disable, not both.'), 'ConflictingEnableFlags', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
        }
        if ($KeepEnabled -and ($Disable -or $SkipExistingEnabled)) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify only one of -KeepEnabled, -SkipExistingEnabled and -Disable.'), 'ConflictingEnableFlags', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
        }
        $collected = [System.Collections.Generic.List[object]]::new()
        # The IDs of rules read from their own files, also of those that could not be used
        $ownIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $seenFiles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    }

    process {
        $batchPaths = [System.Collections.Generic.List[string]]::new()
        $batchFiles = [System.Collections.Generic.List[string]]::new()

        if ($PSCmdlet.ParameterSetName -eq 'Object') {
            foreach ($o in $InputObject) {
                if ($o -is [System.IO.DirectoryInfo]) {
                    if ($o.Name -ieq '.git') { continue }
                    $matched = Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns @($o.FullName) -Extensions @('.yaml', '.yml', '.json') -Recurse:$Recurse -RecurseFilenameWildcards:$Recurse
                    Write-DroverVerbose "Resolved directory '$($o.FullName)' -> $($matched.Count) analytic rule file(s)."
                    foreach ($f in $matched) { $batchFiles.Add($f) }
                }
                elseif ($o -is [System.IO.FileInfo]) {
                    $batchFiles.Add($o.FullName)
                }
                elseif ($o -is [string]) {
                    $batchPaths.Add($o)
                }
                else {
                    if ($null -eq $o -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $o @('DisplayName') ''))) {
                        $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Analytic rule input object is null or missing DisplayName.'), 'MalformedAnalyticRule', [System.Management.Automation.ErrorCategory]::InvalidData, $o))))
                        continue
                    }
                    $valRep = New-DroverValidationReport
                    Invoke-DroverValidateAnalyticRule -Rule $o -Report $valRep
                    $errIssues = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
                    if ($errIssues.Count -gt 0) {
                        $reasons = ($errIssues | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                        $srcPath = [string](Get-DroverDictValue $o @('SourcePath') '')
                        $srcNote = if ($srcPath) { " from '$srcPath'" } else { '' }
                        $fullMsg = "Cannot import analytic rule '$($o.DisplayName)'${srcNote}: $reasons."
                        $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'AnalyticRuleValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $o))))
                        Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' (Resolve-DroverRuleId $o) $o.DisplayName $false 'Failed' $fullMsg ([timespan]::Zero) $srcPath)
                        continue
                    }
                    foreach ($ignored in @($valRep.Issues | Where-Object { $_.Code -eq 'DR-LD-003' })) { Write-DroverWarning "$($o.DisplayName): $($ignored.Message)" }
                    if ($Enable) { $o.Enabled = $true }
                    elseif ($Disable) { $o.Enabled = $false }
                    $collected.Add($o)
                }
            }
        }
        else {
            foreach ($p in $Path) { $batchPaths.Add($p) }
        }

        foreach ($rawPattern in $batchPaths) {
            $missingList = [System.Collections.Generic.List[object]]::new()
            $matched = Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns @($rawPattern) -Extensions @('.yaml', '.yml', '.json') -Recurse:$Recurse -RecurseFilenameWildcards:$Recurse -OnMissingPath {
                param($orig, $res)
                $missingList.Add([PSCustomObject]@{ Original = $orig; Resolved = $res })
            }
            if ($missingList.Count -gt 0) {
                foreach ($mp in $missingList) {
                    $msg = "Cannot import analytic rules from '$($mp.Original)' (resolved to '$($mp.Resolved)'): path does not exist."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([System.IO.FileNotFoundException]::new($msg, $mp.Resolved), 'PathNotFound', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $mp.Original))))
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' '' $mp.Original $false 'Failed' $msg ([timespan]::Zero) $mp.Resolved)
                }
                continue
            }
            if ($matched.Count -eq 0) {
                $scopeNote = if ($Recurse) { 'searched all child directories recursively' } else { 'top-level directory only; omit -Recurse:$false to search child directories' }
                Write-DroverWarning "No analytic rule files (.yaml, .yml, .json) matched '$rawPattern' ($scopeNote)."
                continue
            }
            Write-DroverVerbose "Resolved '$rawPattern' -> $($matched.Count) analytic rule file(s)."
            foreach ($f in $matched) { $batchFiles.Add($f) }
        }

        foreach ($filePath in $batchFiles) {
            $full = [System.IO.Path]::GetFullPath($filePath)
            if (-not $seenFiles.Add($full)) { continue }

            $fileErrors = [System.Collections.Generic.List[object]]::new()
            $loaded = Load-DroverAnalyticRulesFromFile -FilePath $full `
                -OnWarning { param($w) Write-DroverWarning $w } `
                -OnUnused { param($id) [void]$ownIds.Add($id) } `
                -OnError {
                    param($errId, $disp, $msg, $src)
                    $fileErrors.Add([PSCustomObject]@{ ErrorId = $errId; DisplayName = $disp; Message = $msg; SourcePath = $src })
                }

            # What another kind of file is called says nothing about rules
            if (@($fileErrors | Where-Object { $_.ErrorId -notin 'YamlNotAnalyticRule', 'JsonNotAnalyticRule' }).Count -gt 0) {
                $unused = @(Get-DroverFileRuleIds $full)
                # Nobody knows which rule an emptied file held, and its copy in a package would switch the live one off
                if ($unused.Count -eq 0) { $unused = @('*') }
                foreach ($id in $unused) { [void]$ownIds.Add($id) }
            }
            foreach ($fe in $fileErrors) {
                $fullMsg = "Cannot import analytic rule from '$($fe.SourcePath)': $($fe.Message)"
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), $fe.ErrorId, [System.Management.Automation.ErrorCategory]::InvalidData, $fe.SourcePath))))
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' '' $fe.DisplayName $false 'Failed' $fullMsg ([timespan]::Zero) $fe.SourcePath)
            }

            foreach ($r in @($loaded)) {
                if ($null -eq $r) { continue }
                if (-not $r.PSObject.Properties['FromPackage']) { [void]$ownIds.Add((Resolve-DroverRuleId $r)) }
                $valRep = New-DroverValidationReport
                Invoke-DroverValidateAnalyticRule -Rule $r -Report $valRep
                $errIssues = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
                if ($errIssues.Count -gt 0) {
                    $disp = if (-not [string]::IsNullOrWhiteSpace($r.DisplayName)) { $r.DisplayName } else { [System.IO.Path]::GetFileName($full) }
                    $reasons = ($errIssues | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                    $fullMsg = "Cannot import analytic rule '$disp' from '$full': $reasons."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'AnalyticRuleValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $full))))
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' (Resolve-DroverRuleId $r) $disp $false 'Failed' $fullMsg ([timespan]::Zero) $full)
                    continue
                }
                foreach ($warnIss in @($valRep.Issues | Where-Object { $_.Severity -eq 'Warning' })) {
                    if ($warnIss.Code -eq 'DR-LD-003') { Write-DroverWarning "$($r.DisplayName): $($warnIss.Message)"; continue }
                    Write-DroverVerbose "Validation warning for '$($r.DisplayName)' ($full): [$($warnIss.Code)] $($warnIss.Message)"
                }
                if ($Enable) { $r.Enabled = $true }
                elseif ($Disable) { $r.Enabled = $false }
                $collected.Add($r)
            }
        }
    }

    end {
        $enabledIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $enabledNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $mayDisable = -not $Disable -and @($collected | Where-Object { -not $_.Enabled }).Count -gt 0
        if (($SkipExistingEnabled -or $mayDisable) -and $script:DroverSession.Client) {
            foreach ($lr in (Invoke-DroverClient -Client $script:DroverSession.Client -Action 'ListAnalyticRules')) {
                if ($lr.Enabled) {
                    [void]$enabledIds.Add((Resolve-DroverRuleId $lr))
                    if ($lr.DisplayName) { [void]$enabledNames.Add($lr.DisplayName.Trim()) }
                }
            }
        }

        $read = @{}
        foreach ($rule in $collected) {
            $own = Resolve-DroverRuleId $rule
            $srcPath = [string](Get-DroverDictValue $rule @('SourcePath') '')
            # A solution has its rules as files and, switched off, in its package
            $note = if ($rule.PSObject.Properties['FromPackage'] -and $ownIds.Contains($own)) { 'The rule has its own file here, so its copy in the package was left out.' }
                    elseif ($rule.PSObject.Properties['FromPackage'] -and $ownIds.Contains('*')) { 'A file here is empty or damaged and could be this rule''s own, so its copy in the package was left out.' }
                    elseif ($read.ContainsKey($own)) { 'Another rule with the same ID was read first, so this one was left out.' }
            if ($note) {
                Write-DroverWarning "$($rule.DisplayName): $note"
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $own $rule.DisplayName $true 'Skipped' $note ([timespan]::Zero) $srcPath)
                continue
            }
            $read[$own] = $srcPath
            $id = Resolve-DroverImportId $rule 'AnalyticRule'
            if ($SkipExistingEnabled -and ($enabledIds.Contains($id) -or ($rule.DisplayName -and $enabledNames.Contains($rule.DisplayName.Trim())))) {
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'Skipped' 'Already enabled in workspace' ([timespan]::Zero) $srcPath)
                continue
            }
            if ($mayDisable -and -not $rule.Enabled -and $enabledIds.Contains($id)) {
                if ($KeepEnabled) { $rule.Enabled = $true }
                else {
                    $off = 'Not changed: this rule is switched on in the workspace and off in the file. Use -KeepEnabled to update it and leave it on, -SkipExistingEnabled to leave it as it is, or -Disable to switch it off.'
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("$($rule.DisplayName): $off"), 'LiveRuleWouldBeDisabled', [System.Management.Automation.ErrorCategory]::InvalidOperation, $rule))))
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $false 'Failed' $off ([timespan]::Zero) $srcPath)
                    continue
                }
            }
            if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($rule.DisplayName) ($id)"), 'Upsert Sentinel Analytic Rule')) {
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'WhatIf' 'Skipped by -WhatIf' ([timespan]::Zero) $srcPath)
                continue
            }
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $client = Get-DroverRequiredClient
                $callRes = Invoke-DroverClient -Client $client -Action 'UpsertAnalyticRule' -Payload @{ Rule = $rule } -CaptureError
                if ($callRes -is [hashtable] -and -not $callRes.Succeeded) {
                    $errMsg = if ($srcPath) { "Failed to upsert analytic rule '$($rule.DisplayName)' from '$srcPath': $($callRes.Exception.Message)" } else { $callRes.Exception.Message }
                    $wrappedEx = if ($srcPath) { [InvalidOperationException]::new($errMsg, $callRes.Exception) } else { $callRes.Exception }
                    $errRec = [System.Management.Automation.ErrorRecord]::new($wrappedEx, 'UpsertAnalyticRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $rule)
                    $PSCmdlet.WriteError((Protect-DroverError $errRec))
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $false 'Failed' $errMsg $sw.Elapsed $srcPath)
                }
                else {
                    Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $true 'Upserted' $null $sw.Elapsed $srcPath)
                }
            }
            catch {
                $errMsg = if ($srcPath) { "Failed to upsert analytic rule '$($rule.DisplayName)' from '$srcPath': $($_.Exception.Message)" } else { $_.Exception.Message }
                $wrappedEx = if ($srcPath) { [InvalidOperationException]::new($errMsg, $_.Exception) } else { $_.Exception }
                $errRec = [System.Management.Automation.ErrorRecord]::new($wrappedEx, 'UpsertAnalyticRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $rule)
                $PSCmdlet.WriteError((Protect-DroverError $errRec))
                Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $rule.DisplayName $false 'Failed' $errMsg $sw.Elapsed $srcPath)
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
        [object[]]$InputObject,

        [switch]$SkipValidation
    )

    begin { $hunts = [System.Collections.Generic.List[object]]::new(); $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $unusedNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    process {
        $missing = [System.Collections.Generic.List[object]]::new()
        $items = if ($PSCmdlet.ParameterSetName -eq 'Object') { $InputObject } else {
            $loaded = [System.Collections.Generic.List[object]]::new()
            foreach ($huntFile in (Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.kql', '.yaml', '.yml', '.json') -What 'hunting query' -ResourceType 'HuntingQuery' -Failures $missing)) {
                try {
                    foreach ($h in (Load-DroverHuntingQueriesFromFile -FilePath $huntFile -OnWarning { param($w) Write-DroverWarning $w } -OnNothing { param($file) if ($file -match '\.ya?ml$' -and @(Get-DroverFileNames $file).Count -eq 0) { [void]$unusedNames.Add('*') }; Write-DroverWarning "No hunting queries were found in '$file'." } -OnUnused { param($name) [void]$unusedNames.Add($(if ([System.IO.File]::ReadAllText($huntFile).Trim()) { $name } else { '*' })) })) { $loaded.Add($h) }
                }
                catch {
                    $fullMsg = "Cannot import hunting query from '$huntFile': $($_.Exception.Message)"
                    $found = @(Get-DroverFileNames $huntFile)
                    if ($found.Count -eq 0) { [void]$unusedNames.Add('*') }
                    foreach ($n in $found) { [void]$unusedNames.Add($n.Value) }
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'HuntingQueryLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $huntFile))))
                    $missing.Add((New-DroverItemDeploymentResult 'HuntingQuery' '' ([System.IO.Path]::GetFileName($huntFile)) $false 'Failed' $fullMsg ([timespan]::Zero) $huntFile))
                }
            }
            $loaded
        }
        foreach ($r in $missing) { Write-Output $r }
        foreach ($h in $items) {
            if ($null -eq $h -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $h @('DisplayName') ''))) {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('HuntingQuery input object is missing DisplayName.'), 'MalformedHuntingQuery', [System.Management.Automation.ErrorCategory]::InvalidData, $h))))
                continue
            }
            if (-not $h.PSObject.Properties['FromPackage'] -and -not $names.Add([string]$h.DisplayName)) { Write-DroverWarning "[DR-HQ-004] $($h.DisplayName): Another hunting query with this name is being imported as well." }
            if (-not $SkipValidation) {
                $valRep = New-DroverValidationReport
                Invoke-DroverValidateHuntingQuery -Hunt $h -Report $valRep
                foreach ($warnIss in @($valRep.Issues | Where-Object { $_.Severity -eq 'Warning' })) {
                    Write-DroverWarning "[$($warnIss.Code)] $($h.DisplayName): $($warnIss.Message)"
                }
                $errs = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
                if ($errs.Count -gt 0) {
                    $reasons = ($errs | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                    $fullMsg = "Cannot import hunting query '$($h.DisplayName)': $reasons."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'HuntingQueryValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $h))))
                    Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' (Resolve-DroverSearchId $h 'hunt') $h.DisplayName $false 'Failed' $fullMsg)
                    continue
                }
            }
            $hunts.Add($h)
        }
    }
    end {
        foreach ($h in $hunts) {
            if ($h.PSObject.Properties['FromPackage'] -and ($names.Contains([string]$h.DisplayName) -or $unusedNames.Contains([string]$h.DisplayName) -or $unusedNames.Contains('*'))) {
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' (Resolve-DroverSearchId $h 'hunt') $h.DisplayName $true 'Skipped' 'The hunting query has its own file here, so its copy in the package was left out.')
                continue
            }
            $id = Resolve-DroverImportId $h 'HuntingQuery'
            if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($h.DisplayName) ($id)"), 'Upsert Sentinel Hunting Query')) {
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' $id $h.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            try {
                Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertHuntingQuery' -Payload @{ Hunt = $h }
                Write-Output (New-DroverItemDeploymentResult 'HuntingQuery' $id $h.DisplayName $true 'Upserted')
            }
            catch {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertHuntingQueryFailed', [System.Management.Automation.ErrorCategory]::WriteError, $h))))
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
        [ValidateRange(1, 3650)][int]$ValidDays = 90,
        [string[]]$Labels = @(),
        [switch]$SkipValidation,
        [switch]$RedactThreatIntel
    )

    begin { $inds = [System.Collections.Generic.List[object]]::new() }
    process {
        if ($PSCmdlet.ParameterSetName -eq 'Object') {
            foreach ($i in $InputObject) {
                if ($null -eq $i -or [string]::IsNullOrWhiteSpace([string](Get-DroverDictValue $i @('Pattern') ''))) {
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('ThreatIntelIndicator is missing Pattern.'), 'MalformedThreatIntel', [System.Management.Automation.ErrorCategory]::InvalidData, $i))))
                } else { $inds.Add($i) }
            }
        }
        else {
            $missing = [System.Collections.Generic.List[object]]::new()
            $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.json', '.csv', '.txt', '.stix', '.ioc') -What 'threat intelligence' -ResourceType 'ThreatIntel' -Failures $missing)
            foreach ($r in $missing) { Write-Output $r }
            foreach ($f in $files) {
                try {
                    foreach ($i in (Parse-DroverThreatIntel -Content ([System.IO.File]::ReadAllText($f)) -Format $Format -Source $Source -TlpLevel $TlpLevel -Confidence $Confidence -ValidDays $ValidDays -Labels $Labels -SourcePath $f)) { $inds.Add($i) }
                }
                catch {
                    $fullMsg = "Cannot import threat intelligence from '$f': $($_.Exception.Message)"
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'ThreatIntelLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
                    Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' '' ([System.IO.Path]::GetFileName($f)) $false 'Failed' $fullMsg ([timespan]::Zero) $f)
                }
            }
        }
    }
    end {
        if ($inds.Count -eq 0) { return }
        $validInds = [System.Collections.Generic.List[object]]::new()
        if ($SkipValidation) {
            foreach ($ind in $inds) { $validInds.Add($ind) }
        }
        else {
            foreach ($ind in $inds) {
                $rep = New-DroverValidationReport
                Invoke-DroverValidateThreatIntel -Indicator $ind -Report $rep
                $errs = @($rep.Issues | Where-Object { $_.Severity -eq 'Error' })
                if ($errs.Count -gt 0) {
                    $indName = [string](Get-DroverDictValue $ind @('Name', 'RawValue') '(unnamed)')
                    $hide = $RedactThreatIntel -and (Test-DroverSensitiveTlp ([string](Get-DroverDictValue $ind @('TlpLevel') '')))
                    if ($hide) { $indName = '[REDACTED]' }
                    $reasons = ($errs | ForEach-Object { if ($hide) { "[$($_.Code)]" } else { "[$($_.Code)] $($_.Message.TrimEnd('.'))" } }) -join '; '
                    $fullMsg = "Cannot import threat indicator '$indName': $reasons."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'ThreatIntelValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $ind))))
                    Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' '' $indName $false 'Failed' $fullMsg)
                    continue
                }
                $validInds.Add($ind)
            }
        }
        if ($validInds.Count -eq 0) { return }
        if (-not $PSCmdlet.ShouldProcess("$($validInds.Count) STIX 2.1 indicator(s)", 'Upload Sentinel Threat Intelligence')) {
            Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($validInds.Count) indicator(s)" $true 'WhatIf' 'Skipped by -WhatIf')
            return
        }
        try {
            [void](Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UploadThreatIntel' -Payload @{ Indicators = $validInds.ToArray(); SourceSystem = $Source })
            Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($validInds.Count) indicator(s)" $true 'Uploaded')
        }
        catch {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UploadThreatIntelFailed', [System.Management.Automation.ErrorCategory]::WriteError, $validInds))))
            Write-Output (New-DroverItemDeploymentResult 'ThreatIntel' 'stix-upload' "$($validInds.Count) indicator(s)" $false 'Failed' $_.Exception.Message)
        }
    }
}

function Import-DroverWatchlist {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [string]$Alias,
        [string]$ItemsSearchKey,
        [string]$DisplayName,
        [string]$Description,
        [string]$Provider = 'Drover',
        [string[]]$Labels = @(),
        [switch]$SkipValidation
    )
    $missing = [System.Collections.Generic.List[object]]::new()
    $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.csv', '.json') -What 'watchlist' -ResourceType 'Watchlist' -Failures $missing)
    foreach ($r in $missing) { Write-Output $r }
    $providerSpecified = $PSBoundParameters.ContainsKey('Provider')
    # -Alias and -DisplayName are for one file. When another path does not exist, this file is not the only one that was meant
    $onlyFile = $files.Count -eq 1 -and $missing.Count -eq 0
    foreach ($resolved in $files) {
        $sidecar = Get-DroverWatchlistSidecar $resolved { param([string]$Text) Write-DroverWarning $Text }

        $effAlias = if ($onlyFile -and -not [string]::IsNullOrWhiteSpace($Alias)) { $Alias }
                    elseif ($sidecar -and (Get-DroverDictValue $sidecar @('alias'))) { [string](Get-DroverDictValue $sidecar @('alias')) }
                    else { '' }
        $effDisplay = if ($onlyFile -and -not [string]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName }
                      elseif ($sidecar -and (Get-DroverDictValue $sidecar @('displayName'))) { [string](Get-DroverDictValue $sidecar @('displayName')) }
                      else { $effAlias }
        $effDesc = if (-not [string]::IsNullOrWhiteSpace($Description)) { $Description }
                   elseif ($sidecar -and (Get-DroverDictValue $sidecar @('description'))) { [string](Get-DroverDictValue $sidecar @('description')) }
                   else { $null }
        $effKey = if (-not [string]::IsNullOrWhiteSpace($ItemsSearchKey)) { $ItemsSearchKey }
                  elseif ($sidecar -and (Get-DroverDictValue $sidecar @('itemsSearchKey'))) { [string](Get-DroverDictValue $sidecar @('itemsSearchKey')) }
                  else { '' }
        $effProvider = if ($providerSpecified) { $Provider }
                       elseif ($sidecar -and (Get-DroverDictValue $sidecar @('provider'))) { [string](Get-DroverDictValue $sidecar @('provider')) }
                       else { $Provider }
        $effLabels = @($Labels)
        if ($sidecar) {
            $sidecarLabels = ConvertTo-DroverStringList (Get-DroverDictValue $sidecar @('labels'))
            $effLabels = @($effLabels + $sidecarLabels | Select-Object -Unique)
        }

        try {
            $wl = Load-DroverWatchlistFromFile -Config @{ alias = $effAlias; displayName = $effDisplay; description = $effDesc; itemsSearchKey = $effKey; provider = $effProvider; labels = $effLabels; defaultDuration = [string](Get-DroverDictValue $sidecar @('defaultDuration') '') } -ResolvedPath $resolved
        }
        catch {
            $fullMsg = "Cannot import watchlist from '$resolved': $($_.Exception.Message)"
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'WatchlistLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $resolved))))
            if (-not $effAlias) { $effAlias = Get-DroverWatchlistAlias $resolved }
            Write-Output (New-DroverItemDeploymentResult 'Watchlist' $effAlias $(if ($effDisplay) { $effDisplay } else { $effAlias }) $false 'Failed' $fullMsg ([timespan]::Zero) $resolved)
            continue
        }
        if ([string]::IsNullOrWhiteSpace($wl.ItemsSearchKey) -and $wl.Items.Count -gt 0) {
            $firstRow = $wl.Items[0]
            if ($firstRow -is [System.Collections.IDictionary] -and $firstRow.Keys.Count -gt 0) {
                $wl.ItemsSearchKey = [string](@($firstRow.Keys)[0])
            }
        }
        if (-not $SkipValidation) {
            $valRep = New-DroverValidationReport
            Invoke-DroverValidateWatchlist -Watchlist $wl -Report $valRep
            $errs = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
            if ($errs.Count -gt 0) {
                $reasons = ($errs | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                $fullMsg = "Cannot import watchlist '$($wl.Alias)' from '$resolved': $reasons."
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'WatchlistValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $resolved))))
                Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $false 'Failed' $fullMsg ([timespan]::Zero) $resolved)
                continue
            }
            foreach ($warnIss in @($valRep.Issues | Where-Object { $_.Severity -eq 'Warning' })) {
                Write-DroverWarning "Watchlist '$($wl.Alias)': [$($warnIss.Code)] $($warnIss.Message)"
            }
        }
        if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($wl.Alias) ($($wl.Items.Count) items)"), 'Upsert Sentinel Watchlist')) {
            Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
            continue
        }
        try {
            Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
            Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $true "Upserted ($($wl.Items.Count) items)")
        }
        catch {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertWatchlistFailed', [System.Management.Automation.ErrorCategory]::WriteError, $wl))))
            Write-Output (New-DroverItemDeploymentResult 'Watchlist' $wl.Alias $wl.DisplayName $false 'Failed' $_.Exception.Message ([timespan]::Zero) $resolved)
        }
    }
}

function Import-DroverAutomationRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [switch]$SkipValidation
    )
    $missing = [System.Collections.Generic.List[object]]::new()
    $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.yaml', '.yml', '.json') -What 'automation rule' -ResourceType 'AutomationRule' -Failures $missing)
    foreach ($r in $missing) { Write-Output $r }
    foreach ($f in $files) {
        try {
            $loaded = @(Load-DroverAutomationRuleFromFile -FilePath $f)
        }
        catch {
            $fullMsg = "Cannot import automation rule from '$f': $($_.Exception.Message)"
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'AutomationRuleLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
            Write-Output (New-DroverItemDeploymentResult 'AutomationRule' '' ([System.IO.Path]::GetFileName($f)) $false 'Failed' $fullMsg ([timespan]::Zero) $f)
            continue
        }
        foreach ($r in $loaded) {
            $id = Resolve-DroverImportId $r 'AutomationRule'
            if (-not $SkipValidation) {
                $valRep = New-DroverValidationReport
                Invoke-DroverValidateAutomationRule -Rule $r -Report $valRep
                $errs = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
                if ($errs.Count -gt 0) {
                    $reasons = ($errs | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                    $fullMsg = "Cannot import automation rule '$($r.DisplayName)' from '$f': $reasons."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'AutomationRuleValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
                    Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $false 'Failed' $fullMsg ([timespan]::Zero) $f)
                    continue
                }
            }
            if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($r.DisplayName) ($id)"), 'Upsert Sentinel Automation Rule')) {
                Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            try {
                Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertAutomationRule' -Payload @{ Rule = $r }
                Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $true 'Upserted')
            }
            catch {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertAutomationRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $r))))
                Write-Output (New-DroverItemDeploymentResult 'AutomationRule' $id $r.DisplayName $false 'Failed' $_.Exception.Message ([timespan]::Zero) $f)
            }
        }
    }
}

function Import-DroverWorkbook {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [switch]$SkipValidation
    )
    $missing = [System.Collections.Generic.List[object]]::new()
    $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.json') -What 'workbook' -ResourceType 'Workbook' -Failures $missing)
    foreach ($r in $missing) { Write-Output $r }
    foreach ($f in $files) {
        try {
            $found = @(Load-DroverWorkbookFromFile -FilePath $f)
        }
        catch {
            $fullMsg = "Cannot import workbook from '$f': $($_.Exception.Message)"
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'WorkbookLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
            Write-Output (New-DroverItemDeploymentResult 'Workbook' '' ([System.IO.Path]::GetFileName($f)) $false 'Failed' $fullMsg ([timespan]::Zero) $f)
            continue
        }
        foreach ($wb in $found) {
            $id = Resolve-DroverImportId $wb 'Workbook'
            if (-not $SkipValidation) {
                $valRep = New-DroverValidationReport
                Invoke-DroverValidateWorkbook -Workbook $wb -Report $valRep
                $errs = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
                if ($errs.Count -gt 0) {
                    $reasons = ($errs | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                    $fullMsg = "Cannot import workbook '$($wb.DisplayName)' from '$f': $reasons."
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'WorkbookValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
                    Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $false 'Failed' $fullMsg ([timespan]::Zero) $f)
                    continue
                }
            }
            if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($wb.DisplayName) ($id)"), 'Upsert Sentinel Workbook')) {
                Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            try {
                Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertWorkbook' -Payload @{ Workbook = $wb }
                Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $true 'Upserted')
            }
            catch {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertWorkbookFailed', [System.Management.Automation.ErrorCategory]::WriteError, $wb))))
                Write-Output (New-DroverItemDeploymentResult 'Workbook' $id $wb.DisplayName $false 'Failed' $_.Exception.Message ([timespan]::Zero) $f)
            }
        }
    }
}

function Import-DroverParser {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [switch]$SkipValidation
    )
    $missing = [System.Collections.Generic.List[object]]::new()
    $files = @(Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.yaml', '.yml', '.kql') -What 'parser' -ResourceType 'KqlParser' -Failures $missing)
    foreach ($r in $missing) { Write-Output $r }
    foreach ($f in $files) {
        try {
            $p = Load-DroverParserFromFile -FilePath $f
        }
        catch {
            $fullMsg = "Cannot import KQL parser from '$f': $($_.Exception.Message)"
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg, $_.Exception), 'ParserLoadFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
            Write-Output (New-DroverItemDeploymentResult 'KqlParser' '' ([System.IO.Path]::GetFileName($f)) $false 'Failed' $fullMsg ([timespan]::Zero) $f)
            continue
        }
        $id = Resolve-DroverImportId $p 'KqlParser'
        if (-not $SkipValidation) {
            $valRep = New-DroverValidationReport
            Invoke-DroverValidateParser -Parser $p -Report $valRep
            $errs = @($valRep.Issues | Where-Object { $_.Severity -eq 'Error' })
            if ($errs.Count -gt 0) {
                $reasons = ($errs | ForEach-Object { "[$($_.Code)] $($_.Message.TrimEnd('.'))" }) -join '; '
                $fullMsg = "Cannot import KQL parser '$($p.FunctionAlias)' from '$f': $reasons."
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($fullMsg), 'ParserValidationFailed', [System.Management.Automation.ErrorCategory]::InvalidData, $f))))
                Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $false 'Failed' $fullMsg ([timespan]::Zero) $f)
                continue
            }
        }
        if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText "$($p.FunctionAlias) ($id)"), 'Upsert Sentinel KQL Parser')) {
            Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $true 'WhatIf' 'Skipped by -WhatIf')
            continue
        }
        try {
            Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'UpsertParser' -Payload @{ Parser = $p }
            Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $true 'Upserted')
        }
        catch {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'UpsertParserFailed', [System.Management.Automation.ErrorCategory]::WriteError, $p))))
            Write-Output (New-DroverItemDeploymentResult 'KqlParser' $id $p.FunctionAlias $false 'Failed' $_.Exception.Message ([timespan]::Zero) $f)
        }
    }
}
