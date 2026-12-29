# Operational, health, governance, and quality public functions

function Get-DroverDrift {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$ManifestPath,
        [switch]$IncludeUnmanaged,
        [switch]$Absorb,
        [switch]$Attribute
    )
    $client = Get-DroverRequiredClient
    $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath) $client.Target
    Write-Output (Invoke-DroverDriftDetect -Bundle $bundle -Client $client -IncludeUnmanaged:$IncludeUnmanaged -Absorb:$Absorb -Attribute:$Attribute)
}

function Backup-DroverWorkspace {
    [CmdletBinding(DefaultParameterSetName = 'File', SupportsShouldProcess)]
    param(
        [Parameter(ParameterSetName = 'File', Mandatory)][string]$OutputPath,
        [Parameter(ParameterSetName = 'Blob', Mandatory)][string]$StorageAccount,
        [Parameter(ParameterSetName = 'Blob', Mandatory)][string]$Container,
        [Parameter(ParameterSetName = 'Blob')][string]$Prefix,
        [Parameter(ParameterSetName = 'Blob')][ValidateRange(1, 10000)][Nullable[int]]$Keep = $null
    )
    $client = Get-DroverRequiredClient
    $res = Invoke-DroverBackupCreate -Client $client
    foreach ($w in $res.Manifest.Warnings) { Write-DroverWarning $w }
    $restorableKinds = @('contentPackages', 'savedSearches', 'watchlists', 'alertRules', 'automationRules', 'workbooks', 'defenderDetections')
    $anyRestorable = $false
    if ($res.Manifest.Counts) {
        foreach ($rk in $restorableKinds) {
            if ($res.Manifest.Counts -is [System.Collections.IDictionary] -and $res.Manifest.Counts.Contains($rk)) { $anyRestorable = $true; break }
            if ($res.Manifest.Counts.PSObject.Properties[$rk]) { $anyRestorable = $true; break }
        }
    }
    if (-not $anyRestorable -and @(Get-DroverBackupGaps -Warnings $res.Manifest.Warnings).Count -gt 0) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Backup of '$($client.Target.WorkspaceName)' could not read any restorable collection, so no backup file was written."), 'BackupFailed', [System.Management.Automation.ErrorCategory]::InvalidOperation, $client.Target.WorkspaceName))))
    }
    if ($PSCmdlet.ParameterSetName -eq 'File') {
        $p = Resolve-DroverPath $OutputPath
        if ($PSCmdlet.ShouldProcess($p, 'Write Sentinel workspace backup zip')) {
            Write-DroverAtomicBytes -Path $p -Bytes $res.ZipBytes | Out-Null
        }
    }
    else {
        # Same layout as 'drover backup create', so either tool can list and prune the other's backups
        $folder = Get-DroverBackupFolder $client.Target $Prefix
        $blobName = "$folder$($res.Manifest.CreatedAt.ToUniversalTime().ToString("yyyyMMdd'T'HHmmss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)).zip"
        if ($PSCmdlet.ShouldProcess("$StorageAccount/$Container/$blobName", 'Upload Sentinel workspace backup zip')) {
            [void](Invoke-DroverBlobRequest -Client $client -Method 'PUT' -StorageAccount $StorageAccount -Container $Container -BlobName $blobName -Content $res.ZipBytes)
            # An incomplete backup must not push out complete ones
            if ($null -ne $Keep -and @(Get-DroverBackupGaps -Warnings $res.Manifest.Warnings).Count -gt 0) { Write-DroverWarning 'Older backups were kept: this one is incomplete, so -Keep was not applied.' }
            elseif ($null -ne $Keep) { foreach ($gone in (Remove-DroverOldBackups -Client $client -StorageAccount $StorageAccount -Container $Container -Folder $folder -Keep $Keep)) { Write-DroverVerbose "Deleted old backup $gone" } }
        }
    }
    Write-Output $res.Manifest
}

function Restore-DroverWorkspace {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string]$Path,
        [string[]]$Kind = @(),
        [switch]$Overwrite,
        [switch]$DisableRules,
        [hashtable]$Rewrite = @{}
    )
    $client = Get-DroverRequiredClient
    $zipBytes = [System.IO.File]::ReadAllBytes((Resolve-DroverPath $Path))
    $dry = -not $PSCmdlet.ShouldProcess($client.Target.WorkspaceName, 'Restore Sentinel content from backup')
    foreach ($r in (Invoke-DroverBackupRestore -ZipBytes $zipBytes -Client $client -DryRun $dry -Overwrite:$Overwrite -DisableRules:$DisableRules -Kinds $Kind -Rewrites $Rewrite)) {
        if (-not $r.Succeeded) {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Could not restore $($r.ResourceType) '$($r.DisplayName)': $($r.Message)"), 'RestoreFailed', [System.Management.Automation.ErrorCategory]::WriteError, $r))))
        }
        Write-Output $r
    }
}

function Get-DroverRuleHealth {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 365)][int]$Days = 30,
        [switch]$SkipDependencies,
        [switch]$FlaggedOnly
    )
    $rep = Invoke-DroverRuleHealth -Client (Get-DroverRequiredClient) -Days $Days -CheckDependencies (-not $SkipDependencies)
    foreach ($w in $rep.Warnings) { Write-DroverWarning $w }
    foreach ($r in $rep.Rules) { if (-not $FlaggedOnly -or $r.Flags.Count -gt 0) { Write-Output $r } }
}

function Set-DroverAnalyticRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)][string[]]$Name = @(),
        [string]$WhereSeverity,
        [string]$WhereTactic,
        [string]$WhereTechnique,
        [ValidateSet('contenthub', 'custom')][string]$WhereSource,
        [string]$WhereKind,
        [switch]$EnabledOnly,
        [switch]$DisabledOnly,
        [ValidateSet('High', 'Medium', 'Low', 'Informational')][string]$Severity,
        [string]$QueryFrequency,
        [string]$QueryPeriod,
        [Nullable[bool]]$SuppressionEnabled = $null,
        [string]$SuppressionDuration,
        [Nullable[bool]]$CreateIncident = $null,
        [string[]]$AddTactic = @(),
        [string[]]$RemoveTactic = @(),
        [string]$AppendQuery,
        [switch]$AllMatches
    )

    if ($EnabledOnly -and $DisabledOnly) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -EnabledOnly or -DisabledOnly, not both.'), 'ConflictingEnabledFilters', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }

    $normFreq = if (-not [string]::IsNullOrWhiteSpace($QueryFrequency)) { ConvertTo-DroverIsoDuration $QueryFrequency $QueryFrequency } else { $null }
    $normPeriod = if (-not [string]::IsNullOrWhiteSpace($QueryPeriod)) { ConvertTo-DroverIsoDuration $QueryPeriod $QueryPeriod } else { $null }
    $normSupp = if (-not [string]::IsNullOrWhiteSpace($SuppressionDuration)) { ConvertTo-DroverIsoDuration $SuppressionDuration $SuppressionDuration } else { $null }
    $dummyTs = [TimeSpan]::Zero
    if ($normFreq -and -not (TryParse-DroverIsoDuration $normFreq ([ref]$dummyTs))) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryFrequency '$QueryFrequency'."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryFrequency))))
    }
    if ($normPeriod -and -not (TryParse-DroverIsoDuration $normPeriod ([ref]$dummyTs))) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryPeriod '$QueryPeriod'."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryPeriod))))
    }
    if ($normSupp -and -not (TryParse-DroverIsoDuration $normSupp ([ref]$dummyTs))) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -SuppressionDuration '$SuppressionDuration'."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $SuppressionDuration))))
    }
    if (-not [string]::IsNullOrWhiteSpace($AppendQuery)) {
        $checked = Build-DroverOverlaySuffix @{ queryAppend = $AppendQuery }
        if ($checked.Problems.Count -gt 0) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -AppendQuery: $($checked.Problems -join ' ')"), 'InvalidQueryAppend', [System.Management.Automation.ErrorCategory]::InvalidArgument, $AppendQuery))))
        }
    }
    foreach ($t in $AddTactic) {
        if (-not $script:DroverValidTactics.Contains($t)) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid MITRE tactic '$t' passed to -AddTactic."), 'InvalidTactic', [System.Management.Automation.ErrorCategory]::InvalidArgument, $t))))
        }
    }

    $hasEdit = $Severity -or $normFreq -or $normPeriod -or ($null -ne $SuppressionEnabled) -or $normSupp -or ($null -ne $CreateIncident) -or ($AddTactic.Count -gt 0) -or ($RemoveTactic.Count -gt 0) -or (-not [string]::IsNullOrWhiteSpace($AppendQuery))
    if (-not $hasEdit) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Nothing to change.'), 'NoEdit', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }

    # A misspelt value would match nothing, which looks the same as having nothing to do
    $badFilter = if ($WhereSeverity -and -not $script:DroverValidSeverities.Contains((Normalize-DroverSeverity $WhereSeverity))) { "There is no severity '$WhereSeverity' to filter by. Use High, Medium, Low or Informational." }
                 elseif ($WhereKind -and $WhereKind -notin $script:DroverRuleKinds) { "There is no rule kind '$WhereKind' to filter by. Use one of: $($script:DroverRuleKinds -join ', ')." }
    if ($badFilter) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new($badFilter), 'InvalidFilter', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }

    $hasFilter = $WhereSeverity -or $WhereTactic -or $WhereTechnique -or $WhereSource -or $WhereKind -or $EnabledOnly -or $DisabledOnly
    if ($Name.Count -eq 0 -and -not $hasFilter) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Pass -Name and/or a -Where* filter; refusing to edit every rule.'), 'Unscoped', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }

    $client = Get-DroverRequiredClient
    $live = @(Invoke-DroverClient -Client $client -Action 'ListAnalyticRules')
    $targets = if ($Name.Count -gt 0) {
        $sel = Select-DroverAnalyticRules -LiveRules $live -Selectors $Name -AllowMultiple:$AllMatches
        if (-not $sel.IsComplete) { throw (Protect-DroverLogText "Selectors not found: $($sel.NotFound -join ', '); ambiguous: $($sel.Ambiguous.Keys -join ', ').") }
        $sel.Rules
    } else { $live }

    $targets = @($targets | Where-Object {
        (-not $WhereSeverity -or $_.Severity -ieq (Normalize-DroverSeverity $WhereSeverity)) -and
        (-not $WhereKind -or $_.Kind -ieq $WhereKind) -and
        (-not $WhereTactic -or ($_.Tactics -contains $WhereTactic)) -and
        (-not $WhereTechnique -or @(@($_.Techniques) + @($_.SubTechniques) | Where-Object { $_ -ieq $WhereTechnique -or $_ -like "$WhereTechnique.*" }).Count -gt 0) -and
        (-not $EnabledOnly -or $_.Enabled) -and
        (-not $DisabledOnly -or -not $_.Enabled) -and
        (-not $WhereSource -or ($WhereSource -eq 'contenthub' -and -not [string]::IsNullOrWhiteSpace($_.AlertRuleTemplateName)) -or ($WhereSource -eq 'custom' -and [string]::IsNullOrWhiteSpace($_.AlertRuleTemplateName)))
    })

    $edit = @{}
    if ($Severity) { $edit['severity'] = Normalize-DroverSeverity $Severity }
    if ($normFreq) { $edit['queryFrequency'] = $normFreq }
    if ($normPeriod) { $edit['queryPeriod'] = $normPeriod }
    if ($null -ne $SuppressionEnabled) { $edit['suppressionEnabled'] = [bool]$SuppressionEnabled }
    if ($normSupp) { $edit['suppressionDuration'] = $normSupp }
    if ($null -ne $CreateIncident) { $edit['createIncident'] = [bool]$CreateIncident }
    if ($AddTactic.Count -gt 0) { $edit['addTactics'] = $AddTactic }
    if ($RemoveTactic.Count -gt 0) { $edit['removeTactics'] = $RemoveTactic }
    if (-not [string]::IsNullOrWhiteSpace($AppendQuery)) { $edit['queryAppend'] = $AppendQuery }

    if ($targets.Count -eq 0) { Write-DroverWarning 'No analytic rules matched, so nothing was changed.'; return }
    $dry = -not $PSCmdlet.ShouldProcess("$($targets.Count) analytic rule(s)", 'Update analytic rule properties')
    foreach ($r in $targets) {
        $id = Resolve-DroverRuleId $r
        $preview = ConvertFrom-DroverJson ((Build-DroverAnalyticRulePayload $r).properties | ConvertTo-Json -Depth 40)
        $fields = Edit-DroverRuleProperties -Properties $preview -Kind $r.Kind -Edit $edit
        if ($fields.Count -eq 0) {
            Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $true 'Unchanged' 'Already matches, or the change does not apply to this kind of rule')
            continue
        }
        $problem = Get-DroverEditProblem -Rule $r -Properties $preview
        if ($problem) {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("'$($r.DisplayName)' was not changed: $problem"), 'EditAnalyticRuleBlocked', [System.Management.Automation.ErrorCategory]::InvalidData, $r))))
            Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $false 'Blocked' "Not changed: $problem")
            continue
        }
        if ($dry) {
            Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $true 'WouldUpdate' ($fields -join ', '))
            continue
        }
        try {
            Invoke-DroverClient -Client $client -Action 'EditAnalyticRule' -Payload @{ Rule = $r; Edit = $edit }
            Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $true 'Updated' ($fields -join ', '))
        }
        catch {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'EditAnalyticRuleFailed', [System.Management.Automation.ErrorCategory]::WriteError, $r))))
            Write-Output (New-DroverItemDeploymentResult 'AnalyticRule' $id $r.DisplayName $false 'Failed' $_.Exception.Message)
        }
    }
}

function Update-DroverRuleTemplate {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$OverlayPath, [switch]$AcceptTemplateQuery, [switch]$NoGate, [switch]$Gcc)
    $client = Get-DroverRequiredClient
    $overlayWarnings = [System.Collections.Generic.List[string]]::new()
    $overlays = if (-not [string]::IsNullOrWhiteSpace($OverlayPath)) { Load-DroverOverlayFiles -Paths @((Resolve-DroverPath $OverlayPath)) -Warnings $overlayWarnings } else { $null }
    foreach ($w in $overlayWarnings) { Write-DroverWarning $w }
    $live = @(Invoke-DroverClient -Client $client -Action 'ListAnalyticRules')
    $templates = @(Invoke-DroverClient -Client $client -Action 'ListContentTemplates' | Where-Object ContentKind -ieq 'AnalyticsRule')
    $tplById = @{}
    foreach ($t in $templates) {
        if (-not $t.ContentId) { continue }
        $ck = $t.ContentId.ToLowerInvariant()
        if (-not $tplById.ContainsKey($ck) -or (ConvertTo-DroverNormalizedVersion $t.Version) -gt (ConvertTo-DroverNormalizedVersion $tplById[$ck].Version)) {
            $tplById[$ck] = $t
        }
    }

    $gate = $null
    $zeroVer = [version]::new(0, 0, 0, 0)
    foreach ($r in $live) {
        if ([string]::IsNullOrWhiteSpace($r.AlertRuleTemplateName)) { continue }
        $k = $r.AlertRuleTemplateName.ToLowerInvariant()
        if (-not $tplById.ContainsKey($k)) { continue }
        $tpl = $tplById[$k]
        if ([string]::IsNullOrWhiteSpace($tpl.Version)) { continue }
        $tplVer = ConvertTo-DroverNormalizedVersion $tpl.Version
        $depVer = ConvertTo-DroverNormalizedVersion $r.TemplateVersion
        $hasUpgrade = ($tplVer -gt $depVer) -or ($tplVer -eq $zeroVer -and $depVer -eq $zeroVer -and ($tpl.Version -ine $r.TemplateVersion))
        if (-not $hasUpgrade) { continue }
        $oldVersion = $r.TemplateVersion
        $id = Resolve-DroverRuleId $r
        $report = {
            param([string]$Action, [string[]]$Changes = @(), [bool]$Conflict = $false, [string]$Message)
            Write-Output ([PSCustomObject]@{ RuleId = $id; DisplayName = $r.DisplayName; FromVersion = $oldVersion; ToVersion = $tpl.Version; Action = $Action; TemplateChanges = $Changes; QueryConflict = $Conflict; Message = $(if ($Message) { $Message } else { $null }) })
        }
        $fresh = Get-DroverTemplateRule -Template $tpl -Target $client.Target
        if (-not $fresh) {
            # Raising only the version would mark the rule as current while it still ran the old query
            & $report 'Skipped' @() $false 'The template content is not available, so the rule was left as it is.'
            continue
        }
        $liveKind = if ($r.Kind) { $r.Kind } else { 'Scheduled' }; $newKind = if ($fresh.Kind) { $fresh.Kind } else { 'Scheduled' }
        if ($liveKind -ine $newKind) {
            # Taking only the query would mark the rule as current while it ran as a kind the query was not written for
            $why = "The template is now a $newKind rule, and Sentinel cannot turn a $liveKind rule into one. Create a new rule from the template, then delete this one."
            Write-DroverWarning "'$($r.DisplayName)' was not upgraded to v$($tpl.Version): $why"
            & $report 'Blocked' @('kind') $false $why
            continue
        }
        $overlay = $null
        if ($overlays) { foreach ($key in (Get-DroverRuleKeys $r) + @($r.DisplayName)) { if ($key -and $overlays.Contains($key)) { $overlay = $overlays[$key]; if ($null -eq $overlay) { $overlay = @{} }; break } } }
        $merge = Merge-DroverTemplateRule -Live $r -Template $fresh -ToVersion $tpl.Version -Overlay $overlay
        if (-not $NoGate) {
            if ($null -eq $gate) { $gate = Get-DroverUpgradeGate -Client $client }
            $broken = Test-DroverUpgradeGate -Gate $gate -Rule $merge.Rule -Gcc:$Gcc
            if ($broken) {
                Write-DroverWarning "'$($r.DisplayName)' was not upgraded to v$($tpl.Version): $broken"
                & $report 'GateFailed' $merge.Changes $merge.QueryConflict $broken
                continue
            }
        }
        if ($merge.QueryConflict -and -not $AcceptTemplateQuery) {
            Write-DroverWarning "'$($r.DisplayName)' was not upgraded to v$($tpl.Version): $($merge.Note)"
            & $report 'SkippedQueryConflict' $merge.Changes $true $merge.Note
            continue
        }
        $note = $null; $wanted = [TimeSpan]::Zero; $kept = [TimeSpan]::Zero
        if ($newKind -ieq 'Scheduled' -and $merge.Changes -contains 'query' -and (TryParse-DroverIsoDuration $fresh.QueryPeriod ([ref]$wanted)) -and (TryParse-DroverIsoDuration $merge.Rule.QueryPeriod ([ref]$kept)) -and $wanted -gt $kept) {
            $note = "The new query was written to look back $($fresh.QueryPeriod), but this rule keeps its queryPeriod of $($merge.Rule.QueryPeriod), so it may miss detections. Set queryPeriod in an overlay, or change it afterwards."
            Write-DroverWarning "'$($r.DisplayName)': $note"
        }
        if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText $r.DisplayName), "Upgrade template v$oldVersion -> v$($tpl.Version)")) {
            & $report 'WouldUpgrade' $merge.Changes $merge.QueryConflict $note
            continue
        }
        try {
            Invoke-DroverClient -Client $client -Action 'UpsertAnalyticRule' -Payload @{ Rule = $merge.Rule }
            & $report 'Upgraded' $merge.Changes $merge.QueryConflict $note
        }
        catch {
            $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'TemplateUpgradeFailed', [System.Management.Automation.ErrorCategory]::WriteError, $r))))
            & $report 'Failed' $merge.Changes $merge.QueryConflict $_.Exception.Message
        }
    }
}

function Test-DroverDefenderReadiness {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$ManifestPath)
    if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $b = Read-DroverBundle $ManifestPath
        Write-Output (Invoke-DroverDefenderReadinessCheck -Rules $b.AnalyticRules -AutomationRules $b.AutomationRules)
        return
    }
    $c = Get-DroverRequiredClient
    Write-Output (Invoke-DroverDefenderReadinessCheck -Rules (Invoke-DroverClient -Client $c -Action 'ListAnalyticRules') -AutomationRules (Invoke-DroverClient -Client $c -Action 'ListAutomationRules'))
}

function Export-DroverCoverage {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$ManifestPath, [string]$NavigatorLayerPath, [switch]$EnabledOnly)
    $rules = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) { (Read-DroverBundle $ManifestPath).AnalyticRules }
             else { Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'ListAnalyticRules' }
    if ($EnabledOnly) { $rules = @($rules | Where-Object Enabled) }
    if (-not [string]::IsNullOrWhiteSpace($NavigatorLayerPath)) {
        Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $NavigatorLayerPath) -Content (Build-DroverNavigatorLayer -Rules $rules) | Out-Null
    }
    foreach ($c in (Build-DroverCoverageByTechnique -Rules $rules)) { Write-Output $c }
}

function Get-DroverSourceHealth {
    [CmdletBinding()]
    param(
        [string[]]$Table = @(),
        [ValidateRange(1, 90)][int]$NewSinceDays = 7,
        [ValidateRange(2, 90)][int]$Days = 30,
        [switch]$DeepAll,
        [switch]$IncludeConnectors
    )
    if ($Days -le $NewSinceDays) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("-Days ($Days) must be greater than -NewSinceDays ($NewSinceDays), otherwise every table looks new."), 'InvalidLookbackWindow', [System.Management.Automation.ErrorCategory]::InvalidArgument, $Days))))
    }
    $rep = Invoke-DroverSourceHealth -Client (Get-DroverRequiredClient) -Tables $Table -NewSinceDays $NewSinceDays -Days $Days -DeepAll:$DeepAll -IncludeConnectors:$IncludeConnectors
    foreach ($w in $rep.Warnings) { Write-DroverWarning $w }
    foreach ($s in $rep.Sources) { if ($Table.Count -eq 0 -or $Table -contains $s.Table) { Write-Output $s } }
    if ($IncludeConnectors) { foreach ($c in $rep.Connectors) { Write-Output $c } }
}

function Test-DroverUpstreamContent {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string[]]$Path,
        [string]$SchemaPath,
        [switch]$Gcc,
        [string]$SkipListPath,
        [switch]$StrictTables
    )
    $schema = if (-not [string]::IsNullOrWhiteSpace($SchemaPath)) { Import-DroverSchemaFile $SchemaPath }
              else { Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'ExportSchema' }
    if (@(Get-DroverSchemaTableNames $schema).Count -eq 0) { Write-DroverWarning 'The workspace schema export returned no tables, so table and column checks are skipped.' }
    # Parsers called by bare name look like tables
    $functions = @()
    if ($script:DroverSession.Client) {
        try { $functions = @(Invoke-DroverClient -Client $script:DroverSession.Client -Action 'ListParsers' | ForEach-Object { $_.FunctionAlias } | Where-Object { $_ }) }
        catch { Write-DroverWarning "Workspace functions unavailable: $(($_.Exception.Message -split "`n")[0])" }
    }
    $rules = [System.Collections.Generic.List[object]]::new()
    $missing = [System.Collections.Generic.List[object]]::new()
    foreach ($f in (Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path $Path -Extensions @('.yaml', '.yml', '.json') -What 'analytic rule' -ResourceType 'AnalyticRule' -Failures $missing)) {
        foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $f -OnWarning { param($w) Write-DroverWarning $w })) { $rules.Add($r) }
    }
    $verdicts = Invoke-DroverUpstreamCheck -Rules $rules.ToArray() -SchemaCache $schema -Gcc:$Gcc -Functions $functions -StrictTables:$StrictTables
    if (-not [string]::IsNullOrWhiteSpace($SkipListPath) -and ($missing.Count -gt 0 -or $rules.Count -eq 0)) {
        # An incomplete list would let rules deploy that an earlier one held back
        Write-DroverWarning "The skip list was not written, because $(if ($missing.Count -gt 0) { 'a path does not exist' } else { 'no analytic rules were found' })."
    }
    elseif (-not [string]::IsNullOrWhiteSpace($SkipListPath)) {
        Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $SkipListPath) -Content (ConvertTo-DroverSkipList $verdicts) | Out-Null
    }
    foreach ($v in $verdicts) { Write-Output $v }
}

function Test-DroverRuleBacktest {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory, ValueFromPipeline)][object[]]$InputObject,
        [ValidateRange(1, 30)][int]$Days = 7,
        [double]$MaxAlertsPerDay = 20,
        [switch]$AllowNoData
    )
    begin {
        if ([double]::IsNaN($MaxAlertsPerDay) -or [double]::IsInfinity($MaxAlertsPerDay) -or $MaxAlertsPerDay -lt 0) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("-MaxAlertsPerDay must be a finite non-negative number (got $MaxAlertsPerDay)."), 'InvalidMaxAlertsPerDay', [System.Management.Automation.ErrorCategory]::InvalidArgument, $MaxAlertsPerDay))))
        }
        $rules = [System.Collections.Generic.List[object]]::new()
    }
    process {
        foreach ($o in $InputObject) {
            if ($o -is [string]) {
                foreach ($f in (Resolve-DroverInputFiles -Cmdlet $PSCmdlet -Path @($o) -Extensions @('.yaml', '.yml', '.json') -What 'analytic rule')) {
                    foreach ($r in (Load-DroverAnalyticRulesFromFile -FilePath $f)) { $rules.Add($r) }
                }
            }
            else { $rules.Add($o) }
        }
    }
    end {
        foreach ($res in (Invoke-DroverBacktest -Client (Get-DroverRequiredClient) -Rules $rules.ToArray() -Days $Days -MaxAlertsPerDay $MaxAlertsPerDay -RequireData (-not $AllowNoData))) {
            Write-Output $res
        }
    }
}

function Get-DroverTableUsage {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Table, [ValidateRange(1, 90)][int]$Days = 30)
    foreach ($u in (Invoke-DroverTableUsage -Client (Get-DroverRequiredClient) -FilterTable $Table -Days $Days)) { Write-Output $u }
}

function Find-DroverTableMigration {
    [CmdletBinding()]
    param([string[]]$CatalogPath = @(), [string[]]$PlaybookResourceGroup = @())
    $extra = @($CatalogPath | ForEach-Object { Resolve-DroverPath $_ })
    foreach ($f in (Invoke-DroverTableMigrationScan -Client (Get-DroverRequiredClient) -ExtraCatalogPaths $extra -PlaybookResourceGroups $PlaybookResourceGroup)) { Write-Output $f }
}

function Test-DroverWorkspaceDoctor {
    [CmdletBinding(DefaultParameterSetName = 'Unified')]
    param(
        [Parameter(ParameterSetName = 'Unified', Mandatory)][switch]$Unified,
        [Parameter(ParameterSetName = 'Install', Mandatory)][string]$InstallContentId
    )
    $client = Get-DroverRequiredClient
    if ($Unified) { Invoke-DroverDoctorUnified -Client $client } else { Invoke-DroverDoctorInstall -Client $client -ContentId $InstallContentId }
}

function Get-DroverFalsePositiveFix {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Position = 0)][string[]]$Id = @(), [string]$ExportPath, [switch]$Force)
    $allEntries = Load-DroverFpCatalog
    $unknown = @($Id | Where-Object { @($allEntries | ForEach-Object { $_.Id }) -notcontains $_ })
    if ($unknown.Count -gt 0) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Unknown catalogue ID(s): $($unknown -join ', '). Run Get-DroverFalsePositiveFix without -Id to list them."), 'UnknownFalsePositiveFix', [System.Management.Automation.ErrorCategory]::InvalidArgument, $Id))))
    }
    $entries = @($allEntries | Where-Object { $Id.Count -eq 0 -or ($Id -contains $_.Id) })
    if (-not [string]::IsNullOrWhiteSpace($ExportPath)) {
        $target = Resolve-DroverPath $ExportPath
        $rulesMap = [ordered]@{}
        $about = [System.Text.StringBuilder]::new("# Exported from the Drover false-positive catalogue. Review each entry before enabling it.`n")
        foreach ($e in $entries) {
            [void]$about.Append("#   $($e.TemplateId): $($e.Rule) (catalogue id $($e.Id), checked against v$($e.CheckedVersion)) $($e.Source)`n")
            $rulesMap[$e.TemplateId] = $e.Overlay
        }
        $yaml = $about.ToString() + (ConvertTo-DroverYaml @{ rules = $rulesMap })
        # Exported overlays are meant to be reviewed and edited, so a file that holds anything else is not replaced unless asked
        if (-not $Force -and [System.IO.File]::Exists($target)) {
            $old = [System.IO.File]::ReadAllText($target)
            if (-not [string]::IsNullOrWhiteSpace($old) -and $old.Replace("`r`n", "`n") -cne $yaml.Replace("`r`n", "`n")) {
                throw (Protect-DroverLogText "'$target' already has other content, and this export would replace it. Export to another file and list both under 'overlays', or replace it with -Force (--force in drover.ps1).")
            }
        }
        if ($PSCmdlet.ShouldProcess($target, 'Export false-positive fix overlays')) {
            Write-DroverFileEnsuringDir -Path $target -Content $yaml | Out-Null
        }
    }
    foreach ($e in $entries) { Write-Output $e }
}
