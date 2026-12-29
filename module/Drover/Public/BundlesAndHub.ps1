# Bundle, Content Hub, Validation, Discovery, Scaffold, and Plan Display public functions

function Get-DroverContentHubSolution {
    [CmdletBinding()]
    param([Parameter(Position = 0)][string]$Filter, [switch]$InstalledOnly)
    $client = Get-DroverRequiredClient
    $pkgs = if ($InstalledOnly) { Invoke-DroverClient -Client $client -Action 'ListInstalledPackages' }
            else { Invoke-DroverClient -Client $client -Action 'ListContentHubCatalog' -Payload @{ Filter = $Filter } }
    foreach ($p in $pkgs) {
        if (-not $InstalledOnly -or [string]::IsNullOrWhiteSpace($Filter) -or $p.DisplayName -like "*$Filter*" -or $p.ContentId -like "*$Filter*") {
            Write-Output $p
        }
    }
}

function Install-DroverContentHubSolution {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)][string[]]$ContentId,
        [string]$Version,
        [switch]$DeployAnalyticRules,
        [switch]$EnableRules,
        [string[]]$IncludeTemplate = @(),
        [string[]]$ExcludeTemplate = @(),
        [string]$SeverityOverride
    )
    process {
        foreach ($id in $ContentId) {
            # A preview works without a connection, and then cannot check the catalogue
            $offered = if ($script:DroverSession.Client) { Get-DroverOfferedSolutionVersion -Client $script:DroverSession.Client -ContentId $id } else { $null }
            $problem = if ($null -eq $offered) { if ($script:DroverSession.Client -and -not [string]::IsNullOrWhiteSpace($Version)) { "The Content Hub catalogue could not be read, so version $Version of '$id' could not be confirmed. Try again, or leave the version out." } }
                       elseif ($offered -eq '') { "'$id' was not found in the Content Hub catalogue. Check the ID with Get-DroverContentHubSolution." }
                       elseif (-not [string]::IsNullOrWhiteSpace($Version) -and (ConvertTo-DroverNormalizedVersion $Version) -ne (ConvertTo-DroverNormalizedVersion $offered)) { "Content Hub offers version $offered of '$id', not $Version. Leave the version out to install it." }
                       else { '' }
            if ($problem) {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($problem), 'SolutionNotOffered', [System.Management.Automation.ErrorCategory]::ObjectNotFound, $id))))
                Write-Output (New-DroverItemDeploymentResult 'ContentHubSolution' $id $id $false 'Failed' $problem)
                continue
            }
            if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText $id), 'Install Sentinel Content Hub Solution')) {
                Write-Output (New-DroverItemDeploymentResult 'ContentHubSolution' $id $id $true 'WhatIf' 'Skipped by -WhatIf')
                continue
            }
            $client = Get-DroverRequiredClient
            Invoke-DroverClient -Client $client -Action 'InstallContentHubSolution' -Payload @{ ContentId = $id; Version = $Version }
            Write-Output (New-DroverItemDeploymentResult 'ContentHubSolution' $id $id $true 'Installed' $(if ($offered) { "v$offered" } else { $null }))
            if ($DeployAnalyticRules) {
                Invoke-DroverTemplateRuleDeployment -Client $client -Solution @{ ContentId = $id; EnableDeployedRules = [bool]$EnableRules; IncludeTemplates = $IncludeTemplate; ExcludeTemplates = $ExcludeTemplate; SeverityOverride = $SeverityOverride }
            }
        }
    }
}

function Export-DroverSchema {
    [CmdletBinding()]
    param([Parameter(Position = 0, Mandatory)][string]$OutputPath)
    $schema = Invoke-DroverClient -Client (Get-DroverRequiredClient) -Action 'ExportSchema'
    $full = Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $OutputPath) -Content ($schema | ConvertTo-Json -Depth 20)
    Write-Output $full
}

function Test-DroverContent {
    [CmdletBinding(DefaultParameterSetName = 'Manifest')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Manifest', Mandatory)][string]$ManifestPath,
        [Parameter(ParameterSetName = 'Object', Mandatory, ValueFromPipeline)][object[]]$InputObject,
        [string]$SchemaPath,
        [switch]$TestQuery,
        [switch]$RedactThreatIntel
    )

    begin {
        $rules = [System.Collections.Generic.List[object]]::new()
        $hunts = [System.Collections.Generic.List[object]]::new()
        $tis   = [System.Collections.Generic.List[object]]::new()
        $wls   = [System.Collections.Generic.List[object]]::new()
        $autos = [System.Collections.Generic.List[object]]::new()
        $wbs   = [System.Collections.Generic.List[object]]::new()
        $prss  = [System.Collections.Generic.List[object]]::new()
    }

    process {
        if ($PSCmdlet.ParameterSetName -ne 'Object') { return }
        foreach ($item in $InputObject) {
            if ($null -eq $item) { continue }
            $tn = ($item.PSObject.TypeNames | Select-Object -First 1 -Wait)
            switch ($tn) {
                'Drover.AnalyticRule'         { $rules.Add($item) }
                'Drover.HuntingQuery'         { $hunts.Add($item) }
                'Drover.ThreatIntelIndicator' { $tis.Add($item) }
                'Drover.Watchlist'            { $wls.Add($item) }
                'Drover.AutomationRule'       { $autos.Add($item) }
                'Drover.Workbook'             { $wbs.Add($item) }
                'Drover.KqlParser'            { $prss.Add($item) }
                'Drover.YaraConversionResult' {
                    foreach ($r in $item.AnalyticRules) { $rules.Add($r) }
                    foreach ($h in $item.HuntingQueries) { $hunts.Add($h) }
                    foreach ($t in $item.ExtractedIndicators) { $tis.Add($t) }
                }
                'Drover.Bundle' {
                    foreach ($r in $item.AnalyticRules) { $rules.Add($r) }
                    foreach ($h in $item.HuntingQueries) { $hunts.Add($h) }
                    foreach ($t in $item.ThreatIntelIndicators) { $tis.Add($t) }
                    foreach ($w in $item.Watchlists) { $wls.Add($w) }
                    foreach ($a in $item.AutomationRules) { $autos.Add($a) }
                    foreach ($wb in $item.Workbooks) { $wbs.Add($wb) }
                    foreach ($p in $item.Parsers) { $prss.Add($p) }
                }
                default {
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Unsupported input type '$tn' passed to Test-DroverContent."), 'UnsupportedContentType', [System.Management.Automation.ErrorCategory]::InvalidData, $item))))
                }
            }
        }
    }

    end {
        $bundle = if ($PSCmdlet.ParameterSetName -eq 'Manifest') {
            Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
        } else {
            [PSCustomObject]@{
                PSTypeName            = 'Drover.Bundle'
                Name                  = 'piped-content'
                ContentHubSolutions   = @()
                AnalyticRules         = $rules.ToArray()
                HuntingQueries        = $hunts.ToArray()
                ThreatIntelIndicators = $tis.ToArray()
                Watchlists            = $wls.ToArray()
                AutomationRules       = $autos.ToArray()
                Workbooks             = $wbs.ToArray()
                Parsers               = $prss.ToArray()
                LoadWarnings          = @()
            }
        }
        $schema = if (-not [string]::IsNullOrWhiteSpace($SchemaPath)) { Import-DroverSchemaFile $SchemaPath } else { $null }
        $client = if ($TestQuery) { Get-DroverRequiredClient } else { $null }
        $report = Invoke-DroverValidateBundle -Bundle $bundle -SchemaCache $schema -LiveClient $client -TestQuery:$TestQuery
        if ($RedactThreatIntel) { $report.Issues = @(Hide-DroverThreatIntelIssues @($report.Issues) $true $bundle) }
        Write-Output $report
    }
}

function Get-DroverPlan {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$ManifestPath,
        [switch]$Offline,
        [string]$StatePath,
        [switch]$Prune,
        [switch]$SkipExistingEnabled,
        [switch]$KeepEnabled,
        [string]$PlanOut,
        [switch]$RedactThreatIntel
    )
    if ($KeepEnabled -and $SkipExistingEnabled) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -KeepEnabled or -SkipExistingEnabled, not both.'), 'ConflictingEnableFlags', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }
    $client = if ($Offline) { $null } else { $script:DroverSession.Client }
    $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath) $(if ($client) { $client.Target })
    $state  = if (-not [string]::IsNullOrWhiteSpace($StatePath)) { Load-DroverState (Resolve-DroverPath $StatePath) } else { $null }
    if ($Prune -and -not $state) { Write-DroverWarning '-Prune has no effect without -StatePath: Drover only removes what the state file says it deployed.' }
    if ($KeepEnabled) { Set-DroverKeepEnabled $bundle $client }
    $plan   = Build-DroverDeploymentPlan -Bundle $bundle -Client $client -State $state -IncludeOrphans:$Prune -SkipExistingEnabled:$SkipExistingEnabled
    if ($plan.SwitchedOff.Count -gt 0) { Write-DroverWarning (Get-DroverSwitchedOffText $plan) }
    if ($RedactThreatIntel) { $plan.Validation.Issues = @(Hide-DroverThreatIntelIssues @($plan.Validation.Issues) $true $bundle) }
    if (-not [string]::IsNullOrWhiteSpace($PlanOut)) {
        Save-DroverSignedPlan -Plan $plan -BundleName $bundle.Name -WorkspaceKey (Build-DroverWorkspaceKey $(if ($client) { $client.Target } else { $null })) -OutputPath (Resolve-DroverPath $PlanOut) -Content $bundle
    }
    Write-Output $plan
}

function Import-DroverBundle {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0, Mandatory)][string]$ManifestPath,
        [ValidateRange(1, 16)][int]$MaxConcurrency = 4,
        [switch]$SkipValidation,
        [switch]$Force,
        [switch]$Prune,
        [switch]$ForceTarget,
        [string]$StatePath,
        [string]$PlanIn,
        [Nullable[int]]$MaxChanges = $null,
        [switch]$SyncRevocations,
        [switch]$SkipExistingEnabled,
        [switch]$KeepEnabled,
        [switch]$DisableLiveRules,
        [switch]$RedactThreatIntel
    )
    if ($KeepEnabled -and $SkipExistingEnabled) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new('Specify either -KeepEnabled or -SkipExistingEnabled, not both.'), 'ConflictingEnableFlags', [System.Management.Automation.ErrorCategory]::InvalidArgument, $null))))
    }

    if ($null -ne $MaxChanges -and [int]$MaxChanges -lt 0) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("-MaxChanges must be zero or positive (got $([int]$MaxChanges))."), 'InvalidMaxChanges', [System.Management.Automation.ErrorCategory]::InvalidArgument, $MaxChanges))))
    }

    $resolved = Resolve-DroverPath $ManifestPath
    $manifest = Load-DroverManifest $resolved
    $baseDir  = [System.IO.Path]::GetDirectoryName($resolved)
    $st = $script:DroverSession.Target
    $found = Find-DroverManifestTarget -Manifest $manifest -Workspace $st
    if ($found.Count -gt 0 -and $st -and -not $found.Target -and -not $ForceTarget) {
        $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Target mismatch: the active session is connected to '$($st.SubscriptionId)/$($st.ResourceGroupName)/$($st.WorkspaceName)', which is not in the 'targets' list of manifest '$ManifestPath'. Pass -ForceTarget to deploy there anyway."), 'WorkspaceTargetMismatch', [System.Management.Automation.ErrorCategory]::InvalidOperation, $null))))
    }
    if ($found.Note) { Write-DroverWarning $(if ($found.Count -gt 1) { "$($found.Note) To deploy to every workspace in the list, use the CLI ('drover apply')." } else { $found.Note }) }
    $bundle   = Load-DroverBundle -Manifest $manifest -BaseDir $baseDir -Settings (Get-DroverDictValue $found.Target @('overlays'))

    $mw = Get-DroverDictValue $manifest @('workspace')
    if (-not $ForceTarget -and $st -and $mw -and $found.Count -eq 0) {
        $mwWs  = [string](Get-DroverDictValue $mw @('workspaceName') '')
        $mwSub = [string](Get-DroverDictValue $mw @('subscriptionId') '')
        $mwRg  = [string](Get-DroverDictValue $mw @('resourceGroupName') '')
        if (($mwWs -and $mwWs -ine $st.WorkspaceName) -or ($mwSub -and $mwSub -ine $st.SubscriptionId) -or ($mwRg -and $mwRg -ine $st.ResourceGroupName)) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("Target mismatch: manifest '$ManifestPath' targets '$mwSub/$mwRg/$mwWs', but active session is connected to '$($st.SubscriptionId)/$($st.ResourceGroupName)/$($st.WorkspaceName)'. Pass -ForceTarget to override."), 'WorkspaceTargetMismatch', [System.Management.Automation.ErrorCategory]::InvalidOperation, $mw))))
        }
    }

    if (-not $SkipValidation) {
        $val = Invoke-DroverValidateBundle -Bundle $bundle
        $shown = @(Hide-DroverThreatIntelIssues @($val.Issues) $RedactThreatIntel $bundle)
        foreach ($warnIss in ($shown | Where-Object Severity -eq 'Warning')) {
            Write-DroverWarning "[$($warnIss.Code)] $($warnIss.ResourceType)/$($warnIss.ResourceName): $($warnIss.Message)"
        }
        if (-not $val.IsValid) {
            foreach ($iss in ($shown | Where-Object Severity -eq 'Error')) {
                $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("[$($iss.Code)] $($iss.ResourceType)/$($iss.ResourceName): $($iss.Message)"), $iss.Code, [System.Management.Automation.ErrorCategory]::InvalidData, $iss))))
            }
            return
        }
    }

    $sp = if (-not [string]::IsNullOrWhiteSpace($StatePath)) { Resolve-DroverPath $StatePath } else { $null }
    if (-not $sp -and $Prune) { Write-DroverWarning '-Prune has no effect without -StatePath: Drover only removes what the state file says it deployed.' }
    if (-not $sp -and $SyncRevocations) { Write-DroverWarning '-SyncRevocations has no effect without -StatePath: the state file lists the indicators each feed had before.' }
    if ($KeepEnabled) { Set-DroverKeepEnabled $bundle $script:DroverSession.Client }
    if (-not $PSCmdlet.ShouldProcess((Protect-DroverLogText $bundle.Name), 'Deploy Drover Bundle to Microsoft Sentinel')) {
        $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $script:DroverSession.Client -State $(if ($sp) { Load-DroverState $sp } else { $null }) -IncludeOrphans:$Prune -SkipExistingEnabled:$SkipExistingEnabled
        if (-not $DisableLiveRules -and $plan.SwitchedOff.Count -gt 0) { Write-DroverWarning (Get-DroverSwitchedOffText $plan) }
        $res = @($plan.Items | ForEach-Object {
            $possible = $_.ResourceType -ne 'ContentHubSolution' -or $_.Reason -ne $script:DroverSolutionNotOffered
            New-DroverItemDeploymentResult $_.ResourceType $_.ResourceId $_.DisplayName $possible $(if ($possible) { "Would$($_.Operation)" } else { 'Failed' }) $_.Reason
        })
        Write-Output (New-DroverDeploymentSummary -DryRun $true -Results $res)
        return
    }

    $client = Get-DroverRequiredClient
    $reviewed = $null
    if (-not [string]::IsNullOrWhiteSpace($PlanIn)) {
        $artifact = Load-DroverSignedPlan -PlanPath (Resolve-DroverPath $PlanIn) -ExpectedWorkspaceKey (Build-DroverWorkspaceKey $client.Target)
        Assert-DroverPlanCovers $artifact $bundle
        Assert-DroverWorkspaceUnchanged -Reviewed $artifact.plan -Bundle $bundle -Client $client -SkipExistingEnabled $SkipExistingEnabled -State $(if ($sp) { Load-DroverState $sp } else { $null }) -Prune $Prune
        $reviewed = $artifact.plan
    }
    elseif (-not $DisableLiveRules -and @($bundle.AnalyticRules | Where-Object { $_ -and -not $_.Enabled }).Count -gt 0) {
        # A rule pack has its rules switched off, and importing it again must not quietly switch off what the SOC has switched on
        $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $client -State $(if ($sp) { Load-DroverState $sp } else { $null }) -IncludeOrphans:$Prune -SkipExistingEnabled:$SkipExistingEnabled
        if ($plan.SwitchedOff.Count -gt 0) {
            $PSCmdlet.ThrowTerminatingError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([InvalidOperationException]::new("$(Get-DroverSwitchedOffText $plan) Nothing was changed."), 'LiveRulesWouldBeDisabled', [System.Management.Automation.ErrorCategory]::InvalidOperation, $ManifestPath))))
        }
        if (-not $Force) { $reviewed = $plan }
    }
    Write-Output (Invoke-DroverDeployBundle -Bundle $bundle -Client $client -DryRun $false -Force:$Force -Prune:$Prune -StatePath $sp -MaxChanges $MaxChanges -SkipExistingEnabled:$SkipExistingEnabled -SyncRevocations:$SyncRevocations -ReviewedPlan $reviewed)
}

function Export-DroverBundle {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$OutputDirectory,
        [switch]$EnabledOnly,
        [switch]$AnalyticRulesOnly,
        [switch]$Force
    )
    Write-Output (Invoke-DroverExportBundle -Client (Get-DroverRequiredClient) -OutputDirectory (Resolve-DroverPath $OutputDirectory) -EnabledOnly:$EnabledOnly -AnalyticRulesOnly:$AnalyticRulesOnly -Force:$Force)
}

function Find-DroverAnalyticRule {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)][string]$Path = '.',
        [string]$ManifestPath,
        [switch]$Add,
        [string]$Name
    )
    $root = Resolve-DroverPath $Path
    $defaultManifest = Join-Path $root 'drover.yaml'
    $mp = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) { Resolve-DroverPath $ManifestPath }
          elseif ($Add -or (Test-Path -LiteralPath $defaultManifest)) { $defaultManifest }
          else { $null }

    if (-not $Add) {
        Write-Output (Invoke-DroverRuleDiscovery -RootDirectory $root -ManifestPath $mp)
        return
    }
    $dry = -not $PSCmdlet.ShouldProcess((Protect-DroverLogText $mp), 'Add discovered analytic rule folders to Drover manifest')
    Write-Output (Invoke-DroverRuleDiscoveryAndAdd -RootDirectory $root -ManifestPath $mp -DryRun $dry -BundleName $Name)
}

function New-DroverBundleScaffold {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [string]$Name = 'sentinel-content-bundle'
    )
    $root = Resolve-DroverPath $Path
    $dirs = @('analytic-rules', 'sigma', 'yara', 'hunting-queries', 'threat-intel', 'watchlists', 'automation-rules', 'workbooks', 'parsers')
    $manifestPath = Join-Path $root 'drover.yaml'
    if ($PSCmdlet.ShouldProcess((Protect-DroverLogText $root), 'Scaffold Drover Sentinel bundle')) {
        foreach ($d in $dirs) { New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null }
        if (-not (Test-Path -LiteralPath $manifestPath)) {
            $manifest = @"
apiVersion: drover/v1
name: $Name
description: Managed Microsoft Sentinel content bundle powered by Drover.

defaults:
  sigmaProfile: SentinelNative
  yaraTargetMode: DefenderXDR
  enableImportedRules: true
  queryFrequency: PT1H
  queryPeriod: PT1H
  threatIntelSource: Drover
  threatIntelTlp: TLP:AMBER
  threatIntelConfidence: 75
  threatIntelValidDays: 90
  maxConcurrency: 4

contentHub: []
analyticRules:
  - ./analytic-rules
sigma:
  - path: ./sigma
    profile: DefenderXDR
yara:
  - path: ./yara
    targetMode: DefenderXDR
    outputKind: AnalyticRule
    extractThreatIntel: true
huntingQueries:
  - ./hunting-queries
threatIntel:
  - path: ./threat-intel
    format: Auto
watchlists: []
automationRules:
  - ./automation-rules
workbooks:
  - ./workbooks
parsers:
  - ./parsers
"@
            Write-DroverFileEnsuringDir -Path $manifestPath -Content $manifest | Out-Null
        }
    }
    [PSCustomObject]@{ RootPath = $root; ManifestPath = $manifestPath; Directories = $dirs }
}

function Show-DroverPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)][object]$Plan,
        [switch]$ShowDiff,
        [switch]$RedactKql,
        [switch]$RedactThreatIntel,
        [switch]$NoFindings
    )
    process {
        $mode = if ($Plan.OfflineMode) { 'OFFLINE' } else { "WORKSPACE: $($Plan.WorkspaceName)" }
        Write-Host ''
        Write-Host (Protect-DroverLogText "Drover Deployment Plan ($mode)") -ForegroundColor Cyan
        Write-Host ('=' * 60) -ForegroundColor DarkGray
        foreach ($item in $Plan.Items) {
            $op = $item.Operation.ToString()
            $symbol, $color = switch ($op) {
                'Create'    { '+', 'Green' }
                'Update'    { '~', 'Yellow' }
                'Replace'   { '!', 'DarkYellow' }
                'Delete'    { '-', 'Red' }
                'Upload'    { '^', 'Magenta' }
                'Unchanged' { '=', 'DarkGray' }
                default     { '.', 'Gray' }
            }
            Write-Host (Protect-DroverLogText ("  {0} [{1,-18}] {2} -- {3}" -f $symbol, $item.ResourceType, $item.DisplayName, $item.Reason)) -ForegroundColor $color
            $changesProp = $item.PSObject.Properties['Changes']
            if (($ShowDiff -or $op -in 'Replace', 'Delete') -and $changesProp -and $changesProp.Value) {
                foreach ($ch in @($changesProp.Value)) {
                    if ($RedactKql -and $ch.Field -ieq 'query') {
                        Write-Host ("      {0}: [REDACTED KQL]" -f $ch.Field) -ForegroundColor DarkGray
                    }
                    else {
                        Write-Host (Protect-DroverLogText ("      {0}: '{1}' -> '{2}'" -f $ch.Field, $ch.Before, $ch.After)) -ForegroundColor DarkGray
                    }
                }
            }
        }
        Write-Host ('-' * 60) -ForegroundColor DarkGray
        # Every error, and the first warnings: a large bundle can have hundreds
        $issues = @(if (-not $NoFindings) { Hide-DroverThreatIntelIssues @($Plan.Validation.Issues) $RedactThreatIntel })
        $warnings = @($issues | Where-Object { $_.Severity -eq 'Warning' })
        foreach ($i in @($issues | Where-Object { $_.Severity -eq 'Error' }) + @($warnings | Select-Object -First 20 -Wait)) {
            Write-Host (Protect-DroverLogText "  [$($i.Severity)] $($i.Code) ($($i.ResourceType)/$($i.ResourceName)): $($i.Message)") -ForegroundColor $(if ($i.Severity -eq 'Error') { 'Red' } else { 'Yellow' })
        }
        if ($warnings.Count -gt 20) { Write-Host "  ... and $($warnings.Count - 20) more warning(s). The plan's Validation.Issues has them all." -ForegroundColor Yellow }
        Write-Host ("Summary: +{0} create, ~{1} update, !{2} replace, -{3} delete, ^{4} upload, ={5} unchanged | Validation: {6} error(s), {7} warning(s)" -f `
            $Plan.CreateCount, $Plan.UpdateCount, $Plan.ReplaceCount, $Plan.DeleteCount, $Plan.UploadCount, $Plan.UnchangedCount, `
            $Plan.Validation.ErrorCount, $Plan.Validation.WarningCount) -ForegroundColor Cyan
        Write-Host ''
    }
}
