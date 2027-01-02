# Public native PowerShell cmdlets for Sentinel-to-Defender Cutover, Data Lake FinOps & DCR Simulator,
# Cross-Plane RBAC Debugging, and Unified Defender Policy / Exclusion / Attack Disruption Governance (PS 5.1 & 7+ compatible)

function Test-DroverCutoverReadiness {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$ManifestPath,
        [string]$TenantId,
        [string]$GraphAccessToken,
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')][string]$Cloud = 'AzurePublic',
        [string]$SummaryPath
    )
    $report = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
        Invoke-DroverCutoverPreflight -Bundle $bundle
    } else {
        $client = Get-DroverRequiredClient
        Invoke-DroverCutoverPreflight -Client $client -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud
    }
    foreach ($w in @($report.Warnings)) { Write-DroverWarning $w }
    if (-not [string]::IsNullOrWhiteSpace($SummaryPath)) {
        Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $SummaryPath) -Content (Format-DroverCutoverPreflightMarkdown -Report $report) | Out-Null
    }
    Write-Output $report
}

function Export-DroverCutoverRefactor {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Position = 0)][string]$ManifestPath
    )
    $plan = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
        $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
        Invoke-DroverCutoverRefactor -Bundle $bundle
    } else {
        $client = Get-DroverRequiredClient
        Invoke-DroverCutoverRefactor -Client $client
    }
    foreach ($w in @($plan.Warnings)) { Write-DroverWarning $w }

    $outRoot = Resolve-DroverPath $OutputDirectory
    $written = [System.Collections.Generic.List[string]]::new()
    if ($PSCmdlet.ShouldProcess($outRoot, 'Write refactored Sentinel-to-Defender cutover files')) {
        $sumFile = Join-Path $outRoot 'cutover-summary.md'
        Write-DroverFileEnsuringDir -Path $sumFile -Content (Format-DroverCutoverRefactorMarkdown -Plan $plan) | Out-Null
        $written.Add($sumFile)

        $planFile = Join-Path $outRoot 'cutover-plan.json'
        Write-DroverFileEnsuringDir -Path $planFile -Content (ConvertTo-Json -InputObject $plan -Depth 20) | Out-Null
        $written.Add($planFile)

        foreach ($a in @($plan.AutomationRewrites)) {
            $short = if ($a.RuleId.Length -le 8) { Get-DroverSafeSlug $a.RuleId } else { Get-DroverSafeSlug $a.RuleId.Substring(0, 8) }
            $p = Join-Path (Join-Path $outRoot 'automation-rules') "$(Get-DroverSafeSlug $a.DisplayName 'rule')-$short.yaml"
            Write-DroverFileEnsuringDir -Path $p -Content (ConvertTo-DroverYaml $a.RefactoredRule) | Out-Null
            $written.Add($p)
        }
        foreach ($pb in @($plan.PlaybookRewrites)) {
            $p = Join-Path (Join-Path $outRoot 'playbooks') "$(Get-DroverSafeSlug $pb.Name 'playbook').json"
            Write-DroverFileEnsuringDir -Path $p -Content (ConvertTo-Json -InputObject $pb.RefactoredDefinition -Depth 30) | Out-Null
            $written.Add($p)
        }
        foreach ($sc in @($plan.CustomDetectionScaffolds)) {
            $p = Join-Path (Join-Path $outRoot 'defender-detections') $sc.SuggestedFileName
            Write-DroverFileEnsuringDir -Path $p -Content (ConvertTo-Json -InputObject $sc.GraphDetectionPayload -Depth 20) | Out-Null
            $written.Add($p)
        }
    }

    Write-Output ([PSCustomObject]@{
        PSTypeName               = 'Drover.CutoverRefactorResult'
        TargetName               = $plan.TargetName
        OutputDirectory          = $outRoot
        FilesWritten             = $written.ToArray()
        AutomationRewrites       = $plan.AutomationRewrites
        PlaybookRewrites         = $plan.PlaybookRewrites
        CustomDetectionScaffolds = $plan.CustomDetectionScaffolds
        RulesToRetire            = $plan.RulesToRetire
        Warnings                 = $plan.Warnings
    })
}

function Get-DroverFinOpsReport {
    [CmdletBinding()]
    param(
        [switch]$Sample,
        [ValidateRange(1, 90)][int]$Days = 30,
        [string]$Region = 'australiaeast',
        [string]$Currency = 'USD',
        [ValidateRange(0, 10000000)][int]$E5Users = 0,
        [Nullable[int]]$CommitmentGbPerDay = $null,
        [Nullable[double]]$AnalyticsPricePerGb = $null,
        [Nullable[double]]$DataLakePricePerGb = $null,
        [switch]$FetchPrices,
        [switch]$NoWorkbooks,
        [string]$SummaryPath
    )
    $report = if ($Sample) {
        Build-DroverFinOpsSampleReport -Region $Region -Currency $Currency -E5Users $E5Users -CurrentCommitmentGbPerDay $CommitmentGbPerDay -AnalyticsPriceOverride $AnalyticsPricePerGb -DataLakePriceOverride $DataLakePricePerGb
    } else {
        $client = Get-DroverRequiredClient
        $warnings = [System.Collections.Generic.List[string]]::new()
        $pricing = Resolve-DroverFinOpsPricing -Region $Region -Currency $Currency -AnalyticsPriceOverride $AnalyticsPricePerGb -DataLakePriceOverride $DataLakePricePerGb -FetchLivePrices:$FetchPrices -Warnings $warnings
        $rules = @(Invoke-DroverClient -Client $client -Action 'ListAnalyticRules')
        $usage = @(Invoke-DroverTableUsage -Client $client -Days $Days)
        if ($NoWorkbooks) {
            foreach ($u in $usage) { $u.References = @($u.References | Where-Object { $_.ContentType -ne 'Workbook' }) }
        }
        Invoke-DroverFinOpsAnalysis -WorkspaceName $client.Target.WorkspaceName -Days $Days -Pricing $pricing -UsageEntries $usage -Rules $rules -E5Users $E5Users -CurrentCommitmentGbPerDay $CommitmentGbPerDay -Warnings $warnings.ToArray()
    }
    foreach ($w in @($report.Warnings)) { Write-DroverWarning $w }
    if (-not [string]::IsNullOrWhiteSpace($SummaryPath)) {
        Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $SummaryPath) -Content (Format-DroverFinOpsMarkdown -Report $report) | Out-Null
    }
    Write-Output $report
}

function Test-DroverDcrTransform {
    [CmdletBinding(DefaultParameterSetName = 'DcrFile')]
    param(
        [Parameter(ParameterSetName = 'DcrFile', Mandatory)][string]$DcrPath,
        [Parameter(ParameterSetName = 'InlineKql', Mandatory)][string]$TransformKql,
        [Parameter(ParameterSetName = 'InlineKql')][string]$TableName = 'Custom_CL',
        [Parameter(Mandatory)][string]$SamplePath,
        [string]$ManifestPath,
        [Nullable[double]]$GbPerDay = $null,
        [double]$PricePerGb = 5.42
    )
    $events = @(Read-DroverSampleEvents -Path $SamplePath)
    $bundle = if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) { Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath) } else { $null }
    $flows = [System.Collections.Generic.List[object]]::new()
    $srcName = 'inline-kql'

    if ($PSCmdlet.ParameterSetName -eq 'DcrFile') {
        $resolved = Resolve-DroverPath $DcrPath
        $srcName = [System.IO.Path]::GetFileName($resolved)
        $doc = ConvertFrom-DroverJson ([System.IO.File]::ReadAllText($resolved))
        $props = Get-DroverDictValue $doc @('properties') $doc
        $dataFlows = (Get-DroverDictList $props @('dataFlows'))
        if ($dataFlows.Count -eq 0) {
            throw (Protect-DroverLogText "DCR '$srcName' has no 'properties.dataFlows' entries to simulate.")
        }
        $idx = 0
        foreach ($df in $dataFlows) {
            $idx++
            $kql = [string](Get-DroverDictValue $df @('transformKql') 'source')
            $outStream = [string](Get-DroverDictValue $df @('outputStream') '')
            if ([string]::IsNullOrWhiteSpace($outStream)) {
                $streams = (Get-DroverDictList $df @('streams'))
                $outStream = if ($streams.Count -gt 0) { [string]$streams[0] } else { 'Custom-Table_CL' }
            }
            $tbl = if ($outStream.StartsWith('Microsoft-', [StringComparison]::OrdinalIgnoreCase)) { $outStream.Substring(10) }
                   elseif ($outStream.StartsWith('Custom-', [StringComparison]::OrdinalIgnoreCase)) { $outStream.Substring(7) }
                   else { $outStream }
            $flows.Add((Invoke-DroverDcrFlowSimulation -FlowName "dataFlow[$idx] ($tbl)" -OutputStream $outStream -TargetTable $tbl -TransformKql $kql -SampleEvents $events -PricePerGb $PricePerGb -AssumedGbPerDay $GbPerDay -Bundle $bundle))
        }
    }
    else {
        $isKqlFile = $false
        if (-not [string]::IsNullOrWhiteSpace($TransformKql) -and -not $TransformKql.Contains('|') -and -not $TransformKql.Contains("`n") -and -not $TransformKql.Contains("`r")) {
            try { $isKqlFile = [bool](Test-Path -LiteralPath $TransformKql -PathType Leaf -ErrorAction Stop) } catch { $isKqlFile = $false }
        }
        $kqlText = if ($isKqlFile) { [System.IO.File]::ReadAllText((Resolve-DroverPath $TransformKql)) } else { $TransformKql }
        $flows.Add((Invoke-DroverDcrFlowSimulation -FlowName 'inline' -OutputStream "Microsoft-$TableName" -TargetTable $TableName -TransformKql $kqlText -SampleEvents $events -PricePerGb $PricePerGb -AssumedGbPerDay $GbPerDay -Bundle $bundle))
    }

    $errCount = 0; $warnCount = 0
    foreach ($f in $flows) {
        $errCount += @($f.Issues | Where-Object { $_.Severity -eq 'Error' }).Count
        $warnCount += @($f.Issues | Where-Object { $_.Severity -eq 'Warning' }).Count
    }
    Write-Output ([PSCustomObject]@{
        PSTypeName     = 'Drover.DcrSimulationReport'
        SourceName     = $srcName
        GeneratedAt    = [DateTimeOffset]::UtcNow
        PricePerGb     = $PricePerGb
        AssumedGbPerDay = $GbPerDay
        IsValid        = ($errCount -eq 0)
        ErrorCount     = $errCount
        WarningCount   = $warnCount
        Flows          = $flows.ToArray()
    })
}

function Get-DroverRbacExplanation {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$Principal,
        [string]$SnapshotPath,
        [string]$TenantId,
        [string]$GraphAccessToken,
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')][string]$Cloud = 'AzurePublic'
    )
    $snap = if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
        Read-DroverRbacSnapshot -Path $SnapshotPath
    } else {
        Invoke-DroverCollectRbacSnapshot -Client (Get-DroverRequiredClient) -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud
    }
    $rep = Invoke-DroverExplainRbac -Snapshot $snap -Selector $Principal
    foreach ($w in @($rep.Warnings)) { Write-DroverWarning $w }
    Write-Output $rep
}

function Test-DroverUrbacReadiness {
    [CmdletBinding()]
    param(
        [string]$SnapshotPath,
        [string]$TenantId,
        [string]$GraphAccessToken,
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')][string]$Cloud = 'AzurePublic'
    )
    $snap = if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
        Read-DroverRbacSnapshot -Path $SnapshotPath
    } else {
        Invoke-DroverCollectRbacSnapshot -Client (Get-DroverRequiredClient) -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud
    }
    $rep = Invoke-DroverUrbacCheck -Snapshot $snap
    foreach ($w in @($rep.Warnings)) { Write-DroverWarning $w }
    Write-Output $rep
}

function Get-DroverRbacPersona {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][ValidateSet('tier1', 'tier2', 'detection-engineer', 'hunter', 'mssp-readonly', 'ci-spn')][string]$Role
    )
    $all = Get-DroverRbacPersonaBlueprints
    if (-not [string]::IsNullOrWhiteSpace($Role)) {
        Write-Output @($all | Where-Object { $_.Id -ieq $Role })
    } else {
        Write-Output $all
    }
}

function Test-DroverDefenderExclusion {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$InputPath,
        [string]$ExportDirectory,
        [string]$BaselinePath,
        [string]$TenantId,
        [string]$GraphAccessToken,
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')][string]$Cloud = 'AzurePublic'
    )
    $current = if (-not [string]::IsNullOrWhiteSpace($InputPath)) {
        Read-DroverExclusionSnapshot -Path $InputPath
    } else {
        $mock = if ($script:DroverSession -and $script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Mock') { $script:DroverSession.Client } else { $null }
        Invoke-DroverCollectLiveExclusions -Client $mock -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud
    }
    $baseline = if (-not [string]::IsNullOrWhiteSpace($BaselinePath)) { Read-DroverExclusionSnapshot -Path $BaselinePath } else { $null }
    $report = Invoke-DroverExclusionAudit -Current $current -Baseline $baseline
    foreach ($w in @($report.Warnings)) { Write-DroverWarning $w }

    if (-not [string]::IsNullOrWhiteSpace($ExportDirectory)) {
        $outRoot = Resolve-DroverPath $ExportDirectory
        $files = Build-DroverExclusionExportFiles -Entries $report.Entries
        if ($PSCmdlet.ShouldProcess($outRoot, "Export $($files.Count) canonical Defender exclusion YAML file(s)")) {
            foreach ($name in $files.Keys) {
                Write-DroverFileEnsuringDir -Path (Join-Path $outRoot $name) -Content $files[$name] | Out-Null
            }
        }
    }
    Write-Output $report
}

function Test-DroverAttackDisruptionReadiness {
    [CmdletBinding()]
    param(
        [string]$InputPath,
        [string]$VipPath,
        [string]$TenantId,
        [string]$GraphAccessToken,
        [ValidateSet('AzurePublic', 'AzureUSGovernment', 'AzureChina')][string]$Cloud = 'AzurePublic'
    )
    $snap = if (-not [string]::IsNullOrWhiteSpace($InputPath)) {
        $raw = ConvertFrom-DroverJson ([System.IO.File]::ReadAllText((Resolve-DroverPath $InputPath)))
        @{
            TenantId                         = [string](Get-DroverDictValue $raw @('TenantId', 'tenantId') '')
            AutomaticAttackDisruptionEnabled = [bool](Get-DroverDictValue $raw @('AutomaticAttackDisruptionEnabled', 'automaticAttackDisruptionEnabled') $false)
            Assets                           = (Get-DroverDictList $raw @('Assets', 'assets'))
            Identities                       = (Get-DroverDictList $raw @('Identities', 'identities'))
            Warnings                         = @((Get-DroverDictList $raw @('Warnings', 'warnings')) | ForEach-Object { [string]$_ })
        }
    } else {
        $mock = if ($script:DroverSession -and $script:DroverSession.Client -and $script:DroverSession.Client.Kind -eq 'Mock') { $script:DroverSession.Client } else { $null }
        $identities = [System.Collections.Generic.List[object]]::new()
        $assets = [System.Collections.Generic.List[object]]::new()
        $warnings = [System.Collections.Generic.List[string]]::new()
        try {
            foreach ($u in @(Invoke-DroverGraphGetPaged -RelativePath '/v1.0/users?$select=id,displayName,userPrincipalName,jobTitle' -Client $mock -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
                $dn = [string](Get-DroverDictValue $u @('displayName') '')
                $upn = [string](Get-DroverDictValue $u @('userPrincipalName') '')
                $jt = [string](Get-DroverDictValue $u @('jobTitle') '')
                $isBg = ($dn -match '(?i)break.*glass|emergency') -or ($upn -match '(?i)breakglass')
                $isEx = $jt -match '(?i)\b(CEO|CFO|Chief)\b'
                $isSvc = ($dn -match '(?i)^svc') -or ($upn -match '(?i)^svc[-_]')
                if ($isBg -or $isEx -or $isSvc) {
                    $identities.Add(@{ Id = [string](Get-DroverDictValue $u @('id') $upn); DisplayName = $dn; UserPrincipalName = $upn; Kind = $(if ($isBg) { 'BreakGlass' } elseif ($isEx) { 'Executive' } else { 'ServiceAccount' }); IsPrivileged = ($isBg -or $isSvc) })
                }
            }
        } catch { $warnings.Add("Could not enumerate Entra users: $(($_.Exception.Message -split "`n")[0])") }
        try {
            foreach ($d in @(Invoke-DroverGraphGetPaged -RelativePath '/v1.0/devices?$select=id,displayName,operatingSystem' -Client $mock -TenantId $TenantId -GraphAccessToken $GraphAccessToken -Cloud $Cloud)) {
                $dn = [string](Get-DroverDictValue $d @('displayName') '')
                $role = Get-DroverInferredAssetRole $dn
                if ($role) { $assets.Add(@{ Id = [string](Get-DroverDictValue $d @('id') $dn); Name = $dn; Role = $role; Criticality = 'Normal' }) }
            }
        } catch { $warnings.Add("Could not enumerate Entra devices: $(($_.Exception.Message -split "`n")[0])") }
        @{ TenantId = [string](Get-DroverCoalesce $TenantId 'default'); AutomaticAttackDisruptionEnabled = $false; Assets = $assets.ToArray(); Identities = $identities.ToArray(); Warnings = $warnings.ToArray() }
    }

    $vips = @()
    if (-not [string]::IsNullOrWhiteSpace($VipPath)) {
        $vips = @([System.IO.File]::ReadAllLines((Resolve-DroverPath $VipPath)) | ForEach-Object { ($_ -split ',')[0].Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
    }
    $rep = Invoke-DroverDisruptionCheck -Snapshot $snap -ExtraVips $vips
    foreach ($w in @($rep.Warnings)) { Write-DroverWarning $w }
    Write-Output $rep
}
