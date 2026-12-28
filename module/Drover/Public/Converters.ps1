# Converter public functions: Sigma, YARA, Threat Intel

function ConvertFrom-SigmaRule {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'Yaml', Mandatory, ValueFromPipeline)]
        [string]$Yaml,

        [ValidateSet('SentinelNative', 'DefenderXDR', 'ASIM')]
        [string]$Profile = 'SentinelNative',

        [string]$MappingFile,
        [switch]$Disabled,
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$NamePrefix,
        [string]$OutputDirectory,

        [ValidateSet('Yaml', 'ArmJson')]
        [string]$OutputFormat = 'Yaml'
    )

    begin {
        $normFreq = ConvertTo-DroverIsoDuration $QueryFrequency 'PT1H'
        $normPeriod = ConvertTo-DroverIsoDuration $QueryPeriod 'PT1H'
        $dummyTs = [TimeSpan]::Zero
        if (-not (TryParse-DroverIsoDuration $normFreq ([ref]$dummyTs))) {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryFrequency '$QueryFrequency'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryFrequency))
        }
        if (-not (TryParse-DroverIsoDuration $normPeriod ([ref]$dummyTs))) {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryPeriod '$QueryPeriod'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryPeriod))
        }
        $cmYaml = if (-not [string]::IsNullOrWhiteSpace($MappingFile)) { [System.IO.File]::ReadAllText((Resolve-DroverPath $MappingFile)) } else { $null }
        $usedNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    }

    process {
        $rules = [System.Collections.Generic.List[object]]::new()
        if ($PSCmdlet.ParameterSetName -eq 'Yaml') {
            foreach ($r in (Convert-DroverSigmaYaml -YamlText $Yaml -Profile $Profile -CustomMappingYaml $cmYaml -Enabled (-not $Disabled) -QueryFrequency $normFreq -QueryPeriod $normPeriod -NamePrefix $NamePrefix)) {
                $rules.Add($r)
            }
        }
        else {
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.yaml', '.yml'))) {
                try {
                    foreach ($r in (Convert-DroverSigmaYaml -YamlText ([System.IO.File]::ReadAllText($f)) -Profile $Profile -CustomMappingYaml $cmYaml -Enabled (-not $Disabled) -QueryFrequency $normFreq -QueryPeriod $normPeriod -NamePrefix $NamePrefix -SourcePath $f)) {
                        $rules.Add($r)
                    }
                }
                catch {
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'SigmaConvertFailed', [System.Management.Automation.ErrorCategory]::ReadError, $f))))
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
            $outDir = Resolve-DroverPath $OutputDirectory
            foreach ($r in $rules) {
                $safe = ($r.DisplayName.ToLowerInvariant() -replace '[^a-z0-9]', '-').Trim('-')
                if ([string]::IsNullOrWhiteSpace($safe)) { $safe = Resolve-DroverRuleId $r }
                if ($OutputFormat -ieq 'ArmJson') {
                    $content = (Build-DroverAnalyticRulePayload $r) | ConvertTo-Json -Depth 30
                    $outPath = Get-DroverUniqueFilePath -OutDir $outDir -Stem $safe -Extension 'json' -UsedNames $usedNames
                    Write-DroverFileEnsuringDir -Path $outPath -Content $content | Out-Null
                }
                else {
                    $outPath = Get-DroverUniqueFilePath -OutDir $outDir -Stem $safe -Extension 'yaml' -UsedNames $usedNames
                    Write-DroverFileEnsuringDir -Path $outPath -Content (ConvertTo-DroverYaml $r) | Out-Null
                }
            }
        }

        foreach ($r in $rules) {
            if ($r.PSObject.Properties['Warnings'] -and $r.Warnings) {
                foreach ($w in @($r.Warnings)) { Write-DroverWarning "$($r.DisplayName): $w" }
            }
            Write-Output $r
        }
    }
}

function ConvertFrom-YaraRule {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'Source', Mandatory, ValueFromPipeline)]
        [string]$Source,

        [ValidateSet('DefenderXDR', 'SentinelNative')]
        [string]$TargetMode = 'DefenderXDR',

        [ValidateSet('AnalyticRule', 'HuntingQuery')]
        [string]$OutputKind = 'AnalyticRule',

        [switch]$IncludeExtractedThreatIntel,
        [switch]$Disabled,
        [string]$QueryFrequency = 'PT1H',
        [string]$QueryPeriod = 'PT1H',
        [string]$NamePrefix,
        [string]$OutputDirectory
    )

    begin {
        $normFreq = ConvertTo-DroverIsoDuration $QueryFrequency 'PT1H'
        $normPeriod = ConvertTo-DroverIsoDuration $QueryPeriod 'PT1H'
        $dummyTs = [TimeSpan]::Zero
        if (-not (TryParse-DroverIsoDuration $normFreq ([ref]$dummyTs))) {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryFrequency '$QueryFrequency'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryFrequency))
        }
        if (-not (TryParse-DroverIsoDuration $normPeriod ([ref]$dummyTs))) {
            $PSCmdlet.ThrowTerminatingError([System.Management.Automation.ErrorRecord]::new([ArgumentException]::new("Invalid -QueryPeriod '$QueryPeriod'. Expected an ISO-8601 duration (e.g. PT1H, P1D) or shorthand (e.g. 15m, 1h, 1d)."), 'InvalidDuration', [System.Management.Automation.ErrorCategory]::InvalidArgument, $QueryPeriod))
        }
        $usedNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    }

    process {
        $results = [System.Collections.Generic.List[object]]::new()
        if ($PSCmdlet.ParameterSetName -eq 'Source') {
            $results.Add((Convert-DroverYaraSource -Source $Source -TargetMode $TargetMode -OutputKind $OutputKind -ExtractThreatIntel:$IncludeExtractedThreatIntel -Enabled (-not $Disabled) -QueryFrequency $normFreq -QueryPeriod $normPeriod -NamePrefix $NamePrefix))
        }
        else {
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.yar', '.yara'))) {
                try {
                    $results.Add((Convert-DroverYaraSource -Source ([System.IO.File]::ReadAllText($f)) -TargetMode $TargetMode -OutputKind $OutputKind -ExtractThreatIntel:$IncludeExtractedThreatIntel -Enabled (-not $Disabled) -QueryFrequency $normFreq -QueryPeriod $normPeriod -NamePrefix $NamePrefix -SourcePath $f))
                }
                catch {
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'YaraConvertFailed', [System.Management.Automation.ErrorCategory]::ReadError, $f))))
                }
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
            $outDir = Resolve-DroverPath $OutputDirectory
            $allExtractedTi = [System.Collections.Generic.List[object]]::new()
            foreach ($res in $results) {
                foreach ($r in $res.AnalyticRules) {
                    $safe = ($r.DisplayName.ToLowerInvariant() -replace '[^a-z0-9]', '-').Trim('-')
                    if ([string]::IsNullOrWhiteSpace($safe)) { $safe = Resolve-DroverRuleId $r }
                    $outPath = Get-DroverUniqueFilePath -OutDir $outDir -Stem $safe -Extension 'yaml' -UsedNames $usedNames
                    Write-DroverFileEnsuringDir -Path $outPath -Content (ConvertTo-DroverYaml $r) | Out-Null
                }
                foreach ($h in $res.HuntingQueries) {
                    $safe = ($h.DisplayName.ToLowerInvariant() -replace '[^a-z0-9]', '-').Trim('-')
                    if ([string]::IsNullOrWhiteSpace($safe)) { $safe = Resolve-DroverSearchId $h 'hunt' }
                    $outPath = Get-DroverUniqueFilePath -OutDir $outDir -Stem $safe -Extension 'yaml' -UsedNames $usedNames
                    Write-DroverFileEnsuringDir -Path $outPath -Content (ConvertTo-DroverYaml $h) | Out-Null
                }
                if ($res.ExtractedIndicators -and $res.ExtractedIndicators.Count -gt 0) {
                    foreach ($ind in $res.ExtractedIndicators) { $allExtractedTi.Add($ind) }
                }
            }
            if ($allExtractedTi.Count -gt 0) {
                $tiPayload = Build-DroverThreatIntelUploadPayload -Indicators $allExtractedTi.ToArray() -SourceSystem 'Drover-YARA'
                Write-DroverFileEnsuringDir -Path (Join-Path $outDir 'yara-extracted-ti.json') -Content ($tiPayload | ConvertTo-Json -Depth 20) | Out-Null
            }
        }

        foreach ($res in $results) {
            foreach ($a in $res.AnalyticRules) {
                if ($a.PSObject.Properties['Warnings'] -and $a.Warnings) {
                    foreach ($w in @($a.Warnings)) { Write-DroverWarning "$($a.DisplayName): $w" }
                }
            }
            foreach ($h in $res.HuntingQueries) {
                if ($h.PSObject.Properties['Warnings'] -and $h.Warnings) {
                    foreach ($w in @($h.Warnings)) { Write-DroverWarning "$($h.DisplayName): $w" }
                }
            }
            if ($IncludeExtractedThreatIntel) { Write-Output $res }
            elseif ($OutputKind -ieq 'HuntingQuery') { foreach ($h in $res.HuntingQueries) { Write-Output $h } }
            else { foreach ($a in $res.AnalyticRules) { Write-Output $a } }
        }
    }
}

function ConvertTo-DroverThreatIntel {
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Path', Mandatory, ValueFromPipelineByPropertyName)]
        [Alias('FullName')]
        [string[]]$Path,

        [Parameter(ParameterSetName = 'Indicator', Mandatory, ValueFromPipeline)]
        [string[]]$Indicator,

        [ValidateSet('Auto', 'Stix', 'Misp', 'Csv', 'Txt')]
        [string]$Format = 'Auto',

        [string]$Source = 'Drover',
        [string]$TlpLevel = 'TLP:AMBER',

        [ValidateRange(0, 100)]
        [int]$Confidence = 75,

        [ValidateRange(1, 3650)]
        [int]$ValidDays = 90,

        [string[]]$Labels = @(),
        [switch]$AllowFilenames
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'Indicator') {
            foreach ($ind in (Parse-DroverThreatIntel -Content ($Indicator -join "`n") -Format 'Txt' -Source $Source -TlpLevel $TlpLevel -Confidence $Confidence -ValidDays $ValidDays -Labels $Labels -AllowFilenames:$AllowFilenames)) {
                Write-Output $ind
            }
        }
        else {
            foreach ($f in (Resolve-DroverFiles -BaseDir (Get-Location).ProviderPath -Patterns $Path -Extensions @('.json', '.csv', '.txt', '.stix', '.ioc'))) {
                try {
                    foreach ($ind in (Parse-DroverThreatIntel -Content ([System.IO.File]::ReadAllText($f)) -Format $Format -Source $Source -TlpLevel $TlpLevel -Confidence $Confidence -ValidDays $ValidDays -Labels $Labels -SourcePath $f -AllowFilenames:$AllowFilenames)) {
                        Write-Output $ind
                    }
                }
                catch {
                    $PSCmdlet.WriteError((Protect-DroverError ([System.Management.Automation.ErrorRecord]::new($_.Exception, 'ThreatIntelParseFailed', [System.Management.Automation.ErrorCategory]::ReadError, $f))))
                }
            }
        }
    }
}
