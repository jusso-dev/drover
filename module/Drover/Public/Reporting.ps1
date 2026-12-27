# Reporting and Azure DevOps public functions

function Export-DroverHtmlReport {
    [CmdletBinding(DefaultParameterSetName = 'Manifest')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Manifest', Mandatory)][string]$ManifestPath,
        [Parameter(ParameterSetName = 'Manifest')][ValidateSet('Plan', 'Validation')][string]$ReportType = 'Plan',
        [Parameter(ParameterSetName = 'Manifest')][switch]$Offline,
        [Parameter(ParameterSetName = 'Deployment', Mandatory, ValueFromPipeline)][object]$Deployment,
        [Parameter(ParameterSetName = 'Deployment')][string]$BundleName = 'sentinel-bundle',
        [Parameter(Position = 1, Mandatory)][string]$OutputPath,
        [switch]$RedactThreatIntel,
        [switch]$RedactKql
    )

    if ($PSCmdlet.ParameterSetName -eq 'Deployment') {
        $html = Render-DroverHtmlReport -Bundle ([PSCustomObject]@{ Name = $BundleName }) -Deployment $Deployment -RedactThreatIntel:$RedactThreatIntel -RedactKql:$RedactKql
    }
    else {
        $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
        if ($ReportType -ieq 'Validation') {
            $val = Invoke-DroverValidateBundle -Bundle $bundle
            $html = Render-DroverHtmlReport -Bundle $bundle -Validation $val -ManifestLabel $ManifestPath -RedactThreatIntel:$RedactThreatIntel -RedactKql:$RedactKql
        }
        else {
            $client = if ($Offline) { $null } else { $script:DroverSession.Client }
            $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $client
            $html = Render-DroverHtmlReport -Bundle $bundle -Plan $plan -ManifestLabel $ManifestPath -RedactThreatIntel:$RedactThreatIntel -RedactKql:$RedactKql
        }
    }
    $written = Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $OutputPath) -Content $html
    Write-Output $written
}

function Export-DroverJUnitReport {
    [CmdletBinding()]
    param(
        [Parameter(Position = 0, Mandatory)][string]$ManifestPath,
        [Parameter(Position = 1, Mandatory)][string]$OutputPath,
        [switch]$RedactThreatIntel
    )
    $bundle = Load-DroverBundleFromManifest (Resolve-DroverPath $ManifestPath)
    $val = Invoke-DroverValidateBundle -Bundle $bundle
    $xml = Build-DroverJUnitXml -Bundle $bundle -Validation $val -RedactThreatIntel:$RedactThreatIntel
    Write-Output (Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $OutputPath) -Content $xml)
}

function Publish-DroverAdoSummary {
    [CmdletBinding(DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Object', Mandatory, ValueFromPipeline)]
        [Alias('Plan', 'Deployment', 'Validation')]
        [object]$InputObject,
        [string]$SummaryMarkdownPath,
        [switch]$RedactKql,
        [switch]$RedactThreatIntel
    )
    process {
        $tn = ($InputObject.PSObject.TypeNames | Select-Object -First 1)
        $md = if ($tn -eq 'Drover.DeploymentPlan') { Render-DroverPlanMarkdown -Plan $InputObject -RedactKql:$RedactKql -RedactThreatIntel:$RedactThreatIntel }
              elseif ($tn -eq 'Drover.DeploymentSummary') { Render-DroverDeploymentMarkdown $InputObject }
              else { "## Drover Validation ($($InputObject.ErrorCount) error(s), $($InputObject.WarningCount) warning(s))" }
        if (-not [string]::IsNullOrWhiteSpace($SummaryMarkdownPath)) {
            $p = Write-DroverFileEnsuringDir -Path (Resolve-DroverPath $SummaryMarkdownPath) -Content $md
            Write-Host "##vso[task.uploadsummary]$(ConvertTo-DroverVsoData $p)"
        }
        $valObj = if ($tn -eq 'Drover.DeploymentPlan') { $InputObject.Validation } elseif ($tn -eq 'Drover.ValidationReport') { $InputObject } else { $null }
        if ($valObj) {
            foreach ($iss in @($valObj.Issues)) {
                if ($iss.Severity -ne 'Error' -and $iss.Severity -ne 'Warning') { continue }
                $t = if ($iss.Severity -eq 'Error') { 'error' } else { 'warning' }
                $src = if ($iss.SourcePath) { "sourcepath=$(ConvertTo-DroverVsoValue $iss.SourcePath);" } else { '' }
                $rName = if ($RedactThreatIntel -and $iss.ResourceType -ieq 'ThreatIntel') { '[REDACTED]' } else { $iss.ResourceName }
                $rMsg  = if ($RedactThreatIntel -and $iss.ResourceType -ieq 'ThreatIntel') { '[REDACTED Threat Intel validation detail]' } else { $iss.Message }
                Write-Host "##vso[task.logissue type=$t;${src}code=$(ConvertTo-DroverVsoValue $iss.Code)]$(ConvertTo-DroverVsoData "$($iss.ResourceType)/${rName}: $rMsg")"
            }
        }
    }
}

function Publish-DroverAdoPrComment {
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Object')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'Object', Mandatory, ValueFromPipeline)]
        [Alias('Plan', 'Deployment')]
        [object]$InputObject,
        [Parameter(ParameterSetName = 'Markdown', Mandatory)]
        [string]$Markdown,
        [switch]$RedactKql,
        [switch]$RedactThreatIntel
    )
    process {
        $content = if ($PSCmdlet.ParameterSetName -eq 'Markdown') {
            $Markdown
        } else {
            $tn = ($InputObject.PSObject.TypeNames | Select-Object -First 1)
            if ($tn -eq 'Drover.DeploymentSummary') { Render-DroverDeploymentMarkdown $InputObject }
            else { Render-DroverPlanMarkdown -Plan $InputObject -RedactKql:$RedactKql -RedactThreatIntel:$RedactThreatIntel }
        }
        $prId = if ($env:SYSTEM_PULLREQUEST_PULLREQUESTID) { $env:SYSTEM_PULLREQUEST_PULLREQUESTID } else { 'unknown' }
        if (-not $PSCmdlet.ShouldProcess("PR #$prId", 'Post or update Azure DevOps PR comment')) {
            Write-Output 'WhatIf: Would post Drover comment to Azure DevOps PR.'
            return
        }
        Write-Output (Invoke-DroverAdoPrComment -Markdown $content)
    }
}
