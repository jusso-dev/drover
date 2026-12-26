# Reporting & Azure DevOps integration: Standalone Hallmark HTML reports, JUnit XML, VSO logging, PR comments

function Escape-DroverHtml {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function ConvertTo-DroverVsoValue {
    param([string]$InputString)
    if ([string]::IsNullOrEmpty($InputString)) { return '' }
    return $InputString.Replace('%', '%AZP25').Replace("`r", '%0D').Replace("`n", '%0A').Replace('[', '%5B').Replace(']', '%5D').Replace(';', '%3B')
}

function ConvertTo-DroverVsoData {
    param([string]$InputString)
    if ([string]::IsNullOrEmpty($InputString)) { return '' }
    return ([Regex]::Replace($InputString.Replace('%', '%AZP25').Replace("`r", '%0D').Replace("`n", '%0A'), '##vso\[', '##vso%5B', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
}

function Render-DroverHtmlReport {
    param(
        [PSCustomObject]$Bundle,
        [PSCustomObject]$Plan = $null,
        [PSCustomObject]$Validation = $null,
        [PSCustomObject]$Deployment = $null,
        [string]$ManifestLabel = 'drover.yaml',
        [bool]$RedactThreatIntel = $false,
        [bool]$RedactKql = $false
    )

    $bundleName = if ($Bundle) { $Bundle.Name } else { 'sentinel-bundle' }
    $val = if ($Validation) { $Validation } elseif ($Plan) { $Plan.Validation } else { New-DroverValidationReport }
    $modeLabel = if ($Deployment) { 'Deployment Summary' } elseif ($Plan) { if ($Plan.OfflineMode) { 'Offline Plan' } else { "Plan ($($Plan.WorkspaceName))" } } else { 'Validation Report' }
    $tlpBadge = if ($RedactThreatIntel) { '<span class="badge badge-tlp">TLP Redacted</span>' } else { '' }

    $rowsSb = [System.Text.StringBuilder]::new()
    if ($Plan) {
        foreach ($it in $Plan.Items) {
            $disp = if ($RedactThreatIntel -and $it.ResourceType -eq 'ThreatIntel') { '[REDACTED TLP Indicator Batch]' } else { $it.DisplayName }
            [void]$rowsSb.AppendLine("<tr><td>$(Escape-DroverHtml $it.ResourceType)</td><td>$(Escape-DroverHtml $disp)</td><td><span class='op op-$($it.Operation.ToLowerInvariant())'>$(Escape-DroverHtml $it.Operation)</span></td><td>$(Escape-DroverHtml $it.Reason)</td></tr>")
        }
    }
    elseif ($Deployment) {
        foreach ($r in $Deployment.Results) {
            $status = if ($r.Succeeded) { 'Succeeded' } else { 'Failed' }
            [void]$rowsSb.AppendLine("<tr><td>$(Escape-DroverHtml $r.ResourceType)</td><td>$(Escape-DroverHtml $r.DisplayName)</td><td>$(Escape-DroverHtml $r.Action) ($status)</td><td>$(Escape-DroverHtml (Get-DroverCoalesce $r.Message ''))</td></tr>")
        }
    }
    elseif ($Bundle) {
        foreach ($r in @($Bundle.AnalyticRules)) { [void]$rowsSb.AppendLine("<tr><td>AnalyticRule</td><td>$(Escape-DroverHtml $r.DisplayName)</td><td>$(Escape-DroverHtml $r.Severity)</td><td>$(Escape-DroverHtml $r.Kind)</td></tr>") }
        foreach ($h in @($Bundle.HuntingQueries)) { [void]$rowsSb.AppendLine("<tr><td>HuntingQuery</td><td>$(Escape-DroverHtml $h.DisplayName)</td><td>Hunt</td><td>SavedSearch</td></tr>") }
        foreach ($ti in @($Bundle.ThreatIntelIndicators)) {
            $isSensitive = $RedactThreatIntel -and ($ti.TlpLevel -match 'RED|AMBER')
            $disp = if ($isSensitive) { "[REDACTED $($ti.TlpLevel)]" } else { $ti.RawValue }
            [void]$rowsSb.AppendLine("<tr><td>ThreatIntel</td><td>$(Escape-DroverHtml $disp)</td><td>$(Escape-DroverHtml $ti.TlpLevel)</td><td>$(Escape-DroverHtml $ti.IndicatorKind)</td></tr>")
        }
        foreach ($sol in @($Bundle.ContentHubSolutions)) { [void]$rowsSb.AppendLine("<tr><td>ContentHub</td><td>$(Escape-DroverHtml (Get-DroverCoalesce $sol.DisplayName $sol.ContentId))</td><td>Solution</td><td>$(Escape-DroverHtml $sol.ContentId)</td></tr>") }
    }

    $issuesSb = [System.Text.StringBuilder]::new()
    foreach ($iss in @($val.Issues)) {
        $rName = if ($RedactThreatIntel -and $iss.ResourceType -eq 'ThreatIntel') { '[REDACTED]' } else { $iss.ResourceName }
        $msg   = if ($RedactThreatIntel -and $iss.ResourceType -eq 'ThreatIntel') { '[REDACTED Threat Intel validation detail]' } else { $iss.Message }
        [void]$issuesSb.AppendLine("<li class='issue-$($iss.Severity.ToLowerInvariant())'><strong>[$(Escape-DroverHtml $iss.Code)]</strong> $(Escape-DroverHtml $iss.ResourceType)/$(Escape-DroverHtml $rName): $(Escape-DroverHtml $msg)</li>")
    }

    $safeManifest = "'" + $ManifestLabel.Replace("'", "''") + "'"
    return @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Drover Hallmark Report - $(Escape-DroverHtml $bundleName)</title>
<style>
:root { --bg: #0b1220; --card: #111a2e; --text: #e6edf7; --muted: #9fb0cc; --accent: #3b82f6; --border: #22304d; }
@media (prefers-color-scheme: light) { :root { --bg: #f6f8fc; --card: #ffffff; --text: #10203a; --muted: #4a5d7c; --accent: #1d4ed8; --border: #d8e1f0; } }
body { font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }
main { max-width: 1080px; margin: 0 auto; }
header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid var(--border); padding-bottom: 1rem; margin-bottom: 1.5rem; }
.badge { display: inline-block; padding: 0.25rem 0.65rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; background: var(--accent); color: #fff; margin-left: 0.5rem; }
.badge-tlp { background: #b45309; }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
th, td { text-align: left; padding: 0.65rem 0.85rem; border-bottom: 1px solid var(--border); }
th { background: rgba(59,130,246,0.12); font-weight: 600; }
.meta { color: var(--muted); font-size: 0.9rem; }
footer { margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.85rem; }
code { background: rgba(148,163,184,0.15); padding: 0.15rem 0.35rem; border-radius: 4px; }
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>Drover - $(Escape-DroverHtml $bundleName)</h1>
    <div class="meta">Hallmark Cobalt Report · $(Escape-DroverHtml $modeLabel) · Generated $([DateTimeOffset]::UtcNow.ToString('u'))</div>
  </div>
  <div><span class="badge">v$script:DroverVersion</span>$tlpBadge</div>
</header>
<section aria-label="Resources">
  <table>
    <thead><tr><th>Type</th><th>Resource</th><th>Action / Status</th><th>Details</th></tr></thead>
    <tbody>
$($rowsSb.ToString())
    </tbody>
  </table>
</section>
<section aria-label="Validation Issues">
  <h2>Validation ($($val.ErrorCount) errors, $($val.WarningCount) warnings)</h2>
  <ul class="issue-list">
$($issuesSb.ToString())
  </ul>
</section>
<footer>
  Re-run in PowerShell: <code>Get-DroverPlan -ManifestPath $safeManifest -Offline | Show-DroverPlan</code>
</footer>
</main>
</body>
</html>
"@
}

function Build-DroverJUnitXml {
    param([PSCustomObject]$Bundle, [PSCustomObject]$Validation)
    $errCount = $Validation.ErrorCount
    $totalTests = [Math]::Max(1, @($Bundle.AnalyticRules).Count + @($Bundle.HuntingQueries).Count + @($Bundle.Watchlists).Count + @($Bundle.Parsers).Count + @($Bundle.AutomationRules).Count + @($Bundle.Workbooks).Count)
    $cases = [System.Text.StringBuilder]::new()
    foreach ($r in @($Bundle.AnalyticRules)) {
        $errs = @($Validation.Issues | Where-Object { $_.Severity -eq 'Error' -and $_.ResourceName -eq $r.DisplayName })
        if ($errs.Count -gt 0) {
            $msg = [System.Security.SecurityElement]::Escape(($errs | ForEach-Object { "[$($_.Code)] $($_.Message)" }) -join '; ')
            [void]$cases.AppendLine("    <testcase classname=`"Drover.AnalyticRule`" name=`"$([System.Security.SecurityElement]::Escape($r.DisplayName))`"><failure message=`"$msg`" /></testcase>")
        }
        else {
            [void]$cases.AppendLine("    <testcase classname=`"Drover.AnalyticRule`" name=`"$([System.Security.SecurityElement]::Escape($r.DisplayName))`" />")
        }
    }
    if ($cases.Length -eq 0) {
        [void]$cases.AppendLine("    <testcase classname=`"Drover.Bundle`" name=`"$([System.Security.SecurityElement]::Escape($Bundle.Name))`" />")
    }
    return @"
<?xml version="1.0" encoding="utf-8"?>
<testsuites tests="$totalTests" failures="$errCount">
  <testsuite name="Drover.$([System.Security.SecurityElement]::Escape($Bundle.Name))" tests="$totalTests" failures="$errCount">
$($cases.ToString())  </testsuite>
</testsuites>
"@
}

function Render-DroverPlanMarkdown {
    param([PSCustomObject]$Plan)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!-- drover-sentinel-plan -->')
    [void]$sb.AppendLine("## Drover Sentinel Plan ($(if ($Plan.OfflineMode) { 'Offline' } else { $Plan.WorkspaceName }))")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("**Summary:** +$($Plan.CreateCount) create · ~$($Plan.UpdateCount) update · !$($Plan.ReplaceCount) replace · -$($Plan.DeleteCount) delete · ^$($Plan.UploadCount) upload · =$($Plan.UnchangedCount) unchanged")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('| Op | Type | Resource | Reason |')
    [void]$sb.AppendLine('|---|---|---|---|')
    foreach ($it in $Plan.Items) {
        [void]$sb.AppendLine("| $($it.Operation) | $($it.ResourceType) | $($it.DisplayName) | $($it.Reason) |")
    }
    return $sb.ToString()
}

function Render-DroverDeploymentMarkdown {
    param([PSCustomObject]$Deployment)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!-- drover-sentinel-plan -->')
    [void]$sb.AppendLine('## Drover Sentinel Deployment Summary')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("**Result:** $($Deployment.SucceededCount) succeeded · $($Deployment.FailedCount) failed")
    return $sb.ToString()
}

function Invoke-DroverAdoPrComment {
    param([string]$Markdown)
    $coll = $env:SYSTEM_COLLECTIONURI
    $proj = $env:SYSTEM_TEAMPROJECT
    $repo = $env:BUILD_REPOSITORY_ID
    $prId = $env:SYSTEM_PULLREQUEST_PULLREQUESTID
    $tok  = $env:SYSTEM_ACCESSTOKEN
    if (-not ($coll -and $proj -and $repo -and $prId -and $tok)) {
        throw 'Azure DevOps PR comment environment variables are incomplete (SYSTEM_COLLECTIONURI, SYSTEM_TEAMPROJECT, BUILD_REPOSITORY_ID, SYSTEM_PULLREQUEST_PULLREQUESTID, SYSTEM_ACCESSTOKEN).'
    }
    $headers = @{ Authorization = "Bearer $tok" }
    $baseUrl = "$($coll.TrimEnd('/'))/$([Uri]::EscapeDataString($proj))/_apis/git/repositories/$repo/pullRequests/$prId/threads?api-version=7.1"
    $threads = Invoke-RestMethod -Method Get -Uri $baseUrl -Headers $headers
    $existing = $threads.value | Where-Object { $_.comments -and ($_.comments | Where-Object { $_.content -like '*<!-- drover-sentinel-plan -->*' }) } | Select-Object -First 1
    if ($existing) {
        $cid = $existing.comments[0].id
        $patchUrl = "$($coll.TrimEnd('/'))/$([Uri]::EscapeDataString($proj))/_apis/git/repositories/$repo/pullRequests/$prId/threads/$($existing.id)/comments/${cid}?api-version=7.1"
        [void](Invoke-RestMethod -Method Patch -Uri $patchUrl -Headers $headers -ContentType 'application/json' -Body (@{ content = $Markdown } | ConvertTo-Json))
        return "Updated Azure DevOps PR #$prId comment thread $($existing.id)."
    }
    $body = @{ comments = @(@{ parentCommentId = 0; content = $Markdown; commentType = 1 }); status = 1 } | ConvertTo-Json -Depth 5
    $created = Invoke-RestMethod -Method Post -Uri $baseUrl -Headers $headers -ContentType 'application/json' -Body $body
    return "Posted Azure DevOps PR #$prId comment thread $($created.id)."
}
