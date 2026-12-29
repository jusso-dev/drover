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

function Test-DroverInPipeline { return $env:TF_BUILD -ieq 'true' -or $env:GITHUB_ACTIONS -ieq 'true' }

# A pipeline runs any log line that holds a logging command, such as ##vso[task.setvariable ...]. Names and messages come from content
# files, so without this a rule title in a pull request could set variables for the steps that follow.
function Protect-DroverSecretText {
    param([Parameter(Position = 0)][AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $s = [regex]::Replace($Text, '(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*', 'Bearer [REDACTED]')
    $s = [regex]::Replace($s, '(?i)(\bAuthorization\s*[:=]\s*\\?["'']?\s*)Basic\s+[A-Za-z0-9+/]{8,}={0,2}', '$1Basic [REDACTED]')
    $s = [regex]::Replace($s, '(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?=$|[^A-Za-z0-9+/=])', {
        param($m)
        $cand = $m.Groups[1].Value
        if ($cand.Length -lt 8 -or ($cand.Length % 4) -ne 0) { return $m.Value }
        try {
            $dec = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($cand))
            $colon = $dec.IndexOf(':')
            if ($colon -gt 0 -and $colon -lt ($dec.Length - 1) -and $dec -notmatch '[\x00-\x1F]') { return 'Basic [REDACTED]' }
        } catch { }
        return $m.Value
    })
    $s = [regex]::Replace($s, '\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b', '[REDACTED-JWT]')
    $s = [regex]::Replace($s, '(?i)((?:client_secret|access_token|refresh_token|id_token|client_assertion|api_key|apikey)(?:\\?["''])?)(\s*[:=]\s*\\?["'']?)([^"''\s\\&,;}{()]{6,})(?=$|["''\s\\&,;}{])', '$1$2[REDACTED]')
    $s = [regex]::Replace($s, '(?i)((?:[?&]|\\u0026)(?:sig|sv_sig)=)([^&\s"''\\]+)', '$1[REDACTED]')
    return $s
}

function Protect-DroverLogText {
    param([Parameter(Position = 0)][AllowNull()][AllowEmptyString()][string]$Text, [switch]$Json)
    if ([string]::IsNullOrEmpty($Text) -or -not (Test-DroverInPipeline)) { return $Text }
    # GitHub Actions takes ##[ anywhere in a line, and :: where a line starts
    $safe = [regex]::Replace($Text, '(?i)##(vso)?\[', $(if ($Json) { '##$1\u005B' } else { '##$1%5B' }))
    if ($Json) { return $safe }
    return [regex]::Replace($safe, '(?<=^|[\r\n])([^\S\r\n]*)::', '$1:%3A')
}

function Protect-DroverError {
    param([Parameter(Mandatory, Position = 0)][System.Management.Automation.ErrorRecord]$ErrorRecord)
    $message = if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $ErrorRecord.ErrorDetails.Message } else { $ErrorRecord.Exception.Message }
    $safe = Protect-DroverLogText (Protect-DroverSecretText $message)
    if ($safe -cne $message) { $ErrorRecord.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($safe) }
    return $ErrorRecord
}

function Write-DroverWarning {
    param([Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Message)
    Write-Warning (Protect-DroverLogText $Message)
}

function Write-DroverVerbose {
    param([Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Message)
    Write-Verbose (Protect-DroverLogText $Message)
}

# Azure DevOps refuses a comment that is too long, and the plan is then not shown at all
$script:DroverMaxPrCommentLength = 140000

function Limit-DroverPrComment {
    param([string]$Markdown, [int]$MaxLength = $script:DroverMaxPrCommentLength)
    if ($Markdown.Length -le $MaxLength) { return $Markdown }
    $cut = $Markdown.LastIndexOf("`n", [Math]::Max(0, $MaxLength - 500))
    $kept = $Markdown.Substring(0, [Math]::Max(0, $cut)).TrimEnd()
    $fence = $null; $inDetails = $false
    foreach ($text in $kept.Split("`n")) {
        $line = $text.TrimEnd("`r")
        if ($fence) { if ($line -ceq $fence) { $fence = $null } }
        elseif ($line -match '^`{3,}') { $fence = $Matches[0] }
        elseif ($line.StartsWith('<details>')) { $inDetails = $true }
        elseif ($line.StartsWith('</details>')) { $inDetails = $false }
    }
    if ($fence) { $kept += "`n$fence" }
    if ($inDetails) { $kept += "`n`n</details>" }
    return "$kept`n`n**This is not the whole plan.** It is too long for one comment, so the rest was left out. Run Drover's plan command with differences shown to see all of it.`n"
}

function Test-DroverSensitiveTlp {
    <# Everything but the public levels, with or without 'TLP:'. A level Drover does not know may be a mistyped RED. #>
    param([string]$Level)
    return $Level -notmatch '^\s*(TLP[:\s_-]*)?(GREEN|CLEAR|WHITE)\s*$'
}

function Hide-DroverThreatIntelIssues {
    <#
    The findings without the values of sensitive indicators, for everything that is printed or saved as it is. -Bundle tells which
    indicators are sensitive. Without it, all are taken to be.
    #>
    param([object[]]$Issues, [bool]$Redact, [object]$Bundle = $null)
    $names = if ($Redact -and $Bundle) { Get-DroverSensitiveThreatIntelNames $Bundle } else { $null }
    foreach ($i in @($Issues | Where-Object { $_ })) {
        if ($Redact -and $i.ResourceType -ieq 'ThreatIntel' -and ($null -eq $names -or $names.Contains([string]$i.ResourceName))) { $i = $i.PSObject.Copy(); $i.ResourceName = '[REDACTED]'; $i.Message = "[REDACTED indicator finding ($($i.Code))]" }
        $i
    }
}

function Get-DroverSensitiveThreatIntelNames {
    param([PSCustomObject]$Bundle)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Bundle) { return , $set }
    foreach ($ti in (Get-DroverDictList $Bundle @('ThreatIntelIndicators'))) {
        $tlp = [string](Get-DroverDictValue $ti @('TlpLevel') '')
        if (Test-DroverSensitiveTlp $tlp) {
            foreach ($prop in @('Name', 'RawValue', 'Pattern')) {
                $v = [string](Get-DroverDictValue $ti @($prop) '')
                if (-not [string]::IsNullOrWhiteSpace($v)) { [void]$set.Add($v) }
            }
        }
    }
    return , $set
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
            $opSlug = ($it.Operation.ToLowerInvariant() -replace '[^a-z0-9_-]', '')
            [void]$rowsSb.AppendLine("<tr><td>$(Escape-DroverHtml $it.ResourceType)</td><td>$(Escape-DroverHtml $disp)</td><td><span class='op op-$opSlug'>$(Escape-DroverHtml $it.Operation)</span></td><td>$(Escape-DroverHtml $it.Reason)</td></tr>")
        }
    }
    elseif ($Deployment) {
        foreach ($r in $Deployment.Results) {
            $status = if ($r.Succeeded) { 'Succeeded' } else { 'Failed' }
            $disp = if ($RedactThreatIntel -and $r.ResourceType -ieq 'ThreatIntel') { '[REDACTED TLP Indicator Batch]' } else { $r.DisplayName }
            $msg  = if ($RedactThreatIntel -and $r.ResourceType -ieq 'ThreatIntel') { '[REDACTED Threat Intel detail]' } else { Get-DroverCoalesce $r.Message '' }
            [void]$rowsSb.AppendLine("<tr><td>$(Escape-DroverHtml $r.ResourceType)</td><td>$(Escape-DroverHtml $disp)</td><td>$(Escape-DroverHtml $r.Action) ($status)</td><td>$(Escape-DroverHtml $msg)</td></tr>")
        }
    }
    elseif ($Bundle) {
        foreach ($r in @($Bundle.AnalyticRules)) { [void]$rowsSb.AppendLine("<tr><td>AnalyticRule</td><td>$(Escape-DroverHtml $r.DisplayName)</td><td>$(Escape-DroverHtml $r.Severity)</td><td>$(Escape-DroverHtml $r.Kind)</td></tr>") }
        foreach ($h in @($Bundle.HuntingQueries)) { [void]$rowsSb.AppendLine("<tr><td>HuntingQuery</td><td>$(Escape-DroverHtml $h.DisplayName)</td><td>Hunt</td><td>SavedSearch</td></tr>") }
        foreach ($ti in @($Bundle.ThreatIntelIndicators)) {
            $isSensitive = $RedactThreatIntel -and (Test-DroverSensitiveTlp $ti.TlpLevel)
            $disp = if ($isSensitive) { "[REDACTED $($ti.TlpLevel)]" } else { $ti.RawValue }
            [void]$rowsSb.AppendLine("<tr><td>ThreatIntel</td><td>$(Escape-DroverHtml $disp)</td><td>$(Escape-DroverHtml $ti.TlpLevel)</td><td>$(Escape-DroverHtml $ti.IndicatorKind)</td></tr>")
        }
        foreach ($sol in @($Bundle.ContentHubSolutions)) { [void]$rowsSb.AppendLine("<tr><td>ContentHub</td><td>$(Escape-DroverHtml (Get-DroverCoalesce $sol.DisplayName $sol.ContentId))</td><td>Solution</td><td>$(Escape-DroverHtml $sol.ContentId)</td></tr>") }
        foreach ($wl in (Get-DroverDictList $Bundle @('Watchlists'))) { [void]$rowsSb.AppendLine("<tr><td>Watchlist</td><td>$(Escape-DroverHtml (Get-DroverCoalesce $wl.DisplayName $wl.Alias))</td><td>Watchlist</td><td>$(Escape-DroverHtml $wl.Alias)</td></tr>") }
        foreach ($au in (Get-DroverDictList $Bundle @('AutomationRules'))) { [void]$rowsSb.AppendLine("<tr><td>AutomationRule</td><td>$(Escape-DroverHtml $au.DisplayName)</td><td>Order $($au.Order)</td><td>$(Escape-DroverHtml $au.TriggersOn)</td></tr>") }
        foreach ($wb in (Get-DroverDictList $Bundle @('Workbooks'))) { [void]$rowsSb.AppendLine("<tr><td>Workbook</td><td>$(Escape-DroverHtml $wb.DisplayName)</td><td>Workbook</td><td>$(Escape-DroverHtml $wb.Category)</td></tr>") }
        foreach ($pr in (Get-DroverDictList $Bundle @('Parsers'))) { [void]$rowsSb.AppendLine("<tr><td>KqlParser</td><td>$(Escape-DroverHtml $pr.FunctionAlias)</td><td>Parser</td><td>$(Escape-DroverHtml $pr.Category)</td></tr>") }
        foreach ($ex in (Get-DroverDictList $Bundle @('ExchangeBlockedDomains'))) { [void]$rowsSb.AppendLine("<tr><td>ExchangeBlockDomain</td><td>$(Escape-DroverHtml $ex.Value)</td><td>$(Escape-DroverHtml $ex.ListType)</td><td>$(if ($ex.Remove) { 'Remove' } else { 'Block' })</td></tr>") }
    }

    $issuesSb = [System.Text.StringBuilder]::new()
    foreach ($iss in @($val.Issues)) {
        $rName = if ($RedactThreatIntel -and $iss.ResourceType -eq 'ThreatIntel') { '[REDACTED]' } else { $iss.ResourceName }
        $msg   = if ($RedactThreatIntel -and $iss.ResourceType -eq 'ThreatIntel') { '[REDACTED Threat Intel validation detail]' } else { $iss.Message }
        $sevSlug = ($iss.Severity.ToLowerInvariant() -replace '[^a-z0-9_-]', '')
        [void]$issuesSb.AppendLine("<li class='issue-$sevSlug'><strong>[$(Escape-DroverHtml $iss.Code)]</strong> $(Escape-DroverHtml $iss.ResourceType)/$(Escape-DroverHtml $rName): $(Escape-DroverHtml $msg)</li>")
    }

    $safeManifest = Escape-DroverHtml ("'" + $ManifestLabel.Replace("'", "''") + "'")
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
    <div class="meta">Hallmark Cobalt Report · $(Escape-DroverHtml $modeLabel) · Generated $([DateTimeOffset]::UtcNow.ToString('u', [System.Globalization.CultureInfo]::InvariantCulture))</div>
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

function ConvertTo-DroverXmlText {
    <# Escapes text for XML and drops control characters, which XML does not allow and which would make the report unreadable #>
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape([Regex]::Replace([string]$Text, '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]', ''))
}

function Build-DroverJUnitXml {
    param(
        [PSCustomObject]$Bundle,
        [PSCustomObject]$Validation,
        [bool]$RedactThreatIntel = $false
    )
    $cases = [System.Text.StringBuilder]::new()
    $matchedIssues = [System.Collections.Generic.HashSet[object]]::new()
    $sensitiveTi = if ($RedactThreatIntel) { Get-DroverSensitiveThreatIntelNames $Bundle } else { $null }
    $testCount = 0
    $failCount = 0

    function Add-JUnitCase([string]$ResType, [string]$ResName, [bool]$ForceRedactTi = $false) {
        $script:jTestCount++
        $errs = @($Validation.Issues | Where-Object { $_.Severity -eq 'Error' -and $_.ResourceType -ieq $ResType -and $_.ResourceName -ieq $ResName })
        foreach ($e in $errs) { [void]$matchedIssues.Add($e) }
        $shouldRedact = $RedactThreatIntel -and $ResType -ieq 'ThreatIntel' -and ($ForceRedactTi -or $null -eq $sensitiveTi -or $sensitiveTi.Count -eq 0 -or $sensitiveTi.Contains($ResName))
        $displayName = if ($shouldRedact) { "[REDACTED TLP Indicator #$($script:jTestCount)]" } else { $ResName }
        $escClass = (ConvertTo-DroverXmlText "Drover.$ResType")
        $escName  = (ConvertTo-DroverXmlText $displayName)
        # Warnings do not fail the case, so they go in its output
        $warns = @($Validation.Issues | Where-Object { $_.Severity -eq 'Warning' -and $_.ResourceType -ieq $ResType -and $_.ResourceName -ieq $ResName })
        foreach ($w in $warns) { [void]$matchedIssues.Add($w) }
        $notes = if ($warns.Count -eq 0) { '' } else { '<system-out>' + (ConvertTo-DroverXmlText (@($warns | ForEach-Object { "[WARNING $($_.Code)] $(if ($shouldRedact) { '[REDACTED Threat Intel validation detail]' } else { $_.Message })" }) -join "`n")) + '</system-out>' }
        if ($errs.Count -gt 0) {
            $script:jFailCount++
            $msgRaw = if ($shouldRedact) {
                ($errs | ForEach-Object { "[$($_.Code)] [REDACTED Threat Intel validation detail]" }) -join '; '
            } else {
                ($errs | ForEach-Object { "[$($_.Code)] $($_.Message)" }) -join '; '
            }
            $msg = (ConvertTo-DroverXmlText $msgRaw)
            [void]$cases.AppendLine("    <testcase classname=`"$escClass`" name=`"$escName`"><failure message=`"$msg`" />$notes</testcase>")
        }
        elseif ($notes) { [void]$cases.AppendLine("    <testcase classname=`"$escClass`" name=`"$escName`">$notes</testcase>") }
        else {
            [void]$cases.AppendLine("    <testcase classname=`"$escClass`" name=`"$escName`" />")
        }
    }

    $script:jTestCount = 0
    $script:jFailCount = 0
    foreach ($r in @($Bundle.AnalyticRules))  { Add-JUnitCase 'AnalyticRule' ([string](Get-DroverCoalesce $r.DisplayName '(unnamed)')) }
    foreach ($h in @($Bundle.HuntingQueries)) { Add-JUnitCase 'HuntingQuery' ([string](Get-DroverCoalesce $h.DisplayName '(unnamed)')) }
    foreach ($w in @($Bundle.Watchlists))     { Add-JUnitCase 'Watchlist' ([string](Get-DroverCoalesce $w.Alias '(unnamed)')) }
    foreach ($p in @($Bundle.Parsers))        { Add-JUnitCase 'KqlParser' ([string](Get-DroverCoalesce $p.FunctionAlias '(unnamed)')) }
    foreach ($a in @($Bundle.AutomationRules)){ Add-JUnitCase 'AutomationRule' ([string](Get-DroverCoalesce $a.DisplayName '(unnamed)')) }
    foreach ($b in @($Bundle.Workbooks))      { Add-JUnitCase 'Workbook' ([string](Get-DroverCoalesce $b.DisplayName '(unnamed)')) }
    foreach ($ti in (Get-DroverDictList $Bundle @('ThreatIntelIndicators'))) {
        $tlp = [string](Get-DroverDictValue $ti @('TlpLevel') '')
        $tiLabel = [string](Get-DroverDictValue $ti @('Name', 'RawValue') '(unnamed)')
        Add-JUnitCase 'ThreatIntel' $tiLabel ($tlp -match 'RED|AMBER')
    }
    foreach ($ex in (Get-DroverDictList $Bundle @('ExchangeBlockedDomains'))) { Add-JUnitCase 'ExchangeBlockDomain' ([string](Get-DroverCoalesce $ex.Value '(unnamed)')) }

    foreach ($iss in @($Validation.Issues | Where-Object { $_.Severity -in 'Error', 'Warning' })) {
        if (-not $matchedIssues.Contains($iss)) {
            $script:jTestCount++
            $rawName = [string](Get-DroverCoalesce $iss.ResourceName '(unnamed)')
            $shouldRedact = $RedactThreatIntel -and $iss.ResourceType -ieq 'ThreatIntel' -and ($null -eq $sensitiveTi -or $sensitiveTi.Count -eq 0 -or $sensitiveTi.Contains($rawName))
            $dispName = if ($shouldRedact) { "[REDACTED TLP Indicator #$($script:jTestCount)]" } else { $rawName }
            $msgRaw   = if ($shouldRedact) { "[$($iss.Code)] [REDACTED Threat Intel validation detail]" } else { "[$($iss.Code)] $($iss.Message)" }
            $escClass = (ConvertTo-DroverXmlText "Drover.$($iss.ResourceType)")
            $escName  = (ConvertTo-DroverXmlText $dispName)
            $msg      = (ConvertTo-DroverXmlText $msgRaw)
            if ($iss.Severity -eq 'Error') { $script:jFailCount++; $body = "<failure message=`"$msg`" />" } else { $body = "<system-out>[WARNING $($iss.Code)] $((ConvertTo-DroverXmlText $msgRaw.Substring($iss.Code.Length + 3)))</system-out>" }
            [void]$cases.AppendLine("    <testcase classname=`"$escClass`" name=`"$escName`">$body</testcase>")
        }
    }
    if ($script:jTestCount -eq 0) {
        $script:jTestCount = 1
        [void]$cases.AppendLine("    <testcase classname=`"Drover.Bundle`" name=`"$((ConvertTo-DroverXmlText $Bundle.Name))`" />")
    }
    $testCount = $script:jTestCount
    $failCount = $script:jFailCount
    return @"
<?xml version="1.0" encoding="utf-8"?>
<testsuites tests="$testCount" failures="$failCount">
  <testsuite name="Drover.$((ConvertTo-DroverXmlText $Bundle.Name))" tests="$testCount" failures="$failCount">
$($cases.ToString())  </testsuite>
</testsuites>
"@
}

function ConvertTo-DroverMarkdownCell {
    param([object]$Text)
    return ([string]$Text).Replace('<', '&lt;').Replace('>', '&gt;').Replace('`', '&#96;').Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ')
}

function ConvertTo-DroverMarkdownCodeSpan {
    param([object]$Text)
    $flat = ([string]$Text).Replace("`r", ' ').Replace("`n", ' ')
    $maxRun = 0; $cur = 0
    foreach ($ch in $flat.ToCharArray()) { if ($ch -eq '`') { $cur++; if ($cur -gt $maxRun) { $maxRun = $cur } } else { $cur = 0 } }
    $ticks = '`' * ($maxRun + 1)
    if ($flat.StartsWith('`') -or $flat.EndsWith('`')) { return "$ticks $flat $ticks" }
    return "$ticks$flat$ticks"
}

function Get-DroverIssueMarkdown {
    <# Validation findings as a list, for pull request comments and pipeline summaries #>
    param([object[]]$Issues, [bool]$RedactThreatIntel = $false)
    foreach ($i in $Issues) {
        $hide = $RedactThreatIntel -and $i.ResourceType -ieq 'ThreatIntel'
        $name = if ($hide) { '[REDACTED]' } else { $i.ResourceName }
        $message = if ($hide) { '[REDACTED Threat Intel validation detail]' } else { $i.Message }
        "- **[$($i.Severity)] ``$(ConvertTo-DroverMarkdownCell $i.Code)``** ``$(ConvertTo-DroverMarkdownCell $i.ResourceType)/$(ConvertTo-DroverMarkdownCell $name)``: $(ConvertTo-DroverMarkdownCell $message)"
    }
}

function Render-DroverPlanMarkdown {
    param(
        [PSCustomObject]$Plan,
        [bool]$RedactKql = $false,
        [bool]$RedactThreatIntel = $false
    )
    $sb = [System.Text.StringBuilder]::new()
    $line = { param([string]$Text = '') [void]$sb.Append($Text).Append("`n") }
    $label = { param($Item) if ($RedactThreatIntel -and $Item.ResourceType -ieq 'ThreatIntel') { '[REDACTED TLP Indicator Batch]' } else { ConvertTo-DroverMarkdownCell $Item.DisplayName } }
    $validation = if ($Plan.PSObject.Properties['Validation']) { $Plan.Validation } else { $null }
    & $line '<!-- drover-sentinel-plan -->'
    & $line "## Drover Sentinel Plan ($(if ($Plan.OfflineMode) { 'Offline' } else { $Plan.WorkspaceName }))"
    & $line
    & $line "- **Create**: ``$($Plan.CreateCount)`` | **Update**: ``$($Plan.UpdateCount)`` | **Replace**: ``$($Plan.ReplaceCount)`` | **Delete**: ``$($Plan.DeleteCount)`` | **Upload**: ``$($Plan.UploadCount)`` | **Unchanged**: ``$($Plan.UnchangedCount)``"
    if ($validation) { & $line "- **Validation**: $(if ($validation.ErrorCount -eq 0) { 'PASSED' } else { 'FAILED' }) (``$($validation.ErrorCount)`` error(s), ``$($validation.WarningCount)`` warning(s))" }
    & $line
    & $line '| Action | Resource Type | Name | Details |'
    & $line '| :--- | :--- | :--- | :--- |'
    $marks = @{ Create = '+'; Update = '~'; Replace = '!'; Delete = '-'; Upload = '^'; Unchanged = '=' }
    foreach ($it in $Plan.Items) {
        $op = [string]$it.Operation
        $reason = if ($RedactThreatIntel -and $it.ResourceType -ieq 'ThreatIntel') { '[REDACTED Threat Intel detail]' } else { ConvertTo-DroverMarkdownCell $it.Reason }
        & $line "| ``$(if ($marks.ContainsKey($op)) { $marks[$op] } else { '-' }) $op`` | $($it.ResourceType) | $(& $label $it) | $reason |"
    }
    $changed = @($Plan.Items | Where-Object { $_.PSObject.Properties['Changes'] -and @($_.Changes | Where-Object { $_ }).Count -gt 0 })
    if ($changed.Count -gt 0) {
        & $line
        & $line "<details><summary>Field and KQL diffs ($($changed.Count) item(s))</summary>"
        & $line
        foreach ($it in $changed) {
            & $line "#### $($it.ResourceType): $(& $label $it)"
            & $line
            foreach ($ch in @($it.Changes)) {
                if ($RedactThreatIntel -and $it.ResourceType -ieq 'ThreatIntel') { & $line "- **$(ConvertTo-DroverMarkdownCell $ch.Field)**: ``[REDACTED Threat Intel detail]``" }
                elseif ($RedactKql -and ([string]$ch.Field) -ieq 'query') { & $line "- **$(ConvertTo-DroverMarkdownCell $ch.Field)**: ``[REDACTED KQL diff]``" }
                else { & $line "- **$(ConvertTo-DroverMarkdownCell $ch.Field)**: $(ConvertTo-DroverMarkdownCodeSpan (Get-DroverCoalesce $ch.Before '(none)')) -> $(ConvertTo-DroverMarkdownCodeSpan (Get-DroverCoalesce $ch.After '(none)'))" }
            }
            & $line
        }
        & $line '</details>'
    }
    if ($validation -and @($validation.Issues).Count -gt 0) {
        & $line
        & $line '### Validation Notes'
        foreach ($text in (Get-DroverIssueMarkdown @($validation.Issues) $RedactThreatIntel)) { & $line $text }
    }
    return $sb.ToString()
}

function Render-DroverDeploymentMarkdown {
    param([PSCustomObject]$Deployment, [bool]$RedactThreatIntel = $false)
    $seconds = ($Deployment.CompletedAt - $Deployment.StartedAt).TotalSeconds.ToString('F2', [System.Globalization.CultureInfo]::InvariantCulture)
    $lines = @(
        '<!-- drover-sentinel-plan -->'
        "## Drover Sentinel Deployment ($(if ($Deployment.DryRun) { 'Dry Run' } else { 'Live' }))"
        ''
        "- **Succeeded**: ``$($Deployment.SucceededCount)`` | **Failed**: ``$($Deployment.FailedCount)`` | **Duration**: ``${seconds}s``"
        ''
        '| Status | Resource Type | Name | Action | Message |'
        '| :--- | :--- | :--- | :--- | :--- |'
        foreach ($r in @($Deployment.Results)) {
            $hide = $RedactThreatIntel -and $r.ResourceType -ieq 'ThreatIntel'
            "| $(if ($r.Succeeded) { 'OK' } else { 'FAILED' }) | $($r.ResourceType) | $(if ($hide) { '[REDACTED TLP Indicator Batch]' } else { ConvertTo-DroverMarkdownCell $r.DisplayName }) | $($r.Action) | $(if ($hide) { '' } else { ConvertTo-DroverMarkdownCell $r.Message }) |"
        }
    )
    return ($lines -join "`n") + "`n"
}

# One comment for each pipeline job, so that jobs reporting on the same pull request do not overwrite each other
function Get-DroverPrCommentMarker {
    if ([string]::IsNullOrWhiteSpace($env:SYSTEM_DEFINITIONID)) { return '<!-- drover-sentinel-plan -->' }
    $job = $env:SYSTEM_DEFINITIONID, $env:SYSTEM_STAGENAME, $env:SYSTEM_PHASENAME, $env:SYSTEM_JOBNAME -join '/'
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($job))) } finally { $sha.Dispose() }
    return "<!-- drover-sentinel-plan:$($hash.Replace('-', '').Substring(0, 12).ToLowerInvariant()) -->"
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
    $parsedColl = $null
    if (-not ([Uri]::TryCreate($coll, [UriKind]::Absolute, [ref]$parsedColl) -and ($parsedColl.Scheme -ieq 'https' -or ($parsedColl.Scheme -ieq 'http' -and $parsedColl.IsLoopback)))) {
        throw (Protect-DroverLogText "Refusing to send Azure DevOps access token to insecure SYSTEM_COLLECTIONURI '$coll' (HTTPS required).")
    }
    $shared = '<!-- drover-sentinel-plan -->'
    $marker = Get-DroverPrCommentMarker
    $Markdown = Limit-DroverPrComment $(if ($Markdown.Contains($shared)) { $Markdown.Replace($shared, $marker) } else { "$marker`n$Markdown" })
    if (-not [string]::IsNullOrWhiteSpace($env:BUILD_DEFINITIONNAME)) {
        $code = { param([string]$Name) '`' + ($Name.Replace('`', "'") -replace '[\r\n]', ' ') + '`' }
        $from = "From pipeline $(& $code $env:BUILD_DEFINITIONNAME)"
        if (-not [string]::IsNullOrWhiteSpace($env:SYSTEM_JOBNAME)) { $from += ", job $(& $code $env:SYSTEM_JOBNAME)" }
        $Markdown = "$($Markdown.TrimEnd())`n`n$from.`n"
    }
    $headers = @{ Authorization = "Bearer $tok" }
    $escProj = [Uri]::EscapeDataString($proj)
    $escRepo = [Uri]::EscapeDataString($repo)
    $escPrId = [Uri]::EscapeDataString($prId)
    $baseUrl = "$($coll.TrimEnd('/'))/$escProj/_apis/git/repositories/$escRepo/pullRequests/$escPrId/threads?api-version=7.1"
    $threads = Invoke-RestMethod -Method Get -Uri $baseUrl -Headers $headers -TimeoutSec 30 -MaximumRedirection 0
    # With a token it does not accept, Azure DevOps can answer with its sign-in page instead of an error
    if ($threads -isnot [PSCustomObject] -or -not $threads.PSObject.Properties['value']) { throw (Protect-DroverLogText "Azure DevOps did not return the comments of PR #$prId, so the plan was not posted. Check that the build service may contribute to pull requests.") }
    # Without one of its own, a job takes over the comment that all jobs shared in earlier versions
    $existing = $null; $markerComment = $null
    foreach ($wanted in $marker, $shared) {
        foreach ($thread in @($threads.value | Where-Object { $_ -and $_.PSObject.Properties['comments'] })) {
            $markerComment = @($thread.comments | Where-Object { $_ -and $_.PSObject.Properties['content'] -and ([string]$_.content).Contains($wanted) }) | Select-Object -First 1 -Wait
            if ($markerComment) { $existing = $thread; break }
        }
        if ($existing) { break }
    }
    if ($existing) {
        $cid = $markerComment.id
        $patchUrl = "$($coll.TrimEnd('/'))/$escProj/_apis/git/repositories/$escRepo/pullRequests/$escPrId/threads/$($existing.id)/comments/${cid}?api-version=7.1"
        [void](Invoke-RestMethod -Method Patch -Uri $patchUrl -Headers $headers -ContentType 'application/json; charset=utf-8' -Body (@{ content = $Markdown } | ConvertTo-Json) -TimeoutSec 30 -MaximumRedirection 0)
        return "Updated Azure DevOps PR #$prId comment thread $($existing.id)."
    }
    $body = @{ comments = @(@{ parentCommentId = 0; content = $Markdown; commentType = 1 }); status = 1 } | ConvertTo-Json -Depth 5
    $created = Invoke-RestMethod -Method Post -Uri $baseUrl -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $body -TimeoutSec 30 -MaximumRedirection 0
    return "Posted Azure DevOps PR #$prId comment thread $($created.id)."
}
