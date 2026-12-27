# Operational and health services: Drift, Backup/Restore, Rule/Source Health, Bulk Edit, Templates, Backtest, Doctor, Table Usage, Coverage

function ConvertTo-DroverNormalizedVersion {
    param([string]$RawVersion)
    $s = if ([string]::IsNullOrWhiteSpace($RawVersion)) { '' } else { $RawVersion.Trim().TrimStart('v', 'V') }
    $cut = $s.IndexOfAny([char[]]@('-', '+'))
    if ($cut -ge 0) { $s = $s.Substring(0, $cut) }
    $parsed = $null
    if ([version]::TryParse($s, [ref]$parsed)) {
        return [version]::new($parsed.Major, [Math]::Max(0, $parsed.Minor), [Math]::Max(0, $parsed.Build), [Math]::Max(0, $parsed.Revision))
    }
    $maj = 0
    if ([int]::TryParse($s, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$maj) -and $maj -ge 0) {
        return [version]::new($maj, 0, 0, 0)
    }
    return [version]::new(0, 0, 0, 0)
}

function Get-DroverAbsorbBlocker {
    <# Says why a source file must not be overwritten with a live rule, or returns $null when it holds one native YAML rule. #>
    param([string]$Path, [object[]]$BundleRules = @())
    if ($Path -notmatch '\.ya?ml$') { return 'is not a YAML file' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'does not exist' }
    try { $text = [System.IO.File]::ReadAllText($Path) }
    catch { return "could not be read ($($_.Exception.GetBaseException().Message))" }
    if ($text -match '(?m)^logsource:' -and $text -match '(?m)^detection:') { return 'is a Sigma rule; edit the Sigma source instead' }
    $parsed = ConvertFrom-DroverYamlDocuments -Yaml $text -CaptureError
    if (-not $parsed.Succeeded) { return "could not be parsed as YAML ($($parsed.ErrorMessage))" }
    if (@($parsed.Documents).Count -gt 1) { return 'contains multiple YAML documents' }
    if (@($BundleRules | Where-Object { $_ -and $_.SourcePath -and $_.SourcePath -ceq $Path }).Count -gt 1) { return 'holds several rules' }
    return $null
}

function Get-DroverWatchlistRowDrift {
    <# Describes how live watchlist rows differ from the bundle, or returns $null when they match. #>
    param([object]$Client, [object]$Watchlist)
    $toSet = {
        param([object[]]$Rows)
        $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $Rows) {
            if ($null -eq $row) { continue }
            $names = if ($row -is [System.Collections.IDictionary]) { @($row.Keys) } else { @($row.PSObject.Properties.Name) }
            $cells = @(foreach ($n in $names) { if (-not ([string]$n).StartsWith('_')) { "$(([string]$n).ToLowerInvariant())=$(([string](Get-DroverDictValue $row @([string]$n) '')).Trim())" } }) | Sort-Object -CaseSensitive
            [void]$set.Add($cells -join [char]0x1F)
        }
        return , $set
    }
    $want = & $toSet @($Watchlist.Items)
    $have = & $toSet @(Invoke-DroverClient -Client $Client -Action 'ListWatchlistItems' -Payload @{ Alias = $Watchlist.Alias })
    $missing = @($want | Where-Object { -not $have.Contains($_) }).Count
    $extra = @($have | Where-Object { -not $want.Contains($_) }).Count
    if ($missing -eq 0 -and $extra -eq 0) { return $null }
    return "Watchlist items differ: $missing row(s) in the repo but not live, $extra live row(s) not in the repo"
}

function Invoke-DroverDriftDetect {
    param(
        [PSCustomObject]$Bundle,
        [object]$Client,
        [bool]$IncludeUnmanaged = $false,
        [bool]$Absorb = $false,
        [bool]$Attribute = $false
    )

    $plan = Build-DroverDeploymentPlan -Bundle $Bundle -Client $Client
    $items = [System.Collections.Generic.List[object]]::new()
    $inSync = 0

    foreach ($i in $plan.Items) {
        if ($i.ResourceType -eq 'Watchlist' -and $i.Operation -eq 'Update') {
            # The plan always schedules a watchlist sync; drift needs the real answer
            $wl = @($Bundle.Watchlists | Where-Object { $_.Alias -ieq $i.ResourceId })[0]
            $detail = Get-DroverWatchlistRowDrift -Client $Client -Watchlist $wl
            if (-not $detail) { $inSync++; continue }
            $i.Reason = $detail
        }
        switch ($i.Operation) {
            'Unchanged' { $inSync++ }
            'Update'    { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Modified'; Detail = $i.Reason; SourcePath = $i.SourcePath; ChangedBy = $null }) }
            'Replace'   { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Replaced'; Detail = $i.Reason; SourcePath = $i.SourcePath; ChangedBy = $null }) }
            'Create'    { $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = $i.ResourceType; ResourceId = $i.ResourceId; DisplayName = $i.DisplayName; Kind = 'Missing'; Detail = 'In bundle but missing in workspace'; SourcePath = $i.SourcePath; ChangedBy = $null }) }
        }
    }

    $liveRules = $null
    if ($IncludeUnmanaged -or $Absorb) { $liveRules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules') }

    if ($IncludeUnmanaged) {
        $managed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($r in @($Bundle.AnalyticRules)) { [void]$managed.Add("AnalyticRule:$(Resolve-DroverRuleId $r)") }
        foreach ($r in $liveRules) {
            $rid = Resolve-DroverRuleId $r
            if (-not $managed.Contains("AnalyticRule:$rid")) {
                $items.Add([PSCustomObject]@{ PSTypeName = 'Drover.DriftItem'; ResourceType = 'AnalyticRule'; ResourceId = $rid; DisplayName = $r.DisplayName; Kind = 'Unmanaged'; Detail = "Live $($r.Kind) rule not in bundle"; SourcePath = $null; ChangedBy = $null })
            }
        }
    }

    $warnings = [System.Collections.Generic.List[string]]::new()
    foreach ($lw in @($Bundle.LoadWarnings)) { if (-not [string]::IsNullOrWhiteSpace([string]$lw)) { $warnings.Add([string]$lw) } }

    if ($Absorb) {
        $liveById = @{}
        foreach ($lr in $liveRules) { $liveById[(Resolve-DroverRuleId $lr).ToLowerInvariant()] = $lr }
        $bundleById = @{}
        foreach ($br in @($Bundle.AnalyticRules)) { $bundleById[(Resolve-DroverRuleId $br).ToLowerInvariant()] = $br }
        foreach ($it in ($items | Where-Object { $_.ResourceType -eq 'AnalyticRule' -and $_.Kind -eq 'Modified' -and $_.SourcePath })) {
            $ridKey = $it.ResourceId.ToLowerInvariant()
            $lr = $liveById[$ridKey]
            if (-not $lr) { continue }
            $blocker = Get-DroverAbsorbBlocker -Path $it.SourcePath -BundleRules @($Bundle.AnalyticRules)
            if ($blocker) {
                $warnings.Add("Rule '$($lr.DisplayName)': skipped absorb because '$($it.SourcePath)' $blocker.")
                continue
            }
            $toWrite = $lr.PSObject.Copy()
            if ($Bundle.Overlays -and $lr.Query) {
                $ovKey = $null
                foreach ($cand in (Get-DroverRuleKeys $lr) + @($lr.DisplayName)) {
                    if ($cand -and $Bundle.Overlays.Contains($cand)) { $ovKey = $cand; break }
                }
                if ($ovKey) {
                    $vendorQuery = $null
                    if (Test-Path -LiteralPath $it.SourcePath) {
                        try {
                            $gitRules = @(Load-DroverAnalyticRulesFromFile -FilePath $it.SourcePath)
                            $gitMatch = $gitRules | Where-Object { (Get-DroverRuleKeys $_) -contains $it.ResourceId } | Select-Object -First 1
                            if (-not $gitMatch -and $gitRules.Count -eq 1) { $gitMatch = $gitRules[0] }
                            if ($gitMatch -and -not [string]::IsNullOrWhiteSpace($gitMatch.Query)) { $vendorQuery = $gitMatch.Query }
                        } catch { }
                    }
                    if ([string]::IsNullOrWhiteSpace($vendorQuery) -and $bundleById.ContainsKey($ridKey)) {
                        $vendorQuery = $bundleById[$ridKey].Query
                    }
                    $stripped = Remove-DroverOverlayFromQuery -LiveQuery $lr.Query -Overlay $Bundle.Overlays[$ovKey] -VendorQuery $vendorQuery
                    if ($null -ne $stripped) {
                        $toWrite.Query = $stripped
                    }
                    else {
                        if (-not [string]::IsNullOrWhiteSpace($vendorQuery)) {
                            $toWrite.Query = $vendorQuery
                        }
                        $warnings.Add("Rule '$($lr.DisplayName)': could not cleanly strip query overlay '$ovKey' from live query; kept Git vendor query unchanged.")
                    }
                }
            }
            Write-DroverAtomicFile -Path $it.SourcePath -Content (ConvertTo-DroverYaml $toWrite) | Out-Null
        }
    }

    [PSCustomObject]@{
        PSTypeName    = 'Drover.DriftReport'
        WorkspaceName = $Client.Target.WorkspaceName
        GeneratedAt   = [DateTimeOffset]::UtcNow
        InSyncCount   = $inSync
        HasDrift      = ($items.Count -gt 0)
        Items         = $items.ToArray()
        Warnings      = $warnings.ToArray()
    }
}

function Invoke-DroverBackupCreate {
    param([object]$Client)
    $files = [ordered]@{}
    $counts = [ordered]@{}
    $warnings = [System.Collections.Generic.List[string]]::new()

    function Resolve-BackupEntryKey([string]$Prefix, [string]$RawSafe) {
        $base = if ([string]::IsNullOrEmpty($RawSafe)) { 'item' } else { $RawSafe }
        $candidate = "$Prefix/$base.json"
        $suffix = 2
        while ($files.Contains($candidate)) {
            $candidate = "$Prefix/${base}-${suffix}.json"
            $suffix++
        }
        return $candidate
    }

    foreach ($kind in $script:DroverRawResourceKinds) {
        try {
            $rawItems = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = $kind })
            $counts[$kind] = $rawItems.Count
            foreach ($o in $rawItems) {
                $n = [string](Get-DroverDictValue $o @('name') '')
                if ([string]::IsNullOrWhiteSpace($n)) { continue }
                $safe = ($n -replace '[^A-Za-z0-9._-]', '_').Trim('.')
                $entryKey = Resolve-BackupEntryKey "raw/$kind" $safe
                $json = $o | ConvertTo-Json -Depth 40
                $files[$entryKey] = [System.Text.Encoding]::UTF8.GetBytes($json)
            }
            if ($kind -eq 'watchlists') {
                $wlTotal = 0
                foreach ($wl in $rawItems) {
                    $alias = [string](Get-DroverDictValue ($wl['properties']) @('watchlistAlias') (Get-DroverDictValue $wl @('name') ''))
                    if (-not $alias) { continue }
                    try {
                        $rows = @(Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = "watchlistItems:$alias" })
                        $safe = ($alias -replace '[^A-Za-z0-9._-]', '_').Trim('.')
                        $entryKey = Resolve-BackupEntryKey 'raw/watchlistItems' $safe
                        $files[$entryKey] = [System.Text.Encoding]::UTF8.GetBytes((@{ alias = $alias; items = $rows } | ConvertTo-Json -Depth 40))
                        $wlTotal += $rows.Count
                    }
                    catch {
                        $warnings.Add("watchlist '$alias' items: not backed up ($($_.Exception.Message))")
                    }
                }
                $counts['watchlistItems'] = $wlTotal
            }
        }
        catch {
            $warnings.Add("${kind}: not backed up ($($_.Exception.Message))")
        }
    }

    $manifestFiles = [ordered]@{}
    foreach ($k in $files.Keys) { $manifestFiles[$k] = Get-DroverBytesSha256Hex $files[$k] }
    $manifest = [PSCustomObject]@{
        PSTypeName        = 'Drover.BackupManifest'
        ApiVersion        = 'drover-backup/v1'
        DroverVersion     = $script:DroverVersion
        CreatedAt         = [DateTimeOffset]::UtcNow
        SubscriptionId    = $Client.Target.SubscriptionId
        ResourceGroupName = $Client.Target.ResourceGroupName
        WorkspaceName     = $Client.Target.WorkspaceName
        Location          = $Client.Target.Location
        Counts            = $counts
        Files             = $manifestFiles
        Warnings          = $warnings.ToArray()
    }

    $ms = [System.IO.MemoryStream]::new()
    $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        $ts = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
        foreach ($k in $files.Keys) {
            $entry = $zip.CreateEntry($k, [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $ts
            $es = $entry.Open(); $es.Write($files[$k], 0, $files[$k].Length); $es.Dispose()
        }
        $mBytes = [System.Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Depth 20))
        $me = $zip.CreateEntry('backup.json', [System.IO.Compression.CompressionLevel]::Optimal)
        $me.LastWriteTime = $ts
        $mes = $me.Open(); $mes.Write($mBytes, 0, $mBytes.Length); $mes.Dispose()
    }
    finally { $zip.Dispose() }

    return @{ ZipBytes = $ms.ToArray(); Manifest = $manifest }
}

function Update-DroverRestoreText {
    <# Applies literal, case-insensitive replacements to every string value, so a rewrite can never break the JSON around it. #>
    param([object]$Node, [hashtable]$Rewrites)
    if ($Node -is [string]) {
        foreach ($from in $Rewrites.Keys) {
            if (-not [string]::IsNullOrEmpty([string]$from)) { $Node = [Regex]::Replace($Node, [Regex]::Escape([string]$from), ([string]$Rewrites[$from]).Replace('$', '$$'), 'IgnoreCase') }
        }
        return $Node
    }
    if ($Node -is [System.Collections.IDictionary]) {
        foreach ($k in @($Node.Keys)) { $Node[$k] = Update-DroverRestoreText $Node[$k] $Rewrites }
        return $Node
    }
    if ($Node -is [System.Collections.IList]) {
        for ($i = 0; $i -lt $Node.Count; $i++) { $Node[$i] = Update-DroverRestoreText $Node[$i] $Rewrites }
        return , $Node
    }
    return $Node
}

function ConvertTo-DroverRestoreWatchlist {
    <# Rebuilds a watchlist with its rows from a backup. Throws when the rows were not backed up, because restoring it empty would lose them silently. #>
    param([System.Collections.IDictionary]$Body, [object[]]$RowDocs, [hashtable]$Rewrites)
    $origProps = Get-DroverDictValue $Body @('properties')
    $origAlias = [string](Get-DroverDictValue $origProps @('watchlistAlias') (Get-DroverDictValue $Body @('name') ''))
    $doc = $RowDocs | Where-Object { [string](Get-DroverDictValue $_ @('alias') '') -ieq $origAlias } | Select-Object -First 1
    if ($null -eq $doc) { throw "The backup has no rows for watchlist '$origAlias' (see the warnings in its manifest), so it was not restored." }

    $props = Get-DroverDictValue (Update-DroverRestoreText $Body $Rewrites) @('properties')
    $alias = [string](Get-DroverDictValue $props @('watchlistAlias') $origAlias)
    $rows = [System.Collections.Generic.List[object]]::new()
    $columns = [System.Collections.Generic.List[string]]::new()
    foreach ($item in (Get-DroverDictList $doc @('items'))) {
        $cells = Get-DroverDictValue (Get-DroverDictValue $item @('properties')) @('itemsKeyValue')
        if (-not ($cells -is [System.Collections.IDictionary])) { continue }
        $row = [ordered]@{}
        foreach ($k in $cells.Keys) {
            $v = $cells[$k]
            $text = if ($v -is [DateTime]) { $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", [System.Globalization.CultureInfo]::InvariantCulture) }
                    elseif ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) { ConvertTo-Json -InputObject $v -Depth 20 -Compress }
                    else { ConvertTo-DroverCellText $v }
            $row[[string]$k] = Update-DroverRestoreText $text $Rewrites
            if ($columns -notcontains [string]$k) { $columns.Add([string]$k) }
        }
        $rows.Add($row)
    }
    $csv = [System.Text.StringBuilder]::new()
    if ($columns.Count -gt 0) {
        [void]$csv.AppendLine((@($columns | ForEach-Object { Format-DroverCsvCell $_ }) -join ','))
        foreach ($row in $rows) { [void]$csv.AppendLine((@($columns | ForEach-Object { Format-DroverCsvCell $(if ($row.Contains($_)) { $row[$_] } else { '' }) }) -join ',')) }
    }
    $watchlist = [PSCustomObject]@{
        PSTypeName      = 'Drover.Watchlist'
        Alias           = $alias
        DisplayName     = [string](Get-DroverDictValue $props @('displayName') $alias)
        Description     = [string](Get-DroverDictValue $props @('description') '')
        ItemsSearchKey  = [string](Get-DroverDictValue $props @('itemsSearchKey') '')
        Provider        = [string](Get-DroverDictValue $props @('provider') 'Drover')
        DefaultDuration = ConvertTo-DroverIsoDuration ([string](Get-DroverDictValue $props @('defaultDuration') '')) 'P14D'
        Labels          = @(ConvertTo-DroverStringList (Get-DroverDictValue $props @('labels')) | ForEach-Object { $_ })
        Items           = $rows.ToArray()
        RawCsvContent   = $csv.ToString()
        SourcePath      = $null
    }
    $report = New-DroverValidationReport
    Invoke-DroverValidateWatchlist -Watchlist $watchlist -Report $report
    $tooBig = @($report.Issues | Where-Object { $_.Code -eq 'DR-WL-009' -and $_.Severity -eq 'Error' })
    if ($tooBig.Count -gt 0) { throw $tooBig[0].Message }
    return $watchlist
}

function ConvertTo-DroverCellText {
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [bool]) { return $Value.ToString().ToLowerInvariant() }
    return [Convert]::ToString($Value, [System.Globalization.CultureInfo]::InvariantCulture)
}

function Invoke-DroverBackupRestore {
    param(
        [byte[]]$ZipBytes,
        [object]$Client,
        [bool]$DryRun = $false,
        [bool]$Overwrite = $false,
        [bool]$DisableRules = $false,
        [string[]]$Kinds = @(),
        [hashtable]$Rewrites = @{}
    )

    $maxEntries = 20000
    [long]$maxEntryBytes = 50L * 1024L * 1024L
    [long]$maxTotalBytes = 256L * 1024L * 1024L
    $ms = [System.IO.MemoryStream]::new($ZipBytes)
    $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Read)
    $entries = @{}
    [long]$totalBytes = 0
    $chunk = New-Object byte[] 81920
    try {
        if ($zip.Entries.Count -gt $maxEntries) {
            throw "Backup archive contains $($zip.Entries.Count) entries, exceeding maximum allowed ($maxEntries)."
        }
        foreach ($e in $zip.Entries) {
            if ($e.FullName.EndsWith('/')) { continue }
            $segs = $e.FullName.Split('/')
            $badSeg = $false
            foreach ($sg in $segs) { if ($sg.Length -eq 0 -or $sg -eq '.' -or $sg -eq '..') { $badSeg = $true; break } }
            if ($badSeg -or $e.FullName.Contains('\') -or $e.FullName.IndexOf([char]0) -ge 0 -or $e.FullName.StartsWith('/') -or [System.IO.Path]::IsPathRooted($e.FullName)) {
                throw "Backup contains unsafe entry path '$($e.FullName)'."
            }
            if ($entries.ContainsKey($e.FullName)) {
                throw "Backup contains duplicate entry '$($e.FullName)'."
            }
            $es = $e.Open()
            $buf = [System.IO.MemoryStream]::new()
            [long]$entryBytes = 0
            try {
                while (($n = $es.Read($chunk, 0, $chunk.Length)) -gt 0) {
                    $entryBytes += $n
                    $totalBytes += $n
                    if ($entryBytes -gt $maxEntryBytes) { throw "Backup entry '$($e.FullName)' exceeds maximum allowed uncompressed size (50 MB)." }
                    if ($totalBytes -gt $maxTotalBytes) { throw "Backup archive exceeds maximum allowed total uncompressed size (256 MB)." }
                    $buf.Write($chunk, 0, $n)
                }
                $entries[$e.FullName] = $buf.ToArray()
            }
            finally { $buf.Dispose(); $es.Dispose() }
        }
    }
    finally { $zip.Dispose(); $ms.Dispose() }

    if (-not $entries.ContainsKey('backup.json')) { throw 'Invalid backup archive: missing backup.json manifest.' }
    try { $manifest = ConvertFrom-DroverJson ([System.Text.Encoding]::UTF8.GetString($entries['backup.json'])) }
    catch { throw "Invalid backup archive: backup.json is not valid JSON ($($_.Exception.Message))." }
    $manifestFiles = Get-DroverDictValue $manifest @('files')
    if (-not ($manifestFiles -is [System.Collections.IDictionary])) { throw 'Invalid backup archive: manifest Files table is missing.' }
    $manifestKeySet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($fp in $manifestFiles.Keys) {
        [void]$manifestKeySet.Add([string]$fp)
        if (-not $entries.ContainsKey($fp)) { throw "Backup integrity failure: missing file '$fp'." }
        $actual = Get-DroverBytesSha256Hex $entries[$fp]
        if (-not (Test-DroverFixedTimeEquals $actual ([string]$manifestFiles[$fp]).Trim().ToLowerInvariant())) { throw "Backup integrity failure: SHA-256 mismatch for '$fp'." }
    }
    foreach ($extra in $entries.Keys) {
        if ($extra -ne 'backup.json' -and -not $manifestKeySet.Contains([string]$extra)) {
            throw "Backup integrity failure: archive contains unlisted file '$extra'."
        }
    }

    $apiVersion = [string](Get-DroverDictValue $manifest @('apiVersion') '')
    if ($apiVersion -and -not $apiVersion.StartsWith('drover-backup/', [StringComparison]::Ordinal)) { throw "Unsupported backup format '$apiVersion'." }

    # Parsers before the rules that call them, watchlists before the rules that read them, rules before their automation rules
    $defaultKinds = @('contentPackages', 'savedSearches', 'watchlists', 'alertRules', 'automationRules', 'workbooks')
    $wanted = @(if ($Kinds.Count -gt 0) { $Kinds } else { $defaultKinds })
    $unknown = @($wanted | Where-Object { $script:DroverRawResourceKinds -notcontains $_ })
    if ($unknown.Count -gt 0) { throw "Unknown resource kind(s): $($unknown -join ', '). Expected: $($script:DroverRawResourceKinds -join ', ')." }
    $restoreOrder = @($script:DroverRawResourceKinds | Where-Object { $wanted -contains $_ })

    $source = "/subscriptions/$(Get-DroverDictValue $manifest @('subscriptionId'))/resourceGroups/$(Get-DroverDictValue $manifest @('resourceGroupName'))/providers/Microsoft.OperationalInsights/workspaces/$(Get-DroverDictValue $manifest @('workspaceName'))"
    $crossWorkspace = $source -ine $Client.Target.WorkspaceResourcePath
    $effective = $Rewrites.Clone()
    if ($crossWorkspace) { $effective[$source] = $Client.Target.WorkspaceResourcePath }

    $readOnlyTop = @('id', 'etag', 'systemData', 'type', 'name')
    $readOnlyProps = @('lastModifiedUtc', 'lastModifiedTimeUtc', 'createdTimeUtc', 'createdBy', 'lastModifiedBy', 'provisioningState', 'created', 'updated', 'timeModified', 'userId', 'revision', 'watchlistId', 'uploadStatus', 'watchlistItemId', 'tenantId', 'isDeleted', 'createdByInformation', 'lastModifiedByInformation')
    $results = [System.Collections.Generic.List[object]]::new()
    $readEntry = {
        param([string]$Path)
        try { ConvertFrom-DroverJson ([System.Text.Encoding]::UTF8.GetString($entries[$Path])) }
        catch { throw "Invalid backup archive: entry '$Path' is not valid JSON ($($_.Exception.Message))." }
    }
    $entriesFor = { param([string]$Dir) @($entries.Keys | Where-Object { $_.StartsWith("raw/$Dir/", [StringComparison]::Ordinal) } | Sort-Object) }

    foreach ($kind in $restoreOrder) {
        $paths = @(& $entriesFor $kind)
        if ($paths.Count -eq 0) { continue }
        $existingNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        try {
            foreach ($ex in (Invoke-DroverClient -Client $Client -Action 'ListRawResources' -Payload @{ Kind = $kind })) { if ($ex['name']) { [void]$existingNames.Add([string]$ex['name']) } }
        }
        catch {
            # Without this list there is no way to tell what would be overwritten, so leave the whole kind alone
            $results.Add((New-DroverItemDeploymentResult $kind '*' $kind $false 'Failed' "Cannot read existing content, so nothing was restored: $($_.Exception.Message)"))
            continue
        }
        $rowDocs = @(if ($kind -eq 'watchlists') { foreach ($p in (& $entriesFor 'watchlistItems')) { & $readEntry $p } })

        foreach ($fp in $paths) {
            $obj = & $readEntry $fp
            $origName = [string](Get-DroverDictValue $obj @('name') ([System.IO.Path]::GetFileNameWithoutExtension($fp)))
            $name = $origName
            try {
                if ($kind -eq 'watchlists') {
                    $watchlist = ConvertTo-DroverRestoreWatchlist -Body $obj -RowDocs $rowDocs -Rewrites $effective
                    $name = $watchlist.Alias
                }
                # Workbook names are unique per resource group, so a copy for another workspace needs its own
                if ($kind -eq 'workbooks' -and $crossWorkspace) { $name = (Get-DroverDeterministicGuid "workbook-migrate:$($Client.Target.WorkspaceResourcePath):$origName").ToString('D') }

                $contentId = if ($kind -eq 'contentPackages') { [string](Get-DroverDictValue (Get-DroverDictValue $obj @('properties')) @('contentId') $origName) } else { $null }
                if ($contentId -and ($existingNames.Contains($origName) -or $existingNames.Contains($contentId))) {
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Skipped' 'Already installed'))
                    continue
                }
                if (-not $Overwrite -and $existingNames.Contains($name)) {
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Skipped' 'Already exists (pass -Overwrite to replace)'))
                    continue
                }
                if ($DryRun) {
                    $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'WouldRestore'))
                    continue
                }

                if ($contentId) { Invoke-DroverClient -Client $Client -Action 'InstallContentHubSolution' -Payload @{ ContentId = $contentId; Version = $null } }
                elseif ($kind -eq 'watchlists') { Invoke-DroverClient -Client $Client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $watchlist } }
                else {
                    foreach ($ro in $readOnlyTop) { foreach ($k in @($obj.Keys | Where-Object { $_ -ieq $ro })) { [void]$obj.Remove($k) } }
                    $props = $obj['properties']
                    if ($props -is [System.Collections.IDictionary]) {
                        foreach ($k in @($props.Keys | Where-Object { $readOnlyProps -contains $_ })) { [void]$props.Remove($k) }
                        if ($DisableRules -and $kind -eq 'alertRules') {
                            foreach ($ek in @($props.Keys | Where-Object { $_ -ieq 'enabled' })) { [void]$props.Remove($ek) }
                            $props['enabled'] = $false
                        }
                    }
                    $obj = Update-DroverRestoreText $obj $effective
                    # Log Analytics only replaces an existing saved search when the etag is "*"
                    if ($kind -eq 'savedSearches') { $obj['etag'] = '*' }
                    if ($kind -eq 'workbooks' -and $Client.Target.Location) { $obj['location'] = $Client.Target.Location }
                    Invoke-DroverClient -Client $Client -Action 'PutRawResource' -Payload @{ Kind = $kind; Name = $name; Body = $obj }
                }
                $results.Add((New-DroverItemDeploymentResult $kind $name $name $true 'Restored' $(if ($kind -eq 'watchlists') { "$($watchlist.Items.Count) row(s)" })))
            }
            catch { $results.Add((New-DroverItemDeploymentResult $kind $name $name $false 'Failed' $_.Exception.Message)) }
        }
    }
    return ,$results.ToArray()
}

function Invoke-DroverBlobRequest {
    param(
        [object]$Client,
        [string]$Method,
        [string]$StorageAccount,
        [string]$Container,
        [string]$BlobName,
        [byte[]]$Content = $null,
        [string]$ContentType = 'application/zip'
    )
    if ($StorageAccount -cnotmatch '^[a-z0-9]{3,24}$') { throw "Invalid storage account name '$StorageAccount' (3-24 lowercase letters and digits)." }
    if ($Container -cnotmatch '^[a-z0-9](?!.*--)[a-z0-9-]{1,61}[a-z0-9]$') { throw "Invalid blob container name '$Container' (3-63 lowercase letters, digits, hyphens)." }
    if ([string]::IsNullOrWhiteSpace($BlobName) -or $BlobName.IndexOfAny([char[]]@('?', '#', '\', [char]0)) -ge 0) {
        throw "Invalid blob name '$BlobName'."
    }
    $blobSegs = @($BlobName.TrimStart('/').Split('/') | Where-Object { $_ -ne '' })
    if ($blobSegs.Count -eq 0 -or ($blobSegs -contains '..') -or ($blobSegs -contains '.')) {
        throw "Invalid blob path '$BlobName'."
    }
    $escapedBlob = ($blobSegs | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/'
    $suffix = if ($Client.Target.ManagementEndpoint -like '*usgov*') { 'blob.core.usgovcloudapi.net' } elseif ($Client.Target.ManagementEndpoint -like '*china*') { 'blob.core.chinacloudapi.cn' } else { 'blob.core.windows.net' }
    $url = "https://$StorageAccount.$suffix/$Container/$escapedBlob"
    $token = Get-DroverAccessToken -TokenCache $Client.TokenCache -Scope 'https://storage.azure.com/.default'
    $headers = @{
        Authorization = "Bearer $token"
        'x-ms-version' = '2023-11-03'
        'x-ms-date'    = [DateTimeOffset]::UtcNow.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Method -eq 'PUT') { $headers['x-ms-blob-type'] = 'BlockBlob' }
    if ($null -ne $Content) {
        return Invoke-WebRequest -Method $Method -Uri $url -Headers $headers -Body $Content -ContentType $ContentType -UseBasicParsing -TimeoutSec 120
    }
    return Invoke-WebRequest -Method $Method -Uri $url -Headers $headers -UseBasicParsing -TimeoutSec 120
}

function Select-DroverAnalyticRules {
    param([object[]]$LiveRules, [string[]]$Selectors, [bool]$AllowMultiple = $false)
    $selected = [System.Collections.Generic.List[object]]::new()
    $notFound = [System.Collections.Generic.List[string]]::new()
    $ambiguous = @{}
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($raw in $Selectors) {
        $sel = $raw.Trim()
        $matchedRules = @($LiveRules | Where-Object { (Resolve-DroverRuleId $_) -ieq $sel -or $_.Id -ieq $sel })
        if ($matchedRules.Count -eq 0) { $matchedRules = @($LiveRules | Where-Object { $_.DisplayName.Trim() -ieq $sel }) }
        if ($matchedRules.Count -eq 0 -and $sel.IndexOfAny([char[]]@('*', '?')) -ge 0) {
            $wc = [System.Management.Automation.WildcardPattern]::new($sel, [System.Management.Automation.WildcardOptions]::IgnoreCase)
            $matchedRules = @($LiveRules | Where-Object { $wc.IsMatch($_.DisplayName) })
        }
        if ($matchedRules.Count -eq 0) { $notFound.Add($sel) }
        elseif ($matchedRules.Count -gt 1 -and -not $AllowMultiple) { $ambiguous[$sel] = @($matchedRules | ForEach-Object { $_.DisplayName }) }
        else { foreach ($m in $matchedRules) { if ($seenIds.Add((Resolve-DroverRuleId $m))) { $selected.Add($m) } } }
    }
    [PSCustomObject]@{ Rules = $selected.ToArray(); NotFound = $notFound.ToArray(); Ambiguous = $ambiguous; IsComplete = ($notFound.Count -eq 0 -and $ambiguous.Count -eq 0) }
}

function Build-DroverCoverageByTechnique {
    param([object[]]$Rules)
    $map = @{}
    foreach ($r in $Rules) {
        foreach ($tech in (@($r.Techniques) + @($r.SubTechniques) | Select-Object -Unique)) {
            if ([string]::IsNullOrWhiteSpace($tech)) { continue }
            $k = $tech.ToUpperInvariant()
            if (-not $map.ContainsKey($k)) { $map[$k] = [System.Collections.Generic.List[object]]::new() }
            $map[$k].Add($r)
        }
    }
    return ,(@($map.Keys | Sort-Object | ForEach-Object {
        $list = $map[$_]
        [PSCustomObject]@{
            PSTypeName   = 'Drover.TechniqueCoverage'
            TechniqueId  = $_
            RuleCount    = $list.Count
            EnabledCount = (@($list | Where-Object Enabled)).Count
            Rules        = @($list | ForEach-Object { $_.DisplayName })
        }
    }))
}

function Build-DroverNavigatorLayer {
    param([object[]]$Rules, [string]$Name = 'Sentinel coverage')
    $cov = Build-DroverCoverageByTechnique $Rules
    $layer = [ordered]@{
        name       = $Name
        versions   = @{ attack = '16'; navigator = '5.1.0'; layer = '4.5' }
        domain     = 'enterprise-attack'
        techniques = @($cov | ForEach-Object {
            [ordered]@{
                techniqueID = $_.TechniqueId
                score       = $_.EnabledCount
                comment     = ($_.Rules -join ', ')
                enabled     = $true
            }
        })
    }
    return ($layer | ConvertTo-Json -Depth 10)
}

function Invoke-DroverRuleHealth {
    param([object]$Client, [int]$Days = 30, [bool]$CheckDependencies = $true)
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    $warnings = [System.Collections.Generic.List[string]]::new()
    $tables = $null
    $parsers = $null
    $watchlists = $null

    if ($CheckDependencies) {
        try {
            $tSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($t in (Invoke-DroverClient -Client $Client -Action 'ListTables')) { [void]$tSet.Add($t.Name) }
            if ($tSet.Count -gt 0) { $tables = $tSet }
        } catch { $warnings.Add("Workspace table list unavailable: $($_.Exception.Message)") }
        try {
            $pSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($p in (Invoke-DroverClient -Client $Client -Action 'ListParsers')) { [void]$pSet.Add($p.FunctionAlias) }
            $parsers = $pSet
        } catch { $warnings.Add("Saved-search functions unavailable: $($_.Exception.Message)") }
        try {
            $wSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($w in (Invoke-DroverClient -Client $Client -Action 'ListWatchlists')) { [void]$wSet.Add($w.Alias) }
            $watchlists = $wSet
        } catch { $warnings.Add("Watchlists unavailable: $($_.Exception.Message)") }
    }

    $entries = foreach ($r in $rules) {
        $flags = [System.Collections.Generic.List[string]]::new()
        if ($CheckDependencies -and $r.Query) {
            $deps = Get-DroverKqlDependencies $r.Query
            if ($null -ne $tables) {
                foreach ($tbl in $deps.Tables) {
                    if ($tbl -like '_ASim_*' -or $tbl -like '_Im_*') { continue }
                    if ($null -ne $parsers -and $parsers.Contains($tbl)) { continue }
                    if (-not $tables.Contains($tbl)) { if (-not $flags.Contains('missing-table')) { $flags.Add('missing-table') } }
                }
            }
            if ($null -ne $watchlists) {
                foreach ($wl in $deps.Watchlists) { if (-not $watchlists.Contains($wl)) { if (-not $flags.Contains('missing-dependency')) { $flags.Add('missing-dependency') } } }
            }
        }
        [PSCustomObject]@{
            PSTypeName  = 'Drover.RuleHealthEntry'
            RuleId      = Resolve-DroverRuleId $r
            DisplayName = $r.DisplayName
            Enabled     = $r.Enabled
            Severity    = $r.Severity
            Flags       = $flags.ToArray()
        }
    }
    return [PSCustomObject]@{ Rules = @($entries); Warnings = $warnings.ToArray() }
}

function Invoke-DroverSourceHealth {
    param([object]$Client, [string[]]$Tables = @(), [int]$NewSinceDays = 7, [int]$Days = 30)
    $wsTables = @(Invoke-DroverClient -Client $Client -Action 'ListTables')
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules' | Where-Object Enabled)
    $warnings = [System.Collections.Generic.List[string]]::new()
    $usageMap = @{}
    try {
        $uRes = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = "Usage | where TimeGenerated > ago(${Days}d) | summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Mb=sum(Quantity) by DataType"; Timespan = [TimeSpan]::FromDays($Days) }
        foreach ($row in $uRes.Rows) {
            $dt = if ($row -is [System.Collections.IDictionary]) { Get-DroverDictValue $row @('DataType') } elseif ($row.PSObject.Properties['DataType']) { $row.DataType } else { $null }
            if ($dt) { $usageMap[[string]$dt] = $row }
        }
    }
    catch { $warnings.Add("Usage table query unavailable: $($_.Exception.Message)") }

    $targetTables = if ($Tables.Count -gt 0) { $Tables } else { @($wsTables | ForEach-Object { $_.Name }) }
    $entries = foreach ($tn in $targetTables) {
        $tInfo = $wsTables | Where-Object Name -ieq $tn | Select-Object -First 1
        $u = $usageMap[$tn]
        $flags = [System.Collections.Generic.List[string]]::new()
        $enabledCovering = @($rules | Where-Object { $_.Query -and ((Get-DroverKqlDependencies $_.Query).Tables -contains $tn) } | ForEach-Object { $_.DisplayName })
        if ($tInfo -and $tInfo.Plan -and $tInfo.Plan -ine 'Analytics' -and $enabledCovering.Count -gt 0) { $flags.Add('rules-on-non-analytics-plan') }
        if ($enabledCovering.Count -eq 0) { $flags.Add('no-detections') }
        $rawMb = $null
        if ($null -ne $u) {
            $rawMb = if ($u -is [System.Collections.IDictionary]) { Get-DroverDictValue $u @('Mb') } elseif ($u.PSObject.Properties['Mb']) { $u.Mb } else { $null }
        }
        $mbNum = 0.0
        if ($null -ne $rawMb -and [double]::TryParse([string]$rawMb, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$mbNum) -and -not [double]::IsNaN($mbNum) -and -not [double]::IsInfinity($mbNum)) {
            $mbPerDay = [Math]::Round($mbNum / [Math]::Max(1, $Days), 2)
        } else { $mbPerDay = 0.0 }
        [PSCustomObject]@{
            PSTypeName   = 'Drover.SourceHealthEntry'
            Table        = $tn
            Plan         = if ($tInfo) { $tInfo.Plan } else { $null }
            MbPerDay     = $mbPerDay
            EnabledRules = $enabledCovering
            Flags        = $flags.ToArray()
        }
    }
    return [PSCustomObject]@{ WorkspaceName = $Client.Target.WorkspaceName; Sources = @($entries); Connectors = @(); Warnings = $warnings.ToArray() }
}

function Invoke-DroverTableUsage {
    param([object]$Client, [string]$FilterTable = $null)
    $wsTables = @(Invoke-DroverClient -Client $Client -Action 'ListTables')
    $rules = @(Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')
    $hunts = @(Invoke-DroverClient -Client $Client -Action 'ListHuntingQueries')
    $parsers = @(Invoke-DroverClient -Client $Client -Action 'ListParsers')

    $byTable = @{}
    foreach ($t in $wsTables) {
        $byTable[$t.Name.ToLowerInvariant()] = [PSCustomObject]@{
            PSTypeName = 'Drover.TableUsage'; Table = $t.Name; Plan = $t.Plan; SubType = $t.SubType; Exists = $true; References = [System.Collections.Generic.List[object]]::new()
        }
    }
    function Add-Ref([string]$Tbl, [string]$Type, [string]$Id, [string]$Name, [bool]$Enabled) {
        $k = $Tbl.ToLowerInvariant()
        if (-not $byTable.ContainsKey($k)) {
            $byTable[$k] = [PSCustomObject]@{ PSTypeName = 'Drover.TableUsage'; Table = $Tbl; Plan = $null; SubType = $null; Exists = $false; References = [System.Collections.Generic.List[object]]::new() }
        }
        $byTable[$k].References.Add([PSCustomObject]@{ ContentType = $Type; Id = $Id; DisplayName = $Name; Enabled = $Enabled })
    }
    foreach ($r in $rules) { foreach ($tb in (Get-DroverKqlDependencies $r.Query).Tables) { Add-Ref $tb 'AnalyticRule' (Resolve-DroverRuleId $r) $r.DisplayName $r.Enabled } }
    foreach ($h in $hunts) { foreach ($tb in (Get-DroverKqlDependencies $h.Query).Tables) { Add-Ref $tb 'HuntingQuery' (Resolve-DroverSearchId $h 'hunt') $h.DisplayName $true } }
    foreach ($p in $parsers) { foreach ($tb in (Get-DroverKqlDependencies $p.Query).Tables) { Add-Ref $tb 'KqlParser' (Resolve-DroverSearchId $p 'parser') $p.FunctionAlias $true } }

    return ,(@($byTable.Values | Where-Object { -not $FilterTable -or $_.Table -ieq $FilterTable } | Sort-Object Table | ForEach-Object {
        [PSCustomObject]@{ PSTypeName = 'Drover.TableUsage'; Table = $_.Table; Plan = $_.Plan; SubType = $_.SubType; Exists = $_.Exists; References = $_.References.ToArray(); EnabledRuleCount = (@($_.References | Where-Object { $_.ContentType -eq 'AnalyticRule' -and $_.Enabled })).Count }
    }))
}

function Update-DroverKqlIdentifiers {
    param([string]$Kql, [hashtable]$Replacements)
    if ([string]::IsNullOrEmpty($Kql) -or $null -eq $Replacements -or $Replacements.Count -eq 0) { return $Kql }
    $sb = [System.Text.StringBuilder]::new($Kql.Length)
    $i = 0; $n = $Kql.Length
    while ($i -lt $n) {
        $ch = $Kql[$i]
        if ($ch -eq '/' -and $i + 1 -lt $n -and $Kql[$i + 1] -eq '/') {
            while ($i -lt $n -and $Kql[$i] -ne "`n") { [void]$sb.Append($Kql[$i]); $i++ }
            continue
        }
        if ($ch -eq '@' -and $i + 1 -lt $n -and ($Kql[$i + 1] -eq "'" -or $Kql[$i + 1] -eq '"')) {
            $q = $Kql[$i + 1]; [void]$sb.Append($ch); [void]$sb.Append($q); $i += 2
            while ($i -lt $n) {
                [void]$sb.Append($Kql[$i])
                if ($Kql[$i] -eq $q) {
                    if ($i + 1 -lt $n -and $Kql[$i + 1] -eq $q) { [void]$sb.Append($Kql[$i + 1]); $i += 2; continue }
                    $i++; break
                }
                $i++
            }
            continue
        }
        if ($ch -eq "'" -or $ch -eq '"') {
            $q = $ch; [void]$sb.Append($q); $i++
            while ($i -lt $n) {
                if ($Kql[$i] -eq '\' -and $i + 1 -lt $n) { [void]$sb.Append($Kql[$i]); [void]$sb.Append($Kql[$i + 1]); $i += 2; continue }
                [void]$sb.Append($Kql[$i])
                if ($Kql[$i] -eq $q) { $i++; break }
                $i++
            }
            continue
        }
        if (($ch -ge 'A' -and $ch -le 'Z') -or ($ch -ge 'a' -and $ch -le 'z') -or $ch -eq '_') {
            $start = $i
            $i++
            while ($i -lt $n) {
                $c2 = $Kql[$i]
                if (($c2 -ge 'A' -and $c2 -le 'Z') -or ($c2 -ge 'a' -and $c2 -le 'z') -or ($c2 -ge '0' -and $c2 -le '9') -or $c2 -eq '_') { $i++ }
                else { break }
            }
            $ident = $Kql.Substring($start, $i - $start)
            if ($Replacements.ContainsKey($ident)) { [void]$sb.Append([string]$Replacements[$ident]) }
            else { [void]$sb.Append($ident) }
            continue
        }
        [void]$sb.Append($ch)
        $i++
    }
    return $sb.ToString()
}

function Invoke-DroverTableMigrationScan {
    param([object]$Client, [string[]]$ExtraCatalogPaths = @())
    $catPath = Join-Path $script:DroverModuleRoot 'Catalogs/migrations.yaml'
    $migs = @{}
    foreach ($p in (@($catPath) + $ExtraCatalogPaths)) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $doc = ConvertFrom-DroverYaml ([System.IO.File]::ReadAllText($p))
        foreach ($m in (Get-DroverDictList $doc @('migrations'))) {
            $from = [string](Get-DroverDictValue $m @('from') '')
            if ($from) { $migs[$from.ToLowerInvariant()] = $m }
        }
    }
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($r in (Invoke-DroverClient -Client $Client -Action 'ListAnalyticRules')) {
        foreach ($tbl in (Get-DroverKqlDependencies $r.Query).Tables) {
            $k = $tbl.ToLowerInvariant()
            if ($migs.ContainsKey($k)) {
                $m = $migs[$k]
                $rwKind = [string](Get-DroverDictValue $m @('rewrite') '')
                $proposed = $null
                if ($rwKind -ieq 'prelude' -and $m['prelude']) {
                    $proposed = "$($m['prelude'])`n$($r.Query)"
                }
                elseif ($rwKind -ieq 'rename') {
                    $repMap = @{}
                    $fromTbl = [string](Get-DroverDictValue $m @('from') '')
                    $toTbl = [string](Get-DroverDictValue $m @('to') '')
                    if ($fromTbl -and $toTbl) { $repMap[$fromTbl] = $toTbl }
                    $cols = Get-DroverDictValue $m @('columns')
                    if ($cols -is [System.Collections.IDictionary]) {
                        foreach ($ck in $cols.Keys) { if (-not [string]::IsNullOrWhiteSpace([string]$ck)) { $repMap[[string]$ck] = [string]$cols[$ck] } }
                    }
                    if ($repMap.Count -gt 0) {
                        $exactMap = [hashtable]::new([StringComparer]::Ordinal)
                        foreach ($rk in $repMap.Keys) { $exactMap[[string]$rk] = [string]$repMap[$rk] }
                        $proposed = Update-DroverKqlIdentifiers -Kql $r.Query -Replacements $exactMap
                    }
                }
                $findings.Add([PSCustomObject]@{
                    PSTypeName    = 'Drover.MigrationFinding'
                    ContentType   = 'AnalyticRule'
                    Id            = Resolve-DroverRuleId $r
                    DisplayName   = $r.DisplayName
                    LegacyTable   = $tbl
                    NewTable      = [string](Get-DroverDictValue $m @('to') '')
                    Kind          = [string](Get-DroverDictValue $m @('rewrite') 'manual')
                    Detail        = [string](Get-DroverDictValue $m @('notes') '')
                    ProposedQuery = $proposed
                })
            }
        }
    }
    return ,$findings.ToArray()
}

function Invoke-DroverBacktest {
    param([object]$Client, [object[]]$Rules, [int]$Days = 7, [double]$MaxAlertsPerDay = 20, [bool]$RequireData = $true)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Rules) {
        if ([string]::IsNullOrWhiteSpace($r.Query)) {
            $out.Add([PSCustomObject]@{ PSTypeName = 'Drover.BacktestResult'; RuleId = Resolve-DroverRuleId $r; DisplayName = $r.DisplayName; Windows = 0; Alerts = 0; AlertsPerDay = 0.0; HasData = $false; Verdict = 'skipped'; Note = 'No query' })
            continue
        }
        try {
            $trimmedQuery = $r.Query.TrimEnd().TrimEnd(';').TrimEnd()
            $res = Invoke-DroverClient -Client $Client -Action 'QueryLogs' -Payload @{ Kql = "$trimmedQuery`n| count"; Timespan = [TimeSpan]::FromDays($Days) }
            $rawCnt = $null
            if ($res -and $res.Rows -and @($res.Rows).Count -gt 0) {
                $firstRow = @($res.Rows)[0]
                if ($firstRow -is [System.Collections.IDictionary]) { $rawCnt = Get-DroverDictValue $firstRow @('Count') }
                elseif ($firstRow.PSObject.Properties['Count']) { $rawCnt = $firstRow.Count }
            }
            $cntInt = 0
            $cnt = if ($null -ne $rawCnt -and [int]::TryParse([string]$rawCnt, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$cntInt)) { $cntInt } else { 0 }
            $perDay = [Math]::Round($cnt / [Math]::Max(1, $Days), 2)
            $verdict = if ($cnt -eq 0 -and $RequireData) { 'no-data' } elseif ($perDay -gt $MaxAlertsPerDay) { 'noisy' } else { 'ok' }
            $out.Add([PSCustomObject]@{ PSTypeName = 'Drover.BacktestResult'; RuleId = Resolve-DroverRuleId $r; DisplayName = $r.DisplayName; Windows = $Days; Alerts = $cnt; AlertsPerDay = $perDay; HasData = ($cnt -gt 0); Verdict = $verdict; Note = $null })
        }
        catch {
            $out.Add([PSCustomObject]@{ PSTypeName = 'Drover.BacktestResult'; RuleId = Resolve-DroverRuleId $r; DisplayName = $r.DisplayName; Windows = 0; Alerts = 0; AlertsPerDay = 0.0; HasData = $false; Verdict = 'error'; Note = $_.Exception.Message })
        }
    }
    return ,$out.ToArray()
}
