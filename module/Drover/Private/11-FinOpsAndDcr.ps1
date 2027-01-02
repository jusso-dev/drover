# Native PowerShell Sentinel Data Lake FinOps optimiser and offline DCR ingestion-time KQL simulator (PS 5.1 & 7+ compatible)

$script:DroverFinOpsDaysPerMonth = 30.4375

$script:DroverRegionalPrices = @{
    australiaeast      = @{ Analytics = 5.42; DataLake = 0.17 }
    australiasoutheast = @{ Analytics = 5.42; DataLake = 0.17 }
    eastus             = @{ Analytics = 4.30; DataLake = 0.15 }
    eastus2            = @{ Analytics = 4.30; DataLake = 0.15 }
    westus2            = @{ Analytics = 4.30; DataLake = 0.15 }
    westeurope         = @{ Analytics = 4.76; DataLake = 0.16 }
    northeurope        = @{ Analytics = 4.76; DataLake = 0.16 }
    uksouth            = @{ Analytics = 4.79; DataLake = 0.16 }
    canadacentral      = @{ Analytics = 4.65; DataLake = 0.16 }
    southeastasia      = @{ Analytics = 4.89; DataLake = 0.16 }
    japaneast          = @{ Analytics = 4.92; DataLake = 0.16 }
}

$script:DroverCommitmentTiers = @(
    @{ Gb = 50;   Discount = 0.08 }
    @{ Gb = 100;  Discount = 0.15 }
    @{ Gb = 200;  Discount = 0.22 }
    @{ Gb = 300;  Discount = 0.26 }
    @{ Gb = 400;  Discount = 0.29 }
    @{ Gb = 500;  Discount = 0.32 }
    @{ Gb = 1000; Discount = 0.38 }
    @{ Gb = 2000; Discount = 0.44 }
    @{ Gb = 5000; Discount = 0.50 }
)

$script:DroverFreeTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'AzureActivity', 'OfficeActivity', 'SecurityAlert', 'SecurityIncident',
    'AlertInfo', 'AlertEvidence', 'ThreatIntelligenceIndicator', 'ThreatIntelIndicators',
    'SentinelAudit', 'SentinelHealth', 'Usage', 'Heartbeat'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverE5GrantTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'SigninLogs', 'AuditLogs', 'AADNonInteractiveUserSignInLogs', 'AADServicePrincipalSignInLogs',
    'AADManagedIdentitySignInLogs', 'AADProvisioningLogs', 'AADRiskyUsers', 'AADUserRiskEvents',
    'CloudAppEvents', 'InformationProtectionLogs_CL'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDcrFilterTables = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'CommonSecurityLog', 'Syslog', 'SecurityEvent', 'WindowsEvent', 'AzureDiagnostics',
    'AZFWNetworkRule', 'AZFWApplicationRule', 'DnsEvents', 'W3CIISLog', 'AWSCloudTrail', 'GCPAuditLogs'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDcrDisallowedOperators = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    'summarize', 'join', 'union', 'sort', 'order', 'top', 'take', 'limit', 'distinct',
    'evaluate', 'mv-expand', 'mv-apply', 'make-series', 'render', 'lookup', 'search',
    'find', 'fork', 'facet', 'sample', 'getschema', 'serialize', 'scan', 'datatable',
    'externaldata', 'invoke', 'reduce', 'top-nested', 'top-hitters'
), [StringComparer]::OrdinalIgnoreCase)

$script:DroverDcrDisallowedFunctions = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
    '_GetWatchlist', 'externaldata', 'workspace', 'app', 'resource', 'ago',
    'toscalar', 'prev', 'next', 'row_number', 'row_cumsum', 'ingestion_time'
), [StringComparer]::OrdinalIgnoreCase)

function Resolve-DroverFinOpsPricing {
    param(
        [string]$Region = 'australiaeast',
        [string]$Currency = 'USD',
        [Nullable[double]]$AnalyticsPriceOverride = $null,
        [Nullable[double]]$DataLakePriceOverride = $null,
        [switch]$FetchLivePrices,
        [System.Collections.Generic.List[string]]$Warnings = $null
    )
    $reg = if ([string]::IsNullOrWhiteSpace($Region)) { 'australiaeast' } else { $Region.Trim().ToLowerInvariant() }
    $cur = if ([string]::IsNullOrWhiteSpace($Currency)) { 'USD' } else { $Currency.Trim().ToUpperInvariant() }
    $def = if ($script:DroverRegionalPrices.ContainsKey($reg)) { $script:DroverRegionalPrices[$reg] } else { @{ Analytics = 4.30; DataLake = 0.15 } }
    $analytics = if ($null -ne $AnalyticsPriceOverride) { [double]$AnalyticsPriceOverride } else { [double]$def.Analytics }
    $lake = if ($null -ne $DataLakePriceOverride) { [double]$DataLakePriceOverride } else { [double]$def.DataLake }
    $source = if ($null -ne $AnalyticsPriceOverride) { 'override' } else { "built-in regional estimate ($reg)" }

    if ($FetchLivePrices -and ($null -eq $AnalyticsPriceOverride -or $null -eq $DataLakePriceOverride)) {
        $http = New-DroverNoRedirectHttpClient -TimeoutSeconds 15
        try {
            $url = "https://prices.azure.com/api/retail/prices?currencyCode=$([Uri]::EscapeDataString($cur))&`$filter=armRegionName eq '$([Uri]::EscapeDataString($reg))' and (serviceName eq 'Sentinel' or serviceName eq 'Log Analytics') and priceType eq 'Consumption'"
            $resp = $http.GetAsync($url).GetAwaiter().GetResult()
            try {
                if ($resp.IsSuccessStatusCode) {
                    $doc = ConvertFrom-DroverJson ($resp.Content.ReadAsStringAsync().GetAwaiter().GetResult())
                    $items = Get-DroverDictList $doc @('Items')
                    $sGb = $null; $lGb = $null; $aGb = $null
                    foreach ($it in $items) {
                        if (-not ($it -is [System.Collections.IDictionary])) { continue }
                        $svc = [string](Get-DroverDictValue $it @('serviceName') '')
                        $meter = [string](Get-DroverDictValue $it @('meterName') '')
                        $unit = [string](Get-DroverDictValue $it @('unitOfMeasure') '')
                        if ($unit.IndexOf('GB', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                        $price = 0.0
                        if (-not [double]::TryParse([string](Get-DroverDictValue $it @('retailPrice') '0'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$price) -or $price -le 0) { continue }
                        if ($svc -ieq 'Sentinel' -and $meter.IndexOf('Analysis', [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $null -eq $sGb) { $sGb = $price }
                        elseif ($svc -ieq 'Log Analytics' -and $meter.IndexOf('Data Ingestion', [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $meter.IndexOf('Auxiliary', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $meter.IndexOf('Basic', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $null -eq $lGb) { $lGb = $price }
                        elseif (($meter.IndexOf('Auxiliary', [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $meter.IndexOf('Data Lake', [StringComparison]::OrdinalIgnoreCase) -ge 0) -and $null -eq $aGb) { $aGb = $price }
                    }
                    if ($null -eq $AnalyticsPriceOverride -and $null -ne $sGb -and $null -ne $lGb) {
                        $analytics = [Math]::Round([double]$sGb + [double]$lGb, 2)
                        $source = 'Azure Retail Prices API'
                    }
                    if ($null -eq $DataLakePriceOverride -and $null -ne $aGb) {
                        $lake = [Math]::Round([double]$aGb, 2)
                        $source = 'Azure Retail Prices API'
                    }
                }
                elseif ($Warnings) {
                    $Warnings.Add("Azure Retail Prices API returned HTTP $([int]$resp.StatusCode); using built-in regional estimate.")
                }
            }
            finally { $resp.Dispose() }
        }
        catch {
            if ($Warnings) { $Warnings.Add("Could not fetch live Azure retail prices ($(($_.Exception.Message -split "`n")[0])); using built-in regional estimate.") }
        }
        finally { $http.Dispose() }
    }

    return [PSCustomObject]@{
        Region             = $reg
        Currency           = $cur
        AnalyticsPricePerGb = $analytics
        DataLakePricePerGb  = $lake
        Source             = $source
    }
}

function Get-DroverTierMonthlyCost {
    param([double]$BillableGbPerDay, [int]$TierGbPerDay, [double]$PaygPerGb)
    $disc = 0.15
    foreach ($t in $script:DroverCommitmentTiers) {
        if ($t.Gb -eq $TierGbPerDay) { $disc = [double]$t.Discount; break }
    }
    $rate = $PaygPerGb * (1.0 - $disc)
    $billed = [Math]::Max($BillableGbPerDay, [double]$TierGbPerDay)
    return $billed * $script:DroverFinOpsDaysPerMonth * $rate
}

function Find-DroverOptimalTier {
    param([double]$BillableGbPerDay, [double]$PaygPerGb)
    $bestTier = $null
    $bestCost = $BillableGbPerDay * $script:DroverFinOpsDaysPerMonth * $PaygPerGb
    foreach ($t in $script:DroverCommitmentTiers) {
        $c = Get-DroverTierMonthlyCost -BillableGbPerDay $BillableGbPerDay -TierGbPerDay $t.Gb -PaygPerGb $PaygPerGb
        if ($c -lt $bestCost) {
            $bestCost = $c
            $bestTier = $t.Gb
        }
    }
    return @{ Tier = $bestTier; Cost = $bestCost }
}

function Invoke-DroverFinOpsAnalysis {
    param(
        [string]$WorkspaceName,
        [int]$Days = 30,
        [object]$Pricing,
        [object[]]$UsageEntries,
        [object[]]$Rules,
        [int]$E5Users = 0,
        [Nullable[int]]$CurrentCommitmentGbPerDay = $null,
        [string[]]$Warnings = @()
    )
    $ruleClass = @{}
    foreach ($r in $Rules) {
        $rid = Resolve-DroverRuleId $r
        $tbls = @((Get-DroverKqlDependencies -Kql ([string]$r.Query)).Tables)
        $xdrCnt = @($tbls | Where-Object { $script:DroverXdrTables.Contains($_) }).Count
        $ruleClass[$rid.ToLowerInvariant()] = if ($xdrCnt -eq 0) { 'SentinelOnly' } elseif ($xdrCnt -eq $tbls.Count) { 'XdrOnly' } else { 'Mixed' }
    }

    $entries = [System.Collections.Generic.List[object]]::new()
    $sortedUsage = @($UsageEntries | Sort-Object @{ Expression = { [double](Get-DroverCoalesce $_.MbPerDay 0) }; Descending = $true }, @{ Expression = { [string]$_.Table } })
    foreach ($u in $sortedUsage) {
        $tblName = [string]$u.Table
        $gbDay = [double](Get-DroverCoalesce $u.MbPerDay 0) / 1024.0
        $plan = if ([string]::IsNullOrWhiteSpace([string]$u.Plan)) { 'Analytics' } else { [string]$u.Plan }
        $isFree = $script:DroverFreeTables.Contains($tblName)
        $isXdr = $script:DroverXdrTables.Contains($tblName)
        $isE5 = $script:DroverE5GrantTables.Contains($tblName)
        $refs = @($u.References)
        $enabledRules = @($refs | Where-Object { $_.ContentType -eq 'AnalyticRule' -and $_.Enabled })
        $nonRuleRefs = @($refs | Where-Object { $_.ContentType -ne 'AnalyticRule' }).Count

        $xdrOnly = [System.Collections.Generic.List[string]]::new()
        $mixed = [System.Collections.Generic.List[string]]::new()
        foreach ($rf in $enabledRules) {
            $k = ([string]$rf.Id).ToLowerInvariant()
            if ($ruleClass.ContainsKey($k)) {
                if ($ruleClass[$k] -eq 'XdrOnly') { $xdrOnly.Add([string]$rf.DisplayName) }
                elseif ($ruleClass[$k] -eq 'Mixed') { $mixed.Add([string]$rf.DisplayName) }
            }
        }

        $isAnalytics = $plan -ieq 'Analytics'
        $unitPrice = if ($isFree) { 0.0 } elseif ($isAnalytics) { [double]$Pricing.AnalyticsPricePerGb } else { [double]$Pricing.DataLakePricePerGb }
        $curMonthly = $gbDay * $script:DroverFinOpsDaysPerMonth * $unitPrice
        $projMonthly = $curMonthly
        $promoKql = $null

        if ($isFree) {
            $action = 'FreeTable'
            $rationale = 'Free ingestion table in Microsoft Sentinel.'
        }
        elseif ($isXdr -and $isAnalytics -and $gbDay -gt 0 -and $mixed.Count -eq 0) {
            $action = 'UnIngestToDefenderXdr'
            $projMonthly = 0.0
            $rationale = if ($xdrOnly.Count -eq 0) {
                'Defender XDR table billed in Sentinel with 0 enabled Sentinel analytics rules. Query natively in Defender Advanced Hunting and disable Sentinel ingestion.'
            } else {
                "Defender XDR table billed in Sentinel solely for $($xdrOnly.Count) XDR-only rule(s). Convert those rule(s) to Defender XDR custom detections (Export-DroverCutoverRefactor) and stop double-ingesting."
            }
        }
        elseif ($isAnalytics -and $enabledRules.Count -eq 0 -and $gbDay -ge 0.1) {
            $action = 'MoveToDataLake'
            $projMonthly = $gbDay * $script:DroverFinOpsDaysPerMonth * [double]$Pricing.DataLakePricePerGb
            $rationale = if ($nonRuleRefs -eq 0) {
                'Unused in Sentinel analytics, hunting, and workbooks. Move to the Sentinel Data Lake / Auxiliary tier for ~95% ingestion savings.'
            } else {
                "Used only by $nonRuleRefs hunting query/workbook/parser(s) and 0 enabled analytics rules. Move to Sentinel Data Lake tier and promote narrow subsets with a scheduled KQL job."
            }
            $promoKql = "// Scheduled Sentinel Data Lake KQL job -> promote high-signal subset of $tblName into ${tblName}_Promoted_CL`n$tblName`n| where TimeGenerated between (ago(1h) .. now())`n| take 10000"
        }
        elseif ($isAnalytics -and $script:DroverDcrFilterTables.Contains($tblName) -and $gbDay -ge 5.0) {
            $action = 'ApplyDcrFilter'
            $projMonthly = $curMonthly * 0.65
            $rationale = "High-volume Analytics table ($([Math]::Round($gbDay, 2)) GB/day) with $($enabledRules.Count) active rule(s). Test an ingestion-time DCR filter (Test-DroverDcrTransform) to drop benign noise."
        }
        elseif ($isXdr -and $isAnalytics -and $mixed.Count -gt 0) {
            $action = 'ApplyDcrFilter'
            $projMonthly = $curMonthly * 0.70
            $rationale = "Defender XDR table referenced by $($mixed.Count) cross-source/mixed rule(s). Keep required events via DCR filter or refactor mixed rules before un-ingesting."
        }
        else {
            $action = 'KeepAnalytics'
            $rationale = if ($isAnalytics) { "Active Analytics table ($($enabledRules.Count) enabled rule(s))." } else { "Already on low-cost $plan tier." }
        }

        $savings = [Math]::Max(0.0, $curMonthly - $projMonthly)
        $entries.Add([PSCustomObject]@{
            Table                 = $tblName
            CurrentPlan           = $plan
            GbPerDay              = [Math]::Round($gbDay, 4)
            IsFreeTable           = $isFree
            IsXdrTable            = $isXdr
            IsE5GrantEligible     = $isE5
            EnabledRuleCount      = $enabledRules.Count
            XdrOnlyRuleCount      = $xdrOnly.Count
            MixedRuleCount        = $mixed.Count
            NonRuleReferenceCount = $nonRuleRefs
            RecommendedAction     = $action
            CurrentMonthlyCost    = [Math]::Round($curMonthly, 2)
            ProjectedMonthlyCost  = [Math]::Round($projMonthly, 2)
            MonthlySavings        = [Math]::Round($savings, 2)
            Rationale             = $rationale
            RulesToConvert        = $xdrOnly.ToArray()
            SuggestedPromotionKql = $promoKql
        })
    }

    # Commitment tier & E5 grant modelling
    $curHot = 0.0; $projHot = 0.0; $e5Cur = 0.0; $e5Proj = 0.0; $lakeAddOn = 0.0
    foreach ($e in $entries) {
        if ($e.RecommendedAction -eq 'MoveToDataLake') { $lakeAddOn += [double]$e.ProjectedMonthlyCost }
        if ($e.IsFreeTable -or $e.CurrentPlan -ine 'Analytics') { continue }
        $curHot += [double]$e.GbPerDay
        if ($e.IsE5GrantEligible) { $e5Cur += [double]$e.GbPerDay }
        switch ($e.RecommendedAction) {
            'UnIngestToDefenderXdr' { }
            'MoveToDataLake'        { }
            'ApplyDcrFilter'        { $projHot += [double]$e.GbPerDay * 0.65; if ($e.IsE5GrantEligible) { $e5Proj += [double]$e.GbPerDay * 0.65 } }
            default                 { $projHot += [double]$e.GbPerDay; if ($e.IsE5GrantEligible) { $e5Proj += [double]$e.GbPerDay } }
        }
    }
    $maxE5 = ($E5Users * 5.0) / 1024.0
    $appliedE5Cur = [Math]::Min($maxE5, $e5Cur)
    $appliedE5Proj = [Math]::Min($maxE5, $e5Proj)
    $curBillable = [Math]::Max(0.0, $curHot - $appliedE5Cur)
    $projBillable = [Math]::Max(0.0, $projHot - $appliedE5Proj)

    $curSpend = if ($null -ne $CurrentCommitmentGbPerDay) {
        Get-DroverTierMonthlyCost -BillableGbPerDay $curBillable -TierGbPerDay ([int]$CurrentCommitmentGbPerDay) -PaygPerGb ([double]$Pricing.AnalyticsPricePerGb)
    } else {
        $curBillable * $script:DroverFinOpsDaysPerMonth * [double]$Pricing.AnalyticsPricePerGb
    }
    $projPayg = ($projBillable * $script:DroverFinOpsDaysPerMonth * [double]$Pricing.AnalyticsPricePerGb) + $lakeAddOn
    $optCur = Find-DroverOptimalTier -BillableGbPerDay $curBillable -PaygPerGb ([double]$Pricing.AnalyticsPricePerGb)
    $optProj = Find-DroverOptimalTier -BillableGbPerDay $projBillable -PaygPerGb ([double]$Pricing.AnalyticsPricePerGb)
    $optProjWithLake = [Math]::Round([double]$optProj.Cost + $lakeAddOn, 2)

    $cliffRisk = $false
    $cliffWarning = $null
    if ($null -ne $CurrentCommitmentGbPerDay -and $projBillable -lt ([int]$CurrentCommitmentGbPerDay * 0.85)) {
        $cliffRisk = $true
        $wasted = [Math]::Round([int]$CurrentCommitmentGbPerDay - $projBillable, 1)
        $locked = [Math]::Round((Get-DroverTierMonthlyCost -BillableGbPerDay $projBillable -TierGbPerDay ([int]$CurrentCommitmentGbPerDay) -PaygPerGb ([double]$Pricing.AnalyticsPricePerGb)) + $lakeAddOn, 2)
        $tierLabel = if ($null -ne $optProj.Tier) { "$($optProj.Tier) GB/day" } else { 'Pay-As-You-Go' }
        $cliffWarning = "Commitment tier cliff: offloading/un-ingesting drops billable Analytics volume to $([Math]::Round($projBillable, 1)) GB/day, which is $wasted GB/day below your $CurrentCommitmentGbPerDay GB/day commitment tier. Keeping that tier still bills ~$($Pricing.Currency) $locked/mo; step down to $tierLabel (31-day lock) to reach ~$($Pricing.Currency) $optProjWithLake/mo."
    }

    $totalGb = 0.0; $totalCur = 0.0; $totalSav = 0.0
    foreach ($e in $entries) { $totalGb += [double]$e.GbPerDay; $totalCur += [double]$e.CurrentMonthlyCost; $totalSav += [double]$e.MonthlySavings }

    return [PSCustomObject]@{
        PSTypeName                   = 'Drover.FinOpsReport'
        WorkspaceName                = $WorkspaceName
        GeneratedAt                  = [DateTimeOffset]::UtcNow
        LookbackDays                 = $Days
        Pricing                      = $Pricing
        TotalGbPerDay                = [Math]::Round($totalGb, 3)
        TotalCurrentMonthlyCost      = [Math]::Round($totalCur, 2)
        TotalPotentialMonthlySavings = [Math]::Round($totalSav, 2)
        TotalPotentialAnnualSavings  = [Math]::Round($totalSav * 12.0, 2)
        Commitment                   = [PSCustomObject]@{
            CurrentCommitmentGbPerDay   = $CurrentCommitmentGbPerDay
            CurrentHotGbPerDay          = [Math]::Round($curHot, 2)
            ProjectedHotGbPerDay        = [Math]::Round($projHot, 2)
            E5GrantGbPerDay             = [Math]::Round($appliedE5Cur, 2)
            CurrentBillableHotGbPerDay  = [Math]::Round($curBillable, 2)
            ProjectedBillableHotGbPerDay = [Math]::Round($projBillable, 2)
            CurrentMonthlySpend         = [Math]::Round($curSpend, 2)
            ProjectedMonthlySpendPayg   = [Math]::Round($projPayg, 2)
            OptimalCurrentTierGbPerDay  = $optCur.Tier
            OptimalProjectedTierGbPerDay = $optProj.Tier
            OptimalProjectedMonthlySpend = $optProjWithLake
            CommitmentCliffRisk         = $cliffRisk
            CliffWarning                = $cliffWarning
        }
        Tables                       = $entries.ToArray()
        Warnings                     = $Warnings
    }
}

function Build-DroverFinOpsSampleReport {
    param(
        [string]$Region = 'australiaeast',
        [string]$Currency = 'USD',
        [int]$E5Users = 0,
        [Nullable[int]]$CurrentCommitmentGbPerDay = $null,
        [Nullable[double]]$AnalyticsPriceOverride = $null,
        [Nullable[double]]$DataLakePriceOverride = $null
    )
    $pricing = Resolve-DroverFinOpsPricing -Region $Region -Currency $Currency -AnalyticsPriceOverride $AnalyticsPriceOverride -DataLakePriceOverride $DataLakePriceOverride
    $r1 = [PSCustomObject]@{ Id = '11111111-1111-1111-1111-111111111111'; DisplayName = 'Suspicious PowerShell Download'; Kind = 'Scheduled'; Enabled = $true; Query = "DeviceProcessEvents | where FileName =~ 'powershell.exe' | where ProcessCommandLine has 'DownloadString'" }
    $r2 = [PSCustomObject]@{ Id = '22222222-2222-2222-2222-222222222222'; DisplayName = 'Phish Click Followed by Sign-In'; Kind = 'Scheduled'; Enabled = $true; Query = 'UrlClickEvents | join kind=inner (SigninLogs) on $left.AccountUpn == $right.UserPrincipalName' }
    $r3 = [PSCustomObject]@{ Id = '33333333-3333-3333-3333-333333333333'; DisplayName = 'Firewall Port Scan'; Kind = 'Scheduled'; Enabled = $true; Query = "CommonSecurityLog | where DeviceAction == 'Deny' | summarize count() by SourceIP" }
    $usage = @(
        [PSCustomObject]@{ Table = 'DeviceProcessEvents'; Plan = 'Analytics'; Exists = $true; MbPerDay = 32768; References = @([PSCustomObject]@{ ContentType = 'AnalyticRule'; Id = $r1.Id; DisplayName = $r1.DisplayName; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'DeviceNetworkEvents'; Plan = 'Analytics'; Exists = $true; MbPerDay = 46080; References = @([PSCustomObject]@{ ContentType = 'HuntingQuery'; Id = 'h-1'; DisplayName = 'C2 Beaconing Hunt'; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'UrlClickEvents';      Plan = 'Analytics'; Exists = $true; MbPerDay = 2048;  References = @([PSCustomObject]@{ ContentType = 'AnalyticRule'; Id = $r2.Id; DisplayName = $r2.DisplayName; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'CommonSecurityLog';   Plan = 'Analytics'; Exists = $true; MbPerDay = 61440; References = @([PSCustomObject]@{ ContentType = 'AnalyticRule'; Id = $r3.Id; DisplayName = $r3.DisplayName; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'AzureDiagnostics';    Plan = 'Analytics'; Exists = $true; MbPerDay = 25600; References = @([PSCustomObject]@{ ContentType = 'Workbook'; Id = 'wb-1'; DisplayName = 'Network Overview'; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'SigninLogs';          Plan = 'Analytics'; Exists = $true; MbPerDay = 8192;  References = @([PSCustomObject]@{ ContentType = 'AnalyticRule'; Id = $r2.Id; DisplayName = $r2.DisplayName; Enabled = $true }) }
        [PSCustomObject]@{ Table = 'SecurityAlert';       Plan = 'Analytics'; Exists = $true; MbPerDay = 512;   References = @() }
    )
    return Invoke-DroverFinOpsAnalysis -WorkspaceName 'sample-workspace' -Days 30 -Pricing $pricing -UsageEntries $usage -Rules @($r1, $r2, $r3) -E5Users $E5Users -CurrentCommitmentGbPerDay $CurrentCommitmentGbPerDay
}

# ---------------- Offline DCR Ingestion-Time KQL Simulator ----------------

function Split-DroverTopLevel {
    param([string]$InputText, [char]$Delimiter)
    $list = [System.Collections.Generic.List[string]]::new()
    $depth = 0; $inS = $false; $inD = $false; $start = 0
    for ($i = 0; $i -lt $InputText.Length; $i++) {
        $ch = $InputText[$i]
        if ($ch -eq "'" -and -not $inD) { $inS = -not $inS }
        elseif ($ch -eq '"' -and -not $inS) { $inD = -not $inD }
        elseif (-not $inS -and -not $inD) {
            if ($ch -eq '(' -or $ch -eq '[') { $depth++ }
            elseif ($ch -eq ')' -or $ch -eq ']') { $depth = [Math]::Max(0, $depth - 1) }
            elseif ($ch -eq $Delimiter -and $depth -eq 0) {
                $list.Add($InputText.Substring($start, $i - $start))
                $start = $i + 1
            }
        }
    }
    $list.Add($InputText.Substring($start))
    return ,$list.ToArray()
}

function Split-DroverLogical {
    param([string]$InputText, [string]$Keyword)
    $list = [System.Collections.Generic.List[string]]::new()
    $depth = 0; $inS = $false; $inD = $false; $start = 0
    for ($i = 0; $i -lt $InputText.Length; $i++) {
        $ch = $InputText[$i]
        if ($ch -eq "'" -and -not $inD) { $inS = -not $inS }
        elseif ($ch -eq '"' -and -not $inS) { $inD = -not $inD }
        elseif (-not $inS -and -not $inD) {
            if ($ch -eq '(') { $depth++ }
            elseif ($ch -eq ')') { $depth = [Math]::Max(0, $depth - 1) }
            elseif ($depth -eq 0 -and ($i + $Keyword.Length) -le $InputText.Length -and $InputText.Substring($i, $Keyword.Length) -ieq $Keyword) {
                $leftOk = ($i -eq 0) -or [char]::IsWhiteSpace($InputText[$i - 1]) -or ($InputText[$i - 1] -eq ')')
                $rightIdx = $i + $Keyword.Length
                $rightOk = ($rightIdx -eq $InputText.Length) -or [char]::IsWhiteSpace($InputText[$rightIdx]) -or ($InputText[$rightIdx] -eq '(')
                if ($leftOk -and $rightOk) {
                    $list.Add($InputText.Substring($start, $i - $start).Trim())
                    $start = $rightIdx
                    $i = $rightIdx - 1
                }
            }
        }
    }
    $list.Add($InputText.Substring($start).Trim())
    return ,$list.ToArray()
}

function Find-DroverTopLevelAssign {
    param([string]$Text)
    $depth = 0; $inS = $false; $inD = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($ch -eq "'" -and -not $inD) { $inS = -not $inS }
        elseif ($ch -eq '"' -and -not $inS) { $inD = -not $inD }
        elseif (-not $inS -and -not $inD) {
            if ($ch -eq '(') { $depth++ }
            elseif ($ch -eq ')') { $depth = [Math]::Max(0, $depth - 1) }
            elseif ($ch -eq '=' -and $depth -eq 0) {
                $prevBad = ($i -gt 0) -and ($Text[$i - 1] -in '!', '<', '>', '=')
                $nextBad = ($i + 1 -lt $Text.Length) -and ($Text[$i + 1] -in '=', '~')
                if (-not $prevBad -and -not $nextBad) { return $i }
            }
        }
    }
    return -1
}

function Test-DroverDcrKql {
    param([string]$FlowName, [string]$TransformKql)
    $issues = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($TransformKql)) {
        $issues.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DCR-002'; FlowName = $FlowName; Message = "transformKql is empty; Azure Monitor expects at least 'source'."; Fix = "Set transformKql to 'source' or 'source | ...'." })
        return $issues.ToArray()
    }

    $cleaned = (@($TransformKql -split "`r?`n" | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n").Trim()
    if ($cleaned -notmatch '(?is)^source(\b|$)') {
        $issues.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DCR-002'; FlowName = $FlowName; Message = "Ingestion-time DCR transformation must begin with the virtual table 'source'."; Fix = "Start the transform with 'source | ...'." })
    }

    $stages = Split-DroverTopLevel -InputText $cleaned -Delimiter '|'
    for ($s = 1; $s -lt $stages.Count; $s++) {
        $st = $stages[$s].Trim()
        if ([string]::IsNullOrWhiteSpace($st)) { continue }
        $m = [regex]::Match($st, '^([a-zA-Z][a-zA-Z0-9_-]*)')
        if ($m.Success -and $script:DroverDcrDisallowedOperators.Contains($m.Groups[1].Value)) {
            $op = $m.Groups[1].Value
            $issues.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DCR-003'; FlowName = $FlowName; Message = "Operator '$op' is not supported in Azure Monitor ingestion-time DCR transformations (row-by-row processing only)."; Fix = "Remove '$op'; use only where, extend, project, project-away, project-keep, project-rename, or parse." })
        }
    }

    foreach ($fm in [regex]::Matches($cleaned, '\b([A-Za-z_][A-Za-z0-9_]*)\s*\(')) {
        $fn = $fm.Groups[1].Value
        if ($script:DroverDcrDisallowedFunctions.Contains($fn)) {
            $issues.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DCR-004'; FlowName = $FlowName; Message = "Function '$fn()' is not supported in Azure Monitor ingestion-time DCR transformations."; Fix = "Replace '$fn()' with a supported scalar function (now(), todatetime(), extract(), tolower())." })
        }
    }

    return $issues.ToArray()
}

function Get-DroverRowProp {
    param([System.Collections.IDictionary]$Row, [string]$Name, [ref]$ActualKey)
    foreach ($k in $Row.Keys) {
        if ([string]$k -ieq $Name) {
            $ActualKey.Value = [string]$k
            return $Row[$k]
        }
    }
    $ActualKey.Value = $null
    return $null
}

function Eval-DroverDcrScalar {
    param([string]$Expr, [System.Collections.IDictionary]$Row)
    $e = $Expr.Trim()
    if ([string]::IsNullOrEmpty($e)) { return $null }
    if (($e.StartsWith('"') -and $e.EndsWith('"') -and $e.Length -ge 2) -or ($e.StartsWith("'") -and $e.EndsWith("'") -and $e.Length -ge 2)) {
        return $e.Substring(1, $e.Length - 2)
    }
    if ($e -ieq 'true')  { return $true }
    if ($e -ieq 'false') { return $false }
    $lv = [long]0
    if ([long]::TryParse($e, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$lv)) { return $lv }
    $dv = [double]0
    if ([double]::TryParse($e, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$dv)) { return $dv }

    $open = $e.IndexOf('(')
    if ($open -gt 0 -and $e.EndsWith(')')) {
        $fn = $e.Substring(0, $open).Trim().ToLowerInvariant()
        $inner = $e.Substring($open + 1, $e.Length - $open - 2)
        $argsList = Split-DroverTopLevel -InputText $inner -Delimiter ','
        switch ($fn) {
            'now'      { return [DateTimeOffset]::UtcNow.ToString('o') }
            'tolower'  { return ([string](Eval-DroverDcrScalar $argsList[0] $Row)).ToLowerInvariant() }
            'toupper'  { return ([string](Eval-DroverDcrScalar $argsList[0] $Row)).ToUpperInvariant() }
            'tostring' { return [string](Eval-DroverDcrScalar $argsList[0] $Row) }
            'toint'    { $n = 0; if ([int]::TryParse([string](Eval-DroverDcrScalar $argsList[0] $Row), [ref]$n)) { return $n } else { return $null } }
            'tolong'   { $n = [long]0; if ([long]::TryParse([string](Eval-DroverDcrScalar $argsList[0] $Row), [ref]$n)) { return $n } else { return $null } }
            'strcat'   { return ((@($argsList | ForEach-Object { [string](Eval-DroverDcrScalar $_ $Row) })) -join '') }
            'iff'      { if (Eval-DroverDcrPredicate $argsList[0] $Row) { return Eval-DroverDcrScalar $argsList[1] $Row } else { return Eval-DroverDcrScalar $argsList[2] $Row } }
            'iif'      { if (Eval-DroverDcrPredicate $argsList[0] $Row) { return Eval-DroverDcrScalar $argsList[1] $Row } else { return Eval-DroverDcrScalar $argsList[2] $Row } }
            default    { return $null }
        }
    }

    $ak = $null
    return Get-DroverRowProp -Row $Row -Name $e -ActualKey ([ref]$ak)
}

function Eval-DroverDcrPredicate {
    param([string]$Expr, [System.Collections.IDictionary]$Row)
    $e = $Expr.Trim()
    while ($e.StartsWith('(') -and $e.EndsWith(')')) {
        $d = 0; $wraps = $true
        for ($i = 0; $i -lt $e.Length - 1; $i++) {
            if ($e[$i] -eq '(') { $d++ }
            elseif ($e[$i] -eq ')') { $d--; if ($d -eq 0) { $wraps = $false; break } }
        }
        if (-not $wraps) { break }
        $e = $e.Substring(1, $e.Length - 2).Trim()
    }

    $ors = Split-DroverLogical -InputText $e -Keyword 'or'
    if ($ors.Count -gt 1) {
        foreach ($p in $ors) { if (Eval-DroverDcrPredicate $p $Row) { return $true } }
        return $false
    }
    $ands = Split-DroverLogical -InputText $e -Keyword 'and'
    if ($ands.Count -gt 1) {
        foreach ($p in $ands) { if (-not (Eval-DroverDcrPredicate $p $Row)) { return $false } }
        return $true
    }
    if ($e.StartsWith('not(', [StringComparison]::OrdinalIgnoreCase) -and $e.EndsWith(')')) {
        return -not (Eval-DroverDcrPredicate $e.Substring(4, $e.Length - 5) $Row)
    }

    $um = [regex]::Match($e, '^(?i)(isnotempty|isempty)\((.+)\)$')
    if ($um.Success) {
        $v = [string](Eval-DroverDcrScalar $um.Groups[2].Value $Row)
        if ($um.Groups[1].Value -ieq 'isnotempty') { return -not [string]::IsNullOrEmpty($v) }
        return [string]::IsNullOrEmpty($v)
    }

    $im = [regex]::Match($e, '^(?i)(.+?)\s+(!?in~?)\s*\((.+)\)$')
    if ($im.Success) {
        $lhs = [string](Eval-DroverDcrScalar $im.Groups[1].Value $Row)
        $op = $im.Groups[2].Value.ToLowerInvariant()
        $neg = $op.StartsWith('!')
        $ci = $op.EndsWith('~')
        $vals = @(Split-DroverTopLevel -InputText $im.Groups[3].Value -Delimiter ',' | ForEach-Object { [string](Eval-DroverDcrScalar $_ $Row) })
        $found = $false
        foreach ($it in $vals) {
            if ($ci) { if ($lhs -ieq $it) { $found = $true; break } }
            else     { if ($lhs -ceq $it) { $found = $true; break } }
        }
        if ($neg) { return -not $found } else { return $found }
    }

    $bm = [regex]::Match($e, '^(?i)(.+?)\s+(==|!=|=~|!~|>=|<=|>|<|!contains_cs|contains_cs|!contains|contains|!has_cs|has_cs|!has|has|!startswith|startswith|!endswith|endswith)\s+(.+)$')
    if ($bm.Success) {
        $ls = [string](Eval-DroverDcrScalar $bm.Groups[1].Value $Row)
        $op = $bm.Groups[2].Value.ToLowerInvariant()
        $rs = [string](Eval-DroverDcrScalar $bm.Groups[3].Value $Row)
        $n1 = 0.0; $n2 = 0.0
        switch ($op) {
            '=='           { return $ls -ceq $rs }
            '!='           { return $ls -cne $rs }
            '=~'           { return $ls -ieq $rs }
            '!~'           { return $ls -ine $rs }
            'contains'     { return $ls.IndexOf($rs, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
            '!contains'    { return $ls.IndexOf($rs, [StringComparison]::OrdinalIgnoreCase) -lt 0 }
            'contains_cs'  { return $ls.IndexOf($rs, [StringComparison]::Ordinal) -ge 0 }
            '!contains_cs' { return $ls.IndexOf($rs, [StringComparison]::Ordinal) -lt 0 }
            'has'          { return [regex]::IsMatch($ls, "(?i)(?<![A-Za-z0-9])$([regex]::Escape($rs))(?![A-Za-z0-9])") }
            '!has'         { return -not [regex]::IsMatch($ls, "(?i)(?<![A-Za-z0-9])$([regex]::Escape($rs))(?![A-Za-z0-9])") }
            'has_cs'       { return [regex]::IsMatch($ls, "(?<![A-Za-z0-9])$([regex]::Escape($rs))(?![A-Za-z0-9])") }
            '!has_cs'      { return -not [regex]::IsMatch($ls, "(?<![A-Za-z0-9])$([regex]::Escape($rs))(?![A-Za-z0-9])") }
            'startswith'   { return $ls.StartsWith($rs, [StringComparison]::OrdinalIgnoreCase) }
            '!startswith'  { return -not $ls.StartsWith($rs, [StringComparison]::OrdinalIgnoreCase) }
            'endswith'     { return $ls.EndsWith($rs, [StringComparison]::OrdinalIgnoreCase) }
            '!endswith'    { return -not $ls.EndsWith($rs, [StringComparison]::OrdinalIgnoreCase) }
            '>'            { return ([double]::TryParse($ls, [ref]$n1) -and [double]::TryParse($rs, [ref]$n2) -and $n1 -gt $n2) }
            '>='           { return ([double]::TryParse($ls, [ref]$n1) -and [double]::TryParse($rs, [ref]$n2) -and $n1 -ge $n2) }
            '<'            { return ([double]::TryParse($ls, [ref]$n1) -and [double]::TryParse($rs, [ref]$n2) -and $n1 -lt $n2) }
            '<='           { return ([double]::TryParse($ls, [ref]$n1) -and [double]::TryParse($rs, [ref]$n2) -and $n1 -le $n2) }
        }
    }
    $val = [string](Eval-DroverDcrScalar $e $Row)
    return (-not [string]::IsNullOrEmpty($val) -and $val -ine 'false' -and $val -ne '0')
}

function Invoke-DroverDcrFlowSimulation {
    param(
        [string]$FlowName,
        [string]$OutputStream,
        [string]$TargetTable,
        [string]$TransformKql,
        [object[]]$SampleEvents,
        [double]$PricePerGb = 5.42,
        [Nullable[double]]$AssumedGbPerDay = $null,
        [object]$Bundle = $null
    )
    $issues = [System.Collections.Generic.List[object]]::new()
    foreach ($iss in @(Test-DroverDcrKql -FlowName $FlowName -TransformKql $TransformKql)) { $issues.Add($iss) }

    [long]$inBytes = 0
    $inColsSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($ev in $SampleEvents) {
        $inBytes += [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $ev -Depth 20 -Compress))
        if ($ev -is [System.Collections.IDictionary]) { foreach ($k in $ev.Keys) { [void]$inColsSet.Add([string]$k) } }
    }

    $cleaned = (@($TransformKql -split "`r?`n" | ForEach-Object { $_ -replace '//.*$', '' }) -join "`n").Trim()
    $rawStages = Split-DroverTopLevel -InputText $cleaned -Delimiter '|'
    $stages = [System.Collections.Generic.List[object]]::new()
    for ($s = 1; $s -lt $rawStages.Count; $s++) {
        $st = $rawStages[$s].Trim()
        $m = [regex]::Match($st, '^(?i)(where|extend|project-away|project-rename|project-keep|project|parse)\b(.*)$', [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if ($m.Success) { $stages.Add(@{ Kind = $m.Groups[1].Value.ToLowerInvariant(); Body = $m.Groups[2].Value.Trim() }) }
    }

    $outRows = [System.Collections.Generic.List[object]]::new()
    if (@($issues | Where-Object { $_.Severity -eq 'Error' }).Count -eq 0) {
        foreach ($raw in $SampleEvents) {
            $row = [ordered]@{}
            if ($raw -is [System.Collections.IDictionary]) { foreach ($k in $raw.Keys) { $row[[string]$k] = $raw[$k] } }
            $keep = $true
            foreach ($st in $stages) {
                switch ($st.Kind) {
                    'where' {
                        if (-not (Eval-DroverDcrPredicate $st.Body $row)) { $keep = $false }
                    }
                    'extend' {
                        foreach ($assign in (Split-DroverTopLevel -InputText $st.Body -Delimiter ',')) {
                            $eq = Find-DroverTopLevelAssign $assign
                            if ($eq -le 0) { continue }
                            $col = $assign.Substring(0, $eq).Trim()
                            $expr = $assign.Substring($eq + 1).Trim()
                            $ak = $null; [void](Get-DroverRowProp -Row $row -Name $col -ActualKey ([ref]$ak))
                            if ($null -ne $ak -and $ak -cne $col) { $row.Remove($ak) }
                            $row[$col] = Eval-DroverDcrScalar $expr $row
                        }
                    }
                    { $_ -in 'project', 'project-keep' } {
                        $kept = [ordered]@{}
                        foreach ($it in (Split-DroverTopLevel -InputText $st.Body -Delimiter ',')) {
                            $tr = $it.Trim()
                            if ([string]::IsNullOrEmpty($tr)) { continue }
                            $eq = Find-DroverTopLevelAssign $tr
                            if ($eq -gt 0) {
                                $kept[$tr.Substring(0, $eq).Trim()] = Eval-DroverDcrScalar $tr.Substring($eq + 1).Trim() $row
                            }
                            else {
                                $ak = $null; $v = Get-DroverRowProp -Row $row -Name $tr -ActualKey ([ref]$ak)
                                if ($null -ne $ak) { $kept[$ak] = $v }
                            }
                        }
                        $row = $kept
                    }
                    'project-away' {
                        $pats = @(Split-DroverTopLevel -InputText $st.Body -Delimiter ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                        foreach ($k in @($row.Keys)) {
                            foreach ($p in $pats) {
                                if ($k -ilike $p) { $row.Remove($k); break }
                            }
                        }
                    }
                    'project-rename' {
                        foreach ($assign in (Split-DroverTopLevel -InputText $st.Body -Delimiter ',')) {
                            $eq = Find-DroverTopLevelAssign $assign
                            if ($eq -le 0) { continue }
                            $newN = $assign.Substring(0, $eq).Trim()
                            $oldN = $assign.Substring($eq + 1).Trim()
                            $ak = $null; $v = Get-DroverRowProp -Row $row -Name $oldN -ActualKey ([ref]$ak)
                            if ($null -ne $ak) { $row.Remove($ak); $row[$newN] = $v }
                        }
                    }
                }
                if (-not $keep) { break }
            }
            if ($keep) { $outRows.Add($row) }
        }
    }

    [long]$outBytes = 0
    $outColsSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $outRows) {
        $outBytes += [System.Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $r -Depth 20 -Compress))
        foreach ($k in $r.Keys) { [void]$outColsSet.Add([string]$k) }
    }
    $inCols = @($inColsSet | Sort-Object)
    $outCols = @($outColsSet | Sort-Object)
    $droppedCols = @($inCols | Where-Object { -not $outColsSet.Contains($_) })

    if ($outRows.Count -gt 0 -and -not $outColsSet.Contains('TimeGenerated')) {
        $issues.Add([PSCustomObject]@{ Severity = 'Warning'; Code = 'DR-DCR-005'; FlowName = $FlowName; Message = "Transformed output does not include 'TimeGenerated'."; Fix = "Preserve TimeGenerated or add '| extend TimeGenerated = now()'." })
    }

    $brokenRules = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $Bundle -and $droppedCols.Count -gt 0) {
        foreach ($rule in @($Bundle.AnalyticRules | Where-Object { $_.Enabled -and -not [string]::IsNullOrWhiteSpace([string]$_.Query) })) {
            $deps = Get-DroverKqlDependencies -Kql ([string]$rule.Query)
            if (-not (@($deps.Tables) -contains $TargetTable)) { continue }
            $hit = @($droppedCols | Where-Object { [regex]::IsMatch([string]$rule.Query, "(?i)\b$([regex]::Escape($_))\b") })
            if ($hit.Count -gt 0) {
                $brokenRules.Add("$($rule.DisplayName) (needs $($hit -join ', '))")
                $issues.Add([PSCustomObject]@{ Severity = 'Error'; Code = 'DR-DCR-010'; FlowName = $FlowName; Message = "DCR transformation drops column(s) [$($hit -join ', ')] on '$TargetTable', which enabled rule '$($rule.DisplayName)' reads."; Fix = 'Keep those columns in project / remove them from project-away before deploying this DCR.' })
            }
        }
    }

    $byteRed = if ($inBytes -gt 0) { [Math]::Round((1.0 - ([double]$outBytes / [double]$inBytes)) * 100.0, 2) } else { 0.0 }
    $rowRed = if ($SampleEvents.Count -gt 0) { [Math]::Round((1.0 - ([double]$outRows.Count / [double]$SampleEvents.Count)) * 100.0, 2) } else { 0.0 }
    $moSav = $null; $yrSav = $null
    if ($null -ne $AssumedGbPerDay -and [double]$AssumedGbPerDay -gt 0 -and $byteRed -gt 0) {
        $moSav = [Math]::Round(([double]$AssumedGbPerDay * ($byteRed / 100.0)) * $script:DroverFinOpsDaysPerMonth * $PricePerGb, 2)
        $yrSav = [Math]::Round($moSav * 12.0, 2)
    }

    return [PSCustomObject]@{
        FlowName               = $FlowName
        OutputStream           = $OutputStream
        TargetTable            = $TargetTable
        TransformKql           = $TransformKql
        IsValid                = (@($issues | Where-Object { $_.Severity -eq 'Error' }).Count -eq 0)
        InputRows              = $SampleEvents.Count
        OutputRows             = $outRows.Count
        DroppedRows            = $SampleEvents.Count - $outRows.Count
        InputBytes             = $inBytes
        OutputBytes            = $outBytes
        ByteReductionPercent   = $byteRed
        RowReductionPercent    = $rowRed
        InputColumns           = $inCols
        OutputColumns          = $outCols
        DroppedColumns         = $droppedCols
        BrokenRuleReferences   = $brokenRules.ToArray()
        ProjectedMonthlySavings = $moSav
        ProjectedAnnualSavings = $yrSav
        Issues                 = $issues.ToArray()
        SampleOutputRows       = @($outRows | Select-Object -First 5 -Wait)
    }
}

function Read-DroverSampleEvents {
    param([string]$Path)
    $text = ([System.IO.File]::ReadAllText((Resolve-DroverPath $Path))).Trim()
    if ([string]::IsNullOrEmpty($text)) { return @() }
    if ($text.StartsWith('[')) {
        return @(ConvertFrom-DroverJson $text)
    }
    if ($text.StartsWith('{') -and -not $text.Contains("`n")) {
        return @((ConvertFrom-DroverJson $text))
    }
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($line in ($text -split "`r?`n")) {
        $t = $line.Trim()
        if ([string]::IsNullOrEmpty($t)) { continue }
        $list.Add((ConvertFrom-DroverJson $t))
    }
    return $list.ToArray()
}

function Format-DroverFinOpsMarkdown {
    param([object]$Report)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine("# Microsoft Sentinel & Data Lake FinOps Report: ``$($Report.WorkspaceName)``")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Current spend:** $($Report.Pricing.Currency) $($Report.Commitment.CurrentMonthlySpend)/mo | **Potential savings:** $($Report.Pricing.Currency) $($Report.TotalPotentialMonthlySavings)/mo ($($Report.Pricing.Currency) $($Report.TotalPotentialAnnualSavings)/yr)")
    if ($Report.Commitment.CommitmentCliffRisk -and $Report.Commitment.CliffWarning) {
        [void]$sb.AppendLine("> **Warning (DR-FIN-001):** $($Report.Commitment.CliffWarning)")
    }
    return $sb.ToString()
}
