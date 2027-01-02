BeforeAll {
    $script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '../..')
    $script:ModuleManifest = Join-Path $script:RepoRoot 'module/Drover/Drover.psd1'
    $script:ExamplesDir = Join-Path $script:RepoRoot 'examples'
    # Unload any other Drover copy (e.g. an installed module imported earlier in the session) so
    # only the repo module is loaded; InModuleScope fails when multiple 'Drover' modules exist.
    Get-Module Drover | Remove-Module -Force
    Import-Module $script:ModuleManifest -Force
}

Describe 'Drover PowerShell Module' {
    AfterEach {
        Disconnect-DroverSentinel
    }

    It 'Exports all core cmdlets and helper functions' {
        $exported = (Get-Module Drover).ExportedCommands.Keys
        $exported | Should -Contain 'Connect-DroverSentinel'
        $exported | Should -Contain 'ConvertFrom-SigmaRule'
        $exported | Should -Contain 'ConvertFrom-YaraRule'
        $exported | Should -Contain 'ConvertTo-DroverThreatIntel'
        $exported | Should -Contain 'Import-DroverBundle'
        $exported | Should -Contain 'Test-DroverContent'
        $exported | Should -Contain 'Get-DroverPlan'
        $exported | Should -Contain 'Find-DroverAnalyticRule'
        $exported | Should -Contain 'Install-DroverContentHubSolution'
        $exported | Should -Contain 'Export-DroverSchema'
        $exported | Should -Contain 'New-DroverBundleScaffold'
        $exported | Should -Contain 'Export-DroverHtmlReport'
        $exported | Should -Contain 'Export-DroverJUnitReport'
        $exported | Should -Contain 'Publish-DroverAdoSummary'
        $exported | Should -Contain 'Publish-DroverAdoPrComment'
    }

    It 'Manages Sentinel session connection context cleanly' {
        $ctx = Connect-DroverSentinel -SubscriptionId '00000000-0000-0000-0000-000000000001' -ResourceGroupName 'rg-secops' -WorkspaceName 'law-sentinel' -AccessToken 'test-token'
        $ctx.Connected | Should -BeTrue
        $ctx.WorkspaceName | Should -Be 'law-sentinel'

        $current = Get-DroverContext
        $current.Connected | Should -BeTrue

        Disconnect-DroverSentinel
        (Get-DroverContext).Connected | Should -BeFalse
    }

    It 'Exports and executes Connect-DroverFromAzContext with both plain and SecureString tokens' {
        (Get-Command Connect-DroverFromAzContext).Source | Should -Be 'Drover'

        function global:Get-AzContext { [PSCustomObject]@{ Subscription = [PSCustomObject]@{ Id = '11111111-2222-3333-4444-555555555555' } } }
        function global:Get-AzAccessToken { param([string]$ResourceUrl) [PSCustomObject]@{ Token = 'plain-az-token'; ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1) } }
        try {
            $c1 = Connect-DroverFromAzContext -ResourceGroupName 'rg-az' -WorkspaceName 'law-az'
            $c1.Connected | Should -BeTrue
            $c1.SubscriptionId | Should -Be '11111111-2222-3333-4444-555555555555'
            $c1.WorkspaceName | Should -Be 'law-az'
            Disconnect-DroverSentinel

            function global:Get-AzAccessToken {
                param([string]$ResourceUrl)
                $sec = ConvertTo-SecureString 'secure-az-token' -AsPlainText -Force
                [PSCustomObject]@{ Token = $sec; ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1) }
            }
            $c2 = Connect-DroverFromAzContext -ResourceGroupName 'rg-az2' -WorkspaceName 'law-az2'
            $c2.Connected | Should -BeTrue
            $c2.WorkspaceName | Should -Be 'law-az2'
        }
        finally {
            Remove-Item Function:\global:Get-AzContext -ErrorAction SilentlyContinue
            Remove-Item Function:\global:Get-AzAccessToken -ErrorAction SilentlyContinue
        }
    }

    It 'Pipes Sigma rules into Test-DroverContent for validation' {
        $sigmaFile = Join-Path $script:ExamplesDir 'sigma/encoded-powershell.yaml'
        $rules = @(ConvertFrom-SigmaRule -Path $sigmaFile -Profile DefenderXDR -NamePrefix '[Sigma] ')
        $rules.Count | Should -Be 1
        $rules[0].Query | Should -Match 'DeviceProcessEvents'

        $report = $rules | Test-DroverContent
        $report.IsValid | Should -BeTrue
        $report.ErrorCount | Should -Be 0
    }

    It 'Converts YARA rules and extracts embedded STIX Threat Intel' {
        $yaraFile = Join-Path $script:ExamplesDir 'yara/cobaltstrike-loader.yar'
        $res = ConvertFrom-YaraRule -Path $yaraFile -TargetMode DefenderXDR -IncludeExtractedThreatIntel
        $res.AnalyticRules.Count | Should -Be 1
        $res.ExtractedIndicators.Count | Should -Be 1
        $res.ExtractedIndicators[0].IndicatorKind | Should -Be 'sha256'
    }

    It 'Converts defanged Threat Intel feeds to STIX 2.1 indicators' {
        $csvFile = Join-Path $script:ExamplesDir 'threat-intel/c2-feed.csv'
        $indicators = ConvertTo-DroverThreatIntel -Path $csvFile
        $indicators.Count | Should -Be 4
        ($indicators | Where-Object IndicatorKind -eq 'domain').RawValue | Should -Be 'evil-dropper.example.org'
    }

    It 'Builds an offline plan and executes Import-DroverBundle -WhatIf on the examples bundle' {
        $manifest = Join-Path $script:ExamplesDir 'drover.yaml'
        $plan = Get-DroverPlan -ManifestPath $manifest -Offline
        $plan.Validation.IsValid | Should -BeTrue
        $plan.CreateCount | Should -BeGreaterThan 5
        $plan.UploadCount | Should -Be 1

        $summary = Import-DroverBundle -ManifestPath $manifest -WhatIf
        $summary.DryRun | Should -BeTrue
        $summary.AllSucceeded | Should -BeTrue
        $summary.Results.Count | Should -BeGreaterThan 5
    }

    It 'Scaffolds a new Drover bundle repository' {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-scaffold-" + [guid]::NewGuid().ToString('N'))
        try {
            $scaffold = New-DroverBundleScaffold -Path $tempDir -Name 'test-soc'
            Test-Path $scaffold.ManifestPath | Should -BeTrue
            Test-Path (Join-Path $tempDir 'sigma') | Should -BeTrue
            Test-Path (Join-Path $tempDir 'yara') | Should -BeTrue
            Test-Path (Join-Path $tempDir 'threat-intel') | Should -BeTrue
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Discovers analytic YAML rules across multiple subfolders and adds them to drover.yaml' {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-discover-ps-" + [guid]::NewGuid().ToString('N'))
        try {
            $sub1 = Join-Path $tempDir 'detections/entra'
            $sub2 = Join-Path $tempDir 'detections/aws'
            New-Item -ItemType Directory -Path $sub1, $sub2 -Force | Out-Null
            Set-Content -Path (Join-Path $sub1 'r1.yaml') -Value "id: 11111111-2222-3333-4444-555555555501`nname: Entra Rule`nkind: Scheduled`nseverity: High`nquery: SigninLogs | take 1"
            Set-Content -Path (Join-Path $sub2 'r2.yaml') -Value "id: 11111111-2222-3333-4444-555555555502`nname: AWS Rule`nkind: Scheduled`nseverity: Medium`nquery: AWSCloudTrail | take 1"

            $dry = Find-DroverAnalyticRule -Path $tempDir -Add -WhatIf
            $dry.TotalRules | Should -Be 2
            $dry.ManifestWritten | Should -BeFalse
            Test-Path (Join-Path $tempDir 'drover.yaml') | Should -BeFalse

            $res = Find-DroverAnalyticRule -Path $tempDir -Add
            $res.ManifestWritten | Should -BeTrue
            $res.AddedEntries.Count | Should -Be 2

            $plan = Get-DroverPlan -ManifestPath (Join-Path $tempDir 'drover.yaml') -Offline
            $plan.CreateCount | Should -Be 2
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Keeps deployed automation rules when one lost its title, as its ID may come from there' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'untitled')).FullName } {
            param($Dir)
            $text = "order: 1`nactions:`n  - order: 1`n    actionType: ModifyProperties`n    severity: High`n"
            [System.IO.File]::WriteAllText("$Dir/a.yaml", $text)
            $b = Load-DroverBundle -Manifest @{ automationRules = @('./a.yaml') } -BaseDir $Dir
            "$($b.AutomationRules[0].DisplayName);$($b.UnresolvedContent -join ',')" | Should -Be 'a;AutomationRule'
            [System.IO.File]::WriteAllText("$Dir/a.yaml", "displayName: a`n$text")
            $b = Load-DroverBundle -Manifest @{ automationRules = @('./a.yaml') } -BaseDir $Dir
            "$($b.AutomationRules[0].DisplayName);$($b.UnresolvedContent -join ',')" | Should -Be 'a;'
        }
    }

    It 'Discovers a YAML file that holds several rules' {
        $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'several/r') -Force).FullName
        $rule = "name: One`nkind: Scheduled`nseverity: High`nquery: T`n"
        [System.IO.File]::WriteAllText("$dir/a.yaml", "$rule---`n$($rule.Replace('One', 'Two'))")
        [System.IO.File]::WriteAllText("$dir/b.yaml", "$rule---`n- a`n")
        # As in the CLI, tools keep copies in hidden folders
        New-Item -ItemType Directory -Path "$dir/.cache" | Out-Null; [System.IO.File]::WriteAllText("$dir/.cache/c.yaml", $rule)
        $found = Find-DroverAnalyticRule -Path (Split-Path $dir)
        $found.TotalRules | Should -Be 1
        $found.Folders[0].Rules[0].DisplayName | Should -Be 'One'
        @($found.SkippedFiles) -join ',' | Should -Be 'r/b.yaml'
    }

    It 'Exports JUnit XML, redacted HTML report, and handles Azure DevOps PR comment with -WhatIf' {
        $manifest = Join-Path $script:ExamplesDir 'drover.yaml'
        $junitPath = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-junit-" + [guid]::NewGuid().ToString('N') + '.xml')
        $htmlPath = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-report-" + [guid]::NewGuid().ToString('N') + '.html')
        try {
            $written = Export-DroverJUnitReport -ManifestPath $manifest -OutputPath $junitPath
            Test-Path $written | Should -BeTrue
            [xml]$xml = Get-Content $written -Raw
            [int]$xml.testsuites.testsuite.failures | Should -Be 0

            $htmlWritten = Export-DroverHtmlReport -ManifestPath $manifest -OutputPath $htmlPath -Offline -RedactThreatIntel
            Test-Path $htmlWritten | Should -BeTrue
            $htmlText = Get-Content $htmlWritten -Raw
            $htmlText | Should -Match 'Hallmark'
            $htmlText | Should -Match 'TLP Redacted'
            $htmlText | Should -Match 'contoso-sentinel-pack'

            $plan = Get-DroverPlan -ManifestPath $manifest -Offline
            $prMsg = $plan | Publish-DroverAdoPrComment -WhatIf
            $prMsg | Should -Match 'WhatIf'
        }
        finally {
            if (Test-Path $junitPath) { Remove-Item -Force $junitPath }
            if (Test-Path $htmlPath) { Remove-Item -Force $htmlPath }
        }
    }
}

Describe 'Drover Mock Sentinel Client Harness' {
    AfterEach {
        Disconnect-DroverSentinel
    }

    It 'Performs zero writes under -WhatIf when connected to a mock client' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        Set-DroverTestClient -Client $fake

        $rule = New-DroverAnalyticRule -DisplayName 'WhatIf Rule' -Query 'SecurityEvent | take 1'

        $res = $rule | Import-DroverAnalyticRule -WhatIf
        $res.Action | Should -Be 'WhatIf'
        $fake.WriteCalls.Count | Should -Be 0
    }

    It 'Streams mixed success/failure ErrorRecords and stops on -ErrorAction Stop' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        $fake.FailOnDisplayNames.Add('Bad Rule') | Out-Null
        Set-DroverTestClient -Client $fake

        $r1 = New-DroverAnalyticRule -DisplayName 'Good Rule 1' -Query 'SecurityEvent | take 1'
        $r2 = New-DroverAnalyticRule -DisplayName 'Bad Rule' -Query 'SecurityEvent | take 1'
        $r3 = New-DroverAnalyticRule -DisplayName 'Good Rule 2' -Query 'SecurityEvent | take 1'

        # Mixed success/failure with ErrorAction Continue streams ErrorRecord AND continues to r3
        $errs = $null
        $results = @($r1, $r2, $r3) | Import-DroverAnalyticRule -ErrorVariable errs -ErrorAction SilentlyContinue
        $results.Count | Should -Be 3
        @($results | Where-Object Succeeded).Count | Should -Be 2
        @($results | Where-Object { -not $_.Succeeded }).Count | Should -Be 1
        $errs.Count | Should -Be 1
        $errs[0].FullyQualifiedErrorId | Should -Match 'UpsertAnalyticRuleFailed'

        # With -ErrorAction Stop, execution halts on Bad Rule and never writes Good Rule 2
        $fake.WriteCalls.Clear()
        { @($r2, $r3) | Import-DroverAnalyticRule -ErrorAction Stop } | Should -Throw '*Simulated Sentinel API rejection*'
        $fake.WriteCalls | Should -Not -Contain 'AnalyticRule:Good Rule 2'
    }

    It 'Emits structured ErrorRecords for malformed pipeline items' {
        $errs = $null
        $malformed = New-DroverAnalyticRule -DisplayName '' -Query 'SecurityEvent | take 1'
        $malformed | Import-DroverAnalyticRule -WhatIf -ErrorVariable errs -ErrorAction SilentlyContinue
        $errs.Count | Should -Be 1
        $errs[0].FullyQualifiedErrorId | Should -Match 'MalformedAnalyticRule'

        $badObjErrs = $null
        'not-a-drover-object' | Test-DroverContent -ErrorVariable badObjErrs -ErrorAction SilentlyContinue | Out-Null
        $badObjErrs.Count | Should -Be 1
        $badObjErrs[0].FullyQualifiedErrorId | Should -Match 'UnsupportedContentType'
    }

    It 'Leaves -ErrorVariable empty when nothing went wrong' {
        # Windows PowerShell records Select-Object's early stop as an error unless -Wait is given
        $errs = $null
        New-DroverAnalyticRule -DisplayName 'Fine' -Query 'SecurityEvent | take 1' | Test-DroverContent -ErrorVariable errs | Out-Null
        @($errs).Count | Should -Be 0
        $source = Get-ChildItem -Path (Join-Path $script:RepoRoot 'module/Drover') -Recurse -Include '*.ps1', '*.psm1'
        @($source | Select-String -Pattern 'Select-Object[^|]*-First \d+\b(?! -Wait)').Count | Should -Be 0
    }

    It 'Reads a CSV watchlist header that has a line break in a quoted name' {
        $csv = Join-Path $TestDrive 'quoted-header.csv'
        [System.IO.File]::WriteAllText($csv, "`nHost,`"Owner`nteam`"`nsrv1,blue`nsrv2,red`n")
        InModuleScope Drover -Parameters @{ csv = $csv } {
            $list = Load-DroverWatchlistFromFile @{ alias = 'hosts'; displayName = 'Hosts'; itemsSearchKey = 'Host' } $csv
            $list.Items.Count | Should -Be 2
            @($list.Items[0].Keys) | Should -Be @('Host', "Owner`nteam")
            $list.Items[1]['Host'] | Should -Be 'srv2'
        }
    }

    It 'Refuses mismatched manifest workspace unless -ForceTarget is specified' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-connected' -ResourceGroupName 'rg-connected' -WorkspaceName 'ws-connected'
        Set-DroverTestClient -Client $fake

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-mismatch-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        $manifestPath = Join-Path $tempDir 'drover.yaml'
        @"
apiVersion: drover/v1
name: mismatch-test
workspace:
  subscriptionId: sub-other
  resourceGroupName: rg-other
  workspaceName: ws-other
"@ | Set-Content -Path $manifestPath -Encoding ascii

        try {
            { Import-DroverBundle -ManifestPath $manifestPath -WhatIf } | Should -Throw '*Target mismatch*'

            $forced = Import-DroverBundle -ManifestPath $manifestPath -ForceTarget -WhatIf
            $forced.DryRun | Should -BeTrue
            $fake.WriteCalls.Count | Should -Be 0
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Isolates DroverSession per PowerShell Runspace safely under parallel execution' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
        $manifestPath = $script:ModuleManifest
        $workspaces = @('ws-alpha', 'ws-beta', 'ws-gamma')
        $observed = $workspaces | ForEach-Object -ThrottleLimit 3 -Parallel {
            Import-Module $using:manifestPath -Force
            Connect-DroverSentinel -SubscriptionId 'sub-par' -ResourceGroupName 'rg-par' -WorkspaceName $_ -AccessToken "tok-$_" | Out-Null
            Start-Sleep -Milliseconds 30
            $ctx = Get-DroverContext
            Disconnect-DroverSentinel
            $ctx.WorkspaceName
        }

        ($observed | Sort-Object) | Should -Be @('ws-alpha', 'ws-beta', 'ws-gamma')
    }

    It 'Imports ARM template analytic rules, recursive globs, -Enable override, and multi-example KQL hunting queries' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        Set-DroverTestClient -Client $fake

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-aad-ps-" + [guid]::NewGuid().ToString('N'))
        $fwDir = Join-Path $tempDir 'frameworks/artex/sentinel/analytics'
        New-Item -ItemType Directory -Path $fwDir -Force | Out-Null

        $yamlPath = Join-Path $fwDir 'artex-shell.yaml'
        @"
id: 7638a76d-d1fc-59e0-b917-31c87e9421a1
name: ARTEX agent shell test
description: Detects ARTEX shell.
severity: High
queryFrequency: 1h
queryPeriod: 1h
triggerOperator: gt
triggerThreshold: 0
tactics:
  - Execution
relevantTechniques:
  - T1059.004
query: |
  DeviceProcessEvents | where FolderPath contains "/artex-exec-"
version: 1.0.0
kind: Scheduled
"@ | Set-Content -Path $yamlPath -Encoding ascii

        $armPath = Join-Path $tempDir 'artex.json'
        @'
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "workspace": { "type": "string" },
    "enableRules": { "type": "bool", "defaultValue": false }
  },
  "resources": [
    {
      "type": "Microsoft.SecurityInsights/alertRules",
      "apiVersion": "2024-03-01",
      "name": "255cc5dc-0859-568e-bf73-22a5cf2b5c26",
      "kind": "Scheduled",
      "properties": {
        "displayName": "ARTEX user agent ARM",
        "description": "Detects ARTEX user agent.",
        "severity": "High",
        "enabled": "[parameters('enableRules')]",
        "query": "SigninLogs | where UserAgent contains \"artex\"",
        "queryFrequency": "PT1H",
        "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "tactics": ["Reconnaissance"],
        "techniques": ["T1595"]
      }
    },
    {
      "type": "Microsoft.OperationalInsights/workspaces/savedSearches",
      "apiVersion": "2020-08-01",
      "name": "[concat(parameters('workspace'), '/61e4719c-845e-5608-a9e7-7cc538da360b')]",
      "properties": {
        "category": "Hunting Queries",
        "displayName": "Indicator sweep (artex)",
        "query": "SigninLogs | take 5",
        "version": 2,
        "tags": [
          { "name": "description", "value": "Sweep for ARTEX indicators" }
        ]
      }
    }
  ]
}
'@ | Set-Content -Path $armPath -Encoding ascii

        $multiKqlPath = Join-Path $tempDir 'multi-hunt.kql'
        @"
// Multi-query hunt
// ATT&CK: T1595

// Example: First block
SigninLogs | take 1

// Example: Second block
AuditLogs | take 1
"@ | Set-Content -Path $multiKqlPath -Encoding ascii

        try {
            # Recursive glob import via PowerShell
            $globRes = Import-DroverAnalyticRule -Path (Join-Path $tempDir 'frameworks/*/sentinel/analytics/*.yaml')
            $globRes.Succeeded | Should -BeTrue
            ($fake.AnalyticRules | Where-Object Id -eq '7638a76d-d1fc-59e0-b917-31c87e9421a1').Enabled | Should -BeTrue

            # Pipeline Get-ChildItem -> Import-DroverAnalyticRule with -Disable
            $pipeRes = Get-ChildItem -Path $fwDir -Filter '*.yaml' | Import-DroverAnalyticRule -Disable
            $pipeRes.Succeeded | Should -BeTrue
            ($fake.AnalyticRules | Where-Object Id -eq '7638a76d-d1fc-59e0-b917-31c87e9421a1').Enabled | Should -BeFalse

            # ARM JSON import respects defaultValue=false, then -Enable flips to true
            $armRes = Import-DroverAnalyticRule -Path $armPath
            $armRes.Succeeded | Should -BeTrue
            ($fake.AnalyticRules | Where-Object Id -eq '255cc5dc-0859-568e-bf73-22a5cf2b5c26').Enabled | Should -BeFalse

            $armEnableRes = Import-DroverAnalyticRule -Path $armPath -Enable
            $armEnableRes.Succeeded | Should -BeTrue
            ($fake.AnalyticRules | Where-Object Id -eq '255cc5dc-0859-568e-bf73-22a5cf2b5c26').Enabled | Should -BeTrue

            # ARM JSON + multi-example .kql hunting queries import cleanly
            $huntArmRes = Import-DroverHuntingQuery -Path $armPath
            $huntArmRes.Succeeded | Should -BeTrue
            ($fake.HuntingQueries | Where-Object Id -eq '61e4719c-845e-5608-a9e7-7cc538da360b').DisplayName | Should -Be 'Indicator sweep (artex)'

            $huntMultiRes = Import-DroverHuntingQuery -Path $multiKqlPath
            $huntMultiRes.Count | Should -Be 2
            @($huntMultiRes | Where-Object Succeeded).Count | Should -Be 2
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Pulls existing enabled analytic rules and skips over them with -SkipExistingEnabled' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        $fake.AnalyticRules.Add((New-DroverAnalyticRule -Id '11111111-1111-1111-1111-111111111111' -DisplayName 'Prod Enabled Rule' -Severity 'High' -Enabled $true -Query 'SecurityEvent | take 1'))
        $fake.AnalyticRules.Add((New-DroverAnalyticRule -Id '22222222-2222-2222-2222-222222222222' -DisplayName 'Prod Disabled Rule' -Severity 'Low' -Enabled $false -Query 'SecurityEvent | take 2'))
        Set-DroverTestClient -Client $fake

        # 1. Get-DroverAnalyticRule -EnabledOnly pulls only enabled rules
        $enabledRules = @(Get-DroverAnalyticRule -EnabledOnly)
        $enabledRules.Count | Should -Be 1
        $enabledRules[0].DisplayName | Should -Be 'Prod Enabled Rule'

        # 2. Export-DroverBundle -EnabledOnly -AnalyticRulesOnly exports only enabled rules
        $exportDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-ps-export-" + [guid]::NewGuid().ToString('N'))
        try {
            $manifest = Export-DroverBundle -OutputDirectory $exportDir -EnabledOnly -AnalyticRulesOnly
            Test-Path $manifest | Should -BeTrue
            @(Get-ChildItem (Join-Path $exportDir 'analytic-rules') -Filter '*.yaml').Count | Should -Be 1
        }
        finally {
            if (Test-Path $exportDir) { Remove-Item -Recurse -Force $exportDir }
        }

        # 3. Import-DroverAnalyticRule -SkipExistingEnabled skips enabled rules, updates disabled, creates new
        $incoming = @(
            New-DroverAnalyticRule -Id '11111111-1111-1111-1111-111111111111' -DisplayName 'Prod Enabled Rule' -Severity 'Low' -Enabled $false -Query 'SigninLogs | take 1'
            New-DroverAnalyticRule -Id '22222222-2222-2222-2222-222222222222' -DisplayName 'Prod Disabled Rule' -Severity 'Medium' -Enabled $true -Query 'SecurityEvent | take 2'
            New-DroverAnalyticRule -Id '33333333-3333-3333-3333-333333333333' -DisplayName 'New Rule' -Severity 'High' -Enabled $true -Query 'SigninLogs | take 3'
        )
        $res = $incoming | Import-DroverAnalyticRule -SkipExistingEnabled
        ($res | Where-Object ResourceId -eq '11111111-1111-1111-1111-111111111111').Action | Should -Be 'Skipped'
        ($res | Where-Object ResourceId -eq '22222222-2222-2222-2222-222222222222').Action | Should -Be 'Upserted'
        ($res | Where-Object ResourceId -eq '33333333-3333-3333-3333-333333333333').Action | Should -Be 'Upserted'
        ($fake.AnalyticRules | Where-Object Id -eq '11111111-1111-1111-1111-111111111111').Enabled | Should -BeTrue
        ($fake.AnalyticRules | Where-Object Id -eq '11111111-1111-1111-1111-111111111111').Severity | Should -Be 'High'
    }

    It 'Supports backup/restore, drift detection, coverage, FP catalog, and pure PowerShell CLI without .NET build' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        $fake.AnalyticRules.Add((New-DroverAnalyticRule -Id '44444444-4444-4444-4444-444444444444' -DisplayName 'Backup Test Rule' -Severity 'High' -Enabled $true -Query 'SigninLogs | take 1' -Techniques @('T1078')))
        Set-DroverTestClient -Client $fake

        $zipPath = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-bk-" + [guid]::NewGuid().ToString('N') + '.zip')
        try {
            $bm = Backup-DroverWorkspace -OutputPath $zipPath
            Test-Path $zipPath | Should -BeTrue
            $bm.Counts['alertRules'] | Should -Be 1

            $restoreDry = @(Restore-DroverWorkspace -Path $zipPath -Overwrite -WhatIf)
            $restoreDry.Count | Should -BeGreaterThan 0
            $restoreDry[0].Action | Should -Be 'WouldRestore'

            $cov = Export-DroverCoverage
            ($cov | Where-Object TechniqueId -eq 'T1078').RuleCount | Should -Be 1

            $fp = @(Get-DroverFalsePositiveFix)
            $fp.Count | Should -BeGreaterThan 0

            $cliOut = & (Join-Path $script:RepoRoot 'drover.ps1') validate (Join-Path $script:ExamplesDir 'drover.yaml') --json
            $LASTEXITCODE | Should -Be 0
            (($cliOut -join "`n") | ConvertFrom-Json).IsValid | Should -BeTrue
        }
        finally {
            if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
        }
    }

    It 'Recursively searches all child directories for YAML via directory path, *.yaml wildcard, and piped DirectoryInfo' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        Set-DroverTestClient -Client $fake

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-recurse-ps-" + [guid]::NewGuid().ToString('N'))
        $deepDir = Join-Path $tempDir 'solutions/entra/tier1/tier2'
        $sibDir  = Join-Path $tempDir 'solutions/endpoint'
        $gitDir  = Join-Path $tempDir '.git/hooks'
        New-Item -ItemType Directory -Path $deepDir, $sibDir, $gitDir -Force | Out-Null

        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText((Join-Path $tempDir 'top-rule.yaml'), "id: 10000000-0000-0000-0000-000000000001`nname: Top Level Rule`nkind: Scheduled`nseverity: Low`nquery: SigninLogs | take 1`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $deepDir 'deep-rule.yaml'), @"
id: 10000000-0000-0000-0000-000000000002
name: Deep Child Rule
description: Multi-line plain description
  spanning a second line
kind: Scheduled
severity: High
query: |2
  SecurityEvent
  | where EventID == 4625
entityMappings:
"@, $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $sibDir 'sibling-rule.yml'), "id: 10000000-0000-0000-0000-000000000003`nname: Sibling YML Rule`ndescription: 'Single quoted`n  multi-line description'`nkind: Scheduled`nseverity: Medium`nquery: |`n  DeviceProcessEvents`n  `t| take 5`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $gitDir 'ignored.yaml'), "id: 10000000-0000-0000-0000-000000000099`nname: Git Ignored Rule`nkind: Scheduled`nseverity: High`nquery: SigninLogs | take 1`n", $utf8NoBom)

        try {
            # 1. Directory path searches all nested child directories recursively (.yaml and .yml) and ignores .git
            $dirRes = Import-DroverAnalyticRule -Path $tempDir
            $dirRes.Count | Should -Be 3
            @($dirRes | Where-Object Succeeded).Count | Should -Be 3
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Contain 'Top Level Rule'
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Contain 'Deep Child Rule'
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Contain 'Sibling YML Rule'
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Not -Contain 'Git Ignored Rule'
            # Null entityMappings must not produce a [null] entry
            ($fake.AnalyticRules | Where-Object Id -eq '10000000-0000-0000-0000-000000000002').EntityMappings.Count | Should -Be 0

            # 2. Filename wildcard (*.yaml) also searches all child directories recursively
            $fake.AnalyticRules.Clear()
            $wcRes = Import-DroverAnalyticRule -Path (Join-Path $tempDir '*.yaml')
            $wcRes.Count | Should -Be 2
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Contain 'Top Level Rule'
            ($fake.AnalyticRules | ForEach-Object { $_.DisplayName }) | Should -Contain 'Deep Child Rule'

            # 3. Opt-out -Recurse:$false restricts to top-level directory only
            $fake.AnalyticRules.Clear()
            $topRes = @(Import-DroverAnalyticRule -Path $tempDir -Recurse:$false)
            $topRes.Count | Should -Be 1
            $fake.AnalyticRules[0].DisplayName | Should -Be 'Top Level Rule'

            # 4. Piping DirectoryInfo and mixed Get-ChildItem output searches child directories recursively
            $fake.AnalyticRules.Clear()
            $pipeDirRes = Get-Item -LiteralPath $tempDir | Import-DroverAnalyticRule
            $pipeDirRes.Count | Should -Be 3
            @($pipeDirRes | Where-Object Succeeded).Count | Should -Be 3

            $fake.AnalyticRules.Clear()
            $pipeMixedRes = Get-ChildItem -LiteralPath $tempDir | Import-DroverAnalyticRule
            $pipeMixedRes.Count | Should -Be 3
            @($pipeMixedRes | Where-Object Succeeded).Count | Should -Be 3
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Reports clear technical error messages for unimportable YAML files while continuing to import valid rules' {
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        Set-DroverTestClient -Client $fake

        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-yaml-errors-" + [guid]::NewGuid().ToString('N'))
        $goodDir = Join-Path $tempDir 'good/nested'
        $badDir  = Join-Path $tempDir 'bad/nested'
        New-Item -ItemType Directory -Path $goodDir, $badDir -Force | Out-Null

        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText((Join-Path $goodDir 'valid-multi.yaml'), "---`nid: 20000000-0000-0000-0000-000000000001`nname: Valid Rule One`nkind: Scheduled`nseverity: High`nquery: SigninLogs | take 1`n---`nid: 20000000-0000-0000-0000-000000000002`nname: Valid Rule Two`nkind: NRT`nseverity: Medium`nquery: SecurityEvent | where EventID == 4688`n", $utf8NoBom)

        [System.IO.File]::WriteAllText((Join-Path $badDir '01-empty.yaml'), "# comment only`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '02-list.yaml'), "- one`n- two`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '03-tab.yaml'), "name: Tab Error`nseverity: High`ntactics:`n`t- Execution`nquery: SigninLogs | take 1`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '04-quote.yaml'), "name: Unclosed Quote`ndescription: 'missing end quote`nseverity: High`nquery: SigninLogs | take 1`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '05-sigma.yaml'), "title: Sigma Rule`nlogsource:`n  product: windows`ndetection:`n  selection:`n    EventID: 4688`n  condition: selection`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '06-manifest.yaml'), "apiVersion: drover/v1`nname: bundle`nanalyticRules:`n  - ./rules`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '07-pipeline.yml'), "trigger:`n  - main`nstages:`n  - stage: Build`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '08-retired.yaml'), "id: 20000000-0000-0000-0000-000000000008`nname: Retired Stub`nstatus: Retired`nkind: Scheduled`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '09-schema.yaml'), "name: Schema Broken`nkind: Scheduled`nseverity: BogusSev`nqueryFrequency: 4h`nqueryPeriod: 1h`ntriggerThreshold: nope`nquery: SecurityEvent | where (EventID == 1`n", $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $badDir '10-template.yaml'), "name: Template Kind`nkind: AlertRuleTemplate`nseverity: High`nquery: SecurityEvent | take 1`n", $utf8NoBom)

        try {
            $errs = $null
            $results = Import-DroverAnalyticRule -Path $tempDir -ErrorVariable errs -ErrorAction SilentlyContinue
            $succeeded = @($results | Where-Object Succeeded)
            $failed    = @($results | Where-Object { -not $_.Succeeded })

            # Both rules from the multi-document valid YAML imported cleanly
            $succeeded.Count | Should -Be 2
            $fake.AnalyticRules.Count | Should -Be 2

            # Exactly 10 failed files and 10 clean 1-to-1 ErrorRecords
            $failed.Count | Should -Be 10
            $errs.Count | Should -Be 10

            ($failed | Where-Object { $_.SourcePath -like '*01-empty.yaml' }).Message | Should -Match 'DR-YAML-002'
            ($failed | Where-Object { $_.SourcePath -like '*02-list.yaml' }).Message | Should -Match 'DR-YAML-003'
            ($failed | Where-Object { $_.SourcePath -like '*03-tab.yaml' }).Message | Should -Match 'DR-YAML-001.*line 4.*tab'
            ($failed | Where-Object { $_.SourcePath -like '*04-quote.yaml' }).Message | Should -Match 'DR-YAML-001.*line 2.*unterminated single-quoted'
            ($failed | Where-Object { $_.SourcePath -like '*05-sigma.yaml' }).Message | Should -Match 'DR-YAML-011.*ConvertFrom-SigmaRule'
            ($failed | Where-Object { $_.SourcePath -like '*06-manifest.yaml' }).Message | Should -Match 'DR-YAML-010.*Import-DroverBundle'
            ($failed | Where-Object { $_.SourcePath -like '*07-pipeline.yml' }).Message | Should -Match 'DR-YAML-015'
            ($failed | Where-Object { $_.SourcePath -like '*08-retired.yaml' }).Message | Should -Match 'DR-AR-004.*Retired'
            $schemaMsg = ($failed | Where-Object { $_.SourcePath -like '*09-schema.yaml' }).Message
            $schemaMsg | Should -Match 'DR-AR-023'
            $schemaMsg | Should -Match 'DR-AR-003'
            $schemaMsg | Should -Match 'DR-AR-013'
            $schemaMsg | Should -Match 'DR-KQL-002'
            ($failed | Where-Object { $_.SourcePath -like '*10-template.yaml' }).Message | Should -Match 'DR-AR-021.*AlertRuleTemplate'

            # Missing path emits explicit PathNotFound error
            $missErrs = $null
            $missRes = Import-DroverAnalyticRule -Path (Join-Path $tempDir 'does-not-exist') -WhatIf -ErrorVariable missErrs -ErrorAction SilentlyContinue
            $missRes.Succeeded | Should -BeFalse
            $missErrs.Count | Should -Be 1
            $missErrs[0].FullyQualifiedErrorId | Should -Match 'PathNotFound'
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Builds flat groupBy* string arrays in the analytic rule payload (no nested arrays)' {
        InModuleScope Drover {
            $gc = [PSCustomObject]@{
                Enabled = $true; ReopenClosedIncident = $false; LookbackDuration = 'PT5H'; MatchingMethod = 'Selected'
                GroupByEntities = @('Host', 'Account'); GroupByAlertDetails = @(); GroupByCustomDetails = @('Src')
            }
            $rule = New-DroverAnalyticRuleObject -Id 'r1' -DisplayName 'r1' -Query 'T' `
                -IncidentConfiguration ([PSCustomObject]@{ CreateIncident = $true; GroupingConfiguration = $gc })
            $json = (Build-DroverAnalyticRulePayload $rule) | ConvertTo-Json -Depth 20 -Compress
            $json | Should -Match '"groupByEntities":\["Host","Account"\]'
            $json | Should -Match '"groupByAlertDetails":\[\]'
            $json | Should -Match '"groupByCustomDetails":\["Src"\]'

            $default = (Build-DroverAnalyticRulePayload (New-DroverAnalyticRuleObject -Id 'r2' -DisplayName 'r2' -Query 'T')) | ConvertTo-Json -Depth 20 -Compress
            $default | Should -Match '"groupByEntities":\[\]'
            $default | Should -Not -Match '\[\['
        }
    }

    It 'Preserves single-item entityMappings/fieldMappings, flat automation arrays, and FP catalog entries' {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-dictlist-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

        $yamlRulePath = Join-Path $tempDir 'single-entity.yaml'
        [System.IO.File]::WriteAllText($yamlRulePath, @"
id: 30000000-0000-0000-0000-000000000001
name: Single Entity Mapping Rule
kind: Scheduled
severity: High
queryFrequency: PT1H
queryPeriod: PT1H
triggerOperator: GreaterThan
triggerThreshold: 0
query: |
  SigninLogs | project UserPrincipalName
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
"@, $utf8NoBom)

        $armRulePath = Join-Path $tempDir 'arm-single-entity.json'
        [System.IO.File]::WriteAllText($armRulePath, @'
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
      "apiVersion": "2024-03-01",
      "name": "30000000-0000-0000-0000-000000000002",
      "kind": "Scheduled",
      "properties": {
        "displayName": "ARM Single Entity Rule",
        "severity": "Medium",
        "enabled": true,
        "query": "SigninLogs | project UserPrincipalName",
        "queryFrequency": "PT1H",
        "queryPeriod": "PT1H",
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "entityMappings": [
          {
            "entityType": "Account",
            "fieldMappings": [
              { "identifier": "FullName", "columnName": "UserPrincipalName" }
            ]
          }
        ]
      }
    }
  ]
}
'@, $utf8NoBom)

        try {
            $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
            Set-DroverTestClient -Client $fake

            $res = Import-DroverAnalyticRule -Path $tempDir
            $res.Count | Should -Be 2
            (@($res | Where-Object Succeeded)).Count | Should -Be 2
            $fake.AnalyticRules.Count | Should -Be 2

            foreach ($r in $fake.AnalyticRules) {
                $r.EntityMappings.Count | Should -Be 1
                $r.EntityMappings[0]['entityType'] | Should -Be 'Account'
                $val = $r | Test-DroverContent
                $val.IsValid | Should -BeTrue
                $val.ErrorCount | Should -Be 0
            }

            InModuleScope Drover -Parameters @{ ExamplesDir = $script:ExamplesDir } {
                param($ExamplesDir)
                $autoFile = Get-ChildItem -LiteralPath (Join-Path $ExamplesDir 'automation-rules') -File | Select-Object -First 1
                $auto = Load-DroverAutomationRuleFromFile -FilePath $autoFile.FullName
                $auto.Conditions.Count | Should -BeGreaterThan 0
                ($auto.Conditions[0] -is [System.Collections.IDictionary]) | Should -BeTrue
                $auto.Actions.Count | Should -BeGreaterThan 0
                ($auto.Actions[0] -is [System.Collections.IDictionary]) | Should -BeTrue

                $fpEntries = Load-DroverFpCatalog
                $fpEntries.Count | Should -BeGreaterThan 0
                $fpEntries[0].Id | Should -Not -BeNullOrEmpty
                $fpEntries[0].Rule | Should -Not -BeNullOrEmpty
            }
        }
        finally {
            if (Test-Path $tempDir) { Remove-Item -Recurse -Force $tempDir }
        }
    }

    It 'Validates watchlist search key blanks/duplicates and STIX 2.1 indicator values in PowerShell' {
        InModuleScope Drover {
            $bundle = [PSCustomObject]@{
                Name = 'val-test'
                AnalyticRules = @()
                HuntingQueries = @()
                ThreatIntelIndicators = @(
                    [PSCustomObject]@{ Name = 'BadIp'; Pattern = "[ipv4-addr:value = '999.1.1.1']"; PatternType = 'stix'; Confidence = 80; SourcePath = 'ti.csv' }
                    [PSCustomObject]@{ Name = 'BadHash'; Pattern = "[file:hashes.'SHA-256' = 'short']"; PatternType = 'yara'; Confidence = 80; SourcePath = 'ti.csv' }
                )
                Watchlists = @(
                    [PSCustomObject]@{
                        Alias = 'vip_users'
                        ItemsSearchKey = 'UserPrincipalName'
                        SourcePath = 'vip.csv'
                        Items = @(
                            @{ UserPrincipalName = 'a@contoso.com' }
                            @{ UserPrincipalName = 'A@contoso.com' }
                            @{ UserPrincipalName = '' }
                        )
                    }
                )
                AutomationRules = @(
                    [PSCustomObject]@{ DisplayName = 'NoActions'; Order = 1; TriggersOn = 'Invalid'; TriggersWhen = 'Created'; Actions = @(); SourcePath = 'auto.yaml' }
                )
                Parsers = @()
                LoadWarnings = @()
            }
            $rep = Invoke-DroverValidateBundle -Bundle $bundle
            $rep.IsValid | Should -BeFalse
            $codes = @($rep.Issues | ForEach-Object { $_.Code })
            $codes | Should -Contain 'DR-TI-004'
            $codes | Should -Contain 'DR-TI-008'
            $codes | Should -Contain 'DR-WL-005'
            $codes | Should -Contain 'DR-WL-006'
            $codes | Should -Contain 'DR-AU-003'
            $codes | Should -Contain 'DR-AU-004'
        }
    }

    It 'Reads Azure DevOps task inputs strictly and hides threat intelligence in everything it publishes' {
        $run = Join-Path $script:RepoRoot 'azure-devops-extension/tasks/DroverSentinelV1/run.ps1'
        $dir = Join-Path $TestDrive 'ado'
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'feed.csv') -Value "indicator,type,confidence,valid_until,tlp`nsecret-ioc.example,domain,50,2020-01-01,TLP:RED"
        Set-Content -LiteralPath (Join-Path $dir 'drover.yaml') -Value "version: 1`nname: b`nthreatIntel:`n  - path: feed.csv`n    source: feed"
        $task = {
            param([hashtable]$Inputs)
            $ErrorActionPreference = 'Continue' # Windows PowerShell stops on a program's error output otherwise
            $old = @{}
            $all = @{ INPUT_MANIFESTPATH = (Join-Path $dir 'drover.yaml'); INPUT_JUNITREPORTPATH = (Join-Path $dir 'junit.xml'); INPUT_HTMLREPORTPATH = (Join-Path $dir 'r.html'); AGENT_TEMPDIRECTORY = $dir; BUILD_SOURCESDIRECTORY = $script:RepoRoot }
            foreach ($k in $Inputs.Keys) { $all["INPUT_$($k.ToUpperInvariant())"] = $Inputs[$k] }
            foreach ($k in $all.Keys) { $old[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $all[$k]) }
            try { (& pwsh -NoProfile -File $run 2>&1 | ForEach-Object { [string]$_ }) -join "`n" } finally { foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) } }
        }
        & $task @{ command = 'apply'; dryRun = '$(dryRun)' } | Should -Match "Input 'dryrun' is '\$\(dryRun\)'"
        & $task @{ command = 'apply'; dryRun = 'ture' } | Should -Match "Invalid value 'ture' for input 'dryRun'"
        & $task @{ command = 'apply'; targetsFile = 'fleet.yaml' } | Should -Match "'targetsFile' needs the Drover CLI"
        & $task @{ command = 'exchange-block-domains'; prune = 'true' } | Should -Match "'prune' needs the Drover CLI for command 'exchange-block-domains'"
        & $task @{ command = 'import-ti'; syncRevocations = 'true' } | Should -Match "'syncRevocations' needs the Drover CLI for command 'import-ti'"

        $shown = & $task @{ command = 'plan' }
        $files = @('drover-plan-summary.md', 'junit.xml', 'r.html' | ForEach-Object { [System.IO.File]::ReadAllText((Join-Path $dir $_)) }) -join "`n"
        $files | Should -Match 'DR-TI-002|REDACTED'
        "$shown`n$files" | Should -Not -Match 'secret-ioc'
        (& $task @{ command = 'plan'; redactThreatIntel = 'false' }) + [System.IO.File]::ReadAllText((Join-Path $dir 'drover-plan-summary.md')) | Should -Match 'secret-ioc'
    }

    It 'Reads every page of a list or fails' {
        InModuleScope Drover {
            $client = @{ Target = [PSCustomObject]@{ ManagementEndpoint = 'https://management.azure.com' } }
            $script:Pages = 0; $script:Last = 250
            Mock Invoke-DroverHttp { $script:Pages++; $n = $script:Pages; $r = @{ value = @(@{ n = $n }) }; if ($n -lt $script:Last) { $r['nextLink'] = "https://management.azure.com/x?p=$n" }; $r }
            (Invoke-DroverArmPagedList -Client $client -Url 'https://management.azure.com/x').Count | Should -Be 250
            $script:Pages = 0; $script:Last = [int]::MaxValue
            { Invoke-DroverArmPagedList -Client $client -Url 'https://management.azure.com/x' } | Should -Throw '*could not be read in full*'
            $script:Pages | Should -Be 1000
            foreach ($empty in 1, 2) {
                $script:Pages = 0; $script:Empty = $empty
                Mock Invoke-DroverHttp { $script:Pages++; if ($script:Pages -ne $script:Empty) { @{ value = @(); nextLink = "https://management.azure.com/x?p=$($script:Pages)" } } }
                { Invoke-DroverArmPagedList -Client $client -Url 'https://management.azure.com/x' } | Should -Throw "*page $empty came back empty*"
            }
            Mock Invoke-DroverHttp { @{ value = @(@{ n = 1 }); nextLink = 'https://management.azure.com/x' } }
            { Invoke-DroverArmPagedList -Client $client -Url 'https://management.azure.com/x' } | Should -Throw '*already read*'

            # Only a list that does not exist is empty without an answer
            $rest = @{ Kind = 'Rest'; Target = (New-DroverMockClient -WorkspaceName 'ws-list').Target }
            $list = { @(Invoke-DroverClient -Client $rest -Action 'ListArmCollection' -Payload @{ Path = '/x'; ApiVersion = '1' }) }
            Mock Invoke-DroverHttp { }
            @(& $list).Count | Should -Be 0
            Mock Invoke-DroverHttp { $StatusMeta['Code'] = 200 }
            { & $list } | Should -Throw '*page 1 came back empty*'
            Mock Invoke-DroverHttp { $StatusMeta['Code'] = 200; @{ value = @(@{ n = 1 }) } }
            @(& $list).Count | Should -Be 1
        }
    }

    It 'Does not take part of the Exchange block list, or no answer, for all of it' {
        InModuleScope Drover {
            $before = $script:DroverExchangeSession.TenantId
            try {
                $script:DroverExchangeSession.TenantId = 'contoso.onmicrosoft.com'
                $list = { @(Invoke-DroverExchangeCmdlet -CmdletName 'Get-TenantAllowBlockListItems') }
                Mock Invoke-DroverExchangeHttp { }
                { & $list } | Should -Throw '*page 1 came back empty*'
                { Invoke-DroverExchangeCmdlet -CmdletName 'Remove-TenantAllowBlockListItems' } | Should -Not -Throw -Because 'a change may be answered with nothing'
                Mock Invoke-DroverExchangeHttp { [PSCustomObject]@{ value = @() } }
                @(& $list).Count | Should -Be 0
                Mock Invoke-DroverExchangeHttp { [PSCustomObject]@{ value = @('a'); '@odata.nextLink' = 'https://outlook.office365.com/next' } }
                { & $list } | Should -Throw '*already read*'
            }
            finally { $script:DroverExchangeSession.TenantId = $before }
        }
    }

    It 'Does not use part of a query result' {
        InModuleScope Drover {
            $client = @{ Kind = 'Rest'; Target = (New-DroverMockClient -WorkspaceName 'ws-partial').Target }; $client.Target.WorkspaceId = 'w'
            $script:Answer = @{ tables = @(@{ columns = @(@{ name = 'n' }); rows = @(, @(1)) }) }
            Mock Invoke-DroverHttp { $script:Answer }
            $one = Invoke-DroverClient -Client $client -Action 'QueryLogs' -Payload @{ Kql = 'T' }
            @($one.Rows).Count | Should -Be 1
            $one.Rows[0].n | Should -Be 1 -Because 'a result with one column is read too'
            $script:Answer['error'] = @{ code = 'PartialError'; message = 'There were some errors.'; details = @(@{ code = 'EngineError'; message = 'Went wrong.'; innererror = @{ code = '-1'; message = 'The results exceed the set limit.' } }) }
            { Invoke-DroverClient -Client $client -Action 'QueryLogs' -Payload @{ Kql = 'T' } } | Should -Throw '*only part of the result*exceed the set limit*'
            (Invoke-DroverClient -Client $client -Action 'TestQuery' -Payload @{ Kql = 'T' }).Succeeded | Should -BeTrue -Because 'a query that is only tested has run'
            Get-DroverInnermostError @{ message = 'The reason.'; innererror = @{ code = '-1' } } | Should -Be 'The reason.' -Because 'a level without a message does not hide the one above it'
            foreach ($odd in 'broken', @{ code = 'PartialError' }) {
                $script:Answer['error'] = $odd
                { Invoke-DroverClient -Client $client -Action 'QueryLogs' -Payload @{ Kql = 'T' } } | Should -Throw '*only part of the result, so it was not used.'
            }
            $script:Answer = $null
            $sent = @(Parse-DroverThreatIntel -Content '203.0.113.7' -Format 'Txt')
            Invoke-DroverClient -Client $client -Action 'UploadThreatIntel' -Payload @{ Indicators = $sent; SourceSystem = 'x' } | Should -Be 1 -Because 'an upload that is accepted may get an empty answer'
            @((Invoke-DroverClient -Client $client -Action 'QueryLogs' -Payload @{ Kql = 'T' }).Rows).Count | Should -Be 0 -Because 'a workspace without data gives an empty answer'
        }
    }

    It 'Retries a request that timed out, and says why a long operation failed' {
        InModuleScope Drover {
            if (-not ('DroverTestHandler' -as [type])) {
                Add-Type -ReferencedAssemblies 'System.Net.Http', 'System.Net.Primitives' -TypeDefinition @'
using System; using System.Net; using System.Net.Http; using System.Threading; using System.Threading.Tasks;
public class DroverTestHandler : HttpMessageHandler {
    public int Calls; public Func<int, HttpRequestMessage, HttpResponseMessage> Reply;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken c) {
        Calls++; if (Calls == 1) { var t = new TaskCompletionSource<HttpResponseMessage>(); t.SetCanceled(); return t.Task; }
        if (r.Method == HttpMethod.Post) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("{\"error\":{\"code\":\"BadArgumentError\",\"message\":\"invalid properties\",\"innererror\":{\"message\":\"A semantic error.\",\"innererror\":{\"message\":\"no column Nope\"}}}}") });
        if (r.Method == HttpMethod.Put) { var a = new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("") }; a.Headers.TryAddWithoutValidation("Azure-AsyncOperation", "https://management.azure.com/op"); return Task.FromResult(a); }
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"status\":\"Failed\",\"error\":{\"code\":\"DeploymentFailed\",\"message\":\"outer\",\"details\":[{\"code\":\"BadThing\",\"message\":\"the real reason\"}]}}") });
    }
}
'@
            }
            Mock Get-DroverAccessToken { 'tok' }
            Mock Start-Sleep { }
            $handler = [DroverTestHandler]::new()
            $live = @{ Target = [PSCustomObject]@{ ManagementEndpoint = 'https://management.azure.com' }; TokenCache = @{}; HttpClient = [System.Net.Http.HttpClient]::new($handler); ArmLimiter = $null; TiLimiter = $null }
            { Invoke-DroverHttp -Client $live -Method 'PUT' -Url 'https://management.azure.com/thing' -Body @{ a = 1 } } | Should -Throw "*ended with status 'Failed'*DeploymentFailed*the real reason*"
            # The first call timed out and was sent again
            $handler.Calls | Should -Be 3
            { Invoke-DroverHttp -Client $live -Method 'POST' -Url 'https://management.azure.com/thing' -Body @{ a = 1 } } | Should -Throw '*invalid properties (no column Nope)*'
        }
    }

    It 'Runs drover.ps1 when another copy of the module is already loaded' {
        $copy = Join-Path $TestDrive 'installed/Drover'
        New-Item -ItemType Directory -Path $copy -Force | Out-Null
        Copy-Item -Path (Join-Path $script:RepoRoot 'module/Drover/*') -Destination $copy -Recurse -Force
        $command = "Import-Module '$copy/Drover.psd1'; & '$(Join-Path $script:RepoRoot 'drover.ps1')' plan '$(Join-Path $script:ExamplesDir 'drover.yaml')' --offline; exit `$LASTEXITCODE"
        $out = & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -Command $command 2>&1
        # A script that stops early still leaves the exit code at 0, so look for the plan itself
        $out -join "`n" | Should -Match 'Summary: \+9 create'
    }

    It 'Refuses options drover.ps1 does not know instead of ignoring them' {
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        $target = Join-Path $TestDrive 'typo'
        # A mistyped dry run must not do the real thing
        $out = & $cli init $target --dryrun --json
        $LASTEXITCODE | Should -Be 1
        ($out | ConvertFrom-Json).error | Should -BeLike "Unknown option '--dryrun' for 'init'. Did you mean '--dry-run'*Nothing was done*"
        Test-Path $target | Should -BeFalse
        foreach ($bad in @(@('apply', '--dry_run'), @('apply', '-dry-run'), @('apply', '--max-change', '5'), @('plan', '--offline', '--absorb'), @('validate', 'a.yaml', 'b.yaml'), @('backup', 'create', '--storage-account', 'a', '--container', 'b', '--keep', '0'))) {
            $reply = & $cli @bad --json
            $LASTEXITCODE | Should -Be 1 -Because ($bad -join ' ')
            ($reply | ConvertFrom-Json).error | Should -Match 'Unknown|Unexpected|Invalid' -Because ($bad -join ' ')
        }
        (& $cli help plan) -join "`n" | Should -Match 'Usage: ./drover.ps1 plan'

        # Every option the help mentions is accepted
        $text = [System.IO.File]::ReadAllText($cli)
        foreach ($m in [regex]::Matches($text, "Usage: \./drover\.ps1 (?<c>[a-z]+)(?<rest>[^']*)'")) {
            $line = [regex]::Match($text, "(?m)^    $($m.Groups['c'].Value)\s+= (?<f>.*)$").Groups['f'].Value + " 'help', 'json', 'subscription', 'rg', 'workspace', 'location', 'token', 'cloud'"
            foreach ($o in [regex]::Matches($m.Groups['rest'].Value, '--(?<o>[a-z0-9-]+)')) { $line | Should -Match "'$($o.Groups['o'].Value)'" -Because "$($m.Groups['c'].Value) --$($o.Groups['o'].Value)" }
        }
    }

    It 'Supports --help, inline --flag=value, and flags before positional args in drover.ps1' {
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        $manifest = Join-Path $script:ExamplesDir 'drover.yaml'

        $helpOut = & $cli plan --help
        $LASTEXITCODE | Should -Be 0
        ($helpOut -join "`n") | Should -Match 'plan'

        # Boolean --json before positional manifest must not swallow manifest path
        $valOut = & $cli validate --json $manifest
        $LASTEXITCODE | Should -Be 0
        (($valOut -join "`n") | ConvertFrom-Json).IsValid | Should -BeTrue

        $planOut = & $cli plan --offline=true --json $manifest
        $LASTEXITCODE | Should -Be 0
        (($planOut -join "`n") | ConvertFrom-Json).OfflineMode | Should -BeTrue
    }

    It 'Reports original FromVersion in Update-DroverRuleTemplate' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-tpl'
        $mock.AnalyticRules.Add([PSCustomObject]@{
            Id = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
            DisplayName = 'Template Rule'
            Kind = 'Scheduled'
            Severity = 'High'
            Query = 'SecurityEvent | take 5'
            AlertRuleTemplateName = 'tpl-1'
            TemplateVersion = '1.0.0'
            Enabled = $true
            Metadata = @{}
        })
        $mock.ContentTemplates.Add([PSCustomObject]@{
            ContentId = 'tpl-1'
            ContentKind = 'AnalyticsRule'
            Version = '1.2.0'
        })
        Set-DroverTestClient -Client $mock
        $res = @(Update-DroverRuleTemplate)
        $res.Count | Should -Be 1
        $res[0].FromVersion | Should -Be '1.0.0'
        $res[0].ToVersion | Should -Be '1.2.0'
    }

    It 'Emits field-level Changes and HasDestructiveChanges in native PowerShell plans' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-diff'
        $mock.AnalyticRules.Add((New-DroverAnalyticRule -Id '12121212-3434-5656-7878-909090909090' -DisplayName 'Diff Test Rule' -Description 'Old desc' -Kind 'Scheduled' -Severity 'Low' -Enabled $true -Query 'SecurityEvent | take 5' -QueryFrequency 'PT1H' -QueryPeriod 'PT1H'))
        $desiredRule = New-DroverAnalyticRule -Id '12121212-3434-5656-7878-909090909090' -DisplayName 'Diff Test Rule' -Description 'Old desc' -Kind 'NRT' -Severity 'High' -Enabled $true -Query 'SecurityEvent | take 5'
        InModuleScope Drover -Parameters @{ m = $mock; r = $desiredRule } {
            $bundle = [PSCustomObject]@{
                Name = 'diff-bundle'
                ContentHubSolutions = @()
                AnalyticRules = @($r)
                HuntingQueries = @()
                ThreatIntelIndicators = @()
                Watchlists = @()
                AutomationRules = @()
                Workbooks = @()
                Parsers = @()
                LoadWarnings = @()
            }
            $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $m
            $plan.HasDestructiveChanges | Should -BeTrue
            $item = $plan.Items | Where-Object ResourceType -eq 'AnalyticRule' | Select-Object -First 1
            $item.Operation | Should -Be 'Replace'
            $item.Changes.Count | Should -Be 1
            $item.Changes[0].Field | Should -Be 'kind'
            $item.Changes[0].Before | Should -Be 'Scheduled'
            $item.Changes[0].After | Should -Be 'NRT'
        }
    }

    It 'Rejects path traversal and unlisted files in native PowerShell backup restore' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-bk-sec'
        # Build a zip containing a valid backup.json AND an unlisted injected alert rule file
        $ms = [System.IO.MemoryStream]::new()
        $zip = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            $e1 = $zip.CreateEntry('backup.json')
            $w1 = [System.IO.StreamWriter]::new($e1.Open())
            $w1.Write('{"ApiVersion":"drover-backup/v1","Files":{}}')
            $w1.Dispose()
            $e2 = $zip.CreateEntry('raw/alertRules/injected.json')
            $w2 = [System.IO.StreamWriter]::new($e2.Open())
            $w2.Write('{"name":"evil"}')
            $w2.Dispose()
        } finally { $zip.Dispose() }
        $unlistedBytes = $ms.ToArray(); $ms.Dispose()

        $ms2 = [System.IO.MemoryStream]::new()
        $zip2 = [System.IO.Compression.ZipArchive]::new($ms2, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            $e = $zip2.CreateEntry('raw\alertRules\evil.json')
            $w = [System.IO.StreamWriter]::new($e.Open())
            $w.Write('{}'); $w.Dispose()
        } finally { $zip2.Dispose() }
        $travBytes = $ms2.ToArray(); $ms2.Dispose()

        InModuleScope Drover -Parameters @{ m = $mock; b1 = $unlistedBytes; b2 = $travBytes } {
            { Invoke-DroverBackupRestore -ZipBytes $b1 -Client $m -DryRun $true } | Should -Throw '*unlisted file*'
            { Invoke-DroverBackupRestore -ZipBytes $b2 -Client $m -DryRun $true } | Should -Throw '*unsafe entry path*'
        }
    }

    It 'Brings native PowerShell Sigma and YARA converters to parity with warnings and condition logic' {
        # Sigma 2.0 correlation fails closed
        $corrYaml = @"
title: Correlated Attack
correlation:
  type: event_count
  rules:
    - r1
  timespan: 5m
"@
        { ConvertFrom-SigmaRule -Yaml $corrYaml } | Should -Throw '*correlation*'

        # Standalone |wide fails closed
        $badWide = @"
title: Bad Wide
logsource:
  category: process_creation
detection:
  sel:
    CommandLine|wide: 'mimikatz'
  condition: sel
"@
        { ConvertFrom-SigmaRule -Yaml $badWide } | Should -Throw '*base64*'

        # |wide|base64 + fallback logsource + RE2 lookaround + single-pass substitution
        $sigma = @"
title: Complex Sigma
logsource:
  product: custom_vendor
  service: custom_svc
detection:
  sel1:
    CommandLine|wide|base64: 'test'
    Image|contains: 'sel2'
  sel2:
    CommandLine|re|i: '(?=foo)bar'
  timeframe: 1w
  condition: sel1 and sel2
"@
        $r = ConvertFrom-SigmaRule -Yaml $sigma -WarningAction SilentlyContinue
        $r.QueryPeriod | Should -Be 'P7D'
        $r.Query | Should -Match 'dABlAHMAdAA='
        $r.Query | Should -Match "contains 'sel2'"
        $r.Query | Should -Match '\(\?i\)\(\?=foo\)bar'
        $r.Warnings.Count | Should -BeGreaterOrEqual 2

        # YARA all of them, import warning, private modifier, hex skip warning
        $yaraSrc = @'
import "pe"
private rule TestYaraParity {
  meta:
    description = "Parity test"
  strings:
    $a = "alpha" nocase
    $b = "beta"
    $h = { 4D 5A 90 00 }
  condition:
    $a and $b
}
'@
        $yr = ConvertFrom-YaraRule -Source $yaraSrc -WarningAction SilentlyContinue
        $yr.Query | Should -Match "contains 'alpha' and .*contains_cs 'beta'"
        ($yr.Warnings -join "`n") | Should -Match 'import'
        ($yr.Warnings -join "`n") | Should -Match 'private'
        ($yr.Warnings -join "`n") | Should -Match 'hex'
    }

    It 'Loads watchlist sidecar metadata and JSON watchlists, and validates before upsert' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-wl-imp'
        Set-DroverTestClient -Client $mock
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-wl-ps-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # 1. CSV + .meta.yaml sidecar (previously silently broken due to -Text param bug)
            $csvPath = Join-Path $tmp 'vips.csv'
            $metaPath = Join-Path $tmp 'vips.meta.yaml'
            Set-Content -Path $csvPath -Value "UserPrincipalName,Role`nalice@contoso.com,Admin`nbob@contoso.com,Exec"
            Set-Content -Path $metaPath -Value "alias: custom_vip_alias`ndisplayName: VIP Accounts`nitemsSearchKey: UserPrincipalName`nprovider: SecOps`nlabels:`n  - critical`n  - tier0"

            $res = @(Import-DroverWatchlist -Path $csvPath -Labels 'soc')
            $res.Count | Should -Be 1
            $res[0].Succeeded | Should -BeTrue
            $res[0].ResourceId | Should -Be 'custom_vip_alias'
            $mock.Watchlists[0].DisplayName | Should -Be 'VIP Accounts'
            $mock.Watchlists[0].Provider | Should -Be 'SecOps'
            $mock.Watchlists[0].Items.Count | Should -Be 2
            $mock.Watchlists[0].Labels -join '|' | Should -Be 'soc|critical|tier0'

            # 2. JSON watchlist file
            $jsonPath = Join-Path $tmp 'servers.json'
            Set-Content -Path $jsonPath -Value '[{"HostName":"srv-01","Tier":"1"},{"HostName":"srv-02","Tier":"2"}]'
            $resJson = @(Import-DroverWatchlist -Path $jsonPath -Alias 'tier_servers' -ItemsSearchKey 'HostName')
            $resJson.Count | Should -Be 1
            $resJson[0].Succeeded | Should -BeTrue
            $wlJson = $mock.Watchlists | Where-Object Alias -eq 'tier_servers'
            $wlJson.Items.Count | Should -Be 2
            $wlJson.RawCsvContent | Should -Match 'HostName,Tier'

            # 3. Blank search key row fails pre-upsert validation
            $badCsv = Join-Path $tmp 'bad.csv'
            Set-Content -Path $badCsv -Value "SearchKey,Note`n,missing_key`nval1,ok"
            $badRes = @(Import-DroverWatchlist -Path $badCsv -Alias 'bad_wl' -ItemsSearchKey 'SearchKey' -ErrorAction SilentlyContinue)
            $badRes[0].Succeeded | Should -BeFalse
            $badRes[0].Message | Should -Match 'DR-WL-005'
            ($mock.Watchlists | Where-Object Alias -eq 'bad_wl') | Should -BeNullOrEmpty
        }
        finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }

    It 'Validates automation rules, threat intel, parsers, shorthand durations, and Exchange entries' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-val-imp'
        Set-DroverTestClient -Client $mock
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-val-ps-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # Automation rule with string "false" enabled must remain false (not [bool]"false" -> true)
            $autoPath = Join-Path $tmp 'auto.yaml'
            Set-Content -Path $autoPath -Value @"
displayName: Disabled Auto Rule
order: 5
enabled: "false"
triggersOn: Incidents
triggersWhen: Created
actions:
  - actionType: ModifyProperties
    order: 1
"@
            $autoRes = @(Import-DroverAutomationRule -Path $autoPath)
            $autoRes[0].Succeeded | Should -BeTrue
            $mock.AutomationRules[0].Enabled | Should -BeFalse

            # Invalid automation rule (no actions) blocked before upsert
            $badAuto = Join-Path $tmp 'bad-auto.yaml'
            Set-Content -Path $badAuto -Value "displayName: Broken Auto`norder: 1`nactions: []"
            $badAutoRes = @(Import-DroverAutomationRule -Path $badAuto -ErrorAction SilentlyContinue)
            $badAutoRes[0].Succeeded | Should -BeFalse
            $badAutoRes[0].Message | Should -Match 'DR-AU-003'

            # Invalid STIX indicator blocked before upload
            $badInd = [PSCustomObject]@{ Name = 'BadIP'; Pattern = "[ipv4-addr:value = '999.1.2.3']"; Confidence = 80; PatternType = 'stix' }
            $tiRes = @(Import-DroverThreatIntel -InputObject @($badInd) -ErrorAction SilentlyContinue)
            $tiRes[0].Succeeded | Should -BeFalse
            $tiRes[0].Message | Should -Match 'DR-TI-004'

            # Shorthand durations in YAML analytic rule normalize properly
            $rulePath = Join-Path $tmp 'short-dur.yaml'
            Set-Content -Path $rulePath -Value @"
name: Shorthand Duration Rule
kind: Scheduled
severity: High
queryFrequency: 15m
queryPeriod: 1d
suppressionDuration: 2h
query: |
  SecurityEvent | where EventID == 4625
"@
            $ruleRes = @(Import-DroverAnalyticRule -Path $rulePath)
            $ruleRes[0].Succeeded | Should -BeTrue
            $mock.AnalyticRules[0].QueryFrequency | Should -Be 'PT15M'
            $mock.AnalyticRules[0].QueryPeriod | Should -Be 'P1D'
            $mock.AnalyticRules[0].SuppressionDuration | Should -Be 'PT2H'

            # Exchange validation: protected domains, wildcards, CSV revoked skip, URL fragment preservation
            $exCsv = Join-Path $tmp 'domains.csv'
            Set-Content -Path $exCsv -Value "domain,action,revoked`nevil.example,block,false`nrevoked.example,block,true`nremoved.example,remove,false`ncontoso.com,block,false`n*.wild.example,block,false"
            $exRes = @(Import-DroverExchangeBlockedDomain -Path $exCsv -ProtectedDomains @('contoso.com') -WhatIf -ErrorAction SilentlyContinue)
            @($exRes | Where-Object { $_.DisplayName -eq 'evil.example' -and $_.Action -eq 'WhatIf' }).Count | Should -Be 1
            @($exRes | Where-Object { $_.DisplayName -eq 'revoked.example' }).Count | Should -Be 0
            @($exRes | Where-Object { $_.DisplayName -eq 'removed.example' }).Count | Should -Be 0
            @($exRes | Where-Object { $_.DisplayName -eq 'contoso.com' -and -not $_.Succeeded }).Count | Should -Be 1
            @($exRes | Where-Object { $_.DisplayName -eq '*.wild.example' -and -not $_.Succeeded }).Count | Should -Be 1

            $urlTxt = Join-Path $tmp 'urls.txt'
            Set-Content -Path $urlTxt -Value "hxxps://Evil.Example/Path#frag1 # inline note"
            $urlRes = @(Import-DroverExchangeBlockedDomain -Path $urlTxt -ListType Url -WhatIf)
            $urlRes.Count | Should -Be 1
            $urlRes[0].DisplayName | Should -Be 'https://Evil.Example/Path#frag1'

            # YAML serializer handles escaped keys and empty nested collections inside sequences
            InModuleScope Drover {
                $obj = [ordered]@{
                    'key "quoted"' = "val`twith\slash"
                    items = @(
                        [ordered]@{ name = 'a'; emptyMap = [ordered]@{}; emptyList = @() }
                    )
                }
                $yaml = ConvertTo-DroverYaml -InputObject $obj
                $back = ConvertFrom-DroverYaml -Yaml $yaml
                $back['key "quoted"'] | Should -Be "val`twith\slash"
                $back['items'][0]['name'] | Should -Be 'a'
            }
        }
        finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }

    It 'Verifies every internal Drover PowerShell call and named parameter resolves via AST' {
        $common = @('Verbose', 'Debug', 'ErrorAction', 'WarningAction', 'InformationAction', 'ErrorVariable', 'WarningVariable', 'InformationVariable', 'OutVariable', 'OutBuffer', 'PipelineVariable', 'ProgressAction', 'WhatIf', 'Confirm')
        $fnParams = @{}
        $files = @(Get-ChildItem -Path (Join-Path $script:RepoRoot 'module/Drover') -Recurse -Filter '*.ps1') + @(Get-Item (Join-Path $script:RepoRoot 'drover.ps1'))
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $pSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($c in $common) { [void]$pSet.Add($c) }
                $params = if ($fn.Parameters) { $fn.Parameters } elseif ($fn.Body.ParamBlock) { $fn.Body.ParamBlock.Parameters } else { @() }
                foreach ($p in $params) {
                    [void]$pSet.Add($p.Name.VariablePath.UserPath)
                    foreach ($attr in $p.Attributes) {
                        if ($attr.TypeName.Name -ieq 'Alias') {
                            foreach ($arg in $attr.PositionalArguments) { if ($arg.Value) { [void]$pSet.Add([string]$arg.Value) } }
                        }
                    }
                }
                $fnParams[$fn.Name] = $pSet
            }
        }
        $problems = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $cmd.GetCommandName()
                if (-not $name) { continue }
                if ($name -like '*-Drover*' -and -not $fnParams.ContainsKey($name)) {
                    $problems.Add("$($f.Name):$($cmd.Extent.StartLineNumber) undefined function $name")
                    continue
                }
                if (-not $fnParams.ContainsKey($name)) { continue }
                $valid = $fnParams[$name]
                foreach ($el in $cmd.CommandElements) {
                    if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                        $pn = $el.ParameterName
                        if (-not $valid.Contains($pn)) {
                            $pref = @($valid | Where-Object { $_.StartsWith($pn, [StringComparison]::OrdinalIgnoreCase) })
                            if ($pref.Count -ne 1) {
                                $problems.Add("$($f.Name):$($el.Extent.StartLineNumber) $name -$pn unknown parameter")
                            }
                        }
                    }
                }
            }
        }
        ($problems -join '; ') | Should -Be ''
    }

    It 'Exports YARA TI payload, escapes HTML XSS, reports non-rule JUnit failures, verifies HMAC plans, and keeps drover.ps1 JSON pure' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-sec-ps-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # 1. YARA -> OutputDirectory with extracted threat intel (previously crashed with undefined Build-DroverThreatIntelUploadPayload)
            $yaraOut = Join-Path $tmp 'yara-out'
            $yaraSrc = @'
rule Test_Yara_Ti {
  meta:
    description = "Hash sample"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  strings:
    $s1 = "evil-beacon-string"
  condition:
    $s1
}
'@
            $yRes = ConvertFrom-YaraRule -Source $yaraSrc -IncludeExtractedThreatIntel -OutputDirectory $yaraOut
            $yRes.ExtractedIndicators.Count | Should -Be 1
            $tiJsonPath = Join-Path $yaraOut 'yara-extracted-ti.json'
            Test-Path -LiteralPath $tiJsonPath | Should -BeTrue
            $tiDoc = Get-Content -LiteralPath $tiJsonPath -Raw | ConvertFrom-Json
            $tiDoc.sourcesystem | Should -Be 'Drover-YARA'
            @($tiDoc.stixobjects).Count | Should -Be 1

            InModuleScope Drover -Parameters @{ TmpDir = $tmp } {
                param($TmpDir)
                # 2. HTML report escapes ManifestLabel to prevent XSS in footer
                $bundle = [PSCustomObject]@{ Name = 'xss-test'; AnalyticRules = @(); HuntingQueries = @(); Watchlists = @(); Parsers = @(); AutomationRules = @(); Workbooks = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @() }
                $val = New-DroverValidationReport
                Add-DroverValidationIssue -Report $val -Severity 'Error' -Code 'DR-WL-005' -ResourceType 'Watchlist' -ResourceName 'bad_wl' -Message 'Blank search key'
                $html = Render-DroverHtmlReport -Bundle $bundle -Validation $val -ManifestLabel '<script>alert(1)</script>'
                $html | Should -Not -Match '<script>alert\(1\)</script>'
                $html | Should -Match '&lt;script&gt;alert\(1\)&lt;/script&gt;'

                # 3. JUnit XML emits testcase + failure for non-AnalyticRule errors
                $xmlText = Build-DroverJUnitXml -Bundle $bundle -Validation $val
                $xml = [xml]$xmlText
                $xml.testsuites.failures | Should -Be '1'
                $xml.testsuites.testsuite.testcase.failure.message | Should -Match 'DR-WL-005'

                # 4. Markdown table escapes pipes
                $planObj = [PSCustomObject]@{
                    OfflineMode = $true; WorkspaceName = ''; CreateCount = 1; UpdateCount = 0; ReplaceCount = 0; DeleteCount = 0; UploadCount = 0; UnchangedCount = 0
                    Items = @([PSCustomObject]@{ Operation = 'Create'; ResourceType = 'AnalyticRule'; DisplayName = 'A | B'; Reason = 'Line1`nLine2' })
                }
                (Render-DroverPlanMarkdown -Plan $planObj) | Should -Match 'A \\\| B'

                # 5. HMAC-signed plan verification + atomic state save + corrupt JSON error
                $planFile = Join-Path $TmpDir 'signed.plan.json'
                Save-DroverSignedPlan -Plan $planObj -BundleName 'b1' -WorkspaceKey 'sub/rg/ws' -OutputPath $planFile -HmacSecret 'test-secret-123'
                (Load-DroverSignedPlan -PlanPath $planFile -ExpectedWorkspaceKey 'sub/rg/ws' -HmacSecret 'test-secret-123').bundleName | Should -Be 'b1'
                $script:PlanText = [System.IO.File]::ReadAllText($planFile)
                [System.IO.File]::WriteAllText($planFile, $script:PlanText.Replace('Create', 'Delete'))
                { Load-DroverSignedPlan -PlanPath $planFile -ExpectedWorkspaceKey 'sub/rg/ws' -HmacSecret 'test-secret-123' } | Should -Throw '*verification failed*'
                [System.IO.File]::WriteAllText($planFile, $script:PlanText)
                { Load-DroverSignedPlan -PlanPath $planFile -ExpectedWorkspaceKey 'sub/rg/ws' -HmacSecret 'wrong-secret' } | Should -Throw '*HMAC*'

                $stateFile = Join-Path $TmpDir 'state.json'
                Save-DroverState -StatePath $stateFile -State @{ WorkspaceKey = 'sub/rg/ws'; Resources = @() }
                @(Get-ChildItem -LiteralPath $TmpDir -Filter '*.tmp').Count | Should -Be 0
                $badState = Join-Path $TmpDir 'bad-state.json'
                [System.IO.File]::WriteAllText($badState, '{ broken')
                { Load-DroverState -StatePath $badState } | Should -Throw '*bad-state.json*'

                # 6. Blob request rejects path traversal and query-string injection
                $fakeClient = New-DroverInMemoryClient
                { Invoke-DroverBlobRequest -Client $fakeClient -Method 'PUT' -StorageAccount 'stacct123' -Container 'backups' -BlobName '../evil.zip' } | Should -Throw '*Invalid blob*'
                { Invoke-DroverBlobRequest -Client $fakeClient -Method 'PUT' -StorageAccount 'stacct123' -Container 'backups' -BlobName 'snap.zip?sig=evil' } | Should -Throw '*Invalid blob*'
            }

            # 7. drover.ps1 version --json and unknown command --json emit pure JSON with proper exit codes
            $verOut = & (Join-Path $script:RepoRoot 'drover.ps1') version --json
            $LASTEXITCODE | Should -Be 0
            (($verOut -join "`n") | ConvertFrom-Json).version | Should -Be (Import-PowerShellDataFile $script:ModuleManifest).ModuleVersion

            $errOut = & (Join-Path $script:RepoRoot 'drover.ps1') not-a-real-cmd --json
            $LASTEXITCODE | Should -Be 1
            (($errOut -join "`n") | ConvertFrom-Json).exitCode | Should -Be 1
        }
        finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }

    It 'Generates verbatim KQL quoting, IPv6/invalid CIDR warnings, YARA thresholds/fullword/hash checks, and STIX MAC/CSV revoked validation' {
        # 1. Sigma verbatim KQL quoting for Windows paths, single quotes, IPv6 CIDR, invalid CIDR warning, and _-prefixed exclusion from 'them'
        $sigma = @"
title: Path And Cidr Parity
logsource:
  category: network_connection
  product: windows
detection:
  sel_path:
    Image|endswith: '\cmd.exe'
    DestinationIp|cidr:
      - '2001:db8::/32'
      - '999.999.999.999/99'
  _helper:
    SourcePort: 443
  condition: all of them
"@
        $sr = ConvertFrom-SigmaRule -Yaml $sigma -Profile DefenderXDR -QueryFrequency '15m' -QueryPeriod '1h' -WarningAction SilentlyContinue
        $sr.QueryFrequency | Should -Be 'PT15M'
        $sr.QueryPeriod | Should -Be 'PT1H'
        $sr.Query | Should -Match "@'\\cmd\.exe'"
        $sr.Query | Should -Match "ipv6_is_in_range\(RemoteIP, '2001:db8::/32'\)"
        $sr.Query | Should -Not -Match 'SourcePort'
        ($sr.Warnings -join "`n") | Should -Match '999\.999\.999\.999/99'

        # 2. YARA fullword -> has/has_cs, numeric threshold 2 of ($s*) -> toint(...) >= 2, xor/wide warnings, malformed meta hash skipped, and binary operator rejected
        $yaraThresh = @'
rule Yara_Threshold_And_Fullword {
  meta:
    description = "Threshold test"
    sha256 = "not-a-valid-sha256"
  strings:
    $s1 = "mimikatz" fullword nocase
    $s2 = "sekurlsa" fullword
    $s3 = "lsadump" wide xor
  condition:
    2 of ($s*)
}
'@
        $yr = ConvertFrom-YaraRule -Source $yaraThresh -IncludeExtractedThreatIntel -WarningAction SilentlyContinue
        $yr.AnalyticRules.Count | Should -Be 1
        $yr.AnalyticRules[0].Query | Should -Match "has 'mimikatz'"
        $yr.AnalyticRules[0].Query | Should -Match "has_cs 'sekurlsa'"
        $yr.AnalyticRules[0].Query | Should -Match 'toint\(.*\) \+ toint\(.*\) \+ toint\(.*\)\) >= 2'
        $yr.ExtractedIndicators.Count | Should -Be 0
        ($yr.AnalyticRules[0].Warnings -join "`n") | Should -Match 'xor'
        ($yr.AnalyticRules[0].Warnings -join "`n") | Should -Match 'wide'
        ($yr.AnalyticRules[0].Warnings -join "`n") | Should -Match 'invalid YARA meta sha256'

        $yaraCountOp = @'
rule Yara_Count_Op {
  strings:
    $a = "evil"
  condition:
    #a > 2
}
'@
        { ConvertFrom-YaraRule -Source $yaraCountOp } | Should -Throw '*count/offset/length*'

        # 3. Threat Intel CSV revoked column + STIX string "false" revoked + MAC STIX validation + negative duration rejected
        InModuleScope Drover {
            (Escape-DroverKqlString "O'Brien") | Should -Be "'O\'Brien'"
            (Escape-DroverKqlString "C:\Windows\System32") | Should -Be "@'C:\Windows\System32'"
            $ts = [TimeSpan]::Zero
            (TryParse-DroverIsoDuration '-PT5M' ([ref]$ts)) | Should -BeFalse

            $csv = "indicator,confidence,revoked`n198.51.100.10,90,true`n198.51.100.11,80,false`n"
            $inds = Parse-DroverThreatIntel -Content $csv -Format 'Csv'
            ($inds | Where-Object { $_.RawValue -eq '198.51.100.10' }).Revoked | Should -BeTrue
            ($inds | Where-Object { $_.RawValue -eq '198.51.100.11' }).Revoked | Should -BeFalse

            $stixJson = '{"objects":[{"type":"indicator","pattern":"[ipv4-addr:value = ''198.51.100.12'']","revoked":"false"}]}'
            $stixInds = Parse-DroverThreatIntel -Content $stixJson -Format 'Stix'
            $stixInds[0].Revoked | Should -BeFalse

            $valRep = New-DroverValidationReport
            Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]@{ Pattern = "[mac-addr:value = 'zz:bb:cc:dd:ee:ff']"; Confidence = 80; TlpLevel = 'TLP:BOGUS'; ValidFrom = [DateTimeOffset]::UtcNow; ValidUntil = [DateTimeOffset]::UtcNow.AddHours(-1) }) -Report $valRep
            @($valRep.Issues | Where-Object { $_.Code -eq 'DR-TI-004' }).Count | Should -Be 1
            @($valRep.Issues | Where-Object { $_.Code -eq 'DR-TI-003' }).Count | Should -Be 1
            @($valRep.Issues | Where-Object { $_.Code -eq 'DR-TI-006' }).Count | Should -Be 1
        }
    }

    It 'Propagates -Force, preserves unpruned orphans in state, validates Set-DroverAnalyticRule append, handles empty discovery & hashtable backtest rows, and supports cloud in pipelines' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-p27-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # 1. Empty folder discovery under StrictMode must return TotalRules = 0 (no PS 5.1 Measure-Object .Sum error)
            $emptyDir = Join-Path $tmp 'empty-rules'
            New-Item -ItemType Directory -Path $emptyDir -Force | Out-Null
            $disc = Find-DroverAnalyticRule -Path $emptyDir
            $disc.TotalRules | Should -Be 0

            # 2. Import-DroverBundle -Force actually upserts unchanged rules, and unpruned runs keep orphans in state until -Prune
            $rulesDir = Join-Path $tmp 'rules'
            New-Item -ItemType Directory -Path $rulesDir -Force | Out-Null
            $r1Path = Join-Path $rulesDir 'r1.yaml'
            $r2Path = Join-Path $rulesDir 'r2.yaml'
            Set-Content -Path $r1Path -Value "id: 11111111-1111-1111-1111-111111111111`nname: Rule One`nkind: Scheduled`nseverity: High`nquery: `"SecurityEvent | take 5`"`n"
            Set-Content -Path $r2Path -Value "id: 22222222-2222-2222-2222-222222222222`nname: Rule Two`nkind: Scheduled`nseverity: Medium`nquery: `"SigninLogs | take 5`"`n"
            $manifestPath = Join-Path $tmp 'drover.yaml'
            Set-Content -Path $manifestPath -Value "apiVersion: drover/v1`nname: force-prune-test`nanalyticRules:`n  - ./rules`n"
            $statePath = Join-Path $tmp 'state.json'

            $mock = New-DroverMockClient
            Set-DroverTestClient -Client $mock
            $s1 = Import-DroverBundle -ManifestPath $manifestPath -StatePath $statePath
            $s1.AllSucceeded | Should -BeTrue
            @($mock.AnalyticRules).Count | Should -Be 2

            # Second run WITHOUT -Force skips unchanged; WITH -Force upserts them
            $sNoForce = Import-DroverBundle -ManifestPath $manifestPath -StatePath $statePath
            @($sNoForce.Results | Where-Object Action -eq 'Skipped').Count | Should -Be 2
            $sForce = Import-DroverBundle -ManifestPath $manifestPath -StatePath $statePath -Force
            @($sForce.Results | Where-Object Action -eq 'Upserted').Count | Should -Be 2

            # Remove r2.yaml and run WITHOUT -Prune: state must retain Rule Two so a later -Prune deletes it!
            Remove-Item -LiteralPath $r2Path -Force
            $sKeep = Import-DroverBundle -ManifestPath $manifestPath -StatePath $statePath
            $sKeep.AllSucceeded | Should -BeTrue
            @($mock.AnalyticRules).Count | Should -Be 2

            $sPrune = Import-DroverBundle -ManifestPath $manifestPath -StatePath $statePath -Prune
            @($sPrune.Results | Where-Object { $_.Action -eq 'Deleted' -and $_.ResourceId -eq '22222222-2222-2222-2222-222222222222' }).Count | Should -Be 1
            @($mock.AnalyticRules).Count | Should -Be 1

            # 3. Set-DroverAnalyticRule rejects non-pipe -AppendQuery
            { Set-DroverAnalyticRule -Name 'Rule One' -AppendQuery 'where EventID == 4625' -WhatIf } | Should -Throw "*must start with '|'*"

            # 4. Invoke-DroverBacktest reads Count column value from hashtable row (not hashtable key count!)
            InModuleScope Drover -Parameters @{ MockClient = $mock } {
                param($MockClient)
                $MockClient.QueryHandler = { param($kql, $ts) [PSCustomObject]@{ Rows = @($(if ($kql -like '*_DroverTable*') { @{ _DroverTable = 'SecurityEvent' } } else { @{ Count = 42; Extra = 'x' } })) } }
                $rule = New-DroverAnalyticRuleObject -Id 'r-bt' -DisplayName 'BT Rule' -Query 'SecurityEvent | take 5'
                $bt = @(Invoke-DroverBacktest -Client $MockClient -Rules @($rule) -Days 7 -MaxAlertsPerDay 20 -RequireData $true)
                $bt.Count | Should -Be 1
                $bt[0].Results | Should -Be (42 * $bt[0].Windows)
            }

            # 5. TI & Watchlist pipeline templates forward --cloud and never fetch/echo tokens
            foreach ($tpl in @('drover-threat-intel.yml', 'drover-watchlists.yml')) {
                $txt = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot "azure-pipelines/templates/$tpl"))
                $txt | Should -Match 'DROVER_CLOUD'
                $txt | Should -Not -Match 'get-access-token|issecret=true|setsecret'
            }
        }
        finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
    }

    It 'Enforces HTTPS on PowerShell OIDC and ADO PR comments, blocks Exchange CRLF header injection, and accepts punycode TLDs' {
        InModuleScope Drover {
            # 1. OIDC rejects remote http:// URI before sending SYSTEM_ACCESSTOKEN
            $savedOidc = $env:SYSTEM_OIDCREQUESTURI; $savedTok = $env:SYSTEM_ACCESSTOKEN
            $savedSc = $env:AZURESUBSCRIPTION_SERVICE_CONNECTION_ID; $savedTid = $env:AZURESUBSCRIPTION_TENANT_ID; $savedCid = $env:AZURESUBSCRIPTION_CLIENT_ID
            try {
                $env:SYSTEM_OIDCREQUESTURI = 'http://evil.example/oidc'
                $env:SYSTEM_ACCESSTOKEN = 'fake-sys-tok'
                $env:AZURESUBSCRIPTION_SERVICE_CONNECTION_ID = 'sc-1'
                $env:AZURESUBSCRIPTION_TENANT_ID = 'tid-1'
                $env:AZURESUBSCRIPTION_CLIENT_ID = 'cid-1'
                $cache = New-DroverTokenCache
                { Get-DroverAccessToken -TokenCache $cache } | Should -Throw '*HTTPS required*'
            }
            finally {
                $env:SYSTEM_OIDCREQUESTURI = $savedOidc; $env:SYSTEM_ACCESSTOKEN = $savedTok
                $env:AZURESUBSCRIPTION_SERVICE_CONNECTION_ID = $savedSc; $env:AZURESUBSCRIPTION_TENANT_ID = $savedTid; $env:AZURESUBSCRIPTION_CLIENT_ID = $savedCid
            }

            # 2. ADO PR comment rejects remote http:// SYSTEM_COLLECTIONURI
            $savedColl = $env:SYSTEM_COLLECTIONURI; $savedProj = $env:SYSTEM_TEAMPROJECT
            $savedRepo = $env:BUILD_REPOSITORY_ID; $savedPr = $env:SYSTEM_PULLREQUEST_PULLREQUESTID; $savedAdoTok = $env:SYSTEM_ACCESSTOKEN
            try {
                $env:SYSTEM_COLLECTIONURI = 'http://evil.example/org'
                $env:SYSTEM_TEAMPROJECT = 'proj'
                $env:BUILD_REPOSITORY_ID = 'repo'
                $env:SYSTEM_PULLREQUEST_PULLREQUESTID = '7'
                $env:SYSTEM_ACCESSTOKEN = 'fake-sys-tok'
                { Invoke-DroverAdoPrComment -Markdown 'test' } | Should -Throw '*HTTPS required*'
            }
            finally {
                $env:SYSTEM_COLLECTIONURI = $savedColl; $env:SYSTEM_TEAMPROJECT = $savedProj
                $env:BUILD_REPOSITORY_ID = $savedRepo; $env:SYSTEM_PULLREQUEST_PULLREQUESTID = $savedPr; $env:SYSTEM_ACCESSTOKEN = $savedAdoTok
            }

            # 3. Exchange rejects CRLF injection in Organization header and accepts punycode TLDs
            (Test-DroverExchangeEntry -Value 'evil.xn--p1ai' -ListType 'Sender') | Should -BeNullOrEmpty
            Connect-DroverExchange -TenantId 'contoso.onmicrosoft.com' -Organization "contoso.com`r`nX-Evil: 1" -AccessToken 'fake-tok' | Out-Null
            { Invoke-DroverExchangeHttp -Method 'POST' -Uri 'https://outlook.office365.com/adminapi/beta/contoso.onmicrosoft.com/InvokeCommand' -JsonBody '{}' } | Should -Throw '*invalid control characters*'
        }
    }

    It 'Enforces AzureChina TI endpoint host checks and supports PutRawResource for metadata/settings/dataConnectors' {
        InModuleScope Drover {
            # 1. AzureChina TI host enforcement rejects public TI host
            $cnTarget = New-DroverWorkspaceTarget -SubscriptionId 'sub-cn' -ResourceGroupName 'rg-cn' -WorkspaceName 'ws-cn' -Cloud 'AzureChina'
            $cnClient = @{
                IsMock     = $false
                Target     = $cnTarget
                TokenCache = New-DroverTokenCache -StaticToken 'fake-tok'
                HttpClient = [System.Net.Http.HttpClient]::new()
                ArmLimiter = @{ MaxRequests = 0; WindowSeconds = 60; Timestamps = [System.Collections.Generic.Queue[long]]::new() }
                TiLimiter  = @{ MaxRequests = 0; WindowSeconds = 60; Timestamps = [System.Collections.Generic.Queue[long]]::new() }
            }
            try {
                { Invoke-DroverHttp -Client $cnClient -Method 'POST' -Url 'https://api.ti.sentinel.azure.com/workspaces/ws/threat-intelligence-stix-objects:upload' -IsThreatIntel } | Should -Throw '*Blocked request to disallowed endpoint*'
            }
            finally { $cnClient.HttpClient.Dispose() }

            # 2. PutRawResource accepts metadata, settings, and dataConnectors cleanly on mock client
            $mock = New-DroverInMemoryClient
            foreach ($k in @('metadata', 'settings', 'dataConnectors')) {
                Invoke-DroverClient -Client $mock -Action 'PutRawResource' -Payload @{ Kind = $k; Name = 'item-1'; Body = @{ properties = @{} } }
                $mock.WriteCalls | Should -Contain "Raw:${k}:item-1"
            }
        }
    }

    It 'Handles noisy STIX/MISP arrays, CIDR/punycode/filename TI classification, Sigma timeframe clamping, YARA quantifier bounds, and workbook JSON object validation' {
        InModuleScope Drover {
            # 1. STIX top-level JSON array + noisy null elements + non-numeric confidence + MISP to_ids=false filtering
            $stixArr = '[null, {"type":"indicator","pattern":"[ipv4-addr:value = ''198.51.100.50'']","confidence":"high"}]'
            $parsedStix = Parse-DroverThreatIntel -Content $stixArr -Format 'Stix'
            $parsedStix.Count | Should -Be 1
            $parsedStix[0].Confidence | Should -Be 75

            $misp = '{"Event":{"Attribute":[{"value":"evil.example","to_ids":true},{"value":"info.example","to_ids":false}]}}'
            $parsedMisp = Parse-DroverThreatIntel -Content $misp -Format 'Misp'
            $parsedMisp.Count | Should -Be 1
            $parsedMisp[0].RawValue | Should -Be 'evil.example'

            # 2. CIDR & punycode recognized; .exe not misclassified as domain
            (Resolve-DroverIndicatorPattern -RawValue '198.51.100.0/24').Kind | Should -Be 'cidr'
            (Resolve-DroverIndicatorPattern -RawValue 'evil.xn--p1ai').Kind | Should -Be 'domain'
            (Resolve-DroverIndicatorPattern -RawValue 'payload.exe' -AllowFilenames $false) | Should -BeNullOrEmpty

            # 3. Sigma short timeframe clamps queryFrequency <= queryPeriod and warns on <5m
            $sigmaShort = "title: Short TF`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    CommandLine|contains: 'x'`n  condition: sel`n  timeframe: 30s`n"
            $sr = (Convert-DroverSigmaYaml -YamlText $sigmaShort -QueryFrequency 'PT1H' -QueryPeriod 'PT1H')[0]
            $sr.QueryPeriod | Should -Be 'PT5M'
            $sr.QueryFrequency | Should -Be 'PT5M'
            ($sr.Warnings -join "`n") | Should -Match 'clamped to PT5M'

            # 4. YARA quantifier fails closed when binary hex omission makes N-of unsatisfiable
            $badYara = "rule BadQuant { strings: `$a = `"hello`" `$h = { 4D 5A 90 00 } condition: 2 of them }"
            { Convert-DroverYaraSource -Source $badYara } | Should -Throw '*only 1 telemetry-translatable*'

            # 5. Workbook validator rejects non-object JSON and analytic rule checks triggerThreshold upper bound & suppression range
            $rep = New-DroverValidationReport
            Invoke-DroverValidateWorkbook -Workbook ([PSCustomObject]@{ DisplayName = 'ArrWb'; SerializedData = '[1,2,3]' }) -Report $rep
            @($rep.Issues | Where-Object { $_.Code -eq 'DR-WB-002' }).Count | Should -Be 1

            $ruleRep = New-DroverValidationReport
            $badRule = New-DroverAnalyticRuleObject -DisplayName 'Bounds' -Query 'SecurityEvent' -TriggerThreshold 20000 -SuppressionEnabled $true -SuppressionDuration 'P3D'
            Invoke-DroverValidateAnalyticRule -Rule $badRule -Report $ruleRep
            @($ruleRep.Issues | Where-Object { $_.Code -eq 'DR-AR-023' }).Count | Should -Be 1
            @($ruleRep.Issues | Where-Object { $_.Code -eq 'DR-AR-026' }).Count | Should -Be 1
        }
    }

    It 'Preserves watchlist column order, YARA hunting warnings, collision-safe outputs, automation DR-AU-008, and cmdlet input guards' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-ps41-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # 1. Watchlist CSV preserves first-column order for ItemsSearchKey inference & malformed JSON throws clear error
            $csvPath = Join-Path $tmp 'vip.csv'
            "ZetaKey,AlphaCol,BetaCol`nval1,a,b`n" | Set-Content -LiteralPath $csvPath
            $mock = New-DroverMockClient
            Set-DroverTestClient -Client $mock
            $wlRes = Import-DroverWatchlist -Path $csvPath -WhatIf
            $wlRes.Succeeded | Should -BeTrue
            InModuleScope Drover -Parameters @{ csvPath = $csvPath; tmp = $tmp } {
                $wl = Load-DroverWatchlistFromFile -Config @{ alias = 'Vip'; itemsSearchKey = '' } -ResolvedPath $csvPath
                @($wl.Items[0].Keys)[0] | Should -Be 'ZetaKey'

                $badJson = Join-Path $tmp 'bad.json'
                '{broken' | Set-Content -LiteralPath $badJson
                { Load-DroverWatchlistFromFile -Config @{ alias = 'Bad' } -ResolvedPath $badJson } | Should -Throw '*Invalid JSON in watchlist file*'
            }

            # 2. YARA HuntingQuery preserves warnings in both ConvertFrom-YaraRule and Test-DroverContent
            $warns = $null
            $hq = ConvertFrom-YaraRule -Source "import `"pe`"`nrule HuntWarnPs { strings: `$a = `"tok`" xor condition: `$a }" -OutputKind HuntingQuery -WarningVariable warns 3>$null
            @($warns).Count | Should -BeGreaterOrEqual 2
            $hqVal = $hq | Test-DroverContent
            @($hqVal.Issues | Where-Object { $_.Code -eq 'DR-CV-001' -and $_.ResourceType -eq 'HuntingQuery' }).Count | Should -BeGreaterOrEqual 2

            # 3. ConvertFrom-SigmaRule rejects invalid duration & avoids filename collisions across pipeline batches
            { ConvertFrom-SigmaRule -Yaml "title: BadFreq" -QueryFrequency 'not-a-duration' } | Should -Throw '*Invalid -QueryFrequency*'
            $sigmaIn = Join-Path $tmp 'sigma-in'
            $outDir = Join-Path $tmp 'sigma-out'
            New-Item -ItemType Directory -Path $sigmaIn -Force | Out-Null
            "title: Dup: Rule`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    CommandLine|contains: 'a'`n  condition: sel`n" | Set-Content -LiteralPath (Join-Path $sigmaIn 'r1.yml')
            "title: Dup / Rule`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    CommandLine|contains: 'b'`n  condition: sel`n" | Set-Content -LiteralPath (Join-Path $sigmaIn 'r2.yml')
            Get-ChildItem -LiteralPath $sigmaIn -Filter '*.yml' | ConvertFrom-SigmaRule -OutputDirectory $outDir | Out-Null
            (Get-ChildItem -LiteralPath $outDir -Filter '*.yaml').Count | Should -Be 2

            # 3b. drover.ps1 rejects missing value-flag arguments and unknown cloud names cleanly
            $cliScript = Join-Path $PSScriptRoot '../../drover.ps1'
            $shell = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh' } else { 'powershell' }
            # Windows PowerShell stops on a program's error output unless told to continue
            $outMissingVal = & { $ErrorActionPreference = 'Continue'; & $shell -NoProfile -NonInteractive -File $cliScript coverage --navigator --json 2>&1 }
            $LASTEXITCODE | Should -Be 1
            (($outMissingVal -join "`n") | ConvertFrom-Json).error | Should -Match "Option '--navigator' requires a value"
            $outBadCloud = & { $ErrorActionPreference = 'Continue'; & $shell -NoProfile -NonInteractive -File $cliScript plan (Join-Path $PSScriptRoot '../../examples/drover.yaml') --subscription s --rg r --workspace w --cloud MarsCloud --json 2>&1 }
            $LASTEXITCODE | Should -Be 1
            (($outBadCloud -join "`n") | ConvertFrom-Json).error | Should -Match 'Unknown cloud'

            # 4. Set-DroverAnalyticRule validates duration, tactics, conflicting switches, empty edits, and filters -DisabledOnly
            { Set-DroverAnalyticRule -Name 'r' -QueryFrequency 'bad' } | Should -Throw '*Invalid -QueryFrequency*'
            { Set-DroverAnalyticRule -Name 'r' -AddTactic 'NotATactic' } | Should -Throw '*Invalid MITRE tactic*'
            { Set-DroverAnalyticRule -Name 'r' -EnabledOnly -DisabledOnly -Severity High } | Should -Throw '*not both*'
            { Set-DroverAnalyticRule -Name 'r' } | Should -Throw '*Nothing to change*'

            # 5. Test-DroverRuleBacktest rejects NaN and handles empty-query rules under StrictMode
            { (New-DroverAnalyticRule -DisplayName 'R1' -Query 'SecurityEvent') | Test-DroverRuleBacktest -MaxAlertsPerDay ([double]::NaN) } | Should -Throw '*finite non-negative*'
            $bt = (New-DroverAnalyticRule -DisplayName 'EmptyQ' -Query '') | Test-DroverRuleBacktest
            # Not 'skipped', which would let a check before switching the rule on pass
            $bt.Verdict | Should -Be 'error'
            $bt.HasData | Should -BeFalse

            # 6. Import-DroverBundle rejects negative MaxChanges & Exchange rejects negative ExpiresDays
            { Import-DroverBundle -ManifestPath (Join-Path $PSScriptRoot '../../examples/drover.yaml') -MaxChanges -1 -WhatIf } | Should -Throw '*zero or positive*'
            { Import-DroverExchangeBlockedDomain -Path $csvPath -ExpiresDays -5 -WhatIf } | Should -Throw

            # 7. Automation rule DR-AU-008 + HTML report completeness + Sigma 2.0 correlation exclusion in discovery
            InModuleScope Drover -Parameters @{ tmp = $tmp } {
                $autoRep = New-DroverValidationReport
                $autoRule = [PSCustomObject]@{
                    DisplayName = 'BadCondAuto'
                    Order = 1
                    TriggersOn = 'Incidents'
                    TriggersWhen = 'Created'
                    Actions = @(@{ actionType = 'ModifyProperties' })
                    Conditions = @(
                        @{ propertyName = ''; propertyValues = @('x') },
                        @{ propertyName = 'IncidentSeverity'; propertyValues = @() },
                        @{ rawJson = '{bad' },
                        @{ conditionType = 'PropertyChanged'; propertyName = 'IncidentOwner' },
                        @{ conditionType = 'Boolean'; innerConditions = @() }, # needs conditionProperties
                        @{ conditionType = 'Boolean'; conditionProperties = @{ operator = 'And'; innerConditions = @() } }
                    )
                }
                Invoke-DroverValidateAutomationRule -Rule $autoRule -Report $autoRep
                @($autoRep.Issues | Where-Object { $_.Code -eq 'DR-AU-008' }).Count | Should -Be 4

                $bundleObj = [PSCustomObject]@{
                    Name = 'full-html'
                    AnalyticRules = @()
                    HuntingQueries = @()
                    ThreatIntelIndicators = @()
                    ContentHubSolutions = @()
                    Watchlists = @([PSCustomObject]@{ Alias = 'WlOne'; DisplayName = 'Watchlist One' })
                    AutomationRules = @([PSCustomObject]@{ DisplayName = 'Auto One'; Order = 1; TriggersOn = 'Incidents' })
                    Workbooks = @([PSCustomObject]@{ DisplayName = 'Wb One'; Category = 'sentinel' })
                    Parsers = @([PSCustomObject]@{ FunctionAlias = 'ParserOne'; Category = 'Parsers' })
                }
                $html = Render-DroverHtmlReport -Bundle $bundleObj -Validation (New-DroverValidationReport)
                $html | Should -Match 'Watchlist One'
                $html | Should -Match 'Auto One'
                $html | Should -Match 'Wb One'
                $html | Should -Match 'ParserOne'

                $discDir = Join-Path $tmp 'disc'
                New-Item -ItemType Directory -Path $discDir -Force | Out-Null
                "title: Sigma Corr`ncorrelation:`n  type: event_count`n" | Set-Content -LiteralPath (Join-Path $discDir 'corr.yaml')
                "name: ML Rule`nkind: MLBehaviorAnalytics`nseverity: High`n" | Set-Content -LiteralPath (Join-Path $discDir 'ml.yaml')
                $disc = Invoke-DroverRuleDiscovery -RootDirectory $discDir
                $disc.TotalRules | Should -Be 1
                $disc.SkippedFiles | Should -Contain 'corr.yaml'
            }
        }
        finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Handles SemVer template upgrades, backup -WhatIf and dotted filenames, source-health guards, Sigma/YARA parity, and complete HTML/JUnit reports' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-ps47-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            # 1. Update-DroverRuleTemplate compares normalised 4-part versions and selects highest catalog version
            $mock = New-DroverMockClient -WorkspaceName 'ws-pass47'
            $r1 = New-DroverAnalyticRule -Id 'aaaaaaaa-0000-0000-0000-000000000001' -DisplayName 'Same Version Rule' -Kind 'Scheduled' -Severity 'Medium' -Query 'SecurityEvent | take 1' -Enabled $true
            $r1.AlertRuleTemplateName = 'tpl-same'; $r1.TemplateVersion = '1.0'
            $r2 = New-DroverAnalyticRule -Id 'aaaaaaaa-0000-0000-0000-000000000002' -DisplayName 'Newer Deployed Rule' -Kind 'Scheduled' -Severity 'Medium' -Query 'SecurityEvent | take 1' -Enabled $true
            $r2.AlertRuleTemplateName = 'tpl-down'; $r2.TemplateVersion = '2.0.0'
            $r3 = New-DroverAnalyticRule -Id 'aaaaaaaa-0000-0000-0000-000000000003' -DisplayName 'Upgradeable Rule' -Kind 'Scheduled' -Severity 'Medium' -Query 'SecurityEvent | take 1' -Enabled $true
            $r3.AlertRuleTemplateName = 'tpl-multi'; $r3.TemplateVersion = '1.0.0'
            $mock.AnalyticRules.Add($r1)
            $mock.AnalyticRules.Add($r2)
            $mock.AnalyticRules.Add($r3)
            $mock.ContentTemplates.Add([PSCustomObject]@{ ContentId = 'tpl-same'; ContentKind = 'AnalyticsRule'; Version = '1.0.0' })
            $mock.ContentTemplates.Add([PSCustomObject]@{ ContentId = 'tpl-down'; ContentKind = 'AnalyticsRule'; Version = '1.0.0' })
            $mock.ContentTemplates.Add([PSCustomObject]@{ ContentId = 'tpl-multi'; ContentKind = 'AnalyticsRule'; Version = '1.5.0' })
            $mock.ContentTemplates.Add([PSCustomObject]@{ ContentId = 'tpl-multi'; ContentKind = 'AnalyticsRule'; Version = '1.2.0' })
            Set-DroverTestClient -Client $mock

            $upgrades = @(Update-DroverRuleTemplate)
            $upgrades.Count | Should -Be 1
            $upgrades[0].DisplayName | Should -Be 'Upgradeable Rule'
            $upgrades[0].FromVersion | Should -Be '1.0.0'
            $upgrades[0].ToVersion | Should -Be '1.5.0'

            # 2. Backup-DroverWorkspace honours -WhatIf (no file written), and restore round-trips dotted names ('list..v2') while blocking traversal and bad JSON
            $dryZip = Join-Path $tmp 'dry-backup.zip'
            $dryManifest = Backup-DroverWorkspace -OutputPath $dryZip -WhatIf
            Test-Path -LiteralPath $dryZip | Should -BeFalse
            $dryManifest.WorkspaceName | Should -Be 'ws-pass47'

            $mock.Watchlists.Add([PSCustomObject]@{ Alias = 'list..v2'; DisplayName = 'Dotted List'; ItemsSearchKey = 'User'; Items = @(@{ User = 'alice' }) })
            InModuleScope Drover -Parameters @{ m = $mock } {
                $bk = Invoke-DroverBackupCreate -Client $m
                ($bk.Manifest.Files.Keys -contains 'raw/watchlists/list..v2.json') | Should -BeTrue
                $restore = @(Invoke-DroverBackupRestore -ZipBytes $bk.ZipBytes -Client $m -DryRun $true -Overwrite $true -Kinds @('watchlists'))
                @($restore | Where-Object { $_.ResourceId -eq 'list..v2' -and $_.Action -eq 'WouldRestore' }).Count | Should -Be 1

                # Path traversal with '..' segment is still rejected
                $msTrav = [System.IO.MemoryStream]::new()
                $zTrav = [System.IO.Compression.ZipArchive]::new($msTrav, [System.IO.Compression.ZipArchiveMode]::Create, $true)
                try {
                    $e = $zTrav.CreateEntry('raw/../evil.json'); $w = [System.IO.StreamWriter]::new($e.Open()); $w.Write('{}'); $w.Dispose()
                } finally { $zTrav.Dispose() }
                $travZip = $msTrav.ToArray(); $msTrav.Dispose()
                { Invoke-DroverBackupRestore -ZipBytes $travZip -Client $m -DryRun $true } | Should -Throw '*unsafe entry path*'

                # Corrupt backup.json throws clear contextual message
                $msBad = [System.IO.MemoryStream]::new()
                $zBad = [System.IO.Compression.ZipArchive]::new($msBad, [System.IO.Compression.ZipArchiveMode]::Create, $true)
                try {
                    $e = $zBad.CreateEntry('backup.json'); $w = [System.IO.StreamWriter]::new($e.Open()); $w.Write('{bad json'); $w.Dispose()
                } finally { $zBad.Dispose() }
                $badZip = $msBad.ToArray(); $msBad.Dispose()
                { Invoke-DroverBackupRestore -ZipBytes $badZip -Client $m -DryRun $true } | Should -Throw '*backup.json is not valid JSON*'
            }

            # 3. Get-DroverSourceHealth rejects Days <= NewSinceDays and safely clamps non-finite Usage Mb values
            { Get-DroverSourceHealth -Days 7 -NewSinceDays 7 } | Should -Throw '*must be greater than -NewSinceDays*'
            $mock.Tables.Add([PSCustomObject]@{ Name = 'CustomNan_CL'; Plan = 'Analytics' })
            $mock.QueryHandler = { param($kql, $ts) [PSCustomObject]@{ Columns = @('DataType', 'Mb'); Rows = @(@{ DataType = 'CustomNan_CL'; Mb = 'NaN' }) } }
            $srcHealth = @(Get-DroverSourceHealth -Table 'CustomNan_CL' -Days 30 -NewSinceDays 7)
            $srcHealth.Count | Should -Be 1
            $srcHealth[0].MbPerDay | Should -Be 0.0

            # 4. Sigma validates unknown -Profile (both cmdlet ValidateSet and internal manifest profile loader) and supports C# logSources field-only override while keeping built-in table
            $sigmaSrc = "title: Field Override Test`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    CustomField|contains: 'ok'`n  condition: sel`n"
            { ConvertFrom-SigmaRule -Yaml $sigmaSrc -Profile 'BogusProfile' } | Should -Throw '*ValidateSet*'
            InModuleScope Drover -Parameters @{ s = $sigmaSrc } {
                { Convert-DroverSigmaYaml -YamlText $s -Profile 'BogusProfile' } | Should -Throw '*Unknown Sigma mapping profile*'
            }
            $overrideFile = Join-Path $tmp 'sigma-override.yaml'
            "logSources:`n  process_creation:`n    fieldMappings:`n      CustomField: CustomProcessCol`n" | Set-Content -LiteralPath $overrideFile
            $conv = ConvertFrom-SigmaRule -Yaml $sigmaSrc -Profile 'DefenderXDR' -MappingFile $overrideFile
            $conv.Query | Should -Match 'DeviceProcessEvents'
            $conv.Query | Should -Match "CustomProcessCol contains 'ok'"

            # 5. YARA handles inline /* */ block comments without merging tokens, /s regex flag, and warns on invalid meta hash even without -ExtractThreatIntel
            $yaraSrc = @'
rule/*c*/BlockCommentAndFlags {
    meta:
        sha256 = "not-a-valid-sha256"
    strings:
        $re = /foo.*bar/is
    condition:
        $re
}
'@
            $yw = $null
            $yRes = @(ConvertFrom-YaraRule -Source $yaraSrc -WarningVariable yw 3>$null)
            $yRes.Count | Should -Be 1
            $yRes[0].DisplayName | Should -Be '[YARA] BlockCommentAndFlags'
            $yRes[0].Query | Should -Match '\(\?is\)foo\.\*bar'
            ($yRes[0].Warnings -join "`n") | Should -Match 'Skipped invalid YARA meta sha256'

            # 6. HTML report and JUnit XML include ExchangeBlockedDomains and ThreatIntelIndicators
            InModuleScope Drover {
                $b = [PSCustomObject]@{
                    Name = 'ex-ti-bundle'
                    AnalyticRules = @(); HuntingQueries = @(); ContentHubSolutions = @()
                    Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @()
                    ThreatIntelIndicators = @([PSCustomObject]@{ Name = 'Bad IP'; IndicatorKind = 'ipv4'; RawValue = '203.0.113.5'; TlpLevel = 'TLP:AMBER' })
                    ExchangeBlockedDomains = @([PSCustomObject]@{ Value = 'phish.example'; ListType = 'Sender'; Remove = $false; Notes = 'Blocked phishing domain' })
                }
                $html = Render-DroverHtmlReport -Bundle $b -Validation (New-DroverValidationReport)
                $html | Should -Match 'ExchangeBlockDomain'
                $html | Should -Match 'phish\.example'

                $junit = Build-DroverJUnitXml -Bundle $b -Validation (New-DroverValidationReport)
                $junit | Should -Match 'Drover\.ThreatIntel'
                $junit | Should -Match 'Drover\.ExchangeBlockDomain'
                $junit | Should -Match 'phish\.example'
            }
        }
        finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Handles PS 5.1-safe YAML float parsing, nested ARM contentTemplates params, alertRules/actions exclusion, and ARM workbook unwrapping' {
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-ps48-" + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            InModuleScope Drover -Parameters @{ tmp = $tmp } {
                # 1. YAML float and negative int parsing uses .NET Framework 4.8-compatible 4-arg TryParse
                $doc = ConvertFrom-DroverYaml "score: 0.75`nneg: -42`n"
                $doc['score'] | Should -Be 0.75
                $doc['neg'] | Should -Be -42

                # 2. ARM contentTemplates resolves inner mainTemplate parameters/variables and skips alertRules/actions
                $ctPath = Join-Path $tmp 'content-template.json'
                @'
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "resources": [
    {
      "type": "Microsoft.OperationalInsights/workspaces/providers/contentTemplates",
      "properties": {
        "mainTemplate": {
          "parameters": {
            "ruleTitle": { "type": "string", "defaultValue": "Nested Template Rule" }
          },
          "variables": {
            "ruleSev": "High"
          },
          "resources": [
            {
              "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
              "name": "33333333-4444-5555-6666-777777777777",
              "kind": "Scheduled",
              "properties": {
                "displayName": "[parameters('ruleTitle')]",
                "severity": "[variables('ruleSev')]",
                "query": "SecurityEvent | take 5"
              }
            },
            {
              "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules/actions",
              "name": "33333333-4444-5555-6666-777777777777/act1",
              "properties": { "logicAppResourceId": "/subscriptions/s/resourceGroups/r/providers/Microsoft.Logic/workflows/pb" }
            }
          ]
        }
      }
    }
  ]
}
'@ | Set-Content -LiteralPath $ctPath
                $rules = @(Load-DroverAnalyticRulesFromFile -FilePath $ctPath)
                $rules.Count | Should -Be 1
                $rules[0].DisplayName | Should -Be 'Nested Template Rule'
                $rules[0].Severity | Should -Be 'High'

                # 3. ARM deployment template workbook unwrapping and malformed workbook JSON error context
                $wbPath = Join-Path $tmp 'arm-wb.json'
                @'
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "parameters": { "wbName": { "type": "string", "defaultValue": "SOC ARM Workbook" } },
  "resources": [
    {
      "type": "Microsoft.Insights/workbooks",
      "name": "44444444-5555-6666-7777-888888888888",
      "properties": {
        "displayName": "[parameters('wbName')]",
        "category": "sentinel",
        "serializedData": "{\"version\":\"Notebook/1.0\",\"items\":[]}"
      }
    }
  ]
}
'@ | Set-Content -LiteralPath $wbPath
                $wb = Load-DroverWorkbookFromFile -FilePath $wbPath
                $wb.Id | Should -Be '44444444-5555-6666-7777-888888888888'
                $wb.DisplayName | Should -Be 'SOC ARM Workbook'
                $wb.SerializedData | Should -Match '"items":\[\]'

                $badWbPath = Join-Path $tmp 'bad-wb.json'
                '{broken' | Set-Content -LiteralPath $badWbPath
                { Load-DroverWorkbookFromFile -FilePath $badWbPath } | Should -Throw '*Invalid workbook JSON*bad-wb.json*'

                # 4. PowerShell Threat Intel refanging, IPv4-mapped IPv6, punycode trailing hyphen rejection, nested MISP objects, and JSON error context
                (Convert-DroverRefangIndicator 'hxxps[:]//evil[dot]example/p') | Should -Be 'https://evil.example/p'
                (Convert-DroverRefangIndicator 'user[@]evil{.}example') | Should -Be 'user@evil.example'
                (Resolve-DroverIndicatorPattern -RawValue '::ffff:198.51.100.1').Kind | Should -Be 'ipv6'
                (Resolve-DroverIndicatorPattern -RawValue 'evil.xn--p1ai-' -AllowFilenames $false) | Should -BeNullOrEmpty
                (Resolve-DroverIndicatorPattern -RawValue 'evil.xn--p1ai' -AllowFilenames $false).Kind | Should -Be 'domain'
                { Parse-DroverThreatIntel -Content '{broken' -Format 'Stix' -SourcePath 'feed.json' } | Should -Throw '*Invalid Stix JSON*feed.json*'
                $nestedMisp = '{"Event":{"Attribute":[{"value":"top.example","to_ids":true}],"Object":[{"Attribute":[{"value":"nested.example","to_ids":true},{"value":"ignored.example","to_ids":0}]}]}}'
                $mispInds = Parse-DroverThreatIntel -Content $nestedMisp -Format 'Misp'
                $mispInds.Count | Should -Be 2
                ($mispInds | ForEach-Object { $_.RawValue }) | Should -Contain 'top.example'
                ($mispInds | ForEach-Object { $_.RawValue }) | Should -Contain 'nested.example'

                # 5. Exchange entry normalization/validation, KQL comment-safe RE2 check, and STIX IPv6 zone-ID rejection
                (Format-DroverExchangeEntry -RawValue 'https://phish.example/login' -ListType 'Sender') | Should -Be 'phish.example'
                (Test-DroverExchangeEntry -Value 'evil.xn--p1ai-' -ListType 'Sender') | Should -Match 'Invalid domain'
                (Test-DroverExchangeEntry -Value 'evil.xn--p1ai' -ListType 'Sender') | Should -BeNullOrEmpty

                $exTxt = Join-Path $tmp 'ex-domains.txt'
                "https://phish.example/a`n-unblock.example`n" | Set-Content -LiteralPath $exTxt
                $exRes = @(Import-DroverExchangeBlockedDomain -Path $exTxt -WhatIf)
                $exRes.Count | Should -Be 1
                $exRes[0].DisplayName | Should -Be 'phish.example'

                $kqlRep = New-DroverValidationReport
                Test-DroverKqlStatic -Query "SecurityEvent | where Url == 'https://a.example' // matches regex '(?=foo)'" -ResourceType 'AnalyticRule' -ResourceName 'CommentOk' -SourcePath 'r.yaml' -Report $kqlRep
                @($kqlRep.Issues | Where-Object { $_.Code -eq 'DR-KQL-008' }).Count | Should -Be 0
                (Test-DroverRe2Incompatibility '[\](?=foo)]') | Should -BeNullOrEmpty
                (Test-DroverRe2Incompatibility '[\]a](?=foo)') | Should -Match 'lookahead'
                (Test-DroverRe2Incompatibility '(?>abc)') | Should -Match 'atomic'

                $tiZoneRep = New-DroverValidationReport
                Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]@{ Name = 'ZoneIp'; Pattern = "[ipv6-addr:value = 'fe80::1%eth0']"; PatternType = 'stix'; Confidence = 80 }) -Report $tiZoneRep
                @($tiZoneRep.Issues | Where-Object { $_.Code -eq 'DR-TI-004' }).Count | Should -Be 1

                # 6. Overlay queryAppend rejects unterminated strings & unbalanced parens, and invalid overlay YAML includes path
                $badQ1 = Build-DroverOverlaySuffix @{ queryAppend = "| where Account != 'unterminated" }
                $badQ1.Suffix | Should -Be ''
                ($badQ1.Problems -join ' ') | Should -Match 'unterminated'

                $badQ2 = Build-DroverOverlaySuffix @{ queryAppend = "| where (Account == 'a'" }
                $badQ2.Suffix | Should -Be ''
                ($badQ2.Problems -join ' ') | Should -Match 'unbalanced'

                $goodQ = Build-DroverOverlaySuffix @{ queryAppend = "| where Account !in~ ('svc-ci')" }
                $goodQ.Problems.Count | Should -Be 0
                $goodQ.Suffix | Should -Match "svc-ci"

                $badOvFile = Join-Path $tmp 'bad-overlay.yaml'
                "rules:`n`tbad: 1`n" | Set-Content -LiteralPath $badOvFile
                { Load-DroverOverlayFiles -Paths @($badOvFile) } | Should -Throw '*Invalid overlay YAML*bad-overlay.yaml*'
            }

            # 7. Per-file load error isolation in bulk Import-Drover* cmdlets (corrupt file reports failure while valid sibling still imports)
            $mock = New-DroverMockClient -WorkspaceName 'ws-ps52'
            Set-DroverTestClient -Client $mock

            $wbDir = Join-Path $tmp 'wbs'; New-Item -ItemType Directory -Path $wbDir -Force | Out-Null
            '{broken' | Set-Content -LiteralPath (Join-Path $wbDir '01-bad.json')
            '{"version":"Notebook/1.0","items":[]}' | Set-Content -LiteralPath (Join-Path $wbDir '02-good.json')
            $wbErrs = $null
            $wbRes = @(Import-DroverWorkbook -Path $wbDir -ErrorVariable wbErrs -ErrorAction SilentlyContinue)
            (@($wbRes | Where-Object Succeeded)).Count | Should -Be 1
            (@($wbRes | Where-Object { -not $_.Succeeded })).Count | Should -Be 1
            (@($wbErrs | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'WorkbookLoadFailed*' })).Count | Should -Be 1

            $wlDir = Join-Path $tmp 'wls'; New-Item -ItemType Directory -Path $wlDir -Force | Out-Null
            '{broken' | Set-Content -LiteralPath (Join-Path $wlDir '01-bad.json')
            "User,Dept`nalice,SecOps`n" | Set-Content -LiteralPath (Join-Path $wlDir '02-good.csv')
            $wlErrs = $null
            $wlRes = @(Import-DroverWatchlist -Path $wlDir -ErrorVariable wlErrs -ErrorAction SilentlyContinue)
            (@($wlRes | Where-Object Succeeded)).Count | Should -Be 1
            (@($wlRes | Where-Object { -not $_.Succeeded })).Count | Should -Be 1
            (@($wlErrs | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'WatchlistLoadFailed*' })).Count | Should -Be 1

            $tiDir = Join-Path $tmp 'tis'; New-Item -ItemType Directory -Path $tiDir -Force | Out-Null
            '{broken' | Set-Content -LiteralPath (Join-Path $tiDir '01-bad.json')
            "198.51.100.42`n" | Set-Content -LiteralPath (Join-Path $tiDir '02-good.txt')
            $tiErrs = $null
            $tiRes = @(Import-DroverThreatIntel -Path $tiDir -ErrorVariable tiErrs -ErrorAction SilentlyContinue)
            (@($tiRes | Where-Object Succeeded)).Count | Should -Be 1
            (@($tiRes | Where-Object { -not $_.Succeeded })).Count | Should -Be 1
            (@($tiErrs | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'ThreatIntelLoadFailed*' })).Count | Should -Be 1

            # 8. Multi-file Exchange import and Get-DroverFalsePositiveFix filtering/export work without comma-array double-wrapping
            $exDir = Join-Path $tmp 'ex-multi'; New-Item -ItemType Directory -Path $exDir -Force | Out-Null
            "one.example`n" | Set-Content -LiteralPath (Join-Path $exDir 'a.txt')
            "two.example`n" | Set-Content -LiteralPath (Join-Path $exDir 'b.txt')
            $exMultiRes = @(Import-DroverExchangeBlockedDomain -Path $exDir -WhatIf)
            $exMultiRes.Count | Should -Be 2

            $allFp = @(Get-DroverFalsePositiveFix)
            $allFp.Count | Should -BeGreaterThan 0
            $firstFpId = $allFp[0].Id
            $oneFp = @(Get-DroverFalsePositiveFix -Id $firstFpId)
            $oneFp.Count | Should -Be 1
            $oneFp[0].Id | Should -Be $firstFpId
            $fpExport = Join-Path $tmp 'fp-out.yaml'
            Get-DroverFalsePositiveFix -Id $firstFpId -ExportPath $fpExport -WhatIf | Out-Null
            Test-Path -LiteralPath $fpExport | Should -BeFalse
            Get-DroverFalsePositiveFix -Id $firstFpId -ExportPath $fpExport | Out-Null
            Test-Path -LiteralPath $fpExport | Should -BeTrue

            # 9. New-DroverBundleScaffold -WhatIf makes zero writes, and Set-DroverAnalyticRule validates -AppendQuery KQL balance
            $scaffoldDir = Join-Path $tmp 'scaffold-dry'
            New-DroverBundleScaffold -Path $scaffoldDir -WhatIf | Out-Null
            Test-Path -LiteralPath $scaffoldDir | Should -BeFalse
            { Set-DroverAnalyticRule -Name 'Anything' -AppendQuery '| where (' } | Should -Throw '*Invalid -AppendQuery*'

            # 10. Multi-file ConvertFrom-YaraRule aggregates extracted TI from all files and isolates corrupt files in Converters
            $yaraDir = Join-Path $tmp 'yara-multi'; New-Item -ItemType Directory -Path $yaraDir -Force | Out-Null
            $yaraOut = Join-Path $tmp 'yara-out'
            @'
rule YaraMultiOne {
  meta:
    sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  strings:
    $a = "first_beacon"
  condition:
    $a
}
'@ | Set-Content -LiteralPath (Join-Path $yaraDir '01-one.yar')
            @'
rule YaraMultiTwo {
  meta:
    sha256 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  strings:
    $b = "second_beacon"
  condition:
    $b
}
'@ | Set-Content -LiteralPath (Join-Path $yaraDir '02-two.yar')
            $yaraMultiRes = @(ConvertFrom-YaraRule -Path $yaraDir -IncludeExtractedThreatIntel -OutputDirectory $yaraOut)
            $yaraMultiRes.Count | Should -Be 2
            $tiOutJson = Get-Content -LiteralPath (Join-Path $yaraOut 'yara-extracted-ti.json') -Raw
            $tiOutJson | Should -Match 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
            $tiOutJson | Should -Match 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'

            $sigDir = Join-Path $tmp 'sig-iso'; New-Item -ItemType Directory -Path $sigDir -Force | Out-Null
            "title: GoodSigma`nlogsource:`n  product: windows`n  category: process_creation`ndetection:`n  sel:`n    CommandLine|contains: whoami`n  condition: sel`n" | Set-Content -LiteralPath (Join-Path $sigDir '01-good.yaml')
            "title: Bad`n`tbroken: 1`n" | Set-Content -LiteralPath (Join-Path $sigDir '02-bad.yaml')
            $sigErrs = $null
            $sigOut = @(ConvertFrom-SigmaRule -Path $sigDir -ErrorVariable sigErrs -ErrorAction SilentlyContinue)
            $sigOut.Count | Should -Be 1
            $sigOut[0].DisplayName | Should -Be 'GoodSigma'
            (@($sigErrs | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'SigmaConvertFailed*' })).Count | Should -Be 1

            # 11. YARA // line comments are stripped safely without clobbering URLs inside string literals
            $yaraLineComment = @'
rule YaraCommentSafety {
  strings:
    $url = "https://c2.example/beacon"
    // $commented = "ignored"
  condition:
    // filesize < 500KB and
    $url
}
'@
            $ycRule = ConvertFrom-YaraRule -Source $yaraLineComment
            $ycRule.Query | Should -Match 'https://c2\.example/beacon'
            $ycRule.Query | Should -Not -Match 'ignored'

            # 12. PowerShell TI parity (SHA-512, MISP filename + ip|port, STIX TLP markings), URL STIX validation, KQL comment watchlist filtering, sovereign authority host
            InModuleScope Drover -Parameters @{ TmpDir = $tmp } {
                param($TmpDir)
                (Resolve-DroverAuthorityHost 'https://outlook.office365.us') | Should -Be 'https://login.microsoftonline.us'
                (Resolve-DroverAuthorityHost 'https://api.ti.sentinel.azure.us') | Should -Be 'https://login.microsoftonline.us'
                (Resolve-DroverAuthorityHost 'https://api.ti.sentinel.azure.cn') | Should -Be 'https://login.chinacloudapi.cn'

                $sha512 = 'a' * 128
                $mispDoc = "{`"Event`":{`"Attribute`":[{`"type`":`"filename`",`"value`":`"dropper.xyz`",`"to_ids`":true},{`"type`":`"ip-dst|port`",`"value`":`"198.51.100.9|443`",`"to_ids`":true},{`"type`":`"sha512`",`"value`":`"$sha512`",`"to_ids`":true}]}}"
                $mispParsed = Parse-DroverThreatIntel -Content $mispDoc -Format 'Misp'
                $mispParsed.Count | Should -Be 3
                ($mispParsed | Where-Object IndicatorKind -eq 'filename').Pattern | Should -Be "[file:name = 'dropper.xyz']"
                ($mispParsed | Where-Object IndicatorKind -eq 'ipv4').Pattern | Should -Be "[ipv4-addr:value = '198.51.100.9']"
                ($mispParsed | Where-Object IndicatorKind -eq 'sha512').Pattern | Should -Be "[file:hashes.'SHA-512' = '$sha512']"

                $stixRed = '{"type":"bundle","objects":[{"type":"indicator","pattern":"[domain-name:value = ''c2.evil.example'']","object_marking_refs":["marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c8"]}]}'
                $stixParsed = Parse-DroverThreatIntel -Content $stixRed -Format 'Stix' -TlpLevel 'TLP:GREEN'
                $stixParsed.Count | Should -Be 1
                $stixParsed[0].TlpLevel | Should -Be 'TLP:RED'

                $urlValRep = New-DroverValidationReport
                Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]@{ Pattern = "[url:value = 'http:///path']"; Name = 'bad1'; Confidence = 80 }) -Report $urlValRep
                Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]@{ Pattern = "[url:value = 'https://evil..example/a']"; Name = 'bad2'; Confidence = 80 }) -Report $urlValRep
                Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]@{ Pattern = "[url:value = 'https://c2.evil.example/a']"; Name = 'ok1'; Confidence = 80 }) -Report $urlValRep
                $urlValRep.ErrorCount | Should -Be 2

                $deps = Get-DroverKqlDependencies -Kql "SigninLogs`n// _GetWatchlist('commented_out')`n| where UserPrincipalName in (_GetWatchlist('active_wl'))"
                @($deps.Watchlists) | Should -Contain 'active_wl'
                @($deps.Watchlists) | Should -Not -Contain 'commented_out'

                # 13. Pass 70: parser alias & watchlist header & Exchange URL validation, drift absorb overlay safety, backup collision disambiguation, KQL identifier rewrite, backtest semicolon trim, JUnit/Markdown TLP+KQL redaction
                $p70Bundle = [PSCustomObject]@{
                    Name = 'p70-val'
                    AnalyticRules = @()
                    HuntingQueries = @()
                    ThreatIntelIndicators = @(
                        [PSCustomObject]@{ Name = 'secret-red-ioc'; RawValue = 'secret-red.evil.example'; Pattern = "[ipv4-addr:value = '999.1.1.1']"; TlpLevel = 'TLP:RED'; Confidence = 80 }
                        [PSCustomObject]@{ Name = 'public-green-ioc'; RawValue = 'green.example'; Pattern = "[domain-name:value = 'green.example']"; TlpLevel = 'TLP:GREEN'; Confidence = 80 }
                    )
                    Watchlists = @(
                        [PSCustomObject]@{ Alias = 'bad_hdr'; ItemsSearchKey = 'User'; Items = @([ordered]@{ User = 'a'; '' = 'blank' }) }
                    )
                    AutomationRules = @()
                    Workbooks = @()
                    Parsers = @(
                        [PSCustomObject]@{ FunctionAlias = '123-bad alias'; Query = 'SecurityEvent | take 1' }
                        [PSCustomObject]@{ FunctionAlias = 'DupParser'; Query = 'SecurityEvent | take 1' }
                        [PSCustomObject]@{ FunctionAlias = 'DupParser'; Query = 'SecurityEvent | take 2' }
                    )
                    ExchangeBlockedDomains = @(
                        [PSCustomObject]@{ Value = 'https://'; ListType = 'Url' }
                        [PSCustomObject]@{ Value = 'notahost'; ListType = 'Url' }
                        [PSCustomObject]@{ Value = '*.phish.example/login*'; ListType = 'Url' }
                        [PSCustomObject]@{ Value = 'https://evil.example:8443/reset'; ListType = 'Url' }
                    )
                    LoadWarnings = @()
                }
                $p70Rep = Invoke-DroverValidateBundle -Bundle $p70Bundle
                $p70Codes = @($p70Rep.Issues | ForEach-Object { $_.Code })
                $p70Codes | Should -Contain 'DR-WL-010'
                $p70Codes | Should -Contain 'DR-KP-003'
                $p70Codes | Should -Contain 'DR-KP-004'
                (@($p70Rep.Issues | Where-Object { $_.Code -eq 'DR-EX-001' })).Count | Should -Be 2

                $junitRedacted = Build-DroverJUnitXml -Bundle $p70Bundle -Validation $p70Rep -RedactThreatIntel $true
                $junitRedacted | Should -Not -Match 'secret-red-ioc'
                $junitRedacted | Should -Not -Match '999\.1\.1\.1'
                $junitRedacted | Should -Match 'public-green-ioc'
                $junitRedacted | Should -Match '\[REDACTED TLP Indicator'

                $mockPlan = [PSCustomObject]@{
                    PSTypeName = 'Drover.DeploymentPlan'; OfflineMode = $true; WorkspaceName = 'ws'
                    CreateCount = 0; UpdateCount = 2; ReplaceCount = 0; DeleteCount = 0; UploadCount = 0; UnchangedCount = 0
                    Items = @(
                        [PSCustomObject]@{ Operation = 'Update'; ResourceType = 'AnalyticRule'; DisplayName = 'RuleA'; Reason = 'Changed: query'; Changes = @([PSCustomObject]@{ Field = 'query'; Before = 'SecretTable | take 1'; After = 'SecretTable | take 2' }) }
                        [PSCustomObject]@{ Operation = 'Upload'; ResourceType = 'ThreatIntel'; DisplayName = 'secret-red-ioc'; Reason = 'Upload 1 indicator'; Changes = @() }
                    )
                }
                $mdRedacted = Render-DroverPlanMarkdown -Plan $mockPlan -RedactKql $true -RedactThreatIntel $true
                $mdRedacted | Should -Not -Match 'SecretTable'
                $mdRedacted | Should -Match '\[REDACTED KQL diff\]'
                $mdRedacted | Should -Not -Match 'secret-red-ioc'
                $mdRedacted | Should -Match '\[REDACTED TLP Indicator Batch\]'

                $rewritten = Update-DroverKqlIdentifiers -Kql "// LegacyTable comment`nLegacyTable | where Msg != 'LegacyTable' and Path != @'LegacyTable' | project OldCol" -Table 'LegacyTable' -NewTable 'NewTable' -Columns @{ OldCol = 'NewCol' }
                $rewritten | Should -Match '^// LegacyTable comment'
                $rewritten | Should -Match "`nNewTable \|"
                $rewritten | Should -Match "'LegacyTable'"
                $rewritten | Should -Match "@'LegacyTable'"
                $rewritten | Should -Match 'project NewCol'

                $btMock = New-DroverMockClient -WorkspaceName 'ws-bt'
                $script:btCapturedKql = $null
                $btMock.QueryHandler = { param($kql, $ts) $script:btCapturedKql = $kql; [PSCustomObject]@{ Columns = @('Count'); Rows = @([PSCustomObject]@{ Count = 3 }) } }
                $btRule = New-DroverAnalyticRuleObject -Id 'bt-1' -DisplayName 'SemicolonRule' -Query "SecurityEvent | take 5;`n"
                $btRes = Invoke-DroverBacktest -Client $btMock -Rules @($btRule) -Days 7 -MaxAlertsPerDay 30 -RequireData $false
                $btRes.Count | Should -Be 1
                $btRes[0].Verdict | Should -Be 'ok'
                $script:btCapturedKql | Should -Not -Match ';\s*\| count'

                $colMock = New-DroverMockClient -WorkspaceName 'ws-col'
                $colMock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'a/b' -DisplayName 'One' -Query 'SecurityEvent | take 1'))
                $colMock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'a:b' -DisplayName 'Two' -Query 'SecurityEvent | take 2'))
                $bak = Invoke-DroverBackupCreate -Client $colMock
                @($bak.Manifest.Files.Keys | Where-Object { $_ -like 'raw/alertRules/*' }).Count | Should -Be 2

                $absDir = Join-Path $TmpDir 'abs-ov'; New-Item -ItemType Directory -Path $absDir -Force | Out-Null
                $absFile = Join-Path $absDir 'rule.yaml'
                "id: abs-1`nname: AbsorbRule`nquery: SecurityEvent | take 5`nseverity: High`nenabled: true`n" | Set-Content -LiteralPath $absFile
                $absMock = New-DroverMockClient -WorkspaceName 'ws-abs'
                $absMock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'abs-1' -DisplayName 'AbsorbRule' -Severity 'Medium' -Query "SecurityEvent | take 5`n| where CustomManualEdit == 1"))
                $absBundle = [PSCustomObject]@{
                    Name = 'abs-b'
                    AnalyticRules = @((New-DroverAnalyticRuleObject -Id 'abs-1' -DisplayName 'AbsorbRule' -Severity 'High' -Query 'SecurityEvent | take 5' -SourcePath $absFile))
                    HuntingQueries = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); ExchangeBlockedDomains = @()
                    Overlays = @{ 'abs-1' = @{ queryAppend = '| where ExpectedOverlay == 1' } }
                    LoadWarnings = @()
                }
                $driftRes = Invoke-DroverDriftDetect -Bundle $absBundle -Client $absMock -Absorb $true
                (@($driftRes.Warnings | Where-Object { $_ -like '*kept Git vendor query unchanged*' })).Count | Should -Be 1
                (Get-Content -LiteralPath $absFile -Raw) | Should -Match 'SecurityEvent \| take 5'
                (Get-Content -LiteralPath $absFile -Raw) | Should -Not -Match 'CustomManualEdit'

                # 14. Pass 73: Sigma |fieldref, YARA SHA-512 extraction, KQL extract/extract_all/replace_regex RE2 check, multi-doc YAML absorb safety, and China Exchange authority host
                (Resolve-DroverAuthorityHost 'https://partner.outlook.cn') | Should -Be 'https://login.chinacloudapi.cn'

                $sigFrYaml = "title: FieldRefRule`nlogsource:`n  product: windows`n  category: process_creation`ndetection:`n  sel:`n    Image|fieldref: ParentImage`n    CommandLine|fieldref|contains|cased: Image`n  condition: sel`nlevel: high`n"
                $sigFrRules = Convert-DroverSigmaYaml -YamlText $sigFrYaml -Profile 'DefenderXDR'
                $sigFrRules.Count | Should -Be 1
                $sigFrRules[0].Query | Should -Match 'FolderPath =~ InitiatingProcessFolderPath'
                $sigFrRules[0].Query | Should -Match 'ProcessCommandLine contains_cs FolderPath'
                { Convert-DroverSigmaYaml -YamlText "title: BadFR`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    Image|fieldref|re: ParentImage`n  condition: sel`n" } | Should -Throw '*fieldref*'

                $y512 = 'd' * 128
                $y512Res = Convert-DroverYaraSource -Source "rule YaraSha512 { meta: sha512 = `"$y512`" strings: `$a = `"needle`" condition: `$a }" -ExtractThreatIntel $true
                $y512Res.ExtractedIndicators.Count | Should -Be 1
                $y512Res.ExtractedIndicators[0].IndicatorKind | Should -Be 'sha512'
                $y512Res.ExtractedIndicators[0].Pattern | Should -Be "[file:hashes.'SHA-512' = '$y512']"
                ($y512Res.AnalyticRules[0].Warnings -join ' ') | Should -Match 'SHA-512'

                $reFnRep = New-DroverValidationReport
                Test-DroverKqlStatic -Query "SecurityEvent | extend a = extract(@'(?<=user=)\w+', 0, CommandLine) | extend b = extract_all(@'(?!adm)\w+', CommandLine) | extend c = replace_regex(CommandLine, @'(a+)\1', '`$1')" -ResourceType 'AnalyticRule' -ResourceName 'ReFnRule' -SourcePath 'r.yaml' -Report $reFnRep
                (@($reFnRep.Issues | Where-Object { $_.Code -eq 'DR-KQL-008' })).Count | Should -Be 3

                $multiAbsFile = Join-Path $TmpDir 'multi-doc.yaml'
                $multiAbsText = "id: m1`nname: First`nquery: SecurityEvent | take 1`n---`nid: m2`nname: Second`nquery: SecurityEvent | take 2`n"
                [System.IO.File]::WriteAllText($multiAbsFile, $multiAbsText)
                $multiMock = New-DroverMockClient -WorkspaceName 'ws-multi'
                $multiMock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'm1' -DisplayName 'First' -Severity 'High' -Query 'SecurityEvent | take 99'))
                $multiBundle = [PSCustomObject]@{
                    Name = 'm-b'
                    AnalyticRules = @((New-DroverAnalyticRuleObject -Id 'm1' -DisplayName 'First' -Severity 'Low' -Query 'SecurityEvent | take 1' -SourcePath $multiAbsFile))
                    HuntingQueries = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); ExchangeBlockedDomains = @()
                    Overlays = $null; LoadWarnings = @()
                }
                $multiDrift = Invoke-DroverDriftDetect -Bundle $multiBundle -Client $multiMock -Absorb $true
                (@($multiDrift.Warnings | Where-Object { $_ -like '*multiple YAML documents*' })).Count | Should -Be 1
                [System.IO.File]::ReadAllText($multiAbsFile) | Should -Be $multiAbsText
            }
        }
        finally {
            Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'Turns YARA rules into the same detections as the CLI, and updates what earlier releases deployed' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/yara-rules.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            foreach ($c in $Shared.cases) {
                $rules = (Convert-DroverYaraSource -Source $c.yara).AnalyticRules
                foreach ($part in $c.where) { $rules[0].Query.Contains($part) | Should -BeTrue -Because "$($c.name): $($rules[0].Query)" }
                @($rules | Where-Object { $_.DisplayName -notlike '`[YARA`] *' }).Count | Should -Be 0
                if ($c.name -notlike 'escaped*') { continue }
                $rules[0].Description | Should -BeExactly 'Says "hi" | Author: SOC'
                "$($rules[0].Severity)|$($rules[0].Tactics -join ',')|$($rules[0].Techniques -join ',')|$($rules[0].SubTechniques -join ',')" | Should -BeExactly 'Medium|DefenseEvasion|T1027,T1059|T1027.004'
            }
            (Convert-DroverYaraSource -Source $Shared.cases[1].yara).AnalyticRules.Count | Should -Be 2
            { Convert-DroverYaraSource -Source 'rule Open { strings: $a = "x" condition: $a' } | Should -Throw "*'Open' has no closing*"

            foreach ($release in 0, 1) {
                foreach ($kind in @{ Kind = 'AnalyticRule'; List = 'AnalyticRules'; Ids = $Shared.former.rule }, @{ Kind = 'HuntingQuery'; List = 'HuntingQueries'; Ids = $Shared.former.hunt }) {
                    $convert = { (Convert-DroverYaraSource -Source $Shared.former.yara -OutputKind $kind.Kind).($kind.List) }
                    $client = New-DroverMockClient -WorkspaceName 'ws-yara'
                    $old = @(& $convert)[0]; $old.Id = $kind.Ids[$release]; $old.DisplayName = 'Old'; $old.FormerIds = @()
                    $client.($kind.List).Add($old)
                    $bundle = [PSCustomObject]@{ Name = 'b'; ContentHubSolutions = @(); AnalyticRules = @(); HuntingQueries = @(); ThreatIntelIndicators = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); LoadWarnings = @() }
                    $bundle.($kind.List) = @(& $convert)
                    [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $client)
                    @($client.($kind.List) | ForEach-Object { "$($_.Id) $($_.DisplayName)" }) -join ',' | Should -BeExactly "$($kind.Ids[$release]) [YARA] Old"
                }
            }
        }
    }

    It 'Compiles YARA conditions fail-closed and matches every meta hash in native PowerShell' {
        InModuleScope Drover {
            $preds = [ordered]@{ '$a' = 'A'; '$b' = 'B'; '$c' = 'C' }
            $compile = { param($c, $hex = @()) Convert-DroverYaraCondition -RuleName 'R' -Condition $c -Predicates $preds -HexSkipped $hex }
            (& $compile '$a and $b or $c') | Should -BeExactly 'A and B or C'
            (& $compile '$a and ($b or $c)') | Should -BeExactly 'A and (B or C)'
            (& $compile '$a or $b and not $c') | Should -BeExactly 'A or B and not(C)'
            (& $compile 'not ($a or $b)') | Should -BeExactly 'not(A or B)'
            (& $compile 'any of them') | Should -BeExactly '(A or B or C)'
            (& $compile 'none of ($a, $b)') | Should -BeExactly 'not(A or B)'
            (& $compile '50% of them') | Should -BeExactly '((toint(A) + toint(B) + toint(C)) >= 2)'

            { & $compile '$h and $a' @('$h') } | Should -Throw '*binary-only hex string*'
            { & $compile 'all of them' @('$h') } | Should -Throw '*binary-only hex string*'
            { & $compile '$a and $zz' } | Should -Throw '*undefined string identifier*'
            { & $compile 'OtherRule and $a' } | Should -Throw '*unsupported identifier*'
            foreach ($bad in '$a $b', '$a and', '($a', '$a)', 'and $a', '$a == 1', '4 of them', '101% of them', '99999999999 of them') {
                { & $compile $bad } | Should -Throw "YARA rule 'R'*" -Because "'$bad' is not a translatable condition"
            }

            # A string value that looks like another identifier must survive untouched
            $lit = Convert-DroverYaraSource -Source 'rule Lit { strings: $a = "needle" $b = "x $a y" condition: any of them }'
            $lit.AnalyticRules[0].Query | Should -Match "contains_cs 'x \`$a y'"

            $h1 = 'a' * 64; $h2 = 'b' * 64; $m1 = 'c' * 32
            $many = Convert-DroverYaraSource -ExtractThreatIntel $true -Source "rule Many { meta: hash = `"$h1`" hash = `"$h2`" hash1 = `"$h1`" md5_1 = `"$m1`" strings: `$a = `"needle`" condition: `$a }"
            $many.ExtractedIndicators.Count | Should -Be 3
            ($many.ExtractedIndicators | Where-Object IndicatorKind -eq 'md5').Confidence | Should -Be 75
            $many.AnalyticRules[0].Query | Should -Match "where \(SHA256 in~ \('$h1', '$h2'\) or MD5 in~ \('$m1'\)\) or \(TelemetryText contains_cs 'needle'\)"

            # Hash-only rules used to deploy as 'where false' without a word
            $only = Convert-DroverYaraSource -Source "rule Only { meta: sha256 = `"$h1`" strings: `$h = { 4D 5A 90 } condition: `$h }"
            $only.AnalyticRules[0].Query | Should -Match "where SHA256 in~ \('$h1'\)`n"
            $sec = Convert-DroverYaraSource -TargetMode 'SecurityEvent' -Source "rule Sec { meta: sha256 = `"$h1`" condition: false }"
            ($sec.AnalyticRules[0].Warnings -join "`n") | Should -Match 'no file hash columns'
            ($sec.AnalyticRules[0].Warnings -join "`n") | Should -Match 'never returns results'
        }
    }

    It 'Decodes KQL string literals before checking RE2 compatibility' {
        InModuleScope Drover {
            $hits = {
                param($q)
                $rep = New-DroverValidationReport
                Test-DroverKqlStatic -Query $q -ResourceType 'AnalyticRule' -ResourceName 'r' -SourcePath 'r.yaml' -Report $rep
                @($rep.Issues | Where-Object { $_.Code -eq 'DR-KQL-008' }).Count
            }
            (& $hits 'T | extend a = extract(@"user=''(?<=x)\w+", 0, C)') | Should -Be 1
            (& $hits 'T | extend a = replace_regex(strcat(A, ",", B), @"(a+)\1", "z")') | Should -Be 1
            (& $hits 'T | where C matches regex "(a+)\\1"') | Should -Be 1
            (& $hits 'T | where C matches regex h@"it''s (?!bad)"') | Should -Be 1
            (& $hits 'T | extend a = extract(@"user=''(\w+)", 1, C), b = replace_regex(C, @"\s+", " ")') | Should -Be 0
            (& $hits 'T | where C matches regex "C:\\\\1"') | Should -Be 0
            (& $hits 'T | extend a = replace_regex(C') | Should -Be 0
        }
    }

    It 'Makes an edit again on what someone else just saved' {
        InModuleScope Drover {
            $rest = @{ Target = (New-DroverWorkspaceTarget -SubscriptionId 's' -ResourceGroupName 'r' -WorkspaceName 'w'); Kind = 'Rest' }
            $rule = New-DroverAnalyticRuleObject -Id '11111111-1111-4111-8111-111111111111' -DisplayName 'R' -Query 'T' -Severity 'Low'
            Mock Invoke-DroverHttp {
                if ($Method -eq 'GET') { return @{ etag = "e$($script:Version)"; kind = 'Scheduled'; properties = @{ severity = 'Low'; description = "by someone else $($script:Version)" } } }
                $script:Puts++; $Body.etag | Should -Be "e$($script:Version)"
                if ($script:Rejections-- -gt 0) { $script:Version++; $e = [InvalidOperationException]::new('changed'); $e.Data['StatusCode'] = 412; throw $e }
                $script:Saved = $Body
            }
            $edit = { Invoke-DroverClient -Client $rest -Action 'EditAnalyticRule' -Payload @{ Rule = $rule; Edit = @{ severity = 'High' } } }
            $script:Version = 1; $script:Puts = 0; $script:Rejections = 2
            & $edit
            "$($script:Saved.properties.severity)|$($script:Saved.properties.description)|$($script:Puts)" | Should -Be 'High|by someone else 3|3'
            $script:Puts = 0; $script:Rejections = 9
            $edit | Should -Throw '*changed*'
            $script:Puts | Should -Be 3
        }
    }

    It 'Puts a watchlist back when its replacement cannot be created' {
        InModuleScope Drover {
            $rest = @{ Target = (New-DroverWorkspaceTarget -SubscriptionId 's' -ResourceGroupName 'r' -WorkspaceName 'w'); Kind = 'Rest' }
            $wl = [PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'VIP'; Description = ''; Provider = 'Drover'; SourcePath = $null; ItemsSearchKey = 'K2'; Labels = @(); DefaultDuration = 'P14D'; RawCsvContent = "K1,K2`nx,z"; Items = @(@{ K1 = 'x'; K2 = 'z' }) }
            Mock Start-Sleep {}
            Mock Invoke-DroverHttp {
                if ($Url -like '*/watchlistItems*') { return @{ value = @(@{ name = '1'; properties = @{ itemsKeyValue = [ordered]@{ K1 = 'x'; K2 = 'y' } } }) } }
                if ($Method -eq 'GET') { return $script:LiveList }
                if ($Method -eq 'DELETE') { $script:LiveList = $null; return }
                if ($script:Conflicts-- -gt 0) { $e = [InvalidOperationException]::new('conflict'); $e.Data['StatusCode'] = 409; throw $e }
                if ($script:Reject -and $Body.properties.itemsSearchKey -eq 'K2') { throw 'rejected' }
                $script:LiveList = $Body
            }
            foreach ($case in @{ Conflicts = 0; Reject = $false; Key = 'K2'; Row = 'x,z' }, @{ Conflicts = 2; Reject = $false; Key = 'K2'; Row = 'x,z' }, @{ Conflicts = 0; Reject = $true; Key = 'K1'; Row = 'x,y' }) {
                $script:LiveList = @{ properties = @{ watchlistAlias = 'Vip'; displayName = 'VIP'; itemsSearchKey = 'K1'; defaultDuration = 'P30D'; labels = @('a') } }
                $script:Conflicts = $case.Conflicts; $script:Reject = $case.Reject
                $work = { Invoke-DroverClient -Client $rest -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl } }
                if ($case.Reject) { $work | Should -Throw '*rejected The previous version was put back (1 rows)*' } else { & $work }
                $script:LiveList.properties.itemsSearchKey | Should -Be $case.Key
                $script:LiveList.properties.rawContent.Replace('"', '') | Should -Match $case.Row
                if ($case.Reject) { $script:LiveList.properties.defaultDuration | Should -Be 'P30D' }
            }

            # A file without rows keeps the live ones, or changes nothing when they do not fit the new search key
            $script:Conflicts = 0; $script:Reject = $false; $wl.Items = @(); $wl.RawCsvContent = 'K1,K2'
            $script:LiveList = @{ properties = @{ watchlistAlias = 'Vip'; itemsSearchKey = 'K1' } }
            Invoke-DroverClient -Client $rest -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
            $script:LiveList.properties.rawContent.Replace('"', '') | Should -Match 'x,y'
            $script:LiveList = @{ properties = @{ watchlistAlias = 'Vip'; itemsSearchKey = 'K1' } }; $wl.ItemsSearchKey = 'K3'
            { Invoke-DroverClient -Client $rest -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl } } | Should -Throw "*no value for the new search key 'K3'*"
            $script:LiveList | Should -Not -BeNullOrEmpty
        }
    }

    It 'Never deletes a live rule because its kind changed' {
        InModuleScope Drover -Parameters @{ State = (Join-Path ([System.IO.Path]::GetTempPath()) "drover-kind-$([Guid]::NewGuid().ToString('N')).json") } {
            param($State)
            try {
                $first = '11111111-1111-4111-8111-111111111111'; $second = '22222222-2222-4222-8222-222222222222'
                $bundle = {
                    param([string]$Id, [string]$Kind)
                    $b = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                    $b.AnalyticRules = @(New-DroverAnalyticRuleObject -Id $Id -DisplayName "Rule $Kind" -Kind $Kind -Query 'SigninLogs | take 1' -Severity 'Low'); $b
                }
                $client = New-DroverMockClient -WorkspaceName 'ws-kind'
                [void](Invoke-DroverDeployBundle -Bundle (& $bundle $first 'Scheduled') -Client $client -StatePath $State)
                $client.WriteCalls.Clear()
                $refused = Invoke-DroverDeployBundle -Bundle (& $bundle $first 'NRT') -Client $client -StatePath $State -Prune $true
                $refused.Results[0].Succeeded | Should -BeFalse
                $refused.Results[0].Message | Should -Match 'cannot turn a Scheduled rule into a NRT rule'
                $client.WriteCalls.Count | Should -Be 0

                # The way the message describes: the new rule first, then the old one goes
                [void](Invoke-DroverDeployBundle -Bundle (& $bundle $second 'NRT') -Client $client -StatePath $State -Prune $true)
                $client.WriteCalls -join ',' | Should -Be "AnalyticRule:Rule NRT,DeleteAnalyticRule:$first"

                # Against the API as well: it reads the live rule and stops
                $rest = @{ Target = (New-DroverWorkspaceTarget -SubscriptionId 's' -ResourceGroupName 'r' -WorkspaceName 'w'); Kind = 'Rest' }
                $script:Methods = [System.Collections.Generic.List[string]]::new()
                Mock Invoke-DroverHttp { $script:Methods.Add($Method); @{ kind = 'Scheduled'; properties = @{} } }
                { Invoke-DroverClient -Client $rest -Action 'UpsertAnalyticRule' -Payload @{ Rule = (& $bundle $first 'NRT').AnalyticRules[0] } } | Should -Throw '*Give this rule a new id*'
                $script:Methods | Should -Not -Contain 'DELETE'
            }
            finally { if (Test-Path -LiteralPath $State) { Remove-Item -LiteralPath $State -Force } }
        }
    }

    It 'Blocks the other domains when Exchange refuses one' {
        InModuleScope Drover -Parameters @{ List = (Join-Path $TestDrive 'domains.txt') } {
            param($List)
            $all = 0..119 | ForEach-Object { "bad$_.example" }
            Set-Content -LiteralPath $List -Value $all
            $script:Live = [System.Collections.Generic.HashSet[string]]::new(); $script:Calls = 0; $script:Status = 400
            Mock Invoke-DroverExchangeCmdlet {
                if ($CmdletName -like 'Get-*') { return @($script:Live | ForEach-Object { [PSCustomObject]@{ Value = $_ } }) }
                $script:Calls++
                foreach ($e in $Parameters.Entries) {
                    # Like Exchange: what comes before the refused entry may have been carried out
                    if ($e -eq 'bad60.example') { $x = [InvalidOperationException]::new('refused'); $x.Data['StatusCode'] = $script:Status; throw $x }
                    if ($CmdletName -like 'New-*') { [void]$script:Live.Add($e) } else { [void]$script:Live.Remove($e) }
                }
            }
            $res = @(Import-DroverExchangeBlockedDomain -Path $List -ErrorAction SilentlyContinue -ErrorVariable problems)
            $res.Count | Should -Be 120
            ($res | Where-Object { -not $_.Succeeded }).DisplayName | Should -Be 'bad60.example'
            $script:Live.Count | Should -Be 119
            "$problems" | Should -Match "Could not block 'bad60.example': refused"

            [void]$script:Live.Add('bad60.example')
            $res = @(Remove-DroverExchangeBlockedDomain -Domain $all -ErrorAction SilentlyContinue)
            ($res | Where-Object { -not $_.Succeeded }).DisplayName | Should -Be 'bad60.example'
            $script:Live.Count | Should -Be 1

            # Without permission there is no point in splitting or going on
            $script:Status = 403; $script:Calls = 0; $script:Live.Clear()
            Mock Invoke-DroverExchangeCmdlet { $script:Calls++; $x = [InvalidOperationException]::new('denied'); $x.Data['StatusCode'] = 403; throw $x }
            @(Import-DroverExchangeBlockedDomain -Path $List -ErrorAction SilentlyContinue | Where-Object Succeeded).Count | Should -Be 0
            $script:Calls | Should -Be 1
        }
    }

    It 'Refuses a state file that another deployment is using' {
        InModuleScope Drover -Parameters @{ State = (Join-Path $TestDrive 'locked/state.json') } {
            param($State)
            $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
            $bundle.AnalyticRules = @(New-DroverAnalyticRuleObject -Id '11111111-1111-4111-8111-111111111111' -DisplayName 'R' -Query 'T' -Severity 'Low')
            $client = New-DroverMockClient -WorkspaceName 'ws-lock'
            $lock = Open-DroverStateLock $State
            try {
                { Invoke-DroverDeployBundle -Bundle $bundle -Client $client -StatePath $State } | Should -Throw '*Another deployment is using the state file*'
                $client.WriteCalls.Count | Should -Be 0
                (Invoke-DroverDeployBundle -Bundle $bundle -Client $client -StatePath $State -DryRun $true).FailedCount | Should -Be 0
            }
            finally { Close-DroverStateLock $lock }
            (Invoke-DroverDeployBundle -Bundle $bundle -Client $client -StatePath $State).FailedCount | Should -Be 0
            Test-Path -LiteralPath "$State.lock" | Should -BeFalse
            @((Load-DroverState $State).Resources).Count | Should -Be 1
            # A deployment that fails lets go of it too
            Mock Build-DroverDeploymentPlan { throw 'no plan' }
            { Invoke-DroverDeployBundle -Bundle $bundle -Client $client -StatePath $State } | Should -Throw '*no plan*'
            Close-DroverStateLock (Open-DroverStateLock $State)
        }
    }

    It 'Builds the right command line in the pipeline templates' {
        # Runs the script of a template with a stand-in for the CLI
        $run = {
            param([string]$Template, [hashtable]$Settings)
            $lines = [System.IO.File]::ReadAllLines((Join-Path $script:RepoRoot "azure-pipelines/templates/$Template"))
            $start = [Array]::FindIndex($lines, [Predicate[string]] { param($l) $l -match '^\s+script: \|$' })
            $indent = $lines[$start + 1].Length - $lines[$start + 1].TrimStart().Length
            $body = for ($i = $start + 1; $i -lt $lines.Length -and ($lines[$i].Trim() -eq '' -or $lines[$i].Length - $lines[$i].TrimStart().Length -ge $indent); $i++) { if ($lines[$i].Trim()) { $lines[$i].Substring($indent) } else { '' } }
            $code = ($body -join "`n") -replace '(?m)^(\s*)exit ', '$1return '
            $names = @([regex]::Matches(($lines -join "`n"), 'DROVER_[A-Z_]+') | ForEach-Object Value | Select-Object -Unique) + 'BUILD_ARTIFACTSTAGINGDIRECTORY', 'AGENT_TEMPDIRECTORY'
            $saved = @{}; foreach ($n in $names) { $saved[$n] = [Environment]::GetEnvironmentVariable($n); [Environment]::SetEnvironmentVariable($n, $Settings[$n]) }
            $env:BUILD_ARTIFACTSTAGINGDIRECTORY = "$TestDrive"; $env:AGENT_TEMPDIRECTORY = "$TestDrive"
            try { $script:CliArgs = $null; function drover { $script:CliArgs = $args; $global:LASTEXITCODE = 0 }; [void](. ([scriptblock]::Create($code)) 6>$null); $script:CliArgs -join ' ' }
            finally { foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) } }
        }
        $common = @{ DROVER_MANIFEST = 'drover.yaml'; DROVER_WORKSPACE = 'ws'; DROVER_STATE = 'state.json'; DROVER_PRUNE = 'True'; DROVER_SYNC_REVOCATIONS = 'True'; DROVER_CONFIRM_DESTRUCTIVE = 'True' }
        & $run 'drover-deploy.yml' $common | Should -Match '^apply drover.yaml --prune --sync-revocations .*--workspace ws --state state.json --yes$'
        & $run 'drover-deploy.yml' ($common + @{ DROVER_EXCHANGE_DOMAINS = 'a.txt, b.txt' }) | Should -Match '^exchange block-domains a.txt b.txt --prune .*--state state.json --yes$'
        & $run 'drover-deploy.yml' ($common + @{ DROVER_TI = 'feed.csv' }) | Should -Match '^import threat-intel feed.csv --sync-revocations .*--state state.json$'
        # These commands have no state file
        & $run 'drover-deploy.yml' ($common + @{ DROVER_RULES = 'rules' }) | Should -Not -Match '--state|--prune'
        & $run 'drover-deploy.yml' ($common + @{ DROVER_WATCHLISTS = 'lists' }) | Should -Not -Match '--state|--prune'
        & $run 'drover-validate-plan.yml' ($common + @{ DROVER_LIVE = 'True' }) | Should -Match '^plan drover.yaml --diff --prune --state state.json --ado '
        & $run 'drover-validate-plan.yml' @{ DROVER_MANIFEST = 'drover.yaml' } | Should -Match '^plan drover.yaml --diff --offline --ado '
    }

    It 'Reports misspelt settings and impossible values in content files' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/content-keys.json') -Raw | ConvertFrom-Json
        $ignored = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/ignored-settings.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Ignored = $ignored; Shared = $shared; Dir = (New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "drover-keys-$([Guid]::NewGuid().ToString('N'))")).FullName } {
            param($Shared, $Dir)
            try {
                # The CLI runs the same settings and cases
                @($Shared.settings.PSObject.Properties).Count | Should -Be $script:DroverContentKeys.Count
                foreach ($p in $Shared.settings.PSObject.Properties) {
                    $script:DroverContentKeys[$p.Name].Known -join ',' | Should -BeExactly ($p.Value.known -join ',')
                    $script:DroverContentKeys[$p.Name].Other -join ',' | Should -BeExactly ($p.Value.other -join ',')
                }
                foreach ($c in $Shared.cases) {
                    $found = @(Get-DroverMisspeltKeys -Type $c.type -Keys $c.keys)
                    ($found | ForEach-Object { "$($_.Key)>$($_.Meant)" }) -join ',' | Should -BeExactly $(if ($c.key) { "$($c.key)>$($c.meant)" } else { '' }) -Because ($c.keys -join ',')
                }

                $validate = {
                    param([string]$Section, [string]$Yaml, [string]$File = 'c.yaml')
                    [System.IO.File]::WriteAllText((Join-Path $Dir $File), $Yaml); [System.IO.File]::WriteAllText((Join-Path $Dir 'drover.yaml'), "name: t`n${Section}: [./$File]`n")
                    @((Test-DroverContent -ManifestPath (Join-Path $Dir 'drover.yaml')).Issues | ForEach-Object { "$($_.Code) $($_.Message)" }) -join '|'
                }
                foreach ($c in $Ignored) {
                    $file = if ($c.PSObject.Properties['file']) { $c.file } else { 'c.yaml' }
                    (& $validate 'analyticRules' $c.yaml $file) | Should -BeExactly (@($c.ignored | ForEach-Object { "DR-LD-003 $_" }) -join '|') -Because $c.name
                    $rules = Load-DroverAnalyticRulesFromFile (Join-Path $Dir $file)
                    # A warning is not part of the rule, so it must not end up in a file
                    (Convert-DroverObjectToOrderedDict $rules[0]).Keys | Should -Not -Contain 'ignoredSettings'
                    $props = (Build-DroverAnalyticRulePayload $rules[0]).properties
                    $sent = if ($props.Contains('alertDetailsOverride')) { $props['alertDetailsOverride'] | ConvertTo-Json -Compress -Depth 5 } else { 'null' }
                    # Windows PowerShell 5.1 turns $null into nothing rather than 'null'
                    $sent | Should -BeExactly $(if ($null -eq $c.sent) { 'null' } else { $c.sent | ConvertTo-Json -Compress -Depth 5 }) -Because $c.name
                    if ($c.PSObject.Properties['grouping']) { $props.eventGroupingSettings.aggregationKind | Should -BeExactly $c.grouping }
                }
                $auto = "displayName: A`norder: 1`nconditions:`n  - propertyName: IncidentSeverity`n    operator: Equals`n    propertyValues: [High]`nactions:`n  - order: 1`n    actionType: ModifyProperties`n    status: Closed`n    classification: Undetermined`n"
                & $validate 'automationRules' $auto | Should -BeNullOrEmpty
                & $validate 'automationRules' $auto.Replace('conditions:', 'condition:') | Should -Match "DR-LD-002.*Did you mean 'conditions'"
                & $validate 'automationRules' $auto.Replace('propertyValues:', 'propertyValue:') | Should -Match "DR-LD-002 conditions\[0\]: 'propertyValue'"
                & $validate 'automationRules' $auto.Replace('Equals', 'Equalz') | Should -Match "DR-AU-009 Invalid conditions\[0\].operator 'Equalz'"
                & $validate 'automationRules' $auto.Replace('status: Closed', 'severity: Lowish') | Should -Match "DR-AU-009 Invalid actions\[0\].severity 'Lowish'"
                & $validate 'huntingQueries' "id: h`nname: H`nqeury: SigninLogs`n" | Should -Match "DR-LD-002.*'query'"
                & $validate 'analyticRules' "id: a`nname: R`nkind: Scheduled`nqeury: SigninLogs`n" | Should -Match "DR-LD-002.*'query'"
                & $validate 'analyticRules' "id: a`nname: R`nkind: Scheduled`nstatus: Retired`n" | Should -Match '^DR-LD-001[^|]*$'
            }
            finally { Remove-Item -LiteralPath $Dir -Recurse -Force }
        }
    }

    It 'Writes special characters so that every YAML reader accepts them, and reads files whose names start with a dot' {
        InModuleScope Drover -Parameters @{ Dir = (Join-Path $TestDrive 'dots') } {
            param($Dir)
            $text = "a$([char]0x2028)b$([char]0x85)c$([char]7) `"q`" \`n d"
            $yaml = ConvertTo-DroverYaml ([ordered]@{ query = $text; after = 1 })
            $yaml.TrimEnd() | Should -BeExactly "query: `"a\u2028b\u0085c\u0007 \`"q\`" \\\n d`"`nafter: 1"
            (ConvertFrom-DroverYaml $yaml)['query'] | Should -BeExactly $text

            foreach ($end in "T`n", "T`n`n", "T`n`n`n") {
                foreach ($after in $true, $false) {
                    $yaml = ConvertTo-DroverYaml $(if ($after) { [ordered]@{ query = $end; after = 1 } } else { [ordered]@{ query = $end } })
                    (ConvertFrom-DroverYaml $yaml)['query'] | Should -BeExactly $end -Because $yaml
                }
            }

            foreach ($f in '.net-rule.yaml', 'plain.yaml', '._plain.yaml', '.git/x.yaml', 'sub/.dot.yml', 'note.txt') { Write-DroverFileEnsuringDir -Path (Join-Path $Dir $f) -Content 'x' | Out-Null }
            foreach ($spec in $Dir, "$Dir/**/*.y*ml") {
                $files = Resolve-DroverFiles -BaseDir $Dir -Patterns @($spec) -Extensions '.yaml', '.yml'
                @($files | ForEach-Object { [System.IO.Path]::GetFileName($_) } | Sort-Object) -join ',' | Should -BeExactly '.dot.yml,.net-rule.yaml,plain.yaml' -Because $spec
            }
            $files = Resolve-DroverFiles -BaseDir $Dir -Patterns @('*.yaml') -Extensions '.yaml'
            @($files | ForEach-Object { [System.IO.Path]::GetFileName($_) } | Sort-Object) -join ',' | Should -BeExactly '.net-rule.yaml,plain.yaml'
        }
    }

    It 'Finds the rules and hunts of a solution package as the CLI does, and reports a file without any' {
        $raw = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/solution-package.json') -Raw
        InModuleScope Drover -Parameters @{ Shared = (ConvertFrom-Json $raw); File = (Join-Path $TestDrive 'mainTemplate.json') } {
            param($Shared, $File)
            [System.IO.File]::WriteAllText($File, ($Shared.template | ConvertTo-Json -Depth 30))
            $said = [System.Collections.Generic.List[string]]::new(); $say = { param($w) $said.Add($w) }
            $rules = Load-DroverAnalyticRulesFromFile $File -OnWarning $say
            @($rules | ForEach-Object { "$($_.Id)|$($_.DisplayName)|$($_.Kind)|$($_.Severity)|$($_.Enabled)|$($_.Query)" }) -join ';' | Should -BeExactly ($Shared.rules -join ';')
            $hunts = Load-DroverHuntingQueriesFromFile $File -OnWarning $say
            @($hunts | ForEach-Object { "$($_.Id)|$($_.DisplayName)|$($_.Tactics -join ',')|$($_.Query)" }) -join ';' | Should -BeExactly ($Shared.hunts -join ';')
            $said.Count | Should -Be 0
            [System.IO.File]::WriteAllText($File, '{"resources":[{"type":"Microsoft.Insights/workbooks","name":"w","properties":{}}]}')
            (Load-DroverAnalyticRulesFromFile $File -OnWarning $say).Count | Should -Be 0
            (Load-DroverHuntingQueriesFromFile $File -OnWarning $say).Count | Should -Be 0
            $said -join ';' | Should -BeExactly "No analytic rules were found in '$File'.;No hunting queries were found in '$File'."
        }
    }

    It 'Prunes nothing when a named file holds no rules, and reports hunting queries with the same name' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'nothing/c')).Parent.FullName } {
            param($Dir)
            [System.IO.File]::WriteAllText("$Dir/c/other.json", '{"resources":[{"type":"Microsoft.Logic/workflows","name":"w","properties":{}}]}')
            [System.IO.File]::WriteAllText("$Dir/c/a.yaml", "name: Same`nquery: T`n"); [System.IO.File]::WriteAllText("$Dir/c/b.yaml", "name: Same`nquery: U`n")
            $load = { param($Path) Load-DroverBundle -Manifest @{ analyticRules = @($Path); huntingQueries = @($Path) } -BaseDir $Dir }
            $file = & $load './c/other.json'
            @($file.UnresolvedContent | Sort-Object) -join ',' | Should -Be 'AnalyticRule,HuntingQuery'
            @($file.LoadWarnings | Where-Object { $_ -like '*not pruned until the file is corrected*' }).Count | Should -Be 2
            foreach ($other in '{"kind":"shared","properties":{"displayName":"W","serializedData":"{}"}}', '{"parameters":{"a":{"value":1}}}') {
                [System.IO.File]::WriteAllText("$Dir/c/other.json", $other)
                @((& $load './c/other.json').UnresolvedContent | Sort-Object) -join ',' | Should -Be 'AnalyticRule,HuntingQuery' -Because $other
            }
            [System.IO.File]::WriteAllText("$Dir/c/other.json", '{"resources":[]}')
            # A file two entries lead to is read once
            $twice = Load-DroverBundle -Manifest @{ huntingQueries = @('./c/a.yaml', './c/*.yaml') } -BaseDir $Dir
            @($twice.HuntingQueries).Count | Should -Be 2
            $folder = & $load './c'
            @($folder.UnresolvedContent).Count | Should -Be 0
            $folder.LoadWarnings | Should -Contain "1 file(s) in './c' hold no hunting queries, for example 'other.json'."
            @((Invoke-DroverValidateBundle -Bundle $folder).Issues | Where-Object Code -eq 'DR-HQ-004').Message | Should -BeLike '*only one of them stays deployed*'
            [System.IO.File]::WriteAllText("$Dir/c/b.yaml", "id: own`nname: Same`nquery: U`n")
            @((Invoke-DroverValidateBundle -Bundle (& $load './c')).Issues | Where-Object Code -eq 'DR-HQ-004').Message | Should -BeLike '*Each one is deployed*'
            # Also when another entry led to the file before, and for an empty YAML file
            [System.IO.File]::WriteAllText("$Dir/c/empty.yaml", "# nothing`n")
            [System.IO.File]::WriteAllText("$Dir/c/list.yaml", "- a`n- b`n"); [System.IO.File]::WriteAllText("$Dir/c/sigma.yaml", "title: S`nlogsource: {product: windows}`ndetection: {condition: x}`n")
            foreach ($name in 'list.yaml', 'sigma.yaml') { @((Load-DroverBundle -Manifest @{ analyticRules = @("./c/$name") } -BaseDir $Dir).UnresolvedContent) -join ',' | Should -Be 'AnalyticRule' -Because $name }
            Remove-Item "$Dir/c/list.yaml", "$Dir/c/sigma.yaml"
            foreach ($name in 'other.json', 'empty.yaml') {
                $both = Load-DroverBundle -Manifest @{ analyticRules = @('./c', "./c/$name"); huntingQueries = @('./c', "./c/$name") } -BaseDir $Dir
                @($both.UnresolvedContent | Sort-Object) -join ',' | Should -Be 'AnalyticRule,HuntingQuery' -Because $name
            }
        }
    }

    It 'Does not take a hunting query in YAML for a rule' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'hunt/X/Hunting Queries/sub')).FullName; Root = (Join-Path $TestDrive 'hunt') } {
            param($Dir, $Root)
            [System.IO.File]::WriteAllText("$Dir/a.yaml", "id: a`nname: Hunt`nseverity: Medium`ntactics: [Execution]`nquery: T`n")
            [System.IO.File]::WriteAllText("$Dir/b.yaml", "id: b`nname: Rule`nseverity: Low`nqueryFrequency: 1h`nqueryPeriod: 1h`nquery: T`n")
            [System.IO.File]::WriteAllText("$Root/X/plain.yaml", "name: Plain`nquery: T`n")
            $bundle = Load-DroverBundle -Manifest @{ analyticRules = @('./X'); huntingQueries = @('./X/Hunting Queries') } -BaseDir $Root
            @($bundle.AnalyticRules | ForEach-Object { $_.DisplayName } | Sort-Object) -join ',' | Should -Be 'Plain,Rule'
            @($bundle.HuntingQueries | ForEach-Object { $_.DisplayName }) | Should -Contain 'Hunt'
            $bundle.LoadWarnings | Should -Contain "1 file(s) in './X' hold no analytic rules, for example 'a.yaml'."
            $mock = New-DroverMockClient -WorkspaceName 'ws-hunt'; Set-DroverTestClient $mock
            $failed = @(Import-DroverAnalyticRule -Path "$Dir/a.yaml" -ErrorAction SilentlyContinue -ErrorVariable said)
            $failed[0].Succeeded | Should -BeFalse
            "$said" | Should -BeLike '*DR-YAML-016*Import-DroverHuntingQuery*'
            $mock.AnalyticRules.Count | Should -Be 0

            # The copy in a package is not imported next to the file
            [System.IO.File]::WriteAllText("$Dir/p.json", '{"resources":[{"type":"x/contentTemplates","properties":{"mainTemplate":{"resources":[{"type":"y/savedSearches","name":"other","properties":{"displayName":"Hunt","category":"Hunting Queries","query":"T"}}]}}}]}')
            $said = @(Import-DroverHuntingQuery -Path "$Dir/a.yaml", "$Dir/p.json" -WarningAction SilentlyContinue)
            ($said | ForEach-Object { $_.Action }) -join ',' | Should -Be 'Upserted,Skipped'
            $mock.HuntingQueries.Count | Should -Be 1
        }
    }

    It 'Tells a rule from a hunting query as the CLI does' {
        $cases = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/rule-or-not.json') -Raw
        InModuleScope Drover -Parameters @{ Cases = $cases; Dir = (Join-Path $TestDrive 'which') } {
            param($Cases, $Dir)
            $n = 0
            foreach ($c in (ConvertFrom-DroverJson $Cases)) {
                $n++; $file = "$Dir/case$n/$($c['file'])"
                $text = if ($file -like '*.json') { $c['content'] | ConvertTo-Json -Depth 5 } else { ($c['content'].Keys | ForEach-Object { "${_}: `"$($c['content'][$_])`"`n" }) -join '' }
                Write-DroverFileEnsuringDir -Path $file -Content $text | Out-Null
                $rules = Load-DroverAnalyticRulesFromFile $file
                ($rules.Count -eq 1) | Should -Be $c['rule'] -Because "$n $($c['file']) $text"
            }
        }
    }

    It 'Sends only known alert settings from a template, reads the long name of NRT, and names a hunting query next to rules' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'mixed')).FullName } {
            param($Dir)
            $target = (New-DroverMockClient -WorkspaceName 'ws-t').Target
            $template = [PSCustomObject]@{ ContentId = 't'; PackageId = 'p'; Version = '1.0.0'; MainTemplate = @{ resources = @(@{ type = 'x/AlertRuleTemplates'; name = 'r'; kind = 'Scheduled'; properties = @{ displayName = 'R'; query = 'T'; alertDetailsOverride = @{ alertTactics = 'x'; alertDisplayNameFormat = 'A' } } }) } }
            @((Get-DroverTemplateRule -Template $template -Target $target).AlertDetailsOverride.Keys) -join ',' | Should -Be 'alertDisplayNameFormat'
            (ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = 'r'; kind = 'NearRealTime'; properties = @{ displayName = 'R'; query = 'T' } }).Kind | Should -BeExactly 'NRT'

            [System.IO.File]::WriteAllText("$Dir/two.yaml", "name: R`
severity: Low`nquery: T`n---`nname: H`ncategory: Hunting Queries`nquery: T`n".Replace("`
", "`n"))
            $said = [System.Collections.Generic.List[string]]::new()
            $rules = Load-DroverAnalyticRulesFromFile "$Dir/two.yaml" -OnWarning { param($w) $said.Add($w) }
            $rules.Count | Should -Be 1
            $said -join ';' | Should -BeLike "Skipped 'H' in '*two.yaml': it is a hunting query*"
        }
    }

    It 'Stops for an odd bundle, or deploys the same as the CLI' {
        $cases = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '../shared/odd-bundles.json'))
        InModuleScope Drover -Parameters @{ Cases = $cases; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'odd')).FullName } {
            param($Cases, $Dir)
            $list = ConvertFrom-DroverJson $Cases; $n = 0
            $wrong = @(foreach ($c in $list) {
                $at = "$Dir/$n"; $n++
                foreach ($path in $c['files'].Keys) { [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName("$at/$path")); [System.IO.File]::WriteAllText("$at/$path", $c['files'][$path]) }
                [System.IO.File]::WriteAllText("$at/drover.yaml", $c['manifest'])
                $result = try {
                    $b = Load-DroverBundleFromManifest "$at/drover.yaml"
                    if (@((Invoke-DroverValidateBundle -Bundle $b).Issues | Where-Object { $_.Severity -eq 'Error' }).Count -gt 0) { 'stops' }
                    else {
                        $titles = @(foreach ($group in $b.AnalyticRules, $b.HuntingQueries, $b.Parsers, $b.AutomationRules, $b.Workbooks) { foreach ($item in $group) { $item.DisplayName } }; foreach ($item in $b.Watchlists) { $item.Alias })
                        "$(@($titles | Sort-Object) -join ',');$(@($b.UnresolvedContent | Sort-Object) -join ',')"
                    }
                } catch { 'stops' }
                if ($result -cne $c['result']) { "$($c['name']): $result" }
            })
            if ($wrong.Count -gt 0) { throw "Expected other results: $($wrong -join ' | ')" }
        }
    }

    It 'Finds the same files in a folder as the CLI, and prunes nothing when one cannot be read' {
        if ([System.IO.Path]::DirectorySeparatorChar -eq '\') { Set-ItResult -Skipped -Because 'links and locked folders need other rights on Windows'; return }
        $shared = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '../shared/folders.json'))
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'folders')).FullName } {
            param($Shared, $Dir)
            $shared = ConvertFrom-DroverJson $Shared
            foreach ($path in $shared['files'].Keys) { [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName("$Dir/$path")); [System.IO.File]::WriteAllText("$Dir/$path", $shared['files'][$path]) }
            foreach ($path in $shared['links'].Keys) { [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName("$Dir/$path")); ln -s $shared['links'][$path] "$Dir/$path" }
            foreach ($c in $shared['cases']) {
                $locked = if ($c['locked']) { "$Dir/$($c['locked'])" }
                try {
                    if ($locked) { [void][System.IO.Directory]::CreateDirectory($locked); chmod 000 $locked }
                    $b = Load-DroverBundle -Manifest @{ analyticRules = @($c['spec']) } -BaseDir $Dir
                    "$(@($b.AnalyticRules | ForEach-Object { $_.DisplayName } | Sort-Object) -join ',');$(@($b.UnresolvedContent) -join ',')" | Should -BeExactly $c['result'] -Because $c['spec']
                }
                finally { if ($locked) { [System.IO.Directory]::Delete($locked) } }
            }

            # Both are saved searches, so deleting the hunting query would delete the parser
            [System.IO.File]::WriteAllText("$Dir/p.yaml", "id: p`nname: P`nfunctionAlias: MyParser`nquery: T`n")
            $state = [PSCustomObject]@{ Resources = @([PSCustomObject]@{ ResourceType = 'HuntingQuery'; ResourceId = 'p'; DisplayName = 'P' }, [PSCustomObject]@{ ResourceType = 'HuntingQuery'; ResourceId = 'old'; DisplayName = 'Old' }) }
            $plan = Build-DroverDeploymentPlan -Bundle (Load-DroverBundle -Manifest @{ parsers = @('./p.yaml') } -BaseDir $Dir) -Client $null -State $state -IncludeOrphans $true
            @($plan.Items | Where-Object Operation -eq 'Delete' | ForEach-Object { $_.ResourceId }) -join ',' | Should -Be 'old'
        }
    }

    It 'Does not switch off live rules when a pack is imported again, unless asked' {
        $id = '11111111-1111-4111-8111-111111111111'; $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'pack/r')).Parent.FullName
        [System.IO.File]::WriteAllText("$dir/r/a.yaml", "id: $id`nname: R`nseverity: Low`nenabled: false`nqueryFrequency: PT1H`nqueryPeriod: PT1H`ntriggerOperator: gt`ntriggerThreshold: 0`nquery: SigninLogs | take 2`n")
        [System.IO.File]::WriteAllText("$dir/drover.yaml", "name: pack`nanalyticRules: [./r]`n")
        foreach ($case in @{ Options = @{}; Live = 'True|1'; Stops = $true }, @{ Options = @{ DisableLiveRules = $true }; Live = 'False|2' }, @{ Options = @{ SkipExistingEnabled = $true }; Live = 'True|1' }, @{ Options = @{ KeepEnabled = $true }; Live = 'True|2' }) {
            foreach ($path in "$dir/drover.yaml", "$dir/r/a.yaml") {
                $mock = InModuleScope Drover -Parameters @{ Id = $id } {
                    param($Id)
                    $m = New-DroverMockClient -WorkspaceName 'ws-pack'; Set-DroverTestClient $m
                    [void](Invoke-DroverClient -Client $m -Action 'UpsertAnalyticRule' -Payload @{ Rule = (New-DroverAnalyticRuleObject -Id $Id -DisplayName 'R' -Query 'SigninLogs | take 1' -Severity 'Low' -Enabled $true) })
                    $m
                }
                $options = $case.Options; $because = "$path $($options.Keys)"
                if ($path -like '*drover.yaml') {
                    $work = { Import-DroverBundle -ManifestPath $path @options -WarningAction SilentlyContinue }
                    if ($case.Stops) { $work | Should -Throw '*1 live rule(s) would be switched off: R*-KeepEnabled*' } else { (& $work).AllSucceeded | Should -BeTrue -Because $because }
                }
                else {
                    if ($options.ContainsKey('DisableLiveRules')) { $options = @{ Disable = $true } }
                    $result = Import-DroverAnalyticRule -Path $path @options -ErrorAction SilentlyContinue
                    $result.Succeeded | Should -Be (-not $case.Stops) -Because $because
                }
                $rule = @($mock.AnalyticRules)[0]
                "$($rule.Enabled)|$($rule.Query[-1])" | Should -Be $case.Live -Because $because
            }
        }
        { Import-DroverAnalyticRule -Path "$dir/r/a.yaml" -KeepEnabled -Disable } | Should -Throw '*only one of*'
        # Only the rule that is live itself stays on, not a copy made from the same template
        InModuleScope Drover -Parameters @{ Id = $id } {
            param($Id)
            $m = New-DroverMockClient -WorkspaceName 'ws-copy'
            [void](Invoke-DroverClient -Client $m -Action 'UpsertAnalyticRule' -Payload @{ Rule = (New-DroverAnalyticRuleObject -Id $Id -DisplayName 'R' -Query 'T' -Severity 'Low' -Enabled $true) })
            $copy = New-DroverAnalyticRuleObject -Id $Id.Replace('1', '2') -DisplayName 'Tuned' -Query 'T' -Severity 'Low' -Enabled $false; $copy.AlertRuleTemplateName = $Id
            Set-DroverKeepEnabled ([PSCustomObject]@{ AnalyticRules = @($copy) }) $m
            $copy.Enabled | Should -BeFalse
        }
    }

    It 'Deploys a plan that Windows PowerShell 5.1 saved, and says which rules it switched off' {
        InModuleScope Drover {
            $id = '11111111-1111-4111-8111-111111111111'
            $mock = New-DroverMockClient -WorkspaceName 'ws-51'; Set-DroverTestClient $mock
            [void](Invoke-DroverClient -Client $mock -Action 'UpsertAnalyticRule' -Payload @{ Rule = (New-DroverAnalyticRuleObject -Id $id -DisplayName 'R' -Query 'T' -Severity 'Low' -Enabled $true) })
            $bundle = [PSCustomObject]@{ Name = 'b'; ContentHubSolutions = @(); HuntingQueries = @(); ThreatIntelIndicators = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); LoadWarnings = @()
                AnalyticRules = @(New-DroverAnalyticRuleObject -Id $id -DisplayName 'R' -Query 'T' -Severity 'Low' -Enabled $false) }
            $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $mock | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            # 5.1 writes an array that a script property returns as an object, not as a list
            $plan.SwitchedOff = [PSCustomObject]@{ value = @($plan.SwitchedOff); Count = 1 }
            $result = Invoke-DroverDeployBundle -Bundle $bundle -Client $mock -ReviewedPlan $plan
            $result.AllSucceeded | Should -BeTrue
            @($result.Results)[0].Message | Should -Be 'switched off: it was on in the workspace'
        }
    }

    It 'Prunes nothing when a YAML file in a folder is empty' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'emptied/r')).Parent.FullName } {
            param($Dir)
            [System.IO.File]::WriteAllText("$Dir/r/b.yaml", "name: B`nseverity: Low`nquery: T`n")
            foreach ($text in '', "# nothing`n", "- a`n") {
                [System.IO.File]::WriteAllText("$Dir/r/a.yaml", $text)
                $bundle = Load-DroverBundle -Manifest @{ analyticRules = @('./r'); huntingQueries = @('./r') } -BaseDir $Dir
                @($bundle.AnalyticRules).Count | Should -Be 1 -Because $text
                @($bundle.UnresolvedContent | Sort-Object) -join ',' | Should -Be 'AnalyticRule,HuntingQuery' -Because $text
                @($bundle.LoadWarnings | Where-Object { $_ -like "*a.yaml' is empty or a list.*" }).Count | Should -Be 2 -Because $text

                # Its copy in a package would switch the live rule off
                New-Item -ItemType Directory -Path "$Dir/r/Package" -Force | Out-Null
                [System.IO.File]::WriteAllText("$Dir/r/Package/mainTemplate.json", '{"resources":[{"type":"x/contentTemplates","properties":{"mainTemplate":{"resources":[{"type":"y/AlertRuleTemplates","name":"r","kind":"Scheduled","properties":{"displayName":"A","enabled":false,"query":"T"}},{"type":"y/savedSearches","name":"h","properties":{"displayName":"H","category":"Hunting Queries","query":"T"}}]}}}]}')
                $bundle = Load-DroverBundle -Manifest @{ analyticRules = @('./r'); huntingQueries = @('./r') } -BaseDir $Dir
                @(@($bundle.AnalyticRules) + @($bundle.HuntingQueries) | Where-Object { $_.PSObject.Properties['FromPackage'] }).Count | Should -Be 0 -Because $text
                $mock = New-DroverMockClient -WorkspaceName 'ws-e'; Set-DroverTestClient $mock
                [void](Import-DroverAnalyticRule -Path "$Dir/r" -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
                @($mock.AnalyticRules | ForEach-Object { $_.DisplayName }) -join ',' | Should -Be 'B' -Because $text
                Remove-Item "$Dir/r/Package" -Recurse
            }
            Remove-Item "$Dir/r/a.yaml"; [System.IO.File]::WriteAllText("$Dir/r/a.kql", "`n")
            $bundle = Load-DroverBundle -Manifest @{ huntingQueries = @('./r/*.kql') } -BaseDir $Dir
            @($bundle.UnresolvedContent) -join ',' | Should -Be 'HuntingQuery'
        }
    }

    It 'Tells rules from data in JSON as the CLI does' {
        $cases = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/json-entries.json') -Raw
        InModuleScope Drover -Parameters @{ Cases = $cases; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'entries')).FullName } {
            param($Cases, $Dir)
            foreach ($c in (ConvertFrom-DroverJson $Cases)) {
                $entry = ConvertTo-Json $c['entry'] -Depth 6 -Compress
                $file = if ($c.Contains('file')) { $c['file'] } else { 'a.json' }
                foreach ($json in $entry, "[$entry]", "[$entry,{`"displayName`":`"Good`",`"kind`":`"Scheduled`",`"query`":`"T`"}]") {
                    Write-DroverFileEnsuringDir -Path "$Dir/e/$file" -Content $json | Out-Null
                    $bundle = Load-DroverBundle -Manifest @{ analyticRules = @("./e/$file") } -BaseDir $Dir
                    $rule = @($bundle.AnalyticRules | Where-Object { $_.DisplayName -ne 'Good' }).Count -gt 0
                    $(if ($rule) { 'rule' } elseif (@($bundle.LoadWarnings | Where-Object { $_ -like '*holds content without a query*' }).Count -gt 0) { 'unclear' } else { 'other' }) | Should -Be $c['is'] -Because $json
                    @($bundle.AnalyticRules | Where-Object { $_.DisplayName -eq 'Good' }).Count | Should -Be ([int]$json.Contains('Good')) -Because $json
                }
            }
            # An import says what it left out, and imports the rest
            [System.IO.File]::WriteAllText("$Dir/a.json", '[{"id":"INC-1","severity":"High"},{"displayName":"Good","query":"T"}]')
            $mock = New-DroverMockClient -WorkspaceName 'ws-j'; Set-DroverTestClient $mock
            $all = @(Import-DroverAnalyticRule -Path "$Dir/a.json" 3>&1)
            "$($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })" | Should -BeLike '*Left out 1 entry(s)*'
            @($mock.AnalyticRules | ForEach-Object { $_.DisplayName }) -join ',' | Should -Be 'Good'
            # Only such entries are no error, and a list of something else is called that
            foreach ($json in '[{"id":"INC-1","severity":"High"},{"id":"INC-2","severity":"Low"}]', '{"id":"INC-1","severity":"High"}') {
                [System.IO.File]::WriteAllText("$Dir/a.json", $json)
                @(Import-DroverAnalyticRule -Path "$Dir/a.json" -WarningAction SilentlyContinue -ErrorAction Stop).Count | Should -Be 0 -Because $json
            }
            [System.IO.File]::WriteAllText("$Dir/a.json", '[{"type":"Microsoft.SecurityInsights/alertRules/actions","name":"a"},{"type":"Microsoft.SecurityInsights/alertRules/actions","name":"b"}]')
            [void](Import-DroverAnalyticRule -Path "$Dir/a.json" -ErrorAction SilentlyContinue -ErrorVariable said)
            "$said" | Should -BeLike '*DR-JSON-004*'
        }
    }

    It 'Tells hunting queries from other JSON as the CLI does' {
        $cases = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/json-hunts.json') -Raw
        InModuleScope Drover -Parameters @{ Cases = $cases; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'huntentries')).FullName } {
            param($Cases, $Dir)
            foreach ($c in (ConvertFrom-DroverJson $Cases)) {
                $entry = ConvertTo-Json $c['entry'] -Depth 6 -Compress
                foreach ($way in 'alone', 'inList') {
                    $json = if ($way -eq 'alone') { $entry } else { "[$entry]" }
                    # A folder or wildcard, as a file that is named itself keeps deployed content anyway
                    $file = if ($c.Contains('file')) { $c['file'] } else { 'a.json' }
                    Write-DroverFileEnsuringDir -Path "$Dir/h/$file" -Content $json | Out-Null
                    $bundle = Load-DroverBundle -Manifest @{ huntingQueries = @("./h/$($file.Replace('a.json', '*.json'))") } -BaseDir $Dir
                    $names = @($bundle.HuntingQueries | ForEach-Object { $_.DisplayName }) -join ','
                    $(if ($names -eq 'H') { 'hunt' } elseif (@($bundle.UnresolvedContent) -contains 'HuntingQuery') { 'lost' } elseif (-not $names) { 'other' } else { $names }) | Should -Be $c[$way] -Because $json
                }
            }
        }
    }

    It 'Refuses a hunting query whose text is a list, and reports a blank name' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'lines')).FullName } {
            param($Dir)
            [System.IO.File]::WriteAllText("$Dir/a.json", '{"displayName":"H","query":["T","| take 1"]}'); [System.IO.File]::WriteAllText("$Dir/a.yaml", "name: H`nquery: [T, take]`n")
            foreach ($file in 'a.json', 'a.yaml') { { Load-DroverHuntingQueriesFromFile "$Dir/$file" } | Should -Throw "*'query' must be text*" }
            [System.IO.File]::WriteAllText("$Dir/a.json", '{"displayName":"H","query":"T","techniques":[{"techniqueID":"T1110"}]}')
            { Load-DroverHuntingQueriesFromFile "$Dir/a.json" } | Should -Throw "*'techniques' must be text*"
            [System.IO.File]::WriteAllText("$Dir/a.json", '{"displayName":"H","query":"T","tags":{"area":["x","y"]}}')
            { Load-DroverHuntingQueriesFromFile "$Dir/a.json" } | Should -Throw "*what 'tags' holds must be text*"
            @(Build-DroverSavedSearchTags -Tags @{ reviewed = $true; by = 'x' } | ForEach-Object { $_ } | ForEach-Object { $_.value }) -join ',' | Should -BeExactly 'x,true'
            [System.IO.File]::WriteAllText("$Dir/a.json", '{"displayName":null,"query":"T"}')
            $hunts = Load-DroverHuntingQueriesFromFile "$Dir/a.json"
            $hunts[0].DisplayName | Should -Be ''
            # As the Azure CLI lists saved searches, without 'properties'
            [System.IO.File]::WriteAllText("$Dir/a.json", '{"id":"/subscriptions/s/resourceGroups/g/providers/Microsoft.OperationalInsights/workspaces/w/savedSearches/abc","name":"abc","type":"Microsoft.OperationalInsights/workspaces/savedSearches","displayName":"H","category":"Hunting Queries","functionAlias":"","query":"T","tags":[{"name":"description","value":"D"},{"name":"tactics","value":"Persistence"},{"name":"area","value":"a"}]}')
            $hunts = Load-DroverHuntingQueriesFromFile "$Dir/a.json"
            @($hunts[0].Id, $hunts[0].Description, ($hunts[0].Tactics -join ','), $hunts[0].Tags['area']) -join '|' | Should -Be 'abc|D|Persistence|a'
        }
    }

    It 'Imports the other hunting queries of a JSON file when one has no query' {
        InModuleScope Drover -Parameters @{ File = (Join-Path $TestDrive 'hunts.json') } {
            param($File)
            $resource = { param($Name, $Query) @{ type = 'x/savedSearches'; name = $Name; properties = @{ displayName = $Name; category = 'Hunting Queries'; query = $Query } } }
            foreach ($json in (ConvertTo-Json @{ resources = @((& $resource 'A' 'T'), (& $resource 'Empty' ''), (& $resource 'B' 'T')) } -Depth 6), '[{"displayName":"A","category":"Hunting Queries","query":"T"},{"displayName":"Empty","category":"Hunting Queries","query":""},{"displayName":"B","category":"Hunting Queries","query":"T"}]') {
                [System.IO.File]::WriteAllText($File, $json)
                $mock = New-DroverMockClient -WorkspaceName 'ws-some'; Set-DroverTestClient $mock
                $all = @(Import-DroverHuntingQuery -Path $File 3>&1)
                $said = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                @($all | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] } | ForEach-Object { "$($_.DisplayName)=$($_.Action)" }) -join ',' | Should -Be 'A=Upserted,B=Upserted'
                "$said" | Should -BeLike "*Skipped hunting query 'Empty'*"
            }

            # A query left out by mistake must not be deleted, whether its file is named or its folder is
            $dir = Split-Path $File
            foreach ($json in '{"id":"x","displayName":"H","query":""}', '{"id":"x","displayName":"H","qurey":"T"}', $json) {
                [System.IO.File]::WriteAllText($File, $json)
                foreach ($path in './hunts.json', './*.json') {
                    @((Load-DroverBundle -Manifest @{ huntingQueries = @($path) } -BaseDir $dir).UnresolvedContent) -join ',' | Should -Be 'HuntingQuery' -Because "$path $json"
                }
            }
            # Data next to rules can have a severity too
            [System.IO.File]::WriteAllText($File, '[{"ip":"192.0.2.1","severity":"High"},{"ip":"192.0.2.2","severity":"Low"}]')
            @((Load-DroverBundle -Manifest @{ analyticRules = @('./*.json') } -BaseDir $dir).AnalyticRules).Count | Should -Be 0
        }
    }

    It 'Leaves out the copy in a package when the rule''s own file cannot be used' {
        $cases = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/unusable-rule-files.json') -Raw
        InModuleScope Drover -Parameters @{ Cases = $cases; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'unusable')).FullName } {
            param($Cases, $Dir)
            $id = '11111111-1111-1111-1111-111111111111'; $n = 0
            foreach ($c in (ConvertFrom-DroverJson $Cases)) {
                $n++; $at = "$Dir/$n"; New-Item -ItemType Directory -Path "$at/Rules", "$at/Package" | Out-Null
                [System.IO.File]::WriteAllText("$at/Rules/$($c['file'])", $c['text'].Replace('ID', $id))
                $copy = if ($c.Contains('copy')) { $c['copy'] } else { $id }
                [System.IO.File]::WriteAllText("$at/Package/mainTemplate.json", '{"resources":[{"type":"x/contentTemplates","properties":{"mainTemplate":{"resources":[{"type":"y/AlertRuleTemplates","name":"ID","kind":"Scheduled","properties":{"displayName":TITLE,"enabled":false,"query":"T"}}]}}}]}'.Replace('ID', $copy).Replace('TITLE', (ConvertTo-Json $(if ($c.Contains('title')) { $c['title'] } else { 'R' }))))
                if ($c.Contains('stops')) {
                    # As with a misspelt query: going on could delete the live rule
                    @((Invoke-DroverValidateBundle -Bundle (Load-DroverBundle -Manifest @{ analyticRules = @('.') } -BaseDir $at)).Issues | Where-Object Code -eq 'DR-AR-004').Count | Should -Be 1
                }
                if ($c.Contains('blank')) { @((Load-DroverBundle -Manifest @{ analyticRules = @('.') } -BaseDir $at).UnresolvedContent) -join ',' | Should -Be 'AnalyticRule' }
                if (-not $c.Contains('damaged') -or $c.Contains('blank')) {
                    $bundle = Load-DroverBundle -Manifest @{ analyticRules = @('.') } -BaseDir $at
                    @($bundle.AnalyticRules | Where-Object { -not $_.Enabled }).Count | Should -Be 0 -Because $c['name']
                }
                if ($c['name'] -eq 'named only') {
                    # What another kind of file is called says nothing about rules
                    [System.IO.File]::WriteAllText("$at/Rules/a.yaml", "name: R`ncategory: Hunting Queries`nquery: T`n")
                    @((Load-DroverBundle -Manifest @{ analyticRules = @('.') } -BaseDir $at).AnalyticRules).Count | Should -Be 1
                    [System.IO.File]::WriteAllText("$at/Rules/a.yaml", $c['text'])
                }
                $mock = New-DroverMockClient -WorkspaceName 'ws-u'; Set-DroverTestClient $mock
                [void](Import-DroverAnalyticRule -Path $at -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
                @($mock.AnalyticRules | Where-Object { -not $_.Enabled }).Count | Should -Be 0 -Because $c['name']
            }

            # A hunting query has another ID in a package, so its name counts
            [System.IO.File]::WriteAllText("$Dir/1/Rules/h.yaml", "name: 'Hunt'`nquery: [T`n")
            [System.IO.File]::WriteAllText("$Dir/1/Package/mainTemplate.json", '{"resources":[{"type":"x/contentTemplates","properties":{"mainTemplate":{"resources":[{"type":"y/savedSearches","name":"other","properties":{"displayName":"Hunt","category":"Hunting Queries","query":"T"}}]}}}]}')
            $mock = New-DroverMockClient -WorkspaceName 'ws-u'; Set-DroverTestClient $mock
            foreach ($text in "name: 'Hunt'`nquery: [T`n", "# nothing`n", '') {
                foreach ($name in 'h.yaml', 'h.kql') {
                    if ($name -eq 'h.kql' -and $text) { continue }
                    [System.IO.File]::WriteAllText("$Dir/1/Rules/$name", $text)
                    [void](Import-DroverHuntingQuery -Path "$Dir/1/Rules/$name", "$Dir/1/Package/mainTemplate.json" -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
                    $mock.HuntingQueries.Count | Should -Be 0 -Because "$name $text"
                }
            }
        }
    }

    It 'Reads JSON as what it is, and imports a rule once' {
        $kinds = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/json-kinds.json') -Raw
        InModuleScope Drover -Parameters @{ Kinds = $kinds; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'kinds')).FullName } {
            param($Kinds, $Dir)
            foreach ($c in (ConvertFrom-DroverJson $Kinds)) {
                [System.IO.File]::WriteAllText("$Dir/kind.json", (ConvertTo-Json -InputObject $c['json'] -Depth 10))
                $rules = Load-DroverAnalyticRulesFromFile "$Dir/kind.json"
                @($rules | ForEach-Object { "$($_.DisplayName)/$($_.Techniques -join '+')/$($_.TemplateVersion)" }) -join ',' | Should -BeExactly $c['rules'] -Because $c['name']
                $hunts = Load-DroverHuntingQueriesFromFile "$Dir/kind.json"
                @($hunts | ForEach-Object { $_.DisplayName }) -join ',' | Should -BeExactly $c['hunts'] -Because $c['name']
            }
            $rule = { param($Eol) New-DroverAnalyticRuleObject -DisplayName 'R' -Query "T$Eol| take 1" -Description "a${Eol}b" -AlertDetailsOverride @{ alertDescriptionFormat = "a${Eol}b" } }
            (Compare-DroverAnalyticRule -Current (& $rule "`r`n") -Desired (& $rule "`n")).Operation | Should -Be 'Unchanged'
            # A live rule keeps settings this version does not know
            (ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = 'r'; properties = @{ displayName = 'R'; alertDetailsOverride = @{ newer = 1 } } }).AlertDetailsOverride['newer'] | Should -Be 1

            # Also with an ID that is not a GUID, which Drover turns into one
            New-Item -ItemType Directory -Path "$Dir/own/Rules", "$Dir/own/Package" | Out-Null
            [System.IO.File]::WriteAllText("$Dir/own/Rules/a.yaml", "id: contoso-rule`nname: R`nseverity: Low`n"); [System.IO.File]::WriteAllText("$Dir/own/Rules/h.kql", "// Name: H`n")
            [System.IO.File]::WriteAllText("$Dir/own/Package/mainTemplate.json", '{"resources":[{"type":"x/contentTemplates","properties":{"mainTemplate":{"resources":[{"type":"y/AlertRuleTemplates","name":"contoso-rule","kind":"Scheduled","properties":{"displayName":"R","enabled":false,"query":"T"}},{"type":"y/savedSearches","name":"other","properties":{"displayName":"H","category":"Hunting Queries","query":"T"}}]}}}]}')
            $bundle = Load-DroverBundle -Manifest @{ analyticRules = @('./own'); huntingQueries = @('./own/Rules/h.kql', './own/Package') } -BaseDir $Dir
            "$(@($bundle.AnalyticRules).Count)|$(@($bundle.HuntingQueries).Count)" | Should -Be '0|0'
            $mock = New-DroverMockClient -WorkspaceName 'ws-own'; Set-DroverTestClient $mock
            [void](Import-DroverAnalyticRule -Path "$Dir/own" -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
            [void](Import-DroverHuntingQuery -Path "$Dir/own" -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
            "$($mock.AnalyticRules.Count)|$($mock.HuntingQueries.Count)" | Should -Be '0|0'

            # The package of a solution has the same rule, switched off. The rule's own file counts, whatever is read first.
            $id = '11111111-1111-1111-1111-111111111111'
            foreach ($files in 'Analytic Rules', 'Rules') {
                New-Item -ItemType Directory -Path "$Dir/$files x/$files", "$Dir/$files x/Package" | Out-Null
                $own = "$Dir/$files x/$files/a.yaml"
                [System.IO.File]::WriteAllText($own, "id: $id`nname: R`nseverity: Low`nquery: T`n")
                [System.IO.File]::WriteAllText("$Dir/$files x/Package/mainTemplate.json", "{`"resources`":[{`"type`":`"x/contentTemplates`",`"properties`":{`"mainTemplate`":{`"resources`":[{`"type`":`"Microsoft.SecurityInsights/AlertRuleTemplates`",`"name`":`"$id`",`"kind`":`"Scheduled`",`"properties`":{`"displayName`":`"R`",`"enabled`":false,`"query`":`"T`"}}]}}}]}")
                $mock = New-DroverMockClient -WorkspaceName 'ws-once'; Set-DroverTestClient $mock
                $said = @(Import-DroverAnalyticRule -Path "$Dir/$files x" -WarningAction SilentlyContinue)
                ($said | ForEach-Object { $_.Action } | Sort-Object) -join ',' | Should -Be 'Skipped,Upserted' -Because $files
                "$($mock.AnalyticRules.Count)|$($mock.AnalyticRules[0].Enabled)" | Should -Be '1|True' -Because $files
                $bundle = Load-DroverBundle -Manifest @{ analyticRules = @("./$files x") } -BaseDir $Dir
                "$(@($bundle.AnalyticRules).Count)|$($bundle.AnalyticRules[0].Enabled)" | Should -Be '1|True' -Because $files
                $bundle.LoadWarnings | Should -Contain '1 item(s) in solution packages were left out, because their own files are here as well.'
                # An own file that cannot be used must not let the copy switch the live rule off
                foreach ($bad in "id: $id`nname: R`nseverity: Low`nquery: T`ntriggerThreshold: many`n", "id: $id`nname: R`nseverity: Nope`nquery: T`n", "id: '$id'`nname: [R`n", "id: $id`nname: R`nseverity: Low`n") {
                    [System.IO.File]::WriteAllText($own, $bad)
                    $said = @(Import-DroverAnalyticRule -Path "$Dir/$files x" -WarningAction SilentlyContinue -ErrorAction SilentlyContinue)
                    ($said | ForEach-Object { $_.Action } | Sort-Object) -join ',' | Should -Be 'Failed,Skipped' -Because $bad
                    $mock.AnalyticRules[0].Enabled | Should -BeTrue
                    try { $bundle = Load-DroverBundle -Manifest @{ analyticRules = @("./$files x") } -BaseDir $Dir; @($bundle.AnalyticRules | Where-Object { -not $_.Enabled }).Count | Should -Be 0 -Because $bad } catch [System.Management.Automation.RuntimeException] { if ($_.FullyQualifiedErrorId -like 'PesterAssertionFailed*') { throw } }
                }
            }
        }
    }

    It 'Reads wrapped, folded and escaped text in YAML as the CLI does' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/yaml-text.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            foreach ($c in $Shared) {
                foreach ($text in $c.yaml, $c.yaml.Replace("`n", "`r`n")) { (ConvertFrom-DroverYaml $text)['query'] | Should -BeExactly $c.query -Because $c.name }
            }
        }
    }

    It 'Reads hunting queries and parsers as the CLI does, and keeps a deployed parser''s category' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/saved-searches.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'searches')).FullName } {
            param($Shared, $Dir)
            foreach ($c in $Shared) {
                $file = Join-Path $Dir $c.file
                [System.IO.File]::WriteAllText($file, $c.text)
                if ($c.type -eq 'KqlParser') {
                    if ($c.PSObject.Properties['error']) {
                        { Load-DroverParserFromFile -FilePath $file } | Should -Throw "*$($c.error)*" -Because $c.file
                        continue
                    }
                    $parser = Load-DroverParserFromFile -FilePath $file
                    $parser.Category | Should -BeExactly $c.category -Because $c.file
                    $parser.FunctionAlias | Should -BeExactly $c.alias -Because $c.file
                    [string]$parser.FunctionParameters | Should -BeExactly ([string](Get-DroverDictValue $c @('parameters') '')) -Because $c.file
                    if ($c.PSObject.Properties['name']) {
                        $parser.DisplayName | Should -BeExactly $c.name -Because $c.file
                        $parser.Query.Trim() | Should -BeExactly $c.query -Because $c.file
                        $parser.Id | Should -BeExactly $c.id -Because $c.file
                    }
                    continue
                }
                $hunts = Load-DroverHuntingQueriesFromFile -FilePath $file
                @($hunts).Count | Should -Be 1 -Because $c.file
                $props = (Build-DroverHuntingQueryPayload $hunts[0]).properties
                $props.category | Should -BeExactly $c.category
                @($props.tags | ForEach-Object { "$($_.name)=$($_.value)" }) -join '|' | Should -BeExactly ($c.tags -join '|') -Because $c.file
                $report = New-DroverValidationReport
                Invoke-DroverValidateHuntingQuery -Hunt $hunts[0] -Report $report
                @($report.Issues | ForEach-Object { $_.Code } | Where-Object { $_ -like 'DR-HQ*' }) -join ',' | Should -Be ([string](Get-DroverDictValue $c @('warning') '')) -Because $c.file
            }

            $script:Sent = $null
            $client = @{ Kind = 'Rest'; Target = [PSCustomObject]@{ ManagementEndpoint = 'https://management.azure.com'; WorkspaceResourcePath = '/ws'; OperationalInsightsApiVersion = 'v'; SubscriptionId = 's'; ResourceGroupName = 'r'; WorkspaceName = 'w' } }
            foreach ($case in @{ Own = ''; Live = 'Team parsers'; Sent = 'Team parsers' }, @{ Own = 'Mine'; Live = 'Team parsers'; Sent = 'Mine' }, @{ Own = ''; Live = $null; Sent = 'ASIM Parsers' }) {
                $script:LiveParser = if ($case.Live) { @{ properties = @{ category = $case.Live } } } else { $null }
                Mock Invoke-DroverHttp { if ($Method -eq 'PUT') { $script:Sent = $Body } else { $script:LiveParser } }
                $parser = [PSCustomObject]@{ Id = 'p1'; DisplayName = 'X'; FunctionAlias = 'imX'; FunctionParameters = ''; Description = ''; Query = 'T'; Category = $case.Own }
                Invoke-DroverClient -Client $client -Action 'UpsertParser' -Payload @{ Parser = $parser }
                $script:Sent.properties.category | Should -BeExactly $case.Sent
            }

            # A table given as a parameter is not a table of the workspace
            $schema = [PSCustomObject]@{ Tables = @([PSCustomObject]@{ Name = 'SigninLogs'; Columns = @([PSCustomObject]@{ Name = 'UserPrincipalName'; Type = 'string' }) }) }
            foreach ($case in @{ Parameters = 'disabled:bool=false,T:(*)'; Missing = 0 }, @{ Parameters = 'disabled:bool=false'; Missing = 1 }) {
                $report = New-DroverValidationReport
                Invoke-DroverValidateParser -Parser ([PSCustomObject]@{ FunctionAlias = 'imX'; DisplayName = 'X'; SourcePath = ''; Query = 'T | where not(disabled)'; FunctionParameters = $case.Parameters }) -Report $report -SchemaCache $schema
                @($report.Issues).Count | Should -Be $case.Missing -Because $case.Parameters
            }
            (Get-DroverNonAnalyticYamlDiagnostic -Doc @{ ParserName = 'imX'; ParserQuery = 'T' } -FilePath 'x.yaml').Code | Should -Be 'DR-YAML-013'
        }
    }

    It 'Names the queries in .kql files as the CLI does, and reuses what earlier releases deployed' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/kql-names.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'kql-names')).FullName } {
            param($Shared, $Dir)
            $bundle = { param([string[]]$Files) [PSCustomObject]@{
                Name = 'b'; ContentHubSolutions = @(); AnalyticRules = @(); ThreatIntelIndicators = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); LoadWarnings = @()
                HuntingQueries = @(foreach ($f in $Files) { $h = Load-DroverHuntingQueriesFromFile -FilePath $f; $h })
            } }
            foreach ($c in $Shared) {
                $file = Join-Path $Dir $c.file
                [System.IO.File]::WriteAllText($file, $c.text)
                $hunts = (& $bundle $file).HuntingQueries
                $hunts.Count | Should -Be @($c.queries).Count -Because $c.file
                for ($i = 0; $i -lt $hunts.Count; $i++) {
                    $q = @($c.queries)[$i]; $ids = Get-DroverResourceIds -Item $hunts[$i] -Kind 'HuntingQuery'
                    $hunts[$i].DisplayName | Should -BeExactly $q.name
                    $hunts[$i].Query | Should -BeExactly $q.query
                    $ids.Current | Should -BeExactly $q.id -Because $c.file
                    if (@($q.former).Count -gt 0) { $ids.Legacy -join ',' | Should -BeExactly ($q.former -join ',') -Because $c.file }
                }
                # 0: names used on the way to the next release. 1: names 0.3.0 used
                foreach ($release in 0, 1) {
                    $old = @($c.queries | Where-Object { @($_.former).Count -gt $release } | ForEach-Object { @($_.former)[$release] })
                    $client = New-DroverMockClient -WorkspaceName 'ws-kql'
                    foreach ($id in $old) { $client.HuntingQueries.Add([PSCustomObject]@{ PSTypeName = 'Drover.HuntingQuery'; Id = $id; DisplayName = 'old'; Query = 'T'; Description = ''; Tactics = @(); Techniques = @() }) }
                    [void](Invoke-DroverDeployBundle -Bundle (& $bundle $file) -Client $client)
                    $client.HuntingQueries.Count | Should -Be @($c.queries).Count -Because "$($c.file) $release"
                    foreach ($id in $old) { @($client.HuntingQueries | Where-Object { $_.Id -eq $id -and $_.DisplayName -ne 'old' }).Count | Should -Be 1 -Because "$($c.file) $id" }
                    $plan = Build-DroverDeploymentPlan -Bundle (& $bundle $file) -Client $client
                    @($plan.Items | Where-Object Operation -ne 'Unchanged').Count | Should -Be 0 -Because $c.file
                }
            }

            # The first file used to be named after itself, which is what the second is called now
            $first = Join-Path $Dir 'shared.kql'; $second = Join-Path $Dir 'b.yaml'
            [System.IO.File]::WriteAllText($first, "// Something else`nT`n"); [System.IO.File]::WriteAllText($second, "name: shared`nquery: U`n")
            $client = New-DroverMockClient -WorkspaceName 'ws-kql'
            [void](Invoke-DroverDeployBundle -Bundle (& $bundle $second) -Client $client)
            [void](Invoke-DroverDeployBundle -Bundle (& $bundle $first, $second) -Client $client)
            (@($client.HuntingQueries | ForEach-Object { $_.DisplayName }) | Sort-Object) -join ',' | Should -Be 'shared,Something else'
        }
    }

    It 'Gives every item from an ARM template its own ID when the template leaves that to Azure' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'arm-ids')).FullName } {
            param($Dir)
            $kinds = [ordered]@{
                AnalyticRule   = @{ Section = 'analyticRules';   List = 'AnalyticRules';   Type = 'Microsoft.OperationalInsights/workspaces/providers/alertRules'; Seed = 'analytic-rule'; Props = '"severity":"High","enabled":true,"query":"T","queryFrequency":"PT1H","queryPeriod":"PT1H","triggerOperator":"GreaterThan","triggerThreshold":0' }
                HuntingQuery   = @{ Section = 'huntingQueries';  List = 'HuntingQueries';  Type = 'Microsoft.OperationalInsights/workspaces/savedSearches'; Seed = ''; Props = '"category":"Hunting Queries","query":"T"' }
                AutomationRule = @{ Section = 'automationRules'; List = 'AutomationRules'; Type = 'Microsoft.SecurityInsights/automationRules'; Seed = 'automation-rule'; Props = '"order":1,"triggeringLogic":{"isEnabled":true,"triggersOn":"Incidents","triggersWhen":"Created"},"actions":[{"order":1,"actionType":"ModifyProperties","actionConfiguration":{"severity":"High"}}]' }
                Workbook       = @{ Section = 'workbooks';       List = 'Workbooks';       Type = 'microsoft.insights/workbooks'; Seed = 'workbook'; Props = '"serializedData":"{}"' }
            }
            $write = { param($Kind, [string]$File, [string[]]$Titles)
                $resources = @($Titles | ForEach-Object { '{"type":"' + $Kind.Type + '","kind":"Scheduled","name":"[parameters(''id'')]","location":"[resourceGroup().location]","properties":{"displayName":"' + $_ + '",' + $Kind.Props + '}}' }) -join ','
                [System.IO.File]::WriteAllText((Join-Path $Dir $File), '{"parameters":{"id":{"defaultValue":"[newGuid()]"}},"resources":[' + $resources + ']}')
            }
            foreach ($name in $kinds.Keys) {
                $kind = $kinds[$name]
                & $write $kind 'a.json' 'One', 'Two'; & $write $kind 'b.json' 'Three'
                [System.IO.File]::WriteAllText((Join-Path $Dir 'drover.yaml'), "name: t`n$($kind.Section): [./a.json, ./b.json]`n")
                $load = { Load-DroverBundleFromManifest (Join-Path $Dir 'drover.yaml') }
                $titles = { param($Client) (@($Client.($kind.List) | ForEach-Object { $_.DisplayName }) | Sort-Object) -join ',' }

                $client = New-DroverMockClient -WorkspaceName 'ws-arm'
                [void](Invoke-DroverDeployBundle -Bundle (& $load) -Client $client)
                & $titles $client | Should -Be 'One,Three,Two' -Because $name

                # An earlier release put all three under one ID, where the last to be deployed is left. That one keeps the ID.
                $shared = if ($kind.Seed) { (Get-DroverDeterministicGuid "$($kind.Seed):[newGuid()]").ToString('D') } else { '[newGuid()]' }
                foreach ($single in $false, $true) {
                    $client = New-DroverMockClient -WorkspaceName 'ws-arm'
                    $survivor = @((& $load).($kind.List) | Where-Object { $_.DisplayName -eq 'Three' })[0]
                    $survivor.Id = $shared
                    $client.($kind.List).Add($survivor)
                    if ($single) {
                        $action = @{ AnalyticRule = 'UpsertAnalyticRule'; HuntingQuery = 'UpsertHuntingQuery'; AutomationRule = 'UpsertAutomationRule'; Workbook = 'UpsertWorkbook' }[$name]
                        $as = @{ AnalyticRule = 'Rule'; HuntingQuery = 'Hunt'; AutomationRule = 'Rule'; Workbook = 'Workbook' }[$name]
                        foreach ($item in (& $load).($kind.List)) { Invoke-DroverClient -Client $client -Action $action -Payload @{ $as = $item } }
                    }
                    else { [void](Invoke-DroverDeployBundle -Bundle (& $load) -Client $client) }
                    & $titles $client | Should -Be 'One,Three,Two' -Because "$name single=$single"
                    @($client.($kind.List) | Where-Object { (Get-DroverLiveResourceId $_ $name) -eq $shared })[0].DisplayName | Should -Be 'Three' -Because $name
                }
            }
        }
    }

    It 'Leaves a workbook where it is, and puts a new one where the workspace is' {
        InModuleScope Drover {
            foreach ($case in @{ Live = 'westus'; File = 'northeurope'; Target = 'eastasia'; Sent = 'westus' }, @{ Live = ''; File = 'northeurope'; Target = 'eastasia'; Sent = 'northeurope' }, @{ Live = ''; File = ''; Target = 'eastasia'; Sent = 'eastasia' }, @{ Live = ''; File = ''; Target = ''; Sent = 'uksouth' }) {
                $script:Case = $case; $script:Sent = $null
                Mock Invoke-DroverHttp {
                    if ($Method -eq 'PUT') { $script:Sent = $Body }
                    elseif ($Url -notlike '*/workbooks/*') { @{ location = 'uksouth' } }
                    elseif ($script:Case.Live) { @{ location = $script:Case.Live; properties = @{} } }
                }
                $client = @{ Kind = 'Rest'; Target = (New-DroverWorkspaceTarget -SubscriptionId 's' -ResourceGroupName 'r' -WorkspaceName 'w' -Location $case.Target) }
                $wb = [PSCustomObject]@{ Id = '11111111-1111-4111-8111-111111111111'; DisplayName = 'W'; Category = 'sentinel'; Version = ''; SerializedData = '{}'; Tags = @{}; Location = $case.File }
                Invoke-DroverClient -Client $client -Action 'UpsertWorkbook' -Payload @{ Workbook = $wb }
                $script:Sent.location | Should -Be $case.Sent
            }
        }
    }

    It 'Gives a Content Hub solution only the parameters its template has' {
        InModuleScope Drover {
            foreach ($case in @{ Has = @('workspace', 'location', 'other'); Sent = 'location,workspace' }, @{ Has = @('workspaceName'); Sent = 'workspaceName' }) {
                $script:Package = @{ parameters = @{} }; foreach ($p in $case.Has) { $script:Package.parameters[$p] = @{ type = 'string' } }
                $script:Sent = $null
                Mock Invoke-DroverHttp { if ($Method -eq 'PUT') { $script:Sent = $Body } else { @{ properties = @{ packagedContent = $script:Package } } } }
                $client = @{ Kind = 'Rest'; Target = (New-DroverWorkspaceTarget -SubscriptionId 's' -ResourceGroupName 'r' -WorkspaceName 'w' -Location 'uksouth') }
                Invoke-DroverClient -Client $client -Action 'InstallContentHubSolution' -Payload @{ ContentId = 'c' }
                (@($script:Sent.properties.parameters.Keys) | Sort-Object) -join ',' | Should -Be $case.Sent
            }
        }
    }

    It 'Sends or reports automation rule conditions as the CLI does' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/automation-conditions.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; File = (Join-Path $TestDrive 'condition.yaml') } {
            param($Shared, $File)
            foreach ($c in $Shared) {
                [System.IO.File]::WriteAllText($File, $c.yaml)
                $rule = @(Load-DroverAutomationRuleFromFile -FilePath $File)[0]
                $report = New-DroverValidationReport
                Invoke-DroverValidateAutomationRule -Rule $rule -Report $report
                @($report.Issues | ForEach-Object { $_.Code } | Select-Object -Unique) -join ',' | Should -Be ([string](Get-DroverDictValue $c @('code') '')) -Because $c.yaml
                $sent = Get-DroverDictValue $c @('sent')
                if (-not $sent) { continue }
                $condition = @((ConvertTo-DroverAutomationRulePayload $rule).properties.triggeringLogic.conditions)[0]
                ConvertTo-DroverCanonicalText (ConvertFrom-DroverJson ($condition | ConvertTo-Json -Depth 10)) | Should -BeExactly (ConvertTo-DroverCanonicalText (ConvertFrom-DroverJson ($sent | ConvertTo-Json -Depth 10))) -Because $c.yaml

                $deployed = @(Load-DroverAutomationRuleFromFile -FilePath $File)[0]
                $deployed.Conditions = @(ConvertFrom-DroverJson ($sent | ConvertTo-Json -Depth 10))
                (Compare-DroverAutomationRule $deployed $rule).Operation | Should -Be 'Unchanged' -Because $c.yaml
            }
        }
    }

    It 'Finds the watchlists a manifest entry leads to as the CLI does' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/watchlist-files.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Root = (Join-Path $TestDrive 'wl-files') } {
            param($Shared, $Root)
            $number = 0
            foreach ($c in $Shared) {
                $number++; $dir = Join-Path $Root "$number"
                foreach ($f in $c.files.PSObject.Properties) {
                    $file = Join-Path $dir $f.Name
                    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($file)); [System.IO.File]::WriteAllText($file, $f.Value)
                }
                [System.IO.File]::WriteAllText((Join-Path $dir 'drover.yaml'), "name: t`nwatchlists:`n  - $($c.entry.Replace("`n", "`n    "))`n")
                $bundle = Load-DroverBundleFromManifest (Join-Path $dir 'drover.yaml')
                $show = { param($W, [string[]]$Rows) "$($W.Alias)|$($W.DisplayName)|$($W.Description)|$($W.ItemsSearchKey)|$($W.Provider)|$($W.DefaultDuration)|$($W.Labels -join ',')|$($Rows -join ' / ')" }
                $found = @($bundle.Watchlists | Sort-Object Alias | ForEach-Object { & $show $_ @($_.Items | ForEach-Object { $row = $_; @($row.Keys | ForEach-Object { "$_=$($row[$_])" }) -join ';' }) }) -join "`n"
                $found | Should -BeExactly (@($c.watchlists | ForEach-Object { & $show $_ $_.rows }) -join "`n") -Because $c.name
                $missing = [bool](Get-DroverDictValue $c @('unresolved') $false)
                (@($bundle.UnresolvedContent) -contains 'Watchlist') | Should -Be $missing -Because $c.name
                (@($bundle.LoadWarnings).Count -gt 0) | Should -Be $missing -Because "$($c.name): $($bundle.LoadWarnings)"
            }
        }
    }

    It 'Leaves a workbook in its region on restore, and says what another workspace cannot use' {
        InModuleScope Drover {
            $put = { param($Client, [string]$Kind, [string]$Name, [hashtable]$Body) Invoke-DroverClient -Client $Client -Action 'PutRawResource' -Payload @{ Kind = $Kind; Name = $Name; Body = $Body } }
            $book = { param([string]$Location) @{ location = $Location; properties = @{ displayName = 'W'; serializedData = '{}' } } }
            $source = New-DroverMockClient -WorkspaceName 'ws-old'
            & $put $source 'workbooks' 'b1' (& $book 'westus')
            $playbook = '/subscriptions/s/resourceGroups/r/providers/Microsoft.Logic/workflows/p1'
            & $put $source 'automationRules' 'a1' @{ properties = @{ displayName = 'A'; actions = @(@{ actionConfiguration = @{ logicAppResourceId = $playbook } }) } }
            & $put $source 'savedSearches' 'h1' @{ properties = @{ category = 'Hunting Queries'; displayName = 'H'; query = "union T, workspace('ws-old').T" } }
            $zip = (Invoke-DroverBackupCreate -Client $source).ZipBytes

            foreach ($case in @{ Live = 'northeurope'; Sent = 'northeurope' }, @{ Live = ''; Sent = 'eastasia' }) {
                $target = New-DroverMockClient -WorkspaceName 'ws-old' -Location 'eastasia'
                if ($case.Live) { & $put $target 'workbooks' 'b1' (& $book $case.Live) }
                $results = Invoke-DroverBackupRestore -ZipBytes $zip -Client $target -Overwrite $true
                @($target.RawResources['workbooks'])[-1].location | Should -Be $case.Sent
                @($results | Where-Object Action -eq 'Warning').Count | Should -Be 0 -Because 'it is the same workspace'
            }

            $warnings = { param($Client, [hashtable]$Rewrites = @{}) $r = Invoke-DroverBackupRestore -ZipBytes $zip -Client $Client -Rewrites $Rewrites; (@($r | Where-Object Action -eq 'Warning' | ForEach-Object { $_.ResourceType }) | Sort-Object) -join ',' }
            & $warnings (New-DroverMockClient -WorkspaceName 'ws-new') | Should -Be 'Playbook,Query'
            $ready = New-DroverMockClient -WorkspaceName 'ws-new'
            $ready.RawResources[$playbook.Replace('p1', 'p2')] = @{ name = 'p2' }
            & $warnings $ready @{ 'workflows/p1' = 'workflows/p2'; "workspace('ws-old')" = "workspace('ws-new')" } | Should -BeNullOrEmpty
        }
    }

    It 'Moves a backup to another workspace with the same replacements as the CLI' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/restore-rewrites.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            foreach ($c in $Shared.cases) {
                $map = @{}; foreach ($p in $c.rewrites.PSObject.Properties) { $map[$p.Name] = $p.Value }
                $rewriter = New-DroverTextRewriter $map $Shared.from $Shared.to
                Update-DroverRestoreText $c.text $rewriter | Should -BeExactly $c.expected -Because $c.name
                (Update-DroverRestoreText @{ a = @($c.text, @{ b = $c.text }) } $rewriter).a[1].b | Should -BeExactly $c.expected -Because $c.name
            }
            $none = Update-DroverRestoreText @{ a = @('x') } (New-DroverTextRewriter)
            , $none.a | Should -BeOfType [array]
        }
    }

    It 'Leaves out of a backup what no restore would unpack, and still restores the rest' {
        InModuleScope Drover {
            $source = New-DroverMockClient -WorkspaceName 'ws-big'
            Invoke-DroverClient -Client $source -Action 'PutRawResource' -Payload @{ Kind = 'savedSearches'; Name = 'h1'; Body = @{ properties = @{ category = 'Hunting Queries'; displayName = 'H'; query = 'T' } } }
            foreach ($w in @{ Alias = 'Small'; Rows = 2 }, @{ Alias = 'Huge'; Rows = 400 }) {
                Invoke-DroverClient -Client $source -Action 'PutRawResource' -Payload @{ Kind = 'watchlists'; Name = $w.Alias; Body = @{ properties = @{ watchlistAlias = $w.Alias; displayName = $w.Alias; itemsSearchKey = 'K' } } }
                $source.RawResources["watchlistItems:$($w.Alias)"] = @(1..$w.Rows | ForEach-Object { @{ name = "$_"; properties = @{ itemsKeyValue = @{ K = "$_" } } } })
            }
            $before = $script:DroverBackupLimits
            try {
                foreach ($limits in @{ Entries = 100; EntryBytes = 5000; TotalBytes = 1MB }, @{ Entries = 100; EntryBytes = 1MB; TotalBytes = 15000 }) {
                    $script:DroverBackupLimits = $limits
                    $backup = Invoke-DroverBackupCreate -Client $source
                    @(Get-DroverBackupGaps -Warnings $backup.Manifest.Warnings).Count | Should -Be 1
                    $backup.Manifest.Warnings[0] | Should -BeLike "watchlist 'Huge' items: not backed up (400 rows take *"
                    $backup.Manifest.Counts['watchlistItems'] | Should -Be 2
                    $target = New-DroverMockClient -WorkspaceName 'ws-big'
                    $results = Invoke-DroverBackupRestore -ZipBytes $backup.ZipBytes -Client $target
                    @($results | Where-Object { -not $_.Succeeded }).Message | Should -BeLike "*no rows for watchlist 'Huge'*"
                    @($results | Where-Object { $_.Succeeded } | ForEach-Object { $_.ResourceType }) -join ',' | Should -Be 'savedSearches,watchlists'
                }
                $script:DroverBackupLimits = @{ Entries = 100; EntryBytes = 10; TotalBytes = 1MB }
                { Invoke-DroverBackupCreate -Client $source } | Should -Throw '*too large to back up*'
            }
            finally { $script:DroverBackupLimits = $before }
        }
    }

    It 'Finds the same playbook and Content Hub problems as the CLI' {
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/doctor.json') -Raw -Encoding UTF8
        InModuleScope Drover -Parameters @{ Text = $text } {
            param($Text)
            $shared = ConvertFrom-DroverJson $Text
            $lines = { param($Found) $l = [string[]]@($Found | ForEach-Object { "$($_.Severity) $($_.Code) $($_.Area)/$($_.Subject): $($_.Message)" }); [Array]::Sort($l, [StringComparer]::Ordinal); $l -join "`n" }
            $mock = New-DroverMockClient -WorkspaceName 'ws-doctor'
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'not-a-guid' -DisplayName 'Direct' -Enabled $true -Query 'T'))
            $mock.RawResources["arm:$($mock.Target.SecurityInsightsBasePath)/alertRules/not-a-guid/actions"] = @(@{ properties = @{ logicAppResourceId = '/x/workflows/legacy' } })
            foreach ($a in $shared['automationRules']) {
                $mock.AutomationRules.Add([PSCustomObject]@{ Id = $a['name']; DisplayName = $a['name']; TriggersOn = $a['triggersOn']; Conditions = @(); Actions = @([PSCustomObject]@{ ActionType = 'RunPlaybook'; LogicAppResourceId = $a['playbook'] }) })
            }
            foreach ($id in $shared['apps'].Keys) { $mock.RawResources[$id] = $shared['apps'][$id] }
            foreach ($g in $shared['roleGroups']) { $mock.RawResources["arm:$g/providers/Microsoft.Authorization/roleAssignments"] = @(@{ properties = @{ roleDefinitionId = '/x/f4c81013-99ee-4d62-a7ee-b3f1f648599a' } }) }
            Set-DroverTestClient -Client $mock
            & $lines (Test-DroverWorkspaceDoctor -Unified) | Should -BeExactly ($shared['unified'] -join "`n")

            $mock.InstalledPackages.Add([PSCustomObject]@{ ContentId = 'duo'; DisplayName = 'Duo'; Version = '3.0.0' })
            $mock.Parsers.Add([PSCustomObject]@{ Id = 'p1'; FunctionAlias = 'ciscoduo'; Query = 'T' })
            foreach ($s in $shared['install']) {
                if ($s['package']) { $mock.RawResources["contentProductPackages:$($s['id'])"] = $s['package'] }
                & $lines (Test-DroverWorkspaceDoctor -InstallContentId $s['id']) | Should -BeExactly ($s['expected'] -join "`n") -Because $s['id']
            }
            $mock.RawResources['deniedActions'] = @([PSCustomObject]@{ RequiredAction = 'Microsoft.SecurityInsights/watchlists/write'; Allowed = $false; Description = 'Watchlists' })
            @(Test-DroverWorkspaceDoctor -InstallContentId 'ready').Code | Should -Be 'DR-INS-003'

            $app = @{ definition = @{ actions = @{ Send = @{ inputs = @{ host = @{ connection = @{ name = "@parameters('`$connections')['logs']['connectionId']" } }; headers = @{ 'Log-Type' = 'Acme' } } } } }
                parameters = @{ '$connections' = @{ value = @{ logs = @{ id = '/subscriptions/s/providers/Microsoft.Web/locations/x/managedApis/azureloganalyticsdatacollector' } } } } }
            @(Get-DroverDataCollectorLogTypes $app.definition (Get-DroverLogicAppConnections $app) | ForEach-Object { $_ }) | Should -Be 'Acme'
        }
    }

    It 'Says what doctor could not read instead of passing it' {
        InModuleScope Drover {
            $mock = New-DroverMockClient -WorkspaceName 'ws-doctor'
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'r' -DisplayName 'R' -Enabled $true -Query 'T'))
            $playbook = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Logic/workflows/'
            foreach ($n in 'secret', 'open') { $mock.AutomationRules.Add([PSCustomObject]@{ Id = $n; DisplayName = $n; TriggersOn = 'Incidents'; Conditions = @(); Actions = @(@{ actionType = 'RunPlaybook'; logicAppResourceId = "$playbook$n" }) }) }
            Mock Invoke-DroverClient {
                switch ($Action) {
                    'ListAnalyticRules' { $Client.AnalyticRules.ToArray() }
                    'ListAutomationRules' { $Client.AutomationRules.ToArray() }
                    'GetArmResource' { if ($Payload.Id -like '*secret') { throw "403 Forbidden`nMore" }; @{ properties = @{ state = 'Enabled'; definition = @{ triggers = @{ Microsoft_Sentinel_incident = @{ inputs = @{ host = @{ connection = @{ name = 'azuresentinel' } } } } } } } } }
                    default { throw "403 Forbidden`nMore" }
                }
            }
            $found = @(Invoke-DroverDoctorUnified -Client $mock)
            ($found | ForEach-Object { $_.Code }) -join ',' | Should -Be 'DR-DOC-099,DR-DOC-010,DR-DOC-015'
            $found[1].Message | Should -BeExactly 'Playbook referenced by automation rule(s) secret could not be read: 403 Forbidden'
        }
    }

    It 'Finds a Content Hub solution by the content ID the catalogue lists' {
        InModuleScope Drover {
            $client = @{ Kind = 'Rest'; Target = (New-DroverMockClient -WorkspaceName 'ws-hub' -Location 'australiaeast').Target }
            $script:Sent = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-DroverHttp {
                $script:Sent.Add("$Method $(($Url -split '/providers/')[-1].Split('?')[0])")
                if ($Method -eq 'PUT') { return @{} }
                if ($Url -like '*contentProductPackages`?*') { return @{ value = @(@{ name = 'other'; properties = @{ contentId = 'x' } }, @{ name = 'duo-sl-abc'; properties = @{ contentId = 'duo' } }) } }
                if ($Url -like '*contentProductPackages/duo-sl-abc`?*') { return @{ name = 'duo-sl-abc'; properties = @{ contentId = 'duo'; packagedContent = @{ parameters = @{ workspace = @{} } } } } }
                return $null
            }
            Invoke-DroverClient -Client $client -Action 'InstallContentHubSolution' -Payload @{ ContentId = 'duo'; Version = $null }
            $script:Sent[-1] | Should -BeLike 'PUT Microsoft.Resources/deployments/drover-hub-*'
            { Invoke-DroverClient -Client $client -Action 'InstallContentHubSolution' -Payload @{ ContentId = 'nope'; Version = $null } } | Should -Throw "*'nope' was not found in the catalogue*"
        }
    }

    It 'Edits rules in bulk as the CLI does, and leaves alone a rule Sentinel would refuse' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/rule-edits.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($c in $shared) {
            $mock = New-DroverMockClient -WorkspaceName 'ws-edits'
            $r = $c.rule
            $rule = New-DroverAnalyticRule -Id '11111111-1111-1111-1111-111111111111' -DisplayName 'R' -Query $r.query -Severity $r.severity -Tactics @($r.tactics)
            foreach ($p in 'Kind', 'QueryFrequency', 'QueryPeriod', 'SuppressionEnabled', 'SuppressionDuration') { $rule.$p = $r.$p }
            $mock.AnalyticRules.Add($rule)
            Set-DroverTestClient -Client $mock
            $edit = @{}; foreach ($p in $c.edit.PSObject.Properties) { $edit[$p.Name] = $p.Value }
            $preview = Set-DroverAnalyticRule -Name 'R' @edit -WhatIf -ErrorAction SilentlyContinue
            "$($preview.Action)$(if ($preview.Action -eq 'WouldUpdate') { " $($preview.Message)" })" | Should -BeExactly $c.expected -Because $c.name
            ([string]$preview.Message).Contains($c.why) | Should -BeTrue -Because "$($c.name): $($preview.Message)"
            $mock.WriteCalls.Count | Should -Be 0
            $done = Set-DroverAnalyticRule -Name 'R' @edit -ErrorAction SilentlyContinue
            $done.Action | Should -Be $preview.Action.Replace('WouldUpdate', 'Updated') -Because $c.name
            $mock.WriteCalls.Count | Should -Be $(if ($preview.Action -eq 'WouldUpdate') { 1 } else { 0 }) -Because $c.name
        }
        { Set-DroverAnalyticRule -WhereSeverity 'Hgh' -Severity High } | Should -Throw "*no severity 'Hgh' to filter by*"
        { Set-DroverAnalyticRule -WhereKind 'Schedule' -Severity High } | Should -Throw "*no rule kind 'Schedule' to filter by*"
        $said = @(Set-DroverAnalyticRule -WhereTactic 'Persistance' -Severity High 3>&1)
        "$said" | Should -Be 'No analytic rules matched, so nothing was changed.'
    }

    It 'Gives each workspace in the targets list its own settings, and deploys to no other' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/workspace-targets.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $dir = Join-Path $TestDrive 'targets'; $path = Join-Path $dir 'drover.yaml'
        foreach ($f in $shared.files.PSObject.Properties) {
            [void](New-Item -ItemType Directory -Path (Split-Path (Join-Path $dir $f.Name)) -Force)
            [System.IO.File]::WriteAllText((Join-Path $dir $f.Name), $f.Value)
        }
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = $dir; Path = $path } {
            param($Shared, $Dir, $Path)
            foreach ($c in $Shared.cases) {
                [System.IO.File]::WriteAllText($Path, $c.manifest)
                $workspace = if ($c.workspace) { [PSCustomObject]@{ SubscriptionId = 'S1'; ResourceGroupName = 'rg'; WorkspaceName = $c.workspace } } else { $null }
                if ($c.PSObject.Properties['error']) {
                    $message = try { [void](Load-DroverBundleFromManifest $Path $workspace); 'accepted' } catch { $_.Exception.Message }
                    $message | Should -BeExactly $c.error -Because $c.name
                    continue
                }
                $out = @(Load-DroverBundleFromManifest $Path $workspace 3>&1)
                $said = @($out | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                $bundle = @($out | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] })[0]
                "$said" | Should -BeExactly ([string]$c.note) -Because $c.name
                [bool](Find-DroverManifestTarget -Manifest (Load-DroverManifest $Path) -Workspace $workspace).Target | Should -Be $c.found -Because $c.name
                if ($c.rules) { @($bundle.AnalyticRules | Sort-Object DisplayName | ForEach-Object { "$($_.DisplayName) $($_.Severity) $($_.Enabled) $($_.Query.Trim())" }) -join "`n" | Should -BeExactly ($c.rules -join "`n") -Because $c.name }
                else { $bundle.AnalyticRules[0].Query.Contains($c.contains) | Should -BeTrue -Because "$($c.name): $($bundle.AnalyticRules[0].Query)" }
                @($bundle.Watchlists | ForEach-Object { $_.Items } | ForEach-Object { $_['K'] }) -join ',' | Should -BeExactly ($c.rows -join ',') -Because $c.name
            }
        }

        [System.IO.File]::WriteAllText($path, @($shared.cases)[0].manifest)
        $other = New-DroverMockClient -SubscriptionId 's1' -ResourceGroupName 'rg' -WorkspaceName 'ws-other'
        Set-DroverTestClient -Client $other
        { Import-DroverBundle -ManifestPath $path } | Should -Throw "*Target mismatch*s1/rg/ws-other*not in the 'targets' list*"
        $other.WriteCalls.Count | Should -Be 0
        [void](Import-DroverBundle -ManifestPath $path -ForceTarget -WarningAction SilentlyContinue)
        @($other.AnalyticRules).Count | Should -Be 4

        $prod = New-DroverMockClient -SubscriptionId 's1' -ResourceGroupName 'rg' -WorkspaceName 'ws-prod'
        Set-DroverTestClient -Client $prod
        $said = $null
        [void](Import-DroverBundle -ManifestPath $path -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -BeLike "*lists 2 workspaces. This covers only 'prod'. To deploy to every workspace*"
        @($prod.AnalyticRules | Sort-Object DisplayName | ForEach-Object { "$($_.DisplayName) $($_.Severity)" }) -join ',' | Should -Be 'Alpha High,Beta Medium,Delta Medium'
        (Get-DroverPlan -ManifestPath $path -WarningAction SilentlyContinue).TotalChangeCount | Should -BeLessOrEqual 1 -Because 'only the watchlist is always synced'
        @((Get-DroverDrift -ManifestPath $path -WarningAction SilentlyContinue).Items).Count | Should -Be 0 -Because 'its own settings are not drift'
    }

    It 'Exports rules that share a title, and reports what it left out or did not write' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-export'
        foreach ($id in 'contoso-rule-1', 'contoso-rule-2') { $mock.AnalyticRules.Add((New-DroverAnalyticRule -Id $id -DisplayName 'Same title' -Query "T | where Id == '$id'")) }
        $mock.Watchlists.Add([PSCustomObject]@{ Alias = 'Empty'; DisplayName = 'Empty'; ItemsSearchKey = 'K' })
        Set-DroverTestClient -Client $mock
        $dir = Join-Path $TestDrive 'export-titles'
        $said = $null
        $manifest = Export-DroverBundle -OutputDirectory $dir -WarningVariable said -WarningAction SilentlyContinue
        "$said" | Should -BeLike "Watchlist 'Empty' has no rows*"
        $plan = Get-DroverPlan -ManifestPath $manifest
        $plan.UnchangedCount | Should -Be 2
        $plan.TotalChangeCount | Should -Be 0

        # One is deleted in the portal, and the folder is exported to again
        $mock.AnalyticRules.RemoveAt(1); $mock.Watchlists.Clear()
        [void](Export-DroverBundle -OutputDirectory $dir -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -BeLike "1 file(s) in 'analytic-rules' are not part of this export*"
        @([System.IO.Directory]::GetFiles((Join-Path $dir 'analytic-rules'))).Count | Should -Be 2 -Because 'it is reported, not deleted'

        # Somebody adds their tuning to the manifest
        Add-Content -LiteralPath $manifest -Value '# tuning'
        [System.IO.Directory]::Delete((Join-Path $dir 'analytic-rules'), $true)
        { Export-DroverBundle -OutputDirectory $dir } | Should -Throw '*changed by hand*-Force*'
        [System.IO.File]::ReadAllText($manifest) | Should -Match '# tuning'
        Test-Path (Join-Path $dir 'analytic-rules') | Should -BeFalse -Because 'it stopped before writing anything'
        [void](Export-DroverBundle -OutputDirectory $dir -Force -WarningAction SilentlyContinue)
        [System.IO.File]::ReadAllText($manifest) | Should -Not -Match '# tuning'

        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/exported-manifests.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Cases = $shared.cases } {
            param($Cases)
            foreach ($c in $Cases) { Get-DroverExportedManifestState $c.yaml | Should -Be $c.state -Because $c.name }
        }
    }

    It 'Tests a query that ends in a comment or a semicolon' {
        InModuleScope Drover {
            $client = @{ Kind = 'Rest'; Target = (New-DroverMockClient -WorkspaceName 'ws-test').Target }; $client.Target.WorkspaceId = 'w'
            Mock Invoke-DroverHttp { $script:Sent = $Body.query; @{ tables = @() } }
            foreach ($q in 'T | where A == 1; // done', "T | where A == 1`n;", 'T | where A == 1') {
                [void](Invoke-DroverClient -Client $client -Action 'TestQuery' -Payload @{ Kql = $q })
                $script:Sent | Should -BeExactly "T | where A == 1`n| take 1"
            }
            [void](Invoke-DroverClient -Client $client -Action 'TestQuery' -Payload @{ Kql = 'T | take 5; // x' })
            $script:Sent | Should -BeExactly 'T | take 5'
        }
    }

    It 'Reads threat feeds as the CLI does, and takes only an emptied one as empty' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/threat-feeds.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Root = (Join-Path $TestDrive 'feeds') } {
            param($Shared, $Root)
            $number = 0
            foreach ($c in $Shared) {
                $number++; $dir = (New-Item -ItemType Directory -Path (Join-Path $Root "$number") -Force).FullName
                [System.IO.File]::WriteAllText((Join-Path $dir $c.file), $c.text)
                [System.IO.File]::WriteAllText((Join-Path $dir 'drover.yaml'), "name: t`nthreatIntel:`n  - path: ./$($c.file)`n    source: Src`n    labels: [x]`n")
                $bundle = Load-DroverBundleFromManifest (Join-Path $dir 'drover.yaml')
                $found = [string[]]@($bundle.ThreatIntelIndicators | ForEach-Object { "$($_.Pattern)|$($_.Name)|$($_.Description)|$($_.TlpLevel)|$($_.Labels -join ',')" })
                [Array]::Sort($found, [StringComparer]::Ordinal)
                $found -join "`n" | Should -BeExactly (@($c.indicators) -join "`n") -Because $c.name
                # Nothing may be revoked from a feed that could not be read
                (@($bundle.UnavailableThreatFeeds) -contains 'Src') | Should -Be ([bool](Get-DroverDictValue $c @('unavailable') $false)) -Because $c.name
                $warning = [string](Get-DroverDictValue $c @('warning') '')
                if ($warning) { "$($bundle.LoadWarnings)" | Should -Match ([regex]::Escape($warning)) -Because $c.name } else { @($bundle.LoadWarnings).Count | Should -Be 0 -Because $c.name }
            }
        }
    }

    It 'Takes URL block entries without a scheme, protects hosts in them, and says when no list was found' {
        $list = Join-Path $TestDrive 'urls.txt'
        [System.IO.File]::WriteAllText($list, "evil.example/login`nhttps://bad.example/a`n*.wild.example/*`ncontoso.com/login`nhttps://CONTOSO.com:443/x`nnot a url`n")
        $results = @(Import-DroverExchangeBlockedDomain -Path $list -ListType Url -ProtectedDomains 'contoso.com' -WhatIf -ErrorAction SilentlyContinue)
        (@($results | Where-Object Succeeded | ForEach-Object { $_.DisplayName }) | Sort-Object) -join ',' | Should -Be '*.wild.example/*,evil.example/login,https://bad.example/a'
        @($results | Where-Object { $_.Message -like '*ProtectedDomains*' }).Count | Should -Be 2
        @(Import-DroverExchangeBlockedDomain -Path (Join-Path $TestDrive 'gone-*.txt') -WhatIf -WarningVariable notices 3>$null).Count | Should -Be 0
        "$notices" | Should -Match 'No block list files.*YAML or JSON need the Drover CLI'
    }

    It 'Plans no change for a parser whose file gives no category' {
        $dir = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'parser-plan')).FullName
        [System.IO.File]::WriteAllText((Join-Path $dir 'p.yaml'), "id: p1`nfunctionAlias: imX`nquery: T`n")
        [System.IO.File]::WriteAllText((Join-Path $dir 'drover.yaml'), "name: t`nparsers: [./p.yaml]`n")
        $fake = New-DroverMockClient -SubscriptionId 'sub-1' -ResourceGroupName 'rg-1' -WorkspaceName 'ws-1'
        $fake.Parsers.Add([PSCustomObject]@{ PSTypeName = 'Drover.KqlParser'; Id = 'p1'; DisplayName = 'imX'; FunctionAlias = 'imX'; FunctionParameters = ''; Description = ''; Query = 'T'; Category = 'ASIM Parsers'; SourcePath = $null })
        Set-DroverTestClient -Client $fake
        @((Get-DroverPlan -ManifestPath (Join-Path $dir 'drover.yaml')).Items | ForEach-Object { $_.Operation }) -join ',' | Should -Be 'Unchanged'
    }

    It 'Records what a stopped deployment did, and what it had not deleted yet' {
        $statePath = Join-Path $TestDrive 'stopped/state.json'
        $signal = [hashtable]::Synchronized(@{ Reached = $false })
        # Stopping a pipeline from outside is what Ctrl+C does
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
            param($Manifest, $StatePath, $Signal)
            Import-Module $Manifest -Force
            & (Get-Module Drover) {
                param($StatePath, $Signal)
                $script:Signal = $Signal
                $script:RealClient = ${function:Invoke-DroverClient}
                function script:Invoke-DroverClient {
                    param([object]$Client, [string]$Action, [hashtable]$Payload = @{})
                    if ($Action -eq 'UpsertAnalyticRule' -and $Payload.Rule.DisplayName -eq 'R2') { $script:Signal.Reached = $true; Start-Sleep -Seconds 60 }
                    & $script:RealClient @PSBoundParameters
                }
                $client = New-DroverMockClient -WorkspaceName 'ws-stop'
                $bundle = { param([int[]]$Numbers) [PSCustomObject]@{
                    Name = 'b'; ContentHubSolutions = @(); HuntingQueries = @(); ThreatIntelIndicators = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); LoadWarnings = @()
                    AnalyticRules = @($Numbers | ForEach-Object { New-DroverAnalyticRule -Id "${_}1111111-1111-4111-8111-111111111111" -DisplayName "R$_" -Query 'SigninLogs | take 1' })
                } }
                [void](Invoke-DroverDeployBundle -Bundle (& $bundle 9) -Client $client -StatePath $StatePath)
                Invoke-DroverDeployBundle -Bundle (& $bundle 1, 2, 3) -Client $client -StatePath $StatePath -Prune $true
            } $StatePath $Signal
        }).AddArgument($script:ModuleManifest).AddArgument($statePath).AddArgument($signal)
        try {
            $run = $ps.BeginInvoke()
            for ($i = 0; $i -lt 300 -and -not $signal.Reached -and -not $run.IsCompleted; $i++) { Start-Sleep -Milliseconds 100 }
            $signal.Reached | Should -BeTrue
            $ps.Stop()
            $state = [System.IO.File]::ReadAllText($statePath) | ConvertFrom-Json
            # R2 may have reached the workspace, R3 was never sent, and R9 was still to be deleted
            (@($state.Resources | ForEach-Object { $_.DisplayName }) | Sort-Object) -join ',' | Should -Be 'R1,R2,R9'
            "$($ps.Streams.Warning)" | Should -Match 'stopped before it finished: 1 change\(s\) made'
            Test-Path -LiteralPath "$statePath.lock" | Should -BeFalse
        }
        finally { $ps.Dispose() }
    }

    It 'Keeps deployed content when the manifest names something that cannot be found' {
        # ConvertFrom-Json does not read an empty property name, which the file uses for the top level
        $shared = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/manifest-keys.json') -Raw).Replace('"":', '"top":') | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = (New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "drover-manifest-$([Guid]::NewGuid().ToString('N'))")).FullName } {
            param($Shared, $Dir)
            try {
                # The CLI checks the same list, so a new setting has to be added in both
                @($Shared.PSObject.Properties).Count | Should -Be $script:DroverManifestKeys.Count
                foreach ($p in $Shared.PSObject.Properties) { $script:DroverManifestKeys[$(if ($p.Name -eq 'top') { '' } else { $p.Name })] -join ',' | Should -BeExactly ($p.Value -join ',') }

                foreach ($n in 'rules', 'empty') { [void](New-Item -ItemType Directory -Path (Join-Path $Dir $n)) }
                foreach ($i in 1, 2) { [System.IO.File]::WriteAllText((Join-Path $Dir "rules/r$i.yaml"), "id: ${i}1111111-1111-4111-8111-111111111111`nname: R$i`nkind: Scheduled`nseverity: High`nquery: SigninLogs | take 1`nqueryFrequency: 1h`nqueryPeriod: 1h`ntriggerOperator: gt`ntriggerThreshold: 0`n") }
                $path = Join-Path $Dir 'drover.yaml'
                $cases = @(
                    @{ Yaml = 'analyticRule: [./rules]'; Left = 2; Warning = "Unknown manifest setting 'analyticRule'" }
                    @{ Yaml = 'analyticRules: [./rulez]'; Left = 2; Warning = "No files matched './rulez' in 'analyticRules'" }
                    @{ Yaml = 'analyticRules: [./rulez/*.yaml]'; Left = 2; Warning = "No files matched './rulez/*.yaml' in 'analyticRules'" }
                    @{ Yaml = 'analyticRules: [./rules/r1.yaml, ./rules/gone.yaml]'; Left = 2; Warning = "No files matched './rules/gone.yaml'" }
                    @{ Yaml = "analyticRules: [./rules/r1.yaml]`nhuntingQueries: [./gone]"; Left = 1; Warning = "in 'huntingQueries'" }
                    @{ Yaml = "analyticRules: [./empty]`nx-note: [a]"; Left = 0; Warning = $null }
                    @{ Yaml = 'owner: SOC'; Left = 0; Warning = "Unknown manifest setting 'owner'" }
                )
                foreach ($case in $cases) {
                    $client = New-DroverMockClient -WorkspaceName 'ws-manifest'; $state = Join-Path $Dir "$([Guid]::NewGuid().ToString('N')).json"
                    $deploy = { param([string]$Yaml, [bool]$Prune) [System.IO.File]::WriteAllText($path, "name: t`n$Yaml`n"); $b = Load-DroverBundleFromManifest $path; [void](Invoke-DroverDeployBundle -Bundle $b -Client $client -StatePath $state -Prune $Prune); $b }
                    [void](& $deploy 'analyticRules: [./rules]' $false)
                    $bundle = & $deploy $case.Yaml $true
                    $client.AnalyticRules.Count | Should -Be $case.Left -Because $case.Yaml
                    if ($case.Warning) { "$($bundle.LoadWarnings)" | Should -Match ([regex]::Escape($case.Warning)) } else { @($bundle.LoadWarnings).Count | Should -Be 0 }
                    # What was kept is still tracked, so it can be pruned once the manifest is right
                    [void](& $deploy 'analyticRules: [./empty]' $true)
                    $client.AnalyticRules.Count | Should -Be 0 -Because $case.Yaml
                }
            }
            finally { Remove-Item -LiteralPath $Dir -Recurse -Force }
        }
    }

    It 'Reports overlay settings and rule values that would otherwise be ignored' {
        InModuleScope Drover -Parameters @{ File = (Join-Path ([System.IO.Path]::GetTempPath()) "drover-ov-$([Guid]::NewGuid().ToString('N')).yaml") } {
            param($File)
            try {
                $load = { param([string]$Yaml) [System.IO.File]::WriteAllText($File, $Yaml); $w = [System.Collections.Generic.List[string]]::new(); [void](Load-DroverOverlayFiles -Paths @($File) -Warnings $w); $w -join '|' }
                & $load "rules:`n  R:`n    serverity: Low`n" | Should -Match "unknown setting 'serverity' for 'R' was ignored"
                & $load "rule:`n  R:`n    severity: Low`n" | Should -Match "unknown setting 'rule' was ignored"
                & $load "apiVersion: x`nrules:`n  R:`n    Enabled: off`n    severity: info`n    triggerOperator: lt`n    reason: t`n" | Should -BeNullOrEmpty
                { & $load "rules:`n  R:`n    severity: Lowish`n" } | Should -Throw "*severity' has invalid value 'Lowish'*"
                { & $load "rules:`n  R:`n    enabled: nope`n" } | Should -Throw "*invalid boolean value 'nope'*"
                { & $load "rules:`n  R:`n    triggerThreshold: many`n" } | Should -Throw "*invalid integer value 'many'*"
                { & $load "rules:`n  R: Low`n" } | Should -Throw "*overlay 'R' must be a set of*"

                $rule = { param([string]$Line) [System.IO.File]::WriteAllText($File, "id: a`nname: R`nkind: Scheduled`nquery: T`nqueryFrequency: 1h`nqueryPeriod: 1h`n$Line`n"); $r = Load-DroverAnalyticRulesFromFile -FilePath $File; $r[0] }
                (& $rule 'triggerThreshold: 7').TriggerThreshold | Should -Be 7
                { & $rule 'triggerThreshold: many' } | Should -Throw "*invalid integer value 'many'*"
                { & $rule 'entityMappings: Account' } | Should -Throw '*DR-AR-025*'
                # Validation can see this one, so the bundle still loads and every problem is listed
                (& $rule 'kind: Schedulled').Kind | Should -Be 'Schedulled'
            }
            finally { Remove-Item -LiteralPath $File -Force }
        }
    }

    It 'Changes only what was edited in the portal when absorbing drift' {
        InModuleScope Drover -Parameters @{ Dir = (New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) "drover-absorb-$([Guid]::NewGuid().ToString('N'))")).FullName } {
            param($Dir)
            try {
                $original = @(
                    '# Owner: SOC team', 'id: 11111111-1111-4111-8111-111111111111', 'name: Vendor rule', 'version: 1.2.3', 'kind: Scheduled', 'severity: High   # agreed with the vendor',
                    'requiredDataConnectors:', '- connectorId: AzureAD', '  dataTypes: [SigninLogs]', 'queryFrequency: 1h', 'queryPeriod: 1h', 'triggerOperator: gt', 'triggerThreshold: 0',
                    'tactics:', '- InitialAccess', 'relevantTechniques: [T1078]', 'tags: [Solorigate]', '', '# The query is reviewed every quarter',
                    'query: |', '  SigninLogs', '  # not a comment, part of the query', '  | take 1', 'metadata:', '  author:', '    name: Contoso', '') -join "`r`n"
                $path = Join-Path $Dir 'r.yaml'; $manifest = Join-Path $Dir 'drover.yaml'
                [System.IO.File]::WriteAllText($path, $original)
                [System.IO.File]::WriteAllText((Join-Path $Dir 'tuning.yaml'), "rules:`n  Vendor rule:`n    severity: Low`n    triggerThreshold: 5`n    queryAppend: '| where A == 1'`n")
                [System.IO.File]::WriteAllText($manifest, "name: t`nanalyticRules: [./r.yaml]`noverlays: [./tuning.yaml]`n")
                $client = New-DroverMockClient -WorkspaceName 'ws-absorb'
                [void](Invoke-DroverDeployBundle -Bundle (Load-DroverBundleFromManifest $manifest) -Client $client)

                $live = $client.AnalyticRules[0]
                $live.DisplayName = 'Vendor rule (tuned)'; $live.QueryFrequency = 'PT30M'; $live.Tactics = @('Persistence', 'InitialAccess')
                $report = Invoke-DroverDriftDetect -Bundle (Load-DroverBundleFromManifest $manifest) -Client $client -Absorb $true
                $report.Items[0].AbsorbedTo | Should -Be $path
                "$($report.Warnings)" | Should -Match "overlay key 'Vendor rule' no longer matches"
                $expected = $original.Replace('name: Vendor rule', 'name: Vendor rule (tuned)').Replace('queryFrequency: 1h', 'queryFrequency: PT30M').Replace("tactics:`r`n- InitialAccess", "tactics:`r`n  - Persistence`r`n  - InitialAccess")
                [System.IO.File]::ReadAllText($path) | Should -BeExactly $expected

                # The overlay sets the severity, so a portal change to it is reported and the file is left alone
                [System.IO.File]::WriteAllText((Join-Path $Dir 'tuning.yaml'), "rules:`n  11111111-1111-4111-8111-111111111111:`n    severity: Low`n    triggerThreshold: 5`n    queryAppend: '| where A == 1'`n")
                $live.Severity = 'Informational'
                $report = Invoke-DroverDriftDetect -Bundle (Load-DroverBundleFromManifest $manifest) -Client $client -Absorb $true
                $report.Items[0].AbsorbedTo | Should -BeNullOrEmpty
                "$($report.Warnings)" | Should -Match 'not absorbed: severity, because an overlay sets it'
                [System.IO.File]::ReadAllText($path) | Should -BeExactly $expected

                # A layout that cannot be edited by line is written again, and that is said
                Edit-DroverYamlFields -Text '{ id: a, severity: High }' -Edits @(@{ Keys = @('severity'); Value = 'Low' }) | Should -BeNullOrEmpty
                Edit-DroverYamlFields -Text "techniques: [T1]`nrelevantTechniques: [T2]`nz: 1`n" -Edits @(@{ Keys = @('techniques', 'relevantTechniques'); Value = @('T3') }) | Should -BeExactly "techniques:`n  - T3`nz: 1`n"
            }
            finally { Remove-Item -LiteralPath $Dir -Recurse -Force }
        }
    }

    It 'Never overwrites Sigma, YARA, JSON, multi-rule or unreadable sources during drift absorb' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "drover-absorb-$([Guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            InModuleScope Drover -Parameters @{ Dir = $dir } {
                param($Dir)
                $sources = [ordered]@{
                    'sigma.yml'    = "title: S`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    Image: a.exe`n  condition: sel`n"
                    'rule.yar'     = 'rule Y { strings: $a = "needle" condition: $a }'
                    'rule.json'    = '{ "resources": [] }'
                    'multi.yaml'   = "id: r1`nname: One`n---`nid: r2`nname: Two`n"
                    'broken.yaml'  = "id: r1`nname: `"unterminated`n"
                    'native.yaml'  = "id: r1`nname: Native`ndescription: |`n  Heading`n  ---`n  Body`nquery: SecurityEvent | take 1`n"
                }
                foreach ($name in $sources.Keys) {
                    $file = Join-Path $Dir $name
                    [System.IO.File]::WriteAllText($file, $sources[$name])
                    $mock = New-DroverMockClient -WorkspaceName 'ws-absorb'
                    $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'r1' -DisplayName 'One' -Severity 'High' -Query 'SecurityEvent | take 99'))
                    $bundle = [PSCustomObject]@{
                        Name = 'b'
                        AnalyticRules = @((New-DroverAnalyticRuleObject -Id 'r1' -DisplayName 'One' -Severity 'Low' -Query 'SecurityEvent | take 1' -SourcePath $file))
                        HuntingQueries = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); ExchangeBlockedDomains = @()
                        Overlays = $null; LoadWarnings = @()
                    }
                    $report = Invoke-DroverDriftDetect -Bundle $bundle -Client $mock -Absorb $true
                    $skipped = @($report.Warnings | Where-Object { $_ -like '*skipped absorb*' }).Count
                    $after = [System.IO.File]::ReadAllText($file)
                    if ($name -eq 'native.yaml') {
                        $skipped | Should -Be 0 -Because 'an indented --- inside a block scalar is not a second document'
                        $after | Should -Match 'take 99'
                    }
                    else {
                        $skipped | Should -Be 1 -Because "$name must be reported"
                        $after | Should -BeExactly $sources[$name] -Because "$name must be left alone"
                    }
                }
                $shared = Join-Path $Dir 'native.yaml'
                $two = @([PSCustomObject]@{ SourcePath = $shared }, [PSCustomObject]@{ SourcePath = $shared })
                (Get-DroverAbsorbBlocker -Path $shared -BundleRules $two) | Should -Be 'holds several rules'
            }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'Turns Sigma rules into the same detections as the CLI' {
        $sources = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/sigma-log-sources.json') -Raw | ConvertFrom-Json
        $rules = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/sigma-rules.json') -Raw | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Sources = $sources; Rules = $rules } {
            param($Sources, $Rules)
            $convert = { param([string]$Yaml, [string]$Profile) $r = Convert-DroverSigmaYaml -YamlText $Yaml -Profile $Profile; $r[0] }
            foreach ($c in $Sources) {
                $fields = @($c.fields.PSObject.Properties | ForEach-Object { @{ Sigma = $_.Name; Column = $_.Value } }) + @{ Sigma = 'Unmapped'; Column = 'Unmapped' }
                foreach ($key in $c.logsources) {
                    $parts = $key.Split('/')
                    $source = if ($parts.Count -eq 1) { "  category: $key`n" } else { "  product: $($parts[0])`n  category: $($parts[1])`n" }
                    $selection = (0..($fields.Count - 1) | ForEach-Object { "    '$($fields[$_].Sigma)': v$_`n" }) -join ''
                    $rule = & $convert "title: T`nlogsource:`n${source}detection:`n  sel:`n$selection  condition: sel`n" $c.profile
                    $lines = @($rule.Query.Split("`n") | Where-Object { -not $_.StartsWith('//') })
                    $why = "$($c.profile) $key"
                    $lines[0] | Should -BeExactly $c.table -Because $why
                    $(if ($lines.Count -gt 2) { $lines[1] }) | Should -BeExactly $(if ($c.filter) { "| where $($c.filter)" }) -Because $why
                    for ($i = 0; $i -lt $fields.Count; $i++) { $lines[-1].Contains("$($fields[$i].Column) =~ 'v$i'") | Should -BeTrue -Because "$why $($fields[$i].Sigma)" }
                    @($rule.EntityMappings | ForEach-Object { "$($_.entityType):$($_.fieldMappings[0].identifier)=$($_.fieldMappings[0].columnName)" }) -join ',' | Should -BeExactly ($c.entities -join ',') -Because $why
                    @($rule.Warnings | Where-Object { $_ -like '*did not match a built-in mapping*' }).Count | Should -Be $(if (Get-DroverDictValue $c @('fallback')) { 1 } else { 0 }) -Because $why
                }
            }
            foreach ($c in $Rules) {
                $rule = & $convert $c.yaml 'DefenderXDR'
                $where = @($rule.Query.Split("`n"))[-1]
                $expected = [string](Get-DroverDictValue $c @('where') '')
                if ($expected) { $where | Should -BeExactly "| where $expected" -Because $c.name }
                foreach ($part in (Get-DroverDictList $c @('contains'))) { $where.Contains($part) | Should -BeTrue -Because "$($c.name): $where" }
                if (Get-DroverDictValue $c @('tactics')) {
                    $rule.Tactics -join ',' | Should -BeExactly ($c.tactics -join ',')
                    $rule.Techniques -join ',' | Should -BeExactly ($c.techniques -join ',')
                    $rule.SubTechniques -join ',' | Should -BeExactly ($c.subTechniques -join ',')
                }
                $warning = [string](Get-DroverDictValue $c @('warning') '')
                if ($warning) { "$($rule.Warnings)" | Should -Match ([regex]::Escape($warning)) -Because $c.name } else { @($rule.Warnings).Count | Should -Be 0 -Because $c.name }
            }
        }
    }

    It 'Compiles Sigma values and conditions to the same KQL semantics as the C# converter' {
        InModuleScope Drover {
            $where = {
                param([string]$Detection)
                $rule = @(Convert-DroverSigmaYaml -Profile 'DefenderXDR' -YamlText "title: T`nlogsource:`n  product: windows`n  category: process_creation`ndetection:`n$Detection`n")[0]
                ($rule.Query -split "`n")[-1] -replace '^\| where ', ''
            }
            $field = { param([string]$Spec) & $where "  sel:`n    $Spec`n  condition: sel" }

            # Values
            (& $field 'ParentImage: null') | Should -BeExactly 'isempty(InitiatingProcessFolderPath)'
            (& $field 'ProcessId: 443') | Should -BeExactly 'ProcessId == 443'
            (& $field "CommandLine: '007'") | Should -BeExactly "ProcessCommandLine =~ '007'"
            (& $field 'ProcessId|gte: 100') | Should -BeExactly 'ProcessId >= 100'
            (& $field 'CommandLine|exists: true') | Should -BeExactly 'isnotempty(ProcessCommandLine)'
            (& $field 'CommandLine|exists: false') | Should -BeExactly 'isempty(ProcessCommandLine)'
            (& $field "'Some-Field': x") | Should -BeExactly "['Some-Field'] =~ 'x'"

            # Wildcards
            (& $field "Image: '*\cmd.exe'") | Should -BeExactly "FolderPath endswith @'\cmd.exe'"
            (& $field "CommandLine: 'net*'") | Should -BeExactly "ProcessCommandLine startswith 'net'"
            (& $field "CommandLine: 'a*b?c'") | Should -BeExactly "ProcessCommandLine matches regex '(?i)^a.*b.c`$'"
            (& $field "CommandLine|contains: 'a*b'") | Should -BeExactly "ProcessCommandLine matches regex '(?i)a.*b'"
            (& $field "CommandLine|startswith: 'a*b'") | Should -BeExactly "ProcessCommandLine matches regex '(?i)^a.*b'"
            (& $field "CommandLine|contains: '*foo*'") | Should -BeExactly "ProcessCommandLine contains 'foo'"
            (& $field "CommandLine|contains: 'a\*b'") | Should -BeExactly "ProcessCommandLine contains 'a*b'"

            # Windash expands a switch anywhere in the value
            $dash = & $field "CommandLine|windash|contains: ' -enc '"
            $dash | Should -Match "contains ' -enc '"
            $dash | Should -Match "contains ' /enc '"

            # Keywords search every column
            (& $where "  kw:`n    - foo`n    - bar`n  condition: kw") | Should -BeExactly "(* has 'foo' or * has 'bar')"
            (& $where "  kw:`n    '|all':`n      - foo`n      - bar`n  condition: kw") | Should -BeExactly "(* has 'foo' and * has 'bar')"

            # Conditions
            $sels = "  sel_a:`n    Image: a`n  sel_b:`n    Image: b`n  sel_c:`n    Image: c`n  filter:`n    User: u`n"
            (& $where "${sels}  condition: all of sel_* and not filter") | Should -BeExactly "(FolderPath =~ 'a' and FolderPath =~ 'b' and FolderPath =~ 'c') and not(AccountName =~ 'u')"
            (& $where "${sels}  condition: 2 of sel_*") | Should -Match '>= 2\)$'
            (& $where "${sels}  condition: sel_a AND (sel_b OR sel_c)") | Should -BeExactly "FolderPath =~ 'a' and (FolderPath =~ 'b' or FolderPath =~ 'c')"
            (& $where "${sels}  condition: not sel_a and not sel_b") | Should -BeExactly "not(FolderPath =~ 'a') and not(FolderPath =~ 'b')"

            # Fail closed
            { & $where "  sel:`n    Image: a`n  condition: sel and missing" } | Should -Throw "*unknown selection 'missing'*"
            { & $where "  sel:`n    Image: a`n  condition: sel | count() by User > 5" } | Should -Throw '*aggregation*drover convert sigma*'
            { & $where "${sels}  condition: 9 of sel_*" } | Should -Throw '*needs 9 matches*'
            { & $where "${sels}  condition: sel_a sel_b" } | Should -Throw "*missing 'and' or 'or'*"
            { & $where "  sel:`n  condition: sel" } | Should -Throw '*empty selection would match every event*'
            { & $where "  kw:`n    - '*'`n  condition: kw" } | Should -Throw '*empty keyword would match every event*'
            { & $field 'ProcessId|gt: abc' } | Should -Throw '*non-numeric value*'
            { & $field 'CommandLine|neq: x' } | Should -Throw '*Unsupported Sigma modifier*'
        }
    }

    It 'Keeps empty and single-item inline YAML lists as lists through to automation rule conditions' {
        InModuleScope Drover {
            $doc = ConvertFrom-DroverYaml "none: []`none: [x]`ntwo: [x, y]`nblock:`n  - x`nnested: [[x]]`nmulti: [`n  x`n]`nscalar: x`nnothing: null`nitems:`n  - [z]`n"
            foreach ($key in 'none', 'one', 'two', 'block', 'nested', 'multi') {
                ($doc[$key] -is [array]) | Should -BeTrue -Because "'$key' is a list"
            }
            $doc['none'].Count | Should -Be 0
            $doc['one'].Count | Should -Be 1
            ($doc['nested'][0] -is [array]) | Should -BeTrue
            ($doc['items'][0] -is [array]) | Should -BeTrue
            $doc['scalar'] | Should -BeExactly 'x'
            $doc['nothing'] | Should -BeNullOrEmpty

            $file = Join-Path ([System.IO.Path]::GetTempPath()) "drover-auto-$([Guid]::NewGuid().ToString('N')).yaml"
            try {
                [System.IO.File]::WriteAllText($file, "name: Auto`norder: 1`ntriggersOn: Incidents`ntriggersWhen: Created`nconditions:`n  - conditionType: Property`n    conditionProperties:`n      propertyName: IncidentSeverity`n      operator: Equals`n      propertyValues: [High]`nactions:`n  - order: 1`n    actionType: ModifyProperties`n    actionConfiguration:`n      severity: Low`n")
                $rule = Load-DroverAutomationRuleFromFile $file
                $rule.Conditions.Count | Should -Be 1
                (ConvertTo-Json -InputObject @($rule.Conditions) -Depth 10 -Compress) | Should -Match '"propertyValues":\["High"\]'
            }
            finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }

            { Convert-DroverSigmaYaml -YamlText "title: E`nlogsource:`n  category: process_creation`ndetection:`n  sel:`n    CommandLine: []`n  condition: sel`n" } | Should -Throw '*empty value list*'
        }
    }

    It 'Builds ARM automation rule payloads from short-form YAML and passes full ARM shapes through' {
        InModuleScope Drover -Parameters @{ Examples = $script:ExamplesDir } {
            param($Examples)
            $rule = Load-DroverAutomationRuleFromFile (Join-Path $Examples 'automation-rules/tag-sigma-high.yaml')
            $json = ConvertTo-DroverAutomationRulePayload $rule | ConvertTo-Json -Depth 20 -Compress
            $json | Should -Match ([Regex]::Escape('{"conditionType":"Property","conditionProperties":{"propertyName":"IncidentSeverity","operator":"Equals","propertyValues":["High"]}}'))
            $json | Should -Match ([Regex]::Escape('"actionConfiguration":{"labels":[{"labelName":"sigma-sourced","labelType":"User"},{"labelName":"priority-triage","labelType":"User"}]}'))
            $json | Should -Match ([Regex]::Escape('"actionConfiguration":{"title":"Validate process tree and host isolation readiness"'))
            $json | Should -Not -Match 'taskTitle'
            $json | Should -Not -Match 'expirationTimeUtc'

            $arm = [PSCustomObject]@{
                DisplayName = 'Arm'; Order = 2; Enabled = $true; TriggersOn = 'Incidents'; TriggersWhen = 'Updated'; ExpirationTimeUtc = '2027-01-31T10:00:00+10:00'
                Conditions = @(
                    @{ conditionType = 'PropertyArray'; conditionProperties = @{ arrayType = 'CustomDetails' } }
                    @{ rawJson = '{"conditionType":"Boolean","conditionProperties":{"operator":"And"}}' }
                    @{ conditionType = 'PropertyChanged'; propertyName = 'IncidentStatus'; changeType = 'ChangedTo'; operator = 'Equals'; propertyValues = 'Closed' }
                )
                Actions = @(
                    @{ order = 2; actionType = 'RunPlaybook'; logicAppResourceId = '/subscriptions/s/x' }
                    @{ order = 1; actionType = 'ModifyProperties'; actionConfiguration = @{ severity = 'Low' } }
                )
            }
            $body = (ConvertTo-DroverAutomationRulePayload $arm).properties
            $body.triggeringLogic.expirationTimeUtc | Should -Match '^2027-01-31T00:00:00'
            $body.triggeringLogic.conditions[0].conditionProperties.arrayType | Should -Be 'CustomDetails'
            $body.triggeringLogic.conditions[1].conditionType | Should -Be 'Boolean'
            $body.triggeringLogic.conditions[2].conditionProperties.changeType | Should -Be 'ChangedTo'
            @($body.triggeringLogic.conditions[2].conditionProperties.propertyValues) | Should -Be @('Closed')
            @($body.actions | ForEach-Object { $_.order }) | Should -Be @(1, 2)
            $body.actions[0].actionConfiguration.severity | Should -Be 'Low'
            $body.actions[1].actionConfiguration.logicAppResourceId | Should -Be '/subscriptions/s/x'
        }
    }

    It 'Reports every documented pre-deploy validation code from native PowerShell' {
        InModuleScope Drover {
            $codes = {
                param([hashtable]$With)
                $base = @{ DisplayName = 'R'; Query = 'SecurityEvent | take 1'; Tactics = @('Execution'); Techniques = @('T1059.001') }
                foreach ($k in $With.Keys) { $base[$k] = $With[$k] }
                $rep = New-DroverValidationReport
                Invoke-DroverValidateAnalyticRule -Rule (New-DroverAnalyticRuleObject @base) -Report $rep
                @($rep.Issues | ForEach-Object { $_.Code } | Sort-Object -Unique) -join ','
            }
            $map = { param($Type, [string[]]$Ids) @{ entityType = $Type; fieldMappings = @($Ids | ForEach-Object { @{ identifier = $_; columnName = 'C' } }) } }
            $group = { param([hashtable]$G) @{ createIncident = $true; groupingConfiguration = $G } }

            (& $codes @{}) | Should -BeExactly ''
            (& $codes @{ EntityMappings = @(1..11 | ForEach-Object { & $map 'IP' @('Address') }) }) | Should -BeExactly 'DR-AR-015'
            (& $codes @{ EntityMappings = @(& $map 'Hosts' @('HostName')) }) | Should -BeExactly 'DR-AR-016'
            (& $codes @{ EntityMappings = @(@{ entityType = 'IP'; fieldMappings = @() }) }) | Should -BeExactly 'DR-AR-017'
            (& $codes @{ EntityMappings = @(& $map 'IP' @('Addr')) }) | Should -BeExactly 'DR-AR-027'
            $many = @{}; 1..21 | ForEach-Object { $many["k$_"] = 'C' }
            (& $codes @{ CustomDetails = $many }) | Should -BeExactly 'DR-AR-018'
            (& $codes @{ CustomDetails = @{ 'bad key' = 'C' } }) | Should -BeExactly 'DR-AR-028'
            (& $codes @{ CustomDetails = @{ ok = '' } }) | Should -BeExactly 'DR-AR-028'
            foreach ($bad in 'T10', 'T9999') { (& $codes @{ Techniques = @($bad) }) | Should -BeExactly 'DR-AR-019' }
            (& $codes @{ Tactics = @('Impact') }) | Should -BeExactly 'DR-AR-019'
            (& $codes @{ Tactics = @() }) | Should -BeExactly 'DR-AR-019'
            (& $codes @{ Description = 'd' * 5001 }) | Should -BeExactly 'DR-AR-022'
            (& $codes @{ AlertDetailsOverride = @{ alertDisplayNameFormat = 'n' * 257 } }) | Should -BeExactly 'DR-AR-022'
            (& $codes @{ EventGroupingAggregationKind = 'Nope' }) | Should -BeExactly 'DR-AR-024'
            (& $codes @{ IncidentConfiguration = (& $group @{ enabled = $true; lookbackDuration = 'P8D'; matchingMethod = 'AllEntities' }) }) | Should -BeExactly 'DR-AR-029'
            (& $codes @{ IncidentConfiguration = (& $group @{ enabled = $true; lookbackDuration = 'PT5H'; matchingMethod = 'Selected' }) }) | Should -BeExactly 'DR-AR-029'
            (& $codes @{ IncidentConfiguration = (& $group @{ enabled = $true; lookbackDuration = '5h'; matchingMethod = 'Selected'; groupByEntities = @('Host') }) }) | Should -BeExactly ''

            $auto = {
                param([object[]]$Actions, [string]$On = 'Incidents')
                $rep = New-DroverValidationReport
                Invoke-DroverValidateAutomationRule -Report $rep -Rule ([PSCustomObject]@{ DisplayName = 'A'; Order = 1; TriggersOn = $On; TriggersWhen = 'Created'; Conditions = @(); Actions = $Actions })
                @($rep.Issues | ForEach-Object { $_.Code } | Sort-Object -Unique) -join ','
            }
            (& $auto @(@{ order = 1; actionType = 'ModifyProperties'; labels = @('x') })) | Should -BeExactly ''
            (& $auto @(@{ order = 1; actionType = 'ModifyProperties'; actionConfiguration = @{ owner = @{ objectId = 'o' } } })) | Should -BeExactly ''
            (& $auto @(@{ order = 1; actionType = 'ModifyProperties' })) | Should -BeExactly 'DR-AU-007'
            (& $auto @(@{ order = 1; actionType = 'Explode' })) | Should -BeExactly 'DR-AU-005'
            (& $auto @(@{ order = 1; actionType = 'RunPlaybook'; logicAppResourceId = 'my-app' })) | Should -BeExactly 'DR-AU-005'
            (& $auto @(@{ order = 1; actionType = 'AddIncidentTask' })) | Should -BeExactly 'DR-AU-006'
            (& $auto @(@{ order = 1; actionType = 'AddIncidentTask'; actionConfiguration = @{ title = 'T' } }) 'Alerts') | Should -BeExactly 'DR-AU-006'

            $wl = {
                param([hashtable]$With)
                $base = @{ Alias = 'Vip'; DisplayName = 'Vip'; ItemsSearchKey = 'K'; Items = @([ordered]@{ K = '1' }); DefaultDuration = 'P14D'; RawCsvContent = "K`n1" }
                foreach ($k in $With.Keys) { $base[$k] = $With[$k] }
                $rep = New-DroverValidationReport
                Invoke-DroverValidateWatchlist -Watchlist ([PSCustomObject]$base) -Report $rep
                @($rep.Issues | ForEach-Object { $_.Code } | Sort-Object -Unique) -join ','
            }
            (& $wl @{}) | Should -BeExactly ''
            (& $wl @{ DefaultDuration = 'soon' }) | Should -BeExactly 'DR-WL-008'
            (& $wl @{ DisplayName = 'n' * 256 }) | Should -BeExactly 'DR-WL-009'
            (& $wl @{ RawCsvContent = 'x' * 3800001 }) | Should -BeExactly 'DR-WL-009'

            $ti = New-DroverValidationReport
            $old = [DateTimeOffset]::UtcNow.AddDays(-10)
            $ind = @{ Name = 'i'; Pattern = "[ipv4-addr:value = '203.0.113.7']"; Confidence = 50; ValidFrom = $old; ValidUntil = $old.AddDays(1) }
            Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]$ind) -Report $ti
            $ind['Revoked'] = $true
            Invoke-DroverValidateThreatIntel -Indicator ([PSCustomObject]$ind) -Report $ti
            @($ti.Issues | ForEach-Object { $_.Code }) | Should -Be @('DR-TI-007')
        }
    }

    It 'Falls back to the file name for unnamed content and keeps watchlist durations' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "drover-names-$([Guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            InModuleScope Drover -Parameters @{ Dir = $dir } {
                param($Dir)
                $auto = Join-Path $Dir 'close-noise.yaml'
                [System.IO.File]::WriteAllText($auto, "order: 1`nexpirationTimeUtc: '2027-01-31T00:00:00Z'`nactions:`n  - order: 1`n    actionType: ModifyProperties`n    status: Closed`n")
                $rule = Load-DroverAutomationRuleFromFile $auto
                $rule.DisplayName | Should -BeExactly 'close-noise'
                (ConvertTo-DroverAutomationRulePayload $rule).properties.triggeringLogic.expirationTimeUtc | Should -Match '^2027-01-31T00:00:00'

                $csv = Join-Path $Dir 'vip.csv'
                [System.IO.File]::WriteAllText($csv, "K`n1`n")
                (Load-DroverWatchlistFromFile -Config @{ alias = 'Vip'; itemsSearchKey = 'K'; defaultDuration = '30d' } -ResolvedPath $csv).DefaultDuration | Should -BeExactly 'P30D'
                (Load-DroverWatchlistFromFile -Config @{ alias = 'Vip'; itemsSearchKey = 'K' } -ResolvedPath $csv).DefaultDuration | Should -BeExactly 'P14D'
            }
            $source = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'module/Drover/Private/04-Loaders.ps1') -Raw
            $source | Should -Not -Match "\) \[System\.IO\.Path\]::" -Because 'an unparenthesised call is passed as literal text'
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'Detects and deploys a change to any analytic rule setting without inventing drift' {
        InModuleScope Drover {
            $base = @{
                Id = '11111111-1111-4111-8111-111111111111'; DisplayName = 'R'; Severity = 'High'; Query = 'SecurityEvent | take 1'
                Tactics = @('Execution', 'Persistence'); Techniques = @('T1059', 'T1053'); SubTechniques = @('T1059.001')
                EntityMappings = @(@{ entityType = 'Host'; fieldMappings = @(@{ identifier = 'HostName'; columnName = 'Computer' }) }, @{ entityType = 'IP'; fieldMappings = @(@{ identifier = 'Address'; columnName = 'Ip' }) })
                CustomDetails = @{ User = 'Account' }
                AlertDetailsOverride = @{ alertDisplayNameFormat = 'Alert {{Computer}}' }
                IncidentConfiguration = @{ createIncident = $true; groupingConfiguration = @{ enabled = $true; lookbackDuration = 'PT5H'; matchingMethod = 'Selected'; groupByEntities = @('Host', 'IP') } }
            }
            $make = { param([hashtable]$With = @{}) $a = $base.Clone(); foreach ($k in $With.Keys) { $a[$k] = $With[$k] }; New-DroverAnalyticRuleObject @a }
            # What Sentinel returns for a rule: the body we sent, with lists reordered and extra empty fields echoed back
            $asLive = {
                param($Rule)
                $props = ConvertFrom-DroverJson ((Build-DroverAnalyticRulePayload $Rule).properties | ConvertTo-Json -Depth 20)
                if ($props['tactics']) { [Array]::Reverse($props['tactics']) }
                if ($props['entityMappings']) { $props['entityMappings'] = @($props['entityMappings'][1], $props['entityMappings'][0]) }
                if ($props['alertDetailsOverride']) { $props['alertDetailsOverride']['alertDynamicProperties'] = @(); $props['alertDetailsOverride']['alertTacticsColumnName'] = $null }
                $props['lastModifiedUtc'] = '2027-01-01T00:00:00Z'
                ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = $Rule.Id; kind = $Rule.Kind; properties = $props }
            }
            $live = & $asLive (& $make)
            $same = Compare-DroverAnalyticRule -Current $live -Desired (& $make)
            $same.Operation | Should -Be 'Unchanged' -Because $same.Reason

            $edits = [ordered]@{
                suppressionEnabled    = @{ SuppressionEnabled = $true }
                suppressionDuration   = @{ SuppressionDuration = 'PT1H' }
                eventGroupingSettings = @{ EventGroupingAggregationKind = 'AlertPerResult' }
                tactics               = @{ Tactics = @('Execution') }
                techniques            = @{ Techniques = @('T1059') }
                subTechniques         = @{ SubTechniques = @('T1059.003') }
                entityMappings        = @{ EntityMappings = @(@{ entityType = 'Host'; fieldMappings = @(@{ identifier = 'HostName'; columnName = 'DeviceName' }) }) }
                customDetails         = @{ CustomDetails = @{ User = 'TargetAccount' } }
                alertDetailsOverride  = @{ AlertDetailsOverride = @{ alertDisplayNameFormat = 'Other' } }
                incidentConfiguration = @{ IncidentConfiguration = @{ createIncident = 'false' } }
            }
            foreach ($field in $edits.Keys) {
                $diff = Compare-DroverAnalyticRule -Current $live -Desired (& $make $edits[$field])
                $diff.Operation | Should -Be 'Update' -Because "$field changed"
                @($diff.Changes | ForEach-Object { $_.Field }) | Should -Be @($field)
            }

            # An edit to entity mappings alone used to be skipped as "In sync"
            $mock = New-DroverMockClient -WorkspaceName 'ws-diff'
            $mock.AnalyticRules.Add($live)
            $bundle = [PSCustomObject]@{
                Name = 'b'; AnalyticRules = @(& $make $edits['entityMappings'])
                HuntingQueries = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @(); Watchlists = @(); AutomationRules = @(); Workbooks = @(); Parsers = @(); ExchangeBlockedDomains = @()
                Overlays = $null; LoadWarnings = @()
            }
            (Invoke-DroverDeployBundle -Bundle $bundle -Client $mock).Results[0].Action | Should -Be 'Upserted'
            (Invoke-DroverDeployBundle -Bundle $bundle -Client $mock).Results[0].Action | Should -Be 'Skipped'

            # Sub-techniques bring their parent, and quoted booleans mean what they say
            $sub = (Build-DroverAnalyticRulePayload (& $make @{ Techniques = @(); SubTechniques = @('t1110.003') })).properties
            @($sub.techniques) | Should -Be @('T1110')
            @($sub.subTechniques) | Should -Be @('T1110.003')
            (Build-DroverAnalyticRulePayload (& $make $edits['incidentConfiguration'])).properties.incidentConfiguration.createIncident | Should -BeFalse
        }
    }

    It 'Compares hunts, parsers, automation rules, workbooks and watchlist rows by content' {
        InModuleScope Drover -Parameters @{ Examples = $script:ExamplesDir } {
            param($Examples)
            $hunt = [PSCustomObject]@{ Id = 'h1'; DisplayName = 'Hunt'; Description = 'D'; Query = 'T'; Tactics = @('Execution'); Techniques = @('T1059.001'); SourcePath = $null }
            $parser = [PSCustomObject]@{ Id = 'p1'; DisplayName = 'P'; FunctionAlias = 'fP'; FunctionParameters = 'a:string'; Category = 'Parsers'; Description = 'D'; Query = 'T'; SourcePath = $null }
            $auto = Load-DroverAutomationRuleFromFile (Join-Path $Examples 'automation-rules/tag-sigma-high.yaml')
            $auto.Id = 'a1'
            $book = [PSCustomObject]@{ Id = 'w1'; DisplayName = 'W'; Category = 'sentinel'; SerializedData = '{"version":"Notebook/1.0","items":[1,2]}'; Tags = @{}; SourcePath = $null }
            $list = [PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'Vip'; ItemsSearchKey = 'K'; Items = @([ordered]@{ K = '1'; V = 'a' }, [ordered]@{ K = '2'; V = 'b' }); SourcePath = $null }

            $body = ConvertFrom-DroverJson ((ConvertTo-DroverAutomationRulePayload $auto).properties | ConvertTo-Json -Depth 20)
            foreach ($act in $body['actions']) { foreach ($l in @($act['actionConfiguration']['labels'])) { if ($l) { $l['labelType'] = 'AutoAssigned' } } }
            $huntTags = Get-DroverSavedSearchTags (Build-DroverHuntingQueryPayload $hunt).properties.tags
            $huntTags.Description | Should -Be 'D'
            $huntTags.Techniques | Should -Be @('T1059')

            $mock = New-DroverMockClient -WorkspaceName 'ws-content'
            $mock.HuntingQueries.Add([PSCustomObject]@{ Id = 'h1'; DisplayName = 'Hunt'; Description = $huntTags.Description; Query = 'T'; Tactics = $huntTags.Tactics; Techniques = $huntTags.Techniques })
            $mock.Parsers.Add($parser.PSObject.Copy())
            $mock.AutomationRules.Add([PSCustomObject]@{ Id = 'a1'; DisplayName = $body['displayName']; Order = $body['order']; Enabled = $true; TriggersOn = 'Incidents'; TriggersWhen = 'Created'; Conditions = $body['triggeringLogic']['conditions']; Actions = $body['actions'] })
            $mock.Workbooks.Add([PSCustomObject]@{ Id = 'w1'; DisplayName = 'W'; Category = 'sentinel'; SerializedData = "{ `"items`": [1, 2],`n `"version`": `"Notebook/1.0`" }"; Tags = @{} })
            $mock.Watchlists.Add([PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'Vip'; Description = ''; ItemsSearchKey = 'K'; Labels = @() })
            $mock.WatchlistItems['Vip'] = @(@{ V = 'b'; K = '2' }, @{ V = 'a'; K = '1'; _DroverId = 'x' })

            $bundle = [PSCustomObject]@{
                Name = 'b'; AnalyticRules = @(); HuntingQueries = @($hunt); Parsers = @($parser); AutomationRules = @($auto); Workbooks = @($book); Watchlists = @($list)
                ThreatIntelIndicators = @(); ContentHubSolutions = @(); ExchangeBlockedDomains = @(); Overlays = $null; LoadWarnings = @()
            }
            $drift = Invoke-DroverDriftDetect -Bundle $bundle -Client $mock
            (@($drift.Items | ForEach-Object { "$($_.ResourceType): $($_.Detail)" }) -join '; ') | Should -BeExactly ''
            $drift.InSyncCount | Should -Be 5

            $hunt.Description = 'New'; $parser.FunctionParameters = 'b:string'; $auto.Order = 11
            $book.SerializedData = '{"version":"Notebook/1.0","items":[2,1]}'; $list.Items[1]['V'] = 'c'
            $details = @{}
            foreach ($item in (Invoke-DroverDriftDetect -Bundle $bundle -Client $mock).Items) { $details[$item.ResourceType] = $item.Detail }
            $details['HuntingQuery'] | Should -BeExactly 'Changed: tags'
            $details['KqlParser'] | Should -BeExactly 'Changed: functionParameters'
            $details['AutomationRule'] | Should -BeExactly 'Changed: order'
            $details['Workbook'] | Should -BeExactly 'Changed: serializedData'
            $details['Watchlist'] | Should -BeLike 'Watchlist items differ: 1 row(s) in the repo but not live, 1 live*'
        }
    }

    Context 'Upgrading a workspace deployed by an earlier PowerShell release' {
        BeforeAll {
            # Old: names written by the released 0.3.0 module. New: names the C# CLI gives the same content. Neither is computed here.
            $script:UpgradeIds = [ordered]@{
                Rule   = @{ Type = 'AnalyticRule';   Old = 'bdfd76a0-bd9e-5f1b-8aff-62ee4e8f6844'; New = '16c80b86-9a30-52e5-9b56-21a91f177177' }
                Slug   = @{ Type = 'AnalyticRule';   Old = 'my-rule';                              New = '9a99753f-23a5-5d01-ae47-1b451cc3944b' }
                Hunt   = @{ Type = 'HuntingQuery';   Old = 'b920e026-a255-51e3-bd14-98e054085676'; New = 'drover-hunt-45a73825b09f5f58861e6f1dc1f6df49' }
                Parser = @{ Type = 'KqlParser';      Old = '66aac477-5b3d-5160-a806-f0b41cab47f5'; New = 'drover-parser-66aac4775b3d5160a806f0b41cab47f5' }
                Auto   = @{ Type = 'AutomationRule'; Old = '8d57cd95-55d1-5700-b077-bb17afb6e946'; New = 'c91cd999-e9dc-54b0-b211-b5741987db6e' }
            }
            $script:NewUpgradeBundle = {
                InModuleScope Drover {
                    [PSCustomObject]@{
                        Name = 'upgrade'
                        AnalyticRules = @(
                            (New-DroverAnalyticRuleObject -DisplayName 'Upgrade Rule' -Severity 'High' -Query 'SecurityEvent | take 1')
                            (New-DroverAnalyticRuleObject -Id 'my-rule' -DisplayName 'Slug Rule' -Severity 'High' -Query 'SecurityEvent | take 1')
                            (New-DroverAnalyticRuleObject -Id '11111111-AAAA-4111-8111-111111111111' -DisplayName 'Guid Rule' -Severity 'High' -Query 'SecurityEvent | take 1')
                        )
                        HuntingQueries = @([PSCustomObject]@{ Id = ''; DisplayName = 'Upgrade Hunt'; Description = ''; Query = 'SecurityEvent | take 1'; Tactics = @(); Techniques = @(); SourcePath = $null })
                        Parsers = @([PSCustomObject]@{ Id = ''; DisplayName = 'Upgrade Parser'; FunctionAlias = 'fUpgrade'; FunctionParameters = ''; Category = 'Parsers'; Description = ''; Query = 'SecurityEvent'; SourcePath = $null })
                        AutomationRules = @([PSCustomObject]@{ Id = ''; DisplayName = 'Upgrade Auto'; Order = 1; Enabled = $true; TriggersOn = 'Incidents'; TriggersWhen = 'Created'; Conditions = @(); Actions = @(@{ order = 1; actionType = 'ModifyProperties'; severity = 'Low' }); SourcePath = $null })
                        Workbooks = @([PSCustomObject]@{ Id = ''; DisplayName = 'Upgrade Book'; Category = 'sentinel'; Version = 'Notebook/1.0'; SerializedData = '{"items":[]}'; Tags = @{}; SourcePath = $null })
                        Watchlists = @(); ThreatIntelIndicators = @(); ContentHubSolutions = @(); ExchangeBlockedDomains = @(); Overlays = $null; LoadWarnings = @()
                    }
                }
            }
            # A workspace holding the upgrade bundle under the given generation of names
            $script:NewUpgradeWorkspace = {
                param([string]$Generation, [string]$Name = 'ws-upgrade')
                $content = & $script:NewUpgradeBundle
                $client = New-DroverMockClient -WorkspaceName $Name
                $ids = $script:UpgradeIds
                $content.AnalyticRules[0].Id = $ids.Rule[$Generation]; $content.AnalyticRules[1].Id = $ids.Slug[$Generation]
                $content.HuntingQueries[0].Id = $ids.Hunt[$Generation]; $content.Parsers[0].Id = $ids.Parser[$Generation]
                $content.AutomationRules[0].Id = $ids.Auto[$Generation]; $content.Workbooks[0].Id = 'e56eb50e-6c7a-5180-bcbc-e1082f12f617'
                foreach ($r in $content.AnalyticRules) { $client.AnalyticRules.Add($r) }
                $client.HuntingQueries.Add($content.HuntingQueries[0]); $client.Parsers.Add($content.Parsers[0])
                $client.AutomationRules.Add($content.AutomationRules[0]); $client.Workbooks.Add($content.Workbooks[0])
                $client
            }
            $script:CountLive = { param($c) $c.AnalyticRules.Count + $c.HuntingQueries.Count + $c.Parsers.Count + $c.AutomationRules.Count + $c.Workbooks.Count }
        }

        It 'Gives new content the same IDs as the C# CLI' {
            $client = New-DroverMockClient -WorkspaceName 'ws-fresh'
            InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); C = $client } { param($B, $C) [void](Invoke-DroverDeployBundle -Bundle $B -Client $C) }
            $ids = $script:UpgradeIds
            @($client.AnalyticRules | ForEach-Object { $_.Id }) | Should -Be @($ids.Rule.New, $ids.Slug.New, '11111111-aaaa-4111-8111-111111111111')
            $client.HuntingQueries[0].Id | Should -Be $ids.Hunt.New
            $client.Parsers[0].Id | Should -Be $ids.Parser.New
            $client.AutomationRules[0].Id | Should -Be $ids.Auto.New
            $client.Workbooks[0].Id | Should -Be 'e56eb50e-6c7a-5180-bcbc-e1082f12f617'
        }

        It 'Finds content under its old IDs and sees it as in sync, for <_> names' -ForEach 'Old', 'New' {
            $client = & $script:NewUpgradeWorkspace $_
            $plan = InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); C = $client } { param($B, $C) Build-DroverDeploymentPlan -Bundle $B -Client $C }
            @($plan.Items | Where-Object Operation -ne 'Unchanged').Count | Should -Be 0 -Because (@($plan.Items | ForEach-Object { "$($_.DisplayName): $($_.Operation) $($_.Reason)" }) -join '; ')
            $generation = $_
            foreach ($entry in $script:UpgradeIds.Values) { @($plan.Items | ForEach-Object { $_.ResourceId }) | Should -Contain $entry[$generation] }
        }

        It 'Updates old content in place through a bundle deploy, forced or changed' {
            $client = & $script:NewUpgradeWorkspace 'Old'
            $before = & $script:CountLive $client
            $bundle = & $script:NewUpgradeBundle
            $bundle.AnalyticRules[0].Query = 'SecurityEvent | take 2'
            $summary = InModuleScope Drover -Parameters @{ B = $bundle; C = $client } { param($B, $C) Invoke-DroverDeployBundle -Bundle $B -Client $C -Force $true }
            $summary.FailedCount | Should -Be 0
            (& $script:CountLive $client) | Should -Be $before
            @($client.AnalyticRules | ForEach-Object { $_.Id }) | Should -Contain $script:UpgradeIds.Rule.Old
            ($client.AnalyticRules | Where-Object Id -eq $script:UpgradeIds.Rule.Old).Query | Should -Be 'SecurityEvent | take 2'
        }

        It 'Updates old content in place from a reviewed plan and from single-item writes' {
            $client = & $script:NewUpgradeWorkspace 'Old'
            $before = & $script:CountLive $client
            InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); Fresh = (& $script:NewUpgradeBundle); C = $client } {
                param($B, $Fresh, $C)
                $offline = Build-DroverDeploymentPlan -Bundle $B -Client $null
                [void](Invoke-DroverDeployBundle -Bundle $B -Client $C -ReviewedPlan $offline)
                Invoke-DroverClient -Client $C -Action 'UpsertAnalyticRule' -Payload @{ Rule = $Fresh.AnalyticRules[0] }
                Invoke-DroverClient -Client $C -Action 'UpsertAnalyticRule' -Payload @{ Rule = $Fresh.AnalyticRules[1] }
                Invoke-DroverClient -Client $C -Action 'UpsertHuntingQuery' -Payload @{ Hunt = $Fresh.HuntingQueries[0] }
                Invoke-DroverClient -Client $C -Action 'UpsertParser' -Payload @{ Parser = $Fresh.Parsers[0] }
                Invoke-DroverClient -Client $C -Action 'UpsertAutomationRule' -Payload @{ Rule = $Fresh.AutomationRules[0] }
            }
            (& $script:CountLive $client) | Should -Be $before
        }

        It 'Updates old content in place through Import-DroverAnalyticRule and honours -SkipExistingEnabled' {
            $file = Join-Path ([System.IO.Path]::GetTempPath()) "drover-upgrade-$([Guid]::NewGuid().ToString('N')).yaml"
            [System.IO.File]::WriteAllText($file, "name: Upgrade Rule`nseverity: High`nquery: SecurityEvent | take 3`n")
            $client = & $script:NewUpgradeWorkspace 'Old'
            try {
                Set-DroverTestClient -Client $client
                (Import-DroverAnalyticRule -Path $file -SkipExistingEnabled).Action | Should -Be 'Skipped'
                $result = Import-DroverAnalyticRule -Path $file
                $result.ResourceId | Should -Be $script:UpgradeIds.Rule.Old
                $client.AnalyticRules.Count | Should -Be 3
                ($client.AnalyticRules | Where-Object Id -eq $script:UpgradeIds.Rule.Old).Query | Should -Match 'take 3'
            }
            finally { Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue }
        }

        It 'Never prunes bundle content that old state tracks under old IDs, but still prunes real orphans' {
            $client = & $script:NewUpgradeWorkspace 'Old'
            $state = Join-Path ([System.IO.Path]::GetTempPath()) "drover-upgrade-$([Guid]::NewGuid().ToString('N')).json"
            $tracked = @($script:UpgradeIds.Values | ForEach-Object { @{ ResourceType = $_.Type; ResourceId = $_.Old; DisplayName = 'x' } }) + @{ ResourceType = 'AnalyticRule'; ResourceId = 'gone-rule'; DisplayName = 'Gone' }
            [System.IO.File]::WriteAllText($state, (@{ WorkspaceKey = "$($client.Target.SubscriptionId)/$($client.Target.ResourceGroupName)/$($client.Target.WorkspaceName)"; Resources = $tracked } | ConvertTo-Json -Depth 5))
            try {
                InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); C = $client; S = $state } {
                    param($B, $C, $S)
                    $C.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'gone-rule' -DisplayName 'Gone' -Query 'T'))
                    foreach ($target in $C, $null) {
                        $plan = Build-DroverDeploymentPlan -Bundle $B -Client $target -State (Load-DroverState $S) -IncludeOrphans $true
                        @($plan.Items | Where-Object Operation -eq 'Delete' | ForEach-Object { $_.ResourceId }) | Should -Be @('gone-rule')
                    }
                    [void](Invoke-DroverDeployBundle -Bundle $B -Client $C -StatePath $S -Prune $true)
                }
                @($client.WriteCalls | Where-Object { $_ -like 'Delete*' }) | Should -Be @('DeleteAnalyticRule:gone-rule')
                @(([System.IO.File]::ReadAllText($state) | ConvertFrom-Json).Resources | ForEach-Object { $_.ResourceId }) | Should -Contain $script:UpgradeIds.Rule.Old
            }
            finally { Remove-Item -LiteralPath $state -ErrorAction SilentlyContinue }
        }

        It 'Manages the new copy and warns, without deleting, when both generations are live' {
            $client = & $script:NewUpgradeWorkspace 'Old'
            foreach ($r in (& $script:NewUpgradeWorkspace 'New').AnalyticRules) { if ($r.DisplayName -eq 'Upgrade Rule') { $client.AnalyticRules.Add($r) } }
            $state = @{ Resources = @(@{ ResourceType = 'AnalyticRule'; ResourceId = $script:UpgradeIds.Rule.Old; DisplayName = 'Upgrade Rule' }) }
            $plan = InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); C = $client; S = $state } { param($B, $C, $S) Build-DroverDeploymentPlan -Bundle $B -Client $C -State ([PSCustomObject]$S) -IncludeOrphans $true }
            ($plan.Items | Where-Object DisplayName -eq 'Upgrade Rule').ResourceId | Should -Be $script:UpgradeIds.Rule.New
            @($plan.Items | Where-Object Operation -eq 'Delete').Count | Should -Be 0
            $issue = @($plan.Validation.Issues | Where-Object Code -eq 'DR-ID-001')
            $issue.Count | Should -Be 1
            $issue[0].Message | Should -Match $script:UpgradeIds.Rule.Old
        }

        It 'Resolves IDs separately for each workspace and keeps the marker out of files' {
            $old = & $script:NewUpgradeWorkspace 'Old' 'ws-old'
            $fresh = New-DroverMockClient -WorkspaceName 'ws-fresh'
            InModuleScope Drover -Parameters @{ B = (& $script:NewUpgradeBundle); Old = $old; Fresh = $fresh } {
                param($B, $Old, $Fresh)
                [void](Build-DroverDeploymentPlan -Bundle $B -Client $Old)
                Resolve-DroverRuleId $B.AnalyticRules[0] | Should -Be 'bdfd76a0-bd9e-5f1b-8aff-62ee4e8f6844'
                [void](Resolve-DroverUpsertId $Fresh $B.AnalyticRules[0] 'AnalyticRule')
                Resolve-DroverRuleId $B.AnalyticRules[0] | Should -Be '16c80b86-9a30-52e5-9b56-21a91f177177'
                (ConvertTo-DroverYaml $B.AnalyticRules[0]) | Should -Not -Match '(?i)deployedAs'
                (Get-DroverRuleKeys $B.AnalyticRules[0]) | Should -Contain 'bdfd76a0-bd9e-5f1b-8aff-62ee4e8f6844' -Because 'overlays and skip lists may still use old IDs'
            }
        }
    }

    It 'Parses threat feeds without losing labels, offsets, STIX fields or wrapped MISP events' {
        InModuleScope Drover {
            $stix = '{"type":"bundle","objects":[{"type":"indicator","id":"indicator--11111111-1111-4111-8111-111111111111","name":"A","pattern":"[ipv4-addr:value = ''203.0.113.40'']","valid_from":"2026-12-01T10:00:00+10:00","created":"2026-11-01T00:00:00Z","labels":["x","y"],"indicator_types":["anomalous-activity"],"object_marking_refs":["marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed","marking-definition--99999999-9999-4999-8999-999999999999"]},{"type":"indicator","id":"indicator--22222222-2222-4222-8222-222222222222","pattern":"alert tcp any any","pattern_type":"snort"}]}'
            $parsed = Parse-DroverThreatIntel -Content $stix -Format 'Stix' -Labels @('feed')
            $body = (Build-DroverThreatIntelUploadPayload -Indicators $parsed).stixobjects
            (ConvertTo-Json -InputObject $body[0].labels -Compress) | Should -BeExactly '["x","y","feed"]'
            $body[0].valid_from | Should -Match '^2026-12-01T00:00:00'
            $body[0].created | Should -Match '^2026-11-01T00:00:00'
            @($body[0].indicator_types) | Should -Be @('anomalous-activity')
            foreach ($ref in '5e57c739-391a-4eb3-b6be-7d15ca92d5ed', '99999999-9999-4999-8999-999999999999') { $body[0].object_marking_refs | Should -Contain "marking-definition--$ref" }
            $body[1].pattern_type | Should -Be 'snort'
            (ConvertTo-Json -InputObject (Build-DroverThreatIntelUploadPayload -Indicators @([PSCustomObject]@{ Pattern = "[ipv4-addr:value = '203.0.113.1']"; Labels = @() })).stixobjects[0].labels -Compress) | Should -BeExactly '[]'

            $event = '{"Event":{"info":"E","Attribute":[{"type":"domain|ip","value":"d.example|203.0.113.52","to_ids":true},{"type":"text","value":"free text","to_ids":true}],"Object":[{"Attribute":[{"type":"ip-dst|port","value":"203.0.113.51|443"}]}]}}'
            foreach ($wrapped in $event, "{`"response`":[$event]}", "[$event]") {
                $misp = Parse-DroverThreatIntel -Content $wrapped -Format 'Misp'
                @($misp | ForEach-Object { $_.RawValue } | Sort-Object) | Should -Be @('203.0.113.51', '203.0.113.52', 'd.example') -Because $wrapped
                $misp[0].Name | Should -Be 'E: d.example'
                $misp[0].Labels | Should -Contain 'misp'
            }

            foreach ($csv in "indicator;type`n203.0.113.20;ipv4", "203.0.113.30`nfoo.example") {
                { Parse-DroverThreatIntel -Content $csv -Format 'Csv' } | Should -Throw '*no indicator column*'
            }
            (Parse-DroverThreatIntel -Content "ip,notes`n203.0.113.8,seen" -Format 'Csv')[0].Description | Should -Be 'seen'

            $notes = [System.Collections.Generic.List[string]]::new()
            $txt = Parse-DroverThreatIntel -Content "203.0.113.7:8080`n[2001:db8::2]:443`nnot an indicator`n999.1.1.1" -Format 'Txt' -Warnings $notes
            @($txt | ForEach-Object { $_.RawValue }) | Should -Be @('203.0.113.7', '2001:db8::2')
            $notes.Count | Should -Be 1
            $notes[0] | Should -Match 'Skipped 2 .*: line 3, 4\.$'
            $notes[0] | Should -Not -Match 'not an indicator'
        }
    }

    Context 'Restoring a workspace backup' {
        BeforeAll {
            $script:NewBackupSource = {
                $src = New-DroverMockClient -WorkspaceName 'ws-source'
                $src.AnalyticRules.Add((New-DroverAnalyticRule -Id '44444444-4444-4444-8444-444444444444' -DisplayName 'Restored Rule' -Severity 'High' -Query "workspace('$($src.Target.WorkspaceResourcePath)').SigninLogs | take 1"))
                $src.Watchlists.Add([PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'VIP list'; ItemsSearchKey = 'User' })
                $src.WatchlistItems['Vip'] = @([ordered]@{ User = 'a@example.com'; Since = '2026-12-01T10:00:00+10:00'; Note = 'Has "quotes", commas' }, [ordered]@{ User = 'b@example.com'; Since = '2026-12-02'; Note = '' })
                $src.RawResources['savedSearches'] = [System.Collections.Generic.List[object]]@(@{ name = 'hunt-1'; etag = 'W/"old"'; properties = @{ category = 'Hunting Queries'; displayName = 'Hunt'; query = 'T' } })
                $src.RawResources['workbooks'] = [System.Collections.Generic.List[object]]@(@{ name = 'book-1'; location = 'westus'; properties = @{ displayName = 'Book'; serializedData = '{}' } })
                $src
            }
        }

        It 'Brings back watchlist rows, rewrites workspace IDs and makes saved searches replaceable' {
            InModuleScope Drover -Parameters @{ Src = (& $script:NewBackupSource); Dst = (New-DroverMockClient -WorkspaceName 'ws-target') } {
                param($Src, $Dst)
                $backup = Invoke-DroverBackupCreate -Client $Src
                $backup.Manifest.ApiVersion | Should -Be 'drover-backup/v1'
                $results = Invoke-DroverBackupRestore -ZipBytes $backup.ZipBytes -Client $Dst
                @($results | Where-Object { -not $_.Succeeded }).Count | Should -Be 0 -Because (@($results | ForEach-Object { $_.Message }) -join '; ')

                $rows = @($Dst.WatchlistItems['Vip'])
                $rows.Count | Should -Be 2
                $rows[0]['Note'] | Should -BeExactly 'Has "quotes", commas'
                if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $rows[0]['Since'] | Should -BeExactly '2026-12-01T10:00:00+10:00' }
                $Dst.Watchlists[0].RawCsvContent | Should -Match '"Has ""quotes"", commas"'

                $Dst.RawResources['alertRules'][0]['properties']['query'] | Should -Match ([Regex]::Escape($Dst.Target.WorkspaceResourcePath))
                $Dst.RawResources['alertRules'][0]['properties']['query'] | Should -Not -Match 'ws-source'
                $Dst.RawResources['savedSearches'][0]['etag'] | Should -Be '*'
                $Dst.RawResources['workbooks'][0]['name'] | Should -Not -Be 'book-1' -Because 'workbook names are unique per resource group'
                $Dst.RawResources['workbooks'][0]['location'] | Should -Be 'australiaeast'

                $again = Invoke-DroverBackupRestore -ZipBytes $backup.ZipBytes -Client $Dst
                @($again | Where-Object Action -ne 'Skipped').Count | Should -Be 0
            }
        }

        It 'Restores nothing it cannot check, and carries on after a failure' {
            InModuleScope Drover -Parameters @{ Src = (& $script:NewBackupSource); Dst = (New-DroverMockClient -WorkspaceName 'ws-target') } {
                param($Src, $Dst)
                $zip = (Invoke-DroverBackupCreate -Client $Src).ZipBytes
                $script:RealClient = ${function:Invoke-DroverClient}
                Mock Invoke-DroverClient { & $script:RealClient @PesterBoundParameters }
                Mock Invoke-DroverClient { throw 'Forbidden' } -ParameterFilter { $Action -eq 'ListRawResources' -and $Payload.Kind -eq 'alertRules' }
                Mock Invoke-DroverClient { throw 'Rejected' } -ParameterFilter { $Action -eq 'PutRawResource' -and $Payload.Kind -eq 'savedSearches' }
                $results = Invoke-DroverBackupRestore -ZipBytes $zip -Client $Dst
                ($results | Where-Object ResourceType -eq 'alertRules').Action | Should -Be 'Failed'
                $Dst.RawResources.ContainsKey('alertRules') | Should -BeFalse -Because 'existing rules could not be listed, so none may be overwritten'
                ($results | Where-Object ResourceType -eq 'savedSearches').Message | Should -Match 'Rejected'
                ($results | Where-Object ResourceType -eq 'workbooks').Action | Should -Be 'Restored'
                { Invoke-DroverBackupRestore -ZipBytes $zip -Client $Dst -Kinds @('alertRulez') } | Should -Throw '*Unknown resource kind*'

                # Rules could not be read at backup time either: restoring that backup says so, and a short watchlist is noticed
                Mock Invoke-DroverClient { throw 'Denied' } -ParameterFilter { $Action -eq 'ListRawResources' -and $Payload.Kind -eq 'contentPackages' }
                $gapZip = (Invoke-DroverBackupCreate -Client $Src).ZipBytes
                $other = New-DroverMockClient -WorkspaceName 'ws-other'
                $other.Watchlists.Add([PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'VIP list'; ItemsSearchKey = 'User' })
                $other.WatchlistItems['Vip'] = @([ordered]@{ User = 'a@example.com' })
                $gapped = Invoke-DroverBackupRestore -ZipBytes $gapZip -Client $other
                ($gapped | Where-Object ResourceType -eq 'alertRules').Message | Should -Match 'nothing to restore.*Forbidden'
                ($gapped | Where-Object ResourceType -eq 'contentPackages').Message | Should -Match 'nothing to restore.*Denied'
                ($gapped | Where-Object ResourceType -eq 'watchlists').Message | Should -Match 'exists with 1 row\(s\), and the backup has 2'
            }
        }

        It 'Fails a watchlist whose rows were not backed up, and reads backups written by the CLI' {
            InModuleScope Drover -Parameters @{ Src = (& $script:NewBackupSource); Dst = (New-DroverMockClient -WorkspaceName 'ws-target') } {
                param($Src, $Dst)
                # The CLI writes the same archive with a camelCase manifest
                $rebuild = {
                    param([byte[]]$Zip, [string]$Without)
                    $files = [ordered]@{}
                    $in = [System.IO.Compression.ZipArchive]::new([System.IO.MemoryStream]::new($Zip))
                    foreach ($e in $in.Entries) { $r = [System.IO.StreamReader]::new($e.Open()); $files[$e.FullName] = $r.ReadToEnd(); $r.Dispose() }
                    $m = ConvertFrom-DroverJson $files['backup.json']
                    $files.Remove('backup.json')
                    if ($Without) { foreach ($k in @($files.Keys | Where-Object { $_ -like $Without })) { $files.Remove($k); $m['Files'].Remove($k) } }
                    $manifest = [ordered]@{ apiVersion = 'drover-backup/v1'; subscriptionId = $m['SubscriptionId']; resourceGroupName = $m['ResourceGroupName']; workspaceName = $m['WorkspaceName']; files = $m['Files'] }
                    $files['backup.json'] = $manifest | ConvertTo-Json -Depth 10
                    $ms = [System.IO.MemoryStream]::new()
                    $out = [System.IO.Compression.ZipArchive]::new($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
                    foreach ($k in $files.Keys) { $w = $out.CreateEntry($k).Open(); $b = [System.Text.Encoding]::UTF8.GetBytes($files[$k]); $w.Write($b, 0, $b.Length); $w.Dispose() }
                    $out.Dispose()
                    , $ms.ToArray()
                }
                $zip = (Invoke-DroverBackupCreate -Client $Src).ZipBytes
                $results = Invoke-DroverBackupRestore -ZipBytes (& $rebuild $zip '') -Client $Dst
                @($results | Where-Object Action -eq 'Restored').Count | Should -Be 4

                $empty = New-DroverMockClient -WorkspaceName 'ws-empty'
                $partial = Invoke-DroverBackupRestore -ZipBytes (& $rebuild $zip 'raw/watchlistItems/*') -Client $empty -Kinds @('watchlists')
                $partial[0].Action | Should -Be 'Failed'
                $partial[0].Message | Should -Match 'no rows for watchlist'
                $empty.Watchlists.Count | Should -Be 0
            }
        }
    }

    It 'Honours list type, expiry, notes and removals in Exchange block files' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "drover-exch-$([Guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $csv = Join-Path $dir 'feed.csv'
            [System.IO.File]::WriteAllText($csv, @(
                'type,value,valid_until,notes,action,listType'
                'domain,phish.example,2099-01-01T00:00:00Z,Campaign A,,'
                'domain,forever.example,,,,'
                'url,https://sharepoint.example/evil,,,,'
                'ip,203.0.113.9,,,,'
                'domain,old.example,2020-01-01T00:00:00Z,,,'
                'domain,cleared.example,,,,'
                'domain,cleared.example,,,unblock,'
                'url,https://bad.example/x,,,,Url'
            ) -join "`n")
            $bare = Join-Path $dir 'bare.csv'
            [System.IO.File]::WriteAllText($bare, "first.example,From mail team`nsecond.example`n")
            $text = Join-Path $dir 'list.txt'
            [System.IO.File]::WriteAllText($text, "keep.example # note`ngone.example`n-gone.example`n")

            InModuleScope Drover -Parameters @{ Csv = $csv; Bare = $bare; Text = $text } {
                param($Csv, $Bare, $Text)
                $script:ExchangeCalls = [System.Collections.Generic.List[object]]::new()
                Mock Invoke-DroverExchangeCmdlet {
                    if ($Parameters.Entries -contains 'second.example') { throw 'Entry already exists' }
                    $script:ExchangeCalls.Add($Parameters)
                }
                $notices = $null
                $results = @(Import-DroverExchangeBlockedDomain -Path $Csv -ErrorAction SilentlyContinue -WarningVariable notices 3>$null)
                $sent = @{}
                foreach ($call in $script:ExchangeCalls) { foreach ($e in $call.Entries) { $sent[$e] = $call } }
                @($sent.Keys | Sort-Object) | Should -Be @('forever.example', 'https://bad.example/x', 'phish.example')
                $sent['phish.example'].ExpirationDate | Should -Be '2099-01-01T00:00:00Z'
                $sent['phish.example'].ContainsKey('NoExpiration') | Should -BeFalse
                $sent['phish.example'].Notes | Should -Be 'Campaign A'
                $sent['forever.example'].NoExpiration | Should -BeTrue
                $sent['https://bad.example/x'].ListType | Should -Be 'Url'
                $results.Count | Should -Be 3
                ($notices -join "`n") | Should -Match 'marked for removal were not blocked: cleared\.example'
                ($notices -join "`n") | Should -Match 'expired entry/entries were not blocked: old\.example'

                $script:ExchangeCalls.Clear()
                $bareResults = @(Import-DroverExchangeBlockedDomain -Path $Bare -ErrorAction SilentlyContinue)
                $script:ExchangeCalls[0].Entries | Should -Be @('first.example')
                $script:ExchangeCalls[0].Notes | Should -Be 'From mail team'
                ($bareResults | Where-Object DisplayName -eq 'second.example').Action | Should -Be 'Failed'

                $script:ExchangeCalls.Clear()
                [void]@(Import-DroverExchangeBlockedDomain -Path $Text)
                @($script:ExchangeCalls | ForEach-Object { $_.Entries }) | Should -Be @('keep.example')
            }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'Reports overlay keys that match nothing or clash, and applies createIncident and appends safely' {
        InModuleScope Drover {
            $rule = New-DroverAnalyticRuleObject -Id '55555555-5555-4555-8555-555555555555' -DisplayName 'Tuned' -Query "SecurityEvent | where A == 'x;//y'; // vendor note"
            $map = [ordered]@{
                '55555555-5555-4555-8555-555555555555' = @{ createIncident = $false; queryAppend = '| where B != 1' }
                'Tuned' = @{ severity = 'Low' }
                'Tunde' = @{ enabled = $false }
            }
            $results = Invoke-DroverApplyOverlays -Rules @($rule) -OverlayMap $map
            $rule.Query | Should -BeExactly "SecurityEvent | where A == 'x;//y'`n| where B != 1"
            (Build-DroverAnalyticRulePayload $rule).properties.incidentConfiguration.createIncident | Should -BeFalse
            $rule.Severity | Should -Be 'Medium'
            ($results | Where-Object OverlayKey -eq 'Tuned').Problem | Should -Match 'conflicts with overlay key'
            ($results | Where-Object OverlayKey -eq 'Tunde').Problem | Should -Match 'matches no rule'

            # Applying the same overlay again must change nothing
            $before = $rule.Query
            [void](Invoke-DroverApplyOverlays -Rules @($rule) -OverlayMap $map)
            $rule.Query | Should -BeExactly $before

            # A vendor query that already ends with the exclusion still gets its approved replacement
            $vendor = "T | take 1`n| where B != 1"
            $merged = Merge-DroverOverlayQuery -VendorQuery $vendor -Overlay @{ replaceQuery = 'T | take 2'; whenQuerySha256 = (Get-DroverQueryFingerprint $vendor); queryAppend = '| where B != 1' }
            $merged.Query | Should -BeExactly "T | take 2`n| where B != 1"
        }
    }

    It 'Reads YAML in brackets, and JSON, the same way as the CLI' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/flow-yaml.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            foreach ($c in $Shared) { ConvertFrom-DroverYaml $c.yaml | ConvertTo-Json -Depth 8 -Compress | Should -BeExactly ($c.value | ConvertTo-Json -Depth 8 -Compress) }
            Resolve-DroverArmValue -Value "[concat(replace('a-b', '-', ','), 'c,d', toLower('E'))]" -Parameters @{} -Variables @{} -Depth 0 | Should -BeExactly 'a,bc,de'
        }
    }

    It 'Tunes rules with overlays the same way as the CLI' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/overlays.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = "$TestDrive" } {
            param($Shared, $Dir)
            $file = Join-Path $Dir 'shared-overlay.yaml'
            # JSON is YAML too, so each case goes through the real overlay file reader
            $read = { param($Overlay) [System.IO.File]::WriteAllText($file, ('{"rules": {"Tuned": ' + ($Overlay | ConvertTo-Json -Depth 5 -Compress) + '}}')); Load-DroverOverlayFiles @($file) }
            foreach ($c in $Shared.queries) {
                $o = (& $read $c.overlay)['Tuned']
                $m = Merge-DroverOverlayQuery -VendorQuery $c.vendor -Overlay $o
                $m.Query | Should -BeExactly $c.merged -Because $c.name
                if ($c.problem) { ([string]$m.Problem).StartsWith($c.problem) | Should -BeTrue -Because "$($c.name): $($m.Problem)" } else { $m.Problem | Should -BeNullOrEmpty -Because $c.name }
                (Merge-DroverOverlayQuery -VendorQuery $m.Query -Overlay $o).Query | Should -BeExactly $c.merged -Because "a second deployment changes nothing ($($c.name))"
                foreach ($live in $m.Query, "$($m.Query)`n;") {
                    $left = Remove-DroverOverlayFromQuery -LiveQuery $live -Overlay $o -VendorQuery $c.vendor
                    if ($null -eq $c.stripped) { $null -eq $left | Should -BeTrue -Because $c.name } else { $left | Should -BeExactly $c.stripped -Because $c.name }
                }
            }
            foreach ($c in $Shared.settings) {
                $rule = New-DroverAnalyticRuleObject -Id '1' -DisplayName 'Tuned' -Enabled $true -Query $(if ($c.PSObject.Properties['noQuery']) { '' } else { 'T' })
                $applied = @(Invoke-DroverApplyOverlays -Rules @($rule) -OverlayMap (& $read $c.overlay) | ForEach-Object { $_ })
                $applied.Count | Should -Be 1
                $applied[0].Changes -join ',' | Should -BeExactly $c.changes
                [string]$applied[0].Problem | Should -BeExactly $(if ($c.PSObject.Properties['problem']) { $c.problem } else { '' })
            }
        }
    }

    It 'Exports false-positive fixes that load back unchanged, and refuses an ID it does not know' {
        $out = Join-Path $TestDrive 'community.yaml'
        [void](Get-DroverFalsePositiveFix -ExportPath $out)
        $before = [System.IO.File]::ReadAllText($out)
        { Get-DroverFalsePositiveFix -Id 'entra-bypass-ca-benign-codes', 'typo' -ExportPath $out } | Should -Throw "*Unknown catalogue ID(s): typo*"
        [System.IO.File]::ReadAllText($out) | Should -BeExactly $before
        $before | Should -Match '# {3}3af9285d-bb98-4a35-ad29-5ea39ba0c628: .*https://github.com/Azure/Azure-Sentinel/issues/13815'
        InModuleScope Drover -Parameters @{ Out = $out } {
            param($Out)
            $map = Load-DroverOverlayFiles @($Out)
            $entries = Load-DroverFpCatalog
            $map.Count | Should -Be $entries.Count
            foreach ($e in $entries) {
                foreach ($k in $e.Overlay.Keys) { ([string]$map[$e.TemplateId][$k]).Trim() | Should -BeExactly ([string]$e.Overlay[$k]).Trim() }
                $map[$e.TemplateId]['reason'] | Should -Not -BeNullOrEmpty
            }
        }
    }

    It 'Replays rules on their own schedule and trigger when backtesting' {
        InModuleScope Drover {
            $now = [DateTimeOffset]'2027-01-10T00:00:00Z'
            $script:Seen = [System.Collections.Generic.List[object]]::new()
            $mock = New-DroverMockClient -WorkspaceName 'ws-replay'
            $mock.QueryHandler = {
                param($kql, $ts, $from, $to)
                if ($kql -like '*_DroverTable*') { return [PSCustomObject]@{ Rows = @(@{ _DroverTable = 'SecurityEvent' }) } }
                $script:Seen.Add(@{ Kql = $kql; From = $from; To = $to })
                if ($kql -like '*Broken*') { throw "Semantic error`nmore" }
                if ($kql -like '*Minutes*') { return [PSCustomObject]@{ Rows = @(@{ Minutes = 2; Rows = 10 }) } }
                # Six results in the window ending at midnight, none otherwise
                [PSCustomObject]@{ Rows = @(@{ Count = $(if ($to.UtcDateTime.Hour -eq 0) { 6 } else { 0 }) }) }
            }
            $make = { param([hashtable]$With) $a = @{ DisplayName = 'R'; Query = 'SecurityEvent | where TimeGenerated > ago(2h)'; QueryFrequency = 'PT6H'; QueryPeriod = 'PT12H'; TriggerThreshold = 5 }; foreach ($k in $With.Keys) { $a[$k] = $With[$k] }; New-DroverAnalyticRuleObject @a }
            $run = { param([hashtable]$With) $script:Seen.Clear(); @(Invoke-DroverBacktest -Client $mock -Rules @(& $make $With) -Days 2 -Now $now)[0] }

            $plain = & $run @{}
            $plain.Windows | Should -Be 8 -Because 'two days hold eight six-hour runs'
            $plain.Alerts | Should -Be 2
            $plain.AlertsPerDay | Should -Be 1
            $plain.Verdict | Should -Be 'ok'
            ($script:Seen[1].To - $script:Seen[1].From).TotalHours | Should -Be 12
            $script:Seen[1].To | Should -Be $now.AddHours(-6)
            $script:Seen[1].Kql | Should -Match ([Regex]::Escape('(datetime(2027-01-09T18:00:00.0000000Z) - (2h))'))

            (& $run @{ TriggerThreshold = 6 }).Alerts | Should -Be 0
            (& $run @{ TriggerThreshold = 6 }).Verdict | Should -Be 'ok' -Because 'a quiet rule is not a rule without data'
            (& $run @{ TriggerOperator = 'LessThan'; TriggerThreshold = 1 }).Alerts | Should -Be 6
            (& $run @{ EventGroupingAggregationKind = 'AlertPerResult' }).Alerts | Should -Be 12
            (& $run @{ Kind = 'NRT' }).AlertsPerDay | Should -Be 48
            $sampled = & $run @{ QueryFrequency = 'PT5M'; QueryPeriod = 'PT5M' }
            $sampled.Windows | Should -Be 48
            $sampled.Note | Should -Match 'Sampled 48 of 576'
            $broken = & $run @{ Query = 'SecurityEvent | where Broken' }
            $broken.Verdict | Should -Be 'error'
            $broken.Note | Should -BeExactly 'Semantic error'
            (& $run @{ Query = 'OtherTable | take 1' }).Verdict | Should -Be 'no-data'
            (& $run @{ Kind = 'Fusion' }).Verdict | Should -Be 'skipped'

            $pin = { param($q) Set-DroverQueryClock $q ([DateTimeOffset]'2027-01-01T00:00:00Z') }
            $t = 'datetime(2027-01-01T00:00:00.0000000Z)'
            (& $pin "T | where A > ago(1h) and B < now() // ago(5m)") | Should -BeExactly "T | where A > ($t - (1h)) and B < $t // ago(5m)"
            (& $pin "T | where C == 'ago(1h)' and startofday(ago(1d + (2h))) < now(-1d)") | Should -BeExactly "T | where C == 'ago(1h)' and startofday(($t - (1d + (2h)))) < ($t + (-1d))"
            (& $pin "let ago = (x:timespan) { now() - x }; T | where A > ago(1h) and my_ago(1h) > 0") | Should -BeExactly "let ago = (x:timespan) { $t - x }; T | where A > ago(1h) and my_ago(1h) > 0"
        }
    }

    It 'Estimates the same alert volume as the CLI' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/backtests.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            foreach ($p in $Shared.pins) { Get-DroverQueryBody (Set-DroverQueryClock $p.query ([DateTimeOffset]'2027-01-01T00:00:00Z')) | Should -BeExactly $p.pinned }
            foreach ($c in $Shared.cases) {
                $script:Replay = @{ Case = $c; Run = 0 }
                $mock = New-DroverMockClient -WorkspaceName 'ws-estimates'
                $mock.QueryHandler = {
                    param($kql)
                    if ($kql -like '*_DroverTable*') {
                        if ($null -eq $script:Replay.Case.data) { throw "No access`nMore detail" }
                        return [PSCustomObject]@{ Rows = @(@{ _DroverTable = $script:Replay.Case.data }) }
                    }
                    $counts = @($script:Replay.Case.counts)
                    $n = [int]$counts[$script:Replay.Run % $counts.Count]; $script:Replay.Run++
                    if ($kql -notlike '*Minutes*') { return [PSCustomObject]@{ Rows = @(@{ Count = $n }) } }
                    $kql | Should -Match ([Regex]::Escape('Single = sum(min_of(_n, 30))'))
                    [PSCustomObject]@{ Rows = @(@{ Minutes = [Math]::Min(1, $n); Rows = $n; Single = [Math]::Min(30, $n) }) }
                }
                $r = $c.rule
                $rule = New-DroverAnalyticRuleObject -Id '1' -DisplayName 'R' -Kind $r.kind -Query $r.query -QueryFrequency $r.queryFrequency -TriggerOperator $r.triggerOperator -TriggerThreshold $r.triggerThreshold -EventGroupingAggregationKind $r.grouping
                $rule.QueryPeriod = $r.queryPeriod
                $b = @(Invoke-DroverBacktest -Client $mock -Rules @($rule) -Days $c.days -Now ([DateTimeOffset]$Shared.now))[0]
                "$($b.Verdict) $($b.Windows) $($b.Alerts) $($b.Results) $($b.AlertsPerDay) $($b.HasData)" | Should -BeExactly $c.expected -Because $c.name
                [string]$b.Note | Should -BeExactly $c.note -Because $c.name
            }
        }
    }

    It 'Reports failing, silent, noisy, false-positive-heavy and blind rules' {
        InModuleScope Drover {
            $mock = New-DroverMockClient -WorkspaceName 'ws-health'
            $id = { param([int]$n) "0000000$n-0000-4000-8000-00000000000$n" }
            $n = 0
            foreach ($spec in @(
                @{ DisplayName = 'Healthy' }, @{ DisplayName = 'Failing' }, @{ DisplayName = 'Silent' }, @{ DisplayName = 'Noisy' },
                @{ DisplayName = 'Blind'; Query = 'OldTable' }, @{ DisplayName = 'Missing'; Query = 'GoneTable | join kind=inner (_GetWatchlist(''Gone'')) on X' },
                @{ DisplayName = 'AUTO DISABLED Rule'; Enabled = $false })) {
                $n++
                $a = @{ Id = (& $id $n); Query = 'SecurityEvent'; Enabled = $true }
                foreach ($k in $spec.Keys) { $a[$k] = $spec[$k] }
                $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject @a))
            }
            $mock.Tables.Add([PSCustomObject]@{ Name = 'SecurityEvent'; Plan = 'Analytics'; SubType = '' })
            $mock.Tables.Add([PSCustomObject]@{ Name = 'OldTable'; Plan = 'Analytics'; SubType = '' })
            $mock.QueryHandler = {
                param($kql, $ts)
                $rows = if ($kql -like 'SentinelHealth*') { @(@{ RuleId = '00000002-0000-4000-8000-000000000002'; Runs = 10; Failures = 3; LastFailure = '2027-01-01T00:00:00Z'; LastFailureReason = 'Bad KQL' }) }
                elseif ($kql -like 'SecurityAlert*') { @(1, 2, 5, 6 | ForEach-Object { @{ RuleId = "0000000$_-0000-4000-8000-00000000000$_"; Alerts = 1 } }) + @{ RuleId = '00000004-0000-4000-8000-000000000004'; Alerts = '900' } }
                elseif ($kql -like 'SecurityIncident*') { @(@{ RuleId = '00000004-0000-4000-8000-000000000004'; Closed = 10; FalsePositive = 9; TruePositive = 1 }) }
                else { @(@{ _DroverTable = 'SecurityEvent' }) }
                [PSCustomObject]@{ Rows = @($rows) }
            }
            $report = Invoke-DroverRuleHealth -Client $mock -Days 14
            $report.Warnings.Count | Should -Be 0
            $flags = @{}
            foreach ($r in $report.Rules) { $flags[$r.DisplayName] = @($r.Flags) -join ',' }
            $flags['Healthy'] | Should -BeExactly ''
            $flags['Failing'] | Should -BeExactly 'failing'
            $flags['Silent'] | Should -BeExactly 'never-fired'
            $flags['Noisy'] | Should -BeExactly 'noisy,high-false-positive'
            $flags['Blind'] | Should -BeExactly 'no-data'
            $flags['Missing'] | Should -BeExactly 'missing-table,missing-dependency'
            $flags['AUTO DISABLED Rule'] | Should -BeExactly 'auto-disabled'
            ($report.Rules | Where-Object DisplayName -eq 'Failing').LastFailureReason | Should -Be 'Bad KQL'
            ($report.Rules | Where-Object DisplayName -eq 'Noisy').FalsePositiveRate | Should -Be 0.9

            # An unavailable source is a warning, and must not make every rule look silent
            $mock.QueryHandler = { param($kql, $ts) if ($kql -like 'SecurityAlert*') { throw 'No access' }; [PSCustomObject]@{ Rows = @(@{ _DroverTable = 'SecurityEvent' }) } }
            $partial = Invoke-DroverRuleHealth -Client $mock -Days 14 -CheckDependencies $false
            @($partial.Rules | Where-Object { $_.Flags -contains 'never-fired' }).Count | Should -Be 0
            ($partial.Warnings -join ' ') | Should -Match 'SecurityAlert unavailable: No access'
        }
    }

    It 'Reports the same rule and log source health as the CLI, including when part of the workspace cannot be read' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/workspace-health.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            $script:Health = @{ Rows = $Shared.rows; Unreadable = @() }
            $mock = New-DroverMockClient -WorkspaceName 'ws-shared-health'
            foreach ($t in $Shared.tables) { $mock.Tables.Add([PSCustomObject]@{ Name = $t.name; Plan = $t.plan; SubType = ''; Columns = @($t.columns | ForEach-Object { [PSCustomObject]@{ Name = $_ } }) }) }
            foreach ($f in $Shared.functions) { $mock.Parsers.Add([PSCustomObject]@{ Id = $f.alias; FunctionAlias = $f.alias; Query = $f.query }) }
            foreach ($w in $Shared.watchlists) { $mock.Watchlists.Add([PSCustomObject]@{ Alias = $w }) }
            foreach ($r in $Shared.rules) { $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id $r.id -DisplayName $r.name -Kind $r.kind -Enabled $r.enabled -Query $r.query)) }
            $mock.QueryHandler = {
                param($kql)
                $table = if ($kql -match "^\['(\w+)'\]") { $Matches[1] } else { '' }
                $key = if ($table) { if ($kql -like '*LagP95*') { 'stats' } else { 'fill' } }
                       elseif ($kql -like '*_DroverTable*') { 'withData' } elseif ($kql -like 'SecurityAlert*') { 'alerts' } elseif ($kql -like 'SecurityIncident*') { 'incidents' }
                       elseif ($kql -like '*Data connector*') { 'connectors' } elseif ($kql -like 'SentinelHealth*') { 'health' } elseif ($kql -like '*startofday*') { 'daily' } else { 'usage' }
                if ($script:Health.Unreadable -contains $key) { throw "No access`nMore detail" }
                $rows = $script:Health.Rows.$key
                if ($table) { $rows = if ($rows.PSObject.Properties[$table]) { $rows.$table } else { @() } }
                [PSCustomObject]@{ Rows = @(foreach ($row in @($rows)) { $h = @{}; foreach ($p in $row.PSObject.Properties) { $h[$p.Name] = $p.Value }; $h }) }
            }
            Mock Invoke-DroverClient {
                if (@{ ListAnalyticRules = 'rules'; ListParsers = 'functions'; ListWatchlists = 'watchlists'; ListTables = 'tables' }[$Action] -in $script:Health.Unreadable) { throw "No access`nMore detail" }
                switch ($Action) {
                    'ListAnalyticRules' { $Client.AnalyticRules.ToArray() }
                    'ListParsers' { $Client.Parsers.ToArray() }
                    'ListWatchlists' { $Client.Watchlists.ToArray() }
                    'ListTables' { $Client.Tables.ToArray() }
                    'QueryLogs' { & $Client.QueryHandler $Payload.Kql }
                }
            }

            $join = { param($Names) $l = [string[]]@($Names | Where-Object { $_ }); [Array]::Sort($l, [StringComparer]::OrdinalIgnoreCase); $l -join ',' }
            $lines = { param($Items) (@($Items) | Where-Object { $_ }) -join "`n" }
            foreach ($scenario in $Shared.scenarios) {
                $script:Health.Unreadable = @($scenario.unreadable)
                $rules = [PSCustomObject]@{ Rules = @(); Warnings = @() }
                if ($scenario.unreadable -contains 'rules') { { Invoke-DroverRuleHealth -Client $mock -Days $Shared.days } | Should -Throw 'No access*' }
                else { $rules = Invoke-DroverRuleHealth -Client $mock -Days $Shared.days }
                $sources = Invoke-DroverSourceHealth -Client $mock -Days $Shared.days -DeepAll $false -IncludeConnectors $true -Tables @($Shared.deepTables) -Now ([DateTimeOffset]$Shared.now)

                $actual = @($rules.Rules | ForEach-Object {
                    "$($_.DisplayName): $($_.Flags -join ',') | reads $(& $join $_.Tables) | no data $(& $join $_.TablesWithoutData) | missing $(& $join $_.MissingTables)/$(& $join $_.MissingFunctions)/$(& $join $_.MissingWatchlists) | $($_.Runs),$($_.Failures),$($_.Alerts),$($_.ClosedIncidents) $($_.LastFailureReason)".TrimEnd()
                })
                & $lines $actual | Should -BeExactly (& $lines $scenario.ruleHealth) -Because $scenario.name
                $actual = [string[]]@($sources.Sources | Where-Object { $_.Flags.Count -gt 0 } | ForEach-Object {
                    "$($_.Table): $($_.Flags -join ',') | rules $(& $join $_.EnabledRules) | empty $(& $join $_.EmptyColumns) | $(& $join $_.RulesReadingEmptyColumns)".TrimEnd()
                })
                [Array]::Sort($actual, [StringComparer]::OrdinalIgnoreCase)
                & $lines $actual | Should -BeExactly (& $lines $scenario.sourceHealth) -Because $scenario.name
                & $lines @($sources.Connectors | ForEach-Object { "$($_.Name): $($_.Flags -join ',')" }) | Should -BeExactly (& $lines $scenario.connectors) -Because $scenario.name
                & $lines (@($rules.Warnings) + @($sources.Warnings)) | Should -BeExactly (& $lines $scenario.warnings) -Because $scenario.name
                $sources.UsageRead | Should -Be ($scenario.unreadable -notcontains 'usage')
            }
        }
    }

    Context 'Finding the tables a query reads' {
        It 'Matches the cases shared with the CLI' {
            $path = Join-Path $PSScriptRoot '../shared/kql-dependencies.json'
            InModuleScope Drover -Parameters @{ Path = $path } {
                param($Path)
                $cases = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
                @($cases).Count | Should -BeGreaterThan 100
                $list = { param($Case, [string]$Key) if ($Case.PSObject.Properties[$Key]) { @($Case.$Key | Sort-Object) -join ',' } else { '' } }
                $wrong = @(foreach ($c in $cases) {
                    $d = Get-DroverKqlDependencies $c.query
                    $expected = "$(& $list $c 'tables') | $(& $list $c 'remoteOnly') | $(& $list $c 'watchlists') | $(& $list $c 'functions') | $(& $list $c 'remoteOnlyFunctions')"
                    $actual = "$($d.Tables -join ',') | $($d.RemoteOnlyTables -join ',') | $($d.Watchlists -join ',') | $($d.Functions -join ',') | $($d.RemoteOnlyFunctions -join ',')"
                    if ($expected -cne $actual) { "$($c.name): expected $expected, got $actual" }
                })
                $wrong -join "`n" | Should -BeExactly ''
            }
        }

        It 'Never throws on an unfinished or malformed query' {
            InModuleScope Drover {
                $bad = '|||| not kql (', 'let', 'let x', 'let x =', 'let f = (', 'let f = (a:', 'let f = (a:int) {', 'union', 'union ,', 'T | join', 'T | join (', 'T | join kind=', 'T | join on',
                    'T | union (A, ', "workspace('x').", "workspace('x'", 'table(', "table('", ')))', '}{', 'T | where a in (', 'T | evaluate', 'T | evaluate ipv4_lookup(', 'T | make-graph a --> b with',
                    'T | as', 'T | invoke', 'T | mv-apply x on', 'T | fork (', "['", "['a'", 'T | where a == "unclosed', '_GetWatchlist(', 'f(a=', ';;;', '(', '()', '| take 1', 'T |', 'T | mv-', 'find in (', 'let f = (x:int) { x }; f(x='
                foreach ($q in $bad) { { Get-DroverKqlDependencies $q } | Should -Not -Throw -Because $q }
                (Get-DroverKqlDependencies 'T | join').Tables | Should -Be 'T'
            }
        }

        It 'Checks remote tables, wildcards and parsers the way the workspace resolves them' {
            InModuleScope Drover {
                $mock = New-DroverMockClient -WorkspaceName 'ws-deps'
                $queries = [ordered]@{
                    Remote     = "union SecurityEvent, workspace('other').OnlyThere"
                    Wildcard   = 'union Security*, SigninLogs'
                    NoMatch    = 'union Nothing*, SecurityEvent'
                    Nested     = 'SecurityEvent | where Account in ((GoneTable | project Account))'
                    ViaParser  = 'MyParser | join (_Im_ProcessCreate) on Account'
                }
                $n = 0
                foreach ($k in $queries.Keys) { $n++; $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id "0000000$n-0000-4000-8000-00000000000$n" -DisplayName $k -Query $queries[$k] -Enabled $true)) }
                foreach ($t in 'SecurityEvent', 'SecurityAlert', 'SigninLogs') { $mock.Tables.Add([PSCustomObject]@{ Name = $t; Plan = 'Analytics'; SubType = '' }) }
                $mock.Parsers.Add([PSCustomObject]@{ Id = 'p1'; FunctionAlias = 'MyParser'; Query = 'SecurityEvent' })
                $script:Asked = [System.Collections.Generic.List[string]]::new()
                $mock.QueryHandler = { param($kql, $ts) if ($kql -like '*_DroverTable*') { $script:Asked.Add($kql) }; [PSCustomObject]@{ Rows = @(@{ _DroverTable = 'SecurityEvent' }) } }

                $report = Invoke-DroverRuleHealth -Client $mock -Days 14
                $by = @{}; foreach ($r in $report.Rules) { $by[$r.DisplayName] = $r }
                $by['Remote'].MissingTables.Count | Should -Be 0
                $by['Wildcard'].MissingTables.Count | Should -Be 0
                ($by['Wildcard'].TablesWithoutData | Sort-Object) -join ',' | Should -Be 'SecurityAlert,SigninLogs'
                $by['NoMatch'].MissingTables | Should -Be 'Nothing*'
                $by['Nested'].MissingTables | Should -Be 'GoneTable'
                $by['ViaParser'].MissingTables.Count | Should -Be 0
                ($script:Asked -join ' ') | Should -Not -Match 'OnlyThere|\*,|MyParser'

                # Offline checks against an exported schema agree
                $schema = [PSCustomObject]@{ Tables = @{ SecurityEvent = @('Account'); SecurityAlert = @('A'); SigninLogs = @('A') } }
                $missing = { param([string]$q) $rep = New-DroverValidationReport; Test-DroverKqlStatic -Query $q -Report $rep -ResourceType 'AnalyticRule' -ResourceName 'x' -SchemaCache $schema; @($rep.Issues | Where-Object Code -eq 'DR-KQL-006' | ForEach-Object { ($_.Message -split "'")[1] }) -join ',' }
                & $missing $queries.Remote | Should -Be ''
                & $missing $queries.Wildcard | Should -Be ''
                & $missing $queries.Nested | Should -Be 'GoneTable'
                $up = Invoke-DroverUpstreamCheck -Rules @($mock.AnalyticRules) -SchemaCache $schema -Functions @('MyParser') -StrictTables
                (@($up | Where-Object Blocking | ForEach-Object DisplayName) | Sort-Object) -join ',' | Should -Be 'Nested,NoMatch'
            }
        }

        It 'Shares schema files with the CLI and refuses one without tables' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                $mock = New-DroverMockClient -WorkspaceName 'ws-schema'
                $mock.Tables.Add([PSCustomObject]@{ Name = 'SecurityEvent'; Plan = 'Analytics'; SubType = ''; Columns = @([PSCustomObject]@{ Name = 'Account'; Type = 'string' }) })
                Mock Get-DroverRequiredClient { $mock }
                $null = Export-DroverSchema -OutputPath "$Dir/exported.json"
                $written = Get-Content -LiteralPath "$Dir/exported.json" -Raw | ConvertFrom-Json
                # A list even for a single table and column, which is what the CLI reads
                , $written.Tables | Should -BeOfType [array]
                , $written.Tables[0].Columns | Should -BeOfType [array]
                $written.Tables[0].Columns[0].Name | Should -Be 'Account'

                Set-Content -LiteralPath "$Dir/older.json" -Value '{"Tables":{"SecurityEvent":{"Account":"string"},"SigninLogs":{"User":"string"}}}'
                (Get-DroverSchemaTableNames (Import-DroverSchemaFile "$Dir/exported.json")) -join ',' | Should -Be 'SecurityEvent'
                ((Get-DroverSchemaTableNames (Import-DroverSchemaFile "$Dir/older.json")) | Sort-Object) -join ',' | Should -Be 'SecurityEvent,SigninLogs'

                $rule = New-DroverAnalyticRuleObject -Id '11111111-1111-4111-8111-111111111111' -DisplayName 'R' -Query 'SecurityEvent | join (Gone) on Account' -Enabled $true
                foreach ($file in 'exported', 'older') {
                    $issues = @((Test-DroverContent -InputObject $rule -SchemaPath "$Dir/$file.json").Issues | Where-Object Code -eq 'DR-KQL-006')
                    $issues.Count | Should -Be 1
                    $issues[0].Message | Should -Match 'Gone'
                }

                Set-Content -LiteralPath "$Dir/wrong.json" -Value '{"analyticRules":[]}'
                { Import-DroverSchemaFile "$Dir/wrong.json" } | Should -Throw '*lists no tables*'
                Set-Content -LiteralPath "$Dir/broken.json" -Value '{broken'
                { Import-DroverSchemaFile "$Dir/broken.json" } | Should -Throw '*Invalid workspace schema JSON*'
            }
        }

        It 'Flags everything the Defender portal changes, with the CLI''s codes' {
            InModuleScope Drover {
                $rule = { param([string]$Name, [hashtable]$With = @{}) $r = New-DroverAnalyticRuleObject -Id ([string][guid]::NewGuid()) -DisplayName $Name -Query 'SecurityEvent' -Enabled $true; foreach ($k in $With.Keys) { $r.$k = $With[$k] }; $r }
                $rules = @(
                    & $rule 'plain'
                    & $rule 'fusion' @{ Kind = 'Fusion' }
                    & $rule 'msic' @{ Kind = 'MicrosoftSecurityIncidentCreation' }
                    & $rule 'alertonly' @{ IncidentConfiguration = @{ createIncident = $false } }
                    & $rule 'disabled' @{ Enabled = $false; IncidentConfiguration = @{ createIncident = $false } }
                    & $rule 'grouped' @{ Kind = 'NRT'; IncidentConfiguration = @{ createIncident = $true; groupingConfiguration = @{ enabled = $true; reopenClosedIncident = $true } } }
                    & $rule 'noconfig' @{ IncidentConfiguration = $null }
                )
                $auto = { param([string]$Name, [object[]]$Conditions, [string]$On = 'Incidents', [string]$When = 'Created', [string]$Action = 'ModifyProperties') [PSCustomObject]@{ DisplayName = $Name; TriggersOn = $On; TriggersWhen = $When; Conditions = $Conditions; Actions = @(@{ order = 1; actionType = $Action }); SourcePath = $null } }
                $deep = @{ conditionType = 'Boolean'; conditionProperties = @{ operator = 'And'; innerConditions = @(
                    @{ conditionType = 'Property'; conditionProperties = @{ propertyName = 'IncidentDescription'; propertyValues = @('x') } }
                    @{ conditionType = 'Boolean'; conditionProperties = @{ operator = 'Or'; innerConditions = @(@{ conditionType = 'Property'; conditionProperties = @{ propertyName = 'IncidentProviderName'; propertyValues = @('x') } }) } }) } }
                $autos = @(
                    & $auto 'provider' @(@{ propertyName = 'IncidentProviderName'; propertyValues = @('Azure Sentinel') })
                    & $auto 'title' @(@{ conditionType = 'Property'; conditionProperties = @{ propertyName = 'IncidentTitle'; propertyValues = @('x') } })
                    & $auto 'nested' @($deep)
                    & $auto 'raw' @(@{ rawJson = ($deep | ConvertTo-Json -Depth 12) })
                    & $auto 'updatedby' @(@{ propertyName = 'IncidentUpdatedBySource'; propertyValues = @('Playbook', 'Microsoft 365 Defender') }) 'Incidents' 'Updated' 'RunPlaybook'
                    & $auto 'byuser' @(@{ propertyName = 'IncidentUpdatedBySource'; propertyValues = @('User') }) 'Incidents' 'Updated'
                    & $auto 'alerts' @() 'Alerts'
                )
                $report = Invoke-DroverDefenderReadinessCheck -Rules $rules -AutomationRules $autos
                $found = @($report.Issues | ForEach-Object { "$($_.ResourceName) $($_.Code) $($_.Severity)" } | Sort-Object)
                $found -join "`n" | Should -Be (@(
                    'alertonly DR-DEF-003 Warning', 'alerts DR-DEF-014 Info', 'fusion DR-DEF-001 Warning', 'grouped DR-DEF-004 Info', 'grouped DR-DEF-005 Info', 'msic DR-DEF-002 Error',
                    'nested DR-DEF-010 Error', 'nested DR-DEF-011 Error', 'provider DR-DEF-010 Error', 'raw DR-DEF-010 Error', 'raw DR-DEF-011 Error', 'title DR-DEF-012 Warning',
                    'updatedby DR-DEF-013 Warning', 'updatedby DR-DEF-015 Info') -join "`n")
            }
        }

        It 'Blocks vendor rules that cannot run and only warns about tables not ingested yet' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                Set-Content -LiteralPath "$Dir/up-schema.json" -Value '{"Tables":[{"Name":"IdentityInfo","Columns":[{"Name":"AccountUpn","Type":"string"}]},{"Name":"SigninLogs","Columns":[{"Name":"UserPrincipalName","Type":"string"}]},{"Name":"DeviceProcessEvents","Columns":[{"Name":"AccountUpn","Type":"string"}]}]}'
                $n = 0
                $queries = [ordered]@{
                    WrongCase = 'IdentityInfo | where AccountUPN == "x"'
                    Fine      = 'IdentityInfo | where AccountUpn == "x"'
                    Absent    = 'ZPAEvent | where DvcAction == "open"'
                    Parser    = 'MyParser | where a == 1'
                    Broken    = 'IdentityInfo | where (AccountUpn == "x"'
                    Joined    = 'SigninLogs | join (DeviceProcessEvents) on $left.UserPrincipalName == $right.AccountUpn'
                    Identity  = 'SigninLogs | join (IdentityInfo) on $left.UserPrincipalName == $right.AccountUpn'
                    Intel     = 'DeviceProcessEvents | join (ThreatIntelIndicators) on AccountUpn'
                }
                $rules = foreach ($k in $queries.Keys) { $n++; New-DroverAnalyticRuleObject -Id "0000000$n-0000-4000-8000-00000000000$n" -DisplayName $k -Query $queries[$k] -Enabled $true }
                $schema = Import-DroverSchemaFile "$Dir/up-schema.json"
                $verdicts = Invoke-DroverUpstreamCheck -Rules $rules -SchemaCache $schema -Gcc -Functions @('MyParser')
                $by = @{}; foreach ($v in $verdicts) { $by[$v.DisplayName] = $v }
                @($verdicts | Where-Object Blocking | ForEach-Object DisplayName) -join ',' | Should -Be 'WrongCase,Broken,Joined'
                $by.WrongCase.Issues[0].Message | Should -BeLike "*'AccountUPN'*Did you mean 'AccountUpn' (IdentityInfo)?"
                @($by.Absent.Issues | ForEach-Object { "$($_.Code) $($_.Severity)" }) -join ',' | Should -Be 'DR-UP-001 Warning'
                $by.Joined.Issues.Code | Should -Contain 'DR-UP-002'
                $by.Fine.Issues.Count + $by.Parser.Issues.Count + $by.Identity.Issues.Count | Should -Be 0

                $strict = Invoke-DroverUpstreamCheck -Rules $rules -SchemaCache $schema -StrictTables
                @($strict | Where-Object Blocking | ForEach-Object DisplayName) -join ',' | Should -Be 'WrongCase,Absent,Parser,Broken,Intel'
                # No table list means unknown, not that every table is missing
                @(Invoke-DroverUpstreamCheck -Rules @($rules | Where-Object DisplayName -eq 'Absent') -SchemaCache ([PSCustomObject]@{ Tables = @() }) -StrictTables)[0].Blocking | Should -BeFalse

                $skip = ConvertTo-DroverSkipList $verdicts
                $ids = @($skip -split "`n" | ForEach-Object { ($_ -split '#')[0].Trim() } | Where-Object { $_ })
                ($ids | Sort-Object) -join ',' | Should -Be (@($by.WrongCase.RuleId, $by.Broken.RuleId, $by.Joined.RuleId | Sort-Object) -join ',')
                $skip | Should -Match 'WrongCase: DR-KQL-006'
            }
        }

        It 'Reports who reads each table, through parsers and workbooks, with volumes and advice' {
            InModuleScope Drover {
                $mock = New-DroverMockClient -WorkspaceName 'ws-usage'
                $n = 0
                foreach ($spec in @(@('via parser', 'Wrapper() | where x == 1', $true), @('direct', 'SigninLogs | take 1', $true), @('off', 'AuditLogs | take 1', $false), @('remote', "workspace('soc').Heartbeat | take 1", $true), @('gone', 'GoneTable | take 1', $true), @('wild', 'union Security*', $true))) {
                    $n++; $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id "0000000$n-0000-4000-8000-00000000000$n" -DisplayName $spec[0] -Query $spec[1] -Enabled $spec[2]))
                }
                $mock.Parsers.Add([PSCustomObject]@{ Id = 'p1'; FunctionAlias = 'Wrapper'; DisplayName = 'Wrapper'; Query = 'MyDns() | extend a = 1' })
                $mock.Parsers.Add([PSCustomObject]@{ Id = 'p2'; FunctionAlias = 'MyDns'; DisplayName = 'MyDns'; Query = 'DnsEvents | union (Wrapper())' })
                $mock.Workbooks.Add([PSCustomObject]@{ Id = '11111111-1111-4111-8111-111111111111'; DisplayName = 'wb'; SerializedData = '{"items":[{"content":{"query":"AuditLogs | count"}},{"content":{"query":"AuditLogs | take 1"}}]}' })
                foreach ($t in @(@('DnsEvents', 'Basic', ''), @('SigninLogs', 'Analytics', ''), @('AuditLogs', 'Analytics', ''), @('Heartbeat', 'Analytics', ''), @('SecurityEvent', 'Analytics', ''), @('SecurityAlert', 'Analytics', ''), @('Noisy_CL', 'Analytics', 'Classic'), @('Quiet', 'Analytics', ''))) { $mock.Tables.Add([PSCustomObject]@{ Name = $t[0]; Plan = $t[1]; SubType = $t[2] }) }
                $script:Kql = ''
                $mock.QueryHandler = { param($kql, $ts) $script:Kql = $kql; [PSCustomObject]@{ Rows = @(@{ DataType = 'Noisy_CL'; Mb = '700'; Last = '2027-01-01T00:00:00Z' }, @{ DataType = 'AuditLogs'; Mb = '14'; Last = '2027-01-01T00:00:00Z' }) } }

                $usage = Invoke-DroverTableUsage -Client $mock -Days 7
                $script:Kql | Should -Match 'ago\(7d\)'
                $by = @{}; foreach ($u in $usage) { $by[$u.Table] = $u }
                $usage[0].Table | Should -Be 'Noisy_CL'
                $by.Noisy_CL.MbPerDay | Should -Be 100
                $by.Noisy_CL.LegacyIngestion | Should -BeTrue
                $by.Noisy_CL.Advice | Should -Match 'No content reads this table'
                ($by.DnsEvents.References.DisplayName | Sort-Object) -join ',' | Should -Be 'MyDns,via parser,Wrapper'
                $by.DnsEvents.Advice | Should -Match 'can only query Analytics-plan data'
                @($by.AuditLogs.References | Where-Object ContentType -eq 'Workbook').Count | Should -Be 1
                $by.AuditLogs.Advice | Should -Match 'Only hunting/workbook/parser use \(2\)'
                $by.GoneTable.Exists | Should -BeFalse
                ($usage.Table | Sort-Object) -join ',' | Should -Be 'AuditLogs,DnsEvents,GoneTable,Noisy_CL,SecurityAlert,SecurityEvent,SigninLogs'
                @(Invoke-DroverTableUsage -Client $mock -FilterTable 'quiet')[0].Table | Should -Be 'Quiet'
            }
        }

        It 'Puts results, validation findings and warnings where reviewers and CI look' {
            InModuleScope Drover {
                $rep = New-DroverValidationReport
                Add-DroverValidationIssue $rep 'Warning' 'DR-X-001' 'AnalyticRule' 'Rule | A' "Careful`nhere"
                Add-DroverValidationIssue $rep 'Error' 'DR-X-002' 'ThreatIntel' 'secret.example' 'secret.example is bad'
                Add-DroverValidationIssue $rep 'Warning' 'DR-X-003' 'Manifest' 'drover.yaml' "Odd$([char]7) & <text>"
                $plan = [PSCustomObject]@{ PSTypeName = 'Drover.DeploymentPlan'; OfflineMode = $false; WorkspaceName = 'ws'; CreateCount = 1; UpdateCount = 0; ReplaceCount = 0; DeleteCount = 0; UploadCount = 1; UnchangedCount = 0; Validation = $rep
                    Items = @([PSCustomObject]@{ Operation = 'Create'; ResourceType = 'AnalyticRule'; DisplayName = 'Rule | A'; Reason = 'New'; Changes = $null }, [PSCustomObject]@{ Operation = 'Upload'; ResourceType = 'ThreatIntel'; DisplayName = 'secret.example'; Reason = 'New'; Changes = @([PSCustomObject]@{ Field = 'pattern'; Before = 'secret.example'; After = 'x' }) }) }
                $md = Render-DroverPlanMarkdown -Plan $plan -RedactThreatIntel $true
                $md | Should -Match '\*\*Validation\*\*: FAILED \(`1` error\(s\), `2` warning\(s\)\)'
                $md | Should -Match 'DR-X-001`\*\* `AnalyticRule/Rule \\\| A`: Careful here'
                $md | Should -Not -Match 'secret\.example'
                Render-DroverPlanMarkdown -Plan $plan | Should -Match 'secret\.example is bad'

                $started = [DateTimeOffset]::UtcNow.AddSeconds(-90)
                $sum = New-DroverDeploymentSummary -DryRun $false -StartedAt $started -Results @(
                    (New-DroverItemDeploymentResult 'AnalyticRule' 'a' 'Good' $true 'Upserted'), (New-DroverItemDeploymentResult 'Watchlist' 'b' 'Bad' $false 'Failed' '403 Forbidden'))
                $text = Render-DroverDeploymentMarkdown $sum
                $text | Should -Match 'Deployment \(Live\)'
                $text | Should -Match '\| FAILED \| Watchlist \| Bad \| Failed \| 403 Forbidden \|'
                $text | Should -Match 'Duration\*\*: `9\d\.\d\ds`'

                $bundle = [PSCustomObject]@{ Name = 'b'; AnalyticRules = @([PSCustomObject]@{ DisplayName = 'Rule | A' }); HuntingQueries = @(); Watchlists = @(); Parsers = @(); AutomationRules = @(); Workbooks = @(); ThreatIntelIndicators = @(); ExchangeBlockedDomains = @() }
                $xml = [xml](Build-DroverJUnitXml -Bundle $bundle -Validation $rep)
                $xml.testsuites.tests | Should -Be '3'
                $xml.testsuites.failures | Should -Be '1'
                $cases = @($xml.testsuites.testsuite.testcase)
                ($cases | Where-Object name -eq 'Rule | A').'system-out' | Should -Match 'WARNING DR-X-001\] Careful'
                ($cases | Where-Object name -eq 'drover.yaml').'system-out' | Should -Be '[WARNING DR-X-003] Odd & <text>'

                $out = @(Publish-DroverAdoSummary -InputObject $sum 6>&1 | ForEach-Object { [string]$_ })
                $out | Should -Contain '##vso[task.setvariable variable=DROVER_FAILED_COUNT;isOutput=true]1'
                $out -join "`n" | Should -Match 'type=error\]Watchlist/Bad: 403 Forbidden'
                @(Publish-DroverAdoSummary -InputObject $plan 6>&1 | ForEach-Object { [string]$_ }) | Should -Contain '##vso[task.setvariable variable=DROVER_CREATE_COUNT;isOutput=true]1'
            }
        }

        It 'Uses the CLI''s code for each kind of query problem' {
            InModuleScope Drover {
                $schema = [PSCustomObject]@{ Tables = @{ T = @{ A = 'string' } } }
                $codes = { param([string]$q) $rep = New-DroverValidationReport; Test-DroverKqlStatic -Query $q -Report $rep -ResourceType 'AnalyticRule' -ResourceName 'x' -SchemaCache $schema; @($rep.Issues | ForEach-Object { $_.Code } | Select-Object -Unique) -join ',' }
                $expected = [ordered]@{
                    'T | where (A == "x"' = 'DR-KQL-002'; 'T | where A in (dynamic(["x"))' = 'DR-KQL-003'; 'T | where A == "x")' = 'DR-KQL-005'; 'let f = () { T ; f()' = 'DR-KQL-005'
                    'T | where A == "x' = 'DR-KQL-005'; 'search * | take 1' = 'DR-KQL-004'; 'T | where A matches regex "(?=x)"' = 'DR-KQL-008'; 'Gone | take 1' = 'DR-KQL-006'; 'T | where a == "x"' = 'DR-KQL-006'
                    'T | where A == ")" // it''s (' = ''; 'T | where A == @"C:\" and A != "say \"hi\""' = ''; "T | extend B = ``````it's (``````" = ''
                }
                foreach ($q in $expected.Keys) { & $codes $q | Should -BeExactly $expected[$q] -Because $q }
            }
        }

        It 'Finds wrong-case columns without mistaking names the query defines' {
            InModuleScope Drover {
                $schema = [PSCustomObject]@{ Tables = @{ SecurityEvent = @{ Account = 'string'; EventID = 'int'; Count = 'long'; Kind = 'string'; TimeGenerated = 'datetime' } } }
                $find = { param([string]$q) @(Find-DroverColumnCaseMismatch $q $schema @('SecurityEvent') | ForEach-Object { "$($_.Name)>$($_.Column)" }) -join ',' }
                & $find 'SecurityEvent | where eventId == 1 and account == "x"' | Should -BeExactly 'eventId>EventID,account>Account'
                & $find 'SecurityEvent | summarize arg_max(timegenerated, *) by Account' | Should -BeExactly 'timegenerated>TimeGenerated'
                foreach ($fine in 'SecurityEvent | count', 'SecurityEvent | join kind=inner (SecurityEvent) on Account', 'SecurityEvent | extend account = Account | where account == "x"',
                    'let account = "x"; SecurityEvent | where Account == account', 'SecurityEvent | extend p = parse_json(Account) | where p.eventid == 1', 'SecurityEvent | parse Account with * "a" eventid "b" | where eventid == 1',
                    'SecurityEvent | where Account == "eventid" // account', 'SecurityEvent | summarize count() by Account | order by Account asc', 'let f = (account:string) { SecurityEvent | where Account == account }; f("x")',
                    'SecurityEvent | evaluate bag_unpack(Account) | where eventid == 1') { & $find $fine | Should -BeExactly '' -Because $fine }
            }
        }

        It 'Writes a Navigator layer with a colour scale and greyed disabled techniques' {
            InModuleScope Drover {
                $mk = { param([string]$Name, [string[]]$T, [bool]$On) New-DroverAnalyticRuleObject -Id ([string][guid]::NewGuid()) -DisplayName $Name -Query 'T' -Techniques $T -Enabled $On }
                $rules = @((& $mk 'A' @('T1059', 't1059 ') $true), (& $mk 'B' @('T1059') $true), (& $mk 'C' @('T1078', 'TA0001x', 'bogus') $false))
                $cov = Build-DroverCoverageByTechnique $rules
                ($cov | Where-Object TechniqueId -eq 'T1059').RuleCount | Should -Be 2
                $cov.TechniqueId | Should -Not -Contain 'BOGUS'
                $layer = Build-DroverNavigatorLayer $rules | ConvertFrom-Json
                $layer.gradient.maxValue | Should -Be 2
                $layer.versions.layer | Should -Be '4.5'
                $one = $layer.techniques | Where-Object techniqueID -eq 'T1059'
                $one.PSObject.Properties.Name | Should -Not -Contain 'color'
                $one.comment | Should -Be '2 enabled, 0 disabled: A; B'
                ($layer.techniques | Where-Object techniqueID -eq 'T1078').color | Should -Be '#d9d9d9'
                (Build-DroverNavigatorLayer @() | ConvertFrom-Json).gradient.maxValue | Should -Be 1
            }
        }
    }

    Context 'Settings that turn content on or off' {
        It 'Reads every YAML spelling of enabled and refuses what it cannot read' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                $load = { param([string]$Text) Set-Content -LiteralPath "$Dir/flag.yaml" -Value "name: R`nkind: Scheduled`nquery: SecurityEvent`nenabled: $Text"; (Load-DroverAnalyticRulesFromFile "$Dir/flag.yaml" | ForEach-Object { $_ }).Enabled }
                foreach ($off in 'false', 'no', 'Off', 'n', '0', "'no'", 'no # paused') { & $load $off | Should -BeFalse -Because $off }
                foreach ($on in 'true', 'yes', 'on', '1', '', '~') { & $load $on | Should -BeTrue -Because "'$on'" }
                # Falling back to a default would deploy the rule switched on
                { & $load 'maybe' } | Should -Throw "*'maybe'*"
                $script:Seen = $null
                Load-DroverAnalyticRulesFromFile "$Dir/flag.yaml" -OnError { param($Code, $Label, $Message) $script:Seen = $Message } | Out-Null
                $script:Seen | Should -BeLike "*DR-AR-022*'maybe'*"
            }
        }

        It 'Loads automation rules from a portal export and other ARM forms' {
            $export = Join-Path $PSScriptRoot '../shared/portal-automation-rules.json'
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive"; Export = $export } {
                param($Dir, $Export)
                $rules = @(Load-DroverAutomationRuleFromFile $Export)
                $rules.DisplayName -join ',' | Should -Be 'Close test incidents,Second'
                $rules[0].Id | Should -Be '11111111-1111-4111-8111-111111111111'
                $rules[1].Enabled | Should -BeFalse
                (ConvertTo-DroverAutomationRulePayload $rules[0]).properties.actions[0].actionConfiguration.status | Should -Be 'Closed'

                Set-Content -LiteralPath "$Dir/auto.yaml" -Value "displayName: Off`nenabled: no`nactions:`n  - actionType: ModifyProperties`n    status: Active"
                (Load-DroverAutomationRuleFromFile "$Dir/auto.yaml").Enabled | Should -BeFalse
                foreach ($bad in "displayName: x`nenabled: maybe", '') { Set-Content -LiteralPath "$Dir/bad.yaml" -Value $bad; { Load-DroverAutomationRuleFromFile "$Dir/bad.yaml" } | Should -Throw }
                Set-Content -LiteralPath "$Dir/none.json" -Value '{"resources":[]}'
                { Load-DroverAutomationRuleFromFile "$Dir/none.json" } | Should -Throw '*No automation rules found*'

                # A manifest and the import command both take every rule in the file
                Copy-Item -LiteralPath $Export -Destination "$Dir/export.json"
                Set-Content -LiteralPath "$Dir/drover.yaml" -Value "version: 1`nname: b`nautomationRules:`n  - export.json"
                (Load-DroverBundleFromManifest "$Dir/drover.yaml").AutomationRules.Count | Should -Be 2
                $mock = New-DroverMockClient -WorkspaceName 'ws-auto'
                Mock Get-DroverRequiredClient { $mock }
                @(Import-DroverAutomationRule -Path "$Dir/export.json" | Where-Object Succeeded).Count | Should -Be 2
                $mock.AutomationRules.Count | Should -Be 2
            }
        }
    }

    Context 'Pruning with a state file' {
        BeforeEach {
            $script:StateMock = New-DroverMockClient -WorkspaceName 'ws-state'
            $script:StateFile = Join-Path $TestDrive "$([Guid]::NewGuid().ToString('N')).json"
        }

        It 'Refuses a state file that tracks another workspace' {
            InModuleScope Drover -Parameters @{ C = $script:StateMock; S = $script:StateFile } {
                param($C, $S)
                $C.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id 'shared-id' -DisplayName 'Same ID in both workspaces' -Query 'T'))
                $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                Save-DroverState $S @{ WorkspaceKey = 'other/rg/ws'; Resources = @(@{ ResourceType = 'AnalyticRule'; ResourceId = 'shared-id'; DisplayName = 'x' }) }
                { Invoke-DroverDeployBundle -Bundle $bundle -Client $C -Prune $true -StatePath $S } | Should -Throw "*tracks workspace 'other/rg/ws'*"
                { Build-DroverDeploymentPlan -Bundle $bundle -Client $C -State (Load-DroverState $S) } | Should -Throw '*separate state file*'
                $C.AnalyticRules.Count | Should -Be 1
                # A file that tracks nothing yet, or only Exchange lists, is fine
                Save-DroverState $S @{ WorkspaceKey = 'other/rg/ws'; Resources = @() }
                { Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S } | Should -Not -Throw
                Save-DroverState $S @{ WorkspaceKey = 'exchange/contoso'; Resources = @(); ExchangeBlockedEntries = @{ Sender = @('bad.example') } }
                { Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S } | Should -Not -Throw
                @((Load-DroverState $S).ExchangeBlockedEntries.Sender) | Should -Be 'bad.example'
            }
        }

        It 'Keeps the old copy when its renamed replacement fails, and removes it next time' {
            InModuleScope Drover -Parameters @{ C = $script:StateMock; S = $script:StateFile } {
                param($C, $S)
                $new = { param($Id, $Name) New-DroverAnalyticRuleObject -Id $Id -DisplayName $Name -Query 'SecurityEvent' -Enabled $true }
                $C.AnalyticRules.Add((& $new 'old-id' 'Old name'))
                Save-DroverState $S @{ WorkspaceKey = Build-DroverWorkspaceKey $C.Target; Resources = @(@{ ResourceType = 'AnalyticRule'; ResourceId = 'old-id'; DisplayName = 'Old name' }) }
                $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                $bundle.AnalyticRules = @(& $new 'new-id' 'New name')
                [void]$C.FailOnDisplayNames.Add('New name')
                $sum = Invoke-DroverDeployBundle -Bundle $bundle -Client $C -Prune $true -StatePath $S
                $C.AnalyticRules.DisplayName | Should -Be 'Old name'
                ($sum.Results | Where-Object ResourceId -eq 'old-id').Message | Should -BeLike 'Kept, because another AnalyticRule*'
                [void]$C.FailOnDisplayNames.Remove('New name')
                (Invoke-DroverDeployBundle -Bundle $bundle -Client $C -Prune $true -StatePath $S).FailedCount | Should -Be 0
                $C.AnalyticRules.DisplayName | Should -Be 'New name'
            }
        }

        It 'Revokes indicators a feed no longer lists, only when asked' {
            InModuleScope Drover -Parameters @{ C = $script:StateMock; S = $script:StateFile } {
                param($C, $S)
                $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                $feed = { param([string[]]$Values) Parse-DroverThreatIntel -Content ($Values -join "`n") -Format 'Txt' -Source 'feed-a' | ForEach-Object { $_ } }
                $bundle.ThreatIntelIndicators = @(& $feed @('evil.example', 'bad.example'))
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S)
                @((Load-DroverState $S).ThreatIntelFeeds.'feed-a').Count | Should -Be 2
                $gone = $bundle.ThreatIntelIndicators | Where-Object RawValue -eq 'bad.example'

                $C.ThreatIntelIndicators.Clear()
                $bundle.ThreatIntelIndicators = @(& $feed @('evil.example'))
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S -SyncRevocations $true)
                $revoked = @($C.ThreatIntelIndicators | Where-Object Revoked)
                $revoked.Count | Should -Be 1
                $revoked[0].Pattern | Should -Be $gone.Pattern
                # Same ID as the upload, or Sentinel would add a second indicator instead
                $revoked[0].StixId | Should -Be $gone.StixId
                (Build-DroverThreatIntelUploadPayload $revoked).stixobjects[0].revoked | Should -BeTrue
                @((Load-DroverState $S).ThreatIntelFeeds.'feed-a') | Should -Be @($bundle.ThreatIntelIndicators[0].Pattern)

                $C.ThreatIntelIndicators.Clear()
                $bundle.ThreatIntelIndicators = @()
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S)
                $C.ThreatIntelIndicators.Count | Should -Be 0
            }
        }

        It 'Revokes an indicator under the ID its feed gave it' {
            InModuleScope Drover -Parameters @{ C = $script:StateMock; S = $script:StateFile } {
                param($C, $S)
                $id = 'indicator--aaaaaaaa-1111-4111-8111-111111111111'
                $stix = '{"type":"bundle","objects":[{"type":"indicator","id":"' + $id + '","pattern":"[ipv4-addr:value = \u0027203.0.113.9\u0027]","pattern_type":"stix","valid_from":"2026-12-01T00:00:00Z"}]}'
                $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                $bundle.ThreatIntelIndicators = @(Parse-DroverThreatIntel -Content $stix -Format 'Stix' -Source 'feed-b' | ForEach-Object { $_ })
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S)
                $C.ThreatIntelIndicators.Clear(); $bundle.ThreatIntelIndicators = @()
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client $C -StatePath $S -SyncRevocations $true)
                $C.ThreatIntelIndicators.Count | Should -Be 1
                $C.ThreatIntelIndicators[0].StixId | Should -Be $id
                @(Get-DroverStateMap (Load-DroverState $S).ThreatIntelIds).Count | Should -Be 0
            }
        }

        It 'Never revokes a feed it could not read' {
            InModuleScope Drover -Parameters @{ C = $script:StateMock; S = $script:StateFile; Dir = "$TestDrive" } {
                param($C, $S, $Dir)
                Set-Content -LiteralPath "$Dir/feed.txt" -Value "evil.example`nbad.example"
                $manifest = @{ name = 'b'; threatIntel = @(@{ path = 'feed.txt'; feedName = 'Partner feed'; source = 'Partner' }) }
                [void](Invoke-DroverDeployBundle -Bundle (Load-DroverBundle -Manifest $manifest -BaseDir $Dir) -Client $C -StatePath $S)
                @((Load-DroverState $S).ThreatIntelFeeds.'Partner feed').Count | Should -Be 2

                Remove-Item -LiteralPath "$Dir/feed.txt"
                $C.ThreatIntelIndicators.Clear()
                $missing = Load-DroverBundle -Manifest $manifest -BaseDir $Dir
                $missing.LoadWarnings -join ' ' | Should -Match "No threat intelligence files matched 'feed.txt'"
                [void](Invoke-DroverDeployBundle -Bundle $missing -Client $C -StatePath $S -SyncRevocations $true)
                $C.ThreatIntelIndicators.Count | Should -Be 0
                @((Load-DroverState $S).ThreatIntelFeeds.'Partner feed').Count | Should -Be 2

                $taxii = Load-DroverBundle -Manifest @{ name = 'b'; threatIntel = @(@{ type = 'Taxii'; collectionUrl = 'https://taxii.example/c'; feedName = 'Partner feed' }) } -BaseDir $Dir
                $taxii.UnavailableThreatFeeds | Should -Be 'Partner feed'

                # Taking the feed out of the manifest does mean its indicators should go
                [void](Invoke-DroverDeployBundle -Bundle (Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir $Dir) -Client $C -StatePath $S -SyncRevocations $true)
                @($C.ThreatIntelIndicators | Where-Object Revoked).Count | Should -Be 2
            }
        }
    }

    Context 'Syncing watchlist rows' {
        It 'Matches rows the way the CLI does, including repeated search keys' {
            $path = Join-Path $PSScriptRoot '../shared/watchlist-rows.json'
            InModuleScope Drover -Parameters @{ Path = $path } {
                param($Path)
                $cases = ConvertFrom-DroverJson (Get-Content -LiteralPath $Path -Raw)
                foreach ($c in $cases) {
                    $live = @(foreach ($id in $c['live'].Keys) { @{ name = $id; properties = @{ itemsKeyValue = $c['live'][$id] } } })
                    $plan = Get-DroverWatchlistRowPlan -Alias 'Vip' -SearchKey 'User' -Desired @($c['desired']) -Live $live
                    $puts = @($plan.Puts | ForEach-Object { "$($_.Index):$(if ($c['live'].Keys -contains $_.Id) { $_.Id } else { 'new' })" }) -join ','
                    $puts | Should -Be (@($c['puts'] | Where-Object { $_ } | ForEach-Object { "$($_[0]):$($_[1])" }) -join ',') -Because $c['name']
                    (@($plan.Deletes) | Sort-Object) -join ',' | Should -Be (@($c['deletes']) -join ',') -Because $c['name']
                    @($plan.Puts | ForEach-Object { $_.Id } | Select-Object -Unique).Count | Should -Be @($plan.Puts).Count -Because $c['name']
                }
                # The CLI's item ID for the same row, so the two tools do not add it twice
                (Get-DroverWatchlistRowPlan -Alias 'Vip' -SearchKey 'User' -Desired @(@{ User = 'a' }) -Live @()).Puts[0].Id | Should -Be '81b23084-fddc-54fe-947a-f2b546cf8e36'
            }
        }

        It 'Says in the plan how many rows will be added, changed and deleted' {
            InModuleScope Drover {
                $mock = New-DroverMockClient -WorkspaceName 'ws-rowplan'
                $mk = { param([object[]]$Rows, [string]$Name = 'VIP') [PSCustomObject]@{ Alias = 'Vip'; DisplayName = $Name; Description = ''; Provider = 'Drover'; SourcePath = $null; ItemsSearchKey = 'User'; Labels = @('soc'); DefaultDuration = 'P14D'; RawCsvContent = 'User,Ip'; Items = $Rows } }
                $row = { param($User, $Ip) [ordered]@{ User = $User; Ip = $Ip } }
                Invoke-DroverClient -Client $mock -Action 'UpsertWatchlist' -Payload @{ Watchlist = (& $mk @((& $row 'a' '1'), (& $row 'b' '2'), (& $row 'carol' '3'))) }
                $plan = {
                    param($Watchlist)
                    $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                    $bundle.Watchlists = @($Watchlist)
                    @((Build-DroverDeploymentPlan -Bundle $bundle -Client $mock).Items | Where-Object ResourceType -eq 'Watchlist')[0]
                }
                $p = & $plan (& $mk @((& $row 'a' '1'), (& $row 'b' '9'), (& $row 'd' '4')))
                "$($p.Operation) $($p.Reason)" | Should -Be 'Update Rows: 1 to add, 1 to change, 1 to delete'
                ($p | ConvertTo-Json -Depth 6) | Should -Not -Match 'carol'
                $same = @((& $row 'a' '1'), (& $row 'b' '2'), (& $row 'carol' '3'))
                (& $plan (& $mk $same)).Operation | Should -Be 'Unchanged'
                (& $plan (& $mk $same 'Renamed')).Reason | Should -Be 'Changed: displayName'
                (& $plan (& $mk @() 'Renamed')).Reason | Should -Be 'Changed: displayName'
                $script:RealClient = ${function:Invoke-DroverClient}
                Mock Invoke-DroverClient { & $script:RealClient @PesterBoundParameters }
                Mock Invoke-DroverClient { throw 'No access' } -ParameterFilter { $Action -eq 'ListRawResources' }
                (& $plan (& $mk $same)).Reason | Should -Match 'could not be read'
            }
        }

        It 'Removes, changes and adds rows on an existing watchlist without sending the whole file' {
            InModuleScope Drover {
                $client = @{ Kind = 'Rest'; Target = (New-DroverMockClient -WorkspaceName 'ws-rows').Target }
                $script:Http = [System.Collections.Generic.List[string]]::new(); $script:Bodies = [System.Collections.Generic.List[object]]::new()
                $script:SearchKey = 'User'
                Mock Invoke-DroverHttp {
                    $tail = ($Url -split '\?')[0] -replace '^.*/watchlists/', ''
                    if ($Method -ne 'GET') { $script:Http.Add("$Method $tail"); $script:Bodies.Add($Body); return @{} }
                    if ($tail -like '*/watchlistItems') {
                        return @{ value = @(@{ name = 'i1'; properties = @{ itemsKeyValue = @{ User = 'a'; Ip = '1' } } }, @{ name = 'i2'; properties = @{ itemsKeyValue = @{ User = 'b'; Ip = '2' } } }, @{ name = 'i3'; properties = @{ itemsKeyValue = @{ User = 'c'; Ip = '3' } } }) }
                    }
                    return @{ etag = '"e1"'; properties = @{ itemsSearchKey = $script:SearchKey } }
                }
                $wl = [PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'VIP'; Description = ''; Provider = ''; SourcePath = $null; ItemsSearchKey = 'User'; Labels = @(); RawCsvContent = "User,Ip`na,1"; Items = @([ordered]@{ User = 'a'; Ip = '1' }, [ordered]@{ User = 'b'; Ip = '9' }) }
                Invoke-DroverClient -Client $client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
                $script:Http -join ' | ' | Should -Be 'PUT Vip | PUT Vip/watchlistItems/i2 | DELETE Vip/watchlistItems/i3'
                $script:Bodies[0].properties.ContainsKey('rawContent') | Should -BeFalse
                $script:Bodies[0].etag | Should -Be '"e1"'
                $script:Bodies[1].properties.itemsKeyValue.Ip | Should -Be '9'

                # No rows in the file: settings only
                $script:Http.Clear(); $wl.Items = @()
                Invoke-DroverClient -Client $client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
                $script:Http -join ' | ' | Should -Be 'PUT Vip'

                # A different search key means starting again
                $script:Http.Clear(); $script:SearchKey = 'Ip'
                Invoke-DroverClient -Client $client -Action 'UpsertWatchlist' -Payload @{ Watchlist = $wl }
                $script:Http -join ' | ' | Should -Be 'DELETE Vip | PUT Vip'
            }
        }
    }

    Context 'Loading watchlists and .kql files the way the CLI does' {
        It 'Reports blank and repeated CSV columns instead of losing data or stopping' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                $load = { param([string]$Csv, [hashtable]$With = @{}) Set-Content -LiteralPath "$Dir/w.csv" -Value $Csv; $c = @{ alias = 'Vip' }; foreach ($k in $With.Keys) { $c[$k] = $With[$k] }; Load-DroverWatchlistFromFile -Config $c -ResolvedPath "$Dir/w.csv" }
                $codes = { param($Wl) $rep = New-DroverValidationReport; Invoke-DroverValidateWatchlist -Watchlist $Wl -Report $rep; @($rep.Issues | ForEach-Object { "$($_.Code) $($_.Message)" }) -join '; ' }
                & $codes (& $load "User,Ip,ip`na,1,2") | Should -BeLike "DR-WL-010*repeats the column name 'Ip'*"
                & $codes (& $load "User,,Ip`na,x,1") | Should -BeLike 'DR-WL-010*empty column name*'
                & $codes (& $load "User,Ip`na,1") | Should -BeExactly ''
                $wl = & $load "User,Note`n`"a, b`",`"say `"`"hi`"`"`"`n`"line1`nline2`",x"
                $wl.Items.Count | Should -Be 2
                $wl.Items[0]['User'] | Should -BeExactly 'a, b'
                $wl.Items[0]['Note'] | Should -BeExactly 'say "hi"'
                $wl.Items[1]['User'] | Should -Match 'line1\s+line2'
                $wl.ItemsSearchKey | Should -Be 'User'
                (& $load "User,Ip`na,1" @{ itemsSearchKey = 'Ip' }).ItemsSearchKey | Should -Be 'Ip'
                (& $load 'User,Ip').Items.Count | Should -Be 0
            }
        }

        It 'Uses the ID in a .kql header but keeps what older releases deployed without it' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                Set-Content -LiteralPath "$Dir/h.kql" -Value "// id: my-hunt`n// name: Odd logons`n// ATT&CK: T1078 - Valid Accounts, t1110.003`nSigninLogs | take 1"
                Set-Content -LiteralPath "$Dir/p.kql" -Value "// id: my-parser`n// alias: OddParser`nSigninLogs"
                $bundle = { Load-DroverBundle -Manifest @{ name = 'b'; huntingQueries = @('h.kql'); parsers = @('p.kql') } -BaseDir $Dir }
                $b = & $bundle
                $b.HuntingQueries[0].Techniques -join ',' | Should -Be 'T1078,T1110.003'
                $mock = New-DroverMockClient -WorkspaceName 'ws-kql'
                [void](Invoke-DroverDeployBundle -Bundle $b -Client $mock)
                Resolve-DroverSearchId $b.HuntingQueries[0] 'hunt' | Should -Be 'my-hunt'
                Resolve-DroverSearchId $b.Parsers[0] 'parser' | Should -Be 'my-parser'

                # A workspace that release 0.3.0 deployed to, where both were named after the content
                $old = New-DroverMockClient -WorkspaceName 'ws-kql-old'
                $huntId = (Get-DroverDeterministicGuid 'hunt:Odd logons').ToString('D'); $parserId = (Get-DroverDeterministicGuid 'parser:OddParser').ToString('D')
                $old.HuntingQueries.Add([PSCustomObject]@{ Id = $huntId; DisplayName = 'Odd logons'; Category = 'Hunting Queries'; Description = ''; Query = 'old'; Tactics = @(); Techniques = @() })
                $old.Parsers.Add([PSCustomObject]@{ Id = $parserId; DisplayName = 'p'; FunctionAlias = 'OddParser'; FunctionParameters = ''; Category = 'Parsers'; Description = ''; Query = 'old' })
                [void](Invoke-DroverDeployBundle -Bundle (& $bundle) -Client $old)
                $old.HuntingQueries.Count | Should -Be 1
                $old.Parsers.Count | Should -Be 1
                $old.HuntingQueries[0].Query | Should -Match 'SigninLogs'
            }
        }

        It 'Keeps alert properties set in the portal unless the file sets them' {
            InModuleScope Drover {
                $live = @{ alertDetailsOverride = @{ alertDisplayNameFormat = 'x'; alertDynamicProperties = @(@{ alertProperty = 'AlertLink'; value = 'Url' }) } }
                $rule = New-DroverAnalyticRuleObject -Id '11111111-1111-4111-8111-111111111111' -DisplayName 'R' -Query 'T' -AlertDetailsOverride @{ alertDisplayNameFormat = 'x' }
                $props = (Build-DroverAnalyticRulePayload $rule).properties
                Merge-DroverAlertDynamicProperties $live $props
                $props['alertDetailsOverride']['alertDynamicProperties'][0]['value'] | Should -Be 'Url'
                $rule.AlertDetailsOverride.ContainsKey('alertDynamicProperties') | Should -BeFalse

                $current = ConvertFrom-DroverArmAnalyticRule -ArmObject @{ name = $rule.Id; kind = 'Scheduled'; properties = @{ displayName = 'R'; query = 'T'; severity = 'Medium'; alertDetailsOverride = $live.alertDetailsOverride } }
                $rule.Severity = 'Medium'; $rule.Enabled = $current.Enabled
                (Compare-DroverAnalyticRule -Current $current -Desired $rule).Reason | Should -Not -Match 'alertDetailsOverride'
                $rule.AlertDetailsOverride = @{ alertDisplayNameFormat = 'x'; alertDynamicProperties = @(@{ alertProperty = 'AlertLink'; value = 'Other' }) }
                (Compare-DroverAnalyticRule -Current $current -Desired $rule).Reason | Should -Match 'alertDetailsOverride'
            }
        }

        It 'Keeps comments inside a .kql query and drops the header' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                Set-Content -LiteralPath "$Dir/c.kql" -Value "// name: C`n`n// more prose`nT`n// why this filter`n| where A == 1"
                (Load-DroverHuntingQueriesFromFile "$Dir/c.kql" | ForEach-Object { $_ }).Query | Should -BeExactly "T`n// why this filter`n| where A == 1"
                (Load-DroverParserFromFile "$Dir/c.kql").Query | Should -BeExactly "T`n// why this filter`n| where A == 1"
            }
        }

        It 'Says when it skips a hunting query without a query' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                Set-Content -LiteralPath "$Dir/empty.yaml" -Value "name: Retired hunt`ndescription: d"
                Set-Content -LiteralPath "$Dir/empty.kql" -Value '// name: Retired too'
                $b = Load-DroverBundle -Manifest @{ name = 'b'; huntingQueries = @('empty.yaml', 'empty.kql') } -BaseDir $Dir
                $b.HuntingQueries.Count | Should -Be 0
                $b.LoadWarnings -join "`n" | Should -Match "'Retired hunt'"
                $b.LoadWarnings -join "`n" | Should -Match "'Retired too'"
            }
        }
    }

    Context 'Exporting a workspace' {
        It 'Writes nested YAML that reads back exactly' {
            InModuleScope Drover {
                $value = [ordered]@{
                    entityMappings = @([ordered]@{ entityType = 'Account'; fieldMappings = @([ordered]@{ identifier = 'Name'; columnName = 'A' }, [ordered]@{ identifier = 'Sid'; columnName = 'S' }) }, [ordered]@{ entityType = 'IP'; fieldMappings = @([ordered]@{ identifier = 'Address'; columnName = 'Ip' }) })
                    nested = [ordered]@{ deep = [ordered]@{ list = @('a', 'b'); empty = @(); none = [ordered]@{} } }
                    text = @('yes', 'no', '1.10', '007', '2027-01-01', '- dash', 'a: b', '# hash', "it's", 'say "hi"', 'C:\temp', ' lead', 'trail ', "tab`there", '', '1e3', '?q', 'Zürich – 日本')
                    query = "// c: d`nT`n    | where A == `"x`"`n`n| take 1"
                    indented = "  starts indented`nthen not \d+ `"q`""
                    list = @([ordered]@{ query = "line 1`nline 2"; on = $true; n = 5 })
                }
                $yaml = ConvertTo-DroverYaml $value
                $yaml | Should -Not -Match 'System\.'
                $back = ConvertFrom-DroverYaml $yaml
                ($back | ConvertTo-Json -Depth 12) | Should -BeExactly ($value | ConvertTo-Json -Depth 12)
            }
        }

        It 'Reads folded text and escapes as YAML defines them' {
            InModuleScope Drover {
                $read = { param([string]$Yaml) (ConvertFrom-DroverYaml $Yaml)['q'] }
                & $read "q: >-`n  one`n  two`n`n  three`n`n`n  four" | Should -BeExactly "one two`nthree`n`nfour"
                # Indented lines are never joined, so a // comment cannot swallow the next line
                & $read "q: >-`n  // note`n`n  T`n    | where A == 1`n    | take 1`n`n  | project A" | Should -BeExactly "// note`nT`n  | where A == 1`n  | take 1`n`n| project A"
                & $read "q: >`n  one`n  two`nz: 1" | Should -BeExactly "one two`n"
                & $read 'q: "caf\u00e9 \x41 \U0001F600 \\d \q"' | Should -BeExactly "caf$([char]0xe9) A $([char]::ConvertFromUtf32(0x1F600)) \d \q"
            }
        }

        It 'Plans no changes when an export is compared with the workspace it came from' {
            InModuleScope Drover -Parameters @{ Dir = "$TestDrive" } {
                param($Dir)
                $mock = New-DroverMockClient -WorkspaceName 'ws-export'
                $rule = @{ name = '11111111-1111-4111-8111-111111111111'; kind = 'Scheduled'; properties = @{
                    displayName = "Odd: 'logons' & more"; description = "One: two`n`n- three"; severity = 'High'; enabled = $true; query = "// note`nSigninLogs`n    | where A matches regex @`"^\d+`"`n`n| project A, B"
                    queryFrequency = 'PT1H'; queryPeriod = 'P1D'; triggerOperator = 'GreaterThan'; triggerThreshold = 3; tactics = @('Execution'); techniques = @('T1059'); suppressionDuration = 'PT5H'; suppressionEnabled = $false
                    entityMappings = @(@{ entityType = 'Account'; fieldMappings = @(@{ identifier = 'Name'; columnName = 'A' }, @{ identifier = 'UPNSuffix'; columnName = 'B' }) }); customDetails = @{ User = 'A' }
                    alertDetailsOverride = @{ alertDisplayNameFormat = 'Hit {{A}}: now'; alertDynamicProperties = @(@{ alertProperty = 'AlertLink'; value = 'B' }) }
                    incidentConfiguration = @{ createIncident = $true; groupingConfiguration = @{ enabled = $true; reopenClosedIncident = $false; lookbackDuration = 'PT5H'; matchingMethod = 'Selected'; groupByEntities = @('Account'); groupByAlertDetails = @(); groupByCustomDetails = @('User') } } } }
                $mock.AnalyticRules.Add((ConvertFrom-DroverArmAnalyticRule -ArmObject (ConvertFrom-DroverJson ($rule | ConvertTo-Json -Depth 20))))
                $mock.HuntingQueries.Add([PSCustomObject]@{ Id = 'hunt-1'; DisplayName = 'Hunt: one'; Category = 'Hunting Queries'; Description = 'd: e'; Query = "T`n| take 1"; Tactics = @('Execution'); Techniques = @('T1059') })
                $mock.Parsers.Add([PSCustomObject]@{ Id = 'parser-1'; DisplayName = 'P'; FunctionAlias = 'MyP'; FunctionParameters = 'a:string'; Category = 'Parsers'; Description = ''; Query = "T`n| take 1" })
                $deep = @{ conditionType = 'Boolean'; conditionProperties = @{ operator = 'And'; innerConditions = @(@{ conditionType = 'Property'; conditionProperties = @{ propertyName = 'IncidentTitle'; operator = 'Contains'; propertyValues = @('x: y', '5') } }) } }
                $mock.AutomationRules.Add([PSCustomObject]@{ Id = '22222222-2222-4222-8222-222222222222'; DisplayName = 'Close: test'; Order = 2; Enabled = $false; TriggersOn = 'Incidents'; TriggersWhen = 'Created'; ExpirationTimeUtc = $null; Conditions = @($deep); Actions = @(@{ order = 1; actionType = 'ModifyProperties'; actionConfiguration = @{ status = 'Closed'; labels = @(@{ labelName = 'auto'; labelType = 'User' }) } }) })
                $mock.Watchlists.Add([PSCustomObject]@{ Alias = 'Vip'; DisplayName = 'VIPs: all'; Description = 'who'; Provider = 'SecOps'; ItemsSearchKey = 'User'; Labels = @('soc', 'tier0') })
                $mock.WatchlistItems['Vip'] = @([ordered]@{ User = 'a, b'; Note = 'say "hi"' }, [ordered]@{ User = 'c'; Note = "two`nlines" })
                $mock.Workbooks.Add([PSCustomObject]@{ Id = '33333333-3333-4333-8333-333333333333'; DisplayName = 'Board'; Category = 'sentinel'; Version = 'Notebook/1.0'; SerializedData = '{"version":"Notebook/1.0","items":[{"content":{"query":"T | take 1"}}]}'; Tags = @{} })
                $mock.InstalledPackages.Add([PSCustomObject]@{ ContentId = 'azuresentinel.pack'; DisplayName = 'Pack'; Version = '3.0.1'; ContentKind = 'Solution' })

                $manifest = Invoke-DroverExportBundle -Client $mock -OutputDirectory "$Dir/export"
                $bundle = Load-DroverBundleFromManifest $manifest
                $bundle.Watchlists[0].Provider | Should -Be 'SecOps'
                $plan = Build-DroverDeploymentPlan -Bundle $bundle -Client $mock
                ($plan.Items | ForEach-Object { $_.ResourceType } | Sort-Object) -join ',' | Should -Be 'AnalyticRule,AutomationRule,ContentHubSolution,HuntingQuery,KqlParser,Watchlist,Workbook'
                @($plan.Items | Where-Object Operation -ne 'Unchanged' | ForEach-Object { "$($_.ResourceType): $($_.Reason)" }) -join '; ' | Should -BeExactly ''
                Invoke-DroverExportBundle -Client $mock -OutputDirectory "$Dir/export" | Should -Be $manifest -Because 'a repeated export replaces its own manifest'

                [void](Invoke-DroverExportBundle -Client $mock -OutputDirectory "$Dir/enabled" -EnabledOnly $true)
                Test-Path "$Dir/enabled/automation-rules" | Should -BeFalse
                [void](Invoke-DroverExportBundle -Client $mock -OutputDirectory "$Dir/rules" -AnalyticRulesOnly $true)
                Test-Path "$Dir/rules/watchlists" | Should -BeFalse
            }
        }
    }

    Context 'Rules that come with a Content Hub solution' {
        BeforeEach {
            $script:HubMock = New-DroverMockClient -WorkspaceName 'ws-hub'
            $tpl = { param([string]$Id, [string]$Name, [hashtable]$Props = @{}, [string]$Package = 'pack.a') $p = @{ displayName = $Name; severity = 'Low'; query = 'T'; queryFrequency = 'PT1H'; queryPeriod = 'PT1H'; triggerOperator = 'GreaterThan'; triggerThreshold = 0 }; foreach ($k in $Props.Keys) { $p[$k] = $Props[$k] }
                [PSCustomObject]@{ ContentId = $Id; PackageId = $Package; DisplayName = $Name; ContentKind = 'AnalyticsRule'; Version = '1.2.0'; MainTemplate = @{ parameters = @{}; variables = @{ prefix = 'Pack' }; resources = @(@{ type = 'Microsoft.SecurityInsights/AlertRuleTemplates'; name = $Id; kind = 'Scheduled'; properties = $p }) } } }
            $script:HubMock.ContentTemplates.Add((& $tpl 't1' 'Odd logon' @{ description = "[replace(trim(' a-b '), '-', variables('prefix'))]" }))
            $script:HubMock.ContentTemplates.Add((& $tpl 't2' 'Odd process'))
            $script:HubMock.ContentTemplates.Add((& $tpl 't3' 'Broken' @{ query = "[variables('missing')]" }))
            $script:HubMock.ContentTemplates.Add((& $tpl 't9' 'Someone else' @{} 'pack.b'))
            Set-DroverTestClient -Client $script:HubMock
        }

        It 'Creates them when asked, and honours every switch' {
            $res = @(Install-DroverContentHubSolution -ContentId 'pack.a')
            $script:HubMock.AnalyticRules.Count | Should -Be 0
            $res = @(Install-DroverContentHubSolution -ContentId 'pack.a' -DeployAnalyticRules -EnableRules -IncludeTemplate 'odd' -ExcludeTemplate 't2' -SeverityOverride 'high')
            $res.ResourceType | Should -Be @('ContentHubSolution', 'ContentHubAnalyticRule')
            $rule = $script:HubMock.AnalyticRules[0]
            $script:HubMock.AnalyticRules.Count | Should -Be 1
            "$($rule.DisplayName)|$($rule.Enabled)|$($rule.Severity)|$($rule.AlertRuleTemplateName)|$($rule.TemplateVersion)|$($rule.Description)" | Should -Be 'Odd logon|True|High|t1|1.2.0|aPackb'
        }

        It 'Reports a template it cannot resolve and still creates the others, switched off by default' {
            $res = @(Install-DroverContentHubSolution -ContentId 'pack.a' -DeployAnalyticRules)
            ($res | Where-Object { -not $_.Succeeded }).Message | Should -Match "could not be resolved.*missing"
            ($script:HubMock.AnalyticRules | ForEach-Object { "$($_.DisplayName):$($_.Enabled)" } | Sort-Object) -join ',' | Should -Be 'Odd logon:False,Odd process:False'
        }

        It 'Never switches off, overwrites or duplicates a rule' {
            [void](Install-DroverContentHubSolution -ContentId 'pack.a' -DeployAnalyticRules -IncludeTemplate 't1')
            $tuned = $script:HubMock.AnalyticRules[0]; $tuned.Enabled = $true; $tuned.Severity = 'High'; $tuned.Query = "T`n| where Account != 'svc'"; $tuned.TemplateVersion = '1.0.0'
            $portal = New-DroverAnalyticRule -Id 'bbbbbbbb-1111-4111-8111-111111111111' -DisplayName 'Made in the portal' -Kind 'Scheduled' -Severity 'High' -Enabled $true -Query 'T' -QueryFrequency 'PT1H'
            $portal.AlertRuleTemplateName = 't2'
            $script:HubMock.AnalyticRules.Add($portal)
            $res = @(Install-DroverContentHubSolution -ContentId 'pack.a' -DeployAnalyticRules -ExcludeTemplate 't3')
            $script:HubMock.AnalyticRules.Count | Should -Be 2
            @($script:HubMock.AnalyticRules | Where-Object { -not $_.Enabled }).Count | Should -Be 0
            ($res | Where-Object Action -eq 'Skipped').DisplayName | Should -Be @('Odd logon', 'Made in the portal')
            ($res | Where-Object DisplayName -eq 'Odd logon').Message | Should -Match 'Already deployed as v1.0.0. Update-DroverRuleTemplate brings it to v1.2.0'
            $kept = $script:HubMock.AnalyticRules | Where-Object AlertRuleTemplateName -eq 't1'
            "$($kept.Severity)|$($kept.TemplateVersion)" | Should -Be 'High|1.0.0'
            $kept.Query | Should -Match "Account != 'svc'"

            # Asked to enable it, Drover changes nothing else
            $kept.Enabled = $false
            (Install-DroverContentHubSolution -ContentId 'pack.a' -DeployAnalyticRules -EnableRules -IncludeTemplate 't1' | Where-Object ResourceType -eq 'ContentHubAnalyticRule').Action | Should -Be 'Enabled'
            $kept = $script:HubMock.AnalyticRules | Where-Object AlertRuleTemplateName -eq 't1'
            "$($kept.Enabled)|$($kept.Severity)|$($kept.TemplateVersion)" | Should -Be 'True|High|1.0.0'
        }

        It 'Creates them from a manifest too' {
            InModuleScope Drover -Parameters @{ C = $script:HubMock } {
                param($C)
                $bundle = Load-DroverBundle -Manifest @{ name = 'b'; contentHub = @(@{ contentId = 'pack.a'; deployAnalyticRuleTemplates = $true; enableDeployedRules = $true; includeTemplates = @('t2'); severityOverride = 'Medium' }) } -BaseDir ([System.IO.Path]::GetTempPath())
                $sum = Invoke-DroverDeployBundle -Bundle $bundle -Client $C
                $sum.FailedCount | Should -Be 0
                "$($C.AnalyticRules[0].DisplayName)|$($C.AnalyticRules[0].Enabled)|$($C.AnalyticRules[0].Severity)" | Should -Be 'Odd process|True|Medium'
                [void](Invoke-DroverDeployBundle -Bundle $bundle -Client (New-DroverMockClient -WorkspaceName 'ws-dry') -DryRun $true)
            }
        }
    }

    Context 'Backups in blob storage and drift attribution' {
        It 'Keeps the newest backups of this workspace and touches nothing else' {
            InModuleScope Drover {
                $mock = New-DroverMockClient -WorkspaceName 'ws'
                Mock Get-DroverRequiredClient { $mock }
                $folder = Get-DroverBackupFolder $mock.Target 'nightly/'
                $folder | Should -Be "nightly/$($mock.Target.SubscriptionId)/rg-mock/ws/"
                $script:Blobs = [System.Collections.Generic.List[string]]::new()
                foreach ($n in '20260101T000000Z.zip', '20260301T000000Z.zip', '20260201T000000Z.zip', 'notes.txt', 'mine.zip', 'old/20250101T000000Z.zip') { $script:Blobs.Add("$folder$n") }
                foreach ($n in "$($folder.TrimEnd('/'))-prod/20250101T000000Z.zip", 'nightly/ws-20250101-000000Z.zip') { $script:Blobs.Add($n) }
                $script:Deleted = [System.Collections.Generic.List[string]]::new()
                Mock Invoke-DroverBlobRequest {
                    if ($Method -eq 'PUT') { $script:Blobs.Add($BlobName); return }
                    if ($Method -eq 'DELETE') { $script:Deleted.Add($BlobName); return }
                    # Two pages, with the byte order mark Azure sends
                    $all = @($script:Blobs | Where-Object { $_.StartsWith($ListPrefix) }); $half = [int]($all.Count / 2)
                    $page = if ($Marker) { $all[$half..($all.Count - 1)] } else { $all[0..($half - 1)] }
                    [PSCustomObject]@{ Content = [char]0xFEFF + "<?xml version=`"1.0`" encoding=`"utf-8`"?><EnumerationResults><Blobs>$(($page | ForEach-Object { "<Blob><Name>$_</Name></Blob>" }) -join '')</Blobs><NextMarker>$(if (-not $Marker) { 'more' })</NextMarker></EnumerationResults>" }
                }
                [void](Backup-DroverWorkspace -StorageAccount 'stacct' -Container 'backups' -Prefix 'nightly/' -WhatIf -Keep 1)
                $script:Deleted.Count | Should -Be 0
                [void](Backup-DroverWorkspace -StorageAccount 'stacct' -Container 'backups' -Prefix 'nightly/')
                $script:Deleted.Count | Should -Be 0
                [void](Backup-DroverWorkspace -StorageAccount 'stacct' -Container 'backups' -Prefix 'nightly/' -Keep 3)
                # The upload is one of the three kept
                $script:Deleted -join ',' | Should -Be "${folder}20260201T000000Z.zip,${folder}20260101T000000Z.zip"

                # An incomplete backup deletes nothing, however few are to be kept
                $script:Deleted.Clear()
                $script:RealClient = ${function:Invoke-DroverClient}
                Mock Invoke-DroverClient { & $script:RealClient @PesterBoundParameters }
                Mock Invoke-DroverClient { throw 'Forbidden' } -ParameterFilter { $Action -eq 'ListRawResources' -and $Payload.Kind -eq 'alertRules' }
                [void](Backup-DroverWorkspace -StorageAccount 'stacct' -Container 'backups' -Prefix 'nightly/' -Keep 1 -WarningVariable warned -WarningAction SilentlyContinue)
                $script:Deleted.Count | Should -Be 0
                "$warned" | Should -Match 'Older backups were kept'
                @(Get-DroverBackupGaps -Warnings @('dataConnectors: not backed up (x)')).Count | Should -Be 0
                @(Get-DroverBackupGaps -Warnings @("watchlist 'Vip' items: not backed up (x)")).Count | Should -Be 1
            }
        }

        It 'Builds a list request with the prefix escaped' {
            InModuleScope Drover {
                Mock Get-DroverAccessToken { 'tok' }
                Mock Invoke-WebRequest { $script:Uri = ([Uri]$Uri).AbsoluteUri; $script:Verb = $Method }
                $client = @{ Target = [PSCustomObject]@{ ManagementEndpoint = 'https://management.azure.com' }; TokenCache = @{} }
                Invoke-DroverBlobRequest -Client $client -Method 'GET' -StorageAccount 'stacct' -Container 'backups' -ListPrefix 'a b/c&d/' -Marker 'x=1'
                $script:Uri | Should -Be 'https://stacct.blob.core.windows.net/backups?restype=container&comp=list&prefix=a%20b%2Fc%26d%2F&marker=x%3D1'
            }
        }

        It 'Says who changed a drifted resource, and notices changed watchlist settings' {
            InModuleScope Drover {
                $mock = New-DroverMockClient -WorkspaceName 'ws-attr'
                $id = '11111111-1111-4111-8111-111111111111'
                $rule = { param($Q) New-DroverAnalyticRuleObject -Id $id -DisplayName 'R' -Query $Q -Severity 'High' -Enabled $true }
                $wl = { param($Name) [PSCustomObject]@{ Alias = 'Vip'; DisplayName = $Name; Description = ''; Provider = 'Drover'; SourcePath = $null; ItemsSearchKey = 'User'; Labels = @(); DefaultDuration = 'P14D'; RawCsvContent = 'User'; Items = @([ordered]@{ User = 'a' }) } }
                $mock.AnalyticRules.Add((& $rule 'Portal | take 1'))
                Invoke-DroverClient -Client $mock -Action 'UpsertWatchlist' -Payload @{ Watchlist = (& $wl 'Renamed in the portal') }
                $mock.QueryHandler = { param($kql, $ts) if ($kql -like 'AzureActivity*') { [PSCustomObject]@{ Rows = @(@{ Leaf = '11111111-1111-4111-8111-111111111111'; Caller = 'sam@contoso.com'; OperationNameValue = 'MICROSOFT.SECURITYINSIGHTS/ALERTRULES/WRITE'; TimeGenerated = '2026-12-01T00:00:00Z' }) } } else { [PSCustomObject]@{ Rows = @() } } }
                $bundle = Load-DroverBundle -Manifest @{ name = 'b' } -BaseDir ([System.IO.Path]::GetTempPath())
                $bundle.AnalyticRules = @(& $rule 'Repo | take 1'); $bundle.Watchlists = @(& $wl 'VIPs')
                $report = Invoke-DroverDriftDetect -Bundle $bundle -Client $mock -Attribute $true
                ($report.Items | Where-Object ResourceType -eq 'AnalyticRule').Detail | Should -Match 'last changed by sam@contoso.com at 2026-12-01'
                ($report.Items | Where-Object ResourceType -eq 'Watchlist').Detail | Should -Match 'displayName'
                (Invoke-DroverDriftDetect -Bundle $bundle -Client $mock).Items[0].Detail | Should -Not -Match 'last changed'
                $mock.QueryHandler = { throw 'No access' }
                (Invoke-DroverDriftDetect -Bundle $bundle -Client $mock -Attribute $true).Warnings -join ' ' | Should -Match 'Attribution unavailable.*No access'
            }
        }
    }

    Context 'Applying a reviewed plan' {
        It 'Deploys what was reviewed, and refuses it once the files have changed' {
            $mock = New-DroverMockClient -WorkspaceName 'ws-reviewed'
            Set-DroverTestClient -Client $mock
            $dir = Join-Path $TestDrive 'reviewed'
            New-Item -ItemType Directory -Path (Join-Path $dir 'rules') -Force | Out-Null
            $rule = { param([string]$Name, [string]$Query) Set-Content -LiteralPath (Join-Path $dir "rules/$Name.yaml") -Value "id: $([guid]::NewGuid())`nname: $Name`ndescription: d`nseverity: High`nkind: Scheduled`nqueryFrequency: 1h`nqueryPeriod: 1h`ntriggerOperator: gt`ntriggerThreshold: 0`ntactics: [Execution]`nrelevantTechniques: [T1059]`nquery: $Query" }
            & $rule 'one' 'SecurityEvent | where EventID == 1'
            Set-Content -LiteralPath (Join-Path $dir 'vip.csv') -Value "User`na"
            Set-Content -LiteralPath (Join-Path $dir 'feed.txt') -Value 'evil.example'
            $manifest = Join-Path $dir 'drover.yaml'; $planFile = Join-Path $dir 'plan.json'
            Set-Content -LiteralPath $manifest -Value "version: 1`nname: b`nanalyticRules:`n  - rules/*.yaml`nwatchlists:`n  - path: vip.csv`n    alias: Vip`n    itemsSearchKey: User`nthreatIntel:`n  - path: feed.txt`n    source: f"
            [void](Get-DroverPlan -ManifestPath $manifest -PlanOut $planFile)
            $original = [System.IO.File]::ReadAllText((Join-Path $dir 'rules/one.yaml'))

            $changes = [ordered]@{
                'a changed query'  = { Set-Content -LiteralPath (Join-Path $dir 'rules/one.yaml') -Value $original.Replace('EventID == 1', 'EventID == 2') }
                'a rule added'     = { & $rule 'two' 'SigninLogs | take 1' }
                'a watchlist row'  = { Add-Content -LiteralPath (Join-Path $dir 'vip.csv') -Value 'b' }
                'an indicator'     = { Add-Content -LiteralPath (Join-Path $dir 'feed.txt') -Value 'bad.example' }
            }
            foreach ($name in $changes.Keys) {
                & $changes[$name]
                { Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -WarningAction SilentlyContinue } | Should -Throw '*changed since this plan was reviewed*' -Because $name
                $mock.WriteCalls.Count | Should -Be 0 -Because $name
                [System.IO.File]::WriteAllText((Join-Path $dir 'rules/one.yaml'), $original)
                Remove-Item -LiteralPath (Join-Path $dir 'rules/two.yaml') -ErrorAction SilentlyContinue
                Set-Content -LiteralPath (Join-Path $dir 'vip.csv') -Value "User`na"
                Set-Content -LiteralPath (Join-Path $dir 'feed.txt') -Value 'evil.example'
            }

            # A plan that does not say what it covers cannot approve anything
            $old = Get-Content -LiteralPath $planFile -Raw | ConvertFrom-Json
            InModuleScope Drover -Parameters @{ Old = $old; M = $manifest } { param($Old, $M) $Old.contentSha256 = ''; { Assert-DroverPlanCovers $Old (Load-DroverBundleFromManifest $M) } | Should -Throw '*older Drover version*' }

            # Same files from another folder, as in a later pipeline stage
            $elsewhere = Join-Path $TestDrive 'elsewhere'
            Copy-Item -LiteralPath $dir -Destination $elsewhere -Recurse
            $sum = Import-DroverBundle -ManifestPath (Join-Path $elsewhere 'drover.yaml') -PlanIn $planFile -WarningAction SilentlyContinue
            $sum.FailedCount | Should -Be 0
            $mock.AnalyticRules.Count | Should -Be 1

            # Applied already, so using it again is harmless
            (Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -WarningAction SilentlyContinue).FailedCount | Should -Be 0

            # Another plan changes the rule. A portal edit after the review stops it, and so does the rule being gone
            Set-Content -LiteralPath (Join-Path $dir 'rules/one.yaml') -Value $original.Replace('EventID == 1', 'EventID == 2')
            [void](Get-DroverPlan -ManifestPath $manifest -PlanOut $planFile)
            $mock.WriteCalls.Clear()
            $mock.AnalyticRules[0].Severity = 'Low'
            { Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -WarningAction SilentlyContinue } | Should -Throw "*workspace has changed since this plan was reviewed*AnalyticRule 'one' was changed*"
            $kept = $mock.AnalyticRules[0]; $mock.AnalyticRules.Clear()
            { Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -WarningAction SilentlyContinue } | Should -Throw "*AnalyticRule 'one' was deleted*"
            $mock.WriteCalls.Count | Should -Be 0
            $kept.Severity = 'High'; $mock.AnalyticRules.Add($kept)
            (Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -WarningAction SilentlyContinue).FailedCount | Should -Be 0
            $mock.AnalyticRules[0].Query | Should -Match 'EventID == 2'

            # A deletion is refused too when the rule has changed since the review
            $state = Join-Path $dir 'state.json'
            [void](Import-DroverBundle -ManifestPath $manifest -StatePath $state -WarningAction SilentlyContinue)
            Remove-Item -LiteralPath (Join-Path $dir 'rules/one.yaml')
            Set-Content -LiteralPath $manifest -Value ([System.IO.File]::ReadAllText($manifest).Replace('rules/*.yaml', 'rules'))
            [void](Get-DroverPlan -ManifestPath $manifest -StatePath $state -Prune -PlanOut $planFile)
            $mock.AnalyticRules[0].Severity = 'Low'
            { Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -StatePath $state -Prune -WarningAction SilentlyContinue } | Should -Throw "*AnalyticRule 'one', which would be deleted, was changed*"
            $mock.AnalyticRules.Count | Should -Be 1
            $mock.AnalyticRules[0].Severity = 'High'
            (Import-DroverBundle -ManifestPath $manifest -PlanIn $planFile -StatePath $state -Prune -WarningAction SilentlyContinue).FailedCount | Should -Be 0
            $mock.AnalyticRules.Count | Should -Be 0
        }
    }

    Context 'Upgrading rules from Content Hub templates' {
        BeforeEach {
            $script:TplMock = New-DroverMockClient -WorkspaceName 'ws-upgrade-tpl'
            $live = New-DroverAnalyticRule -Id 'aaaaaaaa-1111-4111-8111-111111111111' -DisplayName 'My name for it' -Kind 'Scheduled' -Severity 'High' -Enabled $true -Query 'SecurityEvent | where EventID == 1' -QueryFrequency 'PT30M'
            $live.AlertRuleTemplateName = 'tpl-x'; $live.TemplateVersion = '1.0.0'
            $script:TplMock.AnalyticRules.Add($live)
            $script:TplMock.ContentTemplates.Add([PSCustomObject]@{
                ContentId = 'tpl-x'; ContentKind = 'AnalyticsRule'; Version = '2.0.0'
                MainTemplate = @{
                    parameters = @{ workspace = @{ type = 'string' } }
                    variables = @{ ver = '2.0.0' }
                    resources = @(@{
                        type = 'Microsoft.SecurityInsights/AlertRuleTemplates'; name = 'tpl-x'; kind = 'Scheduled'
                        properties = @{ displayName = 'Vendor name'; description = "[concat('For ', parameters('workspace'))]"; severity = 'Low'; enabled = $false; query = 'SecurityEvent | where EventID == 2'; queryFrequency = 'P1D'; queryPeriod = 'P1D'; tactics = @('Execution'); techniques = @('T1059') }
                    })
                }
            })
            Set-DroverTestClient -Client $script:TplMock
        }

        It 'Holds a rule whose query differs until it is reviewed' {
            $res = @(Update-DroverRuleTemplate -WarningAction SilentlyContinue)
            $res[0].Action | Should -Be 'SkippedQueryConflict'
            $res[0].QueryConflict | Should -BeTrue
            $script:TplMock.WriteCalls.Count | Should -Be 0
            $script:TplMock.AnalyticRules[0].TemplateVersion | Should -Be '1.0.0'
        }

        It 'Holds a version that would not run in this workspace, or that it could not check' {
            $script:TplMock.SchemaCache = [PSCustomObject]@{ Tables = @([PSCustomObject]@{ Name = 'SecurityEvent'; Columns = @('TimeGenerated', 'EventId' | ForEach-Object { [PSCustomObject]@{ Name = $_; Type = 'string' } }) }) }
            $warned = $null
            $res = @(Update-DroverRuleTemplate -AcceptTemplateQuery -WarningVariable warned -WarningAction SilentlyContinue)
            $res[0].Action | Should -Be 'GateFailed' -Because 'the new query uses EventID, and this workspace has EventId'
            "$warned" | Should -Match 'was not upgraded to v2.0.0: It would not run here'
            $script:TplMock.WriteCalls.Count | Should -Be 0

            $script:TplMock.SchemaCache.Tables[0].Columns[1].Name = 'EventID'
            $script:Asked = $null
            $script:TplMock.QueryHandler = { param($kql) $script:Asked = $kql; [PSCustomObject]@{ Columns = @(); Rows = @() } }
            (Update-DroverRuleTemplate -AcceptTemplateQuery -WhatIf).Action | Should -Be 'WouldUpgrade'
            $script:Asked | Should -BeExactly "SecurityEvent | where EventID == 2`n| take 0" -Because 'the workspace compiles it, and returns nothing'

            foreach ($case in @{ Status = 400; Says = 'It would not run here. The workspace rejected the new query: Semantic error' }, @{ Status = 503; Says = 'could not be checked against this workspace: Semantic error' }) {
                $script:Status = $case.Status
                $script:TplMock.QueryHandler = { param($kql) $e = [InvalidOperationException]::new("Semantic error`nmore"); $e.Data['StatusCode'] = $script:Status; throw $e }
                $res = @(Update-DroverRuleTemplate -AcceptTemplateQuery -WarningAction SilentlyContinue)
                $res[0].Action | Should -Be 'GateFailed'
                $res[0].Message.Contains($case.Says) | Should -BeTrue -Because $res[0].Message
            }
            $script:TplMock.WriteCalls.Count | Should -Be 0
            $script:TplMock.QueryHandler = $null

            InModuleScope Drover { Mock Get-DroverUpgradeGate { @{ Schema = $null; Functions = @(); Problem = 'No access' } } }
            $res = @(Update-DroverRuleTemplate -AcceptTemplateQuery -WarningAction SilentlyContinue)
            $res[0].Action | Should -Be 'GateFailed'
            $res[0].Message | Should -Match 'could not be read: No access. To upgrade without the check, pass -NoGate'
            $script:TplMock.WriteCalls.Count | Should -Be 0
            (Update-DroverRuleTemplate -AcceptTemplateQuery -NoGate).Action | Should -Be 'Upgraded'
        }

        It 'Takes the vendor content and keeps local settings when accepted' {
            (Update-DroverRuleTemplate -AcceptTemplateQuery -WhatIf).Action | Should -Be 'WouldUpgrade'
            $script:TplMock.AnalyticRules[0].Query | Should -Match 'EventID == 1'

            $res = Update-DroverRuleTemplate -AcceptTemplateQuery
            $res.Action | Should -Be 'Upgraded'
            $res.TemplateChanges | Should -Contain 'query'
            $rule = $script:TplMock.AnalyticRules[0]
            $rule.Query | Should -Be 'SecurityEvent | where EventID == 2'
            $rule.Description | Should -Be 'For ws-upgrade-tpl'
            $rule.Techniques | Should -Be @('T1059')
            $rule.TemplateVersion | Should -Be '2.0.0'
            $rule.DisplayName | Should -Be 'My name for it'
            $rule.Severity | Should -Be 'High'
            $rule.Enabled | Should -BeTrue
            $rule.QueryFrequency | Should -Be 'PT30M'
            @(Update-DroverRuleTemplate).Count | Should -Be 0
        }

        It 'Upgrades without review when an overlay accounts for the local part, and not when it does not' {
            $overlay = Join-Path ([System.IO.Path]::GetTempPath()) "drover-ov-$([Guid]::NewGuid().ToString('N')).yaml"
            [System.IO.File]::WriteAllText($overlay, "rules:`n  tpl-x:`n    queryAppend: '| where Computer != `"lab`"'`n")
            try {
                (Update-DroverRuleTemplate -OverlayPath $overlay -WarningAction SilentlyContinue).Action | Should -Be 'SkippedQueryConflict' -Because 'the live query does not carry the overlay'
                $script:TplMock.AnalyticRules[0].Query += "`n| where Computer != `"lab`""
                (Update-DroverRuleTemplate -OverlayPath $overlay).Action | Should -Be 'Upgraded'
                $script:TplMock.AnalyticRules[0].Query | Should -BeExactly "SecurityEvent | where EventID == 2`n| where Computer != `"lab`""
            }
            finally { Remove-Item -LiteralPath $overlay -ErrorAction SilentlyContinue }
        }

        It 'Leaves a rule alone when its template changed kind, and points out a lookback that is now too short' {
            $resource = $script:TplMock.ContentTemplates[0].MainTemplate.resources[0]
            $resource.kind = 'NRT'
            $res = Update-DroverRuleTemplate -AcceptTemplateQuery -WarningAction SilentlyContinue
            $res.Action | Should -Be 'Blocked'
            $res.Message | Should -Match 'now a NRT rule'
            $script:TplMock.WriteCalls.Count | Should -Be 0
            $script:TplMock.AnalyticRules[0].TemplateVersion | Should -Be '1.0.0'

            $resource.kind = 'Scheduled'; $resource.properties.queryPeriod = 'P14D'
            $script:TplMock.AnalyticRules[0].QueryPeriod = 'PT1H'
            $res = Update-DroverRuleTemplate -AcceptTemplateQuery -WarningVariable warned -WarningAction SilentlyContinue
            $res.Action | Should -Be 'Upgraded'
            "$warned" | Should -Match 'look back P14D, but this rule keeps its queryPeriod of PT1H'
            $res.Message | Should -Match 'look back P14D'
        }

        It 'Never raises the version of a rule it could not upgrade' {
            $script:TplMock.ContentTemplates[0].MainTemplate = $null
            (Update-DroverRuleTemplate -AcceptTemplateQuery).Action | Should -Be 'Skipped'
            $script:TplMock.AnalyticRules[0].TemplateVersion | Should -Be '1.0.0'
        }
    }

    It 'Edits only the requested settings on live rules and reports each outcome' {
        InModuleScope Drover {
            $props = [ordered]@{ severity = 'Low'; query = 'T'; tactics = @('Execution'); futureSetting = @{ a = 1 }; incidentConfiguration = [ordered]@{ createIncident = $true; other = 'keep' } }
            $fields = Edit-DroverRuleProperties -Properties $props -Kind 'Scheduled' -Edit @{ severity = 'High'; createIncident = $false; addTactics = @('Impact'); removeTactics = @('Execution'); queryAppend = '| where A' }
            $fields | Should -Be @('severity', 'incidentConfiguration.createIncident', 'tactics', 'query')
            $props['futureSetting'].a | Should -Be 1
            $props['incidentConfiguration']['other'] | Should -Be 'keep'
            $props['tactics'] | Should -Be @('Impact')
            (Edit-DroverRuleProperties -Properties $props -Kind 'Scheduled' -Edit @{ severity = 'High'; queryAppend = '| where A' }).Count | Should -Be 0
            (Edit-DroverRuleProperties -Properties @{ severity = 'Low' } -Kind 'MicrosoftSecurityIncidentCreation' -Edit @{ severity = 'High'; queryFrequency = 'PT1H' }).Count | Should -Be 0
        }
        $mock = New-DroverMockClient -WorkspaceName 'ws-edit'
        $mock.AnalyticRules.Add((New-DroverAnalyticRule -Id 'bbbbbbbb-1111-4111-8111-111111111111' -DisplayName 'One' -Severity 'Low' -Query 'T' -Techniques @('T1059.001')))
        $mock.AnalyticRules.Add((New-DroverAnalyticRule -Id 'bbbbbbbb-2222-4222-8222-222222222222' -DisplayName 'Two' -Severity 'High' -Query 'T' -Techniques @('T1078')))
        Set-DroverTestClient -Client $mock
        $dry = Set-DroverAnalyticRule -WhereTechnique 'T1059' -Severity High -WhatIf
        $dry.DisplayName | Should -Be 'One'
        $dry.Message | Should -Be 'severity'
        $mock.AnalyticRules[0].Severity | Should -Be 'Low'
        $res = @(Set-DroverAnalyticRule -Name 'One', 'Two' -Severity High)
        ($res | ForEach-Object { $_.Action }) | Should -Be @('Updated', 'Unchanged')
        $mock.AnalyticRules[0].Severity | Should -Be 'High'
    }

    It 'Flags quiet, shrinking, new and unparsed sources and failing connectors' {
        InModuleScope Drover {
            $now = [DateTimeOffset]'2027-01-31T12:00:00Z'
            $mock = New-DroverMockClient -WorkspaceName 'ws-sources'
            foreach ($t in 'Steady', 'Quiet', 'Shrinking', 'Fresh_CL', 'Archive') {
                $mock.Tables.Add([PSCustomObject]@{ Name = $t; Plan = $(if ($t -eq 'Archive') { 'Basic' } else { 'Analytics' }); SubType = ''; Columns = @(@{ Name = 'TimeGenerated' }, @{ Name = 'User' }, @{ Name = 'Action' } | ForEach-Object { [PSCustomObject]$_ }) })
            }
            $mock.Parsers.Add([PSCustomObject]@{ Id = 'p'; FunctionAlias = 'fSteady'; Query = 'Steady | extend X = 1' })
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id '1' -DisplayName 'Via parser' -Enabled $true -Query 'fSteady | take 1'))
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id '2' -DisplayName 'Reads fresh' -Enabled $true -Query 'Fresh_CL | where Action == "User"'))
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id '3' -DisplayName 'Reads archive' -Enabled $true -Query 'Archive | take 1'))
            $script:Queries = [System.Collections.Generic.List[string]]::new()
            $mock.QueryHandler = {
                param($kql)
                $script:Queries.Add($kql)
                $use = { param($Name, $First, $Last, $Hours) @{ DataType = $Name; FirstSeen = $First; LastSeen = $Last; Mb = 300; Hours24 = $Hours } }
                $rows = if ($kql -like '*SentinelHealth*') {
                    @(@{ SentinelResourceName = 'Good'; Status = 'Success'; DestinationTable = 'Steady' }, @{ SentinelResourceName = 'Silent'; Status = 'Success'; DestinationTable = 'Quiet' }, @{ SentinelResourceName = 'Bad'; Status = 'Failure'; Failures = 4 })
                }
                elseif ($kql -like '*startofday*') { 1..6 | ForEach-Object { @{ DataType = 'Shrinking'; Day = "2027-01-$(24 + $_)T00:00:00Z"; Mb = $(if ($_ -eq 6) { 1 } else { 10 }) } } }
                elseif ($kql -like 'Usage*') {
                    @((& $use 'Steady' '2027-01-01T13:00:00Z' '2027-01-31T11:00:00Z' 24), (& $use 'Quiet' '2027-01-01T13:00:00Z' '2027-01-29T11:00:00Z' 0), (& $use 'Shrinking' '2027-01-01T13:00:00Z' '2027-01-31T11:00:00Z' 24),
                      (& $use 'Fresh_CL' '2027-01-29T00:00:00Z' '2027-01-31T11:00:00Z' 24), (& $use 'Archive' '2027-01-01T13:00:00Z' '2027-01-31T11:00:00Z' 24))
                }
                elseif ($kql -like '*_lagSec*') { @(@{ Rows = 1000; LagP50 = 60; LagP95 = 7200; FutureRows = 50; LastRow = '2027-01-31T11:30:00Z'; LastNonFutureRow = '2027-01-31T11:30:00Z' }) }
                elseif ($kql -like '*bag_keys*') { @(@{ _k = 'User'; Sampled = 100; NonEmpty = 90 }, @{ _k = 'Action'; Sampled = 100; NonEmpty = 0 }) }
                [PSCustomObject]@{ Rows = @($rows) }
            }
            $report = Invoke-DroverSourceHealth -Client $mock -Days 30 -NewSinceDays 7 -IncludeConnectors $true -Now $now
            $flags = @{}
            foreach ($s in $report.Sources) { $flags[$s.Table] = @($s.Flags) -join ',' }
            $flags['Steady'] | Should -BeExactly '' -Because 'a rule reads it through a parser'
            $flags['Quiet'] | Should -BeExactly 'stale,no-detections'
            $flags['Shrinking'] | Should -BeExactly 'volume-drop,no-detections'
            $flags['Archive'] | Should -BeExactly 'rules-on-non-analytics-plan'
            $flags['Fresh_CL'] | Should -BeExactly 'new,latency,future-timestamps,empty-columns,rule-reads-empty-column'
            ($report.Sources | Where-Object Table -eq 'Fresh_CL').RulesReadingEmptyColumns | Should -Be @('Reads fresh: Action')
            $c = @{}
            foreach ($x in $report.Connectors) { $c[$x.Name] = @($x.Flags) -join ',' }
            $c['Good'] | Should -BeExactly ''
            $c['Silent'] | Should -BeExactly 'silent-connector'
            $c['Bad'] | Should -BeExactly 'connector-failing'
            @($script:Queries | Where-Object { $_ -like "*'Steady'*" }).Count | Should -Be 0 -Because 'only new or requested tables are queried directly'

            $script:Queries.Clear()
            $deep = Invoke-DroverSourceHealth -Client $mock -DeepAll $true -Now $now
            @($script:Queries | Where-Object { $_ -like "*'Archive'*" }).Count | Should -Be 0 -Because 'queries on a Basic table cost money'
            ($deep.Warnings -join ' ') | Should -Match 'Archive: Basic plan, deep checks skipped'

            $mock.QueryHandler = { param($kql) throw 'No access' }
            $blind = Invoke-DroverSourceHealth -Client $mock -Tables @('Steady') -Now $now
            $blind.Sources[0].Flags | Should -Not -Contain 'stale' -Because 'Usage could not be read'
        }
    }

    It 'Proposes the same rewrites for retired tables as the CLI' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/table-migrations.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared; Dir = "$TestDrive" } {
            param($Shared, $Dir)
            $file = Join-Path $Dir 'catalog.yaml'
            [System.IO.File]::WriteAllText($file, $Shared.catalog)
            foreach ($c in $Shared.cases) {
                $mock = New-DroverMockClient -WorkspaceName 'ws-rewrites'
                $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id '1' -DisplayName $c.name -Query $c.query))
                $found = Invoke-DroverTableMigrationScan -Client $mock -ExtraCatalogPaths @($file)
                @($found | ForEach-Object { "$($_.LegacyTable) $($_.Kind)" }) -join '; ' | Should -BeExactly ($c.findings -join '; ') -Because $c.name
                foreach ($f in $found) {
                    [string]$f.ProposedQuery | Should -BeExactly $(if ($f.Kind -eq 'manual') { '' } else { $c.proposed }) -Because $c.name
                    $f.Detail.EndsWith($c.detail) | Should -BeTrue -Because "$($c.name): $($f.Detail)"
                }
            }
            foreach ($c in $Shared.badCatalogs) {
                [System.IO.File]::WriteAllText($file, $c.yaml)
                $message = try { [void](Invoke-DroverTableMigrationScan -Client $mock -ExtraCatalogPaths @($file)); 'accepted' } catch { $_.Exception.Message }
                $message.Contains($c.error) | Should -BeTrue -Because "$($c.name): $message"
            }
        }
    }

    It 'Scans hunts, parsers, workbooks, classic logs and playbooks for retired tables' {
        InModuleScope Drover {
            $mock = New-DroverMockClient -WorkspaceName 'ws-migrate'
            $old = 'ThreatIntelligenceIndicator'
            $mock.AnalyticRules.Add((New-DroverAnalyticRuleObject -Id '1' -DisplayName 'Rule' -Query "$old | take 1"))
            $mock.HuntingQueries.Add([PSCustomObject]@{ Id = 'h'; DisplayName = 'Hunt'; Query = "$old | take 2" })
            $mock.Parsers.Add([PSCustomObject]@{ Id = 'p'; FunctionAlias = 'fTi'; Query = $old })
            $mock.Workbooks.Add([PSCustomObject]@{ Id = 'w'; DisplayName = 'Book'; SerializedData = (@{ items = @(@{ content = @{ query = "$old | count" } }, @{ content = @{ items = @(@{ content = @{ query = 'OldApp_CL | count' } }) } }) } | ConvertTo-Json -Depth 10) })
            $mock.Tables.Add([PSCustomObject]@{ Name = 'OldApp_CL'; Plan = 'Analytics'; SubType = 'Classic' })
            $scope = "/subscriptions/$($mock.Target.SubscriptionId)/resourceGroups/rg-play"
            $mock.RawResources["logicApps:$scope"] = @(
                @{ id = "$scope/a"; name = 'Sender'; properties = @{ definition = @{ actions = @{ Send = @{ inputs = @{ host = @{ connection = @{ name = "@parameters('`$connections')['azureloganalyticsdatacollector']" } }; headers = @{ 'Log-Type' = 'OldApp' } } } } } } }
                @{ id = "$scope/b"; name = 'Other'; properties = @{ definition = @{ actions = @{} } } }
            )
            $found = Invoke-DroverTableMigrationScan -Client $mock -PlaybookResourceGroups @('rg-play')
            @($found | ForEach-Object { "$($_.ContentType):$($_.Kind)" } | Sort-Object) | Should -Be @('AnalyticRule:prelude', 'HuntingQuery:prelude', 'Parser:prelude', 'Playbook:data-collector-api', 'Workbook:legacy-ingestion', 'Workbook:prelude')
            ($found | Where-Object ContentType -eq 'Playbook').Detail | Should -Match 'Log-Type: OldApp'

            $rule = ($found | Where-Object ContentType -eq 'AnalyticRule').ProposedQuery
            $rule | Should -Match "let $old = ThreatIntelIndicators"
            $mock.AnalyticRules[0].Query = $rule
            $again = Invoke-DroverTableMigrationScan -Client $mock
            @($again | ForEach-Object { $_.ContentType } | Sort-Object -Unique) | Should -Be @('HuntingQuery', 'Parser', 'Workbook') -Because 'the rewritten query no longer reads the retired table'
            { Invoke-DroverTableMigrationScan -Client $mock -ExtraCatalogPaths @('/no/such.yaml') } | Should -Throw '*catalogue not found*'
        }
    }

    It 'Makes logging commands in names and messages harmless in a pipeline' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/pipeline-output.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $saved = $env:TF_BUILD, $env:GITHUB_ACTIONS
        try {
            InModuleScope Drover -Parameters @{ Cases = $shared.cases } {
                param($Cases)
                $env:TF_BUILD = $null; $env:GITHUB_ACTIONS = $null
                Protect-DroverLogText $Cases[0].text | Should -BeExactly $Cases[0].text -Because 'nothing runs log lines outside a pipeline'
                foreach ($name in 'TF_BUILD', 'GITHUB_ACTIONS') {
                    $env:TF_BUILD = $null; $env:GITHUB_ACTIONS = $null
                    Set-Item "Env:$name" 'True'
                    foreach ($c in $Cases) {
                        Protect-DroverLogText $c.text | Should -BeExactly $c.safe -Because $c.name
                        Protect-DroverLogText $c.text -Json | Should -BeExactly $c.json -Because $c.name
                    }
                }
                $evil = $Cases[0]
                (Write-DroverWarning $evil.text 3>&1).Message | Should -BeExactly $evil.safe
                $err = Protect-DroverError ([System.Management.Automation.ErrorRecord]::new([Exception]::new($evil.text), 'Id', 'InvalidData', $null))
                "$err" | Should -BeExactly $evil.safe
                $err.Exception.Message | Should -BeExactly $evil.text -Because 'scripts that read the error still get the real name'
            }
        }
        finally { $env:TF_BUILD, $env:GITHUB_ACTIONS = $saved }
    }

    It 'Prints warnings and errors only through the functions that protect the pipeline log' {
        $bare = foreach ($f in Get-ChildItem -Path (Join-Path $script:RepoRoot 'module/Drover') -Recurse -Filter '*.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Write-Warning', 'Write-Verbose', 'Write-Error' }, $true)) {
                $fn = $cmd.Parent; while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
                if (-not $fn -or $fn.Name -notin 'Write-DroverWarning', 'Write-DroverVerbose') { "$($f.Name):$($cmd.Extent.StartLineNumber) $($cmd.GetCommandName())" }
            }
            foreach ($call in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and "$($n.Member)" -eq 'WriteError' }, $true)) {
                if ($call.Arguments[0].Extent.Text -notlike '(Protect-DroverError *') { "$($f.Name):$($call.Extent.StartLineNumber) WriteError" }
            }
            foreach ($call in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and "$($n.Member)" -eq 'ThrowTerminatingError' }, $true)) {
                if ($call.Arguments[0].Extent.Text -notlike '(Protect-DroverError *') { "$($f.Name):$($call.Extent.StartLineNumber) ThrowTerminatingError" }
            }
            foreach ($t in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ThrowStatementAst] -and $n.Pipeline }, $true)) {
                $what = $t.Pipeline.Extent.Text
                if ($t.Pipeline.PipelineElements[0].Expression -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -or ($what -match '::new\(' -and $what -notmatch '::new\((''|\(Protect-DroverLogText )')) { "$($f.Name):$($t.Extent.StartLineNumber) throw" }
            }
        }
        @($bare) | Should -BeNullOrEmpty
    }

    It 'Does not let a rule name run a pipeline command from drover.ps1' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "drover-inject-$([guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $dir | Out-Null
        $saved = $env:TF_BUILD
        try {
            $evil = 'Evil ##vso[task.setvariable variable=INJECTED]yes'
            $manifest = Join-Path $dir 'drover.yaml'
            Set-Content -LiteralPath $manifest -Value "name: demo`nanalyticRules:`n  - rule.yaml"
            Set-Content -LiteralPath (Join-Path $dir 'rule.yaml') -Value "id: 11111111-1111-4111-8111-111111111111`nname: '$evil'`nseverity: High`nqueryFrequency: 1h`nqueryPeriod: 1h`ntriggerOperator: gt`ntriggerThreshold: 0`ntactics: [Execution]`nquery: SigninLogs | take 1"
            $env:TF_BUILD = 'True'
            $cli = Join-Path $script:RepoRoot 'drover.ps1'
            $text = (& $cli plan $manifest --offline *>&1 | Out-String -Width 400)
            $text | Should -Match 'Evil ##vso%5Btask\.setvariable'
            $text | Should -Not -Match '##vso\['
            # The module's own tables, and errors that end the command
            foreach ($shown in @(
                    [PSCustomObject]@{ PSTypeName = 'Drover.ItemDeploymentResult'; ResourceType = 'AnalyticRule'; DisplayName = '##vso[task.setvariable variable=X]1'; Action = 'WhatIf'; Succeeded = $true; Message = '##[set-output name=x]1' }
                    [PSCustomObject]@{ PSTypeName = 'Drover.AnalyticRule'; DisplayName = '##vso[task.setvariable variable=X]1'; Severity = 'High'; Kind = 'Scheduled'; Enabled = $true; SourceFormat = 'NativeYaml'; Tactics = @('##vso[a]') }
                    [PSCustomObject]@{ PSTypeName = 'Drover.ThreatIntelIndicator'; IndicatorKind = 'Url'; RawValue = '##vso[a]'; Confidence = 1; TlpLevel = 'x'; Pattern = '##vso[b]' })) {
                $table = $shown | Out-String -Width 400
                $table | Should -Match '##vso%5B'
                $table | Should -Not -Match '##(vso)?\['
            }
            { Export-DroverHtmlReport -ManifestPath (Join-Path $dir '##vso[a].yaml') -OutputPath (Join-Path $dir 'x.html') -Offline } | Should -Throw '*##vso%5Ba*'
            $json = (& $cli plan $manifest --offline --json) -join "`n"
            $json | Should -Not -Match '##vso\['
            ($json | ConvertFrom-Json).Items[0].DisplayName | Should -BeExactly $evil
        }
        finally { $env:TF_BUILD = $saved; Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue }
    }

    It 'Cuts a long pull request comment at a line and does not post when the comments cannot be read' {
        InModuleScope Drover {
            Limit-DroverPrComment 'short' | Should -BeExactly 'short'
            $long = "<!-- drover-sentinel-plan -->`n<details><summary>Diffs</summary>`n`n````````diff`n" + ((0..399 | ForEach-Object { "+ line $_" }) -join "`n") + "`n````````n</details>`n"
            $cut = Limit-DroverPrComment $long 2000
            $cut.Length | Should -BeLessOrEqual 2000
            $cut | Should -Match '\+ line \d+\n````\n\n</details>\n\n\*\*This is not the whole plan\.\*\*'

            $names = 'SYSTEM_COLLECTIONURI', 'SYSTEM_TEAMPROJECT', 'BUILD_REPOSITORY_ID', 'SYSTEM_PULLREQUEST_PULLREQUESTID', 'SYSTEM_ACCESSTOKEN'
            $saved = @{}; foreach ($n in $names) { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
            try {
                foreach ($n in $names) { Set-Item "Env:$n" '7' }
                $env:SYSTEM_COLLECTIONURI = 'https://dev.azure.com/contoso/'
                Mock Invoke-RestMethod { '<html>Sign in</html>' }
                { Invoke-DroverAdoPrComment -Markdown 'plan' } | Should -Throw '*PR #7*not posted*'
                Should -Invoke Invoke-RestMethod -Times 1 -Exactly
            }
            finally { foreach ($n in $names) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) } }
        }
    }

    It 'Keeps one pull request comment for each pipeline job' {
        InModuleScope Drover {
            $vars = @{
                SYSTEM_COLLECTIONURI = 'https://dev.azure.com/contoso/'; SYSTEM_TEAMPROJECT = 'SecOps'; BUILD_REPOSITORY_ID = 'repo'; SYSTEM_PULLREQUEST_PULLREQUESTID = '15'; SYSTEM_ACCESSTOKEN = 'pat'
                SYSTEM_DEFINITIONID = '42'; BUILD_DEFINITIONNAME = 'Content'; SYSTEM_STAGENAME = 'Validate'; SYSTEM_PHASENAME = ''; SYSTEM_JOBNAME = ''
            }
            $saved = @{}; foreach ($n in $vars.Keys) { $saved[$n] = [Environment]::GetEnvironmentVariable($n) }
            # 71 is from an earlier version, which had one comment for all jobs
            $script:prComments = [ordered]@{ '70' = 'Looks good to me'; '71' = "<!-- drover-sentinel-plan -->`nold plan" }
            Mock Invoke-RestMethod {
                if ($Method -eq 'Get') { return [PSCustomObject]@{ value = @($script:prComments.Keys | ForEach-Object { [PSCustomObject]@{ id = [int]$_; comments = @([PSCustomObject]@{ id = 1 }, [PSCustomObject]@{ id = 2; content = $script:prComments[$_] }) } }) } }
                $sent = $Body | ConvertFrom-Json
                if ($Method -eq 'Post') { $script:prComments['72'] = $sent.comments[0].content; return [PSCustomObject]@{ id = 72 } }
                $Uri | Should -Match '/threads/(\d+)/comments/2\?'
                $script:prComments[[regex]::Match("$Uri", '/threads/(\d+)/').Groups[1].Value] = $sent.content
            }
            try {
                foreach ($n in $vars.Keys) { [Environment]::SetEnvironmentVariable($n, $vars[$n]) }
                $post = { param($Job, $Text) $env:SYSTEM_PHASENAME = $Job; $env:SYSTEM_JOBNAME = $Job; Invoke-DroverAdoPrComment -Markdown $Text }
                & $post 'Rules' "<!-- drover-sentinel-plan -->`nrules 1" | Should -Match '^Updated .* thread 71\.$'
                & $post 'Feeds' "<!-- drover-sentinel-plan -->`nfeeds 1" | Should -Match '^Posted .* thread 72\.$'
                & $post 'Rules' "<!-- drover-sentinel-plan -->`nrules 2" | Should -Match '^Updated .* thread 71\.$'
                & $post 'Feeds' 'feeds 2, without a marker' | Should -Match '^Updated .* thread 72\.$'
            }
            finally { foreach ($n in $saved.Keys) { [Environment]::SetEnvironmentVariable($n, $saved[$n]) } }
            @($script:prComments.Keys) | Should -Be @('70', '71', '72')
            $script:prComments['70'] | Should -BeExactly 'Looks good to me'
            # The CLI has to find the same comment, so the marker is fixed here and in its tests
            $script:prComments['71'] | Should -BeExactly "<!-- drover-sentinel-plan:1efa3f7bdb49 -->`nrules 2`n`nFrom pipeline ``Content``, job ``Rules``.`n"
            $script:prComments['72'] | Should -Match 'feeds 2, without a marker'
        }
    }

    It 'Adds rules to a manifest and keeps the rest of it' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/rule-discovery.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $n = 0
        foreach ($c in $shared.cases) {
            $dir = Join-Path $TestDrive "discovery-$((++$n))"
            foreach ($f in $c.files.PSObject.Properties) {
                $file = Join-Path $dir $f.Name
                [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($file))
                [System.IO.File]::WriteAllText($file, $f.Value)
            }
            $path = Join-Path $dir 'drover.yaml'
            [System.IO.File]::WriteAllText($path, $c.manifest)
            if ($c.PSObject.Properties['error']) { { Find-DroverAnalyticRule -Path $dir -Add } | Should -Throw '*./new*' }
            else { @((Find-DroverAnalyticRule -Path $dir -Add).AddedEntries) -join ',' | Should -BeExactly ($c.added -join ',') -Because $c.name }
            $after = [System.IO.File]::ReadAllText($path)
            if ($null -ne $c.result) { $after | Should -BeExactly $c.result -Because $c.name; continue }
            InModuleScope Drover -Parameters @{ Case = $c; After = $after } {
                param($Case, $After)
                $old = ConvertFrom-DroverYaml $Case.manifest; $now = ConvertFrom-DroverYaml $After
                @($now['analyticRules']) -join ',' | Should -BeExactly (@(@($old['analyticRules']) + $Case.added | Where-Object { $_ }) -join ',') -Because $Case.name
                foreach ($m in [regex]::Matches($Case.manifest, '#.*')) { $After.Contains($m.Value) | Should -BeTrue -Because "$($Case.name) keeps '$($m.Value)'" }
            }
        }
    }

    It 'Does not replace edited overlays when it exports false-positive fixes' {
        $path = Join-Path $TestDrive 'fp-overlays.yaml'
        [void](Get-DroverFalsePositiveFix -ExportPath $path)
        $exported = [System.IO.File]::ReadAllText($path)
        [void](Get-DroverFalsePositiveFix -ExportPath $path)
        [System.IO.File]::AppendAllText($path, "# reviewed`n")
        { Get-DroverFalsePositiveFix -ExportPath $path } | Should -Throw '*already has other content*'
        [System.IO.File]::ReadAllText($path) | Should -Match '# reviewed'
        [void](Get-DroverFalsePositiveFix -ExportPath $path -Force)
        [System.IO.File]::ReadAllText($path) | Should -BeExactly $exported
    }

    It 'Replaces only its own output when it converts Sigma rules to <Format>' -TestCases @(@{ Format = 'Yaml'; Extension = 'yaml' }, @{ Format = 'ArmJson'; Extension = 'json' }) {
        param($Format, $Extension)
        $dir = Join-Path $TestDrive "convert-$Format"
        [void][System.IO.Directory]::CreateDirectory($dir)
        $sigma = "title: Encoded PowerShell`nid: 11111111-1111-4111-8111-111111111111`nlevel: high`nlogsource:`n  category: process_creation`n  product: windows`ndetection:`n  sel:`n    CommandLine|contains: ' -enc '`n  condition: sel`n"
        # Somebody's own rules with the same title. The first has no ID to tell it apart
        $own = if ($Extension -eq 'yaml') { "name: Encoded PowerShell`nkind: Scheduled`nquery: T | take 1`n" } else { '{"kind":"Scheduled","properties":{"displayName":"Encoded PowerShell","query":"T | take 1"}}' }
        $source = Join-Path $dir 'encoded-powershell.yaml'
        [System.IO.File]::WriteAllText($source, $sigma)
        [System.IO.File]::WriteAllText((Join-Path $dir 'encoded-powershell.json'), '[]')
        [System.IO.File]::WriteAllText((Join-Path $dir "encoded-powershell-2.$Extension"), $own)
        $said = $null
        [void](ConvertFrom-SigmaRule -Path $source -OutputDirectory $dir -OutputFormat $Format -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -Not -Match 'were replaced'
        [System.IO.File]::ReadAllText($source) | Should -BeExactly $sigma
        [System.IO.File]::ReadAllText((Join-Path $dir 'encoded-powershell.json')) | Should -BeExactly '[]'
        [System.IO.File]::ReadAllText((Join-Path $dir "encoded-powershell-2.$Extension")) | Should -BeExactly $own
        $converted = Join-Path $dir "encoded-powershell-3.$Extension"
        $text = [System.IO.File]::ReadAllText($converted)
        $text | Should -Match 'Encoded PowerShell'

        # Converting again replaces its own file, and says so when that held something else
        [void](ConvertFrom-SigmaRule -Path $source -OutputDirectory $dir -OutputFormat $Format -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -Not -Match 'were replaced'
        [System.IO.File]::WriteAllText($converted, $text.Replace('High', 'Low'))
        [void](ConvertFrom-SigmaRule -Path $source -OutputDirectory $dir -OutputFormat $Format -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -Match '1 converted file\(s\)'
        [System.IO.File]::ReadAllText($converted) | Should -BeExactly $text
        @([System.IO.Directory]::GetFiles($dir)).Count | Should -Be 4

        # The ID comes from the source, so it must not choose another folder
        $out = Join-Path $dir 'a/b/out'
        [void](ConvertFrom-SigmaRule -Yaml $sigma.Replace('Encoded PowerShell', "'***'").Replace('11111111-1111-4111-8111-111111111111', '../../other/place') -OutputDirectory $out -OutputFormat $Format -WarningAction SilentlyContinue)
        @([System.IO.Directory]::GetFiles((Join-Path $dir 'a'), '*', [System.IO.SearchOption]::AllDirectories) | ForEach-Object { [System.IO.Path]::GetFileName($_) }) | Should -Be @("other-place.$Extension")
        @([System.IO.Directory]::GetFiles($out)).Count | Should -Be 1
    }

    It 'Has a reference page that covers every command and only names options that exist' {
        $html = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'docs/reference.html'))
        $rows = @([regex]::Matches($html, '(?s)<tr data-surface="(ps|cli)".*?</tr>') | ForEach-Object {
            [PSCustomObject]@{
                Surface = $_.Groups[1].Value
                Name    = [regex]::Match($_.Value, 'cmd-name">([^<]+)').Groups[1].Value
                Flags   = [regex]::Match($_.Value, '(?s)data-label="Key flags">(.*?)</td>').Groups[1].Value
            }
        })
        $problems = [System.Collections.Generic.List[string]]::new()
        $cmdlets = @($rows | Where-Object Surface -eq 'ps' | ForEach-Object { $flags = $_.Flags; $_.Name -split '\s*/\s*' | ForEach-Object { [PSCustomObject]@{ Name = $_.Trim(); Flags = $flags } } })
        $testHelpers = 'New-DroverMockClient', 'Set-DroverTestClient', 'New-DroverAnalyticRule'
        $exported = (Get-Module Drover).ExportedFunctions
        foreach ($c in $exported.Values) { if ($c.Name -notin $testHelpers -and $c.Name -notin $cmdlets.Name) { $problems.Add("$($c.Name) is not in the reference") } }
        foreach ($c in $cmdlets) {
            $found = if ($exported.ContainsKey($c.Name)) { $exported[$c.Name] } else { $null }
            if (-not $found) { $problems.Add("$($c.Name) does not exist"); continue }
            $known = @($found.Parameters.Keys) + @($found.Parameters.Values | ForEach-Object { $_.Aliases })
            foreach ($m in [regex]::Matches($c.Flags, '(?<![\w-])-([A-Z]\w+)')) { if ($known -notcontains $m.Groups[1].Value) { $problems.Add("$($c.Name) has no $($m.Value)") } }
        }

        $program = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'src/Drover.Cli/Program.cs'))
        $listed = ' ' + ((@($rows | Where-Object Surface -eq 'cli').Name -replace '[^\w-]+', ' ') -join ' ') + ' '
        $commands = @([regex]::Matches($program, '"([a-z-]+)" => (?:await )?Run\w+\(args') | ForEach-Object { $_.Groups[1].Value })
        $commands.Count | Should -BeGreaterThan 20
        foreach ($name in $commands) { if (-not $listed.Contains(" $name ")) { $problems.Add("drover $name is not in the reference") } }
        $source = ([System.IO.Directory]::GetFiles((Join-Path $script:RepoRoot 'src/Drover.Cli'), '*.cs') | ForEach-Object { [System.IO.File]::ReadAllText($_) }) -join "`n"
        foreach ($r in @($rows | Where-Object Surface -eq 'cli')) {
            foreach ($m in [regex]::Matches($r.Flags, '(?<![\w-])--([a-z][a-z-]+)')) { if (-not $source.Contains("`"$($m.Groups[1].Value)`"")) { $problems.Add("$($r.Name) names $($m.Value), which the CLI does not read") } }
        }

        # The guides name internal functions too, but nothing that does not exist
        $known = [System.Collections.Generic.HashSet[string]]::new([string[]]@(InModuleScope Drover { (Get-ChildItem function:).Name }), [StringComparer]::OrdinalIgnoreCase)
        foreach ($file in @(Get-ChildItem -Path (Join-Path $script:RepoRoot 'docs') -File | Where-Object Extension -in '.md', '.html') + @(Get-Item (Join-Path $script:RepoRoot 'README.md'))) {
            foreach ($m in [regex]::Matches([System.IO.File]::ReadAllText($file.FullName), '\b[A-Z][a-z]+(?:From|To)?-(?:Drover|Sigma|Yara)[A-Za-z]+')) { if (-not $known.Contains($m.Value)) { $problems.Add("$($file.Name) names $($m.Value), which does not exist") } }
        }
        $problems -join '; ' | Should -BeExactly ''
    }

    It 'Reports a path that does not exist from every cmdlet that reads files' {
        Set-DroverTestClient -Client (New-DroverMockClient -WorkspaceName 'ws-missing')
        $good = Join-Path $TestDrive 'missing-good.txt'
        Set-Content -LiteralPath $good -Value '203.0.113.7'
        $gone = Join-Path $TestDrive 'typo.csv'
        [void][System.IO.Directory]::CreateDirectory((Join-Path $TestDrive 'missing-empty'))
        $nothing = Join-Path $TestDrive 'missing-empty/*.yaml'
        $imports = 'Import-DroverAnalyticRule', 'Import-DroverHuntingQuery', 'Import-DroverThreatIntel', 'Import-DroverWatchlist', 'Import-DroverAutomationRule', 'Import-DroverWorkbook', 'Import-DroverParser', 'Import-DroverExchangeBlockedDomain'
        foreach ($name in $imports + 'ConvertFrom-SigmaRule', 'ConvertFrom-YaraRule', 'ConvertTo-DroverThreatIntel') {
            $said = $null; $errs = $null
            $out = @(& $name -Path $gone -ErrorAction SilentlyContinue -ErrorVariable errs -WarningAction SilentlyContinue)
            @($errs | Where-Object { $_.FullyQualifiedErrorId -like 'PathNotFound*' }).Count | Should -Be 1 -Because $name
            if ($name -in $imports) { $out.Count | Should -Be 1 -Because $name; $out[0].Succeeded | Should -BeFalse -Because $name; $out[0].DisplayName | Should -Be $gone }
            else { $out.Count | Should -Be 0 -Because $name }

            $out = @(& $name -Path $nothing -ErrorAction SilentlyContinue -ErrorVariable errs -WarningAction SilentlyContinue -WarningVariable said)
            $out.Count | Should -Be 0 -Because $name
            @($errs).Count | Should -Be 0 -Because "$name warns when a pattern matches nothing"
            "$said" | Should -Match "matched '.*missing-empty" -Because $name
        }

        # A folder that does not exist is a mistyped path too, with or without a pattern
        $errs = $null
        @(Import-DroverThreatIntel -Path (Join-Path $TestDrive 'no-such-folder/*.csv') -ErrorAction SilentlyContinue -ErrorVariable errs).Succeeded | Should -Be $false
        @($errs | Where-Object { $_.FullyQualifiedErrorId -like 'PathNotFound*' }).Count | Should -Be 1

        # Paths that overlap give each file once
        $rules = Join-Path $TestDrive 'missing-overlap'
        [void][System.IO.Directory]::CreateDirectory($rules)
        foreach ($n in 'a', 'b') { Set-Content -LiteralPath (Join-Path $rules "$n.yml") -Value "title: Rule $n`
logsource:`
  category: process_creation`
  product: windows`
detection:`
  sel:`
    Image: $n`
  condition: sel" }
        @(ConvertFrom-SigmaRule -Path $rules, (Join-Path $rules 'a.yml'), (Join-Path $rules '*.yml') | ForEach-Object DisplayName | Sort-Object) -join ',' | Should -Be 'Rule a,Rule b'

        # What was found is not taken for the whole list
        $skip = Join-Path $TestDrive 'missing-skip.txt'; Set-Content -LiteralPath $skip -Value 'kept'
        $schema = Join-Path $TestDrive 'missing-schema.json'; Set-Content -LiteralPath $schema -Value '{"tables":[{"name":"T","columns":[{"name":"A","type":"string"}]}]}'
        [void](Test-DroverUpstreamContent -Path $gone -SchemaPath $schema -SkipListPath $skip -ErrorAction SilentlyContinue -WarningAction SilentlyContinue)
        Get-Content -LiteralPath $skip | Should -Be 'kept'
        $list = Join-Path $TestDrive 'missing-list.csv'; Set-Content -LiteralPath $list -Value "User`
a"
        @(Import-DroverWatchlist -Path $list, $gone -Alias 'VIP' -ItemsSearchKey 'User' -WhatIf -ErrorAction SilentlyContinue | Where-Object Succeeded | ForEach-Object { $_.DisplayName }) -join ',' | Should -Not -Match 'VIP'

        # The others are still imported, and the result says that one was not
        $out = @(Import-DroverThreatIntel -Path $good, $gone -WhatIf -ErrorAction SilentlyContinue)
        @($out | ForEach-Object { "$($_.Action):$($_.Succeeded)" }) -join ',' | Should -Be 'Failed:False,WhatIf:True'
    }

    It 'Returns one failed result for a hunting query file that cannot be read' {
        Set-DroverTestClient -Client (New-DroverMockClient -WorkspaceName 'ws-hunt')
        $bad = Join-Path $TestDrive 'bad-hunt.yaml'
        Set-Content -LiteralPath $bad -Value 'name: [unclosed'
        $errs = $null
        $out = @(Import-DroverHuntingQuery -Path $bad -ErrorAction SilentlyContinue -ErrorVariable errs)
        $out.Count | Should -Be 1
        $out[0].Action | Should -Be 'Failed'
        @($errs | Where-Object { $_.FullyQualifiedErrorId -like 'HuntingQuery*' } | ForEach-Object { $_.FullyQualifiedErrorId.Split(',')[0] }) -join ',' | Should -Be 'HuntingQueryLoadFailed'
    }

    It 'Does not take a Content Hub version that is not offered for a change' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/solution-versions.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Cases = $shared.cases } {
            param($Cases)
            foreach ($c in $Cases) {
                $step = Get-DroverSolutionStep -Wanted $c.wanted -Installed $c.installed -Offered $c.offered
                "$($step.Operation) $($step.Reason)" | Should -BeExactly "$($c.operation) $($c.reason)" -Because $c.name
            }
        }
        $mock = New-DroverMockClient -WorkspaceName 'ws-hub-versions'
        $mock.InstalledPackages.Add([PSCustomObject]@{ ContentId = 'contoso.old'; DisplayName = 'Old'; Version = '3.1.0'; ContentKind = 'Solution' })
        foreach ($p in @('contoso.old', '3.1.0'), @('contoso.new', '2.0.0')) { $mock.ContentHubCatalog.Add([PSCustomObject]@{ ContentId = $p[0]; DisplayName = $p[0]; Version = $p[1]; ContentKind = 'Solution' }) }
        Set-DroverTestClient -Client $mock
        $manifest = Join-Path $TestDrive 'hub-versions.yaml'
        $yaml = "name: b`ncontentHub:`n  - contentId: contoso.old`n    version: 3.0.0`n  - contentId: contoso.new`n    version: 1.0.0`n"
        [System.IO.File]::WriteAllText($manifest, "$yaml  - contentId: contoso.typo`n")
        $preview = Import-DroverBundle -ManifestPath $manifest -WhatIf
        @($preview.Results | ForEach-Object { $_.Action }) -join ',' | Should -Be 'WouldUnchanged,WouldCreate,Failed'
        $preview.AllSucceeded | Should -BeFalse
        $preview.Results[1].Message | Should -BeExactly 'Install Content Hub solution (2.0.0). Content Hub does not offer 1.0.0, the version asked for'
        [System.IO.File]::WriteAllText($manifest, $yaml)
        $mock.WriteCalls.Clear()

        # A reviewed plan is for the version it names
        $reviewed = Join-Path $TestDrive 'hub-versions-plan.json'
        [void](Get-DroverPlan -ManifestPath $manifest -PlanOut $reviewed)
        $mock.ContentHubCatalog[1].Version = '2.1.0'
        { Import-DroverBundle -ManifestPath $manifest -PlanIn $reviewed } | Should -Throw "*'contoso.new' is not offered in the reviewed version any more*"
        $mock.ContentHubCatalog[1].Version = '2.0.0'
        @($mock.WriteCalls).Count | Should -Be 0

        $done = Import-DroverBundle -ManifestPath $manifest -PlanIn $reviewed
        @($mock.WriteCalls) -join ',' | Should -Be 'ContentHub:contoso.new'
        $done.Results[0].Message | Should -BeExactly 'Installed (3.1.0), newer than 3.0.0, the version asked for'

        # A direct install stops when it cannot be done as asked, in a preview too
        $mock.InstalledPackages.RemoveAt(1); $mock.WriteCalls.Clear()
        foreach ($try in @{ ContentId = 'contoso.typo' }, @{ ContentId = 'contoso.new'; Version = '1.0.0' }) {
            foreach ($whatIf in $true, $false) { (Install-DroverContentHubSolution @try -WhatIf:$whatIf -ErrorAction SilentlyContinue).Succeeded | Should -BeFalse }
        }
        @($mock.WriteCalls).Count | Should -Be 0
        (Install-DroverContentHubSolution -ContentId 'contoso.new' -Version '2.0').Message | Should -Be 'v2.0.0'
        $mock.ContentHubCatalog.Clear()
        (Install-DroverContentHubSolution -ContentId 'contoso.new' -Version '2.0' -WhatIf -ErrorAction SilentlyContinue).Message | Should -Match 'could not be confirmed'
    }

    It 'Counts a sub-technique for its technique, and says what a manifest names that is not there' {
        $shared = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../shared/coverage.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        InModuleScope Drover -Parameters @{ Shared = $shared } {
            param($Shared)
            $rules = @($Shared.rules | ForEach-Object { [PSCustomObject]@{ DisplayName = $_.name; Enabled = $_.enabled; Techniques = @($_.techniques); SubTechniques = @($_.subTechniques) } })
            $cov = Build-DroverCoverageByTechnique $rules
            @($cov | ForEach-Object { "$($_.TechniqueId) $($_.EnabledCount) $($_.RuleCount - $_.EnabledCount)" }) -join ',' | Should -Be (@($Shared.expected | ForEach-Object { "$($_.technique) $($_.enabled) $($_.disabled)" }) -join ',')
            $layer = Build-DroverNavigatorLayer $rules | ConvertFrom-Json
            @($layer.techniques | Where-Object { $_.PSObject.Properties['showSubtechniques'] } | ForEach-Object { $_.techniqueID }) -join ',' | Should -Be ($Shared.shown -join ',')
        }
        $manifest = Join-Path $TestDrive 'named-not-there.yaml'
        Set-Content -LiteralPath $manifest -Value "name: demo`nanalyticRules: [./rulez]"
        $said = $null
        [void](Export-DroverCoverage -ManifestPath $manifest -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -Match './rulez'
        [void](Test-DroverDefenderReadiness -ManifestPath $manifest -WarningVariable said -WarningAction SilentlyContinue)
        "$said" | Should -Match './rulez'
        # The JSON is not mixed with warnings
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        foreach ($name in 'coverage', 'lint') { (& $cli $name $manifest --json 3>&1) -join "`n" | Should -Not -Match 'rulez' }
        (Get-DroverPlan -ManifestPath $manifest -Offline | Show-DroverPlan 6>&1 | Out-String) | Should -Match '\[Warning\] DR-LD-001 .*\./rulez'
    }

    It 'Shows no indicator when threat intelligence is redacted' {
        $dir = Join-Path $TestDrive 'redact'
        [void][System.IO.Directory]::CreateDirectory($dir)
        [System.IO.File]::WriteAllText((Join-Path $dir 'feed.csv'), "indicator,type,tlp,confidence`nsecret-one.example,domain,TLP:RED,80`nsecret-two.example,domain,RED,500`npublic.example,domain,TLP:GREEN,500`n")
        $manifest = Join-Path $dir 'drover.yaml'
        [System.IO.File]::WriteAllText($manifest, "name: demo`nthreatIntel:`n  - path: ./feed.csv`n")
        $plan = Get-DroverPlan -ManifestPath $manifest -Offline
        ($plan | Show-DroverPlan 6>&1 | Out-String -Width 400) | Should -Match 'secret-two' -Because 'nothing is hidden unless asked'
        $shown = $plan | Show-DroverPlan -RedactThreatIntel 6>&1 | Out-String -Width 400
        $shown | Should -Not -Match 'secret-'
        $shown | Should -Match 'DR-TI-002'
        ($plan | Show-DroverPlan -NoFindings 6>&1 | Out-String -Width 400) | Should -Not -Match 'DR-TI-002'
        $plan.Validation.Issues[0].ResourceName | Should -Match 'secret-two' -Because 'the plan itself is not changed'

        Set-DroverTestClient -Client (New-DroverMockClient -WorkspaceName 'ws-redact')
        $errs = $null; $said = $null
        [void](Import-DroverBundle -ManifestPath $manifest -RedactThreatIntel -ErrorAction SilentlyContinue -ErrorVariable errs -WarningVariable said -WarningAction SilentlyContinue)
        @($errs).Count | Should -BeGreaterThan 0
        "$errs $said" | Should -Not -Match 'secret-'

        $feed = Join-Path $dir 'feed.csv'
        $errs = $null
        $out = @(Import-DroverThreatIntel -Path $feed -RedactThreatIntel -WhatIf -ErrorAction SilentlyContinue -ErrorVariable errs)
        "$errs $($out | Out-String -Width 400)" | Should -Not -Match 'secret-'
        "$errs" | Should -Match 'public.example' -Because 'only sensitive indicators are hidden'

        $saved = Join-Path $dir 'plan.json'
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        (& $cli plan $manifest --offline --redact-ti --plan-out $saved *>&1 | Out-String -Width 400) | Should -Match 'public.example'
        [System.IO.File]::ReadAllText($saved) | Should -Not -Match 'secret-'
        foreach ($cliArgs in @('validate', $manifest, '--redact-ti', '--json'), @('plan', $manifest, '--offline', '--redact-ti', '--json'), @('plan', $manifest, '--offline', '--redact-ti')) {
            (& $cli @cliArgs *>&1 | Out-String -Width 400) | Should -Not -Match 'secret-' -Because ($cliArgs -join ' ')
        }
    }

    It 'Runs native PowerShell cutover preflight and non-destructive refactor (including -WhatIf)' {
        $mock = New-DroverMockClient -WorkspaceName 'ws-cutover-ps'
        $rMsic = New-DroverAnalyticRule -Id '11111111-1111-1111-1111-111111111111' -DisplayName 'Create MDE Incidents' -Query 'SecurityAlert'
        $rMsic.Kind = 'MicrosoftSecurityIncidentCreation'; $rMsic.Query = ''
        $rPs = New-DroverAnalyticRule -Id '22222222-2222-2222-2222-222222222222' -DisplayName 'Suspicious PowerShell' -Severity 'High' -Query "DeviceProcessEvents | where FileName =~ 'powershell.exe'" -Tactics @('Execution') -Techniques @('T1059')
        $rOff = New-DroverAnalyticRule -Id '33333333-3333-3333-3333-333333333333' -DisplayName 'Office Audit Watch' -Query "OfficeActivity | where Operation == 'Add-MailboxPermission'"
        $rAz = New-DroverAnalyticRule -Id '44444444-4444-4444-4444-444444444444' -DisplayName 'Legacy Gateway Audit' -Query "AzureDiagnostics | where Category == 'ApplicationGatewayFirewallLog'"
        $mock.AnalyticRules.Add($rMsic); $mock.AnalyticRules.Add($rPs); $mock.AnalyticRules.Add($rOff); $mock.AnalyticRules.Add($rAz)
        $mock.RawResources['dataConnectors'] = @(@{ name = 'mde'; kind = 'MicrosoftThreatProtection' })
        $mock.RawResources['graph:/v1.0/security/rules/detectionRules'] = @(@{ id = 'def-1'; displayName = 'Suspicious PowerShell'; status = 'enabled' })

        $pbId = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-mock/providers/Microsoft.Logic/workflows/pb-upn'
        $mock.AutomationRules.Add([PSCustomObject]@{
            Id = 'auto-1'; DisplayName = 'Triage PowerShell'; Order = 1; Enabled = $true; TriggersOn = 'Incidents'; TriggersWhen = 'Created'; SourcePath = $null
            Conditions = @(
                [PSCustomObject]@{ PropertyName = 'IncidentTitle'; Operator = 'Equals'; PropertyValues = @('Suspicious PowerShell'); RawJson = $null }
                [PSCustomObject]@{ PropertyName = 'IncidentDescription'; Operator = 'Contains'; PropertyValues = @('alert'); RawJson = $null }
                [PSCustomObject]@{ PropertyName = 'IncidentUpdatedBySource'; Operator = 'Equals'; PropertyValues = @('Microsoft 365 Defender'); RawJson = $null }
            )
            Actions = @([PSCustomObject]@{ ActionType = 'RunPlaybook'; LogicAppResourceId = $pbId })
        })
        $mock.RawResources[$pbId] = @{
            properties = @{
                state      = 'Enabled'
                definition = @{
                    triggers = @{
                        Incident_dans_Microsoft_Sentinel = @{
                            inputs = @{ host = @{ connection = @{ name = "@parameters('`$connections')['azuresentinel']['connectionId']" } }; path = '/incident-creation' }
                        }
                    }
                    actions  = @{
                        CheckUser = @{ expression = "@equals(triggerBody()?['AccountName'], variables('UserPrincipalName'))"; note = "@triggerBody()?['IncidentDescription']" }
                    }
                }
            }
        }
        Set-DroverTestClient -Client $mock

        $pre = Test-DroverCutoverReadiness
        $pre.ReadyForCutover | Should -BeFalse
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-001').Count | Should -Be 1
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-003').Count | Should -Be 1
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-005').Count | Should -Be 1
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-006').Count | Should -Be 1
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-010').Count | Should -Be 1
        @($pre.Findings | Where-Object Code -eq 'DR-CUT-011').Count | Should -Be 1

        $outDir = Join-Path $TestDrive 'cutover-ps-out'
        $dryRes = Export-DroverCutoverRefactor -OutputDirectory $outDir -WhatIf
        $dryRes.FilesWritten.Count | Should -Be 0
        Test-Path -LiteralPath $outDir | Should -BeFalse

        $res = Export-DroverCutoverRefactor -OutputDirectory $outDir
        $res.AutomationRewrites.Count | Should -Be 1
        $res.PlaybookRewrites.Count | Should -Be 1
        $res.CustomDetectionScaffolds.Count | Should -Be 1
        $res.CustomDetectionScaffolds[0].GraphDetectionPayload.status | Should -Be 'disabled'
        $res.CustomDetectionScaffolds[0].GraphDetectionPayload.schedule.frequency | Should -Be 'PT1H'
        Test-Path -LiteralPath (Join-Path $outDir 'cutover-summary.md') | Should -BeTrue
        $pbText = [System.IO.File]::ReadAllText((Join-Path $outDir 'playbooks/pb-upn.json'))
        $pbText | Should -Match 'Microsoft_Sentinel_incident'
        $pbText | Should -Match 'toLower\(split\('
    }

    It 'Runs native PowerShell FinOps report and offline DCR KQL simulator (plus drover.ps1)' {
        $fin = Get-DroverFinOpsReport -Sample -E5Users 1000 -CommitmentGbPerDay 150
        $fin.TotalPotentialMonthlySavings | Should -BeGreaterThan 0
        $fin.Commitment.CommitmentCliffRisk | Should -BeTrue
        @($fin.Tables | Where-Object { $_.Table -eq 'DeviceProcessEvents' -and $_.RecommendedAction -eq 'UnIngestToDefenderXdr' }).Count | Should -Be 1
        @($fin.Tables | Where-Object { $_.Table -eq 'AzureDiagnostics' -and $_.RecommendedAction -eq 'MoveToDataLake' }).Count | Should -Be 1

        $dir = Join-Path $TestDrive 'dcr-ps'
        [void][System.IO.Directory]::CreateDirectory($dir)
        $dcrPath = Join-Path $dir 'dcr.json'
        $samplePath = Join-Path $dir 'events.jsonl'
        [System.IO.File]::WriteAllText($dcrPath, '{"properties":{"dataFlows":[{"outputStream":"Microsoft-CommonSecurityLog","transformKql":"source | where DeviceAction != ''Allow'' | extend VendorLower = tolower(DeviceVendor) | project-away RawPadding"}]}}')
        [System.IO.File]::WriteAllText($samplePath, "{""TimeGenerated"":""2027-01-01T00:00:00Z"",""DeviceVendor"":""PaloAlto"",""DeviceAction"":""Allow"",""RawPadding"":""aaaaaaaaaaaaaaaaaaaaaaaa""}`n{""TimeGenerated"":""2027-01-01T00:01:00Z"",""DeviceVendor"":""PaloAlto"",""DeviceAction"":""Deny"",""RawPadding"":""bbbbbbbbbbbbbbbbbbbbbbbb""}`n")

        $sim = Test-DroverDcrTransform -DcrPath $dcrPath -SamplePath $samplePath -GbPerDay 100 -PricePerGb 5.0
        $sim.IsValid | Should -BeTrue
        $sim.Flows[0].OutputRows | Should -Be 1
        $sim.Flows[0].ByteReductionPercent | Should -BeGreaterThan 50
        $sim.Flows[0].ProjectedMonthlySavings | Should -BeGreaterThan 7000
        $sim.Flows[0].SampleOutputRows[0].VendorLower | Should -Be 'paloalto'

        # Disallowed summarize/join fails validation
        $badSim = Test-DroverDcrTransform -TransformKql 'source | summarize count() by DeviceAction' -TableName 'CommonSecurityLog' -SamplePath $samplePath
        $badSim.IsValid | Should -BeFalse
        @($badSim.Flows[0].Issues | Where-Object Code -eq 'DR-DCR-003').Count | Should -Be 1

        # drover.ps1 CLI parity for finops & dcr
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        $finJson = (& $cli finops analyze --sample --commitment-gb 100 --json) -join "`n" | ConvertFrom-Json
        $finJson.WorkspaceName | Should -Be 'sample-workspace'
        $finJson.Commitment.CommitmentCliffRisk | Should -BeTrue

        $dcrJson = (& $cli dcr simulate --dcr $dcrPath --sample $samplePath --gb-per-day 20 --json) -join "`n" | ConvertFrom-Json
        $dcrJson.IsValid | Should -BeTrue
        $dcrJson.Flows[0].OutputRows | Should -Be 1
    }

    It 'Runs native PowerShell cross-plane RBAC debugger and Defender posture/disruption checks' {
        $personas = @(Get-DroverRbacPersona -Role 'ci-spn')
        $personas.Count | Should -Be 1
        $personas[0].Id | Should -Be 'ci-spn'

        $mock = New-DroverMockClient -WorkspaceName 'ws-rbac-ps'
        $wsScope = $mock.Target.WorkspaceResourcePath
        $rgScope = "/subscriptions/$($mock.Target.SubscriptionId)/resourceGroups/$($mock.Target.ResourceGroupName)"
        $mock.RawResources["arm:$wsScope/providers/Microsoft.Authorization/roleAssignments"] = @(
            @{ properties = @{ principalId = 'u-1'; principalType = 'User'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/3e150937-b8fe-4cfb-8069-0eaf05ecd056'; scope = $wsScope } }
        )
        $mock.RawResources["arm:$rgScope/providers/Microsoft.ManagedServices/registrationAssignments"] = @(
            @{ id = 'lh-1'; properties = @{ registrationDefinition = @{ properties = @{ managedByTenantId = 'mssp-9'; authorizations = @(@{ principalId = 'mssp-spn'; principalIdDisplayName = 'MSSP Ops'; roleDefinitionId = 'ab8e14d6-4a74-4a29-9ba8-549422addade' }) } } } }
        )
        $mock.RawResources['graph:/v1.0/tenantRelationships/delegatedAdminRelationships'] = @(
            @{ id = 'gdap-1'; displayName = 'Partner SOC'; status = 'active'; accessDetails = @{ unifiedRoles = @(@{ roleDefinitionId = '194ae4cb-b126-40b2-bd5b-6091b380977d' }) } }
        )
        Set-DroverTestClient -Client $mock

        $urbac = Test-DroverUrbacReadiness
        $urbac.SafeToActivateUrbac | Should -BeFalse
        @($urbac.Findings | Where-Object Code -eq 'DR-RBAC-001').Count | Should -Be 1
        @($urbac.Findings | Where-Object Code -eq 'DR-RBAC-003').Count | Should -Be 1
        @($urbac.Findings | Where-Object Code -eq 'DR-RBAC-004').Count | Should -Be 1

        $exp = Get-DroverRbacExplanation -Principal 'mssp-spn'
        @($exp.Capabilities | Where-Object { $_.CapabilityId -eq 'sentinel.rules.write' -and $_.Status -eq 'Allowed' }).Count | Should -Be 1
        @($exp.Capabilities | Where-Object { $_.CapabilityId -eq 'defender.detections.write' -and $_.Status -eq 'Denied' }).Count | Should -Be 1

        # Defender exclusions audit + export + drift
        $dir = Join-Path $TestDrive 'def-ps'
        [void][System.IO.Directory]::CreateDirectory($dir)
        $exclPath = Join-Path $dir 'excl.json'
        $baseDir = Join-Path $dir 'baseline'
        [System.IO.File]::WriteAllText($exclPath, '{"tenantId":"t1","entries":[{"id":"1","source":"MDE-AV","category":"Path","value":"C:\\*","policyName":"Legacy","action":"Exclude"},{"id":"2","source":"MDE-AV","category":"Process","value":"powershell.exe","policyName":"Dev","action":"Exclude","owner":"secops"},{"id":"3","source":"MDE-ASR","category":"AsrRule","value":"block-lsass","policyName":"ASR","action":"Audit"}]}')

        $aud = Test-DroverDefenderExclusion -InputPath $exclPath -ExportDirectory $baseDir -WhatIf
        @($aud.Findings | Where-Object Code -eq 'DR-EXCL-001').Count | Should -Be 1
        @($aud.Findings | Where-Object Code -eq 'DR-EXCL-002').Count | Should -Be 1
        @($aud.Findings | Where-Object Code -eq 'DR-EXCL-003').Count | Should -Be 1
        Test-Path -LiteralPath $baseDir | Should -BeFalse

        [void](Test-DroverDefenderExclusion -InputPath $exclPath -ExportDirectory $baseDir)
        Test-Path -LiteralPath (Join-Path $baseDir 'mde-av.yaml') | Should -BeTrue
        $noDrift = Test-DroverDefenderExclusion -InputPath $exclPath -BaselinePath $baseDir
        $noDrift.HasDrift | Should -BeFalse

        # Attack disruption check
        $disrPath = Join-Path $dir 'posture.json'
        [System.IO.File]::WriteAllText($disrPath, '{"tenantId":"t1","identities":[{"id":"bg1","displayName":"BG1","kind":"BreakGlass","excludedFromDisruption":false},{"id":"svc1","displayName":"svc-ci","kind":"ServiceAccount","isPrivileged":true,"usesLegacyOrInteractiveAuth":true}],"assets":[{"id":"dc1","name":"SYD-DC01","role":"DomainController","criticality":"Normal","excludedFromIsolation":false}]}')
        $disr = Test-DroverAttackDisruptionReadiness -InputPath $disrPath
        $disr.SafeToEnable | Should -BeFalse
        $disr.Status | Should -Be 'HighBlastRadius'
        @($disr.Findings | Where-Object Code -eq 'DR-DISR-001').Count | Should -BeGreaterThan 0
        @($disr.Findings | Where-Object Code -eq 'DR-DISR-002').Count | Should -BeGreaterThan 0
        @($disr.Findings | Where-Object Code -eq 'DR-DISR-003').Count | Should -Be 1

        # Verify drover.ps1 rbac personas & defender disruption-check
        $cli = Join-Path $script:RepoRoot 'drover.ps1'
        $pJson = (& $cli rbac personas --role tier1 --json) -join "`n" | ConvertFrom-Json
        $pJson.Id | Should -Be 'tier1'
    }
}
