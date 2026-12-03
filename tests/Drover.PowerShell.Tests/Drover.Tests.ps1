BeforeAll {
    $script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '../..')
    $script:ModuleManifest = Join-Path $script:RepoRoot 'module/Drover/Drover.psd1'
    $script:ExamplesDir = Join-Path $script:RepoRoot 'examples'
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

    It 'Pipes Sigma rules into Test-DroverContent for validation' {
        $sigmaFile = Join-Path $script:ExamplesDir 'sigma/encoded-powershell.yaml'
        $rules = ConvertFrom-SigmaRule -Path $sigmaFile -Profile DefenderXDR -NamePrefix '[Sigma] '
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
        $fake = [Drover.Core.Client.InMemorySentinelClient]::new('sub-1', 'rg-1', 'ws-1')
        [Drover.PowerShell.DroverSession]::SetTestClient($fake)

        $rule = [Drover.Core.Models.AnalyticRuleDefinition]@{
            DisplayName = 'WhatIf Rule'
            Query = 'SecurityEvent | take 1'
        }

        $res = $rule | Import-DroverAnalyticRule -WhatIf
        $res.Action | Should -Be 'WhatIf'
        $fake.WriteCalls.Count | Should -Be 0
    }

    It 'Streams mixed success/failure ErrorRecords and stops on -ErrorAction Stop' {
        $fake = [Drover.Core.Client.InMemorySentinelClient]::new('sub-1', 'rg-1', 'ws-1')
        $fake.FailOnDisplayNames.Add('Bad Rule') | Out-Null
        [Drover.PowerShell.DroverSession]::SetTestClient($fake)

        $r1 = [Drover.Core.Models.AnalyticRuleDefinition]@{ DisplayName = 'Good Rule 1'; Query = 'SecurityEvent | take 1' }
        $r2 = [Drover.Core.Models.AnalyticRuleDefinition]@{ DisplayName = 'Bad Rule'; Query = 'SecurityEvent | take 1' }
        $r3 = [Drover.Core.Models.AnalyticRuleDefinition]@{ DisplayName = 'Good Rule 2'; Query = 'SecurityEvent | take 1' }

        # Mixed success/failure with ErrorAction Continue streams ErrorRecord AND continues to r3
        $errs = $null
        $results = @($r1, $r2, $r3) | Import-DroverAnalyticRule -ErrorVariable errs -ErrorAction SilentlyContinue
        $results.Count | Should -Be 3
        ($results | Where-Object Succeeded).Count | Should -Be 2
        ($results | Where-Object { -not $_.Succeeded }).Count | Should -Be 1
        $errs.Count | Should -Be 1
        $errs[0].FullyQualifiedErrorId | Should -Match 'UpsertAnalyticRuleFailed'

        # With -ErrorAction Stop, execution halts on Bad Rule and never writes Good Rule 2
        $fake.WriteCalls.Clear()
        { @($r2, $r3) | Import-DroverAnalyticRule -ErrorAction Stop } | Should -Throw '*Simulated Sentinel API rejection*'
        $fake.WriteCalls | Should -Not -Contain 'AnalyticRule:Good Rule 2'
    }

    It 'Emits structured ErrorRecords for malformed pipeline items' {
        $errs = $null
        $malformed = [Drover.Core.Models.AnalyticRuleDefinition]@{ DisplayName = ''; Query = 'SecurityEvent | take 1' }
        $malformed | Import-DroverAnalyticRule -WhatIf -ErrorVariable errs -ErrorAction SilentlyContinue
        $errs.Count | Should -Be 1
        $errs[0].FullyQualifiedErrorId | Should -Match 'MalformedAnalyticRule'

        $badObjErrs = $null
        'not-a-drover-object' | Test-DroverContent -ErrorVariable badObjErrs -ErrorAction SilentlyContinue | Out-Null
        $badObjErrs.Count | Should -Be 1
        $badObjErrs[0].FullyQualifiedErrorId | Should -Match 'UnsupportedContentType'
    }

    It 'Refuses mismatched manifest workspace unless -ForceTarget is specified' {
        $fake = [Drover.Core.Client.InMemorySentinelClient]::new('sub-connected', 'rg-connected', 'ws-connected')
        [Drover.PowerShell.DroverSession]::SetTestClient($fake)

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
"@ | Set-Content -Path $manifestPath -Encoding utf8NoBOM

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

    It 'Isolates DroverSession per PowerShell Runspace safely under parallel execution' {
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
}
