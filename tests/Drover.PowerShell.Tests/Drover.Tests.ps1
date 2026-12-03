BeforeAll {
    $script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '../..')
    $script:ModuleManifest = Join-Path $script:RepoRoot 'module/Drover/Drover.psd1'
    $script:ExamplesDir = Join-Path $script:RepoRoot 'examples'
    Import-Module $script:ModuleManifest -Force
}

Describe 'Drover PowerShell Module' {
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

    It 'Exports JUnit XML, standalone HTML report, and handles Azure DevOps PR comment with -WhatIf' {
        $manifest = Join-Path $script:ExamplesDir 'drover.yaml'
        $junitPath = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-junit-" + [guid]::NewGuid().ToString('N') + '.xml')
        $htmlPath = Join-Path ([System.IO.Path]::GetTempPath()) ("drover-report-" + [guid]::NewGuid().ToString('N') + '.html')
        try {
            $written = Export-DroverJUnitReport -ManifestPath $manifest -OutputPath $junitPath
            Test-Path $written | Should -BeTrue
            [xml]$xml = Get-Content $written -Raw
            [int]$xml.testsuites.testsuite.failures | Should -Be 0

            $htmlWritten = Export-DroverHtmlReport -ManifestPath $manifest -OutputPath $htmlPath -Offline
            Test-Path $htmlWritten | Should -BeTrue
            $htmlText = Get-Content $htmlWritten -Raw
            $htmlText | Should -Match 'Hallmark'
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
