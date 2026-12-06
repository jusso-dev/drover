@{
    RootModule        = 'Drover.psm1'
    ModuleVersion     = '0.3.0'
    GUID              = 'a7e3b92c-8c1f-4e6a-9d51-2b4d90c3f8a1'
    Author            = 'jusso-dev'
    CompanyName       = 'jusso-dev'
    Copyright         = '(c) jusso-dev. MIT License.'
    Description          = 'Bulk Microsoft Sentinel content management in PowerShell & C#: Content Hub solutions, Analytic Rules, Sigma & YARA to KQL compilation, Threat Hunting queries, STIX 2.1 Threat Intelligence, Watchlists, Automation Rules, Workbooks, KQL Parsers, and GitOps drift planning.'
    PowerShellVersion    = '7.6'
    CompatiblePSEditions = @('Core')
    NestedModules     = @('bin/Drover.PowerShell.dll')
    FormatsToProcess  = @('Drover.Format.ps1xml')
    CmdletsToExport   = @(
        'Connect-DroverSentinel'
        'Get-DroverContext'
        'Disconnect-DroverSentinel'
        'ConvertFrom-SigmaRule'
        'ConvertFrom-YaraRule'
        'ConvertTo-DroverThreatIntel'
        'Get-DroverAnalyticRule'
        'Find-DroverAnalyticRule'
        'Import-DroverAnalyticRule'
        'Import-DroverHuntingQuery'
        'Import-DroverThreatIntel'
        'Import-DroverWatchlist'
        'Import-DroverAutomationRule'
        'Import-DroverWorkbook'
        'Import-DroverParser'
        'Get-DroverContentHubSolution'
        'Install-DroverContentHubSolution'
        'Test-DroverContent'
        'Get-DroverPlan'
        'Import-DroverBundle'
        'Export-DroverBundle'
        'Export-DroverSchema'
        'Export-DroverHtmlReport'
        'Export-DroverJUnitReport'
        'Publish-DroverAdoSummary'
        'Publish-DroverAdoPrComment'
        'Get-DroverDrift'
        'Backup-DroverWorkspace'
        'Restore-DroverWorkspace'
        'Get-DroverRuleHealth'
        'Set-DroverAnalyticRule'
        'Update-DroverRuleTemplate'
        'Test-DroverDefenderReadiness'
        'Export-DroverCoverage'
        'Get-DroverSourceHealth'
        'Test-DroverUpstreamContent'
        'Test-DroverRuleBacktest'
        'Get-DroverTableUsage'
        'Find-DroverTableMigration'
        'Test-DroverWorkspaceDoctor'
        'Get-DroverFalsePositiveFix'
        # --- Defender portal cutover audit ---
        'Test-DroverDefenderCutover'
        # --- MSSP fleet dashboard ---
        'Get-DroverFleetReport'
        # --- Ingestion watchdog and value ledger ---
        'Test-DroverIngestion'
        'Export-DroverIngestionWatchdog'
        'Get-DroverTableLedger'
        # Defender XDR custom detections
        'ConvertTo-DroverDefenderDetection'
        'ConvertFrom-DroverDefenderDetection'
        'Get-DroverDefenderDetection'
        'Publish-DroverDefenderDetection'
        'Get-DroverDetectionAdvice'
    )
    FunctionsToExport = @(
        'Connect-DroverFromAzContext'
        'New-DroverBundleScaffold'
        'Show-DroverPlan'
    )
    AliasesToExport   = @()
    PrivateData       = @{
        PSData = @{
            Tags         = @('MicrosoftSentinel', 'Sentinel', 'SIEM', 'Sigma', 'YARA', 'ThreatIntel', 'STIX', 'KQL', 'ContentHub', 'Security', 'BlueTeam')
            LicenseUri   = 'https://github.com/jusso-dev/drover/blob/main/LICENSE'
            ProjectUri   = 'https://github.com/jusso-dev/drover'
            ReleaseNotes = '0.3.0: drift detection with absorb and attribution, workspace backup/restore/migrate (Azure Storage via Entra ID), rule health, bulk rule edits, Content Hub template upgrades that keep tuning, MITRE coverage, Defender portal readiness lint, upstream content QA gate, tuning overlays and a false-positive catalogue, solutions.lock pinning, playbook/install doctor, table dependency map, retired-table migration assistant, alert backtests, and log source health for newly added sources.'
        }
    }
}
