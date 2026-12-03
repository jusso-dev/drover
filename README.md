<p align="center">
  <img src="assets/drover-banner.svg" alt="Drover — Bulk Microsoft Sentinel content management in C# and PowerShell" width="100%" />
</p>

<p align="center">
  <a href="https://jusso-dev.github.io/drover/"><strong>Documentation Site</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/sample-plan-report.html"><strong>Sample HTML Plan Report</strong></a> ·
  <a href="examples/drover.yaml"><strong>Example Manifest</strong></a> ·
  <a href="azure-pipelines.yml"><strong>Azure Pipelines</strong></a>
</p>

# Drover

**Bulk Microsoft Sentinel content management in PowerShell & C#.**

*Drover* brings declarative, GitOps-friendly bulk content management to Microsoft Sentinel — combining a fast compiled **.NET / C# core engine**, a native **PowerShell binary module** (`Drover`), and a cross-platform **CLI** (`drover`).

Move entire detection packs, Content Hub solutions, Sigma & YARA rules, custom threat hunting queries, STIX 2.1 Threat Intelligence feeds, watchlists, automation rules, workbooks, and KQL parsers into Sentinel cleanly, idempotently, and with `-WhatIf` / `--dry-run` drift planning.

---

## Features

| Capability | What Drover Does |
|---|---|
| **Content Hub Solutions** | Browse, search, and bulk-install Sentinel Content Hub solutions (`contentProductPackages` / `contentPackages` / `contentTemplates`), plus optionally extract and deploy analytic rule templates from installed solutions with severity/enablement overrides. |
| **Analytic Rules** | Bulk upsert Scheduled, NRT, Fusion, and MicrosoftSecurityIncidentCreation rules from Microsoft `Azure-Sentinel` GitHub YAML, Drover YAML, or ARM JSON with deterministic GUIDs, entity mappings, MITRE tactics/techniques, and incident grouping. |
| **Sigma -> Sentinel Compiler** | Built-in C# Sigma YAML parser & KQL transpiler supporting `SentinelNative`, `DefenderXDR`, and `ASIM` mapping profiles (plus custom YAML mapping overrides), full boolean/quantifier conditions (`1 of selection*`, `not filter*`, `\| count(Field) by Group >= N`), value modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `base64`, `exists`), MITRE ATT&CK extraction, and entity mapping inference. |
| **YARA -> Sentinel Mapper** | Built-in C# YARA parser that maps `.yar`/`.yara` rules into Defender XDR or Sentinel Native KQL Analytic Rules or Hunting Queries, preserves condition quantifiers (`2 of ($s*)`, `all of them`), flags binary-only hex signatures transparently, and extracts embedded `meta` hashes (`sha256`/`sha1`/`md5`) straight into STIX 2.1 Threat Intelligence. |
| **Custom Threat Hunting Queries** | Bulk import Sentinel Hunting Queries from YAML, JSON, or standalone `.kql` files with lightweight `// key: value` frontmatter. |
| **Threat Intelligence (STIX 2.1)** | Auto-detects and ingests **STIX 2.1 JSON**, **MISP JSON**, **CSV**, and **plain-text IoC feeds**, automatically refangs defanged indicators (`hxxps://`, `[.]`, `[@]`), deduplicates, converts to STIX 2.1 patterns, and uploads via Sentinel's Upload Indicators API in automatic 100-indicator batches. |
| **Watchlists** | Bulk upsert Sentinel Watchlists + items directly from CSV or JSON files with deterministic item keys. |
| **Automation Rules** | Declarative YAML/JSON incident triage rules (severity/status/owner/labels, Logic App playbook triggers, incident tasks). |
| **Workbooks & KQL/ASIM Parsers** | Bulk import Sentinel Workbook gallery/ARM JSON templates and saved KQL/ASIM function parsers. |
| **Static Validator & KQL Linter** | Pre-flight validation catching Sentinel API limits (query length, `queryFrequency <= queryPeriod`, valid ISO-8601 durations, entity mapping caps, duplicate IDs) plus a KQL lexer linting unbalanced quotes/parentheses/brackets and `search *` anti-patterns. |
| **Drift Plan & Workspace Export** | Terraform-style `Get-DroverPlan` / `drover plan` (`+ create`, `~ update`, `^ upload`, `= unchanged`), `-WhatIf` / `--dry-run`, resilient `429`/`5xx` exponential backoff, and `Export-DroverBundle` to snapshot an existing workspace into GitOps YAML. |
| **Standalone HTML Reports** | Print-ready, filterable standalone HTML reports (`Export-DroverHtmlReport` / `--html <path>`) for Validation, Drift Plans, and Deployments with expandable KQL/STIX previews and one-click CLI/PowerShell reproduction commands. |
| **Native Azure DevOps Integration** | Auto-detects Azure Pipelines (`TF_BUILD=True`), emits `##vso[task.logissue]`, `##vso[task.setvariable]`, and `##vso[task.uploadsummary]`, supports Workload Identity Federation (OIDC) without secrets, exports JUnit XML for `PublishTestResults@2`, posts/updates Azure Repos PR plan comments, and includes reusable YAML templates + a custom `DroverSentinel@1` pipeline task extension. |

---

## Architecture

```
drover/
├── src/
│   ├── Drover.Core/          # C# engine: Sigma & YARA compilers, TI parser, validators, Sentinel REST client, orchestrator
│   ├── Drover.PowerShell/    # C# binary PowerShell cmdlets with pipeline + ShouldProcess (-WhatIf) support
│   └── Drover.Cli/           # Cross-platform .NET CLI (`drover`) for CI/CD and terminal workflows
├── module/Drover/            # PowerShell module manifest (Drover.psd1), helpers (Drover.psm1), rich table views
├── examples/                 # Complete working multi-content bundle (drover.yaml + every content type)
├── tests/
│   ├── Drover.Core.Tests/    # xUnit tests (converters, parsers, KQL linter, mocked REST client & drift planner)
│   └── Drover.PowerShell.Tests/ # Pester 5 end-to-end cmdlet tests
└── build.ps1                 # One-command build, module staging, and test runner
```

---

## Quick Start

### Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- [PowerShell 7.4+](https://github.com/PowerShell/PowerShell)

### Build & Import the PowerShell Module

```pwsh
git clone https://github.com/jusso-dev/drover.git
cd drover
./build.ps1

Import-Module ./module/Drover/Drover.psd1 -Force
```

---

## PowerShell Usage

### 1. Connect to Microsoft Sentinel

Use your existing `Az.Accounts` session, `DefaultAzureCredential` / `az login`, or a bearer token:

```pwsh
# Option A: Reuse your active Connect-AzAccount session
Connect-AzAccount
Connect-DroverFromAzContext `
    -ResourceGroupName 'rg-secops-prod' `
    -WorkspaceName 'law-sentinel-prod'

# Option B: Use DefaultAzureCredential / Service Principal / Azure CLI
Connect-DroverSentinel `
    -SubscriptionId '00000000-0000-0000-0000-000000000000' `
    -ResourceGroupName 'rg-secops-prod' `
    -WorkspaceName 'law-sentinel-prod'
```

### 2. Convert Sigma & YARA Rules via PowerShell Pipeline

```pwsh
# Compile a directory of Sigma rules to Defender XDR KQL, validate them, and import with -WhatIf
ConvertFrom-SigmaRule -Path ./examples/sigma -Profile DefenderXDR -NamePrefix '[Sigma] ' |
    Import-DroverAnalyticRule -WhatIf

# Validate Sigma rules before deploying
ConvertFrom-SigmaRule -Path ./examples/sigma -Profile ASIM | Test-DroverContent

# Map YARA rules to Sentinel Analytic Rules AND extract embedded meta hashes as STIX 2.1 Threat Intel
$yara = ConvertFrom-YaraRule -Path ./examples/yara -TargetMode DefenderXDR -IncludeExtractedThreatIntel
$yara.AnalyticRules       | Import-DroverAnalyticRule -WhatIf
$yara.ExtractedIndicators | Import-DroverThreatIntel -WhatIf
```

### 3. Bulk Import Threat Intelligence, Hunts, Watchlists & Content Hub

```pwsh
# Ingest CSV, plain-text (even defanged!), STIX 2.1, or MISP JSON feeds
ConvertTo-DroverThreatIntel -Path ./examples/threat-intel/c2-feed.csv | Format-Table
Import-DroverThreatIntel -Path ./examples/threat-intel -Source 'Contoso-CTI' -TlpLevel 'TLP:AMBER' -WhatIf

# Import .kql hunting queries (with // frontmatter) or YAML hunting queries
Import-DroverHuntingQuery -Path ./examples/hunting-queries -WhatIf

# Import a CSV Watchlist
Import-DroverWatchlist -Path ./examples/watchlists/vip-accounts.csv -Alias VipAccounts -ItemsSearchKey UserPrincipalName -WhatIf

# Browse and install Content Hub solutions + deploy selected analytic rule templates
Get-DroverContentHubSolution -Filter 'Entra'
Install-DroverContentHubSolution -ContentId 'azuresentinel.azure-sentinel-solution-microsoftentra' -DeployAnalyticRules -WhatIf
```

### 4. Declarative GitOps Bundle (`drover.yaml`)

```pwsh
# Bootstrap a new Sentinel content repo
New-DroverBundleScaffold -Path ./my-sentinel-repo -Name contoso-soc

# Validate everything statically (including KQL linting)
Test-DroverContent -ManifestPath ./examples/drover.yaml

# Preview Terraform-style plan (offline or live drift against Sentinel)
Get-DroverPlan -ManifestPath ./examples/drover.yaml -Offline | Show-DroverPlan

# Deploy the entire bundle in dependency order (Content Hub -> Parsers -> Watchlists -> Analytic Rules -> Hunts -> Automation -> Workbooks -> TI)
Import-DroverBundle -ManifestPath ./examples/drover.yaml -WhatIf

# Snapshot an existing Sentinel workspace back into GitOps YAML
Export-DroverBundle -OutputDirectory ./workspace-backup
```

---

## Standalone C# CLI Usage (CI/CD Ready)

```bash
# Validate a full bundle (exits non-zero on validation errors)
dotnet run --project src/Drover.Cli -- validate examples/drover.yaml

# Offline or live drift plan
dotnet run --project src/Drover.Cli -- plan examples/drover.yaml --offline

# Dry-run or live apply
dotnet run --project src/Drover.Cli -- apply examples/drover.yaml --dry-run

# Convert Sigma, YARA, or Threat Intel directly from the terminal
dotnet run --project src/Drover.Cli -- convert sigma examples/sigma --profile DefenderXDR --format json --out ./out/sigma
dotnet run --project src/Drover.Cli -- convert yara  examples/yara  --mode DefenderXDR --extract-ti --out ./out/yara
dotnet run --project src/Drover.Cli -- convert ti    examples/threat-intel/c2-feed.csv --out ./out/stix.json
```

---

## Declarative Manifest (`drover.yaml`)

See [examples/drover.yaml](examples/drover.yaml) for a full working manifest covering:
- `contentHub`: Solutions to install + template filtering & enablement overrides
- `analyticRules`: Native Sentinel YAML/JSON directories
- `sigma`: Sigma rule directories with per-source mapping profile (`SentinelNative`, `DefenderXDR`, `ASIM`) and optional custom mapping file
- `yara`: YARA rule directories with `DefenderXDR`/`SentinelNative` target mode, `AnalyticRule`/`HuntingQuery` output, and optional STIX TI hash extraction
- `huntingQueries`: `.kql` / `.yaml` / `.json` threat hunts
- `threatIntel`: STIX 2.1, MISP, CSV, or plain-text IoC feeds
- `watchlists`: CSV/JSON watchlists with `itemsSearchKey`
- `automationRules`, `workbooks`, and `parsers`

---

## Native Azure DevOps Pipelines Integration

Drover works natively in **Azure DevOps** on both **Windows (`windows-latest`)** and **Linux (`ubuntu-latest`)** agents:

- **Automatic Azure Pipelines Detection (`TF_BUILD=True` or `--ado`)**:
  - Emits inline `##vso[task.logissue]` annotations for validation errors & KQL warnings.
  - Publishes pipeline output variables (`DROVER_CREATE_COUNT`, `DROVER_UPDATE_COUNT`, `DROVER_UPLOAD_COUNT`, `DROVER_ERROR_COUNT`, `DROVER_SUCCEEDED_COUNT`, `DROVER_FAILED_COUNT`).
  - Uploads a rich Markdown summary directly to the Azure Pipelines Summary tab via `##vso[task.uploadsummary]`.
- **Zero-Secret Workload Identity Federation (OIDC)**:
  - Automatically exchanges Azure DevOps OIDC assertions (`SYSTEM_OIDCREQUESTURI` + `SYSTEM_ACCESSTOKEN`) for Entra ID ARM tokens, or works seamlessly inside `AzureCLI@2` and `AzurePowerShell@5`.
- **Azure Repos PR Plan Comments**:
  - Pass `--pr-comment` (CLI) or pipe into `Publish-DroverAdoPrComment` (PowerShell) to post or update a single clean plan comment on every Pull Request.
- **JUnit Validation Results (`PublishTestResults@2`)**:
  - Pass `--junit <path>` (CLI) or run `Export-DroverJUnitReport` (PowerShell) so every Analytic Rule, Sigma/YARA rule, Hunting Query, Watchlist, and TI indicator appears in the Azure DevOps **Tests** tab.
- **Ready-to-Use Templates & Extension**:
  - [azure-pipelines.yml](azure-pipelines.yml) — complete multi-stage PR validation + environment-gated Sentinel deployment pipeline.
  - [azure-pipelines/templates/drover-validate-plan.yml](azure-pipelines/templates/drover-validate-plan.yml) & [azure-pipelines/templates/drover-deploy.yml](azure-pipelines/templates/drover-deploy.yml) — reusable pipeline templates.
  - [azure-devops-extension/](azure-devops-extension/) — custom `DroverSentinel@1` Azure DevOps Marketplace task scaffold (`vss-extension.json` + `task.json` + `run.ps1`).

---

## Permissions Required in Azure

To deploy live content to a Microsoft Sentinel workspace, the authenticated principal needs:
- **Microsoft Sentinel Contributor** (on the target Resource Group / Log Analytics workspace) for Analytic Rules, Content Hub, Watchlists, Automation Rules, and Threat Intelligence.
- **Log Analytics Contributor** (or Saved Searches write) for Hunting Queries and KQL Parsers.
- **Workbook Contributor** (or Monitoring Contributor) for Workbooks.

---

## License

MIT — see [LICENSE](LICENSE).
