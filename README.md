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
| **Content Hub Solutions** | Browse, search, and bulk-install Sentinel Content Hub solutions via full ARM `packagedContent` deployment (`Microsoft.Resources/deployments` with LRO polling), resolve ARM template expressions (`[variables(...)]` / `[parameters(...)]`) cleanly, and detect `templateVersion` drift in `Get-DroverPlan`. |
| **Analytic Rules** | Bulk upsert Scheduled, NRT, Fusion, and MicrosoftSecurityIncidentCreation rules with canonical field-level diffing, `GET -> merge -> PUT` ETag preservation (never clobbering portal-managed fields), `kind` replace detection, deterministic GUIDs, entity mappings, MITRE tactics/techniques, and incident grouping. |
| **Sigma -> Sentinel Compiler** | Built-in C# Sigma YAML parser & KQL transpiler with pySigma parity (`SentinelNative`, `DefenderXDR`, `ASIM` profiles + custom YAML overrides), full boolean/quantifier conditions (`1 of selection*`, `not filter*`, `\| count(Field) by Group >= N`), 3-offset `base64offset`, leading-dash/Unicode `windash`, `timeframe -> queryPeriod`, IPv4/IPv6 `cidr`, escaped wildcards, and fail-closed diagnostics on unknown modifiers. |
| **YARA -> Sentinel Mapper** | Built-in C# YARA tokenizer/lexer supporting multi-line hex blocks, braces inside regexes (`/a{2,3}/`), fail-closed condition AST parsing (rejecting binary-only `#a`/`@a`/`pe.*`/`filesize` operators cleanly), `FileHash` `Algorithm` + `Value` entity mappings, and explicit-key `meta` hash extraction straight into STIX 2.1 Threat Intelligence. |
| **Custom Threat Hunting Queries** | Bulk import Sentinel Hunting Queries from YAML, JSON, or standalone `.kql` files with lightweight `// key: value` frontmatter. |
| **Threat Intelligence (STIX 2.1 & TAXII 2.1)** | Auto-detects and ingests **TAXII 2.1 pull collections**, **STIX 2.1 JSON** (preserving `created` & `object_marking_refs`), **MISP JSON** (including `Object[].Attribute`), **CSV**, and **plain-text IoC feeds**, refangs defanged indicators, supports feed-diff revocations (`revoked: true`), resumable batch checkpoints, rate-limited 100-indicator uploads, and `--redact-ti` TLP:RED/AMBER artifact redaction. |
| **Watchlists** | Bulk upsert Sentinel Watchlists via single-call `rawContent` CSV upload on create, `provisioningState` polling, key-based delta item sync (`PUT` added/modified, `DELETE` removed) on update, and immutable `itemsSearchKey` replace detection. |
| **Automation Rules** | Declarative YAML/JSON incident triage rules (severity/status/owner/labels, Logic App playbook triggers, incident tasks) with ETag merge and full condition/action diffing. |
| **Workbooks & KQL/ASIM Parsers** | Bulk import Sentinel Workbook gallery/ARM JSON templates and saved KQL/ASIM function parsers with canonical diffing and ETag preservation. |
| **Semantic KQL Validator & `--test-query`** | Powered by official **`Microsoft.Azure.Kusto.Language`** (`KustoCode.ParseAndAnalyze`) with offline workspace table schema caching (`drover schema export`), `entityMappings` output column checks, RE2 regex compatibility checks, offline MITRE ATT&CK matrix validation, and live Log Analytics Query API dry-run (`--test-query`). |
| **Desired-State Engine & Multi-Workspace MSSP** | Terraform-style `Get-DroverPlan` / `drover plan` (`+ create`, `~ update`, `! replace`, `- delete`, `^ upload`, `= unchanged`), signed plan artifacts (`--plan-out` / `--plan-in`), state-tracked opt-in `--prune`, Polly v8 retry/LRO/rate-limit transport, Runspace-scoped PowerShell sessions, and multi-workspace/Lighthouse fan-out (`targets:` / `--targets-file`, `--canary`, `--max-changes`, `--check-rbac`). |
| **Standalone HTML Reports** | Print-ready, WCAG 2.1 AA light/dark standalone HTML reports (`Export-DroverHtmlReport` / `--html <path>`) for Validation, Drift Plans, Deployments, and Multi-Workspace Fleet Rollouts with `--redact-ti` TLP redaction. |
| **Native Azure DevOps Integration** | Production cross-platform **`Node20_1`** `DroverSentinel@1` task with WIF/OIDC (`connectedServiceNameARM`), isolated PR comment publishing (`drover pr-comment`), `##vso` logging, JUnit XML, and full setup guide ([docs/azure-devops-setup.md](docs/azure-devops-setup.md)). |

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
