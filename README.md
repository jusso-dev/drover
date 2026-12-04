<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/drover-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/drover-banner-light.svg" />
    <img src="assets/drover-banner.svg" alt="Drover — Bulk Microsoft Sentinel content management in C# and PowerShell" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://jusso-dev.github.io/drover/getting-started.html"><strong>Getting Started (5 min)</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/powershell.html"><strong>PowerShell Guide</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/analytic-rules.html"><strong>Rules &amp; Converters</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/azure-devops.html"><strong>Azure DevOps &amp; RBAC</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/reference.html"><strong>Cmdlets &amp; CLI Reference</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/sample-plan-report.html"><strong>Sample Report</strong></a>
</p>

# Drover

**Bulk Microsoft Sentinel content management in PowerShell & C#.**

*Drover* brings declarative, GitOps-friendly bulk content management to Microsoft Sentinel — combining a fast compiled **.NET 10 / C# core engine**, a native **PowerShell binary module** (`Drover`), a cross-platform **CLI** (`drover`), and a native **Azure DevOps** extension (`DroverSentinel@1`).

Move entire detection packs (like `Azure/Azure-Sentinel` or `ThreatDefence/agentic-attack-detections`), Content Hub solutions, Scheduled / NRT / MSIC analytic rules, Sigma & YARA rules, custom threat hunting queries, STIX 2.1 Threat Intelligence feeds, watchlists, automation rules, workbooks, and KQL parsers into Sentinel cleanly, idempotently, and with `-WhatIf` / `--dry-run` drift planning.

---

## Features

| Capability | What Drover Does |
|---|---|
| **Analytic Rules (All Kinds & Formats)** | Bulk upsert **Scheduled**, **NRT** (auto-routed to `2024-10-01-preview`), **MicrosoftSecurityIncidentCreation** (`productFilter`, `severitiesFilter`, `displayNamesFilter`), and **Fusion** rules from native YAML, ARM JSON templates (resolving `[parameters(...)]` / `[variables(...).prop]`), Azure Portal ARM exports, and Content Hub Solution `mainTemplate.json` (`contentTemplates`). Omits orphan `templateVersion` so saved rules stay portal-editable, preserves ETag & portal fields via `GET -> merge -> PUT`, supports recursive globs (`frameworks/*/sentinel/analytics/*.yaml`), and can **pull enabled rules** (`--enabled-only`) or **skip existing enabled rules** (`--skip-existing-enabled`) during rollouts. |
| **Content Hub Solutions** | Browse, search, and bulk-install Sentinel Content Hub solutions via full ARM `packagedContent` deployment (`Microsoft.Resources/deployments` with LRO polling) and detect `templateVersion` drift in `Get-DroverPlan`. |
| **Sigma → Sentinel Compiler** | Built-in C# Sigma YAML parser & KQL transpiler (`SentinelNative`, `DefenderXDR`, `ASIM` profiles + custom YAML overrides) with boolean/quantifier conditions (`1 of selection*`, `not filter*`, `\| count(...)`), 3-offset `base64offset`, `windash`, `timeframe -> queryPeriod`, IPv4/IPv6 `cidr`, and fail-closed diagnostics. |
| **YARA → Sentinel Mapper** | Built-in C# YARA lexer supporting multi-line hex blocks, regexes, fail-closed AST checks on binary-only operators (`filesize`, `pe.*`), `FileHash` entity mappings, and explicit `meta` hash extraction to STIX 2.1 Threat Intelligence. |
| **Custom Threat Hunting Queries** | Bulk import Sentinel Hunting Queries from YAML, JSON, ARM `savedSearches`, or `.kql` files — including automatic splitting of multi-`// Example:` `.kql` files, `// ATT&CK:` parsing, and Log Analytics 256-character tag truncation. |
| **Threat Intelligence (STIX 2.1 & TAXII 2.1)** | Auto-detects and ingests **TAXII 2.1**, **STIX 2.1 JSON**, **MISP JSON**, **CSV**, and **plain-text IoC feeds**, refangs defanged indicators, supports feed-diff revocations, resumable checkpoints, 100-indicator batching, and `--redact-ti` TLP:RED/AMBER redaction. |
| **Watchlists, Automation, Workbooks & Parsers** | Single-call `rawContent` CSV Watchlist create + key-based delta sync, declarative Automation Rules, gallery/ARM Workbooks, and ASIM/KQL Parsers with canonical diffing. |
| **Semantic KQL Validator & `--test-query`** | Powered by **`Microsoft.Azure.Kusto.Language`** (`KustoCode.ParseAndAnalyze`) with offline workspace table schema caching (`drover schema export`), `entityMappings` output column checks, RE2 regex validation, offline MITRE ATT&CK matrix validation, and live Log Analytics Query API dry-run (`--test-query`). |
| **Desired-State Engine & Multi-Workspace MSSP** | Terraform-style `Get-DroverPlan` / `drover plan` (`+ create`, `~ update`, `! replace`, `- delete`, `^ upload`, `= unchanged`), signed plan artifacts (`--plan-out` / `--plan-in`), opt-in `--prune`, Polly v8 retry/LRO/rate-limit transport, Runspace-scoped PowerShell sessions, and multi-workspace fan-out (`--targets-file`, `--canary`, `--max-changes`, `--check-rbac`). |
| **Standalone HTML Reports** | Print-ready, Hallmark-styled, WCAG 2.1 AA light/dark standalone HTML reports (`Export-DroverHtmlReport` / `--html <path>`) with `--redact-ti` TLP redaction. |
| **Native Azure DevOps Integration** | Cross-platform **`Node20_1`** `DroverSentinel@1` task supporting **Workload Identity Federation (OIDC)** and **Service Principal** connections, direct `import-rules` with `skipExistingEnabled`, isolated PR plan comments (`drover pr-comment`), `##vso` logging, and JUnit XML. See [docs/azure-devops-setup.md](docs/azure-devops-setup.md). |

---

## Quick Start (5 Minutes)

> **Full walkthroughs:** [Getting Started Guide](https://jusso-dev.github.io/drover/getting-started.html) · [PowerShell Guide (Install, Auth, Recipes & Troubleshooting)](https://jusso-dev.github.io/drover/powershell.html)

### 1. Prerequisites

- **[.NET 10 SDK](https://dotnet.microsoft.com/download)** (`dotnet --version` → `10.0.x`)
- **[PowerShell 7.6+ (`pwsh`)](https://github.com/PowerShell/PowerShell)** (`$PSVersionTable.PSVersion` → `7.6+`, **not** Windows PowerShell 5.1)
  - Windows: `winget install Microsoft.PowerShell` and `winget install Microsoft.DotNet.SDK.10`
  - macOS: `brew install powershell/tap/powershell` and `brew install --cask dotnet-sdk`

### 2. Build & Install the PowerShell Module

```pwsh
# Run inside pwsh (PowerShell 7.6+)
git clone https://github.com/jusso-dev/drover.git
cd drover

# Builds Release binaries and installs Drover into your user PSModulePath
./build.ps1 -Install -SkipTests

# Now load Drover from ANY directory
Import-Module Drover
Get-Command -Module Drover
```

> **Windows:** run both commands in **PowerShell 7** (`pwsh`), not the default *Windows PowerShell* 5.1 console. `build.ps1` stops with an error under 5.1. A module installed by `pwsh` lives in `Documents\PowerShell\Modules`, so 5.1 reports *"no valid module file was found in any module directory"*.

*(Prefer not to copy into `PSModulePath`? Run `./build.ps1 -Configuration Release -SkipTests` and `Import-Module ./module/Drover/Drover.psd1 -Force` instead.)*

### 3. Try It Offline First (No Azure Subscription Needed)

```pwsh
# Validate KQL, MITRE ATT&CK, Sigma & YARA rules in the sample bundle
Test-DroverContent -ManifestPath ./examples/drover.yaml

# Preview a Terraform-style drift plan offline
Get-DroverPlan -ManifestPath ./examples/drover.yaml -Offline | Show-DroverPlan

# Generate a standalone HTML plan report
Export-DroverHtmlReport -ManifestPath ./examples/drover.yaml -Offline -OutputPath ./plan.html
```

---

## PowerShell Usage

### 1. Connect to Microsoft Sentinel

```pwsh
# Option A: Reuse your active Connect-AzAccount session
Connect-AzAccount
Connect-DroverFromAzContext -ResourceGroupName 'rg-secops-prod' -WorkspaceName 'law-sentinel-prod'

# Option B: DefaultAzureCredential / Azure CLI (az login)
Connect-DroverSentinel `
    -SubscriptionId '00000000-0000-0000-0000-000000000000' `
    -ResourceGroupName 'rg-secops-prod' `
    -WorkspaceName 'law-sentinel-prod'
```

### 2. Import Analytic Rules (YAML, Globs, ARM JSON, Content Hub)

```pwsh
# Import from an ARM template JSON (resolves [parameters('enableRules')]) and force-enable
Import-DroverAnalyticRule -Path './deploy/sentinel/artex.json' -Enable

# Import via recursive glob across a multi-framework repo while skipping any rule already enabled in Sentinel
Import-DroverAnalyticRule -Path './frameworks/*/sentinel/analytics/*.yaml' -SkipExistingEnabled

# Pull existing enabled analytic rules out of Sentinel
Get-DroverAnalyticRule -EnabledOnly | Format-Table DisplayName, Kind, Severity, Enabled
Export-DroverBundle -OutputDirectory ./enabled-baseline -EnabledOnly -AnalyticRulesOnly
```

### 3. Convert Sigma, YARA & Threat Intel via Pipeline

```pwsh
ConvertFrom-SigmaRule -Path ./examples/sigma -Profile DefenderXDR -NamePrefix '[Sigma] ' |
    Import-DroverAnalyticRule -WhatIf

$yara = ConvertFrom-YaraRule -Path ./examples/yara -TargetMode DefenderXDR -IncludeExtractedThreatIntel
$yara.AnalyticRules       | Import-DroverAnalyticRule -WhatIf
$yara.ExtractedIndicators | Import-DroverThreatIntel -WhatIf

Import-DroverHuntingQuery -Path ./examples/hunting-queries -WhatIf
Import-DroverWatchlist -Path ./examples/watchlists/vip-accounts.csv -Alias VipAccounts -ItemsSearchKey UserPrincipalName -WhatIf
```

### 4. Declarative GitOps Bundle (`drover.yaml`)

```pwsh
New-DroverBundleScaffold -Path ./my-sentinel-repo -Name contoso-soc
Test-DroverContent -ManifestPath ./examples/drover.yaml
Get-DroverPlan -ManifestPath ./examples/drover.yaml -SkipExistingEnabled | Show-DroverPlan
Import-DroverBundle -ManifestPath ./examples/drover.yaml -SkipExistingEnabled -WhatIf
```

---

## Standalone C# CLI Usage (CI/CD Ready)

```bash
# Direct manifest-free analytic rule import (YAML globs, ARM templates, Solution mainTemplate.json)
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll import analytic-rules \
  "frameworks/*/sentinel/analytics/*.yaml" deploy/sentinel/artex.json \
  --enable --skip-existing-enabled --check-rbac \
  --subscription "$SUB" --rg rg-secops --workspace law-sentinel

# Pull existing enabled analytic rules out of Sentinel as a GitOps baseline
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll export ./enabled-baseline \
  --enabled-only --analytic-rules-only \
  --subscription "$SUB" --rg rg-secops --workspace law-sentinel

# Validate, drift-plan, and apply a full drover.yaml bundle
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll validate examples/drover.yaml --junit validation.xml --html report.html
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll plan examples/drover.yaml --skip-existing-enabled --html plan.html
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll apply examples/drover.yaml --skip-existing-enabled --concurrency 4
```

### Rapid response (targeted live changes)

```bash
export SENTINEL_SUBSCRIPTION_ID=... SENTINEL_RESOURCE_GROUP=rg-secops SENTINEL_WORKSPACE_NAME=law-sentinel
drover rules list --filter "brute force" --json
drover rules disable "Brute force against Azure Portal" --dry-run    # then without --dry-run
drover rules delete "<rule-id>" --yes                                # backs up re-importable YAML first
drover ti add 198.51.100.7 "evil[.]example[.]com" --confidence 90 --valid-days 30 --description "IR-1234"
drover ti revoke 198.51.100.7 --reason "false positive"
```

Exit codes: `0` ok, `1` failure, `2` validation failed, `3` RBAC preflight failed, `4` rule selector not found/ambiguous.

---

## AI Agent Skills

[`skills/`](skills/README.md) ships agent skills (Claude Code, Codex, Cursor, ...) that drive the CLI safely:
`drover-sentinel` (command reference), `drover-threat-response` (add/disable/delete detections, push/revoke IOCs,
roll back) and `drover-rule-authoring` (rule YAML that validates first time). Install with
`cp -R skills/drover-* ~/.claude/skills/`. See [AGENTS.md](AGENTS.md).

---

## Azure DevOps Pipelines & Required Permissions

Drover runs in **Azure DevOps** on Linux and Windows agents. Fastest start: copy
[`azure-pipelines/examples/sentinel-content.yml`](azure-pipelines/examples/sentinel-content.yml) into your rules repo and
change the values marked `<-` — PRs get validated with the plan posted as a comment, merges to `main` deploy after
approval. The jobs come from [`azure-pipelines/templates/`](azure-pipelines/templates/) (`drover-validate-plan.yml`,
`drover-deploy.yml`, `drover-install.yml`); the `DroverSentinel@1` extension task is the alternative.

No step fetches or prints an access token: `AzureCLI@2` signs in with the service connection and `drover` uses that login.

### Azure RBAC Permissions Required

| Operation / Content Type | Built-in Azure RBAC Role | Exact ARM Actions | Recommended Scope |
|---|---|---|---|
| **Plan / PR Drift / Export Enabled Rules** | **Microsoft Sentinel Reader** | `Microsoft.SecurityInsights/alertRules/read`, `Microsoft.OperationalInsights/workspaces/read` | Resource Group or Workspace |
| **Deploy / Update / Enable / Delete Analytic Rules** | **Microsoft Sentinel Contributor** | `Microsoft.SecurityInsights/alertRules/read`, `write`, `delete` | Resource Group or Workspace |
| **Hunting Queries, KQL Parsers, `--test-query`, Schema Export** | **Log Analytics Contributor** | `Microsoft.OperationalInsights/workspaces/savedSearches/*`, `workspaces/query/read` | Log Analytics Workspace |
| **Workbooks** | **Workbook Contributor** | `Microsoft.Insights/workbooks/*` | Resource Group |
| **Automation Rules + Playbooks** | **Microsoft Sentinel Automation Contributor** | `Microsoft.SecurityInsights/automationRules/*` | Resource Group |
| **Azure Repos PR Plan Comments** | `<Project> Build Service` → **Contribute to pull requests: Allow** | Azure DevOps Git PR Thread API (leave `Contribute` / `Force push` **Denied**) | Repository |

> **Important:** `Microsoft Sentinel Responder` is **not** sufficient to deploy or edit analytic rules — it only covers incidents. For strict least-privilege DevOps pipelines, use **two WIF OIDC service connections** (`Microsoft Sentinel Reader` for PR drift plans and `Microsoft Sentinel Contributor` or the custom analytic-rules-only role gated behind an Azure DevOps Environment approval) and enable `--check-rbac`. Full role JSON, CLI commands, and pipeline YAML recipes are in [docs/azure-devops-setup.md](docs/azure-devops-setup.md).

---

## License

MIT — see [LICENSE](LICENSE).
