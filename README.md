<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/drover-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/drover-banner-light.svg" />
    <img src="assets/drover-banner.svg" alt="Drover - Bulk Microsoft Sentinel content management in C# and PowerShell" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://jusso-dev.github.io/drover/getting-started.html"><strong>Getting Started (5 min)</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/powershell.html"><strong>PowerShell Guide</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/analytic-rules.html"><strong>Rules &amp; Converters</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/operations.html"><strong>Operations &amp; Health</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/azure-devops.html"><strong>Azure DevOps &amp; RBAC</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/reference.html"><strong>Cmdlets &amp; CLI Reference</strong></a> ·
  <a href="https://jusso-dev.github.io/drover/sample-plan-report.html"><strong>Sample Report</strong></a>
</p>

# Drover

**Bulk Microsoft Sentinel content management in PowerShell & C#.**

*Drover* brings declarative, GitOps-friendly bulk content management to Microsoft Sentinel, combining a pure native **PowerShell script module** (`Drover`, zero `.NET` build required on Windows PowerShell 5.1 & PowerShell 7+), a fast compiled **.NET 10 / C# core engine & CLI** (`drover`), and a native **Azure DevOps** extension (`DroverSentinel@1`).

Move entire detection packs (like `Azure/Azure-Sentinel` or `ThreatDefence/agentic-attack-detections`), Content Hub solutions, Scheduled / NRT / MSIC analytic rules, Sigma & YARA rules, custom threat hunting queries, STIX 2.1 Threat Intelligence feeds, watchlists, automation rules, workbooks, and KQL parsers into Sentinel cleanly, idempotently, and with `-WhatIf` / `--dry-run` drift planning.

---

## Features

### Deploy content as code

| Capability | What Drover does |
|---|---|
| **Analytic rules (all kinds and formats)** | Bulk upsert Scheduled, NRT, Microsoft incident-creation and Fusion rules from native YAML, ARM templates (parameters and variables resolved), portal exports and Content Hub `mainTemplate.json`. Keeps portal-only fields with read-merge-write, supports recursive globs, and can pull enabled rules (`--enabled-only`) or leave rules that are already enabled alone (`--skip-existing-enabled`). |
| **Everything else Sentinel holds** | Hunting queries (YAML, JSON, ARM, `.kql`), watchlists with key-based row sync, automation rules, workbooks, KQL/ASIM parsers, and Content Hub solution installs. |
| **Sigma and YARA** | Built-in compilers to KQL (Sentinel, Defender XDR and ASIM profiles) that emit explicit conversion warnings (`--strict` exits `2` on warnings) and fail closed on constructs they cannot translate safely (including Sigma 2.0 `correlation:` rules and binary-only YARA conditions). YARA metadata hashes, including repeated and numbered keys, are matched in Defender XDR queries and can feed threat intel. |
| **Threat intelligence** | STIX 2.1, TAXII 2.1, MISP, CSV and plain-text IOC feeds, with linear-time STIX 2.1 pattern validation, defanged-indicator handling, feed-diff revocation and resumable uploads. |
| **Validation** | Static KQL/schema checks (and `Microsoft.Azure.Kusto.Language` in the C# engine), plus analytic rule (`DR-AR-*`), watchlist (`DR-WL-*`), STIX 2.1 threat intel (`DR-TI-*`), automation rule (`DR-AU-*`), entity-mapping, RE2 regex and MITRE ATT&CK checks. `--test-query` / `-TestQuery` runs them live. |
| **Plan and apply** | Terraform-style `plan` / `apply` with field-level and unified KQL diffs (`--diff`), safe dry-run previews by default on destructive `Delete`/`Replace` changes (exit `6` until confirmed with `--yes` or a signed `--plan-in`), opt-in `--prune`, blast-radius limits (`--max-changes`), RBAC preflight, `--json` output, and multi-workspace roll-out with a canary. |
| **Reports and pipelines** | Accessible Hallmark HTML reports with TLP redaction, JUnit output, Azure DevOps templates and the `DroverSentinel@1` task with workload identity federation. No step fetches or prints an access token. |

### Operate and keep it healthy

Full guide: [Operations & Health](https://jusso-dev.github.io/drover/operations.html) · [Architecture & Design Doc](docs/design.md)

| Capability | What Drover does |
|---|---|
| **Drift checks** | `drover drift` / `Get-DroverDrift` finds portal edits, deletions, changed watchlist rows and content nobody put in Git. It names who made each change, can write portal edits back into the YAML for a PR, and exits `5` on drift. |
| **Backup, restore, migrate** | Lossless zip backups of every content type (including watchlist rows, workbooks, settings and data connectors) to a file or Azure Storage with Entra ID auth and retention. Restore checks integrity and never deletes; `migrate` copies a workspace to another one. |
| **Log source health** | `drover sources health` deep-checks newly added sources: late data, future timestamps, empty columns, custom logs that never parsed, rules reading empty columns, connectors that report healthy while their table is empty, and Content Hub rules that would cover the source. |
| **Rule health** | Failing, auto-disabled, never-fired, noisy and mostly-false-positive rules, plus rules whose tables, parsers or watchlists are missing. |
| **Vendor rule checks** | `drover lint --upstream` checks Content Hub or `Azure/Azure-Sentinel` rules against your workspace before they ship (wrong-case columns, GCC joins, tables you don't ingest) and writes a skip list. |
| **Tuning that survives upgrades** | Overlay files add watchlist allowlists and filters after the vendor query on every deploy and upgrade. A built-in catalogue has opt-in fixes for documented false positives, each linked to its upstream issue. |
| **Safe template upgrades** | `drover templates upgrade` keeps your settings, re-applies overlays, checks the new version first and honours a `solutions.lock` pin file. Anything it holds back exits `2`. |
| **Defender portal readiness** | `drover lint --defender-portal` and `drover doctor unified` flag what changes on the move: rules that get switched off, alert-only rules, automation conditions that stop matching, and playbooks with renamed triggers or missing permissions. |
| **Tables and retired connectors** | `drover tables usage` lists everything that reads a table before you change its plan. `drover migrate-tables` finds content on retired tables and playbooks still using the HTTP Data Collector API, and writes proposed rewrites. |
| **Before you enable** | `drover backtest` estimates alerts per day; `rules enable --from-solution --profile baseline` enables a solution's rules that have data and stay quiet. Also: bulk edits (`rules set`), MITRE coverage, `adopt` portal rules into Git, `promote` dev to prod. |

---

## Quick Start (5 Minutes)

> **Full walkthroughs:** [Getting Started Guide](https://jusso-dev.github.io/drover/getting-started.html) · [PowerShell Guide (Install, Auth, Recipes & Troubleshooting)](https://jusso-dev.github.io/drover/powershell.html)

### 1. Prerequisites

- **Pure Native PowerShell (Zero `.NET` build needed):** **Windows PowerShell 5.1** (`powershell.exe`) or **[PowerShell 7+](https://github.com/PowerShell/PowerShell)** (`pwsh`) on Windows, macOS, or Linux. No Visual Studio, no `.NET SDK`, and no external PSGallery modules required.
- **Optional C# CLI:** Download a prebuilt binary from [GitHub Releases](https://github.com/jusso-dev/drover/releases/latest) (`drover-win-x64.exe`, `drover-osx-arm64`, `drover-linux-x64`), or build from source with **[.NET 10 SDK](https://dotnet.microsoft.com/download)**.

### 2. Install or Import the Native PowerShell Module (No Build Needed)

**From GitHub Releases (Windows):**

```powershell
# Download Drover-PowerShell-Module.zip from https://github.com/jusso-dev/drover/releases/latest
$modFolder = if ($PSVersionTable.PSEdition -eq 'Desktop') { 'WindowsPowerShell\Modules\Drover' } else { 'PowerShell\Modules\Drover' }
$dest = Join-Path ([Environment]::GetFolderPath('MyDocuments')) $modFolder
Expand-Archive -Path .\Drover-PowerShell-Module.zip -DestinationPath $dest -Force
Get-ChildItem -Path $dest -Recurse -File | Unblock-File

Import-Module Drover
Get-Command -Module Drover
```

**From Git (Windows, macOS, Linux):**

```powershell
git clone https://github.com/jusso-dev/drover.git
cd drover

# Import directly (no dotnet build or Visual Studio required)
Import-Module ./module/Drover/Drover.psd1 -Force
Get-Command -Module Drover

# Or install into your user PSModulePath (installs for both PS 5.1 and PS 7+ on Windows):
./build.ps1 -Install -PowerShellOnly -SkipTests

# Or run the pure PowerShell CLI entrypoint directly:
./drover.ps1 plan ./examples/drover.yaml --offline
```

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

The PowerShell module and the CLI give the same content the same resource ID, so you can use both on one repository. Content that an earlier PowerShell release (up to 0.3.0) deployed under a different ID keeps it: both tools find the live copy and update it in place. If both copies are already live, the plan reports `DR-ID-001` and leaves the older one for you to review.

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

# Validate, drift-plan (with field & KQL diffs), and apply a full drover.yaml bundle
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll validate examples/drover.yaml --junit validation.xml --html report.html
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll plan examples/drover.yaml --diff --skip-existing-enabled --html plan.html
dotnet src/Drover.Cli/bin/Release/net10.0/drover.dll apply examples/drover.yaml --skip-existing-enabled --concurrency 4
# Per-command usage and flags: drover help <command> or drover <command> --help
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

### Operations and health

Full walkthrough with every flag: [Operations & Health guide](https://jusso-dev.github.io/drover/operations.html).

```bash
# Drift and backup
drover drift drover.yaml --unmanaged --attribute        # exit 5 when the workspace drifted from Git
drover backup create --storage-account stsentinelbackups --container sentinel-backups --keep 30
drover restore ./backup.zip --dry-run                   # never deletes; --overwrite replaces existing items
drover migrate --to-workspace law-sentinel-dr --to-rg rg-secops-dr --disable-rules --dry-run

# Health
drover sources health --table Acme_CL                   # check a log source you connected today
drover rules health --days 30                           # failing, silent and noisy rules

# Vendor content and upgrades
drover lint --upstream contenthub:* --skip-list upstream-skip.txt
drover templates upgrade --overlays overlays/prod.yaml --lock solutions.lock --dry-run
drover backtest contenthub:<solution-id> --days 7

# Defender portal and tables
drover doctor unified
drover tables usage --table SigninLogs
drover migrate-tables --playbook-rg rg-playbooks --out ./rewrites
```

Tuning lives in an overlay file referenced from `drover.yaml` (`overlays: [./overlays/prod.yaml]`):

```yaml
rules:
  3af9285d-bb98-4a35-ad29-5ea39ba0c628:          # template id, rule id, or display name
    severity: Medium
    excludeWatchlists:
      - { alias: ServiceAccounts, column: UserPrincipalName }
    queryAppend: "| where IPAddress !startswith '10.'"
    reason: TICKET-1234
```

Exit codes: `0` ok, `1` failure, `2` validation/lint/health/parse check failed (or `--strict` warnings), `3` RBAC preflight failed, `4` rule selector not found/ambiguous, `5` drift found, `6` destructive changes require `--yes` or `--plan-in` (defaulted safely to dry-run preview).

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
change the values marked `<-`: PRs get validated with the plan posted as a comment, and merges to `main` deploy after
approval. The jobs come from [`azure-pipelines/templates/`](azure-pipelines/templates/) (`drover-validate-plan.yml`,
`drover-deploy.yml`, `drover-install.yml`); the `DroverSentinel@1` extension task is the alternative.

No step fetches or prints an access token: `AzureCLI@2` signs in with the service connection and `drover` uses that login.

Scheduled operations: [`azure-pipelines/examples/sentinel-operations.yml`](azure-pipelines/examples/sentinel-operations.yml) runs a nightly
backup to Azure Storage (`drover-backup.yml`), a drift check (`drover-drift.yml`, JUnit + run summary, fails on drift) and a
log source health check (`drover-source-health.yml`, fails on stale/silent/unparsed sources). A GitHub Actions
equivalent using OIDC is in [`examples/github-actions/sentinel-operations.yml`](examples/github-actions/sentinel-operations.yml).

### Azure RBAC Permissions Required

| Operation / Content Type | Built-in Azure RBAC Role | Exact ARM Actions | Recommended Scope |
|---|---|---|---|
| **Plan / PR Drift / Export Enabled Rules** | **Microsoft Sentinel Reader** | `Microsoft.SecurityInsights/alertRules/read`, `Microsoft.OperationalInsights/workspaces/read` | Resource Group or Workspace |
| **Deploy / Update / Enable / Delete Analytic Rules** | **Microsoft Sentinel Contributor** | `Microsoft.SecurityInsights/alertRules/read`, `write`, `delete` | Resource Group or Workspace |
| **Hunting Queries, KQL Parsers, `--test-query`, Schema Export** | **Log Analytics Contributor** | `Microsoft.OperationalInsights/workspaces/savedSearches/*`, `workspaces/query/read` | Log Analytics Workspace |
| **Workbooks** | **Workbook Contributor** | `Microsoft.Insights/workbooks/*` | Resource Group |
| **Automation Rules + Playbooks** | **Microsoft Sentinel Automation Contributor** | `Microsoft.SecurityInsights/automationRules/*` | Resource Group |
| **Backups to Azure Storage** | **Storage Blob Data Contributor** (backup, prune) / **Storage Blob Data Reader** (restore) | `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*` | Backup container |
| **Rule health / drift attribution** | **Log Analytics Reader** | `Microsoft.OperationalInsights/workspaces/query/read` (SentinelHealth, SecurityAlert, SecurityIncident, AzureActivity) | Log Analytics Workspace |
| **Azure Repos PR Plan Comments** | `<Project> Build Service` → **Contribute to pull requests: Allow** | Azure DevOps Git PR Thread API (leave `Contribute` / `Force push` **Denied**) | Repository |

> **Important:** `Microsoft Sentinel Responder` is **not** sufficient to deploy or edit analytic rules; it only covers incidents. For strict least-privilege DevOps pipelines, use **two WIF OIDC service connections** (`Microsoft Sentinel Reader` for PR drift plans and `Microsoft Sentinel Contributor` or the custom analytic-rules-only role gated behind an Azure DevOps Environment approval) and enable `--check-rbac`. Full role JSON, CLI commands, and pipeline YAML recipes are in [docs/azure-devops-setup.md](docs/azure-devops-setup.md).

---

## License

MIT. See [LICENSE](LICENSE).
