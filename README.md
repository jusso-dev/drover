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
  <a href="https://jusso-dev.github.io/drover/operations.html"><strong>Operations &amp; Health</strong></a> ·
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

**Deploy content as code**

| Capability | What Drover does |
|---|---|
| **Analytic rules (all kinds and formats)** | Bulk upsert Scheduled, NRT, Microsoft incident-creation and Fusion rules from native YAML, ARM templates (parameters and variables resolved), portal exports and Content Hub `mainTemplate.json`. Keeps portal-only fields with read-merge-write, supports recursive globs, and can pull enabled rules (`--enabled-only`) or leave rules that are already enabled alone (`--skip-existing-enabled`). |
| **Everything else Sentinel holds** | Hunting queries (YAML, JSON, ARM, `.kql`), watchlists with key-based row sync, automation rules, workbooks, KQL/ASIM parsers, and Content Hub solution installs. |
| **Sigma and YARA** | Built-in compilers to KQL (Sentinel, Defender XDR and ASIM profiles) that fail closed on anything they can't translate. YARA hashes can feed threat intel. |
| **Threat intelligence** | STIX 2.1, TAXII 2.1, MISP, CSV and plain-text IOC feeds, with defanged-indicator handling, feed-diff revocation and resumable uploads. |
| **Validation** | Every query is compiled with `Microsoft.Azure.Kusto.Language` against your workspace schema, plus entity-mapping, RE2 regex and MITRE checks. `--test-query` runs them live. |
| **Plan and apply** | Terraform-style `plan` / `apply` with signed plan files, opt-in `--prune`, blast-radius limits (`--max-changes`), RBAC preflight, and multi-workspace roll-out with a canary. |
| **Reports and pipelines** | Accessible HTML reports, JUnit output, Azure DevOps templates and the `DroverSentinel@1` task with workload identity federation. No step fetches or prints an access token. |

**Operate and keep it healthy** ([guide](https://jusso-dev.github.io/drover/operations.html))

| Capability | What Drover does |
|---|---|
| **Drift checks** | `drover drift` finds portal edits, deletions, changed watchlist rows and content nobody put in Git. It names who made each change, can write portal edits back into the YAML for a PR, and exits `5` on drift. |
| **Backup, restore, migrate** | Lossless zip backups of every content type (including watchlist rows, workbooks, settings and data connectors) to a file or Azure Storage with Entra ID auth and retention. Restore checks integrity and never deletes; `migrate` copies a workspace to another one. |
| **Log source health** | `drover sources health` deep-checks newly added sources: late data, future timestamps, empty columns, custom logs that never parsed, rules reading empty columns, connectors that report healthy while their table is empty, and Content Hub rules that would cover the source. |
| **Rule health** | Failing, auto-disabled, never-fired, noisy and mostly-false-positive rules, plus rules whose tables, parsers or watchlists are missing. |
| **Vendor rule checks** | `drover lint --upstream` checks Content Hub or `Azure/Azure-Sentinel` rules against your workspace before they ship (wrong-case columns, GCC joins, tables you don't ingest) and writes a skip list. |
| **Tuning that survives upgrades** | Overlay files add watchlist allowlists and filters after the vendor query on every deploy and upgrade. A built-in catalogue has opt-in fixes for documented false positives, each linked to its upstream issue. |
| **Safe template upgrades** | `drover templates upgrade` keeps your settings, re-applies overlays, checks the new version first and honours a `solutions.lock` pin file. Anything it holds back exits `2`. |
| **Defender portal readiness** | `drover lint --defender-portal` and `drover doctor unified` flag what changes on the move: rules that get switched off, alert-only rules, automation conditions that stop matching, and playbooks with renamed triggers or missing permissions. |
| **Tables and retired connectors** | `drover tables usage` lists everything that reads a table before you change its plan. `drover migrate-tables` finds content on retired tables and playbooks still using the HTTP Data Collector API, and writes proposed rewrites. |
| **Before you enable** | `drover backtest` estimates alerts per day; `rules enable --from-solution --profile baseline` enables a solution's rules that have data and stay quiet. Also: bulk edits (`rules set`), MITRE coverage, `adopt` portal rules into Git, `promote` dev to prod. |

---|---|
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
| **Drift Detection** | `drover drift` compares the repo with the live workspace and exits `5` on drift: rules edited or deleted in the portal, watchlist rows that changed, Content Hub template updates, and (with `--unmanaged`) content nobody put in git. `--attribute` names who made each change (AzureActivity); `--absorb` writes portal edits back into the rule YAML so they can be reviewed as a PR. Ships as a scheduled pipeline (`drover-drift.yml`, GitHub Actions example). |
| **Backup, Restore & Migration** | `drover backup create` writes a lossless zip (raw ARM JSON for rules, automation rules, hunting queries, parsers, watchlists **with items**, workbooks, settings, metadata, data connectors, Content Hub packages) with a SHA-256 manifest, to a file or **Azure Blob Storage using Entra ID** (no keys or SAS) with `--keep N` retention. `drover restore` is non-destructive by default (`--overwrite` to replace), verifies integrity first, and `drover migrate` copies a workspace to another workspace/subscription, rewriting workspace ids, optionally disabling rules, and flagging playbooks the target cannot reach. |
| **Rule Health** | `drover rules health` joins SentinelHealth, SecurityAlert, SecurityIncident and data-dependency checks per rule: `auto-disabled`, `failing`, `never-fired`, `noisy`, `high-false-positive`, `no-data` (every table it reads is empty), `missing-table`, `missing-dependency` (parser/watchlist not deployed). CSV / JSON output. |
| **Bulk Rule Edits** | `drover rules set --where-source contenthub --where-tactic Persistence --severity High --append-query "\| where ..."` patches only the requested fields on the live resource (read-modify-write with ETag), idempotently, with `--dry-run`. |
| **Content Hub Template Upgrades** | `drover templates outdated` / `upgrade` take the new vendor query, MITRE mapping and entity mappings while keeping your name, enabled state, severity, schedule, threshold, suppression and incident settings. An overlay file (`queryAppend`, severity, …) re-applies tuning on every upgrade; rules with hand-edited queries are held for review instead of being overwritten. |
| **MITRE Coverage** | `drover coverage` reports tactic/technique coverage for a bundle or a live workspace and writes an ATT&CK Navigator layer. |
| **Defender Portal Readiness** | `drover lint --defender-portal` flags what changes when the workspace moves to the Defender portal: Fusion and Microsoft incident-creation rules, alert-only rules (invisible there), automation conditions on incident provider / description / title. |
| **Log Source Health** | `drover sources health` finds newly added log sources (first data within `--new-since` days) and deep-checks them: ingestion latency, future timestamps, columns that are always empty, raw-only custom logs that failed to parse, enabled rules that read empty columns, Content Hub rules that would cover the source but are not enabled, and connectors SentinelHealth calls healthy while their table is empty. Every table also gets staleness, gap and volume-drop/spike checks against its own baseline (Usage table). Scheduled template: `drover-source-health.yml`. |
| **Upstream Content QA Gate** | `drover lint --upstream contenthub:*` (or an `Azure/Azure-Sentinel` checkout) compiles vendor rules against your workspace schema before they deploy: unknown or wrong-case columns (`AccountUPN` vs `AccountUpn`, with a "did you mean"), Sentinel + Defender XDR joins that fail in GCC, and tables you do not ingest. `--skip-list` writes failing rule ids that a manifest's `skipLists:` honours. |
| **Tuning Overlays & False-Positive Catalogue** | `overlays:` in `drover.yaml` keep vendor rules pristine and re-apply your tuning on every deploy and template upgrade: watchlist allowlists, appended filters, severity/schedule, or a full replacement that only applies while the vendor query still matches its SHA-256 fingerprint. Plans show `[overlay: …]`. `drover tuning catalog` ships opt-in fixes for documented false positives (each linked to its Azure-Sentinel issue and checked upstream version). |
| **Template Upgrade Gate & `solutions.lock`** | `drover templates upgrade` compiles each new template version (with your overlays) against the workspace first and holds versions that would break (the `AccountUPN` regression class). `drover templates lock` pins deployed versions; upgrades beyond a pin are held. |
| **Defender Portal Doctor & Install Preflight** | `drover doctor unified` checks playbook wiring the portal hides: localised trigger names that keep playbooks out of the automation-rule picker, disabled Logic Apps, missing Microsoft Sentinel Automation Contributor on playbook resource groups, and deprecated playbooks attached directly to analytics rules. `drover doctor install <solution>` explains Content Hub install failures before they happen. |
| **Table Dependency Map & Migrations** | `drover tables usage` shows which rules, hunts, parsers (resolved through calls) and workbooks read each table, with plan and MB/day, before you change tiers or DCRs. `drover migrate-tables` finds content on retired tables (legacy `ThreatIntelligenceIndicator`, Salesforce/Qualys CCF moves, every Data-Collector-API `_CL` table) and Logic Apps still posting to the Data Collector API, and writes compiled rewrites for review. |
| **Backtest & Baseline Enable** | `drover backtest` replays rules over their own schedule to estimate alerts/day before enabling. `drover rules enable --from-solution <id> --profile baseline` enables a solution's High/Medium rules that have data and pass the backtest (instead of 60 portal clicks). |
| **Adopt & Promote** | `drover adopt` pulls portal-created rules into the repo; `drover promote` copies rules dev -> prod with per-workspace overlays and a compile check against the target. ASIM lint (`drover lint --asim`) generates the exact `Im_<Schema>Custom` line from the stub signature and flags stubs that drop `disabled`/`pack`. |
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

# Silent sources and table value
drover sources watchdog --config expected-sources.yaml --snapshot schema.json --out ./watchdog --fail-on error
drover tables ledger --prices prices.yaml --csv ledger.csv

# Defender portal and tables
drover doctor unified
drover doctor cutover drover.yaml --playbook-rg rg-playbooks --summary cutover.md --sarif cutover.sarif --patch-dir ./cutover-patches
drover tables usage --table SigninLogs
drover migrate-tables --playbook-rg rg-playbooks --out ./rewrites
```

#### Defender portal cutover audit

Azure-portal Sentinel retires on **31 March 2027** and the MDE / Defender XDR Advanced Hunting APIs stop on **1 February 2027**.
`drover doctor cutover` audits one workspace (or every workspace in `targets:` / `--targets-file`) plus its Logic Apps and returns a
prioritised fix list as Markdown (`--summary`), JSON (`--json`, `--out-json`) and SARIF (`--sarif`), with a CI exit code
(`--fail-on error|warning|info|none`). It folds in `lint --defender-portal` and `doctor unified` and adds: automation keyed to
incident titles, duplicate rule titles, `#DONT_CORR#` candidates, playbooks calling retiring APIs or reading `Description` /
provider fields, API/manual incidents that will not sync, connectors onboarding switches with the ingestion cost of Defender tables,
Sentinel RBAC mapped to unified RBAC (plus groups that are not security-enabled), and workspace manager. It is read-only;
`--patch-dir` writes repo-ready YAML fixes for alert-only rules, title/provider automation conditions and correlation tags.
See [docs/defender-cutover.md](docs/defender-cutover.md). **Live-tenant validation is pending**: checks are tested against recorded
fixtures and the in-memory client only.

#### MSSP fleet dashboard

`drover fleet discover --out targets.yaml` lists every Sentinel workspace the identity can read (including Azure Lighthouse
delegated subscriptions). `drover fleet report [drover.yaml] --targets-file targets.yaml --html fleet.html --out-json fleet.json`
checks each workspace for drift, rule health, ingestion health, Defender cutover readiness, Content Hub version skew and
billable volume/cost, fanning out per workspace with a shared Log Analytics query budget (no 100-workspace cross-query cap),
and writes a self-contained static HTML dashboard to publish as a pipeline artifact. Read-only. See
[docs/fleet-dashboard.md](docs/fleet-dashboard.md). **Live-tenant validation is pending.**

**Ingestion watchdog and value ledger.** `drover sources watchdog` checks an expected-source list (`expected-sources.yaml`,
plus auto-discovered steady tables and agents) against what actually arrived, traces AMA -> DCR -> table, reads ingestion errors,
diffs table schemas against a snapshot and flags rules running on empty or missing tables. `--out` writes one analytic rule and
one workbook that keep checking every hour; deploy them with `drover apply`. `drover tables ledger` shows GB/day, cost (placeholder
prices unless you pass `--prices`), the content that reads each table, and the detections you would lose by moving it off the
Analytics plan. See [docs/ingestion-watchdog.md](docs/ingestion-watchdog.md); live-tenant validation is pending.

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

Exit codes: `0` ok, `1` failure, `2` validation/lint/health check failed, `3` RBAC preflight failed, `4` rule selector not found/ambiguous, `5` drift found.

### Defender XDR custom detections

Convert analytics rules to and from Defender XDR custom detections (Microsoft Graph v1.0 `security/rules/detectionRules`), and get a
per-rule recommendation of which platform a detection belongs on. Every lossy step prints a coded `DR-CONV-0xx` warning.
Live-tenant validation is pending; see [docs/defender-detections.md](docs/defender-detections.md) for the mapping, limits and unverified items.

```bash
drover convert detection ./analytic-rules --to defender --out ./defender          # offline; Sentinel-only settings kept in a sidecar
drover convert detection ./defender --to sentinel --out ./analytic-rules          # round trip restores them
drover detections advise drover.yaml --summary advice.md --csv advice.csv         # Sentinel vs Defender, with reasons
drover detections list                                                             # read-only (Graph: CustomDetection.Read.All)
drover detections publish ./analytic-rules                                         # DRY-RUN: prints exact Graph calls and bodies
drover detections publish ./analytic-rules --apply                                 # writes (CustomDetection.ReadWrite.All)
```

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

> **Important:** `Microsoft Sentinel Responder` is **not** sufficient to deploy or edit analytic rules — it only covers incidents. For strict least-privilege DevOps pipelines, use **two WIF OIDC service connections** (`Microsoft Sentinel Reader` for PR drift plans and `Microsoft Sentinel Contributor` or the custom analytic-rules-only role gated behind an Azure DevOps Environment approval) and enable `--check-rbac`. Full role JSON, CLI commands, and pipeline YAML recipes are in [docs/azure-devops-setup.md](docs/azure-devops-setup.md).

---

## License

MIT — see [LICENSE](LICENSE).
