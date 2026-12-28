# Drover - Native PowerShell Architecture & Design Document

| Field | Value |
|---|---|
| **Project** | Drover (`jusso-dev/drover`) |
| **Architecture** | Pure Native PowerShell Script Module (Zero C#, Zero .NET SDK, Zero Visual Studio) |
| **Runtime** | PowerShell 7.4+ (`pwsh`, cross-platform Windows · macOS · Linux) |
| **Dependencies** | `Az.Accounts` (auth) · `powershell-yaml` (YAML) · `Pester` v5+ & `PSScriptAnalyzer` (dev/test) |
| **Related Docs** | [Azure DevOps Setup](azure-devops-setup.md) · [Agent Guide](../AGENTS.md) |

---

## 1. Context & Problem Statement

Operating Microsoft Sentinel at scale (especially across multi-workspace enterprises and MSSP fleets) exposes recurring operational and engineering pain points that neither the Azure Portal nor raw ARM/Bicep templates solve cleanly:

1. **Fragmented content formats & APIs.** Sentinel detection estates span native Sentinel YAML, ARM templates with `[parameters(...)]`/`[variables(...)]`, Content Hub `mainTemplate.json` packages, Sigma rules, YARA rules, `.kql` hunting files, CSV watchlists, STIX/TAXII/MISP threat intelligence feeds, workbooks, and automation rules, each targeting different Azure resource providers and API versions (`Microsoft.SecurityInsights` GA & preview, `Microsoft.OperationalInsights`, `Microsoft.Insights`, Log Analytics Query API).
2. **Destructive upgrades & tuning loss.** Upgrading Content Hub analytic rule templates in the portal either overwrites local allowlists and tuning or forces analysts to maintain forked queries that never receive upstream vendor fixes.
3. **Late failure detection.** KQL errors, wrong-case column names, missing workspace tables, unsupported MITRE technique mappings, invalid RE2 regexes, and Defender Unified Portal incompatibilities often fail only at deploy time, or worse, silently auto-disable rules weeks later.
4. **Silent operational decay.** Portal click-ops introduces unreviewed drift; newly onboarded log sources arrive late, unparsed, or with empty columns; retired tables and legacy Data Collector API `_CL` connectors break detections; Content Hub installs fail with opaque permissions or dependency errors.
5. **Toolchain friction for SecOps teams.** Requiring C# projects, Visual Studio, `.NET SDK` installations, and per-OS binary compilation creates unnecessary adoption and maintenance overhead for security engineering teams who already live in PowerShell (`pwsh`), Azure Cloud Shell, and CI runners.

**Drover** solves these problems as a **100% native PowerShell 7 script module** (`.psd1` / `.psm1` / `.ps1`) that is human-readable, immediately auditable, installable with zero compilation step, and portable across local terminals, Azure Cloud Shell, Azure Pipelines, GitHub Actions, and AI agent workflows.

---

## 2. Goals & Non-Goals

### Goals

- **Zero-compile native PowerShell.** Pure `.ps1`/`.psm1`/`.psd1` implementation using PowerShell 7.4+ and the .NET base class library already built into `pwsh`, with no C# source files, no Visual Studio, no `.NET SDK`, and no binary build or per-OS release matrix.
- **Declarative, idempotent GitOps for all Sentinel content.** Manage Content Hub solutions, Scheduled/NRT/MSIC/Fusion analytic rules, hunting queries, KQL/ASIM parsers, watchlists (including key-based row sync), automation rules, workbooks, and STIX 2.1 threat intelligence from a single `drover.yaml` manifest, or via direct pipeline cmdlets.
- **Shift-left static & live verification.** Validate rule schemas, KQL structure/dependencies, cached workspace schemas, entity mappings, MITRE ATT&CK metadata, RE2 regexes, ASIM conventions, and Defender portal readiness before touching Azure, with live Log Analytics `-TestQuery` verification on demand.
- **Upgrade-safe tuning.** Keep vendor rules pristine in Git and apply local exclusions/overrides declaratively via idempotent overlay files that survive deployments, template upgrades, and drift absorption.
- **Full operational lifecycle.** Provide drift detection with attribution and PR absorption, lossless raw-ARM backup/restore/migration, log source and rule health diagnostics, backtesting, table dependency analysis, retired-table migration rewrites, and targeted rapid-response cmdlets.
- **Safe-by-default execution.** First-class `-WhatIf` / `-Confirm` (`SupportsShouldProcess`), signed plan artefacts, opt-in `-Prune`, blast-radius limits (`-MaxChanges`), RBAC preflight (`-CheckRbac`), automatic YAML backup before rule deletion, and zero token printing in CI/CD.

### Non-Goals

- **No C#, MSBuild, .NET SDK, or Visual Studio dependency.** All logic is authored, tested, reviewed, and shipped as native PowerShell scripts.
- **No Windows PowerShell 5.1 support.** Targets PowerShell 7.4+ (`Core`) for cross-platform parity, native `ForEach-Object -Parallel`, modern `System.Text.Json`, and consistent UTF-8 handling.
- **Not an incident triage / SOAR runtime.** Drover manages detection-as-code and response primitives (enable/disable rules, push/revoke IOCs); it is not an incident queue or case-management UI.
- **No mid-query AST patching of vendor KQL.** Overlays intentionally restrict query modifications to append-only KQL suffixes (`excludeWatchlists`, `queryAppend`) or SHA-256 fingerprint-guarded replacements (`replaceQuery` + `whenQuerySha256`), because patching arbitrary interior lines breaks unpredictably on vendor updates.
- **No implicit destructive sync.** Drover never deletes unmanaged portal content unless `-Prune` is explicitly requested against tracked state, and never overwrites existing resources during restore unless `-Overwrite` is passed.

---

## 3. System Architecture

Drover is packaged as a single self-contained PowerShell script module (`module/Drover/`) backed by modular internal script libraries (`Private/`), exported Verb-Noun advanced functions (`Public/`), embedded YAML/JSON catalogues (`Catalogs/`), and an optional thin CLI entrypoint script (`drover.ps1`) for non-PowerShell callers and CI/CD pipelines.

```text
+--------------------------------------------------------------------------------+
|                         USER, CI/CD & AGENT SURFACES                           |
|                                                                                |
|  +-----------------------+    +---------------------+    +------------------+  |
|  | Interactive pwsh      |    | drover.ps1 (CLI)    |    | AI Agent Skills  |  |
|  | Native PS Pipeline    |    | Subcommands · -Json |<---+ drover-sentinel  |  |
|  | -WhatIf · -Confirm    |    | Exit codes 0..5/130 |    | threat-response  |  |
|  +-----------+-----------+    +----------+----------+    | rule-authoring   |  |
|              |                           |               +------------------+  |
|  +-----------+---------------------------+----------------------------------+  |
|  | CI/CD: Azure Pipelines Templates (pwsh / AzureCLI@2) · GitHub Actions    |  |
|  +---------------------------------------+----------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                     DROVER SCRIPT MODULE (module/Drover/)                      |
|           Pure PowerShell 7.4+ (.psd1 / .psm1 / .ps1) - Zero C# Build          |
|                                                                                |
|  +------------------------------------+  +----------------------------------+  |
|  | Public/ (40+ Exported Functions)   |  | Private/ - Operational Services  |  |
|  | - Connect / Disconnect / Context   |  | - Drift.ps1 / Backup.ps1         |  |
|  | - Test / Get-Plan / Import-Bundle  |  | - TemplateUpgrade.ps1            |  |
|  | - Import / Export / Find / Convert |  | - SourceHealth.ps1 / RuleHealth  |  |
|  | - Drift / Backup / Health / Doctor |  | - Backtest.ps1 / Doctor.ps1      |  |
|  +-----------------+------------------+  | - DependencyIndex / Migrations   |  |
|                    |                     +-----------------+----------------+  |
|                    v                                       v                   |
|  +------------------------------------+  +----------------------------------+  |
|  | Private/ - Core Engine & Compilers |  | Private/ - Validation & Linters  |  |
|  | - Orchestrator.ps1 / MultiWs.ps1   |  | - Validator.ps1                  |  |
|  | - Reconciliation.ps1 / Overlays    |  | - KqlAnalyzer.ps1 (Lex + Live)   |  |
|  | - Loaders.ps1 / RuleDiscovery.ps1  |  | - MitreAttack.ps1                |  |
|  | - SigmaCompiler.ps1 / YaraMapper   |  | - UpstreamCheck.ps1              |  |
|  | - ThreatIntel.ps1 / TaxiiClient    |  | - DefenderReadiness / AsimLint   |  |
|  +-----------------+------------------+  +----------------------------------+  |
|                    |                                                           |
|  +-----------------+--------------------------------------------------------+  |
|  | Private/ - Reporting: HtmlReport.ps1 · Coverage.ps1 · JUnit · AdoPr.ps1  |  |
|  +--------------------------------------------------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                      NATIVE POWERSHELL TRANSPORT & AUTH                        |
|                                                                                |
|  +---------------------------------+  +-------------------------------------+  |
|  | Transport.ps1 (Sentinel REST)   |  | BlobStorage.ps1 (Backup Store)      |  |
|  | - Pooled HttpClient / IRM       |  | - Azure Blob REST (Entra ID bearer) |  |
|  | - Exp Backoff + Retry-After     |  | - Local Directory Store             |  |
|  | - Sliding-Window Rate Limiters  |  +------------------+------------------+  |
|  | - LRO Poller + SSRF Guard       |                     |                     |
|  | - Mockable Transport for Pester |          +----------+                     |
|  +-----------------+---------------+          |                                |
|                    v                          v                                |
|  +--------------------------------------------------------------------------+  |
|  | Auth.ps1: Static Token · ADO OIDC (WIF) · Az.Accounts · az CLI Fallback  |  |
|  +--------------------------------------------------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                                EXTERNAL APIS                                   |
|  Azure ARM / Sentinel · Log Analytics Query · Blob Storage · TAXII 2.1 · ADO   |
+--------------------------------------------------------------------------------+
```

### Repository & Module Layout

| Path | Responsibility |
|---|---|
| `module/Drover/Drover.psd1` | Module manifest declaring PowerShell 7.4+ requirement, `RequiredModules` (`powershell-yaml`), exported functions, format views, and PSGallery metadata. |
| `module/Drover/Drover.psm1` | Root module script: initializes runspace-local session state (`$script:DroverSession`), dot-sources `Private/*.ps1` and `Public/*.ps1`, and registers cleanup on module removal (`$MyInvocation.MyCommand.ScriptBlock.Module.OnRemove`). |
| `module/Drover/Public/` | Exported Verb-Noun advanced functions supporting pipeline input, `[CmdletBinding(SupportsShouldProcess)]`, and `-AsJson` / typed `[PSCustomObject]` output. |
| `module/Drover/Private/` | Internal engine scripts: loaders, compilers, validators, reconciliation, overlays, operational services, HTTP transport, auth, blob store, and report renderers. |
| `module/Drover/Catalogs/` | Shipped reference data: `fp-catalog.yaml` (curated false-positive fixes), `migrations.yaml` (retired Sentinel tables), and `mitre-attack.json` (offline ATT&CK matrix). |
| `module/Drover/Formats/` | `Drover.Format.ps1xml` defining concise table/list views for plans, drift reports, health findings, and rules. |
| `bin/drover.ps1` | Optional thin CLI wrapper mapping subcommands (`plan`, `apply`, `drift`, `rules`, `ti`, etc.) to module functions with standard exit codes (`0`–`5`, `130`) for shell scripts and AI agents. |
| `azure-pipelines/` | Reusable Azure Pipelines YAML templates invoking `pwsh` directly via `AzureCLI@2` or `AzurePowerShell@5` (no build/compile stage needed). |
| `skills/` | Guardrailed AI agent playbooks (`drover-sentinel`, `drover-threat-response`, `drover-rule-authoring`). |
| `tests/` | `Pester` v5+ unit, property, and wire-contract suites (`tests/Drover.Tests/`), `PSScriptAnalyzer` config, and Playwright + axe-core docs accessibility tests. |

### Dependencies & Built-In Runtime Primitives

Drover deliberately minimises third-party modules and leverages standard .NET types already built into PowerShell 7 (requiring zero C# compilation):

- **`powershell-yaml`**: YAML parsing and serialisation for `drover.yaml`, analytic rules, Sigma rules, overlays, and catalogues.
- **`Az.Accounts`** *(optional when using `az` CLI or ADO OIDC)*: Seamless token acquisition from `Connect-AzAccount`, Managed Identity, and `AzurePowerShell@5` pipeline tasks.
- **Built-in `pwsh` runtime primitives (no install required):**
  - `[System.Net.Http.HttpClient]` / `Invoke-RestMethod`: Pooled HTTP transport and REST calls.
  - `[System.Security.Cryptography.SHA256]` & `HMACSHA256`: Deterministic UUIDv5 IDs, signed plans, backup digests, query fingerprints.
  - `[System.IO.Compression.ZipArchive]`: Deterministic lossless ZIP backup archives.
  - `[System.Text.Json.JsonNode]` / `ConvertFrom-Json -AsHashtable`: Lossless ARM JSON manipulation and canonical diffing.
  - `ForEach-Object -Parallel`: Built-in bounded multi-runspace concurrency for bulk deploys and fleet rollouts.

---

## 4. Core Data Model & Deterministic Identity

### Manifest & Bundle Model (`drover.yaml`)

A `drover.yaml` manifest (`apiVersion: drover/v1`) declares:

- **Workspace & Fleet targets:** Single `workspace` block or multi-workspace `targets` list (with `canary`, `cloud`, `tenantId`, `tags`, and per-workspace `overlays`).
- **Defaults:** `sigmaProfile`, `yaraTargetMode`, `enableImportedRules`, `queryFrequency`, `queryPeriod`, Threat Intel defaults (`source`, `tlp`, `confidence`, `validDays`), and `maxConcurrency` (default `4`).
- **Content declarations:** `contentHub`, `analyticRules` (paths/globs), `sigma`, `yara`, `huntingQueries`, `threatIntel` (files or `type: Taxii`), `watchlists`, `automationRules`, `workbooks`, `parsers`.
- **Governance:** `overlays` (tuning YAML files applied at load time) and `skipLists` (rule-ID exclusion files, e.g., generated by `Test-DroverUpstreamContent -SkipListPath`).

Loading a manifest produces a `[PSCustomObject]` bundle tagged with `PSTypeName = 'Drover.Bundle'` containing normalised collections for all eight asset classes, `LoadWarnings`, `OverlayResults`, and the merged `Overlays` dictionary (retained so `Get-DroverDrift -Absorb` and `drover adopt` can cleanly invert overlay suffixes).

### Deterministic Resource Identity (`Get-DroverDeterministicGuid`)

Sentinel ARM resources require stable GUIDs for idempotent `PUT` upserts. When a source file omits an explicit GUID (e.g., Sigma/YARA outputs, `.kql` hunting queries, or newly authored YAML), `Get-DroverDeterministicGuid` derives a repeatable RFC 4122 UUIDv5-formatted GUID in pure PowerShell:

1. Normalises input to `"drover:sentinel:" + $InputString.Trim().ToLowerInvariant()`.
2. Computes SHA-256 bytes via `[System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($normalized))`.
3. Stamps RFC 4122 version (`$bytes[6] = ($bytes[6] -band 0x0F) -bor 0x50`) and variant (`$bytes[8] = ($bytes[8] -band 0x3F) -bor 0x80`).
4. Constructs `[Guid]::new([byte[]]$bytes[0..15], $true)` (big-endian network byte order) for identical output across architectures.

STIX 2.1 Threat Intelligence indicators resolve canonical `indicator--<UUID>` IDs (strictly trimmed and validated with `[Guid]::TryParse`), ensuring `drover ti revoke` deterministically targets the exact STIX object created by `drover ti add`.

### Plans, Signed Plans & State

- **`Drover.DeploymentPlan`** captures `PlanItem` entries with operations `Create`, `Update`, `Replace`, `Delete`, `Upload`, `Skip`, and `Unchanged`, paired with the `ValidationReport` (preserving all issues on JSON round-trip).
- **`SignedPlanArtifact`** serialises a reviewed plan to JSON alongside a SHA-256 (or keyed HMAC-SHA256) digest computed over `"$BundleName|$WorkspaceKey|$CanonicalPlanJson"`. Loading a signed plan enforces strict workspace binding: an offline plan (`WorkspaceKey = $null`) is rejected when applied to a live workspace.
- **`DroverStateManifest` (`drover.state.json`)** tracks managed resources (`ResourceType:ResourceId`), per-feed Threat Intel pattern sets (enabling automatic feed-diff revocation), and resumable TI batch upload checkpoints bound to a SHA-256 `ContentHash` of the indicator batch.

---

## 5. Ingestion, Discovery & Compilation Pipeline

### Multi-Format Content Loaders (`Private/Loaders.ps1`)

- **Analytic rules:** Parses native Sentinel YAML (`Azure/Azure-Sentinel` schema), ARM JSON templates, Azure Portal ARM exports, and Content Hub `mainTemplate.json` (`contentTemplates`) across `Scheduled`, `NRT`, `MicrosoftSecurityIncidentCreation` (`productFilter`, `severitiesFilter`, `displayNamesFilter`), and `Fusion` rule kinds.
  - **ARM expression evaluation:** Resolves `[parameters('...')]`, `[variables('...').prop]`, `concat`, `toLower`, `toUpper`, and leading `[[` escapes with balanced-parenthesis parsing and a strict recursion depth cap (`$depth -lt 16`) to prevent stack overflow on cyclic variables.
  - **Retired stubs:** Placeholder YAML files lacking a `query` (or marked retired) are skipped with a `DR-LD-001` warning rather than failing bulk imports.
  - **Portal editability:** Orphan `templateVersion` fields without matching template metadata are omitted from outbound ARM payloads so saved rules remain editable in the Sentinel portal.
- **Hunting queries:** Loads YAML, JSON, ARM `savedSearches`, and raw `.kql` files, including splitting multi-`// Example:` `.kql` files, parsing `// ATT&CK:` metadata headers, and enforcing Log Analytics' 256-character tag limit.
- **Watchlists, Automation Rules, Workbooks & Parsers:** Loads CSV watchlists via `Import-Csv` into case-insensitive ordered dictionaries, declarative automation rules, gallery/ARM workbooks (preserving non-hidden tags), and `.kql`/YAML parsers.

### Multi-Subfolder Rule Discovery (`Private/RuleDiscovery.ps1`)

`Find-DroverAnalyticRule` recursively scans repositories organized by framework, tactic, or customer (e.g., `frameworks/*/sentinel/analytics/*.yaml`), skipping `.git`, `node_modules`, and hidden folders. Candidate YAML files are classified via structural marker keys (`severity`, `queryFrequency`, `triggerOperator`, `kind`, `productFilter`) while excluding `drover.yaml`, overlays, Sigma rules, CI pipelines, automation rules, parsers, hunting queries, and retired stubs. With `-Add`, it adds only uncovered folders to the `analyticRules` list and leaves the rest of `drover.yaml`, comments included, as it is. A folder that also holds other content, such as Sigma rules or overlays, gets its rules added one by one.

### Sigma → Sentinel Compiler (`Private/SigmaCompiler.ps1`)

`ConvertFrom-SigmaRule` compiles Sigma YAML directly to Sentinel KQL analytic rules in pure PowerShell:

- **Profiles:** `SentinelNative`, `DefenderXDR`, `ASIM`, plus custom YAML field/table mapping overrides.
- **Condition parser:** Recursive-descent parser handling boolean operators (`and`, `or`, `not`), quantifiers (`0 of them`, `1 of selection*`, `all of ...`, `N of ...`), YAML list conditions (`condition: [a, b]` → `(a) or (b)`), and aggregation pipes (`| count(...)`).
- **Modifiers:** `contains`, `startswith`, `endswith`, `re`, `cidr` (IPv4/IPv6), `windash` (per-flag disjunction across dash/slash variants even under `|all`), `base64` / `base64offset` (3-alignment offset substring containment grouped per source value under `|all`), backslash-parity wildcard handling (`\\*` vs `\*`), and overflow-safe `timeframe` → `queryPeriod` clamping (`PT5M`–`P14D`).
- **Safety:** Strips line breaks from rule titles/IDs before emitting `//` KQL comments and fails closed on unsupported Sigma constructs.

### YARA → Sentinel Mapper (`Private/YaraMapper.ps1`)

`ConvertFrom-YaraRule` tokenizes and translates YARA rules into `DefenderXDR` or `SentinelNative` KQL detections:

- **Regex-aware lexer:** Handles `/` inside regex character classes (`[/]`), `\xNN` byte escapes, and both single-line and multi-line YARA sections.
- **Fail-closed checks:** Rejects binary-only predicates (`filesize`, `pe.*`, omitted binary hex strings under `all of them`) and deduplicates `N of them` by string identifier rather than predicate text.
- **TI extraction:** Optionally extracts `md5`/`sha1`/`sha256` hashes from `meta:` into STIX 2.1 `ThreatIntelIndicator` objects alongside `FileHash` entity mappings.

### Threat Intelligence Ingestion (`Private/ThreatIntel.ps1`)

- **Auto-detected formats:** TAXII 2.1 collections (cursor-paginated up to 100 pages / `MaxObjects`), STIX 2.1 JSON bundles, MISP JSON, CSV (`\r`, `\n`, `\r\n` endings; `ValidFrom + DefaultValidDays` defaults), and plain-text IOC lists.
- **Strict validation:** Refangs defanged IOCs (`hxxp`, `[.]`), validates strict IPv4/IPv6 (rejecting octal leading zeros and `%scope` zone indices) and strict CIDR bounds (`[0, 32]` / `[0, 128]`), escapes `\` and `'` per STIX 2.1 grammar, and rejects bare filenames unless `-AllowFilenames` is set.
- **TLP & deduplication:** Resolves TLP 1.0 and TLP 2.0 markings using a lattice supremum (most restrictive wins regardless of order). Deduplication preserves `Revoked = $true` regardless of input ordering.

---

## 6. Validation & Static Analysis Engine

Without a C# compiler or bundled Kusto SDK binary, Drover uses a **two-tier PowerShell validation architecture** that combines fast offline static analysis with optional live Log Analytics server-side compilation:

### Two-Tier KQL Validation (`Private/KqlAnalyzer.ps1`)

1. **Tier 1: Native PowerShell KQL Lexer & Static Analyser (Offline, Fast):**
   - Tokenizes KQL queries cleanly (skipping `//` comments, verbatim `@'...'` / `@"..."`, multi-line `` ```...``` ``, and single/double-quoted string literals) so text inside strings or comments never triggers false matches.
   - Checks balanced delimiters, flags `search *` anti-patterns, validates Sentinel's 10,000-character query limit, checks RE2-incompatible regex constructs (backreferences, lookarounds) inside `matches regex` / `extract`, and checks `entityMappings` column names against projected columns or cached `WorkspaceSchemaCache` (`Export-DroverSchema`).
   - Extracts **table references, workspace function calls (parsers), remote-qualified tables, and `_GetWatchlist('alias')` dependencies** while tracking lexical scopes (`let`, function parameters, `| as`, `union`/`join`/`lookup`, `in`/`find`/`search`, `materialize`/`toscalar`). This feeds `Get-DroverTableUsage`, `Get-DroverRuleHealth`, `Get-DroverSourceHealth`, `Find-DroverTableMigration`, and `Test-DroverRuleBacktest`.
2. **Tier 2: Authoritative Live Verification (`-TestQuery`):**
   - Submits queries to the Log Analytics Query API over a minimal window (`PT1H`) with `| take 1` (omitted when the query already ends with `| take`, `| limit`, or `| render`), providing 100% authoritative Kusto parser and workspace schema compilation without shipping any SDK binary.

### Specialized Linters & Diagnostic Codes

| Validator Script | Purpose | Code Prefix |
|---|---|---|
| `Validator.ps1` | Rule length/schedule/severity/duplicate ID checks, hunting tags, TI STIX/TLP/confidence, watchlist alias regex (`^[A-Za-z][A-Za-z0-9_]{0,63}$`), automation rule structure, workbook JSON, load warnings. | `DR-AR-*`, `DR-HQ-*`, `DR-TI-*`, `DR-WL-*`, `DR-AU-*`, `DR-WB-*`, `DR-LD-*` |
| `KqlAnalyzer.ps1` | KQL syntax/delimiter checks, schema table/column validation, RE2 regex checks, entity mapping column checks, live `-TestQuery` failures. | `DR-KQL-*` |
| `MitreAttack.ps1` | Offline ATT&CK tactic/technique/sub-technique validation against `Catalogs/mitre-attack.json` and Sentinel-supported technique filtering. | `DR-AR-014..016` |
| `UpstreamCheck.ps1` | Pre-deploy QA gate for Content Hub or `Azure/Azure-Sentinel` rules against cached/live workspace schema: missing tables (`DR-UP-001`), wrong-case column names with "did you mean" suggestions, GCC Sentinel+Defender cross-join errors; writes `-SkipListPath` files. | `DR-UP-*` |
| `DefenderReadiness.ps1` | Flags breaking changes when moving to the unified Defender portal: Fusion (`DR-DEF-001`), MSIC (`DR-DEF-002`), alert-only Scheduled/NRT rules invisible in Defender, and automation conditions on incident provider/title/description. | `DR-DEF-*` |
| `AsimLint.ps1` | Parses `functionParameters` of `Im_<Schema>Custom` stubs to generate exact custom-parser registration lines, flags stubs dropping `disabled`/`pack`, and warns on unifying parser calls missing `starttime`/`endtime`. | `DR-ASIM-*` |

---

## 7. Desired-State Reconciliation, Overlays & Multi-Workspace Rollout

### End-to-End Plan / Apply Flow

```text
+-----------------------------------+      +------------------------------------+
| 1. Source Content                 |      | 2. Load & Normalise                |
|    drover.yaml + Rules / Sigma /  +----->|    Load-DroverBundle               |
|    YARA / Hunts / TI / Watchlists |      |    + Overlays + SkipLists          |
+-----------------------------------+      +-----------------+------------------+
                                                             |
                                                             v
+-----------------------------------+      +------------------------------------+
| 4. Diff & Plan                    |      | 3. Validate                        |
|    Get-DroverPlan                 |<-----+    Test-DroverContent              |
|    Parallel live workspace fetch  |      |    + KqlAnalyzer / -TestQuery      |
|    + ReconciliationEngine diff    |      +------------------------------------+
+-----------------+-----------------+
                  |
                  v
+--------------------------------------------------------------------------------+
| 5. Safety Gates                                                                |
|    [Validation OK?]  [RBAC Preflight?]  [<= MaxChanges?]  [Signed Plan Valid?] |
+-------------------------+----------------------------------+-------------------+
                          | Fail                             | Pass
                          v                                  v
            +---------------------------+      +--------------------------------+
            | Abort without writes      |      | 6. Import-DroverBundle         |
            | Exit 2 (Validation/Gate)  |      |    Dependency-ordered waves:   |
            | Exit 3 (RBAC Preflight)   |      |    Hub -> Parsers -> Watchlist |
            +---------------------------+      |    -> Rules -> Hunts/Auto/WB   |
                                               |    -> TI Batches -> Prune      |
                                               +---------------+----------------+
                                                               |
                                                               v
                                               +--------------------------------+
                                               | 7. Save-DroverState            |
                                               |    Partial-failure safe state  |
                                               |    + TI upload checkpoints     |
                                               +--------------------------------+
```

### Canonical Field-Level Diffing (`Private/Reconciliation.ps1`)

Rather than comparing raw serialised JSON strings, Drover performs resource-aware canonical field diffing:

- **Analytic rules:** Detects immutable `kind` changes as `Replace` (delete + create). Normalises CRLF/LF line endings, severity casing, default schedule/grouping values (`PT1H`, `PT5H`, `GreaterThan`, `SingleAlert`), unordered tactic/technique/sub-technique sets (ignoring techniques unsupported by Sentinel), entity mappings, custom details, and alert details overrides.
- **Watchlists:** Detects immutable `itemsSearchKey` changes as `Replace`. Returns `Unchanged` when metadata matches and desired item count is 0; otherwise schedules key-based delta sync (`Update`).
- **Workbooks:** Normalises `serializedData` JSON formatting and compares non-hidden tags (ignoring Azure-managed `hidden-*` tags).
- **Hunting queries, Parsers & Automation rules:** Diffs canonical ARM property hashtables.

### Upgrade-Safe Tuning Overlays (`Private/Overlays.ps1`)

Overlays keep **vendor detection logic** pristine in Git and apply **environment-specific tuning** (allowlists, thresholds, severity, schedule) at load time. Keys resolve in priority order: `alertRuleTemplateName` → `id` → deterministic ID → `displayName`.

1. **Validated suffix construction:** Validates watchlist aliases against `DR-WL-001`, rejects quotes/backslashes/newlines in column names, checks that `queryAppend` starts with `|` and lexes cleanly, and builds `_GetWatchlist(...)` filters followed by `queryAppend`.
2. **Token-aware idempotent merging:** Compares trailing executable KQL tokens (ignoring whitespace, comments, and trailing `;`) so repeated deploys or absorbed queries never duplicate appended filters.
3. **Fingerprint-guarded replacement:** Applies `replaceQuery` **only** when `whenQuerySha256` matches the normalised SHA-256 fingerprint of the vendor query. If the vendor edits the rule, replacement is held with a warning while append-only allowlists continue to apply.
4. **Safe inversion on absorb:** When `Get-DroverDrift -Absorb` writes portal edits back to Git YAML, it strips the overlay's trailing tokens so Git retains the clean vendor query, and refuses to strip if the overlay has errors or if an operator edited KQL after the overlay suffix or inside a replacement.
5. **False-positive catalogue (`Catalogs/fp-catalog.yaml`):** Ships opt-in, issue-cited overlays exportable via `Get-DroverFalsePositiveFix`.

### Dependency-Ordered Execution & State Safety (`Private/Orchestrator.ps1`)

`Import-DroverBundle` deploys resources in strict dependency waves using `ForEach-Object -Parallel -ThrottleLimit $MaxConcurrency` (default `4`):

1. **Content Hub Solutions** (sequential LRO ARM deployments, optionally deploying bundled analytic rule templates).
2. **KQL / ASIM Parsers** (parallel; deployed before rules that invoke them).
3. **Watchlists** (parallel; deployed before rules calling `_GetWatchlist`; delete + create on `Replace`).
4. **Analytic Rules** (parallel; delete + create on `Replace`; honours `-SkipExistingEnabled` by ID or display name; uses `GET → merge → PUT` preserving ETag and portal-only fields `sentinelEntitiesMappings` and `alertDynamicProperties`).
5. **Hunting Queries**, **Automation Rules** (after analytic rules they reference), and **Workbooks** (parallel).
6. **Threat Intelligence Indicators** (100-indicator batches; feed-diff revocations computed against prior state; hash-bound resumable checkpoints saved after each batch).
7. **Prune Deletions** (only when `-Prune` is explicitly specified, deleting managed orphans recorded in prior state).
8. **Partial-Failure-Safe State Persistence:** Brand-new resources whose upsert failed are never written to `drover.state.json`, and resources whose prune deletion failed remain tracked so the next run retries cleanly.

### Multi-Workspace Fleet Rollout (`Private/MultiWs.ps1`)

For MSSPs and multi-environment deployments (`-TargetsFile` or `targets:` in `drover.yaml`):

- **Canary-first execution:** Targets marked `canary: true` (or matching `-Canary <name>`) run sequentially first. Any validation, RBAC, or deploy failure immediately aborts the remaining fleet.
- **Parallel fan-out:** Remaining workspaces execute concurrently via `ForEach-Object -Parallel` (bounded by `-MaxConcurrency`), each applying its own `WorkspaceOverlayConfig` and writing an isolated per-workspace state file.
- **Sovereign clouds:** Automatically selects ARM endpoints and Entra authority hosts for `AzurePublic` (`management.azure.com`), `AzureUSGovernment` (`management.usgovcloudapi.net`), and `AzureChina` (`management.chinacloudapi.cn`).

---

## 8. Transport, Authentication & Resilience Layer

### API Version Routing (`Private/Transport.ps1`)

| Resource Surface | Default API Version | Routing Notes |
|---|---|---|
| Analytic Rules (Scheduled / MSIC / Fusion) | `2024-09-01` (GA) | Falls back to preview on `"Unsupported api-version"`; strips server-rejected MITRE techniques and retries once. |
| Analytic Rules (NRT, List, Delete, Raw Patch) | `2024-10-01-preview` | Raw patch preserves ETag and unmodelled ARM properties, stripping read-only `lastModifiedUtc`. |
| Saved Searches (Hunts & Parsers), Tables | `2023-09-01` (`OperationalInsights`) | Single paged call splits hunting queries and parsers. |
| Threat Intelligence (STIX 2.1 Upload) | `2024-03-01` | 100-indicator batching with dedicated rate limiter. |
| Workbooks | `2023-06-01` (`Microsoft.Insights`) | Preserves non-hidden tags. |
| Watchlists, Automation, Content Hub, Metadata | `2024-09-01` / `2024-10-01-preview` | Single-call `rawContent` CSV creation + key-based delta item sync. |
| Azure Blob Storage (Backups) | `2023-11-03` | Direct REST with Entra ID token (`https://storage.azure.com/.default`). |

### Authentication Chain (`Private/Auth.ps1`)

Tokens are cached in module-scoped memory per resource scope with a 5-minute pre-expiry refresh buffer and automatic invalidation on HTTP `401`:

1. **Explicit token** (`-AccessToken` parameter or `AZURE_ACCESS_TOKEN` env var; never logged or echoed).
2. **Azure DevOps OIDC Workload Identity Federation** when `SYSTEM_OIDCREQUESTURI`, `SYSTEM_ACCESSTOKEN`, `AZURESUBSCRIPTION_SERVICE_CONNECTION_ID`, `AZURESUBSCRIPTION_TENANT_ID`, and `AZURESUBSCRIPTION_CLIENT_ID` are set (exchanges OIDC assertion for Entra access token via `Invoke-RestMethod` with zero client secrets).
3. **`Az.Accounts` active session** (`Get-AzAccessToken -ResourceUrl ...` via `Connect-DroverFromAzContext` or active `Connect-AzAccount`).
4. **Azure CLI fallback** (`az account get-access-token --resource ... --output json`, honoring configured subscription/tenant).

### Resilience, Rate Limiting, LRO & Preflight

- **Retry loop:** Native PowerShell exponential backoff (`500ms` base, `30s` cap, random jitter, up to 4 retries) on `429 TooManyRequests`, `408 RequestTimeout`, `5xx`, and transient `HttpRequestException`, honoring `Retry-After` (delta seconds or HTTP-date) clamped to `MaxRetryDelay`.
- **Sliding-window rate limiters:** Monotonic `[System.Diagnostics.Stopwatch]` queues enforce `200 req/min` on ARM writes and `95 req/min` on Threat Intel uploads.
- **LRO polling & SSRF guard:** Polls `Azure-AsyncOperation` / `Location` headers every `2s` (up to `15m` timeout), refreshes bearer tokens on `401`, and validates every poll URL and `nextLink` through `Test-DroverAllowedEndpoint` (strict `https` scheme + host + port match against the configured `ManagementEndpoint`).
- **RBAC preflight:** Computes `actions \ notActions` *per role assignment* before unioning across roles, preventing false denials when one role restricts an action granted by another.
- **Testability:** `Transport.ps1` accepts an injected mock handler (`New-DroverMockClient`, `Set-DroverTestClient`) backed by an in-memory Sentinel workspace store so every cmdlet and service is 100% testable in Pester without network access.

---

## 9. Operational, Health & Lifecycle Services

All operational services are read-only by default and support `-WhatIf` whenever they write:

| Function / Service | Design Highlights |
|---|---|
| **`Get-DroverDrift`** (`Drift.ps1`) | Classifies bundle vs. workspace differences as `Modified`, `Missing`, `Replaced`, `Unmanaged`, or `TemplateUpdate`. Performs canonical row-level watchlist diffs (ignoring `_` keys), attributes edits via `AzureActivity` (`-Attribute`), writes portal edits back to YAML while stripping overlay suffixes (`-Absorb`), and signals exit code `5` on drift. |
| **`Backup-DroverWorkspace` / `Restore-DroverWorkspace` / `drover migrate`** (`Backup.ps1`, `BlobStorage.ps1`) | Captures all 9 raw ARM collections plus watchlist items into a deterministic-timestamp ZIP (`[System.IO.Compression.ZipArchive]`) with a SHA-256 `backup.json` manifest. Uploads to local disk or Azure Blob Storage via Entra ID (zero keys/SAS) with `-Keep N` retention. Restore verifies every SHA-256 hash first, strips server-owned read-only fields, restores in dependency order, skips existing items unless `-Overwrite`, and supports ID rewrites and `-DisableRules` for cross-workspace migration. |
| **`Update-DroverRuleTemplate`** (`TemplateUpgrade.ps1`) | Preserves operator-owned fields (name, enabled, severity, schedule, threshold, suppression, incident config) while adopting vendor-owned updates (query, description, MITRE, entity/custom/alert details). Re-applies overlays, runs schema/query gate checks, enforces `solutions.lock` version pins, and holds hand-edited queries unless `-AcceptTemplateQuery`. |
| **`Get-DroverSourceHealth`** (`SourceHealth.ps1`) | Queries `Usage` for 30-day baselines (staleness, hourly gaps, volume drops/spikes) and deep-checks newly onboarded (`-NewSinceDays 7`) or named tables for P50/P95 ingestion latency, future timestamps, always-empty columns, raw-only `_CL` parse failures, enabled rules reading empty columns, uncovered Content Hub templates, non-Analytics plans, and silent connectors in `SentinelHealth`. |
| **`Get-DroverRuleHealth`** (`RuleHealth.ps1`) | Joins `SentinelHealth`, `SecurityAlert`, `SecurityIncident`, and KQL table/parser/watchlist dependency checks per rule (`auto-disabled`, `failing`, `never-fired`, `noisy`, `high-false-positive`, `no-data`, `missing-table`, `missing-dependency`), degrading gracefully when optional telemetry tables are absent. |
| **`Test-DroverRuleBacktest`** (`Backtest.ps1`) | Replays Scheduled/NRT queries over historical `[end - queryPeriod, end]` windows (capped at 48 windows/rule) with `now()`/`ago()` pinned to each window end (`ok`, `noisy`, `no-data`, `error`), powering baseline solution enablement (`drover rules enable --from-solution --profile baseline`). |
| **`Test-DroverWorkspaceDoctor`** (`Doctor.ps1`) | Live checks for Logic App playbook triggers (`Microsoft_Sentinel_incident` / `Microsoft_Sentinel_alert` localization), disabled Logic Apps, missing `Microsoft Sentinel Automation Contributor` (`f4c81013-99ee-4d62-a7ee-b3f1f648599a`), deprecated alert-rule-attached playbooks, and Content Hub install preflight diagnostics. |
| **`Get-DroverTableUsage` / `Find-DroverTableMigration`** (`DependencyIndex.ps1`, `TableMigration.ps1`) | Maps every rule, hunt, parser (transitively), and workbook reading each table alongside table plan (`Analytics`/`Basic`/`Auxiliary`) and MB/day. Detects retired tables (`Catalogs/migrations.yaml` + legacy `Classic` `_CL` tables) and Logic Apps posting to the retired HTTP Data Collector API, outputting proposed query rewrites. |
| **`Set-DroverAnalyticRule`, `drover rules enable` / `disable` / `delete` and `drover ti add` / `revoke`** | Targeted rapid-response operations. `Set-DroverAnalyticRule` patches only requested fields via raw ETag read-modify-write. The module has no cmdlets for enabling, disabling or deleting rules, or for revoking single indicators, so use the CLI for those: its selectors match GUID → exact display name → wildcard (`*`/`?`), refusing ambiguous matches (exit `4`) unless `--all-matches`, and `drover rules delete` requires `--yes` and writes a re-importable YAML backup first. |

---

## 10. User, CI/CD & Agent Interfaces

### Native PowerShell Pipeline & Runspace Isolation

- Every exported function uses `[CmdletBinding(SupportsShouldProcess)]` for standard `-WhatIf`, `-Confirm`, `-Verbose`, and `-ErrorAction` semantics and emits rich `[PSCustomObject]` records formatted by `Drover.Format.ps1xml`.
- **Runspace isolation:** Because `$script:DroverSession` is automatically scoped per PowerShell runspace, parallel workers (`ForEach-Object -Parallel`) and background jobs cannot leak workspace credentials or connection targets across sessions.

### Thin CLI Entrypoint (`bin/drover.ps1`) & Exit Codes

For shell scripts, CI pipelines, and AI agents that prefer subcommand syntax (`pwsh ./bin/drover.ps1 plan drover.yaml --json`), a lightweight dispatcher maps CLI arguments directly to module functions and enforces deterministic exit codes:

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Execution failure, partial item failure, or invalid arguments |
| `2` | Static validation, lint, template upgrade gate, or health threshold check failed |
| `3` | Azure RBAC preflight check failed |
| `4` | Rule selector matched nothing or was ambiguous (nothing modified) |
| `5` | Drift detected (`Get-DroverDrift`) |
| `130` | Cancelled by user (`SIGINT` / Ctrl+C) |

### Reporting, CI/CD & Agent Skills

- **Standalone HTML reports (`Export-DroverHtmlReport`):** Generates zero-dependency, WCAG 2.1 AA light/dark Hallmark reports with `-RedactThreatIntel` (redacting `TLP:RED` and `TLP:AMBER` indicators in both asset tables and validation issue lists) and properly escaped copy-paste commands.
- **MITRE coverage (`Export-DroverCoverage`):** Outputs tactic/technique matrices and ATT&CK Navigator JSON layers.
- **Zero-build CI/CD:** Azure Pipelines (`azure-pipelines/templates/`) and GitHub Actions run directly on stock `pwsh` runners with `AzureCLI@2` / `AzurePowerShell@5` / `azure/login@v2`, with no `.NET SDK` install, no `dotnet build`, and no custom compiled extension packaging. PR plan comments are upserted idempotently via `Publish-DroverAdoPrComment` (`<!-- drover-sentinel-plan -->`), with JUnit XML via `Export-DroverJUnitReport` and safe `##vso[` escaping.
- **AI Agent Skills (`skills/`):** Enforce workspace confirmation, mandatory `-WhatIf` previews before writes, preference for disabling over deleting rules, and explicit user approval before `-Prune`, `-Overwrite`, `-AllMatches`, or `-Force`.

---

## 11. Security & Safety Architecture

| Threat / Risk | Mitigation in Drover |
|---|---|
| **Access token leakage in CI logs** | Pipelines never fetch, print, or `##vso[task.setvariable issecret=...]` tokens; `Auth.ps1` acquires tokens in-memory via OIDC WIF, `Az.Accounts`, or `az` CLI. |
| **SSRF via malicious ARM redirects / LRO URLs** | `Test-DroverAllowedEndpoint` validates `https` scheme, host, and port on every LRO poll URL and pagination `nextLink` against `ManagementEndpoint`. |
| **Azure DevOps `##vso[` log injection** | `ConvertTo-VsoEscapedValue` escapes `%`, `\r`, `\n`, `[`, `]`, and `;` across all file paths and diagnostic messages. |
| **KQL / Overlay / Script injection** | Never uses `Invoke-Expression` (`iex`); Sigma comments strip line breaks; overlay watchlist aliases/columns are strictly regex-validated; HTML report copy-paste commands are POSIX/PowerShell quoted. |
| **TLP:RED / AMBER intel exposure** | `-RedactThreatIntel` computes the TLP 1.0/2.0 supremum and redacts indicator values in both report tables and validation issue lists. |
| **Tampered plans or backup archives** | Signed plans hash `BundleName\|WorkspaceKey\|Plan` and reject offline-to-live replay; restore verifies every file's SHA-256 digest against `backup.json` before writing anything. |
| **Accidental production blast** | Non-destructive defaults (`-WhatIf`, `-Prune` opt-in, restore skips existing, delete writes YAML backup first, `-SkipExistingEnabled`, `-MaxChanges`, canary-first rollout, RBAC preflight). |
| **Supply chain integrity** | Plain-text auditable `.ps1` source, optional Authenticode script signing (`Set-AuthenticodeSignature`), PSGallery release hashes (`SHA256SUMS.txt`), and zero opaque native binaries. |

---

## 12. Verification & Testing Strategy

Because there is no compilation step, CI runs fast across `ubuntu-latest`, `windows-latest`, and `macos-latest` using pure PowerShell tooling:

1. **Static Lint (`PSScriptAnalyzer`):** Enforces PowerShell security and style rules (`PSAvoidUsingInvokeExpression`, `PSAvoidUsingPlainTextForPassword`, `PSUseShouldProcessForStateChangingFunctions`, `PSAvoidGlobalVars`).
2. **Unit & Conformance Suites (`Pester` v5+):** Tests loaders, ARM expression resolution, Sigma/YARA compilers, STIX/TAXII parsing, KQL lexer/dependency extraction, reconciliation, overlays, discovery, operational services, and multi-workspace rollouts against the in-memory mock transport.
3. **Randomized Invariant / Property Tests (`Pester`):** Verifies core system invariants across generated inputs (RFC 4122 UUIDv5 bit layout, Base64 3-offset containment, overlay merge idempotency and absorb strip round-trips, TLP lattice order-independence, partial-failure state conservation, VSO escaping, SSRF allowlist).
4. **HTTP Wire-Contract Tests (`Pester`):** Intercepts outbound HTTP requests to assert exact ARM URLs, API versions, ETag read-merge-write payloads, retry/backoff `Retry-After` handling, LRO polling, and 401 refresh behaviour.
5. **Docs Accessibility (`Playwright` + `axe-core`):** Validates WCAG 2.1 AA compliance and responsive layouts for generated HTML reports and documentation pages.

---

## 13. Key Design Decisions & Trade-offs

| Decision | Rationale | Trade-off Accepted |
|---|---|---|
| **Pure native PowerShell 7 module (no C# / Visual Studio)** | Eliminates .NET SDK / Visual Studio build prerequisites and per-OS binary distribution; every line is directly readable and auditable by SecOps teams on Windows, macOS, Linux, and Azure Cloud Shell. | Lower raw CPU throughput than compiled C# on tens of thousands of rules, mitigated by `ForEach-Object -Parallel` and fast streaming hash/lexer passes. |
| **Two-tier KQL verification (PS lexer + live `-TestQuery`)** | Avoids bundling compiled `Microsoft.Azure.Kusto.Language` binaries while still catching table/column/delimiter/RE2/entity-mapping issues offline and giving 100% authoritative server-side verification via `-TestQuery`. | Complex KQL type-inference edge cases offline require `-TestQuery` against a workspace for full semantic verification. |
| **Append-only + SHA-256 fingerprint-guarded overlays** | Guarantees deterministic idempotency across deploys, upgrades, and `Get-DroverDrift -Absorb`; never silently corrupts updated vendor KQL. | Cannot inline-patch the middle of a vendor query without using `replaceQuery` + `whenQuerySha256`. |
| **Read-merge-write (`GET → merge → PUT`) with ETag** | Preserves Sentinel portal-only properties (`sentinelEntitiesMappings`, `alertDynamicProperties`) and prevents silent concurrent overwrites. | Adds one `GET` per rule upsert, mitigated by parallel waves and sliding-window rate limiting. |
| **Lossless raw-ARM ZIP backups (`ZipArchive` + SHA-256)** | Built into `pwsh` with zero external libraries; ensures unmodelled Azure/Sentinel resource properties survive backup, restore, and cross-workspace migration intact. | Backup archives are raw JSON snapshots rather than human-edited YAML bundles (handled separately by `Export-DroverBundle`). |
| **Entra ID-only Blob storage & WIF OIDC pipelines** | Eliminates static storage keys, SAS tokens, and long-lived client secrets across backup and CI/CD flows. | Requires explicit Azure RBAC assignments (`Storage Blob Data Contributor/Reader`, Sentinel roles) up front, verified by `Test-DroverWorkspaceDoctor` and `-CheckRbac`. |
