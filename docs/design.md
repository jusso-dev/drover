# Drover — Software Architecture & Design Document

| Field | Value |
|---|---|
| **Project** | Drover (`jusso-dev/drover`) |
| **Version** | `0.3.0` |
| **Runtime** | .NET 10 (`net10.0`, C# latest) · PowerShell 7.6+ (`Core`) · Node 20 (`DroverSentinel@1`) |
| **Related Docs** | [Invariants & Formal Proofs](invariants-and-proofs.md) · [Azure DevOps Setup](azure-devops-setup.md) · [Agent Guide](../AGENTS.md) |

---

## 1. Context & Problem Statement

Operating Microsoft Sentinel at scale—especially across multi-workspace enterprises and MSSP fleets—exposes recurring engineering pain points that neither the Azure Portal nor raw ARM/Bicep templates solve cleanly:

1. **Fragmented content formats & APIs.** Sentinel detection estates span native Sentinel YAML, ARM templates with `[parameters(...)]`/`[variables(...)]`, Content Hub `mainTemplate.json` packages, Sigma rules, YARA rules, `.kql` hunting files, CSV watchlists, STIX/TAXII/MISP threat intelligence feeds, workbooks, and automation rules—each targeting different Azure resource providers and API versions (`Microsoft.SecurityInsights` GA & preview, `Microsoft.OperationalInsights`, `Microsoft.Insights`, Log Analytics Query API).
2. **Destructive upgrades & tuning loss.** Upgrading Content Hub analytic rule templates in the portal either overwrites local allowlists and tuning or forces analysts to maintain forked queries that never receive upstream vendor fixes.
3. **Late failure detection.** KQL syntax errors, wrong-case column names, missing workspace tables, unsupported MITRE technique mappings, invalid RE2 regexes, and Defender Unified Portal incompatibilities often fail only at deploy time—or worse, silently auto-disable rules weeks later.
4. **Silent operational decay.** Portal click-ops introduces unreviewed drift; newly onboarded log sources arrive late, unparsed, or with empty columns; retired tables and legacy Data Collector API `_CL` connectors break detections; Content Hub installs fail with opaque permissions or dependency errors.
5. **Unsafe automation.** Ad-hoc pipeline scripts frequently extract bearer tokens into shell variables, lack blast-radius limits or dry-run diffs, overwrite already-enabled production rules, and provide no rollback safety net.

**Drover** addresses these problems by providing a single compiled .NET 10 engine exposed as a cross-platform CLI (`drover`), a native PowerShell binary module (`Drover`), Azure Pipelines templates, a `DroverSentinel@1` Azure DevOps extension task, and safety-guarded AI agent skills.

---

## 2. Goals & Non-Goals

### Goals

- **Declarative, idempotent GitOps for all Sentinel content.** Manage Content Hub solutions, Scheduled/NRT/MSIC/Fusion analytic rules, hunting queries, KQL/ASIM parsers, watchlists (including key-based row sync), automation rules, workbooks, and STIX 2.1 threat intelligence from a single `drover.yaml` manifest—or directly via manifest-free commands.
- **Shift-left static & live verification.** Compile every KQL query against cached or live workspace schemas (`Microsoft.Azure.Kusto.Language`), validate entity mappings, MITRE ATT&CK metadata, RE2 regexes, ASIM conventions, and Defender portal readiness before touching Azure.
- **Upgrade-safe tuning.** Keep vendor rules pristine in Git and apply local exclusions/overrides declaratively via idempotent overlay files that survive deployments, template upgrades, and drift absorption.
- **Full operational lifecycle.** Provide drift detection with attribution and PR absorption, lossless raw-ARM backup/restore/migration, log source and rule health diagnostics, backtesting, table dependency analysis, retired-table migration rewrites, and targeted rapid-response commands.
- **Safe-by-default execution.** Non-destructive defaults everywhere: dry-run previews, signed plan artifacts, opt-in pruning (`--prune`), blast-radius limits (`--max-changes`), RBAC preflight (`--check-rbac`), automatic YAML backup before rule deletion, and zero token printing in CI/CD.
- **High performance & formal reliability.** Sub-second local validation/diffing on large detection packs, backed by property-based shrinking tests, differential oracles, and wire-level Sentinel API contract tests.

### Non-Goals

- **Incident triage / SOAR runtime.** Drover manages detection-as-code and response primitives (enable/disable rules, push/revoke IOCs); it is not an incident queue or case-management UI.
- **Mid-query AST patching of vendor KQL.** Overlays intentionally restrict query modifications to append-only KQL suffixes (`excludeWatchlists`, `queryAppend`) or SHA-256 fingerprint-guarded replacements (`replaceQuery` + `whenQuerySha256`), because patching arbitrary interior lines breaks unpredictably on vendor updates.
- **Windows PowerShell 5.1 support.** The PowerShell module targets PowerShell 7.6+ (`Core`) on .NET 10 to share a single modern compiled runtime without dual-targeting compromises.
- **Implicit destructive sync.** Drover never deletes unmanaged portal content unless `--prune` is explicitly requested against tracked state, and never overwrites existing resources during `restore` unless `--overwrite` is passed.

---

## 3. System Architecture

Drover uses a strict **single-core, multi-surface** architecture. All domain models, compilers, validators, planners, REST transport, and operational services live in `Drover.Core`; the CLI, PowerShell module, and Azure DevOps extension are thin presentation and authentication adapters.

```text
+--------------------------------------------------------------------------------+
|                         USER, CI/CD & AGENT SURFACES                           |
|                                                                                |
|  +-----------------------+    +---------------------+    +------------------+  |
|  | DroverSentinel@1      |    | Drover.Cli (drover) |    | AI Agent Skills  |  |
|  | Node20_1 + Pipelines  +--->| 28 cmds · --json    |<---+ drover-sentinel  |  |
|  +-----------------------+    | --dry-run           |    | threat-response  |  |
|                               +----------+----------+    | rule-authoring   |  |
|                                          |               +------------------+  |
|  +---------------------------------------+----------------------------------+  |
|  | Drover.PowerShell (Drover module) · 41 cmdlets + 3 functions · Runspaces |  |
|  +---------------------------------------+----------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                           DROVER.CORE (.NET 10 ENGINE)                         |
|                                                                                |
|  +------------------------------------+  +----------------------------------+  |
|  | Orchestration & Reconciliation     |  | Operational & Lifecycle Services |  |
|  | - BundleOrchestrator               |  | - DriftService / BackupService   |  |
|  | - ReconciliationEngine             |  | - TemplateUpgradeService         |  |
|  | - MultiWorkspaceOrchestrator       |  | - SourceHealth / RuleHealth      |  |
|  | - OverlayService / FpCatalog       |  | - Backtest / Doctor / BulkEditor |  |
|  +-----------------+------------------+  | - DependencyIndex / Migrations   |  |
|                    |                     +-----------------+----------------+  |
|                    v                                       v                   |
|  +------------------------------------+  +----------------------------------+  |
|  | Ingestion & Compilers              |  | Validation & Static Analysis     |  |
|  | - ContentLoaders (YAML/ARM/KQL)    |  | - ContentValidator               |  |
|  | - RuleDiscoveryService             |  | - KustoSchemaValidator (2-tier)  |  |
|  | - SigmaToSentinelConverter         |  | - KqlDependencyExtractor         |  |
|  | - YaraToSentinelConverter          |  | - MitreAttackMatrix              |  |
|  | - ThreatIntelParser / TaxiiClient  |  | - Upstream / Defender / AsimLint |  |
|  +-----------------+------------------+  +----------------------------------+  |
|                    |                                                           |
|  +-----------------+--------------------------------------------------------+  |
|  | Reporting & DevOps: HtmlReportRenderer · CoverageReporter · ADO · JUnit  |  |
|  +--------------------------------------------------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                       TRANSPORT & STORAGE ABSTRACTION                          |
|                                                                                |
|  +---------------------------------+  +-------------------------------------+  |
|  | ISentinelClient                 |  | IBlobStore                          |  |
|  | - SentinelRestClient            |  | - AzureBlobStore (Entra ID REST)    |  |
|  |   (Polly v8 · RateLimit · LRO)  |  | - Local Directory Store             |  |
|  | - InMemorySentinelClient (Test) |  +------------------+------------------+  |
|  +-----------------+---------------+                     |                     |
|                    |          +--------------------------+                     |
|                    v          v                                                |
|  +--------------------------------------------------------------------------+  |
|  | IAccessTokenProvider: Static · AzureDevOps OIDC (WIF) · AzureIdentity/az |  |
|  +--------------------------------------------------------------------------+  |
+------------------------------------------|-------------------------------------+
                                           v
+--------------------------------------------------------------------------------+
|                                EXTERNAL APIS                                   |
|  Azure ARM / Sentinel · Log Analytics Query · Blob Storage · TAXII 2.1 · ADO   |
+--------------------------------------------------------------------------------+
```

### Repository & Assembly Layout

| Component | Path | Responsibility |
|---|---|---|
| **Core Library** | `src/Drover.Core` | Models, loaders, Sigma/YARA compilers, KQL/MITRE/ASIM/Defender validators, reconciliation, overlays, operational services, ARM/LA/Blob clients, HTML/JUnit/ADO reporting, embedded YAML catalogs (`fp-catalog.yaml`, `migrations.yaml`). |
| **CLI** | `src/Drover.Cli` | Cross-platform self-contained executable (`drover`) dispatching 28 command groups across `Program.cs`, `OpsCommands.cs`, and `InsightCommands.cs`. |
| **PowerShell Module** | `src/Drover.PowerShell` + `module/Drover` | Compiled cmdlets (`PowerShellStandard.Library` 5.1.1 API surface running on `net10.0` / PowerShell 7.6+), runspace-isolated session management (`DroverSession`), custom format views (`Drover.Format.ps1xml`), helper script functions (`Drover.psm1`). |
| **Azure DevOps Extension** | `azure-devops-extension/` | Cross-platform `Node20_1` task (`DroverSentinel@1`) resolving platform-specific binaries (`win-x64`, `linux-x64`, `osx-arm64`) and exchanging WIF OIDC / Service Principal tokens. |
| **Pipeline Templates** | `azure-pipelines/` | Reusable YAML job templates (`drover-install`, `drover-validate-plan`, `drover-deploy`, `drover-backup`, `drover-drift`, `drover-source-health`, `drover-script`) and end-to-end examples. |
| **Agent Skills** | `skills/` | Guardrailed instructions for coding/ops agents (`drover-sentinel`, `drover-threat-response`, `drover-rule-authoring`). |
| **Docs & Reports** | `docs/` | Static GitHub Pages documentation site (Hallmark design system, WCAG 2.1 AA), formal invariants, ADO RBAC setup, and this design doc. |
| **Test Suites** | `tests/` | `Drover.Core.Tests` (xUnit + property tests + differential oracles + API contract tests), `Drover.PowerShell.Tests` (Pester v5+), `tests/docs-a11y` (Playwright + axe-core). |

### Core NuGet Dependencies

`Drover.Core` keeps its dependency footprint intentionally lean:

- `Azure.Core` (`1.45.0`) & `Azure.Identity` (`1.13.2`) — Entra ID authentication and multi-cloud authority hosts.
- `Microsoft.Azure.Kusto.Language` (`12.4.1`) — official KQL parser, lexer, and semantic analyzer.
- `Polly.Core` (`8.9.1`) — transient HTTP retry pipeline with exponential backoff, jitter, and `Retry-After` handling.
- `YamlDotNet` (`16.3.0`) — YAML parsing and serialization for manifests, rules, Sigma, overlays, and embedded catalogs.

---

## 4. Core Data Model & Deterministic Identity

### Manifest & Bundle Model (`ManifestAndResults.cs`)

A `DroverManifest` (`drover.yaml`, `apiVersion: drover/v1`) declares:

- **Workspace & Fleet targets:** single `workspace` block or multi-workspace `targets` list (with `canary`, `cloud`, `tenantId`, `tags`, and per-workspace `overlays`).
- **Defaults:** `sigmaProfile`, `yaraTargetMode`, `enableImportedRules`, `queryFrequency`, `queryPeriod`, Threat Intel defaults (`source`, `tlp`, `confidence`, `validDays`), and `maxConcurrency` (default `4`).
- **Content declarations:** `contentHub`, `analyticRules` (paths/globs), `sigma`, `yara`, `huntingQueries`, `threatIntel` (files or `type: Taxii`), `watchlists`, `automationRules`, `workbooks`, `parsers`.
- **Governance:** `overlays` (tuning YAML files applied at load time) and `skipLists` (rule-ID exclusion files, e.g., generated by `drover lint --upstream --skip-list`).

Loading a manifest produces an in-memory `DroverBundle` containing normalized definitions for all eight asset classes, `LoadWarnings`, applied `OverlayResults`, and the merged `RuleOverlayFile` (retained so `drift --absorb` and `adopt` can cleanly invert overlay suffixes).

### Deterministic Resource Identity (`DeterministicGuid`)

Sentinel ARM resources require stable GUIDs for idempotent `PUT` upserts. When a source file omits an explicit GUID (e.g., Sigma/YARA outputs, `.kql` hunting queries, or newly authored YAML), `DeterministicGuid.FromString(input)` derives a repeatable RFC 4122 UUIDv5-formatted GUID:

1. Normalizes input to `"drover:sentinel:" + input.Trim().ToLowerInvariant()`.
2. Computes `SHA256` into a stack-allocated 32-byte buffer (zero heap allocation for inputs $\le 200$ chars).
3. Stamps RFC 4122 version (`0x50` on byte 6) and variant (`0x80` on byte 8).
4. Constructs `new Guid(hash[..16], bigEndian: true)` to guarantee identical big-endian bit layout across CPU architectures.

STIX 2.1 Threat Intelligence indicators similarly resolve canonical `indicator--<UUID>` identifiers (`ThreatIntelIndicator.ResolveStixId()`), trimming and strictly validating UUID syntax so `drover ti revoke` deterministically targets the exact STIX object created by `drover ti add`.

### Plans, Signed Plans & State

- **`DeploymentPlan`** captures `PlanItem` entries with operations `Create`, `Update`, `Replace`, `Delete`, `Upload`, `Skip`, and `Unchanged`, bundled with the `ValidationReport` (mutably serializable so warnings round-trip intact).
- **`SignedPlanArtifact`** serializes a reviewed plan to JSON with a SHA-256 (or keyed HMAC-SHA256) digest computed over `"{BundleName}|{WorkspaceKey}|{Plan}"`. Loading a signed plan enforces strict workspace binding—an offline plan (`WorkspaceKey = null`) is rejected if applied to a live workspace target.
- **`DroverStateManifest`** tracks previously deployed resources (`ResourceType:ResourceId`), per-feed Threat Intel pattern sets (enabling automatic revocation when indicators disappear from a feed), and resumable TI batch upload checkpoints (`UploadCheckpoints`) bound to a SHA-256 `ContentHash` of the indicator batch.

---

## 5. Ingestion, Discovery & Compilation Pipeline

### Multi-Format Content Loaders (`ContentLoaders.cs`)

`ContentLoaders` normalizes heterogeneous Sentinel sources into strongly typed core models:

- **Analytic rules:** Native Sentinel YAML (`Azure/Azure-Sentinel` schema), ARM JSON templates, Azure Portal ARM exports, and Content Hub `mainTemplate.json` (`contentTemplates`). Supports `Scheduled`, `NRT`, `MicrosoftSecurityIncidentCreation` (`productFilter`, `severitiesFilter`, `displayNamesFilter`), and `Fusion` rules.
  - **ARM expression evaluation:** Resolves `[parameters('...')]`, `[variables('...').prop]`, `concat`, `toLower`, `toUpper`, and leading `[[` escapes with strict single-quote parsing, balanced outer parentheses, and a recursion depth bound (`depth < 16`) to prevent stack overflow on cyclic variables.
  - **Retired stubs:** Placeholder YAML files lacking a `query` (or marked retired) are skipped cleanly with a `DR-LD-001` warning rather than aborting bulk imports.
  - **Portal editability:** Orphan `templateVersion` fields without a matching template context are omitted on payload construction so saved rules remain editable in the Sentinel portal.
- **Hunting queries:** YAML, JSON, ARM `savedSearches`, and raw `.kql` files—including splitting multi-`// Example:` `.kql` files, parsing `// ATT&CK:` metadata comments, and truncating Log Analytics tags to the 256-character API ceiling.
- **Watchlists, Automation Rules, Workbooks & Parsers:** CSV watchlists with case-insensitive row dictionaries, declarative automation rules, gallery/ARM workbooks (preserving non-hidden tags), and `.kql`/YAML parsers.

### Multi-Subfolder Rule Discovery (`RuleDiscoveryService.cs`)

Repositories organized by framework, tactic, or customer (e.g., `detections/entra/*.yaml`, `frameworks/mitre/*/analytics/*.yaml`) are indexed via `drover discover` / `drover init --discover` / `Find-DroverAnalyticRule`. `RuleDiscoveryService` walks subdirectories while skipping VCS/build folders (`.git`, `bin`, `obj`, `node_modules`) and classifies candidate YAML files using structural marker keys (`severity`, `queryFrequency`, `triggerOperator`, `kind`, etc.) while filtering out `drover.yaml` manifests, overlays, Sigma rules, CI pipelines, automation rules, parsers, hunting queries, and retired stubs. With `--add`, it computes minimal relative subfolder globs and appends only uncovered entries to `drover.yaml` idempotently.

### Sigma → Sentinel Compiler (`Converters/Sigma/`)

`SigmaToSentinelConverter` compiles Sigma YAML rules directly to Sentinel KQL analytic rules in C# with zero external runtime dependencies:

- **Profiles:** `SentinelNative`, `DefenderXDR`, `ASIM`, plus custom YAML field/table mapping overrides.
- **Condition AST (`SigmaConditionParser`):** Parses boolean expressions (`and`, `or`, `not`), quantifiers (`0 of them`, `1 of selection*`, `all of ...`, `N of ...`), YAML list conditions (`condition: [a, b]` → `(a) or (b)`), and aggregation pipes (`| count(...)`).
- **Modifiers:** `contains`, `startswith`, `endswith`, `re`, `cidr` (IPv4/IPv6), `windash` (per-flag disjunction across dash/slash variants even under `|all`), `base64` / `base64offset` (3-alignment offset substring containment grouped per source value under `|all`), parity-aware backslash wildcard escaping (`\\*` vs `\*`), and overflow-safe `timeframe` → `queryPeriod` clamping (`PT5M`–`P14D`).
- **Safety:** Strips line breaks from rule titles/IDs before emitting `//` KQL comments (preventing KQL comment-breakout injection) and fails closed on unsupported Sigma constructs.

### YARA → Sentinel Mapper (`Converters/Yara/`)

`YaraParser` and `YaraToSentinelConverter` parse YARA rules with a character-class-aware lexer (handling `/` inside `[/]` regex classes, `\xNN` escapes, single-line and multi-line sections) and translate string/regex conditions into KQL for `DefenderXDR` or `SentinelNative` targets:

- **Fail-closed AST checks:** Rejects binary-only predicates (`filesize`, `pe.*`, omitted binary hex strings under `all of them`) rather than silently generating over-broad detections.
- **Identifier-based quantifiers:** Deduplicates `N of them` by YARA string identifier (not predicate text).
- **TI extraction:** Optionally extracts `md5`/`sha1`/`sha256` hashes from `meta:` into STIX 2.1 `ThreatIntelIndicator` records alongside `FileHash` entity mappings.

### Threat Intelligence Ingestion (`ThreatIntelParser.cs`, `TaxiiClient.cs`)

- **Auto-detected formats:** TAXII 2.1 collections (cursor-paginated up to 100 pages / `MaxObjects`), STIX 2.1 JSON bundles, MISP JSON, CSV (supporting `\r`, `\n`, `\r\n` line endings and `ValidFrom + DefaultValidDays` defaults), and plain-text IOC lists.
- **Normalization & strictness:** Refangs defanged indicators (`hxxp`, `[.]`), validates strict IPv4/IPv6 (rejecting octal leading zeros and `%scope` zone indices) and strict CIDR bounds (`[0, 32]` / `[0, 128]`), escapes `\` and `'` per STIX 2.1 grammar, and rejects bare filenames unless explicitly allowed.
- **TLP & deduplication:** Resolves both TLP 1.0 and TLP 2.0 marking definitions using a lattice supremum (most restrictive wins regardless of order). Deduplication preserves `Revoked = true` regardless of input ordering.

---

## 6. Validation & Static Analysis Engine

Validation runs offline before planning/applying and can be augmented with cached workspace schemas (`drover schema export`) or live Log Analytics execution (`--test-query`).

### Two-Tier KQL Verification (`KustoSchemaValidator.cs`)

Full semantic analysis via `Microsoft.Azure.Kusto.Language` (`KustoCode.ParseAndAnalyze`) is accurate but allocates heavily across thousands of rules. Drover uses a **sound two-tier design**:

1. **Fast Linear Verifier (`TryVerifySimpleLinearKql`):** A zero-overhead verifier for linear pipelines (`Table | where ... | project ... | take/limit N`) that checks table existence, column visibility, type compatibility (`==`/`!=` numeric-vs-string mismatch rejection, string operator type checks), `search *` bans, and `entityMappings` output columns. By formal proof (Theorem 2 in [invariants-and-proofs.md](invariants-and-proofs.md)), it is strictly fail-closed: any construct outside its grammar delegates unconditionally to `KustoCode.ParseAndAnalyze`.
2. **Full Kusto Semantic Analysis (`KustoCode.ParseAndAnalyze`):** Builds a cached `GlobalState` from `WorkspaceSchemaCache`, checks syntax and semantic diagnostics, validates RE2 regex syntax in `matches regex` / `extract`, flags `search *`, and verifies every `entityMappings` `columnName` exists in the query's resulting `TableSymbol`.

### Syntax-Only KQL Dependency Extraction (`KqlDependencyExtractor.cs`)

Operational features (`tables usage`, `rules health`, `sources health`, `migrate-tables`, `backtest`) need to know which tables, workspace functions (parsers), and watchlists a query reads *without requiring a workspace schema*. `KqlDependencyExtractor` walks the Kusto syntax tree while tracking lexical scopes (`let` bindings, function parameters, `| as` aliases, `in`/`find`/`search`, `union`/`join`/`lookup`, `materialize`/`toscalar`), distinguishing local tables, cross-workspace `RemoteOnlyTables`, non-builtin workspace functions, and `_GetWatchlist('alias')` calls.

### Specialized Linters & Diagnostic Codes

| Validator | Purpose | Code Prefix |
|---|---|---|
| `ContentValidator` | Rule length/schedule/severity/duplicate ID checks, hunting tags, TI STIX/TLP/confidence, watchlist alias regex (`^[A-Za-z][A-Za-z0-9_]{0,63}$`), automation rule structure, workbook JSON, load warnings. | `DR-AR-*`, `DR-HQ-*`, `DR-TI-*`, `DR-WL-*`, `DR-AU-*`, `DR-WB-*`, `DR-LD-*` |
| `KustoSchemaValidator` | KQL syntax/semantics, schema mismatches, RE2 regex errors, entity mapping column checks, live `--test-query` failures. | `DR-KQL-*` |
| `MitreAttackMatrix` | Offline ATT&CK tactic/technique/sub-technique validation and Sentinel-supported technique filtering. | `DR-AR-014..016` |
| `UpstreamContentChecker` | Pre-deploy QA gate for Content Hub or `Azure/Azure-Sentinel` rules against target workspace schema: missing tables (`DR-UP-001`), wrong-case column names with "did you mean" suggestions, GCC Sentinel+Defender cross-join errors; writes `--skip-list` files. | `DR-UP-*` |
| `DefenderReadinessChecker` | Flags breaking changes when migrating to the unified Defender portal: Fusion (`DR-DEF-001`), MSIC (`DR-DEF-002`), alert-only Scheduled/NRT rules invisible in Defender, and automation conditions on incident provider/title/description. | `DR-DEF-*` |
| `AsimLinter` | Parses `functionParameters` of `Im_<Schema>Custom` stubs to generate exact custom-parser registration lines, flags stubs that fail to forward `disabled`/`pack`, and warns on unifying parser calls missing `starttime`/`endtime`. | `DR-ASIM-*` |

---

## 7. Desired-State Reconciliation, Overlays & Multi-Workspace Rollout

### End-to-End Plan / Apply Flow

```text
+-----------------------------------+      +------------------------------------+
| 1. Source Content                 |      | 2. Load & Normalize                |
|    drover.yaml + Rules / Sigma /  +----->|    BundleOrchestrator.LoadBundle   |
|    YARA / Hunts / TI / Watchlists |      |    + Overlays + SkipLists          |
+-----------------------------------+      +-----------------+------------------+
                                                             |
                                                             v
+-----------------------------------+      +------------------------------------+
| 4. Diff & Plan                    |      | 3. Validate                        |
|    BuildPlanAsync                 |<-----+    ContentValidator                |
|    Parallel live workspace fetch  |      |    + KustoSchemaValidator (2-tier) |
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
            | Abort without writes      |      | 6. DeployBundleAsync           |
            | Exit 2 (Validation/Gate)  |      |    Dependency-ordered waves:   |
            | Exit 3 (RBAC Preflight)   |      |    Hub -> Parsers -> Watchlist |
            +---------------------------+      |    -> Rules -> Hunts/Auto/WB   |
                                               |    -> TI Batches -> Prune      |
                                               +---------------+----------------+
                                                               |
                                                               v
                                               +--------------------------------+
                                               | 7. SaveState                   |
                                               |    Partial-failure safe state  |
                                               |    + TI upload checkpoints     |
                                               +--------------------------------+
```

### Canonical Field-Level Diffing (`ReconciliationEngine.cs`)

Rather than brittle string comparisons on serialized ARM blobs, `ReconciliationEngine` performs resource-aware canonical diffing:

- **Analytic rules:** Detects immutable `kind` changes as `Replace` (delete + create). Normalizes line endings, severity casing, default schedule/grouping values (`PT1H`, `PT5H`, `GreaterThan`, `SingleAlert`), unordered tactic/technique/sub-technique sets (ignoring techniques unsupported by Sentinel), entity mappings, custom details, and alert details overrides.
- **Watchlists:** Detects immutable `itemsSearchKey` changes as `Replace`. Returns `Unchanged` when metadata matches and desired item count is 0; otherwise schedules key-based delta sync (`Update`).
- **Workbooks:** Normalizes `serializedData` JSON formatting and compares non-hidden tags (ignoring Azure-managed `hidden-*` tags).
- **Hunting queries, Parsers & Automation rules:** Diffs canonical ARM property maps.

### Upgrade-Safe Tuning Overlays (`OverlayService.cs`)

Overlays separate **vendor detection logic** (pristine in Git) from **environment-specific tuning** (allowlists, thresholds, severity, schedule). Keys resolve in priority order: `alertRuleTemplateName` → `id` → `ResolveRuleId()` → `displayName`.

To guarantee idempotency across repeated deploys, template upgrades, and `drift --absorb`:

1. **Validated suffix construction (`BuildSuffixChecked`):** Validates watchlist aliases against `DR-WL-001`, rejects quotes/backslashes/newlines in column names, parses `queryAppend` with `KustoCode.Parse` to verify it begins with `|` and has zero syntax diagnostics, and emits `_GetWatchlist(...)` filters followed by `queryAppend`.
2. **Token-aware idempotent merging (`MergeQuery` / `SuffixStart`):** Compares trailing executable KQL tokens via `KustoCode.Parse` (ignoring whitespace, comments, and trailing `;`), ensuring a second merge is a strict no-op even when the vendor query ends in a comment or semicolon.
3. **Fingerprint-guarded replacement:** `replaceQuery` is applied **only** if `whenQuerySha256` matches the normalized SHA-256 fingerprint of the vendor query. If the vendor updates the query, the replacement is held with a warning while append-only allowlists continue to apply so coverage/exclusions are not lost during review.
4. **Safe inversion on absorb (`StripOverlay`):** When `drover drift --absorb` pulls live portal edits back into Git YAML, `StripOverlay` removes the overlay's trailing tokens so Git retains the clean vendor query. If the overlay itself has validation problems or an operator edited KQL *after* the overlay suffix or inside a replacement, `StripOverlay` refuses to strip (returns `null`) so tuned live text never pollutes the vendor YAML.
5. **False-positive catalog (`FpCatalogService`):** Embeds `Catalogs/fp-catalog.yaml` with curated, issue-cited opt-in overlays exportable via `drover tuning catalog export`.

### Dependency-Ordered Execution & State Safety (`BundleOrchestrator.cs`)

`DeployBundleAsync` executes resources in strict dependency waves (bounded by `MaxConcurrency`, default `4`):

1. **Content Hub Solutions** (sequential LRO ARM deployments, optionally deploying bundled analytic rule templates).
2. **KQL / ASIM Parsers** (parallel — must exist before analytic rules that call them).
3. **Watchlists** (parallel — must exist before rules calling `_GetWatchlist`; delete + create on `Replace`).
4. **Analytic Rules** (parallel — delete + create on `Replace`; honors `--skip-existing-enabled` by ID or display name; uses `GET → merge → PUT` preserving ETag and portal-only fields `sentinelEntitiesMappings` and `alertDynamicProperties`).
5. **Hunting Queries**, **Automation Rules** (after analytic rules they reference), and **Workbooks** (parallel).
6. **Threat Intelligence Indicators** (100-indicator batches; feed-diff revocations computed against prior state; hash-bound resumable batch checkpoints written to state after each batch).
7. **Prune Deletions** (only when `--prune` is explicitly set, deleting managed orphans tracked in prior state).
8. **Partial-Failure-Safe State Persistence (`BuildUpdatedState`):** Brand-new resources whose upsert failed are *never* added to state, and resources whose prune deletion failed are *retained* in state so the next run retries cleanly.

### Multi-Workspace Fleet Rollout (`MultiWorkspaceOrchestrator.cs`)

For MSSPs and multi-environment organizations (`--targets-file` or `targets:` in `drover.yaml`):

- **Canary-first execution:** Targets flagged `canary: true` (or matched by `--canary <name>`) run sequentially first. If any canary fails validation, RBAC preflight, or deployment, all remaining workspaces are immediately aborted with an explicit reason.
- **Parallel fleet fan-out:** Remaining workspaces execute concurrently (bounded by `MaxConcurrency`), each loading its own `WorkspaceOverlayConfig` (sigma profile, severity/enable overrides, rule exclusions, watchlist path overrides, workspace-specific overlay files) and writing to an isolated per-workspace state file.
- **Sovereign clouds:** Routes endpoints and Entra authority hosts automatically across Azure Public (`management.azure.com`), Azure US Government (`management.usgovcloudapi.net`), and Azure China (`management.chinacloudapi.cn`).

---

## 8. Transport, Authentication & Resilience Layer

### `ISentinelClient` & In-Memory Test Twin

All orchestration and operational services program exclusively against `ISentinelClient`, which provides both high-level typed operations and low-level raw ARM/Log Analytics primitives (`QueryLogsAsync`, `QueryLogsRangeAsync`, `ListRawResourcesAsync`, `PutRawResourceAsync`, `GetArmResourceAsync`, `ListArmCollectionAsync`, `ListTablesAsync`). `InMemorySentinelClient` implements this full surface in memory, enabling deterministic, zero-network unit, property, and CLI/PowerShell tests.

### API Version Routing (`SentinelWorkspaceTarget` & `SentinelRestClient`)

| Resource Surface | Default API Version | Routing Notes |
|---|---|---|
| Analytic Rules (Scheduled / MSIC / Fusion) | `2024-09-01` (GA) | Auto-falls back to preview on `"Unsupported api-version"`; strips server-rejected MITRE techniques and retries once. |
| Analytic Rules (NRT, List, Delete, Raw Patch) | `2024-10-01-preview` | `UpdateAnalyticRuleRawAsync` preserves ETag and unmodelled ARM properties, stripping read-only `lastModifiedUtc`. |
| Saved Searches (Hunts & Parsers), Tables | `2023-09-01` (`OperationalInsights`) | `ListSavedSearchesSplitAsync` fetches hunts and parsers in a single paged call. |
| Threat Intelligence (STIX 2.1 Upload) | `2024-03-01` | 100-indicator batching with dedicated rate limiter. |
| Workbooks | `2023-06-01` (`Microsoft.Insights`) | Preserves non-hidden tags. |
| Watchlists, Automation, Content Hub, Metadata | `2024-09-01` / `2024-10-01-preview` | Single-call `rawContent` CSV creation + key-based delta item sync. |
| Azure Blob Storage (Backups) | `2023-11-03` | Direct REST with Entra ID token (`https://storage.azure.com/.default`). |

### Authentication Chain (`AccessTokenProviders.cs`)

`AzureIdentityTokenProvider` acquires and caches bearer tokens per scope with a 5-minute pre-expiry refresh window and single-flight `SemaphoreSlim` refresh locking (plus `InvalidateToken(scope)` on HTTP 401):

1. **Explicit token** (`StaticAccessTokenProvider` via `--token` / `AZURE_ACCESS_TOKEN` or PowerShell `DelegateAccessTokenProvider` from `Az` context).
2. **Azure DevOps OIDC Workload Identity Federation (`AzureDevOpsOidcTokenProvider`)** when `SYSTEM_OIDCREQUESTURI`, `SYSTEM_ACCESSTOKEN`, `AZURESUBSCRIPTION_SERVICE_CONNECTION_ID`, `AZURESUBSCRIPTION_TENANT_ID`, and `AZURESUBSCRIPTION_CLIENT_ID` are present—zero client secrets.
3. **Azure CLI (`az account get-access-token`)** when no `AZURE_CLIENT_ID` service principal is configured and a subscription ID is specified (ensuring deterministic tenant/subscription context).
4. **`DefaultAzureCredential`** (non-interactive; picks up Service Principal env vars, Managed Identity, Workload Identity, VS/CLI credentials) with final `az` CLI fallback.

### Resilience, Rate Limiting, LRO & Preflight

- **Polly v8 retry pipeline:** Up to `MaxRetries = 4` attempts with exponential backoff (`500ms` base, `30s` cap) and jitter on `HttpRequestException`, non-user-cancelled `TaskCanceledException`, `429 TooManyRequests`, `408 RequestTimeout`, and `5xx` responses, honoring `Retry-After` (delta or HTTP-date) headers clamped to `MaxRetryDelay`.
- **Dual `SlidingWindowRateLimiter`:** Monotonic `Stopwatch`-based sliding windows throttle ARM writes (`200 req/min` default) and Threat Intel uploads (`95 req/min` default) before hitting Sentinel service limits.
- **LRO Polling:** Polls `Azure-AsyncOperation` / `Location` headers every `2s` (up to `15m` timeout), handling `401` token refresh mid-poll and validating every redirect/poll URI through `EnsureAllowedEndpoint` (strict scheme + host + port SSRF guard).
- **RBAC Preflight (`CheckRbacPermissionsAsync`):** Evaluates effective ARM permissions accurately by computing `actions \ notActions` *per role grant* first and then taking the union across all assigned roles (preventing false denials when one role restricts an action granted by another).

---

## 9. Operational, Health & Lifecycle Services

Beyond deploy-time GitOps, `Drover.Core/Services/` provides nine operational subsystems (all read-only unless explicitly mutating with `--dry-run` support):

| Service | CLI / PS Entry | Design Highlights |
|---|---|---|
| **`DriftService`** | `drover drift` / `Get-DroverDrift` | Built atop `BuildPlanAsync`, classifying differences as `Modified`, `Missing`, `Replaced`, `Unmanaged`, or `TemplateUpdate`. Performs canonical row-level watchlist diffs (ignoring internal `_` keys), attributes edits via `AzureActivity` queries (`--attribute`), absorbs portal edits back to Git YAML while stripping overlay suffixes (`--absorb`), and exits `5` when drift is present. |
| **`BackupService` + `AzureBlobStore`** | `drover backup`, `restore`, `migrate` | Captures all 9 `RawResourceKinds` plus per-watchlist items into a deterministic-timestamp ZIP archive with a SHA-256 `backup.json` manifest. Stores locally or in Azure Blob Storage using Entra ID (zero keys/SAS) with `--keep N` retention pruning. `Restore` verifies every SHA-256 digest first, strips server-owned read-only fields, restores in dependency order (`ContentPackages → SavedSearches → Watchlists → AlertRules → AutomationRules → Workbooks`), skips existing items unless `--overwrite`, and supports cross-workspace string/ID rewrites and `--disable-rules` for safe `migrate`. |
| **`TemplateUpgradeService`** | `drover templates outdated/upgrade/lock` | Separates vendor-owned fields (query, description, MITRE, entity/custom/alert details) from operator-owned fields (displayName, enabled, severity, schedule, threshold, suppression, incident config). Re-applies overlays, compiles the merged rule against live workspace schema (`Gate = true`) to block regressions (e.g., `AccountUPN` casing bugs), enforces `solutions.lock` version pins, and holds hand-edited queries for review unless `--accept-template-query`. |
| **`SourceHealthService`** | `drover sources health` / `Get-DroverSourceHealth` | Uses cheap `Usage` table queries for 30-day baselines (staleness, hourly gaps, volume drops/spikes) and runs targeted deep checks on newly onboarded (`--new-since 7d`) or requested tables: P50/P95 ingestion latency (`ingestion_time() - TimeGenerated`), future-timestamp counts, always-empty columns, raw-only `_CL` parse failures, enabled rules reading empty columns, uncovered Content Hub templates, non-Analytics table plans, and connectors `SentinelHealth` marks healthy despite empty destination tables. |
| **`RuleHealthService`** | `drover rules health` / `Get-DroverRuleHealth` | Gracefully joins `SentinelHealth`, `SecurityAlert`, `SecurityIncident`, and KQL dependency checks per rule, flagging `auto-disabled`, `failing`, `never-fired`, `noisy`, `high-false-positive`, `no-data`, `missing-table`, and `missing-dependency`. Missing telemetry tables degrade to warnings rather than aborting. |
| **`BacktestService`** | `drover backtest` / `Test-DroverRuleBacktest` | Replays Scheduled/NRT queries over historical `[end - queryPeriod, end]` windows (capped at `MaxWindowsPerRule = 48`) with `now()`/`ago()` pinned to each window end, classifying rules as `ok`, `noisy`, `no-data`, or `error`. Powers `rules enable --from-solution <id> --profile baseline`. |
| **`DoctorService`** | `drover doctor unified/install` | Live checks static lint cannot perform: Logic App playbook triggers (`Microsoft_Sentinel_incident` / `Microsoft_Sentinel_alert` localization issues), disabled Logic Apps, missing `Microsoft Sentinel Automation Contributor` (`f4c81013-99ee-4d62-a7ee-b3f1f648599a`) on playbook resource groups, deprecated alert-rule-attached playbooks, and Content Hub install preflight diagnostics. |
| **`DependencyIndex` & `TableMigrationService`** | `drover tables usage`, `drover migrate-tables` | Maps every rule, hunt, parser (transitively resolved), and workbook reading each table alongside table plan (`Analytics`/`Basic`/`Auxiliary`) and MB/day. Detects retired tables (from embedded `Catalogs/migrations.yaml` plus legacy `Classic` `_CL` tables) and Logic Apps posting to the retired HTTP Data Collector API, generating schema-checked rewrite proposals. |
| **`AnalyticRuleOperations` & `BulkRuleEditor`** | `drover rules list/show/enable/disable/delete/set` | Selector priority: GUID → exact display name (CI) → wildcard (`*`/`?`), refusing ambiguous matches (exit `4`) unless `--all-matches`. `delete` requires `--yes` and backs up re-importable YAML first. `rules set` patches only requested properties via raw ETag read-modify-write. |

---

## 10. User, Automation & Agent Interfaces

### Standalone CLI (`Drover.Cli`)

- **28 top-level command families:** `init`, `discover`, `convert`, `validate`, `plan`, `apply`, `import`, `export`, `hub`, `schema`, `pr-comment`, `rules`, `ti`, `backup`, `restore`, `migrate`, `drift`, `templates`, `coverage`, `lint`, `doctor`, `sources`, `tables`, `migrate-tables`, `backtest`, `tuning`, `adopt`, `promote`.
- **Automation-first ergonomics:** `--json` emits clean structured output on stdout while warnings/diagnostics go to stderr; `--dry-run` previews every mutating command.
- **Deterministic exit codes:**

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Execution failure, partial item failure, or invalid arguments |
| `2` | Static validation, lint, template upgrade gate, or health threshold check failed |
| `3` | Azure RBAC preflight check failed |
| `4` | Rule selector matched nothing or was ambiguous (nothing modified) |
| `5` | Drift detected (`drover drift`) |
| `130` | Cancelled by user (`SIGINT` / Ctrl+C) |

### PowerShell Binary Module (`Drover.PowerShell`)

- Exports **41 compiled cmdlets** and **3 helper functions** (`Connect-DroverFromAzContext`, `New-DroverBundleScaffold`, `Show-DroverPlan`) with pipeline composition (`ConvertFrom-SigmaRule | Import-DroverAnalyticRule -WhatIf`).
- **Runspace-scoped session isolation (`DroverSession`):** Stores active `ISentinelClient` and `SentinelWorkspaceTarget` inside a `ConditionalWeakTable<Runspace, SessionSlot>` protected by per-slot `Lock`, preventing cross-runspace connection bleed in parallel PowerShell jobs (`ForEach-Object -Parallel`) while allowing automatic GC cleanup when runspaces close.

### Reporting & CI/CD Integration

- **`HtmlReportRenderer`:** Generates self-contained, zero-external-dependency HTML reports using the Hallmark design system (light/dark mode, print-ready, WCAG 2.1 AA verified via Playwright + axe-core). Supports `--redact-ti` (redacting `TLP:RED` and `TLP:AMBER` indicator names/values across both asset tables *and* validation issue lists) and POSIX/PowerShell-escaped copy-paste footer commands.
- **`CoverageReporter`:** Computes MITRE ATT&CK tactic/technique coverage for a bundle or live workspace and exports ATT&CK Navigator JSON layers.
- **`AzureDevOpsReporter` & `DroverSentinel@1`:** Renders Markdown PR plan comments identified by `<!-- drover-sentinel-plan -->` for idempotent thread updates, emits JUnit XML, escapes `##vso[` logging commands (`EscapeVsoValue` / `EscapeVsoData` blocking `%`, `\r`, `\n`, `[`, `]`, `;`), and runs cross-platform via a `Node20_1` wrapper task that invokes the bundled native `drover` binary.
- **AI Agent Skills (`skills/`):** Provide operational playbooks enforcing workspace confirmation, mandatory dry-runs before live writes, preference for `rules disable` over `delete`, and explicit user approval before `--yes`, `--all-matches`, `--prune`, `--overwrite`, or `--skip-validation`.

---

## 11. Security & Safety Architecture

| Threat / Risk | Mitigation in Drover |
|---|---|
| **Access token leakage in CI logs** | Pipelines and `AzureCLI@2` templates never fetch, echo, or `##vso[task.setvariable issecret=...]` tokens; `Drover` authenticates directly via OIDC WIF or `DefaultAzureCredential`/`az` CLI inside the process. |
| **SSRF via malicious ARM redirects / LRO URLs** | `SentinelRestClient.EnsureAllowedEndpoint` validates scheme (`https`), host, and port on every LRO poll and pagination `nextLink` against the configured `ManagementEndpoint`. |
| **Azure DevOps `##vso[` log injection** | `AzureDevOpsReporter.EscapeVsoValue` and `EscapeVsoData` escape `%`, `\r`, `\n`, `[`, `]`, and `;` on all untrusted file paths and messages. |
| **KQL / Overlay / Shell command injection** | Sigma comments strip line breaks; Overlay watchlist aliases/columns are strictly validated and `queryAppend` is Kusto-parsed before merging; HTML report footer commands apply `QuotePosix` / `QuotePowerShell`. |
| **TLP:RED / AMBER intel exposure in CI artifacts** | `--redact-ti` computes TLP supremum across TLP 1.0 & 2.0 markings and redacts indicator values in both report tables and validation issue lists. |
| **Tampered plans or backup archives** | Signed plans hash `BundleName\|WorkspaceKey\|Plan` and reject offline-to-live replay; `BackupService.Open` verifies every file's SHA-256 digest against `backup.json` before restore begins. |
| **Accidental production blast** | Non-destructive defaults (`--prune` opt-in, `restore` skips existing, `rules delete` requires `--yes` + writes YAML backup first, `--skip-existing-enabled`, `--max-changes`, canary-first fleet rollout, RBAC preflight). |
| **Supply chain integrity** | GitHub Release workflow publishes self-contained binaries (`win-x64`, `osx-arm64`, `linux-x64`), CycloneDX SBOM (`drover.cdx.json`), `SHA256SUMS.txt`, and Sigstore build provenance attestations (`actions/attest-build-provenance@v2`). |

---

## 12. Verification, Formal Invariants & Testing Strategy

Drover employs a five-layer verification strategy enforced across `ubuntu-latest` and `windows-latest` in GitHub Actions (`.github/workflows/ci.yml`):

1. **Unit & Conformance Tests (`tests/Drover.Core.Tests`):** Cover loaders, Sigma/YARA converters, STIX/TAXII parsing, Kusto schema validation, reconciliation, Content Hub lifecycle, operations, health checks, discovery, and multi-workspace rollouts against `InMemorySentinelClient`.
2. **Shrinking Property-Based Tests & Formal Proofs (`PropertyTesting.cs`, `ImplicitInvariantPropertyTests.cs`, `HistoricalBugPropertyTests.cs`):** Documented in [docs/invariants-and-proofs.md](invariants-and-proofs.md), verifying **38 implicit invariants** and **11 formal proofs** (UUIDv5 layout, fast-verifier soundness, Base64 3-alignment containment, AST/ARM termination, signed-plan binding, partial-failure state conservation, TLP lattice order-independence, etc.).
3. **Differential Oracles (`KqlTablesOracle.cs`, `OverlayMergeOracle.cs`):** Cross-check `KqlDependencyExtractor` and `OverlayService` (merge idempotency, strip round-trip safety, comment/semicolon edge cases) against independent reference oracles across randomized inputs.
4. **Wire-Level API Contract Tests (`SentinelApiContractTests.cs`):** Exercise `SentinelRestClient` over real HTTP message handlers verifying exact ARM URLs, API versions, ETag read-merge-write payloads, retry/rate-limit headers, LRO polling, 401 refresh, and SSRF guards.
5. **Surface & Accessibility Suites:**
   - `tests/Drover.PowerShell.Tests/Drover.Tests.ps1` (Pester v5+ testing module import, cmdlet pipelines, `-WhatIf`, and session isolation).
   - CLI & `DroverSentinel@1` Node20 smoke tests in CI.
   - `tests/docs-a11y/docs-a11y.spec.mjs` (Playwright + axe-core WCAG 2.1 AA and responsive layout checks on the docs site).

---

## 13. Key Design Decisions & Trade-offs

| Decision | Rationale | Trade-off Accepted |
|---|---|---|
| **Single .NET 10 core shared by CLI & PowerShell** | Eliminates logic drift between PowerShell operators and CI/CD pipelines; gives compiled performance and native Kusto SDK access. | Requires .NET 10 SDK to build and PowerShell 7.6+ (`Core`), dropping Windows PowerShell 5.1. |
| **Append-only + SHA-256 fingerprint-guarded overlays** | Guarantees deterministic idempotency across deploys, upgrades, and `drift --absorb`; never silently corrupts updated vendor KQL. | Cannot inline-patch the middle of a vendor query without using `replaceQuery` + `whenQuerySha256`. |
| **Two-tier KQL verification (linear fast path + Kusto SDK)** | Achieves 60×+ throughput on simple detection packs while maintaining 100% soundness via fail-closed delegation to `KustoCode.ParseAndAnalyze`. | Adds an internal verifier grammar that must be differentially tested against Kusto SDK upgrades. |
| **Read-merge-write (`GET → merge → PUT`) with ETag** | Preserves Sentinel portal-only properties (`sentinelEntitiesMappings`, `alertDynamicProperties`) and prevents silent concurrent overwrites. | Adds one `GET` per rule upsert, mitigated by concurrent batching and sliding-window rate limiting. |
| **Lossless raw-ARM backups (ZIP + SHA-256 manifest)** | Ensures unmodelled Azure/Sentinel resource properties survive backup, restore, and cross-workspace migration intact. | Backup archives are raw JSON snapshots rather than human-edited YAML bundles (handled separately by `drover export`). |
| **Entra ID-only Blob storage & WIF OIDC pipelines** | Eliminates static storage keys, SAS tokens, and long-lived client secrets across backup and CI/CD flows. | Requires explicit Azure RBAC assignments (`Storage Blob Data Contributor/Reader`, Sentinel roles) up front—mitigated by `drover doctor` and `--check-rbac`. |
