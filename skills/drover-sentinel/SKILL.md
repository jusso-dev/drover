---
name: drover-sentinel
description: Drive the Drover CLI to manage Microsoft Sentinel content - list, show, import, enable, disable, delete analytic rules; push or revoke threat-intel indicators; validate/plan/apply drover.yaml bundles; export a workspace. Use when the user mentions Drover, Microsoft Sentinel analytic rules, Sentinel detections, hunting queries, IOCs/threat intel in Sentinel, or a drover.yaml manifest. For live incident work load drover-threat-response; for writing a new rule load drover-rule-authoring.
---

# Drover Sentinel CLI

Drover (`drover`) manages Microsoft Sentinel content from files and from the command line.
This skill is the command reference. Two companion skills build on it:

- `drover-threat-response` - fast, safe response playbook (contain, detect, block IOCs, roll back).
- `drover-rule-authoring` - write a new analytic rule YAML that validates first time.

## Setup check (run once per session)

```bash
drover --version                      # expect "drover 0.x"
```

If `drover` is missing: build it from the repo with `pwsh ./build.ps1 -SkipTests`
(binary at `src/Drover.Cli/bin/Release/net10.0/drover`), or download the release asset
`drover-osx-arm64` / `drover-linux-x64` / `drover-win-x64.exe`.

### Workspace target

Every live command needs a workspace. Prefer env vars so you do not repeat flags:

```bash
export SENTINEL_SUBSCRIPTION_ID=<sub-guid>
export SENTINEL_RESOURCE_GROUP=<rg>
export SENTINEL_WORKSPACE_NAME=<log-analytics-workspace>
# Optional sovereign cloud: AzurePublic (default), AzureUSGovernment (USGov), AzureChina (China)
export SENTINEL_CLOUD=AzurePublic
```

Flags `--subscription --rg --workspace --cloud` override them. Ask the user for these values if unset;
never guess a workspace - a wrong target changes production detections.

### Auth

Drover uses, in order: `--token`/`AZURE_ACCESS_TOKEN`, Azure DevOps OIDC, `AZURE_CLIENT_ID`/`AZURE_TENANT_ID`/`AZURE_CLIENT_SECRET`
service principal, then the Azure CLI login (`az login`). If a command fails with
"Failed to acquire Azure access token", tell the user to run `az login` (do not run interactive logins yourself
unless asked). Required role: **Microsoft Sentinel Contributor** on the workspace (reader roles can list/show only).
Never print or echo tokens.

## Output and exit codes (for agents)

- An import stops with exit code 1, before it changes anything, when a path it is given, or the folder a pattern looks in, does not exist. A pattern that matches nothing only gets a warning.
- Add `--json` to `version`, `validate`, `plan`, `apply`, `import`, `export`, `schema export`, `hub`, `convert`, `rules`, `ti`, `exchange`, and operational commands for machine-readable output. Parse it; do not scrape the text table. Errors under `--json` emit a JSON error object on stdout (`{ "error": ..., "exitCode": ... }`).
- Run `drover help <command>` or `drover <command> --help` for exact per-command flags.
- Add `--dry-run` to preview any write. Always dry-run first, show the user the result, then run live.
- Add `--diff` to `plan` or `apply` to inspect field-level and unified KQL diffs (destructive `Replace`/`Delete` diffs are always printed).
- Exit codes: `0` ok, `1` failure (some item failed / bad args), `2` validation, parse, lint, health, or `--strict` conversion check failed, `3` RBAC preflight failed,
  `4` rule selector matched nothing or was ambiguous (nothing was changed), `5` drift found (`drover drift`), `6` destructive changes (`Delete`/`Replace`), or live rules that would be switched off (`--keep-enabled` leaves them on; ask before `--yes`), without `--yes` or `--plan-in` (defaulted safely to dry-run preview; nothing was written).
- Warnings go to stderr (`warning:` / `[DR-..]` codes); results go to stdout.

## Command reference

### Inspect live rules

```bash
drover rules list --json                                # every analytic rule: id, displayName, kind, severity, enabled, tactics
drover rules list --filter "brute force" --enabled-only # substring match; use * and ? for explicit wildcards
drover rules show "<id or exact display name>" --json   # full definition incl. KQL
```

### Change live rules (targeted)

Selectors are, in priority order: rule id (GUID) > exact display name (case-insensitive) > wildcard (`*`, `?`) on display name.
A selector that matches more than one rule is refused with exit 4 unless you add `--all-matches`.

```bash
drover rules disable "<selector>" [more selectors...] --dry-run --json
drover rules disable "<selector>" --json
drover rules enable  "<selector>" --json
drover rules delete  "<selector>" --dry-run --json
drover rules delete  "<selector>" --yes --json          # --yes is mandatory; backs up YAML first
```

`enable`, `disable` and `delete` act on every rule the selector matches. They do not take `--where-*`, `--filter` or
`--enabled-only`, and refuse them. To act on a filtered set, get the ids from `rules list` and pass those.

`delete` writes each rule to `./drover-backups/<UTC timestamp>/` (or `--backup-dir <dir>`) as re-importable YAML before
deleting. Restore with `drover import analytic-rules <backup-dir> --enable`. Sentinel can refuse the id of a
recently deleted rule for days (409 Conflict); if it does, give the YAML a new `id` and import it again. Only use `--no-backup` if the user asks.
Prefer `disable` over `delete` during an incident - it is instantly reversible and keeps rule history.

### Import / update rules, threat intel, watchlists, and Exchange block lists from files

```bash
drover import analytic-rules <file|folder|glob...> --dry-run
drover import analytic-rules ./rules/new-rule.yaml [--enable|--disable]
drover import defender-detections ./detections/defender-xdr/*.json --disable-rules --state pack.json --dry-run
drover import hunting-queries ./hunting/*.yaml
drover import threat-intel ./threat-intel/**/* --source "SecOps-CTI" --tlp TLP:AMBER [--redact-ti] --dry-run --json
drover import watchlists ./watchlists/**/* [--yes] --dry-run --json
drover import exchange-domains ./exchange/blocked-domains.* --tenant <tenant-id> --protect contoso.com --dry-run --json
```

Accepts native Sentinel YAML, ARM JSON, Content Hub `mainTemplate.json` for analytic rules; CSV, TXT, STIX JSON, MISP JSON for threat intel; CSV, JSON, or YAML descriptors (plus optional sibling `<name>.meta.yaml` sidecars, with alias and `itemsSearchKey` auto-inferred when omitted) for watchlists; and TXT, CSV, YAML, JSON, or STIX for Exchange Online blocked domains. Globs: `*.yaml`, `dir/*/x/*.yaml`, `**/*.yaml`
(quote them). Upsert is keyed by rule `id` - re-importing the same file updates the rule in place.
Retired placeholder rules in YAML (no `query`) are skipped with a `DR-LD-001` warning; in JSON a rule without a `query` is an error.
Only in a solution package does the CLI skip such a rule and prune no rules meanwhile; the PowerShell module stops there too.
JSON entries without a `query` that could be a rule or data, such as exported incidents with an ID and a `severity`, are left out, and deployed
rules are not pruned meanwhile. Validation runs before any write;
`--skip-validation` bypasses it (only if the user insists).

### Threat intel (IOCs)

```bash
drover ti add 198.51.100.7 "evil[.]example[.]com" <sha256> --confidence 90 --valid-days 30 --description "IR-1234 C2" --dry-run --json
drover ti add --file "threat-intel/**/*.csv" --source "IR-1234" --tlp TLP:AMBER --json
drover ti revoke 198.51.100.7 --reason "false positive" --json
drover import threat-intel ./threat-intel/**/* --state .drover-state.json --sync-revocations --dry-run --json
```

Defanged input (`hxxp`, `[.]`) is refanged. Supports IPv4/IPv6, CIDR, domains, URLs, MD5/SHA1/SHA256/SHA512, and email. Bare words are rejected unless `--allow-filenames`. STIX 2.1 validation runs before upload (exit 2 on errors; `--skip-validation` bypasses it only if requested).
`revoke` re-sends the same STIX id with `revoked: true`, so it revokes exactly what `add` created. `--sync-revocations` with `--state` automatically revokes indicators removed from tracked files.

### Exchange Online domain blocking (Tenant Allow/Block List)

```bash
drover exchange list-blocked --tenant <tenant-id> --json
drover exchange plan ./exchange/blocked-domains.* --tenant <tenant-id> --protect contoso.com --json
drover exchange block-domains ./exchange/blocked-domains.* --tenant <tenant-id> --notes "IR-1234" --protect contoso.com --dry-run --json
drover exchange block-domains ./exchange/blocked-domains.* --tenant <tenant-id> --state .drover-state.json --prune --dry-run --json
drover exchange unblock-domains evil.example.com --tenant <tenant-id> --dry-run --json
```

Targets Exchange Online Tenant Allow/Block List (`New/Get/Remove-TenantAllowBlockListItems` via Exchange Admin REST API, scope `https://outlook.office365.com/.default`). Accepts TXT (with `#` comments), CSV, YAML, JSON, or STIX bundles; defanged domains are refanged automatically. Uses `--tenant` / `EXCHANGE_TENANT_ID` / `AZURE_TENANT_ID`. Always pass `--protect` for corporate domains and `--dry-run` before live writes.

### Bundles (GitOps)

```bash
drover discover [dir] [--manifest drover.yaml] [--json]               # read-only scan for analytic YAML rule subfolders
drover discover [dir] --add [--manifest drover.yaml] [--dry-run] [--json]  # WRITES drover.yaml: adds uncovered rule subfolders
drover init [dir] [--discover] [--dry-run] [--json]                   # scaffold drover.yaml (auto-discovers existing rule subfolders)
drover validate drover.yaml [--json]
drover plan drover.yaml [--offline] [--diff] [--redact-ti] [--redact-kql] [--json]  # diff vs workspace (+ create ~ update ! replace - delete)
drover apply drover.yaml --dry-run [--diff] [--redact-ti] [--redact-kql] [--json]
drover apply drover.yaml [--prune] [--yes]             # Delete/Replace or switching off live rules defaults to dry-run (exit 6) unless --yes or --plan-in
drover export ./snapshot [--force] [--json]            # dump the live workspace to files + drover.yaml; stops if that drover.yaml was edited by hand (--force replaces it)
drover schema export ./schema.json [--json]            # export workspace table/column schema cache
```

### Defender XDR custom detections (CLI only)

Drover manages Microsoft Defender XDR custom detection rules through Microsoft Graph v1.0 (`/v1.0/security/rules/detectionRules`).
This is available in the `drover` CLI only; the PowerShell module skips `defenderDetections` with a warning and keeps tracked Defender detections safe from pruning.

**Permissions to ask a client for:**
- **Microsoft Sentinel** (if deploying Sentinel rules too): Azure RBAC **Microsoft Sentinel Contributor** on the workspace resource group.
- **Microsoft Defender XDR (Microsoft Graph)**:
  - Read-only (`plan`, `drift`, `backup create`, `--dry-run`): `CustomDetection.Read.All` (Application or Delegated, with admin consent).
  - Create, update, delete, undo, restore: `CustomDetection.ReadWrite.All` (Application or Delegated, with admin consent).
  - For delegated user sign-ins, the user also needs Defender XDR Unified RBAC **Detection tuning (Manage)** (or Entra role **Security Administrator**).
- Azure RBAC roles such as **Microsoft Sentinel Contributor** do not grant Graph `CustomDetection.*` permissions, and the Azure CLI's first-party app cannot be granted them. Use an Entra app registration / service principal (`AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_SECRET`), Azure DevOps OIDC, or a short-lived Graph token in `GRAPH_ACCESS_TOKEN` / `--graph-token`.
- A 401 or 403 permission error stops immediately with a permission diagnosis and never looks like an empty tenant.

**Manifest settings (`drover.yaml`):**

```yaml
defender:
  tenantId: 00000000-0000-0000-0000-000000000000  # or DEFENDER_TENANT_ID / AZURE_TENANT_ID / --tenant
  cloud: AzurePublic                               # AzurePublic | AzureUSGovernment | AzureUSGovernmentDoD | AzureChina
  disableRules: true                               # optional: import all Defender detections switched off (before --keep-enabled)
defenderDetections:
  - ./detections/defender-xdr/*.json
```

**Known Microsoft Defender XDR limits:**
- Up to **300** custom detection rules per tenant.
- Queries on Defender XDR tables support only `PT0S` (continuous), `PT1H`, `PT3H`, `PT12H`, or `P1D`.
- Up to **3** `{{Column}}` placeholders in alert title or description, and up to **20** `customDetails` entries.
- Microsoft Graph throttles bulk reads and writes (for example 10 list requests per minute per app); Drover retries HTTP 429 using `Retry-After`.
- Rules Defender turned off automatically (`autoDisabled`) are normalised to `disabled` on write.

### Import a rule pack (Sentinel and Defender), update it, undo it

Packs such as `sentinel-detections-au` have both Sentinel rules (180) and Defender XDR custom detections (85). Pass `--disable-rules` (or set `defender.disableRules: true`) so every rule arrives switched off until the SOC enables it.

```bash
export SENTINEL_SUBSCRIPTION_ID=<sub-guid>
export SENTINEL_RESOURCE_GROUP=<rg>
export SENTINEL_WORKSPACE_NAME=<log-analytics-workspace>
export DEFENDER_TENANT_ID=<tenant-guid>
# Auth: AZURE_CLIENT_ID / AZURE_TENANT_ID / AZURE_CLIENT_SECRET (or GRAPH_ACCESS_TOKEN for Graph)

# 1. Back up what the client has now (Sentinel and Defender in one verified zip)
drover backup create --out before.zip

# 2. Preview everything before writing (zero ARM or Graph writes)
drover apply drover.yaml --state pack.json --disable-rules --dry-run

# 3. Import (all Sentinel and Defender rules arrive switched off)
drover apply drover.yaml --state pack.json --disable-rules

# 4. Update later: update changed queries/settings and keep live SOC-enabled rules on
drover apply drover.yaml --state pack.json --disable-rules --keep-enabled

# 5. Undo: previews what would be deleted (exit 6); add --yes to delete only what pack.json tracks
printf 'name: undo\n' > undo.yaml
drover apply undo.yaml --state pack.json --prune
drover apply undo.yaml --state pack.json --prune --yes
```

- Always pass `--state`: undo deletes only the Sentinel and Defender rules that `pack.json` says Drover deployed, leaving the client's own rules untouched. Keep `pack.json` with the client's files.
- Without `--keep-enabled` or `--skip-existing-enabled`, an import that would switch off live Sentinel or Defender rules changes nothing and exits `6`, naming the affected rules.
  `--keep-enabled` updates their query and settings while leaving them enabled. `--skip-existing-enabled` leaves them untouched (no updates).
- Any Sentinel or Defender rule the service rejects (for example a missing table) is reported by name with the exact error; the remaining rules still deploy and the command exits `1`.
- Sentinel refuses the ID of a deleted rule for some time, so an undone pack may not import again for days. To pause a pack, disable
  its rules instead.
- Undo also deletes rules that were there before under the same ID. Bring those back with `drover restore before.zip --overwrite`.

`validate` and `plan` warn (`DR-LD-001`) about manifest settings Drover does not know and paths that match no files. Read
these before using `--prune`: Drover keeps deployed content of the affected type instead of treating it as removed, and plans
show it as "Kept". It does the same when it can only read part of the content: a folder that cannot be read, a link that leads nowhere,
JSON without a `query`, a Sigma or YARA file without a rule, a function among the hunting queries, or a watchlist description that is
damaged or whose data file is missing. An empty folder that exists does count as removed, except for watchlists and Exchange block lists. To retire a rule, delete its file: an
empty or comment-only rule in YAML stops the CLI, and in the PowerShell module it keeps everything of its type. Start a setting with `x-` if it is your own note.

`apply --plan-in <plan.json>` deploys a plan saved with `plan --plan-out`. It is refused, and nothing is deployed, when the files
or the live resources it would change are no longer what was reviewed. Make a new plan and have that reviewed. A plan that was only
partly applied can be used again.

### Several workspaces at once

`--targets-file <file.yaml>` (or a `targets` list in `drover.yaml`) plans or applies to **every** workspace listed:

```yaml
targets:
  - { name: test, subscriptionId: <id>, resourceGroupName: <rg>, workspaceName: <ws>, canary: true }
  - { name: prod, subscriptionId: <id>, resourceGroupName: <rg>, workspaceName: <ws> }
```

```bash
drover plan  drover.yaml --targets-file targets.yaml --diff [--json]
drover apply drover.yaml --targets-file targets.yaml [--canary <name>] [--max-changes <N>]  # canaries first; a failed canary stops the rest
```

- `--rg` and `--workspace` do not narrow the list and are refused. To deploy to one workspace, use a targets file that names only that one.
- `--plan-out` and `--plan-in` are refused: a reviewed plan belongs to one workspace.
- `--max-changes` applies to each workspace separately. Exchange blocked domains are not deployed in this mode.
- An empty targets file, an unknown key, a missing ID or a repeated workspace is an error, and nothing is deployed.
- `drift`, `adopt` and the PowerShell commands work on one workspace. When `drover.yaml` has a `targets` list, they use that workspace's own `overlays` from it, and `Import-DroverBundle` refuses a workspace that is not listed (`-ForceTarget` overrides).

### Content Hub and conversion

```bash
drover hub list --filter "Microsoft Entra" [--json]
drover hub install <content-id> --deploy-rules [--enable-rules] [--version <expected>] [--dry-run] [--json]  # only the current version is offered; --version stops if it is another one
                                                       # creates missing rules only; update existing ones with drover templates upgrade
drover convert sigma ./sigma --profile DefenderXDR --out ./converted [--strict] [--json]  # Sigma -> Sentinel YAML
drover convert yara  ./yara --out ./converted [--strict] [--json]
```

### Operations

```bash
drover drift drover.yaml [--diff] [--redact-kql] --unmanaged --json  # read-only; exit 5 = drift. items[].kind: Modified|Missing|Replaced|Unmanaged|TemplateUpdate
drover drift drover.yaml --absorb                       # WRITES repo files (not Sentinel): only the fields changed in the portal are edited in the YAML; comments, other keys and anything an overlay sets stay as they are. Show the git diff after. A query edit after the overlay's filter or inside a replaceQuery is NOT absorbed (other fields are): read each item's Detail and move that edit into the overlay.
drover rules health --json                              # flagged rules; --flag no-data|failing|noisy|... to filter, --all for everything
drover rules set --where-source contenthub --severity High --dry-run --json   # bulk patch; selectors and/or --where-* required; Blocked = Sentinel would refuse the result
drover templates outdated --json                        # Content Hub template upgrades; queryConflict=true means local query edits
drover templates upgrade --overlays overlays.yaml --dry-run --json
                                                       # action Blocked = template changed kind or is unreadable; read each item's note
drover coverage --json                                  # MITRE coverage of the live workspace (or pass drover.yaml)
drover lint --defender-portal --json                    # what breaks when moving to the Defender portal (exit 2 on errors)
drover backup create --out ./snap.zip [--dry-run]       # or --storage-account X --container Y [--keep 30]
drover backup verify ./snap.zip
drover restore ./snap.zip --dry-run --json              # never deletes; skips existing unless --overwrite
drover migrate --to-workspace <ws> [--to-rg <rg>] [--to-subscription <id>] --disable-rules --dry-run --json
```

### Content quality and data health (all read-only unless noted)

```bash
drover sources health --json                            # failing[] lists source+flag; exit 2 when a --fail-on flag is present, 1 when Usage could not be read
drover sources health --table <NewTable_CL> --json      # deep checks for a just-onboarded source
drover lint --upstream contenthub:* --json              # verdicts[].blocking = cannot run here; DR-UP-001 = table not ingested
drover doctor unified --json                            # findings[].fix says exactly what to change
drover doctor install <content-id> --json               # before 'drover hub install'
drover tables usage --table <T> --json                  # who reads T (rules, hunts, parsers, workbooks)
drover migrate-tables --json                            # retired tables / Data Collector API; --out <dir> writes one rewrite per query (files only); read each `detail` for columns left empty
drover backtest <rules|contenthub:<id>> --json          # alerts/day estimate; verdict ok|noisy|no-data|error
drover tuning show drover.yaml --json                   # overlays applied per rule, stale/unmatched overlays
drover tuning catalog list --json                       # community FP fixes; 'export <id> --out f.yaml [--force] [--dry-run] [--json]' WRITES a repo file (stops if it holds other content)
drover templates lock --out solutions.lock [--dry-run] [--json]  # WRITES a repo file
drover rules enable --from-solution <id> --profile baseline --dry-run --json   # WRITES Sentinel without --dry-run
drover adopt drover.yaml --dry-run --json               # WRITES repo files without --dry-run
drover promote <rule> --to-workspace <ws> --dry-run --json   # WRITES the target workspace without --dry-run; replaces a rule that is there, and `message` says which settings change
```

### Unified Defender Portal Cutover, FinOps, DCR Sandbox, Cross-Plane RBAC & Defender Posture (all read-only against tenants)

```bash
# 1. Sentinel-to-Defender cutover preflight & non-destructive auto-refactorer (writes proposed files to --out only)
drover cutover preflight [drover.yaml] [--tenant <id>] [--summary cutover.md] [--json]
drover cutover refactor  [drover.yaml] --out ./cutover-out [--dry-run] [--json]

# 2. Sentinel Data Lake FinOps & local ingestion-time DCR KQL simulator
drover finops analyze [--sample] [--days 30] [--region australiaeast] [--e5-users 500] [--commitment-gb 100] [--fetch-prices] [--summary finops.md] [--json]
drover dcr simulate --dcr ./dcr.json --sample ./events.jsonl [--manifest drover.yaml] [--gb-per-day 50] [--json]

# 3. Cross-plane RBAC debugger (Azure RBAC + Entra + Defender URBAC + GDAP + Lighthouse)
drover rbac explain <principal-id|upn|name> [--snapshot rbac.json] [--tenant <id>] [--summary rbac.md] [--json]
drover rbac urbac-check [--snapshot rbac.json] [--tenant <id>] [--summary urbac.md] [--json]
drover rbac personas [--role tier1|tier2|detection-engineer|hunter|mssp-readonly|ci-spn] [--json]

# 4. Unified Defender policy, exclusion & Automatic Attack Disruption control plane
drover defender exclusions audit [--input exclusions.json|dir] [--export ./exclusions-git] [--diff ./exclusions-git] [--dry-run] [--json]
drover defender disruption-check [--input posture.json] [--vip-file vips.txt] [--summary disruption.md] [--json]
```

A new log source is healthy when: not `stale`, no `latency`/`future-timestamps`, no `parse-failure` or `empty-columns` on columns
rules read, and `EnabledRules` is non-empty (or `AvailableTemplates` lists rules to enable). Report flags with the fix, do not
enable rules for the user without asking.

Before any `restore`, `migrate`, `rules set` or `templates upgrade` without `--dry-run`: take a backup, confirm the
target workspace with the user, and show the dry-run. `migrate` targets the `--to-*` workspace, not `SENTINEL_WORKSPACE_NAME`.

## Troubleshooting and recovery

- **Defender XDR 401/403:** Azure RBAC (`Microsoft Sentinel Contributor`) and the Azure CLI first-party app cannot call Graph `CustomDetection.*`. Use an Entra app registration with `CustomDetection.Read.All` (read) or `CustomDetection.ReadWrite.All` (write) plus admin consent; delegated users also need Defender XDR Unified RBAC **Detection tuning (Manage)**. On `plan`, `apply`, `import`, `drift`, and `restore`, a permission error fails with exit `1` and never treats the tenant as empty. On `backup create`, if every restorable collection fails (0 files backed up), Drover writes no backup file and exits `1`; if only some collections fail, it records `not backed up` warnings, so still check for zero `not backed up` warnings before proceeding with a deploy.
- **Exit code 6 on `apply`:** Either the plan contains deletions/replacements or disabled pack rules would switch off live enabled rules. Re-run with `--keep-enabled` (update and leave enabled), `--skip-existing-enabled` (leave untouched), `--plan-in <plan.json>`, or `--yes` (confirm).
- **Sentinel 409 Conflict after undo/delete:** Sentinel reserves a deleted rule's ID for a cooldown period. Disable rules instead of deleting to pause a pack, or assign a new `id` in the YAML.
- **HTTP 429 Too Many Requests:** Drover retries ARM and Graph requests automatically using `Retry-After`. Lower `--concurrency 2` on busy tenants.
- **Concurrent run blocked (`Another deployment is using the state file`):** Two runs targeted the same `--state` file at once. Wait for the first run to finish and retry; the `.lock` file clears automatically if a process exits or crashes.
- **Interrupted or partial deploy:** Succeeded items are saved into `--state` before exit and failed rules are named with their exact error. Fix the cause and re-run the same command to finish the remaining items.
- **Upgrading from v0.3.0:** Existing v0.3.0 state files upgrade cleanly in place and gain `defenderTenantKey` on the next deploy. Saved v0.3.0 signed plans (without `contentSha256`) are refused; regenerate them with `drover plan --plan-out`.
- **Secrets in errors:** Drover scrubs Bearer tokens, JWTs, Basic auth headers, OAuth secrets, and SAS signatures from API exception messages, logs, summaries, backup warnings, and PR failure comments.

## Safety rules

1. Confirm the workspace (`SENTINEL_WORKSPACE_NAME`) with the user before the first live write in a session.
2. Dry-run every write and show the user what will change; then run live.
3. Never `delete`, `apply --prune`, `restore --overwrite` or `templates upgrade --accept-template-query` without explicit user approval; prefer `disable`.
4. If a selector is ambiguous (exit 4), show the candidate list and ask - do not add `--all-matches` on your own
   unless the user asked to act on "all rules matching X".
5. Report what changed using the `--json` results (ids, actions, failures), and where backups were written.
