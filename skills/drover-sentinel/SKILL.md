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
```

Flags `--subscription --rg --workspace` override them. Ask the user for these values if unset;
never guess a workspace - a wrong target changes production detections.

### Auth

Drover uses, in order: `--token`/`AZURE_ACCESS_TOKEN`, Azure DevOps OIDC, `AZURE_CLIENT_ID`/`AZURE_TENANT_ID`/`AZURE_CLIENT_SECRET`
service principal, then the Azure CLI login (`az login`). If a command fails with
"Failed to acquire Azure access token", tell the user to run `az login` (do not run interactive logins yourself
unless asked). Required role: **Microsoft Sentinel Contributor** on the workspace (reader roles can list/show only).
Never print or echo tokens.

## Output and exit codes (for agents)

- Add `--json` to `rules` and `ti` commands for machine-readable output. Parse it; do not scrape the text table.
- Add `--dry-run` to preview any write. Always dry-run first, show the user the result, then run live.
- Exit codes: `0` ok, `1` failure (some item failed / bad args), `2` validation, lint or health check failed, `3` RBAC preflight failed,
  `4` rule selector matched nothing or was ambiguous (nothing was changed), `5` drift found (`drover drift`).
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

`delete` writes each rule to `./drover-backups/<UTC timestamp>/` (or `--backup-dir <dir>`) as re-importable YAML before
deleting. Restore with `drover import analytic-rules <backup-dir> --enable`. Only use `--no-backup` if the user asks.
Prefer `disable` over `delete` during an incident - it is instantly reversible and keeps rule history.

### Import / update rules from files

```bash
drover import analytic-rules <file|folder|glob...> --dry-run
drover import analytic-rules ./rules/new-rule.yaml [--enable|--disable]
drover import hunting-queries ./hunting/*.yaml
```

Accepts native Sentinel YAML, ARM JSON, Content Hub `mainTemplate.json`. Globs: `*.yaml`, `dir/*/x/*.yaml`, `**/*.yaml`
(quote them). Upsert is keyed by rule `id` - re-importing the same file updates the rule in place.
Retired placeholder files (no `query`) are skipped with a `DR-LD-001` warning. Validation runs before any write;
`--skip-validation` bypasses it (only if the user insists).

### Threat intel (IOCs)

```bash
drover ti add 198.51.100.7 "evil[.]example[.]com" <sha256> --confidence 90 --valid-days 30 --description "IR-1234 C2" --dry-run --json
drover ti add --file iocs.txt --source "IR-1234" --tlp TLP:AMBER --json
drover ti revoke 198.51.100.7 --reason "false positive" --json
```

Defanged input (`hxxp`, `[.]`) is refanged. Bare words are rejected unless `--allow-filenames`.
`revoke` re-sends the same STIX id with `revoked: true`, so it revokes exactly what `add` created.

### Bundles (GitOps)

```bash
drover discover [dir] [--manifest drover.yaml] [--json]               # read-only scan for analytic YAML rule subfolders
drover discover [dir] --add [--manifest drover.yaml] [--dry-run] [--json]  # WRITES drover.yaml: adds uncovered rule subfolders
drover init [dir] [--discover] [--dry-run] [--json]                   # scaffold drover.yaml (auto-discovers existing rule subfolders)
drover validate drover.yaml
drover plan drover.yaml [--offline]        # diff vs workspace (+ create ~ update - delete)
drover apply drover.yaml --dry-run
drover apply drover.yaml [--prune]         # --prune deletes managed content removed from the repo - confirm first
drover export ./snapshot                   # dump the live workspace to files + drover.yaml
```

### Content Hub and conversion

```bash
drover hub list --filter "Microsoft Entra"
drover hub install <content-id> --deploy-rules [--enable-rules]
drover convert sigma ./sigma --profile DefenderXDR --out ./converted     # Sigma -> Sentinel YAML
drover convert yara  ./yara --out ./converted
```

### Operations

```bash
drover drift drover.yaml --unmanaged --json             # read-only; exit 5 = drift. items[].kind: Modified|Missing|Replaced|Unmanaged|TemplateUpdate
drover drift drover.yaml --absorb                       # WRITES repo files (not Sentinel): live rule -> its YAML (overlay filters stripped, so Git keeps the vendor query). Show the git diff after. A query edit after the overlay's filter or inside a replaceQuery is NOT absorbed (other fields are): read each item's Detail and move that edit into the overlay.
drover rules health --json                              # flagged rules; --flag no-data|failing|noisy|... to filter, --all for everything
drover rules set --where-source contenthub --severity High --dry-run --json   # bulk patch; selectors and/or --where-* required
drover templates outdated --json                        # Content Hub template upgrades; queryConflict=true means local query edits
drover templates upgrade --overlays overlays.yaml --dry-run --json
drover coverage --json                                  # MITRE coverage of the live workspace (or pass drover.yaml)
drover lint --defender-portal --json                    # what breaks when moving to the Defender portal (exit 2 on errors)
drover backup create --out ./snap.zip                   # or --storage-account X --container Y [--keep 30]
drover backup verify ./snap.zip
drover restore ./snap.zip --dry-run --json              # never deletes; skips existing unless --overwrite
drover migrate --to-workspace <ws> [--to-rg <rg>] [--to-subscription <id>] --disable-rules --dry-run --json
```

### Content quality and data health (all read-only unless noted)

```bash
drover sources health --json                            # failing[] lists source+flag; exit 2 when a --fail-on flag is present
drover sources health --table <NewTable_CL> --json      # deep checks for a just-onboarded source
drover lint --upstream contenthub:* --json              # verdicts[].blocking = cannot run here; DR-UP-001 = table not ingested
drover doctor unified --json                            # findings[].fix says exactly what to change
drover doctor install <content-id> --json               # before 'drover hub install'
drover doctor cutover [drover.yaml] --json              # Defender-portal cutover audit; findings ranked by priority (1 = fix first)
drover doctor cutover --targets-file t.yaml --playbook-rg rg-pb --summary cut.md --sarif cut.sarif --fail-on error
                                                        # many workspaces + their Logic Apps; exit 2 at/above --fail-on
drover doctor cutover drover.yaml --patch-dir ./cutover-patches   # WRITES repo-ready YAML fixes to that folder only (never Sentinel)
drover fleet discover --out targets.yaml               # WRITES a local targets file; lists Sentinel workspaces incl. Lighthouse-delegated
drover fleet report [drover.yaml] --targets-file targets.yaml --html fleet.html --out-json fleet.json --json
                                                        # many workspaces: drift, rule/ingestion health, cutover, version skew, cost; exit 2 if any critical
drover tables usage --table <T> --json                  # who reads T (rules, hunts, parsers, workbooks)
drover migrate-tables --json                            # retired tables / Data Collector API; --out <dir> writes rewrites (files only)
drover backtest <rules|contenthub:<id>> --json          # alerts/day estimate; verdict ok|noisy|no-data|error
drover tuning show drover.yaml --json                   # overlays applied per rule, stale/unmatched overlays
drover tuning catalog list --json                       # community FP fixes; 'export <id> --out f.yaml' WRITES a repo file
drover templates lock --out solutions.lock              # WRITES a repo file
drover rules enable --from-solution <id> --profile baseline --dry-run --json   # WRITES Sentinel without --dry-run
drover adopt drover.yaml --dry-run --json               # WRITES repo files without --dry-run
drover promote <rule> --to-workspace <ws> --dry-run --json   # WRITES the target workspace without --dry-run
```

Cutover audit codes: DR-DEF-0xx (static rule/automation lint, also in `lint --defender-portal`), DR-DOC-0xx (playbook wiring),
DR-CUT-010 title conditions, 050-055 playbooks (050 = MDE/XDR Advanced Hunting API, dead 1 Feb 2027), 060/061 incidents that will not
sync / lose Description, 070 correlation (#DONT_CORR#), 080-082 connectors and Defender table cost, 090 workspace manager, 100-102 RBAC.
Report P1/P2 first with their `fix`. Patches only change files in `--patch-dir`; review them, copy into the repo, then plan/apply.
`--no-graph` skips Entra group checks when the identity has no Graph permission. Results are unverified against a live tenant.

### Silent ingestion and table value (read-only; `--out` / `--snapshot` / `--csv` only write local files)

```bash
drover sources watchdog --init expected-sources.yaml    # WRITES a starter config (table, computer, filter, maxSilenceMinutes, severity, owner)
drover sources watchdog --config expected-sources.yaml --json            # findings[] DR-ING-0xx with priority/fix/docUrl; sources[] status
drover sources watchdog --config es.yaml --snapshot schema.json --json   # first run writes the snapshot, later runs report column drift
drover sources watchdog --config es.yaml --out ./watchdog                # WRITES one analytic rule + workbook; deploy via plan/apply
drover sources watchdog --offline --config es.yaml --out ./watchdog      # same, without a workspace (config sources only)
drover sources watchdog --sarif f.sarif --summary s.md --fail-on warning # exit 2 at/above --fail-on (default error)
drover tables ledger --prices prices.yaml --json        # GB/day, cost, readers, recommendation, detectionsYouWouldLose per table
drover tables prices --out prices.yaml                  # WRITES a price template; built-in prices are placeholders
```

Watchdog codes: 001 silent, 002 no data, 003 agent heartbeating but table silent (collection broken), 004 agent down,
005 non-Analytics table watched via Usage, 010 DCR without associations, 011 DCR region != workspace, 012 DCR table without data,
013 Operation warnings/errors, 014 DCRLogErrors, 015 DCR transformation errors, 016 WEF in WindowsEvent while rules read
SecurityEvent, 017 the reverse, 019 DCR error logs not collected, 020/021/022 column removed / retyped / table removed since the
snapshot, 030/031 enabled rule on a missing/empty table, 032/033 other content on a missing/empty table. Unknown evidence never
becomes a finding (it is a `notes` entry). Never move a table's plan for the user: report `detectionsYouWouldLose` and ask.

### Defender XDR custom detections (docs/defender-detections.md)

```bash
drover convert detection <path> --to defender|sentinel --out <dir> --json   # offline; WRITES files only with --out; exit 2 if any rule has errors
drover detections advise <drover.yaml|path> [--from-workspace] --json      # recommendation per rule: Defender | Sentinel | Either, reasons[] with DR-ADV codes
drover detections list --json                                               # read-only Graph (CustomDetection.Read.All)
drover detections export <dir>                                              # read-only Graph; WRITES local files
drover detections publish <path> --json                                     # dry-run: results[].method/url/payload are the exact Graph calls
drover detections publish <path> --apply                                    # WRITES Defender XDR (CustomDetection.ReadWrite.All)
```

Graph needs a Graph-audience token: an Entra identity (az login, managed identity, workload identity) or `--graph-token` /
`DROVER_GRAPH_TOKEN`. `--token` / `AZURE_ACCESS_TOKEN` (ARM) is rejected for these commands. Read `warnings[]` (`code`, `severity`,
`message`) after every conversion and report Warning/Error ones to the user. Do not add `--apply` or `--allow-errors` without the
user asking; show the dry-run payload first. Results are not validated against a live tenant yet.

A new log source is healthy when: not `stale`, no `latency`/`future-timestamps`, no `parse-failure` or `empty-columns` on columns
rules read, and `EnabledRules` is non-empty (or `AvailableTemplates` lists rules to enable). Report flags with the fix, do not
enable rules for the user without asking.

Before any `restore`, `migrate`, `rules set` or `templates upgrade` without `--dry-run`: take a backup, confirm the
target workspace with the user, and show the dry-run. `migrate` targets the `--to-*` workspace, not `SENTINEL_WORKSPACE_NAME`.

## Safety rules

1. Confirm the workspace (`SENTINEL_WORKSPACE_NAME`) with the user before the first live write in a session.
2. Dry-run every write and show the user what will change; then run live.
3. Never `delete`, `apply --prune`, `restore --overwrite` or `templates upgrade --accept-template-query` without explicit user approval; prefer `disable`.
4. If a selector is ambiguous (exit 4), show the candidate list and ask - do not add `--all-matches` on your own
   unless the user asked to act on "all rules matching X".
5. Report what changed using the `--json` results (ids, actions, failures), and where backups were written.
