---
name: drover-rule-authoring
description: Write a Microsoft Sentinel analytic rule (Scheduled or NRT) as Drover/Sentinel YAML that passes Drover validation first time - required fields, ISO-8601 timing limits, MITRE tactics, entity mappings, and the validate loop. Use when creating or editing a Sentinel detection YAML file, converting a KQL query into a rule, or fixing DR-AR-* validation errors.
---

# Authoring Sentinel analytic rules for Drover

Drover reads the same YAML format as the Azure-Sentinel GitHub repo. Write one rule per file.

## Template

```yaml
id: 5f2c3a8e-1b7d-4c2e-9a41-0d6e8b2f7c19     # new random GUID per rule (uuidgen). Re-using an id UPDATES that rule.
name: Suspicious sign-in from IR-1234 C2 range # display name; <= 256 chars; unique in the workspace
description: |
  Detects successful sign-ins from infrastructure tied to incident IR-1234.
severity: High                                 # Informational | Low | Medium | High
kind: Scheduled                                # Scheduled | NRT
queryFrequency: 15m                            # Scheduled only. 5m..14d. Accepts 15m/1h/1d or PT15M/PT1H/P1D
queryPeriod: 1h                                # Scheduled only. 5m..14d, must be >= queryFrequency
triggerOperator: gt                            # gt | lt | eq | ne (invalid values fail DR-AR-006)
triggerThreshold: 0
suppressionEnabled: false
suppressionDuration: 5h
tactics:                                       # MITRE ATT&CK tactic names, no spaces
  - InitialAccess
  - CredentialAccess
relevantTechniques:
  - T1078
query: |
  SigninLogs
  | where ResultType == 0
  | where IPAddress has_any ("198.51.100.7", "198.51.100.8")
  | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
```

For `kind: NRT` drop `queryFrequency`, `queryPeriod`, `triggerOperator`, `triggerThreshold` (NRT runs every minute
over the last minute of ingested data).

To change the `kind` of a deployed rule, give it a **new `id`** as well. Sentinel cannot change a kind in place, and answers 409
Conflict when the id of a recently deleted rule is used again, sometimes for days. Drover refuses the change and leaves the live
rule running. With `--prune`, the old rule is removed once the new one is deployed. Update automation rules that name the old id.

## Rules of thumb

- **id**: always a fresh GUID for a new rule. Only reuse an id to intentionally overwrite an existing rule
  (get it from `drover rules show "<name>" --json`).
- **query**: valid KQL, <= 10,000 chars. Every column used in `entityMappings` must be output by the query
  (`project` / `extend` it). Avoid `search *` and unbounded `union *` - they are slow and get throttled.
- Don't add a `TimeGenerated` filter for the lookback; Sentinel applies `queryPeriod`. Explicit `ago()` filters are fine
  for "seen before" baselines.
- **tactics** (valid values): Reconnaissance, ResourceDevelopment, InitialAccess, Execution, Persistence,
  PrivilegeEscalation, DefenseEvasion, CredentialAccess, Discovery, LateralMovement, Collection,
  CommandAndControl, Exfiltration, Impact, ImpairProcessControl, InhibitResponseFunction, PreAttack.
- **entityMappings**: at most 10 mappings, 1-3 `fieldMappings` each. Common types/identifiers:
  `Account`(FullName, Name, UPNSuffix, AadUserId, Sid), `Host`(HostName, FullName, DnsDomain, AzureID),
  `IP`(Address), `URL`(Url), `DNS`(DomainName), `FileHash`(Algorithm, Value), `File`(Name, Directory),
  `Process`(ProcessId, CommandLine), `MailMessage`(Recipient, Sender, NetworkMessageId), `CloudApplication`(Name, AppId).
- **customDetails**: optional `Key: ColumnName` map, max 20.
- Severity for active-incident detections: High. For broad hunting-style rules: Medium/Low.

## Validate loop

```bash
drover import analytic-rules ./path/rule.yaml --dry-run
```

Fix every error, rerun until it prints `WouldUpsert`. Common codes:

| Code | Fix |
|---|---|
| DR-AR-001 / 002 | add `name`; shorten to <= 256 chars |
| DR-AR-003 | severity must be Informational/Low/Medium/High |
| DR-AR-004 | `query` missing (Scheduled/NRT need KQL) |
| DR-AR-005 | query over 10,000 chars - move lists to a watchlist or `externaldata` |
| DR-AR-006 | invalid `triggerOperator` (`GreaterThan`, `LessThan`, `Equal`, `NotEqual`) |
| DR-AR-007 / 008 / 011 / 012 | timing must be ISO-8601 or 15m/1h/1d, between 5m and 14d |
| DR-AR-013 | queryFrequency is larger than queryPeriod |
| DR-AR-009 / 010 | duplicate id / display name in the same import |
| DR-AR-014 | warning: unknown tactic name (see list above) - fix it, Sentinel may reject it |
| DR-AR-015..017 | too many entity mappings / unknown entityType / 1-3 fieldMappings |
| DR-AR-018 | more than 20 customDetails |
| DR-AR-019 | warning: MITRE ATT&CK technique/sub-technique format or tactic mismatch |
| DR-AR-020 / 021 | missing `productFilter` on MSIC rule (`020`), or unsupported rule `kind` (`021`) |
| DR-AR-022 / 023 | warning: `description` or `alertDetailsOverride` over length limit (`022`); `triggerThreshold` outside `0`..`10,000` (`023`) |
| DR-AR-024 / 025 | invalid `eventGroupingSettings.aggregationKind` (`024`), or missing `entityType`/`identifier`/`columnName` in `entityMappings` (`025`) |
| DR-AR-026 | invalid `suppressionDuration` (must be `PT5M`..`P1D` when suppression is enabled) |
| DR-AR-027..029 | unrecognised `fieldMapping` identifier (`027`), invalid `customDetails` key/column (`028`), or invalid `groupingConfiguration` (`lookbackDuration` `PT5M`..`P7D` / `matchingMethod`) (`029`) |
| DR-WL-001..009 | invalid watchlist alias or `defaultDuration`, missing/duplicate `itemsSearchKey`, blank search key rows, inconsistent columns, or >3.8 MB payload warning |
| DR-TI-001..008 | invalid STIX 2.1 `pattern` syntax, unsupported observable/property, bad hash length/hex, invalid IP/CIDR/URL/email/domain/MAC, confidence outside 0..100, or `valid_until <= valid_from` |
| DR-AU-001..008 | automation rule missing name/actions, out-of-range `order`, invalid `triggersOn`/`triggersWhen`, missing playbook `logicAppResourceId`, or invalid `conditions` (`propertyName`/`propertyValues`/`rawJson`, or a `Boolean`/`PropertyArray` condition in short form) |
| DR-AU-010 | two automation rules in the bundle have the same ID, so only one would stay deployed |
| DR-AU-009 | condition `conditionType`, `changeType` or `operator`, the list a `PropertyArrayChanged` condition names (`Alerts`, `Comments`, `Labels`, `Tactics`), or action `severity`, `status`, `classification` or `classificationReason`, is not a value Sentinel accepts |
| DR-HQ-004 | warning: two hunting queries in the bundle have the same name, and each one is deployed, or they have the same ID, and only one of them stays deployed. The copies in a solution package are left out when the files are there too |
| DR-HQ-001..003 | hunting query without a name (`001`) or query (`002`); warning: its `category` is not used, because Sentinel only shows hunting queries under `Hunting Queries` (`003`) |
| DR-CV-001 | warning: Sigma or YARA conversion warning (e.g. skipped binary hex, `wide`/`xor` modifier, clamped timeframe) |
| DR-LD-001 | warning only - file skipped (e.g. a retired placeholder in YAML with no query; a JSON rule without one is an error, DR-AR-004) |
| DR-LD-002 | misspelt setting: the message names the one that was probably meant. Other unknown settings at the top level are not reported |
| DR-LD-003 | warning: a name inside `alertDetailsOverride`, `incidentConfiguration` or `eventGroupingSettings` that Sentinel does not have, or a setting in the wrong place. It has no effect |
| DR-ID-001 | warning: the same content is live twice, under its current ID and under one an earlier PowerShell release gave it. Drover manages the current one; check the older copy and delete it yourself |

For bundle-level validation in CI or automation, run `drover validate drover.yaml --json` (exits `0` when valid, `2` on blocking errors or malformed YAML/JSON).
When converting Sigma or YARA rules, pass `--strict` to `drover convert sigma|yara` to fail with exit `2` if any fallback or unsupported-construct warnings occur.

With a workspace schema snapshot you can also catch unknown tables/columns offline:
`drover schema export schema.json` once, then `drover validate drover.yaml --schema schema.json`.
`Export-DroverSchema` writes the same file. `Test-DroverContent -SchemaPath` checks table names and wrong-case columns only, so use the CLI to catch unknown columns and type errors.

Then deploy with `drover import analytic-rules ./path/rule.yaml --enable` (see `drover-threat-response`).
