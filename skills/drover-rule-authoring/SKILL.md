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
triggerOperator: gt                            # gt | lt | eq | ne (anything else silently becomes gt)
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

## Writing rules that also convert to Defender XDR custom detections

Check with `drover convert detection rule.yaml --to defender --json` and `drover detections advise rule.yaml --json`. To convert cleanly:

- Defender tables (`Device*`, `Email*`, `Identity*`, `CloudAppEvents`, ...): project `TimeGenerated` (becomes `Timestamp`), `ReportId`,
  and for `Device*` also `DeviceId`. After `summarize`, keep them with `(TimeGenerated, ReportId)=arg_max(TimeGenerated, ReportId)`.
- No workspace functions or ASIM parsers (`im*`, `ASim*`), no `workspace()`; inline the logic (DR-CONV-060/062 are errors).
- Avoid `triggerThreshold` and `suppressionEnabled` (no Defender equivalent; DR-CONV-050..052). Put count conditions in the query.
- `alertDetailsOverride` title/description: at most 3 `{{Column}}` placeholders each (DR-CONV-032). Severity/tactics from a column do not convert.
- Custom details: at most 20, keep values short (Defender drops all of them above 4 KB per alert).
- NRT: one table from the NRT list, no join/union/externaldata/functions; comments are stripped.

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
| DR-AR-007 / 008 / 011 / 012 | timing must be ISO-8601 or 15m/1h/1d, between 5m and 14d |
| DR-AR-013 | queryFrequency is larger than queryPeriod |
| DR-AR-009 / 010 | duplicate id / display name in the same import |
| DR-AR-014 | warning: unknown tactic name (see list above) - fix it, Sentinel may reject it |
| DR-AR-015..017 | too many entity mappings / unknown entityType / 1-3 fieldMappings |
| DR-AR-018 | more than 20 customDetails |
| DR-LD-001 | warning only - file skipped (e.g. retired placeholder with no query) |

With a workspace schema snapshot you can also catch unknown tables/columns offline:
`drover schema export schema.json` once, then `drover validate drover.yaml --schema schema.json`.

Then deploy with `drover import analytic-rules ./path/rule.yaml --enable` (see `drover-threat-response`).
