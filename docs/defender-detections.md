# Sentinel analytics rules and Defender XDR custom detections

> **Status: live-tenant validation pending.** Everything here is built from Microsoft's published documentation (fetched
> 2026-12-06) and tested against recorded Graph responses and in-memory fakes. Nothing has been run against a real Defender XDR
> tenant yet. Items marked *unverified* below are best guesses; check them before you rely on them.

Drover converts detection rules both ways between:

- **Microsoft Sentinel analytics rules** (Scheduled and NRT), in drover YAML or ARM JSON, and
- **Microsoft Defender XDR custom detection rules**, as Microsoft Graph v1.0 `security/rules/detectionRules` objects.

It also advises, per rule, which platform a detection belongs on.

Every lossy or risky step adds a coded warning (`DR-CONV-0xx`). Warnings are printed, included in `--json` output, and written into
converted files (`@drover.warnings` in Defender JSON, `warnings:` in Sentinel YAML).

## Commands

```text
drover convert detection <path> --to defender|sentinel [--out <dir>] [--no-threshold-rewrite] [--no-sidecar] [--json]
drover detections list    [--json] [--out <dir>]                     (read-only, Graph)
drover detections export  <out-dir>                                  (read-only, Graph; one JSON file per rule)
drover detections publish <path> [--apply] [--allow-errors] [--json] (dry-run unless --apply)
drover detections advise  <path|drover.yaml> [--from-workspace] [--json] [--summary <file.md>] [--csv <file.csv>]
```

- `<path>` is a file, folder or glob. Sentinel input: `.yaml`/`.yml`/`.json` analytic rules (drover YAML, ARM templates, ARM
  resource JSON). Defender input: Graph JSON (a single rule, an array, or a `{"value": [...]}` list response).
- `convert detection` is offline. Without `--out` it prints the converted rules.
- `detections list|export|publish` and `advise --from-workspace` need workspace options (`--subscription --rg --workspace`, or
  `drover.yaml`) and a Microsoft Graph token: an Entra identity (az login, managed identity, workload identity, Azure DevOps OIDC) or
  `--graph-token` / `DROVER_GRAPH_TOKEN`. `--token` / `AZURE_ACCESS_TOKEN` are ARM tokens; the Graph commands refuse them instead of
  sending them to Graph.
- Graph permissions: `CustomDetection.Read.All` to list/export, `CustomDetection.ReadWrite.All` to publish.

PowerShell: `ConvertTo-DroverDefenderDetection`, `ConvertFrom-DroverDefenderDetection`, `Get-DroverDefenderDetection`,
`Publish-DroverDefenderDetection` (supports `-WhatIf`, writes only with `-Apply`), `Get-DroverDetectionAdvice`.

### Publishing safely

`drover detections publish` converts the rules, lists existing custom detections, and prints for every rule the exact Graph call it
would make (`POST v1.0/security/rules/detectionRules` for new ids, `PATCH .../{id}` for existing ids) and the JSON body. It writes
nothing unless you pass `--apply`. Rules whose conversion has errors (for example a query that calls a workspace parser) are blocked
unless you also pass `--allow-errors`. The drover-only fields `@drover.warnings` and `@drover.sidecar` are never sent.

The custom detection `id` is the analytic rule's GUID, so publishing the same rule twice updates it instead of creating a duplicate.

## What converts, and how

| Area | Sentinel analytics rule | Defender custom detection (Graph v1.0) | Notes |
|---|---|---|---|
| Identity | `id` (GUID) | `id` (client-provided) | Defender ids that are not GUIDs become a deterministic GUID; the original is kept in `metadata.defenderDetectionId`. |
| Name / description | `displayName`, `description` | `displayName`, `description` | Kept. |
| Enabled | `enabled` | `status` `enabled`/`disabled` | `autoDisabled` converts to disabled (DR-CONV-075). |
| Severity | Informational/Low/Medium/High | `informational`/`low`/`medium`/`high` | 1:1. Unknown values default to Medium (DR-CONV-034). |
| Query | `query` | `queryCondition.queryText` | `TimeGenerated` <-> `Timestamp` when every table is a Defender XDR table (DR-CONV-007). Mixed queries are left alone (DR-CONV-008). IdentityInfo columns are renamed (DR-CONV-064/065/066). |
| Schedule | `queryFrequency`, `queryPeriod`, kind NRT | `schedule.frequency` | See [Schedules](#schedules). |
| Trigger | `triggerOperator`, `triggerThreshold` | none | Rewritten into the query, or warned (DR-CONV-050/051). |
| Suppression | `suppressionEnabled`, `suppressionDuration` | none | DR-CONV-052. Custom detections only de-duplicate identical events. |
| Event grouping | SingleAlert / AlertPerResult | per result row, max 150 alerts per run | DR-CONV-053 / DR-CONV-077. |
| Incident settings | `incidentConfiguration` | alert grouping (portal preview, not in Graph v1.0) | DR-CONV-054/055/056. |
| Dynamic title/description | `alertDetailsOverride` `{{Column}}` | `alertTemplate.title`/`description` `{{Column}}` | Max 3 columns per field in Defender (DR-CONV-032). Severity/tactics from a column have no equivalent (DR-CONV-033). |
| MITRE | `tactics`, `techniques`, `subTechniques` | `tactics: [{tactic, techniques: [{technique, subTechniques}]}]` | Techniques are nested under a matching tactic (DR-CONV-040). Invalid ids are dropped (DR-CONV-041). |
| Entities | `entityMappings` (type + identifiers) | `entityMappings` collections (`accounts`, `hosts`, `ips`, ...) | See [Entity mapping](#entity-mapping). |
| Custom details | `customDetails` | `alertTemplate.customDetails` | Defender: 20 pairs, 4 KB combined per alert or the whole set is dropped (DR-CONV-030/031). |
| Response actions | automation rules + playbooks | `automatedActions` | Dropped going to Sentinel (DR-CONV-070). |
| Device scope | none | `organizationalScope.deviceGroups` | Dropped going to Sentinel (DR-CONV-071). |
| Recommended actions | none | `alertTemplate.recommendedActions` | Kept in `metadata.defenderRecommendedActions` (DR-CONV-072). |
| Correlation | `#DONT_CORR#` / `#INC_CORR#` description prefix | per-rule correlation setting (preview, not in Graph v1.0) | DR-CONV-057. The prefix is kept in the text. |

### Round trips (the sidecar)

Sentinel -> Defender conversion writes an `@drover.sidecar` object into the Defender JSON with the Sentinel-only settings (trigger,
suppression, event grouping, incident configuration, alert-details-override columns) and the original query, schedule, entities,
custom details and MITRE lists. Converting that file back to Sentinel restores them (DR-CONV-090). Areas that also exist in Defender
are restored only if the Defender value is unchanged since conversion (a hash check); if you edited the query, entities, custom details,
MITRE or schedule in the Defender file, the edited Defender value is converted instead (DR-CONV-091). Use `--no-sidecar` to omit it.

### Schedules

Defender XDR data (any `Device*`, `Email*`, `Identity*`, `CloudAppEvents`, `AlertEvidence`, ... table) has fixed schedules:

| Frequency | Lookback |
|---|---|
| every 1 hour | 4 hours |
| every 3 hours | 12 hours |
| every 12 hours | 48 hours |
| every 24 hours | 30 days |
| Continuous (NRT) | n/a |

Drover picks the smallest supported frequency at or above the analytics rule's `queryFrequency` (DR-CONV-002) and warns when the
analytics rule's `queryPeriod` is longer than that frequency's lookback (DR-CONV-003).

Rules on Sentinel-only data can use a custom frequency from 5 minutes to 14 days. Graph v1.0 `ruleSchedule` only documents
`frequency`, so a `queryPeriod` that differs from the frequency must be set in the portal (DR-CONV-003). Sentinel-only lookback limits:
frequency more often than 1 hour -> lookback under 48 hours; frequency over 1 day -> up to 14 days; 1 day or less -> up to 30 days.

Custom detections evaluate `ingestion_time()` over the lookback; a `Timestamp`/`TimeGenerated` filter only narrows it further
(DR-CONV-006).

Going to Sentinel, `queryFrequency`/`queryPeriod` are clamped to Sentinel's 5 minutes - 14 days (DR-CONV-076, DR-CONV-003).

### NRT

An NRT analytics rule becomes a Continuous (NRT) custom detection only when the query reads exactly one table from the NRT list, has no
join/lookup/union/externaldata, calls no functions, and uses only supported operators (`where`, `extend`, `project`, `project-away`,
`project-rename`, `parse`, `parse-kv`, `print`, and `summarize`). Comments are removed (Continuous rules cannot contain comments).
Otherwise it becomes an hourly rule (DR-CONV-004).

Microsoft's documentation conflicts on NRT with Sentinel data: the custom detection article lists Sentinel tables (SigninLogs,
SecurityEvent, AuditLogs, ...) as NRT-capable, but the advanced hunting "Known issues" section says NRT is not available for detections
that include Sentinel data. Drover converts and emits DR-CONV-005 citing both pages.

### Required columns

For custom detections on Defender data, Microsoft recommends the query return:

- `Timestamp` or `TimeGenerated` (alert time) - DR-CONV-010,
- for Defender for Endpoint (`Device*`) tables, `DeviceId` and `ReportId` - DR-CONV-011/012,
- for other Defender tables, `Timestamp` and `ReportId` from the same event - DR-CONV-012,
- a strong identifier for an impacted asset (`DeviceId`, `DeviceName`, `RemoteDeviceName`, `RecipientEmailAddress`, `SenderFromAddress`,
  `SenderMailFromAddress`, `SenderObjectId`, `RecipientObjectId`, `AccountObjectId`, `AccountSid`, `AccountUpn`,
  `InitiatingProcessAccountSid`, `InitiatingProcessAccountUpn`) - DR-CONV-015,
- `SentinelScope_CF` if Sentinel scoping is configured - DR-CONV-014.

Drover tracks output columns through `project`, `project-away`, `project-keep`, `project-rename`, `extend`, `summarize` (including
`(Timestamp, ReportId)=arg_max(Timestamp, ReportId)` and `arg_max(x, *)`), `distinct`, `count`, `join`, `lookup` and `let`s. It warns only
when it can show a column is missing; when it cannot tell (`evaluate`, `mv-apply`, ...), it says so (DR-CONV-013).

### Entity mapping

| Sentinel entity.identifier | Graph collection.property |
|---|---|
| Account.Name / NTDomain / DnsDomain / UPNSuffix / Sid / AadUserId | accounts.nameColumn / ntDomainColumn / dnsDomainColumn / upnSuffixColumn / sidColumn / aadUserIdColumn |
| Account.FullName | accounts.upnColumn (closest, DR-CONV-022) |
| Host.HostName / DnsDomain / NTDomain / NetBiosName | hosts.nameColumn / dnsDomainColumn / ntDomainColumn / netBiosNameColumn |
| Host.FullName | hosts.nameColumn (closest) |
| IP.Address / AddressScope | ips.addressColumn / scopeColumn |
| URL.Url | urls.addressColumn |
| File.Name | files.nameColumn |
| FileHash.Value (SHA1/SHA256 column) | files.sha1Column / sha256Column; Algorithm is implied |
| AzureResource.ResourceId | azureResources.resourceIdColumn |
| CloudApplication.AppId / Name | cloudApplications.appIdColumn / nameColumn |
| DNS.DomainName | dns.domainNameColumn |
| RegistryKey.Key, RegistryValue.Name | registryValues.keyColumn, valueNameColumn |
| Mailbox.MailboxPrimaryAddress | mailboxes.primaryAddressColumn |
| MailCluster.Query / Source | mailClusters.queryColumn / sourceColumn |
| MailMessage.NetworkMessageId / Recipient / Sender / Subject | mailMessages.networkMessageIdColumn / recipientColumn / senderColumn / subjectColumn |
| SecurityGroup.DistinguishedName / SID / ObjectGuid | securityGroups.distinguishedNameColumn / sidColumn / objectIdColumn |

Not mapped (DR-CONV-020/021): Malware, Process identifiers (Graph `processes` only has hash columns; they map to FileHash going
back), IoTDevice, SubmissionMail, Account PUID/ObjectGuid/AadTenantId, Graph `amazonResources`, `googleCloudResources` and
`oAuthApplications` (Sentinel has no entity type for them), Graph `hosts.deviceIdColumn`. Limits: Defender 4 identifiers per entity,
Sentinel 3 identifiers per entity and 10 mappings per rule (DR-CONV-023).

### Data sources

- Sentinel workspace functions and parsers (including ASIM `im*`/`ASim*`) are not supported in custom detections (DR-CONV-060, error).
- `workspace()`/`app()`/`cluster()`/`database()` cross-resource queries do not run in advanced hunting (DR-CONV-062, error).
- Basic, Auxiliary and data lake tables cannot back a detection on either platform (DR-CONV-063, error; needs `--from-workspace` or a
  live table list).
- Watchlists via `_GetWatchlist()` in a custom detection are unverified (DR-CONV-061).
- Going to Sentinel: Defender tables must be streamed to the workspace by the Defender XDR connector (DR-CONV-073); advanced-hunting-only
  tables (`DeviceTvm*`, `ExposureGraph*`, ...) and functions (`FileProfile`, `DeviceFromIP`, `AssignedIPAddresses`, `SeenBy`) are
  errors (DR-CONV-074).

### IdentityInfo

The Log Analytics and unified advanced hunting `IdentityInfo` tables differ
([comparison](https://learn.microsoft.com/azure/sentinel/ueba-reference#identityinfo-table)). Drover renames:

| Log Analytics | Advanced hunting (unified) |
|---|---|
| AccountCloudSID | CloudSid |
| AccountCreationTime | CreatedDateTime |
| AccountSID | OnPremSid |
| AccountTenantId | TenantId |
| AccountUPN | AccountUpn |
| AdditionalMailAddresses | OtherMailAddresses |
| MailAddress | EmailAddress |
| OnPremisesAccountObjectId | OnPremObjectId |
| OnPremisesDistinguishedName | DistinguishedName |
| RiskState | RiskStatus |
| SAMAccountName | AccountName |
| SourceSystem | IdentityEnvironment |
| StreetAddress | Address |
| Type | IdentityType |
| UserType | TenantMembershipType |

Columns that only exist in Log Analytics (`UserState`, `UserStateChangedOn`, and the "disregard" list) raise DR-CONV-065. Going back,
`AccountName` and `TenantId` are not renamed because both names exist in Log Analytics with a different meaning. Generic names
(`Type`, `RiskState`, `MailAddress`, ...) are only renamed when IdentityInfo is the only table in the query.

## Advisor

`drover detections advise` recommends, per rule, **Defender custom detection**, **Sentinel analytics rule**, or **Either**, with reasons:

- Sentinel only (blocking): non-Scheduled/NRT kinds (DR-ADV-001), workspace functions/parsers (DR-ADV-010), cross-workspace queries
  (DR-ADV-012), non-Analytics tables (DR-ADV-015), or any conversion error.
- Favours Sentinel: watchlists (DR-ADV-011), suppression (DR-ADV-013), lookback on Defender data longer than the matching fixed
  lookback (DR-ADV-014), trigger thresholds, alert-only rules, reopen-closed-incident, severity/tactics from a column (DR-ADV-016).
- Favours Defender: only Defender XDR tables - runs without ingesting them and can take response actions (DR-ADV-020); Continuous
  (NRT) eligible (DR-ADV-021).
- Either: mixed Defender + Sentinel tables - a custom detection can query both without ingesting the XDR data (DR-ADV-022);
  Sentinel-only data (DR-ADV-023).
- DR-ADV-030 lists the warning codes a conversion would raise.

`--from-workspace` reads the live analytics rules, table plans and workspace functions instead of (or, with a path, in addition to) a
repo. Output: table (default), `--json`, `--summary <file.md>`, `--csv <file.csv>`.

## Warning codes

| Code | Meaning |
|---|---|
| `DR-CONV-001` | Rule kind cannot be converted (only Scheduled and NRT analytics rules map to custom detections). |
| `DR-CONV-002` | Frequency changed to a value the target supports. |
| `DR-CONV-003` | Lookback (queryPeriod) cannot be expressed exactly in the target. |
| `DR-CONV-004` | NRT requested but the query is not eligible for Continuous (NRT); converted to a scheduled rule. |
| `DR-CONV-005` | NRT with Microsoft Sentinel data: Microsoft docs conflict on support. |
| `DR-CONV-006` | Query filters on Timestamp/TimeGenerated; custom detections prefilter by ingestion_time() over the lookback. |
| `DR-CONV-007` | TimeGenerated renamed to Timestamp for Defender XDR tables. |
| `DR-CONV-008` | Query mixes Defender XDR and Sentinel tables. |
| `DR-CONV-010` | Timestamp/TimeGenerated not shown to be in the query output. |
| `DR-CONV-011` | DeviceId not shown to be in the output of a Defender for Endpoint (Device*) query. |
| `DR-CONV-012` | ReportId not shown to be in the output of a Defender XDR query. |
| `DR-CONV-013` | Query output columns could not be determined statically. |
| `DR-CONV-014` | Sentinel scoping: project SentinelScope_CF so scoped analysts can see the alerts. |
| `DR-CONV-015` | No impacted-asset strong identifier column in the output. |
| `DR-CONV-020` | Entity type has no equivalent in the target; mapping dropped. |
| `DR-CONV-021` | Entity identifier has no equivalent in the target; identifier dropped. |
| `DR-CONV-022` | Entity identifier mapped to the closest equivalent. |
| `DR-CONV-023` | Target entity limits exceeded; extra identifiers or mappings dropped. |
| `DR-CONV-030` | Custom details exceed the target limit; extra pairs dropped. |
| `DR-CONV-031` | Custom details over 4 KB per alert are dropped entirely by Defender XDR. |
| `DR-CONV-032` | Dynamic title/description references more than 3 columns. |
| `DR-CONV-033` | Alert details override column (tactics/severity from a column) has no equivalent. |
| `DR-CONV-034` | Unknown severity; defaulted. |
| `DR-CONV-040` | MITRE technique placed under a tactic by inference, or has no tactic. |
| `DR-CONV-041` | MITRE tactic or technique not valid in the target; dropped. |
| `DR-CONV-050` | Trigger threshold rewritten into the query. |
| `DR-CONV-051` | Trigger threshold cannot be expressed; custom detections alert whenever rows are returned. |
| `DR-CONV-052` | Suppression has no custom-detection equivalent. |
| `DR-CONV-053` | Event grouping differs: custom detections raise an alert per result (max 150 per run). |
| `DR-CONV-054` | Alert-only rule (createIncident: false) is not available for custom detections. |
| `DR-CONV-055` | Incident alert grouping is not part of the Graph v1.0 detectionRule; configure it in the portal. |
| `DR-CONV-056` | reopenClosedIncident has no custom-detection equivalent. |
| `DR-CONV-057` | Defender correlation tag (#DONT_CORR# / #INC_CORR#) translated. |
| `DR-CONV-060` | Workspace functions/parsers are not supported in custom detections. |
| `DR-CONV-061` | Watchlist lookup (_GetWatchlist) in a custom detection. |
| `DR-CONV-062` | Cross-resource query (workspace()/app()/cluster()/database()). |
| `DR-CONV-063` | Basic, Auxiliary or data lake tier table. |
| `DR-CONV-064` | IdentityInfo column renamed between Log Analytics and advanced hunting. |
| `DR-CONV-065` | IdentityInfo column has no equivalent or is ambiguous; review manually. |
| `DR-CONV-066` | IdentityInfo schema depends on portal and UEBA state. |
| `DR-CONV-070` | Automated response actions dropped (Sentinel uses automation rules and playbooks). |
| `DR-CONV-071` | Device-group scope (organizationalScope) dropped. |
| `DR-CONV-072` | Recommended actions kept in metadata only. |
| `DR-CONV-073` | Defender XDR table must be streamed to the workspace by the Defender XDR connector. |
| `DR-CONV-074` | Advanced-hunting-only table or function: not available in Log Analytics. |
| `DR-CONV-075` | Rule was auto-disabled by Defender XDR. |
| `DR-CONV-076` | Schedule clamped to Sentinel limits. |
| `DR-CONV-077` | Custom detections alert per result; Sentinel rule set to AlertPerResult. |
| `DR-CONV-090` | Sentinel-only settings restored from the drover sidecar. |
| `DR-CONV-091` | Sidecar not applied to an area edited after conversion. |
| `DR-ADV-001` | Rule kind only exists in Sentinel. |
| `DR-ADV-010` | Uses workspace functions/parsers. |
| `DR-ADV-011` | Uses watchlists. |
| `DR-ADV-012` | Cross-workspace or cross-resource query. |
| `DR-ADV-013` | Suppression required. |
| `DR-ADV-014` | Lookback longer than the Defender XDR schedule allows. |
| `DR-ADV-015` | Basic/Auxiliary/data lake table. |
| `DR-ADV-016` | Trigger threshold / alert-only / reopen / override-from-column features. |
| `DR-ADV-020` | Only Defender XDR tables: custom detection gives response actions and no ingestion cost. |
| `DR-ADV-021` | Continuous (NRT) eligible on a supported Defender table. |
| `DR-ADV-022` | Mixed tables: a custom detection can query both without ingesting XDR data into Sentinel. |
| `DR-ADV-023` | Sentinel-only data: both are viable. |
| `DR-ADV-030` | Conversion effort (count of conversion warnings). |
## Unverified items

These are not confirmed by the documentation drover was built from. Each is marked `// UNVERIFIED:` in the source.

1. Continuous (NRT) in Graph v1.0 is sent as `schedule.frequency: "PT0S"`. v1.0 `ruleSchedule` documents only `frequency`; the beta
   page says lookback is "not supported for near-real-time rules with a zero frequency".
2. Graph `schedule.lookback` exists only on the beta resource page. Drover reads it if present and never sends it.
3. MITRE tactic strings: the Graph docs show `"Execution"`; drover sends multi-word tactics as the Sentinel enum (`InitialAccess`).
4. The Graph create example nests `"technique": "T1059.001"`; the resource page says techniques are `T1059` with `subTechniques`.
   Drover sends the resource-page shape and accepts both when reading.
5. `summarize` being accepted for Continuous (NRT): the custom detection article calls its `summarize arg_max` example NRT-compatible,
   while the supported-KQL list it links to does not include `summarize`.
6. `_GetWatchlist()` inside custom detections.
7. Sentinel limits used for Defender -> Sentinel: 10 entity mappings per rule, 20 custom details per rule.
8. Which Defender tables are advanced-hunting-only (not streamed to Log Analytics): `DeviceTvm*`, `DeviceBaselineCompliance*`,
   `ExposureGraph*`, `AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `OAuthAppInfo`, `AgentsInfo`.
9. Defender tables streamed to Log Analytics keep both `Timestamp` and `TimeGenerated`; drover renames `Timestamp` to `TimeGenerated`
   going to Sentinel.
10. `alertTemplate.category` is a portal field but not on the v1.0 `alertTemplate` resource page; drover never sends it.
11. Custom detection alert grouping, per-rule correlation, threat analytics report links and impacted-asset vs related-evidence
    selection are portal settings that Graph v1.0 does not expose.

## Known gaps

- No live-tenant run yet: publish, list and paging are tested only against recorded responses.
- Output-column tracking is syntax-only (no workspace schema), so it cannot see columns produced by `evaluate`, `mv-apply`, or tabular
  functions.
- A threshold rewrite (`materialize` + `toscalar(count)`) makes the rule ineligible for NRT and uses one extra query pass.
- Graph `automatedActions` and `organizationalScope` are preserved when reading Defender rules (list/export) but are not generated
  from Sentinel rules; add them in the portal or the JSON before publishing.

## Sources

- https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules (updated 2026-12-05)
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender (Known issues)
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables
- https://learn.microsoft.com/en-us/defender-xdr/exclude-analytics-rules-correlation
- https://learn.microsoft.com/azure/sentinel/ueba-reference#identityinfo-table
- https://learn.microsoft.com/en-us/azure/sentinel/entities-reference
- https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure#supported-kql-features
- https://github.com/microsoftgraph/microsoft-graph-docs-contrib/tree/main/api-reference/v1.0 (`security-detectionrule`,
  `security-alerttemplate`, `security-entitymappingconfiguration` and linked entity mapping pages, `security-mitretactic`,
  `security-mitretechnique`, `security-automatedactionset`, `security-ruleschedule`, `security-rulesroot-post-detectionrules`,
  `security-rulesroot-list-detectionrules`, `security-detectionrule-update`)
