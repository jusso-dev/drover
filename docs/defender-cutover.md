# Defender portal cutover audit (`drover doctor cutover`)

> **Status: live-tenant validation pending.** Every check is covered by unit and contract tests against Drover's in-memory
> client and recorded fixtures that follow Microsoft's documented shapes. None has yet been run against a real tenant.
> Treat findings as a checklist to confirm, and report false positives.

Microsoft Sentinel in the Azure portal is retired after **31 March 2027**; the MDE and Defender XDR Advanced Hunting APIs
(`api.securitycenter.microsoft.com/api/advancedqueries/run`, `api.security.microsoft.com/api/advancedhunting/run`) stop working
on **1 February 2027** (Message Center MC1220762). `drover doctor cutover` is a read-only audit of what changes or breaks when a
workspace moves to the Defender portal.

## Usage

```bash
# One workspace (flags or SENTINEL_* env vars)
drover doctor cutover --subscription <id> --rg <rg> --workspace <ws> --playbook-rg rg-playbooks

# A repo: lints repo rules as well, and patches target repo files
drover doctor cutover drover.yaml --patch-dir ./cutover-patches

# Many workspaces (manifest targets: or a targets file), CI outputs
drover doctor cutover --targets-file targets.yaml --concurrency 4 \
  --summary cutover.md --sarif cutover.sarif --out-json cutover.json --fail-on error

# Cost estimate for Defender tables you ingest today
drover doctor cutover --price-per-gb 5.22 --currency AUD
```

| Option | Meaning |
|---|---|
| `--playbook-rg <rg>[,<rg>]` | Also scan every Logic App in these resource groups (names or full scopes), not just playbooks referenced by automation rules. |
| `--days 30` | History used for SecurityIncident and Usage queries. |
| `--price-per-gb`, `--currency` | Price used to turn Defender table GB/day into a cost (your region, tier and commitment decide the real number). |
| `--no-graph` | Skip Microsoft Graph group lookups (use when the identity has no `Group.Read.All`). |
| `--patch-dir <dir>` | Write repo-ready YAML fixes. Only this folder is written; the workspace is never changed. |
| `--fail-on error\|warning\|info\|none` | Exit 2 when a finding is at or above this severity (default `error`). |

PowerShell: `Test-DroverDefenderCutover [-ManifestPath drover.yaml] [-PlaybookResourceGroup rg] [-PatchDirectory d] [-SummaryPath f.md] [-SarifPath f.sarif]`.

## What it checks

Findings carry a priority (1 = fix first), the documentation that backs them, and a fix. The audit reuses
`drover lint --defender-portal` (DR-DEF codes) and `drover doctor unified` (DR-DOC codes) and adds the DR-CUT checks.

| Code | Severity | Check |
|---|---|---|
| DR-DEF-002 | Error | Microsoft incident creation rules (deactivated on onboarding). |
| DR-DEF-003 | Warning | Alert-only analytics rules (`createIncident: false`): alerts are invisible in Defender. Patch sets `createIncident: true`. |
| DR-DEF-010 | Error | Automation conditions on `IncidentProviderName` (every incident becomes "Microsoft XDR"). Patch swaps it for `IncidentRelatedAnalyticRuleIds` (review the list). |
| DR-DEF-011 | Error | Automation conditions on `IncidentDescription` (Description is removed from SecurityIncident). |
| DR-DEF-012, DR-CUT-010 | Warning | Automation conditions on incident title (correlation renames incidents). DR-CUT-010 names the rules the title currently matches; patch keys the automation to those rule ids. |
| DR-DEF-016 | Error | Two or more analytics rules with the same title (case/whitespace-insensitive). Defender links incidents to the rule by title, so renames and duplicates break the link. |
| DR-DEF-017 | Warning | More than one Microsoft incident creation rule for the same product (duplicate incidents). |
| DR-DEF-018 | Warning | `#DONT_CORR#` / `#INC_CORR#` present but not at the start of the description (ignored by Defender). |
| DR-DOC-001 | Warning | Playbooks attached directly to analytics rules (deprecated). |
| DR-CUT-050 | Error | Logic App calls the MDE/XDR Advanced Hunting API. Move to `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` (`ThreatHunting.Read.All`, Graph audience). |
| DR-CUT-051 | Warning | Logic App calls the `Microsoft.SecurityInsights/incidents` API (response body changes; created incidents do not sync). |
| DR-CUT-052 | Warning | Logic App uses the Sentinel connector's *Create incident* action (incidents not synced to Defender). |
| DR-CUT-053 | Warning | Logic App reads `incidentUrl` / provider incident URL. |
| DR-CUT-054 | Warning | Logic App reads the incident description (e.g. ServiceNow ticket body arrives empty). |
| DR-CUT-055 | Warning | Logic App branches on `providerName`. |
| DR-CUT-060 | Warning | Incidents in the last N days with no alerts and no rule (API, Logic App or manual): not synced to Defender. |
| DR-CUT-061 | Info | Sentinel incidents that carry a Description today (ITSM mappings to check). |
| DR-CUT-070 | Info/Warning | Rules that playbook automation is keyed to without `#DONT_CORR#`: correlation may merge their incidents. Patch prefixes the description with `#DONT_CORR#`. |
| DR-CUT-080 | Info | Product alert connectors that onboarding disconnects (Defender for Endpoint, Cloud Apps, Identity, Office 365, Entra ID Protection). |
| DR-CUT-081 | Warning | Legacy per-subscription Defender for Cloud connectors (duplicate-alert risk with the tenant-based connector). |
| DR-CUT-082 | Info | GB/day (and cost) of billed Defender advanced-hunting tables; the same data is queryable in Defender for 30 days without ingestion. |
| DR-CUT-090 | Error | Workspace manager is enabled (not available in the Defender portal). |
| DR-CUT-100 | Warning | Entra group holding a Sentinel role that is not security-enabled (cannot carry a unified RBAC assignment). |
| DR-CUT-101 | Info | Group holding a Sentinel role that is not role-assignable. |
| DR-CUT-102 | Info | Summary of Sentinel role assignments and their unified RBAC equivalents (full table in the report). |

Sentinel role → unified RBAC mapping (from [Map Microsoft Defender unified RBAC permissions](https://learn.microsoft.com/defender-xdr/compare-rbac-roles#microsoft-sentinel)):

| Sentinel role | Unified RBAC |
|---|---|
| Microsoft Sentinel Reader | Security operations \ Security data \ Security data basics (read) |
| Microsoft Sentinel Responder | + Alerts (manage), Response (manage) |
| Microsoft Sentinel Contributor | + Authorization and settings \ Detection tuning (manage) |
| Playbook Operator, Automation Contributor, Workbook Contributor | Not in unified RBAC; keep the Azure assignment. |

## Permissions

Reader on the workspace resource group (rules, automation, connectors, role assignments), Log Analytics Reader (SecurityIncident,
Usage), Reader or Logic App Operator on playbook resource groups, and optionally Microsoft Graph `Group.Read.All` for group checks.
A `--token` / `AZURE_ACCESS_TOKEN` is ARM-audience only, so Graph checks need the Azure identity chain (or `--no-graph`).
Missing permissions become warnings in the report, never a failed run.

## Sources

- [Transition your Microsoft Sentinel environment to the Defender portal](https://learn.microsoft.com/azure/sentinel/move-to-defender)
- [Manage detection rule correlation settings](https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation)
- [Microsoft Defender XDR integration with Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/microsoft-365-defender-sentinel-integration)
- [Map Microsoft Defender unified RBAC permissions](https://learn.microsoft.com/defender-xdr/compare-rbac-roles)
- [Create custom roles with unified RBAC](https://learn.microsoft.com/defender-xdr/create-custom-rbac-roles)
- [Microsoft Defender XDR advanced hunting API](https://learn.microsoft.com/defender-xdr/api-advanced-hunting) and [Graph runHuntingQuery](https://learn.microsoft.com/graph/api/security-security-runhuntingquery)
- [Workspace Manager Configurations REST API](https://learn.microsoft.com/rest/api/securityinsights/workspace-manager-configurations/list)

## Unverified / known gaps

- The Logic App *Create incident* action path is not documented; detection matches the designer's default action key
  (`Create_incident`) and an `/Incidents` connector path. Renamed actions with a different path are missed.
- Defender's exact title comparison for rule linkage is not documented; Drover treats titles as case- and whitespace-insensitive.
- Manual/API incidents are inferred from SecurityIncident rows with no alerts and no related rule ids.
- The Defender XDR connector kind (`MicrosoftThreatProtection`) is not in the 2024-09-01 DataConnectorKind enum; it is only used
  to word DR-CUT-080.
- Group checks cover direct role assignments at the workspace resource group (`atScope()`); inherited subscription assignments
  and PIM-eligible assignments are not read.
- Patches for DR-DEF-010 list every enabled scheduled/NRT rule; trim the list before committing.
