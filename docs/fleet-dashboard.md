# MSSP fleet dashboard (`drover fleet`)

> **Status: live-tenant validation pending.** Fan-out, throttling, retry, discovery and rendering are covered by tests against
> Drover's in-memory client (including a 120-workspace run). No run against real Lighthouse-delegated tenants has been made yet.

`drover fleet` builds a read-only health view of many Sentinel workspaces, across tenants, and writes it as a
**self-contained static HTML file** (no server, no CDN, no fonts or scripts fetched) plus JSON, so a pipeline can publish it as
an artifact.

## Usage

```bash
# 1. Find every Sentinel workspace this identity can read, including Azure Lighthouse delegated subscriptions
drover fleet discover --out targets.yaml

# 2. Build the dashboard (drover.yaml enables drift against the repo; omit it to skip drift)
drover fleet report drover.yaml --targets-file targets.yaml \
  --html fleet.html --out-json fleet.json --summary fleet.md \
  --days 7 --price-per-gb 5.22 --currency AUD --concurrency 8

# Discover and report in one go, limited to some subscriptions and sections
drover fleet report --discover --subscriptions <id>,<id> --only cutover,ingestion,cost --html fleet.html
```

PowerShell: `Get-DroverFleetReport -TargetsFile targets.yaml -ManifestPath drover.yaml -HtmlPath fleet.html -JsonPath fleet.json`.

## What each column means

| Column | Source | Critical when | Warning when |
|---|---|---|---|
| Drift | `drover drift` against the repo (per-target overlays apply) | content drifted/missing | unmanaged content exists |
| Rule health | `drover rules health` | rules failing or auto-disabled | rules on empty/missing tables, noisy rules |
| Ingestion | the silent-ingestion watchdog (`drover sources watchdog`): expected sources vs Heartbeat/Usage, AMA→DCR→table trace, ingestion errors, rules on dead tables. `--expected-sources <yaml>` applies one inventory to every workspace; auto-discovery runs per workspace. DCR metrics are skipped in fleet runs. | any error finding | any warning finding |
| Cutover | `drover doctor cutover` (Graph group checks off) | any error | any warning |
| Content | installed Content Hub versions vs the newest in the fleet, rules on outdated templates | | a solution behind the fleet, or outdated templates |
| Cost | billable `Usage` GB/day (and cost with `--price-per-gb`) | | |

A section that could not be read shows **Unknown** with the error, and the workspace is marked *partial*; it never fails the run.
Exit code 2 when any workspace's overall status is at or above `--fail-on` (`critical` by default; `warning`, `none`).

## Scale and throttling

- **No cross-workspace queries.** Every query targets one workspace, so the 100-resource limit on `workspace()` cross-resource
  queries does not apply. Workspaces are processed by `--concurrency` workers (default 8).
- **Shared query budget.** Azure Monitor allows 200 queries per 30 seconds and 5 concurrent queries per user
  ([service limits](https://learn.microsoft.com/azure/azure-monitor/fundamentals/service-limits#user-query-throttling)). The fleet
  run shares one budget across all workspaces: `--queries-per-30s` (default 180) and at most 5 concurrent queries.
- **Retries.** The REST client retries 429/5xx with `Retry-After`; on top of that each section retries twice on throttling or
  transient errors. `--workspace-timeout-min` (default 10) caps each workspace.
- Discovery lists subscriptions (`GET /subscriptions`, which includes Lighthouse-delegated ones), their Log Analytics workspaces,
  and keeps those with a SecurityInsights `onboardingStates` entry.

## Dashboard

One HTML file: summary tiles (critical / warning / healthy counts, total GB/day, cost per 30 days), a sortable and filterable
status table (primary view; keyboard and screen-reader friendly, sticky header), a GB/day bar chart, a Content Hub version-skew
table, and per-workspace details in `<details>` elements (critical ones open). Status is always shown as icon + word, never colour
alone; light and dark colour schemes follow the OS; forced-colours and print styles are included; it works with scripts disabled
(sorting/filtering need the small inline script). The full report JSON is embedded in `<script type="application/json" id="data">`.
A Content-Security-Policy meta tag blocks every external load.

## Permissions

Per workspace, the same read permissions as the individual commands (Microsoft Sentinel Reader + Log Analytics Reader on the
workspace resource group is enough for everything except Logic App reads). For Lighthouse, delegate at least those roles to the
MSSP group. Use the Azure identity chain (`az login`, workload identity federation in Azure DevOps): a static `--token` covers
ARM only.

## Known gaps

- Cost uses one `--price-per-gb` for all tables and workspaces; commitment tiers, Basic/Auxiliary pricing and regional
  differences are not modelled here (see the per-table value ledger for that).
- Version skew compares against the newest version installed anywhere in the fleet, not the Content Hub catalog.
- Sentinel workspaces reached only through Defender multitenant management or GDAP (not Azure RBAC/Lighthouse) are not discovered.
