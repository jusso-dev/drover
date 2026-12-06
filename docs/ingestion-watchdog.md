# Ingestion watchdog and table value ledger

> **Status: live-tenant validation pending.** Everything below is covered by unit tests against Drover's in-memory client and by
> recorded HTTP contract tests built from Microsoft's documented API shapes. It has not yet been run against a real Sentinel
> workspace. The items marked *unverified* at the end are the ones most likely to need a fix after the first live run.

Two read-only commands:

- `drover sources watchdog` finds log sources that stopped sending data, explains why where it can, and generates one analytic
  rule plus one workbook that keep checking every hour.
- `drover tables ledger` shows what each table costs, which content reads it, and what you would lose by moving it to a cheaper plan.

Neither command changes the workspace. Generated content is written to local files; you deploy it the normal way
(`drover plan`, then `drover apply`).

## Quick start

```bash
drover sources watchdog --init expected-sources.yaml          # starter config
drover sources watchdog --config expected-sources.yaml        # one-off check
drover sources watchdog --config expected-sources.yaml --snapshot schema.json --out ./watchdog \
    --summary watchdog.md --sarif watchdog.sarif --fail-on error
# add the entries from ./watchdog/drover-snippet.yaml to drover.yaml, then:
drover plan drover.yaml && drover apply drover.yaml
```

## Expected sources (`expected-sources.yaml`)

```yaml
defaults:
  maxSilenceMinutes: 360       # 5-20160 (14 days, the longest analytics rule lookback)
  severity: Medium             # Informational | Low | Medium | High
  owner: secops@contoso.com    # optional, shown in findings and alerts
autoDiscover:
  enabled: true
  discoveryDays: 7             # look-back for discovery
  minActiveDays: 6             # a table/computer reporting on >= this many days is "steady"
  sparseMaxSilenceMinutes: 1560  # threshold for discovered tables reporting in <75% of hours (daily batches)
  heartbeat: true              # one expected source per steady computer in Heartbeat
  heartbeatMaxSilenceMinutes: 60
  maxComputers: 500
  excludeTables: []
sources:
  - table: SigninLogs          # whole table
    maxSilenceMinutes: 120
    severity: High
  - name: DC01 security log
    table: SecurityEvent
    computer: DC01.contoso.com # per computer (column Computer)
    maxSilenceMinutes: 60
  - name: Firewall deny traffic
    table: CommonSecurityLog
    filter: DeviceVendor == "Palo Alto Networks" and DeviceAction == "deny"   # one KQL predicate, no '|' or ';'
```

- Sources from the file come first; discovered sources with the same key are ignored. `--no-discover` turns discovery off.
- `--write-config <file>` writes the full inventory (configured + discovered) as a config you can edit and commit.
- Tables on the Basic or Auxiliary plan can't be queried by analytics rules, so they're watched through the hourly `Usage` table
  instead. That's coarser, and `computer`/`filter` are dropped (finding `DR-ING-005`).

## What the watchdog checks

| Code | Severity | Check |
|---|---|---|
| DR-ING-001 | from the source's severity | Source silent for longer than `maxSilenceMinutes` |
| DR-ING-002 | from the source's severity | No data in the whole lookback (or the table does not exist) |
| DR-ING-003 | from the source's severity | Computer is heartbeating but the table is silent: the collection path (DCR / association / XPath) is broken |
| DR-ING-004 | from the source's severity | Computer sent neither data nor heartbeat: machine or agent down |
| DR-ING-005 | Info | Non-Analytics table watched through `Usage` |
| DR-ING-010 | Warning | DCR sends to this workspace but has no associations, so it collects nothing |
| DR-ING-011 | Error | DCR region differs from the workspace region ([a DCR must be in the same region as its Log Analytics destination](https://learn.microsoft.com/azure/azure-monitor/vm/data-collection)) |
| DR-ING-012 | Error if an enabled rule reads the table, else Warning | DCR stream sends to a table that has had no data |
| DR-ING-013 | Warning | `Operation` table warnings/errors (daily cap, rejected data) |
| DR-ING-014 | Warning | `DCRLogErrors` rows (needs a diagnostic setting with category *Log Errors* on each DCR) |
| DR-ING-015 | Warning | DCR metric `TransformationErrors_Count` > 0 |
| DR-ING-016 | Error / Warning | Windows Event Forwarding data lands in `WindowsEvent` while enabled rules read only `SecurityEvent` |
| DR-ING-017 | Error | The reverse: rules read only `WindowsEvent`, data arrives in `SecurityEvent` |
| DR-ING-019 | Info | DCRs target this workspace but DCR error logs are not collected |
| DR-ING-020 | Error if an enabled rule names the column, else Warning | Column removed since the schema snapshot |
| DR-ING-021 | Error if an enabled rule names the column, else Warning | Column type changed since the snapshot |
| DR-ING-022 | Error if enabled rules read it, else Warning | Table removed since the snapshot |
| DR-ING-030 | Error (priority 1) | Enabled analytics rule reads a table that does not exist |
| DR-ING-031 | Error (priority 2) | Enabled analytics rule reads a table with no data in the lookback |
| DR-ING-032/033 | Info | Hunting queries, workbooks, parsers or disabled rules reading a missing/empty table |

Every finding is a `DoctorFinding` with a priority (1 = fix first), the workspace, a fix, and a documentation link. Output:
console, `--json`, `--summary <md>` (prioritised fix list), `--sarif <file>` (SARIF 2.1.0 with stable fingerprints), and exit code
2 when a finding is at or above `--fail-on error|warning|info|none` (default `error`).

**A failed read is never a finding.** If the Usage table, the table list, DCRs, associations or a query can't be read
(permissions, throttling), the run records a note under `notes` (JSON) or `warning:` (console) and skips the checks that depend
on it. It never claims a source is silent or a table is missing based on evidence it doesn't have.

### Schema snapshot

`--snapshot schema.json` writes the current schema if the file doesn't exist. If the file does exist, the run compares against it
and leaves it as is. Pass `--update-snapshot` after you've reviewed the changes. The file has the same format as
`drover schema export` and `drover validate --schema`. An empty export (no permission) skips the comparison, so it never reports
every column as removed.

### Permissions

Log Analytics Reader on the workspace covers the queries, the table list and the content reads. DCR tracing also needs
`Microsoft.Insights/dataCollectionRules/read`, the associations read and `Microsoft.Insights/metrics/read` on the subscription
(Monitoring Reader). `--no-dcrs` and `--no-metrics` skip those calls.

## Generated rule and workbook (`--out <dir>`)

| File | Purpose |
|---|---|
| `ingestion-watchdog.rule.yaml` | One Scheduled rule (`Drover - Silent log source watchdog`), hourly, one alert per broken source (`AlertPerResult`), alert severity taken from the source's `severity`, Host entity when computers are listed |
| `ingestion-watchdog.workbook.json` | Status of every expected source, daily volume, agents by last heartbeat, DCR error logs, Operation warnings |
| `expected-sources.csv` | Watchlist `DroverExpectedSources` (watchlist mode only) |
| `drover-snippet.yaml` | The `analyticRules` / `workbooks` / `watchlists` entries to add to `drover.yaml` |

How it works:

- A single query checks every source. The inventory is embedded as a `datatable` (`--inventory datatable`) or read with
  `_GetWatchlist('DroverExpectedSources')` (`--inventory watchlist`). `auto` (the default) switches to a watchlist when the query
  would pass about 9,000 characters; analytics rule queries are capped at 10,000.
- Last-seen times come from one `union withsource=SourceTable isfuzzy=true` over the expected tables, so a missing table doesn't
  break the rule. Per-computer sources use `column_ifexists('Computer', '')`. Each filtered source gets its own leg.
- `queryPeriod` is the largest threshold plus one hour, clamped to 2h-14d.
- Rule and workbook ids are deterministic, so regenerating updates the deployed rule instead of adding a second one.
- The generated files pass the same validation `drover plan` runs. Generation fails with exit 2 if they don't.

`--offline --config <file> --out <dir>` generates from the config alone, with no workspace connection (discovery is skipped).

## Value ledger (`drover tables ledger`)

```bash
drover tables prices --out prices.yaml     # template; fill in your effective per-GB prices
drover tables ledger --prices prices.yaml --csv ledger.csv --summary ledger.md
drover tables ledger --table AADNonInteractiveUserSignInLogs   # reason and every detection you would lose
```

For each table the ledger shows:

- **Volume:** GB/day and billable GB/day from `Usage` (`Quantity` is MB; GB = MB / 1000, the GB Sentinel bills;
  [Usage](https://learn.microsoft.com/azure/azure-monitor/reference/tables/usage), [billing](https://learn.microsoft.com/azure/sentinel/billing)).
- **Cost:** cost per day and per 30 days at the plan price, and the table's share of billable volume.
- **Readers:** every enabled rule, disabled rule, hunting query, workbook and parser that reads the table. Readers come from the
  shared `DependencyIndex`, which resolves parsers one level deep.
- **Known noisy tables:** AzureDiagnostics, Syslog, AADNonInteractiveUserSignInLogs, CommonSecurityLog and others, each with a hint.
- **Recommendation:**
  - `KeepAnalytics`: enabled analytics rules depend on the table.
  - `ReduceAtSource`: same as `KeepAnalytics`, but for a noisy table over 1 GB/day. Filter it in the DCR instead of moving it.
  - `MoveToAnalytics`: the table is on Basic or Auxiliary, but enabled rules read it. Those rules can't query it.
  - `ConsiderBasic`: only hunting queries, workbooks or parsers read it.
  - `ConsiderAuxiliary`: nothing reads it. The target is the data lake tier when that is priced lower.
  - `NoData`: no data in the lookback.
- **Detections you would lose:** the enabled analytics rules that stop working if the table leaves the Analytics plan.

Some Azure tables don't support the Basic or Auxiliary plan, so check before you move one. When the rules can't be read, the
ledger recommends no tier moves.

### Price file

```yaml
currency: USD
plans:
  Analytics: 5.00   # PLACEHOLDER
  Basic: 1.00       # PLACEHOLDER
  Auxiliary: 0.15   # PLACEHOLDER
  DataLake: 0.15    # PLACEHOLDER
tables:
  AzureActivity: 0  # optional per-table override
```

The built-in prices are round placeholders, not quotes. Prices vary by region, currency, simplified or classic tier, and
commitment tier. With a commitment tier, the effective rate is the tier price divided by its GB/day. Until you pass `--prices`,
every output says the prices are placeholders.

## Library use (fleet dashboards)

Both features are single-call Core services that don't throw on partial permission failures:

```csharp
var wd = await IngestionWatchdogService.RunAsync(client, new IngestionWatchdogOptions { Config = cfg }, now: null, ct);
// wd.Findings (List<DoctorFinding>, Workspace set), wd.Sources, wd.Dcrs, wd.Warnings
var ledger = await ValueLedgerService.BuildAsync(client, new ValueLedgerOptions { Prices = prices }, ct);
// ledger.Tables, ledger.TotalCostPerDay, ledger.Warnings
```

PowerShell: `Test-DroverIngestion`, `Export-DroverIngestionWatchdog`, `Get-DroverTableLedger`.

## Unverified against a live tenant

- Data collection rules are listed per subscription with `GET /subscriptions/{id}/providers/Microsoft.Insights/dataCollectionRules`.
  Associations come from `{dcrId}/associations` (`api-version=2024-03-11`). Both shapes come from the REST reference samples.
- The DCR metric `TransformationErrors_Count` is read with Metrics - List `2023-10-01` and `interval=FULL`. It's unverified whether
  `total` or `count` carries the error count; Drover reads `total` and falls back to `count`.
- Stream-to-table mapping (`Microsoft-X` and `Custom-X` map to `X`, and `outputStream` wins when present) follows the DCR samples.
  Some built-in streams may map to differently named tables.
- `union isfuzzy=true` over parenthesised sub-query legs, where a leg references a missing table, should resolve fuzzily. An
  always-resolvable empty `datatable` leg is included as a guard.
- The WEF fix suggestion is unverified. Routing `ForwardedEvents!*` through the `Microsoft-SecurityEvent` stream so forwarded
  security events land in `SecurityEvent` is a community pattern; test it before relying on it.
- Workspace location comes from a GET on the workspace resource, falling back to the configured `--location`.
