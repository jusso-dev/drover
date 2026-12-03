---
name: drover-threat-response
description: Fast incident-response playbook for Microsoft Sentinel using the Drover CLI - stand up a new detection for an active threat, push or revoke IOCs, silence a noisy or false-positive analytic rule, and roll changes back. Use when the user reports an active attack, new campaign/CVE, IOCs to block, an alert storm, a false-positive rule, or asks to "add/remove/disable a detection quickly" in Sentinel.
---

# Drover threat response

Load `drover-sentinel` for the full command reference, auth and workspace setup. This skill is the playbook.
Goal: correct change in minutes, every step reversible, every step reported.

## 0. Before touching anything (30 seconds)

```bash
drover --version
echo "$SENTINEL_SUBSCRIPTION_ID / $SENTINEL_RESOURCE_GROUP / $SENTINEL_WORKSPACE_NAME"
drover rules list --json > /tmp/drover-before.json      # snapshot for the report and for rollback
```

Confirm the workspace with the user. Start an incident log (ticket id, time, what you change) - you will report from it.

## Play A - New threat: add a detection

1. **Check it doesn't already exist.**
   `drover rules list --filter "<keyword>" --json` and `drover hub list --filter "<product or threat>"`.
   If a disabled rule already covers it, enable it (Play C) instead of writing a new one.
2. **Write the rule** following `drover-rule-authoring` into `./response/<ticket>-<slug>.yaml`.
   For an active incident use: `severity: High`, `queryFrequency: PT5M`..`PT15M`, `queryPeriod` >= frequency,
   or `kind: NRT` for near-real-time (no frequency/period). Include `entityMappings` so incidents are actionable.
3. **Validate and dry-run.**
   ```bash
   drover import analytic-rules ./response/<file>.yaml --dry-run
   ```
   Fix any `[DR-AR-..]` error and repeat. Do not use `--skip-validation`.
4. **Deploy.**
   ```bash
   drover import analytic-rules ./response/<file>.yaml --enable
   drover rules show "<display name>" --json      # confirm enabled=true and the query landed
   ```
5. If the incident also has IOCs, do Play B. Tell the user the rule id and that it will start evaluating within one
   `queryFrequency` (NRT: about a minute).

### Sigma or vendor rules from a threat report

```bash
drover convert sigma ./intel/sigma --profile DefenderXDR --out ./response/converted   # or SentinelNative / ASIM
drover import analytic-rules ./response/converted --dry-run
drover import analytic-rules ./response/converted --enable
```

## Play B - Block / hunt on IOCs

```bash
drover ti add <ip> <domain> <url> <hash> --source "<ticket>" --confidence 90 --valid-days 30 \
  --description "<campaign / why>" --dry-run --json
drover ti add ... --json                         # live
```

- Bulk lists: `--file iocs.txt` (one per line, `#` comments ok), CSV, or STIX JSON.
- Keep `--valid-days` short (7-30) for incident IOCs so stale indicators expire on their own.
- Sentinel TI matching analytics (Content Hub "Threat Intelligence" solution) alert on these automatically;
  check one is enabled: `drover rules list --filter "TI map" --enabled-only`.
- Wrong IOC: `drover ti revoke <value> --reason "false positive" --json`.

## Play C - Noisy or false-positive rule: silence it

1. Identify: `drover rules list --filter "<text from the alert title>" --json`. Prefer the exact id.
2. Preview: `drover rules disable "<id>" --dry-run --json`.
3. Disable: `drover rules disable "<id>" --json`. It stays in the workspace, so it can be re-enabled any time.
4. Re-enable when tuned: `drover rules enable "<id>"`.
5. Only delete if the user explicitly wants the rule gone:
   `drover rules delete "<id>" --dry-run`, then `drover rules delete "<id>" --yes --json` (creates a YAML backup;
   report the backup path from the JSON `message`).

Several rules at once ("disable all the brute-force rules"): run with a wildcard and **without** `--all-matches` first.
Exit 4 lists the matches; show them to the user, then rerun with `--all-matches` once they confirm.

## Play D - Roll back

| Change | Undo |
|---|---|
| New rule imported | `drover rules disable "<id>"` (or `delete --yes`) |
| Rule disabled | `drover rules enable "<id>"` |
| Rule deleted | `drover import analytic-rules ./drover-backups/<stamp>/ --enable` |
| IOC added | `drover ti revoke <value> --reason "rollback"` |
| Bundle applied | `git revert` the change, then `drover apply drover.yaml` |

## Reporting back

End every response with a short change log built from the `--json` output:

- Workspace: `<sub>/<rg>/<workspace>`
- Rules: name, id, action (`Enabled`/`Disabled`/`Deleted`/`Upserted`), any failures
- IOCs: count, type, valid-until, source tag
- Backups written (paths) and the exact rollback commands

## Don'ts

- Don't run live writes before a dry-run, or before the workspace is confirmed.
- Don't `--skip-validation`, `--no-backup`, `--all-matches` or `apply --prune` without the user asking.
- Don't widen a selector to "make it match" - use `drover rules list` and pick ids.
- Don't paste tokens or secrets into commands or reports.
