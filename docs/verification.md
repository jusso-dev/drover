# Verification Evidence

Short record of automated checks, end-to-end stand-in runs, security scans, and guide verification completed before releasing Drover `v0.4.0`.

## Scope and Commit

- **Target release:** `v0.4.2` (supersedes `v0.4.1`)
- **Verified commits:** `3755d14` (`v0.4.0` hardening/docs), `4759406` (Test Round 1 adversarial fixes + review), `8b996c8` and `4229890` (Windows PowerShell fixes), and the `v0.4.2` release tag commit (version bump, `drover.ps1` version and release notes; all 7 check parts re-run on the exact tagged commit)
- **Test environment:** macOS arm64 (.NET 10 SDK, PowerShell 7.6+, Node.js 20, gitleaks, PSScriptAnalyzer, Pester)
- **Live tenant calls:** none (all Azure ARM and Microsoft Graph calls ran against stateful local stand-ins)

## Automated Test and Lint Suites

| Check | Result |
|---|---|
| .NET Core + CLI unit & integration suite (`dotnet test tests/Drover.Core.Tests`) | 750 / 750 passed (0 failed, 0 skipped), including `DefenderDetectionsTests`, `SecretScrubberTests`, and `AdversarialHardeningTests` |
| PowerShell Pester suite (3 shards across module + CLI parity + PS 5.1 guards) | 194 / 194 passed (0 failed) |
| PowerShell ScriptAnalyzer (PS 5.1 compatibility & lint) | Clean (0 errors) |
| Azure DevOps `DroverSentinel@1` Node20 task tests (`tests/Drover.AdoTask.Tests`) | 15 / 15 passed (including SIGTERM/SIGINT cancellation and `keepEnabled`) |
| CLI & PowerShell offline smoke checks (`examples/drover.yaml`) | Passed |

## Security and Dependency Scans

| Scan | Result |
|---|---|
| NuGet vulnerability scan (`dotnet list Drover.slnx package --vulnerable --include-transitive`) | 0 vulnerable packages across all 4 projects (`Drover.Core`, `Drover.Cli`, `Drover.PowerShell`, `Drover.Core.Tests`) |
| NuGet deprecation scan (`dotnet list Drover.slnx package --deprecated`) | 0 deprecated packages in shipping projects (`Azure.Identity` upgraded to `1.21.0`, `Azure.Core` to `1.53.0`); only `xunit 2.9.3` (Legacy test framework) remains in `Drover.Core.Tests` |
| Azure DevOps task npm dependencies (`azure-devops-extension/tasks/DroverSentinelV1/package.json`) | 0 runtime npm dependencies (standard Node.js 20 only) |
| Git secret scan (`gitleaks git . --log-opts="--first-parent HEAD"`) | 0 leaks across 259 commits (7.09 MB scanned) |
| Secret redaction tests (`SecretScrubberTests` + PowerShell `Protect-DroverLogText`) | Verified Bearer tokens, raw JWTs, Basic credentials, OAuth secrets, and SAS `sig=` query values are scrubbed from API exceptions, JSON errors, stderr, PR failure summaries, backup warnings, and PowerShell log helpers; signed plans, state files, and backup zips contain zero tokens |

## End-to-End Client Pack and Fault Testing (Stand-Ins)

Tested with the full `sentinel-detections-au` rule pack (180 Sentinel analytic rules, 85 Defender XDR custom detections, 15 hunting queries, 1 watchlist) plus pre-existing client-owned Sentinel and Defender rules:

| Scenario | Result |
|---|---|
| New-user CLI binary install (`dist/drover-osx-arm64`) + `validate` + `plan --offline` | Passed (0 errors, 0 warnings across all 281 pack resources) |
| New-user PowerShell module zip install (`dist/Drover-PowerShell-Module.zip`) + `Import-Module Drover` + `Test-DroverContent` + `Get-DroverPlan -Offline` | Passed (51 exported commands, 196 Sentinel items planned; `defenderDetections` safely skipped with warning) |
| Signed plan (`--plan-out`) -> deploy switched off (`--plan-in --disable-rules --state pack.json`) | Passed (all 180 Sentinel + 85 Defender deployed disabled; client-owned rules untouched) |
| Live SOC rule protection (enable 20 Sentinel + 15 Defender, tune 3 each) | Plain re-import blocked with exit code `6` and 0 ARM/Graph writes; `--skip-existing-enabled` preserved tuned rules; `--keep-enabled` updated 20 changed queries while keeping all 35 SOC rules enabled |
| Missing permission (HTTP `403` on Sentinel and Defender, including Azure CLI token) | Failed loudly with RBAC / `CustomDetection.Read.All` diagnosis; JWT scrubbed; 0 live rules pruned |
| Request limit (HTTP `429` with `Retry-After` on ARM and Graph) | Retried automatically and completed cleanly with 0 lost updates |
| Lost connection halfway + resume | Saved all 90 succeeded items into `--state`, reported 191 failures by name; re-running after reconnect finished all 281 items with 0 failures |
| Two people deploying at once (`StateLock`, both in-process and two OS CLI processes) | Second run blocked immediately with `"Another deployment is using the state file..."` while first completed cleanly |
| Upgrade from `v0.3.0` saved state (`pack.json` without `defenderTenantKey`) and `v0.3.0` signed plan | Existing 180 Sentinel rules + 5 SOC-enabled rules preserved, 85 Defender rules added, `pack.json` upgraded cleanly; legacy `v0.3.0` signed plan without `contentSha256` refused with upgrade message |
| Backup -> Undo -> Restore (`backup create`, `apply undo.yaml --prune --yes`, `restore`) | Verified combined zip (182 Sentinel + 87 Defender + 15 hunting + 1 watchlist); undo removed only the 180 Sentinel + 85 Defender pack rules (keeping client's own 4 rules); restore brought all 285 items back |
| Published GitHub release install check (CLI binary + PowerShell zip + `SHA256SUMS.txt`) | Verified after publishing `v0.4.0` release assets |

## Test Round 1: Real-User and Adversarial Hardening (`v0.4.1`)

Tested directly against the published `v0.4.0` CLI binary and PowerShell module zip with local loopback stand-ins (never a live tenant), then re-verified after fixing all real faults found:

| Test Area | What Held | Real Faults Found and Fixed |
|---|---|---|
| **Messy pack & SOC workflows** | Mixed YAML/ARM duplicate IDs (`DR-AR-009`, `DR-DD-008`), CRLF + UTF-8 BOM, odd characters in names, broken KQL/frequency validation, SIGTERM halfway + resume, portal tuning `plan --diff` / `drift --diff`, partial 1-rule import, selective 1-rule undo while preserving SOC-enabled rules, expired 401 / forbidden 403 / missing `SYSTEM_ACCESSTOKEN` messages all held. | `drover backup create` previously wrote an empty 0-file zip and exited `0` when every restorable collection failed (for example `403` on Defender-only backup); now exits `1` without writing an empty zip. |
| **Untrusted packs & injection** | HTML report XSS escaping (CLI + PowerShell), pipeline `##vso[...]` neutralisation, deeply nested JSON rejection (depth 64), backup SHA-256 tamper detection, zip-slip rejection, and unmanifested zip file rejection all held. | Fixed Defender YAML `queryFile` path traversal and symlink escape (`ResolveContainedFile`), added depth (64) and node-count (50k/100k) caps against YAML alias bombs in `DefenderDetectionLoader` and `DroverInternal.NormalizeYamlObject`, and escaped raw `<`, `>`, and backticks in Markdown PR comments and summaries (`EscapeMd` and `ConvertTo-DroverMarkdownCell`). |
| **Signed plans & state files** | Stripped HMAC rejection, swapped Defender/Sentinel files after signing, and plan replay after live tenant drift all held. | Rejected tampered state `ResourceId` values containing `/`, `\`, `..`, `?`, `#`, `%`, or control characters before `DELETE`/REST calls in both C# (`ValidateResourceId`) and PowerShell prune. |
| **Hostile / broken APIs** | Cross-host `@odata.nextLink` refusal, pagination loop abort, 1000-page ceiling, wrong-tenant JWT refusal before any HTTP call, and malformed HTML/JSON 200 responses all held. | Disabled `AllowAutoRedirect` on every owned C# `HttpClient` (`DroverInternal.CreateHttpClient`) and PowerShell `HttpClient` (`New-DroverNoRedirectHttpClient`) so HTTP `302`/`307` redirects to another host fail closed instead of being followed. |

**By design / operational note:** `drover.yaml` supports monorepo symlinks and relative sibling paths intentionally; run untrusted PR plans in isolated CI runners with read-only Azure/Graph identities.

## Test Round 2 (stopped early)

Started against the published `v0.4.1` binary and the published `v0.4.0` binary with a local stand-in, then ended early on the owner's instruction. Round 2 itself changed only documentation; the fixes in `v0.4.2` came from reading the CI results afterwards, below.

| Tried | Result |
|---|---|
| Upgrade from `v0.4.0` to `v0.4.1` part way through a bulk import (180 Sentinel and 85 Defender rules, connection lost after 90 writes) | Held: the state file was read, and re-running finished the import |
| Old `v0.4.0` signed plan applied with `v0.4.1` after that interrupted run | Held: accepted while the workspace still matched the pack; refused, with nothing written, once rules had been switched on since the review |
| Import run again after rules were switched on | Held: exit `6` and a list of the rules that would be switched off |
| New YAML size limits against legitimate files (by reading the code, not run) | Held: the largest block list Exchange allows stays under them |
| Resource ID checks before deletion, CLI compared with the module (by reading the code) | Held for path and query characters. One difference stays open: the CLI also refuses control characters U+007F to U+009F, and the module does not |
| README followed by someone who only downloaded the release | Fault fixed: the CLI examples called a source build, and did not say that `examples/` needs a clone |

**Not run in this round**, so nothing is claimed about them: two people importing overlapping packs at the same time (the stand-in failed before Drover was exercised); a first-time user with a messy export who restores a backup into a different workspace; secrets in output, reports and backup archives, and permissions of written files; a server or feed that sends very large, highly compressed or endless answers; file names, branch names and pipeline variables controlled by a pull request author; spreadsheet formulas in exported CSV files; two runs racing on one state file, and state or lock files left by a crash beyond what round 1 covered.

## Windows PowerShell Fixes (`v0.4.2`)

**Correction for `v0.4.0` and `v0.4.1`.** GitHub's CI, the only place the module is run on Windows PowerShell 5.1, was failing on `main` from 28 December, including both release commits. The checks recorded above ran on macOS only; for 5.1 they were a static analysis, not a test run.

| Fault | Fix and proof |
|---|---|
| Deploying a saved plan failed at the end on 5.1, after the changes were made | Reads the plan's items; a test gives PowerShell 7 a plan in the shape 5.1 writes |
| `drover.ps1` stopped when another copy of the module was loaded | Keeps the module it imports; a test loads a second copy first |
| `drover.ps1 version` said 0.3.0 | Reads the module version; a test compares the two |

CI run 52491177904 on `4229890`, with the first two fixes, passed every job, including the full PowerShell suite on Windows PowerShell 5.1 and PowerShell 7.

## What Still Needs a Real Tenant

The following items cannot be proven against local stand-ins and must be checked against a real client workspace/tenant before enabling detections in production:

1. **Table and column availability:** whether every KQL query in a rule pack compiles against the specific tables and connectors ingested in the client's workspace and Defender XDR tenant (`drover validate --test-query`, `drover lint --upstream`).
2. **Sentinel deleted-rule ID cooldown:** the exact duration Sentinel returns `409 Conflict` when re-using a recently deleted analytic rule GUID.
3. **Alert volume and false-positive rate:** expected alert counts per day before switching rules on (`drover backtest`).
4. **Live Microsoft Graph throttling and tenant quota:** real-world Graph rate limits on busy tenants and the 300 custom-detection tenant ceiling.
5. **Client Entra app consent and Unified RBAC:** verifying admin consent for `CustomDetection.Read.All` / `CustomDetection.ReadWrite.All` and (for delegated users) Defender XDR Unified RBAC **Detection tuning (Manage)**.
