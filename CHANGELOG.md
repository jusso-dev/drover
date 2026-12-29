# Changelog

All notable changes to Drover are documented here.

## v0.4.0 (2026-12-29)

### Microsoft Defender XDR Custom Detections (CLI)
- Added full Microsoft Graph v1.0 (`/v1.0/security/rules/detectionRules`) lifecycle support in `drover`: `validate`, `plan`, `apply`, `import defender-detections`, `drift`, `backup create`, `restore`, and undo via shared `--state`.
- Added `defender:` (`tenantId`, `cloud`, `disableRules`) and `defenderDetections:` manifest support, Graph JSON and YAML loading (including `queryFile`), and `DR-DD-001` through `DR-DD-012` static validation checks.
- Added token-claim permission diagnosis for `401`/`403` responses (`CustomDetection.Read.All` / `CustomDetection.ReadWrite.All`, Azure CLI first-party app guidance, Defender XDR Unified RBAC) so a permission error never looks like an empty tenant.
- Added sovereign cloud endpoint routing (`AzurePublic` and GCC -> `graph.microsoft.com`, GCC High -> `graph.microsoft.us`, DoD -> `dod-graph.microsoft.us`, China -> `microsoftgraph.chinacloudapi.cn`) and HTTP `429` retry with `Retry-After`.
- Protected tracked `DefenderDetection` entries in the PowerShell module so `-Prune` never removes them and `defenderDetections` entries are skipped with a clear warning.

### Production Hardening and Safer Deployments
- Protected live SOC-enabled rules on re-import: deploying disabled pack rules that would switch off live Sentinel or Defender rules now holds back with exit code `6` (zero writes) until you choose `--keep-enabled` / `-KeepEnabled` (update and leave on), `--skip-existing-enabled` / `-SkipExistingEnabled` (leave untouched), or `--yes` / `-DisableLiveRules`.
- Added `--disable-rules` on `plan`, `apply`, and `import defender-detections` so detection packs arrive switched off by default.
- Added `StateLock` (`.lock`) across CLI and PowerShell to stop concurrent deployments from overwriting the same `--state` file.
- Hardened partial-read protection so unreadable folders, broken symlinks, damaged watchlists, or incomplete feeds never cause `--prune` to delete live content.
- Added `SecretScrubber` (C#) and `Protect-DroverSecretText` (PowerShell) to scrub Bearer tokens, JWTs, HTTP Basic credentials, OAuth/API secrets (including JSON form), and SAS `sig=` values before truncation across API exceptions, logs, summaries, backup warnings, and PR comments.
- Fixed Azure DevOps task cancellation race so SIGTERM/SIGINT stops `drover` reliably on busy build agents, and added `keepEnabled` to the task and pipeline templates.
- Upgraded `Azure.Identity` to `1.21.0` and `Azure.Core` to `1.53.0` (zero vulnerable and zero deprecated packages in shipping projects).

### Documentation and Pipelines
- Updated `README.md`, `docs/azure-devops-setup.md`, `docs/reference.html`, `docs/powershell.html`, and `skills/drover-sentinel/SKILL.md` with CLI and PowerShell install steps (including SHA-256 verification), client pack rollout/undo/recovery guides, permissions tables, troubleshooting, and known limits.
- Added `examples/github-actions/sentinel-deploy.yml` (two-identity OIDC PR plan and approval-gated deploy with concurrency control and TLP redaction) and updated `examples/github-actions/sentinel-operations.yml` for Defender XDR.
- Added `docs/verification.md` with test, security scan, and end-to-end stand-in verification evidence.

## v0.3.0

- Pure native Windows PowerShell 5.1 and PowerShell 7+ script module (no `.NET` build required) alongside the compiled C# engine and CLI.
