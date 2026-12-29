# Changelog

All notable changes to Drover are documented here.

## v0.4.2 (2026-12-29)

### Windows PowerShell Fixes
- `Import-DroverBundle -PlanIn` no longer fails after it has made its changes on Windows PowerShell 5.1 ("The property 'ResourceId' cannot be found"). A plan saved by 5.1 failed the same way in PowerShell 7.
- `drover.ps1` runs when another copy of the Drover module is already loaded. It stopped with "The term 'Drover Drover' is not recognized".
- `drover.ps1 version` reports the module's version. It said 0.3.0.
- The CLI examples in the README work with the downloaded program, and the guides say that `examples/` comes with a clone.

## v0.4.1 (2026-12-29)

### Security and Reliability Fixes (Test Round 1)
- Disabled automatic HTTP redirect following across all owned C# `HttpClient` instances (`DroverInternal.CreateHttpClient`), PowerShell `HttpClient` instances (`New-DroverNoRedirectHttpClient`), and PowerShell `Invoke-RestMethod`/`Invoke-WebRequest` calls (`-MaximumRedirection 0`) so cross-host `302`/`307` redirects fail closed instead of sending request metadata to untrusted hosts or accepting spoofed empty responses. TAXII 2.1 preserves trailing `/objects/` and allows only same-origin redirects (up to 3 hops).
- Locked Defender YAML `queryFile` resolution strictly inside the pack/manifest root (`ResolveContainedFile`), blocking parent traversal (`..`), absolute paths, and direct or chained symbolic links escaping the pack while keeping sibling `../queries/*.kql` layouts within the pack working.
- Added depth (64) and node-count (50,000 / 100,000) limits to `DefenderDetectionLoader` and `DroverInternal.NormalizeYamlObject` to stop YAML alias expansion bombs, with offending file paths included in errors.
- Escaped raw HTML (`<`, `>`) and backticks in Markdown PR comments and summaries (`EscapeMd` and `ConvertTo-DroverMarkdownCell`) while keeping `<` and `>` readable inside Markdown code spans (`MdCode` and `ConvertTo-DroverMarkdownCodeSpan`).
- Rejected tampered state `ResourceId` values containing path separators, `..`, `?`, `%`, or control characters before `DELETE` and REST calls in C# (`ValidateResourceId`) and PowerShell prune.
- Changed `drover backup create` and `Backup-DroverWorkspace` so that when every restorable collection fails (for example `403 Forbidden` with zero restorable reads), no empty backup zip is written and the command fails with exit code `1` / a terminating error.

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
