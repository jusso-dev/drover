# Agent guide

## Using Drover (operating Microsoft Sentinel)

Read the skills in [`skills/`](skills/README.md) before running `drover` against a workspace:

- `skills/drover-sentinel/SKILL.md` - command reference, auth, `--json`, `--dry-run`, exit codes.
- `skills/drover-threat-response/SKILL.md` - fast, reversible incident playbook.
- `skills/drover-rule-authoring/SKILL.md` - analytic rule YAML format and validation codes.

Non-negotiables: confirm the target workspace, dry-run before every write, prefer `rules disable` over
`rules delete`, never pass `--yes`/`--all-matches`/`--prune`/`--skip-validation` without the user asking.

## Working on the Drover codebase

- Build: `pwsh ./build.ps1 -SkipTests` (needs .NET 10 SDK and PowerShell 7.6+).
- Test: `dotnet test tests/Drover.Core.Tests`.
- Layout: `src/Drover.Core` (loaders, validation, REST client, orchestration), `src/Drover.Cli` (`drover` CLI),
  `src/Drover.PowerShell` (cmdlets), `module/Drover` (PowerShell module manifest), `azure-pipelines/` (pipeline templates),
  `azure-devops-extension/`. Pipelines must never fetch, echo or `setsecret` an access token.
- New CLI commands: add to the switch in `src/Drover.Cli/Program.cs`, support `--json` and `--dry-run` for anything
  that writes, add tests using `InMemorySentinelClient`, and update `skills/drover-sentinel/SKILL.md`.
