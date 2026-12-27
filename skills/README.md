# Drover agent skills

Skills that let coding/ops agents (Claude Code, Codex, Cursor, Copilot, etc.) drive the `drover` CLI to manage
Microsoft Sentinel and respond to threats quickly and safely.

| Skill | Use it for |
|---|---|
| [`drover-sentinel`](drover-sentinel/SKILL.md) | Command reference: auth, workspace targeting, `--json`/`--dry-run`, exit codes, every command |
| [`drover-threat-response`](drover-threat-response/SKILL.md) | Incident playbook: add a detection, push/revoke IOCs, silence a noisy rule, roll back |
| [`drover-rule-authoring`](drover-rule-authoring/SKILL.md) | Write analytic rule YAML that passes validation first time |

## Install

Claude Code (per user or per project):

```bash
mkdir -p ~/.claude/skills && cp -R skills/drover-* ~/.claude/skills/        # all projects
mkdir -p .claude/skills  && cp -R skills/drover-* .claude/skills/           # this repo only
```

Other agents that read `SKILL.md` folders (Codex, Cursor, OpenCode, ...): copy the same folders into their skills
directory (commonly `~/.agents/skills/`). Agents without skill support can be pointed at
[`AGENTS.md`](../AGENTS.md), which links here.

## Agent-facing CLI surface

```bash
drover rules list|show|enable|disable|delete ... [--json] [--dry-run]
drover ti add|revoke <indicator...> [--json] [--dry-run]
drover import analytic-rules <glob> [--dry-run] [--enable|--disable]
```

Exit codes: `0` ok, `1` failure, `2` validation/lint/health/strict conversion failed, `3` RBAC preflight failed, `4` rule selector not found or ambiguous, `5` drift found, `6` destructive changes require `--yes` or `--plan-in` (defaulted safely to dry-run preview).
Destructive operations require explicit flags (`rules delete --yes`, `apply --prune --yes`, `--all-matches` for multi-rule selectors), and
`rules delete` writes a re-importable YAML backup first.
