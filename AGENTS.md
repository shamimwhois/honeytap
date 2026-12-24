# HoneyTap — Universal Cross-IDE Agent Instructions

**HoneyTap (`v2.3.0`)** is a zero-dependency 6-layer security shield + **Multi-Scope Permission Control Center** (`once` / `conversation` / `permanent`, 12 opt-in permissions all disabled by default) + **Full Secret-Safe GitHub Automation** CLI (`review`, `ship`, `sync`, `pr`, `version`, `release`, `issues`, `ci`, `repo`, `branch`) with 65 secret detectors.

## Operating Contract

1. **Always-On Guardrails**: Follow [`rules/AGENTS.md`](rules/AGENTS.md) (**20 Zero-Leak, Conversation Permission & GitHub Automation Rules**) across every prompt, file read/write/edit, shell command, task completion, and GitHub operation.
2. **Skills (`skills/*/SKILL.md`)**: Activate the relevant skill from [`skills-catalog.json`](skills-catalog.json) (`honeytap-secret-shield`, `honeytap-github-automation`, `honeytap-conversation-permissions`, `honeytap-ai-read-and-scrub`, `honeytap-gitignore-guard`, `honeytap-git-hooks-and-ci`, `honeytap-incident-response`, `honeytap-env-and-vault-hygiene`).
3. **Engineering Subagents (`agents/*.md`)**: Delegate repository security audits to `honeytap-secret-guardian`, already-pushed leak cleanup to `honeytap-incident-responder`, and end-to-end GitHub Review → Fix → Ship → PR/Release automation to `honeytap-github-autopilot`.
4. **CLI Quick Reference**:
   - Full protection: `node bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield`
   - GitHub Automation: `node bin/honeytap.mjs gh status` | `gh mode ask|yes|auto|no` | `gh review .` | `gh ship . --pull -m "feat: ..."` | `gh version patch --tag` | `gh pr create` | `gh release create` | `gh ci status`
   - Per-conversation permissions: `node bin/honeytap.mjs permit allow read-redacted .env --ttl 30m` | `permit mode interactive` | `permit auto-scrub on --style hash` | `permit lock`
   - Redacted audit log: `node bin/honeytap.mjs audit-log --limit 25`
   - Validate HoneyTap itself: `node scripts/validate-plugin.mjs`
