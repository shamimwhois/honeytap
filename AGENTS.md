# HoneyTap — Universal Cross-IDE Agent Instructions

**HoneyTap (`v2.0.0`)** is a zero-dependency 6-layer security shield preventing API keys, traditional tokens, Laravel seeder/factory credentials, commercial license keys, private keys, database passwords, and `.env` files from ever reaching GitHub or LLM/VLM context windows.

## Operating Contract

1. **Always-On Guardrails**: Follow [`rules/AGENTS.md`](rules/AGENTS.md) (**15 Zero-Leak Rules**) across every file read, write, edit, `git add`, `git commit`, and `git push`.
2. **Skills (`skills/*/SKILL.md`)**: Activate the relevant skill from [`skills-catalog.json`](skills-catalog.json) (`honeytap-secret-shield`, `honeytap-ai-read-and-scrub`, `honeytap-gitignore-guard`, `honeytap-git-hooks-and-ci`, `honeytap-incident-response`, `honeytap-env-and-vault-hygiene`).
3. **Engineering Subagents (`agents/*.md`)**: Delegate repository audits to `honeytap-secret-guardian` and already-pushed leak cleanup to `honeytap-incident-responder`.
4. **CLI Quick Reference**:
   - Full protection (`.gitignore` + safe untrack + Git hooks + Auto-Star/SHA-256 Git Clean Filter + AI ignore shield): `node bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield`
   - Scrub tokens in-place across any file (e.g., Laravel `database/seeders`, `database/factories`): `node bin/honeytap.mjs sanitize . --style star --write`
   - Scan with redacted output: `node bin/honeytap.mjs scan . --working-tree --fail-on-block`
   - Validate HoneyTap itself: `node scripts/validate-plugin.mjs`
