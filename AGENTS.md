# HoneyTap — Universal Cross-IDE Agent Instructions

**HoneyTap (`v1.0.0`)** is a zero-dependency 5-layer security shield preventing API keys, commercial license keys, private keys, database passwords, and `.env` files from ever being committed or pushed to GitHub.

## Operating Contract

1. **Always-On Guardrails**: Follow [`rules/AGENTS.md`](rules/AGENTS.md) across every file write, edit, `git add`, `git commit`, and `git push`.
2. **Skills (`skills/*/SKILL.md`)**: Activate the relevant skill from [`skills-catalog.json`](skills-catalog.json) (`honeytap-secret-shield`, `honeytap-gitignore-guard`, `honeytap-git-hooks-and-ci`, `honeytap-incident-response`, `honeytap-env-and-vault-hygiene`).
3. **Engineering Subagents (`agents/*.md`)**: Delegate repository audits to `honeytap-secret-guardian` and already-pushed leak cleanup to `honeytap-incident-responder`.
4. **CLI Quick Reference**:
   - Auto-shield `.gitignore`, untrack tracked sensitive files, and install Git hooks: `node bin/honeytap.mjs protect . --untrack --git-hooks`
   - Scan with redacted output: `node bin/honeytap.mjs scan . --working-tree --fail-on-block`
   - Validate HoneyTap itself: `node scripts/validate-plugin.mjs`
