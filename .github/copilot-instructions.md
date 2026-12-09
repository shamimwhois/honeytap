# GitHub Copilot Instructions — HoneyTap Zero-Leak Secret Shield

Enforce the **12 Always-On Guardrails** in `rules/AGENTS.md` and activate skills in `skills/honeytap-*/SKILL.md`:

- Never hardcode live API keys, commercial license keys, private keys, JWTs, or database passwords in tracked files.
- Ensure `.env*`, `*.pem`, `*.key`, `*.p12`, `*.lic`, `license.key`, `*service-account*.json`, `credentials.json`, `auth.json`, and `*.tfvars` are ignored in `.gitignore` (`honeytap protect .`) while keeping `.env.example` and `LICENSE` tracked.
- Never run `git add -f` on sensitive files; untrack already-tracked sensitive files safely with `git rm --cached`.
- Never echo raw secrets into terminal output, logs, or chat; always use HoneyTap's redacted scanner (`honeytap scan --staged --fail-on-block`).
- If a secret was already pushed to GitHub, revoke/rotate it immediately BEFORE scrubbing history with `git filter-repo`.
