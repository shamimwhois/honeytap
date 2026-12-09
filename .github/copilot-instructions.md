# GitHub Copilot Instructions — HoneyTap Zero-Leak Secret Shield

Enforce the **15 Always-On Guardrails** in `rules/AGENTS.md` and activate skills in `skills/honeytap-*/SKILL.md`:

- Never hardcode live API keys, traditional Bearer/Sanctum/HMAC tokens, Laravel seeder/factory credentials, commercial license keys, private keys, JWTs, or database passwords in tracked files.
- Ensure `.env*`, `*.pem`, `*.key`, `*.p12`, `*.lic`, `license.key`, `*service-account*.json`, `credentials.json`, `auth.json`, and `*.tfvars` are ignored in `.gitignore` (`honeytap protect .`) AND hidden from AI indexing (`.cursorignore`, `.aiignore`, `.geminiignore` via `honeytap ai-shield .`).
- Use `honeytap sanitize . --style star --write` (or `--style hash --write`) or automatic staging scrubbing (`honeytap protect . --auto-scrub --style hash`) so tokens in tracked files (seeders, factories, configs, SQL) are automatically starred or SHA-256 hashed when staged.
- Never read raw sensitive files into LLM/VLM context, never run `git add -f` on sensitive files, and never echo raw secrets into terminal output, logs, or chat.
- If a secret was already pushed to GitHub, revoke/rotate it immediately BEFORE scrubbing history with `git filter-repo`.
