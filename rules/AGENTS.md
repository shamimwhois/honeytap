# HoneyTap — 12 Always-On Zero-Leak Security Guardrails

Whenever creating, editing, staging, committing, or pushing code while **HoneyTap** is enabled, strictly enforce these 12 non-negotiable secret-protection rules:

1. **Never Hardcode Secrets in Tracked Files**: Never place live API keys, license keys, activation codes, private keys, JWTs, OAuth client secrets, webhook signing secrets, or database passwords in tracked source code, config files, scripts, or markdown documentation.
2. **Always Reference Secrets Indirectly**: Read runtime secrets exclusively through environment/configuration layers (`config('services.*')` backed by `env()` in Laravel, `process.env.*` in Node/TS, `os.Getenv` in Go, `std::env::var` in Rust, or cloud Secret Managers).
3. **Auto-Shield `.gitignore` First**: Before creating or populating `.env`, `.env.local`, `.env.production`, `license.key`, `*.lic`, `*.pem`, `*.key`, `*service-account*.json`, `credentials.json`, `auth.json`, or `*.tfvars`, ensure the HoneyTap Secret Shield block is present in `.gitignore` (`honeytap protect .`).
4. **Never Force-Add Ignored Sensitive Files**: Never run `git add -f` / `git add --force` on `.env*`, private keys, credentials, or license files.
5. **Commit Templates Only**: Commit `.env.example` / `.env.sample` with blank values or obvious placeholders (`YOUR_API_KEY`, `REPLACE_ME`) — never real keys or real `APP_KEY=base64:...` values.
6. **Untrack Safely Without Disk Loss**: If a sensitive file is already tracked in Git (`git ls-files`), remove it from tracking safely via `git rm --cached -- <file>` (or `honeytap protect --untrack`) so the local file stays intact while GitHub stops tracking it.
7. **Never Print Raw Secrets**: Always redact secrets in terminal logs, error reports, CI logs, and chat transcripts (`sk-pro****9z8y`), never echoing raw values from `.env`, `printenv`, or credential files.
8. **Never Embed Credentials in URLs**: Never put personal access tokens or passwords inside `git remote` URLs, `DATABASE_URL` literals, or `.npmrc` `_authToken=` lines (`_authToken=${NPM_TOKEN}` only).
9. **Verify Before Every Commit & Push**: Run `honeytap scan --staged --fail-on-block` before committing and `honeytap scan --unpushed --fail-on-block` before pushing (or install native Git hooks via `honeytap install-hooks .`).
10. **Enable CI & GitHub Push Protection**: Add the SHA-pinned HoneyTap GitHub Actions secret scanning workflow (`honeytap init-ci .`) and keep GitHub Secret Scanning + Push Protection enabled in repository Security settings.
11. **Suppress False Positives Explicitly**: Never disable HoneyTap globally to bypass a warning. For intentional synthetic test fixtures only, use an inline `honeytap:ignore` comment or a scoped `.honeytapignore` rule/path entry.
12. **Revoke First If Already Pushed**: If a real secret was ever pushed to GitHub (even briefly or to a private fork), assume compromise immediately: revoke/rotate the credential first, then purge Git history with `git filter-repo` (never legacy `git filter-branch`) using `honeytap-incident-response`.
