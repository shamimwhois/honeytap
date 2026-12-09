# Changelog

All notable changes to **[HoneyTap — Zero-Leak Secret Shield](https://github.com/shamimwhois/honeytap)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-12-09

### Added
- **5-Layer Zero-Leak Secret Shield (`Balanced Defense` default)**:
  - **Core Engine (`lib/rules.mjs`, `lib/scanner.mjs`, `lib/gitignore.mjs`, `lib/git-hooks.mjs`)**: Zero-dependency Node 22+ ESM engine with **45 high-precision secret & commercial license detectors** (AWS, GCP, Azure, Cloudflare, Vault, Terraform, GitHub, GitLab, npm, PyPI, Docker, OpenAI, Anthropic, OpenRouter, Hugging Face, Groq, Replicate, Perplexity/xAI, Stripe, Razorpay, Shopify, Square, PayPal/bKash/Binance, Slack, Discord, SendGrid, Resend/Linear/Notion, Telegram, Twilio, PEM/OpenSSH/PGP private keys, DB/broker password URIs, Laravel `APP_KEY`, JWTs, segmented & named license keys, Shannon-entropy generic secrets), **8 sensitive file rules** (`.env*`, private keys/certs, cloud service accounts, commercial `.lic`/`license.key`, registry auth, Terraform state/tfvars, DB dumps), placeholder & `honeytap:ignore` filtering, and **100% mandatory secret redaction** across all outputs (Text, JSON, SARIF 2.1.0).
  - **Layer 1 — Live AI `PreToolUse` Secret & Git Guard (`hooks.json` + `scripts/pre-tool-guard.mjs`)**: Real-time interception of file writes/edits (`deny` on confirmed secrets/tracked sensitive files, `force_ask` on medium-confidence/unignored sensitive files, `allow` on properly gitignored local `.env`) and shell Git/GitHub publishing commands (`git add -f`, `git commit`, `git push`, `gh gist create`, `gh release upload`).
  - **Layer 2 — Automatic `.gitignore` Hardening & Safe Untracking**: Marker-delimited `# >>> HoneyTap Secret Shield >>>` block preserving `.env.example` and `LICENSE`, plus safe `git rm --cached` untracking (`honeytap protect . --untrack`) keeping local files intact on disk.
  - **Layer 3 — Native Cross-Platform Git Hooks**: Non-destructive marker-chained `.git/hooks/pre-commit` (`--staged`) and `.git/hooks/pre-push` (`--unpushed`) hooks (`honeytap install-hooks` / `uninstall-hooks`).
  - **Layer 4 — Unified Zero-Dependency CLI (`bin/honeytap.mjs`)**: Supports `protect`, `ignore`, `scan`, `install-hooks`, `uninstall-hooks`, `init-ci`, and `install-ide`.
  - **Layer 5 — SHA-Pinned GitHub Actions CI Template (`templates/honeytap-secret-scan.yml`)**: SARIF 2.1.0 upload to GitHub Code Scanning + PR blocking.
- **5 Progressive-Disclosure Skills (`skills/*/SKILL.md`), 2 Security Subagents (`agents/*.md`), and 12 Always-On Rules (`rules/AGENTS.md`)**:
  - `honeytap-secret-shield`, `honeytap-gitignore-guard`, `honeytap-git-hooks-and-ci`, `honeytap-incident-response`, `honeytap-env-and-vault-hygiene`, `honeytap-secret-guardian`, `honeytap-incident-responder`.
- **Universal Cross-IDE Packaging**:
  - Full `agentskills.io` / `npx skills add` support plus native manifests for **Antigravity** (`plugin.json`), **Cursor** (`.cursor-plugin/plugin.json` + `.cursor/rules/honeytap-secret-shield.mdc`), **OpenCode V1 & V2** (`index.js` + `.opencode/plugins/honeytap.js`), **Claude Code** (`.claude-plugin/`), **OpenAI Codex** (`.codex-plugin/`), **Gemini CLI** (`gemini-extension.json` + `GEMINI.md`), **GitHub Copilot** (`.github/copilot-instructions.md`), and universal `AGENTS.md`.
- **Brand Assets & Validator**: Custom SVG shield logo (`assets/logo.svg`), dark Swiss bento banner (`assets/banner.png`), and full automated test suite (`scripts/validate-plugin.mjs`).

### Hardened (CodeRabbit CLI Review Findings Resolved — 12/12)
- Upgraded `assertWithinBase()` and added `writeFileNoFollow()` in `bin/honeytap.mjs` to reject symlinked ancestors/targets and canonical `realpathSync` escapes before any write.
- Fixed `scanUnpushed()` in `lib/scanner.mjs` to use `HEAD --not --remotes` when no upstream exists (removing the silent 50-commit cap), added `--root` to `git diff-tree` so root commits are always scanned, and switched Git path listing to NUL-delimited `-z` parsing so non-ASCII filenames are never skipped.
- Updated `resolveHooksDir()` in `lib/git-hooks.mjs` to use `rev-parse --git-path hooks` and `rev-parse --show-toplevel` so linked Git worktrees and subdirectories install hooks into the exact directory Git executes.
- Replaced leading `\b` with `(?<![A-Za-z0-9])` on variable-assignment detectors in `lib/rules.mjs` so prefixed names like `DJANGO_SECRET_KEY`, `APP_ADMIN_PASSWORD`, and `MY_LICENSE_KEY` are reliably caught.
- Hardened `scripts/pre-tool-guard.mjs` to reconstruct and scan full post-edit file content (closing split-secret partial-edit bypasses), parse Git global options like `git -C /repo push`, and scan actual local file contents (not just filenames) on `gh release upload` and `gh gist create`.
- Updated `skills/honeytap-incident-response/SKILL.md` to save and restore the credential-free `origin` remote URL after `git filter-repo`.
- Added `actions: read` and `package-manager-cache: false` to `templates/honeytap-secret-scan.yml` (plus `package-manager-cache: false` in `.github/workflows/ci.yml` and `release.yml`) for private-repo SARIF upload and lockfile-free consumer repos.

---

[1.0.0]: https://github.com/shamimwhois/honeytap/releases/tag/v1.0.0
