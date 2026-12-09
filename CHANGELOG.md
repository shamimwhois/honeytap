# Changelog

All notable changes to **[HoneyTap — Zero-Leak Secret Shield](https://github.com/shamimwhois/honeytap)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.0.0] - 2026-12-09

### Added
- **Auto-Star (`****************`) & One-Way SHA-256 Auto-Hash (`ht_sha256:<24-hex>`) Engine (`lib/sanitizer.mjs`)**:
  - Scrubs API keys, traditional tokens, Laravel seeder/factory credentials, SQL seed tokens, DB/Git URI passwords (preserving URI syntax), and full multi-line PEM private key blocks inside **any** text file while preserving surrounding PHP, JS/TS, JSON, YAML, and SQL syntax.
  - 100% idempotent: `isLikelyPlaceholder()` in `lib/rules.mjs` recognizes `****************` and `ht_sha256:<hex>` so scrubbed files cleanly pass subsequent `honeytap scan` and Git hook checks.
  - New CLI command `honeytap sanitize [dir|file]` (alias `scrub`) supporting `--style star` (default) or `--style hash`, dry-run preview by default, `--write` (`O_NOFOLLOW` + canonical `realpathSync` containment), and `--json`.
- **Automatic Staging Git Clean Filter (`lib/git-hooks.mjs` + `honeytap filter-clean`)**:
  - `honeytap protect . --auto-scrub --style star` (or `--style hash`) and `honeytap install-hooks . --auto-scrub` install `filter.honeytap.clean` using `process.execPath` (leaving `smudge` unset for zero-process passthrough and keeping `required=true` fail-closed) into local Git config and targeted text/source patterns into worktree-safe `info/attributes` while preserving any existing `.gitattributes` filters (such as Git LFS).
  - Automatically stars or SHA-256 hashes detected tokens in staged text/source files (including Laravel `database/seeders/*`, `database/factories/*`, migrations, configs, and SQL) on `git add`, while passing binary and non-UTF-8 files byte-for-byte untouched and honoring `.honeytapignore`. (For already-committed unpushed history, run `honeytap scan --unpushed` and purge before pushing; manual filter detachment: `git config --local --remove-section filter.honeytap`.)
  - Cleanly removed by `honeytap uninstall-hooks`.
- **Live AI / LLM / VLM Read & Access Shield (`hooks.json`, `scripts/pre-tool-guard.mjs`, `scripts/post-read-redact.mjs`, `lib/ai-shield.mjs`)**:
  - **`PreToolUse` Read, Search & Shell Shield**: Hard-blocks (`deny` in balanced/strict, `force_ask` in advisory) AI file reads/searches (`read_file`, `view_file`, `view_file_outline`, `view_code_item`, `grep_search`) and shell dumps (`cat`, `type`, `Get-Content`, `head`, `tail`, `grep`, `Select-String`, `jq`, bare `env`, `printenv`, `Get-ChildItem Env:`, including commands with leading `VAR=val` assignments or symlink targets) targeting sensitive files or unredacted regular files containing raw tokens (and `grep_search` over directories containing unignored sensitive files), while keeping `.env.example` and `LICENSE` readable.
  - **`PostToolUse` On-the-Fly Read Redactor (`scripts/post-read-redact.mjs`)**: Inspects regular files read by `read_file`/`view_file` (respecting `StartLine`/`EndLine`) and returns `{"overwriteResult": ...}` with every detected token automatically starred or SHA-256 hashed before entering LLM/VLM context windows (emitting `{}` untouched for clean files).
  - **Cross-IDE AI Ignore Shield (`lib/ai-shield.mjs` + `honeytap ai-shield` / `protect --ai-shield`)**: Generates and maintains marker-delimited `.cursorignore`, `.aiignore`, and `.geminiignore` files (`O_NOFOLLOW`, symlink-safe, cleanly removable via `--remove`).
- **Expanded Detection Engine (45 → 55 Detectors in `lib/rules.mjs`)**:
  - Added 10 traditional-token & Laravel Seeder/Factory/SQL detectors (`HT-TRAD-001` – `HT-TRAD-010`): HTTP `Bearer` tokens, HTTP `Basic` Base64 credentials, PHP/JS/JSON/YAML/Env `*_token`/`*_secret` assignments, Laravel Sanctum plain-text `id|token` values, Laravel seeder/factory OAuth & API token fields, hardcoded `Hash::make()`/`bcrypt()` high-entropy password literals, traditional hex/base64 `SECRET`/`HMAC_SECRET` constants, SQL seed/dump token values, `X-Api-Key`/`X-Auth-Token`/`X-License-Key` headers, and SSH/cert passphrases.
- **New Skill, Expanded Guardrails, Configuration & Banner**:
  - Added Skill #6 [`honeytap-ai-read-and-scrub`](skills/honeytap-ai-read-and-scrub/SKILL.md) (6 total skills across all IDE manifests & `skills-catalog.json`).
  - Expanded [`rules/AGENTS.md`](rules/AGENTS.md) from 12 → **15 Always-On Zero-Leak Guardrails**.
  - Added `sanitizeStyle` (`"star" | "hash"`) and `aiReadGuard` (`boolean`) options in `.honeytap.json`.
  - Updated overview banner (`assets/banner.png`) to **v2.0.0** (6 Defense Layers, 55 Token Detectors, 6 Security Skills, 15 Zero-Leak Rules, LLM / VLM Read Shield, Auto-Star & SHA-256 Hash).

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

[2.0.0]: https://github.com/shamimwhois/honeytap/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/shamimwhois/honeytap/releases/tag/v1.0.0
