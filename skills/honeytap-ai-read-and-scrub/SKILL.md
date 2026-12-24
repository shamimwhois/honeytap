---
name: honeytap-ai-read-and-scrub
description: "Auto-star (****************) or SHA-256 auto-hash (ht_sha256:...) traditional tokens, API keys, license keys, and credentials inside ANY file (including Laravel database/seeders, database/factories, migrations, SQL dumps, configs, and code) before git commit/push via Git Clean Filter, AND shield sensitive files and embedded tokens from LLM/VLM/AI read access using live PreToolUse/PostToolUse hooks and .cursorignore/.aiignore/.geminiignore. Use whenever protecting seeders, factories, or codebases from leaking tokens to GitHub or AI models."
license: MIT
metadata:
  author: shamimwhois
  version: "2.3.0"
  category: ai-read-and-scrub
---

# HoneyTap Auto-Star / SHA-256 Auto-Hash & LLM/VLM Read Shield

Ensure secrets and traditional tokens inside **any** file — including Laravel `database/seeders/*`, `database/factories/*`, `database/migrations/*`, SQL seeds, YAML/JSON configs, and source files — are **automatically starred or hashed** before reaching GitHub AND never exposed raw to LLM/VLM coding agents.

## 1. One-Command Full Protection (Auto-`.gitignore` + Git Auto-Scrub + AI Ignore)

```bash
# Auto-star tokens on git add/commit/push + shield .gitignore + shield .cursorignore/.aiignore/.geminiignore
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style star --ai-shield

# Or replace tokens with deterministic one-way SHA-256 hashes (ht_sha256:...) instead of stars
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield
```

### How Automatic Staging Scrubbing Works (Git Clean Filter)
1. `protect --auto-scrub` registers `filter.honeytap.clean` in `.git/config` using `process.execPath` (leaving `smudge` unset for zero-process checkout passthrough and keeping `required=true` fail-closed) and applies targeted text/source extension rules in `.git/info/attributes` while preserving any existing `.gitattributes` filters (such as Git LFS `filter=lfs`).
2. Whenever `git add` stages a text/source file (e.g., `database/seeders/AdminSeeder.php`, `database/factories/ApiClientFactory.php`, `config/services.php`, `*.sql`), Git pipes the file through `honeytap filter-clean`. Non-UTF-8 and binary files pass through byte-for-byte unchanged.
3. Every matched API key, commercial license key, Bearer/Basic token, Laravel Sanctum plain-text token, seeder/factory secret, or DB password is replaced with `****************` (`star`) or `ht_sha256:<24-hex>` (`hash`) inside the staged Git object — while keeping surrounding PHP/JS/SQL/URL syntax intact.
4. Already starred/hashed tokens are ignored by HoneyTap (`100%` idempotent), so `pre-commit` and `pre-push` pass cleanly. **Important**: Git's clean filter runs on staging (`git add`), not retroactively on already-committed history during `git push` — always run `honeytap scan --unpushed` before pushing. If the HoneyTap CLI path ever changes, manually detach the filter with `git config --local --remove-section filter.honeytap`.

## 2. In-Place Sanitization on Existing Files (`honeytap sanitize`)

Scrub existing Laravel seeders, factories, migrations, SQL files, or an entire repository directly:

```bash
# Preview what tokens would be starred or hashed (safe dry-run)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs sanitize database/seeders --style star
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs sanitize database/factories --style hash

# Apply in-place replacement on disk
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs sanitize . --style hash --write
```

## 3. Live LLM / VLM / AI Read Protection (3 Layers)

1. **`PreToolUse` Direct Read Block (`scripts/pre-tool-guard.mjs`)**: Hard-blocks (`deny`) AI tools (`read_file`, `view_file`, `view_file_outline`, `view_code_item`, `grep_search`) and shell commands (`cat .env`, `Get-Content .env`, `type license.key`, `printenv`, `Get-ChildItem Env:`) from ever accessing `.env`, private keys, credentials, or commercial license files.
2. **`PostToolUse` Live Star/Hash Redaction (`scripts/post-read-redact.mjs`)**: When an AI/LLM/VLM reads **any** regular source file (such as `database/seeders/UserSeeder.php` or `database/factories/TokenFactory.php`) that happens to contain a hardcoded token, HoneyTap intercepts the read result and overwrites it (`overwriteResult`) so every token is automatically starred (`****************`) or SHA-256 hashed (`ht_sha256:...`) before entering the AI model's context window.
3. **Cross-IDE AI Ignore Files (`honeytap ai-shield .`)**: Maintains marker-wrapped `.cursorignore`, `.aiignore`, and `.geminiignore` files so Cursor, Windsurf, JetBrains AI, Gemini CLI, and VLM indexers never ingest secret files.

## 4. Per-Project Style & Guard Configuration (`.honeytap.json`)

```json
{
  "mode": "balanced",
  "sanitizeStyle": "hash",
  "aiReadGuard": true,
  "conversationPermission": true,
  "autoScrubOnWrite": false,
  "ignorePaths": ["tests/fixtures/synthetic/*"],
  "ignoreRules": []
}
```
