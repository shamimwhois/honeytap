---
name: honeytap-secret-shield
description: "Master HoneyTap 6-layer zero-leak orchestrator protecting repositories from accidentally committing, pushing, or exposing API keys, traditional tokens, Laravel seeder/factory credentials, commercial license keys, private keys, or .env files to GitHub or LLM/VLM models. Use when setting up secret protection, running working-tree/staged/unpushed/history scans, enabling auto-star/SHA-256 scrubbing, configuring .honeytap.json, or auditing any repo before publishing."
license: MIT
metadata:
  author: shamimwhois
  version: "2.3.0"
  category: secret-shield
---

# HoneyTap Secret Shield — Master 6-Layer Orchestrator

Protect any repository so API keys, traditional tokens, Laravel seeder/factory credentials, commercial license keys, private keys, cloud service accounts, and `.env` credentials **never** reach GitHub or leak into LLM/VLM context windows.

## The 6 Defense Layers

1. **Layer 1 — Live AI `PreToolUse` & `PostToolUse` Read/Write/Git Shield (`hooks.json` + `scripts/pre-tool-guard.mjs` + `scripts/post-read-redact.mjs`)**: Automatically inspects file writes/edits, file reads/searches, and shell/Git commands in real time. Under default **Balanced Defense**:
   - AI reads/searches (`read_file`, `view_file`, `grep_search`, `view_code_item`) or shell dumps (`cat .env`, `FOO=1 cat .env`, bare `env`, `printenv`, `Get-ChildItem Env:`) targeting sensitive files (or symlinks to them) -> **`deny`**. Unredacted shell reads (`cat`) or single-file `grep_search` on ordinary files containing raw tokens (and `grep_search` over directories with unignored `.env` files) are also blocked (`deny`) with a prompt to use auto-redacted `read_file` or `honeytap sanitize`.
   - AI reads (`read_file`/`view_file`) on regular files (e.g., Laravel `database/seeders/*`, `database/factories/*`, SQL seeds, configs) containing tokens -> automatically starred (`****************`) or SHA-256 hashed (`ht_sha256:...`) via `PostToolUse` `overwriteResult` before entering LLM/VLM context.
   - Confirmed high-confidence secrets & tracked sensitive files on write/git -> **`deny`**; medium-confidence -> **`force_ask`**; already-gitignored `.env` edits -> **`allow`**.
2. **Layer 2 — Automatic `.gitignore` Hardening, Safe Untracking & Cross-IDE AI Ignore Shield**: `honeytap protect . --untrack --ai-shield` injects `# >>> HoneyTap Secret Shield >>>` into `.gitignore`, generates `.cursorignore` / `.aiignore` / `.geminiignore`, and safely untracks tracked secret files via `git rm --cached`.
3. **Layer 3 — Automatic Auto-Star / SHA-256 Auto-Hash Scrubber (`sanitize` + Git Clean Filter)**: `honeytap protect . --auto-scrub --style star` (or `--style hash`) installs `filter.honeytap.clean` so tokens in staged text/source files are automatically starred or SHA-256 hashed on `git add` (before new commits), preserving existing `.gitattributes` filters like Git LFS. Note: Git's clean filter runs on staging, not retroactively on existing commits during `git push` — always run `honeytap scan --unpushed` and clean any already-committed secrets before pushing (plus on-demand `honeytap sanitize . --style star --write` or `--style hash --write`). See `honeytap-ai-read-and-scrub`.
4. **Layer 4 — Native Local Git Hooks (`pre-commit` & `pre-push`)**: `honeytap install-hooks .` blocks accidental leaks even when committing or pushing outside an AI IDE.
5. **Layer 5 — Zero-Dependency CLI Scanner (Text / JSON / SARIF 2.1.0)**: Scans working tree, staged diff, unpushed commits, or full Git history across **55 secret/token/Laravel detectors** + **8 sensitive file rules** with automatic value redaction.
6. **Layer 6 — GitHub Actions Secret Gate & Push Protection**: `honeytap init-ci .` installs a SHA-pinned workflow uploading redacted SARIF findings to GitHub Code Scanning.

## Fast One-Command Repository Onboarding

```bash
# 1. Full 6-layer protection: .gitignore + safe untrack + Git hooks + Auto-Scrub Clean Filter + AI ignore shield
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield

# 2. Scan the working tree + git history for existing leaks (all values redacted)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --working-tree --fail-on-block
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --history --max-commits 100

# 3. Drop the SHA-pinned GitHub Actions secret scanning workflow
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs init-ci .
```

## Project Configuration (`.honeytap.json` & `.honeytapignore`)

Customize enforcement strictness per repository with `.honeytap.json`:

```json
{
  "mode": "balanced",
  "sanitizeStyle": "star",
  "aiReadGuard": true,
  "conversationPermission": true,
  "autoScrubOnWrite": false,
  "promptSecretGuard": true,
  "defaultPermissionTtlMinutes": 30,
  "ignorePaths": ["tests/fixtures/synthetic-keys/*"],
  "ignoreRules": []
}
```

- `balanced` *(default)*: Hard-blocks (`deny`) confirmed secrets & tracked sensitive files; prompts (`force_ask`) on medium-confidence matches.
- `interactive`: Prompts (`force_ask`) inside the conversation on recoverable blocks so the user chooses per action.
- `auto-scrub`: Automatically stars or SHA-256 hashes detected tokens on write/edit via native `overwrite`.
- `strict`: Hard-blocks (`deny`) every detected secret or sensitive file unless allowlisted in `.honeytapignore`.
- `advisory`: Always prompts (`force_ask`) without hard-blocking.

Scope intentional synthetic test fixtures via `.honeytapignore` or an inline `honeytap:ignore` comment on the specific line.

## Related HoneyTap Skills

- `honeytap-conversation-permissions` — Dynamic per-chat permission grants (`read-redacted`, `read-keys`, `auto-scrub`, `mode`, `style`, `lock`), `PreInvocation` directives & redacted audit log.
- `honeytap-ai-read-and-scrub` — Auto-Star / SHA-256 scrubbing & LLM/VLM read shield.
- `honeytap-gitignore-guard` — Auto-ignore rules by stack & safe `git rm --cached` workflows.
- `honeytap-git-hooks-and-ci` — Local Git hooks, SHA-pinned GitHub Actions & GitHub Push Protection.
- `honeytap-incident-response` — Emergency credential rotation & `git filter-repo` history cleanup.
- `honeytap-env-and-vault-hygiene` — `.env.example` templates, secret managers & license-key injection.
