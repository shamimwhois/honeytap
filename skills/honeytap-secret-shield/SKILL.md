---
name: honeytap-secret-shield
description: "Master HoneyTap 5-layer zero-leak orchestrator protecting repositories from accidentally committing or pushing API keys, commercial license keys, private keys, database passwords, or .env files to GitHub. Use when setting up secret protection, running working-tree/staged/unpushed/history scans, configuring Balanced/Strict/Advisory modes (.honeytap.json), or auditing any repo before publishing."
license: MIT
metadata:
  author: shamimwhois
  version: "1.0.0"
  category: secret-shield
---

# HoneyTap Secret Shield — Master 5-Layer Orchestrator

Protect any repository so API keys, commercial license keys, private keys, cloud service accounts, and `.env` credentials **never** reach GitHub.

## The 5 Defense Layers

1. **Layer 1 — Live AI `PreToolUse` Guard (`hooks.json` + `scripts/pre-tool-guard.mjs`)**: Automatically inspects file writes/edits and `git add` / `git commit` / `git push` / `gh gist` / `gh release` commands in real time. Under default **Balanced Defense**:
   - Confirmed high-confidence secrets & tracked sensitive files -> **`deny`** (hard block).
   - Medium-confidence patterns & unignored sensitive files -> **`force_ask`** (explicit confirmation + `.gitignore` reminder).
   - Editing an already-gitignored `.env` -> **`allow`** (zero friction).
2. **Layer 2 — Automatic `.gitignore` Hardening & Safe Untracking**: `honeytap protect . --untrack` injects the marker-delimited `# >>> HoneyTap Secret Shield >>>` block into `.gitignore` and safely untracks already-tracked sensitive files via `git rm --cached` (never deleting files on disk).
3. **Layer 3 — Native Local Git Hooks (`pre-commit` & `pre-push`)**: `honeytap install-hooks .` blocks accidental leaks even when committing or pushing outside an AI IDE.
4. **Layer 4 — Zero-Dependency CLI Scanner (Text / JSON / SARIF 2.1.0)**: Scans working tree, staged diff, unpushed commits, or full Git history across **45 secret/license detectors** + **8 sensitive file rules** with automatic value redaction.
5. **Layer 5 — GitHub Actions Secret Gate & Push Protection**: `honeytap init-ci .` installs a SHA-pinned workflow uploading redacted SARIF findings to GitHub Code Scanning.

## Fast One-Command Repository Onboarding

```bash
# 1. Harden .gitignore, safely untrack any tracked secret files, and install Git pre-commit/pre-push hooks
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks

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
  "ignorePaths": ["tests/fixtures/synthetic-keys/*"],
  "ignoreRules": []
}
```

- `balanced` *(default)*: Hard-blocks (`deny`) confirmed secrets & tracked sensitive files; prompts (`force_ask`) on medium-confidence matches.
- `strict`: Hard-blocks (`deny`) every detected secret or sensitive file unless allowlisted in `.honeytapignore`.
- `advisory`: Always prompts (`force_ask`) without hard-blocking.

Scope intentional synthetic test fixtures via `.honeytapignore` or an inline `honeytap:ignore` comment on the specific line.

## Related HoneyTap Skills

- `honeytap-gitignore-guard` — Auto-ignore rules by stack & safe `git rm --cached` workflows.
- `honeytap-git-hooks-and-ci` — Local Git hooks, SHA-pinned GitHub Actions & GitHub Push Protection.
- `honeytap-incident-response` — Emergency credential rotation & `git filter-repo` history cleanup.
- `honeytap-env-and-vault-hygiene` — `.env.example` templates, secret managers & license-key injection.
