---
name: honeytap-git-hooks-and-ci
description: "Configure local Git pre-commit and pre-push secret-blocking hooks, drop a SHA-pinned GitHub Actions HoneyTap secret scanning workflow with SARIF Code Scanning upload, and enable native GitHub Secret Scanning and Push Protection. Use when hardening local Git workflows or CI/CD pipelines against accidental secret pushes."
license: MIT
metadata:
  author: shamimwhois
  version: "2.0.0"
  category: hooks-and-ci
---

# HoneyTap Local Git Hooks, GitHub Actions CI & Push Protection

Stop secrets at every boundary: local developer workstation (even outside AI IDEs), Pull Request CI, and GitHub server-side Push Protection.

## 1. Install Native Local Git Hooks (`pre-commit` & `pre-push`)

Chains non-destructively inside `.git/hooks/pre-commit` and `.git/hooks/pre-push` (honors `core.hooksPath`, preserves existing user hooks, works on Windows Git Bash, macOS, and Linux):

```bash
# Install both pre-commit (scans --staged) and pre-push (scans --unpushed)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs install-hooks .

# Cleanly remove only HoneyTap's marker blocks when needed
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs uninstall-hooks .
```

## 2. Add SHA-Pinned GitHub Actions Secret Gate (`honeytap init-ci`)

Generate `.github/workflows/honeytap-secret-scan.yml` pinned to full 40-character commit SHAs with minimal top-level `permissions: contents: read` (and job-scoped `security-events: write` for SARIF upload):

```bash
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs init-ci .
```

The workflow runs on every `push` to `main` and every `pull_request`:
- Blocks PRs containing any confirmed secret or tracked sensitive file (`--fail-on-block`).
- Exports redacted SARIF 2.1.0 findings so alerts appear in GitHub's **Security -> Code scanning** tab without exposing raw secret strings.
- Prevents `--no-verify` local hook bypasses from ever merging into `main`.

## 3. Enable Native GitHub Push Protection (Server-Side Last Line of Defense)

For every GitHub repository (especially public repos and organization repos):

1. Open **Settings -> Code security and analysis**.
2. Enable **Secret scanning** and **Push protection** (blocks pushes containing recognized provider tokens at the Git server before refs update).
3. Enable **Block command-line pushes that expose your personal email** and require signed/verified commits on protected branches (`main`).
4. Verify via GitHub CLI:
   ```bash
   gh api repos/{owner}/{repo} --jq '.security_and_analysis'
   ```
