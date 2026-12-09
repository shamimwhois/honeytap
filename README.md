<p align="center">
  <img src="assets/banner.png" alt="HoneyTap Zero-Leak Secret Shield, Auto-.gitignore &amp; Multi-IDE Push Protection Overview (v1.0.0)" width="100%" />
</p>

<h1 align="center">HoneyTap — Zero-Leak Secret Shield</h1>

<p align="center">
  <a href="https://github.com/shamimwhois/honeytap"><img src="https://img.shields.io/badge/GitHub-shamimwhois%2Fhoneytap-181717?style=flat&logo=github" alt="GitHub Repository" /></a>
  <a href="https://github.com/shamimwhois/honeytap/actions/workflows/ci.yml"><img src="https://github.com/shamimwhois/honeytap/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/shamimwhois/honeytap/releases/latest"><img src="https://img.shields.io/badge/version-1.0.0-F59E0B.svg" alt="Version 1.0.0" /></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Node.js-22%2B%20Zero%20Deps-10B981?logo=nodedotjs&logoColor=white" alt="Zero Dependencies Node 22+" /></a>
  <a href="#multi-ide-installation"><img src="https://img.shields.io/badge/npx%20skills%20add-79%2B%20AI%20IDEs-0A0A0A?logo=vercel&logoColor=white" alt="npx skills add 79+ IDEs" /></a>
  <a href="#the-5-defense-layers"><img src="https://img.shields.io/badge/Defense-Balanced%20(deny%20%2B%20force__ask)-EF4444" alt="Balanced Defense" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E" alt="MIT License" /></a>
</p>

<p align="center">
  A zero-dependency, 5-layer security plugin &amp; universal multi-IDE skill pack ensuring <strong>API keys</strong>, <strong>commercial license keys</strong>, <strong>private keys</strong>, <strong>database passwords</strong>, and <strong><code>.env</code> credentials</strong> are automatically ignored by Git/GitHub and never committed or pushed publicly.
</p>

<p align="center">
  <a href="#the-5-defense-layers">5 Defense Layers</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#multi-ide-installation">Multi-IDE Setup</a> ·
  <a href="#bundled-skills--agents">Skills &amp; Agents</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

## The 5 Defense Layers

`.gitignore` alone cannot stop hardcoded API keys inside tracked code, already-tracked `.env` files, or `git add -f`. **HoneyTap** combines five interlocking guardrails with **Balanced Defense** by default:

```mermaid
flowchart LR
    Dev["Developer / AI Agent"] --> L1["Layer 1: Live AI PreToolUse Guard<br/>Blocks secrets on write &amp; git add / commit / push"]
    L1 --> L2["Layer 2: Auto-.gitignore &amp; Safe Untrack<br/>Shields .env, keys, certs &amp; licenses · git rm --cached"]
    L2 --> L3["Layer 3: Native Local Git Hooks<br/>pre-commit (--staged) &amp; pre-push (--unpushed)"]
    L3 --> L4["Layer 4: Zero-Dep CLI Scanner<br/>45 detectors · 8 file rules · Redacted Text / JSON / SARIF"]
    L4 --> L5["Layer 5: GitHub Actions &amp; Push Protection<br/>SHA-pinned SARIF CI + Server-side GitHub Push Protection"]
```

| Layer | Enforcement Mode (Balanced Default) | What It Stops |
| :--- | :--- | :--- |
| **1 · Live AI `PreToolUse` Guard** | `deny` (confirmed secrets / tracked sensitive files / `git add -f`) · `force_ask` (medium-confidence / unignored `.env`) · `allow` (already-gitignored local `.env`) | Hardcoded secrets written by AI agents + accidental `git add`, `git commit`, `git push`, `gh gist`, or `gh release upload` leaks. |
| **2 · Auto-`.gitignore` & Safe Untrack** | Marker-delimited `# >>> HoneyTap Secret Shield >>>` block + safe `git rm --cached` | Ensures `.env*`, `*.pem`, `*.key`, `*.p12`, `*.lic`, `license.key`, `*service-account*.json`, `credentials.json`, `auth.json`, `*.tfvars`, and DB dumps are ignored by GitHub while keeping `.env.example` and `LICENSE` tracked and local files intact on disk. |
| **3 · Native Git Hooks** | Cross-platform `.git/hooks/pre-commit` & `pre-push` | Blocks accidental commits and pushes made manually outside any AI editor (terminal, VS Code Source Control, GitHub Desktop). |
| **4 · Zero-Dep CLI Scanner** | 45 secret/license detectors + 8 sensitive file rules · **100% Redacted Output** | Scans working tree, staged changes, unpushed commits, and Git history without ever echoing a raw secret value; exports Text, JSON, or SARIF 2.1.0. |
| **5 · GitHub Actions CI & Push Protection** | SHA-pinned `.github/workflows/honeytap-secret-scan.yml` | Blocks `--no-verify` bypasses in Pull Requests and uploads redacted SARIF alerts to GitHub's Security tab. |

---

## Quick Start

Protect any repository in one command (hardens `.gitignore`, safely untracks already-tracked sensitive files via `git rm --cached`, and installs Git `pre-commit`/`pre-push` hooks):

```bash
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks
```

Run a redacted secret scan before committing or pushing:

```bash
# Scan working tree (unignored sensitive files + secrets in tracked code)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --working-tree --fail-on-block

# Scan staged changes or unpushed commits
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --staged --fail-on-block
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --unpushed --fail-on-block

# Audit Git history and export redacted SARIF 2.1.0
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --history --max-commits 100
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --working-tree --format sarif > honeytap.sarif
```

---

## CLI Reference

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `honeytap protect [dir]` | Inject/update `# >>> HoneyTap Secret Shield >>>` in `.gitignore` | `--untrack`, `--git-hooks`, `--ignore <p1,p2>`, `--dry-run`, `--json` |
| `honeytap ignore <patterns...>` | Add custom sensitive files/patterns to HoneyTap's `.gitignore` block | `--target <dir>`, `--untrack`, `--dry-run`, `--json` |
| `honeytap scan [dir]` | Scan for 45 secret/license patterns & 8 sensitive file classes (always redacted) | `--working-tree`, `--staged`, `--unpushed`, `--history`, `--format text\|json\|sarif`, `--mode balanced\|strict\|advisory`, `--fail-on-block`, `--fail-on-any` |
| `honeytap install-hooks [dir]` | Chain cross-platform Git `pre-commit` & `pre-push` hooks | `--dry-run`, `--json` |
| `honeytap uninstall-hooks [dir]` | Strip only HoneyTap blocks from Git hooks cleanly | `--dry-run`, `--json` |
| `honeytap init-ci [dir]` | Drop SHA-pinned `.github/workflows/honeytap-secret-scan.yml` | `--dry-run`, `--json` |
| `honeytap install-ide [opts]` | Install HoneyTap skills/rules/agents into other AI IDEs | `--all`, `--skill <slugs>`, `-a <ids>`, `--project`/`--global`, `--with-rules`, `--with-agents`, `--uninstall`, `--list` |

---

## Multi-IDE Installation

HoneyTap ships as a single universal package compatible with **Antigravity**, **`npx skills add` (`79+` agents)**, **Cursor**, **OpenCode (V1 & V2)**, **Claude Code**, **OpenAI Codex**, **Google Gemini CLI**, **GitHub Copilot**, **Windsurf**, **Cline**, **Roo Code**, **Kiro CLI**, and **Trae**:

| Editor / Agent | Native Manifest / Channel | Setup Command |
| :--- | :--- | :--- |
| **Google Antigravity** | [`plugin.json`](plugin.json) + [`hooks.json`](hooks.json) + [`rules/AGENTS.md`](rules/AGENTS.md) | Installed at `~/.gemini/config/plugins/honeytap` (active immediately) |
| **79+ AI Agents (`skills.sh`)** | `skills/*/SKILL.md` (`agentskills.io` spec) | `npx skills add https://github.com/shamimwhois/honeytap` |
| **Bundled Multi-IDE CLI** | [`bin/honeytap.mjs`](bin/honeytap.mjs) + [`skills-catalog.json`](skills-catalog.json) | `node bin/honeytap.mjs install-ide --all -a cursor,opencode,claude-code -y` |
| **Cursor** | [`.cursor-plugin/plugin.json`](.cursor-plugin/plugin.json) + [`.cursor/rules/honeytap-secret-shield.mdc`](.cursor/rules/honeytap-secret-shield.mdc) | `npx skills add https://github.com/shamimwhois/honeytap -a cursor` |
| **OpenCode (V1 & V2)** | [`index.js`](index.js) + [`.opencode/plugins/honeytap.js`](.opencode/plugins/honeytap.js) | Add `"honeytap@git+https://github.com/shamimwhois/honeytap.git"` to `opencode.json` (supports `HONEYTAP_SKILLS_ONLY`) |
| **Claude Code** | [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) + [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json) | `/plugin marketplace add shamimwhois/honeytap` then `/plugin install honeytap@honeytap-marketplace` |
| **OpenAI Codex / Gemini CLI / Copilot** | [`.codex-plugin/plugin.json`](.codex-plugin/plugin.json), [`gemini-extension.json`](gemini-extension.json), [`.github/copilot-instructions.md`](.github/copilot-instructions.md), [`AGENTS.md`](AGENTS.md) | `npx skills add https://github.com/shamimwhois/honeytap -a codex -a gemini-cli -a github-copilot` |

---

## Bundled Skills & Agents

### 5 Progressive-Disclosure Security Skills
| # | Skill | Focus |
| :-: | :--- | :--- |
| 1 | [`honeytap-secret-shield`](skills/honeytap-secret-shield/SKILL.md) | Master 5-layer zero-leak workflow (`protect`, `scan`, Balanced/Strict/Advisory modes, `.honeytap.json`). |
| 2 | [`honeytap-gitignore-guard`](skills/honeytap-gitignore-guard/SKILL.md) | Automatic `.gitignore` hardening across stacks + safe `git rm --cached` untracking without deleting local files. |
| 3 | [`honeytap-git-hooks-and-ci`](skills/honeytap-git-hooks-and-ci/SKILL.md) | Local Git `pre-commit`/`pre-push` hooks, SHA-pinned GitHub Actions SARIF workflow & GitHub Push Protection. |
| 4 | [`honeytap-incident-response`](skills/honeytap-incident-response/SKILL.md) | Emergency credential rotation checklists by provider + safe `git filter-repo` history cleanup. |
| 5 | [`honeytap-env-and-vault-hygiene`](skills/honeytap-env-and-vault-hygiene/SKILL.md) | `.env.example` templates, config indirection, Composer/npm/license CI injection & OIDC federation. |

### 2 Specialized Security Subagents
1. **[`honeytap-secret-guardian`](agents/honeytap-secret-guardian.md)**: Autonomous Pre-Push & Repository Secret Auditor producing redacted audit reports and `.gitignore` remediation plans.
2. **[`honeytap-incident-responder`](agents/honeytap-incident-responder.md)**: Secret Leak Containment & Git History Purge Specialist guiding provider rotation and `git filter-repo` scrubbing.

---

## Configuration

Optional per-repository `.honeytap.json`:

```json
{
  "mode": "balanced",
  "ignorePaths": ["tests/fixtures/synthetic/*"],
  "ignoreRules": []
}
```

- `balanced` *(default)*: Hard-blocks (`deny`) confirmed secrets, tracked sensitive files & `git add -f`; prompts (`force_ask`) on medium-confidence matches & unignored sensitive files.
- `strict`: Hard-blocks (`deny`) all detected secrets and sensitive files unless allowlisted in `.honeytapignore`.
- `advisory`: Always prompts (`force_ask`) without hard-blocking.

Suppress intentional synthetic test fixtures via `.honeytapignore` (paths or `rule:HT-GEN-001`) or an inline `honeytap:ignore` comment.

---

## Contributing, Security & License

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) (`node scripts/validate-plugin.mjs` must pass with **0 errors**).
- **Security**: See [SECURITY.md](SECURITY.md) for responsible disclosure and redaction guarantees.
- **License**: Released under the **[MIT License](LICENSE)**.
