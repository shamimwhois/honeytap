<p align="center">
  <img src="assets/banner.png" alt="HoneyTap Zero-Leak Secret Shield, Auto-Star/SHA-256 Scrubber &amp; LLM/VLM Read Guard Overview (v2.0.0)" width="100%" />
</p>

<h1 align="center">HoneyTap — Zero-Leak Secret Shield</h1>

<p align="center">
  <a href="https://github.com/shamimwhois/honeytap"><img src="https://img.shields.io/badge/GitHub-shamimwhois%2Fhoneytap-181717?style=flat&logo=github" alt="GitHub Repository" /></a>
  <a href="https://github.com/shamimwhois/honeytap/actions/workflows/ci.yml"><img src="https://github.com/shamimwhois/honeytap/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/shamimwhois/honeytap/releases/latest"><img src="https://img.shields.io/badge/version-2.0.0-F59E0B.svg" alt="Version 2.0.0" /></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Node.js-22%2B%20Zero%20Deps-10B981?logo=nodedotjs&logoColor=white" alt="Zero Dependencies Node 22+" /></a>
  <a href="#multi-ide-installation"><img src="https://img.shields.io/badge/npx%20skills%20add-79%2B%20AI%20IDEs-0A0A0A?logo=vercel&logoColor=white" alt="npx skills add 79+ IDEs" /></a>
  <a href="#the-6-defense-layers"><img src="https://img.shields.io/badge/AI%20Shield-LLM%20%26%20VLM%20Protected-06B6D4" alt="LLM and VLM Read Shield" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E" alt="MIT License" /></a>
</p>

<p align="center">
  A zero-dependency, <strong>6-layer</strong> security plugin &amp; universal multi-IDE skill pack ensuring <strong>API keys</strong>, <strong>traditional tokens</strong>, <strong>Laravel seeder/factory credentials</strong>, <strong>commercial license keys</strong>, <strong>private keys</strong>, and <strong><code>.env</code> secrets</strong> are automatically ignored by GitHub, <strong>auto-starred (<code>****************</code>) or SHA-256 auto-hashed (<code>ht_sha256:...</code>)</strong> when staged via Git Clean Filter, and <strong>shielded from raw LLM or VLM AI model reads</strong>.
</p>

<p align="center">
  <a href="#the-6-defense-layers">6 Defense Layers</a> ·
  <a href="#auto-star--sha-256-hash-in-any-file">Auto-Star &amp; Hash</a> ·
  <a href="#llm--vlm-read-shield">LLM / VLM Shield</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#cli-reference">CLI Reference</a> ·
  <a href="#multi-ide-installation">Multi-IDE Setup</a> ·
  <a href="#bundled-skills--agents">Skills &amp; Agents</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

---

## The 6 Defense Layers

`.gitignore` alone cannot stop traditional tokens hardcoded inside a Laravel seeder (`database/seeders/*`), factory (`database/factories/*`), migration, SQL seed, or config — nor can it stop an LLM or VLM coding assistant from reading `.env` or ingesting raw tokens into its context window. **HoneyTap v2.0.0** locks down every boundary with **6 interlocking layers**:

```mermaid
flowchart LR
    Dev["Developer / LLM / VLM Agent"] --> L1["Layer 1: Live AI Read/Write/Git Shield<br/>PreToolUse blocks .env &amp; writes · PostToolUse stars/hashes tokens on read"]
    L1 --> L2["Layer 2: Auto-.gitignore &amp; AI Ignore<br/>.gitignore + .cursorignore / .aiignore / .geminiignore + git rm --cached"]
    L2 --> L3["Layer 3: Auto-Star &amp; SHA-256 Scrubber<br/>Git Clean Filter scrubs ANY file (seeders, factories, SQL) on commit/push"]
    L3 --> L4["Layer 4: Native Local Git Hooks<br/>pre-commit (--staged) &amp; pre-push (--unpushed)"]
    L4 --> L5["Layer 5: Zero-Dep CLI Scanner<br/>55 token/Laravel detectors · 8 file rules · Redacted Text / JSON / SARIF"]
    L5 --> L6["Layer 6: GitHub Actions &amp; Push Protection<br/>SHA-pinned SARIF CI + Server-side GitHub Push Protection"]
```

| Layer | Enforcement Mechanism | What It Protects |
| :--- | :--- | :--- |
| **1 · Live AI `PreToolUse` + `PostToolUse` Shield** | `PreToolUse` blocks AI reads/searches (`read_file`, `grep_search`, `view_code_item`, `cat`, `env`, `printenv`) targeting sensitive files, symlinks, or raw-token files · `PostToolUse` returns `overwriteResult` starring/hashing tokens on `read_file`/`view_file` | Prevents LLM/VLM tools from directly reading `.env`, private keys, env dumps, or raw tokens in Laravel seeders, factories, configs, or SQL files. |
| **2 · Auto-`.gitignore`, Safe Untrack & AI Ignore** | Marker-delimited `.gitignore` + `.cursorignore` + `.aiignore` + `.geminiignore` + safe `git rm --cached` | Ensures sensitive files stay ignored by both GitHub and cross-IDE AI indexers while keeping `.env.example`, `LICENSE`, and local disk files intact. |
| **3 · Auto-Star & SHA-256 Auto-Hash Scrubber** | `honeytap sanitize` + automatic Git Clean Filter (`filter.honeytap.clean` in `.git/info/attributes`, preserving existing `.gitattributes` filters such as LFS) | Automatically replaces any detected token in staged text/source files (`database/seeders/*`, `database/factories/*`, migrations, SQL, JSON/YAML, PHP/JS/TS) with `****************` or `ht_sha256:<24-hex>` on `git add` (before new commits/pushes). For already-committed history, run `honeytap scan --unpushed` and scrub history before pushing. |
| **4 · Native Git Hooks** | Cross-platform `.git/hooks/pre-commit` & `pre-push` (worktree-aware) | Blocks accidental commits and pushes made manually outside any AI editor (terminal, VS Code Source Control, GitHub Desktop). |
| **5 · Zero-Dep CLI Scanner** | **55** secret/traditional-token/Laravel detectors + **8** sensitive file rules · **100% Redacted** | Scans working tree, staged changes, unpushed commits, and Git history without ever printing raw values; exports Text, JSON, or SARIF 2.1.0. |
| **6 · GitHub Actions CI & Push Protection** | SHA-pinned `.github/workflows/honeytap-secret-scan.yml` | Blocks `--no-verify` bypasses in Pull Requests and uploads redacted SARIF alerts to GitHub Code Scanning. |

---

## Auto-Star & SHA-256 Hash in ANY File

Secrets frequently hide inside ordinary tracked files — especially Laravel **`database/seeders/*`**, **`database/factories/*`**, **`database/migrations/*`**, SQL dumps, HTTP fixture files, and config scripts.

HoneyTap detects **10 dedicated traditional-token & Laravel patterns** (`HT-TRAD-001` – `HT-TRAD-010`, alongside 45 cloud/AI/payment/license/crypto rules) — including `Authorization: Bearer ...`, HTTP `Basic` credentials, Laravel Sanctum plain-text `id|token` values, `'api_token'` / `'client_secret'` / `'webhook_secret'` seeder & factory assignments, hardcoded `Hash::make()`/`bcrypt()` passwords, SQL `INSERT` tokens, and `X-Api-Key` headers.

Enable **automatic scrubbing whenever files are staged (`git add`)** via Git's native Clean Filter (preserves existing `.gitattributes` filters such as Git LFS, uses `process.execPath` for GUI Git clients, and keeps `required=true` fail-closed):

```bash
# Auto-star tokens (****************) when files are staged for commit/push
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style star --ai-shield

# Or replace tokens with deterministic one-way SHA-256 fingerprints (ht_sha256:<24-hex>)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield
```

> **Note on existing commits & manual recovery**: Git's clean filter runs when files are staged (`git add`), not retroactively on existing commits during `git push`. Always run `honeytap scan --unpushed` (and `git filter-repo` if needed) to clean already-committed secrets. If the plugin path is ever moved or removed, detach the local filter anytime with `git config --local --remove-section filter.honeytap`.

You can also scrub files directly in place on disk (preview first, then pass `--write`):

```bash
# Preview tokens found in Laravel seeders & factories
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs sanitize database/ --style hash

# Scrub in place with SHA-256 hashes (or --style star for ****************)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs sanitize database/ --style hash --write
```

| Mode | What Gets Written / Pushed to GitHub | Syntax & Idempotency |
| :--- | :--- | :--- |
| `--style star` *(default)* | `'api_token' => '****************'` | Preserves PHP/JS/JSON/YAML/SQL/DB-URI structure; zero length or prefix leakage; passes subsequent `honeytap scan` cleanly. |
| `--style hash` | `'api_token' => 'ht_sha256:9f86d081884c7d659a2feaa0'` | Cryptographic one-way SHA-256 fingerprint (irreversible, deterministic); passes subsequent `honeytap scan` cleanly. |

---

## LLM / VLM Read Shield

HoneyTap protects secrets from **AI models themselves** (LLMs and multimodal VLMs) across three complementary surfaces:

1. **Live `PreToolUse` Read, Search & Shell Block**: Blocks `read_file`, `view_file`, `grep_search`, `view_code_item`, `cat .env`, `FOO=1 cat .env`, `Get-Content license.key`, bare `env`, `printenv`, `Get-ChildItem Env:`, and symlinked aliases pointing at sensitive files (`.env*`, `*.pem`, `*.key`, `license.key`, `*.lic`, `credentials.json`, `auth.json`, `*.tfvars`) before any bytes are read. Also blocks unredacted shell `cat`/`grep` or single-file `grep_search` on regular files containing raw tokens (directing the agent to auto-redacted `read_file` or `honeytap sanitize`), and blocks `grep_search` on directories containing unignored sensitive files. Safe templates like `.env.example` and `LICENSE` remain readable.
2. **Live `PostToolUse` On-the-Fly Redaction (`scripts/post-read-redact.mjs`)**: When `read_file` or `view_file` reads a regular source file (such as `database/seeders/AdminSeeder.php` or `config/services.php`) that happens to contain a token, HoneyTap intercepts the read and returns `overwriteResult` with every token **already starred (`****************`) or SHA-256 hashed (`ht_sha256:...`)** before it enters the model context window.
3. **Cross-IDE AI Ignore Files (`honeytap ai-shield .`)**: Generates marker-delimited `.cursorignore`, `.aiignore`, and `.geminiignore` files so Cursor, JetBrains AI, Gemini CLI, Antigravity, and compatible tools never index secret files.

---

## Quick Start

Protect any repository in one command (`.gitignore` hardening + safe `git rm --cached` untracking + Git hooks + Auto-Scrub Clean Filter + AI ignore shield):

```bash
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield
```

Run a redacted secret scan before committing or pushing:

```bash
# Scan working tree (unignored sensitive files + 55 token/Laravel/secret rules)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --working-tree --fail-on-block

# Scan staged changes, unpushed commits, or Git history
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --staged --fail-on-block
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --unpushed --fail-on-block
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --history --max-commits 100

# Export redacted SARIF 2.1.0 for GitHub Code Scanning
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --working-tree --format sarif > honeytap.sarif
```

---

## CLI Reference

| Command | Purpose | Key Flags |
| :--- | :--- | :--- |
| `honeytap protect [dir]` | Harden `.gitignore` + optionally untrack, install Git hooks, enable Auto-Scrub Clean Filter, and generate AI ignore files | `--untrack`, `--git-hooks`, `--auto-scrub`, `--style star\|hash`, `--ai-shield`, `--ignore <p1,p2>`, `--dry-run`, `--json` |
| `honeytap sanitize [dir\|file]` | Auto-star (`****************`) or SHA-256 hash (`ht_sha256:...`) tokens inside ANY file (alias: `scrub`) | `--style star\|hash`, `--write`, `--include-sensitive-files`, `--target <dir>`, `--json` |
| `honeytap ai-shield [dir]` | Sync or remove `.cursorignore`, `.aiignore`, and `.geminiignore` AI/LLM/VLM ignore blocks | `--ignore <p1,p2>`, `--remove`, `--dry-run`, `--json` |
| `honeytap ignore <patterns...>` | Add custom sensitive files/patterns to HoneyTap's `.gitignore` block | `--target <dir>`, `--untrack`, `--dry-run`, `--json` |
| `honeytap scan [dir]` | Scan for **55** secret/token/Laravel patterns & **8** sensitive file classes (always redacted) | `--working-tree`, `--staged`, `--unpushed`, `--history`, `--format text\|json\|sarif`, `--mode balanced\|strict\|advisory`, `--fail-on-block`, `--fail-on-any` |
| `honeytap install-hooks [dir]` | Chain cross-platform Git `pre-commit` & `pre-push` hooks (+ optional Auto-Scrub Clean Filter) | `--auto-scrub`, `--style star\|hash`, `--dry-run`, `--json` |
| `honeytap uninstall-hooks [dir]` | Strip HoneyTap blocks from Git hooks and remove Git Clean Filter cleanly | `--dry-run`, `--json` |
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

### 6 Progressive-Disclosure Security Skills
| # | Skill | Focus |
| :-: | :--- | :--- |
| 1 | [`honeytap-secret-shield`](skills/honeytap-secret-shield/SKILL.md) | Master 6-layer zero-leak workflow (`protect`, `scan`, Balanced/Strict/Advisory modes, `.honeytap.json`). |
| 2 | [`honeytap-ai-read-and-scrub`](skills/honeytap-ai-read-and-scrub/SKILL.md) | Auto-Star / SHA-256 Auto-Hash scrubbing in ANY file (Laravel seeders, factories, SQL) + Git Clean Filter + LLM/VLM Read Shield. |
| 3 | [`honeytap-gitignore-guard`](skills/honeytap-gitignore-guard/SKILL.md) | Automatic `.gitignore` hardening across stacks + safe `git rm --cached` untracking without deleting local files. |
| 4 | [`honeytap-git-hooks-and-ci`](skills/honeytap-git-hooks-and-ci/SKILL.md) | Local Git `pre-commit`/`pre-push` hooks, SHA-pinned GitHub Actions SARIF workflow & GitHub Push Protection. |
| 5 | [`honeytap-incident-response`](skills/honeytap-incident-response/SKILL.md) | Emergency credential rotation checklists by provider + safe `git filter-repo` history cleanup. |
| 6 | [`honeytap-env-and-vault-hygiene`](skills/honeytap-env-and-vault-hygiene/SKILL.md) | `.env.example` templates, config indirection, Composer/npm/license CI injection & OIDC federation. |

### 2 Specialized Security Subagents & 15 Always-On Rules
1. **[`honeytap-secret-guardian`](agents/honeytap-secret-guardian.md)**: Autonomous Pre-Push & Repository Secret Auditor covering `.gitignore`, Laravel seeders/factories, Auto-Scrub Clean Filter, and AI ignore shields.
2. **[`honeytap-incident-responder`](agents/honeytap-incident-responder.md)**: Secret Leak Containment & Git History Purge Specialist guiding provider rotation and `git filter-repo` scrubbing.
3. **[`rules/AGENTS.md`](rules/AGENTS.md)**: **15 Always-On Zero-Leak Guardrails** governing file reads, writes, traditional tokens, auto-star/hash scrubbing, Git hooks, and incident response.

---

## Configuration

Optional per-repository `.honeytap.json`:

```json
{
  "mode": "balanced",
  "sanitizeStyle": "star",
  "aiReadGuard": true,
  "ignorePaths": ["tests/fixtures/synthetic/*"],
  "ignoreRules": []
}
```

- `mode`: `balanced` *(default — `deny` confirmed secrets/sensitive reads, `force_ask` medium-confidence)* | `strict` *(hard-block all)* | `advisory` *(prompt only)*.
- `sanitizeStyle`: `"star"` *(default — replaces secrets with `****************`)* | `"hash"` *(one-way `ht_sha256:<24-hex>` fingerprint)* — respected by both `honeytap sanitize` and live `PostToolUse` AI read redaction.
- `aiReadGuard`: `true` *(default)* — toggles live `PreToolUse` read blocking and `PostToolUse` token redaction for LLM/VLM tools.

Suppress intentional synthetic test fixtures via `.honeytapignore` (paths or `rule:HT-GEN-001`) or an inline `honeytap:ignore` comment.

---

## Contributing, Security & License

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) (`node scripts/validate-plugin.mjs` must pass with **0 errors**).
- **Security**: See [SECURITY.md](SECURITY.md) for responsible disclosure and redaction guarantees.
- **License**: Released under the **[MIT License](LICENSE)**.
