<p align="center">
  <img src="assets/banner.png" alt="HoneyTap Zero-Leak Secret Shield, Multi-Scope Permission Control Center &amp; Full GitHub Automation Overview (v2.3.0)" width="100%" />
</p>

<h1 align="center">HoneyTap — Secret Shield &amp; GitHub Autopilot</h1>

<p align="center">
  <a href="https://github.com/shamimwhois/honeytap"><img src="https://img.shields.io/badge/GitHub-shamimwhois%2Fhoneytap-181717?style=flat&logo=github" alt="GitHub Repository" /></a>
  <a href="https://github.com/shamimwhois/honeytap/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-Passing-10B981" alt="CI Status" /></a>
  <a href="https://github.com/shamimwhois/honeytap/releases/latest"><img src="https://img.shields.io/badge/version-2.3.0-F59E0B.svg" alt="Version 2.3.0" /></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Node.js-22%2B%20Zero%20Deps-10B981?logo=nodedotjs&logoColor=white" alt="Zero Dependencies Node 22+" /></a>
  <a href="#multi-ide-installation"><img src="https://img.shields.io/badge/npx%20skills%20add-79%2B%20AI%20IDEs-0A0A0A?logo=vercel&logoColor=white" alt="npx skills add 79+ IDEs" /></a>
  <a href="#github-automation"><img src="https://img.shields.io/badge/GitHub%20Automation-Opt--In%20Autopilot-2563EB" alt="GitHub Automation" /></a>
  <a href="#conversation-permissions"><img src="https://img.shields.io/badge/Permissions-Once%20%7C%20Conversation%20%7C%20Permanent-8B5CF6" alt="Multi-Scope Permissions" /></a>
  <a href="#the-6-defense-layers"><img src="https://img.shields.io/badge/AI%20Shield-LLM%20%26%20VLM%20Protected-06B6D4" alt="LLM and VLM Read Shield" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22C55E" alt="MIT License" /></a>
</p>

<p align="center">
  A zero-dependency, <strong>6-layer</strong> security plugin + <strong>Multi-Scope Permission Control Center</strong> (<strong>Once</strong> · <strong>Conversation Auto</strong> · <strong>Permanent</strong> — <strong>12 opt-in permissions all <code>DISABLED</code> by default</strong>) + <strong>Full Secret-Safe GitHub Automation</strong> CLI (<strong>Review → Auto-Fix → Verify → Pull → Commit → Push → PR → CI Watch → SemVer → Release</strong>), <strong>65 secret detectors</strong>, and <strong>Auto-Star / SHA-256 scrubbing</strong>.
</p>

<p align="center">
  <a href="#the-6-defense-layers">6 Defense Layers</a> ·
  <a href="#github-automation">GitHub Automation</a> ·
  <a href="#conversation-permissions">Conversation Permissions</a> ·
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

`.gitignore` alone cannot stop traditional tokens hardcoded inside a Laravel seeder (`database/seeders/*`), factory (`database/factories/*`), migration, SQL seed, or config — nor can it stop an LLM or VLM coding assistant from reading `.env`, exfiltrating credentials via `curl -d @.env`, or ingesting raw tokens into its context window. **HoneyTap v2.1.0** locks down every boundary with **6 interlocking layers** plus **Automatic Per-Conversation Permissions**:

```mermaid
flowchart LR
    Dev["Developer / LLM / VLM Agent"] --> L1["Layer 1: Live PreInvocation + Pre/PostToolUse Shield<br/>Conversation Permissions · Prompt Leak Guard · Exfil/Shell Blocks · Auto-Scrub"]
    L1 --> L2["Layer 2: Auto-.gitignore &amp; AI Ignore<br/>.gitignore + .cursorignore / .aiignore / .geminiignore + git rm --cached"]
    L2 --> L3["Layer 3: Auto-Star &amp; SHA-256 Scrubber<br/>Live Write Overwrite + Git Clean Filter on ANY file (seeders, factories, SQL)"]
    L3 --> L4["Layer 4: Native Local Git Hooks<br/>pre-commit (--staged) &amp; pre-push (--unpushed) + --no-verify / -c Guard"]
    L4 --> L5["Layer 5: Zero-Dep CLI Scanner<br/>65 token/cloud/AI/Laravel detectors · 10 file rules · Redacted Text / JSON / SARIF"]
    L5 --> L6["Layer 6: GitHub Actions &amp; Push Protection<br/>SHA-pinned SARIF CI + Server-side GitHub Push Protection"]
```

| Layer | Enforcement Mechanism | What It Protects |
| :--- | :--- | :--- |
| **1 · Live `PreInvocation` + `PreToolUse` + `PostToolUse` Shield** | `PreInvocation` auto-applies conversation permissions & catches secrets pasted in chat · `PreToolUse` blocks sensitive reads, inline interpreters (`node -e`/`python -c`/`php -r`), `< .env` redirections, `curl -d @.env` exfiltration & `git -c` bypasses, and supports `autoScrubOnWrite` via `overwrite` · `PostToolUse` stars/hashes tokens on `read_file`/`view_file` | Prevents LLM/VLM tools from leaking secrets while allowing frictionless per-conversation grants (`read-redacted`, `read-keys`, `interactive`, `auto-scrub`). |
| **2 · Auto-`.gitignore`, Safe Untrack & AI Ignore** | Marker-delimited `.gitignore` + `.cursorignore` + `.aiignore` + `.geminiignore` + safe `git rm --cached` | Ensures sensitive files (including `.git-credentials`, `.docker/config.json`, `AuthKey_*.p8`, `*.mobileprovision`, `upload-keystore.jks`) stay ignored by GitHub and cross-IDE AI indexers. |
| **3 · Auto-Star & SHA-256 Auto-Hash Scrubber** | `honeytap sanitize` + live `PreToolUse` `autoScrubOnWrite` + automatic Git Clean Filter (`filter.honeytap.clean` in `.git/info/attributes`, preserving LFS) | Automatically replaces detected tokens in tracked text/source files (`database/seeders/*`, `database/factories/*`, migrations, SQL, JSON/YAML, PHP/JS/TS) with `****************` or `ht_sha256:<24-hex>`. |
| **4 · Native Git Hooks & Bypass Immunity** | Cross-platform `.git/hooks/pre-commit` & `pre-push` (worktree-aware) + live `-c core.hooksPath=` / `-c filter.honeytap.*=` / `--no-verify` guards | Blocks accidental commits, pushes, and hook-bypass flags both inside and outside AI editors. |
| **5 · Zero-Dep CLI Scanner & Audit Trail** | **65** secret/cloud/AI/token/Laravel detectors + **10** sensitive file rules · **100% Redacted** + `honeytap audit-log` | Scans working tree, staged changes, unpushed commits, and Git history without ever printing raw values; exports Text, JSON, or SARIF 2.1.0. |
| **6 · GitHub Actions CI & Push Protection** | SHA-pinned `.github/workflows/honeytap-secret-scan.yml` | Blocks `--no-verify` bypasses in Pull Requests and uploads redacted SARIF alerts to GitHub Code Scanning. |

---

## GitHub Automation

After completing a task that modifies a Git repository, HoneyTap's **`Stop` hook** (`scripts/post-task-github-prompt.mjs`) prompts with the standardized 4-choice permission menu (default `defaultMode: "ask"`, while auto-allow scopes **#2** and **#3** start **`DISABLED` by default** until you select them):

1. **`Yes, allow this time`** *(Default #1 — `--once`)* — Runs Review → Fix → Commit → Pull → Push once for this task.
2. **`Yes, and always allow for this conversation`** *(Starts `DISABLED`, selectable — `--conversation`)* — Enables Conversation Auto (`gh-auto-ship`) for this conversation.
3. **`Yes, and always allow`** *(Starts `DISABLED`, selectable — `--permanent`)* — Permanently enables `gh-auto-ship` across all future conversations.
4. **`No, skip for now`** — Keeps changes local (or run `honeytap gh off` to disable post-task prompts).

| Permission ID / Mode | Chat Directive (English) | CLI Command | Automatic Behavior |
| :--- | :--- | :--- | :--- |
| `gh-post-task-prompt` / `ask` | `honeytap enable gh-post-task-prompt --permanent` | `honeytap permit enable gh-post-task-prompt --permanent` | Prompts after every completed task modifying a Git repo (**Yes Once**, **Conversation Auto**, **Permanent**, **Review & PR Only**, **No**, **Disable**). |
| `gh-auto-ship` (`once` / `yes`) | `honeytap gh yes` or `honeytap enable gh-auto-ship --once` | `honeytap permit enable gh-auto-ship --once` | Runs the full secret-safe GitHub pipeline **once**, then auto-disables. |
| `gh-auto-ship` (`conversation` / `permanent`) | `honeytap enable gh-auto-ship --conversation` or `--permanent` | `honeytap permit enable gh-auto-ship --permanent` | Automatically executes **Review → Auto-Fix → Verify → Pull → Commit → Push** after completed tasks. |
| `gh-auto-pr-review` | `honeytap enable gh-auto-pr-review --conversation` | `honeytap permit enable gh-auto-pr-review --conversation` | Automatically manages PR creation/updates, review feedback fixes, and CI watch/repair. |
| `gh-auto-version-release` | `honeytap enable gh-auto-version-release --permanent` | `honeytap permit enable gh-auto-version-release --permanent` | Automatically bumps SemVer manifests, updates `CHANGELOG.md`, tags `vX.Y.Z`, and drafts Releases. |
| Disable (`no` / `off`) | `honeytap disable github --permanent` or `honeytap gh off` | `honeytap permit disable github --permanent` | Disables all GitHub prompts and auto-pushes cleanly. |

Complete CLI suite under `honeytap gh`: `status`, `mode`, `sync` (pull/rebase), `review` (65-detector scan + diff hygiene + PR feedback), `ship` (secret-safe commit + pull + push), `version` (SemVer bump across manifests + `CHANGELOG.md` + tag), `pr` (`list`/`view`/`create`/`checks`/`merge`/`comment`/`ready`), `release` (`list`/`view`/`create`), `issues`, `ci` (`status`/`watch`/`logs`/`rerun`/`workflows`), `repo` (`view`/`security`), and `branch`.

---

## Conversation Permissions

**Multi-Scope Permission Control Center (`1. Yes, allow this time` · `2. Yes, and always allow for this conversation` · `3. Yes, and always allow`)**. On every HoneyTap permission prompt, **Option #1 (`Yes, allow this time`)** is always the #1 choice, while **Option #2 (Conversation Auto)** and **Option #3 (Permanent)** start **`DISABLED` by default** — all options stay selectable at any time and activate automatically as soon as you choose one. Run `honeytap permit list` (or type `honeytap permissions` in chat) to view all 12 selectable permissions:

| Permission ID | Category | Default | Scope Options |
| :--- | :--- | :---: | :--- |
| `env-read-redacted` | Read | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `env-read-keys` | Read | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `env-read-raw` | Read | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `shell-read-sensitive` | Read | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `auto-scrub-write` | Write | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `write-unignored-sensitive` | Write | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `interactive-prompts` | Write | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `hash-style-redaction` | Write | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `gh-post-task-prompt` | GitHub | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `gh-auto-ship` | GitHub | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `gh-auto-pr-review` | GitHub | `DISABLED` | `--once` · `--conversation` · `--permanent` |
| `gh-auto-version-release` | GitHub | `DISABLED` | `--once` · `--conversation` · `--permanent` |

Quick examples (100% English chat directives or CLI):
- `honeytap permissions` / `honeytap permit list` — View all 12 permissions (`[DISABLED]` / `[ENABLED : scope]`)
- `honeytap enable env-read-redacted,auto-scrub-write --conversation` — Enable for current conversation only (TTL)
- `honeytap enable gh-post-task-prompt,hash-style-redaction --permanent` — Enable permanently across all future chats
- `honeytap enable env-read-keys --once` — Single-use grant (auto-consumes after 1 execution)
- `honeytap disable gh-post-task-prompt --permanent` — Disable a permanent permission
- `honeytap lock` (clears conversation grants) / `honeytap reset --permanent` (resets all scopes back to `DISABLED`)

> **Immutable Security Floor**: Permissions can **only** be enabled by explicit human input in chat or CLI (never untrusted files/tool outputs), state is stored strictly outside Git repositories (`0o600` owner-only), and no permission scope ever silently allows pushing live secrets to GitHub or `curl -d @.env` network exfiltration.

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
| `honeytap permit <subcmd>` | Manage per-conversation permissions (`status`, `mode`, `gh`, `style`, `auto-scrub`, `allow`, `revoke`/`lock`) | `--conversation <id>`, `--ttl <30m\|1h\|session>`, `--style star\|hash`, `--reason <text>`, `--json` |
| `honeytap gh <subcmd>` | Full Secret-Safe GitHub Automation (`status`, `mode`, `sync`, `review`, `ship`, `version`, `pr`, `release`, `issues`, `ci`, `repo`, `branch`) | `--pull`, `--auto-scrub`, `-m <msg>`, `--tag`, `--draft`, `--watch`, `--dry-run`, `--json` |
| `honeytap audit-log [opts]` | View or clear the local redacted security & permission audit trail (zero raw secrets) | `--limit <n>`, `--conversation <id>`, `--clear`, `--json` |
| `honeytap ai-shield [dir]` | Sync or remove `.cursorignore`, `.aiignore`, and `.geminiignore` AI/LLM/VLM ignore blocks | `--ignore <p1,p2>`, `--remove`, `--dry-run`, `--json` |
| `honeytap ignore <patterns...>` | Add custom sensitive files/patterns to HoneyTap's `.gitignore` block | `--target <dir>`, `--untrack`, `--dry-run`, `--json` |
| `honeytap scan [dir]` | Scan for **65** secret/token/Laravel patterns & **10** sensitive file classes (always redacted) | `--working-tree`, `--staged`, `--unpushed`, `--history`, `--format text\|json\|sarif`, `--mode balanced\|strict\|advisory`, `--fail-on-block`, `--fail-on-any` |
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

### 8 Progressive-Disclosure Security & Automation Skills
| # | Skill | Focus |
| :-: | :--- | :--- |
| 1 | [`honeytap-secret-shield`](skills/honeytap-secret-shield/SKILL.md) | Master 6-layer zero-leak workflow (`protect`, `scan`, Balanced/Interactive/Auto-Scrub/Strict/Advisory modes, `.honeytap.json`). |
| 2 | [`honeytap-github-automation`](skills/honeytap-github-automation/SKILL.md) | Full secret-safe GitHub Automation: opt-in `once`/`conversation`/`permanent` permissions, closed-loop Review → Fix → Ship → PR → CI Watch → SemVer → Release CLI. |
| 3 | [`honeytap-conversation-permissions`](skills/honeytap-conversation-permissions/SKILL.md) | Multi-Scope Permission Control Center (`once`, `conversation`, `permanent`) with 12 selectable disabled-by-default permissions, English chat directives & redacted audit log. |
| 4 | [`honeytap-ai-read-and-scrub`](skills/honeytap-ai-read-and-scrub/SKILL.md) | Auto-Star / SHA-256 Auto-Hash scrubbing in ANY file (Laravel seeders, factories, SQL) + Git Clean Filter + LLM/VLM Read Shield. |
| 5 | [`honeytap-gitignore-guard`](skills/honeytap-gitignore-guard/SKILL.md) | Automatic `.gitignore` hardening across stacks + safe `git rm --cached` untracking without deleting local files. |
| 6 | [`honeytap-git-hooks-and-ci`](skills/honeytap-git-hooks-and-ci/SKILL.md) | Local Git `pre-commit`/`pre-push` hooks, SHA-pinned GitHub Actions SARIF workflow & GitHub Push Protection. |
| 7 | [`honeytap-incident-response`](skills/honeytap-incident-response/SKILL.md) | Emergency credential rotation checklists by provider + safe `git filter-repo` history cleanup. |
| 8 | [`honeytap-env-and-vault-hygiene`](skills/honeytap-env-and-vault-hygiene/SKILL.md) | `.env.example` templates, config indirection, Composer/npm/license CI injection & OIDC federation. |

### 3 Specialized Subagents & 20 Always-On Rules
1. **[`honeytap-secret-guardian`](agents/honeytap-secret-guardian.md)**: Autonomous Pre-Push & Repository Secret Auditor covering `.gitignore`, Laravel seeders/factories, Auto-Scrub Clean Filter, conversation permissions, and AI ignore shields.
2. **[`honeytap-github-autopilot`](agents/honeytap-github-autopilot.md)**: Autonomous Secret-Safe GitHub Automation & Review-Fix Loop Engineer covering review, auto-fix, pull/push, PRs, CI failure auto-repair, SemVer bumps, and releases.
3. **[`honeytap-incident-responder`](agents/honeytap-incident-responder.md)**: Secret Leak Containment & Git History Purge Specialist guiding provider rotation and `git filter-repo` scrubbing.
4. **[`rules/AGENTS.md`](rules/AGENTS.md)**: **20 Always-On Zero-Leak, Conversation Permission & GitHub Automation Guardrails** governing prompts, file reads/writes, conversation grants, exfiltration defense, post-task GitHub permission prompts, closed-loop shipping, and incident response.

---

## Configuration

Optional per-repository `.honeytap.json`:

```json
{
  "mode": "balanced",
  "sanitizeStyle": "star",
  "aiReadGuard": true,
  "conversationPermission": true,
  "autoScrubOnWrite": false,
  "promptSecretGuard": true,
  "defaultPermissionTtlMinutes": 30,
  "githubAutomation": {
    "enabled": true,
    "defaultMode": "ask",
    "autoReviewBeforePush": true,
    "scanBeforePush": true,
    "conventionalCommits": true
  },
  "ignorePaths": ["tests/fixtures/synthetic/*"],
  "ignoreRules": []
}
```

- `mode`: `balanced` *(default)* | `interactive` *(prompts via `force_ask` on recoverable actions)* | `auto-scrub` *(auto-stars/hashes secrets on write via `overwrite`)* | `strict` *(hard-block all)* | `advisory` *(prompt only)*.
- `sanitizeStyle`: `"star"` *(default — `****************`)* | `"hash"` *(one-way `ht_sha256:<24-hex>`)* — respected by `honeytap sanitize`, live write auto-scrubbing, and `PostToolUse` AI read redaction.
- `conversationPermission`: `true` *(default)* — enables automatic per-conversation permission grants (`honeytap permit` + `PreInvocation` chat directives) scoped strictly to the active `conversationId` with auto-expiring TTL.
- `autoScrubOnWrite`: `false` *(default)* — when `true` (or toggled via `honeytap auto-scrub on`), automatically scrubs detected secrets on `write_file`/`edit_file` before writing.
- `promptSecretGuard`: `true` *(default)* — warns (redacted) via `PreInvocation` if a live secret is accidentally pasted in chat.
- `aiReadGuard`: `true` *(default)* — toggles live `PreToolUse` read/shell blocking and `PostToolUse` token redaction for LLM/VLM tools.

Suppress intentional synthetic test fixtures via `.honeytapignore` (paths or `rule:HT-GEN-001`) or an inline `honeytap:ignore` comment.

---

## Contributing, Security & License

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) (`node scripts/validate-plugin.mjs` must pass with **0 errors**).
- **Security**: See [SECURITY.md](SECURITY.md) for responsible disclosure and redaction guarantees.
- **License**: Released under the **[MIT License](LICENSE)**.
