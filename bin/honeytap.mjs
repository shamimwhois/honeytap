#!/usr/bin/env node
/**
 * HoneyTap CLI — Zero-Leak Secret Shield, Auto-.gitignore, Git Hooks, Scanner & Multi-IDE Installer
 *
 * Zero external dependencies (Node 22+ ESM).
 *
 * Commands:
 *   honeytap protect [dir]         Auto-harden .gitignore (+ --untrack, --git-hooks, --auto-scrub, --ai-shield)
 *   honeytap ignore <patterns...>  Add sensitive files/patterns to HoneyTap .gitignore block (+ --untrack)
 *   honeytap scan [dir]            Scan working-tree / staged / unpushed / history (text | json | sarif)
 *   honeytap sanitize [dir|file]   Auto-star (****) or SHA-256 hash (ht_sha256:...) tokens in ANY file
 *   honeytap permit <action>       Manage conversation-scoped permissions (auto-applied per chat session)
 *   honeytap gh <subcommand>       Full Secret-Safe GitHub Automation (status, mode, sync, review, ship, pr, version, release, issues, ci, repo, branch)
 *   honeytap audit-log [opts]      View redacted local security & conversation permission audit trail
 *   honeytap ai-shield [dir]       Generate .cursorignore, .aiignore & .geminiignore AI/LLM read shields
 *   honeytap install-hooks [dir]   Install native Git pre-commit & pre-push hooks (+ optional --auto-scrub)
 *   honeytap uninstall-hooks [dir] Remove HoneyTap Git hook blocks & clean filter cleanly
 *   honeytap init-ci [dir]         Generate SHA-pinned GitHub Actions secret scanning workflow
 *   honeytap install-ide [opts]    Install HoneyTap skills/rules/agents into Cursor, OpenCode, Claude, Codex, etc.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { fileURLToPath } from 'node:url';
import { syncAiIgnoreShield } from '../lib/ai-shield.mjs';
import {
  installGitCleanFilter,
  installGitHooks,
  uninstallGitCleanFilter,
  uninstallGitHooks,
} from '../lib/git-hooks.mjs';
import {
  bumpVersion,
  getRepoSnapshot,
  manageBranch,
  manageCi,
  manageIssues,
  managePr,
  manageRelease,
  manageRepo,
  reviewRepository,
  shipRepository,
  syncRepository,
} from '../lib/github-automation.mjs';
import { protectRepository } from '../lib/gitignore.mjs';
import {
  PERMISSION_CATALOG,
  clearAuditLog,
  formatPermissionMatrixText,
  formatPermissionsSummary,
  getPermissionMatrix,
  grantConversationPermission,
  loadConversationPermissions,
  normalizeScope,
  parseTtlMinutes,
  readAuditLog,
  resolveActiveConversationId,
  resolveEffectiveGithubAutomation,
  revokeConversationPermissions,
  setCatalogPermissions,
  setConversationAutoScrub,
  setConversationGithubMode,
  setConversationMode,
  setConversationStyle,
} from '../lib/permissions.mjs';
import { sanitizeRepository, sanitizeText } from '../lib/sanitizer.mjs';
import {
  formatReport,
  isPathIgnoredByHoneytap,
  loadProjectConfig,
  scanHistory,
  scanStaged,
  scanUnpushed,
  scanWorkingTree,
} from '../lib/scanner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PLUGIN_ROOT, 'bin', 'honeytap.mjs');
const CATALOG_PATH = path.join(PLUGIN_ROOT, 'skills-catalog.json');
const RULES_SOURCE = path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md');
const CURSOR_RULE_SOURCE = path.join(PLUGIN_ROOT, '.cursor', 'rules', 'honeytap-secret-shield.mdc');
const AGENTS_SOURCE_DIR = path.join(PLUGIN_ROOT, 'agents');
const CI_TEMPLATE_PATH = path.join(PLUGIN_ROOT, 'templates', 'honeytap-secret-scan.yml');

const MARKER_START = '<!-- BEGIN HONEYTAP-PLUGIN -->';
const MARKER_END = '<!-- END HONEYTAP-PLUGIN -->';
const SAFE_SLUG_RE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

function loadCatalog() {
  return JSON.parse(fs.readFileSync(CATALOG_PATH, 'utf8'));
}

/**
 * Verify that `targetPath` is lexically within `baseDir`, that no existing ancestor or
 * destination along the path is a symlink, and that canonical `realpathSync` resolution
 * cannot escape `baseDir`.
 */
function assertWithinBase(baseDir, targetPath) {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Refusing path outside allowed base (${resolvedBase}): ${resolvedTarget}`);
  }

  const realBase = fs.existsSync(resolvedBase) ? fs.realpathSync(resolvedBase) : resolvedBase;
  const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
  let cursor = resolvedBase;
  for (const seg of segments) {
    cursor = path.join(cursor, seg);
    if (!fs.existsSync(cursor)) {
      try {
        const st = fs.lstatSync(cursor);
        if (st.isSymbolicLink()) {
          throw new Error(`Refusing symlink path: ${cursor}`);
        }
      } catch (err) {
        if (err && err.code !== 'ENOENT') throw err;
      }
      break;
    }
    const st = fs.lstatSync(cursor);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink ancestor or target: ${cursor}`);
    }
    const realCursor = fs.realpathSync(cursor);
    const realRel = path.relative(realBase, realCursor);
    if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
      throw new Error(`Refusing symlink-escaped path (${realCursor}) outside ${realBase}`);
    }
  }

  return resolvedTarget;
}

/**
 * Write a UTF-8 file without ever following a destination symlink.
 */
function writeFileNoFollow(baseDir, targetPath, content) {
  const safePath = assertWithinBase(baseDir, targetPath);
  fs.mkdirSync(path.dirname(safePath), { recursive: true });
  assertWithinBase(baseDir, safePath);
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  const fd = fs.openSync(safePath, flags, 0o644);
  try {
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
  return safePath;
}

function expandHome(rawPath, homeDir) {
  if (rawPath === '~') return homeDir;
  if (rawPath.startsWith('~/') || rawPath.startsWith('~\\')) {
    return path.join(homeDir, rawPath.slice(2));
  }
  return rawPath;
}

function printHelp(version) {
  console.log(`
HoneyTap v${version} — Zero-Leak Secret Shield, Auto-Star/Hash Scrubber & AI/LLM Read Guard

USAGE:
  honeytap <command> [options]

SECURITY COMMANDS:
  protect [dir]            Auto-harden .gitignore with HoneyTap Secret Shield
                           Flags: --untrack (safe git rm --cached), --git-hooks, --auto-scrub,
                                  --style star|hash, --ai-shield, --ignore <p1,p2>, --dry-run, --json
  ignore <p1> [p2...]      Add custom sensitive file(s)/pattern(s) to .gitignore shield
                           Flags: --target <dir>, --untrack, --dry-run, --json
  scan [dir]               Scan for leaked API keys, traditional tokens, Laravel seeder/factory secrets & files
                           Flags: --working-tree (default) | --staged | --unpushed | --history
                                  --max-commits <n>, --format text|json|sarif, --mode balanced|strict|advisory
                                  --fail-on-block, --fail-on-any
  sanitize [dir|file]      Auto-star (****************) or SHA-256 hash (ht_sha256:...) tokens in ANY file
                           (Alias: scrub)
                           Flags: --style star|hash, --write (default is dry-run), --include-sensitive-files,
                                  --target <dir>, --json
  permit <subcommand>      Manage multi-scope HoneyTap permissions (all 12 opt-in permissions default to DISABLED)
                           Scopes: --once (single use) | --conversation (session TTL) | --permanent (all conversations)
                           Subcommands:
                             list | status                      Show all 12 selectable permissions (ENABLED / DISABLED)
                             enable <id1,id2|read|write|github|all>   Enable selected permission(s)
                             disable <id1,id2|read|write|github|all>  Disable selected permission(s)
                             select                             Interactive multi-select permission menu (TTY)
                             mode <interactive|balanced|strict|advisory|auto-scrub>
                             gh <ask|yes|auto|no|off>           Set GitHub automation mode
                             style <star|hash>
                             auto-scrub <on|off> [--style star|hash]
                             allow <read-redacted|read-keys|read-raw|write|edit|rule|path|shell-read> <target>
                             revoke [grant-id] | lock | reset   Revoke conversation grants (add --permanent to reset all)
                           Flags: --scope <once|conversation|permanent>, --once, --conversation, --permanent,
                                  --ttl <60m|2h|session>, --path <file-glob>, --conversation-id <id>, --target <dir>, --json
  gh <subcommand>          Full Secret-Safe GitHub Automation Suite (alias: github)
                           Subcommands:
                             status [dir]                       Git/GitHub/HoneyTap preflight & mode snapshot
                             mode <ask|yes|auto|no|off>         Set post-task GitHub prompt/automation mode
                             sync [dir]                         Safe fetch + pull --rebase (--autostash)
                             review [dir]                       HoneyTap secret scan + diff hygiene + PR feedback queue
                             ship [dir]                         Secret-safe stage + commit + pull + push (-m, --pull, --auto-scrub, --no-push)
                             version <patch|minor|major|X.Y.Z>  SemVer bump across manifests + CHANGELOG + --tag
                             pr <list|view|create|checks|merge|comment|ready>
                             release <list|view|create>
                             issues <list|view|create|close|comment>
                             ci <status|watch|logs|rerun|workflows>
                             repo <view|security>
                             branch <list|create|switch|clean>
  audit-log [options]      Show redacted local security & permission audit trail (--limit <n>, --conversation <id>, --clear, --json)
  ai-shield [dir]          Manage .cursorignore, .aiignore & .geminiignore to hide secret files from LLMs/VLMs
                           Flags: --ignore <p1,p2>, --remove, --dry-run, --json
  install-hooks [dir]      Install Git pre-commit & pre-push hooks (+ optional --auto-scrub --style star|hash)
  uninstall-hooks [dir]    Remove HoneyTap Git hook blocks & clean filter cleanly (--dry-run, --json)
  init-ci [dir]            Drop SHA-pinned .github/workflows/honeytap-secret-scan.yml (--dry-run, --json)

MULTI-IDE PACKAGING COMMANDS:
  install-ide [options]    Install HoneyTap skills/rules/agents into Cursor, OpenCode, Claude Code, Codex, Copilot, etc.
                           Flags: --all | --skill <slugs>, -a/--agent <ids|all|detected>, --project | --global
                                  --target <dir>, --with-rules, --with-agents, --uninstall, --list, --dry-run, -y, --json
  list                     List all bundled HoneyTap skills & supported AI editors/agents (--json)

EXAMPLES:
  honeytap protect . --untrack --git-hooks --auto-scrub --style hash --ai-shield
  honeytap permit allow read-redacted .env --ttl 30m
  honeytap permit mode interactive
  honeytap permit auto-scrub on --style hash
  honeytap permit lock
  honeytap audit-log --limit 20
  honeytap sanitize database/seeders --style star --write
  honeytap sanitize . --style hash --write
  honeytap ai-shield .
  honeytap ignore secrets/stripe.json "*.lic" --untrack
  honeytap scan --staged --fail-on-block
  honeytap init-ci .
  honeytap install-ide --all -a cursor,opencode,claude-code -y
`);
}

function parseValueFlag(argv, i, flagName) {
  const next = argv[i + 1];
  if (!next) {
    throw new Error(`Missing value after ${flagName}`);
  }
  return next;
}

function parseStyleValue(raw) {
  const normalized = String(raw || '').toLowerCase();
  if (normalized !== 'star' && normalized !== 'hash') {
    throw new Error(`Invalid --style "${raw}". Expected "star" or "hash".`);
  }
  return normalized;
}

function findNearestGitRoot(startDir) {
  let current = path.resolve(startDir);
  for (let depth = 0; depth < 20; depth++) {
    if (fs.existsSync(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

function cmdProtect(argv) {
  let targetDir = process.cwd();
  let untrack = false;
  let gitHooks = false;
  let autoScrub = false;
  let aiShield = false;
  let style = 'star';
  let dryRun = false;
  let asJson = false;
  const extraPatterns = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--untrack') untrack = true;
    else if (arg === '--git-hooks' || arg === '--hooks') gitHooks = true;
    else if (arg === '--auto-scrub' || arg === '--clean-filter') autoScrub = true;
    else if (arg === '--ai-shield') aiShield = true;
    else if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--dry-run') dryRun = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--ignore') {
      extraPatterns.push(...parseValueFlag(argv, i, arg).split(',').map((s) => s.trim()).filter(Boolean));
      i++;
    } else if (!arg.startsWith('-')) {
      targetDir = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag for protect: ${arg}`);
    }
  }

  const shield = protectRepository(targetDir, { extraPatterns, untrack, dryRun });
  let hooksResult = null;
  if (gitHooks) {
    hooksResult = installGitHooks(targetDir, CLI_PATH, { dryRun });
  }
  let cleanFilterResult = null;
  if (autoScrub) {
    cleanFilterResult = installGitCleanFilter(targetDir, CLI_PATH, { style, dryRun });
  }
  let aiShieldResult = null;
  if (aiShield) {
    aiShieldResult = syncAiIgnoreShield(targetDir, { extraPatterns, dryRun });
  }

  const result = {
    command: 'protect',
    targetDir,
    shield,
    gitHooks: hooksResult,
    cleanFilter: cleanFilterResult,
    aiShield: aiShieldResult,
  };
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  console.log(`${dryRun ? '[DRY RUN] ' : ''}[HoneyTap] Protected ${targetDir}`);
  console.log(`  .gitignore : ${shield.gitignoreChanged ? (dryRun ? 'would update' : 'updated') : 'already up to date'} (${shield.gitignorePath})`);
  if (shield.trackedSensitiveFiles.length > 0) {
    if (untrack) {
      console.log(`  Untracked  : ${shield.untrackedFromIndex.length} file(s) removed from Git index safely (local files kept on disk):`);
      for (const f of shield.untrackedFromIndex) console.log(`    - ${f}`);
    } else {
      console.log(`  WARNING    : ${shield.trackedSensitiveFiles.length} sensitive file(s) are ALREADY tracked in Git:`);
      for (const f of shield.trackedSensitiveFiles) console.log(`    - ${f}`);
      console.log('               Re-run with --untrack to run safe "git rm --cached" (keeps files on disk).');
    }
  }
  if (hooksResult) {
    for (const r of hooksResult.results) {
      console.log(`  Git Hook   : ${r.action} -> ${r.path}`);
    }
  }
  if (cleanFilterResult) {
    console.log(`  Auto-Scrub : ${cleanFilterResult.action} (style=${cleanFilterResult.style}) -> ${cleanFilterResult.attributesPath}`);
  }
  if (aiShieldResult) {
    for (const r of aiShieldResult.results) {
      console.log(`  AI Shield  : ${r.action} -> ${r.path}`);
    }
  }
}

function cmdIgnore(argv) {
  let targetDir = process.cwd();
  let untrack = false;
  let dryRun = false;
  let asJson = false;
  const patterns = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--untrack') untrack = true;
    else if (arg === '--dry-run') dryRun = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (!arg.startsWith('-')) {
      patterns.push(arg);
    } else {
      throw new Error(`Unknown flag for ignore: ${arg}`);
    }
  }

  if (patterns.length === 0) {
    throw new Error('Provide at least one file or pattern to ignore (e.g. honeytap ignore license.key secrets/*.json).');
  }

  const shield = protectRepository(targetDir, { extraPatterns: patterns, untrack, dryRun });
  if (asJson) {
    console.log(JSON.stringify({ command: 'ignore', patterns, shield }, null, 2));
    return;
  }
  console.log(`${dryRun ? '[DRY RUN] ' : ''}[HoneyTap] Added ${patterns.length} pattern(s) to ${shield.gitignorePath}`);
  for (const p of patterns) console.log(`  + ${p}`);
  if (shield.untrackedFromIndex.length > 0) {
    console.log(`  Untracked from Git index (kept on disk): ${shield.untrackedFromIndex.join(', ')}`);
  }
}

function cmdScan(argv) {
  let targetDir = process.cwd();
  let scope = 'working-tree';
  let format = 'text';
  let mode = undefined;
  let maxCommits = 100;
  let failOnBlock = false;
  let failOnAny = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--working-tree') scope = 'working-tree';
    else if (arg === '--staged') scope = 'staged';
    else if (arg === '--unpushed') scope = 'unpushed';
    else if (arg === '--history') scope = 'history';
    else if (arg === '--json') format = 'json';
    else if (arg === '--sarif') format = 'sarif';
    else if (arg === '--fail-on-block') failOnBlock = true;
    else if (arg === '--fail-on-any') failOnAny = true;
    else if (arg === '--format') {
      format = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--mode') {
      mode = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--max-commits') {
      maxCommits = Number(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (!arg.startsWith('-')) {
      targetDir = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag for scan: ${arg}`);
    }
  }

  let summary;
  if (scope === 'staged') summary = scanStaged(targetDir, { mode });
  else if (scope === 'unpushed') summary = scanUnpushed(targetDir, { mode });
  else if (scope === 'history') summary = scanHistory(targetDir, { mode, maxCommits });
  else summary = scanWorkingTree(targetDir, { mode });

  console.log(formatReport(summary, format));

  if ((failOnAny && summary.totalFindings > 0) || (failOnBlock && summary.blocked)) {
    process.exit(1);
  }
}

function cmdSanitize(argv) {
  let targetArg = null;
  let explicitRoot = null;
  let style = undefined;
  let write = false;
  let includeSensitiveFiles = false;
  let asJson = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--write' || arg === '-w') write = true;
    else if (arg === '--dry-run') write = false;
    else if (arg === '--include-sensitive-files') includeSensitiveFiles = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      explicitRoot = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (!arg.startsWith('-')) {
      targetArg = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag for sanitize: ${arg}`);
    }
  }

  let repoRoot = explicitRoot || process.cwd();
  let targetPath = undefined;
  if (targetArg) {
    if (fs.existsSync(targetArg) && fs.lstatSync(targetArg).isFile()) {
      repoRoot = explicitRoot || findNearestGitRoot(path.dirname(targetArg)) || path.dirname(targetArg);
      targetPath = targetArg;
    } else {
      repoRoot = explicitRoot || findNearestGitRoot(targetArg) || targetArg;
      if (repoRoot !== targetArg) targetPath = targetArg;
    }
  }

  const report = sanitizeRepository(repoRoot, {
    style,
    write,
    includeSensitiveFiles,
    targetPath,
  });

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  console.log(
    `${write ? '' : '[DRY RUN] '}[HoneyTap v${report.version}] Sanitized ${report.filesModified}/${report.filesScanned} file(s) (${report.totalReplacements} token(s), style=${report.style}) in ${report.target}`,
  );
  for (const f of report.files) {
    console.log(`  - ${f.file}: ${f.replacements} token(s) [${f.rules.join(', ')}] -> ${f.action}`);
  }
  if (!write && report.totalReplacements > 0) {
    console.log('  Re-run with --write to scrub tokens in place (or enable automatic commit-time scrubbing with "honeytap protect . --auto-scrub").');
  }
}

function cmdFilterClean(argv) {
  let style = 'star';
  let filePath = '<stdin>';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--path') {
      filePath = parseValueFlag(argv, i, arg);
      i++;
    }
  }

  const rawBuf = fs.readFileSync(0);
  // Preserve empty and binary files byte-for-byte
  if (rawBuf.length === 0 || rawBuf.includes(0)) {
    process.stdout.write(rawBuf);
    return;
  }

  const repoRoot = findNearestGitRoot(process.cwd()) || process.cwd();
  const cfg = loadProjectConfig(repoRoot);
  const relPath = filePath.split(path.sep).join('/');
  if (relPath !== '<stdin>' && isPathIgnoredByHoneytap(relPath, cfg.ignorePaths)) {
    process.stdout.write(rawBuf);
    return;
  }

  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(rawBuf);
  } catch {
    // Non-UTF-8 / legacy-encoded file: pass original bytes through unchanged without U+FFFD corruption
    process.stdout.write(rawBuf);
    process.stderr.write(`[HoneyTap Auto-Scrub] Skipped non-UTF-8 file "${relPath}" unchanged to preserve raw bytes.\n`);
    return;
  }

  const result = sanitizeText(text, relPath, { style, ignoreRules: cfg.ignoreRules });
  if (!result.changed) {
    process.stdout.write(rawBuf);
    return;
  }

  process.stdout.write(result.sanitized, 'utf8');
  const rules = [...new Set(result.replacements.map((r) => r.ruleId))].join(', ');
  process.stderr.write(`[HoneyTap Auto-Scrub] Redacted ${result.count} secret/token(s) in "${relPath}" using style="${style}" (${rules}).\n`);
}

function cmdAiShield(argv) {
  let targetDir = process.cwd();
  let dryRun = false;
  let remove = false;
  let asJson = false;
  const extraPatterns = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dry-run') dryRun = true;
    else if (arg === '--remove' || arg === '--uninstall') remove = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--ignore') {
      extraPatterns.push(...parseValueFlag(argv, i, arg).split(',').map((s) => s.trim()).filter(Boolean));
      i++;
    } else if (!arg.startsWith('-')) {
      targetDir = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag for ai-shield: ${arg}`);
    }
  }

  const res = syncAiIgnoreShield(targetDir, { extraPatterns, dryRun, remove });
  if (asJson) {
    console.log(JSON.stringify({ command: 'ai-shield', ...res }, null, 2));
    return;
  }
  console.log(`${dryRun ? '[DRY RUN] ' : ''}[HoneyTap] AI/LLM/VLM ignore shield (${remove ? 'remove' : 'sync'}) in ${res.target}:`);
  for (const r of res.results) {
    console.log(`  - ${r.action}: ${r.path}`);
  }
}

function cmdHooks(argv, uninstall) {
  let targetDir = process.cwd();
  let dryRun = false;
  let asJson = false;
  let autoScrub = false;
  let style = 'star';

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dry-run') dryRun = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '--auto-scrub' || arg === '--clean-filter') autoScrub = true;
    else if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (!arg.startsWith('-')) {
      targetDir = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }

  const res = uninstall ? uninstallGitHooks(targetDir, { dryRun }) : installGitHooks(targetDir, CLI_PATH, { dryRun });
  let cleanFilter = null;
  if (uninstall) {
    cleanFilter = uninstallGitCleanFilter(targetDir, { dryRun });
  } else if (autoScrub) {
    cleanFilter = installGitCleanFilter(targetDir, CLI_PATH, { style, dryRun });
  }

  if (asJson) {
    console.log(JSON.stringify({ ...res, cleanFilter }, null, 2));
    return;
  }
  console.log(`${dryRun ? '[DRY RUN] ' : ''}[HoneyTap] Git hooks (${uninstall ? 'uninstall' : 'install'}) in ${res.hooksDir}:`);
  for (const r of res.results) {
    console.log(`  - ${r.action}: ${r.path}`);
  }
  if (cleanFilter) {
    console.log(`  - clean-filter (${cleanFilter.action}): ${cleanFilter.attributesPath}`);
  }
}

async function cmdPermit(argv) {
  let conversationId = null;
  let targetDir = process.cwd();
  let scope = 'conversation';
  let explicitScope = false;
  let pathFilter = '*';
  let ttlMinutes = 60;
  let reason = '';
  let style = null;
  let asJson = false;
  const positionals = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') asJson = true;
    else if (arg === '--once') {
      scope = 'once';
      explicitScope = true;
    } else if (arg === '--permanent' || arg === '--perm') {
      scope = 'permanent';
      explicitScope = true;
    } else if (arg === '--conversation-scope' || arg === '--auto-conversation') {
      scope = 'conversation';
      explicitScope = true;
    } else if (arg === '--scope') {
      scope = normalizeScope(parseValueFlag(argv, i, arg));
      explicitScope = true;
      i++;
    } else if (arg === '--conversation-id' || arg === '-c') {
      conversationId = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--conversation') {
      // Support both `--conversation` (as scope flag) and `--conversation <id>` (backwards compatible)
      const next = argv[i + 1];
      if (next && !next.startsWith('-') && !['list', 'status', 'enable', 'disable', 'select', 'mode', 'gh', 'style', 'auto-scrub', 'allow', 'grant', 'revoke', 'lock', 'reset'].includes(next)) {
        conversationId = next;
        i++;
      } else {
        scope = 'conversation';
        explicitScope = true;
      }
    } else if (arg === '--ttl') {
      ttlMinutes = parseTtlMinutes(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--reason') {
      reason = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--path') {
      pathFilter = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--all') {
      positionals.push('--all');
    } else if (!arg.startsWith('-')) {
      positionals.push(arg);
    } else {
      throw new Error(`Unknown flag for permit: ${arg}`);
    }
  }

  const sub = (positionals[0] || 'list').toLowerCase();
  const resolvedCid = resolveActiveConversationId(targetDir, conversationId);

  if (sub === 'list' || sub === 'status' || sub === 'show') {
    const state = loadConversationPermissions(resolvedCid, targetDir);
    const matrix = getPermissionMatrix(resolvedCid, targetDir);
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            command: 'permit',
            subcommand: sub,
            conversationId: resolvedCid,
            enabledCount: matrix.filter((m) => m.enabled).length,
            totalCount: matrix.length,
            matrix,
            state,
          },
          null,
          2,
        ),
      );
      return;
    }
    console.log(formatPermissionMatrixText(resolvedCid, targetDir));
    console.log(`\nSummary: ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    console.log('Enable any permission anytime: honeytap permit enable <id1,id2> --scope <once|conversation|permanent>');
    return;
  }

  if (sub === 'select') {
    if (!process.stdin.isTTY) {
      throw new Error('Interactive "permit select" requires a TTY. Use "honeytap permit list" and "honeytap permit enable <ids> --scope <once|conversation|permanent>".');
    }
    const matrix = getPermissionMatrix(resolvedCid, targetDir);
    const rl = readline.createInterface({ input, output });
    try {
      console.log('\nHoneyTap Multi-Scope Permission Selector (all opt-in permissions default to DISABLED)\n');
      matrix.forEach((m, idx) => {
        const badge = m.enabled ? `[ENABLED: ${m.scope}]` : '[DISABLED]';
        console.log(`  ${String(idx + 1).padStart(2)}) ${m.id.padEnd(26)} ${badge.padEnd(22)} ${m.label}`);
      });
      const pick = (await rl.question('\nEnter numbers or IDs to enable (comma-separated, e.g. 1,5,9 or "none"): ')).trim();
      if (!pick || pick.toLowerCase() === 'none') {
        console.log('No permissions changed.');
        return;
      }
      const chosen = [];
      for (const tok of pick.split(',').map((s) => s.trim()).filter(Boolean)) {
        if (/^\d+$/.test(tok)) {
          const item = PERMISSION_CATALOG[Number(tok) - 1];
          if (!item) throw new Error(`Invalid selection number: ${tok}`);
          chosen.push(item.id);
        } else {
          chosen.push(tok);
        }
      }
      console.log('\nChoose permission scope:');
      console.log('  1) Yes, allow this time                         [DEFAULT #1 : once]');
      console.log('  2) Yes, and always allow for this conversation  [conversation auto]');
      console.log('  3) Yes, and always allow (Permanent)            [permanent]');
      const scopeAns = (await rl.question('\nSelect scope (1 / 2 / 3) [1]: ')).trim() || '1';
      const scopeMap = { '1': 'once', '2': 'conversation', '3': 'permanent' };
      const chosenScope = normalizeScope(scopeMap[scopeAns] || scopeAns, 'once');
      const res = setCatalogPermissions(resolvedCid, chosen, {
        enabled: true,
        scope: chosenScope,
        target: pathFilter,
        ttlMinutes,
        source: 'cli-select',
      });
      console.log(`\n[HoneyTap Permissions] Enabled [${res.changedIds.join(', ')}] under scope="${res.scope}".`);
    } finally {
      rl.close();
    }
    return;
  }

  if (sub === 'enable' || sub === 'disable') {
    const enabled = sub === 'enable';
    const rawIds = positionals.slice(1).flatMap((tok) => tok.split(',').map((s) => s.trim()).filter(Boolean));
    if (rawIds.length === 0) {
      throw new Error(`Usage: honeytap permit ${sub} <id1,id2|read|write|github|all> [--scope once|conversation|permanent]`);
    }
    const res = setCatalogPermissions(resolvedCid, rawIds, {
      enabled,
      scope,
      target: pathFilter,
      ttlMinutes,
      source: 'cli',
    });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: sub, conversationId: resolvedCid, ...res }, null, 2));
      return;
    }
    console.log(
      `[HoneyTap Permissions] ${enabled ? 'Enabled' : 'Disabled'} [${res.changedIds.join(', ')}] under scope="${res.scope}"${res.target !== '*' ? ` (target=${res.target})` : ''}.`,
    );
    return;
  }

  if (sub === 'mode') {
    const modeVal = positionals[1];
    if (!modeVal) throw new Error('Usage: honeytap permit mode <interactive|balanced|strict|advisory|auto-scrub> [--once|--conversation|--permanent]');
    const state = setConversationMode(resolvedCid, modeVal, { scope, ttlMinutes, source: 'cli' });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: 'mode', scope, conversationId: resolvedCid, state }, null, 2));
      return;
    }
    console.log(`[HoneyTap Permissions] Mode set (scope=${scope}) -> ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    return;
  }

  if (sub === 'gh' || sub === 'github') {
    const ghModeVal = positionals[1];
    if (!ghModeVal) throw new Error('Usage: honeytap permit gh <ask|yes|auto|no|off> [--once|--conversation|--permanent]');
    const state = setConversationGithubMode(resolvedCid, ghModeVal, { scope, ttlMinutes: ttlMinutes || 120, source: 'cli' });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: 'gh', scope, conversationId: resolvedCid, state }, null, 2));
      return;
    }
    console.log(`[HoneyTap GitHub Automation] Mode set (scope=${scope}) -> ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    return;
  }

  if (sub === 'style') {
    const styleVal = positionals[1] || style;
    if (!styleVal) throw new Error('Usage: honeytap permit style <star|hash> [--conversation|--permanent]');
    const state = setConversationStyle(resolvedCid, styleVal, { scope, ttlMinutes, source: 'cli' });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: 'style', scope, conversationId: resolvedCid, state }, null, 2));
      return;
    }
    console.log(`[HoneyTap Permissions] Style set (scope=${scope}) -> ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    return;
  }

  if (sub === 'auto-scrub' || sub === 'autoscrub') {
    const toggle = (positionals[1] || 'on').toLowerCase();
    const enabled = toggle === 'on' || toggle === 'true' || toggle === 'enable';
    if (!enabled && toggle !== 'off' && toggle !== 'false' && toggle !== 'disable') {
      throw new Error('Usage: honeytap permit auto-scrub <on|off> [--style star|hash] [--once|--conversation|--permanent]');
    }
    const state = setConversationAutoScrub(resolvedCid, enabled, { style, scope, ttlMinutes, source: 'cli' });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: 'auto-scrub', scope, conversationId: resolvedCid, state }, null, 2));
      return;
    }
    console.log(`[HoneyTap Permissions] Auto-scrub updated (scope=${scope}) -> ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    return;
  }

  if (sub === 'allow' || sub === 'grant') {
    const rawAction = (positionals[1] || '').toLowerCase();
    const target = positionals[2];
    if (!rawAction || !target) {
      throw new Error('Usage: honeytap permit allow <read-redacted|read-keys|read-raw|write|edit|rule|path|shell-read> <target> [--once|--conversation|--permanent]');
    }
    const action = rawAction === 'read' ? 'read-redacted' : rawAction;
    const { grant, state } = grantConversationPermission(resolvedCid, action, target, {
      scope,
      ttlMinutes,
      reason,
      source: 'cli',
    });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: 'allow', conversationId: resolvedCid, grant, state }, null, 2));
      return;
    }
    console.log(`[HoneyTap Permissions] Granted ${grant.id}: ${grant.action}(${grant.target}) under scope="${grant.scope}".`);
    console.log(`  Active: ${formatPermissionsSummary(state, resolvedCid, targetDir)}`);
    return;
  }

  if (sub === 'revoke' || sub === 'lock' || sub === 'reset' || sub === 'clear') {
    const hasAll = positionals.includes('--all');
    const maybeId = positionals[1] && positionals[1] !== '--all' ? positionals[1] : null;
    const includePermanent = hasAll || (explicitScope && scope === 'permanent') || sub === 'reset';
    const res = revokeConversationPermissions(resolvedCid, {
      grantId: maybeId,
      includePermanent,
      workspacePath: targetDir,
      source: 'cli',
    });
    if (asJson) {
      console.log(JSON.stringify({ command: 'permit', subcommand: sub, includePermanent, conversationId: resolvedCid, ...res }, null, 2));
      return;
    }
    console.log(
      maybeId
        ? `[HoneyTap Permissions] Revoked grant ${maybeId} (removed: ${res.removed}).`
        : includePermanent
          ? `[HoneyTap Permissions] Reset ALL conversation & permanent permissions back to DISABLED (removed: ${res.removed}).`
          : `[HoneyTap Permissions] Locked & cleared conversation permissions (removed: ${res.removed}; pass --permanent to reset permanent permissions).`,
    );
    return;
  }

  throw new Error(
    `Unknown permit subcommand "${sub}". Use: list, status, enable, disable, select, mode, gh, style, auto-scrub, allow, revoke, lock, reset.`,
  );
}

function cmdAuditLog(argv) {
  let limit = 25;
  let conversationId = null;
  let clear = false;
  let asJson = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') asJson = true;
    else if (arg === '--clear') clear = true;
    else if (arg === '--limit' || arg === '-n') {
      limit = Number(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--conversation' || arg === '-c') {
      conversationId = parseValueFlag(argv, i, arg);
      i++;
    } else {
      throw new Error(`Unknown flag for audit-log: ${arg}`);
    }
  }

  if (clear) {
    const cleared = clearAuditLog();
    if (asJson) console.log(JSON.stringify({ command: 'audit-log', cleared }, null, 2));
    else console.log(`[HoneyTap Audit Log] ${cleared ? 'Cleared local redacted audit log.' : 'Audit log was already empty.'}`);
    return;
  }

  const events = readAuditLog({ limit, conversationId });
  if (asJson) {
    console.log(JSON.stringify({ command: 'audit-log', count: events.length, events }, null, 2));
    return;
  }
  if (events.length === 0) {
    console.log('[HoneyTap Audit Log] No events recorded yet.');
    return;
  }
  console.log(`[HoneyTap Audit Log] Showing last ${events.length} redacted event(s):`);
  for (const e of events) {
    const parts = [e.ts, e.event, e.decision ? `decision=${e.decision}` : '', e.action ? `action=${e.action}` : '', e.ruleId ? `rule=${e.ruleId}` : '', e.target ? `target=${e.target}` : ''].filter(Boolean);
    console.log(`  - ${parts.join(' | ')}`);
  }
}

function cmdGh(argv) {
  let targetDir = process.cwd();
  let conversationId = null;
  let scope = 'conversation';
  let ttlMinutes = 120;
  let asJson = false;
  let dryRun = false;
  let pull = false;
  let push = true;
  let autoScrub = false;
  let style = 'star';
  let rebase = true;
  let autostash = true;
  let tag = false;
  let changelog = true;
  let draft = false;
  let prerelease = false;
  let autoMerge = false;
  let mergeCommit = false;
  let prRebase = false;
  let watch = false;
  let includeGh = true;
  let message = '';
  let title = '';
  let body = '';
  let base = '';
  let notes = '';
  let notesFile = '';
  let stateFilter = 'open';
  let limit = 20;
  let remote = 'origin';
  const labels = [];
  const reviewers = [];
  const positionals = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--json') asJson = true;
    else if (arg === '--dry-run') dryRun = true;
    else if (arg === '--pull') pull = true;
    else if (arg === '--no-push') push = false;
    else if (arg === '--auto-scrub') autoScrub = true;
    else if (arg === '--no-rebase') rebase = false;
    else if (arg === '--no-autostash') autostash = false;
    else if (arg === '--tag') tag = true;
    else if (arg === '--no-changelog') changelog = false;
    else if (arg === '--draft') draft = true;
    else if (arg === '--prerelease') prerelease = true;
    else if (arg === '--auto') autoMerge = true;
    else if (arg === '--merge') mergeCommit = true;
    else if (arg === '--rebase') prRebase = true;
    else if (arg === '--watch') watch = true;
    else if (arg === '--offline') includeGh = false;
    else if (arg === '--once') scope = 'once';
    else if (arg === '--permanent' || arg === '--perm') scope = 'permanent';
    else if (arg === '--scope') {
      scope = normalizeScope(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-c' || arg === '--conversation') {
      conversationId = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--ttl') {
      ttlMinutes = parseTtlMinutes(parseValueFlag(argv, i, arg), 120);
      i++;
    } else if (arg === '--style') {
      style = parseStyleValue(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '-m' || arg === '--message') {
      message = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--title') {
      title = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--body') {
      body = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--base') {
      base = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--notes') {
      notes = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--notes-file') {
      notesFile = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--state') {
      stateFilter = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--limit') {
      limit = Number(parseValueFlag(argv, i, arg));
      i++;
    } else if (arg === '--remote') {
      remote = parseValueFlag(argv, i, arg);
      i++;
    } else if (arg === '--label') {
      labels.push(...parseValueFlag(argv, i, arg).split(',').map((s) => s.trim()).filter(Boolean));
      i++;
    } else if (arg === '--reviewer') {
      reviewers.push(...parseValueFlag(argv, i, arg).split(',').map((s) => s.trim()).filter(Boolean));
      i++;
    } else if (!arg.startsWith('-')) {
      positionals.push(arg);
    } else {
      throw new Error(`Unknown flag for gh: ${arg}`);
    }
  }

  const sub = (positionals[0] || 'status').toLowerCase();
  const maybeDir = positionals[1] && fs.existsSync(path.resolve(positionals[1])) && fs.statSync(path.resolve(positionals[1])).isDirectory()
    ? path.resolve(positionals[1])
    : null;
  if (maybeDir && ['status', 'preflight', 'sync', 'pull', 'review', 'ship', 'push'].includes(sub)) {
    targetDir = maybeDir;
  }

  const out = (data, humanText) => {
    if (asJson) console.log(JSON.stringify(data, null, 2));
    else console.log(humanText);
  };

  if (sub === 'mode' || sub === 'ask' || sub === 'yes' || sub === 'auto' || sub === 'no' || sub === 'off') {
    const modeVal = sub === 'mode' ? positionals[1] : sub;
    if (!modeVal) throw new Error('Usage: honeytap gh mode <ask|yes|auto|no|off> [--once|--conversation|--permanent]');
    const resolvedCid = resolveActiveConversationId(targetDir, conversationId);
    const state = setConversationGithubMode(resolvedCid, modeVal, { scope, ttlMinutes, source: 'cli' });
    out(
      { command: 'gh', subcommand: 'mode', scope, conversationId: resolvedCid, state },
      `[HoneyTap GitHub Automation] Mode set (scope=${scope}) -> ${formatPermissionsSummary(state, resolvedCid, targetDir)}`,
    );
    return;
  }

  if (sub === 'status' || sub === 'preflight') {
    const snap = getRepoSnapshot(targetDir, { includeGh });
    const resolvedCid = resolveActiveConversationId(targetDir, conversationId);
    const convState = loadConversationPermissions(resolvedCid, targetDir);
    const cfg = loadProjectConfig(targetDir);
    const effectiveGh = resolveEffectiveGithubAutomation(cfg, convState);
    const data = {
      command: 'gh',
      subcommand: 'status',
      effectiveGithubMode: effectiveGh.mode,
      enabledCapabilities: effectiveGh.capabilities,
      githubAutomationEnabled: cfg.githubAutomation?.enabled !== false,
      snapshot: snap,
    };
    out(
      data,
      snap.isGitRepo
        ? `[HoneyTap GitHub Status] ${snap.branch} (${snap.headSha}) | dirty=${snap.dirtyCount} ahead=${snap.ahead} behind=${snap.behind} | mode=${effectiveGh.mode} | remote=${snap.remoteUrl || 'none'} | version=${snap.currentVersion || snap.latestTag || 'unversioned'}`
        : `[HoneyTap GitHub Status] Not a Git repository: ${targetDir}`,
    );
    return;
  }

  if (sub === 'sync' || sub === 'pull') {
    const res = syncRepository(targetDir, { rebase, autostash, remote, dryRun });
    out(res, `[HoneyTap GitHub Sync] ${res.action}${res.stdout ? ` — ${res.stdout}` : ''}`);
    if (res.ok === false) process.exit(1);
    return;
  }

  if (sub === 'review') {
    const res = reviewRepository(targetDir, { includePr: includeGh });
    out(
      res,
      `[HoneyTap GitHub Review] readyToShip=${res.readyToShip} | secrets=${res.security.workingTreeFindings + res.security.stagedFindings + res.security.unpushedFindings} (blocked=${res.security.blocked}) | hygieneIssues=${res.hygieneIssues.length}${res.prFeedback ? ` | PR #${res.prFeedback.number} (${res.prFeedback.reviewDecision || 'PENDING'}, failingChecks=${res.prFeedback.failingChecks.length})` : ''}`,
    );
    if (!res.readyToShip) process.exit(1);
    return;
  }

  if (sub === 'ship' || sub === 'push') {
    const res = shipRepository(targetDir, { message, pull, autoScrub, style, push, remote, dryRun });
    out(
      res,
      res.ok
        ? `${dryRun ? '[DRY RUN] ' : ''}[HoneyTap GitHub Ship] Complete on ${res.snapshot?.branch || res.branch} (committed=${Boolean(res.committed)}, pushed=${Boolean(res.pushed)}).`
        : `[HoneyTap GitHub Ship] BLOCKED (${res.stage}): ${res.message}`,
    );
    if (!res.ok) process.exit(1);
    return;
  }

  if (sub === 'version' || sub === 'bump') {
    const bumpSpec = positionals[1];
    if (!bumpSpec) throw new Error('Usage: honeytap gh version <patch|minor|major|X.Y.Z> [--tag] [--dry-run]');
    const res = bumpVersion(targetDir, bumpSpec, { tag, changelog, dryRun });
    out(
      res,
      `${dryRun ? '[DRY RUN] ' : ''}[HoneyTap Version] ${res.previousVersion} -> ${res.nextVersion} (files=${res.updatedFiles.length}, changelog=${res.changelogUpdated}, tag=${res.tagCreated ? res.tagName : 'none'})`,
    );
    return;
  }

  if (sub === 'pr') {
    const prSub = positionals[1] || 'list';
    const prNum = positionals[2];
    const res = managePr(targetDir, prSub, {
      number: prNum,
      title,
      body,
      base,
      draft,
      labels,
      reviewers,
      state: stateFilter,
      limit,
      auto: autoMerge,
      merge: mergeCommit,
      rebase: prRebase,
      watch,
      dryRun,
    });
    out(res, `[HoneyTap GitHub PR] ${res.action} completed.${res.url ? ` ${res.url}` : ''}`);
    if (res.ok === false) process.exit(1);
    return;
  }

  if (sub === 'release') {
    const relSub = positionals[1] || 'list';
    const relTag = positionals[2];
    const res = manageRelease(targetDir, relSub, {
      tag: relTag,
      title,
      notes,
      notesFile,
      draft,
      prerelease,
      limit,
      dryRun,
    });
    out(res, `[HoneyTap GitHub Release] ${res.action} completed.${res.url ? ` ${res.url}` : ''}`);
    if (res.ok === false) process.exit(1);
    return;
  }

  if (sub === 'issues' || sub === 'issue') {
    const issSub = positionals[1] || 'list';
    const issNum = positionals[2];
    const res = manageIssues(targetDir, issSub, {
      number: issNum,
      title,
      body,
      comment: body || message,
      labels,
      state: stateFilter,
      limit,
      dryRun,
    });
    out(res, `[HoneyTap GitHub Issues] ${res.action} completed.${res.url ? ` ${res.url}` : ''}`);
    return;
  }

  if (sub === 'ci' || sub === 'actions') {
    const ciSub = positionals[1] || 'status';
    const runId = positionals[2];
    const res = manageCi(targetDir, ciSub, { runId, limit });
    out(res, `[HoneyTap GitHub CI] ${res.action} completed.`);
    if (res.ok === false) process.exit(1);
    return;
  }

  if (sub === 'repo') {
    const repoSub = positionals[1] || 'view';
    const res = manageRepo(targetDir, repoSub, {});
    out(res, `[HoneyTap GitHub Repo] ${res.action} completed.`);
    return;
  }

  if (sub === 'branch') {
    const brSub = positionals[1] || 'list';
    const brName = positionals[2];
    const res = manageBranch(targetDir, brSub, { name: brName, dryRun });
    out(res, `[HoneyTap GitHub Branch] ${res.action} completed.`);
    return;
  }

  throw new Error(
    `Unknown gh subcommand "${sub}". Valid: status, mode, sync, review, ship, version, pr, release, issues, ci, repo, branch.`,
  );
}

function cmdInitCi(argv) {
  let targetDir = process.cwd();
  let dryRun = false;
  let asJson = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--dry-run') dryRun = true;
    else if (arg === '--json') asJson = true;
    else if (arg === '-t' || arg === '--target') {
      targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else if (!arg.startsWith('-')) {
      targetDir = path.resolve(arg);
    } else {
      throw new Error(`Unknown flag for init-ci: ${arg}`);
    }
  }

  const dest = assertWithinBase(targetDir, path.join(targetDir, '.github', 'workflows', 'honeytap-secret-scan.yml'));
  const content = fs.readFileSync(CI_TEMPLATE_PATH, 'utf8');
  if (!dryRun) {
    writeFileNoFollow(targetDir, dest, content);
  }
  const out = { command: 'init-ci', path: dest, action: dryRun ? 'would write' : 'written' };
  if (asJson) console.log(JSON.stringify(out, null, 2));
  else console.log(`${dryRun ? '[DRY RUN] ' : ''}[HoneyTap] ${out.action} GitHub Actions secret gate -> ${dest}`);
}

function syncIdeRuleFile(projectRoot, relFile, block, { isCursorMdc, uninstall, dryRun }) {
  const destPath = assertWithinBase(projectRoot, path.join(projectRoot, relFile));

  if (uninstall) {
    if (!fs.existsSync(destPath)) return { path: destPath, action: 'skipped (not found)' };
    if (isCursorMdc || relFile.endsWith('honeytap-secret-shield.md')) {
      if (!dryRun) fs.rmSync(destPath, { force: true });
      return { path: destPath, action: dryRun ? 'would remove' : 'removed' };
    }
    const existing = fs.readFileSync(destPath, 'utf8');
    const startIdx = existing.indexOf(MARKER_START);
    const endIdx = existing.indexOf(MARKER_END);
    if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) return { path: destPath, action: 'skipped (no marker)' };
    const updated = [existing.slice(0, startIdx).trimEnd(), existing.slice(endIdx + MARKER_END.length).trimStart()]
      .filter(Boolean)
      .join('\n\n')
      .trim();
    if (!dryRun) {
      if (!updated) fs.rmSync(destPath, { force: true });
      else writeFileNoFollow(projectRoot, destPath, `${updated}\n`);
    }
    return { path: destPath, action: dryRun ? 'would strip block' : 'stripped plugin block' };
  }

  if (isCursorMdc) {
    const mdc = fs.readFileSync(CURSOR_RULE_SOURCE, 'utf8');
    if (!dryRun) {
      writeFileNoFollow(projectRoot, destPath, mdc);
    }
    return { path: destPath, action: dryRun ? 'would write' : 'written' };
  }

  if (relFile.endsWith('honeytap-secret-shield.md')) {
    if (!dryRun) {
      writeFileNoFollow(projectRoot, destPath, `${block}\n`);
    }
    return { path: destPath, action: dryRun ? 'would write' : 'written' };
  }

  let next = `${block}\n`;
  if (fs.existsSync(destPath)) {
    const existing = fs.readFileSync(destPath, 'utf8');
    const startIdx = existing.indexOf(MARKER_START);
    const endIdx = existing.indexOf(MARKER_END);
    if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
      const before = existing.slice(0, startIdx).trimEnd();
      const after = existing.slice(endIdx + MARKER_END.length).trimStart();
      next = [before, block, after].filter(Boolean).join('\n\n') + '\n';
    } else {
      next = `${existing.trimEnd()}\n\n${block}\n`;
    }
  }
  if (!dryRun) {
    writeFileNoFollow(projectRoot, destPath, next);
  }
  return { path: destPath, action: dryRun ? 'would sync' : 'synced' };
}

async function cmdInstallIde(argv, catalog) {
  const opts = {
    all: false,
    skills: [],
    agents: [],
    scope: 'project',
    targetDir: process.cwd(),
    withRules: null,
    withAgents: null,
    uninstall: false,
    dryRun: false,
    yes: false,
    list: false,
    json: false,
  };
  const split = (v) => v.split(',').map((s) => s.trim()).filter(Boolean);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--all') opts.all = true;
    else if (arg === '-g' || arg === '--global') opts.scope = 'global';
    else if (arg === '-p' || arg === '--project') opts.scope = 'project';
    else if (arg === '--with-rules') opts.withRules = true;
    else if (arg === '--no-rules') opts.withRules = false;
    else if (arg === '--with-agents') opts.withAgents = true;
    else if (arg === '--no-agents') opts.withAgents = false;
    else if (arg === '--uninstall' || arg === '--remove') opts.uninstall = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '-y' || arg === '--yes') opts.yes = true;
    else if (arg === '-l' || arg === '--list') opts.list = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '-s' || arg === '--skill' || arg === '--skills') {
      opts.skills.push(...split(parseValueFlag(argv, i, arg)));
      i++;
    } else if (arg === '-a' || arg === '--agent' || arg === '--agents' || arg === '--ide') {
      opts.agents.push(...split(parseValueFlag(argv, i, arg)));
      i++;
    } else if (arg === '-t' || arg === '--target') {
      opts.targetDir = path.resolve(parseValueFlag(argv, i, arg));
      i++;
    } else {
      throw new Error(`Unknown flag for install-ide: ${arg}`);
    }
  }

  if (opts.list) {
    if (opts.json) {
      console.log(JSON.stringify(catalog, null, 2));
      return;
    }
    console.log(`\nHoneyTap v${catalog.version} — ${catalog.skills.length} Skills · ${catalog.agents.length} Supported IDEs/Agents`);
    console.log('\nSkills:');
    catalog.skills.forEach((s, idx) => console.log(`  ${idx + 1}. ${s.slug}`));
    console.log('\nEditors / Agents:');
    for (const a of catalog.agents) console.log(`  - ${a.id.padEnd(16)} ${a.name}`);
    return;
  }

  if (!opts.all && opts.skills.length === 0) {
    if (opts.yes || !process.stdin.isTTY) {
      throw new Error('No skills selected. Pass --all or --skill <slugs> (or run interactively in a TTY).');
    }
    const rl = readline.createInterface({ input, output });
    try {
      console.log(`\nHoneyTap v${catalog.version} — Multi-IDE Skill Installer\n`);
      catalog.skills.forEach((s, idx) => console.log(`  ${idx + 1}) ${s.slug}`));
      const ans = (await rl.question('\nSelect skills (e.g. 1,2 or slug names, or press Enter for ALL): ')).trim();
      if (!ans || ans.toLowerCase() === 'all') {
        opts.all = true;
      } else {
        for (const tok of split(ans)) {
          if (/^\d+$/.test(tok)) {
            const idx = Number(tok) - 1;
            if (!catalog.skills[idx]) throw new Error(`Invalid skill number: ${tok}`);
            opts.skills.push(catalog.skills[idx].slug);
          } else {
            opts.skills.push(tok);
          }
        }
      }
      const ideAns = (await rl.question('Target IDEs (e.g. cursor,opencode,claude-code or all; default: universal): ')).trim();
      if (ideAns) opts.agents = split(ideAns);
    } finally {
      rl.close();
    }
  }

  const bySlug = new Map(catalog.skills.map((s) => [s.slug, s]));
  const selectedSlugs = new Set();
  if (opts.all) {
    for (const s of catalog.skills) selectedSlugs.add(s.slug);
  }
  for (const s of opts.skills) {
    if (!SAFE_SLUG_RE.test(s) || !bySlug.has(s)) throw new Error(`Unknown HoneyTap skill: ${s}`);
    selectedSlugs.add(s);
  }
  const selectedSkills = [...selectedSlugs].sort().map((slug) => bySlug.get(slug));

  const byAgent = new Map(catalog.agents.map((a) => [a.id, a]));
  const targetIds = new Set();
  if (opts.agents.length === 0) {
    targetIds.add('universal');
  } else {
    for (const a of opts.agents) {
      if (a === 'all' || a === '*') {
        for (const entry of catalog.agents) {
          if (entry.id !== 'universal') targetIds.add(entry.id);
        }
      } else {
        if (!byAgent.has(a)) throw new Error(`Unknown agent: ${a}`);
        targetIds.add(a);
      }
    }
  }
  const targetAgents = [...targetIds].map((id) => byAgent.get(id));

  const homeDir = os.homedir();
  const projectRoot = path.resolve(opts.targetDir);
  const report = {
    version: catalog.version,
    mode: opts.uninstall ? 'uninstall' : 'install',
    scope: opts.scope,
    dryRun: opts.dryRun,
    selectedSkills: selectedSkills.map((s) => s.slug),
    targetAgents: targetAgents.map((a) => a.id),
    skillDirectories: [],
    rulesFiles: [],
    agentDirectories: [],
  };

  const destMap = new Map();
  for (const agent of targetAgents) {
    const rawDest = opts.scope === 'global' ? expandHome(agent.globalSkillsDir, homeDir) : path.join(projectRoot, agent.projectSkillsDir);
    const resolved = assertWithinBase(opts.scope === 'global' ? homeDir : projectRoot, rawDest);
    if (!destMap.has(resolved)) destMap.set(resolved, []);
    destMap.get(resolved).push(agent.id);
  }

  for (const [destRoot, agents] of destMap.entries()) {
    let count = 0;
    for (const skill of selectedSkills) {
      const srcDir = assertWithinBase(path.join(PLUGIN_ROOT, 'skills'), path.join(PLUGIN_ROOT, 'skills', skill.slug));
      const dstDir = assertWithinBase(destRoot, path.join(destRoot, skill.slug));
      if (opts.uninstall) {
        if (fs.existsSync(dstDir)) {
          if (!opts.dryRun) fs.rmSync(dstDir, { recursive: true, force: true });
          count++;
        }
      } else {
        if (!opts.dryRun) {
          fs.mkdirSync(destRoot, { recursive: true });
          fs.cpSync(srcDir, dstDir, { recursive: true, force: true });
        }
        count++;
      }
    }
    report.skillDirectories.push({ path: destRoot, agents, count, action: opts.uninstall ? 'removed' : 'installed' });
  }

  if (opts.scope === 'project') {
    const applyRules = opts.withRules ?? opts.all;
    const applyAgents = opts.withAgents ?? opts.all;

    if (applyRules) {
      const fullRulesDest = assertWithinBase(projectRoot, path.join(projectRoot, '.agents', 'rules', 'honeytap-rules.md'));
      if (opts.uninstall) {
        if (fs.existsSync(fullRulesDest)) {
          if (!opts.dryRun) fs.rmSync(fullRulesDest, { force: true });
          report.rulesFiles.push({ path: fullRulesDest, action: 'removed' });
        }
      } else if (fs.existsSync(RULES_SOURCE)) {
        if (!opts.dryRun) {
          writeFileNoFollow(projectRoot, fullRulesDest, fs.readFileSync(RULES_SOURCE, 'utf8'));
        }
        report.rulesFiles.push({ path: fullRulesDest, action: 'written' });
      }

      const seen = new Set();
      for (const agent of targetAgents) {
        if (!agent.rulesFile || seen.has(agent.rulesFile)) continue;
        seen.add(agent.rulesFile);
        const block = [
          MARKER_START,
          `<!-- Generated by HoneyTap v${catalog.version} -->`,
          '',
          '## HoneyTap Zero-Leak Secret Shield Rules',
          '',
          'Enforce the 15 Zero-Leak Guardrails in `.agents/rules/honeytap-rules.md`: never commit API keys, traditional tokens, license keys, Laravel seeder/factory secrets, or `.env` files; auto-star/SHA-256 hash tokens before commit/push and keep secret files hidden from LLM/VLM tools.',
          '',
          ...selectedSkills.map((s) => `- \`${s.slug}\` (\`${agent.projectSkillsDir}/${s.slug}/SKILL.md\`)`),
          '',
          MARKER_END,
        ].join('\n');
        report.rulesFiles.push(
          syncIdeRuleFile(projectRoot, agent.rulesFile, block, {
            isCursorMdc: agent.rulesFile.endsWith('.mdc'),
            uninstall: opts.uninstall,
            dryRun: opts.dryRun,
          }),
        );
      }
    }

    if (applyAgents && fs.existsSync(AGENTS_SOURCE_DIR)) {
      const seenDirs = new Set();
      const files = fs.readdirSync(AGENTS_SOURCE_DIR).filter((f) => f.endsWith('.md')).sort();
      for (const agent of targetAgents) {
        if (!agent.agentsDir || seenDirs.has(agent.agentsDir)) continue;
        seenDirs.add(agent.agentsDir);
        const dstDir = assertWithinBase(projectRoot, path.join(projectRoot, agent.agentsDir));
        let count = 0;
        for (const f of files) {
          const dstFile = assertWithinBase(dstDir, path.join(dstDir, f));
          if (opts.uninstall) {
            if (fs.existsSync(dstFile)) {
              if (!opts.dryRun) fs.rmSync(dstFile, { force: true });
              count++;
            }
          } else {
            if (!opts.dryRun) {
              writeFileNoFollow(projectRoot, dstFile, fs.readFileSync(path.join(AGENTS_SOURCE_DIR, f), 'utf8'));
            }
            count++;
          }
        }
        report.agentDirectories.push({ path: dstDir, count, action: opts.uninstall ? 'removed' : 'installed' });
      }
    }
  }

  if (opts.json) console.log(JSON.stringify(report, null, 2));
  else {
    console.log(`[HoneyTap v${catalog.version}] ${report.mode} complete (${report.selectedSkills.length} skills -> ${report.targetAgents.join(', ')}).`);
  }
}

async function main() {
  const catalog = loadCatalog();
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp(catalog.version);
    return;
  }
  if (cmd === '-v' || cmd === '--version' || cmd === 'version') {
    console.log(catalog.version);
    return;
  }

  const rest = argv.slice(1);
  if (cmd === 'protect') cmdProtect(rest);
  else if (cmd === 'ignore') cmdIgnore(rest);
  else if (cmd === 'scan') cmdScan(rest);
  else if (cmd === 'sanitize' || cmd === 'scrub') cmdSanitize(rest);
  else if (cmd === 'permit' || cmd === 'permission' || cmd === 'permissions') await cmdPermit(rest);
  else if (cmd === 'gh' || cmd === 'github') cmdGh(rest);
  else if (cmd === 'audit-log' || cmd === 'audit') cmdAuditLog(rest);
  else if (cmd === 'filter-clean') cmdFilterClean(rest);
  else if (cmd === 'ai-shield') cmdAiShield(rest);
  else if (cmd === 'install-hooks') cmdHooks(rest, false);
  else if (cmd === 'uninstall-hooks') cmdHooks(rest, true);
  else if (cmd === 'init-ci') cmdInitCi(rest);
  else if (cmd === 'install-ide') await cmdInstallIde(rest, catalog);
  else if (cmd === 'list' || cmd === '--list') await cmdInstallIde(['--list', ...rest], catalog);
  else throw new Error(`Unknown command "${cmd}". Run "honeytap --help" for usage.`);
}

main().catch((err) => {
  console.error(`[HoneyTap Error] ${err.message}`);
  process.exit(1);
});
