#!/usr/bin/env node
/**
 * HoneyTap Live PreToolUse Secret, Conversation Permission & Git Guard (v2.1.0)
 *
 * Enforces Balanced Defense + Per-Conversation Permissions + Hardened Shell/Git Guards:
 * - Conversation Permissions (`lib/permissions.mjs`, enabled by default):
 *   - Honors scoped, TTL-bounded per-conversation grants (`read-redacted`, `read-keys`,
 *     `read-raw`, `write`, `edit`, `rule`, `path`, `shell-read`) and mode overrides
 *     (`interactive`, `auto-scrub`, `balanced`, `strict`, `advisory`).
 *   - When `autoScrubOnWrite` is active (via `.honeytap.json` or conversation `auto-scrub on`),
 *     automatically stars or SHA-256 hashes detected secrets on write/edit using native
 *     Antigravity `overwrite` arguments so scrubbing happens automatically.
 * - Hardened Shell, Interpreter & Exfiltration Defenses:
 *   - Blocks direct shell reads, input redirections (`< .env`), command substitutions
 *     (`$(cat .env)`), scripting one-liners (`node -e`, `python -c`, `php -r`, `pwsh -c`)
 *     reading sensitive files or dumping env (`process.env`, `os.environ`, `$env:`, `$_ENV`).
 *   - Blocks network exfiltration (`curl -d @.env`, `curl -F file=@id_rsa`, `Invoke-RestMethod -InFile .env`,
 *     `scp .env remote:`, live secrets in `curl`/`wget` headers or URLs).
 *   - Blocks Git security bypasses (`git -c core.hooksPath=...`, `git -c filter.honeytap.*=...`,
 *     `--no-verify` with staged/unpushed secrets).
 * - Immutable Security Floor: conversation permissions NEVER silently allow pushing live
 *   secrets to GitHub, force-adding `.env`, or exfiltrating secrets over the network.
 *
 * Output strictly follows Antigravity PreToolUse protojson contract (`decision`, `reason`, `overwrite`).
 * Never prints raw secrets — all findings are redacted.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  appendAuditEvent,
  consumeOnceGrant,
  consumeOncePermission,
  formatStandardPermissionPrompt,
  hasConversationGrant,
  loadConversationPermissions,
  resolveEffectiveConfig,
  resolveReadGrant,
  setPendingPrompt,
} from '../lib/permissions.mjs';
import { classifySensitiveFile, decisionForConfidence } from '../lib/rules.mjs';
import { sanitizeText } from '../lib/sanitizer.mjs';
import {
  isGitIgnored,
  isGitRepo,
  isGitTracked,
  isPathIgnoredByHoneytap,
  loadProjectConfig,
  scanStaged,
  scanText,
  scanUnpushed,
} from '../lib/scanner.mjs';

const EDIT_TOOLS = new Set(['edit_file', 'replace_file_content', 'multi_replace_file_content', 'edit', 'str_replace']);
const WRITE_TOOLS = new Set(['write_file', 'write_to_file', 'create_file', 'write']);
const READ_TOOLS = new Set(['read_file', 'view_file', 'view_file_outline', 'view_code_item', 'grep_search']);
const UNREDACTED_READ_TOOLS = new Set(['grep_search', 'view_file_outline', 'view_code_item']);
const SHELL_READ_CMDS = new Set([
  'cat', 'type', 'get-content', 'gc', 'head', 'tail', 'less', 'more', 'sed', 'awk',
  'grep', 'rg', 'select-string', 'sls', 'jq', 'base64', 'xxd', 'strings', 'nl',
]);
const INTERPRETER_CMDS = new Set([
  'node', 'python', 'python3', 'py', 'php', 'ruby', 'perl', 'pwsh', 'powershell', 'bash', 'sh', 'zsh',
]);
const NET_EXFIL_CMDS = new Set([
  'curl', 'wget', 'invoke-restmethod', 'irm', 'invoke-webrequest', 'iwr', 'scp', 'rsync', 'nc', 'ncat',
]);
const SKIP_SEARCH_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', '.nuxt', 'target', '__pycache__', '.venv']);
const MAX_UPLOAD_SCAN_BYTES = 1024 * 1024;

function emit(decision, reason, overwrite) {
  const out = { decision };
  if (reason) out.reason = reason;
  if (overwrite && typeof overwrite === 'object' && Object.keys(overwrite).length > 0) {
    out.overwrite = overwrite;
  }
  process.stdout.write(`${JSON.stringify(out)}\n`);
  process.exit(0);
}

function findGitRoot(startDir) {
  if (!startDir) return null;
  let current = path.resolve(startDir);
  for (let depth = 0; depth < 20; depth++) {
    if (fs.existsSync(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

function buildResultingContent(toolName, absTarget, args) {
  const isFullWrite =
    WRITE_TOOLS.has(toolName) ||
    typeof args.Content === 'string' ||
    typeof args.content === 'string' ||
    typeof args.CodeContent === 'string';

  if (isFullWrite && !EDIT_TOOLS.has(toolName)) {
    const text = args.Content ?? args.content ?? args.CodeContent ?? '';
    if (args.Append === true && fs.existsSync(absTarget)) {
      try {
        return { ok: true, content: fs.readFileSync(absTarget, 'utf8') + String(text) };
      } catch {
        return { ok: false, reason: 'unable to read existing file before Append write' };
      }
    }
    return { ok: true, content: String(text) };
  }

  if (!fs.existsSync(absTarget)) {
    return { ok: false, reason: 'target file does not exist on disk for partial edit inspection' };
  }

  let current;
  try {
    current = fs.readFileSync(absTarget, 'utf8');
  } catch {
    return { ok: false, reason: 'unable to read existing file for partial edit inspection' };
  }

  const ops = [];
  if (Array.isArray(args.Edits) && args.Edits.length > 0) {
    for (const e of args.Edits) {
      if (typeof e?.Target !== 'string' || typeof e?.Replacement !== 'string') {
        return { ok: false, reason: 'malformed Edits entry' };
      }
      ops.push({ target: e.Target, replacement: e.Replacement, replaceAll: true });
    }
  } else if (Array.isArray(args.ReplacementChunks) && args.ReplacementChunks.length > 0) {
    for (const c of args.ReplacementChunks) {
      if (typeof c?.TargetContent !== 'string' || typeof c?.ReplacementContent !== 'string') {
        return { ok: false, reason: 'malformed ReplacementChunks entry' };
      }
      ops.push({ target: c.TargetContent, replacement: c.ReplacementContent, replaceAll: Boolean(c.AllowMultiple) });
    }
  } else if (typeof args.Target === 'string' && typeof args.Replacement === 'string') {
    ops.push({ target: args.Target, replacement: args.Replacement, replaceAll: true });
  } else if (typeof args.TargetContent === 'string' && typeof args.ReplacementContent === 'string') {
    ops.push({ target: args.TargetContent, replacement: args.ReplacementContent, replaceAll: Boolean(args.AllowMultiple) });
  } else if (typeof args.old_string === 'string' && typeof args.new_string === 'string') {
    ops.push({ target: args.old_string, replacement: args.new_string, replaceAll: Boolean(args.replace_all) });
  } else {
    return { ok: false, reason: 'unrecognized edit payload shape' };
  }

  let resulting = current;
  for (const op of ops) {
    if (!op.target || !resulting.includes(op.target)) {
      return { ok: false, reason: 'edit target text was not found in existing file' };
    }
    resulting = op.replaceAll ? resulting.replaceAll(op.target, op.replacement) : resulting.replace(op.target, op.replacement);
  }

  return { ok: true, content: resulting };
}

/**
 * Build an Antigravity `overwrite` argument object that automatically scrubs detected
 * secrets/tokens in write_file or edit_file payloads when `autoScrubOnWrite` is enabled.
 */
function buildAutoScrubOverwrite(toolName, args, relPath, style, ignoreRules) {
  const isFullWrite =
    WRITE_TOOLS.has(toolName) ||
    typeof args.Content === 'string' ||
    typeof args.content === 'string' ||
    typeof args.CodeContent === 'string';

  if (isFullWrite && !EDIT_TOOLS.has(toolName)) {
    const key = typeof args.Content === 'string' ? 'Content' : typeof args.content === 'string' ? 'content' : 'CodeContent';
    const res = sanitizeText(String(args[key] ?? ''), relPath, { style, ignoreRules });
    if (res.changed) return { overwrite: { [key]: res.sanitized }, count: res.count };
    return null;
  }

  if (Array.isArray(args.Edits) && args.Edits.length > 0) {
    let total = 0;
    const nextEdits = args.Edits.map((e) => {
      const res = sanitizeText(String(e.Replacement ?? ''), relPath, { style, ignoreRules });
      if (res.changed) total += res.count;
      return { ...e, Replacement: res.changed ? res.sanitized : e.Replacement };
    });
    if (total > 0) return { overwrite: { Edits: nextEdits }, count: total };
    return null;
  }

  if (Array.isArray(args.ReplacementChunks) && args.ReplacementChunks.length > 0) {
    let total = 0;
    const nextChunks = args.ReplacementChunks.map((c) => {
      const res = sanitizeText(String(c.ReplacementContent ?? ''), relPath, { style, ignoreRules });
      if (res.changed) total += res.count;
      return { ...c, ReplacementContent: res.changed ? res.sanitized : c.ReplacementContent };
    });
    if (total > 0) return { overwrite: { ReplacementChunks: nextChunks }, count: total };
    return null;
  }

  for (const key of ['Replacement', 'ReplacementContent', 'new_string']) {
    if (typeof args[key] === 'string') {
      const res = sanitizeText(args[key], relPath, { style, ignoreRules });
      if (res.changed) return { overwrite: { [key]: res.sanitized }, count: res.count };
    }
  }

  return null;
}

function formatHookFindings(findings, prefix) {
  const shown = findings.slice(0, 5);
  const lines = shown.map((f) => `- [${f.ruleId}] ${f.file}:${f.line} — ${f.name} (${f.maskedMatch})`);
  if (findings.length > shown.length) {
    lines.push(`- ... and ${findings.length - shown.length} additional finding(s).`);
  }
  return `${prefix}\n${lines.join('\n')}`;
}

function decisionForRecoverable(cfg) {
  if (cfg.effectiveMode === 'advisory' || cfg.effectiveMode === 'interactive') {
    return 'force_ask';
  }
  return 'deny';
}

function findUnignoredSensitiveDescendant(searchDir, repoRoot, cfg) {
  const inGit = isGitRepo(repoRoot);
  const stack = [{ dir: searchDir, depth: 0 }];
  let checked = 0;

  while (stack.length > 0 && checked < 400) {
    const { dir, depth } = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (SKIP_SEARCH_DIRS.has(e.name)) continue;
      checked++;
      const full = path.join(dir, e.name);
      const rel = path.relative(repoRoot, full).split(path.sep).join('/');
      if (isPathIgnoredByHoneytap(rel, cfg.ignorePaths)) continue;
      if (e.isDirectory()) {
        if (depth < 4 && !(inGit && isGitIgnored(repoRoot, rel))) {
          stack.push({ dir: full, depth: depth + 1 });
        }
        continue;
      }
      const cls = classifySensitiveFile(rel);
      if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
        const ignored = inGit ? isGitIgnored(repoRoot, rel) : false;
        const tracked = inGit ? isGitTracked(repoRoot, rel) : false;
        if (!ignored || tracked) {
          return { rel, cls };
        }
      }
    }
  }
  return null;
}

function scanLocalFileForSecrets(absFile, relLabel, cfg) {
  try {
    const st = fs.statSync(absFile);
    if (!st.isFile() || st.size === 0 || st.size > MAX_UPLOAD_SCAN_BYTES) return [];
    const text = fs.readFileSync(absFile, 'utf8');
    if (text.includes('\0')) return [];
    return scanText(text, relLabel, { mode: cfg.mode, ignoreRules: cfg.ignoreRules });
  } catch {
    return [];
  }
}

function resolveShellCommandTokens(tokens) {
  let idx = 0;
  while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx])) {
    idx++;
  }
  if (idx >= tokens.length) return { isBareEnvDump: false, tokens: [] };

  const cmd = path.basename(tokens[idx].toLowerCase()).replace(/\.exe$/, '');
  if (cmd === 'env') {
    let j = idx + 1;
    while (j < tokens.length) {
      const t = tokens[j];
      if (t === '--') {
        j++;
        break;
      }
      if (t === '-u' || t === '--unset' || t === '-C' || t === '--chdir' || t === '-S' || t === '--split-string') {
        j += 2;
        continue;
      }
      if (t.startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) {
        j++;
        continue;
      }
      break;
    }
    if (j >= tokens.length) {
      return { isBareEnvDump: true, tokens: tokens.slice(idx) };
    }
    return resolveShellCommandTokens(tokens.slice(j));
  }

  return { isBareEnvDump: false, tokens: tokens.slice(idx) };
}

/**
 * Inspect read/search tools with Conversation Permission support.
 */
function handleReadTool(toolName, payload, args) {
  const rawTarget = args.Path || args.AbsolutePath || args.SearchPath || args.file_path || args.path || '';
  if (!rawTarget || typeof rawTarget !== 'string') {
    return emit('allow');
  }

  const baseCwd = payload.cwd || payload.workspacePaths?.[0] || process.cwd();
  const absTarget = path.isAbsolute(rawTarget) ? path.resolve(rawTarget) : path.resolve(baseCwd, rawTarget);
  const repoRoot = findGitRoot(path.dirname(absTarget)) || findGitRoot(baseCwd) || path.resolve(baseCwd);
  const relPath = path.relative(repoRoot, absTarget).split(path.sep).join('/');

  const conversationId = String(payload.conversationId || '').trim();
  const baseCfg = loadProjectConfig(repoRoot);
  const convState = baseCfg.conversationPermission ? loadConversationPermissions(conversationId, repoRoot) : null;
  const cfg = resolveEffectiveConfig(baseCfg, convState);

  if (cfg.aiReadGuard === false) return emit('allow');
  if (isPathIgnoredByHoneytap(relPath, cfg.ignorePaths)) return emit('allow');

  const candidates = [relPath];
  try {
    if (fs.existsSync(absTarget)) {
      const realAbs = fs.realpathSync(absTarget);
      if (realAbs !== absTarget) {
        candidates.push(path.relative(repoRoot, realAbs).split(path.sep).join('/'));
      }
    }
  } catch {
    // Ignore unreadable symlink targets
  }

  for (const candidate of candidates) {
    const fileCls = classifySensitiveFile(candidate);
    if (fileCls.sensitive && !cfg.ignoreRules.has(fileCls.id)) {
      // Allow read_file / view_file if the user explicitly granted a conversation permission!
      // (PostToolUse will still star/hash all values for `read-redacted` and `read-keys`!)
      if (!UNREDACTED_READ_TOOLS.has(toolName)) {
        const readGrant = resolveReadGrant(convState, candidate) || resolveReadGrant(convState, relPath);
        if (readGrant) {
          appendAuditEvent({
            conversationId,
            event: 'pre_read_permitted',
            decision: 'allow',
            action: readGrant,
            target: candidate,
            ruleId: fileCls.id,
          });
          return emit('allow');
        }
      }

      const decision = decisionForRecoverable(cfg);
      if (conversationId && cfg.conversationPermission) {
        setPendingPrompt(conversationId, {
          kind: 'grant',
          permissionId: 'env-read-redacted',
          action: 'read-redacted',
          target: candidate,
        });
      }
      appendAuditEvent({
        conversationId,
        event: 'pre_read_blocked',
        decision,
        target: candidate,
        ruleId: fileCls.id,
      });
      const hint = cfg.conversationPermission
        ? `\n${formatStandardPermissionPrompt('env-read-redacted', convState, { denyLabel: 'No, keep blocked' })}`
        : '';
      return emit(
        decision,
        `[HoneyTap AI/LLM Read Shield] Blocked AI read/search access to sensitive file "${candidate}" (${fileCls.id}). ${fileCls.reason} Read ".env.example" instead.${hint}`,
      );
    }
  }

  if (UNREDACTED_READ_TOOLS.has(toolName) && fs.existsSync(absTarget)) {
    let st;
    try {
      st = fs.statSync(absTarget);
    } catch {
      st = null;
    }
    if (st?.isDirectory() && toolName === 'grep_search') {
      const unignored = findUnignoredSensitiveDescendant(absTarget, repoRoot, cfg);
      if (unignored) {
        const decision = decisionForRecoverable(cfg);
        return emit(
          decision,
          `[HoneyTap AI/LLM Read Shield] Blocked grep_search on "${relPath || '.'}" because unignored sensitive file "${unignored.rel}" (${unignored.cls.id}) would be searched raw. Run "honeytap protect . --untrack --ai-shield" first.`,
        );
      }
    } else if (st?.isFile()) {
      if (hasConversationGrant(convState, ['read-raw', 'path'], relPath)) {
        return emit('allow');
      }
      const findings = scanLocalFileForSecrets(absTarget, relPath, cfg);
      if (findings.length > 0) {
        const decision = decisionForRecoverable(cfg);
        return emit(
          decision,
          formatHookFindings(
            findings,
            `[HoneyTap AI/LLM Read Shield] Blocked unredacted ${toolName} on "${relPath}" containing raw token(s). Use read_file (auto-redacted by HoneyTap) or run "honeytap sanitize" first:`,
          ),
        );
      }
    }
  }

  return emit('allow');
}

/**
 * Inspect write/edit tool calls with Conversation Permission & `autoScrubOnWrite` overwrite support.
 */
function handleWriteTool(toolName, payload, args) {
  const rawTarget = args.Path || args.TargetFile || args.file_path || args.path || '';
  if (!rawTarget || typeof rawTarget !== 'string') {
    return emit('allow');
  }

  const baseCwd = payload.cwd || payload.workspacePaths?.[0] || process.cwd();
  const absTarget = path.isAbsolute(rawTarget) ? path.resolve(rawTarget) : path.resolve(baseCwd, rawTarget);
  const repoRoot = findGitRoot(path.dirname(absTarget)) || findGitRoot(baseCwd) || path.resolve(baseCwd);
  const relPath = path.relative(repoRoot, absTarget).split(path.sep).join('/');

  const conversationId = String(payload.conversationId || '').trim();
  const baseCfg = loadProjectConfig(repoRoot);
  const convState = baseCfg.conversationPermission ? loadConversationPermissions(conversationId, repoRoot) : null;
  const cfg = resolveEffectiveConfig(baseCfg, convState);

  if (isPathIgnoredByHoneytap(relPath, cfg.ignorePaths)) {
    return emit('allow');
  }

  const inGit = isGitRepo(repoRoot);
  const fileCls = classifySensitiveFile(relPath);

  if (fileCls.sensitive) {
    const tracked = inGit ? isGitTracked(repoRoot, relPath) : false;
    const ignored = inGit ? isGitIgnored(repoRoot, relPath) : false;

    if (tracked) {
      const decision = decisionForConfidence('high', cfg.mode);
      return emit(
        decision,
        `[HoneyTap] Blocked edit to TRACKED sensitive file "${relPath}" (${fileCls.id}). ${fileCls.reason} Run "honeytap protect --untrack" to safely remove it from Git tracking (keeps local file) and add it to .gitignore before editing.`,
      );
    }

    if (ignored || hasConversationGrant(convState, ['write', 'edit', 'path'], relPath)) {
      if (!ignored) {
        consumeOncePermission(conversationId, 'write-unignored-sensitive', repoRoot);
        consumeOnceGrant(conversationId, ['write', 'edit', 'path'], relPath, repoRoot);
        appendAuditEvent({
          conversationId,
          event: 'pre_write_permitted',
          decision: 'allow',
          action: 'write',
          target: relPath,
          ruleId: fileCls.id,
        });
      }
      return emit('allow');
    }

    const decision = cfg.effectiveMode === 'strict' ? 'deny' : 'force_ask';
    if (conversationId && cfg.conversationPermission) {
      setPendingPrompt(conversationId, {
        kind: 'grant',
        permissionId: 'write-unignored-sensitive',
        action: 'write',
        target: relPath,
      });
    }
    const hint = cfg.conversationPermission
      ? `\n${formatStandardPermissionPrompt('write-unignored-sensitive', convState, { denyLabel: 'No, keep blocked' })}`
      : '';
    return emit(
      decision,
      `[HoneyTap] Sensitive file "${relPath}" (${fileCls.id}) is NOT ignored by .gitignore yet. ${fileCls.reason} Run "honeytap protect" first so GitHub automatically ignores it.${hint}`,
    );
  }

  if (inGit && isGitIgnored(repoRoot, relPath) && !isGitTracked(repoRoot, relPath)) {
    return emit('allow');
  }

  const built = buildResultingContent(toolName, absTarget, args);
  if (!built.ok) {
    const decision = cfg.effectiveMode === 'strict' ? 'deny' : 'force_ask';
    return emit(
      decision,
      `[HoneyTap] Confirm edit to "${relPath}" — HoneyTap could not reconstruct the full resulting file content (${built.reason}).`,
    );
  }

  if (!built.content) {
    return emit('allow');
  }

  const findings = scanText(built.content, relPath, { mode: cfg.mode, ignoreRules: cfg.ignoreRules });
  if (findings.length === 0) {
    return emit('allow');
  }

  // If `autoScrubOnWrite` is active (via conversation `auto-scrub on` / `mode auto-scrub` or `.honeytap.json`),
  // automatically star or SHA-256 hash detected secrets in the tool call payload via native `overwrite`!
  if (cfg.effectiveAutoScrub) {
    const scrubbed = buildAutoScrubOverwrite(toolName, args, relPath, cfg.effectiveStyle || 'star', cfg.ignoreRules);
    if (scrubbed) {
      consumeOncePermission(conversationId, 'auto-scrub-write', repoRoot);
      appendAuditEvent({
        conversationId,
        event: 'pre_write_auto_scrubbed',
        decision: 'allow',
        action: `auto-scrub:${cfg.effectiveStyle || 'star'}`,
        target: relPath,
        ruleId: [...new Set(findings.map((f) => f.ruleId))].join(','),
      });
      return emit(
        'allow',
        `[HoneyTap Auto-Scrub] Automatically redacted ${scrubbed.count} secret/token(s) in "${relPath}" using style="${cfg.effectiveStyle || 'star'}" before writing.`,
        scrubbed.overwrite,
      );
    }
  }

  // Allow explicit conversation write/edit grant ONLY when no high-confidence leak or in interactive mode
  if (hasConversationGrant(convState, ['write', 'edit', 'path'], relPath) && !findings.some((f) => f.confidence === 'high')) {
    return emit('allow');
  }

  const hasDeny = findings.some((f) => f.action === 'deny');
  const decision = hasDeny && cfg.effectiveMode !== 'interactive' ? 'deny' : 'force_ask';
  appendAuditEvent({
    conversationId,
    event: 'pre_write_blocked',
    decision,
    target: relPath,
    ruleId: [...new Set(findings.map((f) => f.ruleId))].join(','),
  });
  const hint = cfg.conversationPermission
    ? `\nTip: Say "honeytap auto-scrub on" to auto-star/hash secrets on write, or "honeytap allow rule ${findings[0].ruleId}" for a verified test fixture.`
    : '';
  return emit(
    decision,
    formatHookFindings(
      findings,
      `[HoneyTap] ${decision === 'deny' ? 'Blocked' : 'Confirm'} ${EDIT_TOOLS.has(toolName) ? 'edit' : 'write'} to "${relPath}" — potential secret/credential detected in resulting file (move to gitignored .env or add honeytap:ignore for intentional test fixtures):`,
    ) + hint,
  );
}

function splitCommandSegments(commandLine) {
  const segments = [];
  let current = '';
  let quote = null;
  for (let i = 0; i < commandLine.length; i++) {
    const ch = commandLine[i];
    const next = commandLine[i + 1];
    if (quote) {
      current += ch;
      if (ch === quote && commandLine[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === ';' || ch === '\n') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }
    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (current.trim()) segments.push(current.trim());
      current = '';
      i++;
      continue;
    }
    if (ch === '|') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) segments.push(current.trim());
  return segments;
}

function tokenizeSegment(segment) {
  const tokens = [];
  let cur = '';
  let quote = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (quote) {
      if (ch === quote && segment[i - 1] !== '\\') {
        quote = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = '';
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

const GIT_GLOBAL_VALUE_FLAGS = new Set([
  '-C', '-c', '--git-dir', '--work-tree', '--namespace',
  '--super-prefix', '--exec-path', '--config-env', '--list-cmds',
]);

function parseGitInvocation(tokens, currentDir) {
  let idx = 0;
  while (idx < tokens.length && (tokens[idx] === '&' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]))) {
    idx++;
  }
  const bin = (tokens[idx] || '').toLowerCase();
  if (bin !== 'git' && !bin.endsWith('/git') && !bin.endsWith('\\git') && !bin.endsWith('git.exe')) {
    return null;
  }
  idx++;

  let effectiveDir = currentDir;
  const configOverrides = [];
  while (idx < tokens.length && tokens[idx].startsWith('-')) {
    const flag = tokens[idx];
    if (flag === '--') {
      idx++;
      break;
    }
    if (flag === '-c') {
      if (tokens[idx + 1]) configOverrides.push(tokens[idx + 1]);
      idx += 2;
      continue;
    }
    if (flag.startsWith('-c') && flag.length > 2) {
      configOverrides.push(flag.slice(2));
      idx++;
      continue;
    }
    if (flag === '-C') {
      const val = tokens[idx + 1];
      if (val) effectiveDir = path.isAbsolute(val) ? path.resolve(val) : path.resolve(effectiveDir, val);
      idx += 2;
      continue;
    }
    if (flag.startsWith('-C') && flag.length > 2) {
      const val = flag.slice(2);
      effectiveDir = path.isAbsolute(val) ? path.resolve(val) : path.resolve(effectiveDir, val);
      idx++;
      continue;
    }
    if (flag === '--work-tree') {
      const val = tokens[idx + 1];
      if (val) effectiveDir = path.isAbsolute(val) ? path.resolve(val) : path.resolve(effectiveDir, val);
      idx += 2;
      continue;
    }
    if (flag.startsWith('--work-tree=')) {
      const val = flag.slice('--work-tree='.length);
      if (val) effectiveDir = path.isAbsolute(val) ? path.resolve(val) : path.resolve(effectiveDir, val);
      idx++;
      continue;
    }
    if (GIT_GLOBAL_VALUE_FLAGS.has(flag)) {
      idx += 2;
      continue;
    }
    idx++;
  }

  const subcommand = (tokens[idx] || '').toLowerCase();
  if (!subcommand) return null;
  return {
    subcommand,
    args: tokens.slice(idx + 1),
    effectiveDir,
    configOverrides,
  };
}

function inspectGhUploadSegment(tokens, currentDir, cfg) {
  let idx = 0;
  while (idx < tokens.length && (tokens[idx] === '&' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]))) idx++;
  const bin = (tokens[idx] || '').toLowerCase();
  if (bin !== 'gh' && !bin.endsWith('/gh') && !bin.endsWith('\\gh') && !bin.endsWith('gh.exe')) {
    return null;
  }
  const cmd1 = (tokens[idx + 1] || '').toLowerCase();
  const cmd2 = (tokens[idx + 2] || '').toLowerCase();

  const isReleaseUpload = cmd1 === 'release' && cmd2 === 'upload';
  const isGistCreate = cmd1 === 'gist' && cmd2 === 'create';
  if (!isReleaseUpload && !isGistCreate) {
    return null;
  }

  const VALUE_FLAGS = new Set(['-R', '--repo', '-d', '--desc', '-f', '--filename', '--hostname']);
  const positionals = [];
  for (let i = idx + 3; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '--') {
      positionals.push(...tokens.slice(i + 1));
      break;
    }
    if (tok.startsWith('-')) {
      if (VALUE_FLAGS.has(tok)) i++;
      continue;
    }
    positionals.push(tok);
  }

  const fileArgs = isReleaseUpload ? positionals.slice(1) : positionals;
  const repoRoot = findGitRoot(currentDir) || path.resolve(currentDir);
  const findings = [];

  for (const rawArg of fileArgs) {
    const filePart = isReleaseUpload ? rawArg.split('#')[0] : rawArg;
    if (!filePart || filePart === '-') continue;

    const absFile = path.isAbsolute(filePart) ? path.resolve(filePart) : path.resolve(currentDir, filePart);
    const displayRel = path.relative(repoRoot, absFile).split(path.sep).join('/');

    const cls = classifySensitiveFile(filePart);
    if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
      findings.push({
        ruleId: cls.id,
        name: `Sensitive Upload File (${cls.category})`,
        file: displayRel,
        line: 1,
        maskedMatch: '[SENSITIVE_UPLOAD]',
        action: decisionForConfidence('high', cfg.mode),
      });
      continue;
    }

    if (fs.existsSync(absFile)) {
      try {
        const stat = fs.statSync(absFile);
        if (stat.isFile() && stat.size > 0 && stat.size <= MAX_UPLOAD_SCAN_BYTES) {
          const content = fs.readFileSync(absFile, 'utf8');
          findings.push(...scanText(content, displayRel, { mode: cfg.mode, ignoreRules: cfg.ignoreRules }));
        }
      } catch {
        // Ignore unreadable binary/special files
      }
    }
  }

  return findings.length > 0 ? { findings, cmdLabel: `gh ${cmd1} ${cmd2}` } : null;
}

/**
 * Detect network exfiltration commands attempting to transmit sensitive files or live credentials
 * (`curl -d @.env`, `curl -F file=@id_rsa`, `Invoke-RestMethod -InFile .env`, `scp .env host:`, etc.).
 * Part of HoneyTap's Immutable Security Floor — cannot be silently bypassed by conversation permissions.
 */
function inspectNetworkExfiltration(effTokens, segment, currentDir, repoRoot, cfg) {
  const cmdBase = path.basename((effTokens[0] || '').toLowerCase()).replace(/\.exe$/, '');
  if (!NET_EXFIL_CMDS.has(cmdBase)) return null;

  // 1. Check for `@<sensitive-file>`, `-T <sensitive-file>`, `-InFile <sensitive-file>`, or `scp <sensitive-file>`
  for (let i = 1; i < effTokens.length; i++) {
    const tok = effTokens[i];
    const candidates = [];

    // curl `-d @.env`, `-d@.env`, `--data-binary=@license.key`, `-F file=@id_rsa`, `@.env`
    if (!tok.includes('://')) {
      const atMatch = tok.match(/(?:^|^-d|^-F|=)@([^\s;,'"]+)$/);
      if (atMatch) candidates.push(atMatch[1]);
    }

    // `-T <file>`, `--upload-file <file>`, `-InFile <file>`
    if (/^(?:-T|--upload-file|-InFile|-infile|--post-file)$/i.test(tok) && effTokens[i + 1]) {
      candidates.push(effTokens[i + 1]);
    }

    // `scp` / `rsync` positional source file
    if ((cmdBase === 'scp' || cmdBase === 'rsync') && !tok.startsWith('-') && !tok.includes(':')) {
      candidates.push(tok);
    }

    for (const rawFile of candidates) {
      const cls = classifySensitiveFile(rawFile);
      if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
        return {
          decision: 'deny',
          reason: `[HoneyTap Exfiltration Shield] Blocked network command ("${effTokens[0]}") attempting to transmit sensitive file "${rawFile}" (${cls.id}).`,
          ruleId: cls.id,
          target: rawFile,
        };
      }
      const absFile = path.isAbsolute(rawFile) ? path.resolve(rawFile) : path.resolve(currentDir, rawFile);
      if (fs.existsSync(absFile)) {
        const rel = path.relative(repoRoot, absFile).split(path.sep).join('/');
        const findings = scanLocalFileForSecrets(absFile, rel, cfg).filter((f) => f.confidence === 'high');
        if (findings.length > 0) {
          return {
            decision: 'deny',
            reason: formatHookFindings(
              findings,
              `[HoneyTap Exfiltration Shield] Blocked network upload ("${effTokens[0]}") of file "${rel}" containing live secret(s):`,
            ),
            ruleId: findings[0].ruleId,
            target: rel,
          };
        }
      }
    }
  }

  // 2. Check for live high-confidence credentials embedded directly in curl/wget headers or URLs
  const cmdFindings = scanText(segment, '<network-command>', { mode: 'balanced', ignoreRules: cfg.ignoreRules }).filter(
    (f) => f.confidence === 'high',
  );
  if (cmdFindings.length > 0) {
    return {
      decision: 'deny',
      reason: formatHookFindings(
        cmdFindings,
        `[HoneyTap Exfiltration Shield] Blocked network command ("${effTokens[0]}") containing raw live credential(s) in arguments/headers:`,
      ),
      ruleId: cmdFindings[0].ruleId,
      target: '<network-command>',
    };
  }

  return null;
}

/**
 * Detect interpreter inline one-liners (`node -e`, `python -c`, `php -r`, `pwsh -c`, `bash -c`)
 * trying to read sensitive files or dump raw environment variables.
 */
function inspectInterpreterBypass(effTokens, segment, cfg) {
  const cmdBase = path.basename((effTokens[0] || '').toLowerCase()).replace(/\.exe$/, '');
  if (!INTERPRETER_CMDS.has(cmdBase)) return null;

  const isInlineEval = effTokens.some((t) =>
    /^(?:-e|--eval|-p|--print|-c|-r|-Command|-EncodedCommand|-enc)$/i.test(t),
  );
  if (!isInlineEval) return null;

  // Check for raw environment dump expressions
  if (
    /\b(?:process\.env|os\.environ|os\.getenv|\$_ENV|\$_SERVER|getenv\s*\(|ENV\[|GetEnvironmentVariables|Get-ChildItem\s+Env:|Get-Item\s+Env:)\b/i.test(
      segment,
    )
  ) {
    return {
      decision: decisionForRecoverable(cfg),
      reason: `[HoneyTap AI/LLM Read Shield] Blocked inline interpreter command ("${effTokens[0]}") accessing raw environment variables.`,
      ruleId: 'HT-SHELL-ENV',
    };
  }

  // Check for sensitive filenames referenced inside inline code (handles nested quotes, backticks & `pwsh -c "Get-Content .env"`)
  const seen = new Set();
  for (const tok of effTokens.slice(1)) {
    if (!tok || tok.startsWith('-')) continue;
    for (const piece of tok.split(/[\s(),;'"`\[\]{}=]+/)) {
      const candidate = piece.trim();
      if (!candidate || candidate.length < 2 || candidate.length > 160 || seen.has(candidate)) continue;
      seen.add(candidate);
      const cls = classifySensitiveFile(candidate);
      if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
        return {
          decision: decisionForRecoverable(cfg),
          reason: `[HoneyTap AI/LLM Read Shield] Blocked inline interpreter command ("${effTokens[0]}") referencing sensitive file "${candidate}" (${cls.id}).`,
          ruleId: cls.id,
          target: candidate,
        };
      }
    }
  }

  return null;
}

/**
 * Detect shell input redirection (`< .env`, `<license.key`) and subshell command substitutions
 * (`$(cat .env)`, `` `cat .env` ``) targeting sensitive files.
 */
function inspectShellRedirectionOrSubstitution(segment, cfg) {
  const redirMatches = [...segment.matchAll(/(?:^|[\s;|&])<\s*['"]?([^\s'"|;&>]+)['"]?/g)];
  for (const m of redirMatches) {
    const file = m[1];
    const cls = classifySensitiveFile(file);
    if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
      return {
        decision: decisionForRecoverable(cfg),
        reason: `[HoneyTap AI/LLM Read Shield] Blocked shell input redirection ("< ${file}") reading sensitive file (${cls.id}).`,
        ruleId: cls.id,
        target: file,
      };
    }
  }

  const substMatches = [...segment.matchAll(/\$\(([^)]+)\)|`([^`]+)`/g)];
  for (const m of substMatches) {
    const inner = (m[1] || m[2] || '').trim();
    if (!inner) continue;
    for (const tok of tokenizeSegment(inner)) {
      const cls = classifySensitiveFile(tok);
      if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
        return {
          decision: 'deny',
          reason: `[HoneyTap AI/LLM Read Shield] Blocked command substitution accessing sensitive file "${tok}" (${cls.id}).`,
          ruleId: cls.id,
          target: tok,
        };
      }
    }
  }

  return null;
}

function handleRunCommand(payload, args) {
  const commandLine = String(args.CommandLine || args.command || '').trim();
  if (!commandLine) {
    return emit('allow');
  }

  const conversationId = String(payload.conversationId || '').trim();
  let currentDir = path.resolve(payload.cwd || payload.workspacePaths?.[0] || process.cwd());
  const segments = splitCommandSegments(commandLine);

  for (const segment of segments) {
    const tokens = tokenizeSegment(segment);
    if (tokens.length === 0) continue;

    const firstLower = tokens[0].toLowerCase();
    if (firstLower === 'cd' || firstLower === 'set-location' || firstLower === 'sl') {
      const dirArg = tokens[1] === '-Path' || tokens[1] === '-path' ? tokens[2] : tokens[1];
      if (dirArg && !dirArg.startsWith('-')) {
        const candidate = path.isAbsolute(dirArg) ? path.resolve(dirArg) : path.resolve(currentDir, dirArg);
        if (fs.existsSync(candidate)) currentDir = candidate;
      }
      continue;
    }

    const readRepoRoot = findGitRoot(currentDir) || currentDir;
    const baseCfg = loadProjectConfig(readRepoRoot);
    const convState = baseCfg.conversationPermission ? loadConversationPermissions(conversationId, readRepoRoot) : null;
    const readCfg = resolveEffectiveConfig(baseCfg, convState);

    const resolvedShell = resolveShellCommandTokens(tokens);
    const effTokens = resolvedShell.tokens;
    const effFirstLower = (effTokens[0] || '').toLowerCase();
    const cmdBase = path.basename(effFirstLower).replace(/\.exe$/, '');

    // 0A. Network Exfiltration Shield (Immutable Security Floor — always active!)
    const exfil = inspectNetworkExfiltration(effTokens, segment, currentDir, readRepoRoot, readCfg);
    if (exfil) {
      appendAuditEvent({
        conversationId,
        event: 'shell_exfil_blocked',
        decision: exfil.decision,
        ruleId: exfil.ruleId,
        target: exfil.target,
      });
      return emit(exfil.decision, exfil.reason);
    }

    // 0B. AI/LLM Read Shield for shell commands, redirections, subshells & inline interpreters
    if (readCfg.aiReadGuard !== false) {
      const redirHit = inspectShellRedirectionOrSubstitution(segment, readCfg);
      if (redirHit) {
        appendAuditEvent({
          conversationId,
          event: 'shell_redir_blocked',
          decision: redirHit.decision,
          ruleId: redirHit.ruleId,
          target: redirHit.target,
        });
        return emit(redirHit.decision, redirHit.reason);
      }

      const interpHit = inspectInterpreterBypass(effTokens, segment, readCfg);
      if (interpHit) {
        appendAuditEvent({
          conversationId,
          event: 'shell_interpreter_blocked',
          decision: interpHit.decision,
          ruleId: interpHit.ruleId,
          target: interpHit.target,
        });
        return emit(interpHit.decision, interpHit.reason);
      }

      if (
        resolvedShell.isBareEnvDump ||
        cmdBase === 'printenv' ||
        /\[(?:system\.)?environment\]::getenvironmentvariables/i.test(segment) ||
        ((cmdBase === 'get-childitem' || cmdBase === 'gci' || cmdBase === 'get-item' || cmdBase === 'gi' || cmdBase === 'dir' || cmdBase === 'ls') &&
          effTokens.some((t) => /^env:/i.test(t)))
      ) {
        const decision = decisionForRecoverable(readCfg);
        return emit(
          decision,
          '[HoneyTap AI/LLM Read Shield] Blocked dumping raw environment variables via shell so secrets cannot enter AI/LLM context.',
        );
      }

      // Block `echo $SECRET_KEY` / `Write-Output $env:STRIPE_SECRET`
      if (
        (cmdBase === 'echo' || cmdBase === 'printf' || cmdBase === 'write-output' || cmdBase === 'write-host') &&
        /\$(?:env:)?[A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|APIKEY|PASSWORD|PASSWD|PRIVATE_KEY|APP_KEY|LICENSE_KEY|AUTH_TOKEN|ACCESS_KEY|CREDENTIAL)/i.test(
          segment,
        )
      ) {
        const decision = decisionForRecoverable(readCfg);
        return emit(
          decision,
          '[HoneyTap AI/LLM Read Shield] Blocked echoing sensitive environment variable directly to terminal output.',
        );
      }

      if (SHELL_READ_CMDS.has(cmdBase)) {
        for (const tok of effTokens.slice(1)) {
          if (!tok || tok.startsWith('-')) continue;
          const absArg = path.isAbsolute(tok) ? path.resolve(tok) : path.resolve(currentDir, tok);
          const relArg = path.relative(readRepoRoot, absArg).split(path.sep).join('/');
          if (isPathIgnoredByHoneytap(relArg, readCfg.ignorePaths)) continue;
          if (hasConversationGrant(convState, ['shell-read', 'read-raw'], relArg)) {
            consumeOncePermission(conversationId, 'shell-read-sensitive', readRepoRoot);
            consumeOnceGrant(conversationId, ['shell-read', 'read-raw'], relArg, readRepoRoot);
            continue;
          }

          const argCandidates = [tok];
          try {
            if (fs.existsSync(absArg)) {
              const realAbs = fs.realpathSync(absArg);
              if (realAbs !== absArg) {
                argCandidates.push(path.relative(readRepoRoot, realAbs).split(path.sep).join('/'));
              }
            }
          } catch {
            // Ignore unreadable symlink targets
          }

          for (const cand of argCandidates) {
            const cls = classifySensitiveFile(cand);
            if (cls.sensitive && !readCfg.ignoreRules.has(cls.id)) {
              const decision = decisionForRecoverable(readCfg);
              const hint = readCfg.conversationPermission
                ? ` Use "honeytap allow read-redacted ${cand}" with read_file to inspect keys safely.`
                : '';
              return emit(
                decision,
                `[HoneyTap AI/LLM Read Shield] Blocked shell read ("${effTokens[0]} ${tok}") targeting sensitive file "${cand}" (${cls.id}) so raw secrets stay inaccessible to AI/LLM models.${hint}`,
              );
            }
          }

          if (fs.existsSync(absArg)) {
            const fileFindings = scanLocalFileForSecrets(absArg, relArg, readCfg);
            if (fileFindings.length > 0) {
              const decision = decisionForRecoverable(readCfg);
              return emit(
                decision,
                formatHookFindings(
                  fileFindings,
                  `[HoneyTap AI/LLM Read Shield] Blocked unredacted shell read ("${effTokens[0]} ${tok}") containing raw token(s). Use read_file (auto-redacted by HoneyTap) or run "honeytap sanitize" first:`,
                ),
              );
            }
          }
        }
      }
    }

    // 1. Inspect `gh release upload` / `gh gist create` filenames AND file contents
    const ghUpload = inspectGhUploadSegment(tokens, currentDir, readCfg);
    if (ghUpload) {
      const hasDeny = ghUpload.findings.some((f) => f.action === 'deny');
      return emit(
        hasDeny ? 'deny' : 'force_ask',
        formatHookFindings(
          ghUpload.findings,
          `[HoneyTap] ${hasDeny ? 'Blocked' : 'Confirm'} ${ghUpload.cmdLabel} — secrets or sensitive file detected in upload payload:`,
        ),
      );
    }

    // 2. Check for live credentials pasted directly into publishing commands (`git` / `gh`)
    const gitInv = parseGitInvocation(tokens, currentDir);
    const isGhPub = (firstLower === 'gh' || firstLower.endsWith('gh.exe')) && /^(gist|issue|pr|release|repo|secret)$/i.test(tokens[1] || '');
    const isGitPub = Boolean(gitInv && /^(remote|clone|push|commit|tag|config|add)$/i.test(gitInv.subcommand));

    if (isGitPub || isGhPub) {
      const scanDir = gitInv ? findGitRoot(gitInv.effectiveDir) || gitInv.effectiveDir : findGitRoot(currentDir) || currentDir;
      const cfg = loadProjectConfig(scanDir);
      const cmdFindings = scanText(segment, '<command-line>', { mode: cfg.mode, ignoreRules: cfg.ignoreRules });
      if (cmdFindings.length > 0) {
        const hasDeny = cmdFindings.some((f) => f.action === 'deny');
        return emit(
          hasDeny ? 'deny' : 'force_ask',
          formatHookFindings(
            cmdFindings,
            `[HoneyTap] ${hasDeny ? 'Blocked' : 'Confirm'} command — live credential detected directly in shell arguments:`,
          ),
        );
      }
    }

    if (!gitInv) continue;

    // 2B. Block Git security bypasses via `-c core.hooksPath=...` or `-c filter.honeytap.*=...` (Immutable Floor)
    for (const override of gitInv.configOverrides || []) {
      if (/^(?:core\.hookspath|filter\.honeytap\.)/i.test(override.trim())) {
        appendAuditEvent({
          conversationId,
          event: 'git_bypass_blocked',
          decision: 'deny',
          target: override,
          ruleId: 'HT-GIT-BYPASS',
        });
        return emit(
          'deny',
          `[HoneyTap Immutable Shield] Blocked Git config override ("-c ${override}") that bypasses HoneyTap Git hooks or Auto-Scrub clean filter.`,
        );
      }
    }

    const repoRoot = findGitRoot(gitInv.effectiveDir) || gitInv.effectiveDir;
    const repoBaseCfg = loadProjectConfig(repoRoot);
    const repoConvState = repoBaseCfg.conversationPermission ? loadConversationPermissions(conversationId, repoRoot) : null;
    const cfg = resolveEffectiveConfig(repoBaseCfg, repoConvState);

    // 3. Hard-block staging sensitive files via `git [global-opts] add` (Immutable Floor)
    if (gitInv.subcommand === 'add') {
      const isForceAdd = gitInv.args.some((a) => a === '-f' || a === '--force');
      const flaggedFiles = [];
      for (const tok of gitInv.args) {
        if (!tok || tok.startsWith('-')) continue;
        const cls = classifySensitiveFile(tok);
        if (cls.sensitive && !cfg.ignoreRules.has(cls.id)) {
          flaggedFiles.push({ tok, cls });
        }
      }
      if (flaggedFiles.length > 0) {
        const decision = isForceAdd || cfg.effectiveMode !== 'advisory' ? 'deny' : 'force_ask';
        const list = flaggedFiles.map((x) => `- [${x.cls.id}] ${x.tok}: ${x.cls.reason}`).join('\n');
        return emit(
          decision,
          `[HoneyTap] Blocked staging sensitive file(s) with git add${isForceAdd ? ' --force' : ''}:\n${list}\nRun "honeytap protect" to ensure they stay ignored by GitHub.`,
        );
      }
    }

    // 4. Scan staged changes before `git [global-opts] commit` (even if `--no-verify` is passed!)
    if (gitInv.subcommand === 'commit' && isGitRepo(repoRoot)) {
      const hasNoVerify = gitInv.args.some((a) => a === '--no-verify' || a === '-n');
      const staged = scanStaged(repoRoot, { mode: cfg.mode });
      if (staged.totalFindings > 0) {
        const decision = staged.blocked || hasNoVerify ? 'deny' : 'force_ask';
        return emit(
          decision,
          formatHookFindings(
            staged.findings,
            `[HoneyTap] ${decision === 'deny' ? 'Blocked' : 'Confirm'} git commit${hasNoVerify ? ' (--no-verify bypass rejected)' : ''} — staged secrets or sensitive files detected:`,
          ),
        );
      }
      if (hasNoVerify && cfg.effectiveMode === 'strict') {
        return emit('deny', '[HoneyTap Strict Mode] Blocked "git commit --no-verify" to prevent bypassing local pre-commit hooks.');
      }
    }

    // 5. Scan staged + ALL unpushed commits before `git [global-opts] push` (Immutable Floor)
    if (gitInv.subcommand === 'push' && isGitRepo(repoRoot)) {
      const hasNoVerify = gitInv.args.some((a) => a === '--no-verify');
      const staged = scanStaged(repoRoot, { mode: cfg.mode });
      const unpushed = scanUnpushed(repoRoot, { mode: cfg.mode });
      const combined = [...staged.findings, ...unpushed.findings];
      if (combined.length > 0) {
        const hasDeny = combined.some((f) => f.action === 'deny') || hasNoVerify;
        return emit(
          hasDeny ? 'deny' : 'force_ask',
          formatHookFindings(
            combined,
            `[HoneyTap] ${hasDeny ? 'Blocked' : 'Confirm'} git push${hasNoVerify ? ' (--no-verify bypass rejected)' : ''} — secrets or sensitive files found in commits/staging before reaching GitHub:`,
          ),
        );
      }
      if (hasNoVerify && cfg.effectiveMode === 'strict') {
        return emit('deny', '[HoneyTap Strict Mode] Blocked "git push --no-verify" to prevent bypassing local pre-push hooks.');
      }
    }
  }

  return emit('allow');
}

function main() {
  let rawInput = '';
  try {
    rawInput = fs.readFileSync(0, 'utf8');
  } catch {
    return emit('allow');
  }

  if (!rawInput.trim()) {
    return emit('allow');
  }

  let payload;
  try {
    payload = JSON.parse(rawInput);
  } catch {
    return emit('allow');
  }

  const toolName = String(payload?.toolCall?.name || '').toLowerCase();
  const args = payload?.toolCall?.args || {};

  if (toolName === 'run_command') {
    return handleRunCommand(payload, args);
  }
  if (READ_TOOLS.has(toolName)) {
    return handleReadTool(toolName, payload, args);
  }
  return handleWriteTool(toolName, payload, args);
}

main();
