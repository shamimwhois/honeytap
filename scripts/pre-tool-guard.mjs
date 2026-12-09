#!/usr/bin/env node
/**
 * HoneyTap Live PreToolUse Secret & Git Guard
 *
 * Enforces Balanced Defense (configurable via .honeytap.json: balanced | strict | advisory):
 * - Intercepts full file writes AND reconstructs resulting file content for partial edits
 *   (preventing split-secret bypasses where a small replacement completes an existing secret).
 * - Allows editing local sensitive files (.env, etc.) ONLY once safely ignored by .gitignore
 *   and NOT tracked in Git; hard-blocks tracked sensitive files and prompts on unignored ones.
 * - Parses Git global options (e.g. `git -C /repo push`, `git --work-tree=... commit`) before
 *   dispatching staged/unpushed secret scans.
 * - Scans BOTH filenames and actual file contents on `gh release upload` and `gh gist create`.
 *
 * Output strictly follows Antigravity PreToolUse protojson contract (`decision`, `reason` only).
 * Never prints raw secrets — all findings are redacted.
 */

import fs from 'node:fs';
import path from 'node:path';
import { classifySensitiveFile, decisionForConfidence } from '../lib/rules.mjs';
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
const SKIP_SEARCH_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', '.nuxt', 'target', '__pycache__', '.venv']);
const MAX_UPLOAD_SCAN_BYTES = 1024 * 1024;

function emit(decision, reason) {
  const out = reason ? { decision, reason } : { decision };
  process.stdout.write(`${JSON.stringify(out)}\n`);
  process.exit(0);
}

/**
 * Walk upward from startDir to locate nearest Git repository root.
 */
function findGitRoot(startDir) {
  if (!startDir) return null;
  let current = path.resolve(startDir);
  for (let depth = 0; depth < 20; depth++) {
    if (fs.existsSync(path.join(current, '.git'))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return null;
}

/**
 * Construct resulting file content for both full-write and partial-edit tool calls.
 * For edits, applies replacements to current disk content so split secrets cannot slip past.
 * Returns `{ ok: false, reason }` if an edit cannot be reconstructed reliably.
 */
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

  // Partial edit tool call: reconstruct full post-edit file content in memory
  if (!fs.existsSync(absTarget)) {
    return { ok: false, reason: 'target file does not exist on disk for partial edit inspection' };
  }

  let current;
  try {
    current = fs.readFileSync(absTarget, 'utf8');
  } catch {
    return { ok: false, reason: 'unable to read existing file for partial edit inspection' };
  }

  // Collect normalized { target, replacement, replaceAll } operations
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
 * Format concise redacted findings summary for hook block/prompt reason.
 */
function formatHookFindings(findings, prefix) {
  const shown = findings.slice(0, 5);
  const lines = shown.map((f) => `- [${f.ruleId}] ${f.file}:${f.line} — ${f.name} (${f.maskedMatch})`);
  if (findings.length > shown.length) {
    lines.push(`- ... and ${findings.length - shown.length} additional finding(s).`);
  }
  return `${prefix}\n${lines.join('\n')}`;
}

/**
 * Scan up to depth 4 inside a directory for any UNIGNORED sensitive files (`.env`, `license.key`, etc.)
 * that `grep_search` would otherwise read and expose raw to an LLM/VLM model.
 */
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

/**
 * Inspect an existing regular local file for raw secrets before allowing an unredacted read/search tool.
 */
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

/**
 * Strip leading POSIX environment variable assignments (`FOO=bar cmd ...`) and resolve
 * `env [opts] [VAR=VAL...] [cmd ...]`. Returns `{ isBareEnvDump: true }` when `env` is invoked
 * without a command (which prints all environment variables), or `{ tokens: effectiveTokens }`.
 */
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
 * Block AI / LLM / VLM read or search tools from directly accessing sensitive secret files
 * (.env, *.pem, *.key, license.key, *.lic, credentials.json, auth.json, *.tfvars) or
 * leaking raw tokens via unredacted tools (`grep_search`, `view_code_item`, `view_file_outline`).
 * Regular source files opened with `read_file`/`view_file` are allowed here and automatically
 * starred/hashed in `scripts/post-read-redact.mjs` if any tokens appear inside them.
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

  const cfg = loadProjectConfig(repoRoot);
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
      const decision = cfg.mode === 'advisory' ? 'force_ask' : 'deny';
      return emit(
        decision,
        `[HoneyTap AI/LLM Read Shield] Blocked AI read/search access to sensitive file "${candidate}" (${fileCls.id}). ${fileCls.reason} Read ".env.example" or inspect sanitized structure instead.`,
      );
    }
  }

  // Unredacted search/outline tools cannot rewrite stdout via PostToolUse; inspect targets directly in PreToolUse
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
        const decision = cfg.mode === 'advisory' ? 'force_ask' : 'deny';
        return emit(
          decision,
          `[HoneyTap AI/LLM Read Shield] Blocked grep_search on "${relPath || '.'}" because unignored sensitive file "${unignored.rel}" (${unignored.cls.id}) would be searched raw. Run "honeytap protect . --untrack --ai-shield" first.`,
        );
      }
    } else if (st?.isFile()) {
      const findings = scanLocalFileForSecrets(absTarget, relPath, cfg);
      if (findings.length > 0) {
        const decision = cfg.mode === 'advisory' ? 'force_ask' : 'deny';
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
 * Inspect write/edit tool call before files are modified.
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

  const cfg = loadProjectConfig(repoRoot);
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

    if (ignored) {
      return emit('allow');
    }

    const decision = cfg.mode === 'strict' ? 'deny' : 'force_ask';
    return emit(
      decision,
      `[HoneyTap] Sensitive file "${relPath}" (${fileCls.id}) is NOT ignored by .gitignore yet. ${fileCls.reason} Run "honeytap protect" first so GitHub automatically ignores it.`,
    );
  }

  if (inGit && isGitIgnored(repoRoot, relPath) && !isGitTracked(repoRoot, relPath)) {
    return emit('allow');
  }

  const built = buildResultingContent(toolName, absTarget, args);
  if (!built.ok) {
    const decision = cfg.mode === 'strict' ? 'deny' : 'force_ask';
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

  const hasDeny = findings.some((f) => f.action === 'deny');
  const decision = hasDeny ? 'deny' : 'force_ask';
  return emit(
    decision,
    formatHookFindings(
      findings,
      `[HoneyTap] ${hasDeny ? 'Blocked' : 'Confirm'} ${EDIT_TOOLS.has(toolName) ? 'edit' : 'write'} to "${relPath}" — potential secret/credential detected in resulting file (move to gitignored .env or add honeytap:ignore for intentional test fixtures):`,
    ),
  );
}

/**
 * Split a shell command line into pipeline/statement segments respecting quotes.
 */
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

/**
 * Tokenize one command segment respecting single and double quotes.
 */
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
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--super-prefix',
  '--exec-path',
  '--config-env',
  '--list-cmds',
]);

/**
 * Parse a `git [global-options...] <subcommand> [args...]` invocation cleanly,
 * extracting any `-C` / `--work-tree` directory override and the real subcommand.
 */
function parseGitInvocation(tokens, currentDir) {
  let idx = 0;
  // Skip leading env assignments or PowerShell `&` call operator
  while (idx < tokens.length && (tokens[idx] === '&' || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]))) {
    idx++;
  }
  const bin = (tokens[idx] || '').toLowerCase();
  if (bin !== 'git' && !bin.endsWith('/git') && !bin.endsWith('\\git') && !bin.endsWith('git.exe')) {
    return null;
  }
  idx++;

  let effectiveDir = currentDir;
  while (idx < tokens.length && tokens[idx].startsWith('-')) {
    const flag = tokens[idx];
    if (flag === '--') {
      idx++;
      break;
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
  };
}

/**
 * Parse `gh release upload <tag> <file...>` or `gh gist create <file...>`,
 * scanning BOTH filenames and actual local file contents for secrets.
 */
function inspectGhUploadSegment(tokens, currentDir) {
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

  // `gh release upload <tag> <files...>` -> skip tag positional
  const fileArgs = isReleaseUpload ? positionals.slice(1) : positionals;
  const repoRoot = findGitRoot(currentDir) || path.resolve(currentDir);
  const cfg = loadProjectConfig(repoRoot);
  const findings = [];

  for (const rawArg of fileArgs) {
    // `gh release upload` supports `local/file.txt#Display Label`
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
 * Inspect shell command execution before Git add/commit/push or GitHub publication runs.
 */
function handleRunCommand(payload, args) {
  const commandLine = String(args.CommandLine || args.command || '').trim();
  if (!commandLine) {
    return emit('allow');
  }

  let currentDir = path.resolve(payload.cwd || payload.workspacePaths?.[0] || process.cwd());
  const segments = splitCommandSegments(commandLine);

  for (const segment of segments) {
    const tokens = tokenizeSegment(segment);
    if (tokens.length === 0) continue;

    // Track working directory changes across chained commands (`cd` / `Set-Location` / `sl`)
    const firstLower = tokens[0].toLowerCase();
    if (firstLower === 'cd' || firstLower === 'set-location' || firstLower === 'sl') {
      const dirArg = tokens[1] === '-Path' || tokens[1] === '-path' ? tokens[2] : tokens[1];
      if (dirArg && !dirArg.startsWith('-')) {
        const candidate = path.isAbsolute(dirArg) ? path.resolve(dirArg) : path.resolve(currentDir, dirArg);
        if (fs.existsSync(candidate)) currentDir = candidate;
      }
      continue;
    }

    // 0. AI/LLM Read Shield for shell commands (handles leading VAR=val assignments, bare `env`, `printenv`, symlinks & raw-token files)
    const readRepoRoot = findGitRoot(currentDir) || currentDir;
    const readCfg = loadProjectConfig(readRepoRoot);
    if (readCfg.aiReadGuard !== false) {
      const resolvedShell = resolveShellCommandTokens(tokens);
      const effTokens = resolvedShell.tokens;
      const effFirstLower = (effTokens[0] || '').toLowerCase();
      const cmdBase = path.basename(effFirstLower).replace(/\.exe$/, '');

      if (
        resolvedShell.isBareEnvDump ||
        cmdBase === 'printenv' ||
        ((cmdBase === 'get-childitem' || cmdBase === 'gci' || cmdBase === 'dir' || cmdBase === 'ls') &&
          effTokens.some((t) => /^env:/i.test(t)))
      ) {
        const decision = readCfg.mode === 'advisory' ? 'force_ask' : 'deny';
        return emit(
          decision,
          '[HoneyTap AI/LLM Read Shield] Blocked dumping raw environment variables via shell so secrets cannot enter AI/LLM context.',
        );
      }

      if (SHELL_READ_CMDS.has(cmdBase)) {
        for (const tok of effTokens.slice(1)) {
          if (!tok || tok.startsWith('-')) continue;
          const absArg = path.isAbsolute(tok) ? path.resolve(tok) : path.resolve(currentDir, tok);
          const relArg = path.relative(readRepoRoot, absArg).split(path.sep).join('/');
          if (isPathIgnoredByHoneytap(relArg, readCfg.ignorePaths)) continue;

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
              const decision = readCfg.mode === 'advisory' ? 'force_ask' : 'deny';
              return emit(
                decision,
                `[HoneyTap AI/LLM Read Shield] Blocked shell read ("${effTokens[0]} ${tok}") targeting sensitive file "${cand}" (${cls.id}) so raw secrets stay inaccessible to AI/LLM models.`,
              );
            }
          }

          // Also block unredacted shell reads of regular files containing raw secrets (e.g. `cat database/seeders/AdminSeeder.php`)
          if (fs.existsSync(absArg)) {
            const fileFindings = scanLocalFileForSecrets(absArg, relArg, readCfg);
            if (fileFindings.length > 0) {
              const decision = readCfg.mode === 'advisory' ? 'force_ask' : 'deny';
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
    const ghUpload = inspectGhUploadSegment(tokens, currentDir);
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

    const repoRoot = findGitRoot(gitInv.effectiveDir) || gitInv.effectiveDir;
    const cfg = loadProjectConfig(repoRoot);

    // 3. Hard-block staging sensitive files via `git [global-opts] add`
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
        const decision = isForceAdd || cfg.mode !== 'advisory' ? 'deny' : 'force_ask';
        const list = flaggedFiles.map((x) => `- [${x.cls.id}] ${x.tok}: ${x.cls.reason}`).join('\n');
        return emit(
          decision,
          `[HoneyTap] Blocked staging sensitive file(s) with git add${isForceAdd ? ' --force' : ''}:\n${list}\nRun "honeytap protect" to ensure they stay ignored by GitHub.`,
        );
      }
    }

    // 4. Scan staged changes before `git [global-opts] commit`
    if (gitInv.subcommand === 'commit' && isGitRepo(repoRoot)) {
      const staged = scanStaged(repoRoot, { mode: cfg.mode });
      if (staged.totalFindings > 0) {
        const decision = staged.blocked ? 'deny' : 'force_ask';
        return emit(
          decision,
          formatHookFindings(
            staged.findings,
            `[HoneyTap] ${staged.blocked ? 'Blocked' : 'Confirm'} git commit — staged secrets or sensitive files detected:`,
          ),
        );
      }
    }

    // 5. Scan staged + ALL unpushed commits before `git [global-opts] push`
    if (gitInv.subcommand === 'push' && isGitRepo(repoRoot)) {
      const staged = scanStaged(repoRoot, { mode: cfg.mode });
      const unpushed = scanUnpushed(repoRoot, { mode: cfg.mode });
      const combined = [...staged.findings, ...unpushed.findings];
      if (combined.length > 0) {
        const hasDeny = combined.some((f) => f.action === 'deny');
        return emit(
          hasDeny ? 'deny' : 'force_ask',
          formatHookFindings(
            combined,
            `[HoneyTap] ${hasDeny ? 'Blocked' : 'Confirm'} git push — secrets or sensitive files found in commits/staging before reaching GitHub:`,
          ),
        );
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
