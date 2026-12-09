#!/usr/bin/env node
/**
 * HoneyTap Live PostToolUse AI / LLM / VLM Read Redactor
 *
 * Fires after `read_file` / `view_file` completes on any regular file (such as Laravel
 * `database/seeders/*`, `database/factories/*`, `database/migrations/*`, `config/*`, SQL,
 * JSON, YAML, or application code).
 *
 * - If 0 secrets/tokens exist in the read range -> emits `{}` (completely untouched).
 * - If ANY secret or traditional token exists -> automatically stars (`****************`)
 *   or SHA-256 hashes (`ht_sha256:...`) every token and returns `{"overwriteResult": ...}`
 *   so the LLM / VLM / AI model NEVER receives the raw secret in its context window.
 *
 * Output strictly follows Antigravity PostToolUse protojson contract (`overwriteResult` only).
 */

import fs from 'node:fs';
import path from 'node:path';
import { classifySensitiveFile } from '../lib/rules.mjs';
import { sanitizeText } from '../lib/sanitizer.mjs';
import { isPathIgnoredByHoneytap, loadProjectConfig } from '../lib/scanner.mjs';

const MAX_READ_BYTES = 1024 * 1024;
const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.pdf', '.zip',
  '.tar', '.gz', '.mp3', '.mp4', '.mov', '.avi', '.wasm', '.exe', '.dll',
]);

function emit(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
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

function main() {
  let rawInput = '';
  try {
    rawInput = fs.readFileSync(0, 'utf8');
  } catch {
    return emit({});
  }
  if (!rawInput.trim()) return emit({});

  let payload;
  try {
    payload = JSON.parse(rawInput);
  } catch {
    return emit({});
  }

  // If the read tool itself errored, leave the error untouched
  if (payload.error) return emit({});

  const args = payload?.toolCall?.args || {};
  const rawTarget = args.Path || args.AbsolutePath || args.file_path || args.path || '';
  if (!rawTarget || typeof rawTarget !== 'string') return emit({});

  const baseCwd = payload.cwd || payload.workspacePaths?.[0] || process.cwd();
  const absTarget = path.isAbsolute(rawTarget) ? path.resolve(rawTarget) : path.resolve(baseCwd, rawTarget);
  if (!fs.existsSync(absTarget)) return emit({});

  const ext = path.extname(absTarget).toLowerCase();
  if (BINARY_EXTS.has(ext)) return emit({});

  let stat;
  try {
    stat = fs.statSync(absTarget);
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_READ_BYTES) return emit({});
  } catch {
    return emit({});
  }

  const repoRoot = findGitRoot(path.dirname(absTarget)) || findGitRoot(baseCwd) || path.resolve(baseCwd);
  const relPath = path.relative(repoRoot, absTarget).split(path.sep).join('/');
  const cfg = loadProjectConfig(repoRoot);

  if (cfg.aiReadGuard === false) return emit({});
  if (isPathIgnoredByHoneytap(relPath, cfg.ignorePaths)) return emit({});

  // Defense-in-depth fallback: if a sensitive file (or symlink to one) slipped past PreToolUse, blank it completely
  const candidates = [relPath];
  try {
    const realAbs = fs.realpathSync(absTarget);
    if (realAbs !== absTarget) {
      candidates.push(path.relative(repoRoot, realAbs).split(path.sep).join('/'));
    }
  } catch {
    // Ignore
  }
  for (const candidate of candidates) {
    const fileCls = classifySensitiveFile(candidate);
    if (fileCls.sensitive && !cfg.ignoreRules.has(fileCls.id)) {
      return emit({
        overwriteResult: `[HoneyTap AI Read Shield] Contents of sensitive file "${candidate}" (${fileCls.id}) were redacted to prevent LLM/VLM exposure. ${fileCls.reason}`,
      });
    }
  }

  let content;
  try {
    content = fs.readFileSync(absTarget, 'utf8');
  } catch {
    return emit({});
  }
  if (content.includes('\0')) return emit({});

  const allLines = content.split(/\r?\n/);
  const startLine = Number.isInteger(args.StartLine) && args.StartLine > 0 ? args.StartLine : 1;
  const endLine = Number.isInteger(args.EndLine) && args.EndLine >= startLine ? Math.min(args.EndLine, allLines.length) : Math.min(allLines.length, startLine + 799);
  const sliceLines = allLines.slice(startLine - 1, endLine);
  const sliceText = sliceLines.join('\n');

  const result = sanitizeText(sliceText, relPath, {
    style: cfg.sanitizeStyle || 'star',
    ignoreRules: cfg.ignoreRules,
  });

  if (!result.changed) {
    return emit({});
  }

  const redactedLines = result.sanitized.split(/\r?\n/);
  const numbered = redactedLines.map((line, idx) => `${startLine + idx}: ${line}`).join('\n');
  const ruleIds = [...new Set(result.replacements.map((r) => r.ruleId))].join(', ');
  const header = `[HoneyTap AI/LLM Read Shield] Auto-redacted ${result.count} secret/token(s) in "${relPath}" using style="${cfg.sanitizeStyle || 'star'}" (${ruleIds}). Showing lines ${startLine}-${endLine} of ${allLines.length}:`;

  return emit({
    overwriteResult: `${header}\n${numbered}`,
  });
}

main();
