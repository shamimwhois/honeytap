#!/usr/bin/env node
/**
 * HoneyTap Live PostToolUse AI / LLM / VLM Read Redactor (v2.1.0)
 *
 * Fires after `read_file` / `view_file` completes:
 * - On regular source files (Laravel seeders, factories, migrations, SQL, configs, code):
 *   - 0 secrets -> emits `{}` (completely untouched).
 *   - Any secret/token -> automatically stars (`****************`) or SHA-256 hashes
 *     (`ht_sha256:...`) via `overwriteResult` honoring active conversation `sanitizeStyle`.
 * - On sensitive files (`.env*`, credentials, license files) when permitted via
 *   HoneyTap Conversation Permissions (`read-redacted`, `read-keys`, `read-raw`):
 *   - `read-raw`: returns `{}` (only for explicitly granted file + TTL, audit-logged).
 *   - `read-keys`: returns key names / structure only — EVERY non-empty value masked.
 *   - `read-redacted`: preserves safe non-secret keys (`APP_ENV`, `DB_HOST`, `PORT`, etc.)
 *     while starring/hashing ALL secret and unknown values.
 *   - No grant: defense-in-depth blanking so raw secrets can NEVER leak into LLM/VLM context.
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  appendAuditEvent,
  consumeOnceGrant,
  consumeOncePermission,
  loadConversationPermissions,
  resolveEffectiveConfig,
  resolveReadGrant,
} from '../lib/permissions.mjs';
import { classifySensitiveFile } from '../lib/rules.mjs';
import { redactReplacement, sanitizeEnvText, sanitizeText } from '../lib/sanitizer.mjs';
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

/**
 * Redact JSON/YAML/generic sensitive file values for conversation `read-redacted` / `read-keys`.
 */
function redactStructuredSensitive(text, relPath, style, keysOnly) {
  if (/(?:^|\/)\.env(?:\.[^/]+)?$/i.test(relPath)) {
    return sanitizeEnvText(text, { style, keysOnly });
  }
  if (/\.json$/i.test(relPath)) {
    try {
      const parsed = JSON.parse(text);
      let count = 0;
      const walk = (node) => {
        if (Array.isArray(node)) return node.map(walk);
        if (node && typeof node === 'object') {
          const out = {};
          for (const [k, v] of Object.entries(node)) {
            if (v && typeof v === 'object') {
              out[k] = walk(v);
            } else if (typeof v === 'string' && v.length > 0) {
              if (keysOnly || /key|secret|token|pass|cred|auth|private|cert|client|license|sig/i.test(k)) {
                out[k] = redactReplacement(v, style);
                count++;
              } else {
                const sub = sanitizeText(v, relPath, { style });
                out[k] = sub.changed ? sub.sanitized : v;
                count += sub.count;
              }
            } else {
              out[k] = v;
            }
          }
          return out;
        }
        return node;
      };
      const redacted = JSON.stringify(walk(parsed), null, 2);
      return { changed: true, sanitized: redacted, count };
    } catch {
      // Fall through to generic redaction
    }
  }
  if (keysOnly) {
    // Mask every non-comment value line cleanly
    const lines = text.split(/\r?\n/).map((line) => {
      const m = line.match(/^(\s*['"]?[A-Za-z0-9_.-]+['"]?\s*[:=]\s*)(.+)$/);
      return m ? `${m[1]}${redactReplacement(m[2], style)}` : redactReplacement(line, style);
    });
    return { changed: true, sanitized: lines.join('\n'), count: lines.length };
  }
  const res = sanitizeText(text, relPath, { style });
  if (res.changed) return res;
  // Sensitive file with unrecognized format (e.g. raw .key / .lic): never leak raw contents under read-redacted
  return {
    changed: true,
    sanitized: `[HoneyTap Redacted Sensitive File Content: ${redactReplacement(text, style)}]`,
    count: 1,
  };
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
  const baseCfg = loadProjectConfig(repoRoot);
  const conversationId = String(payload.conversationId || '').trim();
  const convState = baseCfg.conversationPermission ? loadConversationPermissions(conversationId, repoRoot) : null;
  const cfg = resolveEffectiveConfig(baseCfg, convState);

  if (cfg.aiReadGuard === false) return emit({});
  if (isPathIgnoredByHoneytap(relPath, cfg.ignorePaths)) return emit({});

  const style = cfg.effectiveStyle || 'star';

  let content;
  try {
    content = fs.readFileSync(absTarget, 'utf8');
  } catch {
    return emit({});
  }
  if (content.includes('\0')) return emit({});

  const allLines = content.split(/\r?\n/);
  const startLine = Number.isInteger(args.StartLine) && args.StartLine > 0 ? args.StartLine : 1;
  const endLine =
    Number.isInteger(args.EndLine) && args.EndLine >= startLine
      ? Math.min(args.EndLine, allLines.length)
      : Math.min(allLines.length, startLine + 799);
  const sliceText = allLines.slice(startLine - 1, endLine).join('\n');

  // Check if file (or symlink target) is classified as sensitive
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
      const readGrant = resolveReadGrant(convState, candidate) || resolveReadGrant(convState, relPath);

      if (readGrant === 'read-raw') {
        consumeOncePermission(conversationId, 'env-read-raw', repoRoot);
        consumeOnceGrant(conversationId, ['read-raw'], candidate, repoRoot);
        appendAuditEvent({
          conversationId,
          event: 'post_read_raw_permitted',
          decision: 'allow',
          action: 'read-raw',
          target: candidate,
          ruleId: fileCls.id,
          source: 'post-read-redact',
        });
        return emit({});
      }

      if (readGrant === 'read-redacted' || readGrant === 'read-keys') {
        const keysOnly = readGrant === 'read-keys';
        consumeOncePermission(conversationId, keysOnly ? 'env-read-keys' : 'env-read-redacted', repoRoot);
        consumeOnceGrant(conversationId, [readGrant, 'path'], candidate, repoRoot);
        const redacted = redactStructuredSensitive(sliceText, candidate, style, keysOnly);
        const numbered = redacted.sanitized
          .split(/\r?\n/)
          .map((line, idx) => `${startLine + idx}: ${line}`)
          .join('\n');
        appendAuditEvent({
          conversationId,
          event: 'post_read_sensitive_redacted',
          decision: 'overwriteResult',
          action: readGrant,
          target: candidate,
          ruleId: fileCls.id,
          source: 'post-read-redact',
        });
        const header = `[HoneyTap Conversation Permission: ${readGrant}] Redacted ${redacted.count} value(s) in "${candidate}" using style="${style}" so keys/structure stay readable without exposing raw secrets. Showing lines ${startLine}-${endLine} of ${allLines.length}:`;
        return emit({ overwriteResult: `${header}\n${numbered}` });
      }

      return emit({
        overwriteResult: `[HoneyTap AI Read Shield] Contents of sensitive file "${candidate}" (${fileCls.id}) were redacted to prevent LLM/VLM exposure. ${fileCls.reason} Grant scoped redacted access in this conversation with: "honeytap allow read-redacted ${candidate}".`,
      });
    }
  }

  // Regular source file: auto-star or SHA-256 hash any embedded tokens
  const result = sanitizeText(sliceText, relPath, {
    style,
    ignoreRules: cfg.ignoreRules,
  });

  if (!result.changed) {
    return emit({});
  }

  const redactedLines = result.sanitized.split(/\r?\n/);
  const numbered = redactedLines.map((line, idx) => `${startLine + idx}: ${line}`).join('\n');
  const ruleIds = [...new Set(result.replacements.map((r) => r.ruleId))].join(', ');
  appendAuditEvent({
    conversationId,
    event: 'post_read_tokens_redacted',
    decision: 'overwriteResult',
    action: `style:${style}`,
    target: relPath,
    ruleId: ruleIds,
    source: 'post-read-redact',
  });
  const header = `[HoneyTap AI/LLM Read Shield] Auto-redacted ${result.count} secret/token(s) in "${relPath}" using style="${style}" (${ruleIds}). Showing lines ${startLine}-${endLine} of ${allLines.length}:`;

  return emit({
    overwriteResult: `${header}\n${numbered}`,
  });
}

main();
