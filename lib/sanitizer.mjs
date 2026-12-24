/**
 * HoneyTap Auto-Star & Cryptographic SHA-256 Auto-Hash Sanitizer Engine
 *
 * Scrubs API keys, traditional tokens, license keys, Laravel seeder/factory credentials,
 * database passwords, and private key blocks in ANY file (in-place, during Git clean
 * filtering on stage/commit/push, or during live LLM/VLM file read redaction).
 *
 * Styles:
 * - `star` (default): replaces raw secret strictly with `****************` (zero prefix/suffix/length leakage)
 * - `hash`: replaces raw secret with one-way `ht_sha256:<24-hex-digest>` fingerprint
 *
 * 100% idempotent — already starred/hashed values are skipped on subsequent scans/sanitizations.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  SECRET_RULES,
  classifySensitiveFile,
  isLikelyPlaceholder,
  shannonEntropy,
} from './rules.mjs';
import {
  isGitIgnored,
  isGitRepo,
  isGitTracked,
  isPathIgnoredByHoneytap,
  loadProjectConfig,
} from './scanner.mjs';

const PEM_BLOCK_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g;
const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', '.nuxt', 'target', '__pycache__', '.venv']);
const BINARY_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.tar', '.gz',
  '.tgz', '.7z', '.woff', '.woff2', '.ttf', '.mp3', '.mp4', '.wasm', '.exe', '.dll', '.so',
]);
const MAX_SANITIZE_BYTES = 1024 * 1024;

function assertSafeTarget(resolvedRoot, absPath) {
  const realRoot = fs.existsSync(resolvedRoot) ? fs.realpathSync(resolvedRoot) : resolvedRoot;
  const rel = path.relative(resolvedRoot, absPath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Refusing sanitize path outside root (${resolvedRoot}): ${absPath}`);
  }
  const st = fs.lstatSync(absPath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing symlink during sanitize: ${absPath}`);
  }
  const realTarget = fs.realpathSync(absPath);
  const realRel = path.relative(realRoot, realTarget);
  if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
    throw new Error(`Refusing symlink-escaped path (${realTarget}) outside ${realRoot}`);
  }
  return st;
}

function writeFileNoFollow(absPath, content) {
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  const fd = fs.openSync(absPath, flags, 0o644);
  try {
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Produce a safe replacement token for a matched secret using either stars or SHA-256 hash.
 *
 * @param {string} raw
 * @param {'star' | 'hash'} [style='star']
 * @returns {string}
 */
export function redactReplacement(raw, style = 'star') {
  if (style === 'hash') {
    const digest = crypto.createHash('sha256').update(String(raw), 'utf8').digest('hex').slice(0, 24);
    return `ht_sha256:${digest}`;
  }
  return '****************';
}

const ENV_SAFE_PUBLIC_KEYS = new Set([
  'APP_NAME',
  'APP_ENV',
  'APP_DEBUG',
  'APP_URL',
  'APP_TIMEZONE',
  'APP_LOCALE',
  'APP_FALLBACK_LOCALE',
  'LOG_CHANNEL',
  'LOG_LEVEL',
  'DB_CONNECTION',
  'DB_HOST',
  'DB_PORT',
  'DB_DATABASE',
  'CACHE_STORE',
  'CACHE_DRIVER',
  'SESSION_DRIVER',
  'SESSION_LIFETIME',
  'QUEUE_CONNECTION',
  'BROADCAST_CONNECTION',
  'FILESYSTEM_DISK',
  'MAIL_MAILER',
  'MAIL_HOST',
  'MAIL_PORT',
  'MAIL_SCHEME',
  'REDIS_CLIENT',
  'REDIS_HOST',
  'REDIS_PORT',
  'NODE_ENV',
  'PORT',
  'HOST',
]);

/**
 * Sanitize `.env` / dotenv files for safe conversation-permitted reading (`read-redacted` or `read-keys`).
 * - `keysOnly: true` (`read-keys`): masks EVERY non-empty variable value so ONLY key names & comments remain visible.
 * - `keysOnly: false` (`read-redacted`): preserves safe non-secret topology keys (`APP_ENV`, `DB_HOST`, `PORT`, etc.)
 *   while starring or SHA-256 hashing EVERY secret/credential/unknown non-empty value.
 *
 * @param {string} text
 * @param {{ style?: 'star' | 'hash', keysOnly?: boolean }} [options]
 */
export function sanitizeEnvText(text, options = {}) {
  const style = options.style === 'hash' ? 'hash' : 'star';
  const keysOnly = Boolean(options.keysOnly);
  if (!text || typeof text !== 'string') {
    return { changed: false, sanitized: text, count: 0, keysRedacted: [] };
  }

  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text.split(/\r?\n/);
  const keysRedacted = [];
  let count = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const m = line.match(/^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*)(.*)$/);
    if (!m) continue;

    const prefix = m[1];
    const keyName = m[2];
    const rawVal = m[3].trim();
    if (!rawVal || rawVal === '""' || rawVal === "''") continue;

    const unquoted = rawVal.replace(/^(['"])(.*)\1$/, '$2');
    if (isLikelyPlaceholder(unquoted, line)) continue;

    if (!keysOnly && ENV_SAFE_PUBLIC_KEYS.has(keyName.toUpperCase())) {
      // Still scan safe keys in case someone put a credential URI inside APP_URL/etc.
      const sub = sanitizeText(line, '.env', { style });
      if (sub.changed) {
        lines[i] = sub.sanitized;
        count += sub.count;
        keysRedacted.push(keyName);
      }
      continue;
    }

    const quote = (rawVal.startsWith('"') && rawVal.endsWith('"')) ? '"' : (rawVal.startsWith("'") && rawVal.endsWith("'")) ? "'" : '';
    const replacement = redactReplacement(unquoted, style);
    lines[i] = `${prefix}${quote}${replacement}${quote}`;
    count++;
    keysRedacted.push(keyName);
  }

  const sanitized = lines.join(eol);
  return { changed: sanitized !== text, sanitized, count, keysRedacted };
}

/**
 * Sanitize raw text by replacing every detected secret/token in place while preserving
 * surrounding code syntax (PHP arrays, JS/TS strings, JSON, YAML, SQL, URLs).
 *
 * @param {string} text
 * @param {string} [filePath='<stdin>']
 * @param {{ style?: 'star' | 'hash', ignoreRules?: Set<string> }} [options]
 */
export function sanitizeText(text, filePath = '<stdin>', options = {}) {
  const style = options.style === 'hash' ? 'hash' : 'star';
  const ignoreRules = options.ignoreRules || new Set();

  if (!text || typeof text !== 'string' || text.includes('\0')) {
    return { changed: false, sanitized: text, count: 0, replacements: [] };
  }

  const replacements = [];
  let working = text;

  // Pass 1: Full multi-line PEM private key blocks (scrubs entire key body, not just header)
  if (!ignoreRules.has('HT-CRYPTO-001')) {
    working = working.replace(PEM_BLOCK_RE, (block, offset) => {
      const lineNum = working.slice(0, offset).split(/\r?\n/).length;
      const replacement = `[HONEYTAP_REDACTED_PRIVATE_KEY:${redactReplacement(block, style)}]`;
      replacements.push({
        ruleId: 'HT-CRYPTO-001',
        name: 'Private Cryptographic Key Block (PEM / OpenSSH / PGP)',
        file: filePath,
        line: lineNum,
        style,
        replacement,
      });
      return replacement;
    });
  }

  // Pass 2: Line-by-line precision span replacement
  const eol = working.includes('\r\n') ? '\r\n' : '\n';
  const lines = working.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 8192) continue;
    if (/honeytap:ignore|gitleaks:allow/i.test(line)) continue;

    /** @type {Array<{ start: number, end: number, ruleId: string, name: string, raw: string }>} */
    const spans = [];

    for (const rule of SECRET_RULES) {
      if (ignoreRules.has(rule.id)) continue;
      if (rule.id === 'HT-CLOUD-004') continue;

      // Clone regex with `d` indices flag for exact capture-group byte offsets (Node 22 built-in)
      const flags = rule.regex.flags.includes('d') ? rule.regex.flags : `${rule.regex.flags}d`;
      const re = new RegExp(rule.regex.source, flags);

      let m;
      while ((m = re.exec(line)) !== null) {
        // For DB/Git URIs (`postgres://user:PASS@host`), replace ONLY password group 2 so URI remains valid!
        const targetGroup =
          rule.id === 'HT-DB-001' || rule.id === 'HT-AUTH-002'
            ? 2
            : (m[rule.group ?? 0] ? (rule.group ?? 0) : (m[2] ? 2 : 0));
        const value = m[targetGroup];
        const idxPair = m.indices?.[targetGroup];
        if (!value || !idxPair) continue;

        if (isLikelyPlaceholder(value, line)) continue;
        if (rule.minEntropy && shannonEntropy(value) < rule.minEntropy) continue;

        spans.push({
          start: idxPair[0],
          end: idxPair[1],
          ruleId: rule.id,
          name: rule.name,
          raw: value,
        });
      }
    }

    if (spans.length === 0) continue;

    // Sort left-to-right; drop overlapping duplicate spans (keep wider/first match)
    spans.sort((a, b) => a.start - b.start || b.end - a.end);
    const merged = [];
    for (const sp of spans) {
      const prev = merged[merged.length - 1];
      if (prev && sp.start < prev.end) continue;
      merged.push(sp);
    }

    // Apply replacements from right to left so offsets stay valid
    let updated = line;
    for (let j = merged.length - 1; j >= 0; j--) {
      const sp = merged[j];
      const replacement = redactReplacement(sp.raw, style);
      updated = `${updated.slice(0, sp.start)}${replacement}${updated.slice(sp.end)}`;
      replacements.push({
        ruleId: sp.ruleId,
        name: sp.name,
        file: filePath,
        line: i + 1,
        style,
        replacement,
      });
    }
    lines[i] = updated;
  }

  const sanitized = lines.join(eol);
  return {
    changed: sanitized !== text,
    sanitized,
    count: replacements.length,
    replacements,
  };
}

/**
 * Sanitize tracked/unignored files across a repository (e.g., Laravel seeders, factories,
 * migrations, configs, SQL seeds, scripts). Skips gitignored local secret files like .env.
 *
 * @param {string} repoRoot
 * @param {{ style?: 'star' | 'hash', write?: boolean, includeSensitiveFiles?: boolean, targetPath?: string }} [options]
 */
export function sanitizeRepository(repoRoot, options = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const cfg = loadProjectConfig(resolvedRoot);
  const style = options.style || cfg.sanitizeStyle || 'star';
  const write = Boolean(options.write);
  const gitRepo = isGitRepo(resolvedRoot);

  const modifiedFiles = [];
  let filesScanned = 0;
  let totalReplacements = 0;

  const processFile = (absPath) => {
    const rel = path.relative(resolvedRoot, absPath).split(path.sep).join('/');
    if (isPathIgnoredByHoneytap(rel, cfg.ignorePaths)) return;

    const ext = path.extname(absPath).toLowerCase();
    if (BINARY_EXTS.has(ext)) return;

    const ignored = gitRepo ? isGitIgnored(resolvedRoot, rel) : false;
    const tracked = gitRepo ? isGitTracked(resolvedRoot, rel) : false;

    // Leave properly gitignored local secret files (.env, etc.) intact unless explicitly requested
    if (ignored && !tracked) return;
    if (!options.includeSensitiveFiles && classifySensitiveFile(rel).sensitive && !tracked) return;

    let stat;
    try {
      stat = assertSafeTarget(resolvedRoot, absPath);
      if (!stat.isFile() || stat.size === 0 || stat.size > MAX_SANITIZE_BYTES) return;
    } catch {
      return;
    }

    filesScanned++;
    const original = fs.readFileSync(absPath, 'utf8');
    const result = sanitizeText(original, rel, { style, ignoreRules: cfg.ignoreRules });
    if (!result.changed) return;

    if (write) {
      assertSafeTarget(resolvedRoot, absPath);
      writeFileNoFollow(absPath, result.sanitized);
    }
    totalReplacements += result.count;
    modifiedFiles.push({
      file: rel,
      replacements: result.count,
      action: write ? `sanitized (${style})` : `would sanitize (${style})`,
      rules: [...new Set(result.replacements.map((r) => r.ruleId))],
    });
  };

  if (options.targetPath) {
    const absTarget = path.resolve(resolvedRoot, options.targetPath);
    if (fs.existsSync(absTarget)) {
      const targetStat = assertSafeTarget(resolvedRoot, absTarget);
      if (targetStat.isFile()) {
        processFile(absTarget);
      } else if (targetStat.isDirectory()) {
        const walkSub = (dir) => {
          for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
            if (SKIP_DIRS.has(e.name) || e.isSymbolicLink()) continue;
            const full = path.join(dir, e.name);
            if (e.isDirectory()) walkSub(full);
            else processFile(full);
          }
        };
        walkSub(absTarget);
      }
    }
  } else {
    const walk = (dir) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name) || e.isSymbolicLink()) continue;
        const full = path.join(dir, e.name);
        const rel = path.relative(resolvedRoot, full).split(path.sep).join('/');
        if (e.isDirectory()) {
          if (gitRepo && isGitIgnored(resolvedRoot, rel)) continue;
          walk(full);
        } else {
          processFile(full);
        }
      }
    };
    walk(resolvedRoot);
  }

  return {
    tool: 'HoneyTap',
    version: '2.3.0',
    style,
    write,
    target: resolvedRoot,
    filesScanned,
    filesModified: modifiedFiles.length,
    totalReplacements,
    files: modifiedFiles,
  };
}
