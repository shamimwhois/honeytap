/**
 * HoneyTap Cross-IDE AI / LLM / VLM Indexing & Read Shield
 *
 * Generates and maintains marker-delimited ignore blocks in:
 * - `.cursorignore` (Cursor AI indexing & context shield)
 * - `.aiignore`     (JetBrains AI / universal LLM ignore standard)
 * - `.geminiignore` (Gemini CLI / Antigravity workspace ignore)
 *
 * Ensures LLM and VLM coding agents never index or ingest `.env*`, private keys,
 * cloud service accounts, license files, or credential dumps across editors.
 */

import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_SHIELD_PATTERNS } from './gitignore.mjs';

export const AI_SHIELD_START = '# >>> HoneyTap AI/LLM Read Shield >>>';
export const AI_SHIELD_END = '# <<< HoneyTap AI/LLM Read Shield <<<';

export const AI_IGNORE_FILES = ['.cursorignore', '.aiignore', '.geminiignore'];

function buildAiIgnoreBlock(extraPatterns = []) {
  const lines = [
    AI_SHIELD_START,
    '# Managed by HoneyTap — blocks LLM/VLM/AI tools from indexing or reading secret files',
    ...DEFAULT_SHIELD_PATTERNS,
  ];
  const uniqueExtra = [...new Set(extraPatterns.map((p) => p.trim()).filter(Boolean))];
  if (uniqueExtra.length > 0) {
    lines.push('', '# Custom project secret paths hidden from AI/LLM indexing', ...uniqueExtra);
  }
  lines.push(AI_SHIELD_END);
  return lines.join('\n');
}

function writeFileNoFollow(filePath, content) {
  const noFollow = fs.constants.O_NOFOLLOW || 0;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | noFollow;
  const fd = fs.openSync(filePath, flags, 0o644);
  try {
    fs.writeFileSync(fd, content, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function upsertAiIgnoreFile(resolvedRoot, filePath, block, { dryRun = false, remove = false } = {}) {
  const rel = path.relative(resolvedRoot, filePath);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Refusing AI ignore path outside repository root: ${filePath}`);
  }
  let exists = false;
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink()) {
      throw new Error(`Refusing symlink AI ignore file: ${filePath}`);
    }
    exists = true;
  } catch (err) {
    if (!err || err.code !== 'ENOENT') throw err;
  }

  const existing = exists ? fs.readFileSync(filePath, 'utf8') : '';
  const startIdx = existing.indexOf(AI_SHIELD_START);
  const endIdx = existing.indexOf(AI_SHIELD_END);

  if (remove) {
    if (!exists || startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
      return { path: filePath, action: 'skipped (no HoneyTap block)' };
    }
    const remaining = [existing.slice(0, startIdx).trimEnd(), existing.slice(endIdx + AI_SHIELD_END.length).trimStart()]
      .filter(Boolean)
      .join('\n\n')
      .trim();
    if (!dryRun) {
      if (!remaining) fs.rmSync(filePath, { force: true });
      else writeFileNoFollow(filePath, `${remaining}\n`);
    }
    return { path: filePath, action: dryRun ? 'would remove' : 'removed' };
  }

  let next;
  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = existing.slice(0, startIdx).trimEnd();
    const after = existing.slice(endIdx + AI_SHIELD_END.length).trimStart();
    next = [before, block, after].filter(Boolean).join('\n\n') + '\n';
  } else if (existing.trim()) {
    next = `${existing.trimEnd()}\n\n${block}\n`;
  } else {
    next = `${block}\n`;
  }

  const changed = next !== existing;
  if (changed && !dryRun) {
    writeFileNoFollow(filePath, next);
  }
  return {
    path: filePath,
    action: !changed ? 'up to date' : dryRun ? 'would update' : 'updated',
  };
}

/**
 * Apply or remove HoneyTap AI/LLM ignore files across a repository.
 *
 * @param {string} repoRoot
 * @param {{ extraPatterns?: string[], dryRun?: boolean, remove?: boolean, files?: string[] }} [options]
 */
export function syncAiIgnoreShield(repoRoot, options = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const targetFiles = options.files || AI_IGNORE_FILES;
  const block = buildAiIgnoreBlock(options.extraPatterns || []);
  const results = [];

  for (const rel of targetFiles) {
    const abs = path.join(resolvedRoot, rel);
    results.push(upsertAiIgnoreFile(resolvedRoot, abs, block, { dryRun: options.dryRun, remove: options.remove }));
  }

  return {
    target: resolvedRoot,
    dryRun: Boolean(options.dryRun),
    results,
  };
}
