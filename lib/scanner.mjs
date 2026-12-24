/**
 * HoneyTap Scanner Engine — Text, Working Tree, Staged, Unpushed & Git History
 *
 * Zero external dependencies (Node 22+ ESM).
 * Uses execFileSync with argument arrays (zero shell interpolation).
 * All matched secret values are ALWAYS redacted via maskSecret().
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  SECRET_RULES,
  classifySensitiveFile,
  decisionForConfidence,
  isLikelyPlaceholder,
  maskSecret,
  shannonEntropy,
} from './rules.mjs';

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.output',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'coverage',
  '.turbo',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.svgz',
  '.pdf', '.zip', '.tar', '.gz', '.tgz', '.7z', '.rar', '.woff', '.woff2',
  '.ttf', '.otf', '.eot', '.mp3', '.mp4', '.mov', '.avi', '.wasm', '.exe',
  '.dll', '.so', '.dylib', '.bin', '.class', '.jar',
]);

const MAX_SCAN_BYTES = 1024 * 1024; // 1 MiB per text file

/**
 * Load optional .honeytap.json and .honeytapignore from repoRoot.
 *
 * @param {string} repoRoot
 * @returns {{
 *   mode: 'balanced' | 'strict' | 'advisory' | 'interactive' | 'auto-scrub',
 *   sanitizeStyle: 'star' | 'hash',
 *   aiReadGuard: boolean,
 *   conversationPermission: boolean,
 *   autoScrubOnWrite: boolean,
 *   promptSecretGuard: boolean,
 *   defaultPermissionTtlMinutes: number,
 *   ignorePaths: string[],
 *   ignoreRules: Set<string>,
 * }}
 */
export function loadProjectConfig(repoRoot) {
  let mode = 'balanced';
  let sanitizeStyle = 'star';
  let aiReadGuard = true;
  let conversationPermission = true;
  let autoScrubOnWrite = false;
  let promptSecretGuard = true;
  let defaultPermissionTtlMinutes = 30;
  let githubAutomation = {
    enabled: true,
    defaultMode: 'ask',
    autoReviewBeforePush: true,
    scanBeforePush: true,
    conventionalCommits: true,
  };
  const ignorePaths = [];
  const ignoreRules = new Set();

  const configPath = path.join(repoRoot, '.honeytap.json');
  if (fs.existsSync(configPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (['balanced', 'strict', 'advisory', 'interactive', 'auto-scrub'].includes(cfg.mode)) {
        mode = cfg.mode;
        if (cfg.mode === 'auto-scrub') autoScrubOnWrite = true;
      }
      if (['star', 'hash'].includes(cfg.sanitizeStyle)) {
        sanitizeStyle = cfg.sanitizeStyle;
      }
      if (typeof cfg.aiReadGuard === 'boolean') {
        aiReadGuard = cfg.aiReadGuard;
      }
      if (typeof cfg.conversationPermission === 'boolean') {
        conversationPermission = cfg.conversationPermission;
      }
      if (typeof cfg.autoScrubOnWrite === 'boolean') {
        autoScrubOnWrite = cfg.autoScrubOnWrite;
      }
      if (typeof cfg.promptSecretGuard === 'boolean') {
        promptSecretGuard = cfg.promptSecretGuard;
      }
      if (Number.isInteger(cfg.defaultPermissionTtlMinutes) && cfg.defaultPermissionTtlMinutes > 0) {
        defaultPermissionTtlMinutes = Math.min(24 * 60, cfg.defaultPermissionTtlMinutes);
      }
      if (cfg.githubAutomation && typeof cfg.githubAutomation === 'object') {
        if (typeof cfg.githubAutomation.enabled === 'boolean') {
          githubAutomation.enabled = cfg.githubAutomation.enabled;
        }
        if (['disabled', 'ask', 'yes', 'auto', 'no', 'off'].includes(cfg.githubAutomation.defaultMode)) {
          githubAutomation.defaultMode =
            cfg.githubAutomation.defaultMode === 'off' || cfg.githubAutomation.defaultMode === 'no'
              ? 'disabled'
              : cfg.githubAutomation.defaultMode;
        }
        if (typeof cfg.githubAutomation.autoReviewBeforePush === 'boolean') {
          githubAutomation.autoReviewBeforePush = cfg.githubAutomation.autoReviewBeforePush;
        }
        if (typeof cfg.githubAutomation.scanBeforePush === 'boolean') {
          githubAutomation.scanBeforePush = cfg.githubAutomation.scanBeforePush;
        }
        if (typeof cfg.githubAutomation.conventionalCommits === 'boolean') {
          githubAutomation.conventionalCommits = cfg.githubAutomation.conventionalCommits;
        }
      }
      if (Array.isArray(cfg.ignorePaths)) {
        for (const p of cfg.ignorePaths) {
          if (typeof p === 'string' && p.trim()) ignorePaths.push(p.trim());
        }
      }
      if (Array.isArray(cfg.ignoreRules)) {
        for (const r of cfg.ignoreRules) {
          if (typeof r === 'string' && r.trim()) ignoreRules.add(r.trim());
        }
      }
    } catch {
      // Ignore malformed optional config gracefully
    }
  }

  const ignoreFile = path.join(repoRoot, '.honeytapignore');
  if (fs.existsSync(ignoreFile)) {
    const lines = fs.readFileSync(ignoreFile, 'utf8').split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (/^rule:/i.test(line)) {
        ignoreRules.add(line.slice(5).trim());
      } else {
        ignorePaths.push(line);
      }
    }
  }

  return {
    mode,
    sanitizeStyle,
    aiReadGuard,
    conversationPermission,
    autoScrubOnWrite,
    promptSecretGuard,
    defaultPermissionTtlMinutes,
    githubAutomation,
    ignorePaths,
    ignoreRules,
  };
}

/**
 * Safe glob matching (* only) without regex backtracking.
 */
function matchesSimpleGlob(pattern, target) {
  const normPat = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
  const normTarget = target.replace(/\\/g, '/').replace(/^\.\//, '');
  if (normPat.endsWith('/')) {
    return normTarget.startsWith(normPat) || normTarget.includes(`/${normPat}`);
  }
  if (!normPat.includes('*')) {
    return normTarget === normPat || normTarget.endsWith(`/${normPat}`);
  }
  const parts = normPat.split('*');
  let pos = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (!part) continue;
    if (i === 0 && !normPat.startsWith('*')) {
      if (!normTarget.startsWith(part)) return false;
      pos = part.length;
    } else if (i === parts.length - 1 && !normPat.endsWith('*')) {
      return normTarget.endsWith(part) && normTarget.length - part.length >= pos;
    } else {
      const idx = normTarget.indexOf(part, pos);
      if (idx === -1) return false;
      pos = idx + part.length;
    }
  }
  return true;
}

/**
 * Check if a relative file path is excluded by .honeytapignore.
 */
export function isPathIgnoredByHoneytap(relPath, ignorePaths) {
  return ignorePaths.some((pat) => matchesSimpleGlob(pat, relPath));
}

/**
 * Run git safely via execFileSync (array args only, never shell string).
 */
export function runGit(repoRoot, args) {
  try {
    const stdout = execFileSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: 20 * 1024 * 1024,
    });
    return { ok: true, stdout };
  } catch (err) {
    return {
      ok: false,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || err.message || ''),
    };
  }
}

/**
 * Check whether repoRoot is inside a git repository.
 */
export function isGitRepo(repoRoot) {
  return runGit(repoRoot, ['rev-parse', '--is-inside-work-tree']).ok;
}

/**
 * Check whether Git ignores a given relative path (.gitignore / .git/info/exclude / global ignore).
 */
export function isGitIgnored(repoRoot, relPath) {
  if (!isGitRepo(repoRoot)) {
    return false;
  }
  return runGit(repoRoot, ['check-ignore', '-q', '--', relPath]).ok;
}

/**
 * Check whether a relative path is currently tracked in the Git index.
 */
export function isGitTracked(repoRoot, relPath) {
  if (!isGitRepo(repoRoot)) {
    return false;
  }
  return runGit(repoRoot, ['ls-files', '--error-unmatch', '--', relPath]).ok;
}

/**
 * Scan raw text content for leaked secrets, returning strictly redacted findings.
 *
 * @param {string} text
 * @param {string} filePath
 * @param {{ mode?: 'balanced' | 'strict' | 'advisory', ignoreRules?: Set<string> }} [options]
 */
export function scanText(text, filePath, options = {}) {
  const mode = options.mode || 'balanced';
  const ignoreRules = options.ignoreRules || new Set();
  const findings = [];

  if (!text || typeof text !== 'string' || text.includes('\0')) {
    return findings;
  }

  const lines = text.split(/\r?\n/);

  // Pass 1: Multi-line rules (like GCP service account JSON)
  for (const rule of SECRET_RULES) {
    if (ignoreRules.has(rule.id)) continue;
    if (rule.id !== 'HT-CLOUD-004') continue;
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      const value = m[rule.group ?? 0] ?? m[0];
      if (isLikelyPlaceholder(value, m[0])) continue;
      const lineNum = text.slice(0, m.index).split(/\r?\n/).length;
      findings.push({
        ruleId: rule.id,
        name: rule.name,
        category: rule.category,
        confidence: rule.confidence,
        action: decisionForConfidence(rule.confidence, mode),
        file: filePath,
        line: lineNum,
        maskedMatch: maskSecret(value),
        suggestion: rule.suggestion,
      });
    }
  }

  // Pass 2: Line-by-line precision scan
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 8192) continue;
    if (/honeytap:ignore|gitleaks:allow/i.test(line)) continue;

    for (const rule of SECRET_RULES) {
      if (ignoreRules.has(rule.id)) continue;
      if (rule.id === 'HT-CLOUD-004') continue;

      rule.regex.lastIndex = 0;
      let m;
      while ((m = rule.regex.exec(line)) !== null) {
        const value = m[rule.group ?? 0] || m[2] || m[0];
        if (!value || isLikelyPlaceholder(value, line)) continue;

        // Extra check for URI embedded password group
        if (rule.id === 'HT-DB-001' || rule.id === 'HT-AUTH-002') {
          const passwordPart = m[2] || '';
          if (isLikelyPlaceholder(passwordPart, line)) continue;
        }

        if (rule.minEntropy && shannonEntropy(value) < rule.minEntropy) {
          continue;
        }

        findings.push({
          ruleId: rule.id,
          name: rule.name,
          category: rule.category,
          confidence: rule.confidence,
          action: decisionForConfidence(rule.confidence, mode),
          file: filePath,
          line: i + 1,
          maskedMatch: maskSecret(value),
          suggestion: rule.suggestion,
        });
      }
    }
  }

  // Deduplicate same rule+file+line+maskedMatch
  const seen = new Set();
  return findings.filter((f) => {
    const key = `${f.ruleId}|${f.file}|${f.line}|${f.maskedMatch}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * Check if a file looks binary or oversized before reading as UTF-8.
 */
function shouldSkipFileContent(absPath) {
  const ext = path.extname(absPath).toLowerCase();
  if (BINARY_EXTENSIONS.has(ext)) return true;
  try {
    const stat = fs.statSync(absPath);
    if (!stat.isFile() || stat.size === 0 || stat.size > MAX_SCAN_BYTES) return true;
    return false;
  } catch {
    return true;
  }
}

/**
 * Scan working tree for unignored sensitive files and secrets inside tracked/unignored files.
 */
export function scanWorkingTree(repoRoot, opts = {}) {
  const cfg = loadProjectConfig(repoRoot);
  const mode = opts.mode || cfg.mode;
  const gitRepo = isGitRepo(repoRoot);
  const findings = [];
  let filesScanned = 0;

  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const abs = path.join(dir, entry.name);
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');

      if (entry.isDirectory()) {
        if (gitRepo && isGitIgnored(repoRoot, rel)) continue;
        walk(abs);
        continue;
      }

      if (isPathIgnoredByHoneytap(rel, cfg.ignorePaths)) continue;

      const ignored = gitRepo ? isGitIgnored(repoRoot, rel) : false;
      const tracked = gitRepo ? isGitTracked(repoRoot, rel) : false;

      // Sensitive file check: flag if NOT ignored OR if already tracked in Git
      const fileCheck = classifySensitiveFile(rel);
      if (fileCheck.sensitive && (!ignored || tracked)) {
        if (!cfg.ignoreRules.has(fileCheck.id)) {
          findings.push({
            ruleId: fileCheck.id,
            name: tracked ? `Tracked Sensitive File (${fileCheck.category})` : `Unignored Sensitive File (${fileCheck.category})`,
            category: fileCheck.category,
            confidence: fileCheck.confidence,
            action: decisionForConfidence(fileCheck.confidence, mode),
            file: rel,
            line: 1,
            maskedMatch: tracked ? '[TRACKED_IN_GIT]' : '[NOT_IN_GITIGNORE]',
            suggestion: tracked
              ? `${fileCheck.reason} Run "honeytap protect --untrack" to add to .gitignore and untrack safely (git rm --cached).`
              : `${fileCheck.reason} Run "honeytap protect" to automatically add it to .gitignore.`,
          });
        }
        continue;
      }

      // Skip gitignored local secret files (e.g. properly ignored .env)
      if (ignored && !tracked) continue;
      if (shouldSkipFileContent(abs)) continue;

      filesScanned++;
      const text = fs.readFileSync(abs, 'utf8');
      findings.push(...scanText(text, rel, { mode, ignoreRules: cfg.ignoreRules }));
    }
  };

  walk(repoRoot);
  return buildSummary('working-tree', repoRoot, mode, filesScanned, findings);
}

/**
 * Parse NUL-delimited `git diff --cached --name-status -z` output into raw file paths.
 * Handles rename/copy entries (Rxxx / Cxxx) which emit two path tokens (old + new).
 */
function parseNameStatusZ(stdout) {
  const tokens = stdout.split('\0');
  const paths = [];
  for (let i = 0; i < tokens.length; ) {
    const status = tokens[i++];
    if (!status) break;
    if (status.startsWith('R') || status.startsWith('C')) {
      // Skip old path, collect destination path
      i++;
      const destPath = tokens[i++];
      if (destPath) paths.push(destPath.replace(/\\/g, '/'));
    } else {
      const filePath = tokens[i++];
      if (filePath) paths.push(filePath.replace(/\\/g, '/'));
    }
  }
  return paths;
}

/**
 * Scan currently staged Git changes (`git diff --cached -z`).
 */
export function scanStaged(repoRoot, opts = {}) {
  const cfg = loadProjectConfig(repoRoot);
  const mode = opts.mode || cfg.mode;
  if (!isGitRepo(repoRoot)) {
    return buildSummary('staged', repoRoot, mode, 0, []);
  }

  const list = runGit(repoRoot, ['diff', '--cached', '--name-status', '-z', '--diff-filter=ACMR']);
  if (!list.ok || !list.stdout) {
    return buildSummary('staged', repoRoot, mode, 0, []);
  }

  const findings = [];
  let filesScanned = 0;

  for (const rel of parseNameStatusZ(list.stdout)) {
    if (!rel || isPathIgnoredByHoneytap(rel, cfg.ignorePaths)) continue;

    const fileCheck = classifySensitiveFile(rel);
    if (fileCheck.sensitive && !cfg.ignoreRules.has(fileCheck.id)) {
      findings.push({
        ruleId: fileCheck.id,
        name: `Staged Sensitive File (${fileCheck.category})`,
        category: fileCheck.category,
        confidence: fileCheck.confidence,
        action: decisionForConfidence(fileCheck.confidence, mode),
        file: rel,
        line: 1,
        maskedMatch: '[STAGED_SENSITIVE_FILE]',
        suggestion: `${fileCheck.reason} Unstage with "git reset HEAD -- ${rel}" and run "honeytap protect".`,
      });
      continue;
    }

    const blob = runGit(repoRoot, ['show', `:${rel}`]);
    if (!blob.ok || !blob.stdout || blob.stdout.length > MAX_SCAN_BYTES) continue;
    filesScanned++;
    findings.push(...scanText(blob.stdout, rel, { mode, ignoreRules: cfg.ignoreRules }));
  }

  return buildSummary('staged', repoRoot, mode, filesScanned, findings);
}

/**
 * Scan ALL unpushed commits (`@{u}..HEAD` when upstream exists, or `HEAD --not --remotes`
 * when pushing a brand-new branch/repo — matching what `git push` actually sends with no silent cap).
 */
export function scanUnpushed(repoRoot, opts = {}) {
  const cfg = loadProjectConfig(repoRoot);
  const mode = opts.mode || cfg.mode;
  if (!isGitRepo(repoRoot)) {
    return buildSummary('unpushed', repoRoot, mode, 0, []);
  }

  const hasUpstream = runGit(repoRoot, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']).ok;
  const revArgs = hasUpstream ? ['rev-list', '@{u}..HEAD'] : ['rev-list', 'HEAD', '--not', '--remotes'];
  const logRes = runGit(repoRoot, revArgs);
  if (!logRes.ok || !logRes.stdout.trim()) {
    return buildSummary('unpushed', repoRoot, mode, 0, []);
  }

  const commits = logRes.stdout.trim().split(/\r?\n/).filter(Boolean);
  return scanCommitList(repoRoot, commits, 'unpushed', mode, cfg);
}

/**
 * Scan repository Git commit history (up to maxCommits, default 100).
 */
export function scanHistory(repoRoot, opts = {}) {
  const cfg = loadProjectConfig(repoRoot);
  const mode = opts.mode || cfg.mode;
  if (!isGitRepo(repoRoot)) {
    return buildSummary('history', repoRoot, mode, 0, []);
  }

  const maxCommits = Number(opts.maxCommits) > 0 ? Number(opts.maxCommits) : 100;
  const logRes = runGit(repoRoot, ['rev-list', `--max-count=${maxCommits + 1}`, 'HEAD']);
  if (!logRes.ok || !logRes.stdout.trim()) {
    return buildSummary('history', repoRoot, mode, 0, []);
  }

  const allCommits = logRes.stdout.trim().split(/\r?\n/).filter(Boolean);
  const truncated = allCommits.length > maxCommits;
  const commits = truncated ? allCommits.slice(0, maxCommits) : allCommits;
  return scanCommitList(repoRoot, commits, 'history', mode, cfg, { truncated, commitsScanned: commits.length });
}

function scanCommitList(repoRoot, commits, scope, mode, cfg, meta = {}) {
  const findings = [];
  let filesScanned = 0;

  for (const sha of commits) {
    const shortSha = sha.slice(0, 8);
    // `--root` ensures root commits emit changed paths; `-z` prevents octal quoting of non-ASCII names.
    const diffTree = runGit(repoRoot, ['diff-tree', '--root', '--no-commit-id', '--name-only', '-z', '-r', '--diff-filter=ACMR', sha]);
    if (!diffTree.ok || !diffTree.stdout) continue;

    for (const rawPath of diffTree.stdout.split('\0')) {
      const rel = rawPath.replace(/\\/g, '/');
      if (!rel || isPathIgnoredByHoneytap(rel, cfg.ignorePaths)) continue;

      const fileCheck = classifySensitiveFile(rel);
      if (fileCheck.sensitive && !cfg.ignoreRules.has(fileCheck.id)) {
        findings.push({
          ruleId: fileCheck.id,
          name: `Committed Sensitive File (${fileCheck.category})`,
          category: fileCheck.category,
          confidence: fileCheck.confidence,
          action: decisionForConfidence(fileCheck.confidence, mode),
          file: `${rel}@${shortSha}`,
          line: 1,
          maskedMatch: `[COMMIT:${shortSha}]`,
          suggestion: `${fileCheck.reason} Rotate any secrets in this file and scrub history with git filter-repo.`,
        });
        continue;
      }

      const ext = path.extname(rel).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) continue;

      const blob = runGit(repoRoot, ['show', `${sha}:${rel}`]);
      if (!blob.ok || !blob.stdout || blob.stdout.length > MAX_SCAN_BYTES) continue;
      filesScanned++;
      findings.push(...scanText(blob.stdout, `${rel}@${shortSha}`, { mode, ignoreRules: cfg.ignoreRules }));
    }
  }

  return buildSummary(scope, repoRoot, mode, filesScanned, findings, meta);
}

function buildSummary(scope, repoRoot, mode, filesScanned, findings, meta = {}) {
  const denyCount = findings.filter((f) => f.action === 'deny').length;
  const askCount = findings.filter((f) => f.action === 'force_ask').length;
  return {
    tool: 'HoneyTap',
    version: '2.3.0',
    scope,
    mode,
    target: repoRoot,
    filesScanned,
    ...(typeof meta.commitsScanned === 'number' ? { commitsScanned: meta.commitsScanned } : {}),
    ...(meta.truncated ? { truncated: true } : {}),
    totalFindings: findings.length,
    denyCount,
    askCount,
    blocked: denyCount > 0,
    findings,
  };
}

/**
 * Format scan result as human text, JSON, or SARIF 2.1.0 (for GitHub Code Scanning).
 */
export function formatReport(summary, format = 'text') {
  if (format === 'json') {
    return JSON.stringify(summary, null, 2);
  }

  if (format === 'sarif') {
    const uniqueRules = new Map();
    for (const f of summary.findings) {
      if (!uniqueRules.has(f.ruleId)) {
        uniqueRules.set(f.ruleId, {
          id: f.ruleId,
          name: f.name,
          shortDescription: { text: f.name },
          help: { text: f.suggestion },
          defaultConfiguration: { level: f.action === 'deny' ? 'error' : 'warning' },
        });
      }
    }
    const sarif = {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'HoneyTap',
              version: summary.version,
              informationUri: 'https://github.com/shamimwhois/honeytap',
              rules: [...uniqueRules.values()],
            },
          },
          results: summary.findings.map((f) => ({
            ruleId: f.ruleId,
            level: f.action === 'deny' ? 'error' : 'warning',
            message: { text: `${f.name} (${f.maskedMatch}). ${f.suggestion}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file.split('@')[0] },
                  region: { startLine: f.line || 1 },
                },
              },
            ],
          })),
        },
      ],
    };
    return JSON.stringify(sarif, null, 2);
  }

  // Crisp terminal report
  if (summary.totalFindings === 0) {
    return `[HoneyTap v${summary.version}] Clean (${summary.scope}, mode: ${summary.mode}, ${summary.filesScanned} files scanned, 0 findings).`;
  }

  const lines = [
    `[HoneyTap v${summary.version}] Detected ${summary.totalFindings} potential leak(s) in ${summary.scope} (deny: ${summary.denyCount}, review: ${summary.askCount}, mode: ${summary.mode}):`,
    '',
  ];
  for (const f of summary.findings) {
    const badge = f.action === 'deny' ? 'BLOCK' : 'REVIEW';
    lines.push(`  [${badge}] ${f.ruleId} | ${f.file}:${f.line} | ${f.name} (${f.maskedMatch})`);
    lines.push(`          -> ${f.suggestion}`);
  }
  return lines.join('\n');
}
