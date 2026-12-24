/**
 * HoneyTap Auto-.gitignore Hardening & Safe Untracking Engine
 *
 * Non-destructively injects and maintains the marker-delimited HoneyTap Secret Shield
 * block in `.gitignore`, detects existing sensitive files in the repository, and safely
 * untracks any already-tracked secret files via `git rm --cached` (never deleting files
 * from the developer's local disk).
 */

import fs from 'node:fs';
import path from 'node:path';
import { classifySensitiveFile } from './rules.mjs';
import { isGitIgnored, isGitRepo, runGit } from './scanner.mjs';

export const GITIGNORE_START = '# >>> HoneyTap Secret Shield >>>';
export const GITIGNORE_END = '# <<< HoneyTap Secret Shield <<<';

export const DEFAULT_SHIELD_PATTERNS = [
  '# Environment & runtime secret files (keep templates tracked)',
  '.env',
  '.env.*',
  '!.env.example',
  '!.env.sample',
  '!.env.template',
  '!.env.dist',
  '!.env.testing.example',
  '',
  '# Cryptographic private keys, certificates & keystores (keep .pub tracked)',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  '*.jks',
  '*.keystore',
  '*.ppk',
  '*.kdbx',
  '*.agekey',
  'id_rsa',
  'id_dsa',
  'id_ecdsa',
  'id_ed25519',
  '!*.pub',
  '',
  '# Cloud provider & service credentials',
  '*service-account*.json',
  '*service_account*.json',
  '*firebase-adminsdk*.json',
  'gcp-key*.json',
  'client_secret*.json',
  'credentials.json',
  'gcloud-credentials.json',
  'kubeconfig',
  '*.kubeconfig',
  '.aws/credentials',
  '',
  '# Package registry & auth credentials',
  '.pypirc',
  '.netrc',
  '.htpasswd',
  'auth.json',
  '.git-credentials',
  '.docker/config.json',
  '.gh_token',
  '',
  '# Mobile app signing keys & provisioning profiles',
  'AuthKey_*.p8',
  '*.mobileprovision',
  'upload-keystore.jks',
  'key.properties',
  '',
  '# Commercial license keys & activation files (keep LICENSE / LICENSE.md tracked)',
  'license.key',
  'licence.key',
  '*.lic',
  '*.license',
  '*.licx',
  '!LICENSE',
  '!LICENSE.md',
  '!LICENSE.txt',
  '',
  '# Infrastructure state, secrets & local DB dumps',
  'secrets.yml',
  'secrets.yaml',
  'secrets.json',
  'secrets.toml',
  'secrets.env',
  'vault.yml',
  'vault.yaml',
  'terraform.tfstate',
  'terraform.tfstate.*',
  '*.tfvars',
  '*.tfvars.json',
  'dump.sql',
  'backup*.sql',
  '*.sql.gz',
  '*.sqlite',
  '*.sqlite3',
];

const WALK_SKIP = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', '.nuxt', 'target']);

/**
 * Scan repo for sensitive files currently on disk and identify any tracked in Git.
 */
export function discoverSensitiveFiles(repoRoot) {
  const found = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (WALK_SKIP.has(entry.name)) continue;
      const abs = path.join(dir, entry.name);
      const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
      if (entry.isDirectory()) {
        walk(abs);
        continue;
      }
      const cls = classifySensitiveFile(rel);
      if (cls.sensitive) {
        found.push({ path: rel, ...cls });
      }
    }
  };
  walk(repoRoot);

  const trackedSet = new Set();
  if (isGitRepo(repoRoot)) {
    const res = runGit(repoRoot, ['ls-files']);
    if (res.ok && res.stdout) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const clean = line.trim().replace(/\\/g, '/');
        if (clean) trackedSet.add(clean);
      }
    }
  }

  return found.map((item) => ({
    ...item,
    tracked: trackedSet.has(item.path),
    ignored: isGitRepo(repoRoot) ? isGitIgnored(repoRoot, item.path) : false,
  }));
}

/**
 * Extract any custom patterns previously added inside the HoneyTap block.
 */
function extractExistingCustomPatterns(gitignoreContent) {
  const start = gitignoreContent.indexOf(GITIGNORE_START);
  const end = gitignoreContent.indexOf(GITIGNORE_END);
  if (start === -1 || end === -1 || end < start) {
    return [];
  }
  const block = gitignoreContent.slice(start + GITIGNORE_START.length, end);
  const defaultSet = new Set(DEFAULT_SHIELD_PATTERNS.map((l) => l.trim()));
  const custom = [];
  for (const raw of block.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || defaultSet.has(line)) continue;
    custom.push(line);
  }
  return custom;
}

/**
 * Build the complete marker-wrapped HoneyTap `.gitignore` block.
 */
export function buildShieldBlock(extraPatterns = []) {
  const lines = [
    GITIGNORE_START,
    '# Managed automatically by HoneyTap (https://github.com/shamimwhois/honeytap)',
    ...DEFAULT_SHIELD_PATTERNS,
  ];
  const uniqueExtra = [...new Set(extraPatterns.map((p) => p.trim()).filter(Boolean))];
  if (uniqueExtra.length > 0) {
    lines.push('', '# Custom project sensitive files added via HoneyTap', ...uniqueExtra);
  }
  lines.push(GITIGNORE_END);
  return lines.join('\n');
}

/**
 * Apply HoneyTap `.gitignore` shield non-destructively and optionally untrack
 * already-tracked sensitive files from the Git index (preserving local disk files).
 *
 * @param {string} repoRoot
 * @param {{ extraPatterns?: string[], untrack?: boolean, dryRun?: boolean }} [options]
 */
export function protectRepository(repoRoot, options = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const gitignorePath = path.join(resolvedRoot, '.gitignore');
  const existing = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, 'utf8') : '';

  const discovered = discoverSensitiveFiles(resolvedRoot);
  const previousCustom = extractExistingCustomPatterns(existing);
  const extraPatterns = [...previousCustom, ...(options.extraPatterns || [])];

  // Add any newly discovered sensitive paths that aren't already matched by default globs
  const defaultSet = new Set(DEFAULT_SHIELD_PATTERNS.map((l) => l.trim()));
  for (const item of discovered) {
    if (!item.ignored && !defaultSet.has(item.path)) {
      // Only add explicit relative path if not already covered by standard rules
      const base = path.basename(item.path);
      if (!/^\.env(\.|$)/i.test(base) && !/\.(?:pem|key|p12|pfx|jks|lic|license|sqlite3?|tfvars)$/i.test(base)) {
        extraPatterns.push(item.path);
      }
    }
  }

  const block = buildShieldBlock(extraPatterns);
  const startIdx = existing.indexOf(GITIGNORE_START);
  const endIdx = existing.indexOf(GITIGNORE_END);
  let nextContent;

  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = existing.slice(0, startIdx).trimEnd();
    const after = existing.slice(endIdx + GITIGNORE_END.length).trimStart();
    nextContent = [before, block, after].filter(Boolean).join('\n\n') + '\n';
  } else if (existing.trim()) {
    nextContent = `${existing.trimEnd()}\n\n${block}\n`;
  } else {
    nextContent = `${block}\n`;
  }

  const gitignoreChanged = nextContent !== existing;
  if (gitignoreChanged && !options.dryRun) {
    fs.writeFileSync(gitignorePath, nextContent, 'utf8');
  }

  // Handle already-tracked sensitive files
  const trackedSensitive = discovered.filter((d) => d.tracked);
  const untracked = [];
  if (options.untrack && isGitRepo(resolvedRoot)) {
    for (const item of trackedSensitive) {
      if (!options.dryRun) {
        const res = runGit(resolvedRoot, ['rm', '--cached', '--', item.path]);
        if (res.ok) {
          untracked.push(item.path);
        }
      } else {
        untracked.push(item.path);
      }
    }
    // Also untrack any explicit extraPatterns that are currently tracked files
    for (const rawPat of options.extraPatterns || []) {
      const clean = rawPat.trim().replace(/\\/g, '/').replace(/^\.\//, '');
      if (!clean || clean.includes('*') || untracked.includes(clean)) continue;
      if (runGit(resolvedRoot, ['ls-files', '--error-unmatch', '--', clean]).ok) {
        if (!options.dryRun) {
          if (runGit(resolvedRoot, ['rm', '--cached', '--', clean]).ok) {
            untracked.push(clean);
          }
        } else {
          untracked.push(clean);
        }
      }
    }
  }

  return {
    gitignorePath,
    gitignoreChanged,
    dryRun: Boolean(options.dryRun),
    discoveredSensitiveFiles: discovered,
    trackedSensitiveFiles: trackedSensitive.map((d) => d.path),
    untrackedFromIndex: untracked,
    customPatternsCount: [...new Set(extraPatterns.map((p) => p.trim()).filter(Boolean))].length,
  };
}
