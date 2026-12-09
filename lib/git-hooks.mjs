/**
 * HoneyTap Native Git Hooks Installer (`pre-commit` & `pre-push`)
 *
 * Chains cleanly inside `.git/hooks/pre-commit` and `.git/hooks/pre-push` using
 * marker blocks so existing user hooks are preserved and `--uninstall-hooks`
 * removes only HoneyTap's block cleanly.
 */

import fs from 'node:fs';
import path from 'node:path';
import { isGitRepo, runGit } from './scanner.mjs';

const HOOK_START = '# >>> HoneyTap Git Hook >>>';
const HOOK_END = '# <<< HoneyTap Git Hook <<<';

function resolveHooksDir(repoRoot) {
  const topLevelRes = runGit(repoRoot, ['rev-parse', '--show-toplevel']);
  const topLevel = topLevelRes.ok && topLevelRes.stdout.trim() ? path.resolve(topLevelRes.stdout.trim()) : path.resolve(repoRoot);

  // Relative `core.hooksPath` always resolves against the working-tree top level.
  const custom = runGit(repoRoot, ['config', '--get', 'core.hooksPath']);
  if (custom.ok && custom.stdout.trim()) {
    return path.resolve(topLevel, custom.stdout.trim());
  }

  // `rev-parse --git-path hooks` resolves the shared common hooks directory even inside linked worktrees
  // and subdirectories, and honors `.git` `gitdir:` indirection files identically to Git itself.
  const gitHooksPath = runGit(repoRoot, ['rev-parse', '--git-path', 'hooks']);
  if (!gitHooksPath.ok || !gitHooksPath.stdout.trim()) {
    throw new Error(`Not a Git repository: ${repoRoot}`);
  }
  return path.resolve(repoRoot, gitHooksPath.stdout.trim());
}

function buildHookSnippet(cliPath, scope) {
  // Normalize Windows backslashes to forward slashes for POSIX sh / Git Bash
  const posixCli = cliPath.split(path.sep).join('/');
  return [
    HOOK_START,
    `if [ -f "${posixCli}" ]; then`,
    `  node "${posixCli}" scan --${scope} --fail-on-block`,
    '  HT_EXIT=$?',
    '  if [ "$HT_EXIT" -ne 0 ]; then',
    '    echo ""',
    `    echo "[HoneyTap] Push/commit blocked (${scope}): remove or ignore secrets before retrying."`,
    '    exit "$HT_EXIT"',
    '  fi',
    'fi',
    HOOK_END,
  ].join('\n');
}

function upsertHookFile(hookPath, snippet, dryRun) {
  const existing = fs.existsSync(hookPath) ? fs.readFileSync(hookPath, 'utf8') : '';
  const startIdx = existing.indexOf(HOOK_START);
  const endIdx = existing.indexOf(HOOK_END);
  let next;

  if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
    const before = existing.slice(0, startIdx).trimEnd();
    const after = existing.slice(endIdx + HOOK_END.length).trimStart();
    next = [before, snippet, after].filter(Boolean).join('\n\n') + '\n';
  } else if (existing.trim()) {
    next = `${existing.trimEnd()}\n\n${snippet}\n`;
  } else {
    next = `#!/bin/sh\n\n${snippet}\n`;
  }

  if (!dryRun) {
    fs.mkdirSync(path.dirname(hookPath), { recursive: true });
    fs.writeFileSync(hookPath, next, 'utf8');
    try {
      fs.chmodSync(hookPath, 0o755);
    } catch {
      // Windows NTFS ignores POSIX chmod cleanly
    }
  }

  return { path: hookPath, action: dryRun ? 'would install' : 'installed' };
}

function stripHookFile(hookPath, dryRun) {
  if (!fs.existsSync(hookPath)) {
    return { path: hookPath, action: 'skipped (not found)' };
  }
  const existing = fs.readFileSync(hookPath, 'utf8');
  const startIdx = existing.indexOf(HOOK_START);
  const endIdx = existing.indexOf(HOOK_END);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    return { path: hookPath, action: 'skipped (no HoneyTap block)' };
  }
  const remaining = [
    existing.slice(0, startIdx).trimEnd(),
    existing.slice(endIdx + HOOK_END.length).trimStart(),
  ]
    .filter(Boolean)
    .join('\n\n')
    .trim();

  if (!dryRun) {
    if (!remaining || remaining === '#!/bin/sh' || remaining === '#!/usr/bin/env sh') {
      fs.rmSync(hookPath, { force: true });
    } else {
      fs.writeFileSync(hookPath, `${remaining}\n`, 'utf8');
    }
  }
  return { path: hookPath, action: dryRun ? 'would remove' : 'removed' };
}

/**
 * Install HoneyTap pre-commit and pre-push hooks in repoRoot.
 */
export function installGitHooks(repoRoot, cliPath, { dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Cannot install Git hooks: ${resolvedRoot} is not a Git repository.`);
  }
  const hooksDir = resolveHooksDir(resolvedRoot);
  return {
    hooksDir,
    results: [
      upsertHookFile(path.join(hooksDir, 'pre-commit'), buildHookSnippet(cliPath, 'staged'), dryRun),
      upsertHookFile(path.join(hooksDir, 'pre-push'), buildHookSnippet(cliPath, 'unpushed'), dryRun),
    ],
  };
}

/**
 * Uninstall HoneyTap pre-commit and pre-push hook blocks cleanly.
 */
export function uninstallGitHooks(repoRoot, { dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Cannot uninstall Git hooks: ${resolvedRoot} is not a Git repository.`);
  }
  const hooksDir = resolveHooksDir(resolvedRoot);
  return {
    hooksDir,
    results: [
      stripHookFile(path.join(hooksDir, 'pre-commit'), dryRun),
      stripHookFile(path.join(hooksDir, 'pre-push'), dryRun),
    ],
  };
}

const FILTER_START = '# >>> HoneyTap Auto-Scrub Filter >>>';
const FILTER_END = '# <<< HoneyTap Auto-Scrub Filter <<<';

const SCRUBBABLE_PATTERNS = [
  '*.php', '*.js', '*.mjs', '*.cjs', '*.ts', '*.tsx', '*.jsx', '*.vue', '*.svelte',
  '*.json', '*.yml', '*.yaml', '*.toml', '*.ini', '*.conf', '*.cfg', '*.xml',
  '*.sql', '*.sh', '*.bash', '*.zsh', '*.ps1', '*.py', '*.rb', '*.go', '*.rs',
  '*.java', '*.kt', '*.cs', '*.tf', '*.tfvars', '*.hcl', '*.properties',
  '*.http', '*.rest', '*.md', '*.txt', '*.env', '*.env.*',
  'Dockerfile', 'Dockerfile.*', 'Makefile',
];

/**
 * Inspect repository `.gitattributes` for any existing non-HoneyTap `filter=<name>` rules
 * (for example Git LFS `*.psd filter=lfs`) so HoneyTap never overrides them in `info/attributes`.
 */
function collectExistingFilters(repoRoot) {
  const preserved = [];
  const attrsPath = path.join(repoRoot, '.gitattributes');
  if (!fs.existsSync(attrsPath)) return preserved;
  try {
    const content = fs.readFileSync(attrsPath, 'utf8');
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 2) continue;
      const pattern = parts[0];
      const filterAttr = parts.slice(1).find((p) => /^filter=/i.test(p) || p === '-filter');
      if (!filterAttr || /^filter=honeytap$/i.test(filterAttr)) continue;
      preserved.push(`${pattern} ${filterAttr}`);
    }
  } catch {
    // Ignore unreadable .gitattributes
  }
  return preserved;
}

function buildFilterAttrBlock(repoRoot) {
  const preserved = collectExistingFilters(repoRoot);
  const lines = [
    FILTER_START,
    '# Automatically stars or SHA-256 hashes detected tokens in staged text/source files on git add',
    '# Manual recovery if CLI path changes: git config --local --remove-section filter.honeytap',
    ...SCRUBBABLE_PATTERNS.map((p) => `${p} filter=honeytap`),
  ];
  if (preserved.length > 0) {
    lines.push('', '# Preserve existing repository .gitattributes filter assignments (e.g. Git LFS)', ...preserved);
  }
  lines.push(FILTER_END);
  return { block: lines.join('\n'), preservedFilters: preserved };
}

function resolveInfoAttributesPath(repoRoot) {
  const res = runGit(repoRoot, ['rev-parse', '--git-path', 'info/attributes']);
  if (!res.ok || !res.stdout.trim()) {
    throw new Error(`Unable to resolve git info/attributes in ${repoRoot}`);
  }
  return path.resolve(repoRoot, res.stdout.trim());
}

/**
 * Install HoneyTap's automatic Git Clean Filter (`filter.honeytap.clean`) so ANY token
 * inside staged text/source files (Laravel seeders, factories, migrations, configs, SQL, code)
 * is automatically starred (`****************`) or SHA-256 hashed (`ht_sha256:...`) on `git add`.
 *
 * Uses `process.execPath` so GUI Git clients with minimal PATH still locate Node, leaves
 * `smudge` unset for zero-process checkout passthrough, preserves existing `.gitattributes`
 * filters (such as Git LFS), and keeps `required=true` fail-closed.
 */
export function installGitCleanFilter(repoRoot, cliPath, { style = 'star', dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Cannot install Git clean filter: ${resolvedRoot} is not a Git repository.`);
  }
  const safeStyle = style === 'hash' ? 'hash' : 'star';
  const posixNode = process.execPath.split(path.sep).join('/');
  const posixCli = cliPath.split(path.sep).join('/');
  const cleanCmd = `"${posixNode}" "${posixCli}" filter-clean --style ${safeStyle} --path %f`;
  const attrPath = resolveInfoAttributesPath(resolvedRoot);
  const { block, preservedFilters } = buildFilterAttrBlock(resolvedRoot);

  if (!dryRun) {
    const c1 = runGit(resolvedRoot, ['config', '--local', 'filter.honeytap.clean', cleanCmd]);
    // Unset smudge so Git performs an internal zero-process passthrough on checkout
    runGit(resolvedRoot, ['config', '--local', '--unset', 'filter.honeytap.smudge']);
    const c3 = runGit(resolvedRoot, ['config', '--local', 'filter.honeytap.required', 'true']);
    if (!c1.ok || !c3.ok) {
      throw new Error(`Failed to configure Git clean filter: ${c1.stderr || c3.stderr}`);
    }

    const existing = fs.existsSync(attrPath) ? fs.readFileSync(attrPath, 'utf8') : '';
    const startIdx = existing.indexOf(FILTER_START);
    const endIdx = existing.indexOf(FILTER_END);
    let next;
    if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
      const before = existing.slice(0, startIdx).trimEnd();
      const after = existing.slice(endIdx + FILTER_END.length).trimStart();
      next = [before, block, after].filter(Boolean).join('\n\n') + '\n';
    } else if (existing.trim()) {
      next = `${existing.trimEnd()}\n\n${block}\n`;
    } else {
      next = `${block}\n`;
    }
    fs.mkdirSync(path.dirname(attrPath), { recursive: true });
    fs.writeFileSync(attrPath, next, 'utf8');
  }

  return {
    style: safeStyle,
    cleanCommand: cleanCmd,
    attributesPath: attrPath,
    preservedFilters,
    recoveryCommand: 'git config --local --remove-section filter.honeytap',
    action: dryRun ? 'would install' : 'installed',
  };
}

/**
 * Remove HoneyTap's Git Clean Filter from local git config and info/attributes.
 */
export function uninstallGitCleanFilter(repoRoot, { dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Cannot uninstall Git clean filter: ${resolvedRoot} is not a Git repository.`);
  }
  const attrPath = resolveInfoAttributesPath(resolvedRoot);
  if (!dryRun) {
    runGit(resolvedRoot, ['config', '--local', '--remove-section', 'filter.honeytap']);
    if (fs.existsSync(attrPath)) {
      const existing = fs.readFileSync(attrPath, 'utf8');
      const startIdx = existing.indexOf(FILTER_START);
      const endIdx = existing.indexOf(FILTER_END);
      if (startIdx !== -1 && endIdx !== -1 && endIdx >= startIdx) {
        const remaining = [existing.slice(0, startIdx).trimEnd(), existing.slice(endIdx + FILTER_END.length).trimStart()]
          .filter(Boolean)
          .join('\n\n')
          .trim();
        if (!remaining) fs.rmSync(attrPath, { force: true });
        else fs.writeFileSync(attrPath, `${remaining}\n`, 'utf8');
      }
    }
  }
  return { attributesPath: attrPath, action: dryRun ? 'would remove' : 'removed' };
}
