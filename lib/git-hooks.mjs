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
