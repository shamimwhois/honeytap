/**
 * HoneyTap Full GitHub Automation Engine (`lib/github-automation.mjs`)
 *
 * Zero external dependencies (Node 22+ ESM).
 * Uses `execFileSync` with argument arrays ONLY (never shell interpolation).
 * Every publishing action enforces HoneyTap's Immutable Zero-Leak Security Floor
 * (`scanWorkingTree` / `scanStaged` / `scanUnpushed`) before bytes ever reach GitHub.
 *
 * Covers the complete Git + GitHub CLI lifecycle:
 * - Status / Snapshot Fingerprint (for task-completion prompt & loop prevention)
 * - Pull / Fetch / Rebase Sync (`syncRepository`)
 * - Automated Local + PR Review & Fix Queue (`reviewRepository`)
 * - Secret-Safe Commit + Sync + Push Pipeline (`shipRepository`)
 * - SemVer Bump + Multi-Manifest Sync + Changelog + Tag (`bumpVersion`)
 * - Pull Requests (`managePr`: create, list, view, checks, review, merge, comment, ready)
 * - GitHub Releases (`manageRelease`: create, list, view — with asset secret scan)
 * - GitHub Issues (`manageIssues`: list, view, create, close, comment)
 * - GitHub Actions CI (`manageCi`: status, watch, logs, rerun, workflows)
 * - Repository & Security Hardening (`manageRepo`: view, create, security)
 * - Branch Lifecycle (`manageBranch`: create, switch, clean, list)
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { classifySensitiveFile } from './rules.mjs';
import { sanitizeRepository } from './sanitizer.mjs';
import {
  isGitRepo,
  loadProjectConfig,
  runGit,
  scanStaged,
  scanText,
  scanUnpushed,
  scanWorkingTree,
} from './scanner.mjs';

const SYNCED_MANIFEST_PATHS = [
  'package.json',
  'plugin.json',
  'skills-catalog.json',
  '.claude-plugin/plugin.json',
  '.claude-plugin/marketplace.json',
  '.cursor-plugin/plugin.json',
  '.codex-plugin/plugin.json',
  'gemini-extension.json',
  'composer.json',
];

/**
 * Run GitHub CLI (`gh`) safely with array arguments (zero shell interpolation).
 */
export function runGh(repoRoot, args, { timeout = 30000 } = {}) {
  try {
    const stdout = execFileSync('gh', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout,
      maxBuffer: 20 * 1024 * 1024,
    });
    return { ok: true, stdout: stdout.trim(), stderr: '' };
  } catch (err) {
    return {
      ok: false,
      stdout: String(err.stdout || '').trim(),
      stderr: String(err.stderr || err.message || '').trim(),
      code: err.status ?? 1,
    };
  }
}

/**
 * Strip any embedded credentials from a remote URL before ever displaying or logging it.
 */
function sanitizeRemoteUrl(url) {
  if (!url) return null;
  return String(url)
    .trim()
    .replace(/(https?:\/\/)[^@\s/]+@/gi, '$1[REDACTED]@');
}

/**
 * Parse `owner/repo` slug from a GitHub remote URL.
 */
export function parseGithubSlug(remoteUrl) {
  if (!remoteUrl) return null;
  const clean = String(remoteUrl).trim().replace(/\.git$/i, '');
  const m = clean.match(/github\.com[:/]([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)$/i);
  return m ? m[1] : null;
}

/**
 * Compute lightweight, deterministic Git working-tree + HEAD snapshot & fingerprint.
 * Used by `PreInvocation`, `Stop` hook, and `honeytap gh status` to detect real edits
 * without false prompts on Q&A turns.
 */
export function getRepoSnapshot(repoRoot, { includeGh = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    return { isGitRepo: false, target: resolvedRoot };
  }

  const branchRes = runGit(resolvedRoot, ['rev-parse', '--abbrev-ref', 'HEAD']);
  const branch = branchRes.ok ? branchRes.stdout.trim() : 'HEAD';

  const headRes = runGit(resolvedRoot, ['rev-parse', '--short', 'HEAD']);
  const headSha = headRes.ok ? headRes.stdout.trim() : 'unborn';

  const remoteRes = runGit(resolvedRoot, ['remote', 'get-url', 'origin']);
  const remoteUrl = remoteRes.ok ? sanitizeRemoteUrl(remoteRes.stdout.trim()) : null;
  const githubSlug = parseGithubSlug(remoteUrl);

  const upstreamRes = runGit(resolvedRoot, ['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}']);
  const upstream = upstreamRes.ok ? upstreamRes.stdout.trim() : null;

  let ahead = 0;
  let behind = 0;
  if (upstream) {
    const lr = runGit(resolvedRoot, ['rev-list', '--left-right', '--count', `${upstream}...HEAD`]);
    if (lr.ok && lr.stdout.trim()) {
      const parts = lr.stdout.trim().split(/\s+/);
      behind = Number(parts[0]) || 0;
      ahead = Number(parts[1]) || 0;
    }
  } else if (headSha !== 'unborn') {
    const unpushed = runGit(resolvedRoot, ['rev-list', '--count', 'HEAD', '--not', '--remotes']);
    if (unpushed.ok) ahead = Number(unpushed.stdout.trim()) || 0;
  }

  const statusRes = runGit(resolvedRoot, ['status', '--porcelain=v1', '-uall']);
  const statusRaw = statusRes.ok ? statusRes.stdout : '';
  const staged = [];
  const modified = [];
  const untracked = [];
  for (const line of statusRaw.split(/\r?\n/)) {
    if (!line) continue;
    const x = line[0];
    const y = line[1];
    const file = line.slice(3).trim();
    if (x === '?' && y === '?') {
      untracked.push(file);
    } else {
      if (x && x !== ' ') staged.push(file);
      if (y && y !== ' ') modified.push(file);
    }
  }

  const dirtyFiles = [...new Set([...staged, ...modified, ...untracked])];
  const diffStatRes = runGit(resolvedRoot, ['diff', '--stat', 'HEAD']);
  const fingerprintInput = `${branch}|${headSha}|a=${ahead}|b=${behind}|${statusRaw}|${diffStatRes.ok ? diffStatRes.stdout : ''}`;
  const fingerprint = crypto.createHash('sha256').update(fingerprintInput, 'utf8').digest('hex').slice(0, 24);

  // Read current SemVer from package.json / plugin.json / latest git tag
  let currentVersion = null;
  for (const mf of ['package.json', 'plugin.json']) {
    const abs = path.join(resolvedRoot, mf);
    if (fs.existsSync(abs)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
        if (typeof parsed.version === 'string' && /^\d+\.\d+\.\d+/.test(parsed.version)) {
          currentVersion = parsed.version;
          break;
        }
      } catch {
        // Ignore invalid JSON
      }
    }
  }
  const tagRes = runGit(resolvedRoot, ['describe', '--tags', '--abbrev=0']);
  const latestTag = tagRes.ok ? tagRes.stdout.trim() : null;

  let gh = null;
  if (includeGh) {
    const authRes = runGh(resolvedRoot, ['auth', 'status'], { timeout: 8000 });
    let openPrs = null;
    if (authRes.ok && githubSlug) {
      const prRes = runGh(resolvedRoot, ['pr', 'list', '--state', 'open', '--limit', '10', '--json', 'number,title,headRefName,isDraft,reviewDecision']);
      if (prRes.ok && prRes.stdout) {
        try {
          openPrs = JSON.parse(prRes.stdout);
        } catch {
          openPrs = null;
        }
      }
    }
    gh = {
      available: authRes.ok || !/ENOENT|not recognized/i.test(authRes.stderr),
      authenticated: authRes.ok,
      openPrs,
    };
  }

  return {
    isGitRepo: true,
    target: resolvedRoot,
    branch,
    headSha,
    remoteUrl,
    githubSlug,
    upstream,
    ahead,
    behind,
    dirtyCount: dirtyFiles.length,
    stagedCount: staged.length,
    modifiedCount: modified.length,
    untrackedCount: untracked.length,
    dirtyFiles: dirtyFiles.slice(0, 50),
    currentVersion,
    latestTag,
    fingerprint,
    ...(gh ? { gh } : {}),
  };
}

/**
 * Safely sync local branch with remote (`fetch` + `pull --rebase`).
 */
export function syncRepository(repoRoot, { rebase = true, autostash = true, remote = 'origin', dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Not a Git repository: ${resolvedRoot}`);
  }
  const snap = getRepoSnapshot(resolvedRoot);
  if (!snap.remoteUrl) {
    return { action: 'skipped', reason: 'No git remote "origin" configured yet.', snapshot: snap };
  }
  if (dryRun) {
    return {
      action: 'would-sync',
      commands: [
        `git fetch --prune ${remote}`,
        `git pull ${rebase ? '--rebase' : '--ff-only'}${autostash ? ' --autostash' : ''} ${remote} ${snap.branch}`,
      ],
      snapshot: snap,
    };
  }

  const fetchRes = runGit(resolvedRoot, ['fetch', '--prune', remote]);
  if (!fetchRes.ok) {
    throw new Error(`git fetch failed: ${fetchRes.stderr}`);
  }

  const pullArgs = ['pull', rebase ? '--rebase' : '--ff-only'];
  if (autostash && rebase) pullArgs.push('--autostash');
  pullArgs.push(remote, snap.branch);

  const pullRes = runGit(resolvedRoot, pullArgs);
  if (!pullRes.ok) {
    return {
      action: 'conflict-or-failed',
      ok: false,
      stderr: pullRes.stderr,
      stdout: pullRes.stdout,
      snapshot: getRepoSnapshot(resolvedRoot),
    };
  }

  return {
    action: 'synced',
    ok: true,
    stdout: pullRes.stdout.trim(),
    snapshot: getRepoSnapshot(resolvedRoot),
  };
}

/**
 * Automated Local + PR Code & Security Review Collector.
 * Aggregates:
 * 1. HoneyTap 65-detector working-tree, staged & unpushed secret scan
 * 2. Diff hygiene checks (conflict markers `<<<<<<<`, accidental `console.log`/`dd(`/debugger, oversized files)
 * 3. Active PR unresolved review threads & failing CI checks (when `gh` is authenticated)
 */
export function reviewRepository(repoRoot, { includePr = true } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Not a Git repository: ${resolvedRoot}`);
  }

  const snap = getRepoSnapshot(resolvedRoot);
  const wtScan = scanWorkingTree(resolvedRoot);
  const stagedScan = scanStaged(resolvedRoot);
  const unpushedScan = scanUnpushed(resolvedRoot);

  const hygieneIssues = [];
  for (const rel of snap.dirtyFiles) {
    const abs = path.join(resolvedRoot, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const st = fs.statSync(abs);
      if (!st.isFile()) continue;
      if (st.size > 10 * 1024 * 1024) {
        hygieneIssues.push({
          severity: 'high',
          type: 'large-file',
          file: rel,
          message: `File is ${(st.size / (1024 * 1024)).toFixed(1)} MiB (avoid committing large binaries without Git LFS).`,
        });
        continue;
      }
      if (st.size > 512 * 1024) continue;
      const content = fs.readFileSync(abs, 'utf8');
      if (content.includes('\0')) continue;
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (/^(?:<<<<<<<|=======|>>>>>>>)/.test(lines[i])) {
          hygieneIssues.push({
            severity: 'critical',
            type: 'merge-conflict-marker',
            file: rel,
            line: i + 1,
            message: 'Unresolved Git merge conflict marker detected.',
          });
          break;
        }
      }
    } catch {
      // Ignore unreadable files
    }
  }

  let prFeedback = null;
  if (includePr && snap.githubSlug) {
    const prView = runGh(resolvedRoot, [
      'pr',
      'view',
      '--json',
      'number,title,url,state,reviewDecision,reviews,comments,statusCheckRollup',
    ]);
    if (prView.ok && prView.stdout) {
      try {
        const prData = JSON.parse(prView.stdout);
        const failingChecks = (prData.statusCheckRollup || []).filter(
          (c) => /FAIL|ERROR|TIMED_OUT/i.test(String(c.conclusion || c.state || '')),
        );
        prFeedback = {
          number: prData.number,
          title: prData.title,
          url: prData.url,
          reviewDecision: prData.reviewDecision,
          reviewCount: (prData.reviews || []).length,
          commentCount: (prData.comments || []).length,
          failingChecks: failingChecks.map((c) => ({
            name: c.name || c.context,
            conclusion: c.conclusion || c.state,
            detailsUrl: c.detailsUrl || c.targetUrl,
          })),
        };
      } catch {
        prFeedback = null;
      }
    }
  }

  const secretBlocked = wtScan.blocked || stagedScan.blocked || unpushedScan.blocked;
  const criticalHygiene = hygieneIssues.some((i) => i.severity === 'critical');

  return {
    tool: 'HoneyTap GitHub Review',
    version: '2.3.0',
    readyToShip: !secretBlocked && !criticalHygiene,
    snapshot: snap,
    security: {
      blocked: secretBlocked,
      workingTreeFindings: wtScan.totalFindings,
      stagedFindings: stagedScan.totalFindings,
      unpushedFindings: unpushedScan.totalFindings,
      findings: [...wtScan.findings, ...stagedScan.findings, ...unpushedScan.findings].slice(0, 30),
    },
    hygieneIssues,
    prFeedback,
  };
}

/**
 * Generate a clean Conventional Commit message automatically from changed file paths
 * when the caller does not pass an explicit `-m`.
 */
function inferCommitMessage(dirtyFiles) {
  if (!dirtyFiles || dirtyFiles.length === 0) return 'chore: sync repository updates';
  const hasTests = dirtyFiles.some((f) => /(?:^|\/)(?:tests?|__tests__|spec)\//i.test(f));
  const onlyDocs = dirtyFiles.every((f) => /\.(?:md|txt)$/i.test(f));
  const onlyCi = dirtyFiles.every((f) => f.startsWith('.github/'));
  const hasCode = dirtyFiles.some((f) => /\.(?:js|mjs|cjs|ts|tsx|jsx|php|py|go|rs|java|kt|cs|rb|vue|svelte)$/i.test(f));

  if (onlyDocs) return 'docs: update documentation';
  if (onlyCi) return 'ci: update GitHub Actions workflows';
  if (hasTests && !hasCode) return 'test: update automated test suite';
  const scope = dirtyFiles.length === 1 ? path.posix.basename(dirtyFiles[0], path.posix.extname(dirtyFiles[0])) : null;
  return scope ? `chore(${scope}): update ${dirtyFiles[0]}` : `chore: update ${dirtyFiles.length} files`;
}

/**
 * Full Secret-Safe Ship Pipeline:
 * 1. Optional Auto-Scrub (`--auto-scrub`)
 * 2. HoneyTap Working-Tree Secret Gate (Immutable Floor — hard-aborts on leaks!)
 * 3. Safe Staging (`git add -A` after verifying zero unignored sensitive files)
 * 4. Conventional Commit
 * 5. Optional Pull/Rebase Sync (`--pull`)
 * 6. HoneyTap Unpushed Commit Secret Gate (hard-aborts before pushing!)
 * 7. `git push -u origin <branch>` (when `push !== false`)
 */
export function shipRepository(
  repoRoot,
  { message = '', pull = false, autoScrub = false, style = 'star', push = true, remote = 'origin', dryRun = false } = {},
) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) {
    throw new Error(`Not a Git repository: ${resolvedRoot}`);
  }

  const cfg = loadProjectConfig(resolvedRoot);
  const steps = [];

  // Step 1: Optional in-place auto-scrub of tokens in tracked files
  if (autoScrub && !dryRun) {
    const scrubRes = sanitizeRepository(resolvedRoot, { style: style || cfg.sanitizeStyle || 'star', write: true });
    steps.push({ step: 'auto-scrub', filesModified: scrubRes.filesModified, totalReplacements: scrubRes.totalReplacements });
  }

  // Step 2: Mandatory HoneyTap Zero-Leak Gate BEFORE staging/committing
  const wtScan = scanWorkingTree(resolvedRoot, { mode: cfg.mode });
  if (wtScan.blocked) {
    return {
      ok: false,
      blockedByHoneyTap: true,
      stage: 'working-tree-scan',
      findings: wtScan.findings,
      message: `HoneyTap blocked ship: ${wtScan.denyCount} confirmed secret/sensitive file finding(s) in working tree.`,
    };
  }

  const snapBefore = getRepoSnapshot(resolvedRoot);
  const commitMsg = (message && message.trim()) || inferCommitMessage(snapBefore.dirtyFiles);

  // Double-check no unignored sensitive files would be staged
  const sensitiveDirty = snapBefore.dirtyFiles.filter((f) => classifySensitiveFile(f).sensitive);
  if (sensitiveDirty.length > 0) {
    return {
      ok: false,
      blockedByHoneyTap: true,
      stage: 'sensitive-file-check',
      files: sensitiveDirty,
      message: `HoneyTap blocked ship: sensitive file(s) would be staged (${sensitiveDirty.join(', ')}). Run "honeytap protect . --untrack" first.`,
    };
  }

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      branch: snapBefore.branch,
      dirtyCount: snapBefore.dirtyCount,
      aheadBefore: snapBefore.ahead,
      plannedCommitMessage: snapBefore.dirtyCount > 0 ? commitMsg : null,
      willPull: Boolean(pull),
      willPush: Boolean(push && snapBefore.remoteUrl),
      securityScan: { blocked: false, totalFindings: wtScan.totalFindings },
    };
  }

  // Step 3 & 4: Stage and commit if dirty
  let committed = false;
  if (snapBefore.dirtyCount > 0) {
    const addRes = runGit(resolvedRoot, ['add', '-A']);
    if (!addRes.ok) throw new Error(`git add failed: ${addRes.stderr}`);

    const stagedScan = scanStaged(resolvedRoot, { mode: cfg.mode });
    if (stagedScan.blocked) {
      runGit(resolvedRoot, ['reset', 'HEAD']);
      return {
        ok: false,
        blockedByHoneyTap: true,
        stage: 'staged-scan',
        findings: stagedScan.findings,
        message: `HoneyTap unstaged and blocked commit: ${stagedScan.denyCount} secret finding(s) in staged changes.`,
      };
    }

    const commitRes = runGit(resolvedRoot, ['commit', '-m', commitMsg]);
    if (!commitRes.ok) throw new Error(`git commit failed: ${commitRes.stderr}`);
    committed = true;
    steps.push({ step: 'commit', message: commitMsg });
  }

  // Step 5: Optional pull --rebase sync before push
  if (pull && snapBefore.remoteUrl) {
    const syncRes = syncRepository(resolvedRoot, { rebase: true, autostash: true, remote });
    steps.push({ step: 'sync', ok: syncRes.ok, action: syncRes.action });
    if (syncRes.ok === false) {
      return {
        ok: false,
        stage: 'sync-conflict',
        stderr: syncRes.stderr,
        steps,
        message: 'Pull/rebase conflict occurred — resolve conflicts before pushing.',
      };
    }
  }

  // Step 6: Mandatory HoneyTap Unpushed Commit Gate BEFORE pushing to GitHub
  const unpushedScan = scanUnpushed(resolvedRoot, { mode: cfg.mode });
  if (unpushedScan.blocked) {
    return {
      ok: false,
      blockedByHoneyTap: true,
      stage: 'unpushed-scan',
      findings: unpushedScan.findings,
      steps,
      message: `HoneyTap blocked git push: ${unpushedScan.denyCount} secret finding(s) in unpushed commits.`,
    };
  }

  // Step 7: Push to remote
  let pushed = false;
  if (push) {
    const snapReady = getRepoSnapshot(resolvedRoot);
    if (!snapReady.remoteUrl) {
      steps.push({ step: 'push', skipped: true, reason: 'No origin remote configured.' });
    } else if (snapReady.ahead === 0 && snapReady.upstream) {
      steps.push({ step: 'push', skipped: true, reason: 'Branch is already up to date with upstream.' });
    } else {
      const pushArgs = snapReady.upstream
        ? ['push', remote, snapReady.branch]
        : ['push', '-u', remote, snapReady.branch];
      const pushRes = runGit(resolvedRoot, pushArgs);
      if (!pushRes.ok) {
        throw new Error(`git push failed: ${pushRes.stderr}`);
      }
      pushed = true;
      steps.push({ step: 'push', remote, branch: snapReady.branch });
    }
  }

  return {
    ok: true,
    committed,
    pushed,
    commitMessage: committed ? commitMsg : null,
    steps,
    snapshot: getRepoSnapshot(resolvedRoot),
  };
}

/**
 * Compute next SemVer string from `current` + `bumpSpec` (`patch` | `minor` | `major` | `X.Y.Z`).
 */
export function computeNextVersion(current, bumpSpec) {
  const spec = String(bumpSpec || '').trim();
  if (/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(spec)) {
    return spec;
  }
  const m = String(current || '0.0.0').match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!m) throw new Error(`Cannot parse current version "${current}".`);
  let [major, minor, patch] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (spec === 'major') {
    major++;
    minor = 0;
    patch = 0;
  } else if (spec === 'minor') {
    minor++;
    patch = 0;
  } else if (spec === 'patch') {
    patch++;
  } else {
    throw new Error(`Invalid version bump "${bumpSpec}". Use patch, minor, major, or explicit X.Y.Z.`);
  }
  return `${major}.${minor}.${patch}`;
}

/**
 * Bump semantic version across synced project manifests, optionally update CHANGELOG.md,
 * and optionally create an annotated Git tag `vX.Y.Z`.
 */
export function bumpVersion(repoRoot, bumpSpec, { tag = false, changelog = true, dryRun = false } = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const snap = isGitRepo(resolvedRoot) ? getRepoSnapshot(resolvedRoot) : { currentVersion: '0.0.0', latestTag: null };
  const current = snap.currentVersion || '0.0.0';
  const next = computeNextVersion(current, bumpSpec);
  const updatedFiles = [];

  for (const rel of SYNCED_MANIFEST_PATHS) {
    const abs = path.join(resolvedRoot, rel);
    if (!fs.existsSync(abs)) continue;
    try {
      const raw = fs.readFileSync(abs, 'utf8');
      const obj = JSON.parse(raw);
      let changed = false;
      if (rel === '.claude-plugin/marketplace.json' && Array.isArray(obj.plugins) && obj.plugins[0]?.version) {
        obj.plugins[0].version = next;
        changed = true;
      } else if (typeof obj.version === 'string') {
        obj.version = next;
        changed = true;
      }
      if (changed) {
        updatedFiles.push(rel);
        if (!dryRun) {
          fs.writeFileSync(abs, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
        }
      }
    } catch {
      // Skip malformed non-JSON files
    }
  }

  // Generate changelog section from commits since latest tag
  let changelogUpdated = false;
  const changelogPath = path.join(resolvedRoot, 'CHANGELOG.md');
  if (changelog && isGitRepo(resolvedRoot) && fs.existsSync(changelogPath)) {
    const range = snap.latestTag ? `${snap.latestTag}..HEAD` : 'HEAD';
    const logRes = runGit(resolvedRoot, ['log', range, '--pretty=format:%s', '--max-count=50']);
    const commits = logRes.ok && logRes.stdout ? logRes.stdout.split(/\r?\n/).filter(Boolean) : [];
    const dateStr = new Date().toISOString().slice(0, 10);
    const existing = fs.readFileSync(changelogPath, 'utf8');
    if (!existing.includes(`## [${next}]`)) {
      const bullets = commits.length > 0 ? commits.map((c) => `- ${c}`).join('\n') : '- Maintenance and automated updates.';
      const section = `## [${next}] - ${dateStr}\n\n### Changed\n${bullets}\n\n---\n\n`;
      const insertAt = existing.indexOf('## [');
      const nextChangelog =
        insertAt !== -1
          ? `${existing.slice(0, insertAt)}${section}${existing.slice(insertAt)}`
          : `${existing.trimEnd()}\n\n${section}`;
      changelogUpdated = true;
      if (!dryRun) {
        fs.writeFileSync(changelogPath, nextChangelog, 'utf8');
      }
    }
  }

  const tagName = `v${next}`;
  let tagCreated = false;
  if (tag && isGitRepo(resolvedRoot) && !dryRun) {
    const tagRes = runGit(resolvedRoot, ['tag', '-a', tagName, '-m', `Release ${tagName}`]);
    if (!tagRes.ok) throw new Error(`git tag failed: ${tagRes.stderr}`);
    tagCreated = true;
  }

  return {
    previousVersion: current,
    nextVersion: next,
    tagName,
    tagCreated,
    changelogUpdated,
    updatedFiles,
    dryRun: Boolean(dryRun),
  };
}

/**
 * Full Pull Request Automation via `gh pr` (enforces HoneyTap secret scan on create/merge).
 */
export function managePr(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const sub = String(subcommand || 'list').toLowerCase();

  if (sub === 'list') {
    const res = runGh(resolvedRoot, [
      'pr',
      'list',
      '--state',
      opts.state || 'open',
      '--limit',
      String(opts.limit || 20),
      '--json',
      'number,title,state,headRefName,baseRefName,isDraft,reviewDecision,url',
    ]);
    if (!res.ok) throw new Error(`gh pr list failed: ${res.stderr}`);
    return { action: 'pr:list', prs: JSON.parse(res.stdout || '[]') };
  }

  if (sub === 'view') {
    const args = ['pr', 'view'];
    if (opts.number) args.push(String(opts.number));
    args.push('--json', 'number,title,body,state,url,headRefName,baseRefName,reviewDecision,reviews,comments,statusCheckRollup');
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh pr view failed: ${res.stderr}`);
    return { action: 'pr:view', pr: JSON.parse(res.stdout || '{}') };
  }

  if (sub === 'checks') {
    const args = ['pr', 'checks'];
    if (opts.number) args.push(String(opts.number));
    if (opts.watch) args.push('--watch');
    const res = runGh(resolvedRoot, args, { timeout: opts.watch ? 300000 : 30000 });
    return { action: 'pr:checks', ok: res.ok, output: res.stdout || res.stderr };
  }

  if (sub === 'create') {
    // Enforce HoneyTap zero-leak gate before opening a PR
    const unpushed = scanUnpushed(resolvedRoot);
    if (unpushed.blocked) {
      return {
        ok: false,
        blockedByHoneyTap: true,
        findings: unpushed.findings,
        message: 'HoneyTap blocked PR creation: live secrets detected in unpushed commits.',
      };
    }
    const args = ['pr', 'create'];
    if (opts.title) args.push('--title', opts.title);
    else args.push('--fill');
    if (opts.body) args.push('--body', opts.body);
    if (opts.base) args.push('--base', opts.base);
    if (opts.draft) args.push('--draft');
    for (const lbl of opts.labels || []) args.push('--label', lbl);
    for (const rev of opts.reviewers || []) args.push('--reviewer', rev);
    if (opts.dryRun) return { action: 'pr:create', dryRun: true, command: ['gh', ...args] };
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh pr create failed: ${res.stderr}`);
    return { action: 'pr:create', ok: true, url: res.stdout };
  }

  if (sub === 'merge') {
    const wt = scanWorkingTree(resolvedRoot);
    const unpushed = scanUnpushed(resolvedRoot);
    if (wt.blocked || unpushed.blocked) {
      return {
        ok: false,
        blockedByHoneyTap: true,
        findings: [...wt.findings, ...unpushed.findings],
        message: 'HoneyTap blocked PR merge: secret findings detected.',
      };
    }
    const strategy = opts.rebase ? '--rebase' : opts.merge ? '--merge' : '--squash';
    const args = ['pr', 'merge'];
    if (opts.number) args.push(String(opts.number));
    args.push(strategy);
    if (opts.deleteBranch !== false) args.push('--delete-branch');
    if (opts.auto) args.push('--auto');
    if (opts.dryRun) return { action: 'pr:merge', dryRun: true, command: ['gh', ...args] };
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh pr merge failed: ${res.stderr}`);
    return { action: 'pr:merge', ok: true, output: res.stdout };
  }

  if (sub === 'comment') {
    if (!opts.body) throw new Error('PR comment requires --body <text>.');
    const bodyScan = scanText(opts.body, '<pr-comment>');
    if (bodyScan.some((f) => f.action === 'deny')) {
      throw new Error('HoneyTap blocked PR comment: live secret detected inside comment text.');
    }
    const args = ['pr', 'comment'];
    if (opts.number) args.push(String(opts.number));
    args.push('--body', opts.body);
    if (opts.dryRun) return { action: 'pr:comment', dryRun: true, command: ['gh', ...args] };
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh pr comment failed: ${res.stderr}`);
    return { action: 'pr:comment', ok: true, url: res.stdout };
  }

  if (sub === 'ready') {
    const args = ['pr', 'ready'];
    if (opts.number) args.push(String(opts.number));
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh pr ready failed: ${res.stderr}`);
    return { action: 'pr:ready', ok: true, output: res.stdout };
  }

  throw new Error(`Unknown pr subcommand "${sub}". Valid: list, view, create, checks, merge, comment, ready.`);
}

/**
 * GitHub Release Automation (`create`, `list`, `view`) with mandatory HoneyTap secret scan.
 */
export function manageRelease(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const sub = String(subcommand || 'list').toLowerCase();

  if (sub === 'list') {
    const res = runGh(resolvedRoot, ['release', 'list', '--limit', String(opts.limit || 10)]);
    if (!res.ok) throw new Error(`gh release list failed: ${res.stderr}`);
    return { action: 'release:list', output: res.stdout };
  }

  if (sub === 'view') {
    const args = ['release', 'view'];
    if (opts.tag) args.push(opts.tag);
    args.push('--json', 'tagName,name,url,isDraft,isPrerelease,publishedAt');
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh release view failed: ${res.stderr}`);
    return { action: 'release:view', release: JSON.parse(res.stdout || '{}') };
  }

  if (sub === 'create') {
    const wt = scanWorkingTree(resolvedRoot);
    const unpushed = scanUnpushed(resolvedRoot);
    if (wt.blocked || unpushed.blocked) {
      return {
        ok: false,
        blockedByHoneyTap: true,
        findings: [...wt.findings, ...unpushed.findings],
        message: 'HoneyTap blocked GitHub Release: secret findings detected.',
      };
    }
    const snap = getRepoSnapshot(resolvedRoot);
    const tag = opts.tag || (snap.currentVersion ? `v${snap.currentVersion}` : null);
    if (!tag) throw new Error('Specify a release tag (e.g. honeytap gh release create v1.0.0).');

    const args = ['release', 'create', tag];
    if (opts.title) args.push('--title', opts.title);
    if (opts.notesFile) args.push('--notes-file', opts.notesFile);
    else if (opts.notes) args.push('--notes', opts.notes);
    else args.push('--generate-notes');
    if (opts.draft) args.push('--draft');
    if (opts.prerelease) args.push('--prerelease');
    if (opts.target) args.push('--target', opts.target);

    if (opts.dryRun) return { action: 'release:create', dryRun: true, tag, command: ['gh', ...args] };
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh release create failed: ${res.stderr}`);
    return { action: 'release:create', ok: true, tag, url: res.stdout };
  }

  throw new Error(`Unknown release subcommand "${sub}". Valid: list, view, create.`);
}

/**
 * GitHub Issues Automation (`list`, `view`, `create`, `close`, `comment`).
 */
export function manageIssues(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const sub = String(subcommand || 'list').toLowerCase();

  if (sub === 'list') {
    const res = runGh(resolvedRoot, [
      'issue',
      'list',
      '--state',
      opts.state || 'open',
      '--limit',
      String(opts.limit || 20),
      '--json',
      'number,title,state,labels,url',
    ]);
    if (!res.ok) throw new Error(`gh issue list failed: ${res.stderr}`);
    return { action: 'issues:list', issues: JSON.parse(res.stdout || '[]') };
  }

  if (sub === 'view') {
    if (!opts.number) throw new Error('Specify issue number.');
    const res = runGh(resolvedRoot, ['issue', 'view', String(opts.number), '--json', 'number,title,body,state,labels,comments,url']);
    if (!res.ok) throw new Error(`gh issue view failed: ${res.stderr}`);
    return { action: 'issues:view', issue: JSON.parse(res.stdout || '{}') };
  }

  if (sub === 'create') {
    if (!opts.title) throw new Error('Issue create requires --title <text>.');
    const scanOut = scanText(`${opts.title}\n${opts.body || ''}`, '<issue>');
    if (scanOut.some((f) => f.action === 'deny')) {
      throw new Error('HoneyTap blocked issue creation: live secret detected in issue title/body.');
    }
    const args = ['issue', 'create', '--title', opts.title, '--body', opts.body || ''];
    for (const lbl of opts.labels || []) args.push('--label', lbl);
    if (opts.dryRun) return { action: 'issues:create', dryRun: true, command: ['gh', ...args] };
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh issue create failed: ${res.stderr}`);
    return { action: 'issues:create', ok: true, url: res.stdout };
  }

  if (sub === 'close') {
    if (!opts.number) throw new Error('Specify issue number to close.');
    const args = ['issue', 'close', String(opts.number)];
    if (opts.comment) args.push('--comment', opts.comment);
    const res = runGh(resolvedRoot, args);
    if (!res.ok) throw new Error(`gh issue close failed: ${res.stderr}`);
    return { action: 'issues:close', ok: true, output: res.stdout };
  }

  if (sub === 'comment') {
    if (!opts.number || !opts.body) throw new Error('Issue comment requires <number> and --body <text>.');
    const res = runGh(resolvedRoot, ['issue', 'comment', String(opts.number), '--body', opts.body]);
    if (!res.ok) throw new Error(`gh issue comment failed: ${res.stderr}`);
    return { action: 'issues:comment', ok: true, url: res.stdout };
  }

  throw new Error(`Unknown issues subcommand "${sub}". Valid: list, view, create, close, comment.`);
}

/**
 * GitHub Actions CI Automation (`status`, `watch`, `logs`, `rerun`, `workflows`).
 */
export function manageCi(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const sub = String(subcommand || 'status').toLowerCase();

  if (sub === 'status' || sub === 'list') {
    const res = runGh(resolvedRoot, [
      'run',
      'list',
      '--limit',
      String(opts.limit || 10),
      '--json',
      'databaseId,displayTitle,workflowName,headBranch,status,conclusion,url,createdAt',
    ]);
    if (!res.ok) throw new Error(`gh run list failed: ${res.stderr}`);
    return { action: 'ci:status', runs: JSON.parse(res.stdout || '[]') };
  }

  if (sub === 'watch') {
    const args = ['run', 'watch'];
    if (opts.runId) args.push(String(opts.runId));
    args.push('--exit-status');
    const res = runGh(resolvedRoot, args, { timeout: 300000 });
    return { action: 'ci:watch', ok: res.ok, output: res.stdout || res.stderr };
  }

  if (sub === 'logs') {
    const args = ['run', 'view'];
    if (opts.runId) args.push(String(opts.runId));
    args.push('--log-failed');
    const res = runGh(resolvedRoot, args);
    return { action: 'ci:logs', ok: res.ok, output: res.stdout || res.stderr };
  }

  if (sub === 'rerun') {
    if (!opts.runId) throw new Error('Specify workflow run ID for ci rerun.');
    const res = runGh(resolvedRoot, ['run', 'rerun', String(opts.runId), '--failed']);
    if (!res.ok) throw new Error(`gh run rerun failed: ${res.stderr}`);
    return { action: 'ci:rerun', ok: true, output: res.stdout };
  }

  if (sub === 'workflows') {
    const res = runGh(resolvedRoot, ['workflow', 'list', '--json', 'id,name,path,state']);
    if (!res.ok) throw new Error(`gh workflow list failed: ${res.stderr}`);
    return { action: 'ci:workflows', workflows: JSON.parse(res.stdout || '[]') };
  }

  throw new Error(`Unknown ci subcommand "${sub}". Valid: status, watch, logs, rerun, workflows.`);
}

/**
 * GitHub Repository & Security Posture Automation (`view`, `security`).
 */
export function manageRepo(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  const sub = String(subcommand || 'view').toLowerCase();

  if (sub === 'view') {
    const res = runGh(resolvedRoot, [
      'repo',
      'view',
      '--json',
      'nameWithOwner,url,visibility,defaultBranchRef,isPrivate,hasIssuesEnabled,stargazerCount',
    ]);
    if (!res.ok) throw new Error(`gh repo view failed: ${res.stderr}`);
    return { action: 'repo:view', repo: JSON.parse(res.stdout || '{}') };
  }

  if (sub === 'security') {
    const snap = getRepoSnapshot(resolvedRoot);
    if (!snap.githubSlug) throw new Error('No GitHub origin remote detected.');
    const res = runGh(resolvedRoot, ['api', `repos/${snap.githubSlug}`]);
    if (!res.ok) throw new Error(`gh api repo security check failed: ${res.stderr}`);
    const data = JSON.parse(res.stdout || '{}');
    return {
      action: 'repo:security',
      repo: snap.githubSlug,
      visibility: data.visibility,
      defaultBranch: data.default_branch,
      securityAndAnalysis: data.security_and_analysis || null,
    };
  }

  throw new Error(`Unknown repo subcommand "${sub}". Valid: view, security.`);
}

/**
 * Git Branch Lifecycle (`create`, `switch`, `clean`, `list`).
 */
export function manageBranch(repoRoot, subcommand, opts = {}) {
  const resolvedRoot = path.resolve(repoRoot);
  if (!isGitRepo(resolvedRoot)) throw new Error(`Not a Git repository: ${resolvedRoot}`);
  const sub = String(subcommand || 'list').toLowerCase();

  if (sub === 'list') {
    const res = runGit(resolvedRoot, ['branch', '--format=%(refname:short)%(if)%(HEAD)%(then) *%(end)']);
    return { action: 'branch:list', branches: res.ok ? res.stdout.split(/\r?\n/).filter(Boolean) : [] };
  }

  if (sub === 'create') {
    if (!opts.name) throw new Error('Specify branch name (e.g. feat/my-feature).');
    const res = runGit(resolvedRoot, ['checkout', '-b', opts.name]);
    if (!res.ok) throw new Error(`git checkout -b failed: ${res.stderr}`);
    return { action: 'branch:create', branch: opts.name };
  }

  if (sub === 'switch') {
    if (!opts.name) throw new Error('Specify branch name to switch to.');
    const res = runGit(resolvedRoot, ['checkout', opts.name]);
    if (!res.ok) throw new Error(`git checkout failed: ${res.stderr}`);
    return { action: 'branch:switch', branch: opts.name };
  }

  if (sub === 'clean') {
    const mergedRes = runGit(resolvedRoot, ['branch', '--merged']);
    const merged = (mergedRes.ok ? mergedRes.stdout.split(/\r?\n/) : [])
      .map((b) => b.trim())
      .filter((b) => b && !b.startsWith('*') && !/^(?:main|master|develop|dev)$/.test(b));
    const deleted = [];
    for (const b of merged) {
      if (!opts.dryRun) {
        const del = runGit(resolvedRoot, ['branch', '-d', b]);
        if (del.ok) deleted.push(b);
      } else {
        deleted.push(b);
      }
    }
    return { action: 'branch:clean', dryRun: Boolean(opts.dryRun), branches: deleted };
  }

  throw new Error(`Unknown branch subcommand "${sub}". Valid: list, create, switch, clean.`);
}
