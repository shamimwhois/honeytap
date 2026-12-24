#!/usr/bin/env node
/**
 * HoneyTap Post-Task GitHub Automation Permission Hook (`Stop` Event — v2.3.0)
 *
 * All GitHub automation permissions start DISABLED by default (opt-in).
 * When the user enables one or more GitHub permissions under `once`, `conversation`,
 * or `permanent` scope (`gh-post-task-prompt`, `gh-auto-ship`, `gh-auto-pr-review`,
 * `gh-auto-version-release`, or `honeytap gh mode <ask|yes|auto>`):
 * - Stays silent on clean repos, pure Q&A turns (baseline fingerprint check),
 *   non-normal termination, `continuationActive === true`, or duplicate snapshots.
 * - Mode `ask`: prompts the user after a completed task to choose Once, Conversation Auto,
 *   Permanent, Review & PR Only, No, or Off.
 * - Mode `auto` / `yes`: automatically runs the enabled GitHub automation pipeline
 *   (Review -> Fix -> Verify -> Commit -> Sync -> Push -> PR/CI -> Version/Release)
 *   while enforcing HoneyTap's Immutable Secret Floor.
 */

import fs from 'node:fs';
import path from 'node:path';
import { getRepoSnapshot } from '../lib/github-automation.mjs';
import {
  appendAuditEvent,
  consumeOncePermission,
  formatStandardPermissionPrompt,
  loadConversationPermissions,
  resolveEffectiveGithubAutomation,
  setConversationGithubMode,
  setPendingPrompt,
  updateConversationGithubFingerprint,
} from '../lib/permissions.mjs';
import { isGitRepo, loadProjectConfig, scanUnpushed, scanWorkingTree } from '../lib/scanner.mjs';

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

  // Strict anti-loop & non-normal-completion guards
  if (payload.continuationActive === true) return emit({});
  if (payload.terminationReason && payload.terminationReason !== 'NO_TOOL_CALL') return emit({});

  const baseCwd = payload.cwd || payload.workspacePaths?.[0] || process.cwd();
  const repoRoot = findGitRoot(baseCwd);
  if (!repoRoot || !isGitRepo(repoRoot)) return emit({});

  const cfg = loadProjectConfig(repoRoot);
  if (cfg.githubAutomation?.enabled === false) return emit({});

  const conversationId = String(payload.conversationId || '').trim();
  const convState = loadConversationPermissions(conversationId, repoRoot);
  const effectiveGh = resolveEffectiveGithubAutomation(cfg, convState);

  if (effectiveGh.mode === 'disabled' || effectiveGh.mode === 'no' || effectiveGh.mode === 'off') {
    return emit({});
  }

  const snap = getRepoSnapshot(repoRoot, { includeGh: false });
  if (!snap.isGitRepo) return emit({});
  if (snap.dirtyCount === 0 && snap.ahead === 0) return emit({});

  // Skip pure Q&A turns where the repo state never changed from conversation start
  if (convState.ghBaselineFingerprint && snap.fingerprint === convState.ghBaselineFingerprint && effectiveGh.mode !== 'yes') {
    return emit({});
  }

  // Skip already-prompted / already-handled exact Git snapshot
  if (convState.ghLastPromptedFingerprint && snap.fingerprint === convState.ghLastPromptedFingerprint) {
    return emit({});
  }

  // Record this snapshot BEFORE returning `continue` so it can NEVER loop
  if (conversationId) {
    updateConversationGithubFingerprint(conversationId, { prompted: snap.fingerprint });
  }

  const wtScan = scanWorkingTree(repoRoot, { mode: cfg.mode });
  const unpushedScan = scanUnpushed(repoRoot, { mode: cfg.mode });
  const secretBlocked = wtScan.blocked || unpushedScan.blocked;
  const totalSecretFindings = wtScan.totalFindings + unpushedScan.totalFindings;

  const capList = effectiveGh.capabilities.length > 0 ? effectiveGh.capabilities.join(', ') : 'gh-auto-ship';
  const summaryLine = `Repo: ${snap.githubSlug || path.basename(repoRoot)} | Branch: ${snap.branch} | Uncommitted files: ${snap.dirtyCount} | Unpushed commits: ${snap.ahead} | Remote: ${snap.remoteUrl || 'none'} | HoneyTap Secret Scan: ${secretBlocked ? `BLOCKED (${totalSecretFindings} finding(s))` : `CLEAN (${totalSecretFindings} warning(s))`} | Enabled capabilities: [${capList}]`;

  if (effectiveGh.mode === 'auto' || effectiveGh.mode === 'yes') {
    if (effectiveGh.mode === 'yes' && conversationId) {
      consumeOncePermission(conversationId, 'gh-auto-ship', repoRoot);
      if (convState._conversationOnly?.githubMode === 'yes') {
        setConversationGithubMode(conversationId, 'ask', { source: 'stop-hook' });
      }
    }
    appendAuditEvent({
      conversationId,
      event: 'github_stop_auto_triggered',
      decision: 'continue',
      action: effectiveGh.mode,
      target: snap.branch,
      source: 'post-task-github-prompt',
    });

    if (secretBlocked) {
      return emit({
        decision: 'continue',
        reason: `[HoneyTap GitHub Automation — Immutable Secret Floor BLOCKED Auto-Push]\n${summaryLine}\nDo NOT push yet: HoneyTap detected ${totalSecretFindings} secret/sensitive-file finding(s). Run "honeytap scan . --working-tree" and remediate before pushing, then report clearly to the user.`,
      });
    }

    return emit({
      decision: 'continue',
      reason: `[HoneyTap GitHub Automation — Mode: ${effectiveGh.mode.toUpperCase()} (Authorized)]\n${summaryLine}\nProceed automatically with the enabled HoneyTap GitHub Automation workflow (load skill honeytap-github-automation if needed):\n1. Run "honeytap gh review . --json" (65-detector secret scan + diff hygiene + PR feedback/CI check).\n2. Fix any review, lint, or test issues found and re-verify tests pass.\n3. Run "honeytap gh ship . --pull -m '<conventional-commit>'" to commit, sync, and push safely.\n4. If "gh-auto-pr-review" is enabled, open/update PR and watch/auto-fix CI ("honeytap gh ci status"). If "gh-auto-version-release" is enabled, prepare SemVer bump and draft release.\n5. Never force-push, delete repos, or publish non-draft public releases without explicit confirmation.`,
    });
  }

  // Mode: `ask` — prompt user with standardized 1/2/3/4 choices right after task completion
  if (conversationId) {
    setPendingPrompt(conversationId, {
      kind: 'github',
      permissionId: 'gh-auto-ship',
      target: snap.branch,
    });
  }
  appendAuditEvent({
    conversationId,
    event: 'github_stop_permission_prompt',
    decision: 'continue',
    action: 'ask',
    target: snap.branch,
    source: 'post-task-github-prompt',
  });

  const choicesBlock = formatStandardPermissionPrompt('gh-auto-ship', convState, {
    denyLabel: 'No, skip for now (keep changes local)',
  });

  return emit({
    decision: 'continue',
    reason: `[HoneyTap GitHub Automation — Task Completed Permission Prompt (Mode: ASK)]\n${summaryLine}\nYour task modified files in this Git repository. Before finishing, ask the user for permission using ask_question with these EXACT options (Option #1 is always first; Options #2 and #3 start DISABLED by default and activate automatically when selected):\n${choicesBlock}\nOnce the user selects an option:\n- Option 1 ("Yes, allow this time"): run "honeytap gh mode yes" and execute Review -> Fix -> Commit -> Pull -> Push once.\n- Option 2 ("Yes, and always allow for this conversation"): run "honeytap permit enable gh-auto-ship --conversation" and execute now + auto-run for this conversation.\n- Option 3 ("Yes, and always allow"): run "honeytap permit enable gh-auto-ship --permanent" and execute now + auto-run permanently across all conversations.\n- Option 4 ("No, skip for now"): keep changes local without pushing.`,
  });
}

main();
