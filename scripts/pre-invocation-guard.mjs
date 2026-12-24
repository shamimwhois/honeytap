#!/usr/bin/env node
/**
 * HoneyTap Live PreInvocation Multi-Scope Permission & Prompt Secret Shield (v2.3.0)
 *
 * Fires before the AI model runs on every user turn (receives `conversationId`,
 * `lastUserInput`, `workspacePaths`, `cwd`).
 *
 * 1. Records the active `(workspace -> conversationId)` mapping and initial Git baseline
 *    fingerprint so CLI commands attach cleanly and Q&A turns never trigger false prompts.
 * 2. Automatically applies explicit English `honeytap ...` permission directives
 *    (`once`, `conversation`, or `permanent`) and prints the full 12-permission matrix
 *    on `honeytap permissions` / `honeytap permit list`.
 * 3. Scans `lastUserInput` for accidentally pasted live secrets and injects a strictly
 *    redacted warning `systemMessage` so the model NEVER echoes or commits them.
 */

import fs from 'node:fs';
import path from 'node:path';
import { getRepoSnapshot } from '../lib/github-automation.mjs';
import {
  appendAuditEvent,
  consumePendingPrompt,
  formatPermissionMatrixText,
  formatPermissionsSummary,
  grantConversationPermission,
  loadConversationPermissions,
  parseConversationDirectives,
  parseDirectPromptChoice,
  recordActiveConversation,
  revokeConversationPermissions,
  setCatalogPermissions,
  setConversationAutoScrub,
  setConversationGithubMode,
  setConversationMode,
  setConversationStyle,
  updateConversationGithubFingerprint,
} from '../lib/permissions.mjs';
import { isGitRepo, loadProjectConfig, scanText } from '../lib/scanner.mjs';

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

  const conversationId = String(payload.conversationId || '').trim();
  const baseCwd = payload.cwd || payload.workspacePaths?.[0] || process.cwd();
  const repoRoot = findGitRoot(baseCwd) || path.resolve(baseCwd);

  if (conversationId) {
    recordActiveConversation(repoRoot, conversationId);
    if (payload.workspacePaths?.[0] && path.resolve(payload.workspacePaths[0]) !== repoRoot) {
      recordActiveConversation(payload.workspacePaths[0], conversationId);
    }
    if (isGitRepo(repoRoot)) {
      const existingState = loadConversationPermissions(conversationId, repoRoot);
      if (!existingState.ghBaselineFingerprint) {
        const snap = getRepoSnapshot(repoRoot, { includeGh: false });
        if (snap.isGitRepo && snap.fingerprint) {
          updateConversationGithubFingerprint(conversationId, { baseline: snap.fingerprint });
        }
      }
    }
  }

  const cfg = loadProjectConfig(repoRoot);
  const lastUserInput = String(payload.lastUserInput || '');
  const messages = [];

  // 1. Apply explicit English HoneyTap directives OR direct 1/2/3/4 permission replies
  if (cfg.conversationPermission !== false && conversationId && lastUserInput) {
    const ops = parseConversationDirectives(lastUserInput);
    const applied = [];

    // 1A. Handle direct reply to the most recent HoneyTap permission prompt:
    //   "Yes, allow this time" | "Yes, and always allow for this conversation" | "Yes, and always allow" | "No"
    if (ops.length === 0) {
      const directChoice = parseDirectPromptChoice(lastUserInput);
      if (directChoice) {
        const pending = consumePendingPrompt(conversationId);
        if (pending) {
          if (directChoice === 'deny') {
            applied.push(`Denied pending HoneyTap permission "${pending.permissionId || pending.action}" (no permissions enabled).`);
          } else if (pending.kind === 'github') {
            const ghMode = directChoice === 'once' ? 'yes' : 'auto';
            setConversationGithubMode(conversationId, ghMode, {
              scope: directChoice,
              ttlMinutes: 120,
              source: 'pre-invocation-prompt',
            });
            applied.push(
              directChoice === 'once'
                ? 'Approved "Yes, allow this time" (once): proceed with HoneyTap Review -> Fix -> Commit -> Pull -> Push once for this task.'
                : directChoice === 'conversation'
                  ? 'Approved "Yes, and always allow for this conversation": enabled gh-auto-ship for this conversation and proceed now.'
                  : 'Approved "Yes, and always allow" (Permanent): permanently enabled gh-auto-ship across all conversations and proceed now.',
            );
          } else if (pending.kind === 'grant' && pending.action) {
            const ttl = cfg.defaultPermissionTtlMinutes || 60;
            const { grant } = grantConversationPermission(conversationId, pending.action, pending.target || '*', {
              scope: directChoice,
              ttlMinutes: ttl,
              source: 'pre-invocation-prompt',
            });
            applied.push(
              `Approved "${directChoice === 'once' ? 'Yes, allow this time' : directChoice === 'conversation' ? 'Yes, and always allow for this conversation' : 'Yes, and always allow (Permanent)'}": granted ${grant.id} -> ${grant.action}(${grant.target}) under scope="${grant.scope}". Proceed automatically.`,
            );
          } else if (pending.permissionId) {
            const ttl = cfg.defaultPermissionTtlMinutes || 60;
            const res = setCatalogPermissions(conversationId, [pending.permissionId], {
              enabled: true,
              scope: directChoice,
              target: pending.target || '*',
              ttlMinutes: ttl,
              source: 'pre-invocation-prompt',
            });
            applied.push(
              `Approved scope="${res.scope}" for [${res.changedIds.join(', ')}]. Proceed automatically.`,
            );
          }
        }
      }
    }

    for (const op of ops) {
      try {
        if (op.type === 'revoke-all') {
          revokeConversationPermissions(conversationId, {
            includePermanent: Boolean(op.includePermanent),
            workspacePath: repoRoot,
            source: 'pre-invocation',
          });
          applied.push(
            op.includePermanent
              ? 'Reset ALL HoneyTap permissions (both conversation and permanent) back to DISABLED.'
              : 'Locked & cleared conversation-scoped HoneyTap permissions (permanent permissions unchanged; pass --permanent to reset all).',
          );
        } else if (op.type === 'list') {
          applied.push(formatPermissionMatrixText(conversationId, repoRoot));
        } else if (op.type === 'toggle') {
          const ttl = op.ttlMinutes || cfg.defaultPermissionTtlMinutes || 60;
          const res = setCatalogPermissions(conversationId, op.ids, {
            enabled: op.enabled,
            scope: op.scope,
            target: op.target,
            ttlMinutes: ttl,
            source: 'pre-invocation',
          });
          applied.push(
            `${op.enabled ? 'Enabled' : 'Disabled'} [${res.changedIds.join(', ')}] under scope="${res.scope}"${res.scope === 'permanent' ? ' (persisted across all conversations)' : res.scope === 'once' ? ' (single-use)' : ` (${ttl}m)`}.`,
          );
        } else if (op.type === 'mode') {
          const ttl = op.ttlMinutes || cfg.defaultPermissionTtlMinutes || 60;
          setConversationMode(conversationId, op.mode, { scope: op.scope, ttlMinutes: ttl, source: 'pre-invocation' });
          applied.push(`Set HoneyTap mode="${op.mode}" (scope=${op.scope}).`);
        } else if (op.type === 'style') {
          const ttl = op.ttlMinutes || cfg.defaultPermissionTtlMinutes || 60;
          setConversationStyle(conversationId, op.style, { scope: op.scope, ttlMinutes: ttl, source: 'pre-invocation' });
          applied.push(`Set HoneyTap redaction style="${op.style}" (scope=${op.scope}).`);
        } else if (op.type === 'auto-scrub') {
          const ttl = op.ttlMinutes || cfg.defaultPermissionTtlMinutes || 60;
          setConversationAutoScrub(conversationId, op.enabled, {
            style: op.style,
            scope: op.scope,
            ttlMinutes: ttl,
            source: 'pre-invocation',
          });
          applied.push(
            `Set HoneyTap autoScrubOnWrite=${op.enabled ? 'on' : 'off'}${op.style ? ` (style=${op.style})` : ''} (scope=${op.scope}).`,
          );
        } else if (op.type === 'github-mode') {
          const ttl = op.ttlMinutes || 120;
          setConversationGithubMode(conversationId, op.githubMode, {
            scope: op.scope,
            ttlMinutes: ttl,
            source: 'pre-invocation',
          });
          applied.push(`Set HoneyTap GitHub Automation mode="${op.githubMode}" (scope=${op.scope}).`);
        } else if (op.type === 'grant') {
          const ttl = op.ttlMinutes || cfg.defaultPermissionTtlMinutes || 60;
          const { grant } = grantConversationPermission(conversationId, op.action, op.target, {
            scope: op.scope,
            ttlMinutes: ttl,
            source: 'pre-invocation',
          });
          applied.push(`Granted ${grant.id}: ${grant.action}(${grant.target}) under scope="${grant.scope}".`);
        }
      } catch (err) {
        applied.push(`Could not apply HoneyTap directive: ${err.message}`);
      }
    }

    if (applied.length > 0) {
      const currentState = loadConversationPermissions(conversationId, repoRoot);
      messages.push(
        `[HoneyTap Permissions Updated]\n${applied.map((a) => `- ${a}`).join('\n')}\nActive summary: ${formatPermissionsSummary(currentState, conversationId, repoRoot)}\n(Immutable zero-leak floor remains enforced on git push / git add -f / network exfiltration.)`,
      );
    }
  }

  // 2. Prompt Secret Leak Shield: warn if the user accidentally pasted a high-confidence live secret in chat
  if (cfg.promptSecretGuard !== false && lastUserInput) {
    const findings = scanText(lastUserInput, '<user-prompt>', {
      mode: 'balanced',
      ignoreRules: cfg.ignoreRules,
    }).filter((f) => f.confidence === 'high');

    if (findings.length > 0) {
      for (const f of findings.slice(0, 3)) {
        appendAuditEvent({
          conversationId,
          event: 'prompt_secret_detected',
          decision: 'warn',
          ruleId: f.ruleId,
          target: '<user-prompt>',
          source: 'pre-invocation',
        });
      }
      const list = findings
        .slice(0, 4)
        .map((f) => `- [${f.ruleId}] ${f.name} (${f.maskedMatch})`)
        .join('\n');
      messages.push(
        `[HoneyTap Prompt Secret Shield] Live credential(s) detected in the user's chat message:\n${list}\nMANDATORY: NEVER echo, repeat, log, or write raw secret values into tracked files or commits. Advise the user to move them to gitignored .env or a secret vault and rotate any exposed key immediately.`,
      );
    }
  }

  if (messages.length === 0) {
    return emit({});
  }

  return emit({
    injectSteps: messages.map((msg) => ({
      systemMessage: {
        systemMessage: msg,
      },
    })),
    terminationBehavior: '',
  });
}

main();
