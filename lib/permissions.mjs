/**
 * HoneyTap Multi-Scope Permission Catalog & Audit Trail Engine (v2.3.0)
 *
 * Supports three explicit permission scopes so users stay in complete control:
 * - `once`         : Single-use grant — automatically consumed after 1 matching action.
 * - `conversation` : Conversation Auto — active only for the current `conversationId` with TTL.
 * - `permanent`    : Permanent grant — persisted across ALL conversations until explicitly disabled.
 *
 * Design invariants:
 * - All 12 selectable permission capabilities start DISABLED by default (`opt-in`).
 * - State lives strictly OUTSIDE Git repositories (`HONEYTAP_STATE_DIR`, `PLUGIN_DATA`,
 *   or `~/.honeytap/state`) with owner-only `0o700` / `0o600` permissions.
 * - Conversation IDs are SHA-256 hashed before forming filenames (zero path traversal).
 * - Immutable Security Floor: no permission scope ever silently allows pushing live secrets
 *   to GitHub, force-adding `.env`, bypassing Git hooks via `-c`, or network exfiltration.
 * - Zero-Secret Audit Log: `audit.jsonl` never writes raw secret values.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_TTL_MINUTES = 60;
export const MAX_TTL_MINUTES = 24 * 60;
const STALE_STATE_MS = 24 * 60 * 60 * 1000;
const ACTIVE_MAP_TTL_MS = 4 * 60 * 60 * 1000;

export const VALID_SCOPES = new Set(['once', 'conversation', 'permanent']);

export const VALID_PERMISSION_MODES = new Set([
  'balanced',
  'strict',
  'advisory',
  'interactive',
  'auto-scrub',
]);

export const VALID_GITHUB_MODES = new Set(['ask', 'yes', 'auto', 'no', 'off']);

export const VALID_GRANT_ACTIONS = new Set([
  'read-redacted',
  'read-keys',
  'read-raw',
  'write',
  'edit',
  'rule',
  'path',
  'shell-read',
]);

/**
 * Complete catalog of 12 selectable HoneyTap permissions.
 * Every capability defaults to `disabled` so users see the full list and explicitly
 * select whichever permissions they want (`once`, `conversation`, or `permanent`).
 */
export const PERMISSION_CATALOG = [
  // --- Category: Secret Read & Inspection ---
  {
    id: 'env-read-redacted',
    category: 'read',
    label: 'Read Sensitive Files (Redacted)',
    description: 'Allow AI tools to read .env and sensitive files with all secret values automatically starred/hashed while keeping safe keys visible.',
    risk: 'low',
    defaultEnabled: false,
  },
  {
    id: 'env-read-keys',
    category: 'read',
    label: 'Read .env Variable Names Only',
    description: 'Allow AI tools to inspect only variable names in .env files with every non-empty value masked.',
    risk: 'low',
    defaultEnabled: false,
  },
  {
    id: 'env-read-raw',
    category: 'read',
    label: 'Read Sensitive Files Raw',
    description: 'Allow unredacted AI reads on sensitive files (.env, credentials, license files). Use sparingly.',
    risk: 'high',
    defaultEnabled: false,
  },
  {
    id: 'shell-read-sensitive',
    category: 'read',
    label: 'Shell Read Sensitive Files',
    description: 'Allow shell read commands (cat, Get-Content, grep) targeting sensitive files.',
    risk: 'high',
    defaultEnabled: false,
  },

  // --- Category: Write, Scrub & Enforcement ---
  {
    id: 'auto-scrub-write',
    category: 'write',
    label: 'Auto-Scrub Secrets on Write/Edit',
    description: 'Automatically star or SHA-256 hash detected secrets inside write_file/edit_file payloads via PreToolUse overwrite.',
    risk: 'low',
    defaultEnabled: false,
  },
  {
    id: 'write-unignored-sensitive',
    category: 'write',
    label: 'Write Unignored Sensitive Files',
    description: 'Allow creating or editing local sensitive files before .gitignore is hardened (tracked files remain blocked).',
    risk: 'medium',
    defaultEnabled: false,
  },
  {
    id: 'interactive-prompts',
    category: 'write',
    label: 'Interactive Approval Prompts (force_ask)',
    description: 'Ask interactively in chat instead of hard-denying recoverable secret read/write actions.',
    risk: 'low',
    defaultEnabled: false,
  },
  {
    id: 'hash-style-redaction',
    category: 'write',
    label: 'SHA-256 Hash Redaction Style',
    description: 'Use deterministic one-way ht_sha256:<24-hex> fingerprints instead of **************** stars during live redaction and auto-scrub.',
    risk: 'low',
    defaultEnabled: false,
  },

  // --- Category: GitHub Automation ---
  {
    id: 'gh-post-task-prompt',
    category: 'github',
    label: 'Post-Task GitHub Permission Prompt',
    description: 'After completing a task that modifies a Git repo, ask permission to review, commit, and push to GitHub.',
    risk: 'low',
    defaultEnabled: false,
  },
  {
    id: 'gh-auto-ship',
    category: 'github',
    label: 'Auto Review, Commit, Pull & Push',
    description: 'Automatically run HoneyTap secret scan, review, fix, conventional commit, pull/rebase, and push after completed tasks.',
    risk: 'medium',
    defaultEnabled: false,
  },
  {
    id: 'gh-auto-pr-review',
    category: 'github',
    label: 'Auto PR, Review-Fix & CI Watch Loop',
    description: 'Automatically open/update Pull Requests, resolve review comments, watch GitHub Actions CI, and auto-fix failing checks.',
    risk: 'medium',
    defaultEnabled: false,
  },
  {
    id: 'gh-auto-version-release',
    category: 'github',
    label: 'Auto SemVer Bump, Changelog & Draft Release',
    description: 'Automatically bump semantic versions across manifests, update CHANGELOG.md, create annotated tags, and draft GitHub Releases.',
    risk: 'medium',
    defaultEnabled: false,
  },
];

export const PERMISSION_BY_ID = new Map(PERMISSION_CATALOG.map((p) => [p.id, p]));

function hashId(raw) {
  return crypto.createHash('sha256').update(String(raw || 'default'), 'utf8').digest('hex').slice(0, 32);
}

/**
 * Resolve secure out-of-repo state directory for HoneyTap permissions & audit log.
 */
export function resolveStateDir() {
  const base =
    process.env.HONEYTAP_STATE_DIR ||
    process.env.PLUGIN_DATA ||
    path.join(os.homedir(), '.honeytap', 'state');
  const resolved = path.resolve(base);
  if (!fs.existsSync(resolved)) {
    fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  }
  return resolved;
}

function resolvePermissionsDir() {
  const dir = path.join(resolveStateDir(), 'conversations');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return dir;
}

function permanentFilePath() {
  return path.join(resolveStateDir(), 'permanent-permissions.json');
}

function writeOwnerOnlyJson(filePath, data) {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const serialized = `${JSON.stringify(data, null, 2)}\n`;
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.renameSync(tmpPath, filePath);
  } catch {
    fs.writeFileSync(filePath, serialized, { encoding: 'utf8', mode: 0o600 });
    fs.rmSync(tmpPath, { force: true });
  }
}

function normalizeWorkspaceKey(workspacePath) {
  if (!workspacePath) return 'global';
  const norm = path.resolve(String(workspacePath)).replace(/\\/g, '/').toLowerCase();
  return hashId(norm);
}

function normalizeTargetPath(rawTarget) {
  if (!rawTarget) return '*';
  return String(rawTarget)
    .trim()
    .replace(/^['"`]|['"`]$/g, '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '');
}

export function normalizeScope(rawScope, fallback = 'conversation') {
  if (!rawScope) return fallback;
  const s = String(rawScope).toLowerCase().trim();
  if (s === 'perm' || s === 'permanent' || s === 'forever' || s === 'global') return 'permanent';
  if (s === 'conv' || s === 'conversation' || s === 'auto-conversation' || s === 'session') return 'conversation';
  if (s === 'once' || s === 'one-time' || s === 'single') return 'once';
  throw new Error(`Invalid permission scope "${rawScope}". Valid: once, conversation, permanent.`);
}

export function parseTtlMinutes(raw, fallback = DEFAULT_TTL_MINUTES) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const s = String(raw).trim().toLowerCase();
  if (s === 'session' || s === 'conversation') return 120;
  const m = s.match(/^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)?$/);
  if (!m) return fallback;
  const num = Number(m[1]);
  const unit = m[2] || 'm';
  const mins = unit.startsWith('h') ? num * 60 : num;
  return Math.max(1, Math.min(MAX_TTL_MINUTES, mins));
}

export function recordActiveConversation(workspacePath, conversationId) {
  if (!conversationId || !workspacePath) return;
  const mapPath = path.join(resolveStateDir(), 'active-conversations.json');
  let map = {};
  if (fs.existsSync(mapPath)) {
    try {
      map = JSON.parse(fs.readFileSync(mapPath, 'utf8')) || {};
    } catch {
      map = {};
    }
  }
  const now = Date.now();
  for (const [k, v] of Object.entries(map)) {
    if (!v || typeof v.updatedAt !== 'number' || now - v.updatedAt > ACTIVE_MAP_TTL_MS) {
      delete map[k];
    }
  }
  map[normalizeWorkspaceKey(workspacePath)] = {
    conversationId: String(conversationId),
    updatedAt: now,
  };
  try {
    writeOwnerOnlyJson(mapPath, map);
  } catch {
    // Best-effort tracking
  }
}

export function resolveActiveConversationId(workspacePath, explicitConversationId) {
  if (explicitConversationId && String(explicitConversationId).trim()) {
    return String(explicitConversationId).trim();
  }
  if (process.env.HONEYTAP_CONVERSATION_ID) {
    return process.env.HONEYTAP_CONVERSATION_ID.trim();
  }
  const mapPath = path.join(resolveStateDir(), 'active-conversations.json');
  if (workspacePath && fs.existsSync(mapPath)) {
    try {
      const map = JSON.parse(fs.readFileSync(mapPath, 'utf8')) || {};
      const entry = map[normalizeWorkspaceKey(workspacePath)];
      if (entry && typeof entry.conversationId === 'string' && Date.now() - entry.updatedAt <= ACTIVE_MAP_TTL_MS) {
        return entry.conversationId;
      }
    } catch {
      // Ignore malformed map
    }
  }
  return `workspace:${normalizeWorkspaceKey(workspacePath || process.cwd())}`;
}

function permissionFilePath(conversationId) {
  return path.join(resolvePermissionsDir(), `${hashId(conversationId)}.json`);
}

export const STANDARD_PERMISSION_CHOICES = [
  {
    number: 1,
    scope: 'once',
    label: 'Yes, allow this time',
    defaultState: 'active-default',
    description: 'Single-use approval — executes once and automatically reverts.',
  },
  {
    number: 2,
    scope: 'conversation',
    label: 'Yes, and always allow for this conversation',
    defaultState: 'disabled',
    description: 'Conversation Auto — starts DISABLED by default; selectable anytime to auto-allow for this conversation.',
  },
  {
    number: 3,
    scope: 'permanent',
    label: 'Yes, and always allow',
    defaultState: 'disabled',
    description: 'Permanent Auto — starts DISABLED by default; selectable anytime to auto-allow across all conversations.',
  },
  {
    number: 4,
    scope: 'deny',
    label: 'No, deny / skip',
    defaultState: 'available',
    description: 'Decline without enabling any permission.',
  },
];

function createEmptyConversationState(conversationId) {
  const now = Date.now();
  return {
    version: 3,
    conversationHash: hashId(conversationId),
    mode: null,
    modeExpiresAt: null,
    sanitizeStyle: null,
    styleExpiresAt: null,
    autoScrubOnWrite: null,
    autoScrubExpiresAt: null,
    githubMode: null,
    githubModeExpiresAt: null,
    ghBaselineFingerprint: null,
    ghLastPromptedFingerprint: null,
    /** @type {{ permissionId: string, action?: string, target?: string, kind: 'catalog' | 'grant' | 'github', createdAt: number } | null} */
    pendingPrompt: null,
    /** @type {Record<string, { enabled: boolean, scope: 'once' | 'conversation', target: string, grantedAt: number, expiresAt: number | null, source: string }>} */
    toggles: {},
    grants: [],
    createdAt: now,
    updatedAt: now,
  };
}

function createEmptyPermanentState() {
  const now = Date.now();
  return {
    version: 3,
    mode: null,
    sanitizeStyle: null,
    autoScrubOnWrite: null,
    githubMode: null,
    /** @type {Record<string, { enabled: boolean, scope: 'permanent', target: string, grantedAt: number, expiresAt: null, source: string }>} */
    toggles: {},
    grants: [],
    createdAt: now,
    updatedAt: now,
  };
}

/**
 * Load user-level permanent permissions (`permanent-permissions.json`).
 */
export function loadPermanentPermissions() {
  const fp = permanentFilePath();
  if (!fs.existsSync(fp)) return createEmptyPermanentState();
  try {
    const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
    return {
      ...createEmptyPermanentState(),
      ...parsed,
      toggles: parsed?.toggles && typeof parsed.toggles === 'object' ? parsed.toggles : {},
      grants: Array.isArray(parsed?.grants) ? parsed.grants : [],
    };
  } catch {
    return createEmptyPermanentState();
  }
}

function savePermanentPermissions(state) {
  state.updatedAt = Date.now();
  writeOwnerOnlyJson(permanentFilePath(), state);
  return state;
}

function pruneExpired(state, now = Date.now()) {
  let dirty = false;
  if (state.mode && state.modeExpiresAt && now > state.modeExpiresAt) {
    state.mode = null;
    state.modeExpiresAt = null;
    dirty = true;
  }
  if (state.sanitizeStyle && state.styleExpiresAt && now > state.styleExpiresAt) {
    state.sanitizeStyle = null;
    state.styleExpiresAt = null;
    dirty = true;
  }
  if (typeof state.autoScrubOnWrite === 'boolean' && state.autoScrubExpiresAt && now > state.autoScrubExpiresAt) {
    state.autoScrubOnWrite = null;
    state.autoScrubExpiresAt = null;
    dirty = true;
  }
  if (state.githubMode && state.githubModeExpiresAt && now > state.githubModeExpiresAt) {
    state.githubMode = null;
    state.githubModeExpiresAt = null;
    dirty = true;
  }
  if (state.toggles && typeof state.toggles === 'object') {
    for (const [k, v] of Object.entries(state.toggles)) {
      if (!v || (typeof v.expiresAt === 'number' && now > v.expiresAt)) {
        delete state.toggles[k];
        dirty = true;
      }
    }
  } else {
    state.toggles = {};
  }
  const before = Array.isArray(state.grants) ? state.grants.length : 0;
  state.grants = (Array.isArray(state.grants) ? state.grants : []).filter(
    (g) => g && (g.expiresAt === null || (typeof g.expiresAt === 'number' && g.expiresAt > now)),
  );
  if (state.grants.length !== before) dirty = true;
  return dirty;
}

function loadRawConversationOnly(conversationId) {
  if (!conversationId) return createEmptyConversationState('none');
  const fp = permissionFilePath(conversationId);
  if (!fs.existsSync(fp)) return createEmptyConversationState(conversationId);
  try {
    const parsed = JSON.parse(fs.readFileSync(fp, 'utf8'));
    const state = {
      ...createEmptyConversationState(conversationId),
      ...parsed,
      toggles: parsed?.toggles && typeof parsed.toggles === 'object' ? parsed.toggles : {},
      grants: Array.isArray(parsed?.grants) ? parsed.grants : [],
    };
    if (pruneExpired(state, Date.now())) {
      try {
        writeOwnerOnlyJson(fp, state);
      } catch {
        // Best-effort cleanup
      }
    }
    return state;
  } catch {
    return createEmptyConversationState(conversationId);
  }
}

/**
 * Load effective merged permissions for a conversation:
 * Precedence (highest to lowest):
 *   1. Explicit current `conversationId` overrides (`once` / `conversation`)
 *   2. Workspace CLI fallback session (`workspace:<hash>`) if any
 *   3. Permanent user-level permissions (`permanent-permissions.json`)
 *
 * Notice: if a conversation explicitly disables a toggle (`enabled: false`), it overrides
 * a permanent `enabled: true` toggle for that conversation cleanly.
 */
export function loadConversationPermissions(conversationId, workspacePath = null) {
  const permanent = loadPermanentPermissions();
  const primary = loadRawConversationOnly(conversationId);
  const wsCid = workspacePath ? `workspace:${normalizeWorkspaceKey(workspacePath)}` : null;
  const fallback = wsCid && wsCid !== conversationId ? loadRawConversationOnly(wsCid) : null;

  const mergedToggles = {};
  for (const [k, v] of Object.entries(permanent.toggles || {})) {
    if (v?.enabled) mergedToggles[k] = { ...v, scope: 'permanent' };
  }
  if (fallback) {
    for (const [k, v] of Object.entries(fallback.toggles || {})) {
      if (v) mergedToggles[k] = { ...v };
    }
  }
  for (const [k, v] of Object.entries(primary.toggles || {})) {
    if (v) mergedToggles[k] = { ...v };
  }

  const pickVal = (field) => {
    if (primary[field] !== null && primary[field] !== undefined) return primary[field];
    if (fallback && fallback[field] !== null && fallback[field] !== undefined) return fallback[field];
    if (permanent[field] !== null && permanent[field] !== undefined) return permanent[field];
    return null;
  };

  const pickExpiry = (field, expField) => {
    if (primary[field] !== null && primary[field] !== undefined) return primary[expField] ?? null;
    if (fallback && fallback[field] !== null && fallback[field] !== undefined) return fallback[expField] ?? null;
    return null;
  };

  const mergedGrants = [
    ...(permanent.grants || []).map((g) => ({ ...g, scope: 'permanent' })),
    ...(fallback ? fallback.grants || [] : []),
    ...(primary.grants || []),
  ];

  return {
    ...primary,
    mode: pickVal('mode'),
    modeExpiresAt: pickExpiry('mode', 'modeExpiresAt'),
    sanitizeStyle: pickVal('sanitizeStyle'),
    styleExpiresAt: pickExpiry('sanitizeStyle', 'styleExpiresAt'),
    autoScrubOnWrite: pickVal('autoScrubOnWrite'),
    autoScrubExpiresAt: pickExpiry('autoScrubOnWrite', 'autoScrubExpiresAt'),
    githubMode: pickVal('githubMode'),
    githubModeExpiresAt: pickExpiry('githubMode', 'githubModeExpiresAt'),
    toggles: mergedToggles,
    grants: mergedGrants,
    _permanent: permanent,
    _conversationOnly: primary,
  };
}

function saveConversationPermissions(conversationId, state) {
  const clean = {
    version: 3,
    conversationHash: state.conversationHash || hashId(conversationId),
    mode: state.mode ?? null,
    modeExpiresAt: state.modeExpiresAt ?? null,
    sanitizeStyle: state.sanitizeStyle ?? null,
    styleExpiresAt: state.styleExpiresAt ?? null,
    autoScrubOnWrite: typeof state.autoScrubOnWrite === 'boolean' ? state.autoScrubOnWrite : null,
    autoScrubExpiresAt: state.autoScrubExpiresAt ?? null,
    githubMode: state.githubMode ?? null,
    githubModeExpiresAt: state.githubModeExpiresAt ?? null,
    ghBaselineFingerprint: state.ghBaselineFingerprint ?? null,
    ghLastPromptedFingerprint: state.ghLastPromptedFingerprint ?? null,
    pendingPrompt: state.pendingPrompt ?? null,
    toggles: state.toggles || {},
    grants: state.grants || [],
    createdAt: state.createdAt || Date.now(),
    updatedAt: Date.now(),
  };
  writeOwnerOnlyJson(permissionFilePath(conversationId), clean);
  gcStalePermissionFiles();
  return clean;
}

function gcStalePermissionFiles() {
  try {
    const dir = resolvePermissionsDir();
    const now = Date.now();
    for (const entry of fs.readdirSync(dir)) {
      if (!entry.endsWith('.json')) continue;
      const full = path.join(dir, entry);
      const st = fs.statSync(full);
      if (now - st.mtimeMs > STALE_STATE_MS) {
        fs.rmSync(full, { force: true });
      }
    }
  } catch {
    // Non-critical housekeeping
  }
}

/**
 * Append a strictly redacted security event to HoneyTap's local audit log.
 * Never writes raw secret values.
 */
export function appendAuditEvent(event) {
  try {
    const logPath = path.join(resolveStateDir(), 'audit.jsonl');
    const safeEntry = {
      ts: new Date().toISOString(),
      conversationHash: event.conversationId ? hashId(event.conversationId) : 'none',
      event: String(event.event || 'unknown'),
      decision: event.decision ? String(event.decision) : undefined,
      action: event.action ? String(event.action) : undefined,
      scope: event.scope ? String(event.scope) : undefined,
      target: event.target ? String(event.target).slice(0, 200) : undefined,
      ruleId: event.ruleId ? String(event.ruleId) : undefined,
      source: event.source ? String(event.source) : 'hook',
    };
    fs.appendFileSync(logPath, `${JSON.stringify(safeEntry)}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Never crash hooks on audit log write failure
  }
}

export function readAuditLog({ limit = 25, conversationId = null } = {}) {
  const logPath = path.join(resolveStateDir(), 'audit.jsonl');
  if (!fs.existsSync(logPath)) return [];
  const raw = fs.readFileSync(logPath, 'utf8').trim();
  if (!raw) return [];
  const filterHash = conversationId ? hashId(conversationId) : null;
  const rows = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      if (filterHash && parsed.conversationHash !== filterHash) continue;
      rows.push(parsed);
    } catch {
      // Skip malformed line
    }
  }
  return rows.slice(-Math.max(1, Number(limit) || 25));
}

export function clearAuditLog() {
  const logPath = path.join(resolveStateDir(), 'audit.jsonl');
  if (fs.existsSync(logPath)) {
    fs.rmSync(logPath, { force: true });
    return true;
  }
  return false;
}

/**
 * Return the full 12-item permission matrix with live enabled/disabled status and scope.
 * Every capability starts `disabled` until the user explicitly enables it.
 */
export function getPermissionMatrix(conversationId, workspacePath = null) {
  const merged = loadConversationPermissions(conversationId, workspacePath);
  const now = Date.now();

  return PERMISSION_CATALOG.map((item) => {
    const toggle = merged.toggles?.[item.id];
    const isActive = Boolean(toggle?.enabled && (toggle.expiresAt === null || toggle.expiresAt > now));
    return {
      id: item.id,
      category: item.category,
      label: item.label,
      description: item.description,
      risk: item.risk,
      enabled: isActive,
      status: isActive ? 'enabled' : 'disabled',
      scope: isActive ? toggle.scope : 'none',
      target: isActive ? toggle.target || '*' : null,
      expiresAt: isActive ? toggle.expiresAt : null,
      remainingMinutes:
        isActive && typeof toggle.expiresAt === 'number'
          ? Math.max(1, Math.round((toggle.expiresAt - now) / 60000))
          : null,
    };
  });
}

/**
 * Check if a catalog permission capability is currently active (optionally matching a target path).
 */
export function isPermissionEnabled(mergedState, permissionId, targetPath = null) {
  if (!mergedState || !mergedState.toggles) return false;
  const entry = mergedState.toggles[permissionId];
  if (!entry || !entry.enabled) return false;
  if (typeof entry.expiresAt === 'number' && Date.now() > entry.expiresAt) return false;
  if (targetPath && entry.target && entry.target !== '*') {
    return targetMatchesGrant(entry.target, targetPath);
  }
  return true;
}

/**
 * Consume a `once` (single-use) permission toggle after it has been executed.
 */
export function consumeOncePermission(conversationId, permissionId, workspacePath = null) {
  const targets = [conversationId];
  if (workspacePath) {
    const wsCid = `workspace:${normalizeWorkspaceKey(workspacePath)}`;
    if (wsCid !== conversationId) targets.push(wsCid);
  }
  let consumed = false;
  for (const cid of targets) {
    if (!cid) continue;
    const raw = loadRawConversationOnly(cid);
    const entry = raw.toggles?.[permissionId];
    if (entry && entry.scope === 'once') {
      delete raw.toggles[permissionId];
      saveConversationPermissions(cid, raw);
      consumed = true;
    }
  }
  if (consumed) {
    appendAuditEvent({
      conversationId,
      event: 'permission_once_consumed',
      action: permissionId,
      scope: 'once',
    });
  }
  return consumed;
}

/**
 * Enable one or more catalog permissions under scope `once`, `conversation`, or `permanent`.
 * Pass `ids = ['all']` or `['github']` / `['read']` / `['write']` to batch-select by category.
 */
export function setCatalogPermissions(
  conversationId,
  ids,
  { enabled = true, scope = 'conversation', target = '*', ttlMinutes = DEFAULT_TTL_MINUTES, source = 'cli' } = {},
) {
  const normScope = normalizeScope(scope, 'conversation');
  const normTarget = normalizeTargetPath(target || '*');
  const expanded = [];

  for (const rawId of Array.isArray(ids) ? ids : [ids]) {
    const token = String(rawId || '').toLowerCase().trim();
    if (!token) continue;
    if (token === 'all' || token === '*') {
      for (const item of PERMISSION_CATALOG) expanded.push(item.id);
    } else if (token === 'read' || token === 'write' || token === 'github') {
      for (const item of PERMISSION_CATALOG) {
        if (item.category === token) expanded.push(item.id);
      }
    } else if (PERMISSION_BY_ID.has(token)) {
      expanded.push(token);
    } else {
      throw new Error(
        `Unknown permission "${rawId}". Valid IDs: ${PERMISSION_CATALOG.map((p) => p.id).join(', ')} (or categories: read, write, github, all).`,
      );
    }
  }

  const uniqueIds = [...new Set(expanded)];
  if (uniqueIds.length === 0) {
    throw new Error('Specify at least one permission ID to enable or disable.');
  }

  const now = Date.now();

  if (normScope === 'permanent') {
    const perm = loadPermanentPermissions();
    for (const id of uniqueIds) {
      if (enabled) {
        perm.toggles[id] = {
          enabled: true,
          scope: 'permanent',
          target: normTarget,
          grantedAt: now,
          expiresAt: null,
          source,
        };
      } else {
        delete perm.toggles[id];
      }
    }
    savePermanentPermissions(perm);
    // Also clear any conversation-level shadow override when explicitly changing permanent state
    if (conversationId) {
      const conv = loadRawConversationOnly(conversationId);
      let convDirty = false;
      for (const id of uniqueIds) {
        if (conv.toggles[id]) {
          delete conv.toggles[id];
          convDirty = true;
        }
      }
      if (convDirty) saveConversationPermissions(conversationId, conv);
    }
  } else {
    const conv = loadRawConversationOnly(conversationId);
    const ttl = parseTtlMinutes(ttlMinutes, DEFAULT_TTL_MINUTES);
    const expiresAt = now + ttl * 60 * 1000;
    const perm = loadPermanentPermissions();

    for (const id of uniqueIds) {
      if (enabled) {
        conv.toggles[id] = {
          enabled: true,
          scope: normScope,
          target: normTarget,
          grantedAt: now,
          expiresAt,
          source,
        };
      } else if (perm.toggles?.[id]?.enabled) {
        // Explicit conversation-level disable shadows a permanent grant for this conversation only
        conv.toggles[id] = {
          enabled: false,
          scope: 'conversation',
          target: normTarget,
          grantedAt: now,
          expiresAt,
          source,
        };
      } else {
        delete conv.toggles[id];
      }
    }
    saveConversationPermissions(conversationId, conv);
  }

  appendAuditEvent({
    conversationId,
    event: enabled ? 'permission_toggle_enabled' : 'permission_toggle_disabled',
    action: uniqueIds.join(','),
    scope: normScope,
    target: normTarget,
    source,
  });

  return {
    changedIds: uniqueIds,
    enabled,
    scope: normScope,
    target: normTarget,
    matrix: getPermissionMatrix(conversationId),
  };
}

export function setConversationMode(
  conversationId,
  mode,
  { scope = 'conversation', ttlMinutes = DEFAULT_TTL_MINUTES, source = 'cli' } = {},
) {
  const normalized = String(mode || '').toLowerCase().trim();
  if (!VALID_PERMISSION_MODES.has(normalized)) {
    throw new Error(`Invalid mode "${mode}". Valid: ${[...VALID_PERMISSION_MODES].join(', ')}`);
  }
  const normScope = normalizeScope(scope, 'conversation');

  if (normScope === 'permanent') {
    const perm = loadPermanentPermissions();
    perm.mode = normalized;
    if (normalized === 'auto-scrub') {
      perm.autoScrubOnWrite = true;
      perm.toggles['auto-scrub-write'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: Date.now(), expiresAt: null, source };
    } else if (normalized === 'interactive') {
      perm.toggles['interactive-prompts'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: Date.now(), expiresAt: null, source };
    }
    savePermanentPermissions(perm);
    appendAuditEvent({ conversationId, event: 'permission_mode_set', action: normalized, scope: 'permanent', source });
    return loadConversationPermissions(conversationId);
  }

  const state = loadRawConversationOnly(conversationId);
  const ttl = parseTtlMinutes(ttlMinutes, DEFAULT_TTL_MINUTES);
  const exp = Date.now() + ttl * 60 * 1000;
  state.mode = normalized;
  state.modeExpiresAt = exp;
  if (normalized === 'auto-scrub') {
    state.autoScrubOnWrite = true;
    state.autoScrubExpiresAt = exp;
    state.toggles['auto-scrub-write'] = { enabled: true, scope: normScope, target: '*', grantedAt: Date.now(), expiresAt: exp, source };
  } else if (normalized === 'interactive') {
    state.toggles['interactive-prompts'] = { enabled: true, scope: normScope, target: '*', grantedAt: Date.now(), expiresAt: exp, source };
  }
  saveConversationPermissions(conversationId, state);
  appendAuditEvent({ conversationId, event: 'permission_mode_set', action: normalized, scope: normScope, source });
  return loadConversationPermissions(conversationId);
}

export function setConversationStyle(
  conversationId,
  style,
  { scope = 'conversation', ttlMinutes = DEFAULT_TTL_MINUTES, source = 'cli' } = {},
) {
  const normalized = String(style || '').toLowerCase().trim();
  if (normalized !== 'star' && normalized !== 'hash') {
    throw new Error(`Invalid style "${style}". Expected "star" or "hash".`);
  }
  const normScope = normalizeScope(scope, 'conversation');

  if (normScope === 'permanent') {
    const perm = loadPermanentPermissions();
    perm.sanitizeStyle = normalized;
    if (normalized === 'hash') {
      perm.toggles['hash-style-redaction'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: Date.now(), expiresAt: null, source };
    } else {
      delete perm.toggles['hash-style-redaction'];
    }
    savePermanentPermissions(perm);
    appendAuditEvent({ conversationId, event: 'permission_style_set', action: normalized, scope: 'permanent', source });
    return loadConversationPermissions(conversationId);
  }

  const state = loadRawConversationOnly(conversationId);
  const ttl = parseTtlMinutes(ttlMinutes, DEFAULT_TTL_MINUTES);
  const exp = Date.now() + ttl * 60 * 1000;
  state.sanitizeStyle = normalized;
  state.styleExpiresAt = exp;
  if (normalized === 'hash') {
    state.toggles['hash-style-redaction'] = { enabled: true, scope: normScope, target: '*', grantedAt: Date.now(), expiresAt: exp, source };
  } else {
    delete state.toggles['hash-style-redaction'];
  }
  saveConversationPermissions(conversationId, state);
  appendAuditEvent({ conversationId, event: 'permission_style_set', action: normalized, scope: normScope, source });
  return loadConversationPermissions(conversationId);
}

export function setConversationAutoScrub(
  conversationId,
  enabled,
  { style = null, scope = 'conversation', ttlMinutes = DEFAULT_TTL_MINUTES, source = 'cli' } = {},
) {
  const normScope = normalizeScope(scope, 'conversation');
  const now = Date.now();

  if (normScope === 'permanent') {
    const perm = loadPermanentPermissions();
    perm.autoScrubOnWrite = Boolean(enabled);
    if (enabled) {
      perm.toggles['auto-scrub-write'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: now, expiresAt: null, source };
    } else {
      delete perm.toggles['auto-scrub-write'];
    }
    if (style === 'star' || style === 'hash') {
      perm.sanitizeStyle = style;
      if (style === 'hash') {
        perm.toggles['hash-style-redaction'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: now, expiresAt: null, source };
      } else {
        delete perm.toggles['hash-style-redaction'];
      }
    }
    savePermanentPermissions(perm);
    appendAuditEvent({ conversationId, event: 'permission_autoscrub_set', action: enabled ? `on:${perm.sanitizeStyle || 'star'}` : 'off', scope: 'permanent', source });
    return loadConversationPermissions(conversationId);
  }

  const state = loadRawConversationOnly(conversationId);
  const ttl = parseTtlMinutes(ttlMinutes, DEFAULT_TTL_MINUTES);
  const exp = now + ttl * 60 * 1000;
  state.autoScrubOnWrite = Boolean(enabled);
  state.autoScrubExpiresAt = exp;
  if (enabled) {
    state.toggles['auto-scrub-write'] = { enabled: true, scope: normScope, target: '*', grantedAt: now, expiresAt: exp, source };
  } else {
    delete state.toggles['auto-scrub-write'];
  }
  if (style === 'star' || style === 'hash') {
    state.sanitizeStyle = style;
    state.styleExpiresAt = exp;
    if (style === 'hash') {
      state.toggles['hash-style-redaction'] = { enabled: true, scope: normScope, target: '*', grantedAt: now, expiresAt: exp, source };
    } else {
      delete state.toggles['hash-style-redaction'];
    }
  }
  saveConversationPermissions(conversationId, state);
  appendAuditEvent({
    conversationId,
    event: 'permission_autoscrub_set',
    action: enabled ? `on:${state.sanitizeStyle || 'star'}` : 'off',
    scope: normScope,
    source,
  });
  return loadConversationPermissions(conversationId);
}

/**
 * Set GitHub automation permission mode (`ask` | `yes` | `auto` | `no` | `off`)
 * under `once`, `conversation`, or `permanent` scope.
 */
export function setConversationGithubMode(
  conversationId,
  githubMode,
  { scope = 'conversation', ttlMinutes = 120, source = 'cli' } = {},
) {
  let normalized = String(githubMode || '').toLowerCase().trim();
  if (normalized === 'off') normalized = 'no';
  if (!VALID_GITHUB_MODES.has(normalized)) {
    throw new Error(`Invalid GitHub automation mode "${githubMode}". Valid: ask, yes, auto, no, off`);
  }
  const normScope = normalized === 'yes' ? 'once' : normalizeScope(scope, 'conversation');
  const now = Date.now();

  if (normScope === 'permanent') {
    const perm = loadPermanentPermissions();
    perm.githubMode = normalized;
    if (normalized === 'ask') {
      perm.toggles['gh-post-task-prompt'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: now, expiresAt: null, source };
      delete perm.toggles['gh-auto-ship'];
    } else if (normalized === 'auto') {
      perm.toggles['gh-post-task-prompt'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: now, expiresAt: null, source };
      perm.toggles['gh-auto-ship'] = { enabled: true, scope: 'permanent', target: '*', grantedAt: now, expiresAt: null, source };
    } else if (normalized === 'no') {
      delete perm.toggles['gh-post-task-prompt'];
      delete perm.toggles['gh-auto-ship'];
      delete perm.toggles['gh-auto-pr-review'];
      delete perm.toggles['gh-auto-version-release'];
    }
    savePermanentPermissions(perm);
    if (conversationId) {
      const conv = loadRawConversationOnly(conversationId);
      conv.githubMode = null;
      conv.githubModeExpiresAt = null;
      if (normalized === 'auto' || normalized === 'ask') conv.ghLastPromptedFingerprint = null;
      saveConversationPermissions(conversationId, conv);
    }
    appendAuditEvent({ conversationId, event: 'github_mode_set', action: normalized, scope: 'permanent', source });
    return loadConversationPermissions(conversationId);
  }

  const state = loadRawConversationOnly(conversationId);
  const ttl = parseTtlMinutes(ttlMinutes, 120);
  const exp = now + ttl * 60 * 1000;
  state.githubMode = normalized;
  state.githubModeExpiresAt = exp;

  if (normalized === 'ask') {
    state.toggles['gh-post-task-prompt'] = { enabled: true, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
    delete state.toggles['gh-auto-ship'];
  } else if (normalized === 'yes') {
    state.toggles['gh-auto-ship'] = { enabled: true, scope: 'once', target: '*', grantedAt: now, expiresAt: exp, source };
  } else if (normalized === 'auto') {
    state.toggles['gh-post-task-prompt'] = { enabled: true, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
    state.toggles['gh-auto-ship'] = { enabled: true, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
  } else if (normalized === 'no') {
    state.toggles['gh-post-task-prompt'] = { enabled: false, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
    state.toggles['gh-auto-ship'] = { enabled: false, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
    state.toggles['gh-auto-pr-review'] = { enabled: false, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
    state.toggles['gh-auto-version-release'] = { enabled: false, scope: 'conversation', target: '*', grantedAt: now, expiresAt: exp, source };
  }

  if (normalized === 'yes' || normalized === 'auto' || normalized === 'ask') {
    state.ghLastPromptedFingerprint = null;
  }
  saveConversationPermissions(conversationId, state);
  appendAuditEvent({ conversationId, event: 'github_mode_set', action: normalized, scope: normScope, source });
  return loadConversationPermissions(conversationId);
}

export function updateConversationGithubFingerprint(conversationId, { baseline = null, prompted = null } = {}) {
  if (!conversationId) return null;
  const state = loadRawConversationOnly(conversationId);
  let changed = false;
  if (baseline !== null && state.ghBaselineFingerprint === null) {
    state.ghBaselineFingerprint = String(baseline);
    changed = true;
  }
  if (prompted !== null && state.ghLastPromptedFingerprint !== String(prompted)) {
    state.ghLastPromptedFingerprint = String(prompted);
    changed = true;
  }
  if (changed) {
    saveConversationPermissions(conversationId, state);
  }
  return state;
}

/**
 * Store the most recent permission prompt presented to the user in this conversation so
 * selecting Option 1 ("Yes, allow this time"), Option 2 ("Yes, and always allow for this conversation"),
 * or Option 3 ("Yes, and always allow") automatically applies the exact scope immediately.
 */
export function setPendingPrompt(conversationId, promptInfo) {
  if (!conversationId || !promptInfo) return null;
  const state = loadRawConversationOnly(conversationId);
  state.pendingPrompt = {
    permissionId: String(promptInfo.permissionId || ''),
    action: promptInfo.action ? String(promptInfo.action) : undefined,
    target: promptInfo.target ? String(promptInfo.target) : '*',
    kind: promptInfo.kind || 'catalog',
    createdAt: Date.now(),
  };
  return saveConversationPermissions(conversationId, state);
}

/**
 * Retrieve and clear any active pending permission prompt (valid for 15 minutes).
 */
export function consumePendingPrompt(conversationId) {
  if (!conversationId) return null;
  const state = loadRawConversationOnly(conversationId);
  const pending = state.pendingPrompt;
  if (!pending) return null;
  state.pendingPrompt = null;
  saveConversationPermissions(conversationId, state);
  if (typeof pending.createdAt === 'number' && Date.now() - pending.createdAt > 15 * 60 * 1000) {
    return null;
  }
  return pending;
}

/**
 * Parse a direct user reply to a HoneyTap permission prompt:
 * - "Yes, allow this time" -> 'once'
 * - "Yes, and always allow for this conversation" -> 'conversation'
 * - "Yes, and always allow" -> 'permanent'
 * - "No" / "No, deny" / "No, skip" -> 'deny'
 */
export function parseDirectPromptChoice(userInput) {
  const s = String(userInput || '').trim();
  if (!s || s.length > 200) return null;
  if (/^(?:1[\.\)]\s*)?(?:\(recommended\)\s*)?yes,?\s*allow\s+this\s+time\b/i.test(s)) {
    return 'once';
  }
  if (/^(?:2[\.\)]\s*)?yes,?\s*(?:and\s+)?always\s+allow\s+(?:for\s+)?this\s+conversation\b/i.test(s)) {
    return 'conversation';
  }
  if (/^(?:3[\.\)]\s*)?yes,?\s*(?:and\s+)?always\s+allow(?:\s*\(permanent\))?$/i.test(s)) {
    return 'permanent';
  }
  if (/^(?:4[\.\)]\s*)?no(?:,?\s*(?:deny|skip|keep\s+(?:blocked|local)).*)?$/i.test(s)) {
    return 'deny';
  }
  return null;
}

/**
 * Render the standardized 4-option HoneyTap permission menu:
 * 1. Yes, allow this time (once — default #1)
 * 2. Yes, and always allow for this conversation (starts DISABLED; selectable)
 * 3. Yes, and always allow (Permanent — starts DISABLED; selectable)
 * 4. No, deny / skip
 */
export function formatStandardPermissionPrompt(permissionId, mergedState, { denyLabel = 'No, deny / skip' } = {}) {
  const convEntry = mergedState?._conversationOnly?.toggles?.[permissionId];
  const permEntry = mergedState?._permanent?.toggles?.[permissionId];
  const convStatus = convEntry?.enabled ? 'ENABLED' : 'DISABLED';
  const permStatus = permEntry?.enabled ? 'ENABLED' : 'DISABLED';
  return [
    'Select a permission option (all choices are selectable; #2 and #3 start DISABLED until selected):',
    '  1. (Recommended) Yes, allow this time',
    `  2. Yes, and always allow for this conversation [status: ${convStatus}]`,
    `  3. Yes, and always allow (Permanent) [status: ${permStatus}]`,
    `  4. ${denyLabel}`,
  ].join('\n');
}

/**
 * Grant a scoped file/rule/action permission under `once`, `conversation`, or `permanent`.
 */
export function grantConversationPermission(
  conversationId,
  action,
  target,
  { scope = 'conversation', ttlMinutes = DEFAULT_TTL_MINUTES, reason = '', source = 'cli' } = {},
) {
  const normAction = String(action || '').toLowerCase().trim();
  if (!VALID_GRANT_ACTIONS.has(normAction)) {
    throw new Error(`Invalid permission action "${action}". Valid: ${[...VALID_GRANT_ACTIONS].join(', ')}`);
  }
  const normScope = normalizeScope(scope, 'conversation');
  const normTarget = normAction === 'rule' ? String(target || '').trim().toUpperCase() : normalizeTargetPath(target || '*');
  if (!normTarget) {
    throw new Error(`Missing target for permission action "${normAction}".`);
  }

  const now = Date.now();
  const isPerm = normScope === 'permanent';
  const ttl = parseTtlMinutes(ttlMinutes, DEFAULT_TTL_MINUTES);
  const expiresAt = isPerm ? null : now + ttl * 60 * 1000;

  const store = isPerm ? loadPermanentPermissions() : loadRawConversationOnly(conversationId);
  const existing = store.grants.find((g) => g.action === normAction && g.target === normTarget);
  let grant;
  if (existing) {
    existing.scope = normScope;
    existing.expiresAt = expiresAt;
    existing.updatedAt = now;
    if (reason) existing.reason = reason;
    grant = existing;
  } else {
    grant = {
      id: `htp_${crypto.randomBytes(4).toString('hex')}`,
      action: normAction,
      target: normTarget,
      scope: normScope,
      grantedAt: now,
      expiresAt,
      source,
      ...(reason ? { reason } : {}),
    };
    store.grants.push(grant);
  }

  // Mirror corresponding catalog toggle for clean visibility in `permit list`
  const actionToCatalog = {
    'read-redacted': 'env-read-redacted',
    'read-keys': 'env-read-keys',
    'read-raw': 'env-read-raw',
    'shell-read': 'shell-read-sensitive',
    write: 'write-unignored-sensitive',
    edit: 'write-unignored-sensitive',
  };
  if (actionToCatalog[normAction]) {
    store.toggles[actionToCatalog[normAction]] = {
      enabled: true,
      scope: normScope,
      target: normTarget,
      grantedAt: now,
      expiresAt,
      source,
    };
  }

  if (isPerm) savePermanentPermissions(store);
  else saveConversationPermissions(conversationId, store);

  appendAuditEvent({
    conversationId,
    event: 'permission_granted',
    action: normAction,
    scope: normScope,
    target: normTarget,
    source,
  });
  return { grant, state: loadConversationPermissions(conversationId) };
}

/**
 * Consume a `once` grant after 1 use.
 */
export function consumeOnceGrant(conversationId, actions, target, workspacePath = null) {
  const allowedActions = new Set(Array.isArray(actions) ? actions : [actions]);
  const targets = [conversationId];
  if (workspacePath) {
    const wsCid = `workspace:${normalizeWorkspaceKey(workspacePath)}`;
    if (wsCid !== conversationId) targets.push(wsCid);
  }
  for (const cid of targets) {
    if (!cid) continue;
    const raw = loadRawConversationOnly(cid);
    const before = raw.grants.length;
    raw.grants = raw.grants.filter(
      (g) => !(g.scope === 'once' && allowedActions.has(g.action) && targetMatchesGrant(g.target, target)),
    );
    if (raw.grants.length !== before) {
      saveConversationPermissions(cid, raw);
      appendAuditEvent({ conversationId, event: 'grant_once_consumed', action: [...allowedActions].join(','), target, scope: 'once' });
    }
  }
}

/**
 * Revoke one grant by ID, lock conversation permissions, or clear permanent permissions too (`includePermanent: true`).
 */
export function revokeConversationPermissions(
  conversationId,
  { grantId = null, includePermanent = false, permanentOnly = false, workspacePath = null, source = 'cli' } = {},
) {
  let removed = 0;

  const clearConv = (cid) => {
    if (!cid) return;
    const state = loadRawConversationOnly(cid);
    if (grantId) {
      const before = state.grants.length;
      state.grants = state.grants.filter((g) => g.id !== grantId);
      if (state.grants.length !== before) {
        removed += before - state.grants.length;
        saveConversationPermissions(cid, state);
      }
      return;
    }
    removed +=
      state.grants.length +
      Object.keys(state.toggles || {}).length +
      (state.mode ? 1 : 0) +
      (state.sanitizeStyle ? 1 : 0) +
      (state.githubMode ? 1 : 0);
    const fp = permissionFilePath(cid);
    if (fs.existsSync(fp)) fs.rmSync(fp, { force: true });
  };

  if (!permanentOnly) {
    clearConv(conversationId);
    if (!grantId && workspacePath) {
      const wsCid = `workspace:${normalizeWorkspaceKey(workspacePath)}`;
      if (wsCid !== conversationId) clearConv(wsCid);
    }
  }

  if (includePermanent || permanentOnly || grantId) {
    const perm = loadPermanentPermissions();
    if (grantId) {
      const before = perm.grants.length;
      perm.grants = perm.grants.filter((g) => g.id !== grantId);
      if (perm.grants.length !== before) {
        removed += before - perm.grants.length;
        savePermanentPermissions(perm);
      }
    } else if (includePermanent || permanentOnly) {
      removed +=
        perm.grants.length +
        Object.keys(perm.toggles || {}).length +
        (perm.mode ? 1 : 0) +
        (perm.sanitizeStyle ? 1 : 0) +
        (perm.githubMode ? 1 : 0);
      const fp = permanentFilePath();
      if (fs.existsSync(fp)) fs.rmSync(fp, { force: true });
    }
  }

  appendAuditEvent({
    conversationId,
    event: grantId ? 'permission_revoked' : includePermanent || permanentOnly ? 'permission_reset_permanent' : 'permission_locked_conversation',
    target: grantId || '*',
    scope: permanentOnly ? 'permanent' : includePermanent ? 'all' : 'conversation',
    source,
  });

  return { removed, state: loadConversationPermissions(conversationId, workspacePath) };
}

export function targetMatchesGrant(grantTarget, relPath) {
  const pat = normalizeTargetPath(grantTarget);
  const target = normalizeTargetPath(relPath);
  if (!pat || pat === '*' || pat === 'all') return true;
  if (pat === target) return true;
  if (!pat.includes('/') && !pat.includes('*') && path.posix.basename(target) === pat) {
    return true;
  }
  if (pat.endsWith('/')) {
    return target.startsWith(pat) || target.includes(`/${pat}`);
  }
  if (pat.includes('*')) {
    const parts = pat.split('*');
    let pos = 0;
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) continue;
      if (i === 0 && !pat.startsWith('*')) {
        if (!target.startsWith(part)) return false;
        pos = part.length;
      } else if (i === parts.length - 1 && !pat.endsWith('*')) {
        return target.endsWith(part) && target.length - part.length >= pos;
      } else {
        const idx = target.indexOf(part, pos);
        if (idx === -1) return false;
        pos = idx + part.length;
      }
    }
    return true;
  }
  return false;
}

/**
 * Resolve effective read permission for a file (`'read-raw'` | `'read-redacted'` | `'read-keys'` | `null`).
 */
export function resolveReadGrant(state, relPath) {
  if (!state) return null;
  const now = Date.now();
  const activeGrants = (state.grants || []).filter(
    (g) => (g.expiresAt === null || g.expiresAt > now) && targetMatchesGrant(g.target, relPath),
  );
  if (activeGrants.some((g) => g.action === 'read-raw') || isPermissionEnabled(state, 'env-read-raw', relPath)) {
    return 'read-raw';
  }
  if (
    activeGrants.some((g) => g.action === 'read-redacted' || g.action === 'path') ||
    isPermissionEnabled(state, 'env-read-redacted', relPath)
  ) {
    return 'read-redacted';
  }
  if (activeGrants.some((g) => g.action === 'read-keys') || isPermissionEnabled(state, 'env-read-keys', relPath)) {
    return 'read-keys';
  }
  return null;
}

export function hasConversationGrant(state, actions, target) {
  if (!state) return false;
  const allowedActions = new Set(Array.isArray(actions) ? actions : [actions]);
  const now = Date.now();

  if (
    (allowedActions.has('write') || allowedActions.has('edit')) &&
    isPermissionEnabled(state, 'write-unignored-sensitive', target)
  ) {
    return true;
  }
  if (allowedActions.has('shell-read') && isPermissionEnabled(state, 'shell-read-sensitive', target)) {
    return true;
  }

  return (state.grants || []).some((g) => {
    if ((g.expiresAt !== null && g.expiresAt <= now) || !allowedActions.has(g.action)) return false;
    if (g.action === 'rule') {
      return g.target === '*' || g.target === String(target || '').trim().toUpperCase();
    }
    return targetMatchesGrant(g.target, target);
  });
}

/**
 * Resolve effective GitHub automation mode from merged permissions + project config.
 * Default when nothing is enabled: `'disabled'` (all opt-in permissions start disabled!).
 */
export function resolveEffectiveGithubAutomation(baseCfg, mergedState) {
  if (baseCfg.githubAutomation?.enabled === false) {
    return { mode: 'disabled', capabilities: [] };
  }

  const capabilities = [];
  for (const id of ['gh-post-task-prompt', 'gh-auto-ship', 'gh-auto-pr-review', 'gh-auto-version-release']) {
    if (isPermissionEnabled(mergedState, id)) {
      capabilities.push(id);
    }
  }

  const explicitMode = mergedState?.githubMode || null;
  if (explicitMode === 'no' || explicitMode === 'off') {
    return { mode: 'disabled', capabilities: [] };
  }
  if (explicitMode === 'yes') {
    return { mode: 'yes', capabilities: capabilities.length > 0 ? capabilities : ['gh-auto-ship'] };
  }
  if (explicitMode === 'auto' || capabilities.includes('gh-auto-ship') || capabilities.includes('gh-auto-pr-review') || capabilities.includes('gh-auto-version-release')) {
    const isOnce = mergedState?.toggles?.['gh-auto-ship']?.scope === 'once';
    return { mode: isOnce ? 'yes' : 'auto', capabilities };
  }
  if (explicitMode === 'ask' || capabilities.includes('gh-post-task-prompt')) {
    return { mode: 'ask', capabilities: ['gh-post-task-prompt'] };
  }

  const cfgDefault = baseCfg.githubAutomation?.defaultMode || 'disabled';
  if (cfgDefault === 'ask' || cfgDefault === 'auto' || cfgDefault === 'yes') {
    return { mode: cfgDefault, capabilities };
  }
  return { mode: 'disabled', capabilities: [] };
}

/**
 * Merge repository `.honeytap.json` config with active conversation + permanent overrides.
 */
export function resolveEffectiveConfig(baseCfg, mergedState) {
  if (!baseCfg.conversationPermission || !mergedState) {
    return {
      ...baseCfg,
      effectiveMode: baseCfg.mode,
      effectiveStyle: baseCfg.sanitizeStyle,
      effectiveAutoScrub: Boolean(baseCfg.autoScrubOnWrite),
      effectiveGithub: resolveEffectiveGithubAutomation(baseCfg, null),
      conversationState: null,
    };
  }

  let effectiveMode = mergedState.mode || baseCfg.mode;
  if (!mergedState.mode && isPermissionEnabled(mergedState, 'interactive-prompts')) {
    effectiveMode = 'interactive';
  }

  const effectiveStyle =
    mergedState.sanitizeStyle ||
    (isPermissionEnabled(mergedState, 'hash-style-redaction') ? 'hash' : baseCfg.sanitizeStyle);

  const effectiveAutoScrub =
    typeof mergedState.autoScrubOnWrite === 'boolean'
      ? mergedState.autoScrubOnWrite
      : isPermissionEnabled(mergedState, 'auto-scrub-write') ||
        effectiveMode === 'auto-scrub' ||
        Boolean(baseCfg.autoScrubOnWrite);

  const ignoreRules = new Set(baseCfg.ignoreRules);
  const now = Date.now();
  for (const g of mergedState.grants || []) {
    if (g.action === 'rule' && (g.expiresAt === null || g.expiresAt > now) && g.target && g.target !== '*') {
      ignoreRules.add(g.target);
    }
  }

  return {
    ...baseCfg,
    mode: effectiveMode === 'interactive' || effectiveMode === 'auto-scrub' ? 'balanced' : effectiveMode,
    effectiveMode,
    effectiveStyle,
    sanitizeStyle: effectiveStyle,
    effectiveAutoScrub,
    effectiveGithub: resolveEffectiveGithubAutomation(baseCfg, mergedState),
    ignoreRules,
    conversationState: mergedState,
  };
}

/**
 * Parse explicit English HoneyTap permission directives from human chat input.
 * Security: ONLY called on `payload.lastUserInput` in `PreInvocation` (never on files or tool output).
 *
 * Examples:
 * - `honeytap permissions` | `honeytap permit list`
 * - `honeytap enable env-read-redacted --conversation`
 * - `honeytap enable gh-auto-ship,gh-auto-pr-review --permanent`
 * - `honeytap enable auto-scrub-write --once`
 * - `honeytap disable gh-auto-ship --permanent`
 * - `honeytap allow read-redacted .env --permanent`
 * - `honeytap gh auto --permanent` | `honeytap gh ask --conversation` | `honeytap gh yes` | `honeytap gh off`
 * - `honeytap mode interactive --conversation` | `honeytap style hash --permanent`
 * - `honeytap lock` (conversation only) | `honeytap reset --permanent` (all scopes)
 *
 * @param {string} userInput
 * @returns {Array<{ type: string, [k: string]: any }>}
 */
export function parseConversationDirectives(userInput) {
  const raw = String(userInput || '').trim();
  if (!raw || raw.length > 4000) return [];

  const ops = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    const prefixMatch = line.match(/^(?:\/|@)?honeytap\s*:?\s+(.+)$/i);
    if (!prefixMatch) continue;

    let clean = prefixMatch[1].trim();

    // Extract optional scope (`--permanent` / `--conversation` / `--once` / `--scope <val>`)
    let scope = 'conversation';
    const scopeFlagMatch = clean.match(/(?:--scope\s+(once|conversation|auto-conversation|permanent|perm)|--(permanent|perm|conversation|auto-conversation|once))\b/i);
    if (scopeFlagMatch) {
      scope = normalizeScope(scopeFlagMatch[1] || scopeFlagMatch[2], 'conversation');
      clean = clean.replace(scopeFlagMatch[0], '').trim();
    } else if (/\bpermanent(?:ly)?\b/i.test(clean)) {
      scope = 'permanent';
      clean = clean.replace(/\bpermanent(?:ly)?\b/gi, '').trim();
    } else if (/\bonce\b/i.test(clean)) {
      scope = 'once';
      clean = clean.replace(/\bonce\b/gi, '').trim();
    }

    // Extract optional TTL (`--ttl 30m` / `for 2h`)
    const ttlMatch = clean.match(/(?:--ttl|for)\s+(\d+\s*(?:m|min|mins|h|hr|hrs)|session)\b/i);
    const ttlMinutes = ttlMatch ? parseTtlMinutes(ttlMatch[1]) : DEFAULT_TTL_MINUTES;
    clean = clean.replace(/(?:--ttl|for)\s+(?:\d+\s*(?:m|min|mins|h|hr|hrs)|session)\b/gi, '').trim();

    // Extract optional `--target <path>`
    let target = '*';
    const targetMatch = clean.match(/--target\s+([^\s]+)/i);
    if (targetMatch) {
      target = targetMatch[1];
      clean = clean.replace(targetMatch[0], '').trim();
    }

    // 1. Lock / Revoke / Reset
    if (/^(?:permit\s+)?(?:lock|revoke|reset|clear)(?:\s+all)?$/i.test(clean)) {
      const includePermanent = scope === 'permanent' || /\ball\b/i.test(clean);
      ops.push({ type: 'revoke-all', includePermanent });
      continue;
    }

    // 2. List / Status / Matrix
    if (/^(?:status|permissions?|permits?|permit\s+(?:list|status|show))$/i.test(clean)) {
      ops.push({ type: 'list' });
      continue;
    }

    // 3. Enable / Disable selectable permissions from catalog
    const toggleMatch = clean.match(/^(?:permit\s+)?(enable|disable)\s+([a-z0-9_,*-]+)$/i);
    if (toggleMatch) {
      const enabled = toggleMatch[1].toLowerCase() === 'enable';
      const ids = toggleMatch[2].split(',').map((s) => s.trim()).filter(Boolean);
      ops.push({ type: 'toggle', ids, enabled, scope, target, ttlMinutes });
      continue;
    }

    // 4. Mode switch
    const modeMatch = clean.match(/^(?:permit\s+)?(?:mode|set\s+mode)\s+(balanced|strict|advisory|interactive|auto-scrub)\b/i);
    if (modeMatch) {
      ops.push({ type: 'mode', mode: modeMatch[1].toLowerCase(), scope, ttlMinutes });
      continue;
    }

    // 5. Style switch
    const styleMatch = clean.match(/^(?:permit\s+)?(?:style|set\s+style)\s+(star|hash)\b/i);
    if (styleMatch) {
      ops.push({ type: 'style', style: styleMatch[1].toLowerCase(), scope, ttlMinutes });
      continue;
    }

    // 6. Auto-scrub toggle
    const autoScrubMatch = clean.match(/^(?:permit\s+)?auto-?scrub\s+(on|off|true|false|enable|disable)(?:\s+(star|hash))?\b/i);
    if (autoScrubMatch) {
      const enabled = /^(?:on|true|enable)$/i.test(autoScrubMatch[1]);
      ops.push({
        type: 'auto-scrub',
        enabled,
        style: autoScrubMatch[2] ? autoScrubMatch[2].toLowerCase() : null,
        scope,
        ttlMinutes,
      });
      continue;
    }

    // 7. GitHub Automation mode switch
    const ghModeMatch = clean.match(
      /^(?:permit\s+)?(?:gh|github)(?:\s+(?:auto|automation|mode|push))?\s+(ask|yes|auto|no|off|on|enable|disable)\b/i,
    );
    if (ghModeMatch) {
      let rawMode = ghModeMatch[1].toLowerCase();
      if (rawMode === 'on' || rawMode === 'enable') rawMode = 'auto';
      if (rawMode === 'disable') rawMode = 'no';
      ops.push({ type: 'github-mode', githubMode: rawMode, scope, ttlMinutes: ttlMatch ? ttlMinutes : 120 });
      continue;
    }

    // 8. Scoped file/rule grant (`honeytap allow read-redacted .env --permanent`)
    const allowMatch = clean.match(
      /^(?:permit\s+)?(?:allow|grant)\s+(read-redacted|read-keys|read-raw|read|write|edit|rule|path|shell-read)\s+([^\s]+)(?:\s+.*)?$/i,
    );
    if (allowMatch) {
      const rawAction = allowMatch[1].toLowerCase();
      const action = rawAction === 'read' ? 'read-redacted' : rawAction;
      ops.push({ type: 'grant', action, target: allowMatch[2], scope, ttlMinutes });
    }
  }

  return ops;
}

/**
 * Render a clean ASCII table/summary of the 3 permission scopes + all 12 selectable permissions.
 * Scope #1 ("Yes, allow this time") is the default #1 choice; Scopes #2 and #3 start DISABLED
 * until explicitly selected by the user.
 */
export function formatPermissionMatrixText(conversationId, workspacePath = null) {
  const merged = loadConversationPermissions(conversationId, workspacePath);
  const matrix = getPermissionMatrix(conversationId, workspacePath);
  const enabledCount = matrix.filter((m) => m.enabled).length;
  const hasConvEnabled = matrix.some((m) => m.enabled && m.scope === 'conversation');
  const hasPermEnabled = matrix.some((m) => m.enabled && m.scope === 'permanent');

  const lines = [
    'HoneyTap Permission Scopes (all 3 options are selectable on every prompt):',
    '  1. Yes, allow this time                         [DEFAULT #1 : single-use (once)]',
    `  2. Yes, and always allow for this conversation  [${hasConvEnabled ? 'ENABLED' : 'DISABLED'} : selectable for Conversation Auto]`,
    `  3. Yes, and always allow (Permanent)            [${hasPermEnabled ? 'ENABLED' : 'DISABLED'} : selectable for Permanent Auto]`,
    '',
    `HoneyTap Permissions Matrix (${enabledCount}/${matrix.length} auto-allow permissions enabled — all default to DISABLED):`,
  ];
  for (const item of matrix) {
    const badge = item.enabled
      ? `[ENABLED : ${item.scope}${item.remainingMinutes ? `, ${item.remainingMinutes}m` : ''}${item.target && item.target !== '*' ? `, ${item.target}` : ''}]`
      : '[DISABLED]';
    lines.push(`  - ${item.id.padEnd(26)} ${badge.padEnd(30)} ${item.label}`);
  }
  return lines.join('\n');
}

export function formatPermissionsSummary(state, conversationId = null, workspacePath = null) {
  if (!state) return 'All 12 opt-in HoneyTap permissions are DISABLED (default Balanced Defense).';
  const parts = [];
  if (state.mode) {
    const mins = state.modeExpiresAt ? `${Math.max(1, Math.round((state.modeExpiresAt - Date.now()) / 60000))}m` : 'permanent';
    parts.push(`mode=${state.mode} (${mins})`);
  }
  if (state.sanitizeStyle) {
    const mins = state.styleExpiresAt ? `${Math.max(1, Math.round((state.styleExpiresAt - Date.now()) / 60000))}m` : 'permanent';
    parts.push(`style=${state.sanitizeStyle} (${mins})`);
  }
  if (typeof state.autoScrubOnWrite === 'boolean') {
    const mins = state.autoScrubExpiresAt ? `${Math.max(1, Math.round((state.autoScrubExpiresAt - Date.now()) / 60000))}m` : 'permanent';
    parts.push(`autoScrubOnWrite=${state.autoScrubOnWrite ? 'on' : 'off'} (${mins})`);
  }
  if (state.githubMode) {
    const mins = state.githubModeExpiresAt ? `${Math.max(1, Math.round((state.githubModeExpiresAt - Date.now()) / 60000))}m` : 'permanent';
    parts.push(`githubAutomation=${state.githubMode} (${mins})`);
  }
  const activeToggles = Object.entries(state.toggles || {})
    .filter(([, v]) => v?.enabled && (v.expiresAt === null || v.expiresAt > Date.now()))
    .map(([id, v]) => `${id}:${v.scope}`);
  if (activeToggles.length > 0) {
    parts.push(`enabled=[${activeToggles.join(', ')}]`);
  }
  if (state.grants && state.grants.length > 0) {
    const grantList = state.grants.map((g) => {
      const ttlInfo = g.expiresAt === null ? 'permanent' : `${Math.max(1, Math.round((g.expiresAt - Date.now()) / 60000))}m`;
      return `${g.id}:${g.action}(${g.target}, ${g.scope || ttlInfo})`;
    });
    parts.push(`grants=[${grantList.join(', ')}]`);
  }
  if (parts.length > 0) return parts.join(' | ');
  if (conversationId) return `0/${PERMISSION_CATALOG.length} opt-in permissions enabled (all DISABLED; default Balanced Defense).`;
  return 'All 12 opt-in HoneyTap permissions are DISABLED (default Balanced Defense).';
}
