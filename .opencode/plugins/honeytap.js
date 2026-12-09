/**
 * HoneyTap — OpenCode Plugin (Dual-Compatible V1 & V2)
 *
 * - V1 (`opencode`): exports `HoneyTapPlugin` registering skills/ in `config.skills.paths`.
 * - V2 (`opencode2`): exports default `{ id, server, setup }` registering skills via `ctx.skill.transform()`.
 * - Optional selective skill loading via `HONEYTAP_SKILLS_ONLY=honeytap-secret-shield,honeytap-gitignore-guard`.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PLUGIN_ID = 'honeytap';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const SKILLS_DIR = path.join(REPO_ROOT, 'skills');

function parseSkill(raw) {
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) return { frontmatter: {}, content: raw };
  /** @type {Record<string, string>} */
  const frontmatter = {};
  for (const rawLine of match[1].split('\n')) {
    const line = rawLine.replace(/\r$/, '');
    if (/^\s/.test(line) || !line.trim()) continue;
    const idx = line.indexOf(':');
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (!val) continue;
    if (val.startsWith('"') && val.endsWith('"')) {
      try {
        frontmatter[key] = JSON.parse(val);
      } catch {
        frontmatter[key] = val.slice(1, -1);
      }
    } else {
      frontmatter[key] = val.replace(/^'(.*)'$/, '$1');
    }
  }
  return { frontmatter, content: match[2] };
}

function resolveAllowedSet() {
  const raw = (process.env.HONEYTAP_SKILLS_ONLY || '').trim();
  if (!raw) return null;
  const allowed = new Set();
  for (const token of raw.split(',')) {
    const slug = token.trim();
    if (/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) allowed.add(slug);
  }
  return allowed;
}

function loadSkills() {
  if (!fs.existsSync(SKILLS_DIR)) return [];
  const allowed = resolveAllowedSet();
  const skills = [];
  const entries = fs
    .readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (allowed && !allowed.has(entry.name)) continue;
    const skillPath = path.join(SKILLS_DIR, entry.name, 'SKILL.md');
    if (!fs.existsSync(skillPath)) continue;
    const { frontmatter, content } = parseSkill(fs.readFileSync(skillPath, 'utf8'));
    skills.push({
      id: entry.name,
      name: frontmatter.name || entry.name,
      ...(frontmatter.description ? { description: frontmatter.description } : {}),
      path: skillPath,
      content,
    });
  }
  return skills;
}

export async function HoneyTapPlugin() {
  return {
    config: async (config) => {
      if (!config || typeof config !== 'object') return;
      config.skills = config.skills || {};
      config.skills.paths = Array.isArray(config.skills.paths) ? config.skills.paths : [];
      const allowed = resolveAllowedSet();
      if (!allowed) {
        if (!config.skills.paths.includes(SKILLS_DIR)) {
          config.skills.paths.push(SKILLS_DIR);
        }
        return;
      }
      for (const slug of [...allowed].sort()) {
        const dirPath = path.join(SKILLS_DIR, slug);
        if (fs.existsSync(path.join(dirPath, 'SKILL.md')) && !config.skills.paths.includes(dirPath)) {
          config.skills.paths.push(dirPath);
        }
      }
    },
  };
}

export async function setup(ctx) {
  if (!ctx?.skill?.transform) return;
  try {
    const skills = loadSkills();
    await ctx.skill.transform((draft) => {
      for (const skill of skills) {
        try {
          draft.add(skill);
        } catch (err) {
          console.error(`[${PLUGIN_ID}] skill "${skill.id}" rejected by host, skipping:`, err);
        }
      }
    });
  } catch (err) {
    console.error(`[${PLUGIN_ID}] skill registration failed:`, err);
  }
}

export default {
  id: PLUGIN_ID,
  server: HoneyTapPlugin,
  setup,
};
