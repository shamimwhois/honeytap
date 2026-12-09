#!/usr/bin/env node
/**
 * HoneyTap Universal Plugin Validator & 5-Layer Security Smoke Test Suite
 *
 * Zero external dependencies (Node 22+ ESM).
 * Synthesizes test credentials dynamically via string assembly so no literal
 * secrets ever exist in this file.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { SECRET_RULES, SENSITIVE_FILE_RULES } from '../lib/rules.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const errors = [];

function assert(condition, message) {
  if (!condition) errors.push(message);
}

function readUtf8(relPath) {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

// 1. Validate plugin.json, hooks.json, and all cross-IDE manifests (SemVer parity)
const pluginJson = JSON.parse(readUtf8('plugin.json'));
assert(pluginJson.name === 'honeytap', `plugin.json name must be "honeytap", got "${pluginJson.name}"`);
assert(/^\d+\.\d+\.\d+$/.test(String(pluginJson.version ?? '')), `Invalid plugin.json SemVer: ${pluginJson.version}`);
assert(Array.isArray(pluginJson.suggestedPrompts) && pluginJson.suggestedPrompts.length === 3, 'plugin.json should declare 3 suggestedPrompts');
assert(fs.existsSync(path.join(ROOT, pluginJson.logo)), `Missing logo: ${pluginJson.logo}`);

const hooksJson = JSON.parse(readUtf8('hooks.json'));
assert(JSON.stringify(hooksJson).includes('pre-tool-guard.mjs'), 'hooks.json must reference scripts/pre-tool-guard.mjs');

const crossIdeManifests = [
  'package.json',
  'skills-catalog.json',
  '.claude-plugin/plugin.json',
  '.claude-plugin/marketplace.json',
  '.cursor-plugin/plugin.json',
  '.codex-plugin/plugin.json',
  'gemini-extension.json',
];
const parsedManifests = {};
for (const rel of crossIdeManifests) {
  const abs = path.join(ROOT, rel);
  assert(fs.existsSync(abs), `Missing manifest: ${rel}`);
  if (!fs.existsSync(abs)) continue;
  const obj = JSON.parse(fs.readFileSync(abs, 'utf8'));
  parsedManifests[rel] = obj;
  const v = rel === '.claude-plugin/marketplace.json' ? obj.plugins?.[0]?.version : obj.version;
  assert(v === pluginJson.version, `${rel} version (${v}) != plugin.json (${pluginJson.version})`);
}

for (const req of [
  'LICENSE',
  'AGENTS.md',
  'GEMINI.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  'index.js',
  'bin/honeytap.mjs',
  'assets/logo.svg',
  'assets/banner.png',
  'templates/honeytap-secret-scan.yml',
  '.cursor/rules/honeytap-secret-shield.mdc',
  '.opencode/plugins/honeytap.js',
  '.github/copilot-instructions.md',
]) {
  assert(fs.existsSync(path.join(ROOT, req)), `Missing required file: ${req}`);
}

const bannerBuf = fs.readFileSync(path.join(ROOT, 'assets', 'banner.png'));
assert(
  bannerBuf.length > 8 && bannerBuf[0] === 0x89 && bannerBuf[1] === 0x50 && bannerBuf[2] === 0x4e && bannerBuf[3] === 0x47,
  'assets/banner.png must be a valid PNG',
);

// 2. Validate detector counts
assert(SECRET_RULES.length === 45, `Expected 45 secret detectors, found ${SECRET_RULES.length}`);
assert(SENSITIVE_FILE_RULES.length === 8, `Expected 8 sensitive file rules, found ${SENSITIVE_FILE_RULES.length}`);

// 3. Validate strict agentskills.io YAML frontmatter & catalog parity
const skillsDir = path.join(ROOT, 'skills');
const skillDirs = fs.readdirSync(skillsDir).filter((d) => fs.statSync(path.join(skillsDir, d)).isDirectory()).sort();
assert(skillDirs.length === 5, `Expected 5 HoneyTap skills, found ${skillDirs.length}`);

for (const dir of skillDirs) {
  const txt = fs.readFileSync(path.join(skillsDir, dir, 'SKILL.md'), 'utf8');
  const fm = txt.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  assert(Boolean(fm), `Missing YAML frontmatter in skills/${dir}/SKILL.md`);
  if (!fm) continue;
  const nameMatch = fm[1].match(/^name:\s*([a-z0-9]+(?:-[a-z0-9]+)*)$/m);
  const descMatch = fm[1].match(/^description:\s*(".*")$/m);
  const licMatch = fm[1].match(/^license:\s*MIT$/m);
  const verMatch = fm[1].match(/^\s*version:\s*"([^"]+)"$/m);
  assert(nameMatch?.[1] === dir && dir.length <= 64, `Frontmatter name mismatch in skills/${dir}/SKILL.md`);
  assert(Boolean(descMatch), `Frontmatter description must be double-quoted YAML in skills/${dir}/SKILL.md`);
  assert(Boolean(licMatch), `Missing license: MIT in skills/${dir}/SKILL.md`);
  assert(verMatch?.[1] === pluginJson.version, `metadata.version mismatch in skills/${dir}/SKILL.md`);
  if (descMatch) {
    const parsed = JSON.parse(descMatch[1]);
    assert(parsed.length > 0 && parsed.length <= 1024, `Description length out of bounds in skills/${dir}/SKILL.md`);
  }
}

const catalog = parsedManifests['skills-catalog.json'];
if (catalog) {
  const catSlugs = (catalog.skills || []).map((s) => s.slug).sort();
  assert(JSON.stringify(catSlugs) === JSON.stringify(skillDirs), 'skills-catalog.json slugs must match skills/ directory');
}

// 4. Validate agents, markdown fences, relative links, README anchors, version parity & SHA-pinned workflows
const agentFiles = fs.readdirSync(path.join(ROOT, 'agents')).filter((f) => f.endsWith('.md')).sort();
assert(agentFiles.length === 2, `Expected 2 HoneyTap agents, found ${agentFiles.length}`);

const mdFiles = [];
function walkMd(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === '.git' || e.name === 'node_modules') continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walkMd(full);
    else if (e.name.endsWith('.md')) mdFiles.push(full);
  }
}
walkMd(ROOT);

let relativeLinksChecked = 0;
for (const file of mdFiles) {
  const rel = path.relative(ROOT, file).split(path.sep).join('/');
  const txt = fs.readFileSync(file, 'utf8');
  let inFence = false;
  for (const line of txt.split(/\r?\n/)) {
    if (/^```/.test(line)) inFence = !inFence;
  }
  assert(!inFence, `Unbalanced markdown code fence in ${rel}`);
  const stripped = txt.replace(/```[\s\S]*?```/g, '').replace(/`[^`\r\n]+`/g, '');
  const linkRe = /!?\[[^\]]*\]\(([^)]+)\)/g;
  let m;
  while ((m = linkRe.exec(stripped)) !== null) {
    const href = m[1].trim();
    if (!href || /^(https?:|mailto:|#|file:|customization:)/.test(href)) continue;
    const target = path.resolve(path.dirname(file), href.split('#')[0]);
    relativeLinksChecked++;
    assert(fs.existsSync(target), `Broken relative link in ${rel} -> ${href}`);
  }
}

const readme = readUtf8('README.md');
const changelog = readUtf8('CHANGELOG.md');
assert(readme.includes(`version-${pluginJson.version}-`), 'README.md version badge mismatch');
assert(changelog.match(/^## \[(\d+\.\d+\.\d+)\]/m)?.[1] === pluginJson.version, 'CHANGELOG.md top version mismatch');

const headings = new Set();
for (const line of readme.split(/\r?\n/)) {
  const hm = line.match(/^#{1,6}\s+(.+)$/);
  if (hm) {
    headings.add(hm[1].trim().toLowerCase().replace(/[^\w\s-]/g, '').replace(/ /g, '-'));
  }
}
let readmeAnchorsChecked = 0;
const anchorRe = /href="#([^"]+)"/g;
let am;
while ((am = anchorRe.exec(readme)) !== null) {
  readmeAnchorsChecked++;
  assert(headings.has(am[1]), `Broken README anchor #${am[1]}`);
}

for (const dir of skillDirs) assert(readme.includes(`skills/${dir}/SKILL.md`), `Skill not linked in README.md: ${dir}`);
for (const af of agentFiles) assert(readme.includes(`agents/${af}`), `Agent not linked in README.md: ${af}`);

const workflowPaths = [
  '.github/workflows/ci.yml',
  '.github/workflows/release.yml',
  'templates/honeytap-secret-scan.yml',
];
for (const wf of workflowPaths) {
  const wfText = readUtf8(wf);
  assert(/^permissions:\s*$/m.test(wfText), `${wf} missing explicit top-level permissions`);
  const usesRe = /^\s*-?\s*uses:\s*([^\s#]+)/gm;
  let um;
  while ((um = usesRe.exec(wfText)) !== null) {
    const ref = um[1].trim();
    assert(/^[^@]+@[0-9a-f]{40}$/i.test(ref), `${wf} must pin 40-char SHA, got: ${ref}`);
  }
}

// 5. Node syntax check on all JS/MJS entrypoints
const jsScripts = [
  'lib/rules.mjs',
  'lib/scanner.mjs',
  'lib/gitignore.mjs',
  'lib/git-hooks.mjs',
  'scripts/pre-tool-guard.mjs',
  'scripts/validate-plugin.mjs',
  'bin/honeytap.mjs',
  'index.js',
  '.opencode/plugins/honeytap.js',
];
for (const rel of jsScripts) {
  const check = spawnSync(process.execPath, ['--check', path.join(ROOT, rel)], { encoding: 'utf8' });
  assert(check.status === 0, `Syntax check failed for ${rel}: ${check.stderr}`);
}

// 6. End-to-End 5-Layer Security Smoke Tests (synthetic assembled tokens — never literal secrets)
const smokeStartErrors = errors.length;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'honeytap-ci-'));

const syntheticAws = ['AKIA', 'Q7M2X9K4', 'P8R5T3V6'].join('');
const awsDocExample = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');
const syntheticStripe = ['sk_live_', '99aB3cD4eF5gH6iJ7kL8mN9oP0qR'].join('');
const syntheticGh = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
const syntheticOpenAi = ['sk-proj-', '9xK2mP7qR4tW8zL5vN3bJ6cH1dF0gY8sA2eU4iO6'].join('');
const syntheticLicense = ['HTL9', 'X8K2', 'Q4M7', 'Z3P5', 'W6R1'].join('-');
const syntheticPem = ['-----BEGIN ', 'OPENSSH PRIVATE KEY-----'].join('');
const syntheticMedium = ['M9xK4pL2', 'qR8tW5zN', '7bJ3vC6dF1gH0yS'].join('');
const syntheticPass = ['P9xK4m', 'L2qR8t', 'W5zN'].join('');

try {
  const cli = path.join(ROOT, 'bin', 'honeytap.mjs');
  const guard = path.join(ROOT, 'scripts', 'pre-tool-guard.mjs');

  const repoDir = path.join(tmpDir, 'demo-repo');
  fs.mkdirSync(repoDir, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'ci@honeytap.local'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'HoneyTap CI'], { cwd: repoDir, stdio: 'ignore' });

  // 6a. Create accidentally tracked .env & license.key + initial commit
  fs.writeFileSync(path.join(repoDir, '.env'), `STRIPE_SECRET=${syntheticStripe}\n`, 'utf8');
  fs.writeFileSync(path.join(repoDir, 'license.key'), `LICENSE_KEY=${syntheticLicense}\n`, 'utf8');
  fs.writeFileSync(path.join(repoDir, '.env.example'), 'STRIPE_SECRET=YOUR_STRIPE_KEY\nAPP_KEY=\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'app.js'), 'export const ok = true;\n', 'utf8');
  execFileSync('git', ['add', '.'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'init'], { cwd: repoDir, stdio: 'ignore' });

  // 6b. Scan working tree must detect tracked .env + license.key, and NEVER print raw secrets
  const scan1 = spawnSync(process.execPath, [cli, 'scan', repoDir, '--working-tree', '--json'], { encoding: 'utf8' });
  assert(scan1.status === 0, `honeytap scan failed: ${scan1.stderr}`);
  assert(!scan1.stdout.includes(syntheticStripe), 'RAW STRIPE SECRET LEAKED IN SCAN OUTPUT!');
  assert(!scan1.stdout.includes(syntheticLicense), 'RAW LICENSE KEY LEAKED IN SCAN OUTPUT!');
  const parsedScan1 = JSON.parse(scan1.stdout);
  assert(parsedScan1.blocked && parsedScan1.totalFindings >= 2, `Expected >=2 tracked sensitive file findings, got ${parsedScan1.totalFindings}`);

  // 6c. Run `honeytap protect --untrack --git-hooks` -> must add .gitignore shield, untrack .env & license.key, keep files on disk, install hooks
  const protectRes = spawnSync(process.execPath, [cli, 'protect', repoDir, '--untrack', '--git-hooks', '--json'], { encoding: 'utf8' });
  assert(protectRes.status === 0, `honeytap protect failed: ${protectRes.stderr}`);
  assert(fs.existsSync(path.join(repoDir, '.env')), 'protect --untrack MUST keep local .env on disk!');
  assert(fs.existsSync(path.join(repoDir, 'license.key')), 'protect --untrack MUST keep local license.key on disk!');
  assert(fs.existsSync(path.join(repoDir, '.git', 'hooks', 'pre-commit')), 'Missing pre-commit hook');
  assert(fs.existsSync(path.join(repoDir, '.git', 'hooks', 'pre-push')), 'Missing pre-push hook');
  execFileSync('git', ['add', '.gitignore'], { cwd: repoDir, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'chore: apply HoneyTap shield'], { cwd: repoDir, stdio: 'ignore' });

  // After protecting & untracking, working-tree scan must be CLEAN (0 findings) while .env stays locally usable!
  const scanClean = spawnSync(process.execPath, [cli, 'scan', repoDir, '--working-tree', '--json', '--fail-on-block'], { encoding: 'utf8' });
  assert(scanClean.status === 0, `Protected repo should pass clean working-tree scan: ${scanClean.stdout} ${scanClean.stderr}`);

  // 6d. SARIF 2.1.0 export test with a secret in tracked code (redacted!)
  const leakFile = path.join(repoDir, 'config.js');
  fs.writeFileSync(
    leakFile,
    `export const aws = "${syntheticAws}";\nexport const gh = "${syntheticGh}";\nexport const ai = "${syntheticOpenAi}";\nexport const key = "${syntheticPem}";\n`,
    'utf8',
  );
  const sarifRes = spawnSync(process.execPath, [cli, 'scan', repoDir, '--working-tree', '--format', 'sarif'], { encoding: 'utf8' });
  assert(sarifRes.status === 0, `SARIF scan failed: ${sarifRes.stderr}`);
  assert(!sarifRes.stdout.includes(syntheticGh) && !sarifRes.stdout.includes(syntheticOpenAi), 'RAW SECRET LEAKED IN SARIF!');
  const sarifObj = JSON.parse(sarifRes.stdout);
  assert(sarifObj.version === '2.1.0' && sarifObj.runs?.[0]?.results?.length >= 4, 'SARIF expected >=4 redacted results');
  fs.rmSync(leakFile, { force: true });

  // 6e. PreToolUse Hook Tests (Balanced Defense)
  const runGuard = (toolName, args) => {
    const payload = JSON.stringify({
      cwd: repoDir,
      workspacePaths: [repoDir],
      toolCall: { name: toolName, args },
    });
    const res = spawnSync(process.execPath, [guard], { input: payload, encoding: 'utf8' });
    assert(res.status === 0, `pre-tool-guard exited ${res.status}: ${res.stderr}`);
    return JSON.parse(res.stdout.trim());
  };

  // High-confidence secret write in tracked code -> deny + redacted
  const wDeny = runGuard('write_file', {
    Path: path.join(repoDir, 'src', 'payments.ts'),
    Content: `export const secret = "${syntheticStripe}";\n`,
  });
  assert(wDeny.decision === 'deny', `Expected deny on Stripe live secret, got ${JSON.stringify(wDeny)}`);
  assert(!String(wDeny.reason).includes(syntheticStripe), 'RAW SECRET LEAKED IN HOOK REASON!');

  // Medium-confidence secret write in tracked code -> force_ask
  const wAsk = runGuard('write_file', {
    Path: path.join(repoDir, 'src', 'settings.ts'),
    Content: `const api_key = "${syntheticMedium}";\n`,
  });
  assert(wAsk.decision === 'force_ask', `Expected force_ask on medium-confidence secret, got ${JSON.stringify(wAsk)}`);

  // Editing properly gitignored .env -> allow
  const wEnvOk = runGuard('write_file', {
    Path: path.join(repoDir, '.env'),
    Content: `OPENAI_API_KEY=${syntheticOpenAi}\n`,
  });
  assert(wEnvOk.decision === 'allow', `Expected allow editing properly gitignored .env, got ${JSON.stringify(wEnvOk)}`);

  // Safe placeholder, AWS docs example & honeytap:ignore -> allow
  const wSafe = runGuard('write_file', {
    Path: path.join(repoDir, 'src', 'sample.ts'),
    Content: `const api_key = "YOUR_API_KEY_HERE";\nconst docAws = "${awsDocExample}";\nconst fixture = "${syntheticStripe}"; // honeytap:ignore\n`,
  });
  assert(wSafe.decision === 'allow', `Expected allow on placeholder & honeytap:ignore, got ${JSON.stringify(wSafe)}`);

  // `git add -f .env` -> deny
  const cForceAdd = runGuard('run_command', { CommandLine: 'git add -f .env' });
  assert(cForceAdd.decision === 'deny', `Expected deny on git add -f .env, got ${JSON.stringify(cForceAdd)}`);

  // Staged secret + `git commit` -> deny
  fs.writeFileSync(path.join(repoDir, 'staged-leak.js'), `const token = "${syntheticGh}";\n`, 'utf8');
  execFileSync('git', ['add', 'staged-leak.js'], { cwd: repoDir, stdio: 'ignore' });
  const cCommitDeny = runGuard('run_command', { CommandLine: 'git commit -m "oops"' });
  assert(cCommitDeny.decision === 'deny', `Expected deny on git commit with staged secret, got ${JSON.stringify(cCommitDeny)}`);
  execFileSync('git', ['reset', 'HEAD', '--', 'staged-leak.js'], { cwd: repoDir, stdio: 'ignore' });
  fs.rmSync(path.join(repoDir, 'staged-leak.js'), { force: true });

  // `init-ci` test + verify template declares actions: read & package-manager-cache: false
  const ciRes = spawnSync(process.execPath, [cli, 'init-ci', repoDir, '--json'], { encoding: 'utf8' });
  const generatedCiPath = path.join(repoDir, '.github', 'workflows', 'honeytap-secret-scan.yml');
  assert(ciRes.status === 0 && fs.existsSync(generatedCiPath), 'init-ci failed');
  const ciYaml = fs.readFileSync(generatedCiPath, 'utf8');
  assert(ciYaml.includes('actions: read') && ciYaml.includes('package-manager-cache: false'), 'CI template missing actions: read or package-manager-cache: false');

  // Regression tests for hardened CodeRabbit findings:
  // (1) Prefixed generic variable names (DJANGO_SECRET_KEY, APP_ADMIN_PASSWORD, MY_LICENSE_KEY) must match
  const wPrefixed = runGuard('write_file', {
    Path: path.join(repoDir, 'src', 'django.py'),
    Content: `DJANGO_SECRET_KEY = "${syntheticMedium}"\nAPP_ADMIN_PASSWORD = "${syntheticPass}"\nMY_LICENSE_KEY = "${syntheticLicense}"\n`,
  });
  assert(
    wPrefixed.decision === 'deny' && String(wPrefixed.reason).includes('HT-GEN-001') && String(wPrefixed.reason).includes('HT-GEN-002') && String(wPrefixed.reason).includes('HT-LIC-001'),
    `Prefixed generic/license variables missed: ${JSON.stringify(wPrefixed)}`,
  );

  // (2) Partial split-secret edit (`edit_file`) completing an existing secret prefix MUST be blocked
  const splitPath = path.join(repoDir, 'src', 'split.ts');
  fs.mkdirSync(path.dirname(splitPath), { recursive: true });
  const half1 = syntheticStripe.slice(0, 14);
  const half2 = syntheticStripe.slice(14);
  fs.writeFileSync(splitPath, `export const key = "${half1}TODO_SUFFIX";\n`, 'utf8');
  const editSplitDeny = runGuard('edit_file', {
    Path: splitPath,
    Target: 'TODO_SUFFIX',
    Replacement: half2,
  });
  assert(editSplitDeny.decision === 'deny', `Split-secret partial edit bypassed guard: ${JSON.stringify(editSplitDeny)}`);
  fs.rmSync(splitPath, { force: true });

  // (3) `git -C <repoDir> commit` (global Git option before subcommand) MUST be intercepted
  const nonAsciiFile = 'café-secret.js';
  fs.writeFileSync(path.join(repoDir, nonAsciiFile), `export const tok = "${syntheticGh}";\n`, 'utf8');
  execFileSync('git', ['add', nonAsciiFile], { cwd: repoDir, stdio: 'ignore' });
  const cGitGlobalOpt = runGuard('run_command', { CommandLine: `git -C "${repoDir}" commit -m "bypass via -C"` });
  assert(cGitGlobalOpt.decision === 'deny', `git -C global option or non-ASCII -z staged scan bypassed guard: ${JSON.stringify(cGitGlobalOpt)}`);
  execFileSync('git', ['reset', 'HEAD', '--', nonAsciiFile], { cwd: repoDir, stdio: 'ignore' });
  fs.rmSync(path.join(repoDir, nonAsciiFile), { force: true });

  // (4) `gh release upload` scanning actual file contents (not just filename)
  const assetPath = path.join(repoDir, 'release-notes.txt');
  fs.writeFileSync(assetPath, `token=${syntheticOpenAi}\n`, 'utf8');
  const cGhUpload = runGuard('run_command', { CommandLine: `gh release upload v1.0.0 "${assetPath}#Notes"` });
  assert(cGhUpload.decision === 'deny', `gh release upload secret content bypassed guard: ${JSON.stringify(cGhUpload)}`);
  fs.rmSync(assetPath, { force: true });

  // (5) Root commit secret scanning via `scan --unpushed` & `--history` (`git diff-tree --root`)
  const rootLeakRepo = path.join(tmpDir, 'root-leak-repo');
  fs.mkdirSync(rootLeakRepo, { recursive: true });
  execFileSync('git', ['init', '-b', 'main'], { cwd: rootLeakRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.email', 'ci@honeytap.local'], { cwd: rootLeakRepo, stdio: 'ignore' });
  execFileSync('git', ['config', 'user.name', 'HoneyTap CI'], { cwd: rootLeakRepo, stdio: 'ignore' });
  fs.writeFileSync(path.join(rootLeakRepo, 'index.js'), `export const k = "${syntheticAws}";\n`, 'utf8');
  execFileSync('git', ['add', 'index.js'], { cwd: rootLeakRepo, stdio: 'ignore' });
  execFileSync('git', ['commit', '-m', 'root commit with secret'], { cwd: rootLeakRepo, stdio: 'ignore' });
  const rootUnpushed = spawnSync(process.execPath, [cli, 'scan', rootLeakRepo, '--unpushed', '--json'], { encoding: 'utf8' });
  const parsedRoot = JSON.parse(rootUnpushed.stdout);
  assert(parsedRoot.blocked && parsedRoot.totalFindings >= 1, `Root commit secret missed in scan --unpushed: ${rootUnpushed.stdout}`);

  // (6) Linked worktree Git hooks resolve into shared common hooks directory
  const wtDir = path.join(tmpDir, 'linked-wt');
  execFileSync('git', ['worktree', 'add', '-b', 'wt-branch', wtDir], { cwd: rootLeakRepo, stdio: 'ignore' });
  const wtHookRes = spawnSync(process.execPath, [cli, 'install-hooks', wtDir, '--json'], { encoding: 'utf8' });
  const parsedWt = JSON.parse(wtHookRes.stdout);
  const expectedCommonHooks = path.resolve(rootLeakRepo, '.git', 'hooks');
  assert(
    wtHookRes.status === 0 && path.resolve(parsedWt.hooksDir).toLowerCase() === expectedCommonHooks.toLowerCase(),
    `Worktree hooksDir (${parsedWt.hooksDir}) did not resolve to common hooks dir (${expectedCommonHooks})`,
  );
  execFileSync('git', ['worktree', 'remove', '--force', wtDir], { cwd: rootLeakRepo, stdio: 'ignore' });

  // `uninstall-hooks` test
  const unhookRes = spawnSync(process.execPath, [cli, 'uninstall-hooks', repoDir, '--json'], { encoding: 'utf8' });
  assert(unhookRes.status === 0 && !fs.existsSync(path.join(repoDir, '.git', 'hooks', 'pre-commit')), 'uninstall-hooks failed');

  // 6f. `install-ide` (full + selective + marker preservation + uninstall)
  const ideDir = path.join(tmpDir, 'ide-workspace');
  fs.mkdirSync(ideDir, { recursive: true });
  fs.writeFileSync(path.join(ideDir, 'AGENTS.md'), '# Team Rules\nKeep me.\n', 'utf8');
  const ideInstall = spawnSync(
    process.execPath,
    [cli, 'install-ide', '--all', '-a', 'cursor,opencode,claude-code', '--with-rules', '--with-agents', '--target', ideDir, '--yes', '--json'],
    { encoding: 'utf8' },
  );
  assert(ideInstall.status === 0, `install-ide failed: ${ideInstall.stderr}`);
  assert(fs.existsSync(path.join(ideDir, '.agents', 'skills', 'honeytap-secret-shield', 'SKILL.md')), 'Missing .agents/skills/honeytap-secret-shield');
  assert(fs.existsSync(path.join(ideDir, '.claude', 'skills', 'honeytap-gitignore-guard', 'SKILL.md')), 'Missing .claude/skills/honeytap-gitignore-guard');
  assert(fs.existsSync(path.join(ideDir, '.cursor', 'rules', 'honeytap-secret-shield.mdc')), 'Missing Cursor mdc rule');
  assert(fs.readFileSync(path.join(ideDir, 'AGENTS.md'), 'utf8').includes('Keep me.'), 'install-ide clobbered AGENTS.md');

  const ideUninstall = spawnSync(
    process.execPath,
    [cli, 'install-ide', '--uninstall', '--all', '-a', 'cursor,opencode,claude-code', '--with-rules', '--with-agents', '--target', ideDir, '--yes', '--json'],
    { encoding: 'utf8' },
  );
  assert(ideUninstall.status === 0, `install-ide --uninstall failed: ${ideUninstall.stderr}`);
  const afterUninstall = fs.readFileSync(path.join(ideDir, 'AGENTS.md'), 'utf8');
  assert(afterUninstall.includes('Keep me.') && !afterUninstall.includes('BEGIN HONEYTAP-PLUGIN'), 'install-ide --uninstall failed marker cleanup');

  // 6g. OpenCode V1 & V2 plugin smoke test
  const oc = await import(pathToFileURL(path.join(ROOT, 'index.js')).href);
  assert(oc.default?.id === 'honeytap', 'OpenCode default export id must be honeytap');
  const v1 = await oc.HoneyTapPlugin();
  const cfg = {};
  await v1.config(cfg);
  assert(cfg.skills?.paths?.length === 1, 'OpenCode V1 config hook failed');
  const v2Ids = [];
  await oc.setup({
    skill: { transform: async (fn) => fn({ add: (s) => v2Ids.push(s.id) }) },
  });
  assert(v2Ids.length === 5, `OpenCode V2 registered ${v2Ids.length} skills, expected 5`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

const summary = {
  plugin: pluginJson.name,
  version: pluginJson.version,
  secretDetectors: SECRET_RULES.length,
  sensitiveFileRules: SENSITIVE_FILE_RULES.length,
  skills: skillDirs.length,
  agents: agentFiles.length,
  crossIdeManifestsChecked: crossIdeManifests.length,
  mdFiles: mdFiles.length,
  relativeLinksChecked,
  readmeAnchorsChecked,
  jsScriptsChecked: jsScripts.length,
  workflowsChecked: workflowPaths.length,
  smokeTests: errors.length === smokeStartErrors ? 'passed (Protect + Untrack + Git Hooks + SARIF + PreToolUse Balanced Guard + Redaction + Multi-IDE CLI + OpenCode V1/V2)' : 'failed',
  errors,
};

console.log(JSON.stringify(summary, null, 2));
if (errors.length > 0) process.exit(1);
