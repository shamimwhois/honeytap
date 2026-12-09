# Contributing to HoneyTap

Thank you for contributing to **HoneyTap**!

## Requirements

- **Node.js 22+** (zero external npm dependencies)
- **Git**

## Authoring Rules

1. **Never Include Real Secrets**: Use dynamically assembled synthetic strings in tests (`['sk_live_', '...'].join('')`) so test suites never trigger static scanners.
2. **Always Redact Outputs**: Every new detector or formatter MUST pass matched values through `maskSecret()` in `lib/rules.mjs`.
3. **Zero Shell Interpolation**: Always execute `git` via `execFileSync('git', [...args])` — never interpolate filenames into shell strings.
4. **Strict Agent Skills Frontmatter**: All `skills/*/SKILL.md` files must use double-quoted YAML `description`, `license: MIT`, and synchronized `metadata.version`.
5. **SHA-Pinned GitHub Actions**: Pin every action in `.github/workflows/*.yml` and `templates/*.yml` to a full 40-character commit SHA with explicit top-level `permissions:`.

## Verify Locally

```bash
node scripts/validate-plugin.mjs
node bin/honeytap.mjs scan . --working-tree --fail-on-block
npx skills add . --list
npm pack --dry-run
```
