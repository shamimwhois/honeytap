## Summary

<!-- Concise summary of what this PR adds or fixes. -->

## Security & Quality Checklist

- [ ] No live secrets, API keys, license keys, or private keys appear in any diff or test fixture (`node bin/honeytap.mjs scan . --staged --fail-on-block`).
- [ ] All matched secret values remain redacted in logs, JSON, SARIF, and hook responses.
- [ ] All `skills/*/SKILL.md` frontmatter blocks follow strict `agentskills.io` double-quoted YAML and are discovered cleanly by `npx skills add . --list`.
- [ ] All GitHub Actions are pinned to full 40-character commit SHAs with explicit top-level `permissions:`.
- [ ] `node scripts/validate-plugin.mjs` passes with **0 errors**.
