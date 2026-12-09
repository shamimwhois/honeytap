---
name: honeytap-incident-response
description: "Emergency secret-leak containment and remediation runbook when an API key, commercial license key, private key, or .env file was already committed or pushed to GitHub. Covers immediate provider revocation and rotation, safe Git history purging with git filter-repo, GitHub cache invalidation, and post-incident verification."
license: MIT
metadata:
  author: shamimwhois
  version: "1.0.0"
  category: incident-response
---

# HoneyTap Secret Leak Incident Response Playbook

If a live secret or credential file was pushed to GitHub — even for 10 seconds — **treat it as compromised**. Deleting the file in a new commit does **not** remove it from Git history or GitHub commit caches.

## Step 1 — Contain & Rotate FIRST (Before Touching Git History)

Automated scanners scrape public GitHub commits within seconds. **Revoke and rotate first**, scrub Git second:

| Provider / Secret Type | Immediate Revocation Action |
| :--- | :--- |
| **AWS (`AKIA`/`ASIA`)** | IAM -> Users -> Security credentials -> **Deactivate & Delete** key; inspect CloudTrail for unauthorized calls. |
| **GitHub (`ghp_`, `github_pat_`)** | `github.com/settings/tokens` -> **Revoke** token; audit Security Log for unknown repo access. |
| **OpenAI / Anthropic / Gemini / AI Keys** | Revoke in provider dashboard immediately; set hard billing spend caps and issue a fresh key. |
| **Stripe (`sk_live_`, `whsec_`)** | Stripe Dashboard -> Developers -> API keys -> **Roll key** (set immediate expiration) and roll webhook signing secret. |
| **Database / Redis Password** | Rotate DB user password (`ALTER USER ... IDENTIFIED BY ...`), restart app with new secret, audit connection logs. |
| **Private Key / TLS / SSH (`*.pem`, `id_ed25519`)** | Revoke certificate / remove public key from `authorized_keys` and GitHub SSH keys; generate fresh Ed25519 keypair. |
| **Commercial License Key (`*.lic`, `NOVA_*`, `SPATIE_*`)** | Contact vendor or use license portal to regenerate/revoke the exposed license key. |

## Step 2 — Ensure `.gitignore` Shields the File Permanently

```bash
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack --git-hooks
```

## Step 3 — Purge Secret From Full Git History (`git filter-repo`)

Never use deprecated `git filter-branch`. Use **`git filter-repo`** on a fresh mirror clone. Because `git filter-repo` removes `origin` by default, save the credential-free remote URL first and restore it before pushing:

```bash
# 1. Save the credential-free remote URL (never embed tokens in the URL)
ORIGIN_URL=$(git remote get-url origin)

# 2A. Remove an entire leaked sensitive file from all historical commits
git filter-repo --invert-paths --path .env --path config/service-account.json

# 2B. Or replace a specific leaked string across all historical commits
# Put the literal secret in a temporary local file OUTSIDE the repo (e.g. /tmp/replacements.txt):
#   literal:THE_LEAKED_VALUE==>***REMOVED_BY_HONEYTAP***
git filter-repo --replace-text /tmp/replacements.txt
rm -f /tmp/replacements.txt

# 3. Restore origin removed by git filter-repo
git remote add origin "$ORIGIN_URL"
```

Force-push rewritten refs and tags **only after coordinating with collaborators**:

```bash
git push origin --force --all
git push origin --force --tags
```

## Step 4 — Verify Zero Remaining Traces & Purge GitHub Caches

1. Re-scan full history locally with HoneyTap:
   ```bash
   node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs scan . --history --max-commits 500 --fail-on-block
   ```
2. If the secret appeared in a Pull Request or cached commit URL on GitHub, contact **GitHub Support** to purge unreachable cached views/objects.
3. Have every team member re-clone freshly rather than pulling over rewritten history (so old commits aren't accidentally merged back).
