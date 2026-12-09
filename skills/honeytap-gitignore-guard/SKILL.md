---
name: honeytap-gitignore-guard
description: "Automatic .gitignore hardening, custom sensitive file ignoring, and safe git rm --cached untracking for .env files, private keys, cloud service accounts, commercial license files (.lic, license.key), Terraform state, and database dumps so GitHub automatically ignores them. Use whenever initializing a repo, adding new API/license files, or fixing accidentally tracked secret files."
license: MIT
metadata:
  author: shamimwhois
  version: "1.0.0"
  category: gitignore-guard
---

# HoneyTap `.gitignore` Guard & Safe Untracking

Guarantee that sensitive files stay strictly local and are automatically ignored by Git and GitHub while keeping safe templates (`.env.example`, `LICENSE`, `*.pub`) version-controlled.

## Automatic `.gitignore` Protection

Run HoneyTap's marker-delimited shield (non-destructive — preserves all existing `.gitignore` entries):

```bash
# Add canonical HoneyTap Secret Shield block (.env*, keys, certs, cloud creds, licenses, tfstate, dumps)
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect .

# Add project-specific sensitive files/patterns and safely untrack if already in Git index
node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs ignore config/stripe-private.json "*.lic" secrets/ --untrack
```

## Safe Untracking Rule (Never Delete Local Credentials)

Adding a pattern to `.gitignore` does **NOT** stop Git from tracking a file that was already committed earlier!

1. Audit currently tracked sensitive files:
   ```bash
   git ls-files | grep -Ei '(^\.env$|\.env\.(?!example|sample|template)|\.pem$|\.key$|\.p12$|\.lic$|service[-_]?account|credentials\.json|auth\.json)'
   ```
2. Untrack safely from the Git index **without deleting the local file on disk**:
   ```bash
   node ~/.gemini/config/plugins/honeytap/bin/honeytap.mjs protect . --untrack
   # Equivalent manual command per file:
   git rm --cached -- .env license.key
   ```
3. Verify Git now ignores the file:
   ```bash
   git check-ignore -v .env license.key
   git status --short
   ```
4. If the tracked sensitive file was **already pushed to GitHub**, immediately invoke `honeytap-incident-response` to revoke/rotate every credential inside it and purge Git history with `git filter-repo`.

## Canonical Allowlist vs Ignore Matrix

| Always Ignored by HoneyTap | Always Allowed (Safe Templates) |
| :--- | :--- |
| `.env`, `.env.local`, `.env.production`, `.env.staging` | `.env.example`, `.env.sample`, `.env.template`, `.env.dist` |
| `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa`, `id_ed25519` | `*.pub` (public keys only) |
| `license.key`, `*.lic`, `*.license`, `*.licx` | `LICENSE`, `LICENSE.md`, `LICENSE.txt`, `COPYING` |
| `*service-account*.json`, `credentials.json`, `auth.json`, `.pypirc`, `.netrc` | `composer.json`, `package.json`, sanitized config schemas |
| `terraform.tfstate*`, `*.tfvars`, `secrets.yml`, `dump.sql`, `*.sqlite` | `schema.sql`, `migrations/*.sql`, `*.tfvars.example` |
