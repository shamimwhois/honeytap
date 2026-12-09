---
name: honeytap-env-and-vault-hygiene
description: "Architectural best practices for keeping API keys, commercial license keys, and credentials completely out of source control using .env.example templates, typed config indirection, CI OIDC federation, encrypted secret vaults (1Password, HashiCorp Vault, AWS Secrets Manager, GitHub Environments), and zero-leak logging."
license: MIT
metadata:
  author: shamimwhois
  version: "2.0.0"
  category: vault-hygiene
---

# HoneyTap Environment, License Key & Secret Vault Hygiene

Eliminate hardcoded secrets at the design level so `.env` stays strictly local and production relies on short-lived, auditable secret injection.

## 1. `.env.example` Template Discipline

Commit a complete `.env.example` with **blank values or clear placeholders** so onboarding stays fast without exposing credentials:

```dotenv
APP_NAME="MyApp"
APP_ENV=local
APP_KEY=
APP_DEBUG=true

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=app
DB_USERNAME=root
DB_PASSWORD=

OPENAI_API_KEY=
STRIPE_SECRET=
STRIPE_WEBHOOK_SECRET=
COMMERCIAL_LICENSE_KEY=
```

## 2. Config Indirection & Strict Startup Validation

- **Laravel / PHP**: Read `env()` **only** inside `config/*.php`; everywhere else read `config('services.stripe.secret')`. Never leak secrets into `VITE_*` variables, Inertia shared props, or exception logs.
- **Node / TypeScript / Next.js / NestJS**: Validate `process.env` once at startup with Zod/Valibot (`env.ts`); only expose intentionally public keys with `NEXT_PUBLIC_*` / `VITE_*`.
- **Go & Rust**: Load via typed config structs at process boot (`os.Getenv` / `std::env::var`) and fail fast if a required production secret is missing; implement custom `fmt.Stringer` / `Debug` redaction (`[REDACTED]`) on config structs so secrets never appear in panics or traces.

## 3. Commercial License Keys in CI/CD (Zero Files in Repo)

For Composer (`auth.json`), npm (`.npmrc`), or commercial SDK license keys:
- **Composer**: Keep `auth.json` gitignored locally; in CI inject via `COMPOSER_AUTH` secret env var (`{"http-basic":{"nova.laravel.com":{"username":"...","password":"..."}}}`).
- **npm**: Commit `.npmrc` with `//registry.npmjs.org/:_authToken=${NPM_TOKEN}` (variable reference only, never a literal token) or use **npm Trusted Publishing (OIDC)**.
- **License Files (`*.lic`)**: Store Base64-encoded in GitHub Environment Secrets and decode into a gitignored temp path only during the CI build step, deleting immediately after.

## 4. Short-Lived OIDC Over Long-Lived Static Keys

Replace static `AWS_SECRET_ACCESS_KEY`, GCP `service-account.json`, and `NPM_TOKEN` in GitHub Actions with **OIDC federation** (`permissions: id-token: write`) so zero long-lived cloud keys exist to leak.
