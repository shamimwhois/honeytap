# Security Policy — HoneyTap

## Reporting a Vulnerability

If you find a bypass, regex DoS (ReDoS), path-traversal issue, or secret-redaction bug in **HoneyTap**, please report it privately via GitHub Security Advisories on the repository rather than opening a public issue.

## Security Guarantees

- **Zero Runtime Dependencies**: Runs purely on Node.js 22+ built-in modules (`node:fs`, `node:path`, `node:child_process`, `node:os`, `node:url`, `node:readline/promises`).
- **Zero Secret Echo**: Matched values are masked via `maskSecret()` before appearing in terminal text, hook reasons, JSON, or SARIF 2.1.0 outputs.
- **No Shell Injection**: All Git invocations use `execFileSync` argument arrays with explicit `--` separators for file paths.
- **Non-Destructive File Protection**: `honeytap protect --untrack` uses `git rm --cached` exclusively and never deletes local `.env`, key, or license files from disk.
