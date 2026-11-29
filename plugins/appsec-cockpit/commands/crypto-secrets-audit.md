---
name: crypto-secrets-audit
description: Audit password hashing, JWT/tokens, CSPRNG, TLS validation, and redacted secret receipts via appsec_scan/appsec_domain_audit without reading raw secrets.
argument-hint: "\"<crypto module, auth config, or target scope>\""
---

Run the read-only `crypto-secrets-audit` workflow for `$ARGUMENTS` using the `crypto-secrets-audit` agent/skill.

- **Mandatory secret hygiene**: Never directly read raw `.env*`, `*.key`, `*.pem`, `credentials.json`, or `secrets/`; inspect clean `.env.example`/templates and route secret checks through `appsec_scan` / `appsec_domain_audit` (redacted SHA-256 receipts).
- Write `crypto-secrets-audit-<scope>.md` solely inside external `$APPSEC_STATE_DIR`.
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author` or `pr-security-review`).
