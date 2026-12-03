---
name: crypto-secrets-audit
description: Audit password hashing, JWT/tokens, CSPRNG, TLS validation, and redacted secret receipts via appsec_scan/appsec_domain_audit without reading raw secrets.
argument-hint: "[crypto module, JWT/TLS config, or target scope]"
---

Run the read-only `crypto-secrets-audit` workflow for `$ARGUMENTS` using the `crypto-secrets-audit` skill/subagent.

- Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir`. Never directly read raw `.env*`, `*.key`, `*.pem`, `credentials.json`, or `secrets/`; inspect clean `.env.example`/templates and route secret checks through `appsec_scan` (`secret_audit.receipts`) and `appsec_sarif`.
- Write `<state_dir>/artifacts/crypto-secrets-audit-<scope>.md` (never inside `<target>`).
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author` or `pr-security-review`).
