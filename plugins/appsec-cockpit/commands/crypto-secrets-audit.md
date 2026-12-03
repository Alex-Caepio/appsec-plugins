---
name: crypto-secrets-audit
description: Audit password hashing, JWT/tokens, CSPRNG, TLS validation, and redacted secret receipts via appsec_scan/appsec_domain_audit without reading raw secrets.
argument-hint: "[crypto module, JWT/TLS config, or target scope]"
---

Execute the read-only `crypto-secrets-audit` skill/subagent ([SKILL.md](../skills/crypto-secrets-audit/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir`, `appsec_scan` (`standard: "asvs_v5"`), and `appsec_domain_audit`; route secret checks through `secret_audit.receipts` / `appsec_sarif` without reading raw secret files.
- Write `<state_dir>/artifacts/crypto-secrets-audit-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
