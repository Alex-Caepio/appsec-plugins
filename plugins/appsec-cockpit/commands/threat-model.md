---
name: threat-model
description: Build a read-only polyglot threat model (assets, trust boundaries, Threat Dragon DFD alignment, STRIDE abuse cases) stored under external state_dir.
argument-hint: "[scope, service, or target project path]"
---

Run the read-only `threat-model` workflow for `$ARGUMENTS` using the `threat-model` skill/subagent.

- Pass explicit `project: "<repo-root>"` to `appsec_status` (to resolve `state_dir`), `appsec_scan`, `appsec_domain_audit`, and `appsec_crosswalk`.
- Never write inside `<target>`; store `<state_dir>/artifacts/threat-model-<scope>.md` strictly in external state.
- Never read raw `.env` or private key files directly.
- Stop after saving the threat model and output a Context Summary + Next Steps (`authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`, or `crypto-secrets-audit`).
