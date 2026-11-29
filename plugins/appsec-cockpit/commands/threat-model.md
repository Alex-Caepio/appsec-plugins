---
name: threat-model
description: Build a read-only polyglot threat model (assets, trust boundaries, Threat Dragon DFD alignment, STRIDE abuse cases) stored under external $APPSEC_STATE_DIR.
argument-hint: "\"<scope or target project path>\""
---

Run the read-only `threat-model` workflow for `$ARGUMENTS` using the `threat-model` agent/skill.

- Pass explicit `project: "<repo-root>"` to `appsec_status`, `appsec_scan`, `appsec_domain_audit`, and `appsec_crosswalk`.
- Never write inside `<target>`, `<target>/tasks/`, or `<target>/specs/`; store `threat-model-<scope>.md` only inside external `$APPSEC_STATE_DIR`.
- Never read raw `.env` or private key files directly.
- Stop after saving the threat model and output a Context Summary + Next Steps (`authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`, or `crypto-secrets-audit`).
