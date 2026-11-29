---
name: authz-idor-matrix
description: Audit broken access control, missing auth middleware, IDOR/BOLA, privilege escalation, and multi-tenant isolation into external $APPSEC_STATE_DIR.
argument-hint: "\"<routes, controllers, or scope>\""
---

Run the read-only `authz-idor-matrix` workflow for `$ARGUMENTS` using the `authz-idor-matrix` agent/skill.

- Pass explicit `project: "<repo-root>"` to `appsec_status` and `appsec_scan` (`standard: "asvs_v5"`).
- Enumerate endpoints/resolvers/jobs, verify server-side authn/RBAC/object ownership, and write `authz-idor-matrix-<scope>.md` solely inside external `$APPSEC_STATE_DIR`.
- Stop after saving the matrix and output a Context Summary + Next Steps (`taint-sink-audit`, `business-logic-race`, or `variant-rule-author`).
