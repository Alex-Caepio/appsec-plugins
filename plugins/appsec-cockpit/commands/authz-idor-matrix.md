---
name: authz-idor-matrix
description: Audit broken access control, missing auth middleware, IDOR/BOLA, privilege escalation, tenant isolation, and API schema-vs-router gaps into external state_dir.
argument-hint: "[routes, controllers, schemas, or scope]"
---

Run the read-only `authz-idor-matrix` workflow for `$ARGUMENTS` using the `authz-idor-matrix` skill/subagent.

- Pass explicit `project: "<repo-root>"` to `appsec_status` (to resolve `state_dir`) and `appsec_scan` (`standard: "asvs_v5"`).
- Enumerate routes/resolvers/RPCs/jobs, diff OpenAPI/GraphQL/gRPC schemas (`API3`/`API9`) where present, verify server-side authn/RBAC/object ownership, and write `<state_dir>/artifacts/authz-idor-matrix-<scope>.md` (never inside `<target>`).
- Stop after saving the matrix and output a Context Summary + Next Steps (`taint-sink-audit`, `business-logic-race`, or `variant-rule-author`).
