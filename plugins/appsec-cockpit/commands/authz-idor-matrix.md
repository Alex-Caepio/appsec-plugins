---
name: authz-idor-matrix
description: Audit broken access control, missing auth middleware, IDOR/BOLA, privilege escalation, tenant isolation, and API schema-vs-router gaps into external state_dir.
argument-hint: "[routes, controllers, schemas, or scope]"
---

Execute the read-only `authz-idor-matrix` skill/subagent ([SKILL.md](../skills/authz-idor-matrix/SKILL.md)) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`) for `state_dir` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`).
- Write `<state_dir>/artifacts/authz-idor-matrix-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
