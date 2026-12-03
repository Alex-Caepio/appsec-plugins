---
name: authz-idor-matrix
description: Audit broken access control, missing auth middleware, IDOR/BOLA, privilege escalation, tenant isolation, and API schema-vs-router gaps into external state_dir.
argument-hint: "[routes, controllers, schemas, or scope]"
---

Execute the read-only `authz-idor-matrix` skill/subagent ([SKILL.md](../skills/authz-idor-matrix/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, `summary_only: true` first on large repos).
- Write `<state_dir>/artifacts/authz-idor-matrix-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
