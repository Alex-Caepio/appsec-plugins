---
name: business-logic-race
description: Audit concurrency TOCTOU races, double-spend risks, idempotency bypasses, numeric bounds, and state-machine skips into external state_dir.
argument-hint: "[workflow, checkout, webhook, or state-machine scope]"
---

Execute the read-only `business-logic-race` skill/subagent ([SKILL.md](../skills/business-logic-race/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, `summary_only: true` first on large repos).
- Write `<state_dir>/artifacts/business-logic-race-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
