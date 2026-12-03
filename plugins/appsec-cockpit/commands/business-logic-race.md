---
name: business-logic-race
description: Audit concurrency TOCTOU races, double-spend risks, idempotency bypasses, numeric bounds, and state-machine skips into external state_dir.
argument-hint: "[workflow, checkout, webhook, or state-machine scope]"
---

Execute the read-only `business-logic-race` skill/subagent ([SKILL.md](../skills/business-logic-race/SKILL.md)) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`) for `state_dir` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`).
- Write `<state_dir>/artifacts/business-logic-race-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
