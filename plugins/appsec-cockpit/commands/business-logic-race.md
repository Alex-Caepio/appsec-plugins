---
name: business-logic-race
description: Audit concurrency TOCTOU races, double-spend risks, idempotency bypasses, numeric bounds, and state-machine skips into external state_dir.
argument-hint: "[workflow, checkout, webhook, or state-machine scope]"
---

Run the read-only `business-logic-race` workflow for `$ARGUMENTS` using the `business-logic-race` skill/subagent.

- Pass explicit `project: "<repo-root>"` to `appsec_status` (to resolve `state_dir`) and `appsec_scan` (`standard: "asvs_v5"`).
- Inspect transactions, row locks, webhook signature/replay defenses, and state transitions, writing `<state_dir>/artifacts/business-logic-race-<scope>.md` (never inside `<target>`).
- Stop after saving the report and output a Context Summary + Next Steps (`crypto-secrets-audit` or `variant-rule-author`).
