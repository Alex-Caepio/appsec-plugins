---
name: business-logic-race
description: Audit concurrency TOCTOU races, double-spend risks, idempotency bypasses, numeric bounds, and state-machine skips into external $APPSEC_STATE_DIR.
argument-hint: "\"<workflow, checkout, or state-machine scope>\""
---

Run the read-only `business-logic-race` workflow for `$ARGUMENTS` using the `business-logic-race` agent/skill.

- Pass explicit `project: "<repo-root>"` to `appsec_status` / `appsec_scan`.
- Inspect transactions, row locks, webhook signature/replay defenses, and state transitions, writing `business-logic-race-<scope>.md` solely inside external `$APPSEC_STATE_DIR`.
- Stop after saving the report and output a Context Summary + Next Steps (`crypto-secrets-audit` or `variant-rule-author`).
