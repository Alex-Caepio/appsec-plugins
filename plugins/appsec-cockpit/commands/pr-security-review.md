---
name: pr-security-review
description: Review branch/PR security diffs with PR differential gate, KEV/EPSS/SLA/license checks, appsec_verify_fix structural closure, and reintroduced regression detection.
argument-hint: "[--base <ref>] [--target <ref>] [--baseline <file>] [scope]"
---

Execute the read-only `pr-security-review` skill/subagent ([SKILL.md](../skills/pr-security-review/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir`, `appsec_scan`, `appsec_gate` (`base`, `target` git ref, optional `baseline` + `new_only: true`, `standard: "asvs_v5"`), and `appsec_verify_fix` (`finding_id` or paired `rule_id` + `file`, `target: "work" | "pr:N" | "commit:<sha>"`).
- Write `<state_dir>/artifacts/pr-security-review-<scope>.md` (slugified `<scope>`) and output `BLOCK`/`FIX_REQUIRED`/`PASS_WITH_NOTES` verdict, Context Summary, and Next Steps.
