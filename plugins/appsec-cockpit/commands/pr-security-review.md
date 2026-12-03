---
name: pr-security-review
description: Review branch/PR security diffs with PR differential gate, KEV/EPSS/SLA/license checks, appsec_verify_fix structural closure, and reintroduced regression detection.
argument-hint: "[--base <ref>] [--target <ref>] [--baseline <file>] [scope]"
---

Run the read-only `pr-security-review` workflow for `$ARGUMENTS` using the `pr-security-review` skill/subagent.

- Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir`, then `appsec_scan` and `appsec_gate` (`project: "<repo-root>"`, `base`, `target`, `baseline`, `new_only: true`) plus `appsec_verify_fix` (and `appsec_remediate` if patch/DSSE verification preview is requested).
- Never mutate the inspected target branch/working tree; write `<state_dir>/artifacts/pr-security-review-<scope>.md`.
- Output `BLOCK`, `FIX_REQUIRED`, or `PASS_WITH_NOTES` verdict, Context Summary, and Next Steps.
