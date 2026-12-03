---
name: variant-rule-author
description: Author read-only custom Semgrep/AST variant rules and positive/negative fixtures in external state_dir to sweep variants without modifying target files.
argument-hint: "[rule-id, CWE, or root-cause finding]"
---

Run the read-only `variant-rule-author` workflow for `$ARGUMENTS` using the `variant-rule-author` skill/subagent.

- Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir` and `appsec_scan` for baseline findings; write Semgrep/AST rules (`variant-rule-<id>.yaml`), positive/negative fixtures (`variant-rule-<id>-test.<ext>`), and sweep summary (`variant-rule-author-<id>.md`) solely under `<state_dir>/artifacts/`.
- Validate against external fixtures and sweep `<repo-root>` read-only via local Semgrep CLI (`semgrep --config <state_dir>/artifacts/variant-rule-<id>.yaml <repo-root>`) or `Grep`/`grep`. Use `appsec_verify_fix` (`finding_id` or `rule_id` + `file`) for persisted built-in engine rules.
- Never write rules or fixtures into `<target>`.
- Stop after saving rules, fixtures, and sweep summary, and output Context Summary + Next Steps.
