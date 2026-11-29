---
name: variant-rule-author
description: Author read-only custom Semgrep/AST variant rules and positive/negative fixtures in external $APPSEC_STATE_DIR to sweep variants and verify fix closure.
argument-hint: "\"<rule-id, CWE, or root-cause finding>\""
---

Run the read-only `variant-rule-author` workflow for `$ARGUMENTS` using the `variant-rule-author` agent/skill.

- Pull baseline findings via `appsec_scan` (`project: "<repo-root>"`), write Semgrep/AST rules and positive/negative fixtures solely under external `$APPSEC_STATE_DIR`, sweep the target codebase read-only, and verify zero post-fix hits via `appsec_verify_fix`.
- Never write rules or fixtures into `<target>`.
- Stop after saving rules, fixtures, and sweep summary, and output Context Summary + Next Steps.
