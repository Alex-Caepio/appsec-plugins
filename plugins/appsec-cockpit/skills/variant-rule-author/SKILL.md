---
name: variant-rule-author
description: Author read-only custom detection rules (Semgrep YAML, AST/pattern queries) and positive/negative test cases for a confirmed vulnerability root cause to sweep the codebase for variants without modifying the target repository. Triggers on "variant analysis", "write semgrep rule", "custom security rule", "find variants", "regression rule".
---

# Variant Rule Author

Turn a confirmed root-cause vulnerability or broken security invariant into a precise, read-only custom detection rule and sweep report stored strictly under external `$APPSEC_STATE_DIR`.

## Output Boundary (MANDATORY)

- Write rule files, test fixtures, and sweep reports **only** inside external `$APPSEC_STATE_DIR` (e.g. `$APPSEC_STATE_DIR/projects/<id>/artifacts/`), prefixed `variant-rule-author-` or `variant-rule-` (e.g. `variant-rule-<id>.yaml`, `variant-rule-author-<id>.md`).
- **Never** write rules or test files into `<target>`.

## Procedure

1. **Distill the root-cause signature & inspect existing scans**:
   - Call `appsec_scan` (`project: "<repo-root>"`) to inspect existing findings, rule IDs, and CWEs in `$APPSEC_STATE_DIR`, extracting the exact vulnerable API/pattern, missing guard/sanitizer, CWE, and AST shape.
   - Identify anti-patterns that must *not* match (safe wrappers, parameterized overloads, validated constants) to keep precision high.
2. **Author the read-only detection rule**:
   - Draft a Semgrep rule (`patterns`, `pattern-not`, `pattern-inside`, or `mode: taint` with `pattern-sources`/`pattern-sanitizers`/`pattern-sinks`) or structured AST/regex matcher suitable for both variant sweeps and `appsec_verify_fix` re-scans (`hits == 0` after remediation, catching `reintroduced` regressions).
   - Include clean metadata (`cwe`, `confidence`, `category: security`, remediation message) with zero raw secrets.
3. **Define positive & negative validation fixtures**:
   - Write minimal true-positive (`ruleid`) and false-positive (`ok`) test snippets inside `$APPSEC_STATE_DIR/artifacts/variant-rule-<id>-test.<ext>`.
4. **Sweep the target codebase read-only**:
   - Search the target codebase for variant matches (via verified local Semgrep CLI / `appsec_scan` `--presets`, or read-only `Grep`/search), inspect every hit, and separate confirmed variants from cleared safe sites.
5. **Prepare anonymized pattern summary**:
   - Summarize the generalized, project-agnostic rule pattern in `$APPSEC_STATE_DIR` (zero raw secrets or proprietary project strings) and record verified findings / `appsec_verify_fix` checks. Never auto-approve `suppression` or `accepted_risk` rules without human attestation.

## Output Template (`$APPSEC_STATE_DIR/artifacts/variant-rule-author-<id>.md`)

```markdown
# Variant Analysis: <Rule ID / CWE>

## Root Cause Pattern
- Triggering bug: `path/file:line`
- Artifact rule file: `variant-rule-<id>.yaml`
- Test fixture file: `variant-rule-<id>-test.<ext>`

## Sweep Results
| Location (`file:line`) | Status (`confirmed-variant` / `safe` / `unverified`) | Notes |
| --- | --- | --- |

## Generalized Rule Summary
- Anonymized pattern suitable for regression checks (`appsec_verify_fix`) and team review (no project identifiers or secrets).
```

## Final Output

Stop after saving the rule, fixtures, and sweep report under `$APPSEC_STATE_DIR`. Output a Context Summary and Next Steps.
