---
name: variant-rule-author
description: "Author read-only custom detection rules (Semgrep YAML, AST/pattern queries) and positive/negative test cases for a confirmed vulnerability root cause to sweep the codebase for variants without modifying the target repository. Triggers on variant analysis, write semgrep rule, custom security rule, find variants, regression rule."
---

# Variant Rule Author

Turn a confirmed root-cause vulnerability or broken security invariant into a precise, read-only custom detection rule and sweep report stored strictly under external `$APPSEC_STATE_DIR/artifacts/`.

## Output & Isolation Boundary (MANDATORY)

- Write rule files, test fixtures, and sweep reports **only** inside external `$APPSEC_STATE_DIR/artifacts/`, prefixed `variant-rule-author-` or `variant-rule-` (e.g. `variant-rule-<id>.yaml`, `variant-rule-author-<id>.md`).
- **Never** write rules or test files into `<target>`.

## Procedure

1. **Distill the root-cause signature & review prior scan posture**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`) to inspect existing findings, rule IDs, CWE tags, and AST signatures.
   - Identify anti-patterns that must *not* match (safe wrappers, parameterized overloads, validated constants) to keep precision high.
2. **Author the read-only detection rule**:
   - Draft a Semgrep rule (`patterns`, `pattern-not`, `pattern-inside`, or `mode: taint` with `pattern-sources`/`pattern-sanitizers`/`pattern-sinks`) or structured AST/regex matcher suitable for both variant sweeps and `appsec_verify_fix` closure re-scans (`hits == 0` after remediation, catching `reintroduced` regressions).
   - Include clean metadata (`cwe`, `confidence`, `category: security`, remediation message) with zero raw secrets.
3. **Define positive & negative validation fixtures**:
   - Write minimal true-positive (`ruleid`) and false-positive (`ok`) test snippets inside `$APPSEC_STATE_DIR/artifacts/variant-rule-<id>-test.<ext>`.
4. **Sweep the target codebase read-only**:
   - Search the target codebase read-only (via `run_command` with `rg`, or local Semgrep against the external rule file with `--no-git-ignore`/read-only target path, or `appsec_verify_fix` for existing rule IDs), inspect every hit, and separate confirmed variants from cleared safe sites.
5. **Summarize generalized pattern & SARIF alignment**:
   - Document confirmed variants with exact `file:line`, CWE, CVSS, and ASVS 5.0 tags; run `appsec_sarif` if exporting consolidated SARIF 2.1.0, and provide an anonymized rule summary suitable for human-reviewed promotion.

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

## Anonymized Rule Candidate Summary
- Generalized root-cause pattern and negative-filter rationale (no project identifiers or secrets).
```

## Final Output

Stop after saving the external rule, fixtures, and sweep report. Output a concise Context Summary and Next Steps.
