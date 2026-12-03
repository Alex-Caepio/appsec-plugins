---
name: variant-rule-author
description: "Author read-only custom Semgrep/AST detection rules and positive/negative test fixtures stored strictly in external state_dir to sweep the codebase for bug variants without modifying target files. Use for custom security rules and variant analysis. Don't use for writing normal unit tests, modifying target source files, or reviewing PR diffs (pr-security-review)."
argument-hint: "[rule-id, CWE, or root-cause finding]"
allowed-tools: Read, Grep, Glob, Write, Bash(semgrep *)
---

# Variant Rule Author

Turn a confirmed root-cause vulnerability or broken security invariant into a precise custom detection rule, positive/negative test fixtures, and read-only codebase sweep stored strictly under external `<state_dir>/artifacts/`.

## Custody & Evidence Rules (MANDATORY)

Follow [../appsec-cockpit/references/audit-standards.md](../appsec-cockpit/references/audit-standards.md): call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir`, sanitize `<id>`/`<scope>` (`[a-zA-Z0-9._-]+`, no `/`), and write rule YAML (`variant-rule-<id>.yaml`), test fixtures (`variant-rule-<id>-test.<ext>`), and sweep reports (`variant-rule-author-<id>.md`) **only** under **`<state_dir>/artifacts/`** (never inside `<target>`).

## Procedure

1. **Distill Root-Cause Signature & Baseline Findings**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`) to inspect existing findings, rule IDs, and CWEs.
   - Extract the exact vulnerable API/pattern, missing guard/sanitizer, CWE, and AST shape, plus safe anti-patterns (`pattern-not`) to avoid false positives.
2. **Author Read-Only Custom Detection Rule**:
   - Write a Semgrep YAML rule (`patterns`, `pattern-not`, `pattern-inside`, or `mode: taint`) or structured AST/regex matcher to `<state_dir>/artifacts/variant-rule-<id>.yaml` with metadata (`cwe`, `confidence`, `category: security`, remediation guidance) and zero raw secrets.
   - *(Custom YAML rules are validated locally via Semgrep or pattern search; `appsec_verify_fix` checks built-in engine rules and persisted findings via `finding_id` or `rule_id` + `file` only.)*
3. **Author Positive & Negative Test Fixtures**:
   - Write minimal true-positive (`ruleid`) and false-positive (`ok`) test snippets inside `<state_dir>/artifacts/variant-rule-<id>-test.<ext>`.
4. **Validate & Sweep Target Codebase Read-Only**:
   - If local `semgrep` CLI is installed, validate the external rule against your fixtures (`semgrep --test <state_dir>/artifacts/variant-rule-<id>.yaml <state_dir>/artifacts/variant-rule-<id>-test.<ext>`) and sweep `<repo-root>` read-only (`semgrep --no-git-ignore --metrics=off --config <state_dir>/artifacts/variant-rule-<id>.yaml <repo-root>`); otherwise sweep with read-only `Grep` / `rg` pattern searches.
   - Inspect every match directly (`Production vs Test/Fixture`, exact `Verified Code Quote`) to classify `confirmed-variant`, `safe`, or `unverified`. For persisted engine findings, optionally cross-check built-in closure via `appsec_verify_fix`.
5. **Summarize Generalized Pattern**:
   - Export optional SARIF via `appsec_sarif` and summarize the anonymized pattern for human review (never auto-approve `suppression` or `accepted_risk`).

## Output Template (`<state_dir>/artifacts/variant-rule-author-<id>.md`)

Emit standardized finding metadata per [audit-standards.md](../appsec-cockpit/references/audit-standards.md):

```markdown
# Variant Analysis: <Rule ID / CWE>

## Root Cause Pattern
- Triggering bug: `path/file:line`
- External rule file: `<state_dir>/artifacts/variant-rule-<id>.yaml`
- External fixture file: `<state_dir>/artifacts/variant-rule-<id>-test.<ext>`

## Sweep Results
| ID | Location (`file:line`) | Scope (`production` \| `test/fixture`) | Status (`confirmed-variant` \| `safe` \| `unverified`) | Verified Code Quote | Notes |
| --- | --- | --- | --- | --- | --- |

## Generalized Rule Summary
- Anonymized pattern and negative-filter rationale for team review (no proprietary secrets).
```

## Final Output

Stop after saving the external rule, fixtures, and sweep report under `<state_dir>/artifacts/`. Output a concise Context Summary and Next Steps (`pr-security-review` or `taint-sink-audit`).
