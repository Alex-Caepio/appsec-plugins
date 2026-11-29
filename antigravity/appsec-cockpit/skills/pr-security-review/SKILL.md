---
name: pr-security-review
description: "Perform a read-only security diff review on local branch commits or PRs covering trust boundaries, authz deltas, taint sinks, dependency/KEV/EPSS shifts, VEX filtering, fix verification (appsec_verify_fix closure), closed-loop remediation previews, and reintroduced regressions. Triggers on PR security review, security diff, review branch security, verify fix, reintroduced, regression."
---

# PR Security Review

Review a code diff, pull request, or proposed fix strictly in read-only mode, verifying trust-boundary changes, `appsec_verify_fix` structural closure, `appsec_gate` differential policy checks, and `reintroduced` regressions.

## Output & Isolation Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR/artifacts/`, prefixed `pr-security-review-`.
- **Never** modify target files or check out branches that mutate the inspected workspace; read diff/tree state read-only.

## Procedure

1. **Scope the diff & run differential AppSec scan/gate**:
   - Call `appsec_scan` (`project: "<repo-root>"`, `base: "<base-ref>"`, `target: "<target-ref>"`, `baseline`, `new_only: true`) and `appsec_gate` (`project: "<repo-root>"`, `base`, `target`, `baseline`, `new_only: true`, `vex`, `ignore_vex_not_affected`, `fail_on_kev`, `fail_on_epss`, `deny_license`, `fail_on_sla_breach`).
   - Inspect changed paths via read-only git/file checks; prioritize auth/session, route/controller, query/persistence, parser/upload, crypto/secret, dependency manifest/lockfile, and CI/IaC changes.
2. **Analyze security deltas**:
   - **Trust boundaries & AuthZ**: new endpoints/flags without auth middleware, weakened role/tenant filters, CORS/CSRF relaxation, new webhook/callback paths.
   - **Taint & sinks**: new raw queries, shell calls, file paths, template unescaping, deserialization, or outbound HTTP fetches.
   - **Business logic & state**: removed locks/transactions, changed state checks, altered billing/quota math.
   - **Crypto, secrets, SCA & CI**: new dependencies (check `sca_cve`, CISA KEV, EPSS, CVSS, denied SPDX licenses), changed workflow permissions (`pull_request_target`, `write-all`), exposed tokens (`secret_audit.receipts` in `appsec_scan`).
3. **Verify fixes (`appsec_verify_fix`) & `reintroduced` regressions**:
   - For diffs claiming to fix a finding: call `appsec_verify_fix` (`project: "<repo-root>"`, `finding_id` / `rule_id` / `file`) and trace surrounding callers/middleware end-to-end to confirm **structural closure** (zero unguarded routes or unsanitized taint paths remain).
   - If the diff reverts a guard or matches a previously resolved/fixed finding pattern, flag it explicitly as **`reintroduced`** (`BLOCK`).
   - For remaining open findings on touched files, optionally run `appsec_remediate` (`verify: true`, `dsse: true`) to preview a sandbox-verified patch and DSSE closure attestation without mutating `<target>`.
4. **Produce diff verdict & optional SARIF**:
   - Output severity/KEV/SLA-ranked findings, `appsec_verify_fix` closure results, `reintroduced` regressions, `appsec_gate` status, and verdict (`BLOCK`, `FIX_REQUIRED`, or `PASS_WITH_NOTES`). Optionally export differential SARIF via `appsec_sarif`.

## Output Template (`$APPSEC_STATE_DIR/artifacts/pr-security-review-<scope>.md`)

```markdown
# PR Security Review: <Ref / Scope>

## Changed Security Surfaces
- [Auth/Routes/Data/Dependencies/IaC summary]

## Findings & Reintroduced Regressions
### [<Severity>] <Title> (`<open | reintroduced>`)
- **Location**: `path/file:line`
- **Risk / SLA**: `CVSS <score>` | `KEV: <bool>` | `EPSS: <score>`
- **Regression / Delta**: <What the diff changed>
- **Exploitability & Fix**: <Concrete abuse condition and minimal remediation>

## Fix Verification (`appsec_verify_fix`) & Gate Status (`appsec_gate`)
- [Structural closure, DSSE attestation/proof status, and differential gate result]

## Verdict
- `<BLOCK | FIX_REQUIRED | PASS_WITH_NOTES>` — <Rationale and required security tests>
```

## Final Output

Stop after saving the external report. Output a concise Context Summary and Next Steps (`taint-sink-audit`, `authz-idor-matrix`, or `variant-rule-author`).
