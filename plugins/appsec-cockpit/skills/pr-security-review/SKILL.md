---
name: pr-security-review
description: Perform a read-only security diff review on local branch commits or PRs covering trust boundaries, authz deltas, taint sinks, dependency/KEV/EPSS/license shifts, PR differential gate evaluation, fix verification (verify_fix closure), and reintroduced regressions. Triggers on "PR security review", "security diff", "review branch security", "verify fix", "reintroduced", "regression", "differential gate".
---

# PR Security Review

Review a code diff, pull request, or proposed fix strictly in read-only mode, verifying trust-boundary changes, PR differential policy gates, `appsec_verify_fix` structural closure, and `reintroduced` regressions.

## Output Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR` (e.g. `$APPSEC_STATE_DIR/projects/<id>/artifacts/`), prefixed `pr-security-review-`.
- **Never** modify target files or check out branches that mutate the inspected workspace; read diff/tree state read-only.

## Procedure

1. **Scope the diff & run differential AppSec gate**:
   - Inspect changed paths via read-only git checks; prioritize auth/session, route/controller, query/persistence, parser/upload, crypto/secret, dependency manifest/lockfile, and CI/IaC changes.
   - Call `appsec_scan` and `appsec_gate` (`project: "<repo-root>"`, `base: "<base-ref>"`, `target: "<target-ref>"`, optional `baseline`, `new_only: true`, `vex`, `ignore_vex_not_affected`, `fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`) to surface net-new findings, KEV/EPSS/SLA breaches, SPDX license violations, and `reintroduced` regressions.
2. **Analyze security deltas**:
   - **Trust boundaries & AuthZ**: new endpoints/flags without auth middleware, weakened role/tenant filters, CORS/CSRF relaxation, new webhook/callback paths.
   - **Taint & sinks**: new raw queries, shell calls, file paths, template unescaping, deserialization, or outbound HTTP fetches.
   - **Business logic & state**: removed locks/transactions, changed state checks, altered billing/quota math.
   - **Crypto, secrets, SCA & CI**: new dependencies (`sca_cve`, CISA KEV, EPSS, CVSS, denied licenses), changed workflow permissions (`pull_request_target`, `write-all`), exposed tokens (redacted via `appsec_scan` / `appsec_domain_audit`).
3. **Verify fixes (`appsec_verify_fix`) & `reintroduced` regressions**:
   - For diffs claiming to fix a finding: call `appsec_verify_fix` (`project`, `rule_id`, `file`, `finding_id?`) and trace surrounding callers/middleware end-to-end to confirm **structural closure** (zero unguarded routes or unsanitized taint paths remain, aligned with `verified_commit_sha`/proof expectations).
   - Where a fix proposal + DSSE attestation is needed, use `appsec_remediate` (`project`, `finding_id`, `verify: true`, `dsse: true`) — leaving `--project` untouched.
   - If the diff reverts a guard or matches a previously resolved/fixed finding pattern, flag it explicitly as **`reintroduced`** (`BLOCK`).
4. **Produce diff verdict**:
   - Output severity/KEV/EPSS/SLA-ranked findings, `appsec_verify_fix` closure results, `appsec_gate` decision, `reintroduced` regressions, stale suppressions, and verdict (`BLOCK`, `FIX_REQUIRED`, or `PASS_WITH_NOTES`).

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

## Fix Verification (`appsec_verify_fix`) & Differential Gate (`appsec_gate`)
- [Structural closure, `verified_commit_sha`, VEX/baseline filtering, and gate result]

## Verdict
- `<BLOCK | FIX_REQUIRED | PASS_WITH_NOTES>` — <Rationale and required security tests>
```

## Final Output

Stop after saving the report under `$APPSEC_STATE_DIR`. Output a Context Summary and Next Steps (`taint-sink-audit`, `authz-idor-matrix`, or `variant-rule-author`).
