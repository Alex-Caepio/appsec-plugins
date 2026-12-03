---
name: pr-security-review
description: "Strictly read-only security review of a local git branch, commit range, or pull request diff covering trust-boundary shifts, authz deltas, taint sinks, KEV/EPSS/SLA/license shifts, baseline/VEX differential appsec_gate, appsec_verify_fix structural closure, and reintroduced regressions. Use for PR/branch security diffs. Don't use for full-repo posture/Cockpit UI (appsec-cockpit), full OWASP ASVS compliance matrices (owasp-asvs-wstg), or general style code reviews."
argument-hint: "[--base <ref>] [--target <ref>] [--baseline <file>] [scope]"
allowed-tools: Read, Grep, Glob, Write
---

# PR Security Review

Review a code diff, local branch, or pull request strictly in read-only mode, checking trust-boundary deltas, differential `appsec_gate` verdicts, `appsec_verify_fix` structural closure, and `reintroduced` regressions.

## Custody & Evidence Rules (MANDATORY)

Follow [../appsec-cockpit/references/audit-standards.md](../appsec-cockpit/references/audit-standards.md):
- **Zero target mutations**: Never edit `<target>` or run mutating `git checkout`/`git switch`/`git reset` commands.
- **External `<state_dir>`**: Call `appsec_status` (`project: "<repo-root>"`) to obtain concrete `state_dir`, and write `pr-security-review-<scope>.md` strictly under **`<state_dir>/artifacts/`**.
- **Redacted secrets**: Route secret checks through `appsec_scan` / `appsec_domain_audit`; never read raw `.env*`, private keys, or `credentials.json`.

## Procedure

1. **Scope the Diff & Run Differential Scan / Gate**:
   - Inspect changed paths via read-only `git diff` / `git status` checks, prioritizing auth/session, routes/controllers, queries/persistence, parsers/uploads, crypto/secrets, lockfiles, and CI/IaC workflows.
   - Call `appsec_scan` and `appsec_gate` (`project: "<repo-root>"`, `base: "<base-ref>"`, `target: "<target-ref>"`, optional `baseline`, `new_only: true`, `vex`, `ignore_vex_not_affected`, `fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`, `standard: "asvs_v5"`).
2. **Analyze Security Deltas**:
   - **Trust boundaries & AuthZ**: new/modified routes lacking authn/RBAC/ownership checks, relaxed CORS/CSRF, mass-assignment fields (`API3`), shadow endpoints (`API9`).
   - **Taint & Sinks**: new raw SQL/NoSQL, shell calls, path traversal, template unescaping, SSRF, or unsafe deserialization.
   - **Business logic & state**: removed transactions/row locks, modified idempotency or numeric/quota invariants.
   - **Crypto, Secrets, SCA & CI**: new `sca_cve` (KEV/EPSS/CVSS/SLA/denied SPDX licenses), `pull_request_target`/unpinned CI changes, or `secret_audit.receipts`.
3. **Verify Structural Closure (`appsec_verify_fix`) & `reintroduced` Regressions**:
   - For diffs claiming to fix a finding: call `appsec_verify_fix` (`project: "<repo-root>"`, `finding_id`, `rule_id`, `file`, `target`, `commit`) and inspect surrounding callers/middleware to confirm **structural closure** (zero sibling unguarded paths remain).
   - If the diff reverts a guard or matches a previously resolved pattern, classify it explicitly as **`reintroduced`** (`BLOCK`).
   - Optionally preview a verified remediation patch and DSSE attestation via `appsec_remediate` (`project`, `finding_id`, `verify: true`, `dsse: true`) without modifying `<target>`.
4. **Produce Diff Verdict**:
   - Classify each finding using the standardized schema (`ID`, `Severity`, `Confidence`, `CWE`, `OWASP/ASVS`, `CVSS/KEV/EPSS`, `Location`, `Verified Code Quote`, `Production vs Test/Fixture`), then issue `BLOCK`, `FIX_REQUIRED`, or `PASS_WITH_NOTES`.

## Output Template (`<state_dir>/artifacts/pr-security-review-<scope>.md`)

```markdown
# PR Security Review: <Ref / Scope>

## Changed Security Surfaces
- [Auth/Routes/Data/Dependencies/IaC summary]

## Findings & Reintroduced Regressions
### [<ID>] [<Severity> | <Confidence>] <CWE-NNN> | <OWASP/ASVS> — <Title> (`<open | reintroduced>`)
- **Location**: `path/file:line` (`production` | `test/fixture`)
- **CVSS / KEV / EPSS**: `CVSS <score|N/A>` | `KEV: <bool>` | `EPSS: <score|N/A>`
- **Verified Code Quote**: `<exact observed lines or redacted fingerprint>`
- **Regression / Delta & Fix**: <What changed and minimal remediation>

## Fix Verification (`appsec_verify_fix`) & Differential Gate (`appsec_gate`)
- [Structural closure, `verified_commit_sha`, baseline/VEX filtering, and gate result]

## Verdict
- `<BLOCK | FIX_REQUIRED | PASS_WITH_NOTES>` — <Rationale and required security tests>
```

## Final Output

Stop after saving `<state_dir>/artifacts/pr-security-review-<scope>.md`. Output a concise Context Summary and Next Steps (`taint-sink-audit`, `authz-idor-matrix`, or `variant-rule-author`).
