# Post-Audit Developer-Approved Remediation & PR Handoff

Audit workflows (`threat-model`, `authz-idor-matrix`, `taint-sink-audit`, `owasp-asvs-wstg`, etc.) are **strictly read-only** on the target repository. Use this workflow **only when the developer/user explicitly asks to apply a remediation fix or install a CI workflow** after reviewing findings.

## Guardrails

1. **Explicit user consent gate**: Never modify `<target>` files during an audit or automatically after generating a proposal. Present the verified diff, affected files, and DSSE sandbox status first, and wait for explicit developer confirmation (e.g. "apply this fix" or "install the GitHub Actions workflow").
2. **Never auto-approve governance**: Do not mark `suppression`, `accepted_risk`, or `remediation_closure` four-eyes RBAC approvals without explicit human operator confirmation.

## Procedure

1. **Generate & Sandbox-Verify Branchless Remediation**:
   - Call `appsec_remediate` (`project: "<repo-root>"`, `finding_id: "<id>"`, `verify: true`, `dsse: true`, optional `out: "<state_dir>/artifacts/rem-<id>.json"`).
   - Confirm `target_repo_modified: false`, `sandbox_dir_outside_project: true`, and inspect the unified diff + detached sandbox verification result + DSSE closure attestation path.
2. **Request Explicit Developer Approval**:
   - Present:
     - Finding ID, severity, `CWE`/`ASVS`, and `file:line`
     - Proposed unified diff and behavioral impact
     - Detached sandbox verification & DSSE attestation status
   - Ask the developer to approve applying the patch to `<repo-root>`.
3. **Apply Verified Patch (After Explicit Consent Only)**:
   - Apply the approved unified diff cleanly to the target file(s) using standard edit tools (`edit_file` / `replace_file_content` — note read-only audit subagents disallow edits, so apply from the main coding session after consent).
   - Inspect surrounding callers and imports to ensure zero compilation/type regressions.
4. **Run Project Tests & Structural Closure Verification**:
   - Run the repository's native unit/integration test suite and linter/typechecker (`cargo test`, `pytest`, `npm test`, `go test ./...`, etc.) to confirm functional behavior.
   - Call `appsec_verify_fix` (`project: "<repo-root>"`, `finding_id: "<id>"`, `rule_id`, `file`, `target: "work"`) to confirm structural closure (`hits == 0` / zero remaining unguarded paths).
   - Re-run differential `appsec_gate` (`project: "<repo-root>"`, `base: "<base-ref>"`, `fail_on: "high"`, `fail_on_kev: true`) to confirm zero new or `reintroduced` blockers.
5. **Generate PR Security Summary & Optional CI Workflow**:
   - Summarize for the PR description:
     - Fixed finding(s), `CWE`/`OWASP`/`ASVS` controls closed
     - `appsec_verify_fix` closure verdict & `appsec_gate` result
     - Project test suite commands executed and exact pass counts
     - External DSSE closure attestation reference (`<state_dir>/...`)
   - If the developer also wants automated PR gating, call `appsec_ci_init` (`platform: "github" | "gitlab"`, `project: "<repo-root>"`, `dry_run: true`), show the template, and write `.github/workflows/appsec-gate.yml` or `.gitlab-ci.yml` using standard edit tools (`edit_file` / `write_file`) only upon explicit developer approval. Never pass an in-repo path to `appsec_ci_init`'s `out` parameter (`out` rejects target-repo paths; pass `out` only for external `<state_dir>/artifacts/` exports).
