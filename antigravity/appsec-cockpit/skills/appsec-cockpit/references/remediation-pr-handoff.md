# Post-Audit Developer-Approved Remediation & PR Handoff

Audit workflows (`threat-model`, `authz-idor-matrix`, `taint-sink-audit`, `owasp-asvs-wstg`, etc.) are **strictly read-only** on the target repository. Use this workflow **only when the developer/user explicitly asks to apply a remediation fix or install a CI workflow** after reviewing findings.

## Guardrails

1. **Main-session custody & explicit user consent gate**: Never modify `<target>` files during an audit or inside read-only audit subagents (read-only audit skills and subagents disallow in-place target edits while keeping artifact writes restricted by custody policy to external `<state_dir>/artifacts/`, and hooks enforce secret and repo audit-state boundaries; non-secret target immutability during audits relies on custody policy). All file edits (`edit_file` / `write_file`) — never from read-only audit subagents — and native project test runs **must** happen in the **main coding session** only after explicit developer confirmation (e.g., "apply this fix" or "install the GitHub Actions workflow").
2. **Never auto-approve governance**: Do not mark `suppression`, `accepted_risk`, or `remediation_closure` four-eyes RBAC approvals without explicit human operator confirmation.

## Procedure

1. **Prepare Verified Remediation Proposal**:
   - **Persisted engine findings (`finding_id` exists)**: Call `appsec_remediate` (`project: "<repo-root>"`, `finding_id: "<id>"`, `verify: true`, `dsse: true`, optional `out: "<state_dir>/artifacts/rem-<id>.json"`). Confirm `target_repo_modified: false`, `sandbox_dir_outside_project: true`, and inspect the unified diff, detached sandbox verification result, and DSSE closure attestation path.
   - **Manual findings (no persisted `finding_id`, e.g. from `authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`)**: Draft a minimal, context-safe unified diff proposal in your response (or `<state_dir>/artifacts/rem-<id>.patch`) citing exact `file:line` callers/sanitizers without touching `<target>`.
2. **Request Explicit Developer Approval**:
   - Present Finding ID, severity, `CWE`/`ASVS`, `file:line`, proposed unified diff + behavioral impact, and detached sandbox/DSSE status (or `"manual-review-diff"` if no `finding_id`).
   - Wait for explicit developer approval to apply the patch in the main coding session.
3. **Apply Verified Patch in Main Session (After Explicit Consent Only)**:
   - Apply the approved unified diff cleanly to the target file(s) from the **main coding session** using standard edit tools (`edit_file` / `write_file`) — never from read-only audit subagents.
   - Inspect surrounding callers and imports to ensure zero compilation/type regressions.
4. **Run Project Tests & Structural Closure Verification**:
   - From the main session (after consent), run the repository's native unit/integration test suite and linter/typechecker (`cargo test`, `pytest`, `npm test`, `go test ./...`, etc.) to confirm functional behavior.
   - Verify closure:
     - For persisted findings or built-in rules: call `appsec_verify_fix` (`project: "<repo-root>"`, `finding_id: "<id>"` or paired `rule_id` + `file`, `target: "work"`).
     - For manual/custom-rule findings: re-sweep with your custom Semgrep rule (`semgrep --metrics=off --exclude='.env*' --exclude='*.key' --exclude='*.pem' --exclude='secrets' --exclude='node_modules' --exclude='target' --config <state_dir>/artifacts/variant-rule-<id>.yaml <repo-root>`) or `rg` (or `grep`) and inspect callers to confirm zero remaining unguarded paths.
   - Re-run differential `appsec_gate` (`project: "<repo-root>"`, `base: "<base-ref>"`, `fail_on: "high"`, `fail_on_kev: true`) to confirm zero new or `reintroduced` blockers.
5. **Generate PR Security Summary & Optional CI Workflow**:
   - Summarize for the PR description: fixed finding(s) + `CWE`/`OWASP`/`ASVS` controls closed, `appsec_verify_fix` / custom-sweep closure verdict & `appsec_gate` result, project test commands + pass counts, and external DSSE attestation path (`<state_dir>/...` if generated).
   - If the developer also wants automated PR gating, call `appsec_ci_init` (`platform: "github" | "gitlab"`, `project: "<repo-root>"`, `dry_run: true`), show the template, and upon explicit approval write `.github/workflows/appsec-gate.yml` or update `.gitlab-ci.yml` from the main session using standard edit tools (`edit_file` / `write_file`). **Merge-if-exists guard**: if `.gitlab-ci.yml` (or `.github/workflows/appsec-gate.yml`) already exists, merge the AppSec gate job into existing stages/workflows instead of overwriting existing CI configuration. Never pass an in-repo path to `appsec_ci_init`'s `out` parameter (`out` rejects target-repo paths; pass `out` only for external `<state_dir>/artifacts/` exports).
