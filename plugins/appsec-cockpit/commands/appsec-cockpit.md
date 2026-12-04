---
name: appsec-cockpit
description: Run end-to-end AppSec Cockpit workflows (polyglot scan, ASVS 4.0/5.0 & compliance crosswalk, MCP red-team, PR gate, baseline/OpenVEX triage, sandboxed DSSE remediation, developer-approved PR handoff, portfolio rollup, or built-in Cockpit MCP App UI).
argument-hint: "[scan | gate | remediate <finding-id> | crosswalk | portfolio | baseline | ui | handoff | <target-path>]"
---

Execute the `appsec-cockpit` skill (or delegate read-only audits to the `appsec-cockpit` subagent) for `$ARGUMENTS` following [skills/appsec-cockpit/SKILL.md](../skills/appsec-cockpit/SKILL.md) and [references/audit-standards.md](../skills/appsec-cockpit/references/audit-standards.md) (relative to the plugin root).

1. Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir` (if `engine_ready` is `false`, call `appsec_ensure_engine` with `check_only: false` and no `project` arg).
2. Route `$ARGUMENTS` using explicit `project: "<repo-root>"` and external `<state_dir>/artifacts/` custody:
   - `scan`: `appsec_scan` (`standard: "asvs_v5"`, `summary_only: true` first on large repos) + `appsec_domain_audit` (`mode: "all"`) + `appsec_redteam` (`probe_live: false`).
   - `crosswalk` / `sarif`: `appsec_crosswalk` (`asvs_version: "asvs_v5"`) + `appsec_sarif` (`out: "<state_dir>/artifacts/report.sarif"`).
   - `gate` / CI: `appsec_gate` (`base`, `target`, `baseline`, `new_only`, `vex`, `ignore_vex_not_affected`, `fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`) or `appsec_ci_init` (`dry_run: true`). *(CLI-only publish: `appsec-cockpit appsec gate --project <repo-root> --state-dir <state_dir> --publish`.)*
   - `baseline` / `remediate`: [baseline-vex-triage.md](../skills/appsec-cockpit/references/baseline-vex-triage.md), `appsec_verify_fix` (`target: "work"` | `"pr:N"` | `"commit:<sha>"`), or `appsec_remediate` (`verify: true`, `dsse: true`).
   - `handoff`: **main coding session only after explicit developer consent** per [remediation-pr-handoff.md](../skills/appsec-cockpit/references/remediation-pr-handoff.md).
   - `portfolio` / `ui`: `appsec_portfolio` (`scan: true` if needed) or `appsec_status` (opens the built-in `ui://appsec-cockpit/cockpit.html` MCP App UI in Antigravity).
3. Output severity/KEV/EPSS/SLA counts, ASVS/gate verdicts, `<state_dir>/artifacts/` paths, UI status, and Next Steps.
