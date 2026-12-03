---
name: appsec-cockpit
description: Run end-to-end AppSec Cockpit workflows (polyglot scan, ASVS 4.0/5.0 & compliance crosswalk, MCP red-team, PR gate, baseline/OpenVEX triage, sandboxed DSSE remediation, developer-approved PR handoff, portfolio rollup, or Cockpit Web UI).
argument-hint: "[scan | gate | remediate <finding-id> | crosswalk | portfolio | baseline | ui | stop | handoff | <target-path>]"
---

Execute the AppSec Cockpit workflow for `$ARGUMENTS` using the `appsec-cockpit` skill (or delegate read-only audits to the `appsec-cockpit` subagent).

**Custody Rules**: Always pass explicit `project: "<repo-root>"` to `appsec_*` MCP tools (never `"."` inside plugin cache directories). Read the concrete `state_dir` returned by `appsec_status` / `appsec_scan` and write all artifacts strictly under `<state_dir>/artifacts/`. Never modify target repository files during audits or read raw `.env*` / private key files.

1. Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir` and engine status (run `appsec_ensure_engine` if `engine_ready` is false).
2. Route `$ARGUMENTS`:
   - **Scan / Audit**: `appsec_scan` (`standard: "asvs_v5"`) + `appsec_domain_audit` (`mode: "all"`) + `appsec_redteam` (`probe_live: false`).
   - **Crosswalk / SARIF**: `appsec_crosswalk` (`asvs_version: "asvs_v5"`) and `appsec_sarif` (`out: "<state_dir>/artifacts/report.sarif"`).
   - **PR Gate / CI**: `appsec_gate` (`base`, `target`, `baseline`, `new_only`, `vex`, `ignore_vex_not_affected`, `fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`) or `appsec_ci_init` (`platform: "github" | "gitlab"`, `project: "<repo-root>"`, `dry_run: true`). *(Note: `--publish` is CLI-only via `appsec gate --publish`.)*
   - **Baseline / OpenVEX / Remediation Preview**: follow `appsec-cockpit` skill (`references/baseline-vex-triage.md`), `appsec_verify_fix` (`finding_id` or `rule_id` + `file`), or `appsec_remediate` (`finding_id`, `verify: true`, `dsse: true`).
   - **Developer-Approved Handoff**: only upon explicit developer approval, follow `appsec-cockpit` skill (`references/remediation-pr-handoff.md`) (apply verified diff -> run project tests -> `appsec_verify_fix` -> PR summary).
   - **Portfolio / Cockpit UI**: `appsec_portfolio` (`projects`, `cve`, `deny_license`, `dsse: true`), `appsec_cockpit_url` (`project`, `start: true`), or `appsec_cockpit_stop` (`project`, `state_dir`).
3. Summarize severity/KEV/EPSS/SLA counts, ASVS/gate verdicts, `<state_dir>/artifacts/` paths, Cockpit UI status, and Next Steps.
