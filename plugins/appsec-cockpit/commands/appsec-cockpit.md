---
name: appsec-cockpit
description: Run end-to-end AppSec Cockpit workflows (polyglot scan, ASVS 4.0/5.0 & compliance crosswalk, MCP red-team, PR gate, sandboxed DSSE remediation, portfolio rollup, or Cockpit Web UI).
argument-hint: "\"[scan | gate | remediate <finding-id> | crosswalk | portfolio | ui | <target-path>]\""
---

Execute the end-to-end AppSec Cockpit workflow for `$ARGUMENTS` using the `appsec-cockpit` skill (or delegate to the read-only `appsec-cockpit` agent).

**Important**: Always pass explicit `project: "<repo-root>"` to `appsec_*` MCP tools (never `"."` inside plugin cache directories). Never modify target repository files or read raw `.env` / private key files; store outputs strictly in external `$APPSEC_STATE_DIR`.

1. Verify runtime readiness with `appsec_status` (`project: "<repo-root>"`) and `appsec_ensure_engine` if needed.
2. Depending on `$ARGUMENTS`:
   - **Scan / Audit**: run `appsec_scan` (`standard: "asvs_v5"`) + `appsec_domain_audit` + `appsec_redteam` (`probe_live: false`).
   - **Crosswalk / SARIF**: run `appsec_crosswalk` (`asvs_version: "asvs_v5"`) and `appsec_sarif` (`out` in `$APPSEC_STATE_DIR`).
   - **PR Gate / CI**: run `appsec_gate` (`base`, `target`, `baseline`, `new_only`, `fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`) or `appsec_ci_init` (`github` | `gitlab`).
   - **Fix / DSSE Remediation**: run `appsec_verify_fix` or `appsec_remediate` (`finding_id`, `verify: true`, `dsse: true`).
   - **Portfolio / Web UI**: run `appsec_portfolio` (`projects`, `cve`, `deny_license`, `dsse: true`) or `appsec_cockpit_url` (`project`, `start: true`) to open `http://127.0.0.1:18766/`.
3. Summarize findings, KEV/EPSS/SLA risk, ASVS/gate status, external artifact paths, and Next Steps.
