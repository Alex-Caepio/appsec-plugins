---
name: appsec-cockpit
description: "Flagship read-only AppSec Cockpit workbench covering 15 MCP tools, headless CLI, and Cockpit UI: SAST/secrets/SBOM scans, AI/MCP red-teaming, ASVS 4.0/5.0 crosswalks, SARIF/OpenVEX/baselines, PR gates, sandboxed DSSE remediation previews, portfolio rollups, and post-audit developer-approved fix handoff. Use for end-to-end AppSec orchestration, Cockpit UI, CI templates, or multi-repo posture. Don't use for a focused ASVS audit (owasp-asvs-wstg), branch diff review (pr-security-review), single-domain deep dive, or routine feature coding."
argument-hint: "[scan | gate | remediate <finding-id> | crosswalk | portfolio | baseline | ui | stop | handoff | <target-path>]"
allowed-tools: Read, Grep, Glob, Write, Agent
---

# AppSec Cockpit

Orchestrate end-to-end application security posture scans, policy gates, baseline/VEX triage, sandbox-verified remediation previews, multi-repo portfolio rollups, and developer-approved remediation handoffs without writing inside the target repository during audits.

## Custody, State & Tool Surface (MANDATORY)

Read [references/audit-standards.md](references/audit-standards.md) for the complete **15-tool parameter table**, headless CLI subcommands, standardized finding schema, and severity/confidence rubric. Mandatory invariants:
- **Explicit `project` & external `state_dir`**: Pass `project: "<repo-root>"` to repository-scoped `appsec_*` MCP tools (never `"."` inside plugin directories; note `appsec_ensure_engine` accepts **only** `check_only?`). Call `appsec_status` (`project: "<repo-root>"`) to resolve the concrete `state_dir` and write all reports under **`<state_dir>/artifacts/`** (sanitize `<scope>` to `[a-zA-Z0-9._-]+`, never `/` or leading `-`).
- **Read-only audit & secret redaction**: Never modify `<target>`, execute target hooks/builds/untrusted MCP commands, or directly read raw `.env*`, `*.key`, `*.pem`, `credentials.json`, or `secrets/` files (route secret discovery through `appsec_scan` `secret_audit.receipts`).
- **Headless CLI & UI surfaces**: When invoking CLI fallback from an audited repo CWD, run `appsec-cockpit` on `$PATH` or `<plugin-root>/scripts/run-appsec-cockpit`. Interactive Antigravity MCP App views (`ui://appsec-cockpit/cockpit.html`) render natively from `appsec_scan`/`gate`/`crosswalk`/`remediate`/`portfolio`; `appsec_cockpit_url` (`start: true`) starts the standalone Cockpit Web UI only when `APPSEC_INFRA_SOURCE` is configured.

## Procedure

1. **Resolve Engine & External State**:
   - Call `appsec_status` (`project: "<repo-root>"`) and inspect `engine_ready` and `state_dir`. If `engine_ready` is `false`, call `appsec_ensure_engine` (`check_only: false`, no `project` arg).
   - For monorepos or large repositories, follow [references/monorepo-scoping.md](references/monorepo-scoping.md) to partition by service/workspace or differential refs.
   - Optionally call `appsec_sync_threat_intel` (`preset: "canonical"` or `"offline"`) when threat intel needs refreshing.
2. **Run Core Scans & Domain Audits**:
   - Run `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, optional `base`, `target`, `baseline`, `new_only`, `presets`, `vex`, `ignore_vex_not_affected`).
   - Run `appsec_domain_audit` (`project: "<repo-root>"`, `mode: "all"`).
   - If AI/MCP manifests or prompts exist, run `appsec_redteam` (`project: "<repo-root>"`, `probe_live: false` unless explicit `stdio_allowlist` servers are authorized).
3. **Evaluate Compliance, Baselines & Gates**:
   - Export compliance crosswalk via `appsec_crosswalk` (`asvs_version: "asvs_v5"` or `"asvs_v4"`) and secret-masked SARIF via `appsec_sarif` (`out: "<state_dir>/artifacts/report.sarif"`).
   - Run `appsec_gate` (`fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`, `baseline`, `new_only`). *(Publishing gate results via `--publish` is CLI-only: `appsec gate --publish`.)*
   - For multi-repo rollups, call `appsec_portfolio` (`projects`, `cve`, `deny_license`, `dsse: true`).
   - For baseline promotion, justified OpenVEX `not_affected` authoring, or cross-scanner deduplication, follow [references/baseline-vex-triage.md](references/baseline-vex-triage.md).
4. **Remediation Previews, Developer Handoff & Cockpit UI**:
   - Verify built-in rule closure with `appsec_verify_fix` (`project`, `finding_id` or `rule_id` + `file`) and preview branchless diffs + DSSE closure attestations with `appsec_remediate` (`project`, `finding_id`, `verify: true`, `dsse: true`).
   - **If the user explicitly requests applying a verified fix or installing CI YAML**, follow [references/remediation-pr-handoff.md](references/remediation-pr-handoff.md) (`appsec_ci_init` `dry_run: true` + explicit consent + standard edit tools).
   - For interactive governance, four-eyes RBAC approvals, or Loopback DAST (`127.0.0.1`) when `APPSEC_INFRA_SOURCE` is set, call `appsec_cockpit_url` (`project`, `start: true`); when finished, call `appsec_cockpit_stop` (`project`, `state_dir`).

## Specialized Audit Workflows

Route focused deep dives to the 10 companion skills (**one skill per run; never auto-chain**):

| When the focus is... | Invoke Skill |
| --- | --- |
| Architecture, Crown Jewels, DFDs, and STRIDE abuse cases | `threat-model` |
| Route/GraphQL/gRPC authorization, IDOR/BOLA, tenant isolation, OpenAPI `API3`/`API9` | `authz-idor-matrix` |
| Polyglot source-to-sink dataflows (SQLi, RCE, SSRF, XSS/SSTI, Zip-Slip, XXE) | `taint-sink-audit` |
| Concurrency races (TOCTOU, double-spend), idempotency, state machines | `business-logic-race` |
| Password KDFs, CSPRNG, JWT/sessions, TLS & redacted `SecretReceipt` hygiene | `crypto-secrets-audit` |
| CI/CD, Docker/K8s RBAC/NetworkPolicy/seccomp, Terraform/IAM, SLSA/Sigstore provenance | `iac-cicd-supply-chain` |
| AI/LLM Top 10, `.mcp.json`/agent rules, 5-family MCP red-teaming | `ai-mcp-security` |
| Full OWASP Top 10, API Top 10, ASVS 4.0/5.0 (`V9`/`V10` OAuth/OIDC), WSTG & Crosswalk | `owasp-asvs-wstg` |
| Branch/PR security diff, `appsec_verify_fix` closure, `reintroduced` regressions | `pr-security-review` |
| Custom Semgrep/AST variant rules & fixtures in `<state_dir>/artifacts/` | `variant-rule-author` |

## Final Output

Write any consolidated summary inside `<state_dir>/artifacts/appsec-cockpit-<scope>.md` following the standardized finding schema in [references/audit-standards.md](references/audit-standards.md). Stop after reporting severity/KEV/EPSS/SLA counts, ASVS/gate verdicts, `<state_dir>/artifacts/` paths, Cockpit UI status, and Next Steps.
