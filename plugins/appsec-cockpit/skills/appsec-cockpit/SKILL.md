---
name: appsec-cockpit
description: "Flagship read-only AppSec Cockpit workbench covering 15 MCP tools, headless CLI, and Cockpit UI: SAST/secrets/SBOM scans, AI/MCP red-teaming, ASVS 4.0/5.0 crosswalks, SARIF/OpenVEX/baselines, PR gates, sandboxed DSSE remediation previews, portfolio rollups, and post-audit developer-approved fix handoff. Use for end-to-end AppSec orchestration, Cockpit UI, CI templates, or multi-repo posture. Don't use for a focused ASVS audit (owasp-asvs-wstg), branch diff review (pr-security-review), single-domain deep dive, or routine feature coding."
argument-hint: "[scan | gate | remediate <finding-id> | crosswalk | portfolio | baseline | ui | handoff | <target-path>]"
allowed-tools: Read, Grep, Glob, Write, Agent, WebFetch, WebSearch
---

# AppSec Cockpit

Orchestrate end-to-end application security posture scans, policy gates, baseline/VEX triage, sandbox-verified remediation previews, multi-repo portfolio rollups, and developer-approved remediation handoffs without writing inside the target repository during audits.

## Custody, State & Tool Contracts (MANDATORY)

Read [references/audit-standards.md](references/audit-standards.md) for full rules and exact schemas. Core invariants:
- **Explicit `project` root**: Always pass `project: "<repo-root>"` to `appsec_*` MCP tools (never `"."` inside plugin cache directories).
- **External `<state_dir>` resolution**: Call `appsec_status` (`project: "<repo-root>"`) and read the concrete `state_dir` path returned in JSON. Write all artifacts under **`<state_dir>/artifacts/`** (never double-nest `<state_dir>/projects/<id>/` and never write inside `<target>`).
- **Read-only audit boundary**: Audits never modify `<target>`, execute target hooks/builds/untrusted MCP commands, or directly read raw `.env*`, `*.key`, `*.pem`, `credentials.json`, or `secrets/` files (route secret checks through `appsec_scan` `secret_audit.receipts`).
- **Headless CLI**: When running terminal commands from an audited repo CWD, invoke `appsec-cockpit` on `$PATH` or `<plugin-root>/scripts/run-appsec-cockpit` (never rely on a relative `scripts/run-appsec-cockpit` path from CWD).

## Core Capability Surface (`15` MCP Tools vs Headless CLI)

| Capability | MCP Tool | Headless CLI / UI Surface |
| --- | --- | --- |
| **Engine & Posture** | `appsec_ensure_engine`, `appsec_status` | `appsec-cockpit ensure-engine` / `status` (resolves `state_dir` & engine SHA-256) |
| **Polyglot Scan & Secrets** | `appsec_scan` (`standard: asvs_v4\|asvs_v5`, `baseline`, `new_only`, `vex`, `presets`) | `appsec scan` (13-language AST/taint, redacted `SecretReceipt`, SBOM/SPDX) |
| **AI/MCP & IaC/CI-CD Audit** | `appsec_domain_audit` (`mode: ai_mcp\|iac_cicd\|all`) | `appsec domain-audit` (static AI/MCP & IaC/CI-CD config audit) |
| **MCP Red-Team** | `appsec_redteam` (`probe_live`, `stdio_allowlist`, `families`, `timeout`) | `appsec redteam` (5 probe families; require `stdio_allowlist` for live probing) |
| **OWASP Crosswalk & SARIF** | `appsec_crosswalk` (`asvs_version` defaults `asvs_v4`), `appsec_sarif` | `appsec crosswalk` / `sarif` (ASVS 4.0/5.0 to NIST SSDF, PCI-DSS v4, SOC2, ISO 27001) |
| **Threat Intel & CI Init** | `appsec_sync_threat_intel`, `appsec_ci_init` (`platform`, `project?`, `out?`, `dry_run?`) | `appsec sync-threat-intel` / `ci-init` (KEV/EPSS/OSV sync & GitHub/GitLab YAML) |
| **PR Gate & Fix Verification** | `appsec_gate` (`fail_on`, `fail_on_kev`, `fail_on_epss`, `fail_on_sla_breach`, `deny_license`), `appsec_verify_fix` | `appsec gate --publish` (CLI-only publish), `appsec verify-fix`, `poll-integrations`, `retry-integrations` |
| **Remediation & Portfolio** | `appsec_remediate` (`verify`, `dsse`), `appsec_portfolio` (`projects`, `dsse`, `cve`, `deny_license`) | `appsec remediate` / `portfolio` (detached external sandbox + Ed25519 DSSE attestations) |
| **Interactive Cockpit UI** | `appsec_cockpit_url`, `appsec_cockpit_stop` | `appsec-cockpit serve start\|stop`, Antigravity `ui://appsec-cockpit/cockpit.html`, Cockpit Loopback DAST (`appsec dast`) |

## Procedure

1. **Resolve Engine & External State**:
   - Call `appsec_status` (`project: "<repo-root>"`) and inspect `engine_ready` and `state_dir`. If `engine_ready` is false, call `appsec_ensure_engine`.
   - For monorepos or large repositories, follow [references/monorepo-scoping.md](references/monorepo-scoping.md) to partition by service/workspace or differential refs.
   - Optionally call `appsec_sync_threat_intel` (`preset: "canonical"` or `"offline"`) when threat intel needs refreshing.
2. **Run Core Scans & Domain Audits**:
   - Run `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, optional `base`, `target`, `baseline`, `new_only`, `presets`, `vex`, `ignore_vex_not_affected`).
   - Run `appsec_domain_audit` (`project: "<repo-root>"`, `mode: "all"`).
   - If AI/MCP manifests or prompts exist, run `appsec_redteam` (`project: "<repo-root>"`, `probe_live: false` unless explicit `stdio_allowlist` servers are authorized).
3. **Evaluate Compliance, Baselines & Gates**:
   - Export compliance crosswalk via `appsec_crosswalk` (`asvs_version: "asvs_v5"` or `"asvs_v4"`) and secret-masked SARIF via `appsec_sarif` (`out: "<state_dir>/artifacts/report.sarif"`).
   - Run `appsec_gate` (`fail_on`, `fail_on_kev`, `fail_on_sla_breach`, `fail_on_epss`, `deny_license`, `baseline`, `new_only`). Note: CLI `appsec gate --publish` is used in headless CI publishing, not MCP `appsec_gate`.
   - For multi-repo rollups, call `appsec_portfolio` (`projects`, `cve`, `deny_license`, `dsse: true`).
   - For baseline promotion, justified OpenVEX `not_affected` authoring, or cross-scanner deduplication, follow [references/baseline-vex-triage.md](references/baseline-vex-triage.md).
4. **Remediation Previews, Developer Handoff & Cockpit UI**:
   - Verify built-in rule closure with `appsec_verify_fix` (`project`, `finding_id` or `rule_id` + `file`).
   - Preview branchless diffs and DSSE closure attestations with `appsec_remediate` (`project`, `finding_id`, `verify: true`, `dsse: true`).
   - **If the user explicitly requests applying a verified fix or installing CI YAML**, follow [references/remediation-pr-handoff.md](references/remediation-pr-handoff.md) (explicit consent -> apply diff -> run project tests -> `appsec_verify_fix` -> PR summary).
   - For interactive governance, four-eyes RBAC approvals, or Loopback DAST (`127.0.0.1`), call `appsec_cockpit_url` (`project`, `start: true`); when finished, call `appsec_cockpit_stop` (`project`, `state_dir`).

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
