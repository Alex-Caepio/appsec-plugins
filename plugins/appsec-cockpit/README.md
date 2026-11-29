# AppSec Cockpit (`appsec-cockpit`)

Dual-compatible **Claude Code**, **Codex CLI**, and **Google Antigravity** application security plugin providing **14 stdio JSON-RPC 2.0 MCP tools**, **13 headless `appsec` CLI commands**, **11 read-only audit skills**, **11 slash commands**, **11 read-only subagents**, tri-host safety hooks, and the local **AppSec Cockpit Web UI** (`http://127.0.0.1:18766/`).

## Key Capabilities (P0–P7)

- **Strictly Read-Only Target Boundary**: Zero writes inside inspected target repositories (`--project`); all SQLite databases, snapshots, SARIF/crosswalk exports, remediation diffs, DSSE attestations, and audit artifacts reside outside `--project` under `$APPSEC_STATE_DIR` (`$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`).
- **Redacted Secret Hygiene**: `pre-read-edit` and `pre-bash` hooks block direct reads/exfiltration of raw `.env*`, `*.key`, `*.pem`, `credentials.json`, and `secrets/`, routing checks through redacted `SecretReceipt` SHA-256 fingerprints while permitting clean `.env.example`/template schemas.
- **Polyglot AST, Secret & SBOM Scanning**: 13-language AST/code-graph scanning, taint/authz signals, offline lockfile & sibling manifest SPDX license extraction, CycloneDX/OpenVEX filtering (`--vex`, `--ignore-vex-not-affected`), baseline differential tracking (`--baseline`, `--new-only`), and optional scanner presets.
- **AI/MCP, IaC/CI-CD, OCI & ELF Audits**: Static inspection of `.mcp.json`, `.codex/config.toml`, `.claude/settings*.json`, agent prompts (`LLM01`–`LLM10`), GitHub/GitLab/CircleCI/Azure/Jenkins pipelines, Docker/Compose/K8s/Helm/Kustomize/Terraform/Pulumi/Bicep/CloudFormation/Ansible (`A05`/`A08`), 5-family MCP red-teaming (`schema_tool_poisoning`, `indirect_prompt_injection`, `canary_prompt_leakage`, `tool_arg_command_injection`, `excessive_agency`), and pure-Rust OCI image tarball & ELF hardening (`NX`, `RELRO`, `PIE`, stack canary) inspection in `ai_iac_audit`.
- **OWASP ASVS 4.0/5.0 & Compliance Crosswalk**: Evaluates ASVS 4.0 (`V1`–`V14`) and ASVS 5.0 (`V1`–`V17`, `ASVS5-*`), WSTG checks, `auto_proof_link` evidence tracking, provenance-pinned SARIF 2.1.0, CISA KEV / FIRST EPSS / OSV threat-intel triage, severity SLAs (`7d`/`14d`/`30d`/`90d`), and Compliance Crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`).
- **PR Differential Policy Gate & CI Templates**: Combined scan + domain-audit + OWASP/signoff gate (`appsec gate`) with `--base`, `--target`, `--baseline`, `--new-only`, `--fail-on`, `--max-open`, `--fail-on-kev`, `--fail-on-sla-breach`, `--fail-on-epss`, `--deny-license`, `--publish` (exits `2` on breach), plus GitHub Actions / GitLab CI templates (`appsec ci-init`).
- **Closed-Loop Auto-Remediation & Four-Eyes RBAC**: Proposes branchless unified diffs (`--project` untouched), verifies patches in a detached temporary sandbox (`--verify`), enforces RBAC + four-eyes approvals (`admin`, `security_reviewer`, `developer`, `viewer`) for `suppression`, `accepted_risk`, triage rules, and `remediation_closure`, and signs **Ed25519 DSSE / in-toto closure attestations** (`--dsse`).
- **Multi-Repo Portfolio, Loopback DAST & Cockpit Web UI**: Cross-repo risk heatmap, CVE/package/SPDX-license rollup with 1-click DSSE portfolio sign-off (`appsec portfolio --dsse`), loopback-only DAST probes (`127.0.0.1` / `localhost` / `::1`), and interactive Web UI at `http://127.0.0.1:18766/`.

## Installation

### Claude Code

```bash
claude plugin marketplace add Alex-Caepio/appsec-plugins
claude plugin install appsec-cockpit@appsec-plugins --scope user
```

Local checkout validation & launch:

```bash
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit
claude --plugin-dir ./plugins/appsec-cockpit
```

### Codex CLI

```bash
codex plugin marketplace add https://github.com/Alex-Caepio/appsec-plugins.git
codex plugin add appsec-cockpit@appsec-plugins
codex plugin list --json
```

### Release Binaries & Thin-Repository Launcher

This repository stays lightweight (no compiled ELF binaries committed in Git). On first invocation, `./scripts/run-appsec-cockpit` resolves `appsec-cockpit` and `infra-engine` in order:

1. Explicit overrides (`APPSEC_INFRA_ENGINE` for `infra-engine`, or bundled `./bin/` in release archives)
2. User cache (`~/.local/share/appsec-cockpit/v0.1.1/bin/`)
3. `PATH` lookup (`infra-engine --help` supporting `appsec`)
4. SHA-256-verified download from GitHub Releases (`v0.1.1`, fail-closed when `APPSEC_OFFLINE=1` or on digest mismatch)

## MCP Tools (14)

| Tool | Purpose |
| --- | --- |
| `appsec_status` | Report `appsec-cockpit` version, resolved `infra-engine`, external `$APPSEC_STATE_DIR`, and project posture |
| `appsec_ensure_engine` | Verify or provision the SHA-256-pinned `infra-engine` binary |
| `appsec_scan` | Run deterministic code-graph, redacted secret, SBOM/license, and optional preset scans |
| `appsec_domain_audit` | Run AI/MCP and IaC/CI-CD static configuration audits (`ai_mcp`, `iac_cicd`, `all`) |
| `appsec_redteam` | Run sandboxed 5-family adversarial MCP/agent red-team probes (optional stdio allowlist) |
| `appsec_crosswalk` | Export ASVS 4.0/5.0 & Compliance Crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`) |
| `appsec_sarif` | Export secret-masked, provenance-pinned SARIF 2.1.0 (`asvs_v4` / `asvs_v5`, `--new-only`, VEX) |
| `appsec_verify_fix` | Verify structural fix closure and regression status for a rule, file, or finding ID |
| `appsec_remediate` | Propose branchless unified diff, run detached sandbox verification, and emit DSSE attestation |
| `appsec_gate` | Run combined PR/release differential policy gate (preserves exit code `2` cleanly in JSON) |
| `appsec_portfolio` | Aggregate multi-repo AppSec posture, SBOM/CVE/license exposure, and optional DSSE sign-off |
| `appsec_sync_threat_intel` | Synchronize CISA KEV, FIRST EPSS, and OSV feeds (canonical HTTPS or offline bundle) |
| `appsec_ci_init` | Generate GitHub Actions or GitLab CI PR-gating workflow templates |
| `appsec_cockpit_url` | Check or start the Cockpit Web UI (`http://127.0.0.1:18766/`) using external `$APPSEC_STATE_DIR` (set `APPSEC_INFRA_SOURCE` if `harness/web` assets live outside the resolved `infra-engine` tree) |

> **Target Path Rule**: Always pass explicit `project: "<repo-root>"` when calling MCP tools from Claude Code or Codex CLI so tools never target plugin cache directories.

## Headless `appsec` CLI (13 Subcommands)

Run via `infra-engine appsec <command>` or `./scripts/run-appsec-cockpit appsec <command>`:

```bash
infra-engine appsec scan --project /path/to/repo --standard asvs_v5 --state-dir /tmp/appsec-state
infra-engine appsec domain-audit --project /path/to/repo --mode all --state-dir /tmp/appsec-state
infra-engine appsec redteam --project /path/to/repo --state-dir /tmp/appsec-state
infra-engine appsec crosswalk --project /path/to/repo --standard asvs_v5 --format md
infra-engine appsec sarif --project /path/to/repo --standard asvs_v5 --new-only --out /tmp/appsec-state/report.sarif
infra-engine appsec verify-fix --project /path/to/repo --rule-id CWE-89 --file src/UserController.php
infra-engine appsec remediate --project /path/to/repo --finding-id F-1 --verify --dsse
infra-engine appsec gate --project /path/to/repo --base origin/main --fail-on high --fail-on-kev --fail-on-sla-breach
infra-engine appsec ci-init --platform github
infra-engine appsec poll-integrations --project /path/to/repo --dry-run
infra-engine appsec retry-integrations --state-dir /tmp/appsec-state --dry-run
infra-engine appsec sync-threat-intel --feeds cisa_kev,first_epss,osv_dev --state-dir /tmp/appsec-state
infra-engine appsec portfolio --project /path/to/repo1 --project /path/to/repo2 --dsse
```

## Skills, Commands & Subagents (11 Each)

| Name | Focus |
| --- | --- |
| `appsec-cockpit` | Master end-to-end AppSec Cockpit workflow (scan, ASVS 5.0, gate, DSSE remediation, portfolio, Web UI) |
| `threat-model` | Trust boundaries, multi-service overlays, assets, Threat Dragon DFD alignment & STRIDE |
| `authz-idor-matrix` | Route/resolver authorization matrix, IDOR/BOLA, RBAC/ABAC & tenant isolation |
| `taint-sink-audit` | Untrusted source-to-sink dataflow (SQLi, RCE, SSRF, XSS/SSTI, Zip-Slip, XXE, deserialization) |
| `business-logic-race` | TOCTOU races, double-spend, idempotency bypasses, numeric bounds & state-machine skips |
| `crypto-secrets-audit` | KDFs, CSPRNG, JWT/sessions, TLS & redacted `SecretReceipt` hygiene |
| `iac-cicd-supply-chain` | Docker/Compose/K8s/Helm/Terraform/Pulumi/Bicep & GitHub/GitLab/CI supply-chain risks |
| `ai-mcp-security` | OWASP LLM Top 10 (`LLM01`–`LLM10`), `ASVS5-V1.3.1` & 5-family MCP red-team probes |
| `owasp-asvs-wstg` | OWASP Top 10:2021, API Top 10:2023, ASVS 4.0/5.0, WSTG, Compliance Crosswalk & KEV/EPSS |
| `pr-security-review` | Branch/PR security diff, `verify_fix` closure, differential gate & `reintroduced` checks |
| `variant-rule-author` | Read-only Semgrep/AST variant rules & positive/negative fixtures in `$APPSEC_STATE_DIR` |

## Tri-Host Lifecycle Hooks

`hooks/hooks.json` (Claude Code) and `hooks/codex-hooks.json` (Codex CLI) route lifecycle checks through `./scripts/run-appsec-cockpit hook <host> <event>`:

- `session-start` & `user-prompt` — advertise read-only AppSec custody & external `$APPSEC_STATE_DIR` boundaries when AppSec state is active.
- `pre-bash` — deny raw secret exfiltration (`cat .env`, SSH keys, PEMs) and commands writing AppSec audit state inside `--project`.
- `pre-read-edit` — deny direct `Read` calls on raw secret files while keeping `.env.example`/templates inspectable.
- `pre-write-edit` — keep target repositories read-only while permitting artifacts inside external `$APPSEC_STATE_DIR`.
- `pre-subagent`, `post-write-edit`, `post-subagent`, `subagent-stop`, `stop` — track loop breakers and subagent custody cleanly.

## License

Apache-2.0 — see [LICENSE](LICENSE).
