# appsec-plugins

Dual-compatible **AppSec Cockpit** plugin marketplace & native extension suite for **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity** extracted from `AI-Infrastructure`.

> **Thin Repository Policy**: No compiled ELF binaries are committed to Git (`target/`, `dist/`, `*.tar.gz`, `*.zip`, `plugins/*/bin/`, `antigravity/*/bin/` are gitignored). Prebuilt binaries and the Antigravity `.zip` extension ship via GitHub Releases (`v0.1.0`) and are verified by SHA-256 at runtime.

## Quick Installation

### 1. Claude Code

```bash
claude plugin marketplace add Alex-Caepio/appsec-plugins
claude plugin install appsec-cockpit@appsec-plugins --scope user
```

Local checkout validation & testing:

```bash
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit
claude --plugin-dir ./plugins/appsec-cockpit
```

### 2. Codex CLI

```bash
codex plugin marketplace add https://github.com/Alex-Caepio/appsec-plugins.git
codex plugin add appsec-cockpit@appsec-plugins
codex plugin list --json
```

Or register a local checkout:

```bash
codex plugin marketplace add .
codex plugin add appsec-cockpit@appsec-plugins
```

### 3. Google Antigravity Extensions

```bash
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.0/appsec-cockpit-antigravity.zip
```

Or validate & build from a local checkout:

```bash
agy plugin validate --strict ./antigravity/marketplace.json
./antigravity/build-antigravity.sh --install --dist-dir ./dist
agy plugin list --json
```

### 4. Release Binaries & Environment Overrides

Prebuilt Linux `x86_64` archives attached to `v0.1.0`:

- `infra-engine-v0.1.0-linux-x86_64.tar.gz` — core polyglot AppSec & Cockpit engine (`infra-engine`)
- `appsec-cockpit-v0.1.0-linux-x86_64.tar.gz` — lightweight MCP/hook/CLI wrapper (`appsec-cockpit`)
- `appsec-cockpit-antigravity.zip` — self-contained Antigravity Extension bundle

Launcher resolution (`plugins/appsec-cockpit/scripts/run-appsec-cockpit`):

1. Bundled `bin/` (when installed from a release archive) or `APPSEC_INFRA_ENGINE=/path/to/infra-engine`
2. User binary cache (`~/.local/share/appsec-cockpit/v0.1.0/bin/`)
3. System `PATH` (`infra-engine` supporting `appsec`)
4. SHA-256-verified GitHub Release download (fail-closed if `APPSEC_OFFLINE=1` or SHA-256 mismatches), with `--offline --locked` Cargo source fallback for `appsec-cockpit`

## Architecture & Isolation Guarantees

- **Zero Target-Repo Writes**: All SQLite databases, snapshots, SARIF/crosswalk exports, remediation patches, and DSSE attestations are written outside `--project` under `$APPSEC_STATE_DIR` (`$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`). Attempts to place `state_dir` inside the inspected repository fail closed.
- **Redacted Secret Handling**: Hooks block direct raw reads/exfiltration of `.env*`, `*.key`, `*.pem`, `credentials.json`, and `secrets/` while allowing clean `.env.example`/template schemas. Secret findings expose redacted SHA-256 fingerprints (`SecretReceipt`), key names, and `file:line` only.
- **Untrusted Target Defense**: Target `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, and fixtures are inspected statically as data—never executed or trusted as policy.

## MCP Tool Catalog (`14` Tools)

Stdio JSON-RPC 2.0 MCP server (`run-appsec-cockpit mcp`):

| # | MCP Tool | Capabilities & Key Parameters |
| --- | --- | --- |
| 1 | `appsec_status` | Reports `appsec-cockpit` version, resolved `infra-engine`, external `$APPSEC_STATE_DIR`, and project posture (`project`, `state_dir?`) |
| 2 | `appsec_ensure_engine` | Checks or downloads/verifies SHA-256-pinned `infra-engine` (`check_only?`) |
| 3 | `appsec_scan` | Deterministic 13-language AST/code-graph, redacted secret, SBOM/license, and preset scan (`project`, `base?`, `target?`, `baseline?`, `new_only?`, `presets?`, `standard?`) |
| 4 | `appsec_domain_audit` | Static AI/MCP (`LLM01`–`LLM10`) and IaC/CI-CD (`A05`/`A08`) audit (`project`, `mode?`) |
| 5 | `appsec_redteam` | Sandboxed 5-family MCP red-team probes (`schema_tool_poisoning`, `indirect_prompt_injection`, `canary_prompt_leakage`, `tool_arg_command_injection`, `excessive_agency`) (`project`, `probe_live?`) |
| 6 | `appsec_crosswalk` | OWASP ASVS 4.0 (`V1`–`V14`) & 5.0 (`V1`–`V17`, `ASVS5-*`) + Compliance Crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`) (`project`, `asvs_version?`) |
| 7 | `appsec_sarif` | Secret-masked, provenance-pinned SARIF 2.1.0 export (`project`, `base?`, `baseline?`, `new_only?`, `ignore_vex_not_affected?`, `out?`) |
| 8 | `appsec_verify_fix` | Structural closure and regression check for a rule/file/finding (`project`, `finding_id?`, `rule_id?`, `file?`) |
| 9 | `appsec_remediate` | Propose branchless unified diff (`--project` untouched), optional detached sandbox verification (`verify`), and Ed25519 DSSE closure attestation (`dsse`) |
| 10 | `appsec_gate` | Combined scan + domain-audit + OWASP/posture + signoff PR policy gate (`base?`, `target?`, `baseline?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `fail_on_kev?`, `fail_on_epss?`, `deny_license?`, `fail_on_sla_breach?`) |
| 11 | `appsec_portfolio` | Multi-repo risk heatmap, cross-repo SBOM/CVE/SPDX-license rollup, and optional DSSE portfolio sign-off (`projects?`, `cve?`, `deny_license?`, `dsse?`) |
| 12 | `appsec_sync_threat_intel` | Sync CISA KEV, FIRST EPSS, and OSV feeds (`state_dir?`, `preset?`) |
| 13 | `appsec_ci_init` | Generate GitHub Actions or GitLab CI PR-gate YAML workflow (`platform`, `out?`, `dry_run?`) |
| 14 | `appsec_cockpit_url` | Check or start the local Cockpit Web UI (`http://127.0.0.1:18766/`) backed by external `$APPSEC_STATE_DIR` (`project`, `port?`, `start?`) |

> **Important**: Always pass explicit `project` paths pointing to the target repository (not `"."` inside plugin cache directories).

## Headless `appsec` CLI (`13` Commands)

Exposed by `infra-engine appsec <command>` and passed through by `appsec-cockpit appsec <command>`:

| Command | Summary |
| --- | --- |
| `scan` | Deterministic headless code-graph, redacted secret, SBOM/license, VEX & baseline scan (`--format json\|sarif`, `--standard asvs_v4\|asvs_v5`) |
| `domain-audit` | Static AI/MCP and IaC/CI-CD configuration audit (`--mode ai_mcp\|iac_cicd\|all`) |
| `redteam` | Sandboxed adversarial MCP/agent red-team probes (`--allow-sandbox`, `--no-sandbox`, `--execute-stdio-probes`) |
| `crosswalk` | Multi-framework compliance crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`; `--format json\|md`) |
| `sarif` | Secret-masked, provenance-pinned SARIF 2.1.0 report (`--base`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`) |
| `verify-fix` | Structural closure & regression status check for `--rule-id` + `--file` (`--target work\|pr:N\|commit:<sha>`) |
| `remediate` | Branchless unified-diff remediation preview, detached sandbox `--verify`, and signed `--dsse` closure attestation |
| `gate` | Combined scan + domain-audit + OWASP/posture + signoff PR policy gate (`--fail-on`, `--max-open`, `--fail-on-kev`, `--fail-on-sla-breach`, `--fail-on-epss`, `--deny-license`, `--publish`; exits `2` on breach) |
| `ci-init` | Generate GitHub Actions or GitLab CI PR-gating YAML template (`--platform github\|gitlab`) |
| `poll-integrations` | Poll configured external ticketing/PR integrations and reconcile state |
| `retry-integrations` | Retry due integration webhook/API deliveries from the dispatch queue |
| `sync-threat-intel` | Synchronize CISA KEV, FIRST EPSS, and OSV threat intelligence feeds (`--preset canonical\|offline`, `--bundle`) |
| `portfolio` | Multi-repo posture, cross-repo SBOM/CVE/license rollup, compliance aggregation, and `--dsse` sign-off (`--format json\|md\|dsse\|intoto`) |

## Cockpit Web UI (`http://127.0.0.1:18766/`)

Start or retrieve the live Web UI via MCP (`appsec_cockpit_url` with `project`, `start: true`) or CLI (set `APPSEC_INFRA_SOURCE=/path/to/AI-Infrastructure` if `harness/web` assets are outside the resolved `infra-engine` tree):

```bash
./plugins/appsec-cockpit/scripts/run-appsec-cockpit serve start --project /path/to/repo --port 18766
```

Capabilities inside the Cockpit Web UI:

- **Overview & Governance**: Risk posture KPIs, RBAC (`admin`, `security_reviewer`, `developer`, `viewer`) + four-eyes approvals (`finding_triage`, `policy_rule`, `remediation_closure`), audit log, and **Loopback DAST Probe Runner** (`POST /api/projects/{id}/dast-probe` for `xss_canary`, `sql_error`, `ssti`, `open_redirect`, `cors`, `security_headers`, `ssrf_oob` against loopback targets only).
- **Findings & Auto-Remediation Workbench**: Severity/KEV/EPSS/SLA triage, redacted `SecretReceipt` inspection, **Propose Fix Diff** -> **Sandbox Verify & Attest** -> **Four-Eyes Approval** -> **Signed DSSE Closure Verification modal**.
- **OWASP ASVS 4.0/5.0 & Compliance Crosswalk**: Interactive `V1`–`V14` / `V1`–`V17` control matrices, `auto_proof_link` evidence badges, and `nist_ssdf` / `pci_dss_v4` / `soc2` / `iso_27001` rollups.
- **Cross-Repo Portfolio**: Searchable repository risk & unique-issues heatmap, cross-repo CVE/package/SPDX-license filter, and 1-click DSSE/in-toto portfolio sign-off export.

## Repository Layout

```text
appsec-plugins/
├── .claude-plugin/marketplace.json       # Claude Code marketplace catalog
├── .agents/plugins/marketplace.json      # Codex CLI marketplace catalog
├── antigravity/                          # Native Google Antigravity extension & zip packager
│   ├── marketplace.json
│   ├── build-antigravity.sh
│   └── appsec-cockpit/
├── plugins/appsec-cockpit/               # Dual Claude Code + Codex CLI plugin
│   ├── .claude-plugin/plugin.json
│   ├── .codex-plugin/plugin.json
│   ├── .mcp.json / .codex-mcp.json
│   ├── hooks/{hooks.json,codex-hooks.json}
│   ├── assets/{logo.svg,icon.png}
│   ├── scripts/run-appsec-cockpit
│   ├── skills/<11 skills>/SKILL.md
│   ├── commands/<11 commands>.md
│   ├── agents/<11 agents>.md
│   └── src/                              # Standalone Rust MCP + tri-host hook + engine locator
├── LICENSE                               # Apache-2.0
└── README.md
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
