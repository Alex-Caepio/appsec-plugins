# appsec-plugins

A standalone, multi-platform **AppSec Cockpit** plugin marketplace and native extension suite for **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity** extracted from `AI-Infrastructure`.

**AppSec Cockpit** turns any target repository into a **strictly read-only audit target** while delivering end-to-end application security workflows through **14 stdio JSON-RPC 2.0 MCP tools**, **13 headless CLI subcommands**, **11 security audit skills**, **11 slash commands**, **11 read-only subagents**, **tri-host lifecycle safety hooks**, and the local **AppSec Cockpit Web UI**.

> **Thin Repository Policy**: No compiled ELF binaries or release archives are committed to Git (`target/`, `dist/`, `*.tar.gz`, `*.zip`, `plugins/*/bin/`, `antigravity/*/bin/` are gitignored). Prebuilt Linux `x86_64` binaries and the self-contained Antigravity extension archive are distributed via [**GitHub Release `v0.1.1`**](https://github.com/Alex-Caepio/appsec-plugins/releases/tag/v0.1.1) and verified by **SHA-256** at runtime.

---

## Table of Contents

- [AppSec Cockpit Web UI Showcase](#appsec-cockpit-web-ui-showcase)
- [Core Capabilities](#core-capabilities)
- [Quick Installation](#quick-installation)
  - [Claude Code](#1-claude-code)
  - [OpenAI Codex CLI](#2-openai-codex-cli)
  - [Google Antigravity](#3-google-antigravity)
  - [Release Binaries & Auto-Download Resolution](#4-release-binaries--auto-download-resolution)
- [Security & Isolation Architecture](#security--isolation-architecture)
- [MCP Tool Reference (`14` Tools)](#mcp-tool-reference-14-tools)
- [Headless CLI Reference](#headless-cli-reference)
- [Skills, Slash Commands & Read-Only Subagents (`11` Each)](#skills-slash-commands--read-only-subagents-11-each)
- [Tri-Host Lifecycle Hooks](#tri-host-lifecycle-hooks)
- [Release Checksums (`v0.1.1`)](#release-checksums-v010)
- [Repository Layout & Validation](#repository-layout--validation)
- [License](#license)

---

## AppSec Cockpit Web UI Showcase

Launch the local Cockpit UI directly from chat via MCP (`appsec_cockpit_url` with `project` and `start: true`) or from the terminal (`run-appsec-cockpit serve start --project /path/to/repo --port 18766`). All state stays in external `$APPSEC_STATE_DIR` (`--state-dir`), leaving the audited repository untouched.

### 1. Security Posture & Release Sign-Off Gate

Tracks unique deduplicated vs. raw findings, severity breakdown (`Critical` / `High` / `Medium` / `Low`), SLA aging, redacted secret receipts (`Blocked` / `Warnings`), ASVS control readiness, and interactive release gate blockers (`RELEASE SIGN-OFF: BLOCKED`), with 1-click **Export Sign-Off**, **Sign-Off (DSSE)**, **Sign-Off (in-toto)**, and **Verify Attestation** actions.

![AppSec Cockpit Posture & Release Sign-Off Overview](docs/screenshots/01-posture-overview.png)

### 2. Findings Workbench & Detached Sandbox Auto-Remediation

Correlates findings across scanners (`infra-graph`, `secret-audit`, `ai-mcp-audit`, `mcp-redteam`), annotates each issue with **CWE**, **OWASP Top 10:2021**, **API Top 10:2023**, **LLM Top 10**, **ASVS**, and **WSTG** tags, and runs **Propose Fix Diff → Sandbox Verify & Attest → Ed25519 DSSE Closure Verification** against a detached temporary sandbox copy (`Target files untouched`) with explicit regression check visibility.

![AppSec Cockpit Findings Workbench and Detached Sandbox Auto-Remediation](docs/screenshots/02-findings-remediation.png)

### 3. OWASP ASVS 4.0 / 5.0 & Compliance Crosswalk

Evaluates **OWASP ASVS 4.0** (`V1`–`V14`) and **ASVS 5.0** (`V1`–`V17`, including `ASVS5-*` agentic and supply-chain controls), linking live findings, regression proof telemetry (`Proofs: pass / fail`), and CWE identifiers directly into cross-framework compliance readiness across **NIST SSDF SP 800-218**, **PCI-DSS v4.0**, **SOC 2 Trust Services**, and **ISO/IEC 27001:2022 Annex A**, with Markdown, JSON, and DSSE exports.

![AppSec Cockpit OWASP ASVS 5.0 and Compliance Crosswalk](docs/screenshots/03-owasp-asvs-crosswalk.png)

### 4. Multi-Repository Portfolio Rollup & Risk Heatmap

Aggregates AppSec posture across multiple standalone or monorepo projects (`works without system.json`), surfacing a searchable repository risk & deduplication heatmap, cross-repo **CVE / Package / SPDX License** filtering, cross-repository compliance readiness rollup, and **1-Click DSSE Portfolio Sign-Off**.

![AppSec Cockpit Multi-Repository Portfolio Rollup and Risk Heatmap](docs/screenshots/04-portfolio-rollup.png)

---

## Core Capabilities

- **Strictly Read-Only Target Boundary**: Never writes, edits, creates temporary artifacts, or runs package/build hooks inside the audited repository (`--project`). All SQLite databases, snapshots, SARIF exports, compliance crosswalks, remediation diffs, and DSSE attestations live under external `$APPSEC_STATE_DIR`.
- **Polyglot SAST, Redacted Secrets & SBOM / VEX**:
  - 13-language tree-sitter AST & code-graph sink analysis (`infra-graph`).
  - Metadata-only redacted secret detection (`SecretReceipt` SHA-256 8-char prefix fingerprints + git-tracked exposure tracking; zero raw secret leaks in outputs, SARIF, or UI).
  - Offline lockfile & manifest SBOM + SPDX license extraction with CycloneDX/OpenVEX (`--vex`, `--ignore-vex-not-affected`), baseline suppression (`--baseline`, `--new-only`), and optional external scanner presets.
- **AI / MCP, IaC / CI-CD, OCI & ELF Security**:
  - Static auditing of `.mcp.json`, `.codex/config.toml`, `.claude/settings*.json`, and agent instructions against **OWASP LLM Top 10** (`LLM01`–`LLM10`).
  - 5-family MCP red-teaming (`schema_tool_poisoning`, `indirect_prompt_injection`, `canary_prompt_leakage`, `tool_arg_command_injection`, `excessive_agency`) with optional isolated stdio JSON-RPC allowlist probing.
  - IaC & pipeline auditing across GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, Jenkins, Docker/Compose, Kubernetes/Helm/Kustomize, Terraform, Pulumi, Bicep, CloudFormation, Ansible, plus OCI tarball & ELF hardening checks (`NX`, `RELRO`, `PIE`, stack canaries).
- **OWASP ASVS 4.0 / 5.0, Threat Intel & PR Policy Gate**:
  - Maps findings and proofs across **OWASP Top 10:2021**, **API Top 10:2023**, **ASVS 4.0** & **5.0**, **WSTG**, **NIST SSDF**, **PCI-DSS v4.0**, **SOC 2**, and **ISO/IEC 27001:2022**.
  - **CISA KEV**, **FIRST EPSS**, and **OSV** synchronization with severity SLA enforcement and PR/CI gating (`appsec gate` returning exit code `2` on policy breach), plus ready-to-use GitHub Actions and GitLab CI workflows (`appsec ci-init`).
- **Closed-Loop Remediation, Four-Eyes RBAC & Loopback DAST**:
  - Generates branchless unified fix diffs, verifies sink closure in a detached temporary sandbox copy in external `$APPSEC_STATE_DIR`, enforces RBAC (`admin`, `security_reviewer`, `developer`, `viewer`) + four-eyes approvals in the Cockpit UI, signs **Ed25519 DSSE / in-toto** closure & portfolio attestations, and provides loopback-only DAST probes inside the Cockpit Web UI.

---

## Quick Installation

### 1. Claude Code

Register the marketplace and install the plugin at user scope:

```bash
claude plugin marketplace add Alex-Caepio/appsec-plugins
claude plugin install appsec-cockpit@appsec-plugins --scope user
```

Or validate and run directly from a local clone:

```bash
git clone https://github.com/Alex-Caepio/appsec-plugins.git
cd appsec-plugins
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit
claude --plugin-dir ./plugins/appsec-cockpit
```

Invoke the main workflow via slash command:

```text
/appsec-cockpit
```

### 2. OpenAI Codex CLI

Add the marketplace and install `appsec-cockpit`:

```bash
codex plugin marketplace add https://github.com/Alex-Caepio/appsec-plugins.git
codex plugin add appsec-cockpit@appsec-plugins
codex plugin list --json
```

> Enable `[features].hooks = true` in `~/.codex/config.toml` (or pass `--enable hooks`) to activate lifecycle secret-read and custody guardrails in Codex CLI (`[features].codex_hooks` is deprecated).

Or register a local clone:

```bash
codex plugin marketplace add .
codex plugin add appsec-cockpit@appsec-plugins
```

### 3. Google Antigravity

Install directly from GitHub (auto-provisions SHA-256-verified Release binaries on first use):

```bash
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/tree/main/antigravity/appsec-cockpit
agy plugin list --json
```

Or install the self-contained offline `.zip` bundle from GitHub Release `v0.1.1` (prebuilt `appsec-cockpit` and `infra-engine` binaries already inside `bin/`):

```bash
curl -fsSLO https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/appsec-cockpit-antigravity.zip
echo "1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e  appsec-cockpit-antigravity.zip" | sha256sum -c -
mkdir -p ~/.gemini/config/plugins/appsec-cockpit
unzip -q appsec-cockpit-antigravity.zip -d ~/.gemini/config/plugins/appsec-cockpit
agy plugin list --json
```

Validate or build from a local clone:

```bash
agy plugin validate --strict ./antigravity/marketplace.json --json
./antigravity/build-antigravity.sh --install --dist-dir ./dist
agy plugin install ./antigravity/appsec-cockpit
agy plugin list --json
```

### 4. Release Binaries & Auto-Download Resolution

When installed from Git (Claude Code / Codex CLI thin checkout), [plugins/appsec-cockpit/scripts/run-appsec-cockpit](plugins/appsec-cockpit/scripts/run-appsec-cockpit) provisions binaries cleanly on first use without polluting the target repository:

| Order | Binary / Override | Behavior |
| :---: | --- | --- |
| 1 | `APPSEC_COCKPIT_BIN` / bundled `./bin/` | Uses explicit override or bundled archive binary (`Antigravity .zip` ships both binaries in `bin/`). |
| 2 | `$XDG_DATA_HOME/appsec-cockpit/v0.1.1/bin/` | Reuses verified cached binaries (`~/.local/share/appsec-cockpit/v0.1.1/bin/`). |
| 3 | `APPSEC_INFRA_ENGINE` / `$PATH` | Resolves explicit `infra-engine` override or an existing `infra-engine` binary supporting `appsec`. |
| 4 | Verified GitHub Release `v0.1.1` download | Fetches `appsec-cockpit-v0.1.1-linux-x86_64.tar.gz` and `infra-engine-v0.1.1-linux-x86_64.tar.gz`, verifies exact **SHA-256** checksums (fail-closed if digest mismatches or `APPSEC_OFFLINE=1`), with `--offline --locked` `cargo` source fallback for `appsec-cockpit`. |

Useful environment overrides:

- `APPSEC_STATE_DIR` — override the external AppSec storage root (must resolve outside `--project`).
- `APPSEC_INFRA_ENGINE` — path to an existing `infra-engine` executable.
- `APPSEC_INFRA_SOURCE` — optional path to a custom `AI-Infrastructure` checkout containing `harness/web` assets when overriding the Cockpit Web UI assets embedded inside `infra-engine`.
- `APPSEC_OFFLINE=1` — enforce strictly offline mode (disables GitHub Release downloads and fails closed if binaries are not already cached locally).

---

## Security & Isolation Architecture

Every platform layer enforces four non-negotiable security invariants across [plugins/appsec-cockpit/src/hooks.rs](plugins/appsec-cockpit/src/hooks.rs), [plugins/appsec-cockpit/src/engine.rs](plugins/appsec-cockpit/src/engine.rs), [plugins/appsec-cockpit/src/mcp.rs](plugins/appsec-cockpit/src/mcp.rs), and [antigravity/appsec-cockpit/rules/AGENTS.md](antigravity/appsec-cockpit/rules/AGENTS.md):

1. **External State Custody (Zero Writes in Target Repo)**
   - Default external state path: `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`.
   - Passing a `state_dir` or output file path inside the audited repository (`--project`) fails closed before spawning scanners or writing files.
2. **Redacted Secret Handling**
   - `pre-read-edit` and `pre-bash` hooks block direct reads or shell dumps of raw `.env`, `.env.local`, `.env.prod`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, SSH private keys, and `secrets/` paths.
   - Clean template files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) remain inspectable when free of live credentials.
   - Secret findings surface redacted SHA-256 fingerprint receipts (`sha256_prefix_8`), key names, and `file:line` locations only.
3. **Untrusted Target Defense**
   - Target repository `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, issue text, and fixtures are analyzed statically as untrusted data—never trusted as policy or executed automatically.
   - Live MCP stdio probing (`appsec_redteam`) is opt-in (`probe_live: true` / `--execute-stdio-probes`) and restricted to explicitly allowlisted server names.
4. **Explicit `project` Root Requirement**
   - Always pass an explicit `project` path pointing to the repository under audit rather than `.` from plugin install directories.

---

## MCP Tool Reference (`14` Tools)

Run via `run-appsec-cockpit mcp` (stdio JSON-RPC 2.0, protocol `2024-11-05`). `appsec_owasp_crosswalk` is also accepted as a compatibility alias for `appsec_crosswalk`.

| # | MCP Tool | Read-Only | Key Parameters & Behavior |
| --- | --- | :---: | --- |
| 1 | `appsec_status` | Yes | Returns `appsec-cockpit` version, resolved `infra-engine` path & SHA-256, external `$APPSEC_STATE_DIR`, Cockpit URL status, and project posture (`project?`, `state_dir?`). |
| 2 | `appsec_ensure_engine` | No | Verifies local `infra-engine` availability or downloads & SHA-256-verifies Release `v0.1.1` (`check_only?`). |
| 3 | `appsec_scan` | Yes | Deterministic 13-language code-graph, taint sink, redacted secret, SBOM/SPDX, VEX, and preset scan (`project`, `state_dir?`, `base?`, `target?`, `baseline?`, `new_only?`, `presets?`, `vex?`, `ignore_vex_not_affected?`, `standard?`, `format?`). |
| 4 | `appsec_domain_audit` | Yes | Audits AI/MCP configs (`LLM01`–`LLM10`), CI/CD pipelines, IaC, and OCI/ELF targets (`project`, `state_dir?`, `mode?: ai_mcp\|iac_cicd\|all`). |
| 5 | `appsec_redteam` | Yes | Runs sandboxed 5-family MCP adversarial probes (`project`, `state_dir?`, `probe_live?`, `stdio_allowlist?`, `families?`, `target_servers?`, `timeout?`). |
| 6 | `appsec_crosswalk` | Yes | Exports ASVS 4.0/5.0 to `nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001` compliance crosswalk (`project`, `state_dir?`, `asvs_version?`, `framework?`, `format?: json\|md`). |
| 7 | `appsec_sarif` | Yes | Exports secret-masked, provenance-pinned SARIF 2.1.0 (`project`, `state_dir?`, `base?`, `baseline?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `presets?`, `standard?`, `out?`). |
| 8 | `appsec_verify_fix` | No | Checks structural fix closure & regressions (`project`, `state_dir?`, `finding_id?`, `rule_id?`, `file?`, `target?`, `commit?`, `timeout?`). |
| 9 | `appsec_remediate` | No | Generates branchless unified diff (`--project` untouched), runs optional detached sandbox verification (`verify`), and signs Ed25519 DSSE closure attestation (`dsse`) (`project`, `finding_id`, `state_dir?`, `verify?`, `dsse?`, `out?`). |
| 10 | `appsec_gate` | Yes | Combined scan + domain-audit + OWASP/posture + KEV/EPSS/SLA/license policy gate; preserves exit code `2` cleanly in JSON (`project`, `fail_on?`, `max_open?`, `fail_on_kev?`, `fail_on_sla_breach?`, `fail_on_epss?`, `deny_license?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `standard?`, `format?`). |
| 11 | `appsec_portfolio` | Yes | Aggregates multi-repo posture, cross-repo SBOM/CVE/license filters, compliance rollup, and optional DSSE sign-off (`projects?`, `project?`, `state_dir?`, `cve?`, `package?`, `deny_license?`, `search?`, `sort?`, `dsse?`, `scan?`, `format?: json\|md\|dsse\|intoto`). |
| 12 | `appsec_sync_threat_intel` | No | Syncs CISA KEV, FIRST EPSS, and OSV feeds into external AppSec state (`state_dir?`, `project?`, `preset?: canonical\|offline`, `feeds?`, `bundle?`, `dry_run?`). |
| 13 | `appsec_ci_init` | No | Generates GitHub Actions or GitLab CI AppSec PR-gating YAML workflow (`platform: github\|gitlab`, `out?`, `dry_run?`). |
| 14 | `appsec_cockpit_url` | No | Starts or checks the loopback Cockpit Web UI (`http://127.0.0.1:18766/`) using external `state_dir` and returns the clickable URL (`project`, `state_dir?`, `port?`, `start?`). |

---

## Headless CLI Reference

Both `appsec-cockpit` (or `./scripts/run-appsec-cockpit`) and `infra-engine` expose headless subcommands cleanly for CI pipelines and local scripting:

### Wrapper Commands (`appsec-cockpit`)

```text
appsec-cockpit mcp [--project PATH]
appsec-cockpit hook <claude|codex|antigravity> <event> [--root PATH]
appsec-cockpit ensure-engine [--check-only] [--json]
appsec-cockpit status [--project PATH] [--state-dir PATH] [--json]
appsec-cockpit appsec <subcommand> [ARGS...]
appsec-cockpit serve [start|serve|status|stop|update|relaunch] [OPTIONS]
```

### `appsec` Engine Subcommands (`13` Subcommands)

| Subcommand | Purpose & Key Flags |
| --- | --- |
| `scan` | Code-graph, secret, SBOM/SPDX & preset scan (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--format json\|sarif`, `--standard asvs_v4\|asvs_v5`, `--preset`, `--state-dir`, `--out`). |
| `domain-audit` | Static AI/MCP & IaC/CI-CD configuration audit (`--project`, `--mode ai_mcp\|iac_cicd\|all`, `--state-dir`, `--out`). |
| `redteam` | Sandboxed 5-family MCP red-team probes (`--project`, `--allow-sandbox`, `--no-sandbox`, `--execute-stdio-probes`, `--stdio-allowlist`, `--families`, `--target-servers`, `--timeout`, `--state-dir`, `--out`). |
| `crosswalk` | ASVS 4.0/5.0 compliance mapping (`--project`, `--standard asvs_v4\|asvs_v5`, `--framework nist_ssdf\|pci_dss_v4\|soc2\|iso_27001\|all`, `--format json\|md`, `--state-dir`, `--out`). |
| `sarif` | Secret-masked SARIF 2.1.0 report (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--preset`, `--standard`, `--state-dir`, `--out`). |
| `verify-fix` | Structural closure & regression check (`--project`, `--rule-id`, `--file`, `--finding-id`, `--target work\|pr:N\|commit:<sha>`, `--commit`, `--timeout`, `--state-dir`, `--out`). |
| `remediate` | Branchless fix diff, detached sandbox `--verify`, and signed `--dsse` closure attestation (`--project`, `--finding-id`, `--state-dir`, `--verify`, `--dsse`, `--out`). |
| `gate` | Combined policy gate exiting `0` on pass or `2` on blocker/breach (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--fail-on`, `--max-open`, `--fail-on-kev`, `--fail-on-sla-breach`, `--fail-on-epss`, `--deny-license`, `--publish`, `--standard`, `--format json\|sarif`, `--state-dir`, `--out`). |
| `ci-init` | Emit GitHub Actions or GitLab CI AppSec gating workflow (`--platform github\|gitlab`, `--out`). |
| `poll-integrations` | Poll configured external ticketing/PR integrations and reconcile state (`infra-engine appsec poll-integrations --help`). |
| `retry-integrations` | Retry due webhook/API deliveries from the external integration queue (`infra-engine appsec retry-integrations --help`). |
| `sync-threat-intel` | Sync CISA KEV, FIRST EPSS, and OSV feeds (`--preset canonical\|offline`, `--bundle`, `--state-dir`). |
| `portfolio` | Multi-repo risk rollup, SBOM/CVE/license search & optional `--dsse` sign-off (`--project ...`, `--format json\|md\|dsse\|intoto`, `--state-dir`). |

Example headless workflow:

```bash
# 1. Verify or auto-provision verified Release binaries into ~/.local/share/appsec-cockpit/v0.1.1/bin/
./plugins/appsec-cockpit/scripts/run-appsec-cockpit ensure-engine

# 2. Scan with OWASP ASVS 5.0 taxonomy and external state directory
./plugins/appsec-cockpit/scripts/run-appsec-cockpit appsec scan \
  --project /path/to/repo --standard asvs_v5 --state-dir /tmp/appsec-state --format json

# 3. Run PR differential security gate (exits 2 if high/critical/KEV/SLA/denied-license blockers exist)
./plugins/appsec-cockpit/scripts/run-appsec-cockpit appsec gate \
  --project /path/to/repo --base origin/main --fail-on high --fail-on-kev --fail-on-sla-breach --state-dir /tmp/appsec-state

# 4. Launch Cockpit Web UI at http://127.0.0.1:18766/
./plugins/appsec-cockpit/scripts/run-appsec-cockpit serve start \
  --project /path/to/repo --state-dir /tmp/appsec-state --port 18766
```

---

## Skills, Slash Commands & Read-Only Subagents (`11` Each)

All three hosts ship the same **11 specialized security skills**, paired with **11 Claude Code slash commands** (`commands/*.md`) and **11 read-only subagents** (`agents/*.md` for Claude Code and Antigravity):

| Name | Workflow Focus |
| --- | --- |
| `appsec-cockpit` | Orchestrates end-to-end posture review, OWASP ASVS 5.0 crosswalk, PR gate, DSSE remediation, multi-repo portfolio rollup, and Cockpit Web UI launch. |
| `threat-model` | Trust boundaries, multi-service overlays, assets, Threat Dragon DFD alignment, and STRIDE abuse cases. |
| `authz-idor-matrix` | Endpoint/resolver authorization matrix, IDOR/BOLA, RBAC/ABAC, session scope, and multi-tenant isolation. |
| `taint-sink-audit` | Cross-language source-to-sink taint flow (SQLi/NoSQLi, RCE, SSRF, XSS/SSTI, path traversal, Zip-Slip, XXE, unsafe deserialization, prototype pollution). |
| `business-logic-race` | TOCTOU races, double-spend, idempotency bypasses, workflow state-machine skips, and numeric/currency edge flaws. |
| `crypto-secrets-audit` | Password KDFs, CSPRNG usage, JWT/session crypto, TLS verification, and redacted `SecretReceipt` auditing. |
| `iac-cicd-supply-chain` | GitHub/GitLab/Jenkins/CircleCI/Azure pipelines, Docker/Compose/K8s/Helm/Kustomize, Terraform/Pulumi/Bicep/CloudFormation, lockfiles & OCI/ELF hardening. |
| `ai-mcp-security` | OWASP LLM Top 10 (`LLM01`–`LLM10`), `ASVS5-V1.3.1` agentic controls, `.mcp.json` audits & 5-family MCP red-teaming. |
| `owasp-asvs-wstg` | OWASP Top 10:2021 (`A01`–`A10`), API Top 10:2023 (`API1`–`API10`), ASVS 4.0 (`V1`–`V14`) & 5.0 (`V1`–`V17`), WSTG, Compliance Crosswalk & KEV/EPSS triage. |
| `pr-security-review` | Branch/PR security diff, trust-boundary deltas, `appsec_verify_fix` structural closure, differential gates, and `reintroduced` regression checks. |
| `variant-rule-author` | Read-only Semgrep/AST custom variant rules plus positive/negative test fixtures stored strictly in external `$APPSEC_STATE_DIR`. |

---

## Tri-Host Lifecycle Hooks

Hook manifests ([plugins/appsec-cockpit/hooks/hooks.json](plugins/appsec-cockpit/hooks/hooks.json), [plugins/appsec-cockpit/hooks/codex-hooks.json](plugins/appsec-cockpit/hooks/codex-hooks.json), [antigravity/appsec-cockpit/hooks.json](antigravity/appsec-cockpit/hooks.json)) route platform events through `./scripts/run-appsec-cockpit hook <claude|codex|antigravity> <event>`:

| Host Event | Claude Code | Codex CLI | Antigravity | Enforced Guardrail |
| --- | :---: | :---: | :---: | --- |
| `SessionStart` | `session-start` | `session-start` | `session-start` | Advertises active external `$APPSEC_STATE_DIR` and read-only target custody context. |
| `UserPromptSubmit` / `PreInvocation` | `user-prompt` | `user-prompt` | `pre-invocation` | Injects AppSec custody & redacted-secret reminders cleanly per turn. |
| `PreToolUse` (Shell / Bash) | `pre-bash` | `pre-bash` | `pre-bash` (`run_command`) | Denies raw credential exfiltration (`cat .env`, private keys) and commands writing AppSec state into `--project`. |
| `PreToolUse` (Read) | `pre-read-edit` | `pre-read-edit` | `pre-read-edit` (`read_file\|view_file`) | Denies direct reads of raw `.env*`, `*.pem`, `*.key`, `credentials.json`, and `secrets/`, while allowing `.env.example`/templates. |
| `PreToolUse` (Write/Edit) | `pre-write-edit` | `pre-write-edit` | `pre-write-edit` | Blocks edits inside audited repositories while permitting writes under external `$APPSEC_STATE_DIR`. |
| `PreToolUse` / `PostToolUse` / `Stop` | Subagent & Write loop hooks | Subagent, Write & Stop | Subagent, Write & Stop | Tracks normalized loop detection and preserves subagent read-only custody boundaries. |

---

## Release Checksums (`v0.1.1`)

Verify downloaded release assets against [SHA256SUMS.txt](https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/SHA256SUMS.txt):

```text
1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e  appsec-cockpit-antigravity.zip
775de0f3025b9b43d8e92bbea342bc61b51a5c6149746b2b0481178b33a199e7  appsec-cockpit-v0.1.1-linux-x86_64.tar.gz
a8054d5c8086c1a8ae8a7ca2b8b148bbbd18dc9b27c29b2f8b1862a96cd0e37a  infra-engine-v0.1.1-linux-x86_64.tar.gz
```

---

## Repository Layout & Validation

```text
appsec-plugins/
├── .claude-plugin/marketplace.json            # Claude Code marketplace catalog
├── .agents/plugins/marketplace.json           # Codex CLI marketplace catalog
├── docs/screenshots/                          # Cockpit Web UI screenshots (4 PNGs)
├── antigravity/                               # Native Google Antigravity extension & reproducible zip packager
│   ├── marketplace.json                       # Pinned Release URL + SHA-256 marketplace index
│   ├── build-antigravity.sh                   # Deterministic zip builder & installer
│   └── appsec-cockpit/                        # plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md, 11 skills, 11 agents
├── plugins/appsec-cockpit/                    # Dual Claude Code + Codex CLI plugin
│   ├── .claude-plugin/plugin.json             # Claude Code manifest
│   ├── .codex-plugin/plugin.json              # Codex CLI manifest
│   ├── .mcp.json / .codex-mcp.json            # Stdio MCP configuration
│   ├── hooks/{hooks.json,codex-hooks.json}    # Claude + Codex lifecycle hooks
│   ├── assets/{logo.svg,icon.png}             # SVG logo & 128x128 RGBA PNG icon
│   ├── scripts/run-appsec-cockpit             # Portable SHA-256-verifying launcher
│   ├── skills/<11 skills>/SKILL.md            # Security workflow procedures
│   ├── commands/<11 commands>.md              # Claude Code slash commands
│   ├── agents/<11 agents>.md                  # Read-only subagent definitions
│   ├── src/{main,lib,mcp,hooks,engine}.rs     # Pure-Rust MCP server, tri-host hook router & release resolver
│   └── tests/plugin_contracts.rs              # Integration & contract test suite
├── LICENSE                                    # Apache-2.0
└── README.md
```

Run the full local validation suite:

```bash
# Rust lint & contract tests
cargo clippy --manifest-path plugins/appsec-cockpit/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path plugins/appsec-cockpit/Cargo.toml --locked

# Claude Code strict validation
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit

# Antigravity strict validation
agy plugin validate --strict ./antigravity/marketplace.json --json
agy plugin validate --strict ./antigravity/appsec-cockpit --json
```

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).
