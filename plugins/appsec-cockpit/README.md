# AppSec Cockpit (`appsec-cockpit`)

Tri-host **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity** application security plugin providing **18 stdio JSON-RPC 2.0 MCP tools** (**14 model + 4 app-only UI helpers**), **13 headless `appsec` CLI commands**, **11 security audit skills** (with progressive-disclosure `references/`), tri-host lifecycle safety hooks, and the built-in **AppSec Cockpit MCP App UI** (`ui://appsec-cockpit/cockpit.html`).

## Host Feature Support

| Capability | Claude Code | Codex CLI | Google Antigravity (`antigravity/appsec-cockpit/`) |
| --- | :---: | :---: | :---: |
| **18 MCP Tools (14 Model + 4 UI)** | Yes (`.mcp.json`) | Yes (`.codex-mcp.json`) | Yes (`mcp_config.json`) |
| **11 Audit Skills + `references/`** | Yes (`skills/`) | Yes (`skills/`) | Yes (`skills/`, synced via `scripts/sync-skills.py`) |
| **11 Slash Commands** | Yes (`commands/*.md`) | No (use skills) | No (use skills) |
| **11 Read-Only Subagents** | Yes (`agents/*.md`) | No | Yes (`agents/*.md`, prompt + `pre-write-edit` boundary) |
| **Lifecycle Safety Hooks** | Yes (`hooks/hooks.json`) | Yes (`hooks/codex-hooks.json`, `[features].hooks = true`) | Yes (`hooks.json`) |
| **Interactive UI** | MCP App resource in server + Skills/CLI | MCP App resource in server + Skills/CLI | Built-in MCP App (`ui://appsec-cockpit/cockpit.html`) |

## Key Capabilities

- **Strictly Read-Only Target Boundary**: Zero writes inside inspected target repositories (`--project`); all SQLite databases, snapshots, SARIF/crosswalk exports, remediation diffs, DSSE attestations, and audit artifacts reside outside `--project` under the `state_dir` returned by `appsec_status` / `appsec_scan` (`$APPSEC_STATE_DIR`, defaulting to `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>`, with active read/write fallback to an existing non-symlink legacy `~/.local/share/appsec-cockpit/state/<sha256_prefix16>` directory when `XDG_STATE_HOME` is unset and `~/.local/state/...` does not yet exist, and per-user temp fallback only when both `XDG_STATE_HOME` and `HOME` are unset).
- **Redacted Secret Hygiene**: `pre-read-edit` and `pre-bash` hooks block direct reads/exfiltration of guarded secret directories (`.ssh`, `.aws`, `.docker`, `.kube`) and sensitive secret files (`.env*`, `*.key`, non-public `*.pem` while permitting verified public certs/CSRs, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `.terraform.tfstate`, and SSH private keys `id_rsa*`/`id_ed25519*`/`id_ecdsa*`/`id_dsa*` — while not blocking arbitrary `secrets/` paths so `src/secrets/` audits do not false-positive), routing secret checks through redacted `SecretReceipt` SHA-256 fingerprints while permitting clean `.env.example`/template schemas (custody rules also instruct agents never to inspect raw `secrets/` files directly).
- **Polyglot AST, Secret & SBOM Scanning**: 13-language AST/code-graph scanning, taint/authz signals, offline lockfile & sibling manifest SPDX license extraction, CycloneDX/OpenVEX filtering (`--vex`, `--ignore-vex-not-affected`), baseline differential tracking (`--baseline`, `--new-only`), and optional scanner presets.
- **AI/MCP, IaC/CI-CD, OCI & ELF Audits**: Static inspection of `.mcp.json`, `.codex/config.toml`, `.claude/settings*.json`, agent prompts (`LLM01`–`LLM10`), GitHub/GitLab/CircleCI/Azure/Jenkins pipelines, Docker/Compose/K8s/Helm/Kustomize/Terraform/Pulumi/Bicep/CloudFormation/Ansible (`A05`/`A08`), 5-family MCP red-teaming (`schema_tool_poisoning`, `indirect_prompt_injection`, `canary_prompt_leakage`, `tool_arg_command_injection`, `excessive_agency`), and pure-Rust OCI image tarball & ELF hardening (`NX`, `RELRO`, `PIE`, stack canary) inspection.
- **OWASP ASVS 4.0/5.0 & Compliance Crosswalk**: Evaluates ASVS 4.0 (`V1`–`V14`) and ASVS 5.0 (`V1`–`V17`, `ASVS5-*`), WSTG checks, `auto_proof_link` evidence tracking, provenance-pinned SARIF 2.1.0, CISA KEV / FIRST EPSS / OSV threat-intel triage, severity SLAs (`7d`/`14d`/`30d`/`90d`), and Compliance Crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`, or `all`).
- **PR Differential Policy Gate & CI Templates**: Combined scan + domain-audit + OWASP/posture gate (`appsec gate` / `appsec_gate`, exiting `2` on breach and supporting `publish` / `--publish`), plus GitHub Actions / GitLab CI templates (`appsec ci-init` / `appsec_ci_init`).
- **Closed-Loop Remediation & DSSE Closure Attestations**: Proposes branchless unified diffs (`--project` untouched), verifies patches in a detached temporary sandbox (`--verify`), and signs **Ed25519 DSSE / in-toto closure attestations** (`--dsse`).
- **Multi-Repo Portfolio & Built-In Cockpit MCP App UI**: Cross-repo risk scatter heatmap, CVE/package/SPDX-license rollup with 1-click DSSE portfolio sign-off (`appsec portfolio --dsse`), and the native built-in Antigravity MCP App UI (`ui://appsec-cockpit/cockpit.html`) bundling all **6 tabs** (`Overview`, `Findings`, `ASVS & Crosswalk`, `Remediation & DSSE`, `Audits & Verify`, and `Portfolio`) plus normalized **SARIF 2.1.0 view** directly inside the plugin binary.

## Installation

> **Release `v0.1.1` vs. `main` (`[Unreleased]`) Notice**: Prebuilt `v0.1.1` `linux-x86_64` release binaries ship the **legacy 14-tool surface without the built-in Cockpit MCP App UI** (`appsec_threat_model`, `appsec_ui_*`, and `ui://appsec-cockpit/cockpit.html` are `[Unreleased]` on `main`). To use `main`'s **18-tool** + built-in UI features (or run on non-`linux-x86_64` hosts), build from source via `cargo build --release --locked` (or `./antigravity/build-antigravity.sh --install`, passing `--infra-engine-bin` / `APPSEC_INFRA_ENGINE` or `--allow-path-fallback` on offline or non-`linux-x86_64` hosts since `infra-engine` has no published non-`linux-x86_64` release archive and `$PATH` is skipped by default) and pre-warm with `./scripts/run-appsec-cockpit status` before starting a session (since hook runs skip `cargo build` and `PreToolUse` fails closed until a binary exists).

### Claude Code

```bash
claude plugin marketplace add Alex-Caepio/appsec-plugins
claude plugin install appsec-cockpit@appsec-plugins --scope user
```

Local checkout validation & launch:

```bash
python3 ../../scripts/check-manifests.py
python3 ../../scripts/sync-skills.py --check
claude plugin validate --strict ../../.claude-plugin/marketplace.json
claude plugin validate --strict .
claude --plugin-dir .
```

### Codex CLI

```bash
codex plugin marketplace add https://github.com/Alex-Caepio/appsec-plugins.git
codex plugin add appsec-cockpit@appsec-plugins
codex plugin list --json
```

> Enable `[features].hooks = true` in `~/.codex/config.toml` (or pass `--enable hooks`), and trust the plugin's hooks via `/hooks` in an interactive Codex session (or pass `--dangerously-bypass-hook-trust` in non-interactive runs) to activate lifecycle secret-read and custody guardrails. `.codex-mcp.json` launches `"./scripts/run-appsec-cockpit"` with `"cwd": "."` from the installed plugin root.

### Release Binaries & Thin-Repository Launcher

This repository stays lightweight (no compiled binaries committed in Git). On first invocation, `./scripts/run-appsec-cockpit` (inside the installed plugin root) checks host OS/architecture (`uname -s`/`uname -m`), rejects symlinked binaries (`! -L`), uses PID/mtime-aware `.dl.lock` locking around downloads, verifies SHA-256 digests (`sha256sum` or `shasum -a 256`, plus pure-Rust verification inside `appsec-cockpit`), and fails closed on `PreToolUse` (`hook <host> pre-*`) by emitting host-native deny JSON (`exit 0`) rather than failing open.

`./scripts/run-appsec-cockpit` resolves `appsec-cockpit` in order:

1. Explicit override (`APPSEC_COCKPIT_BIN`, rejecting symlinks and checking host OS/architecture plus optional `.sha256` sidecar when present)
2. Bundled non-symlink `./bin/appsec-cockpit` inside the plugin root (verified against host OS/architecture and sidecar `.sha256` / `bin/SHA256SUMS.txt` when present)
3. Source-checkout `target/release/appsec-cockpit` when `Cargo.toml` is present and the non-symlink binary matches host OS/architecture (auto-rebuilt via `cargo build --release --locked` when stale on non-hook runs with `CARGO_PKG_NAME` unset)
4. User cache (`$XDG_DATA_HOME/appsec-cockpit/v0.1.1/bin/appsec-cockpit` or `~/.local/share/appsec-cockpit/v0.1.1/bin/appsec-cockpit`, non-symlink with mandatory `.sha256` sidecar verification)
5. SHA-256-verified download from GitHub Releases (`v0.1.1` publishes prebuilt `linux-x86_64` tarballs carrying the legacy 14-tool surface; unpublished targets require `APPSEC_COCKPIT_BIN`, a local `cargo build --release --locked`, or a digest-verified `file://` `APPSEC_COCKPIT_URL` + `APPSEC_COCKPIT_TARBALL_SHA256` override; fails closed on `APPSEC_OFFLINE=1` or digest mismatch)
6. Local Cargo release build fallback (`cargo build --release --locked`, passing `--offline` when `APPSEC_OFFLINE=1` and probing `$CARGO_HOME/bin/cargo`) when `Cargo.toml` is present on non-hook runs

Once `appsec-cockpit` runs, `src/engine/locator.rs` independently resolves `infra-engine` in order: (1) `APPSEC_INFRA_ENGINE`, (2) non-symlink trusted sibling/plugin-root paths (`exe_dir`, `../bin`, plugin-root env vars; never target repo `./bin`), (3) non-symlink cached `~/.local/share/appsec-cockpit/v0.1.1/bin/infra-engine` with mandatory SHA-256 verification, (4) `$PATH` (`infra-engine --help` advertising `appsec`), and (5) SHA-256-verified Release download via `appsec_ensure_engine` / `ensure-engine` (`APPSEC_INFRA_ENGINE_URL=file://...` only applies to targets with a published release checksum in `RELEASE_MANIFEST` such as `linux-x86_64`; unpublished targets require `APPSEC_INFRA_ENGINE`, bundled `bin/`, cache, or `$PATH`).

Key environment overrides: `APPSEC_STATE_DIR` (external state root), `APPSEC_INFRA_ENGINE` (explicit `infra-engine` path), `APPSEC_COCKPIT_APP_HTML` (UI dev HTML override), `APPSEC_OFFLINE=1` (disable HTTPS Release downloads and pass `--offline` to Cargo), and `APPSEC_TOOL_TIMEOUT_SECS` (base `infra-engine` execution timeout in seconds, clamped `1`–`3600`, default `300`).

## MCP Tools (18 Total: 14 Model + 4 UI Helpers)

| Tool | Purpose |
| --- | --- |
| `appsec_status` | Report `appsec-cockpit` version, resolved `infra-engine` (`path` & `source`), external `$APPSEC_STATE_DIR`, and embedded project posture (attaches MCP App UI) |
| `appsec_ensure_engine` | Verify or provision the SHA-256-pinned `infra-engine` binary (`check_only?` only; returns `ready` + `engine_ready`; takes no `project` parameter) |
| `appsec_scan` | Run deterministic code-graph, redacted secret, SBOM/license, and optional preset scans (`publish?`, external `out?`; attaches `ui://appsec-cockpit/cockpit.html` MCP App UI, including `format: "sarif"`) |
| `appsec_domain_audit` | Run AI/MCP and IaC/CI-CD static configuration audits (`ai_mcp`, `iac_cicd`, `all`; attaches MCP App UI `Audits & Verify` tab) |
| `appsec_redteam` | Run sandboxed 5-family adversarial MCP/agent red-team probes (`readOnlyHint: false`, `no_sandbox?`, optional stdio allowlist when `probe_live: true`; attaches MCP App UI `Audits & Verify` tab) |
| `appsec_crosswalk` | Export ASVS 4.0/5.0 & Compliance Crosswalk (`nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`, or `all`; attaches MCP App UI) |
| `appsec_sarif` | Export secret-masked, provenance-pinned SARIF 2.1.0 (`project`, `base?`, `target?`, `baseline?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `presets?`, `standard?` (`asvs_v4` / `asvs_v5`), `out?`; no MCP App UI) |
| `appsec_verify_fix` | Verify structural fix closure and regression status by `finding_id` or `rule_id` + `file` (attaches MCP App UI `Audits & Verify` tab) |
| `appsec_remediate` | Propose branchless unified diff, run detached sandbox verification, and emit DSSE attestation (attaches MCP App UI) |
| `appsec_gate` | Run combined PR/release differential policy gate (`publish?`, external `out?`; preserves exit code `2` cleanly in JSON; attaches MCP App UI, including `format: "sarif"`) |
| `appsec_portfolio` | Aggregate multi-repo AppSec posture, SBOM/CVE/license exposure, external `out?`, and optional DSSE sign-off (attaches `aux_pane` + `global` MCP App UI entrypoints) |
| `appsec_sync_threat_intel` | Synchronize CISA KEV, FIRST EPSS, and OSV feeds (canonical HTTPS, single `feed?`/`url?`, or offline `bundle?`) |
| `appsec_ci_init` | Generate GitHub Actions or GitLab CI PR-gating workflow templates (`platform`, `project?`, `out?`, `dry_run?` — rejects in-repo `out` paths) |
| `appsec_threat_model` | Inspect repository `attack_surface_summary`, domain-audit AI/MCP/IaC trust surfaces, and STRIDE distribution read-only (`scope?`, `refresh?`; attaches MCP App UI) |

Interactive operations across all **10 UI-bound tools** inside `ui://appsec-cockpit/cockpit.html` are backed by **4 app-only helpers** (`_meta.ui.visibility: ["app"]`): `appsec_ui_findings_page` (sorted/filtered paging across `findings`, `secret_receipts`, `portfolio`, `crosswalk`, `domain_audit`, and `redteam`), `appsec_ui_state_get` / `appsec_ui_state_set` (bounded `<= 64 KiB` `<state_dir>/cockpit-ui-state.json` persistence for presets, gate policy, and UI preferences), and `appsec_ui_history` (baseline/VEX/git-ref `<datalist>` discovery and `snapshots` backed by `posture_snapshots` for sparklines).

> **Target Path Rule**: Always pass explicit `project: "<repo-root>"` when calling MCP tools from **Claude Code**, **Codex CLI**, or **Google Antigravity** so tools never target plugin cache directories.

## Headless `appsec` CLI (13 Subcommands)

Run via `infra-engine appsec <command>` or `<plugin-root>/scripts/run-appsec-cockpit appsec <command>` (where `run-appsec-cockpit` lives under `plugins/appsec-cockpit/scripts/` in a checkout or the installed host plugin cache, never inside the audited target repository; wrapper `hook` takes mutually exclusive `[<host>] <event>` or `--host <HOST> <event>`):

```bash
infra-engine appsec scan --project /path/to/repo --standard asvs_v5 --state-dir /tmp/appsec-state
infra-engine appsec domain-audit --project /path/to/repo --mode all --state-dir /tmp/appsec-state
infra-engine appsec redteam --project /path/to/repo --state-dir /tmp/appsec-state
infra-engine appsec crosswalk --project /path/to/repo --standard asvs_v5 --framework all --format md
infra-engine appsec sarif --project /path/to/repo --standard asvs_v5 --new-only --out /tmp/appsec-state/report.sarif
infra-engine appsec verify-fix --project /path/to/repo --rule-id CWE-89 --file src/UserController.php
infra-engine appsec remediate --project /path/to/repo --finding-id F-1 --verify --dsse
infra-engine appsec gate --project /path/to/repo --base origin/main --fail-on high --fail-on-kev --fail-on-sla-breach
infra-engine appsec ci-init --platform github
infra-engine appsec poll-integrations --project /path/to/repo --dry-run
infra-engine appsec retry-integrations --state-dir /tmp/appsec-state --dry-run
infra-engine appsec sync-threat-intel --feeds cisa_kev,first_epss,osv_dev --state-dir /tmp/appsec-state
infra-engine appsec portfolio --project /path/to/repo1 --project /path/to/repo2 --state-dir /tmp/appsec-state --dsse
```

- `scan` also accepts `--publish` and `--out` (and `gate` accepts `--publish` and `--out`).
- `ci-init`: `infra-engine appsec ci-init` accepts `--platform github|gitlab`; external `--out` file writes and Gate policy flags are handled in Rust by the `appsec_ci_init` MCP tool (and `appsec-cockpit appsec ci-init --out` validates external custody on passthrough).
- `sync-threat-intel`: Also accepts `--project`, `--preset canonical|offline`, `--feed`, `--url`, `--bundle`, and `--dry-run`.
- `portfolio`: Also accepts `--out` to write reports externally outside all audited target repositories.
- `poll-integrations`: Polls configured external ticketing/PR integration sources and reconciles finding/remediation status in external `$APPSEC_STATE_DIR` (`infra-engine appsec poll-integrations --help` for provider flags).
- `retry-integrations`: Retries queued integration webhook/API deliveries stored in external `$APPSEC_STATE_DIR` (`infra-engine appsec retry-integrations --help` for queue/backoff options).

## Skills, Commands & Subagents (11 Workflows)

| Name | Focus |
| --- | --- |
| `appsec-cockpit` | Master end-to-end AppSec Cockpit workflow (scan, ASVS 5.0, gate, DSSE remediation, portfolio, Cockpit UI) |
| `threat-model` | Trust boundaries, multi-service overlays, assets, Threat Dragon DFD alignment & STRIDE |
| `authz-idor-matrix` | Route/resolver authorization matrix, IDOR/BOLA, OpenAPI/GraphQL/gRPC checks, RBAC/ABAC & tenant isolation |
| `taint-sink-audit` | Untrusted source-to-sink dataflow (SQLi, RCE, SSRF, XSS/SSTI, Zip-Slip, XXE, deserialization) |
| `business-logic-race` | TOCTOU races, double-spend, idempotency bypasses, numeric bounds & state-machine skips |
| `crypto-secrets-audit` | KDFs, CSPRNG, JWT/sessions, TLS & redacted `SecretReceipt` hygiene |
| `iac-cicd-supply-chain` | Docker/Compose/K8s/Helm/Terraform/Pulumi/Bicep, CI/CD, SLSA/Sigstore & OCI/ELF hardening |
| `ai-mcp-security` | OWASP LLM Top 10 (`LLM01`–`LLM10`), `ASVS5-V1.3.1` & 5-family MCP red-team probes |
| `owasp-asvs-wstg` | OWASP Top 10:2021, API Top 10:2023, ASVS 4.0/5.0, OAuth2/OIDC, WSTG, Compliance Crosswalk & KEV/EPSS |
| `pr-security-review` | Branch/PR security diff, `verify_fix` closure, differential gate & `reintroduced` checks |
| `variant-rule-author` | Read-only Semgrep/AST variant rules & positive/negative fixtures in `$APPSEC_STATE_DIR` |

## Tri-Host Lifecycle Hooks

`hooks/hooks.json` (Claude Code), `hooks/codex-hooks.json` (Codex CLI), and `antigravity/appsec-cockpit/hooks.json` (Antigravity) route active lifecycle checks through `<plugin-root>/scripts/run-appsec-cockpit hook <host> <event>` (`./scripts/run-appsec-cockpit` on Antigravity; failing closed with host-native `PreToolUse` deny JSON if binary resolution or SHA-256 verification fails):

- `session-start` — advertises active external `$APPSEC_STATE_DIR` and legacy `.appsec-audit` warnings at session start when AppSec state exists (`user-prompt` on Claude/Codex `UserPromptSubmit` injects a per-prompt reminder only when a legacy `.appsec-audit` directory exists inside the target repository).
- `pre-bash` — denies raw secret exfiltration (`cat .env`, quoted subshells, wrapper/flag bypasses, SSH keys, PEMs) and commands writing AppSec audit state inside `--project` (`^(Bash)$` on Claude; `^(Bash|exec_command|shell|shell_command|local_shell|write_stdin|terminal|command)$` on Codex; `^(run_command|run_workflow|send_command_input|manage_task)$` on Antigravity).
- `pre-read-edit` — denies direct reads or searches (`^(Read|Grep|Glob)$` on Claude; `^(Read|Grep|Glob|read_file|grep_search|find_by_name|view_file|view_file_outline|view_code_item|grep_files|find_files|list_dir)$` on Codex; `^(read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name|list_dir)$` on Antigravity) targeting `.ssh`/`.aws`/`.docker`/`.kube` and raw secret files (canonicalizing symlinks and `file://` URIs) while keeping `.env.example`/templates inspectable.
- `pre-write-edit` — blocks both writes into in-repo audit state paths across all `workspacePaths` AND direct writes/edits (`^(Write|Edit|MultiEdit|NotebookEdit)$` on Claude; `^(Edit|MultiEdit|Write|NotebookEdit|apply_patch|write_file|edit_file|multi_edit|notebook_edit)$` on Codex; `^(write_to_file|write_file|replace_file_content|edit_file|multi_replace_file_content|notebook_edit)$` on Antigravity) targeting sensitive secret files (`.env*`, `*.key`, etc.), while permitting artifacts inside external `$APPSEC_STATE_DIR` (target-repository non-secret file read-only discipline relies on host `disallowedTools` / skill & subagent custody rules).

## License

Apache-2.0 — see [LICENSE](LICENSE).
