# appsec-plugins

A standalone, tri-host **AppSec Cockpit** plugin marketplace and native extension suite for **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity**.

**AppSec Cockpit** turns any target repository into a **strictly read-only audit target** while delivering end-to-end application security workflows through **18 stdio JSON-RPC 2.0 MCP tools** (**14 model + 4 app-only UI helpers**), **13 headless CLI subcommands**, **11 security audit skills** (with progressive-disclosure `references/`), **tri-host lifecycle safety hooks**, and the built-in **AppSec Cockpit MCP App UI** (`ui://appsec-cockpit/cockpit.html`).

> **Thin Repository & Release Notice**: No compiled binaries or release archives are committed to Git (`target/`, `dist/`, `*.tar.gz`, `*.zip`, `plugins/*/bin/`, `antigravity/*/bin/` are gitignored). Prebuilt `v0.1.1` Linux `x86_64` binaries and `appsec-cockpit-antigravity.zip` are distributed via [**GitHub Release `v0.1.1`**](https://github.com/Alex-Caepio/appsec-plugins/releases/tag/v0.1.1) and verified by **SHA-256** at runtime, but **ship the legacy `14`-tool surface without `appsec_threat_model`, `appsec_ui_*`, or the built-in Cockpit MCP App UI** (`ui://appsec-cockpit/cockpit.html`). To use `main` (`[Unreleased]`) **18-tool + built-in Cockpit MCP App UI** features — or to run on `linux-aarch64` / `darwin-arm64` / `darwin-x86_64` — build from source (`cargo build --release --locked` or `./antigravity/build-antigravity.sh --install`); cross-platform builds are automated in [`.github/workflows/release.yml`](.github/workflows/release.yml).

---

## Table of Contents

- [AppSec Cockpit UI Showcase](#appsec-cockpit-ui-showcase)
- [Tri-Host Feature Matrix](#tri-host-feature-matrix)
- [Core Capabilities](#core-capabilities)
- [Quick Installation](#quick-installation)
  - [Claude Code](#1-claude-code)
  - [OpenAI Codex CLI](#2-openai-codex-cli)
  - [Google Antigravity](#3-google-antigravity)
  - [Release Binaries & Auto-Download Resolution](#4-release-binaries--auto-download-resolution)
- [Security & Isolation Architecture](#security--isolation-architecture)
- [MCP Tool Reference (`18` Tools)](#mcp-tool-reference-18-tools)
- [Headless CLI Reference](#headless-cli-reference)
- [Skills, Slash Commands & Read-Only Subagents](#skills-slash-commands--read-only-subagents)
- [Tri-Host Lifecycle Hooks](#tri-host-lifecycle-hooks)
- [Release Checksums (`v0.1.1`)](#release-checksums-v011)
- [Repository Layout & Validation](#repository-layout--validation)
- [Contributing & Security](#contributing--security)
- [License](#license)

---

## AppSec Cockpit UI Showcase

AppSec Cockpit ships a self-contained **MCP App UI** (`ui://appsec-cockpit/cockpit.html`, `text/html;profile=mcp-app`) bundled directly inside the Rust binary (`zero external checkout or web server required`) while keeping all persistent databases and artifacts isolated in external `$APPSEC_STATE_DIR` (`--state-dir`). Rendered natively inside Antigravity inline panes, side panes, or fullscreen/PiP views with adaptive Light/Dark, high-contrast (`forced-colors`), and reduced-motion themes, live progress & cancellation, `⌘K` Command Palette, and context attachments, it organizes AppSec workflows into **6 focused tabs** (`Overview`, `Findings`, `ASVS & Crosswalk`, `Remediation & DSSE`, `Audits & Verify`, and `Portfolio`) plus a normalized **SARIF 2.1.0 view** across all **10 UI-bound tools** (`appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio` with `aux_pane` + `global` sidebar entrypoints, and `appsec_threat_model`), backed by **4 app-only UI helpers** (`appsec_ui_findings_page`, `appsec_ui_state_get`, `appsec_ui_state_set`, `appsec_ui_history`).

### 1. Security Posture & Release Sign-Off Gate

Tracks unique deduplicated vs. raw findings, severity distribution (`Critical` / `High` / `Medium` / `Low` / `Info`), multi-run posture & risk trend sparklines, redacted secret receipts (`2`+ masked indicators without leaking raw credentials), Attack Surface & STRIDE Threat Model summaries, and an interactive **Release Gate** policy & blocker matrix (`fail_on`, `fail_on_kev`, `fail_on_epss`, `fail_on_sla_breach`, `deny_license`, `max_open`, `baseline_diff`).

![AppSec Cockpit Posture & Release Sign-Off Overview](docs/screenshots/01-posture-overview.png)

### 2. Findings Workbench & Triage Drawer

Correlates deduplicated findings across scanners (`sast-taint`, `authz-matrix`, `ai-mcp-audit`, `sca-osv`, `iac-cicd-audit`, `crypto-audit`, `sca-sbom`), annotates each record with **CWE**, **OWASP Top 10:2021**, **API Top 10:2023**, **LLM Top 10**, **ASVS 5.0**, **CISA KEV**, **EPSS**, and **SLA** badges, separates redacted **Secret Receipts**, and opens a keyboard-navigable (`n`/`p`) **Detail Drawer** with evidence snippets, remediation guidance, OpenVEX / CycloneDX VEX blocker impact previews, crosswalk jumps, and one-click sandbox remediation or verification.

![AppSec Cockpit Findings Workbench and Detail Drawer](docs/screenshots/02-findings-remediation.png)

### 3. OWASP ASVS 4.0 / 5.0 & Compliance Crosswalk

Evaluates **OWASP ASVS 4.0** (`V1`–`V14`) and **ASVS 5.0** (`V1`–`V17`, including agentic/MCP and supply-chain controls) with side-by-side **ASVS v4 vs. v5 Delta** tracking, cross-framework readiness across **NIST SSDF SP 800-218**, **PCI-DSS v4.0**, **SOC 2 Trust Services**, and **ISO/IEC 27001:2022 Annex A**, expandable control rows linking open/closed findings and CWE/ASVS identifiers, and Markdown/JSON export.

![AppSec Cockpit OWASP ASVS 5.0 and Compliance Crosswalk](docs/screenshots/03-owasp-asvs-crosswalk.png)

### 4. Detached Sandbox Auto-Remediation & Ed25519 DSSE Attestation

Generates targeted fix patches in an isolated sandbox copy (`Isolated Sandbox`, `Repo Untouched`), renders unified and **Split-Pane Side-by-Side Diffs** with token-level intra-line highlighting, executes multi-stage **Regression Checks** (`appsec-verify-fix`, test suite, typecheck, secret audit), and seals every verified patch in an inspectable **Ed25519 DSSE / `in-toto` Closure Attestation**.

![AppSec Cockpit Detached Sandbox Remediation Split Diff and DSSE Attestation](docs/screenshots/05-remediation-dsse.png)

### 5. Domain Audits, MCP Adversarial Red-Team & Fix Verification

Unifies **Fix Closure Verification** (`closed_structurally`, AST taint/sink elimination checks, direct `Re-verify` and `Re-run Gate` closed-loop actions), **Domain Security Audits** (`ai_mcp`, `iac_cicd`, `all`), and **5-Family MCP Adversarial Red-Team** probes (`schema_tool_poisoning`, `indirect_prompt_injection`, `canary_prompt_leakage`, `tool_arg_command_injection`, `excessive_agency`) behind filterable status breakdown telemetry.

![AppSec Cockpit Domain Audits, MCP Red-Team and Fix Closure Verification](docs/screenshots/06-audits-verify.png)

### 6. Multi-Repository Portfolio Rollup, Risk Scatter & SBOM Explorer

Aggregates AppSec posture across standalone or monorepo projects (`Repositories`, `Open Findings`, `Avg ASVS Readiness`, `Blocked Gates`, `SLA / KEV`), surfacing a **Posture Trend Sparkline**, **Cross-Repository Compliance Rollup**, a quadrant-locked **Risk vs. ASVS Readiness** scatter plot with non-overlapping cluster badges, and cross-repo **CVE / Package / SPDX Denied License** filtering.

![AppSec Cockpit Multi-Repository Portfolio Rollup and Risk Scatter](docs/screenshots/04-portfolio-rollup.png)

---

## Tri-Host Feature Matrix

| Feature | Claude Code (`plugins/appsec-cockpit`) | OpenAI Codex CLI (`plugins/appsec-cockpit`) | Google Antigravity (`antigravity/appsec-cockpit`) |
| --- | :---: | :---: | :---: |
| **18 MCP Tools (`appsec_*`: 14 Model + 4 UI)** | Yes (`.mcp.json`) | Yes (`.codex-mcp.json`) | Yes (`mcp_config.json`) |
| **13 Headless `appsec` CLI Subcommands** | Yes | Yes | Yes |
| **11 Security Skills + `references/`** | Yes (`skills/`) | Yes (`skills/`) | Yes (`skills/`, synced via `scripts/sync-skills.py`) |
| **11 Slash Commands** | Yes (`commands/*.md`) | No (invoke skills directly) | No (invoke skills directly) |
| **11 Read-Only Subagents** | Yes (`agents/*.md`, `disallowedTools` + prompt custody) | No (Codex plugin format omits `agents/`) | Yes (`agents/*.md`, `pre-write-edit` + prompt custody) |
| **Lifecycle Safety Hooks** | Yes (`hooks/hooks.json`) | Yes (`hooks/codex-hooks.json`, requires `[features].hooks = true`) | Yes (`hooks.json`) |
| **Always-On Workspace Rules** | Via `SessionStart`/`UserPromptSubmit` | Via `SessionStart`/`UserPromptSubmit` | Yes (`rules/AGENTS.md`) |
| **Interactive UI** | MCP App resource in server + Skills/CLI | MCP App resource in server + Skills/CLI | Built-in MCP App (`ui://appsec-cockpit/cockpit.html`) |

---

## Core Capabilities

- **Strictly Read-Only Target Boundary**: Never writes, edits, creates temporary artifacts, or runs package/build hooks inside the audited repository (`--project`). All SQLite databases, snapshots, SARIF exports, compliance crosswalks, remediation diffs, and DSSE attestations live under external `$APPSEC_STATE_DIR` (returned concretely as `state_dir` by `appsec_status` / `appsec_scan`).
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
  - **CISA KEV**, **FIRST EPSS**, and **OSV** synchronization with severity SLA enforcement and PR/CI gating (`appsec gate` returning exit code `2` on policy breach), plus ready-to-use GitHub Actions and GitLab CI workflows (`appsec ci-init` / `appsec_ci_init`).
- **Closed-Loop Remediation & Cryptographic DSSE Attestations**:
  - Generates branchless unified fix diffs via `infra-engine appsec`, verifies sink closure in a detached temporary sandbox copy in external `$APPSEC_STATE_DIR`, signs **Ed25519 DSSE / in-toto** closure & portfolio attestations, and renders visual split-pane diffs and remediation telemetry directly inside the built-in Cockpit MCP App UI.
  - Post-audit developer-approved patch application, test verification, and PR handoff workflows are documented separately in the skills (`references/`) after explicit user consent.

---

## Quick Installation

> **Important (`v0.1.1` Release vs. `main` `[Unreleased]` Source Builds)**:
> - Prebuilt `v0.1.1` binaries (`linux-x86_64`) and `appsec-cockpit-antigravity.zip` provide the **legacy 14-tool surface without the built-in MCP App UI** (`appsec_threat_model`, `appsec_ui_*`, and `ui://appsec-cockpit/cockpit.html` are `[Unreleased]` on `main`).
> - Thin Git installs (`claude plugin install`, `codex plugin add`, `agy plugin install .../tree/main/...`) pull `main` manifests/skills while `run-appsec-cockpit` downloads `v0.1.1` on `linux-x86_64` unless a local `target/release/appsec-cockpit` exists; hook runs (`SessionStart`, `UserPromptSubmit`, and `PreToolUse`) skip `cargo build`, and `PreToolUse` fails closed with deny JSON until a verified binary exists.
> - **For `main` (`[Unreleased]`) 18-tool + built-in Cockpit UI features (or non-`linux-x86_64` hosts)**, build from source before opening a session: `cargo build --release --locked` (or `./antigravity/build-antigravity.sh --install --dist-dir ./dist` for Antigravity, adding `--infra-engine-bin /path/to/infra-engine` / `APPSEC_INFRA_ENGINE` or `--allow-path-fallback` on offline or non-`linux-x86_64` hosts because `infra-engine` has no published non-`linux-x86_64` release archive and `$PATH` is skipped by default) and pre-warm with `<plugin-root>/scripts/run-appsec-cockpit status`.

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

> Enable `[features].hooks = true` in `~/.codex/config.toml` (or pass `--enable hooks`), and approve the plugin's hooks via `/hooks` in an interactive Codex session (or pass `--dangerously-bypass-hook-trust` in non-interactive runs) to activate lifecycle secret-read and custody guardrails (`[features].codex_hooks` is deprecated). Codex loads the `18` MCP tools (`14` model + `4` app-only UI helpers; `.codex-mcp.json` runs `"./scripts/run-appsec-cockpit"` with `"cwd": "."` from the plugin root), `11` skills, and `codex-hooks.json` (invoke workflows via the `appsec-cockpit` skill rather than Claude `/appsec-cockpit` slash commands).

Or register a local clone:

```bash
codex plugin marketplace add .
codex plugin add appsec-cockpit@appsec-plugins
```

### 3. Google Antigravity

Install directly from GitHub on **`linux-x86_64`** (auto-provisions SHA-256-verified `v0.1.1` Release binaries — legacy **14-tool** surface without the built-in MCP App UI; standalone Antigravity installs do **not** include `Cargo.toml`/`src/`, and pre-warming `~/.local/share/appsec-cockpit/v0.1.1/bin/` with `./scripts/run-appsec-cockpit status` avoids cold-start download/lock contention in initial hooks):

```bash
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/tree/main/antigravity/appsec-cockpit
agy plugin list
```

> **`main` (`[Unreleased]`) 18-Tool + Built-In UI & Non-`linux-x86_64` Platforms (`linux-aarch64`, `darwin-arm64`, `darwin-x86_64`)**: Build and install locally from a git clone via `./antigravity/build-antigravity.sh --install --dist-dir ./dist` (auto-compiles `appsec-cockpit` via `cargo build --release --locked` and resolves `infra-engine` via `ensure-engine` on online `linux-x86_64` hosts; on **offline** or **non-`linux-x86_64`** hosts — where no prebuilt `infra-engine` release checksum/archive is published and `$PATH` is skipped by default — pass `--infra-engine-bin /path/to/infra-engine` / `APPSEC_INFRA_ENGINE`, stage a matching tarball + `SHA256SUMS.txt` in `dist/` or the cache, or pass `--allow-path-fallback`), or set `APPSEC_COCKPIT_BIN` and `APPSEC_INFRA_ENGINE`.

Or perform a clean archive install/upgrade using the self-contained offline `.zip` bundle from GitHub Release `v0.1.1` (**`linux-x86_64`**, legacy **14-tool** surface without the built-in MCP App UI; includes prebuilt `bin/appsec-cockpit`, `bin/infra-engine`, and `bin/SHA256SUMS.txt`; prefer `./antigravity/build-antigravity.sh --install` on a local clone for `main`'s 18-tool + built-in UI features, or replace the target directory cleanly so stale files from older versions are removed):

```bash
curl -fsSLO https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/appsec-cockpit-antigravity.zip
echo "1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e  appsec-cockpit-antigravity.zip" | sha256sum -c -
rm -rf ~/.gemini/config/plugins/appsec-cockpit
mkdir -p ~/.gemini/config/plugins/appsec-cockpit
unzip -q appsec-cockpit-antigravity.zip -d ~/.gemini/config/plugins/appsec-cockpit
agy plugin list
```

Validate or build/install cleanly from a local clone (see [`antigravity/README.md`](antigravity/README.md)):

```bash
python3 scripts/check-manifests.py
python3 scripts/sync-skills.py --check
# Add `--infra-engine-bin /path/to/infra-engine` (or `--allow-path-fallback`) on offline or non-linux-x86_64 hosts:
./antigravity/build-antigravity.sh --install --dist-dir ./dist
agy plugin list
```

### 4. Release Binaries & Auto-Download Resolution

When installed from Git (Claude Code / Codex CLI / Antigravity source install), `<plugin-root>/scripts/run-appsec-cockpit` ([plugins/appsec-cockpit/scripts/run-appsec-cockpit](plugins/appsec-cockpit/scripts/run-appsec-cockpit)) provisions `appsec-cockpit` without polluting the target repository, rejecting symlinks (`! -L`) and failing closed with host-native deny JSON (`exit 0`) on `PreToolUse` (`hook <host> pre-*`) if binary resolution or SHA-256 verification fails (non-`pre-*` subcommands exit `1`):

| Order (`run-appsec-cockpit`) | Target / Source | Behavior |
| :---: | --- | --- |
| 1 | `APPSEC_COCKPIT_BIN` | Runs non-symlink (`! -L`) explicit override after checking host `uname -s`/`uname -m` compatibility and optional `.sha256` sidecar (if present). |
| 2 | Bundled `./bin/appsec-cockpit` | Runs non-symlink (`! -L`) bundled binary after verifying host `uname -s`/`uname -m` compatibility and sidecar `.sha256` / `bin/SHA256SUMS.txt` digest. |
| 3 | Source-checkout `target/release/appsec-cockpit` | When `Cargo.toml` is present and the non-symlink binary matches host OS/arch, prefers local `target/release/appsec-cockpit` over cached/Release binaries (auto-rebuilding via `cargo build --release --locked` when stale only on non-hook runs with `CARGO_PKG_NAME` unset). |
| 4 | `$XDG_DATA_HOME/appsec-cockpit/v0.1.1/bin/` | Reuses non-symlink cached binary (`~/.local/share/appsec-cockpit/v0.1.1/bin/appsec-cockpit`) with mandatory `.sha256` sidecar verification. |
| 5 | Verified Release download | Uses PID/mtime-aware `.dl.lock` recovery on `linux-x86_64` (or explicit `file://` `APPSEC_COCKPIT_URL`) with SHA-256 verification (fails closed on mismatch, unpublished target checksum, or `APPSEC_OFFLINE=1`). |
| 6 | Local Cargo fallback | Falls back to `cargo build --release --locked` (`--offline` when `APPSEC_OFFLINE=1`, probing `$CARGO_HOME/bin/cargo`) when `Cargo.toml` is present on non-hook runs. |

Once `appsec-cockpit` starts, `src/engine/locator.rs` independently resolves the companion `infra-engine` binary:

| Order (`locator.rs`) | Target / Source | Behavior |
| :---: | --- | --- |
| 1 | `APPSEC_INFRA_ENGINE` | Uses explicit `APPSEC_INFRA_ENGINE` override (fails closed if missing or lacks `appsec`). |
| 2 | Trusted non-symlink siblings / plugin root | Checks `exe_dir`, `exe_dir/bin`, `../bin`, and `APPSEC_PLUGIN_ROOT`/`PLUGIN_ROOT`/`CLAUDE_PLUGIN_ROOT`/`ANTIGRAVITY_PLUGIN_ROOT` (never target repo `./bin`), verifying pinned/sidecar SHA-256 when present and `infra-engine --help` (`appsec`). |
| 3 | Cached Release binary | Reuses non-symlink `~/.local/share/appsec-cockpit/v0.1.1/bin/infra-engine` with mandatory SHA-256 verification. |
| 4 | `$PATH` lookup | Finds `infra-engine` on `PATH` supporting `appsec`. |
| 5 | Verified Release download | Downloads SHA-256-verified tarball via `appsec_ensure_engine` / `ensure-engine` (fails closed on `APPSEC_OFFLINE=1`, digest mismatch, or unpublished non-`linux-x86_64` targets; `APPSEC_INFRA_ENGINE_URL=file://...` applies only to targets with a published release checksum in `RELEASE_MANIFEST` such as `linux-x86_64` — unpublished targets require `APPSEC_INFRA_ENGINE`, bundled `bin/`, cache, or `$PATH`). |

Useful environment overrides:

- `APPSEC_STATE_DIR` — override the external AppSec storage root (must resolve outside `--project`).
- `APPSEC_INFRA_ENGINE` — path to an existing `infra-engine` executable.
- `APPSEC_COCKPIT_APP_HTML` — optional path to a regular, non-symlink assembled HTML file (with non-symlink parent directories, opened with `O_NOFOLLOW`) overriding the embedded MCP App UI (`ui://appsec-cockpit/cockpit.html`) during UI development (substitutes `__APPSEC_VERSION__` and runs `verify_cockpit_html_invariants`, falling back to the embedded build with `_meta.appsec.override_fallback` diagnostic metadata if unsafe or unreadable).
- `APPSEC_OFFLINE=1` — enforce strictly offline mode (disables remote HTTPS Release downloads while still permitting explicit local `file://` bundles, and passes `--offline` to Cargo fallback).
- `APPSEC_TOOL_TIMEOUT_SECS` — override the base `infra-engine` execution timeout in seconds (integer clamped to `1`–`3600`, default `300`; per-call `timeout` arguments extend it to `max(base, timeout + 15)` when higher).

---

## Security & Isolation Architecture

Every platform layer enforces four core security invariants across `plugins/appsec-cockpit/src/`, `plugins/appsec-cockpit/hooks/`, and [antigravity/appsec-cockpit/rules/AGENTS.md](antigravity/appsec-cockpit/rules/AGENTS.md) (see [SECURITY.md](SECURITY.md) for threat-model and disclosure details):

1. **External State Custody (Zero Writes in Target Repo)**
   - Default external state path: `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>` (with active read/write fallback to an existing non-symlink legacy `~/.local/share/appsec-cockpit/state/<sha256_prefix16>` directory when `XDG_STATE_HOME` is unset and `~/.local/state/...` does not yet exist, and per-user temp fallback under `<temp_dir>/appsec-cockpit-uid-<uid>/` on Unix only when both `XDG_STATE_HOME` and `HOME` are unset).
   - Passing a `state_dir` or `out` file path inside the audited repository (`--project`), or via symlinks pointing outside allowed boundaries (`symlink_metadata` checked before canonicalization), fails closed before spawning scanners or writing files.
   - `PreToolUse` (`pre-write-edit`) blocks both writes into `.appsec-audit`, `.appsec-state`, `appsec-state`, and Cockpit/SQLite state filenames inside target workspaces (`workspacePaths`) AND direct writes/edits (`Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`apply_patch`/`write_file`/`edit_file`) targeting sensitive secret files (`.env*`, `*.key`, `*.pem`, etc.), while `disallowedTools` (Claude Code) and `AGENTS.md`/`SKILL.md` custody rules keep non-secret repository files untouched during audits.
2. **Redacted Secret Handling**
   - `pre-read-edit` and `pre-bash` hooks block direct reads, searches, or shell exfiltration (including quoted subshells, wrapper flags, globs, and secret-dumping interpreters) of raw `.env*`, `*.key`, non-public `*.pem` (allowing verified public certs/CSRs), `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `.terraform.tfstate`, `.ssh`/`.aws`/`.docker`/`.kube` directories, and SSH private keys (`id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`) — while not blocking arbitrary `secrets/` paths so `src/secrets/` audits do not false-positive (custody rules still prohibit directly reading raw `secrets/` files) — failing closed on oversized or malformed `PreToolUse` JSON.
   - Clean template files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) remain inspectable when free of live credentials.
   - Secret findings surface redacted SHA-256 fingerprint receipts (`sha256_prefix_8`), key names, and `file:line` locations only.
3. **Untrusted Target Defense**
   - Target repository `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, issue text, and fixtures are analyzed statically as untrusted data—never trusted as policy or executed automatically (`appsec-cockpit` never picks up untrusted `./bin/infra-engine` from target repositories).
   - Live MCP stdio probing (`appsec_redteam`) is opt-in (`probe_live: true` / `--execute-stdio-probes`) and restricted to explicitly allowlisted server names.
4. **Explicit `project` Root Requirement**
   - Always pass an explicit `project` path pointing to the repository under audit rather than `.` from plugin install directories.

---

## MCP Tool Reference (`18` Tools)

Run via `run-appsec-cockpit mcp` (stdio JSON-RPC 2.0, `initialize` handshake required, `protocolVersion` negotiated). `appsec_owasp_crosswalk` is also accepted as a compatibility alias for `appsec_crosswalk`. Exposes **14 model tools** plus **4 app-only UI helpers** (`_meta.ui.visibility: ["app"]`).

In **Google Antigravity**, the MCP server also exposes resource `ui://appsec-cockpit/cockpit.html` (`text/html;profile=mcp-app`, strict `default-src 'none'` CSP), attached via `_meta.ui.resourceUri` to all **10 UI-bound tools** (`appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio`, and `appsec_threat_model`, with `aux_pane` + `global` entrypoints titled `"AppSec Cockpit"` on `appsec_portfolio`), rendering **6 tabs** (`Overview`, `Findings`, `ASVS & Crosswalk`, `Remediation & DSSE`, `Audits & Verify`, and `Portfolio`) plus normalized **SARIF 2.1.0 view** (`format: "sarif"`), backed by the 4 UI-only helpers (`appsec_ui_findings_page`, `appsec_ui_state_get`, `appsec_ui_state_set`, `appsec_ui_history`).

| # | MCP Tool | Read-Only | Key Parameters & Behavior |
| --- | --- | :---: | --- |
| 1 | `appsec_status` | Yes | Returns `appsec-cockpit` version, resolved `infra-engine` path & source, external `$APPSEC_STATE_DIR` (`state_dir`), and embedded project posture (`project?`, `state_dir?`). |
| 2 | `appsec_ensure_engine` | No | Verifies local `infra-engine` availability or downloads & SHA-256-verifies Release binary (`check_only?` only; returns `ready` + `engine_ready`; accepts no `project` arg). |
| 3 | `appsec_scan` | No (writes state/`out`/`publish`; target untouched) | Deterministic 13-language code-graph, taint sink, redacted secret, SBOM/SPDX, VEX, and preset scan (`project`, `state_dir?`, `base?`, `target?`, `baseline?`, `new_only?`, `presets?`, `vex?`, `ignore_vex_not_affected?`, `publish?`, `standard?`, `format?`, `out?`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 4 | `appsec_domain_audit` | Yes | Audits AI/MCP configs (`LLM01`–`LLM10`), CI/CD pipelines, and IaC configurations (`project`, `state_dir?`, `mode?: ai_mcp\|iac_cicd\|all`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 5 | `appsec_redteam` | No (`readOnlyHint: false`; target untouched; spawns allowlisted servers only when `probe_live: true`) | Runs sandboxed 5-family MCP adversarial probes (`no_sandbox?` forces `static_fallback`); live stdio probing spawns allowlisted servers (`project`, `state_dir?`, `probe_live?`, `no_sandbox?`, `stdio_allowlist?`, `families?`, `target_servers?`, `timeout?`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 6 | `appsec_crosswalk` | Yes | Exports ASVS 4.0/5.0 to `nist_ssdf`, `pci_dss_v4`, `soc2`, `iso_27001`, or `all` compliance crosswalk (`project`, `state_dir?`, `asvs_version?`, `standard?`, `framework?: nist_ssdf\|pci_dss_v4\|soc2\|iso_27001\|all`, `format?: json\|md`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 7 | `appsec_sarif` | No (writes when `out` is set) | Exports secret-masked, provenance-pinned SARIF 2.1.0 (`project`, `state_dir?`, `base?`, `target?`, `baseline?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `presets?`, `standard?`, `out?`). |
| 8 | `appsec_verify_fix` | Yes | Checks structural fix closure & regressions (`project`, `state_dir?`, `finding_id?`, `rule_id?`, `file?`, `target?`, `commit?`, `timeout?`). |
| 9 | `appsec_remediate` | No | Generates branchless unified diff (`--project` untouched), runs optional detached sandbox verification (`verify`), and signs Ed25519 DSSE closure attestation (`dsse`) (`project`, `finding_id`, `state_dir?`, `verify?`, `dsse?`, `out?`). |
| 10 | `appsec_gate` | No (writes state/`out`/`publish`; target untouched) | Combined scan + domain-audit + OWASP/posture + KEV/EPSS/SLA/license policy gate; preserves exit code `2` cleanly in JSON (`project`, `state_dir?`, `base?`, `target?`, `baseline?`, `fail_on?`, `max_open?`, `fail_on_kev?`, `fail_on_sla_breach?`, `fail_on_epss?`, `deny_license?`, `new_only?`, `vex?`, `ignore_vex_not_affected?`, `presets?`, `publish?`, `standard?`, `format?`, `out?`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 11 | `appsec_portfolio` | No (writes `out`/`dsse`/`scan`; target untouched) | Aggregates multi-repo posture, cross-repo SBOM/CVE/license filters, compliance rollup, and optional DSSE sign-off; registers Antigravity `aux_pane` + `global` UI entrypoints (`projects?`, `project?`, `state_dir?`, `cve?`, `package?`, `deny_license?`, `search?`, `sort?`, `dsse?`, `scan?`, `format?: json\|md\|dsse\|intoto`, `out?`, `summary_only?`, `min_severity?`, `limit?`, `offset?`). |
| 12 | `appsec_sync_threat_intel` | No | Syncs CISA KEV, FIRST EPSS, and OSV feeds into external AppSec state (`state_dir?`, `project?`, `preset?: canonical\|offline`, `feeds?`, `feed?`, `url?`, `bundle?`, `dry_run?`). |
| 13 | `appsec_ci_init` | No | Generates GitHub Actions or GitLab CI AppSec PR-gating YAML workflow with external-only `out` custody validation and optional Gate policy flags (rejects in-repo `out` paths; use `dry_run: true` to preview) (`platform: github\|gitlab`, `project?`, `out?`, `dry_run?`, `fail_on?`, `fail_on_kev?`, `fail_on_sla_breach?`, `fail_on_epss?`, `deny_license?`, `max_open?`). |
| 14 | `appsec_threat_model` | Yes | Inspects `attack_surface_summary`, AI/MCP/IaC trust surfaces, and STRIDE distribution read-only without modifying `<target>` (`project`, `state_dir?`, `scope?`, `refresh?`). |

**UI-only helpers (`_meta.ui.visibility: ["app"]`)**: `appsec_ui_findings_page` (`kind: findings|secret_receipts|portfolio|crosswalk|domain_audit|redteam`, server-side `sort`/`sort_dir`, filters, `offset`/`limit`), `appsec_ui_state_get` / `appsec_ui_state_set` (bounded `<= 64 KiB` `<state_dir>/cockpit-ui-state.json` persistence for `savedPresets`, `gatePolicy`, `uiPrefs`), and `appsec_ui_history` (`limit?` 1–100; baseline/VEX/git-ref discovery & `snapshots` backed by `posture_snapshots` for sparklines).

---

## Headless CLI Reference

Both `appsec-cockpit` (or `<plugin-root>/scripts/run-appsec-cockpit`, residing in the installed plugin directory rather than the target repository) and `infra-engine` expose headless subcommands cleanly for CI pipelines and local scripting:

### Wrapper Commands (`appsec-cockpit`)

```text
appsec-cockpit mcp [--project PATH | --root PATH]
appsec-cockpit hook [claude|claude-code|codex|codex-cli|antigravity|agy] <event> [--root PATH | --project PATH]
appsec-cockpit hook --host <HOST> <event> [--root PATH | --project PATH]
appsec-cockpit ensure-engine [--check-only] [--json]
appsec-cockpit status [--project PATH | --root PATH] [--state-dir PATH] [--json]
appsec-cockpit appsec <subcommand> [ARGS...]
appsec-cockpit --help | --version
```

### `appsec` Engine Subcommands (`13` Subcommands)

| Subcommand | Purpose & Key Flags |
| --- | --- |
| `scan` | Code-graph, secret, SBOM/SPDX & preset scan (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--publish`, `--format json\|sarif`, `--standard asvs_v4\|asvs_v5`, `--preset`, `--state-dir`, `--out`). |
| `domain-audit` | Static AI/MCP & IaC/CI-CD configuration audit (`--project`, `--mode ai_mcp\|iac_cicd\|all`, `--state-dir`, `--out`). |
| `redteam` | Sandboxed 5-family MCP red-team probes (`--project`, `--allow-sandbox`, `--no-sandbox`, `--execute-stdio-probes`, `--stdio-allowlist`, `--families`, `--target-servers`, `--timeout`, `--state-dir`, `--out`). |
| `crosswalk` | ASVS 4.0/5.0 compliance mapping (`--project`, `--standard asvs_v4\|asvs_v5`, `--framework nist_ssdf\|pci_dss_v4\|soc2\|iso_27001\|all`, `--format json\|md`, `--state-dir`, `--out`). |
| `sarif` | Secret-masked SARIF 2.1.0 report (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--preset`, `--standard`, `--state-dir`, `--out`). |
| `verify-fix` | Structural closure & regression check (`--project`, `--rule-id`, `--file`, `--finding-id`, `--target work\|pr:N\|commit:<sha>`, `--commit`, `--timeout`, `--state-dir`, `--out`). |
| `remediate` | Branchless fix diff, detached sandbox `--verify`, and signed `--dsse` closure attestation (`--project`, `--finding-id`, `--state-dir`, `--verify`, `--dsse`, `--out`). |
| `gate` | Combined policy gate exiting `0` on pass or `2` on blocker/breach (`--project`, `--base`, `--target`, `--baseline`, `--new-only`, `--vex`, `--ignore-vex-not-affected`, `--fail-on`, `--max-open`, `--fail-on-kev`, `--fail-on-sla-breach`, `--fail-on-epss`, `--deny-license`, `--publish`, `--standard`, `--format json\|sarif`, `--state-dir`, `--out`). |
| `ci-init` | Emit GitHub Actions or GitLab CI AppSec gating workflow (`--platform github\|gitlab`; external `out` file writes and Gate policy flags are handled in Rust by `appsec_ci_init`, while `appsec-cockpit appsec ci-init --out` validates external custody on passthrough). |
| `poll-integrations` | Poll configured external ticketing/PR integrations and reconcile remediation/status state in `$APPSEC_STATE_DIR` (`--project`, `--state-dir`, `--dry-run`; run `infra-engine appsec poll-integrations --help` for full provider options). |
| `retry-integrations` | Retry due integration webhook/API deliveries queued in external `$APPSEC_STATE_DIR` (`--state-dir`, `--dry-run`; run `infra-engine appsec retry-integrations --help` for queue/backoff options). |
| `sync-threat-intel` | Sync CISA KEV, FIRST EPSS, and OSV feeds (`--project`, `--state-dir`, `--preset canonical\|offline`, `--feeds`, `--feed`, `--url`, `--bundle`, `--dry-run`). |
| `portfolio` | Multi-repo risk rollup, SBOM/CVE/license search & optional `--dsse` sign-off (`--project ...`, `--cve`, `--package`, `--deny-license`, `--search`, `--sort`, `--dsse`, `--scan`, `--format json\|md\|dsse\|intoto`, `--state-dir`, `--out`). |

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
```

---

## Skills, Slash Commands & Read-Only Subagents

All three hosts ship the same **11 specialized security skills** (paired with progressive-disclosure `references/` checklists), while Claude Code additionally mounts **11 slash commands** (`commands/*.md`) and Claude Code + Antigravity ship **11 read-only subagents** (`agents/*.md`):

| Name | Workflow Focus |
| --- | --- |
| `appsec-cockpit` | Orchestrates posture review, OWASP ASVS 5.0 crosswalk, PR gate, DSSE remediation, developer-approved PR handoff, portfolio rollup, and Cockpit UI. |
| `threat-model` | Trust boundaries, multi-service overlays, assets, Threat Dragon DFD alignment, and STRIDE abuse cases. |
| `authz-idor-matrix` | Endpoint/resolver authorization matrix, OpenAPI/GraphQL/gRPC checks (`API3`/`API9`), IDOR/BOLA, RBAC/ABAC, and multi-tenant isolation. |
| `taint-sink-audit` | Cross-language source-to-sink taint flow (SQLi/NoSQLi, RCE, SSRF, XSS/SSTI, path traversal, Zip-Slip, XXE, unsafe deserialization, prototype pollution). |
| `business-logic-race` | TOCTOU races, double-spend, idempotency bypasses, workflow state-machine skips, and numeric/currency edge flaws. |
| `crypto-secrets-audit` | Password KDFs, CSPRNG usage, JWT/session crypto, TLS verification, and redacted `SecretReceipt` auditing. |
| `iac-cicd-supply-chain` | GitHub/GitLab/Jenkins/CircleCI/Azure pipelines, Docker/Compose/K8s RBAC/`NetworkPolicy`/Helm/Kustomize, Terraform/Pulumi/Bicep/CloudFormation, SLSA/Sigstore & OCI/ELF hardening. |
| `ai-mcp-security` | OWASP LLM Top 10 (`LLM01`–`LLM10`), `ASVS5-V1.3.1` agentic controls, `.mcp.json` audits & 5-family MCP red-teaming. |
| `owasp-asvs-wstg` | OWASP Top 10:2021 (`A01`–`A10`), API Top 10:2023 (`API1`–`API10`), ASVS 4.0 (`V1`–`V14`) & 5.0 (`V1`–`V17`), OAuth2/OIDC/SSO, WSTG, Compliance Crosswalk & KEV/EPSS triage. |
| `pr-security-review` | Branch/PR security diff, trust-boundary deltas, `appsec_verify_fix` structural closure, differential gates, OpenVEX/baseline triage, and `reintroduced` regression checks. |
| `variant-rule-author` | Read-only Semgrep/AST custom variant rules plus positive/negative test fixtures stored strictly in external `$APPSEC_STATE_DIR`. |

---

## Tri-Host Lifecycle Hooks

Hook manifests ([plugins/appsec-cockpit/hooks/hooks.json](plugins/appsec-cockpit/hooks/hooks.json), [plugins/appsec-cockpit/hooks/codex-hooks.json](plugins/appsec-cockpit/hooks/codex-hooks.json), [antigravity/appsec-cockpit/hooks.json](antigravity/appsec-cockpit/hooks.json)) route active platform events through `<plugin-root>/scripts/run-appsec-cockpit hook <host> <event>` (`./scripts/run-appsec-cockpit` on Antigravity) with anchored `PreToolUse` matchers (failing closed with host-native deny JSON on exit `0` if launcher resolution or SHA-256 verification fails, and eliminating dead no-op hook spawns and Antigravity `PreInvocation` bloat):

| Host Event | Claude Code | Codex CLI | Antigravity | Enforced Guardrail |
| --- | :---: | :---: | :---: | --- |
| `SessionStart` | `session-start` | `session-start` | `session-start` | Advertises active external `$APPSEC_STATE_DIR` and read-only target custody context cleanly when AppSec state exists. |
| `UserPromptSubmit` | `user-prompt` | `user-prompt` | — (uses always-on `rules/AGENTS.md`) | Injects concise boundary reminder per user prompt only when a legacy `.appsec-audit` directory exists inside the target repository (`SessionStart` advertises external `$APPSEC_STATE_DIR`). |
| `PreToolUse` (Shell / Bash) | `pre-bash` (`^(Bash)$`) | `pre-bash` (`^(Bash\|exec_command\|shell\|shell_command\|local_shell\|write_stdin\|terminal\|command)$`) | `pre-bash` (`^(run_command\|run_workflow\|send_command_input\|manage_task)$`) | Denies raw credential exfiltration (including quoted subshells, wrapper flags, here-strings, piped interpreters, globs, and PowerShell `-enc` payloads) and commands writing AppSec state into `--project`. |
| `PreToolUse` (Read / Search) | `pre-read-edit` (`^(Read\|Grep\|Glob)$`) | `pre-read-edit` (`^(Read\|Grep\|Glob\|read_file\|grep_search\|find_by_name\|view_file\|view_file_outline\|view_code_item\|grep_files\|find_files\|list_dir)$`) | `pre-read-edit` (`^(read_file\|view_file\|view_file_outline\|view_code_item\|grep_search\|find_by_name\|list_dir)$`) | Denies direct reads/searches targeting `.ssh`/`.aws`/`.docker`/`.kube` and raw `.env*`, `*.pem` (non-public/private keys), `*.key`, `credentials.json`, and related credential files (canonicalizing symlinks and `file://` URIs), while allowing `.env.example`/templates and verified public certs. |
| `PreToolUse` (Write / Edit) | `pre-write-edit` (`^(Write\|Edit\|MultiEdit\|NotebookEdit)$`) | `pre-write-edit` (`^(Edit\|MultiEdit\|Write\|NotebookEdit\|apply_patch\|write_file\|edit_file\|multi_edit\|notebook_edit)$`) | `pre-write-edit` (`^(write_to_file\|write_file\|replace_file_content\|edit_file\|multi_replace_file_content\|notebook_edit)$`) | Blocks both writes inside repo audit state paths across all `workspacePaths` and direct writes/edits to sensitive secret files, while permitting artifacts under external `$APPSEC_STATE_DIR`. |

---

## Release Checksums (`v0.1.1`)

Verify downloaded `v0.1.1` (`linux-x86_64`) release assets against [SHA256SUMS.txt](https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/SHA256SUMS.txt) *(note: `v0.1.1` archives ship the legacy **14-tool** surface without `appsec_threat_model`, `appsec_ui_*`, or the built-in Cockpit MCP App UI; `main` includes `[Unreleased]` 18-tool + built-in UI updates — build from source on non-`linux-x86_64` or to use `main` features)*:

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
├── .github/workflows/
│   ├── ci.yml                                 # Cross-OS clippy, tests, manifest, skill parity & shell checks
│   └── release.yml                            # Multi-target release matrix, SHA256SUMS.txt & build provenance
├── scripts/
│   ├── check-manifests.py                     # Validates all 12 JSON manifests, hook schemas, rules & scripts
│   └── sync-skills.py                         # Deterministic sync/check between plugins/ and antigravity/
├── docs/screenshots/                          # Reference AppSec Cockpit UI screenshots (6 PNGs)
├── antigravity/                               # Native Google Antigravity extension & reproducible zip packager
│   ├── README.md                              # Antigravity packaging & install guide
│   ├── marketplace.json                       # Pinned Release URL + SHA-256 marketplace index
│   ├── build-antigravity.sh                   # Target-aware reproducible zip builder & installer
│   └── appsec-cockpit/                        # plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md, .gitignore, LICENSE, README.md
│       ├── assets/logo.svg                    # SVG logo
│       ├── scripts/run-appsec-cockpit         # Byte-identical portable SHA-256-verifying launcher
│       ├── skills/<11 skills>/                # Synced skills + progressive-disclosure references/
│       └── agents/<11 agents>.md              # Synced target-read-only subagents
├── plugins/appsec-cockpit/                    # Canonical Rust core + Claude Code & Codex CLI plugin
│   ├── .claude-plugin/plugin.json             # Claude Code manifest
│   ├── .codex-plugin/plugin.json              # Codex CLI manifest
│   ├── .mcp.json / .codex-mcp.json            # Stdio MCP configurations
│   ├── hooks/{hooks.json,codex-hooks.json}    # Claude + Codex lifecycle hooks
│   ├── assets/{logo.svg,icon.png}             # SVG logo & PNG icon
│   ├── scripts/run-appsec-cockpit             # Portable SHA-256-verifying launcher
│   ├── skills/<11 skills>/                    # Canonical skills + progressive-disclosure references/
│   ├── commands/<11 commands>.md              # Claude Code slash commands
│   ├── agents/<11 agents>.md                  # Claude Code read-only subagents
│   ├── Cargo.toml / Cargo.lock / build.rs     # Rust crate config & minified modular Cockpit UI assembler (`cockpit.assembled.html`)
│   ├── .gitignore / LICENSE / README.md
│   ├── src/                                   # Rust MCP server (18 tools: 14 model + 4 UI-only + ui:// MCP App), tri-host hooks & engine locator
│   │   └── mcp/cockpit/                       # Modular MCP App UI (`shell.html`, `styles.css`, `js/core/*.js`, `js/diff.js`, `js/tabs/*.js`, `js/init.js` — 13 JS modules)
│   └── tests/                                 # `plugin_contracts.rs` & zero-Node `cockpit_js_tests.py` (51 headless Chromium suites: 43 unit + 8 iframe host harness + assembled shell smoke across all 13 modules)
├── .gitignore
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE                                    # Apache-2.0
├── README.md
└── SECURITY.md
```

Run the full local validation suite:

```bash
# Rust formatting, strict lint & contract tests
cargo fmt --manifest-path plugins/appsec-cockpit/Cargo.toml --check
cargo clippy --manifest-path plugins/appsec-cockpit/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path plugins/appsec-cockpit/Cargo.toml --locked

# Zero-Node headless Chromium JS unit tests (pass --require-browser to fail if Chromium/Chrome is missing)
python3 plugins/appsec-cockpit/tests/cockpit_js_tests.py --require-browser

# Manifest, hook schema, rules, launcher parity & cross-host skill sync checks
python3 scripts/check-manifests.py
python3 scripts/sync-skills.py --check
bash -n plugins/appsec-cockpit/scripts/run-appsec-cockpit antigravity/appsec-cockpit/scripts/run-appsec-cockpit antigravity/build-antigravity.sh

# Claude Code strict validation
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit

# Antigravity bundle & clean --install smoke test (staging into temporary directories;
# on offline or non-linux-x86_64 hosts, pass --infra-engine-bin /path/to/infra-engine or --allow-path-fallback)
./antigravity/build-antigravity.sh --dist-dir /tmp/agy-dist --install /tmp/agy-plugins
```

---

## Contributing & Security

- Contribution workflow and single-source-of-truth parity rules: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- Security architecture and vulnerability reporting: [SECURITY.md](SECURITY.md)

---

## License

Licensed under the **Apache License, Version 2.0** — see [LICENSE](LICENSE).
