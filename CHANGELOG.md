# Changelog

All notable changes to **appsec-plugins** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`appsec_cockpit_stop` (15th MCP tool)**: Gracefully stops the loopback AppSec Cockpit Web UI daemon tracked in external `$APPSEC_STATE_DIR`.
- **Antigravity MCP App UI (`ui://appsec-cockpit/cockpit.html`)**: Interactive `text/html;profile=mcp-app` dashboard attached to `appsec_scan`, `appsec_gate`, `appsec_crosswalk`, `appsec_remediate`, and `appsec_portfolio`, with `aux_pane` and `global` sidebar entrypoints on `appsec_portfolio` — works out of the box without requiring an external `AI-Infrastructure` checkout.
- **CI/CD & Validation Tooling**:
  - `.github/workflows/ci.yml` (`ubuntu-latest` + `macos-latest`: `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `scripts/check-manifests.py`, `scripts/sync-skills.py --check`, `bash -n`, and launcher parity checks).
  - `.github/workflows/release.yml` (cross-platform build matrix for `linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `darwin-x86_64`, `SHA256SUMS.txt`, and `actions/attest-build-provenance`).
  - `scripts/check-manifests.py`, `scripts/sync-skills.py`, `SECURITY.md`, `CONTRIBUTING.md`, and progressive-disclosure `references/` checklists.

### Changed
- **Host Contracts & Hooks**:
  - Tightened `PreToolUse` matchers across Claude (`Read|Grep|Glob`), Codex (`Bash|exec_command|shell`, `Read|Grep|Glob`, `Edit|MultiEdit|Write|NotebookEdit|apply_patch`), and Antigravity (`read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name`).
  - Removed dead no-op hook registrations (`pre-subagent`, `post-write-edit`, `post-subagent`, `subagent-stop`, `stop`) and Antigravity per-LLM-call `PreInvocation` bloat from JSON hook configs.
  - Updated `antigravity/appsec-cockpit/mcp_config.json` to invoke `${PLUGIN_ROOT}/scripts/run-appsec-cockpit` directly without `"cwd"`, and updated `antigravity/appsec-cockpit/rules/AGENTS.md` to document all 15 MCP tools and `ui://appsec-cockpit/cockpit.html`.
- **Packaging & Marketplaces**:
  - Updated `antigravity/build-antigravity.sh` to remove hardcoded author-local paths, support automatic `cargo build --release --locked`, verify SHA-256 digests and `appsec` subcommand capabilities, emit target-qualified `.zip` + compatibility `.zip` + `SHA256SUMS.txt`, and validate against `antigravity/marketplace.json`.
  - Fixed `.agents/plugins/marketplace.json` (removed spurious `"authentication": "ON_INSTALL"`, normalized `"category": "security"`), `.claude-plugin/marketplace.json` and `.codex-plugin/plugin.json` (removed `"dual-compatible"` wording, aligned Codex capabilities and `defaultPrompt`), and `antigravity/marketplace.json` (added `owner.url`, `homepage`, `repository`).
- **Rust Core & Security Hardening**:
  - Hardened `hooks.rs` (`PreBash` quoted subcommand/wrapper/flag/write-custody parsing, `PreReadEdit` symlink canonicalization & search tools, multi-root `workspacePaths`, fail-closed oversized/malformed `PreToolUse` stdin, Antigravity `Stop` contract), `engine.rs` (removed untrusted `cwd/bin` discovery, pure-Rust SHA-256 verification, `resolve_cockpit_source` containment, `O_NOFOLLOW` private files, third-party plugin audit compatibility), and `mcp.rs` (schema-driven `validate_args`, accurate annotations, `appsec_ci_init` custody, symlink-safe `out` path checks, `initialize` handshake & lifecycle cleanup).

## [0.1.1] - 2026-04-01

### Added
- Standalone tri-host packaging for Claude Code, Codex CLI, and Google Antigravity with SHA-256-verified `v0.1.1` Linux `x86_64` binaries (`appsec-cockpit-v0.1.1-linux-x86_64.tar.gz`, `infra-engine-v0.1.1-linux-x86_64.tar.gz`, and `appsec-cockpit-antigravity.zip`).
- Native Antigravity bundle (`antigravity/appsec-cockpit/`), reproducible `antigravity/build-antigravity.sh`, and contract test suite (`plugins/appsec-cockpit/tests/plugin_contracts.rs`).

## [0.1.0] - 2026-03-15

### Added
- Initial `appsec-cockpit` Rust MCP server, lifecycle hooks, 11 AppSec skills, slash commands, and read-only subagent definitions.
