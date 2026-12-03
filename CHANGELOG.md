# Changelog

All notable changes to **appsec-plugins** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`appsec_cockpit_stop` (15th MCP tool)**: Gracefully stops the loopback AppSec Cockpit Web UI daemon tracked in external `$APPSEC_STATE_DIR` (with Windows `taskkill` fallback).
- **Antigravity MCP App UI (`ui://appsec-cockpit/cockpit.html` via `src/mcp/cockpit.html`)**: Interactive `text/html;profile=mcp-app` dashboard with `@media (prefers-color-scheme: dark)` theming, **6 tabs** including **`Audits & Verify`** (`appsec_domain_audit`, `appsec_redteam`, `appsec_verify_fix`), normalized **SARIF 2.1.0 view** (`normalizeSarifToScan`), `stateDir` persistence, multi-repo Portfolio `Apply` + `sla_desc`/`kev_desc`/`cve` filtering, and `appsec_ui_findings_page` pagination across all **9 UI-bound tools** (`appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio`, with `aux_pane` + `global` entrypoints on `appsec_portfolio`).
- **CI/CD & Validation Tooling**:
  - `.github/workflows/ci.yml`: `ubuntu-latest`, `ubuntu-24.04-arm`, and `macos-latest` validation/tests (`cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`, `check-manifests.py`, `bash -n`, fail-closed `PreToolUse` & `build-antigravity.sh --install` smoke checks), plus `windows-compile-check` (`cargo clippy` on `windows-latest`).
  - `.github/workflows/release.yml`: cross-platform build matrix (`linux-x86_64`, `linux-aarch64`, `darwin-arm64`, `darwin-x86_64`), strict tag/HEAD and `infra-engine` validation, Bash 3.2 `set -u` safety, `fail_on_unmatched_files: true`, `SHA256SUMS.txt`, and `actions/attest-build-provenance`.
  - `scripts/check-manifests.py`, `scripts/sync-skills.py`, `antigravity/appsec-cockpit/.gitignore`, `SECURITY.md`, `CONTRIBUTING.md`, and progressive-disclosure `references/` checklists.

### Changed
- **Host Contracts & Hooks**:
  - Tightened and anchored (`^(...)$`) `PreToolUse` matchers across Claude (`hooks.json`), Codex (`codex-hooks.json`, adding `view_file_outline|view_code_item|write_file|edit_file`), and Antigravity (`hooks.json`, adding `send_command_input`).
  - Removed dead no-op hook registrations and Antigravity `PreInvocation` bloat; normalized `.codex-plugin/plugin.json` `interface.category` to `"security"`, aligned `antigravity/appsec-cockpit/mcp_config.json`, updated `antigravity/appsec-cockpit/rules/AGENTS.md` (all 15 MCP tools + `appsec_ui_findings_page`, `ui://appsec-cockpit/cockpit.html`, no YAML frontmatter), and fixed marketplace metadata.
- **Packaging, Launcher & Sync Hardening**:
  - Hardened `run-appsec-cockpit` with fail-closed `PreToolUse` host-native deny JSON (`exit 0`), `! -L` symlink guards, source-checkout `target/release/appsec-cockpit` precedence over stale user cache, CRLF `SHA256SUMS.txt` handling, stale `.dl.lock` recovery, and `$CARGO_HOME/bin/cargo` probing.
  - Hardened `antigravity/build-antigravity.sh` to honor `--dist-dir`, pin versioned tarballs, handle `.exe` binaries, skip `.gitignore`, bundle `bin/SHA256SUMS.txt`, validate ELF/Mach-O/PE headers, and stage `--install` atomically.
  - Extended `sync-skills.py` with Antigravity body/tool rewrites (`edit_file`/`write_file`, `rg` via `run_command`, `<plugin-root>`, 9 UI tools) and `SHARED_FILES_TO_SYNC` (`run-appsec-cockpit`, `logo.svg`, `LICENSE`, `.gitignore`), and updated `check-manifests.py` to parse `schema.rs` tools dynamically, split matchers on `|`, and check `LICENSE`/`.gitignore`/README checksum parity.
- **Rust Core & Security Hardening**:
  - Hardened hooks (`hooks/paths.rs`, `PreWriteEdit` secret-file blocking, `file://` URI / tilde / Windows drive / `notebook_path` / quoted diff normalization, expanded `PreBash` shell lexer including here-strings, piped interpreters, `busybox`/`env`/`time`/BSD `script`, PowerShell `-enc`, curl/sed/find/bulk-copy rules, and pipeline-scoped secret tracking).
  - Hardened `engine` (`engine/http.rs` shared RFC 9112 loopback probe, `DownloadLock` stale-eviction serialization, `ETXTBSY`/`EINTR` spawn/pipe retries in `locator.rs`, per-user `temp_state_root` & explicit `O_NOFOLLOW` allowlist in `state.rs`, pure-Rust SHA-256, safe `resolve_cockpit_source` containment) and `mcp` (full serialized `CallToolResult` budget enforcement, multi-root `roots/list` handling, LRU `SESSION_CACHE`, `apply_string_min_length`, duplicate in-flight & concurrency guards, regression tests).
- **Skills, Agents, Commands & Documentation**:
  - Aligned 11 skills, slash commands, read-only subagents, `rules/AGENTS.md`, and repository docs (`README.md`, `plugins/appsec-cockpit/README.md`, `antigravity/README.md`, `antigravity/appsec-cockpit/README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`) with actual `~/.local/state/` paths, launcher vs `locator.rs` resolution orders, 9 UI tools + `Audits & Verify`/SARIF view, Codex `/hooks` trust setup, and clean Antigravity upgrade steps.

## [0.1.1] - 2026-04-01

### Added
- Standalone tri-host packaging for Claude Code, Codex CLI, and Google Antigravity with SHA-256-verified `v0.1.1` Linux `x86_64` binaries (`appsec-cockpit-v0.1.1-linux-x86_64.tar.gz`, `infra-engine-v0.1.1-linux-x86_64.tar.gz`, and `appsec-cockpit-antigravity.zip`).
- Native Antigravity bundle (`antigravity/appsec-cockpit/`), reproducible `antigravity/build-antigravity.sh`, and contract test suite (`plugins/appsec-cockpit/tests/plugin_contracts.rs`).

## [0.1.0] - 2026-03-15

### Added
- Initial `appsec-cockpit` Rust MCP server, lifecycle hooks, 11 AppSec skills, slash commands, and read-only subagent definitions.
