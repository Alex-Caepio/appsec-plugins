# AppSec Cockpit — Native Antigravity Extension

Native **Google Antigravity** extension bundle for **AppSec Cockpit**, built from source definitions under `antigravity/appsec-cockpit/` and reproducibly packaged with compiled `bin/appsec-cockpit` (`0755`) and `bin/infra-engine` (`0755`) binaries.

> **Release `v0.1.1` vs. `main` (`[Unreleased]`) Notice**: The pinned `v0.1.1` release binaries and `.zip` bundle (`appsec-cockpit-antigravity.zip` / `antigravity/marketplace.json`) ship the **legacy 14-tool surface without the built-in Cockpit MCP App UI** (`appsec_threat_model`, `appsec_ui_*`, and `ui://appsec-cockpit/cockpit.html` are `[Unreleased]` on `main`). To use the **18-tool** surface and built-in **Cockpit MCP App UI** (or run on non-`linux-x86_64` platforms), build and install from source on `main` via `./antigravity/build-antigravity.sh --install --dist-dir ./dist` (or `cargo build --release --locked`).

## Extension Summary (`1` Extension, `18` MCP Tools + MCP App UI on `main`, `11` Skills, `11` Read-Only Subagents)

| Extension | Version | Default State | MCP Server & UI (`mcp_config.json`) | Hooks (`hooks.json`) | Skills | Subagents |
| --- | --- | --- | --- | --- | --- | --- |
| **`appsec-cockpit`** | `0.1.1` | Enabled (`disabled: false`) | `18` tools (`14` model + `4` UI helpers via `${PLUGIN_ROOT}/scripts/run-appsec-cockpit mcp`) + `ui://appsec-cockpit/cockpit.html` | `SessionStart`, `PreToolUse` | `11` | `11` (read-only target custody) |

## Anatomy of the Extension

- `plugin.json`: Antigravity manifest (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
- `mcp_config.json`: Local stdio JSON-RPC 2.0 MCP server (`${PLUGIN_ROOT}/scripts/run-appsec-cockpit mcp`) exposing **14 `appsec_*` model tools** (plus **4 app-only UI helpers**: `appsec_ui_findings_page`, `appsec_ui_state_get`, `appsec_ui_state_set`, `appsec_ui_history`) and the native **Antigravity MCP App UI** (`ui://appsec-cockpit/cockpit.html`, `text/html;profile=mcp-app`) attached to all **10 UI-bound tools** (`appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio`, and `appsec_threat_model`, with `aux_pane` + `global` sidebar entrypoints on `appsec_portfolio`). The UI renders **6 tabs** (`Overview`, `Findings`, `ASVS & Crosswalk`, `Remediation & DSSE`, `Audits & Verify`, and `Portfolio`) plus normalized **SARIF 2.1.0 view** (`format: "sarif"`), trend sparklines, drawer stepping (`n`/`p`), live VEX impact preview, SBOM explorer, cluster scatter, and streaming progress/cancel (`notifications/cancelled`).
- `hooks.json`: Native Antigravity lifecycle guardrails (`SessionStart` + anchored `PreToolUse` matchers on `^(run_command|run_workflow|send_command_input|manage_task)$`, `^(read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name|list_dir)$`, and `^(write_to_file|write_file|replace_file_content|edit_file|multi_replace_file_content|notebook_edit)$`) blocking raw secret exfiltration, direct secret-file writes, and target-repo state writes while avoiding per-LLM-call `PreInvocation` or no-op hook overhead. `scripts/run-appsec-cockpit` enforces `! -L` symlink guards on bundled/source-release/cached binaries and fails closed on `PreToolUse` resolution/digest errors by returning Antigravity deny JSON (`{"decision":"deny","reason":"BLOCKED: ..."}`, exit `0`).
- `rules/AGENTS.md`: Always-on plain-Markdown policy scoped to AppSec workflows, documenting all 18 MCP tools (`14` model + `4` UI-only helpers), `ui://appsec-cockpit/cockpit.html`, explicit `project` roots (`appsec_ensure_engine` takes `check_only?` only), external `$APPSEC_STATE_DIR` custody, redacted secret handling, ASVS 5.0 standards, and DSSE closure verification.
- `skills/<skill>/SKILL.md` (with progressive-disclosure `references/`): `11` portable AppSec skills adapted and kept in sync with `plugins/appsec-cockpit/skills/` via `scripts/sync-skills.py`.
- `agents/<agent>.md`: `11` subagent profiles (`subagent: true`, `mainAgent: false`) enforcing target-repository read-only discipline via prompt policy alongside `pre-write-edit` secret/state custody while allowing external report writing under `$APPSEC_STATE_DIR/artifacts/`.

## Building & Installing

> **Release `v0.1.1` & Platform Compatibility**: Prebuilt `v0.1.1` release binaries (`linux-x86_64`) and `appsec-cockpit-antigravity.zip` (indexed in [`antigravity/marketplace.json`](marketplace.json)) ship the **legacy 14-tool surface without the built-in MCP App UI**. For `main` (`[Unreleased]`) **18-tool + built-in MCP App UI** features — or on Linux `aarch64` or macOS (`darwin-arm64` / `darwin-x86_64`) — build and install locally from source with `./antigravity/build-antigravity.sh --install` (auto-compiles `appsec-cockpit` via `cargo build --release --locked` and resolves `infra-engine` via `ensure-engine` on online `linux-x86_64` hosts; on **offline** or **non-`linux-x86_64`** hosts — where no prebuilt `infra-engine` release checksum/archive is published and `$PATH` is skipped by default — pass `--infra-engine-bin /path/to/infra-engine` / `APPSEC_INFRA_ENGINE`, stage a matching `dist/infra-engine-v0.1.1-<target>.tar.gz` + `SHA256SUMS.txt` or cached binary, or pass `--allow-path-fallback`).

### Local Install & Reproducible `.zip` Packaging

Run from the repository root:

```bash
# Build target-qualified dist/appsec-cockpit-antigravity-<target>.zip, compat dist/appsec-cockpit-antigravity.zip, and SHA256SUMS.txt:
./antigravity/build-antigravity.sh --dist-dir ./dist

# Install self-contained extension into ~/.gemini/config/plugins/appsec-cockpit/ and emit release artifacts:
./antigravity/build-antigravity.sh --install --dist-dir ./dist
```

`build-antigravity.sh`:
- Automatically builds `appsec-cockpit` via `cargo build --release --locked` when a prebuilt binary is not already present or `target/release/appsec-cockpit` is stale against `Cargo.toml`/`Cargo.lock`/`src/` (probing `$CARGO_HOME/bin/cargo` too; pass `--no-build` to require prebuilt binaries, `--appsec-cockpit-bin` / `--infra-engine-bin` or `APPSEC_COCKPIT_BIN` / `APPSEC_INFRA_ENGINE` to specify binaries explicitly, or `--allow-path-fallback` on offline / non-`linux-x86_64` hosts when `infra-engine` is on `$PATH`).
- Validates ELF/Mach-O/PE host/target architecture headers (even under `--skip-exec-check`), verifies SHA-256 digests (`SHA256SUMS.txt`, known `v0.1.1` `linux-x86_64` release digests, or `--appsec-cockpit-sha256` / `--infra-engine-sha256`), and verifies live binary capabilities (exact `appsec-cockpit --version` match and `infra-engine --help` advertising `appsec`).
- Validates `antigravity/appsec-cockpit/plugin.json` against `antigravity/marketplace.json`, checks `rules/AGENTS.md`, launcher parity, and `sync-skills.py --check`, writes target-qualified `.zip` archives (plus compatibility `appsec-cockpit-antigravity.zip` on `linux-x86_64` or `--compat-zip`) with `bin/SHA256SUMS.txt` bundled, `.gitignore` excluded, reproducible (`FIXED_ZIP_TIME`) timestamps, and `0755` executable mode on `bin/*` and `scripts/*`, emits `<dist-dir>/SHA256SUMS.txt`, and installs cleanly via atomic staging (`--install`) without modifying `~/.gemini/config/config.json`.

### Installing & Registering in Antigravity (`agy plugin install`, `plugins.json` vs. `marketplace.json`)

```bash
python3 ./scripts/check-manifests.py
python3 ./scripts/sync-skills.py --check

# Recommended: Clean local source build + atomic install of `main` (18 tools + built-in Cockpit MCP App UI) into ~/.gemini/config/plugins/appsec-cockpit/
# (add `--infra-engine-bin /path/to/infra-engine` or `--allow-path-fallback` on offline or non-linux-x86_64 hosts):
./antigravity/build-antigravity.sh --install --dist-dir ./dist

# Option 1: Install directly from GitHub tree via Antigravity CLI (no local Cargo workspace; auto-downloads verified v0.1.1 linux-x86_64 binaries which ship the legacy 14-tool surface without the built-in UI; pre-warm via `./scripts/run-appsec-cockpit status` before opening sessions to avoid cold-start download contention in hooks; on macOS/arm64 or for main's 18-tool UI use build-antigravity.sh --install or set APPSEC_COCKPIT_BIN/APPSEC_INFRA_ENGINE)
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/tree/main/antigravity/appsec-cockpit

# Option 2: Clean install or upgrade from self-contained Linux x86_64 offline v0.1.1 release archive (legacy 14-tool surface without the built-in MCP App UI; includes bundled bin/appsec-cockpit, bin/infra-engine & bin/SHA256SUMS.txt)
curl -fsSLO https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/appsec-cockpit-antigravity.zip
echo "1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e  appsec-cockpit-antigravity.zip" | sha256sum -c -
rm -rf ~/.gemini/config/plugins/appsec-cockpit
mkdir -p ~/.gemini/config/plugins/appsec-cockpit
unzip -q appsec-cockpit-antigravity.zip -d ~/.gemini/config/plugins/appsec-cockpit
```

Antigravity discovers plugins placed under `~/.gemini/config/plugins/` (or `.agents/plugins/` inside a workspace), installed via `agy plugin install`, or explicitly registered in **`plugins.json`** (`~/.gemini/config/plugins.json` or `.agents/plugins.json` using `"entries"` / `"inherits"` pointing to a parent directory whose immediate subdirectory contains `appsec-cockpit/plugin.json`, e.g. `{"entries": [{"path": "/path/to/appsec-plugins/antigravity"}]}`). Antigravity does **not** load Claude-style `marketplace.json` catalogs natively; [`antigravity/marketplace.json`](marketplace.json) is a repository release/checksum index file (validated by `scripts/check-manifests.py` and `build-antigravity.sh --verify-marketplace-sha256`) recording the SHA-256-pinned `v0.1.1` `linux-x86_64` `.zip` URL (`1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e`, legacy 14-tool surface without the built-in MCP App UI).
