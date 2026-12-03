# AppSec Cockpit — Native Antigravity Extension

Native **Google Antigravity** extension bundle for **AppSec Cockpit**, built from source definitions under `antigravity/appsec-cockpit/` and reproducibly packaged with compiled `bin/appsec-cockpit` (`0755`) and `bin/infra-engine` (`0755`) binaries.

## Extension Summary (`1` Extension, `15` MCP Tools + MCP App UI, `11` Skills, `11` Read-Only Subagents)

| Extension | Version | Default State | MCP Server & UI (`mcp_config.json`) | Hooks (`hooks.json`) | Skills | Subagents |
| --- | --- | --- | --- | --- | --- | --- |
| **`appsec-cockpit`** | `0.1.1` | Enabled (`disabled: false`) | `15` tools (`${PLUGIN_ROOT}/scripts/run-appsec-cockpit mcp`) + `ui://appsec-cockpit/cockpit.html` | `SessionStart`, `PreToolUse` | `11` | `11` (read-only target custody) |

## Anatomy of the Extension

- `plugin.json`: Antigravity manifest (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
- `mcp_config.json`: Local stdio JSON-RPC 2.0 MCP server (`${PLUGIN_ROOT}/scripts/run-appsec-cockpit mcp`) exposing 15 `appsec_*` tools plus the native **Antigravity MCP App UI** (`ui://appsec-cockpit/cockpit.html`, `text/html;profile=mcp-app`) attached to `appsec_scan`, `appsec_gate`, `appsec_crosswalk`, `appsec_remediate`, and `appsec_portfolio` (`aux_pane` + `global` sidebar entrypoints on `appsec_portfolio`).
- `hooks.json`: Native Antigravity lifecycle guardrails (`SessionStart` + `PreToolUse` on `run_command`, `read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name`, and file editors) blocking raw secret exfiltration and target-repo state writes while avoiding per-LLM-call `PreInvocation` or no-op hook overhead.
- `rules/AGENTS.md`: Always-on plain-Markdown policy scoped to AppSec workflows, documenting all 15 MCP tools, `ui://appsec-cockpit/cockpit.html`, explicit `project` roots, external `$APPSEC_STATE_DIR` custody, redacted secret handling, ASVS 5.0 standards, and DSSE closure verification.
- `skills/<skill>/SKILL.md` (with progressive-disclosure `references/`): `11` portable AppSec skills kept in sync with `plugins/appsec-cockpit/skills/` via `scripts/sync-skills.py`.
- `agents/<agent>.md`: `11` target-read-only subagents (`subagent: true`, `mainAgent: false`) with report-writing access scoped to external `$APPSEC_STATE_DIR/artifacts/`.

## Building & Installing

> **Platform Compatibility**: The prebuilt `v0.1.1` release archive (`appsec-cockpit-antigravity.zip` referenced by `antigravity/marketplace.json`) targets **`linux-x86_64`**. On Linux `aarch64` or macOS (`darwin-arm64` / `darwin-x86_64`), build locally with `./antigravity/build-antigravity.sh` (auto-builds `appsec-cockpit` via `cargo build --release --locked` and bundles a matching `infra-engine` binary).

### Local Install & Reproducible `.zip` Packaging

Run from the repository root:

```bash
# Build target-qualified dist/appsec-cockpit-antigravity-<target>.zip, compat dist/appsec-cockpit-antigravity.zip, and SHA256SUMS.txt:
./antigravity/build-antigravity.sh --dist-dir ./dist

# Install self-contained extension into ~/.gemini/config/plugins/appsec-cockpit/ and emit release artifacts:
./antigravity/build-antigravity.sh --install --dist-dir ./dist
```

`build-antigravity.sh`:
- Automatically builds `appsec-cockpit` via `cargo build --release --locked` when a prebuilt binary is not already present (pass `--no-build` to require prebuilt binaries, or `--appsec-cockpit-bin` / `--infra-engine-bin` to specify binaries explicitly).
- Verifies SHA-256 digests (`SHA256SUMS.txt`, known `v0.1.1` release digests, or `--appsec-cockpit-sha256` / `--infra-engine-sha256`) and verifies live binary capabilities (`appsec-cockpit --version` and `infra-engine --help` advertising `appsec`).
- Validates `antigravity/appsec-cockpit/plugin.json` against `antigravity/marketplace.json`, writes reproducible (`FIXED_ZIP_TIME`) `.zip` archives with `0755` executable mode on `bin/*` and `scripts/*`, emits `SHA256SUMS.txt`, and stages `--install` atomically without modifying `~/.gemini/config/config.json`.

### Validating & Installing from Marketplace or Release Archive

```bash
agy plugin validate --strict ./antigravity/marketplace.json --json
agy plugin validate --strict ./antigravity/appsec-cockpit --json
agy plugin validate --strict ./dist/appsec-cockpit-antigravity.zip --json

# Option 1: Install directly from GitHub tree (auto-downloads verified v0.1.1 Linux x86_64 binaries or builds via cargo on first use)
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/tree/main/antigravity/appsec-cockpit

# Option 2: Extract self-contained Linux x86_64 offline release archive (includes bundled bin/appsec-cockpit & bin/infra-engine)
curl -fsSLO https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.1/appsec-cockpit-antigravity.zip
echo "1d2353b964430f1c9265c41be9bbdf51d55238a66a84968127899503eaf41c9e  appsec-cockpit-antigravity.zip" | sha256sum -c -
mkdir -p ~/.gemini/config/plugins/appsec-cockpit
unzip -q appsec-cockpit-antigravity.zip -d ~/.gemini/config/plugins/appsec-cockpit
```

You can also point Antigravity at [antigravity/marketplace.json](marketplace.json) for catalog-based discovery and SHA-256-pinned URL installation on `linux-x86_64`.
