# AppSec Cockpit — Native Antigravity Extension

Native **Google Antigravity** extension bundle for **AppSec Cockpit**, built from source definitions under `antigravity/appsec-cockpit/` and reproducibly packaged with compiled `bin/appsec-cockpit` (`0755`) and `bin/infra-engine` (`0755`) binaries.

## Extension Summary (`1` Extension, `14` MCP Tools, `11` Skills, `11` Read-Only Subagents)

| Extension | Version | Default State | MCP Tools (`mcp_config.json`) | Hooks (`hooks.json`) | Skills | Subagents |
| --- | --- | --- | --- | --- | --- | --- |
| **`appsec-cockpit`** | `0.1.0` | Enabled (`disabled: false`) | `14` (`./scripts/run-appsec-cockpit mcp`) | `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop` | `11` | `11` (`read_file`, `run_command`, `manage_task`, `search_web`) |

## Anatomy of the Extension

- `plugin.json`: Antigravity manifest (`name`, `displayName`, `version`, `description`, `logo`, `suggestedPrompts`, `author`, `homepage`, `repository`, `disabled`).
- `mcp_config.json`: Local stdio JSON-RPC 2.0 MCP server (`./scripts/run-appsec-cockpit mcp`, `"cwd": "${PLUGIN_ROOT}"`).
- `hooks.json`: Native Antigravity lifecycle guardrails (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`) blocking raw secret exfiltration and target-repo state writes while staying non-intrusive on normal workflows.
- `rules/AGENTS.md`: Always-on plain-Markdown policy enforcing explicit `project` roots, external `$APPSEC_STATE_DIR` custody, strictly read-only target scanning, redacted secret receipts, ASVS 5.0 standards, and DSSE closure verification.
- `skills/<skill>/SKILL.md`: `11` portable AppSec skills (`appsec-cockpit` + `threat-model`, `authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`, `crypto-secrets-audit`, `iac-cicd-supply-chain`, `ai-mcp-security`, `owasp-asvs-wstg`, `pr-security-review`, `variant-rule-author`).
- `agents/<agent>.md`: `11` strictly read-only subagents (`subagent: true`, `mainAgent: false`, `tools: [read_file, run_command, manage_task, search_web]`).

## Building & Installing

### Local Install & Reproducible `.zip` Packaging

Run from the repository root:

```bash
# Build reproducible dist/appsec-cockpit-antigravity.zip (default --dist-dir ./dist):
./antigravity/build-antigravity.sh --dist-dir ./dist

# Install self-contained extension into ~/.gemini/config/plugins/appsec-cockpit/ and emit release zip:
./antigravity/build-antigravity.sh --install --dist-dir ./dist
```

`build-antigravity.sh` stages files cleanly into `$HOME/.gemini/config/plugins/appsec-cockpit/` (or the `--install DIR` target), enforces `0755` executable mode on `bin/*` and `scripts/*` (`0644` on source files) without modifying `~/.gemini/config/config.json`, and uses `FIXED_ZIP_TIME` (`2026-01-01 00:00:00`) for byte-reproducible `.zip` archives.

### Validating & Installing from GitHub or Release Archive

```bash
agy plugin validate --strict ./antigravity/marketplace.json --json
agy plugin validate --strict ./antigravity/appsec-cockpit --json
agy plugin validate --strict ./dist/appsec-cockpit-antigravity.zip --json

# Option 1: Install directly from GitHub tree (auto-downloads verified v0.1.0 binaries on first use)
agy plugin install https://github.com/Alex-Caepio/appsec-plugins/tree/main/antigravity/appsec-cockpit

# Option 2: Extract self-contained offline release archive (includes bundled bin/appsec-cockpit & bin/infra-engine)
curl -fsSLO https://github.com/Alex-Caepio/appsec-plugins/releases/download/v0.1.0/appsec-cockpit-antigravity.zip
echo "ef25fceffd4969229003f2fd6eefb554dcc3f5bdd78d0ffad33b516b5fbf649b  appsec-cockpit-antigravity.zip" | sha256sum -c -
mkdir -p ~/.gemini/config/plugins/appsec-cockpit
unzip -q appsec-cockpit-antigravity.zip -d ~/.gemini/config/plugins/appsec-cockpit
```
