# AppSec Cockpit Antigravity Extension (`appsec-cockpit`)

Native **Google Antigravity** extension (`v0.1.1`, enabled by default) delivering strictly read-only polyglot AppSec scanning, OWASP Top 10 & ASVS 5.0 verification, MCP red-teaming, closed-loop sandbox remediation with DSSE `in-toto` attestations, PR differential gating, an interactive **Antigravity MCP App UI**, and optional standalone Cockpit Web UI integration.

## Included Capabilities

- **MCP Server (`mcp_config.json`, `15` model tools + UI-only `appsec_ui_findings_page` via `${PLUGIN_ROOT}/scripts/run-appsec-cockpit mcp`)**:
  - `appsec_ensure_engine` (`check_only?` only; no `project` parameter), `appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_sarif`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio`, `appsec_sync_threat_intel`, `appsec_ci_init`, `appsec_cockpit_url`, `appsec_cockpit_stop`.
- **Interactive Antigravity MCP App UI (`ui://appsec-cockpit/cockpit.html`)**:
  - Served natively as `text/html;profile=mcp-app` (`default-src 'none'` CSP) and attached to `appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, and `appsec_portfolio`, with `aux_pane` and `global` sidebar entrypoints on `appsec_portfolio` and interactive pagination backed by `appsec_ui_findings_page`. Works out of the box without an external `AI-Infrastructure` checkout; `appsec_cockpit_url` / `appsec_cockpit_stop` remain available when `APPSEC_INFRA_SOURCE` is set for the standalone localhost Cockpit Web UI.
- **Native Antigravity Hooks (`hooks.json`)**:
  - `SessionStart` and targeted `PreToolUse` (`run_command`, `read_file|view_file|view_file_outline|view_code_item|grep_search|find_by_name|list_dir`, and file editors) routed through `./scripts/run-appsec-cockpit hook antigravity <event>` (no per-LLM-call `PreInvocation` or no-op hook overhead).
- **Always-On Rule (`rules/AGENTS.md`)**:
  - Plain-Markdown rules scoped to AppSec workflows enforcing explicit `project` root paths on project-scoped tools, external `$APPSEC_STATE_DIR` custody outside target repositories, strictly read-only target inspection, redacted secret hygiene, ASVS 5.0 tagging, and human four-eyes approval discipline.
- **Skills (`11` in `skills/` + `references/`)**:
  - `appsec-cockpit`, `threat-model`, `authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`, `crypto-secrets-audit`, `iac-cicd-supply-chain`, `ai-mcp-security`, `owasp-asvs-wstg`, `pr-security-review`, `variant-rule-author`.
- **Read-Only Subagents (`11` in `agents/`)**:
  - Dedicated `subagent: true`, `mainAgent: false` profiles enforcing target-repository read-only discipline via prompt policy alongside `pre-write-edit` state custody while allowing external report writing under `$APPSEC_STATE_DIR/artifacts/`.

## External State & Binary Resolution

All SQLite state, snapshots, SARIF/VEX reports, and Cockpit PID/log files live outside the inspected repository under the `state_dir` returned by `appsec_status` / `appsec_scan` (`$APPSEC_STATE_DIR`, defaulting to `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>`, with fallback for legacy `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`). `./scripts/run-appsec-cockpit` checks host OS/architecture (`uname -s`/`uname -m`), verifies SHA-256 digests (`sha256sum` / `shasum -a 256` and pure Rust inside `appsec-cockpit`), resolves `APPSEC_COCKPIT_BIN`/`APPSEC_INFRA_ENGINE`, non-symlink bundled `./bin/`, or cached `~/.local/share/appsec-cockpit/v0.1.1/bin/` binaries (`linux-x86_64` prebuilt on `v0.1.1`; unpublished targets fail closed unless local binaries, digest-verified `file://` URL overrides, or a source checkout with `cargo build --release --locked` are present).

## License

Apache-2.0 — see [LICENSE](LICENSE).
