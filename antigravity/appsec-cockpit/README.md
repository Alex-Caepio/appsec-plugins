# AppSec Cockpit Antigravity Extension (`appsec-cockpit`)

Native **Google Antigravity** extension (`v0.1.0`, enabled by default) delivering strictly read-only polyglot AppSec scanning, OWASP Top 10 & ASVS 5.0 verification, MCP red-teaming, closed-loop sandbox remediation with DSSE `in-toto` attestations, PR differential gating, and the interactive AppSec Cockpit Web UI.

## Included Capabilities

- **MCP Server (`mcp_config.json`, `14` tools via `./scripts/run-appsec-cockpit mcp`)**:
  - `appsec_ensure_engine`, `appsec_status`, `appsec_scan`, `appsec_domain_audit`, `appsec_redteam`, `appsec_crosswalk`, `appsec_sarif`, `appsec_verify_fix`, `appsec_remediate`, `appsec_gate`, `appsec_portfolio`, `appsec_sync_threat_intel`, `appsec_ci_init`, `appsec_cockpit_url`.
- **Native Antigravity Hooks (`hooks.json`)**:
  - `SessionStart`, `PreInvocation`, `PreToolUse` (`run_command`, file editors, `invoke_subagent`), `PostToolUse` (`run_command`/file editors, `invoke_subagent`), and `Stop` routed through `./scripts/run-appsec-cockpit hook antigravity <event>`.
- **Always-On Rule (`rules/AGENTS.md`)**:
  - Plain-Markdown rules enforcing explicit `project` root paths, external `$APPSEC_STATE_DIR` custody outside target repositories, strictly read-only target inspection, redacted secret hygiene, ASVS 5.0 tagging, and human four-eyes approval discipline.
- **Skills (`11` in `skills/`)**:
  - `appsec-cockpit`, `threat-model`, `authz-idor-matrix`, `taint-sink-audit`, `business-logic-race`, `crypto-secrets-audit`, `iac-cicd-supply-chain`, `ai-mcp-security`, `owasp-asvs-wstg`, `pr-security-review`, `variant-rule-author`.
- **Read-Only Subagents (`11` in `agents/`)**:
  - Dedicated `subagent: true`, `mainAgent: false` profiles restricted to `[read_file, run_command, manage_task, search_web]` covering each of the 11 workflows.

## External State & Binary Resolution

All SQLite state, snapshots, SARIF/VEX reports, and Cockpit PID/log files live outside the inspected repository under `$APPSEC_STATE_DIR` (defaulting to `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`). `./scripts/run-appsec-cockpit` resolves bundled `./bin/appsec-cockpit` and `./bin/infra-engine` (or SHA-256-verified release binaries under `~/.local/share/appsec-cockpit/v0.1.0/bin/`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
