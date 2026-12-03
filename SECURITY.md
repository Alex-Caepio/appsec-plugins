# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | :---: | --- |
| `0.1.x` (`v0.1.1` / `main`) | Yes | Active security fixes and hardening |
| `< 0.1.1` | No | Upgrade to `v0.1.1` or `main` |

## Security Architecture & Trust Boundaries

`appsec-cockpit` is designed to analyze untrusted repositories without modifying them or exposing local credentials:

1. **External State Custody**: All SQLite databases, scan artifacts, SARIF/OpenVEX exports, remediation diffs, and Cockpit server logs/PIDs live outside `--project` under `$APPSEC_STATE_DIR` (`$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/share/appsec-cockpit/state/<sha256_prefix16>`). Path validation checks `symlink_metadata` before canonicalization and writes sensitive files with restrictive permissions and `O_NOFOLLOW`.
2. **Defense-in-Depth Lifecycle Hooks**: Claude Code (`hooks.json`), Codex CLI (`codex-hooks.json`), and Antigravity (`antigravity/appsec-cockpit/hooks.json`) enforce pre-tool guards (`pre-bash`, `pre-read-edit`, `pre-write-edit`) blocking direct secret file reads/exfiltration and writes inside target-repo audit state directories, failing closed on oversized or malformed `PreToolUse` payloads. Static shell-command parsing in `pre-bash` is defense-in-depth and should always remain paired with your host IDE/CLI OS sandbox.
3. **Untrusted Repository Isolation**: Target repository `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, and fixtures are treated strictly as untrusted data. Live MCP stdio probing (`appsec_redteam` with `probe_live: true`) is opt-in and restricted to explicit `stdio_allowlist` server names.
4. **Release Binary Verification**: Downloaded `appsec-cockpit` and `infra-engine` release archives and cached binaries are verified in pure Rust / shell via SHA-256 digests (`APPSEC_OFFLINE=1` fails closed without network access), and release builds emit `SHA256SUMS.txt` plus GitHub build provenance attestations.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities, hook bypasses, path-traversal issues, or supply-chain defects.

- **Preferred channel**: Open a private vulnerability report via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `Alex-Caepio/appsec-plugins`).
- **Include**:
  - Affected host/component (`appsec-cockpit` Rust core, `run-appsec-cockpit`, host manifest/hook, or skill/agent definition)
  - Minimal reproduction steps or payload
  - Expected vs. observed security boundary behavior
- **Response commitment**: Maintainers aim to acknowledge private reports within **72 hours**, confirm severity and scope within **7 days**, and coordinate a fix and advisory before public disclosure.
