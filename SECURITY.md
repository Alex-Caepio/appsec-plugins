# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | :---: | --- |
| `0.1.x` (`v0.1.1` / `main`) | Yes | Active security fixes and hardening |
| `< 0.1.1` | No | Upgrade to `v0.1.1` or `main` |

## Security Architecture & Trust Boundaries

`appsec-cockpit` is designed to analyze untrusted repositories without modifying them or exposing local credentials:

1. **External State Custody**: All SQLite databases, scan artifacts, SARIF/OpenVEX exports, remediation diffs, and Cockpit UI state live outside `--project` under `$APPSEC_STATE_DIR` (defaulting to `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>`, with read fallback for legacy `~/.local/share/appsec-cockpit/state/<sha256_prefix16>` and per-user temp fallback only when `HOME` is unset). Path validation checks `symlink_metadata`, UID ownership, and non-group/world-writable temp roots before canonicalization and writes sensitive files with restrictive permissions and `O_NOFOLLOW`.
2. **Defense-in-Depth Lifecycle Hooks & Fail-Closed Launcher**: Claude Code (`hooks.json`), Codex CLI (`codex-hooks.json`), and Antigravity (`antigravity/appsec-cockpit/hooks.json`) enforce pre-tool guards (`pre-bash`, `pre-read-edit`, `pre-write-edit`) blocking direct reads/exfiltration of guarded secret directories (`.ssh`, `.aws`, `.docker`, `.kube`) and sensitive secret files (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `.terraform.tfstate`, SSH private keys — while not matching arbitrary `secrets/` directories so `src/secrets/` audits do not false-positive), writes inside target-repo audit state directories (`.appsec-audit`, `.appsec-state`, `appsec-state`, and Cockpit/SQLite state files), and direct `PreWriteEdit` modifications (`Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`apply_patch`/`write_file`/`edit_file`) targeting sensitive secret files (with `file://` URI, tilde, and `notebook_path` normalization), failing closed on oversized or malformed `PreToolUse` payloads. Non-secret target-repo file immutability during audits relies on custody policy (`disallowedTools` / skill & subagent rules). When `run-appsec-cockpit` encounters a missing, symlinked, incompatible, or checksum-mismatched binary on `hook <host> pre-*`, it fails closed by emitting host-native `PreToolUse` deny JSON (`exit 0`) rather than allowing unguarded execution. Static shell-command parsing in `pre-bash` is defense-in-depth and should always remain paired with your host IDE/CLI OS sandbox.
3. **Untrusted Repository Isolation**: Target repository `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, and fixtures are treated strictly as untrusted data. Live MCP stdio probing (`appsec_redteam` with `probe_live: true`) is opt-in and restricted to explicit `stdio_allowlist` server names.
4. **Release Binary Verification**: `run-appsec-cockpit` and `locator.rs` reject symlinked bundled/source-release/cached binaries (`! -L`), verify release archives and cached binaries via SHA-256 sidecars / `bin/SHA256SUMS.txt` (`APPSEC_OFFLINE=1` fails closed without network access; `run-appsec-cockpit` supports `APPSEC_COCKPIT_URL=file://...` with `APPSEC_COCKPIT_TARBALL_SHA256`, while `locator.rs` only applies `APPSEC_INFRA_ENGINE_URL=file://...` to targets with a published release checksum in `RELEASE_MANIFEST` such as `linux-x86_64` and requires explicit `APPSEC_INFRA_ENGINE` / local `bin/` / cache / `$PATH` on unpublished targets), and release builds emit `SHA256SUMS.txt` plus GitHub build provenance attestations.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities, hook bypasses, path-traversal issues, or supply-chain defects.

- **Preferred channel**: Open a private vulnerability report via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on `Alex-Caepio/appsec-plugins`).
- **Include**:
  - Affected host/component (`appsec-cockpit` Rust core, `run-appsec-cockpit`, host manifest/hook, or skill/agent definition)
  - Minimal reproduction steps or payload
  - Expected vs. observed security boundary behavior
- **Response commitment**: Maintainers aim to acknowledge private reports within **72 hours**, confirm severity and scope within **7 days**, and coordinate a fix and advisory before public disclosure.
