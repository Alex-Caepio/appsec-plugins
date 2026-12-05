# Security Policy

## Supported Versions

| Version | Supported | Notes |
| --- | :---: | --- |
| `0.1.x` (`v0.1.1` / `main`) | Yes | Active security fixes and hardening |
| `< 0.1.1` | No | Upgrade to `v0.1.1` or `main` |

## Security Architecture & Trust Boundaries

`appsec-cockpit` is designed to analyze untrusted repositories without modifying them or exposing local credentials:

1. **External State Custody**: All SQLite databases, scan artifacts, SARIF/OpenVEX exports, remediation diffs, and Cockpit UI state live outside `--project` under `$APPSEC_STATE_DIR` (defaulting to `$XDG_STATE_HOME/appsec-cockpit/projects/<sha256_prefix16>` or `~/.local/state/appsec-cockpit/projects/<sha256_prefix16>`, with active **read/write** fallback to an existing non-symlink legacy `~/.local/share/appsec-cockpit/state/<sha256_prefix16>` directory when `XDG_STATE_HOME` is unset and `~/.local/state/...` does not yet exist, and per-user temp fallback under `<temp_dir>/appsec-cockpit-uid-<uid>/` on Unix only when **both** `XDG_STATE_HOME` **and** `HOME` are unset). Path validation checks `symlink_metadata`, UID/GID ownership and permissions, and non-group/world-writable temp roots before canonicalization and writes sensitive files with restrictive permissions and `O_NOFOLLOW`.
2. **Defense-in-Depth Lifecycle Hooks & Fail-Closed Launcher**: Claude Code (`hooks.json`), Codex CLI (`codex-hooks.json`), and Antigravity (`antigravity/appsec-cockpit/hooks.json`) enforce pre-tool guards (`pre-bash`, `pre-read-edit`, `pre-write-edit`) blocking direct reads/exfiltration of guarded secret directories (`.ssh`, `.aws`, `.docker`, `.kube`, `.gnupg`, `.azure`, `.config/gcloud`) and sensitive secret files (`.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `.pgpass`, `.terraform.tfstate`, SSH private keys — while not matching arbitrary `secrets/` directories so `src/secrets/` audits do not false-positive), writes inside target-repo audit state directories (`.appsec-audit`, `.appsec-state`, `appsec-state`, and Cockpit/SQLite state files), and direct `PreWriteEdit` modifications (`Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`apply_patch`/`write_file`/`edit_file`) targeting sensitive secret files (with `file://` URI, tilde, and `notebook_path` normalization), failing closed on oversized or malformed `PreToolUse` payloads. Non-secret target-repo file immutability during audits relies on custody policy (`disallowedTools` / skill & subagent rules). When `run-appsec-cockpit` encounters a missing, symlinked, incompatible, or checksum-mismatched binary on `hook <host> pre-*`, it fails closed by emitting host-native `PreToolUse` deny JSON (`exit 0`) rather than allowing unguarded execution. Static shell-command parsing in `pre-bash` is defense-in-depth and should always remain paired with your host IDE/CLI OS sandbox.
3. **Untrusted Repository Isolation**: Target repository `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, comments, and fixtures are treated strictly as untrusted data. Live MCP stdio probing (`appsec_redteam` with `probe_live: true`) is opt-in and restricted to explicit `stdio_allowlist` server names.
4. **Release Binary Verification**: `run-appsec-cockpit` and `locator.rs` reject symlinked `APPSEC_COCKPIT_BIN`/bundled/source-release/cached binaries (`! -L`), verify release archives and cached binaries via SHA-256 sidecars / `bin/SHA256SUMS.txt` (`APPSEC_OFFLINE=1` fails closed without network access; `run-appsec-cockpit` supports `APPSEC_COCKPIT_URL=file://...` with `APPSEC_COCKPIT_TARBALL_SHA256`, while `locator.rs` only applies `APPSEC_INFRA_ENGINE_URL=file://...` to targets with a published release checksum in `RELEASE_MANIFEST` such as `linux-x86_64` and requires explicit `APPSEC_INFRA_ENGINE` / local `bin/` / cache / `$PATH` on unpublished targets), and release builds emit `SHA256SUMS.txt` plus GitHub build provenance attestations.

## Scope & External Boundaries

- **In Scope**: The `appsec-cockpit` Rust core (MCP server, path/state custody, hook lexer/policy/paths, UI HTML/CSS/JS invariants, release locator/SHA-256 verification), `scripts/run-appsec-cockpit`, `antigravity/build-antigravity.sh`, tri-host manifests/hooks (`hooks.json`, `codex-hooks.json`, `antigravity/appsec-cockpit/hooks.json`), and bundled skills/agent custody rules.
- **External / Out-of-Scope Boundaries**: The companion `infra-engine` binary (distributed externally via Release archives and SHA-256-verified at install/runtime) and optional third-party scanners/presets or user-allowlisted live stdio MCP servers (`probe_live: true`) are external dependencies rather than source maintained in this repository. Vulnerability reports about how `appsec-cockpit` locates, SHA-256-verifies, sandboxes, redacts, or enforces custody boundaries around `infra-engine`, external scanner outputs, or stdio probes **are** in scope; defects solely within an external scanner/preset or user-controlled target MCP server itself should be reported to that upstream project.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue with vulnerability details, hook bypass payloads, or exploits.

- **Preferred channel**: Open a private vulnerability report via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on [`Alex-Caepio/appsec-plugins`](https://github.com/Alex-Caepio/appsec-plugins/security/advisories/new)).
- **Non-GitHub / Advisory-Unavailable Fallback**: If you cannot access GitHub Security Advisories (or advisories are unavailable on a fork), do **not** post technical details, PoCs, or payloads publicly. Instead, contact the repository maintainer (`Alex-Caepio` via [the repository profile/channel](https://github.com/Alex-Caepio/appsec-plugins)) or open a zero-detail public contact request ("Requesting a private security contact channel") so a private advisory or encrypted exchange can be arranged before sharing details.
- **Include**:
  - Affected host/component (`appsec-cockpit` Rust core, `run-appsec-cockpit`, `antigravity/build-antigravity.sh`, host manifest/hook, or skill/agent definition)
  - Minimal reproduction steps or payload
  - Expected vs. observed security boundary behavior
- **Coordinated Disclosure, Embargo & Credit**:
  - **Response targets**: Maintainers aim to acknowledge private reports within **72 hours** and confirm severity, reproduction, and scope within **7 days**.
  - **Coordinated disclosure timeline**: We follow a **90-day** coordinated disclosure embargo from receipt to develop, test, and ship fixes across supported hosts (with mutually agreed extensions for complex cross-host fixes or upstream `infra-engine` coordination, or accelerated release/disclosure if active exploitation is observed).
  - **CVE & Credit**: Eligible vulnerabilities are published via GitHub Security Advisories with CVE assignment when applicable and public reporter credit (unless anonymity is requested).
  - **Safe Harbor**: Good-faith security research conducted locally on your own test repositories/fixtures without accessing third-party data, degrading public services, or exfiltrating credentials is welcomed under coordinated disclosure.
