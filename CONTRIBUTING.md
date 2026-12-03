# Contributing to appsec-plugins

Thank you for contributing to **AppSec Cockpit** (`appsec-plugins`). Because this repository ships synchronized plugins across **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity**, please follow the single-source workflow and validation checks below.

## Repository Structure & Ownership

- **Canonical Rust core & Claude/Codex plugin**: `plugins/appsec-cockpit/`
  - Rust workspace (`Edition 2024`, MSRV `1.89`): keep runtime dependencies minimal (`serde_json` only; no unapproved crates in `Cargo.toml`).
  - Launcher scripts & shared assets: `sync-skills.py --sync` mirrors `scripts/run-appsec-cockpit` (`0755`), `assets/logo.svg`, `LICENSE`, and `.gitignore` from `plugins/appsec-cockpit/` to `antigravity/appsec-cockpit/`, keeping launcher scripts and `.gitignore` byte-for-byte identical.
- **Canonical skills & agents -> Antigravity sync**:
  - Author skill, `references/`, command, and agent content updates in `plugins/appsec-cockpit/`.
  - Sync derived Antigravity copies with `python3 scripts/sync-skills.py --sync` (or verify with `--check`) rather than hand-editing `antigravity/appsec-cockpit/{skills,agents}` out of sync; `sync-skills.py` adapts Antigravity bodies/paths (`SKILL.md`, `references/*.md`, `agents/*.md`), copies shared files (`run-appsec-cockpit`, `logo.svg`, `LICENSE`, `.gitignore`), checks `commands/*.md` `argument-hint` parity, and validates `antigravity/appsec-cockpit/rules/AGENTS.md` and README documentation rules.
- **Host manifests & hooks**:
  - Claude Code: `.claude-plugin/marketplace.json`, `plugins/appsec-cockpit/.claude-plugin/plugin.json`, `.mcp.json`, `hooks/hooks.json`
  - Codex CLI: `.agents/plugins/marketplace.json`, `plugins/appsec-cockpit/.codex-plugin/plugin.json`, `.codex-mcp.json`, `hooks/codex-hooks.json`
  - Google Antigravity: `antigravity/marketplace.json`, `antigravity/appsec-cockpit/{plugin.json,mcp_config.json,hooks.json,rules/AGENTS.md}`
- **Thin Repository Policy**: Never commit compiled binaries, `.tar.gz`, `.zip`, `target/`, or `dist/` artifacts to Git.

## Local Validation Suite

Run all blocking checks locally before opening a pull request (matching `.github/workflows/ci.yml` across `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, plus `windows-compile-check` running `cargo clippy` on `windows-latest`):

```bash
# 1. Rust formatting, strict Clippy, and unit/contract tests (all blocking)
cargo fmt --manifest-path plugins/appsec-cockpit/Cargo.toml --check
cargo clippy --manifest-path plugins/appsec-cockpit/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path plugins/appsec-cockpit/Cargo.toml --locked

# 2. Manifest, hook schema, rules, launcher parity & cross-host skill parity checks
python3 scripts/check-manifests.py
python3 scripts/sync-skills.py --check

# 3. Shell script syntax & launcher parity checks
bash -n plugins/appsec-cockpit/scripts/run-appsec-cockpit
bash -n antigravity/appsec-cockpit/scripts/run-appsec-cockpit
bash -n antigravity/build-antigravity.sh
cmp -s plugins/appsec-cockpit/scripts/run-appsec-cockpit antigravity/appsec-cockpit/scripts/run-appsec-cockpit

# 4. Fail-closed PreToolUse launcher smoke check
APPSEC_COCKPIT_BIN=/nonexistent-appsec ./plugins/appsec-cockpit/scripts/run-appsec-cockpit hook claude pre-bash <<< '{"tool_name":"Bash","tool_input":{"command":"cat .env"}}'
```

Run the Antigravity bundle `--install` + packaging smoke test into temporary directories (passing `--no-build --skip-exec-check` or `--appsec-cockpit-bin`/`--infra-engine-bin` when packaging prebuilt binaries, verifying `bin/SHA256SUMS.txt` and installed `scripts/run-appsec-cockpit --version`) and, if Claude CLI is installed, validate Claude manifests:

```bash
./antigravity/build-antigravity.sh --dist-dir /tmp/agy-dist --install /tmp/agy-plugins --no-build --appsec-cockpit-bin /path/to/appsec-cockpit --infra-engine-bin /path/to/infra-engine
test -f /tmp/agy-plugins/appsec-cockpit/bin/SHA256SUMS.txt
/tmp/agy-plugins/appsec-cockpit/scripts/run-appsec-cockpit --version
claude plugin validate --strict ./.claude-plugin/marketplace.json
claude plugin validate --strict ./plugins/appsec-cockpit
```

## Security & PR Guidelines

- Keep all target-repo inspection boundaries strictly read-only (`$APPSEC_STATE_DIR` external custody, redacted secret handling, fail-closed `PreToolUse` hooks).
- Any change to hook matchers, event contracts, or MCP tool schemas must include matching regression tests in `plugins/appsec-cockpit/tests/plugin_contracts.rs` and updates to `scripts/check-manifests.py`.
- For security vulnerabilities, see [SECURITY.md](SECURITY.md) instead of filing a public issue.
