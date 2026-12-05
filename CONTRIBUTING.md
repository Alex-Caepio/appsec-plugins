# Contributing to appsec-plugins

Thank you for contributing to **AppSec Cockpit** (`appsec-plugins`). Because this repository ships synchronized plugins across **Claude Code**, **OpenAI Codex CLI**, and **Google Antigravity**, please follow the single-source workflow and validation checks below.

## Repository Structure & Ownership

- **Canonical Rust core & Claude/Codex plugin**: `plugins/appsec-cockpit/`
  - Rust workspace (`Edition 2024`, MSRV `1.89`): keep runtime dependencies minimal (`serde_json` only; no unapproved crates in `Cargo.toml`).
  - **Modular MCP App UI (`src/mcp/cockpit/` + `build.rs` + `APPSEC_COCKPIT_APP_HTML`)**:
    - Source assets live under `plugins/appsec-cockpit/src/mcp/cockpit/` (`shell.html`, `styles.css`, `js/core/{state,dom_utils,host_rpc,data_sync,palette}.js`, `js/diff.js`, `js/tabs/{overview,findings,crosswalk,remediation,audits,portfolio}.js`, `js/init.js` — 13 ordered JS modules) and are assembled and safely minified (`minify_css`, `minify_js` preserving multiline template literals, strings, regexes, and ASI boundaries) at compile time by `plugins/appsec-cockpit/build.rs` into `$OUT_DIR/cockpit.assembled.html`.
    - Any new `.js` file added under `src/mcp/cockpit/js/` **must** be registered in `JS_MODULES` in both `build.rs` and `plugins/appsec-cockpit/tests/cockpit_js_tests.py` in deterministic load order; `build.rs` recursively scans `src/mcp/cockpit/js/` and fails compilation if any `.js` file is unlisted, and `cockpit_js_tests.py` asserts `JS_MODULES` parity against `build.rs` plus `shell.html` ID parity against `HARNESS_STUB_DOM`.
    - For rapid UI iteration without full rebuilds, keep `APPSEC_COCKPIT_APP_HTML=/path/to/assembled.html` outside target repositories (a developer custody convention — `try_load_override_html` does not check for `.git`/target-repo ancestry); `src/mcp/ui.rs` (`try_load_override_html` / `load_html_body_with_diagnostic`) rejects NUL bytes, `..` traversal, sensitive secret files/directories, symlink files and non-system symlink parent directories, non-regular/empty/`> 9 MiB` files, opens via `O_NOFOLLOW` (re-checking opened metadata and reading bounded `9 MiB + 1` bytes), substitutes `__APPSEC_VERSION__`, and enforces `verify_cockpit_html_invariants` (rejecting empty HTML, `http://`, `https://`, `http:`, `https:`, `ws://`, `wss://`, `ws:`, `wss:`, `javascript:`, `vbscript:`, `data:`, `//`, CSS `url(`, `@import`, `word-break: break-word`, `word-break: break-all`, and unclosed/unbalanced `<script>`/`</script>` or `<style>`/`</style>` tags, falling back to the embedded HTML with `_meta.appsec.override_fallback` / `override_warning` diagnostics).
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

Run all blocking checks locally before opening a pull request (matching `.github/workflows/ci.yml` across `ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, plus `windows-compile-check` running `cargo clippy --all-targets --locked -- -D warnings` and `cargo test --locked` on `windows-latest`):

```bash
# 1. Rust formatting, strict Clippy, and unit/contract tests (all blocking)
cargo fmt --manifest-path plugins/appsec-cockpit/Cargo.toml --check
cargo clippy --manifest-path plugins/appsec-cockpit/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path plugins/appsec-cockpit/Cargo.toml --locked

# 2. Zero-Node headless Chromium JS unit & integration tests across shell.html + styles.css + all 13 JS modules (51 suites: 43 unit + 8 iframe)
#    (skips cleanly without --require-browser if Chromium/Chrome is absent)
python3 -B plugins/appsec-cockpit/tests/cockpit_js_tests.py --require-browser --verbose

# 3. Manifest, hook schema, rules, launcher parity & cross-host skill parity checks
python3 -B scripts/check-manifests.py
python3 -B scripts/sync-skills.py --check

# 4. Shell script syntax & launcher parity checks
bash -n plugins/appsec-cockpit/scripts/run-appsec-cockpit
bash -n antigravity/appsec-cockpit/scripts/run-appsec-cockpit
bash -n antigravity/build-antigravity.sh
cmp -s plugins/appsec-cockpit/scripts/run-appsec-cockpit antigravity/appsec-cockpit/scripts/run-appsec-cockpit

# 5. Fail-closed PreToolUse launcher smoke check
APPSEC_COCKPIT_BIN=/nonexistent-appsec ./plugins/appsec-cockpit/scripts/run-appsec-cockpit hook claude pre-bash <<< '{"tool_name":"Bash","tool_input":{"command":"cat .env"}}'
```

When modifying `src/mcp/cockpit/` UI files, also run a temporary headless Chromium layout and contrast audit (outside the repo, e.g. under `/tmp/`) against the live MCP resource (`appsec-cockpit mcp` `resources/read` `ui://appsec-cockpit/cockpit.html`) across dark/light themes and `420`/`700`/`960`/`1280` viewports to confirm zero horizontal overflow, legible scatter/table labels, and zero console errors.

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
