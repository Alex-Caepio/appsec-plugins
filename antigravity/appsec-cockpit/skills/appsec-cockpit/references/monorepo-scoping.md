# Monorepo & Large-Repository Scoping Guide

Avoid context exhaustion and noisy whole-tree scans when auditing monorepos or multi-service repositories.

## 1. Workspace & Service Partitioning

1. **Discover workspace boundaries read-only** before deep file reading:
   - JavaScript/TS: `package.json` (`workspaces`), `pnpm-workspace.yaml`, `nx.json`, `turbo.json`
   - Rust: root `Cargo.toml` (`[workspace].members`)
   - Go: `go.work` and module `go.mod` directories
   - Python/Java/Polyglot: `pyproject.toml`, `settings.gradle*`, `pom.xml` modules, `services/*`, `apps/*`, `packages/*`
2. **Classify components by risk tier**:
   - **Tier A (Internet-facing / Auth / Billing / AI Agents)**: API gateways, auth/OIDC services, payment/ledger handlers, MCP servers, public web frontends.
   - **Tier B (Internal Workers / Data Pipelines / Shared Auth Libraries)**: Shared RBAC/JWT/sanitizer packages (high leverage—one flaw affects all services!), queue consumers, webhooks.
   - **Tier C (Build/Dev Tooling, Docs, Examples, Test Fixtures)**: Exclude test/fixture/benchmark directories from production severity unless shipped in runtime images.

## 2. Scoping AppSec Cockpit Calls (Context-Budget Safe)

- **Summary-first pagination pattern (always on large repos)**:
  1. Call `appsec_scan` with `project: "<repo-root>"`, `summary_only: true` (or `min_severity: "high"`) to inspect totals and severity breakdown without flooding context.
  2. Page through high-priority findings incrementally using `limit` (1–500, e.g., `50`) and `offset` (`0`, `50`, ...). The same `summary_only`/`min_severity`/`limit`/`offset` flags work on `appsec_gate`, `appsec_crosswalk`, `appsec_domain_audit`, `appsec_redteam`, and `appsec_portfolio`.
- **Targeted PR/branch reviews**: Always pass `base` and `target` (plus `baseline` + `new_only: true` when baselined) to `appsec_scan`, `appsec_sarif`, and `appsec_gate` so only touched paths and regressions block velocity.
- **Per-package sub-projects**: If sub-services have independent git checkouts or large isolated roots, pass `projects: ["<repo>/services/auth", "<repo>/services/billing"]` and `scan: true` (when sub-projects lack prior scans) to `appsec_portfolio` (`cve`, `deny_license`, `sort: "risk_desc"`, `summary_only` / `limit` / `offset`). **Caveat**: sub-package scoping misses workspace-root lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, `go.work`) and root CI/agent configs (`.github/workflows/*`, `.mcp.json`, `hooks.json`) unless `<repo-root>` is also included or audited separately.
- **Large single-repo root (filtering by service directory)**:
  1. Export a redacted SARIF artifact to external state: `appsec_sarif` (`project: "<repo-root>"`, `out: "<state_dir>/artifacts/full.sarif"`).
  2. Filter `<state_dir>/artifacts/full.sarif` by service directory prefix using `jq` before running a specialized skill (`authz-idor-matrix`, `taint-sink-audit`, `iac-cicd-supply-chain`) **one service/subsystem per run**:
     ```bash
     jq '[.runs[].results[] | select(any(.locations[]?; ((.physicalLocation.artifactLocation.uri // "") | ltrimstr("./") | startswith("services/auth/")))) | {ruleId, level, uri: (.locations[0].physicalLocation.artifactLocation.uri // "" | ltrimstr("./")), line: .locations[0].physicalLocation.region.startLine, msg: .message.text}]' "<state_dir>/artifacts/full.sarif"
     ```
     *(`jq`-free fallback if `jq` is unavailable or restricted: page `appsec_scan` with `summary_only: false`, `min_severity: "high"`, `limit`, `offset`, use `rg` via `run_command` on `<state_dir>/artifacts/full.sarif`, or inspect filtered slices via `appsec_ui_findings_page` inside the Cockpit UI.)*
  3. Write service-scoped reports (`<skill>-<service-name>.md`) under `<state_dir>/artifacts/` (slugified `<service-name>`).

## 3. Context-Budget Hygiene

- Never dump entire lockfiles, generated protobuf/OpenAPI output, minified bundles (`dist/`, `build/`, `.next/`), or `vendor/`/`node_modules/` into context.
- Inspect shared middleware/sanitizer packages once and cite their canonical `file:line` contract across dependent services rather than re-reading boilerplate per service.
