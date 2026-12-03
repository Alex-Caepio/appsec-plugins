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

## 2. Scoping AppSec Cockpit Calls

- **Targeted PR/branch reviews**: Always pass `base` and `target` (plus `baseline` + `new_only: true`) to `appsec_scan`, `appsec_sarif`, and `appsec_gate` so only touched paths and regressions block velocity.
- **Per-package sub-projects**: If sub-services have independent git checkouts or large isolated roots, pass `projects: ["<repo>/services/auth", "<repo>/services/billing"]` to `appsec_portfolio` (`cve`, `deny_license`, `sort: "risk_desc"`).
- **Large single-repo root**: Call `appsec_scan` on `<repo-root>`, then filter findings in `<state_dir>` by service directory prefix (`services/auth/`, `apps/api/`) and execute specialized skills (`authz-idor-matrix`, `taint-sink-audit`, `iac-cicd-supply-chain`) **one service/subsystem per run**, writing scoped artifacts (`<skill>-<service-name>.md`) under `<state_dir>/artifacts/`.

## 3. Context-Budget Hygiene

- Never dump entire lockfiles, generated protobuf/OpenAPI output, minified bundles (`dist/`, `build/`, `.next/`), or `vendor/`/`node_modules/` into context.
- Inspect shared middleware/sanitizer packages once and cite their canonical `file:line` contract across dependent services rather than re-reading boilerplate per service.
