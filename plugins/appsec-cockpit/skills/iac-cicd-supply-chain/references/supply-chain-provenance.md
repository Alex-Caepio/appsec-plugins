# Supply-Chain Provenance (SLSA / Sigstore) & Dependency Confusion Checklist

Use this checklist alongside `iac-cicd-supply-chain` when auditing CI release pipelines, package registries, lockfiles, and binary/container artifacts.

## 1. SLSA Build Provenance & Sigstore / Cosign Verification

- **Build provenance generation**:
  - Check release workflows for provenance attestation (e.g., `actions/attest-build-provenance`, `slsa-framework/slsa-github-generator`, `cosign sign` with OIDC keyless or HSM-backed keys) and `SHA256SUMS.txt` emission.
  - Ensure `id-token: write` and `attestations: write` permissions are scoped strictly to the release/build job, never granted globally across untrusted PR jobs.
- **Verification on consumption**:
  - Check downloaders/installers/containers for explicit cryptographic verification (`cosign verify` / `cosign verify-attestation`) pinning **both** `--certificate-oidc-issuer` AND `--certificate-identity` (or `--certificate-identity-regexp`), never just verifying a bare signature without checking who signed it!
  - Flag `curl | bash` / `curl | sh` or tarball extraction without hardcoded SHA-256 verification.
- **Reproducible / Immutable Inputs**:
  - Flag unpinned GitHub Actions (`uses: org/action@v4` or `@main` instead of 40-hex commit SHA), mutable container tags (`:latest`, missing `@sha256:...` digest), and unpinned base images in multi-stage Dockerfiles.

## 2. Dependency Confusion & Package Registry Hygiene

- **npm / pnpm / Yarn (`.npmrc`, `package.json`, lockfiles)**:
  - Flag internal/scoped packages without an explicit `@scope:registry=https://...` binding or missing `package-lock.json` / `pnpm-lock.yaml` `integrity` hashes (`sha512-...`).
  - Flag `ignore-scripts` absent on CI installs when untrusted PR manifests can trigger `preinstall`/`postinstall` hooks (`npm ci --ignore-scripts` preferred in untrusted checkouts).
- **Python (`pip.conf`, `requirements*.txt`, `pyproject.toml`, `uv.lock`, `poetry.lock`)**:
  - Flag `--extra-index-url` pointing to private registries alongside public PyPI (pip queries all indexes and picks highest version—classic dependency confusion!). Prefer a single private proxy or `--index-url` + `--hash=sha256:...`.
  - Flag unpinned `>=` / `*` runtime dependencies in production requirements without lockfile hash enforcement (`--require-hashes`).
- **Rust (`Cargo.toml`, `.cargo/config.toml`, `Cargo.lock`) & Go (`go.mod`, `go.sum`)**:
  - Check `.cargo/config.toml` custom `[registries]` and `[patch]` overrides; verify `Cargo.lock` is committed for binaries and `--locked` is passed in CI/release builds.
  - Verify `go.sum` integrity and `GOPROXY` / `GONOSUMDB` settings do not disable checksum verification globally (`GOSUMDB=off`).

## 3. SCA CVE Import Reachability Triage

- When `appsec_scan` reports `sca_cve` findings:
  1. Check **CISA KEV**, **FIRST EPSS**, and **CVSS** priority first.
  2. Check whether the vulnerable package is runtime vs `devDependencies`/`[dev-dependencies]`/`test` scope.
  3. Search imports and call sites of the affected module/symbol in production code (`Production vs Test/Fixture`) before proposing either an upgrade or a human-reviewed OpenVEX `not_affected` draft (see [baseline-vex-triage.md](../../appsec-cockpit/references/baseline-vex-triage.md)).
