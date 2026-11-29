---
name: iac-cicd-supply-chain
description: "Audit Infrastructure as Code, container definitions (Dockerfile, docker-compose, Kubernetes YAML, Terraform), OCI/ELF hardening, and CI/CD pipelines (.github/workflows, .gitlab-ci.yml) for supply-chain, privilege-escalation, and misconfiguration risks (A05:2021, A08:2021) in strictly read-only mode. Triggers on IaC, CI/CD, GitHub Actions, GitLab CI, Dockerfile, Kubernetes, Terraform, supply chain, pull_request_target."
---

# IaC & CI/CD Supply-Chain Audit

Evaluate CI/CD pipelines, containers, Kubernetes manifests, Terraform definitions, and supply-chain lockfiles/SBOMs for tampering (`A08:2021`), privilege escalation, and security misconfigurations (`A05:2021`) without running builds or modifying target files.

## Isolation & Secret Boundaries (MANDATORY)

- **Strictly read-only & offline**: Never run `docker build`, `terraform plan`, CI runners, or target build scripts. Inspect manifests, Dockerfiles, workflows, and lockfiles statically or via `appsec_domain_audit` and `appsec_scan`.
- **Redacted secret handling**: Never print raw hardcoded secrets, `.tfvars` credentials, or CI tokens; report only `file:line`, key/variable names, and masked SHA-256 fingerprints (`appsec_scan` `secret_audit.receipts`).
- **Artifact custody**: Write reports strictly under external `$APPSEC_STATE_DIR/artifacts/`, prefixed `iac-cicd-supply-chain-`.

## Procedure

1. **Run static domain & SBOM inventory via MCP**:
   - Call `appsec_domain_audit` (`project: "<repo-root>"`) and `appsec_scan` (`project: "<repo-root>"`), plus `appsec_portfolio` (`projects: ["<repo-root>"]`, `deny_license`) when evaluating SBOM/SPDX license exposure across dependencies.
   - Enumerate `.github/workflows/*.{yml,yaml}`, `.gitlab-ci.yml`, `Dockerfile*`, `docker-compose*.{yml,yaml}`, Kubernetes manifests (`apiVersion:` + `kind:`), Terraform (`*.tf`), and dependency lockfiles.
2. **Audit CI/CD pipelines (`.github/workflows/*`, `.gitlab-ci.yml`)**:
   - **Untrusted PR trigger + checkout (`A08:2021`, `CWE-829`)**: Flag `pull_request_target` workflows invoking `actions/checkout` (especially checking out `github.event.pull_request.head.*` or `github.head_ref`) where PR code executes with write tokens or repository secrets.
   - **Over-broad token permissions (`A05:2021`, `CWE-250`)**: Flag `permissions: write-all` or missing least-privilege scoping on sensitive workflows.
   - **Unpinned third-party actions (`A08:2021`, `CWE-829`)**: Flag `uses: owner/action@tag` or `@main`/`@master` instead of immutable 40-hex commit SHAs.
   - **CI script injection (`A08:2021`, `CWE-78`)**: Flag `${{ github.event.* }}` or `${{ github.head_ref }}` interpolated directly inside `run:` blocks instead of bound via `env:`.
   - **Remote pipe-to-shell (`A08:2021`, `CWE-494`)**: Flag `curl`/`wget ... | sh`/`bash` without SHA-256 or signature verification.
3. **Audit containers, Compose & Kubernetes manifests**:
   - **Privileged / host-namespace containers (`A05:2021`, `CWE-250`)**: Flag `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork: true`, `hostPID: true`, `hostIPC: true`, and `/var/run/docker.sock` host mounts.
   - **Root execution (`A05:2021`, `CWE-250`)**: Flag Dockerfiles ending in `USER 0`/`USER root` (or missing non-root `USER`), `user: 0`/`root`, `runAsUser: 0`, and `runAsNonRoot: false`.
   - **Mutable `:latest` / tagless images (`A08:2021`, `CWE-829`)**: Flag `FROM` or `image:` references using `:latest` or omitting explicit version tags and `@sha256:` digests.
4. **Audit Terraform & cloud security groups**:
   - **Hardcoded secret defaults (`A05:2021`, `CWE-798`)**: Flag `variable` blocks with literal secret `default` values or hardcoded credentials in `.tf` resources; always mask literal values.
   - **Wide `0.0.0.0/0` / `::/0` ingress (`A05:2021`, `CWE-284`)**: Flag unrestricted internet ingress CIDR blocks or `"*"` source prefixes on security groups and firewall rules.
5. **Generate hardened CI gate templates (optional)**:
   - Use `appsec_ci_init` (`platform: "github"` | `"gitlab"`, `dry_run: true`) to preview a fail-closed PR AppSec gate workflow.

## Output Template (`$APPSEC_STATE_DIR/artifacts/iac-cicd-supply-chain-<scope>.md`)

```markdown
# IaC & CI/CD Supply-Chain Audit: <Scope>

## Infrastructure & Pipeline Surface
| File | Surface Kind | Pinning / Privilege Posture | Findings |
| --- | --- | --- | --- |

## Findings (`A05:2021` / `A08:2021`)
### [<Severity>] <Axx:2021> | <CWE-NNN> — <Title>
- **Location**: `path/file:line`
- **Evidence**: `<redacted snippet>`
- **Impact**: <CI token hijack, container escape, lateral ingress, or build drift>
- **Remediation**: <40-hex SHA pin, least-privilege permissions, non-root UID, or restricted CIDR>
```

## Final Output

Stop after saving the external artifact. Output a concise Context Summary and Next Steps (`variant-rule-author`, `ai-mcp-security`, or `owasp-asvs-wstg`).
