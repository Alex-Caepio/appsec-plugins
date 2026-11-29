---
name: iac-cicd-supply-chain
description: Audit Infrastructure as Code, container definitions (Dockerfile, docker-compose, Kubernetes YAML, Helm, Kustomize, Terraform, Pulumi, Bicep, CloudFormation, Ansible), OCI/ELF artifacts, and CI/CD pipelines (.github/workflows, .gitlab-ci.yml, CircleCI, Azure, Jenkins) for supply-chain, privilege-escalation, and misconfiguration risks (A05:2021, A08:2021) in strictly read-only mode. Triggers on "IaC", "CI/CD", "GitHub Actions", "GitLab CI", "Dockerfile", "Kubernetes", "Terraform", "supply chain", "pull_request_target", "OCI", "ELF".
---

# IaC & CI/CD Supply-Chain Audit

Evaluate CI/CD pipelines, containers, Kubernetes/Helm/Kustomize manifests, Terraform/Pulumi/Bicep/CloudFormation definitions, and lockfiles for software supply-chain tampering (`A08:2021`), privilege escalation, and security misconfigurations (`A05:2021`) without running builds or modifying target files.

## Isolation & Secret Boundaries (MANDATORY)

- **Strictly read-only & offline**: Never run `docker build`, `terraform plan`, CI runners, or target build scripts. Inspect manifests, Dockerfiles, workflows, and lockfiles statically and via `appsec_domain_audit`.
- **Redacted secret handling**: Never print raw hardcoded secrets, `.tfvars` credentials, or CI tokens; report only `file:line`, key/variable names, and masked SHA-256 fingerprints (`appsec_domain_audit` / `appsec_scan`).
- **Artifact custody**: Write reports strictly under external `$APPSEC_STATE_DIR` prefixed `iac-cicd-supply-chain-`.

## Procedure

1. **Run `appsec_domain_audit` & inventory IaC/CI-CD surfaces**:
   - Call `appsec_domain_audit` (`project: "<repo-root>"`) and `appsec_scan` (`project: "<repo-root>"`) to analyze CI/CD, IaC, and lockfile SBOM/license exposure cleanly into `$APPSEC_STATE_DIR`.
   - Enumerate `.github/workflows/*.{yml,yaml}`, `.gitlab-ci.yml`, CircleCI/Azure/Jenkinsfiles, `Dockerfile*`, `docker-compose*.{yml,yaml}`, Kubernetes/Helm/Kustomize manifests, Terraform/Pulumi/Bicep/CloudFormation/Ansible files, and dependency lockfiles.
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
   - **Artifact hardening (OCI/ELF)**: Note unhardened container runtime defaults or binary mitigation gaps (NX, RELRO, PIE, stack canaries) where target artifacts are present.
4. **Audit Terraform, cloud security groups & license policy**:
   - **Hardcoded secret defaults (`A05:2021`, `CWE-798`)**: Flag `variable` blocks with literal secret `default` values or hardcoded credentials in `.tf` resources; always mask literal values.
   - **Wide `0.0.0.0/0` / `::/0` ingress (`A05:2021`, `CWE-284`)**: Flag unrestricted internet ingress CIDR blocks or `"*"` source prefixes on security groups and firewall rules.
   - **Supply-chain CI gating**: Recommend `appsec_ci_init` (`github` or `gitlab`) and `appsec_gate` (`deny_license`, `fail_on_kev`, `fail_on_epss`) for automated PR protection.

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

Stop after saving artifacts under `$APPSEC_STATE_DIR`. Output a concise Context Summary and Next Steps (`variant-rule-author`, `ai-mcp-security`, or `owasp-asvs-wstg`).
