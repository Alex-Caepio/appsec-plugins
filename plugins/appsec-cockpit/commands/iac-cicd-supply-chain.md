---
name: iac-cicd-supply-chain
description: Audit Dockerfiles, Compose, Kubernetes/Helm/Kustomize, RBAC/NetworkPolicy/seccomp, Terraform/IAM, SLSA/Sigstore provenance, and CI/CD supply-chain risks into external state_dir.
argument-hint: "[workflow, manifest, K8s/IAM, or supply-chain scope]"
---

Run the read-only `iac-cicd-supply-chain` workflow for `$ARGUMENTS` using the `iac-cicd-supply-chain` skill/subagent.

- Call `appsec_status` (to resolve `state_dir`), `appsec_domain_audit` (`project: "<repo-root>"`, `mode: "iac_cicd"`), and `appsec_scan` (`project: "<repo-root>"`) without executing `docker build`, `terraform`, or CI runners.
- Write `<state_dir>/artifacts/iac-cicd-supply-chain-<scope>.md` (redacted secrets only, never inside `<target>`).
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author`, `ai-mcp-security`, or `owasp-asvs-wstg`).
