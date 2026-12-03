---
name: iac-cicd-supply-chain
description: Audit Dockerfiles, Compose, Kubernetes/Helm/Kustomize, RBAC/NetworkPolicy/seccomp, Terraform/IAM, SLSA/Sigstore provenance, and CI/CD supply-chain risks into external state_dir.
argument-hint: "[workflow, manifest, K8s/IAM, or supply-chain scope]"
---

Execute the read-only `iac-cicd-supply-chain` skill/subagent ([SKILL.md](../skills/iac-cicd-supply-chain/SKILL.md)) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`) for `state_dir`, `appsec_domain_audit` (`mode: "iac_cicd"`), and `appsec_scan` (`standard: "asvs_v5"`), without executing builds or Terraform.
- Write `<state_dir>/artifacts/iac-cicd-supply-chain-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
