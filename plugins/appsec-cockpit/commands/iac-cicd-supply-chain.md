---
name: iac-cicd-supply-chain
description: Audit Dockerfiles, Compose, Kubernetes/Helm/Kustomize, Terraform/Pulumi/Bicep, and GitHub/GitLab CI/CD supply-chain risks into external $APPSEC_STATE_DIR.
argument-hint: "\"<workflow, manifest, or infrastructure scope>\""
---

Run the read-only `iac-cicd-supply-chain` workflow for `$ARGUMENTS` using the `iac-cicd-supply-chain` agent/skill.

- Call `appsec_domain_audit` and `appsec_scan` (`project: "<repo-root>"`) without executing `docker build`, `terraform`, or CI runners.
- Write `iac-cicd-supply-chain-<scope>.md` solely inside external `$APPSEC_STATE_DIR` (redacted secrets only).
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author`, `ai-mcp-security`, or `owasp-asvs-wstg`).
