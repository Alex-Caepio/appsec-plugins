---
name: owasp-asvs-wstg
description: Run an OWASP Top 10:2021, API Top 10:2023, ASVS 4.0/5.0 (V1-V14 / V1-V17, incl. OAuth2/OIDC/SSO V9/V10), WSTG, and Compliance Crosswalk (nist_ssdf, pci_dss_v4, soc2, iso_27001) audit.
argument-hint: "[asvs_v5|asvs_v4] [L1|L2|L3] [scope]"
---

Execute the read-only `owasp-asvs-wstg` skill/subagent ([SKILL.md](../skills/owasp-asvs-wstg/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir`, `appsec_scan` (`standard: "asvs_v5"` or `"asvs_v4"`), `appsec_domain_audit`, and `appsec_crosswalk` (`asvs_version: "asvs_v5"` or `"asvs_v4"`).
- Write `<state_dir>/artifacts/owasp-asvs-wstg-<scope>.md` and `.json` (slugified `<scope>`) and output Context Summary + Next Steps.
