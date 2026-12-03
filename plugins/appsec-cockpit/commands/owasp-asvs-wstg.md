---
name: owasp-asvs-wstg
description: Run an OWASP Top 10:2021, API Top 10:2023, ASVS 4.0/5.0 (V1-V14 / V1-V17, incl. OAuth2/OIDC/SSO V9/V10), WSTG, and Compliance Crosswalk (nist_ssdf, pci_dss_v4, soc2, iso_27001) audit.
argument-hint: "[asvs_v5|asvs_v4] [L1|L2|L3] [scope]"
---

Run the read-only `owasp-asvs-wstg` workflow for `$ARGUMENTS` using the `owasp-asvs-wstg` skill/subagent.

- Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir`, then call `appsec_scan` (`standard: "asvs_v5"` or `"asvs_v4"`), `appsec_domain_audit`, `appsec_crosswalk` (`asvs_version: "asvs_v5"` or `"asvs_v4"`), and optionally `appsec_sarif` / `appsec_sync_threat_intel`. (`L1`/`L2`/`L3` selects audit depth lens.)
- Write `<state_dir>/artifacts/owasp-asvs-wstg-<scope>.md` and `.json` (never inside `<target>`).
- Stop after saving artifacts and output a Context Summary + Next Steps (`variant-rule-author`, `authz-idor-matrix`, or `taint-sink-audit`).
