---
name: owasp-asvs-wstg
description: Run an OWASP Top 10:2021, API Top 10:2023, ASVS 4.0/5.0 (V1-V14 / V1-V17), WSTG, and Compliance Crosswalk (nist_ssdf, pci_dss_v4, soc2, iso_27001) audit.
argument-hint: "\"[asvs_v5|asvs_v4] [asvs_l1|asvs_l2|asvs_l3] [scope]\""
---

Run the read-only `owasp-asvs-wstg` workflow for `$ARGUMENTS` using the `owasp-asvs-wstg` agent/skill.

- Call `appsec_scan`, `appsec_domain_audit`, `appsec_crosswalk` (`asvs_version: "asvs_v5"` or `"asvs_v4"`), and optionally `appsec_sarif` / `appsec_sync_threat_intel` with explicit `project: "<repo-root>"`.
- Write `owasp-asvs-wstg-<scope>.md` and `.json` solely inside external `$APPSEC_STATE_DIR`.
- Stop after saving artifacts and output a Context Summary + Next Steps (`variant-rule-author`, `authz-idor-matrix`, or `taint-sink-audit`).
