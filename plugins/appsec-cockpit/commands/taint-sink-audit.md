---
name: taint-sink-audit
description: Trace untrusted sources to dangerous SQL/NoSQL, shell, SSRF, XSS/SSTI, path traversal, XXE, and deserialization sinks in read-only mode.
argument-hint: "[sink family, route, or target scope]"
---

Run the read-only `taint-sink-audit` workflow for `$ARGUMENTS` using the `taint-sink-audit` skill/subagent.

- Call `appsec_status` (`project: "<repo-root>"`) to resolve `state_dir`, run `appsec_scan` (`standard: "asvs_v5"`) for baseline AST/graph taint candidates, then trace source-to-sink paths (`file:line`) and evaluate sanitizer completeness.
- Write `<state_dir>/artifacts/taint-sink-audit-<scope>.md` (never edit target files or read raw secret files).
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author`, `business-logic-race`, or `pr-security-review`).
