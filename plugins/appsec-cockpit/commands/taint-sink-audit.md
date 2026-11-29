---
name: taint-sink-audit
description: Trace untrusted sources to dangerous SQL/NoSQL, shell, SSRF, XSS/SSTI, path traversal, XXE, and deserialization sinks in read-only mode.
argument-hint: "\"<sink family, route, or target scope>\""
---

Run the read-only `taint-sink-audit` workflow for `$ARGUMENTS` using the `taint-sink-audit` agent/skill.

- Run `appsec_scan` (`project: "<repo-root>"`) for baseline AST/graph taint candidates, then trace source-to-sink paths (`file:line`) and evaluate sanitizer completeness.
- Write `taint-sink-audit-<scope>.md` solely inside external `$APPSEC_STATE_DIR`; never edit target files or read raw secret files.
- Stop after saving the report and output a Context Summary + Next Steps (`variant-rule-author`, `business-logic-race`, or `pr-security-review`).
