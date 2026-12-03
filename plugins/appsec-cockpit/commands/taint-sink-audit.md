---
name: taint-sink-audit
description: Trace untrusted sources to dangerous SQL/NoSQL, shell, SSRF, XSS/SSTI, path traversal, XXE, and deserialization sinks in read-only mode.
argument-hint: "[sink family, route, or target scope]"
---

Execute the read-only `taint-sink-audit` skill/subagent ([SKILL.md](../skills/taint-sink-audit/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, `summary_only: true` first on large repos).
- Write `<state_dir>/artifacts/taint-sink-audit-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
