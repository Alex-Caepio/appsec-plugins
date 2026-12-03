---
name: threat-model
description: Build a read-only polyglot threat model (assets, trust boundaries, Threat Dragon DFD alignment, STRIDE abuse cases) stored under external state_dir.
argument-hint: "[scope, service, or target project path]"
---

Execute the read-only `threat-model` skill/subagent ([SKILL.md](../skills/threat-model/SKILL.md), relative to plugin root) for `$ARGUMENTS`.

- Call `appsec_status` (`project: "<repo-root>"`; if `!engine_ready`, call `appsec_ensure_engine` `check_only: false`) for `state_dir`, `appsec_scan` (`standard: "asvs_v5"`), `appsec_domain_audit`, and `appsec_crosswalk` (`asvs_version: "asvs_v5"`).
- Write `<state_dir>/artifacts/threat-model-<scope>.md` (slugified `<scope>`) and output Context Summary + Next Steps.
