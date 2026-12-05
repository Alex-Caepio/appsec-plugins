# Baseline Promotion, OpenVEX / CycloneDX VEX & Cross-Scanner Triage

Use this workflow when establishing clean security baselines, authoring justified VEX statements for unreachable vulnerabilities, performing file-based exception triage, or reviewing large cross-scanner finding sets.

## 1. Resolving External State & CI Persistence (`reintroduced`)

1. Call `appsec_status` (`project: "<repo-root>"`) and read the concrete `state_dir` from JSON.
2. Store all baseline and VEX working files under `<state_dir>/artifacts/` during review (unless the developer explicitly asks to commit a repo VEX/baseline artifact).
3. **How `reintroduced` works across `state_dir`s**: `reintroduced` regression detection compares current scan results against persisted history in `state_dir` and/or a passed `baseline` SARIF/JSON file (`new_only: true`). Ephemeral CI runners (e.g., `$RUNNER_TEMP` or fresh `/tmp` state dirs) have no prior `state_dir` history unless you either cache/restore `<state_dir>` across CI runs **or** pass a committed/cached `baseline.sarif` (`baseline` + `new_only: true`).

## 2. Promoting a Clean Baseline Snapshot & File-Based Triage

1. Run `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, `summary_only: true` first on large repos — when `total_findings > 0` or `total_receipts > 0`, follow up with paged `appsec_scan` `summary_only: false` or `appsec_sarif`) and `appsec_domain_audit` (`project: "<repo-root>"`) to confirm current posture.
2. Triage all `Critical`, `High`, KEV-listed, and `reintroduced` findings first—never sweep unresolved blockers into a baseline silently.
3. Export a provenance-pinned baseline SARIF into `<state_dir>/artifacts/baseline.sarif` via `appsec_sarif`:
   - Pass `project: "<repo-root>"`, `out: "<state_dir>/artifacts/baseline.sarif"`.
   - Inspect the baseline's rule/finding summary before relying on it so accepted `Medium`/`Low` items are explicitly documented.
4. Subsequent differential PR reviews and policy gates pass:
   - `baseline: "<state_dir>/artifacts/baseline.sarif"` and `new_only: true`
   - Any finding matching the baseline disappears from net-new blockers, while any **newly introduced** or **`reintroduced`** finding fails `appsec_gate`.
5. **Headless / file-based per-finding triage**:
   - **CVEs / SCA findings**: Author an OpenVEX or CycloneDX VEX `not_affected` document (below) and pass `vex` + `ignore_vex_not_affected: true` to `appsec_scan`, `appsec_sarif`, or `appsec_gate`.
   - **SAST / IaC / Secret false positives or reviewed exceptions**: Record each human-verified decision (finding ID, `file:line`, justification, reviewer, commit SHA, review cadence/expiry) in `<state_dir>/artifacts/triage-decisions.md`, promote the clean snapshot to `baseline.sarif`, and combine MCP args (`baseline: "<state_dir>/artifacts/baseline.sarif"`, `new_only: true`, plus `min_severity` on `appsec_scan` / `fail_on` on `appsec_gate` — or CLI flags `--baseline`, `--new-only`, `--min-severity`, `--fail-on`) rather than mutating SQLite or auto-approving `suppression`/`accepted_risk`.

## 3. Authoring Justified OpenVEX / CycloneDX VEX (`not_affected`)

Never mark a CVE or finding `not_affected` without verified reachability/mitigation evidence and human review. Pin waivers to a review cadence / commit SHA so stale waivers do not silently outlive code changes.

### Valid `not_affected` Justifications (OpenVEX -> CycloneDX 1.5 Mapping)
- `component_not_present` -> CycloneDX `code_not_present`: Package/binary listed only in unused template/optional extras and absent from built artifact/lockfile.
- `vulnerable_code_not_present` -> CycloneDX `code_not_present`: Vulnerable module/feature compiled out (e.g., disabled Cargo feature flag, OS-specific file excluded).
- `vulnerable_code_not_in_execute_path` -> CycloneDX `code_not_reachable`: Dependency is present (e.g., dev/test dependency or unimported subpackage), verified via import/call-graph check (`Production vs Test/Fixture` + zero call sites).
- `vulnerable_code_cannot_be_controlled_by_adversary` -> CycloneDX `requires_environment`: Vulnerable function receives only hardcoded compile-time constants or requires an unreachable deployment condition; cite exact `file:line` call sites.
- `inline_mitigations_already_exist` -> CycloneDX `protected_by_mitigating_control`: Upstream guard completely neutralizes the vulnerable code path (cite exact `file:line` validation/sandbox).

**Non-PURL product `@id` / `bom-ref` convention**: For SCA CVEs use the PURL (`pkg:<ecosystem>/<name>@<version>`, CycloneDX `type: "library"` + `purl`); for non-PURL SAST/file findings use the repo-relative file path (`<path/to/file>`, CycloneDX `type: "file"` with `"bom-ref": "<path/to/file>"`), or `"pkg:generic/<project-slug>"` (`type: "application"`) when no file path applies.

### Minimal OpenVEX JSON Template (`<state_dir>/artifacts/triage.openvex.json`)
```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "urn:appsec-cockpit:vex:<project-slug>-<date>",
  "author": "appsec-triage-draft-requires-human-signoff",
  "timestamp": "<ISO-8601 UTC>",
  "version": 1,
  "statements": [
    {
      "vulnerability": { "name": "CVE-YYYY-NNNNN" },
      "products": [{ "@id": "pkg:<ecosystem>/<name>@<version>" }],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "Verified zero imports/calls to <symbol> across production sources (only dev/test manifest)."
    }
  ]
}
```

### Minimal CycloneDX VEX JSON Template (`<state_dir>/artifacts/triage.cdx-vex.json`)
```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:<uuid-v4>",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "<name>",
      "version": "<version>",
      "purl": "pkg:<ecosystem>/<name>@<version>",
      "bom-ref": "pkg:<ecosystem>/<name>@<version>"
    }
  ],
  "vulnerabilities": [
    {
      "id": "CVE-YYYY-NNNNN",
      "analysis": {
        "state": "not_affected",
        "justification": "code_not_reachable",
        "detail": "Verified zero imports/calls to <symbol> across production sources."
      },
      "affects": [{ "ref": "pkg:<ecosystem>/<name>@<version>" }]
    }
  ]
}
```
Pass `vex: "<state_dir>/artifacts/triage.openvex.json"` (or `.cdx-vex.json`) and `ignore_vex_not_affected: true` to `appsec_scan`, `appsec_sarif`, or `appsec_gate`.

**UI & Server VEX Parity**: Both Rust `appsec_ui_findings_page` (`vex_only` / `exclude_vex` via `finding_has_vex_state`) and Cockpit UI `Findings` (`findingHasVexState` / `getFindingVexState`) recognize `vex_state`, nested `vex.state`/`vex.status`, string `vex`, `/properties/vex/*`, and normalized VEX status tokens consistently; the UI also generates reviewable OpenVEX v0.2.0 / CycloneDX 1.5 (`components[]`) JSON drafts for selected rows with live gate-blocker impact preview (`.vex-impact-preview`), drawer stepping (`n`/`p`), and `<datalist>` baseline/VEX path discovery via `appsec_ui_history` without mutating target files.

**Human-in-the-Loop Governance**: Never auto-approve `suppression`, `accepted_risk`, or VEX waivers autonomously; present the draft and evidence for explicit human security-reviewer sign-off.

## 4. Bulk Cross-Scanner Deduplication & Prioritization

1. Deduplicate findings across SAST (`appsec_scan`), AI/IaC (`appsec_domain_audit`), and external presets by canonical `(file, start_line, normalized_cwe)` or persisted `canonical_key`/`digest`.
2. Rank remediation queue strictly in this order:
   - **Tier 1 (Immediate)**: CISA KEV (`kev: true`), active `reintroduced` regressions, exposed production secrets (`git_tracked: true`), or `Critical` confirmed authz/RCE/SQLi.
   - **Tier 2 (Urgent / SLA)**: `fail_on_sla_breach` items, `EPSS >= 0.5` reachable CVEs, or `High` confirmed findings.
   - **Tier 3 (Scheduled)**: `Medium` findings, non-reachable CVEs with upgrades available, denied SPDX licenses.
   - **Tier 4 (Informational / Suppress Candidate)**: Test-only/fixture hits (verify exclusion before VEX/baseline).
