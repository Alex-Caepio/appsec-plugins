---
name: taint-sink-audit
description: "Read-only polyglot source-to-sink taint dataflow audit tracing untrusted inputs to SQL/NoSQL, OS command/eval, SSRF, XSS/SSTI, path traversal/Zip-Slip, XXE, prototype pollution, and unsafe deserialization sinks. Use for deep injection/dataflow security audits. Don't use when fixing routine bugs or running broad ASVS compliance checks (owasp-asvs-wstg)."
argument-hint: "[sink family, route, or target scope]"
allowed-tools: Read, Grep, Glob, Write
---

# Taint & Sink Audit

Trace attacker-controlled sources through sanitizers/guards to dangerous execution, query, filesystem, network, template, and deserialization sinks across polyglot codebases in strictly read-only mode.

## Custody & Evidence Rules (MANDATORY)

Follow [../appsec-cockpit/references/audit-standards.md](../appsec-cockpit/references/audit-standards.md):
- Call `appsec_status` (`project: "<repo-root>"`) to resolve concrete `state_dir`. Write `taint-sink-audit-<scope>.md` strictly under **`<state_dir>/artifacts/`**.
- Never modify `<target>` or read raw `.env*`, private keys, or `credentials.json`.

## Procedure

1. **Pull Baseline Scan Signals**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`, optional `presets`) to collect AST/code-graph taint candidates.
   - Treat stale or `needs_reverify` suppressions as unverified against current code.
2. **Locate Dangerous Sinks by Stack**:
   - Load [references/polyglot-sinks-sanitizers.md](references/polyglot-sinks-sanitizers.md) and search for SQL/NoSQL, OS command/argument injection, code eval/deserialization, SSRF/open redirect, filesystem/archive traversal, XSS/SSTI, XXE, and prototype pollution sinks.
3. **Trace Backward from Sink to Source**:
   - Follow dataflow backward across callers (`file:line` hop-by-hop) to confirm whether inputs originate from HTTP params/headers/body, cookies, file uploads, queue payloads, DB-stored user data, or external webhooks.
4. **Evaluate Sanitizers & Production Reachability**:
   - Verify whether parameterization, escaping, or allowlisting is context-appropriate and enforced on *all* call paths (e.g., HTML escaping inside `<script>` JS strings fails; URL prefix checks fail SSRF).
   - Explicitly distinguish `confirmed` production flows from `unverified` partial traces or non-reachable `test/fixture` code.
5. **Document & Optionally Verify/Remediate**:
   - Emit standardized fields (`ID`, `Severity`, `Confidence`, `CWE`, `OWASP/ASVS`, `CVSS/KEV/EPSS`, `Location`, `Verified Code Quote`, `Production vs Test/Fixture`).
   - For persisted findings, optionally check closure via `appsec_verify_fix` (`project`, `finding_id` or `rule_id` + `file`) or preview sandboxed diffs via `appsec_remediate` (`verify: true`, `dsse: true`).

## Output Template (`<state_dir>/artifacts/taint-sink-audit-<scope>.md`)

```markdown
# Taint & Sink Audit: <Scope>

## Findings
### [<ID>] [<Severity> | <Confidence>] <CWE-NNN> | <A03:2021 / ASVS5-V1> — <Title>
- **Location**: `path/file:line` (`production` | `test/fixture`)
- **CVSS / KEV / EPSS**: `CVSS <score|N/A>` | `KEV: <bool>` | `EPSS: <score|N/A>`
- **Flow**: `source:line` -> `hop:line` -> `sink:line`
- **Verified Code Quote**: `<exact observed sink/caller lines>`
- **Sanitizer / Proof & Remediation**: <Why guard fails and exact parameterized/allowlisted fix>

## Cleared / Guarded Sinks
- `file:line` — <Verified control>
```

## Final Output

Stop after saving `<state_dir>/artifacts/taint-sink-audit-<scope>.md`. Output a concise Context Summary and Next Steps (`variant-rule-author` to sweep variants, or `business-logic-race`).
