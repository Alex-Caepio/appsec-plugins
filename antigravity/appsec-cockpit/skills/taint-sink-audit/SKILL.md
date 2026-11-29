---
name: taint-sink-audit
description: "Trace untrusted inputs from sources through validation/sanitizers to dangerous sinks across polyglot codebases (SQLi/NoSQLi, command/shell injection, SSRF, XSS/SSTI, path traversal, unsafe deserialization, XXE, prototype pollution). Triggers on taint, SQLi, XSS, SSRF, command injection, deserialization, path traversal, sink audit."
---

# Taint & Sink Audit

Trace attacker-controlled sources to dangerous execution, query, filesystem, network, template, and deserialization sinks across Node/TS, Python, Go, Rust, Java, Ruby, and PHP.

## Output & Isolation Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR/artifacts/`, prefixed `taint-sink-audit-`.
- **Never** modify `<target>` or read raw `.env` / private keys / `credentials.json`.

## Procedure

1. **Run deterministic code-graph & taint baseline**:
   - Call `appsec_scan` (`project: "<repo-root>"`) to surface static AST taint flows, dangerous sinks, and existing findings across the target repository without writing inside `<target>`.
2. **Locate dangerous sinks by stack**:
   - **SQL/NoSQL**: string-concatenated/formatted SQL (`query`, `execute`, `raw`, `$queryRawUnsafe`, `DB::raw`, `f"SELECT ... {x}"`, `fmt.Sprintf`), unvalidated Mongo `$where`/`$regex`/operator injection.
   - **OS/Code Execution**: `exec`, `execSync`, `spawn(..., {shell: true})`, `subprocess(..., shell=True)`, `os.system`, `eval`, `Function`, `vm.runInNewContext`, `Runtime.exec`, `proc_open`, `unserialize`/`pickle.loads`/`yaml.unsafe_load`/`ObjectInputStream`/`Marshal.load`.
   - **SSRF**: outbound HTTP/fetch/webhook/URL-preview calls taking user-supplied URLs without scheme/host allowlist, DNS-rebinding protection, or redirect restrictions.
   - **Filesystem / Archive**: `path.join`/`os.path.join`/zip extraction without canonical containment check against root (`..` traversal, symlink escape, Zip-Slip).
   - **Templates / DOM / Parser**: `dangerouslySetInnerHTML`, `v-html`, `{!! !!}`, `|safe`, `|raw`, `template.HTML`, `innerHTML`, `Markup`, XXE-enabled XML parsers, `Object.assign`/deep-merge prototype pollution.
3. **Trace backward from sink to source**:
   - For each sink match, trace variables backward across callers (`file:line` hop-by-hop) to determine whether input originates from HTTP params/headers/body, cookies, file uploads, queue messages, DB-stored user content, or external APIs.
4. **Evaluate sanitizers & bypassability**:
   - Verify whether parameterization, escaping, or allowlisting is context-appropriate and enforced on *all* call paths (e.g., escaping HTML inside JS string context still allows XSS; URL prefix checks without scheme/IP normalization fail SSRF).
   - Mark dead code or unreached helpers clearly; distinguish `confirmed` reachable taint flows from `unverified` partial paths.
5. **Preview remediation & export SARIF (optional)**:
   - For confirmed SQLi, XSS, SSRF, CMDi, or Path Traversal findings persisted in `$APPSEC_STATE_DIR`, optionally call `appsec_remediate` (`project: "<repo-root>"`, `finding_id`, `verify: true`, `dsse: true`) to produce a branchless diff, detached sandbox verification, and signed DSSE closure attestation, or `appsec_sarif` for secret-masked SARIF 2.1.0 output.

## Output Template (`$APPSEC_STATE_DIR/artifacts/taint-sink-audit-<scope>.md`)

```markdown
# Taint & Sink Audit: <Scope>

## Findings
### [<Severity>] <CWE-NNN>: <Title>
- **Source**: `path/file:line` (`<input vector>`)
- **Flow**: `hop1:line` -> `hop2:line` -> `sink:line`
- **Sanitizer / Guard Analysis**: <Why missing or bypassable>
- **Proof / Impact**: <Concrete payload & effect>
- **Remediation**: <Safe API / parameterized or allowlisted fix>

## Cleared / Guarded Sinks
- `file:line` — <Verified control>
```

## Final Output

Stop after saving the external report. Output a concise Context Summary and Next Steps (`variant-rule-author` to sweep variants, or `business-logic-race`).
