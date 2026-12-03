---
name: business-logic-race
description: "Read-only audit of concurrency race conditions (TOCTOU, double-spend), idempotency bypasses, workflow state-machine transition skips, numeric/currency edge bugs, and webhook replay vulnerabilities. Use for security audits of stateful/financial workflows. Don't use when debugging general thread deadlocks/performance or reviewing standard CRUD authz (authz-idor-matrix)."
argument-hint: "[workflow, checkout, webhook, or state-machine scope]"
allowed-tools: Read, Grep, Glob, Write
---

# Business Logic & Race Audit

Analyze multi-step workflows, financial/quota mutations, state machines, and webhook consumers for concurrency and invariant-bypass vulnerabilities in strictly read-only audit mode.

## Custody & Evidence Rules (MANDATORY)

Follow [../appsec-cockpit/references/audit-standards.md](../appsec-cockpit/references/audit-standards.md):
- Call `appsec_status` (`project: "<repo-root>"`) to obtain concrete `state_dir`. Write `business-logic-race-<scope>.md` strictly under **`<state_dir>/artifacts/`**.
- Never modify `<target>` or execute load/exploit scripts against live systems.

## Procedure

1. **Map Critical Invariants & Baseline Posture**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`) to load entry points and baseline findings.
   - Inventory balances, credits, coupons/redemptions, seat/rate quotas, approval state transitions, password-reset/MFA flows, and webhook handlers (`file:line`).
2. **Audit Check-Then-Act (TOCTOU) & Locking**:
   - Locate `read -> validate -> compute -> write` sequences outside an atomic transaction or row lock (`SELECT ... FOR UPDATE`, atomic `UPDATE ... WHERE balance >= amount`, Redis `SET NX` with ownership token, optimistic `version` compare-and-swap).
   - Check transaction isolation level assumptions (`READ COMMITTED` non-locking reads allow concurrent double-spend).
3. **Audit Idempotency & Webhook Replay Defenses**:
   - Verify payment/mutation handlers enforce scoped idempotency keys, monotonic nonces, and bounded timestamp windows (not optional or client-ignorable headers).
   - Confirm webhook signature verification runs *before* parsing/deduplicating or mutating state using constant-time comparison.
4. **Audit State-Machine & Numeric Boundaries**:
   - Verify transitions check `(current_state, actor_role) -> next_state` server-side rather than trusting client-supplied target state or skipping MFA/payment verification steps.
   - Check negative values, `0`/`NaN`/`Infinity`, integer overflow/truncation, floating-point currency rounding, and Unicode/case normalization collisions on unique keys.
5. **Report Interleavings with Standardized Schema**:
   - Document concrete `Thread A` / `Thread B` interleavings or state-skip sequences using standardized finding fields (`ID`, `Severity`, `Confidence`, `CWE`, `OWASP/ASVS`, `CVSS/KEV/EPSS`, `Location`, `Verified Code Quote`, `Production vs Test/Fixture`).

## Output Template (`<state_dir>/artifacts/business-logic-race-<scope>.md`)

```markdown
# Business Logic & Race Audit: <Scope>

## Findings
### [<ID>] [<Severity> | <Confidence>] <CWE-NNN> | <A04:2021 / API6:2023 / ASVS5-V2> — <Title>
- **Location**: `path/file:line` (`production` | `test/fixture`)
- **CVSS / KEV / EPSS**: `CVSS <score|N/A>` | `KEV: <bool>` | `EPSS: <score|N/A>`
- **Verified Code Quote**: `<exact observed check/write lines>`
- **Race / Bypass Sequence**:
  1. Request A reads ...
  2. Request B reads before A commits ...
- **Remediation**: <Atomic conditional update, pessimistic/optimistic lock, or state-transition guard>
```

## Final Output

Stop after saving `<state_dir>/artifacts/business-logic-race-<scope>.md`. Output a concise Context Summary and Next Steps (`crypto-secrets-audit` or `variant-rule-author`).
