---
name: business-logic-race
description: "Audit concurrency race conditions (TOCTOU, double-spend), idempotency bypasses, state-machine transition skips, negative/overflow numeric bugs, and workflow/webhook replay vulnerabilities. Triggers on race condition, TOCTOU, double spend, idempotency, business logic, state machine, replay attack."
---

# Business Logic & Race Audit

Analyze multi-step workflows, financial/quota mutations, state machines, and asynchronous handlers for concurrency and invariant-bypass vulnerabilities in strictly read-only audit mode.

## Output & Isolation Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR/artifacts/`, prefixed `business-logic-race-`.
- **Never** modify `<target>` or execute load/exploit scripts against live systems.

## Procedure

1. **Identify critical invariants & stateful workflows**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`) to load known entry points and baseline findings; optionally open `appsec_cockpit_url` to inspect Attack Graph paths.
   - Map balances, credits, coupons/redemptions, seat/rate quotas, order/approval state transitions, password-reset/MFA steps, file-claim flows, and webhook consumers (`file:line`).
2. **Audit check-then-act (TOCTOU) & locking**:
   - Look for `read -> validate -> compute -> write` sequences outside an atomic transaction or row lock (`SELECT ... FOR UPDATE`, `UPDATE ... WHERE balance >= amount`, Redis `SET NX` with ownership token, optimistic `version` check).
   - Check database isolation level assumptions (read-committed non-locking reads allow concurrent double-spend).
3. **Audit idempotency & replay defenses**:
   - Verify payment/mutation endpoints and webhooks enforce scoped idempotency keys, monotonic sequence/nonce checks, and bounded timestamp tolerance (not optional or client-ignorable headers).
   - Check webhook signature verification happens *before* parsing/deduplicating or mutating state, using constant-time comparison.
4. **Audit state-machine & numeric boundaries**:
   - Verify transition handlers validate `(current_state, actor_role) -> next_state` server-side rather than trusting client-submitted target status or skipping intermediate verification steps (e.g., skipping payment or MFA step).
   - Check negative quantities, zero/NaN/Infinity, integer overflow/truncation, floating-point rounding drift, and Unicode/case normalization collisions (e.g., account/coupon uniqueness).
5. **Report concrete interleavings**:
   - Document concrete interleaving timelines (`Thread A` / `Thread B`) or state-skip sequences with `file:line` citations, ASVS 5.0 (`ASVS5-V2` Validation & Business Logic), and exact atomic fixes.

## Output Template (`$APPSEC_STATE_DIR/artifacts/business-logic-race-<scope>.md`)

```markdown
# Business Logic & Race Audit: <Scope>

## Findings
### [<Severity>] <Title>
- **Location**: `path/file:line`
- **Broken Invariant**: <Invariant violated>
- **Race / Bypass Sequence**:
  1. Request A reads ...
  2. Request B reads before A commits ...
- **Remediation**: <Atomic conditional update, pessimistic/optimistic lock, or state-transition guard>
```

## Final Output

Stop after saving the external report. Output a concise Context Summary and Next Steps (`crypto-secrets-audit` or `variant-rule-author`).
