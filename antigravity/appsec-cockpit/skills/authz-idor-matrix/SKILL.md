---
name: authz-idor-matrix
description: "Audit broken access control, missing auth middleware, IDOR/BOLA, horizontal/vertical privilege escalation, and multi-tenant isolation across API routes, RPCs, GraphQL resolvers, and background jobs. Triggers on IDOR, BOLA, authorization matrix, access control, tenant isolation, privilege escalation, authz."
---

# AuthZ & IDOR Matrix

Systematically verify server-side authorization and object/tenant ownership across every exposed route, resolver, or handler in strictly read-only audit mode.

## Output & Isolation Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR/artifacts/`, prefixed `authz-idor-matrix-` (e.g. `authz-idor-matrix-endpoints.md`).
- **Never** modify `<target>` or write to `<target>/tasks/` or `<target>/specs/`.

## Procedure

1. **Pull prior context & baseline scan**:
   - Call `appsec_status` (`project: "<repo-root>"`) and `appsec_scan` (`project: "<repo-root>"`) to collect existing access-control findings, endpoint graph surfaces, and baseline status (reviewing any `reintroduced` or `needs_reverify` items in Cockpit UI via `appsec_cockpit_url` if needed).
2. **Enumerate all state-changing & sensitive entry points**:
   - Collect routes/controllers/handlers/GraphQL mutations & queries/gRPC methods/webhook endpoints (`file:line`) across the target stack.
   - Note authentication decorators, route-group middleware, policy/gate calls, or RBAC guards attached at registration vs handler level.
3. **Verify object ownership & tenant scoping (IDOR/BOLA)**:
   - For every endpoint accepting an object identifier (`id`, `uuid`, `slug`, `account_id`, `tenant_id`, `file_id`, parent/child IDs):
     - Confirm the DB/ORM query filters by authenticated principal or verified tenant (`WHERE id = ? AND tenant_id = ?`), not just `findById(id)` after a role check.
     - Check batch endpoints, export/download endpoints, webhook callbacks, and indirect references (e.g., updating a nested resource belonging to another tenant).
4. **Check privilege & role enforcement flaws**:
   - Verify admin/staff/internal flags cannot be set via request body/mass-assignment or header spoofing (`X-User-Id`, `X-Forwarded-User`, `X-Original-URL`).
   - Check default-allow / fail-open guard branches (e.g., voter abstain, missing `else deny`, CORS/preflight/HTTP verb tampering).
5. **Build the Access Control Matrix & optionally preview remediation**:
   - Flag every missing authn, missing role check, or missing ownership check with severity (`Critical`/`High`/`Medium`/`Low`), concrete exploit path, OWASP/ASVS 5.0 mapping (`A01:2021`, `API1:2023`, `API5:2023`, `ASVS5-V8`), and exact remediation.
   - For persisted IDOR findings, optionally call `appsec_remediate` (`project: "<repo-root>"`, `finding_id`, `verify: true`, `dsse: true`) to verify an ownership-check patch inside a detached external sandbox without modifying `<target>`.

## Output Template (`$APPSEC_STATE_DIR/artifacts/authz-idor-matrix-<scope>.md`)

```markdown
# AuthZ & IDOR Matrix: <Scope>

## Endpoint Authorization Matrix
| Method / Operation | Location (`file:line`) | Required Role | AuthN Guard | Object / Tenant Check | Status |
| --- | --- | --- | --- | --- | --- |

## Findings
### [<Severity>] <Title>
- **Location**: `path/to/file:line`
- **Issue**: <Missing guard or unscoped query>
- **Exploit Scenario**: <Concrete cross-tenant or privilege-escalation request>
- **Remediation**: <Server-side ownership/policy fix>
```

## Final Output

Stop after saving the external matrix artifact. Output a concise Context Summary and Next Steps (`taint-sink-audit`, `variant-rule-author`, or `business-logic-race`).
