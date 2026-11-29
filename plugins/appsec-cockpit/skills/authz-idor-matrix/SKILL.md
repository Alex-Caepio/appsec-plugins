---
name: authz-idor-matrix
description: Audit broken access control, missing auth middleware, IDOR/BOLA, horizontal/vertical privilege escalation, and multi-tenant isolation across API routes, RPCs, GraphQL resolvers, and background jobs. Triggers on "IDOR", "BOLA", "authorization matrix", "access control", "tenant isolation", "privilege escalation", "authz".
---

# AuthZ & IDOR Matrix

Systematically verify server-side authorization and object/tenant ownership across every exposed route, resolver, or handler in strictly read-only audit mode.

## Output Boundary (MANDATORY)

- Write artifacts **only** inside external `$APPSEC_STATE_DIR` (e.g. `$APPSEC_STATE_DIR/projects/<id>/artifacts/`), prefixed `authz-idor-matrix-` (e.g. `authz-idor-matrix-endpoints.md`).
- **Never** modify `<target>` or write to `<target>/tasks/` or `<target>/specs/`.

## Procedure

1. **Pull baseline scan & ASVS posture**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`) to inspect prior authz/IDOR signals and `ASVS-V4` / `ASVS5-V8` (`Authorization`) posture in `$APPSEC_STATE_DIR`.
   - Treat any previously suppressed or stale items (`needs_reverify`) as unverified against current code.
2. **Enumerate all state-changing & sensitive entry points**:
   - Collect routes/controllers/handlers/GraphQL mutations & queries/gRPC methods/webhook endpoints (`file:line`) across the target stack.
   - Note authentication decorators, route-group middleware, policy/gate calls, or RBAC/ABAC guards attached at registration vs handler level.
3. **Verify object ownership & tenant scoping (IDOR/BOLA)**:
   - For every endpoint accepting an object identifier (`id`, `uuid`, `slug`, `account_id`, `tenant_id`, `file_id`, parent/child IDs):
     - Confirm the DB/ORM query filters by authenticated principal or verified tenant (`WHERE id = ? AND tenant_id = ?`), not just `findById(id)` after a role check.
     - Check batch endpoints, export/download endpoints, webhook callbacks, and indirect references (e.g., updating a nested resource belonging to another tenant).
4. **Check privilege & role enforcement flaws**:
   - Verify admin/staff/internal flags cannot be set via request body/mass-assignment or header spoofing (`X-User-Id`, `X-Forwarded-User`, `X-Original-URL`).
   - Check default-allow / fail-open guard branches (e.g. voter abstain, missing `else deny`, CORS/preflight/HTTP verb tampering).
5. **Build the Access Control Matrix & document findings**:
   - Flag every missing authn, missing role check, or missing ownership check with severity (`Critical`/`High`/`Medium`/`Low`), concrete exploit path, CWE/ASVS mapping (`CWE-639`/`CWE-862`/`CWE-863`), and exact remediation (propose branchless diff via `appsec_remediate` only if remediation is requested).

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

Stop after saving the matrix artifact under `$APPSEC_STATE_DIR`. Output a Context Summary and Next Steps (`taint-sink-audit`, `variant-rule-author`, or `business-logic-race`).
