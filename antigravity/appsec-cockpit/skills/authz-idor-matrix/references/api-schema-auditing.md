# OpenAPI, GraphQL & gRPC Schema-vs-Router Auditing (`API3` / `API9`)

Use this checklist alongside `authz-idor-matrix` to catch shadow endpoints (`API9:2023`), Broken Object Property Level Authorization (`API3:2023`), GraphQL resolver/DoS flaws (`API4:2023`), and gRPC interceptor gaps.

## 1. OpenAPI / Swagger Schema-vs-Router Diff (`API9:2023` & `API3:2023`)

1. **Locate API specifications & routers**:
   - Specs: `openapi.{yaml,yml,json}`, `swagger.{yaml,yml,json}`, generated FastAPI/NestJS/SpringDoc/utoipa schemas.
   - Routers: Express/Fastify/Hono routes, FastAPI/Django/Flask routes, Go `chi`/`gin`/`echo`, Rust `axum`/`actix-web`, Spring `@RequestMapping`, Laravel/Rails routes.
2. **Shadow, legacy & debug endpoints (`API9:2023` Improper Inventory Management)**:
   - Flag registered code routes missing from OpenAPI specs (e.g., `/internal/*`, `/debug/*`, `/v1/*` legacy routes lacking v2 authz/rate-limit middleware, `/metrics`, `/swagger-ui` exposed in prod).
   - Check `security` / `securitySchemes` in OpenAPI vs actual router middleware: an endpoint marked authenticated in OpenAPI that lacks code-level auth middleware is `Critical`/`High`; an undocumented sensitive/mutating route without auth is a shadow-API exposure *(exclude intentionally public routes like `/health`, `/ready`, public login/JWKS/catalog endpoints, and HMAC-signed webhooks authenticated via raw-body HMAC + replay checks)*.
3. **BOPLA / Mass Assignment & Excessive Data Exposure (`API3:2023`)**:
   - Compare schema `readOnly: true` / internal DB model fields (`role`, `is_admin`, `tenant_id`, `tier`, `verified`, `balance`, `password_hash`, `internal_notes`) against handler request binding (`req.body` spread into ORM `create`/`update`, Zod `.passthrough()`, Pydantic `extra="allow"` (`ConfigDict(extra="allow")` / `Extra.allow`), Rails `permit!`, Go struct JSON unmarshal directly into DB model).
   - Inspect response serializers: ensure internal fields (`password_hash`, `mfa_secret`, `api_key`, `ssn`) are explicitly allowlisted out of DTOs, not returned by raw ORM serialization.

## 2. GraphQL SDL & Resolver Checklist

1. **Introspection, Field Suggestions & Playground Exposure (`API8:2023` / `API9:2023`)**:
   - Check `introspection: true` or GraphiQL/Apollo Sandbox enabled in non-dev environments: flag opt-out checks (`NODE_ENV !== "production"`) that fail open when `NODE_ENV` is unset or `"staging"` (prefer explicit `NODE_ENV === "development"` opt-in; exclude intentionally public schemas).
   - Check **field-suggestion leakage** ("Did you mean ...?") when introspection is turned off (`NoSchemaIntrospectionCustomRule` / custom error formatting).
2. **Resolver-level vs Field-level AuthZ (`API1:2023` / `API3:2023`)**:
   - Verify authorization on **nested child/edge resolvers** (`User.orders`, `Organization.billing`, `Order.owner`) and **Relay `node(id)`** global-ID lookups (object-level ownership enforced after decoding global IDs), not just top-level `Query`/`Mutation` roots.
   - Check custom directives (`@auth`, `@hasRole`) for silent fail-open defaults when omitted on newly added SDL fields.
   - Audit batch mutations / DataLoader caching keys to ensure tenant/principal ID is part of cache keys (preventing cross-tenant cache poisoning).
3. **Query Depth, Circular Fragments, Complexity & Batching (`API4:2023`)**:
   - Verify depth limiting (including **circular fragment cycles**), cost/complexity analysis, query alias caps (`a1: expensiveField a2: expensiveField ...`), and HTTP array-batch limits.

## 3. gRPC / Protobuf Service Checklist (`*.proto`)

1. **Service-to-Interceptor Coverage (`API5:2023` / `API9:2023`)**:
   - Inventory every `service` and `rpc` method in `*.proto` files and compare against server registration, auth interceptors (`UnaryServerInterceptor` / `StreamServerInterceptor`, Tower layers, NestJS `@UseGuards`), and **`grpc-gateway` HTTP/JSON transcoded routes** (ensuring HTTP gateways do not bypass gRPC auth interceptors or forward untrusted headers).
   - Watch for `allowlist`/bypass maps keyed on full gRPC method string (`/pkg.Service/Method`): verify exact canonical matching and no missing newly added RPCs (e.g., health/reflection `grpc.reflection.v1alpha.ServerReflection` exposed unauthenticated in production).
2. **Metadata Spoofing & Request Fields (`API1:2023` / `API3:2023`)**:
   - Confirm handlers derive caller identity from verified mTLS/JWT interceptor context, NOT raw gRPC metadata headers (`x-user-id`, `x-tenant-id`) or client-supplied fields inside protobuf request messages (`req.tenant_id`, `req.acting_user_id`) without server-side ownership checks. Check for **multi-value metadata injection** where proxies/interceptors *append* `x-user-id` without stripping client-supplied values, leaving `md.Get("x-user-id")[0]` attacker-spoofed.
   - Enforce `max_receive_message_size` and streaming message/rate limits (`API4:2023`).
