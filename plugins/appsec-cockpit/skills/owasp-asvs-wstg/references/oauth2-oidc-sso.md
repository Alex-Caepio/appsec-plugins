# OAuth2, OIDC & SSO Security Checklist (`ASVS5-V9` / `ASVS5-V10`)

Use this checklist whenever a codebase implements OAuth2 clients/authorization servers, OpenID Connect (`OIDC`) login, JWT self-contained tokens, or SAML SSO.

## 1. Authorization Code Flow, PKCE & CSRF (`ASVS5-V10` / `OAuth 2.1`)

- **PKCE (`code_challenge_method=S256`)**:
  - Public and PKCE-required clients must send `code_challenge` with `S256`; authorization servers must enforce `code_challenge` presence upfront on `/authorize` (rejecting requests omitting `code_challenge`), reject `plain` downgrade, and reject missing/mismatched `code_verifier` at `/token`.
- **`state` Parameter (CSRF / Login-CSRF) & RFC 9207 `iss`**:
  - Verify `state` is generated with a CSPRNG (`>= 128` bits entropy), bound cryptographically to the user's pre-auth browser session (`HttpOnly`, `SameSite=Lax`/`None; Secure`), checked in constant time on callback, and single-use invalidated.
  - Flag hardcoded/predictable `state`, ignored callback `state`, missing callback mismatch rejection, or missing RFC 9207 `iss` parameter validation against the expected authorization server on multi-IdP callbacks (prevents mix-up attacks).
- **OIDC `nonce` Replay Binding**:
  - Verify `nonce` is generated per auth request, stored in the server/signed session, and matched strictly against the `nonce` claim inside the verified `id_token`.
- **Exact `redirect_uri` Validation**:
  - Flag substring, prefix, suffix, regex (`startsWith`, `includes`, `*.example.com`), or dynamic client-supplied `redirect_uri` validation. Must use exact byte-for-byte allowlist matching (host, scheme, port, and path).
  - Verify `redirect_uri` sent at token exchange (`/token`) matches the authorization request exactly.

## 2. Token Validation, Confusion & Lifecycle (`ASVS5-V9` / `ASVS5-V10`)

- **ID Token & Access Token Verification**:
  - Pin explicit `algorithms` (reject `alg: none` and `RS256` -> `HS256` asymmetric-to-HMAC confusion).
  - Strictly validate `iss` (exact match against expected IdP issuer), `aud` (must contain *this* application's `client_id` — prevents confused-deputy token substitution from another app on the same IdP!), `exp`, `nbf`, and `azp` (when multiple audiences).
  - Validate `typ` / `token_use` where applicable so refresh tokens or ID tokens cannot be accepted as API access tokens.
- **JWKS, Header Injection & Discovery SSRF**:
  - Verify `jwks_uri` / OIDC metadata URLs are pinned to trusted HTTPS issuers — never fetch dynamic `jku`/`x5u` headers, reject embedded untrusted `jwk` headers inside JWTs, and reject unvalidated/path-traversable `kid` header lookups (SQLi/filesystem traversal/key-injection).
- **Credential & Token Leakage**:
  - Flag implicit flow (`response_type=token` / `id_token` in URL fragment), tokens passed in query strings (`?access_token=...`), tokens stored in `localStorage` when `HttpOnly` BFF cookies are feasible, or client secrets embedded in SPA/mobile apps.
- **Refresh Tokens & Logout**:
  - Verify refresh token rotation with reuse detection (revoking token family on replay) and explicit upstream/session revocation on logout.

## 3. Account Linking & SAML / SSO Pitfalls

- **Unverified Email Account Takeover (`ASVS5-V10`)**:
  - Flag automatic account linking by `email` claim unless `email_verified === true` AND the IdP is authoritative for that domain (prevents pre-hijacking / cross-provider takeover).
- **SAML 2.0 Assertions**:
  - Ensure XML parser disables external entities/DTDs (XXE `CWE-611`), validates signatures over the *canonical extracted Assertion element* (preventing XML Signature Wrapping `XSW` attacks where unsigned sibling assertions are read instead of the signed element), strips/rejects XML comments inside `<NameID>` before lookup (preventing `<NameID>` comment-splitting truncation, `CVE-2017-11427` class), enforces `InResponseTo` (binding unsolicited/SP-initiated responses), `Destination`, `NotBefore`/`NotOnOrAfter`, `Recipient`, `AudienceRestriction`, and assertion `ID` replay cache, and validates `RelayState` against open redirects.
