---
name: crypto-secrets-audit
description: "Audit cryptography, password hashing, token/JWT/session security, TLS validation, and secret hygiene across target codebases using redacted AppSec scan receipts without reading raw secret files. Triggers on crypto, JWT, TLS, password hash, secrets audit, hardcoded key, entropy, redacted."
---

# Crypto & Secrets Audit

Evaluate cryptographic implementations, authentication tokens, TLS settings, and secret hygiene safely without exposing raw secrets.

## Secret Safety Rules (MANDATORY)

- **Never** read, print, or quote raw `.env`, `.env.local`, `.env.prod`, `.env.*.local`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `id_rsa*`, `id_ed25519*`, or `secrets/` files directly.
- **May** inspect clean template files (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) for expected variable names and defaults.
- **Must** route secret exposure checks through `appsec_scan` (which emits metadata-only `secret_audit.receipts` with `sha256_prefix_8` fingerprints) and `appsec_sarif` (secret-masked SARIF 2.1.0).
- Write artifacts **only** under external `$APPSEC_STATE_DIR/artifacts/`, prefixed `crypto-secrets-audit-`.

## Procedure

1. **Run offline secret & restricted-config audit via MCP**:
   - Invoke `appsec_scan` (`project: "<repo-root>"`) to obtain metadata-only `secret_audit.receipts` (`path`, `line`, `key_name`, `secret_label`, `sha256_prefix_8`, `git_tracked`, `key_meta`).
   - Cross-check `.env.example` / `.env.template` / `.env.dist` to verify whether defaults contain placeholder vs real-looking secrets or insecure fallbacks (`SECRET ?? "dev-secret"`).
2. **Audit password hashing & key derivation**:
   - Verify Argon2id / bcrypt / scrypt / PBKDF2 with sound work factors; flag MD5/SHA1/SHA256-without-KDF, static salts, or timing-unsafe comparisons (`==` instead of `timingSafeEqual` / `hmac.compare_digest` / `subtle::ConstantTimeEq`).
3. **Audit tokens, JWTs & sessions**:
   - Check CSPRNG usage (`crypto.randomBytes`, `secrets.token_bytes`, `crypto/rand`, `rand::rngs::OsRng`, `random_bytes`) vs predictable PRNGs (`Math.random`, `random.random`, `math/rand`, `uniqid`).
   - Verify JWT verification pins explicit `algorithms` (rejecting `none` and RS256->HS256 confusion), validates `exp`/`iss`/`aud`, checks key rotation/JWKS SSRF, and uses `HttpOnly`/`Secure`/`SameSite` cookies.
4. **Audit symmetric/asymmetric crypto & TLS**:
   - Flag ECB mode, static IV/nonce reuse in AES-GCM/ChaCha20-Poly1305, unauthenticated CBC without Encrypt-then-MAC, RSA PKCS#1 v1.5 encryption, weak curves/key sizes, `InsecureSkipVerify: true`, `verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.
5. **Preview weak-crypto / secret-externalization patches (optional)**:
   - For persisted `Weak Crypto` or `Secret Exposure` findings in `$APPSEC_STATE_DIR`, optionally call `appsec_remediate` (`project: "<repo-root>"`, `finding_id`, `verify: true`, `dsse: true`) to verify an env-lookup or SHA-256/AEAD fix in an isolated external sandbox; cite only redacted fingerprints and `file:line`, never raw secret material.

## Output Template (`$APPSEC_STATE_DIR/artifacts/crypto-secrets-audit-<scope>.md`)

```markdown
# Crypto & Secrets Audit: <Scope>

## Secret Hygiene Receipts (Redacted)
| File (`file:line`) | Key / Label | Fingerprint (`sha256_prefix_8`) | Git Tracked | Risk & Remediation |
| --- | --- | --- | --- | --- |

## Cryptographic & Token Findings
### [<Severity>] <CWE-NNN>: <Title>
- **Location**: `path/file:line`
- **Weakness**: <Algorithm / PRNG / JWT / TLS flaw>
- **Remediation**: <Concrete cryptographic fix>
```

## Final Output

Stop after saving the external report. Output a concise Context Summary and Next Steps (`variant-rule-author` or `pr-security-review`).
