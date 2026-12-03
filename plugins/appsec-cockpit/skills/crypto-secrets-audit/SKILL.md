---
name: crypto-secrets-audit
description: "Read-only audit of password hashing, CSPRNG, JWT/session crypto, TLS verification, and secret hygiene via redacted appsec_scan receipts without reading raw secret files. Use for cryptography or secret-exposure security audits. Don't use when implementing normal auth flows, rotating local .env variables, or reviewing full PR diffs (pr-security-review)."
argument-hint: "[crypto module, JWT/TLS config, or target scope]"
allowed-tools: Read, Grep, Glob, Write
---

# Crypto & Secrets Audit

Evaluate cryptographic implementations, authentication tokens, TLS settings, and secret hygiene safely without exposing or directly reading raw secret files.

## Custody & Redaction Rules (MANDATORY)

Follow [../appsec-cockpit/references/audit-standards.md](../appsec-cockpit/references/audit-standards.md):
- **Never** read, print, or quote raw `.env*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `credentials.json`, `id_rsa*`, `id_ed25519*`, `.npmrc`, `.pypirc`, or `secrets/` directly. Inspect clean `.env.example`/template files only when free of live secrets.
- **External `<state_dir>`**: Call `appsec_status` (`project: "<repo-root>"`) to obtain concrete `state_dir`. Write `crypto-secrets-audit-<scope>.md` strictly under **`<state_dir>/artifacts/`**.
- Route secret exposure checks through `appsec_scan` (`secret_audit.receipts`) and `appsec_sarif`, citing only key names, `file:line`, `git_tracked`, and `sha256_prefix_8` fingerprints.

## Procedure

1. **Run Redacted Secret & Restricted-Config Scan**:
   - Call `appsec_status` and `appsec_scan` (`project: "<repo-root>"`, `standard: "asvs_v5"`) plus `appsec_domain_audit` (`project: "<repo-root>"`) to retrieve `secret_audit.receipts`.
   - Cross-check `.env.example` / `.env.template` / `.env.dist` for insecure hardcoded fallback defaults (`SECRET ?? "dev-secret"`).
2. **Audit Password Hashing & Key Derivation**:
   - Verify Argon2id / bcrypt / scrypt / PBKDF2 with sound work factors; flag MD5/SHA1/SHA256-without-KDF, static salts, or timing-unsafe comparisons (`==` instead of `timingSafeEqual` / `hmac.compare_digest` / `subtle::ConstantTimeEq`).
3. **Audit Tokens, JWTs & Sessions**:
   - Check CSPRNG usage (`crypto.randomBytes`, `secrets.token_bytes`, `crypto/rand`, `OsRng`) vs predictable PRNGs (`Math.random`, `random.random`, `math/rand`).
   - Verify JWT verification pins explicit `algorithms` (rejecting `none` and `RS256->HS256` confusion), validates `exp`/`iss`/`aud`, checks JWKS URI SSRF, and uses `HttpOnly`/`Secure`/`SameSite` session cookies.
4. **Audit Symmetric/Asymmetric Crypto & TLS**:
   - Flag ECB mode, static IV/nonce reuse in AES-GCM/ChaCha20-Poly1305, unauthenticated CBC without Encrypt-then-MAC, RSA PKCS#1 v1.5 encryption, weak key sizes, `InsecureSkipVerify: true`, `verify=False`, and `NODE_TLS_REJECT_UNAUTHORIZED=0`.
5. **Report Redacted Receipts & Standardized Findings**:
   - Record standardized fields (`ID`, `Severity`, `Confidence`, `CWE`, `OWASP/ASVS`, `CVSS/KEV/EPSS`, `Location`, `Verified Code Quote`, `Production vs Test/Fixture`) with zero raw secret values. Optionally run `appsec_sarif` or preview a fix via `appsec_remediate` (`verify: true`, `dsse: true`).

## Output Template (`<state_dir>/artifacts/crypto-secrets-audit-<scope>.md`)

```markdown
# Crypto & Secrets Audit: <Scope>

## Secret Hygiene Receipts (Redacted)
| File (`file:line`) | Key / Label | Fingerprint (`sha256_prefix_8`) | Git Tracked | Risk & Remediation |
| --- | --- | --- | --- | --- |

## Cryptographic & Token Findings
### [<ID>] [<Severity> | <Confidence>] <CWE-NNN> | <A02:2021 / ASVS5-V11> — <Title>
- **Location**: `path/file:line` (`production` | `test/fixture`)
- **CVSS / KEV / EPSS**: `CVSS <score|N/A>` | `KEV: <bool>` | `EPSS: <score|N/A>`
- **Verified Code Quote (Redacted)**: `<exact algorithm/TLS/JWT snippet or masked receipt>`
- **Remediation**: <Concrete cryptographic or env-externalization fix>
```

## Final Output

Stop after saving `<state_dir>/artifacts/crypto-secrets-audit-<scope>.md`. Output a concise Context Summary and Next Steps (`variant-rule-author` or `pr-security-review`).
