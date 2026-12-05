# OWASP Top 10, API Top 10, ASVS 4.0/5.0 & Compliance Crosswalk Matrix

Detailed chapter-by-chapter reference and JSON report schema for `owasp-asvs-wstg`. Read this before filling the Verification Matrix, Compliance Crosswalk, and JSON output artifacts.

## 1. OWASP Top 10:2021 (`A01:2021`–`A10:2021`) Static Checks

- **`A01:2021` Broken Access Control**: Server-side authn, RBAC/ABAC policy enforcement, object/tenant scoping (`WHERE id = ? AND tenant_id = ?`), path containment, CORS origin allowlists (`Access-Control-Allow-Credentials` + non-wildcard).
- **`A02:2021` Cryptographic Failures**: Argon2id/bcrypt/scrypt KDFs, authenticated encryption (`AES-GCM`, `ChaCha20-Poly1305`), CSPRNGs, TLS verification, PII minimization, and redacted `secret_audit.receipts` from `appsec_scan`.
- **`A03:2021` Injection**: Trace untrusted inputs to SQL/NoSQL, OS command, LDAP, SSTI, XSS, and CRLF sinks.
- **`A04:2021` Insecure Design**: Threat-model invariants, rate/cost limits, business-logic bounds, fail-closed defaults.
- **`A05:2021` Security Misconfiguration**: Debug modes, default credentials, permissive CORS/CSP/security headers, XXE, verbose stack traces, insecure `.env.example` fallbacks.
- **`A06:2021` Vulnerable & Outdated Components**: Inspect lockfiles (`package-lock.json`, `Cargo.lock`, `go.sum`, `poetry.lock`, `composer.lock`, `pubspec.lock`/`pubspec.yaml`), prioritize `sca_cve` findings by CISA **KEV**, **EPSS**, **CVSS** (`cvss_vector`), denied SPDX licenses, and severity **SLAs** (`critical` 7d, `high` 14d, `medium` 30d, `low` 90d).
- **`A07:2021` Identification & Authentication Failures**: Brute-force throttling, MFA enforcement, JWT `algorithms`/claims validation, session rotation/expiry.
- **`A08:2021` Software & Data Integrity Failures**: Unsafe deserialization, unsigned webhooks/CI artifacts, unverified updates/SRI, unpinned actions.
- **`A09:2021` Security Logging & Monitoring Failures**: Authn/authz/admin audit events logged cleanly, log-injection escaping, zero secrets/tokens in logs.
- **`A10:2021` SSRF**: Outbound HTTP/webhook URL scheme/host allowlists, private/link-local IP blocking after DNS resolution, redirect limits.

## 2. OWASP API Security Top 10:2023 (`API1:2023`–`API10:2023`)

- `API1:2023` Broken Object Level Authorization (BOLA/IDOR)
- `API2:2023` Broken Authentication
- `API3:2023` Broken Object Property Level Authorization (BOPLA / mass assignment / excessive fields)
- `API4:2023` Unrestricted Resource Consumption (missing pagination, GraphQL depth/batch caps, upload limits)
- `API5:2023` Broken Function Level Authorization (BFLA / admin route privilege gaps)
- `API6:2023` Unrestricted Access to Sensitive Business Flows (automation/replay/TOCTOU)
- `API7:2023` Server-Side Request Forgery (API SSRF)
- `API8:2023` Security Misconfiguration (CORS, TLS, headers, verbose errors)
- `API9:2023` Improper Inventory Management (shadow/undocumented/deprecated routes vs OpenAPI/Proto)
- `API10:2023` Unsafe Consumption of APIs (trusting third-party API/webhook payloads without schema/TLS/size validation)

## 3. ASVS 4.0 (`V1`–`V14`) & ASVS 5.0 (`V1`–`V17`) Mapping

### ASVS 4.0 (`asvs_v4`, `ASVS-Vx.y.z`)
- `V1` Architecture (`WSTG-INFO`), `V2` AuthN (`WSTG-ATHN`/`IDNT`), `V3` Session (`WSTG-SESS`), `V4` Access Control (`WSTG-ATHZ`), `V5` Validation/Encoding (`WSTG-INPV`), `V6` Crypto (`WSTG-CRYP`), `V7` Errors/Logging (`WSTG-ERRH`), `V8` Data Protection (`WSTG-CRYP`/`CLNT`), `V9` Comms (`WSTG-CRYP`/`CONF`), `V10` Malicious Code (`WSTG-CONF`), `V11` Business Logic (`WSTG-BUSL`), `V12` Files/Resources (`WSTG-INPV`/`ATHZ`), `V13` API (`WSTG-APIT`), `V14` Config (`WSTG-CONF`/`CLNT`).

### ASVS 5.0 (`asvs_v5`, `ASVS5-Vx.y.z`, 345 requirements: 70 L1, 253 L2, 345 L3)
- `V1` Encoding & Sanitization (incl. `ASVS5-V1.3.1` AI/MCP output defense in Cockpit's internal engine taxonomy; note upstream OWASP ASVS 5.0.0 assigns `V1.3.1` to WYSIWYG/rich-text HTML sanitization and covers AI controls under OWASP LLM Top 10 / AISVS)
- `V2` Validation & Business Logic (`WSTG-INPV`/`BUSL`)
- `V3` Web Frontend (`WSTG-CLNT`)
- `V4` API & Web Service (`WSTG-APIT`)
- `V5` File Handling (`WSTG-INPV`/`ATHZ`)
- `V6` Authentication (`WSTG-ATHN`/`IDNT`)
- `V7` Session Management (`WSTG-SESS`)
- `V8` Authorization (`WSTG-ATHZ`)
- `V9` Self-Contained Tokens (JWT — see [oauth2-oidc-sso.md](oauth2-oidc-sso.md))
- `V10` OAuth & OIDC (see [oauth2-oidc-sso.md](oauth2-oidc-sso.md))
- `V11` Cryptography (`WSTG-CRYP`)
- `V12` Secure Communications (`WSTG-CRYP`/`CONF`)
- `V13` Configuration (`WSTG-CONF`)
- `V14` Data Protection (`WSTG-CRYP`/`CLNT`)
- `V15` Secure Coding & Architecture (`WSTG-INFO`/`CONF`)
- `V16` Security Logging & Error Handling (`WSTG-ERRH`)
- `V17` WebRTC (`WSTG-CONF`/`APIT`)

## 4. Compliance Crosswalk & Evidence Rules

- Always pass `asvs_version: "asvs_v5"` (or `"asvs_v4"`, or `standard`) explicitly to `appsec_crosswalk`, since `appsec_crosswalk` defaults to `asvs_v4`. Use `summary_only`/`limit`/`offset` on large control sets.
- Supported `framework` filters: `nist_ssdf` (SP 800-218), `pci_dss_v4` (PCI-DSS v4.0), `soc2` (Trust Services Criteria), `iso_27001` (ISO/IEC 27001:2022 Annex A), or `all`.
- **Verdict strictness**:
  - Score ASVS controls strictly as `pass`, `fail`, `partial`, `not_applicable`, or `not_tested` (`pass` requires concrete verified `file:line` or `auto_proof_link` evidence; stale `auto_proof_link` entries reset automatically on regression/`reintroduced` findings).
  - Score crosswalk controls strictly as `satisfied`, `partial`, `gap`, or `not_tested`.
  - Never auto-approve `suppression` or `accepted_risk` entries; flag them for explicit human four-eyes review.

## 5. JSON Artifact Schema (`<state_dir>/artifacts/owasp-asvs-wstg-<scope>.json`)

```json
{
  "standard": "asvs_v5",
  "lens": "L2",
  "summary": { "evaluated": 12, "applicable": 15, "pass": 8, "fail": 2, "partial": 2, "not_applicable": 3, "not_tested": 0 },
  "controls": [
    { "id": "ASVS5-V8.2.2", "level": "L1", "chapter": "V8", "wstg": "WSTG-ATHZ-04", "verdict": "fail", "evidence": ["src/routes/orders.ts:42"] }
  ],
  "crosswalk": {
    "nist_ssdf": [{ "control": "PW.8", "status": "gap", "mapped_asvs": ["ASVS5-V8.2.2"] }]
  },
  "findings": [
    { "id": "ASVS-001", "severity": "High", "confidence": "confirmed", "cwe": "CWE-639", "owasp": "A01:2021", "asvs": "ASVS5-V8.2.2", "wstg": "WSTG-ATHZ-04", "cvss": "N/A", "kev": false, "epss": "N/A", "location": "src/routes/orders.ts:42", "scope": "production", "verified_quote": "...", "remediation": "..." }
  ]
}
```
