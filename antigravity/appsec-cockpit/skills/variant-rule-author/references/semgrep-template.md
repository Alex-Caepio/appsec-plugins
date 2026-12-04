# Semgrep Rule & Test Fixture Templates (`variant-rule-author`)

Use these templates when saving `<state_dir>/artifacts/variant-rule-<id>.yaml` and `<state_dir>/artifacts/variant-rule-<id>-test.<ext>`.

## 1. Structural Pattern Rule (`patterns` + `pattern-not`)

```yaml
rules:
  - id: custom-missing-tenant-scope
    languages: [typescript, javascript]
    severity: ERROR
    message: "Tenant/ownership filter missing on DB lookup ($ID); add tenant_id scope."
    metadata:
      cwe: "CWE-639: Authorization Bypass Through User-Controlled Key"
      owasp: "A01:2021 - Broken Access Control"
      asvs: "ASVS5-V8.2.1"
      confidence: HIGH
      category: security
    patterns:
      - pattern: $MODEL.findUnique({ where: { id: $ID } })
      - pattern-not: $MODEL.findUnique({ where: { id: $ID, tenantId: $TENANT } })
```

## 2. Taint Dataflow Rule (`mode: taint`)

```yaml
rules:
  - id: custom-ssrf-unvalidated-fetch
    languages: [python]
    severity: ERROR
    mode: taint
    message: "Untrusted URL flows to outbound request without host allowlist validation."
    metadata:
      cwe: "CWE-918: Server-Side Request Forgery (SSRF)"
      owasp: "A10:2021 - Server-Side Request Forgery"
      confidence: MEDIUM
      category: security
    pattern-sources:
      - pattern: request.args.get(...)
      - pattern: request.json[...]
    pattern-sanitizers:
      - pattern: validate_allowed_origin(...)
    pattern-sinks:
      - pattern: requests.get($URL, ...)
```

## 3. Positive (`ruleid`) & Negative (`ok`) Fixture (`variant-rule-<id>-test.<ext>`)

`semgrep --test` requires the exact rule `id` after `ruleid:` or `ok:` on the line immediately preceding the finding line:

```python
def unsafe_fetch(request):
    target = request.args.get("url")
    # ruleid: custom-ssrf-unvalidated-fetch
    return requests.get(target, timeout=5)

def safe_fetch(request):
    target = validate_allowed_origin(request.args.get("url"))
    # ok: custom-ssrf-unvalidated-fetch
    return requests.get(target, timeout=5)
```

## 4. Validation, Sweep & Cockpit `presets` Note

- **Validate fixtures**: `semgrep --test "<state_dir>/artifacts/variant-rule-<id>.yaml" "<state_dir>/artifacts/variant-rule-<id>-test.<ext>"`
- **Read-only sweep**: `semgrep --metrics=off --exclude='.env*' --exclude='*.key' --exclude='*.pem' --exclude='secrets' --exclude='node_modules' --exclude='target' --config "<state_dir>/artifacts/variant-rule-<id>.yaml" "<repo-root>"`
- **Presets vs local Semgrep**: Custom YAML files under `<state_dir>/artifacts/` are swept via `semgrep --config` or `rg` via `run_command` (or `grep`). Only pass named scanner presets supported by the installed `infra-engine` into `appsec_scan`/`appsec_sarif`/`appsec_gate` `presets`; `appsec_verify_fix` checks built-in engine rules and persisted findings (`finding_id` or `rule_id` + `file`) only.
