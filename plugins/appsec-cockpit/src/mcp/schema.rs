//! MCP tool specifications (14 model-visible tools + 4 app-only UI helpers), Antigravity UI entrypoints, and schema-driven validation.

use super::ui::UI_RESOURCE_URI;
use serde_json::{Map, Value, json};

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const UI_PAGE_TOOL_NAME: &str = "appsec_ui_findings_page";
pub const UI_STATE_GET_TOOL_NAME: &str = "appsec_ui_state_get";
pub const UI_STATE_SET_TOOL_NAME: &str = "appsec_ui_state_set";
pub const UI_HISTORY_TOOL_NAME: &str = "appsec_ui_history";

struct ToolMetaCfg<'a> {
    name: &'a str,
    title: &'a str,
    description: &'a str,
    properties: Value,
    required: Vec<&'a str>,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
    ui_uri: Option<&'a str>,
    ui_entrypoints: bool,
    ui_visibility: Option<&'a [&'a str]>,
}

fn apply_string_min_length(tool_name: &str, props: &mut Value) {
    let Some(map) = props.as_object_mut() else {
        return;
    };
    for (key, prop) in map.iter_mut() {
        if key == "search" && tool_name == UI_PAGE_TOOL_NAME {
            continue;
        }
        if let Some(obj) = prop.as_object_mut() {
            if obj.get("type").and_then(Value::as_str) == Some("string")
                && !obj.contains_key("enum")
                && !obj.contains_key("minLength")
            {
                obj.insert("minLength".to_string(), json!(1));
            } else if obj.get("type").and_then(Value::as_str) == Some("array")
                && let Some(items) = obj.get_mut("items").and_then(Value::as_object_mut)
                && items.get("type").and_then(Value::as_str) == Some("string")
                && !items.contains_key("enum")
                && !items.contains_key("minLength")
            {
                items.insert("minLength".to_string(), json!(1));
            }
        }
    }
}

fn tool_spec(mut cfg: ToolMetaCfg<'_>) -> Value {
    apply_string_min_length(cfg.name, &mut cfg.properties);
    let mut obj = json!({
        "name": cfg.name,
        "title": cfg.title,
        "description": cfg.description,
        "inputSchema": {
            "type": "object",
            "properties": cfg.properties,
            "required": cfg.required,
            "additionalProperties": false
        },
        "annotations": {
            "title": cfg.title,
            "readOnlyHint": cfg.read_only,
            "destructiveHint": cfg.destructive,
            "idempotentHint": cfg.idempotent,
            "openWorldHint": cfg.open_world
        }
    });

    if cfg.ui_uri.is_some() || cfg.ui_visibility.is_some() {
        let mut ui_meta = Map::new();
        if let Some(uri) = cfg.ui_uri {
            ui_meta.insert("resourceUri".to_string(), json!(uri));
        }
        if let Some(vis) = cfg.ui_visibility {
            ui_meta.insert("visibility".to_string(), json!(vis));
        }
        let mut meta = json!({
            "ui": Value::Object(ui_meta)
        });
        if cfg.ui_entrypoints && cfg.ui_uri.is_some() {
            meta["com.google.antigravity/ui"] = json!({
                "entrypoints": [
                    { "type": "aux_pane", "title": "AppSec Cockpit" },
                    { "type": "global", "title": "AppSec Cockpit" }
                ]
            });
        }
        obj["_meta"] = meta;
    }

    obj
}

pub fn canonical_tool_name(name: &str) -> &str {
    match name {
        "appsec_owasp_crosswalk" => "appsec_crosswalk",
        other => other,
    }
}

/// Exact 14 model-visible `appsec_*` MCP tools plus 4 app-only UI helpers advertised via `tools/list`.
/// Annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`) reflect target-repository
/// mutability and remote scanning/network intent; external state writes and one-time `infra-engine`
/// provisioning remain strictly isolated outside target repositories.
pub fn tools_list() -> Vec<Value> {
    vec![
        tool_spec(ToolMetaCfg {
            name: "appsec_status",
            title: "AppSec Cockpit Status",
            description: "Report appsec-cockpit version, resolved infra-engine binary, external state directory, and optional portfolio posture summary for a project.",
            properties: json!({
                "project": {"type": "string", "description": "Target project directory path (optional)."},
                "state_dir": {"type": "string", "description": "Optional external AppSec state directory outside project."}
            }),
            required: vec![],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_scan",
            title: "AppSec Headless Scan",
            description: "Run deterministic headless code-graph, taint sink, secret, SBOM, and optional preset scans without writing inside the target repository.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "base": {"type": "string", "description": "Git base ref/commit for differential scan."},
                "target": {"type": "string", "description": "Git target ref/commit (default: current workspace)."},
                "baseline": {"type": "string", "description": "Baseline SARIF 2.1.0 or scan JSON file path."},
                "new_only": {"type": "boolean", "description": "Retain only net-new and regressed findings relative to baseline."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional external scanner presets."},
                "vex": {"type": "string", "description": "CycloneDX VEX / OpenVEX document path."},
                "ignore_vex_not_affected": {"type": "boolean", "description": "Exclude VEX not_affected findings."},
                "publish": {"type": "boolean", "description": "Publish results to configured external integrations."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS taxonomy version."},
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."},
                "out": {"type": "string", "description": "Optional external output report file path outside project."},
                "summary_only": {"type": "boolean", "description": "Return counts and summary metadata without full findings list."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter findings to severity >= threshold."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum findings to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into findings."}
            }),
            required: vec!["project"],
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_domain_audit",
            title: "AI/MCP & IaC/CI-CD Domain Audit",
            description: "Audit AI/MCP tool configurations, IaC, and CI/CD pipelines for security misconfigurations.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "mode": {"type": "string", "enum": ["ai_mcp", "iac_cicd", "all"], "description": "Audit scope (default: all)."},
                "summary_only": {"type": "boolean", "description": "Return summary metadata without full check rows."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter checks to severity >= threshold when severity is present."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum check rows to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into check rows."}
            }),
            required: vec!["project"],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_redteam",
            title: "MCP Adversarial Red-Team",
            description: "Run sandboxed adversarial MCP/agent red-team probes against discovered server definitions.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "probe_live": {"type": "boolean", "description": "Execute isolated JSON-RPC stdio probes against allowlisted servers (requires non-empty `stdio_allowlist`; cannot be combined with `no_sandbox: true`)."},
                "no_sandbox": {"type": "boolean", "description": "Force static_fallback mode without OS sandbox probes (cannot be combined with `probe_live: true` or `stdio_allowlist`)."},
                "stdio_allowlist": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted MCP server names for live stdio probing (required and non-empty when `probe_live: true`; forbidden when `probe_live` is false or `no_sandbox` is true; entries must not contain `*` or `,`)."},
                "families": {"type": "array", "items": {"type": "string"}, "description": "Optional red-team probe families (entries must not contain `,`)."},
                "target_servers": {"type": "array", "items": {"type": "string"}, "description": "Optional target MCP server names (entries must not contain `,`)."},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Sandbox timeout in seconds (1-30)."},
                "summary_only": {"type": "boolean", "description": "Return summary metadata without full probe rows."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter probes to severity >= threshold when severity is present."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum probe rows to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into probe rows."}
            }),
            required: vec!["project"],
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_crosswalk",
            title: "OWASP ASVS & Compliance Crosswalk",
            description: "Export multi-framework compliance crosswalk mapping OWASP ASVS 4.0/5.0 controls to NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "asvs_version": {"type": "string", "enum": ["asvs_v4", "asvs_v5", "v4", "v5", "4", "5", "4.0", "5.0"], "description": "OWASP ASVS version (default: asvs_v4)."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "Canonical OWASP ASVS standard alias (asvs_v4 or asvs_v5)."},
                "framework": {"type": "string", "enum": ["nist_ssdf", "pci_dss_v4", "soc2", "iso_27001", "all"], "description": "Target compliance framework filter."},
                "format": {"type": "string", "enum": ["json", "md"], "description": "Output format (default: json)."},
                "summary_only": {"type": "boolean", "description": "Return summary readiness counts without full control rows."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Optional severity filter when control findings are embedded."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum control rows to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into control rows."}
            }),
            required: vec!["project"],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_sarif",
            title: "Export Redacted SARIF 2.1.0",
            description: "Export secret-masked, provenance-pinned SARIF 2.1.0 report without writing inside the target repository.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "base": {"type": "string", "description": "Git base ref/commit."},
                "target": {"type": "string", "description": "Git target ref/commit (default: current workspace)."},
                "baseline": {"type": "string", "description": "Baseline SARIF 2.1.0 or prior scan JSON path."},
                "new_only": {"type": "boolean", "description": "Suppress baseline matches and retain net-new/regressed findings."},
                "vex": {"type": "string", "description": "CycloneDX VEX / OpenVEX file path."},
                "ignore_vex_not_affected": {"type": "boolean", "description": "Exclude VEX not_affected findings from SARIF."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional scanner presets."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS taxonomy version."},
                "out": {"type": "string", "description": "Optional external output file path outside project."}
            }),
            required: vec!["project"],
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_verify_fix",
            title: "Verify Fix Closure",
            description: "Verify structural closure and regression status by persisted finding_id, OR by specifying both rule_id and file.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "finding_id": {"type": "string", "description": "Persisted finding ID (required unless both `rule_id` and `file` are provided)."},
                "rule_id": {"type": "string", "description": "Rule identifier or CWE tag to verify (must be paired with `file` when `finding_id` is omitted)."},
                "file": {"type": "string", "description": "Repository-relative file path to verify (must be paired with `rule_id` when `finding_id` is omitted)."},
                "target": {"type": "string", "description": "Verification target: work, pr:N, or commit:<sha>."},
                "commit": {"type": "string", "description": "Git commit SHA shorthand."},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600, "description": "Check timeout in seconds (1-600)."}
            }),
            required: vec!["project"],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_remediate",
            title: "Sandbox Remediation & DSSE Attestation",
            description: "Generate branchless unified-diff remediation proposal, run optional detached sandbox verification in state_dir, and emit signed DSSE closure attestation.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "finding_id": {"type": "string", "description": "Persisted finding ID, digest, or canonical key."},
                "verify": {"type": "boolean", "description": "Run detached sandbox verification against temporary copy in state_dir."},
                "dsse": {"type": "boolean", "description": "Include signed DSSE/in-toto closure attestation (runs sandbox verification)."},
                "out": {"type": "string", "description": "Optional external output file path outside project."}
            }),
            required: vec!["project", "finding_id"],
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_gate",
            title: "AppSec PR Security Gate",
            description: "Run combined AppSec policy gate (scan + domain-audit + OWASP/posture + KEV/EPSS/SLA/license checks), preserving exit code 2 in structured JSON when blocked.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "base": {"type": "string", "description": "Git base ref/commit."},
                "target": {"type": "string", "description": "Git target ref/commit."},
                "baseline": {"type": "string", "description": "Baseline SARIF/JSON path."},
                "new_only": {"type": "boolean", "description": "Retain only net-new/regressed findings against baseline."},
                "vex": {"type": "string", "description": "CycloneDX VEX / OpenVEX file path."},
                "ignore_vex_not_affected": {"type": "boolean", "description": "Exclude VEX not_affected findings."},
                "fail_on_kev": {"type": "boolean", "description": "Fail gate when open finding maps to CISA KEV."},
                "fail_on_epss": {"type": "number", "minimum": 0.0, "maximum": 1.0, "description": "Fail gate when reachable/present finding has EPSS >= threshold (0.0-1.0)."},
                "deny_license": {"type": "array", "items": {"type": "string"}, "description": "Denied SPDX license expressions."},
                "fail_on_sla_breach": {"type": "boolean", "description": "Fail gate when any open finding breached its SLA."},
                "fail_on": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Fail when open findings meet/exceed severity."},
                "max_open": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Fail when open findings exceed count."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional scanner presets."},
                "publish": {"type": "boolean", "description": "Publish gate summary/notifications to configured integrations."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS standard version."},
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."},
                "out": {"type": "string", "description": "Optional external output report file path outside project."},
                "summary_only": {"type": "boolean", "description": "Return gate verdict and counts without full findings list."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter findings to severity >= threshold."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum findings to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into findings."}
            }),
            required: vec!["project"],
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: true,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_portfolio",
            title: "Multi-Repo Portfolio Rollup",
            description: "Aggregate multi-repo AppSec posture, cross-repo SBOM/CVE/license rollup, compliance readiness, and optional DSSE sign-off.",
            properties: json!({
                "projects": {"type": "array", "items": {"type": "string"}, "description": "List of target project paths to aggregate."},
                "project": {"type": "string", "description": "Optional single project path alias."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside all target repos."},
                "cve": {"type": "string", "description": "Filter by CVE/OSV identifier."},
                "deny_license": {"type": "array", "items": {"type": "string"}, "description": "Denied SPDX license expressions."},
                "package": {"type": "string", "description": "Filter by package name/PURL."},
                "search": {"type": "string", "description": "Substring search across projects/findings/SBOM."},
                "sort": {"type": "string", "enum": ["risk_desc", "open_desc", "asvs_asc", "name_asc", "sla_desc", "kev_desc"], "description": "Sort key."},
                "dsse": {"type": "boolean", "description": "Include signed DSSE/in-toto portfolio attestation."},
                "scan": {"type": "boolean", "description": "Force headless scan of passed projects before rollup."},
                "format": {"type": "string", "enum": ["json", "md", "dsse", "intoto"], "description": "Output format."},
                "out": {"type": "string", "description": "Optional external output file path outside all target repositories."},
                "summary_only": {"type": "boolean", "description": "Return aggregate summary without per-project rows."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Optional minimum severity filter when findings are embedded."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum projects to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset into projects."}
            }),
            required: vec![],
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: true,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_sync_threat_intel",
            title: "Sync KEV/EPSS/OSV Threat Intel",
            description: "Synchronize CISA KEV, FIRST EPSS, and OSV threat intelligence feeds into external AppSec state.",
            properties: json!({
                "state_dir": {"type": "string", "description": "Optional external state directory."},
                "project": {"type": "string", "description": "Optional target project path for per-project state."},
                "preset": {"type": "string", "enum": ["canonical", "offline"], "description": "Feed preset (canonical or offline)."},
                "feeds": {"type": "array", "items": {"type": "string", "enum": ["cisa_kev", "first_epss", "osv_dev", "kev", "epss", "osv"]}, "description": "Feed list (cisa_kev, first_epss, osv_dev)."},
                "feed": {"type": "string", "enum": ["cisa_kev", "first_epss", "osv_dev", "kev", "epss", "osv"], "description": "Single feed kind (cisa_kev, first_epss, osv_dev, kev, epss, or osv)."},
                "url": {"type": "string", "description": "Explicit HTTPS feed URL."},
                "bundle": {"type": "string", "description": "Optional offline JSON/CSV bundle file path."},
                "dry_run": {"type": "boolean", "description": "Validate/preview feeds without persisting changes."}
            }),
            required: vec![],
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: true,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_ci_init",
            title: "Generate CI Security Gate Workflow",
            description: "Generate GitHub Actions or GitLab CI workflow template for AppSec PR gating with external custody enforcement.",
            properties: json!({
                "platform": {"type": "string", "enum": ["github", "gitlab"], "description": "Target CI platform (github or gitlab)."},
                "project": {"type": "string", "description": "Optional target project root (enforces external-only `out` custody)."},
                "out": {"type": "string", "description": "Optional external output YAML file path outside target project."},
                "dry_run": {"type": "boolean", "description": "Preview generated workflow template without writing a file."},
                "fail_on": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Optional Gate severity threshold to embed in generated CI workflow (default: high)."},
                "fail_on_kev": {"type": "boolean", "description": "Optional CISA KEV failure flag for generated CI Gate command (default: true)."},
                "fail_on_sla_breach": {"type": "boolean", "description": "Optional SLA breach failure flag for generated CI Gate command (default: true)."},
                "fail_on_epss": {"type": "number", "minimum": 0.0, "maximum": 1.0, "description": "Optional EPSS threshold (0.0-1.0) for generated CI Gate command."},
                "deny_license": {"type": "array", "items": {"type": "string"}, "description": "Optional denied SPDX license expressions for generated CI Gate command."},
                "max_open": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Optional maximum open findings count for generated CI Gate command."}
            }),
            required: vec!["platform"],
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_ensure_engine",
            title: "Verify or Provision infra-engine",
            description: "Verify or auto-provision the SHA-256 verified infra-engine Release binary.",
            properties: json!({
                "check_only": {"type": "boolean", "description": "Check local availability without downloading Release archive (default: false)."}
            }),
            required: vec![],
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: true,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: "appsec_threat_model",
            title: "Threat Model & Attack Surface Summary",
            description: "Inspect repository attack_surface_summary, domain-audit AI/MCP/IaC trust surfaces, STRIDE distribution, and read-only threat-model artifacts without modifying the target repository.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "scope": {"type": "string", "description": "Optional scope or component filter token."},
                "refresh": {"type": "boolean", "description": "Re-run headless scan to refresh attack surface telemetry (default: false)."}
            }),
            required: vec!["project"],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: Some(UI_RESOURCE_URI),
            ui_entrypoints: false,
            ui_visibility: None,
        }),
        tool_spec(ToolMetaCfg {
            name: UI_PAGE_TOOL_NAME,
            title: "AppSec Cockpit UI Page",
            description: "App-only pagination, sorting, and filtering over cached AppSec scan, gate, secret receipt, crosswalk, portfolio, domain audit, and red-team payloads.",
            properties: json!({
                "project": {"type": "string", "description": "Optional target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory."},
                "kind": {"type": "string", "enum": ["findings", "secret_receipts", "portfolio", "crosswalk", "domain_audit", "redteam"], "description": "Cached dataset slice to query (default: findings)."},
                "search": {"type": "string", "description": "Case-insensitive substring filter."},
                "severity": {"type": "string", "enum": ["all", "critical", "high", "medium", "low", "info"], "description": "Minimum or exact severity filter."},
                "kev_only": {"type": "boolean", "description": "When true (with kind=findings), retain only CISA KEV findings."},
                "sla_breached": {"type": "boolean", "description": "When true (with kind=findings), retain only findings with breached SLA."},
                "reintroduced": {"type": "boolean", "description": "When true (with kind=findings), retain only reintroduced/regressed findings."},
                "vex_only": {"type": "boolean", "description": "When true (with kind=findings), retain only findings carrying a VEX state (such as not_affected or under_investigation)."},
                "exclude_vex": {"type": "boolean", "description": "When true (with kind=findings), exclude findings carrying a VEX state."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS standard version filter when kind=crosswalk."},
                "asvs_version": {"type": "string", "enum": ["asvs_v4", "asvs_v5", "v4", "v5", "4", "5", "4.0", "5.0"], "description": "OWASP ASVS version alias when kind=crosswalk."},
                "framework": {"type": "string", "enum": ["nist_ssdf", "pci_dss_v4", "soc2", "iso_27001", "all"], "description": "Compliance framework filter when kind=crosswalk."},
                "status": {"type": "string", "enum": ["all", "satisfied", "partial", "gap", "not_tested", "fail", "warn", "pass", "info", "vulnerable", "blocked"], "description": "Control/check status filter when kind=crosswalk, domain_audit, or redteam."},
                "sort": {"type": "string", "enum": ["default", "none", "severity", "rule", "file", "risk", "location", "key", "git", "open", "asvs", "name", "sla", "kev", "severity_desc", "severity_asc", "risk_desc", "risk_asc", "rule_asc", "rule_desc", "file_asc", "file_desc", "location_asc", "location_desc", "key_asc", "key_desc", "git_asc", "git_desc", "open_asc", "open_desc", "asvs_asc", "asvs_desc", "name_asc", "name_desc", "sla_asc", "sla_desc", "kev_asc", "kev_desc"], "description": "Optional sort field (optionally suffixed with _asc or _desc) applied before slicing."},
                "sort_dir": {"type": "string", "enum": ["asc", "desc"], "description": "Optional sort direction when `sort` omits `_asc`/`_desc`."},
                "offset": {"type": "integer", "minimum": 0, "maximum": 2147483647, "description": "Zero-based pagination offset (default: 0)."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Page size (default: 50, max: 200)."}
            }),
            required: vec![],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: Some(&["app"]),
        }),
        tool_spec(ToolMetaCfg {
            name: UI_STATE_GET_TOOL_NAME,
            title: "AppSec Cockpit UI State Get",
            description: "App-only loader for bounded Cockpit UI preferences, saved triage presets, and gate policy in external state_dir.",
            properties: json!({
                "project": {"type": "string", "description": "Optional target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."}
            }),
            required: vec![],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: Some(&["app"]),
        }),
        tool_spec(ToolMetaCfg {
            name: UI_STATE_SET_TOOL_NAME,
            title: "AppSec Cockpit UI State Set",
            description: "App-only saver for bounded Cockpit UI preferences, saved triage presets, and gate policy (max 64 KiB) in external state_dir.",
            properties: json!({
                "project": {"type": "string", "description": "Optional target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "savedPresets": {
                    "type": "array",
                    "maxItems": 64,
                    "description": "Saved triage filter presets.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "minLength": 1, "maxLength": 256},
                            "name": {"type": "string", "minLength": 1, "maxLength": 256},
                            "builtin": {"type": "boolean"},
                            "projectScoped": {"type": "boolean"},
                            "project": {"type": "string", "maxLength": 4096},
                            "severity": {"type": "string", "maxLength": 64},
                            "triage": {"type": "string", "maxLength": 64},
                            "triageFlags": {
                                "type": "object",
                                "properties": {
                                    "kev": {"type": "boolean"},
                                    "sla_breached": {"type": "boolean"},
                                    "regressed": {"type": "boolean"},
                                    "vex": {"type": "string", "maxLength": 64}
                                },
                                "additionalProperties": true
                            },
                            "search": {"type": "string", "maxLength": 4096}
                        },
                        "required": ["id", "name"],
                        "additionalProperties": true
                    }
                },
                "gatePolicy": {
                    "type": "object",
                    "description": "Saved Gate Policy builder configuration.",
                    "properties": {
                        "fail_on": {"type": "string", "enum": ["", "critical", "high", "medium", "low"]},
                        "fail_on_kev": {"type": "boolean"},
                        "fail_on_epss": {
                            "anyOf": [
                                {"type": "number", "minimum": 0.0, "maximum": 1.0},
                                {"type": "string", "maxLength": 64}
                            ],
                            "description": "Optional EPSS threshold string or number."
                        },
                        "fail_on_sla_breach": {"type": "boolean"},
                        "deny_license": {
                            "anyOf": [
                                {"type": "string", "maxLength": 1024},
                                {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 256}, "maxItems": 64}
                            ],
                            "description": "Denied SPDX license string or array."
                        },
                        "max_open": {
                            "anyOf": [
                                {"type": "integer", "minimum": 0, "maximum": 2147483647},
                                {"type": "string", "maxLength": 32}
                            ],
                            "description": "Optional maximum open findings string or integer."
                        },
                        "baseline": {"type": "string", "maxLength": 4096},
                        "new_only": {"type": "boolean"},
                        "base": {"type": "string", "maxLength": 256},
                        "target": {"type": "string", "maxLength": 256},
                        "vex": {"type": "string", "maxLength": 4096},
                        "ignore_vex_not_affected": {"type": "boolean"}
                    },
                    "additionalProperties": false
                },
                "uiPrefs": {
                    "type": "object",
                    "description": "Saved UI preferences (view options, drawer width, etc.).",
                    "properties": {
                        "drawerWidth": {"type": "integer", "minimum": 200, "maximum": 1600},
                        "diffMode": {"type": "string", "enum": ["unified", "split"]},
                        "wrapLines": {"type": "boolean"}
                    },
                    "additionalProperties": true
                }
            }),
            required: vec![],
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: Some(&["app"]),
        }),
        tool_spec(ToolMetaCfg {
            name: UI_HISTORY_TOOL_NAME,
            title: "AppSec Cockpit UI History & Artifacts",
            description: "App-only discovery of recent external baselines, VEX documents, Git refs, and posture_snapshots telemetry for trend sparklines and pickers.",
            properties: json!({
                "project": {"type": "string", "description": "Optional target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum history snapshots and artifact paths per list (default: 20)."}
            }),
            required: vec![],
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
            ui_uri: None,
            ui_entrypoints: false,
            ui_visibility: Some(&["app"]),
        }),
    ]
}

fn json_int_bound(v: &Value) -> Option<i128> {
    v.as_i64()
        .map(i128::from)
        .or_else(|| v.as_u64().map(i128::from))
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control() && c != '\t')
}

fn validate_no_control_chars(key: &str, val: &Value) -> Result<(), String> {
    match val {
        Value::String(s) => {
            if has_control_chars(s) {
                return Err(format!(
                    "Argument `{key}` contains invalid control characters."
                ));
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                validate_no_control_chars(&format!("{key}[{idx}]"), item)?;
            }
        }
        Value::Object(map) => {
            for (sub_k, sub_v) in map {
                if has_control_chars(sub_k) {
                    return Err(format!(
                        "Property name `{key}.{sub_k}` contains invalid control characters."
                    ));
                }
                validate_no_control_chars(&format!("{key}.{sub_k}"), sub_v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_value_against_prop(key: &str, val: &Value, prop: &Value) -> Result<(), String> {
    if val.is_null() {
        return Err(format!("Argument `{key}` must not be null."));
    }
    if let Some(variants) = prop.get("anyOf").and_then(Value::as_array) {
        if !variants
            .iter()
            .any(|sub| validate_value_against_prop(key, val, sub).is_ok())
        {
            return Err(format!(
                "Argument `{key}` does not match any allowed schema variant."
            ));
        }
    } else if let Some(variants) = prop.get("oneOf").and_then(Value::as_array) {
        let matches = variants
            .iter()
            .filter(|sub| validate_value_against_prop(key, val, sub).is_ok())
            .count();
        if matches != 1 {
            return Err(format!(
                "Argument `{key}` must match exactly one allowed schema variant."
            ));
        }
    }
    let expected_type = prop.get("type").and_then(Value::as_str);
    match expected_type {
        Some("string") => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("Argument `{key}` must be a string."))?;
            let min_len = prop.get("minLength").and_then(Value::as_u64).unwrap_or(0);
            let allows_empty_enum = prop
                .get("enum")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("")));
            if (min_len > 0 || (prop.get("enum").is_some() && !allows_empty_enum))
                && s.trim().is_empty()
            {
                return Err(format!("Argument `{key}` must be a non-empty string."));
            }
            if min_len > 1 && s.chars().count() < min_len as usize {
                return Err(format!(
                    "Argument `{key}` must be at least {min_len} characters."
                ));
            }
            if let Some(max_len) = prop.get("maxLength").and_then(Value::as_u64)
                && s.chars().count() > max_len as usize
            {
                return Err(format!(
                    "Argument `{key}` must be at most {max_len} characters."
                ));
            }
            if has_control_chars(s) {
                return Err(format!(
                    "Argument `{key}` contains invalid control characters."
                ));
            }
        }
        Some("boolean") => {
            if !val.is_boolean() {
                return Err(format!("Argument `{key}` must be a boolean."));
            }
        }
        Some("integer") => {
            let int_val = json_int_bound(val)
                .filter(|_| !val.is_f64())
                .ok_or_else(|| format!("Argument `{key}` must be an integer."))?;
            if let Some(min) = prop.get("minimum").and_then(json_int_bound)
                && int_val < min
            {
                return Err(format!("Argument `{key}` must be >= {min}."));
            }
            if let Some(max) = prop.get("maximum").and_then(json_int_bound)
                && int_val > max
            {
                return Err(format!("Argument `{key}` must be <= {max}."));
            }
        }
        Some("number") => {
            let num = val
                .as_f64()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("Argument `{key}` must be a finite number."))?;
            if let Some(min) = prop.get("minimum").and_then(Value::as_f64)
                && num < min
            {
                return Err(format!("Argument `{key}` must be >= {min}."));
            }
            if let Some(max) = prop.get("maximum").and_then(Value::as_f64)
                && num > max
            {
                return Err(format!("Argument `{key}` must be <= {max}."));
            }
        }
        Some("array") => {
            let arr = val
                .as_array()
                .ok_or_else(|| format!("Argument `{key}` must be an array."))?;
            if let Some(min_items) = prop.get("minItems").and_then(Value::as_u64)
                && (arr.len() as u64) < min_items
            {
                return Err(format!(
                    "Argument `{key}` must contain at least {min_items} item(s)."
                ));
            }
            if let Some(max_items) = prop.get("maxItems").and_then(Value::as_u64)
                && (arr.len() as u64) > max_items
            {
                return Err(format!(
                    "Argument `{key}` must contain at most {max_items} item(s)."
                ));
            }
            if let Some(items_schema) = prop.get("items") {
                for (idx, item) in arr.iter().enumerate() {
                    let item_key = format!("{key}[{idx}]");
                    validate_value_against_prop(&item_key, item, items_schema)?;
                }
            } else {
                validate_no_control_chars(key, val)?;
            }
        }
        Some("object") => {
            let map = val
                .as_object()
                .ok_or_else(|| format!("Argument `{key}` must be a JSON object."))?;
            let sub_props = prop.get("properties").and_then(Value::as_object);
            let extra_schema = prop.get("additionalProperties");
            let disallow_extra = extra_schema.and_then(Value::as_bool) == Some(false);
            for (sub_k, sub_v) in map {
                if has_control_chars(sub_k) {
                    return Err(format!(
                        "Property name `{key}.{sub_k}` contains invalid control characters."
                    ));
                }
                let sub_key = format!("{key}.{sub_k}");
                if let Some(sub_schema) = sub_props.and_then(|p| p.get(sub_k)) {
                    validate_value_against_prop(&sub_key, sub_v, sub_schema)?;
                } else if disallow_extra {
                    return Err(format!("Unknown property `{key}.{sub_k}`."));
                } else if let Some(add_schema) = extra_schema.filter(|s| s.is_object()) {
                    validate_value_against_prop(&sub_key, sub_v, add_schema)?;
                } else {
                    validate_no_control_chars(&sub_key, sub_v)?;
                }
            }
            if let Some(req) = prop.get("required").and_then(Value::as_array) {
                for item in req {
                    if let Some(req_key) = item.as_str() {
                        match map.get(req_key) {
                            None => {
                                return Err(format!(
                                    "Missing required property `{key}.{req_key}`."
                                ));
                            }
                            Some(v) if v.is_null() => {
                                return Err(format!(
                                    "Required property `{key}.{req_key}` must not be null."
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        _ => {
            validate_no_control_chars(key, val)?;
        }
    }

    if let Some(allowed) = prop.get("enum").and_then(Value::as_array)
        && !allowed.contains(val)
    {
        let opts: Vec<String> = allowed
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        return Err(format!(
            "Invalid value for `{key}` (expected one of: {}).",
            opts.join(", ")
        ));
    }
    Ok(())
}

/// Strict schema-driven validation covering types, enums, min/max bounds, non-null, and unknown keys.
pub fn validate_args(spec: &Value, input: &Value) -> Result<(), String> {
    let obj = input
        .as_object()
        .ok_or_else(|| "Tool arguments must be a JSON object.".to_string())?;
    let props = spec["inputSchema"]["properties"]
        .as_object()
        .ok_or_else(|| "Invalid internal tool schema.".to_string())?;

    for (key, val) in obj {
        let Some(prop_schema) = props.get(key) else {
            return Err(format!("Unknown tool argument `{key}`."));
        };
        validate_value_against_prop(key, val, prop_schema)?;
    }

    if let Some(req) = spec["inputSchema"]["required"].as_array() {
        for item in req {
            if let Some(key) = item.as_str() {
                match obj.get(key) {
                    None => return Err(format!("Missing required argument `{key}`.")),
                    Some(v) if v.is_null() => {
                        return Err(format!("Required argument `{key}` must not be null."));
                    }
                    _ => {}
                }
            }
        }
    }

    match spec["name"].as_str() {
        Some("appsec_redteam") => {
            let probe_live = obj.get("probe_live").and_then(Value::as_bool) == Some(true);
            let no_sandbox = obj.get("no_sandbox").and_then(Value::as_bool) == Some(true);
            if probe_live && no_sandbox {
                return Err(
                    "Cannot combine `probe_live: true` with `no_sandbox: true`.".to_string()
                );
            }
            if let Some(allow_val) = obj.get("stdio_allowlist") {
                if !probe_live || no_sandbox {
                    return Err(
                        "Argument `stdio_allowlist` requires `probe_live: true` and cannot be used when `probe_live` is false or `no_sandbox` is true."
                            .to_string(),
                    );
                }
                let arr = allow_val
                    .as_array()
                    .ok_or_else(|| "Argument `stdio_allowlist` must be an array.".to_string())?;
                if arr.is_empty() {
                    return Err(
                        "Argument `stdio_allowlist` must be non-empty when `probe_live: true`."
                            .to_string(),
                    );
                }
                for item in arr {
                    let s = item.as_str().map(str::trim).unwrap_or("");
                    if s.is_empty() || s.contains('*') || s.contains(',') {
                        return Err(
                            "Argument `stdio_allowlist` entries must be explicit server names without `*` or `,`."
                                .to_string(),
                        );
                    }
                    reject_flag_injection("stdio_allowlist", s)?;
                }
            } else if probe_live {
                return Err(
                    "Argument `stdio_allowlist` is required when `probe_live: true`.".to_string(),
                );
            }
            for list_key in ["families", "target_servers"] {
                if let Some(arr) = obj.get(list_key).and_then(Value::as_array) {
                    for item in arr {
                        let s = item.as_str().map(str::trim).unwrap_or("");
                        if s.is_empty() || s.contains(',') {
                            return Err(format!(
                                "Argument `{list_key}` entries must be non-empty values without `,`."
                            ));
                        }
                        reject_flag_injection(list_key, s)?;
                    }
                }
            }
        }
        Some("appsec_verify_fix") => {
            let has_fid = obj
                .get("finding_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_rule = obj
                .get("rule_id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            let has_file = obj
                .get("file")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if has_rule != has_file {
                return Err("Both `rule_id` and `file` are required together.".to_string());
            }
            if !has_fid && !(has_rule && has_file) {
                return Err(
                    "Provide `rule_id` and `file`, or `finding_id` to look them up.".to_string(),
                );
            }
        }
        _ => {}
    }
    Ok(())
}

/// Reject leading `-` on identifier/ref/filter string values to prevent CLI flag injection.
pub fn reject_flag_injection(key: &str, val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(format!("Argument `{key}` cannot be empty."));
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(format!(
            "Argument `{key}` contains invalid control characters."
        ));
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "Invalid value for `{key}`: must not start with `-` (flag injection blocked)."
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_has_exact_tools_with_accurate_annotations_and_ui_meta() {
        let list = tools_list();
        assert_eq!(list.len(), 18);
        let find = |n: &str| list.iter().find(|t| t["name"] == n).unwrap().clone();

        assert_eq!(find("appsec_redteam")["annotations"]["readOnlyHint"], false);
        assert_eq!(find("appsec_redteam")["annotations"]["openWorldHint"], true);
        assert_eq!(find("appsec_scan")["annotations"]["readOnlyHint"], false);
        assert_eq!(find("appsec_scan")["annotations"]["idempotentHint"], false);
        assert_eq!(find("appsec_scan")["annotations"]["openWorldHint"], true);
        assert_eq!(find("appsec_gate")["annotations"]["readOnlyHint"], false);
        assert_eq!(find("appsec_gate")["annotations"]["idempotentHint"], false);
        assert_eq!(find("appsec_gate")["annotations"]["openWorldHint"], true);
        assert_eq!(
            find("appsec_portfolio")["annotations"]["readOnlyHint"],
            false
        );
        assert_eq!(
            find("appsec_portfolio")["annotations"]["idempotentHint"],
            false
        );
        assert_eq!(
            find("appsec_portfolio")["annotations"]["openWorldHint"],
            false
        );
        assert_eq!(find("appsec_sarif")["annotations"]["readOnlyHint"], false);
        assert_eq!(
            find("appsec_sarif")["annotations"]["destructiveHint"],
            false
        );
        assert_eq!(
            find("appsec_verify_fix")["annotations"]["readOnlyHint"],
            true
        );
        assert_eq!(
            find("appsec_remediate")["annotations"]["destructiveHint"],
            false
        );
        assert_eq!(
            find("appsec_ci_init")["annotations"]["destructiveHint"],
            true
        );
        assert_eq!(
            find("appsec_threat_model")["annotations"]["readOnlyHint"],
            true
        );

        for ui_tool in [
            "appsec_status",
            "appsec_scan",
            "appsec_domain_audit",
            "appsec_redteam",
            "appsec_crosswalk",
            "appsec_verify_fix",
            "appsec_remediate",
            "appsec_gate",
            "appsec_portfolio",
            "appsec_threat_model",
        ] {
            assert_eq!(find(ui_tool)["_meta"]["ui"]["resourceUri"], UI_RESOURCE_URI);
        }
        assert!(
            find("appsec_portfolio")["_meta"]["com.google.antigravity/ui"]["entrypoints"]
                .as_array()
                .is_some()
        );
        for app_tool in [
            UI_PAGE_TOOL_NAME,
            UI_STATE_GET_TOOL_NAME,
            UI_STATE_SET_TOOL_NAME,
            UI_HISTORY_TOOL_NAME,
        ] {
            assert_eq!(find(app_tool)["_meta"]["ui"]["visibility"], json!(["app"]));
            assert!(find(app_tool)["_meta"]["ui"].get("resourceUri").is_none());
        }
    }

    #[test]
    fn schema_validation_rejects_null_wrong_type_enum_and_bounds() {
        let list = tools_list();
        let scan = list.iter().find(|t| t["name"] == "appsec_scan").unwrap();
        let gate = list.iter().find(|t| t["name"] == "appsec_gate").unwrap();
        let rt = list.iter().find(|t| t["name"] == "appsec_redteam").unwrap();
        let ui_page = list
            .iter()
            .find(|t| t["name"] == UI_PAGE_TOOL_NAME)
            .unwrap();

        assert!(validate_args(scan, &json!({"project": null})).is_err());
        assert!(validate_args(scan, &json!({"project": "/tmp", "new_only": "true"})).is_err());
        assert!(validate_args(scan, &json!({"project": "/tmp", "standard": "asvs_v99"})).is_err());
        assert!(validate_args(scan, &json!({"project": "/tmp", "limit": 0})).is_err());
        assert!(validate_args(scan, &json!({"project": "/tmp", "min_severity": "high", "limit": 50, "offset": 0, "summary_only": false})).is_ok());
        assert!(validate_args(rt, &json!({"project": "/tmp", "timeout": 0})).is_err());
        assert!(validate_args(rt, &json!({"project": "/tmp", "timeout": 999})).is_err());
        assert!(validate_args(gate, &json!({"project": "/tmp", "fail_on_epss": 1.5})).is_err());
        assert!(validate_args(gate, &json!({"project": "/tmp", "fail_on_epss": 0.7})).is_ok());
        assert!(
            validate_args(
                ui_page,
                &json!({"kind": "findings", "severity": "high", "search": "", "offset": 0, "limit": 50})
            )
            .is_ok()
        );
        assert!(validate_args(scan, &json!({"project": ""})).is_err());
        assert_eq!(
            scan["inputSchema"]["properties"]["project"]["minLength"],
            json!(1)
        );
        assert!(
            ui_page["inputSchema"]["properties"]["search"]
                .get("minLength")
                .is_none()
        );
        let vf = list
            .iter()
            .find(|t| t["name"] == "appsec_verify_fix")
            .unwrap();
        assert!(vf["description"].as_str().unwrap().contains("finding_id"));
        assert!(vf["description"].as_str().unwrap().contains("rule_id"));
        assert!(validate_args(ui_page, &json!({"kind": "unknown"})).is_err());
        assert_eq!(ui_page["annotations"]["readOnlyHint"], true);
        assert_eq!(ui_page["inputSchema"]["additionalProperties"], false);
        assert!(
            validate_args(
                ui_page,
                &json!({
                    "kind": "findings",
                    "kev_only": true,
                    "sla_breached": false,
                    "reintroduced": true
                })
            )
            .is_ok()
        );
        assert!(validate_args(ui_page, &json!({"kev_only": "true"})).is_err());
        assert!(validate_args(ui_page, &json!({"sla_breached": 1})).is_err());
        assert!(validate_args(ui_page, &json!({"reintroduced": null})).is_err());
        assert!(
            validate_args(
                ui_page,
                &json!({
                    "kind": "crosswalk",
                    "standard": "asvs_v5",
                    "asvs_version": "5.0",
                    "framework": "nist_ssdf",
                    "status": "gap",
                    "search": ""
                })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                ui_page,
                &json!({"kind": "crosswalk", "standard": "asvs_v9"})
            )
            .is_err()
        );
        assert!(
            validate_args(ui_page, &json!({"kind": "crosswalk", "framework": "hipaa"})).is_err()
        );
        assert!(validate_args(ui_page, &json!({"unknown_filter": true})).is_err());

        // Wave 4: `vex_only` / `exclude_vex` on `appsec_ui_findings_page`.
        assert!(
            validate_args(
                ui_page,
                &json!({
                    "kind": "findings",
                    "vex_only": true,
                    "exclude_vex": false
                })
            )
            .is_ok()
        );
        assert!(validate_args(ui_page, &json!({"vex_only": "true"})).is_err());
        assert!(validate_args(ui_page, &json!({"exclude_vex": 1})).is_err());
        assert!(validate_args(ui_page, &json!({"vex_only": null})).is_err());

        // Wave 4 & 5: optional Gate policy flags on `appsec_ci_init`.
        let ci_init = list.iter().find(|t| t["name"] == "appsec_ci_init").unwrap();
        assert!(
            validate_args(
                ci_init,
                &json!({
                    "platform": "github",
                    "dry_run": true,
                    "fail_on": "critical",
                    "fail_on_kev": true,
                    "fail_on_sla_breach": false,
                    "fail_on_epss": 0.7,
                    "deny_license": ["GPL-3.0", "AGPL-3.0"],
                    "max_open": 5
                })
            )
            .is_ok()
        );
        assert!(
            validate_args(ci_init, &json!({ "platform": "gitlab", "fail_on": "info" })).is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "fail_on_kev": "yes" })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "fail_on_sla_breach": null })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "fail_on_epss": 1.5 })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "fail_on_epss": -0.1 })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "deny_license": [""] })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ci_init,
                &json!({ "platform": "github", "deny_license": "GPL-3.0" })
            )
            .is_err()
        );
        assert!(validate_args(ci_init, &json!({ "platform": "github", "max_open": -1 })).is_err());
        assert!(validate_args(ci_init, &json!({ "platform": "github", "max_open": 1.5 })).is_err());

        // Wave 6: DomainAudit / Redteam pagination args and ui_page audit kinds.
        let da = list
            .iter()
            .find(|t| t["name"] == "appsec_domain_audit")
            .unwrap();
        assert!(
            validate_args(
                da,
                &json!({ "project": "/tmp", "mode": "ai_mcp", "min_severity": "high", "limit": 25, "offset": 0, "summary_only": false })
            )
            .is_ok()
        );
        assert!(validate_args(da, &json!({ "project": "/tmp", "limit": 0 })).is_err());
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "families": ["prompt_injection"], "min_severity": "medium", "limit": 10, "offset": 5, "summary_only": true })
            )
            .is_ok()
        );
        assert!(validate_args(rt, &json!({ "project": "/tmp", "offset": -1 })).is_err());
        assert!(
            validate_args(
                ui_page,
                &json!({ "kind": "domain_audit", "status": "gap", "limit": 50 })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                ui_page,
                &json!({ "kind": "redteam", "severity": "high", "limit": 50 })
            )
            .is_ok()
        );

        // Wave 7: sort/sort_dir, CLI parity flags, appsec_threat_model, and UI state/history schemas.
        assert!(
            validate_args(
                ui_page,
                &json!({ "kind": "findings", "sort": "risk", "sort_dir": "desc" })
            )
            .is_ok()
        );
        assert!(validate_args(ui_page, &json!({ "sort": "bogus_col" })).is_err());
        assert!(validate_args(ui_page, &json!({ "sort_dir": "sideways" })).is_err());

        let port = list
            .iter()
            .find(|t| t["name"] == "appsec_portfolio")
            .unwrap();
        let sync = list
            .iter()
            .find(|t| t["name"] == "appsec_sync_threat_intel")
            .unwrap();
        let tm = list
            .iter()
            .find(|t| t["name"] == "appsec_threat_model")
            .unwrap();
        let ui_set = list
            .iter()
            .find(|t| t["name"] == UI_STATE_SET_TOOL_NAME)
            .unwrap();
        let ui_hist = list
            .iter()
            .find(|t| t["name"] == UI_HISTORY_TOOL_NAME)
            .unwrap();

        assert!(
            validate_args(
                scan,
                &json!({ "project": "/tmp", "publish": true, "out": "/tmp/out.json" })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                gate,
                &json!({ "project": "/tmp", "publish": true, "out": "/tmp/gate.json" })
            )
            .is_ok()
        );
        assert!(validate_args(rt, &json!({ "project": "/tmp", "no_sandbox": true })).is_ok());
        assert!(
            validate_args(
                port,
                &json!({ "format": "intoto", "out": "/tmp/port.json" })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                sync,
                &json!({ "feed": "kev", "url": "https://example.invalid/feed.json" })
            )
            .is_ok()
        );
        assert!(validate_args(sync, &json!({ "feed": "unknown_feed" })).is_err());
        assert!(
            validate_args(
                tm,
                &json!({ "project": "/tmp", "refresh": true, "scope": "api" })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                ui_set,
                &json!({ "savedPresets": [], "gatePolicy": {}, "uiPrefs": {} })
            )
            .is_ok()
        );
        assert!(validate_args(ui_set, &json!({ "gatePolicy": "not-an-object" })).is_err());
        assert!(validate_args(ui_hist, &json!({ "limit": 25 })).is_ok());
        assert!(validate_args(ui_hist, &json!({ "limit": 0 })).is_err());

        // Security hardening bounds: feeds enum, portfolio search minLength, offset/max_open max, nested UI state, cross-field rules.
        assert!(validate_args(sync, &json!({ "feeds": ["cisa_kev", "osv"] })).is_ok());
        assert!(validate_args(sync, &json!({ "feeds": ["bogus_feed"] })).is_err());
        assert!(validate_args(port, &json!({ "search": "" })).is_err());
        assert!(validate_args(port, &json!({ "search": "sql" })).is_ok());
        assert!(
            validate_args(
                scan,
                &json!({ "project": "/tmp", "offset": 2147483648_u64 })
            )
            .is_err()
        );
        assert!(
            validate_args(
                gate,
                &json!({ "project": "/tmp", "max_open": 2147483648_u64 })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ui_set,
                &json!({
                    "savedPresets": [{ "id": "p1", "name": "Crit" }],
                    "gatePolicy": { "fail_on": "high", "fail_on_kev": true, "fail_on_epss": "" },
                    "uiPrefs": { "drawerWidth": 420, "diffMode": "split", "wrapLines": true }
                })
            )
            .is_ok()
        );
        assert!(validate_args(ui_set, &json!({ "savedPresets": [{ "id": "p1" }] })).is_err());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on": "" } })).is_ok());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on": " " } })).is_err());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "unknown_key": 1 } })).is_err());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on": "info" } })).is_err());
        assert!(validate_args(ui_set, &json!({ "uiPrefs": { "diffMode": "bogus" } })).is_err());
        assert!(validate_args(rt, &json!({ "project": "/tmp", "probe_live": true })).is_err());
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "probe_live": true, "stdio_allowlist": ["*"] })
            )
            .is_err()
        );
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "probe_live": false, "stdio_allowlist": ["srv"] })
            )
            .is_err()
        );
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "probe_live": true, "stdio_allowlist": ["srv-1"] })
            )
            .is_ok()
        );
        let vf = list
            .iter()
            .find(|t| t["name"] == "appsec_verify_fix")
            .unwrap();
        assert!(validate_args(vf, &json!({ "project": "/tmp" })).is_err());
        assert!(validate_args(vf, &json!({ "project": "/tmp", "rule_id": "R1" })).is_err());
        assert!(validate_args(vf, &json!({ "project": "/tmp", "finding_id": "f1" })).is_ok());
    }

    #[test]
    fn schema_gate_policy_anyof_recursive_controls_sort_tokens_and_redteam_commas() {
        let list = tools_list();
        let ui_set = list
            .iter()
            .find(|t| t["name"] == UI_STATE_SET_TOOL_NAME)
            .unwrap();

        // `gatePolicy` anyOf: typed numbers/arrays AND bounded UI strings.
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on_epss": 0.5 } })).is_ok());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on_epss": "0.5" } })).is_ok());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on_epss": 1.5 } })).is_err());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "fail_on_epss": true } })).is_err());

        assert!(
            validate_args(
                ui_set,
                &json!({ "gatePolicy": { "deny_license": ["MIT", "GPL-3.0"] } })
            )
            .is_ok()
        );
        assert!(
            validate_args(
                ui_set,
                &json!({ "gatePolicy": { "deny_license": "MIT, GPL-3.0" } })
            )
            .is_ok()
        );
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "deny_license": 42 } })).is_err());

        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "max_open": 10 } })).is_ok());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "max_open": "10" } })).is_ok());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "max_open": -1 } })).is_err());
        assert!(validate_args(ui_set, &json!({ "gatePolicy": { "max_open": {} } })).is_err());

        // Recursive control-character checks across nested `additionalProperties: true` objects/arrays/keys.
        assert!(validate_args(ui_set, &json!({ "uiPrefs": { "bad\nkey": "ok" } })).is_err());
        assert!(
            validate_args(
                ui_set,
                &json!({ "uiPrefs": { "nested": { "msg": "bad\x07" } } })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ui_set,
                &json!({ "uiPrefs": { "arr": ["ok", "bad\u{0000}"] } })
            )
            .is_err()
        );
        assert!(
            validate_args(
                ui_set,
                &json!({ "savedPresets": [{ "id": "p1", "name": "Ok", "nested": { "k": "v\x1b" } }] })
            )
            .is_err()
        );

        // `appsec_ui_findings_page` accepts all 10 handler-supported `sort` tokens.
        let ui_page = list
            .iter()
            .find(|t| t["name"] == UI_PAGE_TOOL_NAME)
            .unwrap();
        for tok in [
            "open",
            "open_asc",
            "asvs",
            "asvs_desc",
            "name",
            "name_desc",
            "sla",
            "sla_asc",
            "kev",
            "kev_asc",
        ] {
            assert!(
                validate_args(ui_page, &json!({ "sort": tok })).is_ok(),
                "expected sort token `{tok}` to be accepted"
            );
        }
        assert!(validate_args(ui_page, &json!({ "sort": "bogus_sort" })).is_err());

        // `appsec_redteam` rejects commas in `families` and `target_servers` elements.
        let rt = list.iter().find(|t| t["name"] == "appsec_redteam").unwrap();
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "families": ["injection,ssrf"] })
            )
            .is_err()
        );
        assert!(
            validate_args(
                rt,
                &json!({ "project": "/tmp", "target_servers": ["srv1,srv2"] })
            )
            .is_err()
        );
        assert!(
            validate_args(
                rt,
                &json!({
                    "project": "/tmp",
                    "families": ["injection", "ssrf"],
                    "target_servers": ["srv1", "srv2"]
                })
            )
            .is_ok()
        );
    }
}
