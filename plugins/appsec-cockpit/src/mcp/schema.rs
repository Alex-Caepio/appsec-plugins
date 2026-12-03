//! MCP tool specifications (15 model-visible tools + 1 app-only UI paging helper), Antigravity UI entrypoints, and schema-driven validation.

use super::ui::UI_RESOURCE_URI;
use serde_json::{Map, Value, json};

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const DEFAULT_COCKPIT_PORT: u16 = 18766;
pub const UI_PAGE_TOOL_NAME: &str = "appsec_ui_findings_page";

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

fn apply_string_min_length(props: &mut Value) {
    let Some(map) = props.as_object_mut() else {
        return;
    };
    for (key, prop) in map.iter_mut() {
        if key == "search" {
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
    apply_string_min_length(&mut cfg.properties);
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

/// Exact 15 model-visible `appsec_*` MCP tools plus the `appsec_ui_findings_page` UI-only helper advertised via `tools/list`.
pub fn tools_list() -> Vec<Value> {
    vec![
        tool_spec(ToolMetaCfg {
            name: "appsec_status",
            title: "AppSec Cockpit Status",
            description: "Report appsec-cockpit version, resolved infra-engine binary, external state directory, Cockpit URL if running, and optional portfolio posture summary for a project.",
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
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS taxonomy version."},
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."},
                "summary_only": {"type": "boolean", "description": "Return counts and summary metadata without full findings list."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter findings to severity >= threshold."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum findings to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "description": "Zero-based pagination offset into findings."}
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
            name: "appsec_domain_audit",
            title: "AI/MCP & IaC/CI-CD Domain Audit",
            description: "Audit AI/MCP tool configurations, IaC, and CI/CD pipelines for security misconfigurations.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "mode": {"type": "string", "enum": ["ai_mcp", "iac_cicd", "all"], "description": "Audit scope (default: all)."}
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
                "probe_live": {"type": "boolean", "description": "Execute isolated JSON-RPC stdio probes against allowlisted servers."},
                "stdio_allowlist": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted MCP server names for live stdio probing."},
                "families": {"type": "array", "items": {"type": "string"}, "description": "Optional red-team probe families."},
                "target_servers": {"type": "array", "items": {"type": "string"}, "description": "Optional target MCP server names."},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Sandbox timeout in seconds (1-30)."}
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
                "offset": {"type": "integer", "minimum": 0, "description": "Zero-based pagination offset into control rows."}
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
                "max_open": {"type": "integer", "minimum": 0, "description": "Fail when open findings exceed count."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional scanner presets."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS standard version."},
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."},
                "summary_only": {"type": "boolean", "description": "Return gate verdict and counts without full findings list."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Filter findings to severity >= threshold."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum findings to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "description": "Zero-based pagination offset into findings."}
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
                "summary_only": {"type": "boolean", "description": "Return aggregate summary without per-project rows."},
                "min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"], "description": "Optional minimum severity filter when findings are embedded."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum projects to return (1-500)."},
                "offset": {"type": "integer", "minimum": 0, "description": "Zero-based pagination offset into projects."}
            }),
            required: vec![],
            read_only: true,
            destructive: false,
            idempotent: true,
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
                "feeds": {"type": "array", "items": {"type": "string"}, "description": "Feed list (cisa_kev, first_epss, osv_dev)."},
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
                "dry_run": {"type": "boolean", "description": "Preview generated workflow template without writing a file."}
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
            name: "appsec_cockpit_url",
            title: "Start or Check Cockpit Web UI",
            description: "Check or start the loopback AppSec Cockpit Web UI (`infra-engine serve serve`) with PID/log stored in external state_dir and return clickable URL.",
            properties: json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "port": {"type": "integer", "minimum": 0, "maximum": 65535, "description": "Loopback port (default 18766, or 0/auto free port)."},
                "start": {"type": "boolean", "description": "Start server if not running (default: true). Pass false to check status only."}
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
            name: "appsec_cockpit_stop",
            title: "Stop Cockpit Web UI",
            description: "Stop the loopback AppSec Cockpit Web UI process tracked in external state_dir and reap/clean PID state.",
            properties: json!({
                "project": {"type": "string", "description": "Target project root directory (optional if `state_dir` is provided)."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "force": {"type": "boolean", "description": "Force stop (SIGKILL) if graceful termination does not exit."}
            }),
            required: vec![],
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
            name: UI_PAGE_TOOL_NAME,
            title: "AppSec Cockpit UI Page",
            description: "App-only pagination and filtering over cached AppSec scan, gate, secret receipt, and portfolio payloads.",
            properties: json!({
                "project": {"type": "string", "description": "Optional target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory."},
                "kind": {"type": "string", "enum": ["findings", "secret_receipts", "portfolio"], "description": "Cached dataset slice to query (default: findings)."},
                "search": {"type": "string", "description": "Case-insensitive substring filter."},
                "severity": {"type": "string", "enum": ["all", "critical", "high", "medium", "low", "info"], "description": "Minimum or exact severity filter."},
                "offset": {"type": "integer", "minimum": 0, "description": "Zero-based pagination offset (default: 0)."},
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
    ]
}

fn validate_value_against_prop(key: &str, val: &Value, prop: &Value) -> Result<(), String> {
    if val.is_null() {
        return Err(format!("Argument `{key}` must not be null."));
    }
    let expected_type = prop.get("type").and_then(Value::as_str);
    match expected_type {
        Some("string") => {
            let s = val
                .as_str()
                .ok_or_else(|| format!("Argument `{key}` must be a string."))?;
            let min_len = prop.get("minLength").and_then(Value::as_u64).unwrap_or(0);
            if (min_len > 0 || prop.get("enum").is_some()) && s.trim().is_empty() {
                return Err(format!("Argument `{key}` must be a non-empty string."));
            }
            if s.contains('\0') || s.contains('\n') || s.contains('\r') {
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
            let int_val = val
                .as_i64()
                .map(i128::from)
                .or_else(|| val.as_u64().map(i128::from))
                .filter(|_| !val.is_f64())
                .ok_or_else(|| format!("Argument `{key}` must be an integer."))?;
            if let Some(min) = prop.get("minimum").and_then(Value::as_i64)
                && int_val < i128::from(min)
            {
                return Err(format!("Argument `{key}` must be >= {min}."));
            }
            if let Some(max) = prop.get("maximum").and_then(Value::as_i64)
                && int_val > i128::from(max)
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
            if let Some(items_schema) = prop.get("items") {
                for (idx, item) in arr.iter().enumerate() {
                    let item_key = format!("{key}[{idx}]");
                    validate_value_against_prop(&item_key, item, items_schema)?;
                }
            }
        }
        _ => {}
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
    fn tools_list_has_16_tools_with_accurate_annotations_and_ui_meta() {
        let list = tools_list();
        assert_eq!(list.len(), 16);
        let find = |n: &str| list.iter().find(|t| t["name"] == n).unwrap().clone();

        assert_eq!(find("appsec_redteam")["annotations"]["readOnlyHint"], false);
        assert_eq!(find("appsec_redteam")["annotations"]["openWorldHint"], true);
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
            find("appsec_cockpit_stop")["annotations"]["destructiveHint"],
            true
        );
        assert_eq!(
            find("appsec_cockpit_stop")["annotations"]["idempotentHint"],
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
        ] {
            assert_eq!(find(ui_tool)["_meta"]["ui"]["resourceUri"], UI_RESOURCE_URI);
        }
        assert!(
            find("appsec_portfolio")["_meta"]["com.google.antigravity/ui"]["entrypoints"]
                .as_array()
                .is_some()
        );
        assert_eq!(
            find(UI_PAGE_TOOL_NAME)["_meta"]["ui"]["visibility"],
            json!(["app"])
        );
        assert!(
            find(UI_PAGE_TOOL_NAME)["_meta"]["ui"]
                .get("resourceUri")
                .is_none()
        );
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
    }
}
