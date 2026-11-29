//! Native stdio JSON-RPC 2.0 MCP server exposing the 14 `appsec_*` tools.

use crate::engine::{
    self, INFRA_ENGINE_RELEASE_URL, INFRA_ENGINE_SHA256, ResolvedEngine, VERSION,
    canonical_or_missing,
};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
pub const DEFAULT_COCKPIT_PORT: u16 = 18766;
const MAX_RPC_LINE_BYTES: usize = 8 * 1024 * 1024;

fn tool_spec(
    name: &str,
    description: &str,
    properties: Value,
    required: Vec<&str>,
    read_only: bool,
    open_world: bool,
) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": false,
            "openWorldHint": open_world
        }
    })
}

/// Exact 14 MCP tools advertised via `tools/list`.
pub fn tools_list() -> Vec<Value> {
    vec![
        tool_spec(
            "appsec_status",
            "Report appsec-cockpit version, resolved infra-engine binary, external state directory, Cockpit URL if running, and optional portfolio posture summary for a project.",
            json!({
                "project": {"type": "string", "description": "Target project directory path (optional)."},
                "state_dir": {"type": "string", "description": "Optional external AppSec state directory outside project."}
            }),
            vec![],
            true,
            false,
        ),
        tool_spec(
            "appsec_scan",
            "Run deterministic headless code-graph, taint sink, secret, SBOM, and optional preset scans without writing inside the target repository.",
            json!({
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
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_domain_audit",
            "Audit AI/MCP tool configurations, IaC, and CI/CD pipelines for security misconfigurations.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "mode": {"type": "string", "enum": ["ai_mcp", "iac_cicd", "all"], "description": "Audit scope (default: all)."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_redteam",
            "Run sandboxed adversarial MCP/agent red-team probes against discovered server definitions.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "probe_live": {"type": "boolean", "description": "Execute isolated JSON-RPC stdio probes against allowlisted servers."},
                "stdio_allowlist": {"type": "array", "items": {"type": "string"}, "description": "Allowlisted MCP server names for live stdio probing."},
                "families": {"type": "array", "items": {"type": "string"}, "description": "Optional red-team probe families."},
                "target_servers": {"type": "array", "items": {"type": "string"}, "description": "Optional target MCP server names."},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 30, "description": "Sandbox timeout in seconds (1-30)."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_crosswalk",
            "Export multi-framework compliance crosswalk mapping OWASP ASVS 4.0/5.0 controls to NIST SSDF, PCI-DSS v4, SOC2, and ISO 27001.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "asvs_version": {"type": "string", "enum": ["asvs_v4", "asvs_v5", "4", "5", "4.0", "5.0"], "description": "OWASP ASVS version (default: asvs_v4)."},
                "framework": {"type": "string", "enum": ["nist_ssdf", "pci_dss_v4", "soc2", "iso_27001", "all"], "description": "Target compliance framework filter."},
                "format": {"type": "string", "enum": ["json", "md"], "description": "Output format (default: json)."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_sarif",
            "Export secret-masked, provenance-pinned SARIF 2.1.0 report without writing inside the target repository.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "base": {"type": "string", "description": "Git base ref/commit."},
                "baseline": {"type": "string", "description": "Baseline SARIF 2.1.0 or prior scan JSON path."},
                "new_only": {"type": "boolean", "description": "Suppress baseline matches and retain net-new/regressed findings."},
                "vex": {"type": "string", "description": "CycloneDX VEX / OpenVEX file path."},
                "ignore_vex_not_affected": {"type": "boolean", "description": "Exclude VEX not_affected findings from SARIF."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional scanner presets."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS taxonomy version."},
                "out": {"type": "string", "description": "Optional external output file path outside project."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_verify_fix",
            "Verify structural closure and regression status for a rule, file, or persisted finding.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "finding_id": {"type": "string", "description": "Optional persisted finding ID (auto-resolves rule_id/file if omitted)."},
                "rule_id": {"type": "string", "description": "Rule identifier or CWE tag to verify."},
                "file": {"type": "string", "description": "Repository-relative file path to verify."},
                "target": {"type": "string", "description": "Verification target: work, pr:N, or commit:<sha>."},
                "commit": {"type": "string", "description": "Git commit SHA shorthand."},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600, "description": "Check timeout in seconds (1-600)."}
            }),
            vec!["project"],
            false,
            false,
        ),
        tool_spec(
            "appsec_remediate",
            "Generate branchless unified-diff remediation proposal, run optional detached sandbox verification in state_dir, and emit signed DSSE closure attestation.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "finding_id": {"type": "string", "description": "Persisted finding ID, digest, or canonical key."},
                "verify": {"type": "boolean", "description": "Run detached sandbox verification against temporary copy in state_dir."},
                "dsse": {"type": "boolean", "description": "Include signed DSSE/in-toto closure attestation (runs sandbox verification)."},
                "out": {"type": "string", "description": "Optional external output file path outside project."}
            }),
            vec!["project", "finding_id"],
            false,
            false,
        ),
        tool_spec(
            "appsec_gate",
            "Run combined AppSec policy gate (scan + domain-audit + OWASP/posture + KEV/EPSS/SLA/license checks), preserving exit code 2 in structured JSON when blocked.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "base": {"type": "string", "description": "Git base ref/commit."},
                "target": {"type": "string", "description": "Git target ref/commit."},
                "baseline": {"type": "string", "description": "Baseline SARIF/JSON path."},
                "new_only": {"type": "boolean", "description": "Retain only net-new/regressed findings against baseline."},
                "vex": {"type": "string", "description": "CycloneDX VEX / OpenVEX file path."},
                "ignore_vex_not_affected": {"type": "boolean", "description": "Exclude VEX not_affected findings."},
                "fail_on_kev": {"type": "boolean", "description": "Fail gate when open finding maps to CISA KEV."},
                "fail_on_epss": {"type": "number", "description": "Fail gate when reachable/present finding has EPSS >= threshold (0.0-1.0)."},
                "deny_license": {"type": "array", "items": {"type": "string"}, "description": "Denied SPDX license expressions."},
                "fail_on_sla_breach": {"type": "boolean", "description": "Fail gate when any open finding breached its SLA."},
                "fail_on": {"type": "string", "enum": ["critical", "high", "medium", "low"], "description": "Fail when open findings meet/exceed severity."},
                "max_open": {"type": "integer", "minimum": 0, "description": "Fail when open findings exceed count."},
                "presets": {"type": "array", "items": {"type": "string"}, "description": "Optional scanner presets."},
                "standard": {"type": "string", "enum": ["asvs_v4", "asvs_v5"], "description": "OWASP ASVS standard version."},
                "format": {"type": "string", "enum": ["json", "sarif"], "description": "Output format (default: json)."}
            }),
            vec!["project"],
            true,
            false,
        ),
        tool_spec(
            "appsec_portfolio",
            "Aggregate multi-repo AppSec posture, cross-repo SBOM/CVE/license rollup, compliance readiness, and optional DSSE sign-off.",
            json!({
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
                "format": {"type": "string", "enum": ["json", "md", "dsse", "intoto"], "description": "Output format."}
            }),
            vec![],
            true,
            false,
        ),
        tool_spec(
            "appsec_sync_threat_intel",
            "Synchronize CISA KEV, FIRST EPSS, and OSV threat intelligence feeds into external AppSec state.",
            json!({
                "state_dir": {"type": "string", "description": "Optional external state directory."},
                "project": {"type": "string", "description": "Optional target project path for per-project state."},
                "preset": {"type": "string", "enum": ["canonical", "offline"], "description": "Feed preset (canonical or offline)."},
                "feeds": {"type": "array", "items": {"type": "string"}, "description": "Feed list (cisa_kev, first_epss, osv_dev)."},
                "bundle": {"type": "string", "description": "Optional offline JSON/CSV bundle file path."},
                "dry_run": {"type": "boolean", "description": "Validate/preview feeds without persisting changes."}
            }),
            vec![],
            false,
            true,
        ),
        tool_spec(
            "appsec_ci_init",
            "Generate GitHub Actions or GitLab CI workflow template for AppSec PR gating.",
            json!({
                "platform": {"type": "string", "enum": ["github", "gitlab"], "description": "Target CI platform (github or gitlab)."},
                "out": {"type": "string", "description": "Optional output YAML file path."},
                "dry_run": {"type": "boolean", "description": "Preview generated workflow template without writing a file."}
            }),
            vec!["platform"],
            false,
            false,
        ),
        tool_spec(
            "appsec_cockpit_url",
            "Check or start the loopback AppSec Cockpit Web UI (`infra-engine serve serve`) with PID/log stored in external state_dir and return clickable URL.",
            json!({
                "project": {"type": "string", "description": "Existing target project root directory."},
                "state_dir": {"type": "string", "description": "Optional external state directory outside project."},
                "port": {"type": "integer", "minimum": 0, "maximum": 65535, "description": "Loopback port (default 18766, or 0/auto free port)."},
                "start": {"type": "boolean", "description": "Start server if not running (default: true). Pass false to check status only."}
            }),
            vec!["project"],
            false,
            false,
        ),
        tool_spec(
            "appsec_ensure_engine",
            "Verify or auto-provision the SHA-256 verified infra-engine Release binary.",
            json!({
                "check_only": {"type": "boolean", "description": "Check local availability without downloading Release archive (default: false)."}
            }),
            vec![],
            false,
            true,
        ),
    ]
}

fn canonical_tool_name(name: &str) -> &str {
    match name {
        "appsec_owasp_crosswalk" => "appsec_crosswalk",
        other => other,
    }
}

fn validate_args(spec: &Value, input: &Value) -> Result<(), String> {
    let obj = input
        .as_object()
        .ok_or_else(|| "Tool arguments must be a JSON object.".to_string())?;
    let props = spec["inputSchema"]["properties"]
        .as_object()
        .ok_or_else(|| "Invalid internal tool schema.".to_string())?;
    for key in obj.keys() {
        if !props.contains_key(key) {
            return Err(format!("Unknown tool argument `{key}`."));
        }
    }
    if let Some(req) = spec["inputSchema"]["required"].as_array() {
        for item in req {
            if let Some(key) = item.as_str()
                && !obj.contains_key(key)
            {
                return Err(format!("Missing required argument `{key}`."));
            }
        }
    }
    Ok(())
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn opt_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(Value::as_bool)
}

fn opt_string_list(args: &Value, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    if let Some(s) = val.as_str() {
        return Ok(s
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_string)
            .collect());
    }
    if let Some(arr) = val.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .ok_or_else(|| format!("Argument `{key}` items must be non-empty strings."))?;
            out.push(s.to_string());
        }
        return Ok(out);
    }
    Err(format!(
        "Argument `{key}` must be a string or array of strings."
    ))
}

fn validate_external_out_path(raw_out: &str, project: &Path) -> Result<PathBuf, String> {
    let trimmed = raw_out.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Invalid empty or NUL `out` path.".to_string());
    }
    let pb = PathBuf::from(trimmed);
    let abs = if pb.is_absolute() {
        pb
    } else {
        std::env::current_dir()
            .map_err(|e| format!("Failed reading working directory: {e}"))?
            .join(pb)
    };
    let canon = canonical_or_missing(&abs)?;
    if engine::inside_dir(&canon, project) {
        return Err(format!(
            "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
            canon.display(),
            project.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&canon)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err("`out` path must not be a symlink or directory.".to_string());
    }
    Ok(canon)
}

fn parse_json_or_wrap(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw.trim()).unwrap_or_else(|_| json!({ "raw_output": raw.trim() }))
}

fn run_appsec_json(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
) -> Result<(i32, Value), String> {
    let out = engine::run_infra_appsec(&engine.path, cli_args)?;
    let exit_ok = out.exit_code == 0 || (allow_exit2 && out.exit_code == 2);
    if !exit_ok {
        let msg = if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else if !out.stdout.trim().is_empty() {
            out.stdout.trim().to_string()
        } else {
            format!("infra-engine appsec exited with status {}", out.exit_code)
        };
        return Err(msg);
    }
    let val = parse_json_or_wrap(&out.stdout);
    Ok((out.exit_code, val))
}

fn attach_state_metadata(mut val: Value, state_dir: &Path, exit_code: Option<i32>) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("state_dir")
            .or_insert_with(|| json!(state_dir.display().to_string()));
        if let Some(code) = exit_code {
            obj.insert("exit_code".to_string(), json!(code));
        }
    }
    val
}

fn probe_cockpit_health(state_dir: &Path) -> Option<Value> {
    let server_json = state_dir.join("server.json");
    let raw = fs::read_to_string(&server_json).ok()?;
    let info: Value = serde_json::from_str(&raw).ok()?;
    let port = info.get("port").and_then(Value::as_u64)? as u16;
    let instance = info.get("instance").and_then(Value::as_str)?;
    let pid = info.get("pid").and_then(Value::as_u64);

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(600)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1200)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1200)));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = Vec::new();
    stream.take(128 * 1024).read_to_end(&mut resp).ok()?;
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body: Value = serde_json::from_slice(&resp[sep + 4..]).ok()?;
    if body.get("ok") == Some(&json!(true))
        && body.get("instance").and_then(Value::as_str) == Some(instance)
    {
        Some(json!({
            "running": true,
            "port": port,
            "pid": pid,
            "instance": instance,
            "url": format!("http://127.0.0.1:{port}/")
        }))
    } else {
        None
    }
}

fn pick_cockpit_port(requested: Option<u64>) -> Result<u16, String> {
    if let Some(p) = requested {
        if p > u16::MAX as u64 {
            return Err(format!("Port `{p}` is outside valid range 0..=65535."));
        }
        let port = p as u16;
        if port > 0 {
            return Ok(port);
        }
    } else if TcpListener::bind(("127.0.0.1", DEFAULT_COCKPIT_PORT)).is_ok() {
        return Ok(DEFAULT_COCKPIT_PORT);
    }
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| format!("Failed binding ephemeral loopback port: {e}"))?;
    let free = listener
        .local_addr()
        .map_err(|e| format!("Failed reading ephemeral port: {e}"))?
        .port();
    Ok(free)
}

fn handle_status(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let project = match explicit_project {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None => active_root
            .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
            .map(Path::to_path_buf),
    };
    let state_dir = match project.as_ref() {
        Some(p) => Some(engine::resolve_state_dir(p, explicit_state)?),
        None => None,
    };
    let engine_res = engine::locate_engine_local()?;
    let cockpit = state_dir.as_deref().and_then(probe_cockpit_health);

    let portfolio = match (&engine_res, &project, &state_dir) {
        (Some(eng), Some(proj), Some(sd)) => {
            let cli_args = vec![
                "portfolio".to_string(),
                "--project".to_string(),
                proj.display().to_string(),
                "--state-dir".to_string(),
                sd.display().to_string(),
            ];
            match run_appsec_json(eng, &cli_args, false) {
                Ok((_, v)) => Some(v),
                Err(e) => Some(json!({ "ok": false, "error": e })),
            }
        }
        _ => None,
    };

    Ok(json!({
        "ok": true,
        "plugin": "appsec-cockpit",
        "version": VERSION,
        "engine_ready": engine_res.is_some(),
        "infra_engine": engine_res.as_ref().map(|e| json!({
            "path": e.path,
            "source": e.source.as_str(),
        })),
        "project": project,
        "state_dir": state_dir,
        "cockpit": cockpit.unwrap_or_else(|| json!({"running": false, "url": Value::Null})),
        "portfolio": portfolio,
    }))
}

fn handle_scan(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "scan".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(base) = opt_str(args, "base") {
        cli.extend(["--base".into(), base.into()]);
    }
    if let Some(target) = opt_str(args, "target") {
        cli.extend(["--target".into(), target.into()]);
    }
    if let Some(baseline) = opt_str(args, "baseline") {
        cli.extend(["--baseline".into(), baseline.into()]);
    }
    if opt_bool(args, "new_only") == Some(true) {
        cli.push("--new-only".into());
    }
    for preset in opt_string_list(args, "presets")? {
        cli.extend(["--preset".into(), preset]);
    }
    if let Some(vex) = opt_str(args, "vex") {
        cli.extend(["--vex".into(), vex.into()]);
    }
    if opt_bool(args, "ignore_vex_not_affected") == Some(true) {
        cli.push("--ignore-vex-not-affected".into());
    }
    if let Some(std_ver) = opt_str(args, "standard") {
        cli.extend(["--standard".into(), std_ver.into()]);
    }
    if let Some(fmt) = opt_str(args, "format") {
        cli.extend(["--format".into(), fmt.into()]);
    }

    let (code, val) = run_appsec_json(&engine, &cli, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_domain_audit(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "domain-audit".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(mode) = opt_str(args, "mode") {
        cli.extend(["--mode".into(), mode.into()]);
    }
    let (code, val) = run_appsec_json(&engine, &cli, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_redteam(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "redteam".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if opt_bool(args, "probe_live") == Some(true) {
        cli.push("--allow-sandbox".into());
        cli.push("--execute-stdio-probes".into());
    }
    let allowlist = opt_string_list(args, "stdio_allowlist")?;
    if !allowlist.is_empty() {
        cli.extend(["--stdio-allowlist".into(), allowlist.join(",")]);
    }
    let families = opt_string_list(args, "families")?;
    if !families.is_empty() {
        cli.extend(["--families".into(), families.join(",")]);
    }
    let servers = opt_string_list(args, "target_servers")?;
    if !servers.is_empty() {
        cli.extend(["--target-servers".into(), servers.join(",")]);
    }
    if let Some(timeout) = args.get("timeout").and_then(Value::as_u64) {
        cli.extend(["--timeout".into(), timeout.to_string()]);
    }
    let (code, val) = run_appsec_json(&engine, &cli, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn normalize_asvs_standard(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "asvs_v4" | "v4" | "4" | "4.0" => Ok("asvs_v4"),
        "asvs_v5" | "v5" | "5" | "5.0" => Ok("asvs_v5"),
        other => Err(format!(
            "Invalid `asvs_version` `{other}` (expected `asvs_v4` or `asvs_v5`)."
        )),
    }
}

fn handle_crosswalk(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "crosswalk".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(asvs) = opt_str(args, "asvs_version") {
        cli.extend(["--standard".into(), normalize_asvs_standard(asvs)?.into()]);
    }
    if let Some(fw) = opt_str(args, "framework") {
        cli.extend(["--framework".into(), fw.into()]);
    }
    if let Some(fmt) = opt_str(args, "format") {
        cli.extend(["--format".into(), fmt.into()]);
    }
    let out = engine::run_infra_appsec(&engine.path, &cli)?;
    if out.exit_code != 0 {
        return Err(if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else {
            out.stdout.trim().to_string()
        });
    }
    if opt_str(args, "format") == Some("md") {
        Ok(json!({
            "ok": true,
            "format": "md",
            "state_dir": state_dir,
            "markdown": out.stdout,
        }))
    } else {
        Ok(attach_state_metadata(
            parse_json_or_wrap(&out.stdout),
            &state_dir,
            Some(out.exit_code),
        ))
    }
}

fn handle_sarif(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "sarif".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(base) = opt_str(args, "base") {
        cli.extend(["--base".into(), base.into()]);
    }
    if let Some(baseline) = opt_str(args, "baseline") {
        cli.extend(["--baseline".into(), baseline.into()]);
    }
    if opt_bool(args, "new_only") == Some(true) {
        cli.push("--new-only".into());
    }
    if let Some(vex) = opt_str(args, "vex") {
        cli.extend(["--vex".into(), vex.into()]);
    }
    if opt_bool(args, "ignore_vex_not_affected") == Some(true) {
        cli.push("--ignore-vex-not-affected".into());
    }
    for preset in opt_string_list(args, "presets")? {
        cli.extend(["--preset".into(), preset]);
    }
    if let Some(std_ver) = opt_str(args, "standard") {
        cli.extend(["--standard".into(), std_ver.into()]);
    }
    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, &project))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.extend(["--out".into(), p.display().to_string()]);
    }

    let (code, val) = run_appsec_json(&engine, &cli, false)?;
    if let Some(p) = out_file {
        Ok(json!({
            "ok": true,
            "out": p,
            "state_dir": state_dir,
            "exit_code": code,
            "summary": val,
        }))
    } else {
        Ok(attach_state_metadata(val, &state_dir, Some(code)))
    }
}

fn lookup_rule_and_file_from_scan(
    engine: &ResolvedEngine,
    project: &Path,
    state_dir: &Path,
    finding_id: &str,
) -> Result<(String, String), String> {
    let scan_args = vec![
        "scan".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    let (_, scan_val) = run_appsec_json(engine, &scan_args, false)?;
    let findings = scan_val["findings"]
        .as_array()
        .ok_or_else(|| "Scan did not return a `findings` array.".to_string())?;
    let matched = findings.iter().find(|f| {
        f["id"].as_str() == Some(finding_id)
            || f["digest"].as_str() == Some(finding_id)
            || f["canonical_key"].as_str() == Some(finding_id)
    });
    let Some(f) = matched else {
        return Err(format!(
            "Finding `{finding_id}` not found; provide explicit `rule_id` and `file`."
        ));
    };
    let rule = f["rule_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Matched finding has no `rule_id`; pass `rule_id` explicitly.".to_string())?;
    let file = f["file"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Matched finding has no `file`; pass `file` explicitly.".to_string())?;
    Ok((rule.to_string(), file.to_string()))
}

fn handle_verify_fix(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let finding_id = opt_str(args, "finding_id");
    let (rule_id, file) = match (opt_str(args, "rule_id"), opt_str(args, "file")) {
        (Some(r), Some(f)) => (r.to_string(), f.to_string()),
        (None, None) => {
            let fid = finding_id.ok_or_else(|| {
                "Provide `rule_id` and `file`, or `finding_id` to look them up.".to_string()
            })?;
            lookup_rule_and_file_from_scan(&engine, &project, &state_dir, fid)?
        }
        _ => {
            return Err("Both `rule_id` and `file` are required together.".to_string());
        }
    };

    let mut cli = vec![
        "verify-fix".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
        "--rule-id".to_string(),
        rule_id,
        "--file".to_string(),
        file,
    ];
    if let Some(fid) = finding_id {
        cli.extend(["--finding-id".into(), fid.into()]);
    }
    if let Some(target) = opt_str(args, "target") {
        cli.extend(["--target".into(), target.into()]);
    }
    if let Some(commit) = opt_str(args, "commit") {
        cli.extend(["--commit".into(), commit.into()]);
    }
    if let Some(timeout) = args.get("timeout").and_then(Value::as_u64) {
        cli.extend(["--timeout".into(), timeout.to_string()]);
    }

    let (code, val) = run_appsec_json(&engine, &cli, true)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_remediate(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let finding_id =
        opt_str(args, "finding_id").ok_or_else(|| "Missing `finding_id`.".to_string())?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "remediate".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
        "--finding-id".to_string(),
        finding_id.to_string(),
    ];
    if opt_bool(args, "verify") == Some(true) {
        cli.push("--verify".into());
    }
    if opt_bool(args, "dsse") == Some(true) {
        cli.push("--dsse".into());
    }
    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, &project))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.extend(["--out".into(), p.display().to_string()]);
    }

    let (code, val) = run_appsec_json(&engine, &cli, true)?;
    if let Some(p) = out_file {
        Ok(json!({
            "ok": code == 0,
            "exit_code": code,
            "out": p,
            "state_dir": state_dir,
            "result": val,
        }))
    } else {
        Ok(attach_state_metadata(val, &state_dir, Some(code)))
    }
}

fn handle_gate(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "gate".to_string(),
        "--project".to_string(),
        project.display().to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(base) = opt_str(args, "base") {
        cli.extend(["--base".into(), base.into()]);
    }
    if let Some(target) = opt_str(args, "target") {
        cli.extend(["--target".into(), target.into()]);
    }
    if let Some(baseline) = opt_str(args, "baseline") {
        cli.extend(["--baseline".into(), baseline.into()]);
    }
    if opt_bool(args, "new_only") == Some(true) {
        cli.push("--new-only".into());
    }
    if let Some(vex) = opt_str(args, "vex") {
        cli.extend(["--vex".into(), vex.into()]);
    }
    if opt_bool(args, "ignore_vex_not_affected") == Some(true) {
        cli.push("--ignore-vex-not-affected".into());
    }
    if opt_bool(args, "fail_on_kev") == Some(true) {
        cli.push("--fail-on-kev".into());
    }
    if let Some(epss) = args.get("fail_on_epss").and_then(Value::as_f64) {
        cli.extend(["--fail-on-epss".into(), epss.to_string()]);
    }
    let deny_licenses = opt_string_list(args, "deny_license")?;
    if !deny_licenses.is_empty() {
        cli.extend(["--deny-license".into(), deny_licenses.join(",")]);
    }
    if opt_bool(args, "fail_on_sla_breach") == Some(true) {
        cli.push("--fail-on-sla-breach".into());
    }
    if let Some(lvl) = opt_str(args, "fail_on") {
        cli.extend(["--fail-on".into(), lvl.into()]);
    }
    if let Some(max_open) = args.get("max_open").and_then(Value::as_u64) {
        cli.extend(["--max-open".into(), max_open.to_string()]);
    }
    for preset in opt_string_list(args, "presets")? {
        cli.extend(["--preset".into(), preset]);
    }
    if let Some(std_ver) = opt_str(args, "standard") {
        cli.extend(["--standard".into(), std_ver.into()]);
    }
    if let Some(fmt) = opt_str(args, "format") {
        cli.extend(["--format".into(), fmt.into()]);
    }

    let (code, mut val) = run_appsec_json(&engine, &cli, true)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("exit_code".into(), json!(code));
        obj.insert("gate_passed".into(), json!(code == 0));
        obj.insert("blocked".into(), json!(code == 2));
        obj.insert("state_dir".into(), json!(state_dir.display().to_string()));
    }
    Ok(val)
}

fn handle_portfolio(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    let mut raw_projects = opt_string_list(args, "projects")?;
    if let Some(single) = opt_str(args, "project")
        && !raw_projects.iter().any(|p| p == single)
    {
        raw_projects.push(single.to_string());
    }
    if raw_projects.is_empty()
        && opt_str(args, "state_dir").is_none()
        && let Some(root) = active_root.filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
    {
        raw_projects.push(root.display().to_string());
    }

    let mut projects = Vec::with_capacity(raw_projects.len());
    for raw in &raw_projects {
        projects.push(engine::validate_project_dir(raw)?);
    }
    let state_dir = engine::resolve_portfolio_state_dir(&projects, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "portfolio".to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    for proj in &projects {
        cli.extend(["--project".into(), proj.display().to_string()]);
    }
    if let Some(cve) = opt_str(args, "cve") {
        cli.extend(["--cve".into(), cve.into()]);
    }
    let deny = opt_string_list(args, "deny_license")?;
    if !deny.is_empty() {
        cli.extend(["--deny-license".into(), deny.join(",")]);
    }
    if let Some(pkg) = opt_str(args, "package") {
        cli.extend(["--package".into(), pkg.into()]);
    }
    if let Some(search) = opt_str(args, "search") {
        cli.extend(["--search".into(), search.into()]);
    }
    if let Some(sort) = opt_str(args, "sort") {
        cli.extend(["--sort".into(), sort.into()]);
    }
    if opt_bool(args, "dsse") == Some(true) {
        cli.push("--dsse".into());
    }
    if opt_bool(args, "scan") == Some(true) {
        cli.push("--scan".into());
    }
    if let Some(fmt) = opt_str(args, "format") {
        cli.extend(["--format".into(), fmt.into()]);
    }

    let out = engine::run_infra_appsec(&engine.path, &cli)?;
    if out.exit_code != 0 {
        return Err(if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else {
            out.stdout.trim().to_string()
        });
    }
    if opt_str(args, "format") == Some("md") {
        Ok(json!({
            "ok": true,
            "format": "md",
            "state_dir": state_dir,
            "markdown": out.stdout,
        }))
    } else {
        Ok(attach_state_metadata(
            parse_json_or_wrap(&out.stdout),
            &state_dir,
            Some(out.exit_code),
        ))
    }
}

fn handle_sync_threat_intel(args: &Value) -> Result<Value, String> {
    let project = opt_str(args, "project")
        .map(engine::validate_project_dir)
        .transpose()?;
    let state_dir =
        engine::resolve_threat_intel_state_dir(project.as_deref(), opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = vec![
        "sync-threat-intel".to_string(),
        "--state-dir".to_string(),
        state_dir.display().to_string(),
    ];
    if let Some(ref proj) = project {
        cli.extend(["--project".into(), proj.display().to_string()]);
    }
    if let Some(preset) = opt_str(args, "preset") {
        cli.extend(["--preset".into(), preset.into()]);
    }
    let feeds = opt_string_list(args, "feeds")?;
    if !feeds.is_empty() {
        cli.extend(["--feeds".into(), feeds.join(",")]);
    }
    if let Some(bundle) = opt_str(args, "bundle") {
        cli.extend(["--bundle".into(), bundle.into()]);
    }
    if opt_bool(args, "dry_run") == Some(true) {
        cli.push("--dry-run".into());
    }
    let (code, val) = run_appsec_json(&engine, &cli, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_ci_init(args: &Value) -> Result<Value, String> {
    let platform = opt_str(args, "platform").ok_or_else(|| "Missing `platform`.".to_string())?;
    let engine = engine::ensure_engine(true)?;
    let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
    let out_path = opt_str(args, "out");

    let mut cli = vec![
        "ci-init".to_string(),
        "--platform".to_string(),
        platform.to_string(),
    ];
    if !dry_run && let Some(out_raw) = out_path {
        cli.extend(["--out".into(), out_raw.to_string()]);
    }

    let out = engine::run_infra_appsec(&engine.path, &cli)?;
    if out.exit_code != 0 {
        return Err(if !out.stderr.trim().is_empty() {
            out.stderr.trim().to_string()
        } else {
            out.stdout.trim().to_string()
        });
    }
    Ok(json!({
        "ok": true,
        "platform": platform,
        "dry_run": dry_run,
        "out": if dry_run { Value::Null } else { out_path.map(|s| json!(s)).unwrap_or(Value::Null) },
        "template": out.stdout,
    }))
}

fn handle_cockpit_url(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let pid_path = state_dir.join("cockpit.pid");
    let log_path = state_dir.join("server.log");

    if let Some(mut live) = probe_cockpit_health(&state_dir) {
        if let Some(obj) = live.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("status".into(), json!("already_running"));
            obj.insert("project".into(), json!(project));
            obj.insert("state_dir".into(), json!(state_dir));
            obj.insert("pid_path".into(), json!(pid_path));
            obj.insert("log_path".into(), json!(log_path));
        }
        return Ok(live);
    }

    let start = opt_bool(args, "start").unwrap_or(true);
    let requested_port = args.get("port").and_then(Value::as_u64);
    if !start {
        return Ok(json!({
            "ok": true,
            "status": "stopped",
            "running": false,
            "url": Value::Null,
            "port": requested_port.unwrap_or(DEFAULT_COCKPIT_PORT as u64),
            "project": project,
            "state_dir": state_dir,
            "pid_path": pid_path,
            "log_path": log_path,
        }));
    }

    let engine = engine::ensure_engine(true)?;
    let source = engine::resolve_cockpit_source(&engine.path, Some(&project)).ok_or_else(|| {
        "AppSec Cockpit Web UI assets (`harness/web` + `wasm-ui`) were not found locally. Set `APPSEC_INFRA_SOURCE` or `ACCELERATOR_HOME` to your AI-Infrastructure checkout, or use all headless `appsec_*` MCP tools directly."
            .to_string()
    })?;
    let port = pick_cockpit_port(requested_port)?;

    let log_file = engine::create_private_log_file(&log_path)?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("Failed cloning log descriptor: {e}"))?;

    let mut child = Command::new(&engine.path)
        .args([
            "serve",
            "serve",
            "--source",
        ])
        .arg(&source)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--project")
        .arg(&project)
        .arg("--port")
        .arg(port.to_string())
        .current_dir(&source)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("Failed spawning `infra-engine serve serve`: {e}"))?;

    let child_pid = child.id();
    let _ = engine::write_private_file(&pid_path, &format!("{child_pid}\n"));

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if let Some(mut live) = probe_cockpit_health(&state_dir) {
            if let Some(obj) = live.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("status".into(), json!("started"));
                obj.insert("project".into(), json!(project));
                obj.insert("state_dir".into(), json!(state_dir));
                obj.insert("pid_path".into(), json!(pid_path));
                obj.insert("log_path".into(), json!(log_path));
                if obj.get("pid").is_none_or(Value::is_null) {
                    obj.insert("pid".into(), json!(child_pid));
                }
            }
            return Ok(live);
        }
        if let Ok(Some(exit)) = child.try_wait() {
            let tail = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "`infra-engine serve serve` exited prematurely ({}): {}",
                exit,
                tail.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ")
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Err(format!(
        "Timed out waiting for Cockpit Web UI on 127.0.0.1:{port}; inspect `{}`.",
        log_path.display()
    ))
}

fn handle_ensure_engine(args: &Value) -> Result<Value, String> {
    let check_only = opt_bool(args, "check_only").unwrap_or(false);
    if check_only {
        let local = engine::locate_engine_local()?;
        let ready = local.is_some();
        return Ok(json!({
            "ok": ready,
            "ready": ready,
            "check_only": true,
            "engine_path": local.as_ref().map(|e| &e.path),
            "source": local.as_ref().map(|e| e.source.as_str()),
            "expected_sha256": INFRA_ENGINE_SHA256,
            "release_url": INFRA_ENGINE_RELEASE_URL,
            "offline": engine::offline_mode(),
        }));
    }
    let resolved = engine::ensure_engine(true)?;
    Ok(json!({
        "ok": true,
        "ready": true,
        "check_only": false,
        "engine_path": resolved.path,
        "source": resolved.source.as_str(),
        "expected_sha256": INFRA_ENGINE_SHA256,
        "release_url": INFRA_ENGINE_RELEASE_URL,
    }))
}

pub fn call_tool(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
) -> Result<Value, String> {
    let name = canonical_tool_name(raw_name);
    let specs = tools_list();
    let spec = specs
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .ok_or_else(|| format!("Unknown MCP tool `{raw_name}`."))?;
    validate_args(spec, arguments)?;

    match name {
        "appsec_status" => handle_status(arguments, active_root),
        "appsec_scan" => handle_scan(arguments),
        "appsec_domain_audit" => handle_domain_audit(arguments),
        "appsec_redteam" => handle_redteam(arguments),
        "appsec_crosswalk" => handle_crosswalk(arguments),
        "appsec_sarif" => handle_sarif(arguments),
        "appsec_verify_fix" => handle_verify_fix(arguments),
        "appsec_remediate" => handle_remediate(arguments),
        "appsec_gate" => handle_gate(arguments),
        "appsec_portfolio" => handle_portfolio(arguments, active_root),
        "appsec_sync_threat_intel" => handle_sync_threat_intel(arguments),
        "appsec_ci_init" => handle_ci_init(arguments),
        "appsec_cockpit_url" => handle_cockpit_url(arguments),
        "appsec_ensure_engine" => handle_ensure_engine(arguments),
        _ => Err(format!("Unknown MCP tool `{raw_name}`.")),
    }
}

fn valid_jsonrpc_id(id: &Value) -> bool {
    id.is_null() || id.is_string() || id.is_i64() || id.is_u64()
}

fn send_json<W: Write>(outgoing: &mut W, value: &Value) -> Result<(), String> {
    let line = serde_json::to_string(value).map_err(|e| format!("JSON encode failed: {e}"))?;
    outgoing
        .write_all(line.as_bytes())
        .and_then(|_| outgoing.write_all(b"\n"))
        .and_then(|_| outgoing.flush())
        .map_err(|e| format!("MCP stdout write failed: {e}"))
}

fn err_result(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

/// Serve JSON-RPC 2.0 MCP messages line-by-line over stdio streams.
pub fn serve<R: BufRead, W: Write>(
    default_root: Option<&Path>,
    mut incoming: R,
    mut outgoing: W,
) -> Result<(), String> {
    let mut negotiated_root: Option<PathBuf> = default_root.map(Path::to_path_buf);

    loop {
        let mut raw = Vec::new();
        let read_bytes = Read::take(&mut incoming, MAX_RPC_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut raw)
            .map_err(|e| format!("MCP stdin read failed: {e}"))?;
        if read_bytes == 0 {
            break;
        }
        if raw.len() > MAX_RPC_LINE_BYTES {
            send_json(
                &mut outgoing,
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Oversized JSON-RPC frame" }
                }),
            )?;
            break;
        }
        let trimmed = match std::str::from_utf8(&raw) {
            Ok(s) => s.trim(),
            Err(_) => {
                send_json(
                    &mut outgoing,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "Invalid UTF-8 in JSON-RPC message" }
                    }),
                )?;
                continue;
            }
        };
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                send_json(
                    &mut outgoing,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Parse error: {e}") }
                    }),
                )?;
                continue;
            }
        };
        let Some(obj) = msg.as_object() else {
            send_json(
                &mut outgoing,
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid JSON-RPC request" }
                }),
            )?;
            continue;
        };

        let id = obj.get("id").cloned();
        let version_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");
        let method = obj.get("method").and_then(Value::as_str);
        if !version_ok || method.is_none() || id.as_ref().is_some_and(|v| !valid_jsonrpc_id(v)) {
            send_json(
                &mut outgoing,
                &json!({
                    "jsonrpc": "2.0",
                    "id": id.filter(valid_jsonrpc_id).unwrap_or(Value::Null),
                    "error": { "code": -32600, "message": "Invalid JSON-RPC request" }
                }),
            )?;
            continue;
        }
        let method = method.unwrap_or_default();

        // Notifications have no `id` and receive no response.
        let Some(req_id) = id else {
            continue;
        };

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        if !params.is_object() {
            send_json(
                &mut outgoing,
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "Params must be a JSON object" }
                }),
            )?;
            continue;
        }

        let response = match method {
            "initialize" => {
                let proto = match params.get("protocolVersion") {
                    None | Some(Value::Null) => DEFAULT_PROTOCOL_VERSION.to_string(),
                    Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
                    _ => {
                        send_json(
                            &mut outgoing,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": { "code": -32602, "message": "Invalid protocolVersion" }
                            }),
                        )?;
                        continue;
                    }
                };
                if let Some(root_uri) = params
                    .pointer("/rootUri")
                    .or_else(|| params.pointer("/workspaceFolders/0/uri"))
                    .and_then(Value::as_str)
                    && let Some(path) = root_uri.strip_prefix("file://")
                {
                    let pb = PathBuf::from(path);
                    if pb.is_dir() && !engine::is_plugin_dir(&pb) {
                        negotiated_root = Some(fs::canonicalize(&pb).unwrap_or(pb));
                    }
                }
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "appsec-cockpit",
                            "version": VERSION
                        },
                        "instructions": "AppSec Cockpit MCP server (14 tools). Always pass explicit `project` path to target repository; all AppSec databases, DSSE keys, and Cockpit logs remain strictly external to target repositories."
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            "tools/list" => {
                let allowed_keys: BTreeSet<&str> = ["_meta", "cursor"].into_iter().collect();
                if let Some(map) = params.as_object()
                    && map.keys().any(|k| !allowed_keys.contains(k.as_str()))
                {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "Unexpected tools/list parameter" }
                    })
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "tools": tools_list() }
                    })
                }
            }
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    send_json(
                        &mut outgoing,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": { "code": -32602, "message": "Missing tool `name`" }
                        }),
                    )?;
                    continue;
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let tool_result = match call_tool(tool_name, &args, negotiated_root.as_deref()) {
                    Ok(payload) => {
                        let text = serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| payload.to_string());
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": payload,
                            "isError": false
                        })
                    }
                    Err(msg) => err_result(msg),
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": tool_result
                })
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }),
        };
        send_json(&mut outgoing, &response)?;
    }

    Ok(())
}

pub fn serve_stdio(default_root: Option<&Path>) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(default_root, BufReader::new(stdin.lock()), stdout.lock())
}
