//! Tool dispatch handlers, path/CLI validation, CI template generation, and Cockpit process lifecycle.

use super::schema::{DEFAULT_COCKPIT_PORT, canonical_tool_name, reject_flag_injection, tools_list, validate_args};
use super::ui::UI_RESOURCE_URI;
use crate::engine::{
    self, INFRA_ENGINE_RELEASE_URL, INFRA_ENGINE_SHA256, ResolvedEngine, VERSION,
    canonical_or_missing,
};
use crate::hooks::policy::is_sensitive_secret_path_with_roots;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

static COCKPIT_CHILDREN: Mutex<Vec<(PathBuf, Child)>> = Mutex::new(Vec::new());

fn reap_finished_children() {
    if let Ok(mut guard) = COCKPIT_CHILDREN.lock() {
        guard.retain_mut(|(_, child)| matches!(child.try_wait(), Ok(None)));
    }
}

fn track_cockpit_child(state_dir: PathBuf, child: Child) {
    reap_finished_children();
    if let Ok(mut guard) = COCKPIT_CHILDREN.lock() {
        guard.push((state_dir, child));
    }
}

fn stop_tracked_child(state_dir: &Path, force: bool) -> Option<u32> {
    let _force = force;
    let mut removed = Vec::new();
    if let Ok(mut guard) = COCKPIT_CHILDREN.lock() {
        let mut idx = 0;
        while idx < guard.len() {
            if guard[idx].0 == state_dir {
                removed.push(guard.remove(idx).1);
            } else {
                idx += 1;
            }
        }
    }
    let mut stopped_pid = None;
    for mut child in removed {
        let pid = child.id();
        if matches!(child.try_wait(), Ok(None)) {
            #[cfg(unix)]
            {
                let sig = if force { "-KILL" } else { "-TERM" };
                let _ = Command::new("kill")
                    .args([sig, &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
            stopped_pid = Some(pid);
        }
    }
    stopped_pid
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
    let arr = val
        .as_array()
        .ok_or_else(|| format!("Argument `{key}` must be an array of strings."))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .ok_or_else(|| format!("Argument `{key}` items must be non-empty strings."))?;
        out.push(reject_flag_injection(key, s)?);
    }
    Ok(out)
}

struct CliArgs(Vec<String>);

impl CliArgs {
    fn new(subcommand: &str) -> Self {
        Self(vec![subcommand.to_string()])
    }

    fn push_raw(&mut self, arg: impl Into<String>) {
        self.0.push(arg.into());
    }

    fn push_path(&mut self, flag: &str, path: &Path) {
        self.0.push(flag.to_string());
        self.0.push(path.display().to_string());
    }

    fn push_safe_str(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        if let Some(raw) = opt_str(args, key) {
            let safe = reject_flag_injection(key, raw)?;
            self.0.push(flag.to_string());
            self.0.push(safe);
        }
        Ok(())
    }

    fn push_bool_flag(&mut self, args: &Value, key: &str, flag: &str) {
        if opt_bool(args, key) == Some(true) {
            self.0.push(flag.to_string());
        }
    }

    fn push_repeated_list(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        for item in opt_string_list(args, key)? {
            self.0.push(flag.to_string());
            self.0.push(item);
        }
        Ok(())
    }

    fn push_joined_list(&mut self, args: &Value, key: &str, flag: &str) -> Result<(), String> {
        let items = opt_string_list(args, key)?;
        if !items.is_empty() {
            self.0.push(flag.to_string());
            self.0.push(items.join(","));
        }
        Ok(())
    }
}

/// Validate external write target: checks `symlink_metadata(&abs)` BEFORE canonicalizing
/// so dangling or target-escaping symlinks cannot bypass overwrite checks.
fn validate_external_out_path(raw_out: &str, project: Option<&Path>) -> Result<PathBuf, String> {
    let trimmed = raw_out.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r')
    {
        return Err("Invalid empty or control-character `out` path.".to_string());
    }
    if trimmed.starts_with('-') {
        return Err("Invalid `out` path: must not start with `-`.".to_string());
    }
    let pb = PathBuf::from(trimmed);
    let abs = if pb.is_absolute() {
        pb
    } else if let Some(proj) = project {
        proj.join(pb)
    } else {
        return Err(
            "`out` path must be an explicit absolute path outside target repositories and plugin directories."
                .to_string(),
        );
    };

    if let Ok(meta) = fs::symlink_metadata(&abs)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err("`out` path must not be a symlink or directory.".to_string());
    }

    let canon = canonical_or_missing(&abs)?;
    if let Some(proj) = project
        && engine::inside_dir(&canon, proj)
    {
        return Err(format!(
            "Refusing `out` path `{}` inside target repository `{}`; write exports outside the repository.",
            canon.display(),
            proj.display()
        ));
    }
    if engine::is_plugin_dir(&canon)
        || canon
            .parent()
            .is_some_and(engine::is_plugin_dir)
    {
        return Err(format!(
            "Refusing `out` path `{}` inside plugin directory.",
            canon.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&canon)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err("`out` path must not be a symlink or directory.".to_string());
    }
    Ok(canon)
}

fn validate_input_file_path(
    raw: &str,
    field: &str,
    project: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r')
    {
        return Err(format!("Invalid empty or control-character `{field}` path."));
    }
    if trimmed.starts_with('-') {
        return Err(format!("Argument `{field}` must not start with `-`."));
    }
    let pb = PathBuf::from(trimmed);
    let abs = if pb.is_absolute() {
        pb
    } else if let Some(proj) = project {
        proj.join(pb)
    } else {
        let cwd = std::env::current_dir()
            .map_err(|e| format!("Failed reading working directory: {e}"))?;
        if engine::is_plugin_dir(&cwd) {
            return Err(format!(
                "Relative `{field}` path is not permitted from plugin directory."
            ));
        }
        cwd.join(pb)
    };

    let roots: Vec<PathBuf> = project.map(|p| vec![p.to_path_buf()]).unwrap_or_default();
    if is_sensitive_secret_path_with_roots(&abs.to_string_lossy(), &roots, true) {
        return Err(format!(
            "Refusing sensitive secret file path in `{field}`."
        ));
    }

    let canon = fs::canonicalize(&abs)
        .map_err(|e| format!("Input file `{field}` (`{}`) is unreadable: {e}", abs.display()))?;
    if is_sensitive_secret_path_with_roots(&canon.to_string_lossy(), &roots, true) {
        return Err(format!(
            "Refusing symlinked sensitive secret file in `{field}`."
        ));
    }
    let meta = fs::metadata(&canon)
        .map_err(|e| format!("Failed inspecting `{field}` file `{}`: {e}", canon.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Argument `{field}` (`{}`) must be a regular file.",
            canon.display()
        ));
    }
    Ok(canon)
}

fn parse_json_or_wrap(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw.trim()).unwrap_or_else(|_| json!({ "raw_output": raw.trim() }))
}

fn format_engine_error(out: &engine::CommandOutput) -> String {
    if !out.stderr.trim().is_empty() {
        out.stderr.trim().to_string()
    } else if !out.stdout.trim().is_empty() {
        out.stdout.trim().to_string()
    } else {
        format!("infra-engine appsec exited with status {}", out.exit_code)
    }
}

fn run_appsec_json(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
) -> Result<(i32, Value), String> {
    let out = engine::run_infra_appsec(&engine.path, cli_args)?;
    let exit_ok = out.exit_code == 0 || (allow_exit2 && out.exit_code == 2);
    if !exit_ok {
        return Err(format_engine_error(&out));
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

fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let rel_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end]).ok()?;
        let size_hex = line.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel_end + 2;
        if chunk_size == 0 {
            return Some(out);
        }
        if pos + chunk_size + 2 > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }
    Some(out)
}

fn parse_http_json_body(resp: &[u8]) -> Option<Value> {
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..sep]).ok()?;
    let status_line = head.lines().next()?;
    if !(status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) {
        return None;
    }
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &resp[sep + 4..];
    if is_chunked {
        let decoded = decode_chunked_body(raw_body)?;
        serde_json::from_slice::<Value>(&decoded).ok()
    } else {
        serde_json::from_slice::<Value>(raw_body).ok()
    }
}

fn probe_cockpit_health(state_dir: &Path) -> Option<Value> {
    let server_json = state_dir.join("server.json");
    let raw = fs::read_to_string(&server_json).ok()?;
    let info: Value = serde_json::from_str(&raw).ok()?;
    let raw_port = info.get("port").and_then(Value::as_u64)?;
    let port = u16::try_from(raw_port).ok().filter(|&p| p > 0)?;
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
    let body = parse_http_json_body(&resp)?;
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
        let port = u16::try_from(p)
            .map_err(|_| format!("Port `{p}` is outside valid range 0..=65535."))?;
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
    reap_finished_children();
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

    let (engine_res, engine_error) = match engine::locate_engine_local() {
        Ok(res) => (res, None),
        Err(err) => (None, Some(err)),
    };
    let cockpit = state_dir.as_deref().and_then(probe_cockpit_health);

    let portfolio = match (&engine_res, &project, &state_dir) {
        (Some(eng), Some(proj), Some(sd)) => {
            let mut cli = CliArgs::new("portfolio");
            cli.push_path("--project", proj);
            cli.push_path("--state-dir", sd);
            match run_appsec_json(eng, &cli.0, false) {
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
        "engine_error": engine_error,
        "infra_engine": engine_res.as_ref().map(|e| json!({
            "path": e.path,
            "source": e.source.as_str(),
        })),
        "project": project,
        "active_root": active_root,
        "state_dir": state_dir,
        "cockpit": cockpit.unwrap_or_else(|| json!({"running": false, "url": Value::Null, "port": Value::Null})),
        "portfolio": portfolio,
    }))
}

fn handle_scan(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = CliArgs::new("scan");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    cli.push_safe_str(args, "target", "--target")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path(baseline, "baseline", Some(&project))?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    cli.push_repeated_list(args, "presets", "--preset")?;
    if let Some(vex) = opt_str(args, "vex") {
        let validated = validate_input_file_path(vex, "vex", Some(&project))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_safe_str(args, "standard", "--standard")?;
    cli.push_safe_str(args, "format", "--format")?;

    let (code, val) = run_appsec_json(&engine, &cli.0, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_domain_audit(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = CliArgs::new("domain-audit");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "mode", "--mode")?;

    let (code, val) = run_appsec_json(&engine, &cli.0, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_redteam(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = CliArgs::new("redteam");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    if opt_bool(args, "probe_live") == Some(true) {
        cli.push_raw("--allow-sandbox");
        cli.push_raw("--execute-stdio-probes");
    }
    cli.push_joined_list(args, "stdio_allowlist", "--stdio-allowlist")?;
    cli.push_joined_list(args, "families", "--families")?;
    cli.push_joined_list(args, "target_servers", "--target-servers")?;
    if let Some(timeout) = args.get("timeout").and_then(Value::as_u64) {
        cli.push_raw("--timeout");
        cli.push_raw(timeout.to_string());
    }
    let (code, val) = run_appsec_json(&engine, &cli.0, false)?;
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

    let mut cli = CliArgs::new("crosswalk");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    if let Some(asvs) = opt_str(args, "asvs_version") {
        cli.push_raw("--standard");
        cli.push_raw(normalize_asvs_standard(asvs)?);
    }
    cli.push_safe_str(args, "framework", "--framework")?;
    cli.push_safe_str(args, "format", "--format")?;

    let out = engine::run_infra_appsec(&engine.path, &cli.0)?;
    if out.exit_code != 0 {
        return Err(format_engine_error(&out));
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

    let mut cli = CliArgs::new("sarif");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path(baseline, "baseline", Some(&project))?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    if let Some(vex) = opt_str(args, "vex") {
        let validated = validate_input_file_path(vex, "vex", Some(&project))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_repeated_list(args, "presets", "--preset")?;
    cli.push_safe_str(args, "standard", "--standard")?;

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, Some(&project)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let (code, val) = run_appsec_json(&engine, &cli.0, false)?;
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
    let mut scan_cli = CliArgs::new("scan");
    scan_cli.push_path("--project", project);
    scan_cli.push_path("--state-dir", state_dir);
    let (_, scan_val) = run_appsec_json(engine, &scan_cli.0, false)?;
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

    let finding_id = opt_str(args, "finding_id")
        .map(|s| reject_flag_injection("finding_id", s))
        .transpose()?;
    let (rule_id, file) = match (opt_str(args, "rule_id"), opt_str(args, "file")) {
        (Some(r), Some(f)) => (
            reject_flag_injection("rule_id", r)?,
            reject_flag_injection("file", f)?,
        ),
        (None, None) => {
            let fid = finding_id.as_deref().ok_or_else(|| {
                "Provide `rule_id` and `file`, or `finding_id` to look them up.".to_string()
            })?;
            lookup_rule_and_file_from_scan(&engine, &project, &state_dir, fid)?
        }
        _ => {
            return Err("Both `rule_id` and `file` are required together.".to_string());
        }
    };

    let mut cli = CliArgs::new("verify-fix");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_raw("--rule-id");
    cli.push_raw(rule_id);
    cli.push_raw("--file");
    cli.push_raw(file);
    if let Some(fid) = finding_id {
        cli.push_raw("--finding-id");
        cli.push_raw(fid);
    }
    cli.push_safe_str(args, "target", "--target")?;
    cli.push_safe_str(args, "commit", "--commit")?;
    if let Some(timeout) = args.get("timeout").and_then(Value::as_u64) {
        cli.push_raw("--timeout");
        cli.push_raw(timeout.to_string());
    }

    let (code, val) = run_appsec_json(&engine, &cli.0, true)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn handle_remediate(args: &Value) -> Result<Value, String> {
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let raw_finding =
        opt_str(args, "finding_id").ok_or_else(|| "Missing `finding_id`.".to_string())?;
    let finding_id = reject_flag_injection("finding_id", raw_finding)?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;
    let engine = engine::ensure_engine(true)?;

    let mut cli = CliArgs::new("remediate");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_raw("--finding-id");
    cli.push_raw(finding_id);
    cli.push_bool_flag(args, "verify", "--verify");
    cli.push_bool_flag(args, "dsse", "--dsse");

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, Some(&project)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let (code, val) = run_appsec_json(&engine, &cli.0, true)?;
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

    let mut cli = CliArgs::new("gate");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "base", "--base")?;
    cli.push_safe_str(args, "target", "--target")?;
    if let Some(baseline) = opt_str(args, "baseline") {
        let validated = validate_input_file_path(baseline, "baseline", Some(&project))?;
        cli.push_path("--baseline", &validated);
    }
    cli.push_bool_flag(args, "new_only", "--new-only");
    if let Some(vex) = opt_str(args, "vex") {
        let validated = validate_input_file_path(vex, "vex", Some(&project))?;
        cli.push_path("--vex", &validated);
    }
    cli.push_bool_flag(args, "ignore_vex_not_affected", "--ignore-vex-not-affected");
    cli.push_bool_flag(args, "fail_on_kev", "--fail-on-kev");
    if let Some(epss) = args.get("fail_on_epss").and_then(Value::as_f64) {
        cli.push_raw("--fail-on-epss");
        cli.push_raw(epss.to_string());
    }
    cli.push_joined_list(args, "deny_license", "--deny-license")?;
    cli.push_bool_flag(args, "fail_on_sla_breach", "--fail-on-sla-breach");
    cli.push_safe_str(args, "fail_on", "--fail-on")?;
    if let Some(max_open) = args.get("max_open").and_then(Value::as_u64) {
        cli.push_raw("--max-open");
        cli.push_raw(max_open.to_string());
    }
    cli.push_repeated_list(args, "presets", "--preset")?;
    cli.push_safe_str(args, "standard", "--standard")?;
    cli.push_safe_str(args, "format", "--format")?;

    let (code, mut val) = run_appsec_json(&engine, &cli.0, true)?;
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
        raw_projects.push(reject_flag_injection("project", single)?);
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

    if projects.is_empty() && engine::locate_engine_local()?.is_none() {
        return Ok(json!({
            "ok": true,
            "projects_total": 0,
            "projects": [],
            "needs_project_selection": true,
            "engine_ready": false,
            "state_dir": state_dir,
        }));
    }

    let engine = engine::ensure_engine(true)?;
    let mut cli = CliArgs::new("portfolio");
    cli.push_path("--state-dir", &state_dir);
    for proj in &projects {
        cli.push_path("--project", proj);
    }
    cli.push_safe_str(args, "cve", "--cve")?;
    cli.push_joined_list(args, "deny_license", "--deny-license")?;
    cli.push_safe_str(args, "package", "--package")?;
    cli.push_safe_str(args, "search", "--search")?;
    cli.push_safe_str(args, "sort", "--sort")?;
    cli.push_bool_flag(args, "dsse", "--dsse");
    cli.push_bool_flag(args, "scan", "--scan");
    cli.push_safe_str(args, "format", "--format")?;

    let out = engine::run_infra_appsec(&engine.path, &cli.0)?;
    if out.exit_code != 0 {
        return Err(format_engine_error(&out));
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

    let mut cli = CliArgs::new("sync-threat-intel");
    cli.push_path("--state-dir", &state_dir);
    if let Some(ref proj) = project {
        cli.push_path("--project", proj);
    }
    cli.push_safe_str(args, "preset", "--preset")?;
    cli.push_joined_list(args, "feeds", "--feeds")?;
    if let Some(bundle) = opt_str(args, "bundle") {
        let validated = validate_input_file_path(bundle, "bundle", project.as_deref())?;
        cli.push_path("--bundle", &validated);
    }
    cli.push_bool_flag(args, "dry_run", "--dry-run");

    let (code, val) = run_appsec_json(&engine, &cli.0, false)?;
    Ok(attach_state_metadata(val, &state_dir, Some(code)))
}

fn builtin_ci_template(platform: &str) -> Result<&'static str, String> {
    match platform {
        "github" => Ok(concat!(
            "name: AppSec Security Gate\n",
            "on:\n",
            "  pull_request:\n",
            "  push:\n",
            "    branches: [main]\n",
            "jobs:\n",
            "  appsec-gate:\n",
            "    runs-on: ubuntu-latest\n",
            "    permissions:\n",
            "      contents: read\n",
            "      security-events: write\n",
            "    steps:\n",
            "      - uses: actions/checkout@v4\n",
            "      - name: Run AppSec Cockpit Gate\n",
            "        run: |\n",
            "          mkdir -p \"${RUNNER_TEMP}/appsec-state\"\n",
            "          infra-engine appsec gate --project \"${GITHUB_WORKSPACE}\" --state-dir \"${RUNNER_TEMP}/appsec-state\" --fail-on high --fail-on-kev --fail-on-sla-breach\n",
        )),
        "gitlab" => Ok(concat!(
            "stages:\n",
            "  - security\n",
            "appsec-gate:\n",
            "  stage: security\n",
            "  script:\n",
            "    - mkdir -p /tmp/appsec-state\n",
            "    - infra-engine appsec gate --project \"$CI_PROJECT_DIR\" --state-dir /tmp/appsec-state --fail-on high --fail-on-kev --fail-on-sla-breach\n",
        )),
        other => Err(format!("Unsupported CI platform `{other}`.")),
    }
}

fn write_external_ci_file(path: &Path, contents: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed creating parent directory for `{}`: {e}",
                path.display()
            )
        })?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
        let nofollow = engine::state::unix_o_nofollow();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("Failed writing CI template `{}`: {e}", path.display()))?;
    f.write_all(contents.as_bytes())
        .map_err(|e| format!("Failed writing CI template `{}`: {e}", path.display()))?;
    Ok(())
}

fn handle_ci_init(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    let platform_raw = opt_str(args, "platform").ok_or_else(|| "Missing `platform`.".to_string())?;
    let platform = reject_flag_injection("platform", platform_raw)?;
    let project = opt_str(args, "project")
        .map(engine::validate_project_dir)
        .transpose()?;
    let custody_project = project.as_deref().or(active_root);

    let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
    let out_file = if !dry_run {
        opt_str(args, "out")
            .map(|raw| validate_external_out_path(raw, custody_project))
            .transpose()?
    } else {
        None
    };

    let (template, source_mode) = match engine::locate_engine_local() {
        Ok(Some(eng)) => {
            let cli = vec![
                "ci-init".to_string(),
                "--platform".to_string(),
                platform.clone(),
            ];
            let out = engine::run_infra_appsec(&eng.path, &cli)?;
            if out.exit_code != 0 {
                return Err(format_engine_error(&out));
            }
            (out.stdout, "infra_engine")
        }
        Ok(None) | Err(_) => (builtin_ci_template(&platform)?.to_string(), "builtin_fallback"),
    };

    if let Some(ref dest) = out_file {
        write_external_ci_file(dest, &template)?;
    }

    Ok(json!({
        "ok": true,
        "platform": platform,
        "dry_run": dry_run,
        "project": project,
        "out": out_file,
        "source": source_mode,
        "template": template,
    }))
}

fn handle_cockpit_url(args: &Value) -> Result<Value, String> {
    reap_finished_children();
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
            obj.insert("mcp_app_uri".into(), json!(UI_RESOURCE_URI));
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
            "port": Value::Null,
            "requested_port": requested_port,
            "project": project,
            "state_dir": state_dir,
            "pid_path": pid_path,
            "log_path": log_path,
            "mcp_app_uri": UI_RESOURCE_URI,
        }));
    }

    let engine = engine::ensure_engine(true)?;
    let source = engine::resolve_cockpit_source(&engine.path, Some(&project)).ok_or_else(|| {
        "AppSec Cockpit Web UI assets (`harness/web` + `wasm-ui`) were not found locally. Set `APPSEC_INFRA_SOURCE` or `ACCELERATOR_HOME` to your AI-Infrastructure checkout, or use the Antigravity MCP App (`ui://appsec-cockpit/cockpit.html`) and headless `appsec_*` tools directly."
            .to_string()
    })?;
    let port = pick_cockpit_port(requested_port)?;

    let log_file = engine::create_private_log_file(&log_path)?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("Failed cloning log descriptor: {e}"))?;

    let mut child = Command::new(&engine.path)
        .args(["serve", "serve", "--source"])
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
                obj.insert("mcp_app_uri".into(), json!(UI_RESOURCE_URI));
                if obj.get("pid").is_none_or(Value::is_null) {
                    obj.insert("pid".into(), json!(child_pid));
                }
            }
            track_cockpit_child(state_dir, child);
            return Ok(live);
        }
        if let Ok(Some(exit)) = child.try_wait() {
            let _ = fs::remove_file(&pid_path);
            let tail = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "`infra-engine serve serve` exited prematurely ({exit}): {}",
                tail.lines()
                    .rev()
                    .take(8)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ")
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // Reap/terminate timed-out startup child cleanly so no orphan leaks.
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&pid_path);
    Err(format!(
        "Timed out waiting for Cockpit Web UI on 127.0.0.1:{port}; inspect `{}`.",
        log_path.display()
    ))
}

fn read_pid_from_state(state_dir: &Path) -> Option<u32> {
    if let Ok(raw) = fs::read_to_string(state_dir.join("cockpit.pid"))
        && let Ok(pid) = raw.trim().parse::<u32>()
        && pid > 1
        && pid != std::process::id()
    {
        return Some(pid);
    }
    if let Ok(raw) = fs::read_to_string(state_dir.join("server.json"))
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && let Some(pid_u64) = val.get("pid").and_then(Value::as_u64)
        && let Ok(pid) = u32::try_from(pid_u64)
        && pid > 1
        && pid != std::process::id()
    {
        return Some(pid);
    }
    None
}

fn handle_cockpit_stop(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    reap_finished_children();
    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let project = match explicit_project {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None => active_root
            .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
            .map(Path::to_path_buf),
    };
    let state_dir = match (&project, explicit_state) {
        (Some(p), s) => engine::resolve_state_dir(p, s)?,
        (None, Some(s)) => engine::resolve_threat_intel_state_dir(None, Some(s))?,
        (None, None) => {
            return Err(
                "Provide `project` or `state_dir` to identify the Cockpit instance to stop."
                    .to_string(),
            );
        }
    };

    let force = opt_bool(args, "force").unwrap_or(false);
    let was_live = probe_cockpit_health(&state_dir).is_some();
    let pid_from_disk = read_pid_from_state(&state_dir);

    let tracked_pid = stop_tracked_child(&state_dir, force);

    if probe_cockpit_health(&state_dir).is_some()
        && let Ok(Some(eng)) = engine::locate_engine_local()
    {
        let _ = Command::new(&eng.path)
            .args(["serve", "stop", "--state-dir"])
            .arg(&state_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(unix)]
    {
        if probe_cockpit_health(&state_dir).is_some()
            && let Some(pid) = pid_from_disk
        {
            let sig = if force { "-KILL" } else { "-TERM" };
            let _ = Command::new("kill")
                .args([sig, &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && probe_cockpit_health(&state_dir).is_some() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let still_running = probe_cockpit_health(&state_dir).is_some();
    if !still_running {
        let _ = fs::remove_file(state_dir.join("cockpit.pid"));
        let _ = fs::remove_file(state_dir.join("server.json"));
    }

    let stopped_pid = tracked_pid.or(if was_live { pid_from_disk } else { None });
    let status = if still_running {
        "still_running"
    } else if was_live || tracked_pid.is_some() {
        "stopped"
    } else {
        "already_stopped"
    };

    Ok(json!({
        "ok": !still_running,
        "status": status,
        "running": still_running,
        "stopped_pid": stopped_pid,
        "project": project,
        "state_dir": state_dir,
    }))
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

pub fn is_known_tool(raw_name: &str) -> bool {
    let name = canonical_tool_name(raw_name);
    tools_list()
        .iter()
        .any(|s| s["name"].as_str() == Some(name))
}

fn apply_active_root_default(
    spec: &Value,
    arguments: &Value,
    active_root: Option<&Path>,
) -> Value {
    let Some(root) = active_root.filter(|r| !engine::is_plugin_dir(r) && r.is_dir()) else {
        return arguments.clone();
    };
    let Some(obj) = arguments.as_object() else {
        return arguments.clone();
    };
    let needs_project = spec["inputSchema"]["required"]
        .as_array()
        .is_some_and(|req| req.iter().any(|k| k.as_str() == Some("project")));
    if needs_project && !obj.contains_key("project") {
        let mut cloned = obj.clone();
        cloned.insert("project".to_string(), json!(root.display().to_string()));
        Value::Object(cloned)
    } else {
        arguments.clone()
    }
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
    let effective_args = apply_active_root_default(spec, arguments, active_root);
    validate_args(spec, &effective_args)?;

    match name {
        "appsec_status" => handle_status(&effective_args, active_root),
        "appsec_scan" => handle_scan(&effective_args),
        "appsec_domain_audit" => handle_domain_audit(&effective_args),
        "appsec_redteam" => handle_redteam(&effective_args),
        "appsec_crosswalk" => handle_crosswalk(&effective_args),
        "appsec_sarif" => handle_sarif(&effective_args),
        "appsec_verify_fix" => handle_verify_fix(&effective_args),
        "appsec_remediate" => handle_remediate(&effective_args),
        "appsec_gate" => handle_gate(&effective_args),
        "appsec_portfolio" => handle_portfolio(&effective_args, active_root),
        "appsec_sync_threat_intel" => handle_sync_threat_intel(&effective_args),
        "appsec_ci_init" => handle_ci_init(&effective_args, active_root),
        "appsec_cockpit_url" => handle_cockpit_url(&effective_args),
        "appsec_cockpit_stop" => handle_cockpit_stop(&effective_args, active_root),
        "appsec_ensure_engine" => handle_ensure_engine(&effective_args),
        _ => Err(format!("Unknown MCP tool `{raw_name}`.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn external_out_path_rejects_symlinks_and_relative_ci_init_custody() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        fs::create_dir_all(&proj).unwrap();

        #[cfg(unix)]
        {
            let target = tmp.path().join("victim.txt");
            fs::write(&target, "keep").unwrap();
            let link = tmp.path().join("out.sarif");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let err = validate_external_out_path(link.to_str().unwrap(), Some(&proj)).unwrap_err();
            assert!(err.contains("symlink"));
        }

        // Relative `.github/workflows/appsec.yml` resolves inside `project` and is denied.
        let ci_err = call_tool(
            "appsec_ci_init",
            &json!({
                "platform": "github",
                "project": proj,
                "out": ".github/workflows/appsec.yml",
                "dry_run": false
            }),
            None,
        )
        .unwrap_err();
        assert!(ci_err.contains("inside target repository"));

        // Flag injection blocked.
        let flag_err = call_tool(
            "appsec_scan",
            &json!({ "project": proj, "base": "--help" }),
            None,
        )
        .unwrap_err();
        assert!(flag_err.contains("flag injection"));
    }

    #[test]
    fn cockpit_stop_is_idempotent_when_stopped() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        let ext = tmp.path().join("state");
        fs::create_dir_all(&proj).unwrap();
        let res = call_tool(
            "appsec_cockpit_stop",
            &json!({ "project": proj, "state_dir": ext }),
            None,
        )
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["running"], false);
        assert_eq!(res["status"], "already_stopped");
    }
}
