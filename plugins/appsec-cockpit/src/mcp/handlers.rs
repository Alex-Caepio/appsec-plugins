//! Tool dispatch handlers, path/CLI validation, session pagination cache, CI templates, and Cockpit lifecycle.

use super::schema::{
    DEFAULT_COCKPIT_PORT, UI_PAGE_TOOL_NAME, canonical_tool_name, reject_flag_injection,
    tools_list, validate_args,
};
use super::ui::UI_RESOURCE_URI;
use crate::engine::{
    self, INFRA_ENGINE_RELEASE_URL, INFRA_ENGINE_SHA256, ResolvedEngine, VERSION,
    canonical_or_missing,
};
use crate::hooks::policy::is_sensitive_secret_path_with_roots;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        LazyLock, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_STRUCTURED_BYTES: usize = 768 * 1024;
const MAX_CACHE_ENTRIES: usize = 16;
const DEFAULT_TOOL_TIMEOUT_SECS: u64 = 300;

pub struct ToolExecution {
    pub payload: Value,
    pub summary_note: Option<String>,
}

#[derive(Clone, Default)]
struct CachedEntry {
    state_dir: String,
    project: Option<String>,
    scan_or_gate: Option<Value>,
    portfolio: Option<Value>,
}

#[derive(Default)]
struct SessionCache {
    order: Vec<String>,
    entries: HashMap<String, CachedEntry>,
    latest_scan_key: Option<String>,
    latest_portfolio_key: Option<String>,
}

static SESSION_CACHE: LazyLock<Mutex<SessionCache>> =
    LazyLock::new(|| Mutex::new(SessionCache::default()));

pub fn default_tool_timeout() -> Duration {
    let secs = std::env::var("APPSEC_TOOL_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.clamp(1, 3600))
        .unwrap_or(DEFAULT_TOOL_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

pub fn tool_timeout_for(args: &Value) -> Duration {
    let base = default_tool_timeout();
    if let Some(req_secs) = args.get("timeout").and_then(Value::as_u64) {
        base.max(Duration::from_secs(req_secs.saturating_add(15)))
    } else {
        base
    }
}

fn cache_payload(state_dir: &Path, project: Option<&Path>, is_portfolio: bool, payload: &Value) {
    let key = state_dir.display().to_string();
    let proj_str = project.map(|p| p.display().to_string());
    let mut cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !cache.entries.contains_key(&key) {
        if cache.order.len() >= MAX_CACHE_ENTRIES {
            let oldest = cache.order.remove(0);
            cache.entries.remove(&oldest);
            if cache.latest_scan_key.as_deref() == Some(oldest.as_str()) {
                cache.latest_scan_key = None;
            }
            if cache.latest_portfolio_key.as_deref() == Some(oldest.as_str()) {
                cache.latest_portfolio_key = None;
            }
        }
        cache.order.push(key.clone());
    }
    let entry = cache
        .entries
        .entry(key.clone())
        .or_insert_with(|| CachedEntry {
            state_dir: key.clone(),
            ..CachedEntry::default()
        });
    if proj_str.is_some() {
        entry.project = proj_str;
    } else if entry.project.is_none() {
        entry.project = payload
            .get("project")
            .and_then(Value::as_str)
            .map(str::to_string);
    }
    if is_portfolio {
        entry.portfolio = Some(payload.clone());
        cache.latest_portfolio_key = Some(key);
    } else {
        entry.scan_or_gate = Some(payload.clone());
        cache.latest_scan_key = Some(key);
    }
}

fn lookup_rule_and_file_from_cache(state_dir: &Path, finding_id: &str) -> Option<(String, String)> {
    let key = state_dir.display().to_string();
    let cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = cache.entries.get(&key)?;
    let scan_val = entry.scan_or_gate.as_ref()?;
    let findings = scan_val.get("findings").and_then(Value::as_array)?;
    let f = findings.iter().find(|f| {
        f["id"].as_str() == Some(finding_id)
            || f["digest"].as_str() == Some(finding_id)
            || f["canonical_key"].as_str() == Some(finding_id)
    })?;
    let rule = f["rule_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let file = f["file"]
        .as_str()
        .or_else(|| f["path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some((rule.to_string(), file.to_string()))
}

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
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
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
    if canon.ancestors().any(engine::is_plugin_dir) {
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
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
    {
        return Err(format!(
            "Invalid empty or control-character `{field}` path."
        ));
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
        return Err(format!("Refusing sensitive secret file path in `{field}`."));
    }

    let canon = fs::canonicalize(&abs).map_err(|e| {
        format!(
            "Input file `{field}` (`{}`) is unreadable: {e}",
            abs.display()
        )
    })?;
    if is_sensitive_secret_path_with_roots(&canon.to_string_lossy(), &roots, true) {
        return Err(format!(
            "Refusing symlinked sensitive secret file in `{field}`."
        ));
    }
    let meta = fs::metadata(&canon).map_err(|e| {
        format!(
            "Failed inspecting `{field}` file `{}`: {e}",
            canon.display()
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "Argument `{field}` (`{}`) must be a regular file.",
            canon.display()
        ));
    }
    Ok(canon)
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), String> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err("Tool execution cancelled.".to_string())
    } else {
        Ok(())
    }
}

fn parse_json_or_wrap(raw: &str) -> Value {
    serde_json::from_str::<Value>(raw.trim())
        .unwrap_or_else(|_| json!({ "raw_output": raw.trim() }))
}

fn format_engine_status_error(exit_code: i32, stdout: &str, stderr: &str) -> String {
    if !stderr.trim().is_empty() {
        stderr.trim().to_string()
    } else if !stdout.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        format!("infra-engine appsec exited with status {exit_code}")
    }
}

fn run_appsec_json_with_control(
    engine: &ResolvedEngine,
    cli_args: &[String],
    allow_exit2: bool,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<(i32, Value), String> {
    check_cancelled(cancelled)?;
    let (exit_code, stdout, stderr) =
        engine::run_infra_appsec_with_control(engine, cli_args, timeout, cancelled)?;
    let exit_ok = exit_code == 0 || (allow_exit2 && exit_code == 2);
    if !exit_ok {
        return Err(format_engine_status_error(exit_code, &stdout, &stderr));
    }
    Ok((exit_code, parse_json_or_wrap(&stdout)))
}

fn attach_state_metadata(
    mut val: Value,
    state_dir: &Path,
    project: Option<&Path>,
    exit_code: Option<i32>,
) -> Value {
    if let Some(obj) = val.as_object_mut() {
        obj.entry("state_dir")
            .or_insert_with(|| json!(state_dir.display().to_string()));
        if let Some(proj) = project {
            obj.entry("project")
                .or_insert_with(|| json!(proj.display().to_string()));
        }
        if let Some(code) = exit_code {
            obj.insert("exit_code".to_string(), json!(code));
        }
    }
    val
}

fn severity_rank(sev: &str) -> u8 {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn value_contains_icase(val: &Value, needle_lc: &str) -> bool {
    match val {
        Value::String(s) => s.to_ascii_lowercase().contains(needle_lc),
        Value::Number(n) => n.to_string().to_ascii_lowercase().contains(needle_lc),
        Value::Array(arr) => arr.iter().any(|item| value_contains_icase(item, needle_lc)),
        Value::Object(map) => map.values().any(|v| value_contains_icase(v, needle_lc)),
        _ => false,
    }
}

fn filter_findings_payload(mut val: Value, args: &Value) -> Value {
    let summary_only = opt_bool(args, "summary_only").unwrap_or(false);
    let min_sev = opt_str(args, "min_severity").map(severity_rank);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

    let Some(orig_findings) = val.get("findings").and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let total_findings = orig_findings.len();
    let has_controls = summary_only || min_sev.is_some() || limit.is_some() || offset > 0;
    if !has_controls {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = min_sev {
        orig_findings
            .into_iter()
            .filter(|f| {
                let s = f.get("severity").and_then(Value::as_str).unwrap_or("");
                severity_rank(s) >= min_rank
            })
            .collect()
    } else {
        orig_findings
    };
    let filtered_total = filtered.len();

    let (slice, truncated) = if summary_only {
        (Vec::new(), total_findings > 0)
    } else {
        let start = offset.min(filtered_total);
        let end = match limit {
            Some(lim) => start.saturating_add(lim).min(filtered_total),
            None => filtered_total,
        };
        let is_trunc = start > 0 || end < filtered_total || filtered_total < total_findings;
        (filtered.drain(start..end).collect(), is_trunc)
    };
    let returned = slice.len();

    if let Some(obj) = val.as_object_mut() {
        obj.insert("findings".to_string(), Value::Array(slice));
        obj.insert("total_findings".to_string(), json!(total_findings));
        obj.insert("filtered_findings".to_string(), json!(filtered_total));
        obj.insert("returned_findings".to_string(), json!(returned));
        if offset > 0 {
            obj.insert("offset".to_string(), json!(offset));
        }
        if summary_only {
            obj.insert("summary_only".to_string(), json!(true));
            if let Some(sa) = obj.get_mut("secret_audit").and_then(Value::as_object_mut)
                && let Some(receipts) = sa.get("receipts").and_then(Value::as_array)
            {
                let count = receipts.len();
                sa.insert("receipts_count".to_string(), json!(count));
                sa.insert("receipts".to_string(), json!([]));
            }
        }
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }

    enforce_payload_budget(val)
}

fn filter_named_array_payload(mut val: Value, key: &str, args: &Value) -> Value {
    let summary_only = opt_bool(args, "summary_only").unwrap_or(false);
    let min_sev = opt_str(args, "min_severity").map(severity_rank);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;

    let Some(orig) = val.get(key).and_then(Value::as_array).cloned() else {
        return enforce_payload_budget(val);
    };
    let total = orig.len();
    if !(summary_only || min_sev.is_some() || limit.is_some() || offset > 0) {
        return enforce_payload_budget(val);
    }

    let mut filtered: Vec<Value> = if let Some(min_rank) = min_sev {
        orig.into_iter()
            .filter(|item| {
                let sev = item
                    .get("severity")
                    .or_else(|| item.get("max_severity"))
                    .or_else(|| item.get("risk_level"))
                    .and_then(Value::as_str);
                sev.is_none_or(|s| severity_rank(s) >= min_rank)
            })
            .collect()
    } else {
        orig
    };
    let filtered_total = filtered.len();
    let (slice, truncated) = if summary_only {
        (Vec::new(), total > 0)
    } else {
        let start = offset.min(filtered_total);
        let end = match limit {
            Some(lim) => start.saturating_add(lim).min(filtered_total),
            None => filtered_total,
        };
        (
            filtered.drain(start..end).collect(),
            start > 0 || end < filtered_total || filtered_total < total,
        )
    };
    let returned = slice.len();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(key.to_string(), Value::Array(slice));
        obj.insert(format!("total_{key}"), json!(total));
        obj.insert(format!("returned_{key}"), json!(returned));
        obj.insert("truncated".to_string(), json!(truncated));
        if truncated && key == "projects" {
            obj.insert("ui_page_available".to_string(), json!(true));
        }
    }
    enforce_payload_budget(val)
}

fn shrink_array_to_budget(
    val: &mut Value,
    pointer: &str,
    max_bytes: usize,
) -> Option<(usize, usize)> {
    let orig = val.pointer(pointer).and_then(Value::as_array).cloned()?;
    let total = orig.len();
    if total == 0 {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = total;
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if let Some(arr) = val.pointer_mut(pointer).and_then(Value::as_array_mut) {
            *arr = orig[..mid].to_vec();
        }
        if serde_json::to_vec(val).is_ok_and(|v| v.len() <= max_bytes) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    if let Some(arr) = val.pointer_mut(pointer).and_then(Value::as_array_mut) {
        *arr = orig[..lo].to_vec();
    }
    Some((total, lo))
}

fn enforce_payload_budget(mut val: Value) -> Value {
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return val;
    }

    if let Some((total, kept)) = shrink_array_to_budget(&mut val, "/findings", MAX_STRUCTURED_BYTES)
        && kept < total
        && let Some(obj) = val.as_object_mut()
    {
        obj.entry("total_findings").or_insert_with(|| json!(total));
        obj.insert("returned_findings".to_string(), json!(kept));
        obj.insert("truncated".to_string(), json!(true));
        obj.insert("ui_page_available".to_string(), json!(true));
    }
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return val;
    }

    for ptr in ["/secret_audit/receipts", "/projects", "/controls"] {
        if let Some((total, kept)) = shrink_array_to_budget(&mut val, ptr, MAX_STRUCTURED_BYTES)
            && kept < total
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert("truncated".to_string(), json!(true));
            if ptr != "/controls" {
                obj.insert("ui_page_available".to_string(), json!(true));
            }
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return val;
        }
    }

    for field in ["markdown", "template", "raw_output", "diff", "patch"] {
        if let Some(s) = val.get(field).and_then(Value::as_str).map(str::to_string)
            && s.len() > MAX_STRUCTURED_BYTES / 2
        {
            let suffix = "\n... [truncated to fit 768 KiB MCP budget]";
            let target = (MAX_STRUCTURED_BYTES / 2).saturating_sub(suffix.len());
            let mut end = target.min(s.len());
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            let prefix = &s[..end];
            if let Some(obj) = val.as_object_mut() {
                obj.insert(field.to_string(), json!(format!("{prefix}{suffix}")));
                obj.insert("truncated".to_string(), json!(true));
            }
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return val;
        }
    }
    val
}

fn cap_sarif_budget(mut val: Value) -> (Value, bool) {
    if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
        return (val, false);
    }
    let runs_len = val
        .get("runs")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut trimmed = false;
    for idx in 0..runs_len {
        let ptr = format!("/runs/{idx}/results");
        if let Some((total, kept)) = shrink_array_to_budget(&mut val, &ptr, MAX_STRUCTURED_BYTES)
            && kept < total
        {
            trimmed = true;
        }
        if serde_json::to_vec(&val).is_ok_and(|v| v.len() <= MAX_STRUCTURED_BYTES) {
            return (val, trimmed);
        }
    }
    (val, trimmed)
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

fn parse_content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            val.trim().parse::<usize>().ok()
        } else {
            None
        }
    })
}

fn http_response_complete(buf: &[u8]) -> bool {
    let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&buf[..sep]) else {
        return false;
    };
    let body = &buf[sep + 4..];
    if let Some(len) = parse_content_length(head) {
        return body.len() >= len;
    }
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    is_chunked && decode_chunked_body(body).is_some()
}

fn read_http_response(stream: &mut TcpStream) -> Option<Vec<u8>> {
    const MAX_HTTP_BYTES: usize = 128 * 1024;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    while resp.len() < MAX_HTTP_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_BYTES - resp.len());
                resp.extend_from_slice(&chunk[..take]);
                if http_response_complete(&resp) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                if resp.is_empty() {
                    return None;
                }
                break;
            }
        }
    }
    Some(resp)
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
    } else if let Some(len) = parse_content_length(head) {
        let capped = &raw_body[..len.min(raw_body.len())];
        serde_json::from_slice::<Value>(capped).ok()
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
    let req =
        format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let resp = read_http_response(&mut stream)?;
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

fn handle_status(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    reap_finished_children();
    let explicit_project = opt_str(args, "project");
    let explicit_state = opt_str(args, "state_dir");
    let project = match explicit_project {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None if explicit_state.is_none() => active_root
            .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
            .map(Path::to_path_buf),
        None => None,
    };
    let state_dir = match (&project, explicit_state) {
        (Some(p), s) => Some(engine::resolve_state_dir(p, s)?),
        (None, Some(s)) => Some(engine::resolve_threat_intel_state_dir(None, Some(s))?),
        (None, None) => None,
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
            match run_appsec_json_with_control(eng, &cli.0, false, timeout, cancelled) {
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

fn handle_scan(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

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

    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, false, timeout, cancelled)?;
    if opt_str(args, "format") == Some("sarif") {
        let (capped, trimmed) = cap_sarif_budget(val);
        let note = format!(
            "state_dir={}, exit_code={code}{}",
            state_dir.display(),
            if trimmed {
                ", sarif_results_truncated=true"
            } else {
                ""
            }
        );
        return Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        });
    }
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    cache_payload(&state_dir, Some(&project), false, &enriched);
    Ok(ToolExecution {
        payload: filter_findings_payload(enriched, args),
        summary_note: None,
    })
}

fn handle_domain_audit(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

    let mut cli = CliArgs::new("domain-audit");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    cli.push_safe_str(args, "mode", "--mode")?;

    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, false, timeout, cancelled)?;
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(enforce_payload_budget(enriched))
}

fn handle_redteam(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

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
    if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
        cli.push_raw("--timeout");
        cli.push_raw(t.to_string());
    }
    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, false, timeout, cancelled)?;
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(enforce_payload_budget(enriched))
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

fn handle_crosswalk(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

    let mut cli = CliArgs::new("crosswalk");
    cli.push_path("--project", &project);
    cli.push_path("--state-dir", &state_dir);
    if let Some(asvs) = opt_str(args, "standard").or_else(|| opt_str(args, "asvs_version")) {
        cli.push_raw("--standard");
        cli.push_raw(normalize_asvs_standard(asvs)?);
    }
    cli.push_safe_str(args, "framework", "--framework")?;
    cli.push_safe_str(args, "format", "--format")?;

    let engine = engine::ensure_engine(true)?;
    let (exit_code, stdout, stderr) =
        engine::run_infra_appsec_with_control(&engine, &cli.0, timeout, cancelled)?;
    if exit_code != 0 {
        return Err(format_engine_status_error(exit_code, &stdout, &stderr));
    }
    if opt_str(args, "format") == Some("md") {
        Ok(enforce_payload_budget(json!({
            "ok": true,
            "format": "md",
            "project": project,
            "state_dir": state_dir,
            "markdown": stdout,
        })))
    } else {
        let enriched = attach_state_metadata(
            parse_json_or_wrap(&stdout),
            &state_dir,
            Some(&project),
            Some(exit_code),
        );
        Ok(filter_named_array_payload(enriched, "controls", args))
    }
}

fn handle_sarif(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

    let mut cli = CliArgs::new("sarif");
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
    cli.push_repeated_list(args, "presets", "--preset")?;
    cli.push_safe_str(args, "standard", "--standard")?;

    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, Some(&project)))
        .transpose()?;
    if let Some(ref p) = out_file {
        cli.push_path("--out", p);
    }

    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, false, timeout, cancelled)?;
    if let Some(p) = out_file {
        Ok(ToolExecution {
            payload: enforce_payload_budget(json!({
                "ok": true,
                "out": p,
                "state_dir": state_dir,
                "exit_code": code,
                "summary": val,
            })),
            summary_note: None,
        })
    } else {
        let (capped, trimmed) = cap_sarif_budget(val);
        let note = format!(
            "state_dir={}, exit_code={code}{}",
            state_dir.display(),
            if trimmed {
                ", sarif_results_truncated=true"
            } else {
                ""
            }
        );
        Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        })
    }
}

fn lookup_rule_and_file_from_scan(
    engine: &ResolvedEngine,
    project: &Path,
    state_dir: &Path,
    finding_id: &str,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<(String, String), String> {
    if let Some(hit) = lookup_rule_and_file_from_cache(state_dir, finding_id) {
        return Ok(hit);
    }
    let mut scan_cli = CliArgs::new("scan");
    scan_cli.push_path("--project", project);
    scan_cli.push_path("--state-dir", state_dir);
    let (code, scan_val) =
        run_appsec_json_with_control(engine, &scan_cli.0, false, timeout, cancelled)?;
    let enriched = attach_state_metadata(scan_val.clone(), state_dir, Some(project), Some(code));
    cache_payload(state_dir, Some(project), false, &enriched);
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
        .ok_or_else(|| {
            "Matched finding has no `rule_id`; pass `rule_id` explicitly.".to_string()
        })?;
    let file = f["file"]
        .as_str()
        .or_else(|| f["path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Matched finding has no `file`; pass `file` explicitly.".to_string())?;
    Ok((rule.to_string(), file.to_string()))
}

fn handle_verify_fix(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

    let finding_id = opt_str(args, "finding_id")
        .map(|s| reject_flag_injection("finding_id", s))
        .transpose()?;
    let explicit_pair = match (opt_str(args, "rule_id"), opt_str(args, "file")) {
        (Some(r), Some(f)) => Some((
            reject_flag_injection("rule_id", r)?,
            reject_flag_injection("file", f)?,
        )),
        (None, None) => {
            if finding_id.is_none() {
                return Err(
                    "Provide `rule_id` and `file`, or `finding_id` to look them up.".to_string(),
                );
            }
            None
        }
        _ => {
            return Err("Both `rule_id` and `file` are required together.".to_string());
        }
    };

    let mut suffix_cli = CliArgs::new("verify-fix");
    suffix_cli.push_safe_str(args, "target", "--target")?;
    suffix_cli.push_safe_str(args, "commit", "--commit")?;
    if let Some(t) = args.get("timeout").and_then(Value::as_u64) {
        suffix_cli.push_raw("--timeout");
        suffix_cli.push_raw(t.to_string());
    }

    let mut resolved_engine: Option<ResolvedEngine> = None;
    let (rule_id, file) = match explicit_pair {
        Some(pair) => pair,
        None => {
            let fid = finding_id
                .as_deref()
                .ok_or_else(|| "Missing `finding_id`.".to_string())?;
            if let Some(hit) = lookup_rule_and_file_from_cache(&state_dir, fid) {
                hit
            } else {
                let eng = engine::ensure_engine(true)?;
                let hit = lookup_rule_and_file_from_scan(
                    &eng, &project, &state_dir, fid, timeout, cancelled,
                )?;
                resolved_engine = Some(eng);
                hit
            }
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
    cli.0.extend(suffix_cli.0.into_iter().skip(1));

    let engine = match resolved_engine {
        Some(eng) => eng,
        None => engine::ensure_engine(true)?,
    };
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, true, timeout, cancelled)?;
    let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
    Ok(enforce_payload_budget(enriched))
}

fn handle_remediate(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let raw_finding =
        opt_str(args, "finding_id").ok_or_else(|| "Missing `finding_id`.".to_string())?;
    let finding_id = reject_flag_injection("finding_id", raw_finding)?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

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

    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, true, timeout, cancelled)?;
    if let Some(p) = out_file {
        Ok(enforce_payload_budget(json!({
            "ok": code == 0,
            "exit_code": code,
            "project": project,
            "out": p,
            "state_dir": state_dir,
            "result": val,
        })))
    } else {
        let enriched = attach_state_metadata(val, &state_dir, Some(&project), Some(code));
        Ok(enforce_payload_budget(enriched))
    }
}

fn handle_gate(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<ToolExecution, String> {
    check_cancelled(cancelled)?;
    let project = engine::validate_project_dir(
        opt_str(args, "project").ok_or_else(|| "Missing `project`.".to_string())?,
    )?;
    let state_dir = engine::resolve_state_dir(&project, opt_str(args, "state_dir"))?;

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

    let engine = engine::ensure_engine(true)?;
    let (code, mut val) = run_appsec_json_with_control(&engine, &cli.0, true, timeout, cancelled)?;
    if opt_str(args, "format") == Some("sarif") {
        let (capped, trimmed) = cap_sarif_budget(val);
        let note = format!(
            "exit_code={code}, gate_passed={}, blocked={}, state_dir={}{}",
            code == 0,
            code == 2,
            state_dir.display(),
            if trimmed {
                ", sarif_results_truncated=true"
            } else {
                ""
            }
        );
        return Ok(ToolExecution {
            payload: capped,
            summary_note: Some(note),
        });
    }

    if let Some(obj) = val.as_object_mut() {
        obj.insert("exit_code".into(), json!(code));
        obj.insert("gate_passed".into(), json!(code == 0));
        obj.insert("blocked".into(), json!(code == 2));
        obj.insert("state_dir".into(), json!(state_dir.display().to_string()));
        obj.entry("project")
            .or_insert_with(|| json!(project.display().to_string()));
    }
    cache_payload(&state_dir, Some(&project), false, &val);
    Ok(ToolExecution {
        payload: filter_findings_payload(val, args),
        summary_note: None,
    })
}

fn handle_portfolio(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let mut raw_projects = opt_string_list(args, "projects")?;
    if let Some(single) = opt_str(args, "project") {
        raw_projects.push(reject_flag_injection("project", single)?);
    }
    if raw_projects.is_empty()
        && opt_str(args, "state_dir").is_none()
        && let Some(root) = active_root.filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
    {
        raw_projects.push(root.display().to_string());
    }

    let mut projects: Vec<PathBuf> = Vec::with_capacity(raw_projects.len());
    for raw in &raw_projects {
        let canon = engine::validate_project_dir(raw)?;
        if !projects.contains(&canon) {
            projects.push(canon);
        }
    }
    let state_dir = engine::resolve_portfolio_state_dir(&projects, opt_str(args, "state_dir"))?;

    if projects.is_empty() && opt_str(args, "state_dir").is_none() {
        let engine_ready = engine::locate_engine_local()?.is_some();
        return Ok(json!({
            "ok": true,
            "projects_total": 0,
            "projects": [],
            "needs_project_selection": true,
            "engine_ready": engine_ready,
            "state_dir": state_dir,
        }));
    }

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

    let engine = engine::ensure_engine(true)?;
    let (exit_code, stdout, stderr) =
        engine::run_infra_appsec_with_control(&engine, &cli.0, timeout, cancelled)?;
    if exit_code != 0 {
        return Err(format_engine_status_error(exit_code, &stdout, &stderr));
    }
    if opt_str(args, "format") == Some("md") {
        Ok(enforce_payload_budget(json!({
            "ok": true,
            "format": "md",
            "state_dir": state_dir,
            "markdown": stdout,
        })))
    } else {
        let enriched = attach_state_metadata(
            parse_json_or_wrap(&stdout),
            &state_dir,
            projects.first().map(PathBuf::as_path),
            Some(exit_code),
        );
        cache_payload(
            &state_dir,
            projects.first().map(PathBuf::as_path),
            true,
            &enriched,
        );
        Ok(filter_named_array_payload(enriched, "projects", args))
    }
}

fn handle_sync_threat_intel(
    args: &Value,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let project = opt_str(args, "project")
        .map(engine::validate_project_dir)
        .transpose()?;
    let state_dir =
        engine::resolve_threat_intel_state_dir(project.as_deref(), opt_str(args, "state_dir"))?;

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

    let engine = engine::ensure_engine(true)?;
    let (code, val) = run_appsec_json_with_control(&engine, &cli.0, false, timeout, cancelled)?;
    Ok(attach_state_metadata(
        val,
        &state_dir,
        project.as_deref(),
        Some(code),
    ))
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
            "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n",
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

fn handle_ci_init(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let platform_raw =
        opt_str(args, "platform").ok_or_else(|| "Missing `platform`.".to_string())?;
    let platform = reject_flag_injection("platform", platform_raw)?;
    let project = opt_str(args, "project")
        .map(engine::validate_project_dir)
        .transpose()?;
    let custody_project = project.as_deref().or(active_root);

    let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path(raw, custody_project))
        .transpose()?;

    let (template, source_mode) = match engine::locate_engine_local() {
        Ok(Some(eng)) => {
            let cli = vec![
                "ci-init".to_string(),
                "--platform".to_string(),
                platform.clone(),
            ];
            let (exit_code, stdout, stderr) =
                engine::run_infra_appsec_with_control(&eng, &cli, timeout, cancelled)?;
            if exit_code != 0 {
                return Err(format_engine_status_error(exit_code, &stdout, &stderr));
            }
            (stdout, "infra_engine")
        }
        Ok(None) | Err(_) => (
            builtin_ci_template(&platform)?.to_string(),
            "builtin_fallback",
        ),
    };

    if !dry_run && let Some(ref dest) = out_file {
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

fn handle_cockpit_url(args: &Value, cancelled: Option<&AtomicBool>) -> Result<Value, String> {
    check_cancelled(cancelled)?;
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
        if cancelled.is_some_and(|c| c.load(Ordering::Relaxed)) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&pid_path);
            return Err("Tool execution cancelled.".to_string());
        }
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
        None if explicit_state.is_none() => active_root
            .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
            .map(Path::to_path_buf),
        None => None,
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

fn handle_ensure_engine(args: &Value, cancelled: Option<&AtomicBool>) -> Result<Value, String> {
    check_cancelled(cancelled)?;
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

fn handle_ui_findings_page(args: &Value, active_root: Option<&Path>) -> Result<Value, String> {
    let kind = opt_str(args, "kind").unwrap_or("findings");
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 200) as usize;
    let search_lc = opt_str(args, "search").map(str::to_ascii_lowercase);
    let min_sev = opt_str(args, "severity")
        .filter(|s| !s.eq_ignore_ascii_case("all"))
        .map(severity_rank);

    let explicit_state = opt_str(args, "state_dir");
    let proj_opt = match opt_str(args, "project") {
        Some(p) => Some(engine::validate_project_dir(p)?),
        None if explicit_state.is_none() => active_root
            .filter(|r| !engine::is_plugin_dir(r) && r.is_dir())
            .map(Path::to_path_buf),
        None => None,
    };

    let resolved_state = match (explicit_state, proj_opt.as_deref()) {
        (Some(sd), proj) => engine::resolve_threat_intel_state_dir(proj, Some(sd)).ok(),
        (None, Some(proj)) => engine::peek_existing_state_dir(proj),
        (None, None) => None,
    };

    let cache = SESSION_CACHE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let entry = resolved_state
        .as_ref()
        .and_then(|sd| cache.entries.get(&sd.display().to_string()))
        .or_else(|| {
            proj_opt.as_ref().and_then(|proj| {
                let p_str = proj.display().to_string();
                cache.order.iter().rev().find_map(|k| {
                    let e = cache.entries.get(k)?;
                    let has_kind = match kind {
                        "portfolio" => e.portfolio.is_some(),
                        _ => e.scan_or_gate.is_some(),
                    };
                    if has_kind && e.project.as_deref() == Some(p_str.as_str()) {
                        Some(e)
                    } else {
                        None
                    }
                })
            })
        })
        .or_else(|| {
            let key = if kind == "portfolio" {
                cache.latest_portfolio_key.as_ref()
            } else {
                cache.latest_scan_key.as_ref()
            };
            key.and_then(|k| cache.entries.get(k))
        });

    let Some(entry) = entry else {
        return Ok(json!({
            "ok": true,
            "kind": kind,
            "cached": false,
            "total": 0,
            "filtered_total": 0,
            "offset": offset,
            "limit": limit,
            "has_more": false,
            "items": [],
        }));
    };

    let source_items: Vec<Value> = match kind {
        "secret_receipts" => entry
            .scan_or_gate
            .as_ref()
            .and_then(|v| v.pointer("/secret_audit/receipts"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        "portfolio" => entry
            .portfolio
            .as_ref()
            .and_then(|v| v.get("projects"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        _ => entry
            .scan_or_gate
            .as_ref()
            .and_then(|v| v.get("findings"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    };
    let total = source_items.len();

    let filtered: Vec<Value> = source_items
        .into_iter()
        .filter(|item| {
            if let Some(min_rank) = min_sev {
                let item_sev = item
                    .get("severity")
                    .or_else(|| item.get("max_severity"))
                    .or_else(|| item.get("risk_level"))
                    .and_then(Value::as_str);
                if item_sev.is_some_and(|s| severity_rank(s) < min_rank)
                    || (kind == "findings" && item_sev.is_none())
                {
                    return false;
                }
            }
            if let Some(ref needle) = search_lc {
                return value_contains_icase(item, needle);
            }
            true
        })
        .collect();

    let filtered_total = filtered.len();
    let start = offset.min(filtered_total);
    let end = start.saturating_add(limit).min(filtered_total);
    let items: Vec<Value> = filtered[start..end].to_vec();

    Ok(enforce_payload_budget(json!({
        "ok": true,
        "kind": kind,
        "cached": true,
        "state_dir": entry.state_dir,
        "project": entry.project,
        "total": total,
        "filtered_total": filtered_total,
        "offset": start,
        "limit": limit,
        "has_more": end < filtered_total,
        "items": items,
    })))
}

pub fn is_known_tool(raw_name: &str) -> bool {
    let name = canonical_tool_name(raw_name);
    tools_list()
        .iter()
        .any(|s| s["name"].as_str() == Some(name))
}

fn apply_active_root_default(spec: &Value, arguments: &Value, active_root: Option<&Path>) -> Value {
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

pub fn call_tool_for_transport(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<ToolExecution, String> {
    let name = canonical_tool_name(raw_name);
    let specs = tools_list();
    let spec = specs
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .ok_or_else(|| format!("Unknown MCP tool `{raw_name}`."))?;
    let effective_args = apply_active_root_default(spec, arguments, active_root);
    validate_args(spec, &effective_args)?;

    let wrap = |res: Result<Value, String>| {
        res.map(|payload| ToolExecution {
            payload,
            summary_note: None,
        })
    };

    match name {
        "appsec_status" => wrap(handle_status(
            &effective_args,
            active_root,
            timeout,
            cancelled,
        )),
        "appsec_scan" => handle_scan(&effective_args, timeout, cancelled),
        "appsec_domain_audit" => wrap(handle_domain_audit(&effective_args, timeout, cancelled)),
        "appsec_redteam" => wrap(handle_redteam(&effective_args, timeout, cancelled)),
        "appsec_crosswalk" => wrap(handle_crosswalk(&effective_args, timeout, cancelled)),
        "appsec_sarif" => handle_sarif(&effective_args, timeout, cancelled),
        "appsec_verify_fix" => wrap(handle_verify_fix(&effective_args, timeout, cancelled)),
        "appsec_remediate" => wrap(handle_remediate(&effective_args, timeout, cancelled)),
        "appsec_gate" => handle_gate(&effective_args, timeout, cancelled),
        "appsec_portfolio" => wrap(handle_portfolio(
            &effective_args,
            active_root,
            timeout,
            cancelled,
        )),
        "appsec_sync_threat_intel" => wrap(handle_sync_threat_intel(
            &effective_args,
            timeout,
            cancelled,
        )),
        "appsec_ci_init" => wrap(handle_ci_init(
            &effective_args,
            active_root,
            timeout,
            cancelled,
        )),
        "appsec_cockpit_url" => wrap(handle_cockpit_url(&effective_args, cancelled)),
        "appsec_cockpit_stop" => wrap(handle_cockpit_stop(&effective_args, active_root)),
        "appsec_ensure_engine" => wrap(handle_ensure_engine(&effective_args, cancelled)),
        _ if name == UI_PAGE_TOOL_NAME => {
            wrap(handle_ui_findings_page(&effective_args, active_root))
        }
        _ => Err(format!("Unknown MCP tool `{raw_name}`.")),
    }
}

pub fn call_tool_with_control(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    call_tool_for_transport(raw_name, arguments, active_root, timeout, cancelled)
        .map(|exec| exec.payload)
}

pub fn call_tool(
    raw_name: &str,
    arguments: &Value,
    active_root: Option<&Path>,
) -> Result<Value, String> {
    call_tool_with_control(
        raw_name,
        arguments,
        active_root,
        default_tool_timeout(),
        None,
    )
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

        // Relative `.github/workflows/appsec.yml` resolves inside `project` and is denied even in dry_run.
        for dry in [false, true] {
            let ci_err = call_tool(
                "appsec_ci_init",
                &json!({
                    "platform": "github",
                    "project": proj,
                    "out": ".github/workflows/appsec.yml",
                    "dry_run": dry
                }),
                None,
            )
            .unwrap_err();
            assert!(ci_err.contains("inside target repository"));
        }

        // Nested directory inside plugin checkout is denied.
        let nested_plugin = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mcp/evil.yml");
        let plug_err =
            validate_external_out_path(nested_plugin.to_str().unwrap(), None).unwrap_err();
        assert!(plug_err.contains("inside plugin directory"));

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
    fn cockpit_stop_is_idempotent_when_stopped_and_respects_standalone_state_dir() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        let other = tmp.path().join("other-repo");
        let ext = tmp.path().join("state");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&other).unwrap();
        let res = call_tool(
            "appsec_cockpit_stop",
            &json!({ "project": proj, "state_dir": ext }),
            None,
        )
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["running"], false);
        assert_eq!(res["status"], "already_stopped");

        // Passing explicit state_dir without project must not attribute active_root as project.
        let res2 = call_tool(
            "appsec_cockpit_stop",
            &json!({ "state_dir": ext }),
            Some(&other),
        )
        .unwrap();
        assert!(res2["project"].is_null());
    }

    #[test]
    fn sarif_budget_preserves_clean_root_and_ui_page_filters_cached_findings() {
        let huge_results: Vec<Value> = (0..1200)
            .map(|i| {
                json!({
                    "ruleId": format!("rule.{i}"),
                    "level": "warning",
                    "message": { "text": "x".repeat(900) }
                })
            })
            .collect();
        let sarif = json!({
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{ "results": huge_results }]
        });
        let (capped, trimmed) = cap_sarif_budget(sarif);
        assert!(trimmed);
        assert_eq!(capped["version"], "2.1.0");
        assert!(capped.get("state_dir").is_none());
        assert!(capped.get("exit_code").is_none());
        assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_STRUCTURED_BYTES);

        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("cached-repo");
        let sd = tmp.path().join("cached-state");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&sd).unwrap();
        let scan_payload = json!({
            "ok": true,
            "project": proj,
            "state_dir": sd,
            "findings_count": 3,
            "findings": [
                {"id": "f1", "rule_id": "sql.inj", "severity": "critical", "file": "a.rs"},
                {"id": "f2", "rule_id": "xss.dom", "severity": "high", "file": "b.ts"},
                {"id": "f3", "rule_id": "info.note", "severity": "low", "file": "c.py"}
            ]
        });
        cache_payload(&sd, Some(&proj), false, &scan_payload);
        let page = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({
                "state_dir": sd,
                "kind": "findings",
                "severity": "high",
                "search": "xss",
                "offset": 0,
                "limit": 10
            }),
            None,
        )
        .unwrap();
        assert_eq!(page["total"], 3);
        assert_eq!(page["filtered_total"], 1);
        assert_eq!(page["items"][0]["id"], "f2");
    }

    #[test]
    fn http_health_reader_stops_immediately_at_content_length() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf);
            let body = r#"{"ok":true,"instance":"inst-1"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.flush().unwrap();
            // Intentionally keep socket open briefly to verify client doesn't block for read timeout.
            std::thread::sleep(Duration::from_millis(250));
        });

        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(1200)))
            .unwrap();
        client
            .write_all(b"GET /api/health HTTP/1.1\r\n\r\n")
            .unwrap();
        let started = Instant::now();
        let raw = read_http_response(&mut client).unwrap();
        assert!(started.elapsed() < Duration::from_millis(180));
        let body = parse_http_json_body(&raw).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["instance"], "inst-1");
        server.join().unwrap();
    }
}
