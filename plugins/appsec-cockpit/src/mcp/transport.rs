//! Stdio JSON-RPC 2.0 transport with concurrent tool workers, cancellation,
//! progress notifications, `roots/list` discovery, MCP Apps `resources/*`, and size caps.

use super::handlers::{
    ToolExecution, call_tool_for_transport_with_progress, is_known_tool, tool_timeout_for,
};
use super::schema::{SUPPORTED_PROTOCOL_VERSIONS, canonical_tool_name, tools_list};
use super::ui::{read_resource, resources_list};
use crate::engine::{self, ChildProgressCallback, VERSION};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_RPC_LINE_BYTES: usize = 8 * 1024 * 1024;
const MAX_COMPACT_CONTENT_BYTES: usize = 16 * 1024;
const MAX_CALL_TOOL_RESULT_BYTES: usize = 950 * 1024;
const MAX_CONCURRENT_TOOL_CALLS: usize = 16;

fn valid_jsonrpc_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

fn send_json_locked<W: Write>(writer: &Mutex<W>, value: &Value) -> Result<(), String> {
    let line = serde_json::to_string(value).map_err(|e| format!("JSON encode failed: {e}"))?;
    let mut outgoing = writer
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    outgoing
        .write_all(line.as_bytes())
        .and_then(|_| outgoing.write_all(b"\n"))
        .and_then(|_| outgoing.flush())
        .map_err(|e| format!("MCP stdout write failed: {e}"))
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

fn rpc_error_with_data(id: Value, code: i64, message: impl Into<String>, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into(), "data": data }
    })
}

fn err_result(msg: impl Into<String>) -> Value {
    const SUFFIX: &str = "\n... [error truncated]";
    let raw = msg.into();
    let mut cap = MAX_CALL_TOOL_RESULT_BYTES.saturating_sub(256);
    loop {
        let text = truncate_utf8_with_suffix(&raw, cap, SUFFIX);
        let res = json!({
            "content": [{ "type": "text", "text": text }],
            "isError": true
        });
        if serde_json::to_vec(&res).is_ok_and(|v| v.len() <= MAX_CALL_TOOL_RESULT_BYTES) {
            return res;
        }
        if cap <= SUFFIX.len() {
            return json!({
                "content": [{ "type": "text", "text": "Tool error truncated to fit MCP response budget." }],
                "isError": true
            });
        }
        cap /= 2;
    }
}

fn discard_until_newline<R: BufRead>(reader: &mut R) -> Result<(), String> {
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("MCP stdin read failed: {e}")),
        };
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_file_uri_str(uri: &str, windows_style: bool) -> Option<String> {
    if uri.contains('\0') {
        return None;
    }
    let uri_bytes = uri.as_bytes();
    if uri_bytes.len() <= 7 || !uri_bytes[..7].eq_ignore_ascii_case(b"file://") {
        return None;
    }
    let after_scheme = &uri[7..];
    let after_bytes = after_scheme.as_bytes();
    let rest = if after_bytes.len() >= 9
        && after_bytes[..9].eq_ignore_ascii_case(b"localhost")
        && matches!(after_bytes.get(9), Some(b'/' | b'\\'))
    {
        &after_scheme[9..]
    } else {
        after_scheme
    };

    if rest.starts_with('/') || (windows_style && rest.starts_with('\\')) {
        let decoded = percent_decode(rest);
        if decoded.contains('\0') {
            return None;
        }
        if windows_style {
            let norm = decoded.replace('\\', "/");
            let unc_tail = if norm
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("//?/unc/"))
            {
                Some(&norm[8..])
            } else if norm
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("/?/unc/"))
            {
                Some(&norm[7..])
            } else {
                None
            };
            if let Some(unc_tail) = unc_tail {
                let clean = unc_tail.trim_start_matches('/');
                let mut parts = clean.split('/').filter(|s| !s.is_empty());
                if parts.next().is_some() && parts.next().is_some() {
                    return Some(format!("//{clean}"));
                }
                return None;
            }
            let trimmed_q = norm
                .strip_prefix("//?/")
                .or_else(|| norm.strip_prefix("/?/"))
                .unwrap_or(norm.as_str());
            let tb = trimmed_q.as_bytes();
            if tb.len() >= 2 && tb[0].is_ascii_alphabetic() && tb[1] == b':' {
                if tb.get(2).is_none_or(|&b| b == b'/') {
                    return Some(trimmed_q.to_string());
                }
                return None;
            }
            let nb = norm.as_bytes();
            if nb.len() >= 3 && nb[0] == b'/' && nb[1].is_ascii_alphabetic() && nb[2] == b':' {
                if nb.get(3).is_none_or(|&b| b == b'/') {
                    return Some(norm[1..].to_string());
                }
                return None;
            }
            if let Some(unc_tail) = norm.strip_prefix("//") {
                let clean = unc_tail.trim_start_matches('/');
                let mut parts = clean.split('/').filter(|s| !s.is_empty());
                if parts.next().is_some() && parts.next().is_some() {
                    return Some(format!("//{clean}"));
                }
                return None;
            }
        }
        return Some(decoded);
    }

    if !windows_style {
        return None;
    }

    let decoded = percent_decode(rest);
    if decoded.contains('\0') {
        return None;
    }
    let norm = decoded.replace('\\', "/");
    let nb = norm.as_bytes();
    if nb.len() >= 2 && nb[0].is_ascii_alphabetic() && nb[1] == b':' {
        if nb.get(2).is_none_or(|&b| b == b'/') {
            return Some(decoded);
        }
        return None;
    }

    let clean = norm.trim_start_matches('/');
    let mut parts = clean.splitn(3, '/');
    let server = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    if !server.is_empty() && !share.is_empty() {
        return Some(format!("//{clean}"));
    }
    None
}

fn parse_file_uri(uri: &str) -> Option<PathBuf> {
    let path_str = normalize_file_uri_str(uri, cfg!(windows))?;
    let pb = PathBuf::from(path_str);
    if pb.is_dir() && !engine::is_plugin_dir(&pb) {
        Some(fs::canonicalize(&pb).unwrap_or(pb))
    } else {
        None
    }
}

fn negotiate_protocol_version(requested: Option<&Value>) -> Result<&'static str, String> {
    match requested {
        None | Some(Value::Null) => Ok(SUPPORTED_PROTOCOL_VERSIONS[0]),
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            if let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == trimmed) {
                Ok(matched)
            } else {
                Ok(SUPPORTED_PROTOCOL_VERSIONS[0])
            }
        }
        _ => Err("Invalid protocolVersion".to_string()),
    }
}

fn check_list_params(params: &Value, method: &str) -> Option<String> {
    let allowed_keys: BTreeSet<&str> = ["_meta", "cursor"].into_iter().collect();
    if let Some(map) = params.as_object() {
        if map.keys().any(|k| !allowed_keys.contains(k.as_str())) {
            return Some(format!("Unexpected {method} parameter"));
        }
        if let Some(cursor) = map.get("cursor")
            && !cursor.is_null()
            && cursor.as_str().is_none_or(|s| !s.trim().is_empty())
        {
            return Some(format!("Unsupported cursor for `{method}`."));
        }
    }
    None
}

fn truncate_utf8_with_suffix(text: &str, max_bytes: usize, suffix: &str) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    if max_bytes < suffix.len() {
        return String::new();
    }
    let keep = max_bytes - suffix.len();
    let mut end = keep.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &text[..end];
    format!("{prefix}{suffix}")
}

fn summarize_tool_payload(tool_name: &str, payload: &Value, note: Option<&str>) -> String {
    let mut lines = Vec::new();
    let mut head = format!("[{tool_name}]");
    if let Some(ok) = payload.get("ok").and_then(Value::as_bool) {
        head.push_str(&format!(" ok={ok}"));
    }
    if let Some(blocked) = payload.get("blocked").and_then(Value::as_bool) {
        head.push_str(&format!(" blocked={blocked}"));
    }
    if let Some(code) = payload.get("exit_code").and_then(Value::as_i64) {
        head.push_str(&format!(" exit_code={code}"));
    }
    if let Some(extra) = note.filter(|s| !s.trim().is_empty()) {
        head.push_str(&format!(" ({extra})"));
    }
    lines.push(head);

    if let Some(proj) = payload.get("project").and_then(Value::as_str) {
        lines.push(format!("project: {proj}"));
    }
    if let Some(sd) = payload.get("state_dir").and_then(Value::as_str) {
        lines.push(format!("state_dir: {sd}"));
    }

    if payload.get("version").and_then(Value::as_str) == Some("2.1.0")
        && let Some(runs) = payload.get("runs").and_then(Value::as_array)
    {
        let mut total_results = 0usize;
        let mut samples = Vec::new();
        for run in runs {
            if let Some(results) = run.get("results").and_then(Value::as_array) {
                total_results += results.len();
                for res in results.iter().take(5usize.saturating_sub(samples.len())) {
                    let rule = res
                        .get("ruleId")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    let level = res
                        .get("level")
                        .and_then(Value::as_str)
                        .unwrap_or("warning");
                    let uri = res
                        .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                        .and_then(Value::as_str)
                        .unwrap_or("-");
                    let line = res
                        .pointer("/locations/0/physicalLocation/region/startLine")
                        .and_then(Value::as_u64);
                    let loc = match line {
                        Some(l) => format!("{uri}:{l}"),
                        None => uri.to_string(),
                    };
                    samples.push(format!("  - [{level}] {rule} @ {loc}"));
                }
            }
        }
        lines.push(format!(
            "sarif_runs: {}, total_results: {total_results}",
            runs.len()
        ));
        lines.extend(samples);
    }

    if let Some(findings) = payload.get("findings").and_then(Value::as_array) {
        let total = payload
            .get("total_findings")
            .or_else(|| payload.get("findings_count"))
            .and_then(Value::as_u64)
            .unwrap_or(findings.len() as u64);
        let mut crit = 0usize;
        let mut high = 0usize;
        let mut med = 0usize;
        let mut low = 0usize;
        for f in findings {
            match f
                .get("severity")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("critical") => crit += 1,
                Some("high") => high += 1,
                Some("medium") => med += 1,
                Some("low") => low += 1,
                _ => {}
            }
        }
        lines.push(format!(
            "findings: total={total}, returned={}, sample_counts(critical={crit}, high={high}, medium={med}, low={low})",
            findings.len()
        ));
        for f in findings.iter().take(5) {
            let sev = f.get("severity").and_then(Value::as_str).unwrap_or("info");
            let rule = f
                .get("rule_id")
                .or_else(|| f.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let file = f
                .get("file")
                .or_else(|| f.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let line = f
                .get("line")
                .or_else(|| f.get("start_line"))
                .and_then(Value::as_u64);
            let fid = f.get("id").and_then(Value::as_str).unwrap_or("-");
            let loc = match line {
                Some(l) => format!("{file}:{l}"),
                None => file.to_string(),
            };
            lines.push(format!("  - [{sev}] {rule} @ {loc} (id={fid})"));
        }
    }

    if let Some(receipts) = payload
        .pointer("/secret_audit/receipts")
        .and_then(Value::as_array)
    {
        lines.push(format!("secret_receipts: {}", receipts.len()));
    }

    if let Some(projects) = payload.get("projects").and_then(Value::as_array) {
        let total = payload
            .get("projects_total")
            .and_then(Value::as_u64)
            .unwrap_or(projects.len() as u64);
        lines.push(format!(
            "portfolio_projects: total={total}, returned={}",
            projects.len()
        ));
        for p in projects.iter().take(5) {
            let name = p
                .get("project")
                .or_else(|| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let open = p
                .get("open_findings")
                .or_else(|| p.get("findings_count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            lines.push(format!("  - {name}: open={open}"));
        }
    }

    if payload.get("truncated") == Some(&Value::Bool(true))
        || payload.get("ui_page_available") == Some(&Value::Bool(true))
    {
        lines.push(
            "note: Full results cached in session; use limit/offset/min_severity or the MCP App UI (`appsec_ui_findings_page`) to inspect remaining items."
                .to_string(),
        );
    }

    truncate_utf8_with_suffix(
        &lines.join("\n"),
        MAX_COMPACT_CONTENT_BYTES,
        "\n... [summary truncated]",
    )
}

fn shrink_json_value_for_budget(val: &mut Value, max_bytes: usize) {
    if serde_json::to_vec(val).is_ok_and(|v| v.len() <= max_bytes) {
        return;
    }
    let Some(obj) = val.as_object_mut() else {
        if let Value::Array(arr) = val {
            let orig_len = arr.len();
            let mut lo = 0usize;
            let mut hi = orig_len;
            let orig = arr.clone();
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                *arr = orig[..mid].to_vec();
                if serde_json::to_vec(arr).is_ok_and(|v| v.len() <= max_bytes) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            *arr = orig[..lo].to_vec();
            if serde_json::to_vec(arr).is_ok_and(|v| v.len() <= max_bytes) {
                return;
            }
        }
        let mut fallback = json!({
            "truncated": true,
            "payload_trimmed": true,
        });
        if !serde_json::to_vec(&fallback).is_ok_and(|v| v.len() <= max_bytes) {
            fallback = Value::Null;
        }
        *val = fallback;
        return;
    };
    obj.insert("truncated".to_string(), Value::Bool(true));

    for _round in 0..24 {
        if serde_json::to_vec(obj).is_ok_and(|v| v.len() <= max_bytes) {
            return;
        }
        let mut shrank_any = false;
        for key in [
            "findings", "checks", "probes", "results", "projects", "items",
        ] {
            if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut)
                && !arr.is_empty()
            {
                let next_len = (arr.len() / 2).min(arr.len() - 1);
                arr.truncate(next_len);
                shrank_any = true;
            }
        }
        if let Some(runs) = obj.get_mut("runs").and_then(Value::as_array_mut) {
            for run in runs {
                if let Some(res) = run.get_mut("results").and_then(Value::as_array_mut)
                    && !res.is_empty()
                {
                    let next_len = (res.len() / 2).min(res.len() - 1);
                    res.truncate(next_len);
                    shrank_any = true;
                }
            }
        }
        if let Some(receipts) = obj
            .get_mut("secret_audit")
            .and_then(Value::as_object_mut)
            .and_then(|sa| sa.get_mut("receipts"))
            .and_then(Value::as_array_mut)
            && !receipts.is_empty()
        {
            let next_len = (receipts.len() / 2).min(receipts.len() - 1);
            receipts.truncate(next_len);
            shrank_any = true;
        }
        if !shrank_any {
            break;
        }
    }

    if serde_json::to_vec(obj).is_ok_and(|v| v.len() <= max_bytes) {
        return;
    }

    // Last-resort cap when oversized non-array strings/blobs exceed `MAX_CALL_TOOL_RESULT_BYTES`.
    let mut minimal = Map::new();
    for key in [
        "ok",
        "blocked",
        "exit_code",
        "project",
        "state_dir",
        "version",
        "$schema",
        "findings_count",
        "total_findings",
        "projects_total",
    ] {
        if let Some(v) = obj.get(key) {
            let small_ok = serde_json::to_vec(v).is_ok_and(|b| b.len() <= 1024);
            if small_ok {
                minimal.insert(key.to_string(), v.clone());
            }
        }
    }
    minimal.insert("truncated".to_string(), Value::Bool(true));
    minimal.insert("payload_trimmed".to_string(), Value::Bool(true));
    if serde_json::to_vec(&minimal).is_ok_and(|b| b.len() > max_bytes) {
        minimal.retain(|k, _| matches!(k.as_str(), "truncated" | "payload_trimmed"));
    }
    *obj = minimal;
}

fn build_tool_result(tool_name: &str, payload: Value, note: Option<String>) -> Value {
    let compact = serde_json::to_string(&payload).unwrap_or_else(|_| payload.to_string());
    let is_sarif = payload.get("version").and_then(Value::as_str) == Some("2.1.0")
        && payload.get("runs").is_some();

    let text = if compact.len() <= MAX_COMPACT_CONTENT_BYTES && !(is_sarif && note.is_some()) {
        compact
    } else {
        summarize_tool_payload(tool_name, &payload, note.as_deref())
    };

    let mut result = json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": payload,
        "isError": false
    });

    if serde_json::to_vec(&result).is_ok_and(|v| v.len() > MAX_CALL_TOOL_RESULT_BYTES) {
        let summary =
            summarize_tool_payload(tool_name, &result["structuredContent"], note.as_deref());
        let budget = MAX_COMPACT_CONTENT_BYTES.min(8 * 1024);
        let clipped = truncate_utf8_with_suffix(&summary, budget, "\n... [summary clipped]");
        result["content"] = json!([{ "type": "text", "text": clipped }]);

        if serde_json::to_vec(&result).is_ok_and(|v| v.len() > MAX_CALL_TOOL_RESULT_BYTES) {
            let envelope_bytes = serde_json::to_vec(&json!({
                "content": result["content"],
                "structuredContent": {},
                "isError": false
            }))
            .map(|v| v.len())
            .unwrap_or(budget + 128);
            let sc_budget = MAX_CALL_TOOL_RESULT_BYTES.saturating_sub(envelope_bytes + 64);
            shrink_json_value_for_budget(&mut result["structuredContent"], sc_budget);
        }
    }
    result
}

struct ProgressState {
    last_pct: u64,
    last_emit: Instant,
    emitted_mid: bool,
    done: bool,
}

struct ProgressTracker<'a, W: Write> {
    writer: &'a Mutex<W>,
    token: &'a Value,
    tool_name: &'a str,
    cancel_flag: &'a AtomicBool,
    start: Instant,
    state: Mutex<ProgressState>,
}

impl<'a, W: Write> ProgressTracker<'a, W> {
    fn new(
        writer: &'a Mutex<W>,
        token: &'a Value,
        tool_name: &'a str,
        cancel_flag: &'a AtomicBool,
    ) -> Self {
        let now = Instant::now();
        Self {
            writer,
            token,
            tool_name,
            cancel_flag,
            start: now,
            state: Mutex::new(ProgressState {
                last_pct: 0,
                last_emit: now,
                emitted_mid: false,
                done: false,
            }),
        }
    }

    fn stage_label(&self, elapsed_secs: u64) -> &'static str {
        match self.tool_name {
            "appsec_scan" | "appsec_sarif" => {
                if elapsed_secs < 4 {
                    "Scanning repository AST, secrets & dependencies"
                } else if elapsed_secs < 12 {
                    "Analyzing taint paths & reachability"
                } else {
                    "Finalizing scan findings & provenance"
                }
            }
            "appsec_gate" => {
                if elapsed_secs < 5 {
                    "Running policy gate scan & domain audit"
                } else {
                    "Evaluating KEV/EPSS, SLA & license rules"
                }
            }
            "appsec_domain_audit" => "Auditing AI/MCP & IaC/CI-CD configs",
            "appsec_redteam" => "Running adversarial MCP red-team probes",
            "appsec_crosswalk" => "Mapping controls to ASVS & compliance frameworks",
            "appsec_remediate" => "Synthesizing patch & detached sandbox verification",
            "appsec_verify_fix" => "Verifying structural closure & regressions",
            "appsec_portfolio" => "Aggregating multi-repo posture & SBOM rollups",
            "appsec_sync_threat_intel" => "Synchronizing KEV/EPSS/OSV threat intelligence",
            "appsec_threat_model" => "Building attack surface & STRIDE threat model",
            "appsec_ensure_engine" => "Verifying or provisioning infra-engine binary",
            _ => "Executing tool",
        }
    }

    fn send_start(&self) {
        if self.cancel_flag.load(Ordering::SeqCst) {
            return;
        }
        let _ = send_json_locked(
            self.writer,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": self.token,
                    "progress": 0,
                    "total": 100,
                    "message": format!("Running {}", self.tool_name)
                }
            }),
        );
    }

    fn emit_stage(&self, elapsed_ms: u64, hint: Option<&str>) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.done || self.cancel_flag.load(Ordering::SeqCst) {
            return;
        }
        let elapsed_secs = elapsed_ms / 1000;
        let raw_pct = 5 + (elapsed_ms.saturating_mul(90)) / (elapsed_ms.saturating_add(12_000));
        let pct = raw_pct.max(st.last_pct.saturating_add(1)).min(95);
        st.last_pct = pct;
        st.last_emit = Instant::now();
        st.emitted_mid = true;

        let label = self.stage_label(elapsed_secs);
        let msg = match hint.map(str::trim).filter(|s| !s.is_empty()) {
            Some(h) => format!("{label}: {h} ({elapsed_secs}s)"),
            None => format!("{label} ({elapsed_secs}s)"),
        };
        let _ = send_json_locked(
            self.writer,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": self.token,
                    "progress": pct,
                    "total": 100,
                    "message": msg
                }
            }),
        );
    }

    fn maybe_heartbeat(&self) {
        let should_emit = {
            let st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.done || self.cancel_flag.load(Ordering::SeqCst) {
                return;
            }
            if !st.emitted_mid {
                self.start.elapsed() >= Duration::from_millis(500)
            } else {
                st.last_emit.elapsed() >= Duration::from_millis(1600)
            }
        };
        if should_emit {
            self.emit_stage(self.start.elapsed().as_millis() as u64, None);
        }
    }

    fn finish_and_send_complete(&self) {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.done = true;
        if self.cancel_flag.load(Ordering::SeqCst) {
            return;
        }
        let _ = send_json_locked(
            self.writer,
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": self.token,
                    "progress": 100,
                    "total": 100,
                    "message": format!("Completed {}", self.tool_name)
                }
            }),
        );
    }
}

struct CancelAllOnDrop<'a> {
    active: &'a Mutex<HashMap<String, Arc<AtomicBool>>>,
    armed: bool,
}

impl Drop for CancelAllOnDrop<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for flag in guard.values() {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

struct ActiveCallGuard<'a> {
    active: &'a Mutex<HashMap<String, Arc<AtomicBool>>>,
    req_key: &'a str,
    armed: bool,
}

impl Drop for ActiveCallGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(self.req_key);
    }
}

struct DonePairGuard<'a>(&'a (Mutex<bool>, Condvar));

impl Drop for DonePairGuard<'_> {
    fn drop(&mut self) {
        let (mtx, cvar) = self.0;
        let mut guard = mtx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = true;
        cvar.notify_all();
    }
}

const MAX_PENDING_ROOTS_REQUESTS: usize = 64;

fn register_roots_request(
    pending_roots_requests: &mut HashMap<String, u64>,
    next_server_req_id: &mut u64,
) -> String {
    let seq = *next_server_req_id;
    *next_server_req_id += 1;
    let srv_id = format!("appsec-roots-{seq}");
    pending_roots_requests.insert(id_key(&Value::String(srv_id.clone())), seq);
    if pending_roots_requests.len() > MAX_PENDING_ROOTS_REQUESTS {
        let min_keep = seq.saturating_sub((MAX_PENDING_ROOTS_REQUESTS - 1) as u64);
        pending_roots_requests.retain(|_, s| *s >= min_keep);
    }
    srv_id
}

/// Serve JSON-RPC 2.0 MCP messages line-by-line over stdio streams.
pub fn serve<R: BufRead, W: Write + Send>(
    default_root: Option<&Path>,
    incoming: R,
    outgoing: W,
) -> Result<(), String> {
    serve_with_handler(
        default_root,
        incoming,
        outgoing,
        call_tool_for_transport_with_progress,
    )
}

fn serve_with_handler<R, W, F>(
    default_root: Option<&Path>,
    mut incoming: R,
    outgoing: W,
    tool_handler: F,
) -> Result<(), String>
where
    R: BufRead,
    W: Write + Send,
    F: Fn(
            &str,
            &Value,
            Option<&Path>,
            Duration,
            Option<&AtomicBool>,
            Option<ChildProgressCallback<'_>>,
        ) -> Result<ToolExecution, String>
        + Sync,
{
    let writer = Mutex::new(outgoing);
    let initial_roots: Vec<PathBuf> = default_root.into_iter().map(Path::to_path_buf).collect();
    let negotiated_roots: RwLock<Vec<PathBuf>> = RwLock::new(initial_roots.clone());
    let active_calls: Mutex<HashMap<String, Arc<AtomicBool>>> = Mutex::new(HashMap::new());

    let mut initialized = false;
    let mut client_supports_roots = false;
    let mut next_server_req_id: u64 = 1;
    let mut pending_roots_requests: HashMap<String, u64> = HashMap::new();
    let mut last_applied_roots_seq: u64 = 0;

    let tool_handler_ref = &tool_handler;
    std::thread::scope(|scope| -> Result<(), String> {
        let mut cancel_guard = CancelAllOnDrop {
            active: &active_calls,
            armed: true,
        };
        loop {
            let mut raw = Vec::new();
            let read_bytes = Read::take(&mut incoming, MAX_RPC_LINE_BYTES as u64 + 1)
                .read_until(b'\n', &mut raw)
                .map_err(|e| format!("MCP stdin read failed: {e}"))?;
            if read_bytes == 0 {
                cancel_guard.armed = false;
                break;
            }
            if raw.len() > MAX_RPC_LINE_BYTES {
                if !raw.ends_with(b"\n") {
                    discard_until_newline(&mut incoming)?;
                }
                send_json_locked(
                    &writer,
                    &rpc_error(Value::Null, -32700, "Oversized JSON-RPC frame"),
                )?;
                continue;
            }

            let trimmed = match std::str::from_utf8(&raw) {
                Ok(s) => s.trim(),
                Err(_) => {
                    send_json_locked(
                        &writer,
                        &rpc_error(Value::Null, -32700, "Invalid UTF-8 in JSON-RPC message"),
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
                    send_json_locked(
                        &writer,
                        &rpc_error(Value::Null, -32700, format!("Parse error: {e}")),
                    )?;
                    continue;
                }
            };
            let Value::Object(mut obj) = msg else {
                send_json_locked(
                    &writer,
                    &rpc_error(Value::Null, -32600, "Invalid JSON-RPC request"),
                )?;
                continue;
            };

            let id = obj.remove("id");
            let version_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");

            // Handle client responses/errors to server-initiated requests (never emit -32600 back).
            if !obj.contains_key("method")
                && (obj.contains_key("result") || obj.contains_key("error"))
            {
                if version_ok
                    && let Some(ref resp_id) = id
                    && valid_jsonrpc_id(resp_id)
                {
                    let key = id_key(resp_id);
                    if let Some(seq) = pending_roots_requests.remove(&key)
                        && seq > last_applied_roots_seq
                        && let Some(roots) = obj
                            .get("result")
                            .and_then(|r| r.get("roots"))
                            .and_then(Value::as_array)
                    {
                        let mut parsed_roots: Vec<PathBuf> = Vec::new();
                        for entry in roots {
                            if let Some(uri) = entry.get("uri").and_then(Value::as_str)
                                && let Some(parsed) = parse_file_uri(uri)
                                && !parsed_roots.contains(&parsed)
                            {
                                parsed_roots.push(parsed);
                            }
                        }
                        // Replace stale roots even when `roots` is empty (`roots: []`).
                        *negotiated_roots
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = parsed_roots;
                        last_applied_roots_seq = seq;
                        pending_roots_requests.retain(|_, s| *s > last_applied_roots_seq);
                    }
                }
                continue;
            }

            let method_opt = obj
                .get("method")
                .and_then(Value::as_str)
                .map(str::to_string);
            if !version_ok
                || method_opt.is_none()
                || id.as_ref().is_some_and(|v| !valid_jsonrpc_id(v))
            {
                send_json_locked(
                    &writer,
                    &rpc_error(
                        id.filter(valid_jsonrpc_id).unwrap_or(Value::Null),
                        -32600,
                        "Invalid JSON-RPC request",
                    ),
                )?;
                continue;
            }
            let method = method_opt.unwrap_or_default();

            // Notifications have no `id` and receive no response.
            let Some(req_id) = id else {
                match method.as_str() {
                    "notifications/initialized" => {
                        if initialized && client_supports_roots {
                            let srv_id = register_roots_request(
                                &mut pending_roots_requests,
                                &mut next_server_req_id,
                            );
                            send_json_locked(
                                &writer,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": srv_id,
                                    "method": "roots/list",
                                    "params": {}
                                }),
                            )?;
                        }
                    }
                    "notifications/roots/list_changed" => {
                        client_supports_roots = true;
                        if initialized {
                            let srv_id = register_roots_request(
                                &mut pending_roots_requests,
                                &mut next_server_req_id,
                            );
                            send_json_locked(
                                &writer,
                                &json!({
                                    "jsonrpc": "2.0",
                                    "id": srv_id,
                                    "method": "roots/list",
                                    "params": {}
                                }),
                            )?;
                        }
                    }
                    "notifications/cancelled" => {
                        if let Some(cancel_id) = obj.get("params").and_then(|p| p.get("requestId"))
                        {
                            let key = id_key(cancel_id);
                            let guard = active_calls
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(flag) = guard.get(&key) {
                                flag.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            };

            if !matches!(
                method.as_str(),
                "initialize"
                    | "ping"
                    | "tools/list"
                    | "tools/call"
                    | "resources/list"
                    | "resources/read"
            ) {
                send_json_locked(
                    &writer,
                    &rpc_error(req_id, -32601, format!("Method not found: {method}")),
                )?;
                continue;
            }
            if !initialized && !matches!(method.as_str(), "initialize" | "ping") {
                send_json_locked(
                    &writer,
                    &rpc_error(
                        req_id,
                        -32002,
                        "Server not initialized; send `initialize` first.",
                    ),
                )?;
                continue;
            }

            let mut params = match obj.remove("params") {
                None => Value::Object(Map::new()),
                Some(Value::Null)
                    if matches!(
                        method.as_str(),
                        "initialize" | "ping" | "tools/list" | "resources/list"
                    ) =>
                {
                    Value::Object(Map::new())
                }
                Some(other) => other,
            };
            drop(obj);
            if !params.is_object() {
                send_json_locked(
                    &writer,
                    &rpc_error(req_id, -32602, "Params must be a JSON object"),
                )?;
                continue;
            }

            match method.as_str() {
                "initialize" => {
                    let proto = match negotiate_protocol_version(params.get("protocolVersion")) {
                        Ok(v) => v,
                        Err(msg) => {
                            send_json_locked(&writer, &rpc_error(req_id, -32602, msg))?;
                            continue;
                        }
                    };
                    client_supports_roots = params
                        .pointer("/capabilities/roots")
                        .is_some_and(Value::is_object);
                    pending_roots_requests.clear();
                    last_applied_roots_seq = 0;

                    let mut init_roots: Vec<PathBuf> = Vec::new();
                    for list_ptr in ["/workspaceFolders", "/roots"] {
                        if let Some(arr) = params.pointer(list_ptr).and_then(Value::as_array) {
                            for item in arr {
                                if let Some(uri) = item.get("uri").and_then(Value::as_str)
                                    && let Some(parsed) = parse_file_uri(uri)
                                    && !init_roots.contains(&parsed)
                                {
                                    init_roots.push(parsed);
                                }
                            }
                        }
                    }
                    if init_roots.is_empty()
                        && let Some(root_uri) = params.pointer("/rootUri").and_then(Value::as_str)
                        && let Some(parsed) = parse_file_uri(root_uri)
                    {
                        init_roots.push(parsed);
                    }
                    if !init_roots.is_empty() {
                        *negotiated_roots
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = init_roots;
                    } else if initialized {
                        *negotiated_roots
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            initial_roots.clone();
                    }
                    initialized = true;
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": proto,
                            "capabilities": {
                                "tools": {},
                                "resources": {}
                            },
                            "serverInfo": {
                                "name": "appsec-cockpit",
                                "version": VERSION
                            },
                            "instructions": format!(
                                "AppSec Cockpit MCP server (14 model-visible tools + 4 app-only UI helpers: appsec_ui_findings_page, appsec_ui_state_get, appsec_ui_state_set, appsec_ui_history + ui://appsec-cockpit/cockpit.html MCP App; roots_aware={client_supports_roots}). Always pass explicit `project` path to target repository; all AppSec databases, DSSE keys, and UI state remain strictly external to target repositories."
                            )
                        }
                    });
                    send_json_locked(&writer, &resp)?;
                }
                "ping" => {
                    send_json_locked(
                        &writer,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
                    )?;
                }
                "tools/list" => {
                    let resp = if let Some(err) = check_list_params(&params, "tools/list") {
                        rpc_error(req_id, -32602, err)
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": { "tools": tools_list() }
                        })
                    };
                    send_json_locked(&writer, &resp)?;
                }
                "resources/list" => {
                    let resp = if let Some(err) = check_list_params(&params, "resources/list") {
                        rpc_error(req_id, -32602, err)
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": { "resources": resources_list() }
                        })
                    };
                    send_json_locked(&writer, &resp)?;
                }
                "resources/read" => {
                    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                        send_json_locked(
                            &writer,
                            &rpc_error(req_id, -32602, "Missing resource `uri`"),
                        )?;
                        continue;
                    };
                    let resp = match read_resource(uri) {
                        Ok(res) => json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": res
                        }),
                        Err(msg) => rpc_error_with_data(req_id, -32002, msg, json!({ "uri": uri })),
                    };
                    send_json_locked(&writer, &resp)?;
                }
                "tools/call" => {
                    let Some(tool_name) = params
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                    else {
                        send_json_locked(
                            &writer,
                            &rpc_error(req_id, -32602, "Missing tool `name`"),
                        )?;
                        continue;
                    };
                    if !is_known_tool(&tool_name) {
                        send_json_locked(
                            &writer,
                            &rpc_error(req_id, -32602, format!("Unknown MCP tool `{tool_name}`.")),
                        )?;
                        continue;
                    }
                    let progress_token = params
                        .pointer("/_meta/progressToken")
                        .filter(|v| v.is_string() || v.is_number())
                        .cloned();
                    let mut args = match params.as_object_mut().and_then(|p| p.remove("arguments"))
                    {
                        None | Some(Value::Null) => Value::Object(Map::new()),
                        Some(other) => other,
                    };
                    drop(params);
                    if !args.is_object() {
                        send_json_locked(
                            &writer,
                            &rpc_error(req_id, -32602, "Tool `arguments` must be a JSON object."),
                        )?;
                        continue;
                    }

                    let req_key = id_key(&req_id);
                    let cancel_flag = Arc::new(AtomicBool::new(false));
                    let rejection = {
                        let mut guard = active_calls
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if guard.contains_key(&req_key) {
                            Some((-32600, "Duplicate in-flight request ID"))
                        } else if guard.len() >= MAX_CONCURRENT_TOOL_CALLS {
                            Some((-32000, "Too many concurrent tool calls"))
                        } else {
                            guard.insert(req_key.clone(), Arc::clone(&cancel_flag));
                            None
                        }
                    };
                    if let Some((code, msg)) = rejection {
                        send_json_locked(&writer, &rpc_error(req_id, code, msg))?;
                        continue;
                    }

                    let roots_snapshot = negotiated_roots
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone();
                    let root_snapshot = roots_snapshot.first().cloned();
                    let canonical_name = canonical_tool_name(&tool_name);
                    if canonical_name == "appsec_portfolio"
                        && roots_snapshot.len() > 1
                        && let Some(obj) = args.as_object_mut()
                        && match obj.get("projects") {
                            None => true,
                            Some(Value::Array(arr)) => arr.is_empty(),
                            Some(_) => false,
                        }
                        && !obj.contains_key("project")
                        && !obj.contains_key("state_dir")
                    {
                        obj.insert(
                            "projects".to_string(),
                            Value::Array(
                                roots_snapshot
                                    .iter()
                                    .map(|p| Value::String(p.display().to_string()))
                                    .collect(),
                            ),
                        );
                    }
                    let timeout = tool_timeout_for(&args);
                    let tool_name_owned = canonical_name.to_string();
                    let writer_ref = &writer;
                    let active_ref = &active_calls;

                    scope.spawn(move || {
                        let mut active_guard = ActiveCallGuard {
                            active: active_ref,
                            req_key: &req_key,
                            armed: true,
                        };
                        let tracker = progress_token.as_ref().map(|token| {
                            ProgressTracker::new(writer_ref, token, &tool_name_owned, &cancel_flag)
                        });
                        if let Some(ref tr) = tracker {
                            tr.send_start();
                        }

                        let outcome_res =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let outcome = if let Some(ref tr) = tracker {
                                    let done_pair = (Mutex::new(false), Condvar::new());
                                    std::thread::scope(|inner| {
                                        let _done_guard = DonePairGuard(&done_pair);
                                        inner.spawn(|| {
                                            let _ = std::panic::catch_unwind(
                                                std::panic::AssertUnwindSafe(|| {
                                                    let (mtx, cvar) = &done_pair;
                                                    let mut guard = mtx.lock().unwrap_or_else(
                                                        std::sync::PoisonError::into_inner,
                                                    );
                                                    while !*guard
                                                        && !cancel_flag.load(Ordering::SeqCst)
                                                    {
                                                        let (next, _) = cvar
                                                            .wait_timeout(
                                                                guard,
                                                                Duration::from_millis(200),
                                                            )
                                                            .unwrap_or_else(|e| e.into_inner());
                                                        guard = next;
                                                        if *guard
                                                            || cancel_flag.load(Ordering::SeqCst)
                                                        {
                                                            break;
                                                        }
                                                        drop(guard);
                                                        tr.maybe_heartbeat();
                                                        guard = mtx.lock().unwrap_or_else(
                                                            std::sync::PoisonError::into_inner,
                                                        );
                                                    }
                                                }),
                                            );
                                        });
                                        let cb = |elapsed_ms: u64, hint: Option<&str>| {
                                            tr.emit_stage(elapsed_ms, hint);
                                        };
                                        tool_handler_ref(
                                            &tool_name_owned,
                                            &args,
                                            root_snapshot.as_deref(),
                                            timeout,
                                            Some(&cancel_flag),
                                            Some(&cb),
                                        )
                                    })
                                } else {
                                    tool_handler_ref(
                                        &tool_name_owned,
                                        &args,
                                        root_snapshot.as_deref(),
                                        timeout,
                                        Some(&cancel_flag),
                                        None,
                                    )
                                };

                                if cancel_flag.load(Ordering::SeqCst) {
                                    return None;
                                }

                                let tool_result = match outcome {
                                    Ok(exec) => build_tool_result(
                                        &tool_name_owned,
                                        exec.payload,
                                        exec.summary_note,
                                    ),
                                    Err(msg) => err_result(msg),
                                };
                                Some(tool_result)
                            }));

                        let cancelled_before_send = cancel_flag.load(Ordering::SeqCst);
                        {
                            let mut guard = active_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.remove(&req_key);
                            active_guard.armed = false;
                        }

                        if cancelled_before_send {
                            return;
                        }

                        match outcome_res {
                            Ok(Some(tool_result)) => {
                                if let Some(ref tr) = tracker {
                                    tr.finish_and_send_complete();
                                }
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": tool_result
                                });
                                let _ = send_json_locked(writer_ref, &resp);
                            }
                            Ok(None) => {}
                            Err(_) => {
                                let resp = rpc_error(
                                    req_id,
                                    -32603,
                                    "Internal error: tool execution panicked",
                                );
                                let _ = send_json_locked(writer_ref, &resp);
                            }
                        }
                    });
                }
                _ => unreachable!("all unknown methods handled above"),
            }
        }
        Ok(())
    })
}

pub fn serve_stdio(default_root: Option<&Path>) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(
        default_root,
        BufReader::new(stdin.lock()),
        BufWriter::new(stdout),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn enforces_initialize_returns_32602_on_unknown_tool_and_recovers_from_oversized_frames() {
        let mut input = String::new();
        // 1. tools/list before initialize -> -32002
        input.push_str(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string());
        input.push('\n');
        // 2. initialize with unsupported version negotiates cleanly
        input.push_str(
            &json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}).to_string(),
        );
        input.push('\n');
        // 3. >8 MiB frame does not terminate server loop
        input.push_str(&"x".repeat(MAX_RPC_LINE_BYTES + 128));
        input.push('\n');
        // 4. unknown tool -> -32602
        input.push_str(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"appsec_does_not_exist"}}).to_string(),
        );
        input.push('\n');
        // 5. resources/list & resources/read ui:// & missing resource (-32002)
        input.push_str(&json!({"jsonrpc":"2.0","id":4,"method":"resources/list"}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ui://appsec-cockpit/cockpit.html"}}).to_string(),
        );
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"ui://missing"}}).to_string(),
        );
        input.push('\n');
        // 6. null id rejected with -32600; unknown cursor rejected with -32602
        input.push_str(&json!({"jsonrpc":"2.0","id":null,"method":"ping"}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"cursor":"bad"}})
                .to_string(),
        );
        input.push('\n');

        let mut out = Vec::new();
        serve(None, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let resps: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(resps.len(), 9);
        assert_eq!(resps[0]["error"]["code"], -32002);
        assert_eq!(resps[1]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(resps[1]["result"]["capabilities"]["resources"], json!({}));
        assert_eq!(resps[2]["error"]["code"], -32700);
        assert_eq!(resps[3]["error"]["code"], -32602);
        assert_eq!(
            resps[4]["result"]["resources"][0]["uri"],
            "ui://appsec-cockpit/cockpit.html"
        );
        assert_eq!(
            resps[5]["result"]["contents"][0]["mimeType"],
            "text/html;profile=mcp-app"
        );
        assert_eq!(resps[6]["error"]["code"], -32002);
        assert_eq!(resps[7]["error"]["code"], -32600);
        assert_eq!(resps[8]["error"]["code"], -32602);
    }

    #[test]
    fn roots_list_requested_after_initialized_and_windows_file_uri_normalized() {
        assert_eq!(
            normalize_file_uri_str("file:///C:/Users/dev/my%20repo", true).as_deref(),
            Some("C:/Users/dev/my repo")
        );
        assert_eq!(
            normalize_file_uri_str("file://C:/Users/dev/my%20repo", true).as_deref(),
            Some("C:/Users/dev/my repo")
        );
        assert_eq!(
            normalize_file_uri_str("file://C%3A/Users/dev/my%20repo", true).as_deref(),
            Some("C:/Users/dev/my repo")
        );
        assert_eq!(
            normalize_file_uri_str("file:///?/C:/Users/dev/my%20repo", true).as_deref(),
            Some("C:/Users/dev/my repo")
        );
        assert_eq!(
            normalize_file_uri_str("file://server/share/my%20repo", true).as_deref(),
            Some("//server/share/my repo")
        );
        assert_eq!(
            normalize_file_uri_str("file:////server/share/my%20repo", true).as_deref(),
            Some("//server/share/my repo")
        );
        assert_eq!(normalize_file_uri_str("file://server", true), None);
        assert_eq!(normalize_file_uri_str("file://server/", true), None);
        assert_eq!(
            normalize_file_uri_str("file://server/share/my%20repo", false),
            None
        );
        assert_eq!(
            normalize_file_uri_str("file:///tmp/my%20repo", false).as_deref(),
            Some("/tmp/my repo")
        );

        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let repo_uri = format!("file://{}", repo.display());

        let mut input = String::new();
        input.push_str(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"roots":{"listChanged":true}}}}).to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":"appsec-roots-1","result":{"roots":[{"uri":repo_uri}]}})
                .to_string(),
        );
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"appsec_status","arguments":{}}}).to_string(),
        );
        input.push('\n');

        let mut out = Vec::new();
        serve(None, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let resps: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(resps.len(), 3);
        assert_eq!(resps[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(resps[1]["method"], "roots/list");
        assert_eq!(resps[1]["id"], "appsec-roots-1");
        let expected_proj = fs::canonicalize(&repo).unwrap();
        assert_eq!(
            resps[2]["result"]["structuredContent"]["project"],
            json!(expected_proj)
        );
    }

    #[test]
    fn structured_content_enforces_max_call_tool_result_bytes() {
        let huge_findings: Vec<Value> = (0..1800)
            .map(|i| {
                json!({
                    "id": format!("f-{i}"),
                    "rule_id": "rule.huge",
                    "severity": "high",
                    "message": "m".repeat(700)
                })
            })
            .collect();
        let res = build_tool_result(
            "appsec_scan",
            json!({
                "ok": true,
                "project": "/tmp/repo",
                "findings_count": 1800,
                "findings": huge_findings
            }),
            None,
        );
        let serialized = serde_json::to_vec(&res).unwrap();
        assert!(
            serialized.len() <= MAX_CALL_TOOL_RESULT_BYTES,
            "CallToolResult exceeded cap: {}",
            serialized.len()
        );
        assert_eq!(res["structuredContent"]["truncated"], true);

        // Giant scalar non-array payload inside structuredContent still stays within cap.
        let giant_scalar = build_tool_result(
            "appsec_ci_init",
            json!({
                "ok": true,
                "project": "/tmp/repo",
                "giant_blob": "Z".repeat(MAX_CALL_TOOL_RESULT_BYTES + 4096)
            }),
            None,
        );
        assert!(serde_json::to_vec(&giant_scalar).unwrap().len() <= MAX_CALL_TOOL_RESULT_BYTES);
        assert_eq!(giant_scalar["structuredContent"]["truncated"], true);
    }

    #[test]
    fn params_null_normalized_and_empty_roots_clears_stale_root() {
        let tmp = TempDir::new().unwrap();
        let repo1 = tmp.path().join("repo1");
        let repo2 = tmp.path().join("repo2");
        fs::create_dir_all(&repo1).unwrap();
        fs::create_dir_all(&repo2).unwrap();
        let uri1 = format!("file://{}", repo1.display());
        let uri2 = format!("file://{}", repo2.display());

        let mut input = String::new();
        // Param-free methods accept `"params": null` seamlessly.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":null}).to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","id":2,"method":"ping","params":null}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":null}).to_string(),
        );
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":4,"method":"resources/list","params":null}).to_string(),
        );
        input.push('\n');
        // `tools/call` with `"params": null` still fails with -32602.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":null}).to_string(),
        );
        input.push('\n');

        let mut out = Vec::new();
        serve(None, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let resps: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(resps.len(), 5);
        assert!(resps[0].get("result").is_some());
        assert_eq!(resps[1]["result"], json!({}));
        assert_eq!(resps[2]["result"]["tools"].as_array().unwrap().len(), 18);
        assert_eq!(resps[3]["result"]["resources"].as_array().unwrap().len(), 1);
        assert_eq!(resps[4]["error"]["code"], -32602);

        // `notifications/roots/list_changed` followed by `roots: [uri1, uri2]` and then `roots: []` clears stale root.
        let mut r_in = String::new();
        r_in.push_str(
            &json!({"jsonrpc":"2.0","id":10,"method":"initialize","params":{"capabilities":{"roots":{"listChanged":true}}}}).to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}).to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","id":"appsec-roots-1","result":{"roots":[{"uri":uri1},{"uri":uri2}]}})
                .to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"appsec_status","arguments":{}}}).to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}).to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","id":"appsec-roots-2","result":{"roots":[]}}).to_string(),
        );
        r_in.push('\n');
        r_in.push_str(
            &json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"appsec_status","arguments":{}}}).to_string(),
        );
        r_in.push('\n');

        let mut r_out = Vec::new();
        serve(None, Cursor::new(r_in.into_bytes()), &mut r_out).unwrap();
        let r_resps: Vec<Value> = String::from_utf8(r_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(r_resps.len(), 5);
        let r_roots1 = r_resps
            .iter()
            .find(|r| r["id"] == "appsec-roots-1")
            .expect("missing appsec-roots-1");
        assert_eq!(r_roots1["method"], "roots/list");
        let r_11 = r_resps
            .iter()
            .find(|r| r["id"] == 11)
            .expect("missing response 11");
        let expected_repo1 = fs::canonicalize(&repo1).unwrap();
        assert_eq!(
            r_11["result"]["structuredContent"]["project"],
            json!(expected_repo1)
        );
        let r_roots2 = r_resps
            .iter()
            .find(|r| r["id"] == "appsec-roots-2")
            .expect("missing appsec-roots-2");
        assert_eq!(r_roots2["method"], "roots/list");
        let r_12 = r_resps
            .iter()
            .find(|r| r["id"] == 12)
            .expect("missing response 12");
        assert!(r_12["result"]["structuredContent"]["project"].is_null());
    }

    #[test]
    fn progress_tracker_emits_monotonic_mid_progress_and_suppresses_after_cancel() {
        let out = Mutex::new(Vec::<u8>::new());
        let token = json!("tok-w7");
        let cancel = AtomicBool::new(false);
        let tracker = ProgressTracker::new(&out, &token, "appsec_scan", &cancel);
        tracker.send_start();
        tracker.emit_stage(600, Some("indexing graph"));
        tracker.emit_stage(2200, None);
        tracker.finish_and_send_complete();

        let text = String::from_utf8(out.into_inner().unwrap()).unwrap();
        let msgs: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs[0]["params"]["progress"], 0);
        let p1 = msgs[1]["params"]["progress"].as_u64().unwrap();
        let p2 = msgs[2]["params"]["progress"].as_u64().unwrap();
        assert!((1..=95).contains(&p1));
        assert!(p2 > p1 && p2 <= 95);
        assert!(
            msgs[1]["params"]["message"]
                .as_str()
                .unwrap()
                .contains("indexing graph")
        );
        assert_eq!(msgs[3]["params"]["progress"], 100);

        // Once cancelled, neither stage updates nor completion are emitted.
        let out_cancel = Mutex::new(Vec::<u8>::new());
        let cancel2 = AtomicBool::new(true);
        let tracker2 = ProgressTracker::new(&out_cancel, &token, "appsec_gate", &cancel2);
        tracker2.emit_stage(700, Some("should skip"));
        tracker2.finish_and_send_complete();
        assert!(out_cancel.into_inner().unwrap().is_empty());
    }

    #[test]
    fn worker_panic_with_progress_recovers_cleans_slots_and_returns_32603() {
        let mut input = String::new();
        input.push_str(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        );
        input.push('\n');
        // Send MAX_CONCURRENT_TOOL_CALLS + 4 calls so slot leaks would trip -32000.
        for i in 0..(MAX_CONCURRENT_TOOL_CALLS + 4) {
            let id = (i + 10) as u64;
            let panic_mode = i < MAX_CONCURRENT_TOOL_CALLS + 2;
            input.push_str(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "appsec_status",
                        "arguments": { "project": if panic_mode { "PANIC" } else { "OK" } },
                        "_meta": { "progressToken": format!("tok-{id}") }
                    }
                })
                .to_string(),
            );
            input.push('\n');
        }

        let mut out = Vec::new();
        serve_with_handler(
            None,
            Cursor::new(input.into_bytes()),
            &mut out,
            |_name, args, _root, _timeout, _cancelled, _cb| {
                if args.get("project").and_then(Value::as_str) == Some("PANIC") {
                    panic!("simulated worker panic");
                }
                Ok(ToolExecution {
                    payload: json!({ "ok": true, "recovered": true }),
                    summary_note: None,
                })
            },
        )
        .unwrap();

        let text = String::from_utf8(out).unwrap();
        let msgs: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for i in 0..(MAX_CONCURRENT_TOOL_CALLS + 2) {
            let id = (i + 10) as u64;
            let resp = msgs
                .iter()
                .find(|m| m.get("id").and_then(Value::as_u64) == Some(id))
                .expect("panicking call must emit -32603 response");
            assert_eq!(resp["error"]["code"], -32603);
            assert!(
                !msgs.iter().any(|m| {
                    m.get("method").and_then(Value::as_str) == Some("notifications/progress")
                        && m.pointer("/params/progressToken") == Some(&json!(format!("tok-{id}")))
                        && m.pointer("/params/progress") == Some(&json!(100))
                }),
                "panicking call must not emit progress=100"
            );
        }
        for i in (MAX_CONCURRENT_TOOL_CALLS + 2)..(MAX_CONCURRENT_TOOL_CALLS + 4) {
            let id = (i + 10) as u64;
            let resp = msgs
                .iter()
                .find(|m| m.get("id").and_then(Value::as_u64) == Some(id))
                .expect("post-panic call must succeed without concurrency leak");
            assert_eq!(resp["result"]["structuredContent"]["recovered"], true);
        }
    }

    #[test]
    fn out_of_order_roots_responses_null_id_responses_init_reset_and_portfolio_empty_projects() {
        let tmp = TempDir::new().unwrap();
        let repo_old = tmp.path().join("repo-old");
        let repo_new = tmp.path().join("repo-new");
        fs::create_dir_all(&repo_old).unwrap();
        fs::create_dir_all(&repo_new).unwrap();
        let uri_old = format!("file://{}", repo_old.display());
        let uri_new = format!("file://{}", repo_new.display());

        let mut input = String::new();
        // 1. Non-object capabilities.roots must NOT trigger roots/list on initialized.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"roots":null}}}).to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());
        input.push('\n');
        // 2. Re-initialize with object capabilities.roots resets and enables roots/list.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"capabilities":{"roots":{"listChanged":true}}}}).to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","method":"notifications/roots/list_changed"}).to_string(),
        );
        input.push('\n');
        // 3. Respond to appsec-roots-2 FIRST, then stale appsec-roots-1 SECOND.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":"appsec-roots-2","result":{"roots":[{"uri":uri_new},{"uri":uri_old}]}}).to_string(),
        );
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":"appsec-roots-1","result":{"roots":[{"uri":uri_old}]}})
                .to_string(),
        );
        input.push('\n');
        // 4. Client error/response frames with id: null or missing/float id must not emit -32600.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"client err"}})
                .to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","result":{"ok":true}}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":1.5,"error":{"code":-1,"message":"x"}}).to_string(),
        );
        input.push('\n');
        // 5. appsec_status confirms stale appsec-roots-1 did NOT overwrite repo_new.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"appsec_status","arguments":{}}}).to_string(),
        );
        input.push('\n');
        // 6. appsec_portfolio with explicit empty "projects": [] injects all negotiated multi-roots.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"appsec_portfolio","arguments":{"projects":[]}}}).to_string(),
        );
        input.push('\n');
        // 7. Re-initialize without roots resets client_supports_roots to false and roots to default.
        input.push_str(
            &json!({"jsonrpc":"2.0","id":5,"method":"initialize","params":{}}).to_string(),
        );
        input.push('\n');
        input.push_str(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string());
        input.push('\n');

        let mut out = Vec::new();
        serve_with_handler(
            None,
            Cursor::new(input.into_bytes()),
            &mut out,
            |name, args, root, _timeout, _cancelled, _cb| {
                Ok(ToolExecution {
                    payload: json!({
                        "ok": true,
                        "tool": name,
                        "root": root.map(|p| p.display().to_string()),
                        "projects": args.get("projects").cloned().unwrap_or(Value::Null),
                    }),
                    summary_note: None,
                })
            },
        )
        .unwrap();

        let resps: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // Only 2 roots/list requests (for id=2's initialized + list_changed), none for id=1 or id=5.
        let roots_reqs: Vec<&Value> = resps
            .iter()
            .filter(|r| r.get("method").and_then(Value::as_str) == Some("roots/list"))
            .collect();
        assert_eq!(roots_reqs.len(), 2);
        // Zero -32600 errors for client response/error frames.
        assert!(
            !resps
                .iter()
                .any(|r| r.pointer("/error/code") == Some(&json!(-32600)))
        );

        let canon_new = fs::canonicalize(&repo_new).unwrap().display().to_string();
        let canon_old = fs::canonicalize(&repo_old).unwrap().display().to_string();
        let r3 = resps.iter().find(|r| r["id"] == 3).unwrap();
        assert_eq!(r3["result"]["structuredContent"]["root"], canon_new);
        let r4 = resps.iter().find(|r| r["id"] == 4).unwrap();
        assert_eq!(
            r4["result"]["structuredContent"]["projects"],
            json!([canon_new, canon_old])
        );
        let r5 = resps.iter().find(|r| r["id"] == 5).unwrap();
        assert!(
            r5["result"]["result"].is_null()
                && r5["result"]["instructions"]
                    .as_str()
                    .unwrap()
                    .contains("roots_aware=false")
        );

        // Non-object shrink_json_value_for_budget stays within max_bytes.
        let mut big_arr = json!(vec!["x".repeat(500); 500]);
        shrink_json_value_for_budget(&mut big_arr, 2048);
        assert!(serde_json::to_vec(&big_arr).unwrap().len() <= 2048);
        let mut big_str = json!("y".repeat(4096));
        shrink_json_value_for_budget(&mut big_str, 512);
        assert!(serde_json::to_vec(&big_str).unwrap().len() <= 512);
    }

    #[test]
    fn uri_normalization_budget_caps_and_jsonrpc_error_priority() {
        // Non-ASCII UTF-8 strings must never slice across char boundaries or panic.
        assert!(normalize_file_uri_str("aaaaaaéa", false).is_none());
        assert!(normalize_file_uri_str("file://localhosé/repo", false).is_none());
        // NUL byte / `%00` rejection.
        assert!(normalize_file_uri_str("file://localhost/repo%00evil", false).is_none());
        assert!(normalize_file_uri_str("file:///repo\0evil", false).is_none());
        // Windows `localhost\...` normalizes like `/` (not bogus `//C:/repo`),
        // `file://C:foo/bar` is rejected, and `localhost\...` is rejected on POSIX.
        assert_eq!(
            normalize_file_uri_str("file://localhost\\C:\\repo", true).as_deref(),
            Some("C:/repo")
        );
        assert!(normalize_file_uri_str("file://localhost\\repo", false).is_none());
        assert!(normalize_file_uri_str("file://C:foo/bar", true).is_none());
        assert_eq!(
            normalize_file_uri_str("file:///C:/repo%20name", true).as_deref(),
            Some("C:/repo name")
        );

        // `truncate_utf8_with_suffix` with `max_bytes < suffix.len()`.
        assert_eq!(truncate_utf8_with_suffix("abcdef", 3, "...(truncated)"), "");
        assert!(truncate_utf8_with_suffix("éé", 1, "...(truncated)").len() <= 1);

        // `err_result` budget cap including JSON escaping overhead.
        let huge_err = err_result("z".repeat(MAX_CALL_TOOL_RESULT_BYTES * 2));
        assert!(serde_json::to_vec(&huge_err).unwrap().len() <= MAX_CALL_TOOL_RESULT_BYTES);
        let quote_err = err_result("\"".repeat(MAX_CALL_TOOL_RESULT_BYTES));
        assert!(serde_json::to_vec(&quote_err).unwrap().len() <= MAX_CALL_TOOL_RESULT_BYTES);

        // `-32002` (uninitialized) and `-32601` (unknown method) before `params.is_object()` `-32602`.
        let req_uninit = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":[]});
        let input_uninit = format!("{req_uninit}\n");
        let mut out_uninit = Vec::new();
        serve(
            None,
            std::io::Cursor::new(input_uninit.as_bytes()),
            &mut out_uninit,
        )
        .unwrap();
        let resp_uninit: Value =
            serde_json::from_slice(String::from_utf8(out_uninit).unwrap().trim().as_bytes())
                .unwrap();
        assert_eq!(resp_uninit["error"]["code"], json!(-32002));

        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"}
        });
        let init_notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let unknown_req = json!({"jsonrpc":"2.0","id":2,"method":"nope/unknown","params":null});
        let bad_params_req = json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":"bad"});
        let session_input = format!("{init_req}\n{init_notif}\n{unknown_req}\n{bad_params_req}\n");
        let mut session_out = Vec::new();
        serve(
            None,
            std::io::Cursor::new(session_input.as_bytes()),
            &mut session_out,
        )
        .unwrap();
        let lines: Vec<Value> = String::from_utf8(session_out)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1]["id"], json!(2));
        assert_eq!(lines[1]["error"]["code"], json!(-32601));
        assert_eq!(lines[2]["id"], json!(3));
        assert_eq!(lines[2]["error"]["code"], json!(-32602));
    }
}
