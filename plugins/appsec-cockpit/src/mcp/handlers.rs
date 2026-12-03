//! Tool dispatch handlers, path/CLI validation, session pagination cache, CI templates, and Cockpit lifecycle.

use super::budget::{
    cache_payload, cap_sarif_budget, enforce_payload_budget, filter_findings_payload,
    filter_named_array_payload, lookup_rule_and_file_from_cache, resolve_cached_entry_for_ui,
    severity_rank, value_contains_icase,
};
use super::cockpit::{
    handle_ci_init, handle_cockpit_stop, handle_cockpit_url, handle_ensure_engine,
    probe_cockpit_health, reap_finished_children,
};
use super::schema::{
    UI_PAGE_TOOL_NAME, canonical_tool_name, reject_flag_injection, tools_list, validate_args,
};
use crate::engine::{self, ResolvedEngine, VERSION, canonical_or_missing};
use crate::hooks::policy::is_sensitive_secret_path_with_roots;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

pub struct ToolExecution {
    pub payload: Value,
    pub summary_note: Option<String>,
}

pub fn default_tool_timeout() -> Duration {
    engine::default_tool_timeout()
}

pub fn tool_timeout_for(args: &Value) -> Duration {
    let base = default_tool_timeout();
    if let Some(req_secs) = args.get("timeout").and_then(Value::as_u64) {
        base.max(Duration::from_secs(req_secs.saturating_add(15)))
    } else {
        base
    }
}

pub(super) fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn opt_bool(args: &Value, key: &str) -> Option<bool> {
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
pub(super) fn validate_external_out_path(
    raw_out: &str,
    project: Option<&Path>,
) -> Result<PathBuf, String> {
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

pub(super) fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), String> {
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

pub(super) fn format_engine_status_error(exit_code: i32, stdout: &str, stderr: &str) -> String {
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

    Ok(enforce_payload_budget(json!({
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
    })))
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
    Ok(enforce_payload_budget(attach_state_metadata(
        val,
        &state_dir,
        project.as_deref(),
        Some(code),
    )))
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

    let entry = resolve_cached_entry_for_ui(resolved_state.as_deref(), proj_opt.as_deref(), kind);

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
    use super::super::budget::MAX_STRUCTURED_BYTES;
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
    fn session_cache_uses_true_lru_and_budget_shrinks_audits_and_arbitrary_arrays() {
        use super::super::budget::{MAX_CACHE_ENTRIES, MAX_STRUCTURED_BYTES, cap_sarif_budget};
        use super::super::cockpit::{builtin_ci_template, handle_ensure_engine_with_env};
        use crate::engine::env::mock::MockEnv;

        let tmp = TempDir::new().unwrap();
        let mut dirs = Vec::new();
        for i in 0..=MAX_CACHE_ENTRIES {
            let sd = tmp.path().join(format!("lru-state-{i:02}"));
            let proj = tmp.path().join(format!("lru-repo-{i:02}"));
            fs::create_dir_all(&sd).unwrap();
            fs::create_dir_all(&proj).unwrap();
            dirs.push((sd, proj));
        }

        // Fill cache to capacity (0..16).
        for (i, (sd, proj)) in dirs.iter().take(MAX_CACHE_ENTRIES).enumerate() {
            cache_payload(
                sd,
                Some(proj),
                false,
                &json!({
                    "ok": true,
                    "project": proj,
                    "state_dir": sd,
                    "findings": [{ "id": format!("id-{i}"), "severity": "high", "rule_id": "r" }]
                }),
            );
        }

        // Touch entry 0 via UI page lookup so entry 1 becomes least recently used.
        let hit0 = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "state_dir": dirs[0].0, "kind": "findings" }),
            None,
        )
        .unwrap();
        assert_eq!(hit0["cached"], true);
        assert_eq!(hit0["items"][0]["id"], "id-0");

        // Insert entry 16 -> evicts entry 1, keeping touched entry 0.
        cache_payload(
            &dirs[MAX_CACHE_ENTRIES].0,
            Some(&dirs[MAX_CACHE_ENTRIES].1),
            false,
            &json!({
                "ok": true,
                "project": dirs[MAX_CACHE_ENTRIES].1,
                "state_dir": dirs[MAX_CACHE_ENTRIES].0,
                "findings": [{ "id": "id-16", "severity": "high", "rule_id": "r" }]
            }),
        );

        let still_0 = call_tool(
            UI_PAGE_TOOL_NAME,
            &json!({ "state_dir": dirs[0].0, "kind": "findings" }),
            None,
        )
        .unwrap();
        assert_eq!(still_0["items"][0]["id"], "id-0");
        assert!(lookup_rule_and_file_from_cache(&dirs[1].0, "id-1").is_none());

        // Budget shrinks `checks` (domain_audit), `probes` (redteam), `portfolio.projects` (status), and unknown arrays.
        let big_items: Vec<Value> = (0..1500)
            .map(|i| json!({ "id": format!("x-{i}"), "detail": "d".repeat(700) }))
            .collect();
        for key in ["checks", "probes", "unknown_blobs"] {
            let capped = enforce_payload_budget(json!({ "ok": true, key: big_items }));
            assert!(serde_json::to_vec(&capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
            assert_eq!(capped["truncated"], true);
        }
        let status_capped = enforce_payload_budget(json!({
            "ok": true,
            "portfolio": { "projects": big_items }
        }));
        assert!(serde_json::to_vec(&status_capped).unwrap().len() <= MAX_STRUCTURED_BYTES);
        assert_eq!(status_capped["truncated"], true);

        // `handle_ensure_engine_with_env` reports platform spec instead of hardcoded Linux x64 values.
        let env = MockEnv::new(&dirs[0].1, &tmp.path().join("bin/appsec-cockpit"));
        let ensure_res =
            handle_ensure_engine_with_env(&json!({ "check_only": true }), None, &env).unwrap();
        assert_eq!(
            ensure_res["target"],
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
        );
        let expected_sha = crate::engine::current_release_spec()
            .and_then(|s| s.archive_sha256)
            .map(Value::from)
            .unwrap_or(Value::Null);
        assert_eq!(ensure_res["expected_sha256"], expected_sha);

        // GitLab CI template uses mktemp job-isolated state instead of `/tmp/appsec-state`.
        let gl = builtin_ci_template("gitlab").unwrap();
        assert!(gl.contains("mktemp -d"));
        assert!(!gl.contains("--state-dir /tmp/appsec-state"));
        let _ = cap_sarif_budget(json!({"version": "2.1.0", "runs": []}));
    }
}
