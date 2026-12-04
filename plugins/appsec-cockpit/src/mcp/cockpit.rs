//! Cockpit web server lifecycle, CI template generation, and engine provisioning handlers.

use super::handlers::{
    check_cancelled, find_git_repo_ancestor, format_engine_status_error, opt_bool, opt_str,
    opt_string_list, path_has_git_component, path_inside_sensitive_dir,
    validate_external_out_path_with_env,
};
use super::schema::{DEFAULT_COCKPIT_PORT, reject_flag_injection};
use super::ui::UI_RESOURCE_URI;
use crate::engine;
use crate::hooks::policy::{is_sensitive_secret_dir, is_sensitive_secret_path_with_roots};
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Mutex, atomic::AtomicBool, atomic::Ordering},
    time::{Duration, Instant},
};

static COCKPIT_CHILDREN: Mutex<Vec<(PathBuf, Child)>> = Mutex::new(Vec::new());

pub(super) fn reap_finished_children() {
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
            #[cfg(windows)]
            {
                if !force {
                    let _ = Command::new("taskkill")
                        .args(["/PID", &pid.to_string(), "/T"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
            let grace = if cfg!(windows) && force {
                Duration::ZERO
            } else if cfg!(windows) {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(2)
            };
            let deadline = Instant::now() + grace;
            while Instant::now() < deadline {
                if !matches!(child.try_wait(), Ok(None)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if matches!(child.try_wait(), Ok(None)) {
                #[cfg(windows)]
                {
                    let _ = Command::new("taskkill")
                        .args(["/F", "/T", "/PID", &pid.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            stopped_pid = Some(pid);
        }
    }
    stopped_pid
}

pub(super) fn probe_cockpit_health(state_dir: &Path) -> Option<Value> {
    engine::probe_cockpit_health(
        state_dir,
        false,
        Duration::from_millis(600),
        Duration::from_millis(1200),
    )
    .map(|health| health.to_json())
}

pub(super) fn cockpit_source_available(
    engine_path: Option<&Path>,
    project: Option<&Path>,
    env: &dyn engine::env::Env,
) -> bool {
    engine::locator::resolve_cockpit_source_with_env(
        engine_path.unwrap_or_else(|| Path::new("")),
        project,
        env,
    )
    .is_some()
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

#[derive(Clone, Debug, Default)]
pub(super) struct CiGatePolicy<'a> {
    pub fail_on: Option<&'a str>,
    pub fail_on_kev: Option<bool>,
    pub fail_on_sla_breach: Option<bool>,
    pub fail_on_epss: Option<f64>,
    pub deny_license: Vec<String>,
    pub max_open: Option<u64>,
}

fn validate_ci_deny_license_item(raw: &str) -> Result<String, String> {
    let clean = reject_flag_injection("deny_license", raw)?;
    if clean.contains(": ")
        || !clean.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '.' | '-' | '_' | '+' | '/' | ':' | ',' | '(' | ')' | ' ')
        })
    {
        return Err(format!(
            "Invalid SPDX license expression `{clean}` in `deny_license`."
        ));
    }
    Ok(clean)
}

fn format_deny_license_arg(licenses: &[String]) -> String {
    let joined = licenses.join(",");
    if joined
        .chars()
        .any(|c| c.is_ascii_whitespace() || matches!(c, '(' | ')'))
    {
        format!("'{joined}'")
    } else {
        joined
    }
}

impl CiGatePolicy<'_> {
    fn is_customized(&self) -> bool {
        self.fail_on.is_some()
            || self.fail_on_kev.is_some()
            || self.fail_on_sla_breach.is_some()
            || self.fail_on_epss.is_some()
            || !self.deny_license.is_empty()
            || self.max_open.is_some()
    }

    fn effective_fail_on(&self) -> String {
        self.fail_on
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "high".to_string())
    }

    fn effective_fail_on_kev(&self) -> bool {
        self.fail_on_kev.unwrap_or(true)
    }

    fn effective_fail_on_sla_breach(&self) -> bool {
        self.fail_on_sla_breach.unwrap_or(true)
    }

    fn gate_flags(&self) -> String {
        let mut flags = vec!["--fail-on".to_string(), self.effective_fail_on()];
        if self.effective_fail_on_kev() {
            flags.push("--fail-on-kev".to_string());
        }
        if self.effective_fail_on_sla_breach() {
            flags.push("--fail-on-sla-breach".to_string());
        }
        if let Some(epss) = self.fail_on_epss {
            flags.push("--fail-on-epss".to_string());
            flags.push(epss.to_string());
        }
        if !self.deny_license.is_empty() {
            flags.push("--deny-license".to_string());
            flags.push(format_deny_license_arg(&self.deny_license));
        }
        if let Some(max_open) = self.max_open {
            flags.push("--max-open".to_string());
            flags.push(max_open.to_string());
        }
        flags.join(" ")
    }

    fn to_json(&self) -> Value {
        let mut obj = json!({
            "fail_on": self.effective_fail_on(),
            "fail_on_kev": self.effective_fail_on_kev(),
            "fail_on_sla_breach": self.effective_fail_on_sla_breach(),
        });
        if let Some(map) = obj.as_object_mut() {
            if let Some(epss) = self.fail_on_epss {
                map.insert("fail_on_epss".to_string(), json!(epss));
            }
            if !self.deny_license.is_empty() {
                map.insert("deny_license".to_string(), json!(self.deny_license));
            }
            if let Some(max_open) = self.max_open {
                map.insert("max_open".to_string(), json!(max_open));
            }
        }
        obj
    }
}

pub(super) fn builtin_ci_template(platform: &str) -> Result<&'static str, String> {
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
            "    - APPSEC_STATE_DIR=\"$(mktemp -d \"${RUNNER_TEMP:-/tmp}/appsec-state.XXXXXX\")\"\n",
            "    - trap 'rm -rf \"$APPSEC_STATE_DIR\"' EXIT\n",
            "    - infra-engine appsec gate --project \"$CI_PROJECT_DIR\" --state-dir \"$APPSEC_STATE_DIR\" --fail-on high --fail-on-kev --fail-on-sla-breach\n",
        )),
        other => Err(format!("Unsupported CI platform `{other}`.")),
    }
}

pub(super) fn builtin_ci_template_with_policy(
    platform: &str,
    policy: &CiGatePolicy<'_>,
) -> Result<String, String> {
    if !policy.is_customized() {
        return builtin_ci_template(platform).map(str::to_string);
    }
    let default_flags = "--fail-on high --fail-on-kev --fail-on-sla-breach";
    let base = builtin_ci_template(platform)?;
    let custom_flags = policy.gate_flags();
    Ok(base.replacen(default_flags, &custom_flags, 1))
}

fn split_shell_tokens(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                Some(q) => {
                    if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        quote = None;
                    }
                    i += 1;
                }
                None => {
                    if b.is_ascii_whitespace() {
                        break;
                    }
                    if b == b'\'' || b == b'"' {
                        quote = Some(b);
                    }
                    i += 1;
                }
            }
        }
        tokens.push(&input[start..i]);
    }
    tokens
}

fn strip_gate_policy_flags_from_line(line: &str, policy: &CiGatePolicy<'_>) -> String {
    let trimmed = line.trim_start();
    let leading_ws = &line[..line.len() - trimmed.len()];
    let tokens = split_shell_tokens(trimmed);

    let mut val_flags: Vec<&'static str> = vec!["--fail-on"];
    if policy.fail_on_epss.is_some() {
        val_flags.push("--fail-on-epss");
    }
    if !policy.deny_license.is_empty() {
        val_flags.push("--deny-license");
    }
    if policy.max_open.is_some() {
        val_flags.push("--max-open");
    }
    const BOOL_FLAGS: &[&str] = &["--fail-on-kev", "--fail-on-sla-breach"];

    let mut kept: Vec<&str> = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if BOOL_FLAGS.contains(&tok) {
            idx += 1;
            continue;
        }
        if val_flags.contains(&tok) {
            idx += if idx + 1 < tokens.len() { 2 } else { 1 };
            continue;
        }
        if val_flags
            .iter()
            .any(|flag| tok.starts_with(flag) && tok.as_bytes().get(flag.len()) == Some(&b'='))
        {
            idx += 1;
            continue;
        }
        kept.push(tok);
        idx += 1;
    }

    format!("{leading_ws}{}", kept.join(" "))
}

fn apply_ci_policy_to_engine_template(
    platform: &str,
    raw: &str,
    policy: &CiGatePolicy<'_>,
) -> Result<String, String> {
    if !policy.is_customized() {
        return Ok(raw.to_string());
    }
    if !raw.contains("infra-engine appsec gate") {
        return builtin_ci_template_with_policy(platform, policy);
    }
    let flags = policy.gate_flags();
    let had_trailing_newline = raw.ends_with('\n');
    let mut updated_lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        if line.contains("infra-engine appsec gate") {
            let stripped = strip_gate_policy_flags_from_line(line, policy);
            updated_lines.push(format!("{stripped} {flags}"));
        } else {
            updated_lines.push(line.to_string());
        }
    }
    let mut joined = updated_lines.join("\n");
    if had_trailing_newline {
        joined.push('\n');
    }
    Ok(joined)
}

fn write_external_ci_file(path: &Path, contents: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || meta.is_dir())
    {
        return Err(format!(
            "Refusing symlink or directory target `{}` for CI template.",
            path.display()
        ));
    }
    let raw_str = path.to_string_lossy();
    if is_sensitive_secret_path_with_roots(&raw_str, &[], true)
        || is_sensitive_secret_dir(&raw_str)
        || path_inside_sensitive_dir(path)
        || path_has_git_component(path)
    {
        return Err(format!(
            "Refusing sensitive secret or `.git` target `{}` for CI template.",
            path.display()
        ));
    }
    let canon = engine::canonical_or_missing(path)?;
    let canon_str = canon.to_string_lossy();
    if is_sensitive_secret_path_with_roots(&canon_str, &[], true)
        || path_inside_sensitive_dir(&canon)
        || path_has_git_component(&canon)
        || canon.ancestors().any(engine::is_plugin_dir)
        || find_git_repo_ancestor(&canon).is_some()
    {
        return Err(format!(
            "Refusing restricted CI template output path `{}`.",
            canon.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed creating parent directory for `{}`: {e}",
                path.display()
            )
        })?;
        let canon_parent = fs::canonicalize(parent).map_err(|e| {
            format!(
                "Failed canonicalizing parent directory `{}`: {e}",
                parent.display()
            )
        })?;
        if path_inside_sensitive_dir(&canon_parent)
            || path_has_git_component(&canon_parent)
            || canon_parent.ancestors().any(engine::is_plugin_dir)
            || find_git_repo_ancestor(&canon_parent).is_some()
        {
            return Err(format!(
                "Refusing restricted CI template parent directory `{}`.",
                canon_parent.display()
            ));
        }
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

pub(super) fn handle_ci_init_with_env(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    env: &dyn engine::env::Env,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let platform_raw =
        opt_str(args, "platform").ok_or_else(|| "Missing `platform`.".to_string())?;
    let platform = reject_flag_injection("platform", platform_raw)?;
    let fail_on = opt_str(args, "fail_on")
        .map(|raw| reject_flag_injection("fail_on", raw))
        .transpose()?;
    let fail_on_epss = match args.get("fail_on_epss") {
        None => None,
        Some(v) => Some(
            v.as_f64()
                .filter(|f| f.is_finite() && (0.0..=1.0).contains(f))
                .ok_or_else(|| {
                    "Argument `fail_on_epss` must be a number between 0.0 and 1.0.".to_string()
                })?,
        ),
    };
    let deny_license = opt_string_list(args, "deny_license")?
        .into_iter()
        .map(|item| validate_ci_deny_license_item(&item))
        .collect::<Result<Vec<_>, _>>()?;
    let max_open =
        match args.get("max_open") {
            None => None,
            Some(v) => Some(v.as_u64().filter(|_| !v.is_f64()).ok_or_else(|| {
                "Argument `max_open` must be a non-negative integer.".to_string()
            })?),
        };
    let policy = CiGatePolicy {
        fail_on: fail_on.as_deref(),
        fail_on_kev: opt_bool(args, "fail_on_kev"),
        fail_on_sla_breach: opt_bool(args, "fail_on_sla_breach"),
        fail_on_epss,
        deny_license,
        max_open,
    };
    let project = opt_str(args, "project")
        .map(|raw| engine::state::validate_project_dir_with_env(raw, env))
        .transpose()?;
    let custody_project = project.as_deref().or(active_root);

    let dry_run = opt_bool(args, "dry_run").unwrap_or(false);
    let out_file = opt_str(args, "out")
        .map(|raw| validate_external_out_path_with_env(raw, custody_project, env))
        .transpose()?;

    let (template, source_mode) = match engine::locator::locate_engine_local_with_env(env) {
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
            let templated = apply_ci_policy_to_engine_template(&platform, &stdout, &policy)?;
            (templated, "infra_engine")
        }
        Ok(None) | Err(_) => (
            builtin_ci_template_with_policy(&platform, &policy)?,
            "builtin_fallback",
        ),
    };

    if !dry_run && let Some(ref dest) = out_file {
        write_external_ci_file(dest, &template)?;
    }

    let mut resp = json!({
        "ok": true,
        "platform": platform,
        "dry_run": dry_run,
        "project": project,
        "out": out_file,
        "source": source_mode,
        "template": template,
    });
    if policy.is_customized()
        && let Some(obj) = resp.as_object_mut()
    {
        obj.insert("policy".to_string(), policy.to_json());
    }
    Ok(resp)
}

pub(super) fn handle_ci_init(
    args: &Value,
    active_root: Option<&Path>,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    handle_ci_init_with_env(
        args,
        active_root,
        timeout,
        cancelled,
        &engine::env::SystemEnv,
    )
}

pub(super) fn handle_cockpit_url(
    args: &Value,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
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

pub(super) fn handle_cockpit_stop(
    args: &Value,
    active_root: Option<&Path>,
) -> Result<Value, String> {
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

    #[cfg(windows)]
    {
        if probe_cockpit_health(&state_dir).is_some()
            && let Some(pid) = pid_from_disk
        {
            let pid_str = pid.to_string();
            if !force {
                let _ = Command::new("taskkill")
                    .args(["/PID", &pid_str, "/T"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline && probe_cockpit_health(&state_dir).is_some() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            if probe_cockpit_health(&state_dir).is_some() {
                let _ = Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &pid_str])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let deadline = Instant::now() + Duration::from_secs(1);
                while Instant::now() < deadline && probe_cockpit_health(&state_dir).is_some() {
                    std::thread::sleep(Duration::from_millis(50));
                }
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

pub(super) fn handle_ensure_engine_with_env(
    args: &Value,
    cancelled: Option<&AtomicBool>,
    env: &dyn engine::env::Env,
) -> Result<Value, String> {
    check_cancelled(cancelled)?;
    let check_only = opt_bool(args, "check_only").unwrap_or(false);
    let spec = engine::current_release_spec();
    let expected_sha256 = spec.and_then(|s| s.archive_sha256);
    let release_url = engine::default_release_url(std::env::consts::OS, std::env::consts::ARCH);
    let target = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);

    if check_only {
        let local = engine::locator::locate_engine_local_with_env(env)?;
        let ready = local.is_some();
        return Ok(json!({
            "ok": ready,
            "ready": ready,
            "engine_ready": ready,
            "check_only": true,
            "target": target,
            "engine_path": local.as_ref().map(|e| &e.path),
            "source": local.as_ref().map(|e| e.source.as_str()),
            "expected_sha256": expected_sha256,
            "release_url": release_url,
            "offline": engine::locator::offline_mode_with_env(env),
        }));
    }
    let resolved = engine::locator::ensure_engine_with_env(true, env)?;
    Ok(json!({
        "ok": true,
        "ready": true,
        "engine_ready": true,
        "check_only": false,
        "target": target,
        "engine_path": resolved.path,
        "source": resolved.source.as_str(),
        "expected_sha256": expected_sha256,
        "release_url": release_url,
    }))
}

pub(super) fn handle_ensure_engine(
    args: &Value,
    cancelled: Option<&AtomicBool>,
) -> Result<Value, String> {
    handle_ensure_engine_with_env(args, cancelled, &engine::env::SystemEnv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use tempfile::TempDir;

    fn create_valid_cockpit_source(root: &Path) {
        fs::create_dir_all(root.join("harness/web")).unwrap();
        fs::create_dir_all(root.join("Infrastructure-Creator")).unwrap();
        fs::create_dir_all(root.join("runtime-rust/target/wasm-ui")).unwrap();
        fs::write(root.join("harness/web/index.html"), "<html></html>").unwrap();
        fs::write(root.join("Infrastructure-Creator/AGENTS.md"), "# agents").unwrap();
        fs::write(
            root.join("runtime-rust/target/wasm-ui/abi-manifest.json"),
            "{}",
        )
        .unwrap();
    }

    #[test]
    fn cockpit_source_available_checks_explicit_env_assets() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        let empty_home = tmp.path().join("home");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&empty_home).unwrap();

        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &empty_home);
        assert!(!cockpit_source_available(None, Some(&proj), &env));

        // Partial directory missing `abi-manifest.json` must remain false.
        let incomplete = tmp.path().join("incomplete-src");
        fs::create_dir_all(incomplete.join("harness/web")).unwrap();
        fs::write(incomplete.join("harness/web/index.html"), "<html></html>").unwrap();
        env.set("APPSEC_INFRA_SOURCE", &incomplete);
        assert!(!cockpit_source_available(None, Some(&proj), &env));

        // Valid `APPSEC_INFRA_SOURCE` reports true.
        let valid_src = tmp.path().join("ai-infra");
        create_valid_cockpit_source(&valid_src);
        env.set("APPSEC_INFRA_SOURCE", &valid_src);
        assert!(cockpit_source_available(None, Some(&proj), &env));

        // Valid `ACCELERATOR_HOME` also reports true when `APPSEC_INFRA_SOURCE` is unset.
        let mut env_acc = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env_acc.set("HOME", &empty_home);
        env_acc.set("ACCELERATOR_HOME", &valid_src);
        assert!(cockpit_source_available(None, Some(&proj), &env_acc));
    }

    #[test]
    fn ci_template_policy_flags_customize_command_and_preserve_defaults() {
        let default_gh =
            builtin_ci_template_with_policy("github", &CiGatePolicy::default()).unwrap();
        assert_eq!(default_gh, builtin_ci_template("github").unwrap());
        assert!(default_gh.contains("--fail-on high --fail-on-kev --fail-on-sla-breach"));

        let custom_gh = builtin_ci_template_with_policy(
            "github",
            &CiGatePolicy {
                fail_on: Some("critical"),
                fail_on_kev: Some(false),
                fail_on_sla_breach: Some(true),
                ..CiGatePolicy::default()
            },
        )
        .unwrap();
        assert!(custom_gh.contains("--fail-on critical --fail-on-sla-breach"));
        assert!(!custom_gh.contains("--fail-on-kev"));
        assert!(!custom_gh.contains("--fail-on high"));

        let custom_gl = builtin_ci_template_with_policy(
            "gitlab",
            &CiGatePolicy {
                fail_on: Some("medium"),
                fail_on_kev: Some(true),
                fail_on_sla_breach: Some(false),
                ..CiGatePolicy::default()
            },
        )
        .unwrap();
        assert!(custom_gl.contains("--fail-on medium --fail-on-kev"));
        assert!(!custom_gl.contains("--fail-on-sla-breach"));

        let engine_raw = "jobs:\n  appsec-gate:\n    steps:\n      - run: |\n          infra-engine appsec gate --new-only --project . --fail-on-epss 0.5 --fail-on low --format sarif\n";
        let engine_custom = apply_ci_policy_to_engine_template(
            "github",
            engine_raw,
            &CiGatePolicy {
                fail_on: Some("critical"),
                fail_on_kev: Some(true),
                fail_on_sla_breach: Some(false),
                ..CiGatePolicy::default()
            },
        )
        .unwrap();
        assert!(engine_custom.contains("--fail-on-epss 0.5"));
        assert!(!engine_custom.contains("--fail-on low"));
        assert!(engine_custom.contains("--fail-on critical --fail-on-kev"));
        assert!(!engine_custom.contains("--fail-on-sla-breach"));

        // `handle_ci_init_with_env` offline fallback honors optional policy flags cleanly.
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("repo");
        let empty_home = tmp.path().join("home");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&empty_home).unwrap();
        let mut env = MockEnv::new(&proj, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &empty_home);
        env.set("XDG_DATA_HOME", tmp.path().join("xdg-data"));
        env.set("PATH", "/nonexistent");

        let default_res = handle_ci_init_with_env(
            &json!({ "platform": "github", "dry_run": true }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        assert_eq!(default_res["source"], "builtin_fallback");
        assert!(default_res.get("policy").is_none());
        assert!(
            default_res["template"]
                .as_str()
                .unwrap()
                .contains("--fail-on high --fail-on-kev --fail-on-sla-breach")
        );

        let custom_res = handle_ci_init_with_env(
            &json!({
                "platform": "gitlab",
                "dry_run": true,
                "fail_on": "critical",
                "fail_on_kev": false,
                "fail_on_sla_breach": false,
                "fail_on_epss": 0.75,
                "deny_license": ["GPL-3.0", "AGPL-3.0"],
                "max_open": 5
            }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        let tmpl = custom_res["template"].as_str().unwrap();
        assert!(tmpl.contains(
            "--fail-on critical --fail-on-epss 0.75 --deny-license GPL-3.0,AGPL-3.0 --max-open 5"
        ));
        assert!(!tmpl.contains("--fail-on-kev"));
        assert!(!tmpl.contains("--fail-on-sla-breach"));
        assert_eq!(custom_res["policy"]["fail_on"], "critical");
        assert_eq!(custom_res["policy"]["fail_on_kev"], false);
        assert_eq!(custom_res["policy"]["fail_on_epss"], 0.75);
        assert_eq!(
            custom_res["policy"]["deny_license"],
            json!(["GPL-3.0", "AGPL-3.0"])
        );
        assert_eq!(custom_res["policy"]["max_open"], 5);

        let bad_license_err = handle_ci_init_with_env(
            &json!({
                "platform": "github",
                "dry_run": true,
                "deny_license": ["MIT; rm -rf /"]
            }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap_err();
        assert!(bad_license_err.contains("Invalid SPDX license expression"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mock_eng = tmp.path().join("mock-ci-engine");
            let mut tf = tempfile::NamedTempFile::new_in(tmp.path()).unwrap();
            tf.write_all(
                br#"#!/bin/sh
if [ "$1" = "--help" ]; then
  echo "Commands: memory, appsec, serve"
  exit 0
fi
if [ "$1" = "appsec" ] && [ "$2" = "ci-init" ]; then
  echo "jobs:"
  echo "  appsec-gate:"
  echo "    steps:"
  echo "      - run: |"
  echo "          infra-engine appsec gate --new-only --project . --fail-on-epss 0.2 --deny-license 'MIT OR Apache-2.0' --max-open 99 --format sarif"
  exit 0
fi
exit 0
"#,
            )
            .unwrap();
            tf.flush().unwrap();
            fs::set_permissions(tf.path(), fs::Permissions::from_mode(0o755)).unwrap();
            tf.persist(&mock_eng).unwrap();
            env.set("APPSEC_INFRA_ENGINE", &mock_eng);

            let eng_default = handle_ci_init_with_env(
                &json!({ "platform": "github", "dry_run": true }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .unwrap();
            assert_eq!(eng_default["source"], "infra_engine");
            assert!(eng_default.get("policy").is_none());

            let eng_custom = handle_ci_init_with_env(
                &json!({
                    "platform": "github",
                    "dry_run": true,
                    "fail_on": "critical",
                    "fail_on_kev": true,
                    "fail_on_sla_breach": false,
                    "fail_on_epss": 0.6,
                    "deny_license": ["GPL-3.0"],
                    "max_open": 3
                }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .unwrap();
            assert_eq!(eng_custom["source"], "infra_engine");
            let eng_tmpl = eng_custom["template"].as_str().unwrap();
            assert!(eng_tmpl.contains(
                "--new-only --project . --format sarif --fail-on critical --fail-on-kev --fail-on-epss 0.6 --deny-license GPL-3.0 --max-open 3"
            ));
            assert!(!eng_tmpl.contains("--fail-on-sla-breach"));
            assert!(!eng_tmpl.contains("--fail-on-epss 0.2"));
            assert!(!eng_tmpl.contains("MIT OR Apache-2.0"));
            assert!(!eng_tmpl.contains("--max-open 99"));
        }
    }

    #[test]
    fn ci_init_without_project_blocks_git_repo_roots_and_sensitive_paths() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let repo = tmp.path().join("unregistered-git-repo");
        let worktree = tmp.path().join("git-worktree-repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&worktree).unwrap();
        fs::write(worktree.join(".git"), "gitdir: ../.git/worktrees/wt\n").unwrap();

        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);
        env.set("XDG_DATA_HOME", tmp.path().join("xdg-data"));
        env.set("PATH", "/nonexistent");

        // Omitting `project` with `active_root = None` must still refuse writing inside a `.git` repo or worktree.
        for bad_target in [
            repo.join(".github/workflows/appsec.yml"),
            worktree.join(".gitlab-ci.yml"),
            home.join(".ssh/config"),
            home.join(".ssh/id_rsa"),
            tmp.path().join(".env"),
            tmp.path().join(".npmrc"),
        ] {
            let err = handle_ci_init_with_env(
                &json!({
                    "platform": "github",
                    "out": bad_target,
                    "dry_run": false
                }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .unwrap_err();
            assert!(
                err.contains("inside target repository") || err.contains("sensitive"),
                "unexpected error for {}: {err}",
                bad_target.display()
            );
            assert!(
                !bad_target.exists(),
                "blocked CI path must not be written: {}",
                bad_target.display()
            );
        }

        // Direct `write_external_ci_file` defense-in-depth refuses sensitive/git paths too.
        assert!(write_external_ci_file(&tmp.path().join(".env"), "evil").is_err());
        assert!(write_external_ci_file(&repo.join("ci.yml"), "evil").is_err());
        assert!(write_external_ci_file(&home.join(".ssh/authorized_keys"), "evil").is_err());

        // Safe external path succeeds when `project` is omitted.
        let safe_out = tmp.path().join("external-ci/appsec-gate.yml");
        let ok = handle_ci_init_with_env(
            &json!({
                "platform": "github",
                "out": safe_out,
                "dry_run": false
            }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        assert_eq!(ok["ok"], true);
        assert!(
            fs::read_to_string(&safe_out)
                .unwrap()
                .contains("appsec-gate")
        );
    }
}
