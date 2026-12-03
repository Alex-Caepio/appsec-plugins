//! Cockpit web server lifecycle, CI template generation, and engine provisioning handlers.

use super::handlers::{
    check_cancelled, format_engine_status_error, opt_bool, opt_str, validate_external_out_path,
};
use super::schema::{DEFAULT_COCKPIT_PORT, reject_flag_injection};
use super::ui::UI_RESOURCE_URI;
use crate::engine;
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

pub(super) fn handle_ci_init(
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
