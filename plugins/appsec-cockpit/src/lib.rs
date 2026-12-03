pub mod engine;
pub mod hooks;
pub mod mcp;

use serde_json::json;
use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn usage() -> &'static str {
    concat!(
        "appsec-cockpit ",
        env!("CARGO_PKG_VERSION"),
        " — Standalone AppSec Cockpit MCP server, tri-host hook router & release engine locator\n\n",
        "USAGE:\n",
        "  appsec-cockpit mcp [--project PATH]\n",
        "  appsec-cockpit hook <claude|codex|antigravity> <event> [--root PATH]\n",
        "  appsec-cockpit ensure-engine [--check-only] [--json]\n",
        "  appsec-cockpit status [--project PATH] [--state-dir PATH] [--json]\n",
        "  appsec-cockpit appsec <subcommand> [ARGS...]\n",
        "  appsec-cockpit serve [start|serve|status|stop|update|relaunch] [OPTIONS]\n",
        "  appsec-cockpit --help | --version\n"
    )
}

fn require_flag_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let val = args
        .get(*index)
        .cloned()
        .ok_or_else(|| format!("Missing value after `{flag}`."))?;
    if val.starts_with("--") {
        return Err(format!(
            "Missing value after `{flag}` (found option `{val}`)."
        ));
    }
    if val.trim().is_empty() {
        return Err(format!("Missing value after `{flag}`."));
    }
    Ok(val)
}

fn cmd_ensure_engine(args: &[String]) -> Result<i32, String> {
    let mut check_only = false;
    let mut json_out = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: appsec-cockpit ensure-engine [--check-only] [--json]\n\
                     Locate local infra-engine or download and SHA-256 verify Release v{}.",
                    engine::VERSION
                );
                return Ok(0);
            }
            "--check-only" => check_only = true,
            "--json" => json_out = true,
            other => return Err(format!("Unknown option `{other}`.")),
        }
    }
    let val = mcp::call_tool(
        "appsec_ensure_engine",
        &json!({ "check_only": check_only }),
        None,
    )?;
    let ready = val["ready"] == true;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
        );
    } else if ready {
        println!(
            "infra-engine ready: {} (source={})",
            val["engine_path"].as_str().unwrap_or("unknown"),
            val["source"].as_str().unwrap_or("unknown")
        );
    } else {
        let spec = engine::target_release_spec(env::consts::OS, env::consts::ARCH);
        let expected_sha = spec.and_then(|s| s.archive_sha256).unwrap_or("unpublished");
        let expected_url = engine::default_release_url(env::consts::OS, env::consts::ARCH);
        eprintln!(
            "infra-engine missing locally (target={}-{}, expected SHA-256: {}, url={}, offline={}).",
            env::consts::OS,
            env::consts::ARCH,
            expected_sha,
            expected_url,
            val["offline"].as_bool().unwrap_or(false)
        );
    }
    Ok(if ready { 0 } else { 1 })
}

fn cmd_status(args: &[String]) -> Result<i32, String> {
    let mut project: Option<String> = None;
    let mut state_dir: Option<String> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if matches!(arg.as_str(), "-h" | "--help") {
            println!("Usage: appsec-cockpit status [--project PATH] [--state-dir PATH] [--json]");
            return Ok(0);
        } else if arg == "--json" {
            json_out = true;
        } else if arg == "--project" || arg == "--root" {
            project = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some((flag, val)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root", v)))
        {
            if val.trim().is_empty() {
                return Err(format!("Missing value after `{flag}=`."));
            }
            project = Some(val.to_string());
        } else if arg == "--state-dir" {
            state_dir = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            if val.trim().is_empty() {
                return Err("Missing value after `--state-dir=`.".to_string());
            }
            state_dir = Some(val.to_string());
        } else {
            return Err(format!("Unknown option `{arg}`."));
        }
        i += 1;
    }

    let mut payload = serde_json::Map::new();
    if let Some(p) = project {
        payload.insert("project".into(), json!(p));
    }
    if let Some(s) = state_dir {
        payload.insert("state_dir".into(), json!(s));
    }
    let active_root = env::current_dir()
        .ok()
        .filter(|d| !engine::is_plugin_dir(d))
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d));
    let val = mcp::call_tool(
        "appsec_status",
        &serde_json::Value::Object(payload),
        active_root.as_deref(),
    )?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?
        );
    } else {
        println!("appsec-cockpit {}", engine::VERSION);
        if let Some(eng) = val.get("infra_engine").filter(|v| !v.is_null()) {
            println!(
                "infra-engine: {} ({})",
                eng["path"].as_str().unwrap_or(""),
                eng["source"].as_str().unwrap_or("")
            );
        } else if let Some(err) = val.get("engine_error").and_then(serde_json::Value::as_str) {
            println!("infra-engine: <error: {err}>");
        } else {
            println!("infra-engine: <not provisioned — run `appsec-cockpit ensure-engine`>");
        }
        if let Some(proj) = val.get("project").and_then(serde_json::Value::as_str) {
            println!("project: {proj}");
        }
        if let Some(sd) = val.get("state_dir").and_then(serde_json::Value::as_str) {
            println!("state_dir: {sd}");
        }
        if let Some(url) = val
            .pointer("/cockpit/url")
            .and_then(serde_json::Value::as_str)
        {
            println!("cockpit_url: {url}");
        }
    }
    Ok(0)
}

fn cmd_mcp(args: &[String]) -> Result<i32, String> {
    let mut default_project: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if matches!(arg.as_str(), "-h" | "--help") {
            println!("Usage: appsec-cockpit mcp [--project PATH]");
            return Ok(0);
        } else if arg == "--project" || arg == "--root" {
            let raw = require_flag_value(args, &mut i, arg)?;
            default_project = Some(engine::validate_project_dir(&raw)?);
        } else if let Some(val) = arg
            .strip_prefix("--project=")
            .or_else(|| arg.strip_prefix("--root="))
        {
            default_project = Some(engine::validate_project_dir(val)?);
        } else {
            return Err(format!("Unknown mcp option `{arg}`."));
        }
        i += 1;
    }

    if default_project.is_none()
        && let Ok(cwd) = env::current_dir()
        && !engine::is_plugin_dir(&cwd)
    {
        default_project = Some(std::fs::canonicalize(&cwd).unwrap_or(cwd));
    }

    mcp::serve_stdio(default_project.as_deref())?;
    Ok(0)
}

fn collect_cli_flag_values(args: &[String], names: &[&str]) -> Result<Vec<String>, String> {
    let mut vals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if names.contains(&arg.as_str()) {
            vals.push(require_flag_value(args, &mut i, arg)?);
        } else if let Some((lhs, rhs)) = arg.split_once('=')
            && names.contains(&lhs)
        {
            if rhs.trim().is_empty() {
                return Err(format!("Missing value after `{lhs}=`."));
            }
            vals.push(rhs.to_string());
        }
        i += 1;
    }
    Ok(vals)
}

fn validate_cli_project_and_state_args(args: &[String], help_only: bool) -> Result<(), String> {
    let raw_projects = collect_cli_flag_values(args, &["--project", "--root"])?;
    let state_dirs = collect_cli_flag_values(args, &["--state-dir"])?;

    let mut check_projects = Vec::with_capacity(raw_projects.len());
    for raw in raw_projects {
        check_projects.push(engine::validate_project_dir(&raw)?);
    }

    if check_projects.is_empty()
        && !help_only
        && let Ok(cwd) = env::current_dir()
        && !engine::is_plugin_dir(&cwd)
    {
        check_projects.push(std::fs::canonicalize(&cwd).unwrap_or(cwd));
    }

    for sd in &state_dirs {
        let _ = engine::resolve_portfolio_state_dir(&check_projects, Some(sd))?;
    }

    if state_dirs.is_empty()
        && !help_only
        && env::var_os("APPSEC_STATE_DIR").is_some_and(|v| !v.is_empty())
    {
        let _ = engine::resolve_portfolio_state_dir(&check_projects, None)?;
    }

    Ok(())
}

fn first_positional_subcommand(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            return args.get(i + 1).map(String::as_str);
        }
        if matches!(
            arg,
            "--project"
                | "--root"
                | "--state-dir"
                | "--source"
                | "--host"
                | "--port"
                | "-p"
                | "--bind"
                | "--timeout"
                | "--pid-file"
                | "--log-file"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

fn passthrough_appsec(args: &[String]) -> Result<i32, String> {
    let help_only = args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"));
    validate_cli_project_and_state_args(args, help_only)?;
    let engine = engine::ensure_engine(true)?;
    let status = Command::new(&engine.path)
        .arg("appsec")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed executing `{}`: {e}", engine.path.display()))?;
    Ok(status.code().unwrap_or(1))
}

fn passthrough_serve(args: &[String]) -> Result<i32, String> {
    let help_only = args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "-V" | "--version"));
    validate_cli_project_and_state_args(args, help_only)?;
    let engine = engine::ensure_engine(true)?;
    let has_source = args
        .iter()
        .any(|a| a == "--source" || a.starts_with("--source="));
    let control_only = first_positional_subcommand(args)
        .is_some_and(|c| matches!(c, "status" | "stop" | "update"));

    let mut forwarded = args.to_vec();
    if !has_source
        && !help_only
        && !control_only
        && let Some(source) = engine::resolve_cockpit_source(&engine.path, None::<&Path>)
    {
        forwarded.push("--source".to_string());
        forwarded.push(source.display().to_string());
    }

    let status = Command::new(&engine.path)
        .arg("serve")
        .args(&forwarded)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed executing `{}`: {e}", engine.path.display()))?;
    Ok(status.code().unwrap_or(1))
}

pub fn dispatch(args: &[String]) -> Result<i32, String> {
    let Some(first) = args.first().map(String::as_str) else {
        print!("{}", usage());
        return Ok(0);
    };
    if matches!(first, "-h" | "--help" | "help") {
        print!("{}", usage());
        return Ok(0);
    }
    if matches!(first, "-V" | "--version" | "version") {
        println!("appsec-cockpit {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let rest = &args[1..];
    match first {
        "mcp" => cmd_mcp(rest),
        "hook" => hooks::run(rest),
        "ensure-engine" => cmd_ensure_engine(rest),
        "status" => cmd_status(rest),
        "appsec" => passthrough_appsec(rest),
        "serve" => passthrough_serve(rest),
        other => Err(format!(
            "Unknown subcommand `{other}`. Run `appsec-cockpit --help`."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(vals: &[&str]) -> Vec<String> {
        vals.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn require_flag_value_rejects_missing_option_or_blank() {
        let mut idx = 0;
        let args_ok = s(&["--project", "/tmp/repo"]);
        assert_eq!(
            require_flag_value(&args_ok, &mut idx, "--project").unwrap(),
            "/tmp/repo"
        );
        assert_eq!(idx, 1);

        let mut idx_opt = 0;
        let args_opt = s(&["--project", "--json"]);
        assert!(require_flag_value(&args_opt, &mut idx_opt, "--project").is_err());

        let mut idx_blank = 0;
        let args_blank = s(&["--project", "   "]);
        assert!(require_flag_value(&args_blank, &mut idx_blank, "--project").is_err());

        let mut idx_end = 0;
        let args_end = s(&["--project"]);
        assert!(require_flag_value(&args_end, &mut idx_end, "--project").is_err());
    }

    #[test]
    fn status_and_cli_collect_reject_empty_equals_values() {
        assert!(cmd_status(&s(&["--project="])).is_err());
        assert!(cmd_status(&s(&["--root=   "])).is_err());
        assert!(cmd_status(&s(&["--state-dir="])).is_err());
        assert_eq!(cmd_status(&s(&["--help"])).unwrap(), 0);

        assert!(collect_cli_flag_values(&s(&["--root="]), &["--project", "--root"]).is_err());
        assert_eq!(
            collect_cli_flag_values(
                &s(&["--root", "/tmp/a", "--project=/tmp/b", "--", "--root", ""]),
                &["--project", "--root"]
            )
            .unwrap(),
            vec!["/tmp/a".to_string(), "/tmp/b".to_string()]
        );
    }

    #[test]
    fn first_positional_subcommand_skips_short_and_long_value_flags() {
        let args = s(&[
            "-p",
            "8080",
            "--bind",
            "127.0.0.1",
            "--timeout",
            "30",
            "--json",
            "status",
        ]);
        assert_eq!(first_positional_subcommand(&args), Some("status"));

        let dd = s(&["--project", "/tmp/x", "--", "stop"]);
        assert_eq!(first_positional_subcommand(&dd), Some("stop"));
    }

    #[test]
    fn dispatch_handles_version_help_and_unknown_subcommand() {
        assert_eq!(dispatch(&[]).unwrap(), 0);
        assert_eq!(dispatch(&s(&["--help"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["--version"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["ensure-engine", "--help"])).unwrap(), 0);
        assert!(dispatch(&s(&["ensure-engine", "--bogus"])).is_err());
        assert!(dispatch(&s(&["unknown-cmd"])).is_err());
    }
}
