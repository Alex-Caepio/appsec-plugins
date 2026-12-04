pub mod engine;
pub mod hooks;
pub mod mcp;

use serde_json::json;
use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Convert an `i32` process/subcommand status code into an `ExitCode` byte without clamping
/// negative crash/NTSTATUS codes (e.g. Windows `0xC0000005`) to `0` (success).
pub fn normalize_exit_code(code: i32) -> u8 {
    if code == 0 {
        0
    } else if (1..=255).contains(&code) {
        code as u8
    } else {
        1
    }
}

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
        "  appsec-cockpit --help | --version\n"
    )
}

fn require_flag_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let val = args
        .get(*index)
        .cloned()
        .ok_or_else(|| format!("Missing value after `{flag}`."))?;
    if val.starts_with("--") || matches!(val.as_str(), "-h" | "-V") {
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
    for (idx, arg) in args.iter().enumerate() {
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
            "--" => {
                if let Some(extra) = args.get(idx + 1) {
                    return Err(format!("Unexpected positional argument `{extra}`."));
                }
                break;
            }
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
        } else if arg == "--" {
            if let Some(extra) = args.get(i + 1) {
                return Err(format!("Unexpected positional argument `{extra}`."));
            }
            break;
        } else if arg == "--json" {
            json_out = true;
        } else if arg == "--project" || arg == "--root" {
            if project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            project = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some((flag, val)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root", v)))
        {
            if project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            if val.trim().is_empty() {
                return Err(format!("Missing value after `{flag}=`."));
            }
            project = Some(val.to_string());
        } else if arg == "--state-dir" {
            if state_dir.is_some() {
                return Err("Duplicate `--state-dir` option.".to_string());
            }
            state_dir = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            if state_dir.is_some() {
                return Err("Duplicate `--state-dir` option.".to_string());
            }
            if val.trim().is_empty() {
                return Err("Missing value after `--state-dir=`.".to_string());
            }
            state_dir = Some(val.to_string());
        } else {
            return Err(format!("Unknown option `{arg}`."));
        }
        i += 1;
    }

    let active_root = env::current_dir()
        .ok()
        .filter(|d| !engine::is_plugin_dir(d))
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d));
    if project.is_none()
        && let Some(ref sd) = state_dir
    {
        let projects = active_root.iter().cloned().collect::<Vec<_>>();
        let _ = engine::validate_portfolio_state_dir(&projects, Some(sd))?;
    }

    let mut payload = serde_json::Map::new();
    if let Some(p) = project {
        payload.insert("project".into(), json!(p));
    }
    if let Some(s) = state_dir {
        payload.insert("state_dir".into(), json!(s));
    }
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
        } else if arg == "--" {
            if let Some(extra) = args.get(i + 1) {
                return Err(format!("Unexpected positional argument `{extra}`."));
            }
            break;
        } else if arg == "--project" || arg == "--root" {
            if default_project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            let raw = require_flag_value(args, &mut i, arg)?;
            default_project = Some(engine::validate_project_dir(&raw)?);
        } else if let Some((flag, val)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root", v)))
        {
            if default_project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            if val.trim().is_empty() {
                return Err(format!("Missing value after `{flag}=`."));
            }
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

const KNOWN_APPSEC_VALUE_FLAGS: &[&str] = &[
    "--project",
    "--root",
    "--state-dir",
    "--base",
    "--target",
    "--baseline",
    "--preset",
    "--vex",
    "--standard",
    "--format",
    "--out",
    "--mode",
    "--stdio-allowlist",
    "--families",
    "--target-servers",
    "--timeout",
    "--framework",
    "--rule-id",
    "--file",
    "--finding-id",
    "--commit",
    "--fail-on-epss",
    "--deny-license",
    "--fail-on",
    "--max-open",
    "--cve",
    "--package",
    "--search",
    "--sort",
    "--feeds",
    "--feed",
    "--url",
    "--bundle",
    "--query",
    "--platform",
    "--min-severity",
    "--limit",
    "--offset",
];

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedPassthroughArgs {
    help_only: bool,
    projects: Vec<String>,
    state_dirs: Vec<String>,
    positional_dirs: Vec<String>,
}

fn parse_appsec_passthrough_args(args: &[String]) -> Result<ParsedPassthroughArgs, String> {
    let mut parsed = ParsedPassthroughArgs::default();
    if args.first().map(String::as_str) == Some("help") {
        parsed.help_only = true;
    }
    let mut seen_subcommand = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            for pos in &args[i + 1..] {
                if !pos.trim().is_empty() && Path::new(pos).is_dir() {
                    parsed.positional_dirs.push(pos.clone());
                }
            }
            break;
        }
        if matches!(arg.as_str(), "-h" | "--help" | "-V" | "--version") {
            parsed.help_only = true;
        } else if arg == "--project" || arg == "--root" {
            parsed.projects.push(require_flag_value(args, &mut i, arg)?);
        } else if let Some((lhs, rhs)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root", v)))
        {
            if rhs.trim().is_empty() {
                return Err(format!("Missing value after `{lhs}=`."));
            }
            parsed.projects.push(rhs.to_string());
        } else if arg == "--state-dir" {
            parsed
                .state_dirs
                .push(require_flag_value(args, &mut i, arg)?);
        } else if let Some(rhs) = arg.strip_prefix("--state-dir=") {
            if rhs.trim().is_empty() {
                return Err("Missing value after `--state-dir=`.".to_string());
            }
            parsed.state_dirs.push(rhs.to_string());
        } else if KNOWN_APPSEC_VALUE_FLAGS.contains(&arg.as_str()) {
            // Skip known non-target flag value so `--query --` or `--query --help`
            // is never misread as `--` or a standalone help flag.
            if i + 1 < args.len() {
                i += 1;
            }
        } else if !arg.starts_with('-') {
            if !seen_subcommand {
                seen_subcommand = true;
            } else if !arg.trim().is_empty() && Path::new(arg).is_dir() {
                parsed.positional_dirs.push(arg.clone());
            }
        }
        i += 1;
    }
    Ok(parsed)
}

#[cfg(test)]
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
        } else if KNOWN_APPSEC_VALUE_FLAGS.contains(&arg.as_str()) && i + 1 < args.len() {
            i += 1;
        }
        i += 1;
    }
    Ok(vals)
}

fn validate_cli_project_and_state_args(args: &[String]) -> Result<(), String> {
    let parsed = parse_appsec_passthrough_args(args)?;
    if parsed.help_only {
        return Ok(());
    }

    let mut check_projects =
        Vec::with_capacity(parsed.projects.len() + parsed.positional_dirs.len());
    for raw in parsed.projects.into_iter().chain(parsed.positional_dirs) {
        check_projects.push(engine::validate_project_dir(&raw)?);
    }

    if check_projects.is_empty()
        && let Ok(cwd) = env::current_dir()
        && !engine::is_plugin_dir(&cwd)
    {
        check_projects.push(std::fs::canonicalize(&cwd).unwrap_or(cwd));
    }

    for sd in &parsed.state_dirs {
        let _ = engine::validate_portfolio_state_dir(&check_projects, Some(sd))?;
    }

    if parsed.state_dirs.is_empty()
        && env::var_os("APPSEC_STATE_DIR").is_some_and(|v| !v.is_empty())
    {
        let _ = engine::validate_portfolio_state_dir(&check_projects, None)?;
    }

    Ok(())
}

fn passthrough_appsec(args: &[String]) -> Result<i32, String> {
    validate_cli_project_and_state_args(args)?;
    let engine = engine::ensure_engine(true)?;
    let status = Command::new(&engine.path)
        .arg("appsec")
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("Failed executing `{}`: {e}", engine.path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        Ok(status
            .code()
            .or_else(|| status.signal().map(|sig| 128 + sig))
            .unwrap_or(1))
    }
    #[cfg(not(unix))]
    {
        Ok(status.code().unwrap_or(1))
    }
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
    fn dispatch_handles_version_help_and_unknown_subcommand() {
        assert_eq!(dispatch(&[]).unwrap(), 0);
        assert_eq!(dispatch(&s(&["--help"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["--version"])).unwrap(), 0);
        assert_eq!(dispatch(&s(&["ensure-engine", "--help"])).unwrap(), 0);
        assert!(dispatch(&s(&["ensure-engine", "--bogus"])).is_err());
        assert!(dispatch(&s(&["unknown-cmd"])).is_err());
    }

    #[test]
    fn normalize_exit_code_preserves_negative_and_overflow_as_nonzero() {
        assert_eq!(normalize_exit_code(0), 0);
        assert_eq!(normalize_exit_code(1), 1);
        assert_eq!(normalize_exit_code(2), 2);
        assert_eq!(normalize_exit_code(255), 255);
        assert_eq!(normalize_exit_code(-1), 1);
        assert_eq!(normalize_exit_code(-1073741819), 1);
        assert_eq!(normalize_exit_code(i32::MIN), 1);
        assert_eq!(normalize_exit_code(256), 1);
        assert_eq!(normalize_exit_code(i32::MAX), 1);
    }

    #[test]
    fn cli_flag_edge_cases_double_dash_duplicates_and_non_mutating_validation() {
        let mut idx_h = 0;
        assert!(require_flag_value(&s(&["--project", "-h"]), &mut idx_h, "--project").is_err());
        let mut idx_v = 0;
        assert!(require_flag_value(&s(&["--project", "-V"]), &mut idx_v, "--project").is_err());

        assert!(
            cmd_mcp(&s(&["--project="]))
                .unwrap_err()
                .contains("Missing value")
        );
        assert!(
            cmd_mcp(&s(&["--project", "/tmp", "--root", "/tmp"]))
                .unwrap_err()
                .contains("Duplicate")
        );
        assert!(cmd_mcp(&s(&["--", "extra"])).is_err());

        assert!(
            cmd_status(&s(&["--project", "/tmp", "--project=/tmp"]))
                .unwrap_err()
                .contains("Duplicate")
        );
        assert!(
            cmd_status(&s(&["--state-dir", "/tmp/a", "--state-dir=/tmp/b"]))
                .unwrap_err()
                .contains("Duplicate")
        );
        assert!(cmd_status(&s(&["--", "extra"])).is_err());
        assert!(cmd_ensure_engine(&s(&["--", "extra"])).is_err());

        // Non-target flag values equal to `--` or `--help`/`--version` must not hijack scanning.
        let parsed = parse_appsec_passthrough_args(&s(&[
            "scan",
            "--query",
            "--version",
            "--search",
            "--",
            "--project",
            "/tmp/a",
            "--state-dir",
            "/tmp/b",
        ]))
        .unwrap();
        assert!(!parsed.help_only);
        assert_eq!(parsed.projects, vec!["/tmp/a".to_string()]);
        assert_eq!(parsed.state_dirs, vec!["/tmp/b".to_string()]);

        assert_eq!(
            collect_cli_flag_values(
                &s(&["scan", "--query", "--", "--root", "/tmp/a"]),
                &["--project", "--root"]
            )
            .unwrap(),
            vec!["/tmp/a".to_string()]
        );

        let after_dd = parse_appsec_passthrough_args(&s(&["scan", "--", "--help"])).unwrap();
        assert!(!after_dd.help_only);

        let real_help = parse_appsec_passthrough_args(&s(&["scan", "--help"])).unwrap();
        assert!(real_help.help_only);

        // Passthrough validation must never create directories on disk and must catch positional repos.
        let tmp = tempfile::TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let inside_state = repo.join(".appsec-state");
        let ext_state = tmp.path().join("ext-not-created");

        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                repo.to_str().unwrap(),
                "--state-dir",
                inside_state.to_str().unwrap(),
            ]))
            .is_err()
        );
        assert!(!inside_state.exists());

        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--project",
                repo.to_str().unwrap(),
                "--state-dir",
                ext_state.to_str().unwrap(),
            ]))
            .is_ok()
        );
        assert!(!ext_state.exists());

        // Active `--help` skips validation cleanly without touching disk.
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--state-dir",
                inside_state.to_str().unwrap(),
                "--help",
            ]))
            .is_ok()
        );
        assert!(!inside_state.exists());
    }
}
