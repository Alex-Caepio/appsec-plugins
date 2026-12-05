pub mod engine;
pub mod hooks;
pub mod mcp;

use serde_json::json;
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

fn write_stdout(text: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(format!("Failed writing stdout: {e}")),
    }
}

fn write_stderr(text: &str) {
    let mut err = io::stderr().lock();
    let _ = err.write_all(text.as_bytes());
    let _ = err.flush();
}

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
        "  appsec-cockpit mcp [--project PATH] [--root PATH]\n",
        "  appsec-cockpit hook [claude|codex|antigravity|agy] <event> [--host HOST] [--root PATH] [--project PATH]\n",
        "  appsec-cockpit ensure-engine [--check-only] [--json]\n",
        "  appsec-cockpit status [--project PATH] [--root PATH] [--state-dir PATH] [--json]\n",
        "  appsec-cockpit appsec <subcommand> [ARGS...]\n",
        "  appsec-cockpit --help | --version\n"
    )
}

fn validate_flag_value_token(flag_label: &str, val: &str) -> Result<String, String> {
    if val.trim().is_empty() {
        return Err(format!("Missing value after `{flag_label}`."));
    }
    if val.contains('\0') || val.contains('\n') || val.contains('\r') {
        return Err(format!(
            "Invalid control characters in value after `{flag_label}`."
        ));
    }
    if val.trim_start().starts_with('-') {
        return Err(format!(
            "Missing value after `{flag_label}` (found option-like token `{val}`)."
        ));
    }
    Ok(val.to_string())
}

fn require_flag_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let val = args
        .get(*index)
        .ok_or_else(|| format!("Missing value after `{flag}`."))?;
    validate_flag_value_token(flag, val)
}

fn has_git_repo_ancestor(path: &Path) -> bool {
    path.ancestors()
        .any(|anc| !anc.as_os_str().is_empty() && fs::symlink_metadata(anc.join(".git")).is_ok())
}

fn cmd_ensure_engine(args: &[String]) -> Result<i32, String> {
    let mut check_only = false;
    let mut json_out = false;
    for (idx, arg) in args.iter().enumerate() {
        match arg.as_str() {
            "-h" | "--help" => {
                write_stdout(&format!(
                    "Usage: appsec-cockpit ensure-engine [--check-only] [--json]\n\
                     Locate local infra-engine or download and SHA-256 verify Release v{}.\n",
                    engine::VERSION
                ))?;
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
        let formatted = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        write_stdout(&format!("{formatted}\n"))?;
    } else if ready {
        write_stdout(&format!(
            "infra-engine ready: {} (source={})\n",
            val["engine_path"].as_str().unwrap_or("unknown"),
            val["source"].as_str().unwrap_or("unknown")
        ))?;
    } else {
        let spec = engine::target_release_spec(env::consts::OS, env::consts::ARCH);
        let expected_sha = spec.and_then(|s| s.archive_sha256).unwrap_or("unpublished");
        let expected_url = engine::default_release_url(env::consts::OS, env::consts::ARCH);
        write_stderr(&format!(
            "infra-engine missing locally (target={}-{}, expected SHA-256: {}, url={}, offline={}).\n",
            env::consts::OS,
            env::consts::ARCH,
            expected_sha,
            expected_url,
            val["offline"].as_bool().unwrap_or(false)
        ));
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
            write_stdout(
                "Usage: appsec-cockpit status [--project PATH] [--root PATH] [--state-dir PATH] [--json]\n",
            )?;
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
            .map(|v| ("--project=", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root=", v)))
        {
            if project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            project = Some(validate_flag_value_token(flag, val)?);
        } else if arg == "--state-dir" {
            if state_dir.is_some() {
                return Err("Duplicate `--state-dir` option.".to_string());
            }
            state_dir = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some(val) = arg.strip_prefix("--state-dir=") {
            if state_dir.is_some() {
                return Err("Duplicate `--state-dir` option.".to_string());
            }
            state_dir = Some(validate_flag_value_token("--state-dir=", val)?);
        } else {
            return Err(format!("Unknown option `{arg}`."));
        }
        i += 1;
    }

    let cwd_root = env::current_dir()
        .ok()
        .filter(|d| !engine::is_plugin_dir(d))
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d));
    // When `--state-dir` is given without `--project`, only treat `cwd` as an active project root
    // if it is inside a `.git` repository so `$HOME` or `/tmp` never falsely block valid state dirs.
    let active_root = if project.is_none() && state_dir.is_some() {
        cwd_root.filter(|d| has_git_repo_ancestor(d))
    } else {
        cwd_root
    };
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
        let formatted = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
        write_stdout(&format!("{formatted}\n"))?;
    } else {
        let mut out = format!("appsec-cockpit {}\n", engine::VERSION);
        if let Some(eng) = val.get("infra_engine").filter(|v| !v.is_null()) {
            out.push_str(&format!(
                "infra-engine: {} ({})\n",
                eng["path"].as_str().unwrap_or(""),
                eng["source"].as_str().unwrap_or("")
            ));
        } else if let Some(err) = val.get("engine_error").and_then(serde_json::Value::as_str) {
            out.push_str(&format!("infra-engine: <error: {err}>\n"));
        } else {
            out.push_str("infra-engine: <not provisioned — run `appsec-cockpit ensure-engine`>\n");
        }
        if let Some(proj) = val.get("project").and_then(serde_json::Value::as_str) {
            out.push_str(&format!("project: {proj}\n"));
        }
        if let Some(sd) = val.get("state_dir").and_then(serde_json::Value::as_str) {
            out.push_str(&format!("state_dir: {sd}\n"));
        }
        write_stdout(&out)?;
    }
    Ok(0)
}

fn cmd_mcp(args: &[String]) -> Result<i32, String> {
    let mut raw_project: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if matches!(arg.as_str(), "-h" | "--help") {
            write_stdout("Usage: appsec-cockpit mcp [--project PATH] [--root PATH]\n")?;
            return Ok(0);
        } else if arg == "--" {
            if let Some(extra) = args.get(i + 1) {
                return Err(format!("Unexpected positional argument `{extra}`."));
            }
            break;
        } else if arg == "--project" || arg == "--root" {
            if raw_project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            raw_project = Some(require_flag_value(args, &mut i, arg)?);
        } else if let Some((flag, val)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project=", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root=", v)))
        {
            if raw_project.is_some() {
                return Err("Duplicate `--project`/`--root` option.".to_string());
            }
            raw_project = Some(validate_flag_value_token(flag, val)?);
        } else {
            return Err(format!("Unknown mcp option `{arg}`."));
        }
        i += 1;
    }

    let mut default_project = match raw_project {
        Some(raw) => Some(engine::validate_project_dir(&raw)?),
        None => None,
    };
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
    "--asvs-version",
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
    "--sort-dir",
    "--feeds",
    "--feed",
    "--url",
    "--bundle",
    "--query",
    "--platform",
    "--min-severity",
    "--limit",
    "--offset",
    "--scope",
];

const KNOWN_APPSEC_BOOL_FLAGS: &[&str] = &[
    "--new-only",
    "--ignore-vex-not-affected",
    "--publish",
    "--summary-only",
    "--allow-sandbox",
    "--execute-stdio-probes",
    "--no-sandbox",
    "--verify",
    "--dsse",
    "--fail-on-kev",
    "--fail-on-sla-breach",
    "--scan",
    "--dry-run",
    "--json",
    "--verbose",
    "--quiet",
    "--refresh",
    "--all",
    "-v",
    "-q",
];

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedPassthroughArgs {
    help_only: bool,
    subcommand: Option<String>,
    projects: Vec<String>,
    state_dirs: Vec<String>,
    out_paths: Vec<String>,
    positional_dirs: Vec<String>,
}

fn parse_appsec_passthrough_args(args: &[String]) -> Result<ParsedPassthroughArgs, String> {
    let mut parsed = ParsedPassthroughArgs::default();
    if args.first().map(String::as_str) == Some("help")
        && !args[1..].iter().any(|a| a.starts_with('-'))
    {
        parsed.help_only = true;
    }
    let mut seen_subcommand = false;
    let mut prev_unlisted_flag = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" && !prev_unlisted_flag {
            for pos in &args[i + 1..] {
                if !pos.trim().is_empty() && Path::new(pos).is_dir() {
                    parsed.positional_dirs.push(pos.clone());
                }
            }
            break;
        }
        if matches!(arg.as_str(), "-h" | "--help" | "-V" | "--version") {
            if !prev_unlisted_flag {
                parsed.help_only = true;
            }
            prev_unlisted_flag = false;
        } else if arg == "--project" || arg == "--root" {
            prev_unlisted_flag = false;
            parsed.projects.push(require_flag_value(args, &mut i, arg)?);
        } else if let Some((lhs, rhs)) = arg
            .strip_prefix("--project=")
            .map(|v| ("--project=", v))
            .or_else(|| arg.strip_prefix("--root=").map(|v| ("--root=", v)))
        {
            prev_unlisted_flag = false;
            parsed.projects.push(validate_flag_value_token(lhs, rhs)?);
        } else if arg == "--state-dir" {
            prev_unlisted_flag = false;
            parsed
                .state_dirs
                .push(require_flag_value(args, &mut i, arg)?);
        } else if let Some(rhs) = arg.strip_prefix("--state-dir=") {
            prev_unlisted_flag = false;
            parsed
                .state_dirs
                .push(validate_flag_value_token("--state-dir=", rhs)?);
        } else if arg == "--out" {
            prev_unlisted_flag = false;
            parsed
                .out_paths
                .push(require_flag_value(args, &mut i, arg)?);
        } else if let Some(rhs) = arg.strip_prefix("--out=") {
            prev_unlisted_flag = false;
            parsed
                .out_paths
                .push(validate_flag_value_token("--out=", rhs)?);
        } else if KNOWN_APPSEC_VALUE_FLAGS.contains(&arg.as_str()) {
            prev_unlisted_flag = false;
            // Skip known non-target flag value so `--query --` or `--query --help`
            // is never misread as `--` or a standalone help flag.
            if i + 1 < args.len() {
                i += 1;
            }
        } else if KNOWN_APPSEC_BOOL_FLAGS.contains(&arg.as_str())
            || (arg.starts_with("--") && arg.contains('='))
        {
            prev_unlisted_flag = false;
        } else if arg.starts_with('-') && arg != "-" {
            // Unlisted flag without `=`: it may take the next token as its value,
            // so do not allow the immediately following `--help` or `--` to skip custody checks.
            prev_unlisted_flag = true;
        } else if !arg.starts_with('-') {
            prev_unlisted_flag = false;
            if !seen_subcommand {
                seen_subcommand = true;
                parsed.subcommand = Some(arg.to_ascii_lowercase());
            } else if !arg.trim().is_empty() && Path::new(arg).is_dir() {
                parsed.positional_dirs.push(arg.clone());
            }
        } else {
            prev_unlisted_flag = false;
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
            vals.push(validate_flag_value_token(&format!("{lhs}="), rhs)?);
        } else if KNOWN_APPSEC_VALUE_FLAGS.contains(&arg.as_str()) && i + 1 < args.len() {
            i += 1;
        }
        i += 1;
    }
    Ok(vals)
}

fn is_projectless_appsec_subcommand(parsed: &ParsedPassthroughArgs) -> bool {
    match parsed.subcommand.as_deref() {
        Some("sync-threat-intel" | "retry-integrations" | "ci-init") => true,
        Some("poll-integrations") => {
            !parsed.state_dirs.is_empty()
                || env::var_os("APPSEC_STATE_DIR").is_some_and(|v| !v.is_empty())
        }
        _ => false,
    }
}

fn validate_cli_project_and_state_args(args: &[String]) -> Result<(), String> {
    let parsed = parse_appsec_passthrough_args(args)?;
    if parsed.help_only {
        return Ok(());
    }

    let projectless = is_projectless_appsec_subcommand(&parsed);
    let mut check_projects =
        Vec::with_capacity(parsed.projects.len() + parsed.positional_dirs.len());
    for raw in parsed.projects.into_iter().chain(parsed.positional_dirs) {
        check_projects.push(engine::validate_project_dir(&raw)?);
    }

    if !projectless
        && check_projects.is_empty()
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

    for out_raw in &parsed.out_paths {
        let _ = mcp::validate_cli_out_path(out_raw, &check_projects, &parsed.state_dirs)?;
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
        write_stdout(usage())?;
        return Ok(0);
    };
    if matches!(first, "-h" | "--help" | "help") {
        write_stdout(usage())?;
        return Ok(0);
    }
    if matches!(first, "-V" | "--version" | "version") {
        write_stdout(&format!("appsec-cockpit {}\n", env!("CARGO_PKG_VERSION")))?;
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

    #[test]
    fn cli_out_custody_projectless_subcommands_and_help_bypass_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("repo");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        let non_git = tmp.path().join("non-git");
        std::fs::create_dir_all(&non_git).unwrap();
        let outside_state = tmp.path().join("state");
        let outside_out = tmp.path().join("report.sarif");
        let inside_out = proj.join("report.sarif");
        let git_out = proj.join(".git").join("config");
        let ssh_out = tmp.path().join(".ssh").join("id_rsa");
        let inside_state = proj.join(".appsec-state");
        let in_state_out = outside_state.join("cockpit.db");

        let proj_s = proj.to_str().unwrap();
        let state_s = outside_state.to_str().unwrap();
        let out_ok_s = outside_out.to_str().unwrap();

        // `--out` / `--out=` custody on passthrough appsec commands.
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "export",
                "--project",
                proj_s,
                "--state-dir",
                state_s,
                "--out",
                out_ok_s,
            ]))
            .is_ok()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "export",
                "--project",
                proj_s,
                &format!("--out={}", inside_out.to_str().unwrap()),
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "export",
                "--project",
                proj_s,
                "--out",
                git_out.to_str().unwrap(),
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "export",
                "--project",
                proj_s,
                "--out",
                ssh_out.to_str().unwrap(),
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "export",
                "--project",
                proj_s,
                "--state-dir",
                state_s,
                "--out",
                in_state_out.to_str().unwrap(),
            ]))
            .is_err()
        );

        let mock_env =
            crate::engine::env::mock::MockEnv::new(&proj, &tmp.path().join("bin").join("cockpit"));
        assert!(
            mcp::validate_cli_out_path_with_env(
                "relative.sarif",
                std::slice::from_ref(&proj),
                &[],
                &mock_env
            )
            .is_err()
        );
        assert!(
            mcp::validate_cli_out_path_with_env(
                out_ok_s,
                std::slice::from_ref(&proj),
                &[state_s.to_string()],
                &mock_env
            )
            .is_ok()
        );

        // Projectless subcommands and git ancestor detection.
        assert!(!has_git_repo_ancestor(&non_git));
        assert!(has_git_repo_ancestor(&proj));
        let nested = proj.join("a/b");
        std::fs::create_dir_all(&nested).unwrap();
        assert!(has_git_repo_ancestor(&nested));

        assert!(is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["sync-threat-intel"])).unwrap()
        ));
        assert!(is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["retry-integrations"])).unwrap()
        ));
        assert!(is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["ci-init"])).unwrap()
        ));
        assert!(is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["poll-integrations", "--state-dir", state_s]))
                .unwrap()
        ));
        assert!(!is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["poll-integrations"])).unwrap()
        ));
        assert!(!is_projectless_appsec_subcommand(
            &parse_appsec_passthrough_args(&s(&["scan"])).unwrap()
        ));
        assert!(
            validate_cli_project_and_state_args(&s(&["sync-threat-intel", "--state-dir", state_s]))
                .is_ok()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&["ci-init", "--state-dir", state_s])).is_ok()
        );

        // Unlisted flag before `--help`, value-flag consuming `--help`, `--` before `--help`, and `-x`.
        let inside_s = inside_state.to_str().unwrap();
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--unlisted",
                "--help",
                "--state-dir",
                inside_s,
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--format",
                "--help",
                "--state-dir",
                inside_s,
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--state-dir",
                inside_s,
                "--",
                "--help",
            ]))
            .is_err()
        );
        assert!(
            validate_cli_project_and_state_args(&s(&[
                "scan",
                "--unlisted",
                "--",
                "--state-dir",
                inside_s,
            ]))
            .is_err()
        );
        assert!(validate_cli_project_and_state_args(&s(&["scan", "--project", "-x"])).is_err());
        assert!(validate_cli_project_and_state_args(&s(&["scan", "--state-dir=-bad"])).is_err());
        assert!(validate_cli_project_and_state_args(&s(&["scan", "--out", "-x"])).is_err());
        assert!(validate_cli_project_and_state_args(&s(&["scan", "--out=-x"])).is_err());
        assert!(validate_flag_value_token("--out", "ok\0bad").is_err());
        assert!(cmd_status(&s(&["--project", "-x"])).is_err());

        // `cmd_mcp --help` must not eagerly validate `--project`.
        assert_eq!(
            cmd_mcp(&s(&[
                "--project",
                "/definitely/missing/project/dir",
                "--help"
            ]))
            .unwrap(),
            0
        );
    }
}
