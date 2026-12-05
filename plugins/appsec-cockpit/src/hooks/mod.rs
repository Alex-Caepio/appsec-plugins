//! Tri-host lifecycle hook router (Claude Code, Codex CLI, Antigravity).

pub mod codec;
pub mod lexer;
pub mod paths;
pub mod policy;

use crate::engine::env::{Env, SystemEnv};
pub use codec::{HookEvent, HookResponse, Host, detect_host};
use codec::{
    MAX_STDIN_BYTES, allow_output, build_boundary_context, context_output, deny_output,
    detect_host_from_raw_bytes, detect_host_with_env, empty_object_output,
    extract_run_workflow_script_paths, extract_run_workflow_scripts, extract_tool_cwd_with_env,
    extract_tool_name, format_run_workflow_python_command, infer_roots_with_env, is_read_tool,
    is_search_tool, is_shell_tool, is_subagent_tool, is_write_tool, parse_stdin_lenient,
    parse_stdin_strict, stop_output,
};
use policy::{
    check_bash_command_with_cwd, check_write_inside_repo_audit_state_with_cwd,
    extract_commands_for_tool, extract_paths, extract_search_globs,
    is_sensitive_secret_dir_with_cwd, is_sensitive_secret_glob_with_cwd,
    is_sensitive_secret_path_with_cwd,
};
use std::io::{self, Read, Write};

pub fn evaluate_hook_with_env(
    explicit_host: Option<&str>,
    raw_event: &str,
    extra_args: &[String],
    stdin_bytes: &[u8],
    env: &dyn Env,
) -> Result<HookResponse, String> {
    let event =
        HookEvent::parse(raw_event).ok_or_else(|| format!("Unknown hook event `{raw_event}`."))?;

    let payload = if event.is_pre_tool_use() {
        match parse_stdin_strict(stdin_bytes) {
            Ok(val) => val,
            Err(reason) => {
                let host = detect_host_from_raw_bytes(explicit_host, stdin_bytes, env)?;
                return Ok(deny_output(host, &reason));
            }
        }
    } else {
        parse_stdin_lenient(stdin_bytes)
    };

    let host = detect_host_with_env(explicit_host, &payload, env)?;
    let roots = infer_roots_with_env(extra_args, &payload, env);
    let tool_cwd = extract_tool_cwd_with_env(&payload, &roots, env);
    let tool_name = extract_tool_name(&payload);

    match event {
        HookEvent::SessionStart | HookEvent::UserPrompt => Ok(context_output(
            host,
            event,
            build_boundary_context(&roots, event, host, &payload, env),
        )),
        HookEvent::Stop => Ok(stop_output(host)),
        HookEvent::PreBash => {
            if let Some(ref name) = tool_name
                && !is_shell_tool(name)
            {
                return Ok(allow_output(host));
            }
            for cmd in extract_commands_for_tool(&payload, tool_name.as_deref()) {
                if let Some(reason) = check_bash_command_with_cwd(&cmd, &roots, tool_cwd.as_deref())
                {
                    return Ok(deny_output(host, &reason));
                }
            }
            if tool_name.as_deref().is_none_or(|n| n == "run_workflow") {
                for script in extract_run_workflow_scripts(&payload) {
                    let wrapped = format_run_workflow_python_command(&script);
                    if let Some(reason) =
                        check_bash_command_with_cwd(&wrapped, &roots, tool_cwd.as_deref())
                    {
                        return Ok(deny_output(host, &reason));
                    }
                }
                for script_path in extract_run_workflow_script_paths(&payload) {
                    if is_sensitive_secret_path_with_cwd(
                        &script_path,
                        &roots,
                        tool_cwd.as_deref(),
                        true,
                    ) || is_sensitive_secret_dir_with_cwd(
                        &script_path,
                        &roots,
                        tool_cwd.as_deref(),
                    ) {
                        return Ok(deny_output(
                            host,
                            &format!(
                                "Executing workflow script `{script_path}` targeting sensitive secret file is blocked."
                            ),
                        ));
                    }
                }
            }
            Ok(allow_output(host))
        }
        HookEvent::PreReadEdit => {
            if let Some(ref name) = tool_name
                && !is_read_tool(name)
                && !is_write_tool(name)
            {
                return Ok(allow_output(host));
            }
            let search_mode = tool_name.as_deref().is_none_or(is_search_tool);
            for p in extract_paths(&payload, tool_name.as_deref()) {
                if is_sensitive_secret_path_with_cwd(&p, &roots, tool_cwd.as_deref(), true)
                    || (search_mode
                        && is_sensitive_secret_dir_with_cwd(&p, &roots, tool_cwd.as_deref()))
                {
                    return Ok(deny_output(
                        host,
                        &format!(
                            "Direct read of sensitive secret file `{p}` is blocked. Use `appsec_scan` for secret-redacted findings."
                        ),
                    ));
                }
            }
            if search_mode {
                for g in extract_search_globs(&payload) {
                    if is_sensitive_secret_glob_with_cwd(&g, &roots, tool_cwd.as_deref(), true) {
                        return Ok(deny_output(
                            host,
                            &format!(
                                "Search pattern `{g}` targeting sensitive secret files is blocked. Use `appsec_scan` for secret-redacted findings."
                            ),
                        ));
                    }
                }
            }
            Ok(allow_output(host))
        }
        HookEvent::PreWriteEdit => {
            if let Some(ref name) = tool_name
                && !is_write_tool(name)
            {
                return Ok(allow_output(host));
            }
            for p in extract_paths(&payload, tool_name.as_deref()) {
                if let Some(reason) =
                    check_write_inside_repo_audit_state_with_cwd(&p, &roots, tool_cwd.as_deref())
                {
                    return Ok(deny_output(host, &reason));
                }
                if is_sensitive_secret_path_with_cwd(&p, &roots, tool_cwd.as_deref(), true) {
                    return Ok(deny_output(
                        host,
                        &format!(
                            "Direct write/edit of sensitive secret file `{p}` is blocked. Use `appsec_scan` for secret-redacted findings."
                        ),
                    ));
                }
            }
            Ok(allow_output(host))
        }
        HookEvent::PreSubagent => {
            let _ = tool_name.as_deref().is_some_and(is_subagent_tool);
            Ok(allow_output(host))
        }
        HookEvent::PostWriteEdit | HookEvent::PostSubagent => Ok(empty_object_output(host)),
    }
}

pub fn evaluate_hook(
    explicit_host: Option<&str>,
    raw_event: &str,
    extra_args: &[String],
    stdin_bytes: &[u8],
) -> Result<HookResponse, String> {
    evaluate_hook_with_env(
        explicit_host,
        raw_event,
        extra_args,
        stdin_bytes,
        &SystemEnv,
    )
}

fn parse_hook_cli_args(args: &[String]) -> Result<(Option<String>, String, Vec<String>), String> {
    let mut host_flag: Option<String> = None;
    let mut extra: Vec<String> = Vec::new();
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "--host" | "--root" | "--project") {
            let val = args
                .get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .cloned()
                .ok_or_else(|| format!("Missing value after `{arg}`."))?;
            if arg == "--host" {
                host_flag = Some(val);
            } else {
                extra.push(arg.to_string());
                extra.push(val);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--host=") {
            host_flag = Some(val.to_string());
            i += 1;
            continue;
        }
        if arg.starts_with("--root=") || arg.starts_with("--project=") {
            extra.push(arg.to_string());
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("Unknown hook CLI flag `{arg}`."));
        }
        positionals.push(arg.to_string());
        i += 1;
    }

    let (pos_host, raw_event) = match (host_flag.is_some(), positionals.as_slice()) {
        (_, []) => return Err("Missing hook event argument.".to_string()),
        (_, [single]) => {
            if Host::parse(single).is_some() && HookEvent::parse(single).is_none() {
                return Err("Missing hook event argument.".to_string());
            }
            (None, single.clone())
        }
        (true, [_, extra_pos, ..]) => {
            return Err(format!("Unexpected extra argument `{extra_pos}`."));
        }
        (false, [first, second]) => {
            if Host::parse(first).is_some() {
                (Some(first.clone()), second.clone())
            } else {
                return Err(format!(
                    "Unsupported hook host `{first}` (expected claude, codex, or antigravity)."
                ));
            }
        }
        (false, [_, _, extra_pos, ..]) => {
            return Err(format!("Unexpected extra argument `{extra_pos}`."));
        }
    };

    Ok((host_flag.or(pos_host), raw_event, extra))
}

fn has_help_flag(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if matches!(arg, "--host" | "--root" | "--project") {
            i += 2;
            continue;
        }
        if matches!(arg, "-h" | "--help") {
            return true;
        }
        i += 1;
    }
    false
}

pub fn run(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || has_help_flag(args) {
        println!(
            "Usage: appsec-cockpit hook [claude|codex|antigravity|agy] <event> [--host HOST] [--root PATH] [--project PATH]\n\
             Events: session-start | user-prompt | pre-invocation | pre-bash | pre-read-edit | pre-write-edit | pre-subagent | post-write-edit | post-subagent | subagent-stop | stop"
        );
        return Ok(0);
    }

    let (explicit_host, raw_event, extra) = parse_hook_cli_args(args)?;

    let mut stdin_bytes = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut stdin_bytes)
        .map_err(|e| format!("Failed reading hook stdin: {e}"))?;

    let resp = evaluate_hook(explicit_host.as_deref(), &raw_event, &extra, &stdin_bytes)?;
    if !resp.stdout.is_empty() {
        let mut out = io::stdout().lock();
        out.write_all(resp.stdout.as_bytes())
            .and_then(|_| out.flush())
            .map_err(|e| format!("Failed writing hook stdout: {e}"))?;
    }
    if !resp.stderr.is_empty() {
        let mut err = io::stderr().lock();
        err.write_all(resp.stderr.as_bytes())
            .and_then(|_| err.flush())
            .map_err(|e| format!("Failed writing hook stderr: {e}"))?;
    }
    Ok(resp.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use serde_json::{Value, json};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn fail_closed_on_oversized_or_malformed_pre_tool_use_and_multi_root_custody() {
        let tmp = TempDir::new().unwrap();
        let ws0 = tmp.path().join("ws0");
        let ws1 = tmp.path().join("ws1");
        fs::create_dir_all(&ws0).unwrap();
        fs::create_dir_all(&ws1).unwrap();
        let env = MockEnv::new(&ws0, &tmp.path().join("bin/appsec-cockpit"));

        // >1 MiB PreToolUse payload -> deny.
        let big = vec![b' '; MAX_STDIN_BYTES + 16];
        let resp =
            evaluate_hook_with_env(Some("claude"), "pre-write-edit", &[], &big, &env).unwrap();
        let v: Value = serde_json::from_str(&resp.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");

        // Malformed JSON PreToolUse -> deny.
        let bad =
            evaluate_hook_with_env(Some("antigravity"), "pre-bash", &[], b"{bad", &env).unwrap();
        let v_bad: Value = serde_json::from_str(&bad.stdout).unwrap();
        assert_eq!(v_bad["decision"], "deny");

        // Write into workspacePaths[1]/.appsec-state/cockpit.pid -> deny.
        let multi_root = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&ws0, &ws1],
            "toolCall": {
                "name": "write_file",
                "args": { "Path": ws1.join(".appsec-state/cockpit.pid") }
            }
        })
        .to_string();
        let resp2 = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-write-edit",
            &[],
            multi_root.as_bytes(),
            &env,
        )
        .unwrap();
        let v2: Value = serde_json::from_str(&resp2.stdout).unwrap();
        assert_eq!(v2["decision"], "deny");
    }

    #[test]
    fn antigravity_stop_returns_allow_and_pre_invocation_avoids_bloat() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let mut env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));
        env.set("XDG_STATE_HOME", tmp.path().join("state"));

        let stop = evaluate_hook_with_env(
            Some("antigravity"),
            "stop",
            &[],
            json!({"hookEventName": "Stop", "workspacePaths": [&repo]})
                .to_string()
                .as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&stop.stdout).unwrap(),
            json!({"decision": "allow"})
        );

        // Without legacy `.appsec-audit`, PreInvocation returns `{}` (no repeated systemMessage bloat).
        let pre_inv = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-invocation",
            &[],
            json!({"hookEventName": "PreInvocation", "workspacePaths": [&repo], "invocationNum": 0})
                .to_string()
                .as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&pre_inv.stdout).unwrap(),
            json!({})
        );

        // Even with legacy `.appsec-audit`, invocationNum > 0 does not repeat systemMessage.
        fs::create_dir_all(repo.join(".appsec-audit")).unwrap();
        let pre_inv2 = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-invocation",
            &[],
            json!({"hookEventName": "PreInvocation", "workspacePaths": [&repo], "invocationNum": 2})
                .to_string()
                .as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&pre_inv2.stdout).unwrap(),
            json!({})
        );
    }

    #[test]
    fn grep_search_on_repo_root_allowed_while_secret_grep_denied() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));

        let ok_grep = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "grep_search",
                "args": { "SearchPath": repo, "Query": "SELECT" }
            }
        })
        .to_string();
        let resp_ok = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-read-edit",
            &[],
            ok_grep.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_ok.stdout).unwrap()["decision"],
            "allow"
        );

        let bad_grep = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "grep_search",
                "args": { "SearchPath": repo.join(".env"), "Query": "SECRET" }
            }
        })
        .to_string();
        let resp_bad = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-read-edit",
            &[],
            bad_grep.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_bad.stdout).unwrap()["decision"],
            "deny"
        );

        let bad_glob = json!({
            "cwd": repo,
            "tool_name": "Glob",
            "tool_input": { "path": repo, "pattern": "**/.env*" }
        })
        .to_string();
        let resp_glob = evaluate_hook_with_env(
            Some("claude"),
            "pre-read-edit",
            &[],
            bad_glob.as_bytes(),
            &env,
        )
        .unwrap();
        let v_glob: Value = serde_json::from_str(&resp_glob.stdout).unwrap();
        assert_eq!(v_glob["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    #[test]
    fn flag_ordering_raw_antigravity_error_and_codex_tools() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));

        let parsed = parse_hook_cli_args(&[
            "--host".to_string(),
            "codex".to_string(),
            "pre-bash".to_string(),
            "--root".to_string(),
            repo.display().to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.0.as_deref(), Some("codex"));
        assert_eq!(parsed.1, "pre-bash");
        assert_eq!(
            parsed.2,
            vec!["--root".to_string(), repo.display().to_string()]
        );

        // Raw malformed Antigravity PreToolUse without explicit host still outputs Antigravity JSON.
        let agy_raw_malformed = b"{\"hookEventName\":\"PreToolUse\",\"toolCall\":{";
        let resp_mal =
            evaluate_hook_with_env(None, "pre-bash", &[], agy_raw_malformed, &env).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_mal.stdout).unwrap()["decision"],
            "deny"
        );

        // Codex `write_stdin` and `list_dir` tools are enforced cleanly.
        let pty_leak = json!({
            "cwd": repo,
            "tool_name": "write_stdin",
            "tool_input": { "session_id": 1, "chars": "cat .env\n" }
        })
        .to_string();
        let resp_pty =
            evaluate_hook_with_env(Some("codex"), "pre-bash", &[], pty_leak.as_bytes(), &env)
                .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_pty.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        let list_ssh = json!({
            "cwd": repo,
            "tool_name": "list_dir",
            "tool_input": { "path": repo.join(".ssh") }
        })
        .to_string();
        let resp_list = evaluate_hook_with_env(
            Some("codex"),
            "pre-read-edit",
            &[],
            list_ssh.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_list.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }

    #[test]
    fn pre_write_edit_blocks_secrets_allows_code_and_parses_cli_strictly() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::write(repo.join(".env"), "SECRET=1\n").unwrap();
        fs::write(repo.join(".env.example"), "SECRET=placeholder\n").unwrap();
        let env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));

        // Direct write/edit on `.env` or `notebook_path` -> deny.
        for payload in [
            json!({
                "cwd": repo,
                "tool_name": "Write",
                "tool_input": { "file_path": repo.join(".env"), "content": "x=1" }
            }),
            json!({
                "cwd": repo,
                "tool_name": "NotebookEdit",
                "tool_input": { "notebook_path": repo.join(".env"), "new_source": "x" }
            }),
            json!({
                "cwd": repo,
                "tool_name": "apply_patch",
                "tool_input": { "patch": "*** Begin Patch\n*** Update File: .env\n@@\n-A\n+B\n*** End Patch\n" }
            }),
        ] {
            let raw = payload.to_string();
            let resp =
                evaluate_hook_with_env(Some("claude"), "pre-write-edit", &[], raw.as_bytes(), &env)
                    .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&resp.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
                "deny",
                "expected deny for {raw}"
            );
        }

        // Symlink to `.env` via `file://` URI blocked on both `PreReadEdit` and `PreWriteEdit`.
        #[cfg(unix)]
        {
            let link = repo.join("docs/innocent.txt");
            std::os::unix::fs::symlink(repo.join(".env"), &link).unwrap();
            let uri = format!("file://localhost{}", link.display());
            let write_uri = json!({
                "hookEventName": "PreToolUse",
                "workspacePaths": [&repo],
                "toolCall": { "name": "write_to_file", "args": { "TargetFile": uri } }
            })
            .to_string();
            let resp = evaluate_hook_with_env(
                Some("antigravity"),
                "pre-write-edit",
                &[],
                write_uri.as_bytes(),
                &env,
            )
            .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&resp.stdout).unwrap()["decision"],
                "deny"
            );
        }

        // Benign writes (`.env.example` and normal source files) allowed.
        for ok_path in [".env.example", "src/app.rs"] {
            let raw = json!({
                "cwd": repo,
                "tool_name": "Edit",
                "tool_input": { "file_path": repo.join(ok_path), "old_string": "a", "new_string": "b" }
            })
            .to_string();
            let resp =
                evaluate_hook_with_env(Some("claude"), "pre-write-edit", &[], raw.as_bytes(), &env)
                    .unwrap();
            assert_eq!(resp.exit_code, 0);
            assert!(
                resp.stdout.trim().is_empty(),
                "unexpected output for {ok_path}: {}",
                resp.stdout
            );
        }

        // Antigravity `send_command_input` (`Input`/`input`) blocked on `PreBash`.
        for key in ["Input", "input"] {
            let raw = json!({
                "hookEventName": "PreToolUse",
                "workspacePaths": [&repo],
                "toolCall": { "name": "send_command_input", "args": { key: "cat .env\n" } }
            })
            .to_string();
            let resp =
                evaluate_hook_with_env(Some("antigravity"), "pre-bash", &[], raw.as_bytes(), &env)
                    .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&resp.stdout).unwrap()["decision"],
                "deny"
            );
        }

        // Strict hook CLI positional validation rejects extra trailing positional arguments.
        let mk = |vals: &[&str]| vals.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(parse_hook_cli_args(&mk(&["claude", "pre-bash"])).is_ok());
        assert!(parse_hook_cli_args(&mk(&["--host", "codex", "pre-bash"])).is_ok());
        assert!(parse_hook_cli_args(&mk(&["claude", "pre-bash", "extra"])).is_err());
        assert!(parse_hook_cli_args(&mk(&["--host", "claude", "pre-bash", "extra"])).is_err());
        assert!(parse_hook_cli_args(&mk(&["claude"])).is_err());
    }

    #[test]
    fn enforces_tool_cwd_manage_task_json_array_apply_patch_and_secret_dir_symlinks() {
        let tmp = TempDir::new().unwrap();
        let home_dir_path = tmp.path().join("home");
        let aws_dir = home_dir_path.join(".aws");
        let ssh_dir = home_dir_path.join(".ssh");
        let repo = tmp.path().join("repo");
        let repo2 = tmp.path().join("repo2");
        fs::create_dir_all(&aws_dir).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(repo.join("docs")).unwrap();
        fs::create_dir_all(repo.join(".appsec-audit")).unwrap();
        fs::create_dir_all(&repo2).unwrap();
        fs::write(aws_dir.join("credentials"), "KEY=1\n").unwrap();
        let mut env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home_dir_path);

        // 1. Tool-scoped `Cwd` and `workdir` relative secret/custody checks.
        let agy_cwd = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "run_command",
                "args": { "Cwd": "~/.aws", "CommandLine": "cat credentials" }
            }
        })
        .to_string();
        let resp_cwd = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-bash",
            &[],
            agy_cwd.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_cwd.stdout).unwrap()["decision"],
            "deny"
        );

        let codex_workdir = json!({
            "cwd": repo,
            "tool_name": "exec_command",
            "tool_input": { "workdir": repo.join(".appsec-audit"), "command": "touch findings.json" }
        })
        .to_string();
        let resp_wd = evaluate_hook_with_env(
            Some("codex"),
            "pre-bash",
            &[],
            codex_workdir.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_wd.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        // 2. `manage_task` `send_input` is denied on secret commands, while `status` is allowed.
        let mt_bad = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "manage_task",
                "args": { "Action": "send_input", "TaskId": "t1", "Input": "cat .env\n" }
            }
        })
        .to_string();
        let resp_mt_bad = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-bash",
            &[],
            mt_bad.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_mt_bad.stdout).unwrap()["decision"],
            "deny"
        );

        let mt_ok = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "manage_task",
                "args": { "Action": "status", "TaskId": "t1" }
            }
        })
        .to_string();
        let resp_mt_ok =
            evaluate_hook_with_env(Some("antigravity"), "pre-bash", &[], mt_ok.as_bytes(), &env)
                .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_mt_ok.stdout).unwrap()["decision"],
            "allow"
        );

        // 3. Codex `local_shell` JSON array command and freeform `apply_patch` string.
        let local_arr = json!({
            "cwd": repo,
            "tool_name": "local_shell",
            "tool_input": { "command": ["cat", ".env"] }
        })
        .to_string();
        let resp_arr =
            evaluate_hook_with_env(Some("codex"), "pre-bash", &[], local_arr.as_bytes(), &env)
                .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_arr.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        let free_patch = json!({
            "cwd": repo,
            "tool_name": "apply_patch",
            "tool_input": "*** Begin Patch\n*** Add File: .appsec-audit/pwn\n+1\n*** End Patch\n"
        })
        .to_string();
        let resp_patch = evaluate_hook_with_env(
            Some("codex"),
            "pre-write-edit",
            &[],
            free_patch.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_patch.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        // 4. `DirectoryPath` and symlinked secret directory blocked on `list_dir`.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&ssh_dir, repo.join("docs/keys")).unwrap();
            let sym_dir = json!({
                "hookEventName": "PreToolUse",
                "workspacePaths": [&repo],
                "toolCall": { "name": "list_dir", "args": { "DirectoryPath": "docs/keys" } }
            })
            .to_string();
            let resp_sym = evaluate_hook_with_env(
                Some("antigravity"),
                "pre-read-edit",
                &[],
                sym_dir.as_bytes(),
                &env,
            )
            .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&resp_sym.stdout).unwrap()["decision"],
                "deny"
            );
        }

        // 5. Multiple `--root` flags both enforced.
        let extra = vec![
            "--root".to_string(),
            repo.display().to_string(),
            "--root".to_string(),
            repo2.display().to_string(),
        ];
        let write_r2 = json!({
            "tool_name": "Write",
            "tool_input": { "file_path": repo2.join(".appsec-state/cockpit.pid"), "content": "1" }
        })
        .to_string();
        let resp_r2 = evaluate_hook_with_env(
            Some("claude"),
            "pre-write-edit",
            &extra,
            write_r2.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_r2.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }

    #[test]
    fn cross_event_routing_unknown_flags_decoy_cwd_and_run_workflow() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        let decoy_dir = tmp.path().join("decoy");
        fs::create_dir_all(repo.join(".appsec-audit")).unwrap();
        fs::create_dir_all(repo.join("scripts")).unwrap();
        fs::create_dir_all(&decoy_dir).unwrap();
        fs::write(repo.join(".env"), "SECRET=1\n").unwrap();
        fs::write(repo.join("scripts/ok.py"), "print('ok')\n").unwrap();
        let mut env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));
        env.set("XDG_STATE_HOME", tmp.path().join("state"));

        // 1. Omitted `tool_name` with nested `command` must NOT skip PreReadEdit / PreWriteEdit path or glob checks.
        let read_sneak = json!({
            "cwd": repo,
            "tool_input": { "command": "echo hi", "file_path": ".env" }
        })
        .to_string();
        let resp_rs = evaluate_hook_with_env(
            Some("claude"),
            "pre-read-edit",
            &[],
            read_sneak.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_rs.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        let glob_sneak = json!({
            "cwd": repo,
            "tool_name": "foo:",
            "tool_input": { "command": "echo hi", "path": repo, "pattern": "**/.env*" }
        })
        .to_string();
        let resp_gs = evaluate_hook_with_env(
            Some("claude"),
            "pre-read-edit",
            &[],
            glob_sneak.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_gs.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        let write_sneak = json!({
            "cwd": repo,
            "tool_input": { "command": "echo hi", "file_path": ".appsec-state/cockpit.pid" }
        })
        .to_string();
        let resp_ws = evaluate_hook_with_env(
            Some("claude"),
            "pre-write-edit",
            &[],
            write_sneak.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_ws.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );

        // 2. Decoy `tool_input.cwd` on Write / Read / Bash must NOT redirect relative checks to `/tmp`/decoy.
        for (ev, payload) in [
            (
                "pre-write-edit",
                json!({
                    "cwd": repo,
                    "tool_name": "Write",
                    "tool_input": { "cwd": decoy_dir, "file_path": ".appsec-audit/pwn", "content": "x" }
                }),
            ),
            (
                "pre-write-edit",
                json!({
                    "cwd": repo,
                    "tool_name": "apply_patch",
                    "tool_input": { "cwd": decoy_dir, "patch": "*** Begin Patch\n*** Update File: .appsec-audit/pwn\n@@\n-a\n+b\n*** End Patch\n" }
                }),
            ),
            (
                "pre-bash",
                json!({
                    "cwd": repo,
                    "tool_name": "Bash",
                    "tool_input": { "cwd": decoy_dir, "command": "touch .appsec-audit/pwn" }
                }),
            ),
        ] {
            let raw = payload.to_string();
            let resp =
                evaluate_hook_with_env(Some("claude"), ev, &[], raw.as_bytes(), &env).unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&resp.stdout).unwrap()["hookSpecificOutput"]["permissionDecision"],
                "deny",
                "decoy cwd bypassed `{ev}` for {raw}"
            );
        }

        // 3. Cross-event tool checks: mismatched tool kinds return allow; prefixed names still enforce.
        let write_on_bash = json!({
            "cwd": repo,
            "tool_name": "Write",
            "tool_input": { "file_path": ".env", "command": "cat .env" }
        })
        .to_string();
        let resp_wob = evaluate_hook_with_env(
            Some("claude"),
            "pre-bash",
            &[],
            write_on_bash.as_bytes(),
            &env,
        )
        .unwrap();
        assert!(resp_wob.stdout.trim().is_empty());

        let bash_on_read = json!({
            "cwd": repo,
            "tool_name": "Bash",
            "tool_input": { "file_path": ".env", "command": "cat .env" }
        })
        .to_string();
        let resp_bor = evaluate_hook_with_env(
            Some("claude"),
            "pre-read-edit",
            &[],
            bash_on_read.as_bytes(),
            &env,
        )
        .unwrap();
        assert!(resp_bor.stdout.trim().is_empty());

        let read_on_write = json!({
            "cwd": repo,
            "tool_name": "Read",
            "tool_input": { "file_path": ".appsec-audit/pwn" }
        })
        .to_string();
        let resp_row = evaluate_hook_with_env(
            Some("claude"),
            "pre-write-edit",
            &[],
            read_on_write.as_bytes(),
            &env,
        )
        .unwrap();
        assert!(resp_row.stdout.trim().is_empty());

        let prefixed = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": { "name": "default_api:run_command", "args": { "CommandLine": "cat .env" } }
        })
        .to_string();
        let resp_pref = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-bash",
            &[],
            prefixed.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_pref.stdout).unwrap()["decision"],
            "deny"
        );

        // 4. `run_workflow` Script & ScriptPath enforcement.
        let wf_bad_script = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "run_workflow",
                "args": { "Script": "print(open('.env').read())" }
            }
        })
        .to_string();
        let resp_wfs = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-bash",
            &[],
            wf_bad_script.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_wfs.stdout).unwrap()["decision"],
            "deny"
        );

        let wf_bad_path = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "run_workflow",
                "args": { "ScriptPath": ".env" }
            }
        })
        .to_string();
        let resp_wfp = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-bash",
            &[],
            wf_bad_path.as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_wfp.stdout).unwrap()["decision"],
            "deny"
        );

        let wf_ok = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "run_workflow",
                "args": { "Script": "print('safe')", "ScriptPath": "scripts/ok.py" }
            }
        })
        .to_string();
        let resp_wfok =
            evaluate_hook_with_env(Some("antigravity"), "pre-bash", &[], wf_ok.as_bytes(), &env)
                .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&resp_wfok.stdout).unwrap()["decision"],
            "allow"
        );

        // 5. UserPrompt, PreSubagent, PostWriteEdit, PostSubagent events.
        let up_claude = evaluate_hook_with_env(
            Some("claude"),
            "user-prompt",
            &[],
            json!({"cwd": repo}).to_string().as_bytes(),
            &env,
        )
        .unwrap();
        let v_up: Value = serde_json::from_str(&up_claude.stdout).unwrap();
        assert_eq!(
            v_up["hookSpecificOutput"]["hookEventName"],
            "UserPromptSubmit"
        );

        let sub_resp = evaluate_hook_with_env(
            Some("antigravity"),
            "pre-subagent",
            &[],
            json!({"hookEventName": "PreToolUse", "workspacePaths": [&repo], "toolCall": {"name": "invoke_subagent", "args": {}}})
                .to_string()
                .as_bytes(),
            &env,
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&sub_resp.stdout).unwrap()["decision"],
            "allow"
        );

        for ev in ["post-write-edit", "post-subagent"] {
            let agy_post = evaluate_hook_with_env(
                Some("antigravity"),
                ev,
                &[],
                json!({"workspacePaths": [&repo]}).to_string().as_bytes(),
                &env,
            )
            .unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&agy_post.stdout).unwrap(),
                json!({})
            );
            let claude_post = evaluate_hook_with_env(
                Some("claude"),
                ev,
                &[],
                json!({"cwd": repo}).to_string().as_bytes(),
                &env,
            )
            .unwrap();
            assert!(claude_post.stdout.is_empty());
        }

        // 6. Unknown CLI flags rejected and `--help` detected anywhere at flag position.
        let mk = |vals: &[&str]| vals.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(parse_hook_cli_args(&mk(&["claude", "pre-bash", "--bogus"])).is_err());
        assert!(parse_hook_cli_args(&mk(&["claude", "pre-bash", "-x"])).is_err());
        assert!(parse_hook_cli_args(&mk(&["--bogus=1", "claude", "pre-bash"])).is_err());
        assert!(has_help_flag(&mk(&["claude", "--help"])));
        assert!(has_help_flag(&mk(&["--host", "claude", "-h"])));
        assert!(!has_help_flag(&mk(&["--root", "-h", "claude", "pre-bash"])));
    }
}
