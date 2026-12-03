//! Tri-host lifecycle hook router (Claude Code, Codex CLI, Antigravity).

pub mod codec;
pub mod lexer;
pub mod policy;

use crate::engine::env::{Env, SystemEnv};
use codec::{
    MAX_STDIN_BYTES, allow_output, build_boundary_context, context_output, deny_output,
    detect_host_with_env, empty_object_output, extract_flag_value, extract_tool_name,
    infer_roots_with_env, is_read_tool, is_search_tool, is_shell_tool, is_subagent_tool,
    is_write_tool, parse_stdin_lenient, parse_stdin_strict, stop_output,
};
pub use codec::{HookEvent, HookResponse, Host, detect_host};
use policy::{
    check_bash_command, check_write_inside_repo_audit_state, extract_commands, extract_paths,
    extract_search_globs, is_sensitive_secret_dir, is_sensitive_secret_glob,
    is_sensitive_secret_path_with_roots,
};
use serde_json::json;
use std::io::{self, Read, Write};

pub fn evaluate_hook_with_env(
    explicit_host: Option<&str>,
    raw_event: &str,
    extra_args: &[String],
    stdin_bytes: &[u8],
    env: &dyn Env,
) -> Result<HookResponse, String> {
    let event = HookEvent::parse(raw_event)
        .ok_or_else(|| format!("Unknown hook event `{raw_event}`."))?;

    let payload = if event.is_pre_tool_use() {
        match parse_stdin_strict(stdin_bytes) {
            Ok(val) => val,
            Err(reason) => {
                let host = detect_host_with_env(explicit_host, &json!({}), env)?;
                return Ok(deny_output(host, &reason));
            }
        }
    } else {
        parse_stdin_lenient(stdin_bytes)
    };

    let host = detect_host_with_env(explicit_host, &payload, env)?;
    let roots = infer_roots_with_env(extra_args, &payload, env);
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
            for cmd in extract_commands(&payload) {
                if let Some(reason) = check_bash_command(&cmd, &roots) {
                    return Ok(deny_output(host, &reason));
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
            if tool_name.is_none() && !extract_commands(&payload).is_empty() {
                return Ok(allow_output(host));
            }
            let search_mode = tool_name.as_deref().is_some_and(is_search_tool);
            for p in extract_paths(&payload, tool_name.as_deref()) {
                if is_sensitive_secret_path_with_roots(&p, &roots, true)
                    || (search_mode && is_sensitive_secret_dir(&p))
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
                    if is_sensitive_secret_glob(&g, &roots, true) {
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
            if tool_name.is_none() && !extract_commands(&payload).is_empty() {
                return Ok(allow_output(host));
            }
            for p in extract_paths(&payload, tool_name.as_deref()) {
                if let Some(reason) = check_write_inside_repo_audit_state(&p, &roots) {
                    return Ok(deny_output(host, &reason));
                }
            }
            Ok(allow_output(host))
        }
        HookEvent::PreSubagent => {
            if let Some(ref name) = tool_name
                && !is_subagent_tool(name)
            {
                return Ok(allow_output(host));
            }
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
    evaluate_hook_with_env(explicit_host, raw_event, extra_args, stdin_bytes, &SystemEnv)
}

pub fn run(args: &[String]) -> Result<i32, String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        println!(
            "Usage: appsec-cockpit hook [claude|codex|antigravity|agy] <event> [--root PATH] [--project PATH]\n\
             Events: session-start | user-prompt | pre-invocation | pre-bash | pre-read-edit | pre-write-edit | pre-subagent | post-write-edit | post-subagent | subagent-stop | stop"
        );
        return Ok(0);
    }

    let (explicit_host, rest) = if Host::parse(&args[0]).is_some() {
        (Some(args[0].as_str()), &args[1..])
    } else {
        (None, args)
    };
    let Some(raw_event) = rest.first().map(String::as_str) else {
        return Err("Missing hook event argument.".to_string());
    };
    let extra = &rest[1..];
    let host_flag = extract_flag_value(extra, "--host");

    let mut stdin_bytes = Vec::new();
    io::stdin()
        .take(MAX_STDIN_BYTES as u64 + 1)
        .read_to_end(&mut stdin_bytes)
        .map_err(|e| format!("Failed reading hook stdin: {e}"))?;

    let resp = evaluate_hook(
        host_flag.as_deref().or(explicit_host),
        raw_event,
        extra,
        &stdin_bytes,
    )?;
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
    use serde_json::Value;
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
        let resp = evaluate_hook_with_env(Some("claude"), "pre-write-edit", &[], &big, &env).unwrap();
        let v: Value = serde_json::from_str(&resp.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");

        // Malformed JSON PreToolUse -> deny.
        let bad = evaluate_hook_with_env(Some("antigravity"), "pre-bash", &[], b"{bad", &env).unwrap();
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
}
