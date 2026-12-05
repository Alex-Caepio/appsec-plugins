//! Host detection, stdin parsing, multi-root workspace inference, and tri-host JSON hook codecs.

use crate::engine;
use crate::engine::env::{Env, SystemEnv};
use crate::engine::state::canonical_or_missing_with_env;
use serde_json::{Value, json};
use std::{fs, path::PathBuf};

pub const MAX_STDIN_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Claude,
    Codex,
    Antigravity,
}

impl Host {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" | "codex-cli" => Some(Self::Codex),
            "antigravity" | "agy" => Some(Self::Antigravity),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookEvent {
    SessionStart,
    UserPrompt,
    PreBash,
    PreReadEdit,
    PreWriteEdit,
    PreSubagent,
    PostWriteEdit,
    PostSubagent,
    Stop,
}

impl HookEvent {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "session-start" => Some(Self::SessionStart),
            "user-prompt" | "pre-invocation" => Some(Self::UserPrompt),
            "pre-bash" | "bash-guard" => Some(Self::PreBash),
            "pre-read-edit" => Some(Self::PreReadEdit),
            "pre-write-edit" | "naming-check" => Some(Self::PreWriteEdit),
            "pre-subagent" | "subagent-gate" => Some(Self::PreSubagent),
            "post-write-edit" | "post-bash" | "post-tool-use" | "edit-loop" => {
                Some(Self::PostWriteEdit)
            }
            "post-subagent" | "subagent-stop" | "subagent-release" => Some(Self::PostSubagent),
            "stop" => Some(Self::Stop),
            _ => None,
        }
    }

    pub fn is_pre_tool_use(self) -> bool {
        matches!(
            self,
            Self::PreBash | Self::PreReadEdit | Self::PreWriteEdit | Self::PreSubagent
        )
    }
}

#[derive(Clone, Debug)]
pub struct HookResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn parse_stdin_strict(raw: &[u8]) -> Result<Value, String> {
    if raw.len() > MAX_STDIN_BYTES {
        return Err(
            "Hook payload exceeded 1 MiB stdin limit; failing closed to protect custody and secret boundaries."
                .to_string(),
        );
    }
    let val = serde_json::from_slice::<Value>(raw).map_err(|_| {
        "Malformed JSON payload on PreToolUse hook stdin; failing closed.".to_string()
    })?;
    if !val.is_object() {
        return Err(
            "Non-object JSON payload on PreToolUse hook stdin; failing closed.".to_string(),
        );
    }
    Ok(val)
}

pub fn parse_stdin_lenient(raw: &[u8]) -> Value {
    if raw.len() > MAX_STDIN_BYTES {
        return json!({});
    }
    serde_json::from_slice::<Value>(raw)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn is_antigravity_payload(payload: &Value) -> bool {
    let Some(map) = payload.as_object() else {
        return false;
    };
    let has_camel = map.contains_key("hookEventName")
        || map.contains_key("toolCall")
        || map.contains_key("workspacePaths")
        || map.contains_key("conversationId");
    let has_snake = map.contains_key("hook_event_name") || map.contains_key("tool_input");
    has_camel && !has_snake
}

fn raw_bytes_look_like_antigravity_object(slice: &[u8]) -> bool {
    let mut i = 0usize;
    while i < slice.len() && matches!(slice[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    if slice.get(i) != Some(&b'{') {
        return false;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut key_start: Option<usize> = None;
    let mut has_camel = false;
    let mut has_snake = false;

    while i < slice.len() {
        let b = slice[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
                if let Some(start) = key_start.take() {
                    let mut j = i + 1;
                    while j < slice.len() && matches!(slice[j], b' ' | b'\t' | b'\n' | b'\r') {
                        j += 1;
                    }
                    if slice.get(j) == Some(&b':') {
                        let key = &slice[start..i];
                        if matches!(
                            key,
                            b"hookEventName" | b"toolCall" | b"workspacePaths" | b"conversationId"
                        ) {
                            has_camel = true;
                        } else if matches!(key, b"hook_event_name" | b"tool_input") {
                            has_snake = true;
                        }
                    }
                }
            }
        } else {
            match b {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                b'"' => {
                    in_str = true;
                    if depth == 1 {
                        key_start = Some(i + 1);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    has_camel && !has_snake
}

pub fn detect_host_with_env(
    explicit: Option<&str>,
    payload: &Value,
    env: &dyn Env,
) -> Result<Host, String> {
    if let Some(raw) = explicit {
        return Host::parse(raw).ok_or_else(|| {
            format!("Unsupported hook host `{raw}` (expected claude, codex, or antigravity).")
        });
    }
    if is_antigravity_payload(payload) {
        return Ok(Host::Antigravity);
    }
    if env.non_empty_os("CLAUDE_PROJECT_DIR").is_some()
        || env.non_empty_os("CLAUDE_PLUGIN_ROOT").is_some()
    {
        return Ok(Host::Claude);
    }
    if env.non_empty_os("CODEX_THREAD_ID").is_some()
        || env.non_empty_os("CODEX_PLUGIN_ROOT").is_some()
    {
        return Ok(Host::Codex);
    }
    Ok(Host::Claude)
}

pub fn detect_host_from_raw_bytes(
    explicit: Option<&str>,
    raw_bytes: &[u8],
    env: &dyn Env,
) -> Result<Host, String> {
    if let Some(raw) = explicit {
        return Host::parse(raw).ok_or_else(|| {
            format!("Unsupported hook host `{raw}` (expected claude, codex, or antigravity).")
        });
    }
    let slice = &raw_bytes[..raw_bytes.len().min(MAX_STDIN_BYTES)];
    if raw_bytes_look_like_antigravity_object(slice) {
        return Ok(Host::Antigravity);
    }
    detect_host_with_env(None, &json!({}), env)
}

pub fn detect_host(explicit: Option<&str>, payload: &Value) -> Result<Host, String> {
    detect_host_with_env(explicit, payload, &SystemEnv)
}

pub fn extract_flag_values(args: &[String], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if let Some(val) = args.get(i + 1).filter(|v| !v.starts_with("--")) {
                out.push(val.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = args[i].strip_prefix(&prefix) {
            out.push(rest.to_string());
        }
        i += 1;
    }
    out
}

pub fn extract_flag_value(args: &[String], flag: &str) -> Option<String> {
    extract_flag_values(args, flag).into_iter().next()
}

fn push_unique_root(roots: &mut Vec<PathBuf>, raw: &str, env: &dyn Env) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return;
    }
    let uri_norm = super::paths::strip_file_uri(trimmed);
    if uri_norm.contains('\0') {
        return;
    }
    let expanded = expand_tilde_with_env(uri_norm.as_ref(), env);
    let clean = expanded.trim();
    if clean.is_empty() || clean.contains('\0') {
        return;
    }
    let pb = PathBuf::from(clean);
    let resolved = canonical_or_missing_with_env(&pb, env).unwrap_or_else(|_| {
        if pb.is_absolute() {
            engine::normalize_lexical(&pb)
        } else if let Ok(cur) = env.current_dir() {
            engine::normalize_lexical(&cur.join(&pb))
        } else {
            engine::normalize_lexical(&pb)
        }
    });
    if !roots.iter().any(|existing| existing == &resolved) {
        roots.push(resolved);
    }
}

pub fn infer_roots_with_env(extra_args: &[String], payload: &Value, env: &dyn Env) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for raw in extract_flag_values(extra_args, "--root")
        .into_iter()
        .chain(extract_flag_values(extra_args, "--project"))
    {
        push_unique_root(&mut roots, &raw, env);
    }
    if let Some(cwd) = payload.get("cwd").and_then(Value::as_str) {
        push_unique_root(&mut roots, cwd, env);
    }
    if let Some(arr) = payload.get("workspacePaths").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            push_unique_root(&mut roots, item, env);
        }
    }
    if let Some(claude_dir) = env.non_empty("CLAUDE_PROJECT_DIR") {
        push_unique_root(&mut roots, &claude_dir, env);
    }
    if roots.is_empty() {
        if let Ok(cwd) = env.current_dir() {
            let canon = fs::canonicalize(&cwd).unwrap_or(cwd);
            roots.push(canon);
        } else {
            roots.push(PathBuf::from("."));
        }
    }
    roots
}

fn expand_tilde_with_env(raw: &str, env: &dyn Env) -> String {
    let home_opt = env
        .non_empty("HOME")
        .or_else(|| env.non_empty("USERPROFILE"))
        .map(PathBuf::from)
        .or_else(engine::home_dir);
    if raw == "~"
        && let Some(home) = home_opt
    {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home_opt
    {
        let clean_rest = rest.trim_start_matches(['/', '\\']);
        if clean_rest.is_empty() {
            return home.to_string_lossy().into_owned();
        }
        let rest_path = std::path::Path::new(clean_rest);
        if !rest_path.is_absolute()
            && !rest_path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::Prefix(_) | std::path::Component::RootDir
                )
            })
        {
            return home.join(rest_path).to_string_lossy().into_owned();
        }
        let mut joined = home;
        for seg in clean_rest.split(['/', '\\']).filter(|s| !s.is_empty()) {
            joined.push(seg);
        }
        return joined.to_string_lossy().into_owned();
    }
    raw.to_string()
}

fn tool_args_scope_opt(payload: &Value) -> Option<&Value> {
    payload
        .get("tool_input")
        .filter(|v| !v.is_null())
        .or_else(|| payload.pointer("/toolCall/args").filter(|v| !v.is_null()))
        .or_else(|| {
            payload
                .pointer("/toolCall/arguments")
                .filter(|v| !v.is_null())
        })
}

fn cwd_keys_for_tool(tool_name: &str) -> Option<&'static [&'static str]> {
    match tool_name {
        "run_command" | "run_workflow" => Some(&["Cwd", "cwd"]),
        "exec_command" | "shell" | "shell_command" | "local_shell" => Some(&[
            "workdir",
            "working_dir",
            "working_directory",
            "workingDirectory",
            "cwd",
        ]),
        "terminal" | "command" => Some(&[
            "workdir",
            "working_dir",
            "working_directory",
            "workingDirectory",
            "Cwd",
            "cwd",
        ]),
        _ => None,
    }
}

/// Extract tool-scoped working directory for shell tools that honor a cwd parameter
/// (`run_command`/`run_workflow` `Cwd`, `exec_command`/`shell` `workdir`, etc.).
pub fn extract_tool_cwd_with_env(
    payload: &Value,
    roots: &[PathBuf],
    env: &dyn Env,
) -> Option<PathBuf> {
    let tool_name = extract_tool_name(payload)?;
    let keys = cwd_keys_for_tool(&tool_name)?;
    let scope = tool_args_scope_opt(payload)?;
    let map = scope.as_object()?;
    let raw = keys
        .iter()
        .find_map(|k| map.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))?;
    let uri_norm = super::paths::strip_file_uri(raw);
    if uri_norm.contains('\0') {
        return None;
    }
    let expanded = expand_tilde_with_env(uri_norm.as_ref(), env);
    let clean = expanded.trim();
    if clean.is_empty() || clean.contains('\0') {
        return None;
    }
    let pb = PathBuf::from(clean);
    let abs = if pb.is_absolute() {
        pb
    } else if let Some(existing) = roots.iter().find_map(|base| {
        let cand = base.join(&pb);
        cand.exists().then_some(cand)
    }) {
        existing
    } else if let Some(base) = roots.first() {
        base.join(pb)
    } else if let Ok(cur) = env.current_dir() {
        cur.join(pb)
    } else {
        pb
    };
    if abs.to_string_lossy().contains('\0') {
        return None;
    }
    Some(
        canonical_or_missing_with_env(&abs, env)
            .unwrap_or_else(|_| engine::normalize_lexical(&abs)),
    )
}

pub fn extract_tool_name(payload: &Value) -> Option<String> {
    let raw = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("toolCall")
                .and_then(|tc| tc.get("name"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let normalized = raw
        .rsplit(['.', ':', '/'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

pub fn is_shell_tool(name: &str) -> bool {
    matches!(
        name,
        "bash"
            | "shell"
            | "terminal"
            | "run_command"
            | "run_workflow"
            | "send_command_input"
            | "manage_task"
            | "exec_command"
            | "command"
            | "shell_command"
            | "local_shell"
            | "write_stdin"
    )
}

fn collect_top_level_strings(scope: &Value, keys: &[&str]) -> Vec<String> {
    let Some(map) = scope.as_object() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for key in keys {
        if let Some(val) = map.get(*key) {
            match val {
                Value::String(s) if !s.trim().is_empty() => {
                    if !out.iter().any(|item| item == s) {
                        out.push(s.clone());
                    }
                }
                Value::Array(arr) => {
                    for s in arr.iter().filter_map(Value::as_str) {
                        if !s.trim().is_empty() && !out.iter().any(|item| item == s) {
                            out.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

pub fn extract_run_workflow_scripts(payload: &Value) -> Vec<String> {
    if let Some(name) = extract_tool_name(payload)
        && name != "run_workflow"
    {
        return Vec::new();
    }
    let scope = tool_args_scope_opt(payload).unwrap_or(payload);
    collect_top_level_strings(scope, &["Script", "script"])
}

pub fn extract_run_workflow_script_paths(payload: &Value) -> Vec<String> {
    if let Some(name) = extract_tool_name(payload)
        && name != "run_workflow"
    {
        return Vec::new();
    }
    let scope = tool_args_scope_opt(payload).unwrap_or(payload);
    collect_top_level_strings(scope, &["ScriptPath", "script_path", "scriptPath"])
}

pub fn format_run_workflow_python_command(script: &str) -> String {
    let mut delim = "__APPSEC_WORKFLOW_EOF__".to_string();
    while script
        .lines()
        .any(|line| line.trim_end_matches('\r') == delim)
    {
        delim.push('_');
    }
    format!("python3 - <<'{delim}'\n{script}\n{delim}\n")
}

pub fn is_read_tool(name: &str) -> bool {
    matches!(
        name,
        "read"
            | "read_file"
            | "view_file"
            | "view_file_outline"
            | "view_code_item"
            | "grep"
            | "glob"
            | "grep_search"
            | "find_by_name"
            | "grep_files"
            | "find_files"
            | "list_dir"
    )
}

pub fn is_search_tool(name: &str) -> bool {
    matches!(
        name,
        "grep" | "glob" | "grep_search" | "find_by_name" | "grep_files" | "find_files" | "list_dir"
    )
}

pub fn is_write_tool(name: &str) -> bool {
    matches!(
        name,
        "write"
            | "edit"
            | "multiedit"
            | "multi_edit"
            | "notebookedit"
            | "notebook_edit"
            | "apply_patch"
            | "write_to_file"
            | "write_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "edit_file"
    )
}

pub fn is_subagent_tool(name: &str) -> bool {
    matches!(name, "agent" | "task" | "invoke_subagent" | "spawn_agent")
}

pub fn build_boundary_context(
    roots: &[PathBuf],
    event: HookEvent,
    host: Host,
    payload: &Value,
    env: &dyn Env,
) -> Option<String> {
    let legacy_root = roots.iter().find(|r| r.join(".appsec-audit").exists());
    let ext_state = roots
        .iter()
        .find_map(|r| engine::state::peek_existing_state_dir_with_env(r, env));
    let has_repo_audit = legacy_root.is_some();

    if !has_repo_audit && ext_state.is_none() {
        return None;
    }

    // Avoid trajectory/token bloat on UserPrompt / Antigravity PreInvocation:
    // - On Antigravity `PreInvocation` (fires before every model turn), skip when `invocationNum > 0`
    //   and only emit on `invocationNum == 0` when a legacy `.appsec-audit` dir is present in the repo.
    // - On Claude/Codex `UserPromptSubmit`, `SessionStart` already injected state context, so only emit
    //   a reminder on user prompts when legacy `.appsec-audit` exists in the repo.
    if event == HookEvent::UserPrompt {
        if host == Host::Antigravity
            && payload
                .get("invocationNum")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                > 0
        {
            return None;
        }
        if !has_repo_audit {
            return None;
        }
    }

    let mut parts = Vec::new();
    parts.push(
        "[appsec-cockpit] Read-only target repository boundary active (use `appsec_*` MCP tools; zero writes inside target repo)."
            .to_string(),
    );
    if let Some(state_dir) = &ext_state {
        parts.push(format!("External AppSec state: `{}`.", state_dir.display()));
    }
    if has_repo_audit {
        parts.push(
            "Warning: legacy `.appsec-audit` exists inside repo — keep all new scan/cockpit state external."
                .to_string(),
        );
    }
    Some(parts.join(" "))
}

pub fn allow_output(host: Host) -> HookResponse {
    match host {
        Host::Antigravity => HookResponse {
            exit_code: 0,
            stdout: "{\"decision\":\"allow\"}\n".to_string(),
            stderr: String::new(),
        },
        Host::Claude | Host::Codex => HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}

pub fn empty_object_output(host: Host) -> HookResponse {
    match host {
        Host::Antigravity => HookResponse {
            exit_code: 0,
            stdout: "{}\n".to_string(),
            stderr: String::new(),
        },
        Host::Claude | Host::Codex => HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}

pub fn stop_output(host: Host) -> HookResponse {
    match host {
        Host::Antigravity => allow_output(host),
        Host::Claude | Host::Codex => HookResponse {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}

pub fn deny_output(host: Host, reason: &str) -> HookResponse {
    match host {
        Host::Antigravity => {
            let body = json!({
                "decision": "deny",
                "reason": format!("BLOCKED: {reason}")
            });
            HookResponse {
                exit_code: 0,
                stdout: format!("{body}\n"),
                stderr: String::new(),
            }
        }
        Host::Claude | Host::Codex => {
            let body = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            });
            HookResponse {
                exit_code: 0,
                stdout: format!("{body}\n"),
                stderr: String::new(),
            }
        }
    }
}

pub fn context_output(host: Host, event: HookEvent, text: Option<String>) -> HookResponse {
    let Some(msg) = text.filter(|s| !s.trim().is_empty()) else {
        return empty_object_output(host);
    };
    match host {
        Host::Antigravity => {
            if matches!(event, HookEvent::Stop) {
                return stop_output(host);
            }
            let body = json!({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": msg
                    }
                }]
            });
            HookResponse {
                exit_code: 0,
                stdout: format!("{body}\n"),
                stderr: String::new(),
            }
        }
        Host::Claude | Host::Codex => {
            let ev_name = match event {
                HookEvent::SessionStart => "SessionStart",
                HookEvent::UserPrompt => "UserPromptSubmit",
                HookEvent::Stop => "Stop",
                _ => "PreToolUse",
            };
            let body = json!({
                "hookSpecificOutput": {
                    "hookEventName": ev_name,
                    "additionalContext": msg
                }
            });
            HookResponse {
                exit_code: 0,
                stdout: format!("{body}\n"),
                stderr: String::new(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::env::mock::MockEnv;
    use tempfile::TempDir;

    #[test]
    fn parses_stdin_strict_and_lenient_and_rejects_non_objects() {
        assert!(parse_stdin_strict(br#"{"a":1}"#).is_ok());
        for bad in [b"[]".as_slice(), b"123", b"null", b"\"str\"", b"{bad"] {
            assert!(
                parse_stdin_strict(bad).is_err(),
                "expected strict err for {:?}",
                String::from_utf8_lossy(bad)
            );
            assert_eq!(parse_stdin_lenient(bad), json!({}));
        }
        let oversized = vec![b' '; MAX_STDIN_BYTES + 1];
        assert!(parse_stdin_strict(&oversized).is_err());
        assert_eq!(parse_stdin_lenient(&oversized), json!({}));
    }

    #[test]
    fn detects_hosts_from_env_payload_and_raw_bytes_without_string_collisions() {
        let tmp = TempDir::new().unwrap();
        let env_empty = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        assert_eq!(
            detect_host_with_env(None, &json!({}), &env_empty).unwrap(),
            Host::Claude
        );
        assert!(detect_host_with_env(Some("unknown-host"), &json!({}), &env_empty).is_err());
        assert_eq!(
            detect_host_with_env(Some("agy"), &json!({}), &env_empty).unwrap(),
            Host::Antigravity
        );

        // Blank env vars must not trigger host detection.
        let mut env_blank = env_empty.clone();
        env_blank.set("CLAUDE_PROJECT_DIR", "   ");
        env_blank.set("CODEX_THREAD_ID", "thread-1");
        assert_eq!(
            detect_host_with_env(None, &json!({}), &env_blank).unwrap(),
            Host::Codex
        );

        let mut env_codex_root = env_empty.clone();
        env_codex_root.set("CODEX_PLUGIN_ROOT", "/opt/codex-plugin");
        assert_eq!(
            detect_host_with_env(None, &json!({}), &env_codex_root).unwrap(),
            Host::Codex
        );

        let mut env_claude = env_empty.clone();
        env_claude.set("CLAUDE_PROJECT_DIR", tmp.path());
        assert_eq!(
            detect_host_with_env(None, &json!({}), &env_claude).unwrap(),
            Host::Claude
        );

        // Mixed camel+snake keys are NOT treated as Antigravity.
        let mixed = json!({
            "hookEventName": "PreToolUse",
            "tool_input": { "command": "ls" }
        });
        assert_eq!(
            detect_host_with_env(None, &mixed, &env_codex_root).unwrap(),
            Host::Codex
        );

        // Raw malformed/oversized Claude payload with `"toolCall"` inside a string value.
        let claude_str_collision =
            br#"{"tool_name":"Write","tool_input":{"content":"\"toolCall\"","x":"#;
        assert_eq!(
            detect_host_from_raw_bytes(None, claude_str_collision, &env_codex_root).unwrap(),
            Host::Codex
        );

        // Raw malformed Antigravity payload with `"tool_input"` inside an arg string.
        let agy_str_collision =
            br#"{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"echo \"tool_input\""#;
        assert_eq!(
            detect_host_from_raw_bytes(None, agy_str_collision, &env_claude).unwrap(),
            Host::Antigravity
        );

        // Non-object raw bytes do not match Antigravity even if they contain `"toolCall"`.
        assert_eq!(
            detect_host_from_raw_bytes(None, br#"["\"toolCall\""]"#, &env_codex_root).unwrap(),
            Host::Codex
        );
    }

    #[test]
    fn normalizes_roots_tilde_and_extracts_tool_names_and_cwds_safely() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws0 = tmp.path().join("ws0");
        let ws1 = tmp.path().join("ws1");
        fs::create_dir_all(home.join(".aws")).unwrap();
        fs::create_dir_all(&ws0).unwrap();
        fs::create_dir_all(ws1.join("sub")).unwrap();

        let mut env = MockEnv::new(&ws0, &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);

        // `push_unique_root` strips `file://`, expands `~/`, ignores NUL, and deduplicates.
        let extra = vec![
            "--root".to_string(),
            format!("file://localhost{}", ws0.display()),
            "--project".to_string(),
            "~/home_sub_missing".to_string(),
            "--root".to_string(),
            format!("{}\0bad", ws1.display()),
        ];
        let payload = json!({
            "cwd": ws0,
            "workspacePaths": [ws0, ws1]
        });
        let roots = infer_roots_with_env(&extra, &payload, &env);
        assert_eq!(roots.len(), 3);
        assert_eq!(roots[0], fs::canonicalize(&ws0).unwrap());
        assert_eq!(
            roots[1],
            fs::canonicalize(&home).unwrap().join("home_sub_missing")
        );
        assert_eq!(roots[2], fs::canonicalize(&ws1).unwrap());

        // `~//` must never reset `home.join` to `/`.
        assert_eq!(
            expand_tilde_with_env("~//.aws", &env),
            home.join(".aws").to_string_lossy().into_owned()
        );
        assert_eq!(
            expand_tilde_with_env("~///", &env),
            home.to_string_lossy().into_owned()
        );

        // `extract_tool_name` strips prefixes and rejects empty trailing-separator names.
        assert_eq!(
            extract_tool_name(&json!({"toolCall": {"name": "default_api:run_command"}})).as_deref(),
            Some("run_command")
        );
        for empty_name in ["", "   ", "foo:", "ns.", "pkg/", "foo:  "] {
            assert_eq!(
                extract_tool_name(&json!({"tool_name": empty_name})),
                None,
                "expected None for `{empty_name}`"
            );
        }

        // `extract_tool_cwd_with_env` gates by shell tools that accept cwd & rejects NUL/decoys.
        let agy_cmd = json!({
            "toolCall": {
                "name": "run_command",
                "args": { "Cwd": "~//.aws", "CommandLine": "cat credentials" }
            }
        });
        assert_eq!(
            extract_tool_cwd_with_env(&agy_cmd, &roots, &env),
            Some(fs::canonicalize(home.join(".aws")).unwrap())
        );

        // Relative `Cwd` resolves against existing root in `roots[1..]`.
        let agy_rel = json!({
            "toolCall": {
                "name": "run_workflow",
                "args": { "Cwd": "sub", "Script": "print('ok')" }
            }
        });
        assert_eq!(
            extract_tool_cwd_with_env(&agy_rel, &roots, &env),
            Some(fs::canonicalize(ws1.join("sub")).unwrap())
        );

        // Codex `exec_command` prefers `workdir` over decoy `Cwd`.
        let codex_cmd = json!({
            "tool_name": "exec_command",
            "tool_input": { "Cwd": "/tmp", "workdir": ws1.join("sub"), "command": "ls" }
        });
        assert_eq!(
            extract_tool_cwd_with_env(&codex_cmd, &roots, &env),
            Some(fs::canonicalize(ws1.join("sub")).unwrap())
        );

        // Non-shell tools, Claude `Bash`, `write_stdin`, omitted tool_name, and NUL cwds -> None.
        for decoy in [
            json!({"tool_name": "Write", "tool_input": {"cwd": "/tmp", "file_path": ".env"}}),
            json!({"tool_name": "Read", "tool_input": {"cwd": "/tmp", "file_path": ".env"}}),
            json!({"tool_name": "apply_patch", "tool_input": {"workdir": "/tmp", "patch": "..."}}),
            json!({"tool_name": "Bash", "tool_input": {"cwd": "/tmp", "command": "cat .env"}}),
            json!({"tool_name": "write_stdin", "tool_input": {"cwd": "/tmp", "chars": "cat .env"}}),
            json!({"tool_input": {"cwd": "/tmp", "file_path": ".env"}}),
            json!({"tool_name": "run_command", "toolCall": {"name": "run_command", "args": {"Cwd": "sub\0bad"}}}),
            json!({"tool_name": "run_command", "toolCall": {"name": "run_command", "args": {"Cwd": "file:///tmp/x%00y"}}}),
        ] {
            assert_eq!(
                extract_tool_cwd_with_env(&decoy, &roots, &env),
                None,
                "expected None cwd for {decoy}"
            );
        }
    }

    #[test]
    fn extracts_run_workflow_scripts_paths_and_formats_boundary_outputs() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".appsec-audit")).unwrap();
        let mut env = MockEnv::new(&repo, &tmp.path().join("bin/appsec-cockpit"));
        env.set("XDG_STATE_HOME", tmp.path().join("state"));

        assert!(is_shell_tool("run_workflow"));
        let wf_payload = json!({
            "hookEventName": "PreToolUse",
            "workspacePaths": [&repo],
            "toolCall": {
                "name": "run_workflow",
                "args": {
                    "Script": "open('.env').read()\n__APPSEC_WORKFLOW_EOF__",
                    "ScriptPath": ".env"
                }
            }
        });
        assert_eq!(
            extract_run_workflow_scripts(&wf_payload),
            vec!["open('.env').read()\n__APPSEC_WORKFLOW_EOF__".to_string()]
        );
        assert_eq!(
            extract_run_workflow_script_paths(&wf_payload),
            vec![".env".to_string()]
        );
        let formatted =
            format_run_workflow_python_command("open('.env').read()\n__APPSEC_WORKFLOW_EOF__");
        assert!(formatted.starts_with("python3 - <<'__APPSEC_WORKFLOW_EOF___'\n"));

        // Non-workflow tool must not extract `Script`/`ScriptPath`.
        let other_payload = json!({
            "tool_name": "Write",
            "tool_input": { "Script": "x", "ScriptPath": ".env" }
        });
        assert!(extract_run_workflow_scripts(&other_payload).is_empty());
        assert!(extract_run_workflow_script_paths(&other_payload).is_empty());

        // Claude/Codex `UserPromptSubmit` context emitted when legacy `.appsec-audit` exists.
        let roots = vec![fs::canonicalize(&repo).unwrap()];
        let ctx =
            build_boundary_context(&roots, HookEvent::UserPrompt, Host::Codex, &json!({}), &env);
        assert!(ctx.is_some());
        let resp = context_output(Host::Codex, HookEvent::UserPrompt, ctx);
        let v: Value = serde_json::from_str(&resp.stdout).unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "UserPromptSubmit");
    }
}
