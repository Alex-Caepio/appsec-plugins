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
    if env.var_os("CLAUDE_PROJECT_DIR").is_some() || env.var_os("CLAUDE_PLUGIN_ROOT").is_some() {
        return Ok(Host::Claude);
    }
    if env.var_os("CODEX_THREAD_ID").is_some() || env.var_os("CODEX_PLUGIN_ROOT").is_some() {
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
    let preview = String::from_utf8_lossy(slice);
    let has_camel = preview.contains("\"hookEventName\"")
        || preview.contains("\"toolCall\"")
        || preview.contains("\"workspacePaths\"")
        || preview.contains("\"conversationId\"");
    let has_snake = preview.contains("\"hook_event_name\"") || preview.contains("\"tool_input\"");
    if has_camel && !has_snake {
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
    if trimmed.is_empty() {
        return;
    }
    let pb = PathBuf::from(trimmed);
    let resolved = canonical_or_missing_with_env(&pb, env).unwrap_or(pb);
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
        return home.join(rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

/// Extract tool-scoped working directory (`toolCall.args.Cwd`, `tool_input.workdir`, etc.).
pub fn extract_tool_cwd_with_env(
    payload: &Value,
    roots: &[PathBuf],
    env: &dyn Env,
) -> Option<PathBuf> {
    let scope = payload
        .get("tool_input")
        .or_else(|| payload.pointer("/toolCall/args"))
        .or_else(|| payload.pointer("/toolCall/arguments"))?;
    let map = scope.as_object()?;
    let raw = [
        "Cwd",
        "cwd",
        "workdir",
        "working_dir",
        "workingDirectory",
        "working_directory",
    ]
    .iter()
    .find_map(|k| map.get(*k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty())?;
    let uri_norm = super::paths::strip_file_uri(raw);
    let expanded = expand_tilde_with_env(uri_norm.as_ref(), env);
    let pb = PathBuf::from(&expanded);
    let abs = if pb.is_absolute() {
        pb
    } else if let Some(base) = roots.first() {
        base.join(pb)
    } else if let Ok(cur) = env.current_dir() {
        cur.join(pb)
    } else {
        pb
    };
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
        .to_ascii_lowercase();
    Some(normalized)
}

pub fn is_shell_tool(name: &str) -> bool {
    matches!(
        name,
        "bash"
            | "shell"
            | "terminal"
            | "run_command"
            | "send_command_input"
            | "manage_task"
            | "exec_command"
            | "command"
            | "shell_command"
            | "local_shell"
            | "write_stdin"
    )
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
