//! Tri-host lifecycle hook router (Claude Code, Codex CLI, Antigravity).

use crate::engine::{self, canonical_or_missing, home_dir, normalize_lexical};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_STDIN_BYTES: usize = 1024 * 1024;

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
}

#[derive(Clone, Debug)]
pub struct HookResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn parse_stdin_json(raw: &[u8]) -> Value {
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

pub fn detect_host(explicit: Option<&str>, payload: &Value) -> Result<Host, String> {
    if let Some(raw) = explicit {
        return Host::parse(raw)
            .ok_or_else(|| format!("Unsupported hook host `{raw}` (expected claude, codex, or antigravity)."));
    }
    if is_antigravity_payload(payload) {
        return Ok(Host::Antigravity);
    }
    if env::var_os("CLAUDE_PROJECT_DIR").is_some() || env::var_os("CLAUDE_PLUGIN_ROOT").is_some() {
        return Ok(Host::Claude);
    }
    if env::var_os("CODEX_THREAD_ID").is_some() {
        return Ok(Host::Codex);
    }
    Ok(Host::Claude)
}

fn extract_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn infer_root(extra_args: &[String], payload: &Value) -> PathBuf {
    if let Some(raw) = extract_flag_value(extra_args, "--root")
        .or_else(|| extract_flag_value(extra_args, "--project"))
    {
        let pb = PathBuf::from(raw);
        return canonical_or_missing(&pb).unwrap_or(pb);
    }
    if let Some(cwd) = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pb = PathBuf::from(cwd);
        return canonical_or_missing(&pb).unwrap_or(pb);
    }
    if let Some(ws) = payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find_map(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let pb = PathBuf::from(ws);
        return canonical_or_missing(&pb).unwrap_or(pb);
    }
    if let Some(claude_dir) = env::var_os("CLAUDE_PROJECT_DIR") {
        let pb = PathBuf::from(claude_dir);
        if !pb.as_os_str().is_empty() {
            return canonical_or_missing(&pb).unwrap_or(pb);
        }
    }
    env::current_dir()
        .map(|d| std::fs::canonicalize(&d).unwrap_or(d))
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn collect_strings_for_keys(value: &Value, keys: &[&str], out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for k in keys {
                if let Some(v) = map.get(*k) {
                    match v {
                        Value::String(s) if !s.trim().is_empty() => {
                            if !out.iter().any(|p| p == s) {
                                out.push(s.clone());
                            }
                        }
                        Value::Array(arr) => {
                            for item in arr.iter().filter_map(Value::as_str) {
                                if !item.trim().is_empty() && !out.iter().any(|p| p == item) {
                                    out.push(item.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            for child in map.values() {
                collect_strings_for_keys(child, keys, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_strings_for_keys(item, keys, out);
            }
        }
        _ => {}
    }
}

fn extract_tool_name(payload: &Value) -> Option<String> {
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

fn is_shell_tool(name: &str) -> bool {
    matches!(
        name,
        "bash" | "shell" | "terminal" | "run_command" | "exec_command" | "command"
    )
}

fn is_read_tool(name: &str) -> bool {
    matches!(
        name,
        "read" | "read_file" | "view_file" | "view_file_outline" | "view_code_item"
    )
}

fn is_write_tool(name: &str) -> bool {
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

fn is_subagent_tool(name: &str) -> bool {
    matches!(name, "agent" | "task" | "invoke_subagent" | "spawn_agent")
}

fn extract_commands(payload: &Value) -> Vec<String> {
    let mut cmds = Vec::new();
    collect_strings_for_keys(
        payload,
        &["command", "cmd", "CommandLine", "command_line", "Command"],
        &mut cmds,
    );
    cmds
}

fn extract_paths(payload: &Value) -> Vec<String> {
    let mut paths = Vec::new();
    collect_strings_for_keys(
        payload,
        &[
            "file_path",
            "filePath",
            "path",
            "Path",
            "TargetFile",
            "target_file",
            "targetFile",
            "AbsolutePath",
            "TargetFiles",
            "paths",
            "Paths",
        ],
        &mut paths,
    );
    paths
}

fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            cur.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            cur.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if c == ';' || c == '\n' || c == '|' || c == '&' {
                if !cur.trim().is_empty() {
                    segments.push(cur.trim().to_string());
                }
                cur.clear();
                if i + 1 < chars.len()
                    && ((c == '&' && chars[i + 1] == '&') || (c == '|' && chars[i + 1] == '|'))
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if c == '`' {
                if !cur.trim().is_empty() {
                    segments.push(cur.trim().to_string());
                }
                cur.clear();
                i += 1;
                continue;
            }
            if c == '$' && i + 1 < chars.len() && chars[i + 1] == '(' {
                if !cur.trim().is_empty() {
                    segments.push(cur.trim().to_string());
                }
                cur.clear();
                i += 2;
                continue;
            }
        }
        cur.push(c);
        i += 1;
    }
    if !cur.trim().is_empty() {
        segments.push(cur.trim().to_string());
    }
    segments
}

fn tokenize_shell_words(segment: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut had_token = false;

    for c in segment.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            had_token = true;
            continue;
        }
        if c == '\\' && !in_single {
            escaped = true;
            had_token = true;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            had_token = true;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            had_token = true;
            continue;
        }
        if !in_single && !in_double {
            if c.is_whitespace() {
                if had_token || !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                    had_token = false;
                }
                continue;
            }
            if c == '<' || c == '>' {
                if had_token || !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                    had_token = false;
                }
                tokens.push(c.to_string());
                continue;
            }
        }
        cur.push(c);
        had_token = true;
    }
    if had_token || !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn expand_tilde(raw: &str) -> String {
    if raw == "~"
        && let Some(home) = home_dir()
    {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = home_dir()
    {
        return home.join(rest).to_string_lossy().into_owned();
    }
    raw.to_string()
}

fn is_safe_env_template(file_name: &str) -> bool {
    matches!(
        file_name,
        ".env.example"
            | ".env.sample"
            | ".env.template"
            | ".env.dist"
            | ".env.schema"
            | ".env.defaults"
            | ".env.test.example"
    ) || file_name.ends_with(".example")
        || file_name.ends_with(".sample")
        || file_name.ends_with(".template")
}

fn is_sensitive_secret_path(raw: &str, strict_pem: bool) -> bool {
    let cleaned = raw
        .trim()
        .trim_start_matches('@')
        .trim_end_matches([')', '}']);
    if cleaned.is_empty() || cleaned.starts_with('-') {
        return false;
    }
    let expanded = expand_tilde(cleaned).replace('\\', "/");
    let lower = expanded.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);

    if (basename == ".env" || basename.starts_with(".env.")) && !is_safe_env_template(basename) {
        return true;
    }
    if lower.contains("/.ssh/id_") && !basename.ends_with(".pub") {
        return true;
    }
    if (basename.starts_with("id_rsa")
        || basename.starts_with("id_ed25519")
        || basename.starts_with("id_ecdsa")
        || basename.starts_with("id_dsa"))
        && !basename.ends_with(".pub")
    {
        return true;
    }
    if lower.ends_with("/.aws/credentials")
        || lower.ends_with("/.netrc")
        || lower.ends_with("/.git-credentials")
        || basename == ".netrc"
        || basename == ".git-credentials"
    {
        return true;
    }
    if basename.ends_with(".key")
        || basename.ends_with(".p12")
        || basename.ends_with(".pfx")
        || basename.ends_with(".jks")
        || (basename.ends_with(".pem")
            && (basename.contains("key")
                || basename.contains("priv")
                || basename.contains("secret")
                || basename.contains("dsse")
                || (strict_pem
                    && !basename.contains("public")
                    && !basename.contains("cacert")
                    && !basename.contains("ca-cert"))))
    {
        return true;
    }
    false
}

fn is_env_assignment(tok: &str) -> bool {
    if let Some((lhs, _)) = tok.split_once('=') {
        !lhs.is_empty()
            && !lhs.starts_with('-')
            && lhs
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    } else {
        false
    }
}

fn is_secret_dump_or_exfil_verb(verb: &str) -> bool {
    let base = verb.rsplit('/').next().unwrap_or(verb);
    matches!(
        base,
        "cat"
            | "tac"
            | "nl"
            | "head"
            | "tail"
            | "less"
            | "more"
            | "bat"
            | "dd"
            | "base64"
            | "xxd"
            | "hexdump"
            | "od"
            | "strings"
            | "sed"
            | "awk"
            | "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "tr"
            | "cut"
            | "fold"
            | "fmt"
            | "rev"
            | "paste"
            | "diff"
            | "cmp"
            | "sort"
            | "uniq"
            | "jq"
            | "yq"
            | "tee"
            | "cp"
            | "scp"
            | "rsync"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "socat"
            | "xclip"
            | "pbcopy"
            | "source"
            | "."
    )
}

fn check_bash_command(command: &str, root: &Path) -> Option<String> {
    check_bash_command_depth(command, root, 0)
}

fn check_bash_command_depth(command: &str, root: &Path, depth: u8) -> Option<String> {
    if depth > 6 {
        return None;
    }
    for segment in split_shell_segments(command) {
        let tokens = tokenize_shell_words(&segment);
        if tokens.is_empty() {
            continue;
        }
        let mut idx = 0;
        while idx < tokens.len()
            && (is_env_assignment(&tokens[idx])
                || matches!(
                    tokens[idx].as_str(),
                    "sudo"
                        | "env"
                        | "command"
                        | "builtin"
                        | "nohup"
                        | "time"
                        | "if"
                        | "then"
                        | "elif"
                        | "else"
                        | "do"
                        | "while"
                        | "until"
                        | "!"
                        | "{"
                        | "("
                ))
        {
            idx += 1;
        }
        if idx >= tokens.len() {
            continue;
        }
        let raw_verb = tokens[idx].as_str().trim_start_matches(['(', '{']);
        if raw_verb.is_empty() {
            continue;
        }
        let verb_base = raw_verb.rsplit('/').next().unwrap_or(raw_verb);

        // Unwrap nested `sh -c`, `bash -lc`, and `eval` invocations recursively.
        if matches!(verb_base, "bash" | "sh" | "zsh" | "dash" | "ksh" | "ash") {
            let args = &tokens[idx + 1..];
            for (offset, flag) in args.iter().enumerate() {
                if flag == "--" {
                    break;
                }
                let is_c_flag = flag == "-c"
                    || (flag.starts_with('-')
                        && !flag.starts_with("--")
                        && flag.chars().skip(1).any(|ch| ch == 'c'));
                if is_c_flag && let Some(nested) = args.get(offset + 1)
                    && let Some(reason) = check_bash_command_depth(nested, root, depth + 1)
                {
                    return Some(reason);
                }
            }
        }
        if verb_base == "eval" && idx + 1 < tokens.len() {
            let nested = tokens[idx + 1..].join(" ");
            if let Some(reason) = check_bash_command_depth(&nested, root, depth + 1) {
                return Some(reason);
            }
        }

        // 1. Block destructive raw secret exfiltration / private key dumps.
        if is_secret_dump_or_exfil_verb(raw_verb) {
            for arg in &tokens[idx + 1..] {
                let candidate = if let Some((_, rhs)) = arg.split_once('=') {
                    rhs
                } else {
                    arg.as_str()
                };
                if is_sensitive_secret_path(candidate, true) {
                    return Some(format!(
                        "Raw secret read/exfiltration blocked (`{verb_base}` on `{arg}`). Use `appsec_scan` for secret-redacted inspection."
                    ));
                }
            }
        }
        for pair in tokens.windows(2) {
            if pair[0] == "<" && is_sensitive_secret_path(&pair[1], true) {
                return Some(format!(
                    "Raw secret shell redirection blocked (`< {}`). Use `appsec_scan` for secret-redacted inspection.",
                    pair[1]
                ));
            }
        }
        // Catch inline scripting (`python -c "...open('.env')..."`) touching sensitive secrets.
        if matches!(
            verb_base,
            "python" | "python3" | "ruby" | "perl" | "node" | "php" | "pwsh"
        ) {
            let joined = tokens[idx + 1..].join(" ");
            for frag in joined.split(|ch: char| {
                ch.is_whitespace()
                    || matches!(ch, '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';')
            }) {
                if !frag.is_empty() && is_sensitive_secret_path(frag, true) {
                    return Some(format!(
                        "Inline `{verb_base}` access to sensitive secret material (`{frag}`) is blocked."
                    ));
                }
            }
            for hint in [
                "'.env'",
                "\".env\"",
                "/.env",
                "/.ssh/id_",
                "id_rsa",
                "id_ed25519",
                "key.pem",
                "private.pem",
                ".aws/credentials",
                ".netrc",
            ] {
                if joined.contains(hint) && !joined.contains(".env.example") {
                    return Some(format!(
                        "Inline `{verb_base}` access to sensitive secret material (`{hint}`) is blocked."
                    ));
                }
            }
        }

        // 2. Block running `infra-engine` writing `--state-dir` inside the target repository.
        if matches!(verb_base, "infra-engine" | "infra-engine.exe") {
            let args = &tokens[idx + 1..];
            let explicit_project = extract_flag_value(args, "--project");
            let explicit_state = extract_flag_value(args, "--state-dir");
            if let Some(state_raw) = explicit_state {
                let target_proj = explicit_project
                    .map(|p| resolve_against_root(&p, root))
                    .unwrap_or_else(|| root.to_path_buf());
                let resolved_state = resolve_against_root(&state_raw, root);
                if engine::inside_dir(&resolved_state, &target_proj) {
                    return Some(format!(
                        "infra-engine `--state-dir {}` resolves inside target project `{}`; pass an external state directory outside the repository.",
                        state_raw,
                        target_proj.display()
                    ));
                }
            }
        }
    }
    None
}

fn resolve_against_root(raw: &str, root: &Path) -> PathBuf {
    let expanded = expand_tilde(raw.trim());
    let pb = PathBuf::from(expanded);
    let abs = if pb.is_absolute() { pb } else { root.join(pb) };
    canonical_or_missing(&abs).unwrap_or_else(|_| normalize_lexical(&abs))
}

fn check_write_inside_repo_audit_state(raw_path: &str, root: &Path) -> Option<String> {
    let resolved = resolve_against_root(raw_path, root);
    if !engine::inside_dir(&resolved, root) {
        return None;
    }
    let rel = resolved
        .strip_prefix(canonical_or_missing(root).unwrap_or_else(|_| root.to_path_buf()))
        .unwrap_or(&resolved)
        .to_string_lossy()
        .replace('\\', "/");
    let lower = rel.to_ascii_lowercase();
    if lower == ".appsec-audit"
        || lower.starts_with(".appsec-audit/")
        || lower.contains("/.appsec-audit/")
        || lower == "sessions.sqlite3"
        || lower.ends_with("/sessions.sqlite3")
        || lower == "dsse-ed25519.key.pem"
        || lower.ends_with("/dsse-ed25519.key.pem")
        || lower.starts_with("appsec-state/")
        || lower.contains("/appsec-state/")
    {
        return Some(format!(
            "Refusing to write AppSec audit/state artifact `{raw_path}` inside target repository; store state externally under `$XDG_STATE_HOME/appsec-cockpit/` or `~/.local/share/appsec-cockpit/state/`."
        ));
    }
    None
}

fn build_boundary_context(root: &Path) -> Option<String> {
    let has_repo_audit = root.join(".appsec-audit").exists();
    let ext_state = engine::peek_existing_state_dir(root);
    if !has_repo_audit && ext_state.is_none() {
        return None;
    }
    let mut parts = Vec::new();
    parts.push(
        "[appsec-cockpit] Read-only target repository boundary active (use `appsec_*` MCP tools; zero writes inside target repo)."
            .to_string(),
    );
    if let Some(state_dir) = &ext_state {
        parts.push(format!("External AppSec state: `{}`.", state_dir.display()));
        let server_json = state_dir.join("server.json");
        if let Ok(raw) = std::fs::read_to_string(&server_json)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && let Some(port) = val.get("port").and_then(Value::as_u64)
        {
            parts.push(format!("Cockpit port: http://127.0.0.1:{port}/."));
        }
    }
    if has_repo_audit {
        parts.push(
            "Warning: legacy `.appsec-audit` exists inside repo — keep all new scan/cockpit state external."
                .to_string(),
        );
    }
    Some(parts.join(" "))
}

fn allow_output(host: Host) -> HookResponse {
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

fn empty_object_output(host: Host) -> HookResponse {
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

fn deny_output(host: Host, reason: &str) -> HookResponse {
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

fn context_output(host: Host, event: HookEvent, text: Option<String>) -> HookResponse {
    let Some(msg) = text.filter(|s| !s.trim().is_empty()) else {
        return empty_object_output(host);
    };
    match host {
        Host::Antigravity => {
            if matches!(event, HookEvent::Stop) {
                return empty_object_output(host);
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

pub fn evaluate_hook(
    explicit_host: Option<&str>,
    raw_event: &str,
    extra_args: &[String],
    stdin_bytes: &[u8],
) -> Result<HookResponse, String> {
    let event = HookEvent::parse(raw_event)
        .ok_or_else(|| format!("Unknown hook event `{raw_event}`."))?;
    let payload = parse_stdin_json(stdin_bytes);
    let host = detect_host(explicit_host, &payload)?;
    let root = infer_root(extra_args, &payload);
    let tool_name = extract_tool_name(&payload);

    match event {
        HookEvent::SessionStart | HookEvent::UserPrompt => {
            Ok(context_output(host, event, build_boundary_context(&root)))
        }
        HookEvent::Stop => Ok(empty_object_output(host)),
        HookEvent::PreBash => {
            if let Some(ref name) = tool_name
                && !is_shell_tool(name)
            {
                return Ok(allow_output(host));
            }
            for cmd in extract_commands(&payload) {
                if let Some(reason) = check_bash_command(&cmd, &root) {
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
            for p in extract_paths(&payload) {
                if is_sensitive_secret_path(&p, false) {
                    return Ok(deny_output(
                        host,
                        &format!(
                            "Direct read of sensitive secret file `{p}` is blocked. Use `appsec_scan` for secret-redacted findings."
                        ),
                    ));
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
            for p in extract_paths(&payload) {
                if let Some(reason) = check_write_inside_repo_audit_state(&p, &root) {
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
        .take(MAX_STDIN_BYTES as u64)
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
