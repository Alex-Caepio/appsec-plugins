//! CI workflow template generation and verified `infra-engine` provisioning handlers.

use super::handlers::{
    check_cancelled, find_git_repo_ancestor, format_engine_status_error,
    is_cockpit_internal_out_path_with_env, opt_bool, opt_str, opt_string_list,
    path_has_git_component, path_inside_sensitive_dir, validate_external_out_path_with_env,
};
use super::schema::reject_flag_injection;
use crate::engine::{self, state::is_sensitive_system_dir_path};
use crate::hooks::policy::{is_sensitive_secret_dir, is_sensitive_secret_path_with_roots};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

static CI_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        || clean.ends_with(':')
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
        .any(|c| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ':'))
    {
        format!("'{joined}'")
    } else {
        joined
    }
}

fn normalize_nonneg_zero(val: f64) -> f64 {
    if val == 0.0 { 0.0 } else { val }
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
            flags.push(normalize_nonneg_zero(epss).to_string());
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
                map.insert(
                    "fail_on_epss".to_string(),
                    json!(normalize_nonneg_zero(epss)),
                );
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

fn split_shell_tokens(input: &str, yaml_double_quoted: bool) -> Vec<&str> {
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
                    if yaml_double_quoted && b == b'\\' {
                        if bytes.get(i + 1) == Some(&b'\\') {
                            if q == b'"' && bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len()
                            {
                                i += 4;
                                continue;
                            }
                            i += 2;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'"') {
                            if q == b'"' {
                                quote = None;
                            }
                            i += 2;
                            continue;
                        }
                        if i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                    } else if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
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
                    if yaml_double_quoted && b == b'\\' {
                        if bytes.get(i + 1) == Some(&b'\\') {
                            if bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len() {
                                i += 4;
                                continue;
                            }
                            i += 2;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'"') {
                            quote = Some(b'"');
                            i += 2;
                            continue;
                        }
                        if i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                    } else if b == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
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

fn strip_gate_policy_flags_from_line(
    line: &str,
    policy: &CiGatePolicy<'_>,
    yaml_double_quoted: bool,
) -> String {
    let trimmed = line.trim_start();
    let leading_ws = &line[..line.len() - trimmed.len()];
    let tokens = split_shell_tokens(trimmed, yaml_double_quoted);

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
        if BOOL_FLAGS.iter().any(|flag| {
            tok == *flag || (tok.starts_with(flag) && tok.as_bytes().get(flag.len()) == Some(&b'='))
        }) {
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

fn find_gate_cmd_offset(cmd: &str, yaml_double_quoted: bool) -> Option<usize> {
    let bytes = cmd.as_bytes();
    let needle = b"infra-engine appsec gate";
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if yaml_double_quoted && b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') {
                        if q == b'"' && bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len() {
                            i += 4;
                            continue;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&b'"') {
                        if q == b'"' {
                            quote = None;
                        }
                        i += 2;
                        continue;
                    }
                    if i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                } else if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
            }
            None => {
                if yaml_double_quoted && b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') {
                        if bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len() {
                            i += 4;
                            continue;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&b'"') {
                        quote = Some(b'"');
                        i += 2;
                        continue;
                    }
                    if i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                } else if b == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                    i += 1;
                    continue;
                }
                if b == b'#' {
                    return None;
                }
                if bytes[i..].starts_with(needle) {
                    let prev_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
                    let next_idx = i + needle.len();
                    let next_ok = next_idx == bytes.len() || bytes[next_idx].is_ascii_whitespace();
                    if prev_ok && next_ok {
                        return Some(i);
                    }
                }
                i += 1;
            }
        }
    }
    None
}

fn find_command_segment_end(cmd: &str, yaml_double_quoted: bool) -> usize {
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if yaml_double_quoted && b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') {
                        if q == b'"' && bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len() {
                            i += 4;
                            continue;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&b'"') {
                        if q == b'"' {
                            quote = None;
                        }
                        i += 2;
                        continue;
                    }
                    if i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                } else if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
            }
            None => {
                if yaml_double_quoted && b == b'\\' {
                    if bytes.get(i + 1) == Some(&b'\\') {
                        if bytes.get(i + 2) == Some(&b'\\') && i + 3 < bytes.len() {
                            i += 4;
                            continue;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes.get(i + 1) == Some(&b'"') {
                        quote = Some(b'"');
                        i += 2;
                        continue;
                    }
                    if i + 1 >= bytes.len() {
                        return i;
                    }
                    i += 2;
                    continue;
                } else if b == b'\\' {
                    if i + 1 >= bytes.len() {
                        return i;
                    }
                    i += 2;
                    continue;
                }
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                    i += 1;
                    continue;
                }
                if matches!(b, b'|' | b';' | b'&' | b'>' | b'<' | b'#') {
                    return i;
                }
                i += 1;
            }
        }
    }
    bytes.len()
}

fn split_outer_yaml_quote(scalar: &str) -> Option<(char, &str, &str)> {
    let mut chars = scalar.char_indices();
    let (_, first) = chars.next()?;
    if first != '"' && first != '\'' {
        return None;
    }
    let bytes = scalar.as_bytes();
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if first == '"' && b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if first == '\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        if b == first as u8 {
            let tail = &scalar[i + 1..];
            let tail_trim = tail.trim_start();
            if tail_trim.is_empty() || tail_trim.starts_with('#') {
                return Some((first, &scalar[1..i], tail));
            }
            return None;
        }
        i += 1;
    }
    None
}

fn extract_yaml_quoted_scalar(body: &str) -> (&str, Option<char>, &str, &str) {
    if let Some((q, inner, tail)) = split_outer_yaml_quote(body) {
        return ("", Some(q), inner, tail);
    }
    if let Some(colon_idx) = body.find(':') {
        let key = &body[..colon_idx];
        let rest = &body[colon_idx + 1..];
        let rest_trim = rest.trim_start_matches([' ', '\t']);
        if !key.is_empty()
            && rest.len() > rest_trim.len()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && let Some((q, inner, tail)) = split_outer_yaml_quote(rest_trim)
        {
            let ws_len = rest.len() - rest_trim.len();
            return (&body[..colon_idx + 1 + ws_len], Some(q), inner, tail);
        }
    }
    ("", None, body, "")
}

fn rewrite_gate_policy_line(line: &str, policy: &CiGatePolicy<'_>, flags: &str) -> Option<String> {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#') {
        return None;
    }
    let leading_ws = &line[..line.len() - trimmed.len()];
    let (list_prefix, body) = if let Some(rest) = trimmed.strip_prefix("- ") {
        ("- ", rest)
    } else {
        ("", trimmed)
    };
    let (key_prefix, outer_q, inner_cmd, yaml_tail) = extract_yaml_quoted_scalar(body);
    let yaml_double_quoted = outer_q == Some('"');
    let decoded_inner: Cow<'_, str> = if outer_q == Some('\'') && inner_cmd.contains("''") {
        Cow::Owned(inner_cmd.replace("''", "'"))
    } else {
        Cow::Borrowed(inner_cmd)
    };
    let cmd_start = find_gate_cmd_offset(&decoded_inner, yaml_double_quoted)?;
    let prefix = &decoded_inner[..cmd_start];
    let cmd_and_rest = &decoded_inner[cmd_start..];
    let seg_end = find_command_segment_end(cmd_and_rest, yaml_double_quoted);
    let cmd_seg = cmd_and_rest[..seg_end].trim_end();
    let cmd_tail = &cmd_and_rest[seg_end..];
    let stripped = strip_gate_policy_flags_from_line(cmd_seg, policy, yaml_double_quoted);

    let mut inner_out = String::new();
    inner_out.push_str(prefix);
    inner_out.push_str(&stripped);
    inner_out.push(' ');
    inner_out.push_str(flags);
    if !cmd_tail.is_empty() {
        if !cmd_tail.starts_with(char::is_whitespace) {
            inner_out.push(' ');
        }
        inner_out.push_str(cmd_tail);
    }

    let encoded_inner: Cow<'_, str> = if outer_q == Some('\'') {
        Cow::Owned(inner_out.replace('\'', "''"))
    } else {
        Cow::Owned(inner_out)
    };

    let mut rewritten = String::new();
    rewritten.push_str(leading_ws);
    rewritten.push_str(list_prefix);
    rewritten.push_str(key_prefix);
    if let Some(q) = outer_q {
        rewritten.push(q);
    }
    rewritten.push_str(&encoded_inner);
    if let Some(q) = outer_q {
        rewritten.push(q);
    }
    rewritten.push_str(yaml_tail);
    Some(rewritten)
}

fn has_unescaped_trailing_backslash(line: &str) -> bool {
    let trimmed = line.trim_end();
    let trail_bs = trimmed
        .as_bytes()
        .iter()
        .rev()
        .take_while(|&&b| b == b'\\')
        .count();
    trail_bs % 2 == 1
}

fn apply_ci_policy_to_engine_template_with_source(
    platform: &str,
    raw: &str,
    policy: &CiGatePolicy<'_>,
) -> Result<(String, &'static str), String> {
    if !policy.is_customized() {
        return Ok((raw.to_string(), "infra_engine"));
    }
    let flags = policy.gate_flags();
    let had_trailing_newline = raw.ends_with('\n');
    let lines: Vec<&str> = raw.lines().collect();
    let mut matched_any = false;
    let mut updated_lines: Vec<String> = Vec::with_capacity(lines.len());
    let mut idx = 0usize;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim_start();
        let leading_ws_len = line.len() - trimmed.len();
        let is_list_item = trimmed.starts_with("- ");
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let is_unquoted_gate_cont = !trimmed.starts_with('#')
            && split_outer_yaml_quote(body).is_none()
            && has_unescaped_trailing_backslash(line)
            && find_gate_cmd_offset(body, false).is_some();

        if is_unquoted_gate_cont && idx + 1 < lines.len() {
            let mut end_idx = idx;
            let mut joined = line.trim_end();
            joined = &joined[..joined.len() - 1];
            let mut combined = joined.trim_end().to_string();
            let mut consumed_any = false;

            while end_idx + 1 < lines.len() {
                let next_line = lines[end_idx + 1];
                let next_trimmed = next_line.trim_start();
                let next_indent = next_line.len() - next_trimmed.len();
                let indent_ok = if is_list_item {
                    next_indent > leading_ws_len
                } else {
                    next_indent >= leading_ws_len
                };
                if next_trimmed.is_empty()
                    || next_trimmed.starts_with('#')
                    || next_trimmed.starts_with("- ")
                    || !indent_ok
                {
                    break;
                }
                consumed_any = true;
                end_idx += 1;
                let cont_here = has_unescaped_trailing_backslash(next_line);
                if cont_here {
                    let stripped_next = next_trimmed.trim_end();
                    let without_bs = stripped_next[..stripped_next.len() - 1].trim_end();
                    if !without_bs.is_empty() {
                        combined.push(' ');
                        combined.push_str(without_bs);
                    }
                } else {
                    combined.push(' ');
                    combined.push_str(next_trimmed);
                    break;
                }
            }

            if consumed_any {
                if has_unescaped_trailing_backslash(lines[end_idx]) {
                    combined.push_str(" \\");
                }
                if let Some(rewritten) = rewrite_gate_policy_line(&combined, policy, &flags) {
                    matched_any = true;
                    updated_lines.push(rewritten);
                    idx = end_idx + 1;
                    continue;
                }
            }
        }

        if let Some(rewritten) = rewrite_gate_policy_line(line, policy, &flags) {
            matched_any = true;
            updated_lines.push(rewritten);
        } else {
            updated_lines.push(line.to_string());
        }
        idx += 1;
    }

    if !matched_any {
        return Ok((
            builtin_ci_template_with_policy(platform, policy)?,
            "builtin_fallback",
        ));
    }
    let mut joined = updated_lines.join("\n");
    if had_trailing_newline {
        joined.push('\n');
    }
    Ok((joined, "infra_engine"))
}

#[cfg(test)]
fn apply_ci_policy_to_engine_template(
    platform: &str,
    raw: &str,
    policy: &CiGatePolicy<'_>,
) -> Result<String, String> {
    apply_ci_policy_to_engine_template_with_source(platform, raw, policy).map(|(s, _)| s)
}

fn has_git_component_icase(path: &Path) -> bool {
    path_has_git_component(path)
        || path
            .components()
            .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
}

fn write_external_ci_file_with_env(
    path: &Path,
    contents: &str,
    env: &dyn engine::env::Env,
) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "Refusing symlink or non-regular file target `{}` for CI template.",
            path.display()
        ));
    }
    let raw_str = path.to_string_lossy();
    if is_sensitive_secret_path_with_roots(&raw_str, &[], true)
        || is_sensitive_secret_dir(&raw_str)
        || path_inside_sensitive_dir(path)
        || is_sensitive_system_dir_path(path)
        || has_git_component_icase(path)
    {
        return Err(format!(
            "Refusing sensitive secret or `.git` target `{}` for CI template.",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        for anc in parent.ancestors() {
            if anc.as_os_str().is_empty() {
                continue;
            }
            if let Ok(anc_meta) = fs::symlink_metadata(anc)
                && anc_meta.file_type().is_symlink()
                && !engine::state::is_allowed_system_symlink_prefix_with_env(anc, env)
            {
                return Err(format!(
                    "Refusing symlinked parent directory `{}` for CI template.",
                    anc.display()
                ));
            }
        }
    }
    let canon = engine::state::canonical_or_missing_with_env(path, env)?;
    let canon_str = canon.to_string_lossy();
    if is_sensitive_secret_path_with_roots(&canon_str, &[], true)
        || path_inside_sensitive_dir(&canon)
        || is_sensitive_system_dir_path(&canon)
        || has_git_component_icase(&canon)
        || canon
            .ancestors()
            .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
        || find_git_repo_ancestor(&canon).is_some()
        || is_cockpit_internal_out_path_with_env(&canon, env)
    {
        return Err(format!(
            "Refusing restricted CI template output path `{}`.",
            canon.display()
        ));
    }
    let file_name = canon
        .file_name()
        .ok_or_else(|| format!("Invalid CI template output path `{}`.", canon.display()))?;
    let parent = canon
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("Invalid CI template parent path `{}`.", canon.display()))?;

    fs::create_dir_all(parent).map_err(|e| {
        format!(
            "Failed creating parent directory for `{}`: {e}",
            canon.display()
        )
    })?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
        format!(
            "Failed inspecting parent directory `{}`: {e}",
            parent.display()
        )
    })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "Refusing symlinked or non-directory CI parent `{}`.",
            parent.display()
        ));
    }
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "Failed canonicalizing parent directory `{}`: {e}",
            parent.display()
        )
    })?;
    if path_inside_sensitive_dir(&canon_parent)
        || is_sensitive_system_dir_path(&canon_parent)
        || has_git_component_icase(&canon_parent)
        || canon_parent
            .ancestors()
            .any(|anc| engine::state::is_plugin_dir_with_env(anc, env))
        || find_git_repo_ancestor(&canon_parent).is_some()
        || is_cockpit_internal_out_path_with_env(&canon_parent, env)
    {
        return Err(format!(
            "Refusing restricted CI template parent directory `{}`.",
            canon_parent.display()
        ));
    }
    let dest = canon_parent.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&dest)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(format!(
            "Refusing symlink or non-regular file target `{}` for CI template.",
            dest.display()
        ));
    }

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = CI_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = canon_parent.join(format!(
        ".appsec-ci-init.{}.{ts}.{seq}.tmp",
        std::process::id()
    ));

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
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
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating CI template `{}`: {e}", dest.display()))?;
    let write_res = (|| -> Result<(), String> {
        let opened_meta = f
            .metadata()
            .map_err(|e| format!("Failed inspecting CI template `{}`: {e}", dest.display()))?;
        if !opened_meta.is_file() {
            return Err(format!(
                "Refusing non-regular file handle for `{}`.",
                dest.display()
            ));
        }
        f.write_all(contents.as_bytes())
            .and_then(|_| f.flush())
            .map_err(|e| format!("Failed writing CI template `{}`: {e}", dest.display()))?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Ok(meta) = fs::symlink_metadata(&dest)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Refusing symlink or non-regular file target `{}` for CI template.",
            dest.display()
        ));
    }
    if fs::canonicalize(&canon_parent).ok().as_ref() != Some(&canon_parent) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Parent directory `{}` changed during CI template write.",
            canon_parent.display()
        ));
    }
    fs::rename(&tmp_path, &dest).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("Failed committing CI template `{}`: {e}", dest.display())
    })?;
    Ok(())
}

#[cfg(test)]
fn write_external_ci_file(path: &Path, contents: &str) -> Result<(), String> {
    write_external_ci_file_with_env(path, contents, &engine::env::SystemEnv)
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
        .map(|raw| -> Result<String, String> {
            let clean = reject_flag_injection("fail_on", raw)?;
            let lc = clean.to_ascii_lowercase();
            if !matches!(lc.as_str(), "critical" | "high" | "medium" | "low") {
                return Err(format!(
                    "Invalid value `{clean}` for `fail_on` (expected one of: critical, high, medium, low)."
                ));
            }
            Ok(lc)
        })
        .transpose()?;
    let fail_on_epss = match args.get("fail_on_epss") {
        None => None,
        Some(v) => Some(
            v.as_f64()
                .filter(|f| f.is_finite() && (0.0..=1.0).contains(f))
                .map(normalize_nonneg_zero)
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

    let (template, source_mode) =
        match engine::locator::locate_engine_local_with_env_and_control(env, cancelled)? {
            Some(eng) => {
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
                apply_ci_policy_to_engine_template_with_source(&platform, &stdout, &policy)?
            }
            None => (
                builtin_ci_template_with_policy(&platform, &policy)?,
                "builtin_fallback",
            ),
        };

    if !dry_run && let Some(ref dest) = out_file {
        write_external_ci_file_with_env(dest, &template, env)?;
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
        let local = engine::locator::locate_engine_local_with_env_and_control(env, cancelled)?;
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
    let resolved = engine::locator::ensure_engine_with_env_and_control(true, env, cancelled)?;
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

    #[test]
    fn ci_init_hardens_yaml_permissions_quoting_fifo_and_enum_validation() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        env.set("HOME", &home);
        env.set("XDG_DATA_HOME", tmp.path().join("xdg-data"));
        env.set("XDG_STATE_HOME", tmp.path().join("xdg-state"));
        env.set("PATH", "/nonexistent");

        // 1. Default GitHub template enforces least privilege (no unused `security-events: write`).
        let gh = builtin_ci_template("github").unwrap();
        assert!(gh.contains("contents: read"));
        assert!(!gh.contains("security-events: write"));

        // 2. Trailing-colon `deny_license` rejected so GitLab YAML mapping injection cannot occur.
        assert!(
            handle_ci_init_with_env(
                &json!({
                    "platform": "gitlab",
                    "dry_run": true,
                    "deny_license": ["MIT:"],
                    "max_open": 5
                }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .is_err()
        );

        // 3. Direct call rejects invalid `fail_on` and normalizes `-0.0` EPSS.
        assert!(
            handle_ci_init_with_env(
                &json!({
                    "platform": "github",
                    "dry_run": true,
                    "fail_on": "info"
                }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .is_err()
        );
        let neg_zero = handle_ci_init_with_env(
            &json!({
                "platform": "github",
                "dry_run": true,
                "fail_on_epss": -0.0
            }),
            None,
            Duration::from_secs(10),
            None,
            &env,
        )
        .unwrap();
        let tmpl = neg_zero["template"].as_str().unwrap();
        assert!(tmpl.contains("--fail-on-epss 0"));
        assert!(!tmpl.contains("--fail-on-epss -0"));

        // 4. `apply_ci_policy_to_engine_template` ignores comments, preserves && / \ / # / quotes.
        let tricky = concat!(
            "  script:\n",
            "    - # infra-engine appsec gate --fail-on low\n",
            "    - \"infra-engine appsec gate --project . --fail-on low\" # keep\n",
            "    - infra-engine appsec gate --project . --fail-on low && echo ok # tail\n",
            "    - infra-engine appsec gate --project . \\\n",
        );
        let rewritten = apply_ci_policy_to_engine_template(
            "gitlab",
            tricky,
            &CiGatePolicy {
                fail_on: Some("critical"),
                fail_on_kev: Some(true),
                fail_on_sla_breach: Some(false),
                ..CiGatePolicy::default()
            },
        )
        .unwrap();
        let lines: Vec<&str> = rewritten.lines().collect();
        assert_eq!(lines[1], "    - # infra-engine appsec gate --fail-on low");
        assert_eq!(
            lines[2],
            "    - \"infra-engine appsec gate --project . --fail-on critical --fail-on-kev\" # keep"
        );
        assert_eq!(
            lines[3],
            "    - infra-engine appsec gate --project . --fail-on critical --fail-on-kev && echo ok # tail"
        );
        assert_eq!(
            lines[4],
            "    - infra-engine appsec gate --project . --fail-on critical --fail-on-kev \\"
        );

        // 5. FIFOs (named pipes) are rejected without blocking.
        #[cfg(unix)]
        {
            let fifo = tmp.path().join("pipe.yml");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let err = handle_ci_init_with_env(
                &json!({
                    "platform": "github",
                    "out": fifo,
                    "dry_run": false
                }),
                None,
                Duration::from_secs(10),
                None,
                &env,
            )
            .unwrap_err();
            assert!(
                err.contains("symlink") || err.contains("regular"),
                "unexpected FIFO error: {err}"
            );
        }
    }

    #[test]
    fn ci_cancel_integrity_propagation_yaml_rewriter_and_case_insensitive_git_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin").join("cockpit"));
        env.set("HOME", tmp.path());
        env.set("XDG_CACHE_HOME", tmp.path().join("cache"));

        // `cancelled` propagates to both `handle_ensure_engine_with_env` and `handle_ci_init_with_env`.
        let cancelled = AtomicBool::new(true);
        let ensure_err =
            handle_ensure_engine_with_env(&json!({ "check_only": true }), Some(&cancelled), &env)
                .unwrap_err();
        assert!(ensure_err.to_ascii_lowercase().contains("cancel"));
        let ci_cancel_err = handle_ci_init_with_env(
            &json!({ "platform": "github", "dry_run": true }),
            None,
            Duration::from_secs(5),
            Some(&cancelled),
            &env,
        )
        .unwrap_err();
        assert!(ci_cancel_err.to_ascii_lowercase().contains("cancel"));

        // Invalid `APPSEC_INFRA_ENGINE` propagates error rather than falling back to builtin template.
        let mut bad_env = env.clone();
        bad_env.set("APPSEC_INFRA_ENGINE", "relative/missing-engine");
        assert!(
            handle_ci_init_with_env(
                &json!({ "platform": "github", "dry_run": true }),
                None,
                Duration::from_secs(5),
                None,
                &bad_env,
            )
            .is_err()
        );

        // `builtin_fallback` source accuracy when customized template lacks `infra-engine appsec gate`.
        let custom_policy = CiGatePolicy {
            fail_on: Some("high"),
            fail_on_kev: Some(true),
            fail_on_sla_breach: None,
            fail_on_epss: None,
            deny_license: vec!["MIT OR Apache-2.0".to_string()],
            max_open: None,
        };
        let (fallback_yml, src_fb) = apply_ci_policy_to_engine_template_with_source(
            "github",
            "name: custom\non: push\n",
            &custom_policy,
        )
        .unwrap();
        assert_eq!(src_fb, "builtin_fallback");
        assert!(fallback_yml.contains("infra-engine appsec gate"));

        // Single-quoted YAML scalar escapes `'` as `''` inside single quotes.
        let sq_line = "      - run: 'infra-engine appsec gate --fail-on low'\n";
        let (sq_rewritten, src_sq) =
            apply_ci_policy_to_engine_template_with_source("github", sq_line, &custom_policy)
                .unwrap();
        assert_eq!(src_sq, "infra_engine");
        assert!(
            sq_rewritten.contains("''MIT OR Apache-2.0''"),
            "unexpected single-quote YAML rewrite: {sq_rewritten}"
        );

        // Double-quoted YAML scalar handles `\"` escaped quotes cleanly.
        let dq_line =
            "      - run: \"infra-engine appsec gate --deny-license \\\"MIT\\\" --fail-on low\"\n";
        let policy_dq = CiGatePolicy {
            fail_on: Some("critical"),
            fail_on_kev: None,
            fail_on_sla_breach: None,
            fail_on_epss: None,
            deny_license: vec!["GPL-3.0".to_string()],
            max_open: None,
        };
        let (dq_rewritten, src_dq) =
            apply_ci_policy_to_engine_template_with_source("github", dq_line, &policy_dq).unwrap();
        assert_eq!(src_dq, "infra_engine");
        assert!(dq_rewritten.contains("--fail-on critical"));
        assert!(!dq_rewritten.contains("\\\"MIT\\\""));
        assert!(dq_rewritten.contains("--deny-license GPL-3.0"));
        assert!(dq_rewritten.trim_end().ends_with('"'));

        // Multiline `\` continuation lines and `=bool` flag variants are stripped/replaced cleanly.
        let cont_yml = concat!(
            "      - run: |\n",
            "          infra-engine appsec gate \\\n",
            "            --fail-on low \\\n",
            "            --fail-on-kev=false \\\n",
            "            --fail-on-sla-breach=true \\\n",
            "            --max-open 9\n",
        );
        let cont_policy = CiGatePolicy {
            fail_on: Some("high"),
            fail_on_kev: Some(true),
            fail_on_sla_breach: Some(false),
            fail_on_epss: None,
            deny_license: Vec::new(),
            max_open: Some(3),
        };
        let (cont_rewritten, _) =
            apply_ci_policy_to_engine_template_with_source("github", cont_yml, &cont_policy)
                .unwrap();
        assert!(cont_rewritten.contains("--fail-on high"));
        assert!(cont_rewritten.contains("--fail-on-kev"));
        assert!(!cont_rewritten.contains("--fail-on-kev=false"));
        assert!(!cont_rewritten.contains("--fail-on-sla-breach=true"));
        assert!(!cont_rewritten.contains("--max-open 9"));
        assert!(cont_rewritten.contains("--max-open 3"));

        // Case-insensitive `.GIT` rejection in `write_external_ci_file_with_env`.
        let uc_git_out = tmp.path().join("proj").join(".GIT").join("ci.yml");
        let git_err = write_external_ci_file_with_env(&uc_git_out, "name: ci\n", &env).unwrap_err();
        assert!(git_err.contains(".git"), "unexpected .GIT error: {git_err}");
    }
}
