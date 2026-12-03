//! Shell command lexer: segment splitting (including double-quoted substitutions),
//! heredoc extraction, ANSI-C `$'...'` decoding, wrapper unwrapping, and variable substitution.

use std::collections::HashMap;

const MAX_LEX_DEPTH: u8 = 6;

fn find_matching_paren(chars: &[char], start_after_open: usize) -> Option<usize> {
    let mut i = start_after_open;
    let mut depth: usize = 1;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            escaped = true;
            i += 1;
            continue;
        }
        if !in_single && !in_double && c == '$' && chars.get(i + 1) == Some(&'\'') {
            i += 2;
            let mut ansi_esc = false;
            while i < chars.len() {
                let ac = chars[i];
                if ansi_esc {
                    ansi_esc = false;
                } else if ac == '\\' {
                    ansi_esc = true;
                } else if ac == '\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn find_matching_backtick(chars: &[char], start_after_open: usize) -> Option<usize> {
    let mut i = start_after_open;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if c == '`' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Split shell command text into pipelines (separated by `;`, `\n`, `&&`, `||`, `&`),
/// where each pipeline contains segments joined by `|` / `|&`, plus extracted subshell pipelines.
pub fn split_shell_pipelines(cmd: &str) -> Vec<Vec<String>> {
    let mut pipelines = Vec::new();
    split_shell_pipelines_depth(cmd, 0, &mut pipelines);
    pipelines
}

pub fn split_shell_segments(cmd: &str) -> Vec<String> {
    split_shell_pipelines(cmd).into_iter().flatten().collect()
}

fn flush_pipeline_segment(
    cur: &mut String,
    cur_pipeline: &mut Vec<String>,
    pipelines: &mut Vec<Vec<String>>,
    end_pipeline: bool,
) {
    if !cur.trim().is_empty() {
        cur_pipeline.push(cur.trim().to_string());
    }
    cur.clear();
    if end_pipeline && !cur_pipeline.is_empty() {
        pipelines.push(std::mem::take(cur_pipeline));
    }
}

fn split_shell_pipelines_depth(cmd: &str, depth: u8, pipelines: &mut Vec<Vec<String>>) {
    if depth > MAX_LEX_DEPTH {
        return;
    }
    let chars: Vec<char> = cmd.chars().collect();
    let mut cur = String::new();
    let mut cur_pipeline = Vec::new();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut at_word_start = true;

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            cur.push(c);
            escaped = false;
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            // Strip POSIX line continuations (`\<newline>` or `\<CR><LF>`).
            if chars.get(i + 1) == Some(&'\n') {
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'\r') && chars.get(i + 2) == Some(&'\n') {
                i += 3;
                continue;
            }
            cur.push(c);
            escaped = true;
            at_word_start = false;
            i += 1;
            continue;
        }
        // Ignore unquoted `#` comments starting at a word boundary until newline.
        if !in_single && !in_double && at_word_start && c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // ANSI-C $'...' behaves like single-quoted for segment splitting.
        if !in_single && !in_double && c == '$' && chars.get(i + 1) == Some(&'\'') {
            cur.push('$');
            cur.push('\'');
            i += 2;
            let mut ansi_esc = false;
            while i < chars.len() {
                let ac = chars[i];
                cur.push(ac);
                if ansi_esc {
                    ansi_esc = false;
                } else if ac == '\\' {
                    ansi_esc = true;
                } else if ac == '\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            at_word_start = false;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            at_word_start = false;
            i += 1;
            continue;
        }

        // Parse $(...) and `...` both unquoted AND inside double quotes, keeping outer command intact.
        if !in_single {
            if c == '$' && chars.get(i + 1) == Some(&'(') {
                if let Some(end) = find_matching_paren(&chars, i + 2) {
                    let inner: String = chars[i + 2..end].iter().collect();
                    for ch in &chars[i..=end] {
                        cur.push(*ch);
                    }
                    split_shell_pipelines_depth(&inner, depth + 1, pipelines);
                    i = end + 1;
                    at_word_start = false;
                    continue;
                } else {
                    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, true);
                    at_word_start = true;
                    i += 2;
                    continue;
                }
            }
            if c == '`' {
                if let Some(end) = find_matching_backtick(&chars, i + 1) {
                    let inner: String = chars[i + 1..end].iter().collect();
                    let unescaped = inner
                        .replace("\\`", "`")
                        .replace("\\$", "$")
                        .replace("\\\\", "\\");
                    for ch in &chars[i..=end] {
                        cur.push(*ch);
                    }
                    split_shell_pipelines_depth(&unescaped, depth + 1, pipelines);
                    i = end + 1;
                    at_word_start = false;
                    continue;
                } else {
                    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, true);
                    at_word_start = true;
                    i += 1;
                    continue;
                }
            }
        }

        if !in_single && !in_double {
            if (c == '<' || c == '>')
                && chars.get(i + 1) == Some(&'(')
                && let Some(end) = find_matching_paren(&chars, i + 2)
            {
                let inner: String = chars[i + 2..end].iter().collect();
                split_shell_pipelines_depth(&inner, depth + 1, pipelines);
                i = end + 1;
                at_word_start = true;
                continue;
            }
            if c == '|' {
                if chars.get(i + 1) == Some(&'|') {
                    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, true);
                    i += 2;
                } else if chars.get(i + 1) == Some(&'&') {
                    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, false);
                    i += 2;
                } else {
                    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, false);
                    i += 1;
                }
                at_word_start = true;
                continue;
            }
            if c == ';' || c == '\n' || c == '&' {
                if c == '&'
                    && (chars.get(i + 1) == Some(&'>')
                        || (i > 0 && matches!(chars[i - 1], '>' | '<')))
                {
                    cur.push(c);
                    at_word_start = false;
                    i += 1;
                    continue;
                }
                flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, true);
                if c == '&' && chars.get(i + 1) == Some(&'&') {
                    i += 2;
                } else {
                    i += 1;
                }
                at_word_start = true;
                continue;
            }
            at_word_start = c.is_whitespace() || matches!(c, '(' | '{' | '<' | '>');
        } else {
            at_word_start = false;
        }
        cur.push(c);
        i += 1;
    }
    flush_pipeline_segment(&mut cur, &mut cur_pipeline, pipelines, true);
}

fn decode_ansi_c_escapes(chars: &[char], start: usize) -> (String, usize) {
    let mut out = String::new();
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            return (out, i + 1);
        }
        if c != '\\' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        let Some(&esc) = chars.get(i) else {
            break;
        };
        match esc {
            'a' => {
                out.push('\x07');
                i += 1;
            }
            'b' => {
                out.push('\x08');
                i += 1;
            }
            'e' | 'E' => {
                out.push('\x1b');
                i += 1;
            }
            'f' => {
                out.push('\x0c');
                i += 1;
            }
            'n' => {
                out.push('\n');
                i += 1;
            }
            'r' => {
                out.push('\r');
                i += 1;
            }
            't' => {
                out.push('\t');
                i += 1;
            }
            'v' => {
                out.push('\x0b');
                i += 1;
            }
            '\\' | '\'' | '"' => {
                out.push(esc);
                i += 1;
            }
            'x' => {
                i += 1;
                let mut hex = String::new();
                for _ in 0..2 {
                    if let Some(&hc) = chars.get(i)
                        && hc.is_ascii_hexdigit()
                    {
                        hex.push(hc);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if let Ok(val) = u8::from_str_radix(&hex, 16) {
                    out.push(val as char);
                }
            }
            'u' | 'U' => {
                let max_digits = if esc == 'u' { 4 } else { 8 };
                i += 1;
                let mut hex = String::new();
                for _ in 0..max_digits {
                    if let Some(&hc) = chars.get(i)
                        && hc.is_ascii_hexdigit()
                    {
                        hex.push(hc);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            '0'..='7' => {
                let mut oct = String::new();
                for _ in 0..3 {
                    if let Some(&oc) = chars.get(i)
                        && ('0'..='7').contains(&oc)
                    {
                        oct.push(oc);
                        i += 1;
                    } else {
                        break;
                    }
                }
                if let Ok(val) = u8::from_str_radix(&oct, 8) {
                    out.push(val as char);
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    (out, i)
}

fn is_windows_path_prefix(cur: &str) -> bool {
    if cur == "." || cur == ".." {
        return true;
    }
    let bytes = cur.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellToken {
    pub text: String,
    pub had_quotes: bool,
    pub brace_variants: Vec<String>,
}

fn expand_unquoted_braces(chars: &[(char, bool)], depth: u8) -> Option<Vec<String>> {
    const MAX_VARIANTS: usize = 32;
    if depth > 3 {
        return None;
    }
    let mut open_idx = None;
    let mut close_idx = None;
    let mut comma_indices = Vec::new();
    let mut bdepth = 0usize;

    for (idx, &(ch, unquoted)) in chars.iter().enumerate() {
        if !unquoted {
            continue;
        }
        if ch == '{' {
            if bdepth == 0 {
                open_idx = Some(idx);
                comma_indices.clear();
            }
            bdepth += 1;
        } else if ch == ',' && bdepth == 1 {
            comma_indices.push(idx);
        } else if ch == '}' && bdepth > 0 {
            bdepth -= 1;
            if bdepth == 0 {
                if !comma_indices.is_empty() {
                    close_idx = Some(idx);
                    break;
                }
                open_idx = None;
            }
        }
    }

    let (Some(open), Some(close)) = (open_idx, close_idx) else {
        return None;
    };

    let prefix: String = chars[..open].iter().map(|(c, _)| *c).collect();
    let suffix_slice = &chars[close + 1..];
    let mut parts: Vec<&[(char, bool)]> = Vec::new();
    let mut start = open + 1;
    for c_idx in comma_indices {
        parts.push(&chars[start..c_idx]);
        start = c_idx + 1;
    }
    parts.push(&chars[start..close]);

    let suffix_variants: Vec<String> = match expand_unquoted_braces(suffix_slice, depth + 1) {
        Some(v) => v,
        None => vec![suffix_slice.iter().map(|(c, _)| *c).collect()],
    };

    let mut out = Vec::new();
    for part in parts {
        let part_variants: Vec<String> = match expand_unquoted_braces(part, depth + 1) {
            Some(v) => v,
            None => vec![part.iter().map(|(c, _)| *c).collect()],
        };
        for pv in &part_variants {
            for sv in &suffix_variants {
                if out.len() >= MAX_VARIANTS {
                    return Some(out);
                }
                out.push(format!("{prefix}{pv}{sv}"));
            }
        }
    }
    Some(out)
}

fn finalize_shell_token(cur_chars: &mut Vec<(char, bool)>, had_quotes: bool) -> ShellToken {
    let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
    let brace_variants = if cur_chars.iter().any(|&(c, uq)| c == '{' && uq) {
        expand_unquoted_braces(cur_chars, 0).unwrap_or_default()
    } else {
        Vec::new()
    };
    cur_chars.clear();
    ShellToken {
        text,
        had_quotes,
        brace_variants,
    }
}

pub fn tokenize_shell_tokens(segment: &str, preserve_all_backslashes: bool) -> Vec<ShellToken> {
    let mut tokens = Vec::new();
    let mut cur_chars: Vec<(char, bool)> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut had_token = false;
    let mut token_quoted = false;
    let mut in_win_path = false;
    let chars: Vec<char> = segment.chars().collect();
    let mut i = 0;

    let cur_str = |v: &[(char, bool)]| -> String { v.iter().map(|(c, _)| *c).collect() };

    while i < chars.len() {
        let c = chars[i];
        if escaped {
            cur_chars.push((c, false));
            escaped = false;
            had_token = true;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            if chars.get(i + 1) == Some(&'\n') {
                i += 2;
                continue;
            }
            if chars.get(i + 1) == Some(&'\r') && chars.get(i + 2) == Some(&'\n') {
                i += 3;
                continue;
            }
            if preserve_all_backslashes {
                if (in_double && matches!(chars.get(i + 1), Some('"' | '\\')))
                    || (!in_double && chars.get(i + 1).is_some_and(|ch| ch.is_whitespace()))
                {
                    escaped = true;
                    had_token = true;
                    i += 1;
                    continue;
                }
                cur_chars.push((c, false));
                had_token = true;
                i += 1;
                continue;
            }
            let cur_snapshot = cur_str(&cur_chars);
            if (in_win_path || is_windows_path_prefix(&cur_snapshot))
                && !(in_double && chars.get(i + 1) == Some(&'"'))
            {
                in_win_path = true;
                cur_chars.push((c, false));
                had_token = true;
                i += 1;
                continue;
            }
            escaped = true;
            had_token = true;
            i += 1;
            continue;
        }
        if !in_single && !in_double && c == '$' && chars.get(i + 1) == Some(&'\'') {
            let (decoded, next_i) = decode_ansi_c_escapes(&chars, i + 2);
            for dc in decoded.chars() {
                cur_chars.push((dc, false));
            }
            had_token = true;
            token_quoted = true;
            i = next_i;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            had_token = true;
            token_quoted = true;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            had_token = true;
            token_quoted = true;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if c == '$'
                && chars.get(i + 1) == Some(&'(')
                && let Some(end) = find_matching_paren(&chars, i + 2)
            {
                for &sc in &chars[i..=end] {
                    cur_chars.push((sc, false));
                }
                had_token = true;
                i = end + 1;
                continue;
            }
            if c == '`'
                && let Some(end) = find_matching_backtick(&chars, i + 1)
            {
                for &bc in &chars[i..=end] {
                    cur_chars.push((bc, false));
                }
                had_token = true;
                i = end + 1;
                continue;
            }
            if c.is_whitespace() {
                if had_token || !cur_chars.is_empty() {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                    had_token = false;
                    token_quoted = false;
                }
                in_win_path = false;
                i += 1;
                continue;
            }
            if c == '<' || c == '>' {
                let cur_snapshot = cur_str(&cur_chars);
                if (had_token || !cur_chars.is_empty())
                    && !matches!(cur_snapshot.as_str(), "0" | "1" | "2" | "&")
                {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                } else {
                    cur_chars.clear();
                }
                had_token = false;
                token_quoted = false;
                in_win_path = false;
                let op = if c == '<' {
                    if chars.get(i + 1) == Some(&'<') {
                        if chars.get(i + 2) == Some(&'<') {
                            i += 3;
                            "<<<"
                        } else if chars.get(i + 2) == Some(&'-') {
                            i += 3;
                            "<<-"
                        } else {
                            i += 2;
                            "<<"
                        }
                    } else if chars.get(i + 1) == Some(&'>') {
                        i += 2;
                        "<>"
                    } else {
                        i += 1;
                        "<"
                    }
                } else if chars.get(i + 1) == Some(&'>') {
                    i += 2;
                    ">>"
                } else if chars.get(i + 1) == Some(&'|') {
                    i += 2;
                    ">"
                } else {
                    i += 1;
                    if chars.get(i) == Some(&'&')
                        && let Some(&after) = chars.get(i + 1)
                        && !after.is_whitespace()
                        && after != '-'
                        && !after.is_ascii_digit()
                    {
                        i += 1;
                    }
                    ">"
                };
                tokens.push(ShellToken {
                    text: op.to_string(),
                    had_quotes: false,
                    brace_variants: Vec::new(),
                });
                continue;
            }
            if c == '$'
                && chars.get(i + 1) == Some(&'{')
                && let Some(close) = find_matching_brace(&chars, i + 2)
            {
                for &pc in &chars[i..=close] {
                    cur_chars.push((pc, false));
                }
                had_token = true;
                i = close + 1;
                continue;
            }
            let is_brace_mark = matches!(c, '{' | ',' | '}');
            cur_chars.push((c, is_brace_mark));
            had_token = true;
            i += 1;
            continue;
        }
        cur_chars.push((c, false));
        had_token = true;
        i += 1;
    }
    if had_token || !cur_chars.is_empty() {
        tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
    }
    tokens
}

pub fn tokenize_shell_words(segment: &str) -> Vec<String> {
    tokenize_shell_tokens(segment, false)
        .into_iter()
        .map(|t| t.text)
        .collect()
}

pub fn tokenize_shell_words_preserving_backslash(segment: &str) -> Vec<String> {
    tokenize_shell_tokens(segment, true)
        .into_iter()
        .map(|t| t.text)
        .collect()
}

pub fn is_env_assignment(tok: &str) -> bool {
    if let Some((lhs, _)) = tok.split_once('=') {
        !lhs.is_empty()
            && !lhs.starts_with('-')
            && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    } else {
        false
    }
}

/// Extract `(header_line, body)` pairs for any shell heredocs in `command`.
pub fn extract_heredocs(command: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = command.lines().collect();
    let mut results = Vec::new();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        if let Some((delim, strip_tabs)) = find_heredoc_delimiter(line) {
            let mut body_lines = Vec::new();
            let mut j = i + 1;
            while j < lines.len() {
                let candidate = if strip_tabs {
                    lines[j].trim_start_matches('\t')
                } else {
                    lines[j]
                };
                if candidate == delim {
                    break;
                }
                body_lines.push(lines[j]);
                j += 1;
            }
            results.push((line.to_string(), body_lines.join("\n")));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    results
}

fn find_heredoc_delimiter(line: &str) -> Option<(String, bool)> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    let mut in_single = false;
    let mut in_double = false;
    while idx + 1 < bytes.len() {
        let b = bytes[idx];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            idx += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            idx += 1;
            continue;
        }
        if !in_single && !in_double && b == b'<' && bytes[idx + 1] == b'<' {
            if bytes.get(idx + 2) == Some(&b'<') {
                idx += 3;
                continue;
            }
            let mut pos = idx + 2;
            let mut strip_tabs = false;
            if bytes.get(pos) == Some(&b'-') {
                strip_tabs = true;
                pos += 1;
            }
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= bytes.len() {
                return None;
            }
            let rest = &line[pos..];
            let delim = if let Some(stripped) = rest.strip_prefix('\'') {
                stripped.split('\'').next().unwrap_or("").to_string()
            } else if let Some(stripped) = rest.strip_prefix('"') {
                stripped.split('"').next().unwrap_or("").to_string()
            } else {
                rest.split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<'))
                    .next()
                    .unwrap_or("")
                    .replace('\\', "")
            };
            if !delim.is_empty() {
                return Some((delim, strip_tabs));
            }
        }
        idx += 1;
    }
    None
}

pub struct UnwrappedCommand {
    pub env_assignments: Vec<(String, String)>,
    pub verb_idx: usize,
    pub extra_scripts: Vec<String>,
    pub write_targets: Vec<String>,
}

fn skip_wrapper_flags(tokens: &[String], idx: &mut usize, value_flags: &[&str]) {
    while *idx < tokens.len() {
        let arg = tokens[*idx].as_str();
        if arg == "--" {
            *idx += 1;
            break;
        }
        if value_flags.contains(&arg) {
            *idx += 2;
            continue;
        }
        if arg.starts_with('-') {
            *idx += 1;
            continue;
        }
        break;
    }
}

/// Skip shell control keywords, `KEY=VAL` env assignments, and command wrappers past their flags.
pub fn unwrap_command_prefix(tokens: &[String]) -> UnwrappedCommand {
    let mut idx = 0;
    let mut env_assignments = Vec::new();
    let mut extra_scripts = Vec::new();
    let mut write_targets = Vec::new();

    loop {
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if is_env_assignment(tok) {
                if let Some((k, v)) = tok.split_once('=') {
                    env_assignments.push((k.to_string(), v.to_string()));
                }
                idx += 1;
                continue;
            }
            if matches!(
                tok,
                "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!" | "{" | "("
            ) {
                idx += 1;
                continue;
            }
            break;
        }
        if idx >= tokens.len() {
            break;
        }
        let raw_verb = tokens[idx].as_str().trim_start_matches(['(', '{']);
        let base_raw = raw_verb.rsplit(['/', '\\']).next().unwrap_or(raw_verb);
        let base_lc = base_raw.to_ascii_lowercase();
        let base = base_lc.strip_suffix(".exe").unwrap_or(&base_lc);
        match base {
            "env" => {
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(
                        arg,
                        "-u" | "--unset"
                            | "-C"
                            | "--chdir"
                            | "-P"
                            | "-a"
                            | "--argv0"
                            | "--default-signal"
                            | "--ignore-signal"
                            | "--block-signal"
                    ) {
                        idx += 2;
                        continue;
                    }
                    if matches!(arg, "-S" | "--split-string") {
                        if let Some(s) = tokens.get(idx + 1) {
                            extra_scripts.push(s.clone());
                        }
                        idx += 2;
                        continue;
                    }
                    if let Some(s) = arg.strip_prefix("--split-string=") {
                        extra_scripts.push(s.to_string());
                        idx += 1;
                        continue;
                    }
                    if arg.starts_with('-')
                        && !arg.starts_with("--")
                        && let Some(s_pos) = arg[1..].find('S')
                    {
                        let after = &arg[1 + s_pos + 1..];
                        if after.is_empty() {
                            if let Some(s) = tokens.get(idx + 1) {
                                extra_scripts.push(s.clone());
                            }
                            idx += 2;
                        } else {
                            extra_scripts.push(after.to_string());
                            idx += 1;
                        }
                        continue;
                    }
                    if arg.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    if is_env_assignment(arg) {
                        if let Some((k, v)) = arg.split_once('=') {
                            env_assignments.push((k.to_string(), v.to_string()));
                        }
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "sudo" => {
                idx += 1;
                skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &[
                        "-u",
                        "-g",
                        "-C",
                        "-D",
                        "-h",
                        "-p",
                        "-r",
                        "-t",
                        "-T",
                        "-U",
                        "--user",
                        "--group",
                        "--host",
                        "--prompt",
                        "--role",
                        "--type",
                        "--chdir",
                        "--close-from",
                        "--other-user",
                        "--command-timeout",
                    ],
                );
            }
            "doas" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-u", "-C"]);
            }
            "pkexec" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["--user"]);
            }
            "timeout" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-k", "-s", "--kill-after", "--signal"]);
                if idx < tokens.len() {
                    // Consume the duration positional argument.
                    idx += 1;
                }
            }
            "nice" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-n", "--adjustment"]);
            }
            "stdbuf" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-i", "-o", "-e"]);
            }
            "exec" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-a"]);
            }
            "chrt" => {
                idx += 1;
                skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &[
                        "-T",
                        "--sched-runtime",
                        "-D",
                        "--sched-deadline",
                        "-P",
                        "--sched-period",
                    ],
                );
                if idx < tokens.len()
                    && tokens[idx].parse::<u32>().is_ok()
                    && tokens.get(idx + 1).is_some()
                {
                    idx += 1;
                }
            }
            "ionice" => {
                idx += 1;
                skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &[
                        "-c",
                        "--class",
                        "-n",
                        "--classdata",
                        "-p",
                        "--pid",
                        "-P",
                        "--pgid",
                        "-u",
                        "--uid",
                    ],
                );
            }
            "taskset" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &["-c", "--cpu-list"]);
                if let Some(arg) = tokens.get(idx)
                    && !arg.is_empty()
                    && !arg.contains('/')
                    && arg
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'x' | b'X' | b',' | b'-'))
                    && tokens.get(idx + 1).is_some()
                {
                    idx += 1;
                }
            }
            "time" => {
                idx += 1;
                while idx < tokens.len() {
                    let arg = tokens[idx].as_str();
                    if arg == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(arg, "-o" | "--output") {
                        if let Some(out) = tokens.get(idx + 1) {
                            write_targets.push(out.clone());
                        }
                        idx += 2;
                        continue;
                    }
                    if let Some(out) = arg
                        .strip_prefix("--output=")
                        .or_else(|| arg.strip_prefix("-o"))
                        .filter(|s| !s.is_empty())
                    {
                        write_targets.push(out.to_string());
                        idx += 1;
                        continue;
                    }
                    if matches!(arg, "-f" | "--format") {
                        idx += 2;
                        continue;
                    }
                    if arg.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "su" => {
                let mut cur_i = idx + 1;
                while cur_i < tokens.len() {
                    let arg = tokens[cur_i].as_str();
                    if arg == "--" {
                        break;
                    }
                    if matches!(arg, "-c" | "--command") {
                        if let Some(s) = tokens.get(cur_i + 1) {
                            extra_scripts.push(s.clone());
                        }
                        cur_i += 2;
                        continue;
                    }
                    if let Some(s) = arg.strip_prefix("--command=") {
                        extra_scripts.push(s.to_string());
                        cur_i += 1;
                        continue;
                    }
                    if matches!(
                        arg,
                        "-s" | "--shell" | "-g" | "--group" | "-G" | "--supp-group"
                    ) {
                        cur_i += 2;
                        continue;
                    }
                    if arg.starts_with('-') {
                        cur_i += 1;
                        continue;
                    }
                    if tokens.get(cur_i + 1).is_some_and(|next| {
                        matches!(next.as_str(), "-c" | "--command")
                            || next.starts_with("--command=")
                    }) {
                        cur_i += 1;
                        continue;
                    }
                    break;
                }
                break;
            }
            "script" => {
                let mut cur_i = idx + 1;
                let mut saw_c = false;
                let mut positionals: Vec<String> = Vec::new();
                while cur_i < tokens.len() {
                    let arg = tokens[cur_i].as_str();
                    if arg == "--" {
                        positionals.extend(tokens[cur_i + 1..].iter().cloned());
                        break;
                    }
                    if matches!(arg, "-c" | "--command") {
                        if let Some(s) = tokens.get(cur_i + 1) {
                            extra_scripts.push(s.clone());
                            saw_c = true;
                        }
                        cur_i += 2;
                        continue;
                    }
                    if let Some(s) = arg.strip_prefix("--command=") {
                        extra_scripts.push(s.to_string());
                        saw_c = true;
                        cur_i += 1;
                        continue;
                    }
                    if matches!(
                        arg,
                        "-t" | "--timing"
                            | "-F"
                            | "-I"
                            | "-O"
                            | "-B"
                            | "-T"
                            | "--log-in"
                            | "--log-out"
                            | "--log-io"
                    ) {
                        cur_i += 2;
                        continue;
                    }
                    if arg.starts_with('-') {
                        cur_i += 1;
                        continue;
                    }
                    positionals.push(arg.to_string());
                    cur_i += 1;
                }
                if let Some(typescript) = positionals.first() {
                    write_targets.push(typescript.clone());
                }
                if !saw_c && positionals.len() > 1 {
                    extra_scripts.push(positionals[1..].join(" "));
                }
                break;
            }
            "cmd" => {
                if let Some(c_pos) = tokens[idx + 1..]
                    .iter()
                    .position(|a| matches!(a.to_ascii_lowercase().as_str(), "/c" | "/k"))
                {
                    let start = idx + 1 + c_pos + 1;
                    if start < tokens.len() {
                        extra_scripts.push(tokens[start..].join(" "));
                    }
                }
                break;
            }
            "busybox" | "command" | "builtin" | "nohup" | "setsid" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &[]);
            }
            _ => break,
        }
    }

    UnwrappedCommand {
        env_assignments,
        verb_idx: idx,
        extra_scripts,
        write_targets,
    }
}

/// Extract script argument after `bash`/`sh` `-c` (skipping flags and `--` even after `-c`).
pub fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    let mut i = 0;
    let mut saw_c = false;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if saw_c {
                return args.get(i + 1).map(String::as_str);
            }
            return None;
        }
        if !saw_c {
            if matches!(arg, "-o" | "+o" | "-O" | "+O") {
                i += 2;
                continue;
            }
            if arg.starts_with('-') && !arg.starts_with("--") {
                if arg[1..].contains('c') {
                    saw_c = true;
                }
                i += 1;
                continue;
            }
            if arg.starts_with("--") || arg.starts_with('+') {
                i += 1;
                continue;
            }
            return None;
        }
        // After `-c`: still skip shell flags (e.g. `bash -c -e 'cat .env'`) before script.
        if matches!(arg, "-o" | "+o" | "-O" | "+O") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') || arg.starts_with('+') {
            i += 1;
            continue;
        }
        return Some(arg);
    }
    None
}

fn find_matching_brace(chars: &[char], start_after_open: usize) -> Option<usize> {
    let mut i = start_after_open;
    let mut depth: usize = 1;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                i += 2;
                continue;
            }
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn slice_shell_substr(val: &str, spec: &str) -> Option<String> {
    let mut parts = spec.split(':');
    let off_raw = parts.next()?.trim();
    let off: isize = off_raw.parse().ok()?;
    let len_opt: Option<isize> = match parts.next() {
        Some(raw) if parts.next().is_none() => Some(raw.trim().parse().ok()?),
        Some(_) => return None,
        None => None,
    };
    let chars: Vec<char> = val.chars().collect();
    let total = chars.len() as isize;
    let start = if off < 0 {
        (total + off).max(0) as usize
    } else {
        off.min(total) as usize
    };
    let end = match len_opt {
        None => chars.len(),
        Some(len) if len >= 0 => start.saturating_add(len as usize).min(chars.len()),
        Some(neg) => ((total + neg).max(start as isize)) as usize,
    };
    Some(chars[start..end].iter().collect())
}

fn expand_braced_param(inner: &str, vars: &HashMap<String, String>, depth: u8) -> Option<String> {
    if depth > MAX_LEX_DEPTH {
        return None;
    }
    if let Some(target_name) = inner.strip_prefix('!')
        && !target_name.is_empty()
        && target_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        let resolved_name = vars.get(target_name)?;
        return vars.get(resolved_name).cloned();
    }
    let name_end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(inner.len());
    if name_end == 0 {
        return None;
    }
    let name = &inner[..name_end];
    let rest = &inner[name_end..];
    if rest.is_empty() {
        return vars.get(name).cloned();
    }
    if let Some(def) = rest.strip_prefix(":-") {
        return Some(match vars.get(name) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => expand_shell_vars_depth(def, vars, depth + 1),
        });
    }
    if let Some(def) = rest.strip_prefix('-') {
        return Some(match vars.get(name) {
            Some(v) => v.clone(),
            None => expand_shell_vars_depth(def, vars, depth + 1),
        });
    }
    if let Some(def) = rest.strip_prefix(":=") {
        return Some(match vars.get(name) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => expand_shell_vars_depth(def, vars, depth + 1),
        });
    }
    if let Some(def) = rest.strip_prefix('=') {
        return Some(match vars.get(name) {
            Some(v) => v.clone(),
            None => expand_shell_vars_depth(def, vars, depth + 1),
        });
    }
    if let Some(alt) = rest.strip_prefix(":+") {
        return Some(match vars.get(name) {
            Some(v) if v.is_empty() => String::new(),
            _ => expand_shell_vars_depth(alt, vars, depth + 1),
        });
    }
    if let Some(alt) = rest.strip_prefix('+') {
        return Some(expand_shell_vars_depth(alt, vars, depth + 1));
    }
    if rest.starts_with(":?") || rest.starts_with('?') {
        return vars.get(name).filter(|v| !v.is_empty()).cloned();
    }
    if let Some(slice_spec) = rest.strip_prefix(':')
        && !slice_spec.is_empty()
        && let Some(val) = vars.get(name)
    {
        return slice_shell_substr(val, slice_spec);
    }
    if let Some(pat) = rest.strip_prefix("##").or_else(|| rest.strip_prefix('#'))
        && let Some(val) = vars.get(name)
    {
        let pat_exp = expand_shell_vars_depth(pat, vars, depth + 1);
        return Some(val.strip_prefix(&pat_exp).unwrap_or(val).to_string());
    }
    if let Some(pat) = rest.strip_prefix("%%").or_else(|| rest.strip_prefix('%'))
        && let Some(val) = vars.get(name)
    {
        let pat_exp = expand_shell_vars_depth(pat, vars, depth + 1);
        return Some(val.strip_suffix(&pat_exp).unwrap_or(val).to_string());
    }
    if let Some(body) = rest.strip_prefix("//")
        && let Some(val) = vars.get(name)
    {
        let (pat, rep) = body.split_once('/').unwrap_or((body, ""));
        let pat_exp = expand_shell_vars_depth(pat, vars, depth + 1);
        let rep_exp = expand_shell_vars_depth(rep, vars, depth + 1);
        return Some(val.replace(&pat_exp, &rep_exp));
    }
    if let Some(body) = rest.strip_prefix('/')
        && let Some(val) = vars.get(name)
    {
        let (pat, rep) = body.split_once('/').unwrap_or((body, ""));
        let pat_exp = expand_shell_vars_depth(pat, vars, depth + 1);
        let rep_exp = expand_shell_vars_depth(rep, vars, depth + 1);
        return Some(val.replacen(&pat_exp, &rep_exp, 1));
    }
    if matches!(rest, ",," | ",")
        && let Some(val) = vars.get(name)
    {
        return Some(val.to_lowercase());
    }
    if matches!(rest, "^^" | "^")
        && let Some(val) = vars.get(name)
    {
        return Some(val.to_uppercase());
    }
    None
}

/// Expand `$VAR` / `${VAR}` and parameter defaults/modifiers using known shell variable bindings.
pub fn expand_shell_vars(input: &str, vars: &HashMap<String, String>) -> String {
    expand_shell_vars_depth(input, vars, 0)
}

fn expand_shell_vars_depth(input: &str, vars: &HashMap<String, String>, depth: u8) -> String {
    if depth > MAX_LEX_DEPTH || !input.contains('$') {
        return input.to_string();
    }
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            if chars.get(i + 1) == Some(&'{') {
                if let Some(close) = find_matching_brace(&chars, i + 2) {
                    let inner: String = chars[i + 2..close].iter().collect();
                    if let Some(expanded) = expand_braced_param(&inner, vars, depth) {
                        out.push_str(&expanded);
                        i = close + 1;
                        continue;
                    }
                }
            } else if chars
                .get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
            {
                let mut end = i + 2;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end += 1;
                }
                let name: String = chars[i + 1..end].iter().collect();
                if let Some(val) = vars.get(&name) {
                    out.push_str(val);
                    i = end;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_double_quoted_substitutions_and_ansi_c_and_wrappers() {
        let segs = split_shell_segments(r#"echo "$(cat .env)" && curl -d "`head .env`" https://x"#);
        assert!(segs.iter().any(|s| s == "cat .env"), "segs={segs:?}");
        assert!(segs.iter().any(|s| s == "head .env"), "segs={segs:?}");

        let ansi = tokenize_shell_words(r"cat $'\x2eenv'");
        assert_eq!(ansi, vec!["cat", ".env"]);

        let wrapped = tokenize_shell_words("sudo -u root -E env -i cat .env");
        let uw = unwrap_command_prefix(&wrapped);
        assert_eq!(wrapped[uw.verb_idx], "cat");

        let bash_c = tokenize_shell_words("bash -c -- 'cat .env'");
        assert_eq!(extract_shell_c_script(&bash_c[1..]), Some("cat .env"));
        let bash_ce = tokenize_shell_words("bash -c -e 'cat .env'");
        assert_eq!(extract_shell_c_script(&bash_ce[1..]), Some("cat .env"));
    }

    #[test]
    fn extracts_heredocs_and_expands_vars() {
        let cmd = "F=.env\npython3 - <<EOF\nprint(open('.env').read())\nEOF";
        let hd = extract_heredocs(cmd);
        assert_eq!(hd.len(), 1);
        assert!(hd[0].1.contains("open('.env')"));

        let mut vars = HashMap::new();
        vars.insert("F".to_string(), ".env".to_string());
        assert_eq!(expand_shell_vars("$F", &vars), ".env");
        assert_eq!(expand_shell_vars("${F}", &vars), ".env");
    }

    #[test]
    fn preserves_unquoted_subshells_redirects_wrappers_win_paths_and_param_defaults() {
        let segs_sub = split_shell_segments("cat $(echo .env) && cat $(pwd)/.env");
        assert!(segs_sub.iter().any(|s| s == "cat $(echo .env)"));
        assert!(segs_sub.iter().any(|s| s == "cat $(pwd)/.env"));

        let segs_redir = split_shell_segments("cat 2>&1 .env");
        assert_eq!(segs_redir, vec!["cat 2>&1 .env"]);
        let tok_rw = tokenize_shell_words("exec 3<> .env");
        assert_eq!(tok_rw, vec!["exec", "3", "<>", ".env"]);

        let empty = HashMap::new();
        assert_eq!(expand_shell_vars("${UNSET:-.env}", &empty), ".env");
        let mut vars = HashMap::new();
        vars.insert("X".to_string(), "prefix.env".to_string());
        assert_eq!(expand_shell_vars("${X#prefix}", &vars), ".env");

        let win_toks = tokenize_shell_words(r"type .\.env C:\repo\.env");
        assert_eq!(win_toks, vec!["type", r".\.env", r"C:\repo\.env"]);

        let env_s = tokenize_shell_words(r#"env -iS "cat .env""#);
        assert_eq!(
            unwrap_command_prefix(&env_s).extra_scripts,
            vec!["cat .env"]
        );

        let bash_ext = tokenize_shell_words("bash -O extglob -c 'cat .env'");
        assert_eq!(extract_shell_c_script(&bash_ext[1..]), Some("cat .env"));

        let sudo_long = tokenize_shell_words("sudo --user root cat .env");
        let uw_sudo = unwrap_command_prefix(&sudo_long);
        assert_eq!(sudo_long[uw_sudo.verb_idx], "cat");

        let exec_a = tokenize_shell_words("exec -a fake cat .env");
        let uw_exec = unwrap_command_prefix(&exec_a);
        assert_eq!(exec_a[uw_exec.verb_idx], "cat");
    }

    #[test]
    fn pipelines_comments_continuations_brace_expansion_wrappers_and_param_ops() {
        // Unquoted `#` comments, line continuations, and pipeline vs sequential boundaries.
        let groups = split_shell_pipelines("# first; cat .env\nca\\\nt .env | grep foo && echo ok");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0], vec!["cat .env", "grep foo"]);
        assert_eq!(groups[1], vec!["echo ok"]);

        // `$(...)` containing `$'...'` with `)` does not prematurely close outer `$(...)`.
        let sub_segs = split_shell_segments(r#"echo "$(printf $'\x29'; cat .env)""#);
        assert!(
            sub_segs.iter().any(|s| s.contains("cat .env")),
            "sub_segs={sub_segs:?}"
        );

        // Unquoted `{a,b}` brace expansion and `had_quotes` metadata.
        let brace = tokenize_shell_tokens("cat .{env,example} c{a,x}t '$VAR'", false);
        assert_eq!(brace.len(), 4);
        assert_eq!(brace[0].text, "cat");
        assert_eq!(brace[1].brace_variants, vec![".env", ".example"]);
        assert!(!brace[1].had_quotes);
        assert_eq!(brace[2].brace_variants, vec!["cat", "cxt"]);
        assert_eq!(brace[3].text, "$VAR");
        assert!(brace[3].had_quotes);

        // Additional wrappers (`busybox`, `env -P/-a`, `time -f`, BSD/macOS positional `script`).
        for (raw, expected_verb) in [
            ("busybox cat .env", "cat"),
            ("env -P /bin -a fake head .env", "head"),
            ("time -f %e tail .env", "tail"),
        ] {
            let toks = tokenize_shell_words(raw);
            let uw = unwrap_command_prefix(&toks);
            assert_eq!(toks[uw.verb_idx], expected_verb, "raw={raw}");
        }
        let script_toks = tokenize_shell_words("script -q /dev/null cat .env");
        let uw_script = unwrap_command_prefix(&script_toks);
        assert_eq!(uw_script.write_targets, vec!["/dev/null"]);
        assert_eq!(uw_script.extra_scripts, vec!["cat .env"]);

        // Indirection `${!REF}`, slicing `${VAR:off}`, and `${UNSET:?err}`.
        let mut vars = HashMap::new();
        vars.insert("TARGET".to_string(), ".env".to_string());
        vars.insert("REF".to_string(), "TARGET".to_string());
        vars.insert("PAD".to_string(), "xx.env".to_string());
        assert_eq!(expand_shell_vars("${!REF}", &vars), ".env");
        assert_eq!(expand_shell_vars("${PAD:2}", &vars), ".env");
        assert_eq!(expand_shell_vars("${PAD:2:4}", &vars), ".env");
        assert_eq!(expand_shell_vars("${TARGET:?err}", &vars), ".env");
        assert_eq!(
            expand_shell_vars("${UNSET:?missing}", &vars),
            "${UNSET:?missing}"
        );
    }
}
