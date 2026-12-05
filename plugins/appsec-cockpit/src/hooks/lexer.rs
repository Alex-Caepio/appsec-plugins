//! Shell command lexer: segment splitting (including double-quoted substitutions and heredocs),
//! ANSI-C `$'...'` decoding, wrapper unwrapping, and variable/brace expansion.

use std::collections::HashMap;

const MAX_LEX_DEPTH: u8 = 6;
const MAX_EXPANSION_BYTES: usize = 128 * 1024;
const MAX_BRACE_VARIANTS: usize = 256;
const MAX_BRACE_DEPTH: u8 = 6;
const MAX_VAR_VARIANTS: usize = 32;

#[inline]
pub(crate) fn is_shell_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

#[inline]
fn is_shell_hws(c: char) -> bool {
    matches!(c, ' ' | '\t')
}

#[inline]
fn is_continuation_at(chars: &[char], i: usize) -> Option<usize> {
    if chars.get(i) != Some(&'\\') {
        return None;
    }
    if chars.get(i + 1) == Some(&'\n') {
        Some(2)
    } else if chars.get(i + 1) == Some(&'\r') && chars.get(i + 2) == Some(&'\n') {
        Some(3)
    } else {
        None
    }
}

#[inline]
fn skip_continuations(chars: &[char], mut i: usize) -> usize {
    while let Some(step) = is_continuation_at(chars, i) {
        i += step;
    }
    i
}

#[inline]
fn scan_shell_var_name_end(chars: &[char], mut end: usize) -> usize {
    while end < chars.len() {
        let e_next = skip_continuations(chars, end);
        if e_next < chars.len() && (chars[e_next].is_ascii_alphanumeric() || chars[e_next] == '_') {
            end = e_next + 1;
        } else {
            return e_next;
        }
    }
    end
}

#[derive(Clone, Copy)]
struct ScanBudget {
    remaining: usize,
}

impl ScanBudget {
    fn for_len(len: usize) -> Self {
        Self {
            remaining: len.saturating_mul(16).max(4096),
        }
    }

    #[inline]
    fn step(&mut self) -> Result<(), String> {
        if self.remaining == 0 {
            return Err("Shell parser nesting budget exceeded; failing closed.".to_string());
        }
        self.remaining -= 1;
        Ok(())
    }
}

fn build_suffix_char_counts(chars: &[char], target: char) -> Vec<usize> {
    let mut counts = vec![0usize; chars.len() + 1];
    let mut acc = 0usize;
    for (idx, &ch) in chars.iter().enumerate().rev() {
        if ch == target {
            acc += 1;
        }
        counts[idx] = acc;
    }
    counts
}

/// Advance past `$'...'` body starting right after `$'`, returning the index after the closing `'`.
fn scan_ansi_c_end(chars: &[char], start: usize) -> usize {
    let mut i = start;
    while i < chars.len() {
        let ac = chars[i];
        if ac == '\'' {
            return i + 1;
        }
        if ac == '\\' {
            if chars.get(i + 1) == Some(&'c') {
                // `\c\` consumes two backslashes in bash; `\c'` closes at `'`.
                if chars.get(i + 2) == Some(&'\\') && chars.get(i + 3) == Some(&'\\') {
                    i += 4;
                    continue;
                }
                if chars.get(i + 2) == Some(&'\'') {
                    i += 2;
                    continue;
                }
                i = (i + 3).min(chars.len());
                continue;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        i += 1;
    }
    chars.len()
}

/// Decode ANSI-C `$'...'` escapes starting right after `$'`, returning `(decoded, next_idx)`.
/// NUL bytes are preserved in `decoded` so callers can enforce C-string argv truncation across the full token.
fn decode_ansi_c_escapes(chars: &[char], start: usize) -> (String, usize) {
    let mut out_bytes: Vec<u8> = Vec::new();
    let mut i = start;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            return (String::from_utf8_lossy(&out_bytes).into_owned(), i + 1);
        }
        if c != '\\' {
            let mut buf = [0u8; 4];
            let encoded = c.encode_utf8(&mut buf);
            out_bytes.extend_from_slice(encoded.as_bytes());
            i += 1;
            continue;
        }
        i += 1;
        let Some(&esc) = chars.get(i) else {
            out_bytes.push(b'\\');
            break;
        };
        match esc {
            'a' => {
                out_bytes.push(0x07);
                i += 1;
            }
            'b' => {
                out_bytes.push(0x08);
                i += 1;
            }
            'e' | 'E' => {
                out_bytes.push(0x1b);
                i += 1;
            }
            'f' => {
                out_bytes.push(0x0c);
                i += 1;
            }
            'n' => {
                out_bytes.push(b'\n');
                i += 1;
            }
            'r' => {
                out_bytes.push(b'\r');
                i += 1;
            }
            't' => {
                out_bytes.push(b'\t');
                i += 1;
            }
            'v' => {
                out_bytes.push(0x0b);
                i += 1;
            }
            '\\' | '\'' | '"' | '?' => {
                out_bytes.push(esc as u8);
                i += 1;
            }
            'c' => {
                if let Some(&ctrl) = chars.get(i + 1) {
                    if ctrl == '\'' {
                        // `$'\c'` followed directly by `'` terminates with literal `\c`.
                        out_bytes.push(b'\\');
                        out_bytes.push(b'c');
                        i += 1;
                    } else if ctrl == '\\' && chars.get(i + 2) == Some(&'\\') {
                        out_bytes.push(0x1c);
                        i += 3;
                    } else {
                        out_bytes.push((ctrl as u32 & 0x1f) as u8);
                        i += 2;
                    }
                } else {
                    out_bytes.push(b'\\');
                    out_bytes.push(b'c');
                    i += 1;
                }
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
                if hex.is_empty() {
                    out_bytes.push(b'\\');
                    out_bytes.push(b'x');
                } else if let Ok(val) = u8::from_str_radix(&hex, 16) {
                    out_bytes.push(val);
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
                if hex.is_empty() {
                    out_bytes.push(b'\\');
                    out_bytes.push(esc as u8);
                } else if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    let mut buf = [0u8; 4];
                    let encoded = ch.encode_utf8(&mut buf);
                    out_bytes.extend_from_slice(encoded.as_bytes());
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
                if let Ok(val) = u16::from_str_radix(&oct, 8) {
                    out_bytes.push((val & 0xff) as u8);
                }
            }
            other => {
                out_bytes.push(b'\\');
                let mut buf = [0u8; 4];
                let encoded = other.encode_utf8(&mut buf);
                out_bytes.extend_from_slice(encoded.as_bytes());
                i += 1;
            }
        }
    }
    (String::from_utf8_lossy(&out_bytes).into_owned(), i)
}

#[derive(Clone, Debug)]
struct HeredocSpec {
    delim: String,
    strip_tabs: bool,
    quoted: bool,
    pipeline_idx: usize,
}

#[derive(Clone, Debug)]
pub struct ParsedHeredoc {
    pub header: String,
    pub body: String,
    pub quoted: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedPipeline {
    pub segments: Vec<String>,
    pub heredocs: Vec<ParsedHeredoc>,
}

/// Parse a `<<` / `<<-` heredoc delimiter starting at `lt_idx`.
/// Returns `Some((delim, strip_tabs, quoted, next_idx))` or `None` for `<<<` / missing delimiter.
fn parse_heredoc_redirection(chars: &[char], lt_idx: usize) -> Option<(String, bool, bool, usize)> {
    let second = skip_continuations(chars, lt_idx + 1);
    if chars.get(second) != Some(&'<') {
        return None;
    }
    let third = skip_continuations(chars, second + 1);
    if chars.get(third) == Some(&'<') {
        return None;
    }
    let mut pos = third;
    let mut strip_tabs = false;
    if chars.get(pos) == Some(&'-') {
        strip_tabs = true;
        pos += 1;
    }
    loop {
        pos = skip_continuations(chars, pos);
        if pos < chars.len() && is_shell_hws(chars[pos]) {
            pos += 1;
        } else {
            break;
        }
    }
    if pos >= chars.len() {
        return None;
    }

    let mut delim = String::new();
    let mut quoted = false;
    let mut saw_quote = false;

    while pos < chars.len() {
        let p = skip_continuations(chars, pos);
        if p >= chars.len() {
            pos = p;
            break;
        }
        let ch = chars[p];
        if delim.is_empty() && !saw_quote && ch == '#' {
            pos = p;
            break;
        }
        if matches!(ch, ' ' | '\t' | '\n') || matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')')
        {
            pos = p;
            break;
        }
        if ch == '$' && chars.get(skip_continuations(chars, p + 1)) == Some(&'\'') {
            quoted = true;
            saw_quote = true;
            let q_pos = skip_continuations(chars, p + 1);
            let (decoded, next_i) = decode_ansi_c_escapes(chars, q_pos + 1);
            let nul_pos = decoded.find('\0').unwrap_or(decoded.len());
            delim.push_str(&decoded[..nul_pos]);
            pos = next_i;
            continue;
        }
        if ch == '$' && chars.get(skip_continuations(chars, p + 1)) == Some(&'"') {
            quoted = true;
            saw_quote = true;
            pos = skip_continuations(chars, p + 1) + 1;
            while pos < chars.len() {
                if let Some(step) = is_continuation_at(chars, pos) {
                    pos += step;
                    continue;
                }
                if chars[pos] == '"' {
                    pos += 1;
                    break;
                }
                if chars[pos] == '\\'
                    && chars
                        .get(pos + 1)
                        .is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`'))
                {
                    delim.push(chars[pos + 1]);
                    pos += 2;
                    continue;
                }
                delim.push(chars[pos]);
                pos += 1;
            }
            continue;
        }
        if ch == '\'' {
            quoted = true;
            saw_quote = true;
            pos = p + 1;
            while pos < chars.len() && chars[pos] != '\'' {
                delim.push(chars[pos]);
                pos += 1;
            }
            if pos < chars.len() {
                pos += 1;
            }
            continue;
        }
        if ch == '"' {
            quoted = true;
            saw_quote = true;
            pos = p + 1;
            while pos < chars.len() {
                if let Some(step) = is_continuation_at(chars, pos) {
                    pos += step;
                    continue;
                }
                if chars[pos] == '"' {
                    pos += 1;
                    break;
                }
                if chars[pos] == '\\'
                    && chars
                        .get(pos + 1)
                        .is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`'))
                {
                    delim.push(chars[pos + 1]);
                    pos += 2;
                    continue;
                }
                delim.push(chars[pos]);
                pos += 1;
            }
            continue;
        }
        if ch == '\\' {
            quoted = true;
            if p + 1 < chars.len() {
                delim.push(chars[p + 1]);
                pos = p + 2;
            } else {
                pos = p + 1;
            }
            continue;
        }
        delim.push(ch);
        pos = p + 1;
    }

    if delim.is_empty() && !saw_quote {
        return None;
    }
    Some((delim, strip_tabs, quoted, pos))
}

/// Consume a single heredoc body starting at `start` (right after the triggering `\n`),
/// returning `(body_text, next_idx_after_delimiter_line)`.
fn consume_heredoc_body(
    chars: &[char],
    start: usize,
    delim: &str,
    strip_tabs: bool,
) -> (String, usize) {
    let mut pos = start;
    let mut body_lines: Vec<String> = Vec::new();
    while pos < chars.len() {
        let line_start = pos;
        while pos < chars.len() && chars[pos] != '\n' {
            pos += 1;
        }
        let line_end = pos;
        let raw_line: String = chars[line_start..line_end].iter().collect();
        let candidate = if strip_tabs {
            raw_line.trim_start_matches('\t')
        } else {
            raw_line.as_str()
        };
        if pos < chars.len() && chars[pos] == '\n' {
            pos += 1;
        }
        if candidate == delim {
            return (body_lines.join("\n"), pos);
        }
        body_lines.push(raw_line);
    }
    (body_lines.join("\n"), pos)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParenKind {
    Subshell,
    ArithOuter,
    ForArithOuter,
    ArithInner,
    Group,
    Extglob,
    CasePatLeading,
    CasePatInner,
}

#[derive(Clone, Copy, Debug)]
struct ParenFrame {
    kind: ParenKind,
    outer_in_double: bool,
}

#[derive(Clone, Debug)]
struct CaseFrame {
    paren_depth: usize,
    in_pattern: bool,
}

/// Check if `((` starting at `first_open` (where `chars[skip_continuations(first_open + 1)] == '('`)
/// closes with balanced `))` on the same logical command (allowing `;`/`\n` inside `for ((...))`).
fn looks_like_arith_double_paren(
    chars: &[char],
    first_open: usize,
    allow_semi_and_nl: bool,
) -> bool {
    let second = skip_continuations(chars, first_open + 1);
    if chars.get(second) != Some(&'(') {
        return false;
    }
    let mut i = second + 1;
    let mut depth = 2usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    while i < chars.len() {
        if let Some(step) = is_continuation_at(chars, i)
            && !in_single
        {
            i += step;
            continue;
        }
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
            if !allow_semi_and_nl && matches!(c, '\n' | ';') {
                return false;
            }
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    return true;
                }
                if depth == 1 && chars.get(skip_continuations(chars, i + 1)) != Some(&')') {
                    return false;
                }
            }
        }
        i += 1;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn finish_shell_word(
    delim: char,
    depth: usize,
    at_cmd_pos: &mut bool,
    after_for_kw: &mut bool,
    word_buf: &mut String,
    word_clean: &mut bool,
    awaiting_case_in: &mut Option<usize>,
    case_stack: &mut Vec<CaseFrame>,
    pat_at_start: &mut bool,
) {
    let mut set_pat_start = false;
    let mut set_for_kw = false;
    if *word_clean && !word_buf.is_empty() {
        let top_in_pat = case_stack
            .last()
            .is_some_and(|f| f.paren_depth == depth && f.in_pattern);
        let top_in_body = case_stack
            .last()
            .is_some_and(|f| f.paren_depth == depth && !f.in_pattern);
        if (top_in_pat && *pat_at_start && word_buf == "esac")
            || (top_in_body && *at_cmd_pos && word_buf == "esac")
        {
            case_stack.pop();
            *at_cmd_pos = false;
        } else if !top_in_pat && *awaiting_case_in == Some(depth) && word_buf == "in" {
            *awaiting_case_in = None;
            case_stack.push(CaseFrame {
                paren_depth: depth,
                in_pattern: true,
            });
            *pat_at_start = true;
            set_pat_start = true;
            *at_cmd_pos = false;
        } else if !top_in_pat && *at_cmd_pos {
            if word_buf == "case" {
                *awaiting_case_in = Some(depth);
                *at_cmd_pos = false;
            } else if word_buf == "for" {
                set_for_kw = true;
                *at_cmd_pos = false;
            } else if !matches!(
                word_buf.as_str(),
                "if" | "then" | "elif" | "else" | "do" | "while" | "until" | "!" | "{"
            ) {
                *at_cmd_pos = false;
            }
        } else if !top_in_pat {
            *at_cmd_pos = false;
        }
    } else if !word_buf.is_empty() {
        *at_cmd_pos = false;
    }
    if set_for_kw {
        *after_for_kw = true;
    } else if !word_buf.is_empty() || !*word_clean || !matches!(delim, ' ' | '\t' | '\n') {
        *after_for_kw = false;
    }
    if !set_pat_start && (!word_buf.is_empty() || !*word_clean) {
        *pat_at_start = false;
    }
    word_buf.clear();
    *word_clean = true;
}

fn find_matching_paren_budgeted(
    chars: &[char],
    start_after_open: usize,
    suffix_rparen: &[usize],
    suffix_rbrace: &[usize],
    budget: &mut ScanBudget,
) -> Result<Option<usize>, String> {
    if start_after_open >= chars.len() || suffix_rparen[start_after_open] == 0 {
        return Ok(None);
    }

    let mut i = start_after_open;
    let mut depth: usize = 1;
    let mut paren_stack: Vec<ParenFrame> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut at_word_start = true;
    let mut at_cmd_pos = true;
    let mut after_for_kw = false;
    let mut word_buf = String::new();
    let mut word_clean = true;
    let mut awaiting_case_in: Option<usize> = None;
    let mut case_stack: Vec<CaseFrame> = Vec::new();
    let mut pat_at_start = false;
    let mut pending_heredocs: Vec<(String, bool, bool)> = Vec::new();

    let finish_word = |delim: char,
                       depth: usize,
                       at_cmd_pos: &mut bool,
                       after_for_kw: &mut bool,
                       word_buf: &mut String,
                       word_clean: &mut bool,
                       awaiting_case_in: &mut Option<usize>,
                       case_stack: &mut Vec<CaseFrame>,
                       pat_at_start: &mut bool| {
        finish_shell_word(
            delim,
            depth,
            at_cmd_pos,
            after_for_kw,
            word_buf,
            word_clean,
            awaiting_case_in,
            case_stack,
            pat_at_start,
        );
    };

    while i < chars.len() {
        budget.step()?;
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(chars, i)
        {
            i += step;
            continue;
        }
        let c = chars[i];
        if escaped {
            escaped = false;
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            escaped = true;
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
            i += 1;
            continue;
        }
        let in_arith = matches!(
            paren_stack.last().map(|f| f.kind),
            Some(ParenKind::ArithOuter | ParenKind::ForArithOuter | ParenKind::ArithInner)
        );
        if !in_single && !in_double && !in_arith && at_word_start && c == '#' {
            finish_word(
                '#',
                depth,
                &mut at_cmd_pos,
                &mut after_for_kw,
                &mut word_buf,
                &mut word_clean,
                &mut awaiting_case_in,
                &mut case_stack,
                &mut pat_at_start,
            );
            while i < chars.len() && chars[i] != '\n' {
                budget.step()?;
                i += 1;
            }
            continue;
        }
        if !in_single && c == '$' {
            let next_i = skip_continuations(chars, i + 1);
            if !in_double && chars.get(next_i) == Some(&'\'') {
                word_clean = false;
                at_word_start = false;
                pat_at_start = false;
                after_for_kw = false;
                i = scan_ansi_c_end(chars, next_i + 1);
                continue;
            }
            if !in_double && chars.get(next_i) == Some(&'"') {
                in_double = true;
                word_clean = false;
                at_word_start = false;
                pat_at_start = false;
                after_for_kw = false;
                i = next_i + 1;
                continue;
            }
            if chars.get(next_i) == Some(&'{') {
                let Some(close) = find_matching_brace_budgeted(
                    chars,
                    next_i + 1,
                    suffix_rparen,
                    suffix_rbrace,
                    budget,
                )?
                else {
                    return Ok(None);
                };
                word_clean = false;
                at_word_start = false;
                pat_at_start = false;
                after_for_kw = false;
                i = close + 1;
                continue;
            }
            if chars.get(next_i) == Some(&'(') {
                let after = skip_continuations(chars, next_i + 1);
                if chars.get(after) == Some(&'(')
                    && looks_like_arith_double_paren(chars, next_i, false)
                {
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::ArithOuter,
                        outer_in_double: in_double,
                    });
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::ArithInner,
                        outer_in_double: false,
                    });
                    in_double = false;
                    depth += 2;
                    word_clean = false;
                    at_word_start = false;
                    pat_at_start = false;
                    after_for_kw = false;
                    i = after + 1;
                    continue;
                }
                paren_stack.push(ParenFrame {
                    kind: ParenKind::Subshell,
                    outer_in_double: in_double,
                });
                in_double = false;
                depth += 1;
                word_clean = false;
                at_word_start = false;
                pat_at_start = false;
                after_for_kw = false;
                i = next_i + 1;
                continue;
            }
        }
        if !in_single && c == '`' {
            let Some(end) = find_matching_backtick_budgeted(chars, i + 1, budget)? else {
                return Ok(None);
            };
            word_clean = false;
            at_word_start = false;
            pat_at_start = false;
            after_for_kw = false;
            i = end + 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            word_clean = false;
            at_word_start = false;
            pat_at_start = false;
            after_for_kw = false;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            word_clean = false;
            at_word_start = false;
            pat_at_start = false;
            after_for_kw = false;
            i += 1;
            continue;
        }

        // Physical newline ends command line and triggers any queued heredocs.
        if c == '\n' && !in_single && !in_double {
            if !in_arith {
                finish_word(
                    '\n',
                    depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                at_word_start = true;
                let in_case_pat = case_stack
                    .last()
                    .is_some_and(|f| f.paren_depth == depth && f.in_pattern);
                if !in_case_pat {
                    at_cmd_pos = true;
                }
                i += 1;
                if !pending_heredocs.is_empty() {
                    for (delim, strip_tabs, _quoted) in std::mem::take(&mut pending_heredocs) {
                        let (_body, next_pos) = consume_heredoc_body(chars, i, &delim, strip_tabs);
                        i = next_pos;
                    }
                }
                continue;
            }
            at_word_start = true;
            i += 1;
            continue;
        }

        if !in_single && !in_double {
            if c == '<' && !in_arith {
                let next_c = skip_continuations(chars, i + 1);
                if chars.get(next_c) == Some(&'<') {
                    let third = skip_continuations(chars, next_c + 1);
                    if chars.get(third) == Some(&'<') {
                        finish_word(
                            '<',
                            depth,
                            &mut at_cmd_pos,
                            &mut after_for_kw,
                            &mut word_buf,
                            &mut word_clean,
                            &mut awaiting_case_in,
                            &mut case_stack,
                            &mut pat_at_start,
                        );
                        at_word_start = true;
                        i = third + 1;
                        continue;
                    }
                    if let Some((delim, strip_tabs, quoted, next_i)) =
                        parse_heredoc_redirection(chars, i)
                    {
                        finish_word(
                            '<',
                            depth,
                            &mut at_cmd_pos,
                            &mut after_for_kw,
                            &mut word_buf,
                            &mut word_clean,
                            &mut awaiting_case_in,
                            &mut case_stack,
                            &mut pat_at_start,
                        );
                        pending_heredocs.push((delim, strip_tabs, quoted));
                        at_word_start = true;
                        i = next_i;
                        continue;
                    }
                }
            }

            if c == '(' {
                if awaiting_case_in == Some(depth) && word_clean && word_buf == "in" {
                    finish_word(
                        '(',
                        depth,
                        &mut at_cmd_pos,
                        &mut after_for_kw,
                        &mut word_buf,
                        &mut word_clean,
                        &mut awaiting_case_in,
                        &mut case_stack,
                        &mut pat_at_start,
                    );
                }
                let in_case_pat = case_stack
                    .last()
                    .is_some_and(|f| f.paren_depth == depth && f.in_pattern);
                if in_case_pat {
                    if pat_at_start && word_buf.is_empty() {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::CasePatLeading,
                            outer_in_double: false,
                        });
                        pat_at_start = false;
                    } else if word_buf
                        .chars()
                        .last()
                        .is_some_and(|ch| matches!(ch, '@' | '?' | '*' | '+' | '!'))
                    {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::Extglob,
                            outer_in_double: false,
                        });
                    } else {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::CasePatInner,
                            outer_in_double: false,
                        });
                    }
                    word_buf.clear();
                    word_clean = true;
                    after_for_kw = false;
                    depth += 1;
                    at_word_start = true;
                    i += 1;
                    continue;
                }
                if (at_cmd_pos || after_for_kw)
                    && word_buf.is_empty()
                    && looks_like_arith_double_paren(chars, i, after_for_kw)
                {
                    let second = skip_continuations(chars, i + 1);
                    paren_stack.push(ParenFrame {
                        kind: if after_for_kw {
                            ParenKind::ForArithOuter
                        } else {
                            ParenKind::ArithOuter
                        },
                        outer_in_double: false,
                    });
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::ArithInner,
                        outer_in_double: false,
                    });
                    depth += 2;
                    at_word_start = true;
                    at_cmd_pos = false;
                    after_for_kw = false;
                    i = second + 1;
                    continue;
                }
                if !at_cmd_pos
                    && word_buf
                        .chars()
                        .last()
                        .is_some_and(|ch| matches!(ch, '@' | '?' | '*' | '+' | '!'))
                {
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::Extglob,
                        outer_in_double: false,
                    });
                } else {
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::Group,
                        outer_in_double: false,
                    });
                    at_cmd_pos = true;
                }
                word_buf.clear();
                word_clean = true;
                after_for_kw = false;
                depth += 1;
                at_word_start = true;
                i += 1;
                continue;
            }

            if c == ')' {
                finish_word(
                    ')',
                    depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                let in_case_pat = case_stack
                    .last()
                    .is_some_and(|f| f.paren_depth == depth && f.in_pattern);
                if in_case_pat
                    && !matches!(
                        paren_stack.last().map(|f| f.kind),
                        Some(
                            ParenKind::Extglob
                                | ParenKind::CasePatInner
                                | ParenKind::CasePatLeading
                        )
                    )
                {
                    if let Some(frame) = case_stack.last_mut() {
                        frame.in_pattern = false;
                    }
                    pat_at_start = false;
                    at_cmd_pos = true;
                    at_word_start = true;
                    i += 1;
                    continue;
                }
                match paren_stack.pop() {
                    None => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(Some(i));
                        }
                    }
                    Some(frame) => {
                        depth -= 1;
                        match frame.kind {
                            ParenKind::CasePatLeading => {
                                if let Some(cframe) = case_stack.last_mut()
                                    && cframe.paren_depth == depth
                                {
                                    cframe.in_pattern = false;
                                }
                                pat_at_start = false;
                                at_cmd_pos = true;
                            }
                            ParenKind::Subshell | ParenKind::ArithOuter => {
                                in_double = frame.outer_in_double;
                            }
                            ParenKind::ForArithOuter => {
                                in_double = frame.outer_in_double;
                                at_cmd_pos = true;
                            }
                            _ => {}
                        }
                    }
                }
                at_word_start = true;
                i += 1;
                continue;
            }

            if c == ';' {
                finish_word(
                    ';',
                    depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                if in_arith {
                    at_word_start = true;
                    i += 1;
                    continue;
                }
                let next_c = skip_continuations(chars, i + 1);
                if chars.get(next_c) == Some(&';') {
                    let third = skip_continuations(chars, next_c + 1);
                    let end_sep = if chars.get(third) == Some(&'&') {
                        third + 1
                    } else {
                        next_c + 1
                    };
                    if let Some(frame) = case_stack.last_mut()
                        && frame.paren_depth == depth
                    {
                        frame.in_pattern = true;
                        pat_at_start = true;
                    }
                    at_cmd_pos = true;
                    at_word_start = true;
                    i = end_sep;
                    continue;
                }
                if chars.get(next_c) == Some(&'&') {
                    if let Some(frame) = case_stack.last_mut()
                        && frame.paren_depth == depth
                    {
                        frame.in_pattern = true;
                        pat_at_start = true;
                    }
                    at_cmd_pos = true;
                    at_word_start = true;
                    i = next_c + 1;
                    continue;
                }
                at_cmd_pos = true;
                at_word_start = true;
                i += 1;
                continue;
            }

            if is_shell_whitespace(c) || matches!(c, '|' | '&' | '<' | '>') {
                finish_word(
                    c,
                    depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                if matches!(c, '|' | '&') {
                    let in_case_pat = case_stack
                        .last()
                        .is_some_and(|f| f.paren_depth == depth && f.in_pattern);
                    if !in_case_pat {
                        at_cmd_pos = true;
                    } else if c == '|' {
                        pat_at_start = true;
                    }
                }
                at_word_start = true;
                i += 1;
                continue;
            }

            if at_word_start {
                at_word_start = false;
            }
            word_buf.push(c);
        } else {
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
        }
        i += 1;
    }
    Ok(None)
}

fn find_matching_backtick_budgeted(
    chars: &[char],
    start_after_open: usize,
    budget: &mut ScanBudget,
) -> Result<Option<usize>, String> {
    let mut i = start_after_open;
    let mut escaped = false;
    while i < chars.len() {
        budget.step()?;
        if !escaped && let Some(step) = is_continuation_at(chars, i) {
            i += step;
            continue;
        }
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
            return Ok(Some(i));
        }
        i += 1;
    }
    Ok(None)
}

fn unescape_backtick_inner(inner: &str, in_double: bool) -> String {
    let chars: Vec<char> = inner.chars().collect();
    let mut out = String::with_capacity(inner.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let nxt = chars[i + 1];
            if matches!(nxt, '`' | '$' | '\\') || (in_double && nxt == '"') {
                out.push(nxt);
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Copy `chars[start..=end]` normalizing `\<newline>` outside `'...'` and `$'...'`.
fn slice_normalized_subshell(chars: &[char], start: usize, end: usize) -> String {
    let mut out = String::with_capacity(end.saturating_sub(start) + 1);
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    while i <= end && i < chars.len() {
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(chars, i)
        {
            i += step;
            continue;
        }
        let c = chars[i];
        if escaped {
            out.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            out.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if !in_single && !in_double && c == '$' {
            let next_i = skip_continuations(chars, i + 1);
            if chars.get(next_i) == Some(&'\'') {
                let ansi_end = scan_ansi_c_end(chars, next_i + 1).min(end + 1);
                out.push('$');
                out.push('\'');
                for &ac in &chars[next_i + 1..ansi_end] {
                    out.push(ac);
                }
                i = ansi_end;
                continue;
            }
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Extract `$(...)` and `` `...` `` command substitutions inside an unquoted heredoc body
/// (where `'` and `"` are literal, not shell quote delimiters).
fn extract_unquoted_heredoc_substitutions(
    body: &str,
    depth: u8,
    out: &mut Vec<ParsedPipeline>,
) -> Result<(), String> {
    if depth > MAX_LEX_DEPTH {
        return Err(
            "Shell nesting depth limit exceeded inside heredoc; failing closed.".to_string(),
        );
    }
    if !body.contains("$(") && !body.contains('`') {
        return Ok(());
    }
    let chars: Vec<char> = body.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let suffix_rbrace = build_suffix_char_counts(&chars, '}');
    let mut budget = ScanBudget::for_len(chars.len());
    let mut i = 0;
    while i < chars.len() {
        budget.step()?;
        if let Some(step) = is_continuation_at(&chars, i) {
            i += step;
            continue;
        }
        if chars[i] == '\\' {
            i = (i + 2).min(chars.len());
            continue;
        }
        if chars[i] == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if chars.get(next_i) == Some(&'(') {
                let after = skip_continuations(&chars, next_i + 1);
                if chars.get(after) == Some(&'(')
                    && looks_like_arith_double_paren(&chars, next_i, false)
                {
                    if let Some(end) = find_matching_paren_budgeted(
                        &chars,
                        next_i + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )? {
                        let inner: String = chars[after + 1..end].iter().collect();
                        extract_unquoted_heredoc_substitutions(&inner, depth + 1, out)?;
                        i = end + 1;
                        continue;
                    }
                } else if let Some(end) = find_matching_paren_budgeted(
                    &chars,
                    next_i + 1,
                    &suffix_rparen,
                    &suffix_rbrace,
                    &mut budget,
                )? {
                    let inner =
                        slice_normalized_subshell(&chars, next_i + 1, end.saturating_sub(1));
                    parse_shell_pipelines_depth(&inner, depth + 1, out)?;
                    i = end + 1;
                    continue;
                }
            }
        }
        if chars[i] == '`'
            && let Some(end) = find_matching_backtick_budgeted(&chars, i + 1, &mut budget)?
        {
            let inner: String = chars[i + 1..end].iter().collect();
            let unescaped = unescape_backtick_inner(&inner, false);
            parse_shell_pipelines_depth(&unescaped, depth + 1, out)?;
            i = end + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Split shell command text into pipelines (separated by `;`, `\n`, `&&`, `||`, `&`),
/// where each pipeline contains segments joined by `|` / `|&`, plus extracted subshell pipelines.
pub fn split_shell_pipelines(cmd: &str) -> Vec<Vec<String>> {
    split_shell_pipelines_checked(cmd).unwrap_or_default()
}

pub fn split_shell_pipelines_checked(cmd: &str) -> Result<Vec<Vec<String>>, String> {
    let parsed = parse_shell_pipelines_with_heredocs_checked(cmd)?;
    Ok(parsed.into_iter().map(|p| p.segments).collect())
}

pub fn parse_shell_pipelines_with_heredocs_checked(
    cmd: &str,
) -> Result<Vec<ParsedPipeline>, String> {
    let mut pipelines = Vec::new();
    parse_shell_pipelines_depth(cmd, 0, &mut pipelines)?;
    Ok(pipelines)
}

pub fn split_shell_segments(cmd: &str) -> Vec<String> {
    split_shell_segments_checked(cmd).unwrap_or_default()
}

pub(crate) fn split_shell_segments_checked(cmd: &str) -> Result<Vec<String>, String> {
    Ok(split_shell_pipelines_checked(cmd)?
        .into_iter()
        .flatten()
        .collect())
}

fn flush_pipeline_segment(
    cur: &mut String,
    cur_pipeline: &mut Vec<String>,
    cur_heredocs: &mut Vec<ParsedHeredoc>,
    pipelines: &mut Vec<ParsedPipeline>,
    end_pipeline: bool,
) -> Option<usize> {
    if !cur.trim().is_empty() {
        cur_pipeline.push(cur.trim().to_string());
    }
    cur.clear();
    if end_pipeline && !cur_pipeline.is_empty() {
        let segs = std::mem::take(cur_pipeline);
        let header = segs.join(" | ");
        let mut hds = std::mem::take(cur_heredocs);
        for hd in &mut hds {
            if hd.header.is_empty() {
                hd.header = header.clone();
            }
        }
        pipelines.push(ParsedPipeline {
            segments: segs,
            heredocs: hds,
        });
        return Some(pipelines.len() - 1);
    }
    None
}

fn parse_shell_pipelines_depth(
    cmd: &str,
    depth: u8,
    pipelines: &mut Vec<ParsedPipeline>,
) -> Result<(), String> {
    if depth > MAX_LEX_DEPTH {
        return Err("Nested shell command depth limit exceeded; failing closed.".to_string());
    }
    let chars: Vec<char> = cmd.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let suffix_rbrace = build_suffix_char_counts(&chars, '}');
    let mut budget = ScanBudget::for_len(chars.len());

    let mut cur = String::new();
    let mut cur_pipeline: Vec<String> = Vec::new();
    let mut cur_heredocs: Vec<ParsedHeredoc> = Vec::new();
    let mut pending_heredocs: Vec<HeredocSpec> = Vec::new();
    let mut trailing_pipe = false;

    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut at_word_start = true;
    let mut at_cmd_pos = true;
    let mut after_for_kw = false;
    let mut word_buf = String::new();
    let mut word_clean = true;
    let mut awaiting_case_in: Option<usize> = None;
    let mut case_stack: Vec<CaseFrame> = Vec::new();
    let mut pat_at_start = false;
    let mut paren_stack: Vec<ParenFrame> = Vec::new();
    let mut paren_depth = 0usize;
    let mut brace_stack: Vec<bool> = Vec::new();

    let finish_word = |delim: char,
                       paren_depth: usize,
                       at_cmd_pos: &mut bool,
                       after_for_kw: &mut bool,
                       word_buf: &mut String,
                       word_clean: &mut bool,
                       awaiting_case_in: &mut Option<usize>,
                       case_stack: &mut Vec<CaseFrame>,
                       pat_at_start: &mut bool| {
        finish_shell_word(
            delim,
            paren_depth,
            at_cmd_pos,
            after_for_kw,
            word_buf,
            word_clean,
            awaiting_case_in,
            case_stack,
            pat_at_start,
        );
    };

    while i < chars.len() {
        budget.step()?;
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(&chars, i)
        {
            i += step;
            continue;
        }
        let c = chars[i];
        if escaped {
            cur.push(c);
            escaped = false;
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            cur.push(c);
            escaped = true;
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
            i += 1;
            continue;
        }
        let in_arith = matches!(
            paren_stack.last().map(|f| f.kind),
            Some(ParenKind::ArithOuter | ParenKind::ForArithOuter | ParenKind::ArithInner)
        );
        if !in_single
            && !in_double
            && brace_stack.is_empty()
            && !in_arith
            && at_word_start
            && c == '#'
        {
            finish_word(
                '#',
                paren_depth,
                &mut at_cmd_pos,
                &mut after_for_kw,
                &mut word_buf,
                &mut word_clean,
                &mut awaiting_case_in,
                &mut case_stack,
                &mut pat_at_start,
            );
            while i < chars.len() && chars[i] != '\n' {
                budget.step()?;
                i += 1;
            }
            continue;
        }
        // ANSI-C $'...' and $"..." outside `"..."`, plus `${...}` both unquoted and inside `"..."`.
        if !in_single && c == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if !in_double && chars.get(next_i) == Some(&'\'') {
                cur.push('$');
                cur.push('\'');
                let end_ansi = scan_ansi_c_end(&chars, next_i + 1);
                for &ac in &chars[next_i + 1..end_ansi] {
                    cur.push(ac);
                }
                i = end_ansi;
                at_word_start = false;
                word_clean = false;
                pat_at_start = false;
                after_for_kw = false;
                trailing_pipe = false;
                continue;
            }
            if !in_double && chars.get(next_i) == Some(&'"') {
                in_double = true;
                cur.push('$');
                cur.push('"');
                i = next_i + 1;
                at_word_start = false;
                word_clean = false;
                pat_at_start = false;
                after_for_kw = false;
                trailing_pipe = false;
                continue;
            }
            if chars.get(next_i) == Some(&'{') {
                if brace_stack.is_empty()
                    && find_matching_brace_budgeted(
                        &chars,
                        next_i + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )?
                    .is_none()
                {
                    return Err(
                        "Unclosed parameter expansion in shell command; failing closed."
                            .to_string(),
                    );
                }
                brace_stack.push(in_double);
                in_double = false;
                cur.push('$');
                cur.push('{');
                i = next_i + 1;
                at_word_start = false;
                word_clean = false;
                pat_at_start = false;
                after_for_kw = false;
                trailing_pipe = false;
                continue;
            }
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            at_word_start = false;
            word_clean = false;
            pat_at_start = false;
            after_for_kw = false;
            trailing_pipe = false;
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            at_word_start = false;
            word_clean = false;
            pat_at_start = false;
            after_for_kw = false;
            trailing_pipe = false;
            i += 1;
            continue;
        }

        // Close `${...}` (only `${` pushes `brace_stack`; bare `{` is literal inside `${...}`).
        if !in_single && !in_double && !brace_stack.is_empty() && c == '}' {
            in_double = brace_stack.pop().unwrap_or(false);
            cur.push('}');
            at_word_start = false;
            word_clean = false;
            pat_at_start = false;
            after_for_kw = false;
            trailing_pipe = false;
            i += 1;
            continue;
        }

        // Parse $(...) and `...` both unquoted AND inside double quotes, keeping outer command intact.
        if !in_single {
            if c == '$' {
                let next_i = skip_continuations(&chars, i + 1);
                if chars.get(next_i) == Some(&'(') {
                    let after = skip_continuations(&chars, next_i + 1);
                    if chars.get(after) == Some(&'(')
                        && looks_like_arith_double_paren(&chars, next_i, false)
                    {
                        if let Some(end) = find_matching_paren_budgeted(
                            &chars,
                            next_i + 1,
                            &suffix_rparen,
                            &suffix_rbrace,
                            &mut budget,
                        )? {
                            let norm = slice_normalized_subshell(&chars, next_i + 1, end);
                            cur.push('$');
                            cur.push_str(&norm);
                            let inner: String =
                                chars[after + 1..end.saturating_sub(1)].iter().collect();
                            extract_unquoted_heredoc_substitutions(&inner, depth + 1, pipelines)?;
                            i = end + 1;
                            at_word_start = false;
                            word_clean = false;
                            pat_at_start = false;
                            after_for_kw = false;
                            trailing_pipe = false;
                            continue;
                        }
                        return Err(
                            "Unclosed arithmetic expansion in shell command; failing closed."
                                .to_string(),
                        );
                    }
                    if let Some(end) = find_matching_paren_budgeted(
                        &chars,
                        next_i + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )? {
                        let inner =
                            slice_normalized_subshell(&chars, next_i + 1, end.saturating_sub(1));
                        cur.push_str("$(");
                        cur.push_str(&inner);
                        cur.push(')');
                        parse_shell_pipelines_depth(&inner, depth + 1, pipelines)?;
                        i = end + 1;
                        at_word_start = false;
                        word_clean = false;
                        pat_at_start = false;
                        after_for_kw = false;
                        trailing_pipe = false;
                        continue;
                    }
                    return Err(
                        "Unclosed command substitution in shell command; failing closed."
                            .to_string(),
                    );
                }
            }
            if c == '`' {
                if let Some(end) = find_matching_backtick_budgeted(&chars, i + 1, &mut budget)? {
                    let inner: String = chars[i + 1..end].iter().collect();
                    let unescaped = unescape_backtick_inner(&inner, in_double);
                    for ch in &chars[i..=end] {
                        cur.push(*ch);
                    }
                    parse_shell_pipelines_depth(&unescaped, depth + 1, pipelines)?;
                    i = end + 1;
                    at_word_start = false;
                    word_clean = false;
                    pat_at_start = false;
                    after_for_kw = false;
                    trailing_pipe = false;
                    continue;
                }
                return Err(
                    "Unclosed backtick substitution in shell command; failing closed.".to_string(),
                );
            }
        }

        if !in_single && !in_double {
            // Physical newline ends the command line and triggers any queued heredocs.
            if c == '\n' && brace_stack.is_empty() && !in_arith {
                finish_word(
                    '\n',
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                let in_case_pat = case_stack
                    .last()
                    .is_some_and(|f| f.paren_depth == paren_depth && f.in_pattern);
                let closed_idx = if trailing_pipe {
                    // Pipeline continues after `|\n`; flush current segment only.
                    flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        false,
                    );
                    None
                } else {
                    let idx = flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        true,
                    );
                    if !in_case_pat {
                        at_cmd_pos = true;
                    }
                    idx
                };
                at_word_start = true;
                i += 1;

                if !pending_heredocs.is_empty() {
                    for spec in std::mem::take(&mut pending_heredocs) {
                        let (body, next_pos) =
                            consume_heredoc_body(&chars, i, &spec.delim, spec.strip_tabs);
                        i = next_pos;
                        if !spec.quoted {
                            extract_unquoted_heredoc_substitutions(&body, depth + 1, pipelines)?;
                        }
                        let target_idx = if spec.pipeline_idx != usize::MAX {
                            Some(spec.pipeline_idx)
                        } else {
                            closed_idx
                        };
                        if let Some(idx) = target_idx
                            && let Some(target_pl) = pipelines.get_mut(idx)
                        {
                            let header = target_pl.segments.join(" | ");
                            target_pl.heredocs.push(ParsedHeredoc {
                                header,
                                body,
                                quoted: spec.quoted,
                            });
                        } else {
                            cur_heredocs.push(ParsedHeredoc {
                                header: String::new(),
                                body,
                                quoted: spec.quoted,
                            });
                        }
                    }
                }
                continue;
            }

            let in_extglob = matches!(paren_stack.last().map(|f| f.kind), Some(ParenKind::Extglob));
            let in_case_pat = case_stack
                .last()
                .is_some_and(|f| f.paren_depth == paren_depth && f.in_pattern);

            if (c == '<' || c == '>') && !in_arith && brace_stack.is_empty() {
                let next_c = skip_continuations(&chars, i + 1);
                if chars.get(next_c) == Some(&'(') {
                    if let Some(end) = find_matching_paren_budgeted(
                        &chars,
                        next_c + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )? {
                        let inner =
                            slice_normalized_subshell(&chars, next_c + 1, end.saturating_sub(1));
                        cur.push(c);
                        cur.push('(');
                        cur.push_str(&inner);
                        cur.push(')');
                        parse_shell_pipelines_depth(&inner, depth + 1, pipelines)?;
                        i = end + 1;
                        at_word_start = false;
                        word_clean = false;
                        pat_at_start = false;
                        after_for_kw = false;
                        trailing_pipe = false;
                        continue;
                    }
                    return Err(
                        "Unclosed process substitution in shell command; failing closed."
                            .to_string(),
                    );
                }
                if c == '<' && chars.get(next_c) == Some(&'<') {
                    let third = skip_continuations(&chars, next_c + 1);
                    if chars.get(third) == Some(&'<') {
                        finish_word(
                            '<',
                            paren_depth,
                            &mut at_cmd_pos,
                            &mut after_for_kw,
                            &mut word_buf,
                            &mut word_clean,
                            &mut awaiting_case_in,
                            &mut case_stack,
                            &mut pat_at_start,
                        );
                        cur.push_str("<<<");
                        i = third + 1;
                        at_word_start = true;
                        trailing_pipe = false;
                        continue;
                    }
                    if let Some((delim, strip_tabs, quoted, next_i)) =
                        parse_heredoc_redirection(&chars, i)
                    {
                        finish_word(
                            '<',
                            paren_depth,
                            &mut at_cmd_pos,
                            &mut after_for_kw,
                            &mut word_buf,
                            &mut word_clean,
                            &mut awaiting_case_in,
                            &mut case_stack,
                            &mut pat_at_start,
                        );
                        // Preserve normalized redirection text in `cur`.
                        cur.push_str(&slice_normalized_subshell(&chars, i, next_i - 1));
                        pending_heredocs.push(HeredocSpec {
                            delim,
                            strip_tabs,
                            quoted,
                            pipeline_idx: usize::MAX,
                        });
                        i = next_i;
                        at_word_start = true;
                        trailing_pipe = false;
                        continue;
                    }
                }
            }

            if c == '(' && brace_stack.is_empty() {
                if awaiting_case_in == Some(paren_depth) && word_clean && word_buf == "in" {
                    finish_word(
                        '(',
                        paren_depth,
                        &mut at_cmd_pos,
                        &mut after_for_kw,
                        &mut word_buf,
                        &mut word_clean,
                        &mut awaiting_case_in,
                        &mut case_stack,
                        &mut pat_at_start,
                    );
                }
                let in_case_pat = case_stack
                    .last()
                    .is_some_and(|f| f.paren_depth == paren_depth && f.in_pattern);
                if in_case_pat {
                    if pat_at_start && word_buf.is_empty() {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::CasePatLeading,
                            outer_in_double: false,
                        });
                        pat_at_start = false;
                    } else if word_buf
                        .chars()
                        .last()
                        .is_some_and(|ch| matches!(ch, '@' | '?' | '*' | '+' | '!'))
                    {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::Extglob,
                            outer_in_double: false,
                        });
                    } else {
                        paren_stack.push(ParenFrame {
                            kind: ParenKind::CasePatInner,
                            outer_in_double: false,
                        });
                    }
                    word_buf.clear();
                    word_clean = true;
                    after_for_kw = false;
                    paren_depth += 1;
                    cur.push('(');
                    at_word_start = true;
                    trailing_pipe = false;
                    i += 1;
                    continue;
                }
                if (at_cmd_pos || after_for_kw)
                    && word_buf.is_empty()
                    && looks_like_arith_double_paren(&chars, i, after_for_kw)
                {
                    let second = skip_continuations(&chars, i + 1);
                    paren_stack.push(ParenFrame {
                        kind: if after_for_kw {
                            ParenKind::ForArithOuter
                        } else {
                            ParenKind::ArithOuter
                        },
                        outer_in_double: false,
                    });
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::ArithInner,
                        outer_in_double: false,
                    });
                    paren_depth += 2;
                    cur.push_str("((");
                    at_word_start = true;
                    at_cmd_pos = false;
                    after_for_kw = false;
                    trailing_pipe = false;
                    i = second + 1;
                    continue;
                }
                if !at_cmd_pos
                    && word_buf
                        .chars()
                        .last()
                        .is_some_and(|ch| matches!(ch, '@' | '?' | '*' | '+' | '!'))
                {
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::Extglob,
                        outer_in_double: false,
                    });
                } else {
                    paren_stack.push(ParenFrame {
                        kind: ParenKind::Group,
                        outer_in_double: false,
                    });
                    at_cmd_pos = true;
                }
                word_buf.clear();
                word_clean = true;
                after_for_kw = false;
                paren_depth += 1;
                cur.push('(');
                at_word_start = true;
                trailing_pipe = false;
                i += 1;
                continue;
            }

            if c == ')' && brace_stack.is_empty() {
                finish_word(
                    ')',
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                if in_case_pat
                    && !matches!(
                        paren_stack.last().map(|f| f.kind),
                        Some(
                            ParenKind::Extglob
                                | ParenKind::CasePatInner
                                | ParenKind::CasePatLeading
                        )
                    )
                {
                    cur.push(')');
                    if let Some(frame) = case_stack.last_mut() {
                        frame.in_pattern = false;
                    }
                    pat_at_start = false;
                    flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        true,
                    );
                    at_cmd_pos = true;
                    at_word_start = true;
                    trailing_pipe = false;
                    i += 1;
                    continue;
                }
                cur.push(')');
                if let Some(frame) = paren_stack.pop() {
                    paren_depth = paren_depth.saturating_sub(1);
                    match frame.kind {
                        ParenKind::CasePatLeading => {
                            if let Some(cframe) = case_stack.last_mut()
                                && cframe.paren_depth == paren_depth
                            {
                                cframe.in_pattern = false;
                            }
                            pat_at_start = false;
                            flush_pipeline_segment(
                                &mut cur,
                                &mut cur_pipeline,
                                &mut cur_heredocs,
                                pipelines,
                                true,
                            );
                            at_cmd_pos = true;
                        }
                        ParenKind::ForArithOuter => {
                            at_cmd_pos = true;
                        }
                        _ => {}
                    }
                }
                at_word_start = true;
                trailing_pipe = false;
                i += 1;
                continue;
            }

            if c == '|' && !in_arith && !in_extglob && !in_case_pat && brace_stack.is_empty() {
                finish_word(
                    '|',
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                let next_c = skip_continuations(&chars, i + 1);
                if chars.get(next_c) == Some(&'|') {
                    let closed_idx = flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        true,
                    );
                    if let Some(idx) = closed_idx {
                        for spec in &mut pending_heredocs {
                            if spec.pipeline_idx == usize::MAX {
                                spec.pipeline_idx = idx;
                            }
                        }
                    }
                    trailing_pipe = false;
                    i = next_c + 1;
                } else if chars.get(next_c) == Some(&'&') {
                    flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        false,
                    );
                    trailing_pipe = true;
                    i = next_c + 1;
                } else {
                    flush_pipeline_segment(
                        &mut cur,
                        &mut cur_pipeline,
                        &mut cur_heredocs,
                        pipelines,
                        false,
                    );
                    trailing_pipe = true;
                    i += 1;
                }
                at_word_start = true;
                at_cmd_pos = true;
                continue;
            }

            if (c == ';' || c == '&') && !in_arith && brace_stack.is_empty() {
                if c == '&' {
                    let next_c = skip_continuations(&chars, i + 1);
                    let prev_redir = cur
                        .chars()
                        .next_back()
                        .is_some_and(|p| matches!(p, '>' | '<'));
                    if chars.get(next_c) == Some(&'>') || prev_redir {
                        finish_word(
                            '&',
                            paren_depth,
                            &mut at_cmd_pos,
                            &mut after_for_kw,
                            &mut word_buf,
                            &mut word_clean,
                            &mut awaiting_case_in,
                            &mut case_stack,
                            &mut pat_at_start,
                        );
                        cur.push('&');
                        at_word_start = false;
                        trailing_pipe = false;
                        i += 1;
                        continue;
                    }
                }
                finish_word(
                    c,
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                let closed_idx = flush_pipeline_segment(
                    &mut cur,
                    &mut cur_pipeline,
                    &mut cur_heredocs,
                    pipelines,
                    true,
                );
                if let Some(idx) = closed_idx {
                    for spec in &mut pending_heredocs {
                        if spec.pipeline_idx == usize::MAX {
                            spec.pipeline_idx = idx;
                        }
                    }
                }
                trailing_pipe = false;
                if c == ';' {
                    let next_c = skip_continuations(&chars, i + 1);
                    if chars.get(next_c) == Some(&';') {
                        let third = skip_continuations(&chars, next_c + 1);
                        let end_sep = if chars.get(third) == Some(&'&') {
                            third + 1
                        } else {
                            next_c + 1
                        };
                        if let Some(frame) = case_stack.last_mut()
                            && frame.paren_depth == paren_depth
                        {
                            frame.in_pattern = true;
                            pat_at_start = true;
                        }
                        i = end_sep;
                    } else if chars.get(next_c) == Some(&'&') {
                        if let Some(frame) = case_stack.last_mut()
                            && frame.paren_depth == paren_depth
                        {
                            frame.in_pattern = true;
                            pat_at_start = true;
                        }
                        i = next_c + 1;
                    } else {
                        i += 1;
                    }
                } else {
                    let next_c = skip_continuations(&chars, i + 1);
                    if chars.get(next_c) == Some(&'&') {
                        i = next_c + 1;
                    } else {
                        i += 1;
                    }
                }
                at_word_start = true;
                at_cmd_pos = true;
                continue;
            }

            if is_shell_whitespace(c) || matches!(c, '<' | '>') {
                finish_word(
                    c,
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                if c == '|' && in_case_pat {
                    pat_at_start = true;
                }
                at_word_start = true;
            } else if c == '|' && in_case_pat {
                finish_word(
                    c,
                    paren_depth,
                    &mut at_cmd_pos,
                    &mut after_for_kw,
                    &mut word_buf,
                    &mut word_clean,
                    &mut awaiting_case_in,
                    &mut case_stack,
                    &mut pat_at_start,
                );
                pat_at_start = true;
                at_word_start = true;
            } else {
                at_word_start = false;
                word_buf.push(c);
            }
            if !is_shell_whitespace(c) {
                trailing_pipe = false;
            }
        } else {
            at_word_start = false;
            word_clean = false;
            after_for_kw = false;
            trailing_pipe = false;
        }
        cur.push(c);
        i += 1;
    }

    let closed_idx = flush_pipeline_segment(
        &mut cur,
        &mut cur_pipeline,
        &mut cur_heredocs,
        pipelines,
        true,
    );
    if let Some(idx) = closed_idx {
        for spec in &mut pending_heredocs {
            if spec.pipeline_idx == usize::MAX {
                spec.pipeline_idx = idx;
            }
        }
    }
    Ok(())
}

/// PowerShell-aware pipeline splitter (`;` / `\n` / `&&` / `||` pipelines, `|` segments),
/// treating `` ` `` as escape, `\` as literal, and `<# ... #>` / `# ...` as comments.
pub fn split_powershell_pipelines_checked(cmd: &str) -> Result<Vec<Vec<String>>, String> {
    let mut pipelines = Vec::new();
    split_powershell_pipelines_depth(cmd, 0, &mut pipelines)?;
    Ok(pipelines)
}

fn find_ps_matching_paren_budgeted(
    chars: &[char],
    start_after_open: usize,
    suffix_rparen: &[usize],
    budget: &mut ScanBudget,
) -> Result<Option<usize>, String> {
    if start_after_open >= chars.len() || suffix_rparen[start_after_open] == 0 {
        return Ok(None);
    }
    let mut i = start_after_open;
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_start = true;
    while i < chars.len() {
        budget.step()?;
        let c = chars[i];
        if in_single {
            if c == '\'' {
                if chars.get(i + 1) == Some(&'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '`' {
                i = (i + 2).min(chars.len());
                continue;
            }
            if c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '`' {
            i = (i + 2).min(chars.len());
            at_word_start = false;
            continue;
        }
        if at_word_start && c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                budget.step()?;
                i += 1;
            }
            continue;
        }
        if c == '<' && chars.get(i + 1) == Some(&'#') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '#' && chars[i + 1] == '>') {
                budget.step()?;
                i += 1;
            }
            i = (i + 2).min(chars.len());
            at_word_start = true;
            continue;
        }
        if c == '\'' {
            in_single = true;
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '(' {
            depth += 1;
            at_word_start = true;
            i += 1;
            continue;
        }
        if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Ok(Some(i));
            }
            at_word_start = false;
            i += 1;
            continue;
        }
        at_word_start = is_shell_whitespace(c) || matches!(c, '{' | '<' | '>' | ';');
        i += 1;
    }
    Ok(None)
}

fn split_powershell_pipelines_depth(
    cmd: &str,
    depth: u8,
    pipelines: &mut Vec<Vec<String>>,
) -> Result<(), String> {
    if depth > MAX_LEX_DEPTH {
        return Err("Nested PowerShell command depth limit exceeded; failing closed.".to_string());
    }
    let chars: Vec<char> = cmd.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let mut budget = ScanBudget::for_len(chars.len());
    let mut cur = String::new();
    let mut cur_pipeline: Vec<String> = Vec::new();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_start = true;

    let flush = |cur: &mut String,
                 cur_pipeline: &mut Vec<String>,
                 pipelines: &mut Vec<Vec<String>>,
                 end_pl: bool| {
        if !cur.trim().is_empty() {
            cur_pipeline.push(cur.trim().to_string());
        }
        cur.clear();
        if end_pl && !cur_pipeline.is_empty() {
            pipelines.push(std::mem::take(cur_pipeline));
        }
    };

    while i < chars.len() {
        budget.step()?;
        let c = chars[i];
        if in_single {
            cur.push(c);
            if c == '\'' {
                if chars.get(i + 1) == Some(&'\'') {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '`' && i + 1 < chars.len() {
                cur.push(c);
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '$' && chars.get(i + 1) == Some(&'(') {
                let Some(end) =
                    find_ps_matching_paren_budgeted(&chars, i + 2, &suffix_rparen, &mut budget)?
                else {
                    return Err("Unclosed PowerShell subexpression; failing closed.".to_string());
                };
                let inner: String = chars[i + 2..end].iter().collect();
                for ch in &chars[i..=end] {
                    cur.push(*ch);
                }
                split_powershell_pipelines_depth(&inner, depth + 1, pipelines)?;
                i = end + 1;
                continue;
            }
            cur.push(c);
            if c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }

        if c == '`' && i + 1 < chars.len() {
            cur.push(c);
            cur.push(chars[i + 1]);
            at_word_start = false;
            i += 2;
            continue;
        }
        if at_word_start && c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                budget.step()?;
                i += 1;
            }
            continue;
        }
        if c == '<' && chars.get(i + 1) == Some(&'#') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '#' && chars[i + 1] == '>') {
                budget.step()?;
                i += 1;
            }
            i = (i + 2).min(chars.len());
            at_word_start = true;
            continue;
        }
        if c == '\'' {
            in_single = true;
            cur.push(c);
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            cur.push(c);
            at_word_start = false;
            i += 1;
            continue;
        }
        if c == '$' && chars.get(i + 1) == Some(&'(') {
            let Some(end) =
                find_ps_matching_paren_budgeted(&chars, i + 2, &suffix_rparen, &mut budget)?
            else {
                return Err("Unclosed PowerShell subexpression; failing closed.".to_string());
            };
            let inner: String = chars[i + 2..end].iter().collect();
            for ch in &chars[i..=end] {
                cur.push(*ch);
            }
            split_powershell_pipelines_depth(&inner, depth + 1, pipelines)?;
            i = end + 1;
            at_word_start = false;
            continue;
        }
        if c == '|' {
            if chars.get(i + 1) == Some(&'|') {
                flush(&mut cur, &mut cur_pipeline, pipelines, true);
                i += 2;
            } else {
                flush(&mut cur, &mut cur_pipeline, pipelines, false);
                i += 1;
            }
            at_word_start = true;
            continue;
        }
        if c == ';' || c == '\n' || (c == '&' && chars.get(i + 1) == Some(&'&')) {
            flush(&mut cur, &mut cur_pipeline, pipelines, true);
            i += if c == '&' { 2 } else { 1 };
            at_word_start = true;
            continue;
        }
        at_word_start = is_shell_whitespace(c) || matches!(c, '(' | '{' | '<' | '>');
        cur.push(c);
        i += 1;
    }
    flush(&mut cur, &mut cur_pipeline, pipelines, true);
    Ok(())
}

pub fn tokenize_powershell_words(segment: &str) -> Vec<String> {
    let chars: Vec<char> = segment.chars().collect();
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut had_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            if c == '\'' {
                if chars.get(i + 1) == Some(&'\'') {
                    cur.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
            } else {
                cur.push(c);
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '`' && i + 1 < chars.len() {
                cur.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                if chars.get(i + 1) == Some(&'"') {
                    cur.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
            } else {
                cur.push(c);
            }
            i += 1;
            continue;
        }
        if c == '`' && i + 1 < chars.len() {
            cur.push(chars[i + 1]);
            had_token = true;
            i += 2;
            continue;
        }
        if c == '\'' {
            in_single = true;
            had_token = true;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            had_token = true;
            i += 1;
            continue;
        }
        if is_shell_whitespace(c) {
            if had_token || !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
                had_token = false;
            }
            i += 1;
            continue;
        }
        cur.push(c);
        had_token = true;
        i += 1;
    }
    if had_token || !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

#[inline]
fn is_fd_prefix_chars(cur: &[(char, bool)]) -> bool {
    matches!(cur, [('0' | '1' | '2' | '&', _)])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellToken {
    pub text: String,
    pub had_quotes: bool,
    pub brace_variants: Vec<String>,
    pub brace_truncated: bool,
}

fn expand_brace_sequence(inner: &[(char, bool)]) -> Option<(Vec<String>, bool)> {
    // Only expand completely unquoted `{start..end}` / `{start..end..step}` sequences with no spaces or nested braces.
    if inner
        .iter()
        .any(|&(c, uq)| !uq || is_shell_whitespace(c) || c == '{' || c == '}' || c == ',')
    {
        return None;
    }
    let raw: String = inner.iter().map(|(c, _)| *c).collect();
    let parts: Vec<&str> = raw.split("..").collect();
    if !(parts.len() == 2 || parts.len() == 3) || parts.iter().any(|p| p.is_empty()) {
        return None;
    }

    let step_override: Option<u64> = if let Some(s) = parts.get(2) {
        let parsed: i64 = s.parse().ok()?;
        if parsed == 0 {
            return None;
        }
        Some(parsed.unsigned_abs())
    } else {
        None
    };

    // Integer sequence `{1..10}` / `{01..05}`
    if let (Ok(a), Ok(b)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>()) {
        let a_digits = parts[0].strip_prefix('-').unwrap_or(parts[0]);
        let b_digits = parts[1].strip_prefix('-').unwrap_or(parts[1]);
        let zero_pad = (a_digits.len() > 1 && a_digits.starts_with('0'))
            || (b_digits.len() > 1 && b_digits.starts_with('0'));
        let pad_width = if zero_pad {
            parts[0].len().max(parts[1].len())
        } else {
            0
        };
        let step = step_override.unwrap_or(1);
        let ascending = a <= b;
        let mut out = Vec::new();
        let mut cur = a;
        loop {
            if out.len() >= MAX_BRACE_VARIANTS {
                return Some((out, true));
            }
            if zero_pad && cur >= 0 {
                out.push(format!("{cur:0pad_width$}"));
            } else {
                out.push(cur.to_string());
            }
            if cur == b {
                break;
            }
            let next = if ascending {
                match cur.checked_add_unsigned(step) {
                    Some(n) if n <= b => n,
                    _ => break,
                }
            } else {
                match cur.checked_sub_unsigned(step) {
                    Some(n) if n >= b => n,
                    _ => break,
                }
            };
            cur = next;
        }
        return Some((out, false));
    }

    // ASCII letter sequence `{a..z}` / `{Z..A}`
    let a_bytes = parts[0].as_bytes();
    let b_bytes = parts[1].as_bytes();
    if a_bytes.len() == 1 && b_bytes.len() == 1 {
        let ac = a_bytes[0];
        let bc = b_bytes[0];
        let same_case = (ac.is_ascii_lowercase() && bc.is_ascii_lowercase())
            || (ac.is_ascii_uppercase() && bc.is_ascii_uppercase());
        if same_case {
            let step = step_override.unwrap_or(1).min(256) as i32;
            let dir = if ac <= bc { 1i32 } else { -1i32 };
            let mut out = Vec::new();
            let mut cur = ac as i32;
            let target = bc as i32;
            loop {
                if out.len() >= MAX_BRACE_VARIANTS {
                    return Some((out, true));
                }
                out.push((cur as u8 as char).to_string());
                if cur == target {
                    break;
                }
                cur += dir * step;
                if (dir > 0 && cur > target) || (dir < 0 && cur < target) {
                    break;
                }
            }
            return Some((out, false));
        }
    }
    None
}

fn expand_unquoted_braces(chars: &[(char, bool)], depth: u8) -> Option<(Vec<String>, bool)> {
    if depth > MAX_BRACE_DEPTH {
        let has_brace = chars.iter().any(|&(c, uq)| c == '{' && uq);
        return if has_brace {
            Some((Vec::new(), true))
        } else {
            None
        };
    }

    let mut open_idx = None;
    let mut close_idx = None;
    let mut comma_indices = Vec::new();
    let mut seq_candidates: Option<(Vec<String>, bool)> = None;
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
                if let Some(open) = open_idx
                    && let Some(seq) = expand_brace_sequence(&chars[open + 1..idx])
                {
                    close_idx = Some(idx);
                    seq_candidates = Some(seq);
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

    let (suffix_variants, mut truncated) = match expand_unquoted_braces(suffix_slice, depth + 1) {
        Some((v, t)) => (v, t),
        None => (vec![suffix_slice.iter().map(|(c, _)| *c).collect()], false),
    };

    let mut out = Vec::new();
    if let Some((seq_vals, seq_trunc)) = seq_candidates {
        if seq_trunc {
            truncated = true;
        }
        for pv in seq_vals {
            for sv in &suffix_variants {
                if out.len() >= MAX_BRACE_VARIANTS {
                    return Some((out, true));
                }
                out.push(format!("{prefix}{pv}{sv}"));
            }
        }
        return Some((out, truncated));
    }

    let mut parts: Vec<&[(char, bool)]> = Vec::new();
    let mut start = open + 1;
    for c_idx in comma_indices {
        parts.push(&chars[start..c_idx]);
        start = c_idx + 1;
    }
    parts.push(&chars[start..close]);

    for part in parts {
        let (part_variants, part_trunc) = match expand_unquoted_braces(part, depth + 1) {
            Some((v, t)) => (v, t),
            None => (vec![part.iter().map(|(c, _)| *c).collect()], false),
        };
        if part_trunc {
            truncated = true;
        }
        for pv in &part_variants {
            for sv in &suffix_variants {
                if out.len() >= MAX_BRACE_VARIANTS {
                    return Some((out, true));
                }
                out.push(format!("{prefix}{pv}{sv}"));
            }
        }
    }
    Some((out, truncated))
}

fn finalize_shell_token(cur_chars: &mut Vec<(char, bool)>, had_quotes: bool) -> ShellToken {
    if let Some(nul_idx) = cur_chars.iter().position(|&(c, _)| c == '\0') {
        cur_chars.truncate(nul_idx);
    }
    let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
    let (brace_variants, brace_truncated) = if cur_chars.iter().any(|&(c, uq)| c == '{' && uq) {
        expand_unquoted_braces(cur_chars, 0).unwrap_or((Vec::new(), false))
    } else {
        (Vec::new(), false)
    };
    cur_chars.clear();
    ShellToken {
        text,
        had_quotes,
        brace_variants,
        brace_truncated,
    }
}

pub fn tokenize_shell_tokens(segment: &str, preserve_all_backslashes: bool) -> Vec<ShellToken> {
    tokenize_shell_tokens_checked(segment, preserve_all_backslashes).unwrap_or_default()
}

pub fn tokenize_shell_tokens_checked(
    segment: &str,
    preserve_all_backslashes: bool,
) -> Result<Vec<ShellToken>, String> {
    let mut tokens = Vec::new();
    let mut cur_chars: Vec<(char, bool)> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut had_token = false;
    let mut token_quoted = false;
    let mut extglob_depth = 0usize;
    let chars: Vec<char> = segment.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let suffix_rbrace = build_suffix_char_counts(&chars, '}');
    let mut budget = ScanBudget::for_len(chars.len());
    let mut i = 0;

    while i < chars.len() {
        budget.step()?;
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(&chars, i)
        {
            i += step;
            continue;
        }
        let c = chars[i];
        if escaped {
            cur_chars.push((c, false));
            escaped = false;
            had_token = true;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            let next_ch = chars.get(i + 1).copied();
            if preserve_all_backslashes {
                if (in_double && matches!(next_ch, Some('"' | '\\')))
                    || (!in_double
                        && next_ch
                            .is_some_and(|ch| is_shell_whitespace(ch) || matches!(ch, '\'' | '"')))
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
            escaped = true;
            had_token = true;
            i += 1;
            continue;
        }
        if !in_single && !in_double && c == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if chars.get(next_i) == Some(&'\'') {
                let (decoded, after_ansi) = decode_ansi_c_escapes(&chars, next_i + 1);
                for dc in decoded.chars() {
                    cur_chars.push((dc, false));
                }
                had_token = true;
                token_quoted = true;
                i = after_ansi;
                continue;
            }
            if chars.get(next_i) == Some(&'"') {
                // `$"..."` locale translation string: strip leading `$` and open double quote.
                in_double = true;
                had_token = true;
                token_quoted = true;
                i = next_i + 1;
                continue;
            }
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
        // Preserve `$VAR` boundary against subsequent quote/backslash erasure (`$F""v`, `$F''v`, `$F\v`).
        if !in_single && c == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if chars
                .get(next_i)
                .is_some_and(|ch| ch.is_ascii_alphabetic() || *ch == '_')
            {
                let end = scan_shell_var_name_end(&chars, next_i + 1);
                let next_after = skip_continuations(&chars, end);
                let followed_by_erased_boundary = match chars.get(next_after) {
                    Some('\'' | '"' | '\\') => true,
                    Some('$') if !in_double => {
                        let after_dollar = skip_continuations(&chars, next_after + 1);
                        matches!(chars.get(after_dollar), Some('\'' | '"'))
                    }
                    _ => false,
                };
                if followed_by_erased_boundary {
                    cur_chars.push(('$', false));
                    cur_chars.push(('{', false));
                    let mut p = next_i;
                    while p < end {
                        if let Some(step) = is_continuation_at(&chars, p) {
                            p += step;
                            continue;
                        }
                        cur_chars.push((chars[p], false));
                        p += 1;
                    }
                    cur_chars.push(('}', false));
                    had_token = true;
                    i = end;
                    continue;
                }
            }
        }
        // Keep `$(...)`, `${...}`, and `` `...` `` atomic both unquoted and inside `"..."` so inner quotes don't split tokens.
        if !in_single {
            if c == '$' {
                let next_i = skip_continuations(&chars, i + 1);
                if chars.get(next_i) == Some(&'(') {
                    let Some(end) = find_matching_paren_budgeted(
                        &chars,
                        next_i + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )?
                    else {
                        return Err(
                            "Unclosed command substitution in shell token; failing closed."
                                .to_string(),
                        );
                    };
                    let inner = slice_normalized_subshell(&chars, next_i, end);
                    for sc in format!("${inner}").chars() {
                        cur_chars.push((sc, false));
                    }
                    had_token = true;
                    i = end + 1;
                    continue;
                }
                if chars.get(next_i) == Some(&'{') {
                    let Some(close) = find_matching_brace_budgeted(
                        &chars,
                        next_i + 1,
                        &suffix_rparen,
                        &suffix_rbrace,
                        &mut budget,
                    )?
                    else {
                        return Err(
                            "Unclosed parameter expansion in shell token; failing closed."
                                .to_string(),
                        );
                    };
                    let inner = slice_normalized_subshell(&chars, next_i, close);
                    for pc in format!("${inner}").chars() {
                        cur_chars.push((pc, false));
                    }
                    had_token = true;
                    i = close + 1;
                    continue;
                }
            }
            if c == '`' {
                let Some(end) = find_matching_backtick_budgeted(&chars, i + 1, &mut budget)? else {
                    return Err(
                        "Unclosed backtick substitution in shell token; failing closed."
                            .to_string(),
                    );
                };
                for &bc in &chars[i..=end] {
                    cur_chars.push((bc, false));
                }
                had_token = true;
                i = end + 1;
                continue;
            }
        }
        if !in_single && !in_double {
            if (c == '<' || c == '>') && chars.get(skip_continuations(&chars, i + 1)) == Some(&'(')
            {
                let next_i = skip_continuations(&chars, i + 1);
                let Some(end) = find_matching_paren_budgeted(
                    &chars,
                    next_i + 1,
                    &suffix_rparen,
                    &suffix_rbrace,
                    &mut budget,
                )?
                else {
                    return Err(
                        "Unclosed process substitution in shell token; failing closed.".to_string(),
                    );
                };
                let inner = slice_normalized_subshell(&chars, next_i, end);
                cur_chars.push((c, false));
                for pc in inner.chars() {
                    cur_chars.push((pc, false));
                }
                had_token = true;
                i = end + 1;
                continue;
            }
            if c == '(' {
                if extglob_depth > 0 {
                    extglob_depth += 1;
                    cur_chars.push(('(', true));
                    had_token = true;
                    i += 1;
                    continue;
                }
                if matches!(
                    cur_chars.last().copied(),
                    Some(('@' | '?' | '*' | '+' | '!', true))
                ) {
                    extglob_depth = 1;
                    cur_chars.push(('(', true));
                    had_token = true;
                    i += 1;
                    continue;
                }
                let close_p = skip_continuations(&chars, i + 1);
                if chars.get(close_p) == Some(&')')
                    && (cur_chars.is_empty()
                        || cur_chars
                            .iter()
                            .all(|(ch, uq)| *uq && (ch.is_ascii_alphanumeric() || *ch == '_')))
                {
                    cur_chars.push(('(', true));
                    cur_chars.push((')', true));
                    had_token = true;
                    i = close_p + 1;
                    continue;
                }
                if had_token || !cur_chars.is_empty() {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                    had_token = false;
                    token_quoted = false;
                }
                i += 1;
                continue;
            }
            if c == ')' {
                if extglob_depth > 0 {
                    extglob_depth -= 1;
                    cur_chars.push((')', true));
                    had_token = true;
                    i += 1;
                    continue;
                }
                if had_token || !cur_chars.is_empty() {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                    had_token = false;
                    token_quoted = false;
                }
                i += 1;
                continue;
            }
            if is_shell_whitespace(c) {
                if had_token || !cur_chars.is_empty() {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                    had_token = false;
                    token_quoted = false;
                }
                i += 1;
                continue;
            }
            if c == '<' || c == '>' {
                if (had_token || !cur_chars.is_empty()) && !is_fd_prefix_chars(&cur_chars) {
                    tokens.push(finalize_shell_token(&mut cur_chars, token_quoted));
                } else {
                    cur_chars.clear();
                }
                had_token = false;
                token_quoted = false;
                let op = if c == '<' {
                    let n1 = skip_continuations(&chars, i + 1);
                    if chars.get(n1) == Some(&'<') {
                        let n2 = skip_continuations(&chars, n1 + 1);
                        if chars.get(n2) == Some(&'<') {
                            i = n2 + 1;
                            "<<<"
                        } else if chars.get(n2) == Some(&'-') {
                            i = n2 + 1;
                            "<<-"
                        } else {
                            i = n1 + 1;
                            "<<"
                        }
                    } else if chars.get(n1) == Some(&'>') {
                        i = n1 + 1;
                        "<>"
                    } else {
                        i += 1;
                        "<"
                    }
                } else {
                    let n1 = skip_continuations(&chars, i + 1);
                    if chars.get(n1) == Some(&'>') {
                        i = n1 + 1;
                        ">>"
                    } else if chars.get(n1) == Some(&'|') {
                        i = n1 + 1;
                        ">"
                    } else if chars.get(n1) == Some(&'&') {
                        // Only treat `>&N` / `>&-` as FD duplication when the full target word is all digits or `-`.
                        let mut after_amp_ws = n1 + 1;
                        loop {
                            after_amp_ws = skip_continuations(&chars, after_amp_ws);
                            if after_amp_ws < chars.len() && is_shell_hws(chars[after_amp_ws]) {
                                after_amp_ws += 1;
                            } else {
                                break;
                            }
                        }
                        let mut k = after_amp_ws;
                        while k < chars.len()
                            && !is_shell_whitespace(chars[k])
                            && !matches!(chars[k], ';' | '|' | '&' | '<' | '>' | '(' | ')')
                        {
                            k += 1;
                        }
                        let fd_word = &chars[after_amp_ws..k];
                        let is_fd_dup = fd_word == ['-']
                            || (!fd_word.is_empty() && fd_word.iter().all(char::is_ascii_digit));
                        i = if !fd_word.is_empty() && !is_fd_dup {
                            after_amp_ws
                        } else {
                            n1
                        };
                        ">"
                    } else {
                        i += 1;
                        ">"
                    }
                };
                tokens.push(ShellToken {
                    text: op.to_string(),
                    had_quotes: false,
                    brace_variants: Vec::new(),
                    brace_truncated: false,
                });
                continue;
            }
            cur_chars.push((c, true));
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
    Ok(tokens)
}

pub fn tokenize_shell_words(segment: &str) -> Vec<String> {
    tokenize_shell_words_checked(segment).unwrap_or_default()
}

pub(crate) fn tokenize_shell_words_checked(segment: &str) -> Result<Vec<String>, String> {
    Ok(tokenize_shell_tokens_checked(segment, false)?
        .into_iter()
        .map(|t| t.text)
        .collect())
}

pub fn tokenize_shell_words_preserving_backslash(segment: &str) -> Vec<String> {
    tokenize_shell_words_preserving_backslash_checked(segment).unwrap_or_default()
}

pub(crate) fn tokenize_shell_words_preserving_backslash_checked(
    segment: &str,
) -> Result<Vec<String>, String> {
    Ok(tokenize_shell_tokens_checked(segment, true)?
        .into_iter()
        .map(|t| t.text)
        .collect())
}

pub fn is_env_assignment(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    let bytes = lhs.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Extract `(header_line, body)` pairs for any shell heredocs in `command`.
pub fn extract_heredocs(command: &str) -> Vec<(String, String)> {
    extract_heredocs_checked(command).unwrap_or_default()
}

pub(crate) fn extract_heredocs_checked(command: &str) -> Result<Vec<(String, String)>, String> {
    let pipelines = parse_shell_pipelines_with_heredocs_checked(command)?;
    Ok(pipelines
        .into_iter()
        .flat_map(|pl| pl.heredocs.into_iter().map(|hd| (hd.header, hd.body)))
        .collect())
}

pub struct UnwrappedCommand {
    pub env_assignments: Vec<(String, String)>,
    pub verb_idx: usize,
    pub extra_scripts: Vec<String>,
    pub write_targets: Vec<String>,
    pub chdir: Option<String>,
}

fn skip_wrapper_flags(
    tokens: &[String],
    idx: &mut usize,
    short_value_chars: &[char],
    long_value_flags: &[&str],
) -> Vec<(String, String)> {
    let mut captured = Vec::new();
    while *idx < tokens.len() {
        let arg = tokens[*idx].as_str();
        if arg == "--" {
            *idx += 1;
            break;
        }
        if arg.starts_with("--") {
            if let Some((lhs, rhs)) = arg.split_once('=') {
                if long_value_flags.contains(&lhs) {
                    captured.push((lhs.to_string(), rhs.to_string()));
                }
                *idx += 1;
                continue;
            }
            if long_value_flags.contains(&arg) {
                if let Some(val) = tokens.get(*idx + 1) {
                    captured.push((arg.to_string(), val.clone()));
                }
                *idx += 2;
                continue;
            }
            *idx += 1;
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let mut consumed_value = false;
            for (byte_pos, ch) in arg[1..].char_indices() {
                if short_value_chars.contains(&ch) {
                    let after_start = 1 + byte_pos + ch.len_utf8();
                    let attached = &arg[after_start..];
                    let flag_key = format!("-{ch}");
                    if attached.is_empty() {
                        if let Some(val) = tokens.get(*idx + 1) {
                            captured.push((flag_key, val.clone()));
                        }
                        *idx += 2;
                    } else {
                        captured.push((flag_key, attached.to_string()));
                        *idx += 1;
                    }
                    consumed_value = true;
                    break;
                }
            }
            if !consumed_value {
                *idx += 1;
            }
            continue;
        }
        break;
    }
    captured
}

pub(crate) fn shell_quote_posix(tok: &str) -> String {
    if !tok.is_empty()
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        return tok.to_string();
    }
    let escaped = tok.replace('\'', "'\\''");
    format!("'{escaped}'")
}

pub(crate) fn join_shell_args(args: &[String]) -> String {
    args.iter()
        .map(|s| shell_quote_posix(s))
        .collect::<Vec<_>>()
        .join(" ")
}

fn decode_cmd_caret_escapes(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut in_double = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            in_double = !in_double;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '^' && !in_double && i + 1 < chars.len() {
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn is_shell_var_append(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once("+=") else {
        return false;
    };
    let bytes = lhs.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn decode_env_split_string(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_start = true;
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            if c == '\'' {
                in_single = false;
                out.push('\'');
                i += 1;
                continue;
            }
            if c == '\\'
                && let Some(&nxt) = chars.get(i + 1)
            {
                if nxt == '\'' {
                    out.push_str("'\\''");
                    i += 2;
                    continue;
                }
                if nxt == '\\' {
                    out.push('\\');
                    i += 2;
                    continue;
                }
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == '\\' {
            let Some(&nxt) = chars.get(i + 1) else {
                break;
            };
            match nxt {
                'c' => break,
                '_' => {
                    out.push(' ');
                    at_word_start = !in_double;
                }
                't' => {
                    out.push('\t');
                    at_word_start = !in_double;
                }
                'n' => {
                    out.push('\n');
                    at_word_start = !in_double;
                }
                'r' => {
                    out.push('\r');
                    at_word_start = !in_double;
                }
                'v' => out.push('\x0b'),
                'f' => out.push('\x0c'),
                '#' => {
                    out.push_str(if in_double { "#" } else { "\\#" });
                    at_word_start = false;
                }
                '$' => {
                    out.push_str("\\$");
                    at_word_start = false;
                }
                '"' => {
                    out.push_str("\\\"");
                    at_word_start = false;
                }
                '\'' => {
                    out.push_str(if in_double { "'" } else { "\\'" });
                    at_word_start = false;
                }
                '\\' => {
                    out.push_str("\\\\");
                    at_word_start = false;
                }
                other => {
                    out.push(other);
                    at_word_start = false;
                }
            }
            i += 2;
            continue;
        }
        if !in_double && c == '\'' {
            in_single = true;
            at_word_start = false;
            out.push('\'');
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = !in_double;
            at_word_start = false;
            out.push('"');
            i += 1;
            continue;
        }
        if !in_double && at_word_start && c == '#' {
            break;
        }
        at_word_start = !in_double && matches!(c, ' ' | '\t' | '\n');
        out.push(c);
        i += 1;
    }
    out
}

/// Skip shell control keywords, function headers, `KEY=VAL` env assignments,
/// and command wrappers past their flags.
pub fn unwrap_command_prefix(tokens: &[String]) -> UnwrappedCommand {
    let mut idx = 0;
    let mut env_assignments = Vec::new();
    let mut extra_scripts = Vec::new();
    let mut write_targets = Vec::new();
    let mut chdir: Option<String> = None;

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
            if is_shell_var_append(tok) {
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
            if tok == "coproc" {
                if tokens
                    .get(idx + 1)
                    .is_some_and(|n| !n.starts_with('-') && !matches!(n.as_str(), "{" | "("))
                    && tokens
                        .get(idx + 2)
                        .is_some_and(|t| t.starts_with('{') || t.starts_with('('))
                {
                    idx += 2;
                } else {
                    idx += 1;
                }
                continue;
            }
            if (tok.ends_with("()") && tok.len() > 2) || (tok.ends_with("(){") && tok.len() > 3) {
                idx += 1;
                continue;
            }
            if !tok.starts_with('-')
                && tokens
                    .get(idx + 1)
                    .is_some_and(|t| matches!(t.as_str(), "()" | "(){"))
            {
                idx += 2;
                continue;
            }
            if !tok.starts_with('-')
                && tokens.get(idx + 1).map(String::as_str) == Some("(")
                && tokens
                    .get(idx + 2)
                    .is_some_and(|t| matches!(t.as_str(), ")" | "){"))
            {
                idx += 3;
                continue;
            }
            if tok == "function" && idx + 1 < tokens.len() {
                idx += 2;
                if tokens
                    .get(idx)
                    .is_some_and(|t| matches!(t.as_str(), "()" | "(){" | "{"))
                {
                    idx += 1;
                } else if tokens.get(idx).map(String::as_str) == Some("(")
                    && tokens
                        .get(idx + 1)
                        .is_some_and(|t| matches!(t.as_str(), ")" | "){"))
                {
                    idx += 2;
                }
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
                    if let Some(dir) = arg.strip_prefix("--chdir=") {
                        chdir = Some(dir.to_string());
                        idx += 1;
                        continue;
                    }
                    if let Some(s) = arg.strip_prefix("--split-string=") {
                        let decoded_s = decode_env_split_string(s);
                        let rest = &tokens[idx + 1..];
                        if decoded_s.trim_start().starts_with('-') {
                            let combined = if rest.is_empty() {
                                format!("env {decoded_s}")
                            } else {
                                format!("env {decoded_s} {}", join_shell_args(rest))
                            };
                            extra_scripts.push(combined);
                            idx = tokens.len();
                        } else if rest.is_empty() {
                            extra_scripts.push(decoded_s);
                            idx += 1;
                        } else {
                            extra_scripts.push(format!("{decoded_s} {}", join_shell_args(rest)));
                            idx = tokens.len();
                        }
                        break;
                    }
                    if arg.starts_with("--") {
                        if matches!(
                            arg,
                            "--unset"
                                | "--chdir"
                                | "--argv0"
                                | "--default-signal"
                                | "--ignore-signal"
                                | "--block-signal"
                        ) {
                            if arg == "--chdir"
                                && let Some(dir) = tokens.get(idx + 1)
                            {
                                chdir = Some(dir.clone());
                            }
                            idx += 2;
                            continue;
                        }
                        if arg == "--split-string" {
                            if let Some(s) = tokens.get(idx + 1) {
                                let decoded_s = decode_env_split_string(s);
                                let rest = tokens.get(idx + 2..).unwrap_or(&[]);
                                if decoded_s.trim_start().starts_with('-') {
                                    let combined = if rest.is_empty() {
                                        format!("env {decoded_s}")
                                    } else {
                                        format!("env {decoded_s} {}", join_shell_args(rest))
                                    };
                                    extra_scripts.push(combined);
                                    idx = tokens.len();
                                } else if rest.is_empty() {
                                    extra_scripts.push(decoded_s);
                                    idx += 2;
                                } else {
                                    extra_scripts
                                        .push(format!("{decoded_s} {}", join_shell_args(rest)));
                                    idx = tokens.len();
                                }
                                break;
                            }
                            idx += 1;
                            break;
                        }
                        idx += 1;
                        continue;
                    }
                    if arg.starts_with('-') && arg.len() > 1 {
                        let mut handled_split = false;
                        let mut consumed_val = false;
                        for (byte_pos, ch) in arg[1..].char_indices() {
                            let after_start = 1 + byte_pos + ch.len_utf8();
                            let attached = &arg[after_start..];
                            if ch == 'S' {
                                let (s_val, rest_slice) = if attached.is_empty() {
                                    (
                                        tokens.get(idx + 1).map(String::as_str),
                                        tokens.get(idx + 2..).unwrap_or(&[]),
                                    )
                                } else {
                                    (Some(attached), tokens.get(idx + 1..).unwrap_or(&[]))
                                };
                                if let Some(s) = s_val {
                                    let decoded_s = decode_env_split_string(s);
                                    if decoded_s.trim_start().starts_with('-') {
                                        let combined = if rest_slice.is_empty() {
                                            format!("env {decoded_s}")
                                        } else {
                                            format!(
                                                "env {decoded_s} {}",
                                                join_shell_args(rest_slice)
                                            )
                                        };
                                        extra_scripts.push(combined);
                                        idx = tokens.len();
                                    } else if rest_slice.is_empty() {
                                        extra_scripts.push(decoded_s);
                                        idx += if attached.is_empty() { 2 } else { 1 };
                                    } else {
                                        extra_scripts.push(format!(
                                            "{decoded_s} {}",
                                            join_shell_args(rest_slice)
                                        ));
                                        idx = tokens.len();
                                    }
                                }
                                handled_split = true;
                                break;
                            }
                            if matches!(ch, 'u' | 'C' | 'P' | 'a') {
                                let val = if attached.is_empty() {
                                    idx += 2;
                                    tokens.get(idx - 1).map(String::as_str)
                                } else {
                                    idx += 1;
                                    Some(attached)
                                };
                                if ch == 'C'
                                    && let Some(dir) = val
                                {
                                    chdir = Some(dir.to_string());
                                }
                                consumed_val = true;
                                break;
                            }
                        }
                        if handled_split {
                            break;
                        }
                        if !consumed_val {
                            idx += 1;
                        }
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
                let captured = skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &['u', 'g', 'C', 'D', 'h', 'p', 'r', 't', 'T', 'U'],
                    &[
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
                for (flag, val) in captured {
                    if matches!(flag.as_str(), "-D" | "--chdir") {
                        chdir = Some(val);
                    }
                }
            }
            "doas" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &['u', 'C'], &[]);
            }
            "pkexec" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &[], &["--user"]);
            }
            "timeout" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &['k', 's'], &["--kill-after", "--signal"]);
                if idx < tokens.len() {
                    // Consume the duration positional argument.
                    idx += 1;
                }
            }
            "nice" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &['n'], &["--adjustment"]);
            }
            "stdbuf" => {
                idx += 1;
                skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &['i', 'o', 'e'],
                    &["--input", "--output", "--error"],
                );
            }
            "exec" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &['a'], &[]);
            }
            "chrt" => {
                idx += 1;
                skip_wrapper_flags(
                    tokens,
                    &mut idx,
                    &['T', 'D', 'P'],
                    &["--sched-runtime", "--sched-deadline", "--sched-period"],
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
                    &['c', 'n', 'p', 'P', 'u'],
                    &["--class", "--classdata", "--pid", "--pgid", "--uid"],
                );
            }
            "taskset" => {
                idx += 1;
                let captured = skip_wrapper_flags(tokens, &mut idx, &['c'], &["--cpu-list"]);
                let saw_cpu_list = captured
                    .iter()
                    .any(|(flag, _)| matches!(flag.as_str(), "-c" | "--cpu-list"));
                if !saw_cpu_list
                    && let Some(arg) = tokens.get(idx)
                    && !arg.is_empty()
                    && !arg.contains('/')
                    && !matches!(
                        arg.to_ascii_lowercase().as_str(),
                        "cd" | "dd" | "ed" | "xxd"
                    )
                    && {
                        let hex_body = arg
                            .strip_prefix("0x")
                            .or_else(|| arg.strip_prefix("0X"))
                            .unwrap_or(arg.as_str());
                        !hex_body.is_empty() && hex_body.bytes().all(|b| b.is_ascii_hexdigit())
                    }
                    && tokens.get(idx + 1).is_some()
                {
                    idx += 1;
                }
            }
            "time" => {
                idx += 1;
                let captured =
                    skip_wrapper_flags(tokens, &mut idx, &['o', 'f'], &["--output", "--format"]);
                for (flag, val) in captured {
                    if matches!(flag.as_str(), "-o" | "--output") {
                        write_targets.push(val);
                    }
                }
            }
            "su" => {
                let mut cur_i = idx + 1;
                while cur_i < tokens.len() {
                    let arg = tokens[cur_i].as_str();
                    if arg == "--" {
                        let tail = &tokens[cur_i + 1..];
                        if let Some((script, _)) = extract_shell_c_script_with_pos(tail) {
                            extra_scripts.push(script.to_string());
                        } else if tail.first().is_some_and(|u| !u.starts_with('-'))
                            && let Some((script, _)) = extract_shell_c_script_with_pos(&tail[1..])
                        {
                            extra_scripts.push(script.to_string());
                        }
                        break;
                    }
                    if let Some(s) = arg
                        .strip_prefix("--command=")
                        .or_else(|| arg.strip_prefix("--session-command="))
                    {
                        extra_scripts.push(s.to_string());
                        cur_i += 1;
                        continue;
                    }
                    if matches!(arg, "--command" | "--session-command") {
                        if let Some(s) = tokens.get(cur_i + 1) {
                            extra_scripts.push(s.clone());
                        }
                        cur_i += 2;
                        continue;
                    }
                    if arg.starts_with("--") {
                        if matches!(
                            arg,
                            "--shell" | "--group" | "--supp-group" | "--whitelist-environment"
                        ) {
                            cur_i += 2;
                        } else {
                            cur_i += 1;
                        }
                        continue;
                    }
                    if arg.starts_with('-') && arg.len() > 1 {
                        let mut consumed = false;
                        for (byte_pos, ch) in arg[1..].char_indices() {
                            let after_start = 1 + byte_pos + ch.len_utf8();
                            let attached = &arg[after_start..];
                            if ch == 'c' {
                                if attached.is_empty() {
                                    if let Some(s) = tokens.get(cur_i + 1) {
                                        extra_scripts.push(s.clone());
                                    }
                                    cur_i += 2;
                                } else {
                                    extra_scripts.push(attached.to_string());
                                    cur_i += 1;
                                }
                                consumed = true;
                                break;
                            }
                            if matches!(ch, 's' | 'g' | 'G' | 'w') {
                                cur_i += if attached.is_empty() { 2 } else { 1 };
                                consumed = true;
                                break;
                            }
                        }
                        if !consumed {
                            cur_i += 1;
                        }
                        continue;
                    }
                    // Skip username positional (`su root -p -c ...`) and keep scanning for `-c`.
                    cur_i += 1;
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
                    if let Some(s) = arg.strip_prefix("--command=") {
                        extra_scripts.push(s.to_string());
                        saw_c = true;
                        cur_i += 1;
                        continue;
                    }
                    if arg == "--command" {
                        if let Some(s) = tokens.get(cur_i + 1) {
                            extra_scripts.push(s.clone());
                            saw_c = true;
                        }
                        cur_i += 2;
                        continue;
                    }
                    if let Some(tfile) = arg.strip_prefix("--timing=") {
                        if !tfile.is_empty() {
                            write_targets.push(tfile.to_string());
                        }
                        cur_i += 1;
                        continue;
                    }
                    if arg == "--timing" {
                        cur_i += 1;
                        continue;
                    }
                    if let Some((lhs, rhs)) = arg.split_once('=')
                        && matches!(lhs, "--log-out" | "--log-io" | "--log-timing")
                    {
                        if !rhs.is_empty() {
                            write_targets.push(rhs.to_string());
                        }
                        cur_i += 1;
                        continue;
                    }
                    if matches!(arg, "--log-out" | "--log-io" | "--log-timing") {
                        if let Some(val) = tokens.get(cur_i + 1) {
                            write_targets.push(val.clone());
                        }
                        cur_i += 2;
                        continue;
                    }
                    if arg.starts_with("--") {
                        if matches!(
                            arg,
                            "--log-in" | "--logging-format" | "--echo" | "--output-limit"
                        ) {
                            cur_i += 2;
                        } else {
                            cur_i += 1;
                        }
                        continue;
                    }
                    if arg.starts_with('-') && arg.len() > 1 {
                        let mut consumed = false;
                        for (byte_pos, ch) in arg[1..].char_indices() {
                            let after_start = 1 + byte_pos + ch.len_utf8();
                            let attached = &arg[after_start..];
                            if ch == 'c' {
                                if attached.is_empty() {
                                    if let Some(s) = tokens.get(cur_i + 1) {
                                        extra_scripts.push(s.clone());
                                        saw_c = true;
                                    }
                                    cur_i += 2;
                                } else {
                                    extra_scripts.push(attached.to_string());
                                    saw_c = true;
                                    cur_i += 1;
                                }
                                consumed = true;
                                break;
                            }
                            if ch == 't' {
                                if !attached.is_empty() {
                                    write_targets.push(attached.to_string());
                                    cur_i += 1;
                                } else if tokens.get(cur_i + 1).is_some_and(|next| {
                                    !next.is_empty()
                                        && next.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                                }) {
                                    cur_i += 2;
                                } else {
                                    cur_i += 1;
                                }
                                consumed = true;
                                break;
                            }
                            if matches!(ch, 'O' | 'B' | 'T') {
                                if attached.is_empty() {
                                    if let Some(val) = tokens.get(cur_i + 1) {
                                        write_targets.push(val.clone());
                                    }
                                    cur_i += 2;
                                } else {
                                    write_targets.push(attached.to_string());
                                    cur_i += 1;
                                }
                                consumed = true;
                                break;
                            }
                            if matches!(ch, 'F' | 'I' | 'm' | 'E' | 'o') {
                                cur_i += if attached.is_empty() { 2 } else { 1 };
                                consumed = true;
                                break;
                            }
                        }
                        if !consumed {
                            cur_i += 1;
                        }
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
            "xargs" => {
                // Keep `verb_idx` on `xargs` so `policy.rs` pipeline-secret checks still see `xargs`,
                // while pushing the inner command into `extra_scripts` so nested shells/scripts are checked.
                let mut cmd_i = idx + 1;
                while cmd_i < tokens.len() {
                    let arg = tokens[cmd_i].as_str();
                    if arg == "--" {
                        cmd_i += 1;
                        break;
                    }
                    if arg.starts_with("--") {
                        if matches!(
                            arg,
                            "--max-args"
                                | "--max-procs"
                                | "--delimiter"
                                | "--arg-file"
                                | "--max-chars"
                                | "--process-slot-var"
                        ) {
                            cmd_i += 2;
                        } else {
                            cmd_i += 1;
                        }
                        continue;
                    }
                    if arg.starts_with('-') && arg.len() > 1 {
                        let mut consumed_next = false;
                        for (byte_pos, ch) in arg[1..].char_indices() {
                            if matches!(ch, 'I' | 'L' | 'n' | 'P' | 'd' | 'E' | 's' | 'a') {
                                let after_start = 1 + byte_pos + ch.len_utf8();
                                if arg[after_start..].is_empty() {
                                    cmd_i += 2;
                                    consumed_next = true;
                                }
                                break;
                            }
                            if matches!(ch, 'i' | 'l' | 'e') {
                                // GNU optional-arg short flags only accept attached values.
                                break;
                            }
                        }
                        if !consumed_next {
                            cmd_i += 1;
                        }
                        continue;
                    }
                    break;
                }
                if cmd_i < tokens.len() {
                    extra_scripts.push(join_shell_args(&tokens[cmd_i..]));
                }
                break;
            }
            "cmd" => {
                for (offset, tok) in tokens[idx + 1..].iter().enumerate() {
                    let lc = tok.to_ascii_lowercase();
                    if matches!(lc.as_str(), "/c" | "/k") {
                        let start = idx + 1 + offset + 1;
                        if start < tokens.len() {
                            extra_scripts
                                .push(decode_cmd_caret_escapes(&tokens[start..].join(" ")));
                        }
                        break;
                    }
                    if let Some(rest) = lc.strip_prefix("/c").or_else(|| lc.strip_prefix("/k"))
                        && !rest.is_empty()
                    {
                        let orig_rest = &tok[2..];
                        let tail = tokens[idx + 1 + offset + 1..].join(" ");
                        let combined = if tail.is_empty() {
                            orig_rest.to_string()
                        } else {
                            format!("{orig_rest} {tail}")
                        };
                        extra_scripts.push(decode_cmd_caret_escapes(&combined));
                        break;
                    }
                }
                break;
            }
            "busybox" | "command" | "builtin" | "nohup" | "setsid" => {
                idx += 1;
                skip_wrapper_flags(tokens, &mut idx, &[], &[]);
            }
            _ => break,
        }
    }

    UnwrappedCommand {
        env_assignments,
        verb_idx: idx,
        extra_scripts,
        write_targets,
        chdir,
    }
}

/// Extract script argument and trailing positional args after `bash`/`sh`/`fish` `-c` (or `fish -C`).
pub(crate) fn extract_shell_c_scripts_with_pos<'a>(
    shell_base: Option<&str>,
    args: &'a [String],
) -> Vec<(&'a str, &'a [String])> {
    let is_fish = shell_base.is_some_and(|s| s == "fish");
    let mut out = Vec::new();
    let mut i = 0;
    let mut saw_c = false;
    let mut init_cmds: Vec<&'a str> = Vec::new();
    let mut short_c_candidates: Vec<&'a str> = Vec::new();

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            if saw_c && let Some(script) = args.get(i + 1).map(String::as_str) {
                out.push((script, &args[i + 2..]));
            }
            break;
        }
        if matches!(arg, "--rcfile" | "--init-file") {
            i += 2;
            continue;
        }
        if arg.starts_with("--rcfile=") || arg.starts_with("--init-file=") {
            i += 1;
            continue;
        }
        if let Some(cmd_val) = arg.strip_prefix("--init-command=") {
            if !cmd_val.is_empty() {
                init_cmds.push(cmd_val);
            }
            i += 1;
            continue;
        }
        if arg == "--init-command" {
            if let Some(cmd_val) = args.get(i + 1).map(String::as_str) {
                init_cmds.push(cmd_val);
            }
            i += 2;
            continue;
        }
        if let Some(cmd_val) = arg.strip_prefix("--command=") {
            if !cmd_val.is_empty() {
                out.push((cmd_val, &args[i + 1..]));
                break;
            }
            i += 1;
            continue;
        }
        if arg == "--command" {
            if let Some(cmd_val) = args.get(i + 1).map(String::as_str) {
                out.push((cmd_val, &args[i + 2..]));
                break;
            }
            i += 2;
            continue;
        }
        if matches!(arg, "-o" | "+o" | "-O" | "+O") {
            i += 2;
            continue;
        }
        if (arg.starts_with('-') || arg.starts_with('+')) && !arg.starts_with("--") && arg.len() > 1
        {
            let flags = &arg[1..];
            if !saw_c && flags.contains('c') {
                saw_c = true;
            }
            if arg.starts_with('-') && flags.contains('C') {
                if is_fish {
                    if let Some(cmd_val) = args.get(i + 1).map(String::as_str) {
                        init_cmds.push(cmd_val);
                    }
                    i += 2;
                    continue;
                } else if let Some(cmd_val) = args.get(i + 1).map(String::as_str) {
                    short_c_candidates.push(cmd_val);
                }
            }
            let o_count = flags.chars().filter(|c| matches!(c, 'o' | 'O')).count();
            i += 1 + o_count;
            continue;
        }
        if arg.starts_with("--") || arg.starts_with('+') {
            i += 1;
            continue;
        }
        if !saw_c {
            break;
        }
        out.push((arg, &args[i + 1..]));
        break;
    }

    for cmd in init_cmds {
        out.push((cmd, &[]));
    }
    if out.is_empty() && !is_fish {
        for cand in short_c_candidates {
            if cand.chars().any(is_shell_whitespace)
                || cand.contains([';', '|', '&', '$', '(', ')', '`', '<', '>'])
            {
                out.push((cand, &[]));
            }
        }
    }
    out
}

/// Extract script argument and trailing positional args after `bash`/`sh` `-c`.
pub fn extract_shell_c_script_with_pos(args: &[String]) -> Option<(&str, &[String])> {
    extract_shell_c_scripts_with_pos(None, args)
        .into_iter()
        .next()
}

/// Extract script argument after `bash`/`sh` `-c` (skipping flags and `--` even after `-c`).
pub fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    extract_shell_c_script_with_pos(args).map(|(s, _)| s)
}

fn find_matching_brace_budgeted(
    chars: &[char],
    start_after_open: usize,
    suffix_rparen: &[usize],
    suffix_rbrace: &[usize],
    budget: &mut ScanBudget,
) -> Result<Option<usize>, String> {
    if start_after_open >= chars.len() || suffix_rbrace[start_after_open] == 0 {
        return Ok(None);
    }
    let mut i = start_after_open;
    let mut depth: usize = 1;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    while i < chars.len() {
        budget.step()?;
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(chars, i)
        {
            i += step;
            continue;
        }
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
        if !in_single && c == '$' {
            let next_i = skip_continuations(chars, i + 1);
            if !in_double && chars.get(next_i) == Some(&'\'') {
                i = scan_ansi_c_end(chars, next_i + 1);
                continue;
            }
            if !in_double && chars.get(next_i) == Some(&'"') {
                in_double = true;
                i = next_i + 1;
                continue;
            }
            if chars.get(next_i) == Some(&'{') {
                depth += 1;
                i = next_i + 1;
                continue;
            }
            if chars.get(next_i) == Some(&'(') {
                let Some(end) = find_matching_paren_budgeted(
                    chars,
                    next_i + 1,
                    suffix_rparen,
                    suffix_rbrace,
                    budget,
                )?
                else {
                    return Ok(None);
                };
                i = end + 1;
                continue;
            }
        }
        if !in_single && c == '`' {
            let Some(end) = find_matching_backtick_budgeted(chars, i + 1, budget)? else {
                return Ok(None);
            };
            i = end + 1;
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
        if !in_single && !in_double && c == '}' {
            depth -= 1;
            if depth == 0 {
                return Ok(Some(i));
            }
        }
        i += 1;
    }
    Ok(None)
}

#[derive(Clone, Debug)]
enum ShellGlobAtom {
    Star,
    Any,
    Lit(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn parse_shell_glob_atoms(pattern: &str) -> Vec<ShellGlobAtom> {
    let p: Vec<char> = pattern.chars().collect();
    let mut atoms = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '\\' if i + 1 < p.len() => {
                atoms.push(ShellGlobAtom::Lit(p[i + 1]));
                i += 2;
            }
            '*' => {
                atoms.push(ShellGlobAtom::Star);
                i += 1;
            }
            '?' => {
                atoms.push(ShellGlobAtom::Any);
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                let mut negated = false;
                if matches!(p.get(j), Some('!' | '^')) {
                    negated = true;
                    j += 1;
                }
                let mut ranges = Vec::new();
                let mut first = true;
                let mut closed = false;
                while j < p.len() {
                    if p[j] == ']' && !first {
                        closed = true;
                        break;
                    }
                    first = false;
                    if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
                        ranges.push((p[j].min(p[j + 2]), p[j].max(p[j + 2])));
                        j += 3;
                    } else {
                        ranges.push((p[j], p[j]));
                        j += 1;
                    }
                }
                if closed {
                    atoms.push(ShellGlobAtom::Class { negated, ranges });
                    i = j + 1;
                } else {
                    atoms.push(ShellGlobAtom::Lit('['));
                    i += 1;
                }
            }
            c => {
                atoms.push(ShellGlobAtom::Lit(c));
                i += 1;
            }
        }
    }
    atoms
}

fn shell_glob_match_chars(atoms: &[ShellGlobAtom], text: &[char]) -> bool {
    let mut prev = vec![false; text.len() + 1];
    prev[0] = true;
    for atom in atoms {
        let mut curr = vec![false; text.len() + 1];
        match atom {
            ShellGlobAtom::Star => {
                let mut any = false;
                for (p_slot, c_slot) in prev.iter().zip(curr.iter_mut()) {
                    any = any || *p_slot;
                    *c_slot = any;
                }
            }
            ShellGlobAtom::Any => {
                curr[1..].copy_from_slice(&prev[..text.len()]);
            }
            ShellGlobAtom::Lit(c) => {
                for (j, &tc) in text.iter().enumerate() {
                    curr[j + 1] = prev[j] && tc == *c;
                }
            }
            ShellGlobAtom::Class { negated, ranges } => {
                for (j, &tc) in text.iter().enumerate() {
                    let hit = ranges.iter().any(|&(lo, hi)| tc >= lo && tc <= hi);
                    curr[j + 1] = prev[j] && if *negated { !hit } else { hit };
                }
            }
        }
        prev = curr;
    }
    prev[text.len()]
}

fn eval_arith_expr(expr: &str, vars: &HashMap<String, String>) -> Option<isize> {
    let chars: Vec<char> = expr.trim().chars().collect();
    let mut pos = 0usize;

    fn skip_ws(chars: &[char], pos: &mut usize) {
        while *pos < chars.len() && chars[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
    }

    fn parse_expr(
        chars: &[char],
        pos: &mut usize,
        vars: &HashMap<String, String>,
        depth: u8,
    ) -> Option<isize> {
        if depth > 16 {
            return None;
        }
        let mut lhs = parse_term(chars, pos, vars, depth + 1)?;
        loop {
            skip_ws(chars, pos);
            match chars.get(*pos) {
                Some('+') => {
                    *pos += 1;
                    lhs = lhs.checked_add(parse_term(chars, pos, vars, depth + 1)?)?;
                }
                Some('-') => {
                    *pos += 1;
                    lhs = lhs.checked_sub(parse_term(chars, pos, vars, depth + 1)?)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_term(
        chars: &[char],
        pos: &mut usize,
        vars: &HashMap<String, String>,
        depth: u8,
    ) -> Option<isize> {
        let mut lhs = parse_factor(chars, pos, vars, depth + 1)?;
        loop {
            skip_ws(chars, pos);
            match chars.get(*pos) {
                Some('*') => {
                    *pos += 1;
                    lhs = lhs.checked_mul(parse_factor(chars, pos, vars, depth + 1)?)?;
                }
                Some('/') => {
                    *pos += 1;
                    let rhs = parse_factor(chars, pos, vars, depth + 1)?;
                    if rhs == 0 {
                        return None;
                    }
                    lhs = lhs.checked_div(rhs)?;
                }
                Some('%') => {
                    *pos += 1;
                    let rhs = parse_factor(chars, pos, vars, depth + 1)?;
                    if rhs == 0 {
                        return None;
                    }
                    lhs = lhs.checked_rem(rhs)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_factor(
        chars: &[char],
        pos: &mut usize,
        vars: &HashMap<String, String>,
        depth: u8,
    ) -> Option<isize> {
        if depth > 24 {
            return None;
        }
        skip_ws(chars, pos);
        let &ch = chars.get(*pos)?;
        if ch == '+' {
            *pos += 1;
            return parse_factor(chars, pos, vars, depth + 1);
        }
        if ch == '-' {
            *pos += 1;
            return parse_factor(chars, pos, vars, depth + 1)?.checked_neg();
        }
        if ch == '(' {
            *pos += 1;
            let val = parse_expr(chars, pos, vars, depth + 1)?;
            skip_ws(chars, pos);
            if chars.get(*pos) != Some(&')') {
                return None;
            }
            *pos += 1;
            return Some(val);
        }
        if ch.is_ascii_digit() {
            let start = *pos;
            if ch == '0' && matches!(chars.get(*pos + 1), Some('x' | 'X')) {
                *pos += 2;
                let hex_start = *pos;
                while *pos < chars.len() && chars[*pos].is_ascii_hexdigit() {
                    *pos += 1;
                }
                if *pos == hex_start {
                    return None;
                }
                let hex: String = chars[hex_start..*pos].iter().collect();
                return isize::from_str_radix(&hex, 16).ok();
            }
            while *pos < chars.len() && chars[*pos].is_ascii_digit() {
                *pos += 1;
            }
            let num: String = chars[start..*pos].iter().collect();
            if ch == '0' && num.len() > 1 {
                return isize::from_str_radix(&num[1..], 8).ok();
            }
            return num.parse().ok();
        }
        if ch == '$' || ch.is_ascii_alphabetic() || ch == '_' {
            if ch == '$' {
                *pos += 1;
            }
            let start = *pos;
            while *pos < chars.len() && (chars[*pos].is_ascii_alphanumeric() || chars[*pos] == '_')
            {
                *pos += 1;
            }
            if *pos == start {
                return None;
            }
            let name: String = chars[start..*pos].iter().collect();
            return vars
                .get(&name)
                .and_then(|v| v.trim().parse::<isize>().ok())
                .or(Some(0));
        }
        None
    }

    let val = parse_expr(&chars, &mut pos, vars, 0)?;
    skip_ws(&chars, &mut pos);
    if pos == chars.len() { Some(val) } else { None }
}

fn slice_shell_substr(val: &str, spec: &str, vars: &HashMap<String, String>) -> Option<String> {
    let mut parts = spec.split(':');
    let off_raw = parts.next()?.trim();
    let off: isize = eval_arith_expr(off_raw, vars)?;
    let len_opt: Option<isize> = match parts.next() {
        Some(raw) if parts.next().is_none() => Some(eval_arith_expr(raw.trim(), vars)?),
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

fn strip_glob_prefix(val: &str, pat: &str, longest: bool) -> String {
    let t: Vec<char> = val.chars().collect();
    let atoms = parse_shell_glob_atoms(pat);
    if longest {
        for end in (0..=t.len()).rev() {
            if shell_glob_match_chars(&atoms, &t[..end]) {
                return t[end..].iter().collect();
            }
        }
    } else {
        for end in 0..=t.len() {
            if shell_glob_match_chars(&atoms, &t[..end]) {
                return t[end..].iter().collect();
            }
        }
    }
    val.to_string()
}

fn strip_glob_suffix(val: &str, pat: &str, longest: bool) -> String {
    let t: Vec<char> = val.chars().collect();
    let atoms = parse_shell_glob_atoms(pat);
    if longest {
        for start in 0..=t.len() {
            if shell_glob_match_chars(&atoms, &t[start..]) {
                return t[..start].iter().collect();
            }
        }
    } else {
        for start in (0..=t.len()).rev() {
            if shell_glob_match_chars(&atoms, &t[start..]) {
                return t[..start].iter().collect();
            }
        }
    }
    val.to_string()
}

fn replace_glob_bounded(
    val: &str,
    pat: &str,
    rep: &str,
    replace_all: bool,
    budget: &mut usize,
) -> Result<String, String> {
    if pat.is_empty() {
        if val.len() > *budget {
            return Err("Shell parameter replacement budget exceeded; failing closed.".to_string());
        }
        *budget -= val.len();
        return Ok(val.to_string());
    }
    let t: Vec<char> = val.chars().collect();
    let anchored_prefix = pat.starts_with('#') && !replace_all;
    let anchored_suffix = pat.starts_with('%') && !replace_all;
    let clean_pat = if anchored_prefix || anchored_suffix {
        &pat[1..]
    } else {
        pat
    };
    let atoms = parse_shell_glob_atoms(clean_pat);
    let mut out = String::new();
    let push_checked = |out: &mut String, s: &str, budget: &mut usize| -> Result<(), String> {
        if s.len() > *budget {
            return Err("Shell parameter replacement budget exceeded; failing closed.".to_string());
        }
        *budget -= s.len();
        out.push_str(s);
        Ok(())
    };

    if anchored_prefix {
        for end in (1..=t.len()).rev() {
            if shell_glob_match_chars(&atoms, &t[..end]) {
                push_checked(&mut out, rep, budget)?;
                let tail: String = t[end..].iter().collect();
                push_checked(&mut out, &tail, budget)?;
                return Ok(out);
            }
        }
        push_checked(&mut out, val, budget)?;
        return Ok(out);
    }
    if anchored_suffix {
        for start in 0..t.len() {
            if shell_glob_match_chars(&atoms, &t[start..]) {
                let head: String = t[..start].iter().collect();
                push_checked(&mut out, &head, budget)?;
                push_checked(&mut out, rep, budget)?;
                return Ok(out);
            }
        }
        push_checked(&mut out, val, budget)?;
        return Ok(out);
    }

    let mut i = 0;
    let mut replaced_once = false;
    while i < t.len() {
        if !replaced_once || replace_all {
            let mut matched_end = None;
            for end in (i + 1..=t.len()).rev() {
                if shell_glob_match_chars(&atoms, &t[i..end]) {
                    matched_end = Some(end);
                    break;
                }
            }
            if let Some(end) = matched_end {
                push_checked(&mut out, rep, budget)?;
                i = end;
                replaced_once = true;
                if !replace_all {
                    let rest: String = t[i..].iter().collect();
                    push_checked(&mut out, &rest, budget)?;
                    return Ok(out);
                }
                continue;
            }
        }
        let mut buf = [0u8; 4];
        push_checked(&mut out, t[i].encode_utf8(&mut buf), budget)?;
        i += 1;
    }
    Ok(out)
}

fn expand_param_word_variants(
    word: &str,
    vars: &HashMap<String, String>,
    depth: u8,
    budget: &mut usize,
    allow_alt_variants: bool,
) -> Result<Vec<String>, String> {
    if depth > MAX_LEX_DEPTH {
        return Err("Shell parameter expansion depth exceeded; failing closed.".to_string());
    }
    let chars: Vec<char> = word.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let suffix_rbrace = build_suffix_char_counts(&chars, '}');
    let mut scan_budget = ScanBudget::for_len(chars.len());
    let mut outputs = vec![String::new()];
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < chars.len() {
        scan_budget.step()?;
        if !in_single
            && !escaped
            && let Some(step) = is_continuation_at(&chars, i)
        {
            i += step;
            continue;
        }
        let c = chars[i];
        if escaped {
            let mut buf = [0u8; 4];
            append_to_variants(&mut outputs, c.encode_utf8(&mut buf), budget)?;
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            let next_ch = chars.get(i + 1).copied();
            if in_double {
                if matches!(next_ch, Some('"' | '\\' | '$' | '`')) {
                    escaped = true;
                    i += 1;
                    continue;
                }
                append_to_variants(&mut outputs, "\\", budget)?;
                i += 1;
                continue;
            }
            escaped = true;
            i += 1;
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
        if !in_single && c == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if chars.get(next_i) == Some(&'\'') {
                let (decoded, after_ansi) = decode_ansi_c_escapes(&chars, next_i + 1);
                let nul_end = decoded.find('\0').unwrap_or(decoded.len());
                append_to_variants(&mut outputs, &decoded[..nul_end], budget)?;
                i = after_ansi;
                continue;
            }
            if !in_double && chars.get(next_i) == Some(&'"') {
                in_double = true;
                i = next_i + 1;
                continue;
            }
            if chars.get(next_i) == Some(&'{')
                && let Some(close) = find_matching_brace_budgeted(
                    &chars,
                    next_i + 1,
                    &suffix_rparen,
                    &suffix_rbrace,
                    &mut scan_budget,
                )?
            {
                let inner: String = chars[next_i + 1..close].iter().collect();
                if let Some(exp_list) =
                    expand_braced_param_variants(&inner, vars, depth, budget, allow_alt_variants)?
                {
                    let mut next_outputs = Vec::new();
                    for base in &outputs {
                        for e in &exp_list {
                            if base.len() + e.len() > *budget {
                                return Err(
                                    "Shell variable expansion budget exceeded; failing closed."
                                        .to_string(),
                                );
                            }
                            *budget -= e.len();
                            next_outputs.push(format!("{base}{e}"));
                            if next_outputs.len() >= MAX_VAR_VARIANTS {
                                break;
                            }
                        }
                        if next_outputs.len() >= MAX_VAR_VARIANTS {
                            break;
                        }
                    }
                    outputs = next_outputs;
                    i = close + 1;
                    continue;
                }
            } else if chars
                .get(next_i)
                .is_some_and(|ch| ch.is_ascii_alphabetic() || *ch == '_')
            {
                let end = scan_shell_var_name_end(&chars, next_i + 1);
                let name: String = chars[next_i..end]
                    .iter()
                    .filter(|ch| !is_shell_whitespace(**ch) && **ch != '\\')
                    .collect();
                if let Some(val) = vars.get(&name) {
                    append_to_variants(&mut outputs, val, budget)?;
                    i = end;
                    continue;
                }
            } else if chars
                .get(next_i)
                .is_some_and(|ch| ch.is_ascii_digit() || matches!(*ch, '@' | '*'))
            {
                let mut buf = [0u8; 4];
                let name = chars[next_i].encode_utf8(&mut buf);
                if let Some(val) = vars.get(name) {
                    append_to_variants(&mut outputs, val, budget)?;
                    i = next_i + 1;
                    continue;
                }
            }
        }
        let mut buf = [0u8; 4];
        append_to_variants(&mut outputs, c.encode_utf8(&mut buf), budget)?;
        i += 1;
    }
    Ok(outputs)
}

fn expand_braced_param_variants(
    inner: &str,
    vars: &HashMap<String, String>,
    depth: u8,
    budget: &mut usize,
    allow_alt_variants: bool,
) -> Result<Option<Vec<String>>, String> {
    if depth > MAX_LEX_DEPTH {
        return Err("Shell parameter expansion depth exceeded; failing closed.".to_string());
    }
    if let Some(target_name) = inner.strip_prefix('!')
        && !target_name.is_empty()
        && target_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Ok(vars
            .get(target_name)
            .and_then(|resolved| vars.get(resolved))
            .map(|v| vec![v.clone()]));
    }
    let name_end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(inner.len());
    let (name, rest) = if name_end == 0 {
        let mut chars = inner.chars();
        if let Some(first) = chars.next()
            && matches!(first, '@' | '*')
        {
            (&inner[..1], &inner[1..])
        } else {
            return Ok(None);
        }
    } else {
        (&inner[..name_end], &inner[name_end..])
    };
    if rest.is_empty() {
        return Ok(vars.get(name).map(|v| vec![v.clone()]));
    }
    if let Some(def) = rest.strip_prefix(":-") {
        return Ok(Some(match vars.get(name) {
            Some(v) if !v.is_empty() => vec![v.clone()],
            _ => expand_param_word_variants(def, vars, depth + 1, budget, allow_alt_variants)?,
        }));
    }
    if let Some(def) = rest.strip_prefix('-') {
        return Ok(Some(match vars.get(name) {
            Some(v) => vec![v.clone()],
            None => expand_param_word_variants(def, vars, depth + 1, budget, allow_alt_variants)?,
        }));
    }
    if let Some(def) = rest.strip_prefix(":=") {
        return Ok(Some(match vars.get(name) {
            Some(v) if !v.is_empty() => vec![v.clone()],
            _ => expand_param_word_variants(def, vars, depth + 1, budget, allow_alt_variants)?,
        }));
    }
    if let Some(def) = rest.strip_prefix('=') {
        return Ok(Some(match vars.get(name) {
            Some(v) => vec![v.clone()],
            None => expand_param_word_variants(def, vars, depth + 1, budget, allow_alt_variants)?,
        }));
    }
    if let Some(alt) = rest.strip_prefix(":+") {
        return Ok(Some(match vars.get(name) {
            Some(v) if v.is_empty() => vec![String::new()],
            Some(_) => {
                expand_param_word_variants(alt, vars, depth + 1, budget, allow_alt_variants)?
            }
            None => {
                let mut out = vec![String::new()];
                if allow_alt_variants {
                    for av in expand_param_word_variants(
                        alt,
                        vars,
                        depth + 1,
                        budget,
                        allow_alt_variants,
                    )? {
                        if !out.contains(&av) {
                            out.push(av);
                        }
                    }
                }
                out
            }
        }));
    }
    if let Some(alt) = rest.strip_prefix('+') {
        return Ok(Some(match vars.get(name) {
            Some(_) => {
                expand_param_word_variants(alt, vars, depth + 1, budget, allow_alt_variants)?
            }
            None => {
                let mut out = vec![String::new()];
                if allow_alt_variants {
                    for av in expand_param_word_variants(
                        alt,
                        vars,
                        depth + 1,
                        budget,
                        allow_alt_variants,
                    )? {
                        if !out.contains(&av) {
                            out.push(av);
                        }
                    }
                }
                out
            }
        }));
    }
    if rest.starts_with(":?") || rest.starts_with('?') {
        let non_null_only = rest.starts_with(":?");
        return Ok(match vars.get(name) {
            Some(v) if !non_null_only || !v.is_empty() => Some(vec![v.clone()]),
            _ => None,
        });
    }
    if let Some(slice_spec) = rest.strip_prefix(':')
        && !slice_spec.is_empty()
        && let Some(val) = vars.get(name)
    {
        return Ok(slice_shell_substr(val, slice_spec, vars).map(|s| vec![s]));
    }
    if let Some((pat, longest)) = rest
        .strip_prefix("##")
        .map(|p| (p, true))
        .or_else(|| rest.strip_prefix('#').map(|p| (p, false)))
        && let Some(val) = vars.get(name)
    {
        let pats =
            expand_shell_vars_variants_inner(pat, vars, depth + 1, budget, allow_alt_variants)?;
        return Ok(Some(
            pats.into_iter()
                .map(|p| strip_glob_prefix(val, &p, longest))
                .collect(),
        ));
    }
    if let Some((pat, longest)) = rest
        .strip_prefix("%%")
        .map(|p| (p, true))
        .or_else(|| rest.strip_prefix('%').map(|p| (p, false)))
        && let Some(val) = vars.get(name)
    {
        let pats =
            expand_shell_vars_variants_inner(pat, vars, depth + 1, budget, allow_alt_variants)?;
        return Ok(Some(
            pats.into_iter()
                .map(|p| strip_glob_suffix(val, &p, longest))
                .collect(),
        ));
    }
    if let Some((body, replace_all)) = rest
        .strip_prefix("//")
        .map(|b| (b, true))
        .or_else(|| rest.strip_prefix('/').map(|b| (b, false)))
        && let Some(val) = vars.get(name)
    {
        let (pat, rep) = body.split_once('/').unwrap_or((body, ""));
        let pats =
            expand_shell_vars_variants_inner(pat, vars, depth + 1, budget, allow_alt_variants)?;
        let reps = expand_param_word_variants(rep, vars, depth + 1, budget, allow_alt_variants)?;
        let mut out = Vec::new();
        for p in &pats {
            for r in &reps {
                let res = replace_glob_bounded(val, p, r, replace_all, budget)?;
                if !out.contains(&res) {
                    out.push(res);
                }
                if out.len() >= MAX_VAR_VARIANTS {
                    return Ok(Some(out));
                }
            }
        }
        return Ok(Some(out));
    }
    if rest == ",,"
        && let Some(val) = vars.get(name)
    {
        return Ok(Some(vec![val.to_lowercase()]));
    }
    if rest == ","
        && let Some(val) = vars.get(name)
    {
        let mut chs = val.chars();
        let lowered = match chs.next() {
            Some(first) => format!("{}{}", first.to_lowercase(), chs.as_str()),
            None => String::new(),
        };
        return Ok(Some(vec![lowered]));
    }
    if rest == "^^"
        && let Some(val) = vars.get(name)
    {
        return Ok(Some(vec![val.to_uppercase()]));
    }
    if rest == "^"
        && let Some(val) = vars.get(name)
    {
        let mut chs = val.chars();
        let uppered = match chs.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chs.as_str()),
            None => String::new(),
        };
        return Ok(Some(vec![uppered]));
    }
    Ok(None)
}

fn append_to_variants(
    variants: &mut [String],
    suffix: &str,
    budget: &mut usize,
) -> Result<(), String> {
    for v in variants.iter_mut() {
        if suffix.len() > *budget {
            return Err("Shell variable expansion budget exceeded; failing closed.".to_string());
        }
        *budget -= suffix.len();
        v.push_str(suffix);
    }
    Ok(())
}

fn expand_shell_vars_variants_inner(
    input: &str,
    vars: &HashMap<String, String>,
    depth: u8,
    budget: &mut usize,
    allow_alt_variants: bool,
) -> Result<Vec<String>, String> {
    if depth > MAX_LEX_DEPTH {
        return Err("Shell variable expansion depth exceeded; failing closed.".to_string());
    }
    if !input.contains('$') {
        if input.len() > *budget {
            return Err("Shell variable expansion budget exceeded; failing closed.".to_string());
        }
        *budget -= input.len();
        return Ok(vec![input.to_string()]);
    }
    let chars: Vec<char> = input.chars().collect();
    let suffix_rparen = build_suffix_char_counts(&chars, ')');
    let suffix_rbrace = build_suffix_char_counts(&chars, '}');
    let mut scan_budget = ScanBudget::for_len(chars.len());
    let mut outputs = vec![String::new()];
    let mut i = 0;

    while i < chars.len() {
        scan_budget.step()?;
        if let Some(step) = is_continuation_at(&chars, i) {
            i += step;
            continue;
        }
        if chars[i] == '$' {
            let next_i = skip_continuations(&chars, i + 1);
            if chars.get(next_i) == Some(&'{') {
                if let Some(close) = find_matching_brace_budgeted(
                    &chars,
                    next_i + 1,
                    &suffix_rparen,
                    &suffix_rbrace,
                    &mut scan_budget,
                )? {
                    let inner: String = chars[next_i + 1..close].iter().collect();
                    if let Some(exp_list) = expand_braced_param_variants(
                        &inner,
                        vars,
                        depth,
                        budget,
                        allow_alt_variants,
                    )? {
                        let mut next_outputs = Vec::new();
                        for base in &outputs {
                            for e in &exp_list {
                                if base.len() + e.len() > *budget {
                                    return Err(
                                        "Shell variable expansion budget exceeded; failing closed."
                                            .to_string(),
                                    );
                                }
                                *budget -= e.len();
                                next_outputs.push(format!("{base}{e}"));
                                if next_outputs.len() >= MAX_VAR_VARIANTS {
                                    break;
                                }
                            }
                            if next_outputs.len() >= MAX_VAR_VARIANTS {
                                break;
                            }
                        }
                        outputs = next_outputs;
                        i = close + 1;
                        continue;
                    }
                }
            } else if chars
                .get(next_i)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == '_')
            {
                let end = scan_shell_var_name_end(&chars, next_i + 1);
                let name: String = chars[next_i..end]
                    .iter()
                    .filter(|c| !is_shell_whitespace(**c) && **c != '\\')
                    .collect();
                if let Some(val) = vars.get(&name) {
                    append_to_variants(&mut outputs, val, budget)?;
                    i = end;
                    continue;
                }
            } else if chars
                .get(next_i)
                .is_some_and(|c| c.is_ascii_digit() || matches!(*c, '@' | '*'))
            {
                let mut buf = [0u8; 4];
                let name = chars[next_i].encode_utf8(&mut buf);
                if let Some(val) = vars.get(name) {
                    append_to_variants(&mut outputs, val, budget)?;
                    i = next_i + 1;
                    continue;
                }
            }
        }
        let mut buf = [0u8; 4];
        append_to_variants(&mut outputs, chars[i].encode_utf8(&mut buf), budget)?;
        i += 1;
    }
    Ok(outputs)
}

/// Expand `$VAR` / `${VAR}` and parameter defaults/modifiers using known shell variable bindings.
pub fn expand_shell_vars(input: &str, vars: &HashMap<String, String>) -> String {
    expand_shell_vars_checked(input, vars).unwrap_or_else(|_| input.to_string())
}

pub(crate) fn expand_shell_vars_checked(
    input: &str,
    vars: &HashMap<String, String>,
) -> Result<String, String> {
    let mut budget = MAX_EXPANSION_BYTES;
    Ok(
        expand_shell_vars_variants_inner(input, vars, 0, &mut budget, false)?
            .into_iter()
            .next()
            .unwrap_or_else(|| input.to_string()),
    )
}

/// Conservative variant-producing variable expansion (e.g. both empty and alternate on unknown `:+`/`+`),
/// failing closed with `Err(...)` if recursion depth or byte budget is exceeded.
pub fn expand_shell_vars_variants_checked(
    input: &str,
    vars: &HashMap<String, String>,
) -> Result<Vec<String>, String> {
    let mut budget = MAX_EXPANSION_BYTES;
    expand_shell_vars_variants_inner(input, vars, 0, &mut budget, true)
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

        let win_toks = tokenize_shell_words_preserving_backslash(r"type .\.env C:\repo\.env");
        assert_eq!(win_toks, vec!["type", r".\.env", r"C:\repo\.env"]);
        assert_eq!(tokenize_shell_words(r"cat .\env"), vec!["cat", ".env"]);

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

    #[test]
    fn hardens_heredocs_process_subst_ansi_c_quotes_wrappers_and_dos_bounds() {
        // 1. Heredoc body quotes do not corrupt outer quote state; unquoted heredoc still extracts `$(...)`.
        let qhd = "true <<'EOF'\n'\nEOF\ncat .env";
        let segs_q = split_shell_segments(qhd);
        assert!(segs_q.iter().any(|s| s == "cat .env"), "segs_q={segs_q:?}");

        let uhd = "cat <<EOF\n'\n$(cat .env)\nEOF";
        let segs_u = split_shell_segments(uhd);
        assert!(segs_u.iter().any(|s| s == "cat .env"), "segs_u={segs_u:?}");

        // Composite / arithmetic / comment / multi-heredoc / `)` boundaries.
        let hd_comp = extract_heredocs("python3 - <<''EOF\nopen('.env')\nEOF");
        assert_eq!(hd_comp.len(), 1);
        let hd_part = extract_heredocs("python3 - <<E'O'F\nopen('.env')\nEOF");
        assert_eq!(hd_part.len(), 1);
        let hd_arith = extract_heredocs(
            "echo ok # <<FAKE\necho $(( 1 << 2 )); cat <<A; (python3 - <<B)\na\nA\nopen('.env')\nB",
        );
        assert_eq!(hd_arith.len(), 2, "hd_arith={hd_arith:?}");
        assert_eq!(hd_arith[0].1, "a");
        assert_eq!(hd_arith[1].1, "open('.env')");

        // 2. Process substitutions retained in outer command segment.
        let proc_segs = split_shell_segments(r#"python3 <(echo "open('.env').read()")"#);
        assert!(
            proc_segs.iter().any(|s| s.starts_with("python3 <(echo")),
            "proc_segs={proc_segs:?}"
        );

        // 3. `$"..."`, `.\'`, `.\"`, inline `\<newline>`, `#` / `case` / `extglob`.
        assert_eq!(
            tokenize_shell_words(r#"$"cat" $".env""#),
            vec!["cat", ".env"]
        );
        assert_eq!(
            tokenize_shell_words(r"cat .\' .env"),
            vec!["cat", ".'", ".env"]
        );
        assert_eq!(
            tokenize_shell_words(r#"cat .\" .env"#),
            vec!["cat", ".\"", ".env"]
        );
        assert_eq!(
            tokenize_shell_words_preserving_backslash(r"cat .\' .env"),
            vec!["cat", ".'", ".env"]
        );

        let cont_sub = split_shell_segments("$\\\n(cat .env)");
        assert!(
            cont_sub.iter().any(|s| s == "cat .env"),
            "cont_sub={cont_sub:?}"
        );

        let case_sub = split_shell_segments("echo \"$(case x in a|b) cat .env ;; esac)\"");
        assert!(
            case_sub.iter().any(|s| s == "cat .env"),
            "case_sub={case_sub:?}"
        );
        let paren_cmt = split_shell_segments("(echo ok)# '\ncat .env");
        assert!(
            paren_cmt.iter().any(|s| s == "cat .env"),
            "paren_cmt={paren_cmt:?}"
        );
        let extglob_segs = split_shell_segments("cat @(safe|.env)");
        assert_eq!(extglob_segs, vec!["cat @(safe|.env)"]);

        // 4. Parameter & brace expansions, quote removal ordering, `:+`, globs, sequences.
        let tok_brace_q = tokenize_shell_words(r#"echo ${UNSET:-"}"} .env"#);
        assert_eq!(tok_brace_q, vec!["echo", "${UNSET:-\"}\"}", ".env"]);

        let empty = HashMap::new();
        let alt_vars = expand_shell_vars_variants_checked("${UNSET:+safe}.env", &empty).unwrap();
        assert!(
            alt_vars.contains(&".env".to_string()),
            "alt_vars={alt_vars:?}"
        );
        assert!(
            alt_vars.contains(&"safe.env".to_string()),
            "alt_vars={alt_vars:?}"
        );

        let mut f_vars = HashMap::new();
        f_vars.insert("F".to_string(), ".en".to_string());
        let qrem_tok = tokenize_shell_words(r#"cat $F""v $F''v $F\v"#);
        assert_eq!(expand_shell_vars(&qrem_tok[1], &f_vars), ".env");
        assert_eq!(expand_shell_vars(&qrem_tok[2], &f_vars), ".env");
        assert_eq!(expand_shell_vars(&qrem_tok[3], &f_vars), ".env");

        let mut g_vars = HashMap::new();
        g_vars.insert("X".to_string(), "/tmp/foo/.env".to_string());
        assert_eq!(expand_shell_vars("${X##*/}", &g_vars), ".env");
        assert_eq!(expand_shell_vars("${X:6+2}", &g_vars), "/.env");

        let seq_toks = tokenize_shell_tokens("cat .e{m..o}v", false);
        assert!(seq_toks[1].brace_variants.contains(&".env".to_string()));

        // 5. Wrapper & bash -c bundled/long flags.
        for (raw, expected) in [
            ("sudo -Eu root cat .env", "cat"),
            ("env -iu PATH cat .env", "cat"),
            ("timeout -vk 5 10 cat .env", "cat"),
            ("stdbuf --output 0 cat .env", "cat"),
            ("exec -ca fake cat .env", "cat"),
            ("f() { cat .env; }", "cat"),
        ] {
            let toks = tokenize_shell_words(raw);
            let uw = unwrap_command_prefix(&toks);
            assert_eq!(toks[uw.verb_idx], expected, "raw={raw}");
        }
        let su_mc = tokenize_shell_words(r#"su root -mc "cat .env""#);
        assert_eq!(
            unwrap_command_prefix(&su_mc).extra_scripts,
            vec!["cat .env"]
        );
        let env_s_pos = tokenize_shell_words("env -S cat .env");
        assert_eq!(
            unwrap_command_prefix(&env_s_pos).extra_scripts,
            vec!["cat .env"]
        );
        let bash_rc = tokenize_shell_words("bash --rcfile /dev/null -eo pipefail -c 'cat .env'");
        assert_eq!(extract_shell_c_script(&bash_rc[1..]), Some("cat .env"));

        // 6. ANSI-C NUL truncation, `\cX`, UTF-8 bytes, octal >=0400, empty `\x`.
        assert_eq!(
            tokenize_shell_words(r"cat $'.env\x00.txt' $'\456env' $'\xc3\xa9' $'\cA' $'\x'"),
            vec!["cat", ".env", ".env", "é", "\x01", "\\x"]
        );

        // 7. Exponential OOM & MAX_LEX_DEPTH fail-closed.
        let mut oom_vars = HashMap::new();
        oom_vars.insert("X".to_string(), "a".repeat(100));
        assert!(
            expand_shell_vars_variants_checked("${X//a/${X//a/${X//a/${X//a/a}}}}", &oom_vars)
                .is_err()
        );

        assert!(
            split_shell_pipelines_checked("$( $( $( $( $( $( $(cat .env) ) ) ) ) ) )").is_err()
        );
        assert!(!is_env_assignment("1=cat"));
        assert_eq!(
            tokenize_shell_words("echo >&0/../.env"),
            vec!["echo", ">", "0/../.env"]
        );

        // 8. `$VAR` boundary preserved before `$'...'`, `$"..."`, and trailing `\<newline>`.
        assert_eq!(
            tokenize_shell_words(r#"cat $F$'\x76' $F$"v" $F$''v $F$""v "$F"$"v" $F\v $F\"#),
            vec![
                "cat", "${F}v", "${F}v", "${F}v", "${F}v", "${F}v", "${F}v", "${F}"
            ]
        );
        assert_eq!(tokenize_shell_words("cat $F\\\n"), vec!["cat", "$F"]);
        let mut f_vars = HashMap::new();
        f_vars.insert("F".to_string(), ".en".to_string());
        for tok in tokenize_shell_words(r#"cat $F$'\x76' $F$"v" $F$''v $F$""v "$F"$"v""#)
            .into_iter()
            .skip(1)
        {
            assert_eq!(
                expand_shell_vars_variants_checked(&tok, &f_vars).unwrap(),
                vec![".env"]
            );
        }
    }

    #[test]
    fn fixes_param_expansion_backticks_heredocs_wrappers_grouping_and_ps_budget() {
        // 1. Bare `{` and `#` inside `${...}` do not break pipeline splitting.
        let p_brace = split_shell_pipelines_checked("echo ${UNSET:-{} ; cat .env; echo }").unwrap();
        assert_eq!(
            p_brace,
            vec![
                vec!["echo ${UNSET:-{}".to_string()],
                vec!["cat .env".to_string()],
                vec!["echo }".to_string()],
            ]
        );
        let p_brace_unbalanced =
            split_shell_pipelines_checked("echo ${UNSET:-{} ; cat .env").unwrap();
        assert_eq!(
            p_brace_unbalanced,
            vec![
                vec!["echo ${UNSET:-{}".to_string()],
                vec!["cat .env".to_string()],
            ]
        );

        let p_hash = split_shell_pipelines_checked("echo ${UNSET:-foo #} ; cat .env").unwrap();
        assert_eq!(
            p_hash,
            vec![
                vec!["echo ${UNSET:-foo #}".to_string()],
                vec!["cat .env".to_string()]
            ]
        );

        let p_sub_hash = split_shell_pipelines_checked("echo $(echo # )\ncat .env)").unwrap();
        assert!(p_sub_hash.iter().flatten().any(|s| s == "cat .env"));

        // 2. Backticks inside `$(...)` inside double quotes & fail-closed on unclosed substitutions.
        let bt_esc =
            split_shell_pipelines_checked(r#"echo "$(echo `echo \'`; cat .env)""#).unwrap();
        assert!(bt_esc.iter().flatten().any(|s| s == "cat .env"));
        let bt_paren =
            split_shell_pipelines_checked(r#"echo "$(echo `echo \)`; cat .env)""#).unwrap();
        assert!(bt_paren.iter().flatten().any(|s| s == "cat .env"));

        assert!(split_shell_pipelines_checked(r#"echo "$(echo $(unclosed)"#).is_err());
        assert!(split_shell_pipelines_checked(r#"echo "${UNSET:-unclosed"#).is_err());
        assert!(split_shell_pipelines_checked("echo `unclosed").is_err());
        assert!(tokenize_shell_tokens_checked(r#"echo "$(unclosed""#, false).is_err());
        assert!(tokenize_shell_tokens_checked(r#"echo "${UNSET:-unclosed""#, false).is_err());
        assert!(tokenize_shell_tokens_checked(r#"echo "`unclosed""#, false).is_err());

        // 3. `$(( ... ) ...)` arithmetic backtracking check (top-level and unquoted heredoc).
        let arith_bt = split_shell_pipelines_checked("echo $((echo 1); cat .env)").unwrap();
        assert!(arith_bt.iter().flatten().any(|s| s == "cat .env"));
        let hd_arith_bt =
            extract_heredocs_checked("cat <<EOF\n$((echo 1); cat .env)\nEOF").unwrap();
        assert!(
            hd_arith_bt.iter().any(|(_, b)| b.contains("cat .env")),
            "expected heredoc extraction for arithmetic backtracking: {hd_arith_bt:?}"
        );

        // 4. Heredoc quoted/ANSI/double-quoted delimiter unescaping and `\r` handling.
        let hd_escaped =
            extract_heredocs_checked("cat <<\"a\\\"b\"\ncat .env\na\"b\ncat .secrets").unwrap();
        assert_eq!(
            hd_escaped,
            vec![("cat <<\"a\\\"b\"".to_string(), "cat .env".to_string())]
        );
        let hd_escaped_dollar =
            extract_heredocs_checked("cat <<$\"a\\\"b\"\ncat .env\na\"b").unwrap();
        assert_eq!(
            hd_escaped_dollar,
            vec![("cat <<$\"a\\\"b\"".to_string(), "cat .env".to_string())]
        );
        let hd_cr = extract_heredocs_checked("cat <<'EOF'\nEOF\r\necho '\nEOF\ncat .env").unwrap();
        assert!(hd_cr[0].1.contains("EOF\r"));
        let p_cr =
            split_shell_pipelines_checked("cat <<'EOF'\nEOF\r\necho '\nEOF\ncat .env").unwrap();
        assert_eq!(p_cr.len(), 2);
        assert_eq!(p_cr[1], vec!["cat .env".to_string()]);
        let p_crlf_unquoted =
            split_shell_pipelines_checked("cat <<EOF\r\nhello\r\nEOF\r\ncat .env").unwrap();
        assert_eq!(p_crlf_unquoted.len(), 2);

        // 5. Parameter expansion default quote / ANSI-C / backslash decoding & inner `"` tracking.
        let empty_vars = HashMap::new();
        assert_eq!(expand_shell_vars("${UNSET:-'.env'}", &empty_vars), ".env");
        assert_eq!(expand_shell_vars("${UNSET:-\".env\"}", &empty_vars), ".env");
        assert_eq!(
            expand_shell_vars(r"${UNSET:-$'\x2eenv'}", &empty_vars),
            ".env"
        );
        assert_eq!(expand_shell_vars(r"${UNSET:-.e\nv}", &empty_vars), ".env");

        let p_inner_q =
            split_shell_pipelines_checked(r#"echo "${UNSET:-"a;b"}" ; cat .env"#).unwrap();
        assert_eq!(
            p_inner_q,
            vec![
                vec![r#"echo "${UNSET:-"a;b"}""#.to_string()],
                vec!["cat .env".to_string()],
            ]
        );
        let w_inner_q =
            tokenize_shell_words_checked(r#"echo "${UNSET:-"hello world"}" .env"#).unwrap();
        assert_eq!(
            w_inner_q,
            vec!["echo", r#"${UNSET:-"hello world"}"#, ".env"]
        );
        assert_eq!(
            expand_shell_vars(r#"${UNSET:-"hello world"}"#, &empty_vars),
            "hello world"
        );

        // 6. Bundled `-oc`/`-oe`/`-ooc`, `bash -C -c`, and `fish -C` (args exclude verb).
        assert_eq!(
            extract_shell_c_script(&[
                "-oc".to_string(),
                "errexit".to_string(),
                "cat .env".to_string(),
            ]),
            Some("cat .env")
        );
        assert_eq!(
            extract_shell_c_script(&[
                "-oe".to_string(),
                "errexit".to_string(),
                "-c".to_string(),
                "cat .env".to_string(),
            ]),
            Some("cat .env")
        );
        assert_eq!(
            extract_shell_c_script(&[
                "-ooc".to_string(),
                "errexit".to_string(),
                "nounset".to_string(),
                "cat .env".to_string(),
            ]),
            Some("cat .env")
        );
        assert_eq!(
            extract_shell_c_script(&[
                "-o".to_string(),
                "errexit".to_string(),
                "-c".to_string(),
                "cat .env".to_string()
            ]),
            Some("cat .env")
        );
        assert_eq!(
            extract_shell_c_script(&["-C".to_string(), "-c".to_string(), "cat .env".to_string()]),
            Some("cat .env")
        );
        assert_eq!(
            extract_shell_c_script(&["-C".to_string(), ".env".to_string()]),
            None
        );
        assert_eq!(
            extract_shell_c_scripts_with_pos(
                Some("fish"),
                &[
                    "-C".to_string(),
                    "cat .env".to_string(),
                    "-c".to_string(),
                    "cat .secrets".to_string(),
                ]
            ),
            vec![("cat .secrets", [].as_slice()), ("cat .env", [].as_slice())]
        );

        // 7. `unwrap_command_prefix`: taskset, script, su, env -S, function def, coproc, xargs.
        let ts_toks = tokenize_shell_words("taskset -c 0 xxd .env");
        let ts_unwrapped = unwrap_command_prefix(&ts_toks);
        assert_eq!(ts_toks[ts_unwrapped.verb_idx], "xxd");
        let ts_dd = tokenize_shell_words("taskset -c 0 dd if=.env");
        assert_eq!(ts_dd[unwrap_command_prefix(&ts_dd).verb_idx], "dd");
        let ts_cd = tokenize_shell_words("taskset -c 0 cd ~/.aws");
        assert_eq!(ts_cd[unwrap_command_prefix(&ts_cd).verb_idx], "cd");

        let scr_toks = tokenize_shell_words(r#"script -q -t -c "cat .env" /dev/null"#);
        let scr_unwrapped = unwrap_command_prefix(&scr_toks);
        assert!(scr_unwrapped.extra_scripts.iter().any(|s| s == "cat .env"));
        assert!(scr_unwrapped.write_targets.iter().any(|w| w == "/dev/null"));

        let su_dashdash = tokenize_shell_words(r#"su root -- -c "cat .env""#);
        let su_dd_unwrapped = unwrap_command_prefix(&su_dashdash);
        assert!(
            su_dd_unwrapped
                .extra_scripts
                .iter()
                .any(|s| s == "cat .env")
        );
        let su_sess = tokenize_shell_words(r#"su root --session-command "cat .env""#);
        let su_sess_unwrapped = unwrap_command_prefix(&su_sess);
        assert!(
            su_sess_unwrapped
                .extra_scripts
                .iter()
                .any(|s| s == "cat .env")
        );

        let env_s = tokenize_shell_words(r"env -S 'cat\_.env\c_ignored'");
        let env_s_unwrapped = unwrap_command_prefix(&env_s);
        assert!(
            env_s_unwrapped
                .extra_scripts
                .iter()
                .any(|s| s == "cat .env")
        );

        let fn_toks = tokenize_shell_words("f () { cat .env; }");
        let fn_unwrapped = unwrap_command_prefix(&fn_toks);
        assert_eq!(fn_toks[fn_unwrapped.verb_idx], "cat");

        let cp_toks = tokenize_shell_words("coproc P { cat .env; }");
        let cp_unwrapped = unwrap_command_prefix(&cp_toks);
        assert_eq!(cp_toks[cp_unwrapped.verb_idx], "cat");

        let x_toks = tokenize_shell_words("xargs sh -c 'cat .env'");
        let x_unwrapped = unwrap_command_prefix(&x_toks);
        assert_eq!(x_toks[x_unwrapped.verb_idx], "xargs");
        assert!(
            x_unwrapped
                .extra_scripts
                .iter()
                .any(|s| s.contains("sh -c"))
        );

        // 8. `expand_brace_sequence` with i64::MIN step must not panic.
        let num_min_step = tokenize_shell_tokens("echo {1..2..-9223372036854775808}", false);
        assert_eq!(num_min_step[1].brace_variants, vec!["1"]);
        let alpha_min_step = tokenize_shell_tokens("echo {a..c..-9223372036854775808}", false);
        assert_eq!(alpha_min_step[1].brace_variants, vec!["a"]);

        // 9. Grouping `(` / `)` stripped cleanly without gluing `)` to verb, preserving extglob & f().
        let sub_p = split_shell_pipelines_checked(r#"(echo "cat .env" | bash)"#).unwrap();
        assert_eq!(tokenize_shell_words(&sub_p[0][0]), vec!["echo", "cat .env"]);
        assert_eq!(tokenize_shell_words(&sub_p[0][1]), vec!["bash"]);
        assert_eq!(
            tokenize_shell_words("cat @(safe|.env) @(a|*(b))"),
            vec!["cat", "@(safe|.env)", "@(a|*(b))"]
        );

        // 10. `case` (`\n` and `in(`) and `for ((...<<...))`, plus `>& <space> <target>`.
        let p_case_nl = split_shell_pipelines_checked("case x\nin\na) cat .env ;; esac").unwrap();
        assert!(p_case_nl.iter().flatten().any(|s| s.contains("cat .env")));
        let p_case_tight = split_shell_pipelines_checked("case x in(a) cat .env ;; esac").unwrap();
        assert!(
            p_case_tight
                .iter()
                .flatten()
                .any(|s| s.contains("cat .env"))
        );
        let p_for_shift =
            split_shell_pipelines_checked("for (( i=0; i<1<<1; i++ )); do\ncat .env\ndone")
                .unwrap();
        assert!(p_for_shift.iter().flatten().any(|s| s.contains("cat .env")));

        let redir_sp = tokenize_shell_tokens("echo x >& .appsec-audit/pwn", false);
        assert_eq!(
            redir_sp.iter().map(|t| t.text.as_str()).collect::<Vec<_>>(),
            vec!["echo", "x", ">", ".appsec-audit/pwn"]
        );
        assert_eq!(
            tokenize_shell_words("echo x >& .env"),
            vec!["echo", "x", ">", ".env"]
        );

        // 11. PowerShell ScanBudget & comment handling inside `$(...)`, plus checked wrappers & hex math.
        let deep_ps = "$(".repeat(120);
        assert!(split_powershell_pipelines_checked(&deep_ps).is_err());
        let ps_comment =
            split_powershell_pipelines_checked("Write-Output $(# comment )\nGet-Content .env)")
                .unwrap();
        assert!(
            ps_comment
                .iter()
                .flatten()
                .any(|s| s.contains("Get-Content .env"))
        );

        assert!(split_shell_segments_checked("echo $(").is_err());
        assert!(tokenize_shell_words_checked(r#"echo "$(unclosed""#).is_err());
        assert!(tokenize_shell_words_preserving_backslash_checked(r#"echo "$(unclosed""#).is_err());
        assert!(extract_heredocs_checked("echo $(").is_err());
        let deep_var = format!("{}x{}", "${UNSET:-".repeat(30), "}".repeat(30));
        assert!(expand_shell_vars_checked(&deep_var, &empty_vars).is_err());

        assert_eq!(eval_arith_expr("0x10", &empty_vars), Some(16));
        let mut hex_vars = HashMap::new();
        hex_vars.insert("X".to_string(), ".env_secret".to_string());
        assert_eq!(expand_shell_vars("${X:0:0x4}", &hex_vars), ".env");
    }
}
