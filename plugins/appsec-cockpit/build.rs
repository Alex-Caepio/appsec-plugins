use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
};

const CSS_MARKER: &str = "/* __COCKPIT_CSS__ */";
const JS_MARKER: &str = "/* __COCKPIT_JS__ */";

// Deterministic module concatenation order inside shell.html's single IIFE.
const JS_MODULES: &[&str] = &[
    "src/mcp/cockpit/js/core/state.js",
    "src/mcp/cockpit/js/core/dom_utils.js",
    "src/mcp/cockpit/js/core/host_rpc.js",
    "src/mcp/cockpit/js/core/data_sync.js",
    "src/mcp/cockpit/js/core/palette.js",
    "src/mcp/cockpit/js/diff.js",
    "src/mcp/cockpit/js/tabs/overview.js",
    "src/mcp/cockpit/js/tabs/findings.js",
    "src/mcp/cockpit/js/tabs/crosswalk.js",
    "src/mcp/cockpit/js/tabs/remediation.js",
    "src/mcp/cockpit/js/tabs/audits.js",
    "src/mcp/cockpit/js/tabs/portfolio.js",
    "src/mcp/cockpit/js/init.js",
];

fn join_rel_parts(rel: &str) -> PathBuf {
    rel.split('/')
        .fold(PathBuf::new(), |acc, part| acc.join(part))
}

fn collect_cockpit_entries(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed reading directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|e| panic!("failed reading directory entry in {}: {e}", dir.display()));
        let path = entry.path();
        out.push(path.clone());
        if path.is_dir() {
            collect_cockpit_entries(&path, out);
        }
    }
}

fn collect_js_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed reading JS directory {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|e| panic!("failed reading directory entry in {}: {e}", dir.display()));
        let path = entry.path();
        if path.is_dir() {
            collect_js_files(&path, out);
        } else if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("js"))
        {
            out.push(path);
        }
    }
}

fn read_nonempty_trimmed(path: &Path) -> String {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    assert!(
        !trimmed.trim().is_empty(),
        "cockpit asset {} must not be empty",
        path.display()
    );
    trimmed.to_owned()
}

/// Strip CSS comments (outside quotes), leading/trailing line whitespace, and blank lines
/// while keeping internal declaration spacing (e.g. `overflow-wrap: break-word; word-break: normal;`) intact.
fn minify_css(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut no_comments = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
            no_comments.push_str(&src[i..i + ch_len]);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += ch_len;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            no_comments.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let prev_is_space = no_comments
                .as_bytes()
                .last()
                .is_none_or(|&c| c.is_ascii_whitespace());
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            let next_is_space = bytes.get(i).is_none_or(|&c| c.is_ascii_whitespace());
            if !prev_is_space && !next_is_space {
                no_comments.push(' ');
            }
            continue;
        }
        let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
        no_comments.push_str(&src[i..i + ch_len]);
        i += ch_len;
    }

    let mut out = String::with_capacity(no_comments.len());
    for line in no_comments.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            out.push_str(trimmed);
            out.push('\n');
        }
    }
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsLexState {
    Normal,
    SingleQuote { escaped: bool },
    DoubleQuote { escaped: bool },
    TemplateText { escaped: bool },
    Regex { escaped: bool, in_class: bool },
    LineComment,
    BlockComment,
}

fn is_js_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_js_ident_continue(b: u8) -> bool {
    is_js_ident_start(b) || b.is_ascii_digit()
}

fn is_js_operator_merge_char(b: u8) -> bool {
    matches!(
        b,
        b'+' | b'-'
            | b'*'
            | b'/'
            | b'%'
            | b'='
            | b'!'
            | b'<'
            | b'>'
            | b'&'
            | b'|'
            | b'^'
            | b'~'
            | b'?'
            | b'.'
            | b':'
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParenKind {
    Normal,
    ControlHeader,
    FuncExprParams,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceKind {
    Block,
    Expr,
}

fn keyword_allows_regex(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "throw"
            | "case"
            | "default"
            | "delete"
            | "void"
            | "typeof"
            | "in"
            | "instanceof"
            | "new"
            | "else"
            | "do"
            | "yield"
            | "await"
            | "of"
    )
}

/// Strip comments, safe leading/trailing indentation on normal code lines, and empty lines from JS
/// without altering multiline template literals, strings, regex literals, or ASI line boundaries.
fn minify_js(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut state = JsLexState::Normal;
    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut paren_stack: Vec<ParenKind> = Vec::new();
    let mut brace_stack: Vec<BraceKind> = Vec::new();
    let mut regex_allowed = true;
    let mut after_dot = false;
    let mut pending_control_paren = false;
    let mut in_fn_expr_header = false;
    let mut next_brace_is_expr = false;
    let mut ternary_depth = 0usize;

    let mut line_buf = String::new();
    let mut line_started_normal = true;
    let mut prev_line_continued = false;
    let mut i = 0usize;

    let flush_line = |buf: &mut String,
                      started_normal: bool,
                      ended_safe: bool,
                      prev_cont: bool,
                      out_str: &mut String| {
        let can_trim_start = started_normal && !prev_cont;
        let slice = match (can_trim_start, ended_safe) {
            (true, true) => buf.trim_matches([' ', '\t']),
            (true, false) => buf.trim_start_matches([' ', '\t']),
            (false, true) => buf.trim_end_matches([' ', '\t']),
            (false, false) => buf.as_str(),
        };
        if !slice.is_empty() || !started_normal {
            if !out_str.is_empty() {
                out_str.push('\n');
            }
            out_str.push_str(slice);
        }
        buf.clear();
    };

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\n' {
            let ended_cont = matches!(
                state,
                JsLexState::SingleQuote { escaped: true }
                    | JsLexState::DoubleQuote { escaped: true }
            );
            let ended_safe = matches!(
                state,
                JsLexState::Normal | JsLexState::LineComment | JsLexState::BlockComment
            ) && !ended_cont;
            flush_line(
                &mut line_buf,
                line_started_normal,
                ended_safe,
                prev_line_continued,
                &mut out,
            );
            if state == JsLexState::LineComment {
                state = JsLexState::Normal;
            }
            line_started_normal = state == JsLexState::Normal;
            prev_line_continued = ended_cont;
            i += 1;
            continue;
        }

        match state {
            JsLexState::LineComment => {
                i += 1;
            }
            JsLexState::BlockComment => {
                if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    state = JsLexState::Normal;
                    let prev_b = line_buf.as_bytes().last().copied();
                    let next_b = bytes.get(i + 2).copied();
                    let need_space = match (prev_b, next_b) {
                        (Some(pb), Some(nb)) => {
                            (is_js_ident_continue(pb) && is_js_ident_continue(nb))
                                || (is_js_operator_merge_char(pb) && is_js_operator_merge_char(nb))
                        }
                        _ => false,
                    };
                    if need_space {
                        line_buf.push(' ');
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            JsLexState::SingleQuote { escaped } => {
                let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                line_buf.push_str(&src[i..i + ch_len]);
                if escaped {
                    state = JsLexState::SingleQuote { escaped: false };
                } else if b == b'\\' {
                    state = JsLexState::SingleQuote { escaped: true };
                } else if b == b'\'' {
                    state = JsLexState::Normal;
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                }
                i += ch_len;
            }
            JsLexState::DoubleQuote { escaped } => {
                let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                line_buf.push_str(&src[i..i + ch_len]);
                if escaped {
                    state = JsLexState::DoubleQuote { escaped: false };
                } else if b == b'\\' {
                    state = JsLexState::DoubleQuote { escaped: true };
                } else if b == b'"' {
                    state = JsLexState::Normal;
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                }
                i += ch_len;
            }
            JsLexState::TemplateText { escaped } => {
                if escaped {
                    let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                    line_buf.push_str(&src[i..i + ch_len]);
                    state = JsLexState::TemplateText { escaped: false };
                    i += ch_len;
                } else if b == b'\\' {
                    line_buf.push('\\');
                    state = JsLexState::TemplateText { escaped: true };
                    i += 1;
                } else if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                    line_buf.push_str("${");
                    template_brace_depths.push(0);
                    state = JsLexState::Normal;
                    regex_allowed = true;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = true;
                    i += 2;
                } else if b == b'`' {
                    line_buf.push('`');
                    state = JsLexState::Normal;
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                    i += 1;
                } else {
                    let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                    line_buf.push_str(&src[i..i + ch_len]);
                    i += ch_len;
                }
            }
            JsLexState::Regex { escaped, in_class } => {
                let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
                line_buf.push_str(&src[i..i + ch_len]);
                if escaped {
                    state = JsLexState::Regex {
                        escaped: false,
                        in_class,
                    };
                } else if b == b'\\' {
                    state = JsLexState::Regex {
                        escaped: true,
                        in_class,
                    };
                } else if b == b'[' && !in_class {
                    state = JsLexState::Regex {
                        escaped: false,
                        in_class: true,
                    };
                } else if b == b']' && in_class {
                    state = JsLexState::Regex {
                        escaped: false,
                        in_class: false,
                    };
                } else if b == b'/' && !in_class {
                    state = JsLexState::Normal;
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                }
                i += ch_len;
            }
            JsLexState::Normal => {
                if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                    state = JsLexState::LineComment;
                    i += 2;
                    continue;
                }
                if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    state = JsLexState::BlockComment;
                    i += 2;
                    continue;
                }
                if b == b'\'' {
                    line_buf.push('\'');
                    state = JsLexState::SingleQuote { escaped: false };
                    i += 1;
                    continue;
                }
                if b == b'"' {
                    line_buf.push('"');
                    state = JsLexState::DoubleQuote { escaped: false };
                    i += 1;
                    continue;
                }
                if b == b'`' {
                    line_buf.push('`');
                    state = JsLexState::TemplateText { escaped: false };
                    i += 1;
                    continue;
                }
                if b == b'/' {
                    line_buf.push('/');
                    if regex_allowed {
                        state = JsLexState::Regex {
                            escaped: false,
                            in_class: false,
                        };
                    } else {
                        regex_allowed = true;
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        next_brace_is_expr = true;
                    }
                    i += 1;
                    continue;
                }
                if b == b' ' || b == b'\t' {
                    line_buf.push(b as char);
                    i += 1;
                    continue;
                }
                if is_js_ident_start(b) {
                    let start = i;
                    while i < bytes.len() && is_js_ident_continue(bytes[i]) {
                        i += 1;
                    }
                    let word = &src[start..i];
                    line_buf.push_str(word);
                    if after_dot {
                        regex_allowed = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        next_brace_is_expr = false;
                    } else {
                        regex_allowed = keyword_allows_regex(word);
                        pending_control_paren = matches!(word, "if" | "while" | "for" | "with")
                            || (word == "await" && pending_control_paren);
                        if word == "function" && next_brace_is_expr {
                            in_fn_expr_header = true;
                        } else if in_fn_expr_header && word != "function" {
                            // Keep `in_fn_expr_header` through optional function-expression identifier.
                        } else {
                            in_fn_expr_header = false;
                        }
                        next_brace_is_expr = (word == "async" && next_brace_is_expr)
                            || (keyword_allows_regex(word)
                                && !matches!(word, "else" | "do" | "default"));
                    }
                    after_dot = false;
                    continue;
                }
                if b.is_ascii_digit() {
                    let start = i;
                    while i < bytes.len()
                        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.'))
                    {
                        i += 1;
                    }
                    line_buf.push_str(&src[start..i]);
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                    continue;
                }
                if (b == b'+' && bytes.get(i + 1) == Some(&b'+'))
                    || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
                {
                    line_buf.push(b as char);
                    line_buf.push(b as char);
                    regex_allowed = false;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                    i += 2;
                    continue;
                }
                if b == b'=' && bytes.get(i + 1) == Some(&b'>') {
                    line_buf.push_str("=>");
                    regex_allowed = true;
                    after_dot = false;
                    pending_control_paren = false;
                    in_fn_expr_header = false;
                    next_brace_is_expr = false;
                    i += 2;
                    continue;
                }
                line_buf.push(b as char);
                match b {
                    b'.' => {
                        after_dot = true;
                        regex_allowed = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        next_brace_is_expr = false;
                    }
                    b'(' => {
                        let p_kind = if pending_control_paren {
                            ParenKind::ControlHeader
                        } else if in_fn_expr_header {
                            ParenKind::FuncExprParams
                        } else {
                            ParenKind::Normal
                        };
                        paren_stack.push(p_kind);
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = true;
                    }
                    b')' => {
                        let popped = paren_stack.pop();
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        match popped {
                            Some(ParenKind::ControlHeader) => {
                                regex_allowed = true;
                                next_brace_is_expr = false;
                            }
                            Some(ParenKind::FuncExprParams) => {
                                regex_allowed = false;
                                next_brace_is_expr = true;
                            }
                            _ => {
                                regex_allowed = false;
                                next_brace_is_expr = false;
                            }
                        }
                    }
                    b'[' => {
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = true;
                    }
                    b']' => {
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = false;
                        next_brace_is_expr = false;
                    }
                    b'{' => {
                        if let Some(depth) = template_brace_depths.last_mut() {
                            *depth += 1;
                        }
                        brace_stack.push(if next_brace_is_expr {
                            BraceKind::Expr
                        } else {
                            BraceKind::Block
                        });
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = false;
                    }
                    b'}' => {
                        let closed_template_expr = template_brace_depths.last() == Some(&0);
                        if closed_template_expr {
                            template_brace_depths.pop();
                            state = JsLexState::TemplateText { escaped: false };
                            regex_allowed = false;
                            next_brace_is_expr = false;
                        } else {
                            if let Some(d) = template_brace_depths.last_mut() {
                                *d -= 1;
                            }
                            let b_kind = brace_stack.pop().unwrap_or(BraceKind::Block);
                            regex_allowed = b_kind == BraceKind::Block;
                            next_brace_is_expr = false;
                        }
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                    }
                    b'?' => {
                        if bytes.get(i + 1) == Some(&b'?') {
                            line_buf.push('?');
                            i += 1;
                            after_dot = false;
                            pending_control_paren = false;
                            in_fn_expr_header = false;
                            regex_allowed = true;
                            next_brace_is_expr = true;
                        } else if bytes.get(i + 1) == Some(&b'.')
                            && !bytes.get(i + 2).is_some_and(u8::is_ascii_digit)
                        {
                            line_buf.push('.');
                            i += 1;
                            after_dot = true;
                            pending_control_paren = false;
                            in_fn_expr_header = false;
                            regex_allowed = false;
                            next_brace_is_expr = false;
                        } else {
                            ternary_depth += 1;
                            after_dot = false;
                            pending_control_paren = false;
                            in_fn_expr_header = false;
                            regex_allowed = true;
                            next_brace_is_expr = true;
                        }
                    }
                    b'*' => {
                        after_dot = false;
                        if in_fn_expr_header {
                            regex_allowed = false;
                            next_brace_is_expr = false;
                        } else {
                            pending_control_paren = false;
                            regex_allowed = true;
                            next_brace_is_expr = true;
                        }
                    }
                    b':' => {
                        let in_expr_colon = if ternary_depth > 0 {
                            ternary_depth -= 1;
                            true
                        } else {
                            brace_stack.last() == Some(&BraceKind::Expr) || !paren_stack.is_empty()
                        };
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = in_expr_colon;
                    }
                    b';' => {
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = false;
                        ternary_depth = 0;
                    }
                    _ => {
                        after_dot = false;
                        pending_control_paren = false;
                        in_fn_expr_header = false;
                        regex_allowed = true;
                        next_brace_is_expr = true;
                    }
                }
                i += 1;
            }
        }
    }

    if !line_buf.is_empty() {
        let ended_safe = matches!(
            state,
            JsLexState::Normal | JsLexState::LineComment | JsLexState::BlockComment
        );
        flush_line(
            &mut line_buf,
            line_started_normal,
            ended_safe,
            prev_line_continued,
            &mut out,
        );
    }
    out
}

fn assemble_html(shell: &str, shell_path: &Path, css: &str, js: &str) -> String {
    assert_eq!(
        shell.matches(CSS_MARKER).count(),
        1,
        "{} must contain `{CSS_MARKER}` exactly once",
        shell_path.display()
    );
    assert_eq!(
        shell.matches(JS_MARKER).count(),
        1,
        "{} must contain `{JS_MARKER}` exactly once",
        shell_path.display()
    );

    let css_pos = shell.find(CSS_MARKER).expect("checked CSS marker count");
    let js_pos = shell.find(JS_MARKER).expect("checked JS marker count");
    assert!(
        css_pos < js_pos,
        "{} must place `{CSS_MARKER}` before `{JS_MARKER}`",
        shell_path.display()
    );

    let mut out = String::with_capacity(shell.len() + css.len() + js.len());
    out.push_str(&shell[..css_pos]);
    out.push_str(css);
    out.push_str(&shell[css_pos + CSS_MARKER.len()..js_pos]);
    out.push_str(js);
    out.push_str(&shell[js_pos + JS_MARKER.len()..]);
    out
}

fn is_html_tag_terminator(b: Option<u8>) -> bool {
    b.is_none_or(|c| c == b'>' || c == b'/' || c.is_ascii_whitespace())
}

fn contains_closing_tag(lower_slice: &str, close_prefix: &str) -> bool {
    let bytes = lower_slice.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower_slice[pos..].find(close_prefix) {
        let after = pos + rel + close_prefix.len();
        if is_html_tag_terminator(bytes.get(after).copied()) {
            return true;
        }
        pos = after;
    }
    false
}

fn decode_html_entities(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if bytes.get(i + 1) == Some(&b'#') {
                let is_hex = matches!(bytes.get(i + 2), Some(b'x' | b'X'));
                let mut j = i + if is_hex { 3 } else { 2 };
                let start_digits = j;
                let radix = if is_hex { 16u32 } else { 10u32 };
                let mut code = 0u32;
                while j < bytes.len() {
                    let Some(d) = (bytes[j] as char).to_digit(radix) else {
                        break;
                    };
                    code = code.saturating_mul(radix).saturating_add(d);
                    if code > 0x10_FFFF {
                        code = 0x11_0000;
                    }
                    j += 1;
                }
                if j > start_digits {
                    let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                    if ch != '\0' {
                        out.push(ch);
                    }
                    if bytes.get(j) == Some(&b';') {
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            } else if let Some(semi_rel) = input[i + 1..].find(';')
                && semi_rel > 0
                && semi_rel <= 12
            {
                let name = &input[i + 1..i + 1 + semi_rel];
                if name.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    let decoded = match name.to_ascii_lowercase().as_str() {
                        "colon" => Some(':'),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "tab" => Some('\t'),
                        "newline" => Some('\n'),
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "nbsp" => Some(' '),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        "commat" => Some('@'),
                        "hyphen" | "dash" => Some('-'),
                        "semi" => Some(';'),
                        "period" => Some('.'),
                        "comma" => Some(','),
                        _ => None,
                    };
                    if let Some(ch) = decoded {
                        out.push(ch);
                        i = i + 1 + semi_rel + 1;
                        continue;
                    }
                }
            }
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn normalize_css_for_check(css: &str) -> String {
    let bytes = css.as_bytes();
    let mut no_comments = String::with_capacity(css.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            let ch_len = css[i..].chars().next().map_or(1, char::len_utf8);
            no_comments.push_str(&css[i..i + ch_len]);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            i += ch_len;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            no_comments.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            no_comments.push(' ');
            continue;
        }
        let ch_len = css[i..].chars().next().map_or(1, char::len_utf8);
        no_comments.push_str(&css[i..i + ch_len]);
        i += ch_len;
    }

    let nc_bytes = no_comments.as_bytes();
    let mut out = String::with_capacity(no_comments.len());
    let mut j = 0usize;
    while j < nc_bytes.len() {
        if nc_bytes[j] == b'\\' && j + 1 < nc_bytes.len() {
            let next = nc_bytes[j + 1];
            if next.is_ascii_hexdigit() {
                let mut end = j + 2;
                while end < nc_bytes.len() && end - (j + 1) < 6 && nc_bytes[end].is_ascii_hexdigit()
                {
                    end += 1;
                }
                if let Ok(code) = u32::from_str_radix(&no_comments[j + 1..end], 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    if ch != '\0' {
                        out.push(ch);
                    }
                    if nc_bytes.get(end).is_some_and(u8::is_ascii_whitespace) {
                        end += 1;
                    }
                    j = end;
                    continue;
                }
            } else if next != b'\n' && next != b'\r' {
                let ch_len = no_comments[j + 1..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                out.push_str(&no_comments[j + 1..j + 1 + ch_len]);
                j += 1 + ch_len;
                continue;
            }
        }
        let ch_len = no_comments[j..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&no_comments[j..j + ch_len]);
        j += ch_len;
    }
    out.to_ascii_lowercase()
}

fn verify_css_invariants(raw_css: &str, context: &str) {
    let norm = normalize_css_for_check(raw_css);
    let compact: String = norm
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    for forbidden in [
        "url(",
        "@import",
        "//",
        "http:",
        "https:",
        "ws:",
        "wss:",
        "data:",
        "javascript:",
        "vbscript:",
    ] {
        assert!(
            !norm.contains(forbidden) && !compact.contains(forbidden),
            "assembled cockpit CSS ({context}) must not contain `{forbidden}`"
        );
    }
    assert!(
        !compact.contains("word-break:break-word"),
        "assembled cockpit HTML must not contain `word-break: break-word`"
    );
    assert!(
        !compact.contains("word-break:break-all"),
        "assembled cockpit HTML must not contain `word-break: break-all`"
    );
}

#[derive(Clone, Copy)]
enum HtmlAttrState {
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    QuotedValue(u8),
    UnquotedValue,
}

fn scan_html_tag(tag_source: &str, lt: usize) -> (Option<usize>, Vec<String>) {
    let bytes = tag_source.as_bytes();
    let mut i = lt + 1;
    if bytes.get(i) == Some(&b'/') {
        i += 1;
    }
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    let mut state = HtmlAttrState::BeforeAttrName;
    let mut attr_name_start = 0usize;
    let mut attr_name_end = 0usize;
    let mut val_start = 0usize;
    let mut styles = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        match state {
            HtmlAttrState::BeforeAttrName => {
                if b == b'>' {
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() || b == b'/' {
                    i += 1;
                } else {
                    attr_name_start = i;
                    attr_name_end = i + 1;
                    state = HtmlAttrState::AttrName;
                    i += 1;
                }
            }
            HtmlAttrState::AttrName => {
                if b == b'>' {
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() {
                    state = HtmlAttrState::AfterAttrName;
                } else if b == b'=' {
                    state = HtmlAttrState::BeforeAttrValue;
                } else if b == b'/' {
                    state = HtmlAttrState::BeforeAttrName;
                } else {
                    attr_name_end = i + 1;
                }
                i += 1;
            }
            HtmlAttrState::AfterAttrName => {
                if b == b'>' {
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'=' {
                    state = HtmlAttrState::BeforeAttrValue;
                    i += 1;
                } else if b == b'/' {
                    state = HtmlAttrState::BeforeAttrName;
                    i += 1;
                } else {
                    attr_name_start = i;
                    attr_name_end = i + 1;
                    state = HtmlAttrState::AttrName;
                    i += 1;
                }
            }
            HtmlAttrState::BeforeAttrValue => {
                if b == b'>' {
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() {
                    i += 1;
                } else if b == b'\'' || b == b'"' {
                    val_start = i + 1;
                    state = HtmlAttrState::QuotedValue(b);
                    i += 1;
                } else {
                    val_start = i;
                    state = HtmlAttrState::UnquotedValue;
                    i += 1;
                }
            }
            HtmlAttrState::QuotedValue(q) => {
                if b == q {
                    if tag_source[attr_name_start..attr_name_end].eq_ignore_ascii_case("style") {
                        styles.push(tag_source[val_start..i].to_string());
                    }
                    state = HtmlAttrState::BeforeAttrName;
                }
                i += 1;
            }
            HtmlAttrState::UnquotedValue => {
                if b == b'>' {
                    if tag_source[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
                        && i > val_start
                    {
                        styles.push(tag_source[val_start..i].to_string());
                    }
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() {
                    if tag_source[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
                        && i > val_start
                    {
                        styles.push(tag_source[val_start..i].to_string());
                    }
                    state = HtmlAttrState::BeforeAttrName;
                }
                i += 1;
            }
        }
    }
    if let HtmlAttrState::QuotedValue(_) | HtmlAttrState::UnquotedValue = state
        && tag_source[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
        && bytes.len() > val_start
    {
        styles.push(tag_source[val_start..].to_string());
    }
    (None, styles)
}

fn find_html_comment_end(s: &str, lt: usize) -> Option<usize> {
    let after = s.get(lt + 4..)?;
    if after.starts_with('>') {
        return Some(lt + 5);
    }
    if after.starts_with("->") {
        return Some(lt + 6);
    }
    let end_std = after.find("-->").map(|r| lt + 4 + r + 3);
    let end_bang = after.find("--!>").map(|r| lt + 4 + r + 4);
    match (end_std, end_bang) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn contains_data_uri_literal(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("data:") {
        let start = pos + rel;
        let prev_ok = start == 0
            || !bytes[start - 1].is_ascii_alphanumeric()
                && bytes[start - 1] != b'_'
                && bytes[start - 1] != b'$';
        if prev_ok {
            let raw_after = &bytes[start + "data:".len()..];
            let trim_idx = raw_after
                .iter()
                .position(|b| !b.is_ascii_whitespace() && !b.is_ascii_control())
                .unwrap_or(raw_after.len());
            let after = &raw_after[trim_idx..];
            if after.first().is_some_and(|&b| b == b',' || b == b';') {
                return true;
            }
            let mut k = 0usize;
            while k < after.len()
                && (after[k].is_ascii_alphanumeric()
                    || matches!(
                        after[k],
                        b'+' | b'-' | b'.' | b'_' | b'!' | b'#' | b'$' | b'&' | b'^'
                    ))
            {
                k += 1;
            }
            if k > 0 && after.get(k) == Some(&b'/') {
                return true;
            }
        }
        pos = start + "data:".len();
    }
    false
}

fn verify_html_tag_invariants(raw_tag: &str, inline_styles: Vec<String>) {
    let decoded = decode_html_entities(raw_tag).to_ascii_lowercase();
    let compact: String = decoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
        .collect();
    for forbidden in [
        "http://",
        "https://",
        "http:",
        "https:",
        "ws://",
        "wss://",
        "ws:",
        "wss:",
        "javascript:",
        "vbscript:",
        "data:",
        "//",
    ] {
        assert!(
            !decoded.contains(forbidden) && !compact.contains(forbidden),
            "assembled cockpit HTML tag must not contain `{forbidden}`"
        );
    }
    for raw_style in inline_styles {
        let decoded_style = decode_html_entities(&raw_style);
        verify_css_invariants(&decoded_style, "inline style attribute");
    }
}

fn verify_shell_markup_invariants(shell: &str) {
    let bytes = shell.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_lt) = shell[i..].find('<') else {
            break;
        };
        let lt = i + rel_lt;
        if shell[lt..].starts_with("<!--") {
            if let Some(end) = find_html_comment_end(shell, lt) {
                i = end;
                continue;
            }
            break;
        }
        let next = bytes.get(lt + 1).copied();
        if next == Some(b'!') {
            if let Some(gt_rel) = shell[lt + 2..].find('>') {
                let tag_end = lt + 2 + gt_rel;
                verify_html_tag_invariants(&shell[lt..=tag_end], Vec::new());
                i = tag_end + 1;
            } else {
                verify_html_tag_invariants(&shell[lt..], Vec::new());
                break;
            }
        } else if next == Some(b'/') {
            if bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                let (tag_end, styles) = scan_html_tag(shell, lt);
                if let Some(end) = tag_end {
                    verify_html_tag_invariants(&shell[lt..=end], styles);
                    i = end + 1;
                } else {
                    verify_html_tag_invariants(&shell[lt..], styles);
                    break;
                }
            } else if let Some(gt_rel) = shell[lt + 2..].find('>') {
                let tag_end = lt + 2 + gt_rel;
                verify_html_tag_invariants(&shell[lt..=tag_end], Vec::new());
                i = tag_end + 1;
            } else {
                verify_html_tag_invariants(&shell[lt..], Vec::new());
                break;
            }
        } else if next.is_some_and(|b| b.is_ascii_alphabetic()) {
            let (tag_end, styles) = scan_html_tag(shell, lt);
            if let Some(end) = tag_end {
                verify_html_tag_invariants(&shell[lt..=end], styles);
                i = end + 1;
            } else {
                verify_html_tag_invariants(&shell[lt..], styles);
                break;
            }
        } else {
            i = lt + 1;
        }
    }
}

fn verify_invariants(assembled: &str, shell: &str, css: &str, js_bundle: &str) {
    let lower = assembled.to_ascii_lowercase();
    for forbidden in [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "javascript:",
        "vbscript:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "assembled cockpit HTML must not contain `{forbidden}`"
        );
    }
    verify_css_invariants(css, "styles.css");
    verify_shell_markup_invariants(shell);
    assert!(
        !contains_data_uri_literal(js_bundle),
        "assembled cockpit script must not contain `data:` URI literals"
    );
    assert!(
        assembled.contains("overflow-wrap: break-word; word-break: normal;"),
        "assembled cockpit HTML must preserve `overflow-wrap: break-word; word-break: normal;`"
    );
    assert!(
        assembled.contains("__APPSEC_VERSION__"),
        "assembled cockpit HTML must preserve `__APPSEC_VERSION__` placeholder"
    );
    assert!(
        !assembled.contains(CSS_MARKER) && !assembled.contains(JS_MARKER),
        "assembled cockpit HTML still contains unreplaced markers"
    );
}

fn main() {
    let cockpit_root = Path::new("src").join("mcp").join("cockpit");
    let shell_path = cockpit_root.join("shell.html");
    let styles_path = cockpit_root.join("styles.css");
    let js_root = cockpit_root.join("js");

    println!(
        "cargo:rerun-if-changed={}",
        cockpit_root.to_string_lossy().replace('\\', "/")
    );

    let mut entries = Vec::new();
    collect_cockpit_entries(&cockpit_root, &mut entries);
    entries.sort();
    for entry in entries {
        let normalized = entry.to_string_lossy().replace('\\', "/");
        println!("cargo:rerun-if-changed={normalized}");
    }

    let mut listed_modules = BTreeSet::new();
    let mut module_paths = Vec::with_capacity(JS_MODULES.len());
    for &raw_module in JS_MODULES {
        let module_path = join_rel_parts(raw_module);
        assert!(
            module_path.starts_with(&js_root),
            "JS_MODULES entry `{raw_module}` must live under {}",
            js_root.display()
        );
        assert!(
            listed_modules.insert(module_path.clone()),
            "duplicate JS_MODULES entry `{raw_module}`"
        );
        module_paths.push(module_path);
    }

    let mut discovered_js = Vec::new();
    collect_js_files(&js_root, &mut discovered_js);
    discovered_js.sort();
    let unlisted: Vec<String> = discovered_js
        .iter()
        .filter(|path| !listed_modules.contains(*path))
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(
        unlisted.is_empty(),
        "unlisted JS module(s) found under {}: [{}] — add every `.js` file to `JS_MODULES` in build.rs so no module is silently dropped",
        js_root.display(),
        unlisted.join(", ")
    );

    let shell = fs::read_to_string(&shell_path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", shell_path.display()));
    let styles_raw = read_nonempty_trimmed(&styles_path);
    let styles = minify_css(&styles_raw);
    assert!(
        !styles.trim().is_empty(),
        "minified CSS from {} must not be empty",
        styles_path.display()
    );
    let styles_lower = styles.to_ascii_lowercase();
    assert!(
        !contains_closing_tag(&styles_lower, "</style")
            && !contains_closing_tag(&styles_lower, "</script"),
        "{} must not contain `</style` or `</script`",
        styles_path.display()
    );

    let mut js_parts = Vec::with_capacity(module_paths.len());
    for module_path in &module_paths {
        let src_raw = read_nonempty_trimmed(module_path);
        let src = minify_js(&src_raw);
        assert!(
            !src.trim().is_empty(),
            "minified JS from {} must not be empty",
            module_path.display()
        );
        assert!(
            !contains_closing_tag(&src.to_ascii_lowercase(), "</script"),
            "{} must not contain `</script`",
            module_path.display()
        );
        js_parts.push(src);
    }
    let js_bundle = js_parts.join("\n");

    let assembled = assemble_html(&shell, &shell_path, &styles, &js_bundle);
    verify_invariants(&assembled, &shell, &styles, &js_bundle);

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let out_path = out_dir.join("cockpit.assembled.html");
    let unchanged = fs::read_to_string(&out_path)
        .map(|existing| existing == assembled)
        .unwrap_or(false);
    if !unchanged {
        fs::write(&out_path, assembled)
            .unwrap_or_else(|e| panic!("failed writing {}: {e}", out_path.display()));
    }
}
