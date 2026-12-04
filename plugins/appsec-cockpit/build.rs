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
    let mut regex_allowed = true;
    let mut after_dot = false;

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
                    let next_non_ws = bytes.get(i + 2).is_some_and(|&nb| is_js_ident_continue(nb));
                    let prev_ident = line_buf
                        .as_bytes()
                        .last()
                        .is_some_and(|&pb| is_js_ident_continue(pb));
                    if prev_ident && next_non_ws {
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
                    i += 2;
                } else if b == b'`' {
                    line_buf.push('`');
                    state = JsLexState::Normal;
                    regex_allowed = false;
                    after_dot = false;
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
                    regex_allowed = !after_dot && keyword_allows_regex(word);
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
                    continue;
                }
                if (b == b'+' && bytes.get(i + 1) == Some(&b'+'))
                    || (b == b'-' && bytes.get(i + 1) == Some(&b'-'))
                {
                    line_buf.push(b as char);
                    line_buf.push(b as char);
                    regex_allowed = false;
                    after_dot = false;
                    i += 2;
                    continue;
                }
                line_buf.push(b as char);
                match b {
                    b'.' => {
                        after_dot = true;
                        regex_allowed = false;
                    }
                    b')' | b']' => {
                        after_dot = false;
                        regex_allowed = false;
                    }
                    b'{' => {
                        if let Some(depth) = template_brace_depths.last_mut() {
                            *depth += 1;
                        }
                        after_dot = false;
                        regex_allowed = true;
                    }
                    b'}' => {
                        if let Some(&depth) = template_brace_depths.last() {
                            if depth == 0 {
                                template_brace_depths.pop();
                                state = JsLexState::TemplateText { escaped: false };
                            } else if let Some(d) = template_brace_depths.last_mut() {
                                *d -= 1;
                            }
                        }
                        after_dot = false;
                        regex_allowed = true;
                    }
                    _ => {
                        after_dot = false;
                        regex_allowed = true;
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

fn contains_closing_script_tag(lower_slice: &str) -> bool {
    let bytes = lower_slice.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower_slice[pos..].find("</script") {
        let after = pos + rel + "</script".len();
        if bytes
            .get(after)
            .copied()
            .is_none_or(|b| b == b'>' || b.is_ascii_whitespace())
        {
            return true;
        }
        pos = after;
    }
    false
}

fn verify_invariants(assembled: &str) {
    let lower = assembled.to_ascii_lowercase();
    assert!(
        !lower.contains("http://"),
        "assembled cockpit HTML must not contain `http://`"
    );
    assert!(
        !lower.contains("https://"),
        "assembled cockpit HTML must not contain `https://`"
    );
    assert!(
        assembled.contains("overflow-wrap: break-word; word-break: normal;"),
        "assembled cockpit HTML must preserve `overflow-wrap: break-word; word-break: normal;`"
    );
    assert!(
        !lower.contains("word-break: break-word") && !lower.contains("word-break:break-word"),
        "assembled cockpit HTML must not contain `word-break: break-word`"
    );
    assert!(
        !lower.contains("word-break: break-all") && !lower.contains("word-break:break-all"),
        "assembled cockpit HTML must not contain `word-break: break-all`"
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
    assert!(
        !styles.to_ascii_lowercase().contains("</style>"),
        "{} must not contain `</style>`",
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
            !contains_closing_script_tag(&src.to_ascii_lowercase()),
            "{} must not contain `</script`",
            module_path.display()
        );
        js_parts.push(src);
    }
    let js_bundle = js_parts.join("\n");

    let assembled = assemble_html(&shell, &shell_path, &styles, &js_bundle);
    verify_invariants(&assembled);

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
