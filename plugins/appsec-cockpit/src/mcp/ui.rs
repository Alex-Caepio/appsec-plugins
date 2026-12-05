//! Antigravity MCP App UI resource (`ui://appsec-cockpit/cockpit.html`) and strict CSP metadata.

use crate::engine::{
    VERSION,
    env::{Env, SystemEnv},
};
use crate::hooks::policy::{is_sensitive_secret_dir, is_sensitive_secret_path_with_roots};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Component, Path},
};

pub const UI_RESOURCE_URI: &str = "ui://appsec-cockpit/cockpit.html";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";
const MAX_APP_HTML_BYTES: u64 = 9 * 1024 * 1024;
pub const COCKPIT_APP_HTML: &str =
    include_str!(concat!(env!("OUT_DIR"), "/cockpit.assembled.html"));

pub fn ui_resource_meta() -> Value {
    json!({
        "ui": {
            "prefersBorder": false,
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": []
            }
        }
    })
}

pub fn resources_list() -> Vec<Value> {
    vec![json!({
        "uri": UI_RESOURCE_URI,
        "name": "AppSec Cockpit",
        "description": "Interactive AppSec Cockpit dashboard for findings, OWASP ASVS crosswalk, sandboxed remediation diffs, DSSE attestations, domain/red-team audits, and portfolio posture.",
        "mimeType": UI_MIME_TYPE,
        "_meta": ui_resource_meta()
    })]
}

pub fn read_resource(uri: &str) -> Result<Value, String> {
    read_resource_with_env(uri, &SystemEnv)
}

fn read_resource_with_env(uri: &str, env: &dyn Env) -> Result<Value, String> {
    if uri != UI_RESOURCE_URI {
        return Err(format!("Unknown MCP resource URI `{uri}`."));
    }
    let (html, fallback_warning) = load_html_body_with_diagnostic(env);
    let mut meta = ui_resource_meta();
    if let Some(warning) = fallback_warning
        && let Some(obj) = meta.as_object_mut()
    {
        obj.insert(
            "appsec".to_string(),
            json!({
                "override_fallback": true,
                "override_warning": warning,
            }),
        );
    }
    Ok(json!({
        "contents": [{
            "uri": UI_RESOURCE_URI,
            "mimeType": UI_MIME_TYPE,
            "text": html,
            "_meta": meta
        }]
    }))
}

fn is_html_tag_terminator(b: Option<u8>) -> bool {
    b.is_none_or(|c| c == b'>' || c == b'/' || c.is_ascii_whitespace())
}

#[cfg(test)]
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

#[cfg(test)]
fn contains_closing_script_tag(lower_slice: &str) -> bool {
    contains_closing_tag(lower_slice, "</script")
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

fn scan_html_tag(s: &str, lt: usize) -> (Option<usize>, Vec<String>) {
    let bytes = s.as_bytes();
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
                    if s[attr_name_start..attr_name_end].eq_ignore_ascii_case("style") {
                        styles.push(s[val_start..i].to_string());
                    }
                    state = HtmlAttrState::BeforeAttrName;
                }
                i += 1;
            }
            HtmlAttrState::UnquotedValue => {
                if b == b'>' {
                    if s[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
                        && i > val_start
                    {
                        styles.push(s[val_start..i].to_string());
                    }
                    return (Some(i), styles);
                }
                if b.is_ascii_whitespace() {
                    if s[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
                        && i > val_start
                    {
                        styles.push(s[val_start..i].to_string());
                    }
                    state = HtmlAttrState::BeforeAttrName;
                }
                i += 1;
            }
        }
    }
    if let HtmlAttrState::QuotedValue(_) | HtmlAttrState::UnquotedValue = state
        && s[attr_name_start..attr_name_end].eq_ignore_ascii_case("style")
        && bytes.len() > val_start
    {
        styles.push(s[val_start..].to_string());
    }
    (None, styles)
}

enum HtmlSectionKind {
    Markup,
    Style,
    Script,
}

struct HtmlSection<'a> {
    kind: HtmlSectionKind,
    text: &'a str,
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

fn find_next_rawtext_open(lower_html: &str, start: usize) -> Option<(usize, &'static str, bool)> {
    let bytes = lower_html.as_bytes();
    let mut pos = start;
    while pos < bytes.len() {
        let rel = lower_html[pos..].find('<')?;
        let lt = pos + rel;
        let rest = &lower_html[lt..];
        if rest.starts_with("<!--") {
            if let Some(end) = find_html_comment_end(lower_html, lt) {
                pos = end;
                continue;
            }
            return None;
        }
        let next = bytes.get(lt + 1).copied();
        if next == Some(b'!') {
            let gt_rel = lower_html[lt + 2..].find('>')?;
            pos = lt + 2 + gt_rel + 1;
            continue;
        }
        for (prefix, kw_len, is_script, is_close) in [
            ("</script", 8, true, true),
            ("</style", 7, false, true),
            ("<script", 7, true, false),
            ("<style", 6, false, false),
        ] {
            if rest.starts_with(prefix) && is_html_tag_terminator(bytes.get(lt + kw_len).copied()) {
                if is_close {
                    return Some((lt, "stray_close", is_script));
                }
                return Some((lt, if is_script { "script" } else { "style" }, is_script));
            }
        }
        if next == Some(b'/') {
            if bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                pos = scan_html_tag(lower_html, lt).0? + 1;
            } else {
                let gt_rel = lower_html[lt + 2..].find('>')?;
                pos = lt + 2 + gt_rel + 1;
            }
            continue;
        }
        if next.is_some_and(|b| b.is_ascii_alphabetic()) {
            pos = scan_html_tag(lower_html, lt).0? + 1;
            continue;
        }
        pos = lt + 1;
    }
    None
}

fn split_html_sections<'a>(
    html: &'a str,
    lower_html: &str,
) -> Result<Vec<HtmlSection<'a>>, String> {
    let bytes = lower_html.as_bytes();
    let mut sections = Vec::new();
    let mut idx = 0usize;

    while idx < bytes.len() {
        let Some((tag_start, kind, is_script)) = find_next_rawtext_open(lower_html, idx) else {
            if idx < html.len() {
                sections.push(HtmlSection {
                    kind: HtmlSectionKind::Markup,
                    text: &html[idx..],
                });
            }
            break;
        };
        if kind == "stray_close" {
            return Err(if is_script {
                "cockpit HTML contains stray `</script>` tag".to_string()
            } else {
                "cockpit HTML contains stray `</style>` tag".to_string()
            });
        }
        let Some(tag_gt) = scan_html_tag(lower_html, tag_start).0 else {
            return Err(format!("cockpit HTML contains unclosed `<{kind}>` tag"));
        };
        // Include opening `<script ...>` / `<style ...>` tag in Markup so its attributes are checked.
        sections.push(HtmlSection {
            kind: HtmlSectionKind::Markup,
            text: &html[idx..=tag_gt],
        });
        let body_start = tag_gt + 1;
        let close_kw = if is_script { "</script" } else { "</style" };
        let mut scan = body_start;
        let close_found = loop {
            let Some(rel_close) = lower_html[scan..].find(close_kw) else {
                break None;
            };
            let c_start = scan + rel_close;
            let after_kw = c_start + close_kw.len();
            if is_html_tag_terminator(bytes.get(after_kw).copied()) {
                if bytes.get(after_kw) == Some(&b'/') {
                    return Err(format!(
                        "cockpit HTML contains malformed `{close_kw}/` end tag"
                    ));
                }
                let Some(rel_gt) = lower_html[after_kw..].find('>') else {
                    return Err(format!("cockpit HTML contains unclosed `{close_kw}` tag"));
                };
                break Some((c_start, after_kw + rel_gt + 1));
            }
            scan = after_kw;
        };
        let Some((body_end, next_idx)) = close_found else {
            return Err(format!("cockpit HTML contains unclosed `<{kind}>` tag"));
        };
        sections.push(HtmlSection {
            kind: if is_script {
                HtmlSectionKind::Script
            } else {
                HtmlSectionKind::Style
            },
            text: &html[body_start..body_end],
        });
        idx = next_idx;
    }

    Ok(sections)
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
                        "lsqb" | "lbrack" => Some('['),
                        "rsqb" | "rbrack" => Some(']'),
                        "lcub" | "lbrace" => Some('{'),
                        "rcub" | "rbrace" => Some('}'),
                        "num" => Some('#'),
                        "quest" => Some('?'),
                        "excl" => Some('!'),
                        "plus" => Some('+'),
                        "equals" => Some('='),
                        "ast" | "midast" => Some('*'),
                        "lowbar" | "underbar" => Some('_'),
                        "verbar" | "vert" => Some('|'),
                        "percnt" => Some('%'),
                        "dollar" => Some('$'),
                        "grave" => Some('`'),
                        "hat" => Some('^'),
                        "tilde" => Some('~'),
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

fn verify_css_invariants(raw_css: &str, context: &str) -> Result<(), String> {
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
        if norm.contains(forbidden) || compact.contains(forbidden) {
            return Err(format!(
                "cockpit CSS ({context}) must not contain `{forbidden}`"
            ));
        }
    }
    if compact.contains("word-break:break-word") {
        return Err("cockpit HTML must not contain `word-break: break-word`".to_string());
    }
    if compact.contains("word-break:break-all") {
        return Err("cockpit HTML must not contain `word-break: break-all`".to_string());
    }
    Ok(())
}

fn verify_html_tag_invariants(raw_tag: &str, inline_styles: Vec<String>) -> Result<(), String> {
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
        if decoded.contains(forbidden) || compact.contains(forbidden) {
            return Err(format!("cockpit HTML tag must not contain `{forbidden}`"));
        }
    }
    for raw_style in inline_styles {
        let decoded_style = decode_html_entities(&raw_style);
        verify_css_invariants(&decoded_style, "inline style attribute")?;
    }
    Ok(())
}

fn verify_markup_invariants(markup: &str) -> Result<(), String> {
    let bytes = markup.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_lt) = markup[i..].find('<') else {
            break;
        };
        let lt = i + rel_lt;
        if markup[lt..].starts_with("<!--") {
            if let Some(end) = find_html_comment_end(markup, lt) {
                i = end;
                continue;
            }
            break;
        }
        let next = bytes.get(lt + 1).copied();
        if next == Some(b'!') {
            // HTML5 DOCTYPE and bogus-comment states terminate at the very first `>` without quote tracking.
            if let Some(gt_rel) = markup[lt + 2..].find('>') {
                let tag_end = lt + 2 + gt_rel;
                let raw_tag = &markup[lt..=tag_end];
                verify_html_tag_invariants(raw_tag, Vec::new())?;
                i = tag_end + 1;
            } else {
                verify_html_tag_invariants(&markup[lt..], Vec::new())?;
                break;
            }
        } else if next == Some(b'/') {
            if bytes.get(lt + 2).is_some_and(u8::is_ascii_alphabetic) {
                let (tag_end, styles) = scan_html_tag(markup, lt);
                if let Some(end) = tag_end {
                    verify_html_tag_invariants(&markup[lt..=end], styles)?;
                    i = end + 1;
                } else {
                    verify_html_tag_invariants(&markup[lt..], styles)?;
                    break;
                }
            } else if let Some(gt_rel) = markup[lt + 2..].find('>') {
                let tag_end = lt + 2 + gt_rel;
                verify_html_tag_invariants(&markup[lt..=tag_end], Vec::new())?;
                i = tag_end + 1;
            } else {
                verify_html_tag_invariants(&markup[lt..], Vec::new())?;
                break;
            }
        } else if next.is_some_and(|b| b.is_ascii_alphabetic()) {
            let (tag_end, styles) = scan_html_tag(markup, lt);
            if let Some(end) = tag_end {
                verify_html_tag_invariants(&markup[lt..=end], styles)?;
                i = end + 1;
            } else {
                verify_html_tag_invariants(&markup[lt..], styles)?;
                break;
            }
        } else {
            i = lt + 1;
        }
    }
    Ok(())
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

fn verify_script_invariants(raw_js: &str) -> Result<(), String> {
    if contains_data_uri_literal(raw_js) {
        return Err("cockpit script must not contain `data:` URI literals".to_string());
    }
    Ok(())
}

/// Validate security and CSS wrapping invariants shared by the embedded MCP App HTML and `APPSEC_COCKPIT_APP_HTML` overrides.
pub fn verify_cockpit_html_invariants(html: &str) -> Result<(), String> {
    if html.trim().is_empty() {
        return Err("cockpit HTML must not be empty".to_string());
    }
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "javascript:",
        "vbscript:",
    ] {
        if lower.contains(forbidden) {
            return Err(format!("cockpit HTML must not contain `{forbidden}`"));
        }
    }
    if lower.contains("word-break: break-word") || lower.contains("word-break:break-word") {
        return Err("cockpit HTML must not contain `word-break: break-word`".to_string());
    }
    if lower.contains("word-break: break-all") || lower.contains("word-break:break-all") {
        return Err("cockpit HTML must not contain `word-break: break-all`".to_string());
    }
    for section in split_html_sections(html, &lower)? {
        match section.kind {
            HtmlSectionKind::Markup => verify_markup_invariants(section.text)?,
            HtmlSectionKind::Style => verify_css_invariants(section.text, "<style> block")?,
            HtmlSectionKind::Script => verify_script_invariants(section.text)?,
        }
    }
    Ok(())
}

fn is_allowed_system_symlink(anc: &Path, temp_dir: &Path) -> bool {
    if anc.parent() == Some(Path::new("/")) {
        return true;
    }
    !temp_dir.as_os_str().is_empty() && temp_dir.starts_with(anc)
}

fn validate_override_ancestors(abs_path: &Path) -> Result<(), String> {
    let temp_dir = env::temp_dir();
    let Some(parent) = abs_path.parent() else {
        return Err("override path has no parent directory".to_string());
    };
    for anc in parent.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(anc).map_err(|e| {
            format!(
                "failed inspecting parent directory `{}`: {e}",
                anc.display()
            )
        })?;
        if meta.file_type().is_symlink() && !is_allowed_system_symlink(anc, &temp_dir) {
            return Err(format!(
                "override parent directory `{}` is a symlink",
                anc.display()
            ));
        }
        if is_sensitive_secret_dir(&anc.to_string_lossy()) {
            return Err(format!(
                "override parent directory `{}` is a sensitive secret directory",
                anc.display()
            ));
        }
    }
    Ok(())
}

fn try_load_override_html(raw_path: &str, env: &dyn Env) -> Result<String, String> {
    if raw_path.contains('\0') {
        return Err("override path contains NUL byte".to_string());
    }
    let p = Path::new(raw_path);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("override path must not contain `..` traversal".to_string());
    }
    if is_sensitive_secret_path_with_roots(raw_path, &[], true) {
        return Err("override path targets a sensitive secret file".to_string());
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env.current_dir()?.join(p)
    };
    if is_sensitive_secret_path_with_roots(&abs.to_string_lossy(), &[], true) {
        return Err("override path targets a sensitive secret file".to_string());
    }
    validate_override_ancestors(&abs)?;

    let meta = fs::symlink_metadata(&abs)
        .map_err(|e| format!("failed inspecting `{}`: {e}", abs.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "override path `{}` must not be a symlink",
            abs.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "override path `{}` is not a regular file",
            abs.display()
        ));
    }
    if meta.len() == 0 {
        return Err(format!("override path `{}` is empty", abs.display()));
    }
    if meta.len() > MAX_APP_HTML_BYTES {
        return Err(format!(
            "override path `{}` exceeds {MAX_APP_HTML_BYTES} bytes",
            abs.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let nofollow = crate::engine::state::unix_o_nofollow();
        if nofollow != 0 {
            opts.custom_flags(nofollow);
        }
    }
    let file = opts
        .open(&abs)
        .map_err(|e| format!("failed opening `{}`: {e}", abs.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed inspecting opened `{}`: {e}", abs.display()))?;
    if !opened_meta.is_file() || opened_meta.len() == 0 || opened_meta.len() > MAX_APP_HTML_BYTES {
        return Err(format!("invalid opened override file `{}`", abs.display()));
    }
    let mut buf = Vec::new();
    file.take(MAX_APP_HTML_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading `{}`: {e}", abs.display()))?;
    if buf.len() as u64 > MAX_APP_HTML_BYTES {
        return Err(format!(
            "override path `{}` exceeds {MAX_APP_HTML_BYTES} bytes",
            abs.display()
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| format!("failed reading `{}` as UTF-8: {e}", abs.display()))?;
    let rendered = raw.replace("__APPSEC_VERSION__", VERSION);
    verify_cockpit_html_invariants(&rendered)?;
    Ok(rendered)
}

fn load_html_body_with_diagnostic(env: &dyn Env) -> (String, Option<String>) {
    if let Some(override_path) = env.non_empty("APPSEC_COCKPIT_APP_HTML") {
        match try_load_override_html(&override_path, env) {
            Ok(rendered) => return (rendered, None),
            Err(reason) => {
                let _ = writeln!(
                    io::stderr(),
                    "appsec-cockpit: ignoring APPSEC_COCKPIT_APP_HTML `{override_path}` ({reason}); falling back to embedded cockpit HTML"
                );
                return (
                    COCKPIT_APP_HTML.replace("__APPSEC_VERSION__", VERSION),
                    Some(reason),
                );
            }
        }
    }
    (
        COCKPIT_APP_HTML.replace("__APPSEC_VERSION__", VERSION),
        None,
    )
}

#[cfg(test)]
#[allow(dead_code)]
fn load_html_body(env: &dyn Env) -> String {
    load_html_body_with_diagnostic(env).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_app_resource_metadata_and_csp_are_valid() {
        let list = resources_list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["uri"], UI_RESOURCE_URI);
        assert_eq!(list[0]["mimeType"], UI_MIME_TYPE);

        let res = read_resource(UI_RESOURCE_URI).unwrap();
        let item = &res["contents"][0];
        assert_eq!(item["mimeType"], UI_MIME_TYPE);
        assert_eq!(item["_meta"]["ui"]["csp"]["connectDomains"], json!([]));
        assert_eq!(item["_meta"]["ui"]["csp"]["resourceDomains"], json!([]));
        let html = item["text"].as_str().unwrap();
        verify_cockpit_html_invariants(html).unwrap();
        assert!(html.contains("ui/initialize"));
        assert!(html.contains("ui/notifications/tool-result"));
        assert!(html.contains("com.google.antigravity/toggle-aux-pane"));
        assert!(html.contains("ev.source !== window.parent"));
        assert!(html.contains("asvs_v5"));
        assert!(html.contains("appsec_ui_findings_page"));
        assert!(html.contains("prefers-color-scheme: dark"));
        assert!(html.contains("Number.isFinite"));
        assert!(html.contains("normalizeAsvsVersion"));
        assert!(html.contains("Array.isArray(fwRaw)"));
        assert!(html.contains("r.path || r.file || \"-\""));
        assert!(html.contains("overflow-wrap: break-word; word-break: normal;"));
        assert!(html.contains("normalizeSarifToScan"));
        assert!(html.contains("renderAudits"));
        assert!(html.contains("sla_desc"));
        assert!(html.contains("kev_desc"));
        assert!(html.contains("applyBusyState"));
        assert!(!html.contains("__APPSEC_VERSION__"));
        assert!(html.contains(VERSION));
        assert!(read_resource("ui://missing").is_err());
    }

    #[test]
    fn app_html_override_replaces_version_and_rejects_symlinks_and_empty_files() {
        use crate::engine::env::mock::MockEnv;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let override_file = tmp.path().join("cockpit-override.html");
        fs::write(
            &override_file,
            "<html><meta name=\"appsec-version\" content=\"__APPSEC_VERSION__\"></html>",
        )
        .unwrap();

        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));
        env.set("APPSEC_COCKPIT_APP_HTML", &override_file);
        let res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
        let html = res["contents"][0]["text"].as_str().unwrap();
        assert!(!html.contains("__APPSEC_VERSION__"));
        assert!(html.contains(&format!("content=\"{VERSION}\"")));

        let empty_file = tmp.path().join("empty.html");
        fs::write(&empty_file, "").unwrap();
        env.set("APPSEC_COCKPIT_APP_HTML", &empty_file);
        let fallback_res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
        let fallback_html = fallback_res["contents"][0]["text"].as_str().unwrap();
        assert!(fallback_html.contains("ui/initialize"));
        assert!(!fallback_html.contains("__APPSEC_VERSION__"));

        #[cfg(unix)]
        {
            let link_file = tmp.path().join("link.html");
            std::os::unix::fs::symlink(&override_file, &link_file).unwrap();
            env.set("APPSEC_COCKPIT_APP_HTML", &link_file);
            let sym_res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
            let sym_html = sym_res["contents"][0]["text"].as_str().unwrap();
            assert!(sym_html.contains("ui/initialize"));
            assert!(!sym_html.contains("__APPSEC_VERSION__"));
        }
    }

    #[test]
    fn app_html_override_rejects_unsafe_invariants_and_falls_back_to_embedded() {
        use crate::engine::env::mock::MockEnv;
        use tempfile::TempDir;

        let safe_with_script =
            "<html><script>const ok = 'safe';</script><body>__APPSEC_VERSION__</body></html>";
        assert!(verify_cockpit_html_invariants(safe_with_script).is_ok());

        let unsafe_cases = [
            (
                "http_url",
                "<html><script src=\"http://evil.example/x.js\"></script></html>",
            ),
            (
                "https_url",
                "<html><a href=\"https://evil.example/doc\">bad</a></html>",
            ),
            (
                "word_break_word",
                "<html><style>td { word-break: break-word; }</style></html>",
            ),
            (
                "word_break_all",
                "<html><style>td { word-break: break-all; }</style></html>",
            ),
            (
                "unclosed_script",
                "<html><script>window.__evil_unclosed = true;</html>",
            ),
            (
                "embedded_script_close",
                "<html><script>const x = '</script>';</script></html>",
            ),
            (
                "stray_script_close",
                "<html><div>stray</div></script></html>",
            ),
            (
                "script_solidus_close",
                "<html><script>const x = '</script/>';</script></html>",
            ),
            (
                "script_solidus_attr_close",
                "<html><script>const x = '</script/foo>';</script></html>",
            ),
            ("unclosed_style", "<html><style>body { color: red; }</html>"),
            ("stray_style_close", "<html><div>x</div></style></html>"),
            (
                "style_solidus_close",
                "<html><style>body{content:'</style/>';}</style></html>",
            ),
            (
                "style_solidus_malformed",
                "<html><style>body{}</style/><style></style></html>",
            ),
            (
                "protocol_relative_script_src",
                "<html><script src=\"//evil.example/x.js\"></script></html>",
            ),
            (
                "protocol_relative_href",
                "<html><a href=\"//evil.example/doc\">bad</a></html>",
            ),
            (
                "entity_encoded_http",
                "<html><a href=\"&#104;&#116;&#116;&#112;://evil.example\">bad</a></html>",
            ),
            (
                "entity_encoded_javascript",
                "<html><a href=\"java&#x09;script:alert(1)\">bad</a></html>",
            ),
            (
                "javascript_uri",
                "<html><a href=\"javascript:alert(1)\">bad</a></html>",
            ),
            (
                "vbscript_uri",
                "<html><a href=\"vbscript:msgbox(1)\">bad</a></html>",
            ),
            (
                "ws_uri",
                "<html><script>new WebSocket('ws://evil.example');</script></html>",
            ),
            (
                "wss_uri",
                "<html><script>new WebSocket('wss://evil.example');</script></html>",
            ),
            (
                "data_uri_iframe",
                "<html><iframe src=\"data:text/html,<p>x</p>\"></iframe></html>",
            ),
            (
                "data_uri_js_literal",
                "<html><script>const u = 'data:text/html;base64,PHNjcmlwdD4=';</script></html>",
            ),
            (
                "css_url_in_style_tag",
                "<html><style>body { background: url(data:image/png;base64,AA==); }</style></html>",
            ),
            (
                "css_escaped_url",
                "<html><style>body { background: \\75rl(//evil.example/a.png); }</style></html>",
            ),
            (
                "css_import_in_style_tag",
                "<html><style>@import '//evil.example/a.css';</style></html>",
            ),
            (
                "inline_style_url",
                "<html><div style=\"background: url(//evil.example/x.png)\">x</div></html>",
            ),
            (
                "css_comment_word_break",
                "<html><style>td { word-break: /*x*/ break-word; }</style></html>",
            ),
            (
                "utf8_attr_inline_style_url",
                "<html><div data-é=1 style=\"background: url(//evil.example/x.png)\">x</div></html>",
            ),
            (
                "abrupt_comment_close_style_and_data",
                "<html><!--><style>@import '//evil';</style><iframe src='data:text/html,x'></iframe><!-- --></html>",
            ),
            (
                "abrupt_comment_triple_dash_close",
                "<html><!---><script>new WebSocket('wss://evil.example');</script><!-- --></html>",
            ),
            (
                "leading_zero_entity_data_uri",
                "<html><iframe src=\"&#0000000100;&#0000000097;&#0000000116;&#0000000097;:text/html,x\"></iframe></html>",
            ),
        ];

        let tmp = TempDir::new().unwrap();
        let mut env = MockEnv::new(tmp.path(), &tmp.path().join("bin/appsec-cockpit"));

        for (name, body) in unsafe_cases {
            assert!(
                verify_cockpit_html_invariants(body).is_err(),
                "expected invariant failure for `{name}`"
            );
            let override_file = tmp.path().join(format!("unsafe-{name}.html"));
            fs::write(&override_file, body).unwrap();
            env.set("APPSEC_COCKPIT_APP_HTML", &override_file);
            let res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
            let html = res["contents"][0]["text"].as_str().unwrap();
            assert!(
                html.contains("ui/initialize"),
                "expected fallback to embedded HTML for `{name}`"
            );
            assert!(
                !html.contains("__evil_unclosed") && !html.contains("evil.example"),
                "unsafe override `{name}` leaked into output"
            );
            verify_cockpit_html_invariants(html).unwrap();
            assert_eq!(
                res["contents"][0]["_meta"]["appsec"]["override_fallback"],
                json!(true)
            );
            assert!(
                res["contents"][0]["_meta"]["appsec"]["override_warning"]
                    .as_str()
                    .is_some_and(|w| !w.is_empty())
            );
        }

        // `..` traversal in APPSEC_COCKPIT_APP_HTML is rejected with diagnostic fallback metadata.
        let dotdot = tmp.path().join("sub/../cockpit.html");
        env.set("APPSEC_COCKPIT_APP_HTML", &dotdot);
        let dotdot_res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
        assert!(
            dotdot_res["contents"][0]["text"]
                .as_str()
                .unwrap()
                .contains("ui/initialize")
        );
        assert_eq!(
            dotdot_res["contents"][0]["_meta"]["appsec"]["override_fallback"],
            json!(true)
        );

        #[cfg(unix)]
        {
            let real_dir = tmp.path().join("real-ui");
            let link_dir = tmp.path().join("link-ui");
            fs::create_dir_all(&real_dir).unwrap();
            let target_html = real_dir.join("cockpit.html");
            fs::write(
                &target_html,
                "<html><body>__APPSEC_VERSION__ SYM_PARENT_MARKER</body></html>",
            )
            .unwrap();
            std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
            env.set("APPSEC_COCKPIT_APP_HTML", link_dir.join("cockpit.html"));
            let parent_sym_res = read_resource_with_env(UI_RESOURCE_URI, &env).unwrap();
            let html = parent_sym_res["contents"][0]["text"].as_str().unwrap();
            assert!(html.contains("ui/initialize"));
            assert!(!html.contains("SYM_PARENT_MARKER"));
            assert_eq!(
                parent_sym_res["contents"][0]["_meta"]["appsec"]["override_fallback"],
                json!(true)
            );
            assert!(
                parent_sym_res["contents"][0]["_meta"]["appsec"]["override_warning"]
                    .as_str()
                    .unwrap()
                    .contains("symlink")
            );
        }
    }

    #[test]
    fn html_invariants_allow_valid_inline_js_and_catch_script_tag_edge_cases() {
        let valid_html = "<!DOCTYPE html><html><head><style>.a{color:red;content:\"\\00a0\";}</style></head>\
            <body><!-- // html comment --><div data-é=1 data-tab=\"overview\" style=\"overflow-wrap: break-word; word-break: normal;\">ok</div>\
            <script>const obj = { data: 123 }; const unc = \"//\" + \"srv\"; const rep = \"</style>\";</script></body></html>";
        verify_cockpit_html_invariants(valid_html).unwrap();

        assert!(contains_closing_script_tag("foo</script>bar"));
        assert!(contains_closing_script_tag("foo</script/>bar"));
        assert!(contains_closing_script_tag("foo</script/x>bar"));
        assert!(contains_closing_script_tag("foo</script\t>bar"));
        assert!(!contains_closing_script_tag("foo</scripting>bar"));

        assert!(
            split_html_sections(
                "<script>var a=1;</script/></script>",
                "<script>var a=1;</script/></script>",
            )
            .is_err()
        );
        assert!(
            split_html_sections(
                "<script>var a=1;</script/><div></div>",
                "<script>var a=1;</script/><div></div>",
            )
            .is_err()
        );
    }

    #[test]
    fn html_bogus_comment_inline_styles_entities_data_whitespace_and_bounded_override() {
        // Bogus comment `<!...>` and non-alpha `</...>` end at first `>` regardless of quotes.
        assert!(verify_cockpit_html_invariants("<!x=\"><img src='//evil.example/a.png'>").is_err());
        assert!(verify_cockpit_html_invariants("</=\"><img src='//evil.example/a.png'>").is_err());

        // HTML5 attribute state machine handles missing whitespace and quotes in unquoted attr values.
        assert!(
            verify_cockpit_html_invariants(
                "<div title=\"x\"style=\"background:url(//evil)\"></div>"
            )
            .is_err()
        );
        assert!(
            verify_cockpit_html_invariants("<div x=a\" style=\"word-break:break-word\"></div>")
                .is_err()
        );

        // Unified `<script>` balancing ignores `>` inside attributes, comments, and `<style>`.
        let balanced = "<!DOCTYPE html><html><head><style>/* <script> */</style></head><body><!-- <script> --><script data-x=\">\">const ok = 1;</script></body></html>";
        assert!(verify_cockpit_html_invariants(balanced).is_ok());

        // Extended HTML entities (`&hyphen;`, `&semi;`) and `data:` with whitespace in JS.
        assert!(
            verify_cockpit_html_invariants(
                "<div style=\"word&hyphen;break&semi;word&hyphen;break:break&hyphen;word\"></div>"
            )
            .is_err()
        );
        assert!(contains_data_uri_literal(
            "const x = \"data: \t text/html,ok\";"
        ));
        assert!(!contains_data_uri_literal(
            "const label = \"scan data: 42 items\";"
        ));
        assert!(
            verify_cockpit_html_invariants("<script>const x = \"data: text/html,ok\";</script>")
                .is_err()
        );

        // Bounded read rejects > MAX_APP_HTML_BYTES override files.
        let tmp = tempfile::tempdir().unwrap();
        let big_file = tmp.path().join("huge.html");
        let huge = vec![b'a'; (MAX_APP_HTML_BYTES as usize) + 64];
        std::fs::write(&big_file, &huge).unwrap();
        let env = crate::engine::env::mock::MockEnv::new(
            tmp.path(),
            &tmp.path().join("bin").join("cockpit"),
        );
        let err = try_load_override_html(big_file.to_str().unwrap(), &env).unwrap_err();
        assert!(err.contains("exceeds"), "unexpected size error: {err}");
    }
}
