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
    io::Read,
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

fn has_unbalanced_script_tags(lower_html: &str) -> bool {
    let bytes = lower_html.as_bytes();
    let mut idx = 0usize;
    let mut in_script = false;
    while idx < bytes.len() {
        if !in_script {
            let Some(rel_open) = lower_html[idx..].find("<script") else {
                return contains_closing_script_tag(&lower_html[idx..]);
            };
            let tag_start = idx + rel_open;
            if contains_closing_script_tag(&lower_html[idx..tag_start]) {
                return true;
            }
            let after_kw = tag_start + "<script".len();
            if bytes
                .get(after_kw)
                .copied()
                .is_none_or(|b| b == b'>' || b.is_ascii_whitespace())
            {
                let Some(rel_gt) = lower_html[after_kw..].find('>') else {
                    return true;
                };
                in_script = true;
                idx = after_kw + rel_gt + 1;
            } else {
                idx = after_kw;
            }
        } else {
            let Some(rel_close) = lower_html[idx..].find("</script") else {
                return true;
            };
            let after_kw = idx + rel_close + "</script".len();
            if bytes
                .get(after_kw)
                .copied()
                .is_none_or(|b| b == b'>' || b.is_ascii_whitespace())
            {
                let Some(rel_gt) = lower_html[after_kw..].find('>') else {
                    return true;
                };
                in_script = false;
                idx = after_kw + rel_gt + 1;
            } else {
                idx = after_kw;
            }
        }
    }
    in_script
}

/// Validate security and CSS wrapping invariants shared by the embedded MCP App HTML and `APPSEC_COCKPIT_APP_HTML` overrides.
pub fn verify_cockpit_html_invariants(html: &str) -> Result<(), String> {
    if html.trim().is_empty() {
        return Err("cockpit HTML must not be empty".to_string());
    }
    let lower = html.to_ascii_lowercase();
    if lower.contains("http://") {
        return Err("cockpit HTML must not contain `http://`".to_string());
    }
    if lower.contains("https://") {
        return Err("cockpit HTML must not contain `https://`".to_string());
    }
    if lower.contains("word-break: break-word") || lower.contains("word-break:break-word") {
        return Err("cockpit HTML must not contain `word-break: break-word`".to_string());
    }
    if lower.contains("word-break: break-all") || lower.contains("word-break:break-all") {
        return Err("cockpit HTML must not contain `word-break: break-all`".to_string());
    }
    if has_unbalanced_script_tags(&lower) {
        return Err(
            "cockpit HTML contains unclosed or unbalanced `<script>`/`</script>` tags".to_string(),
        );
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
    let mut file = opts
        .open(&abs)
        .map_err(|e| format!("failed opening `{}`: {e}", abs.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed inspecting opened `{}`: {e}", abs.display()))?;
    if !opened_meta.is_file() || opened_meta.len() == 0 || opened_meta.len() > MAX_APP_HTML_BYTES {
        return Err(format!("invalid opened override file `{}`", abs.display()));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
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
                eprintln!(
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
}
