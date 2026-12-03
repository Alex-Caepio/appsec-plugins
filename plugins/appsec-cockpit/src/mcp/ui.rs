//! Antigravity MCP App UI resource (`ui://appsec-cockpit/cockpit.html`) and strict CSP metadata.

use crate::engine::VERSION;
use serde_json::{Value, json};
use std::{env, fs, path::Path};

pub const UI_RESOURCE_URI: &str = "ui://appsec-cockpit/cockpit.html";
pub const UI_MIME_TYPE: &str = "text/html;profile=mcp-app";
const MAX_APP_HTML_BYTES: u64 = 9 * 1024 * 1024;
pub const COCKPIT_APP_HTML: &str = include_str!("cockpit.html");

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
    if uri != UI_RESOURCE_URI {
        return Err(format!("Unknown MCP resource URI `{uri}`."));
    }
    let html = load_html_body();
    Ok(json!({
        "contents": [{
            "uri": UI_RESOURCE_URI,
            "mimeType": UI_MIME_TYPE,
            "text": html,
            "_meta": ui_resource_meta()
        }]
    }))
}

fn load_html_body() -> String {
    if let Ok(override_path) = env::var("APPSEC_COCKPIT_APP_HTML") {
        let p = Path::new(override_path.trim());
        if !override_path.trim().is_empty()
            && let Ok(meta) = fs::symlink_metadata(p)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
            && meta.len() <= MAX_APP_HTML_BYTES
            && let Ok(raw) = fs::read_to_string(p)
        {
            return raw;
        }
    }
    COCKPIT_APP_HTML.replace("__APPSEC_VERSION__", VERSION)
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
        assert!(!html.contains("word-break: break-word"));
        assert!(!html.contains("word-break: break-all"));
        assert!(html.contains("normalizeSarifToScan"));
        assert!(html.contains("renderAudits"));
        assert!(html.contains("sla_desc"));
        assert!(html.contains("kev_desc"));
        assert!(html.contains("applyBusyState"));
        assert!(!html.contains("__APPSEC_VERSION__"));
        assert!(html.contains(VERSION));
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(read_resource("ui://missing").is_err());
    }
}
