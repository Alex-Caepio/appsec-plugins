//! Stdio JSON-RPC 2.0 transport with initialize enforcement, protocol negotiation,
//! `roots/list` awareness, MCP Apps `resources/*`, and oversized-frame recovery.

use super::handlers::{call_tool, is_known_tool};
use super::schema::{DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS, tools_list};
use super::ui::{read_resource, resources_list};
use crate::engine::{self, VERSION};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
};

const MAX_RPC_LINE_BYTES: usize = 8 * 1024 * 1024;

fn valid_jsonrpc_id(id: &Value) -> bool {
    id.is_null() || id.is_string() || id.is_i64() || id.is_u64()
}

fn send_json<W: Write>(outgoing: &mut W, value: &Value) -> Result<(), String> {
    let line = serde_json::to_string(value).map_err(|e| format!("JSON encode failed: {e}"))?;
    outgoing
        .write_all(line.as_bytes())
        .and_then(|_| outgoing.write_all(b"\n"))
        .and_then(|_| outgoing.flush())
        .map_err(|e| format!("MCP stdout write failed: {e}"))
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
}

fn err_result(msg: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg.into() }],
        "isError": true
    })
}

fn discard_until_newline<R: BufRead>(reader: &mut R) -> Result<(), String> {
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|e| format!("MCP stdin read failed: {e}"))?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = buf.len();
        reader.consume(len);
    }
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri
        .strip_prefix("file://localhost")
        .or_else(|| uri.strip_prefix("file://"))?;
    if !rest.starts_with('/') {
        return None;
    }
    let decoded = percent_decode(rest);
    let pb = PathBuf::from(decoded);
    if pb.is_dir() && !engine::is_plugin_dir(&pb) {
        Some(fs::canonicalize(&pb).unwrap_or(pb))
    } else {
        None
    }
}

fn negotiate_protocol_version(requested: Option<&Value>) -> Result<&'static str, String> {
    match requested {
        None | Some(Value::Null) => Ok(DEFAULT_PROTOCOL_VERSION),
        Some(Value::String(s)) if !s.trim().is_empty() => {
            let trimmed = s.trim();
            if let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS.iter().find(|&&v| v == trimmed) {
                Ok(matched)
            } else {
                Ok(SUPPORTED_PROTOCOL_VERSIONS[0])
            }
        }
        _ => Err("Invalid protocolVersion".to_string()),
    }
}

fn check_list_params(params: &Value, method: &str) -> Option<String> {
    let allowed_keys: BTreeSet<&str> = ["_meta", "cursor"].into_iter().collect();
    if let Some(map) = params.as_object()
        && map.keys().any(|k| !allowed_keys.contains(k.as_str()))
    {
        return Some(format!("Unexpected {method} parameter"));
    }
    None
}

/// Serve JSON-RPC 2.0 MCP messages line-by-line over stdio streams.
pub fn serve<R: BufRead, W: Write>(
    default_root: Option<&Path>,
    mut incoming: R,
    mut outgoing: W,
) -> Result<(), String> {
    let mut negotiated_root: Option<PathBuf> = default_root.map(Path::to_path_buf);
    let mut initialized = false;
    let mut client_supports_roots = false;

    loop {
        let mut raw = Vec::new();
        let read_bytes = Read::take(&mut incoming, MAX_RPC_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut raw)
            .map_err(|e| format!("MCP stdin read failed: {e}"))?;
        if read_bytes == 0 {
            break;
        }
        if raw.len() > MAX_RPC_LINE_BYTES {
            if !raw.ends_with(b"\n") {
                discard_until_newline(&mut incoming)?;
            }
            send_json(
                &mut outgoing,
                &rpc_error(Value::Null, -32700, "Oversized JSON-RPC frame"),
            )?;
            continue;
        }

        let trimmed = match std::str::from_utf8(&raw) {
            Ok(s) => s.trim(),
            Err(_) => {
                send_json(
                    &mut outgoing,
                    &rpc_error(Value::Null, -32700, "Invalid UTF-8 in JSON-RPC message"),
                )?;
                continue;
            }
        };
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                send_json(
                    &mut outgoing,
                    &rpc_error(Value::Null, -32700, format!("Parse error: {e}")),
                )?;
                continue;
            }
        };
        let Some(obj) = msg.as_object() else {
            send_json(
                &mut outgoing,
                &rpc_error(Value::Null, -32600, "Invalid JSON-RPC request"),
            )?;
            continue;
        };

        let id = obj.get("id").cloned();
        let version_ok = obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0");

        // Ignore client responses to server-initiated requests cleanly if received.
        if version_ok
            && !obj.contains_key("method")
            && (obj.contains_key("result") || obj.contains_key("error"))
            && id.as_ref().is_some_and(valid_jsonrpc_id)
        {
            continue;
        }

        let method = obj.get("method").and_then(Value::as_str);
        if !version_ok || method.is_none() || id.as_ref().is_some_and(|v| !valid_jsonrpc_id(v)) {
            send_json(
                &mut outgoing,
                &rpc_error(
                    id.filter(valid_jsonrpc_id).unwrap_or(Value::Null),
                    -32600,
                    "Invalid JSON-RPC request",
                ),
            )?;
            continue;
        }
        let method = method.unwrap_or_default();

        // Notifications have no `id` and receive no response.
        let Some(req_id) = id else {
            if method == "notifications/roots/list_changed" {
                client_supports_roots = true;
            }
            continue;
        };

        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));
        if !params.is_object() {
            send_json(
                &mut outgoing,
                &rpc_error(req_id, -32602, "Params must be a JSON object"),
            )?;
            continue;
        }

        let response = match method {
            "initialize" => {
                let proto = match negotiate_protocol_version(params.get("protocolVersion")) {
                    Ok(v) => v,
                    Err(msg) => {
                        send_json(&mut outgoing, &rpc_error(req_id, -32602, msg))?;
                        continue;
                    }
                };
                if params.pointer("/capabilities/roots").is_some() {
                    client_supports_roots = true;
                }
                if let Some(root_uri) = params
                    .pointer("/rootUri")
                    .or_else(|| params.pointer("/workspaceFolders/0/uri"))
                    .or_else(|| params.pointer("/roots/0/uri"))
                    .and_then(Value::as_str)
                    && let Some(parsed) = parse_file_uri(root_uri)
                {
                    negotiated_root = Some(parsed);
                }
                initialized = true;
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {},
                            "resources": {}
                        },
                        "serverInfo": {
                            "name": "appsec-cockpit",
                            "version": VERSION
                        },
                        "instructions": format!(
                            "AppSec Cockpit MCP server (15 tools + ui://appsec-cockpit/cockpit.html MCP App; roots_aware={client_supports_roots}). Always pass explicit `project` path to target repository; all AppSec databases, DSSE keys, and Cockpit logs remain strictly external to target repositories."
                        )
                    }
                })
            }
            "ping" => json!({ "jsonrpc": "2.0", "id": req_id, "result": {} }),
            "tools/list" | "tools/call" | "resources/list" | "resources/read" if !initialized => {
                rpc_error(
                    req_id,
                    -32002,
                    "Server not initialized; send `initialize` first.",
                )
            }
            "tools/list" => {
                if let Some(err) = check_list_params(&params, "tools/list") {
                    rpc_error(req_id, -32602, err)
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "tools": tools_list() }
                    })
                }
            }
            "resources/list" => {
                if let Some(err) = check_list_params(&params, "resources/list") {
                    rpc_error(req_id, -32602, err)
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": { "resources": resources_list() }
                    })
                }
            }
            "resources/read" => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    send_json(
                        &mut outgoing,
                        &rpc_error(req_id, -32602, "Missing resource `uri`"),
                    )?;
                    continue;
                };
                match read_resource(uri) {
                    Ok(res) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": res
                    }),
                    Err(msg) => rpc_error(req_id, -32602, msg),
                }
            }
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    send_json(
                        &mut outgoing,
                        &rpc_error(req_id, -32602, "Missing tool `name`"),
                    )?;
                    continue;
                };
                if !is_known_tool(tool_name) {
                    send_json(
                        &mut outgoing,
                        &rpc_error(req_id, -32602, format!("Unknown MCP tool `{tool_name}`.")),
                    )?;
                    continue;
                }
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                if !args.is_object() {
                    send_json(
                        &mut outgoing,
                        &rpc_error(req_id, -32602, "Tool `arguments` must be a JSON object."),
                    )?;
                    continue;
                }
                let tool_result = match call_tool(tool_name, &args, negotiated_root.as_deref()) {
                    Ok(payload) => {
                        let text = serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| payload.to_string());
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": payload,
                            "isError": false
                        })
                    }
                    Err(msg) => err_result(msg),
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": tool_result
                })
            }
            other => rpc_error(req_id, -32601, format!("Method not found: {other}")),
        };
        send_json(&mut outgoing, &response)?;
    }

    Ok(())
}

pub fn serve_stdio(default_root: Option<&Path>) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    serve(default_root, BufReader::new(stdin.lock()), stdout.lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn enforces_initialize_returns_32602_on_unknown_tool_and_recovers_from_oversized_frames() {
        let mut input = String::new();
        // 1. tools/list before initialize -> -32002
        input.push_str(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string());
        input.push('\n');
        // 2. initialize with unsupported version negotiates cleanly
        input.push_str(
            &json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}).to_string(),
        );
        input.push('\n');
        // 3. >8 MiB frame does not terminate server loop
        input.push_str(&"x".repeat(MAX_RPC_LINE_BYTES + 128));
        input.push('\n');
        // 4. unknown tool -> -32602
        input.push_str(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"appsec_does_not_exist"}}).to_string(),
        );
        input.push('\n');
        // 5. resources/list & resources/read ui://
        input.push_str(&json!({"jsonrpc":"2.0","id":4,"method":"resources/list"}).to_string());
        input.push('\n');
        input.push_str(
            &json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ui://appsec-cockpit/cockpit.html"}}).to_string(),
        );
        input.push('\n');

        let mut out = Vec::new();
        serve(None, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let resps: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(resps.len(), 6);
        assert_eq!(resps[0]["error"]["code"], -32002);
        assert_eq!(resps[1]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(resps[1]["result"]["capabilities"]["resources"], json!({}));
        assert_eq!(resps[2]["error"]["code"], -32700);
        assert_eq!(resps[3]["error"]["code"], -32602);
        assert_eq!(
            resps[4]["result"]["resources"][0]["uri"],
            "ui://appsec-cockpit/cockpit.html"
        );
        assert_eq!(
            resps[5]["result"]["contents"][0]["mimeType"],
            "text/html;profile=mcp-app"
        );
    }
}
