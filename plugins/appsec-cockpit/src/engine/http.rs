//! Shared HTTP/1.x loopback health-probe client and framing helpers.

use super::state::is_pid_alive;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CockpitHealth {
    pub port: u16,
    pub pid: Option<u64>,
    pub instance: String,
    pub url: String,
}

impl CockpitHealth {
    pub fn to_json(&self) -> Value {
        json!({
            "running": true,
            "port": self.port,
            "pid": self.pid,
            "instance": self.instance,
            "url": self.url
        })
    }
}

fn decode_chunked_body_inner(raw: &[u8], require_terminator: bool) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let rel_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end]).ok()?;
        let size_hex = line.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel_end + 2;
        if chunk_size == 0 {
            if require_terminator
                && !raw[pos..].starts_with(b"\r\n")
                && !raw[pos..].windows(4).any(|w| w == b"\r\n\r\n")
            {
                return None;
            }
            return Some(out);
        }
        if pos + chunk_size + 2 > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }
    None
}

pub fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    decode_chunked_body_inner(raw, false)
}

pub fn parse_content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            val.trim().parse::<usize>().ok()
        } else {
            None
        }
    })
}

pub fn is_chunked_transfer_encoding(head: &str) -> bool {
    head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
        })
    })
}

/// Per RFC 9112 §6.1, `Transfer-Encoding: chunked` takes precedence over `Content-Length`.
pub fn http_response_complete(buf: &[u8]) -> bool {
    let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&buf[..sep]) else {
        return false;
    };
    let body = &buf[sep + 4..];
    if is_chunked_transfer_encoding(head) {
        return decode_chunked_body_inner(body, true).is_some();
    }
    parse_content_length(head).is_some_and(|len| body.len() >= len)
}

pub fn read_http_response(stream: &mut TcpStream) -> Option<Vec<u8>> {
    const MAX_HTTP_BYTES: usize = 128 * 1024;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    while resp.len() < MAX_HTTP_BYTES {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_HTTP_BYTES - resp.len());
                resp.extend_from_slice(&chunk[..take]);
                if http_response_complete(&resp) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                if resp.is_empty() {
                    return None;
                }
                break;
            }
        }
    }
    Some(resp)
}

pub fn parse_http_json_body(resp: &[u8]) -> Option<Value> {
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&resp[..sep]).ok()?;
    let status_line = head.lines().next()?.trim_end();
    let status_ok = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .is_some_and(|rest| {
            rest.starts_with("200") && rest.as_bytes().get(3).is_none_or(|b| *b == b' ')
        });
    if !status_ok {
        return None;
    }
    let raw_body = &resp[sep + 4..];
    if is_chunked_transfer_encoding(head) {
        let decoded = decode_chunked_body(raw_body)?;
        serde_json::from_slice::<Value>(&decoded).ok()
    } else if let Some(len) = parse_content_length(head) {
        let capped = &raw_body[..len.min(raw_body.len())];
        serde_json::from_slice::<Value>(capped).ok()
    } else {
        serde_json::from_slice::<Value>(raw_body).ok()
    }
}

/// Probe `<state_dir>/server.json` via `GET /api/health` on `127.0.0.1` and verify `ok` + `instance`.
pub fn probe_cockpit_health(
    state_dir: &Path,
    require_live_pid: bool,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Option<CockpitHealth> {
    let server_json = state_dir.join("server.json");
    let raw = fs::read_to_string(&server_json).ok()?;
    let info: Value = serde_json::from_str(&raw).ok()?;
    if require_live_pid {
        let pid_file = state_dir.join("cockpit.pid");
        if let Ok(pid_raw) = fs::read_to_string(&pid_file) {
            let pid = pid_raw.trim().parse::<u32>().ok()?;
            if !is_pid_alive(pid) {
                return None;
            }
        } else if let Some(raw_pid) = info.get("pid").and_then(Value::as_u64) {
            let pid = u32::try_from(raw_pid).ok()?;
            if !is_pid_alive(pid) {
                return None;
            }
        }
    }
    let raw_port = info.get("port").and_then(Value::as_u64)?;
    let port = u16::try_from(raw_port).ok().filter(|&p| p > 0)?;
    let instance = info.get("instance").and_then(Value::as_str)?;
    let pid = info.get("pid").and_then(Value::as_u64);

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, connect_timeout).ok()?;
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let req =
        format!("GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let resp = read_http_response(&mut stream)?;
    let body = parse_http_json_body(&resp)?;
    if body.get("ok") == Some(&json!(true))
        && body.get("instance").and_then(Value::as_str) == Some(instance)
    {
        Some(CockpitHealth {
            port,
            pid,
            instance: instance.to_string(),
            url: format!("http://127.0.0.1:{port}/"),
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn chunked_takes_precedence_over_content_length_and_non_200_rejected() {
        let partial_chunked = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\na\r\n{\"ok\":true";
        assert!(
            !http_response_complete(partial_chunked),
            "Content-Length must not prematurely terminate Transfer-Encoding: chunked"
        );

        let full_chunked = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n1c\r\n{\"ok\":true,\"instance\":\"i-1\"}\r\n0\r\n\r\n";
        assert!(http_response_complete(full_chunked));
        let parsed = parse_http_json_body(full_chunked).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["instance"], "i-1");

        let err_500 =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        assert!(parse_http_json_body(err_500).is_none());

        let err_2001 = b"HTTP/1.1 2001 Weird\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        assert!(parse_http_json_body(err_2001).is_none());
    }

    #[test]
    fn http_health_reader_stops_immediately_at_content_length() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf);
            let body = r#"{"ok":true,"instance":"inst-1"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.flush().unwrap();
            std::thread::sleep(Duration::from_millis(250));
        });

        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(1200)))
            .unwrap();
        client
            .write_all(b"GET /api/health HTTP/1.1\r\n\r\n")
            .unwrap();
        let started = Instant::now();
        let raw = read_http_response(&mut client).unwrap();
        assert!(started.elapsed() < Duration::from_millis(180));
        let body = parse_http_json_body(&raw).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["instance"], "inst-1");
        server.join().unwrap();
    }
}
