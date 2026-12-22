//! A small HTTP/1.1 JSON-RPC client for the node's local RPC (plain http on 127.0.0.1 only: the
//! node binds nowhere else). The node needs HTTP Basic credentials (-rpcauth) on every call.

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub struct Rpc {
    host: String, // host:port
    auth: String, // "Basic ..." header value, or empty
}

fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

impl Rpc {
    /// `url` like http://127.0.0.1:7332; `user`/`password` the node's -rpcauth user and its password.
    pub fn new(url: &str, user: &str, password: &str) -> Result<Rpc, String> {
        let rest = url.strip_prefix("http://").ok_or("node RPC URL must start with http://")?;
        let host = rest.trim_end_matches('/').to_string();
        let auth = if user.is_empty() { String::new() } else { format!("Basic {}", base64(format!("{user}:{password}").as_bytes())) };
        Ok(Rpc { host, auth })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"id": 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect(&self.host).map_err(|e| format!("connect {}: {e}", self.host))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
        let auth = if self.auth.is_empty() { String::new() } else { format!("Authorization: {}\r\n", self.auth) };
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad HTTP response")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
        let mut payload = raw[split + 4..].to_vec();
        if head.contains("transfer-encoding: chunked") {
            payload = dechunk(&payload).ok_or("bad chunked body")?;
        }
        let first = head.lines().next().unwrap_or("").to_string();
        let v: Value = match serde_json::from_slice(&payload) {
            Ok(v) => v,
            Err(_) => return Err(format!("HTTP {first}")),
        };
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            let msg = e.get("message").and_then(|m| m.as_str()).map(str::to_string).unwrap_or_else(|| e.to_string());
            return Err(format!("{method}: {msg}"));
        }
        if !first.contains(" 200") {
            return Err(format!("HTTP {first}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let size_txt = std::str::from_utf8(&b[..eol]).ok()?;
        let size = usize::from_str_radix(size_txt.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(..size)?);
        b = b.get(size + 2..)?;
    }
}

/// Reads "user:password" (one line) from a file only the pool's user can read; the password never
/// goes on a command line.
pub fn credentials(path: &str) -> Result<(String, String), String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let line = t.lines().next().unwrap_or("").trim();
    let (u, p) = line.split_once(':').ok_or(format!("{path}: expected user:password"))?;
    Ok((u.to_string(), p.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn chunks() {
        assert_eq!(super::dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(), b"abcde");
    }

    #[test]
    fn b64() {
        assert_eq!(super::base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(super::base64(b"ab"), "YWI=");
        assert_eq!(super::base64(b"a"), "YQ==");
    }
}
