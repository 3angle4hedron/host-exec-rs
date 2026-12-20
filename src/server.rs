//! Loopback HTTP server: `/health`, `/exec`, `/receipts`, `/policy`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::exec;
use crate::policy::{Decision, Policy, CONFIRM_RULES, FORBIDDEN_COMMANDS, FORBIDDEN_PATTERNS};
use crate::receipts::{self, utc_iso, Receipt};
use crate::VERSION;

pub const DEFAULT_PORT: u16 = 8786;
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const MAX_TIMEOUT_MS: u64 = 300_000;
pub const MIN_TIMEOUT_MS: u64 = 100;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub port: u16,
    pub token: String,
    pub home: PathBuf,
    pub allow_file: PathBuf,
    pub receipts_file: PathBuf,
}

impl Config {
    /// Token from the token file (created 0600 if missing), loopback bind, default paths.
    pub fn new(
        home: PathBuf,
        bind: String,
        port: u16,
        token_file: PathBuf,
        allow_file: PathBuf,
        receipts_file: PathBuf,
    ) -> Result<Config, String> {
        let token = crate::token::ensure_token_file(&token_file)?;
        crate::token::ensure_allow_file(&allow_file)?;
        Ok(Config {
            bind,
            port,
            token,
            home,
            allow_file,
            receipts_file,
        })
    }
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Response {
    status: u16,
    reason: &'static str,
    body: String,
    empty: bool,
}

impl Response {
    fn json(status: u16, reason: &'static str, body: String) -> Self {
        Response {
            status,
            reason,
            body,
            empty: false,
        }
    }

    fn from_value(status: u16, reason: &'static str, v: Value) -> Self {
        Response::json(status, reason, v.to_string())
    }

    fn error(status: u16, reason: &'static str, code: &str, message: &str) -> Self {
        Response::from_value(status, reason, json!({"ok": false, "code": code, "error": message}))
    }

    fn empty(status: u16, reason: &'static str) -> Self {
        Response {
            status,
            reason,
            body: String::new(),
            empty: true,
        }
    }
}

fn reason_for(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "Error",
    }
}

/// Validate the bind address is loopback, then bind. Updates `port` if 0 was requested.
pub fn bind(mut cfg: Config) -> Result<(TcpListener, Config), String> {
    let ip: IpAddr = cfg
        .bind
        .parse()
        .map_err(|_| format!("bind address `{}` is not an IP address (loopback only)", cfg.bind))?;
    if !ip.is_loopback() {
        return Err(format!(
            "refusing non-loopback bind address `{}` — loopback only",
            cfg.bind
        ));
    }
    let listener = TcpListener::bind((ip, cfg.port)).map_err(|e| format!("bind {}:{}: {e}", cfg.bind, cfg.port))?;
    cfg.port = listener.local_addr().map(|a| a.port()).unwrap_or(cfg.port);
    Ok((listener, cfg))
}

/// Serve forever on a bound listener, one thread per connection.
pub fn serve(listener: TcpListener, cfg: Arc<Config>) {
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let cfg = Arc::clone(&cfg);
                thread::spawn(move || handle_connection(s, &cfg));
            }
            Err(e) => eprintln!("host-exec: accept error: {e}"),
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

enum ReadErr {
    Closed,
    TooLarge,
    Bad,
}

fn read_request(stream: &mut TcpStream) -> Result<Request, ReadErr> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(ReadErr::Closed),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(ReadErr::Bad),
        }
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 32 * 1024 {
            return Err(ReadErr::Bad);
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(ReadErr::Bad)?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or(ReadErr::Bad)?.to_string();
    let target = parts.next().ok_or(ReadErr::Bad)?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err(ReadErr::TooLarge);
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(ReadErr::Bad),
        }
    }
    body.truncate(content_len);
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn respond(stream: &mut TcpStream, resp: &Response) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n",
        resp.status,
        resp.reason,
        resp.body.len()
    );
    if !resp.empty {
        head.push_str("Content-Type: application/json; charset=utf-8\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !resp.empty {
        let _ = stream.write_all(resp.body.as_bytes());
    }
    let _ = stream.flush();
}

fn request_token(req: &Request) -> Option<String> {
    if let Some(t) = req.headers.get("x-host-exec-token") {
        if !t.is_empty() {
            return Some(t.clone());
        }
    }
    if let Some(a) = req.headers.get("authorization") {
        if let Some(rest) = a.strip_prefix("Bearer ") {
            let rest = rest.trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authorized(cfg: &Config, req: &Request) -> bool {
    match request_token(req) {
        Some(t) => constant_time_eq(&t, &cfg.token),
        None => false,
    }
}

fn policy_for(cfg: &Config) -> Result<Policy, String> {
    Policy::load(&cfg.allow_file, &cfg.home)
}

fn health_json(cfg: &Config) -> Value {
    let allow_count = policy_for(cfg).map(|p| p.allow.len()).ok();
    json!({
        "ok": true,
        "service": "host-exec",
        "version": VERSION,
        "bind": cfg.bind,
        "port": cfg.port,
        "default_deny": true,
        "allow_count": allow_count,
        "receipts_file": cfg.receipts_file.display().to_string(),
    })
}

pub fn policy_json(p: &Policy) -> Value {
    json!({
        "ok": true,
        "default_deny": true,
        "allow": p.allow_list(),
        "allowed_roots": p.allowed_roots.iter().map(|x| x.display().to_string()).collect::<Vec<_>>(),
        "denied_roots": p.denied_roots.iter().map(|x| x.display().to_string()).collect::<Vec<_>>(),
        "forbidden_commands": FORBIDDEN_COMMANDS,
        "forbidden_patterns": FORBIDDEN_PATTERNS,
        "confirm_rules": CONFIRM_RULES,
        "default_timeout_ms": DEFAULT_TIMEOUT_MS,
        "max_timeout_ms": MAX_TIMEOUT_MS,
    })
}

fn receipts_json(cfg: &Config, limit: usize) -> Value {
    let items = receipts::list_recent(&cfg.receipts_file, limit);
    json!({
        "ok": true,
        "count": items.len(),
        "limit": limit,
        "receipts_file": cfg.receipts_file.display().to_string(),
        "receipts": items,
    })
}

#[derive(Debug, Deserialize)]
struct ExecRequest {
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    confirm: Option<bool>,
}

#[allow(clippy::too_many_arguments)]
fn record(
    cfg: &Config,
    argv: &[String],
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    confirm: bool,
    decision: &str,
    code: &str,
    reason: &str,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    timed_out: bool,
    truncated: bool,
) -> String {
    let ts = receipts::now_unix();
    let id = receipts::new_id();
    let receipt = Receipt {
        id: id.clone(),
        ts_unix: ts,
        time_utc: utc_iso(ts),
        argv: argv.to_vec(),
        cwd: cwd.map(str::to_string),
        timeout_ms,
        confirm,
        decision: decision.to_string(),
        code: code.to_string(),
        reason: reason.to_string(),
        exit_code,
        duration_ms,
        timed_out,
        truncated,
    };
    if let Err(e) = receipts::append(&cfg.receipts_file, &receipt) {
        eprintln!("host-exec: receipt write failed: {e}");
    }
    id
}

fn refuse_response(cfg: &Config, req: &ExecRequest, status: u16, code: &str, reason: &str, decision: &str) -> Response {
    let id = record(
        cfg,
        &req.argv,
        req.cwd.as_deref(),
        req.timeout_ms,
        req.confirm.unwrap_or(false),
        decision,
        code,
        reason,
        None,
        None,
        false,
        false,
    );
    Response::from_value(
        status,
        reason_for(status),
        json!({"ok": false, "code": code, "error": reason, "receipt_id": id}),
    )
}

fn handle_exec(cfg: &Config, body: &[u8]) -> Response {
    let req: ExecRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            let empty: Vec<String> = Vec::new();
            let id = record(
                cfg,
                &empty,
                None,
                None,
                false,
                "refused",
                "invalid_json",
                &format!("invalid JSON body: {e}"),
                None,
                None,
                false,
                false,
            );
            return Response::from_value(
                400,
                "Bad Request",
                json!({"ok": false, "code": "invalid_json", "error": format!("invalid JSON body: {e}"), "receipt_id": id}),
            );
        }
    };
    let confirm = req.confirm.unwrap_or(false);
    let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return refuse_response(
            cfg,
            &req,
            400,
            "invalid_timeout",
            &format!("timeout_ms must be between {MIN_TIMEOUT_MS} and {MAX_TIMEOUT_MS}"),
            "refused",
        );
    }

    let policy = match policy_for(cfg) {
        Ok(p) => p,
        Err(e) => {
            let id = record(
                cfg,
                &req.argv,
                req.cwd.as_deref(),
                Some(timeout_ms),
                confirm,
                "error",
                "policy_error",
                &e,
                None,
                None,
                false,
                false,
            );
            return Response::from_value(
                500,
                "Internal Server Error",
                json!({"ok": false, "code": "policy_error", "error": e, "receipt_id": id}),
            );
        }
    };

    match policy.check_argv(&req.argv, confirm) {
        Decision::Confirm(reason) => {
            return refuse_response(cfg, &req, 409, "confirm_required", reason, "confirm_required");
        }
        Decision::Refuse { code, reason } => {
            return refuse_response(cfg, &req, 403, code, &reason, "refused");
        }
        Decision::Allow => {}
    }

    let cwd = match policy.resolve_cwd(req.cwd.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            return refuse_response(cfg, &req, e.status, e.code, &e.message, "refused");
        }
    };
    if let Decision::Refuse { code, reason } = policy.check_scope(&req.argv, &cwd) {
        return refuse_response(cfg, &req, 403, code, &reason, "refused");
    }

    match exec::run_argv(&req.argv, &cwd, timeout_ms) {
        Ok(out) => {
            let id = record(
                cfg,
                &req.argv,
                Some(&cwd.display().to_string()),
                Some(timeout_ms),
                confirm,
                "allowed",
                "",
                "",
                Some(out.exit_code),
                Some(out.duration_ms),
                out.timed_out,
                out.truncated,
            );
            Response::from_value(
                200,
                "OK",
                json!({
                    "ok": true,
                    "exit_code": out.exit_code,
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                    "timed_out": out.timed_out,
                    "truncated": out.truncated,
                    "duration_ms": out.duration_ms,
                    "cwd": cwd.display().to_string(),
                    "receipt_id": id,
                }),
            )
        }
        Err(e) => {
            let id = record(
                cfg,
                &req.argv,
                Some(&cwd.display().to_string()),
                Some(timeout_ms),
                confirm,
                "error",
                "spawn_failed",
                &e,
                None,
                None,
                false,
                false,
            );
            Response::from_value(
                500,
                "Internal Server Error",
                json!({"ok": false, "code": "spawn_failed", "error": e, "receipt_id": id}),
            )
        }
    }
}

fn parse_limit(query: &str) -> Result<usize, String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "limit" {
                let n: usize = v.parse().map_err(|_| "limit must be a number".to_string())?;
                if !(1..=500).contains(&n) {
                    return Err("limit must be between 1 and 500".into());
                }
                return Ok(n);
            }
        }
    }
    Ok(50)
}

fn route(cfg: &Config, req: &Request) -> Response {
    if req.method == "OPTIONS" {
        return Response::empty(204, "No Content");
    }
    if req.method == "GET" && req.path == "/health" {
        return Response::from_value(200, "OK", health_json(cfg));
    }
    if !authorized(cfg, req) {
        return Response::error(
            401,
            "Unauthorized",
            "unauthorized",
            "missing or wrong token (send X-Host-Exec-Token)",
        );
    }
    if req.method == "GET" && req.path == "/policy" {
        return match policy_for(cfg) {
            Ok(p) => Response::from_value(200, "OK", policy_json(&p)),
            Err(e) => Response::error(500, "Internal Server Error", "policy_error", &e),
        };
    }
    if req.method == "GET" && req.path == "/receipts" {
        return match parse_limit(&req.query) {
            Ok(limit) => Response::from_value(200, "OK", receipts_json(cfg, limit)),
            Err(e) => Response::error(400, "Bad Request", "invalid_query", &e),
        };
    }
    if req.method == "POST" && req.path == "/exec" {
        if req.body.len() > MAX_BODY_BYTES {
            return Response::error(413, "Payload Too Large", "too_large", "request body is too large");
        }
        return handle_exec(cfg, &req.body);
    }
    if matches!(req.path.as_str(), "/health" | "/policy" | "/receipts" | "/exec") {
        return Response::error(
            405,
            "Method Not Allowed",
            "method_not_allowed",
            "method not allowed for this route",
        );
    }
    Response::error(404, "Not Found", "not_found", "not found")
}

fn log_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn handle_connection(mut stream: TcpStream, cfg: &Config) {
    match read_request(&mut stream) {
        Ok(req) => {
            let method = req.method.clone();
            let path = req.path.clone();
            let resp = route(cfg, &req);
            println!(
                "host-exec: {} {} -> {}",
                log_safe(&method),
                log_safe(&path),
                resp.status
            );
            respond(&mut stream, &resp);
        }
        Err(ReadErr::TooLarge) => {
            let resp = Response::error(413, "Payload Too Large", "too_large", "request is too large");
            println!("host-exec: POST ? -> 413 Payload Too Large");
            respond(&mut stream, &resp);
        }
        Err(ReadErr::Closed) | Err(ReadErr::Bad) => {
            respond(&mut stream, &Response::empty(400, "Bad Request"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(!constant_time_eq("", "a"));
    }

    #[test]
    fn log_sanitizes_control_characters() {
        assert_eq!(log_safe("/exec"), "/exec");
        assert_eq!(log_safe("/x\u{1b}[31m\n"), "/x\\u{1b}[31m\\u{a}");
    }

    #[test]
    fn limit_parser_bounds() {
        assert_eq!(parse_limit("").unwrap(), 50);
        assert_eq!(parse_limit("limit=5&x=1").unwrap(), 5);
        assert!(parse_limit("limit=0").is_err());
        assert!(parse_limit("limit=501").is_err());
        assert!(parse_limit("limit=abc").is_err());
    }

    #[test]
    fn refuses_non_loopback_bind() {
        let cfg = Config {
            bind: "0.0.0.0".into(),
            port: 0,
            token: "x".into(),
            home: PathBuf::from("/tmp"),
            allow_file: PathBuf::from("/tmp/a"),
            receipts_file: PathBuf::from("/tmp/r"),
        };
        assert!(bind(cfg).unwrap_err().contains("non-loopback"));
    }
}
