//! Minimal HTTP/1.1 client for the localhost bridge (no TLS, no external crates).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

/// True once the response headers and their Content-Length body have arrived. Stops the read
/// loop before the peer closes, so a reset on close (or a slow FIN) cannot lose a response
/// that is already complete.
fn response_complete(buf: &[u8]) -> bool {
    let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let end = pos + 4;
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut content_len: Option<usize> = None;
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok();
            }
        }
    }
    match content_len {
        Some(cl) => buf.len() >= end + cl,
        None => false,
    }
}

/// Send one request to `host:port` and read the full response.
/// The bridge always answers with `Content-Length` and `Connection: close`.
pub fn http_request(
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_read_timeout(Some(timeout));
    let body_bytes = body.map(|b| b.as_bytes()).unwrap_or(&[]);
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nAccept: application/json\r\n");
    if let Some(t) = token {
        head.push_str(&format!("X-Host-Exec-Token: {t}\r\n"));
    }
    if body.is_some() {
        head.push_str("Content-Type: application/json\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body_bytes.len()));
    let mut payload = head.into_bytes();
    payload.extend_from_slice(body_bytes);
    stream.write_all(&payload).map_err(|e| format!("write request: {e}"))?;
    stream.flush().ok();

    // Read the full response. Cap at 16 MiB so a misbehaving peer cannot exhaust memory.
    const MAX_RESPONSE: usize = 16 * 1024 * 1024;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_RESPONSE {
                    return Err("response too large".into());
                }
                if response_complete(&buf) {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read response: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (no header terminator)".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status line".to_string())?;
    Ok(HttpResponse {
        status,
        body: body.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn sends_token_header_and_parses_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 2048];
            let mut head_end: Option<usize> = None;
            let mut content_len = 0usize;
            loop {
                let need_more = match head_end {
                    None => true,
                    Some(end) => {
                        if content_len == 0 {
                            let head = String::from_utf8_lossy(&buf[..end]);
                            for line in head.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                        buf.len() < end + content_len
                    }
                };
                if !need_more {
                    break;
                }
                match s.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if head_end.is_none() {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                head_end = Some(pos + 4);
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            assert!(req.contains("X-Host-Exec-Token: secret"));
            assert!(req.contains("POST /exec HTTP/1.1"));
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
        });
        let resp = http_request(
            "POST",
            &addr.ip().to_string(),
            addr.port(),
            "/exec",
            Some("secret"),
            Some(r#"{"argv":["git","status"]}"#),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, r#"{"ok":true}"#);
        handle.join().unwrap();
    }
}
