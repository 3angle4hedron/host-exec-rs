//! Wire format HE1 for host-exec's own pure decision core (see `WIRE.md`), plus the pure-Rust
//! twin (`handle_twin`) that mirrors `rattle/core/src/main.rt`.
//!
//! The twin reuses the policy/receipts helpers (`parse_allow_twin`, `sensitive_path_twin`,
//! `within`, `scope_candidates_twin`, `utc_iso_twin`) so there is one Rust oracle for both the
//! in-process calls and the wire-level differential tests.

use crate::policy::{parse_allow_twin, scope_candidates_twin, sensitive_path_twin, within};
use crate::receipts::utc_iso_twin;
use crate::verified_wire::{hex, unhex};
use std::collections::BTreeSet;
use std::path::Path;

/// Encode `HE1 ALLOW`.
pub fn encode_allow(text: &str) -> String {
    format!("HE1 ALLOW\nTEXT {}\n", hex(text))
}

/// Encode `HE1 CWD`.
pub fn encode_cwd(raw: &str) -> String {
    format!("HE1 CWD\nRAW {}\n", hex(raw))
}

/// Encode `HE1 SCOPE`.
pub fn encode_scope(argv: &[String]) -> String {
    let mut out = format!("HE1 SCOPE\nARGC {}\n", argv.len());
    for a in argv {
        out.push_str(&hex(a));
        out.push('\n');
    }
    out
}

/// Encode `HE1 JAIL`.
pub fn encode_jail(paths: &[String], roots: &[String], denied: &[String]) -> String {
    let mut out = format!("HE1 JAIL\nPATHS {}\n", paths.len());
    for p in paths {
        out.push_str("PATH ");
        out.push_str(&hex(p));
        out.push('\n');
    }
    out.push_str(&format!("ROOTS {}\n", roots.len()));
    for r in roots {
        out.push_str("ROOT ");
        out.push_str(&hex(r));
        out.push('\n');
    }
    out.push_str(&format!("DENY {}\n", denied.len()));
    for d in denied {
        out.push_str("DENYROOT ");
        out.push_str(&hex(d));
        out.push('\n');
    }
    out
}

/// Encode `HE1 UTC`.
pub fn encode_utc(ts: u64) -> String {
    format!("HE1 UTC\nTS {ts}\n")
}

fn parse_count(s: &str) -> Option<usize> {
    if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_ts(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Errors that are plain wire codes the core returns.
fn err(code: &str) -> String {
    format!("ERR {code}")
}

fn take(lines: &[String], pos: usize) -> Result<(&str, usize), &'static str> {
    lines.get(pos).map(|l| (l.as_str(), pos + 1)).ok_or("short_body")
}

fn take_field<'a>(lines: &'a [String], pos: usize, prefix: &str) -> Result<(&'a str, usize), &'static str> {
    let (line, next) = take(lines, pos)?;
    line.strip_prefix(prefix).map(|r| (r, next)).ok_or("bad_field")
}

/// The pure-Rust twin of `rattle/core/src/main.rt`: same HE1 grammar and same answers.
pub fn handle_twin(input: &str) -> String {
    match handle_twin_result(input) {
        Ok(line) => line,
        Err(code) => err(code),
    }
}

fn handle_twin_result(input: &str) -> Result<String, &'static str> {
    let body = input.strip_suffix('\n').ok_or("bad_header")?;
    let lines: Vec<String> = body.split('\n').map(str::to_string).collect();
    let first = lines.first().ok_or("bad_header")?;
    let op = first.strip_prefix("HE1 ").ok_or("bad_header")?;
    let pos = 1usize;
    match op {
        "ALLOW" => {
            let (text_hex, p1) = take_field(&lines, pos, "TEXT ")?;
            let text = unhex(text_hex)?;
            if p1 != lines.len() {
                return Err("trailing_data");
            }
            match parse_allow_twin(&text) {
                Ok(set) => {
                    let joined = set.iter().cloned().collect::<Vec<_>>().join("\n");
                    Ok(format!("OK {}", hex(&joined)))
                }
                Err((line, bad)) => Ok(format!("ERR bad_name {} {}", line, hex(&bad))),
            }
        }
        "CWD" => {
            let (raw_hex, p1) = take_field(&lines, pos, "RAW ")?;
            let raw = unhex(raw_hex)?;
            if p1 != lines.len() {
                return Err("trailing_data");
            }
            if raw.trim().is_empty() {
                Ok("REFUSE empty".into())
            } else if raw.chars().any(char::is_control) {
                Ok("REFUSE control".into())
            } else {
                Ok("OK".into())
            }
        }
        "SCOPE" => {
            let (argc_text, mut p) = take_field(&lines, pos, "ARGC ")?;
            let argc = parse_count(argc_text).ok_or("bad_count")?;
            let mut argv = Vec::new();
            for _ in 0..argc {
                let (h, np) = take(&lines, p)?;
                p = np;
                argv.push(unhex(h)?);
            }
            if p != lines.len() {
                return Err("trailing_data");
            }
            let cands = scope_candidates_twin(&argv);
            let mut out = format!("OK {}", cands.len());
            for c in &cands {
                out.push_str(" x");
                out.push_str(&hex(c));
            }
            Ok(out)
        }
        "UTC" => {
            let (ts_text, p1) = take_field(&lines, pos, "TS ")?;
            if p1 != lines.len() {
                return Err("trailing_data");
            }
            let ts = parse_ts(ts_text).ok_or("bad_ts")?;
            Ok(format!("OK {}", hex(&utc_iso_twin(ts))))
        }
        "JAIL" => {
            let (paths_text, mut p) = take_field(&lines, pos, "PATHS ")?;
            let npaths = parse_count(paths_text).ok_or("bad_count")?;
            let mut paths = Vec::new();
            for _ in 0..npaths {
                let (h, np) = take_field(&lines, p, "PATH ")?;
                p = np;
                paths.push(unhex(h)?);
            }
            let (roots_text, np) = take_field(&lines, p, "ROOTS ")?;
            p = np;
            let nroots = parse_count(roots_text).ok_or("bad_count")?;
            let mut roots = Vec::new();
            for _ in 0..nroots {
                let (h, nnp) = take_field(&lines, p, "ROOT ")?;
                p = nnp;
                roots.push(unhex(h)?);
            }
            let (deny_text, np) = take_field(&lines, p, "DENY ")?;
            p = np;
            let ndenied = parse_count(deny_text).ok_or("bad_count")?;
            let mut denies = Vec::new();
            for _ in 0..ndenied {
                let (h, nnp) = take_field(&lines, p, "DENYROOT ")?;
                p = nnp;
                denies.push(unhex(h)?);
            }
            if p != lines.len() {
                return Err("trailing_data");
            }
            for path in &paths {
                let pp = Path::new(path);
                if let Some((kind, comp)) = sensitive_path_twin(pp) {
                    return Ok(format!("REFUSE sensitive {} {}", kind, hex(&comp)));
                }
                if denies.iter().any(|d| within(pp, Path::new(d))) {
                    return Ok(format!("REFUSE denied {}", hex(path)));
                }
                if !roots.iter().any(|r| within(pp, Path::new(r))) {
                    return Ok(format!("REFUSE outside {}", hex(path)));
                }
            }
            Ok("OK".into())
        }
        _ => Err("bad_op"),
    }
}

/// Helper for tests: names of the allowlist set as the wire `OK` payload.
pub fn allow_ok_payload(set: &BTreeSet<String>) -> String {
    hex(&set.iter().cloned().collect::<Vec<_>>().join("\n"))
}
