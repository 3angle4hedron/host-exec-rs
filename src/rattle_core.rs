//! Process boundary to the two Rattle cores (never FFI).
//!
//! * `verified-core-rs`'s VC1 ARGV validator decides argv allowlist/pattern/confirm policy
//!   (reused; not rebuilt here).
//! * this repo's HE1 core decides allowlist parsing, raw-cwd validation, canonical-path jail
//!   checks, argv path-candidate extraction and UTC receipt timestamps.
//!
//! Rattle emits static x86-64 Linux only. On every other target — or when a core binary is
//! missing, exits non-zero, or answers anything malformed — the pure-Rust twin answers instead;
//! the vectors and differential tests in `tests/` hold the two identical. Filesystem
//! canonicalization never crosses the boundary: Rust canonicalizes first and passes only strings.

use crate::policy::{check_argv_twin, parse_allow_twin, scope_candidates_twin, sensitive_path_twin, within, Decision};
use crate::rattle_wire;
use crate::receipts::utc_iso_twin;
use crate::verified_wire::{self, WireDecision, REFUSE_CODES};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// True only on the target Rattle emits binaries for.
pub fn is_supported_target() -> bool {
    cfg!(all(target_arch = "x86_64", target_os = "linux"))
}

fn env_or_install(names: &[&str], install_rel: &str) -> Option<PathBuf> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            if !value.is_empty() {
                let path = PathBuf::from(value);
                if path.is_file() {
                    return Some(path);
                }
            }
        }
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let path = home.join(install_rel);
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Path of the reused verified-core Rattle binary, if present.
pub fn verified_core_binary() -> Option<PathBuf> {
    env_or_install(
        &["HOST_EXEC_VERIFIED_CORE_BIN", "VERIFIED_CORE_BIN"],
        ".local/share/host-exec/verified-core-rattle",
    )
}

/// Path of this repo's host-exec pure-slice Rattle binary, if present.
pub fn new_core_binary() -> Option<PathBuf> {
    env_or_install(
        &["HOST_EXEC_RATTLE_CORE_BIN"],
        ".local/share/host-exec/host-exec-rattle",
    )
}

/// Run one core process, returning stdout without its single trailing LF. `None` on spawn
/// failure, non-zero exit, invalid UTF-8, or a missing/extra line terminator.
pub fn run_core(binary: &Path, request: &str) -> Option<String> {
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(request.as_bytes()).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    if !text.ends_with('\n') {
        return None;
    }
    let body = &text[..text.len() - 1];
    if body.ends_with('\n') {
        return None;
    }
    Some(body.to_string())
}

fn twin_decision(allow: &BTreeSet<String>, argv: &[String], confirm: bool) -> WireDecision {
    match check_argv_twin(allow, argv, confirm) {
        Decision::Allow => WireDecision::Allow,
        Decision::Confirm(reason) => WireDecision::Confirm(reason),
        Decision::Refuse { code, .. } => {
            let stat = REFUSE_CODES
                .iter()
                .find(|c| **c == code)
                .copied()
                .unwrap_or("invalid_argv");
            WireDecision::Refuse(stat)
        }
    }
}

/// Wire response line for a decision (`ALLOW`, `CONFIRM <reason>`, `REFUSE <code>`).
pub fn wire_line(decision: &WireDecision) -> String {
    match decision {
        WireDecision::Allow => "ALLOW".to_string(),
        WireDecision::Confirm(reason) => format!("CONFIRM {reason}"),
        WireDecision::Refuse(code) => format!("REFUSE {code}"),
    }
}

/// The pure-Rust twin's answer as a VC1 wire response line (never spawns the core).
pub fn twin_wire_line(allow: &BTreeSet<String>, argv: &[String], confirm: bool) -> String {
    wire_line(&twin_decision(allow, argv, confirm))
}

/// Decide argv policy: ask the reused verified-core Rattle binary first, fall back to the twin.
pub fn check_argv_wire(allow: &BTreeSet<String>, argv: &[String], confirm: bool) -> WireDecision {
    if is_supported_target() {
        if let Some(binary) = verified_core_binary() {
            let request = verified_wire::encode(confirm, allow, argv);
            if let Some(line) = run_core(&binary, &request) {
                if !line.contains('\n') {
                    if let Some(decision) = verified_wire::decode(&line) {
                        return decision;
                    }
                }
            }
        }
    }
    twin_decision(allow, argv, confirm)
}

/// Parse an allowlist file: ask the HE1 core, fall back to the twin.
pub fn parse_allow(text: &str) -> Result<BTreeSet<String>, String> {
    if is_supported_target() {
        if let Some(binary) = new_core_binary() {
            let request = rattle_wire::encode_allow(text);
            if let Some(line) = run_core(&binary, &request) {
                if !line.contains('\n') {
                    if let Some(rest) = line.strip_prefix("OK ") {
                        if let Ok(decoded) = verified_wire::unhex(rest) {
                            let mut set = BTreeSet::new();
                            if !decoded.is_empty() {
                                for name in decoded.split('\n') {
                                    set.insert(name.to_string());
                                }
                            }
                            return Ok(set);
                        }
                    } else if let Some(rest) = line.strip_prefix("ERR bad_name ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(lineno), Some(text_hex)) = (parts.next(), parts.next()) {
                            if let Ok(line_no) = lineno.parse::<usize>() {
                                if let Ok(bad) = verified_wire::unhex(text_hex) {
                                    return Err(format!(
                                        "allow file line {line_no}: `{bad}` is not a bare executable name"
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    parse_allow_twin(text)
        .map_err(|(line_no, bad)| format!("allow file line {line_no}: `{bad}` is not a bare executable name"))
}

/// Raw cwd-string validation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CwdRaw {
    Ok,
    Empty,
    Control,
}

/// Validate the raw cwd string (trim-empty before control chars, as resolve_cwd does).
pub fn validate_cwd_raw(raw: &str) -> CwdRaw {
    if is_supported_target() {
        if let Some(binary) = new_core_binary() {
            let request = rattle_wire::encode_cwd(raw);
            if let Some(line) = run_core(&binary, &request) {
                match line.as_str() {
                    "OK" => return CwdRaw::Ok,
                    "REFUSE empty" => return CwdRaw::Empty,
                    "REFUSE control" => return CwdRaw::Control,
                    _ => {}
                }
            }
        }
    }
    if raw.trim().is_empty() {
        CwdRaw::Empty
    } else if raw.chars().any(char::is_control) {
        CwdRaw::Control
    } else {
        CwdRaw::Ok
    }
}

/// Extract path candidates from argv (the string-normalization half of `check_scope`).
pub fn scope_candidates(argv: &[String]) -> Vec<String> {
    if is_supported_target() {
        if let Some(binary) = new_core_binary() {
            let request = rattle_wire::encode_scope(argv);
            if let Some(line) = run_core(&binary, &request) {
                if !line.contains('\n') {
                    let mut parts = line.split(' ');
                    if parts.next() == Some("OK") {
                        if let Some(count_text) = parts.next() {
                            if let Ok(count) = count_text.parse::<usize>() {
                                let mut out = Vec::new();
                                let mut ok = true;
                                for token in parts {
                                    match token.strip_prefix('x') {
                                        Some(h) => match verified_wire::unhex(h) {
                                            Ok(s) => out.push(s),
                                            Err(_) => {
                                                ok = false;
                                                break;
                                            }
                                        },
                                        None => {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                                if ok && out.len() == count {
                                    return out;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    scope_candidates_twin(argv)
}

/// Path-jail decision over strings already canonicalized by the Rust side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailDecision {
    Allow,
    Sensitive(&'static str, String),
    Denied(String),
    Outside(String),
}

/// Check canonical path strings against sensitive components, denied roots and allowed roots.
pub fn jail_check(paths: &[String], roots: &[String], denied: &[String]) -> JailDecision {
    if is_supported_target() {
        if let Some(binary) = new_core_binary() {
            let request = rattle_wire::encode_jail(paths, roots, denied);
            if let Some(line) = run_core(&binary, &request) {
                if !line.contains('\n') {
                    if line == "OK" {
                        return JailDecision::Allow;
                    }
                    if let Some(rest) = line.strip_prefix("REFUSE sensitive ") {
                        let mut parts = rest.splitn(2, ' ');
                        if let (Some(kind), Some(comp_hex)) = (parts.next(), parts.next()) {
                            let kind_static = match kind {
                                "dir" => Some("dir"),
                                "env" => Some("env"),
                                "pem" => Some("pem"),
                                _ => None,
                            };
                            if let (Some(k), Ok(comp)) = (kind_static, verified_wire::unhex(comp_hex)) {
                                return JailDecision::Sensitive(k, comp);
                            }
                        }
                    }
                    if let Some(rest) = line.strip_prefix("REFUSE denied ") {
                        if let Ok(path) = verified_wire::unhex(rest) {
                            return JailDecision::Denied(path);
                        }
                    }
                    if let Some(rest) = line.strip_prefix("REFUSE outside ") {
                        if let Ok(path) = verified_wire::unhex(rest) {
                            return JailDecision::Outside(path);
                        }
                    }
                }
            }
        }
    }
    for path in paths {
        let pp = Path::new(path);
        if let Some((kind, comp)) = sensitive_path_twin(pp) {
            return JailDecision::Sensitive(kind, comp);
        }
        if denied.iter().any(|d| within(pp, Path::new(d))) {
            return JailDecision::Denied(path.clone());
        }
        if !roots.iter().any(|r| within(pp, Path::new(r))) {
            return JailDecision::Outside(path.clone());
        }
    }
    JailDecision::Allow
}

/// Format unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC), via the HE1 core with twin fallback.
pub fn utc_iso(ts: u64) -> String {
    if is_supported_target() {
        if let Some(binary) = new_core_binary() {
            let request = rattle_wire::encode_utc(ts);
            if let Some(line) = run_core(&binary, &request) {
                if !line.contains('\n') {
                    if let Some(rest) = line.strip_prefix("OK ") {
                        if let Ok(decoded) = verified_wire::unhex(rest) {
                            return decoded;
                        }
                    }
                }
            }
        }
    }
    utc_iso_twin(ts)
}

/// Human message for a sensitive component refusal (shared by cwd and argv path checks).
pub fn sensitive_message(kind: &str, component: &str) -> String {
    match kind {
        "dir" => format!("path touches a refused directory: {component}"),
        "env" => format!("refused secret file pattern: {component}"),
        _ => format!("refused key file pattern: {component}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_binaries_never_point_at_the_rattle_compiler() {
        for path in [verified_core_binary(), new_core_binary()].into_iter().flatten() {
            let text = path.to_string_lossy().to_string();
            assert!(
                !text.contains("rattle-toolchain"),
                "core binary must be the built core, not the compiler: {text}"
            );
        }
    }

    #[test]
    fn wiring_answers_like_the_twin() {
        let allow: BTreeSet<String> = ["git", "docker", "systemctl", "gh", "cargo", "journalctl"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let argv = vec!["git".to_string(), "status".to_string()];
        let wire = check_argv_wire(&allow, &argv, false);
        let twin = twin_decision(&allow, &argv, false);
        assert_eq!(wire, twin);
    }

    #[test]
    fn malformed_allow_is_refused_through_either_path() {
        assert!(parse_allow("git\n/usr/bin/x\n").is_err());
        assert!(parse_allow("# c\ngit\n  Docker \n").unwrap().contains("docker"));
    }
}
