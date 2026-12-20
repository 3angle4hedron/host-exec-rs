//! Wire format v1 for the verified-core argv validator (reused from `verified-core-rs`).
//!
//! host-exec does NOT rebuild this core: the Rattle build lives in `verified-core-rs/rattle`
//! and is called as a process over stdin/stdout (never FFI). This module only encodes requests
//! and decodes the one-line responses of `verified-core-rs/WIRE.md`, so callers can swap the
//! Rattle binary and the pure-Rust twin without changing anything else.

use std::collections::BTreeSet;

/// Decision returned by the verified-core argv validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireDecision {
    /// `ALLOW`
    Allow,
    /// `CONFIRM <reason>` — destructive verb, resend with confirm.
    Confirm(&'static str),
    /// `REFUSE <code>`
    Refuse(&'static str),
}

/// Refusal codes of the v1 wire, as static strings for the policy decision.
pub const REFUSE_CODES: &[&str] = &[
    "invalid_argv",
    "forbidden_command",
    "not_allowed",
    "forbidden_pattern",
    "sensitive_path",
];

/// Confirm reasons the v1 core can emit; identical to host-exec's policy engine strings.
pub const CONFIRM_REASONS: &[&str] = &[
    "systemctl stop/restart/disable/mask/kill needs confirm:true",
    "docker rm/rmi/kill/stop/prune needs confirm:true",
    "docker compose down/rm/kill needs confirm:true",
    "git push --force needs confirm:true",
    "git reset --hard needs confirm:true",
    "git clean -f needs confirm:true",
    "git branch delete needs confirm:true",
    "git tag delete needs confirm:true",
    "git stash drop/clear needs confirm:true",
    "git filter-branch needs confirm:true",
    "gh repo/release delete needs confirm:true",
    "cargo publish/yank needs confirm:true",
    "journalctl --vacuum-* needs confirm:true",
];

/// Lowercase hex of the UTF-8 bytes.
pub fn hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decode lowercase hex pairs into UTF-8 text.
pub fn unhex(s: &str) -> Result<String, &'static str> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err("bad_hex");
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = nibble(b[i]).ok_or("bad_hex")?;
        let lo = nibble(b[i + 1]).ok_or("bad_hex")?;
        out.push(hi << 4 | lo);
        i += 2;
    }
    String::from_utf8(out).map_err(|_| "bad_utf8")
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Encode a VC1 ARGV request. The allowlist is sorted (BTreeSet order), as the wire expects.
pub fn encode(confirm: bool, allow: &BTreeSet<String>, argv: &[String]) -> String {
    let mut out = format!("VC1 ARGV\nCONFIRM {}\nALLOW", u8::from(confirm));
    for a in allow {
        out.push(' ');
        out.push_str(&hex(a));
    }
    out.push_str(&format!("\nARGC {}\n", argv.len()));
    for a in argv {
        out.push_str(&hex(a));
        out.push('\n');
    }
    out
}

/// Decode one response line (LF stripped) into a decision. Anything malformed, any `ERR`, or any
/// unknown code/reason returns `None` so the caller falls back to the Rust twin (fail-closed:
/// the twin still refuses malformed argv).
pub fn decode(line: &str) -> Option<WireDecision> {
    if line == "ALLOW" {
        return Some(WireDecision::Allow);
    }
    if let Some(rest) = line.strip_prefix("CONFIRM ") {
        return CONFIRM_REASONS
            .iter()
            .find(|r| **r == rest)
            .map(|r| WireDecision::Confirm(r));
    }
    if let Some(code) = line.strip_prefix("REFUSE ") {
        return REFUSE_CODES
            .iter()
            .find(|c| **c == code)
            .map(|c| WireDecision::Refuse(c));
    }
    None
}
