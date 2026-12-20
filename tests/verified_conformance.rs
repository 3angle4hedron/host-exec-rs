//! Conformance for the reused verified-core argv validator: every vector in
//! `vectors/argv-v1.jsonl` (copied verbatim from verified-core-rs) must produce the recorded
//! response through host-exec's pure-Rust twin, and both host-exec's decision and the twin must
//! match the real verified-core Rattle binary on every vector plus a >=1000-case randomized
//! differential sweep. `rattle/check.sh` sets `VERIFIED_CORE_BIN` to that binary.

use host_exec::rattle_core::{check_argv_wire, twin_wire_line, verified_core_binary, wire_line};
use host_exec::verified_wire::{encode, WireDecision};
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

fn vectors() -> Vec<Value> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/argv-v1.jsonl")).unwrap();
    text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn allow_set(v: &Value) -> BTreeSet<String> {
    strs(&v["allow"]).into_iter().collect()
}

fn argv_of(v: &Value) -> Vec<String> {
    strs(&v["argv"])
}

fn verified_binary() -> Option<String> {
    match std::env::var("VERIFIED_CORE_BIN") {
        Ok(path) => {
            assert!(
                std::path::Path::new(&path).is_file(),
                "VERIFIED_CORE_BIN {path} is not a file"
            );
            Some(path)
        }
        Err(_) => verified_core_binary().map(|p| p.display().to_string()),
    }
}

fn run_binary_bytes(binary: &str, req: &[u8]) -> String {
    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(req).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "verified-core exited {}", out.status);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.ends_with('\n'), "response must end in LF: {text:?}");
    text.trim_end_matches('\n').to_string()
}

fn run_binary(binary: &str, req: &str) -> String {
    run_binary_bytes(binary, req.as_bytes())
}

#[test]
fn vectors_match_host_exec_twin_and_wire_decision() {
    let all = vectors();
    assert!(all.len() >= 100, "vector file shrank to {}", all.len());
    for v in &all {
        let allow = allow_set(v);
        let argv = argv_of(v);
        let confirm = v["confirm"].as_bool().unwrap();
        let expect = v["expect"].as_str().unwrap();
        let twin = twin_wire_line(&allow, &argv, confirm);
        assert_eq!(twin, expect, "twin {} ({:?})", v["name"], argv);
        let wire = wire_line(&check_argv_wire(&allow, &argv, confirm));
        assert_eq!(wire, expect, "wired decision {} ({:?})", v["name"], argv);
    }
}

#[test]
fn vectors_match_the_verified_core_binary() {
    let Some(binary) = verified_binary() else {
        return;
    };
    for v in &vectors() {
        let allow = allow_set(v);
        let argv = argv_of(v);
        let confirm = v["confirm"].as_bool().unwrap();
        let expect = v["expect"].as_str().unwrap();
        let req = encode(confirm, &allow, &argv);
        let got = run_binary(&binary, &req);
        assert_eq!(got, expect, "verified-core binary {}", v["name"]);
        assert_eq!(twin_wire_line(&allow, &argv, confirm), got, "twin {}", v["name"]);
    }
}

/// Differential sweep of host-exec's twin AND its wired decision against the verified-core
/// Rattle binary. Only runs when the binary is present.
#[test]
fn verified_core_agrees_with_host_exec_on_random_requests() {
    let Some(binary) = verified_binary() else {
        return;
    };
    const POOL: &[&str] = &[
        "git",
        "GIT",
        "docker",
        "systemctl",
        "gh",
        "cargo",
        "hermes",
        "journalctl",
        "rm",
        "dd",
        "chmod",
        "curl",
        "wget",
        "ls",
        "sh",
        "bash",
        "env",
        "sudo",
        "mkfs.ext4",
        "push",
        "reset",
        "clean",
        "branch",
        "tag",
        "stash",
        "drop",
        "clear",
        "filter-branch",
        "commit",
        "-c",
        "core.fsmonitor=sh",
        "--config-env",
        "--exec-path=/tmp",
        "-C",
        "repo",
        "stop",
        "restart",
        "status",
        "--hard",
        "--force",
        "-f",
        "-fd",
        "-D",
        "-d",
        "--delete",
        "-rf",
        "-r",
        "--recursive",
        "/",
        "/*",
        "~",
        "$HOME",
        "777",
        "of=/dev/sda",
        "| sh",
        "curl|sh",
        "rm -rf /",
        ".env",
        ".env.local",
        "a/.ssh/id_rsa",
        "key.pem",
        "x=.env",
        "a:b/.gnupg/c",
        "prune",
        "container",
        "compose",
        "down",
        "kill",
        "system",
        "--vacuum-size=1G",
        "publish",
        "release",
        "repo",
        "delete",
        "a b",
        "é",
        "–",
        "/usr/bin/git",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{a0}b",
        "",
    ];
    const ALLOWS: &[&[&str]] = &[
        &["git", "docker", "systemctl", "gh", "cargo", "journalctl", "hermes"],
        &[
            "git",
            "docker",
            "systemctl",
            "gh",
            "cargo",
            "journalctl",
            "rm",
            "dd",
            "chmod",
            "curl",
            "wget",
            "ls",
            "sh",
        ],
        &[],
    ];
    let mut state: u64 = 0x9E3779B97F4A7C15;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    for i in 0..1500 {
        let n = 1 + next() % 5;
        let mut argv: Vec<String> = (0..n).map(|_| POOL[next() % POOL.len()].to_string()).collect();
        if i % 5 == 0 {
            argv[0] = [
                "git",
                "docker",
                "systemctl",
                "gh",
                "cargo",
                "journalctl",
                "rm",
                "dd",
                "chmod",
            ][next() % 9]
                .to_string();
        }
        let allow_slice = ALLOWS[next() % ALLOWS.len()];
        let allow: BTreeSet<String> = allow_slice.iter().map(|s| s.to_string()).collect();
        let confirm = next() % 2 == 0;
        let req = encode(confirm, &allow, &argv);
        let core = run_binary(&binary, &req);
        let twin = twin_wire_line(&allow, &argv, confirm);
        assert_eq!(twin, core, "twin argv {argv:?} confirm {confirm}");
        let wired = wire_line(&check_argv_wire(&allow, &argv, confirm));
        assert_eq!(wired, core, "wired argv {argv:?} confirm {confirm}");
    }
}

#[test]
fn wire_decision_decode_is_fail_closed() {
    assert!(host_exec::verified_wire::decode("ALLOW").is_some());
    assert!(host_exec::verified_wire::decode("ERR bad_header").is_none());
    assert!(host_exec::verified_wire::decode("REFUSE made_up").is_none());
    assert!(host_exec::verified_wire::decode("CONFIRM unknown reason").is_none());
    assert!(host_exec::verified_wire::decode("ALLOW extra").is_none());
    assert_eq!(
        host_exec::verified_wire::decode("REFUSE forbidden_pattern"),
        Some(WireDecision::Refuse("forbidden_pattern"))
    );
}
