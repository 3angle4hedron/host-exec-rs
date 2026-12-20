//! Conformance for the HE1 host-exec pure-slice core: every vector in
//! `vectors/host-exec-v1.jsonl` must produce the recorded response through the pure-Rust twin,
//! both in-process and through the real Rattle binary when `HOST_EXEC_RATTLE_CORE_BIN` names it
//! (`rattle/check.sh` sets it), plus a >=1000-case randomized differential sweep.

use host_exec::rattle_wire::{encode_allow, encode_cwd, encode_jail, encode_scope, encode_utc, handle_twin};
use host_exec::verified_wire::hex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

fn vectors() -> Vec<Value> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/host-exec-v1.jsonl")).unwrap();
    text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn core_path() -> Option<String> {
    match std::env::var("HOST_EXEC_RATTLE_CORE_BIN") {
        Ok(path) => {
            assert!(
                std::path::Path::new(&path).is_file(),
                "HOST_EXEC_RATTLE_CORE_BIN {path} is not a file"
            );
            Some(path)
        }
        Err(_) => None,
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
    assert!(out.status.success(), "core exited {}", out.status);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.ends_with('\n'), "response must end in LF: {text:?}");
    text.trim_end_matches('\n').to_string()
}

fn run_binary(binary: &str, req: &str) -> String {
    run_binary_bytes(binary, req.as_bytes())
}

#[test]
fn vectors_pass_in_process() {
    let all = vectors();
    assert!(all.len() >= 100, "vector file shrank to {}", all.len());
    for v in &all {
        assert_eq!(
            handle_twin(v["request"].as_str().unwrap()),
            v["expect"].as_str().unwrap(),
            "{}",
            v["name"]
        );
    }
}

#[test]
fn vectors_pass_through_the_binary() {
    let Some(binary) = core_path() else {
        return;
    };
    for v in &vectors() {
        assert_eq!(
            run_binary(&binary, v["request"].as_str().unwrap()),
            v["expect"].as_str().unwrap(),
            "{}",
            v["name"]
        );
    }
}

/// A vector set that only ever says OK would pass a core that accepts everything.
#[test]
fn vectors_cover_every_outcome_and_refusal_code() {
    let all = vectors();
    let seen: BTreeSet<String> = all.iter().map(|v| v["expect"].as_str().unwrap().to_string()).collect();
    let has_prefix = |prefix: &str| seen.iter().any(|e| e.starts_with(prefix));
    assert!(seen.contains("OK"), "no plain OK (CWD/JAIL) vector");
    assert!(has_prefix("OK "), "no ALLOW/SCOPE/UTC OK vector");
    for want in [
        "REFUSE empty",
        "REFUSE control",
        "REFUSE denied ",
        "REFUSE outside ",
        "REFUSE sensitive dir ",
        "REFUSE sensitive env ",
        "REFUSE sensitive pem ",
        "ERR bad_name ",
        "ERR bad_header",
        "ERR bad_op",
        "ERR short_body",
        "ERR bad_field",
        "ERR bad_hex",
        "ERR bad_utf8",
        "ERR bad_count",
        "ERR bad_ts",
        "ERR trailing_data",
    ] {
        let exact = want.ends_with(' ') || want == "OK";
        let hit = if exact {
            seen.iter().any(|e| e.starts_with(want))
        } else {
            seen.contains(want)
        };
        assert!(hit, "no vector expects {want}");
    }
    // both parties: ALLOW ok + error, SCOPE ok, UTC ok
    let names: BTreeSet<&str> = all.iter().map(|v| v["name"].as_str().unwrap()).collect();
    for want in [
        "allow-empty",
        "allow-path-slash",
        "cwd-ok-abs",
        "cwd-empty",
        "cwd-control-del",
        "scope-flag-dash-C-attached",
        "jail-ok-project",
        "jail-outside-etc",
        "jail-denied-ssh-child",
        "jail-sensitive-env-local",
        "utc-epoch",
        "utc-year-10000",
    ] {
        assert!(names.contains(want), "missing vector {want}");
    }
}

#[test]
fn malformed_requests_fail_loud_and_never_ok() {
    let binary = core_path();
    let good_allow = encode_allow("git\n");
    let good_cwd = encode_cwd("repo");
    let good_scope = encode_scope(&["git".into(), "status".into()]);
    let good_utc = encode_utc(0);
    let good_jail = encode_jail(&["/home/user/projects".into()], &["/home/user/projects".into()], &[]);
    let cases: &[(&str, String, &str)] = &[
        ("empty", String::new(), "ERR bad_header"),
        ("no-final-lf", good_allow.trim_end().to_string(), "ERR bad_header"),
        ("wrong-version", good_allow.replace("HE1", "HE2"), "ERR bad_header"),
        ("crlf", good_allow.replace('\n', "\r\n"), "ERR bad_op"),
        ("bad-op", good_allow.replace("ALLOW", "NOPE"), "ERR bad_op"),
        ("short-body", "HE1 ALLOW\n".into(), "ERR short_body"),
        ("bad-field", good_allow.replace("TEXT ", "TXT "), "ERR bad_field"),
        ("odd-hex", good_allow.replace(&hex("git\n"), "6"), "ERR bad_hex"),
        (
            "upper-hex",
            good_allow.replace(&hex("git\n"), hex("git\n").to_uppercase().as_str()),
            "ERR bad_hex",
        ),
        ("non-hex", good_allow.replace(&hex("git\n"), "zz"), "ERR bad_hex"),
        ("bad-utf8", "HE1 ALLOW\nTEXT ff\n".into(), "ERR bad_utf8"),
        ("trailing", format!("{good_allow}00\n"), "ERR trailing_data"),
        ("short-cwd", "HE1 CWD\n".into(), "ERR short_body"),
        ("bad-cwd-field", good_cwd.replace("RAW ", "RAWX "), "ERR bad_field"),
        ("bad-utf8-cwd", "HE1 CWD\nRAW ff\n".into(), "ERR bad_utf8"),
        ("bad-count", good_scope.replace("ARGC 2", "ARGC two"), "ERR bad_count"),
        ("short-scope", good_scope.replace("ARGC 2", "ARGC 3"), "ERR short_body"),
        (
            "trailing-scope",
            good_scope.replace("ARGC 2", "ARGC 1"),
            "ERR trailing_data",
        ),
        ("bad-ts", good_utc.replace("TS 0", "TS -1"), "ERR bad_ts"),
        ("trailing-utc", format!("{good_utc}00\n"), "ERR trailing_data"),
        ("short-jail", "HE1 JAIL\nPATHS 0\nROOTS 0\n".into(), "ERR short_body"),
        ("trailing-jail", format!("{good_jail}00\n"), "ERR trailing_data"),
    ];
    for (name, req, want) in cases {
        let got = handle_twin(req);
        assert_eq!(got, *want, "{name}");
        assert!(!got.starts_with("OK"), "{name} must never answer OK");
        if let Some(binary) = &binary {
            let got = run_binary(binary, req);
            assert_eq!(got, *want, "{name} via binary");
            assert!(!got.starts_with("OK"), "{name} must never answer OK via binary");
        }
    }
}

#[test]
fn oversized_input_is_refused_by_the_binary() {
    let Some(binary) = core_path() else {
        return;
    };
    let big = "0".repeat((1 << 20) + 16);
    assert_eq!(run_binary(&binary, &big), "ERR too_large");
}

#[test]
fn oversized_input_is_too_large_even_when_the_cut_splits_a_utf8_sequence() {
    let Some(binary) = core_path() else {
        return;
    };
    let mut data = b"HE1 ALLOW\nTEXT ".to_vec();
    data.resize((1 << 20) - 1, b'a');
    data.extend_from_slice("€".as_bytes());
    assert!(data.len() > (1 << 20));
    assert_eq!(run_binary_bytes(&binary, &data), "ERR too_large");
}

#[test]
fn encode_helpers_match_wire_shape() {
    assert_eq!(encode_utc(0), "HE1 UTC\nTS 0\n");
    assert_eq!(
        encode_scope(&["git".into(), "status".into()]),
        format!("HE1 SCOPE\nARGC 2\n{}\n{}\n", hex("git"), hex("status"))
    );
    assert!(encode_allow("a").starts_with("HE1 ALLOW\nTEXT "));
    assert!(encode_cwd("x").starts_with("HE1 CWD\nRAW "));
    assert!(encode_jail(&[], &[], &[]).ends_with("DENY 0\n"));
}

/// Differential check of the Rattle build against the twin on pseudo-random requests. Only runs
/// when `HOST_EXEC_RATTLE_CORE_BIN` names that build; fixed vectors cannot cover the cross
/// product of names, path shapes, unicode whitespace and timestamps.
#[test]
fn other_build_agrees_with_the_twin_on_random_requests() {
    let Some(binary) = core_path() else {
        return;
    };
    const NAMES: &[&str] = &[
        "git",
        "GIT",
        "docker",
        "systemctl",
        "gh",
        "cargo",
        "hermes",
        "journalctl",
        "ls",
        "rm",
        "mkfs.ext4",
        "my-tool",
        "x_y",
        "a.b",
        "c+d",
        "0",
        "",
    ];
    const RAW_LINES: &[&str] = &[
        "# comment",
        "   # spaced comment",
        "",
        "   ",
        "git",
        " GIT ",
        "docker\r",
        "bad/name",
        "bad name",
        "git;rm",
        "café",
        "\tgh\t",
    ];
    const CWD_POOL: &[&str] = &[
        "",
        " ",
        "\t",
        "\u{a0}",
        "\u{3000}",
        "repo",
        "/home/u/projects/repo",
        "/home/u/.hermes/x",
        "a\u{1}b",
        "a\u{7f}b",
        "a\u{85}b",
        "a\u{9f}b",
        "a\u{a0}b",
        "café",
        "my dir",
    ];
    const ARG_POOL: &[&str] = &[
        "git",
        "status",
        "-C",
        "-Cdir",
        "-Cout",
        "-Cfoo=bar",
        "--C=x",
        "--git-dir=/etc",
        "--config=a:b,c",
        "-c",
        "x=y,z",
        "=a",
        " a = b , c ",
        "\u{a0}file\u{3000}",
        "--",
        "-",
        "",
        "a/b/c",
        "../outside",
        ".env",
        "é",
        "a b",
    ];
    const PATH_POOL: &[&str] = &[
        "/home/u/projects",
        "/home/u/projects/repo",
        "/home/u/projects/",
        "/home/u/projects2",
        "/home/u/.hermes/profiles/x",
        "/home/u/.ssh",
        "/home/u/.ssh/id_rsa",
        "/home/u/.gnupg/pubring",
        "/home/u/projects/.env",
        "/home/u/projects/.env.local",
        "/home/u/projects/key.pem",
        "/home/u/projects/key.PEM",
        "/home/u/projects/a/.ssh/b",
        "/home/u/projects/a/.gnupg/b",
        "/home/u/projects/../other",
        "/home//u/./projects//x/",
        "/etc",
        "/tmp/x",
        "",
        "projects/repo",
        "/home/u/projects/café",
        "/home/u/projects/.SSH/x",
    ];
    const ROOT_POOL: &[&str] = &["/home/u/projects", "/home/u/.hermes", "/", "/home/u", ""];
    const DENY_POOL: &[&str] = &["/home/u/.ssh", "/home/u/.gnupg", "/home/u/projects/.ssh", ""];
    const TS_POOL: &[u64] = &[
        0,
        1,
        59,
        60,
        86_399,
        86_400,
        951_782_400,
        1_700_000_000,
        1_767_225_600,
        2_147_483_647,
        253_402_300_799,
        253_402_300_800,
        9_223_372_036_854_775_807,
    ];
    let mut state: u64 = 0x2545F4914F6CDD1D;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    for i in 0..1800 {
        let req = match i % 5 {
            0 => {
                let n = 1 + next() % 5;
                let mut text = String::new();
                for _ in 0..n {
                    if next() % 2 == 0 {
                        text.push_str(NAMES[next() % NAMES.len()]);
                    } else {
                        text.push_str(RAW_LINES[next() % RAW_LINES.len()]);
                    }
                    text.push(if next() % 4 == 0 { '\r' } else { '\n' });
                }
                encode_allow(&text)
            }
            1 => encode_cwd(CWD_POOL[next() % CWD_POOL.len()]),
            2 => {
                let n = next() % 6;
                let argv: Vec<String> = (0..n).map(|_| ARG_POOL[next() % ARG_POOL.len()].to_string()).collect();
                encode_scope(&argv)
            }
            3 => {
                let np = next() % 4;
                let paths: Vec<String> = (0..np)
                    .map(|_| PATH_POOL[next() % PATH_POOL.len()].to_string())
                    .collect();
                let nr = next() % 3;
                let roots: Vec<String> = (0..nr)
                    .map(|_| ROOT_POOL[next() % ROOT_POOL.len()].to_string())
                    .collect();
                let nd = next() % 3;
                let denied: Vec<String> = (0..nd)
                    .map(|_| DENY_POOL[next() % DENY_POOL.len()].to_string())
                    .collect();
                encode_jail(&paths, &roots, &denied)
            }
            _ => {
                let ts = if next() % 3 == 0 {
                    TS_POOL[next() % TS_POOL.len()]
                } else {
                    (next() as u64) % 253_402_300_800
                };
                encode_utc(ts)
            }
        };
        let twin = handle_twin(&req);
        let got = run_binary(&binary, &req);
        assert_eq!(got, twin, "request: {req:?}");
    }
}
