//! Writes vectors/host-exec-v1.jsonl. Every expectation comes from the pure-Rust twin
//! (`host_exec::rattle_wire::handle_twin`), the oracle the HE1 Rattle core must match.
//!
//! usage: cargo run --example gen_vectors -- vectors/host-exec-v1.jsonl

use host_exec::rattle_wire::{encode_allow, encode_cwd, encode_jail, encode_scope, encode_utc, handle_twin};
use host_exec::verified_wire::hex;
use serde_json::json;

fn allow_named(out: &mut Vec<(String, String)>, name: &str, text: &str) {
    out.push((name.into(), encode_allow(text)));
}

fn cwd(out: &mut Vec<(String, String)>, name: &str, raw: &str) {
    out.push((name.into(), encode_cwd(raw)));
}

fn scope(out: &mut Vec<(String, String)>, name: &str, argv: &[&str]) {
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    out.push((name.into(), encode_scope(&owned)));
}

fn jail(out: &mut Vec<(String, String)>, name: &str, paths: &[&str], roots: &[&str], denied: &[&str]) {
    let p: Vec<String> = paths.iter().map(|s| s.to_string()).collect();
    let r: Vec<String> = roots.iter().map(|s| s.to_string()).collect();
    let d: Vec<String> = denied.iter().map(|s| s.to_string()).collect();
    out.push((name.into(), encode_jail(&p, &r, &d)));
}

fn utc(out: &mut Vec<(String, String)>, name: &str, ts: u64) {
    out.push((name.into(), encode_utc(ts)));
}

fn main() {
    let mut out: Vec<(String, String)> = Vec::new();

    // ------------------------------------------------------------ ALLOW
    allow_named(&mut out, "allow-empty", "");
    allow_named(&mut out, "allow-comments-only", "# one\n# two\n\n   \n");
    allow_named(
        &mut out,
        "allow-default-list",
        "# host-exec allowlist\nsystemctl\ndocker\ngit\ngh\ncargo\nhermes\njournalctl\n",
    );
    allow_named(&mut out, "allow-upper-and-whitespace", "  GIT  \n\tDocker\t\n  gh \n");
    allow_named(&mut out, "allow-dedupe", "git\nGIT\nGit\n");
    allow_named(&mut out, "allow-valid-name-chars", "a-b_c.d+e\n0-9\n");
    allow_named(&mut out, "allow-crlf", "git\r\ndocker\r\n");
    allow_named(&mut out, "allow-lone-cr-in-line", "git\rdocker\n");
    allow_named(&mut out, "allow-trailing-lf", "git\n");
    allow_named(&mut out, "allow-no-final-lf", "git\ndocker");
    allow_named(&mut out, "allow-empty-line-between", "git\n\n\ndocker\n");
    allow_named(&mut out, "allow-mixed-case-sort", "zz\nAA\nmm\n0a\n");
    allow_named(&mut out, "allow-comment-leading-space", "   # comment\ngit\n");
    allow_named(&mut out, "allow-hash-not-first", "git#x\n");
    allow_named(&mut out, "allow-path-slash", "git\n/usr/bin/git\n");
    allow_named(&mut out, "allow-semicolon", "git;rm\n");
    allow_named(&mut out, "allow-space-inside", "git rm\n");
    allow_named(&mut out, "allow-unicode-name", "café\n");
    allow_named(&mut out, "allow-backslash", "git\\x\n");
    allow_named(&mut out, "allow-tab-inside", "git\tx\n");
    allow_named(&mut out, "allow-error-line-number-4", "# c\ngit\n\n  /usr/bin/git  \n");
    allow_named(&mut out, "allow-error-line-1", "git;rm\n");
    allow_named(&mut out, "allow-collapse-trim-error", "   bad name   \n");

    // ------------------------------------------------------------ CWD
    cwd(&mut out, "cwd-ok-abs", "/home/user/projects");
    cwd(&mut out, "cwd-ok-rel", "repo");
    cwd(&mut out, "cwd-ok-space-inside", "my dir");
    cwd(&mut out, "cwd-ok-nbsp-inside", "a\u{a0}b");
    cwd(&mut out, "cwd-ok-unicode", "café/重建");
    cwd(&mut out, "cwd-empty", "");
    cwd(&mut out, "cwd-space-only", "   ");
    cwd(&mut out, "cwd-tab-only", "\t\n");
    cwd(&mut out, "cwd-nbsp-only", "\u{a0}");
    cwd(&mut out, "cwd-ideographic-space-only", "\u{3000}");
    cwd(&mut out, "cwd-control-nul", "a\u{0}b");
    cwd(&mut out, "cwd-control-newline", "a\nb");
    cwd(&mut out, "cwd-control-del", "a\u{7f}b");
    cwd(&mut out, "cwd-control-c1-low", "a\u{80}b");
    cwd(&mut out, "cwd-control-c1-high", "a\u{9f}b");
    cwd(&mut out, "cwd-control-before-empty", "\u{1}   ");
    cwd(&mut out, "cwd-empty-before-control", "   \u{7f}");

    // ------------------------------------------------------------ SCOPE
    scope(&mut out, "scope-empty-argv", &[]);
    scope(&mut out, "scope-only-argv0", &["git"]);
    scope(&mut out, "scope-plain-subcommand", &["git", "status"]);
    scope(&mut out, "scope-flag-dash-C-separate", &["git", "-C", "repo", "status"]);
    scope(&mut out, "scope-flag-dash-C-attached", &["git", "-Coutlink", "status"]);
    scope(&mut out, "scope-dash-C-alone", &["git", "-C"]);
    scope(&mut out, "scope-double-dash-C", &["git", "--C=repo", "status"]);
    scope(&mut out, "scope-git-dir-equals", &["git", "--git-dir=/etc", "status"]);
    scope(
        &mut out,
        "scope-colon-list",
        &["docker", "run", "-v", "/home/x/.ssh:/ssh", "img"],
    );
    scope(&mut out, "scope-comma-list", &["tool", "--paths=a,b,c"]);
    scope(&mut out, "scope-eq-path", &["git", "--file=.env"]);
    scope(&mut out, "scope-mixed-delims", &["x", "a=b:c,d"]);
    scope(&mut out, "scope-flag-only-pieces", &["git", "--oneline", "-n", "5"]);
    scope(&mut out, "scope-dash-piece-ignored", &["tool", "x=-y,z=w"]);
    scope(&mut out, "scope-trim-pieces", &["tool", " a = b , c "]);
    scope(&mut out, "scope-unicode-trim-piece", &["tool", "\u{a0}file\u{3000}"]);
    scope(&mut out, "scope-C-with-equals", &["git", "-Cfoo=bar", "status"]);
    scope(&mut out, "scope-C-prefix-substring", &["git", "-Cx", "-C", "y"]);
    scope(&mut out, "scope-empty-arg", &["git", ""]);
    scope(&mut out, "scope-dashdash", &["git", "--", "path"]);
    scope(&mut out, "scope-uppercase-C-only", &["git", "-c", "k=v", "status"]);
    scope(&mut out, "scope-abs-path", &["git", "-C", "/tmp/x", "status"]);
    scope(&mut out, "scope-relative-dotdot", &["tool", "../outside"]);
    scope(&mut out, "scope-newline-in-arg", &["tool", "a\nb"]);
    scope(&mut out, "scope-single-dash", &["tool", "-", "x"]);

    // ------------------------------------------------------------ JAIL
    let roots = ["/home/user/projects", "/home/user/.hermes"];
    let denied = ["/home/user/.ssh", "/home/user/.gnupg"];
    jail(&mut out, "jail-no-paths", &[], &roots, &denied);
    jail(
        &mut out,
        "jail-ok-project",
        &["/home/user/projects/repo"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-ok-root-equal",
        &["/home/user/projects"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-ok-hermes",
        &["/home/user/.hermes/profiles/x"],
        &roots,
        &denied,
    );
    jail(&mut out, "jail-ok-no-denied", &["/home/user/projects/a"], &roots, &[]);
    jail(
        &mut out,
        "jail-outside-sibling-prefix",
        &["/home/user/projects2"],
        &roots,
        &denied,
    );
    jail(&mut out, "jail-outside-etc", &["/etc"], &roots, &denied);
    jail(&mut out, "jail-outside-tmp", &["/tmp/x"], &roots, &denied);
    jail(&mut out, "jail-outside-home", &["/home/user"], &roots, &denied);
    jail(
        &mut out,
        "jail-outside-empty-roots",
        &["/home/user/projects/repo"],
        &[],
        &denied,
    );
    jail(&mut out, "jail-outside-root-slash-only", &["/etc"], &["/"], &denied);
    jail(
        &mut out,
        "jail-outside-relative-path",
        &["projects/repo"],
        &roots,
        &denied,
    );
    jail(&mut out, "jail-denied-ssh-dir", &["/home/user/.ssh"], &roots, &denied);
    jail(
        &mut out,
        "jail-denied-ssh-child",
        &["/home/user/.ssh/id"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-denied-gnupg-child",
        &["/home/user/.gnupg/pubring.kbx"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-denied-under-allowed",
        &["/home/user/projects/.ssh"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-denied-raw-form",
        &["/home/user/.ssh/x"],
        &roots,
        &["/home/user/.ssh"],
    );
    jail(
        &mut out,
        "jail-denied-non-sensitive-root",
        &["/home/user/projects/denied/x"],
        &["/home/user/projects"],
        &["/home/user/projects/denied"],
    );
    jail(
        &mut out,
        "jail-denied-root-equal",
        &["/home/user/projects/denied"],
        &["/home/user/projects"],
        &["/home/user/projects/denied"],
    );
    jail(
        &mut out,
        "jail-sensitive-env",
        &["/home/user/projects/.env"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-env-local",
        &["/home/user/projects/.env.local"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-env-prefix-not",
        &["/home/user/projects/.environment"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-ssh-component",
        &["/home/user/projects/a/.ssh/b"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-gnupg-component",
        &["/home/user/projects/a/.gnupg/b"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-pem",
        &["/home/user/projects/key.pem"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-pem-upper",
        &["/home/user/projects/key.PEM"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-pem-subdir",
        &["/home/user/projects/certs/a.pem"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-ssh-case",
        &["/home/user/projects/.SSH/x"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-beats-denied",
        &["/home/user/.ssh/.env"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-beats-outside",
        &["/tmp/.env"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-denied-beats-outside",
        &["/home/user/.ssh"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-first-path-wins-order",
        &["/home/user/projects/a", "/etc"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-second-path-refuses",
        &["/home/user/projects/a", "/home/user/projects/.env"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-duplicate-separators",
        &["/home//user/./projects//repo/"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-dotdot-component",
        &["/home/user/projects/../other"],
        &roots,
        &denied,
    );
    jail(&mut out, "jail-empty-path", &[""], &roots, &denied);
    jail(
        &mut out,
        "jail-trailing-slash-root",
        &["/home/user/projects/"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-non-ascii-path",
        &["/home/user/projects/café"],
        &roots,
        &denied,
    );
    jail(
        &mut out,
        "jail-sensitive-non-ascii-dir",
        &["/home/user/projects/é.ssh"],
        &roots,
        &denied,
    );

    // ------------------------------------------------------------ UTC
    utc(&mut out, "utc-epoch", 0);
    utc(&mut out, "utc-1", 1);
    utc(&mut out, "utc-59", 59);
    utc(&mut out, "utc-60", 60);
    utc(&mut out, "utc-3599", 3599);
    utc(&mut out, "utc-3600", 3600);
    utc(&mut out, "utc-86399", 86_399);
    utc(&mut out, "utc-86400", 86_400);
    utc(&mut out, "utc-2000-02-29", 951_782_400);
    utc(&mut out, "utc-1970-12-31", 31_536_000);
    utc(&mut out, "utc-2023-11-14", 1_700_000_000);
    utc(&mut out, "utc-2026-01-01", 1_767_225_600);
    utc(&mut out, "utc-2038-01-19", 2_147_483_647);
    utc(&mut out, "utc-2100-03-01-nonleap", 4_107_542_400);
    utc(&mut out, "utc-9999-12-31", 253_402_300_799);
    utc(&mut out, "utc-year-10000", 253_402_300_800);
    utc(&mut out, "utc-i64-max", 9_223_372_036_854_775_807);

    // ------------------------------------------------------------ malformed wire
    let good_allow = encode_allow("git\n");
    let good_cwd = encode_cwd("repo");
    let good_scope = encode_scope(&["git".into(), "status".into()]);
    let good_utc = encode_utc(0);
    let good_jail = encode_jail(
        &["/home/user/projects".into()],
        &roots.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        &denied.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    );
    let raws: Vec<(&str, String)> = vec![
        ("wire-empty", String::new()),
        ("wire-no-final-lf", good_allow.trim_end().to_string()),
        ("wire-wrong-version", good_allow.replace("HE1", "HE2")),
        ("wire-crlf", good_allow.replace('\n', "\r\n")),
        ("wire-bad-op", good_allow.replace("ALLOW", "ALLOWS")),
        ("wire-lower-op", good_allow.replace("ALLOW", "allow")),
        ("wire-short-body", "HE1 ALLOW\n".into()),
        ("wire-bad-field-allow", good_allow.replace("TEXT ", "TXT ")),
        ("wire-bad-hex-allow", good_allow.replace(&hex("git\n"), "6")),
        (
            "wire-upper-hex-allow",
            good_allow.replace(&hex("git\n"), hex("git\n").to_uppercase().as_str()),
        ),
        ("wire-nonhex-allow", good_allow.replace(&hex("git\n"), "zz")),
        ("wire-bad-utf8-allow", "HE1 ALLOW\nTEXT ff\n".to_string()),
        ("wire-trailing-allow", format!("{good_allow}00\n")),
        ("wire-extra-line-allow", format!("{good_allow}00\n")),
        ("wire-short-body-cwd", "HE1 CWD\n".into()),
        ("wire-bad-field-cwd", good_cwd.replace("RAW ", "RAWX ")),
        ("wire-bad-hex-cwd", "HE1 CWD\nRAW 0\n".into()),
        ("wire-trailing-cwd", format!("{good_cwd}00\n")),
        ("wire-bad-count-scope", good_scope.replace("ARGC 2", "ARGC two")),
        ("wire-bad-count-neg-scope", good_scope.replace("ARGC 2", "ARGC -1")),
        (
            "wire-bad-count-long-scope",
            good_scope.replace("ARGC 2", "ARGC 9999999"),
        ),
        ("wire-short-scope", good_scope.replace("ARGC 2", "ARGC 3")),
        ("wire-trailing-scope", good_scope.replace("ARGC 2", "ARGC 1")),
        ("wire-extra-line-scope", format!("{good_scope}00\n")),
        ("wire-bad-hex-scope", good_scope.replace(&hex("status"), "zz")),
        ("wire-bad-ts", good_utc.replace("TS 0", "TS zero")),
        ("wire-bad-ts-negative", good_utc.replace("TS 0", "TS -1")),
        (
            "wire-bad-ts-overflow",
            good_utc.replace("TS 0", "TS 18446744073709551616"),
        ),
        (
            "wire-bad-ts-too-long",
            good_utc.replace("TS 0", "TS 000000000000000000000"),
        ),
        ("wire-trailing-utc", format!("{good_utc}00\n")),
        ("wire-bad-field-jail", good_jail.replace("PATHS ", "PATHSX ")),
        ("wire-bad-count-jail", good_jail.replace("PATHS 1", "PATHS x")),
        ("wire-short-jail", good_jail.replace("ROOTS 2", "ROOTS 3")),
        ("wire-trailing-jail", format!("{good_jail}00\n")),
        ("wire-empty-body", "HE1 \n".into()),
    ];
    for (name, req) in raws {
        out.push((name.to_string(), req));
    }

    // every expectation from the pure-Rust twin (the oracle)
    let mut lines = Vec::new();
    for (name, request) in &out {
        let expect = handle_twin(request);
        lines.push(json!({"name": name, "request": request, "expect": expect}).to_string());
    }
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "vectors/host-exec-v1.jsonl".to_string());
    if let Some(parent) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&path, lines.join("\n") + "\n").expect("write vectors");
    println!("wrote {} vectors to {path}", lines.len());
}
