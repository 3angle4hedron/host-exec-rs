//! Integration tests: spawn the real `host-exec serve` binary on loopback, drive it over HTTP
//! with the real token file, and exercise allowed, refused, confirm and timeout paths.

#![cfg(unix)] // unix-only test harness (chmod +x shims)

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use host_exec::client::{http_request, HttpResponse};
use serde_json::{json, Value};

struct Bridge {
    child: Child,
    port: u16,
    home: PathBuf,
    token_file: PathBuf,
}

impl Bridge {
    fn start(tag: &str) -> Bridge {
        let home = std::env::temp_dir().join(format!("host-exec-it-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join("projects/repo")).unwrap();
        fs::create_dir_all(home.join(".hermes/profiles")).unwrap();
        fs::create_dir_all(home.join("outside")).unwrap();
        // Real git repo inside the jail.
        let st = Command::new("git")
            .args(["init", "-q"])
            .current_dir(home.join("projects/repo"))
            .status()
            .expect("git init");
        assert!(st.success());

        let bin = env!("CARGO_BIN_EXE_host-exec");
        let mut child = Command::new(bin)
            .args(["serve", "--port", "0", "--bind", "127.0.0.1"])
            .env("HOME", &home)
            .env_remove("HOST_EXEC_TOKEN")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn host-exec serve");

        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel::<u16>();
        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let lines_thread = Arc::clone(&lines);
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            let mut sent = false;
            for line in reader.lines().map_while(Result::ok) {
                if !sent {
                    if let Some(rest) = line.split("listening on http://").nth(1) {
                        let hostport = rest.trim().trim_end_matches('/');
                        if let Some(port) = hostport.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
                            let _ = tx.send(port);
                            sent = true;
                        }
                    }
                }
                lines_thread.lock().unwrap().push(line);
                if lines_thread.lock().unwrap().len() > 2000 {
                    lines_thread.lock().unwrap().drain(0..1000);
                }
            }
        });
        let port = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("server printed its listening address");
        let token_file = home.join(".config/hermes-hubs/host-exec.token");
        Bridge {
            child,
            port,
            home,
            token_file,
        }
    }

    fn token(&self) -> String {
        fs::read_to_string(&self.token_file)
            .expect("token file")
            .trim()
            .to_string()
    }

    fn get(&self, path: &str, token: Option<&str>) -> HttpResponse {
        http_request(
            "GET",
            "127.0.0.1",
            self.port,
            path,
            token,
            None,
            Duration::from_secs(10),
        )
        .expect("GET")
    }

    fn post_exec(&self, token: Option<&str>, body: &Value) -> HttpResponse {
        let s = body.to_string();
        http_request(
            "POST",
            "127.0.0.1",
            self.port,
            "/exec",
            token,
            Some(&s),
            Duration::from_secs(30),
        )
        .expect("POST")
    }

    fn exec_ok(&self, argv: &[&str], cwd: Option<&str>) -> HttpResponse {
        let mut body = json!({"argv": argv});
        if let Some(c) = cwd {
            body["cwd"] = json!(c);
        }
        self.post_exec(Some(&self.token()), &body)
    }

    fn set_allow(&self, extra: &[&str]) {
        let path = self.home.join(".config/hermes-hubs/host-exec.allow");
        let mut text = fs::read_to_string(&path).unwrap();
        for name in extra {
            text.push_str(name);
            text.push('\n');
        }
        fs::write(&path, text).unwrap();
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn body(resp: &HttpResponse) -> Value {
    serde_json::from_str(&resp.body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", resp.body))
}

#[test]
fn token_file_is_private_and_health_is_public() {
    let b = Bridge::start("auth");
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(&b.token_file).unwrap().permissions().mode() & 0o777
    };
    assert_eq!(mode, 0o600);
    assert_eq!(b.token().len(), 64);

    let h = b.get("/health", None);
    assert_eq!(h.status, 200);
    let hv = body(&h);
    assert_eq!(hv["ok"], true);
    assert_eq!(hv["service"], "host-exec");
    assert_eq!(hv["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(hv["default_deny"], true);
    assert_eq!(hv["allow_count"], 7);
}

#[test]
fn auth_rejects_missing_and_wrong_tokens() {
    let b = Bridge::start("authz");
    for path in ["/receipts", "/policy"] {
        let r = b.get(path, None);
        assert_eq!(r.status, 401, "{path} without token");
        assert_eq!(body(&r)["code"], "unauthorized");
        let r = b.get(path, Some("wrong-token"));
        assert_eq!(r.status, 401, "{path} wrong token");
        let r = b.get(path, Some(&b.token()));
        assert_eq!(r.status, 200, "{path} with token");
    }
    let r = b.post_exec(None, &json!({"argv": ["git", "--version"]}));
    assert_eq!(r.status, 401);
    let r = b.post_exec(Some("nope"), &json!({"argv": ["git", "--version"]}));
    assert_eq!(r.status, 401);
}

#[test]
fn policy_route_lists_rules() {
    let b = Bridge::start("policy");
    let v = body(&b.get("/policy", Some(&b.token())));
    let allow: Vec<String> = v["allow"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    for name in ["systemctl", "docker", "git", "gh", "cargo", "hermes", "journalctl"] {
        assert!(allow.contains(&name.to_string()), "missing {name}");
    }
    assert_eq!(v["default_deny"], true);
    assert!(v["forbidden_patterns"].as_array().unwrap().len() >= 5);
    assert!(v["confirm_rules"].as_array().unwrap().len() >= 5);
    let roots: Vec<String> = v["allowed_roots"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect();
    assert_eq!(roots.len(), 2);
}

#[test]
fn allowed_exec_returns_streams_and_records_receipt() {
    let b = Bridge::start("exec");
    let r = b.exec_ok(&["git", "--version"], None);
    assert_eq!(r.status, 200, "{}", r.body);
    let v = body(&r);
    assert_eq!(v["ok"], true);
    assert_eq!(v["exit_code"], 0);
    assert!(v["stdout"].as_str().unwrap().starts_with("git version"));
    assert_eq!(v["stderr"], "");
    assert_eq!(v["timed_out"], false);
    assert!(!v["receipt_id"].as_str().unwrap().is_empty());
    assert!(v["cwd"].as_str().unwrap().ends_with("projects"));

    // Relative cwd resolves under ~/projects.
    let r = b.exec_ok(&["git", "status", "--short"], Some("repo"));
    assert_eq!(r.status, 200, "{}", r.body);
    let v = body(&r);
    assert_eq!(v["ok"], true);
    assert_eq!(v["exit_code"], 0);
    assert!(v["cwd"].as_str().unwrap().ends_with("projects/repo"));

    let rec = body(&b.get("/receipts?limit=10", Some(&b.token())));
    let items = rec["receipts"].as_array().unwrap();
    assert!(items.len() >= 2);
    let last = items.last().unwrap();
    assert_eq!(last["decision"], "allowed");
    assert_eq!(last["argv"], json!(["git", "status", "--short"]));
    assert_eq!(last["exit_code"], 0);
    assert!(last["time_utc"].as_str().unwrap().ends_with('Z'));
}

#[test]
fn refused_cases_are_403_and_logged() {
    let b = Bridge::start("refused");
    let tok = b.token();

    // Not in allowlist.
    let r = b.exec_ok(&["ls", "-la"], None);
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "not_allowed");

    // Shell is refused even when explicitly added to the allow file.
    b.set_allow(&["sh", "rm", "chmod"]);
    let r = b.exec_ok(&["sh", "-c", "id"], None);
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "forbidden_command");

    // Forbidden patterns.
    for argv in [json!(["rm", "-rf", "/"]), json!(["chmod", "777", "x"])] {
        let r = b.post_exec(Some(&tok), &json!({"argv": argv, "confirm": true}));
        assert_eq!(r.status, 403, "{argv}");
        assert_eq!(body(&r)["code"], "forbidden_pattern");
    }

    // Sensitive secret argument.
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "status", "--", ".env"]}));
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "sensitive_path");

    // Path jail.
    let outside = b.home.join("outside");
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "status"], "cwd": outside}));
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "jail");
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "status"], "cwd": "/etc"}));
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "jail");
    // Paths in argv cannot escape the jail either: absolute `git -C`, traversal, or symlink.
    let r = b.post_exec(
        Some(&tok),
        &json!({"argv": ["git", "-C", outside.to_str().unwrap(), "status"]}),
    );
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(body(&r)["code"], "jail");
    std::os::unix::fs::symlink(&outside, b.home.join("projects/link")).unwrap();
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "-C", "link", "status"]}));
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(body(&r)["code"], "jail");
    let r = b.exec_ok(&["git", "-C", "repo", "status"], None);
    assert_eq!(r.status, 200, "{}", r.body);
    // git global config overrides that execute commands are forbidden.
    let r = b.exec_ok(&["git", "-c", "core.fsmonitor=true", "status"], None);
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(body(&r)["code"], "forbidden_pattern");

    // Validation.
    let r = b.post_exec(Some(&tok), &json!({"argv": []}));
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "invalid_argv");
    let r = b.post_exec(Some(&tok), &json!({"argv": ["/usr/bin/git", "status"]}));
    assert_eq!(r.status, 403);
    assert_eq!(body(&r)["code"], "invalid_argv");
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "status"], "timeout_ms": 10}));
    assert_eq!(r.status, 400);
    assert_eq!(body(&r)["code"], "invalid_timeout");
    let r = http_request(
        "POST",
        "127.0.0.1",
        b.port,
        "/exec",
        Some(&tok),
        Some("{not json"),
        Duration::from_secs(10),
    )
    .unwrap();
    assert_eq!(r.status, 400);
    assert_eq!(body(&r)["code"], "invalid_json");

    // Every refused call left a receipt.
    let rec = body(&b.get("/receipts?limit=50", Some(&tok)));
    let items = rec["receipts"].as_array().unwrap();
    assert!(items.len() >= 9);
    assert!(items.iter().filter(|x| x["decision"] == "refused").count() >= 9);
    assert!(items.iter().any(|x| x["code"] == "not_allowed"));
    assert!(items.iter().any(|x| x["code"] == "forbidden_pattern"));
    assert!(items.iter().any(|x| x["code"] == "jail"));
}

#[test]
fn destructive_verbs_require_confirm() {
    let b = Bridge::start("confirm");
    let tok = b.token();
    let r = b.post_exec(Some(&tok), &json!({"argv": ["git", "reset", "--hard"]}));
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(body(&r)["code"], "confirm_required");
    let rec = body(&b.get("/receipts?limit=5", Some(&tok)));
    let last = rec["receipts"].as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["decision"], "confirm_required");

    // With confirm:true the harmless reset runs (on a fresh repo with no commits it succeeds/fails cleanly).
    let r = b.post_exec(
        Some(&tok),
        &json!({"argv": ["git", "reset", "--hard"], "cwd": "repo", "confirm": true}),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(body(&r)["ok"], true);

    // Force push to a nonexistent remote is still confirm-gated before execution.
    let r = b.post_exec(
        Some(&tok),
        &json!({"argv": ["git", "push", "--force", "origin", "main"]}),
    );
    assert_eq!(r.status, 409);
}

#[test]
fn timeout_is_reported_and_logged() {
    let b = Bridge::start("timeout");
    b.set_allow(&["sleep"]);
    let r = b.post_exec(Some(&b.token()), &json!({"argv": ["sleep", "5"], "timeout_ms": 150}));
    assert_eq!(r.status, 200, "{}", r.body);
    let v = body(&r);
    assert_eq!(v["ok"], true);
    assert_eq!(v["timed_out"], true);
    assert_eq!(v["exit_code"], -1);
    assert!(v["duration_ms"].as_u64().unwrap() < 3000);
    let rec = body(&b.get("/receipts?limit=1", Some(&b.token())));
    assert_eq!(rec["receipts"][0]["timed_out"], true);
}

#[test]
fn cli_call_status_policy_and_receipts() {
    let b = Bridge::start("cli");
    let bin = env!("CARGO_BIN_EXE_host-exec");
    let port = b.port.to_string();

    let out = Command::new(bin)
        .args([
            "call",
            "--port",
            &port,
            "--token-file",
            b.token_file.to_str().unwrap(),
            "--",
            "git",
            "--version",
        ])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("git version"));

    // Policy refusal exits 2 and explains why on stderr.
    let out = Command::new(bin)
        .args([
            "call",
            "--port",
            &port,
            "--token-file",
            b.token_file.to_str().unwrap(),
            "--",
            "ls",
        ])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not_allowed") || err.contains("not in the allowlist"),
        "{err}"
    );

    // Confirm required exits 2.
    let out = Command::new(bin)
        .args([
            "call",
            "--port",
            &port,
            "--token-file",
            b.token_file.to_str().unwrap(),
            "--",
            "git",
            "push",
            "--force",
        ])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("confirm_required"));

    // Wrong token exits 1 with unauthorized.
    let out = Command::new(bin)
        .args([
            "call",
            "--port",
            &port,
            "--token-file",
            "/nonexistent/token",
            "--",
            "git",
            "--version",
        ])
        .env("HOME", &b.home)
        .env("HOST_EXEC_TOKEN", "wrong")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("401"));

    // status --json
    let out = Command::new(bin)
        .args([
            "status",
            "--port",
            &port,
            "--token-file",
            b.token_file.to_str().unwrap(),
            "--json",
        ])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["token_present"], true);
    assert_eq!(v["bridge"]["version"], env!("CARGO_PKG_VERSION"));

    // policy --json reads the allow file without the server
    let out = Command::new(bin)
        .args(["policy", "--json"])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["allow"].as_array().unwrap().iter().any(|x| x == "systemctl"));
    assert_eq!(v["default_deny"], true);

    // receipts --json returns the logged CLI calls
    let out = Command::new(bin)
        .args([
            "receipts",
            "--port",
            &port,
            "--token-file",
            b.token_file.to_str().unwrap(),
            "--json",
        ])
        .env("HOME", &b.home)
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let items = v["receipts"].as_array().unwrap();
    assert!(items.len() >= 3);
    assert!(items
        .iter()
        .any(|x| x["argv"] == json!(["git", "--version"]) && x["decision"] == "allowed"));
}

#[test]
fn server_refuses_non_loopback_bind() {
    let bin = env!("CARGO_BIN_EXE_host-exec");
    let home = std::env::temp_dir().join(format!("host-exec-it-bind-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(&home).unwrap();
    let out = Command::new(bin)
        .args(["serve", "--bind", "0.0.0.0", "--port", "0"])
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("non-loopback"));
    let _ = fs::remove_dir_all(&home);
}
