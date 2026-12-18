//! CLI for `host-exec`: serve, call, status, policy, receipts.

use std::env;
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use host_exec::client::http_request;
use host_exec::policy::Policy;
use host_exec::receipts::summary_line;
use host_exec::server::{self, Config};
use host_exec::token;
use host_exec::VERSION;

const DEFAULT_HOST: &str = "127.0.0.1";

fn usage() -> String {
    format!(
        "host-exec {VERSION} — token-gated localhost host-command bridge\n\
         \n\
         Usage:\n\
         \x20 host-exec serve [--port N] [--token-file PATH] [--allow-file PATH] [--receipts-file PATH] [--bind 127.0.0.1]\n\
         \x20 host-exec call [--port N] [--token-file PATH] [--cwd DIR] [--timeout-ms N] [--confirm] -- ARGV...\n\
         \x20 host-exec status [--port N] [--token-file PATH] [--json]\n\
         \x20 host-exec policy [--allow-file PATH] [--json]\n\
         \x20 host-exec receipts [--port N] [--token-file PATH] [--limit N] [--json]\n\
         \x20 host-exec --version | --help\n\
         \n\
         Defaults: port 8786, bind 127.0.0.1 (loopback only), token file ~/.config/hermes-hubs/host-exec.token (0600),\n\
         allow file ~/.config/hermes-hubs/host-exec.allow, receipts ~/.config/hermes-hubs/host-exec-receipts.jsonl.\n\
         Policy: default deny; argv allowlist; cwd jail under ~/projects and ~/.hermes; forbidden patterns refused;\n\
         destructive verbs need --confirm (confirm:true over HTTP). Every /exec call is logged as a receipt.\n\
         Routes: GET /health, POST /exec, GET /receipts, GET /policy (X-Host-Exec-Token on everything except /health).\n"
    )
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> String {
    match args.next() {
        Some(v) if !v.is_empty() => v,
        _ => {
            eprintln!("host-exec: {flag} needs a value");
            exit(2);
        }
    }
}

fn parse_port(v: &str) -> u16 {
    match v.parse::<u16>() {
        Ok(p) => p,
        Err(_) => {
            eprintln!("host-exec: --port must be a number 0..65535 (got {v:?})");
            exit(2);
        }
    }
}

fn parse_u64(v: &str, flag: &str) -> u64 {
    match v.parse::<u64>() {
        Ok(n) => n,
        Err(_) => {
            eprintln!("host-exec: {flag} must be a non-negative number (got {v:?})");
            exit(2);
        }
    }
}

fn check_loopback(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => host.to_string(),
        Ok(_) => {
            eprintln!("host-exec: refusing non-loopback host `{host}` — the bridge is loopback only");
            exit(2);
        }
        Err(_) => {
            eprintln!("host-exec: host must be a loopback IP such as 127.0.0.1 (got {host:?})");
            exit(2);
        }
    }
}

fn cmd_serve(args: &mut impl Iterator<Item = String>) {
    let home = token::home_dir();
    let mut token_file = token::default_token_file(&home);
    let mut allow_file = token::default_allow_file(&home);
    let mut receipts_file = token::default_receipts_file(&home);
    let mut bind = "127.0.0.1".to_string();
    let mut port = server::DEFAULT_PORT;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = parse_port(&next_value(args, "--port")),
            "--bind" => bind = next_value(args, "--bind"),
            "--token-file" => token_file = PathBuf::from(next_value(args, "--token-file")),
            "--allow-file" => allow_file = PathBuf::from(next_value(args, "--allow-file")),
            "--receipts-file" => receipts_file = PathBuf::from(next_value(args, "--receipts-file")),
            "-h" | "--help" => {
                print!("{}", usage());
                return;
            }
            other => {
                eprintln!("host-exec serve: unknown argument {other} (try --help)");
                exit(2);
            }
        }
    }
    let cfg = match Config::new(home, bind, port, token_file.clone(), allow_file.clone(), receipts_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("host-exec serve: {e}");
            exit(1);
        }
    };
    let (listener, cfg) = match server::bind(cfg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("host-exec serve: {e}");
            exit(1);
        }
    };
    println!("host-exec {VERSION} listening on http://{}:{}/", cfg.bind, cfg.port);
    println!("  token file:   {}", token_file.display());
    println!("  allow file:   {}", allow_file.display());
    server::serve(listener, Arc::new(cfg));
}

fn cmd_call(args: &mut impl Iterator<Item = String>) {
    let home = token::home_dir();
    let mut token_file = token::default_token_file(&home);
    let mut host = DEFAULT_HOST.to_string();
    let mut port = server::DEFAULT_PORT;
    let mut cwd: Option<String> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut confirm = false;
    let mut argv: Vec<String> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = parse_port(&next_value(args, "--port")),
            "--host" => host = next_value(args, "--host"),
            "--token-file" => token_file = PathBuf::from(next_value(args, "--token-file")),
            "--cwd" => cwd = Some(next_value(args, "--cwd")),
            "--timeout-ms" => timeout_ms = Some(parse_u64(&next_value(args, "--timeout-ms"), "--timeout-ms")),
            "--confirm" => confirm = true,
            "--" => {
                argv.extend(args.by_ref());
            }
            other if argv.is_empty() && other.starts_with('-') => {
                eprintln!("host-exec call: unknown option {other} (try --help)");
                exit(2);
            }
            other => argv.push(other.to_string()),
        }
    }
    let host = check_loopback(&host);
    if argv.is_empty() {
        eprintln!("host-exec call: no command given (usage: host-exec call -- ARGV...)");
        exit(2);
    }
    let tok = match token::client_token(&token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("host-exec call: {e}");
            exit(1);
        }
    };
    let payload = json!({
        "argv": argv,
        "cwd": cwd,
        "timeout_ms": timeout_ms,
        "confirm": confirm,
    })
    .to_string();
    let read_timeout = Duration::from_millis(timeout_ms.unwrap_or(server::DEFAULT_TIMEOUT_MS) + 15_000);
    let resp = match http_request("POST", &host, port, "/exec", Some(&tok), Some(&payload), read_timeout) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("host-exec call: bridge error: {e}");
            exit(1);
        }
    };
    let v: Value = match serde_json::from_str(&resp.body) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "host-exec call: invalid response from bridge (HTTP {}): {e}",
                resp.status
            );
            exit(1);
        }
    };
    if resp.status == 200 && v["ok"].as_bool() == Some(true) {
        let out = v["stdout"].as_str().unwrap_or("");
        let err = v["stderr"].as_str().unwrap_or("");
        if !out.is_empty() {
            print!("{out}");
            let _ = io::stdout().flush();
        }
        if !err.is_empty() {
            eprint!("{err}");
            let _ = io::stderr().flush();
        }
        if v["timed_out"].as_bool() == Some(true) {
            eprintln!("host-exec call: command timed out");
        }
        let code = v["exit_code"].as_i64().unwrap_or(0);
        let exit_code = if code < 0 {
            (128 + code.abs()).clamp(1, 255) as i32
        } else {
            code.clamp(0, 255) as i32
        };
        exit(exit_code);
    }
    let msg = v["error"].as_str().unwrap_or("request refused");
    let code = v["code"].as_str().unwrap_or("");
    let receipt = v["receipt_id"].as_str().unwrap_or("");
    if code.is_empty() {
        eprintln!("host-exec call: HTTP {}: {msg}", resp.status);
    } else {
        eprintln!("host-exec call: HTTP {} [{code}]: {msg}", resp.status);
    }
    if !receipt.is_empty() {
        eprintln!("  receipt: {receipt}");
    }
    exit(if matches!(resp.status, 400 | 403 | 409 | 413) {
        2
    } else {
        1
    });
}

fn cmd_status(args: &mut impl Iterator<Item = String>) {
    let home = token::home_dir();
    let mut token_file = token::default_token_file(&home);
    let mut host = DEFAULT_HOST.to_string();
    let mut port = server::DEFAULT_PORT;
    let mut json_out = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = parse_port(&next_value(args, "--port")),
            "--host" => host = next_value(args, "--host"),
            "--token-file" => token_file = PathBuf::from(next_value(args, "--token-file")),
            "--json" => json_out = true,
            "-h" | "--help" => {
                print!("{}", usage());
                return;
            }
            other => {
                eprintln!("host-exec status: unknown argument {other}");
                exit(2);
            }
        }
    }
    let host = check_loopback(&host);
    let token_present = token_file.is_file();
    let result = http_request("GET", &host, port, "/health", None, None, Duration::from_secs(5));
    match result {
        Ok(resp) if resp.status == 200 => {
            let health: Value = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
            let ok = health["ok"].as_bool() == Some(true);
            let out = json!({
                "ok": ok,
                "url": format!("http://{host}:{port}"),
                "token_file": token_file.display().to_string(),
                "token_present": token_present,
                "bridge": health,
            });
            if json_out {
                println!("{}", out);
            } else {
                println!(
                    "host-exec bridge {}: {} {} on http://{}:{} · {} allowlisted · token file {} ({})",
                    if ok { "OK" } else { "error" },
                    health["service"].as_str().unwrap_or("host-exec"),
                    health["version"].as_str().unwrap_or("?"),
                    host,
                    port,
                    health["allow_count"]
                        .as_u64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "?".into()),
                    token_file.display(),
                    if token_present { "present" } else { "missing" }
                );
            }
            exit(if ok { 0 } else { 1 });
        }
        Ok(resp) => {
            let err = format!("HTTP {}", resp.status);
            if json_out {
                println!(
                    "{}",
                    json!({"ok": false, "error": err, "token_file": token_file.display().to_string(), "token_present": token_present})
                );
            } else {
                eprintln!("host-exec status: bridge answered {err}");
            }
            exit(1);
        }
        Err(e) => {
            if json_out {
                println!(
                    "{}",
                    json!({"ok": false, "error": e, "token_file": token_file.display().to_string(), "token_present": token_present})
                );
            } else {
                eprintln!("host-exec status: {e}");
            }
            exit(1);
        }
    }
}

fn cmd_policy(args: &mut impl Iterator<Item = String>) {
    let home = token::home_dir();
    let mut allow_file = token::default_allow_file(&home);
    let mut json_out = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-file" => allow_file = PathBuf::from(next_value(args, "--allow-file")),
            "--json" => json_out = true,
            "-h" | "--help" => {
                print!("{}", usage());
                return;
            }
            other => {
                eprintln!("host-exec policy: unknown argument {other}");
                exit(2);
            }
        }
    }
    if let Err(e) = token::ensure_allow_file(&allow_file) {
        eprintln!("host-exec policy: {e}");
        exit(1);
    }
    let policy = match Policy::load(&allow_file, &home) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("host-exec policy: {e}");
            exit(1);
        }
    };
    if json_out {
        let mut v = server::policy_json(&policy);
        v["allow_file"] = json!(allow_file.display().to_string());
        println!("{v}");
        return;
    }
    println!("host-exec policy — default deny");
    println!("allow file: {}", allow_file.display());
    let allow = policy.allow_list();
    println!("allowlist ({}): {}", allow.len(), allow.join(", "));
    println!(
        "allowed roots: {}",
        policy
            .allowed_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!(
        "denied roots: {}",
        policy
            .denied_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("forbidden patterns:");
    for p in host_exec::policy::FORBIDDEN_PATTERNS {
        println!("  - {p}");
    }
    println!("confirm required:");
    for p in host_exec::policy::CONFIRM_RULES {
        println!("  - {p}");
    }
}

fn cmd_receipts(args: &mut impl Iterator<Item = String>) {
    let home = token::home_dir();
    let mut token_file = token::default_token_file(&home);
    let mut host = DEFAULT_HOST.to_string();
    let mut port = server::DEFAULT_PORT;
    let mut limit = 50usize;
    let mut json_out = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => port = parse_port(&next_value(args, "--port")),
            "--host" => host = next_value(args, "--host"),
            "--token-file" => token_file = PathBuf::from(next_value(args, "--token-file")),
            "--limit" => limit = parse_u64(&next_value(args, "--limit"), "--limit") as usize,
            "--json" => json_out = true,
            "-h" | "--help" => {
                print!("{}", usage());
                return;
            }
            other => {
                eprintln!("host-exec receipts: unknown argument {other}");
                exit(2);
            }
        }
    }
    let host = check_loopback(&host);
    let tok = match token::client_token(&token_file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("host-exec receipts: {e}");
            exit(1);
        }
    };
    match http_request(
        "GET",
        &host,
        port,
        &format!("/receipts?limit={limit}"),
        Some(&tok),
        None,
        Duration::from_secs(10),
    ) {
        Ok(resp) => {
            let v: Value = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
            if resp.status != 200 || v["ok"].as_bool() != Some(true) {
                let msg = v["error"].as_str().unwrap_or("request failed");
                eprintln!("host-exec receipts: HTTP {}: {msg}", resp.status);
                exit(1);
            }
            if json_out {
                println!("{v}");
                return;
            }
            let items = v["receipts"].as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                println!("no receipts yet");
            } else {
                for it in items {
                    println!("{}", summary_line(&it));
                }
            }
        }
        Err(e) => {
            eprintln!("host-exec receipts: {e}");
            exit(1);
        }
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        print!("{}", usage());
        exit(2);
    };
    match cmd.as_str() {
        "serve" => cmd_serve(&mut args),
        "call" => cmd_call(&mut args),
        "status" => cmd_status(&mut args),
        "policy" => cmd_policy(&mut args),
        "receipts" => cmd_receipts(&mut args),
        "-h" | "--help" | "help" => print!("{}", usage()),
        "-V" | "--version" | "version" => println!("host-exec {VERSION}"),
        other => {
            eprintln!("host-exec: unknown command {other} (try --help)");
            exit(2);
        }
    }
}
