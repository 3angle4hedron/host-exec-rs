//! Direct argv execution: no shell, no interpolation, bounded output and hard timeout.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const OUTPUT_CAP_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
}

/// Run `argv` directly in `cwd`. `argv[0]` is the program; the rest are arguments.
/// Stdin is closed; stdout/stderr are captured up to `OUTPUT_CAP_BYTES` each.
pub fn run_argv(argv: &[String], cwd: &Path, timeout_ms: u64) -> Result<ExecOutcome, String> {
    if argv.is_empty() {
        return Err("argv is empty".into());
    }
    let started = Instant::now();
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", argv[0]))?;

    let stdout_handle = child.stdout.take();
    let stderr_handle = child.stderr.take();
    let out_thread = thread::spawn(move || read_capped(stdout_handle));
    let err_thread = thread::spawn(move || read_capped(stderr_handle));

    let deadline = started + Duration::from_millis(timeout_ms.max(1));
    let mut timed_out = false;
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                status = Some(st);
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(format!("wait {}: {e}", argv[0]));
            }
        }
    }

    let (stdout, out_trunc) = out_thread.join().unwrap_or_else(|_| (String::new(), false));
    let (stderr, err_trunc) = err_thread.join().unwrap_or_else(|_| (String::new(), false));

    let exit_code = if timed_out {
        -1
    } else {
        match status {
            Some(st) => status_code(st),
            None => -1,
        }
    };

    Ok(ExecOutcome {
        exit_code,
        stdout,
        stderr,
        timed_out,
        truncated: out_trunc || err_trunc,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn read_capped<R: Read>(handle: Option<R>) -> (String, bool) {
    let Some(handle) = handle else {
        return (String::new(), false);
    };
    let mut bytes = Vec::new();
    let _ = handle.take((OUTPUT_CAP_BYTES + 1) as u64).read_to_end(&mut bytes);
    let truncated = bytes.len() > OUTPUT_CAP_BYTES;
    if truncated {
        bytes.truncate(OUTPUT_CAP_BYTES);
    }
    (String::from_utf8_lossy(&bytes).into_owned(), truncated)
}

#[cfg(unix)]
fn status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        -sig
    } else {
        -1
    }
}

#[cfg(not(unix))]
fn status_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn runs_direct_argv_and_captures_streams() {
        let cwd = std::env::temp_dir();
        let out = run_argv(&args(&["echo", "hello world"]), &cwd, 5000).unwrap();
        // echo receives the whole string as one arg; still direct argv (no shell split).
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), "hello world");
        assert!(!out.timed_out);
    }

    #[test]
    fn reports_nonzero_exit() {
        let cwd = std::env::temp_dir();
        let out = run_argv(&args(&["false"]), &cwd, 5000).unwrap();
        assert_eq!(out.exit_code, 1);
        assert!(!out.timed_out);
    }

    #[test]
    fn no_shell_interpolation() {
        let cwd = std::env::temp_dir();
        let out = run_argv(&args(&["echo", "$(id); ls"]), &cwd, 5000).unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.contains("$(id); ls"));
    }

    #[test]
    fn kills_on_timeout() {
        let cwd = std::env::temp_dir();
        let out = run_argv(&args(&["sleep", "5"]), &cwd, 150).unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, -1);
        assert!(out.duration_ms < 3000);
    }

    #[test]
    fn missing_program_is_a_spawn_error() {
        let cwd = std::env::temp_dir();
        let err = run_argv(&args(&["definitely-not-a-real-binary-xyz"]), &cwd, 1000).unwrap_err();
        assert!(err.contains("spawn"));
    }

    #[test]
    fn output_is_capped() {
        let cwd = std::env::temp_dir();
        let out = run_argv(&args(&["yes", "aaaaaaaaaaaaaaaa"]), &cwd, 800).unwrap();
        assert!(out.timed_out || out.truncated);
        assert!(out.stdout.len() <= OUTPUT_CAP_BYTES);
    }
}
