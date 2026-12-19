//! Token and config-path helpers. The token file is 0600; its parent directory 0700.

use std::fs::{self, OpenOptions};
#[cfg_attr(not(unix), allow(unused_imports))]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::policy::DEFAULT_ALLOW;

/// Best-effort private mode: unix chmods 0600/0700; Windows inherits the directory ACL.
fn restrict(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Open with the POSIX creation mode on unix (Windows has no mode bits on OpenOptions).
fn open_private(opts: &mut OpenOptions, path: &Path, mode: u32) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    opts.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

/// User's home directory (`$HOME`, else `.`).
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn config_dir(home: &Path) -> PathBuf {
    home.join(".config/hermes-hubs")
}

pub fn default_token_file(home: &Path) -> PathBuf {
    config_dir(home).join("host-exec.token")
}

pub fn default_allow_file(home: &Path) -> PathBuf {
    config_dir(home).join("host-exec.allow")
}

pub fn default_receipts_file(home: &Path) -> PathBuf {
    config_dir(home).join("host-exec-receipts.jsonl")
}

fn ensure_dir(path: &Path) -> Result<(), String> {
    if !path.exists() {
        fs::create_dir_all(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    }
    restrict(path, 0o700);
    Ok(())
}

/// Write bytes to a new file with mode 0600 (truncating if it exists).
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let mut f = open_private(&mut opts, path, 0o600).map_err(|e| format!("open {}: {e}", path.display()))?;
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.sync_all().ok();
    restrict(path, 0o600);
    Ok(())
}

/// Append to a private file, creating it with mode 0600 if needed.
pub fn append_private(path: &Path, line: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    let mut f = open_private(&mut opts, path, 0o600).map_err(|e| format!("open {}: {e}", path.display()))?;
    restrict(path, 0o600);
    f.write_all(line.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.write_all(b"\n")
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(())
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    #[cfg(not(unix))]
    {
        if getrandom::getrandom(&mut buf).is_ok() {
            return buf;
        }
    }
    // Fallback: time + pid mixed through a simple xorshift. Only reached if the OS random source fails.
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15)
        ^ (std::process::id() as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    for b in buf.iter_mut() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *b = (seed & 0xff) as u8;
    }
    buf
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Generate a fresh 256-bit token (64 hex characters).
pub fn generate_token() -> String {
    hex(&random_bytes(32))
}

/// Read the token file, creating it with a fresh token (0600) when missing.
pub fn ensure_token_file(path: &Path) -> Result<String, String> {
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let token = text.trim().to_string();
        if token.is_empty() {
            return Err(format!("token file {} is empty", path.display()));
        }
        // Tighten permissions if the file was left group/world readable (POSIX bits only).
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(path) {
            if meta.permissions().mode() & 0o077 != 0 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
        return Ok(token);
    }
    let token = generate_token();
    write_private(path, token.as_bytes())?;
    Ok(token)
}

/// Read the token, creating the file when missing. Returns an error on an empty file.
pub fn read_or_create_token(path: &Path) -> Result<String, String> {
    ensure_token_file(path)
}

/// Read an existing token file, or `$HOST_EXEC_TOKEN`, for the client side.
pub fn client_token(path: &Path) -> Result<String, String> {
    if let Ok(t) = std::env::var("HOST_EXEC_TOKEN") {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    if !path.is_file() {
        return Err(format!(
            "token file {} not found — start `host-exec serve` on the host first (or set HOST_EXEC_TOKEN)",
            path.display()
        ));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let token = text.trim().to_string();
    if token.is_empty() {
        return Err(format!("token file {} is empty", path.display()));
    }
    Ok(token)
}

/// Create the default allowlist file when missing (0600). Existing files are never overwritten.
pub fn ensure_allow_file(path: &Path) -> Result<(), String> {
    if path.is_file() {
        return Ok(());
    }
    let mut body = String::from("# host-exec allowlist — one executable name per line. Default deny.\n");
    body.push_str("# Shells and absolute paths are always refused, even if listed here.\n");
    for name in DEFAULT_ALLOW {
        body.push_str(name);
        body.push('\n');
    }
    write_private(path, body.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_64_hex_chars() {
        let t = generate_token();
        assert_eq!(t.len(), 64);
        assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t, generate_token());
    }

    #[test]
    fn token_file_is_0600_and_stable() {
        let dir = std::env::temp_dir().join(format!("host-exec-token-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("hubs/host-exec.token");
        let a = ensure_token_file(&path).unwrap();
        let b = ensure_token_file(&path).unwrap();
        assert_eq!(a, b);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let dirmode = fs::metadata(path.parent().unwrap()).unwrap().permissions().mode() & 0o777;
            assert_eq!(dirmode, 0o700);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_token_file_is_an_error() {
        let dir = std::env::temp_dir().join(format!("host-exec-token-empty-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("t");
        fs::write(&path, "\n").unwrap();
        assert!(ensure_token_file(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_file_is_created_once() {
        let dir = std::env::temp_dir().join(format!("host-exec-allow-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("host-exec.allow");
        ensure_allow_file(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("systemctl"));
        fs::write(&path, "git\n").unwrap();
        ensure_allow_file(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "git\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
