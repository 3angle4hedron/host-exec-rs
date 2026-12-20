//! JSONL receipts: one line per `/exec` call (allowed, refused, confirm-required, error).

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::token;

static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub ts_unix: u64,
    pub time_utc: String,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
    pub confirm: bool,
    /// allowed | refused | confirm_required | error
    pub decision: String,
    pub code: String,
    pub reason: String,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub timed_out: bool,
    pub truncated: bool,
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// New receipt id (`<unix-ms>-<pid>-<seq>`).
pub fn new_id() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{ms}-{}-{seq}", std::process::id())
}

/// Format unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC), via the HE1 Rattle core with twin
/// fallback.
pub fn utc_iso(ts: u64) -> String {
    crate::rattle_core::utc_iso(ts)
}

/// Pure-Rust twin of the UTC receipt timestamp formatter (the oracle the HE1 core matches).
pub(crate) fn utc_iso_twin(ts: u64) -> String {
    let secs = ts as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

/// Append one receipt line to the JSONL file (0600).
pub fn append(path: &Path, receipt: &Receipt) -> Result<(), String> {
    let line = serde_json::to_string(receipt).map_err(|e| format!("encode receipt: {e}"))?;
    token::append_private(path, &line)
}

/// Read the last `limit` receipts as JSON values (oldest first within the window).
pub fn list_recent(path: &Path, limit: usize) -> Vec<Value> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut items: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    let limit = limit.max(1);
    if items.len() > limit {
        items = items.split_off(items.len() - limit);
    }
    items
}

/// One-line human summary for a receipt JSON value.
pub fn summary_line(v: &Value) -> String {
    let time = v.get("time_utc").and_then(|x| x.as_str()).unwrap_or("");
    let decision = v.get("decision").and_then(|x| x.as_str()).unwrap_or("");
    let code = v.get("code").and_then(|x| x.as_str()).unwrap_or("");
    let argv = v
        .get("argv")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    let exit = v
        .get("exit_code")
        .and_then(|x| x.as_i64())
        .map(|c| format!(" exit={c}"))
        .unwrap_or_default();
    if code.is_empty() {
        format!("{time} {decision}{exit} · {argv}")
    } else {
        format!("{time} {decision} ({code}){exit} · {argv}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_iso_known_dates() {
        assert_eq!(utc_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_iso(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(utc_iso(1_767_225_600), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn appends_and_lists_receipts() {
        let dir = std::env::temp_dir().join(format!("host-exec-receipts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("receipts.jsonl");
        for i in 0..3 {
            let r = Receipt {
                id: new_id(),
                ts_unix: 100 + i,
                time_utc: utc_iso(100 + i),
                argv: vec!["git".into(), "status".into()],
                cwd: Some("/home/user/projects".into()),
                timeout_ms: Some(30000),
                confirm: false,
                decision: "allowed".into(),
                code: String::new(),
                reason: String::new(),
                exit_code: Some(0),
                duration_ms: Some(5),
                timed_out: false,
                truncated: false,
            };
            append(&path, &r).unwrap();
        }
        let all = list_recent(&path, 50);
        assert_eq!(all.len(), 3);
        let last2 = list_recent(&path, 2);
        assert_eq!(last2.len(), 2);
        assert_eq!(last2[0]["ts_unix"], 101);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
