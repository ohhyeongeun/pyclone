use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct ObjectInfo {
    pub path: String,
    pub size: u64,
    pub mtime: f64,
    pub etag: String,
    pub is_dir: bool,
    pub content_type: String,
}

impl ObjectInfo {
    pub fn mtime_iso(&self) -> String {
        let secs = self.mtime.trunc() as i64;
        let nanos = ((self.mtime.fract().abs()) * 1e9) as u32;
        DateTime::<Utc>::from_timestamp(secs, nanos)
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| "1970-01-01 00:00:00".to_string())
    }
}

#[derive(Debug, Default, Clone)]
pub struct TransferStats {
    pub copied: usize,
    pub skipped: usize,
    pub deleted: usize,
    pub errors: usize,
    pub bytes_transferred: u64,
    pub elapsed_seconds: f64,
    pub error_messages: Vec<String>,
}

impl TransferStats {
    pub fn speed_bps(&self) -> f64 {
        if self.elapsed_seconds <= 0.0 {
            0.0
        } else {
            self.bytes_transferred as f64 / self.elapsed_seconds
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CheckResult {
    pub matched: Vec<String>,
    pub missing_in_dst: Vec<String>,
    pub missing_in_src: Vec<String>,
    pub differ: Vec<String>,
}

impl CheckResult {
    pub fn ok(&self) -> bool {
        self.missing_in_dst.is_empty()
            && self.missing_in_src.is_empty()
            && self.differ.is_empty()
    }
}

pub fn format_bytes(num_bytes: f64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = num_bytes;
    for (idx, unit) in UNITS.iter().enumerate() {
        if value.abs() < 1024.0 || idx == UNITS.len() - 1 {
            if *unit == "B" {
                return format!("{} B", value as i64);
            }
            return format!("{:.2} {}", value, unit);
        }
        value /= 1024.0;
    }
    format!("{:.2} PiB", value)
}
