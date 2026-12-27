//! Data models for pyclone-rs.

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
    pub fn file(path: String, size: u64, mtime: f64, etag: String) -> Self {
        Self {
            path,
            size,
            mtime,
            etag,
            is_dir: false,
            content_type: "application/octet-stream".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransferStats {
    pub copied: usize,
    pub skipped: usize,
    pub deleted: usize,
    pub errors: usize,
    pub bytes_transferred: u64,
    pub elapsed_seconds: f64,
    pub error_messages: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct CheckResult {
    pub matched: Vec<String>,
    pub differ: Vec<String>,
    pub missing_in_dst: Vec<String>,
    pub missing_in_src: Vec<String>,
}

impl CheckResult {
    pub fn is_ok(&self) -> bool {
        self.differ.is_empty() && self.missing_in_dst.is_empty() && self.missing_in_src.is_empty()
    }
}

pub fn format_bytes(num_bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = num_bytes as f64;
    let mut unit_idx = 0usize;
    while val >= 1024.0 && unit_idx < UNITS.len() - 1 {
        val /= 1024.0;
        unit_idx += 1;
    }
    if unit_idx == 0 {
        format!("{} B", num_bytes)
    } else {
        format!("{:.2} {}", val, UNITS[unit_idx])
    }
}
