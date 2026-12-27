pub mod local;
pub mod memory;
pub mod s3;

use crate::config::{parse_remote_spec, ConfigManager};
use crate::models::ObjectInfo;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("Object not found: {0}")]
    NotFound(String),
    #[error("Backend error: {0}")]
    Other(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn normalize_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

pub trait Backend: Send + Sync {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError>;
    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError>;
    fn open_read(&self, path: &str) -> Result<Box<dyn Read + Send>, BackendError>;
    fn write_stream(
        &self,
        path: &str,
        reader: &mut dyn Read,
        size: Option<u64>,
        mtime: Option<f64>,
        content_type: &str,
    ) -> Result<ObjectInfo, BackendError>;
    fn delete(&self, path: &str) -> Result<(), BackendError>;
    fn mkdir(&self, path: &str) -> Result<(), BackendError>;
}

pub struct BackendDescriptor {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: &'static [(&'static str, &'static str)],
}

pub fn list_backends() -> Vec<BackendDescriptor> {
    vec![
        BackendDescriptor {
            name: "local",
            description: "Local filesystem storage",
            schema: &[
                ("root", "Root directory path on the local filesystem (default: current directory)"),
                ("compute_hash", "Compute MD5 hash during listing/stat (true/false, default: false)"),
            ],
        },
        BackendDescriptor {
            name: "memory",
            description: "In-memory ephemeral storage (for testing and dry pipelines)",
            schema: &[],
        },
        BackendDescriptor {
            name: "s3",
            description: "S3-compatible object storage (AWS S3, MinIO, Cloudflare R2, B2)",
            schema: &[
                ("bucket", "S3 bucket name (required)"),
                ("access_key_id", "Access Key ID (required for private buckets)"),
                ("secret_access_key", "Secret Access Key (required for private buckets)"),
                ("region", "AWS/S3 region (default: us-east-1; use 'auto' for Cloudflare R2)"),
                ("endpoint", "Custom S3 endpoint URL (e.g. http://localhost:9000 for MinIO)"),
                ("prefix", "Optional key prefix inside the bucket"),
                ("force_path_style", "Use path-style URLs /<bucket>/<key> (true/false)"),
                ("session_token", "Optional temporary STS session token"),
                ("multipart_chunk_size", "Multipart upload chunk size in bytes (default: 8388608)"),
                ("verify_ssl", "Verify TLS certificates (true/false, default: true)"),
            ],
        },
    ]
}

pub fn open_remote(
    spec_str: &str,
    cm: &ConfigManager,
) -> Result<(Box<dyn Backend>, String), BackendError> {
    let spec = parse_remote_spec(spec_str).map_err(|e| BackendError::Other(e.to_string()))?;
    if spec.is_local() {
        let p = Path::new(&spec.path);
        if p.exists() && p.is_file() {
            let parent = p.parent().unwrap_or_else(|| Path::new("."));
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let backend = local::LocalBackend::new(parent, false)?;
            return Ok((Box::new(backend), fname));
        }
        let backend = local::LocalBackend::new(p, false)?;
        return Ok((Box::new(backend), String::new()));
    }

    let remote_name = spec.remote_name.unwrap();
    let cfg: BTreeMap<String, String> = cm
        .get_remote(&remote_name)
        .map_err(|e| BackendError::Other(e.to_string()))?;
    let btype = cfg
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let backend: Box<dyn Backend> = match btype.as_str() {
        "local" => {
            let root = cfg.get("root").map(|s| s.as_str()).unwrap_or(".");
            let compute_hash = cfg
                .get("compute_hash")
                .map(|s| matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                .unwrap_or(false);
            Box::new(local::LocalBackend::new(Path::new(root), compute_hash)?)
        }
        "memory" => Box::new(memory::MemoryBackend::new()),
        "s3" => Box::new(s3::S3Backend::from_config(&cfg)?),
        other => {
            return Err(BackendError::Other(format!(
                "Unknown backend type: {}",
                other
            )))
        }
    };
    Ok((backend, spec.path))
}
