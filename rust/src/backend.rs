//! Storage backend trait plus `LocalBackend` and thread-safe `MemoryBackend`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::ObjectInfo;
use crate::sha256::{hex_encode, sha256};

#[derive(Debug, Clone)]
pub struct BackendError {
    pub message: String,
}

impl BackendError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for BackendError {}

pub fn normalize_path(path: &str) -> String {
    path.replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

pub trait Backend: Send + Sync {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError>;
    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError>;
    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, BackendError>;
    fn write_bytes(
        &self,
        path: &str,
        data: &[u8],
        mtime: Option<f64>,
    ) -> Result<ObjectInfo, BackendError>;
    fn delete(&self, path: &str) -> Result<(), BackendError>;
    fn mkdir(&self, path: &str) -> Result<(), BackendError>;

    fn exists(&self, path: &str) -> bool {
        self.stat(path).is_ok()
    }
}

fn system_time_secs(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn now_secs() -> f64 {
    system_time_secs(SystemTime::now())
}

#[derive(Clone)]
pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf, BackendError> {
        let norm = normalize_path(rel);
        let mut p = self.root.clone();
        for comp in Path::new(&norm).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => p.push(seg),
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(BackendError::new("Path escapes local backend root"));
                }
            }
        }
        Ok(p)
    }

    fn walk(&self, dir: &Path, recursive: bool, out: &mut Vec<ObjectInfo>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let rel = match path.strip_prefix(&self.root) {
                Ok(r) => normalize_path(&r.to_string_lossy()),
                Err(_) => continue,
            };
            let mtime = meta.modified().map(system_time_secs).unwrap_or(0.0);
            if meta.is_dir() {
                out.push(ObjectInfo {
                    path: rel,
                    size: 0,
                    mtime,
                    etag: String::new(),
                    is_dir: true,
                    content_type: "inode/directory".to_string(),
                });
                if recursive {
                    self.walk(&path, true, out);
                }
            } else {
                out.push(ObjectInfo::file(rel, meta.len(), mtime, String::new()));
            }
        }
    }
}

impl Backend for LocalBackend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let target = self.resolve(prefix)?;
        if !target.exists() {
            return Ok(Vec::new());
        }
        if target.is_file() {
            let meta = fs::metadata(&target).map_err(|e| BackendError::new(e.to_string()))?;
            let mtime = meta.modified().map(system_time_secs).unwrap_or(0.0);
            return Ok(vec![ObjectInfo::file(
                normalize_path(prefix),
                meta.len(),
                mtime,
                String::new(),
            )]);
        }
        let mut out = Vec::new();
        self.walk(&target, recursive, &mut out);
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        let meta = fs::metadata(&target)
            .map_err(|_| BackendError::new(format!("Object not found: {}", path)))?;
        let mtime = meta.modified().map(system_time_secs).unwrap_or(0.0);
        if meta.is_dir() {
            return Ok(ObjectInfo {
                path: normalize_path(path),
                size: 0,
                mtime,
                etag: String::new(),
                is_dir: true,
                content_type: "inode/directory".to_string(),
            });
        }
        Ok(ObjectInfo::file(
            normalize_path(path),
            meta.len(),
            mtime,
            String::new(),
        ))
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, BackendError> {
        let target = self.resolve(path)?;
        fs::read(&target).map_err(|e| BackendError::new(e.to_string()))
    }

    fn write_bytes(
        &self,
        path: &str,
        data: &[u8],
        mtime: Option<f64>,
    ) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| BackendError::new(e.to_string()))?;
        }
        fs::write(&target, data).map_err(|e| BackendError::new(e.to_string()))?;
        let final_mtime = mtime.unwrap_or_else(now_secs);
        let etag = hex_encode(&sha256(data)[..16]);
        Ok(ObjectInfo::file(
            normalize_path(path),
            data.len() as u64,
            final_mtime,
            etag,
        ))
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let target = self.resolve(path)?;
        if !target.exists() {
            return Err(BackendError::new(format!("Object not found: {}", path)));
        }
        fs::remove_file(&target).map_err(|e| BackendError::new(e.to_string()))
    }

    fn mkdir(&self, path: &str) -> Result<(), BackendError> {
        let target = self.resolve(path)?;
        fs::create_dir_all(&target).map_err(|e| BackendError::new(e.to_string()))
    }
}

#[derive(Clone)]
struct MemEntry {
    data: Vec<u8>,
    mtime: f64,
    etag: String,
}

#[derive(Clone, Default)]
pub struct MemoryBackend {
    store: Arc<RwLock<BTreeMap<String, MemEntry>>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Backend for MemoryBackend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let norm_pref = normalize_path(prefix);
        let guard = self
            .store
            .read()
            .map_err(|_| BackendError::new("Lock poisoned"))?;
        let mut out = Vec::new();
        for (k, v) in guard.iter() {
            if !norm_pref.is_empty()
                && k != &norm_pref
                && !k.starts_with(&format!("{}/", norm_pref))
            {
                continue;
            }
            if !recursive {
                let rest = if norm_pref.is_empty() {
                    k.as_str()
                } else {
                    k.strip_prefix(&format!("{}/", norm_pref)).unwrap_or("")
                };
                if rest.contains('/') {
                    continue;
                }
            }
            out.push(ObjectInfo::file(
                k.clone(),
                v.data.len() as u64,
                v.mtime,
                v.etag.clone(),
            ));
        }
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let key = normalize_path(path);
        let guard = self
            .store
            .read()
            .map_err(|_| BackendError::new("Lock poisoned"))?;
        let entry = guard
            .get(&key)
            .ok_or_else(|| BackendError::new(format!("Object not found: {}", key)))?;
        Ok(ObjectInfo::file(
            key,
            entry.data.len() as u64,
            entry.mtime,
            entry.etag.clone(),
        ))
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, BackendError> {
        let key = normalize_path(path);
        let guard = self
            .store
            .read()
            .map_err(|_| BackendError::new("Lock poisoned"))?;
        guard
            .get(&key)
            .map(|e| e.data.clone())
            .ok_or_else(|| BackendError::new(format!("Object not found: {}", key)))
    }

    fn write_bytes(
        &self,
        path: &str,
        data: &[u8],
        mtime: Option<f64>,
    ) -> Result<ObjectInfo, BackendError> {
        let key = normalize_path(path);
        let entry = MemEntry {
            data: data.to_vec(),
            mtime: mtime.unwrap_or_else(now_secs),
            etag: hex_encode(&sha256(data)[..16]),
        };
        let info = ObjectInfo::file(
            key.clone(),
            entry.data.len() as u64,
            entry.mtime,
            entry.etag.clone(),
        );
        let mut guard = self
            .store
            .write()
            .map_err(|_| BackendError::new("Lock poisoned"))?;
        guard.insert(key, entry);
        Ok(info)
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let key = normalize_path(path);
        let mut guard = self
            .store
            .write()
            .map_err(|_| BackendError::new("Lock poisoned"))?;
        if guard.remove(&key).is_none() {
            return Err(BackendError::new(format!("Object not found: {}", key)));
        }
        Ok(())
    }

    fn mkdir(&self, _path: &str) -> Result<(), BackendError> {
        Ok(())
    }
}
