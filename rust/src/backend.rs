//! Storage backend trait plus `LocalBackend` and thread-safe `MemoryBackend`.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::models::ObjectInfo;
use crate::sha256::{hex_encode, sha256, Sha256};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

fn compute_file_etag(path: &Path) -> Result<String, BackendError> {
    let mut file = File::open(path).map_err(|e| BackendError::new(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| BackendError::new(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()[..16]))
}

fn create_unique_temp_file(parent: &Path) -> Result<(PathBuf, File), BackendError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".pyclone-{}-{}.tmp", pid, seq));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(BackendError::new(e.to_string())),
        }
    }
    Err(BackendError::new("Failed to create unique temporary file"))
}

#[derive(Clone)]
pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn canonical_root(&self) -> Result<PathBuf, BackendError> {
        if self.root.exists() {
            fs::canonicalize(&self.root).map_err(|e| BackendError::new(e.to_string()))
        } else {
            Ok(self.root.clone())
        }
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

        // Canonicalize the deepest existing component and enforce root containment
        // so symlinks cannot escape the backend root.
        let canon_root = self.canonical_root()?;
        if canon_root.exists() {
            let mut cur = p.as_path();
            loop {
                match fs::symlink_metadata(cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            let target = fs::canonicalize(cur).map_err(|_| {
                                BackendError::new("Path escapes local backend root")
                            })?;
                            if !target.starts_with(&canon_root) {
                                return Err(BackendError::new("Path escapes local backend root"));
                            }
                            return Err(BackendError::new(
                                "Symlinks are not permitted inside local backend path",
                            ));
                        }
                        let canon = fs::canonicalize(cur)
                            .map_err(|e| BackendError::new(e.to_string()))?;
                        if !canon.starts_with(&canon_root) {
                            return Err(BackendError::new("Path escapes local backend root"));
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        match cur.parent() {
                            Some(parent) if parent != cur => cur = parent,
                            _ => break,
                        }
                    }
                    Err(e) => return Err(BackendError::new(e.to_string())),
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
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            // Never follow symlinks during listing to avoid root escape and loops.
            if meta.file_type().is_symlink() {
                continue;
            }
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
            } else if meta.is_file() {
                out.push(ObjectInfo::file(rel, meta.len(), mtime, String::new()));
            }
            // Special filesystem objects (FIFOs, sockets, devices) are excluded.
        }
    }
}

impl Backend for LocalBackend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let target = self.resolve(prefix)?;
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(BackendError::new(e.to_string())),
        };
        if meta.file_type().is_symlink() {
            return Ok(Vec::new());
        }
        if meta.is_file() {
            let mtime = meta.modified().map(system_time_secs).unwrap_or(0.0);
            return Ok(vec![ObjectInfo::file(
                normalize_path(prefix),
                meta.len(),
                mtime,
                String::new(),
            )]);
        }
        if !meta.is_dir() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        self.walk(&target, recursive, &mut out);
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        let meta = fs::symlink_metadata(&target)
            .map_err(|_| BackendError::new(format!("Object not found: {}", path)))?;
        if meta.file_type().is_symlink() {
            return Err(BackendError::new(format!("Object not found: {}", path)));
        }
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
        if !meta.is_file() {
            return Err(BackendError::new(format!("Object not found: {}", path)));
        }
        let etag = compute_file_etag(&target)?;
        Ok(ObjectInfo::file(
            normalize_path(path),
            meta.len(),
            mtime,
            etag,
        ))
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, BackendError> {
        let target = self.resolve(path)?;
        let meta = fs::symlink_metadata(&target).map_err(|e| BackendError::new(e.to_string()))?;
        if !meta.is_file() {
            return Err(BackendError::new(format!(
                "Path is not a regular file: {}",
                path
            )));
        }
        fs::read(&target).map_err(|e| BackendError::new(e.to_string()))
    }

    fn write_bytes(
        &self,
        path: &str,
        data: &[u8],
        mtime: Option<f64>,
    ) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        let parent = target
            .parent()
            .ok_or_else(|| BackendError::new("Invalid destination path"))?;
        fs::create_dir_all(parent).map_err(|e| BackendError::new(e.to_string()))?;

        // Write atomically via a unique temporary file in the destination directory.
        let (tmp_path, mut tmp_file) = create_unique_temp_file(parent)?;
        let write_result = (|| -> Result<f64, BackendError> {
            tmp_file
                .write_all(data)
                .map_err(|e| BackendError::new(e.to_string()))?;
            tmp_file
                .flush()
                .map_err(|e| BackendError::new(e.to_string()))?;
            if let Some(m) = mtime {
                if m.is_finite() && m >= 0.0 {
                    let sys_t = UNIX_EPOCH + Duration::from_secs_f64(m);
                    tmp_file
                        .set_modified(sys_t)
                        .map_err(|e| BackendError::new(e.to_string()))?;
                }
            }
            drop(tmp_file);
            fs::rename(&tmp_path, &target).map_err(|e| BackendError::new(e.to_string()))?;
            let persisted_mtime = fs::metadata(&target)
                .and_then(|m| m.modified())
                .map(system_time_secs)
                .unwrap_or_else(|_| mtime.unwrap_or_else(now_secs));
            Ok(persisted_mtime)
        })();

        let final_mtime = match write_result {
            Ok(m) => m,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        };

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
