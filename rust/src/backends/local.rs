use crate::backends::{normalize_path, Backend, BackendError};
use crate::models::ObjectInfo;
use md5::{Digest, Md5};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::NamedTempFile;
use walkdir::WalkDir;

const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB

pub fn compute_md5(file_path: &Path) -> Result<String, BackendError> {
    let f = File::open(file_path)?;
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, f);
    let mut hasher = Md5::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub struct LocalBackend {
    pub root: PathBuf,
    pub compute_hash: bool,
}

impl LocalBackend {
    pub fn new(root: &Path, compute_hash: bool) -> Result<Self, BackendError> {
        let abs = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir()?.join(root)
        };
        let resolved = if abs.exists() {
            fs::canonicalize(&abs).unwrap_or(abs)
        } else {
            // Normalize lexical components without requiring the directory to exist yet
            let mut out = PathBuf::new();
            for comp in abs.components() {
                match comp {
                    Component::CurDir => {}
                    Component::ParentDir => {
                        out.pop();
                    }
                    other => out.push(other.as_os_str()),
                }
            }
            out
        };
        Ok(Self {
            root: resolved,
            compute_hash,
        })
    }

    fn resolve(&self, rel_path: &str) -> Result<PathBuf, BackendError> {
        let norm = normalize_path(rel_path);
        // Guard against path traversal
        for seg in norm.split('/') {
            if seg == ".." {
                return Err(BackendError::Other(format!(
                    "Path {:?} escapes backend root {}",
                    rel_path,
                    self.root.display()
                )));
            }
        }
        let target = if norm.is_empty() {
            self.root.clone()
        } else {
            self.root.join(&norm)
        };
        if target.exists() {
            if let (Ok(canon_root), Ok(canon_target)) =
                (fs::canonicalize(&self.root), fs::canonicalize(&target))
            {
                if !canon_target.starts_with(&canon_root) {
                    return Err(BackendError::Other(format!(
                        "Path {:?} escapes backend root {}",
                        rel_path,
                        self.root.display()
                    )));
                }
            }
        }
        Ok(target)
    }

    fn to_object_info(&self, full_path: &Path, force_hash: Option<bool>) -> Result<ObjectInfo, BackendError> {
        let meta = fs::metadata(full_path)?;
        let rel = full_path
            .strip_prefix(&self.root)
            .unwrap_or(full_path)
            .to_string_lossy()
            .replace('\\', "/");
        let is_dir = meta.is_dir();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let should_hash = force_hash.unwrap_or(self.compute_hash);
        let etag = if !is_dir && should_hash {
            compute_md5(full_path)?
        } else {
            String::new()
        };
        let content_type = if is_dir {
            "inode/directory".to_string()
        } else {
            mime_guess::from_path(full_path)
                .first_or_octet_stream()
                .essence_str()
                .to_string()
        };
        Ok(ObjectInfo {
            path: rel,
            size: if is_dir { 0 } else { meta.len() },
            mtime,
            etag,
            is_dir,
            content_type,
        })
    }
}

impl Backend for LocalBackend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let base = self.resolve(prefix)?;
        if !base.exists() {
            return Ok(Vec::new());
        }
        if base.is_file() {
            return Ok(vec![self.to_object_info(&base, None)?]);
        }

        let mut results = Vec::new();
        if recursive {
            for entry in WalkDir::new(&base).sort_by_file_name() {
                let entry = entry.map_err(|e| BackendError::Other(e.to_string()))?;
                if entry.file_type().is_file() {
                    results.push(self.to_object_info(entry.path(), None)?);
                }
            }
        } else {
            let mut entries: Vec<PathBuf> = fs::read_dir(&base)?
                .filter_map(|e| e.ok().map(|de| de.path()))
                .collect();
            entries.sort_by(|a, b| {
                let ad = !a.is_dir();
                let bd = !b.is_dir();
                ad.cmp(&bd).then_with(|| a.file_name().cmp(&b.file_name()))
            });
            for entry in entries {
                results.push(self.to_object_info(&entry, None)?);
            }
        }
        Ok(results)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        if !target.exists() {
            return Err(BackendError::NotFound(format!("Local path not found: {}", path)));
        }
        self.to_object_info(&target, Some(true))
    }

    fn open_read(&self, path: &str) -> Result<Box<dyn Read + Send>, BackendError> {
        let target = self.resolve(path)?;
        if !target.is_file() {
            return Err(BackendError::NotFound(format!("Local file not found: {}", path)));
        }
        let file = File::open(target)?;
        Ok(Box::new(BufReader::with_capacity(CHUNK_SIZE, file)))
    }

    fn write_stream(
        &self,
        path: &str,
        reader: &mut dyn Read,
        _size: Option<u64>,
        mtime: Option<f64>,
        content_type: &str,
    ) -> Result<ObjectInfo, BackendError> {
        let target = self.resolve(path)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let parent = target.parent().unwrap_or(&self.root);
        let tmp = NamedTempFile::new_in(parent)?;
        let mut hasher = Md5::new();
        let mut written: u64 = 0;
        {
            let mut writer = BufWriter::with_capacity(CHUNK_SIZE, tmp.as_file());
            let mut buf = vec![0u8; CHUNK_SIZE];
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                hasher.update(&buf[..n]);
                written += n as u64;
            }
            writer.flush()?;
        }
        if let Some(mt) = mtime {
            if mt >= 0.0 {
                let dur = Duration::from_secs_f64(mt);
                let _ = tmp.as_file().set_modified(UNIX_EPOCH + dur);
            }
        }
        tmp.persist(&target)
            .map_err(|e| BackendError::Io(e.error))?;
        let meta = fs::metadata(&target)?;
        let final_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        Ok(ObjectInfo {
            path: normalize_path(path),
            size: written,
            mtime: final_mtime,
            etag: hex::encode(hasher.finalize()),
            is_dir: false,
            content_type: content_type.to_string(),
        })
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let target = self.resolve(path)?;
        if !target.exists() {
            return Err(BackendError::NotFound(format!("Local path not found: {}", path)));
        }
        if target.is_dir() {
            fs::remove_dir(target)?;
        } else {
            fs::remove_file(target)?;
        }
        Ok(())
    }

    fn mkdir(&self, path: &str) -> Result<(), BackendError> {
        let target = self.resolve(path)?;
        fs::create_dir_all(target)?;
        Ok(())
    }
}
