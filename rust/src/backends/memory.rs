use crate::backends::{normalize_path, Backend, BackendError};
use crate::models::ObjectInfo;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct MemoryBackend {
    objects: RwLock<BTreeMap<String, (Vec<u8>, ObjectInfo)>>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self {
            objects: RwLock::new(BTreeMap::new()),
        }
    }
}

impl Backend for MemoryBackend {
    fn list_objects(&self, prefix: &str, recursive: bool) -> Result<Vec<ObjectInfo>, BackendError> {
        let norm = normalize_path(prefix);
        let dir_prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{}/", norm)
        };

        let guard = self.objects.read().unwrap();
        let mut seen_dirs = BTreeSet::new();
        let mut results = Vec::new();

        for (key, (_, info)) in guard.iter() {
            if !norm.is_empty() && key != &norm && !key.starts_with(&dir_prefix) {
                continue;
            }
            if recursive || key == &norm {
                results.push(info.clone());
            } else {
                let rest = if dir_prefix.is_empty() {
                    key.as_str()
                } else {
                    &key[dir_prefix.len()..]
                };
                if let Some((subdir, _)) = rest.split_once('/') {
                    let full_dir = if dir_prefix.is_empty() {
                        subdir.to_string()
                    } else {
                        format!("{}{}", dir_prefix, subdir)
                    };
                    if seen_dirs.insert(full_dir.clone()) {
                        results.push(ObjectInfo {
                            path: full_dir,
                            size: 0,
                            mtime: 0.0,
                            etag: String::new(),
                            is_dir: true,
                            content_type: "inode/directory".to_string(),
                        });
                    }
                } else {
                    results.push(info.clone());
                }
            }
        }
        Ok(results)
    }

    fn stat(&self, path: &str) -> Result<ObjectInfo, BackendError> {
        let key = normalize_path(path);
        let guard = self.objects.read().unwrap();
        guard
            .get(&key)
            .map(|(_, info)| info.clone())
            .ok_or_else(|| BackendError::NotFound(format!("Memory object not found: {}", key)))
    }

    fn open_read(&self, path: &str) -> Result<Box<dyn Read + Send>, BackendError> {
        let key = normalize_path(path);
        let guard = self.objects.read().unwrap();
        let data = guard
            .get(&key)
            .map(|(bytes, _)| bytes.clone())
            .ok_or_else(|| BackendError::NotFound(format!("Memory object not found: {}", key)))?;
        Ok(Box::new(Cursor::new(data)))
    }

    fn write_stream(
        &self,
        path: &str,
        reader: &mut dyn Read,
        _size: Option<u64>,
        mtime: Option<f64>,
        content_type: &str,
    ) -> Result<ObjectInfo, BackendError> {
        let key = normalize_path(path);
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        let etag = hex::encode(Md5::digest(&data));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);
        let info = ObjectInfo {
            path: key.clone(),
            size: data.len() as u64,
            mtime: mtime.unwrap_or(now),
            etag,
            is_dir: false,
            content_type: content_type.to_string(),
        };
        let mut guard = self.objects.write().unwrap();
        guard.insert(key, (data, info.clone()));
        Ok(info)
    }

    fn delete(&self, path: &str) -> Result<(), BackendError> {
        let key = normalize_path(path);
        let mut guard = self.objects.write().unwrap();
        if guard.remove(&key).is_none() {
            return Err(BackendError::NotFound(format!("Memory object not found: {}", key)));
        }
        Ok(())
    }

    fn mkdir(&self, _path: &str) -> Result<(), BackendError> {
        Ok(())
    }
}
