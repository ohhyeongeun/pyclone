//! INI config parser and remote specification parsing matching `pyclone/config.py`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSpec {
    pub remote_name: Option<String>,
    pub path: String,
}

impl RemoteSpec {
    pub fn is_local(&self) -> bool {
        self.remote_name.is_none()
    }
}

pub fn parse_remote_spec(spec: &str) -> RemoteSpec {
    // Windows drive letters like C:\foo or C:/foo are local paths.
    let bytes = spec.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/' {
            return RemoteSpec {
                remote_name: None,
                path: spec.to_string(),
            };
        }
    }
    if let Some((name, rest)) = spec.split_once(':') {
        if !name.is_empty() && !name.contains('/') && !name.contains('\\') {
            return RemoteSpec {
                remote_name: Some(name.to_string()),
                path: rest.trim_start_matches('/').to_string(),
            };
        }
    }
    RemoteSpec {
        remote_name: None,
        path: spec.to_string(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConfigManager {
    pub path: PathBuf,
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl ConfigManager {
    pub fn load(path: &Path) -> Result<Self, String> {
        let mut mgr = Self {
            path: path.to_path_buf(),
            sections: BTreeMap::new(),
        };
        if !path.exists() {
            return Ok(mgr);
        }
        let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut current: Option<String> = None;
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if t.starts_with('[') && t.ends_with(']') {
                let name = t[1..t.len() - 1].trim().to_string();
                mgr.sections.entry(name.clone()).or_default();
                current = Some(name);
            } else if let Some(ref sec) = current {
                if let Some((k, v)) = t.split_once('=') {
                    mgr.sections
                        .entry(sec.clone())
                        .or_default()
                        .insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }
        Ok(mgr)
    }

    pub fn list_remotes(&self) -> Vec<String> {
        self.sections.keys().cloned().collect()
    }

    pub fn get_remote(&self, name: &str) -> Option<&BTreeMap<String, String>> {
        self.sections.get(name)
    }
}
