use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const DEFAULT_CONFIG_FILENAME: &str = "pyclone.conf";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Remote specification cannot be empty")]
    EmptySpec,
    #[error("Invalid remote name: {0:?}")]
    InvalidRemoteName(String),
    #[error("Remote '{0}' not found in {1}. Create it with: pyclone config create {0} <type> [key=value ...]")]
    RemoteNotFound(String, String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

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

pub fn get_default_config_path() -> PathBuf {
    if let Ok(env_path) = std::env::var("PYCLONE_CONFIG") {
        if !env_path.is_empty() {
            return PathBuf::from(env_path);
        }
    }
    #[cfg(windows)]
    {
        let base = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(".").join("AppData").join("Roaming"));
        base.join("pyclone").join(DEFAULT_CONFIG_FILENAME)
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                std::env::var("HOME")
                    .map(|h| PathBuf::from(h).join(".config"))
                    .unwrap_or_else(|_| PathBuf::from(".config"))
            });
        base.join("pyclone").join(DEFAULT_CONFIG_FILENAME)
    }
}

pub fn parse_remote_spec(spec: &str) -> Result<RemoteSpec, ConfigError> {
    if spec.is_empty() {
        return Err(ConfigError::EmptySpec);
    }
    // Windows drive paths like C:\foo or D:/bar are always local
    let bytes = spec.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Ok(RemoteSpec {
            remote_name: None,
            path: spec.to_string(),
        });
    }

    if let Some((prefix, rest)) = spec.split_once(':') {
        if !prefix.is_empty()
            && !prefix.contains('/')
            && !prefix.contains('\\')
            && !prefix.starts_with('.')
        {
            return Ok(RemoteSpec {
                remote_name: Some(prefix.to_string()),
                path: rest.trim_start_matches('/').to_string(),
            });
        }
    }

    Ok(RemoteSpec {
        remote_name: None,
        path: spec.to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct ConfigManager {
    pub path: PathBuf,
}

impl ConfigManager {
    pub fn new(config_path: Option<&Path>) -> Self {
        Self {
            path: config_path
                .map(Path::to_path_buf)
                .unwrap_or_else(get_default_config_path),
        }
    }

    fn load_sections(&self) -> Result<BTreeMap<String, BTreeMap<String, String>>, ConfigError> {
        let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        if !self.path.exists() {
            return Ok(sections);
        }
        let content = fs::read_to_string(&self.path)?;
        let mut current: Option<String> = None;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim().to_string();
                sections.entry(sec.clone()).or_default();
                current = Some(sec);
            } else if let Some((k, v)) = line.split_once('=') {
                if let Some(sec) = &current {
                    sections
                        .entry(sec.clone())
                        .or_default()
                        .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
        }
        Ok(sections)
    }

    fn save_sections(
        &self,
        sections: &BTreeMap<String, BTreeMap<String, String>>,
    ) -> Result<(), ConfigError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = String::new();
        for (sec, kvs) in sections {
            out.push_str(&format!("[{}]\n", sec));
            for (k, v) in kvs {
                out.push_str(&format!("{} = {}\n", k, v));
            }
            out.push('\n');
        }
        fs::write(&self.path, out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn list_remotes(&self) -> Result<Vec<String>, ConfigError> {
        let sections = self.load_sections()?;
        Ok(sections.keys().cloned().collect())
    }

    pub fn get_remote(&self, name: &str) -> Result<BTreeMap<String, String>, ConfigError> {
        let sections = self.load_sections()?;
        sections.get(name).cloned().ok_or_else(|| {
            ConfigError::RemoteNotFound(name.to_string(), self.path.display().to_string())
        })
    }

    pub fn set_remote(
        &self,
        name: &str,
        backend_type: &str,
        options: &BTreeMap<String, String>,
    ) -> Result<(), ConfigError> {
        if name.is_empty() || name.contains(':') || name.contains('/') || name.contains('\\') {
            return Err(ConfigError::InvalidRemoteName(name.to_string()));
        }
        let mut sections = self.load_sections()?;
        let mut entry = BTreeMap::new();
        entry.insert("type".to_string(), backend_type.to_string());
        for (k, v) in options {
            if k != "type" {
                entry.insert(k.to_ascii_lowercase(), v.clone());
            }
        }
        sections.insert(name.to_string(), entry);
        self.save_sections(&sections)
    }

    pub fn delete_remote(&self, name: &str) -> Result<bool, ConfigError> {
        let mut sections = self.load_sections()?;
        if sections.remove(name).is_none() {
            return Ok(false);
        }
        self.save_sections(&sections)?;
        Ok(true)
    }

    pub fn dump(&self, redact_secrets: bool) -> Result<String, ConfigError> {
        let sections = self.load_sections()?;
        let secret_keys = [
            "secret_access_key",
            "password",
            "token",
            "access_token",
            "refresh_token",
        ];
        let mut lines = Vec::new();
        for (sec, kvs) in sections {
            lines.push(format!("[{}]", sec));
            for (k, v) in kvs {
                let display = if redact_secrets
                    && secret_keys.contains(&k.to_ascii_lowercase().as_str())
                    && !v.is_empty()
                {
                    if v.len() > 4 {
                        format!("****{}", &v[v.len() - 4..])
                    } else {
                        "****".to_string()
                    }
                } else {
                    v
                };
                lines.push(format!("{} = {}", k, display));
            }
            lines.push(String::new());
        }
        Ok(lines.join("\n").trim_end().to_string())
    }
}
