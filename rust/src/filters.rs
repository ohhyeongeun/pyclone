use crate::models::ObjectInfo;
use globset::{Glob, GlobSet, GlobSetBuilder};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FilterError {
    #[error("Invalid size specification: {0:?}")]
    InvalidSize(String),
    #[error("Unknown size unit {0:?} in {1:?}")]
    UnknownUnit(String, String),
    #[error("Invalid glob pattern {0:?}: {1}")]
    InvalidGlob(String, String),
}

pub fn parse_size(value: &str) -> Result<u64, FilterError> {
    let s = value.trim();
    if s.is_empty() {
        return Err(FilterError::InvalidSize(value.to_string()));
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num_part = s[..split_idx].trim();
    let unit_part = s[split_idx..].trim().to_ascii_lowercase();

    let amount: f64 = num_part
        .parse()
        .map_err(|_| FilterError::InvalidSize(value.to_string()))?;
    if !amount.is_finite() || amount < 0.0 {
        return Err(FilterError::InvalidSize(value.to_string()));
    }

    let mult: u64 = match unit_part.as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "kb" => 1000,
        "m" | "mib" => 1024_u64.pow(2),
        "mb" => 1000_u64.pow(2),
        "g" | "gib" => 1024_u64.pow(3),
        "gb" => 1000_u64.pow(3),
        "t" | "tib" => 1024_u64.pow(4),
        "tb" => 1000_u64.pow(4),
        other => return Err(FilterError::UnknownUnit(other.to_string(), value.to_string())),
    };

    Ok((amount * mult as f64) as u64)
}

#[derive(Debug, Clone)]
pub struct FilterConfig {
    includes: Option<GlobSet>,
    excludes: Option<GlobSet>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            includes: None,
            excludes: None,
            min_size: None,
            max_size: None,
        }
    }
}

fn compile_globs(patterns: &[String]) -> Result<Option<GlobSet>, FilterError> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat)
            .map_err(|e| FilterError::InvalidGlob(pat.clone(), e.to_string()))?;
        builder.add(glob);
    }
    let set = builder
        .build()
        .map_err(|e| FilterError::InvalidGlob(patterns.join(","), e.to_string()))?;
    Ok(Some(set))
}

impl FilterConfig {
    pub fn new(
        includes: &[String],
        excludes: &[String],
        min_size: Option<u64>,
        max_size: Option<u64>,
    ) -> Result<Self, FilterError> {
        Ok(Self {
            includes: compile_globs(includes)?,
            excludes: compile_globs(excludes)?,
            min_size,
            max_size,
        })
    }

    pub fn matches(&self, obj: &ObjectInfo) -> bool {
        let path = &obj.path;
        let basename = path.rsplit('/').next().unwrap_or(path);

        if let Some(inc) = &self.includes {
            if !inc.is_match(path) && !inc.is_match(basename) {
                return false;
            }
        }
        if let Some(exc) = &self.excludes {
            if exc.is_match(path) || exc.is_match(basename) {
                return false;
            }
        }
        if let Some(min) = self.min_size {
            if obj.size < min {
                return false;
            }
        }
        if let Some(max) = self.max_size {
            if obj.size > max {
                return false;
            }
        }
        true
    }
}
