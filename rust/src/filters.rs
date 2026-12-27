//! Path and metadata filtering rules matching `pyclone/filters.py`.

use crate::models::ObjectInfo;

#[derive(Debug, Clone, Default)]
pub struct FilterConfig {
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

impl FilterConfig {
    pub fn matches(&self, obj: &ObjectInfo) -> bool {
        let path = obj.path.as_str();
        let basename = path.rsplit('/').next().unwrap_or(path);

        if !self.includes.is_empty()
            && !self
                .includes
                .iter()
                .any(|pat| glob_match(pat, path) || glob_match(pat, basename))
        {
            return false;
        }

        if !self.excludes.is_empty()
            && self
                .excludes
                .iter()
                .any(|pat| glob_match(pat, path) || glob_match(pat, basename))
        {
            return false;
        }

        if let Some(min_s) = self.min_size {
            if obj.size < min_s {
                return false;
            }
        }
        if let Some(max_s) = self.max_size {
            if obj.size > max_s {
                return false;
            }
        }
        true
    }
}

/// Parse a human-readable size string like "10M", "500KiB", "1.5G" into bytes.
pub fn parse_size(value: &str) -> Result<u64, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("Invalid size specification: '{}'", value));
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_str, unit_raw) = trimmed.split_at(split_idx);
    let amount: f64 = num_str
        .parse()
        .map_err(|_| format!("Invalid size specification: '{}'", value))?;
    let unit = unit_raw.trim().to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "kb" => 1000,
        "m" | "mib" => 1024u64.pow(2),
        "mb" => 1000u64.pow(2),
        "g" | "gib" => 1024u64.pow(3),
        "gb" => 1000u64.pow(3),
        "t" | "tib" => 1024u64.pow(4),
        "tb" => 1000u64.pow(4),
        other => return Err(format!("Unknown size unit '{}' in '{}'", other, value)),
    };
    Ok((amount * mult as f64) as u64)
}

/// Parse a `[...]` character class starting at `p[start] == '['`.
/// Returns `Some((matched, next_pi))` when a closing `]` is found, or `None`
/// if unclosed (so the caller can fall back to matching `[` literally).
fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negated = if p[i] == '!' || p[i] == '^' {
        i += 1;
        true
    } else {
        false
    };
    if i >= p.len() {
        return None;
    }
    let mut matched = false;
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            let ok = if negated { !matched } else { matched };
            return Some((ok, i + 1));
        }
        first = false;
        let c = p[i];
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let end = p[i + 2];
            if ch >= c && ch <= end {
                matched = true;
            }
            i += 3;
        } else {
            if ch == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Simple glob matching supporting `*`, `?`, and `[...]` character classes
/// (including ranges like `[0-9]` and negation like `[!a-z]` or `[^a-z]`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
                continue;
            }
            return false;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
