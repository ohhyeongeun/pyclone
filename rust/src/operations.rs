//! Parallel storage operations: copy, sync, move, check, delete.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::backend::{normalize_path, Backend};
use crate::filters::FilterConfig;
use crate::models::{CheckResult, ObjectInfo, TransferStats};

#[derive(Debug, Clone)]
pub struct TransferOptions {
    pub dry_run: bool,
    pub checksum: bool,
    pub size_only: bool,
    pub transfers: usize,
    pub bwlimit: Option<u64>,
    pub filters: FilterConfig,
}

impl Default for TransferOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            checksum: false,
            size_only: false,
            transfers: 4,
            bwlimit: None,
            filters: FilterConfig::default(),
        }
    }
}

/// Thread-safe token-bucket rate limiter shared across worker threads.
pub struct RateLimiter {
    rate: f64,
    state: Mutex<(f64, Instant)>,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec.max(1) as f64;
        Self {
            rate,
            state: Mutex::new((rate, Instant::now())),
        }
    }

    pub fn consume(&self, num_bytes: u64) {
        if num_bytes == 0 {
            return;
        }
        // Consume incrementally in chunks capped at bucket capacity so transfers
        // larger than `bytes_per_sec` never wait forever.
        let mut remaining = num_bytes as f64;
        while remaining > 0.0 {
            let chunk = remaining.min(self.rate);
            let wait = {
                let mut guard = self.state.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.duration_since(guard.1).as_secs_f64();
                guard.1 = now;
                guard.0 = self.rate.min(guard.0 + elapsed * self.rate);
                if guard.0 >= chunk {
                    guard.0 -= chunk;
                    remaining -= chunk;
                    continue;
                }
                ((chunk - guard.0) / self.rate).min(0.25)
            };
            thread::sleep(Duration::from_secs_f64(wait));
        }
    }
}

fn rel_key(full_path: &str, prefix: &str) -> String {
    let norm_prefix = normalize_path(prefix);
    let norm_path = normalize_path(full_path);
    if norm_prefix.is_empty() {
        return norm_path;
    }
    if norm_path == norm_prefix {
        return norm_path.rsplit('/').next().unwrap_or(&norm_path).to_string();
    }
    let pref = format!("{}/", norm_prefix);
    if let Some(stripped) = norm_path.strip_prefix(&pref) {
        return stripped.to_string();
    }
    norm_path
}

fn join_key(prefix: &str, rel: &str) -> String {
    let np = normalize_path(prefix);
    let nr = normalize_path(rel);
    match (np.is_empty(), nr.is_empty()) {
        (false, false) => format!("{}/{}", np, nr),
        (false, true) => np,
        (true, _) => nr,
    }
}

fn collect_map(
    backend: &dyn Backend,
    prefix: &str,
    filters: &FilterConfig,
) -> Result<BTreeMap<String, ObjectInfo>, String> {
    let mut map = BTreeMap::new();
    let items = backend
        .list_objects(prefix, true)
        .map_err(|e| e.to_string())?;
    for obj in items {
        if obj.is_dir {
            continue;
        }
        let rel = rel_key(&obj.path, prefix);
        let rel_obj = ObjectInfo::file(rel.clone(), obj.size, obj.mtime, obj.etag.clone());
        if filters.matches(&rel_obj) {
            map.insert(rel, obj);
        }
    }
    Ok(map)
}

fn needs_transfer(
    src_obj: &ObjectInfo,
    dst_obj: Option<&ObjectInfo>,
    src_backend: &dyn Backend,
    dst_backend: &dyn Backend,
    opts: &TransferOptions,
) -> bool {
    let Some(dst) = dst_obj else {
        return true;
    };
    if src_obj.size != dst.size {
        return true;
    }
    if opts.size_only {
        return false;
    }
    if opts.checksum {
        let s_etag = if !src_obj.etag.is_empty() {
            src_obj.etag.clone()
        } else {
            src_backend
                .stat(&src_obj.path)
                .map(|o| o.etag)
                .unwrap_or_default()
        };
        let d_etag = if !dst.etag.is_empty() {
            dst.etag.clone()
        } else {
            dst_backend
                .stat(&dst.path)
                .map(|o| o.etag)
                .unwrap_or_default()
        };
        if !s_etag.is_empty() && !d_etag.is_empty() {
            return !s_etag.eq_ignore_ascii_case(&d_etag);
        }
    }
    (src_obj.mtime - dst.mtime).abs() > 1.0
}

pub fn copy(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> TransferStats {
    let start = Instant::now();
    let mut stats = TransferStats::default();

    let src_map = match collect_map(src_backend, src_prefix, &opts.filters) {
        Ok(m) => m,
        Err(e) => {
            stats.errors += 1;
            stats.error_messages.push(e);
            stats.elapsed_seconds = start.elapsed().as_secs_f64();
            return stats;
        }
    };
    let dst_map = match collect_map(dst_backend, dst_prefix, &FilterConfig::default()) {
        Ok(m) => m,
        Err(e) => {
            stats.errors += 1;
            stats.error_messages.push(e);
            stats.elapsed_seconds = start.elapsed().as_secs_f64();
            return stats;
        }
    };

    let mut to_copy = Vec::new();
    for (rel, src_obj) in src_map {
        if needs_transfer(&src_obj, dst_map.get(&rel), src_backend, dst_backend, opts) {
            to_copy.push((rel, src_obj));
        } else {
            stats.skipped += 1;
        }
    }

    if opts.dry_run {
        for (_, obj) in &to_copy {
            stats.copied += 1;
            stats.bytes_transferred += obj.size;
        }
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return stats;
    }

    let limiter = opts.bwlimit.filter(|&b| b > 0).map(RateLimiter::new);
    let workers = opts.transfers.max(1).min(to_copy.len().max(1));
    let chunk_size = to_copy.len().div_ceil(workers).max(1);

    let results = thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in to_copy.chunks(chunk_size) {
            let lim_ref = limiter.as_ref();
            handles.push(scope.spawn(move || {
                let mut local = TransferStats::default();
                for (rel, src_obj) in chunk {
                    let dst_path = join_key(dst_prefix, rel);
                    match src_backend.read_bytes(&src_obj.path) {
                        Ok(data) => {
                            if let Some(lim) = lim_ref {
                                lim.consume(data.len() as u64);
                            }
                            match dst_backend.write_bytes(&dst_path, &data, Some(src_obj.mtime)) {
                                Ok(_) => {
                                    local.copied += 1;
                                    local.bytes_transferred += data.len() as u64;
                                }
                                Err(e) => {
                                    local.errors += 1;
                                    local.error_messages.push(format!("ERROR {}: {}", rel, e));
                                }
                            }
                        }
                        Err(e) => {
                            local.errors += 1;
                            local.error_messages.push(format!("ERROR {}: {}", rel, e));
                        }
                    }
                }
                local
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });

    for r in results {
        stats.copied += r.copied;
        stats.bytes_transferred += r.bytes_transferred;
        stats.errors += r.errors;
        stats.error_messages.extend(r.error_messages);
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    stats
}

pub fn sync(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> TransferStats {
    let start = Instant::now();
    let mut stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts);
    if stats.errors > 0 {
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return stats;
    }

    let (Ok(src_map), Ok(dst_map)) = (
        collect_map(src_backend, src_prefix, &opts.filters),
        collect_map(dst_backend, dst_prefix, &opts.filters),
    ) else {
        stats.errors += 1;
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return stats;
    };

    for (rel, dst_obj) in dst_map {
        if src_map.contains_key(&rel) {
            continue;
        }
        if opts.dry_run {
            stats.deleted += 1;
            continue;
        }
        match dst_backend.delete(&dst_obj.path) {
            Ok(()) => stats.deleted += 1,
            Err(e) => {
                stats.errors += 1;
                stats
                    .error_messages
                    .push(format!("ERROR DELETE {}: {}", rel, e));
            }
        }
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    stats
}

pub fn move_objects(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> TransferStats {
    let start = Instant::now();
    let Ok(src_map) = collect_map(src_backend, src_prefix, &opts.filters) else {
        let mut s = TransferStats::default();
        s.errors = 1;
        return s;
    };
    let mut stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts);
    if stats.errors > 0 {
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return stats;
    }
    for (rel, src_obj) in src_map {
        if opts.dry_run {
            stats.deleted += 1;
            continue;
        }
        match src_backend.delete(&src_obj.path) {
            Ok(()) => stats.deleted += 1,
            Err(e) => {
                stats.errors += 1;
                stats
                    .error_messages
                    .push(format!("ERROR DELETE-SRC {}: {}", rel, e));
            }
        }
    }
    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    stats
}

pub fn check(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> Result<CheckResult, String> {
    let src_map = collect_map(src_backend, src_prefix, &opts.filters)?;
    let dst_map = collect_map(dst_backend, dst_prefix, &opts.filters)?;
    let mut all_keys: BTreeSet<&String> = BTreeSet::new();
    all_keys.extend(src_map.keys());
    all_keys.extend(dst_map.keys());

    let mut result = CheckResult::default();
    for rel in all_keys {
        match (src_map.get(rel), dst_map.get(rel)) {
            (None, Some(_)) => result.missing_in_src.push(rel.clone()),
            (Some(_), None) => result.missing_in_dst.push(rel.clone()),
            (Some(s), Some(d)) => {
                if needs_transfer(s, Some(d), src_backend, dst_backend, opts) {
                    result.differ.push(rel.clone());
                } else {
                    result.matched.push(rel.clone());
                }
            }
            (None, None) => {}
        }
    }
    Ok(result)
}

pub fn delete_path(
    backend: &dyn Backend,
    prefix: &str,
    opts: &TransferOptions,
) -> TransferStats {
    let start = Instant::now();
    let mut stats = TransferStats::default();
    let Ok(items) = backend.list_objects(prefix, true) else {
        stats.errors = 1;
        return stats;
    };
    for obj in items {
        if obj.is_dir || !opts.filters.matches(&obj) {
            continue;
        }
        if opts.dry_run {
            stats.deleted += 1;
            continue;
        }
        match backend.delete(&obj.path) {
            Ok(()) => stats.deleted += 1,
            Err(e) => {
                stats.errors += 1;
                stats
                    .error_messages
                    .push(format!("ERROR DELETE {}: {}", obj.path, e));
            }
        }
    }
    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    stats
}
