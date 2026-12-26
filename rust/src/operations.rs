use crate::backends::{normalize_path, Backend, BackendError};
use crate::filters::FilterConfig;
use crate::models::{format_bytes, CheckResult, ObjectInfo, TransferStats};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct TransferOptions {
    pub dry_run: bool,
    pub checksum: bool,
    pub size_only: bool,
    pub transfers: usize,
    pub bwlimit: Option<u64>,
    pub filters: FilterConfig,
    pub verbose: bool,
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
            verbose: false,
        }
    }
}

struct RateLimiterState {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    rate: f64,
    state: Mutex<RateLimiterState>,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec as f64;
        Self {
            rate,
            state: Mutex::new(RateLimiterState {
                tokens: rate,
                last: Instant::now(),
            }),
        }
    }

    pub fn consume(&self, num_bytes: usize) {
        if num_bytes == 0 {
            return;
        }
        let needed = num_bytes as f64;
        loop {
            let wait_s = {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.duration_since(st.last).as_secs_f64();
                st.last = now;
                st.tokens = (st.tokens + elapsed * self.rate).min(self.rate);
                if st.tokens >= needed {
                    st.tokens -= needed;
                    return;
                }
                (needed - st.tokens) / self.rate
            };
            std::thread::sleep(Duration::from_secs_f64(wait_s.min(0.25)));
        }
    }
}

struct ThrottledReader<'a> {
    inner: Box<dyn Read + Send>,
    limiter: &'a RateLimiter,
}

impl<'a> Read for ThrottledReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let cap = buf.len().min(65536);
        let n = self.inner.read(&mut buf[..cap])?;
        if n > 0 {
            self.limiter.consume(n);
        }
        Ok(n)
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
    if let Some(rest) = norm_path.strip_prefix(&pref) {
        return rest.to_string();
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
) -> Result<BTreeMap<String, ObjectInfo>, BackendError> {
    let mut map = BTreeMap::new();
    for obj in backend.list_objects(prefix, true)? {
        if obj.is_dir {
            continue;
        }
        let rel = rel_key(&obj.path, prefix);
        let rel_obj = ObjectInfo {
            path: rel.clone(),
            size: obj.size,
            mtime: obj.mtime,
            etag: obj.etag.clone(),
            is_dir: false,
            content_type: obj.content_type.clone(),
        };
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
        let src_etag = if !src_obj.etag.is_empty() {
            src_obj.etag.clone()
        } else {
            src_backend.stat(&src_obj.path).map(|o| o.etag).unwrap_or_default()
        };
        let dst_etag = if !dst.etag.is_empty() {
            dst.etag.clone()
        } else {
            dst_backend.stat(&dst.path).map(|o| o.etag).unwrap_or_default()
        };
        if !src_etag.is_empty() && !dst_etag.is_empty() {
            return !src_etag.eq_ignore_ascii_case(&dst_etag);
        }
    }
    (src_obj.mtime - dst.mtime).abs() > 1.0
}

fn emit(opts: &TransferOptions, msg: &str) {
    if opts.verbose || opts.dry_run || msg.starts_with("ERROR") {
        if msg.starts_with("ERROR") {
            eprintln!("{}", msg);
        } else {
            println!("{}", msg);
        }
    }
}

pub fn list_entries(
    backend: &dyn Backend,
    prefix: &str,
    recursive: bool,
    filters: &FilterConfig,
) -> Result<Vec<ObjectInfo>, BackendError> {
    let all = backend.list_objects(prefix, recursive)?;
    Ok(all
        .into_iter()
        .filter(|obj| obj.is_dir || filters.matches(obj))
        .collect())
}

pub fn copy(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> Result<TransferStats, BackendError> {
    let start = Instant::now();
    let mut stats = TransferStats::default();

    let src_map = collect_map(src_backend, src_prefix, &opts.filters)?;
    let dst_map = collect_map(dst_backend, dst_prefix, &FilterConfig::default())?;
    let limiter = opts.bwlimit.filter(|&b| b > 0).map(|b| Arc::new(RateLimiter::new(b)));

    let mut to_copy: Vec<(String, ObjectInfo)> = Vec::new();
    for (rel, src_obj) in src_map {
        let dst_obj = dst_map.get(&rel);
        if needs_transfer(&src_obj, dst_obj, src_backend, dst_backend, opts) {
            to_copy.push((rel, src_obj));
        } else {
            stats.skipped += 1;
            emit(opts, &format!("SKIP   {}", rel));
        }
    }

    if opts.dry_run {
        for (rel, src_obj) in &to_copy {
            stats.copied += 1;
            stats.bytes_transferred += src_obj.size;
            emit(
                opts,
                &format!("DRYRUN COPY {} ({})", rel, format_bytes(src_obj.size as f64)),
            );
        }
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return Ok(stats);
    }

    let workers = opts.transfers.max(1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .map_err(|e| BackendError::Other(e.to_string()))?;

    let results: Vec<(String, Result<u64, BackendError>)> = pool.install(|| {
        to_copy
            .par_iter()
            .map(|(rel, src_obj)| {
                let dst_path = join_key(dst_prefix, rel);
                let res = src_backend.open_read(&src_obj.path).and_then(|mut stream| {
                    if let Some(lim) = &limiter {
                        let mut throttled = ThrottledReader {
                            inner: stream,
                            limiter: lim.as_ref(),
                        };
                        dst_backend.write_stream(
                            &dst_path,
                            &mut throttled,
                            Some(src_obj.size),
                            Some(src_obj.mtime),
                            &src_obj.content_type,
                        )?;
                    } else {
                        dst_backend.write_stream(
                            &dst_path,
                            &mut *stream,
                            Some(src_obj.size),
                            Some(src_obj.mtime),
                            &src_obj.content_type,
                        )?;
                    }
                    Ok(src_obj.size)
                });
                (rel.clone(), res)
            })
            .collect()
    });

    for (rel, res) in results {
        match res {
            Ok(bytes) => {
                stats.copied += 1;
                stats.bytes_transferred += bytes;
                emit(opts, &format!("COPY   {} ({})", rel, format_bytes(bytes as f64)));
            }
            Err(e) => {
                stats.errors += 1;
                let msg = format!("ERROR  {}: {}", rel, e);
                emit(opts, &msg);
                stats.error_messages.push(msg);
            }
        }
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    Ok(stats)
}

pub fn sync(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> Result<TransferStats, BackendError> {
    let start = Instant::now();
    let mut stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts)?;

    if stats.errors > 0 {
        emit(opts, "Skipping destination deletions due to transfer errors.");
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return Ok(stats);
    }

    let src_map = collect_map(src_backend, src_prefix, &opts.filters)?;
    let dst_map = collect_map(dst_backend, dst_prefix, &opts.filters)?;

    for (rel, dst_obj) in dst_map {
        if src_map.contains_key(&rel) {
            continue;
        }
        if opts.dry_run {
            stats.deleted += 1;
            emit(opts, &format!("DRYRUN DELETE {}", rel));
            continue;
        }
        match dst_backend.delete(&dst_obj.path) {
            Ok(()) => {
                stats.deleted += 1;
                emit(opts, &format!("DELETE {}", rel));
            }
            Err(e) => {
                stats.errors += 1;
                let msg = format!("ERROR  DELETE {}: {}", rel, e);
                emit(opts, &msg);
                stats.error_messages.push(msg);
            }
        }
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    Ok(stats)
}

pub fn move_objects(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> Result<TransferStats, BackendError> {
    let start = Instant::now();
    let src_map = collect_map(src_backend, src_prefix, &opts.filters)?;
    let mut stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts)?;

    if stats.errors > 0 {
        emit(opts, "Skipping source cleanup due to transfer errors.");
        stats.elapsed_seconds = start.elapsed().as_secs_f64();
        return Ok(stats);
    }

    for (rel, src_obj) in src_map {
        if opts.dry_run {
            stats.deleted += 1;
            emit(opts, &format!("DRYRUN DELETE-SRC {}", rel));
            continue;
        }
        match src_backend.delete(&src_obj.path) {
            Ok(()) => {
                stats.deleted += 1;
                emit(opts, &format!("DELETE-SRC {}", rel));
            }
            Err(e) => {
                stats.errors += 1;
                let msg = format!("ERROR  DELETE-SRC {}: {}", rel, e);
                emit(opts, &msg);
                stats.error_messages.push(msg);
            }
        }
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    Ok(stats)
}

pub fn check(
    src_backend: &dyn Backend,
    src_prefix: &str,
    dst_backend: &dyn Backend,
    dst_prefix: &str,
    opts: &TransferOptions,
) -> Result<CheckResult, BackendError> {
    let src_map = collect_map(src_backend, src_prefix, &opts.filters)?;
    let dst_map = collect_map(dst_backend, dst_prefix, &opts.filters)?;

    let mut all_keys = BTreeSet::new();
    all_keys.extend(src_map.keys().cloned());
    all_keys.extend(dst_map.keys().cloned());

    let mut result = CheckResult::default();
    for rel in all_keys {
        match (src_map.get(&rel), dst_map.get(&rel)) {
            (None, Some(_)) => result.missing_in_src.push(rel),
            (Some(_), None) => result.missing_in_dst.push(rel),
            (Some(s), Some(d)) => {
                if needs_transfer(s, Some(d), src_backend, dst_backend, opts) {
                    result.differ.push(rel);
                } else {
                    result.matched.push(rel);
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
) -> Result<TransferStats, BackendError> {
    let start = Instant::now();
    let mut stats = TransferStats::default();
    let targets: Vec<ObjectInfo> = backend
        .list_objects(prefix, true)?
        .into_iter()
        .filter(|obj| !obj.is_dir && opts.filters.matches(obj))
        .collect();

    for obj in targets {
        if opts.dry_run {
            stats.deleted += 1;
            emit(opts, &format!("DRYRUN DELETE {}", obj.path));
            continue;
        }
        match backend.delete(&obj.path) {
            Ok(()) => {
                stats.deleted += 1;
                emit(opts, &format!("DELETE {}", obj.path));
            }
            Err(e) => {
                stats.errors += 1;
                let msg = format!("ERROR  DELETE {}: {}", obj.path, e);
                emit(opts, &msg);
                stats.error_messages.push(msg);
            }
        }
    }

    stats.elapsed_seconds = start.elapsed().as_secs_f64();
    Ok(stats)
}

pub fn size_summary(
    backend: &dyn Backend,
    prefix: &str,
    filters: &FilterConfig,
) -> Result<(usize, u64), BackendError> {
    let entries = list_entries(backend, prefix, true, filters)?;
    let mut count = 0usize;
    let mut total = 0u64;
    for e in entries {
        if !e.is_dir {
            count += 1;
            total += e.size;
        }
    }
    Ok((count, total))
}

#[derive(Default)]
struct TreeNode {
    children: BTreeMap<String, TreeNode>,
}

pub fn render_tree(
    backend: &dyn Backend,
    prefix: &str,
    filters: &FilterConfig,
) -> Result<String, BackendError> {
    let entries = list_entries(backend, prefix, true, filters)?;
    let mut root = TreeNode::default();
    for obj in entries {
        if obj.is_dir {
            continue;
        }
        let rel = rel_key(&obj.path, prefix);
        let mut cursor = &mut root;
        for part in rel.split('/') {
            cursor = cursor.children.entry(part.to_string()).or_default();
        }
    }

    let mut lines = vec![if prefix.is_empty() {
        "/".to_string()
    } else {
        prefix.to_string()
    }];

    fn walk(node: &TreeNode, indent: &str, lines: &mut Vec<String>) {
        let len = node.children.len();
        for (idx, (name, child)) in node.children.iter().enumerate() {
            let is_last = idx + 1 == len;
            let branch = if is_last { "`-- " } else { "|-- " };
            lines.push(format!("{}{}{}", indent, branch, name));
            if !child.children.is_empty() {
                let next_indent = format!("{}{}", indent, if is_last { "    " } else { "|   " });
                walk(child, &next_indent, lines);
            }
        }
    }

    walk(&root, "", &mut lines);
    Ok(lines.join("\n"))
}
