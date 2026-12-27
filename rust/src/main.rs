//! High-speed zero-dependency multi-threaded Rust directory scanner & SHA-256 sync diff engine for `pyclone`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::Instant;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4*i], block[4*i+1], block[4*i+2], block[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let b = self.buf;
                Self::compress(&mut self.h, &b);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut b = [0u8; 64];
            b.copy_from_slice(&data[..64]);
            Self::compress(&mut self.h, &b);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        let pad = if self.buf_len <= 56 { 56 - self.buf_len } else { 120 - self.buf_len };
        let zeros = [0u8; 64];
        let mut rem = pad;
        while rem > 0 {
            let n = rem.min(64);
            self.update(&zeros[..n]);
            rem -= n;
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = String::with_capacity(64);
        for w in self.h {
            use std::fmt::Write;
            let _ = write!(&mut out, "{w:08x}");
        }
        out
    }
}

pub fn hash_file(path: &Path) -> std::io::Result<(u64, String)> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut reader = BufReader::with_capacity(64 * 1024, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((size, hasher.finalize_hex()))
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_files(root, &path, out)?;
        } else if meta.is_file() {
            // Preserve raw lossless relative path keys so distinct filenames on Unix
            // (e.g. `a\b` vs `a/b`, or non-UTF-8 byte sequences) never collide.
            let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
            out.push((rel, path));
        }
    }
    Ok(())
}

pub fn index_directory_parallel(
    root: &Path,
    workers: usize,
    allow_missing: bool,
) -> std::io::Result<BTreeMap<PathBuf, (u64, String)>> {
    if !root.exists() {
        if allow_missing {
            return Ok(BTreeMap::new());
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Directory does not exist: {}", root.display()),
        ));
    }
    if !root.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Path is not a directory: {}", root.display()),
        ));
    }

    let mut files = Vec::new();
    collect_files(root, root, &mut files)?;

    let workers = workers.max(1).min(files.len().max(1));
    let chunk_size = (files.len() + workers - 1) / workers;
    let results: Mutex<BTreeMap<PathBuf, (u64, String)>> = Mutex::new(BTreeMap::new());
    let first_error: Mutex<Option<std::io::Error>> = Mutex::new(None);
    thread::scope(|s| {
        for chunk in files.chunks(chunk_size.max(1)) {
            let res_ref = &results;
            let err_ref = &first_error;
            s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for (rel, path) in chunk {
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    match hash_file(path) {
                        Ok((sz, digest)) => local.push((rel.clone(), (sz, digest))),
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(std::io::Error::new(
                                    e.kind(),
                                    format!("Failed to hash '{}': {}", path.display(), e),
                                ));
                            }
                            return;
                        }
                    }
                }
                let mut guard = res_ref.lock().unwrap();
                for (k, v) in local {
                    guard.insert(k, v);
                }
            });
        }
    });
    if let Some(err) = first_error.into_inner().unwrap() {
        return Err(err);
    }
    Ok(results.into_inner().unwrap())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() < 2 {
        eprintln!("Usage: pyclone-rs <src_dir> <dst_dir> [--workers 4]");
        std::process::exit(1);
    }
    let src = Path::new(&args[0]);
    let dst = Path::new(&args[1]);
    let workers: usize = args
        .iter()
        .position(|a| a == "--workers")
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| thread::available_parallelism().map(|n| n.get()).unwrap_or(4));

    let t0 = Instant::now();
    let src_idx = match index_directory_parallel(src, workers, false) {
        Ok(idx) => idx,
        Err(e) => {
            eprintln!("Error indexing source '{}': {}", src.display(), e);
            std::process::exit(1);
        }
    };
    let dst_idx = match index_directory_parallel(dst, workers, true) {
        Ok(idx) => idx,
        Err(e) => {
            eprintln!("Error indexing destination '{}': {}", dst.display(), e);
            std::process::exit(1);
        }
    };

    let mut copy_cnt = 0usize;
    let mut skip_cnt = 0usize;
    let mut del_cnt = 0usize;
    let mut total_bytes = 0u64;

    for (rel, (sz, h)) in &src_idx {
        total_bytes += *sz;
        match dst_idx.get(rel) {
            Some((dsz, dh)) if dsz == sz && dh == h => skip_cnt += 1,
            _ => copy_cnt += 1,
        }
    }
    for rel in dst_idx.keys() {
        if !src_idx.contains_key(rel) {
            del_cnt += 1;
        }
    }
    let dt = t0.elapsed().as_secs_f64();
    println!(
        "pyclone-rs ({workers} threads): indexed {} src + {} dst files ({:.1} MB) in {:.4}s ({:.1} MB/s) | copy={copy_cnt} skip={skip_cnt} delete={del_cnt}",
        src_idx.len(),
        dst_idx.len(),
        total_bytes as f64 / (1024.0 * 1024.0),
        dt,
        (total_bytes as f64 / (1024.0 * 1024.0)) / dt.max(1e-6)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!(
                "pyclone_rs_main_test_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_sha256_streaming() {
        let mut h = Sha256::new();
        h.update(b"ab");
        h.update(b"c");
        assert_eq!(h.finalize_hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn test_missing_source_directory_rejected() {
        let tmp = TempDir::new("missing_src");
        let missing = tmp.path.join("does_not_exist");

        let err = index_directory_parallel(&missing, 2, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        let dst_idx = index_directory_parallel(&missing, 2, true).unwrap();
        assert!(dst_idx.is_empty());
    }

    #[test]
    fn test_non_directory_root_rejected() {
        let tmp = TempDir::new("not_a_dir");
        let file = tmp.path.join("plain.txt");
        fs::write(&file, b"hello").unwrap();

        let err = index_directory_parallel(&file, 2, false).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn test_preserves_backslash_and_slash_paths() {
        let tmp = TempDir::new("distinct_paths");
        let nested_dir = tmp.path.join("a");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(nested_dir.join("b"), b"same-content").unwrap();
        fs::write(tmp.path.join(r"a\b"), b"same-content").unwrap();

        let idx = index_directory_parallel(&tmp.path, 2, false).unwrap();
        assert_eq!(idx.len(), 2);
        assert!(idx.contains_key(Path::new("a/b")));
        assert!(idx.contains_key(Path::new(r"a\b")));
    }

    #[cfg(unix)]
    #[test]
    fn test_unreadable_file_propagates_error() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new("unreadable");
        let secret = tmp.path.join("secret.txt");
        fs::write(&secret, b"cannot-read").unwrap();
        let mut perms = fs::metadata(&secret).unwrap().permissions();
        perms.set_mode(0o000);
        fs::set_permissions(&secret, perms).unwrap();

        // Skip cleanly if running with elevated privileges that bypass chmod 000.
        if File::open(&secret).is_ok() {
            let mut restore = fs::metadata(&secret).unwrap().permissions();
            restore.set_mode(0o644);
            let _ = fs::set_permissions(&secret, restore);
            return;
        }

        let res = index_directory_parallel(&tmp.path, 2, false);
        let mut restore = fs::metadata(&secret).unwrap().permissions();
        restore.set_mode(0o644);
        let _ = fs::set_permissions(&secret, restore);

        assert!(res.is_err());
    }
}
