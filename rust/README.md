# pyclone (Rust CLI)

High-performance native Rust rewrite of `pyclone` on the `feat/rust-cli` branch.

## Performance Upgrades over Python
- **Parallel I/O & Worker Pool (`rayon`)**: Multi-core file transfers without Python's GIL.
- **Compiled Glob Matching (`globset`)**: DFA/NFA-compiled `--include`/`--exclude` filters instead of per-file `fnmatch` loops.
- **Fast Directory Traversal (`walkdir`)**: Low-allocation recursive walking.
- **Connection-Pooled HTTP/TLS (`reqwest` + `rustls`)**: Reuses keep-alive connections for S3-compatible remotes instead of opening a fresh socket per request.
- **Zero-Copy Streaming XML (`quick-xml`)**: Low-memory S3 `ListObjectsV2` and multipart upload parsing.
- **Single Static Binary**: Zero runtime dependencies, fast startup, LTO + stripped release build.

## Build & Test
```bash
cd rust
cargo test
cargo build --release
./target/release/pyclone --help
```
