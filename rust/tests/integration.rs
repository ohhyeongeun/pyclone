use chrono::{TimeZone, Utc};
use pyclone_rs::backends::local::LocalBackend;
use pyclone_rs::backends::memory::MemoryBackend;
use pyclone_rs::backends::s3::sign_v4_headers;
use pyclone_rs::backends::Backend;
use pyclone_rs::config::{parse_remote_spec, ConfigManager};
use pyclone_rs::filters::{parse_size, FilterConfig};
use pyclone_rs::models::ObjectInfo;
use pyclone_rs::operations::{check, copy, move_objects, render_tree, size_summary, sync, TransferOptions};
use std::collections::BTreeMap;
use std::io::Cursor;
use tempfile::tempdir;

#[test]
fn test_parse_remote_spec() {
    let s1 = parse_remote_spec("my-s3:backups/2026").unwrap();
    assert_eq!(s1.remote_name.as_deref(), Some("my-s3"));
    assert_eq!(s1.path, "backups/2026");

    let s2 = parse_remote_spec(r"C:\Users\me\data").unwrap();
    assert!(s2.is_local());
    assert_eq!(s2.path, r"C:\Users\me\data");

    let s3 = parse_remote_spec("./relative/dir").unwrap();
    assert!(s3.is_local());
}

#[test]
fn test_config_manager_roundtrip_and_redaction() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("pyclone.conf");
    let cm = ConfigManager::new(Some(&cfg_path));

    let mut opts = BTreeMap::new();
    opts.insert("bucket".into(), "demo".into());
    opts.insert("secret_access_key".into(), "supersecretkey1234".into());
    cm.set_remote("my-s3", "s3", &opts).unwrap();

    assert_eq!(cm.list_remotes().unwrap(), vec!["my-s3"]);
    let dumped = cm.dump(true).unwrap();
    assert!(dumped.contains("****1234"));
    assert!(!dumped.contains("supersecretkey1234"));

    assert!(cm.delete_remote("my-s3").unwrap());
    assert!(cm.list_remotes().unwrap().is_empty());
}

#[test]
fn test_parse_size_and_filters() {
    assert_eq!(parse_size("10K").unwrap(), 10 * 1024);
    assert_eq!(parse_size("1.5M").unwrap(), (1.5 * 1024.0 * 1024.0) as u64);
    assert_eq!(parse_size("500").unwrap(), 500);

    let flt = FilterConfig::new(
        &["*.txt".into()],
        &["secret*".into()],
        Some(10),
        Some(1000),
    )
    .unwrap();

    let ok = ObjectInfo {
        path: "dir/hello.txt".into(),
        size: 100,
        mtime: 0.0,
        etag: String::new(),
        is_dir: false,
        content_type: String::new(),
    };
    let excluded = ObjectInfo {
        path: "dir/secret.txt".into(),
        size: 100,
        ..ok.clone()
    };
    let too_small = ObjectInfo {
        path: "dir/tiny.txt".into(),
        size: 5,
        ..ok.clone()
    };

    assert!(flt.matches(&ok));
    assert!(!flt.matches(&excluded));
    assert!(!flt.matches(&too_small));
}

#[test]
fn test_aws_sigv4_official_vector() {
    // Official AWS S3 SigV4 GET Object test vector
    let dt = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("Range".into(), "bytes=0-9".into());
    let signed = sign_v4_headers(
        "GET",
        "examplebucket.s3.amazonaws.com",
        "/test.txt",
        None,
        &headers,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "us-east-1",
        "s3",
        "",
        Some(dt),
    );
    let auth = signed.get("Authorization").unwrap();
    assert!(
        auth.contains("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
        "Unexpected Authorization header: {}",
        auth
    );
}

#[test]
fn test_local_sync_copy_move_check_and_tree() {
    let src_dir = tempdir().unwrap();
    let dst_dir = tempdir().unwrap();

    let src = LocalBackend::new(src_dir.path(), false).unwrap();
    let dst = LocalBackend::new(dst_dir.path(), false).unwrap();

    src.write_stream("a.txt", &mut Cursor::new(b"hello world"), None, Some(1_700_000_000.0), "text/plain").unwrap();
    src.write_stream("sub/b.txt", &mut Cursor::new(b"nested file"), None, Some(1_700_000_000.0), "text/plain").unwrap();
    dst.write_stream("extra.txt", &mut Cursor::new(b"stale"), None, Some(1_700_000_000.0), "text/plain").unwrap();

    let opts = TransferOptions {
        checksum: true,
        transfers: 2,
        ..Default::default()
    };

    // Copy preserves extra.txt
    let st_copy = copy(&src, "", &dst, "", &opts).unwrap();
    assert_eq!(st_copy.copied, 2);
    assert_eq!(st_copy.errors, 0);
    assert!(dst.stat("extra.txt").is_ok());

    // Sync deletes extra.txt and skips identical files
    let st_sync = sync(&src, "", &dst, "", &opts).unwrap();
    assert_eq!(st_sync.copied, 0);
    assert_eq!(st_sync.skipped, 2);
    assert_eq!(st_sync.deleted, 1);
    assert!(dst.stat("extra.txt").is_err());

    // Check passes
    let chk = check(&src, "", &dst, "", &opts).unwrap();
    assert!(chk.ok());
    assert_eq!(chk.matched.len(), 2);

    // Tree and size
    let tree = render_tree(&dst, "", &FilterConfig::default()).unwrap();
    assert!(tree.contains("a.txt"));
    assert!(tree.contains("b.txt"));
    let (cnt, bytes) = size_summary(&dst, "", &FilterConfig::default()).unwrap();
    assert_eq!(cnt, 2);
    assert_eq!(bytes, 22);

    // Move to memory backend
    let mem = MemoryBackend::new();
    let st_move = move_objects(&src, "", &mem, "archive", &opts).unwrap();
    assert_eq!(st_move.copied, 2);
    assert_eq!(st_move.deleted, 2);
    assert!(src.list_objects("", true).unwrap().is_empty());
    assert!(mem.stat("archive/a.txt").is_ok());
}
