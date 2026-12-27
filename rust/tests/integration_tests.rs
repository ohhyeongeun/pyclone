use pyclone_rs::backend::{Backend, MemoryBackend};
use pyclone_rs::config::{parse_remote_spec, RemoteSpec};
use pyclone_rs::crypt::{
    decrypt_bytes, decrypt_segment, derive_keys, encrypt_bytes, encrypt_segment, CryptBackend,
    DEFAULT_SALT,
};
use pyclone_rs::filters::{parse_size, FilterConfig};
use pyclone_rs::models::ObjectInfo;
use pyclone_rs::operations::{check, copy, delete_path, sync, TransferOptions};
use pyclone_rs::sha256::{hex_encode, hmac_sha256, sha256};

#[test]
fn test_sha256_and_hmac_vectors() {
    // NIST SHA-256("abc")
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // RFC 4231 Test Case 2 (Jefe)
    assert_eq!(
        hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn test_crypt_roundtrip_and_tamper_detection() {
    let keys = derive_keys("correct-horse-battery-staple", DEFAULT_SALT);
    let msg = b"hello from pyclone-rs PYCLONE1 format!";
    let nonce = [0x42u8; 16];
    let blob = encrypt_bytes(msg, &keys.enc_key, &keys.mac_key, Some(nonce));
    assert!(blob.starts_with(b"PYCLONE1"));

    let plain = decrypt_bytes(&blob, &keys.enc_key, &keys.mac_key).unwrap();
    assert_eq!(plain, msg);

    // Tamper 1 byte in ciphertext -> must fail MAC check
    let mut tampered = blob.clone();
    tampered[26] ^= 0x01;
    assert!(decrypt_bytes(&tampered, &keys.enc_key, &keys.mac_key).is_err());

    // Wrong key -> must fail
    let wrong = derive_keys("wrong-password", DEFAULT_SALT);
    assert!(decrypt_bytes(&blob, &wrong.enc_key, &wrong.mac_key).is_err());

    // Filename segment roundtrip
    let enc_seg = encrypt_segment("비밀문서.txt", &keys.name_key);
    assert_ne!(enc_seg, "비밀문서.txt");
    assert_eq!(decrypt_segment(&enc_seg, &keys.name_key).unwrap(), "비밀문서.txt");
}

#[test]
fn test_crypt_backend_wraps_memory_backend() {
    let inner = MemoryBackend::new();
    let crypt = CryptBackend::new(inner.clone(), "vault", "my-pass", None, true);
    crypt.write_bytes("docs/secret.txt", b"top secret", None).unwrap();

    // Inner backend must not contain plaintext or plaintext filename
    let raw_objs = inner.list_objects("vault", true).unwrap();
    assert_eq!(raw_objs.len(), 1);
    assert!(!raw_objs[0].path.contains("secret.txt"));

    // Crypt backend reads plaintext seamlessly
    let out = crypt.read_bytes("docs/secret.txt").unwrap();
    assert_eq!(out, b"top secret");
    assert_eq!(crypt.stat("docs/secret.txt").unwrap().size, 10);
}

#[test]
fn test_filters_and_remote_spec() {
    assert_eq!(parse_size("10K").unwrap(), 10 * 1024);
    assert_eq!(parse_size("2MB").unwrap(), 2_000_000);
    assert_eq!(
        parse_remote_spec("my-s3:bucket/path"),
        RemoteSpec {
            remote_name: Some("my-s3".to_string()),
            path: "bucket/path".to_string(),
        }
    );
    assert_eq!(parse_remote_spec("C:\\Users\\test").remote_name, None);

    let flt = FilterConfig {
        includes: vec!["*.txt".to_string()],
        excludes: vec!["secret*".to_string()],
        min_size: Some(5),
        max_size: Some(100),
    };
    assert!(flt.matches(&ObjectInfo::file("notes/a.txt".to_string(), 10, 0.0, String::new())));
    assert!(!flt.matches(&ObjectInfo::file("notes/secret.txt".to_string(), 10, 0.0, String::new())));
    assert!(!flt.matches(&ObjectInfo::file("notes/a.bin".to_string(), 10, 0.0, String::new())));
    assert!(!flt.matches(&ObjectInfo::file("notes/a.txt".to_string(), 2, 0.0, String::new())));
}

#[test]
fn test_parallel_copy_sync_check_delete() {
    let src = MemoryBackend::new();
    let dst = MemoryBackend::new();
    src.write_bytes("a.txt", b"alpha", Some(100.0)).unwrap();
    src.write_bytes("sub/b.txt", b"beta", Some(100.0)).unwrap();
    src.write_bytes("sub/c.txt", b"gamma", Some(100.0)).unwrap();
    dst.write_bytes("extra.txt", b"stale", Some(100.0)).unwrap();

    let opts = TransferOptions {
        transfers: 3,
        ..Default::default()
    };

    let c_stats = copy(&src, "", &dst, "", &opts);
    assert_eq!(c_stats.copied, 3);
    assert_eq!(c_stats.errors, 0);
    assert!(dst.exists("extra.txt"));

    let s_stats = sync(&src, "", &dst, "", &opts);
    assert_eq!(s_stats.skipped, 3);
    assert_eq!(s_stats.deleted, 1);
    assert!(!dst.exists("extra.txt"));

    let chk = check(&src, "", &dst, "", &opts).unwrap();
    assert!(chk.is_ok());
    assert_eq!(chk.matched.len(), 3);

    let d_stats = delete_path(&dst, "sub", &opts);
    assert_eq!(d_stats.deleted, 2);
}
