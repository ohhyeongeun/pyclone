use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::time::Instant;

use pyclone_rs::backend::{Backend, LocalBackend};
use pyclone_rs::crypt::{decrypt_bytes, derive_keys, encrypt_bytes, DEFAULT_SALT};
use pyclone_rs::filters::FilterConfig;
use pyclone_rs::models::format_bytes;
use pyclone_rs::operations::{check, copy, delete_path, sync, TransferOptions};

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn parse_transfer_opts(args: &[String]) -> TransferOptions {
    let dry_run = has_flag(args, "--dry-run");
    let checksum = has_flag(args, "--checksum");
    let size_only = has_flag(args, "--size-only");
    let transfers = parse_flag(args, "--transfers")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4);
    TransferOptions {
        dry_run,
        checksum,
        size_only,
        transfers,
        bwlimit: None,
        filters: FilterConfig::default(),
    }
}

fn print_usage() {
    eprintln!(
        "pyclone-rs v0.2.0 (Zero-dependency Rust storage sync & PYCLONE1 crypt CLI)\n\
         \n\
         Usage:\n\
           pyclone-rs ls <dir>\n\
           pyclone-rs copy <src_dir> <dst_dir> [--dry-run] [--size-only] [--transfers N]\n\
           pyclone-rs sync <src_dir> <dst_dir> [--dry-run] [--size-only] [--transfers N]\n\
           pyclone-rs check <src_dir> <dst_dir> [--size-only]\n\
           pyclone-rs delete <dir> [--dry-run]\n\
           pyclone-rs crypt-encrypt <in_file> <out_file> --password <pw> [--salt <salt>]\n\
           pyclone-rs crypt-decrypt <in_file> <out_file> --password <pw> [--salt <salt>]\n\
           pyclone-rs crypt-bench [--mb N] [--password <pw>]\n\
           pyclone-rs version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        print_usage();
        process::exit(1);
    };
    let rest = &args[1..];

    match cmd.as_str() {
        "version" | "--version" | "-V" => println!("pyclone-rs 0.2.0"),
        "-h" | "--help" | "help" => print_usage(),
        "ls" => {
            let dir = rest.first().map(|s| s.as_str()).unwrap_or(".");
            let b = LocalBackend::new(dir);
            match b.list_objects("", true) {
                Ok(items) => {
                    for obj in items {
                        if !obj.is_dir {
                            println!("{:>10}  {}", format_bytes(obj.size), obj.path);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    process::exit(1);
                }
            }
        }
        "copy" | "sync" => {
            if rest.len() < 2 {
                eprintln!("Usage: pyclone-rs {} <src_dir> <dst_dir>", cmd);
                process::exit(1);
            }
            let src = LocalBackend::new(&rest[0]);
            let dst = LocalBackend::new(&rest[1]);
            let opts = parse_transfer_opts(&rest[2..]);
            let stats = if cmd == "copy" {
                copy(&src, "", &dst, "", &opts)
            } else {
                sync(&src, "", &dst, "", &opts)
            };
            println!(
                "{}: copied={}, skipped={}, deleted={}, errors={}, bytes={}, elapsed={:.3}s",
                cmd,
                stats.copied,
                stats.skipped,
                stats.deleted,
                stats.errors,
                format_bytes(stats.bytes_transferred),
                stats.elapsed_seconds
            );
            if stats.errors > 0 {
                for m in stats.error_messages {
                    eprintln!("  {}", m);
                }
                process::exit(1);
            }
        }
        "check" => {
            if rest.len() < 2 {
                eprintln!("Usage: pyclone-rs check <src_dir> <dst_dir>");
                process::exit(1);
            }
            let src = LocalBackend::new(&rest[0]);
            let dst = LocalBackend::new(&rest[1]);
            let opts = parse_transfer_opts(&rest[2..]);
            match check(&src, "", &dst, "", &opts) {
                Ok(res) => {
                    println!(
                        "check: matched={}, differ={}, missing_in_dst={}, missing_in_src={}",
                        res.matched.len(),
                        res.differ.len(),
                        res.missing_in_dst.len(),
                        res.missing_in_src.len()
                    );
                    if !res.is_ok() {
                        process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    process::exit(1);
                }
            }
        }
        "delete" => {
            if rest.is_empty() {
                eprintln!("Usage: pyclone-rs delete <dir> [--dry-run]");
                process::exit(1);
            }
            let b = LocalBackend::new(&rest[0]);
            let opts = parse_transfer_opts(&rest[1..]);
            let stats = delete_path(&b, "", &opts);
            println!("delete: deleted={}, errors={}", stats.deleted, stats.errors);
            if stats.errors > 0 {
                for m in stats.error_messages {
                    eprintln!("  {}", m);
                }
                process::exit(1);
            }
        }
        "crypt-encrypt" => {
            if rest.len() < 2 {
                eprintln!("Usage: pyclone-rs crypt-encrypt <in> <out> --password <pw> [--salt <s>]");
                process::exit(1);
            }
            let pw = parse_flag(rest, "--password").unwrap_or_else(|| {
                eprintln!("Missing --password");
                process::exit(1);
            });
            let salt = parse_flag(rest, "--salt");
            let keys = derive_keys(&pw, salt.as_deref().map(|s| s.as_bytes()).unwrap_or(DEFAULT_SALT));
            let plaintext = fs::read(Path::new(&rest[0])).unwrap_or_else(|e| {
                eprintln!("Failed to read input: {}", e);
                process::exit(1);
            });
            let encrypted = encrypt_bytes(&plaintext, &keys.enc_key, &keys.mac_key, None);
            fs::write(Path::new(&rest[1]), &encrypted).unwrap_or_else(|e| {
                eprintln!("Failed to write output: {}", e);
                process::exit(1);
            });
        }
        "crypt-decrypt" => {
            if rest.len() < 2 {
                eprintln!("Usage: pyclone-rs crypt-decrypt <in> <out> --password <pw> [--salt <s>]");
                process::exit(1);
            }
            let pw = parse_flag(rest, "--password").unwrap_or_else(|| {
                eprintln!("Missing --password");
                process::exit(1);
            });
            let salt = parse_flag(rest, "--salt");
            let keys = derive_keys(&pw, salt.as_deref().map(|s| s.as_bytes()).unwrap_or(DEFAULT_SALT));
            let blob = fs::read(Path::new(&rest[0])).unwrap_or_else(|e| {
                eprintln!("Failed to read input: {}", e);
                process::exit(1);
            });
            let plaintext = decrypt_bytes(&blob, &keys.enc_key, &keys.mac_key).unwrap_or_else(|e| {
                eprintln!("Decrypt error: {}", e);
                process::exit(1);
            });
            fs::write(Path::new(&rest[1]), &plaintext).unwrap_or_else(|e| {
                eprintln!("Failed to write output: {}", e);
                process::exit(1);
            });
        }
        "crypt-bench" => {
            let mb: usize = parse_flag(rest, "--mb")
                .and_then(|s| s.parse().ok())
                .unwrap_or(4);
            let pw = parse_flag(rest, "--password").unwrap_or_else(|| "bench-password".to_string());
            let data = vec![0x5Au8; mb * 1024 * 1024];
            let t0 = Instant::now();
            let keys = derive_keys(&pw, DEFAULT_SALT);
            let enc = encrypt_bytes(&data, &keys.enc_key, &keys.mac_key, Some([0x11u8; 16]));
            let dec = decrypt_bytes(&enc, &keys.enc_key, &keys.mac_key).unwrap();
            assert_eq!(dec.len(), data.len());
            println!("crypt-bench ({} MiB, PBKDF2+CTR+HMAC): {:.3}s", mb, t0.elapsed().as_secs_f64());
        }
        other => {
            eprintln!("Unknown command '{}'", other);
            print_usage();
            process::exit(1);
        }
    }
}
