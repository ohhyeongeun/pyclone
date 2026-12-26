# pyclone

[![CI](https://github.com/ohhyeongeun/pyclone/actions/workflows/ci.yml/badge.svg)](https://github.com/ohhyeongeun/pyclone/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

**pyclone** is a lightweight, zero-dependency, open-source cloud storage synchronization and management CLI inspired by [rclone](https://rclone.org/).

Built purely on the Python 3.10+ standard library, `pyclone` provides a pluggable storage backend architecture, concurrent transfers, AWS Signature Version 4 (SigV4) authentication, multipart uploads, bandwidth throttling, and glob/size filtering out of the box.

---

## Features

- **Zero Runtime Dependencies**: Uses only Python's standard library (`http.client`, `ssl`, `hashlib`, `hmac`, `xml.etree.ElementTree`, `concurrent.futures`, `configparser`).
- **6 Built-in Storage Backends**:
  - **`s3`**: Pure-Python AWS SigV4 signing supporting **AWS S3**, **MinIO**, **Cloudflare R2**, **Backblaze B2**, and custom S3 endpoints (`ListObjectsV2` pagination, retries, multipart upload).
  - **`webdav`**: Nextcloud, ownCloud, Synology NAS, and generic DAV servers (`PROPFIND`, `MKCOL`, Basic & Bearer auth).
  - **`gdrive`**: Google Drive REST API v3 with OAuth2 access tokens and automatic `refresh_token` renewal.
  - **`crypt`**: Transparent client-side authenticated encryption wrapper around any remote (PBKDF2-HMAC-SHA256 key derivation, SHA-256 CTR + HMAC-SHA256 Encrypt-then-MAC, optional SIV filename encryption).
  - **`local`**: Atomic temp-file writes, mtime preservation, MD5 hashing, and path-traversal protection.
  - **`memory`**: Thread-safe ephemeral storage for testing and dry pipelines.
- **rclone-Style Commands**: `copy`, `sync`, `move`, `check`, `ls`, `lsl`, `lsd`, `tree`, `delete`, `mkdir`, `cat`, `size`, `config`, `backends`.
- **Transfer Controls**:
  - `--dry-run` preview mode
  - `--checksum` (MD5/ETag) and `--size-only` comparison modes
  - `--transfers N` concurrent worker threads
  - `--bwlimit RATE` token-bucket bandwidth throttling (e.g., `500K`, `10M`)
  - `--include`, `--exclude`, `--min-size`, `--max-size` filtering
- **Pluggable Backend Registry**: Add new cloud providers (WebDAV, FTP, Google Drive, Crypt, etc.) by subclassing `Backend` and decorating with `@register_backend("name")`.

---

## Installation

```bash
git clone https://github.com/ohhyeongeun/pyclone.git
cd pyclone
pip install .
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m pyclone version
```

---

## Quick Start

### 1. Configure a Remote

**AWS S3:**
```bash
pyclone config create my-s3 s3 \
  bucket=my-bucket \
  region=ap-northeast-2 \
  access_key_id=AKIA... \
  secret_access_key=...
```

**Cloudflare R2:**
```bash
pyclone config create r2 s3 \
  bucket=my-r2-bucket \
  region=auto \
  endpoint=https://<account-id>.r2.cloudflarestorage.com \
  force_path_style=true \
  access_key_id=... \
  secret_access_key=...
```

**MinIO (Local/Self-Hosted):**
```bash
pyclone config create minio s3 \
  bucket=dev-bucket \
  endpoint=http://localhost:9000 \
  force_path_style=true \
  access_key_id=minioadmin \
  secret_access_key=minioadmin
```

**WebDAV (Nextcloud / ownCloud / NAS):**
```bash
pyclone config create nextcloud webdav \
  url=https://cloud.example.com/remote.php/dav/files/alice \
  username=alice \
  password=app-password
```

**Google Drive (OAuth2):**
```bash
pyclone config create gdrive gdrive \
  refresh_token=... \
  client_id=... \
  client_secret=...
```

**Encrypted Vault (`crypt` wrapping any remote):**
```bash
pyclone config create vault crypt \
  remote=my-s3:encrypted-vault \
  password=your-strong-passphrase \
  filename_encryption=true

# Files and filenames are encrypted locally before upload
pyclone sync ./private-docs vault:
```

Inspect configured remotes (secrets are redacted by default):
```bash
pyclone config show
pyclone config listremotes
```

### 2. Sync, Copy, and Verify Files

```bash
# Preview what would be synced without making changes
pyclone sync ./data my-s3:backups/data --dry-run

# Sync local folder to S3 with 8 concurrent workers and exclusion filters
pyclone sync ./data my-s3:backups/data --transfers 8 --exclude "*.tmp" --exclude ".git/*"

# Copy from S3 to Cloudflare R2 with checksum verification and 10 MiB/s limit
pyclone copy my-s3:backups r2:mirror --checksum --bwlimit 10M -v

# Verify source and destination match
pyclone check ./data my-s3:backups/data --checksum

# Browse remote contents
pyclone ls my-s3:backups
pyclone tree my-s3:backups
pyclone size my-s3:backups
```

---

## CLI Command Reference

| Command | Description |
| --- | --- |
| `pyclone config create <name> <type> [k=v ...]` | Create or update a remote in `pyclone.conf` |
| `pyclone config show [--show-secrets]` | Show configured remotes |
| `pyclone config listremotes` | List remote names |
| `pyclone config delete <name>` | Remove a remote |
| `pyclone backends [name]` | List available backends or inspect options for one |
| `pyclone ls / lsl / lsd <target>` | List files, files with timestamps, or top-level entries |
| `pyclone tree <target>` | Print directory tree |
| `pyclone copy <src> <dst>` | Copy new/changed files (keeps extra destination files) |
| `pyclone sync <src> <dst>` | Mirror source to destination (deletes extra destination files) |
| `pyclone move <src> <dst>` | Move files from source to destination |
| `pyclone check <src> <dst>` | Verify files match between source and destination |
| `pyclone delete <target>` | Delete matching objects |
| `pyclone mkdir <target>` | Create a directory/prefix |
| `pyclone cat <target>` | Stream an object to stdout |
| `pyclone size <target>` | Show total object count and size |

---

## Architecture & Extending Backends

```
src/pyclone/
├── models.py       # ObjectInfo, TransferStats, CheckResult
├── config.py       # INI config manager & remote:path parser
├── filters.py      # Glob & size filter engine
├── operations.py   # copy, sync, move, check, rate limiter, worker pool
├── cli.py          # argparse CLI entry point
└── backends/
    ├── base.py     # Abstract Backend interface
    ├── __init__.py # @register_backend plugin registry
    ├── local.py    # Local filesystem backend
    ├── s3.py       # Pure-Python S3 + AWS SigV4 backend
    ├── webdav.py   # WebDAV backend (Nextcloud, ownCloud, NAS)
    ├── gdrive.py   # Google Drive REST API v3 backend
    ├── crypt.py    # Client-side Encrypt-then-MAC wrapper
    └── memory.py   # Thread-safe in-memory backend
```

To add a custom storage backend, implement `Backend` and register it:

```python
from pyclone.backends import register_backend
from pyclone.backends.base import Backend

@register_backend("mycloud")
class MyCloudBackend(Backend):
    description = "Custom cloud storage backend"
    # Implement list_objects, stat, open_read, write_stream, delete, mkdir
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and testing instructions.

---

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

Tests include AWS official SigV4 signature vector verification and an end-to-end local HTTP Mock S3 server covering pagination, multipart uploads, and `Local <-> S3` synchronization.

---

## License

MIT License — see [LICENSE](LICENSE).
