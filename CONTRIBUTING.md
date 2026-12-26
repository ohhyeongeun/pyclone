# Contributing to pyclone

Contributions are welcome! Whether it's a new storage backend (WebDAV, FTP/SFTP, Google Drive, Crypt wrapper), bug fix, or performance improvement, please follow these guidelines.

## Development Setup

```bash
git clone https://github.com/ohhyeongeun/pyclone.git
cd pyclone
PYTHONPATH=src python -m unittest discover -s tests -v
```

`pyclone` intentionally has **zero runtime dependencies** in core. Please keep core modules (`models`, `config`, `filters`, `operations`, `cli`, `local`, `s3`, `memory`) standard-library-only. Optional backends that require third-party SDKs should use optional extras in `pyproject.toml`.

## Adding a New Backend

1. Create `src/pyclone/backends/<name>.py`.
2. Subclass `pyclone.backends.base.Backend` and decorate with `@register_backend("<name>")`.
3. Implement `list_objects`, `stat`, `open_read`, `write_stream`, `delete`, `mkdir`, and `config_schema()`.
4. Import the module inside `_ensure_builtin_backends_loaded()` in `src/pyclone/backends/__init__.py`.
5. Add unit/integration tests in `tests/test_<name>_backend.py`.
6. Ensure `PYTHONPATH=src python -m unittest discover -s tests -v` passes completely.
