"""Local filesystem storage backend."""

from __future__ import annotations

import hashlib
import mimetypes
import os
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from pyclone.backends import register_backend
from pyclone.backends.base import Backend, BackendError, ObjectNotFoundError
from pyclone.models import ObjectInfo

_CHUNK_SIZE = 1024 * 1024  # 1 MiB


def compute_md5(file_path: Path) -> str:
    """Compute hexadecimal MD5 digest of a local file."""
    digest = hashlib.md5()
    with open(file_path, "rb") as fh:
        while chunk := fh.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


@register_backend("local")
class LocalBackend(Backend):
    """Storage backend operating on the local filesystem."""

    backend_type = "local"
    description = "Local filesystem storage"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        return {
            "root": "Root directory path on the local filesystem (default: current directory)",
            "compute_hash": "Compute MD5 hash during listing/stat (true/false, default: false)",
        }

    def __init__(self, root: str = ".", compute_hash: str | bool = False) -> None:
        self.root = Path(root).expanduser().resolve()
        if isinstance(compute_hash, str):
            self.compute_hash = compute_hash.lower() in {"1", "true", "yes", "on"}
        else:
            self.compute_hash = bool(compute_hash)

    def _resolve(self, rel_path: str) -> Path:
        norm = self.normalize_path(rel_path)
        target = (self.root / norm).resolve() if norm else self.root
        # Guard against path traversal escaping root
        try:
            target.relative_to(self.root)
        except ValueError as exc:
            raise BackendError(f"Path {rel_path!r} escapes backend root {self.root}") from exc
        return target

    def _to_object_info(self, full_path: Path, compute_etag: bool | None = None) -> ObjectInfo:
        st = full_path.stat()
        rel = full_path.relative_to(self.root).as_posix()
        is_dir = full_path.is_dir()
        etag = ""
        should_hash = self.compute_hash if compute_etag is None else compute_etag
        if not is_dir and should_hash:
            etag = compute_md5(full_path)
        content_type = "inode/directory" if is_dir else (
            mimetypes.guess_type(full_path.name)[0] or "application/octet-stream"
        )
        return ObjectInfo(
            path=rel,
            size=0 if is_dir else st.st_size,
            mtime=st.st_mtime,
            etag=etag,
            is_dir=is_dir,
            content_type=content_type,
        )

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        base = self._resolve(prefix)
        if not base.exists():
            return
        if base.is_file():
            yield self._to_object_info(base)
            return

        if recursive:
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames.sort()
                filenames.sort()
                for name in filenames:
                    full = Path(dirpath) / name
                    if full.is_file():
                        yield self._to_object_info(full)
        else:
            entries = sorted(base.iterdir(), key=lambda p: (not p.is_dir(), p.name))
            for entry in entries:
                yield self._to_object_info(entry)

    def stat(self, path: str) -> ObjectInfo:
        target = self._resolve(path)
        if not target.exists():
            raise ObjectNotFoundError(f"Local path not found: {path}")
        return self._to_object_info(target, compute_etag=True)

    def open_read(self, path: str) -> BinaryIO:
        target = self._resolve(path)
        if not target.is_file():
            raise ObjectNotFoundError(f"Local file not found: {path}")
        return open(target, "rb")

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        target = self._resolve(path)
        target.parent.mkdir(parents=True, exist_ok=True)

        # Write atomically via a temporary file in the same directory
        digest = hashlib.md5()
        fd, tmp_name = tempfile.mkstemp(prefix=".pyclone-", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        written = 0
        try:
            with os.fdopen(fd, "wb") as out:
                while chunk := stream.read(_CHUNK_SIZE):
                    out.write(chunk)
                    digest.update(chunk)
                    written += len(chunk)
            if mtime is not None:
                os.utime(tmp_path, (mtime, mtime))
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        st = target.stat()
        return ObjectInfo(
            path=self.normalize_path(path),
            size=written,
            mtime=st.st_mtime,
            etag=digest.hexdigest(),
            is_dir=False,
            content_type=content_type,
        )

    def delete(self, path: str) -> None:
        target = self._resolve(path)
        if not target.exists():
            raise ObjectNotFoundError(f"Local path not found: {path}")
        if target.is_dir():
            target.rmdir()
        else:
            target.unlink()

    def mkdir(self, path: str) -> None:
        target = self._resolve(path)
        target.mkdir(parents=True, exist_ok=True)
