"""Thread-safe in-memory storage backend (useful for testing and pipelines)."""

from __future__ import annotations

import hashlib
import io
import threading
import time
from collections.abc import Iterator
from typing import BinaryIO

from pyclone.backends import register_backend
from pyclone.backends.base import Backend, ObjectNotFoundError
from pyclone.models import ObjectInfo


@register_backend("memory")
class MemoryBackend(Backend):
    """Ephemeral in-memory key-value object backend."""

    backend_type = "memory"
    description = "In-memory ephemeral storage (for testing and dry pipelines)"

    def __init__(self, **kwargs: str) -> None:
        self._lock = threading.RLock()
        self._objects: dict[str, tuple[bytes, ObjectInfo]] = {}

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        norm = self.normalize_path(prefix)
        dir_prefix = f"{norm}/" if norm else ""

        with self._lock:
            keys = sorted(self._objects.keys())
            seen_dirs: set[str] = set()
            results: list[ObjectInfo] = []

            for key in keys:
                if norm and key != norm and not key.startswith(dir_prefix):
                    continue
                _, info = self._objects[key]
                if recursive or key == norm:
                    results.append(info)
                else:
                    rest = key[len(dir_prefix):] if dir_prefix else key
                    if "/" in rest:
                        subdir = rest.split("/", 1)[0]
                        full_dir = f"{dir_prefix}{subdir}" if dir_prefix else subdir
                        if full_dir not in seen_dirs:
                            seen_dirs.add(full_dir)
                            results.append(
                                ObjectInfo(path=full_dir, size=0, mtime=0.0, is_dir=True)
                            )
                    else:
                        results.append(info)

        yield from results

    def stat(self, path: str) -> ObjectInfo:
        key = self.normalize_path(path)
        with self._lock:
            entry = self._objects.get(key)
            if entry is None:
                raise ObjectNotFoundError(f"Memory object not found: {key}")
            return entry[1]

    def open_read(self, path: str) -> BinaryIO:
        key = self.normalize_path(path)
        with self._lock:
            entry = self._objects.get(key)
            if entry is None:
                raise ObjectNotFoundError(f"Memory object not found: {key}")
            return io.BytesIO(entry[0])

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        key = self.normalize_path(path)
        data = stream.read()
        etag = hashlib.md5(data).hexdigest()
        info = ObjectInfo(
            path=key,
            size=len(data),
            mtime=mtime if mtime is not None else time.time(),
            etag=etag,
            is_dir=False,
            content_type=content_type,
        )
        with self._lock:
            self._objects[key] = (data, info)
        return info

    def delete(self, path: str) -> None:
        key = self.normalize_path(path)
        with self._lock:
            if key not in self._objects:
                raise ObjectNotFoundError(f"Memory object not found: {key}")
            del self._objects[key]

    def mkdir(self, path: str) -> None:
        # Flat key-value store: directories are implicit
        return None
