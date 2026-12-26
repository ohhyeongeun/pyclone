"""Abstract base class for pyclone storage backends."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator
from typing import BinaryIO

from pyclone.models import ObjectInfo


class BackendError(Exception):
    """Base exception for storage backend errors."""


class ObjectNotFoundError(BackendError):
    """Raised when a requested object does not exist."""


class Backend(ABC):
    """Unified interface implemented by all pyclone storage backends.

    All object paths passed to backend methods are normalized POSIX-style
    relative paths (using `/` separators, with no leading slash).
    """

    backend_type: str = "base"
    description: str = "Base storage backend"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        """Return mapping of config option name -> human-readable description."""
        return {}

    @staticmethod
    def normalize_path(path: str) -> str:
        """Normalize a relative path to POSIX style with no leading/trailing slash."""
        normalized = path.replace("\\", "/").strip("/")
        while "//" in normalized:
            normalized = normalized.replace("//", "/")
        return normalized

    @abstractmethod
    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        """Yield ObjectInfo entries under `prefix`.

        When `recursive` is True, yield all files recursively.
        When `recursive` is False, yield immediate files and directories under `prefix`.
        """

    @abstractmethod
    def stat(self, path: str) -> ObjectInfo:
        """Return metadata for a single object, or raise ObjectNotFoundError."""

    @abstractmethod
    def open_read(self, path: str) -> BinaryIO:
        """Open an object for binary streaming reads. Caller must close the stream."""

    @abstractmethod
    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        """Write binary data from `stream` into `path` and return its ObjectInfo."""

    @abstractmethod
    def delete(self, path: str) -> None:
        """Delete a single object at `path`."""

    @abstractmethod
    def mkdir(self, path: str) -> None:
        """Ensure directory/prefix exists (no-op for flat object stores if applicable)."""

    def exists(self, path: str) -> bool:
        """Return True if an object exists at `path`."""
        try:
            self.stat(path)
            return True
        except ObjectNotFoundError:
            return False

    def read_bytes(self, path: str) -> bytes:
        """Convenience helper to read an entire object into bytes."""
        with self.open_read(path) as stream:
            return stream.read()

    def write_bytes(
        self,
        path: str,
        data: bytes,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        """Convenience helper to write bytes directly to `path`."""
        import io

        return self.write_stream(
            path,
            io.BytesIO(data),
            size=len(data),
            mtime=mtime,
            content_type=content_type,
        )

    def close(self) -> None:
        """Release any open connections or resources."""
        return None

    def __enter__(self) -> Backend:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()
