"""Core data models for pyclone."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass(frozen=True)
class ObjectInfo:
    """Metadata describing a single object/file in a storage backend."""

    path: str  # Relative POSIX-style path (e.g. "dir/file.txt")
    size: int
    mtime: float  # POSIX timestamp (UTC seconds)
    etag: str = ""  # Optional MD5 hex or S3 ETag (unquoted)
    is_dir: bool = False
    content_type: str = "application/octet-stream"

    @property
    def mtime_iso(self) -> str:
        """Return ISO-8601 UTC string for display."""
        return datetime.fromtimestamp(self.mtime, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S"
        )


@dataclass
class TransferStats:
    """Aggregated statistics for a transfer or sync operation."""

    copied: int = 0
    skipped: int = 0
    deleted: int = 0
    errors: int = 0
    bytes_transferred: int = 0
    elapsed_seconds: float = 0.0
    error_messages: list[str] = field(default_factory=list)

    @property
    def speed_bps(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.bytes_transferred / self.elapsed_seconds


@dataclass
class CheckResult:
    """Result of comparing source and destination remotes."""

    matched: list[str] = field(default_factory=list)
    missing_in_dst: list[str] = field(default_factory=list)
    missing_in_src: list[str] = field(default_factory=list)
    differ: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.missing_in_dst or self.missing_in_src or self.differ)


def format_bytes(num_bytes: float) -> str:
    """Format byte count into a human-readable string."""
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    value = float(num_bytes)
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} PiB"
