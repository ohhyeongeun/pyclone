"""High-level storage operations: copy, sync, move, check, list, tree, delete, size."""

from __future__ import annotations

import io
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import BinaryIO

from pyclone.backends.base import Backend
from pyclone.filters import FilterConfig
from pyclone.models import CheckResult, ObjectInfo, TransferStats, format_bytes


@dataclass
class TransferOptions:
    """Options controlling copy, sync, move, check, and delete operations."""

    dry_run: bool = False
    checksum: bool = False
    size_only: bool = False
    transfers: int = 4
    bwlimit: int | None = None  # Bytes per second
    filters: FilterConfig = field(default_factory=FilterConfig)
    on_event: Callable[[str], None] | None = None


class _RateLimiter:
    """Thread-safe token-bucket rate limiter shared across worker threads."""

    def __init__(self, bytes_per_sec: int) -> None:
        self._rate = float(bytes_per_sec)
        self._lock = threading.Lock()
        self._tokens = float(bytes_per_sec)
        self._last = time.monotonic()

    def consume(self, num_bytes: int) -> None:
        if num_bytes <= 0:
            return
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = now - self._last
                self._last = now
                self._tokens = min(self._rate, self._tokens + elapsed * self._rate)
                if self._tokens >= num_bytes:
                    self._tokens -= num_bytes
                    return
                wait_s = (num_bytes - self._tokens) / self._rate
            time.sleep(min(wait_s, 0.25))


class _ThrottledStream(io.RawIOBase):
    """Wraps a readable binary stream to enforce a bandwidth limit."""

    def __init__(self, stream: BinaryIO, limiter: _RateLimiter) -> None:
        self._stream = stream
        self._limiter = limiter

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        chunk_size = 65536 if size is None or size < 0 else min(size, 65536)
        data = self._stream.read(chunk_size)
        if data:
            self._limiter.consume(len(data))
        return data

    def close(self) -> None:
        self._stream.close()
        super().close()


def _rel_key(full_path: str, prefix: str) -> str:
    """Strip a normalized prefix from `full_path` to obtain a relative transfer key."""
    norm_prefix = Backend.normalize_path(prefix)
    norm_path = Backend.normalize_path(full_path)
    if not norm_prefix:
        return norm_path
    if norm_path == norm_prefix:
        return norm_path.rsplit("/", 1)[-1]
    pref = f"{norm_prefix}/"
    if norm_path.startswith(pref):
        return norm_path[len(pref):]
    return norm_path


def _join_key(prefix: str, rel: str) -> str:
    norm_prefix = Backend.normalize_path(prefix)
    norm_rel = Backend.normalize_path(rel)
    if norm_prefix and norm_rel:
        return f"{norm_prefix}/{norm_rel}"
    return norm_prefix or norm_rel


def _collect_map(
    backend: Backend,
    prefix: str,
    filters: FilterConfig,
) -> dict[str, ObjectInfo]:
    """Build a mapping `{relative_path: ObjectInfo}` for files under `prefix`."""
    mapping: dict[str, ObjectInfo] = {}
    for obj in backend.list_objects(prefix, recursive=True):
        if obj.is_dir:
            continue
        rel = _rel_key(obj.path, prefix)
        rel_obj = ObjectInfo(
            path=rel,
            size=obj.size,
            mtime=obj.mtime,
            etag=obj.etag,
            is_dir=False,
            content_type=obj.content_type,
        )
        if filters.matches(rel_obj):
            mapping[rel] = obj
    return mapping


def _needs_transfer(
    src_obj: ObjectInfo,
    dst_obj: ObjectInfo | None,
    src_backend: Backend,
    dst_backend: Backend,
    options: TransferOptions,
) -> bool:
    """Determine whether `src_obj` should be copied over `dst_obj`."""
    if dst_obj is None:
        return True
    if src_obj.size != dst_obj.size:
        return True
    if options.size_only:
        return False
    if options.checksum:
        src_etag = src_obj.etag or src_backend.stat(src_obj.path).etag
        dst_etag = dst_obj.etag or dst_backend.stat(dst_obj.path).etag
        if src_etag and dst_etag:
            return src_etag.lower() != dst_etag.lower()
    # Default: compare modification time with 1-second tolerance for filesystem/HTTP rounding
    return abs(src_obj.mtime - dst_obj.mtime) > 1.0


def _emit(options: TransferOptions, message: str) -> None:
    if options.on_event is not None:
        options.on_event(message)


def list_entries(
    backend: Backend,
    prefix: str = "",
    recursive: bool = True,
    filters: FilterConfig | None = None,
) -> list[ObjectInfo]:
    """List objects from a backend, optionally filtered."""
    flt = filters or FilterConfig()
    results: list[ObjectInfo] = []
    for obj in backend.list_objects(prefix, recursive=recursive):
        if obj.is_dir or flt.matches(obj):
            results.append(obj)
    return results


def copy(
    src_backend: Backend,
    src_prefix: str,
    dst_backend: Backend,
    dst_prefix: str,
    options: TransferOptions | None = None,
) -> TransferStats:
    """Copy new or modified files from source to destination (never deletes destination files)."""
    opts = options or TransferOptions()
    start = time.monotonic()
    stats = TransferStats()

    src_map = _collect_map(src_backend, src_prefix, opts.filters)
    dst_map = _collect_map(dst_backend, dst_prefix, FilterConfig())
    limiter = _RateLimiter(opts.bwlimit) if opts.bwlimit and opts.bwlimit > 0 else None

    to_copy: list[tuple[str, ObjectInfo]] = []
    for rel, src_obj in sorted(src_map.items()):
        dst_obj = dst_map.get(rel)
        if _needs_transfer(src_obj, dst_obj, src_backend, dst_backend, opts):
            to_copy.append((rel, src_obj))
        else:
            stats.skipped += 1
            _emit(opts, f"SKIP   {rel}")

    if opts.dry_run:
        for rel, src_obj in to_copy:
            stats.copied += 1
            stats.bytes_transferred += src_obj.size
            _emit(opts, f"DRYRUN COPY {rel} ({format_bytes(src_obj.size)})")
        stats.elapsed_seconds = time.monotonic() - start
        return stats

    def _transfer_one(rel: str, src_obj: ObjectInfo) -> int:
        dst_path = _join_key(dst_prefix, rel)
        with src_backend.open_read(src_obj.path) as raw_stream:
            stream: BinaryIO = _ThrottledStream(raw_stream, limiter) if limiter else raw_stream  # type: ignore[assignment]
            dst_backend.write_stream(
                dst_path,
                stream,
                size=src_obj.size,
                mtime=src_obj.mtime,
                content_type=src_obj.content_type,
            )
        return src_obj.size

    workers = max(1, opts.transfers)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(_transfer_one, rel, obj): (rel, obj) for rel, obj in to_copy
        }
        for future in as_completed(future_map):
            rel, _ = future_map[future]
            try:
                transferred = future.result()
                stats.copied += 1
                stats.bytes_transferred += transferred
                _emit(opts, f"COPY   {rel} ({format_bytes(transferred)})")
            except Exception as exc:
                stats.errors += 1
                msg = f"ERROR  {rel}: {exc}"
                stats.error_messages.append(msg)
                _emit(opts, msg)

    stats.elapsed_seconds = time.monotonic() - start
    return stats


def sync(
    src_backend: Backend,
    src_prefix: str,
    dst_backend: Backend,
    dst_prefix: str,
    options: TransferOptions | None = None,
) -> TransferStats:
    """Make destination identical to source by copying changes and deleting extra files.

    Matches rclone safety: extraneous destination files are NOT deleted if any
    transfer errors occurred during the copy phase.
    """
    opts = options or TransferOptions()
    start = time.monotonic()
    stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts)

    if stats.errors > 0:
        _emit(opts, "Skipping destination deletions due to transfer errors.")
        stats.elapsed_seconds = time.monotonic() - start
        return stats

    src_map = _collect_map(src_backend, src_prefix, opts.filters)
    dst_map = _collect_map(dst_backend, dst_prefix, opts.filters)

    extras = [
        (rel, dst_obj) for rel, dst_obj in sorted(dst_map.items()) if rel not in src_map
    ]

    for rel, dst_obj in extras:
        if opts.dry_run:
            stats.deleted += 1
            _emit(opts, f"DRYRUN DELETE {rel}")
            continue
        try:
            dst_backend.delete(dst_obj.path)
            stats.deleted += 1
            _emit(opts, f"DELETE {rel}")
        except Exception as exc:
            stats.errors += 1
            msg = f"ERROR  DELETE {rel}: {exc}"
            stats.error_messages.append(msg)
            _emit(opts, msg)

    stats.elapsed_seconds = time.monotonic() - start
    return stats


def move(
    src_backend: Backend,
    src_prefix: str,
    dst_backend: Backend,
    dst_prefix: str,
    options: TransferOptions | None = None,
) -> TransferStats:
    """Move files from source to destination, deleting source files only after transfer."""
    opts = options or TransferOptions()
    start = time.monotonic()
    src_map = _collect_map(src_backend, src_prefix, opts.filters)
    stats = copy(src_backend, src_prefix, dst_backend, dst_prefix, opts)

    if stats.errors > 0:
        _emit(opts, "Skipping source cleanup due to transfer errors.")
        stats.elapsed_seconds = time.monotonic() - start
        return stats

    for rel, src_obj in sorted(src_map.items()):
        if opts.dry_run:
            stats.deleted += 1
            _emit(opts, f"DRYRUN DELETE-SRC {rel}")
            continue
        try:
            src_backend.delete(src_obj.path)
            stats.deleted += 1
            _emit(opts, f"DELETE-SRC {rel}")
        except Exception as exc:
            stats.errors += 1
            msg = f"ERROR  DELETE-SRC {rel}: {exc}"
            stats.error_messages.append(msg)
            _emit(opts, msg)

    stats.elapsed_seconds = time.monotonic() - start
    return stats


def check(
    src_backend: Backend,
    src_prefix: str,
    dst_backend: Backend,
    dst_prefix: str,
    options: TransferOptions | None = None,
) -> CheckResult:
    """Compare source and destination objects and report differences."""
    opts = options or TransferOptions()
    src_map = _collect_map(src_backend, src_prefix, opts.filters)
    dst_map = _collect_map(dst_backend, dst_prefix, opts.filters)

    result = CheckResult()
    all_keys = sorted(set(src_map.keys()) | set(dst_map.keys()))

    for rel in all_keys:
        s_obj = src_map.get(rel)
        d_obj = dst_map.get(rel)
        if s_obj is None:
            result.missing_in_src.append(rel)
        elif d_obj is None:
            result.missing_in_dst.append(rel)
        elif _needs_transfer(s_obj, d_obj, src_backend, dst_backend, opts):
            result.differ.append(rel)
        else:
            result.matched.append(rel)

    return result


def delete_path(
    backend: Backend,
    prefix: str,
    options: TransferOptions | None = None,
) -> TransferStats:
    """Delete all matching files under `prefix`."""
    opts = options or TransferOptions()
    start = time.monotonic()
    stats = TransferStats()

    targets = [
        obj
        for obj in backend.list_objects(prefix, recursive=True)
        if not obj.is_dir and opts.filters.matches(obj)
    ]

    for obj in targets:
        if opts.dry_run:
            stats.deleted += 1
            _emit(opts, f"DRYRUN DELETE {obj.path}")
            continue
        try:
            backend.delete(obj.path)
            stats.deleted += 1
            _emit(opts, f"DELETE {obj.path}")
        except Exception as exc:
            stats.errors += 1
            msg = f"ERROR  DELETE {obj.path}: {exc}"
            stats.error_messages.append(msg)
            _emit(opts, msg)

    stats.elapsed_seconds = time.monotonic() - start
    return stats


def size_summary(
    backend: Backend,
    prefix: str = "",
    filters: FilterConfig | None = None,
) -> tuple[int, int]:
    """Return `(object_count, total_bytes)` under `prefix`."""
    entries = list_entries(backend, prefix=prefix, recursive=True, filters=filters)
    files = [e for e in entries if not e.is_dir]
    return len(files), sum(e.size for e in files)


def render_tree(
    backend: Backend,
    prefix: str = "",
    filters: FilterConfig | None = None,
) -> str:
    """Render an ASCII directory tree of objects under `prefix`."""
    entries = list_entries(backend, prefix=prefix, recursive=True, filters=filters)
    root_node: dict[str, dict] = {}
    for obj in entries:
        if obj.is_dir:
            continue
        rel = _rel_key(obj.path, prefix)
        parts = rel.split("/")
        cursor = root_node
        for part in parts[:-1]:
            cursor = cursor.setdefault(part, {})
        cursor[parts[-1]] = {}

    lines = [prefix or "/"]

    def _walk(node: dict[str, dict], indent: str) -> None:
        keys = sorted(node.keys())
        for idx, name in enumerate(keys):
            is_last = idx == len(keys) - 1
            branch = "`-- " if is_last else "|-- "
            lines.append(f"{indent}{branch}{name}")
            if node[name]:
                next_indent = indent + ("    " if is_last else "|   ")
                _walk(node[name], next_indent)

    _walk(root_node, "")
    return "\n".join(lines)
