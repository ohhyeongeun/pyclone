"""Path and metadata filtering rules (similar to rclone --include/--exclude)."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from pyclone.models import ObjectInfo


_SIZE_UNITS: dict[str, int] = {
    "b": 1,
    "k": 1024,
    "kb": 1000,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1000**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1000**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1000**4,
    "tib": 1024**4,
}

_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*$")


def parse_size(value: str) -> int:
    """Parse a human-readable size string like '10M', '500KiB', '1.5G' into bytes."""
    match = _SIZE_RE.match(value)
    if not match:
        raise ValueError(f"Invalid size specification: {value!r}")
    amount = float(match.group(1))
    unit = match.group(2).lower() or "b"
    if unit not in _SIZE_UNITS:
        raise ValueError(f"Unknown size unit {unit!r} in {value!r}")
    return int(amount * _SIZE_UNITS[unit])


@dataclass
class FilterConfig:
    """Filter rules applied to objects during listing, copying, or syncing."""

    includes: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    min_size: int | None = None
    max_size: int | None = None

    def matches(self, obj: ObjectInfo) -> bool:
        """Return True if the object passes all configured filter rules."""
        path = obj.path
        basename = path.rsplit("/", 1)[-1]

        if self.includes:
            if not any(
                fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(basename, pat)
                for pat in self.includes
            ):
                return False

        if self.excludes:
            if any(
                fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(basename, pat)
                for pat in self.excludes
            ):
                return False

        if self.min_size is not None and obj.size < self.min_size:
            return False

        if self.max_size is not None and obj.size > self.max_size:
            return False

        return True
