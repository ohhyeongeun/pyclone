"""Tests for include/exclude and size filtering."""

from __future__ import annotations

import unittest

from pyclone.filters import FilterConfig, parse_size
from pyclone.models import ObjectInfo


class TestFilters(unittest.TestCase):
    def test_parse_size(self) -> None:
        self.assertEqual(parse_size("512"), 512)
        self.assertEqual(parse_size("10K"), 10 * 1024)
        self.assertEqual(parse_size("2MB"), 2_000_000)
        self.assertEqual(parse_size("1.5MiB"), int(1.5 * 1024 * 1024))
        with self.assertRaises(ValueError):
            parse_size("not-a-size")

    def test_include_exclude_and_size(self) -> None:
        flt = FilterConfig(
            includes=["*.py", "*.md"],
            excludes=["*secret*", "docs/*.md"],
            min_size=10,
            max_size=1000,
        )
        self.assertTrue(flt.matches(ObjectInfo(path="src/app.py", size=100, mtime=0)))
        self.assertTrue(flt.matches(ObjectInfo(path="README.md", size=200, mtime=0)))
        self.assertFalse(flt.matches(ObjectInfo(path="docs/guide.md", size=200, mtime=0)))
        self.assertFalse(flt.matches(ObjectInfo(path="src/secret.py", size=100, mtime=0)))
        self.assertFalse(flt.matches(ObjectInfo(path="src/tiny.py", size=5, mtime=0)))
        self.assertFalse(flt.matches(ObjectInfo(path="src/huge.py", size=2000, mtime=0)))
        self.assertFalse(flt.matches(ObjectInfo(path="image.png", size=100, mtime=0)))


if __name__ == "__main__":
    unittest.main()
