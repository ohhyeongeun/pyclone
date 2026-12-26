"""Tests for high-level sync, copy, move, check, delete, tree, and throttling."""

from __future__ import annotations

import unittest

from pyclone.backends.memory import MemoryBackend
from pyclone.filters import FilterConfig
from pyclone.operations import (
    TransferOptions,
    check,
    copy,
    delete_path,
    move,
    render_tree,
    size_summary,
    sync,
)


class TestOperations(unittest.TestCase):
    def test_copy_sync_move_check(self) -> None:
        src = MemoryBackend()
        dst = MemoryBackend()

        src.write_bytes("a.txt", b"hello", mtime=1000.0)
        src.write_bytes("dir/b.txt", b"world!", mtime=1000.0)
        dst.write_bytes("extra.txt", b"stale", mtime=500.0)

        # Dry-run copy does not modify destination
        dry = copy(src, "", dst, "", TransferOptions(dry_run=True))
        self.assertEqual(dry.copied, 2)
        self.assertFalse(dst.exists("a.txt"))

        # Copy transfers 2 files and keeps extra.txt
        c_stats = copy(src, "", dst, "")
        self.assertEqual(c_stats.copied, 2)
        self.assertTrue(dst.exists("extra.txt"))

        # Check reports extra.txt missing in src
        chk = check(src, "", dst, "")
        self.assertFalse(chk.ok)
        self.assertEqual(chk.missing_in_src, ["extra.txt"])

        # Sync deletes extra.txt and skips identical files
        s_stats = sync(src, "", dst, "")
        self.assertEqual(s_stats.copied, 0)
        self.assertEqual(s_stats.skipped, 2)
        self.assertEqual(s_stats.deleted, 1)
        self.assertFalse(dst.exists("extra.txt"))

        self.assertTrue(check(src, "", dst, "").ok)

        # Move to a third backend deletes source files
        archive = MemoryBackend()
        m_stats = move(src, "", archive, "arch")
        self.assertEqual(m_stats.copied, 2)
        self.assertEqual(m_stats.deleted, 2)
        self.assertEqual(list(src.list_objects("")), [])
        self.assertEqual(archive.read_bytes("arch/dir/b.txt"), b"world!")

    def test_filters_tree_size_delete(self) -> None:
        mem = MemoryBackend()
        mem.write_bytes("keep/a.py", b"print(1)")
        mem.write_bytes("keep/b.log", b"logdata")

        flt = FilterConfig(excludes=["*.log"])
        count, total = size_summary(mem, "", filters=flt)
        self.assertEqual(count, 1)
        self.assertEqual(total, 8)

        tree = render_tree(mem, "", filters=flt)
        self.assertIn("a.py", tree)
        self.assertNotIn("b.log", tree)

        d_stats = delete_path(mem, "", TransferOptions(filters=FilterConfig(includes=["*.log"])))
        self.assertEqual(d_stats.deleted, 1)
        self.assertTrue(mem.exists("keep/a.py"))
        self.assertFalse(mem.exists("keep/b.log"))


if __name__ == "__main__":
    unittest.main()
