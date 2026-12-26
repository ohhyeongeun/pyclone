"""Tests for the LocalBackend."""

from __future__ import annotations

import tempfile
import unittest

from pyclone.backends.base import BackendError, ObjectNotFoundError
from pyclone.backends.local import LocalBackend


class TestLocalBackend(unittest.TestCase):
    def test_write_read_stat_list_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = LocalBackend(root=tmp)
            info = backend.write_bytes("nested/hello.txt", b"hello pyclone", mtime=1700000000.0)
            self.assertEqual(info.path, "nested/hello.txt")
            self.assertEqual(info.size, 13)
            self.assertTrue(info.etag)

            self.assertEqual(backend.read_bytes("nested/hello.txt"), b"hello pyclone")
            st = backend.stat("nested/hello.txt")
            self.assertEqual(st.etag, info.etag)
            self.assertAlmostEqual(st.mtime, 1700000000.0, delta=1.0)

            all_objs = list(backend.list_objects("", recursive=True))
            self.assertEqual([o.path for o in all_objs], ["nested/hello.txt"])

            top_objs = list(backend.list_objects("", recursive=False))
            self.assertEqual(len(top_objs), 1)
            self.assertTrue(top_objs[0].is_dir)
            self.assertEqual(top_objs[0].path, "nested")

            backend.delete("nested/hello.txt")
            self.assertFalse(backend.exists("nested/hello.txt"))
            with self.assertRaises(ObjectNotFoundError):
                backend.stat("nested/hello.txt")

    def test_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = LocalBackend(root=tmp)
            with self.assertRaises(BackendError):
                backend.write_bytes("../../escape.txt", b"nope")


if __name__ == "__main__":
    unittest.main()
