"""Tests for configuration management and remote specification parsing."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pyclone.config import ConfigManager, parse_remote_spec


class TestRemoteSpecParsing(unittest.TestCase):
    def test_remote_with_path(self) -> None:
        spec = parse_remote_spec("my-s3:backups/2026/db.sql")
        self.assertEqual(spec.remote_name, "my-s3")
        self.assertEqual(spec.path, "backups/2026/db.sql")
        self.assertFalse(spec.is_local)

    def test_remote_root(self) -> None:
        spec = parse_remote_spec("r2:")
        self.assertEqual(spec.remote_name, "r2")
        self.assertEqual(spec.path, "")

    def test_windows_drive_path_is_local(self) -> None:
        spec = parse_remote_spec(r"C:\Users\alice\docs")
        self.assertTrue(spec.is_local)
        self.assertEqual(spec.path, r"C:\Users\alice\docs")

    def test_posix_paths_are_local(self) -> None:
        for raw in ("/tmp/data", "./relative/path", "plain_dir"):
            spec = parse_remote_spec(raw)
            self.assertTrue(spec.is_local, raw)
            self.assertEqual(spec.path, raw)

    def test_empty_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_remote_spec("")


class TestConfigManager(unittest.TestCase):
    def test_crud_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "pyclone.conf"
            cm = ConfigManager(cfg_path)
            self.assertEqual(cm.list_remotes(), [])

            cm.set_remote(
                "prod-s3",
                "s3",
                {
                    "bucket": "my-bucket",
                    "access_key_id": "AKIA12345",
                    "secret_access_key": "supersecretkey9999",
                },
            )
            self.assertEqual(cm.list_remotes(), ["prod-s3"])
            remote = cm.get_remote("prod-s3")
            self.assertEqual(remote["type"], "s3")
            self.assertEqual(remote["bucket"], "my-bucket")

            redacted = cm.dump(redact_secrets=True)
            self.assertIn("****9999", redacted)
            self.assertNotIn("supersecretkey9999", redacted)

            raw = cm.dump(redact_secrets=False)
            self.assertIn("supersecretkey9999", raw)

            self.assertTrue(cm.delete_remote("prod-s3"))
            self.assertFalse(cm.delete_remote("prod-s3"))
            self.assertEqual(cm.list_remotes(), [])


if __name__ == "__main__":
    unittest.main()
