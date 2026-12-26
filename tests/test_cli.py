"""End-to-end CLI tests for pyclone."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from pyclone.cli import main


class TestCLI(unittest.TestCase):
    def _run(self, *args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_version_and_backends(self) -> None:
        code, out, _ = self._run("version")
        self.assertEqual(code, 0)
        self.assertIn("pyclone", out)

        code, out, _ = self._run("backends")
        self.assertEqual(code, 0)
        self.assertIn("s3", out)
        self.assertIn("local", out)

        code, out, _ = self._run("backends", "s3")
        self.assertEqual(code, 0)
        self.assertIn("bucket", out)

    def test_config_and_local_sync_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = str(tmp_path / "pyclone.conf")
            src = tmp_path / "src"
            dst = tmp_path / "dst"
            src.mkdir()
            (src / "hello.txt").write_text("hello cli", encoding="utf-8")

            # Create a local remote via CLI
            code, out, _ = self._run(
                "--config", cfg, "config", "create", "mylocal", "local", f"root={dst}"
            )
            self.assertEqual(code, 0)
            self.assertIn("Saved remote", out)

            code, out, _ = self._run("--config", cfg, "config", "listremotes")
            self.assertEqual(code, 0)
            self.assertIn("mylocal:", out)

            # Sync local dir -> configured remote
            code, out, _ = self._run("--config", cfg, "sync", str(src), "mylocal:")
            self.assertEqual(code, 0)
            self.assertIn("copied=1", out)

            # List and check
            code, out, _ = self._run("--config", cfg, "ls", "mylocal:")
            self.assertEqual(code, 0)
            self.assertIn("hello.txt", out)

            code, out, _ = self._run("--config", cfg, "size", "mylocal:")
            self.assertEqual(code, 0)
            self.assertIn("Total objects: 1", out)

            code, out, _ = self._run("--config", cfg, "check", str(src), "mylocal:")
            self.assertEqual(code, 0)
            self.assertIn("matched=1", out)


if __name__ == "__main__":
    unittest.main()
