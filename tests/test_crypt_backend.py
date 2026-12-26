"""Tests for CryptBackend authenticated encryption and filename obfuscation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pyclone.backends.base import BackendError
from pyclone.backends.crypt import CryptBackend
from pyclone.backends.local import LocalBackend
from pyclone.backends.memory import MemoryBackend
from pyclone.cli import main
from pyclone.operations import sync


class TestCryptBackend(unittest.TestCase):
    def test_encrypt_decrypt_and_filename_obfuscation(self) -> None:
        raw_store = MemoryBackend()
        crypt = CryptBackend(
            password="correct-horse-battery-staple",
            salt="custom-salt",
            wrapped_backend=raw_store,
            wrapped_prefix="vault",
        )

        secret_data = b"top secret financial report 2026"
        info = crypt.write_bytes("finance/q1.txt", secret_data)
        self.assertEqual(info.size, len(secret_data))
        self.assertEqual(crypt.read_bytes("finance/q1.txt"), secret_data)

        # Underlying store must NOT contain plaintext filename or plaintext content
        raw_entries = list(raw_store.list_objects("vault", recursive=True))
        self.assertEqual(len(raw_entries), 1)
        self.assertNotIn("finance", raw_entries[0].path)
        self.assertNotIn("q1.txt", raw_entries[0].path)
        ciphertext = raw_store.read_bytes(raw_entries[0].path)
        self.assertTrue(ciphertext.startswith(b"PYCLONE1"))
        self.assertNotIn(b"financial", ciphertext)

        # Listing through CryptBackend yields decrypted path and plaintext size
        dec_entries = list(crypt.list_objects("", recursive=True))
        self.assertEqual([o.path for o in dec_entries], ["finance/q1.txt"])
        self.assertEqual(dec_entries[0].size, len(secret_data))

    def test_tamper_detection_and_wrong_password(self) -> None:
        raw_store = MemoryBackend()
        crypt = CryptBackend(password="pass-1", wrapped_backend=raw_store)
        crypt.write_bytes("doc.txt", b"authentic message")

        # Flip 1 byte in ciphertext -> HMAC verification must fail
        enc_key = list(raw_store.list_objects(""))[0].path
        tampered = bytearray(raw_store.read_bytes(enc_key))
        tampered[25] ^= 0xFF
        raw_store.write_bytes(enc_key, bytes(tampered))

        with self.assertRaises(BackendError):
            crypt.read_bytes("doc.txt")

        # Wrong password cannot decrypt
        raw_store2 = MemoryBackend()
        c1 = CryptBackend(password="pass-a", filename_encryption=False, wrapped_backend=raw_store2)
        c2 = CryptBackend(password="pass-b", filename_encryption=False, wrapped_backend=raw_store2)
        c1.write_bytes("plainname.txt", b"secret")
        with self.assertRaises(BackendError):
            c2.read_bytes("plainname.txt")

    def test_cli_crypt_sync_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            cfg = str(p / "pyclone.conf")
            plain_src = p / "src"
            vault_dir = p / "vault"
            restored = p / "restored"
            plain_src.mkdir()
            (plain_src / "key.txt").write_text("private-key-material", encoding="utf-8")

            self.assertEqual(
                main(["--config", cfg, "config", "create", "raw", "local", f"root={vault_dir}"]),
                0,
            )
            self.assertEqual(
                main(
                    [
                        "--config",
                        cfg,
                        "config",
                        "create",
                        "secret",
                        "crypt",
                        "remote=raw:enc",
                        "password=my-pass",
                    ]
                ),
                0,
            )
            self.assertEqual(main(["--config", cfg, "sync", str(plain_src), "secret:"]), 0)
            self.assertEqual(main(["--config", cfg, "sync", "secret:", str(restored)]), 0)
            self.assertEqual((restored / "key.txt").read_text(encoding="utf-8"), "private-key-material")


if __name__ == "__main__":
    unittest.main()
