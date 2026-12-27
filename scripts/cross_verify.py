"""Cross-verification and benchmark comparing Python pyclone vs Rust pyclone-rs."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pyclone.backends.crypt import _DEFAULT_SALT, _derive_keys, decrypt_bytes, encrypt_bytes

_DEFAULT_BIN_NAME = "pyclone-rs.exe" if sys.platform == "win32" else "pyclone-rs"
RUST_BIN = Path(
    os.environ.get(
        "PYCLONE_RS_BIN",
        str(ROOT / "rust" / "target" / "release" / _DEFAULT_BIN_NAME),
    )
)


def verify_crypt_interop() -> None:
    password = "pyclone-cross-verify-password"
    payload = b"Cross-language PYCLONE1 interoperability check! " * 2048
    enc_k, mac_k, _ = _derive_keys(password, _DEFAULT_SALT)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        py_plain = tmp_path / "py_plain.bin"
        py_enc = tmp_path / "py_enc.bin"
        rs_dec = tmp_path / "rs_dec.bin"
        rs_enc = tmp_path / "rs_enc.bin"

        py_plain.write_bytes(payload)

        # 1. Python encrypt -> Rust decrypt
        py_blob = encrypt_bytes(payload, enc_k, mac_k)
        py_enc.write_bytes(py_blob)
        subprocess.check_call(
            [str(RUST_BIN), "crypt-decrypt", str(py_enc), str(rs_dec), "--password", password]
        )
        assert rs_dec.read_bytes() == payload, "Rust failed to decrypt Python PYCLONE1 blob!"

        # 2. Rust encrypt -> Python decrypt
        subprocess.check_call(
            [str(RUST_BIN), "crypt-encrypt", str(py_plain), str(rs_enc), "--password", password]
        )
        rs_blob = rs_enc.read_bytes()
        assert decrypt_bytes(rs_blob, enc_k, mac_k) == payload, "Python failed to decrypt Rust PYCLONE1 blob!"

    print("=== Python <-> Rust PYCLONE1 Cross-Verification ===")
    print("  Python encrypt -> Rust decrypt : PASS (byte-for-byte identical)")
    print("  Rust encrypt   -> Python decrypt: PASS (byte-for-byte identical)")


def benchmark_crypt(mb: int = 4) -> None:
    password = "bench-password"
    data = b"\x5a" * (mb * 1024 * 1024)
    print(f"\n=== Benchmark: PYCLONE1 {mb} MiB (PBKDF2 200k + CTR + HMAC) ===")

    t0 = time.perf_counter()
    ek, mk, _ = _derive_keys(password, _DEFAULT_SALT)
    enc = encrypt_bytes(data, ek, mk, nonce=b"\x11" * 16)
    dec = decrypt_bytes(enc, ek, mk)
    assert len(dec) == len(data)
    py_sec = time.perf_counter() - t0

    t1 = time.perf_counter()
    subprocess.check_call(
        [str(RUST_BIN), "crypt-bench", "--mb", str(mb), "--password", password],
        stdout=subprocess.DEVNULL,
    )
    rs_sec = time.perf_counter() - t1

    speedup = py_sec / rs_sec if rs_sec > 0 else float("inf")
    print(f"  Python (stdlib) : {py_sec:.3f}s")
    print(f"  Rust (release)  : {rs_sec:.3f}s")
    print(f"  Speedup         : {speedup:.1f}x")


if __name__ == "__main__":
    verify_crypt_interop()
    benchmark_crypt(mb=4)
