"""Transparent client-side encryption wrapper backend (inspired by rclone crypt).

Wraps any underlying pyclone remote (local, s3, webdav, gdrive, memory) and
encrypts file contents (and optionally filenames) before uploading.

Cryptographic format (zero third-party dependencies, pure Python stdlib):
- Key derivation: PBKDF2-HMAC-SHA256 (200,000 iterations) -> 32-byte enc_key + 32-byte mac_key
- Cipher: SHA-256 Counter Mode (CTR) keystream with per-file 16-byte CSPRNG nonce
- Integrity: Encrypt-then-MAC using HMAC-SHA256 over (magic || version || nonce || ciphertext)
- Header layout:
    [8 bytes]  Magic: b"PYCLONE1"
    [16 bytes] Random per-file nonce
    [N bytes]  Ciphertext
    [32 bytes] HMAC-SHA256 authentication tag
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import os
import struct
from collections.abc import Iterator
from typing import BinaryIO

from pyclone.backends import open_remote, register_backend
from pyclone.backends.base import Backend, BackendError, ObjectNotFoundError
from pyclone.config import ConfigManager
from pyclone.models import ObjectInfo

_MAGIC = b"PYCLONE1"
_NONCE_LEN = 16
_TAG_LEN = 32
_OVERHEAD = len(_MAGIC) + _NONCE_LEN + _TAG_LEN
_DEFAULT_SALT = b"pyclone-crypt-v1-default-salt"
_KDF_ITERATIONS = 200_000


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive 32-byte encryption key, 32-byte MAC key, and 32-byte filename key."""
    material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        _KDF_ITERATIONS,
        dklen=96,
    )
    return material[:32], material[32:64], material[64:96]


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """XOR `data` with a SHA-256 CTR keystream."""
    out = bytearray(len(data))
    mv = memoryview(data)
    offset = 0
    counter = 0
    total = len(data)
    while offset < total:
        block = hashlib.sha256(key + nonce + struct.pack(">Q", counter)).digest()
        chunk = mv[offset : offset + 32]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ block[i]
        offset += 32
        counter += 1
    return bytes(out)


def encrypt_bytes(plaintext: bytes, enc_key: bytes, mac_key: bytes, nonce: bytes | None = None) -> bytes:
    """Encrypt and authenticate plaintext using Encrypt-then-MAC."""
    iv = nonce if nonce is not None else os.urandom(_NONCE_LEN)
    if len(iv) != _NONCE_LEN:
        raise ValueError(f"Nonce must be {_NONCE_LEN} bytes")
    ciphertext = _keystream_xor(enc_key, iv, plaintext)
    payload = _MAGIC + iv + ciphertext
    tag = hmac.new(mac_key, payload, hashlib.sha256).digest()
    return payload + tag


def decrypt_bytes(blob: bytes, enc_key: bytes, mac_key: bytes) -> bytes:
    """Verify HMAC tag and decrypt ciphertext; raises BackendError on tampering."""
    if len(blob) < _OVERHEAD or not blob.startswith(_MAGIC):
        raise BackendError("Invalid encrypted object format or corrupted header")
    payload = blob[:-_TAG_LEN]
    tag = blob[-_TAG_LEN:]
    expected_tag = hmac.new(mac_key, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise BackendError("Authentication failed: encrypted object was tampered with or wrong password")
    iv = payload[len(_MAGIC) : len(_MAGIC) + _NONCE_LEN]
    ciphertext = payload[len(_MAGIC) + _NONCE_LEN :]
    return _keystream_xor(enc_key, iv, ciphertext)


def _encrypt_segment(segment: str, name_key: bytes) -> str:
    """Deterministic per-segment filename encryption (base64url without padding)."""
    raw = segment.encode("utf-8")
    # Deterministic SIV-like nonce from HMAC(name_key, segment) so identical names map stably
    siv = hmac.new(name_key, raw, hashlib.sha256).digest()[:16]
    ct = _keystream_xor(name_key, siv, raw)
    return base64.urlsafe_b64encode(siv + ct).decode("ascii").rstrip("=")


def _decrypt_segment(encoded: str, name_key: bytes) -> str:
    padding = "=" * (-len(encoded) % 4)
    try:
        blob = base64.urlsafe_b64decode(encoded + padding)
    except Exception as exc:
        raise BackendError(f"Invalid encrypted filename segment: {encoded!r}") from exc
    if len(blob) < 16:
        raise BackendError(f"Truncated encrypted filename segment: {encoded!r}")
    siv = blob[:16]
    ct = blob[16:]
    raw = _keystream_xor(name_key, siv, ct)
    expected_siv = hmac.new(name_key, raw, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(siv, expected_siv):
        raise BackendError(f"Filename integrity check failed for segment: {encoded!r}")
    return raw.decode("utf-8")


@register_backend("crypt")
class CryptBackend(Backend):
    """Transparent client-side authenticated encryption wrapper around any remote."""

    backend_type = "crypt"
    description = "Client-side authenticated encryption wrapper (rclone crypt style)"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        return {
            "remote": "Target remote specification to wrap (e.g. my-s3:vault or ./encrypted)",
            "password": "Encryption passphrase (required)",
            "salt": "Optional salt string for key derivation",
            "filename_encryption": "Encrypt path segments (true/false, default: true)",
        }

    def __init__(
        self,
        remote: str = "",
        password: str = "",
        salt: str = "",
        filename_encryption: str | bool = True,
        *,
        wrapped_backend: Backend | None = None,
        wrapped_prefix: str = "",
        config_manager: ConfigManager | None = None,
    ) -> None:
        if not password:
            raise ValueError("CryptBackend requires a non-empty 'password'")
        if wrapped_backend is not None:
            self._inner = wrapped_backend
            self._base_prefix = self.normalize_path(wrapped_prefix)
        else:
            if not remote:
                raise ValueError("CryptBackend requires 'remote' (or wrapped_backend)")
            self._inner, self._base_prefix = open_remote(remote, config_manager=config_manager)

        salt_bytes = salt.encode("utf-8") if salt else _DEFAULT_SALT
        self._enc_key, self._mac_key, self._name_key = _derive_keys(password, salt_bytes)
        if isinstance(filename_encryption, str):
            self.filename_encryption = filename_encryption.lower() not in {"0", "false", "no", "off"}
        else:
            self.filename_encryption = bool(filename_encryption)

    def _encode_rel(self, rel_path: str) -> str:
        norm = self.normalize_path(rel_path)
        if not norm:
            return self._base_prefix
        if self.filename_encryption:
            enc = "/".join(_encrypt_segment(seg, self._name_key) for seg in norm.split("/"))
        else:
            enc = norm
        return f"{self._base_prefix}/{enc}" if self._base_prefix else enc

    def _decode_inner_path(self, inner_path: str) -> str | None:
        norm = self.normalize_path(inner_path)
        if self._base_prefix:
            pref = f"{self._base_prefix}/"
            if norm.startswith(pref):
                norm = norm[len(pref):]
            elif norm == self._base_prefix:
                return ""
            else:
                return None
        if not norm:
            return ""
        if not self.filename_encryption:
            return norm
        try:
            return "/".join(_decrypt_segment(seg, self._name_key) for seg in norm.split("/"))
        except BackendError:
            return None  # Ignore unencrypted foreign files in the same bucket/dir

    def _plaintext_size(self, encrypted_size: int) -> int:
        return max(0, encrypted_size - _OVERHEAD)

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        enc_prefix = self._encode_rel(prefix)
        for obj in self._inner.list_objects(enc_prefix, recursive=recursive):
            decoded = self._decode_inner_path(obj.path)
            if decoded is None:
                continue
            yield ObjectInfo(
                path=decoded,
                size=0 if obj.is_dir else self._plaintext_size(obj.size),
                mtime=obj.mtime,
                etag="",  # Ciphertext ETag does not match plaintext MD5
                is_dir=obj.is_dir,
                content_type=obj.content_type,
            )

    def stat(self, path: str) -> ObjectInfo:
        enc_path = self._encode_rel(path)
        obj = self._inner.stat(enc_path)
        return ObjectInfo(
            path=self.normalize_path(path),
            size=0 if obj.is_dir else self._plaintext_size(obj.size),
            mtime=obj.mtime,
            etag="",
            is_dir=obj.is_dir,
            content_type=obj.content_type,
        )

    def open_read(self, path: str) -> BinaryIO:
        enc_path = self._encode_rel(path)
        with self._inner.open_read(enc_path) as raw_stream:
            blob = raw_stream.read()
        plaintext = decrypt_bytes(blob, self._enc_key, self._mac_key)
        return io.BytesIO(plaintext)

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        plaintext = stream.read()
        encrypted = encrypt_bytes(plaintext, self._enc_key, self._mac_key)
        enc_path = self._encode_rel(path)
        res = self._inner.write_stream(
            enc_path,
            io.BytesIO(encrypted),
            size=len(encrypted),
            mtime=mtime,
            content_type="application/octet-stream",
        )
        return ObjectInfo(
            path=self.normalize_path(path),
            size=len(plaintext),
            mtime=res.mtime,
            etag=hashlib.md5(plaintext).hexdigest(),
            is_dir=False,
            content_type=content_type,
        )

    def delete(self, path: str) -> None:
        enc_path = self._encode_rel(path)
        self._inner.delete(enc_path)

    def mkdir(self, path: str) -> None:
        enc_path = self._encode_rel(path)
        self._inner.mkdir(enc_path)

    def close(self) -> None:
        self._inner.close()
