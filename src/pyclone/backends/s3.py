"""Pure-Python S3-compatible storage backend with AWS Signature Version 4.

Supports AWS S3, MinIO, Cloudflare R2, Backblaze B2, DigitalOcean Spaces,
and any S3-compatible object store with zero third-party dependencies.
"""

from __future__ import annotations

import datetime
import email.utils
import hashlib
import hmac
import http.client
import io
import ssl
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from typing import BinaryIO

from pyclone.backends import register_backend
from pyclone.backends.base import Backend, BackendError, ObjectNotFoundError
from pyclone.models import ObjectInfo

_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
_DEFAULT_MULTIPART_CHUNK = 8 * 1024 * 1024  # 8 MiB (S3 minimum part size is 5 MiB)
_MAX_RETRIES = 3


def _uri_encode(text: str, encode_slash: bool = True) -> str:
    """RFC 3986 percent-encoding required by AWS SigV4."""
    safe = "-_.~" if encode_slash else "-_.~/"
    return urllib.parse.quote(text, safe=safe)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def sign_v4_headers(
    *,
    method: str,
    host: str,
    canonical_uri: str,
    query_params: dict[str, str] | None,
    headers: dict[str, str],
    payload_hash: str,
    access_key: str,
    secret_key: str,
    region: str,
    service: str = "s3",
    session_token: str = "",
    now: datetime.datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for an HTTP request."""
    dt = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = dt.strftime("%Y%m%d")

    signed_map: dict[str, str] = {k.lower(): " ".join(v.strip().split()) for k, v in headers.items()}
    signed_map["host"] = host
    signed_map["x-amz-date"] = amz_date
    signed_map["x-amz-content-sha256"] = payload_hash
    if session_token:
        signed_map["x-amz-security-token"] = session_token

    sorted_header_keys = sorted(signed_map.keys())
    canonical_headers = "".join(f"{k}:{signed_map[k]}\n" for k in sorted_header_keys)
    signed_headers = ";".join(sorted_header_keys)

    if query_params:
        encoded_items = sorted(
            (_uri_encode(k, True), _uri_encode(v, True)) for k, v in query_params.items()
        )
        canonical_query = "&".join(f"{k}={v}" for k, v in encoded_items)
    else:
        canonical_query = ""

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    key = _signing_key(secret_key, date_stamp, region, service)
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers = dict(headers)
    out_headers["Host"] = host
    out_headers["x-amz-date"] = amz_date
    out_headers["x-amz-content-sha256"] = payload_hash
    if session_token:
        out_headers["x-amz-security-token"] = session_token
    out_headers["Authorization"] = authorization
    return out_headers


def _strip_ns(tag: str) -> str:
    """Strip XML namespace prefix `{...}` from a tag name."""
    return tag.rsplit("}", 1)[-1]


def _parse_iso_timestamp(value: str) -> float:
    """Parse an S3 ISO-8601 LastModified string into POSIX timestamp."""
    if not value:
        return 0.0
    cleaned = value.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(cleaned).timestamp()
    except ValueError:
        return 0.0


def _parse_http_date(value: str | None) -> float:
    """Parse an HTTP RFC 2822 Last-Modified header into POSIX timestamp."""
    if not value:
        return 0.0
    try:
        return email.utils.parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        return 0.0


class _HTTPResponseStream(io.RawIOBase):
    """File-like binary stream wrapping an http.client.HTTPResponse + connection."""

    def __init__(self, conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> None:
        self._conn = conn
        self._resp = resp

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._resp.read()
        return self._resp.read(size)

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self._resp.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def close(self) -> None:
        try:
            self._resp.close()
        finally:
            self._conn.close()
            super().close()


@register_backend("s3")
class S3Backend(Backend):
    """S3-compatible object storage backend (AWS S3, MinIO, Cloudflare R2, etc.)."""

    backend_type = "s3"
    description = "S3-compatible object storage (AWS S3, MinIO, Cloudflare R2, B2)"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        return {
            "bucket": "S3 bucket name (required)",
            "access_key_id": "Access Key ID (required for private buckets)",
            "secret_access_key": "Secret Access Key (required for private buckets)",
            "region": "AWS/S3 region (default: us-east-1; use 'auto' for Cloudflare R2)",
            "endpoint": "Custom S3 endpoint URL (e.g. http://localhost:9000 for MinIO)",
            "prefix": "Optional key prefix inside the bucket",
            "force_path_style": "Use path-style URLs /<bucket>/<key> (true/false)",
            "session_token": "Optional temporary STS session token",
            "multipart_chunk_size": "Multipart upload chunk size in bytes (default: 8388608)",
            "verify_ssl": "Verify TLS certificates (true/false, default: true)",
        }

    def __init__(
        self,
        bucket: str,
        access_key_id: str = "",
        secret_access_key: str = "",
        region: str = "us-east-1",
        endpoint: str = "",
        prefix: str = "",
        force_path_style: str | bool = "",
        session_token: str = "",
        multipart_chunk_size: str | int = _DEFAULT_MULTIPART_CHUNK,
        verify_ssl: str | bool = True,
        timeout: str | float = 60.0,
    ) -> None:
        if not bucket:
            raise ValueError("S3Backend requires a non-empty 'bucket'")
        self.bucket = bucket
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.region = region or "us-east-1"
        self.base_prefix = self.normalize_path(prefix)
        self.session_token = session_token
        self.multipart_chunk_size = int(multipart_chunk_size)
        self.timeout = float(timeout)

        if isinstance(verify_ssl, str):
            self.verify_ssl = verify_ssl.lower() not in {"0", "false", "no", "off"}
        else:
            self.verify_ssl = bool(verify_ssl)

        if endpoint:
            parsed = urllib.parse.urlparse(endpoint if "://" in endpoint else f"https://{endpoint}")
            self.scheme = parsed.scheme or "https"
            self.endpoint_host = parsed.netloc
            # Custom endpoints (MinIO, R2, local mocks) default to path-style unless overridden
            default_path_style = True
        else:
            self.scheme = "https"
            self.endpoint_host = f"s3.{self.region}.amazonaws.com"
            default_path_style = False

        if force_path_style == "":
            self.force_path_style = default_path_style
        elif isinstance(force_path_style, str):
            self.force_path_style = force_path_style.lower() in {"1", "true", "yes", "on"}
        else:
            self.force_path_style = bool(force_path_style)

    def _full_key(self, rel_path: str) -> str:
        norm = self.normalize_path(rel_path)
        if self.base_prefix and norm:
            return f"{self.base_prefix}/{norm}"
        return self.base_prefix or norm

    def _strip_base_prefix(self, key: str) -> str:
        if self.base_prefix:
            pref = f"{self.base_prefix}/"
            if key.startswith(pref):
                return key[len(pref):]
        return key

    def _build_target(self, key: str) -> tuple[str, str]:
        """Return `(host_header, canonical_uri)` for the given object key."""
        encoded_key = _uri_encode(key, encode_slash=False) if key else ""
        if self.force_path_style:
            host = self.endpoint_host
            uri = f"/{_uri_encode(self.bucket, True)}/{encoded_key}" if encoded_key else f"/{_uri_encode(self.bucket, True)}"
        else:
            host = f"{self.bucket}.{self.endpoint_host}"
            uri = f"/{encoded_key}"
        return host, uri

    def _open_connection(self, host: str) -> http.client.HTTPConnection:
        if self.scheme == "https":
            ctx = ssl.create_default_context() if self.verify_ssl else ssl._create_unverified_context()
            return http.client.HTTPSConnection(host, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(host, timeout=self.timeout)

    def _request(
        self,
        method: str,
        key: str = "",
        *,
        query: dict[str, str] | None = None,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        stream_response: bool = False,
    ) -> tuple[int, dict[str, str], bytes | _HTTPResponseStream]:
        host, canonical_uri = self._build_target(key)
        payload_hash = hashlib.sha256(body).hexdigest() if body else _EMPTY_SHA256

        req_headers = dict(headers or {})
        if body or method in {"PUT", "POST"}:
            req_headers["Content-Length"] = str(len(body))

        if self.access_key_id and self.secret_access_key:
            req_headers = sign_v4_headers(
                method=method,
                host=host,
                canonical_uri=canonical_uri,
                query_params=query,
                headers=req_headers,
                payload_hash=payload_hash,
                access_key=self.access_key_id,
                secret_key=self.secret_access_key,
                region=self.region,
                session_token=self.session_token,
            )
        else:
            req_headers["Host"] = host

        if query:
            qs = "&".join(
                f"{_uri_encode(k, True)}={_uri_encode(v, True)}"
                for k, v in sorted(query.items())
            )
            request_path = f"{canonical_uri}?{qs}"
        else:
            request_path = canonical_uri

        last_err: Exception | None = None
        for attempt in range(_MAX_RETRIES):
            conn = self._open_connection(host)
            try:
                conn.request(method, request_path, body=body, headers=req_headers)
                resp = conn.getresponse()
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}

                if status in {429, 500, 502, 503, 504} and attempt < _MAX_RETRIES - 1:
                    resp.read()
                    conn.close()
                    time.sleep(0.25 * (2**attempt))
                    continue

                if stream_response and 200 <= status < 300:
                    return status, resp_headers, _HTTPResponseStream(conn, resp)

                data = resp.read()
                conn.close()
                return status, resp_headers, data
            except (OSError, http.client.HTTPException) as exc:
                conn.close()
                last_err = exc
                if attempt < _MAX_RETRIES - 1:
                    time.sleep(0.25 * (2**attempt))
                    continue
                raise BackendError(f"S3 network error ({method} {request_path}): {exc}") from exc

        raise BackendError(f"S3 request failed after retries: {last_err}")

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        full_prefix = self._full_key(prefix)
        if full_prefix and not full_prefix.endswith("/"):
            # Check if exact key match is possible; S3 prefix listing matches both exact & dir
            list_prefix = full_prefix
        else:
            list_prefix = full_prefix

        continuation_token: str | None = None
        seen_dirs: set[str] = set()
        while True:
            query: dict[str, str] = {"list-type": "2", "max-keys": "1000"}
            if list_prefix:
                query["prefix"] = list_prefix
            if not recursive:
                if list_prefix and not list_prefix.endswith("/"):
                    query["prefix"] = list_prefix + "/"
                query["delimiter"] = "/"
            if continuation_token:
                query["continuation-token"] = continuation_token

            status, _, raw = self._request("GET", "", query=query)
            if status != 200:
                assert isinstance(raw, bytes)
                raise BackendError(f"S3 ListObjectsV2 failed (HTTP {status}): {raw.decode('utf-8', 'replace')}")

            assert isinstance(raw, bytes)
            root = ET.fromstring(raw)

            # CommonPrefixes (subdirectories when recursive=False)
            for child in root:
                tag = _strip_ns(child.tag)
                if tag == "CommonPrefixes":
                    for sub in child:
                        if _strip_ns(sub.tag) == "Prefix" and sub.text:
                            rel = self._strip_base_prefix(sub.text.rstrip("/"))
                            if rel not in seen_dirs:
                                seen_dirs.add(rel)
                                yield ObjectInfo(path=rel, size=0, mtime=0.0, is_dir=True)
                elif tag == "Contents":
                    key = ""
                    size = 0
                    mtime = 0.0
                    etag = ""
                    for sub in child:
                        sub_tag = _strip_ns(sub.tag)
                        text = sub.text or ""
                        if sub_tag == "Key":
                            key = text
                        elif sub_tag == "Size":
                            size = int(text)
                        elif sub_tag == "LastModified":
                            mtime = _parse_iso_timestamp(text)
                        elif sub_tag == "ETag":
                            etag = text.strip('"')
                    if key.endswith("/") and size == 0:
                        continue
                    rel = self._strip_base_prefix(key)
                    yield ObjectInfo(path=rel, size=size, mtime=mtime, etag=etag, is_dir=False)

            is_truncated = False
            next_token: str | None = None
            for child in root:
                tag = _strip_ns(child.tag)
                if tag == "IsTruncated":
                    is_truncated = (child.text or "").lower() == "true"
                elif tag == "NextContinuationToken":
                    next_token = child.text

            if is_truncated and next_token:
                continuation_token = next_token
            else:
                break

    def stat(self, path: str) -> ObjectInfo:
        key = self._full_key(path)
        status, headers, _ = self._request("HEAD", key)
        if status == 404:
            raise ObjectNotFoundError(f"S3 object not found: {self.bucket}/{key}")
        if status != 200:
            raise BackendError(f"S3 HeadObject failed for {key} (HTTP {status})")
        return ObjectInfo(
            path=self.normalize_path(path),
            size=int(headers.get("content-length", "0")),
            mtime=_parse_http_date(headers.get("last-modified")),
            etag=headers.get("etag", "").strip('"'),
            is_dir=False,
            content_type=headers.get("content-type", "application/octet-stream"),
        )

    def open_read(self, path: str) -> BinaryIO:
        key = self._full_key(path)
        status, _, body = self._request("GET", key, stream_response=True)
        if status == 404:
            raise ObjectNotFoundError(f"S3 object not found: {self.bucket}/{key}")
        if status != 200:
            msg = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
            raise BackendError(f"S3 GetObject failed for {key} (HTTP {status}): {msg}")
        assert isinstance(body, _HTTPResponseStream)
        return body  # type: ignore[return-value]

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        key = self._full_key(path)
        first_chunk = stream.read(self.multipart_chunk_size + 1)

        # Single-part PUT if the entire payload fits in one chunk
        if len(first_chunk) <= self.multipart_chunk_size:
            status, headers, raw = self._request(
                "PUT",
                key,
                body=first_chunk,
                headers={"Content-Type": content_type},
            )
            if status not in {200, 201}:
                assert isinstance(raw, bytes)
                raise BackendError(
                    f"S3 PutObject failed for {key} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
                )
            etag = headers.get("etag", "").strip('"') or hashlib.md5(first_chunk).hexdigest()
            return ObjectInfo(
                path=self.normalize_path(path),
                size=len(first_chunk),
                mtime=mtime if mtime is not None else time.time(),
                etag=etag,
                is_dir=False,
                content_type=content_type,
            )

        # Multipart upload for large streams
        return self._multipart_upload(key, path, first_chunk, stream, mtime, content_type)

    def _multipart_upload(
        self,
        key: str,
        rel_path: str,
        initial_data: bytes,
        stream: BinaryIO,
        mtime: float | None,
        content_type: str,
    ) -> ObjectInfo:
        status, _, raw = self._request(
            "POST",
            key,
            query={"uploads": ""},
            headers={"Content-Type": content_type},
        )
        if status != 200:
            assert isinstance(raw, bytes)
            raise BackendError(f"S3 CreateMultipartUpload failed (HTTP {status}): {raw.decode('utf-8', 'replace')}")
        assert isinstance(raw, bytes)
        root = ET.fromstring(raw)
        upload_id = ""
        for child in root:
            if _strip_ns(child.tag) == "UploadId" and child.text:
                upload_id = child.text
                break
        if not upload_id:
            raise BackendError("S3 CreateMultipartUpload response missing UploadId")

        parts: list[tuple[int, str]] = []
        total_bytes = 0
        part_number = 1
        buffer = initial_data

        try:
            while buffer:
                chunk = buffer[: self.multipart_chunk_size]
                buffer = buffer[self.multipart_chunk_size :]
                while len(chunk) < self.multipart_chunk_size:
                    more = stream.read(self.multipart_chunk_size - len(chunk))
                    if not more:
                        break
                    chunk += more

                p_status, p_headers, p_raw = self._request(
                    "PUT",
                    key,
                    query={"partNumber": str(part_number), "uploadId": upload_id},
                    body=chunk,
                )
                if p_status != 200:
                    assert isinstance(p_raw, bytes)
                    raise BackendError(
                        f"S3 UploadPart {part_number} failed (HTTP {p_status}): {p_raw.decode('utf-8', 'replace')}"
                    )
                etag = p_headers.get("etag", "").strip('"')
                parts.append((part_number, etag))
                total_bytes += len(chunk)
                part_number += 1

                if not buffer:
                    buffer = stream.read(self.multipart_chunk_size)

            # Complete multipart upload
            xml_parts = "".join(
                f"<Part><PartNumber>{num}</PartNumber><ETag>\"{etag}\"</ETag></Part>"
                for num, etag in parts
            )
            complete_body = f"<CompleteMultipartUpload>{xml_parts}</CompleteMultipartUpload>".encode("utf-8")
            c_status, _, c_raw = self._request(
                "POST",
                key,
                query={"uploadId": upload_id},
                body=complete_body,
                headers={"Content-Type": "application/xml"},
            )
            if c_status != 200:
                assert isinstance(c_raw, bytes)
                raise BackendError(
                    f"S3 CompleteMultipartUpload failed (HTTP {c_status}): {c_raw.decode('utf-8', 'replace')}"
                )
            assert isinstance(c_raw, bytes)
            final_etag = ""
            try:
                c_root = ET.fromstring(c_raw)
                for child in c_root:
                    if _strip_ns(child.tag) == "ETag" and child.text:
                        final_etag = child.text.strip('"')
                        break
            except ET.ParseError:
                pass

            return ObjectInfo(
                path=self.normalize_path(rel_path),
                size=total_bytes,
                mtime=mtime if mtime is not None else time.time(),
                etag=final_etag,
                is_dir=False,
                content_type=content_type,
            )
        except Exception:
            # Best-effort abort so incomplete parts don't leak storage costs
            try:
                self._request("DELETE", key, query={"uploadId": upload_id})
            except Exception:
                pass
            raise

    def delete(self, path: str) -> None:
        key = self._full_key(path)
        status, _, raw = self._request("DELETE", key)
        if status not in {200, 204}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"S3 DeleteObject failed for {key} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )

    def mkdir(self, path: str) -> None:
        # S3 has flat key namespaces; directories are virtual prefixes.
        return None
