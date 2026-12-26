"""Pure-Python WebDAV storage backend (Nextcloud, ownCloud, Synology, etc.)."""

from __future__ import annotations

import base64
import datetime
import email.utils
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

_PROPFIND_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<d:propfind xmlns:d="DAV:">'
    b"<d:prop>"
    b"<d:resourcetype/>"
    b"<d:getcontentlength/>"
    b"<d:getlastmodified/>"
    b"<d:getetag/>"
    b"<d:getcontenttype/>"
    b"</d:prop>"
    b"</d:propfind>"
)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_http_date(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return email.utils.parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        try:
            return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0


class _WebDAVResponseStream(io.RawIOBase):
    """Streaming reader wrapping an HTTP response + connection."""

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


@register_backend("webdav")
class WebDAVBackend(Backend):
    """WebDAV storage backend supporting Nextcloud, ownCloud, and standard DAV servers."""

    backend_type = "webdav"
    description = "WebDAV storage (Nextcloud, ownCloud, Synology NAS, generic DAV)"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        return {
            "url": "Base WebDAV URL (e.g. https://cloud.example.com/remote.php/dav/files/user)",
            "username": "Username for HTTP Basic auth (optional)",
            "password": "Password or app password for HTTP Basic auth (optional)",
            "bearer_token": "Bearer token for OAuth/token auth (optional)",
            "verify_ssl": "Verify TLS certificates (true/false, default: true)",
        }

    def __init__(
        self,
        url: str,
        username: str = "",
        password: str = "",
        bearer_token: str = "",
        verify_ssl: str | bool = True,
        timeout: str | float = 60.0,
    ) -> None:
        if not url:
            raise ValueError("WebDAVBackend requires a non-empty 'url'")
        parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
        self.scheme = parsed.scheme or "https"
        self.host = parsed.netloc
        self.base_path = parsed.path.rstrip("/")
        self.username = username
        self.password = password
        self.bearer_token = bearer_token
        self.timeout = float(timeout)
        if isinstance(verify_ssl, str):
            self.verify_ssl = verify_ssl.lower() not in {"0", "false", "no", "off"}
        else:
            self.verify_ssl = bool(verify_ssl)

    def _auth_headers(self) -> dict[str, str]:
        if self.bearer_token:
            return {"Authorization": f"Bearer {self.bearer_token}"}
        if self.username:
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            return {"Authorization": f"Basic {token}"}
        return {}

    def _full_url_path(self, rel_path: str, trailing_slash: bool = False) -> str:
        norm = self.normalize_path(rel_path)
        encoded = urllib.parse.quote(norm, safe="/-_.~") if norm else ""
        if self.base_path and encoded:
            full = f"{self.base_path}/{encoded}"
        elif self.base_path:
            full = self.base_path
        elif encoded:
            full = f"/{encoded}"
        else:
            full = "/"
        if trailing_slash and not full.endswith("/"):
            full += "/"
        return full

    def _rel_from_href(self, href: str) -> str:
        parsed = urllib.parse.urlparse(href)
        path = urllib.parse.unquote(parsed.path).rstrip("/")
        base = urllib.parse.unquote(self.base_path).rstrip("/")
        if base and path.startswith(base):
            rel = path[len(base):].lstrip("/")
        else:
            rel = path.lstrip("/")
        return self.normalize_path(rel)

    def _open_conn(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            ctx = ssl.create_default_context() if self.verify_ssl else ssl._create_unverified_context()
            return http.client.HTTPSConnection(self.host, timeout=self.timeout, context=ctx)
        return http.client.HTTPConnection(self.host, timeout=self.timeout)

    def _request(
        self,
        method: str,
        url_path: str,
        *,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        stream_response: bool = False,
    ) -> tuple[int, dict[str, str], bytes | _WebDAVResponseStream]:
        req_headers = self._auth_headers()
        if headers:
            req_headers.update(headers)
        if body or method in {"PUT", "PROPFIND"}:
            req_headers.setdefault("Content-Length", str(len(body)))

        conn = self._open_conn()
        try:
            conn.request(method, url_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if stream_response and 200 <= status < 300:
                return status, resp_headers, _WebDAVResponseStream(conn, resp)
            data = resp.read()
            conn.close()
            return status, resp_headers, data
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise BackendError(f"WebDAV error ({method} {url_path}): {exc}") from exc

    def _propfind(self, rel_path: str, depth: str = "1") -> list[ObjectInfo]:
        url_path = self._full_url_path(rel_path)
        status, _, raw = self._request(
            "PROPFIND",
            url_path,
            body=_PROPFIND_BODY,
            headers={"Depth": depth, "Content-Type": "application/xml; charset=utf-8"},
        )
        if status == 404:
            return []
        if status not in {200, 207}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"WebDAV PROPFIND failed for {rel_path!r} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )
        assert isinstance(raw, bytes)
        root = ET.fromstring(raw)
        entries: list[ObjectInfo] = []
        for resp_el in root:
            if _strip_ns(resp_el.tag) != "response":
                continue
            href = ""
            is_dir = False
            size = 0
            mtime = 0.0
            etag = ""
            content_type = "application/octet-stream"
            for child in resp_el:
                tag = _strip_ns(child.tag)
                if tag == "href" and child.text:
                    href = child.text
                elif tag == "propstat":
                    for ps_child in child:
                        if _strip_ns(ps_child.tag) != "prop":
                            continue
                        for prop in ps_child:
                            ptag = _strip_ns(prop.tag)
                            if ptag == "resourcetype":
                                for rt in prop:
                                    if _strip_ns(rt.tag) == "collection":
                                        is_dir = True
                            elif ptag == "getcontentlength" and prop.text:
                                size = int(prop.text)
                            elif ptag == "getlastmodified" and prop.text:
                                mtime = _parse_http_date(prop.text)
                            elif ptag == "getetag" and prop.text:
                                etag = prop.text.strip().strip('"').removeprefix("W/").strip('"')
                            elif ptag == "getcontenttype" and prop.text:
                                content_type = prop.text
            rel = self._rel_from_href(href)
            entries.append(
                ObjectInfo(
                    path=rel,
                    size=0 if is_dir else size,
                    mtime=mtime,
                    etag=etag,
                    is_dir=is_dir,
                    content_type="inode/directory" if is_dir else content_type,
                )
            )
        return entries

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        norm = self.normalize_path(prefix)
        entries = self._propfind(norm, depth="1")
        if not entries:
            return

        # If target itself is a single file
        if len(entries) == 1 and not entries[0].is_dir and entries[0].path == norm:
            yield entries[0]
            return

        children = [e for e in entries if e.path != norm]
        children.sort(key=lambda o: (not o.is_dir, o.path))

        for entry in children:
            if entry.is_dir:
                if recursive:
                    yield from self.list_objects(entry.path, recursive=True)
                else:
                    yield entry
            else:
                yield entry

    def stat(self, path: str) -> ObjectInfo:
        norm = self.normalize_path(path)
        entries = self._propfind(norm, depth="0")
        if not entries:
            raise ObjectNotFoundError(f"WebDAV object not found: {norm}")
        return entries[0]

    def open_read(self, path: str) -> BinaryIO:
        url_path = self._full_url_path(path)
        status, _, body = self._request("GET", url_path, stream_response=True)
        if status == 404:
            raise ObjectNotFoundError(f"WebDAV object not found: {path}")
        if status != 200:
            msg = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
            raise BackendError(f"WebDAV GET failed for {path} (HTTP {status}): {msg}")
        assert isinstance(body, _WebDAVResponseStream)
        return body  # type: ignore[return-value]

    def _ensure_parent_dirs(self, rel_path: str) -> None:
        parts = self.normalize_path(rel_path).split("/")[:-1]
        cur = ""
        for part in parts:
            cur = f"{cur}/{part}" if cur else part
            self.mkdir(cur)

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        norm = self.normalize_path(path)
        self._ensure_parent_dirs(norm)
        data = stream.read()
        url_path = self._full_url_path(norm)
        status, headers, raw = self._request(
            "PUT",
            url_path,
            body=data,
            headers={"Content-Type": content_type},
        )
        if status not in {200, 201, 204}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"WebDAV PUT failed for {norm} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )
        etag = headers.get("etag", "").strip().strip('"').removeprefix("W/").strip('"')
        return ObjectInfo(
            path=norm,
            size=len(data),
            mtime=mtime if mtime is not None else time.time(),
            etag=etag,
            is_dir=False,
            content_type=content_type,
        )

    def delete(self, path: str) -> None:
        url_path = self._full_url_path(path)
        status, _, raw = self._request("DELETE", url_path)
        if status == 404:
            raise ObjectNotFoundError(f"WebDAV object not found: {path}")
        if status not in {200, 204}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"WebDAV DELETE failed for {path} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )

    def mkdir(self, path: str) -> None:
        norm = self.normalize_path(path)
        if not norm:
            return
        url_path = self._full_url_path(norm, trailing_slash=True)
        status, _, raw = self._request("MKCOL", url_path)
        # 201 Created, 405 Method Not Allowed (already exists), 301/409 handled cleanly
        if status in {200, 201, 204, 405}:
            return
        assert isinstance(raw, bytes)
        raise BackendError(
            f"WebDAV MKCOL failed for {norm} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
        )
