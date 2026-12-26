"""Pure-Python Google Drive REST API v3 storage backend.

Supports OAuth2 access tokens and automatic token refresh via refresh_token,
hierarchical folder resolution, multipart upload, streaming download, and deletion.
"""

from __future__ import annotations

import datetime
import http.client
import io
import json
import ssl
import time
import urllib.parse
import uuid
from collections.abc import Iterator
from typing import BinaryIO

from pyclone.backends import register_backend
from pyclone.backends.base import Backend, BackendError, ObjectNotFoundError
from pyclone.models import ObjectInfo

_FOLDER_MIME = "application/vnd.google-apps.folder"
_DEFAULT_API_URL = "https://www.googleapis.com"
_DEFAULT_TOKEN_URL = "https://oauth2.googleapis.com/token"


def _parse_rfc3339(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        return datetime.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _escape_query(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


class _GDriveResponseStream(io.RawIOBase):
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


@register_backend("gdrive")
class GoogleDriveBackend(Backend):
    """Google Drive REST API v3 backend using OAuth2."""

    backend_type = "gdrive"
    description = "Google Drive storage via REST API v3 (OAuth2)"

    @classmethod
    def config_schema(cls) -> dict[str, str]:
        return {
            "access_token": "OAuth2 access token (optional if refresh_token is provided)",
            "refresh_token": "OAuth2 refresh token for automatic renewal (optional)",
            "client_id": "OAuth2 client ID (required when using refresh_token)",
            "client_secret": "OAuth2 client secret (required when using refresh_token)",
            "root_folder_id": "Root Google Drive folder ID (default: 'root')",
            "api_url": "Custom API base URL (default: https://www.googleapis.com)",
            "token_url": "Custom OAuth2 token endpoint (default: https://oauth2.googleapis.com/token)",
        }

    def __init__(
        self,
        access_token: str = "",
        refresh_token: str = "",
        client_id: str = "",
        client_secret: str = "",
        root_folder_id: str = "root",
        api_url: str = _DEFAULT_API_URL,
        token_url: str = _DEFAULT_TOKEN_URL,
        timeout: str | float = 60.0,
    ) -> None:
        if not access_token and not refresh_token:
            raise ValueError("GoogleDriveBackend requires 'access_token' or 'refresh_token'")
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.client_id = client_id
        self.client_secret = client_secret
        self.root_folder_id = root_folder_id or "root"
        self.api_url = api_url.rstrip("/")
        self.token_url = token_url
        self.timeout = float(timeout)
        self._token_expiry: float = 0.0

    def _open_conn(self, base_url: str) -> tuple[http.client.HTTPConnection, str]:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.netloc, timeout=self.timeout, context=ssl.create_default_context()
            )
        else:
            conn = http.client.HTTPConnection(parsed.netloc, timeout=self.timeout)
        return conn, parsed.path.rstrip("/")

    def _refresh_access_token(self) -> None:
        if not self.refresh_token:
            raise BackendError("Cannot refresh Google Drive token: no refresh_token configured")
        form = urllib.parse.urlencode(
            {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": self.refresh_token,
                "grant_type": "refresh_token",
            }
        ).encode("utf-8")
        conn, path = self._open_conn(self.token_url)
        try:
            conn.request(
                "POST",
                path or "/token",
                body=form,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Content-Length": str(len(form)),
                },
            )
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                raise BackendError(
                    f"Google OAuth2 token refresh failed (HTTP {resp.status}): {raw.decode('utf-8', 'replace')}"
                )
            data = json.loads(raw.decode("utf-8"))
            self.access_token = data["access_token"]
            expires_in = int(data.get("expires_in", 3600))
            self._token_expiry = time.time() + max(expires_in - 60, 0)
        finally:
            conn.close()

    def _ensure_token(self) -> str:
        if not self.access_token or (self._token_expiry and time.time() >= self._token_expiry):
            self._refresh_access_token()
        return self.access_token

    def _api_request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: bytes = b"",
        headers: dict[str, str] | None = None,
        stream_response: bool = False,
        _retried: bool = False,
    ) -> tuple[int, dict[str, str], bytes | _GDriveResponseStream]:
        token = self._ensure_token()
        conn, base_path = self._open_conn(self.api_url)
        full_path = f"{base_path}{path}"
        if query:
            full_path = f"{full_path}?{urllib.parse.urlencode(query)}"

        req_headers = {"Authorization": f"Bearer {token}"}
        if headers:
            req_headers.update(headers)
        if body or method in {"POST", "PATCH", "PUT"}:
            req_headers.setdefault("Content-Length", str(len(body)))

        try:
            conn.request(method, full_path, body=body, headers=req_headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}

            # Auto-refresh on 401 if refresh_token is available
            if status == 401 and self.refresh_token and not _retried:
                resp.read()
                conn.close()
                self._refresh_access_token()
                return self._api_request(
                    method,
                    path,
                    query=query,
                    body=body,
                    headers=headers,
                    stream_response=stream_response,
                    _retried=True,
                )

            if stream_response and 200 <= status < 300:
                return status, resp_headers, _GDriveResponseStream(conn, resp)
            data = resp.read()
            conn.close()
            return status, resp_headers, data
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            raise BackendError(f"Google Drive network error ({method} {path}): {exc}") from exc

    def _list_children(self, parent_id: str) -> list[dict]:
        items: list[dict] = []
        page_token: str | None = None
        while True:
            query: dict[str, str] = {
                "q": f"'{_escape_query(parent_id)}' in parents and trashed = false",
                "fields": "nextPageToken,files(id,name,mimeType,size,modifiedTime,md5Checksum)",
                "pageSize": "1000",
            }
            if page_token:
                query["pageToken"] = page_token
            status, _, raw = self._api_request("GET", "/drive/v3/files", query=query)
            if status != 200:
                assert isinstance(raw, bytes)
                raise BackendError(
                    f"Google Drive list failed (HTTP {status}): {raw.decode('utf-8', 'replace')}"
                )
            assert isinstance(raw, bytes)
            payload = json.loads(raw.decode("utf-8"))
            items.extend(payload.get("files", []))
            page_token = payload.get("nextPageToken")
            if not page_token:
                break
        return items

    def _find_child(self, parent_id: str, name: str) -> dict | None:
        query = {
            "q": (
                f"'{_escape_query(parent_id)}' in parents and "
                f"name = '{_escape_query(name)}' and trashed = false"
            ),
            "fields": "files(id,name,mimeType,size,modifiedTime,md5Checksum)",
            "pageSize": "1",
        }
        status, _, raw = self._api_request("GET", "/drive/v3/files", query=query)
        if status != 200:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"Google Drive lookup failed (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )
        assert isinstance(raw, bytes)
        files = json.loads(raw.decode("utf-8")).get("files", [])
        return files[0] if files else None

    def _resolve_path(self, rel_path: str) -> dict | None:
        norm = self.normalize_path(rel_path)
        if not norm:
            return {"id": self.root_folder_id, "name": "", "mimeType": _FOLDER_MIME}
        parent_id = self.root_folder_id
        current: dict | None = None
        for part in norm.split("/"):
            current = self._find_child(parent_id, part)
            if current is None:
                return None
            parent_id = current["id"]
        return current

    def _ensure_folder_path(self, rel_dir: str) -> str:
        norm = self.normalize_path(rel_dir)
        if not norm:
            return self.root_folder_id
        parent_id = self.root_folder_id
        for part in norm.split("/"):
            existing = self._find_child(parent_id, part)
            if existing is not None:
                parent_id = existing["id"]
                continue
            meta = json.dumps(
                {"name": part, "mimeType": _FOLDER_MIME, "parents": [parent_id]}
            ).encode("utf-8")
            status, _, raw = self._api_request(
                "POST",
                "/drive/v3/files",
                query={"fields": "id,name,mimeType"},
                body=meta,
                headers={"Content-Type": "application/json"},
            )
            if status not in {200, 201}:
                assert isinstance(raw, bytes)
                raise BackendError(
                    f"Google Drive mkdir failed for {part!r} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
                )
            assert isinstance(raw, bytes)
            parent_id = json.loads(raw.decode("utf-8"))["id"]
        return parent_id

    @staticmethod
    def _to_object_info(rel_path: str, item: dict) -> ObjectInfo:
        is_dir = item.get("mimeType") == _FOLDER_MIME
        return ObjectInfo(
            path=rel_path,
            size=0 if is_dir else int(item.get("size", 0)),
            mtime=_parse_rfc3339(item.get("modifiedTime")),
            etag=item.get("md5Checksum", ""),
            is_dir=is_dir,
            content_type="inode/directory" if is_dir else item.get("mimeType", "application/octet-stream"),
        )

    def _walk_folder(self, folder_id: str, prefix: str, recursive: bool) -> Iterator[ObjectInfo]:
        children = self._list_children(folder_id)
        children.sort(key=lambda f: (f.get("mimeType") != _FOLDER_MIME, f.get("name", "")))
        for item in children:
            name = item["name"]
            rel = f"{prefix}/{name}" if prefix else name
            info = self._to_object_info(rel, item)
            if info.is_dir:
                if recursive:
                    yield from self._walk_folder(item["id"], rel, recursive=True)
                else:
                    yield info
            else:
                yield info

    def list_objects(self, prefix: str = "", recursive: bool = True) -> Iterator[ObjectInfo]:
        norm = self.normalize_path(prefix)
        target = self._resolve_path(norm)
        if target is None:
            return
        if target.get("mimeType") != _FOLDER_MIME:
            yield self._to_object_info(norm, target)
            return
        yield from self._walk_folder(target["id"], norm, recursive=recursive)

    def stat(self, path: str) -> ObjectInfo:
        norm = self.normalize_path(path)
        item = self._resolve_path(norm)
        if item is None:
            raise ObjectNotFoundError(f"Google Drive object not found: {norm}")
        return self._to_object_info(norm, item)

    def open_read(self, path: str) -> BinaryIO:
        norm = self.normalize_path(path)
        item = self._resolve_path(norm)
        if item is None or item.get("mimeType") == _FOLDER_MIME:
            raise ObjectNotFoundError(f"Google Drive file not found: {norm}")
        status, _, body = self._api_request(
            "GET",
            f"/drive/v3/files/{item['id']}",
            query={"alt": "media"},
            stream_response=True,
        )
        if status == 404:
            raise ObjectNotFoundError(f"Google Drive file not found: {norm}")
        if status != 200:
            msg = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
            raise BackendError(f"Google Drive download failed (HTTP {status}): {msg}")
        assert isinstance(body, _GDriveResponseStream)
        return body  # type: ignore[return-value]

    def write_stream(
        self,
        path: str,
        stream: BinaryIO,
        size: int | None = None,
        mtime: float | None = None,
        content_type: str = "application/octet-stream",
    ) -> ObjectInfo:
        norm = self.normalize_path(path)
        parts = norm.rsplit("/", 1)
        if len(parts) == 2:
            parent_dir, filename = parts
        else:
            parent_dir, filename = "", parts[0]

        parent_id = self._ensure_folder_path(parent_dir)
        existing = self._find_child(parent_id, filename)
        data = stream.read()

        boundary = f"pyclone-{uuid.uuid4().hex}"
        meta_dict: dict = {"name": filename}
        if existing is None:
            meta_dict["parents"] = [parent_id]
        if mtime is not None:
            meta_dict["modifiedTime"] = datetime.datetime.fromtimestamp(
                mtime, tz=datetime.timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")

        meta_json = json.dumps(meta_dict).encode("utf-8")
        multipart_body = (
            f"--{boundary}\r\n"
            f"Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_json + (
            f"\r\n--{boundary}\r\n"
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8") + data + f"\r\n--{boundary}--\r\n".encode("utf-8")

        if existing is not None:
            method = "PATCH"
            endpoint = f"/upload/drive/v3/files/{existing['id']}"
        else:
            method = "POST"
            endpoint = "/upload/drive/v3/files"

        status, _, raw = self._api_request(
            method,
            endpoint,
            query={
                "uploadType": "multipart",
                "fields": "id,name,mimeType,size,modifiedTime,md5Checksum",
            },
            body=multipart_body,
            headers={"Content-Type": f"multipart/related; boundary={boundary}"},
        )
        if status not in {200, 201}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"Google Drive upload failed for {norm} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )
        assert isinstance(raw, bytes)
        item = json.loads(raw.decode("utf-8"))
        return self._to_object_info(norm, item)

    def delete(self, path: str) -> None:
        norm = self.normalize_path(path)
        item = self._resolve_path(norm)
        if item is None:
            raise ObjectNotFoundError(f"Google Drive object not found: {norm}")
        status, _, raw = self._api_request("DELETE", f"/drive/v3/files/{item['id']}")
        if status not in {200, 204}:
            assert isinstance(raw, bytes)
            raise BackendError(
                f"Google Drive delete failed for {norm} (HTTP {status}): {raw.decode('utf-8', 'replace')}"
            )

    def mkdir(self, path: str) -> None:
        self._ensure_folder_path(path)
