"""Integration tests for GoogleDriveBackend using a local HTTP Mock Drive v3 server."""

from __future__ import annotations

import datetime
import hashlib
import http.server
import json
import re
import threading
import unittest
import urllib.parse

from pyclone.backends.base import ObjectNotFoundError
from pyclone.backends.gdrive import GoogleDriveBackend

_FOLDER_MIME = "application/vnd.google-apps.folder"


class _MockDriveState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seq = 0
        # id -> dict(id, name, mimeType, parents, data, modifiedTime, md5Checksum)
        self.items: dict[str, dict] = {
            "root": {"id": "root", "name": "root", "mimeType": _FOLDER_MIME, "parents": []}
        }
        self.valid_token = "fresh-token-2"
        self.refresh_count = 0

    def next_id(self) -> str:
        self.seq += 1
        return f"id-{self.seq}"


def _make_drive_handler(state: _MockDriveState):
    class MockDriveHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args) -> None:
            return None

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {state.valid_token}":
                self.send_response(401)
                self.end_headers()
                return False
            return True

        def _send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _item_meta(self, item: dict) -> dict:
            out = {
                "id": item["id"],
                "name": item["name"],
                "mimeType": item["mimeType"],
                "modifiedTime": item.get("modifiedTime", "2026-01-01T00:00:00Z"),
            }
            if item["mimeType"] != _FOLDER_MIME:
                data = item.get("data", b"")
                out["size"] = str(len(data))
                out["md5Checksum"] = hashlib.md5(data).hexdigest()
            return out

        def _parse_multipart(self, content_type: str, body: bytes) -> tuple[dict, bytes]:
            m = re.search(r"boundary=([^\s;]+)", content_type)
            assert m is not None
            boundary = ("--" + m.group(1)).encode("utf-8")
            parts = body.split(boundary)
            # parts[1] is JSON metadata, parts[2] is file content
            meta_raw = parts[1].split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n")
            data_raw = parts[2].split(b"\r\n\r\n", 1)[1]
            if data_raw.endswith(b"\r\n"):
                data_raw = data_raw[:-2]
            return json.loads(meta_raw.decode("utf-8")), data_raw

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""

            if parsed.path == "/token":
                with state.lock:
                    state.refresh_count += 1
                self._send_json(200, {"access_token": state.valid_token, "expires_in": 3600})
                return

            if not self._check_auth():
                return

            if parsed.path == "/drive/v3/files":
                meta = json.loads(body.decode("utf-8"))
                with state.lock:
                    fid = state.next_id()
                    item = {
                        "id": fid,
                        "name": meta["name"],
                        "mimeType": meta["mimeType"],
                        "parents": meta.get("parents", ["root"]),
                        "modifiedTime": datetime.datetime.now(datetime.timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ"
                        ),
                    }
                    state.items[fid] = item
                self._send_json(200, self._item_meta(item))
                return

            if parsed.path == "/upload/drive/v3/files":
                meta, data = self._parse_multipart(self.headers.get("Content-Type", ""), body)
                with state.lock:
                    fid = state.next_id()
                    item = {
                        "id": fid,
                        "name": meta["name"],
                        "mimeType": "application/octet-stream",
                        "parents": meta.get("parents", ["root"]),
                        "data": data,
                        "modifiedTime": meta.get("modifiedTime", "2026-01-01T00:00:00Z"),
                    }
                    state.items[fid] = item
                self._send_json(200, self._item_meta(item))
                return

            self.send_response(404)
            self.end_headers()

        def do_PATCH(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            fid = parsed.path.rsplit("/", 1)[-1]
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            meta, data = self._parse_multipart(self.headers.get("Content-Type", ""), body)
            with state.lock:
                item = state.items[fid]
                item["data"] = data
                if "modifiedTime" in meta:
                    item["modifiedTime"] = meta["modifiedTime"]
            self._send_json(200, self._item_meta(item))

        def do_GET(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/drive/v3/files":
                q = qs.get("q", [""])[0]
                parent_m = re.search(r"'([^']+)' in parents", q)
                name_m = re.search(r"name = '([^']+)'", q)
                parent_id = parent_m.group(1) if parent_m else "root"
                name_filter = name_m.group(1) if name_m else None

                with state.lock:
                    matches = []
                    for item in state.items.values():
                        if item["id"] == "root":
                            continue
                        if parent_id not in item.get("parents", []):
                            continue
                        if name_filter is not None and item["name"] != name_filter:
                            continue
                        matches.append(self._item_meta(item))
                self._send_json(200, {"files": matches})
                return

            if parsed.path.startswith("/drive/v3/files/") and qs.get("alt") == ["media"]:
                fid = parsed.path.rsplit("/", 1)[-1]
                with state.lock:
                    item = state.items.get(fid)
                if item is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = item.get("data", b"")
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self.send_response(404)
            self.end_headers()

        def do_DELETE(self) -> None:
            if not self._check_auth():
                return
            fid = urllib.parse.urlparse(self.path).path.rsplit("/", 1)[-1]
            with state.lock:
                if fid not in state.items:
                    self.send_response(404)
                    self.end_headers()
                    return
                del state.items[fid]
            self.send_response(204)
            self.end_headers()

    return MockDriveHandler


class TestGoogleDriveBackend(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockDriveState()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_drive_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.drive = GoogleDriveBackend(
            access_token="expired-token",
            refresh_token="refresh-xyz",
            client_id="cid",
            client_secret="csec",
            api_url=f"http://127.0.0.1:{self.port}",
            token_url=f"http://127.0.0.1:{self.port}/token",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_auto_refresh_and_crud(self) -> None:
        # Initial request triggers 401 -> automatic OAuth2 token refresh -> succeeds
        info = self.drive.write_bytes("reports/2026/q1.txt", b"revenue up")
        self.assertEqual(self.state.refresh_count, 1)
        self.assertEqual(info.size, 10)
        self.assertEqual(self.drive.read_bytes("reports/2026/q1.txt"), b"revenue up")

        # Update existing file in place (PATCH)
        self.drive.write_bytes("reports/2026/q1.txt", b"revenue way up!")
        self.assertEqual(self.drive.read_bytes("reports/2026/q1.txt"), b"revenue way up!")

        # List recursively
        listed = list(self.drive.list_objects("", recursive=True))
        self.assertEqual([o.path for o in listed], ["reports/2026/q1.txt"])

        # Delete and verify ObjectNotFoundError
        self.drive.delete("reports/2026/q1.txt")
        with self.assertRaises(ObjectNotFoundError):
            self.drive.stat("reports/2026/q1.txt")


if __name__ == "__main__":
    unittest.main()
