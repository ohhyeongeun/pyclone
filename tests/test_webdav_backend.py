"""Integration tests for WebDAVBackend using a local HTTP Mock WebDAV server."""

from __future__ import annotations

import base64
import datetime
import hashlib
import http.server
import threading
import unittest
import urllib.parse
from email.utils import formatdate

from pyclone.backends.base import ObjectNotFoundError
from pyclone.backends.memory import MemoryBackend
from pyclone.backends.webdav import WebDAVBackend
from pyclone.operations import TransferOptions, sync


class _MockDAVState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.dirs: set[str] = {""}
        self.files: dict[str, tuple[bytes, str, float]] = {}  # rel_path -> (data, etag, mtime)
        self.auth_seen: list[str] = []


def _make_dav_handler(state: _MockDAVState):
    class MockDAVHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args) -> None:
            return None

        def _rel(self) -> str:
            path = urllib.parse.unquote(urllib.parse.urlparse(self.path).path)
            if path.startswith("/dav"):
                path = path[4:]
            return path.strip("/")

        def _record_auth(self) -> None:
            with state.lock:
                state.auth_seen.append(self.headers.get("Authorization", ""))

        def do_PROPFIND(self) -> None:
            self._record_auth()
            rel = self._rel()
            depth = self.headers.get("Depth", "1")
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)

            with state.lock:
                is_file = rel in state.files
                is_dir = rel in state.dirs
                if not is_file and not is_dir:
                    self.send_response(404)
                    self.end_headers()
                    return

                responses: list[str] = []

                def _add_dir(d: str) -> None:
                    href = f"/dav/{d}/" if d else "/dav/"
                    responses.append(
                        f"<d:response><d:href>{href}</d:href>"
                        "<d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype>"
                        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                    )

                def _add_file(f: str) -> None:
                    data, etag, mtime = state.files[f]
                    href = f"/dav/{f}"
                    responses.append(
                        f"<d:response><d:href>{href}</d:href>"
                        "<d:propstat><d:prop><d:resourcetype/>"
                        f"<d:getcontentlength>{len(data)}</d:getcontentlength>"
                        f"<d:getlastmodified>{formatdate(mtime, usegmt=True)}</d:getlastmodified>"
                        f'<d:getetag>"{etag}"</d:getetag>'
                        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
                    )

                if is_file:
                    _add_file(rel)
                else:
                    _add_dir(rel)
                    if depth != "0":
                        prefix = f"{rel}/" if rel else ""
                        for d in sorted(state.dirs):
                            if d and d.startswith(prefix):
                                rest = d[len(prefix):]
                                if "/" not in rest:
                                    _add_dir(d)
                        for f in sorted(state.files):
                            if f.startswith(prefix):
                                rest = f[len(prefix):]
                                if "/" not in rest:
                                    _add_file(f)

            body = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<d:multistatus xmlns:d="DAV:">' + "".join(responses) + "</d:multistatus>"
            ).encode("utf-8")
            self.send_response(207)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_MKCOL(self) -> None:
            self._record_auth()
            rel = self._rel()
            with state.lock:
                if rel in state.dirs:
                    self.send_response(405)
                    self.end_headers()
                    return
                state.dirs.add(rel)
            self.send_response(201)
            self.end_headers()

        def do_PUT(self) -> None:
            self._record_auth()
            rel = self._rel()
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length else b""
            etag = hashlib.md5(data).hexdigest()
            mtime = datetime.datetime.now(datetime.timezone.utc).timestamp()
            with state.lock:
                state.files[rel] = (data, etag, mtime)
            self.send_response(201)
            self.send_header("ETag", f'"{etag}"')
            self.end_headers()

        def do_GET(self) -> None:
            self._record_auth()
            rel = self._rel()
            with state.lock:
                entry = state.files.get(rel)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            data, etag, _ = entry
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", f'"{etag}"')
            self.end_headers()
            self.wfile.write(data)

        def do_DELETE(self) -> None:
            self._record_auth()
            rel = self._rel()
            with state.lock:
                if rel in state.files:
                    del state.files[rel]
                elif rel in state.dirs:
                    state.dirs.remove(rel)
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
            self.send_response(204)
            self.end_headers()

    return MockDAVHandler


class TestWebDAVBackend(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockDAVState()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_dav_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.dav = WebDAVBackend(
            url=f"http://127.0.0.1:{self.port}/dav",
            username="alice",
            password="secret",
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_crud_auth_and_sync(self) -> None:
        info = self.dav.write_bytes("notes/todo.txt", b"buy milk")
        self.assertEqual(info.size, 8)
        self.assertEqual(self.dav.read_bytes("notes/todo.txt"), b"buy milk")

        expected_auth = "Basic " + base64.b64encode(b"alice:secret").decode("ascii")
        self.assertIn(expected_auth, self.state.auth_seen)

        st = self.dav.stat("notes/todo.txt")
        self.assertEqual(st.size, 8)

        # Recursive listing
        all_files = list(self.dav.list_objects("", recursive=True))
        self.assertEqual([o.path for o in all_files], ["notes/todo.txt"])

        # Non-recursive listing shows top-level dir
        top = list(self.dav.list_objects("", recursive=False))
        self.assertEqual(len(top), 1)
        self.assertTrue(top[0].is_dir)
        self.assertEqual(top[0].path, "notes")

        # Sync WebDAV -> MemoryBackend
        mem = MemoryBackend()
        stats = sync(self.dav, "", mem, "", TransferOptions(checksum=True))
        self.assertEqual(stats.copied, 1)
        self.assertEqual(mem.read_bytes("notes/todo.txt"), b"buy milk")

        self.dav.delete("notes/todo.txt")
        with self.assertRaises(ObjectNotFoundError):
            self.dav.stat("notes/todo.txt")


if __name__ == "__main__":
    unittest.main()
