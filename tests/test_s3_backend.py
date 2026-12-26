"""Tests for S3Backend including AWS SigV4 verification and live HTTP mock S3 server."""

from __future__ import annotations

import datetime
import hashlib
import http.server
import tempfile
import threading
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from email.utils import formatdate

from pyclone.backends.base import ObjectNotFoundError
from pyclone.backends.local import LocalBackend
from pyclone.backends.s3 import S3Backend, sign_v4_headers
from pyclone.operations import TransferOptions, check, sync


class _MockS3State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.objects: dict[str, tuple[bytes, str, float]] = {}  # key -> (data, etag, mtime)
        self.uploads: dict[str, dict[int, bytes]] = {}  # upload_id -> {part_num: bytes}
        self.last_auth_headers: list[str] = []
        self._upload_seq = 0

    def next_upload_id(self) -> str:
        with self.lock:
            self._upload_seq += 1
            return f"upload-{self._upload_seq}"


def _make_handler(state: _MockS3State):
    class MockS3Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args) -> None:
            return None  # Silence test server logs

        def _parse_bucket_and_key(self) -> tuple[str, str, dict[str, list[str]]]:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            parts = parsed.path.lstrip("/").split("/", 1)
            bucket = urllib.parse.unquote(parts[0]) if parts else ""
            key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
            return bucket, key, qs

        def _record_auth(self) -> None:
            auth = self.headers.get("Authorization", "")
            with state.lock:
                state.last_auth_headers.append(auth)

        def do_GET(self) -> None:
            self._record_auth()
            _, key, qs = self._parse_bucket_and_key()
            if "list-type" in qs:
                prefix = qs.get("prefix", [""])[0]
                delimiter = qs.get("delimiter", [""])[0]
                token = qs.get("continuation-token", [""])[0]
                max_keys = int(qs.get("max-keys", ["1000"])[0])
                # Force small page size when prefix == "paged/" to test pagination
                page_size = 2 if prefix == "paged/" else max_keys

                with state.lock:
                    matching = sorted(k for k in state.objects if k.startswith(prefix))

                start_idx = int(token) if token else 0
                common_prefixes: list[str] = []
                contents: list[str] = []
                if delimiter:
                    seen: set[str] = set()
                    for k in matching:
                        rest = k[len(prefix):]
                        if delimiter in rest:
                            cp = prefix + rest.split(delimiter, 1)[0] + delimiter
                            if cp not in seen:
                                seen.add(cp)
                                common_prefixes.append(cp)
                        else:
                            contents.append(k)
                    page_contents = contents[start_idx : start_idx + page_size]
                    is_truncated = (start_idx + page_size) < len(contents)
                else:
                    page_contents = matching[start_idx : start_idx + page_size]
                    is_truncated = (start_idx + page_size) < len(matching)

                next_token = str(start_idx + page_size) if is_truncated else ""
                xml_items = []
                for k in page_contents:
                    data, etag, mtime = state.objects[k]
                    iso = datetime.datetime.fromtimestamp(
                        mtime, tz=datetime.timezone.utc
                    ).strftime("%Y-%m-%dT%H:%M:%SZ")
                    xml_items.append(
                        f"<Contents><Key>{k}</Key><LastModified>{iso}</LastModified>"
                        f"<ETag>\"{etag}\"</ETag><Size>{len(data)}</Size></Contents>"
                    )
                for cp in common_prefixes:
                    xml_items.append(f"<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>")
                trunc_xml = (
                    f"<IsTruncated>true</IsTruncated><NextContinuationToken>{next_token}</NextContinuationToken>"
                    if is_truncated
                    else "<IsTruncated>false</IsTruncated>"
                )
                body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                    f"{trunc_xml}{''.join(xml_items)}</ListBucketResult>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            with state.lock:
                entry = state.objects.get(key)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            data, etag, mtime = entry
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", f'"{etag}"')
            self.send_header("Last-Modified", formatdate(mtime, usegmt=True))
            self.end_headers()
            self.wfile.write(data)

        def do_HEAD(self) -> None:
            self._record_auth()
            _, key, _ = self._parse_bucket_and_key()
            with state.lock:
                entry = state.objects.get(key)
            if entry is None:
                self.send_response(404)
                self.end_headers()
                return
            data, etag, mtime = entry
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("ETag", f'"{etag}"')
            self.send_header("Last-Modified", formatdate(mtime, usegmt=True))
            self.end_headers()

        def do_PUT(self) -> None:
            self._record_auth()
            _, key, qs = self._parse_bucket_and_key()
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length) if length else b""
            etag = hashlib.md5(data).hexdigest()

            if "uploadId" in qs and "partNumber" in qs:
                uid = qs["uploadId"][0]
                part_num = int(qs["partNumber"][0])
                with state.lock:
                    state.uploads[uid][part_num] = data
                self.send_response(200)
                self.send_header("ETag", f'"{etag}"')
                self.end_headers()
                return

            with state.lock:
                state.objects[key] = (data, etag, datetime.datetime.now(datetime.timezone.utc).timestamp())
            self.send_response(200)
            self.send_header("ETag", f'"{etag}"')
            self.end_headers()

        def do_POST(self) -> None:
            self._record_auth()
            _, key, qs = self._parse_bucket_and_key()
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""

            if "uploads" in qs:
                uid = state.next_upload_id()
                with state.lock:
                    state.uploads[uid] = {}
                resp = f"<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            if "uploadId" in qs:
                uid = qs["uploadId"][0]
                root = ET.fromstring(body)
                part_nums = [int(el.findtext("PartNumber") or "0") for el in root.findall("Part")]
                with state.lock:
                    parts_map = state.uploads.pop(uid)
                    combined = b"".join(parts_map[n] for n in part_nums)
                    etag = hashlib.md5(combined).hexdigest()
                    state.objects[key] = (combined, etag, datetime.datetime.now(datetime.timezone.utc).timestamp())
                resp = f'<CompleteMultipartUploadResult><ETag>"{etag}"</ETag></CompleteMultipartUploadResult>'.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            self.send_response(400)
            self.end_headers()

        def do_DELETE(self) -> None:
            self._record_auth()
            _, key, qs = self._parse_bucket_and_key()
            if "uploadId" in qs:
                with state.lock:
                    state.uploads.pop(qs["uploadId"][0], None)
                self.send_response(204)
                self.end_headers()
                return
            with state.lock:
                state.objects.pop(key, None)
            self.send_response(204)
            self.end_headers()

    return MockS3Handler


class TestSigV4(unittest.TestCase):
    def test_aws_official_get_object_vector(self) -> None:
        """Verify against official AWS S3 SigV4 GET Object test vector."""
        now = datetime.datetime(2013, 5, 24, 0, 0, 0, tzinfo=datetime.timezone.utc)
        headers = sign_v4_headers(
            method="GET",
            host="examplebucket.s3.amazonaws.com",
            canonical_uri="/test.txt",
            query_params=None,
            headers={"Range": "bytes=0-9"},
            payload_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            access_key="AKIAIOSFODNN7EXAMPLE",
            secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
            now=now,
        )
        expected = (
            "AWS4-HMAC-SHA256 "
            "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
            "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        )
        self.assertEqual(headers["Authorization"], expected)


class TestS3BackendIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockS3State()
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.s3 = S3Backend(
            bucket="test-bucket",
            access_key_id="TESTKEY",
            secret_access_key="TESTSECRET",
            region="us-east-1",
            endpoint=f"http://127.0.0.1:{self.port}",
            force_path_style=True,
            multipart_chunk_size=1024,  # Small chunk size to exercise multipart upload
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_crud_and_sigv4_headers(self) -> None:
        info = self.s3.write_bytes("docs/readme.txt", b"hello s3")
        self.assertEqual(info.size, 8)
        self.assertEqual(self.s3.read_bytes("docs/readme.txt"), b"hello s3")

        st = self.s3.stat("docs/readme.txt")
        self.assertEqual(st.size, 8)
        self.assertEqual(st.etag, info.etag)

        # Verify SigV4 Authorization header was sent
        self.assertTrue(
            any(h.startswith("AWS4-HMAC-SHA256 Credential=TESTKEY/") for h in self.state.last_auth_headers)
        )

        self.s3.delete("docs/readme.txt")
        with self.assertRaises(ObjectNotFoundError):
            self.s3.stat("docs/readme.txt")

    def test_multipart_upload(self) -> None:
        payload = b"A" * 1024 + b"B" * 1024 + b"C" * 512  # 2.5 KiB -> 3 parts
        info = self.s3.write_bytes("big/blob.bin", payload)
        self.assertEqual(info.size, len(payload))
        self.assertEqual(self.s3.read_bytes("big/blob.bin"), payload)

    def test_list_pagination_and_non_recursive(self) -> None:
        for i in range(5):
            self.s3.write_bytes(f"paged/file{i}.txt", f"data-{i}".encode())
        self.s3.write_bytes("paged/sub/nested.txt", b"nested")

        all_items = list(self.s3.list_objects("paged/", recursive=True))
        self.assertEqual(len(all_items), 6)

        top_items = list(self.s3.list_objects("paged", recursive=False))
        dirs = [o.path for o in top_items if o.is_dir]
        files = [o.path for o in top_items if not o.is_dir]
        self.assertEqual(dirs, ["paged/sub"])
        self.assertEqual(len(files), 5)

    def test_sync_local_to_s3_and_back(self) -> None:
        with tempfile.TemporaryDirectory() as src_dir, tempfile.TemporaryDirectory() as dst_dir:
            src_local = LocalBackend(src_dir)
            src_local.write_bytes("a.txt", b"alpha")
            src_local.write_bytes("sub/b.txt", b"beta-content")

            # Sync local -> S3
            up_stats = sync(src_local, "", self.s3, "backup", TransferOptions(checksum=True))
            self.assertEqual(up_stats.copied, 2)
            self.assertEqual(up_stats.errors, 0)

            # Re-sync should skip both unchanged files via checksum
            up_stats2 = sync(src_local, "", self.s3, "backup", TransferOptions(checksum=True))
            self.assertEqual(up_stats2.copied, 0)
            self.assertEqual(up_stats2.skipped, 2)

            # Sync S3 -> second local directory
            dst_local = LocalBackend(dst_dir)
            down_stats = sync(self.s3, "backup", dst_local, "", TransferOptions(checksum=True))
            self.assertEqual(down_stats.copied, 2)
            self.assertEqual(dst_local.read_bytes("a.txt"), b"alpha")
            self.assertEqual(dst_local.read_bytes("sub/b.txt"), b"beta-content")

            # Verify check passes
            res = check(src_local, "", dst_local, "", TransferOptions(checksum=True))
            self.assertTrue(res.ok)
            self.assertEqual(len(res.matched), 2)


if __name__ == "__main__":
    unittest.main()
