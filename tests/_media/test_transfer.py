"""Integration: ``WaMediaTransferClient`` against local HTTP servers.

Mirrors the local-``http`` cases of ``src/media/__tests__/media.test.ts``
(agent separation, proxy-agent routing, stream uploads) plus an encrypted
upload/download round-trip. Marked integration: they open loopback sockets.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from zapy._media import WaMediaCrypto, WaMediaTransferClient
from zapy._media.types import WaMediaTransferClientOptions

pytestmark = pytest.mark.integration


class _Store:
    bodies: dict[str, bytes] = {}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - handler convention
        fail_paths: set[str] = getattr(self.server, "fail_paths", set())
        if (self.path or "") in fail_paths:
            self._send(500, b"boom")
            return
        if self.path == "/dl":
            self._send(200, b"download-ok")
            return
        body = _Store.bodies.get(self.path or "")
        if body is not None:
            self._send(200, body)
            return
        self._send(404, b"missing")

    def do_POST(self) -> None:  # noqa: N802 - handler convention
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        _Store.bodies[self.path or ""] = body
        if self.path == "/ul-stream":
            self._send(202, b"upload-stream-ok")
        else:
            self._send(201, b"upload-ok")

    def log_message(self, *args: Any) -> None:
        pass


@pytest.fixture()
def _server() -> Any:
    _Store.bodies = {}
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    fail_paths: set[str] = set()
    setattr(server, "fail_paths", fail_paths)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    thread.join(timeout=5)
    server.server_close()


async def test_download_and_upload_streams_round_trip(_server: str) -> None:
    transfer = WaMediaTransferClient(
        WaMediaTransferClientOptions(
            default_download_agent=object(), default_upload_agent=object()
        )
    )

    async def _body_stream() -> Any:
        yield b"hello-"
        yield b"dispatcher"

    download = await transfer.download_stream(url=f"{_server}/dl")
    upload = await transfer.upload_stream(
        url=f"{_server}/ul", method="POST", body=b"\x01\x02\x03"
    )
    stream_upload = await transfer.upload_stream(
        url=f"{_server}/ul-stream",
        method="POST",
        content_type="text/plain",
        body=_body_stream(),
    )

    assert download.status == 200
    assert upload.status == 201
    assert stream_upload.status == 202
    assert await transfer.read_response_bytes(download) == b"download-ok"
    assert await transfer.read_response_bytes(upload) == b"upload-ok"
    assert await transfer.read_response_bytes(stream_upload) == b"upload-stream-ok"
    assert _Store.bodies["/ul-stream"] == b"hello-dispatcher"


async def test_falls_back_to_next_host_on_500(_server: str) -> None:
    primary = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=primary.serve_forever, daemon=True)
    thread.start()
    try:
        setattr(primary, "fail_paths", {"/flaky"})
        transfer = WaMediaTransferClient()
        response = await transfer.download_stream(
            direct_path="/flaky",
            hosts=[
                f"http://127.0.0.1:{primary.server_port}",
                f"http://127.0.0.1:{int(_server.rsplit(':', 1)[1])}",
            ],
        )
        assert response.status == 404
        assert response.ok is False
    finally:
        primary.shutdown()
        thread.join(timeout=5)
        primary.server_close()


async def test_upload_encrypted_then_download_and_decrypt(_server: str) -> None:
    transfer = WaMediaTransferClient()
    plaintext = bytes(index % 251 for index in range(5_000))

    result = await transfer.upload_encrypted(
        "image",
        plaintext,
        url=f"{_server}/cipher",
        method="POST",
        content_type="application/octet-stream",
    )
    assert result.transfer is not None
    assert result.transfer.status == 201
    assert result.plaintext_length == len(plaintext)

    recovered = await transfer.download_and_decrypt(
        {
            "url": f"{_server}/cipher",
            "mediaType": "image",
            "mediaKey": result.media_key,
            "fileSha256": result.file_sha256,
            "fileEncSha256": result.file_enc_sha256,
        }
    )
    assert recovered == plaintext


async def test_download_and_decrypt_stream_verifies_hashes(_server: str) -> None:
    transfer = WaMediaTransferClient()
    media_key = WaMediaCrypto.generate_media_key()
    encrypted = WaMediaCrypto.encrypt_bytes("audio", media_key, b"voice-note-bytes")
    _Store.bodies["/voice"] = encrypted.ciphertext_hmac

    stream = await transfer.download_and_decrypt_stream(
        url=f"{_server}/voice",
        media_type="audio",
        media_key=media_key,
        file_sha256=encrypted.file_sha256,
        file_enc_sha256=encrypted.file_enc_sha256,
    )
    assert b"".join([chunk async for chunk in stream.plaintext]) == b"voice-note-bytes"
    metadata = await stream.metadata
    assert metadata.file_sha256 == encrypted.file_sha256


async def test_download_rejects_failed_status_and_bad_target(
    _server: str,
) -> None:
    transfer = WaMediaTransferClient()
    with pytest.raises(ValueError, match="missing transfer url/directPath"):
        await transfer.download_stream()
    with pytest.raises(ValueError, match="download failed with status 404"):
        await transfer.download_bytes(url=f"{_server}/nope")
