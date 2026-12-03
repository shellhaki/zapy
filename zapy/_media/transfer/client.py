"""Streaming media uploader/downloader (mirrors ``transfer/``).

Handles host failover, encryption (:class:`WaMediaCrypto`), and MAC
verification. Bodies are delivered whole (bounded by ``max_bytes``) rather
than as live sockets: callers in this codebase always consume the full
payload, and the stdlib ``http.client`` transport below runs in a worker
thread. Upload bodies may be ``bytes`` or binary streams; the latter are
sent chunked without buffering the whole payload.
"""

from __future__ import annotations

import asyncio
import http.client
import ssl
import urllib.parse
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, BinaryIO

from zapy._infra.log import Logger
from zapy._media.constants import DEFAULT_MEDIA_HOSTS
from zapy._media.crypto.crypto import WaMediaCrypto
from zapy._media.types import (
    WaMediaReadableDecryptionResult,
    WaMediaReadableDecryptionResultMetadata,
    WaMediaTransferClientOptions,
)
from zapy._util.primitives import to_error

# Verbatim ``WA_DEFAULTS.MEDIA_TIMEOUT_MS`` (the full defaults table lands
# with the protocol layer).
_DEFAULT_TIMEOUT_MS: int = 30_000

_EMPTY_BYTES: bytes = b""


def _normalize_headers(
    headers: Mapping[str, str] | None,
) -> dict[str, str]:
    if not headers:
        return {}
    return {str(key).lower(): headers[key] for key in headers}


def _read_body_capped(
    response: http.client.HTTPResponse, max_bytes: int | None
) -> bytes:
    if max_bytes is not None and (
        not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0
    ):
        raise ValueError(f"invalid max bytes limit: {max_bytes}")
    chunks: list[bytes] = []
    total = 0
    while True:
        piece = response.read(65_536)
        if not piece:
            break
        chunks.append(piece)
        total += len(piece)
        if max_bytes is not None and total > max_bytes:
            raise ValueError(f"stream exceeded max bytes limit ({max_bytes})")
    return b"".join(chunks)


@dataclass(frozen=True, slots=True)
class StreamTransferResponse:
    """One completed transfer leg: URL, status, headers, whole body."""

    url: str = ""
    status: int = 0
    ok: bool = False
    headers: dict[str, str] | None = None
    body: bytes | None = None


@dataclass(frozen=True, slots=True)
class EncryptedUploadResult:
    """Upload receipt plus the key/hashes for the message stanza."""

    transfer: StreamTransferResponse | None = None
    media_key: bytes = b""
    file_sha256: bytes = b""
    file_enc_sha256: bytes = b""
    plaintext_length: int = 0


async def _as_chunk_stream(
    source: AsyncIterator[bytes] | BinaryIO,
) -> AsyncIterator[bytes]:
    """Yield chunks from an async iterator (callers filter streams first)."""
    if isinstance(source, AsyncIterator):
        async for piece in source:
            yield bytes(piece)
        return
    raise ValueError("media transfer received unsupported source type")


async def _aiter_to_bytes(source: AsyncIterator[bytes] | BinaryIO) -> bytes:
    if callable(getattr(source, "read", None)):
        read = getattr(source, "read")

        def _read_all() -> bytes:
            parts: list[bytes] = []
            while True:
                piece = read(65_536)
                if not piece:
                    break
                parts.append(bytes(piece))
            return b"".join(parts)

        return await asyncio.to_thread(_read_all)
    parts = [bytes(piece) async for piece in _as_chunk_stream(source)]
    return b"".join(parts)


class WaMediaTransferClient:
    """Media uploader/downloader with host failover and crypto (mirrors TS)."""

    def __init__(self, options: WaMediaTransferClientOptions | None = None) -> None:
        opts = options or WaMediaTransferClientOptions()
        self._logger = opts.logger
        self._default_hosts = (
            tuple(opts.default_hosts) if opts.default_hosts else DEFAULT_MEDIA_HOSTS
        )
        self._default_timeout_ms = (
            opts.default_timeout_ms
            if opts.default_timeout_ms is not None
            else _DEFAULT_TIMEOUT_MS
        )
        self._default_max_read_bytes = opts.default_max_read_bytes
        self._default_headers = _normalize_headers(opts.default_headers)
        self._skip_mac_verification = opts.skip_mac_verification is True

    def _log_debug(self, message: str, context: dict[str, Any]) -> None:
        logger: Logger | None = self._logger
        if logger is not None:
            logger.debug(message, context)

    def _log_info(self, message: str, context: dict[str, Any]) -> None:
        logger: Logger | None = self._logger
        if logger is not None:
            logger.info(message, context)

    def _log_warn(self, message: str, context: dict[str, Any]) -> None:
        logger: Logger | None = self._logger
        if logger is not None:
            logger.warn(message, context)

    def _resolve_urls(
        self,
        url: str | None,
        direct_path: str | None,
        hosts: list[str] | tuple[str, ...] | None,
    ) -> list[str]:
        resolved: list[str] = []
        if url and url not in resolved:
            resolved.append(url)
        if direct_path:
            if direct_path.startswith("https://") or direct_path.startswith("http://"):
                if direct_path not in resolved:
                    resolved.append(direct_path)
            else:
                normalized = (
                    direct_path if direct_path.startswith("/") else f"/{direct_path}"
                )
                for host in hosts or self._default_hosts:
                    # Hosts may carry an explicit scheme (tests use loopback
                    # http); bare CDN hostnames default to https.
                    if "://" in host:
                        candidate = f"{host.rstrip('/')}{normalized}"
                    else:
                        candidate = f"https://{host}{normalized}"
                    if candidate not in resolved:
                        resolved.append(candidate)
        if len(resolved) == 0:
            raise ValueError("missing transfer url/directPath")
        return resolved

    def _resolve_request(
        self,
        url: str | None,
        direct_path: str | None,
        hosts: list[str] | tuple[str, ...] | None,
        headers: Mapping[str, str] | None,
        timeout_ms: int | None,
        extra_headers: Mapping[str, str | None] | None = None,
    ) -> tuple[list[str], dict[str, str], int]:
        merged = dict(self._default_headers)
        merged.update(_normalize_headers(headers))
        if extra_headers:
            for key in extra_headers:
                value = extra_headers[key]
                if value is not None:
                    merged[str(key).lower()] = value
        return (
            self._resolve_urls(url, direct_path, hosts),
            merged,
            timeout_ms if timeout_ms is not None else self._default_timeout_ms,
        )

    @staticmethod
    def _check_signal(signal: Any) -> None:
        if signal is None:
            return
        aborted = getattr(signal, "aborted", None)
        if aborted is True:
            raise ValueError("transfer aborted")
        if callable(aborted) and aborted():
            raise ValueError("transfer aborted")
        is_set = getattr(signal, "is_set", None)
        if callable(is_set) and is_set():
            raise ValueError("transfer aborted")

    def _request_once(
        self,
        url: str,
        method: str,
        headers: dict[str, str],
        body: bytes | BinaryIO | None,
        content_length: int | None,
        timeout_ms: int,
    ) -> StreamTransferResponse:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.hostname or "",
                parsed.port or 443,
                timeout=timeout_ms / 1_000,
                context=ssl.create_default_context(),
            )
        elif parsed.scheme == "http":
            connection = http.client.HTTPConnection(
                parsed.hostname or "",
                parsed.port or 80,
                timeout=timeout_ms / 1_000,
            )
        else:
            raise ValueError(f"unsupported transfer url scheme: {parsed.scheme}")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        try:
            send_headers = dict(headers)
            if content_length is not None:
                send_headers["content-length"] = str(content_length)
            if isinstance(body, (bytes, bytearray)):
                connection.request(method, path, body=bytes(body), headers=send_headers)
            elif body is None:
                connection.request(method, path, headers=send_headers)
            else:
                connection.putrequest(
                    method, path, skip_host=False, skip_accept_encoding=True
                )
                for key, value in send_headers.items():
                    connection.putheader(key, value)
                connection.endheaders()
                while True:
                    piece = body.read(65_536)
                    if not piece:
                        break
                    connection.send(bytes(piece))
            response = connection.getresponse()
            status = response.status
            response_headers: dict[str, str] = {}
            for key, value in response.getheaders():
                name = str(key).lower()
                response_headers[name] = (
                    f"{response_headers[name]}, {value}"
                    if name in response_headers
                    else str(value)
                )
            body_bytes = _read_body_capped(response, self._default_max_read_bytes)
            return StreamTransferResponse(
                url=url,
                status=status,
                ok=200 <= status < 300,
                headers=response_headers,
                body=body_bytes,
            )
        finally:
            connection.close()

    async def _fetch_with_fallback(
        self,
        urls: list[str],
        method: str,
        headers: dict[str, str],
        body: bytes | BinaryIO | None,
        content_length: int | None,
        timeout_ms: int,
        signal: Any,
    ) -> StreamTransferResponse:
        self._check_signal(signal)
        last_error: BaseException | None = None
        for index, url in enumerate(urls):
            try:
                response = await asyncio.to_thread(
                    self._request_once,
                    url,
                    method,
                    headers,
                    body,
                    content_length,
                    timeout_ms,
                )
            except BaseException as error:  # noqa: BLE001 - failover tries the next host
                last_error = error
                if index == len(urls) - 1:
                    raise
                self._log_warn(
                    "transfer host failed, trying next host",
                    {"url": url, "message": str(to_error(error))},
                )
                continue
            if response.status < 500 or index == len(urls) - 1:
                return response
            self._log_warn(
                "transfer fallback to next host",
                {"url": url, "status": response.status},
            )
        if last_error is not None:
            raise last_error
        raise ValueError("transfer failed")

    async def download_stream(
        self,
        url: str | None = None,
        direct_path: str | None = None,
        hosts: list[str] | tuple[str, ...] | None = None,
        headers: Mapping[str, str] | None = None,
        agent: Any | None = None,
        timeout_ms: int | None = None,
        signal: Any | None = None,
        max_bytes: int | None = None,
    ) -> StreamTransferResponse:
        """Fetch an encrypted payload from the first responsive media host."""
        del agent
        urls, merged, resolved_timeout = self._resolve_request(
            url, direct_path, hosts, headers, timeout_ms
        )
        self._log_debug(
            "media download stream start",
            {"urls": len(urls), "timeoutMs": resolved_timeout},
        )
        result = await self._fetch_with_fallback(
            urls, "GET", merged, None, None, resolved_timeout, signal
        )
        if (
            max_bytes is not None
            and result.body is not None
            and len(result.body) > max_bytes
        ):
            raise ValueError(f"stream exceeded max bytes limit ({max_bytes})")
        self._log_debug(
            "media download stream response",
            {"url": result.url, "status": result.status},
        )
        return result

    async def download_bytes(
        self,
        url: str | None = None,
        direct_path: str | None = None,
        hosts: list[str] | tuple[str, ...] | None = None,
        headers: Mapping[str, str] | None = None,
        agent: Any | None = None,
        timeout_ms: int | None = None,
        signal: Any | None = None,
        max_bytes: int | None = None,
    ) -> bytes:
        """Download the encrypted body and return it as bytes."""
        response = await self.download_stream(
            url=url,
            direct_path=direct_path,
            hosts=hosts,
            headers=headers,
            agent=agent,
            timeout_ms=timeout_ms,
            signal=signal,
            max_bytes=max_bytes or self._default_max_read_bytes,
        )
        await self._assert_successful_response(response)
        if response.body is None:
            return _EMPTY_BYTES
        return bytes(response.body)

    async def upload_stream(
        self,
        url: str | None = None,
        direct_path: str | None = None,
        hosts: list[str] | tuple[str, ...] | None = None,
        headers: Mapping[str, str] | None = None,
        agent: Any | None = None,
        timeout_ms: int | None = None,
        signal: Any | None = None,
        method: str = "POST",
        body: bytes | bytearray | BinaryIO | AsyncIterator[bytes] | None = None,
        content_length: int | None = None,
        content_type: str | None = None,
    ) -> StreamTransferResponse:
        """Upload a raw (already-encrypted or plaintext) body to a media URL."""
        del agent
        upload_body: bytes | BinaryIO | None
        if isinstance(body, AsyncIterator) or (
            body is not None
            and not isinstance(body, (bytes, bytearray))
            and not callable(getattr(body, "read", None))
        ):
            upload_body = await _aiter_to_bytes(body)
        elif isinstance(body, (bytes, bytearray)):
            upload_body = bytes(body)
        else:
            upload_body = body
        urls, merged, resolved_timeout = self._resolve_request(
            url,
            direct_path,
            hosts,
            headers,
            timeout_ms,
            {
                "content-type": content_type,
                "content-length": (
                    str(content_length) if content_length is not None else None
                ),
            },
        )
        upload_urls = list(urls)
        if not isinstance(upload_body, (bytes, bytearray)) and len(upload_urls) > 1:
            self._log_warn(
                "upload stream fallback disabled for non-replayable body",
                {"attemptedHosts": len(upload_urls)},
            )
            upload_urls = upload_urls[:1]
        self._log_debug(
            "media upload stream start",
            {"urls": len(upload_urls), "timeoutMs": resolved_timeout, "method": method},
        )
        result = await self._fetch_with_fallback(
            upload_urls,
            method,
            merged,
            upload_body,
            content_length
            if content_length is not None
            else (len(upload_body) if isinstance(upload_body, bytes) else None),
            resolved_timeout,
            signal,
        )
        self._log_debug(
            "media upload stream response",
            {"url": result.url, "status": result.status},
        )
        return result

    async def upload_encrypted(
        self,
        media_type: str,
        plaintext: bytes | bytearray | BinaryIO | AsyncIterator[bytes],
        url: str | None = None,
        direct_path: str | None = None,
        hosts: list[str] | tuple[str, ...] | None = None,
        headers: Mapping[str, str] | None = None,
        agent: Any | None = None,
        timeout_ms: int | None = None,
        signal: Any | None = None,
        method: str = "POST",
        media_key: bytes | bytearray | None = None,
        content_length: int | None = None,
        content_type: str | None = None,
    ) -> EncryptedUploadResult:
        """Encrypt the plaintext body and upload it; returns key/hashes/receipt."""
        self._log_info("media encrypted upload start", {"mediaType": media_type})
        key = (
            bytes(media_key)
            if media_key is not None
            else WaMediaCrypto.generate_media_key()
        )
        if isinstance(plaintext, (bytes, bytearray)):
            raw = bytes(plaintext)
            encrypted = WaMediaCrypto.encrypt_bytes(media_type, key, raw)
            ciphertext = encrypted.ciphertext_hmac
            file_sha256 = encrypted.file_sha256
            file_enc_sha256 = encrypted.file_enc_sha256
            plaintext_length = len(raw)
        else:
            prepared = await WaMediaCrypto.encrypt_readable(
                media_type,
                key,
                plaintext,
                expected_file_size=content_length,
            )
            ciphertext = b"".join([piece async for piece in prepared.encrypted])
            metadata = await prepared.metadata
            file_sha256 = metadata.file_sha256
            file_enc_sha256 = metadata.file_enc_sha256
            plaintext_length = metadata.plaintext_length
        transfer = await self.upload_stream(
            url=url,
            direct_path=direct_path,
            hosts=hosts,
            headers=headers,
            agent=agent,
            timeout_ms=timeout_ms,
            signal=signal,
            method=method,
            body=ciphertext,
            content_length=len(ciphertext),
            content_type=content_type,
        )
        self._log_info("media encrypted upload completed", {"status": transfer.status})
        return EncryptedUploadResult(
            transfer=transfer,
            media_key=key,
            file_sha256=file_sha256,
            file_enc_sha256=file_enc_sha256,
            plaintext_length=plaintext_length,
        )

    async def download_and_decrypt(
        self,
        request: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> bytes:
        """Download an encrypted payload, decrypt it, and verify MAC + hashes."""
        fields: dict[str, Any] = dict(request) if request is not None else {}
        fields.update(kwargs)
        media_type = fields.get("mediaType") or fields.get("media_type") or ""
        raw_key = fields.get("mediaKey") or fields.get("media_key") or b""
        raw_sha = fields.get("fileSha256") or fields.get("file_sha256")
        raw_enc_sha = fields.get("fileEncSha256") or fields.get("file_enc_sha256")
        self._log_info("media encrypted download start", {"mediaType": media_type})
        decrypted = await self.download_and_decrypt_stream(
            url=fields.get("url"),
            direct_path=fields.get("directPath") or fields.get("direct_path"),
            hosts=fields.get("hosts"),
            headers=fields.get("headers"),
            agent=fields.get("agent"),
            timeout_ms=fields.get("timeoutMs") or fields.get("timeout_ms"),
            signal=fields.get("signal"),
            max_bytes=fields.get("maxBytes") or fields.get("max_bytes"),
            media_type=str(media_type),
            media_key=bytes(raw_key),
            file_sha256=bytes(raw_sha) if raw_sha is not None else None,
            file_enc_sha256=bytes(raw_enc_sha) if raw_enc_sha is not None else None,
        )
        plaintext = b"".join([piece async for piece in decrypted.plaintext])
        metadata = await decrypted.metadata
        _ = metadata
        self._log_info(
            "media encrypted download completed", {"byteLength": len(plaintext)}
        )
        return plaintext

    async def download_and_decrypt_stream(
        self,
        url: str | None = None,
        direct_path: str | None = None,
        hosts: list[str] | tuple[str, ...] | None = None,
        headers: Mapping[str, str] | None = None,
        agent: Any | None = None,
        timeout_ms: int | None = None,
        signal: Any | None = None,
        max_bytes: int | None = None,
        media_type: str = "",
        media_key: bytes | bytearray = b"",
        file_sha256: bytes | bytearray | None = None,
        file_enc_sha256: bytes | bytearray | None = None,
    ) -> WaMediaReadableDecryptionResult:
        """Download, decrypt, and verify; resolves with plaintext bytes + metadata."""
        response = await self.download_stream(
            url=url,
            direct_path=direct_path,
            hosts=hosts,
            headers=headers,
            agent=agent,
            timeout_ms=timeout_ms,
            signal=signal,
            max_bytes=max_bytes,
        )
        await self._assert_successful_response(response)
        if response.body is None:
            raise ValueError(f"download response body is empty for {response.url}")
        decrypted = WaMediaCrypto.decrypt_bytes(
            media_type,
            bytes(media_key),
            bytes(response.body),
            bytes(file_sha256) if file_sha256 is not None else None,
            bytes(file_enc_sha256) if file_enc_sha256 is not None else None,
            self._skip_mac_verification,
        )
        self._log_debug(
            "media encrypted download stream ready", {"mediaType": media_type}
        )

        async def _plaintext() -> AsyncIterator[bytes]:
            yield decrypted.plaintext

        async def _metadata() -> WaMediaReadableDecryptionResultMetadata:
            return WaMediaReadableDecryptionResultMetadata(
                file_sha256=decrypted.file_sha256,
                file_enc_sha256=decrypted.file_enc_sha256,
            )

        return WaMediaReadableDecryptionResult(
            plaintext=_plaintext(), metadata=_metadata()
        )

    async def read_response_bytes(
        self, response: StreamTransferResponse, max_bytes: int | None = None
    ) -> bytes:
        """Return a response body as bytes (respects ``max_bytes``)."""
        if response.body is None:
            return _EMPTY_BYTES
        body = bytes(response.body)
        limit = max_bytes if max_bytes is not None else self._default_max_read_bytes
        if limit is not None and len(body) > limit:
            raise ValueError(f"stream exceeded max bytes limit ({limit})")
        return body

    async def _assert_successful_response(
        self, response: StreamTransferResponse
    ) -> None:
        if response.ok:
            return
        raise ValueError(
            f"download failed with status {response.status} for {response.url}"
        )


__all__ = [
    "EncryptedUploadResult",
    "StreamTransferResponse",
    "WaMediaTransferClient",
]
