"""Noise session orchestrator: XX / IK-resume / XX-fallback handshakes.

``asyncio``-native: a lock serializes frame encryption (the TS write chain),
and handshake frames are awaited through a future with the configured
timeout. Post-handshake frames that arrive early are decrypted once the
socket exists.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable

from zapy._crypto.curves.x25519 import X25519
from zapy._infra.log import Logger, get_logger
from zapy._crypto.curves.types import SignalKeyPair
from zapy._protocol import defaults as _defaults
from zapy._proto import WAProto_pb2
from zapy._transport.noise import constants as _c
from zapy._transport.noise.cert import WaNoiseRootCa, verify_noise_certificate_chain
from zapy._transport.noise.client_payload import (
    build_login_payload,
    build_registration_payload,
)
from zapy._transport.noise.frame_codec import WaFrameCodec
from zapy._transport.noise.handshake import WaNoiseHandshake
from zapy._transport.noise.socket import WaNoiseSocket
from zapy._transport.noise.types import WaNoiseConfig

async def _resolve_payload(
    payload: bytes
    | bytearray
    | Callable[[], bytes | bytearray | Awaitable[bytes | bytearray]],
) -> bytes:
    if callable(payload):
        produced = payload()
        if inspect.isawaitable(produced):
            produced = await produced
        return bytes(produced)
    return bytes(payload)


async def _resolve_handshake_payload(config: WaNoiseConfig) -> bytes:
    if config.is_registered:
        if config.login_payload is not None:
            return await _resolve_payload(config.login_payload)
        if config.login_payload_config is not None:
            return build_login_payload(config.login_payload_config)
        raise ValueError("noise login payload is missing")
    if config.registration_payload is not None:
        return await _resolve_payload(config.registration_payload)
    if config.registration_payload_config is not None:
        return build_registration_payload(config.registration_payload_config)
    raise ValueError("noise registration payload is missing")


def _build_routing_info_prefix(routing_info: bytes) -> bytes:
    prefix = bytearray(2 + 2 + 1 + 2 + len(routing_info))
    prefix[0] = 0x45
    prefix[1] = 0x44
    prefix[2] = 0x00
    prefix[3] = 0x01
    prefix[4] = (len(routing_info) >> 16) & 0xFF
    prefix[5] = (len(routing_info) >> 8) & 0xFF
    prefix[6] = len(routing_info) & 0xFF
    prefix[7:] = routing_info
    return bytes(prefix)


class WaNoiseSession:
    """Runs one Noise handshake over a frame codec, then carries the channel."""

    def __init__(
        self,
        send_wire: Callable[[bytes], Awaitable[None] | None],
        logger: Logger | None = None,
        handshake_frame_timeout_ms: float | None = None,
    ) -> None:
        self._send_wire = send_wire
        if logger is not None:
            self._logger = logger
        else:
            self._logger = get_logger("zapy._transport.noise")
        self._handshake_frame_timeout_ms = (
            _defaults.CONNECT_TIMEOUT_MS
            if handshake_frame_timeout_ms is None
            else handshake_frame_timeout_ms
        )
        self._write_lock = asyncio.Lock()
        self._frame_codec: WaFrameCodec | None = None
        self._handshake_inbox: list[bytes] = []
        self._handshake_inbox_head = 0
        self._handshake_waiter: asyncio.Future[bytes] | None = None
        self._handshake_rejecter: Callable[[Exception], None] | None = None
        self._pending_decrypted_frames: list[bytes] = []
        self._closed_error: Exception | None = None
        self._noise_socket: WaNoiseSocket | None = None
        self._server_static_key: bytes | None = None
        self._trusted_root_ca: WaNoiseRootCa | None = None

    def start(self, config: WaNoiseConfig) -> Awaitable[None]:
        """Run the handshake (full XX, or IK resume with XX-fallback).

        A regular method (not ``async``) so the synchronous prefix — reset,
        codec setup — runs at call time, exactly like the TS ``async`` method
        whose body runs synchronously up to its first ``await``.
        """
        self.reset()
        self._logger.debug(
            "noise session start",
            {
                "is_registered": config.is_registered,
                "has_server_static_key": bool(config.server_static_key),
            },
        )
        protocol_header = (
            bytes(config.protocol_header)
            if config.protocol_header is not None
            else bytes(_c.WA_PROTO_HEADER)
        )
        if config.routing_info:
            intro_frame = (
                _build_routing_info_prefix(bytes(config.routing_info)) + protocol_header
            )
        else:
            intro_frame = protocol_header

        self._frame_codec = WaFrameCodec(intro_frame)
        return self._run_start(config, protocol_header)

    async def _run_start(self, config: WaNoiseConfig, protocol_header: bytes) -> None:
        ephemeral_key_pair = X25519.generate_key_pair()
        payload = await _resolve_handshake_payload(config)
        verify_certificates = config.verify_certificate_chain
        self._trusted_root_ca = config.trusted_root_ca

        if config.server_static_key is not None and len(config.server_static_key) == 32:
            self._logger.debug("noise session attempting resume handshake (IK)")
            self._noise_socket = await self._resume_handshake(
                bytes(config.server_static_key),
                config.client_static_key_pair,
                ephemeral_key_pair,
                payload,
                protocol_header,
                verify_certificates,
            )
            await self._decode_buffered_post_handshake_frames()
            self._logger.info(
                "noise session established", {"mode": "resume_or_fallback"}
            )
            return

        self._logger.debug("noise session starting full handshake (XX)")
        self._noise_socket = await self._full_handshake(
            config.client_static_key_pair,
            ephemeral_key_pair,
            payload,
            protocol_header,
            verify_certificates,
        )
        await self._decode_buffered_post_handshake_frames()
        self._logger.info("noise session established", {"mode": "full"})

    async def encrypt_frame(self, frame: bytes | bytearray) -> bytes:
        """Encrypt and frame-encode one post-handshake frame, in send order."""
        socket = self._noise_socket
        codec = self._frame_codec
        if socket is None or codec is None:
            raise ValueError("noise session is not established")
        async with self._write_lock:
            return codec.encode_frame(socket.encrypt(bytes(frame)))

    def push_wire_chunk(self, chunk: bytes | bytearray) -> list[bytes]:
        """Feed wire bytes; returns decrypted application frames plus any pending."""
        codec = self._frame_codec
        if codec is None:
            return []
        out: list[bytes] = []
        if self._pending_decrypted_frames:
            out.extend(self._pending_decrypted_frames)
            self._pending_decrypted_frames = []
        frames = codec.push_wire_chunk(bytes(chunk))
        if self._noise_socket is None:
            for frame in frames:
                waiter = self._handshake_waiter
                rejecter = self._handshake_rejecter
                if waiter is not None and rejecter is not None:
                    self._handshake_waiter = None
                    self._handshake_rejecter = None
                    if not waiter.done():
                        waiter.set_result(frame)
                    continue
                self._handshake_inbox.append(frame)
            return out
        if frames:
            out.extend(self._decrypt_frames_batch(self._noise_socket, frames))
        return out

    def on_socket_closed(self, error: Exception | None = None) -> None:
        """Fail any pending handshake wait with the socket error."""
        if error is not None:
            close_error = error
        else:
            close_error = ConnectionError("noise session socket closed")
        self._logger.debug("noise session socket closed", {"message": str(close_error)})
        self._closed_error = close_error
        rejecter = self._handshake_rejecter
        if rejecter is not None:
            self._handshake_rejecter = None
            self._handshake_waiter = None
            rejecter(close_error)

    def reset(self) -> None:
        """Drop all handshake and channel state."""
        self._logger.trace("noise session reset")
        self._frame_codec = None
        self._handshake_inbox = []
        self._handshake_inbox_head = 0
        self._handshake_waiter = None
        self._handshake_rejecter = None
        self._pending_decrypted_frames = []
        self._closed_error = None
        self._noise_socket = None
        self._server_static_key = None
        self._trusted_root_ca = None

    def get_server_static_key(self) -> bytes | None:
        """The server static key learned during the handshake, if any."""
        return self._server_static_key

    def _decrypt_frames_batch(
        self, socket: WaNoiseSocket, frames: list[bytes]
    ) -> list[bytes]:
        return [socket.decrypt(frame) for frame in frames]

    async def _full_handshake(
        self,
        client_static_key_pair: SignalKeyPair | None,
        ephemeral_key_pair: SignalKeyPair,
        payload: bytes,
        protocol_header: bytes,
        verify_certificates: bool,
    ) -> WaNoiseSocket:
        self._logger.trace("noise full handshake: send client hello")
        handshake = WaNoiseHandshake()
        handshake.start(_c.NOISE_XX_NAME, protocol_header)
        handshake.authenticate(ephemeral_key_pair.pub_key)
        client_hello = WAProto_pb2.HandshakeMessage(
            clientHello=WAProto_pb2.HandshakeMessage.ClientHello(
                ephemeral=ephemeral_key_pair.pub_key
            )
        ).SerializeToString()
        server_hello_frame = await self._send_and_receive_handshake_frame(client_hello)
        return await self._continue_full_handshake(
            handshake,
            server_hello_frame,
            client_static_key_pair,
            ephemeral_key_pair,
            payload,
            verify_certificates,
        )

    async def _resume_handshake(
        self,
        server_static_key: bytes,
        client_static_key_pair: SignalKeyPair | None,
        ephemeral_key_pair: SignalKeyPair,
        payload: bytes,
        protocol_header: bytes,
        verify_certificates: bool,
    ) -> WaNoiseSocket:
        result = await self._try_resume_handshake_with_ik(
            server_static_key,
            client_static_key_pair,
            ephemeral_key_pair,
            payload,
            protocol_header,
        )
        if result[0] is not None:
            return result[0]
        self._logger.debug("noise resume handshake fallback to XX")
        return await self._resume_handshake_with_fallback(
            client_static_key_pair,
            ephemeral_key_pair,
            payload,
            protocol_header,
            result[1],
            verify_certificates,
        )

    async def _try_resume_handshake_with_ik(
        self,
        server_static_key: bytes,
        client_static_key_pair: SignalKeyPair | None,
        ephemeral_key_pair: SignalKeyPair,
        payload: bytes,
        protocol_header: bytes,
    ) -> tuple[WaNoiseSocket | None, bytes | None]:
        self._logger.trace("noise resume handshake: send IK client hello")
        if client_static_key_pair is None:
            raise ValueError("noise resume handshake requires a client static key pair")
        handshake = WaNoiseHandshake()
        handshake.start(_c.NOISE_IK_NAME, protocol_header)
        handshake.authenticate(server_static_key)
        handshake.authenticate(ephemeral_key_pair.pub_key)

        agreement1 = X25519.scalar_mult(
            ephemeral_key_pair.priv_key, server_static_key
        )
        agreement2 = X25519.scalar_mult(
            client_static_key_pair.priv_key, server_static_key
        )
        handshake.mix_into_key(agreement1)
        encrypted_client_static = handshake.encrypt(client_static_key_pair.pub_key)
        handshake.mix_into_key(agreement2)
        encrypted_payload = handshake.encrypt(payload)

        client_hello = WAProto_pb2.HandshakeMessage(
            clientHello=WAProto_pb2.HandshakeMessage.ClientHello(
                ephemeral=ephemeral_key_pair.pub_key,
                payload=encrypted_payload,
                static=encrypted_client_static,
            )
        ).SerializeToString()
        server_hello_frame = await self._send_and_receive_handshake_frame(client_hello)
        parsed = WAProto_pb2.HandshakeMessage.FromString(server_hello_frame)
        if not parsed.HasField("serverHello"):
            raise ValueError("noise resume handshake missing serverHello")
        server_hello = parsed.serverHello
        if server_hello.static:
            return None, server_hello_frame
        if not server_hello.ephemeral:
            raise ValueError("noise resume handshake missing server ephemeral")
        if not server_hello.payload:
            raise ValueError("noise resume handshake missing certificate payload")

        server_ephemeral = bytes(server_hello.ephemeral)
        handshake.authenticate(server_ephemeral)
        dh1 = X25519.scalar_mult(ephemeral_key_pair.priv_key, server_ephemeral)
        dh2 = X25519.scalar_mult(client_static_key_pair.priv_key, server_ephemeral)
        handshake.mix_into_key(dh1)
        handshake.mix_into_key(dh2)
        handshake.decrypt(bytes(server_hello.payload))
        self._server_static_key = server_static_key
        self._logger.debug("noise resume handshake successful without fallback")
        return handshake.finish(), None

    async def _resume_handshake_with_fallback(
        self,
        client_static_key_pair: SignalKeyPair | None,
        ephemeral_key_pair: SignalKeyPair,
        payload: bytes,
        protocol_header: bytes,
        server_hello_frame: bytes | None,
        verify_certificates: bool,
    ) -> WaNoiseSocket:
        if server_hello_frame is None:
            raise ValueError("noise resume handshake missing serverHello")
        fallback = WaNoiseHandshake()
        fallback.start(_c.NOISE_XX_FALLBACK_NAME, protocol_header)
        fallback.authenticate(ephemeral_key_pair.pub_key)
        return await self._continue_full_handshake(
            fallback,
            server_hello_frame,
            client_static_key_pair,
            ephemeral_key_pair,
            payload,
            verify_certificates,
        )

    async def _continue_full_handshake(
        self,
        handshake: WaNoiseHandshake,
        server_hello_frame: bytes,
        client_static_key_pair: SignalKeyPair | None,
        ephemeral_key_pair: SignalKeyPair,
        payload: bytes,
        verify_certificates: bool,
    ) -> WaNoiseSocket:
        self._logger.trace("noise continue full handshake")
        parsed = WAProto_pb2.HandshakeMessage.FromString(server_hello_frame)
        if not parsed.HasField("serverHello"):
            raise ValueError("noise full handshake missing server hello fields")
        server_hello = parsed.serverHello
        has_all_fields = (
            server_hello.ephemeral and server_hello.static and server_hello.payload
        )
        if not has_all_fields:
            raise ValueError("noise full handshake missing server hello fields")
        if client_static_key_pair is None:
            raise ValueError("noise handshake requires a client static key pair")

        server_ephemeral = bytes(server_hello.ephemeral)
        handshake.authenticate(server_ephemeral)
        handshake.mix_into_key(
            X25519.scalar_mult(ephemeral_key_pair.priv_key, server_ephemeral)
        )
        server_static = handshake.decrypt(bytes(server_hello.static))
        handshake.mix_into_key(
            X25519.scalar_mult(ephemeral_key_pair.priv_key, server_static)
        )
        certificate = handshake.decrypt(bytes(server_hello.payload))
        if verify_certificates:
            verify_noise_certificate_chain(
                certificate, server_static, self._trusted_root_ca
            )
            self._logger.trace("noise certificate chain verified")
        self._server_static_key = server_static

        encrypted_client_static = handshake.encrypt(client_static_key_pair.pub_key)
        handshake.mix_into_key(
            X25519.scalar_mult(client_static_key_pair.priv_key, server_ephemeral)
        )
        encrypted_payload = handshake.encrypt(payload)
        client_finish = WAProto_pb2.HandshakeMessage(
            clientFinish=WAProto_pb2.HandshakeMessage.ClientFinish(
                static=encrypted_client_static, payload=encrypted_payload
            )
        ).SerializeToString()
        await self._send_handshake_frame(client_finish)
        self._logger.trace("noise full handshake client finish sent")
        return handshake.finish()

    async def _send_handshake_frame(self, frame: bytes) -> None:
        codec = self._frame_codec
        if codec is None:
            raise ValueError("noise frame codec is not initialized")
        self._logger.trace("noise send handshake frame", {"byte_length": len(frame)})
        result = self._send_wire(codec.encode_frame(frame))
        if inspect.isawaitable(result):
            await result

    async def _send_and_receive_handshake_frame(self, frame: bytes) -> bytes:
        await self._send_handshake_frame(frame)
        return await self._wait_handshake_frame()

    async def _wait_handshake_frame(self) -> bytes:
        if self._closed_error is not None:
            raise self._closed_error
        if self._handshake_inbox_head < len(self._handshake_inbox):
            frame = self._handshake_inbox[self._handshake_inbox_head]
            self._handshake_inbox_head += 1
            if self._handshake_inbox_head == len(self._handshake_inbox):
                self._handshake_inbox = []
                self._handshake_inbox_head = 0
            self._logger.trace("noise handshake frame consumed from queue")
            return frame
        self._logger.trace("noise waiting handshake frame")
        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[bytes] = loop.create_future()

        def reject(error: Exception) -> None:
            if not waiter.done():
                waiter.set_exception(error)

        self._handshake_waiter = waiter
        self._handshake_rejecter = reject
        timeout_s = self._handshake_frame_timeout_ms / 1000
        try:
            return await asyncio.wait_for(asyncio.shield(waiter), timeout_s)
        except asyncio.TimeoutError:
            if self._handshake_waiter is waiter:
                self._handshake_waiter = None
                self._handshake_rejecter = None
            raise TimeoutError(
                "noise handshake frame timeout after "
                f"{_format_ms(self._handshake_frame_timeout_ms)}ms"
            ) from None

    async def _decode_buffered_post_handshake_frames(self) -> None:
        if self._noise_socket is None or self._handshake_inbox_head >= len(
            self._handshake_inbox
        ):
            return
        self._logger.debug(
            "decoding buffered post-handshake frames",
            {"count": len(self._handshake_inbox) - self._handshake_inbox_head},
        )
        frames = self._handshake_inbox[self._handshake_inbox_head :]
        if frames:
            self._pending_decrypted_frames.extend(
                self._decrypt_frames_batch(self._noise_socket, frames)
            )
        self._handshake_inbox = []
        self._handshake_inbox_head = 0


def _format_ms(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else str(value)


__all__ = ["WaNoiseSession"]
