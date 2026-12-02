"""Shortcake passkey-linking flow (mirrors ``WaShortcakeFlow``).

Companion side of the CRSC handshake: passkey prologue, primary-identity
commit/reveal, verification code, and the sealed pairing request. The
WebAuthn assertion comes from the caller's signer; this module owns only
the wire protocol and crypto.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._auth.pairing.shortcake_crypto import (
    ShortcakeCompanionEphemeralIdentity,
    decode_primary_ephemeral_identity,
    derive_encryption_key,
    derive_verification_code,
    encrypt_pairing_request,
    generate_companion_ephemeral_identity,
)
from zapy._auth.types import WaAuthCredentials
from zapy._crypto.core.hkdf import hkdf
from zapy._crypto.core.primitives import hmac_sha256_sign
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_NODE_TAGS
from zapy._protocol.notification import WA_NOTIFICATION_TYPES
from zapy._proto import WAProto_pb2
from zapy._transport.node.builders.global_ import build_ack_node
from zapy._transport.node.builders.shortcake import (
    build_get_passkey_request_options_request_node,
    build_set_companion_nonce_request_node,
    build_set_encrypted_pairing_request_request_node,
    build_set_passkey_prologue_request_node,
    build_shortcake_get_ref_request_node,
)
from zapy._transport.node.helpers import (
    decode_node_content_utf8_or_bytes,
    find_node_child,
)
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode

_HANDOFF_KEY_INFO = b"shortcake-passkey-handoff-v1"
_HANDOFF_KEY_TTL_MS = 5 * 60 * 1000

_CHROME_PLATFORM_TYPE = WAProto_pb2.DeviceProps.PlatformType.Value("CHROME")

_STAGE_IDLE = "idle"
_STAGE_WAITING_FOR_PRIMARY_IDENTITY = "waiting_for_primary_identity"
_STAGE_WAITING_FOR_CONFIRMATION = "waiting_for_confirmation"
_STAGE_WAITING_FOR_PAIRING = "waiting_for_pairing"


class ShortcakeAuthStore(Protocol):
    """Credential access as the shortcake flow needs it."""

    def get_credentials(self) -> WaAuthCredentials | None: ...
    async def update_credentials(self, credentials: WaAuthCredentials) -> None: ...


class ShortcakeSocket(Protocol):
    """Node send/query surface as the shortcake flow needs it."""

    async def send_node(self, node: BinaryNode) -> None: ...
    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode: ...


@dataclass(frozen=True, slots=True)
class ShortcakeAssertion:
    """WebAuthn assertion material supplied by the caller's signer."""

    credential_id: bytes
    webauthn_assertion: bytes


WaShortcakeAssertionSigner = Callable[[bytes], Awaitable[ShortcakeAssertion]]
"""Signs passkey request options with an external WebAuthn credential."""


@dataclass
class WaShortcakeFlowCallbacks:
    """Observability hooks (mirrors the TS inline callbacks)."""

    on_verification_code: Callable[[str], Any] | None = None
    on_prologue_sent: Callable[[], Any] | None = None

    def emit_verification_code(self, code: str) -> None:
        if self.on_verification_code is not None:
            self.on_verification_code(code)

    def emit_prologue_sent(self) -> None:
        if self.on_prologue_sent is not None:
            self.on_prologue_sent()


@dataclass
class WaShortcakeFlowOptions:
    """Construction options (mirrors ``WaShortcakeFlowOptions``)."""

    logger: Logger
    socket: ShortcakeSocket
    sign_assertion: WaShortcakeAssertionSigner
    auth: ShortcakeAuthStore
    device_type: int | None = None
    callbacks: WaShortcakeFlowCallbacks | None = None


@dataclass
class _ShortcakeSession:
    companion: ShortcakeCompanionEphemeralIdentity
    ref: str
    device_type: int
    skip_handoff_ux: bool
    stage: str = _STAGE_WAITING_FOR_PRIMARY_IDENTITY
    encryption_key: bytes | None = None
    verification_code: str | None = None


@dataclass
class _HandoffKey:
    hmac: bytes
    ts_ms: float


class WaShortcakeFlow:
    """Drives the companion side of the Shortcake passkey-linking handshake."""

    def __init__(self, options: WaShortcakeFlowOptions) -> None:
        self._opts = options
        self._session: _ShortcakeSession | None = None
        self._handoff_key: _HandoffKey | None = None

    def has_session(self) -> bool:
        """Whether a prologue session is currently active."""
        return self._session is not None

    def clear_session(self) -> None:
        """Drop the session and any stashed handoff key."""
        self._session = None
        self._handoff_key = None

    def get_verification_code(self) -> str | None:
        """Current verification code, once derived."""
        return self._session.verification_code if self._session is not None else None

    async def execute_prologue(
        self,
        *,
        request_options: bytes | bytearray | None = None,
        pairing_handoff_proof: bytes | bytearray | None = None,
    ) -> None:
        """Fetch options/ref, sign the assertion, and send the prologue IQ."""
        device_type = (
            self._opts.device_type
            if self._opts.device_type is not None
            else _CHROME_PLATFORM_TYPE
        )

        options = (
            bytes(request_options)
            if request_options is not None
            else await self._request_passkey_request_options()
        )
        assertion = await self._opts.sign_assertion(options)
        credential_id = bytes(assertion.credential_id)
        webauthn_assertion = bytes(assertion.webauthn_assertion)
        ref = await self._request_ref()
        companion = generate_companion_ephemeral_identity(
            ref=ref, device_type=device_type
        )

        proof = (
            bytes(pairing_handoff_proof) if pairing_handoff_proof is not None else None
        )
        handoff_key = self._handoff_key
        self._handoff_key = None
        if (
            proof is None
            and handoff_key is not None
            and time.time() * 1000 - handoff_key.ts_ms < _HANDOFF_KEY_TTL_MS
        ):
            proof = hmac_sha256_sign(handoff_key.hmac, companion.prologue_payload_bytes)
        skip_handoff_ux = proof is not None

        response = await self._opts.socket.query(
            build_set_passkey_prologue_request_node(
                credential_id=credential_id,
                webauthn_assertion=webauthn_assertion,
                prologue_payload=companion.prologue_payload_bytes,
                pairing_handoff_proof=proof,
            ),
            _defaults.IQ_TIMEOUT_MS,
        )
        assert_iq_result(response, "shortcake set-passkey-prologue")

        self._session = _ShortcakeSession(
            companion=companion,
            ref=ref,
            device_type=device_type,
            skip_handoff_ux=skip_handoff_ux,
        )
        self._opts.logger.debug(
            "shortcake prologue sent", {"ref": ref, "skipHandoffUx": skip_handoff_ux}
        )
        if self._opts.callbacks is not None:
            self._opts.callbacks.emit_prologue_sent()

    async def handle_incoming_notification(self, node: BinaryNode) -> bool:
        """Route server-pushed Shortcake notifications. Returns consumption."""
        if node.attrs.get("type") == WA_NOTIFICATION_TYPES["PASSKEY_PROLOGUE_REQUEST"]:
            return await self._handle_passkey_prologue_request(node)
        if node.attrs.get("type") == WA_NOTIFICATION_TYPES["CRSC_CONTINUATION"]:
            return await self._handle_primary_ephemeral_identity(node)
        return False

    async def confirm_verification_code(self) -> None:
        """Seal the pairing request and send the encrypted-pairing-request IQ."""
        session = self._session
        if (
            session is None
            or session.stage != _STAGE_WAITING_FOR_CONFIRMATION
            or not session.encryption_key
        ):
            raise ValueError("shortcake: no verification code awaiting confirmation")
        credentials = self._opts.auth.get_credentials()
        if credentials is None:
            raise ValueError("shortcake: credentials are not initialized")
        plaintext = bytes(
            WAProto_pb2.PairingRequest(
                companionPublicKey=bytes(credentials.noise_key_pair.pub_key),
                companionIdentityKey=bytes(
                    credentials.registration_info.identity_key_pair.pub_key
                ),
                advSecret=bytes(credentials.adv_secret_key),
            ).SerializeToString()
        )
        envelope = encrypt_pairing_request(session.encryption_key, plaintext)

        response = await self._opts.socket.query(
            build_set_encrypted_pairing_request_request_node(envelope),
            _defaults.IQ_TIMEOUT_MS,
        )
        assert_iq_result(response, "shortcake set-encrypted-pairing-request")
        session.stage = _STAGE_WAITING_FOR_PAIRING
        self._opts.logger.debug("shortcake encrypted pairing request sent")

    async def _handle_passkey_prologue_request(self, node: BinaryNode) -> bool:
        await self._ack_notification(node)
        await self._stash_handoff_key_and_rotate_adv()
        options_node = find_node_child(node, WA_NODE_TAGS["PASSKEY_REQUEST_OPTIONS"])
        request_options = (
            decode_node_content_utf8_or_bytes(
                options_node.content, "shortcake.passkey_request_options"
            )
            if options_node is not None
            else None
        )
        self._opts.logger.debug(
            "shortcake prologue requested by server",
            {"embeddedOptions": options_node is not None},
        )
        await self.execute_prologue(request_options=request_options)
        return True

    async def _stash_handoff_key_and_rotate_adv(self) -> None:
        credentials = self._opts.auth.get_credentials()
        if credentials is None:
            return
        self._handoff_key = _HandoffKey(
            hmac=hkdf(bytes(credentials.adv_secret_key), None, _HANDOFF_KEY_INFO, 32),
            ts_ms=time.time() * 1000,
        )
        await self._opts.auth.update_credentials(
            _replace_adv_secret(credentials, random_bytes(32))
        )

    async def _handle_primary_ephemeral_identity(self, node: BinaryNode) -> bool:
        child = find_node_child(node, WA_NODE_TAGS["PRIMARY_EPHEMERAL_IDENTITY"])
        if child is None:
            return False
        session = self._session
        if session is None or session.stage != _STAGE_WAITING_FOR_PRIMARY_IDENTITY:
            self._opts.logger.warn(
                "shortcake primary identity ignored: no active prologue"
            )
            await self._ack_notification(node)
            return True

        await self._ack_notification(node)

        primary = decode_primary_ephemeral_identity(
            decode_node_content_utf8_or_bytes(
                child.content, "shortcake.primary_ephemeral_identity"
            )
        )

        nonce_response = await self._opts.socket.query(
            build_set_companion_nonce_request_node(session.companion.companion_nonce),
            _defaults.IQ_TIMEOUT_MS,
        )
        assert_iq_result(nonce_response, "shortcake set-companion-nonce")

        verification_code = derive_verification_code(
            session.companion.companion_nonce, primary
        )
        encryption_key = derive_encryption_key(
            companion_priv_key=session.companion.key_pair.priv_key,
            primary_public_key=primary.public_key,
            device_type=session.device_type,
            ref=session.ref,
        )

        session.encryption_key = encryption_key
        session.verification_code = verification_code
        session.stage = _STAGE_WAITING_FOR_CONFIRMATION
        self._opts.logger.debug("shortcake verification code ready")
        if self._opts.callbacks is not None:
            self._opts.callbacks.emit_verification_code(verification_code)
        await self.confirm_verification_code()
        return True

    async def _request_passkey_request_options(self) -> bytes:
        response = await self._opts.socket.query(
            build_get_passkey_request_options_request_node(),
            _defaults.IQ_TIMEOUT_MS,
        )
        assert_iq_result(response, "shortcake get-passkey-request-options")
        options_node = find_node_child(
            response, WA_NODE_TAGS["PASSKEY_REQUEST_OPTIONS"]
        )
        if options_node is None:
            raise ValueError(
                "shortcake: get-passkey-request-options response missing options"
            )
        return bytes(
            decode_node_content_utf8_or_bytes(
                options_node.content, "shortcake.passkey_request_options"
            )
        )

    async def _request_ref(self) -> str:
        response = await self._opts.socket.query(
            build_shortcake_get_ref_request_node(),
            _defaults.IQ_TIMEOUT_MS,
        )
        assert_iq_result(response, "shortcake get-ref")
        ref_node = find_node_child(response, WA_NODE_TAGS["REF"])
        if ref_node is None:
            raise ValueError("shortcake: get-ref response missing ref")
        return bytes(
            decode_node_content_utf8_or_bytes(ref_node.content, "shortcake.ref")
        ).decode("utf-8")

    async def _ack_notification(self, node: BinaryNode) -> None:
        await self._opts.socket.send_node(
            build_ack_node(kind="notification", node=node)
        )


def _replace_adv_secret(
    credentials: WaAuthCredentials, adv_secret: bytes
) -> WaAuthCredentials:
    """Copy credentials with a new ADV secret (mirrors the TS spread)."""
    return WaAuthCredentials(
        noise_key_pair=credentials.noise_key_pair,
        registration_info=credentials.registration_info,
        signed_pre_key=credentials.signed_pre_key,
        adv_secret_key=bytes(adv_secret),
        signed_pre_identity=credentials.signed_pre_identity,
        me_jid=credentials.me_jid,
        me_lid=credentials.me_lid,
        me_display_name=credentials.me_display_name,
        companion_enc_static=credentials.companion_enc_static,
        platform=credentials.platform,
        server_static_key=credentials.server_static_key,
        server_has_pre_keys=credentials.server_has_pre_keys,
        routing_info=credentials.routing_info,
        last_success_ts=credentials.last_success_ts,
        login_counter=credentials.login_counter,
        props_version=credentials.props_version,
        ab_props_version=credentials.ab_props_version,
        connection_location=credentials.connection_location,
        account_creation_ts=credentials.account_creation_ts,
        device_info=credentials.device_info,
        push_name=credentials.push_name,
        year_class=credentials.year_class,
        mem_class=credentials.mem_class,
    )
