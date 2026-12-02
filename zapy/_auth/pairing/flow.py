"""Link-code + QR pairing orchestration (mirrors ``WaPairingFlow``).

Holds the active pairing session, answers ``primary_hello`` challenges,
and settles ``pair-success`` into credentials.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from zapy._auth.pairing.pairing_code_crypto import (
    complete_companion_finish,
    create_companion_hello,
    normalize_custom_pairing_code,
)
from zapy._auth.pairing.qr_flow import WaQrFlow
from zapy._auth.types import WaAuthCredentials, WaAuthDangerousOptions
from zapy._crypto.core.keys import to_raw_pub_key
from zapy._crypto.core.random import random_bytes
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.auth import WA_SIGNALING
from zapy._protocol.browser import get_browser_display_name
from zapy._protocol.jid import parse_phone_jid
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._proto import WAProto_pb2
from zapy._signal.attestation import (
    ADV_PREFIX_HOSTED_ACCOUNT_SIGNATURE,
    compute_adv_identity_hmac,
    generate_device_signature,
    verify_device_identity_account_signature,
)
from zapy._transport.node.builders.global_ import (
    build_ack_node,
    build_iq_error_node,
    build_iq_result_node,
)
from zapy._transport.node.builders.pairing import (
    build_companion_finish_request_node,
    build_companion_hello_request_node,
    build_get_country_code_request_node,
)
from zapy._transport.node.helpers import (
    decode_node_content_utf8_or_bytes,
    find_node_child,
    find_node_children_by_tags,
    get_first_node_child,
    get_node_children_non_empty_utf8_by_tag,
    has_node_child,
)
from zapy._transport.node.query import assert_iq_result
from zapy._transport.types import BinaryNode
from zapy._util.bytes import (
    concat_bytes,
    decode_proto_bytes,
    uint8_equal,
    uint8_timing_safe_equal,
)
from zapy._util.primitives import to_error

PAIR_SUCCESS_DEVICE_IDENTITY_MIN_BYTES = 1
PAIR_SUCCESS_DEVICE_IDENTITY_MAX_BYTES = 500

_ADV_E2EE = WAProto_pb2.ADVEncryptionType.Value("ADVEncryptionType_E2EE")
_ADV_HOSTED = WAProto_pb2.ADVEncryptionType.Value("ADVEncryptionType_HOSTED")


class PairingAuthStore(Protocol):
    """Credential access as the pairing flow needs it."""

    def get_credentials(self) -> WaAuthCredentials | None: ...
    async def update_credentials(self, credentials: WaAuthCredentials) -> None: ...


class PairingSocket(Protocol):
    """Node send/query surface as the pairing flow needs it."""

    async def send_node(self, node: BinaryNode) -> None: ...
    async def query(self, node: BinaryNode, timeout_ms: float) -> BinaryNode: ...


@dataclass
class WaPairingDeviceInfo:
    """Device identity advertised in companion-hello payloads."""

    browser: str
    os_display_name: str
    platform: str
    device_name: str | None = None


@dataclass
class WaPairingFlowCallbacks:
    """Pairing lifecycle events (mirrors ``WaPairingFlowCallbacks``)."""

    on_paired: Callable[[WaAuthCredentials], Any] | None = None
    on_qr: Callable[[str, int], Any] | None = None
    on_pairing_code: Callable[[str], Any] | None = None
    on_pairing_refresh: Callable[[bool], Any] | None = None

    def emit_paired(self, credentials: WaAuthCredentials) -> None:
        if self.on_paired is not None:
            self.on_paired(credentials)

    def emit_qr(self, qr: str, ttl_ms: int) -> None:
        if self.on_qr is not None:
            self.on_qr(qr, ttl_ms)

    def emit_pairing_code(self, code: str) -> None:
        if self.on_pairing_code is not None:
            self.on_pairing_code(code)

    def emit_pairing_refresh(self, code_request_expired: bool) -> None:
        if self.on_pairing_refresh is not None:
            self.on_pairing_refresh(code_request_expired)


@dataclass
class WaPairingFlowOptions:
    """Construction options (mirrors ``WaPairingFlowOptions``)."""

    auth: PairingAuthStore
    socket: PairingSocket
    logger: Logger
    qr_flow: WaQrFlow
    device: WaPairingDeviceInfo
    callbacks: WaPairingFlowCallbacks
    dangerous: WaAuthDangerousOptions | None = None


@dataclass
class _ActivePairingSession:
    pairing_code: str
    phone_jid: str
    ref: bytes
    created_at_seconds: int
    companion_ephemeral_key_pair: Any
    attempts: int = 0
    finished: bool = False


class WaPairingFlow:
    """Drives link-code and QR pairing sessions to completion."""

    def __init__(self, options: WaPairingFlowOptions) -> None:
        self._opts = options
        self._pairing_session: _ActivePairingSession | None = None
        self._rearm_generation = 0
        self._pair_success_in_flight = False

    def has_pairing_session(self) -> bool:
        """Whether a link-code session is currently active."""
        return self._pairing_session is not None

    def clear_session(self) -> None:
        """Drop any active pairing session."""
        self._opts.logger.trace("pairing flow session cleared")
        self._pairing_session = None

    async def request_pairing_code(
        self,
        phone_number: str,
        should_show_push_notification: bool = True,
        custom_code: str | None = None,
    ) -> str:
        """Request a link code for ``phone_number`` and track the session."""
        self._opts.logger.info(
            "requesting pairing code",
            {
                "shouldShowPushNotification": should_show_push_notification,
                "hasCustomCode": custom_code is not None,
            },
        )
        normalized_custom_code = (
            normalize_custom_pairing_code(custom_code)
            if custom_code is not None
            else None
        )
        credentials = self._require_credentials()
        phone_jid = parse_phone_jid(phone_number)
        session, _ = await asyncio.gather(
            self._send_companion_hello(
                phone_jid, should_show_push_notification, normalized_custom_code
            ),
            self._rotate_adv_secret(credentials),
        )
        self._pairing_session = session
        self._opts.callbacks.emit_pairing_code(session.pairing_code)
        self._opts.logger.debug(
            "pairing code emitted",
            {"phoneJid": phone_jid, "createdAtSeconds": session.created_at_seconds},
        )
        return session.pairing_code

    async def fetch_pairing_country_code_iso(self) -> str:
        """Ask the server for the account's country-code ISO."""
        self._opts.logger.trace("fetching pairing country code ISO")
        response = await self._opts.socket.query(
            build_get_country_code_request_node(),
            _defaults.IQ_TIMEOUT_MS,
        )
        country_code_node = find_node_child(response, WA_NODE_TAGS["COUNTRY_CODE"])
        iso = (
            country_code_node.attrs.get("iso")
            if country_code_node is not None
            else None
        )
        if not iso:
            raise ValueError("country_code response is missing iso")
        self._opts.logger.debug("pairing country code received", {"iso": iso})
        return iso

    async def handle_incoming_iq_set(self, node: BinaryNode) -> bool:
        """Route an inbound ``iq type=set``. Returns whether one matched."""
        iq_logger = self._opts.logger.child({"id": node.attrs.get("id")})
        iq_logger.trace(
            "pairing flow received iq:set", {"from": node.attrs.get("from")}
        )
        first_child = get_first_node_child(node)
        if first_child is None:
            return False
        if first_child.tag == WA_NODE_TAGS["PAIR_DEVICE"]:
            iq_logger.debug("handling pair-device stanza")
            await self._handle_pair_device(node, first_child)
            return True
        if first_child.tag == WA_NODE_TAGS["PAIR_SUCCESS"]:
            iq_logger.debug("handling pair-success stanza")
            await self._handle_pair_success(node, first_child)
            return True
        return False

    async def handle_link_code_notification(self, node: BinaryNode) -> bool:
        """Ack and route a ``link_code_companion_reg`` notification."""
        link_code_node = find_node_child(node, WA_NODE_TAGS["LINK_CODE_COMPANION_REG"])
        if link_code_node is None:
            return False
        self._opts.logger.trace(
            "handling link_code_companion_reg notification",
            {"id": node.attrs.get("id"), "stage": link_code_node.attrs.get("stage")},
        )
        await self._opts.socket.send_node(
            build_ack_node(kind="notification", node=node)
        )

        stage = link_code_node.attrs.get("stage")
        if stage == WA_SIGNALING["LINK_CODE_STAGE_REFRESH_CODE"]:
            ref_node = find_node_child(
                link_code_node, WA_NODE_TAGS["LINK_CODE_PAIRING_REF"]
            )
            pairing_session = self._pairing_session
            if ref_node is None or pairing_session is None or not pairing_session.ref:
                return True
            ref = decode_node_content_utf8_or_bytes(
                ref_node.content, "refresh_code.link_code_pairing_ref"
            )
            if uint8_equal(bytes(ref), bytes(pairing_session.ref)):
                self._opts.logger.debug(
                    "received pairing refresh notification",
                    {
                        "forceManualRefresh": link_code_node.attrs.get(
                            "force_manual_refresh"
                        )
                        == "true"
                    },
                )
                self._opts.callbacks.emit_pairing_refresh(
                    link_code_node.attrs.get("force_manual_refresh") == "true"
                )
            return True

        if stage != WA_SIGNALING["LINK_CODE_STAGE_PRIMARY_HELLO"]:
            return True
        await self._handle_primary_hello(link_code_node)
        return True

    async def handle_companion_reg_refresh_notification(self, node: BinaryNode) -> bool:
        """Rotate the ADV secret on ``companion_reg_refresh``, then ack."""
        has_expected_child = has_node_child(
            node, WA_SIGNALING["COMPANION_REG_REFRESH_NOTIFICATION"]
        ) or has_node_child(node, "pair-device-rotate-qr")
        if not has_expected_child:
            return False

        # Rotate first so we don't ack success before local credential state
        # is durably updated.
        await self._rotate_adv_secret(self._require_credentials())
        await self._opts.socket.send_node(
            build_ack_node(
                kind="notification",
                node=node,
                type_override=WA_SIGNALING["COMPANION_REG_REFRESH_NOTIFICATION"],
            )
        )
        self._opts.logger.debug("handled companion_reg_refresh notification")
        self._opts.qr_flow.refresh_current_qr()
        return True

    def refresh_qr(self) -> bool:
        """Re-emit the current QR, if any."""
        return self._opts.qr_flow.refresh_current_qr()

    def get_pairing_session(self) -> _ActivePairingSession | None:
        """The active pairing session, if any (test seam)."""
        return self._pairing_session

    async def _rotate_adv_secret(
        self, credentials: WaAuthCredentials
    ) -> WaAuthCredentials:
        updated = _replace_adv_secret(credentials, random_bytes(32))
        await self._opts.auth.update_credentials(updated)
        return updated

    async def _handle_pair_device(
        self, iq_node: BinaryNode, pair_device_node: BinaryNode
    ) -> None:
        refs = get_node_children_non_empty_utf8_by_tag(
            pair_device_node, WA_NODE_TAGS["REF"], "pair-device.ref"
        )
        # Commit adv-secret rotation before sending IQ success to avoid
        # protocol/state divergence.
        await self._rotate_adv_secret(self._require_credentials())
        await self._opts.socket.send_node(build_iq_result_node(iq_node))
        self._opts.qr_flow.set_refs(refs)
        self._opts.logger.debug("pair-device refs updated", {"refsCount": len(refs)})
        # The server sends pair-device once per connection: a pending code
        # belongs to an older one.
        if self._pairing_session is not None:
            generation = self._rearm_generation + 1
            self._rearm_generation = generation
            previous = self._pairing_session

            async def _rearm() -> None:
                try:
                    await self._rearm_pairing_code(previous, generation)
                except Exception as error:
                    self._opts.logger.warn(
                        "pairing code re-registration failed unexpectedly",
                        {"message": str(to_error(error))},
                    )

            asyncio.ensure_future(_rearm())

    async def _handle_pair_success(
        self, iq_node: BinaryNode, pair_success_node: BinaryNode
    ) -> None:
        """Settle a pair-success stanza (guarded against re-entry and re-pairing)."""
        if self._pair_success_in_flight:
            self._opts.logger.debug("pair-success ignored: already processing")
            return
        current = self._opts.auth.get_credentials()
        if current is not None and current.me_jid:
            self._opts.logger.debug("pair-success ignored: session already registered")
            return
        self._pair_success_in_flight = True
        try:
            await self._complete_pair_success(iq_node, pair_success_node)
        finally:
            self._pair_success_in_flight = False

    async def _complete_pair_success(
        self, iq_node: BinaryNode, pair_success_node: BinaryNode
    ) -> None:
        self._opts.logger.debug("processing pair-success node")
        credentials = self._require_credentials()
        device_identity_node, device_node, platform_node = find_node_children_by_tags(
            pair_success_node,
            [WA_NODE_TAGS["DEVICE_IDENTITY"], "device", WA_NODE_TAGS["PLATFORM"]],
        )
        if device_identity_node is None or device_node is None or platform_node is None:
            self._opts.logger.error(
                "pair-success missing required nodes",
                {
                    "hasDeviceIdentity": device_identity_node is not None,
                    "hasDevice": device_node is not None,
                    "hasPlatform": platform_node is not None,
                },
            )
            raise ValueError("pair-success stanza is missing required nodes")
        device_identity_bytes = decode_node_content_utf8_or_bytes(
            device_identity_node.content, "pair-success.device-identity"
        )
        if not (
            PAIR_SUCCESS_DEVICE_IDENTITY_MIN_BYTES
            <= len(device_identity_bytes)
            <= PAIR_SUCCESS_DEVICE_IDENTITY_MAX_BYTES
        ):
            raise ValueError(
                "pair-success device-identity must be "
                f"{PAIR_SUCCESS_DEVICE_IDENTITY_MIN_BYTES}-"
                f"{PAIR_SUCCESS_DEVICE_IDENTITY_MAX_BYTES} bytes, "
                f"got {len(device_identity_bytes)}"
            )
        wrapped_identity = WAProto_pb2.ADVSignedDeviceIdentityHMAC.FromString(
            bytes(device_identity_bytes)
        )
        wrapped_details = decode_proto_bytes(
            wrapped_identity.details, "ADVSignedDeviceIdentityHMAC.details"
        )
        wrapped_hmac = decode_proto_bytes(
            wrapped_identity.hmac, "ADVSignedDeviceIdentityHMAC.hmac"
        )
        account_type = (
            wrapped_identity.accountType
            if wrapped_identity.HasField("accountType")
            else _ADV_E2EE
        )
        is_hosted = account_type == _ADV_HOSTED
        dangerous = self._opts.dangerous
        if dangerous is None or not dangerous.disable_pair_success_hmac_verification:
            hmac_input = (
                concat_bytes([ADV_PREFIX_HOSTED_ACCOUNT_SIGNATURE, wrapped_details])
                if is_hosted
                else bytes(wrapped_details)
            )
            expected_hmac = compute_adv_identity_hmac(
                credentials.adv_secret_key, hmac_input
            )
            if not uint8_timing_safe_equal(expected_hmac, bytes(wrapped_hmac)):
                self._opts.logger.error(
                    "pair-success hmac mismatch",
                    {
                        "meJid": device_node.attrs.get("jid"),
                        "meLid": device_node.attrs.get("lid"),
                        "platform": platform_node.attrs.get("name"),
                        "isHosted": is_hosted,
                    },
                )
                await self._send_pair_success_validation_error(iq_node)
                raise ValueError("pair-success HMAC validation failed")

        envelope_account_type = (
            wrapped_identity.accountType
            if wrapped_identity.HasField("accountType")
            else None
        )
        built = await self._build_pair_success_response_identity(
            credentials, bytes(wrapped_details), envelope_account_type
        )
        if built is None:
            await self._send_pair_success_validation_error(iq_node)
            raise ValueError("pair-success account signature validation failed")
        signed_identity, key_index, response_identity_bytes = built
        next_credentials = WaAuthCredentials(
            noise_key_pair=credentials.noise_key_pair,
            registration_info=credentials.registration_info,
            signed_pre_key=credentials.signed_pre_key,
            adv_secret_key=credentials.adv_secret_key,
            signed_pre_identity=signed_identity,
            me_jid=device_node.attrs.get("jid"),
            me_lid=device_node.attrs.get("lid"),
            me_display_name=credentials.me_display_name,
            companion_enc_static=credentials.companion_enc_static,
            platform=platform_node.attrs.get("name"),
            server_static_key=credentials.server_static_key,
            server_has_pre_keys=credentials.server_has_pre_keys,
            routing_info=credentials.routing_info,
            login_counter=0,
            props_version=credentials.props_version,
            ab_props_version=credentials.ab_props_version,
            connection_location=credentials.connection_location,
            account_creation_ts=credentials.account_creation_ts,
            device_info=credentials.device_info,
            push_name=credentials.push_name,
            year_class=credentials.year_class,
            mem_class=credentials.mem_class,
        )
        await self._opts.auth.update_credentials(next_credentials)
        self._opts.logger.info(
            "pair-success credentials updated",
            {
                "meJid": next_credentials.me_jid,
                "meLid": next_credentials.me_lid,
                "platform": next_credentials.platform,
            },
        )
        self._opts.qr_flow.clear()
        await self._opts.socket.send_node(
            BinaryNode(
                tag=WA_NODE_TAGS["IQ"],
                attrs={
                    **({"id": iq_node.attrs["id"]} if iq_node.attrs.get("id") else {}),
                    "to": iq_node.attrs.get("from", _defaults.HOST_DOMAIN),
                    "type": WA_IQ_TYPES["RESULT"],
                },
                content=[
                    BinaryNode(
                        tag="pair-device-sign",
                        attrs={},
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["DEVICE_IDENTITY"],
                                attrs={"key-index": str(key_index)},
                                content=response_identity_bytes,
                            )
                        ],
                    )
                ],
            )
        )
        self._opts.callbacks.emit_paired(next_credentials)
        self._opts.logger.debug("pair-success completed and paired event emitted")

    async def _build_pair_success_response_identity(
        self,
        credentials: WaAuthCredentials,
        wrapped_details: bytes,
        envelope_account_type: int | None,
    ) -> tuple[Any, int, bytes] | None:
        """Verify the primary signature and sign the device identity.

        Returns the mutated signed-identity message, key index, and response
        bytes; ``None`` when the primary's account signature does not verify.
        """
        signed_identity = WAProto_pb2.ADVSignedDeviceIdentity.FromString(
            wrapped_details
        )
        details = decode_proto_bytes(
            signed_identity.details, "ADVSignedDeviceIdentity.details"
        )
        account_signature = decode_proto_bytes(
            signed_identity.accountSignature, "ADVSignedDeviceIdentity.accountSignature"
        )
        account_signature_key = decode_proto_bytes(
            signed_identity.accountSignatureKey,
            "ADVSignedDeviceIdentity.accountSignatureKey",
        )
        local_identity = credentials.registration_info.identity_key_pair
        adv_device_identity = WAProto_pb2.ADVDeviceIdentity.FromString(bytes(details))
        is_device_hosted = adv_device_identity.deviceType == _ADV_HOSTED
        dangerous = self._opts.dangerous
        if dangerous is None or not dangerous.disable_adv_signature_verification:
            valid = verify_device_identity_account_signature(
                bytes(details),
                bytes(account_signature),
                to_raw_pub_key(bytes(local_identity.pub_key)),
                bytes(account_signature_key),
                is_device_hosted,
            )
            if not valid:
                self._opts.logger.error(
                    "pair-success account signature invalid",
                    {
                        "keyIndex": int(adv_device_identity.keyIndex or 0),
                        "isDeviceHosted": is_device_hosted,
                    },
                )
                return None
        device_signature = generate_device_signature(
            bytes(details), local_identity, bytes(account_signature_key), False
        )
        signed_identity.deviceSignature = device_signature
        response_identity_bytes = bytes(
            WAProto_pb2.ADVSignedDeviceIdentity(
                details=bytes(signed_identity.details),
                accountSignature=bytes(account_signature),
                deviceSignature=device_signature,
            ).SerializeToString()
        )
        self._opts.logger.debug(
            "pair-success adv identity",
            {
                "envelopeAccountType": envelope_account_type,
                "accountType": adv_device_identity.accountType or None,
                "deviceType": adv_device_identity.deviceType or None,
                "keyIndex": int(adv_device_identity.keyIndex or 0),
            },
        )
        return (
            signed_identity,
            int(adv_device_identity.keyIndex or 0),
            response_identity_bytes,
        )

    async def _send_pair_success_validation_error(self, iq_node: BinaryNode) -> None:
        try:
            await self._opts.socket.send_node(
                build_iq_error_node(iq_node, code=401, text="not-authorized")
            )
        except Exception as error:
            self._opts.logger.warn(
                "failed to send pair-success error response",
                {"message": str(to_error(error))},
            )

    async def _handle_primary_hello(self, link_code_node: BinaryNode) -> None:
        credentials = self._require_credentials()
        pairing_session = self._pairing_session
        if pairing_session is None:
            self._opts.logger.trace("primary_hello ignored: no active session")
            return
        pairing_session.attempts += 1
        self._opts.logger.debug(
            "processing primary_hello",
            {
                "attempts": pairing_session.attempts,
                "finished": pairing_session.finished,
            },
        )
        if pairing_session.finished:
            if pairing_session.attempts > _defaults.PAIRING_CODE_MAX_PRIMARY_HELLOS:
                raise ValueError("pairing code exceeded maximum primary hello attempts")
            credentials = await self._rotate_adv_secret(credentials)
            pairing_session.finished = False

        ref_node, wrapped_primary_node, primary_identity_node = (
            find_node_children_by_tags(
                link_code_node,
                [
                    WA_NODE_TAGS["LINK_CODE_PAIRING_REF"],
                    "link_code_pairing_wrapped_primary_ephemeral_pub",
                    "primary_identity_pub",
                ],
            )
        )
        if (
            ref_node is None
            or wrapped_primary_node is None
            or primary_identity_node is None
        ):
            raise ValueError("primary_hello notification is missing fields")

        ref = decode_node_content_utf8_or_bytes(
            ref_node.content, "primary_hello.link_code_pairing_ref"
        )
        if not pairing_session.ref or not uint8_equal(
            bytes(ref), bytes(pairing_session.ref)
        ):
            self._opts.logger.warn(
                "primary_hello ref mismatch ignored",
                {"phoneJid": pairing_session.phone_jid},
            )
            return

        now_seconds = int(time.time())
        if (
            now_seconds - pairing_session.created_at_seconds
            > _defaults.PAIRING_CODE_MAX_AGE_SECONDS
        ):
            raise ValueError("primary_hello received for an expired pairing code")

        wrapped_key_bundle, companion_identity_public, adv_secret = (
            complete_companion_finish(
                pairing_code=pairing_session.pairing_code,
                wrapped_primary_ephemeral_pub=decode_node_content_utf8_or_bytes(
                    wrapped_primary_node.content,
                    "primary_hello.link_code_pairing_wrapped_primary_ephemeral_pub",
                ),
                primary_identity_pub=decode_node_content_utf8_or_bytes(
                    primary_identity_node.content, "primary_hello.primary_identity_pub"
                ),
                companion_ephemeral_priv_key=pairing_session.companion_ephemeral_key_pair.priv_key,
                registration_identity_key_pair=credentials.registration_info.identity_key_pair,
            )
        )
        await self._opts.auth.update_credentials(
            _replace_adv_secret(credentials, adv_secret)
        )
        result = await self._opts.socket.query(
            build_companion_finish_request_node(
                phone_jid=pairing_session.phone_jid,
                wrapped_key_bundle=wrapped_key_bundle,
                companion_identity_public=companion_identity_public,
                ref=ref,
            ),
            _defaults.IQ_TIMEOUT_MS,
        )
        if result.attrs.get("type") == WA_IQ_TYPES["ERROR"]:
            raise ValueError("companion_finish returned error")
        pairing_session.finished = True
        self._opts.logger.debug("primary_hello completed with companion_finish success")

    async def _send_companion_hello(
        self,
        phone_jid: str,
        should_show_push_notification: bool,
        custom_code: str | None,
    ) -> _ActivePairingSession:
        credentials = self._require_credentials()
        created_at_seconds = int(time.time())

        pairing_code, key_pair, wrapped_pub = create_companion_hello(custom_code)
        browser_display_name = get_browser_display_name(self._opts.device.browser)
        response = await self._opts.socket.query(
            build_companion_hello_request_node(
                phone_jid=phone_jid,
                should_show_push_notification=should_show_push_notification,
                wrapped_companion_ephemeral_pub=wrapped_pub,
                companion_server_auth_key_pub=credentials.noise_key_pair.pub_key,
                companion_platform_id=self._opts.device.platform,
                companion_platform_display=(
                    f"{browser_display_name} ({self._opts.device.os_display_name})"
                ),
            ),
            _defaults.IQ_TIMEOUT_MS,
        )
        self._opts.logger.debug(
            "pairing code request response received",
            {"responseTag": response.tag, "responseType": response.attrs.get("type")},
        )
        assert_iq_result(response, "companion hello")
        link_code_node = find_node_child(
            response, WA_NODE_TAGS["LINK_CODE_COMPANION_REG"]
        )
        if link_code_node is None:
            raise ValueError("companion hello response missing link_code_companion_reg")
        ref_node = find_node_child(
            link_code_node, WA_NODE_TAGS["LINK_CODE_PAIRING_REF"]
        )
        if ref_node is None:
            raise ValueError("companion hello response missing link_code_pairing_ref")

        return _ActivePairingSession(
            pairing_code=pairing_code,
            phone_jid=phone_jid,
            ref=decode_node_content_utf8_or_bytes(
                ref_node.content, "link_code_pairing_ref"
            ),
            created_at_seconds=created_at_seconds,
            companion_ephemeral_key_pair=key_pair,
        )

    async def _rearm_pairing_code(
        self, previous: _ActivePairingSession, generation: int
    ) -> None:
        """Re-register the code on a fresh connection.

        The server delivers ``primary_hello`` only to the connection that sent
        the ``companion_hello``, so a code requested on a dropped connection is
        dead. Registers the same code again, without a push, like WA Web's code
        refresh. The ADV secret is not rotated: the QR just emitted for this
        connection carries it. Only the latest pair-device may settle the
        session, since an older attempt can outlive its dropped connection
        until the IQ times out.
        """

        def _is_current() -> bool:
            return (
                self._pairing_session is previous
                and self._rearm_generation == generation
            )

        try:
            session = await self._send_companion_hello(
                previous.phone_jid, False, previous.pairing_code
            )
            if not _is_current():
                self._opts.logger.debug("pairing code re-registration superseded")
                return
            self._pairing_session = session
            self._opts.logger.info(
                "pairing code re-registered on the new connection",
                {"phoneJid": session.phone_jid},
            )
        except Exception as error:
            message = str(to_error(error))
            if not _is_current():
                self._opts.logger.debug(
                    "superseded pairing code re-registration failed",
                    {"message": message},
                )
                return
            self._pairing_session = None
            self._opts.logger.warn(
                "failed to re-register pairing code on the new connection",
                {"message": message},
            )
            self._opts.callbacks.emit_pairing_refresh(True)

    def _require_credentials(self) -> WaAuthCredentials:
        credentials = self._opts.auth.get_credentials()
        if credentials is None:
            raise ValueError("credentials are not initialized")
        return credentials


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
