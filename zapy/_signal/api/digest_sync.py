"""Server digest validation for the local key bundle."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

from zapy._crypto import sha1
from zapy._crypto.core.keys import to_raw_pub_key
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._signal.api.codec import decode_exact_length, parse_uint
from zapy._signal.api.constants import (
    SIGNAL_KEY_BUNDLE_TYPE_BYTES,
    SIGNAL_KEY_BUNDLE_TYPE_LENGTH,
    SIGNAL_KEY_DATA_LENGTH,
    SIGNAL_KEY_ID_LENGTH,
    SIGNAL_REGISTRATION_ID_LENGTH,
    SIGNAL_SIGNATURE_LENGTH,
)
from zapy._signal.types import RegistrationInfo, SignedPreKeyRecord
from zapy._store.contracts.pre_key import WaPreKeyStore
from zapy._store.contracts.signal import WaSignalStore
from zapy._transport.node.helpers import (
    decode_node_content_base64_or_bytes,
    find_node_child,
    get_node_children,
)
from zapy._transport.node.query import parse_iq_error
from zapy._transport.types import BinaryNode
from zapy._util.bytes import uint8_equal

QueryFn = Callable[[BinaryNode, float | None], Awaitable[BinaryNode]]

_SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS: float = 20_000

SignalDigestReason = Literal[
    "ok",
    "missing_remote_digest",
    "unsupported_key_bundle_type",
    "missing_local_state",
    "registration_mismatch",
    "identity_mismatch",
    "signed_prekey_mismatch",
    "missing_local_prekey",
    "hash_mismatch",
]
"""Why a digest validation passed or failed."""


@dataclass(frozen=True, slots=True)
class SignalDigestValidationResult:
    """Whether the local bundle matches the server digest, and why."""

    valid: bool
    should_reupload: bool
    reason: SignalDigestReason
    pre_key_count: int


@dataclass(frozen=True, slots=True)
class SignalDigestPrefetchedLocalKeyBundle:
    """Local bundle context, skipping the store reads when already in hand."""

    registration_info: RegistrationInfo
    signed_pre_key: SignedPreKeyRecord


@dataclass(frozen=True, slots=True)
class _ParsedDigestPayload:
    """Wire-decoded ``<digest>`` response."""

    registration_id: int
    key_bundle_type: int
    identity: bytes
    signed_key_id: int
    signed_key_public_key: bytes
    signed_key_signature: bytes
    pre_key_ids: tuple[int, ...]
    digest_hash: bytes


class SignalDigestSyncApi:
    """Validates the local Signal key bundle against the server-side digest.

    Detects drift after a crash or partial sync and decides whether to
    re-upload.
    """

    def __init__(
        self,
        logger: Logger,
        query: QueryFn,
        signal_store: WaSignalStore,
        pre_key_store: WaPreKeyStore,
        default_timeout_ms: float | None = None,
        host_domain: str | None = None,
    ) -> None:
        self._logger = logger
        self._query = query
        self._signal_store = signal_store
        self._pre_key_store = pre_key_store
        self._default_timeout_ms = (
            _SIGNAL_FETCH_KEY_BUNDLES_TIMEOUT_MS
            if default_timeout_ms is None
            else default_timeout_ms
        )
        self._host_domain = (
            _defaults.HOST_DOMAIN if host_domain is None else host_domain
        )

    async def validate_local_key_bundle(
        self,
        prefetched: SignalDigestPrefetchedLocalKeyBundle | float | None = None,
        timeout_ms: float | None = None,
    ) -> SignalDigestValidationResult:
        """Compare the local bundle digest with the server's.

        Either pass the prefetched local bundle, a timeout override, or
        nothing (stores are read and the default timeout applies).
        """
        context: SignalDigestPrefetchedLocalKeyBundle | None = None
        effective_timeout = self._default_timeout_ms
        if isinstance(prefetched, bool):
            if timeout_ms is not None:
                effective_timeout = timeout_ms
        elif isinstance(prefetched, (int, float)):
            effective_timeout = float(prefetched)
        else:
            context = prefetched
            if timeout_ms is not None:
                effective_timeout = timeout_ms
        self._logger.debug(
            "signal digest query request", {"timeoutMs": effective_timeout}
        )
        response = await self._query(
            BinaryNode(
                tag=WA_NODE_TAGS["IQ"],
                attrs={
                    "to": self._host_domain,
                    "type": WA_IQ_TYPES["GET"],
                    "xmlns": WA_XMLNS["SIGNAL"],
                },
                content=[
                    BinaryNode(tag=WA_NODE_TAGS["DIGEST"], attrs={}),
                ],
            ),
            effective_timeout,
        )

        if response.tag != WA_NODE_TAGS["IQ"]:
            raise ValueError(f"invalid signal digest response tag: {response.tag}")
        if response.attrs.get("type") == WA_IQ_TYPES["ERROR"]:
            error = parse_iq_error(response)
            if error.get("numericCode") == 404 or error.get("code") == "404":
                return SignalDigestValidationResult(
                    valid=False,
                    should_reupload=True,
                    reason="missing_remote_digest",
                    pre_key_count=0,
                )
            raise ValueError(
                f"signal digest iq failed ({error.get('code')}: {error.get('text')})"
            )
        if response.attrs.get("type") != WA_IQ_TYPES["RESULT"]:
            response_type = response.attrs.get("type", "unknown")
            raise ValueError(f"invalid signal digest response type: {response_type}")

        digest = self._parse_digest_payload(response)
        expected_type = SIGNAL_KEY_BUNDLE_TYPE_BYTES[0]
        if digest.key_bundle_type != expected_type:
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=False,
                reason="unsupported_key_bundle_type",
                pre_key_count=len(digest.pre_key_ids),
            )

        if context is not None:
            registration_info: RegistrationInfo | None = context.registration_info
            signed_pre_key: SignedPreKeyRecord | None = context.signed_pre_key
        else:
            registration_info, signed_pre_key = await asyncio.gather(
                self._signal_store.get_registration_info(),
                self._signal_store.get_signed_pre_key(),
            )
        if registration_info is None or signed_pre_key is None:
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=False,
                reason="missing_local_state",
                pre_key_count=len(digest.pre_key_ids),
            )
        if registration_info.registration_id != digest.registration_id:
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=True,
                reason="registration_mismatch",
                pre_key_count=len(digest.pre_key_ids),
            )
        if not uint8_equal(
            to_raw_pub_key(registration_info.identity_key_pair.pub_key),
            to_raw_pub_key(digest.identity),
        ):
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=True,
                reason="identity_mismatch",
                pre_key_count=len(digest.pre_key_ids),
            )
        if (
            signed_pre_key.key_id != digest.signed_key_id
            or not uint8_equal(
                to_raw_pub_key(signed_pre_key.key_pair.pub_key),
                to_raw_pub_key(digest.signed_key_public_key),
            )
            or not uint8_equal(signed_pre_key.signature, digest.signed_key_signature)
        ):
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=True,
                reason="signed_prekey_mismatch",
                pre_key_count=len(digest.pre_key_ids),
            )

        pre_keys = await self._pre_key_store.get_pre_keys_by_id(
            list(digest.pre_key_ids)
        )
        chunks: list[bytes] = [
            to_raw_pub_key(registration_info.identity_key_pair.pub_key),
            to_raw_pub_key(signed_pre_key.key_pair.pub_key),
            signed_pre_key.signature,
        ]
        for pre_key in pre_keys:
            if pre_key is None:
                return SignalDigestValidationResult(
                    valid=False,
                    should_reupload=True,
                    reason="missing_local_prekey",
                    pre_key_count=len(digest.pre_key_ids),
                )
            chunks.append(to_raw_pub_key(pre_key.key_pair.pub_key))

        local_hash = sha1(chunks)[: len(digest.digest_hash)]
        if not uint8_equal(local_hash, digest.digest_hash):
            return SignalDigestValidationResult(
                valid=False,
                should_reupload=True,
                reason="hash_mismatch",
                pre_key_count=len(digest.pre_key_ids),
            )

        return SignalDigestValidationResult(
            valid=True,
            should_reupload=False,
            reason="ok",
            pre_key_count=len(digest.pre_key_ids),
        )

    def _parse_digest_payload(self, node: BinaryNode) -> _ParsedDigestPayload:
        digest_node = find_node_child(node, WA_NODE_TAGS["DIGEST"])
        if digest_node is None:
            raise ValueError("signal digest response missing digest node")
        registration_node = find_node_child(digest_node, WA_NODE_TAGS["REGISTRATION"])
        type_node = find_node_child(digest_node, WA_NODE_TAGS["TYPE"])
        identity_node = find_node_child(digest_node, WA_NODE_TAGS["IDENTITY"])
        signed_key_node = find_node_child(digest_node, WA_NODE_TAGS["SKEY"])
        list_node = find_node_child(digest_node, WA_NODE_TAGS["LIST"])
        hash_node = find_node_child(digest_node, WA_NODE_TAGS["HASH"])
        if (
            registration_node is None
            or type_node is None
            or identity_node is None
            or signed_key_node is None
            or list_node is None
            or hash_node is None
        ):
            raise ValueError("signal digest response is incomplete")

        signed_key_parts = [
            find_node_child(signed_key_node, WA_NODE_TAGS["ID"]),
            find_node_child(signed_key_node, WA_NODE_TAGS["VALUE"]),
            find_node_child(signed_key_node, WA_NODE_TAGS["SIGNATURE"]),
        ]
        signed_key_id_node = signed_key_parts[0]
        signed_key_value_node = signed_key_parts[1]
        signed_key_signature_node = signed_key_parts[2]
        if (
            signed_key_id_node is None
            or signed_key_value_node is None
            or signed_key_signature_node is None
        ):
            raise ValueError("signal digest response signed pre-key is incomplete")

        registration_id = parse_uint(
            decode_exact_length(
                registration_node.content,
                "signal digest registration",
                SIGNAL_REGISTRATION_ID_LENGTH,
            ),
            "signal digest registration",
        )
        key_bundle_type = parse_uint(
            decode_exact_length(
                type_node.content,
                "signal digest type",
                SIGNAL_KEY_BUNDLE_TYPE_LENGTH,
            ),
            "signal digest type",
        )
        identity = decode_exact_length(
            identity_node.content,
            "signal digest identity",
            SIGNAL_KEY_DATA_LENGTH,
        )
        signed_key_id = parse_uint(
            decode_exact_length(
                signed_key_id_node.content,
                "signal digest skey.id",
                SIGNAL_KEY_ID_LENGTH,
            ),
            "signal digest skey.id",
        )
        signed_key_public_key = decode_exact_length(
            signed_key_value_node.content,
            "signal digest skey.value",
            SIGNAL_KEY_DATA_LENGTH,
        )
        signed_key_signature = decode_exact_length(
            signed_key_signature_node.content,
            "signal digest skey.signature",
            SIGNAL_SIGNATURE_LENGTH,
        )
        list_children = get_node_children(list_node)
        pre_key_ids: list[int] = []
        for index, child in enumerate(list_children):
            pre_key_ids.append(
                parse_uint(
                    decode_exact_length(
                        child.content,
                        f"signal digest list[{index}]",
                        SIGNAL_KEY_ID_LENGTH,
                    ),
                    f"signal digest list[{index}]",
                )
            )
        digest_hash = decode_node_content_base64_or_bytes(
            hash_node.content, "signal digest hash"
        )

        return _ParsedDigestPayload(
            registration_id=registration_id,
            key_bundle_type=key_bundle_type,
            identity=identity,
            signed_key_id=signed_key_id,
            signed_key_public_key=signed_key_public_key,
            signed_key_signature=signed_key_signature,
            pre_key_ids=tuple(pre_key_ids),
            digest_hash=digest_hash,
        )
