"""Port of ``src/signal/api/__tests__/api.test.ts``."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from zapy._crypto import sha1
from zapy._infra.log import Logger, create_noop_logger
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._signal.api import (
    SIGNAL_KEY_BUNDLE_TYPE_BYTES,
    SIGNAL_KEY_DATA_LENGTH,
    SIGNAL_KEY_ID_LENGTH,
    SIGNAL_REGISTRATION_ID_LENGTH,
    SIGNAL_SIGNATURE_LENGTH,
    SignalDeviceListEntry,
    SignalDeviceSyncApi,
    SignalDigestPrefetchedLocalKeyBundle,
    SignalDigestSyncApi,
    SignalIdentitySyncApi,
    SignalLidSyncError,
    SignalLidSyncResult,
    SignalMissingPreKeysDeviceTarget,
    SignalMissingPreKeysSyncApi,
    SignalMissingPreKeysTarget,
    SignalMissingPreKeysUserDevices,
    SignalMissingPreKeysUserError,
    SignalRotateKeyApi,
    SignalUserJidPair,
    SignalSessionKeyBundleError,
    SignalSessionKeyBundleSuccess,
    SignalSessionKeyBundleTarget,
    SignalSessionSyncApi,
    decode_exact_length,
    parse_uint,
)
from zapy._signal.api.identity_sync import _parse_signal_address_from_jid
from zapy._signal.registration import (
    generate_pre_key_pair,
    generate_registration_info,
    generate_signed_pre_key,
)
from zapy._signal.types import PreKeyRecord, RegistrationInfo, SignedPreKeyRecord
from zapy._store.memory.device_list import WaDeviceListMemoryStore
from zapy._store.memory.identity import WaIdentityMemoryStore
from zapy._store.memory.pre_key import WaPreKeyMemoryStore
from zapy._store.memory.signal import WaSignalMemoryStore
from zapy._store.contracts.device_list import WaDeviceListSnapshot
from zapy._transport.types import BinaryNode
from zapy._util.bytes import concat_bytes, int_to_bytes


def _make_bytes(length: int, seed: int = 0) -> bytes:
    return bytes((seed + index) & 0xFF for index in range(length))


def _iq_result(content: list[BinaryNode] | None) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={"type": WA_IQ_TYPES["RESULT"]},
        content=content,
    )


class _RecordingLogger:
    """Logger capturing debug/warn messages for assertions."""

    def __init__(self) -> None:
        self.debugs: list[str] = []
        self.warns: list[tuple[str, dict[str, Any]]] = []

    @property
    def level(self) -> str:
        return "debug"

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.debugs.append(message)

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        self.warns.append((message, dict(context or {})))

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        return None

    def child(self, bindings: dict[str, Any], level: str | None = None) -> Logger:
        return self


def _logger_with_debugs() -> _RecordingLogger:
    return _RecordingLogger()


async def test_signal_lid_sync_skips_malformed_user_node() -> None:
    # the server answers an invalid contact with `<user jid='undefined'>` +
    # `<contact type='invalid'>`; the good users in the same batch must survive
    logger = _logger_with_debugs()

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "undefined"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "invalid"},
                                        )
                                    ],
                                ),
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511999999999@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={"val": "123456789@lid"},
                                        ),
                                    ],
                                ),
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=logger, query=query)

    result = await api.query_lids_by_phone_jids(
        ["000000000000000@s.whatsapp.net", "5511999999999@s.whatsapp.net"]
    )

    assert result == [
        SignalLidSyncResult(
            queried_jid="000000000000000@s.whatsapp.net",
            phone_jid="000000000000000@s.whatsapp.net",
            lid_jid=None,
            exists=False,
            invalid=False,
            status="unanswered",
        ),
        SignalLidSyncResult(
            queried_jid="5511999999999@s.whatsapp.net",
            phone_jid="5511999999999@s.whatsapp.net",
            lid_jid="123456789@lid",
            exists=True,
            invalid=False,
            status="in",
        ),
    ]
    assert "signal lid sync skipping user node with invalid jid" in logger.debugs


async def test_signal_lid_sync_flags_server_rejected_number() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "undefined"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "invalid"},
                                            content="+173010275315715",
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.query_lids_by_phone_jids(["173010275315715@s.whatsapp.net"])
    assert result == [
        SignalLidSyncResult(
            queried_jid="173010275315715@s.whatsapp.net",
            phone_jid="173010275315715@s.whatsapp.net",
            lid_jid=None,
            exists=False,
            invalid=True,
            status="invalid",
        )
    ]


async def test_resolve_user_jid_pair_from_cache_without_usync() -> None:
    device_list_store = WaDeviceListMemoryStore(60_000)
    try:
        await device_list_store.upsert_user_devices_batch(
            [
                WaDeviceListSnapshot(
                    user_jid="5511999999999@s.whatsapp.net",
                    device_jids=[],
                    updated_at_ms=int(time.time() * 1000),
                    alt_user_jid="123456789@lid",
                )
            ]
        )

        async def query(
            node: BinaryNode, timeout_ms: float | None = None
        ) -> BinaryNode:
            raise AssertionError("usync must not run on a cache hit")

        api = SignalDeviceSyncApi(
            logger=create_noop_logger(),
            query=query,
            device_list_store=device_list_store,
        )

        assert await api.resolve_user_jid_pair(
            "5511999999999@s.whatsapp.net"
        ) == SignalUserJidPair(
            lid_jid="123456789@lid", pn_jid="5511999999999@s.whatsapp.net"
        )
        assert await api.resolve_user_jid_pair("123456789@lid") == (
            SignalUserJidPair(
                lid_jid="123456789@lid", pn_jid="5511999999999@s.whatsapp.net"
            )
        )
    finally:
        await device_list_store.destroy()


async def test_resolve_user_jid_pair_falls_back_to_usync() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511982905991@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={"val": "53979165777985@lid"},
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                            content="+551182905991",
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    # queried without the BR 9th digit -> lid resolves and pn comes back corrected
    assert await api.resolve_user_jid_pair(
        "551182905991@s.whatsapp.net"
    ) == SignalUserJidPair(
        lid_jid="53979165777985@lid", pn_jid="5511982905991@s.whatsapp.net"
    )


async def test_resolve_user_jid_pair_degrades_on_misses_and_failures() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        raise ValueError("usync down")

    failing = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    # usync failure -> pn passthrough, no lid
    assert await failing.resolve_user_jid_pair(
        "5511999999999@s.whatsapp.net"
    ) == SignalUserJidPair(lid_jid=None, pn_jid="5511999999999@s.whatsapp.net")
    # lid input has no reverse lookup; without a cache hit the pn stays null
    assert await failing.resolve_user_jid_pair("123456789@lid") == SignalUserJidPair(
        lid_jid="123456789@lid", pn_jid=None
    )
    # neither pn nor lid form
    assert await failing.resolve_user_jid_pair("123-456@g.us") == SignalUserJidPair(
        lid_jid=None, pn_jid=None
    )


async def test_signal_lid_sync_exposes_corrected_number() -> None:
    # real captured response: the server collapses the two queried forms into one
    # `<user>` with the canonical jid (with the 9) and echoes both queried numbers
    # as `<contact type='in'>`. Both inputs must resolve, and phoneJid is corrected.
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511982905991@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={
                                                "country_code": "BR",
                                                "val": "53979165777985@lid",
                                            },
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                            content="+5511982905991",
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                            content="+551182905991",
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.query_lids_by_phone_jids(
        ["551182905991@s.whatsapp.net", "5511982905991@s.whatsapp.net"]
    )
    assert result == [
        SignalLidSyncResult(
            # queried without the 9 -> corrected to the registered form
            queried_jid="551182905991@s.whatsapp.net",
            phone_jid="5511982905991@s.whatsapp.net",
            lid_jid="53979165777985@lid",
            exists=True,
            invalid=False,
            status="in",
        ),
        SignalLidSyncResult(
            queried_jid="5511982905991@s.whatsapp.net",
            phone_jid="5511982905991@s.whatsapp.net",
            lid_jid="53979165777985@lid",
            exists=True,
            invalid=False,
            status="in",
        ),
    ]


def test_signal_api_codec_decodes_exact_lengths_and_unsigned_ints() -> None:
    assert decode_exact_length(bytes([0x01, 0x02, 0x03]), "field", 3) == bytes(
        [0x01, 0x02, 0x03]
    )

    assert parse_uint(bytes([0xFF]), "one") == 255
    assert parse_uint(bytes([0x12, 0x34]), "two") == 0x1234
    assert parse_uint(bytes([0x01, 0x02, 0x03]), "three") == 0x010203
    assert parse_uint(bytes([0x01, 0x02, 0x03, 0x04]), "four") == 0x01020304

    with pytest.raises(ValueError, match="must be 2 bytes"):
        decode_exact_length(bytes([1]), "field", 2)
    with pytest.raises(ValueError, match="invalid byte length"):
        parse_uint(bytes([1, 2, 3, 4, 5]), "five")


def _build_digest_node(
    registration_id: int,
    identity: bytes,
    signed_key_id: int,
    signed_key_public: bytes,
    signed_key_signature: bytes,
    pre_key_ids: list[int],
    digest_hash: bytes,
    key_bundle_type: bytes = SIGNAL_KEY_BUNDLE_TYPE_BYTES,
) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["DIGEST"],
        attrs={},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["REGISTRATION"],
                attrs={},
                content=int_to_bytes(SIGNAL_REGISTRATION_ID_LENGTH, registration_id),
            ),
            BinaryNode(tag=WA_NODE_TAGS["TYPE"], attrs={}, content=key_bundle_type),
            BinaryNode(tag=WA_NODE_TAGS["IDENTITY"], attrs={}, content=identity),
            BinaryNode(
                tag=WA_NODE_TAGS["SKEY"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ID"],
                        attrs={},
                        content=int_to_bytes(SIGNAL_KEY_ID_LENGTH, signed_key_id),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["VALUE"],
                        attrs={},
                        content=signed_key_public,
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["SIGNATURE"],
                        attrs={},
                        content=signed_key_signature,
                    ),
                ],
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["LIST"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ID"],
                        attrs={},
                        content=int_to_bytes(SIGNAL_KEY_ID_LENGTH, key_id),
                    )
                    for key_id in pre_key_ids
                ],
            ),
            BinaryNode(tag=WA_NODE_TAGS["HASH"], attrs={}, content=digest_hash),
        ],
    )


async def test_signal_digest_api_validates_key_bundle_hash() -> None:
    signal_store = WaSignalMemoryStore()
    pre_key_store = WaPreKeyMemoryStore()
    registration = generate_registration_info()
    signed_pre_key = generate_signed_pre_key(3, registration.identity_key_pair.priv_key)
    pre_keys = [generate_pre_key_pair(10), generate_pre_key_pair(11)]

    await signal_store.set_registration_info(registration)
    await signal_store.set_signed_pre_key(signed_pre_key)
    for record in pre_keys:
        await pre_key_store.put_pre_key(record)

    digest_hash = sha1(
        concat_bytes(
            [
                registration.identity_key_pair.pub_key,
                signed_pre_key.key_pair.pub_key,
                signed_pre_key.signature,
                *[record.key_pair.pub_key for record in pre_keys],
            ]
        )
    )[:20]

    digest_node = _build_digest_node(
        registration.registration_id,
        registration.identity_key_pair.pub_key,
        signed_pre_key.key_id,
        signed_pre_key.key_pair.pub_key,
        signed_pre_key.signature,
        [record.key_id for record in pre_keys],
        digest_hash,
    )

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result([digest_node])

    digest_api = SignalDigestSyncApi(
        logger=create_noop_logger(),
        signal_store=signal_store,
        pre_key_store=pre_key_store,
        query=query,
    )
    valid = await digest_api.validate_local_key_bundle()
    assert valid.valid is True
    assert valid.reason == "ok"
    assert valid.pre_key_count == 2

    mismatch_node = BinaryNode(
        tag=WA_NODE_TAGS["DIGEST"],
        attrs={},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["REGISTRATION"],
                attrs={},
                content=int_to_bytes(
                    SIGNAL_REGISTRATION_ID_LENGTH, registration.registration_id + 1
                ),
            ),
            *(digest_node.content[1:] if isinstance(digest_node.content, list) else []),
        ],
    )

    async def mismatch_query(
        node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return _iq_result([mismatch_node])

    mismatch_api = SignalDigestSyncApi(
        logger=create_noop_logger(),
        signal_store=signal_store,
        pre_key_store=pre_key_store,
        query=mismatch_query,
    )
    mismatch = await mismatch_api.validate_local_key_bundle()
    assert mismatch.valid is False
    assert mismatch.should_reupload is True
    assert mismatch.reason == "registration_mismatch"


class _ExplodingSignalStore(WaSignalMemoryStore):
    """Signal store that must not be read when the bundle is prefetched."""

    async def get_registration_info(self) -> RegistrationInfo | None:
        raise AssertionError(
            "get_registration_info should not be called with prefetched context"
        )

    async def get_signed_pre_key(self) -> SignedPreKeyRecord | None:
        raise AssertionError(
            "get_signed_pre_key should not be called with prefetched context"
        )


class _FixedPreKeyStore(WaPreKeyMemoryStore):
    """Pre-key store serving one fixed record."""

    def __init__(self, record: PreKeyRecord) -> None:
        super().__init__()
        self._record = record

    async def get_pre_keys_by_id(self, key_ids: list[int]) -> list[PreKeyRecord | None]:
        return [
            self._record if key_id == self._record.key_id else None
            for key_id in key_ids
        ]


async def test_signal_digest_api_accepts_prefetched_bundle() -> None:
    registration = generate_registration_info()
    signed_pre_key = generate_signed_pre_key(6, registration.identity_key_pair.priv_key)
    pre_key = generate_pre_key_pair(21)
    digest_hash = sha1(
        concat_bytes(
            [
                registration.identity_key_pair.pub_key,
                signed_pre_key.key_pair.pub_key,
                signed_pre_key.signature,
                pre_key.key_pair.pub_key,
            ]
        )
    )[:20]

    digest_node = _build_digest_node(
        registration.registration_id,
        registration.identity_key_pair.pub_key,
        signed_pre_key.key_id,
        signed_pre_key.key_pair.pub_key,
        signed_pre_key.signature,
        [pre_key.key_id],
        digest_hash,
    )

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result([digest_node])

    digest_api = SignalDigestSyncApi(
        logger=create_noop_logger(),
        query=query,
        signal_store=_ExplodingSignalStore(),
        pre_key_store=_FixedPreKeyStore(pre_key),
    )

    valid = await digest_api.validate_local_key_bundle(
        SignalDigestPrefetchedLocalKeyBundle(
            registration_info=registration, signed_pre_key=signed_pre_key
        )
    )
    assert valid.valid is True


def _device_sync_response(device_entries: list[BinaryNode]) -> BinaryNode:
    return _iq_result(
        [
            BinaryNode(
                tag=WA_NODE_TAGS["USYNC"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["LIST"],
                        attrs={},
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["USER"],
                                attrs={"jid": "5511999999999@s.whatsapp.net"},
                                content=[
                                    BinaryNode(
                                        tag=WA_NODE_TAGS["DEVICES"],
                                        attrs={},
                                        content=[
                                            BinaryNode(
                                                tag="device-list",
                                                attrs={},
                                                content=device_entries,
                                            )
                                        ],
                                    )
                                ],
                            )
                        ],
                    )
                ],
            )
        ]
    )


async def test_signal_device_sync_parses_and_reuses_cache() -> None:
    device_list_store = WaDeviceListMemoryStore(60_000)
    query_calls = 0

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        nonlocal query_calls
        query_calls += 1
        return _device_sync_response(
            [
                BinaryNode(tag="device", attrs={"id": "0"}),
                BinaryNode(tag="device", attrs={"id": "1"}),
                BinaryNode(tag="device", attrs={"id": "1"}),
                BinaryNode(tag="device", attrs={"id": "bad"}),
            ]
        )

    try:
        api = SignalDeviceSyncApi(
            logger=create_noop_logger(),
            device_list_store=device_list_store,
            query=query,
        )

        first = await api.sync_device_list(["5511999999999@s.whatsapp.net"])
        assert len(first) == 1
        assert list(first[0].device_jids) == [
            "5511999999999@s.whatsapp.net",
            "5511999999999:1@s.whatsapp.net",
        ]

        second = await api.sync_device_list(["5511999999999@s.whatsapp.net"])
        assert len(second) == 1
        assert query_calls == 1
    finally:
        await device_list_store.destroy()


async def test_signal_device_sync_deduplicates_concurrent_calls() -> None:
    device_list_store = WaDeviceListMemoryStore(60_000)
    query_calls = 0

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        nonlocal query_calls
        query_calls += 1
        # simulate network delay so concurrent calls overlap
        await asyncio.sleep(0.02)
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511888888888@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["DEVICES"],
                                            attrs={},
                                            content=[
                                                BinaryNode(
                                                    tag="device-list",
                                                    attrs={},
                                                    content=[
                                                        BinaryNode(
                                                            tag="device",
                                                            attrs={"id": "0"},
                                                        ),
                                                        BinaryNode(
                                                            tag="device",
                                                            attrs={"id": "2"},
                                                        ),
                                                    ],
                                                )
                                            ],
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    try:
        api = SignalDeviceSyncApi(
            logger=create_noop_logger(),
            device_list_store=device_list_store,
            query=query,
        )

        results = await asyncio.gather(
            api.sync_device_list(["5511888888888@s.whatsapp.net"]),
            api.sync_device_list(["5511888888888@s.whatsapp.net"]),
            api.sync_device_list(["5511888888888@s.whatsapp.net"]),
        )

        assert query_calls == 1, "should issue only one server query"
        for result in results:
            assert len(result) == 1
            assert list(result[0].device_jids) == [
                "5511888888888@s.whatsapp.net",
                "5511888888888:2@s.whatsapp.net",
            ]
    finally:
        await device_list_store.destroy()


async def test_signal_device_sync_preserves_omitted_users() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _device_sync_response([BinaryNode(tag="device", attrs={"id": "0"})])

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    synced = await api.sync_device_list(
        ["5511999999999@s.whatsapp.net", "5511888888888@s.whatsapp.net"]
    )
    assert synced == [
        SignalDeviceListEntry(
            jid="5511999999999@s.whatsapp.net",
            device_jids=["5511999999999@s.whatsapp.net"],
        ),
        SignalDeviceListEntry(jid="5511888888888@s.whatsapp.net", device_jids=[]),
    ]


async def test_signal_device_sync_resolves_lids_and_returns_exists() -> None:
    captured: list[BinaryNode] = []

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        captured.append(node)
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511999999999@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={"val": "123456789@lid"},
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.query_lids_by_phone_jids(
        ["5511999999999@s.whatsapp.net", "5511888888888@s.whatsapp.net"]
    )
    assert result == [
        SignalLidSyncResult(
            queried_jid="5511999999999@s.whatsapp.net",
            phone_jid="5511999999999@s.whatsapp.net",
            lid_jid="123456789@lid",
            exists=True,
            invalid=False,
            status="in",
        ),
        SignalLidSyncResult(
            queried_jid="5511888888888@s.whatsapp.net",
            phone_jid="5511888888888@s.whatsapp.net",
            lid_jid=None,
            exists=False,
            invalid=False,
            status="unanswered",
        ),
    ]

    assert captured, "expected captured lid sync request content"
    request = captured[0]
    assert isinstance(request.content, list)
    request_content = request.content
    usync_node = request_content[0]
    assert usync_node.tag == WA_NODE_TAGS["USYNC"]
    assert isinstance(usync_node.content, list)
    query_node = next(
        entry for entry in usync_node.content if entry.tag == WA_NODE_TAGS["QUERY"]
    )
    assert isinstance(query_node.content, list)
    assert query_node.content[0].tag == WA_NODE_TAGS["CONTACT"]
    assert query_node.content[1].tag == WA_NODE_TAGS["LID"]

    list_node = next(
        entry for entry in usync_node.content if entry.tag == WA_NODE_TAGS["LIST"]
    )
    assert isinstance(list_node.content, list)
    assert len(list_node.content) == 2
    assert isinstance(list_node.content[0].content, list)
    first_children = list_node.content[0].content
    assert isinstance(first_children, list)
    assert first_children[0].tag == WA_NODE_TAGS["CONTACT"]


async def test_signal_device_sync_marks_exists_false_for_out() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511888888888@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "out"},
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.query_lids_by_phone_jids(["5511888888888@s.whatsapp.net"])
    assert result == [
        SignalLidSyncResult(
            queried_jid="5511888888888@s.whatsapp.net",
            phone_jid="5511888888888@s.whatsapp.net",
            lid_jid=None,
            exists=False,
            invalid=False,
            status="out",
        )
    ]


async def test_signal_device_sync_lid_error_preserves_contact_existence() -> None:
    logger = _logger_with_debugs()

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511999999999@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={},
                                            content=[
                                                BinaryNode(
                                                    tag=WA_NODE_TAGS["ERROR"],
                                                    attrs={
                                                        "code": "404",
                                                        "text": "not-found",
                                                    },
                                                )
                                            ],
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=logger, query=query)

    result = await api.query_lids_by_phone_jids(["5511999999999@s.whatsapp.net"])
    assert result == [
        SignalLidSyncResult(
            queried_jid="5511999999999@s.whatsapp.net",
            phone_jid="5511999999999@s.whatsapp.net",
            lid_jid=None,
            exists=True,
            invalid=False,
            status="in",
            error=SignalLidSyncError(code="404", text="not-found"),
        )
    ]
    assert len(logger.warns) == 1
    assert logger.warns[0][0] == "signal lid sync user errors"
    assert logger.warns[0][1]["droppedCount"] == 1


async def test_signal_device_sync_contact_error_forces_exists_false() -> None:
    logger = _logger_with_debugs()

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "5511999999999@s.whatsapp.net"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={},
                                            content=[
                                                BinaryNode(
                                                    tag=WA_NODE_TAGS["ERROR"],
                                                    attrs={
                                                        "code": "500",
                                                        "text": "lookup-failed",
                                                    },
                                                )
                                            ],
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={"val": "123456789@lid"},
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=logger, query=query)

    result = await api.query_lids_by_phone_jids(["5511999999999@s.whatsapp.net"])
    assert result == [
        SignalLidSyncResult(
            queried_jid="5511999999999@s.whatsapp.net",
            phone_jid="5511999999999@s.whatsapp.net",
            lid_jid="123456789@lid",
            exists=False,
            invalid=False,
            status="error",
            error=SignalLidSyncError(code="500", text="lookup-failed"),
        )
    ]
    assert len(logger.warns) == 1
    assert logger.warns[0][0] == "signal lid sync contact error"


async def test_signal_device_sync_maps_response_by_pn_jid() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={
                                        "jid": "123456789@lid",
                                        "pn_jid": "5511999999999@s.whatsapp.net",
                                    },
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["CONTACT"],
                                            attrs={"type": "in"},
                                        ),
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["LID"],
                                            attrs={"val": "123456789@lid"},
                                        ),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.query_lids_by_phone_jids(["5511999999999@s.whatsapp.net"])
    assert result == [
        SignalLidSyncResult(
            queried_jid="5511999999999@s.whatsapp.net",
            phone_jid="5511999999999@s.whatsapp.net",
            lid_jid="123456789@lid",
            exists=True,
            invalid=False,
            status="in",
        )
    ]


async def test_signal_device_sync_maps_hosted_lid_response() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["USYNC"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["LIST"],
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["USER"],
                                    attrs={"jid": "6116570308623@hosted.lid"},
                                    content=[
                                        BinaryNode(
                                            tag=WA_NODE_TAGS["DEVICES"],
                                            attrs={},
                                            content=[
                                                BinaryNode(
                                                    tag="device-list",
                                                    attrs={},
                                                    content=[
                                                        BinaryNode(
                                                            tag="device",
                                                            attrs={"id": "99"},
                                                        )
                                                    ],
                                                )
                                            ],
                                        )
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalDeviceSyncApi(logger=create_noop_logger(), query=query)

    result = await api.sync_device_list(["6116570308623@lid"])
    assert len(result) == 1
    assert result[0].jid == "6116570308623@lid"
    assert list(result[0].device_jids) == ["6116570308623:99@hosted.lid"]


async def test_signal_identity_sync_parses_and_stores_remote_identities() -> None:
    identity_store = WaIdentityMemoryStore()
    logger = _logger_with_debugs()

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "5511999999999:1@s.whatsapp.net"},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["IDENTITY"],
                                    attrs={},
                                    content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, 1),
                                ),
                                BinaryNode(
                                    tag=WA_NODE_TAGS["TYPE"],
                                    attrs={},
                                    content=SIGNAL_KEY_BUNDLE_TYPE_BYTES,
                                ),
                            ],
                        ),
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "5511888888888@s.whatsapp.net"},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["ERROR"],
                                    attrs={"code": "404", "text": "not found"},
                                )
                            ],
                        ),
                    ],
                )
            ]
        )

    api = SignalIdentitySyncApi(
        logger=logger, identity_store=identity_store, query=query
    )

    result = await api.sync_identity_keys(
        ["5511999999999:1@s.whatsapp.net", "5511888888888@s.whatsapp.net"]
    )
    assert len(result) == 1
    assert result[0].jid == "5511999999999:1@s.whatsapp.net"
    assert len(result[0].identity) == 32
    assert result[0].type == SIGNAL_KEY_BUNDLE_TYPE_BYTES[0]

    persisted = await identity_store.get_remote_identity(
        _parse_signal_address_from_jid("5511999999999:1@s.whatsapp.net")
    )
    assert persisted is not None
    assert len(persisted) == 33


async def test_signal_identity_sync_maps_hosted_lid_response() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "6116570308623:99@hosted.lid"},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["IDENTITY"],
                                    attrs={},
                                    content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, 9),
                                ),
                                BinaryNode(
                                    tag=WA_NODE_TAGS["TYPE"],
                                    attrs={},
                                    content=SIGNAL_KEY_BUNDLE_TYPE_BYTES,
                                ),
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalIdentitySyncApi(logger=create_noop_logger(), query=query)

    result = await api.sync_identity_keys(["6116570308623:99@lid"])
    assert len(result) == 1
    assert result[0].jid == "6116570308623:99@lid"
    assert len(result[0].identity) == 32


def _bundle_device_node(
    device_id: str,
    registration_id: int,
    seed: int,
    *,
    signed_key_id: int = 7,
    with_one_time_key: bool = True,
    with_device_identity: bool = True,
) -> BinaryNode:
    children: list[BinaryNode] = [
        BinaryNode(
            tag=WA_NODE_TAGS["REGISTRATION"],
            attrs={},
            content=int_to_bytes(SIGNAL_REGISTRATION_ID_LENGTH, registration_id),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["IDENTITY"],
            attrs={},
            content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, seed),
        ),
        BinaryNode(
            tag=WA_NODE_TAGS["SKEY"],
            attrs={},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["ID"],
                    attrs={},
                    content=int_to_bytes(SIGNAL_KEY_ID_LENGTH, signed_key_id),
                ),
                BinaryNode(
                    tag=WA_NODE_TAGS["VALUE"],
                    attrs={},
                    content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, seed + 1),
                ),
                BinaryNode(
                    tag=WA_NODE_TAGS["SIGNATURE"],
                    attrs={},
                    content=_make_bytes(SIGNAL_SIGNATURE_LENGTH, seed + 2),
                ),
            ],
        ),
    ]
    if with_one_time_key:
        children.append(
            BinaryNode(
                tag=WA_NODE_TAGS["KEY"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ID"],
                        attrs={},
                        content=int_to_bytes(SIGNAL_KEY_ID_LENGTH, 9),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["VALUE"],
                        attrs={},
                        content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, seed + 3),
                    ),
                ],
            )
        )
    if with_device_identity:
        children.append(
            BinaryNode(
                tag=WA_NODE_TAGS["DEVICE_IDENTITY"],
                attrs={},
                content=_make_bytes(12, seed + 4),
            )
        )
    return BinaryNode(
        tag=WA_NODE_TAGS["DEVICE"], attrs={"id": device_id}, content=children
    )


def _session_user_node(
    jid: str, registration_id: int, seed: int, *, signed_key_id: int = 8
) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["USER"],
        attrs={"jid": jid},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["REGISTRATION"],
                attrs={},
                content=int_to_bytes(SIGNAL_REGISTRATION_ID_LENGTH, registration_id),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["IDENTITY"],
                attrs={},
                content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, seed),
            ),
            BinaryNode(
                tag=WA_NODE_TAGS["SKEY"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ID"],
                        attrs={},
                        content=int_to_bytes(SIGNAL_KEY_ID_LENGTH, signed_key_id),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["VALUE"],
                        attrs={},
                        content=_make_bytes(SIGNAL_KEY_DATA_LENGTH, seed + 1),
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["SIGNATURE"],
                        attrs={},
                        content=_make_bytes(SIGNAL_SIGNATURE_LENGTH, seed + 2),
                    ),
                ],
            ),
        ],
    )


async def test_signal_missing_prekeys_parses_bundles_and_errors() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "5511999999999@s.whatsapp.net"},
                            content=[
                                _bundle_device_node("1", 123, 1),
                            ],
                        ),
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "5511888888888@s.whatsapp.net"},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["ERROR"],
                                    attrs={"code": "406", "text": "bad key"},
                                )
                            ],
                        ),
                    ],
                )
            ]
        )

    api = SignalMissingPreKeysSyncApi(logger=create_noop_logger(), query=query)

    result = await api.fetch_missing_pre_keys(
        [
            SignalMissingPreKeysTarget(
                user_jid="5511999999999@s.whatsapp.net",
                devices=(
                    SignalMissingPreKeysDeviceTarget(device_id=1, registration_id=123),
                ),
            ),
            SignalMissingPreKeysTarget(
                user_jid="5511888888888@s.whatsapp.net",
                devices=(
                    SignalMissingPreKeysDeviceTarget(device_id=0, registration_id=456),
                ),
            ),
        ]
    )

    assert len(result) == 2
    first = result[0]
    assert isinstance(first, SignalMissingPreKeysUserDevices)
    assert len(first.devices) == 1
    assert first.devices[0].device_jid == "5511999999999:1@s.whatsapp.net"
    assert first.devices[0].bundle.signed_key.id == 7
    assert first.devices[0].bundle.one_time_key is not None
    assert first.devices[0].bundle.one_time_key.id == 9
    assert first.devices[0].device_identity is not None
    assert len(first.devices[0].device_identity) == 12

    second = result[1]
    assert isinstance(second, SignalMissingPreKeysUserError)
    assert second.error_code == 406
    assert second.error_text == "bad key"


async def test_signal_missing_prekeys_maps_hosted_lid_user() -> None:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "6116570308623@hosted.lid"},
                            content=[
                                _bundle_device_node(
                                    "99",
                                    987,
                                    4,
                                    signed_key_id=33,
                                    with_one_time_key=False,
                                    with_device_identity=False,
                                ),
                            ],
                        )
                    ],
                )
            ]
        )

    api = SignalMissingPreKeysSyncApi(logger=create_noop_logger(), query=query)

    result = await api.fetch_missing_pre_keys(
        [
            SignalMissingPreKeysTarget(
                user_jid="6116570308623@lid",
                devices=(
                    SignalMissingPreKeysDeviceTarget(device_id=99, registration_id=987),
                ),
            )
        ]
    )

    assert len(result) == 1
    first = result[0]
    assert isinstance(first, SignalMissingPreKeysUserDevices)
    assert len(first.devices) == 1
    assert first.devices[0].device_jid == "6116570308623:99@lid"
    assert first.devices[0].bundle.signed_key.id == 33


async def test_signal_session_sync_merges_duplicates_and_errors() -> None:
    captured: list[BinaryNode] = []

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        captured.append(node)
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[
                        _session_user_node("5511999999999:1@s.whatsapp.net", 777, 1),
                        BinaryNode(
                            tag=WA_NODE_TAGS["USER"],
                            attrs={"jid": "5511888888888@s.whatsapp.net"},
                            content=[
                                BinaryNode(
                                    tag=WA_NODE_TAGS["ERROR"],
                                    attrs={"code": "404", "text": "not found"},
                                )
                            ],
                        ),
                    ],
                )
            ]
        )

    api = SignalSessionSyncApi(logger=create_noop_logger(), query=query)

    result = await api.fetch_key_bundles(
        [
            SignalSessionKeyBundleTarget(
                jid="5511999999999:1@s.whatsapp.net", reason_identity=False
            ),
            SignalSessionKeyBundleTarget(
                jid="5511999999999:1@s.whatsapp.net", reason_identity=True
            ),
            SignalSessionKeyBundleTarget(jid="5511888888888@s.whatsapp.net"),
        ]
    )

    assert captured, "expected captured key bundle request content"
    request = captured[0]
    assert isinstance(request.content, list)
    request_nodes = request.content
    key_node = request_nodes[0]
    assert isinstance(key_node.content, list)
    request_users = [entry.attrs for entry in key_node.content]
    assert request_users == [
        {"jid": "5511999999999:1@s.whatsapp.net", "reason": "identity"},
        {"jid": "5511888888888@s.whatsapp.net"},
    ]

    assert len(result) == 2
    first = result[0]
    assert isinstance(first, SignalSessionKeyBundleSuccess)
    assert first.bundle.reg_id == 777
    assert first.bundle.signed_key.id == 8
    second = result[1]
    assert isinstance(second, SignalSessionKeyBundleError)
    assert second.error_code == "404"
    assert second.error_text == "not found"


async def test_signal_session_sync_maps_hosted_lid_response() -> None:
    requested_jid = "6116570308623:99@lid"
    response_jid = "6116570308623:99@hosted.lid"

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag=WA_NODE_TAGS["LIST"],
                    attrs={},
                    content=[_session_user_node(response_jid, 777, 1)],
                )
            ]
        )

    api = SignalSessionSyncApi(logger=create_noop_logger(), query=query)

    result = await api.fetch_key_bundle(SignalSessionKeyBundleTarget(jid=requested_jid))
    assert result.jid == response_jid
    assert result.bundle.reg_id == 777
    assert result.bundle.signed_key.id == 8


async def test_signal_rotate_key_uploads_and_maps_error_codes() -> None:
    store = WaSignalMemoryStore()
    registration = generate_registration_info()
    await store.set_registration_info(registration)
    await store.set_signed_pre_key(
        generate_signed_pre_key(4, registration.identity_key_pair.priv_key)
    )

    async def success_query(
        node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return _iq_result([])

    success_api = SignalRotateKeyApi(
        logger=create_noop_logger(), signal_store=store, query=success_query
    )

    success = await success_api.rotate_signed_pre_key()
    persisted_after_success = await store.get_signed_pre_key()
    assert success.should_digest_key is False
    assert persisted_after_success is not None
    assert persisted_after_success.key_id == 5

    async def conflict_query(
        node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return BinaryNode(
            tag=WA_NODE_TAGS["IQ"],
            attrs={"type": WA_IQ_TYPES["ERROR"]},
            content=[
                BinaryNode(
                    tag=WA_NODE_TAGS["ERROR"],
                    attrs={"code": "409", "text": "validation mismatch"},
                )
            ],
        )

    conflict_api = SignalRotateKeyApi(
        logger=create_noop_logger(), signal_store=store, query=conflict_query
    )
    conflict = await conflict_api.rotate_signed_pre_key()
    assert conflict.should_digest_key is True
    assert conflict.error_code == 409

    async def never_query(
        node: BinaryNode, timeout_ms: float | None = None
    ) -> BinaryNode:
        return _iq_result([])

    missing_registration_api = SignalRotateKeyApi(
        logger=create_noop_logger(),
        signal_store=WaSignalMemoryStore(),
        query=never_query,
    )
    with pytest.raises(ValueError, match="requires registration info"):
        await missing_registration_api.rotate_signed_pre_key()


_LID_SYNC_PHONE = "5511999999999@s.whatsapp.net"


def _lid_sync_usync(
    users: list[BinaryNode], protocol_errors: list[BinaryNode] | None = None
) -> BinaryNode:
    children: list[BinaryNode] = []
    if protocol_errors:
        children.append(BinaryNode(tag="result", attrs={}, content=protocol_errors))
    children.append(BinaryNode(tag=WA_NODE_TAGS["LIST"], attrs={}, content=users))
    return _iq_result(
        [BinaryNode(tag=WA_NODE_TAGS["USYNC"], attrs={}, content=children)]
    )


def _lid_sync_api(response: BinaryNode) -> SignalDeviceSyncApi:
    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return response

    return SignalDeviceSyncApi(logger=create_noop_logger(), query=query)


def _lid_sync_user(jid: str | None, children: list[BinaryNode] | None) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["USER"],
        attrs={"jid": jid} if jid is not None else {},
        content=children,
    )


_LID_SYNC_STATUS_CASES: list[tuple[str, list[BinaryNode], SignalLidSyncResult]] = [
    (
        "in",
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [
                    BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={"type": "in"}),
                    BinaryNode(tag=WA_NODE_TAGS["LID"], attrs={"val": "123456789@lid"}),
                ],
            )
        ],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid="123456789@lid",
            exists=True,
            invalid=False,
            status="in",
        ),
    ),
    (
        "out",
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={"type": "out"})],
            )
        ],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=False,
            status="out",
        ),
    ),
    (
        "invalid",
        [
            BinaryNode(
                tag=WA_NODE_TAGS["USER"],
                attrs={"jid": "undefined"},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["CONTACT"],
                        attrs={"type": "invalid"},
                        content="+5511999999999",
                    )
                ],
            )
        ],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=True,
            status="invalid",
        ),
    ),
    (
        "error from the contact node",
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [
                    BinaryNode(
                        tag=WA_NODE_TAGS["CONTACT"],
                        attrs={},
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["ERROR"],
                                attrs={"code": "500", "text": "lookup-failed"},
                            )
                        ],
                    )
                ],
            )
        ],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=False,
            status="error",
            error=SignalLidSyncError(code="500", text="lookup-failed"),
        ),
    ),
    (
        "error from the lid node",
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [
                    BinaryNode(
                        tag=WA_NODE_TAGS["LID"],
                        attrs={},
                        content=[
                            BinaryNode(
                                tag=WA_NODE_TAGS["ERROR"],
                                attrs={"code": "404", "text": "not-found"},
                            )
                        ],
                    )
                ],
            )
        ],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=False,
            status="error",
            error=SignalLidSyncError(code="404", text="not-found"),
        ),
    ),
    (
        "unanswered for a user node without contact or lid",
        [_lid_sync_user(_LID_SYNC_PHONE, None)],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=False,
            status="unanswered",
        ),
    ),
    (
        "unanswered for a number missing from the response",
        [],
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_PHONE,
            phone_jid=_LID_SYNC_PHONE,
            lid_jid=None,
            exists=False,
            invalid=False,
            status="unanswered",
        ),
    ),
]


async def test_signal_lid_sync_status_matrix() -> None:
    for name, users, expected in _LID_SYNC_STATUS_CASES:
        result = await _lid_sync_api(_lid_sync_usync(users)).query_lids_by_phone_jids(
            [_LID_SYNC_PHONE]
        )
        assert result == [expected], f"status case {name!r} failed"


async def test_signal_lid_sync_attaches_protocol_error_selectively() -> None:
    answered = "5511888888888@s.whatsapp.net"
    with_own_error = "5511777777777@s.whatsapp.net"
    response = _lid_sync_usync(
        [
            _lid_sync_user(
                answered,
                [
                    BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={"type": "in"}),
                    BinaryNode(tag=WA_NODE_TAGS["LID"], attrs={"val": "123456789@lid"}),
                ],
            ),
            _lid_sync_user(
                with_own_error,
                [
                    BinaryNode(
                        tag=WA_NODE_TAGS["CONTACT"],
                        attrs={},
                        content=[
                            BinaryNode(tag=WA_NODE_TAGS["ERROR"], attrs={"code": "500"})
                        ],
                    )
                ],
            ),
        ],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["CONTACT"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ERROR"],
                        attrs={
                            "code": "429",
                            "text": "rate-overlimit",
                            "backoff": "30",
                        },
                    )
                ],
            )
        ],
    )

    result = await _lid_sync_api(response).query_lids_by_phone_jids(
        [answered, with_own_error, _LID_SYNC_PHONE]
    )

    assert [(entry.status, entry.exists, entry.error) for entry in result] == [
        ("in", True, None),
        ("error", False, SignalLidSyncError(code="500")),
        (
            "unanswered",
            False,
            SignalLidSyncError(code="429", text="rate-overlimit", backoff_seconds=30),
        ),
    ]


async def test_signal_lid_sync_falls_back_to_protocol_error() -> None:
    response = _lid_sync_usync(
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [
                    BinaryNode(
                        tag=WA_NODE_TAGS["LID"],
                        attrs={},
                        content=[BinaryNode(tag=WA_NODE_TAGS["ERROR"], attrs={})],
                    )
                ],
            )
        ],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["LID"],
                attrs={},
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["ERROR"],
                        attrs={"code": "503", "backoff": "5"},
                    )
                ],
            )
        ],
    )

    result = await _lid_sync_api(response).query_lids_by_phone_jids([_LID_SYNC_PHONE])

    assert len(result) == 1
    assert result[0].status == "error"
    assert result[0].error == SignalLidSyncError(code="503", backoff_seconds=5)


_LID_SYNC_NO_JID_PHONE = "999999999999999@s.whatsapp.net"


def _lid_sync_no_jid_user(contact_type: str | None, echo: str | None) -> BinaryNode:
    return BinaryNode(
        tag=WA_NODE_TAGS["USER"],
        attrs={},
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["CONTACT"],
                attrs={} if contact_type is None else {"type": contact_type},
                content=echo,
            )
        ],
    )


def _lid_sync_no_jid_invalid_user(echo: str | None) -> BinaryNode:
    return _lid_sync_no_jid_user("invalid", echo)


async def test_signal_lid_sync_flags_invalid_without_jid() -> None:
    response = BinaryNode(
        tag=WA_NODE_TAGS["IQ"],
        attrs={
            "from": "s.whatsapp.net",
            "type": WA_IQ_TYPES["RESULT"],
            "id": "lid-sync-1",
        },
        content=[
            BinaryNode(
                tag=WA_NODE_TAGS["USYNC"],
                attrs={
                    "sid": "sid-1",
                    "index": "0",
                    "last": "true",
                    "mode": "query",
                    "context": "interactive",
                },
                content=[
                    BinaryNode(
                        tag="result",
                        attrs={},
                        content=[
                            BinaryNode(tag=WA_NODE_TAGS["LID"], attrs={}),
                            BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={}),
                        ],
                    ),
                    BinaryNode(
                        tag=WA_NODE_TAGS["LIST"],
                        attrs={},
                        content=[_lid_sync_no_jid_invalid_user("+999999999999999")],
                    ),
                ],
            )
        ],
    )

    result = await _lid_sync_api(response).query_lids_by_phone_jids(
        [_LID_SYNC_NO_JID_PHONE]
    )

    assert result == [
        SignalLidSyncResult(
            queried_jid=_LID_SYNC_NO_JID_PHONE,
            phone_jid=_LID_SYNC_NO_JID_PHONE,
            lid_jid=None,
            exists=False,
            invalid=True,
            status="invalid",
        )
    ]


async def test_signal_lid_sync_mixed_batch_with_and_without_jid() -> None:
    response = _lid_sync_usync(
        [
            _lid_sync_user(
                _LID_SYNC_PHONE,
                [
                    BinaryNode(tag=WA_NODE_TAGS["CONTACT"], attrs={"type": "in"}),
                    BinaryNode(tag=WA_NODE_TAGS["LID"], attrs={"val": "123456789@lid"}),
                ],
            ),
            _lid_sync_no_jid_invalid_user("+999999999999999"),
        ]
    )

    result = await _lid_sync_api(response).query_lids_by_phone_jids(
        [_LID_SYNC_PHONE, _LID_SYNC_NO_JID_PHONE]
    )

    assert [
        (entry.queried_jid, entry.status, entry.exists, entry.invalid)
        for entry in result
    ] == [
        (_LID_SYNC_PHONE, "in", True, False),
        (_LID_SYNC_NO_JID_PHONE, "invalid", False, True),
    ]


async def test_signal_lid_sync_ignores_no_jid_without_decodable_echo() -> None:
    logger = _logger_with_debugs()

    async def query(node: BinaryNode, timeout_ms: float | None = None) -> BinaryNode:
        return _lid_sync_usync(
            [
                _lid_sync_no_jid_invalid_user(None),
                _lid_sync_no_jid_invalid_user("+000000000000001"),
            ]
        )

    api = SignalDeviceSyncApi(logger=logger, query=query)

    result = await api.query_lids_by_phone_jids([_LID_SYNC_NO_JID_PHONE])

    assert len(result) == 1
    assert result[0].status == "unanswered"
    assert result[0].invalid is False
    assert "signal lid sync skipping user node with invalid jid" in logger.debugs


async def test_signal_lid_sync_contact_type_without_jid() -> None:
    for contact_type, status, exists in [
        ("out", "out", False),
        ("in", "in", True),
        (None, "unanswered", False),
    ]:
        response = _lid_sync_usync(
            [_lid_sync_no_jid_user(contact_type, "+999999999999999")]
        )

        result = await _lid_sync_api(response).query_lids_by_phone_jids(
            [_LID_SYNC_NO_JID_PHONE]
        )

        assert len(result) == 1
        assert result[0].queried_jid == _LID_SYNC_NO_JID_PHONE
        assert result[0].status == status
        assert result[0].exists is exists
        assert result[0].invalid is False
