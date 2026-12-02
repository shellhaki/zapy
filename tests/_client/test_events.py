"""Event-shape tests for ``zapy._client.events`` (ports ``events.test.ts``).

Only the event-shape assertions are ported here, plus the ``account_sync``
dirty-bit handler case: the app-state mutation cases need the generated
``zapy._appstate.spec`` tables, owned by a sibling worker and not landed yet.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from zapy._client.events.abprops import parse_ab_props_iq_result
from zapy._client.events.business import parse_business_notification_events
from zapy._client.events.call import parse_call_node
from zapy._client.events.chatstate import parse_chatstate_node
from zapy._client.events.devices import parse_device_notification
from zapy._client.events.dirty import WaDirtyBit, handle_dirty_bits
from zapy._client.events.group import (
    parse_group_notification_events,
    parse_participants,
)
from zapy._client.events.identity import parse_identity_change_notification
from zapy._client.events.incoming import (
    IncomingFailureHandlerOptions,
    IncomingReceiptHandlerOptions,
    WaIncomingFailureEvent,
    WaIncomingReceiptEvent,
    build_inbound_ack,
    create_incoming_base_event,
    create_incoming_failure_handler,
    create_incoming_receipt_handler,
    create_unhandled_incoming_node_event,
)
from zapy._client.events.mex_notification import parse_mex_notification
from zapy._client.events.offline import parse_offline_thread_metadata
from zapy._client.events.picture import parse_picture_notification_events
from zapy._client.events.presence import parse_presence_node
from zapy._client.events.privacy import (
    WaBlocklistResult,
    WaPrivacyListEntry,
    parse_blocklist,
    parse_disallowed_list,
    parse_disallowed_list_update,
    parse_privacy_category_dhash,
    parse_privacy_settings,
)
from zapy._client.events.privacy_token import parse_privacy_token_notification
from zapy._client.events.receipt import (
    ReceiptTarget,
    aggregate_receipt_targets,
    extract_receipt_ids,
)
from zapy._client.events.registration import (
    ParsedAccountTakeoverNotice,
    ParsedRegistrationCode,
    parse_registration_notification,
)
from zapy._client.events.username import parse_own_username_notification
from zapy._proto import WAProto_pb2
from zapy._transport.types import BinaryNode


def _node(
    tag: str, attrs: dict[str, str] | None = None, content: Any = None
) -> BinaryNode:
    return BinaryNode(tag=tag, attrs=dict(attrs or {}), content=content)


class _NoopLogger:
    @property
    def level(self) -> str:
        return "trace"

    def trace(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def debug(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def info(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def warn(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def error(self, message: str, context: dict[str, Any] | None = None) -> None:
        pass

    def child(self, bindings: dict[str, Any], level: str | None = None) -> _NoopLogger:
        return self


def _logger() -> _NoopLogger:
    return _NoopLogger()


def test_group_notification_parses_supported_and_unsupported_actions() -> None:
    node = _node(
        "notification",
        {
            "type": "w:gp2",
            "id": "1",
            "from": "group@g.us",
            "participant": "owner@s.whatsapp.net",
            "t": "10",
        },
        [
            _node(
                "add",
                {},
                [
                    _node(
                        "participant", {"jid": "user@s.whatsapp.net", "type": "member"}
                    )
                ],
            ),
            _node("unsupported_action", {}),
        ],
    )
    parsed = parse_group_notification_events(node)
    assert len(parsed.events) == 1
    assert parsed.events[0].action == "add"
    assert len(parsed.unhandled) == 1
    assert "not_supported" in parsed.unhandled[0].reason


def test_group_non_group_notification_returns_empty() -> None:
    parsed = parse_group_notification_events(_node("notification", {"type": "other"}))
    assert parsed.events == []
    assert parsed.unhandled == []


def test_parse_participants_reads_optional_fields() -> None:
    parts = parse_participants(
        _node(
            "add",
            {},
            [
                _node(
                    "participant",
                    {
                        "jid": "u@s.whatsapp.net",
                        "type": "admin",
                        "lid": "1@lid",
                        "phone_number": "1@s.whatsapp.net",
                        "display_name": "U",
                        "username": "u",
                        "expiration": "60",
                    },
                )
            ],
        )
    )
    assert len(parts) == 1
    assert parts[0].jid == "u@s.whatsapp.net"
    assert parts[0].role == "admin"
    assert parts[0].lid_jid == "1@lid"
    assert parts[0].expiration_seconds == 60


def test_privacy_token_keeps_valid_entries_and_skips_malformed() -> None:
    parsed = parse_privacy_token_notification(
        _node(
            "notification",
            {},
            [
                _node(
                    "tokens",
                    {},
                    [
                        _node(
                            "token",
                            {"type": "trusted_contact", "t": "42"},
                            b"\x01\x02\x03",
                        ),
                        _node("token", {"type": "trusted_contact"}, b"\x09"),
                        _node("token", {"t": "99"}, b"\x09"),
                        _node(
                            "token", {"type": "trusted_contact", "t": "100"}, "invalid"
                        ),
                        _node("ignored", {}),
                    ],
                )
            ],
        )
    )
    assert len(parsed) == 1
    assert parsed[0].type == "trusted_contact"
    assert parsed[0].timestamp_s == 42
    assert parsed[0].token_bytes == b"\x01\x02\x03"


def test_privacy_token_rejects_non_numeric_timestamp() -> None:
    with pytest.raises(ValueError, match=r"privacy_token\.t"):
        parse_privacy_token_notification(
            _node(
                "notification",
                {},
                [
                    _node(
                        "tokens",
                        {},
                        [
                            _node(
                                "token",
                                {"type": "trusted_contact", "t": "invalid"},
                                b"\x01",
                            )
                        ],
                    )
                ],
            )
        )


def test_privacy_token_empty_without_tokens_child() -> None:
    assert parse_privacy_token_notification(_node("notification", {})) == []


def test_registration_extracts_code_with_expiry_and_device() -> None:
    parsed = parse_registration_notification(
        _node(
            "notification",
            {"type": "registration", "id": "r-1", "from": "s.whatsapp.net"},
            [
                _node(
                    "wa_old_registration",
                    {
                        "code": "123456",
                        "expiry_t": "1730000000",
                        "device_id": "AAAAAAAAAAAAAAAAAAAAAA",
                    },
                )
            ],
        )
    )
    assert isinstance(parsed, ParsedRegistrationCode)
    assert parsed.code == "123456"
    assert parsed.expiry_timestamp_ms == 1730000000 * 1000
    assert parsed.from_device_id == "AAAAAAAAAAAAAAAAAAAAAA"


def test_registration_extracts_account_takeover_notice() -> None:
    parsed = parse_registration_notification(
        _node(
            "notification",
            {"type": "registration"},
            [
                _node(
                    "device_logout",
                    {
                        "id": "logout-1",
                        "t": "1700000000",
                        "device": "iPhone 15",
                        "new_device_platform": "iphone",
                        "new_device_app_version": "24.10.0",
                    },
                )
            ],
        )
    )
    assert isinstance(parsed, ParsedAccountTakeoverNotice)
    assert parsed.server_token == "logout-1"
    assert parsed.attempt_timestamp_ms == 1700000000 * 1000
    assert parsed.new_device_name == "iPhone 15"
    assert parsed.new_device_platform == "iphone"
    assert parsed.new_device_app_version == "24.10.0"


def test_registration_returns_none_for_unknown_or_missing_attrs() -> None:
    assert (
        parse_registration_notification(
            _node(
                "notification", {"type": "registration"}, [_node("unknown_child", {})]
            )
        )
        is None
    )
    assert (
        parse_registration_notification(
            _node(
                "notification",
                {"type": "registration"},
                [_node("wa_old_registration", {"code": "123456", "expiry_t": "1"})],
            )
        )
        is None
    )
    assert (
        parse_registration_notification(_node("notification", {"type": "registration"}))
        is None
    )


def test_chatstate_extracts_state_media_and_participant() -> None:
    composing = parse_chatstate_node(
        _node(
            "chatstate",
            {"from": "group@g.us", "participant": "peer@s.whatsapp.net"},
            [_node("composing", {})],
        )
    )
    assert composing is not None
    assert composing.state == "composing"
    assert composing.media is None
    assert composing.participant_jid == "peer@s.whatsapp.net"

    recording = parse_chatstate_node(
        _node(
            "chatstate",
            {"from": "peer@s.whatsapp.net"},
            [_node("composing", {"media": "audio"})],
        )
    )
    assert recording is not None
    assert recording.state == "composing"
    assert recording.media == "audio"

    paused = parse_chatstate_node(
        _node("chatstate", {"from": "peer@s.whatsapp.net"}, [_node("paused", {})])
    )
    assert paused is not None and paused.state == "paused"

    assert (
        parse_chatstate_node(_node("chatstate", {"from": "peer@s.whatsapp.net"}))
        is None
    )
    assert (
        parse_chatstate_node(
            _node("chatstate", {"from": "peer@s.whatsapp.net"}, [_node("unknown", {})])
        )
        is None
    )


def test_presence_distinguishes_user_and_group_variants() -> None:
    assert parse_presence_node(
        _node("presence", {"from": "peer@s.whatsapp.net", "type": "available"})
    ) == parse_presence_node(_node("presence", {"from": "peer@s.whatsapp.net"}))

    parsed = parse_presence_node(_node("presence", {"from": "peer@s.whatsapp.net"}))
    assert parsed.type == "available"
    assert parsed.last_seen is None

    unavailable = parse_presence_node(
        _node(
            "presence",
            {
                "from": "peer@s.whatsapp.net",
                "type": "unavailable",
                "last": "1700000000",
            },
        )
    )
    assert unavailable.last_seen is not None
    assert unavailable.last_seen.kind == "timestamp"
    assert unavailable.last_seen.unix_seconds == 1700000000

    for last, kind in [
        ("0", "timestamp"),
        ("deny", "privacy_denied"),
        ("none", "never_online"),
    ]:
        entry = parse_presence_node(
            _node(
                "presence",
                {"from": "peer@s.whatsapp.net", "type": "unavailable", "last": last},
            )
        )
        assert entry.last_seen is not None and entry.last_seen.kind == kind

    for bad in ("error", "10foo", "-1", "99999999999999999999"):
        entry = parse_presence_node(
            _node(
                "presence",
                {"from": "peer@s.whatsapp.net", "type": "unavailable", "last": bad},
            )
        )
        assert entry.last_seen is not None and entry.last_seen.kind == "unknown"

    group = parse_presence_node(_node("presence", {"from": "group@g.us", "count": "7"}))
    assert group.type == "available"
    assert group.group_online_count == 7

    group_off = parse_presence_node(
        _node("presence", {"from": "group@g.us", "type": "unavailable"})
    )
    assert group_off.group_online_count == 0

    group_bad = parse_presence_node(
        _node("presence", {"from": "group@g.us", "count": "7foo"})
    )
    assert group_bad.group_online_count is None


def test_aggregate_receipt_targets_groups_by_chat_and_sender() -> None:
    groups = aggregate_receipt_targets(
        [
            ReceiptTarget(chat_jid="peer@s.whatsapp.net", id="A1", is_group_chat=False),
            ReceiptTarget(chat_jid="peer@s.whatsapp.net", id="A2", is_group_chat=False),
        ]
    )
    assert len(groups) == 1
    assert groups[0].jid == "peer@s.whatsapp.net"
    assert groups[0].participant is None
    assert groups[0].ids == ["A1", "A2"]

    group_receipts = aggregate_receipt_targets(
        [
            ReceiptTarget(
                chat_jid="group@g.us",
                id="B1",
                sender_jid="alice@s.whatsapp.net",
                is_group_chat=True,
            ),
            ReceiptTarget(
                chat_jid="group@g.us",
                id="B2",
                sender_jid="alice@s.whatsapp.net",
                is_group_chat=True,
            ),
            ReceiptTarget(
                chat_jid="group@g.us",
                id="B3",
                sender_jid="bob@s.whatsapp.net",
                is_group_chat=True,
            ),
        ]
    )
    assert [(g.participant, g.ids) for g in group_receipts] == [
        ("alice@s.whatsapp.net", ["B1", "B2"]),
        ("bob@s.whatsapp.net", ["B3"]),
    ]

    inferred = aggregate_receipt_targets(
        [
            ReceiptTarget(
                chat_jid="group2@g.us", id="D1", sender_jid="carol@s.whatsapp.net"
            )
        ]
    )
    assert inferred[0].participant == "carol@s.whatsapp.net"

    no_sender = aggregate_receipt_targets(
        [ReceiptTarget(chat_jid="group3@g.us", id="E1", is_group_chat=True)]
    )
    assert no_sender[0].participant is None

    broadcast = aggregate_receipt_targets(
        [
            ReceiptTarget(
                chat_jid="list@broadcast", id="F1", sender_jid="dave@s.whatsapp.net"
            )
        ]
    )
    assert broadcast[0].participant == "dave@s.whatsapp.net"

    broadcast_explicit = aggregate_receipt_targets(
        [
            ReceiptTarget(
                chat_jid="list@broadcast",
                id="G1",
                sender_jid="erin@s.whatsapp.net",
                is_broadcast_chat=True,
                is_group_chat=False,
            )
        ]
    )
    assert broadcast_explicit[0].participant == "erin@s.whatsapp.net"


def test_extract_receipt_ids_single_receipt() -> None:
    node = _node("receipt", {"id": "A1", "from": "peer@s.whatsapp.net", "type": "read"})
    assert extract_receipt_ids(node) == ["A1"]


def test_extract_receipt_ids_appends_top_id_after_list() -> None:
    node = _node(
        "receipt",
        {"id": "TOP", "from": "peer@s.whatsapp.net", "type": "read"},
        [_node("list", {}, [_node("item", {"id": "A"}), _node("item", {"id": "B"})])],
    )
    assert extract_receipt_ids(node) == ["A", "B", "TOP"]


def test_extract_receipt_ids_uses_server_id_for_view_receipts() -> None:
    node = _node(
        "receipt",
        {"id": "TOP", "from": "status@broadcast", "type": "view"},
        [
            _node(
                "list",
                {},
                [
                    _node("item", {"server_id": "S1"}),
                    _node("item", {"server_id": "S2"}),
                ],
            )
        ],
    )
    assert extract_receipt_ids(node) == ["S1", "S2"]


def test_extract_receipt_ids_falls_back_for_aggregated_receipts() -> None:
    node = _node(
        "receipt",
        {"id": "TOP", "from": "group@g.us", "type": "read"},
        [
            _node(
                "participants",
                {"key": "k1"},
                [_node("user", {"jid": "alice@s.whatsapp.net", "t": "1"})],
            )
        ],
    )
    assert extract_receipt_ids(node) == ["TOP"]


def _cert_bytes(serial: int, issuer: str, verified_name: str) -> bytes:
    details = WAProto_pb2.VerifiedNameCertificate.Details(
        serial=serial, issuer=issuer, verifiedName=verified_name
    )
    return bytes(
        WAProto_pb2.VerifiedNameCertificate(
            details=details.SerializeToString()
        ).SerializeToString()
    )


def _biz_notification(
    content: list[BinaryNode], extra: dict[str, str] | None = None
) -> BinaryNode:
    attrs = {
        "type": "business",
        "id": "n-1",
        "from": "5511999999999@s.whatsapp.net",
        "t": "1700000000",
    }
    attrs.update(extra or {})
    return _node("notification", attrs, content)


def test_business_returns_empty_for_non_business_type() -> None:
    parsed = parse_business_notification_events(
        _node("notification", {"type": "other"})
    )
    assert parsed.events == []
    assert parsed.unhandled == []


def test_business_verified_name_with_jid_and_certificate() -> None:
    parsed = parse_business_notification_events(
        _biz_notification(
            [
                _node(
                    "verified_name",
                    {
                        "jid": "5511999999999@s.whatsapp.net",
                        "verified_level": "high",
                        "actual_actors": "0",
                        "host_storage": "1",
                        "privacy_mode_ts": "1700000000",
                    },
                    _cert_bytes(99, "smb:wa", "Acme"),
                )
            ]
        )
    )
    assert len(parsed.events) == 1
    event = parsed.events[0]
    assert event.action == "verified_name_update"
    assert event.biz_jid == "5511999999999@s.whatsapp.net"
    assert event.timestamp_seconds == 1700000000
    assert event.verified_name is not None
    assert event.verified_name.name == "Acme"
    assert event.verified_name.is_smb is True
    assert event.verified_name.is_api is False
    privacy_mode = event.verified_name.privacy_mode
    assert privacy_mode is not None
    assert (
        privacy_mode.actual_actors,
        privacy_mode.host_storage,
        privacy_mode.privacy_mode_ts,
    ) == (0, 1, 1700000000)


def test_business_verified_name_stale_hash() -> None:
    parsed = parse_business_notification_events(
        _biz_notification([_node("verified_name", {"hash": "abc123"})])
    )
    assert len(parsed.events) == 1
    assert parsed.events[0].action == "verified_name_stale"
    assert parsed.events[0].biz_hash == "abc123"
    assert parsed.events[0].biz_jid is None


def test_business_remove_with_jid_and_hash() -> None:
    by_jid = parse_business_notification_events(
        _biz_notification([_node("remove", {"jid": "5511999999999@s.whatsapp.net"})])
    )
    assert by_jid.events[0].action == "business_removed"
    assert by_jid.events[0].biz_jid == "5511999999999@s.whatsapp.net"

    by_hash = parse_business_notification_events(
        _biz_notification([_node("remove", {"hash": "xyz"})])
    )
    assert by_hash.events[0].action == "business_removed"
    assert by_hash.events[0].biz_hash == "xyz"


def test_business_profile_signal_only_and_by_hash() -> None:
    by_from = parse_business_notification_events(
        _biz_notification([_node("profile", {})])
    )
    assert by_from.events[0].action == "profile_update"
    assert by_from.events[0].biz_jid == "5511999999999@s.whatsapp.net"
    assert by_from.events[0].biz_hash is None

    by_hash = parse_business_notification_events(
        _biz_notification([_node("profile", {"hash": "h1"})])
    )
    assert by_hash.events[0].action == "profile_update"
    assert by_hash.events[0].biz_hash == "h1"
    assert by_hash.events[0].biz_jid is None


def test_business_product_catalog_with_products() -> None:
    parsed = parse_business_notification_events(
        _biz_notification(
            [
                _node(
                    "product_catalog",
                    {},
                    [
                        _node("product", {}, [_node("id", {}, "P1")]),
                        _node("product", {}, [_node("id", {}, "P2")]),
                    ],
                )
            ]
        )
    )
    assert len(parsed.events) == 1
    assert parsed.events[0].action == "product_update"
    assert parsed.events[0].product_ids == ["P1", "P2"]


def test_business_product_catalog_with_collection_status() -> None:
    parsed = parse_business_notification_events(
        _biz_notification(
            [
                _node(
                    "product_catalog",
                    {},
                    [
                        _node(
                            "collection",
                            {"id": "C1"},
                            [
                                _node(
                                    "status_info",
                                    {},
                                    [
                                        _node("status", {}, "REJECTED"),
                                        _node("reject_reason", {}, "policy"),
                                        _node("commerce_url", {}, "https://wa.me/c/1"),
                                    ],
                                )
                            ],
                        )
                    ],
                )
            ]
        )
    )
    assert parsed.events[0].action == "collection_update"
    assert len(parsed.events[0].collections or []) == 1
    collection = (parsed.events[0].collections or [])[0]
    assert collection.id == "C1"
    assert collection.review_status == "REJECTED"
    assert collection.reject_reason == "policy"
    assert collection.commerce_url == "https://wa.me/c/1"


def test_business_subscriptions_and_feature_flags() -> None:
    parsed = parse_business_notification_events(
        _biz_notification(
            [
                _node(
                    "subscriptions",
                    {},
                    [
                        _node(
                            "subscription",
                            {
                                "id": "AURA",
                                "status": "active",
                                "subscription_tier": "1",
                                "source": "AURA",
                                "subscription_start_time": "1700000000",
                                "subscription_creation_time": "1699999000",
                                "subscription_end_time": "1800000000",
                            },
                        )
                    ],
                ),
                _node(
                    "feature_flags",
                    {},
                    [
                        _node(
                            "feature_flag",
                            {
                                "name": "NEW_CHATS_LIMIT",
                                "enabled": "true",
                                "limit": "50",
                                "expiration_time": "1800000000",
                            },
                        )
                    ],
                ),
            ]
        )
    )
    assert len(parsed.events) == 1
    event = parsed.events[0]
    assert event.action == "subscriptions_update"
    assert len(event.subscriptions or []) == 1
    sub = (event.subscriptions or [])[0]
    assert (sub.id, sub.status, sub.tier, sub.source) == ("AURA", "active", 1, "AURA")
    assert (sub.start_time, sub.creation_time, sub.expiration_date) == (
        1700000000,
        1699999000,
        1800000000,
    )
    assert len(event.feature_flags or []) == 1
    flag = (event.feature_flags or [])[0]
    assert (flag.name, flag.enabled, flag.limit, flag.expiration_time) == (
        "NEW_CHATS_LIMIT",
        True,
        50,
        1800000000,
    )


def test_business_emits_unhandled_for_unknown_subtype() -> None:
    parsed = parse_business_notification_events(
        _biz_notification([_node("ctwa_suggestion", {})])
    )
    assert parsed.events == []
    assert len(parsed.unhandled) == 1
    assert "ctwa_suggestion.not_supported" in parsed.unhandled[0].reason


def _mex_update(op_name: str, body: Any) -> BinaryNode:
    import json

    return _node(
        "notification",
        {"id": "N1", "type": "mex", "from": "s.whatsapp.net"},
        [_node("update", {"op_name": op_name}, json.dumps(body))],
    )


def test_mex_username_set() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "UsernameSetNotification",
            {
                "data": {
                    "xwa2_notify_username_on_change": {
                        "username": "alice",
                        "lid": "12345@lid",
                    }
                }
            },
        )
    )
    assert parsed is not None and parsed.kind == "username_set"
    assert parsed.username == "alice"
    assert parsed.lid_jid == "12345@lid"


def test_mex_username_delete() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "UsernameDeleteNotification",
            {
                "data": {
                    "xwa2_notify_username_delete": {
                        "lid": "12345@lid",
                        "display_name": "Alice",
                    }
                }
            },
        )
    )
    assert parsed is not None and parsed.kind == "username_delete"
    assert parsed.lid_jid == "12345@lid"
    assert parsed.display_name == "Alice"


def test_mex_username_update_hint() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "UsernameUpdateNotification",
            {"data": {"xwa2_notify_username_on_update_side_sub": {"hash": "abc123"}}},
        )
    )
    assert parsed is not None and parsed.kind == "username_update_hint"
    assert parsed.contact_hash == "abc123"


def test_mex_own_username_sync() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "AccountSyncUsernameNotification",
            {
                "data": {
                    "xwa2_notify_wa_user": {
                        "lid_jid": "999@lid",
                        "username_info": {
                            "username": "me",
                            "state": "OWNED",
                            "pin": "1234",
                        },
                    }
                }
            },
        )
    )
    assert parsed is not None and parsed.kind == "own_username_sync"
    assert parsed.own_lid_jid == "999@lid"
    assert parsed.username == "me"
    assert parsed.state == "OWNED"
    assert parsed.pin == "1234"


def test_mex_text_status_update() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "TextStatusUpdateNotification",
            {
                "data": {
                    "xwa2_notify_text_status_on_update": {
                        "jid": "5511@s.whatsapp.net",
                        "text": "feeling great",
                        "emoji": {"content": "🚀"},
                        "ephemeral_duration_sec": 3600,
                        "last_update_time": "1779500000",
                    }
                }
            },
        )
    )
    assert parsed is not None and parsed.kind == "text_status_update"
    assert parsed.jid == "5511@s.whatsapp.net"
    assert parsed.text == "feeling great"
    assert parsed.emoji == "🚀"
    assert parsed.ephemeral_duration_sec == 3600
    assert parsed.last_update_time == 1779500000


def test_mex_text_status_update_hint() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "TextStatusUpdateNotificationSideSub",
            {"data": {"xwa2_notify_text_status_on_update_side_sub": {"hash": "xyz"}}},
        )
    )
    assert parsed is not None and parsed.kind == "text_status_update_hint"
    assert parsed.contact_hash == "xyz"


def test_mex_lid_change() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "LidChangeNotification",
            {"data": {"xwa2_notify_lid_change": {"old": "111@lid", "new": "222@lid"}}},
        )
    )
    assert parsed is not None and parsed.kind == "lid_change"
    assert parsed.old_lid_jid == "111@lid"
    assert parsed.new_lid_jid == "222@lid"


def test_mex_message_capping() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "MessageCappingInfoNotification",
            {
                "data": {
                    "xwa2_notify_new_chat_messages_capping_info_update": {
                        "capping_status": "CAPPED",
                        "ote_status": "EXHAUSTED",
                        "mv_status": "NOT_ACTIVE",
                        "total_quota": 50,
                        "used_quota": 50,
                        "cycle_start_timestamp": "1779000000",
                        "cycle_end_timestamp": "1779604800",
                        "server_sent_timestamp": "1779500000",
                    }
                }
            },
        )
    )
    assert parsed is not None and parsed.kind == "message_capping"
    assert parsed.capping_status == "CAPPED"
    assert parsed.ote_status == "EXHAUSTED"
    assert parsed.total_quota == 50
    assert parsed.used_quota == 50
    assert parsed.cycle_end_timestamp == 1779604800


def test_mex_unknown_op_falls_back_with_raw_data() -> None:
    parsed = parse_mex_notification(
        _mex_update(
            "NotificationGroupPropertyUpdate",
            {
                "data": {"xwa2_group": {"id": "x"}},
                "errors": [{"message": "forbidden", "extensions": {"error_code": 403}}],
            },
        )
    )
    assert parsed is not None and parsed.kind == "unknown"
    assert parsed.operation_name == "NotificationGroupPropertyUpdate"
    assert parsed.data == {"xwa2_group": {"id": "x"}}
    assert parsed.errors[0].extensions is not None
    assert parsed.errors[0].extensions["error_code"] == 403


def test_mex_known_op_with_invalid_shape_falls_back_to_unknown() -> None:
    parsed = parse_mex_notification(
        _mex_update("UsernameSetNotification", {"data": {}})
    )
    assert parsed is not None and parsed.kind == "unknown"
    assert parsed.operation_name == "UsernameSetNotification"


def test_mex_accepts_byte_content() -> None:
    import json

    payload = json.dumps(
        {"data": {"xwa2_notify_lid_change": {"old": "a@lid", "new": "b@lid"}}}
    )
    node = _node(
        "notification",
        {"type": "mex"},
        [
            _node(
                "update", {"op_name": "LidChangeNotification"}, payload.encode("utf-8")
            )
        ],
    )
    parsed = parse_mex_notification(node)
    assert parsed is not None and parsed.kind == "lid_change"
    assert parsed.new_lid_jid == "b@lid"


def test_mex_returns_none_for_non_mex_or_bad_payloads() -> None:
    assert parse_mex_notification(_node("notification", {"type": "group"})) is None
    assert parse_mex_notification(_node("notification", {"type": "mex"})) is None
    assert (
        parse_mex_notification(
            _node("notification", {"type": "mex"}, [_node("update", {}, "{}")])
        )
        is None
    )
    assert (
        parse_mex_notification(
            _node(
                "notification",
                {"type": "mex"},
                [_node("update", {"op_name": "X"}, "not-json")],
            )
        )
        is None
    )


def test_mex_returns_none_when_json_is_not_an_object() -> None:
    for literal in ("null", '"foo"', "42", "true", "[1,2]"):
        assert (
            parse_mex_notification(
                _node(
                    "notification",
                    {"type": "mex"},
                    [_node("update", {"op_name": "X"}, literal)],
                )
            )
            is None
        )


def test_call_extracts_offer_with_video_and_caller_metadata() -> None:
    parsed = parse_call_node(
        _node(
            "call",
            {
                "id": "CALL1",
                "from": "5511@s.whatsapp.net",
                "t": "1700000000",
                "e": "1700000060",
                "platform": "web",
                "version": "2.3000.0",
            },
            [
                _node(
                    "offer",
                    {
                        "call-id": "CID-1",
                        "call-creator": "5511:1@s.whatsapp.net",
                        "caller_pn": "5511@s.whatsapp.net",
                        "username": "alice",
                        "caller_country_code": "55",
                        "notify": "Alice",
                    },
                    [
                        _node("video", {}),
                        _node("silence", {"reason": "vc_wave_all"}),
                    ],
                )
            ],
        )
    )
    assert parsed.type == "offer"
    assert parsed.payload_tag == "offer"
    assert parsed.call_id == "CID-1"
    assert parsed.call_creator_jid == "5511:1@s.whatsapp.net"
    assert parsed.caller_pn_jid == "5511@s.whatsapp.net"
    assert parsed.caller_username == "alice"
    assert parsed.caller_country_code == "55"
    assert parsed.caller_push_name == "Alice"
    assert parsed.peer_platform == "web"
    assert parsed.peer_app_version == "2.3000.0"
    assert parsed.timestamp_seconds == 1700000000
    assert parsed.end_timestamp_seconds == 1700000060
    assert parsed.is_video is True
    assert parsed.silence_reason == "vc_wave_all"
    assert parsed.group_info is None


def test_call_extracts_group_info_and_sender_lid() -> None:
    parsed = parse_call_node(
        _node(
            "call",
            {"id": "CALL2", "from": "5511@s.whatsapp.net", "sender_lid": "99:1@lid"},
            [
                _node(
                    "offer",
                    {
                        "call-id": "CID-2",
                        "call-creator": "5511:1@s.whatsapp.net",
                        "group-jid": "120@g.us",
                    },
                    [
                        _node(
                            "group_info",
                            {},
                            [
                                _node(
                                    "participant",
                                    {
                                        "jid": "5522:0@lid",
                                        "user_pn": "5522@s.whatsapp.net",
                                        "username": "bob",
                                        "guest_name": "Bob G.",
                                    },
                                ),
                                _node("participant", {"jid": "5533:0@lid"}),
                            ],
                        )
                    ],
                )
            ],
        )
    )
    assert parsed.type == "offer"
    assert parsed.sender_lid_jid == "99:1@lid"
    assert parsed.group_jid == "120@g.us"
    assert parsed.is_video is False
    assert parsed.group_info is not None and len(parsed.group_info) == 2
    first, second = parsed.group_info
    assert (first.jid, first.user_pn_jid, first.username, first.guest_name) == (
        "5522:0@lid",
        "5522@s.whatsapp.net",
        "bob",
        "Bob G.",
    )
    assert (second.jid, second.user_pn_jid, second.username, second.guest_name) == (
        "5533:0@lid",
        None,
        None,
        None,
    )


def test_call_maps_recognized_payload_tags() -> None:
    for tag in (
        "accept",
        "reject",
        "terminate",
        "transport",
        "mute",
        "preaccept",
        "video_state",
        "enc_rekey",
        "peer_state",
        "flow_control",
        "web_client",
        "group_update",
        "offer_notice",
    ):
        parsed = parse_call_node(
            _node(
                "call",
                {"id": "X", "from": "5511@s.whatsapp.net"},
                [_node(tag, {"call-id": "C", "call-creator": "5511:1@s.whatsapp.net"})],
            )
        )
        assert parsed.type == tag
        assert parsed.payload_tag == tag
        assert parsed.call_id == "C"


def test_call_returns_unknown_for_unrecognized_or_empty_payload() -> None:
    unknown = parse_call_node(
        _node(
            "call",
            {"id": "X", "from": "5511@s.whatsapp.net"},
            [_node("frobnicate", {"call-id": "C"})],
        )
    )
    assert unknown.type == "unknown"
    assert unknown.payload_tag == "frobnicate"
    assert unknown.call_id == "C"

    empty = parse_call_node(
        _node("call", {"id": "X", "from": "5511@s.whatsapp.net"}, [])
    )
    assert empty.type == "unknown"
    assert empty.payload_tag is None
    assert empty.call_id is None
    assert empty.is_video is False


def test_offline_collects_thread_previews() -> None:
    metadata = parse_offline_thread_metadata(
        _node(
            "thread_metadata",
            {},
            [
                _node("item", {"from": "104888100999263@lid", "t": "1784605462"}),
                _node("item", {"from": "120363078720039631@g.us", "t": "1784595546"}),
                _node("item", {"from": "no-timestamp@lid"}),
                _node("item", {"t": "1784595546"}),
            ],
        )
    )
    assert [(t.jid, t.timestamp_seconds) for t in metadata.threads] == [
        ("104888100999263@lid", 1784605462),
        ("120363078720039631@g.us", 1784595546),
    ]
    assert metadata.read_watermarks is None
    assert metadata.pending_status_messages is None
    assert metadata.pending_notifications is None


def test_offline_keeps_highest_watermark_per_jid() -> None:
    metadata = parse_offline_thread_metadata(
        _node(
            "thread_metadata",
            {},
            [
                _node(
                    "watermark",
                    {},
                    [
                        _node("item", {"from": "a@lid", "sts": "100"}),
                        _node("item", {"from": "a@lid", "sts": "300"}),
                        _node("item", {"from": "a@lid", "sts": "200"}),
                        _node("item", {"from": "b@lid", "sts": "0"}),
                        _node("item", {"from": "c@lid"}),
                    ],
                )
            ],
        )
    )
    assert metadata.read_watermarks is not None
    assert [(w.jid, w.read_timestamp_seconds) for w in metadata.read_watermarks] == [
        ("a@lid", 300)
    ]


def test_offline_reads_status_and_notification_backlog() -> None:
    metadata = parse_offline_thread_metadata(
        _node(
            "thread_metadata",
            {},
            [
                _node(
                    "status_msgs",
                    {"count": "4"},
                    [_node("item", {"from": "a@lid"})],
                ),
                _node("notifications", {"count": "7"}),
            ],
        )
    )
    assert metadata.pending_status_messages is not None
    assert metadata.pending_status_messages.count == 4
    assert metadata.pending_status_messages.jids == ["a@lid"]
    assert metadata.pending_notifications is not None
    assert metadata.pending_notifications.count == 7


def test_offline_tolerates_bare_node() -> None:
    metadata = parse_offline_thread_metadata(_node("thread_metadata", {}))
    assert metadata.threads == []
    assert metadata.read_watermarks is None


def test_username_notification_maps_modify_set_delete() -> None:
    def build(child: BinaryNode) -> BinaryNode:
        return _node(
            "notification",
            {
                "id": "n1",
                "from": "5511999999999@s.whatsapp.net",
                "type": "account_sync",
            },
            [child],
        )

    first = parse_own_username_notification(
        build(_node("username", {"username": "@joao"}))
    )
    assert first is not None and first.kind == "set"
    assert first.username == "joao"

    modify = parse_own_username_notification(
        build(_node("username", {"action": "modify"}))
    )
    assert modify is not None and modify.kind == "modify"
    assert modify.username is None

    both = parse_own_username_notification(
        build(_node("username", {"action": "modify", "username": "joao"}))
    )
    assert both is not None and both.kind == "modify"

    deleted = parse_own_username_notification(build(_node("username", {})))
    assert deleted is not None and deleted.kind == "delete"

    assert parse_own_username_notification(build(_node("privacy", {}))) is None


def test_abprops_parses_props_payload() -> None:
    parsed = parse_ab_props_iq_result(
        _node(
            "iq",
            {},
            [
                _node(
                    "props",
                    {
                        "ab_key": "k",
                        "hash": "h",
                        "refresh": "10",
                        "refresh_id": "3",
                        "delta_update": "true",
                    },
                    [
                        _node("prop", {"config_code": "7", "config_value": "v"}),
                        _node("other", {}),
                        _node("prop", {"config_code": "nope"}),
                    ],
                )
            ],
        )
    )
    assert parsed.ab_key == "k"
    assert parsed.hash == "h"
    assert parsed.refresh == 10
    assert parsed.refresh_id == 3
    assert parsed.is_delta_update is True
    assert [(p.config_code, p.config_value) for p in parsed.props] == [(7, "v")]

    empty = parse_ab_props_iq_result(_node("iq", {}))
    assert empty.props == []
    assert empty.is_delta_update is False


def test_identity_change_requires_identity_child_and_ids() -> None:
    parsed = parse_identity_change_notification(
        _node(
            "notification",
            {"from": "u@s.whatsapp.net", "id": "i-1", "display_name": "U"},
            [_node("identity", {})],
        )
    )
    assert parsed is not None
    assert (parsed.from_jid, parsed.stanza_id, parsed.display_name) == (
        "u@s.whatsapp.net",
        "i-1",
        "U",
    )
    assert (
        parse_identity_change_notification(
            _node("notification", {"from": "u@s.whatsapp.net", "id": "i-1"})
        )
        is None
    )
    assert (
        parse_identity_change_notification(
            _node(
                "notification",
                {"from": "u@s.whatsapp.net"},
                [_node("identity", {})],
            )
        )
        is None
    )


def test_device_notification_parses_add_remove_update() -> None:
    add = parse_device_notification(
        _node(
            "notification",
            {"id": "d-1", "from": "u@s.whatsapp.net", "lid": "1@lid"},
            [
                _node(
                    "add",
                    {},
                    [
                        _node(
                            "device", {"jid": "u:5@s.whatsapp.net", "key-index": "3"}
                        ),
                        _node("device", {"jid": "not-a-device"}),
                        _node("device", {}),
                    ],
                )
            ],
        )
    )
    assert add is not None and add.action == "add"
    assert add.stanza_id == "d-1" and add.lid == "1@lid"
    assert [(d.device_id, d.key_index) for d in add.devices] == [(5, 3)]

    remove = parse_device_notification(
        _node(
            "notification",
            {"id": "d-2", "from": "u@s.whatsapp.net"},
            [_node("remove", {})],
        )
    )
    assert remove is not None and remove.action == "remove"

    both = parse_device_notification(
        _node(
            "notification",
            {"id": "d-3", "from": "u@s.whatsapp.net"},
            [_node("remove", {}), _node("add", {})],
        )
    )
    assert both is not None and both.action == "remove"

    update = parse_device_notification(
        _node(
            "notification",
            {"id": "d-4", "from": "u@s.whatsapp.net"},
            [_node("update", {"hash": "h9"})],
        )
    )
    assert update is not None and update.action == "update"
    assert update.hash == "h9"
    assert update.devices == []

    assert (
        parse_device_notification(
            _node("notification", {"id": "d-5", "from": "u@s.whatsapp.net"})
        )
        is None
    )
    assert parse_device_notification(_node("notification", {"id": "d-6"})) is None


def test_picture_notification_parses_first_action() -> None:
    parsed = parse_picture_notification_events(
        _node(
            "notification",
            {"id": "p-1", "from": "u@s.whatsapp.net", "type": "picture", "t": "99"},
            [
                _node(
                    "set",
                    {
                        "jid": "u@s.whatsapp.net",
                        "author": "a@s.whatsapp.net",
                        "id": "12",
                        "hash": "hh",
                    },
                )
            ],
        )
    )
    assert len(parsed.events) == 1
    event = parsed.events[0]
    assert event.action == "set"
    assert event.target_jid == "u@s.whatsapp.net"
    assert event.author_jid == "a@s.whatsapp.net"
    assert event.picture_id == 12
    assert event.timestamp_seconds == 99

    delete = parse_picture_notification_events(
        _node(
            "notification",
            {"id": "p-2", "from": "u@s.whatsapp.net"},
            [_node("delete", {"jid": "u@s.whatsapp.net"})],
        )
    )
    assert delete.events[0].action == "delete"
    assert delete.events[0].picture_id is None

    assert parse_picture_notification_events(_node("notification", {})).events == []


def test_privacy_parsers_read_settings_lists_and_dhash() -> None:
    settings = parse_privacy_settings(
        _node(
            "iq",
            {},
            [
                _node(
                    "privacy",
                    {},
                    [
                        _node("category", {"name": "last", "value": "contacts"}),
                        _node(
                            "category", {"name": "online", "value": "match_last_seen"}
                        ),
                        _node("category", {"name": "readreceipts", "value": "all"}),
                        _node("category", {"name": "stickers", "value": "all"}),
                        _node("category", {"name": "last", "value": "bogus"}),
                        _node("category", {"name": "mystery", "value": "all"}),
                    ],
                )
            ],
        )
    )
    assert settings == {
        "lastSeen": "contacts",
        "online": "match_last_seen",
        "readReceipts": "all",
    }

    dhash_node = _node(
        "iq",
        {},
        [
            _node(
                "privacy",
                {},
                [_node("category", {"name": "last", "dhash": "123"})],
            )
        ],
    )
    assert parse_privacy_category_dhash(dhash_node, "last") == "123"
    assert parse_privacy_category_dhash(dhash_node, "online") is None

    update = parse_disallowed_list_update(
        _node(
            "iq",
            {},
            [
                _node(
                    "privacy",
                    {},
                    [
                        _node(
                            "list",
                            {"dhash": "d1"},
                            [
                                _node(
                                    "user",
                                    {"jid": "a@s.whatsapp.net", "username": "@ann"},
                                ),
                                _node("user", {"jid": "b@s.whatsapp.net"}),
                                _node("user", {}),
                            ],
                        )
                    ],
                )
            ],
        )
    )
    assert update is not None
    assert update.jids == ["a@s.whatsapp.net", "b@s.whatsapp.net"]
    assert update.entries[0].username == "ann"
    assert update.dhash == "d1"
    assert parse_disallowed_list_update(_node("iq", {})) is None
    assert parse_disallowed_list(_node("iq", {})).jids == []

    blocklist = parse_blocklist(
        _node(
            "iq",
            {},
            [
                _node(
                    "list",
                    {"dhash": "bh"},
                    [_node("item", {"jid": "x@s.whatsapp.net"})],
                )
            ],
        )
    )
    assert blocklist.jids == ["x@s.whatsapp.net"]
    assert blocklist.dhash == "bh"
    assert parse_blocklist(_node("iq", {})).jids == []


def test_base_event_and_unhandled_factories() -> None:
    node = _node("message", {"id": "m1", "from": "u@s.whatsapp.net", "type": "text"})
    base = create_incoming_base_event(node)
    assert (base.stanza_id, base.chat_jid, base.stanza_type, base.offline) == (
        "m1",
        "u@s.whatsapp.net",
        "text",
        False,
    )
    unhandled = create_unhandled_incoming_node_event(node)
    assert unhandled.reason == "unhandled.message"
    custom = create_unhandled_incoming_node_event(node, "custom.reason")
    assert custom.reason == "custom.reason"


def test_build_inbound_ack_covers_message_receipt_notification() -> None:
    message_ack = build_inbound_ack(
        _node("message", {"id": "m1", "from": "u@s.whatsapp.net", "type": "text"})
    )
    assert message_ack is not None
    assert message_ack.tag == "ack"
    assert message_ack.attrs == {
        "id": "m1",
        "to": "u@s.whatsapp.net",
        "class": "message",
        "type": "text",
    }

    receipt_ack = build_inbound_ack(
        _node("receipt", {"id": "r1", "from": "u@s.whatsapp.net", "type": "read"})
    )
    assert receipt_ack is not None
    assert receipt_ack.attrs == {
        "class": "receipt",
        "type": "read",
        "id": "r1",
        "to": "u@s.whatsapp.net",
    }

    retry_ack = build_inbound_ack(
        _node("receipt", {"id": "r2", "from": "u@s.whatsapp.net", "type": "retry"})
    )
    assert retry_ack is not None and retry_ack.attrs.get("type") == "retry"

    group_ack = build_inbound_ack(
        _node("notification", {"id": "n1", "from": "g@g.us", "type": "w:gp2"})
    )
    assert group_ack is not None
    assert group_ack.attrs["to"] == "g@g.us"
    assert group_ack.attrs["type"] == "w:gp2"

    assert build_inbound_ack(_node("message", {"id": "m1"})) is None
    assert build_inbound_ack(_node("chat", {})) is None


async def test_receipt_handler_emits_and_acks() -> None:
    sent: list[BinaryNode] = []
    received: list[WaIncomingReceiptEvent] = []

    async def send_node(node: BinaryNode) -> None:
        sent.append(node)

    handler = create_incoming_receipt_handler(
        IncomingReceiptHandlerOptions(
            logger=_logger(),
            send_node=send_node,
            emit_incoming_receipt=received.append,
        )
    )
    handled = await handler(
        _node("receipt", {"id": "R1", "from": "u@s.whatsapp.net", "type": "read"})
    )
    assert handled is True
    assert len(received) == 1
    assert received[0].status == "read"
    assert received[0].message_ids == ["R1"]
    assert len(sent) == 1 and sent[0].tag == "ack"

    missing = await handler(_node("receipt", {"from": "u@s.whatsapp.net"}))
    assert missing is True
    assert len(received) == 1


async def test_account_sync_dirty_bit_refreshes_privacy_and_reemits_blocklist() -> None:
    contexts: list[str] = []
    blocklists: list[WaBlocklistResult] = []
    privacy_refreshes = 0

    async def query_with_context(
        context: str,
        node: BinaryNode,
        timeout_ms: int | None = None,
        context_data: dict[str, Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> BinaryNode:
        contexts.append(context)
        if context == "account_sync.blocklist":
            return _node(
                "iq",
                {"type": "result"},
                [
                    _node(
                        "list",
                        {"dhash": "block-hash"},
                        [_node("item", {"jid": "x@s.whatsapp.net"})],
                    )
                ],
            )
        return _node("iq", {"type": "result"})

    async def sync_account_privacy() -> None:
        nonlocal privacy_refreshes
        privacy_refreshes += 1

    async def sync_app_state() -> None:
        pass

    async def generate_usync_sid() -> str:
        return "sid"

    runtime = SimpleNamespace(
        logger=_logger(),
        query_with_context=query_with_context,
        get_current_credentials=lambda: SimpleNamespace(
            meJid="5511@s.whatsapp.net", meLid=None
        ),
        sync_app_state=sync_app_state,
        generate_usync_sid=generate_usync_sid,
        sync_account_privacy=sync_account_privacy,
        emit_blocklist=blocklists.append,
    )

    await handle_dirty_bits(
        runtime,
        [
            WaDirtyBit(
                type="account_sync", timestamp=10, protocols=["privacy", "blocklist"]
            )
        ],
    )

    assert privacy_refreshes == 1
    assert blocklists == [
        WaBlocklistResult(
            jids=["x@s.whatsapp.net"],
            entries=[WaPrivacyListEntry(jid="x@s.whatsapp.net")],
            dhash="block-hash",
        )
    ]
    assert "account_sync.blocklist" in contexts
    assert "dirty.clear" in contexts


async def test_failure_handler_emits_and_disconnects_on_ban() -> None:
    failures: list[WaIncomingFailureEvent] = []
    calls: list[tuple[str, bool, int | None]] = []
    cleared: list[None] = []
    stopped: list[None] = []

    async def disconnect(reason: str, is_logout: bool, code: int | None) -> None:
        calls.append((reason, is_logout, code))

    async def clear() -> None:
        cleared.append(None)

    handler = create_incoming_failure_handler(
        IncomingFailureHandlerOptions(
            logger=_logger(),
            emit_incoming_failure=failures.append,
            stop_comms=lambda: stopped.append(None),
            disconnect=disconnect,
            clear_stored_credentials=clear,
        )
    )
    handled = await handler(
        _node(
            "failure",
            {"reason": "406", "code": "406", "message": "banned", "url": "https://x"},
        )
    )
    assert handled is True
    assert len(failures) == 1
    assert failures[0].failure_reason == 406
    assert calls == [("failure_banned", True, 406)]
    assert stopped != [] and cleared != []
