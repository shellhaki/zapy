"""Port of ``persistence/__tests__/mailbox.test.ts``."""

from __future__ import annotations

import json
from typing import Any

from zapy._client.persistence.mailbox import (
    WaPersistIncomingMailboxOptions,
    persist_incoming_mailbox_entities,
)
from zapy._infra.log import create_noop_logger
from zapy._message.primitives.incoming import (
    WaIncomingMessageEvent,
    WaIncomingMessageKey,
)
from zapy._store.contracts.contact import WaStoredContactRecord
from zapy._store.contracts.message import WaStoredMessageRecord
from zapy._store.contracts.message_secret import WaMessageSecretEntry
from zapy._transport.types import BinaryNode


def _encode(message: Any) -> bytes:
    return json.dumps(
        message,
        default=lambda value: (
            bytes(value).hex() if isinstance(value, (bytes, bytearray)) else str(value)
        ),
    ).encode("utf-8")


class _WriteBehind:
    def __init__(self) -> None:
        self.messages: list[WaStoredMessageRecord] = []
        self.contacts: list[WaStoredContactRecord] = []

    def persist_message(self, record: WaStoredMessageRecord) -> None:
        self.messages.append(record)

    def persist_contact(self, record: WaStoredContactRecord) -> None:
        self.contacts.append(record)


class _SecretStore:
    def __init__(self) -> None:
        self.sets: list[str] = []

    async def set(self, message_id: str, entry: WaMessageSecretEntry) -> None:
        self.sets.append(message_id)


def _base_event(**overrides: Any) -> WaIncomingMessageEvent:
    key_overrides: dict[str, Any] = overrides.pop("key_overrides", {})
    key_fields: dict[str, Any] = {
        "remote_jid": "120363000000000000@g.us",
        "id": "msg-1",
        "from_me": False,
        "is_group": True,
        "is_broadcast": False,
        "is_newsletter": False,
        "sender_device": 0,
    }
    key_fields.update(key_overrides)
    return WaIncomingMessageEvent(
        raw_node=BinaryNode(tag="message", attrs={}),
        key=WaIncomingMessageKey(**key_fields),
        **overrides,
    )


def _persist(
    event: WaIncomingMessageEvent,
    behind: _WriteBehind,
    secrets: _SecretStore,
    **options: Any,
) -> None:
    persist_incoming_mailbox_entities(
        WaPersistIncomingMailboxOptions(
            logger=create_noop_logger(),
            write_behind=behind,
            message_secret_store=secrets,  # type: ignore[arg-type]
            event=event,
            message_encoder=_encode,
            **options,
        )
    )


def test_mailbox_writes_one_lid_canonical_row_for_participant_pair() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "remote_jid": "120363000000000000@g.us",
                "participant": "111111111111111@lid",
                "participant_alt": "5511999999999@s.whatsapp.net",
            }
        ),
        behind,
        secrets,
    )

    assert len(behind.contacts) == 1
    assert behind.contacts[0].jid == "111111111111111@lid"
    assert behind.contacts[0].phone_number == "5511999999999@s.whatsapp.net"
    assert behind.contacts[0].lid is None


def test_mailbox_writes_one_canonical_row_for_one_to_one_pair() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "remote_jid": "5511999999999@s.whatsapp.net",
                "remote_jid_alt": "111111111111111@lid",
                "is_group": False,
            }
        ),
        behind,
        secrets,
    )

    assert len(behind.contacts) == 1
    assert behind.contacts[0].jid == "111111111111111@lid"
    assert behind.contacts[0].phone_number == "5511999999999@s.whatsapp.net"


def test_mailbox_falls_back_to_bare_jid_without_pair() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "participant": "111111111111111@lid",
                "participant_alt": "222222222222222@lid",
            }
        ),
        behind,
        secrets,
    )
    assert len(behind.contacts) == 1
    assert behind.contacts[0].jid == "111111111111111@lid"
    assert behind.contacts[0].phone_number is None
    assert behind.contacts[0].lid is None


def test_mailbox_does_not_treat_remote_jid_pair_as_user_pair_for_groups() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "remote_jid": "120363000000000000@g.us",
                "remote_jid_alt": "120363999999999999@lid",
                "participant": "111111111111111@lid",
                "participant_alt": "5511999999999@s.whatsapp.net",
                "is_group": True,
            }
        ),
        behind,
        secrets,
    )
    cross_ref = [
        contact for contact in behind.contacts if contact.phone_number or contact.lid
    ]
    assert len(cross_ref) == 1
    assert cross_ref[0].jid == "111111111111111@lid"


def test_mailbox_keeps_from_me_true_for_own_message() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "id": "own-1",
                "remote_jid": "5511999999999@s.whatsapp.net",
                "is_group": False,
                "from_me": True,
            }
        ),
        behind,
        secrets,
    )

    assert len(behind.messages) == 1
    assert behind.messages[0].id == "own-1"
    assert behind.messages[0].from_me is True


def test_mailbox_keeps_from_me_false_for_peer_message() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "id": "peer-1",
                "remote_jid": "5511999999999@s.whatsapp.net",
                "is_group": False,
                "from_me": False,
            }
        ),
        behind,
        secrets,
    )

    assert len(behind.messages) == 1
    assert behind.messages[0].id == "peer-1"
    assert behind.messages[0].from_me is False


def test_mailbox_keeps_from_me_true_for_own_group_message() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(
        _base_event(
            key_overrides={
                "id": "own-group-1",
                "participant": "111111111111111@lid",
                "from_me": True,
            }
        ),
        behind,
        secrets,
    )

    assert len(behind.messages) == 1
    assert behind.messages[0].from_me is True
    assert behind.messages[0].sender_jid == "111111111111111@lid"


def _plain_secret_event() -> WaIncomingMessageEvent:
    return _base_event(
        key_overrides={
            "id": "plain-1",
            "remote_jid": "5511999999999@s.whatsapp.net",
            "is_group": False,
        },
        message={
            "conversation": "oi",
            "messageContextInfo": {"messageSecret": bytes([7]) * 32},
        },
    )


def test_mailbox_skips_plain_message_secret_by_default() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(_plain_secret_event(), behind, secrets)
    assert secrets.sets == []


def test_mailbox_stores_plain_message_secret_when_persist_all_secrets() -> None:
    behind, secrets = _WriteBehind(), _SecretStore()
    _persist(_plain_secret_event(), behind, secrets, persist_all_secrets=True)
    assert secrets.sets == ["plain-1"]
