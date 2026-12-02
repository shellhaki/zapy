"""Message stanza builders (mirrors ``src/transport/node/builders/message.ts``).

TEMPORARY (protocol layer not yet ported): the tag constants below are verbatim
copies of the ``WA_MESSAGE_TAGS`` / ``WA_NODE_TAGS`` rows used by the oracle.
They move to ``zapy._protocol`` once that lands; the call sites already match
the canonical shapes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from zapy._transport.types import BinaryNode

# Verbatim stanza tags from ``src/protocol/message.ts`` / ``nodes.ts``.
_MESSAGE_TAG: str = "message"
_ENC_TAG: str = "enc"
_PARTICIPANTS_TAG: str = "participants"
_TO_TAG: str = "to"
_BOT_TAG: str = "bot"
_DEVICE_IDENTITY_TAG: str = "device-identity"
_BIZ_TAG: str = "biz"
_LIST_TAG: str = "list"
_INTERACTIVE_TAG: str = "interactive"
_NATIVE_FLOW_TAG: str = "native_flow"
_META_TAG: str = "meta"

# Verbatim ``src/protocol/message.ts``.
_ENC_VERSION: str = "2"

WaButtonAddonKind = Literal[
    "list", "interactive", "payment_info", "order_details", "form_message"
]


@dataclass(frozen=True, slots=True)
class EncryptedParticipant:
    """One fanout target plus its Signal ciphertext (absent when bare)."""

    jid: str = ""
    enc_type: str | None = None
    ciphertext: bytes | None = None


@dataclass(frozen=True, slots=True)
class DirectMessageFanoutInput:
    """1:1 fanout: ``<participants>`` of per-device ``<enc>`` payloads."""

    to: str = ""
    type: str = ""
    participants: Sequence[EncryptedParticipant] = ()
    id: str | None = None
    edit: str | None = None
    device_identity: bytes | None = None
    custom_nodes: Sequence[BinaryNode] = ()
    mediatype: str | None = None
    decrypt_fail: str | None = None
    peer_recipient_pn: str | None = None
    additional_attributes: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class GroupMessageFanoutInput:
    """Group fanout: direct fields plus bot sidecar and addressing mode."""

    to: str = ""
    type: str = ""
    participants: Sequence[EncryptedParticipant] = ()
    id: str | None = None
    edit: str | None = None
    device_identity: bytes | None = None
    custom_nodes: Sequence[BinaryNode] = ()
    mediatype: str | None = None
    decrypt_fail: str | None = None
    peer_recipient_pn: str | None = None
    additional_attributes: Mapping[str, str] | None = None
    phash: str | None = None
    addressing_mode: str | None = None
    bot_participants: Sequence[EncryptedParticipant] = ()


@dataclass(frozen=True, slots=True)
class GroupSenderKeyMessageInput:
    """Group sender-key send: participant ciphertexts plus the ``skmsg`` blob."""

    to: str = ""
    type: str = ""
    participants: Sequence[EncryptedParticipant] = ()
    group_ciphertext: bytes = b""
    id: str | None = None
    edit: str | None = None
    device_identity: bytes | None = None
    custom_nodes: Sequence[BinaryNode] = ()
    mediatype: str | None = None
    decrypt_fail: str | None = None
    peer_recipient_pn: str | None = None
    additional_attributes: Mapping[str, str] | None = None
    phash: str | None = None
    addressing_mode: str | None = None
    bot_participants: Sequence[EncryptedParticipant] = ()


@dataclass(frozen=True, slots=True)
class GroupRetryMessageInput:
    """Retry of one group message to its original requester device."""

    to: str = ""
    type: str = ""
    id: str = ""
    requester_jid: str = ""
    addressing_mode: str | None = None
    enc_type: str = "msg"
    ciphertext: bytes = b""
    retry_count: int = 0
    device_identity: bytes | None = None
    mediatype: str | None = None
    decrypt_fail: str | None = None
    meta_node: BinaryNode | None = None


def _build_enc_attrs(
    enc_type: str,
    mediatype: str | None = None,
    retry_count: int | None = None,
    decrypt_fail: str | None = None,
) -> dict[str, str]:
    attrs: dict[str, str] = {"v": _ENC_VERSION, "type": enc_type}
    if mediatype:
        attrs["mediatype"] = mediatype
    if retry_count is not None and retry_count > 0:
        attrs["count"] = str(int(retry_count))
    if decrypt_fail:
        attrs["decrypt-fail"] = decrypt_fail
    return attrs


def _build_message_attrs(
    *,
    to: str,
    type: str,
    id: str | None = None,
    edit: str | None = None,
    phash: str | None = None,
    addressing_mode: str | None = None,
    peer_recipient_pn: str | None = None,
    additional_attributes: Mapping[str, str] | None = None,
) -> dict[str, str]:
    attrs: dict[str, str] = {"to": to, "type": type}
    if id:
        attrs["id"] = id
    if edit:
        attrs["edit"] = edit
    if phash:
        attrs["phash"] = phash
    if addressing_mode:
        attrs["addressing_mode"] = addressing_mode
    if peer_recipient_pn:
        attrs["peer_recipient_pn"] = peer_recipient_pn
    if additional_attributes:
        attrs.update(additional_attributes)
    return attrs


def _build_encrypted_to_node(
    participant: EncryptedParticipant,
    mediatype: str | None = None,
    decrypt_fail: str | None = None,
) -> BinaryNode:
    if not participant.enc_type and not participant.ciphertext:
        return BinaryNode(tag=_TO_TAG, attrs={"jid": participant.jid})
    if not participant.enc_type or not participant.ciphertext:
        raise ValueError(f"invalid encrypted participant payload for {participant.jid}")
    return BinaryNode(
        tag=_TO_TAG,
        attrs={"jid": participant.jid},
        content=[
            BinaryNode(
                tag=_ENC_TAG,
                attrs=_build_enc_attrs(
                    participant.enc_type, mediatype, None, decrypt_fail
                ),
                content=participant.ciphertext,
            )
        ],
    )


def _build_encrypted_to_nodes(
    participants: Sequence[EncryptedParticipant],
    mediatype: str | None = None,
    decrypt_fail: str | None = None,
) -> list[BinaryNode]:
    return [
        _build_encrypted_to_node(participant, mediatype, decrypt_fail)
        for participant in participants
    ]


@dataclass(frozen=True, slots=True)
class _OptionalNodesInput:
    device_identity: bytes | None = None
    custom_nodes: Sequence[BinaryNode] = ()
    bot_participants: Sequence[EncryptedParticipant] = ()
    mediatype: str | None = None


def _push_optional_nodes(
    content: list[BinaryNode],
    optional: _OptionalNodesInput,
) -> None:
    if optional.device_identity:
        content.append(
            BinaryNode(
                tag=_DEVICE_IDENTITY_TAG, attrs={}, content=optional.device_identity
            )
        )
    for node in optional.custom_nodes:
        content.append(node)
    if len(optional.bot_participants) > 0:
        content.append(
            BinaryNode(
                tag=_BOT_TAG,
                attrs={},
                content=_build_encrypted_to_nodes(
                    optional.bot_participants, optional.mediatype
                ),
            )
        )


def _optional_nodes_of(
    device_identity: bytes | None,
    custom_nodes: Sequence[BinaryNode],
    bot_participants: Sequence[EncryptedParticipant],
    mediatype: str | None,
) -> _OptionalNodesInput:
    return _OptionalNodesInput(
        device_identity=device_identity,
        custom_nodes=custom_nodes,
        bot_participants=bot_participants,
        mediatype=mediatype,
    )


def build_button_addon_node(kind: WaButtonAddonKind) -> BinaryNode:
    """Build the ``<biz>`` sidecar advertising list/interactive button support."""
    if kind == "list":
        return BinaryNode(
            tag=_BIZ_TAG,
            attrs={},
            content=[
                BinaryNode(
                    tag=_LIST_TAG,
                    attrs={"type": "product_list", "v": "2"},
                    content=None,
                )
            ],
        )

    native_flow_name = "mixed" if kind == "interactive" else kind
    if native_flow_name == "mixed":
        native_flow_attrs: dict[str, str] = {"v": "9", "name": "mixed"}
    else:
        native_flow_attrs = {"name": native_flow_name}
    return BinaryNode(
        tag=_BIZ_TAG,
        attrs={},
        content=[
            BinaryNode(
                tag=_INTERACTIVE_TAG,
                attrs={"type": _NATIVE_FLOW_TAG, "v": "1"},
                content=[
                    BinaryNode(
                        tag=_NATIVE_FLOW_TAG,
                        attrs=native_flow_attrs,
                        content=None,
                    )
                ],
            )
        ],
    )


def build_direct_message_fanout_node(
    message_input: DirectMessageFanoutInput | GroupMessageFanoutInput,
) -> BinaryNode:
    """Build a 1:1 fanout ``<message>`` with per-device ``<enc>`` payloads."""
    if len(message_input.participants) == 0:
        raise ValueError("direct message fanout requires at least one participant")
    if isinstance(message_input, GroupMessageFanoutInput):
        group_phash = message_input.phash
        group_addressing_mode = message_input.addressing_mode
    else:
        group_phash = None
        group_addressing_mode = None
    attrs = _build_message_attrs(
        to=message_input.to,
        type=message_input.type,
        id=message_input.id,
        edit=message_input.edit,
        phash=group_phash,
        addressing_mode=group_addressing_mode,
        peer_recipient_pn=message_input.peer_recipient_pn,
        additional_attributes=message_input.additional_attributes,
    )
    content: list[BinaryNode] = [
        BinaryNode(
            tag=_PARTICIPANTS_TAG,
            attrs={},
            content=_build_encrypted_to_nodes(
                message_input.participants,
                message_input.mediatype,
                message_input.decrypt_fail,
            ),
        )
    ]
    _push_optional_nodes(
        content,
        _optional_nodes_of(
            message_input.device_identity,
            message_input.custom_nodes,
            message_input.bot_participants
            if isinstance(message_input, GroupMessageFanoutInput)
            else (),
            message_input.mediatype,
        ),
    )
    return BinaryNode(tag=_MESSAGE_TAG, attrs=attrs, content=content)


def build_group_sender_key_message_node(
    message_input: GroupSenderKeyMessageInput,
) -> BinaryNode:
    """Build a group ``<message>`` carrying participant ``<enc>`` plus ``skmsg``."""
    attrs = _build_message_attrs(
        to=message_input.to,
        type=message_input.type,
        id=message_input.id,
        edit=message_input.edit,
        phash=message_input.phash,
        addressing_mode=message_input.addressing_mode,
        peer_recipient_pn=message_input.peer_recipient_pn,
        additional_attributes=message_input.additional_attributes,
    )
    content: list[BinaryNode] = []
    if len(message_input.participants) > 0:
        content.append(
            BinaryNode(
                tag=_PARTICIPANTS_TAG,
                attrs={},
                content=_build_encrypted_to_nodes(
                    message_input.participants,
                    message_input.mediatype,
                    message_input.decrypt_fail,
                ),
            )
        )
    content.append(
        BinaryNode(
            tag=_ENC_TAG,
            attrs=_build_enc_attrs(
                "skmsg", message_input.mediatype, None, message_input.decrypt_fail
            ),
            content=message_input.group_ciphertext,
        )
    )
    _push_optional_nodes(
        content,
        _optional_nodes_of(
            message_input.device_identity,
            message_input.custom_nodes,
            message_input.bot_participants,
            message_input.mediatype,
        ),
    )
    return BinaryNode(tag=_MESSAGE_TAG, attrs=attrs, content=content)


def build_group_retry_message_node(
    message_input: GroupRetryMessageInput,
) -> BinaryNode:
    """Build a retry ``<message>`` addressed back at the requester device."""
    content: list[BinaryNode] = []
    if message_input.meta_node is not None:
        content.append(message_input.meta_node)
    content.append(
        BinaryNode(
            tag=_ENC_TAG,
            attrs=_build_enc_attrs(
                message_input.enc_type,
                message_input.mediatype,
                message_input.retry_count,
                message_input.decrypt_fail,
            ),
            content=message_input.ciphertext,
        )
    )
    if message_input.device_identity:
        content.append(
            BinaryNode(
                tag=_DEVICE_IDENTITY_TAG,
                attrs={},
                content=message_input.device_identity,
            )
        )
    attrs: dict[str, str] = {
        "to": message_input.to,
        "type": message_input.type,
        "id": message_input.id,
        "participant": message_input.requester_jid,
    }
    if message_input.addressing_mode:
        attrs["addressing_mode"] = message_input.addressing_mode
    return BinaryNode(tag=_MESSAGE_TAG, attrs=attrs, content=content)


def build_meta_node(attrs: Mapping[str, str]) -> BinaryNode:
    """Build a bare ``<meta>`` node carrying retry/context attributes."""
    return BinaryNode(tag=_META_TAG, attrs=dict(attrs), content=None)


__all__ = [
    "DirectMessageFanoutInput",
    "EncryptedParticipant",
    "GroupMessageFanoutInput",
    "GroupRetryMessageInput",
    "GroupSenderKeyMessageInput",
    "WaButtonAddonKind",
    "build_button_addon_node",
    "build_direct_message_fanout_node",
    "build_group_retry_message_node",
    "build_group_sender_key_message_node",
    "build_meta_node",
]
