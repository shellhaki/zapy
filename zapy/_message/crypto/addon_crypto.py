"""Encrypted message-addon helpers (mirrors ``src/message/crypto/addon-crypto.ts``).

Poll votes, reactions, edits, comments, and event responses are encrypted
with a per-use-case secret derived from the parent message's secret. This
module operates on ``WAProto_pb2`` messages directly: it needs real
protobuf encode/decode round-trips (the sibling ``zapy._message.encode``
helpers work on plain ``dict`` trees and cannot serve that here).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from zapy._crypto import aes_gcm_decrypt, aes_gcm_encrypt, sha256
from zapy._proto import WAProto_pb2
from zapy._protocol import defaults as _defaults
from zapy._store.contracts.message import WaMessageStore
from zapy._store.contracts.message_secret import (
    WaMessageSecretEntry,
    WaMessageSecretStore,
)
from zapy._util.bytes import bytes_to_hex
from zapy._util.primitives import to_error

from zapy._message.crypto.use_case_secret import (
    BytesLike,
    ModificationType,
    WA_MESSAGE_SECRET_BYTES,
    WA_USE_CASE_SECRET_MODIFICATION_TYPES,
    create_use_case_secret,
)

_WA_ADDON_ENCRYPTION_NONCE_BYTES = 12

_MAX_SAFE_INTEGER = 2**53 - 1

_ENVELOPE_FIELDS = (
    "ephemeralMessage",
    "groupMentionedMessage",
    "botInvokeMessage",
    "deviceSentMessage",
    "viewOnceMessage",
    "viewOnceMessageV2",
    "documentWithCaptionMessage",
    "groupStatusMessage",
    "groupStatusMessageV2",
    "botForwardedMessage",
    "lottieStickerMessage",
    "audioStickerMessage",
)

_SECRET_ENC_MESSAGE_EDIT = (
    WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value("MESSAGE_EDIT")
)
_SECRET_ENC_EVENT_EDIT = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "EVENT_EDIT"
)
_SECRET_ENC_POLL_EDIT = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "POLL_EDIT"
)
_SECRET_ENC_POLL_ADD_OPTION = (
    WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value("POLL_ADD_OPTION")
)

WaAddonKind = str


@dataclass(frozen=True, slots=True)
class WaAddonSenderPair:
    """One candidate ``(parent author, modifier)`` sender pair for decryption."""

    parent_msg_original_sender: str
    modification_sender: str


@dataclass(frozen=True, slots=True)
class WaIdentifiedEncAddon:
    """An encrypted addon envelope with its kind and target message key."""

    kind: WaAddonKind
    target_message_key: WAProto_pb2.MessageKey
    enc_payload: bytes
    enc_iv: bytes
    modification_type: ModificationType
    raw: WAProto_pb2.Message


@dataclass(frozen=True, slots=True)
class WaDecodedAddon:
    """A decrypted addon plaintext decoded into its typed protobuf message."""

    kind: WaAddonKind
    payload: (
        WAProto_pb2.Message.ReactionMessage
        | WAProto_pb2.Message.PollVoteMessage
        | WAProto_pb2.Message.EventResponseMessage
        | WAProto_pb2.Message.CommentMessage
        | WAProto_pb2.Message
    )
    selected_option_names: Sequence[str] | None = None


def should_use_addon_additional_data(modification_type: ModificationType) -> bool:
    """Return ``True`` when an addon kind binds AES-GCM additional data."""
    return (
        modification_type == WA_USE_CASE_SECRET_MODIFICATION_TYPES["POLL_VOTE"]
        or modification_type == WA_USE_CASE_SECRET_MODIFICATION_TYPES["EVENT_RESPONSE"]
    )


def build_addon_additional_data(stanza_id: str, add_on_sender_jid: str) -> bytes:
    """Build the canonical AES-GCM ``additionalData`` bytes for an addon."""
    if not stanza_id.strip():
        raise ValueError("stanza id must be a non-empty string")
    if not add_on_sender_jid.strip():
        raise ValueError("addon sender jid must be a non-empty string")
    return f"{stanza_id}\x00{add_on_sender_jid}".encode("utf-8")


def collect_unique_user_jids(
    *candidates: str | None,
) -> list[str]:
    """Deduplicate JID candidates as bare ``user@server`` (device stripped).

    Empty/whitespace-only values are dropped and unparseable values are
    skipped. Order is preserved (first wins).
    """
    out: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        try:
            user_jid = _to_user_jid(candidate)
        except ValueError:
            continue
        if user_jid in seen:
            continue
        seen.add(user_jid)
        out.append(user_jid)
    return out


def resolve_addon_parent_sender_from_key(
    target_message_key: WAProto_pb2.MessageKey, chat_is_group: bool
) -> str | None:
    """Resolve the parent-message author JID the peer encrypted with.

    In a group the author is the key's ``participant``; in 1:1 it is
    ``remoteJid``. A ``fromMe`` key is ours, so it carries no usable author.
    """
    if target_message_key.fromMe:
        return None
    raw = (
        target_message_key.participant
        if chat_is_group
        else target_message_key.remoteJid
    )
    collected = collect_unique_user_jids(raw if raw else None)
    return collected[0] if collected else None


def build_addon_sender_pairs(
    *,
    parent_candidates: Sequence[str],
    modification_candidates: Sequence[str],
) -> list[WaAddonSenderPair]:
    """Build the bounded LID, PN, and as-received sender rungs for decryption."""
    parents = [jid for jid in parent_candidates if _is_possible_addon_sender_jid(jid)]
    modifiers = [
        jid for jid in modification_candidates if _is_possible_addon_sender_jid(jid)
    ]
    pairs: list[WaAddonSenderPair] = []
    seen: set[str] = set()

    def add_pair(
        parent_msg_original_sender: str | None,
        modification_sender: str | None,
    ) -> None:
        if not parent_msg_original_sender or not modification_sender:
            return
        key = f"{parent_msg_original_sender}\x00{modification_sender}"
        if key in seen:
            return
        seen.add(key)
        pairs.append(
            WaAddonSenderPair(
                parent_msg_original_sender=parent_msg_original_sender,
                modification_sender=modification_sender,
            )
        )

    add_pair(
        next((jid for jid in parents if _is_lid_jid(jid)), None),
        next((jid for jid in modifiers if _is_lid_jid(jid)), None),
    )
    add_pair(
        next((jid for jid in parents if _is_user_jid(jid)), None),
        next((jid for jid in modifiers if _is_user_jid(jid)), None),
    )
    add_pair(
        parents[0] if parents else None,
        modifiers[0] if modifiers else None,
    )
    return pairs


def decrypt_addon_payload_with_sender_fallback(
    *,
    message_secret: BytesLike,
    stanza_id: str,
    sender_pairs: Sequence[WaAddonSenderPair],
    modification_type: ModificationType,
    ciphertext: BytesLike,
    iv: BytesLike,
) -> bytes:
    """Decrypt an addon payload, walking the sender rungs until one fits.

    Every attempt is local crypto over the same ciphertext, so a failed rung
    says nothing beyond "wrong sender pair" and never aborts the walk. Only
    an exhausted list throws, carrying the last error.

    # DEVIATION: synchronous; the TS version is ``async`` only because its
    crypto helpers are.
    """
    if len(sender_pairs) == 0:
        raise ValueError("addon sender pairs must not be empty")
    last_error: Exception | None = None
    for pair in sender_pairs:
        try:
            return decrypt_addon_payload(
                message_secret=_as_bytes(message_secret),
                stanza_id=stanza_id,
                parent_msg_original_sender=pair.parent_msg_original_sender,
                modification_sender=pair.modification_sender,
                modification_type=modification_type,
                ciphertext=_as_bytes(ciphertext),
                iv=_as_bytes(iv),
                additional_data=(
                    build_addon_additional_data(stanza_id, pair.modification_sender)
                    if should_use_addon_additional_data(modification_type)
                    else None
                ),
            )
        except Exception as error:  # noqa: BLE001 - last error is re-raised below
            last_error = error if isinstance(error, Exception) else to_error(error)
    assert last_error is not None
    raise last_error


def encrypt_addon_payload(
    *,
    message_secret: BytesLike,
    stanza_id: str,
    parent_msg_original_sender: str,
    modification_sender: str,
    modification_type: ModificationType,
    payload: BytesLike,
    iv: BytesLike,
    additional_data: BytesLike | None = None,
) -> bytes:
    """Encrypt an addon payload (poll vote, reaction, edit, ...) with AES-GCM.

    # DEVIATION: synchronous; the TS version is ``async`` only because its
    crypto helpers are.
    """
    secret = create_use_case_secret(
        message_secret=_as_bytes(message_secret),
        stanza_id=stanza_id,
        parent_msg_original_sender=parent_msg_original_sender,
        modification_sender=modification_sender,
        modification_type=modification_type,
    )
    nonce = _assert_addon_iv(iv)
    aad = _resolve_addon_additional_data(
        stanza_id=stanza_id,
        modification_sender=modification_sender,
        modification_type=modification_type,
        additional_data=(
            _as_bytes(additional_data) if additional_data is not None else None
        ),
    )
    return aes_gcm_encrypt(secret, nonce, _as_bytes(payload), aad)


def decrypt_addon_payload(
    *,
    message_secret: BytesLike,
    stanza_id: str,
    parent_msg_original_sender: str,
    modification_sender: str,
    modification_type: ModificationType,
    ciphertext: BytesLike,
    iv: BytesLike,
    additional_data: BytesLike | None = None,
) -> bytes:
    """Decrypt an addon payload encrypted with :func:`encrypt_addon_payload`.

    # DEVIATION: synchronous; the TS version is ``async`` only because its
    crypto helpers are.
    """
    secret = create_use_case_secret(
        message_secret=_as_bytes(message_secret),
        stanza_id=stanza_id,
        parent_msg_original_sender=parent_msg_original_sender,
        modification_sender=modification_sender,
        modification_type=modification_type,
    )
    nonce = _assert_addon_iv(iv)
    aad = _resolve_addon_additional_data(
        stanza_id=stanza_id,
        modification_sender=modification_sender,
        modification_type=modification_type,
        additional_data=(
            _as_bytes(additional_data) if additional_data is not None else None
        ),
    )
    return aes_gcm_decrypt(secret, nonce, _as_bytes(ciphertext), aad)


def identify_encrypted_addon(
    message: WAProto_pb2.Message,
) -> WaIdentifiedEncAddon | None:
    """Inspect a message and return its encrypted addon envelope, if any."""
    msg = _unwrap_message(message)
    if msg.HasField("encReactionMessage"):
        enc = msg.encReactionMessage
        if (
            enc.HasField("targetMessageKey")
            and len(enc.encPayload) > 0
            and len(enc.encIv) > 0
        ):
            return _identified(
                message,
                "reaction",
                enc.targetMessageKey,
                bytes(enc.encPayload),
                bytes(enc.encIv),
                WA_USE_CASE_SECRET_MODIFICATION_TYPES["ENC_REACTION"],
            )
    if msg.HasField("pollUpdateMessage"):
        poll_update = msg.pollUpdateMessage
        if (
            poll_update.HasField("vote")
            and len(poll_update.vote.encPayload) > 0
            and len(poll_update.vote.encIv) > 0
            and poll_update.HasField("pollCreationMessageKey")
        ):
            return _identified(
                message,
                "poll_vote",
                poll_update.pollCreationMessageKey,
                bytes(poll_update.vote.encPayload),
                bytes(poll_update.vote.encIv),
                WA_USE_CASE_SECRET_MODIFICATION_TYPES["POLL_VOTE"],
            )
    if msg.HasField("encEventResponseMessage"):
        enc = msg.encEventResponseMessage
        if (
            enc.HasField("eventCreationMessageKey")
            and len(enc.encPayload) > 0
            and len(enc.encIv) > 0
        ):
            return _identified(
                message,
                "event_response",
                enc.eventCreationMessageKey,
                bytes(enc.encPayload),
                bytes(enc.encIv),
                WA_USE_CASE_SECRET_MODIFICATION_TYPES["EVENT_RESPONSE"],
            )
    if msg.HasField("encCommentMessage"):
        enc = msg.encCommentMessage
        if (
            enc.HasField("targetMessageKey")
            and len(enc.encPayload) > 0
            and len(enc.encIv) > 0
        ):
            return _identified(
                message,
                "comment",
                enc.targetMessageKey,
                bytes(enc.encPayload),
                bytes(enc.encIv),
                WA_USE_CASE_SECRET_MODIFICATION_TYPES["ENC_COMMENT"],
            )
    if msg.HasField("secretEncryptedMessage"):
        enc = msg.secretEncryptedMessage
        if (
            enc.HasField("targetMessageKey")
            and enc.targetMessageKey.id
            and len(enc.encPayload) > 0
            and len(enc.encIv) == _WA_ADDON_ENCRYPTION_NONCE_BYTES
        ):
            mapped = _map_secret_enc_type(enc.secretEncType)
            if mapped is not None:
                kind, modification_type = mapped
                return _identified(
                    message,
                    kind,
                    enc.targetMessageKey,
                    bytes(enc.encPayload),
                    bytes(enc.encIv),
                    modification_type,
                )
    return None


def decode_addon_plaintext(kind: WaAddonKind, plaintext: BytesLike) -> WaDecodedAddon:
    """Decode decrypted addon plaintext into its typed protobuf message."""
    raw = _as_bytes(plaintext)
    if kind == "reaction":
        decoded = WAProto_pb2.Message.ReactionMessage()
        decoded.ParseFromString(raw)
        return WaDecodedAddon(kind=kind, payload=decoded)
    if kind == "poll_vote":
        decoded_vote = WAProto_pb2.Message.PollVoteMessage()
        decoded_vote.ParseFromString(raw)
        return WaDecodedAddon(
            kind=kind, payload=decoded_vote, selected_option_names=None
        )
    if kind == "event_response":
        decoded_event = WAProto_pb2.Message.EventResponseMessage()
        decoded_event.ParseFromString(raw)
        return WaDecodedAddon(kind=kind, payload=decoded_event)
    if kind == "comment":
        decoded_comment = WAProto_pb2.Message.CommentMessage()
        decoded_comment.ParseFromString(raw)
        return WaDecodedAddon(kind=kind, payload=decoded_comment)
    if kind in ("message_edit", "event_edit", "poll_edit", "poll_add_option"):
        decoded_message = WAProto_pb2.Message()
        decoded_message.ParseFromString(raw)
        return WaDecodedAddon(kind=kind, payload=decoded_message)
    raise ValueError(f"unknown addon kind: {kind}")


async def resolve_parent_message_secret(
    target_message_id: str,
    message_secret_store: WaMessageSecretStore,
    message_store: WaMessageStore,
) -> WaMessageSecretEntry | None:
    """Load the cached secret for a parent message, or recover it from disk."""
    cached = await message_secret_store.get(target_message_id)
    if cached is not None:
        return cached
    record = await message_store.get_by_id(target_message_id)
    if record is None or not record.message_bytes:
        return None
    try:
        decoded = WAProto_pb2.Message()
        decoded.ParseFromString(bytes(record.message_bytes))
    except Exception:
        return None
    if not decoded.HasField("messageContextInfo"):
        return None
    secret = bytes(decoded.messageContextInfo.messageSecret)
    if len(secret) != WA_MESSAGE_SECRET_BYTES:
        return None
    return WaMessageSecretEntry(secret=secret, sender_jid=record.sender_jid or "")


async def resolve_poll_option_names(
    selected_options: Sequence[bytes | bytearray],
    poll_creation_message_id: str,
    message_store: WaMessageStore,
) -> list[str] | None:
    """Map poll-vote option hashes back to their display names."""
    record = await message_store.get_by_id(poll_creation_message_id)
    if record is None or not record.message_bytes:
        return None
    try:
        decoded = WAProto_pb2.Message()
        decoded.ParseFromString(bytes(record.message_bytes))
    except Exception:
        return None
    poll_msg = _unwrap_message(decoded)
    options: Sequence[WAProto_pb2.Message.PollCreationMessage.Option] | None = None
    for field_name in (
        "pollCreationMessage",
        "pollCreationMessageV2",
        "pollCreationMessageV3",
        "pollCreationMessageV5",
    ):
        if poll_msg.HasField(field_name):
            options = getattr(poll_msg, field_name).options
            break
    if not options:
        return None
    hash_to_name: dict[str, str] = {}
    for option in options:
        name = option.optionName
        if not name:
            continue
        hash_to_name[bytes_to_hex(sha256(name.encode("utf-8")))] = name
    names: list[str] = []
    for selected in selected_options:
        name = hash_to_name.get(bytes_to_hex(bytes(selected)))
        if name is None:
            return None
        names.append(name)
    return names


def _identified(
    raw: WAProto_pb2.Message,
    kind: WaAddonKind,
    target_message_key: WAProto_pb2.MessageKey,
    enc_payload: bytes,
    enc_iv: bytes,
    modification_type: ModificationType,
) -> WaIdentifiedEncAddon:
    key_copy = WAProto_pb2.MessageKey()
    key_copy.CopyFrom(target_message_key)
    return WaIdentifiedEncAddon(
        kind=kind,
        target_message_key=key_copy,
        enc_payload=enc_payload,
        enc_iv=enc_iv,
        modification_type=modification_type,
        raw=raw,
    )


def _map_secret_enc_type(
    secret_enc_type: int,
) -> tuple[WaAddonKind, ModificationType] | None:
    types = WA_USE_CASE_SECRET_MODIFICATION_TYPES
    if secret_enc_type == _SECRET_ENC_MESSAGE_EDIT:
        return ("message_edit", types["MESSAGE_EDIT"])
    if secret_enc_type == _SECRET_ENC_EVENT_EDIT:
        return ("event_edit", types["EVENT_EDIT_ENCRYPTED"])
    if secret_enc_type == _SECRET_ENC_POLL_EDIT:
        return ("poll_edit", types["POLL_EDIT_ENCRYPTED"])
    if secret_enc_type == _SECRET_ENC_POLL_ADD_OPTION:
        return ("poll_add_option", types["POLL_ADD_OPTION"])
    return None


def _unwrap_message(message: WAProto_pb2.Message) -> WAProto_pb2.Message:
    """Descend every envelope layer to the content-carrying message."""
    msg = message
    while True:
        inner: WAProto_pb2.Message | None = None
        for field_name in _ENVELOPE_FIELDS:
            if not msg.HasField(field_name):
                continue
            wrapper = getattr(msg, field_name)
            candidate = wrapper.message if wrapper.HasField("message") else None
            if candidate is not None and isinstance(candidate, WAProto_pb2.Message):
                inner = candidate
                break
        if inner is None:
            return msg
        msg = inner


def _assert_addon_iv(iv: BytesLike) -> bytes:
    nonce = _as_bytes(iv)
    if len(nonce) != _WA_ADDON_ENCRYPTION_NONCE_BYTES:
        raise ValueError(
            f"addon iv must be {_WA_ADDON_ENCRYPTION_NONCE_BYTES} bytes "
            f"(got {len(nonce)})"
        )
    return nonce


def _resolve_addon_additional_data(
    *,
    stanza_id: str,
    modification_sender: str,
    modification_type: ModificationType,
    additional_data: bytes | None,
) -> bytes:
    if additional_data is not None:
        return additional_data
    if not should_use_addon_additional_data(modification_type):
        return b""
    return build_addon_additional_data(stanza_id, modification_sender)


def _as_bytes(value: BytesLike) -> bytes:
    if isinstance(value, bytes):
        return value
    return bytes(value)


def _is_jid_type(jid: str, server: str) -> bool:
    at_index = len(jid) - len(server) - 1
    if at_index < 1 or jid[at_index] != "@" or not jid.endswith(server):
        return False
    for i in range(at_index):
        if jid[i] == "@":
            return False
    return True


def _is_lid_jid(jid: str) -> bool:
    return _is_jid_type(jid, _defaults.LID_SERVER)


def _is_user_jid(jid: str) -> bool:
    return _is_jid_type(jid, _defaults.HOST_DOMAIN)


def _is_group_jid(jid: str) -> bool:
    return _is_jid_type(jid, _defaults.GROUP_SERVER)


def _is_broadcast_jid(jid: str) -> bool:
    return _is_jid_type(jid, _defaults.BROADCAST_SERVER)


def _is_newsletter_jid(jid: str) -> bool:
    return _is_jid_type(jid, _defaults.NEWSLETTER_SERVER)


def _is_group_or_broadcast_jid(jid: str) -> bool:
    return _is_group_jid(jid) or _is_broadcast_jid(jid)


def _is_possible_addon_sender_jid(jid: str) -> bool:
    return not _is_group_or_broadcast_jid(jid) and not _is_newsletter_jid(jid)


def _to_user_jid(jid: str) -> str:
    """Strip the device segment, returning the bare ``user@server`` JID."""
    at_index = jid.find("@")
    if 1 <= at_index < len(jid) - 1:
        colon_index = jid.find(":")
        if colon_index == -1 or colon_index > at_index:
            return jid
    user, server, _device = _parse_signal_address(jid)
    return f"{user}@{server}"


def _parse_signal_address(jid: str) -> tuple[str, str, int]:
    """Parse a JID into a ``(user, server, device)`` triple."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    server = jid[at_index + 1 :]
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return (jid[:at_index], server, 0)
    if colon_index >= at_index - 1:
        raise ValueError(f"invalid jid device: {jid}")
    device = 0
    for i in range(colon_index + 1, at_index):
        digit = ord(jid[i]) - 0x30
        if digit < 0 or digit > 9:
            raise ValueError(f"invalid jid device: {jid}")
        device = device * 10 + digit
        if device > _MAX_SAFE_INTEGER:
            raise ValueError(f"invalid jid device: {jid}")
    return (jid[:colon_index], server, device)
