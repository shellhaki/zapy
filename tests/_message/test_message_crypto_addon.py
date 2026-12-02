"""Port of ``src/message/crypto/__tests__/addon-crypto.test.ts``."""

from __future__ import annotations

import pytest

from zapy._message.crypto.addon_crypto import (
    build_addon_additional_data,
    build_addon_sender_pairs,
    collect_unique_user_jids,
    decode_addon_plaintext,
    decrypt_addon_payload,
    decrypt_addon_payload_with_sender_fallback,
    encrypt_addon_payload,
    identify_encrypted_addon,
    resolve_addon_parent_sender_from_key,
    should_use_addon_additional_data,
    WaAddonSenderPair,
)
from zapy._message.crypto.use_case_secret import (
    WA_USE_CASE_SECRET_MODIFICATION_TYPES,
    create_use_case_secret,
)
from zapy._proto import WAProto_pb2

TYPES = WA_USE_CASE_SECRET_MODIFICATION_TYPES
MESSAGE_EDIT = WAProto_pb2.Message.ProtocolMessage.Type.Value("MESSAGE_EDIT")
SECRET_MESSAGE_EDIT = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "MESSAGE_EDIT"
)
SECRET_EVENT_EDIT = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "EVENT_EDIT"
)
SECRET_POLL_EDIT = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "POLL_EDIT"
)
SECRET_POLL_ADD_OPTION = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "POLL_ADD_OPTION"
)
SECRET_MESSAGE_SCHEDULE = (
    WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value("MESSAGE_SCHEDULE")
)
SECRET_UNKNOWN = WAProto_pb2.Message.SecretEncryptedMessage.SecretEncType.Value(
    "UNKNOWN"
)

_BASE_SECRET = bytes([9]) * 32
_BASE_STANZA_ID = "msg-1"
_BASE_PARENT = "551100000000@s.whatsapp.net"
_BASE_MODIFIER = "551188888888@s.whatsapp.net"


def test_addon_helpers_encrypt_decrypt_payloads_and_validate_aad() -> None:
    plaintext = bytes([1, 2, 3, 4, 5])
    iv = bytes([7]) * 12
    ciphertext = encrypt_addon_payload(
        message_secret=_BASE_SECRET,
        stanza_id=_BASE_STANZA_ID,
        parent_msg_original_sender=_BASE_PARENT,
        modification_sender=_BASE_MODIFIER,
        modification_type=TYPES["POLL_VOTE"],
        payload=plaintext,
        iv=iv,
    )
    assert (
        decrypt_addon_payload(
            message_secret=_BASE_SECRET,
            stanza_id=_BASE_STANZA_ID,
            parent_msg_original_sender=_BASE_PARENT,
            modification_sender=_BASE_MODIFIER,
            modification_type=TYPES["POLL_VOTE"],
            ciphertext=ciphertext,
            iv=iv,
        )
        == plaintext
    )

    with pytest.raises(Exception):
        decrypt_addon_payload(
            message_secret=_BASE_SECRET,
            stanza_id=_BASE_STANZA_ID,
            parent_msg_original_sender=_BASE_PARENT,
            modification_sender=_BASE_MODIFIER,
            modification_type=TYPES["POLL_VOTE"],
            ciphertext=ciphertext,
            iv=iv,
            additional_data=bytes([1, 2, 3]),
        )

    with pytest.raises(ValueError, match="addon iv must be 12 bytes"):
        encrypt_addon_payload(
            message_secret=_BASE_SECRET,
            stanza_id=_BASE_STANZA_ID,
            parent_msg_original_sender=_BASE_PARENT,
            modification_sender=_BASE_MODIFIER,
            modification_type=TYPES["POLL_VOTE"],
            payload=plaintext,
            iv=bytes(8),
        )


def test_use_case_secret_derivation_is_deterministic_and_use_case_specific() -> None:
    report_left = create_use_case_secret(
        message_secret=bytes([5]) * 32,
        stanza_id="msg-1",
        parent_msg_original_sender="551100000000@s.whatsapp.net",
        modification_sender="551188888888@s.whatsapp.net",
        modification_type=TYPES["REPORT_TOKEN"],
    )
    report_right = create_use_case_secret(
        message_secret=bytes([5]) * 32,
        stanza_id="msg-1",
        parent_msg_original_sender="551100000000@s.whatsapp.net",
        modification_sender="551188888888@s.whatsapp.net",
        modification_type=TYPES["REPORT_TOKEN"],
    )
    poll_vote = create_use_case_secret(
        message_secret=bytes([5]) * 32,
        stanza_id="msg-1",
        parent_msg_original_sender="551100000000@s.whatsapp.net",
        modification_sender="551188888888@s.whatsapp.net",
        modification_type=TYPES["POLL_VOTE"],
    )
    assert len(report_left) == 32
    assert report_left == report_right
    assert report_left != poll_vote


def test_addon_aad_includes_salt_id_and_author_jid() -> None:
    aad = build_addon_additional_data("CHUNK-1", "551100000000@s.whatsapp.net")
    assert len(aad) > 0
    assert aad == build_addon_additional_data("CHUNK-1", "551100000000@s.whatsapp.net")
    assert aad != build_addon_additional_data("CHUNK-2", "551100000000@s.whatsapp.net")


def test_should_use_addon_additional_data() -> None:
    assert should_use_addon_additional_data(TYPES["POLL_VOTE"]) is True
    assert should_use_addon_additional_data(TYPES["EVENT_RESPONSE"]) is True
    assert should_use_addon_additional_data(TYPES["ENC_REACTION"]) is False
    assert should_use_addon_additional_data(TYPES["MESSAGE_EDIT"]) is False


def _secret_enc_case(
    label: str,
    kind: str,
    secret_enc_type: int,
    modification_type: str,
    plaintext_message: WAProto_pb2.Message,
) -> None:
    message_secret = bytes([11]) * 32
    iv = bytes([3]) * 12
    target_message_key = WAProto_pb2.MessageKey(
        remoteJid="551100000000@s.whatsapp.net", fromMe=False, id="PARENT-1"
    )
    plaintext = plaintext_message.SerializeToString()
    enc_payload = encrypt_addon_payload(
        message_secret=message_secret,
        stanza_id=target_message_key.id,
        parent_msg_original_sender="551100000000@s.whatsapp.net",
        modification_sender="551188888888@s.whatsapp.net",
        modification_type=modification_type,
        payload=plaintext,
        iv=iv,
    )
    wrapper = WAProto_pb2.Message(
        secretEncryptedMessage=WAProto_pb2.Message.SecretEncryptedMessage(
            targetMessageKey=target_message_key,
            encPayload=enc_payload,
            encIv=iv,
            secretEncType=secret_enc_type,
        )
    )
    identified = identify_encrypted_addon(wrapper)
    assert identified is not None, (
        f"expected secretEncryptedMessage to be identified ({label})"
    )
    assert identified.kind == kind
    assert identified.modification_type == modification_type
    assert identified.target_message_key.id == target_message_key.id

    decrypted = decrypt_addon_payload(
        message_secret=message_secret,
        stanza_id=target_message_key.id,
        parent_msg_original_sender="551100000000@s.whatsapp.net",
        modification_sender="551188888888@s.whatsapp.net",
        modification_type=identified.modification_type,
        ciphertext=identified.enc_payload,
        iv=identified.enc_iv,
    )
    decoded = decode_addon_plaintext(identified.kind, decrypted)
    assert decoded.kind == kind
    payload = decoded.payload
    assert isinstance(
        payload,
        WAProto_pb2.Message,
    ), "expected decoded payload to expose message"
    if kind == "poll_add_option":
        assert payload.pollAddOptionMessage.addOption.optionName == "new option"
    else:
        assert payload.protocolMessage.HasField("editedMessage")


def _protocol_edit_message(inner: WAProto_pb2.Message) -> WAProto_pb2.Message:
    return WAProto_pb2.Message(
        protocolMessage=WAProto_pb2.Message.ProtocolMessage(
            type=MESSAGE_EDIT, editedMessage=inner
        )
    )


def test_secret_encrypted_message_round_trip_message_edit() -> None:
    _secret_enc_case(
        "message_edit",
        "message_edit",
        SECRET_MESSAGE_EDIT,
        TYPES["MESSAGE_EDIT"],
        _protocol_edit_message(WAProto_pb2.Message(conversation="edited body")),
    )


def test_secret_encrypted_message_round_trip_event_edit() -> None:
    _secret_enc_case(
        "event_edit",
        "event_edit",
        SECRET_EVENT_EDIT,
        TYPES["EVENT_EDIT_ENCRYPTED"],
        _protocol_edit_message(
            WAProto_pb2.Message(
                eventMessage=WAProto_pb2.Message.EventMessage(name="renamed event")
            )
        ),
    )


def test_secret_encrypted_message_round_trip_poll_edit() -> None:
    _secret_enc_case(
        "poll_edit",
        "poll_edit",
        SECRET_POLL_EDIT,
        TYPES["POLL_EDIT_ENCRYPTED"],
        _protocol_edit_message(
            WAProto_pb2.Message(
                pollCreationMessage=WAProto_pb2.Message.PollCreationMessage(
                    name="renamed poll"
                )
            )
        ),
    )


def test_secret_encrypted_message_round_trip_poll_add_option() -> None:
    _secret_enc_case(
        "poll_add_option",
        "poll_add_option",
        SECRET_POLL_ADD_OPTION,
        TYPES["POLL_ADD_OPTION"],
        WAProto_pb2.Message(
            pollAddOptionMessage=WAProto_pb2.Message.PollAddOptionMessage(
                pollCreationMessageKey=WAProto_pb2.MessageKey(
                    remoteJid="120363000000000000@g.us",
                    fromMe=False,
                    id="PARENT-1",
                ),
                addOption=WAProto_pb2.Message.PollCreationMessage.Option(
                    optionName="new option"
                ),
            )
        ),
    )


@pytest.mark.parametrize("secret_enc_type", [SECRET_MESSAGE_SCHEDULE, SECRET_UNKNOWN])
def test_secret_encrypted_message_with_schedule_or_unknown_is_not_identified(
    secret_enc_type: int,
) -> None:
    wrapper = WAProto_pb2.Message(
        secretEncryptedMessage=WAProto_pb2.Message.SecretEncryptedMessage(
            targetMessageKey=WAProto_pb2.MessageKey(
                remoteJid="551100000000@s.whatsapp.net",
                fromMe=False,
                id="PARENT-2",
            ),
            encPayload=bytes(16),
            encIv=bytes(12),
            secretEncType=secret_enc_type,
        )
    )
    assert identify_encrypted_addon(wrapper) is None


def test_secret_encrypted_message_with_non_12_byte_iv_is_not_identified() -> None:
    wrapper = WAProto_pb2.Message(
        secretEncryptedMessage=WAProto_pb2.Message.SecretEncryptedMessage(
            targetMessageKey=WAProto_pb2.MessageKey(
                remoteJid="551100000000@s.whatsapp.net",
                fromMe=False,
                id="PARENT-3",
            ),
            encPayload=bytes(16),
            encIv=bytes(8),
            secretEncType=SECRET_MESSAGE_EDIT,
        )
    )
    assert identify_encrypted_addon(wrapper) is None


def test_resolve_addon_parent_sender_from_key_reads_author_the_sender_addressed() -> (
    None
):
    assert (
        resolve_addon_parent_sender_from_key(
            WAProto_pb2.MessageKey(
                remoteJid="142971525722223@lid", fromMe=False, id="POLL1"
            ),
            False,
        )
        == "142971525722223@lid"
    )
    assert (
        resolve_addon_parent_sender_from_key(
            WAProto_pb2.MessageKey(
                remoteJid="120363@g.us",
                fromMe=False,
                id="POLL1",
                participant="551100000000:3@s.whatsapp.net",
            ),
            True,
        )
        == "551100000000@s.whatsapp.net"
    )
    assert (
        resolve_addon_parent_sender_from_key(
            WAProto_pb2.MessageKey(remoteJid="chat@lid", fromMe=True, id="POLL1"),
            False,
        )
        is None
    )
    assert (
        resolve_addon_parent_sender_from_key(
            WAProto_pb2.MessageKey(remoteJid="not-a-jid", fromMe=False, id="POLL1"),
            False,
        )
        is None
    )
    assert (
        resolve_addon_parent_sender_from_key(
            WAProto_pb2.MessageKey(
                remoteJid="120363@g.us",
                fromMe=False,
                id="POLL1",
                participant="@s.whatsapp.net",
            ),
            True,
        )
        is None
    )


def test_collect_unique_user_jids_strips_devices_and_drops_duplicates() -> None:
    assert collect_unique_user_jids(
        "56410217926709:49@lid",
        "56410217926709@lid",
        "5519981790250@s.whatsapp.net",
        "",
        None,
        "5519981790250:1@s.whatsapp.net",
    ) == ["56410217926709@lid", "5519981790250@s.whatsapp.net"]


def test_build_addon_sender_pairs_orders_lid_pn_and_original() -> None:
    assert build_addon_sender_pairs(
        parent_candidates=[
            "5511999999999@s.whatsapp.net",
            "142971525722223@lid",
        ],
        modification_candidates=[
            "5511888888888@s.whatsapp.net",
            "120363000000000000@g.us",
            "56410217926709@lid",
        ],
    ) == [
        WaAddonSenderPair(
            parent_msg_original_sender="142971525722223@lid",
            modification_sender="56410217926709@lid",
        ),
        WaAddonSenderPair(
            parent_msg_original_sender="5511999999999@s.whatsapp.net",
            modification_sender="5511888888888@s.whatsapp.net",
        ),
    ]


def test_vote_synced_from_own_device_pairs_account_with_itself() -> None:
    us = "142971525722223@lid"
    peer = "56410217926709@lid"
    peer_pn = "5511888888888@s.whatsapp.net"
    target_message_key = WAProto_pb2.MessageKey(remoteJid=peer, fromMe=True, id="POLL1")
    assert resolve_addon_parent_sender_from_key(target_message_key, False) is None
    parent_candidates = collect_unique_user_jids(
        resolve_addon_parent_sender_from_key(target_message_key, False), us
    )
    modification_candidates = collect_unique_user_jids(us, peer, peer_pn)
    assert build_addon_sender_pairs(
        parent_candidates=parent_candidates,
        modification_candidates=modification_candidates,
    ) == [WaAddonSenderPair(parent_msg_original_sender=us, modification_sender=us)]


def test_build_addon_sender_pairs_keeps_hosted_sender_on_as_received_rung() -> None:
    hosted_sender = "6116570308623@hosted.lid"
    assert build_addon_sender_pairs(
        parent_candidates=["142971525722223@lid"],
        modification_candidates=["120363000000000000@g.us", hosted_sender],
    ) == [
        WaAddonSenderPair(
            parent_msg_original_sender="142971525722223@lid",
            modification_sender=hosted_sender,
        )
    ]


def _poll_vote_plaintext(selected_byte: int) -> bytes:
    encoded = WAProto_pb2.Message.PollVoteMessage(
        selectedOptions=[bytes([selected_byte]) * 32]
    ).SerializeToString()
    return bytes(encoded)


def test_fallback_walks_past_a_rung_that_fails_before_the_cipher() -> None:
    message_secret = bytes([13]) * 32
    stanza_id = "3EB022B08C137DCAE1E403"
    parent_lid = "142971525722223@lid"
    voter_lid = "56410217926709@lid"
    plaintext = _poll_vote_plaintext(7)
    iv = bytes([8]) * 12
    ciphertext = encrypt_addon_payload(
        message_secret=message_secret,
        stanza_id=stanza_id,
        parent_msg_original_sender=parent_lid,
        modification_sender=voter_lid,
        modification_type=TYPES["POLL_VOTE"],
        payload=plaintext,
        iv=iv,
    )
    recovered = decrypt_addon_payload_with_sender_fallback(
        message_secret=message_secret,
        stanza_id=stanza_id,
        sender_pairs=[
            WaAddonSenderPair(
                parent_msg_original_sender=parent_lid, modification_sender="   "
            ),
            WaAddonSenderPair(
                parent_msg_original_sender=parent_lid, modification_sender=voter_lid
            ),
        ],
        modification_type=TYPES["POLL_VOTE"],
        ciphertext=ciphertext,
        iv=iv,
    )
    assert bytes(recovered) == bytes(plaintext)


def test_fallback_recovers_when_stored_parent_is_pn_but_vote_used_lid() -> None:
    message_secret = bytes([11]) * 32
    stanza_id = "3EB022B08C137DCAE1E401"
    parent_lid = "142971525722223@lid"
    parent_pn = "5511999999999@s.whatsapp.net"
    voter_lid = "56410217926709@lid"
    plaintext = _poll_vote_plaintext(3)
    iv = bytes([5]) * 12
    ciphertext = encrypt_addon_payload(
        message_secret=message_secret,
        stanza_id=stanza_id,
        parent_msg_original_sender=parent_lid,
        modification_sender=voter_lid,
        modification_type=TYPES["POLL_VOTE"],
        payload=plaintext,
        iv=iv,
    )
    with pytest.raises(Exception):
        decrypt_addon_payload(
            message_secret=message_secret,
            stanza_id=stanza_id,
            parent_msg_original_sender=parent_pn,
            modification_sender=voter_lid,
            modification_type=TYPES["POLL_VOTE"],
            ciphertext=ciphertext,
            iv=iv,
        )
    recovered = decrypt_addon_payload_with_sender_fallback(
        message_secret=message_secret,
        stanza_id=stanza_id,
        sender_pairs=[
            WaAddonSenderPair(
                parent_msg_original_sender=parent_pn, modification_sender=voter_lid
            ),
            WaAddonSenderPair(
                parent_msg_original_sender=parent_lid, modification_sender=voter_lid
            ),
        ],
        modification_type=TYPES["POLL_VOTE"],
        ciphertext=ciphertext,
        iv=iv,
    )
    assert bytes(recovered) == bytes(plaintext)


def test_fallback_retries_paired_senders_without_cross_product() -> None:
    message_secret = bytes([12]) * 32
    stanza_id = "3EB022B08C137DCAE1E402"
    parent_lid = "142971525722223@lid"
    parent_pn = "5511999999999@s.whatsapp.net"
    voter_lid = "56410217926709@lid"
    voter_pn = "5511888888888@s.whatsapp.net"
    plaintext = _poll_vote_plaintext(4)
    iv = bytes([6]) * 12
    ciphertext = encrypt_addon_payload(
        message_secret=message_secret,
        stanza_id=stanza_id,
        parent_msg_original_sender=parent_lid,
        modification_sender=voter_lid,
        modification_type=TYPES["POLL_VOTE"],
        payload=plaintext,
        iv=iv,
    )
    with pytest.raises(Exception):
        decrypt_addon_payload_with_sender_fallback(
            message_secret=message_secret,
            stanza_id=stanza_id,
            sender_pairs=[
                WaAddonSenderPair(
                    parent_msg_original_sender=parent_pn,
                    modification_sender=voter_pn,
                ),
                WaAddonSenderPair(
                    parent_msg_original_sender=parent_lid,
                    modification_sender=voter_pn,
                ),
            ],
            modification_type=TYPES["POLL_VOTE"],
            ciphertext=ciphertext,
            iv=iv,
        )
    recovered = decrypt_addon_payload_with_sender_fallback(
        message_secret=message_secret,
        stanza_id=stanza_id,
        sender_pairs=[
            WaAddonSenderPair(
                parent_msg_original_sender=parent_pn,
                modification_sender=voter_pn,
            ),
            WaAddonSenderPair(
                parent_msg_original_sender=parent_lid,
                modification_sender=voter_lid,
            ),
        ],
        modification_type=TYPES["POLL_VOTE"],
        ciphertext=ciphertext,
        iv=iv,
    )
    assert bytes(recovered) == bytes(plaintext)


def test_fallback_with_empty_sender_pairs_throws() -> None:
    with pytest.raises(ValueError, match="addon sender pairs must not be empty"):
        decrypt_addon_payload_with_sender_fallback(
            message_secret=bytes([1]) * 32,
            stanza_id="msg-1",
            sender_pairs=[],
            modification_type=TYPES["POLL_VOTE"],
            ciphertext=bytes(16),
            iv=bytes(12),
        )


def test_identify_encrypted_addon_reaction_and_poll_vote_paths() -> None:
    key = WAProto_pb2.MessageKey(
        remoteJid="551100000000@s.whatsapp.net", fromMe=False, id="MSG-1"
    )
    reaction = WAProto_pb2.Message(
        encReactionMessage=WAProto_pb2.Message.EncReactionMessage(
            targetMessageKey=key, encPayload=bytes([1, 2, 3]), encIv=bytes(12)
        )
    )
    identified = identify_encrypted_addon(reaction)
    assert identified is not None
    assert identified.kind == "reaction"
    assert identified.modification_type == TYPES["ENC_REACTION"]

    vote_payload = _poll_vote_plaintext(9)
    vote = WAProto_pb2.Message(
        pollUpdateMessage=WAProto_pb2.Message.PollUpdateMessage(
            pollCreationMessageKey=key,
            vote=WAProto_pb2.Message.PollEncValue(
                encPayload=vote_payload, encIv=bytes(12)
            ),
        )
    )
    identified_vote = identify_encrypted_addon(vote)
    assert identified_vote is not None
    assert identified_vote.kind == "poll_vote"
    assert identified_vote.modification_type == TYPES["POLL_VOTE"]
    assert identify_encrypted_addon(WAProto_pb2.Message(conversation="hi")) is None
