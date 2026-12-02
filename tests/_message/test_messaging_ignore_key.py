"""Port of ``src/client/messaging/__tests__/ignore-key.test.ts``."""

from __future__ import annotations

import pytest

from zapy._message.messaging.ignore_key import (
    IgnoreKeyIdentity,
    WaIgnoreKey,
    WaIgnoreKeyContext,
    create_ignore_key_filter,
    extract_ignore_key_context,
    matches_ignore_key,
    validate_ignore_key,
)
from zapy._transport.types import BinaryNode

PN = "5511999990000@s.whatsapp.net"
LID = "99887766554433@lid"
ME_JID = "5511777770000:25@s.whatsapp.net"


def _message(attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag="message", attrs=dict(attrs))


def _receipt(attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag="receipt", attrs=dict(attrs))


def _notification(attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag="notification", attrs=dict(attrs))


def _presence(attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag="presence", attrs=dict(attrs))


def _call(attrs: dict[str, str]) -> BinaryNode:
    return BinaryNode(tag="call", attrs=dict(attrs))


def test_matches_remote_jid_literally_against_from_attr() -> None:
    node = _message({"from": PN, "id": "X"})
    assert matches_ignore_key(node, WaIgnoreKey(remote_jid=PN), None) is True
    assert (
        matches_ignore_key(node, WaIgnoreKey(remote_jid="other@s.whatsapp.net"), None)
        is False
    )


def test_message_remote_jid_matches_via_sender_pn_and_sender_lid() -> None:
    lid_addressed = _message({"from": LID, "sender_pn": PN, "id": "X"})
    assert matches_ignore_key(lid_addressed, WaIgnoreKey(remote_jid=PN), None) is True

    pn_addressed = _message({"from": PN, "sender_lid": LID, "id": "X"})
    assert matches_ignore_key(pn_addressed, WaIgnoreKey(remote_jid=LID), None) is True


def test_remote_jid_list_means_or_across_candidates() -> None:
    node = _message({"from": PN, "id": "X"})
    assert (
        matches_ignore_key(
            node, WaIgnoreKey(remote_jid=["other@s.whatsapp.net", PN]), None
        )
        is True
    )
    assert (
        matches_ignore_key(
            node,
            WaIgnoreKey(remote_jid=["other@s.whatsapp.net", "another@s.whatsapp.net"]),
            None,
        )
        is False
    )


def test_malformed_jid_candidates_are_skipped_not_thrown() -> None:
    node = _message({"from": PN, "id": "X"})
    assert (
        matches_ignore_key(node, WaIgnoreKey(remote_jid=["not-a-jid", PN]), None)
        is True
    )
    assert (
        matches_ignore_key(node, WaIgnoreKey(remote_jid=["not-a-jid"]), None) is False
    )


def test_participant_matches_via_participant_pn_and_lid() -> None:
    node = _message(
        {"from": "group@g.us", "participant": LID, "participant_pn": PN, "id": "X"}
    )
    assert matches_ignore_key(node, WaIgnoreKey(participant=PN), None) is True
    assert matches_ignore_key(node, WaIgnoreKey(participant=LID), None) is True
    assert (
        matches_ignore_key(
            node, WaIgnoreKey(participant="someone-else@s.whatsapp.net"), None
        )
        is False
    )


def test_and_between_multiple_fields_requires_all_to_match() -> None:
    node = _message({"from": PN, "id": "X"})
    assert matches_ignore_key(node, WaIgnoreKey(remote_jid=PN, id="X"), None) is True
    assert matches_ignore_key(node, WaIgnoreKey(remote_jid=PN, id="Y"), None) is False


def test_from_me_true_matches_stanza_from_me_jid_user() -> None:
    own_echo = _message({"from": ME_JID, "id": "X"})
    peer = _message({"from": PN, "id": "X"})
    assert matches_ignore_key(own_echo, WaIgnoreKey(from_me=True), ME_JID) is True
    assert matches_ignore_key(peer, WaIgnoreKey(from_me=True), ME_JID) is False


def test_from_me_false_matches_only_peer_sourced_stanzas() -> None:
    own_echo = _message({"from": ME_JID, "id": "X"})
    peer = _message({"from": PN, "id": "X"})
    assert matches_ignore_key(own_echo, WaIgnoreKey(from_me=False), ME_JID) is False
    assert matches_ignore_key(peer, WaIgnoreKey(from_me=False), ME_JID) is True


def test_from_me_against_missing_me_jid_yields_no_match() -> None:
    node = _message({"from": ME_JID, "id": "X"})
    assert matches_ignore_key(node, WaIgnoreKey(from_me=True), None) is False


def test_only_restricts_matching_to_listed_kinds() -> None:
    msg = _message({"from": PN, "id": "X"})
    ack = _receipt({"from": PN, "id": "X"})
    desc = WaIgnoreKey(remote_jid=PN, only=["message"])
    assert matches_ignore_key(msg, desc, None) is True
    assert matches_ignore_key(ack, desc, None) is False


def test_default_scope_covers_receipt_notification_presence_chatstate_call() -> None:
    desc = WaIgnoreKey(remote_jid=PN)
    assert matches_ignore_key(_receipt({"from": PN}), desc, None) is True
    assert matches_ignore_key(_notification({"from": PN}), desc, None) is True
    assert matches_ignore_key(_presence({"from": PN}), desc, None) is True
    assert matches_ignore_key(_call({"from": PN}), desc, None) is True


def test_id_only_meaningful_for_message_receipt_notification_call() -> None:
    assert (
        matches_ignore_key(_presence({"from": PN}), WaIgnoreKey(id="X"), None) is False
    )


def test_non_addressed_tags_never_match() -> None:
    irrelevant = BinaryNode(tag="iq", attrs={"from": PN, "id": "X"})
    assert matches_ignore_key(irrelevant, WaIgnoreKey(remote_jid=PN), None) is False


def test_call_sender_lid_serves_as_additional_from_candidate() -> None:
    node = _call({"from": LID, "sender_lid": LID, "id": "C1"})
    assert matches_ignore_key(node, WaIgnoreKey(remote_jid=LID), None) is True


def test_validate_rejects_empty_descriptor() -> None:
    with pytest.raises(ValueError, match="at least one match field"):
        validate_ignore_key(WaIgnoreKey())


def test_validate_rejects_empty_remote_jid_list() -> None:
    with pytest.raises(ValueError, match="remoteJid array is empty"):
        validate_ignore_key(WaIgnoreKey(remote_jid=[]))


def test_validate_rejects_empty_only_list() -> None:
    with pytest.raises(ValueError, match="only array is empty"):
        validate_ignore_key(WaIgnoreKey(remote_jid=PN, only=[]))


def test_validate_accepts_valid_combinations() -> None:
    validate_ignore_key(WaIgnoreKey(remote_jid=PN))
    validate_ignore_key(WaIgnoreKey(remote_jid=[PN, LID], only=["message"]))
    validate_ignore_key(WaIgnoreKey(from_me=True, only=["message"]))
    validate_ignore_key(WaIgnoreKey(participant=PN, only=["message", "notification"]))
    validate_ignore_key(WaIgnoreKey(id="X", only=["message"]))


def test_extract_context_returns_kind_from_and_participant() -> None:
    node = _message({"from": "group@g.us", "participant": LID, "id": "X"})
    assert extract_ignore_key_context(node, ME_JID) == WaIgnoreKeyContext(
        kind="message",
        remote_jid="group@g.us",
        from_me=False,
        id="X",
        participant=LID,
    )


def test_extract_context_from_me_resolves_against_sender_pn() -> None:
    own_echo = _message({"from": LID, "sender_pn": ME_JID, "id": "X"})
    ctx = extract_ignore_key_context(own_echo, ME_JID)
    assert ctx is not None and ctx.from_me is True


def test_extract_context_returns_none_for_non_addressable_tags() -> None:
    iq = BinaryNode(tag="iq", attrs={"from": PN})
    assert extract_ignore_key_context(iq, ME_JID) is None


def test_extract_context_strips_device_segment() -> None:
    direct = _message({"from": "5511999990000:12@s.whatsapp.net", "id": "X"})
    assert extract_ignore_key_context(direct, ME_JID) is not None
    ctx = extract_ignore_key_context(direct, ME_JID)
    assert ctx is not None and ctx.remote_jid == PN

    group = _message({"from": "group@g.us", "participant": "99887766554433:7@lid"})
    group_ctx = extract_ignore_key_context(group, ME_JID)
    assert group_ctx is not None and group_ctx.participant == LID


def test_predicate_sees_device_stripped_remote_jid() -> None:
    identity = IgnoreKeyIdentity(me_jid=ME_JID)
    stanza_filter = create_ignore_key_filter(
        lambda ctx: ctx.remote_jid == PN, lambda: identity
    )
    assert stanza_filter(_message({"from": "5511999990000:12@s.whatsapp.net"})) is True
    assert stanza_filter(_message({"from": PN, "id": "X"})) is True
    assert stanza_filter(_message({"from": "5511000001111:3@s.whatsapp.net"})) is False


def test_userless_server_from_passes_through_without_throwing() -> None:
    node = _notification({"from": "s.whatsapp.net"})
    ctx = extract_ignore_key_context(node, ME_JID)
    assert ctx is not None and ctx.remote_jid == "s.whatsapp.net"
    assert matches_ignore_key(node, WaIgnoreKey(remote_jid=PN), None) is False


def test_predicate_filter_routes_parsed_context_and_drops_non_addressable() -> None:
    identity = IgnoreKeyIdentity(me_jid=ME_JID)
    stanza_filter = create_ignore_key_filter(
        lambda ctx: ctx.kind == "message" and ctx.id == "DROP", lambda: identity
    )
    assert stanza_filter(_message({"from": PN, "id": "DROP"})) is True
    assert stanza_filter(_message({"from": PN, "id": "KEEP"})) is False
    assert stanza_filter(_receipt({"from": PN, "id": "DROP"})) is False
    assert (
        stanza_filter(BinaryNode(tag="iq", attrs={"from": PN, "id": "DROP"})) is False
    )


def test_predicate_filter_forwards_non_message_kinds() -> None:
    identity = IgnoreKeyIdentity(me_jid=ME_JID)
    stanza_filter = create_ignore_key_filter(
        lambda ctx: ctx.kind == "receipt" and ctx.id == "DROP", lambda: identity
    )
    assert stanza_filter(_receipt({"from": PN, "id": "DROP"})) is True
    assert stanza_filter(_receipt({"from": PN, "id": "KEEP"})) is False
    assert stanza_filter(_message({"from": PN, "id": "DROP"})) is False


def test_descriptor_filter_delegates_to_matches_ignore_key() -> None:
    identity = IgnoreKeyIdentity(me_jid=ME_JID)
    stanza_filter = create_ignore_key_filter(
        WaIgnoreKey(remote_jid=PN, only=["message"]), lambda: identity
    )
    assert stanza_filter(_message({"from": PN, "id": "X"})) is True
    assert stanza_filter(_receipt({"from": PN, "id": "X"})) is False


def test_filter_never_drops_peer_message_from_own_account() -> None:
    me = IgnoreKeyIdentity(me_jid=ME_JID, me_lid="248614316187824:26@lid")
    catch_all = create_ignore_key_filter(lambda _ctx: True, lambda: me)
    by_jid = create_ignore_key_filter(
        WaIgnoreKey(remote_jid="248614316187824@lid"), lambda: me
    )
    from_me = create_ignore_key_filter(WaIgnoreKey(from_me=True), lambda: me)

    lid_peer = _message({"from": "248614316187824@lid", "category": "peer", "id": "X"})
    pn_peer = _message(
        {"from": "5511777770000@s.whatsapp.net", "category": "peer", "id": "X"}
    )
    for stanza_filter in (catch_all, by_jid, from_me):
        assert stanza_filter(lid_peer) is False
    assert catch_all(pn_peer) is False
    assert from_me(pn_peer) is False

    self_sent = _message({"from": "248614316187824@lid", "recipient": LID, "id": "X"})
    assert catch_all(self_sent) is True
    assert by_jid(self_sent) is True


def test_filter_still_drops_peer_stamped_message_from_another_account() -> None:
    me = IgnoreKeyIdentity(me_jid=ME_JID, me_lid="248614316187824:26@lid")
    stanza_filter = create_ignore_key_filter(WaIgnoreKey(remote_jid=LID), lambda: me)
    assert stanza_filter(_message({"from": LID, "category": "peer", "id": "X"})) is True
    assert (
        create_ignore_key_filter(lambda _ctx: True, lambda: None)(
            _message({"from": LID, "category": "peer"})
        )
        is True
    )
