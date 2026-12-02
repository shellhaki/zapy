"""Port of the remaining oracle builder tests (account-sync through usync)."""

from __future__ import annotations

import pytest

from zapy._transport.node.builders.account_sync import (
    build_account_blocklist_sync_iq,
    build_account_devices_sync_iq,
    build_account_picture_sync_iq,
    build_clear_dirty_bits_iq,
    build_list_participating_groups_iq,
    build_newsletter_metadata_sync_iq,
    WaDirtyBit,
)
from zapy._transport.node.builders.bot import (
    build_bot_list_iq,
    build_bot_profile_usync_user_node_content,
    build_get_bot_profile_usync_query_node,
)
from zapy._transport.node.builders.community import (
    BuildUnlinkSubGroupsIqInput,
    SubGroupLink,
    build_deactivate_community_iq,
    build_link_sub_groups_iq,
    build_linked_groups_participants_iq,
    build_unlink_sub_groups_iq,
)
from zapy._transport.node.builders.group import (
    BuildCreateGroupIqInput,
    build_cancel_membership_requests_iq,
    build_create_group_iq,
    build_get_membership_approval_requests_iq,
    build_group_participant_change_iq,
    build_join_linked_group_iq,
    build_leave_group_iq,
    build_membership_requests_action_iq,
    build_set_group_ephemeral_iq,
    build_set_group_member_add_mode_iq,
    build_set_group_member_link_mode_iq,
    build_set_group_member_share_group_history_mode_iq,
)
from zapy._transport.node.builders.mobile import (
    ClientPairingProps,
    PairDeviceIqInput,
    build_key_index_list_publish_iq,
    build_pair_device_iq,
    build_primary_hello_iq,
    build_remove_all_companion_devices_iq,
    build_remove_companion_device_primary_iq,
    KeyIndexListPublishInput,
    PrimaryHelloInput,
)
from zapy._transport.node.builders.newsletter import (
    BuildNewsletterMessageInput,
    BuildNewsletterMessageUpdatesInput,
    BuildNewsletterMessagesInput,
    BuildNewsletterViewReceiptInput,
    build_newsletter_message_node,
    build_newsletter_message_updates_iq,
    build_newsletter_messages_iq,
    build_newsletter_subscribe_live_updates_iq,
    build_newsletter_view_receipt_node,
)
from zapy._transport.node.builders.prekeys import (
    MissingPreKeysDeviceTarget,
    MissingPreKeysUserTarget,
    PreKeyRecordInput,
    RegistrationInfoInput,
    SignedPreKeyRecordInput,
    build_missing_pre_keys_fetch_iq,
    build_pre_key_upload_iq,
    build_signed_pre_key_rotate_iq,
    to_raw_pub_key,
)
from zapy._transport.node.builders.privacy import (
    WaBlocklistTarget,
    WaPrivacyDisallowedListEntry,
    build_blocklist_block_iq,
    build_blocklist_unblock_iq,
    build_get_blocklist_iq,
    build_get_privacy_disallowed_list_iq,
    build_get_privacy_settings_iq,
    build_set_privacy_category_iq,
    build_set_privacy_disallowed_list_iq,
)
from zapy._transport.node.builders.privacy_token import (
    BuildPrivacyTokenIqInput,
    build_cs_token_message_node,
    build_privacy_token_iq_node,
    build_tc_token_message_node,
)
from zapy._transport.node.builders.profile import (
    BuildUsernameLookupContactNodeInput,
    build_delete_profile_picture_iq,
    build_get_disappearing_mode_usync_query_node,
    build_get_profile_picture_iq,
    build_get_status_usync_query_nodes,
    build_get_text_status_usync_query_node,
    build_get_username_usync_query_node,
    build_set_disappearing_mode_iq,
    build_set_profile_picture_iq,
    build_set_status_iq,
    build_username_lookup_contact_node,
    build_username_lookup_usync_query_nodes,
)
from zapy._transport.node.builders.retry import (
    RetryKey,
    RetryKeyBundle,
    RetryReceiptNodeInput,
    build_retry_receipt_node,
)
from zapy._transport.node.builders.usync import (
    BuildUsyncIqInput,
    BuildUsyncUserNodeInput,
    build_usync_iq,
    build_usync_user_node,
    parse_usync_result_envelope,
)
from zapy._transport.types import BinaryNode


def _children(node: BinaryNode) -> list[BinaryNode]:
    assert isinstance(node.content, list)
    return node.content


def test_usync_composes_query_and_list_nodes() -> None:
    custom = build_usync_user_node(
        BuildUsyncUserNodeInput(
            jid="5511888888888@s.whatsapp.net",
            attrs={"pn_jid": "5511888888888@s.whatsapp.net"},
            content=[BinaryNode(tag="contact", attrs={})],
        )
    )
    iq = build_usync_iq(
        BuildUsyncIqInput(
            sid="sid-2",
            mode="query",
            context="interactive",
            query_protocol_nodes=(BinaryNode(tag="devices", attrs={"version": "2"}),),
            users=(
                BuildUsyncUserNodeInput(jid="5511999999999@s.whatsapp.net"),
                BuildUsyncUserNodeInput(
                    jid=custom.attrs["jid"],
                    attrs={"pn_jid": custom.attrs["pn_jid"]},
                    content=custom.content,
                ),
            ),
        )
    )
    assert iq.attrs["type"] == "get"
    assert iq.attrs["xmlns"] == "usync"
    assert iq.attrs["to"] == "s.whatsapp.net"
    usync = _children(iq)[0]
    assert usync.tag == "usync"
    assert usync.attrs["sid"] == "sid-2"
    assert usync.attrs["index"] == "0"
    assert usync.attrs["last"] == "true"
    assert usync.attrs["mode"] == "query"
    assert usync.attrs["context"] == "interactive"
    query_node = next(c for c in _children(usync) if c.tag == "query")
    assert _children(query_node)[0].tag == "devices"
    list_node = next(c for c in _children(usync) if c.tag == "list")
    assert len(_children(list_node)) == 2
    assert _children(list_node)[1].attrs["pn_jid"] == "5511888888888@s.whatsapp.net"

    with pytest.raises(ValueError, match="at least one protocol node"):
        build_usync_iq(BuildUsyncIqInput(sid="invalid"))


def test_usync_envelope_parsing() -> None:
    response = BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[
            BinaryNode(
                tag="usync",
                attrs={},
                content=[
                    BinaryNode(
                        tag="result",
                        attrs={},
                        content=[
                            BinaryNode(
                                tag="bot",
                                attrs={},
                                content=[
                                    BinaryNode(
                                        tag="error",
                                        attrs={
                                            "code": "400",
                                            "text": "bad-request",
                                            "backoff": "598",
                                        },
                                    )
                                ],
                            ),
                            BinaryNode(tag="contact", attrs={"refresh": "3600"}),
                            BinaryNode(tag="status", attrs={}),
                        ],
                    ),
                    BinaryNode(tag="list", attrs={}),
                ],
            )
        ],
    )
    envelope = parse_usync_result_envelope(response)
    assert envelope.errors["bot"].code == 400
    assert envelope.errors["bot"].text == "bad-request"
    assert envelope.errors["bot"].backoff_seconds == 598
    assert envelope.refresh == {"contact": 3600}

    assert (
        parse_usync_result_envelope(
            BinaryNode(tag="iq", attrs={"type": "result"})
        ).errors
        == {}
    )

    no_result = BinaryNode(
        tag="iq",
        attrs={"type": "result"},
        content=[BinaryNode(tag="usync", attrs={})],
    )
    assert parse_usync_result_envelope(no_result).refresh == {}


def test_account_sync_builders() -> None:
    devices = build_account_devices_sync_iq(
        ["5511999999999@s.whatsapp.net", "5511888888888@s.whatsapp.net"], "sid-1"
    )
    assert devices.attrs["type"] == "get"
    assert devices.attrs["to"] == "s.whatsapp.net"
    usync = _children(devices)[0]
    assert usync.tag == "usync"
    assert usync.attrs["sid"] == "sid-1"
    list_node = next(c for c in _children(usync) if c.tag == "list")
    assert len(_children(list_node)) == 2

    picture = build_account_picture_sync_iq("5511999999999@s.whatsapp.net")
    assert picture.attrs["type"] == "get"
    assert picture.attrs["target"] == "5511999999999@s.whatsapp.net"

    blocklist = build_account_blocklist_sync_iq()
    assert blocklist.attrs["type"] == "get"
    assert blocklist.content is None

    groups = build_list_participating_groups_iq()
    assert groups.attrs["type"] == "get"
    participating = _children(groups)[0]
    assert participating.tag == "participating"
    assert len(_children(participating)) == 2

    newsletter = build_newsletter_metadata_sync_iq()
    assert newsletter.attrs["type"] == "get"
    assert _children(newsletter)[0].tag == "my_addons"

    clear = build_clear_dirty_bits_iq(
        [WaDirtyBit(type="groups", timestamp=11), WaDirtyBit(type="x", timestamp=22)]
    )
    assert clear.attrs["type"] == "set"
    assert _children(clear)[0].attrs["type"] == "groups"
    assert _children(clear)[1].attrs["timestamp"] == "22"


def test_group_builders() -> None:
    with_description = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="new group",
            participants=["5511999999999@s.whatsapp.net"],
            description="hello",
        )
    )
    assert with_description.attrs["type"] == "set"
    create = _children(with_description)[0]
    assert create.tag == "create"
    assert any(c.tag == "description" for c in _children(create))

    without = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="no description",
            participants=["5511888888888@s.whatsapp.net"],
        )
    )
    assert not any(c.tag == "description" for c in _children(_children(without)[0]))

    change = build_group_participant_change_iq(
        group_jid="1234@g.us",
        action="remove",
        participants=[
            "5511777777777@s.whatsapp.net",
            "5511666666666@s.whatsapp.net",
        ],
    )
    assert change.attrs["to"] == "1234@g.us"
    remove = _children(change)[0]
    assert remove.tag == "remove"
    assert len(_children(remove)) == 2

    leave = build_leave_group_iq(["1@g.us", "2@g.us"])
    assert leave.attrs["type"] == "set"
    assert _children(leave)[0].tag == "leave"

    add_mode = build_set_group_member_add_mode_iq(
        group_jid="120363@g.us", mode="admin_add"
    )
    assert add_mode.attrs["to"] == "120363@g.us"
    assert add_mode.attrs["xmlns"] == "w:g2"
    assert _children(add_mode)[0].tag == "member_add_mode"
    assert _children(add_mode)[0].content == "admin_add"

    link_mode = build_set_group_member_link_mode_iq(
        group_jid="120363@g.us", mode="admin_link"
    )
    assert _children(link_mode)[0].tag == "member_link_mode"

    share_mode = build_set_group_member_share_group_history_mode_iq(
        group_jid="120363@g.us", mode="all_member_share"
    )
    assert _children(share_mode)[0].tag == "member_share_group_history_mode"

    no_trigger = build_set_group_ephemeral_iq(
        group_jid="120363@g.us", expiration_seconds=86400
    )
    ephemeral = _children(no_trigger)[0]
    assert ephemeral.tag == "ephemeral"
    assert ephemeral.attrs["expiration"] == "86400"
    assert "trigger" not in ephemeral.attrs

    with_trigger = build_set_group_ephemeral_iq(
        group_jid="120363@g.us", expiration_seconds=604800, trigger=1
    )
    assert _children(with_trigger)[0].attrs["trigger"] == "1"

    membership = build_get_membership_approval_requests_iq("parent@g.us")
    assert membership.attrs["to"] == "parent@g.us"
    assert _children(membership)[0].tag == "membership_approval_requests"

    action = build_membership_requests_action_iq(
        group_jid="parent@g.us",
        approve=["a@s.whatsapp.net"],
        reject=["b@s.whatsapp.net", "c@s.whatsapp.net"],
    )
    root = _children(action)[0]
    assert root.tag == "membership_requests_action"
    by_tag = {c.tag: c for c in _children(root)}
    assert len(_children(by_tag["approve"])) == 1
    assert len(_children(by_tag["reject"])) == 2
    with pytest.raises(ValueError, match="approve or reject"):
        build_membership_requests_action_iq(group_jid="p@g.us")

    cancel = build_cancel_membership_requests_iq(
        group_jid="parent@g.us", participant_jids=["x@s.whatsapp.net"]
    )
    assert _children(cancel)[0].tag == "cancel_membership_requests"
    with pytest.raises(ValueError, match="at least one participant"):
        build_cancel_membership_requests_iq(group_jid="p@g.us", participant_jids=[])

    join = build_join_linked_group_iq(
        group_jid="parent@g.us", sub_group_jid="sub@g.us", type="community"
    )
    join_root = _children(join)[0]
    assert join_root.tag == "join_linked_group"
    assert join_root.attrs["jid"] == "sub@g.us"
    assert join_root.attrs["type"] == "community"

    community = build_create_group_iq(
        BuildCreateGroupIqInput(
            subject="My Community",
            participants=[],
            parent={"default_membership_approval_mode": "request_required"},
            allow_non_admin_sub_group_creation=True,
            create_general_chat=True,
        )
    )
    create_node = _children(community)[0]
    by_tag = {c.tag: c for c in _children(create_node)}
    assert by_tag["parent"].attrs["default_membership_approval_mode"] == (
        "request_required"
    )
    assert "allow_non_admin_sub_group_creation" in by_tag
    assert "create_general_chat" in by_tag

    open_community = build_create_group_iq(
        BuildCreateGroupIqInput(subject="Open", participants=[], parent=True)
    )
    open_parent = next(
        c for c in _children(_children(open_community)[0]) if c.tag == "parent"
    )
    assert "default_membership_approval_mode" not in open_parent.attrs


def test_community_builders() -> None:
    link = build_link_sub_groups_iq(
        community_jid="parent@g.us",
        sub_groups=[
            SubGroupLink(jid="a@g.us"),
            SubGroupLink(jid="b@g.us", hidden=True),
        ],
    )
    assert link.attrs["to"] == "parent@g.us"
    assert link.attrs["type"] == "set"
    links = _children(link)[0]
    assert links.tag == "links"
    groups = _children(_children(links)[0])
    assert len(groups) == 2
    assert groups[0].attrs["jid"] == "a@g.us"
    assert groups[0].content is None
    assert _children(groups[1])[0].tag == "hidden_group"

    with pytest.raises(ValueError):
        build_link_sub_groups_iq(community_jid="p@g.us", sub_groups=[])

    unlink = build_unlink_sub_groups_iq(
        BuildUnlinkSubGroupsIqInput(
            community_jid="parent@g.us",
            sub_group_jids=["a@g.us", "b@g.us"],
            remove_orphaned_members=True,
        )
    )
    root = _children(unlink)[0]
    assert root.tag == "unlink"
    assert root.attrs["unlink_type"] == "sub_group"
    unlink_groups = _children(root)
    assert unlink_groups[0].attrs["remove_orphaned_members"] == "true"

    plain = build_unlink_sub_groups_iq(
        BuildUnlinkSubGroupsIqInput(
            community_jid="parent@g.us", sub_group_jids=["x@g.us"]
        )
    )
    assert (
        _children(_children(plain)[0])[0].attrs.get("remove_orphaned_members") is None
    )

    deactivate = build_deactivate_community_iq("parent@g.us")
    assert deactivate.attrs["to"] == "parent@g.us"
    assert _children(deactivate)[0].tag == "delete_parent"

    linked = build_linked_groups_participants_iq("parent@g.us")
    assert linked.attrs["type"] == "get"
    assert _children(linked)[0].tag == "linked_groups_participants"


def test_privacy_token_builders() -> None:
    iq = build_privacy_token_iq_node(
        BuildPrivacyTokenIqInput(jid="5511999999999@s.whatsapp.net", timestamp_s=123)
    )
    assert iq.attrs["type"] == "set"
    assert iq.attrs["to"] == "s.whatsapp.net"
    tokens = _children(iq)[0]
    assert tokens.tag == "tokens"
    token = _children(tokens)[0]
    assert token.attrs["jid"] == "5511999999999@s.whatsapp.net"
    assert token.attrs["type"] == "trusted_contact"
    assert token.attrs["t"] == "123"

    custom = build_privacy_token_iq_node(
        BuildPrivacyTokenIqInput(
            jid="5511888888888:12@s.whatsapp.net",
            timestamp_s=456,
            type="custom_type",
        )
    )
    custom_token = _children(_children(custom)[0])[0]
    assert custom_token.attrs["jid"] == "5511888888888@s.whatsapp.net"
    assert custom_token.attrs["type"] == "custom_type"

    tc = build_tc_token_message_node(b"\x07")
    assert tc.tag == "tctoken"
    assert tc.content == b"\x07"

    cs = build_cs_token_message_node(b"\x08")
    assert cs.tag == "cstoken"
    assert cs.content == b"\x08"


def test_privacy_builders() -> None:
    settings = build_get_privacy_settings_iq()
    assert settings.attrs["type"] == "get"
    assert settings.attrs["xmlns"] == "privacy"
    assert _children(settings)[0].tag == "privacy"

    category = build_set_privacy_category_iq("online", "match_last_seen")
    payload = _children(_children(category)[0])[0]
    assert payload.tag == "category"
    assert payload.attrs == {"name": "online", "value": "match_last_seen"}

    disallowed = build_get_privacy_disallowed_list_iq("status", False)
    privacy = _children(disallowed)[0]
    assert "addressing_mode" not in privacy.attrs
    lst = _children(privacy)[0]
    assert lst.attrs == {"name": "status", "value": "contact_blacklist"}

    lid = build_get_privacy_disallowed_list_iq("last", True)
    assert _children(lid)[0].attrs["addressing_mode"] == "lid"

    write = build_set_privacy_disallowed_list_iq(
        "last",
        [
            WaPrivacyDisallowedListEntry(
                action="add", lid_jid="999@lid", pn_jid="5511@s.whatsapp.net"
            ),
            WaPrivacyDisallowedListEntry(action="remove", lid_jid="888@lid"),
        ],
        "1785262526802",
        True,
    )
    write_privacy = _children(write)[0]
    assert write_privacy.attrs["addressing_mode"] == "lid"
    write_category = _children(write_privacy)[0]
    assert write_category.attrs == {
        "name": "last",
        "value": "contact_blacklist",
        "dhash": "1785262526802",
    }
    users = _children(write_category)
    assert users[0].attrs == {
        "action": "add",
        "jid": "999@lid",
        "pn_jid": "5511@s.whatsapp.net",
    }
    assert users[1].attrs == {"action": "remove", "jid": "888@lid"}

    pn_write = build_set_privacy_disallowed_list_iq(
        "last",
        [WaPrivacyDisallowedListEntry(action="add", pn_jid="5511@s.whatsapp.net")],
        None,
        False,
    )
    pn_category = _children(_children(pn_write)[0])[0]
    assert pn_category.attrs["dhash"] == "none"
    assert _children(pn_category)[0].attrs == {
        "action": "add",
        "jid": "5511@s.whatsapp.net",
    }

    blocklist = build_get_blocklist_iq()
    assert blocklist.attrs["xmlns"] == "blocklist"
    assert blocklist.content is None

    non_migrated = build_blocklist_block_iq(
        WaBlocklistTarget(pn_jid="5511999999999@s.whatsapp.net")
    )
    assert _children(non_migrated)[0].attrs == {
        "action": "block",
        "jid": "5511999999999@s.whatsapp.net",
    }

    migrated = build_blocklist_block_iq(
        WaBlocklistTarget(lid_jid="999@lid", pn_jid="5511999999999@s.whatsapp.net")
    )
    assert _children(migrated)[0].attrs == {
        "action": "block",
        "jid": "999@lid",
        "pn_jid": "5511999999999@s.whatsapp.net",
    }

    username_first = build_blocklist_block_iq(
        WaBlocklistTarget(
            lid_jid="88880000@lid", pn_jid="5511@s.whatsapp.net", username="joao"
        )
    )
    assert _children(username_first)[0].attrs == {
        "action": "block",
        "jid": "88880000@lid",
        "username": "joao",
    }

    display = build_blocklist_block_iq(
        WaBlocklistTarget(lid_jid="88880000@lid", display_name="Joao")
    )
    assert _children(display)[0].attrs == {
        "action": "block",
        "jid": "88880000@lid",
        "display_name": "Joao",
    }

    unknown = build_blocklist_block_iq(WaBlocklistTarget(lid_jid="88880000@lid"))
    assert _children(unknown)[0].attrs == {
        "action": "block",
        "jid": "88880000@lid",
        "unknown_identifier": "true",
    }

    unblock = build_blocklist_unblock_iq("999@lid")
    assert _children(unblock)[0].attrs == {"jid": "999@lid", "action": "unblock"}


def test_retry_builder() -> None:
    node = build_retry_receipt_node(
        RetryReceiptNodeInput(
            stanza_id="stanza-1",
            to="5511@s.whatsapp.net",
            original_msg_id="msg-1",
            retry_count=1,
            t="100",
            registration_id=321,
            keys=RetryKeyBundle(
                identity=bytes(32),
                key=RetryKey(id=7, public_key=bytes([1] * 32)),
                skey=RetryKey(
                    id=8, public_key=bytes([2] * 32), signature=bytes([3] * 64)
                ),
                device_identity=b"\x01\x02\x03",
            ),
        )
    )
    assert node.tag == "receipt"
    assert node.attrs["type"] == "retry"
    content = _children(node)
    assert any(c.tag == "registration" for c in content)
    assert any(c.tag == "keys" for c in content)
    assert content[0].attrs["error"] == "0"

    bare = build_retry_receipt_node(
        RetryReceiptNodeInput(
            stanza_id="stanza-2",
            to="5511@s.whatsapp.net",
            original_msg_id="msg-2",
            retry_count=2,
            t="200",
            registration_id=777,
            participant="5511:2@s.whatsapp.net",
            recipient="5511:3@s.whatsapp.net",
            error=409,
            category_peer=True,
        )
    )
    assert bare.attrs["participant"] == "5511:2@s.whatsapp.net"
    assert bare.attrs["recipient"] == "5511:3@s.whatsapp.net"
    assert bare.attrs["category"] == "peer"
    assert not any(c.tag == "keys" for c in _children(bare))
    assert _children(bare)[0].attrs["error"] == "409"


def test_prekeys_builders() -> None:
    upload = build_pre_key_upload_iq(
        RegistrationInfoInput(identity_public_key=bytes([1] * 32), registration_id=100),
        SignedPreKeyRecordInput(
            key_id=9, public_key=bytes([3] * 32), signature=bytes([5] * 64)
        ),
        [
            PreKeyRecordInput(key_id=11, public_key=bytes([7] * 32)),
            PreKeyRecordInput(key_id=12, public_key=bytes([8] * 32)),
        ],
    )
    assert upload.tag == "iq"
    assert upload.attrs["type"] == "set"
    assert upload.attrs["xmlns"] == "encrypt"
    assert _children(upload)[0].tag != "op"

    rotate = build_signed_pre_key_rotate_iq(
        SignedPreKeyRecordInput(
            key_id=9, public_key=bytes([3] * 32), signature=bytes([5] * 64)
        )
    )
    assert rotate.attrs["type"] == "set"
    assert _children(rotate)[0].tag == "rotate"

    fetch = build_missing_pre_keys_fetch_iq(
        [
            MissingPreKeysUserTarget(
                user_jid="5511@s.whatsapp.net",
                reason_identity=True,
                devices=(MissingPreKeysDeviceTarget(device_id=2, registration_id=123),),
            ),
            MissingPreKeysUserTarget(
                user_jid="5512@s.whatsapp.net",
                devices=(MissingPreKeysDeviceTarget(device_id=3, registration_id=124),),
            ),
        ]
    )
    assert fetch.attrs["type"] == "get"
    key_fetch = _children(fetch)[0]
    assert key_fetch.tag == "key_fetch"
    assert _children(_children(key_fetch)[0])[0].tag == "device"

    assert to_raw_pub_key(bytes([9] * 32)) == bytes([5]) + bytes([9] * 32)


def test_newsletter_message_builders() -> None:
    to = "120363025343298869@newsletter"
    text = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="text", to=to, id="S1", plaintext=b"\x01\x02\x03"
        )
    )
    assert text.attrs["type"] == "text"
    assert text.attrs["id"] == "S1"
    assert _children(text)[0].tag == "plaintext"

    media = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="media", to=to, id="S2", plaintext=b"\x09", media_type="image"
        )
    )
    assert media.attrs["type"] == "media"
    assert _children(media)[0].attrs["mediatype"] == "image"

    edit = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="edit-text", to=to, parent_message_id="PARENT1", plaintext=b"\x01"
        )
    )
    assert edit.attrs["id"] == "PARENT1"
    assert edit.attrs["edit"] == "3"

    reaction = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="reaction",
            to=to,
            id="S3",
            parent_message_server_id=99,
            reaction_code="1f44d",
        )
    )
    assert reaction.attrs["server_id"] == "99"
    assert _children(reaction)[0].attrs["code"] == "1f44d"

    revoke = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="revoke", to=to, parent_message_id="ORIG-MSG-1"
        )
    )
    assert revoke.attrs["edit"] == "8"
    assert revoke.attrs["id"] == "ORIG-MSG-1"
    assert "server_id" not in revoke.attrs

    poll_create = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="poll-creation", to=to, id="PC1", plaintext=b"\x03"
        )
    )
    assert poll_create.attrs["type"] == "poll"
    assert _children(poll_create)[1].attrs["polltype"] == "creation"

    poll_vote = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="poll-vote",
            to=to,
            id="PV1",
            parent_message_server_id=99,
            votes=(b"\x01\x01", b"\x02\x02"),
        )
    )
    assert _children(poll_vote)[0].tag == "votes"
    assert len(_children(_children(poll_vote)[0])) == 2
    assert _children(poll_vote)[1].attrs["polltype"] == "vote"

    with pytest.raises(ValueError, match="at least one vote"):
        build_newsletter_message_node(
            BuildNewsletterMessageInput(
                kind="poll-vote",
                to=to,
                id="PVERR",
                parent_message_server_id=1,
                votes=(),
            )
        )

    receipt = build_newsletter_view_receipt_node(
        BuildNewsletterViewReceiptInput(to=to, id="R1", item_server_ids=(10, 20))
    )
    assert receipt.attrs["type"] == "view"
    assert _children(_children(receipt)[0])[0].attrs["server_id"] == "10"
    with pytest.raises(ValueError, match="at least one item"):
        build_newsletter_view_receipt_node(
            BuildNewsletterViewReceiptInput(to=to, id="R2", item_server_ids=())
        )

    user_wins = build_newsletter_message_node(
        BuildNewsletterMessageInput(
            kind="text",
            to=to,
            id="S1",
            plaintext=b"\x01",
            additional_attributes={"category": "peer", "type": "media"},
        )
    )
    assert user_wins.attrs["type"] == "media"
    assert user_wins.attrs["category"] == "peer"

    fetch = build_newsletter_messages_iq(
        BuildNewsletterMessagesInput(
            newsletter_jid="120363025343298869@newsletter", count=50, before=1234
        )
    )
    assert fetch.attrs["type"] == "get"
    assert fetch.attrs["xmlns"] == "newsletter"
    assert _children(fetch)[0].tag == "messages"
    assert _children(fetch)[0].attrs["before"] == "1234"

    updates = build_newsletter_message_updates_iq(
        BuildNewsletterMessageUpdatesInput(
            newsletter_jid="120363025343298869@newsletter",
            count=100,
            since=1700000000,
            after=50,
        )
    )
    assert _children(updates)[0].tag == "message_updates"
    assert _children(updates)[0].attrs["after"] == "50"

    with pytest.raises(ValueError, match="before or after"):
        build_newsletter_message_updates_iq(
            BuildNewsletterMessageUpdatesInput(
                newsletter_jid="120363025343298869@newsletter",
                count=100,
                since=1700000000,
            )
        )

    live = build_newsletter_subscribe_live_updates_iq("1@newsletter")
    assert live.attrs["type"] == "set"
    assert _children(live)[0].tag == "live_updates"


def test_bot_and_profile_builders() -> None:
    bot_list = build_bot_list_iq()
    assert bot_list.attrs["type"] == "get"
    assert bot_list.attrs["to"] == "s.whatsapp.net"
    assert bot_list.attrs["xmlns"] == "bot"
    assert _children(bot_list)[0].tag == "bot"
    assert _children(bot_list)[0].attrs["v"] == "2"

    assert _children(build_bot_list_iq("3"))[0].attrs["v"] == "3"

    usync_node = build_get_bot_profile_usync_query_node()
    assert usync_node.tag == "bot"

    disappearing = build_set_disappearing_mode_iq(86400)
    assert disappearing.attrs["xmlns"] == "disappearing_mode"
    assert _children(disappearing)[0].attrs["duration"] == "86400"

    picture = build_get_profile_picture_iq("1@s.whatsapp.net")
    assert picture.attrs["xmlns"] == "w:profile:picture"
    assert picture.attrs["target"] == "1@s.whatsapp.net"

    set_picture = build_set_profile_picture_iq(b"\x01\x02")
    assert set_picture.attrs["type"] == "set"
    assert _children(set_picture)[0].tag == "picture"

    deleted = build_delete_profile_picture_iq("1@s.whatsapp.net")
    assert deleted.attrs["type"] == "set"
    assert deleted.attrs["target"] == "1@s.whatsapp.net"
    assert deleted.content is None

    assert _children(build_set_status_iq("hello"))[0].tag == "status"

    lookups = build_username_lookup_usync_query_nodes()
    assert [n.tag for n in lookups] == ["contact", "business"]
    assert lookups[0].attrs["addressing_mode"] == "lid"

    contact = build_username_lookup_contact_node(
        BuildUsernameLookupContactNodeInput(username="joao", username_key="1234")
    )
    assert contact.attrs == {"username": "joao", "pin": "1234"}
    assert build_username_lookup_contact_node(
        BuildUsernameLookupContactNodeInput(username="joao")
    ).attrs == {"username": "joao"}

    status_nodes = build_get_status_usync_query_nodes()
    assert [n.tag for n in status_nodes] == ["contact", "status", "picture"]

    assert build_get_text_status_usync_query_node().tag == "text_status"
    assert build_get_username_usync_query_node().tag == "username"
    assert build_get_disappearing_mode_usync_query_node().tag == "disappearing_mode"

    content = build_bot_profile_usync_user_node_content("p1")
    assert content[0].tag == "bot"


def test_mobile_builders() -> None:
    pair = build_pair_device_iq(
        PairDeviceIqInput(
            ref="ref-1",
            companion_noise_public_key=b"\x01",
            device_identity_bytes=b"\x02",
            key_index_list_bytes=b"\x03",
            key_index_list_timestamp_seconds=99,
            client_props=ClientPairingProps(
                is_chat_db_lid_migrated=True,
                is_syncd_pure_lid_session=True,
                is_syncd_snapshot_recovery_enabled=False,
            ),
        )
    )
    assert pair.attrs["type"] == "set"
    assert pair.attrs["xmlns"] == "md"
    pair_device = _children(pair)[0]
    assert pair_device.tag == "pair-device"
    by_tag = {c.tag: c for c in _children(pair_device)}
    assert by_tag["ref"].content == "ref-1"
    assert by_tag["client-props"].content is not None
    assert by_tag["key-index-list"].attrs["ts"] == "99"

    key_index = build_key_index_list_publish_iq(
        KeyIndexListPublishInput(key_index_list_bytes=b"\x04", timestamp_seconds=5)
    )
    assert key_index.attrs["type"] == "set"

    one = build_remove_companion_device_primary_iq("1:2@s.whatsapp.net", "gone")
    assert _children(one)[0].attrs == {
        "jid": "1:2@s.whatsapp.net",
        "reason": "gone",
    }

    all_devices = build_remove_all_companion_devices_iq("gone")
    assert _children(all_devices)[0].attrs == {"all": "true", "reason": "gone"}
    spared = build_remove_all_companion_devices_iq(
        "gone", exclude_hosted_companion=True
    )
    assert _children(spared)[0].attrs["exclude_hosted_companion"] == "true"

    hello = build_primary_hello_iq(
        PrimaryHelloInput(
            ref="r", wrapped_primary_ephemeral_pub=b"\x01", primary_identity_pub=b"\x02"
        )
    )
    assert hello.attrs["type"] == "set"
    reg = _children(hello)[0]
    assert reg.attrs["stage"] == "primary_hello"
