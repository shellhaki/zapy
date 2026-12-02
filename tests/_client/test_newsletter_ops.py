"""Tests for admin/discovery/mex/messaging/content newsletter ops."""

from __future__ import annotations

import json
from typing import Any

import pytest

from zapy._client.newsletter.admin import create_admin_ops
from zapy._client.newsletter.content import (
    BuildNewsletterContentOptions,
    WaNewsletterMediaInput,
    build_media_upload_url,
    build_newsletter_message_content,
    select_media_upload_host,
)
from zapy._client.newsletter.discovery import create_discovery_ops
from zapy._client.newsletter.messaging import create_messaging_ops
from zapy._client.newsletter.mex import (
    WaNewsletterMexDeps,
    build_tos_query_iq,
    build_tos_update_iq,
    ensure_tos_accepted,
    parse_tos_query_response,
)
from zapy._client.newsletter.types import (
    WaNewsletterCreateInput,
    WaNewsletterMuteInput,
    WaNewsletterReactInput,
    WaNewsletterRevokeInput,
    WaNewsletterSendOptions,
    WaNewsletterSendResult,
    WaNewsletterUpdateInput,
    WaNewsletterViewReceiptInput,
    WaNewsletterVotePollInput,
)
from zapy._infra.log import create_noop_logger
from zapy._transport.types import BinaryNode


class _MexSocket:
    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def run_mex_query(self, op_key: str, variables: dict[str, Any]) -> Any | None:
        self.calls.append((op_key, variables))
        return self.responses.get(op_key)


def _mex_deps(socket: _MexSocket, **overrides: Any) -> WaNewsletterMexDeps:
    params: dict[str, Any] = {
        "mex_socket": socket,
        "logger": create_noop_logger(),
    }
    params.update(overrides)
    return WaNewsletterMexDeps(**params)


def _envelope() -> dict[str, Any]:
    return {
        "id": "n@newsletter",
        "state": {"type": "ACTIVE"},
        "thread_metadata": {"name": {"text": "News"}},
    }


async def test_admin_create_auto_accepts_tos_and_parses_metadata() -> None:
    tos_queries: list[BinaryNode] = []

    async def _query(context: str, node: BinaryNode, timeout: Any) -> BinaryNode:
        tos_queries.append(node)
        if context == "newsletter.query_tos":
            return BinaryNode(
                tag="iq",
                attrs={"type": "result"},
                content=[
                    BinaryNode(
                        tag="tos",
                        attrs={"refresh": "3600"},
                        content=[
                            BinaryNode(
                                tag="notice",
                                attrs={"id": "tos-1", "state": "false"},
                            )
                        ],
                    )
                ],
            )
        return BinaryNode(tag="iq", attrs={"type": "result"})

    socket = _MexSocket({"CreateNewsletter": {"xwa2_newsletter_create": _envelope()}})
    ops = create_admin_ops(
        _mex_deps(
            socket,
            query_with_context=_query,
            get_ab_prop_string=lambda name: "tos-1",
        )
    )
    metadata = await ops.create(WaNewsletterCreateInput(name="News", description="d"))
    assert metadata.jid == "n@newsletter"
    assert metadata.name == "News"
    assert socket.calls[0][0] == "CreateNewsletter"
    assert len(tos_queries) == 2


async def test_admin_create_raises_without_envelope() -> None:
    ops = create_admin_ops(_mex_deps(_MexSocket()))
    with pytest.raises(ValueError, match="newsletter create returned no envelope"):
        await ops.create(WaNewsletterCreateInput(name="x"))


async def test_admin_update_pictures_and_reaction_settings() -> None:
    socket = _MexSocket({"UpdateNewsletter": {"xwa2_newsletter_update": _envelope()}})
    ops = create_admin_ops(_mex_deps(socket))
    metadata = await ops.update(
        "n@newsletter",
        WaNewsletterUpdateInput(
            name="New", has_picture=True, picture=None, reaction_codes_setting="👍"
        ),
    )
    assert metadata.name == "News"
    _, variables = socket.calls[0]
    assert variables["updates"]["picture"] is None
    assert variables["updates"]["reaction_codes"] == {"value": "👍"}


async def test_admin_fetch_insights_requires_metric() -> None:
    ops = create_admin_ops(_mex_deps(_MexSocket()))
    with pytest.raises(ValueError, match="at least one metric request"):
        await ops.fetch_insights("n@newsletter", [])


async def test_discovery_fetch_by_jid_and_invite() -> None:
    socket = _MexSocket(
        {
            "FetchNewsletter": {"xwa2_newsletter": _envelope()},
            "FetchNewsletterIsDomainPreviewable": {
                "xwa2_newsletter_message_integrity": {
                    "url_previews": [
                        {"url_domain": "a.com", "is_previewable": True},
                    ]
                }
            },
        }
    )
    ops = create_discovery_ops(_mex_deps(socket))
    metadata = await ops.fetch("n@newsletter")
    assert metadata.jid == "n@newsletter"
    op, variables = socket.calls[0]
    assert op == "FetchNewsletter"
    assert variables["input"]["type"] == "JID"
    assert variables["fetch_full_image"] is True

    metadata = await ops.fetch_by_invite("invite-code")
    op, variables = socket.calls[1]
    assert variables["input"]["type"] == "INVITE"
    assert variables["fetch_full_image"] is False

    previewable = await ops.fetch_is_domain_previewable(["a.com"])
    assert previewable == {"a.com": True}


async def test_messaging_send_and_react_round_trip() -> None:
    published: list[BinaryNode] = []
    sent: list[BinaryNode] = []

    async def _publish(node: BinaryNode) -> WaNewsletterSendResult:
        published.append(node)
        return WaNewsletterSendResult(id="published-1", timestamp_ms=1)

    async def _send(node: BinaryNode) -> None:
        sent.append(node)

    content_options = BuildNewsletterContentOptions(
        logger=create_noop_logger(),
        encode_message=lambda envelope: json.dumps(envelope).encode("utf-8"),
        media_transfer=None,
        get_media_conn=None,
    )
    ops = create_messaging_ops(
        deps=_messaging_deps(content_options, _publish, _send),
    )

    result = await ops.send(
        "n@newsletter",
        "hello",
        WaNewsletterSendOptions(stanza_id="stanza-1"),
    )
    assert result.id == "published-1"
    assert result.upload is None
    assert published[0].tag == "message"
    assert published[0].attrs["to"] == "n@newsletter"
    assert published[0].attrs["id"] == "stanza-1"

    receipt = await ops.react(
        WaNewsletterReactInput(
            newsletter_jid="n@newsletter",
            parent_message_server_id=42,
            reaction_code="👍",
            stanza_id="r-1",
        )
    )
    assert receipt == {"stanzaId": "r-1"}
    assert sent[0].attrs["server_id"] == "42"

    revoked = await ops.react(
        WaNewsletterReactInput(
            newsletter_jid="n@newsletter",
            parent_message_server_id=42,
            reaction_code="",
            revoke=True,
        )
    )
    assert revoked["stanzaId"]
    assert sent[1].attrs.get("edit") == "7"

    revoke_result = await ops.revoke(
        WaNewsletterRevokeInput(
            newsletter_jid="n@newsletter", original_message_id="orig-1"
        )
    )
    assert revoke_result == {"stanzaId": "published-1"}

    poll = await ops.vote_poll(
        WaNewsletterVotePollInput(
            newsletter_jid="n@newsletter",
            parent_message_server_id=7,
            votes=(b"vote-1",),
        )
    )
    assert poll["stanzaId"]

    view = await ops.send_view_receipt(
        WaNewsletterViewReceiptInput(
            newsletter_jid="n@newsletter", item_server_ids=(1, 2)
        )
    )
    assert view["stanzaId"]
    assert sent[-1].tag == "receipt"


def _messaging_deps(
    content_options: Any, publish: Any, send: Any, socket: Any = None
) -> Any:
    from zapy._client.newsletter.messaging import WaNewsletterMessagingDeps

    async def _stanza_id() -> str:
        return "generated-1"

    return WaNewsletterMessagingDeps(
        mex=_mex_deps(socket or _MexSocket()),
        send_node=send,
        publish_message_node=publish,
        generate_stanza_id=_stanza_id,
        content_options=content_options,
    )


async def _never_publish(node: BinaryNode) -> WaNewsletterSendResult:
    raise AssertionError("unreachable")


async def _never_send(node: BinaryNode) -> None:
    raise AssertionError("unreachable")


async def test_messaging_mute_maps_admin_and_follower_types() -> None:
    socket = _MexSocket()
    ops = create_messaging_ops(
        _messaging_deps(
            BuildNewsletterContentOptions(
                logger=create_noop_logger(),
                encode_message=lambda envelope: b"{}",
            ),
            _never_publish,
            _never_send,
            socket,
        )
    )

    await ops.mute(
        WaNewsletterMuteInput(newsletter_jid="n@newsletter", mute=True, type="admin")
    )
    op, variables = socket.calls[-1]
    assert op == "UpdateNewsletterUserSetting"
    assert variables["input"]["type"] == "MUTE_ADMIN_ACTIVITY"
    assert variables["input"]["value"] == "ON"

    await ops.mute(
        WaNewsletterMuteInput(
            newsletter_jid="n@newsletter", mute=False, type="follower"
        )
    )
    _, variables = socket.calls[-1]
    assert variables["input"]["type"] == "MUTE_FOLLOWER_ACTIVITY"
    assert variables["input"]["value"] == "OFF"


async def test_messaging_subscribe_live_updates_validates_duration() -> None:
    async def _query_ok(context: str, node: BinaryNode, timeout: Any) -> BinaryNode:
        return BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[BinaryNode(tag="live_updates", attrs={"duration": "120"})],
        )

    ops = create_messaging_ops(
        _messaging_deps_with_query(
            BuildNewsletterContentOptions(
                logger=create_noop_logger(),
                encode_message=lambda envelope: b"{}",
            ),
            _query_ok,
        )
    )
    assert await ops.subscribe_live_updates("n@newsletter") == {"durationSeconds": 120}

    async def _query_bad(context: str, node: BinaryNode, timeout: Any) -> BinaryNode:
        return BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[BinaryNode(tag="live_updates", attrs={"duration": "5"})],
        )

    ops = create_messaging_ops(
        _messaging_deps_with_query(
            BuildNewsletterContentOptions(
                logger=create_noop_logger(),
                encode_message=lambda envelope: b"{}",
            ),
            _query_bad,
        )
    )
    with pytest.raises(ValueError, match="invalid duration"):
        await ops.subscribe_live_updates("n@newsletter")

    async def _missing(context: str, node: BinaryNode, timeout: Any) -> BinaryNode:
        return BinaryNode(tag="iq", attrs={"type": "result"})

    ops = create_messaging_ops(
        _messaging_deps_with_query(
            BuildNewsletterContentOptions(
                logger=create_noop_logger(),
                encode_message=lambda envelope: b"{}",
            ),
            _missing,
        )
    )
    with pytest.raises(ValueError, match="invalid duration"):
        await ops.subscribe_live_updates("n@newsletter")


def _messaging_deps_with_query(content_options: Any, query: Any) -> Any:
    from zapy._client.newsletter.messaging import WaNewsletterMessagingDeps

    async def _publish(node: BinaryNode) -> WaNewsletterSendResult:
        return WaNewsletterSendResult(id="x")

    async def _send(node: BinaryNode) -> None:
        return None

    async def _stanza_id() -> str:
        return "generated-1"

    return WaNewsletterMessagingDeps(
        mex=_mex_deps(_MexSocket()),
        send_node=_send,
        publish_message_node=_publish,
        generate_stanza_id=_stanza_id,
        content_options=content_options,
        query_with_context=query,
    )


async def test_messaging_fetch_requires_query_with_context() -> None:
    ops = create_messaging_ops(
        _messaging_deps(
            BuildNewsletterContentOptions(
                logger=create_noop_logger(),
                encode_message=lambda envelope: b"{}",
            ),
            _never_publish,
            _never_send,
        )
    )
    with pytest.raises(ValueError, match="requires queryWithContext"):
        await ops.fetch_messages("n@newsletter", 10)
    with pytest.raises(ValueError, match="requires queryWithContext"):
        await ops.fetch_message_updates("n@newsletter", 10, before=5)
    with pytest.raises(ValueError, match="require before or after"):
        from zapy._transport.node.builders.newsletter import (
            BuildNewsletterMessageUpdatesInput,
            build_newsletter_message_updates_iq,
        )

        build_newsletter_message_updates_iq(
            BuildNewsletterMessageUpdatesInput(newsletter_jid="n", count=1)
        )


async def test_tos_helpers_build_and_parse() -> None:
    query = build_tos_query_iq(["a", "b"])
    assert query.tag == "iq"
    assert query.attrs["type"] == "get"

    update = build_tos_update_iq(["a"])
    assert update.attrs["type"] == "set"

    with pytest.raises(ValueError, match="at least one notice"):
        build_tos_query_iq([])

    parsed = parse_tos_query_response(
        BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[
                BinaryNode(
                    tag="tos",
                    attrs={"refresh": "60"},
                    content=[
                        BinaryNode(tag="notice", attrs={"id": "a", "state": "true"}),
                        BinaryNode(tag="notice", attrs={"id": "b", "state": "false"}),
                    ],
                )
            ],
        )
    )
    assert parsed.refresh_seconds == 60
    assert parsed.notices[0].id == "a"
    assert parsed.notices[0].accepted is True
    assert parsed.notices[1].accepted is False

    with pytest.raises(ValueError, match="missing <tos>"):
        parse_tos_query_response(BinaryNode(tag="iq", attrs={}))


async def test_ensure_tos_accepted_skips_when_already_accepted() -> None:
    calls: list[str] = []

    async def _query(context: str, node: BinaryNode, timeout: Any) -> BinaryNode:
        calls.append(context)
        return BinaryNode(
            tag="iq",
            attrs={"type": "result"},
            content=[
                BinaryNode(
                    tag="tos",
                    attrs={},
                    content=[
                        BinaryNode(
                            tag="notice",
                            attrs={"id": "tos-1", "state": "true"},
                        )
                    ],
                )
            ],
        )

    deps = _mex_deps(
        _MexSocket(),
        query_with_context=_query,
        get_ab_prop_string=lambda name: "tos-1",
    )
    await ensure_tos_accepted(deps, "creation")
    assert calls == ["newsletter.query_tos"]


async def test_content_builds_text_and_rejects_addons() -> None:
    options = BuildNewsletterContentOptions(
        logger=create_noop_logger(),
        encode_message=lambda envelope: json.dumps(envelope).encode("utf-8"),
    )
    built = await build_newsletter_message_content(options, "hello")
    assert built.kind == "text"
    assert built.media_type is None
    assert built.upload is None
    assert json.loads(built.plaintext) == {"conversation": "hello"}

    with pytest.raises(ValueError, match="addon/update"):
        await build_newsletter_message_content(
            options, {"reactionMessage": {"key": {}}}
        )


async def test_content_media_requires_transfer_deps() -> None:
    options = BuildNewsletterContentOptions(
        logger=create_noop_logger(),
        encode_message=lambda envelope: b"{}",
    )
    with pytest.raises(ValueError, match="mediaTransfer and getMediaConn"):
        await build_newsletter_message_content(
            options,
            WaNewsletterMediaInput(
                media_kind="image", media=b"img", mimetype="image/jpeg"
            ),
        )


async def test_content_upload_round_trip_with_fake_transfer() -> None:
    from zapy._client.newsletter.content import (
        WaMediaConn,
        WaMediaHost,
        WaNewsletterUploadInput,
        upload_newsletter_media,
    )

    seen: dict[str, Any] = {}

    class _Response:
        status = 200

    class _Transfer:
        async def upload_stream(self, **kwargs: Any) -> Any:
            seen.update(kwargs)
            return _Response()

        async def read_response_bytes(self, response: Any) -> bytes:
            return json.dumps({"url": "https://cdn/u", "direct_path": "/d"}).encode(
                "utf-8"
            )

    options = BuildNewsletterContentOptions(
        logger=create_noop_logger(),
        encode_message=lambda envelope: b"{}",
        media_transfer=_Transfer(),
    )
    result = await upload_newsletter_media(
        options,
        WaNewsletterUploadInput(
            media_kind="image",
            media=b"image-bytes",
            mimetype="image/jpeg",
            media_conn=WaMediaConn(
                auth="auth-token",
                hosts=(WaMediaHost(hostname="mmg.whatsapp.net"),),
            ),
        ),
    )
    assert result.url == "https://cdn/u"
    assert result.direct_path == "/d"
    assert result.file_length == len(b"image-bytes")
    assert seen["content_type"] == "image/jpeg"
    assert "mmg.whatsapp.net" in seen["url"]


def test_select_media_upload_host_prefers_non_fallback() -> None:
    from zapy._client.newsletter.content import WaMediaConn, WaMediaHost

    conn = WaMediaConn(
        auth="a",
        hosts=(
            WaMediaHost(hostname="fallback", is_fallback=True),
            WaMediaHost(hostname="primary"),
        ),
    )
    assert select_media_upload_host(conn) == "primary"
    with pytest.raises(ValueError, match="no upload hosts"):
        select_media_upload_host(WaMediaConn(auth="a", hosts=()))


def test_build_media_upload_url_encodes_parts() -> None:
    url = build_media_upload_url("h.example", "/p", "a/b", b"\x00\x01", "7")
    assert url.startswith("https://h.example/p/")
    assert "auth=a%2Fb" in url
    assert url.endswith("&media_id=7")
