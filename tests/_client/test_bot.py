"""Bot coordinator tests (mirrors bot-coordinator.test.ts)."""

from __future__ import annotations

from typing import Any

# NOTE: the store import stays first — importing `zapy._auth.types` before
# any `zapy._store` module trips a pre-existing store/auth/signal cycle.
from zapy._store.memory.message import WaMessageMemoryStore
from zapy._store.memory.message_secret import WaMessageSecretMemoryStore
from zapy._client.coordinators.bot import (
    WA_BOT_DEFAULT_CAPABILITIES,
    WaBotCoordinator,
    WaBotPromptOptions,
    WaMessageBuildResult,
    WaMessagePublishResult,
    create_bot_coordinator,
)
from zapy._infra.log import create_noop_logger
from zapy._message.encode.content import MessageDict
from zapy._transport.types import BinaryNode

META_AI_FBID = "867051314767696@bot"
MANUS_FBID = "1807055946647696@bot"


def _iq_result(content: list[BinaryNode] | None = None) -> BinaryNode:
    return BinaryNode(tag="iq", attrs={"type": "result"}, content=content)


def _noop_send(
    to: str, content: MessageDict, options: WaBotPromptOptions | None
) -> Any:
    raise AssertionError("send_message not used in this test")


async def _noop_send_async(
    to: str, content: MessageDict, options: WaBotPromptOptions | None
) -> WaMessagePublishResult:
    raise AssertionError("send_message not used in this test")


def _fake_publish_result(stanza_id: str) -> WaMessagePublishResult:
    return WaMessagePublishResult(
        id=stanza_id,
        ack={
            "error": None,
            "code": 200,
            "phash": None,
            "addressingMode": None,
        },
    )


def _make_base(
    query: Any,
    build: Any,
    send: Any,
) -> WaBotCoordinator:
    return create_bot_coordinator(
        logger=create_noop_logger(),
        query_with_context=query,
        build_message_content=build,
        send_message=send,
        message_store=WaMessageMemoryStore(),
        message_secret_store=WaMessageSecretMemoryStore(),
        get_current_credentials=lambda: None,
        emit_bot_chunk=lambda _event: None,
        generate_sid=lambda: _sid(),
    )


async def _sid() -> str:
    return "test-sid"


async def test_list_bots_emits_expected_iq_and_parses_sections() -> None:
    calls: list[BinaryNode] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append(node)
        return _iq_result(
            [
                BinaryNode(
                    tag="bot",
                    attrs={"v": "2"},
                    content=[
                        BinaryNode(
                            tag="default",
                            attrs={"jid": META_AI_FBID, "persona_id": "p-meta"},
                        ),
                        BinaryNode(
                            tag="section",
                            attrs={"name": "featured", "type": "featured"},
                            content=[
                                BinaryNode(
                                    tag="bot",
                                    attrs={
                                        "jid": META_AI_FBID,
                                        "persona_id": "p-meta",
                                        "count": "12",
                                    },
                                ),
                                BinaryNode(
                                    tag="bot",
                                    attrs={
                                        "jid": MANUS_FBID,
                                        "persona_id": "p-manus",
                                    },
                                ),
                            ],
                        ),
                        BinaryNode(
                            tag="section",
                            attrs={"name": "category", "type": "category"},
                            content=[BinaryNode(tag="bot", attrs={"jid": "x@bot"})],
                        ),
                    ],
                )
            ]
        )

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    bots = await coordinator.list_bots()
    assert len(calls) == 1
    assert calls[0].tag == "iq"
    assert calls[0].attrs["type"] == "get"
    assert calls[0].attrs["xmlns"] == "bot"
    assert len(bots) == 2
    assert bots[0].jid == META_AI_FBID
    assert bots[0].fbid_jid == META_AI_FBID
    assert bots[0].persona_id == "p-meta"
    assert bots[0].is_default is True
    assert bots[0].section == "featured"
    assert bots[0].count == 12
    assert bots[1].jid == MANUS_FBID
    assert bots[1].fbid_jid == MANUS_FBID
    assert bots[1].persona_id == "p-manus"
    assert bots[1].is_default is False
    assert bots[1].section == "featured"
    assert bots[1].count is None


async def test_list_bots_derives_fbid_jid_from_persona_id() -> None:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag="bot",
                    attrs={"v": "2"},
                    content=[
                        BinaryNode(
                            tag="section",
                            attrs={"name": "All"},
                            content=[
                                BinaryNode(
                                    tag="bot",
                                    attrs={
                                        "jid": "13135550002@s.whatsapp.net",
                                        "persona_id": (
                                            "867051314767696$1516093456810924"
                                        ),
                                    },
                                )
                            ],
                        )
                    ],
                )
            ]
        )

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    bots = await coordinator.list_bots()
    assert len(bots) == 1
    assert bots[0].jid == "13135550002@s.whatsapp.net"
    assert bots[0].fbid_jid == META_AI_FBID


async def test_send_prompt_direct_path_defaults() -> None:
    sends: list[tuple[str, MessageDict, Any]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        assert isinstance(content, str)
        return WaMessageBuildResult(message={"conversation": content})

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        sends.append((to, content, options))
        return _fake_publish_result("msg-1")

    coordinator = _make_base(_query, _build, _send)
    result = await coordinator.send_prompt(
        META_AI_FBID, "hi meta ai", WaBotPromptOptions(persona_id="p-meta")
    )
    assert result.id == "msg-1"
    assert len(sends) == 1
    assert sends[0][0] == META_AI_FBID
    sent_message = sends[0][1]
    assert sent_message["conversation"] == "hi meta ai"
    metadata = sent_message["messageContextInfo"]["botMetadata"]
    assert metadata["personaId"] == "p-meta"
    assert metadata.get("invokerJid") is None
    assert metadata["capabilityMetadata"]["capabilities"] == list(
        WA_BOT_DEFAULT_CAPABILITIES
    )
    thread_ids = sent_message["messageContextInfo"]["threadId"]
    assert thread_ids and thread_ids[0]["threadKey"]["id"]
    assert metadata["botThreadInfo"]["clientInfo"]


async def test_send_prompt_direct_path_custom_capabilities() -> None:
    captured: dict[str, MessageDict] = {}

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        message = {"conversation": content} if isinstance(content, str) else content
        assert isinstance(message, dict)
        return WaMessageBuildResult(message=message)

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        captured["message"] = content
        return _fake_publish_result("msg-2")

    coordinator = _make_base(_query, _build, _send)
    await coordinator.send_prompt(
        META_AI_FBID, "hello", WaBotPromptOptions(capabilities=[2, 8])
    )
    metadata = captured["message"]["messageContextInfo"]["botMetadata"]
    assert metadata["capabilityMetadata"]["capabilities"] == [2, 8]
    assert metadata.get("invokerJid") is None
    assert metadata.get("personaId") is None


async def test_send_prompt_mention_path_wraps_text() -> None:
    sends: list[tuple[str, MessageDict]] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        message = {"conversation": content} if isinstance(content, str) else content
        assert isinstance(message, dict)
        return WaMessageBuildResult(message={"extendedTextMessage": {"text": content}})

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        sends.append((to, content))
        return _fake_publish_result("msg-3")

    coordinator = _make_base(_query, _build, _send)
    await coordinator.send_prompt(
        "12345-6789@g.us",
        "@867051314767696 what is X?",
        WaBotPromptOptions(
            bot_jid=META_AI_FBID,
            extra_mentioned_jids=[
                "5511888888888@s.whatsapp.net",
                META_AI_FBID,
            ],
        ),
    )
    assert len(sends) == 1
    assert sends[0][0] == "12345-6789@g.us"
    message = sends[0][1]
    inner = message["botInvokeMessage"]["message"]
    assert inner, "mention payload should be wrapped in botInvokeMessage"
    assert inner["extendedTextMessage"]["text"] == "@867051314767696 what is X?"
    assert inner["extendedTextMessage"]["contextInfo"]["mentionedJid"] == [
        META_AI_FBID,
        "5511888888888@s.whatsapp.net",
    ]
    assert (
        inner["extendedTextMessage"]["contextInfo"]["botMessageSharingInfo"][
            "botEntryPointOrigin"
        ]
        == 30
    )
    rendering = message["messageContextInfo"]["botMetadata"][
        "botRenderingConfigMetadata"
    ]
    assert rendering
    assert isinstance(rendering["bloksVersioningId"], str)
    assert rendering["pixelDensity"] == 2.8125
    metadata = message["messageContextInfo"]["botMetadata"]
    assert metadata.get("personaId") is None
    assert metadata.get("invokerJid") is None
    assert metadata.get("capabilityMetadata") is None


async def test_send_prompt_mention_path_resolves_pn_jid_to_fbid() -> None:
    sends: list[MessageDict] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        message = {"conversation": content} if isinstance(content, str) else content
        assert isinstance(message, dict)
        return WaMessageBuildResult(message={"extendedTextMessage": {"text": content}})

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        sends.append(content)
        return _fake_publish_result("msg-5")

    coordinator = _make_base(_query, _build, _send)
    await coordinator.send_prompt(
        "g@g.us",
        "@867051314767696 oi",
        WaBotPromptOptions(bot_jid="13135550002@s.whatsapp.net"),
    )
    inner = sends[0]["botInvokeMessage"]["message"]
    assert inner["extendedTextMessage"]["contextInfo"]["mentionedJid"] == [META_AI_FBID]


async def test_send_prompt_mention_path_throws_when_fbid_unresolvable() -> None:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    try:
        await coordinator.send_prompt(
            "g@g.us", "oi", WaBotPromptOptions(bot_jid="unknown@s.whatsapp.net")
        )
    except ValueError as error:
        assert "cannot resolve FBID" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")


async def test_send_prompt_direct_path_ignores_opts_bot_jid() -> None:
    captured: dict[str, str] = {}

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={"conversation": "hi"})

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        captured["to"] = to
        return _fake_publish_result("msg-direct-override")

    coordinator = _make_base(_query, _build, _send)
    await coordinator.send_prompt(
        META_AI_FBID, "hi", WaBotPromptOptions(bot_jid=MANUS_FBID)
    )
    assert captured["to"] == META_AI_FBID


async def test_send_prompt_throws_when_bot_jid_missing() -> None:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    try:
        await coordinator.send_prompt("g@g.us", "hello")
    except ValueError as error:
        assert "botJid is required" in str(error.args[0])
    else:
        raise AssertionError("expected ValueError")


async def test_send_prompt_mention_path_image_metadata() -> None:
    sends: list[MessageDict] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(
            message={
                "imageMessage": {
                    "caption": "@867051314767696 olha isso",
                    "mimetype": "image/jpeg",
                }
            }
        )

    async def _send(
        to: str, content: MessageDict, options: WaBotPromptOptions | None
    ) -> WaMessagePublishResult:
        sends.append(content)
        return _fake_publish_result("msg-6")

    coordinator = _make_base(_query, _build, _send)
    await coordinator.send_prompt(
        "g@g.us",
        {"type": "image", "media": b"\x01"},
        WaBotPromptOptions(bot_jid=META_AI_FBID),
    )
    inner = sends[0]["botInvokeMessage"]["message"]
    assert inner["imageMessage"]
    assert inner["imageMessage"]["caption"] == "@867051314767696 olha isso"
    assert inner["imageMessage"]["contextInfo"]["mentionedJid"] == [META_AI_FBID]
    assert (
        inner["imageMessage"]["contextInfo"]["botMessageSharingInfo"][
            "botEntryPointOrigin"
        ]
        == 30
    )


_COMMAND_DESCRIPTION = "generate image"


def _text_node(tag: str, text: str) -> BinaryNode:
    return BinaryNode(tag=tag, attrs={}, content=text)


def _profile_node() -> BinaryNode:
    prompt = BinaryNode(
        tag="prompt",
        attrs={},
        content=[_text_node("emoji", "✨"), _text_node("text", "Tell me a story")],
    )
    command = BinaryNode(
        tag="command",
        attrs={},
        content=[
            _text_node("name", "imagine"),
            _text_node("description", _COMMAND_DESCRIPTION),
        ],
    )
    return BinaryNode(
        tag="profile",
        attrs={"persona_id": "persona-1"},
        content=[
            _text_node("name", "Meta AI"),
            _text_node("attributes", "attr-bytes"),
            _text_node("description", "AI assistant"),
            _text_node("category", "assistant"),
            _text_node("default", "true"),
            BinaryNode(tag="prompts", attrs={}, content=[prompt]),
            BinaryNode(
                tag="commands",
                attrs={},
                content=[_text_node("description", "top-level desc"), command],
            ),
            _text_node("is_meta_created", "true"),
            BinaryNode(
                tag="creator",
                attrs={},
                content=[
                    _text_node("name", "Meta"),
                    _text_node("profile_url", "https://meta.com"),
                ],
            ),
            BinaryNode(tag="posing_as_professional", attrs={"type": "no"}),
        ],
    )


def _profile_result() -> BinaryNode:
    bot = BinaryNode(tag="bot", attrs={}, content=[_profile_node()])
    user = BinaryNode(
        tag="user",
        attrs={"jid": "13135550002@s.whatsapp.net"},
        content=[bot],
    )
    return _iq_result(
        [
            BinaryNode(
                tag="usync",
                attrs={},
                content=[
                    BinaryNode(tag="result", attrs={}),
                    BinaryNode(tag="list", attrs={}, content=[user]),
                ],
            )
        ]
    )


async def test_get_bot_profile_parses_full_profile() -> None:
    calls: list[BinaryNode] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        calls.append(node)
        return _profile_result()

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    result = await coordinator.get_bot_profile("13135550002@s.whatsapp.net")
    assert result is not None
    assert result.name == "Meta AI"
    assert result.description == "AI assistant"
    assert result.category == "assistant"
    assert result.is_default is True
    assert len(result.prompts) == 1
    assert result.prompts[0].emoji == "✨"
    assert result.prompts[0].text == "Tell me a story"
    assert result.persona_id == "persona-1"
    assert result.commands[0].name == "imagine"
    assert result.commands[0].description == "generate image"
    assert result.commands_description == "top-level desc"
    assert result.is_meta_created is True
    assert result.creator_name == "Meta"
    assert result.creator_profile_url == "https://meta.com"
    assert result.posing_as_professional == "no"
    assert len(calls) == 1
    assert calls[0].attrs["xmlns"] == "usync"


async def test_get_bot_profile_returns_none_on_server_error() -> None:
    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        return _iq_result(
            [
                BinaryNode(
                    tag="usync",
                    attrs={},
                    content=[
                        BinaryNode(tag="result", attrs={}),
                        BinaryNode(
                            tag="list",
                            attrs={},
                            content=[
                                BinaryNode(
                                    tag="user",
                                    attrs={"jid": "5511920387975@s.whatsapp.net"},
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
                                                    },
                                                )
                                            ],
                                        )
                                    ],
                                )
                            ],
                        ),
                    ],
                )
            ]
        )

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    result = await coordinator.get_bot_profile("5511920387975@s.whatsapp.net")
    assert result is None


async def test_get_bot_profile_sends_persona_id() -> None:
    captured: list[BinaryNode] = []

    async def _query(
        context: str,
        node: BinaryNode,
        timeout_ms: float | None = None,
        context_data: dict[str, Any] | None = None,
    ) -> BinaryNode:
        captured.append(node)
        return _iq_result(
            [
                BinaryNode(
                    tag="usync",
                    attrs={},
                    content=[
                        BinaryNode(tag="result", attrs={}),
                        BinaryNode(tag="list", attrs={}),
                    ],
                )
            ]
        )

    async def _build(content: Any) -> WaMessageBuildResult:
        return WaMessageBuildResult(message={})

    coordinator = _make_base(_query, _build, _noop_send_async)
    await coordinator.get_bot_profile("x@bot", persona_id="p-meta")
    assert isinstance(captured[0].content, list)
    usync_node = captured[0].content[0]
    assert isinstance(usync_node.content, list)
    list_node = next(node for node in usync_node.content if node.tag == "list")
    assert isinstance(list_node.content, list)
    user_node = list_node.content[0]
    assert isinstance(user_node.content, list)
    user_bot_node = user_node.content[0]
    assert user_bot_node.tag == "bot"
    assert isinstance(user_bot_node.content, list)
    profile_node = user_bot_node.content[0]
    assert profile_node.tag == "profile"
    assert profile_node.attrs.get("persona_id") == "p-meta"
