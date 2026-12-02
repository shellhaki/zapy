"""Bot coordinator (mirrors ``createBotCoordinator``).

TEMPORARY (sibling layers not yet ported): the ``WA_BOT_*`` constants, the
``resolveBotFbidJid`` mapping, the usync request/envelope helpers and the
``MessageDict``-level JID checks below are verbatim ports of
``src/protocol/bot.ts``, ``src/transport/node/builders/usync.ts`` and the
used parts of ``src/protocol/jid.ts``. They move to ``zapy._protocol.*`` /
``zapy._transport.node.builders.usync`` once those land; the call sites
already match the canonical shapes.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

from zapy._auth.types import WaAuthCredentials
from zapy._infra.log import Logger
from zapy._message.context_info import WaSendContextInfo, apply_context_info
from zapy._message.crypto.addon_crypto import resolve_parent_message_secret
from zapy._message.encode.content import MessageDict, unwrap_message
from zapy._message.kinds.bot import (
    attach_bot_metadata,
    attach_bot_thread,
    decrypt_bot_chunk,
    is_bot_jid,
)
from zapy._proto import WAProto_pb2
from zapy._store.contracts.message import WaMessageStore
from zapy._store.contracts.message_secret import WaMessageSecretStore
from zapy._transport.node.builders.bot import (
    build_bot_list_iq,
    build_bot_profile_usync_user_node_content,
    build_get_bot_profile_usync_query_node,
)
from zapy._transport.node.helpers import (
    find_node_child,
    get_node_children_by_tag,
    get_node_text_content,
)
from zapy._transport.node.query import assert_iq_result, build_iq_node
from zapy._transport.types import BinaryNode
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS, WA_XMLNS
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/protocol/defaults.ts``.
_BOT_SERVER: str = "bot"

# Verbatim ``src/protocol/bot.ts``.
_WA_BOT_KNOWN_JIDS: dict[str, str] = {
    "META_AI_PN": f"13135550002@{_defaults.HOST_DOMAIN}",
    "META_AI_FBID": "867051314767696@bot",
    "META_AI_TEE_FBID": "1273596044787272@bot",
    "META_AI_SIDECHAT_FBID": "867051314767696555@bot",
    "MANUS_FBID": "1807055946647696@bot",
    "HATCH_FBID": "1807055946647697@bot",
}
_PN_TO_FBID_BOT: dict[str, str] = {
    _WA_BOT_KNOWN_JIDS["META_AI_PN"]: _WA_BOT_KNOWN_JIDS["META_AI_FBID"],
}
_WA_BOT_MSG_EDIT_TYPES: dict[str, str] = {
    "FIRST": "first",
    "INNER": "inner",
    "LAST": "last",
    "FULL": "full",
}
_WA_BOT_NODE_ATTRS: dict[str, str] = {
    "EDIT": "edit",
    "EDIT_TARGET_ID": "edit_target_id",
    "SENDER_TIMESTAMP_MS": "sender_timestamp_ms",
    "BIZ_BOT": "biz_bot",
    "TYPE": "type",
}
_WA_META_NODE_ATTRS_BOT: dict[str, str] = {
    "TARGET_ID": "target_id",
    "TARGET_SENDER_JID": "target_sender_jid",
    "TARGET_CHAT_JID": "target_chat_jid",
}
_WA_BLOKS_VERSIONING_ID: str = (
    "98153664e5d9040579a94ea08a59fc7eefeaf977544cec64ab3ab793c0ce001eb92"
)
_WA_BOT_RENDERING_PIXEL_DENSITY: float = 2.8125

_BOT_CAPABILITY_NAMES: tuple[str, ...] = (
    "RICH_RESPONSE_HEADING",
    "RICH_RESPONSE_NESTED_LIST",
    "RICH_RESPONSE_TABLE",
    "RICH_RESPONSE_CODE",
    "RICH_RESPONSE_STRUCTURED_RESPONSE",
    "RICH_RESPONSE_SUB_HEADING",
    "RICH_RESPONSE_LATEX",
    "RICH_RESPONSE_INLINE_REELS",
    "RICH_RESPONSE_LATEX_INLINE",
    "RICH_RESPONSE_UNIFIED_RESPONSE",
    "RICH_RESPONSE_SOURCES_IN_MESSAGE",
    "RICH_RESPONSE_UNIFIED_TEXT_COMPONENT",
    "RICH_RESPONSE_UNIFIED_SOURCES",
    "RICH_RESPONSE_UNIFIED_DOMAIN_CITATIONS",
    "RICH_RESPONSE_UR_INLINE_REELS_ENABLED",
)
WA_BOT_DEFAULT_CAPABILITIES: tuple[int, ...] = tuple(
    WAProto_pb2.BotCapabilityMetadata.BotCapabilityType.Value(name)
    for name in _BOT_CAPABILITY_NAMES
)
_BOT_ENTRY_POINT_INVOKE_META_AI_GROUP: int = WAProto_pb2.BotMetricsEntryPoint.Value(
    "INVOKE_META_AI_GROUP"
)

# Verbatim ``src/protocol/usync.ts`` (via the builders/usync port).
_USYNC_MODE_QUERY: str = "query"
_USYNC_CONTEXT_INTERACTIVE: str = "interactive"
_USYNC_INDEX: str = "0"
_USYNC_LAST: str = "true"


def _to_user_jid(jid: str) -> str:
    """Strip the ``:device`` segment, returning the bare ``user@server`` form."""
    at_index = jid.find("@")
    if at_index < 1 or at_index >= len(jid) - 1:
        raise ValueError(f"invalid jid: {jid}")
    colon_index = jid.find(":")
    if colon_index == -1 or colon_index > at_index:
        return jid
    user = jid[:colon_index]
    server = jid[at_index + 1 :]
    device = jid[colon_index + 1 : at_index]
    if not device or not device.isdigit():
        raise ValueError(f"invalid jid device: {jid}")
    return f"{user}@{server}"


@dataclass(frozen=True, slots=True)
class _WaUsyncProtocolError:
    code: int | None
    text: str | None
    backoff_seconds: int | None


@dataclass(frozen=True, slots=True)
class _WaUsyncResultEnvelope:
    errors: dict[str, _WaUsyncProtocolError]
    refresh: dict[str, int]


def _parse_usync_result_envelope(result: BinaryNode) -> _WaUsyncResultEnvelope:
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return _WaUsyncResultEnvelope(errors={}, refresh={})
    result_node = find_node_child(usync_node, "result")
    if result_node is None or not isinstance(result_node.content, list):
        return _WaUsyncResultEnvelope(errors={}, refresh={})
    errors: dict[str, _WaUsyncProtocolError] = {}
    refresh: dict[str, int] = {}
    for proto_node in result_node.content:
        error_node = find_node_child(proto_node, WA_NODE_TAGS["ERROR"])
        if error_node is not None:
            errors[proto_node.tag] = _WaUsyncProtocolError(
                code=parse_optional_int(error_node.attrs.get("code")),
                text=error_node.attrs.get("text"),
                backoff_seconds=parse_optional_int(error_node.attrs.get("backoff")),
            )
            continue
        refresh_seconds = parse_optional_int(proto_node.attrs.get("refresh"))
        if refresh_seconds is not None:
            refresh[proto_node.tag] = refresh_seconds
    return _WaUsyncResultEnvelope(errors=errors, refresh=refresh)


def _iterate_usync_users(result: BinaryNode) -> list[BinaryNode] | None:
    usync_node = find_node_child(result, WA_NODE_TAGS["USYNC"])
    if usync_node is None:
        return None
    list_node = find_node_child(usync_node, WA_NODE_TAGS["LIST"])
    if list_node is None:
        return None
    return get_node_children_by_tag(list_node, WA_NODE_TAGS["USER"])


def _build_usync_iq(
    *,
    sid: str,
    query_protocol_nodes: Sequence[BinaryNode],
    users: Sequence[dict[str, Any]],
) -> BinaryNode:
    if not query_protocol_nodes:
        raise ValueError("usync query must include at least one protocol node")
    user_nodes = [
        BinaryNode(
            tag=WA_NODE_TAGS["USER"],
            attrs={"jid": user["jid"]} if user.get("jid") is not None else {},
            content=user.get("content"),
        )
        for user in users
    ]
    return build_iq_node(
        WA_IQ_TYPES["GET"],
        _defaults.HOST_DOMAIN,
        WA_XMLNS["USYNC"],
        [
            BinaryNode(
                tag=WA_NODE_TAGS["USYNC"],
                attrs={
                    "sid": sid,
                    "index": _USYNC_INDEX,
                    "last": _USYNC_LAST,
                    "mode": _USYNC_MODE_QUERY,
                    "context": _USYNC_CONTEXT_INTERACTIVE,
                },
                content=[
                    BinaryNode(
                        tag=WA_NODE_TAGS["QUERY"],
                        attrs={},
                        content=list(query_protocol_nodes),
                    ),
                    BinaryNode(tag=WA_NODE_TAGS["LIST"], attrs={}, content=user_nodes),
                ],
            )
        ],
    )


def _log_usync_protocol_errors(
    envelope: _WaUsyncResultEnvelope, logger: Logger, context: str
) -> None:
    for protocol, error in envelope.errors.items():
        logger.warn(
            "usync protocol error",
            {
                "context": context,
                "protocol": protocol,
                "code": error.code,
                "text": error.text,
                "backoffSeconds": error.backoff_seconds,
            },
        )


def resolve_bot_fbid_jid(jid: str) -> str | None:
    """Map a bot JID to its FBID form (`@bot` JIDs map to themselves)."""
    if is_bot_jid(jid):
        return jid
    return _PN_TO_FBID_BOT.get(jid)


def _normalize_bot_jid_to_fbid(bot_jid: str) -> str:
    mapped = resolve_bot_fbid_jid(bot_jid)
    if mapped is not None:
        return mapped
    raise ValueError(
        f'cannot resolve FBID for bot jid "{bot_jid}" '
        "– pass a @bot jid or use the fbidJid from listBots"
    )


@dataclass(frozen=True, slots=True)
class WaBotInfo:
    """One bot available to the account, grouped by section."""

    jid: str
    fbid_jid: str
    persona_id: str
    is_default: bool
    section: str | None = None
    count: int | None = None


@dataclass(frozen=True, slots=True)
class WaBotProfilePrompt:
    emoji: str
    text: str


@dataclass(frozen=True, slots=True)
class WaBotProfileCommand:
    name: str
    description: str


@dataclass(frozen=True, slots=True)
class WaBotProfileResult:
    """A bot's profile: commands, prompts, creator metadata."""

    name: str | None
    attributes: str | None
    description: str | None
    category: str | None
    is_default: bool
    prompts: list[WaBotProfilePrompt]
    persona_id: str | None
    commands: list[WaBotProfileCommand]
    commands_description: str | None
    is_meta_created: bool | None
    creator_name: str | None
    creator_profile_url: str | None
    posing_as_professional: str | None


@dataclass(frozen=True, slots=True)
class WaMessageBuildResult:
    """Content-builder output: the proto-shaped message dict."""

    message: MessageDict


@dataclass(frozen=True, slots=True)
class WaMessagePublishResult:
    """Send output: the stanza id plus the server ack envelope."""

    id: str = ""
    ack: Any = None


@dataclass(frozen=True, slots=True)
class WaBotPromptOptions:
    """Options for ``send_prompt`` (extends the send options with bot routing)."""

    bot_jid: str | None = None
    persona_id: str | None = None
    capabilities: Sequence[int] | None = None
    extra_mentioned_jids: Sequence[str] | None = None
    ai_thread_id: str | None = None
    ai_thread_type: int | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingMessageKey:
    """Message key plus chat/sender addressing metadata (verbatim subset)."""

    remote_jid: str
    id: str
    from_me: bool
    participant: str | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingMessageEvent:
    """Inbound message event surface ``try_decrypt_chunk`` consumes."""

    raw_node: BinaryNode
    key: WaIncomingMessageKey
    stanza_type: str | None = None
    offline: bool | None = None
    message: MessageDict | None = None


@dataclass(frozen=True, slots=True)
class WaIncomingBotChunkEvent:
    """One decrypted streaming bot chunk (concatenate in arrival order)."""

    raw_node: BinaryNode
    key: WaIncomingMessageKey
    stanza_type: str | None
    offline: bool | None
    target_message_id: str
    edit_type: str
    edit_target_id: str | None
    salt_id: str
    plaintext: bytes
    message: Any
    raw: Any


def _derive_fbid_jid(jid: str, persona_id: str) -> str:
    mapped = resolve_bot_fbid_jid(jid)
    if mapped is not None:
        return mapped
    fbid_user = persona_id.split("$", 1)[0]
    return f"{fbid_user}@{_BOT_SERVER}"


def _parse_bot_list_result(result: BinaryNode) -> list[WaBotInfo]:
    bot_root = find_node_child(result, WA_NODE_TAGS["BOT"])
    if bot_root is None:
        return []
    default_node = find_node_child(bot_root, "default")
    default_jid = default_node.attrs.get("jid") if default_node is not None else None
    out: list[WaBotInfo] = []
    for section in get_node_children_by_tag(bot_root, "section"):
        section_name = section.attrs.get("name")
        for node in get_node_children_by_tag(section, WA_NODE_TAGS["BOT"]):
            jid = node.attrs.get("jid")
            persona_id = node.attrs.get("persona_id")
            if not isinstance(jid, str) or not isinstance(persona_id, str):
                continue
            out.append(
                WaBotInfo(
                    jid=jid,
                    fbid_jid=_derive_fbid_jid(jid, persona_id),
                    persona_id=persona_id,
                    is_default=default_jid is not None and jid == default_jid,
                    section=section_name,
                    count=parse_optional_int(node.attrs.get("count")),
                )
            )
    return out


def _parse_bot_profile_prompts(
    prompts_node: BinaryNode | None,
) -> list[WaBotProfilePrompt]:
    if prompts_node is None:
        return []
    out: list[WaBotProfilePrompt] = []
    for prompt_node in get_node_children_by_tag(prompts_node, "prompt"):
        emoji = get_node_text_content(find_node_child(prompt_node, "emoji")) or ""
        text = get_node_text_content(find_node_child(prompt_node, "text")) or ""
        out.append(WaBotProfilePrompt(emoji=emoji, text=text))
    return out


def _parse_bot_profile_commands(
    commands_node: BinaryNode | None,
) -> tuple[list[WaBotProfileCommand], str | None]:
    if commands_node is None:
        return [], None
    description = get_node_text_content(find_node_child(commands_node, "description"))
    commands: list[WaBotProfileCommand] = []
    for cmd_node in get_node_children_by_tag(commands_node, "command"):
        name = get_node_text_content(find_node_child(cmd_node, "name")) or ""
        cmd_description = (
            get_node_text_content(find_node_child(cmd_node, "description")) or ""
        )
        commands.append(WaBotProfileCommand(name=name, description=cmd_description))
    return commands, description or None


def _parse_posing_as_professional(node: BinaryNode | None) -> str | None:
    if node is None:
        return None
    node_type = node.attrs.get("type")
    if node_type in ("unknown", "yes", "no"):
        return node_type
    return None


def _parse_bot_profile_usync(result: BinaryNode) -> WaBotProfileResult | None:
    user_nodes = _iterate_usync_users(result) or []
    for user_node in user_nodes:
        user_content = user_node.content
        if not isinstance(user_content, list):
            continue
        for bot_node in user_content:
            if bot_node.tag != WA_NODE_TAGS["BOT"]:
                continue
            if find_node_child(bot_node, WA_NODE_TAGS["ERROR"]) is not None:
                return None
            profile_node = find_node_child(bot_node, "profile")
            if profile_node is None:
                return None
            is_meta_created_raw = get_node_text_content(
                find_node_child(profile_node, "is_meta_created")
            )
            creator_node = find_node_child(profile_node, "creator")
            commands, commands_description = _parse_bot_profile_commands(
                find_node_child(profile_node, "commands")
            )
            creator_name: str | None = None
            creator_profile_url: str | None = None
            if creator_node is not None:
                creator_name = (
                    get_node_text_content(find_node_child(creator_node, "name")) or None
                )
                creator_profile_url = (
                    get_node_text_content(find_node_child(creator_node, "profile_url"))
                    or None
                )
            return WaBotProfileResult(
                name=get_node_text_content(find_node_child(profile_node, "name"))
                or None,
                attributes=get_node_text_content(
                    find_node_child(profile_node, "attributes")
                )
                or None,
                description=get_node_text_content(
                    find_node_child(profile_node, "description")
                )
                or None,
                category=get_node_text_content(
                    find_node_child(profile_node, "category")
                )
                or None,
                is_default=get_node_text_content(
                    find_node_child(profile_node, "default")
                )
                == "true",
                prompts=_parse_bot_profile_prompts(
                    find_node_child(profile_node, "prompts")
                ),
                persona_id=profile_node.attrs.get("persona_id"),
                commands=commands,
                commands_description=commands_description,
                is_meta_created=None
                if is_meta_created_raw is None
                else is_meta_created_raw == "true",
                creator_name=creator_name,
                creator_profile_url=creator_profile_url,
                posing_as_professional=_parse_posing_as_professional(
                    find_node_child(profile_node, "posing_as_professional")
                ),
            )
    return None


class WaBotCoordinator:
    """Coordinates Meta-AI bot discovery, profile lookup, prompt send, chunk decrypt."""

    def __init__(
        self,
        *,
        logger: Logger,
        query_with_context: Callable[..., Awaitable[BinaryNode]],
        build_message_content: Callable[[Any], Awaitable[WaMessageBuildResult]],
        send_message: Callable[
            [str, MessageDict, WaBotPromptOptions | None],
            Awaitable[WaMessagePublishResult],
        ],
        message_store: WaMessageStore,
        message_secret_store: WaMessageSecretStore,
        get_current_credentials: Callable[[], WaAuthCredentials | None],
        emit_bot_chunk: Callable[[WaIncomingBotChunkEvent], None],
        generate_sid: Callable[[], Awaitable[str]],
    ) -> None:
        self._logger = logger
        self._query_with_context = query_with_context
        self._build_message_content = build_message_content
        self._send_message = send_message
        self._message_store = message_store
        self._message_secret_store = message_secret_store
        self._get_current_credentials = get_current_credentials
        self._emit_bot_chunk = emit_bot_chunk
        self._generate_sid = generate_sid

    async def list_bots(self) -> list[WaBotInfo]:
        """List the bots available to the current account, grouped by section."""
        node = build_bot_list_iq()
        result = await self._query_with_context("bot.listBots", node)
        assert_iq_result(result, "bot.listBots")
        return _parse_bot_list_result(result)

    async def get_bot_profile(
        self, jid: str, persona_id: str | None = None
    ) -> WaBotProfileResult | None:
        """Fetch a single bot's profile (commands, prompts, creator metadata)."""
        sid = await self._generate_sid()
        usync_node = _build_usync_iq(
            sid=sid,
            query_protocol_nodes=[build_get_bot_profile_usync_query_node()],
            users=[
                {
                    "jid": jid,
                    "content": build_bot_profile_usync_user_node_content(
                        persona_id if persona_id is not None else None
                    ),
                }
            ],
        )
        result = await self._query_with_context(
            "bot.getBotProfile", usync_node, None, {"jid": jid}
        )
        assert_iq_result(result, "bot.getBotProfile")
        _log_usync_protocol_errors(
            _parse_usync_result_envelope(result), self._logger, "bot.getBotProfile"
        )
        return _parse_bot_profile_usync(result)

    async def send_prompt(
        self,
        to: str,
        content: Any,
        options: WaBotPromptOptions | None = None,
    ) -> WaMessagePublishResult:
        """Send a prompt to a bot (direct `@bot` path or group mention path)."""
        opts = options if options is not None else WaBotPromptOptions()
        is_direct = is_bot_jid(to)
        bot_jid = to if is_direct else opts.bot_jid
        if bot_jid is None:
            raise ValueError(
                "bot.sendPrompt: opts.botJid is required when `to` is not a @bot jid"
            )
        fbid_bot_jid = _normalize_bot_jid_to_fbid(bot_jid)
        built = await self._build_message_content(content)
        base_message = built.message

        if is_direct:
            ai_thread_id = (
                opts.ai_thread_id
                if opts.ai_thread_id is not None
                else str(uuid.uuid4())
            )
            with_metadata = attach_bot_metadata(
                base_message,
                persona_id=opts.persona_id,
                capabilities=list(opts.capabilities)
                if opts.capabilities is not None
                else list(WA_BOT_DEFAULT_CAPABILITIES),
            )
            enriched = attach_bot_thread(
                with_metadata,
                ai_thread_id=ai_thread_id,
                remote_jid=fbid_bot_jid,
                thread_type=opts.ai_thread_type,
            )
            return await self._send_message(fbid_bot_jid, enriched, opts)

        mentioned_jids: list[str] = [fbid_bot_jid]
        if opts.extra_mentioned_jids:
            for extra in opts.extra_mentioned_jids:
                if extra != fbid_bot_jid:
                    mentioned_jids.append(extra)
        inner = apply_context_info(
            base_message,
            WaSendContextInfo(
                mentioned_jids=tuple(mentioned_jids),
                raw={
                    "botMessageSharingInfo": {
                        "botEntryPointOrigin": _BOT_ENTRY_POINT_INVOKE_META_AI_GROUP,
                        "forwardScore": 0,
                    }
                },
            ),
        )
        wrapped: MessageDict = {
            "messageContextInfo": {
                "threadId": [],
                "botMetadata": {
                    "botRenderingConfigMetadata": {
                        "bloksVersioningId": _WA_BLOKS_VERSIONING_ID,
                        "pixelDensity": _WA_BOT_RENDERING_PIXEL_DENSITY,
                    }
                },
            },
            "botInvokeMessage": {"message": inner},
        }
        return await self._send_message(to, wrapped, opts)

    async def try_decrypt_chunk(self, event: WaIncomingMessageEvent) -> None:
        """Decrypt a streaming bot chunk and emit it; silent no-op when skipped."""
        message = event.message
        if message is None:
            return
        inner = unwrap_message(message)
        sec = inner.get("secretEncryptedMessage")
        if not isinstance(sec, dict):
            return
        enc_iv = sec.get("encIv")
        enc_payload = sec.get("encPayload")
        if not enc_iv or not enc_payload:
            return
        bot_node = find_node_child(event.raw_node, WA_NODE_TAGS["BOT"])
        if bot_node is None:
            return
        meta_node = find_node_child(event.raw_node, WA_NODE_TAGS["META"])
        target_key = sec.get("targetMessageKey")
        target_message_id = (
            target_key.get("id") if isinstance(target_key, dict) else None
        ) or (
            meta_node.attrs.get(_WA_META_NODE_ATTRS_BOT["TARGET_ID"])
            if meta_node is not None
            else None
        )
        if not target_message_id:
            return
        edit_attr = bot_node.attrs.get(_WA_BOT_NODE_ATTRS["EDIT"])
        if edit_attr in (
            _WA_BOT_MSG_EDIT_TYPES["FIRST"],
            _WA_BOT_MSG_EDIT_TYPES["INNER"],
            _WA_BOT_MSG_EDIT_TYPES["LAST"],
            _WA_BOT_MSG_EDIT_TYPES["FULL"],
        ):
            edit_type = edit_attr
        else:
            edit_type = _WA_BOT_MSG_EDIT_TYPES["FULL"]
        edit_target_id = bot_node.attrs.get(_WA_BOT_NODE_ATTRS["EDIT_TARGET_ID"])
        use_edit_target_salt = edit_type in (
            _WA_BOT_MSG_EDIT_TYPES["INNER"],
            _WA_BOT_MSG_EDIT_TYPES["LAST"],
        )
        salt_id = edit_target_id if use_edit_target_salt else event.key.id
        if not salt_id:
            self._logger.debug(
                "bot chunk missing salt id",
                {
                    "id": event.key.id,
                    "editType": edit_type,
                    "hasEditTargetId": edit_target_id is not None,
                },
            )
            return
        sender_jid = event.key.participant or event.key.remote_jid
        if not sender_jid:
            self._logger.debug("bot chunk missing sender jid", {"id": event.key.id})
            return
        meta_target_sender_jid = (
            meta_node.attrs.get(_WA_META_NODE_ATTRS_BOT["TARGET_SENDER_JID"])
            if meta_node is not None
            else None
        )
        credentials = self._get_current_credentials()
        is_fbid_bot_chat = is_bot_jid(event.key.remote_jid)
        if is_fbid_bot_chat:
            me_fallback_jid = (
                credentials.me_lid
                if credentials is not None and credentials.me_lid
                else (credentials.me_jid if credentials is not None else None)
            )
        else:
            me_fallback_jid = credentials.me_jid if credentials is not None else None
        if meta_target_sender_jid:
            target_sender_jid: str | None = _to_user_jid(meta_target_sender_jid)
        elif me_fallback_jid:
            target_sender_jid = _to_user_jid(me_fallback_jid)
        else:
            target_sender_jid = None
        if target_sender_jid is None:
            self._logger.debug(
                "bot chunk missing target sender jid (no me jid)",
                {"id": event.key.id, "isFbidBotChat": is_fbid_bot_chat},
            )
            return
        parent_entry = await resolve_parent_message_secret(
            target_message_id, self._message_secret_store, self._message_store
        )
        if parent_entry is None:
            self._logger.debug(
                "bot chunk parent message secret not found",
                {"id": event.key.id, "targetId": target_message_id},
            )
            return
        try:
            plaintext = decrypt_bot_chunk(
                parent_message_secret=parent_entry.secret,
                salt_id=salt_id,
                target_sender_jid=target_sender_jid,
                author_jid=_to_user_jid(sender_jid),
                enc_iv=bytes(enc_iv),
                enc_payload=bytes(enc_payload),
            )
        except Exception as error:
            normalized = to_error(error)
            message_text = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn(
                "failed to decrypt bot chunk",
                {
                    "id": event.key.id,
                    "targetId": target_message_id,
                    "editType": edit_type,
                    "message": message_text,
                },
            )
            return
        try:
            decoded = WAProto_pb2.Message()
            decoded.ParseFromString(bytes(plaintext))
        except Exception as error:
            normalized = to_error(error)
            message_text = str(normalized.args[0]) if normalized.args else ""
            self._logger.warn(
                "failed to decode decrypted bot chunk",
                {
                    "id": event.key.id,
                    "targetId": target_message_id,
                    "message": message_text,
                },
            )
            return
        self._emit_bot_chunk(
            WaIncomingBotChunkEvent(
                raw_node=event.raw_node,
                key=event.key,
                stanza_type=event.stanza_type,
                offline=event.offline,
                target_message_id=target_message_id,
                edit_type=edit_type,
                edit_target_id=edit_target_id,
                salt_id=salt_id,
                plaintext=bytes(plaintext),
                message=decoded,
                raw=message,
            )
        )


def create_bot_coordinator(
    *,
    logger: Logger,
    query_with_context: Callable[..., Awaitable[BinaryNode]],
    build_message_content: Callable[[Any], Awaitable[WaMessageBuildResult]],
    send_message: Callable[
        [str, MessageDict, WaBotPromptOptions | None],
        Awaitable[WaMessagePublishResult],
    ],
    message_store: WaMessageStore,
    message_secret_store: WaMessageSecretStore,
    get_current_credentials: Callable[[], WaAuthCredentials | None],
    emit_bot_chunk: Callable[[WaIncomingBotChunkEvent], None],
    generate_sid: Callable[[], Awaitable[str]],
) -> WaBotCoordinator:
    """Build a {@link WaBotCoordinator} from its IQ/message/store dependencies."""
    return WaBotCoordinator(
        logger=logger,
        query_with_context=query_with_context,
        build_message_content=build_message_content,
        send_message=send_message,
        message_store=message_store,
        message_secret_store=message_secret_store,
        get_current_credentials=get_current_credentials,
        emit_bot_chunk=emit_bot_chunk,
        generate_sid=generate_sid,
    )


__all__ = [
    "WA_BOT_DEFAULT_CAPABILITIES",
    "WaBotInfo",
    "WaBotProfileCommand",
    "WaBotProfilePrompt",
    "WaBotProfileResult",
    "WaBotPromptOptions",
    "WaIncomingBotChunkEvent",
    "WaIncomingMessageEvent",
    "WaIncomingMessageKey",
    "WaMessageBuildResult",
    "WaMessagePublishResult",
    "WaBotCoordinator",
    "create_bot_coordinator",
    "resolve_bot_fbid_jid",
]
