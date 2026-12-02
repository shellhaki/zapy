"""Dirty-bit parser and sync runtime (``src/client/events/dirty.ts``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from zapy._client.events.privacy import WaBlocklistResult, parse_blocklist
from zapy._infra.log import Logger
from zapy._protocol import defaults as _defaults
from zapy._protocol.nodes import WA_IQ_TYPES, WA_NODE_TAGS
from zapy._transport.node import query as _query
from zapy._transport.node.builders import account_sync as _account_sync
from zapy._transport.node.builders import usync as _usync
from zapy._transport.node.helpers import get_node_children_tags
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error


def _error_message(error: object) -> str:
    normalized = to_error(error)
    message = getattr(normalized, "message", None)
    return message if isinstance(message, str) else str(normalized)


# Mirrors ``WA_DIRTY_TYPES`` / ``WA_DIRTY_PROTOCOLS`` /
# ``WA_ACCOUNT_SYNC_PROTOCOLS`` / ``WA_SUPPORTED_DIRTY_TYPES`` in
# ``src/protocol/dirty.ts``.
DIRTY_TYPE_ACCOUNT_SYNC = "account_sync"
DIRTY_TYPE_GROUPS = "groups"
DIRTY_TYPE_SYNCD_APP_STATE = "syncd_app_state"
DIRTY_TYPE_NEWSLETTER_METADATA = "newsletter_metadata"

DIRTY_PROTOCOL_DEVICES = "devices"
DIRTY_PROTOCOL_PICTURE = "picture"
DIRTY_PROTOCOL_PRIVACY = "privacy"
DIRTY_PROTOCOL_BLOCKLIST = "blocklist"
DIRTY_PROTOCOL_NOTICE = "notice"

_ACCOUNT_SYNC_PROTOCOLS = (
    DIRTY_PROTOCOL_DEVICES,
    DIRTY_PROTOCOL_PICTURE,
    DIRTY_PROTOCOL_PRIVACY,
    DIRTY_PROTOCOL_BLOCKLIST,
    DIRTY_PROTOCOL_NOTICE,
)
_SUPPORTED_DIRTY_TYPES = frozenset(
    {
        DIRTY_TYPE_ACCOUNT_SYNC,
        DIRTY_TYPE_SYNCD_APP_STATE,
        DIRTY_TYPE_GROUPS,
        DIRTY_TYPE_NEWSLETTER_METADATA,
    }
)
_ACCOUNT_SYNC_PROTOCOL_SET = frozenset(_ACCOUNT_SYNC_PROTOCOLS)


@dataclass(frozen=True, slots=True)
class WaDirtyBit:
    """One dirty bit announced by the info bulletin."""

    type: str
    timestamp: int
    protocols: list[str]


class WaDirtySyncRuntime(Protocol):
    """Runtime the dirty-bit sync handlers drive (mirrors ``WaDirtySyncRuntime``)."""

    @property
    def logger(self) -> Logger: ...
    async def query_with_context(
        self,
        context: str,
        node: BinaryNode,
        timeout_ms: int | None = ...,
        context_data: dict[str, Any] | None = ...,
        options: dict[str, Any] | None = ...,
    ) -> BinaryNode: ...
    def get_current_credentials(self) -> Any | None: ...
    async def sync_app_state(self) -> None: ...
    async def generate_usync_sid(self) -> str: ...
    async def sync_account_privacy(self) -> None: ...
    def emit_blocklist(self, blocklist: WaBlocklistResult) -> None: ...


def _to_user_jid(jid: str) -> str:
    at_index = jid.find("@")
    if at_index == -1:
        return jid
    user = jid[:at_index]
    server = jid[at_index + 1 :]
    colon_index = user.find(":")
    if colon_index != -1:
        user = user[:colon_index]
    return f"{user}@{server}"


def _parse_dirty_bit_node(node: BinaryNode, logger: Logger) -> WaDirtyBit | None:
    dirty_type = node.attrs.get("type")
    timestamp = parse_optional_int(node.attrs.get("timestamp"))
    if not dirty_type or timestamp is None:
        logger.warn(
            "received invalid dirty bit node",
            {"type": dirty_type, "timestamp": node.attrs.get("timestamp")},
        )
        return None
    return WaDirtyBit(
        type=dirty_type, timestamp=timestamp, protocols=get_node_children_tags(node)
    )


def parse_dirty_bits(nodes: list[BinaryNode], logger: Logger) -> list[WaDirtyBit]:
    """Parse dirty-bit nodes, skipping invalid ones with a warning."""
    parsed: list[WaDirtyBit] = []
    for node in nodes:
        dirty_bit = _parse_dirty_bit_node(node, logger)
        if dirty_bit is None:
            continue
        parsed.append(dirty_bit)
    return parsed


def _resolve_account_sync_protocols(protocols: list[str]) -> list[str]:
    selected = [
        protocol for protocol in protocols if protocol in _ACCOUNT_SYNC_PROTOCOL_SET
    ]
    if selected:
        return selected
    return list(_ACCOUNT_SYNC_PROTOCOLS)


async def _run_sync_query(
    runtime: WaDirtySyncRuntime,
    *,
    query_context: str,
    node: BinaryNode,
    log_message: str,
    assert_context: str | None = None,
    context_data: dict[str, Any] | None = None,
) -> BinaryNode:
    response = await runtime.query_with_context(
        query_context, node, _defaults.IQ_TIMEOUT_MS, context_data
    )
    _query.assert_iq_result(response, assert_context or query_context)
    _usync.log_usync_protocol_errors(
        _usync.parse_usync_result_envelope(response), runtime.logger, query_context
    )
    runtime.logger.debug(log_message, context_data)
    return response


async def _sync_account_devices_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    credentials = runtime.get_current_credentials()
    me_jid = credentials.meJid if credentials is not None else None
    if not me_jid:
        runtime.logger.trace("account_sync devices skipped: meJid is missing")
        return
    targets = _resolve_account_sync_device_targets(credentials)
    if not targets:
        runtime.logger.trace(
            "account_sync devices skipped: no valid account_sync targets"
        )
        return
    await _run_sync_query(
        runtime,
        query_context="account_sync.devices",
        node=_account_sync.build_account_devices_sync_iq(
            targets, await runtime.generate_usync_sid()
        ),
        log_message="account_sync devices synchronized",
        context_data={"meJid": me_jid, "targets": ",".join(targets)},
    )


async def _sync_account_picture_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    credentials = runtime.get_current_credentials()
    me_jid = credentials.meJid if credentials is not None else None
    if not me_jid:
        runtime.logger.trace("account_sync picture skipped: meJid is missing")
        return
    target_jid = _to_user_jid(me_jid)
    response = await runtime.query_with_context(
        "account_sync.picture",
        _account_sync.build_account_picture_sync_iq(target_jid),
        _defaults.IQ_TIMEOUT_MS,
        {"meJid": me_jid, "target": target_jid},
    )
    if response.tag != WA_NODE_TAGS["IQ"]:
        raise ValueError(f"account_sync.picture returned non-iq node ({response.tag})")
    if response.attrs.get("type") == WA_IQ_TYPES["RESULT"]:
        runtime.logger.debug(
            "account_sync picture synchronized", {"meJid": me_jid, "target": target_jid}
        )
        return
    iq_error = _query.parse_iq_error(response)
    numeric_code = iq_error.get("numericCode")
    code = iq_error.get("code")
    text = iq_error.get("text")
    if (numeric_code == 404 or code == "404") and str(text).lower() == "item-not-found":
        runtime.logger.debug(
            "account_sync picture skipped: no profile picture found",
            {"meJid": me_jid, "target": target_jid},
        )
        return
    raise ValueError(f"account_sync.picture iq failed ({code}: {text})")


async def _handle_syncd_app_state_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    runtime.logger.debug("received syncd_app_state dirty bit, starting sync")
    await runtime.sync_app_state()


async def _sync_account_privacy_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    await runtime.sync_account_privacy()
    runtime.logger.debug("account_sync privacy synchronized")


async def _sync_account_blocklist_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    response = await _run_sync_query(
        runtime,
        query_context="account_sync.blocklist",
        node=_account_sync.build_account_blocklist_sync_iq(),
        log_message="account_sync blocklist synchronized",
    )
    runtime.emit_blocklist(parse_blocklist(response))


async def _sync_groups_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    await _run_sync_query(
        runtime,
        query_context="dirty.groups",
        node=_account_sync.build_list_participating_groups_iq(),
        log_message="groups dirty sync completed",
        assert_context="groups",
    )


async def _sync_newsletter_metadata_dirty_bit(runtime: WaDirtySyncRuntime) -> None:
    await runtime.query_with_context(
        "dirty.newsletter_metadata",
        _account_sync.build_newsletter_metadata_sync_iq(),
        _defaults.IQ_TIMEOUT_MS,
    )
    newsletter_list_subscribed = getattr(runtime, "newsletter_list_subscribed", None)
    if newsletter_list_subscribed is not None:
        try:
            await newsletter_list_subscribed()
        except Exception as error:
            runtime.logger.warn(
                "newsletter_metadata MEX sync failed",
                {"message": _error_message(error)},
            )
            raise


def _resolve_account_sync_device_targets(credentials: Any | None) -> list[str]:
    me_jid = credentials.meJid if credentials is not None else None
    if not me_jid:
        return []
    dedup: dict[str, None] = {}
    dedup[_to_user_jid(me_jid)] = None
    me_lid = credentials.meLid if credentials is not None else None
    if me_lid and "@" in me_lid:
        dedup[_to_user_jid(me_lid)] = None
    return list(dedup.keys())


async def _run_account_sync_protocol(
    runtime: WaDirtySyncRuntime, protocol: str
) -> None:
    if protocol == DIRTY_PROTOCOL_DEVICES:
        await _sync_account_devices_dirty_bit(runtime)
        return
    if protocol == DIRTY_PROTOCOL_PICTURE:
        await _sync_account_picture_dirty_bit(runtime)
        return
    if protocol == DIRTY_PROTOCOL_PRIVACY:
        await _sync_account_privacy_dirty_bit(runtime)
        return
    if protocol == DIRTY_PROTOCOL_BLOCKLIST:
        await _sync_account_blocklist_dirty_bit(runtime)
        return
    if protocol == DIRTY_PROTOCOL_NOTICE:
        runtime.logger.debug(
            "account_sync notice protocol received (no GraphQL/MEX job configured)"
        )
        return
    runtime.logger.debug("unsupported account_sync protocol", {"protocol": protocol})


async def _handle_account_sync_dirty_bit(
    runtime: WaDirtySyncRuntime, protocols: list[str]
) -> None:
    selected_protocols = _resolve_account_sync_protocols(protocols)
    runtime.logger.debug(
        "received account_sync dirty bit", {"protocols": ",".join(selected_protocols)}
    )
    failures: list[str] = []
    for protocol in selected_protocols:
        try:
            await _run_account_sync_protocol(runtime, protocol)
        except Exception as error:
            failures.append(protocol)
            runtime.logger.warn(
                "account_sync protocol failed",
                {"protocol": protocol, "message": _error_message(error)},
            )
    if failures:
        raise ValueError(f"account_sync protocols failed: {','.join(failures)}")


async def _handle_dirty_bit(runtime: WaDirtySyncRuntime, dirty_bit: WaDirtyBit) -> None:
    if dirty_bit.type == DIRTY_TYPE_ACCOUNT_SYNC:
        await _handle_account_sync_dirty_bit(runtime, dirty_bit.protocols)
        return
    if dirty_bit.type == DIRTY_TYPE_SYNCD_APP_STATE:
        await _handle_syncd_app_state_dirty_bit(runtime)
        return
    if dirty_bit.type == DIRTY_TYPE_GROUPS:
        await _sync_groups_dirty_bit(runtime)
        return
    if dirty_bit.type == DIRTY_TYPE_NEWSLETTER_METADATA:
        await _sync_newsletter_metadata_dirty_bit(runtime)
        return
    runtime.logger.debug("received unsupported dirty bit", {"type": dirty_bit.type})


async def _clear_dirty_bits(
    runtime: WaDirtySyncRuntime, dirty_bits: list[WaDirtyBit]
) -> None:
    builder_bits = [
        _account_sync.WaDirtyBit(type=bit.type, timestamp=bit.timestamp)
        for bit in dirty_bits
    ]
    try:
        await runtime.query_with_context(
            "dirty.clear",
            _account_sync.build_clear_dirty_bits_iq(builder_bits),
            _defaults.IQ_TIMEOUT_MS,
            {"count": len(dirty_bits)},
            {"useSystemId": True},
        )
        runtime.logger.debug("dirty bits cleared", {"count": len(dirty_bits)})
    except Exception as error:
        runtime.logger.warn(
            "failed to clear dirty bits",
            {"count": len(dirty_bits), "message": _error_message(error)},
        )


async def handle_dirty_bits(
    runtime: WaDirtySyncRuntime, dirty_bits: list[WaDirtyBit]
) -> None:
    """Handle dirty bits from the info bulletin: sync supported ones, then clear."""
    import asyncio

    credentials = runtime.get_current_credentials()
    me_jid = credentials.meJid if credentials is not None else None
    if not me_jid:
        runtime.logger.trace("dirty bits skipped: session is not registered")
        return
    supported = [bit for bit in dirty_bits if bit.type in _SUPPORTED_DIRTY_TYPES]
    unsupported = [bit for bit in dirty_bits if bit.type not in _SUPPORTED_DIRTY_TYPES]
    runtime.logger.info(
        "handling dirty bits from info bulletin",
        {
            "supported": ",".join(bit.type for bit in supported),
            "unsupported": ",".join(bit.type for bit in unsupported),
        },
    )
    clearable = list(unsupported)
    results = await asyncio.gather(
        *(_handle_dirty_bit(runtime, bit) for bit in supported), return_exceptions=True
    )
    for bit, result in zip(supported, results):
        if isinstance(result, BaseException):
            runtime.logger.warn(
                "failed handling dirty bit",
                {"type": bit.type, "message": _error_message(result)},
            )
            continue
        clearable.append(bit)
    await _clear_dirty_bits(runtime, clearable)
