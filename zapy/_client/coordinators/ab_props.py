"""AB-props coordinator (mirrors ``WaAbPropsCoordinator``).

Caches server-driven experiment flags: ``get_config_value`` serves the
cached override or the shipped default, and ``sync`` refreshes the cache in
the background with retries.

The generated ``WA_ABPROPS`` table (``@abprops-spec``) and the
``parseAbPropsIqResult`` event parser live in sibling layers that are not
ported yet, so both arrive as injected dependencies: ``props_table`` maps a
prop name to its ``(type, default_value)``, ``resolve_name_by_code`` maps a
wire config code to a name, and ``parse_result`` parses the sync IQ result.

TEMPORARY: ``parse_ab_props_iq_result`` is a verbatim port of
``src/client/events/abprops.ts`` kept here until the events layer lands.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from zapy._infra.log import Logger
from zapy._transport.node.builders.abprops import build_get_ab_props_iq
from zapy._transport.node.helpers import find_node_child, get_node_children
from zapy._transport.types import BinaryNode
from zapy._util.primitives import parse_optional_int, to_error

# Verbatim ``src/protocol/defaults.ts`` (lands with the protocol layer).
IQ_TIMEOUT_MS: float = 15_000

# Verbatim ``src/protocol/abprops.ts`` (refresh clamp bounds).
ABPROPS_REFRESH_MIN_S: int = 600
ABPROPS_REFRESH_MAX_S: int = 604_800

# Sync retry budget (verbatim ``executeSyncWithRetry``).
ABPROPS_SYNC_MAX_RETRIES: int = 3


@dataclass(frozen=True, slots=True)
class AbPropResponseEntry:
    """One ``<prop>`` entry: wire config code plus raw value."""

    config_code: int = 0
    config_value: str | None = None


@dataclass(frozen=True, slots=True)
class AbPropSyncResult:
    """Parsed ``<props>`` sync result: stamps plus prop entries."""

    ab_key: str | None = None
    hash: str | None = None
    refresh: int | None = None
    refresh_id: int | None = None
    is_delta_update: bool = False
    props: tuple[AbPropResponseEntry, ...] = ()


def parse_ab_props_iq_result(node: BinaryNode) -> AbPropSyncResult:
    """Parse the ``<props>`` AB-props sync result (verbatim event parser)."""
    props_node = find_node_child(node, "props")
    if props_node is None:
        return AbPropSyncResult()
    props: list[AbPropResponseEntry] = []
    for child in get_node_children(props_node):
        if child.tag != "prop":
            continue
        config_code = parse_optional_int(child.attrs.get("config_code"))
        if config_code is None:
            continue
        props.append(
            AbPropResponseEntry(
                config_code=config_code,
                config_value=child.attrs.get("config_value"),
            )
        )
    attrs = props_node.attrs
    return AbPropSyncResult(
        ab_key=attrs.get("ab_key"),
        hash=attrs.get("hash"),
        refresh=parse_optional_int(attrs.get("refresh")),
        refresh_id=parse_optional_int(attrs.get("refresh_id")),
        is_delta_update=attrs.get("delta_update") == "true",
        props=tuple(props),
    )


_INT_PREFIX_RE = re.compile(r"^[+-]?\d+")
_FLOAT_PREFIX_RE = re.compile(r"^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def _parse_config_value(value: str | None, type: str, default_value: Any) -> Any:
    # parseInt, not a digits-only parse: negative values are in band, several
    # props ship -1 as their default. Divergence: WA Web caches NaN, we keep
    # the default.
    if value is None:
        return default_value
    if type == "bool":
        return value == "1" or value == "true" or value == "True"
    if type == "int":
        match = _INT_PREFIX_RE.match(value.strip())
        return int(match.group(0), 10) if match else default_value
    if type == "float":
        match = _FLOAT_PREFIX_RE.match(value.strip())
        if not match:
            return default_value
        try:
            return float(match.group(0))
        except ValueError:
            return default_value
    return value


def _clamp_refresh(seconds: int) -> int:
    return max(ABPROPS_REFRESH_MIN_S, min(ABPROPS_REFRESH_MAX_S, seconds))


class WaAbPropsCoordinator:
    """Caches AB-props overrides and syncs them in the background."""

    def __init__(
        self,
        *,
        logger: Logger,
        query_with_context: Callable[..., Awaitable[BinaryNode]],
        props_table: Mapping[str, tuple[str, Any]],
        resolve_name_by_code: Callable[[int], str | None],
        parse_result: Callable[
            [BinaryNode], AbPropSyncResult
        ] = parse_ab_props_iq_result,
    ) -> None:
        self._logger = logger
        self._query_with_context = query_with_context
        self._props_table = props_table
        self._resolve_name_by_code = resolve_name_by_code
        self._parse_result = parse_result
        self._cache: dict[str, Any] = {}
        self._hash: str | None = None
        self._ab_key: str | None = None
        self._refresh_id: int | None = None
        self._sync_task: asyncio.Task[None] | None = None
        self._sync_epoch = 0
        self._pending_sync = False

    def get_config_value(self, name: str) -> Any:
        """Return the cached override or the shipped default for ``name``."""
        if name in self._cache:
            return self._cache[name]
        entry = self._props_table.get(name)
        if entry is None:
            raise KeyError(f"unknown ab prop: {name}")
        return entry[1]

    def sync(self) -> None:
        """Trigger a background sync; coalesces while one is in flight."""
        if self._sync_task is not None and not self._sync_task.done():
            self._pending_sync = True
            return
        self._start_sync()

    def reset(self) -> None:
        """Drop every cached override and cancel the sync epoch."""
        self._cache.clear()
        self._hash = None
        self._ab_key = None
        self._refresh_id = None
        self._sync_task = None
        self._pending_sync = False
        self._sync_epoch += 1

    def _start_sync(self) -> None:
        epoch = self._sync_epoch
        self._pending_sync = False
        task = asyncio.ensure_future(self._execute_sync_with_retry(epoch))
        task.add_done_callback(lambda done: self._on_sync_done(done, epoch))
        self._sync_task = task

    def _on_sync_done(self, task: asyncio.Task[None], epoch: int) -> None:
        if not task.cancelled() and task.exception() is not None:
            error = task.exception()
            assert error is not None
            normalized = to_error(error)
            self._logger.warn(
                "ab props sync failed",
                {"message": normalized.args[0] if normalized.args else ""},
            )
        if self._sync_epoch != epoch:
            return
        self._sync_task = None
        if self._pending_sync:
            self._start_sync()

    async def _execute_sync_with_retry(self, epoch: int) -> None:
        for attempt in range(ABPROPS_SYNC_MAX_RETRIES):
            if self._sync_epoch != epoch:
                return
            try:
                await self._execute_sync(epoch)
                return
            except Exception as error:
                if attempt == ABPROPS_SYNC_MAX_RETRIES - 1:
                    raise
                normalized = to_error(error)
                self._logger.debug(
                    "ab props sync retrying",
                    {
                        "attempt": attempt + 1,
                        "message": normalized.args[0] if normalized.args else "",
                    },
                )

    async def _execute_sync(self, epoch: int) -> None:
        iq_node = build_get_ab_props_iq(hash=self._hash, refresh_id=self._refresh_id)
        response = await self._query_with_context(
            "abprops.sync", iq_node, IQ_TIMEOUT_MS
        )
        if self._sync_epoch != epoch:
            return
        result = self._parse_result(response)
        if result.ab_key is not None:
            self._ab_key = result.ab_key
        if result.hash is not None:
            self._hash = result.hash
        if result.refresh_id is not None:
            self._refresh_id = result.refresh_id
        if not result.is_delta_update:
            self._cache.clear()
        applied = 0
        for entry in result.props:
            name = self._resolve_name_by_code(entry.config_code)
            if name is None:
                continue
            config = self._props_table.get(name)
            if config is None:
                continue
            self._cache[name] = _parse_config_value(
                entry.config_value, config[0], config[1]
            )
            applied += 1
        self._logger.info(
            "ab props synced",
            {
                "received": len(result.props),
                "applied": applied,
                "isDelta": result.is_delta_update,
                "abKey": result.ab_key,
                "refresh": _clamp_refresh(result.refresh)
                if result.refresh is not None
                else None,
            },
        )


__all__ = [
    "ABPROPS_REFRESH_MAX_S",
    "ABPROPS_REFRESH_MIN_S",
    "ABPROPS_SYNC_MAX_RETRIES",
    "AbPropResponseEntry",
    "AbPropSyncResult",
    "WaAbPropsCoordinator",
    "parse_ab_props_iq_result",
]
